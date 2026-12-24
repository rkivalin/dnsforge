use std::net::SocketAddr;

use hickory_proto::op::{
    Message, MessageFinalizer, MessageType, OpCode, Query, ResponseCode, UpdateMessage,
};
use hickory_proto::rr::{DNSClass, Name, Record, RecordType};

use crate::dns::connection::{Connection, ConnectionError};
use crate::dns::record::{self, Change, ZoneDefinition};
use crate::error::{Error, Result};

/// Apply a set of changes to a DNS zone via one RFC 2136 dynamic update, or
/// send nothing if they don't fit in one.
pub async fn apply_changes(
    server_addr: SocketAddr,
    zone: &ZoneDefinition,
    changes: &[Change],
    signer: &dyn MessageFinalizer,
) -> Result<()> {
    if changes.is_empty() {
        return Ok(());
    }

    let connection = Connection::open(server_addr)
        .await
        .map_err(|e| Error::Dns(format!("update connection to {server_addr} failed: {e}")))?;

    let failed = |e| match e {
        ConnectionError::TooLong => Error::Dns(format!(
            "the changes of {} don't fit in one update, which has at most 65535 bytes; none was \
             applied, so apply them in parts",
            zone.label()
        )),
        e => Error::Dns(format!("DNS update failed: {e}")),
    };
    let response = connection
        .send(update_message(&zone.name, changes), signer)
        .await
        .map_err(failed)?
        .next()
        .await
        .map_err(failed)?;

    check_update_response(response.map(|response| response.response_code()))
}

/// Builds the one update that makes all the changes of a zone.
fn update_message(zone: &Name, changes: &[Change]) -> Message {
    let mut message = Message::new();
    message
        .set_id(0)
        .set_message_type(MessageType::Query)
        .set_op_code(OpCode::Update)
        .set_recursion_desired(false);

    let mut zone_query = Query::new();
    zone_query
        .set_name(zone.clone())
        .set_query_class(DNSClass::IN)
        .set_query_type(RecordType::SOA);
    message.add_zone(zone_query);

    // A server makes the changes in the order of the update (RFC 2136, section
    // 3.4.2). They stay in the order of the comparison, deletions first, as a
    // CNAME record and the other records of its name can't be there together.
    // Only a name server that leaves the zone goes after the additions: a
    // server ignores the deletion of the last NS record of the zone itself.
    // One whose record is added again, with another TTL, is still deleted
    // first, as a deletion matches the data alone and would undo the addition.
    let mut last = Vec::new();
    for change in changes {
        match change {
            Change::Delete(rec) => {
                let leaves_zone = rec.rtype == RecordType::NS
                    && rec.name == *zone
                    && !is_added_again(rec, changes);
                let mut record = Record::from_rdata(rec.name.clone(), 0, rec.rdata.clone());
                record.set_dns_class(DNSClass::NONE);
                if leaves_zone {
                    last.push(record);
                } else {
                    message.add_update(record);
                }
            }
            Change::Add(rec) => {
                let record = Record::from_rdata(rec.name.clone(), rec.ttl, rec.rdata.clone());
                message.add_update(record);
            }
        }
    }
    message.add_updates(last);

    message
}

/// Whether `changes` add a record with the name and the data of `deleted`.
fn is_added_again(deleted: &record::Record, changes: &[Change]) -> bool {
    changes.iter().any(|change| {
        matches!(change, Change::Add(added)
            if added.name == deleted.name && added.rdata == deleted.rdata)
    })
}

/// Turns the response code of an update, or the lack of an answer, into an
/// error. A server has nothing but the code to say why it refuses one.
fn check_update_response(code: Option<ResponseCode>) -> Result<()> {
    let Some(code) = code else {
        return Err(Error::Dns("DNS update: no response".into()));
    };
    match code {
        ResponseCode::NoError => Ok(()),
        ResponseCode::Refused => Err(Error::Dns(
            "update REFUSED by server: it doesn't let this key make these changes, or doesn't take \
             the zone that they would leave; its log says why"
                .into(),
        )),
        ResponseCode::NotAuth => Err(Error::Dns(
            "server is not authoritative for this zone (NOTAUTH)".into(),
        )),
        ResponseCode::NotZone => Err(Error::Dns(
            "update name is not within the zone (NOTZONE)".into(),
        )),
        _ => Err(Error::Dns(format!("server responded with {code}"))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::diff::compute_changes;
    use crate::dns::name;
    use crate::dns::record::format_rdata;
    use hickory_proto::rr::RData;
    use hickory_proto::rr::rdata::{A, CNAME, NS, SOA};

    fn rec(name: &str, ttl: u32, rdata: RData) -> record::Record {
        record::Record {
            name: name::parse_absolute(name).unwrap(),
            ttl,
            rtype: rdata.record_type(),
            rdata,
        }
    }

    fn a(name: &str, ttl: u32, addr: &str) -> record::Record {
        rec(name, ttl, RData::A(A(addr.parse().unwrap())))
    }

    fn ns(name: &str, ttl: u32, target: &str) -> record::Record {
        rec(
            name,
            ttl,
            RData::NS(NS(name::parse_absolute(target).unwrap())),
        )
    }

    fn cname(name: &str, ttl: u32, target: &str) -> record::Record {
        let target = name::parse_absolute(target).unwrap();
        rec(name, ttl, RData::CNAME(CNAME(target)))
    }

    fn soa(serial: u32, minimum: u32) -> record::Record {
        let name = |name| name::parse_absolute(name).unwrap();
        let data = SOA::new(
            name("ns1.example.com."),
            name("hostmaster.example.com."),
            serial,
            43200,
            7200,
            1209600,
            minimum,
        );
        rec("example.com.", 3600, RData::SOA(data))
    }

    /// The changes from `current` to `desired` in the order in which the
    /// update of the zone `example.com` has them: `-` and `+`, the name, the
    /// TTL of an addition, the type and the data.
    fn update(current: &[record::Record], desired: &[record::Record]) -> Vec<String> {
        let changes = compute_changes(desired, current, &[]);
        let message = update_message(&name::parse_absolute("example.com").unwrap(), &changes);
        assert_eq!(message.updates().len(), changes.len());
        message
            .updates()
            .iter()
            .map(|record| {
                let sign = match record.dns_class() {
                    DNSClass::NONE => {
                        assert_eq!(record.ttl(), 0);
                        "-".to_string()
                    }
                    DNSClass::IN => format!("+ {}", record.ttl()),
                    class => panic!("unexpected class {class}"),
                };
                format!(
                    "{sign} {} {} {}",
                    name::show(record.name()),
                    record.record_type(),
                    format_rdata(record.data())
                )
            })
            .collect()
    }

    #[test]
    fn deletes_the_name_servers_that_leave_the_zone_after_the_additions() {
        assert_eq!(
            update(
                &[
                    ns("example.com.", 3600, "ns1.example.com."),
                    ns("example.com.", 3600, "ns2.example.com."),
                    a("ns1.example.com.", 3600, "192.0.2.1"),
                    a("ns2.example.com.", 3600, "192.0.2.2"),
                ],
                &[
                    ns("example.com.", 3600, "ns3.example.com."),
                    ns("example.com.", 3600, "ns4.example.com."),
                    a("ns3.example.com.", 3600, "192.0.2.3"),
                    a("ns4.example.com.", 3600, "192.0.2.4"),
                ],
            ),
            [
                "- ns1.example.com. A 192.0.2.1",
                "- ns2.example.com. A 192.0.2.2",
                "+ 3600 example.com. NS ns3.example.com.",
                "+ 3600 example.com. NS ns4.example.com.",
                "+ 3600 ns3.example.com. A 192.0.2.3",
                "+ 3600 ns4.example.com. A 192.0.2.4",
                "- example.com. NS ns1.example.com.",
                "- example.com. NS ns2.example.com.",
            ],
        );
    }

    #[test]
    fn finds_the_name_servers_of_the_zone_in_another_case() {
        assert_eq!(
            update(
                &[
                    ns("EXAMPLE.com.", 3600, "ns1.example.net."),
                    ns("EXAMPLE.com.", 3600, "ns2.example.net."),
                ],
                &[
                    ns("example.com.", 7200, "NS2.example.net."),
                    ns("example.com.", 7200, "ns3.example.net."),
                ],
            ),
            [
                "- EXAMPLE.com. NS ns2.example.net.",
                "+ 7200 example.com. NS NS2.example.net.",
                "+ 7200 example.com. NS ns3.example.net.",
                "- EXAMPLE.com. NS ns1.example.net.",
            ],
        );
    }

    #[test]
    fn sends_each_name_with_the_bytes_that_the_script_and_the_server_have() {
        let zone = name::parse_absolute("Example.com").unwrap();
        let changes = [
            Change::Delete(cname(
                "Old.0/25.a\\032b.example.com.",
                3600,
                "X.0/25.example.net.",
            )),
            Change::Add(cname("WWW.0/25.EXAMPLE.com.", 3600, "Web.example.net.")),
        ];
        let sent = update_message(&zone, &changes).to_vec().unwrap();
        let received = Message::from_vec(&sent).unwrap();
        // Names in the bytes of their labels, as the comparison of two `Name`
        // doesn't see their case.
        let labels = |name: &Name| -> Vec<Vec<u8>> { name.iter().map(<[u8]>::to_vec).collect() };
        assert_eq!(
            labels(received.queries()[0].name()),
            [&b"Example"[..], b"com"]
        );
        let sent: Vec<_> = received
            .updates()
            .iter()
            .map(|record| {
                let target = record.data().as_cname().unwrap();
                (labels(record.name()), labels(target))
            })
            .collect();
        let bytes =
            |labels: &[&[u8]]| -> Vec<Vec<u8>> { labels.iter().map(|l| l.to_vec()).collect() };
        assert_eq!(
            sent,
            [
                (
                    bytes(&[b"Old", b"0/25", b"a b", b"example", b"com"]),
                    bytes(&[b"X", b"0/25", b"example", b"net"]),
                ),
                (
                    bytes(&[b"WWW", b"0/25", b"EXAMPLE", b"com"]),
                    bytes(&[b"Web", b"example", b"net"]),
                ),
            ],
        );
    }

    #[test]
    fn deletes_a_name_server_that_stays_with_another_ttl_before_it_is_added() {
        assert_eq!(
            update(
                &[
                    ns("example.com.", 3600, "ns1.example.net."),
                    ns("example.com.", 3600, "ns2.example.net."),
                ],
                &[
                    ns("example.com.", 7200, "ns2.example.net."),
                    ns("example.com.", 7200, "ns3.example.net."),
                ],
            ),
            [
                "- example.com. NS ns2.example.net.",
                "+ 7200 example.com. NS ns2.example.net.",
                "+ 7200 example.com. NS ns3.example.net.",
                "- example.com. NS ns1.example.net.",
            ],
        );
    }

    #[test]
    fn deletes_the_name_servers_of_a_delegation_before_the_additions() {
        assert_eq!(
            update(
                &[ns("lab.example.com.", 3600, "ns1.example.net.")],
                &[ns("lab.example.com.", 3600, "ns2.example.net.")],
            ),
            [
                "- lab.example.com. NS ns1.example.net.",
                "+ 3600 lab.example.com. NS ns2.example.net.",
            ],
        );
        assert_eq!(
            update(
                &[ns("lab.example.com.", 3600, "ns1.example.net.")],
                &[cname("lab.example.com.", 3600, "www.example.net.")],
            ),
            [
                "- lab.example.com. NS ns1.example.net.",
                "+ 3600 lab.example.com. CNAME www.example.net.",
            ],
        );
    }

    #[test]
    fn deletes_what_a_name_had_before_a_cname_record_and_back() {
        let address = [a("www.example.com.", 3600, "192.0.2.1")];
        let alias = [cname("www.example.com.", 3600, "example.net.")];
        assert_eq!(
            update(&address, &alias),
            [
                "- www.example.com. A 192.0.2.1",
                "+ 3600 www.example.com. CNAME example.net.",
            ],
        );
        assert_eq!(
            update(&alias, &address),
            [
                "- www.example.com. CNAME example.net.",
                "+ 3600 www.example.com. A 192.0.2.1",
            ],
        );
    }

    #[test]
    fn deletes_a_record_before_it_is_added_with_another_ttl_or_other_data() {
        assert_eq!(
            update(
                &[
                    a("www.example.com.", 3600, "192.0.2.1"),
                    a("www.example.com.", 3600, "192.0.2.2"),
                    a("mail.example.com.", 3600, "192.0.2.3"),
                ],
                &[
                    a("www.example.com.", 7200, "192.0.2.1"),
                    a("www.example.com.", 7200, "192.0.2.2"),
                    a("mail.example.com.", 3600, "192.0.2.4"),
                ],
            ),
            [
                "- www.example.com. A 192.0.2.1",
                "- www.example.com. A 192.0.2.2",
                "- mail.example.com. A 192.0.2.3",
                "+ 7200 www.example.com. A 192.0.2.1",
                "+ 7200 www.example.com. A 192.0.2.2",
                "+ 3600 mail.example.com. A 192.0.2.4",
            ],
        );
    }

    #[test]
    fn deletes_the_soa_record_before_the_new_one() {
        assert_eq!(
            update(&[soa(7, 3600)], &[soa(0, 300)]),
            [
                "- example.com. SOA ns1.example.com. hostmaster.example.com. 7 43200 7200 1209600 3600",
                "+ 3600 example.com. SOA ns1.example.com. hostmaster.example.com. 8 43200 7200 1209600 300",
            ],
        );
    }

    #[test]
    fn says_of_each_response_code_what_the_server_answered() {
        assert!(check_update_response(Some(ResponseCode::NoError)).is_ok());
        for (code, expected) in [
            (
                ResponseCode::Refused,
                "DNS error: update REFUSED by server: it doesn't let this key make these changes, \
                 or doesn't take the zone that they would leave; its log says why",
            ),
            (
                ResponseCode::NotAuth,
                "DNS error: server is not authoritative for this zone (NOTAUTH)",
            ),
            (
                ResponseCode::NotZone,
                "DNS error: update name is not within the zone (NOTZONE)",
            ),
            (
                ResponseCode::ServFail,
                "DNS error: server responded with Server Failure",
            ),
            (
                ResponseCode::FormErr,
                "DNS error: server responded with Form Error",
            ),
            (
                ResponseCode::NotImp,
                "DNS error: server responded with Not Implemented",
            ),
        ] {
            let error = check_update_response(Some(code)).unwrap_err().to_string();
            assert_eq!(error, expected, "{code:?}");
        }
    }

    #[test]
    fn takes_an_update_without_an_answer_for_a_failure() {
        let error = check_update_response(None).unwrap_err().to_string();
        assert_eq!(error, "DNS error: DNS update: no response");
    }
}
