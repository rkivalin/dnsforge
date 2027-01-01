use std::net::SocketAddr;

use hickory_proto::op::update_message::MAX_PAYLOAD_LEN;
use hickory_proto::op::{Edns, Message, MessageFinalizer, Query, ResponseCode};
use hickory_proto::rr::{Name, Record as ProtoRecord, RecordType};

use crate::dns::connection::Connection;
use crate::dns::name;
use crate::dns::record::{Record, ZoneDefinition, is_filtered_type};
use crate::error::{Error, Result};

/// Perform an AXFR zone transfer and return all records (filtered of DNSSEC types).
pub async fn fetch_zone(
    server_addr: SocketAddr,
    zone: &ZoneDefinition,
    signer: &dyn MessageFinalizer,
) -> Result<Vec<Record>> {
    let connection = Connection::open(server_addr)
        .await
        .map_err(|e| Error::Dns(format!("AXFR connection to {server_addr} failed: {e}")))?;

    let domain = &zone.domain;
    let failed = |e| Error::Dns(format!("AXFR query for {domain} failed: {e}"));

    let mut responses = connection
        .send(transfer_request(&zone.name), signer)
        .await
        .map_err(failed)?;
    let mut collector = AxfrCollector::new(&zone.name);
    let mut messages = 0usize;

    while let Some(response) = responses.next().await.map_err(failed)? {
        let rcode = response.response_code();
        if rcode != ResponseCode::NoError {
            return Err(Error::Dns(format!(
                "AXFR for {domain} failed: server responded with {rcode}"
            )));
        }

        messages += 1;
        if collector.ingest(response.answers()) {
            break;
        }
    }

    tracing::debug!(
        "AXFR for {domain} received {} records in {messages} message(s)",
        collector.records.len()
    );

    collector.finish(domain)
}

/// Builds the question for all records of a zone.
fn transfer_request(zone: &Name) -> Message {
    let mut edns = Edns::new();
    edns.set_max_payload(MAX_PAYLOAD_LEN);
    let mut message = Message::new();
    message
        .add_query(Query::query(zone.clone(), RecordType::AXFR))
        .set_recursion_desired(true)
        .set_edns(edns);
    message
}

/// Accumulates AXFR answer records across response messages.
///
/// A transfer starts with the zone's SOA record and ends with a repetition of
/// it; the closing SOA is not included in the collected records. An SOA record
/// of another zone ends it too, and makes it fail.
struct AxfrCollector<'a> {
    zone: &'a Name,
    records: Vec<Record>,
    soa_count: usize,
    other_zone: Option<Name>,
}

impl<'a> AxfrCollector<'a> {
    fn new(zone: &'a Name) -> Self {
        Self {
            zone,
            records: Vec::new(),
            soa_count: 0,
            other_zone: None,
        }
    }

    /// Ingest the answer section of one response message.
    /// Returns true once the closing SOA is seen (transfer complete), or the SOA
    /// of another zone.
    fn ingest(&mut self, answers: &[ProtoRecord]) -> bool {
        for rr in answers {
            let rtype = rr.record_type();

            if rtype == RecordType::SOA {
                if rr.name() != self.zone {
                    self.other_zone = Some(rr.name().clone());
                    return true;
                }
                self.soa_count += 1;
                if self.soa_count == 2 {
                    return true;
                }
            }

            if is_filtered_type(rtype) {
                continue;
            }

            self.records.push(Record {
                name: rr.name().clone(),
                ttl: rr.ttl(),
                rtype,
                rdata: rr.data().clone(),
            });
        }
        false
    }

    /// Validate transfer completeness and return the collected records.
    fn finish(self, zone: &str) -> Result<Vec<Record>> {
        if let Some(other) = self.other_zone {
            return Err(Error::Dns(format!(
                "AXFR for {zone} returned the SOA record of {} (transfer of another zone)",
                name::show(&other)
            )));
        }
        match self.soa_count {
            0 => Err(Error::Dns(format!(
                "AXFR for {zone} returned no SOA record (zone transfer may have been denied)"
            ))),
            1 => Err(Error::Dns(format!(
                "AXFR for {zone} ended before the closing SOA record (incomplete transfer)"
            ))),
            _ => Ok(self.records),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use hickory_proto::dnssec::rdata::{DNSSECRData, NSEC};
    use hickory_proto::rr::RData;
    use hickory_proto::rr::rdata::{A, SOA};

    use super::*;
    use crate::dns::connection::tests;
    use crate::dns::name::{parse_absolute, parse_in_zone};

    fn zone() -> Name {
        Name::from_ascii("example.com.").unwrap()
    }

    fn soa_rr() -> ProtoRecord {
        soa_of("example.com.")
    }

    fn soa_of(zone: &str) -> ProtoRecord {
        let name = Name::from_ascii(zone).unwrap();
        let soa = SOA::new(
            Name::from_ascii("ns1.example.com.").unwrap(),
            Name::from_ascii("admin.example.com.").unwrap(),
            1,
            3600,
            900,
            604800,
            3600,
        );
        ProtoRecord::from_rdata(name, 86400, RData::SOA(soa))
    }

    fn a_rr(name: &str, ip: [u8; 4]) -> ProtoRecord {
        ProtoRecord::from_rdata(
            Name::from_ascii(name).unwrap(),
            3600,
            RData::A(A(Ipv4Addr::from(ip))),
        )
    }

    #[test]
    fn asks_for_the_zone_with_edns_and_recursion_desired() {
        let zone = Name::from_ascii("Example.com.").unwrap();
        let request = transfer_request(&zone).to_vec().unwrap();
        let expected = [
            // no ID yet, RD, one question and one additional record
            &b"\0\0\x01\0\0\x01\0\0\0\0\0\x01"[..],
            // Example.com. AXFR IN
            b"\x07Example\x03com\0\0\xfc\0\x01",
            // . OPT, with a payload of 1232 bytes
            b"\0\0\x29\x04\xd0\0\0\0\0\0\0",
        ]
        .concat();
        assert_eq!(request, expected);
    }

    #[tokio::test]
    async fn refuses_a_transfer_with_an_error_in_any_of_its_messages() {
        let zone = ZoneDefinition {
            server: String::new(),
            domain: "example.com".to_string(),
            name: Name::from_ascii("example.com.").unwrap(),
            key_name: String::new(),
            view: None,
            records: Vec::new(),
            keeps: Vec::new(),
        };
        for error in [None, Some(0), Some(1), Some(2)] {
            let records = [soa_rr(), a_rr("a.example.com.", [192, 0, 2, 1]), soa_rr()];
            let messages = records.into_iter().enumerate().map(|(number, record)| {
                let mut message = Message::new();
                message.add_answer(record);
                if error == Some(number) {
                    message.set_response_code(ResponseCode::Refused);
                }
                message
            });
            let server = tests::serve_messages(messages.collect()).await;
            let result = fetch_zone(server, &zone, &*tests::signer()).await;
            match error {
                None => assert_eq!(result.unwrap().len(), 2),
                Some(number) => assert_eq!(
                    result.unwrap_err().to_string(),
                    "DNS error: AXFR for example.com failed: server responded with Query Refused",
                    "message {number}"
                ),
            }
        }
    }

    #[test]
    fn test_single_message_transfer() {
        let zone = zone();
        let mut c = AxfrCollector::new(&zone);
        let done = c.ingest(&[soa_rr(), a_rr("a.example.com.", [192, 0, 2, 1]), soa_rr()]);
        assert!(done);
        let records = c.finish("example.com").unwrap();
        assert_eq!(records.len(), 2); // opening SOA + A, closing SOA excluded
    }

    #[test]
    fn keeps_a_punycode_label_of_an_owner_name() {
        let zone = zone();
        let mut c = AxfrCollector::new(&zone);
        let owner = "sub.xn--bcher-kva.example.com.";
        assert!(c.ingest(&[soa_rr(), a_rr(owner, [192, 0, 2, 1]), soa_rr()]));
        let records = c.finish("example.com").unwrap();
        assert_eq!(records[1].name.to_ascii(), owner);
    }

    #[test]
    fn takes_a_name_as_the_server_has_it_and_equal_to_the_one_of_a_script() {
        let owner = Name::from_labels([&b"WWW"[..], b"0/25", b"a b", b"Example", b"com"]).unwrap();
        let mut message = Message::new();
        let a = RData::A(A(Ipv4Addr::from([192, 0, 2, 1])));
        message.add_answers([
            soa_rr(),
            ProtoRecord::from_rdata(owner.clone(), 3600, a.clone()),
            soa_rr(),
        ]);
        let received = Message::from_vec(&message.to_vec().unwrap()).unwrap();
        let zone = zone();
        let mut c = AxfrCollector::new(&zone);
        assert!(c.ingest(received.answers()));
        let record = c.finish("example.com").unwrap().remove(1);
        assert!(record.name.eq_case(&owner), "{record}");

        let zone = parse_absolute("example.com").unwrap();
        let script = Record {
            name: parse_in_zone("www.0/25.a\\032b", &zone).unwrap(),
            ttl: 3600,
            rtype: RecordType::A,
            rdata: a,
        };
        assert_eq!(record, script);
    }

    #[test]
    fn test_multi_message_transfer() {
        let zone = zone();
        let mut c = AxfrCollector::new(&zone);
        assert!(!c.ingest(&[soa_rr(), a_rr("a.example.com.", [192, 0, 2, 1])]));
        assert!(c.ingest(&[a_rr("b.example.com.", [192, 0, 2, 2]), soa_rr()]));
        let records = c.finish("example.com").unwrap();
        assert_eq!(records.len(), 3);
        assert!(
            records
                .iter()
                .any(|r| r.name.to_ascii() == "b.example.com.")
        );
    }

    #[test]
    fn test_records_after_closing_soa_ignored() {
        let zone = zone();
        let mut c = AxfrCollector::new(&zone);
        assert!(c.ingest(&[
            soa_rr(),
            soa_rr(),
            a_rr("late.example.com.", [192, 0, 2, 3])
        ]));
        let records = c.finish("example.com").unwrap();
        assert_eq!(records.len(), 1); // only the opening SOA
    }

    #[test]
    fn test_incomplete_transfer_rejected() {
        let zone = zone();
        let mut c = AxfrCollector::new(&zone);
        assert!(!c.ingest(&[soa_rr(), a_rr("a.example.com.", [192, 0, 2, 1])]));
        let err = c.finish("example.com").unwrap_err();
        assert!(err.to_string().contains("incomplete"));
    }

    #[test]
    fn refuses_a_transfer_whose_opening_or_closing_soa_record_is_of_another_zone() {
        let zone = zone();
        for other in ["Example.net.", "sub.example.com.", "com."] {
            let a = || a_rr("a.example.com.", [192, 0, 2, 1]);
            for records in [
                [soa_of(other), a(), soa_of(other)],
                [soa_of(other), a(), soa_rr()],
                [soa_rr(), a(), soa_of(other)],
            ] {
                let mut c = AxfrCollector::new(&zone);
                assert!(c.ingest(&records));
                assert_eq!(
                    c.finish("example.com").unwrap_err().to_string(),
                    format!(
                        "DNS error: AXFR for example.com returned the SOA record of {other} \
                         (transfer of another zone)"
                    )
                );
            }
        }
    }

    #[test]
    fn takes_the_soa_records_of_the_zone_in_another_case() {
        let zone = zone();
        let mut c = AxfrCollector::new(&zone);
        assert!(c.ingest(&[soa_of("EXAMPLE.com."), soa_of("example.COM.")]));
        assert_eq!(c.finish("example.com").unwrap().len(), 1);
    }

    #[test]
    fn test_no_soa_rejected() {
        let zone = zone();
        let mut c = AxfrCollector::new(&zone);
        assert!(!c.ingest(&[a_rr("a.example.com.", [192, 0, 2, 1])]));
        let err = c.finish("example.com").unwrap_err();
        assert!(err.to_string().contains("no SOA"));
    }

    #[test]
    fn test_dnssec_records_filtered() {
        let nsec = ProtoRecord::from_rdata(
            Name::from_ascii("a.example.com.").unwrap(),
            3600,
            RData::DNSSEC(DNSSECRData::NSEC(NSEC::new(
                Name::from_ascii("b.example.com.").unwrap(),
                vec![RecordType::A],
            ))),
        );
        let zone = zone();
        let mut c = AxfrCollector::new(&zone);
        assert!(c.ingest(&[soa_rr(), nsec, soa_rr()]));
        let records = c.finish("example.com").unwrap();
        assert_eq!(records.len(), 1); // NSEC filtered, only opening SOA kept
    }
}
