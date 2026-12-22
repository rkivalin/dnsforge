use std::future::poll_fn;
use std::net::SocketAddr;
use std::pin::pin;
use std::sync::Arc;
use std::time::Duration;

use futures_core::Stream;
use hickory_client::client::Client;
use hickory_proto::op::{MessageFinalizer, Query, ResponseCode};
use hickory_proto::rr::Record as ProtoRecord;
use hickory_proto::rr::{DNSClass, RecordType};
use hickory_proto::tcp::TcpClientStream;
use hickory_proto::xfer::{DnsHandle, DnsRequestOptions};

use crate::dns::record::{Record, ZoneDefinition, is_filtered_type};
use crate::error::{Error, Result};

/// Perform an AXFR zone transfer and return all records (filtered of DNSSEC types).
pub async fn fetch_zone(
    server_addr: SocketAddr,
    zone: &ZoneDefinition,
    signer: Arc<dyn MessageFinalizer>,
) -> Result<Vec<Record>> {
    let timeout = Duration::from_secs(30);

    let (stream, sender) = TcpClientStream::new::<hickory_proto::runtime::TokioRuntimeProvider>(
        server_addr,
        None,
        Some(timeout),
        Default::default(),
    );

    let (client, bg) = Client::with_timeout(stream, sender, timeout, Some(signer))
        .await
        .map_err(|e| Error::Dns(format!("AXFR connection to {server_addr} failed: {e}")))?;

    let bg_handle = tokio::spawn(async move {
        let _ = bg.await;
    });

    let domain = &zone.domain;

    // A large zone arrives as multiple response messages, so consume the
    // response stream instead of client.query(), which returns only the first.
    let mut query = Query::query(zone.name.clone(), RecordType::AXFR);
    query.set_query_class(DNSClass::IN);
    let mut options = DnsRequestOptions::default();
    options.use_edns = client.is_using_edns();

    let mut responses = pin!(client.lookup(query, options));
    let mut collector = AxfrCollector::new();
    let mut messages = 0usize;

    while let Some(response) = poll_fn(|cx| responses.as_mut().poll_next(cx)).await {
        let response =
            response.map_err(|e| Error::Dns(format!("AXFR query for {domain} failed: {e}")))?;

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

    bg_handle.abort();

    collector.finish(domain)
}

/// Accumulates AXFR answer records across response messages.
///
/// A transfer starts with the zone's SOA record and ends with a repetition of
/// it; the closing SOA is not included in the collected records.
struct AxfrCollector {
    records: Vec<Record>,
    soa_count: usize,
}

impl AxfrCollector {
    fn new() -> Self {
        Self {
            records: Vec::new(),
            soa_count: 0,
        }
    }

    /// Ingest the answer section of one response message.
    /// Returns true once the closing SOA is seen (transfer complete).
    fn ingest(&mut self, answers: &[ProtoRecord]) -> bool {
        for rr in answers {
            let rtype = rr.record_type();

            if rtype == RecordType::SOA {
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
    use hickory_proto::op::Message;
    use hickory_proto::rr::rdata::{A, SOA};
    use hickory_proto::rr::{Name, RData};

    use super::*;
    use crate::dns::name::{parse_absolute, parse_in_zone};

    fn soa_rr() -> ProtoRecord {
        let name = Name::from_ascii("example.com.").unwrap();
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
    fn test_single_message_transfer() {
        let mut c = AxfrCollector::new();
        let done = c.ingest(&[soa_rr(), a_rr("a.example.com.", [192, 0, 2, 1]), soa_rr()]);
        assert!(done);
        let records = c.finish("example.com").unwrap();
        assert_eq!(records.len(), 2); // opening SOA + A, closing SOA excluded
    }

    #[test]
    fn keeps_a_punycode_label_of_an_owner_name() {
        let mut c = AxfrCollector::new();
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
        let mut c = AxfrCollector::new();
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
        let mut c = AxfrCollector::new();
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
        let mut c = AxfrCollector::new();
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
        let mut c = AxfrCollector::new();
        assert!(!c.ingest(&[soa_rr(), a_rr("a.example.com.", [192, 0, 2, 1])]));
        let err = c.finish("example.com").unwrap_err();
        assert!(err.to_string().contains("incomplete"));
    }

    #[test]
    fn test_no_soa_rejected() {
        let mut c = AxfrCollector::new();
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
        let mut c = AxfrCollector::new();
        assert!(c.ingest(&[soa_rr(), nsec, soa_rr()]));
        let records = c.finish("example.com").unwrap();
        assert_eq!(records.len(), 1); // NSEC filtered, only opening SOA kept
    }
}
