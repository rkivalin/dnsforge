use std::fmt;

use hickory_proto::rr::rdata::{ANAME, CNAME, HTTPS, NS, PTR, SVCB};
use hickory_proto::rr::{Name, RData, RecordType};

use crate::dns::name;

/// A normalized DNS record for comparison and display.
///
/// Uses hickory's `RData` directly to avoid lossy string round-tripping. Two
/// records are equal without regard to case in their names and in the names in
/// their data, as in the DNS.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Record {
    /// Absolute name, with the case that the script or the server gives it
    pub name: Name,
    /// TTL in seconds
    pub ttl: u32,
    /// Record type
    pub rtype: RecordType,
    /// Record data (structured, not string)
    pub rdata: RData,
}

impl fmt::Display for Record {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{} {} IN {} {}",
            name::show(&self.name),
            self.ttl,
            self.rtype,
            format_rdata(&self.rdata)
        )
    }
}

/// Format RData for human-readable display.
///
/// TXT records need special handling: hickory's Display concatenates all strings
/// without quotes, but we want `"string1" "string2"` format.
///
/// Names are shown as the name of a record is, where hickory's Display decodes
/// punycode.
pub fn format_rdata(rdata: &RData) -> String {
    match rdata {
        RData::TXT(txt) => txt
            .iter()
            .map(|s| format!("\"{}\"", String::from_utf8_lossy(s)))
            .collect::<Vec<_>>()
            .join(" "),
        RData::CNAME(CNAME(name))
        | RData::NS(NS(name))
        | RData::PTR(PTR(name))
        | RData::ANAME(ANAME(name)) => name::show(name),
        RData::MX(mx) => format!("{} {}", mx.preference(), name::show(mx.exchange())),
        RData::SRV(srv) => format!(
            "{} {} {} {}",
            srv.priority(),
            srv.weight(),
            srv.port(),
            name::show(srv.target())
        ),
        RData::SOA(soa) => format!(
            "{} {} {} {} {} {} {}",
            name::show(soa.mname()),
            name::show(soa.rname()),
            soa.serial(),
            soa.refresh(),
            soa.retry(),
            soa.expire(),
            soa.minimum()
        ),
        RData::NAPTR(naptr) => format!(
            "{} {} \"{}\" \"{}\" \"{}\" {}",
            naptr.order(),
            naptr.preference(),
            String::from_utf8_lossy(naptr.flags()),
            String::from_utf8_lossy(naptr.services()),
            String::from_utf8_lossy(naptr.regexp()),
            name::show(naptr.replacement())
        ),
        RData::SVCB(svcb) | RData::HTTPS(HTTPS(svcb)) => format_svcb(svcb),
        other => other.to_string(),
    }
}

fn format_svcb(svcb: &SVCB) -> String {
    let mut text = format!("{} {}", svcb.svc_priority(), name::show(svcb.target_name()));
    for (key, value) in svcb.svc_params() {
        text.push_str(&format!(" {key}={value}"));
    }
    text
}

/// Rule to keep externally managed records (don't delete them).
#[derive(Debug, Clone)]
pub struct KeepRule {
    /// Absolute name
    pub name: Name,
    /// Record type, or `ANY` for every type
    pub rtype: RecordType,
}

/// A change to apply to a DNS zone.
#[derive(Debug, Clone)]
pub enum Change {
    Add(Record),
    Delete(Record),
}

impl Change {
    /// The record that is added or deleted.
    pub fn record(&self) -> &Record {
        let (Change::Add(record) | Change::Delete(record)) = self;
        record
    }

    pub fn is_add(&self) -> bool {
        matches!(self, Change::Add(_))
    }
}

/// Information about a zone collected from script evaluation.
#[derive(Debug, Clone)]
pub struct ZoneDefinition {
    /// DNS server address
    pub server: String,
    /// Zone domain as the script writes it (e.g. "example.com"), for output and
    /// for selecting the zone
    pub domain: String,
    /// The same domain as an absolute name
    pub name: Name,
    /// TSIG key name (references keystore)
    pub key_name: String,
    /// Optional view name (for split-horizon DNS)
    pub view: Option<String>,
    /// Desired records
    pub records: Vec<Record>,
    /// Rules for records to keep as-is
    pub keeps: Vec<KeepRule>,
}

impl ZoneDefinition {
    /// Display label for this zone (used in output headers).
    pub fn label(&self) -> String {
        match &self.view {
            Some(view) => format!("{}/{}", self.domain, view),
            None => self.domain.clone(),
        }
    }
}

/// Record types that should be filtered from AXFR results (DNSSEC infrastructure).
const FILTERED_TYPES: &[RecordType] = &[
    RecordType::RRSIG,
    RecordType::NSEC,
    RecordType::NSEC3,
    RecordType::NSEC3PARAM,
    RecordType::DNSKEY,
    RecordType::CDS,
    RecordType::CDNSKEY,
];

/// Check if a record type should be filtered from AXFR results.
pub fn is_filtered_type(rtype: RecordType) -> bool {
    FILTERED_TYPES.contains(&rtype) || matches!(rtype, RecordType::Unknown(..))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shows_the_names_in_the_data_of_a_record_in_ascii() {
        use hickory_proto::rr::rdata::svcb::{Alpn, SvcParamKey, SvcParamValue};
        use hickory_proto::rr::rdata::{MX, NAPTR, SOA, SRV};

        let data = |name: &Name| {
            let svcb = SVCB::new(
                1,
                name.clone(),
                vec![(
                    SvcParamKey::Alpn,
                    SvcParamValue::Alpn(Alpn(vec!["h2".to_string()])),
                )],
            );
            [
                RData::CNAME(CNAME(name.clone())),
                RData::NS(NS(name.clone())),
                RData::PTR(PTR(name.clone())),
                RData::ANAME(ANAME(name.clone())),
                RData::MX(MX::new(10, name.clone())),
                RData::SRV(SRV::new(1, 2, 3, name.clone())),
                RData::SOA(SOA::new(name.clone(), name.clone(), 1, 2, 3, 4, 5)),
                RData::NAPTR(NAPTR::new(
                    1,
                    2,
                    b"S".to_vec().into(),
                    b"SIP".to_vec().into(),
                    Box::default(),
                    name.clone(),
                )),
                RData::SVCB(svcb.clone()),
                RData::HTTPS(HTTPS(svcb)),
            ]
        };
        let plain = "host.example.net.";
        let punycode = "xn--bcher-kva.example.net.";
        for (plain_data, data) in data(&Name::from_ascii(plain).unwrap())
            .iter()
            .zip(data(&Name::from_ascii(punycode).unwrap()))
        {
            let expected = plain_data.to_string();
            assert_eq!(format_rdata(plain_data), expected);
            assert_eq!(format_rdata(&data), expected.replace(plain, punycode));
        }

        let odd = Name::from_labels([&b"0/25"[..], b"a.b c", b"Example"]).unwrap();
        let shown = "0/25.a\\.b\\032c.Example.";
        for (plain_data, data) in data(&Name::from_ascii(plain).unwrap())
            .iter()
            .zip(data(&odd))
        {
            let expected = plain_data.to_string().replace(plain, shown);
            assert_eq!(format_rdata(&data), expected);
        }
    }

    #[test]
    fn test_format_rdata_txt_single() {
        use hickory_proto::rr::rdata::TXT;
        let txt = RData::TXT(TXT::new(vec!["v=spf1 mx ~all".to_string()]));
        assert_eq!(format_rdata(&txt), r#""v=spf1 mx ~all""#);
    }

    #[test]
    fn test_format_rdata_txt_multi() {
        use hickory_proto::rr::rdata::TXT;
        let txt = RData::TXT(TXT::new(vec![
            "v=DKIM1; k=rsa; ".to_string(),
            "p=MII...".to_string(),
        ]));
        assert_eq!(format_rdata(&txt), r#""v=DKIM1; k=rsa; " "p=MII...""#);
    }
}
