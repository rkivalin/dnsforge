use std::fmt;

use hickory_proto::rr::rdata::caa::{CAA, Value};
use hickory_proto::rr::rdata::{ANAME, CNAME, HTTPS, NS, PTR, SVCB};
use hickory_proto::rr::{Name, RData, RecordType};

use crate::dns::name;

/// A normalized DNS record for comparison and display.
///
/// Uses hickory's `RData` directly to avoid lossy string round-tripping. Two
/// records are equal without regard to case in their names and in the names in
/// their data, as in the DNS, and in the domain of a CAA record's issuer.
#[derive(Debug, Clone, Eq)]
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

impl Record {
    /// Whether two records have the same data, by the rules of [`Record`].
    pub fn has_data_of(&self, other: &Self) -> bool {
        match (&self.rdata, &other.rdata) {
            (RData::CAA(data), RData::CAA(other)) => caseless(data) == caseless(other),
            (data, other) => data == other,
        }
    }
}

impl PartialEq for Record {
    fn eq(&self, other: &Self) -> bool {
        self.name == other.name
            && self.ttl == other.ttl
            && self.rtype == other.rtype
            && self.has_data_of(other)
    }
}

/// A CAA record to compare with another one: the domain that an `issue` or an
/// `issuewild` has before its parameters is in lower case.
fn caseless(caa: &CAA) -> CAA {
    let mut caa = caa.clone();
    if caa.tag().is_issue() || caa.tag().is_issuewild() {
        let mut value = caa.raw_value().to_vec();
        let end = value.iter().position(|&byte| byte == b';');
        let end = end.unwrap_or(value.len());
        value[..end].make_ascii_lowercase();
        caa.set_value(Value::Unknown(value));
    }
    caa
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

    /// A CAA record as a server sends it, with the flags, the tag and the value.
    fn caa(flags: u8, tag: &str, value: &str) -> Record {
        use hickory_proto::serialize::binary::{BinDecoder, Restrict};

        let length = u8::try_from(tag.len()).unwrap();
        let bytes = [&[flags, length], tag.as_bytes(), value.as_bytes()].concat();
        let length = Restrict::new(u16::try_from(bytes.len()).unwrap());
        let rdata = RData::read(&mut BinDecoder::new(&bytes), RecordType::CAA, length).unwrap();
        Record {
            name: Name::from_ascii("example.com.").unwrap(),
            ttl: 3600,
            rtype: RecordType::CAA,
            rdata,
        }
    }

    #[test]
    fn compares_the_issuer_of_a_caa_record_without_its_case_and_nothing_else_of_it() {
        for tag in ["issue", "issuewild"] {
            for (value, other) in [
                ("CA.Example.net", "ca.example.net"),
                ("CA.Example.net; Account=Ab", "ca.example.NET; Account=Ab"),
                // hickory can't read these.
                ("CA.Example.net ; a=b", "ca.example.net ; a=b"),
                ("CA%.Example.net", "ca%.example.net"),
            ] {
                assert_eq!(caa(0, tag, value), caa(0, tag, other), "{tag}");
            }
            for (value, other) in [
                ("ca.example.net", "ca2.example.net"),
                ("ca.example.net", "ca.example.net."),
                ("ca.example.net", "ca.example.net;"),
                ("ca.example.net; a=b", "ca.example.net;a=b"),
                ("ca.example.net; account=ab", "ca.example.net; Account=ab"),
                ("ca.example.net; account=ab", "ca.example.net; account=Ab"),
                ("ca.example.net; a=b; c=d", "ca.example.net; a=b; c=D"),
                (";", "; a=b"),
            ] {
                assert_ne!(caa(0, tag, value), caa(0, tag, other), "{tag}");
            }
        }
        let record = caa(0, "issue", "ca.example.net");
        for other in [
            caa(128, "issue", "ca.example.net"),
            caa(1, "issue", "ca.example.net"),
            caa(0, "issuewild", "ca.example.net"),
            caa(0, "ISSUE", "ca.example.net"),
            Record {
                ttl: 60,
                ..record.clone()
            },
        ] {
            assert_ne!(record, other);
        }
        for (tag, value, other) in [
            (
                "iodef",
                "https://example.com/Caa",
                "https://example.com/caa",
            ),
            ("contactemail", "A@example.com", "a@example.com"),
        ] {
            assert_eq!(caa(0, tag, value), caa(0, tag, value));
            assert_ne!(caa(0, tag, value), caa(0, tag, other));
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
