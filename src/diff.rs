use std::collections::HashMap;

use hickory_proto::rr::rdata::SOA;
use hickory_proto::rr::{Name, RData, RecordType};

use crate::dns::record::{Change, KeepRule, Record, is_filtered_type};

/// Compute the changeset needed to go from `current` to `desired` records.
///
/// Records matching `keeps` rules (name + type, or any type) are never deleted.
/// DNSSEC infrastructure records are always skipped.
/// SOA records are compared ignoring the serial number, and one that differs is
/// added with the serial that follows the server's.
pub fn compute_changes(desired: &[Record], current: &[Record], keeps: &[KeepRule]) -> Vec<Change> {
    let mut changes = Vec::new();

    // Handle SOA separately: compare all fields except serial
    if let (Some(desired_soa), Some(current_soa)) = (
        desired.iter().find(|r| r.rtype == RecordType::SOA),
        current.iter().find(|r| r.rtype == RecordType::SOA),
    ) && soa_fields_differ(desired_soa, current_soa)
    {
        let mut updated = desired_soa.clone();
        if let (RData::SOA(desired_data), RData::SOA(current_data)) =
            (&desired_soa.rdata, &current_soa.rdata)
        {
            updated.rdata = RData::SOA(SOA::new(
                desired_data.mname().clone(),
                desired_data.rname().clone(),
                next_serial(current_data.serial()),
                desired_data.refresh(),
                desired_data.retry(),
                desired_data.expire(),
                desired_data.minimum(),
            ));
            updated.ttl = desired_soa.ttl;
        }
        changes.push(Change::Delete(current_soa.clone()));
        changes.push(Change::Add(updated));
    }

    let desired_names = by_name(desired);
    let current_names = by_name(current);

    // Records to delete: in current but not in desired, and not kept
    for record in current {
        if is_filtered_type(record.rtype) || record.rtype == RecordType::SOA {
            continue;
        }
        if is_kept(record, keeps) {
            continue;
        }
        if !has(&desired_names, record) {
            changes.push(Change::Delete(record.clone()));
        }
    }

    // Records to add: in desired but not in current
    for record in desired {
        if record.rtype == RecordType::SOA {
            continue;
        }
        if !has(&current_names, record) {
            changes.push(Change::Add(record.clone()));
        }
    }

    changes
}

/// The records of each name, whatever its case, as the hash of a `Name` leaves
/// it out like the comparison of two.
pub fn by_name(records: &[Record]) -> HashMap<&Name, Vec<&Record>> {
    let mut names: HashMap<_, Vec<_>> = HashMap::new();
    for record in records {
        names.entry(&record.name).or_default().push(record);
    }
    names
}

fn has(names: &HashMap<&Name, Vec<&Record>>, record: &Record) -> bool {
    names
        .get(&record.name)
        .is_some_and(|records| records.contains(&record))
}

/// The serial that follows `serial` in the arithmetic of RFC 1982: a server
/// ignores an SOA record in an update whose serial isn't greater than the
/// zone's (RFC 2136, section 3.4.2.2).
///
/// It is never 0, which some programs take for a serial that isn't set, and
/// which BIND skips too when it raises a serial.
fn next_serial(serial: u32) -> u32 {
    serial.wrapping_add(1).max(1)
}

/// Compare two SOA records ignoring the serial number.
fn soa_fields_differ(desired: &Record, current: &Record) -> bool {
    if let (RData::SOA(d), RData::SOA(c)) = (&desired.rdata, &current.rdata) {
        d.mname() != c.mname()
            || d.rname() != c.rname()
            || d.refresh() != c.refresh()
            || d.retry() != c.retry()
            || d.expire() != c.expire()
            || d.minimum() != c.minimum()
            || desired.ttl != current.ttl
    } else {
        false
    }
}

/// Check if a record matches any keep rule.
pub fn is_kept(record: &Record, keeps: &[KeepRule]) -> bool {
    keeps
        .iter()
        .any(|k| record.name == k.name && (k.rtype.is_any() || record.rtype == k.rtype))
}

#[cfg(test)]
mod tests {
    use super::*;
    use hickory_proto::rr::rdata::{A, MX, NS, TXT};
    use std::net::Ipv4Addr;

    fn a_rec(name: &str, ttl: u32, ip: &str) -> Record {
        let addr: Ipv4Addr = ip.parse().unwrap();
        Record {
            name: Name::from_ascii(name).unwrap(),
            ttl,
            rtype: RecordType::A,
            rdata: RData::A(A(addr)),
        }
    }

    fn soa_rec(name: &str, ttl: u32, serial: u32, minimum: u32) -> Record {
        Record {
            name: Name::from_ascii(name).unwrap(),
            ttl,
            rtype: RecordType::SOA,
            rdata: RData::SOA(SOA::new(
                Name::from_ascii("ns1.example.com.").unwrap(),
                Name::from_ascii("admin.example.com.").unwrap(),
                serial,
                3600,
                900,
                604800,
                minimum,
            )),
        }
    }

    #[test]
    fn test_no_changes() {
        let records = vec![a_rec("www.example.com.", 3600, "192.0.2.1")];
        let changes = compute_changes(&records, &records, &[]);
        assert!(changes.is_empty());
    }

    #[test]
    fn test_add_record() {
        let desired = vec![a_rec("www.example.com.", 3600, "192.0.2.1")];
        let current = vec![];
        let changes = compute_changes(&desired, &current, &[]);
        assert_eq!(changes.len(), 1);
        assert!(changes[0].is_add());
    }

    #[test]
    fn test_delete_record() {
        let desired = vec![];
        let current = vec![a_rec("old.example.com.", 3600, "192.0.2.2")];
        let changes = compute_changes(&desired, &current, &[]);
        assert_eq!(changes.len(), 1);
        assert!(!changes[0].is_add());
    }

    #[test]
    fn test_keep_rule_prevents_deletion() {
        let desired = vec![];
        let current = vec![a_rec("pf.example.com.", 3600, "192.0.2.3")];
        let keeps = vec![KeepRule {
            name: Name::from_ascii("pf.example.com.").unwrap(),
            rtype: RecordType::A,
        }];
        let changes = compute_changes(&desired, &current, &keeps);
        assert!(changes.is_empty());
    }

    fn rec(name: &str, rdata: RData) -> Record {
        Record {
            name: Name::from_ascii(name).unwrap(),
            ttl: 3600,
            rtype: rdata.record_type(),
            rdata,
        }
    }

    fn ns_rec(name: &str, target: &str) -> Record {
        rec(name, RData::NS(NS(Name::from_ascii(target).unwrap())))
    }

    fn keep(name: &str, rtype: RecordType) -> KeepRule {
        KeepRule {
            name: Name::from_ascii(name).unwrap(),
            rtype,
        }
    }

    /// An A, a TXT and an MX record of `name`.
    fn three_types(name: &str) -> Vec<Record> {
        let mail = Name::from_ascii("mail.example.com.").unwrap();
        vec![
            a_rec(name, 3600, "192.0.2.1"),
            rec(name, RData::TXT(TXT::new(vec!["text".to_string()]))),
            rec(name, RData::MX(MX::new(10, mail))),
        ]
    }

    /// The changes as they are displayed, with `-` or `+` before each record.
    fn shown(desired: &[Record], current: &[Record], keeps: &[KeepRule]) -> Vec<String> {
        compute_changes(desired, current, keeps)
            .iter()
            .map(|change| match change {
                Change::Add(record) => format!("+ {record}"),
                Change::Delete(record) => format!("- {record}"),
            })
            .collect()
    }

    #[test]
    fn keeps_every_type_of_a_name_and_no_other_name() {
        let mut current = three_types("lab.example.com.");
        assert_eq!(shown(&[], &current, &[]).len(), 3);
        current.push(a_rec("web.lab.example.com.", 3600, "192.0.2.2"));
        current.push(a_rec("example.com.", 3600, "192.0.2.3"));
        assert_eq!(
            shown(&[], &current, &[keep("lab.example.com.", RecordType::ANY)]),
            [
                "- web.lab.example.com. 3600 IN A 192.0.2.2",
                "- example.com. 3600 IN A 192.0.2.3",
            ]
        );
    }

    #[test]
    fn finds_no_change_in_the_case_of_a_name() {
        let desired = [
            a_rec("www.example.com.", 3600, "192.0.2.1"),
            ns_rec("lab.example.com.", "ns1.example.net."),
            soa_rec("example.com.", 3600, 0, 3600),
        ];
        let current = [
            a_rec("WWW.Example.com.", 3600, "192.0.2.1"),
            ns_rec("lab.EXAMPLE.com.", "NS1.example.NET."),
            soa_rec("Example.com.", 3600, 7, 3600),
        ];
        let none: [String; 0] = [];
        assert_eq!(shown(&desired, &current, &[]), none);
        assert_eq!(shown(&current, &desired, &[]), none);
    }

    #[test]
    fn shows_a_deletion_in_the_case_of_the_server_and_an_addition_in_the_scripts() {
        assert_eq!(
            shown(
                &[a_rec("www.example.com.", 3600, "192.0.2.2")],
                &[a_rec("WWW.example.com.", 3600, "192.0.2.1")],
                &[],
            ),
            [
                "- WWW.example.com. 3600 IN A 192.0.2.1",
                "+ www.example.com. 3600 IN A 192.0.2.2",
            ]
        );
    }

    #[test]
    fn keeps_a_name_in_another_case_than_the_rules() {
        let current = three_types("Lab.example.com.");
        let keeps = [keep("lab.EXAMPLE.com.", RecordType::ANY)];
        assert!(shown(&[], &current, &keeps).is_empty());
    }

    #[test]
    fn adds_the_records_of_the_script_to_a_name_that_keeps_every_type() {
        let current = three_types("lab.example.com.");
        let desired = [
            current[1].clone(),
            a_rec("lab.example.com.", 3600, "192.0.2.4"),
        ];
        assert_eq!(
            shown(
                &desired,
                &current,
                &[keep("lab.example.com.", RecordType::ANY)]
            ),
            ["+ lab.example.com. 3600 IN A 192.0.2.4"]
        );
    }

    #[test]
    fn keeps_every_type_of_a_name_that_has_a_rule_for_one_type_too() {
        let current = three_types("lab.example.com.");
        let one = keep("lab.example.com.", RecordType::TXT);
        let every = keep("lab.example.com.", RecordType::ANY);
        assert_eq!(shown(&[], &current, std::slice::from_ref(&one)).len(), 2);
        assert!(shown(&[], &current, &[one.clone(), every.clone()]).is_empty());
        assert!(shown(&[], &current, &[every, one]).is_empty());
    }

    #[test]
    fn keeps_the_name_servers_of_the_zone_with_every_type_and_still_changes_its_soa() {
        let keeps = [keep("example.com.", RecordType::ANY)];
        let current = [
            soa_rec("example.com.", 3600, 7, 3600),
            ns_rec("example.com.", "ns1.example.net."),
            ns_rec("lab.example.com.", "ns1.example.net."),
        ];
        let deletion = "- lab.example.com. 3600 IN NS ns1.example.net.";
        assert_eq!(shown(&[], &current, &keeps), [deletion]);

        let desired = [
            soa_rec("example.com.", 3600, 0, 7200),
            ns_rec("example.com.", "ns2.example.net."),
        ];
        let soa = "example.com. 3600 IN SOA ns1.example.com. admin.example.com.";
        assert_eq!(
            shown(&desired, &current, &keeps),
            [
                &format!("- {soa} 7 3600 900 604800 3600"),
                &format!("+ {soa} 8 3600 900 604800 7200"),
                deletion,
                "+ example.com. 3600 IN NS ns2.example.net.",
            ]
        );
    }

    #[test]
    fn leaves_a_record_of_dnssec_alone_with_and_without_a_rule_for_its_name() {
        let signature = Record {
            rtype: RecordType::RRSIG,
            ..a_rec("lab.example.com.", 3600, "192.0.2.1")
        };
        let mut current = three_types("lab.example.com.");
        current.push(signature.clone());
        for rtype in [RecordType::ANY, RecordType::RRSIG] {
            let keeps = [keep("lab.example.com.", rtype)];
            let changes = shown(&[], std::slice::from_ref(&signature), &keeps);
            assert!(changes.is_empty(), "{rtype}: {changes:?}");
        }
        assert!(shown(&[], &current, &[keep("lab.example.com.", RecordType::ANY)]).is_empty());
        assert_eq!(shown(&[], &current, &[]).len(), 3);
    }

    #[test]
    fn test_ttl_change_causes_update() {
        let desired = vec![a_rec("www.example.com.", 7200, "192.0.2.1")];
        let current = vec![a_rec("www.example.com.", 3600, "192.0.2.1")];
        let changes = compute_changes(&desired, &current, &[]);
        assert_eq!(changes.len(), 2);
    }

    #[test]
    fn test_txt_comparison() {
        let desired = vec![Record {
            name: Name::from_ascii("example.com.").unwrap(),
            ttl: 3600,
            rtype: RecordType::TXT,
            rdata: RData::TXT(TXT::new(vec!["v=spf1 mx ~all".to_string()])),
        }];
        let current = desired.clone();
        let changes = compute_changes(&desired, &current, &[]);
        assert!(changes.is_empty());
    }

    #[test]
    fn test_txt_multi_string_comparison() {
        let desired = vec![Record {
            name: Name::from_ascii("example.com.").unwrap(),
            ttl: 3600,
            rtype: RecordType::TXT,
            rdata: RData::TXT(TXT::new(vec!["part1".to_string(), "part2".to_string()])),
        }];
        let current = desired.clone();
        let changes = compute_changes(&desired, &current, &[]);
        assert!(changes.is_empty());
    }

    #[test]
    fn test_soa_serial_ignored() {
        let desired = vec![soa_rec("example.com.", 86400, 0, 3600)];
        let current = vec![soa_rec("example.com.", 86400, 12345, 3600)];
        let changes = compute_changes(&desired, &current, &[]);
        assert!(changes.is_empty());
    }

    #[test]
    fn test_soa_field_change_detected() {
        let desired = vec![soa_rec("example.com.", 86400, 0, 7200)];
        let current = vec![soa_rec("example.com.", 86400, 12345, 3600)];
        let changes = compute_changes(&desired, &current, &[]);
        assert_eq!(soa_change(&changes), (12345, 12346));
        let Change::Add(added) = &changes[1] else {
            panic!("expected an addition");
        };
        assert_eq!(added.rdata.as_soa().unwrap().minimum(), 7200);
    }

    /// The serial of the SOA record that `changes` deletes, and of the one
    /// that they add, when they do nothing else.
    fn soa_change(changes: &[Change]) -> (u32, u32) {
        let [Change::Delete(old), Change::Add(new)] = changes else {
            panic!("expected one deletion and one addition: {changes:?}");
        };
        let serial = |record: &Record| record.rdata.as_soa().unwrap().serial();
        (serial(old), serial(new))
    }

    #[test]
    fn sends_a_changed_soa_with_the_serial_after_the_servers() {
        let desired = vec![soa_rec("example.com.", 86400, 0, 7200)];
        for (serial, next) in [(1, 2), (2026122201, 2026122202), (u32::MAX, 1)] {
            let current = vec![soa_rec("example.com.", 86400, serial, 3600)];
            let changes = compute_changes(&desired, &current, &[]);
            assert_eq!(soa_change(&changes), (serial, next));
        }
    }

    #[test]
    fn sends_no_soa_with_a_change_to_another_record() {
        let desired = vec![
            soa_rec("example.com.", 86400, 0, 3600),
            a_rec("www.example.com.", 3600, "192.0.2.1"),
        ];
        let current = vec![soa_rec("example.com.", 86400, 12345, 3600)];
        let changes = compute_changes(&desired, &current, &[]);
        assert_eq!(changes.len(), 1);
        assert!(matches!(&changes[0], Change::Add(record) if record.rtype == RecordType::A));
    }

    #[test]
    fn raises_the_serial_past_every_value_and_never_to_zero() {
        // The definition of "greater than" in RFC 1982, section 3.2.
        let greater = |a: u32, b: u32| a != b && a.wrapping_sub(b) < 1 << 31;
        for serial in [0, 1, i32::MAX as u32, 1 << 31, u32::MAX - 1, u32::MAX] {
            let next = next_serial(serial);
            assert!(greater(next, serial), "{next} isn't after {serial}");
            assert_ne!(next, 0, "after {serial}");
        }
        assert_eq!(next_serial(0), 1);
        assert_eq!(next_serial(i32::MAX as u32), 1 << 31);
        assert_eq!(next_serial(u32::MAX - 1), u32::MAX);
        assert_eq!(next_serial(u32::MAX), 1);
    }

    #[test]
    fn test_soa_ttl_change_detected() {
        let desired = vec![soa_rec("example.com.", 43200, 0, 3600)];
        let current = vec![soa_rec("example.com.", 86400, 100, 3600)];
        let changes = compute_changes(&desired, &current, &[]);
        assert_eq!(changes.len(), 2);
    }
}
