use hickory_proto::rr::rdata::SOA;
use hickory_proto::rr::{RData, RecordType};

use crate::dns::record::{Change, KeepRule, Record, is_filtered_type};

/// Compute the changeset needed to go from `current` to `desired` records.
///
/// Records matching `keeps` rules (name + type) are never deleted.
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

    // Records to delete: in current but not in desired, and not kept
    for record in current {
        if is_filtered_type(record.rtype) || record.rtype == RecordType::SOA {
            continue;
        }
        if is_kept(record, keeps) {
            continue;
        }
        if !desired.contains(record) {
            changes.push(Change::Delete(record.clone()));
        }
    }

    // Records to add: in desired but not in current
    for record in desired {
        if record.rtype == RecordType::SOA {
            continue;
        }
        if !current.contains(record) {
            changes.push(Change::Add(record.clone()));
        }
    }

    changes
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
fn is_kept(record: &Record, keeps: &[KeepRule]) -> bool {
    keeps
        .iter()
        .any(|k| record.name.eq_ignore_ascii_case(&k.name) && record.rtype == k.rtype)
}

#[cfg(test)]
mod tests {
    use super::*;
    use hickory_proto::rr::Name;
    use hickory_proto::rr::rdata::{A, TXT};
    use std::net::Ipv4Addr;

    fn a_rec(name: &str, ttl: u32, ip: &str) -> Record {
        let addr: Ipv4Addr = ip.parse().unwrap();
        Record {
            name: name.to_string(),
            ttl,
            rtype: RecordType::A,
            rdata: RData::A(A(addr)),
        }
    }

    fn soa_rec(name: &str, ttl: u32, serial: u32, minimum: u32) -> Record {
        Record {
            name: name.to_string(),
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
            name: "pf.example.com.".to_string(),
            rtype: RecordType::A,
        }];
        let changes = compute_changes(&desired, &current, &keeps);
        assert!(changes.is_empty());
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
            name: "example.com.".to_string(),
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
            name: "example.com.".to_string(),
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
