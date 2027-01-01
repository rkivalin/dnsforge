use std::cmp::Reverse;
use std::collections::{BinaryHeap, HashMap, HashSet};
use std::net::SocketAddr;

use hickory_proto::op::{
    Message, MessageFinalizer, MessageType, OpCode, Query, ResponseCode, UpdateMessage,
};
use hickory_proto::rr::{DNSClass, Name, RData, Record, RecordType};

use crate::diff::by_name;
use crate::dns::connection::{self, Connection, ConnectionError};
use crate::dns::name;
use crate::dns::record::{self, Change, ZoneDefinition};
use crate::error::{Error, Result};

/// Splits the changes of a zone over as few updates as hold them, in the order
/// in which they are to be sent: one that has the changes as they are, where
/// they fit in it, and none without changes. `current` has the records that the
/// server has.
///
/// Otherwise the changes of one name share an update, those of the SOA record
/// come first, and the names that only gain records go before those that also
/// lose some, and these before those that only lose them. A server that checks
/// the zone after each update, as BIND does, finds an address for the host of
/// each MX record that it adds and for each name server of the zone.
pub fn plan_updates(
    zone: &ZoneDefinition,
    current: &[record::Record],
    changes: &[Change],
    signer: &dyn MessageFinalizer,
) -> Result<Vec<Vec<Change>>> {
    split(zone, current, changes, |changes| {
        fits(&zone.name, changes, signer)
    })
}

/// Does what [`plan_updates`] says, where `fits` tells what one update holds.
fn split(
    zone: &ZoneDefinition,
    current: &[record::Record],
    changes: &[Change],
    fits: impl Fn(&[Change]) -> Result<bool>,
) -> Result<Vec<Vec<Change>>> {
    if changes.is_empty() {
        return Ok(Vec::new());
    }
    if fits(changes)? {
        return Ok(vec![changes.to_vec()]);
    }

    let units = units(&zone.name, changes);
    let needs = needs(&zone.name, current, changes, &units);
    let units = in_order(units, &needs);
    let mut updates = Vec::new();
    let mut rest = &units[..];
    while let Some(first) = rest.first() {
        let update_of = |count: usize| -> Vec<Change> {
            let changes = rest[..count].iter().flat_map(|unit| &unit.changes);
            changes.copied().cloned().collect()
        };
        // Names are compressed, so the lengths of the units don't add up.
        let count = largest(rest.len(), |count| fits(&update_of(count)))?;
        if count == 0 {
            return Err(too_long(zone, first));
        }
        updates.push(update_of(count));
        rest = &rest[count..];
    }
    Ok(updates)
}

/// Whether the changes fit in one update with its signature.
fn fits(zone: &Name, changes: &[Change], signer: &dyn MessageFinalizer) -> Result<bool> {
    match connection::encode(&mut update_message(zone, changes), signer) {
        Ok(_) => Ok(true),
        Err(ConnectionError::TooLong) => Ok(false),
        Err(e) => Err(failed(e)),
    }
}

/// The largest number up to `most` that `holds`, where every smaller one does
/// too, or 0.
fn largest(most: usize, mut holds: impl FnMut(usize) -> Result<bool>) -> Result<usize> {
    let (mut least, mut most) = (0, most);
    while least < most {
        let middle = least + (most - least).div_ceil(2);
        if holds(middle)? {
            least = middle;
        } else {
            most = middle - 1;
        }
    }
    Ok(least)
}

fn failed(error: ConnectionError) -> Error {
    Error::Dns(format!("DNS update failed: {error}"))
}

fn too_long(zone: &ZoneDefinition, unit: &Unit) -> Error {
    let name = name::show(unit.names[0]);
    let zone = zone.label();
    let (names, never_split) = match unit.names.len() - 1 {
        0 => (name, "the changes of one name are never split"),
        more => (
            format!(
                "{name} and {more} more name{}",
                if more == 1 { "" } else { "s" }
            ),
            "these names are never split, as their MX or NS records name each other",
        ),
    };
    Error::Dns(format!(
        "the changes of {names} in {zone} don't fit in one update, which has at most 65535 bytes, \
         and {never_split}; none was applied, so apply them in parts"
    ))
}

/// Changes that go in one update: those of the SOA record, those of one other
/// name, or those of several names that need each other.
struct Unit<'a> {
    names: Vec<&'a Name>,
    changes: Vec<&'a Change>,
}

/// The units of the changes: the one of the SOA record, which only the first
/// update can have, as each update raises the serial and a server ignores an
/// SOA record whose serial isn't greater, then the names that only gain
/// records, those that gain and lose some, and those that only lose them.
fn units<'a>(zone: &'a Name, changes: &'a [Change]) -> Vec<Unit<'a>> {
    let mut soa = Vec::new();
    let mut units: Vec<Unit> = Vec::new();
    let mut unit_of = HashMap::new();
    for change in changes {
        let record = change.record();
        if record.rtype == RecordType::SOA {
            soa.push(change);
            continue;
        }
        let unit = *unit_of.entry(&record.name).or_insert_with(|| {
            units.push(Unit {
                names: vec![&record.name],
                changes: Vec::new(),
            });
            units.len() - 1
        });
        units[unit].changes.push(change);
    }
    units.sort_by_key(|unit| {
        let additions = unit.changes.iter().filter(|change| change.is_add());
        let additions = additions.count();
        (additions < unit.changes.len(), additions == 0)
    });
    if !soa.is_empty() {
        units.insert(
            0,
            Unit {
                names: vec![zone],
                changes: soa,
            },
        );
    }
    units
}

/// Moves each unit after those that it needs, and otherwise leaves them in
/// their order. Units that need each other become one, in the place of the
/// first of them. `needs` has a pair for each need: the unit and the one that it
/// needs, by their places in `units`.
fn in_order<'a>(units: Vec<Unit<'a>>, needs: &[(usize, usize)]) -> Vec<Unit<'a>> {
    let groups = groups(units.len(), needs);
    let mut needs_left = vec![0usize; units.len()];
    let mut needed_by = vec![Vec::new(); units.len()];
    for &(unit, needed) in needs {
        let (unit, needed) = (groups[unit], groups[needed]);
        if unit != needed {
            needs_left[unit] += 1;
            needed_by[needed].push(unit);
        }
    }

    let mut units: Vec<_> = units.into_iter().map(Some).collect();
    for place in 0..units.len() {
        if groups[place] != place
            && let Some(unit) = units[place].take()
            && let Some(first) = &mut units[groups[place]]
        {
            first.names.extend(unit.names);
            first.changes.extend(unit.changes);
        }
    }

    let mut free: BinaryHeap<_> = (0..units.len())
        .filter(|&unit| needs_left[unit] == 0)
        .map(Reverse)
        .collect();
    let mut placed = Vec::new();
    while let Some(Reverse(unit)) = free.pop() {
        placed.extend(units[unit].take());
        for &next in &needed_by[unit] {
            needs_left[next] -= 1;
            if needs_left[next] == 0 {
                free.push(Reverse(next));
            }
        }
    }
    placed
}

/// The group of each of `count` units: the place of the first of those that it
/// needs and that need it, directly or through others, itself included.
///
/// This is Kosaraju's algorithm for the strongly connected components, with a
/// stack of its own, as a chain of needs can be as long as the zone.
fn groups(count: usize, needs: &[(usize, usize)]) -> Vec<usize> {
    let mut needed = vec![Vec::new(); count];
    let mut needed_by = vec![Vec::new(); count];
    for &(unit, other) in needs {
        needed[unit].push(other);
        needed_by[other].push(unit);
    }

    let mut finished = Vec::new();
    let mut seen = vec![false; count];
    for start in 0..count {
        if seen[start] {
            continue;
        }
        seen[start] = true;
        let mut path = vec![(start, needed[start].iter())];
        while let Some((unit, others)) = path.last_mut() {
            match others.next() {
                Some(&other) if seen[other] => {}
                Some(&other) => {
                    seen[other] = true;
                    path.push((other, needed[other].iter()));
                }
                None => {
                    finished.push(*unit);
                    path.pop();
                }
            }
        }
    }

    let mut groups = vec![None; count];
    for &start in finished.iter().rev() {
        let mut members = Vec::new();
        let mut next = vec![start];
        while let Some(unit) = next.pop() {
            if groups[unit].is_none() {
                groups[unit] = Some(start);
                members.push(unit);
                next.extend(&needed_by[unit]);
            }
        }
        let first = members.iter().min().copied();
        for member in members {
            groups[member] = first;
        }
    }
    groups.into_iter().flatten().collect()
}

/// The units that can't go before another one, each with that one, by their
/// places in `units`.
///
/// After each update, BIND checks the hosts in the zone that the MX records
/// added by it name, and those that all the NS records of the zone itself name,
/// and refuses the update where one of them has no address. So what gives a
/// host its address is there before the record that names it, and leaves after
/// it.
///
/// The records of a name and type have one TTL, so an MX record with another
/// one than those that its name has gives them its own: BIND then adds them
/// again, and checks their hosts too.
fn needs(
    zone: &Name,
    current: &[record::Record],
    changes: &[Change],
    units: &[Unit],
) -> Vec<(usize, usize)> {
    let before = by_name(current);
    let after = records_after(zone, &before, changes);
    let hosts = Hosts::new(zone, &before, &after, units);
    let mut needs = Vec::new();

    let mut gained = HashMap::new();
    for (place, unit) in units.iter().enumerate() {
        let added = unit.changes.iter().filter(|change| change.is_add());
        let added = added.map(|change| change.record());
        let added: Vec<_> = added.filter(|r| r.rtype == RecordType::MX).collect();
        if added.is_empty() {
            continue;
        }
        for record in &after[&unit.names[0]] {
            if let RData::MX(mx) = &record.rdata
                && let host = mx.exchange()
                && added
                    .iter()
                    .any(|added| added.ttl != record.ttl || added.has_data_of(record))
            {
                let gained = gained
                    .entry(host)
                    .or_insert_with(|| hosts.gained(host, Named::ByMx));
                needs.extend(gained.iter().map(|&needed| (place, needed)));
            }
        }
    }

    let servers = |names: &HashMap<_, Vec<&record::Record>>| -> HashSet<Name> {
        let records = names.get(zone).into_iter().flatten();
        let servers = records.filter_map(|record| match &record.rdata {
            RData::NS(ns) => Some(ns.0.clone()),
            _ => None,
        });
        servers.collect()
    };
    let (servers_before, servers_after) = (servers(&before), servers(&after));
    let zone_unit = Vec::from_iter(hosts.unit_at.get(zone).copied());
    for host in servers_before.union(&servers_after) {
        let later = match servers_before.contains(host) {
            true => hosts.lost(host, Named::ByNs),
            false => zone_unit.clone(),
        };
        let earlier = match servers_after.contains(host) {
            true => hosts.gained(host, Named::ByNs),
            false => zone_unit.clone(),
        };
        for unit in later {
            needs.extend(earlier.iter().map(|&needed| (unit, needed)));
        }
    }
    needs
}

/// The records of each name once a server has made the changes, which it does
/// as RFC 2136, section 3.4.2, has it: it ignores a CNAME record beside other
/// records, those beside one, and the deletion of the last NS record of the zone
/// itself. A record that a keep rule keeps can be there for each of these.
fn records_after<'a>(
    zone: &Name,
    before: &HashMap<&'a Name, Vec<&'a record::Record>>,
    changes: &'a [Change],
) -> HashMap<&'a Name, Vec<&'a record::Record>> {
    let mut names = before.clone();
    for change in in_update_order(zone, changes) {
        let record = change.record();
        let records = names.entry(&record.name).or_default();
        let is_alias = record.rtype == RecordType::CNAME;
        if change.is_add() {
            let beside = |other: &&record::Record| (other.rtype == RecordType::CNAME) != is_alias;
            if !records.iter().any(beside) {
                records.retain(|other| !is_alias && !other.has_data_of(record));
                records.push(record);
            }
        } else {
            let servers = records.iter().filter(|r| r.rtype == RecordType::NS);
            let is_last = record.rtype == RecordType::NS && record.name == *zone;
            if !(is_last && servers.count() == 1) {
                records.retain(|other| !other.has_data_of(record));
            }
        }
    }
    names
}

/// Which record names a host.
#[derive(Clone, Copy, PartialEq)]
enum Named {
    ByMx,
    ByNs,
}

/// Something about a name that lets BIND find an address for a host.
enum Fact {
    /// The name has an A or AAAA record.
    Address(Name),
    /// The name has an NS record: it, and what is below it, is for the servers
    /// of another zone to say.
    Delegated(Name),
    /// Neither the name nor one below it has a record.
    Absent(Name),
    /// The name has no record.
    Bare(Name),
    /// A name below it has a record.
    Parent(Name),
}

/// How many records a name has, and how many with those of the names below it.
#[derive(Clone, Copy, Default)]
struct Counts {
    addresses: usize,
    name_servers: usize,
    records: usize,
    within: usize,
}

/// The counts of each name that has a record, and of each name between it and
/// the zone.
struct Names(HashMap<Name, Counts>);

impl Names {
    fn new(zone: &Name, names: &HashMap<&Name, Vec<&record::Record>>) -> Self {
        let mut counts: HashMap<Name, Counts> = HashMap::new();
        for (&name, records) in names {
            let of = |types: &[RecordType]| {
                let records = records.iter().filter(|r| types.contains(&r.rtype));
                records.count()
            };
            let own = counts.entry(name.clone()).or_default();
            own.addresses = of(&[RecordType::A, RecordType::AAAA]);
            own.name_servers = of(&[RecordType::NS]);
            own.records = records.len();
            for name in upwards(zone, name) {
                counts.entry(name).or_default().within += records.len();
            }
        }
        Self(counts)
    }

    fn of(&self, name: &Name) -> Counts {
        self.0.get(name).copied().unwrap_or_default()
    }

    fn holds(&self, fact: &Fact) -> bool {
        match fact {
            Fact::Address(name) => self.of(name).addresses > 0,
            Fact::Delegated(name) => self.of(name).name_servers > 0,
            Fact::Absent(name) => self.of(name).within == 0,
            Fact::Bare(name) => self.of(name).records == 0,
            Fact::Parent(name) => self.of(name).within > self.of(name).records,
        }
    }
}

/// The name and those above it that are below the zone.
fn upwards(zone: &Name, name: &Name) -> impl Iterator<Item = Name> {
    std::iter::successors(Some(name.clone()), |name| Some(name.base_name()))
        .take_while(move |name| name != zone && !name.is_root())
}

/// What the units change about the hosts that MX and NS records name.
struct Hosts<'a> {
    zone: &'a Name,
    before: Names,
    after: Names,
    /// The names with one below them that has a record before and after.
    stay_parents: HashSet<Name>,
    /// The unit of each name, but for the one of the SOA record.
    unit_at: HashMap<&'a Name, usize>,
    /// The units of each name below the zone and of those below that name.
    units_within: HashMap<Name, Vec<usize>>,
}

impl<'a> Hosts<'a> {
    fn new(
        zone: &'a Name,
        before: &HashMap<&Name, Vec<&record::Record>>,
        after: &HashMap<&Name, Vec<&record::Record>>,
        units: &[Unit<'a>],
    ) -> Self {
        let (before, after) = (Names::new(zone, before), Names::new(zone, after));
        let mut stay_parents = HashSet::new();
        for (name, counts) in &before.0 {
            if counts.records > 0 && after.of(name).records > 0 {
                stay_parents.extend(upwards(zone, name).skip(1));
            }
        }
        let mut unit_at = HashMap::new();
        let mut units_within: HashMap<_, Vec<_>> = HashMap::new();
        for (place, unit) in units.iter().enumerate() {
            if unit.changes[0].record().rtype == RecordType::SOA {
                continue;
            }
            let name = unit.names[0];
            unit_at.insert(name, place);
            for name in upwards(zone, name) {
                units_within.entry(name).or_default().push(place);
            }
        }
        Self {
            zone,
            before,
            after,
            stay_parents,
            unit_at,
            units_within,
        }
    }

    /// The units that have to be applied before BIND takes a host that it takes
    /// after all the changes.
    fn gained(&self, host: &Name, named: Named) -> Vec<usize> {
        self.changed(host, named, &self.after, &self.before)
    }

    /// The units that have to wait as long as BIND is to take a host that it
    /// takes before all the changes.
    fn lost(&self, host: &Name, named: Named) -> Vec<usize> {
        self.changed(host, named, &self.before, &self.after)
    }

    /// The units that change what lets BIND take a host with the names of `here`
    /// and isn't so in `there`, in the way that has the fewest of them. There are
    /// none where one way holds in both.
    fn changed(&self, host: &Name, named: Named, here: &Names, there: &Names) -> Vec<usize> {
        let ways = self.ways(host, named).into_iter();
        let ways = ways.filter(|way| way.iter().all(|fact| here.holds(fact)));
        let units = ways.map(|way| {
            // Other names can be below one before and after, and none in between.
            let changed = |fact: &&Fact| matches!(fact, Fact::Parent(_)) || !there.holds(fact);
            let facts = way.iter().filter(changed);
            facts.flat_map(|fact| self.units_of(fact)).collect()
        });
        units.min_by_key(Vec::len).unwrap_or_default()
    }

    fn units_of(&self, fact: &Fact) -> Vec<usize> {
        match fact {
            Fact::Address(name) | Fact::Delegated(name) | Fact::Bare(name) => {
                self.unit_at.get(name).copied().into_iter().collect()
            }
            Fact::Absent(name) => self.units_within.get(name).cloned().unwrap_or_default(),
            Fact::Parent(name) if self.stay_parents.contains(name) => Vec::new(),
            // One name is enough, and all of them would be too many where each
            // has an MX record that names the one above it. The first unit adds
            // one, as those that only gain records go before the others.
            Fact::Parent(name) => {
                let within = self.units_within.get(name).into_iter().flatten();
                within.copied().take(1).collect()
            }
        }
    }

    /// The ways in which BIND takes a host in the zone: each is what has to be
    /// so at the same time. A CNAME record doesn't make it take one, neither of
    /// the host nor of a wildcard.
    fn ways(&self, host: &Name, named: Named) -> Vec<Vec<Fact>> {
        let mut ways = vec![vec![Fact::Address(host.clone())]];
        for name in upwards(self.zone, host) {
            // The wildcard beside a name covers it, and what is below it, only
            // where the name isn't there (RFC 4592, section 3.3.1).
            let wildcard = name.clone().into_wildcard();
            ways.push(vec![Fact::Address(wildcard), Fact::Absent(name.clone())]);
            ways.push(vec![Fact::Delegated(name)]);
        }
        // BIND takes the host of an MX record that has names below it and no
        // record of its own, but not the one of a name server.
        if named == Named::ByMx {
            ways.push(vec![Fact::Bare(host.clone()), Fact::Parent(host.clone())]);
        }
        ways
    }
}

/// Why an update failed, which says whether its changes can be on the server.
enum Failure {
    /// The server didn't make the changes.
    NotApplied(String),
    /// The server got the update, and no answer says what became of it.
    Unanswered(String),
}

/// Sends the updates of [`plan_updates`] to the server of a zone, one after the
/// other, and stops at the first that fails.
///
/// The error of one among several says which of them it is and that those before
/// it are applied. The error of one without an answer that counts says that the
/// server may have applied it.
pub async fn apply_updates(
    server_addr: SocketAddr,
    zone: &ZoneDefinition,
    updates: &[Vec<Change>],
    signer: &dyn MessageFinalizer,
) -> Result<()> {
    let count = updates.len();
    for (before, changes) in updates.iter().enumerate() {
        tracing::info!(
            "applying update {} of {count} to {}, with {} changes",
            before + 1,
            zone.label(),
            changes.len()
        );
        let applied = apply_update(server_addr, &zone.name, changes, signer).await;
        applied.map_err(|failure| Error::Dns(describe(failure, zone, before, count)))?;
    }
    Ok(())
}

/// The message for the failure of one of `count` updates of a zone, after
/// `before` others that are applied.
fn describe(failure: Failure, zone: &ZoneDefinition, before: usize, count: usize) -> String {
    let update = format!("update {} of {count} for {}", before + 1, zone.label());
    match failure {
        Failure::NotApplied(message) if count == 1 => message,
        Failure::NotApplied(message) => {
            let state = match before {
                0 => "none of them is applied".to_string(),
                1 => "the one before it is applied".to_string(),
                _ => format!("the {before} before it are applied"),
            };
            format!("{update} failed, and {state}: {message}")
        }
        Failure::Unanswered(reason) => {
            let update = match count {
                1 => format!("the update for {}", zone.label()),
                _ => update,
            };
            let state = match before {
                0 => "the server may have applied it".to_string(),
                1 => "the one before it is applied, the server may have applied this one too"
                    .to_string(),
                _ => format!(
                    "the {before} before it are applied, the server may have applied this one too"
                ),
            };
            format!(
                "{update} got no valid answer: {reason}; {state}, and 'dnsforge apply --dry-run' \
                 shows what it has"
            )
        }
    }
}

/// Applies changes to a zone via one RFC 2136 dynamic update, or sends nothing
/// if they don't fit in one.
async fn apply_update(
    server_addr: SocketAddr,
    zone: &Name,
    changes: &[Change],
    signer: &dyn MessageFinalizer,
) -> std::result::Result<(), Failure> {
    let not_applied = |e| Failure::NotApplied(format!("DNS update failed: {e}"));

    let connection = Connection::open(server_addr).await.map_err(|e| {
        Failure::NotApplied(format!("update connection to {server_addr} failed: {e}"))
    })?;
    let mut responses = connection
        .send(update_message(zone, changes), signer)
        .await
        .map_err(not_applied)?;

    let answer = responses.next().await;
    check_answer(answer.map(|response| response.map(|response| response.response_code())))
}

/// Turns the response code of the answer to an update that was sent, or the
/// lack of an answer that counts, into a failure.
fn check_answer(
    code: std::result::Result<Option<ResponseCode>, ConnectionError>,
) -> std::result::Result<(), Failure> {
    match code {
        Ok(Some(code)) => check_update_response(code).map_err(Failure::NotApplied),
        Ok(None) => Err(Failure::Unanswered("none came within 30 seconds".into())),
        Err(e @ ConnectionError::SignatureRefused) => {
            Err(Failure::NotApplied(format!("DNS update failed: {e}")))
        }
        Err(e) => Err(Failure::Unanswered(e.to_string())),
    }
}

/// Builds the update that makes changes to a zone.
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

    for change in in_update_order(zone, changes) {
        let rec = change.record();
        let ttl = if change.is_add() { rec.ttl } else { 0 };
        let mut record = Record::from_rdata(rec.name.clone(), ttl, rec.rdata.clone());
        if !change.is_add() {
            record.set_dns_class(DNSClass::NONE);
        }
        message.add_update(record);
    }

    message
}

/// The changes of an update in the order in which it has them, and in which a
/// server makes them (RFC 2136, section 3.4.2).
///
/// They stay in the order of the comparison, deletions first, as a CNAME record
/// and the other records of its name can't be there together. Only a name server
/// that leaves the zone goes after the additions: a server ignores the deletion
/// of the last NS record of the zone itself. One whose record is added again,
/// with another TTL, is still deleted first, as a deletion matches the data
/// alone and would undo the addition.
fn in_update_order<'a>(zone: &Name, changes: &'a [Change]) -> impl Iterator<Item = &'a Change> {
    let leaves_zone = |change: &&Change| match change {
        Change::Delete(rec) => {
            rec.rtype == RecordType::NS && rec.name == *zone && !is_added_again(rec, changes)
        }
        Change::Add(_) => false,
    };
    let (last, first): (Vec<_>, Vec<_>) = changes.iter().partition(leaves_zone);
    first.into_iter().chain(last)
}

/// Whether `changes` add a record with the name and the data of `deleted`.
fn is_added_again(deleted: &record::Record, changes: &[Change]) -> bool {
    changes.iter().any(|change| {
        matches!(change, Change::Add(added)
            if added.name == deleted.name && added.has_data_of(deleted))
    })
}

/// Turns the response code of an update into the message of an error. A server
/// has nothing but the code to say why it refuses one.
fn check_update_response(code: ResponseCode) -> std::result::Result<(), String> {
    match code {
        ResponseCode::NoError => Ok(()),
        ResponseCode::Refused => Err(
            "update REFUSED by server: it doesn't let this key make these changes, or doesn't take \
             the zone that they would leave; its log says why"
                .into(),
        ),
        ResponseCode::NotAuth => {
            Err("server is not authoritative for this zone (NOTAUTH)".into())
        }
        ResponseCode::NotZone => Err("update name is not within the zone (NOTZONE)".into()),
        _ => Err(format!("server responded with {code}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::diff::{compute_changes, is_kept};
    use crate::dns::connection::tests::{
        Answer, answer_without_mac, serve_answers, signature_refusal, signed_answer, signer,
        unsigned_answer,
    };
    use crate::dns::record::{KeepRule, format_rdata};
    use std::sync::LazyLock;

    use hickory_proto::rr::rdata::{A, AAAA, CNAME, MX, NS, SOA, TXT};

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

    fn aaaa(name: &str, addr: &str) -> record::Record {
        rec(name, 3600, RData::AAAA(AAAA(addr.parse().unwrap())))
    }

    fn mx(name: &str, target: &str) -> record::Record {
        let target = name::parse_absolute(target).unwrap();
        rec(name, 3600, RData::MX(MX::new(10, target)))
    }

    fn txt(name: &str, length: usize) -> record::Record {
        let strings = vec!["x".repeat(length)];
        rec(name, 3600, RData::TXT(TXT::new(strings)))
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
        assert!(check_update_response(ResponseCode::NoError).is_ok());
        for (code, expected) in [
            (
                ResponseCode::Refused,
                "update REFUSED by server: it doesn't let this key make these changes, \
                 or doesn't take the zone that they would leave; its log says why",
            ),
            (
                ResponseCode::NotAuth,
                "server is not authoritative for this zone (NOTAUTH)",
            ),
            (
                ResponseCode::NotZone,
                "update name is not within the zone (NOTZONE)",
            ),
            (
                ResponseCode::ServFail,
                "server responded with Server Failure",
            ),
            (ResponseCode::FormErr, "server responded with Form Error"),
            (
                ResponseCode::NotImp,
                "server responded with Not Implemented",
            ),
        ] {
            let error = check_update_response(code).unwrap_err();
            assert_eq!(error, expected, "{code:?}");
        }
    }

    /// The error of `count` updates of one record each, to a server that gives
    /// `answers` to the first ones.
    async fn error_of(answers: Vec<Answer>, count: usize) -> String {
        let server = serve_answers(answers).await;
        let add = |host| {
            vec![Change::Add(a(
                &format!("host{host}.example.com."),
                60,
                "192.0.2.1",
            ))]
        };
        let updates: Vec<_> = (0..count).map(add).collect();
        let applied = apply_updates(server, &zone(), &updates, &*signer()).await;
        applied.unwrap_err().to_string()
    }

    fn accepted() -> Answer {
        signed_answer(vec![Message::new()])
    }

    #[tokio::test]
    async fn says_of_an_update_without_a_valid_answer_that_it_may_be_applied() {
        let unreadable = |request: &[u8]| vec![[&b"\0\x05"[..], &request[..2], b"abc"].concat()];
        let cases: [(Answer, &str); 5] = [
            (Box::new(|_| vec![]), "stream closed"),
            (
                Box::new(|_| vec![b"\x01\0half".to_vec()]),
                "io error: closed while reading message",
            ),
            (
                Box::new(unreadable),
                "the server's answer can't be read: unexpected end of input reached",
            ),
            (
                unsigned_answer(Message::new()),
                "proto error: missing tsig from response that must be authenticated",
            ),
            (
                answer_without_mac(ResponseCode::NoError),
                "Please file an issue with https://github.com/hickory-dns/hickory-dns to support \
                 truncated HMACs with TSIG",
            ),
        ];
        for (answer, reason) in cases {
            assert_eq!(
                error_of(vec![answer], 1).await,
                format!(
                    "DNS error: the update for example.com got no valid answer: {reason}; the \
                     server may have applied it, and 'dnsforge apply --dry-run' shows what it has"
                )
            );
        }
    }

    #[test]
    fn says_of_an_update_whose_answer_never_comes_that_it_may_be_applied() {
        let failure = check_answer(Ok(None)).unwrap_err();
        assert_eq!(
            describe(failure, &zone(), 0, 1),
            "the update for example.com got no valid answer: none came within 30 seconds; the \
             server may have applied it, and 'dnsforge apply --dry-run' shows what it has"
        );
    }

    #[tokio::test]
    async fn says_of_one_of_several_updates_without_an_answer_what_is_applied() {
        for (before, state) in [
            "the server may have applied it",
            "the one before it is applied, the server may have applied this one too",
            "the 2 before it are applied, the server may have applied this one too",
        ]
        .into_iter()
        .enumerate()
        {
            let mut answers: Vec<_> = (0..before).map(|_| accepted()).collect();
            answers.push(Box::new(|_| vec![]));
            assert_eq!(
                error_of(answers, 3).await,
                format!(
                    "DNS error: update {} of 3 for example.com got no valid answer: stream \
                     closed; {state}, and 'dnsforge apply --dry-run' shows what it has",
                    before + 1
                )
            );
        }
    }

    #[tokio::test]
    async fn says_of_an_update_that_the_server_refuses_that_it_is_not_applied() {
        let refused = || {
            let mut message = Message::new();
            message.set_response_code(ResponseCode::ServFail);
            signed_answer(vec![message])
        };
        let servfail = "server responded with Server Failure";
        let signature = "DNS update failed: the server refused the signature of the request; \
                         check the name, the algorithm and the secret of the TSIG key";
        for (refusal, message) in [
            (&refused as &dyn Fn() -> Answer, servfail),
            (&signature_refusal, signature),
        ] {
            assert_eq!(
                error_of(vec![refusal()], 1).await,
                format!("DNS error: {message}")
            );
            assert_eq!(
                error_of(vec![refusal()], 2).await,
                format!(
                    "DNS error: update 1 of 2 for example.com failed, and none of them is \
                     applied: {message}"
                )
            );
            assert_eq!(
                error_of(vec![accepted(), refusal()], 2).await,
                format!(
                    "DNS error: update 2 of 2 for example.com failed, and the one before it is \
                     applied: {message}"
                )
            );
        }
    }

    #[tokio::test]
    async fn says_nothing_of_an_update_that_may_be_applied_where_none_was_sent() {
        // The port of the connecting end stays taken, and nothing listens on it.
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let taken = std::net::TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let closed = taken.local_addr().unwrap();
        let updates = [vec![Change::Add(a("www.example.com.", 60, "192.0.2.1"))]];
        let applied = apply_updates(closed, &zone(), &updates, &*signer()).await;
        let error = applied.unwrap_err().to_string();
        let expected = format!("DNS error: update connection to {closed} failed: ");
        assert!(error.starts_with(&expected), "{error}");
        assert!(!error.contains("may have"), "{error}");

        let hosts = hosts(4000, address);
        let changes: Vec<_> = hosts.into_iter().map(Change::Add).collect();
        let server = serve_answers(vec![accepted()]).await;
        let applied = apply_updates(server, &zone(), &[changes], &*signer()).await;
        assert_eq!(
            applied.unwrap_err().to_string(),
            "DNS error: DNS update failed: the request doesn't fit in one message"
        );
    }

    fn zone() -> ZoneDefinition {
        ZoneDefinition {
            server: "127.0.0.1".to_string(),
            domain: "example.com".to_string(),
            name: name::parse_absolute("example.com").unwrap(),
            key_name: "example-key".to_string(),
            view: None,
            records: Vec::new(),
            keeps: Vec::new(),
        }
    }

    fn origin() -> Name {
        name::parse_absolute("example.com").unwrap()
    }

    /// The updates from `current` to `desired`, as [`plan_updates`] gives them.
    fn plan(current: &[record::Record], desired: &[record::Record]) -> Result<Vec<Vec<Change>>> {
        let changes = compute_changes(desired, current, &[]);
        plan_updates(&zone(), current, &changes, &*signer())
    }

    fn length<'a>(changes: impl Iterator<Item = &'a Change>) -> usize {
        let changes: Vec<_> = changes.cloned().collect();
        let message = update_message(&origin(), &changes);
        message.to_vec().unwrap().len()
    }

    /// The updates of the changes, where one holds `limit` bytes.
    fn plan_in(
        limit: usize,
        current: &[record::Record],
        changes: &[Change],
    ) -> Result<Vec<Vec<Change>>> {
        split(&zone(), current, changes, |changes| {
            Ok(length(changes.iter()) <= limit)
        })
    }

    fn fit(changes: &[Change]) -> bool {
        fits(&origin(), changes, &*signer()).unwrap()
    }

    fn shown<'a>(changes: impl IntoIterator<Item = &'a Change>) -> Vec<String> {
        let sign = |change: &Change| if change.is_add() { '+' } else { '-' };
        let show = |change: &Change| format!("{} {}", sign(change), change.record());
        changes.into_iter().map(show).collect()
    }

    /// The records that `make` gives for the hosts `host1.example.com.` to
    /// `host{count}.example.com.`
    fn hosts(count: usize, make: impl Fn(&str) -> record::Record) -> Vec<record::Record> {
        (1..=count)
            .map(|number| make(&format!("host{number}.example.com.")))
            .collect()
    }

    fn address(name: &str) -> record::Record {
        a(name, 3600, "192.0.2.1")
    }

    #[test]
    fn plans_one_update_in_the_order_of_the_comparison_where_it_holds_the_changes() {
        let current = [
            soa(7, 3600),
            address("old.example.com."),
            address("www.example.com."),
        ];
        let desired = [
            soa(0, 300),
            a("www.example.com.", 7200, "192.0.2.1"),
            mx("example.com.", "mail.example.com."),
            address("mail.example.com."),
        ];
        let changes = compute_changes(&desired, &current, &[]);
        let updates = plan(&current, &desired).unwrap();
        assert_eq!(updates.len(), 1);
        assert_eq!(shown(&updates[0]), shown(&changes));
        assert!(plan(&current, &current).unwrap().is_empty());
    }

    /// Checks the updates from `current` to `desired`, with a changed SOA record,
    /// and with the real limit of an update.
    fn check_split(kind: &str, current: Vec<record::Record>, desired: Vec<record::Record>) {
        let current = [vec![soa(7, 3600)], current].concat();
        let desired = [vec![soa(0, 300)], desired].concat();
        let changes = compute_changes(&desired, &current, &[]);
        let updates = plan(&current, &desired).unwrap();
        assert!(updates.len() > 1, "{kind}: {} updates", updates.len());

        let mut planned = shown(updates.iter().flatten());
        let mut compared = shown(&changes);
        planned.sort();
        compared.sort();
        assert!(
            planned == compared,
            "{kind}: not every change is there once"
        );

        let mut update_of = HashMap::new();
        for (number, update) in updates.iter().enumerate() {
            assert!(fit(update), "{kind}: update {number} is too long");
            for change in update {
                let record = change.record();
                let first = *update_of.entry(&record.name).or_insert(number);
                assert_eq!(first, number, "{kind}: {record} is in two updates");
            }
        }

        for pair in updates.windows(2) {
            let name = &pair[1][0].record().name;
            let next = pair[1].iter();
            let next = next.filter(|change| change.record().name == *name);
            let more: Vec<_> = pair[0].iter().chain(next).cloned().collect();
            let name = name::show(name);
            assert!(!fit(&more), "{kind}: {name} fits in the update before");
        }
    }

    #[test]
    fn splits_changes_of_every_kind_between_names_into_updates_that_are_full() {
        let long =
            |name: &str| address(&format!("{}.{0}.{name}", name.replace('.', "-").repeat(3)));
        let upper = |name: &str| address(&name.replace("host", "HOST"));
        let ttl = |name: &str| a(name, 7200, "192.0.2.1");
        let large = |name: &str| txt(name, 255);
        std::thread::scope(|scope| {
            for (kind, current, desired) in [
                ("additions", vec![], hosts(2800, address)),
                ("deletions", hosts(2800, address), vec![]),
                ("a new TTL", hosts(1500, upper), hosts(1500, ttl)),
                ("large records", vec![], hosts(500, large)),
                ("long names", vec![], hosts(800, long)),
            ] {
                scope.spawn(move || check_split(kind, current, desired));
            }
        });
    }

    fn units_in_order<'a>(current: &[record::Record], changes: &'a [Change]) -> Vec<Unit<'a>> {
        static ZONE: LazyLock<Name> = LazyLock::new(origin);
        let units = units(&ZONE, changes);
        let needs = needs(&ZONE, current, changes, &units);
        in_order(units, &needs)
    }

    /// The names of each unit of the changes, in the order of the updates.
    fn order(current: &[record::Record], desired: &[record::Record]) -> Vec<String> {
        order_with(current, desired, &[])
    }

    fn order_with(
        current: &[record::Record],
        desired: &[record::Record],
        keeps: &[KeepRule],
    ) -> Vec<String> {
        let changes = compute_changes(desired, current, keeps);
        let units = units_in_order(current, &changes);
        let names = |unit: &Unit| {
            let names = unit.names.iter().map(|name| name::show(name));
            names.collect::<Vec<_>>().join(" ")
        };
        units.iter().map(names).collect()
    }

    #[test]
    fn puts_the_soa_record_first_then_names_that_gain_that_change_and_that_lose() {
        assert_eq!(
            order(
                &[
                    soa(7, 3600),
                    address("lost.example.com."),
                    address("changed.example.com."),
                    address("example.com."),
                ],
                &[
                    soa(0, 300),
                    a("changed.example.com.", 7200, "192.0.2.1"),
                    address("new1.example.com."),
                    address("new2.example.com."),
                    aaaa("New1.example.com.", "2001:db8::1"),
                ],
            ),
            [
                "example.com.",
                "new1.example.com.",
                "new2.example.com.",
                "changed.example.com.",
                "lost.example.com.",
                "example.com.",
            ],
        );
        let changes = compute_changes(&[soa(0, 300)], &[soa(7, 3600)], &[]);
        assert_eq!(units(&origin(), &changes)[0].changes.len(), 2);
    }

    #[test]
    fn adds_an_mx_record_after_the_address_of_its_host() {
        assert_eq!(
            order(
                &[],
                &[
                    mx("example.com.", "MX1.example.com."),
                    address("example.com."),
                    mx("mx1.example.com.", "mx2.example.com."),
                    address("mx1.example.com."),
                    aaaa("mx2.example.com.", "2001:db8::2"),
                    address("www.example.com."),
                ],
            ),
            [
                "mx2.example.com.",
                "mx1.example.com.",
                "example.com.",
                "www.example.com.",
            ],
        );
        // An alias that becomes a host is among the names that change.
        assert_eq!(
            order(
                &[cname("mail.example.com.", 3600, "www.example.com.")],
                &[
                    mx("example.com.", "mail.example.com."),
                    address("mail.example.com."),
                ],
            ),
            ["mail.example.com.", "example.com."],
        );
    }

    #[test]
    fn adds_a_name_server_of_the_zone_alone_after_the_address_of_its_host() {
        assert_eq!(
            order(
                &[],
                &[
                    ns("lab.example.com.", 3600, "ns1.lab.example.com."),
                    address("ns1.lab.example.com."),
                    ns("example.com.", 3600, "ns2.example.com."),
                    aaaa("ns2.example.com.", "2001:db8::2"),
                ],
            ),
            [
                "lab.example.com.",
                "ns1.lab.example.com.",
                "ns2.example.com.",
                "example.com.",
            ],
        );
    }

    #[test]
    fn deletes_the_address_of_a_name_server_after_the_ns_record_of_the_zone() {
        let stays = [
            ns("example.com.", 3600, "ns3.example.net."),
            address("www.example.com."),
        ];
        let leaves = [
            address("ns1.example.com."),
            aaaa("ns2.example.com.", "2001:db8::2"),
            ns("example.com.", 3600, "NS1.example.com."),
            ns("example.com.", 3600, "ns2.example.com."),
        ];
        let alias = [cname("ns2.example.com.", 3600, "www.example.com.")];
        assert_eq!(
            order(&[&leaves[..], &stays].concat(), &stays),
            ["example.com.", "ns1.example.com.", "ns2.example.com."],
        );
        assert_eq!(
            order(
                &[&leaves[..], &stays].concat(),
                &[&stays[..], &alias].concat()
            ),
            ["example.com.", "ns2.example.com.", "ns1.example.com."],
        );
    }

    #[test]
    fn needs_no_order_where_a_host_has_an_address_before_and_after() {
        let current = [
            address("mail.example.com."),
            address("ns1.example.com."),
            ns("example.com.", 3600, "ns1.example.com."),
        ];
        let desired = [
            a("mail.example.com.", 3600, "192.0.2.2"),
            aaaa("ns1.example.com.", "2001:db8::1"),
            ns("example.com.", 3600, "ns3.example.net."),
            mx("www.example.com.", "mail.example.com."),
        ];
        assert_eq!(
            order(&current, &desired),
            [
                "www.example.com.",
                "mail.example.com.",
                "ns1.example.com.",
                "example.com.",
            ],
        );
    }

    #[test]
    fn adds_an_mx_record_after_the_wildcard_that_gives_its_host_an_address() {
        // The needs are the same for a name server of the zone.
        for named in [mx, |name: &str, host: &str| ns(name, 3600, host)] {
            let from_zone = named("example.com.", "mail.lab.example.com.");
            for wildcard in ["*.example.com.", "*.lab.example.com."] {
                assert_eq!(
                    order(&[], &[from_zone.clone(), address(wildcard)]),
                    [wildcard, "example.com."],
                );
                // One that was an alias is among the names that change.
                assert_eq!(
                    order(
                        &[cname(wildcard, 3600, "www.example.net.")],
                        &[from_zone.clone(), address(wildcard)],
                    ),
                    [wildcard, "example.com."],
                );
            }
            // The wildcard doesn't cover the host while a name is in between.
            assert_eq!(
                order(
                    &[address("*.example.com."), txt("www.lab.example.com.", 1)],
                    &[address("*.example.com."), from_zone],
                ),
                ["www.lab.example.com.", "example.com."],
            );
        }
    }

    #[test]
    fn adds_an_mx_record_after_the_delegation_that_its_host_is_at_or_below() {
        for named in [mx, |name: &str, host: &str| ns(name, 3600, host)] {
            for host in ["lab.example.com.", "mail.web.lab.example.com."] {
                assert_eq!(
                    order(
                        &[],
                        &[
                            named("example.com.", host),
                            ns("lab.example.com.", 3600, "ns1.example.net."),
                        ],
                    ),
                    ["lab.example.com.", "example.com."],
                );
            }
        }
    }

    #[test]
    fn adds_an_mx_record_after_one_name_below_a_host_without_records() {
        let lab = "lab.example.com.";
        let from_zone = mx("example.com.", lab);
        let [www, web] = ["www.lab.example.com.", "web.lab.example.com."];
        assert_eq!(
            order(&[], &[from_zone.clone(), txt(www, 1), txt(web, 1)]),
            [www, "example.com.", web],
        );
        // BIND refuses a name server like that, so nothing is there to need.
        assert_eq!(
            order(&[], &[ns("example.com.", 3600, lab), txt(www, 1)]),
            ["example.com.", www],
        );
        // One that is there before and after is enough, changed or not.
        for stays in [txt(www, 1), txt(www, 2)] {
            let desired = [from_zone.clone(), txt(web, 1), stays];
            let order = order(&[txt(www, 1)], &desired);
            assert_eq!(order[..2], ["example.com.", web]);
        }
        // Another name is below it after the changes, and none in between.
        assert_eq!(
            order(&[txt(www, 1)], &[from_zone.clone(), txt(web, 1)]),
            [web, "example.com.", www],
        );
        // The host's own records go first.
        assert_eq!(
            order(
                &[txt(lab, 1), txt(www, 1), address("old.example.com.")],
                &[from_zone, txt(www, 1)],
            ),
            [lab, "example.com.", "old.example.com."],
        );
    }

    #[test]
    fn splits_the_names_below_a_host_without_records_that_their_mx_records_name() {
        let changes: Vec<_> = (1..=300)
            .map(|number| format!("host{number}.lab.example.com."))
            .flat_map(|name| [address(&name), mx(&name, "lab.example.com.")])
            .map(Change::Add)
            .collect();
        let updates = plan_in(1000, &[], &changes).unwrap();
        assert!(updates.len() > 5, "{} updates", updates.len());
        // One for each MX record, and not one for each and each name.
        let zone = origin();
        let needs = needs(&zone, &[], &changes, &units(&zone, &changes));
        assert_eq!(needs.len(), 300);
    }

    #[test]
    fn needs_the_fewest_units_that_give_a_host_an_address() {
        let from_zone = mx("example.com.", "mail.web.lab.example.com.");
        let delegation = ns("lab.example.com.", 3600, "ns1.example.net.");
        let own = address("mail.web.lab.example.com.");
        assert_eq!(
            order(
                std::slice::from_ref(&own),
                &[own.clone(), from_zone.clone(), delegation.clone()],
            ),
            ["example.com.", "lab.example.com."],
        );
        // The wildcard would need the deletion of the two names too.
        let hides = [1, 2].map(|number| txt(&format!("www{number}.web.lab.example.com."), 1));
        assert_eq!(
            order(
                &hides,
                &[address("*.lab.example.com."), from_zone, delegation],
            ),
            [
                "*.lab.example.com.",
                "lab.example.com.",
                "example.com.",
                "www1.web.lab.example.com.",
                "www2.web.lab.example.com.",
            ],
        );
    }

    fn keep(name: &str, rtype: RecordType) -> KeepRule {
        let name = name::parse_absolute(name).unwrap();
        KeepRule { name, rtype }
    }

    #[test]
    fn keeps_the_order_for_hosts_and_name_servers_that_only_the_server_has() {
        let outside = ns("example.com.", 3600, "ns1.example.net.");
        let server = ns("example.com.", 3600, "ns.lab.example.com.");
        let wildcard = address("*.example.com.");
        // The new name hides the host from the wildcard.
        let hides = address("lab.example.com.");
        let own = address("ns.lab.example.com.");
        assert_eq!(
            order_with(
                &[outside.clone(), server.clone(), wildcard.clone()],
                &[hides.clone(), outside.clone()],
                &[keep("*.example.com.", RecordType::A)],
            ),
            ["example.com.", "lab.example.com."],
        );
        assert_eq!(
            order_with(
                &[outside.clone(), server.clone(), wildcard.clone()],
                &[outside, wildcard.clone(), hides.clone(), own.clone()],
                &[keep("example.com.", RecordType::NS)],
            ),
            ["ns.lab.example.com.", "lab.example.com."],
        );
        // A server keeps the last name server, though no rule does.
        assert_eq!(
            order(&[server, wildcard.clone()], &[wildcard, hides, own]),
            ["ns.lab.example.com.", "lab.example.com.", "example.com."],
        );
    }

    #[test]
    fn adds_an_mx_record_with_another_ttl_after_the_hosts_of_the_ones_that_are_kept() {
        let kept = mx("www.example.com.", "mail.example.com.");
        let mail = address("mail.example.com.");
        for (ttl, expected) in [
            (3600, ["www.example.com.", "mail.example.com."]),
            (7200, ["mail.example.com.", "www.example.com."]),
        ] {
            let new = record::Record {
                ttl,
                ..mx("www.example.com.", "mail.example.net.")
            };
            assert_eq!(
                order_with(
                    std::slice::from_ref(&kept),
                    &[new, mail.clone()],
                    &[keep("www.example.com.", RecordType::MX)],
                ),
                expected,
                "with the TTL {ttl}"
            );
        }
    }

    #[test]
    fn does_not_count_on_a_record_that_a_kept_one_keeps_out() {
        let host = "mail.lab.example.com.";
        let alias = cname(host, 3600, "www.example.net.");
        assert_eq!(
            order_with(
                &[alias],
                &[
                    address(host),
                    mx("example.com.", host),
                    ns("lab.example.com.", 3600, "ns1.example.net."),
                ],
                &[keep(host, RecordType::CNAME)],
            ),
            [host, "lab.example.com.", "example.com."],
        );
    }

    #[test]
    fn keeps_what_gives_a_name_server_its_address_until_its_ns_record_is_deleted() {
        let stays = ns("example.com.", 3600, "ns1.example.net.");
        let leaves = ns("example.com.", 3600, "ns.lab.example.com.");
        for given in [
            address("*.example.com."),
            address("*.lab.example.com."),
            ns("lab.example.com.", 3600, "ns1.example.net."),
        ] {
            let name = name::show(&given.name);
            assert_eq!(
                order(
                    &[given, leaves.clone(), stays.clone()],
                    std::slice::from_ref(&stays),
                ),
                ["example.com.", &name],
            );
        }
        // A new name in between hides the host from the wildcard.
        let wildcard = address("*.example.com.");
        assert_eq!(
            order(
                &[wildcard.clone(), leaves, stays.clone()],
                &[wildcard, stays, address("www.lab.example.com.")],
            ),
            ["example.com.", "www.lab.example.com."],
        );
    }

    #[test]
    fn gives_a_name_server_that_stays_another_address_before_it_loses_the_one_it_had() {
        let server = ns("example.com.", 3600, "ns.lab.example.com.");
        let own = address("ns.lab.example.com.");
        let wildcard = address("*.example.com.");
        // The new name hides the host from the wildcard.
        let hides = address("lab.example.com.");
        let new_ttl = record::Record {
            ttl: 7200,
            ..server.clone()
        };
        let names = ["ns.lab.example.com.", "lab.example.com.", "example.com."];
        for (after, names) in [(&server, &names[..2]), (&new_ttl, &names)] {
            assert_eq!(
                order(
                    &[server.clone(), wildcard.clone()],
                    &[after.clone(), wildcard.clone(), hides.clone(), own.clone()],
                ),
                names,
            );
        }
        let delegation = ns("lab.example.com.", 3600, "ns1.example.net.");
        assert_eq!(
            order(
                &[
                    server.clone(),
                    delegation,
                    cname("ns.lab.example.com.", 3600, "www.example.net.")
                ],
                &[server, address("lab.example.com."), own],
            ),
            ["ns.lab.example.com.", "lab.example.com."],
        );
    }

    #[test]
    fn joins_the_names_that_need_each_other_and_no_other_in_the_place_of_the_first() {
        let own = |name: &str| [address(name), mx(name, name)];
        assert_eq!(
            order(
                &[address("old.example.com.")],
                &[
                    &own("own.example.com.")[..],
                    &[mx("c.example.com.", "a.example.com.")],
                    &own("a.example.com."),
                    &[mx("a.example.com.", "b.example.com.")],
                    &own("d.example.com."),
                    &own("b.example.com."),
                    &[mx("b.example.com.", "d.example.com.")],
                    &[mx("b.example.com.", "a.example.com.")],
                ]
                .concat(),
            ),
            [
                "own.example.com.",
                "d.example.com.",
                "a.example.com. b.example.com.",
                "c.example.com.",
                "old.example.com.",
            ],
        );
        // Through others, in two rings that a third name needs.
        let ring = |names: [&str; 3]| -> Vec<record::Record> {
            let next = |place: usize| mx(names[place], names[(place + 1) % 3]);
            let ring = (0..3).flat_map(|place| [address(names[place]), next(place)]);
            ring.collect()
        };
        let [a, b, c] = ["a.example.com.", "b.example.com.", "c.example.com."];
        let [d, e, f] = ["d.example.com.", "e.example.com.", "f.example.com."];
        assert_eq!(
            order(
                &[],
                &[
                    &[mx("www.example.com.", a), mx("www.example.com.", d)],
                    &ring([a, b, c])[..],
                    &[mx(b, e)],
                    &ring([d, e, f]),
                ]
                .concat(),
            ),
            [
                "d.example.com. e.example.com. f.example.com.",
                "a.example.com. b.example.com. c.example.com.",
                "www.example.com.",
            ],
        );
    }

    #[test]
    fn splits_a_zone_whose_mail_servers_have_mx_records_like_every_host() {
        let host = |name: &str| {
            let [mail1, mail2] = ["mail1.example.com.", "mail2.example.com."];
            [address(name), mx(name, mail1), mx(name, mail2)]
        };
        let names = (1..=50).map(|number| format!("host{number}.example.com."));
        let mail = [1, 2].map(|number| format!("mail{number}.example.com."));
        let desired: Vec<_> = names.chain(mail).flat_map(|name| host(&name)).collect();
        let changes: Vec<_> = desired.iter().cloned().map(Change::Add).collect();
        let updates = plan_in(500, &[], &changes).unwrap();
        assert!(updates.len() > 5, "{} updates", updates.len());
        let first = shown(&updates[0]);
        for change in shown(&changes[150..]) {
            assert!(first.contains(&change), "{change} isn't in the first");
        }
    }

    #[test]
    fn says_which_names_do_not_fit_in_one_update() {
        let many = |name: &str, target: &str| {
            let addresses =
                (0..2500u32).map(|n| a(name, 3600, &std::net::Ipv4Addr::from(n).to_string()));
            addresses.chain([mx(name, target)]).collect::<Vec<_>>()
        };
        let error = |desired: &[record::Record]| {
            let error = plan(&hosts(10, address), desired).unwrap_err();
            error.to_string()
        };
        let www = many("www.example.com.", "mail.example.net.");
        assert_eq!(
            error(
                &[
                    www,
                    (0..200).map(|n| txt("WWW.example.com.", 50 + n)).collect()
                ]
                .concat()
            ),
            "DNS error: the changes of www.example.com. in example.com don't fit in one update, \
             which has at most 65535 bytes, and the changes of one name are never split; none was \
             applied, so apply them in parts",
        );
        let [a, b, c] = ["a.example.com.", "b.example.com.", "c.example.com."];
        assert_eq!(
            error(&[many(a, b), many(b, a), hosts(20, |name| mx(name, a))].concat()),
            "DNS error: the changes of a.example.com. and 1 more name in example.com don't fit in \
             one update, which has at most 65535 bytes, and these names are never split, as their \
             MX or NS records name each other; none was applied, so apply them in parts",
        );
        assert_eq!(
            error(&[many(a, b), many(b, c), many(c, a)].concat()),
            "DNS error: the changes of a.example.com. and 2 more names in example.com don't fit in \
             one update, which has at most 65535 bytes, and these names are never split, as their \
             MX or NS records name each other; none was applied, so apply them in parts",
        );
    }

    #[test]
    fn says_what_is_wrong_with_a_change_that_no_update_can_have() {
        for more in [0, 3000] {
            let mut desired = hosts(more, address);
            desired.push(txt("www.example.com.", 256));
            assert_eq!(
                plan(&[], &desired).unwrap_err().to_string(),
                "DNS error: DNS update failed: proto error: char data length exceeds 255: 256",
                "with {more} other changes"
            );
        }
    }

    /// The zone `example.com` on a server that applies updates as RFC 2136,
    /// section 3.4.2, has it, and refuses the ones that BIND refuses for the
    /// zone that they would leave.
    #[derive(Clone)]
    struct Server(HashMap<Name, Vec<record::Record>>);

    impl Server {
        fn new(records: &[record::Record]) -> Self {
            let mut names: HashMap<_, Vec<_>> = HashMap::new();
            for record in records {
                let records = names.entry(record.name.clone()).or_default();
                records.push(record.clone());
            }
            Self(names)
        }

        fn records(&self) -> Vec<record::Record> {
            self.0.values().flatten().cloned().collect()
        }

        fn apply(&mut self, update: &Message) -> std::result::Result<(), String> {
            let zone = origin();
            let before = self.clone();
            let serial = self.serial();
            for change in update.updates() {
                let records = self.0.entry(change.name().clone()).or_default();
                let rtype = change.record_type();
                if change.dns_class() == DNSClass::NONE {
                    let servers = records.iter().filter(|r| r.rtype == RecordType::NS);
                    let last =
                        rtype == RecordType::NS && *change.name() == zone && servers.count() == 1;
                    if rtype != RecordType::SOA && !last {
                        records.retain(|record| record.rdata != *change.data());
                    }
                    continue;
                }
                let ignored = match change.data() {
                    RData::SOA(soa) => soa.serial() <= serial,
                    RData::CNAME(_) => records.iter().any(|r| r.rtype != RecordType::CNAME),
                    _ => records.iter().any(|r| r.rtype == RecordType::CNAME),
                };
                if ignored {
                    continue;
                }
                let one = matches!(rtype, RecordType::SOA | RecordType::CNAME);
                records.retain(|record| {
                    record.rdata != *change.data() && !(one && record.rtype == rtype)
                });
                // The records of a name and type have one TTL.
                for record in records.iter_mut().filter(|r| r.rtype == rtype) {
                    record.ttl = change.ttl();
                }
                records.push(record::Record {
                    name: change.name().clone(),
                    ttl: change.ttl(),
                    rtype,
                    rdata: change.data().clone(),
                });
            }
            if self.serial() == serial {
                self.raise_serial();
            }

            // BIND checks the MX records that weren't there with the same TTL.
            for record in self.0.values().flatten() {
                let old = before.0.get(&record.name);
                if let RData::MX(mx) = &record.rdata
                    && !old.is_some_and(|old| old.contains(record))
                    && !self.takes(mx.exchange(), true)
                {
                    let host = name::show(mx.exchange());
                    return Err(format!("{host}, of an MX record, has no address records"));
                }
            }
            self.check_name_servers()
        }

        fn check_name_servers(&self) -> std::result::Result<(), String> {
            for record in &self.0[&origin()] {
                if let RData::NS(ns) = &record.rdata
                    && !self.takes(&ns.0, false)
                {
                    let server = name::show(&ns.0);
                    return Err(format!("{server}, a name server, has no address records"));
                }
            }
            Ok(())
        }

        /// Whether BIND takes the host of an MX record that an update adds, or
        /// else of a name server of the zone, as tried with BIND 9.20: one
        /// outside the zone, at a delegation or below one, or that has an
        /// address, its own or of the wildcard at the closest encloser (RFC
        /// 4592, section 3.3.1). For an MX record, it takes one without records
        /// that has names below it too.
        fn takes(&self, host: &Name, of_mx: bool) -> bool {
            let zone = origin();
            if !zone.zone_of(host) {
                return true;
            }
            let has = |name: &Name, types: &[RecordType]| {
                let records = self.0.get(name);
                records.is_some_and(|records| records.iter().any(|r| types.contains(&r.rtype)))
            };
            let has_address = |name: &Name| has(name, &[RecordType::A, RecordType::AAAA]);
            let mut encloser = zone.clone();
            for labels in zone.num_labels() + 1..=host.num_labels() {
                let name = host.trim_to(labels.into());
                let mut names = self.0.iter().filter(|(_, records)| !records.is_empty());
                if has(&name, &[RecordType::NS]) {
                    return true;
                }
                if !names.any(|(other, _)| name.zone_of(other)) {
                    return has_address(&encloser.prepend_label("*").unwrap());
                }
                encloser = name;
            }
            let empty = self.0.get(host).is_none_or(Vec::is_empty);
            has_address(host) || of_mx && empty
        }

        fn soa(&mut self) -> &mut record::Record {
            let mut records = self.0.get_mut(&origin()).unwrap().iter_mut();
            records.find(|r| r.rtype == RecordType::SOA).unwrap()
        }

        fn serial(&mut self) -> u32 {
            self.soa().rdata.as_soa().unwrap().serial()
        }

        fn raise_serial(&mut self) {
            if let RData::SOA(soa) = &mut self.soa().rdata {
                soa.increment_serial();
            }
        }
    }

    /// Applies the changes from `current` to `desired` to a [`Server`] as one
    /// update and split, and checks that it takes each update of the split and
    /// has the same zone after the last. Each update holds as much as the longest
    /// unit. It gives their number, or none where the server
    /// doesn't take the changes as one.
    #[track_caller]
    fn apply_to_server(
        scenario: &str,
        current: &[record::Record],
        desired: &[record::Record],
        keeps: &[KeepRule],
    ) -> Option<usize> {
        let changes = compute_changes(desired, current, keeps);
        let mut whole = Server::new(current);
        whole.apply(&update_message(&origin(), &changes)).ok()?;

        let units = units_in_order(current, &changes);
        let longest = units
            .iter()
            .map(|unit| length(unit.changes.iter().copied()));
        let updates = plan_in(longest.max().unwrap_or(0), current, &changes).unwrap();
        let shown_updates = || {
            let updates = updates.iter().map(|update| shown(update).join("\n"));
            updates.collect::<Vec<_>>().join("\n\n")
        };
        let mut server = Server::new(current);
        for (number, update) in updates.iter().enumerate() {
            if let Err(reason) = server.apply(&update_message(&origin(), update)) {
                panic!(
                    "{scenario}: update {}: {reason}\n\nthe zone before:\n{}\n\nthe updates:\n{}",
                    number + 1,
                    shown(&current.iter().cloned().map(Change::Add).collect::<Vec<_>>()).join("\n"),
                    shown_updates()
                );
            }
        }
        let whole = whole.records();
        let mut expected = vec![&whole[..]];
        if keeps.is_empty() && desired.iter().any(is_server) {
            expected.push(desired);
        }
        for expected in expected {
            let left = shown(&compute_changes(expected, &server.records(), &[]));
            assert!(
                left.is_empty(),
                "{scenario}: left after the last update:\n{}\n\nthe updates:\n{}",
                left.join("\n"),
                shown_updates()
            );
        }
        Some(updates.len())
    }

    #[test]
    fn splits_changes_into_updates_that_a_server_takes_one_after_the_other() {
        let name_servers = |prefix: &str| -> Vec<record::Record> {
            let names = [1, 2].map(|number| format!("{prefix}{number}.example.com."));
            let ns = names.iter().map(|name| ns("example.com.", 3600, name));
            ns.chain(names.iter().map(|name| address(name))).collect()
        };
        let mail = |name: &str| mx(name, "mail.example.com.");
        let base = [vec![soa(7, 3600)], name_servers("ns")].concat();
        let with = |more: &[Vec<record::Record>]| [base.clone(), more.concat()].concat();
        let mail_host = vec![address("mail.example.com.")];
        let renumbered = |name: &str| a(name, 3600, "192.0.2.2");
        let alias = |prefix: &str| -> Vec<record::Record> {
            let record = |number| {
                let host = format!("{prefix}{number}.example.com.");
                [
                    address(&host),
                    cname(&format!("www{number}.example.com."), 3600, &host),
                    mx(&format!("lab{number}.example.com."), &host),
                ]
            };
            (1..=20).flat_map(record).collect()
        };
        let (new, old) = (name_servers("dns"), name_servers("old"));
        // A chain of needs that is as long as the zone.
        let chain = |number: usize| {
            let host = format!("host{number}.example.com.");
            let next = format!("host{}.example.com.", number + 1);
            [address(&host), mx(&host, &next)]
        };
        let chain: Vec<_> = (1..60).flat_map(chain).collect();

        for (scenario, current, desired) in [
            (
                "a first fill",
                base.clone(),
                with(&[hosts(50, address), hosts(50, mail), mail_host.clone()]),
            ),
            (
                "a renumbering",
                with(&[mail_host.clone(), hosts(50, address), hosts(50, mail)]),
                with(&[
                    hosts(50, renumbered),
                    hosts(50, mail),
                    vec![renumbered("mail.example.com.")],
                ]),
            ),
            (
                "a renaming",
                with(&[alias("old")]),
                with(&[alias("new").into_iter().rev().collect()]),
            ),
            (
                "new name servers",
                with(&[hosts(50, address)]),
                [&[soa(0, 300)][..], &hosts(50, renumbered), &new].concat(),
            ),
            (
                "more name servers",
                base.clone(),
                [&base[..], &new[..2], &hosts(50, address), &new[2..]].concat(),
            ),
            (
                "a deletion with name servers",
                [
                    &old[2..],
                    &hosts(50, address),
                    &hosts(20, mail),
                    &mail_host,
                    &old[..2],
                    &base,
                ]
                .concat(),
                base.clone(),
            ),
            (
                "a chain of MX records",
                base.clone(),
                with(&[chain, vec![address("host60.example.com.")]]),
            ),
        ] {
            let updates = apply_to_server(scenario, &current, &desired, &[]);
            assert!(
                updates.is_some_and(|updates| updates > 5),
                "{scenario}: {updates:?}"
            );
        }
    }

    #[test]
    fn orders_a_chain_of_needs_as_long_as_the_largest_zone() {
        let needs: Vec<_> = (0..100_000).map(|place| (place, place + 1)).collect();
        assert_eq!(groups(100_001, &needs), Vec::from_iter(0..=100_000));
        let ring = [needs, vec![(100_000, 0)]].concat();
        assert_eq!(groups(100_001, &ring), vec![0; 100_001]);
    }

    /// Numbers that are random enough and the same in every run: SplitMix64.
    struct Random(u64);

    impl Random {
        /// A number below `end`.
        fn below(&mut self, end: usize) -> usize {
            self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
            let mut z = self.0;
            z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
            ((z ^ (z >> 31)) % end as u64) as usize
        }

        fn percent(&mut self, chance: usize) -> bool {
            self.below(100) < chance
        }

        fn shuffle<T>(&mut self, items: &mut [T]) {
            for last in (1..items.len()).rev() {
                items.swap(last, self.below(last + 1));
            }
        }

        fn host(&mut self) -> &'static str {
            const HOSTS: [&str; 9] = [
                "example.com.",
                "mail.example.com.",
                "mx1.example.com.",
                "mx2.example.com.",
                "lab.example.com.",
                "mail.lab.example.com.",
                "ns.lab.example.com.",
                "x.ns.lab.example.com.",
                "mail.example.net.",
            ];
            HOSTS[self.below(HOSTS.len())]
        }

        fn keep_rule(&mut self) -> KeepRule {
            const TYPES: [RecordType; 7] = [
                RecordType::ANY,
                RecordType::ANY,
                RecordType::A,
                RecordType::NS,
                RecordType::MX,
                RecordType::MX,
                RecordType::CNAME,
            ];
            KeepRule {
                name: name::parse_absolute(NAMES[self.below(NAMES.len())]).unwrap(),
                rtype: TYPES[self.below(TYPES.len())],
            }
        }

        /// The records of a name, as a zone can have them, or none.
        fn records(&mut self, name: &str) -> Vec<record::Record> {
            let zone = name == "example.com.";
            let ttl = [3600, 7200][self.below(2)];
            if !zone && self.percent(35) {
                return Vec::new();
            }
            if !zone && self.percent(15) {
                return vec![cname(name, ttl, self.host())];
            }
            let mut records = Vec::new();
            if self.percent(50) {
                records.push(a(name, ttl, ["192.0.2.1", "192.0.2.2"][self.below(2)]));
            }
            if self.percent(15) {
                records.push(aaaa(name, "2001:db8::1"));
            }
            if self.percent(25) {
                records.push(txt(name, 1));
            }
            for chance in [40, 20] {
                if self.percent(chance) {
                    records.push(mx(name, self.host()));
                }
            }
            // BIND ignores an NS record of a wildcard.
            let delegation = !name.starts_with('*') && self.percent(15);
            let count = if zone {
                1 + self.below(3)
            } else {
                delegation.into()
            };
            for _ in 0..count {
                let host = match self.percent(50) {
                    true => "ns.lab.example.com.",
                    false => self.host(),
                };
                records.push(ns(name, ttl, host));
            }
            for record in &mut records {
                record.ttl = ttl;
            }
            for place in (1..records.len()).rev() {
                if records[..place].contains(&records[place]) {
                    records.remove(place);
                }
            }
            records
        }
    }

    fn is_server(record: &record::Record) -> bool {
        record.rtype == RecordType::NS && record.name == origin()
    }

    /// Leaves out most of the records of a type, MX records or NS records of the
    /// zone, that a server refuses for their hosts, where it has the `kept`
    /// records too, and gives a zone without NS records one.
    fn drop_hosts_without_address(
        records: &mut Vec<record::Record>,
        kept: &[record::Record],
        types: &[RecordType],
    ) {
        let server = Server::new(&[records, kept].concat());
        records.retain(|record| match &record.rdata {
            _ if !types.contains(&record.rtype) => true,
            RData::MX(mx) => server.takes(mx.exchange(), true),
            RData::NS(ns) if is_server(record) => server.takes(&ns.0, false),
            _ => true,
        });
        if !records.iter().any(is_server) {
            records.push(ns("example.com.", 3600, "ns1.example.net."));
        }
    }

    const RANDOM_CASES: usize = 500;

    const NAMES: [&str; 11] = [
        "example.com.",
        "mail.example.com.",
        "mx1.example.com.",
        "mx2.example.com.",
        "lab.example.com.",
        "mail.lab.example.com.",
        "ns.lab.example.com.",
        "x.ns.lab.example.com.",
        "*.example.com.",
        "*.lab.example.com.",
        "www.example.com.",
    ];

    /// What the server takes as one update, it takes split. The seed and the
    /// number of the cases are such that this fails without any one of the needs
    /// of [`needs`] or of the ways of [`Hosts::ways`].
    #[test]
    fn splits_random_changes_into_updates_that_a_server_takes() {
        let mut random = Random(43);
        let mut split = 0;
        for case in 0..RANDOM_CASES {
            let mut current = vec![soa(7, 3600)];
            let mut desired = vec![soa(0, if random.percent(20) { 300 } else { 3600 })];
            for name in NAMES {
                let before = random.records(name);
                let mut after = before.clone();
                match random.below(10) {
                    0..4 => {}
                    4..6 => after
                        .iter_mut()
                        .for_each(|record| record.ttl = 10_800 - record.ttl),
                    _ => after = random.records(name),
                }
                current.extend(before);
                desired.extend(after);
            }
            let rules = random.below(4);
            let keeps: Vec<_> = (0..rules).map(|_| random.keep_rule()).collect();
            // A server has MX records whose hosts have lost their addresses.
            drop_hosts_without_address(&mut current, &[], &[RecordType::NS]);
            let kept: Vec<_> = current
                .iter()
                .filter(|record| is_kept(record, &keeps))
                .cloned()
                .collect();
            drop_hosts_without_address(&mut desired, &kept, &[RecordType::MX, RecordType::NS]);
            // The server then keeps the last one that it has.
            if random.percent(20) {
                desired.retain(|record| !is_server(record));
            }
            random.shuffle(&mut current);
            random.shuffle(&mut desired);
            // A server has no zone whose name servers have no address.
            if Server::new(&current).check_name_servers().is_err() {
                continue;
            }
            let updates = apply_to_server(&format!("case {case}"), &current, &desired, &keeps);
            split += usize::from(updates.is_some_and(|updates| updates > 1));
        }
        assert!(split > RANDOM_CASES / 2, "only {split} cases were split");
    }
}
