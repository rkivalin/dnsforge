use std::cell::RefCell;
use std::rc::Rc;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use hickory_proto::rr::rdata::*;
use hickory_proto::rr::{Name, RData, RecordType};
use rhai::{Dynamic, Engine, EvalAltResult, Map, RhaiNativeFunc};

use crate::dns::name;
use crate::dns::record::{KeepRule, Record, ZoneDefinition};

/// The greatest TTL and the greatest timer of an SOA record, in seconds
/// (RFC 2181, section 8).
const MAX_SECONDS: i64 = i32::MAX as i64;

/// The greatest number of a field of 16 bits.
const MAX_U16: i64 = u16::MAX as i64;

/// The keys of the map that `soa()` takes.
const TIMERS: [&str; 4] = ["refresh", "retry", "expire", "minimum"];

/// Mutable state accumulated during script evaluation.
#[derive(Debug, Default)]
pub struct ScriptState {
    /// Current DNS server address.
    server: Option<String>,
    /// Current default TTL.
    ttl: u32,
    /// Zones defined so far, with the last one being the "active" zone.
    zones: Vec<ZoneDefinition>,
}

impl ScriptState {
    fn current_zone_mut(&mut self) -> std::result::Result<&mut ZoneDefinition, Box<EvalAltResult>> {
        self.zones
            .last_mut()
            .ok_or_else(|| "no zone defined yet; call zone() first".into())
    }

    fn add_record(
        &mut self,
        name: &str,
        rtype: RecordType,
        rdata: RData,
    ) -> std::result::Result<(), Box<EvalAltResult>> {
        let ttl = self.ttl;
        let zone = self.current_zone_mut()?;
        zone.records.push(Record {
            name: name::parse_in_zone(name, &zone.name)?,
            ttl,
            rtype,
            rdata,
        });
        Ok(())
    }

    fn start_zone(
        &mut self,
        domain: &str,
        key_name: &str,
        view: Option<&str>,
    ) -> std::result::Result<(), Box<EvalAltResult>> {
        let server = self.server.clone().ok_or_else(|| -> Box<EvalAltResult> {
            "no server defined; call server() before zone()".into()
        })?;
        let name = name::parse_absolute(domain)?;
        self.ttl = 3600;
        self.zones.push(ZoneDefinition {
            server,
            domain: domain.to_string(),
            name,
            key_name: key_name.to_string(),
            view: view.map(str::to_string),
            records: Vec::new(),
            keeps: Vec::new(),
        });
        Ok(())
    }

    fn set_ttl(&mut self, ttl: u32) -> std::result::Result<(), Box<EvalAltResult>> {
        if self.zones.is_empty() {
            return Err("no zone defined yet; call ttl() after zone()".into());
        }
        self.ttl = ttl;
        Ok(())
    }

    fn add_txt(
        &mut self,
        name: &str,
        strings: &[&str],
    ) -> std::result::Result<(), Box<EvalAltResult>> {
        let txt = TXT::new(strings.iter().map(|s| s.to_string()).collect());
        self.add_record(name, RecordType::TXT, RData::TXT(txt))
    }

    /// Consume state into final zone definitions.
    pub fn into_zones(self) -> Vec<ZoneDefinition> {
        self.zones
    }
}

type SharedState = Rc<RefCell<ScriptState>>;

/// The number that a script gives for `parameter` of `function`, as the type of
/// its field, unless it is outside the range from 0 to `max`.
fn in_range<T: TryFrom<i64>>(
    function: &str,
    parameter: &str,
    number: i64,
    max: i64,
) -> std::result::Result<T, Box<EvalAltResult>> {
    T::try_from(number)
        .ok()
        .filter(|_| (0..=max).contains(&number))
        .ok_or_else(|| {
            format!("invalid number {number} for '{parameter}' of {function}(); use 0 to {max}")
                .into()
        })
}

/// Parses the issuer of a CAA record: a domain, whose value has no final dot,
/// or `;` for none (RFC 8659, section 4.2).
///
/// hickory decides which domains it takes, as it makes the text of the value
/// from the name. The error of one that it refuses is that of other names.
fn parse_issuer(s: &str) -> std::result::Result<Option<Name>, Box<EvalAltResult>> {
    let invalid = || {
        format!(
            "invalid CAA value '{s}'; use the domain of a certificate authority, without \
             parameters, or ';' to allow none"
        )
    };
    match s {
        ";" => return Ok(None),
        "" | "." => return Err(invalid().into()),
        _ => {}
    }
    match Name::from_ascii(s) {
        Ok(mut issuer) => {
            issuer.set_fqdn(false);
            Ok(Some(issuer))
        }
        Err(_) if s.contains(';') => Err(invalid().into()),
        Err(_) => {
            let error = name::parse_absolute(s).err();
            Err(error.unwrap_or_else(invalid).into())
        }
    }
}

/// Parses the type of a keep rule, in upper or lower case: a record type, such
/// as `TXT`, or `ANY` for every type.
///
/// It refuses `*`, which is a label in the name of the rule, and the types that
/// no record of a zone has: those of a question or of a message (RFC 6895,
/// section 3.1).
fn parse_type(s: &str) -> std::result::Result<RecordType, Box<EvalAltResult>> {
    use RecordType::{AXFR, IXFR, OPT, TSIG, ZERO};

    if s == "*" {
        return Err("unknown record type '*'; use 'ANY' to keep every type".into());
    }
    match s.to_ascii_uppercase().parse() {
        Ok(AXFR | IXFR | OPT | TSIG | ZERO) | Err(_) => {
            Err(format!("unknown record type '{s}'").into())
        }
        Ok(rtype) => Ok(rtype),
    }
}

/// A function that a zone script may call, with what the reference of
/// dnsforge says of it.
#[cfg_attr(
    not(test),
    allow(dead_code, reason = "the reference, which the tests write, reads them")
)]
pub struct Function {
    /// The name that a script calls it by.
    pub name: &'static str,
    /// Each signature that it takes, as a script writes the call:
    /// `zone(domain, key_name)`.
    pub signatures: &'static [&'static str],
    /// What it does, in sentences with code in backticks.
    pub description: &'static str,
    /// What it returns, for a function that returns something.
    pub returns: Option<&'static str>,
    /// Registers a function for each of its signatures.
    register: fn(&mut Registration<'_>),
}

/// The registration of a function of [`FUNCTIONS`] on an engine, by its name.
struct Registration<'a> {
    engine: &'a mut Engine,
    name: &'static str,
    state: &'a SharedState,
}

impl Registration<'_> {
    /// The state that the script builds.
    fn state(&self) -> SharedState {
        Rc::clone(self.state)
    }

    /// Registers `func` as one of the signatures of the function.
    fn signature<A: 'static, const N: usize, const X: bool, R: Clone + 'static, const F: bool>(
        &mut self,
        func: impl RhaiNativeFunc<A, N, X, R, F> + 'static,
    ) {
        self.engine.register_fn(self.name, func);
    }
}

/// The functions that a zone script may call besides Rhai's own, in the
/// order of `doc/zones.md`, with what the reference says of each.
/// [`register_builtins`] registers what this table has, and nothing else.
pub const FUNCTIONS: &[Function] = &[
    Function {
        name: "server",
        signatures: &["server(addr)"],
        description: "Sets the DNS server of the zones that follow: a host name or an IPv4 \
                      address, with `:` and a port if it isn't 53, or an IPv6 address in \
                      brackets with its port, as in `[2001:db8::53]:53`.",
        returns: None,
        register: |f| {
            let st = f.state();
            f.signature(move |addr: &str| {
                st.borrow_mut().server = Some(addr.to_string());
            });
        },
    },
    Function {
        name: "zone",
        signatures: &["zone(domain, key_name)", "zone(domain, key_name, view)"],
        description: "Starts the zone `domain`, or its view `view` on a server with split views, \
                      on the server that the last `server()` named and with the TSIG key \
                      `key_name` of the keystore. The records that follow belong to it, with a \
                      TTL of 3600 until a `ttl()`.",
        returns: None,
        register: |f| {
            let st = f.state();
            f.signature(
                move |domain: &str,
                      key_name: &str|
                      -> std::result::Result<(), Box<EvalAltResult>> {
                    st.borrow_mut().start_zone(domain, key_name, None)
                },
            );
            let st = f.state();
            f.signature(
                move |domain: &str,
                      key_name: &str,
                      view: &str|
                      -> std::result::Result<(), Box<EvalAltResult>> {
                    st.borrow_mut().start_zone(domain, key_name, Some(view))
                },
            );
        },
    },
    Function {
        name: "ttl",
        signatures: &["ttl(seconds)"],
        description: "Sets the TTL of the records that follow, in seconds from 0 to \
                      2147483647, up to the next `ttl()` or `zone()`. It needs a `zone()` \
                      before it.",
        returns: None,
        register: |f| {
            let st = f.state();
            f.signature(
                move |seconds: i64| -> std::result::Result<(), Box<EvalAltResult>> {
                    let ttl = in_range("ttl", "seconds", seconds, MAX_SECONDS)?;
                    st.borrow_mut().set_ttl(ttl)
                },
            );
        },
    },
    Function {
        name: "a",
        signatures: &["a(name, ip)"],
        description: "Adds an A record of `name` with the IPv4 address `ip`.",
        returns: None,
        register: |f| {
            let st = f.state();
            f.signature(
                move |name: &str, ip: &str| -> std::result::Result<(), Box<EvalAltResult>> {
                    let addr = ip.parse().map_err(|e| -> Box<EvalAltResult> {
                        format!("invalid IPv4 address '{ip}': {e}").into()
                    })?;
                    st.borrow_mut()
                        .add_record(name, RecordType::A, RData::A(A(addr)))
                },
            );
        },
    },
    Function {
        name: "aaaa",
        signatures: &["aaaa(name, ip6)"],
        description: "Adds an AAAA record of `name` with the IPv6 address `ip6`.",
        returns: None,
        register: |f| {
            let st = f.state();
            f.signature(
                move |name: &str, ip6: &str| -> std::result::Result<(), Box<EvalAltResult>> {
                    let addr = ip6.parse().map_err(|e| -> Box<EvalAltResult> {
                        format!("invalid IPv6 address '{ip6}': {e}").into()
                    })?;
                    st.borrow_mut()
                        .add_record(name, RecordType::AAAA, RData::AAAA(AAAA(addr)))
                },
            );
        },
    },
    Function {
        name: "cname",
        signatures: &["cname(name, target)"],
        description: "Adds a CNAME record that makes `name` an alias of `target`.",
        returns: None,
        register: |f| {
            let st = f.state();
            f.signature(
                move |name: &str, target: &str| -> std::result::Result<(), Box<EvalAltResult>> {
                    let target = name::parse_absolute(target)?;
                    st.borrow_mut()
                        .add_record(name, RecordType::CNAME, RData::CNAME(CNAME(target)))
                },
            );
        },
    },
    Function {
        name: "mx",
        signatures: &["mx(name, priority, target)"],
        description: "Adds an MX record of `name`, which sends its mail to the host `target`. \
                      Mail goes to the hosts of the lowest `priority` first, which is from 0 to \
                      65535.",
        returns: None,
        register: |f| {
            let st = f.state();
            f.signature(
                move |name: &str,
                      priority: i64,
                      target: &str|
                      -> std::result::Result<(), Box<EvalAltResult>> {
                    let priority = in_range("mx", "priority", priority, MAX_U16)?;
                    let mx = MX::new(priority, name::parse_absolute(target)?);
                    st.borrow_mut()
                        .add_record(name, RecordType::MX, RData::MX(mx))
                },
            );
        },
    },
    Function {
        name: "ns",
        signatures: &["ns(target)", "ns(name, target)"],
        description: "With `target` alone, adds an NS record of the zone itself, which names \
                      `target` as one of its name servers. With `name`, it delegates `name` to \
                      the name server `target`.",
        returns: None,
        register: |f| {
            let st = f.state();
            f.signature(
                move |target: &str| -> std::result::Result<(), Box<EvalAltResult>> {
                    let name = name::parse_absolute(target)?;
                    st.borrow_mut()
                        .add_record("@", RecordType::NS, RData::NS(NS(name)))
                },
            );
            let st = f.state();
            f.signature(
                move |name: &str, target: &str| -> std::result::Result<(), Box<EvalAltResult>> {
                    let target = name::parse_absolute(target)?;
                    st.borrow_mut()
                        .add_record(name, RecordType::NS, RData::NS(NS(target)))
                },
            );
        },
    },
    Function {
        name: "txt",
        signatures: &[
            "txt(name, s1)",
            "txt(name, s1, s2)",
            "txt(name, s1, s2, s3)",
            "txt(name, s1, s2, s3, s4)",
        ],
        description: "Adds a TXT record of `name` with the strings after it, one to four, each \
                      of 255 bytes at most.",
        returns: None,
        register: |f| {
            let st = f.state();
            f.signature(
                move |name: &str, s1: &str| -> std::result::Result<(), Box<EvalAltResult>> {
                    st.borrow_mut().add_txt(name, &[s1])
                },
            );
            let st = f.state();
            f.signature(
                move |name: &str,
                      s1: &str,
                      s2: &str|
                      -> std::result::Result<(), Box<EvalAltResult>> {
                    st.borrow_mut().add_txt(name, &[s1, s2])
                },
            );
            let st = f.state();
            f.signature(
                move |name: &str,
                      s1: &str,
                      s2: &str,
                      s3: &str|
                      -> std::result::Result<(), Box<EvalAltResult>> {
                    st.borrow_mut().add_txt(name, &[s1, s2, s3])
                },
            );
            let st = f.state();
            f.signature(
                move |name: &str,
                      s1: &str,
                      s2: &str,
                      s3: &str,
                      s4: &str|
                      -> std::result::Result<(), Box<EvalAltResult>> {
                    st.borrow_mut().add_txt(name, &[s1, s2, s3, s4])
                },
            );
        },
    },
    Function {
        name: "srv",
        signatures: &["srv(name, priority, weight, port, target)"],
        description: "Adds an SRV record of `name`, which offers the service at `port` of the \
                      host `target`. Clients try the hosts of the lowest `priority` first, and \
                      share those of one priority by their `weight`. The three numbers are from \
                      0 to 65535.",
        returns: None,
        register: |f| {
            let st = f.state();
            f.signature(
                move |name: &str,
                      priority: i64,
                      weight: i64,
                      port: i64,
                      target: &str|
                      -> std::result::Result<(), Box<EvalAltResult>> {
                    let srv = SRV::new(
                        in_range("srv", "priority", priority, MAX_U16)?,
                        in_range("srv", "weight", weight, MAX_U16)?,
                        in_range("srv", "port", port, MAX_U16)?,
                        name::parse_absolute(target)?,
                    );
                    st.borrow_mut()
                        .add_record(name, RecordType::SRV, RData::SRV(srv))
                },
            );
        },
    },
    Function {
        name: "caa",
        signatures: &["caa(name, tag, value)"],
        description: "Adds a CAA record of `name` that lets the certificate authority of the \
                      domain `value` issue its certificates, with the tag `issue`, or its \
                      wildcard certificates, with `issuewild`. The `value` `\";\"` lets no \
                      certificate authority issue them.",
        returns: None,
        register: |f| {
            let st = f.state();
            f.signature(
                move |name: &str,
                      tag: &str,
                      value: &str|
                      -> std::result::Result<(), Box<EvalAltResult>> {
                    let new = match tag {
                        "issue" => CAA::new_issue,
                        "issuewild" => CAA::new_issuewild,
                        _ => {
                            return Err(format!(
                                "unsupported CAA tag '{tag}'; use 'issue' or 'issuewild'"
                            )
                            .into());
                        }
                    };
                    let caa = new(false, parse_issuer(value)?, vec![]);
                    st.borrow_mut()
                        .add_record(name, RecordType::CAA, RData::CAA(caa))
                },
            );
        },
    },
    Function {
        name: "openpgpkey",
        signatures: &["openpgpkey(name, key)"],
        description: "Adds an OPENPGPKEY record of `name` with the OpenPGP key `key`, in \
                      base64, whose white space it leaves out.",
        returns: None,
        register: |f| {
            let st = f.state();
            f.signature(
                move |name: &str, key: &str| -> std::result::Result<(), Box<EvalAltResult>> {
                    let stripped: String = key.chars().filter(|c| !c.is_whitespace()).collect();
                    let bytes = BASE64
                        .decode(&stripped)
                        .map_err(|e| -> Box<EvalAltResult> {
                            format!("invalid base64 OPENPGPKEY data: {e}").into()
                        })?;
                    let pgp = OPENPGPKEY::new(bytes);
                    st.borrow_mut()
                        .add_record(name, RecordType::OPENPGPKEY, RData::OPENPGPKEY(pgp))
                },
            );
        },
    },
    Function {
        name: "soa",
        signatures: &["soa(mname, rname, params)"],
        description: "Describes the SOA record of the zone: its primary name server `mname`, \
                      the mailbox `rname` of its administrator, with a dot for its `@` and \
                      `\\\\.` for a dot before it, and a map `params` of its timers in \
                      seconds, `refresh`, `retry`, `expire` and `minimum`, each from 0 to \
                      2147483647, which default to 43200, 7200, 1209600 and 3600. Any other key is an error. The script gives no serial: dnsforge sends a changed \
                      SOA record with the server's serial plus one.",
        returns: None,
        register: |f| {
            let st = f.state();
            f.signature(
                move |mname: &str,
                      rname: &str,
                      params: Map|
                      -> std::result::Result<(), Box<EvalAltResult>> {
                    check_timers(&params)?;
                    // The serial is the server's: the comparison ignores this one
                    let soa = SOA::new(
                        name::parse_absolute(mname)?,
                        name::parse_absolute(rname)?,
                        0,
                        timer(&params, "refresh", 43200)?,
                        timer(&params, "retry", 7200)?,
                        timer(&params, "expire", 1209600)?,
                        timer(&params, "minimum", 3600)?,
                    );
                    st.borrow_mut()
                        .add_record("@", RecordType::SOA, RData::SOA(soa))
                },
            );
        },
    },
    Function {
        name: "keep",
        signatures: &["keep(name, rtype)"],
        description: "Keeps the records of `name` that something else manages: dnsforge \
                      never deletes those of the type `rtype`, such as `\"TXT\"`, or of \
                      every type with `\"ANY\"`.",
        returns: None,
        register: |f| {
            let st = f.state();
            f.signature(
                move |name: &str, rtype: &str| -> std::result::Result<(), Box<EvalAltResult>> {
                    let rtype = parse_type(rtype)?;
                    let mut s = st.borrow_mut();
                    let zone = s.current_zone_mut()?;
                    let name = name::parse_in_zone(name, &zone.name)?;
                    zone.keeps.push(KeepRule { name, rtype });
                    Ok(())
                },
            );
        },
    },
    Function {
        name: "env",
        signatures: &["env(key)", "env(key, default)"],
        description: "Reads the variable `key` of the environment that dnsforge runs in.",
        returns: Some(
            "The value of the variable, a string, or when it isn't set, `default`, or `()` \
             without one.",
        ),
        register: |f| {
            f.signature(|key: &str| -> Dynamic {
                match std::env::var(key) {
                    Ok(val) => Dynamic::from(val),
                    Err(_) => Dynamic::UNIT,
                }
            });
            f.signature(|key: &str, default: &str| -> String {
                std::env::var(key).unwrap_or_else(|_| default.to_string())
            });
        },
    },
];

/// Registers the functions of [`FUNCTIONS`] on the Rhai engine, with the
/// state that the script builds.
pub fn register_builtins(engine: &mut Engine, state: SharedState) {
    for function in FUNCTIONS {
        (function.register)(&mut Registration {
            engine,
            name: function.name,
            state: &state,
        });
    }
}

/// Refuses parameters of `soa()` with a key that is none of [`TIMERS`].
fn check_timers(params: &Map) -> std::result::Result<(), Box<EvalAltResult>> {
    match params.keys().find(|key| !TIMERS.contains(&key.as_str())) {
        Some(key) => Err(format!(
            "unknown SOA parameter '{key}'; use 'refresh', 'retry', 'expire' or 'minimum'"
        )
        .into()),
        None => Ok(()),
    }
}

/// The timer `key` of the parameters of `soa()`, in seconds, or `default` if
/// they leave it out.
fn timer<T: TryFrom<i64>>(
    params: &Map,
    key: &str,
    default: i64,
) -> std::result::Result<T, Box<EvalAltResult>> {
    let seconds = match params.get(key) {
        Some(value) => value.as_int().map_err(|_| -> Box<EvalAltResult> {
            format!("SOA parameter '{key}' must be an integer").into()
        })?,
        None => default,
    };
    in_range("soa", key, seconds, MAX_SECONDS)
}

#[cfg(test)]
pub(crate) mod tests {
    use std::collections::BTreeSet;

    use hickory_proto::serialize::binary::{BinDecoder, BinEncodable, Restrict};

    use super::*;
    use crate::diff::compute_changes;
    use crate::dns::record::format_rdata;

    /// The name of the function that `signature` calls and the number of its
    /// arguments, as in `zone` and 2 for `zone(domain, key_name)`.
    pub(crate) fn call(signature: &str) -> (&str, usize) {
        let (name, arguments) = signature
            .strip_suffix(')')
            .and_then(|call| call.split_once('('))
            .unwrap_or_else(|| panic!("{signature:?} isn't a call"));
        let count = match arguments.trim() {
            "" => 0,
            arguments => arguments.split(',').count(),
        };
        (name, count)
    }

    /// The name and the number of arguments of each function that a zone
    /// script may call, with Rhai's own functions if `standard`.
    pub(crate) fn registered(standard: bool) -> Vec<(String, usize)> {
        let mut engine = Engine::new();
        register_builtins(&mut engine, SharedState::default());
        let mut functions = engine.collect_fn_metadata(
            None,
            |info| Some((info.metadata.name.to_string(), info.metadata.num_params)),
            standard,
        );
        functions.sort();
        functions
    }

    /// What `all` has that `these` doesn't, as many times as it has it more.
    fn without<T: Clone + PartialEq>(all: &[T], these: &[T]) -> Vec<T> {
        let mut these = these.to_vec();
        all.iter()
            .filter(|item| match these.iter().position(|each| each == *item) {
                Some(at) => {
                    these.remove(at);
                    false
                }
                None => true,
            })
            .cloned()
            .collect()
    }

    /// The zone `example.com` that `calls` describe.
    fn zone(calls: &str) -> ZoneDefinition {
        let state = SharedState::default();
        let mut engine = Engine::new();
        register_builtins(&mut engine, state.clone());
        engine
            .run(&format!(
                r#"server("192.0.2.53"); zone("example.com", "example-key"); {calls}"#
            ))
            .unwrap_or_else(|e| panic!("{calls}: {e}"));
        state.take().into_zones().remove(0)
    }

    /// The records that `calls` add to the zone `example.com`.
    fn records(calls: &str) -> Vec<Record> {
        zone(calls).records
    }

    /// `record` as a zone transfer gives it: its data written to the wire and
    /// read back.
    fn from_server(record: &Record) -> Record {
        let bytes = record.rdata.to_bytes().unwrap();
        let length = Restrict::new(bytes.len() as u16);
        let rdata = RData::read(&mut BinDecoder::new(&bytes), record.rtype, length).unwrap();
        Record {
            rdata,
            ..record.clone()
        }
    }

    #[test]
    fn takes_a_target_with_and_without_its_final_dot_or_in_another_case_as_one_name() {
        for (with, without) in [
            (
                r#"cname("www", "web.example.com.")"#,
                r#"cname("www", "web.example.com")"#,
            ),
            (
                r#"mx("@", 10, "mail.example.com.")"#,
                r#"mx("@", 10, "mail.example.com")"#,
            ),
            (r#"ns("ns1.example.com.")"#, r#"ns("ns1.example.com")"#),
            (
                r#"ns("lab", "ns1.example.net.")"#,
                r#"ns("lab", "ns1.example.net")"#,
            ),
            (
                r#"srv("_sip._tcp", 10, 60, 5060, "sip.example.com.")"#,
                r#"srv("_sip._tcp", 10, 60, 5060, "sip.example.com")"#,
            ),
            (
                r#"soa("ns1.example.com.", "admin.example.com.", #{})"#,
                r#"soa("ns1.example.com", "admin.example.com", #{})"#,
            ),
            (r#"cname("www", "mail.")"#, r#"cname("www", "mail")"#),
        ] {
            let upper = without
                .replace("example", "EXAMPLE")
                .replace("mail", "MAIL");
            let server: Vec<Record> = records(with).iter().map(from_server).collect();
            for calls in [with, without, &upper] {
                let changes = compute_changes(&records(calls), &server, &[]);
                assert!(
                    changes.is_empty(),
                    "{calls} differs from {with} on the server: {changes:?}"
                );
            }
        }
    }

    #[test]
    fn takes_the_punycode_form_of_a_name_as_the_server_has_it() {
        for call in [
            r#"a("xn--bcher-kva", "192.0.2.10")"#,
            r#"cname("www", "xn--bcher-kva.example.net.")"#,
            r#"mx("@", 10, "xn--bcher-kva.example.net.")"#,
            r#"ns("lab", "xn--bcher-kva.example.net.")"#,
            r#"srv("_sip._tcp", 1, 2, 3, "xn--bcher-kva.example.net.")"#,
            r#"soa("xn--bcher-kva.example.net.", "admin.xn--bcher-kva.example.net.", #{})"#,
        ] {
            let script = records(call);
            let server: Vec<Record> = script.iter().map(from_server).collect();
            let shown = server[0].to_string();
            assert!(shown.contains("xn--bcher-kva.example."), "{shown}");
            let changes = compute_changes(&script, &server, &[]);
            assert!(changes.is_empty(), "{call}: {changes:?}");
        }
    }

    #[test]
    fn refuses_a_name_that_is_not_in_ascii_and_asks_for_its_punycode_form() {
        for call in [
            r#"zone("bücher.example", "example-key")"#,
            r#"a("bücher", "192.0.2.10")"#,
            r#"txt("www.bücher.example.com.", "text")"#,
            r#"cname("www", "bücher.example.net.")"#,
            r#"soa("ns1.example.com.", "admin.bücher.example.net.", #{})"#,
            r#"caa("@", "issue", "bücher.example.net")"#,
            r#"keep("bücher", "TXT")"#,
        ] {
            let mut engine = Engine::new();
            register_builtins(&mut engine, SharedState::default());
            let error = engine
                .run(&format!(
                    r#"server("192.0.2.53"); zone("example.com", "example-key"); {call}"#
                ))
                .expect_err(call)
                .to_string();
            assert!(
                error.contains("invalid DNS name '") && error.contains("xn--bcher-kva for bücher"),
                "{call}: {error}"
            );
        }
    }

    /// The labels of a name with their case, which a comparison of two `Name`
    /// doesn't see.
    fn labels(name: &Name) -> Vec<&[u8]> {
        name.iter().collect()
    }

    #[test]
    fn takes_the_labels_of_a_name_with_any_character_that_the_dns_has() {
        let zone = zone(
            r#"ns("0/25", "ns1.0/25.example.net."); keep("a\\032b", "TXT"); a("\\@", "192.0.2.1");
               soa("ns1.example.com.", "first\\.last.example.com.", #{}); a("a@b", "192.0.2.1");"#,
        );
        let [ns, at, soa, inside] = &zone.records[..] else {
            panic!("expected four records: {:?}", zone.records);
        };
        assert_eq!(labels(&ns.name), [&b"0/25"[..], b"example", b"com"]);
        assert_eq!(
            ns.to_string(),
            "0/25.example.com. 3600 IN NS ns1.0/25.example.net."
        );
        assert_eq!(labels(&at.name), [&b"@"[..], b"example", b"com"]);
        assert_eq!(labels(&inside.name), [&b"a@b"[..], b"example", b"com"]);
        let mailbox = soa.rdata.as_soa().unwrap().rname();
        assert_eq!(labels(mailbox), [&b"first.last"[..], b"example", b"com"]);
        let kept = &zone.keeps[0].name;
        assert_eq!(labels(kept), [&b"a b"[..], b"example", b"com"]);
    }

    #[test]
    fn keeps_the_case_of_a_name_and_of_its_zone_as_the_script_writes_them() {
        let state = SharedState::default();
        let mut engine = Engine::new();
        register_builtins(&mut engine, state.clone());
        engine
            .run(
                r#"server("192.0.2.53"); zone("Example.com", "example-key");
                   a("WWW", "192.0.2.10"); a("@", "192.0.2.10"); a("Mail.EXAMPLE.com.", "192.0.2.10");
                   keep("Lab", "TXT");"#,
            )
            .unwrap();
        let zone = state.take().into_zones().remove(0);
        let expected = [
            &[&b"WWW"[..], b"Example", b"com"][..],
            &[b"Example", b"com"],
            &[b"Mail", b"EXAMPLE", b"com"],
        ];
        for (record, expected) in zone.records.iter().zip(expected) {
            assert_eq!(labels(&record.name), expected);
        }
        assert_eq!(labels(&zone.name), [&b"Example"[..], b"com"]);
        assert_eq!(
            labels(&zone.keeps[0].name),
            [&b"Lab"[..], b"Example", b"com"]
        );
    }

    #[test]
    fn sends_the_case_of_a_target_but_for_that_of_an_srv_record() {
        for (call, sent) in [
            (r#"cname("www", "Web.Example.net.")"#, "Web.Example.net."),
            (r#"mx("@", 10, "Mx.Example.net.")"#, "10 Mx.Example.net."),
            (r#"ns("Ns1.Example.net.")"#, "Ns1.Example.net."),
            (
                r#"soa("Ns1.Example.net.", "Admin.Example.net.", #{})"#,
                "Ns1.Example.net. Admin.Example.net. 0 43200 7200 1209600 3600",
            ),
            // hickory writes this one in lower case.
            (
                r#"srv("_sip._tcp", 1, 2, 3, "Sip.Example.net.")"#,
                "1 2 3 sip.example.net.",
            ),
        ] {
            let record = from_server(&records(call)[0]);
            assert_eq!(format_rdata(&record.rdata), sent, "{call}");
        }
    }

    #[test]
    fn takes_a_zone_with_a_slash_in_its_name() {
        let state = SharedState::default();
        let mut engine = Engine::new();
        register_builtins(&mut engine, state.clone());
        engine
            .run(
                r#"server("192.0.2.53"); zone("0/25.2.0.192.in-addr.arpa", "example-key", "lab");
                   ns("@", "ns1.example.com."); cname("1", "www.example.com.");"#,
            )
            .unwrap();
        let zone = state.take().into_zones().remove(0);
        assert_eq!(zone.label(), "0/25.2.0.192.in-addr.arpa/lab");
        assert_eq!(labels(&zone.name)[..2], [&b"0/25"[..], b"2"]);
        assert_eq!(zone.records[0].name, zone.name);
        assert_eq!(
            zone.records[1].to_string(),
            "1.0/25.2.0.192.in-addr.arpa. 3600 IN CNAME www.example.com."
        );
    }

    #[test]
    fn refuses_what_is_no_name_at_the_line_of_the_call() {
        for (call, message) in [
            (r#"a("a..b", "192.0.2.10")"#, "'a..b': a label is empty"),
            (r#"a("", "192.0.2.10")"#, "'': it is empty; '@'"),
            (r#"keep("a b", "TXT")"#, "'a b': a space"),
            (r#"keep("a\\25", "TXT")"#, "'a\\25': '\\25'"),
            (r#"cname("www", ".a")"#, "'.a': a label is empty"),
            (r#"cname("www", "@")"#, "'@': '@' is the zone only"),
            (r#"mx("@", 10, "a b")"#, "'a b': a space"),
            (r#"ns("a..b")"#, "'a..b': a label is empty"),
            (r#"ns("lab", "a..b")"#, "'a..b': a label is empty"),
            (r#"srv("_x._tcp", 0, 0, 0, "")"#, "'': it is empty; '.'"),
            (
                r#"soa("a..b", "a.example.com.", #{})"#,
                "'a..b': a label is empty",
            ),
            (r#"soa("a.example.com.", "", #{})"#, "'': it is empty; '.'"),
            (r#"zone("a..b", "example-key")"#, "'a..b': a label is empty"),
            (r#"zone("", "example-key")"#, "'': it is empty; '.'"),
        ] {
            let mut engine = Engine::new();
            register_builtins(&mut engine, SharedState::default());
            let error = engine
                .run(&format!(
                    "server(\"192.0.2.53\");\nzone(\"example.com\", \"example-key\");\n{call};"
                ))
                .expect_err(call);
            assert_eq!(error.position().line(), Some(3), "{call}: {error}");
            let error = error.to_string();
            let expected = format!("invalid DNS name {message}");
            assert!(error.contains(&expected), "{call}: {error}");
        }
    }

    #[test]
    fn finds_the_same_record_in_two_cases_on_the_server_once() {
        let twice = records(r#"a("WWW", "192.0.2.10"); a("www", "192.0.2.10");"#);
        assert_eq!(twice.len(), 2);
        let server = records(r#"a("wwW", "192.0.2.10");"#);
        assert!(compute_changes(&twice, &server, &[]).is_empty());
        assert_eq!(compute_changes(&twice, &[], &[]).len(), 2);
    }

    #[test]
    fn writes_the_issuer_of_a_caa_record_without_a_final_dot() {
        for tag in ["issue", "issuewild"] {
            let with = records(&format!(r#"caa("@", "{tag}", "ca.example.net.")"#));
            let without = records(&format!(r#"caa("@", "{tag}", "ca.example.net")"#));
            assert_eq!(with, without);
            let RData::CAA(caa) = &with[0].rdata else {
                panic!("expected a CAA record: {with:?}");
            };
            assert_eq!(caa.raw_value(), b"ca.example.net");
            assert_eq!(with, [from_server(&with[0])]);
        }
    }

    #[test]
    fn writes_a_caa_record_that_allows_no_issuer_as_the_server_has_it() {
        for tag in ["issue", "issuewild"] {
            let script = records(&format!(r#"caa("@", "{tag}", ";")"#));
            let RData::CAA(caa) = &script[0].rdata else {
                panic!("expected a CAA record: {script:?}");
            };
            assert_eq!(caa.raw_value(), b";");
            let changes = compute_changes(&script, &[from_server(&script[0])], &[]);
            assert!(changes.is_empty(), "{tag}: {changes:?}");
        }
    }

    #[test]
    fn refuses_an_empty_issuer_and_the_root_and_names_the_value_that_allows_none() {
        for value in ["", "."] {
            let error = parse_issuer(value).unwrap_err().to_string();
            assert!(
                error.contains(&format!("invalid CAA value '{value}'")) && error.contains("';'"),
                "{error}"
            );
        }
    }

    #[test]
    fn takes_the_issuer_of_a_caa_record_in_another_case_as_one_and_sends_the_scripts() {
        for tag in ["issue", "issuewild"] {
            let script = records(&format!(r#"caa("@", "{tag}", "CA.Example.net")"#));
            let server = records(&format!(r#"caa("@", "{tag}", "ca.example.net")"#));
            let server = [from_server(&server[0])];
            assert!(compute_changes(&script, &server, &[]).is_empty(), "{tag}");

            let changes = compute_changes(&script, &[], &[]);
            let RData::CAA(caa) = &changes[0].record().rdata else {
                panic!("expected a CAA record: {changes:?}");
            };
            assert_eq!(caa.raw_value(), b"CA.Example.net");
        }
    }

    #[test]
    fn says_what_is_wrong_with_an_issuer_in_the_words_of_other_names() {
        let long = "x".repeat(64);
        for name in [
            "ca..example.net",
            ".net",
            "a b",
            "ca\\256",
            "@",
            "bücher",
            &long,
        ] {
            assert_eq!(
                parse_issuer(name).unwrap_err().to_string(),
                format!("Runtime error: {}", name::parse_absolute(name).unwrap_err())
            );
        }
        for value in [
            "ca+x.example.net",
            "ca.example.net;",
            "ca.example.net; account=1",
            "; account=1",
        ] {
            assert_eq!(
                parse_issuer(value).unwrap_err().to_string(),
                format!(
                    "Runtime error: invalid CAA value '{value}'; use the domain of a certificate \
                     authority, without parameters, or ';' to allow none"
                )
            );
        }
    }

    #[test]
    fn refuses_a_target_and_an_issuer_that_are_not_names() {
        let name = "ca..example.net";
        for error in [
            name::parse_absolute(name).unwrap_err(),
            parse_issuer(name).unwrap_err().to_string(),
        ] {
            assert!(
                error.contains("invalid DNS name 'ca..example.net'"),
                "{error}"
            );
        }
    }

    #[test]
    fn takes_a_record_type_in_either_case_and_names_one_that_it_does_not_know() {
        for (written, rtype) in [
            ("TXT", RecordType::TXT),
            ("txt", RecordType::TXT),
            ("Tlsa", RecordType::TLSA),
            ("a", RecordType::A),
            ("ANY", RecordType::ANY),
            ("any", RecordType::ANY),
            ("RRSIG", RecordType::RRSIG),
        ] {
            assert_eq!(parse_type(written).unwrap(), rtype, "{written}");
        }
        for written in ["TEXT", "text", ""] {
            let error = parse_type(written).unwrap_err().to_string();
            assert!(
                error.contains(&format!("unknown record type '{written}'")),
                "{error}"
            );
        }
    }

    #[test]
    fn refuses_the_types_that_no_record_of_a_zone_has_and_takes_every_other() {
        let refused: Vec<String> = (0..=u16::MAX)
            .map(RecordType::from)
            .filter(|rtype| !matches!(rtype, RecordType::Unknown(_)))
            .map(|rtype| rtype.to_string())
            .filter(|name| parse_type(name).is_err())
            .collect();
        assert_eq!(refused, ["ZERO", "OPT", "TSIG", "IXFR", "AXFR"]);
    }

    #[test]
    fn refuses_a_type_of_a_keep_rule_at_its_line_and_says_how_to_keep_every_type() {
        for (written, message) in [
            (
                "*",
                "unknown record type '*'; use 'ANY' to keep every type (",
            ),
            ("AXFR", "unknown record type 'AXFR' ("),
            ("axfr", "unknown record type 'axfr' ("),
            ("IXFR", "unknown record type 'IXFR' ("),
            ("OPT", "unknown record type 'OPT' ("),
            ("TSIG", "unknown record type 'TSIG' ("),
        ] {
            let mut engine = Engine::new();
            register_builtins(&mut engine, SharedState::default());
            let error = engine
                .run(&format!(
                    "server(\"192.0.2.53\");\nzone(\"example.com\", \"example-key\");\n\
                     keep(\"lab\", \"{written}\");"
                ))
                .expect_err(written);
            assert_eq!(error.position().line(), Some(3), "{written}: {error}");
            let error = error.to_string();
            assert!(error.contains(message), "{written}: {error}");
        }
    }

    #[test]
    fn keeps_what_the_server_has_at_a_name_and_adds_what_the_script_has() {
        let server = records(
            r#"a("lab", "192.0.2.10"); txt("lab", "text"); mx("lab", 10, "mail.example.com.");"#,
        );
        for calls in [
            r#"keep("lab", "ANY");"#,
            r#"keep("LAB", "any"); keep("lab", "TXT");"#,
            r#"keep("lab.example.com.", "ANY"); txt("lab", "text");"#,
        ] {
            let script = zone(calls);
            let changes = compute_changes(&script.records, &server, &script.keeps);
            assert!(changes.is_empty(), "{calls}: {changes:?}");
        }
        let script = zone(r#"keep("lab", "ANY"); a("lab", "192.0.2.11");"#);
        let changes = compute_changes(&script.records, &server, &script.keeps);
        assert!(changes.len() == 1 && changes[0].is_add(), "{changes:?}");
    }

    #[test]
    fn refuses_a_ttl_before_the_first_zone() {
        let mut engine = Engine::new();
        register_builtins(&mut engine, SharedState::default());
        let error = engine
            .run(r#"server("192.0.2.53"); ttl(300); zone("example.com", "example-key");"#)
            .expect_err("a ttl() before the first zone() was taken")
            .to_string();
        assert!(
            error.contains("no zone defined yet; call ttl() after zone()"),
            "{error}"
        );
        assert_eq!(records(r#"ttl(300); a("@", "192.0.2.10");"#)[0].ttl, 300);
    }

    /// Each number that a script gives: the function and the parameter that
    /// take it, a call with `{}` in its place, and the greatest one.
    const NUMBERS: &[(&str, &str, &str, i64)] = &[
        (
            "ttl",
            "seconds",
            r#"ttl({}); a("@", "192.0.2.10")"#,
            2147483647,
        ),
        (
            "mx",
            "priority",
            r#"mx("@", {}, "mail.example.com.")"#,
            65535,
        ),
        (
            "srv",
            "priority",
            r#"srv("_sip._tcp", {}, 1, 2, "sip.example.com.")"#,
            65535,
        ),
        (
            "srv",
            "weight",
            r#"srv("_sip._tcp", 1, {}, 2, "sip.example.com.")"#,
            65535,
        ),
        (
            "srv",
            "port",
            r#"srv("_sip._tcp", 1, 2, {}, "sip.example.com.")"#,
            65535,
        ),
        (
            "soa",
            "refresh",
            r#"soa("ns1.example.com.", "admin.example.com.", #{ refresh: {} })"#,
            2147483647,
        ),
        (
            "soa",
            "retry",
            r#"soa("ns1.example.com.", "admin.example.com.", #{ retry: {} })"#,
            2147483647,
        ),
        (
            "soa",
            "expire",
            r#"soa("ns1.example.com.", "admin.example.com.", #{ expire: {} })"#,
            2147483647,
        ),
        (
            "soa",
            "minimum",
            r#"soa("ns1.example.com.", "admin.example.com.", #{ minimum: {} })"#,
            2147483647,
        ),
    ];

    /// The number that the field `parameter` of `record` has.
    fn number(record: &Record, parameter: &str) -> i64 {
        match (&record.rdata, parameter) {
            (_, "seconds") => record.ttl.into(),
            (RData::MX(mx), "priority") => mx.preference().into(),
            (RData::SRV(srv), "priority") => srv.priority().into(),
            (RData::SRV(srv), "weight") => srv.weight().into(),
            (RData::SRV(srv), "port") => srv.port().into(),
            (RData::SOA(soa), "refresh") => soa.refresh().into(),
            (RData::SOA(soa), "retry") => soa.retry().into(),
            (RData::SOA(soa), "expire") => soa.expire().into(),
            (RData::SOA(soa), "minimum") => soa.minimum().into(),
            _ => panic!("{record} has no {parameter}"),
        }
    }

    #[test]
    fn takes_a_number_at_each_end_of_its_range() {
        for (_, parameter, template, max) in NUMBERS {
            for given in [0, *max] {
                let call = template.replace("{}", &given.to_string());
                let record = from_server(&records(&call)[0]);
                assert_eq!(number(&record, parameter), given, "{call}");
            }
        }
    }

    #[test]
    fn refuses_a_number_outside_its_range_at_the_line_of_the_call() {
        for (function, parameter, template, max) in NUMBERS {
            for given in [-1, max + 1, 65536 * 65536, i64::MIN + 1, i64::MAX] {
                let call = template.replace("{}", &given.to_string());
                let mut engine = Engine::new();
                register_builtins(&mut engine, SharedState::default());
                let error = engine
                    .run(&format!(
                        "server(\"192.0.2.53\");\nzone(\"example.com\", \"example-key\");\n{call};"
                    ))
                    .expect_err(&call);
                assert_eq!(error.position().line(), Some(3), "{call}: {error}");
                let error = error.to_string();
                let expected = format!(
                    "invalid number {given} for '{parameter}' of {function}(); use 0 to {max} ("
                );
                assert!(error.contains(&expected), "{call}: {error}");
            }
        }
    }

    #[test]
    fn takes_each_timer_alone_and_all_of_them_together() {
        let timers = |params: &str| {
            let call = format!(r#"soa("ns1.example.com.", "admin.example.com.", {params})"#);
            let record = records(&call).remove(0);
            TIMERS.map(|timer| number(&record, timer))
        };
        assert_eq!(timers("#{}"), [43200, 7200, 1209600, 3600]);
        assert_eq!(timers("#{ refresh: 1 }"), [1, 7200, 1209600, 3600]);
        assert_eq!(timers("#{ retry: 2 }"), [43200, 2, 1209600, 3600]);
        assert_eq!(timers("#{ expire: 3 }"), [43200, 7200, 3, 3600]);
        assert_eq!(timers("#{ minimum: 4 }"), [43200, 7200, 1209600, 4]);
        assert_eq!(
            timers("#{ refresh: 1, retry: 2, expire: 3, minimum: 4 }"),
            [1, 2, 3, 4]
        );
    }

    #[test]
    fn refuses_a_key_of_soa_that_is_no_timer_and_names_those_that_are() {
        for (params, key) in [
            ("#{ refesh: 1 }", "refesh"),
            ("#{ Retry: 5 }", "Retry"),
            ("#{ serial: 7 }", "serial"),
            (r#"#{ "": 1 }"#, ""),
            (
                "#{ refresh: 1, retry: 2, expire: 3, minimum: 4, ttl: 5 }",
                "ttl",
            ),
        ] {
            let mut engine = Engine::new();
            register_builtins(&mut engine, SharedState::default());
            let error = engine
                .run(&format!(
                    "server(\"192.0.2.53\");\nzone(\"example.com\", \"example-key\");\n\
                     soa(\"ns1.example.com.\", \"admin.example.com.\", {params});"
                ))
                .expect_err(params);
            assert_eq!(error.position().line(), Some(3), "{params}: {error}");
            let error = error.to_string();
            let expected = format!(
                "unknown SOA parameter '{key}'; use 'refresh', 'retry', 'expire' or 'minimum' ("
            );
            assert!(error.contains(&expected), "{params}: {error}");
        }
    }

    #[test]
    fn registers_each_signature_of_the_table_and_nothing_else() {
        let registered = registered(false);
        let described: Vec<(String, usize)> = FUNCTIONS
            .iter()
            .flat_map(|function| function.signatures.iter())
            .map(|signature| call(signature))
            .map(|(name, count)| (name.to_owned(), count))
            .collect();
        let undescribed = without(&registered, &described);
        let unregistered = without(&described, &registered);
        assert!(
            undescribed.is_empty() && unregistered.is_empty(),
            "functions registered without a signature in FUNCTIONS, by name and number of \
             arguments: {undescribed:?}; signatures in FUNCTIONS that nothing registers: \
             {unregistered:?}"
        );
    }

    #[test]
    fn names_each_function_once_and_each_signature_by_its_function() {
        let mut names = BTreeSet::new();
        for function in FUNCTIONS {
            assert!(names.insert(function.name), "{} twice", function.name);
            assert!(
                !function.signatures.is_empty(),
                "{} has no signature",
                function.name
            );
            for signature in function.signatures {
                assert_eq!(call(signature).0, function.name, "{signature}");
            }
        }
    }
}
