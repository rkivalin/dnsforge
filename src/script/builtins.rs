use std::cell::RefCell;
use std::rc::Rc;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use hickory_proto::rr::rdata::*;
use hickory_proto::rr::{Name, RData, RecordType};
use rhai::{Dynamic, Engine, EvalAltResult, Map, RhaiNativeFunc};

use crate::dns::record::{KeepRule, Record, ZoneDefinition, normalize_name};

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

    fn current_domain(&self) -> std::result::Result<&str, Box<EvalAltResult>> {
        self.zones
            .last()
            .map(|z| z.domain.as_str())
            .ok_or_else(|| "no zone defined yet; call zone() first".into())
    }

    fn add_record(
        &mut self,
        name: &str,
        rtype: RecordType,
        rdata: RData,
    ) -> std::result::Result<(), Box<EvalAltResult>> {
        let domain = self.current_domain()?.to_owned();
        let fqdn = normalize_name(name, &domain);
        let ttl = self.ttl;
        let zone = self.current_zone_mut()?;
        zone.records.push(Record {
            name: fqdn,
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
        self.ttl = 3600;
        self.zones.push(ZoneDefinition {
            server,
            domain: domain.to_string(),
            key_name: key_name.to_string(),
            view: view.map(str::to_string),
            records: Vec::new(),
            keeps: Vec::new(),
        });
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

fn parse_name(s: &str) -> std::result::Result<Name, Box<EvalAltResult>> {
    Name::from_ascii(s).map_err(|e| format!("invalid DNS name '{s}': {e}").into())
}

/// A function that a zone script may call.
#[cfg_attr(
    not(test),
    allow(dead_code, reason = "the tests compare them with what is registered")
)]
pub struct Function {
    /// The name that a script calls it by.
    pub name: &'static str,
    /// Each signature that it takes, as a script writes the call:
    /// `zone(domain, key_name)`.
    pub signatures: &'static [&'static str],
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
/// order of `doc/zones.md`. [`register_builtins`] registers what this
/// table has, and nothing else.
pub const FUNCTIONS: &[Function] = &[
    Function {
        name: "server",
        signatures: &["server(addr)"],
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
        register: |f| {
            let st = f.state();
            f.signature(move |seconds: i64| {
                st.borrow_mut().ttl = seconds as u32;
            });
        },
    },
    Function {
        name: "a",
        signatures: &["a(name, ip)"],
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
        register: |f| {
            let st = f.state();
            f.signature(
                move |name: &str, target: &str| -> std::result::Result<(), Box<EvalAltResult>> {
                    let target = parse_name(target)?;
                    st.borrow_mut()
                        .add_record(name, RecordType::CNAME, RData::CNAME(CNAME(target)))
                },
            );
        },
    },
    Function {
        name: "mx",
        signatures: &["mx(name, priority, target)"],
        register: |f| {
            let st = f.state();
            f.signature(
                move |name: &str,
                      priority: i64,
                      target: &str|
                      -> std::result::Result<(), Box<EvalAltResult>> {
                    let exchange = parse_name(target)?;
                    let mx = MX::new(priority as u16, exchange);
                    st.borrow_mut()
                        .add_record(name, RecordType::MX, RData::MX(mx))
                },
            );
        },
    },
    Function {
        name: "ns",
        signatures: &["ns(target)", "ns(name, target)"],
        register: |f| {
            let st = f.state();
            f.signature(
                move |target: &str| -> std::result::Result<(), Box<EvalAltResult>> {
                    let name = parse_name(target)?;
                    st.borrow_mut()
                        .add_record("@", RecordType::NS, RData::NS(NS(name)))
                },
            );
            let st = f.state();
            f.signature(
                move |name: &str, target: &str| -> std::result::Result<(), Box<EvalAltResult>> {
                    let target = parse_name(target)?;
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
        register: |f| {
            let st = f.state();
            f.signature(
                move |name: &str,
                      priority: i64,
                      weight: i64,
                      port: i64,
                      target: &str|
                      -> std::result::Result<(), Box<EvalAltResult>> {
                    let target = parse_name(target)?;
                    let srv = SRV::new(priority as u16, weight as u16, port as u16, target);
                    st.borrow_mut()
                        .add_record(name, RecordType::SRV, RData::SRV(srv))
                },
            );
        },
    },
    Function {
        name: "caa",
        signatures: &["caa(name, tag, value)"],
        register: |f| {
            let st = f.state();
            f.signature(
                move |name: &str,
                      tag: &str,
                      value: &str|
                      -> std::result::Result<(), Box<EvalAltResult>> {
                    let issuer = parse_name(value)?;
                    let caa = match tag {
                        "issue" => CAA::new_issue(false, Some(issuer), vec![]),
                        "issuewild" => CAA::new_issuewild(false, Some(issuer), vec![]),
                        _ => {
                            return Err(format!(
                                "unsupported CAA tag '{tag}'; use 'issue' or 'issuewild'"
                            )
                            .into());
                        }
                    };
                    st.borrow_mut()
                        .add_record(name, RecordType::CAA, RData::CAA(caa))
                },
            );
        },
    },
    Function {
        name: "openpgpkey",
        signatures: &["openpgpkey(name, key)"],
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
        register: |f| {
            let st = f.state();
            f.signature(
                move |mname: &str,
                      rname: &str,
                      params: Map|
                      -> std::result::Result<(), Box<EvalAltResult>> {
                    let refresh = map_int(&params, "refresh", 43200)? as u32;
                    let retry = map_int(&params, "retry", 7200)? as u32;
                    let expire = map_int(&params, "expire", 1209600)? as u32;
                    let minimum = map_int(&params, "minimum", 3600)? as u32;
                    let mname = parse_name(mname)?;
                    let rname = parse_name(rname)?;
                    // Serial 0 in desired state; diff engine preserves current serial
                    let soa = SOA::new(
                        mname,
                        rname,
                        0,
                        refresh as i32,
                        retry as i32,
                        expire as i32,
                        minimum,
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
        register: |f| {
            let st = f.state();
            f.signature(
                move |name: &str, rtype: &str| -> std::result::Result<(), Box<EvalAltResult>> {
                    let rtype: RecordType = rtype.parse().map_err(|e| -> Box<EvalAltResult> {
                        format!("invalid record type '{rtype}': {e}").into()
                    })?;
                    let mut s = st.borrow_mut();
                    let domain = s.current_domain()?.to_owned();
                    let fqdn = normalize_name(name, &domain);
                    let zone = s.current_zone_mut()?;
                    zone.keeps.push(KeepRule { name: fqdn, rtype });
                    Ok(())
                },
            );
        },
    },
    Function {
        name: "env",
        signatures: &["env(key)", "env(key, default)"],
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

/// Extract an integer from a Rhai map with a default value.
fn map_int(map: &Map, key: &str, default: i64) -> std::result::Result<i64, Box<EvalAltResult>> {
    match map.get(key) {
        Some(v) => v
            .as_int()
            .map_err(|_| format!("SOA parameter '{key}' must be an integer").into()),
        None => Ok(default),
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use std::collections::BTreeSet;

    use super::*;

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
