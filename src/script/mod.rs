pub mod builtins;
mod imports;

use std::cell::RefCell;
use std::path::Path;
use std::rc::Rc;

use rhai::{Engine, OptimizationLevel};

use crate::dns::record::ZoneDefinition;
use crate::error::{Error, Result};

use builtins::{ScriptState, register_builtins};
use imports::{ImportResolver, MissingFile};

/// The greatest number of files in a chain that each import the next, the file
/// that dnsforge was given included.
const MAX_IMPORT_DEPTH: usize = 32;

/// Evaluate a zone definition file and return the collected zone definitions.
pub fn evaluate_file(path: &Path) -> Result<Vec<ZoneDefinition>> {
    let state = Rc::new(RefCell::new(ScriptState::default()));

    // Scope the engine so it drops before we try_unwrap the Rc
    {
        let mut engine = Engine::new();

        // Rhai's optimizer drops an `import` whose module the rest of its block
        // doesn't use, and with it the zones of the file.
        engine.set_optimization_level(OptimizationLevel::None);
        engine.set_max_expr_depths(64, 32);
        engine.set_max_operations(200_000);
        engine.set_max_string_size(1_000_000);
        engine.set_max_array_size(10_000);
        engine.set_max_map_size(1_000);

        let missing = MissingFile::default();
        engine.set_module_resolver(ImportResolver::new(path, missing.clone()));
        register_builtins(&mut engine, state.clone());

        let ast = engine
            .compile_file(path.into())
            .map_err(|e| Error::Script {
                file: path.display().to_string(),
                message: e.to_string(),
            })?;

        engine.run_ast(&ast).map_err(|e| Error::Script {
            file: path.display().to_string(),
            message: missing.name_in(e).to_string(),
        })?;
    }

    let state = Rc::try_unwrap(state)
        .map_err(|_| Error::Script {
            file: path.display().to_string(),
            message: "internal error: script state still borrowed after evaluation".to_string(),
        })?
        .into_inner();

    let zones = state.into_zones();
    if zones.is_empty() {
        return Err(Error::Script {
            file: path.display().to_string(),
            message: "no zones defined".to_string(),
        });
    }

    Ok(zones)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::path::PathBuf;

    /// A folder of zone files in the temporary directory, removed at the end.
    /// The current directory has none of them.
    struct Tree(PathBuf);

    impl Tree {
        fn new(test: &str, files: &[(&str, &str)]) -> Self {
            let dir = format!("dnsforge-import-{test}-{}", std::process::id());
            let tree = Self(std::env::temp_dir().join(dir));
            for (path, script) in files {
                let path = tree.0.join(path);
                fs::create_dir_all(path.parent().unwrap()).unwrap();
                fs::write(path, script).unwrap();
            }
            tree
        }

        /// The domains of the zones that the file `path` describes.
        fn domains(&self, path: &str) -> Vec<String> {
            let zones = evaluate_file(&self.0.join(path)).unwrap_or_else(|e| panic!("{path}: {e}"));
            zones.into_iter().map(|zone| zone.domain).collect()
        }

        /// The name and the data of each record that the file `path` describes.
        fn records(&self, path: &str) -> Vec<(String, String)> {
            let zones = evaluate_file(&self.0.join(path)).unwrap_or_else(|e| panic!("{path}: {e}"));
            let records = zones.into_iter().flat_map(|zone| zone.records);
            records
                .map(|record| (record.name.to_string(), record.rdata.to_string()))
                .collect()
        }

        fn error(&self, path: &str) -> String {
            evaluate_file(&self.0.join(path)).unwrap_err().to_string()
        }
    }

    impl Drop for Tree {
        fn drop(&mut self) {
            fs::remove_dir_all(&self.0).ok();
        }
    }

    const COMMON: &str = r#"export const DOMAIN = "example.com";"#;
    const ZONE: &str = r#"
import "common.rhai" as common;
server("ns1.example.com");
zone(common::DOMAIN, "example-key");
"#;

    #[test]
    fn resolves_the_imports_of_files_in_one_folder() {
        let tree = Tree::new(
            "one-folder",
            &[
                ("common.rhai", COMMON),
                ("zone.rhai", ZONE),
                ("all.rhai", r#"import "zone.rhai";"#),
            ],
        );
        assert_eq!(tree.domains("zone.rhai"), ["example.com"]);
        assert_eq!(tree.domains("all.rhai"), ["example.com"]);
    }

    #[test]
    fn resolves_an_import_from_the_folder_of_the_file_that_it_is_in() {
        let tree = Tree::new(
            "two-folders",
            &[
                ("all.rhai", r#"import "zones/zone.rhai";"#),
                ("zones/zone.rhai", ZONE),
                ("zones/common.rhai", COMMON),
                ("common.rhai", r#"export const DOMAIN = "example.net";"#),
            ],
        );
        assert_eq!(tree.domains("all.rhai"), ["example.com"]);
        assert_eq!(tree.domains("zones/zone.rhai"), ["example.com"]);
    }

    #[test]
    fn resolves_an_import_in_a_function_from_the_folder_of_its_file() {
        let tree = Tree::new(
            "function",
            &[
                (
                    "zone.rhai",
                    r#"
import "lib/names.rhai" as names;
server("ns1.example.com");
zone(names::domain(), "example-key");
"#,
                ),
                (
                    "lib/names.rhai",
                    r#"
fn read() { import "common.rhai" as common; common::DOMAIN }
fn domain() { read() }
"#,
                ),
                ("lib/common.rhai", COMMON),
            ],
        );
        assert_eq!(tree.domains("zone.rhai"), ["example.com"]);
    }

    #[test]
    fn runs_a_file_once_whichever_path_imports_it() {
        let tree = Tree::new(
            "once",
            &[
                (
                    "all.rhai",
                    r#"import "zone.rhai"; import "sub/up.rhai"; import "sub/../zone.rhai";"#,
                ),
                ("sub/up.rhai", r#"import "../zone.rhai";"#),
                ("zone.rhai", ZONE),
                ("common.rhai", COMMON),
            ],
        );
        assert_eq!(tree.domains("sub/up.rhai"), ["example.com"]);
        assert_eq!(tree.domains("all.rhai"), ["example.com"]);
    }

    #[test]
    fn refuses_files_that_import_each_other_and_names_them_in_order() {
        let tree = Tree::new(
            "cycle",
            &[
                ("self.rhai", r#"import "self.rhai";"#),
                ("two.rhai", r#"import "sub/back.rhai";"#),
                ("sub/back.rhai", r#"import "../two.rhai";"#),
                ("one.rhai", r#"import "next.rhai";"#),
                ("next.rhai", r#"import "last.rhai";"#),
                ("last.rhai", r#"import "sub/../one.rhai";"#),
                ("outside.rhai", r#"import "one.rhai";"#),
                ("caller.rhai", r#"import "function.rhai" as f; f::again();"#),
                ("function.rhai", r#"fn again() { import "caller.rhai"; }"#),
            ],
        );
        for (file, cycle) in [
            ("self.rhai", &["self.rhai", "self.rhai"][..]),
            ("two.rhai", &["two.rhai", "sub/back.rhai", "two.rhai"]),
            (
                "one.rhai",
                &["one.rhai", "next.rhai", "last.rhai", "one.rhai"],
            ),
            (
                "outside.rhai",
                &["one.rhai", "next.rhai", "last.rhai", "one.rhai"],
            ),
            (
                "caller.rhai",
                &["caller.rhai", "function.rhai", "caller.rhai"],
            ),
        ] {
            let error = tree.error(file);
            let files: Vec<String> = cycle
                .iter()
                .map(|file| tree.0.join(file).display().to_string())
                .collect();
            let expected = format!("import cycle: {}", files.join(" -> "));
            assert!(
                error.contains(&expected) && !error.contains(&format!("{expected} ->")),
                "{error}\nhasn't\n{expected}"
            );
        }
    }

    #[test]
    fn takes_a_file_that_two_files_import_for_no_cycle() {
        let tree = Tree::new(
            "shared",
            &[
                (
                    "all.rhai",
                    r#"import "one.rhai"; import "two.rhai"; import "common.rhai";"#,
                ),
                ("one.rhai", ZONE),
                (
                    "two.rhai",
                    r#"import "common.rhai" as common; zone("example.net", "example-key");"#,
                ),
                ("common.rhai", COMMON),
            ],
        );
        assert_eq!(tree.domains("all.rhai"), ["example.com", "example.net"]);
    }

    /// Files that each import the next, `1.rhai` first and a zone last.
    fn chain(test: &str, length: usize) -> Tree {
        let files: Vec<(String, String)> = (1..=length)
            .map(|file| {
                let script = if file == length {
                    r#"server("ns1.example.com"); zone("example.com", "example-key");"#.to_string()
                } else {
                    format!(r#"import "{}.rhai";"#, file + 1)
                };
                (format!("{file}.rhai"), script)
            })
            .collect();
        let files: Vec<(&str, &str)> = files.iter().map(|(p, s)| (&**p, &**s)).collect();
        Tree::new(test, &files)
    }

    #[test]
    fn refuses_a_chain_of_imports_past_the_limit_and_names_the_file() {
        let tree = chain("chain", 33);
        assert_eq!(tree.domains("2.rhai"), ["example.com"]);
        let error = tree.error("1.rhai");
        let expected = format!(
            "import chain too long: {} is file 33, and a chain may have 32",
            tree.0.join("33.rhai").display()
        );
        assert!(error.contains(&expected), "{error}\nhasn't\n{expected}");
    }

    #[test]
    fn takes_a_file_that_many_files_import_for_no_chain() {
        let names: Vec<String> = (0..100).map(|file| format!("{file}.rhai")).collect();
        let all: String = names.iter().map(|n| format!("import \"{n}\"; ")).collect();
        let mut files = vec![("all.rhai", all.as_str()), ("common.rhai", COMMON)];
        files.extend(names.iter().map(|name| (name.as_str(), ZONE)));
        let tree = Tree::new("many", &files);
        assert_eq!(tree.domains("all.rhai"), ["example.com"; 100]);
    }

    #[test]
    fn names_the_path_that_an_import_looked_for() {
        let tree = Tree::new(
            "missing",
            &[
                ("all.rhai", r#"import "zones/zone.rhai";"#),
                ("zones/zone.rhai", ZONE),
                ("common.rhai", COMMON),
            ],
        );
        let missing = tree.0.join("zones/common.rhai");
        for file in ["all.rhai", "zones/zone.rhai"] {
            let error = tree.error(file);
            let expected = format!(
                "script error in {}: Module not found: {} (line 2, position 8)",
                tree.0.join(file).display(),
                missing.display()
            );
            assert!(error.starts_with(&expected), "{error}\nisn't\n{expected}");
        }
    }

    /// Scripts that import `zone.rhai` in a block that runs.
    const IMPORTS_IN_BLOCKS: &[&str] = &[
        r#"let t = true; if t { import "zone.rhai"; }"#,
        r#"if env("DNSFORGE_TEST_UNSET", "set") != "" { import "zone.rhai"; }"#,
        r#"{ import "zone.rhai"; }"#,
        r#"let t = true; if t { import "zone.rhai"; let x = 1; }"#,
        r#"let t = true; if t { import "zone.rhai" as z; }"#,
        r#"let t = false; if t {} else { import "zone.rhai"; }"#,
        r#"if true { import "zone.rhai"; }"#,
        r#"let n = 1; switch n { 1 => { import "zone.rhai"; }, _ => {} }"#,
        r#"for i in 0..2 { import "zone.rhai"; }"#,
        r#"let i = 0; while i < 2 { i += 1; import "zone.rhai"; }"#,
        r#"try { import "zone.rhai"; } catch {}"#,
        r#"fn f() { import "zone.rhai"; } f();"#,
        r#"fn f(t) { if t { import "zone.rhai"; } } f(true);"#,
    ];

    #[test]
    fn runs_the_file_of_an_import_in_any_block() {
        for script in IMPORTS_IN_BLOCKS {
            let tree = Tree::new(
                "block",
                &[
                    ("all.rhai", script),
                    ("outer.rhai", r#"import "all.rhai";"#),
                    ("zone.rhai", ZONE),
                    ("common.rhai", COMMON),
                ],
            );
            for file in ["all.rhai", "outer.rhai"] {
                let zones = evaluate_file(&tree.0.join(file))
                    .unwrap_or_else(|e| panic!("{file}: {script}: {e}"));
                assert_eq!(zones.len(), 1, "{file}: {script}");
                assert_eq!(zones[0].domain, "example.com", "{file}: {script}");
            }
        }
    }

    #[test]
    fn leaves_the_file_of_an_import_alone_where_its_condition_is_false() {
        let tree = Tree::new(
            "condition",
            &[
                (
                    "all.rhai",
                    r#"
import "zone.rhai";
let t = false;
if t { import "other.rhai"; }
if false { import "other.rhai"; }
"#,
                ),
                (
                    "other.rhai",
                    r#"server("ns1.example.com"); zone("example.net", "example-key");"#,
                ),
                ("zone.rhai", ZONE),
                ("common.rhai", COMMON),
            ],
        );
        assert_eq!(tree.domains("all.rhai"), ["example.com"]);
    }

    #[test]
    fn runs_a_file_once_that_two_blocks_import() {
        let tree = Tree::new(
            "two-blocks",
            &[
                (
                    "all.rhai",
                    r#"
let t = true;
if t { import "zone.rhai"; }
{ import "zone.rhai" as z; }
"#,
                ),
                ("zone.rhai", ZONE),
                ("common.rhai", COMMON),
            ],
        );
        assert_eq!(tree.domains("all.rhai"), ["example.com"]);
    }

    #[test]
    fn keeps_two_zones_whose_names_differ_in_case_apart() {
        let tree = Tree::new(
            "case",
            &[(
                "zone.rhai",
                r#"server("ns1.example.com"); zone("example.com", "k"); zone("Example.com", "k");"#,
            )],
        );
        assert_eq!(tree.domains("zone.rhai"), ["example.com", "Example.com"]);
    }

    #[test]
    fn runs_the_calls_in_a_block_whose_result_nothing_uses() {
        let tree = Tree::new(
            "calls",
            &[(
                "zone.rhai",
                r#"
let t = true;
if t { server("ns1.example.com"); }
{ zone("example.com", "example-key"); }
if t { ttl(300); }
if t { a("@", "192.0.2.10"); }
if t { keep("_acme-challenge", "TXT"); }
"#,
            )],
        );
        let zones = evaluate_file(&tree.0.join("zone.rhai")).unwrap();
        assert_eq!(zones[0].records.len(), 1);
        assert_eq!(zones[0].records[0].ttl, 300);
        assert_eq!(zones[0].keeps.len(), 1);
    }

    /// The records that [`Tree::records`] gives for these names of
    /// `example.com` and their addresses.
    fn addresses(records: &[(&str, &str)]) -> Vec<(String, String)> {
        let records = records.iter();
        records
            .map(|(name, address)| (format!("{name}.example.com."), address.to_string()))
            .collect()
    }

    #[test]
    fn calls_its_own_function_after_an_import_called_one_of_the_same_name() {
        let tree = Tree::new(
            "own-function",
            &[
                (
                    "web.rhai",
                    r#"fn host(n) { a(n, "192.0.2.1"); } fn inner(n) { host(n); }"#,
                ),
                (
                    "zone.rhai",
                    r#"
import "web" as web;
fn host(n) { a(n, "192.0.2.3"); }
server("ns1.example.com");
zone("example.com", "example-key");
host("own");
web::host("web");
web::inner("web-inner");
host("own2");
"#,
                ),
            ],
        );
        assert_eq!(
            tree.records("zone.rhai"),
            addresses(&[
                ("own", "192.0.2.3"),
                ("web", "192.0.2.1"),
                ("web-inner", "192.0.2.1"),
                ("own2", "192.0.2.3"),
            ])
        );
    }

    #[test]
    fn calls_the_function_of_each_import_in_turn() {
        let tree = Tree::new(
            "function-of-each",
            &[
                (
                    "web.rhai",
                    r#"fn host(n) { a(n, "192.0.2.1"); } fn inner(n) { host(n); }"#,
                ),
                (
                    "mail.rhai",
                    r#"fn host(n) { a(n, "192.0.2.2"); } fn inner(n) { host(n); }"#,
                ),
                (
                    "zone.rhai",
                    r#"
import "web" as web;
import "mail" as mail;
server("ns1.example.com");
zone("example.com", "example-key");
web::inner("web1");
mail::inner("mail1");
web::inner("web2");
mail::inner("mail2");
"#,
                ),
            ],
        );
        assert_eq!(
            tree.records("zone.rhai"),
            addresses(&[
                ("web1", "192.0.2.1"),
                ("mail1", "192.0.2.2"),
                ("web2", "192.0.2.1"),
                ("mail2", "192.0.2.2"),
            ])
        );
    }

    #[test]
    fn counts_the_operations_of_imports_towards_the_limit_of_the_script() {
        let half = "let i = 0; while i < 18000 { i += 1; }";
        let tree = Tree::new(
            "operations",
            &[
                ("one.rhai", half),
                ("two.rhai", half),
                (
                    "half.rhai",
                    r#"import "one.rhai"; server("ns1.example.com"); zone("example.com", "k");"#,
                ),
                ("all.rhai", r#"import "half.rhai"; import "two.rhai";"#),
            ],
        );
        assert_eq!(tree.domains("half.rhai"), ["example.com"]);
        let error = tree.error("all.rhai");
        assert!(error.contains("Too many operations"), "{error}");
    }

    #[test]
    fn takes_25_000_records_written_out() {
        let mut script = String::from(r#"server("ns1.example.com"); zone("example.com", "k");"#);
        for record in 0..25_000 {
            script.push_str(&format!("\na(\"h{record}\", \"192.0.2.10\");"));
        }
        let tree = Tree::new("capacity", &[("zone.rhai", &script)]);
        let zones = evaluate_file(&tree.0.join("zone.rhai")).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(zones[0].records.len(), 25_000);
    }

    #[test]
    fn stops_a_loop_that_never_ends_and_names_its_line() {
        let tree = Tree::new("endless", &[("zone.rhai", "let i = 0;\nloop { i += 1; }")]);
        let error = tree.error("zone.rhai");
        assert!(
            error.contains("Too many operations (line 2, position "),
            "{error}"
        );
    }
}
