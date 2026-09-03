pub mod builtins;

use std::cell::RefCell;
use std::path::Path;
use std::rc::Rc;

use rhai::Engine;
use rhai::module_resolvers::FileModuleResolver;

use crate::dns::record::ZoneDefinition;
use crate::error::{Error, Result};

use builtins::{ScriptState, register_builtins};

/// Evaluate a zone definition file and return the collected zone definitions.
pub fn evaluate_file(path: &Path) -> Result<Vec<ZoneDefinition>> {
    let state = Rc::new(RefCell::new(ScriptState::default()));

    // Scope the engine so it drops before we try_unwrap the Rc
    {
        let mut engine = Engine::new();

        engine.set_max_expr_depths(64, 32);
        engine.set_max_operations(100_000);
        engine.set_max_string_size(1_000_000);
        engine.set_max_array_size(10_000);
        engine.set_max_map_size(1_000);

        // Resolve relative imports against the zone file's directory rather
        // than the cwd; without a base path, rhai loses the directory for
        // transitively imported modules.
        match path.parent() {
            Some(dir) if !dir.as_os_str().is_empty() => {
                engine.set_module_resolver(FileModuleResolver::new_with_path(dir));
            }
            _ => {}
        }

        register_builtins(&mut engine, state.clone());

        let ast = engine.compile_file(path.into()).map_err(|e| Error::Script {
            file: path.display().to_string(),
            message: e.to_string(),
        })?;

        engine
            .run_ast(&ast)
            .map_err(|e| Error::Script {
                file: path.display().to_string(),
                message: e.to_string(),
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

    #[test]
    fn imports_resolve_relative_to_script_dir() {
        let dir = std::env::temp_dir().join(format!("dnsforge-import-test-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        fs::write(
            dir.join("common.rhai"),
            r#"export const domain = "example.com";"#,
        )
        .unwrap();
        fs::write(
            dir.join("zone.rhai"),
            r#"
import "common.rhai" as c;
server("ns.example.com");
zone(c::domain, "test-key");
"#,
        )
        .unwrap();
        fs::write(dir.join("all.rhai"), r#"import "zone.rhai";"#).unwrap();

        // The cwd contains none of these files, so this only passes if
        // imports resolve against the script's directory.
        let zones = evaluate_file(&dir.join("zone.rhai")).unwrap();
        assert_eq!(zones[0].domain, "example.com");

        // Transitive import: all.rhai -> zone.rhai -> common.rhai
        let zones = evaluate_file(&dir.join("all.rhai")).unwrap();
        assert_eq!(zones.len(), 1);
        assert_eq!(zones[0].domain, "example.com");

        fs::remove_dir_all(&dir).ok();
    }
}

