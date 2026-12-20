//! What dnsforge's reference describes: its command line, the environment
//! that it reads, the functions of a zone script and the pages of `doc/`
//! that explain them. [`crate::reference`] writes the reference.

use clap::CommandFactory;

use crate::cli::Cli;
use crate::reference::{Part, Reference, Row, Table, Variable};
use crate::script::builtins::FUNCTIONS;

/// dnsforge's reference.
pub fn reference() -> Reference {
    let environment = [
        Variable::new(
            "RUST_LOG",
            "With `-v`, which events are logged, in place of the levels that the `-v` give: \
             a level, such as `debug`, or a level for each module, as in `dnsforge=info`",
        ),
        Variable::new(
            "NO_COLOR",
            "Set to anything but an empty string, turns off the colors of the log and of the \
             changes, though not the bold of the names of the zones",
        ),
        Variable::new(
            "XDG_DATA_HOME",
            "On Linux, the data directory of the user, whose `dnsforge` folder holds the \
             keystore, if it is an absolute path",
        )
        .default("~/.local/share"),
    ];
    Reference::new("dnsforge")
        .command_line(Cli::command())
        .environment(environment)
        .table(functions())
        .guide(Part::CommandLine, "running.md#commands-and-options")
        .guide(Part::Environment, "running.md#the-environment")
}

/// The table of the functions that a zone script may call.
fn functions() -> Table {
    let rows = FUNCTIONS.iter().map(|function| {
        let row = Row::new(function.name)
            .lines("signatures", function.signatures.iter().copied())
            .cell("description", function.description);
        match function.returns {
            Some(returns) => row.cell("returns", returns),
            None => row,
        }
    });
    Table::new("functions", "Script functions", "Function")
        .description(
            "The functions that dnsforge adds to the Rhai language for a zone file. The name of \
             a record is relative to the zone, and a name that a record points to is written \
             in full, ending with a dot.",
        )
        .guide("zones.md")
        .code_column("signatures", "Signatures")
        .column("description", "Description")
        .column("returns", "Returns")
        .rows(rows)
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;
    use std::env;
    use std::fs;
    use std::path::{Path, PathBuf};

    use super::*;
    use crate::script::builtins::tests::{call, registered};

    /// The folder of the docs, or `None` in a build from `src` alone, which
    /// has no docs to check, as in the test step of the Dockerfile.
    fn docs() -> Option<PathBuf> {
        let docs = Path::new(env!("CARGO_MANIFEST_DIR")).join("doc");
        docs.is_dir().then_some(docs)
    }

    #[test]
    fn describes_the_code_in_the_reference() {
        let Some(docs) = docs() else { return };
        let path = docs.join("reference.json");
        let reference = reference().to_json();
        if env::var_os("DNSFORGE_UPDATE_REFERENCE").is_some() {
            fs::write(&path, &reference).unwrap();
        }
        let committed = fs::read_to_string(&path).unwrap_or_default();
        assert!(
            committed == reference,
            "doc/reference.json doesn't describe the code: \
             `DNSFORGE_UPDATE_REFERENCE=1 cargo test reference` writes it again"
        );
    }

    #[test]
    fn names_each_variable_of_the_environment_in_the_documentation() {
        let Some(docs) = docs() else { return };
        reference().assert_environment_documented(&docs);
    }

    #[test]
    fn has_the_page_and_the_heading_of_each_guide() {
        let Some(docs) = docs() else { return };
        reference().assert_guides_exist(&docs);
    }

    /// A call in Rhai code: the name of the function and the number of its
    /// arguments.
    type Call = (String, usize);

    /// `code`, Rhai, with its comments left out and its strings emptied.
    fn without_strings_and_comments(code: &str) -> String {
        let mut kept = String::new();
        let mut chars = code.chars().peekable();
        let mut string = false;
        while let Some(c) = chars.next() {
            match c {
                '\\' if string => {
                    chars.next();
                }
                '"' => {
                    string = !string;
                    kept.push(c);
                }
                '/' if !string && chars.peek() == Some(&'/') => {
                    while chars.next_if(|&c| c != '\n').is_some() {}
                }
                _ if !string => kept.push(c),
                _ => {}
            }
        }
        kept
    }

    /// The calls in `code`, Rhai, but those of a module's function, and the
    /// functions that it defines with `fn`.
    fn calls(code: &str) -> (Vec<Call>, Vec<Call>) {
        const KEYWORDS: [&str; 6] = ["if", "while", "for", "switch", "return", "throw"];
        let code = without_strings_and_comments(code);
        let bytes = code.as_bytes();
        let word = |c: char| c.is_ascii_alphanumeric() || c == '_';
        let (mut calls, mut defined) = (Vec::new(), Vec::new());
        let mut at = 0;
        while at < bytes.len() {
            if !word(bytes[at] as char) || (at > 0 && word(bytes[at - 1] as char)) {
                at += 1;
                continue;
            }
            let start = at;
            while at < bytes.len() && word(bytes[at] as char) {
                at += 1;
            }
            let name = &code[start..at];
            if bytes.get(at) != Some(&b'(') || KEYWORDS.contains(&name) {
                continue;
            }
            let (mut depth, mut arguments, mut empty) = (0, 0, true);
            for &c in &bytes[at..] {
                match c {
                    b'(' | b'[' | b'{' => depth += 1,
                    b')' | b']' | b'}' => depth -= 1,
                    b',' if depth == 1 => arguments += 1,
                    _ if !c.is_ascii_whitespace() && depth == 1 => empty = false,
                    _ => {}
                }
                if depth == 0 {
                    break;
                }
            }
            let call = (name.to_owned(), if empty { 0 } else { arguments + 1 });
            let before = code[..start].trim_end();
            let previous = before.rsplit(|c: char| !word(c)).next();
            if previous == Some("fn") {
                defined.push(call);
            } else if !before.ends_with("::") && !before.ends_with('.') {
                calls.push(call);
            }
        }
        (calls, defined)
    }

    /// The Rhai code of `page`, Markdown: its blocks of code in Rhai.
    fn rhai_blocks(page: &str) -> String {
        let mut code = String::new();
        let mut rhai = None;
        for line in page.lines() {
            match (&rhai, line.trim_start().strip_prefix("```")) {
                (None, Some(language)) => rhai = Some(language.trim() == "rhai"),
                (Some(_), Some(_)) => rhai = None,
                (Some(true), None) => {
                    code.push_str(line);
                    code.push('\n');
                }
                _ => {}
            }
        }
        code
    }

    /// The code in backticks of the text of `page`, Markdown, outside its
    /// blocks of code.
    fn code_spans(page: &str) -> Vec<String> {
        let mut text = String::new();
        let mut block = false;
        for line in page.lines() {
            if line.trim_start().starts_with("```") {
                block = !block;
            } else if !block {
                text.push_str(line);
                text.push('\n');
            }
        }
        text.split('`')
            .skip(1)
            .step_by(2)
            .map(str::to_owned)
            .collect()
    }

    #[test]
    fn calls_each_function_in_an_example_and_only_functions_that_exist() {
        let Some(docs) = docs() else { return };
        let zones = fs::read_to_string(docs.join("zones.md")).unwrap();
        let example = Path::new(env!("CARGO_MANIFEST_DIR")).join("examples/example.rhai");
        let example = fs::read_to_string(example).unwrap();
        let (example_calls, example_defined) = calls(&example);
        let (zones_calls, zones_defined) = calls(&rhai_blocks(&zones));
        let defined: Vec<Call> = example_defined.into_iter().chain(zones_defined).collect();
        let exists: BTreeSet<Call> = registered(true).into_iter().chain(defined).collect();

        let called: BTreeSet<&str> = example_calls
            .iter()
            .chain(&zones_calls)
            .map(|(name, _)| name.as_str())
            .collect();
        let uncalled: Vec<&str> = FUNCTIONS
            .iter()
            .map(|function| function.name)
            .filter(|name| !called.contains(name))
            .collect();
        assert!(
            uncalled.is_empty(),
            "neither examples/example.rhai nor an example of doc/zones.md calls {uncalled:?}"
        );

        let unknown: BTreeSet<&Call> = example_calls
            .iter()
            .chain(&zones_calls)
            .filter(|call| !exists.contains(*call))
            .collect();
        assert!(
            unknown.is_empty(),
            "the examples call functions that don't exist, by name and number of arguments: \
             {unknown:?}"
        );
    }

    #[test]
    fn names_each_function_in_the_guide_and_only_functions_that_exist() {
        let Some(docs) = docs() else { return };
        let zones = fs::read_to_string(docs.join("zones.md")).unwrap();
        let unnamed: Vec<&str> = FUNCTIONS
            .iter()
            .map(|function| function.name)
            .filter(|name| !zones.contains(&format!("`{name}(")))
            .collect();
        assert!(unnamed.is_empty(), "doc/zones.md doesn't name {unnamed:?}");

        let (_, defined) = calls(&rhai_blocks(&zones));
        let exists: BTreeSet<String> = registered(true)
            .into_iter()
            .chain(defined)
            .map(|(name, _)| name)
            .collect();
        let unknown: BTreeSet<String> = code_spans(&zones)
            .iter()
            .flat_map(|span| calls(span).0)
            .map(|(name, _)| name)
            .filter(|name| !exists.contains(name))
            .collect();
        assert!(
            unknown.is_empty(),
            "doc/zones.md names functions that don't exist: {unknown:?}"
        );
    }

    #[test]
    fn finds_the_calls_and_the_definitions_of_rhai_code() {
        let code = r#"
            // mx("in a comment", 1)
            fn mail(spf) { mx("@", 10, global::MAIL); }
            soa("a.", "b(.", #{ refresh: 1, retry: 2 });
            if env("X") != () { common::mail("x"); }
            ttl(parse_int(env("TTL", "3600")));
            server();
        "#;
        let (found, defined) = calls(code);
        let found: Vec<(&str, usize)> = found.iter().map(|(n, c)| (n.as_str(), *c)).collect();
        assert_eq!(
            found,
            [
                ("mx", 3),
                ("soa", 3),
                ("env", 1),
                ("ttl", 1),
                ("parse_int", 1),
                ("env", 2),
                ("server", 0),
            ]
        );
        assert_eq!(defined, [("mail".to_owned(), 1)]);
        assert_eq!(call("txt(name, s1, s2)"), ("txt", 3));
    }
}
