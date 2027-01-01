//! Runs the built binary and checks each exit code that `doc/running.md`
//! gives, with what goes to the standard output and the standard error.

use std::io::{self, Read, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};
use std::{env, fs, process, thread};

use hickory_proto::dnssec::rdata::DNSSECRData;
use hickory_proto::dnssec::rdata::tsig::{TSIG, TsigAlgorithm, make_tsig_record};
use hickory_proto::dnssec::tsig::TSigner;
use hickory_proto::op::{Message, MessageType, ResponseCode, UpdateMessage};
use hickory_proto::rr::rdata::{A, SOA};
use hickory_proto::rr::{DNSClass, Name, RData, Record, RecordType};
use hickory_proto::serialize::binary::BinEncoder;

const SECRET: &[u8] = b"an example secret of 32 bytes ..";
const SECRET_BASE64: &str = "YW4gZXhhbXBsZSBzZWNyZXQgb2YgMzIgYnl0ZXMgLi4=";

unsafe extern "C" {
    /// The function of the C library, which the standard library links.
    safe fn setsid() -> i32;
    safe fn umask(mask: u32) -> u32;
}

/// What a run of dnsforge printed.
struct Output {
    stdout: String,
    stderr: String,
}

/// A temporary directory that holds the files of a test and all that
/// dnsforge derives from its environment, the keystore included.
struct Sandbox {
    root: PathBuf,
}

impl Sandbox {
    /// Creates the directory of the test of that name, without a keystore.
    fn new(test: &str) -> Self {
        let root = env::temp_dir().join(format!("dnsforge-exit-{test}-{}", process::id()));
        fs::create_dir_all(&root).unwrap();
        Self { root }
    }

    fn keystore(&self) -> PathBuf {
        let data = if cfg!(target_os = "macos") {
            "home/Library/Application Support"
        } else {
            "data"
        };
        self.root.join(data).join("dnsforge/keys.txt")
    }

    fn write_keystore(&self, content: &str) {
        let path = self.keystore();
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, content).unwrap();
    }

    /// Writes a keystore with the key `example-key`, without a password.
    fn add_key(&self) {
        self.write_keystore(&format!("{}\n", key_line("example-key")));
    }

    /// Writes `example.com.rhai`, whose zone on `server` has one record.
    fn add_zone(&self, server: SocketAddr, address: &str) {
        let script = format!(
            r#"server("{server}"); zone("example.com", "example-key"); a("@", "{address}");"#
        );
        fs::write(self.root.join("example.com.rhai"), script).unwrap();
    }

    /// Writes `example.com.rhai`, whose zone on `server` has the address that
    /// the server's has, and `count` hosts, `host1` and so on.
    fn add_hosts(&self, server: SocketAddr, count: usize) {
        let script = format!(
            r#"server("{server}"); zone("example.com", "example-key"); a("@", "192.0.2.10");
               for i in 1..={count} {{ a("host" + i, "192.0.2.11"); }}"#
        );
        fs::write(self.root.join("example.com.rhai"), script).unwrap();
    }

    /// Runs dnsforge in the directory, with `input` on its standard input,
    /// no terminal to ask on and a umask that takes no permission away, and
    /// fails unless it exits with `code`.
    #[track_caller]
    fn run(&self, code: i32, args: &[&str], input: &str) -> Output {
        let mut command = Command::new(env!("CARGO_BIN_EXE_dnsforge"));
        // SAFETY: umask and setsid are safe to call between fork and exec.
        unsafe {
            command.pre_exec(|| {
                umask(0);
                match setsid() {
                    -1 => Err(io::Error::last_os_error()),
                    _ => Ok(()),
                }
            });
        }
        let mut child = command
            .args(args)
            .current_dir(&self.root)
            .env_clear()
            .env("HOME", self.root.join("home"))
            .env("XDG_DATA_HOME", self.root.join("data"))
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        // A run that doesn't read its input may have closed it already.
        let _ = child.stdin.take().unwrap().write_all(input.as_bytes());
        let output = child.wait_with_output().unwrap();
        let stdout = String::from_utf8(output.stdout).unwrap();
        let stderr = String::from_utf8(output.stderr).unwrap();
        assert!(
            output.status.code() == Some(code),
            "`dnsforge {}` should exit with {code}, but ended with {}. Scripts read the exit \
             codes: to change one on purpose, change \"Exit codes\" in doc/running.md and this \
             test with it.\nstandard output:\n{stdout}\nstandard error:\n{stderr}",
            args.join(" "),
            output.status,
        );
        Output { stdout, stderr }
    }
}

/// The line of a keystore with the key `name`, without a password.
fn key_line(name: &str) -> String {
    format!("{name}:example-key:hmac-sha256:plain:{SECRET_BASE64}")
}

/// The key `example-key` as a key file in BIND's format.
fn key_file() -> String {
    format!(
        "key \"example-key\" {{\n\talgorithm hmac-sha256;\n\tsecret \"{SECRET_BASE64}\";\n}};\n"
    )
}

/// The permissions of a file or a folder.
fn mode(path: &Path) -> u32 {
    fs::metadata(path).unwrap().permissions().mode() & 0o777
}

impl Drop for Sandbox {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.root).ok();
    }
}

/// Starts a DNS server on the loopback interface, which runs until the tests
/// end. It accepts any update and changes nothing, and its zone
/// `example.com` has the address 192.0.2.10.
fn start_server() -> SocketAddr {
    start_server_that_answers(&[]).address
}

struct Server {
    address: SocketAddr,
    /// The updates that the server got, whatever it answered, in their order.
    updates: Arc<Mutex<Vec<Message>>>,
}

impl Server {
    /// The names of the additions in each update that the server got.
    #[track_caller]
    fn additions(&self) -> Vec<Vec<String>> {
        let name = |record: &Record| {
            assert_eq!(record.dns_class(), DNSClass::IN);
            record.name().to_ascii()
        };
        let updates = self.updates.lock().unwrap();
        let additions = updates
            .iter()
            .map(|update| update.updates().iter().map(name).collect());
        additions.collect()
    }
}

/// The same server, which answers the first updates with `codes`, one each,
/// and accepts those that follow.
fn start_server_that_answers(codes: &'static [ResponseCode]) -> Server {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let address = listener.local_addr().unwrap();
    let updates = Arc::new(Mutex::new(Vec::new()));
    let got = Arc::clone(&updates);
    thread::spawn(move || {
        for stream in listener.incoming() {
            answer(stream.unwrap(), codes, &got).unwrap();
        }
    });
    Server { address, updates }
}

/// Answers one request, a transfer with the zone `example.com` alone and an
/// update, which it adds to `updates`, with the code of its place there, and
/// refuses one that `example-key` didn't sign.
fn answer(
    mut stream: TcpStream,
    codes: &[ResponseCode],
    updates: &Mutex<Vec<Message>>,
) -> io::Result<()> {
    let mut length = [0; 2];
    stream.read_exact(&mut length)?;
    let mut bytes = vec![0; u16::from_be_bytes(length).into()];
    stream.read_exact(&mut bytes)?;

    let key = Name::from_ascii("example-key.").unwrap();
    let algorithm = TsigAlgorithm::HmacSha256;
    let signer = TSigner::new(SECRET.to_vec(), algorithm.clone(), key.clone(), 300).unwrap();
    let request = Message::from_vec(&bytes).unwrap();
    let Ok((request_mac, _, time)) = signer.verify_message_byte(None, &bytes, true) else {
        return refuse(stream, &request);
    };

    let mut response = Message::new();
    response
        .set_id(request.id())
        .set_message_type(MessageType::Response)
        .set_op_code(request.op_code())
        .add_queries(request.queries().to_vec());
    let zone = Name::from_ascii("example.com.").unwrap();
    let question = &request.queries()[0];
    if question.query_type() == RecordType::AXFR && *question.name() != zone {
        response.set_response_code(ResponseCode::NotAuth);
    } else if question.query_type() == RecordType::AXFR {
        let ns = Name::from_ascii("ns1.example.com.").unwrap();
        let mailbox = Name::from_ascii("hostmaster.example.com.").unwrap();
        let soa = RData::SOA(SOA::new(ns, mailbox, 1, 3600, 600, 86400, 300));
        let a = RData::A(A::new(192, 0, 2, 10));
        for data in [soa.clone(), a, soa] {
            response.add_answer(Record::from_rdata(zone.clone(), 3600, data));
        }
    } else {
        let mut updates = updates.lock().unwrap();
        let code = codes.get(updates.len());
        response.set_response_code(code.copied().unwrap_or(ResponseCode::NoError));
        updates.push(request.clone());
    }

    // RFC 8945, section 4.3: the MAC of the request with its length, the
    // response, and the variables of the TSIG record.
    let tsig = TSIG::new(
        algorithm,
        time,
        300,
        Vec::new(),
        request.id(),
        0,
        Vec::new(),
    );
    let mut signed = u16::try_from(request_mac.len())
        .unwrap()
        .to_be_bytes()
        .to_vec();
    signed.extend(request_mac);
    signed.extend(response.to_vec().unwrap());
    let mut variables = Vec::new();
    tsig.emit_tsig_for_mac(&mut BinEncoder::new(&mut variables), &key)
        .unwrap();
    signed.extend(variables);
    let mac = signer.sign(&signed).unwrap();
    response.add_tsig(make_tsig_record(key, tsig.set_mac(mac)));

    send(stream, &response)
}

/// Refuses the signature of a request as a server does: with a TSIG record
/// that has the error and no signature (RFC 8945, section 5.3.2).
fn refuse(stream: TcpStream, request: &Message) -> io::Result<()> {
    const BADSIG: u16 = 16;
    let record = &request.signature()[0];
    let RData::DNSSEC(DNSSECRData::TSIG(signature)) = record.data() else {
        panic!("a request without a TSIG record");
    };
    let tsig = TSIG::new(
        signature.algorithm().clone(),
        0,
        0,
        Vec::new(),
        request.id(),
        BADSIG,
        Vec::new(),
    );
    let mut response = Message::new();
    response
        .set_id(request.id())
        .set_message_type(MessageType::Response)
        .set_op_code(request.op_code())
        .set_response_code(ResponseCode::NotAuth)
        .add_queries(request.queries().to_vec())
        .add_tsig(make_tsig_record(record.name().clone(), tsig));
    send(stream, &response)
}

fn send(mut stream: TcpStream, response: &Message) -> io::Result<()> {
    let bytes = response.to_vec().unwrap();
    stream.write_all(&u16::try_from(bytes.len()).unwrap().to_be_bytes())?;
    stream.write_all(&bytes)
}

#[test]
fn check_of_a_right_file_exits_with_0() {
    let sandbox = Sandbox::new("check-right");
    sandbox.add_zone(SocketAddr::from(([192, 0, 2, 53], 53)), "192.0.2.10");
    let output = sandbox.run(0, &["check", "example.com.rhai"], "");
    assert_eq!(output.stdout, "");
    assert!(
        output.stderr.starts_with("example.com.rhai: 1 zone\n"),
        "{}",
        output.stderr
    );
}

#[test]
fn check_of_a_wrong_file_exits_with_1() {
    let sandbox = Sandbox::new("check-wrong");
    sandbox.add_zone(SocketAddr::from(([192, 0, 2, 53], 53)), "not an address");
    let output = sandbox.run(1, &["check", "example.com.rhai"], "");
    assert_eq!(output.stdout, "");
    assert!(
        output
            .stderr
            .starts_with("Error: script error in example.com.rhai: "),
        "{}",
        output.stderr
    );
}

#[test]
fn check_of_a_number_outside_its_range_exits_with_1_and_names_the_line() {
    let sandbox = Sandbox::new("check-number");
    let script = "server(\"192.0.2.53\");\nzone(\"example.com\", \"example-key\");\nttl(-1);\n";
    fs::write(sandbox.root.join("example.com.rhai"), script).unwrap();
    let output = sandbox.run(1, &["check", "example.com.rhai"], "");
    assert_eq!(output.stdout, "");
    assert_eq!(
        output.stderr,
        "Error: script error in example.com.rhai: Runtime error: invalid number -1 for \
         'seconds' of ttl(); use 0 to 2147483647 (line 3, position 1)\n"
    );
}

#[test]
fn check_of_a_misspelled_timer_exits_with_1_and_names_the_line() {
    let sandbox = Sandbox::new("check-timer");
    let script = "server(\"192.0.2.53\");\nzone(\"example.com\", \"example-key\");\n\
                  soa(\"ns1.example.com.\", \"hostmaster.example.com.\", #{ refesh: 1 });\n";
    fs::write(sandbox.root.join("example.com.rhai"), script).unwrap();
    let output = sandbox.run(1, &["check", "example.com.rhai"], "");
    assert_eq!(output.stdout, "");
    assert_eq!(
        output.stderr,
        "Error: script error in example.com.rhai: Runtime error: unknown SOA parameter 'refesh'; \
         use 'refresh', 'retry', 'expire' or 'minimum' (line 3, position 1)\n"
    );
}

#[test]
fn check_counts_a_keep_rule_for_every_type_as_one() {
    let sandbox = Sandbox::new("check-keep");
    let script = "server(\"192.0.2.53\");\nzone(\"example.com\", \"example-key\");\n\
                  keep(\"lab\", \"ANY\");\nkeep(\"lab\", \"TXT\");\n";
    fs::write(sandbox.root.join("example.com.rhai"), script).unwrap();
    let output = sandbox.run(0, &["check", "example.com.rhai"], "");
    assert_eq!(output.stdout, "");
    assert_eq!(
        output.stderr,
        "example.com.rhai: 1 zone\n  example.com (example-key, 0 records, 2 keep rules)\n"
    );
}

#[test]
fn check_counts_one_zone_one_record_and_one_keep_rule_in_the_singular() {
    let sandbox = Sandbox::new("check-count");
    let zone = r#"zone("example.com", "example-key"); "#;
    let (record, keep) = (r#"a("@", "192.0.2.10"); "#, r#"keep("lab", "TXT"); "#);
    for (zones, each, expected) in [
        (
            1,
            0,
            "1 zone\n  example.com (example-key, 0 records, 0 keep rules)\n",
        ),
        (
            1,
            1,
            "1 zone\n  example.com (example-key, 1 record, 1 keep rule)\n",
        ),
        (
            1,
            2,
            "1 zone\n  example.com (example-key, 2 records, 2 keep rules)\n",
        ),
        (
            2,
            1,
            "2 zones\n  example.com (example-key, 1 record, 1 keep rule)\n  example.com \
             (example-key, 1 record, 1 keep rule)\n",
        ),
    ] {
        let calls = [zone, &record.repeat(each), &keep.repeat(each)].concat();
        let script = format!(r#"server("192.0.2.53"); {}"#, calls.repeat(zones));
        fs::write(sandbox.root.join("example.com.rhai"), script).unwrap();
        let output = sandbox.run(0, &["check", "example.com.rhai"], "");
        assert_eq!(output.stdout, "");
        assert_eq!(output.stderr, format!("example.com.rhai: {expected}"));
    }
}

#[test]
fn check_of_a_keep_rule_with_a_wrong_type_exits_with_1_and_names_the_line() {
    let sandbox = Sandbox::new("check-keep-type");
    for (rtype, message) in [
        ("*", "unknown record type '*'; use 'ANY' to keep every type"),
        ("AXFR", "unknown record type 'AXFR'"),
    ] {
        let script = format!(
            "server(\"192.0.2.53\");\nzone(\"example.com\", \"example-key\");\n\
             keep(\"lab\", \"{rtype}\");\n"
        );
        fs::write(sandbox.root.join("example.com.rhai"), script).unwrap();
        let output = sandbox.run(1, &["check", "example.com.rhai"], "");
        assert_eq!(output.stdout, "");
        assert_eq!(
            output.stderr,
            format!(
                "Error: script error in example.com.rhai: Runtime error: {message} \
                 (line 3, position 1)\n"
            )
        );
    }
}

#[test]
fn check_of_what_is_no_name_exits_with_1_and_names_the_line() {
    let sandbox = Sandbox::new("check-name");
    for (call, message) in [
        (
            r#"a("web..lab", "192.0.2.10")"#,
            "invalid DNS name 'web..lab': a label is empty, as with two dots in a row or a dot \
             at the start",
        ),
        (
            r#"keep("web lab", "A")"#,
            "invalid DNS name 'web lab': a space is written as its number, \\032, which is \
             \"\\\\032\" in a string",
        ),
    ] {
        let script =
            format!("server(\"192.0.2.53\");\nzone(\"example.com\", \"example-key\");\n{call};\n");
        fs::write(sandbox.root.join("example.com.rhai"), script).unwrap();
        let output = sandbox.run(1, &["check", "example.com.rhai"], "");
        assert_eq!(output.stdout, "");
        assert_eq!(
            output.stderr,
            format!(
                "Error: script error in example.com.rhai: Runtime error: {message} \
                 (line 3, position 1)\n"
            )
        );
    }
}

#[test]
fn check_of_a_name_with_a_slash_and_of_one_in_upper_case_exits_with_0() {
    let sandbox = Sandbox::new("check-label");
    let script = r#"server("192.0.2.53"); zone("0/25.2.0.192.in-addr.arpa", "example-key");
        ns("0/28", "ns1.example.com."); cname("1", "1.0/28.2.0.192.in-addr.arpa.");
        a("WWW", "192.0.2.10");"#;
    fs::write(sandbox.root.join("example.com.rhai"), script).unwrap();
    let output = sandbox.run(0, &["check", "example.com.rhai"], "");
    assert_eq!(
        output.stderr,
        "example.com.rhai: 1 zone\n  0/25.2.0.192.in-addr.arpa (example-key, 3 records, 0 keep \
         rules)\n"
    );
}

#[test]
fn check_of_files_that_import_each_other_exits_with_1_and_names_them() {
    let sandbox = Sandbox::new("check-cycle");
    for (file, script) in [
        ("example.com.rhai", r#"import "common.rhai";"#),
        ("common.rhai", r#"import "example.com.rhai";"#),
    ] {
        fs::write(sandbox.root.join(file), script).unwrap();
    }
    let output = sandbox.run(1, &["check", "example.com.rhai"], "");
    assert_eq!(output.stdout, "");
    assert!(
        output.stderr.starts_with(
            "Error: script error in example.com.rhai: Runtime error: import cycle: \
             example.com.rhai -> common.rhai -> example.com.rhai (line 1, position 8)\n"
        ),
        "{}",
        output.stderr
    );
}

#[test]
fn check_of_a_long_chain_of_imports_exits_with_1_and_names_the_limit() {
    let sandbox = Sandbox::new("check-chain");
    for file in 1..=1000 {
        let script = format!(r#"import "{}.rhai";"#, file + 1);
        fs::write(sandbox.root.join(format!("{file}.rhai")), script).unwrap();
    }
    let output = sandbox.run(1, &["check", "1.rhai"], "");
    assert_eq!(output.stdout, "");
    assert!(
        output
            .stderr
            .contains("import chain too long: 33.rhai is file 33, and a chain may have 32"),
        "{}",
        output.stderr
    );
}

#[test]
fn dry_run_that_finds_changes_exits_with_1() {
    let sandbox = Sandbox::new("dry-run-changes");
    sandbox.add_key();
    sandbox.add_zone(start_server(), "192.0.2.11");
    let output = sandbox.run(1, &["apply", "--dry-run", "example.com.rhai"], "");
    assert!(
        output
            .stdout
            .ends_with("\n2 changes (1 addition, 1 deletion)\n"),
        "{}",
        output.stdout
    );
    assert_eq!(output.stderr, "");
}

#[test]
fn dry_run_that_finds_no_changes_exits_with_0() {
    let sandbox = Sandbox::new("dry-run-no-changes");
    sandbox.add_key();
    sandbox.add_zone(start_server(), "192.0.2.10");
    let output = sandbox.run(0, &["apply", "--dry-run", "example.com.rhai"], "");
    assert_eq!(output.stdout, "No changes.\n");
    assert_eq!(output.stderr, "");
}

#[test]
fn dry_run_that_cannot_connect_exits_with_1_and_prints_no_count() {
    // The port of the connecting end stays taken while the connection is
    // open, and nothing listens on it.
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let connection = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    let sandbox = Sandbox::new("dry-run-refused");
    sandbox.add_key();
    sandbox.add_zone(connection.local_addr().unwrap(), "192.0.2.10");
    let output = sandbox.run(1, &["apply", "--dry-run", "example.com.rhai"], "");
    assert_eq!(output.stdout, "");
    assert!(
        output.stderr.starts_with("Error: DNS error: "),
        "{}",
        output.stderr
    );
}

#[test]
fn dry_run_without_its_key_exits_with_1_and_names_the_keystore() {
    let sandbox = Sandbox::new("dry-run-no-key");
    sandbox.add_zone(SocketAddr::from(([127, 0, 0, 1], 0)), "192.0.2.10");
    let output = sandbox.run(1, &["apply", "--dry-run", "example.com.rhai"], "");
    assert_eq!(output.stdout, "");
    assert_eq!(
        output.stderr,
        format!(
            "Error: key example-key not found in {}\n",
            sandbox.keystore().display()
        )
    );
}

#[test]
fn dry_run_whose_signature_the_server_refuses_exits_with_1_and_says_what_to_check() {
    let sandbox = Sandbox::new("dry-run-signature");
    sandbox.add_zone(start_server(), "192.0.2.10");
    for line in [
        "example-key:example-key:hmac-sha256:plain:YW5vdGhlciBzZWNyZXQ=".to_string(),
        format!("example-key:internal-key:hmac-sha256:plain:{SECRET_BASE64}"),
        format!("example-key:example-key:hmac-sha512:plain:{SECRET_BASE64}"),
    ] {
        sandbox.write_keystore(&line);
        let output = sandbox.run(1, &["apply", "--dry-run", "example.com.rhai"], "");
        assert_eq!(output.stdout, "", "{line}");
        assert_eq!(
            output.stderr,
            "Error: DNS error: AXFR query for example.com failed: the server refused the \
             signature of the request; check the name, the algorithm and the secret of the \
             TSIG key\n",
            "{line}"
        );
    }
}

#[test]
fn apply_exits_with_0_when_it_applies_and_when_it_is_answered_no() {
    let sandbox = Sandbox::new("apply");
    sandbox.add_key();
    sandbox.add_zone(start_server(), "192.0.2.11");
    let question = "\nApply changes? [y/N] ";
    let aborted = format!("{question}Aborted. Nothing was applied.\n");
    for (args, input, stderr) in [
        (&["apply", "example.com.rhai"][..], "n\n", aborted.clone()),
        (&["apply", "example.com.rhai"], "yes\n", aborted.clone()),
        (&["apply", "example.com.rhai"], "\n", aborted.clone()),
        (
            &["apply", "example.com.rhai"],
            "",
            format!(
                "{aborted}The input ended without an answer; --no-confirm applies without \
                 asking.\n"
            ),
        ),
        (
            &["apply", "example.com.rhai"],
            "y\n",
            format!("{question}Done.\n"),
        ),
        (
            &["apply", "--no-confirm", "example.com.rhai"],
            "",
            "Done.\n".to_string(),
        ),
    ] {
        let output = sandbox.run(0, args, input);
        assert!(
            output
                .stdout
                .ends_with("\n2 changes (1 addition, 1 deletion)\n"),
            "{}",
            output.stdout
        );
        assert_eq!(output.stderr, stderr, "{args:?} answered {input:?}");
    }
}

#[test]
fn apply_of_a_zone_that_the_server_does_not_serve_exits_with_1_and_the_response_code() {
    let sandbox = Sandbox::new("apply-not-served");
    sandbox.add_key();
    let script = format!(
        r#"server("{}"); zone("example.net", "example-key"); a("www", "192.0.2.10");"#,
        start_server()
    );
    fs::write(sandbox.root.join("example.net.rhai"), script).unwrap();
    let output = sandbox.run(1, &["apply", "--no-confirm", "example.net.rhai"], "");
    assert_eq!(
        output.stderr,
        "Error: DNS error: AXFR for example.net failed: server responded with Not authorized\n"
    );
}

#[test]
fn apply_whose_update_the_server_refuses_exits_with_1_and_names_both_causes() {
    let sandbox = Sandbox::new("apply-refused");
    sandbox.add_key();
    let server = start_server_that_answers(&[ResponseCode::Refused]);
    sandbox.add_zone(server.address, "192.0.2.11");
    let output = sandbox.run(1, &["apply", "--no-confirm", "example.com.rhai"], "");
    assert_eq!(
        output.stderr,
        "Error: DNS error: update REFUSED by server: it doesn't let this key make these changes, \
         or doesn't take the zone that they would leave; its log says why\n"
    );
}

/// What dnsforge prints before it asks, or applies, when the changes of
/// `example.com` go in `updates` updates.
fn split_note(updates: usize) -> String {
    format!(
        "\nThe changes of example.com don't fit in one update and go in {updates}, one after the \
         other. If one of them fails, those before it stay applied.\n"
    )
}

#[test]
fn apply_of_more_than_one_update_holds_says_how_many_it_sends_and_exits_with_0() {
    let sandbox = Sandbox::new("apply-split");
    sandbox.add_key();
    for (args, input, question) in [
        (&["apply", "--no-confirm", "example.com.rhai"][..], "", ""),
        (
            &["apply", "example.com.rhai"],
            "y\n",
            "\nApply changes? [y/N] ",
        ),
    ] {
        let server = start_server_that_answers(&[]);
        sandbox.add_hosts(server.address, 5000);
        let output = sandbox.run(0, args, input);
        assert!(
            output.stdout.ends_with("\n5000 changes (5000 additions)\n"),
            "{args:?}"
        );
        let updates = server.additions();
        assert!(updates.len() > 1, "{} updates", updates.len());
        assert_eq!(
            output.stderr,
            format!("{}{question}Done.\n", split_note(updates.len())),
            "{args:?}"
        );

        let mut added = updates.concat();
        let mut hosts: Vec<_> = (1..=5000)
            .map(|i| format!("host{i}.example.com."))
            .collect();
        added.sort();
        hosts.sort();
        assert!(added == hosts, "{args:?}: not every host was added once");
    }
}

#[test]
fn dry_run_of_more_than_one_update_holds_says_how_many_and_sends_none() {
    let sandbox = Sandbox::new("dry-run-split");
    sandbox.add_key();
    let server = start_server_that_answers(&[]);
    sandbox.add_hosts(server.address, 5000);
    let output = sandbox.run(1, &["apply", "--dry-run", "example.com.rhai"], "");
    assert!(output.stdout.ends_with("\n5000 changes (5000 additions)\n"));
    assert_eq!(output.stderr, split_note(2));
    assert_eq!(server.additions().len(), 0);
}

#[test]
fn apply_that_fails_at_one_of_several_updates_says_which_and_what_is_applied() {
    const NO_ERROR: ResponseCode = ResponseCode::NoError;
    const REFUSED: ResponseCode = ResponseCode::Refused;
    let sandbox = Sandbox::new("apply-split-refused");
    sandbox.add_key();
    for (codes, applied) in [
        (&[REFUSED][..], "none of them is applied"),
        (&[NO_ERROR, REFUSED], "the one before it is applied"),
        (
            &[NO_ERROR, NO_ERROR, REFUSED],
            "the 2 before it are applied",
        ),
    ] {
        let server = start_server_that_answers(codes);
        sandbox.add_hosts(server.address, 7000);
        let output = sandbox.run(1, &["apply", "--no-confirm", "example.com.rhai"], "");
        let failed = codes.len();
        assert_eq!(
            output.stderr,
            format!(
                "{}Error: DNS error: update {failed} of 3 for example.com failed, and {applied}: \
                 update REFUSED by server: it doesn't let this key make these changes, or doesn't \
                 take the zone that they would leave; its log says why\n",
                split_note(3)
            )
        );
        assert_eq!(server.additions().len(), failed, "updates sent");
    }
}

/// Runs `example.com.rhai` with and without `--dry-run`, and checks that both
/// exit with 1 and `message`, show no changes and send nothing to the server.
#[track_caller]
fn fails_before_the_changes(sandbox: &Sandbox, server: &Server, message: &str) {
    for option in ["--no-confirm", "--dry-run"] {
        let output = sandbox.run(1, &["apply", option, "example.com.rhai"], "");
        assert_eq!(output.stdout, "", "{option}");
        assert_eq!(output.stderr, message, "{option}");
        assert_eq!(server.additions().len(), 0, "{option}: updates sent");
    }
}

#[test]
fn changes_of_one_name_that_do_not_fit_exit_with_1_and_name_it() {
    let sandbox = Sandbox::new("name-too-long");
    sandbox.add_key();
    let server = start_server_that_answers(&[]);
    let script = format!(
        r#"server("{}"); zone("example.com", "example-key"); a("@", "192.0.2.10");
           for i in 0..5000 {{ a("www", "192.0." + i / 256 + "." + i % 256); }}"#,
        server.address
    );
    fs::write(sandbox.root.join("example.com.rhai"), script).unwrap();
    fails_before_the_changes(
        &sandbox,
        &server,
        "Error: DNS error: the changes of www.example.com. in example.com don't fit in one \
         update, which has at most 65535 bytes, and the changes of one name are never split; none \
         was applied, so apply them in parts\n",
    );
}

#[test]
fn a_string_that_is_too_long_exits_with_1_and_its_length_and_leaves_every_zone() {
    let sandbox = Sandbox::new("long-string");
    sandbox.add_key();
    let server = start_server_that_answers(&[]);
    let script = format!(
        r#"server("{}");
           zone("example.com", "example-key", "internal"); a("www", "192.0.2.10");
           zone("example.com", "example-key", "external"); txt("@", "{}");"#,
        server.address,
        "x".repeat(256)
    );
    fs::write(sandbox.root.join("example.com.rhai"), script).unwrap();
    fails_before_the_changes(
        &sandbox,
        &server,
        "Error: DNS error: DNS update failed: proto error: char data length exceeds 255: 256\n",
    );
}

#[test]
fn apply_that_finds_no_changes_exits_with_0() {
    let sandbox = Sandbox::new("apply-no-changes");
    sandbox.add_key();
    sandbox.add_zone(start_server(), "192.0.2.10");
    let output = sandbox.run(0, &["apply", "example.com.rhai"], "");
    assert_eq!(output.stdout, "No changes.\n");
    assert_eq!(output.stderr, "");
}

#[test]
fn key_commands_exit_with_0_and_with_1_for_a_key_that_is_not_there() {
    let sandbox = Sandbox::new("key");
    sandbox.add_key();
    let output = sandbox.run(0, &["key", "list"], "");
    assert_eq!(output.stdout, "example-key (hmac-sha256)\n");
    assert_eq!(output.stderr, "");

    let output = sandbox.run(0, &["key", "remove", "example-key"], "");
    assert_eq!(output.stdout, "");
    assert_eq!(output.stderr, "Removed key 'example-key'\n");

    let output = sandbox.run(1, &["key", "remove", "example-key"], "");
    assert_eq!(output.stdout, "");
    assert!(output.stderr.starts_with("Error: "), "{}", output.stderr);
}

#[test]
fn key_add_without_a_password_needs_no_terminal() {
    let sandbox = Sandbox::new("key-add");
    fs::write(sandbox.root.join("example-key.key"), key_file()).unwrap();

    let output = sandbox.run(1, &["key", "add", "example-key.key"], "");
    assert_eq!(output.stdout, "");
    assert!(
        output
            .stderr
            .starts_with("Error: key error: failed to read password: ")
            && output
                .stderr
                .ends_with("; --no-password stores the key without encryption\n"),
        "{}",
        output.stderr
    );
    assert!(!sandbox.keystore().exists());

    let args = ["key", "add", "--no-password", "example-key.key"];
    let output = sandbox.run(0, &args, "");
    assert_eq!(output.stdout, "");
    assert_eq!(output.stderr, "Imported key 'example-key' (hmac-sha256)\n");

    let args = ["key", "add", "--no-password", "--name", "example-net"];
    let output = sandbox.run(0, &args, &key_file());
    assert_eq!(
        output.stderr,
        "Imported key 'example-net' (tsig: example-key, hmac-sha256)\n"
    );

    let output = sandbox.run(0, &["key", "list"], "");
    assert_eq!(
        output.stdout,
        "example-key (hmac-sha256)\nexample-net (tsig: example-key, hmac-sha256)\n"
    );

    sandbox.add_zone(start_server(), "192.0.2.11");
    let output = sandbox.run(0, &["apply", "--no-confirm", "example.com.rhai"], "");
    assert_eq!(output.stderr, "Done.\n");
}

#[test]
fn key_add_takes_a_name_without_quotes_and_signs_with_it() {
    let sandbox = Sandbox::new("key-unquoted");
    let file = key_file().replace("\"example-key\"", "example-key");
    let output = sandbox.run(0, &["key", "add", "--no-password"], &file);
    assert_eq!(output.stderr, "Imported key 'example-key' (hmac-sha256)\n");

    sandbox.add_zone(start_server(), "192.0.2.10");
    let output = sandbox.run(0, &["apply", "--dry-run", "example.com.rhai"], "");
    assert_eq!(output.stdout, "No changes.\n");
}

#[test]
fn key_add_of_a_secret_that_is_not_base64_exits_with_1_and_shows_nothing_of_it() {
    let sandbox = Sandbox::new("key-secret");
    let file = key_file().replace(SECRET_BASE64, "!!!!");
    let output = sandbox.run(1, &["key", "add", "--no-password"], &file);
    assert_eq!(output.stdout, "");
    assert_eq!(
        output.stderr,
        "Error: key error: invalid base64 in key secret\n"
    );
    assert!(!sandbox.keystore().exists());
}

#[test]
fn key_add_and_key_remove_keep_the_other_lines_of_the_keystore() {
    let sandbox = Sandbox::new("key-comments");
    let [first, second, added] = ["example-net", "internal-key", "external-key"].map(key_line);
    sandbox.write_keystore(&format!(
        "# written by a script\n\n{first}\n  // the internal view\n{second}\n\n# end"
    ));

    let args = ["key", "add", "--no-password", "--name", "external-key"];
    sandbox.run(0, &args, &key_file());
    assert_eq!(
        fs::read_to_string(sandbox.keystore()).unwrap(),
        format!(
            "# written by a script\n\n{first}\n  // the internal view\n{second}\n\n# end\n{added}\n"
        )
    );

    sandbox.run(0, &["key", "remove", "example-net"], "");
    assert_eq!(
        fs::read_to_string(sandbox.keystore()).unwrap(),
        format!("# written by a script\n\n  // the internal view\n{second}\n\n# end\n{added}\n")
    );
}

#[test]
fn line_that_cannot_be_read_exits_with_1_and_is_named_without_its_secret() {
    let sandbox = Sandbox::new("key-bad-line");
    sandbox.add_zone(SocketAddr::from(([127, 0, 0, 1], 0)), "192.0.2.10");
    let not_base64 = SECRET_BASE64.replace('=', "*");
    for (line, problem) in [
        (
            format!("example-net:hmac-sha256:plain:{SECRET_BASE64}"),
            "invalid format (expected name:tsig-name:algorithm:encryption:data)",
        ),
        (
            format!("example-net:example-key:hmac-sha256:{SECRET_BASE64}:plain"),
            "the fourth field is neither 'plain' nor 'encrypted'",
        ),
        (
            format!("example-net:example-key:hmac-sha256:plain:{not_base64}"),
            "the fifth field, the secret, isn't base64",
        ),
        (
            format!("example-key:example-net:hmac-sha512:plain:{SECRET_BASE64}"),
            "the first field, the name of the key, is the one of line 2",
        ),
    ] {
        let content = format!("# keys\n{}\n{line}\n", key_line("example-key"));
        sandbox.write_keystore(&content);
        for args in [
            &["key", "list"][..],
            &["key", "add", "--no-password", "--name", "external-key"],
            &["key", "remove", "example-key"],
            &["apply", "--dry-run", "example.com.rhai"],
        ] {
            let output = sandbox.run(1, args, &key_file());
            assert_eq!(output.stdout, "", "{args:?}");
            assert_eq!(
                output.stderr,
                format!(
                    "Error: key error: {}:3: {problem}\n",
                    sandbox.keystore().display()
                ),
                "{args:?}"
            );
        }
        assert_eq!(fs::read_to_string(sandbox.keystore()).unwrap(), content);
    }
}

#[test]
fn key_add_of_a_file_that_is_not_there_exits_with_1_and_names_it() {
    let sandbox = Sandbox::new("key-file");
    let args = ["key", "add", "--no-password", "example-key.key"];
    let output = sandbox.run(1, &args, "");
    assert_eq!(output.stdout, "");
    assert_eq!(
        output.stderr,
        "Error: key error: failed to read key file 'example-key.key': No such file or directory \
         (os error 2)\n"
    );
}

#[test]
fn key_add_refuses_a_name_that_a_line_of_the_keystore_cannot_hold() {
    let sandbox = Sandbox::new("key-name");
    for name in [
        "",
        "example:key",
        "example\nkey",
        " example-key",
        "#key",
        "//key",
    ] {
        let args = ["key", "add", "--no-password", "--name", name];
        let output = sandbox.run(1, &args, &key_file());
        assert!(
            output
                .stderr
                .starts_with("Error: key error: the keystore can't hold the key '"),
            "{name:?}: {}",
            output.stderr
        );
        assert!(!sandbox.keystore().exists(), "{name:?}");
    }
}

#[test]
fn key_add_creates_the_folder_of_the_keystore_for_its_owner_alone() {
    let sandbox = Sandbox::new("key-folder");
    let keystore = sandbox.keystore();
    let folder = keystore.parent().unwrap();

    sandbox.run(0, &["key", "add", "--no-password"], &key_file());
    assert_eq!(format!("{:o}", mode(folder)), "700");
    assert_eq!(format!("{:o}", mode(&keystore)), "600");

    fs::set_permissions(folder, fs::Permissions::from_mode(0o750)).unwrap();
    let args = ["key", "add", "--no-password", "--name", "example-net"];
    sandbox.run(0, &args, &key_file());
    assert_eq!(format!("{:o}", mode(folder)), "750");
}

#[test]
fn help_and_version_exit_with_0() {
    let sandbox = Sandbox::new("help");
    for args in [
        &["--help"][..],
        &["apply", "--help"],
        &["help"],
        &["--version"],
    ] {
        let output = sandbox.run(0, args, "");
        assert!(output.stdout.contains("dnsforge"), "{args:?}");
        assert_eq!(output.stderr, "", "{args:?}");
    }
}

#[test]
fn wrong_command_line_exits_with_2() {
    let sandbox = Sandbox::new("usage");
    for args in [
        &["check", "--no-such-option", "example.com.rhai"][..],
        &["no-such-command"],
        &["apply", "--dry-run"],
        &[],
    ] {
        let output = sandbox.run(2, args, "");
        assert_eq!(output.stdout, "", "{args:?}");
        assert!(output.stderr.contains("Usage: dnsforge"), "{args:?}");
    }
}
