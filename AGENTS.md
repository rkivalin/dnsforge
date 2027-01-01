# AGENTS.md

## Project

dnsforge manages DNS zones that are written as scripts. A zone file is a
Rhai script that names the zone's DNS server and TSIG key and lists every
record that the zone should have. dnsforge reads the zone from the server
with a zone transfer (AXFR), shows what differs, and applies the
difference as one dynamic update (RFC 2136) for each zone, or as several
where one doesn't hold it, the transfer and the updates all signed with
the TSIG key. Whoever keeps the zones runs it, on Linux or macOS, from a
shell, from cron or from CI: it is a command that runs and exits, with no
daemon, no configuration file and no state but the zone on the server. The
one file that it keeps is the keystore of its TSIG keys, one for each
user.

It is a single Rust binary (tokio, hickory-dns, rhai, clap, argon2 and
aes-gcm). There is no design document: `doc/` is the documentation for
users, and a change that they see, such as a function of the zone
scripts, an option, the output, an exit code, the keystore or a message
that the docs quote, changes it in the same commit, by the rules of
[Documentation](#documentation). A change that they have to act on when
upgrading also goes into `doc/upgrading.md`, which lists what each upgrade
asks. `doc/reference.json` is made from the code and changes with it, as
[The reference](#the-reference) says.

## Layout

- `src/main.rs` is the command line: it parses the arguments of `cli.rs`,
  sets up the log of `-v` on the standard error, and runs `apply`, `check`
  or a `key` command. A dry run that finds changes exits with 1 here.
  `VERSION` is the version that `--version` prints. There is no library
  crate: the tests are unit tests in the modules, and `tests/exit_codes.rs`,
  which runs the built binary.
- `sync.rs` is `apply` and `check`. `apply` runs the zone files, keeps the
  zones that `--zone` selects, loads each TSIG key once, trying the
  passwords already given in the run first, reads each zone with
  `dns/axfr.rs`, compares it with `diff.rs`, plans its updates with
  `dns/update.rs`, prints the changes with `display.rs`, and which zones
  need more than one update, asks, and sends the updates, one zone after
  the other. An error up to the plan of the last zone shows nothing and
  sends nothing. `check` runs the files and connects to nothing.
- `script/mod.rs` runs a zone file in a Rhai engine with the limits that
  `doc/zones.md` gives, such as 200 000 operations, and without Rhai's
  optimizer, which drops an `import` in a block. `script/imports.rs`
  resolves an `import` from the folder of the file that it is in, runs each
  file once, refuses files that import each other and a chain of more than
  32 files, and names a file that isn't there by the path that it looked
  for. `script/builtins.rs` has `FUNCTIONS`, the table of the functions
  that a script may call besides Rhai's own, each with its signatures, its
  description and the closure that registers it: the engine gets what the
  table has and nothing else. Its `ScriptState` collects the zones:
  `server()` sets the server of the zones that follow, `zone()` starts one
  with a TTL of 3600, and each record goes to the last zone.
- `dns/name.rs` parses each name that a script writes, of a zone, a record or
  a keep rule, or one that a record points to, when the script runs, and
  shows each name that dnsforge prints, in a form that it parses back to the
  same bytes, but for the heading of a zone, which has the domain as the
  script writes it. After the script, no name is made from text again.
  hickory's own text of a name takes fewer characters and has octal escapes:
  it serves the issuer of a CAA record and the name of a TSIG key alone.
- `dns/record.rs` has the record that dnsforge compares: its name, hickory's
  `Name`, which is absolute, has the case that the script or the server gives
  it, and is compared without regard to case, its TTL, its type and hickory's
  data, and the types that dnsforge leaves alone: those of DNSSEC, and those
  that hickory doesn't know. hickory writes the target of an SRV record to
  the wire in lower case, and those of the other records as they are. A
  test of the case of a name compares the bytes of its labels or its text,
  as two `Name` in different cases are equal. The data of two records is
  compared with `has_data_of`, never as hickory's, which has the domain of a
  CAA record's issuer as text, with its case.
  `diff.rs` compares records whole, TTL included, never deletes what a
  `keep()` rule names, one type of a name or every type, and compares the
  SOA record without its serial, sending a changed one with the server's
  serial plus one, as a server ignores one whose serial isn't greater.
- `dns/connection.rs` sends one signed request over a TCP connection of its
  own and gives every message of the answer, each with its signature
  checked. hickory-proto writes, signs, checks and reads the messages, and
  the connection is dnsforge's: hickory's own client drops messages that
  arrive faster than it hands them on. It has 30 seconds to connect, and 30
  from the request to the end of the answer. It sends nothing of a request
  that doesn't fit in one message with its signature, where hickory leaves
  out what doesn't fit, the signature too. `encode` makes this check without
  a connection, for the plan of the updates. An answer that hickory can't
  read is an error at once, with hickory's reason, and one with the ID of
  another request is skipped.
- `dns/axfr.rs` reads a zone, across as many messages as the server sends,
  up to the closing SOA record. `dns/update.rs` plans the updates of a
  zone, sends them one after the other, each with no prerequisite on what
  the zone holds, and turns the server's answer into an error. One without
  an answer that counts may be applied, and its error says so. One update
  has the changes in the order that `diff.rs` gives them and `display.rs`
  prints, deletions first, but for the name servers that leave the zone
  itself, which it deletes last. Changes that don't fit in one are split
  between names: the SOA record first, then the names that gain records,
  those that change, and those that lose them, but for the order that
  BIND's checks of the zone after each update need, of the hosts of MX
  records and of the zone's name servers. `Hosts` finds what makes BIND take
  such a host before and after the changes, at its own name, by a wildcard,
  by a delegation or by the names below it, from the records that the server
  has and what the changes make of them, so with those that a keep rule
  keeps. Names that need each other go in one update. "Changes that don't
  fit in one update" in `doc/running.md` has what a user sees of the split.
  `dns/tsig.rs` signs every message with the zone's key, the transfer too,
  as a server whose views are chosen by the key needs: HMAC-SHA256, -SHA384
  or -SHA512, with 300 seconds of fudge.
- `keystore.rs` reads and writes the keystore, `keys.txt` in the `dnsforge`
  folder of `dirs::data_dir()`, a line for each key with five fields
  separated by colons, through a temporary file that has the mode `0600`
  from the start. It parses BIND's key files, encrypts a secret with
  AES-256-GCM under a key that argon2id derives from a password, and asks
  for passwords through rpassword, which opens the terminal itself: a
  redirected standard input doesn't answer it.
- `display.rs` prints the changes, in columns, and their count on the
  standard output, colored as `--color` says. `error.rs` has the kinds of
  error, with the words that start their messages, such as `DNS error:`
  and `key error:`.
- `reference.rs` and `reference_data.rs` are built in the tests alone, as
  [The reference](#the-reference) says.
- `examples/example.rhai` is a zone file that calls most of the functions.
  The packages install it as `/usr/share/doc/dnsforge/examples/example.rhai`,
  the archives hold it, and the Homebrew formula installs `examples/` in
  its share folder. A test reads the calls in it, but none runs it:
  `cargo run -- check examples/example.rhai` does.
- `Dockerfile` builds a release for amd64 and arm64 on Debian bookworm,
  whose glibc is the oldest that the binary may need: the binary,
  cross-compiled on the build machine, its archive, and the `.deb` and
  Arch packages that `release/nfpm.yaml` describes, which depend on the
  newest glibc whose symbols the binary uses. It fails when the binary
  loads a library that the packages don't depend on. It runs the unit
  tests again, with `--release`, when it builds for the platform that it
  runs on, and copies `doc/` and `examples/` into the build stage for them,
  as the tests of the reference read both. It doesn't run
  `tests/exit_codes.rs`. `.dockerignore` lets only what the build needs
  into its context. `release/publish.sh` builds a release with it and
  publishes it, for the platforms of `release/publish.conf`, and
  `release/homebrew.rb` and `release/homebrew.sh` are the Homebrew formula
  and the script that points it at a release, as [Releases](#releases)
  says.
- `.github/workflows/ci.yml` has three jobs. `check` runs the format
  check, clippy and the tests on Ubuntu. `package` builds the release with
  `release/publish.sh --out` and publishes nothing. `macos` runs the tests
  on macOS, which no release builds for, as Homebrew builds dnsforge there
  from source; it runs neither clippy nor the format check.
- `doc/` holds the documentation for users, which `doc/README.md` lists:
  installing, the DNS server, TSIG keys, writing zones, running dnsforge,
  troubleshooting and upgrading. It is plain Markdown with relative links,
  so that it reads on GitHub and on a web site alike. The project's site,
  kivalin.dev, shows it as of the latest release and writes that release's
  version in place of `<version>`: a command or a file name that needs a
  version of dnsforge writes `<version>`, never the number of a release,
  and in code only, as GitHub takes it for an HTML tag in prose and hides
  it. What only a reader on GitHub needs, such as where to find the
  version to put in its place, goes between the lines `<!-- github -->`
  and `<!-- /github -->`, which the site leaves out. `doc/reference.json`
  isn't written by hand.

## Build and test

```sh
cargo build --locked                    # target/debug/dnsforge
cargo test --locked
cargo run -- check examples/example.rhai
```

Before a commit, the checks of the job `check` pass:

```sh
cargo fmt --check
cargo clippy --all-targets --locked -- -D warnings
cargo test --locked
```

- A build needs a stable Rust with the edition 2024, and a C compiler for
  ring, which hickory-dns computes the TSIG signatures with. On Linux, the
  binary links no library but glibc's and libgcc's.
- The tests need no network but the loopback interface, no DNS server and
  no terminal, but they need the whole checkout: the tests of the reference
  read `doc/` and `examples/`. They cover the comparison of records
  (`diff.rs`), the bytes of the question for a zone and the collection of a
  transfer from its messages, and an error in any message of one
  (`dns/axfr.rs`), the answers of a server on the loopback interface: many
  messages at once, to another request, slow, cut off, unreadable, wrongly
  signed, or unsigned from the first message or after it, and requests of
  every length near the limit, sent whole or not at all
  (`dns/connection.rs`), the text of names (`dns/name.rs`), the name of the
  key in a signature (`dns/tsig.rs`), the order of the changes in an update,
  the bytes of its names, the message for each answer to one, or for none,
  and the split of the changes that one doesn't hold: its order, that each
  update is full and no name is in two, the changes that can't be split, and
  that a model of a server, with BIND's checks, takes each update of a
  split, of random changes with keep rules too, which are the same in every
  run (`dns/update.rs`), the names in the data and the TXT data of records,
  and the comparison of CAA records (`dns/record.rs`), the names of the
  zones, records and keep rules that the functions of a script add, the
  range of each number that they take, the timers of `soa()`, the types that
  `keep()` takes and those that it refuses, and a `ttl()` before the first
  `zone()` (`script/builtins.rs`),
  the encryption of the keystore, with a blob that older crates encrypted
  and that a keystore on disk may still hold, the mode of its temporary
  file, the lines of it that can't be read, and the forms of BIND's key
  files (`keystore.rs`), `import` from the folder of the file that it is in
  and in a block, the limit of a chain of them, which of several functions of
  one name a call reaches across imports, and the limit of operations,
  which leaves room for 25 000 records written out, which write files in the
  temporary directory (`script/mod.rs`), the error for an IPv6 address in
  `server()` without brackets or a port (`sync.rs`), `--version`, and the
  reference.
- `tests/exit_codes.rs` runs the binary and checks each exit code of
  "Exit codes" in `doc/running.md`, with what goes to the standard output
  and the standard error: `check`, `apply` with and without `--dry-run`,
  `key list`, `key add --no-password`, `key remove`, `--help`, `--version`
  and wrong command lines, changes that go in several updates, one of which
  fails or none, and changes that no update can have: those of one name that
  are too long, and a string of more than 255 bytes. Each run has no
  terminal, so that a question for a password fails rather than waits, and an
  empty environment but for `HOME` and `XDG_DATA_HOME` in a temporary
  directory, which holds its keystore, so the user's own is never read. The
  server of these tests is a thread that listens on `127.0.0.1` and answers
  signed requests: a transfer with a zone of one address, or with an error for
  another zone, an update by keeping it for the test to look at and
  accepting it, or with the code that the test gives for the update of that
  number, and a request that another key signed by refusing it. No update
  changes its zone.
- No test runs dnsforge against a real server, checks what a server makes
  of an update, asks for a password, or checks what else a function of a
  script adds: a change to those is tried against the DNS server of
  [Trying it locally](#trying-it-locally).

### The reference

`doc/reference.json` describes the command line, the variables of the
environment that dnsforge reads and the functions of a zone script, for
the reference pages of the docs on kivalin.dev. Three places make it:

- `src/reference.rs` writes it, and its header describes the format,
  whose version is `FORMAT`. It knows nothing of dnsforge, which gives it
  what it has, and it is built in the tests alone:
  `#[cfg(test)] #[allow(dead_code)] mod reference;` in `main.rs`, with
  clap's `env` feature and `serde_json` among the dev-dependencies.
  `FORMAT` goes up when a reader written for the format before would
  misread or refuse the file: when a member changes what it means, goes
  away or stops being required, and not when a member is added that an
  older reader can leave alone. The site refuses a format that it doesn't
  know, so a release that raises `FORMAT` is published only once the site
  reads it.
- `src/reference_data.rs` gives it dnsforge's parts: the command line,
  from `Cli::command()`, so the doc comments of `cli.rs` are the help that
  the reference shows; the environment, a list written by hand of
  `RUST_LOG`, `NO_COLOR` and `XDG_DATA_HOME`; the table `functions`, a row
  for each entry of `FUNCTIONS`; and the guides, the pages of `doc/` that
  explain them, `running.md#commands-and-options`,
  `running.md#the-environment` and `zones.md`.
- `FUNCTIONS` in `src/script/builtins.rs` is the one table that the
  functions of a script are registered from and described by. rhai's
  `internals` feature lets the tests list what an engine has, and lets
  `script/imports.rs` run an import in the state of the script, so that it
  counts towards the script's limits.

`DNSFORGE_UPDATE_REFERENCE=1 cargo test reference` writes
`doc/reference.json` again, and runs the other tests of `reference.rs` and
`reference_data.rs` with it. The tests below, in `reference_data.rs` but
for those of `builtins.rs`, tie the reference, the table, `doc/zones.md`
and `examples/example.rhai` together, and fail with what differs:

- `describes_the_code_in_the_reference`: `doc/reference.json` is the
  reference that the code makes, to the byte.
- `registers_each_signature_of_the_table_and_nothing_else`, in
  `builtins.rs`: the engine has the signatures of `FUNCTIONS`, by name and
  number of arguments, and no other function of dnsforge's.
  `names_each_function_once_and_each_signature_by_its_function`, beside
  it, checks the table itself.
- `calls_each_function_in_an_example_and_only_functions_that_exist`:
  `examples/example.rhai` or a block of `rhai` in `doc/zones.md` calls
  each function of the table, and each of their calls, by name and number
  of arguments, is to a function that exists: dnsforge's, Rhai's own, or
  one that the examples define with `fn`.
- `names_each_function_in_the_guide_and_only_functions_that_exist`: the
  text of `doc/zones.md` has each function at the start of code, as in
  `` `ttl(seconds)` ``, and its code outside the blocks calls no function
  that doesn't exist, by name.
- `names_each_variable_of_the_environment_in_the_documentation`:
  `doc/running.md` names each variable of the list in code.
- `has_the_page_and_the_heading_of_each_guide`: each guide is a page of
  `doc/`, with a heading for its fragment, by the anchor that GitHub gives
  it.

No test compares the descriptions of the table with the prose of
`doc/zones.md`, the table of options in `doc/running.md` with the command
line, or the Rhai of `README.md` and `doc/install.md` with anything, and
nothing finds a variable that the code reads and the list leaves out. The
variables that a zone file reads with `env()` are the script's, not
dnsforge's. So, in the same commit:

- a function, a signature or a description changes `FUNCTIONS`, its
  section of `doc/zones.md`, and the table of "Records" there if it adds a
  record, a call in an example, the messages of its errors that
  `doc/troubleshooting.md` quotes, and `doc/reference.json`;
- an option, a command or the doc comment of one in `cli.rs` changes
  "Commands and options" in `doc/running.md`, and `doc/reference.json`;
- a variable of the environment that dnsforge starts or stops reading
  changes the list in `reference_data.rs`, "The environment" in
  `doc/running.md`, and `doc/reference.json`.

### Trying it locally

dnsforge is tried against a BIND of its own, which listens on `127.0.0.1`
alone, and never against a real DNS server. From the root of the checkout,
on Linux with Docker, this starts BIND 9.20 in a container with the zone
`example.com` and the TSIG key `example-key`, which may transfer the zone
and update any record of it, as [BIND 9](doc/server.md#bind-9) has it,
then applies a zone file to it with a keystore in the same temporary
directory:

```sh
cargo build
try=$(mktemp -d)
secret=$(head -c 32 /dev/urandom | base64)
cat >"$try/named.conf" <<EOF
options {
  directory "/var/cache/bind";
  listen-on port 5300 { 127.0.0.1; };
  listen-on-v6 { none; };
  recursion no;
  dnssec-validation no;
  notify no;
};
controls { };
key "example-key" { algorithm hmac-sha256; secret "$secret"; };
zone "example.com" {
  type primary;
  file "/etc/bind/example.com.zone";
  journal "/var/cache/bind/example.com.jnl";
  allow-transfer { key example-key; };
  update-policy { grant example-key zonesub ANY; };
};
EOF
printf '%s\n' '$TTL 3600' '@ SOA ns1 hostmaster 1 3600 600 86400 300' \
  '@ NS ns1' 'ns1 A 127.0.0.1' 'old A 192.0.2.99' \
  '_acme-challenge TXT "token"' >"$try/example.com.zone"
cat >"$try/example.com.rhai" <<'EOF'
server("127.0.0.1:5300");
zone("example.com", "example-key");

ns("ns1.example.com.");
a("ns1", "127.0.0.1");

a("@", "192.0.2.10");
aaaa("@", "2001:db8::10");
cname("www", "example.com.");
mx("@", 10, "mail.example.com.");
a("mail", "192.0.2.25");
txt("@", "v=spf1 mx -all");
keep("_acme-challenge", "TXT");
EOF
mkdir "$try/dnsforge"
printf 'example-key:example-key:hmac-sha256:plain:%s\n' "$secret" \
  >"$try/dnsforge/keys.txt"
docker run -d --rm --name dnsforge-dns --network host \
  -v "$try/named.conf:/etc/bind/named.conf:ro" \
  -v "$try/example.com.zone:/etc/bind/example.com.zone:ro" \
  internetsystemsconsortium/bind9:9.20 -g -c /etc/bind/named.conf
dnsforge() { XDG_DATA_HOME="$try" target/debug/dnsforge "$@"; }
dnsforge key list
dnsforge check "$try/example.com.rhai"
timeout 30 sh -c \
  'until docker logs dnsforge-dns 2>&1 | grep -q " running$"; do sleep 1; done'
dnsforge apply --dry-run "$try/example.com.rhai"    # 7 changes, exits with 1
dnsforge apply --no-confirm "$try/example.com.rhai"
dnsforge apply --dry-run "$try/example.com.rhai"    # No changes.
docker exec dnsforge-dns dig +noall +answer -p 5300 @127.0.0.1 \
  example.com AXFR -y "hmac-sha256:example-key:$secret"
docker rm -fv dnsforge-dns
rm -rf "$try"
unset -f dnsforge
```

- `dnsforge` is a shell function for the block, which `unset -f` removes
  at its end. It runs the build of `cargo build` with `XDG_DATA_HOME` set
  to the temporary directory, so dnsforge's keystore is
  `$try/dnsforge/keys.txt`, and the user's own is never read
  ([Where the keystore is](doc/keys.md#where-the-keystore-is)). On macOS,
  `XDG_DATA_HOME` doesn't count.
- The block writes the keystore's line itself, as
  [Without a prompt](doc/keys.md#without-a-prompt) does, and
  `dnsforge key add --no-password` adds a key without a terminal too. An
  encrypted key is tried by hand in a terminal, with `XDG_DATA_HOME` set in
  the same way.
- BIND shares the host's network but listens on `127.0.0.1`, port 5300,
  alone. With `recursion no` and `notify no` it sends nothing to any other
  server, and `controls { };` opens no channel for `rndc`. Where the port
  is taken, another one goes into both `named.conf` and `server()`. The
  first run pulls the image.
- `-g` keeps BIND in the foreground with its log on the standard error,
  where the block waits for its line `running`. `docker logs dnsforge-dns`
  shows each transfer and update, as in
  `updating zone 'example.com/IN': deleting an RR at old.example.com A`,
  and why BIND refuses one.
- The first dry run shows 7 changes: it deletes `old` and adds what the
  script has, and leaves `_acme-challenge`, which `keep()` names, and the
  SOA record, which the script doesn't describe. After `apply`, the second
  says `No changes.`, and dig's transfer shows the zone as BIND has it,
  with its serial raised to 2. BIND keeps the changes in its journal, in a
  volume of the container that `docker rm -fv` removes with it, and not in
  `$try/example.com.zone`.
- Views chosen by their keys are tried with a key and a `view` for each in
  `named.conf`, as in [Split views](doc/server.md#split-views), each zone
  with a file and a journal of its own, and a `zone()` for each view in
  the script.

## Releases

A release is a signed tag, such as `v1.240`, and a GitHub release of it
with what the Dockerfile's `dist` target builds for the platforms of
`release/publish.conf`: the archives of the binary and the `.deb` and Arch
packages for x86_64 and aarch64 Linux, and `SHA256SUMS` with its
signature. There is no container image, and no build for macOS: Homebrew
builds dnsforge there from the source of the tag.

- The version is the base number, the first part of the version in
  `Cargo.toml`, which stays `N.0.0`, and the build number, the count of
  commits: `1.240`. The base number goes up when an upgrade can't be taken
  without a change to what uses dnsforge, such as the zone files, the
  keystore or the scripts that run it, as
  [Upgrading](doc/upgrading.md#versions) says. A build gets the version as
  `DNSFORGE_VERSION`, which `--version` prints, and without it dnsforge
  reports the version in `Cargo.toml`. `main` stays linear, and a commit
  that a release tag reaches is never rewritten.
- `release/publish.sh` releases `main` once CI has passed on it. It drafts
  the notes from the commits since the last release and opens them in
  `$EDITOR`, builds everything in Docker, signs the tag, whose message is
  the notes, and `SHA256SUMS`, then pushes the tag and creates the GitHub
  release. A run that stops after the tag picks up from it. There is no
  changelog file: the tags and the releases hold the notes.
- CI builds the release too, with `release/publish.sh --out`, and
  publishes nothing: for amd64 alone on a pull request, and for every
  platform of `release/publish.conf` on `main`. A release build that broke,
  such as a base image, nFPM or the cross build for arm64, shows there
  before a release. CI emulates no other platform, so the Dockerfile has to
  cross-compile for every platform but amd64. The script waits for the
  workflow by its file name, `ci.yml`.
- The script takes the name from `Cargo.toml`, which makes the build
  arguments `DNSFORGE_VERSION` and `DNSFORGE_REVISION`, the second of which
  the Dockerfile leaves unused, and the platforms to build for from
  `release/publish.conf`. That file names no image, so the script refuses
  `--image` and `DNSFORGE_IMAGE`.
- It needs `gh` signed in, `jq`, `gpg` with the key that signs the tag, and
  a buildx builder that builds for several platforms at once:
  `docker buildx create --name <builder> --driver docker-container`, then
  `--builder <builder>`. `--out DIR` builds a release into a directory and
  publishes nothing, and needs neither `gh`, `jq` nor `gpg`, and `--force`
  lets it build a tree with uncommitted changes. For amd64 alone,
  `release/publish.sh --out DIR --platform linux/amd64` needs no builder
  but Docker's own.

Once the release is published, `release/homebrew.sh TAP` points the
Homebrew formula at it. `TAP` is a checkout of the tap `rkivalin/tap`, up
to date with its remote, that holds `dnsforge.rb`. The script writes it
from `release/homebrew.rb`, with the version of the latest release, or of
`--tag TAG`, and the SHA-256 of the source archive that GitHub makes of
its tag. It refuses a release that is a draft or a prerelease, a tag that
isn't `vN.B`, a version older than the tap's, an archive without
`Cargo.lock`, and a tap that is behind its remote or has changes to the
formula. It leaves the change uncommitted and prints the `git commit`
and `git push` that publish it once its diff looks right. It needs `gh`
signed in, `curl`, `git`, `sha256sum` and `tar`.

The formula builds dnsforge with `cargo install` and Homebrew's Rust, with
`DNSFORGE_VERSION` set to the release's version, and installs `examples/`
in its share folder. Its test expects `dnsforge --version` to print
`dnsforge` and the version, the form that a test in `cli.rs` checks too. A
change to the formula is made in `release/homebrew.rb`, as the formula's
first lines say in the tap. The script finds the repository in the
`homepage` line of `release/homebrew.rb`, and the tap's version in the
`url` line of the tap's formula, so both keep their form.

## Deployment details

dnsforge is public, and anyone runs it against their own DNS servers.
Nothing from a real deployment may appear in code, tests, examples, docs,
comments or commit messages: no hostnames, domains, zones, addresses, TSIG
key names or secrets, account or organization names, internal tools or
private issue trackers. Use the domains reserved for examples, such as
`example.com`, and made-up names instead.

The names below are the exception: they are the project's own and public
on purpose. Only the names listed are public: another host of the same
domain, or another repository of the same account, is not.

- `Roman Kivalin <roman@kivalin.dev>`, the maintainer, in the metadata of the
  packages, and the name alone in `LICENSE`.
- `rkivalin`, the maintainer's account on GitHub, and its repository
  `github.com/rkivalin/dnsforge`, with the releases, the source archives
  and the files of dnsforge.
- `rkivalin/tap`, the Homebrew tap, which
  `brew install rkivalin/tap/dnsforge` installs dnsforge from.
- `https://github.com/rkivalin.gpg`, the keys that sign the releases.
- `kivalin.dev`, the site of the project, which shows its docs.

The sites of Rhai, `rhai.rs`, and of rustup, `rustup.rs`, which the docs
link to, and `letsencrypt.org`, the domain of the certificate authority in
the CAA record of `examples/example.rhai`, are named as the public projects
and services that they are, and the try-out names the image that ISC
publishes for BIND. Everything else uses `example.com` and names under it,
such as `ns1.example.com` and `mail.example.com`, `example.net` for a
second zone or a name outside the zone, addresses of the ranges reserved for documentation, such as
`192.0.2.53`, `198.51.100.53`, `203.0.113.1` and `2001:db8::10`, the TSIG
keys `example-key`, `internal-key` and `external-key`, `example-net` as a
second name in the keystore, `my-tsig-key` in `examples/example.rhai`, the
views `internal` and `external`, and made-up names such as `web1` and
`STAGING_IP`. The try-out above uses `127.0.0.1`.

## Code

- Rust edition 2024 with the default `rustfmt` style. `cargo fmt --check`,
  `cargo clippy --all-targets -- -D warnings` and `cargo test` pass before
  a commit.
- Shell code, in scripts, the Dockerfile and CI steps alike, prints with
  `printf`, not `echo`, whose handling of backslashes and of a first
  argument such as `-n` differs between shells.
- Where code exists only because of another program, such as a DNS server
  that behaves in a way of its own, name that program in a comment.
- Avoid other code comments unless absolutely necessary.
- Prefer documentation comments on public functions, types and constants.
  They describe the current state only (no history) and what the item does
  and how to use it, not how it is implemented.
- Use American English in names, comments, docs and commit messages:
  `authorization`, `serialize`, `behavior`.
- Show sizes in SI units: 1 kB = 1000 bytes, 1 MB = 1000000 bytes. Write a
  power of 1024 with a binary prefix, as in `19MiB`, and never label it kB,
  MB or GB.
- RFC 2136 defines the dynamic updates, RFC 8945 their TSIG signatures,
  RFC 5936 the zone transfer, RFC 1034 and RFC 1035 names and records, and
  RFC 2782, RFC 8659 and RFC 7929 the records of SRV, CAA and OPENPGPKEY.
  The Rhai book defines the language of the zone files, and BIND 9.20 is
  the server that `doc/server.md` and the try-out use.
- A message that `doc/troubleshooting.md` quotes is part of the docs: a
  change of its words changes the table that quotes it. The output that
  `doc/running.md` shows, the lines of the changes, their count,
  `No changes.`, `Done.` and `Aborted.`, and the exit codes are read by
  scripts, and so is the keystore's format, which `doc/keys.md` gives and
  scripts write: a change to them is one that users act on. A keystore
  that an older release wrote keeps loading, as the test of the legacy
  blob in `keystore.rs` checks for its encryption.

## Documentation

`doc/` is for whoever keeps zones with dnsforge, from a shell, from cron or
from CI, and who scans a page for what they need. These rules are for the
text that a change adds or touches:

- A sentence stays if it helps a typical user to do or to decide something.
  What nobody acts on is left out, however true it is: how the code works,
  what BIND or a library does by itself, or what a message says.
- A fact is told in one place, and another page has a link to it, with a
  few words at most.
- What only a few need, such as an unusual setup, an exact limit, a format
  or a rare failure, goes under a heading `## Advanced` at the end of its
  page, each topic below it with a heading of level 3. There is no page for
  advanced topics alone.
- What the tests of [The reference](#the-reference) look for in a page
  stays there, such as each function in `doc/zones.md`.
- `doc/troubleshooting.md` has an error only if its message doesn't say
  what is wrong and what to do.
- The list of each upgrade in `doc/upgrading.md` has only what someone has
  to act on, each in two or three sentences: who has to act, what they do,
  and how they see that it is done. A change that asks nothing isn't in it.
- A change gets new text only where the docs would be wrong without it, or
  would lack what a typical user needs. The fix of an edge case rarely
  does.
- A detail that these rules leave out isn't missing, and a review doesn't
  ask for it.

## Commits

Conventional commits: `type(scope): summary`, e.g.
`feat: add --version and number releases 1.N`,
`build: build releases and their packages in Docker`.

- `type` is one of `feat`, `fix`, `docs`, `refactor`, `perf`, `test`,
  `build`, `ci`, `chore`.
- `scope` is the area touched, such as a module. Reuse the scopes already
  in `git log`, and leave the scope out when a change spans several.
- The summary is imperative, starts in lower case, has no final period and
  keeps the whole line within 72 characters. It says what the commit does,
  not how.
- A change that a user has to act on when upgrading, such as a function, an
  option or an output that changes, has a `!` after its type and scope:
  `build!: remove the old release pipeline and its macOS archives`. A
  `BREAKING CHANGE:` footer may say what to do. `doc/upgrading.md` lists it,
  and so do the notes of the next release, under Upgrading, if a typical
  installation has to act on it.
- Add a brief body only for what would be hard to understand from the diff.
  It doesn't retell the diff or the history of the change.
- No `Co-Authored-By` or other attribution footer.

dnsforge's scopes are the modules of `src/`, such as `script`, `keystore`,
`dns`, `diff`, `sync` or `cli`:
`refactor(script): register the zone functions from one table`,
`test(keystore): say which crates encrypted the legacy blob`.
