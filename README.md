# dnsforge

dnsforge manages DNS zones that are written as scripts. Each zone is a
[Rhai](https://rhai.rs/) script that lists the records the zone should
have. dnsforge reads the zone from its DNS server with a zone transfer
(AXFR), shows what differs, and applies the difference as a dynamic update
(RFC 2136), signed with a TSIG key.

- **Zones as scripts**, with variables, loops, conditions, functions,
  modules and the environment, for records that repeat or differ between
  environments.
- **Compared with the server.** The zone on the server is the state: there
  is no state file to keep in step.
- **One update for each zone**, which the server applies whole or not at
  all. Changes that one doesn't hold, such as thousands of new records, go
  in several, and dnsforge says so first.
- **A preview first.** dnsforge shows the changes and asks before it
  applies them, only shows them with `--dry-run`, or applies them without
  asking with `--no-confirm`, for cron and CI.
- **Split views**, each with a TSIG key of its own, sharing records through
  functions.
- **Records that something else manages**, such as ACME challenges, kept
  with `keep()` rules.
- **Encrypted keys.** TSIG keys can be stored encrypted with argon2id and
  AES-256-GCM, and keys that share a password ask for it once in a run.

## What it needs

- Linux on x86_64 or aarch64, or macOS.
- A DNS server that allows zone transfers and dynamic updates signed with
  a TSIG key, such as BIND 9 ([The DNS server](doc/server.md)).
- The TSIG key, in the format of BIND's key files.

## Installing

On Debian and Ubuntu, with the number of the
[latest release](https://github.com/rkivalin/dnsforge/releases/latest) in
place of `<version>`:

```sh
curl -fLO https://github.com/rkivalin/dnsforge/releases/download/v<version>/dnsforge_<version>-1_amd64.deb
sudo apt install ./dnsforge_<version>-1_amd64.deb
```

On macOS:

```sh
brew install rkivalin/tap/dnsforge
```

[Installing dnsforge](doc/install.md) has the packages for aarch64 and
Arch Linux, the archive of the binary, checking the signature of a
release, and building from source.

## Trying it

A zone file, `example.com.rhai`, describes the whole zone: dnsforge deletes
the records that it leaves out.

```rhai
server("ns1.example.com");
zone("example.com", "example-key");

ns("ns1.example.com.");
ns("ns2.example.com.");
a("ns1", "192.0.2.53");
a("ns2", "198.51.100.53");

a("@", "192.0.2.10");
aaaa("@", "2001:db8::10");
cname("www", "example.com.");
mx("@", 10, "mail.example.com.");
a("mail", "192.0.2.25");
txt("@", "v=spf1 mx -all");
keep("_acme-challenge", "TXT");
```

With the zone's TSIG key in dnsforge's keystore,
`dnsforge key add example-key.key`, three commands check the file, show
what would change, and change it after asking:

```sh
dnsforge check example.com.rhai
dnsforge apply --dry-run example.com.rhai
dnsforge apply example.com.rhai
```

## Documentation

The [doc](doc/README.md) folder has the documentation, which
https://kivalin.dev/dnsforge/docs/ shows too:

- [Installing dnsforge](doc/install.md)
- [The DNS server](doc/server.md), with BIND 9 as the example
- [TSIG keys](doc/keys.md)
- [Writing zones](doc/zones.md), with every function
- [Running dnsforge](doc/running.md)
- [Troubleshooting](doc/troubleshooting.md)
- [Upgrading](doc/upgrading.md)

## Development

```sh
cargo build
cargo test
cargo fmt --check
cargo clippy --all-targets --locked -- -D warnings
```

CI runs the format check, clippy and the tests on Linux, builds the
packages of a release, and runs the tests on macOS too.
[examples/example.rhai](examples/example.rhai) is a zone file that uses
most of the functions.

[AGENTS.md](AGENTS.md) describes the code and how to build, try and test it.

## Security

Report a vulnerability in private, as [SECURITY.md](SECURITY.md) says. Only
the newest release gets fixes.

## License

MIT
