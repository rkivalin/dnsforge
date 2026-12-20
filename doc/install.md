# Installing dnsforge

This guide installs dnsforge and goes as far as a first check of a zone
file. [The DNS server](server.md) covers what the server has to allow, and
[TSIG keys](keys.md) the key that dnsforge signs its requests with.

## What dnsforge needs

- **Linux on x86_64 or aarch64, or macOS.** The packages and the binary for
  Linux need glibc 2.35 or later, which Debian 12, Ubuntu 22.04 and their
  successors have. On macOS, Homebrew builds dnsforge from source.
- **The DNS server of each zone**, usually its primary, which allows zone
  transfers and dynamic updates (RFC 2136) signed with a TSIG key, over TCP
  from the host that runs dnsforge ([The DNS server](server.md)).
- **A TSIG key** for HMAC-SHA256, HMAC-SHA384 or HMAC-SHA512, in the format
  of BIND's key files, as `tsig-keygen` writes it ([TSIG keys](keys.md)).

dnsforge is a command that runs and exits. It has no daemon and no
configuration file: each zone file names its server and its key, and the
only file that dnsforge keeps is the keystore of its TSIG keys.

## Getting dnsforge

Each [release](https://github.com/rkivalin/dnsforge/releases) has packages
for Debian, Ubuntu and Arch Linux, archives of the binary for Linux, and a
`SHA256SUMS` file signed by the maintainer. On macOS, Homebrew builds
dnsforge from source.

<!-- github -->
Below, put the number of the
[latest release](https://github.com/rkivalin/dnsforge/releases/latest) in
place of `<version>`.
<!-- /github -->

### Debian and Ubuntu

```sh
curl -fLO https://github.com/rkivalin/dnsforge/releases/download/v<version>/dnsforge_<version>-1_amd64.deb
sudo apt install ./dnsforge_<version>-1_amd64.deb
```

On aarch64, the package is `dnsforge_<version>-1_arm64.deb`. It installs
the binary as `/usr/bin/dnsforge`, and an example of a zone file as
`/usr/share/doc/dnsforge/examples/example.rhai`.

### Arch Linux

```sh
curl -fLO https://github.com/rkivalin/dnsforge/releases/download/v<version>/dnsforge-<version>-1-x86_64.pkg.tar.zst
sudo pacman -U dnsforge-<version>-1-x86_64.pkg.tar.zst
```

On aarch64, the package is `dnsforge-<version>-1-aarch64.pkg.tar.zst`. It
installs the same two files.

### macOS

```sh
brew install rkivalin/tap/dnsforge
```

Homebrew builds dnsforge from the source of the release, on Apple silicon
and on Intel alike, and `brew upgrade dnsforge` builds each new release.

### The binary

`dnsforge-<version>-x86_64-linux.tar.gz` and
`dnsforge-<version>-aarch64-linux.tar.gz` hold a folder of their own name,
with the binary, the example of a zone file and the license:

```sh
curl -fLO https://github.com/rkivalin/dnsforge/releases/download/v<version>/dnsforge-<version>-x86_64-linux.tar.gz
tar -xzf dnsforge-<version>-x86_64-linux.tar.gz
sudo install -m 0755 dnsforge-<version>-x86_64-linux/dnsforge /usr/local/bin/dnsforge
```

### Checking a download

`SHA256SUMS` lists the checksums of every file of a release, and
`SHA256SUMS.asc` is its signature by the key that GitHub has for the
maintainer:

```sh
curl -fLO https://github.com/rkivalin/dnsforge/releases/download/v<version>/SHA256SUMS
curl -fLO https://github.com/rkivalin/dnsforge/releases/download/v<version>/SHA256SUMS.asc
curl -fsSL https://github.com/rkivalin.gpg | gpg --import
gpg --verify SHA256SUMS.asc SHA256SUMS
sha256sum --check --ignore-missing SHA256SUMS
```

The tags of the releases are signed with the same key.

### From source

A build needs a recent stable Rust, as [rustup](https://rustup.rs/)
installs it:

```sh
git clone https://github.com/rkivalin/dnsforge
cd dnsforge
cargo build --release --locked
```

The binary is `target/release/dnsforge`. `cargo install --path . --locked`
builds it and installs it as `~/.cargo/bin/dnsforge` instead.

A build from source reports the version in `Cargo.toml`, unless
`DNSFORGE_VERSION` in the environment of the build names another.

## A first run

```sh
dnsforge --version
```

prints `dnsforge` and its version. A zone file is a script that names its
server, its zone and the TSIG key, then lists the records of the zone.
Write one as `example.com.rhai`:

```rhai
server("ns1.example.com");
zone("example.com", "example-key");

ns("ns1.example.com.");
ns("ns2.example.com.");
a("ns1", "192.0.2.53");
a("ns2", "198.51.100.53");
a("@", "192.0.2.10");
cname("www", "example.com.");
```

`dnsforge check` runs the script and checks what it adds, without the
server and without the key:

```sh
dnsforge check example.com.rhai
```

```
example.com.rhai: 1 zone
  example.com (example-key, 6 records, 0 keep rules)
```

## Next

- [The DNS server](server.md): what the server has to allow, and the TSIG
  key.
- [TSIG keys](keys.md): adding the key to dnsforge's keystore.
- [Writing zones](zones.md): the whole zone, since dnsforge deletes the
  records that a zone file leaves out.
- [Running dnsforge](running.md): a dry run, then the first change.
