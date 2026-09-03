# Changelog

## 0.5.0 (unreleased)

### Features

### Fixes

### Changes

## 0.4.0 (2026-09-04)

### Fixes

- Relative `import` paths in zone scripts now resolve against the zone file's
  directory instead of the current working directory, so shared modules work
  regardless of where dnsforge is invoked from and at any import depth

### Changes

- Update dependencies: rhai 1.26, base64 0.23, crossterm 0.29, aes-gcm 0.11,
  argon2 0.6, rand 0.10; encrypted keystores remain fully compatible (verified
  by a legacy-blob decryption test). hickory stays on 0.25 until a stable
  hickory-client 0.26 is released.

## 0.3.0 (2026-09-03)

### Fixes

- AXFR now consumes all response messages of a zone transfer; previously only
  the first message was read, so zones larger than one DNS message appeared to
  be missing records and the diff showed spurious additions

## 0.2.0 (2026-05-01)

### Features

- OPENPGPKEY record support (RFC 7929) via `openpgpkey(name, base64_key)`

## 0.1.0 (2026-04-19)

### Features

- Declarative DNS zone management with Rhai scripting
- AXFR zone transfer for fetching current zone state
- RFC 2136 dynamic updates with TSIG authentication
- Split-horizon DNS support (multiple views per zone)
- Record types: A, AAAA, CNAME, MX, NS, TXT, SRV, CAA, SOA
- Multi-string TXT records via function overloads
- Externally managed records with `keep()` rules
- SOA comparison ignoring serial number
- Interactive confirmation, `--dry-run`, and `--no-confirm` modes
- TSIG key storage with optional argon2id + AES-256-GCM encryption
- Password caching across multiple encrypted keys
- TSIG key name override support
- Colored, column-aligned diff output
- Cross-platform support (Linux, macOS, Windows)
