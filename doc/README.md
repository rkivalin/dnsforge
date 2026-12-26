# dnsforge documentation

dnsforge manages DNS zones that are written as scripts. Each zone is a
[Rhai](https://rhai.rs/) script that lists the records the zone should
have. dnsforge reads the zone from its DNS server with a zone transfer,
shows what differs, and applies the difference as a dynamic update
(RFC 2136), signed with a TSIG key that it keeps in a keystore of its own.
It runs on Linux and macOS, as a command: there is no daemon, and no state
but the zone on the server.

- [Installing dnsforge](install.md): what it needs, the packages, Homebrew,
  the archive, building from source, and a first run.
- [The DNS server](server.md): zone transfers, dynamic updates and the
  TSIG key that dnsforge needs, with BIND 9 as the example, split views
  included.
- [TSIG keys](keys.md): adding, listing and removing keys, where the
  keystore is, its encryption, keys for scripts that run unattended, and the
  format of the keystore.
- [Writing zones](zones.md): the script language, names, every function,
  records that something else manages, the environment, several zones and
  views, and sharing records between zones.
- [Running dnsforge](running.md): checking zone files, dry runs, applying,
  selecting zones, the output, exit codes, use from a script or CI, and the
  options.
- [Troubleshooting](troubleshooting.md): the errors whose message alone
  doesn't say what to do, why BIND refuses an update, and changes that come
  back on every run.
- [Upgrading](upgrading.md): versions, and what each upgrade asks.
