# Security

## Reporting a vulnerability

Report a vulnerability in private, and not in an issue, a pull request or
a discussion, which everyone can read. On GitHub, under the Security tab
of the repository, "Report a vulnerability" opens a form that only you and
the maintainer see:
<https://github.com/rkivalin/dnsforge/security/advisories/new>.

A report helps most when it says:

- the version of dnsforge, as `dnsforge --version` prints it, and whether
  it runs from a package, an archive of a release, Homebrew or a build of
  your own;
- what an attacker can do, and what they need first: dnsforge holds TSIG
  secrets in its keystore and changes DNS zones, so say whether they need
  an account on the host, a zone file of their own, or a place on the
  network between dnsforge and the DNS server;
- how to reproduce it: the zone file, the commands and what they print, as
  small as they can be.

Leave out secrets, such as TSIG secrets and the lines of the keystore, and
the names and addresses of your own zones and servers, unless they are
part of the problem.

## Supported versions

Only the newest release is supported. A fix comes in a new release, and
not as a change to an older one: [Upgrading](doc/upgrading.md) says what
an upgrade needs.
