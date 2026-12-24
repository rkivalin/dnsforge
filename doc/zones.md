# Writing zones

A zone file is a script that describes zones whole. Each record that it
adds is one that the zone should have, and dnsforge deletes from the zone
every record that the script doesn't add, unless a keep rule keeps it
([Records that something else manages](#records-that-something-else-manages)).
A script that adds a single record to an existing zone deletes all the
others: start from what the zone has, and look at a dry run before the
first change ([Running dnsforge](running.md)).

A small zone, `example.com.rhai`:

```rhai
server("ns1.example.com");
zone("example.com", "example-key");

ttl(86400);
soa("ns1.example.com.", "hostmaster.example.com.", #{
    refresh: 43200,
    retry: 7200,
    expire: 1209600,
    minimum: 3600,
});
ns("ns1.example.com.");
ns("ns2.example.com.");

ttl(3600);
a("ns1", "192.0.2.53");
a("ns2", "198.51.100.53");
a("@", "192.0.2.10");
aaaa("@", "2001:db8::10");
cname("www", "example.com.");
mx("@", 10, "mail.example.com.");
a("mail", "192.0.2.25");
txt("@", "v=spf1 mx -all");
```

## The script language

Zone files are written in [Rhai](https://rhai.rs/), a small scripting
language, and [the Rhai book](https://rhai.rs/book/) describes all of it.
What a zone needs is little:

- A statement ends with `;`. A comment begins with `//`.
- Strings are in double quotes, and numbers are written without them:
  `mx("@", 10, "mail.example.com.")`. A number in quotes is a string, and
  the call fails.
- `let` names a value and `const` a constant. `[ ]` makes an array and
  `#{ }` a map, as in `#{ name: "web1", ip: "192.0.2.21" }`.
- `for`, `if` and `while` work as in other languages, and `fn` defines a
  function ([Sharing records between zones](#sharing-records-between-zones)).

dnsforge adds the functions below, and runs the script from top to bottom:
`server()` names the server, `zone()` starts a zone, and each record that
follows goes to the zone that the last `zone()` started. A script that
starts no zone is an error.

A script may run at most 200 000 operations, which a loop that never ends
reaches, and its arrays may have up to 10 000 items, its maps 1000, and its
strings 1 000 000 bytes. A chain of imports may have 32 files
([Modules](#modules)).

## Names

The first argument of a record is its name, relative to the zone: `www` in
`example.com` is `www.example.com.`, `@` is the zone itself, and `*.apps`
is a wildcard. A name that ends with a dot is taken as it is, as in
`"www.example.com."`.

A name that a record points to, the target of an NS, CNAME, MX or SRV
record and the names of the SOA record, is taken as it is written, never
relative to the zone, so write it in full. The dot at its end makes no
difference, and neither does upper or lower case: `"mail.example.com."` and
`"mail.example.com"` are the same name, and `"mail"` is `mail.` at the
root, not a name in the zone. `"@"` isn't the zone there, but an error. The
changes show the name with the dot.

A label, the part of a name between two dots, takes every printable ASCII
character but a space: `"_dmarc"`, `"a+b"`, or `"0/25"`, as the delegation
of a part of a reverse zone has it (RFC 2317). What can't stand for itself
follows a backslash, as in the zone file of a server (RFC 1035), and a
string of a script has each backslash twice:

- `"first\\.last"` has a dot inside its one label, and `"a\\\\b"` a
  backslash. Any other printable character that isn't a digit may follow a
  backslash too, and is itself: `"\\@"` is a label of the one character
  `@`, not the zone.
- `"a\\032b"` has a space: three digits are a byte by its decimal value,
  from `000` to `255`, and the only way to write one that isn't a printable
  character.

```rhai
ns("0/25", "ns1.example.net.");
cname("1", "1.0/25.2.0.192.in-addr.arpa.");
keep("a\\032b", "TXT");
```

The changes show a name in the same form, with one backslash where a string
has two, so a script can write any name that they show.

A label has 63 bytes at most, and a whole name, with its zone, 255, a byte
for each dot and one for its end included. dnsforge refuses a longer one,
and an empty label, as in `"www..lab"`. A server may refuse more: by
default, BIND takes no `/` or `_` in the name of an A, AAAA or MX record,
nor in the name of the host that an MX, NS or SRV record points to
([An update that BIND refuses](troubleshooting.md#an-update-that-bind-refuses)).

The case of a name makes no difference in the DNS, and none when dnsforge
compares: a record that the server has as `WWW.example.com.` is the `www` of
the script, no change, and stays as the server has it. The same goes for a
keep rule, and for a name that a record points to. A record that dnsforge
adds gets the case that the script has, `"WWW"` in the zone `"Example.com"`
as `WWW.Example.com.`, but the target of an SRV record is always sent in
lower case, though the changes show it as it is written.

To change the case of a name that the server has, take its records out of
the script and apply, then put them back in the new case and apply again. In
between, the server doesn't have them. Which case it keeps is the server's
matter: BIND has one for the records of a name and type together, that of
the record added last.

An internationalized name is written in its punycode form, as the DNS has
it: `"xn--bcher-kva"` for `bücher`. That goes for the zone, the names of its
records and keep rules, and the names that a record points to. dnsforge
shows such a name in the same form, and refuses one with letters outside
ASCII.

## Setting up a zone

### `server(addr)`

The DNS server of the zones that follow: a host name or an IPv4 address,
with `:` and a port if it isn't 53, as in `"ns1.example.com"` or
`"192.0.2.53:5353"`. An IPv6 address is written in brackets, with the port
even if it is 53: `"[2001:db8::53]:53"`. dnsforge looks a host name up when
it connects, with the host's resolver, and uses the first address. `check`
doesn't connect, so it doesn't check the server ([The DNS
server](server.md)).

### `zone(domain, key_name)` and `zone(domain, key_name, view)`

Starts a zone: its domain, as in `"example.com"`, and the name of its TSIG
key in dnsforge's keystore ([TSIG keys](keys.md)). The records that follow
belong to it, up to the next `zone()`. `zone()` needs a `server()` before
it, and sets the TTL back to 3600.

With a third argument, it starts a view of the zone, for a server with
split views ([Split views](#split-views)). dnsforge shows a view as
`example.com/internal` and selects it with `--zone` by that name.

### `ttl(seconds)`

The TTL of the records that follow, in seconds, from 0 to 2147483647 (RFC
2181), until the next `ttl()` or `zone()`. It is 3600 at the start of each
zone, so `ttl()` comes after the `zone()` that it is for, and before the
first `zone()` it is an error. dnsforge compares TTLs too: a record whose
TTL differs from the server's is a change.

Records of the same name and type form one set on the server, which has a
single TTL. Give them the same TTL: the server keeps one for all of them,
and dnsforge shows the others as changes on every run.

## Records

| Function                                    | Adds                                              |
| ------------------------------------------- | ------------------------------------------------- |
| `a(name, ip)`                               | an A record, with an IPv4 address                 |
| `aaaa(name, ip6)`                           | an AAAA record, with an IPv6 address              |
| `cname(name, target)`                       | a CNAME record                                    |
| `mx(name, priority, target)`                | an MX record                                      |
| `ns(target)`                                | an NS record of the zone itself                   |
| `ns(name, target)`                          | an NS record of a name in the zone, a delegation  |
| `txt(name, s1)` up to `txt(name, s1, s2, s3, s4)` | a TXT record of one to four strings         |
| `srv(name, priority, weight, port, target)` | an SRV record                                     |
| `caa(name, tag, value)`                     | a CAA record                                      |
| `openpgpkey(name, key)`                     | an OPENPGPKEY record                              |
| `soa(mname, rname, params)`                 | the SOA record of the zone                        |

A priority, a weight and a port are numbers from 0 to 65535, and the timers
of `soa()` are from 0 to 2147483647, as a TTL is. A number outside its
range is an error, which `check` finds too.

### Addresses

```rhai
a("@", "192.0.2.10");
a("@", "192.0.2.11");
aaaa("@", "2001:db8::10");
a("*.apps", "203.0.113.20");
```

Several records of a name, as here for `@`, are added one by one.

### Aliases

```rhai
cname("www", "example.com.");
cname("docs", "pages.example.net.");
```

### Mail

```rhai
mx("@", 10, "mail1.example.com.");
mx("@", 20, "mail2.example.com.");
txt("@", "v=spf1 mx -all");
txt("_dmarc", "v=DMARC1; p=quarantine");
```

The number of `mx()` is the priority, from 0 to 65535: mail goes to the host
with the lowest first.

### Name servers and delegations

```rhai
ns("ns1.example.com.");
ns("ns2.example.com.");

ns("lab", "ns1.lab.example.com.");
a("ns1.lab", "192.0.2.54");
```

`ns(target)` adds an NS record to the zone itself, and `ns(name, target)`
delegates a name in the zone to another server, here with the address of
that server as a glue record. The zone's own NS records are records like
the others: list each of them, since dnsforge deletes those that the script
leaves out. BIND never deletes the last NS record of a zone, and ignores
that part of an update.

### Text

```rhai
txt("@", "site-verification=0123456789abcdef");
txt("selector._domainkey", "v=DKIM1; k=rsa; p=MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA", "IDAQAB");
```

A TXT record is one to four strings. A string of a TXT record holds at
most 255 bytes, so a longer value, such as a DKIM key, is split into
several strings, which the reader of the record joins. `check` doesn't
find a string that is too long: a dry run and `apply` do, and stop before
they show any changes
([Troubleshooting](troubleshooting.md#preparing-the-updates)).

### Services

```rhai
srv("_imaps._tcp", 0, 1, 993, "mail.example.com.");
srv("_sip._tcp", 10, 60, 5060, "sip.example.com.");
```

The arguments are the name, the priority, the weight, the port and the
target. The three numbers are each from 0 to 65535.

### Certificate authorities

```rhai
caa("@", "issue", "ca.example.net");
caa("@", "issuewild", "ca.example.net");
```

The tag is `issue` or `issuewild`, and the value is the domain of the
certificate authority, as it documents it. The record holds the domain
without a dot at its end, as RFC 8659 has it, even when the script writes
one. dnsforge writes no parameters after the domain, no flags, and no other
tags, such as `iodef`.

The value `";"` allows no certificate authority:

```rhai
caa("@", "issue", ";");
```

With `issue`, no authority may issue a certificate for the name, and with
`issuewild`, none may issue a wildcard certificate. That holds while no
other record of the name with the same tag names an authority, and an
`issuewild` record decides over `issue` for wildcard certificates. dnsforge
refuses an empty value and `"."`.

### OpenPGP keys

```rhai
openpgpkey("c93f1e400f26708f98cb19d936620da35eec8f72e57f9eec01c1afd6._openpgpkey",
           "mDMEZpjLABYJKwYBBAHaRw8BAQdA");
```

An OPENPGPKEY record (RFC 7929) publishes the OpenPGP key of an email
address. Its name is the SHA-256 hash of the local part of the address,
truncated to 28 bytes and written as 56 hexadecimal digits, then
`_openpgpkey`. The key is in base64, and dnsforge leaves out any white
space in it.

### The SOA record

```rhai
ttl(86400);
soa("ns1.example.com.", "hostmaster.example.com.", #{
    refresh: 43200,
    retry: 7200,
    expire: 1209600,
    minimum: 3600,
});
```

`soa(mname, rname, params)` describes the SOA record of the zone: the
primary name server, the mailbox of the zone's administrator with its `@`
written as a dot, and a map of the four timers, in seconds, from 0 to
2147483647 each. A dot before the `@` is written with a backslash, as
`"first\\.last.example.com."` for `first.last@example.com`. A timer that
the map leaves out takes its default, the value shown above, so `#{}` gives
all four. A key that isn't one of the four, as they are written here in
lower case, is an error. The record's TTL is the one that `ttl()` set last.

`soa()` takes no serial, and dnsforge compares the other fields and the
TTL. A script without `soa()` leaves the SOA record as the server has it.

When a field or the TTL differs, dnsforge sends the SOA record with the
server's serial plus one, as a server ignores an SOA record in an update
whose serial isn't greater than the zone's (RFC 2136). A dry run shows the
record as dnsforge sends it, here with another `refresh`:

```
example.com (example-key):
  - example.com. 86400 IN SOA ns1.example.com. hostmaster.example.com. 7 43200 7200 1209600 3600
  + example.com. 86400 IN SOA ns1.example.com. hostmaster.example.com. 8 21600 7200 1209600 3600

2 changes (1 addition, 1 deletion)
```

An update that changes only other records has no SOA record in it, and the
server raises the serial by its own method ([The zone's file and its
serial](server.md#the-zones-file-and-its-serial)).

### Records of other types

dnsforge writes the types above. A zone may hold records of other types,
such as PTR, TLSA, SSHFP or DS, but dnsforge deletes them as it does any
record that the script doesn't add, unless a keep rule keeps them. It
leaves alone the records that DNSSEC signing adds (RRSIG, NSEC, NSEC3,
NSEC3PARAM, DNSKEY, CDS and CDNSKEY), and records of types that it doesn't
know.

## Records that something else manages

Some records are written by another tool, such as the TXT records of an
ACME challenge or the TLSA records of a certificate manager. `keep(name,
rtype)` keeps the records of that name and type: dnsforge never deletes
them, though it still adds those that the script adds. With `"ANY"` for the
type, it keeps the records of every type that the name has.

```rhai
keep("_acme-challenge", "TXT");
keep("_25._tcp.mail", "TLSA");
keep("laptop", "ANY");
```

The type is written as in `"TXT"`, in upper or lower case. One that dnsforge
doesn't know is an error, and so are `"*"` and a type that no record of a
zone has, such as `"AXFR"`.

The name is relative to the zone, as the name of a record is, and a rule
keeps that name alone, not the names below it. A `*` in it is the label of a
wildcard record: `keep("*.apps", "A")` keeps the A records of `*.apps`, and
not those of `web.apps`. `keep("@", "ANY")` keeps the records of the zone
itself, its NS records too, and `soa()` still changes the SOA record.

Where the script has a record of a name and type that a rule keeps, and the
server has another, `apply` adds the script's beside it. `dnsforge check`
counts the keep rules of each zone.

## Variables and the environment

Rhai's variables, arrays, maps and loops make records that repeat:

```rhai
for alias in ["api", "app", "cdn"] {
    cname(alias, "lb.example.com.");
}

let servers = [
    #{ name: "web1", ip: "192.0.2.21" },
    #{ name: "web2", ip: "192.0.2.22" },
];
for s in servers {
    a(s.name, s.ip);
}
```

`env(key)` reads a variable of the environment that dnsforge runs in, and
gives its value, or `()` when it isn't set. `env(key, default)` gives the
default instead:

```rhai
if env("STAGING_IP") != () {
    a("staging", env("STAGING_IP"));
}

ttl(parse_int(env("DNS_TTL", "3600")));
```

The value is a string. `parse_int` makes a number of it, for `ttl()` and
the other numbers. A script reads the environment each time it runs, in
`check`, a dry run and `apply` alike, so they see the same zone only in the
same environment.

## Several zones in a file

A file may describe any number of zones: each `zone()` starts the next one,
and a `server()` applies to the zones that follow it.

```rhai
server("ns1.example.com");

zone("example.com", "example-key");
ns("ns1.example.com.");
ns("ns2.example.com.");
a("@", "192.0.2.10");

zone("example.net", "example-key");
ns("ns1.example.com.");
ns("ns2.example.com.");
a("@", "192.0.2.10");
```

dnsforge also takes several files at once, and `import` runs another file
as part of this one ([Modules](#modules)).

## Split views

On a server with split views, each view of a zone is a zone of its own in
the script, with the key that chooses the view on the server and a name
for it ([Split views](server.md#split-views) on the server's side):

```rhai
server("ns1.example.com");

fn common() {
    ns("ns1.example.com.");
    ns("ns2.example.com.");
    a("ns1", "192.0.2.53");
    a("ns2", "198.51.100.53");
    mx("@", 10, "mail.example.com.");
    txt("@", "v=spf1 mx -all");
}

zone("example.com", "internal-key", "internal");
common();
a("mail", "192.0.2.25");

zone("example.com", "external-key", "external");
common();
a("mail", "203.0.113.25");
```

dnsforge shows them as `example.com/internal` and `example.com/external`.
`--zone example.com` selects both, and `--zone example.com/internal` one of
them ([Selecting zones](running.md#selecting-zones)).

## Sharing records between zones

### Functions

A function adds its records to the zone that the last `zone()` started when
it is called, as `common()` does above. It sees its arguments and the
constants of the script, through `global::`, but not the variables that
`let` makes outside it:

```rhai
const MAIL = "mail.example.com.";

fn mail(spf) {
    mx("@", 10, global::MAIL);
    txt("@", spf);
}

server("ns1.example.com");
zone("example.com", "example-key");
mail("v=spf1 mx -all");
```

### Modules

`import` runs another file. With `as`, its functions and the constants
that it exports are used through the name that `as` gives it:

```rhai
// common.rhai
export const SERVER = "ns1.example.com";

fn mail(host) {
    mx("@", 10, host);
    txt("@", "v=spf1 mx -all");
}
```

```rhai
// example.com.rhai
import "common.rhai" as common;

server(common::SERVER);
zone("example.com", "example-key");
common::mail("mail.example.com.");
```

Without `as`, the file runs for its zones, and a file of imports applies
several zone files at once:

```rhai
// all.rhai
import "example.com.rhai";
import "example.net.rhai";
```

An `import` may also be inside a block, such as that of an `if`, and runs
its file when the script gets there:

```rhai
if env("STAGING", "") != "" {
    import "staging.example.com.rhai";
}
```

A name that `as` gives inside a block ends with the block.

A path in `import` is taken from the folder of the file that the `import`
is in, whatever the current directory is and whichever file dnsforge was
given. So a file finds what it imports whether it is run itself or imported
from another folder:

```rhai
// all.rhai
import "zones/example.com.rhai";
```

```rhai
// zones/example.com.rhai
import "../common.rhai" as common;
```

A file that several others import runs once. A file can't import itself,
nor can files import each other: dnsforge refuses such a cycle, and names
its files.

A chain of files, each of which imports the next, may have 32 files, the
one that dnsforge was given included. How many files one file imports
doesn't count towards that.

The name of the file is written in full, with `.rhai`, which dnsforge puts
in place of anything after the last dot: `import "example.com"` would look
for `example.rhai`.
