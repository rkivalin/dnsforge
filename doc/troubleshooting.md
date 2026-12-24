# Troubleshooting

dnsforge reports an error on the standard error as `Error:` and a message,
and exits with 1. An error in a zone file names the file, and ends with
where in it the script stopped:

```
Error: script error in example.com.rhai: Syntax error: Expecting ';' to terminate this statement (line 1, position 27)
```

The tables below quote the messages without `Error:`, with `…` for what
differs from one error to the next. `-v` logs what dnsforge did up to the
error ([The output](running.md#the-output)), and the log of the DNS server
often says why it refused a request.

## Zone files

These come from `check`, a dry run and `apply` alike: the message begins
with `script error in` and the name of the file.

| The message says | What it means and what to do |
| ---------------- | ---------------------------- |
| `Syntax error: …` | The script isn't valid Rhai, as at a missing `;` or quote. The position is where the parser stopped, at or after the mistake. |
| `Syntax error: Invalid escape sequence: '\…'` | A string has a single backslash. One in a name is written twice, as in `"first\\.last"` ([Names](zones.md#names)). |
| `Function not found: mx (…)` | A function that dnsforge doesn't have, or a call with the wrong number of arguments or a string where a number goes, as in `mx("@", "10", …)`. The parentheses list the types of the arguments that the call gave: a `()` among them is a value that isn't set, such as `env()` of a variable that the environment doesn't have ([Variables and the environment](zones.md#variables-and-the-environment)). |
| `Variable not found: …` | A name that the script doesn't define, or a variable of `let` used inside a function, which sees only its arguments and the constants through `global::` ([Functions](zones.md#functions)). |
| `Runtime error: no server defined; call server() before zone()` | A `zone()` comes before any `server()`. |
| `Runtime error: no zone defined yet; call zone() first` | A record or a keep rule comes before any `zone()`. |
| `Runtime error: no zone defined yet; call ttl() after zone()` | A `ttl()` comes before any `zone()`. Each `zone()` starts with a TTL of 3600, so write `ttl()` after it ([`ttl(seconds)`](zones.md#ttlseconds)). |
| `no zones defined` | The file, with what it imports, has no `zone()`. |
| `Runtime error: invalid IPv4 address '…': invalid IPv4 address syntax` | `a()` takes an IPv4 address alone, without a prefix length. The same with IPv6 is from `aaaa()`. |
| `Runtime error: invalid DNS name '…': a label is empty, as with two dots in a row or a dot at the start` | The name of a zone, a record or a keep rule, or one that a record points to, has nothing between two dots. A variable that is an empty string gives this too, as in `"www." + env("SUB", "") + ".lab"`. |
| `Runtime error: invalid DNS name '': it is empty; …` | The same where the whole name is an empty string. The message names what to write for the zone itself, or for the root in a name that a record points to. |
| `Runtime error: invalid DNS name '…': a label has … bytes; use 63 at most` | A part of the name between two dots is too long for the DNS. The same with `it has … bytes in the DNS; use 255 at most` for the whole name, which counts its zone ([Names](zones.md#names)). |
| `Runtime error: invalid DNS name '…': a space is written as its number, …` | A name has a space, often one too many at its end. Take it out, or write it as `\\032` where the name has one ([Names](zones.md#names)). The same with `a control character`, such as a line break. |
| `Runtime error: invalid DNS name '…': '\…' stands for no byte; …` | A backslash in the name is at its end, or is followed by one or two digits, or by a number above 255 ([Names](zones.md#names)). |
| `Runtime error: invalid DNS name '@': '@' is the zone only as the name of a record; …` | A name that a record points to, or the name of a zone, is `"@"`. Write it in full, as in `"example.com."`. |
| `Runtime error: invalid DNS name '…': Malformed label: …` | The domain that `caa()` gives isn't a host name ([Certificate authorities](zones.md#certificate-authorities)). |
| `Runtime error: invalid DNS name '…': write a label that isn't ASCII in its punycode form, …` | A name has letters outside ASCII. Write the label as the DNS has it, which begins with `xn--` ([Names](zones.md#names)). |
| `Runtime error: unsupported CAA tag '…'; use 'issue' or 'issuewild'` | dnsforge writes no other CAA tags ([Certificate authorities](zones.md#certificate-authorities)). |
| `Runtime error: invalid CAA value '…'; use the domain of a certificate authority, or ';' to allow none` | The value of `caa()` is empty or `"."`. Write `";"` where no certificate authority may issue ([Certificate authorities](zones.md#certificate-authorities)). |
| `Runtime error: unknown record type '*'; use 'ANY' to keep every type` | `keep()` takes `"ANY"`, not `"*"`, to keep the records of every type that a name has ([Records that something else manages](zones.md#records-that-something-else-manages)). |
| `Runtime error: unknown record type '…'` | `keep()` takes the name of a record type that dnsforge knows, such as `"TXT"`, or `"ANY"` for every type, and refuses a type that no record of a zone has, such as `"AXFR"` ([Records that something else manages](zones.md#records-that-something-else-manages)). |
| `Runtime error: unknown SOA parameter '…'; use 'refresh', 'retry', 'expire' or 'minimum'` | The map of `soa()` has a key that is none of its four timers, such as a misspelled one, one with an upper-case letter, or `serial`, which `soa()` doesn't take ([The SOA record](zones.md#the-soa-record)). |
| `Runtime error: SOA parameter '…' must be an integer` | A timer of `soa()` is a string, such as `"1h"`, rather than a number of seconds. |
| `Runtime error: invalid number … for '…' of …(); use 0 to …` | A number doesn't fit its field: a TTL or a timer of `soa()` is from 0 to 2147483647, and a priority, a weight or a port from 0 to 65535. The message names the argument, or the timer, and the function that has it ([Records](zones.md#records)). |
| `Runtime error: invalid base64 OPENPGPKEY data: …` | The key of `openpgpkey()` isn't base64. |
| `Too many operations` | The script ran 200 000 operations, as a loop that never ends does. |
| `Cannot open script file '…': No such file or directory (os error 2)` | The path of a zone file is wrong. |
| `Module not found: …` | An `import` names a file that isn't there. The message has the path that dnsforge looked for: the one in the `import`, taken from the folder of the file that the `import` is in, with `.rhai` in place of anything after the last dot ([Modules](zones.md#modules)). The lines after it name the files that led there. |
| `Runtime error: import cycle: … -> …` | A file imports itself, or files import each other. The message names them in the order of the imports, from a file back to the same file. Take one of the imports out, and move what both files need into a third that both import ([Modules](zones.md#modules)). |
| `Runtime error: import chain too long: … is file 33, and a chain may have 32` | A file imports one that imports the next, and so on, over more than 32 files. The message names the first file past the limit: import it from a file that is earlier in the chain ([Modules](zones.md#modules)). |

## TSIG keys

| The message says | What it means and what to do |
| ---------------- | ---------------------------- |
| `key … not found in …/dnsforge/keys.txt` | The keystore has no key of the name that `zone()` gives, or that `key remove` names. `dnsforge key list` lists the names, and the path is the keystore that this user has ([Where the keystore is](keys.md#where-the-keystore-is)). |
| `key error: failed to read password: No such device or address (os error 6)` | dnsforge has no terminal to ask on for the password of an encrypted key, as in a run from cron or CI, which needs a key stored without a password ([Without a prompt](keys.md#without-a-prompt)). |
| `key error: failed to read password: No such device or address (os error 6); --no-password stores the key without encryption` | `key add` has no terminal to ask on. Run it on one, or give it `--no-password` ([Without a prompt](keys.md#without-a-prompt)). |
| `key error: decryption failed (wrong password?)` | The password isn't the key's. The run stops before any zone is read. |
| `key error: key '…' already exists` | `key add` found the name in the keystore. Remove the key first, or store the new one under another with `--name`. |
| `key error: the keystore can't hold the key '…' (tsig: …, …): …` | The name that `--name` gives, or the name or the algorithm of the key file, is empty or has a character that a line of the keystore has no place for, such as a colon. Give the key another name with `--name`. |
| `key error: passwords do not match` | The two passwords that `key add` asked for differ. Nothing is stored. |
| `key error: missing key name in BIND key file` | The key file has no `key` clause in BIND's format, as in `key "example-key" { algorithm …; secret …; };` ([Adding a key](keys.md#adding-a-key)). The same with `missing algorithm` or `missing secret`. |
| `key error: invalid base64 in key secret` | The secret of the key file isn't base64. The message shows nothing of it. |
| `key error: failed to read key file '…': No such file or directory (os error 2)` | The key file that `key add` names isn't there. The same with `Permission denied` for one that the user may not read. |
| `DNS error: unsupported TSIG algorithm: …` | The key is for an algorithm that dnsforge doesn't sign with, such as `hmac-md5`. Make a key for `hmac-sha256` ([The TSIG key](server.md#the-tsig-key)). |
| `key error: …/keys.txt:…: invalid format (expected name:tsig-name:algorithm:encryption:data)` | The line of that number in the keystore has too few fields ([The format of the keystore](keys.md#the-format-of-the-keystore)). `apply` and the `key` commands stop there until the line is corrected or taken out. |
| `key error: …/keys.txt:…: the fourth field is neither 'plain' nor 'encrypted'` | The same for a field of that line: the message says which one and what is wrong with it, as in `the fifth field, the secret, isn't base64`, and never shows what the field has. A secret that `is empty` may come from a script whose variable wasn't set. |
| `key error: …/keys.txt:…: the first field, the name of the key, is the one of line …` | Two lines of the keystore have one name, and `zone()` could mean either. Correct the file by hand, as no `key` command takes it: take one of the two lines out, or give one another name ([The format of the keystore](keys.md#the-format-of-the-keystore)). |
| `key error: could not determine data directory` | The user has no home directory that dnsforge can find, as when `HOME` isn't set. |

## Reaching the server

| The message says | What it means and what to do |
| ---------------- | ---------------------------- |
| `DNS error: failed to resolve DNS server '…': failed to lookup address information: …` | The host's resolver can't find the name in `server()`. An IPv6 address in `server()` gives this too: it is written in brackets with a port, as in `"[2001:db8::53]:53"` ([`server(addr)`](zones.md#serveraddr)). |
| `DNS error: AXFR connection to …:53 failed: io error: Connection refused (os error 111)` | Nothing takes TCP connections at that address and port: the server doesn't run there, or doesn't listen on TCP, or a firewall refuses. `No route to host` and `Network is unreachable` are the same on the way there. |
| `DNS error: AXFR for … returned no SOA record (zone transfer may have been denied)` | The server took the connection, but sent no zone within 30 seconds, or a transfer with no records. |

## Reading the zone

| The message says | What it means and what to do |
| ---------------- | ---------------------------- |
| `DNS error: AXFR for … failed: server responded with Query Refused` | The server refused the zone transfer to this key. In BIND, `allow-transfer` of the zone names the key ([BIND 9](server.md#bind-9)), and the log says `zone transfer … denied`. |
| `DNS error: AXFR for … failed: server responded with Not authorized` | The server doesn't serve the zone: a typo in `zone()` or in `server()`, or, with split views, the view that the key chooses doesn't have the zone. The clocks of the two hosts differing by more than 5 minutes gives this too, and BIND's log then says `tsig verify failure (BADTIME)` ([The DNS server](server.md)). |
| `DNS error: AXFR query for … failed: the server refused the signature of the request; check the name, the algorithm and the secret of the TSIG key` | The key in the keystore differs from the server's. BIND's log says `tsig verify failure (BADSIG)` for a secret that differs, and `(BADKEY)` for a name that it doesn't know, or that it has with another algorithm. `dnsforge key list` shows the name that the server gets and the algorithm ([The TSIG key](server.md#the-tsig-key)). |
| `DNS error: AXFR query for … failed: the server's answer can't be read: …` | The zone has a record whose data dnsforge can't read, and it reads nothing of such a zone. Known ones are a CAA record with a tag of more than 15 characters, a NAPTR record with a flag that is neither a letter nor a digit, a CSYNC or a KEY record with a flag that no standard defines, and an SVCB or HTTPS record with an `alpn` that isn't UTF-8. The message doesn't name the record: list the zone with `dig` ([BIND 9](server.md#bind-9)), and change or delete the record on the server. |
| `DNS error: AXFR for … ended before the closing SOA record (incomplete transfer)` | The transfer stopped part of the way. dnsforge compares nothing with a part of a zone: run it again. |

## Preparing the updates

These come from a dry run and `apply` alike, once dnsforge has compared a
zone and before it shows any changes. It has sent no update then, neither
of this zone nor of another.

| The message says | What it means and what to do |
| ---------------- | ---------------------------- |
| `DNS error: DNS update failed: proto error: char data length exceeds 255: …` | A string of a TXT record has more than 255 bytes: split it into several strings ([Text](zones.md#text)). |
| `DNS error: the changes of … in … don't fit in one update, which has at most 65535 bytes, and the changes of one name are never split; none was applied, so apply them in parts` | The changes of one name are more than a DNS message holds. Make them in parts ([Changes of one name that don't fit](#changes-of-one-name-that-dont-fit)). |
| `DNS error: the changes of … and … more names in … don't fit in one update, which has at most 65535 bytes, and these names are never split, as their MX or NS records name each other; none was applied, so apply them in parts` | The same for the changes of several names that have to go in one update ([Changes that don't fit in one update](#changes-that-dont-fit-in-one-update)). Apply the addresses of the new hosts first, then their MX and NS records. |

## Applying the changes

The errors of `apply`, after the question. The server applies an update
whole or not at all. The changes of a zone are one update, so a zone whose
update fails has none of them, or several where [one doesn't hold
them](#changes-that-dont-fit-in-one-update), and then it has those of the
updates before the one that failed. The zones before it have all of their
changes ([Applying](running.md#applying)).

| The message says | What it means and what to do |
| ---------------- | ---------------------------- |
| `DNS error: update REFUSED by server: it doesn't let this key make these changes, or doesn't take the zone that they would leave; its log says why` | The server refused the update, all of it, and the zone is as it was. The answer has no reason, and the server's log does ([An update that BIND refuses](#an-update-that-bind-refuses)). The key itself is right: the server took its signature. |
| `DNS error: update … of … for … failed, and …: …` | The changes of the zone go in several updates, and the one of that number failed. Those before it are applied and stay, and none after it was sent. The rest of the message says why, in the words that the other rows have for a zone with one update. Correct the cause and run `apply` again: it compares the zone again and goes on from there. Where no answer came, as after `DNS update: no response` or `DNS update failed: stream closed`, the server may have applied the one that failed too: a dry run shows what is left. |
| `DNS error: server is not authoritative for this zone (NOTAUTH)` | The server doesn't serve the zone, or not to this key. |
| `DNS error: update name is not within the zone (NOTZONE)` | A record's name ends with a dot and is outside the zone. Names relative to the zone can't be outside it ([Names](zones.md#names)). |
| `DNS error: server responded with …` | The server answered the update with another error, which it names. Its log says more. BIND answers `Server Failure` when it can't write the zone's journal, and logs `journal open failed`, and when the zone would have more records than its `max-records`, and logs `records in zone (…) exceeds max-records (…)`. |
| `DNS error: update connection to … failed: …` | The server took the zone transfer but not the connection of the update. |

### Changes that don't fit in one update

An update is one DNS message, of at most 65535 bytes. dnsforge splits the
changes of a zone that are more than that into as many updates as they
need, sends them one after the other, and says how many they are before it
asks, and in a dry run. The most changes of one kind that one update holds,
with short names such as `host1.example.com`:

| Changes | At most, about |
| ------- | -------------- |
| A records added, or deleted | 2600 |
| A records with a new TTL, each a deletion and an addition | 1400 |
| AAAA records added | 1700 |
| SRV records added | 1100 |
| TXT records with a DKIM key of 2048 bits added | 150 |

Long names and long data lower these numbers: about 900 A records fit when
their names have 55 characters before the zone, in labels that differ from
name to name. A parent that all of them share takes its room only once.

What goes in which update:

- The changes of one name stay together, so a record that gets new data or
  another TTL, or a CNAME record that takes the place of other records, is
  replaced in one step.
- A changed SOA record is in the first. Each update raises the serial of the
  zone, and a server ignores an SOA record whose serial isn't greater than
  the zone's.
- After it come the names that only gain records, then those that gain some
  and lose others, and last those that only lose records: a new host is
  there before the records that change to point to it, and an old one goes
  after them.
- What gives a host in the zone its address is there no later than a new MX
  record, or a new NS record of the zone itself, that names the host, and
  goes no earlier than an NS record of the zone that is deleted. BIND checks
  this after each update ([An update that BIND
  refuses](#an-update-that-bind-refuses)). It takes a host that has an A or
  AAAA record, one that has no record and that a wildcard with such a record
  covers, and one at or below a name that is delegated with `ns(name,
  target)`, whether it has an address or not. For an MX record, it also
  takes a host that has no record while a name below it has one. So a new
  wildcard, a new delegation or the first name below the host comes before
  the MX record too, and so does the deletion of a name that kept the
  wildcard from covering the host. Where a new MX record gives another TTL to
  those that a keep rule keeps, BIND checks their hosts again, and the same
  goes for these.
- Names that need each other for this share an update, such as two new mail
  servers whose MX records name each other. They go where the first of them
  would, once what they need is there, and the names that need them follow.

The updates aren't applied as one:

- Between two of them, the zone is a mix of the old and the new for a
  moment.
- Each raises the serial, and the server notifies the zone's secondaries of
  it, which can transfer the zone in between.
- One can fail after others are applied, as when the server refuses it or
  the connection breaks. dnsforge stops there and says which one it was, and
  those before it stay. Run `apply` again to go on, or put the zone file
  back as it was and run it to undo them.

### Changes of one name that don't fit

Where the changes of one name are more than one update holds, or those of
names that have to share one, dnsforge sends nothing. Make that change in
parts, each with its own `apply`: change, add or take out only some of the
records of the name in the zone file, apply, and go on with the next ones.
Leave the others in the file as the server has them. **A record that the
file leaves out is deleted from the server**, so never split the change by
taking records out that are to stay. A dry run before each part shows what
it deletes.

### An update that BIND refuses

BIND answers `REFUSED` for each of these, and its log tells them apart:

| BIND's log says | What it means and what to do |
| --------------- | ---------------------------- |
| `update failed: rejected by secure update (REFUSED)` | `update-policy` doesn't allow the key to change every record of the update. It needs `grant … zonesub ANY;`, as NS and SOA records are left out without `ANY` ([BIND 9](server.md#bind-9)). |
| `update '…' denied` | The zone takes no updates, or none from this key: it has no `update-policy`, or an `allow-update` that doesn't name the key. |
| `update forwarding '…' denied` | The server is a secondary of the zone. Name its primary in `server()` ([`server(addr)`](zones.md#serveraddr)). |
| `update failed: dynamic update temporarily disabled because the zone is frozen.` | `rndc freeze` stopped the updates of the zone, and `rndc thaw` takes them up again ([The zone's file and its serial](server.md#the-zones-file-and-its-serial)). |
| `…/MX '…' has no address records (A or AAAA)` | An MX record that the update adds names a host in the zone that has no address. Add its `a()` or `aaaa()`, or correct the name. |
| `…/MX '…' is a CNAME (illegal)` | An MX record names an alias. Name the host that the alias stands for, or give the name an address in place of the CNAME record. |
| `update rejected: post update name server sanity check failed` | An NS record of the zone itself names a host in the zone that would have no address, or a CNAME record. Add the `a()` or `aaaa()` of each such name server. Where the zone file has no NS record of the zone itself, BIND keeps the last one that the zone had, logs `attempt to delete last NS ignored`, and refuses an update that deletes the address of that one: list the zone's NS records ([Name servers and delegations](zones.md#name-servers-and-delegations)). |
| `…: bad owner name (check-names)` | The name of an A, AAAA or MX record isn't a host name, such as one with an underscore or a slash. dnsforge takes such a name, which records of other types may have. |
| `…: bad name (check-names)` | The same for the host that an MX, NS or SRV record names, or the primary name server of `soa()`. |

## Changes that come back on every run

`apply` said `Done.`, and the next dry run shows the same changes again.
The server applied the update in a way that differs from the zone file:

- **The SOA record, when something else updates the zone.** dnsforge sends
  a changed SOA record with the serial that it read plus one. When another
  update raised the serial after that, as while dnsforge waited for an
  answer, BIND ignores the SOA record, logs `SOA update failed to increment
  serial, ignoring it`, and applies the rest. Run `apply` again
  ([The SOA record](zones.md#the-soa-record)).
- **Records of one name and type with different TTLs.** The server keeps
  one TTL for all of them ([`ttl(seconds)`](zones.md#ttlseconds)).
- **No NS record for the zone in its file.** BIND keeps the last NS record
  of a zone, and logs `attempt to delete last NS ignored`. List the zone's
  NS records ([Name servers and
  delegations](zones.md#name-servers-and-delegations)).
- **A CNAME record beside other records of its name.** A name with a CNAME
  record has no others, and the zone itself, `@`, can't have one, as it has
  its SOA record. BIND keeps what the name had first, and logs `attempt to
  add CNAME alongside non-CNAME ignored`, or `attempt to add non-CNAME
  alongside CNAME ignored`. Take one or the other out of the zone file. A
  record that a keep rule keeps is there too: take the CNAME record out, or
  the rule.
- **An NS record of a wildcard.** BIND logs `attempt to add wildcard NS
  record ignored`.
- **Two CNAME records for one name.** A name has one CNAME, and the server
  keeps the last that it got.

## Nothing is applied

`apply` that runs from a script without `--no-confirm` reads its answer
from the standard input, takes anything but `y` or `Y` for no, says
`Aborted. Nothing was applied.` and exits with 0. Where the input ended
without an answer, it says that too. Give it `--no-confirm` ([From a script
or CI](running.md#from-a-script-or-ci)).

## The command line

| The message says | What it means and what to do |
| ---------------- | ---------------------------- |
| `config error: no zones matched the --zone filter` | No zone of the files has the domain or the view that `--zone` names ([Selecting zones](running.md#selecting-zones)). |
| `error: unexpected argument '…' found` | An option that the command doesn't have. dnsforge exits with 2, and `--help` lists the options. |
