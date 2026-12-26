# Troubleshooting

dnsforge reports an error on the standard error as `Error:` and a message,
and exits with 1. An error in a zone file names the file, and ends with
where in it the script stopped:

```
Error: script error in example.com.rhai: Syntax error: Expecting ';' to terminate this statement (line 1, position 27)
```

This page has the errors whose message alone doesn't say what to do, with
`…` for what differs from one error to the next. `-v` logs what dnsforge
did up to the error ([The output](running.md#the-output)), and the log of
the DNS server often says why it refused a request.

## Zone files

| The message says | What it means and what to do |
| ---------------- | ---------------------------- |
| `Invalid escape sequence: '\…'` | A string has a single backslash. One in a name is written twice, as in `"first\\.last"` ([Special characters in names](zones.md#special-characters-in-names)). |
| `Function not found: mx (…)` | The call has the wrong number of arguments, or a string where a number goes, as in `mx("@", "10", …)`. The parentheses list the types of the arguments: a `()` among them is a value that isn't set, such as `env()` of a variable that the environment doesn't have ([Variables and the environment](zones.md#variables-and-the-environment)). |
| `Variable not found: …` | A name that the script doesn't define, or a variable of `let` used inside a function, which sees only its arguments and the constants through `global::` ([Functions](zones.md#functions)). |
| `invalid DNS name '…': …` | An empty label often comes from a variable that is an empty string, as in `"www." + env("SUB", "") + ".lab"`, and a space is often one too many at the end of a string. `Malformed label` is about the domain that `caa()` gives, which isn't a host name. |
| `Too many operations` | The script ran for too long, as a loop that never ends does ([Limits of a script](zones.md#limits-of-a-script)). |
| `Module not found: …` | An `import` names a file that isn't there. The message has the path that dnsforge looked for, from the folder of the file that the `import` is in ([Modules](zones.md#modules)). |

## TSIG keys

| The message says | What it means and what to do |
| ---------------- | ---------------------------- |
| `key … not found in …/dnsforge/keys.txt` | The keystore of this user has no key of that name. Each user has a keystore of their own, and `sudo` uses root's ([Where the keystore is](keys.md#where-the-keystore-is)). |
| `failed to read password: …` | dnsforge has no terminal to ask on, as in a run from cron or CI, which needs a key stored without a password ([Without a prompt](keys.md#without-a-prompt)). |
| `unsupported TSIG algorithm: …` | dnsforge doesn't sign with the algorithm of the key, such as `hmac-md5`. Make a key for `hmac-sha256`, for the server and for dnsforge ([The TSIG key](server.md#the-tsig-key)). |
| `…/keys.txt:…: …` | dnsforge can't read the line of that number in the keystore, or two lines have one name. Correct the line by hand or take it out: no command uses the keystore until then ([The format of the keystore](keys.md#the-format-of-the-keystore)). |

## Reading the zone

| The message says | What it means and what to do |
| ---------------- | ---------------------------- |
| `failed to resolve DNS server '…': …` | The host's resolver can't find the name in `server()`. An IPv6 address is written in brackets with a port, as in `"[2001:db8::53]:53"`. |
| `AXFR connection to … failed: …` | Nothing takes TCP connections at that address and port: the server doesn't run there, or doesn't listen on TCP, or a firewall refuses. |
| `AXFR for … returned no SOA record (zone transfer may have been denied)` | The server took the connection, but sent no zone within 30 seconds. Its log may say why. |
| `AXFR for … failed: server responded with Query Refused` | The server refused the zone transfer to this key. In BIND, `allow-transfer` of the zone names the key ([BIND 9](server.md#bind-9)). |
| `AXFR for … failed: server responded with Not authorized` | The server doesn't serve the zone: a typo in `zone()` or in `server()`, or, with split views, the view that the key chooses doesn't have the zone. The clocks of the two hosts differing by more than 5 minutes gives this too, and BIND's log then says `BADTIME`. |
| `AXFR query for … failed: the server refused the signature of the request; …` | The key in the keystore differs from the server's. BIND's log says `BADSIG` for a secret that differs, and `BADKEY` for a name that it doesn't know, or that it has with another algorithm. `dnsforge key list` shows the name that the server gets and the algorithm. |
| `AXFR query for … failed: the server's answer can't be read: …` | The zone has a record whose data dnsforge can't read, and it reads nothing of such a zone ([Records that dnsforge can't read](#records-that-dnsforge-cant-read)). |

## Applying the changes

The first two come before dnsforge has changed anything, and from a dry run
too.

| The message says | What it means and what to do |
| ---------------- | ---------------------------- |
| `char data length exceeds 255: …` | A string of a TXT record has more than 255 bytes. Split it into several strings ([Text](zones.md#text)). |
| `the changes of … don't fit in one update, …` | These changes are too many for one update, and dnsforge can't split them. Make them in parts ([Changes that don't fit in one update](running.md#changes-that-dont-fit-in-one-update)). |
| `update REFUSED by server: …` | The server refused the update, all of it, and its log says why ([An update that BIND refuses](#an-update-that-bind-refuses)). The key itself is right: the server took its signature. |
| `update name is not within the zone (NOTZONE)` | The name of a record ends with a dot and is outside the zone ([Names](zones.md#names)). |
| `server responded with Server Failure` | The server couldn't make the changes, and its log says why. Where BIND logs `journal open failed`, named can't write to the folder of the zone's file ([BIND 9](server.md#bind-9)). |

### An update that BIND refuses

| BIND's log says | What it means and what to do |
| --------------- | ---------------------------- |
| `rejected by secure update (REFUSED)` | `update-policy` doesn't allow the key to change every record of the update. It needs `grant … zonesub ANY;`, as NS and SOA records are left out without `ANY` ([BIND 9](server.md#bind-9)). |
| `update '…' denied` | The zone takes no updates, or none from this key: it has no `update-policy`, or an `allow-update` that doesn't name the key. |
| `update forwarding '…' denied` | The server is a secondary of the zone. Name its primary in `server()`. |
| `dynamic update temporarily disabled because the zone is frozen` | `rndc freeze` stopped the updates of the zone, and `rndc thaw` takes them up again ([The zone's file and its serial](server.md#the-zones-file-and-its-serial)). |
| `…/MX '…' has no address records (A or AAAA)` or `…/MX '…' is a CNAME (illegal)` | An MX record names a host in the zone that has no address, or that is an alias. Give the host an `a()` or `aaaa()`, in place of its `cname()` if it is an alias, or name another one. |
| `post update name server sanity check failed` | An NS record of the zone itself names a host in the zone that would have no address, or a CNAME record. Add the `a()` or `aaaa()` of each such host, in place of its `cname()` if it has one. Where the zone file has no NS record of the zone itself, list them: BIND keeps the last one that the zone had. |
| `bad owner name (check-names)` or `bad name (check-names)` | The name of an A, AAAA or MX record, or a host that an MX, NS, SRV or SOA record names, isn't a host name, such as one with an underscore or a slash. Records of other types may have such a name. |

## Changes that come back on every run

`apply` said `Done.`, and the next dry run shows the same changes again.
The server applied the update in a way that differs from the zone file:

- **Records of one name and type with different TTLs.** The server keeps
  one TTL for all of them ([`ttl(seconds)`](zones.md#ttlseconds)).
- **No NS record for the zone in its file.** BIND keeps the last NS record
  of a zone. List the zone's NS records ([Name servers and
  delegations](zones.md#name-servers-and-delegations)).
- **A CNAME record beside other records of its name.** A name with a CNAME
  record has no others, not a second CNAME record either, and the zone
  itself, `@`, can't have one. Take one or the other out of the zone file. A
  record that a keep rule keeps is there too: take the CNAME record out, or
  the rule.

## Advanced

### Records that dnsforge can't read

The message `the server's answer can't be read` doesn't name the record.
These are known to cause it:

- a CAA record with a tag of more than 15 characters;
- a NAPTR record with a flag that is neither a letter nor a digit;
- a CSYNC or a KEY record with a flag that no standard defines;
- an SVCB or HTTPS record with an `alpn` that isn't UTF-8.

List the zone with `dig` ([BIND 9](server.md#bind-9)), and change or delete
the record on the server.
