# The DNS server

dnsforge talks to one DNS server for each zone, the one that `server()`
names in the zone's file. It reads the zone from that server with a zone
transfer (AXFR), and sends the changes to it as one dynamic update
(RFC 2136), or as several where [one doesn't hold
them](troubleshooting.md#changes-that-dont-fit-in-one-update). All go over
TCP, to port 53 unless `server()` names another, and all are signed with
the TSIG key that `zone()` names. So the server:

- holds the zone and takes dynamic updates to it, as the primary of the
  zone does;
- allows a transfer of the zone to a request signed with the key;
- allows an update signed with the key to change any record of the zone,
  the zone's own NS and SOA records included, since dnsforge deletes and
  adds whatever differs from the zone file;
- takes TCP connections on its port from the host that runs dnsforge;
- has a clock within 5 minutes of that host's: TSIG signs the time of each
  request, and dnsforge allows 300 seconds of difference.

## The TSIG key

The server and dnsforge share the key: a name, an algorithm and a secret.
dnsforge signs with HMAC-SHA256, HMAC-SHA384 or HMAC-SHA512. BIND's
`tsig-keygen` writes a new key, with HMAC-SHA256 unless `-a` names another
algorithm:

```sh
tsig-keygen example-key > example-key.key
```

```
key "example-key" {
	algorithm hmac-sha256;
	secret "J8gvm5cK8BAw0MO7Wy4ojl2W2+v/I5V4n6pCQDf6QDA=";
};
```

The file goes into the server's configuration as it is, and into
dnsforge's keystore with `dnsforge key add example-key.key`
([TSIG keys](keys.md)). The name in the file is the one that dnsforge
sends with each request, and the one by which the server finds the key.
Upper and lower case make no difference in it: dnsforge sends it in lower
case. Keep the file where only its owner can read it: its secret is all
that a client needs to change the zone.

## BIND 9

In the configuration of named, the key and the zone:

```
include "/etc/bind/example-key.key";

zone "example.com" {
    type primary;
    file "/var/lib/bind/example.com.zone";
    allow-transfer { key example-key; };
    update-policy { grant example-key zonesub ANY; };
};
```

- `include` reads the key from its file, which named has to be able to
  read. A `key` statement written in the configuration itself does the
  same.
- `allow-transfer { key example-key; };` allows a zone transfer to a
  request signed with the key. Without it, BIND allows none.
- `update-policy { grant example-key zonesub ANY; };` allows an update
  signed with the key to change any name in the zone (`zonesub`) and any
  type of record that an update may change (`ANY`). A rule that names no
  types leaves out NS and SOA records, and BIND then refuses each update of
  dnsforge that touches them, all of it.
- named keeps the changes of the updates in a journal next to the zone's
  file, `example.com.zone.jnl` here, so the file is in a directory that
  named can write to.

`named-checkconf` checks the configuration, and `rndc reconfig` loads it
and the new zone into a running named:

```sh
sudo named-checkconf
sudo rndc reconfig
```

dig, with the key file, makes the same zone transfer as dnsforge:

```sh
dig @ns1.example.com example.com AXFR -k example-key.key
```

Then `dnsforge apply --dry-run` with the zone's file shows what dnsforge
would change ([Running dnsforge](running.md)).

These directives were tried with BIND 9.20.

### The zone's file and its serial

BIND raises the serial of the zone's SOA record with each update, so its
secondaries get the changes: by one, or as `serial-update-method` of the
zone says, to the time or to the date. Once a zone takes updates, its latest
records are in the journal, not in its file. To edit the file by hand,
`rndc freeze` first, which writes the journal into the file and holds the
updates, and `rndc thaw` after, which loads the file and takes updates
again:

```sh
sudo rndc freeze example.com
sudoedit /var/lib/bind/example.com.zone
sudo rndc thaw example.com
```

While the zone is frozen, BIND refuses every update, those of dnsforge
too.

An update of dnsforge that changes the SOA record itself brings its serial:
the one that the zone had plus one, whatever `serial-update-method` says
([The SOA record](zones.md#the-soa-record)). BIND takes it as it is and
doesn't raise it again for the other changes of that update. The next
update without an SOA record goes by the method of the zone again:

- The secondaries of the zone need nothing: the serial is greater than the
  one that they have, so they transfer the zone as after any update. After
  4294967295, the greatest serial, comes 1, which a secondary takes for
  greater, as RFC 1982 has it. dnsforge never sends 0, as BIND never
  raises a serial to 0.
- With the `date` method, or where the serial is a date by hand, the serial
  after a change of the SOA record is the last one plus one, not the date
  of that day: `2026010203` becomes `2026010204` on any day, and
  `2026010299` becomes `2026010300`. The next update sets the date of its
  day, or adds one while the serial is ahead of that. A serial written by
  hand has to be greater than the zone's, as always.
- With the `unixtime` method, the same: the serial is the last one plus
  one, and the next update sets the time, or adds one while the serial is
  ahead of it.

## Split views

A server with split views answers each client from one view of the zone.
dnsforge signs the zone transfer with the zone's key as well as the update,
so a view that is chosen by the key gets both requests of that key. With
a key for each view:

```
include "/etc/bind/internal-key.key";
include "/etc/bind/external-key.key";

view "internal" {
    match-clients { key internal-key; };
    zone "example.com" {
        type primary;
        file "/var/lib/bind/example.com.internal.zone";
        allow-transfer { key internal-key; };
        update-policy { grant internal-key zonesub ANY; };
    };
};

view "external" {
    match-clients { any; };
    zone "example.com" {
        type primary;
        file "/var/lib/bind/example.com.external.zone";
        allow-transfer { key external-key; };
        update-policy { grant external-key zonesub ANY; };
    };
};
```

BIND takes the first view that matches, so the view that a key chooses
comes before one that matches `any`. Once a configuration has views, BIND
requires every zone of it to be in one. `rndc` names the view after the
zone and its class, as in `rndc freeze example.com IN internal`.

The zone file then has a `zone()` for each view, with its key and the name
of the view ([Split views](zones.md#split-views)). The name of the view is
dnsforge's own label for it, in its output and for `--zone`: the key
chooses the view on the server.
