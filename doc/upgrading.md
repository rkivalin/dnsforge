# Upgrading

## Versions

A version of dnsforge is `1.N`, where N counts the commits of dnsforge, so
versions only go up, though not one by one. The first number goes up only
when an upgrade can't be taken without a change to what uses dnsforge,
such as the zone files, the keystore or the scripts that run it. This page
lists what each upgrade asks of its user, newest first, and an upgrade that
it doesn't list asks nothing. The notes of each release, on its [GitHub
release](https://github.com/rkivalin/dnsforge/releases) and in its signed
tag, say what changed.

`dnsforge --version` prints the version that runs.

## Upgrading dnsforge

Install the new release as the first one was installed
([Installing dnsforge](install.md)):

- Debian and Ubuntu: `sudo apt install ./dnsforge_<version>-1_amd64.deb`.
- Arch Linux: `sudo pacman -U dnsforge-<version>-1-x86_64.pkg.tar.zst`.
- macOS: `brew upgrade dnsforge`.
- The binary: replace `/usr/local/bin/dnsforge` with the new one.
- From source: `git pull`, then build again.

dnsforge keeps nothing but the keystore, whose format hasn't changed since
the first release, and the zone files are the user's own. Then read what
this page lists for the versions since the one that ran.

## After 1.68

- **The first `apply` can delete records that 1.68 left on the server.**
  1.68, 0.4.0 and 0.3.0 could lose messages of a zone transfer without a
  word, where the transfer had more than 32 of them and they arrived faster
  than dnsforge read them. A record in a lost message that the zone file
  doesn't have was not deleted in that run. A transfer is now read whole,
  so the next `apply` deletes such a record, `--no-confirm` without asking.
  `dig` says at the end of a transfer how many messages it had, as in `XFR
  size: 24004 records (messages 44, bytes 619452)` ([BIND
  9](server.md#bind-9)): BIND sends about 500 short records in a message.
  Where `apply --no-confirm` runs unattended on a zone whose transfer has
  more than 32, stop it before the upgrade. Before the first `apply` to any
  such zone, run `dnsforge apply --dry-run` with the new version, as a dry
  run of the old one can miss the same records, and for each record that it
  deletes and that should stay, write the record into the zone file, or a
  `keep()` for it ([Records that something else
  manages](zones.md#records-that-something-else-manages)). `dnsforge check`
  doesn't show these records, as it reads no zone from a server.

## From 0.x to 1.x

0.4.0 was the last release numbered `0.x`, and the next is the first
numbered `1.N`. The packages of 1.x upgrade those of 0.x, as their
versions are greater for apt, pacman and Homebrew alike. What changes:

- **Releases are signed.** `SHA256SUMS.asc` signs the checksums of each
  release, and its tag is signed with the same key
  ([Checking a download](install.md#checking-a-download)).
- **The archives of the binary have new names**, with the version and the
  architecture: `dnsforge-<version>-x86_64-linux.tar.gz` and
  `dnsforge-<version>-aarch64-linux.tar.gz`, where 0.x had
  `dnsforge-linux-amd64.tar.gz` and `dnsforge-linux-arm64.tar.gz`. A
  script that downloads the archive needs the new name.
- **Arch Linux has a package for aarch64 too**,
  `dnsforge-<version>-1-aarch64.pkg.tar.zst`, beside the one for x86_64.
  The `.deb` packages keep their names.
- **The packages name what they depend on**, glibc 2.35 or later and
  libgcc, which Debian 12, Ubuntu 22.04 and their successors have, and
  install an example of a zone file as
  `/usr/share/doc/dnsforge/examples/example.rhai`.
- **The source has no `PKGBUILD` and no `debian` folder any more**, and no
  `CHANGELOG.md`. Where `makepkg -si` built the package from a checkout,
  install the package of the release.
- **macOS is served by Homebrew alone.** The releases no longer have
  archives for macOS, `dnsforge-macos-amd64.tar.gz` and
  `dnsforge-macos-arm64.tar.gz`, and Homebrew builds dnsforge from source
  rather than installing those archives. Remove a dnsforge that came from
  such an archive, and install it with
  `brew install rkivalin/tap/dnsforge`. One that came from Homebrew
  upgrades with `brew upgrade dnsforge`, which takes longer than it did, as
  it builds.
- **A change to the SOA record takes effect.** In 0.x, a `soa()` that
  differed from the server's SOA record showed as a change on every run,
  and the server ignored it. The next `apply` now changes the record on
  the server, `--no-confirm` without asking. Before it, run `dnsforge apply
  --dry-run` and compare the SOA record that it deletes, the server's, with
  the one that it adds. Where the server's is right, write `soa()` like it
  or leave `soa()` out ([The SOA record](zones.md#the-soa-record)).
- **`apply` says `Aborted. Nothing was applied.`** where 0.x said
  `Aborted.`, when the answer to its question isn't `y`. It still exits
  with 0. A script that compares the whole line takes the new one. Where
  the input ended without an answer, a second line says so and names
  `--no-confirm` ([Applying](running.md#applying)).
- **An `import` in an imported file is taken from that file's folder.** 0.x
  took it from the folder of the file that dnsforge was given. Where zone
  files are in more than one folder, write the path of each `import` from
  the folder of the file that it is in: in `zones/example.com.rhai`,
  `import "../common.rhai"` for a `common.rhai` one folder up, where 0.x
  needed `import "common.rhai"` when a file in that folder imported it.
  `dnsforge check` fails at a path that leads to no file. Zone files that
  are all in one folder need no change ([Modules](zones.md#modules)).
- **A name with letters outside ASCII is refused**, also where 0.x took it:
  as the name of a record that the server had already, and in a keep rule.
  Write its punycode form, which begins with `xn--`, as in
  `keep("xn--bcher-kva", "TXT")` where 0.x had `keep("bücher", "TXT")`.
  `dnsforge check` fails at each such name. 0.x couldn't change such a
  record, and the update of its zone failed; the changes now show these
  names in their punycode form, and `apply` changes them as any other
  ([Names](zones.md#names)).
- **A name that the DNS can't have is an error of `dnsforge check`**, with
  its line: one that is empty or has an empty label, as in `"www..lab"`, a
  label of more than 63 bytes or a name of more than 255, and a space
  written as itself. 0.x found it in the name of a record only when it
  applied the zone, and never in a keep rule, which kept nothing. Correct
  the name, or take out a rule that has kept nothing to leave the changes as
  they are. Where a record points to the root, write `"."`, as in
  `srv("_sip._tcp", 0, 0, 0, ".")`: 0.x took `""` for it too
  ([Names](zones.md#names)).
- **Three digits after a backslash in a name are a decimal number**, as in
  the zone file of a server, where 0.x read and showed an octal one. The
  changes show a space in a name as `\032`, where 0.x showed `\040`, and
  `0/25` where it showed `0\/25`. Correct a name with such a number in the
  zone files, and a script that looks for one in the output
  ([Names](zones.md#names)).
- **The name of a record is added in the case that the script has.** 0.x
  sent it in lower case. Nothing changes for a record that the server has:
  dnsforge compares names without regard to case. Write a name in lower
  case, the zone's in `zone()` too, where the server should have it so when
  dnsforge adds a record ([Names](zones.md#names)).
- **`caa()` refuses an empty value and `"."`**, which 0.x sent to the
  server as they are. Write `";"`, which 0.x refused, where no certificate
  authority may issue: `caa("@", "issue", ";")`. The next `apply` replaces
  the record on the server. `dnsforge check` fails at a value to change
  ([Certificate authorities](zones.md#certificate-authorities)).
- **A `ttl()` before the first `zone()` is an error.** 0.x ran it to no
  effect, as each `zone()` sets the TTL back to 3600. `dnsforge check` fails
  at such a `ttl()`. Take it out to leave the records as they are, or write
  it after each `zone()` whose records should have that TTL, which changes
  them on the server ([`ttl(seconds)`](zones.md#ttlseconds)).
- **A number outside the range of its field is an error.** 0.x took it, and
  sent the server what the field could hold of it, such as 4294967295 for
  `ttl(-1)` and 10 for a priority of 65546. `dnsforge check` fails at each
  such number. Write a TTL, and each timer of `soa()`, from 0 to
  2147483647, and the priority of `mx()` and the priority, the weight and
  the port of `srv()` from 0 to 65535. The next `apply` changes each record
  whose number on the server is another ([Records](zones.md#records)).
- **A key of `soa()` that isn't a timer is an error.** 0.x ignored any key
  of its map but `refresh`, `retry`, `expire` and `minimum`, such as a
  misspelled `refesh`, and gave the timer that it was meant for its default.
  `dnsforge check` fails at such a key. Take it out to leave the record as
  it is, or write the timer's name right, which changes the record on the
  server at the next `apply` ([The SOA record](zones.md#the-soa-record)).
- **`keep()` with `"ANY"` keeps the records of every type.** 0.x took it,
  and the rule kept nothing. Records of its name that `apply` deleted now
  stay on the server: run `dnsforge apply --dry-run` before the next
  `apply`, and take the rule out where they should go ([Records that
  something else manages](zones.md#records-that-something-else-manages)).
- **`keep()` refuses `"*"` and the types that no record of a zone has**,
  such as `"AXFR"` and `"TSIG"`. 0.x took them, and the rule kept nothing.
  `dnsforge check` fails at such a rule. Write `"ANY"` to keep every type of
  the name, or the type that the rule is for, or take the rule out to leave
  the changes as they are.
- **An `import` inside a block runs its file.** 0.x skipped one that
  nothing after it in the block used, without a word: `if … { import
  "example.net.rhai"; }` left out the zones of the file, and `apply` now
  applies them. Look for each `import` inside braces in the zone files, and
  run `dnsforge apply --dry-run` before the next `apply`. Take the `import`
  out where its zones shouldn't be applied, and where records follow it,
  write them before it, as they go to the last zone that the file starts
  ([Modules](zones.md#modules)).
- **A statement that is only a name which the script doesn't define is an
  error**, such as a stray `example;`. 0.x skipped it where another
  statement followed. `dnsforge check` fails at such a statement with
  `Variable not found: example`: take it out.
- **A chain of imports has a limit of 32 files**, each of which imports the
  next. 0.x had none, and crashed at a chain that was long enough.
  `dnsforge check` fails at the first file past the limit: import it from a
  file that is earlier in the chain. A file may still import any number of
  others ([Modules](zones.md#modules)).
- **Every line of the keystore has to be one that dnsforge can read.** 0.x
  found a secret that isn't base64 only when a zone used its key. Now
  `apply` and every `key` command stop at such a line, whichever key they
  are for, and at a line with an empty field. Where something other than
  `dnsforge key add` wrote the keystore, run `dnsforge key list`, and
  correct or take out the line that it names
  ([The format of the keystore](keys.md#the-format-of-the-keystore)).
- **Each line of the keystore needs a name of its own.** 0.x took two lines
  with one name: a zone used the key of the first, and `key remove` took
  out both. Now `apply` and every `key` command stop at the second. Where
  something other than `dnsforge key add` wrote the keystore, run `dnsforge
  key list`, and take the line that it names out of the file, or give it
  another name; the first line is the one that the zones used ([The format
  of the keystore](keys.md#the-format-of-the-keystore)).
- **`dnsforge --version` prints the version**, which 0.x had no option for.

A keystore that `dnsforge key add` wrote needs no change, and a zone file
only what the list above says.

## From 0.3.0 or earlier to 0.4.0 or later

A relative path in an `import` of a zone file is taken from the folder of
the zone file that dnsforge was given, where 0.3.0 and earlier took it
from the current directory. A zone file whose imports only worked when
dnsforge ran from a certain directory needs its paths written from its own
folder, and an imported file from its own as of 1.x
([Modules](zones.md#modules)).
