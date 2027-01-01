# Upgrading

## Versions

A version of dnsforge is `1.N`, where N counts the commits of dnsforge, so
versions only go up, though not one by one. The first number goes up only
when an upgrade can't be taken without a change to what uses dnsforge,
such as the zone files, the keystore or the scripts that run it. This page
lists what each upgrade asks of its user, newest first, and an upgrade that
it doesn't list asks nothing. The notes of each release, on its [GitHub
release](https://github.com/rkivalin/dnsforge/releases), say what changed.

## Upgrading dnsforge

Install the new release as the first one was installed
([Installing dnsforge](install.md)):

- Debian and Ubuntu: `sudo apt install ./dnsforge_<version>-1_amd64.deb`.
- Arch Linux: `sudo pacman -U dnsforge-<version>-1-x86_64.pkg.tar.zst`.
- macOS: `brew upgrade dnsforge`.
- The binary: replace `/usr/local/bin/dnsforge` with the new one.
- From source: `git pull`, then build again.

Then do what this page lists for the versions since the one that ran. Where
`apply --no-confirm` runs unattended, stop it before the upgrade, until that
is done.

## After 1.78

Before the first `apply`, run `dnsforge check` and then
`dnsforge apply --dry-run` with the new version on every zone file:

- **`check` stops with `Too many operations`.** Some loops count more
  towards the [limit of a script](zones.md#limits-of-a-script), so a file
  that makes thousands of records in loops can reach it now. Give each of
  its zones a file of its own: the limit counts for each file that dnsforge
  is given, with what it imports. In a file of one zone, write a `for` loop
  in place of `for_each`, `map` or `filter`.
- **The dry run shows changes that you didn't make.** Where a zone file and
  a file that it imports have a function of the same name, or two imports
  do, 1.78 and earlier could call the wrong one and write a wrong record,
  which `apply` now corrects. Where two imports have the same name after
  `as`, the last one counts now, and not the first: give each its own.

## After 1.68

1.68 and earlier could miss a part of the transfer of a zone with thousands
of records, and so leave records on the server that the zone file doesn't
have. The next `apply` deletes them. Before the first `apply` to such a
zone, run `dnsforge apply --dry-run` with the new version, and write each
record that should stay into the zone file, or a `keep()` for it.

## From 0.x to 1.x

First, run `dnsforge check` with the new version on every zone file, and
correct what its messages name. 1.x refuses these, which 0.x took:

- a name with letters outside ASCII, which is written in its punycode form
  now, an empty name or label, a space in a name, and a label or a name
  that is too long;
- `""` and `"."` as the value of `caa()`, where `";"` allows no certificate
  authority;
- a `ttl()` before the first `zone()`;
- a number outside the range of its field, such as `ttl(-1)`;
- a key of `soa()` that isn't one of the four timers;
- `"*"`, and a type that no record of a zone has, in `keep()`;
- a statement that is only a name which the script doesn't define;
- a chain of more than 32 files, each of which imports the next.

Then run `dnsforge apply --dry-run`. A correction can change records on the
server, and so can what follows, which `check` doesn't always find:

- **The SOA record.** The server ignored a `soa()` of 0.x that differed from
  its own record, and `apply` now changes the record. Where the server's is
  right, write `soa()` like it, or leave `soa()` out.
- **`keep()` with `"ANY"`.** It kept nothing in 0.x, and now keeps the
  records of every type. Take the rule out where they should go.
- **An `import` inside a block**, such as that of an `if`. 0.x could skip
  it, and 1.x always runs its file, so that `apply` changes the zones of the
  file too. Take the `import` out where it shouldn't.
- **An `import` in an imported file.** Its path is taken from the folder of
  the file that the `import` is in, where 0.x took it from the folder of the
  file that dnsforge was given. In `zones/example.com.rhai`, write
  `import "../common.rhai"` for a file one folder up.
- **Three digits after a backslash in a name.** They are a decimal number
  now, where 0.x read and showed an octal one: a space is `\032`, not
  `\040`. The output also has `0/25`, not `0\/25`. Correct the zone files,
  and a script that looks for such a name in the output.

What else to do:

- **A script that downloads the archive** needs its new name,
  `dnsforge-<version>-x86_64-linux.tar.gz` or
  `dnsforge-<version>-aarch64-linux.tar.gz`. The binary is in a folder of
  the same name in it ([The binary](install.md#the-binary)).
- **On macOS**, the releases have no archives any more. Remove a dnsforge
  that came from one, and install it with
  `brew install rkivalin/tap/dnsforge`.
- **A package built from the source**, which has no `PKGBUILD` and no
  `debian` folder any more: install the package of the release.
- **A script that reads the output of `apply`** finds
  `Aborted. Nothing was applied.` where 0.x said `Aborted.`
- **A keystore that something other than `dnsforge key add` wrote:** run
  `dnsforge key list` once, and correct the line that an error names. Every
  line has to be one that dnsforge can read now, with a name of its own. Of
  two lines with one name, 0.x used the first.

## From 0.3.0 or earlier to 0.4.0 or later

0.3.0 and earlier took a relative path in an `import` from the current
directory, 0.4.0 took it from the folder of the file that dnsforge was
given, and 1.x takes it from the folder of the file that the `import` is
in. Write the paths of a zone file whose imports only worked from a certain
directory anew ([Modules](zones.md#modules)).
