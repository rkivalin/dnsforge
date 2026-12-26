# Running dnsforge

dnsforge has three commands. `check` runs zone files without connecting to
anything, `apply` reads each zone from its server, shows what differs from
its file and applies it, and `key` manages the TSIG keys
([TSIG keys](keys.md)). A first change goes through all three steps below:
a check, a dry run, then `apply`.

## Checking zone files

```sh
dnsforge check example.com.rhai
```

runs each file and says what it describes:

```
example.com.rhai: 1 zone
  example.com (example-key, 11 records, 0 keep rules)
```

That is each zone, or each view as `example.com/internal`, with the name of
its key and the number of its records and keep rules. `check` finds what is
wrong in the script itself: its syntax, a call with the wrong arguments, an
address or a name that isn't one. It connects to no server and doesn't read
the keystore, so a server that can't be reached or a key that isn't there
passes. It takes several files, and stops at the first that fails.

## A dry run

```sh
dnsforge apply --dry-run example.com.rhai
```

or `-n`, does all that `apply` does up to the question: it runs the files,
loads the keys of their zones, asking for the passwords of encrypted ones,
reads each zone from its server, and shows what would change:

```
example.com (example-key):
  - old.example.com. 3600 IN A     192.0.2.99
  + example.com.     3600 IN A     192.0.2.10
  + www.example.com. 3600 IN CNAME example.com.

3 changes (2 additions, 1 deletion)
```

Each zone with changes has a line with its name and its key, then a line
for each record to delete, with `-`, and to add, with `+`: its name in
full, its TTL, its type and its data. A record that changes, in its data or
in its TTL alone, is the old one deleted and the new one added. The last
line counts the changes of all the zones, or says `No changes.`

A dry run changes nothing, and exits with 0 when there is nothing to
change and with 1 when there is, as it does on an error
([Exit codes](#exit-codes)).

## Applying

```sh
dnsforge apply example.com.rhai
```

shows the changes as a dry run does, then asks:

```
Apply changes? [y/N]
```

`y` applies them, and so does `Y`. Any other answer, `yes` and an empty
line included, leaves the zones as they are: dnsforge says
`Aborted. Nothing was applied.` and exits with 0. The end of the input
without an answer, as in a run from cron, does the same, and dnsforge adds
that `--no-confirm` applies without asking. With nothing to change, it
doesn't ask.

`--no-confirm` applies the changes without asking.

dnsforge sends the changes of each zone as one dynamic update, which the
server applies whole or refuses whole, and says `Done.` once every zone is
updated. The zones are updated one after the other, in the order of the
files and of the zones in them: if one update fails, dnsforge stops there,
and the zones before it keep their changes. An update carries no
condition on what the zone held when dnsforge read it, so a change that
something else makes to the same records in the meantime can be undone.

Changes that are more than one update holds, about 2600 added A records,
go in several ([Changes that don't fit in one
update](#changes-that-dont-fit-in-one-update)).

## Selecting zones

`--zone` applies, or shows, only the zones of that name, and may be given
several times:

```sh
dnsforge apply --dry-run --zone example.com --zone example.net zones.rhai
```

A zone with views is selected whole by its domain, or one view at a time as
`example.com/internal`. Upper and lower case are the same. The files still
run whole, but dnsforge loads the keys and reads the servers of the selected
zones alone. A `--zone` that selects no zone is an error.

## The output

The changes and their count go to the standard output. The note that the
changes of a zone go in several updates, the question, `Done.`, `Aborted.`,
the output of `check`, the log and the errors go to the standard error.

`--color` colors the changes: deletions in red, additions in green, and the
name of each zone in bold. `auto`, the default, colors them when the
standard output is a terminal, and `always` and `never` do what they say.

`-v` adds a log of what dnsforge does, on the standard error: the files it
runs, the keys it loads, the zones it reads and how many records each has,
and the updates it sends. `-v` logs dnsforge at the debug level, `-vv` at
the trace level, and `-vvv` the libraries that it uses as well, such as
its DNS library. With `-v`, `RUST_LOG` in the environment replaces the
levels that the `-v` give, as in `RUST_LOG=dnsforge=info`.

The log is colored even when it isn't written to a terminal. `NO_COLOR`
in the environment, set to anything but an empty string, turns its colors
off, and those of the changes too, though not the bold of the names.

## Exit codes

| Code | When                                                                                     |
| ---- | ---------------------------------------------------------------------------------------- |
| 0    | `check` found nothing wrong, a dry run found nothing to change, `apply` applied the changes, found none, was answered no or got no answer, a `key` command succeeded, or `--help` or `--version` was given |
| 1    | an error, or a dry run that found changes                                                |
| 2    | the command line was wrong, as with an option that doesn't exist                         |

A dry run that finds changes and one that fails both exit with 1. They
differ in their output: a dry run that runs to its end ends its standard
output with the count, and an error prints `Error:` and what went wrong on
the standard error, with no count.

## From a script or CI

dnsforge asks for two things on the terminal: the password of an encrypted
key, and whether to apply. A run that nobody watches uses keys stored
without a password ([Without a prompt](keys.md#without-a-prompt)), and
`--no-confirm` or `--dry-run`. Without either, `apply` reads its answer
from the standard input, and with none there, it says that nothing was
applied and exits with 0.

To apply the zones from a deploy script, check them all first, then apply:

```sh
set -e
dnsforge check zones/*.rhai
dnsforge apply --no-confirm --color never zones/*.rhai
```

`check` needs neither the server nor a key, so it suits a CI job that runs
for each change to the zone files. To find a zone that its server has
drifted from, a dry run tells changes from errors by its output:

```sh
if dnsforge apply --dry-run --color never zones/example.com.rhai >changes.txt; then
    printf 'example.com is as its file describes it\n'
elif grep -q '^[0-9][0-9]* changes* (' changes.txt; then
    printf 'example.com differs from its file:\n'
    cat changes.txt
    exit 1
else
    exit 2
fi
```

## Commands and options

```
dnsforge [OPTIONS] <COMMAND>
dnsforge check [OPTIONS] <FILES>...
dnsforge apply [OPTIONS] <FILES>...
dnsforge key add [OPTIONS] [FILE]
dnsforge key list [OPTIONS]
dnsforge key remove [OPTIONS] <NAME>
```

| Option                | Of        | What it does                                                    |
| --------------------- | --------- | --------------------------------------------------------------- |
| `-n`, `--dry-run`     | `apply`   | shows the changes and applies none                              |
| `--no-confirm`        | `apply`   | applies the changes without asking                              |
| `--zone <ZONES>`      | `apply`   | only the zones of that name, or that view; may be repeated      |
| `--name <NAME>`       | `key add` | stores the key under that name rather than the name in its file |
| `--no-password`       | `key add` | stores the key without encryption, and asks for no password     |
| `-v`, `--verbose`     | all       | logs what dnsforge does; `-vv` and `-vvv` log more              |
| `--color <COLOR>`     | all       | `auto`, the default, `always` or `never`                        |
| `-h`, `--help`        | all       | prints the help of dnsforge, or of a command                    |
| `-V`, `--version`     | dnsforge  | prints `dnsforge` and its version                               |

`-v` and `--color` go before or after the command alike, and
`dnsforge help` and `dnsforge help apply` print the same help as `--help`.

## The environment

| Variable        | What it does                                                                                                             |
| --------------- | ------------------------------------------------------------------------------------------------------------------------ |
| `RUST_LOG`      | with `-v`, the levels of the log, in place of those that the `-v` give ([The output](#the-output))                       |
| `NO_COLOR`      | set to anything but an empty string, turns the colors off ([The output](#the-output))                                    |
| `XDG_DATA_HOME` | on Linux, the folder whose `dnsforge` folder holds the keystore ([Where the keystore is](keys.md#where-the-keystore-is)) |

A zone file reads any variable of the environment with `env()`
([Variables and the environment](zones.md#variables-and-the-environment)).

## Advanced

### Changes that don't fit in one update

An update has at most 65535 bytes, about 2600 added A records. dnsforge
splits the changes of a zone that are more than that into several updates,
and says how many, in a dry run and before it asks:

```
6000 changes (6000 additions)

The changes of example.com don't fit in one update and go in 3, one after the other. If one of them fails, those before it stay applied.
```

The server applies each update whole, but between two of them the zone has
a part of the changes. If one fails, dnsforge stops there, and those before
it stay. Once its cause is gone, run `apply` again: it makes the changes
that are left.

The changes of one name are never split. Where they are too many for one
update, dnsforge sends nothing. Make them in parts, each with its own
`apply`: change, add or take out only some of the records of the name in
the zone file, apply, and go on with the next ones. **A record that the
file leaves out is deleted from the server**, so leave the others in the
file as the server has them.
