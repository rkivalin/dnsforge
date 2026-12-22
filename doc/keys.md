# TSIG keys

dnsforge signs its requests to a zone's server with the TSIG key that the
zone's file names in `zone()`. It keeps its keys in a keystore of its own,
one file for each user, which `dnsforge key` manages. A key can be stored
encrypted with a password, which dnsforge asks for when it needs the key,
or without one, for a run that nobody watches.

## Adding a key

`dnsforge key add` reads a key from a key file in BIND's format, as
`tsig-keygen` writes it ([The TSIG key](server.md#the-tsig-key)):

```sh
dnsforge key add example-key.key
```

It asks for a password on the terminal, and for the same password again,
then encrypts the key with it. An empty password, Enter alone, stores the
key without encryption ([Encryption](#encryption)), and so does the option
`--no-password`, which asks for nothing. It then says what it stored:

```
Imported key 'example-key' (hmac-sha256, encrypted)
```

The key is stored under the name that the file gives it, which is the name
that a zone file uses in `zone()` and the one that dnsforge sends to the
server. `--name` stores it under another name, as for two servers whose
keys have the same name; the server still gets the name of the file:

```sh
dnsforge key add example-key.key --name example-net
```

Without a file, or with `-` in its place, it reads the key from the
standard input:

```sh
cat example-key.key | dnsforge key add
```

The password always comes from the terminal, so `key add` needs one unless
it has `--no-password` ([Without a prompt](#without-a-prompt)).

The key file has one key, with `key`, `algorithm` and `secret` each on a
line of its own, as `tsig-keygen` writes them. dnsforge stores a key with
any algorithm, but signs only with `hmac-sha256`, `hmac-sha384` and
`hmac-sha512`, and stops at the first use of a key with another.

A name that the keystore already has is refused. To replace a key, remove
it first. So is a name that a line of the keystore can't hold, such as one
with a colon ([Where the keystore is](#where-the-keystore-is)).

## Listing keys

```sh
dnsforge key list
```

lists the name of each key, then its name on the server if it differs, its
algorithm, and whether it is encrypted:

```
example-key (hmac-sha256) [encrypted]
example-net (tsig: example-key, hmac-sha256)
```

With no key, it says `No keys stored.` `key list` never asks for a
password.

## Removing a key

```sh
dnsforge key remove example-net
```

removes the key of that name, and says `Removed key 'example-net'`.

## Where the keystore is

The keystore is a file, `keys.txt`, in a `dnsforge` folder of the user's
data directory:

| System | Keystore                                                                    |
| ------ | --------------------------------------------------------------------------- |
| Linux  | `$XDG_DATA_HOME/dnsforge/keys.txt`, or `~/.local/share/dnsforge/keys.txt`   |
| macOS  | `~/Library/Application Support/dnsforge/keys.txt`                           |

On Linux, `XDG_DATA_HOME` counts when it is set to an absolute path, and
the home directory is used otherwise. On macOS, `XDG_DATA_HOME` doesn't
count. Each user has a keystore of their own, and a dnsforge that runs with
`sudo` uses root's.

`dnsforge key add` creates the file, and its folder, with the first key.
Each time it writes the file, `key add` and `key remove` alike, dnsforge
gives it the mode `0600`, so that only its owner may read and write it. It
creates the folder with the mode `0700`, for its owner alone too. A folder
that exists keeps the mode that it has: one that an older dnsforge created
has the default mode of the user's new folders, and `chmod 700` changes it.

The file has a line for each key, with five fields separated by colons:

```
example-key:example-key:hmac-sha256:encrypted:BrQjqaqKh7TEYH541MJ+M6PdmEt+Arj3s3+mz1nOsITL3KGxOl6LI+0jG4w6gHmGwhwQk4syJ97ZPA2RHjBEgo0=
example-net:example-key:hmac-sha256:plain:J8gvm5cK8BAw0MO7Wy4ojl2W2+v/I5V4n6pCQDf6QDA=
```

They are the name of the key, its name on the server, its algorithm,
`plain` or `encrypted`, and the secret: in base64 as the key file has it
for `plain`, or encrypted. Empty lines, and comments, the lines that begin
with `#` or `//`, are skipped, and stay where they are when dnsforge writes
the file again: `key add` adds its line at the end, and `key remove` takes
out the line of the key alone.

A line that dnsforge can't read is an error of `apply` and of each `key`
command, whichever key they are for. The message has the number of the line
and what is wrong with it, and never its secret
([Troubleshooting](troubleshooting.md#tsig-keys)).

## Encryption

A key that is stored with a password is encrypted with AES-256-GCM, under a
256-bit key that argon2id derives from the password, with 19 MiB of memory
and 2 passes. Each key has a random salt of 16 bytes and a random nonce of
12 bytes, stored with it. Without the password, the keystore gives away
the names and algorithms of its keys, but not their secrets.

`dnsforge apply` loads the keys of the zones that it is about to read, and
asks for the password of each encrypted key on the terminal:

```
Password for key 'example-key':
```

It tries the passwords already given in the same run first, so keys that
share a password ask for it once in each run. A wrong password ends the run
with an error, before any zone is read. dnsforge keeps no password once it
exits, and `check`, `key list` and `key remove` ask for none.

## Without a prompt

A run from cron, from a deploy script or from CI has no terminal to ask on,
and has to use keys stored without a password. Their secrets are then as
safe as the file is: the mode `0600` of the keystore, and the account and
the disks of the host. dnsforge takes no password from the environment or
from an option.

`--no-password` adds a key without a password, and needs no terminal. Run
it as the user that the runs use:

```sh
dnsforge key add --no-password example-key.key
```

On a CI runner, the key file may come from a variable of the job, on the
standard input:

```sh
printf '%s\n' "$TSIG_KEY_FILE" | dnsforge key add --no-password
```

A script can also write the keystore itself, as a line of the format above
with the secret of the key file, before dnsforge is there or where it can't
run:

```sh
umask 077
mkdir -p "$HOME/.local/share/dnsforge"
printf 'example-key:example-key:hmac-sha256:plain:%s\n' "$TSIG_SECRET" \
  >"$HOME/.local/share/dnsforge/keys.txt"
```

On Linux, `XDG_DATA_HOME` gives a job a keystore apart from the user's, in
`$XDG_DATA_HOME/dnsforge/keys.txt`.
