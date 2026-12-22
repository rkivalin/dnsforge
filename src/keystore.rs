use std::fs;
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};

use aes_gcm::aead::{Aead, KeyInit};
use aes_gcm::{Aes256Gcm, Nonce};
use argon2::Argon2;
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use rand::Rng;

use crate::error::{Error, Result};

const SALT_LEN: usize = 16;
const NONCE_LEN: usize = 12;
const TAG_LEN: usize = 16;

/// A parsed TSIG key ready for use.
#[derive(Debug, Clone)]
pub struct TsigKey {
    /// TSIG key name (sent to DNS server)
    pub tsig_name: String,
    /// Algorithm (e.g. "hmac-sha256")
    pub algorithm: String,
    /// Decoded secret bytes
    pub secret: Vec<u8>,
}

/// A key entry as stored in the keys file.
#[derive(Debug, Clone, PartialEq)]
struct KeyEntry {
    name: String,
    tsig_name: String,
    algorithm: String,
    encrypted: bool,
    /// Base64-encoded key data (plain secret or encrypted blob)
    data: String,
}

/// A line of the keys file.
struct Line {
    /// The line as the file has it
    text: String,
    /// The key of the line, or none for a comment or an empty line
    key: Option<KeyEntry>,
}

impl Line {
    /// Whether dnsforge reads the line back as the key that it has.
    fn holds_its_key(&self) -> bool {
        let line = self.text.trim();
        !line.contains(['\n', '\r']) && !is_skipped(line) && parse_line(line).ok() == self.key
    }

    /// Whether the line has the key of that reference name.
    fn is_key(&self, name: &str) -> bool {
        self.key.as_ref().is_some_and(|key| key.name == name)
    }
}

impl From<KeyEntry> for Line {
    fn from(entry: KeyEntry) -> Self {
        let encryption = if entry.encrypted {
            "encrypted"
        } else {
            "plain"
        };
        Self {
            text: format!(
                "{}:{}:{}:{encryption}:{}",
                entry.name, entry.tsig_name, entry.algorithm, entry.data
            ),
            key: Some(entry),
        }
    }
}

/// Password cache for decrypting multiple keys without repeated prompts.
pub struct PasswordCache {
    passwords: Vec<String>,
}

impl PasswordCache {
    pub fn new() -> Self {
        Self {
            passwords: Vec::new(),
        }
    }

    /// Try to decrypt key data with cached passwords, then prompt if needed.
    fn decrypt(&mut self, entry: &KeyEntry) -> Result<Vec<u8>> {
        // Try cached passwords first
        for pw in &self.passwords {
            if let Ok(secret) = decrypt_secret(&entry.data, pw) {
                return Ok(secret);
            }
        }

        // Prompt for password
        let password = rpassword::prompt_password(format!("Password for key '{}': ", entry.name))
            .map_err(|e| Error::Key(format!("failed to read password: {e}")))?;

        let secret = decrypt_secret(&entry.data, &password)?;
        self.passwords.push(password);
        Ok(secret)
    }
}

// -- File path --

fn keys_file_path() -> Result<PathBuf> {
    let data_dir = dirs::data_dir()
        .ok_or_else(|| Error::Key("could not determine data directory".to_string()))?;
    Ok(data_dir.join("dnsforge").join("keys.txt"))
}

// -- Public API --

/// Info returned by list_keys for display.
pub struct KeyInfo {
    pub name: String,
    pub tsig_name: String,
    pub algorithm: String,
    pub encrypted: bool,
}

/// List all stored keys.
pub fn list_keys() -> Result<Vec<KeyInfo>> {
    let lines = read_lines()?;
    Ok(lines
        .into_iter()
        .filter_map(|line| line.key)
        .map(|e| KeyInfo {
            name: e.name,
            tsig_name: e.tsig_name,
            algorithm: e.algorithm,
            encrypted: e.encrypted,
        })
        .collect())
}

/// Load a TSIG key by reference name, decrypting if needed.
pub fn load_key(name: &str, pw_cache: &mut PasswordCache) -> Result<TsigKey> {
    let path = keys_file_path()?;
    let lines = read_lines()?;
    let entry = lines
        .iter()
        .filter_map(|line| line.key.as_ref())
        .find(|e| e.name == name)
        .ok_or_else(|| Error::KeyNotFound {
            name: name.to_string(),
            path: path.clone(),
        })?;

    let secret = if entry.encrypted {
        pw_cache.decrypt(entry)?
    } else {
        BASE64
            .decode(&entry.data)
            .map_err(|_| Error::Key(format!("invalid base64 in key '{}'", entry.name)))?
    };

    Ok(TsigKey {
        tsig_name: entry.tsig_name.clone(),
        algorithm: entry.algorithm.clone(),
        secret,
    })
}

/// Import a key from a BIND key file (or stdin). Returns the stored key info.
///
/// With `no_password`, the key is stored without encryption. Otherwise the
/// password to encrypt it with is read from the terminal.
pub fn add_key(
    file: Option<&Path>,
    name_override: Option<&str>,
    no_password: bool,
) -> Result<KeyInfo> {
    let content = match file {
        Some(p) if p.to_str() != Some("-") => fs::read_to_string(p)
            .map_err(|e| Error::Key(format!("failed to read key file '{}': {e}", p.display())))?,
        _ => {
            let mut buf = String::new();
            io::stdin().lock().read_to_string(&mut buf)?;
            buf
        }
    };

    let parsed = parse_bind_key(&content)?;
    let ref_name = name_override.unwrap_or(&parsed.tsig_name);

    // Check for duplicates
    let mut lines = read_lines()?;
    if lines.iter().any(|line| line.is_key(ref_name)) {
        return Err(Error::Key(format!("key '{ref_name}' already exists")));
    }

    let mut entry = KeyEntry {
        name: ref_name.to_string(),
        tsig_name: parsed.tsig_name,
        algorithm: parsed.algorithm,
        encrypted: false,
        data: BASE64.encode(&parsed.secret),
    };
    if !Line::from(entry.clone()).holds_its_key() {
        return Err(Error::Key(format!(
            "the keystore can't hold the key '{}' (tsig: {}, {}): none of the three may be empty \
             or have a colon or a line break, and the name may not begin with a space, '#' or '//'",
            entry.name, entry.tsig_name, entry.algorithm
        )));
    }

    if !no_password {
        let password = prompt_new_password("Encryption password (empty for none): ")?;
        if !password.is_empty() {
            if password != prompt_new_password("Confirm password: ")? {
                return Err(Error::Key("passwords do not match".to_string()));
            }
            entry.encrypted = true;
            entry.data = encrypt_secret(&parsed.secret, &password)?;
        }
    }

    let info = KeyInfo {
        name: entry.name.clone(),
        tsig_name: entry.tsig_name.clone(),
        algorithm: entry.algorithm.clone(),
        encrypted: entry.encrypted,
    };
    lines.push(entry.into());
    write_lines(&lines)?;
    Ok(info)
}

/// Ask on the terminal for the password of a key that is being added.
fn prompt_new_password(prompt: &str) -> Result<String> {
    rpassword::prompt_password(prompt).map_err(|e| {
        Error::Key(format!(
            "failed to read password: {e}; --no-password stores the key without encryption"
        ))
    })
}

/// Remove a key by reference name.
pub fn remove_key(name: &str) -> Result<()> {
    let mut lines = read_lines()?;
    let before = lines.len();
    lines.retain(|line| !line.is_key(name));
    if lines.len() == before {
        return Err(Error::KeyNotFound {
            name: name.to_string(),
            path: keys_file_path()?,
        });
    }
    write_lines(&lines)
}

// -- File I/O --

/// Read all lines of the keys file.
fn read_lines() -> Result<Vec<Line>> {
    let path = keys_file_path()?;
    if !path.exists() {
        return Ok(Vec::new());
    }

    let content = fs::read_to_string(&path)?;
    let mut lines: Vec<Line> = Vec::new();

    for (lineno, text) in content.lines().enumerate() {
        let line = text.trim();
        if is_skipped(line) {
            lines.push(Line {
                text: text.to_string(),
                key: None,
            });
            continue;
        }

        let refuse =
            |problem: &str| Error::Key(format!("{}:{}: {problem}", path.display(), lineno + 1));
        let entry = parse_line(line).map_err(refuse)?;
        if let Some(first) = lines.iter().position(|line| line.is_key(&entry.name)) {
            return Err(refuse(&format!(
                "the first field, the name of the key, is the one of line {}",
                first + 1
            )));
        }
        lines.push(Line {
            text: text.to_string(),
            key: Some(entry),
        });
    }

    Ok(lines)
}

/// Whether a line of the keys file, trimmed, is a comment or empty.
fn is_skipped(line: &str) -> bool {
    line.is_empty() || line.starts_with('#') || line.starts_with("//")
}

/// Parse a line of the keys file that has a key. The error says what is wrong
/// with the line and quotes nothing of it: a secret may be in any field.
fn parse_line(line: &str) -> std::result::Result<KeyEntry, &'static str> {
    let fields: Vec<&str> = line.splitn(5, ':').collect();
    let &[name, tsig_name, algorithm, encryption, data] = fields.as_slice() else {
        return Err("invalid format (expected name:tsig-name:algorithm:encryption:data)");
    };

    let encrypted = match encryption {
        "plain" => false,
        "encrypted" => true,
        _ => return Err("the fourth field is neither 'plain' nor 'encrypted'"),
    };
    if name.is_empty() {
        return Err("the first field, the name of the key, is empty");
    }
    if tsig_name.is_empty() {
        return Err("the second field, the name on the server, is empty");
    }
    if algorithm.is_empty() {
        return Err("the third field, the algorithm, is empty");
    }
    if data.is_empty() {
        return Err("the fifth field, the secret, is empty");
    }
    let secret = BASE64
        .decode(data)
        .map_err(|_| "the fifth field, the secret, isn't base64")?;
    if encrypted && secret.len() <= SALT_LEN + NONCE_LEN + TAG_LEN {
        return Err("the fifth field, the encrypted secret, is too short");
    }

    Ok(KeyEntry {
        name: name.to_string(),
        tsig_name: tsig_name.to_string(),
        algorithm: algorithm.to_string(),
        encrypted,
        data: data.to_string(),
    })
}

/// Create the folder of the keys file, for its owner alone, and those that
/// lead to it with the default mode. A folder that exists stays as it is.
fn create_folder(folder: &Path) -> Result<()> {
    if let Some(parent) = folder.parent() {
        fs::create_dir_all(parent)?;
    }

    let mut builder = fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder.create(folder)?;
    Ok(())
}

/// Create the file at `path`, empty and with the mode 0600 from the start, in
/// place of one that an interrupted run left there with any mode.
fn create_private(path: &Path) -> Result<fs::File> {
    if let Err(e) = fs::remove_file(path)
        && e.kind() != io::ErrorKind::NotFound
    {
        return Err(e.into());
    }

    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    Ok(options.open(path)?)
}

/// Write all lines to the keys file (atomically via rename).
fn write_lines(lines: &[Line]) -> Result<()> {
    let path = keys_file_path()?;
    if let Some(folder) = path.parent() {
        create_folder(folder)?;
    }

    let mut content = String::new();
    for line in lines {
        content.push_str(&line.text);
        content.push('\n');
    }

    let tmp_path = path.with_extension("tmp");
    create_private(&tmp_path)?.write_all(content.as_bytes())?;
    fs::rename(&tmp_path, &path)?;
    Ok(())
}

// -- BIND key parsing --

struct ParsedBindKey {
    tsig_name: String,
    algorithm: String,
    secret: Vec<u8>,
}

/// Parse the key clause of a BIND key file, or the last one of several.
fn parse_bind_key(content: &str) -> Result<ParsedBindKey> {
    let missing = |what: &str| Error::Key(format!("missing {what} in BIND key file"));

    let tokens = bind_tokens(content);
    let start = tokens
        .windows(3)
        .rposition(|t| t[0].is("key") && t[1].value().is_some() && t[2].is("{"))
        .ok_or_else(|| missing("key name"))?;
    let clause = tokens[start + 3..]
        .split(|t| t.is("}"))
        .next()
        .unwrap_or_default();
    let setting = |name: &str| {
        clause
            .windows(2)
            .rfind(|t| t[0].is(name))
            .and_then(|t| t[1].value())
    };

    let algorithm = setting("algorithm").ok_or_else(|| missing("algorithm"))?;
    let secret: String = setting("secret")
        .unwrap_or_default()
        .split_whitespace()
        .collect();
    if secret.is_empty() {
        return Err(missing("secret"));
    }

    Ok(ParsedBindKey {
        tsig_name: tokens[start + 1].text.clone(),
        algorithm: algorithm.to_string(),
        // The decoder's error has a byte of the secret
        secret: BASE64
            .decode(secret)
            .map_err(|_| Error::Key("invalid base64 in key secret".to_string()))?,
    })
}

/// A word, a string or a sign of a BIND configuration.
struct BindToken {
    text: String,
    quoted: bool,
}

impl BindToken {
    /// Whether the token is that keyword or sign.
    fn is(&self, word: &str) -> bool {
        !self.quoted && self.text.eq_ignore_ascii_case(word)
    }

    /// The text of a word or a string, or none for a sign.
    fn value(&self) -> Option<&str> {
        let sign = ["{", "}", ";"].iter().any(|sign| self.is(sign));
        (!sign).then_some(&self.text)
    }
}

/// Split a BIND configuration into its tokens, without its comments.
///
/// A secret without quotes keeps its slashes, where BIND asks for quotes: two
/// of them would otherwise begin a comment and cut the secret short.
fn bind_tokens(content: &str) -> Vec<BindToken> {
    let mut tokens: Vec<BindToken> = Vec::new();
    let mut rest = content.trim_start();
    while !rest.is_empty() {
        if rest.starts_with('#') || rest.starts_with("//") {
            rest = rest.split_once('\n').map_or("", |(_, after)| after);
        } else if let Some(comment) = rest.strip_prefix("/*") {
            rest = comment.split_once("*/").map_or("", |(_, after)| after);
        } else if let Some(string) = rest.strip_prefix('"') {
            let (text, after) = split_string(string);
            tokens.push(BindToken {
                text: text.replace("\\\"", "\""),
                quoted: true,
            });
            rest = after;
        } else {
            let in_secret = tokens.last().is_some_and(|t| t.is("secret"));
            let end = rest
                .char_indices()
                .find(|&(at, c)| {
                    c.is_whitespace()
                        || matches!(c, '{' | '}' | ';' | '"' | '#')
                        || rest[at..].starts_with("/*")
                        || (rest[at..].starts_with("//") && !in_secret)
                })
                .map_or(rest.len(), |(at, _)| at);
            // A sign is a token of one character
            let (text, after) = rest.split_at(end.max(1));
            tokens.push(BindToken {
                text: text.to_string(),
                quoted: false,
            });
            rest = after;
        }
        rest = rest.trim_start();
    }
    tokens
}

/// Split what follows the opening quote of a string at its closing one, which
/// has no backslash before it, or an even number of them.
fn split_string(rest: &str) -> (&str, &str) {
    rest.match_indices('"')
        .map(|(at, _)| (&rest[..at], &rest[at + 1..]))
        .find(|(text, _)| (text.len() - text.trim_end_matches('\\').len()) % 2 == 0)
        .unwrap_or((rest, ""))
}

// -- Encryption --

/// Encrypt secret bytes, returning base64-encoded blob (salt + nonce + ciphertext).
fn encrypt_secret(secret: &[u8], password: &str) -> Result<String> {
    let mut salt = [0u8; SALT_LEN];
    rand::rng().fill_bytes(&mut salt);

    let key = derive_key(password, &salt)?;
    let cipher =
        Aes256Gcm::new_from_slice(&key).map_err(|e| Error::Key(format!("cipher error: {e}")))?;

    let mut nonce_bytes = [0u8; NONCE_LEN];
    rand::rng().fill_bytes(&mut nonce_bytes);
    let nonce = Nonce::from(nonce_bytes);

    let ciphertext = cipher
        .encrypt(&nonce, secret)
        .map_err(|e| Error::Key(format!("encryption failed: {e}")))?;

    let mut packed = Vec::with_capacity(SALT_LEN + NONCE_LEN + ciphertext.len());
    packed.extend_from_slice(&salt);
    packed.extend_from_slice(&nonce_bytes);
    packed.extend_from_slice(&ciphertext);

    Ok(BASE64.encode(&packed))
}

/// Decrypt secret bytes from base64-encoded blob.
fn decrypt_secret(data: &str, password: &str) -> Result<Vec<u8>> {
    let packed = BASE64
        .decode(data)
        .map_err(|_| Error::Key("invalid base64".to_string()))?;

    if packed.len() < SALT_LEN + NONCE_LEN + 1 {
        return Err(Error::Key("encrypted data too short".to_string()));
    }

    let salt = &packed[..SALT_LEN];
    let nonce_bytes = &packed[SALT_LEN..SALT_LEN + NONCE_LEN];
    let ciphertext = &packed[SALT_LEN + NONCE_LEN..];

    let key = derive_key(password, salt)?;
    let cipher =
        Aes256Gcm::new_from_slice(&key).map_err(|e| Error::Key(format!("cipher error: {e}")))?;

    let nonce =
        Nonce::try_from(nonce_bytes).map_err(|_| Error::Key("invalid nonce length".to_string()))?;
    cipher
        .decrypt(&nonce, ciphertext)
        .map_err(|_| Error::Key("decryption failed (wrong password?)".to_string()))
}

/// Derive a 256-bit key from a password using Argon2id.
fn derive_key(password: &str, salt: &[u8]) -> Result<[u8; 32]> {
    let mut key = [0u8; 32];
    Argon2::default()
        .hash_password_into(password.as_bytes(), salt, &mut key)
        .map_err(|e| Error::Key(format!("key derivation failed: {e}")))?;
    Ok(key)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(unix)]
    #[test]
    fn creates_the_temporary_file_for_its_owner_alone_from_the_start() {
        use std::os::unix::fs::PermissionsExt;

        unsafe extern "C" {
            safe fn umask(mask: u32) -> u32;
        }

        let folder = std::env::temp_dir().join(format!("dnsforge-private-{}", std::process::id()));
        fs::create_dir_all(&folder).unwrap();
        let path = folder.join("keys.tmp");
        let create = || {
            let before = umask(0);
            let file = create_private(&path);
            umask(before);
            let mode = file.unwrap().metadata().unwrap().permissions().mode();
            format!("{:o}", mode & 0o777)
        };

        let new = create();
        fs::write(&path, "left by an interrupted run").unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o666)).unwrap();
        let in_place_of_another = create();
        let content = fs::read(&path).unwrap();
        fs::remove_dir_all(&folder).unwrap();

        assert_eq!(new, "600", "the mode of a new file");
        assert_eq!(in_place_of_another, "600", "the mode after a leftover");
        assert!(content.is_empty(), "the file kept what the leftover had");
    }

    #[test]
    fn reads_a_key_file_in_each_form_that_bind_takes() {
        for file in [
            "key \"example-key\" {\n\talgorithm hmac-sha256;\n\tsecret \"SECRET\";\n};\n",
            "key \"example-key\" {\r\n\talgorithm hmac-sha256;\r\n\tsecret \"SECRET\";\r\n};\r\n",
            "key example-key {\n\talgorithm hmac-sha256;\n\tsecret \"SECRET\";\n};\n",
            "key example-key { algorithm \"hmac-sha256\"; secret SECRET; };",
            "key example-key{secret SECRET;algorithm hmac-sha256;};",
            "KEY\n\"example-key\"\n{\nAlgorithm\nhmac-sha256\n;\nSECRET\n\"SECRET\"\n;\n}\n;\n",
            "# key \"a\" {\nkey \"example-key\" { # key b {\nalgorithm hmac-sha256; # c\n\
             secret \"SECRET\"; # secret d;\n};\n",
            "// key \"a\" {\nkey example-key//b\n{ // key b {\nalgorithm hmac-sha256;// c\n\
             secret \"SECRET\"// c\n; // secret d;\n};\n",
            "/* key a {\nsecret d; */ key /* b */ example-key /* { */ {\nalgorithm hmac-sha256;\n\
             /* algorithm c; \" */ secret /**/ \"SECRET\"; };",
            "key \"example-key\" { algorithm hmac-sha256; secret \" c2Vj//8g\n\tb2Yg YW4= \"; };",
            "options { key-directory \"/a\"; version \"\\\"}\"; };\nkey example-key {\n\
             algorithm hmac-sha256;\nsecret \"SECRET\";\n};\nserver 192.0.2.53 {\n\
             keys { internal-key; };\n};\nzone \"example.com\" {\nallow-transfer {\n\
             key internal-key;\n};\n};\n",
        ] {
            let file = file.replace("\"SECRET\"", "\"c2Vj//8gb2YgYW4=\"");
            let file = file.replace("secret SECRET", "secret c2Vj//8gb2YgYW4=");
            let key = parse_bind_key(&file).unwrap_or_else(|e| panic!("{file}\n{e}"));
            assert_eq!(key.tsig_name, "example-key", "{file}");
            assert_eq!(key.algorithm, "hmac-sha256", "{file}");
            assert_eq!(BASE64.encode(key.secret), "c2Vj//8gb2YgYW4=", "{file}");
        }
    }

    #[test]
    fn names_what_a_key_file_lacks() {
        for (file, lacks) in [
            ("", "key name"),
            ("key example-key;", "key name"),
            ("keys { example-key; };", "key name"),
            (
                "key { algorithm hmac-sha256; secret \"YQ==\"; };",
                "key name",
            ),
            ("key example-key { secret \"YQ==\"; };", "algorithm"),
            (
                "key example-key { algorithm; secret \"YQ==\"; };",
                "algorithm",
            ),
            ("key example-key { algorithm hmac-sha256; };", "secret"),
            (
                "key example-key { algorithm hmac-sha256; secret; };",
                "secret",
            ),
            (
                "key example-key { algorithm hmac-sha256; secret \"\"; };",
                "secret",
            ),
            (
                "key internal-key { algorithm hmac-sha256; secret \"YQ==\"; };\n\
                 key example-key { algorithm hmac-sha256; };",
                "secret",
            ),
        ] {
            let Err(error) = parse_bind_key(file) else {
                panic!("{file} was read as a key");
            };
            let expected = format!("key error: missing {lacks} in BIND key file");
            assert_eq!(error.to_string(), expected, "{file}");
        }
    }

    #[test]
    fn says_that_the_secret_of_a_key_file_is_not_base64_and_nothing_of_it() {
        for secret in [
            "!c2VjcmV0",
            "c2VjcmV0IQ",
            "c2VjcmV0IR==",
            "c2VjcmV0*IQ=",
            "a",
        ] {
            for secret in [secret.to_string(), format!("\"{secret}\"")] {
                let file =
                    format!("key example-key {{ algorithm hmac-sha256; secret {secret}; }};");
                let Err(error) = parse_bind_key(&file) else {
                    panic!("{file} was read as a key");
                };
                assert_eq!(
                    error.to_string(),
                    "key error: invalid base64 in key secret",
                    "{file}"
                );
            }
        }
    }

    #[test]
    fn encrypt_decrypt_round_trip() {
        let blob = encrypt_secret(b"some-tsig-secret", "hunter2").unwrap();
        assert_eq!(
            decrypt_secret(&blob, "hunter2").unwrap(),
            b"some-tsig-secret"
        );
        assert!(decrypt_secret(&blob, "wrong").is_err());
    }

    #[test]
    fn says_what_is_wrong_with_a_line_and_quotes_nothing_of_it() {
        const SECRET: &str = "c2VjcmV0IG9mIGFuIGV4YW1wbGU=";
        let not_base64 = SECRET.replace('=', "*");
        for (line, problem) in [
            (
                format!("example-key:hmac-sha256:plain:{SECRET}"),
                "invalid format",
            ),
            (
                format!("example-key:example-key:hmac-sha256:{SECRET}:plain"),
                "the fourth field is neither",
            ),
            (
                format!("example-key:example-key:hmac-sha256:Plain:{SECRET}"),
                "the fourth field is neither",
            ),
            (
                format!(":example-key:hmac-sha256:plain:{SECRET}"),
                "the first field, the name of the key, is empty",
            ),
            (
                format!("example-key::hmac-sha256:plain:{SECRET}"),
                "the second field, the name on the server, is empty",
            ),
            (
                format!("example-key:example-key::plain:{SECRET}"),
                "the third field, the algorithm, is empty",
            ),
            (
                "example-key:example-key:hmac-sha256:plain:".to_string(),
                "the fifth field, the secret, is empty",
            ),
            (
                format!("example-key:example-key:hmac-sha256:plain:{not_base64}"),
                "the fifth field, the secret, isn't base64",
            ),
            (
                format!("example-key:example-key:hmac-sha256:encrypted:{not_base64}"),
                "the fifth field, the secret, isn't base64",
            ),
            (
                format!("example-key:example-key:hmac-sha256:plain:{SECRET}:"),
                "the fifth field, the secret, isn't base64",
            ),
            (
                format!("example-key:example-key:hmac-sha256:encrypted:{SECRET}"),
                "the fifth field, the encrypted secret, is too short",
            ),
        ] {
            let Err(error) = parse_line(&line) else {
                panic!("{line} was read as a key");
            };
            assert!(error.starts_with(problem), "{line}: {error}");
        }
    }

    // A blob encrypted with aes-gcm 0.10, argon2 0.5 and rand 0.8, as a
    // keystore on disk may still hold.
    #[test]
    fn decrypts_legacy_blob() {
        let blob = "BrQjqaqKh7TEYH541MJ+M6PdmEt+Arj3s3+mz1nOsITL3KGxOl6LI+0jG4w6gHmGwhwQk4syJ97ZPA2RHjBEgo0=";
        let secret = decrypt_secret(blob, "correct horse battery staple").unwrap();
        assert_eq!(secret, b"old-stack-tsig-secret");
    }
}
