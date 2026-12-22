//! The text of a DNS name: how a script writes one, and how dnsforge shows
//! it.
//!
//! Both are the form of a zone file (RFC 1035, section 5.1): `.` separates
//! the labels, `\` and three decimal digits is the byte of that value, and `\`
//! and another character is that character. What [`show`] gives is read back
//! as the same name, byte for byte.

use hickory_proto::rr::Name;

/// The most bytes that a label has (RFC 1035, section 2.3.4).
const MAX_LABEL: usize = 63;

/// Parses the name of a record or of a keep rule in the zone `zone`: `@` alone
/// is the zone, and a name without a dot at its end is relative to it.
///
/// The error is a message that has the name as it was written.
pub fn parse_in_zone(text: &str, zone: &Name) -> Result<Name, String> {
    check_ascii(text)?;
    if text == "@" {
        return Ok(zone.clone());
    }
    parse(text, Some(zone)).map_err(|problem| invalid(text, &problem))
}

/// Parses a name that is absolute with or without a dot at its end: the name
/// of a zone, or one that a record points to.
///
/// It refuses `@` alone, which stands for the zone in the name of a record,
/// and is a name of one label here. The error is a message that has the name
/// as it was written.
pub fn parse_absolute(text: &str) -> Result<Name, String> {
    check_ascii(text)?;
    let name = match text {
        "@" => Err("'@' is the zone only as the name of a record; write this name in full".into()),
        _ => parse(text, None),
    };
    name.map_err(|problem| invalid(text, &problem))
}

/// Refuses a name that isn't in ASCII: the DNS has an internationalized label
/// in its punycode form, and so do the names of a zone transfer.
pub fn check_ascii(text: &str) -> Result<(), String> {
    if text.is_ascii() {
        return Ok(());
    }
    Err(invalid(
        text,
        "write a label that isn't ASCII in its punycode form, such as xn--bcher-kva for bücher",
    ))
}

/// Shows a name as a script can write it: a dot inside a label as `\.`, a
/// backslash as `\\`, a byte that isn't a printable ASCII character as `\` and
/// three digits, and any other byte as itself.
pub fn show(name: &Name) -> String {
    let mut text = String::new();
    for label in name {
        for &byte in label {
            match byte {
                b'.' | b'\\' => {
                    text.push('\\');
                    text.push(byte.into());
                }
                b'!'..=b'~' => text.push(byte.into()),
                _ => text.push_str(&format!("\\{byte:03}")),
            }
        }
        text.push('.');
    }
    if text.is_empty() {
        text.push('.');
    }
    text
}

/// The message for the name `text`, with its control characters as a string of
/// a script has them.
fn invalid(text: &str, problem: &str) -> String {
    let mut written = String::new();
    for c in text.chars() {
        if c.is_control() {
            written.extend(c.escape_default());
        } else {
            written.push(c);
        }
    }
    format!("invalid DNS name '{written}': {problem}")
}

/// Parses `text`, which is relative to `origin`, if there is one, unless it
/// ends with a dot. The error says what is wrong.
fn parse(text: &str, origin: Option<&Name>) -> Result<Name, String> {
    let (mut labels, absolute) = split(text, origin.is_some())?;
    if let Some(label) = labels.iter().find(|label| label.len() > MAX_LABEL) {
        return Err(format!(
            "a label has {} bytes; use {MAX_LABEL} at most",
            label.len()
        ));
    }
    let relative = !absolute && origin.is_some();
    if let Some(origin) = origin
        && relative
    {
        labels.extend(origin.iter().map(<[u8]>::to_vec));
    }

    // Each label has a byte for its length, and the root ends the name.
    let length = labels.iter().map(|label| label.len() + 1).sum::<usize>() + 1;
    if length > Name::MAX_LENGTH {
        let whole = if relative { "with its zone, " } else { "" };
        return Err(format!(
            "{whole}it has {length} bytes in the DNS; use {} at most",
            Name::MAX_LENGTH
        ));
    }
    Name::from_labels(labels).map_err(|e| e.to_string())
}

/// Splits `text` into the bytes of its labels, and says whether it ends with a
/// dot that separates labels.
fn split(text: &str, in_zone: bool) -> Result<(Vec<Vec<u8>>, bool), String> {
    match text {
        "" if in_zone => return Err("it is empty; '@' is the zone itself".into()),
        "" => return Err("it is empty; '.' is the root".into()),
        "." => return Ok((Vec::new(), true)),
        _ => {}
    }

    let mut labels = Vec::new();
    let mut label = Vec::new();
    let mut rest = text.as_bytes();
    while let [byte, after @ ..] = rest {
        rest = after;
        match byte {
            b'.' if label.is_empty() => {
                return Err(
                    "a label is empty, as with two dots in a row or a dot at the start".into(),
                );
            }
            b'.' => labels.push(std::mem::take(&mut label)),
            b'\\' => {
                let (escaped, after) = unescape(rest)?;
                label.push(escaped);
                rest = after;
            }
            _ => label.push(printable(*byte)?),
        }
    }
    let absolute = label.is_empty();
    if !absolute {
        labels.push(label);
    }
    Ok((labels, absolute))
}

/// The byte that the escape after a `\` stands for, and what follows it.
fn unescape(rest: &[u8]) -> Result<(u8, &[u8]), String> {
    let digits = rest
        .iter()
        .take(3)
        .take_while(|b| b.is_ascii_digit())
        .count();
    match (digits, rest) {
        (0, [byte, after @ ..]) => return Ok((printable(*byte)?, after)),
        (3, _) => {
            let value = rest[..3]
                .iter()
                .fold(0, |value, digit| value * 10 + u32::from(digit - b'0'));
            if let Ok(byte) = u8::try_from(value) {
                return Ok((byte, &rest[3..]));
            }
        }
        _ => {}
    }
    Err(format!(
        "'\\{}' stands for no byte; after '\\' come three digits, from 000 to 255, or the \
         character itself, as in '\\\\' for a backslash",
        String::from_utf8_lossy(&rest[..digits])
    ))
}

/// `byte`, if it is a printable ASCII character other than a space.
fn printable(byte: u8) -> Result<u8, String> {
    if byte.is_ascii_graphic() {
        return Ok(byte);
    }
    let what = match byte {
        b' ' => "space",
        _ => "control character",
    };
    Err(format!(
        "a {what} is written as its number, \\{byte:03}, which is \"\\\\{byte:03}\" in a string"
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The labels of `name` with their case, which a comparison of two `Name`
    /// doesn't see.
    fn labels(name: &Name) -> Vec<&[u8]> {
        assert!(name.is_fqdn(), "{name:?} isn't absolute");
        name.iter().collect()
    }

    fn zone() -> Name {
        parse_absolute("Example.com").unwrap()
    }

    #[test]
    fn parses_each_label_as_its_bytes() {
        let long = "x".repeat(63);
        for (text, expected) in [
            ("www", &[&b"www"[..]][..]),
            ("WWW.Lab", &[b"WWW", b"Lab"]),
            ("0/25", &[b"0/25"]),
            ("_dmarc", &[b"_dmarc"]),
            ("*.apps", &[b"*", b"apps"]),
            ("a*", &[b"a*"]),
            ("-a", &[b"-a"]),
            ("a+b", &[b"a+b"]),
            ("a@b", &[b"a@b"]),
            ("\\@", &[b"@"]),
            ("\"'!~;()$", &[b"\"'!~;()$"]),
            ("first\\.last", &[b"first.last"]),
            ("a\\\\b", &[b"a\\b"]),
            ("a\\032b", &[b"a b"]),
            ("\\000\\255\\0650", &[b"\x00\xffA0"]),
            ("\\w\\*", &[b"w*"]),
            ("a\\.", &[b"a."]),
            ("\\046", &[b"."]),
            (&long, &[long.as_bytes()]),
        ] {
            let mut relative = expected.to_vec();
            relative.extend([&b"Example"[..], b"com"]);
            let name = parse_in_zone(text, &zone()).unwrap();
            assert_eq!(labels(&name), relative, "{text} in a zone");

            let name = parse_in_zone(&format!("{text}."), &zone()).unwrap();
            assert_eq!(labels(&name), expected, "{text}. in a zone");
            for text in [text.to_string(), format!("{text}.")] {
                let name = parse_absolute(&text).unwrap();
                assert_eq!(labels(&name), expected, "{text}");
            }
        }
    }

    #[test]
    fn parses_the_zone_itself_and_the_root() {
        assert_eq!(
            labels(&parse_in_zone("@", &zone()).unwrap()),
            [&b"Example"[..], b"com"]
        );
        assert!(parse_in_zone(".", &zone()).unwrap().is_root());
        assert!(parse_absolute(".").unwrap().is_root());
        let root = Name::root();
        assert_eq!(labels(&parse_in_zone("www", &root).unwrap()), [b"www"]);
    }

    #[test]
    fn refuses_what_is_no_name_and_says_why() {
        let long = "x".repeat(64);
        let escape = "stands for no byte; after '\\' come three digits, from 000 to 255, or the \
                      character itself, as in '\\\\' for a backslash";
        let empty = "a label is empty, as with two dots in a row or a dot at the start";
        for (text, written, problem) in [
            ("a..b", "a..b", empty),
            ("a..", "a..", empty),
            (".a", ".a", empty),
            ("..", "..", empty),
            (&long, &*long, "a label has 64 bytes; use 63 at most"),
            (
                "a b",
                "a b",
                "a space is written as its number, \\032, which is \"\\\\032\" in a string",
            ),
            (
                "a\\ b",
                "a\\ b",
                "a space is written as its number, \\032, which is \"\\\\032\" in a string",
            ),
            (
                "a\nb",
                "a\\nb",
                "a control character is written as its number, \\010, which is \"\\\\010\" in a \
                 string",
            ),
            (
                "a\x7f",
                "a\\u{7f}",
                "a control character is written as its number, \\127, which is \"\\\\127\" in a \
                 string",
            ),
            ("a\\", "a\\", &format!("'\\' {escape}")),
            ("a\\1", "a\\1", &format!("'\\1' {escape}")),
            ("a\\12b", "a\\12b", &format!("'\\12' {escape}")),
            ("a\\256", "a\\256", &format!("'\\256' {escape}")),
            ("a\\999b", "a\\999b", &format!("'\\999' {escape}")),
        ] {
            let expected = format!("invalid DNS name '{written}': {problem}");
            assert_eq!(parse_absolute(text).unwrap_err(), expected);
            assert_eq!(parse_in_zone(text, &zone()).unwrap_err(), expected);
        }
        for text in ["bücher", "a.\\ü"] {
            let expected = format!(
                "invalid DNS name '{text}': write a label that isn't ASCII in its punycode \
                 form, such as xn--bcher-kva for bücher"
            );
            assert_eq!(parse_absolute(text).unwrap_err(), expected);
            assert_eq!(parse_in_zone(text, &zone()).unwrap_err(), expected);
        }
        assert_eq!(
            parse_in_zone("", &zone()).unwrap_err(),
            "invalid DNS name '': it is empty; '@' is the zone itself"
        );
        assert_eq!(
            parse_absolute("").unwrap_err(),
            "invalid DNS name '': it is empty; '.' is the root"
        );
        assert_eq!(
            parse_absolute("@").unwrap_err(),
            "invalid DNS name '@': '@' is the zone only as the name of a record; write this name \
             in full"
        );
    }

    #[test]
    fn counts_the_bytes_of_a_whole_name() {
        // Three labels of 63 bytes and one of 61 are 255 bytes on the wire.
        let label = "x".repeat(63);
        let longest = format!("{label}.{label}.{label}.{}", "x".repeat(61));
        assert_eq!(parse_absolute(&longest).unwrap().iter().count(), 4);
        assert_eq!(
            parse_absolute(&format!("{longest}x")).unwrap_err(),
            format!("invalid DNS name '{longest}x': it has 256 bytes in the DNS; use 255 at most")
        );

        // `example.com.` takes 12 of them after the first label.
        let longest = format!("{label}.{label}.{label}.{}", "x".repeat(49));
        assert!(parse_in_zone(&longest, &zone()).is_ok());
        assert_eq!(
            parse_in_zone(&format!("{longest}x"), &zone()).unwrap_err(),
            format!(
                "invalid DNS name '{longest}x': with its zone, it has 256 bytes in the DNS; use \
                 255 at most"
            )
        );
        // An escape is one byte, however it is written.
        let escaped = "\\120".repeat(63);
        assert_eq!(
            labels(&parse_absolute(&escaped).unwrap()),
            [label.as_bytes()]
        );
    }

    #[test]
    fn shows_a_name_as_a_script_can_write_it() {
        for (label, shown) in [
            (&b"0/25"[..], "0/25."),
            (b"WWW", "WWW."),
            (b"xn--bcher-kva", "xn--bcher-kva."),
            (b"first.last", "first\\.last."),
            (b"a\\b", "a\\\\b."),
            (b"a b", "a\\032b."),
            (b"\x00\x09\x7f\xff", "\\000\\009\\127\\255."),
            (b"@", "@."),
            (b"*a\"$;", "*a\"$;."),
        ] {
            assert_eq!(show(&Name::from_labels([label]).unwrap()), shown);
        }
        assert_eq!(show(&zone()), "Example.com.");
        assert_eq!(show(&Name::root()), ".");
    }

    #[test]
    fn reads_back_every_byte_that_it_shows() {
        for byte in 0..=u8::MAX {
            for label in [vec![byte], vec![byte, b'1', byte], vec![b'a', byte, b'2']] {
                let name = Name::from_labels([&label[..], b"example"]).unwrap();
                let shown = show(&name);
                assert!(shown.bytes().all(|b| b.is_ascii_graphic()), "{shown}");
                let expected = [&label[..], b"example"];
                let absolute = parse_absolute(&shown).unwrap();
                assert_eq!(labels(&absolute), expected, "{shown}");
                let in_zone = parse_in_zone(&shown, &zone()).unwrap();
                assert_eq!(labels(&in_zone), expected, "{shown}");
            }
        }
    }
}
