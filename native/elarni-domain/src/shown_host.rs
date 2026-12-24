//! A host as a question to the user names it: the host that is contacted, in full, with the
//! form the network sees beside a name in another alphabet, and a warning for a name that
//! mixes alphabets to pass for another one.

use std::net::Ipv6Addr;
use std::sync::OnceLock;

use regex::Regex;
use serde::Serialize;

/// What the apps show for one host. None of it is cut: the end of a name is what tells a
/// stranger's site from the known one.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct ShownHost {
    /// The line that names the host.
    pub text: String,
    /// The network form (xn--) of a name in another alphabet, for a second line.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub network: Option<String>,
    /// Set when the name mixes alphabets: what it looks like. `text` is then its network form,
    /// and the app warns about it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub looks_like: Option<String>,
}

/// The host and what is not usual of an http(s) URL: http, and a port other than its scheme's.
/// Never the path, the query or user information, which hold keys. None for a URL that no
/// download could use.
pub(crate) fn shown_origin(url: &str) -> Option<ShownHost> {
    let (scheme, host, port) = crate::client_input::http_origin(url)?;
    let mut shown = shown_host(&host)?;
    let secure = scheme == "https";
    let prefix = if secure { "" } else { "http://" };
    let port = match port {
        None => String::new(),
        Some(0) => return None,
        Some(port) if port == if secure { 443 } else { 80 } => String::new(),
        Some(port) => format!(":{port}"),
    };
    let ipv6 = shown.text.contains(':');
    let (open, close) = if ipv6 { ("[", "]") } else { ("", "") };
    shown.text = format!("{prefix}{open}{}{close}{port}", shown.text);
    Some(shown)
}

/// [host], a name or an IP address without brackets, or None when no name or address is
/// spelled so.
pub(crate) fn shown_host(host: &str) -> Option<ShownHost> {
    let plain = |text: String| ShownHost {
        text,
        network: None,
        looks_like: None,
    };
    if host.contains(':') {
        return ipv6(host).map(plain);
    }
    let network = if host.is_ascii() {
        host.to_ascii_lowercase()
    } else {
        // The mapping of the core's own lookup: full-width letters, other full stops.
        url::Host::parse(host).ok()?.to_string()
    };
    if !is_name(&network) {
        return None;
    }
    // The system's resolver reads 3405803783 and 0xcb.0x0.0x71.0x7 as addresses too.
    if let Ok(url::Host::Ipv4(address)) = url::Host::parse(&network) {
        return Some(plain(address.to_string()));
    }
    let unicode = if network.split('.').any(|label| label.starts_with("xn--")) {
        url::quirks::domain_to_unicode(&network)
    } else {
        String::new()
    };
    Some(if unicode.is_empty() || unicode == network {
        plain(network)
    } else if mixes_alphabets(&unicode) {
        ShownHost {
            text: network,
            network: None,
            looks_like: Some(unicode),
        }
    } else {
        ShownHost {
            text: unicode,
            network: Some(network),
            looks_like: None,
        }
    })
}

fn ipv6(host: &str) -> Option<String> {
    let (address, zone) = match host.split_once('%') {
        Some((address, zone)) => (address, Some(zone)),
        None => (host, None),
    };
    let address = address.parse::<Ipv6Addr>().ok()?;
    match zone {
        None => Some(address.to_string()),
        // An interface's name or number.
        Some(zone) => (!zone.is_empty() && zone.bytes().all(|byte| byte.is_ascii_alphanumeric()))
            .then(|| format!("{address}%{zone}")),
    }
}

/// Labels of letters, digits, hyphens and underscores, with at most one final dot, that DNS can
/// hold: a name with another sign in it is no host, whatever it is made to look like.
fn is_name(network: &str) -> bool {
    let name = network.strip_suffix('.').unwrap_or(network);
    name.len() <= 253
        && name.split('.').all(|label| {
            (1..=63).contains(&label.len())
                && label
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
        })
}

/// Whether [name] is written in more than one alphabet: within one label, or with a Latin label
/// beside one that is not. A sign that belongs to no alphabet counts as another one, since it
/// can pass for a dot or a slash. Japanese and Korean write with several scripts at once.
pub(crate) fn mixes_alphabets(name: &str) -> bool {
    static PATTERNS: OnceLock<[Regex; 3]> = OnceLock::new();
    let [latin, other, one_alphabet] = PATTERNS.get_or_init(|| {
        let letters = ["Latin", "Cyrillic", "Greek", "Armenian", "Georgian"]
            .map(|script| format!(r"[\p{{scx={script}}}&&\p{{L}}]"));
        // These write some vowels as marks and have digits of their own.
        let marked = [
            "Arabic",
            "Bengali",
            "Devanagari",
            "Ethiopic",
            "Gujarati",
            "Gurmukhi",
            "Hebrew",
            "Kannada",
            "Khmer",
            "Lao",
            "Malayalam",
            "Myanmar",
            "Oriya",
            "Sinhala",
            "Tamil",
            "Telugu",
            "Thaana",
            "Thai",
            "Tibetan",
        ]
        .map(|script| format!(r"[\p{{scx={script}}}&&[\p{{L}}\p{{M}}\p{{Nd}}]]"));
        let together = ["Hiragana}\\p{scx=Katakana", "Hangul", "Bopomofo"]
            .map(|script| format!(r"[[\p{{scx=Han}}\p{{scx={script}}}]&&\p{{L}}]"));
        let alphabets: Vec<String> = letters
            .into_iter()
            .chain(marked)
            .chain(together)
            .map(|letter| format!("(?:{letter}|[0-9_-])*"))
            .collect();
        [
            r"\p{Latin}".to_owned(),
            r"[\p{L}&&\P{Latin}]".to_owned(),
            format!("^(?:{})$", alphabets.join("|")),
        ]
        .map(|pattern| Regex::new(&pattern).expect("an alphabet pattern"))
    });
    latin.is_match(name) && other.is_match(name)
        || !name.split('.').all(|label| one_alphabet.is_match(label))
}
