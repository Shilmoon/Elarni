//! The names of fixed addresses (`DnsHosts`) and of the System DNS list: an exact name
//! ("db.internal.lan") or a leading wildcard ("*.internal.lan") that covers one or more whole
//! labels in front of its suffix, at any depth, but not the suffix itself. The editors, the
//! compiler, the explanations and the core (Xray's app/dns/elarni_names.go) read them alike:
//! DNS labels ignore case, one final dot is dropped and a non-ASCII name is written in punycode.
//!
//! Profile keys with a rule prefix ("domain:", "full:", "regexp:", "geosite:") keep their own
//! (Xray's) meaning and are not read here.

use std::net::IpAddr;

/// A canonical name: lower-case ASCII, punycode, without a final dot.
#[derive(Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub enum DnsName {
    Exact(String),
    /// The suffix after "*.".
    Wildcard(String),
}

impl DnsName {
    /// How the compiled config writes it: "db.internal.lan" or "*.internal.lan".
    pub fn key(&self) -> String {
        match self {
            Self::Exact(name) => name.clone(),
            Self::Wildcard(suffix) => format!("*.{suffix}"),
        }
    }

    /// Whether it covers [name], a canonical query name ([canonical_query_name]).
    pub fn matches(&self, name: &str) -> bool {
        match self {
            Self::Exact(exact) => exact == name,
            Self::Wildcard(suffix) => name
                .strip_suffix(suffix.as_str())
                .and_then(|head| head.strip_suffix('.'))
                .is_some_and(|head| !head.is_empty()),
        }
    }

    /// How specific a match is: an exact name before any wildcard, then the longer suffix.
    fn rank(&self) -> (bool, usize) {
        match self {
            Self::Exact(name) => (true, name.len()),
            Self::Wildcard(suffix) => (false, suffix.len()),
        }
    }
}

/// Whether a `DnsHosts` key is written with a rule prefix, so Xray's rule syntax reads it.
pub fn has_rule_prefix(key: &str) -> bool {
    key.contains(':')
}

/// The name [text] writes, or None when it is no valid exact or wildcard name: empty, an IP
/// address, a bare or partial star ("*", "a*.b", "a.*.b"), an empty label, a rule prefix.
pub fn parse_dns_name(text: &str) -> Option<DnsName> {
    let text = text.trim();
    let text = text.strip_suffix('.').unwrap_or(text);
    let (wildcard, rest) = match text.strip_prefix("*.") {
        Some(rest) => (true, rest),
        None => (false, text),
    };
    if rest.contains('*') {
        return None;
    }
    let name = canonical_name(rest)?;
    Some(if wildcard {
        DnsName::Wildcard(name)
    } else {
        DnsName::Exact(name)
    })
}

/// A queried name as the names above are matched against it, or None when it is no name.
pub fn canonical_query_name(text: &str) -> Option<String> {
    let text = text.trim();
    canonical_name(text.strip_suffix('.').unwrap_or(text))
}

fn canonical_name(text: &str) -> Option<String> {
    if text.is_empty()
        || text.len() > 253 * 4
        || text.chars().any(|c| c.is_whitespace() || c.is_control())
        || text.contains(':')
        || text.contains('/')
        || text.parse::<IpAddr>().is_ok()
    {
        return None;
    }
    let ascii = if text.is_ascii() {
        text.to_ascii_lowercase()
    } else {
        match url::Host::parse(text).ok()? {
            url::Host::Domain(domain) => domain,
            _ => return None,
        }
    };
    if ascii.len() > 253
        || ascii.parse::<IpAddr>().is_ok()
        || ascii.split('.').any(|label| {
            label.is_empty()
                || label.len() > 63
                || label.starts_with('-')
                || label.ends_with('-')
                || !label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        })
    {
        return None;
    }
    // Four dotted numbers are an address to every resolver, even when Rust's parser refuses them.
    if ascii
        .split('.')
        .all(|label| label.bytes().all(|b| b.is_ascii_digit()))
    {
        return None;
    }
    Some(ascii)
}

/// The entry of [entries] that answers [name] (canonical): the exact name, else the wildcard
/// with the longest suffix. Never more than one: competing answers are not merged.
pub fn winning<'a, T>(
    entries: impl IntoIterator<Item = (&'a DnsName, T)>,
    name: &str,
) -> Option<(&'a DnsName, T)> {
    entries
        .into_iter()
        .filter(|(entry, _)| entry.matches(name))
        .max_by_key(|(entry, _)| entry.rank())
}
