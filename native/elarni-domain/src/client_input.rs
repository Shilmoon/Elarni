//! Client import normalization for the macOS GUI, which no longer links the Go core.
//!
//! Mirrors Vendor/libXray/share/client_input.go:NormalizeClientInput as built with Go 1.27
//! (net/url parsing with strict host colons and IPv6-only IP literals). Go strings are bytes,
//! so the text is handled as bytes and converted the way Go's encoding/json does at the end.
//! Vendor/libXray/share/testdata/client_input_cases.json pins both implementations to one
//! set of answers (client_input_cases_test.go and client_input_tests.rs).

use aes_gcm::{
    Aes256Gcm, Nonce,
    aead::{Aead, KeyInit},
};
use base64::Engine;
use base64::alphabet::{STANDARD as STANDARD_ALPHABET, URL_SAFE as URL_SAFE_ALPHABET};
use base64::engine::{DecodePaddingMode, GeneralPurpose, GeneralPurposeConfig};
use serde::{Deserialize, Serialize};
use thiserror::Error;

// Match Go's encoding/base64 (non-Strict): ignore nonzero unused trailing bits.
const GO_STD_BASE64: GeneralPurpose = GeneralPurpose::new(
    &STANDARD_ALPHABET,
    GeneralPurposeConfig::new()
        .with_decode_allow_trailing_bits(true)
        .with_decode_padding_mode(DecodePaddingMode::RequireCanonical),
);
const GO_URL_BASE64: GeneralPurpose = GeneralPurpose::new(
    &URL_SAFE_ALPHABET,
    GeneralPurposeConfig::new()
        .with_decode_allow_trailing_bits(true)
        .with_decode_padding_mode(DecodePaddingMode::RequireCanonical),
);
const GO_RAW_URL_BASE64: GeneralPurpose = GeneralPurpose::new(
    &URL_SAFE_ALPHABET,
    GeneralPurposeConfig::new()
        .with_encode_padding(false)
        .with_decode_allow_trailing_bits(true)
        .with_decode_padding_mode(DecodePaddingMode::RequireNone),
);

const MAX_INPUT_BYTES: usize = 4 * 1024 * 1024;
const MAX_CRYPT1_BYTES: usize = 32 * 1024;
const MAX_URL_BYTES: usize = 16 * 1024;
const MAX_NAME_CHARS: usize = 128;
// net/url's default urlmaxqueryparams.
const MAX_QUERY_PARAMS: usize = 10_000;

/// The crypt1 AES-256-GCM key of github.com/INCY-DEV/incy-link-encoder/go v1.3.0: SHA-256 of its
/// published salts and key material (keymat.go A[1024..1056], B[2048..2080]), whose own SHA-256
/// is the module's published KeyFingerprint b6bf7084…24c08c. Obfuscation, not a secret; the
/// tests decrypt the module's pinned cross-platform vector with it.
const CRYPT1_KEY: [u8; 32] = [
    0xf6, 0xd4, 0x0e, 0xa0, 0xc8, 0xa8, 0x89, 0x9d, 0x7c, 0x68, 0x2d, 0x09, 0xba, 0x0d, 0x41, 0x65,
    0xdf, 0xe2, 0xb3, 0xdd, 0x45, 0xe6, 0xbb, 0x3e, 0x25, 0xcb, 0x23, 0x3c, 0xf0, 0x0c, 0x24, 0x62,
];
const CRYPT1_PREFIX: &[u8] = b"incy://crypt1/";
const CRYPT1_IV_LEN: usize = 12;
const CRYPT1_TAG_LEN: usize = 16;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum ClientInputKind {
    Subscription,
    Link,
}

/// Normalized client import text, matching Go's ClientInput.
/// Contains in-memory import data; callers must keep it out of logs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ClientInput {
    pub text: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub share_link: Option<String>,
    pub kind: ClientInputKind,
}

#[derive(Debug, Error, PartialEq, Eq)]
#[error("invalid client import link")]
pub struct ClientInputError;

/// Unwraps documented INCY links and Happ's add link without fetching or connecting.
pub fn normalize_client_input(input: &str) -> Result<ClientInput, ClientInputError> {
    if input.len() > MAX_INPUT_BYTES {
        return Err(ClientInputError);
    }
    let windows = input.replace("\r\n", "\n");
    let mut text = trim_space(strip_bom(windows.as_bytes())).to_vec();
    let mut name: Vec<u8> = Vec::new();
    let mut share_link: Option<Vec<u8>> = None;
    let finish = |text: &[u8], name: &[u8], share_link: &Option<Vec<u8>>, kind| ClientInput {
        text: go_string(text),
        name: (!name.is_empty()).then(|| go_string(name)),
        share_link: share_link.as_deref().map(go_string),
        kind,
    };

    for _ in 0..5 {
        if let Some(decoded) = decode_base64_text(&text) {
            text = trim_space(strip_bom(decoded.as_bytes())).to_vec();
        }
        // A mixed feed may start with an unrelated provider directive. It is
        // not a wrapper around all subsequent server lines.
        if text.contains(&b'\n')
            && text.starts_with(b"incy://")
            && !text.starts_with(b"incy://import/[")
            && !text.starts_with(b"incy://import/{")
        {
            return Ok(finish(&text, &name, &share_link, ClientInputKind::Link));
        }
        if text.starts_with(CRYPT1_PREFIX) {
            if text.len() > MAX_CRYPT1_BYTES {
                return Err(ClientInputError);
            }
            let decoded = decrypt_crypt1_link(&text).ok_or(ClientInputError)?;
            let url = decoded.url.as_bytes();
            let parsed = parse_url(url).ok_or(ClientInputError)?;
            if url.len() > MAX_URL_BYTES
                || parsed.hostname().is_empty()
                || parsed.has_user
                || decoded.url.chars().any(char::is_control)
            {
                return Err(ClientInputError);
            }
            share_link = Some(text);
            if decoded.name.chars().count() <= MAX_NAME_CHARS
                && !decoded.name.chars().any(char::is_control)
            {
                name = decoded.name.into_bytes();
            }
            text = decoded.url.into_bytes();
            continue;
        }
        let wrapped = text
            .strip_prefix(b"incy://add/".as_slice())
            .or_else(|| text.strip_prefix(b"incy://import/".as_slice()))
            // Remnawave's subscription page writes happ://add/{{SUBSCRIPTION_LINK}}.
            .or_else(|| text.strip_prefix(b"happ://add/".as_slice()));
        let Some(payload) = wrapped else {
            let mut kind = ClientInputKind::Link;
            if let Some(url) = parse_url(&text) {
                let fragment = go_string(&url.fragment);
                let usable_name = !url.fragment.is_empty()
                    && fragment.chars().count() <= MAX_NAME_CHARS
                    && !fragment.chars().any(char::is_control);
                // Subscription QR links may carry a display name, which is not part of the HTTP target.
                if is_subscription_url(&url, usable_name, share_link.is_some()) {
                    if !url.fragment.is_empty() {
                        if name.is_empty() && usable_name {
                            name.clone_from(&url.fragment);
                        }
                        text = url.without_fragment();
                    }
                    if is_storable_subscription_url(&text) {
                        kind = ClientInputKind::Subscription;
                    }
                }
            }
            return Ok(finish(&text, &name, &share_link, kind));
        };

        let unwrapped = if payload.starts_with(b"?data=") {
            single_data_query(&payload[1..]).ok_or(ClientInputError)?
        } else if !contains(payload, b"://")
            && !payload.starts_with(b"{")
            && !payload.starts_with(b"[")
        {
            unescape(payload, Mode::PathSegment).ok_or(ClientInputError)?
        } else {
            payload.to_vec()
        };
        text = trim_space(&unwrapped).to_vec();
    }
    Err(ClientInputError)
}

/// Go's string for `bytes` once encoding/json writes it: each byte of an invalid UTF-8
/// sequence becomes U+FFFD, as utf8.DecodeRune reads one at a time.
fn go_string(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len());
    let mut rest = bytes;
    while !rest.is_empty() {
        match std::str::from_utf8(rest) {
            Ok(valid) => {
                out.push_str(valid);
                break;
            }
            Err(error) => {
                let (valid, after) = rest.split_at(error.valid_up_to());
                out.push_str(std::str::from_utf8(valid).unwrap_or_default());
                let invalid = error.error_len().unwrap_or(after.len());
                out.extend(std::iter::repeat_n('\u{FFFD}', invalid));
                rest = &after[invalid..];
            }
        }
    }
    out
}

fn strip_bom(bytes: &[u8]) -> &[u8] {
    bytes.strip_prefix("\u{feff}".as_bytes()).unwrap_or(bytes)
}

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    haystack
        .windows(needle.len())
        .any(|window| window == needle)
}

/// Go's strings.TrimSpace: Unicode white space at either end; an invalid byte stops it.
fn trim_space(mut bytes: &[u8]) -> &[u8] {
    while let Some(c) = first_char(bytes)
        && c.is_whitespace()
    {
        bytes = &bytes[c.len_utf8()..];
    }
    while let Some(c) = last_char(bytes)
        && c.is_whitespace()
    {
        bytes = &bytes[..bytes.len() - c.len_utf8()];
    }
    bytes
}

fn first_char(bytes: &[u8]) -> Option<char> {
    let head = &bytes[..bytes.len().min(4)];
    let valid = match std::str::from_utf8(head) {
        Ok(valid) => valid,
        Err(error) => std::str::from_utf8(&head[..error.valid_up_to()]).ok()?,
    };
    valid.chars().next()
}

fn last_char(bytes: &[u8]) -> Option<char> {
    (1..=bytes.len().min(4)).find_map(|width| {
        let mut chars = std::str::from_utf8(&bytes[bytes.len() - width..])
            .ok()?
            .chars();
        let c = chars.next()?;
        chars.next().is_none().then_some(c)
    })
}

/// Vendor/libXray/share/parse_share.go:decodeBase64Text plus utf8.ValidString.
fn decode_base64_text(text: &[u8]) -> Option<String> {
    let trimmed = std::str::from_utf8(trim_space(text)).ok()?;
    if trimmed.is_empty() {
        return None;
    }
    // Go's encoding/base64 skips '\r' and '\n' in StdEncoding and URLEncoding.
    let stripped: String = trimmed
        .chars()
        .filter(|&c| c != '\r' && c != '\n')
        .collect();
    if let Ok(bytes) = GO_STD_BASE64.decode(&stripped) {
        return String::from_utf8(bytes).ok();
    }
    if let Ok(bytes) = GO_URL_BASE64.decode(&stripped) {
        return String::from_utf8(bytes).ok();
    }
    let mut normalized = stripped.replace('-', "+").replace('_', "/");
    let rem = normalized.len() % 4;
    if rem != 0 {
        normalized.push_str(&"=".repeat(4 - rem));
    }
    let bytes = GO_STD_BASE64.decode(&normalized).ok()?;
    String::from_utf8(bytes).ok()
}

struct DecryptedCrypt1 {
    url: String,
    name: String,
}

/// incylink.DecryptLink.
fn decrypt_crypt1_link(link: &[u8]) -> Option<DecryptedCrypt1> {
    let rest = link.strip_prefix(CRYPT1_PREFIX)?;
    let end = rest.iter().rposition(|&b| b != b'/').map_or(0, |i| i + 1);
    let payload = &rest[..end];
    if payload.is_empty() {
        return None;
    }
    // Go's base64.RawURLEncoding skips '\r' and '\n'.
    let cleaned: Vec<u8> = payload
        .iter()
        .copied()
        .filter(|&b| b != b'\r' && b != b'\n')
        .collect();
    let wire = GO_RAW_URL_BASE64.decode(&cleaned).ok()?;
    if wire.len() < CRYPT1_IV_LEN + CRYPT1_TAG_LEN + 1 {
        return None;
    }
    let cipher = Aes256Gcm::new_from_slice(&CRYPT1_KEY).ok()?;
    let nonce = Nonce::try_from(&wire[..CRYPT1_IV_LEN]).ok()?;
    let plaintext = cipher.decrypt(&nonce, &wire[CRYPT1_IV_LEN..]).ok()?;

    // Go's encoding/json matches the two crypt1 field names case-insensitively.
    #[derive(Deserialize)]
    struct Payload {
        #[serde(
            default,
            alias = "URL",
            alias = "URl",
            alias = "UrL",
            alias = "Url",
            alias = "uRL",
            alias = "uRl",
            alias = "urL"
        )]
        url: Option<String>,
        #[serde(default, alias = "N")]
        n: Option<String>,
    }
    let parsed: Payload = serde_json::from_slice(&plaintext).ok()?;
    let url = parsed.url.filter(|value| !value.is_empty())?;
    Some(DecryptedCrypt1 {
        url,
        name: parsed.n.unwrap_or_default(),
    })
}

/// What net/url.Parse gives for an http or https URL with an authority; anything else
/// (an error, another scheme, an opaque or host-less URL) is None, which every caller
/// treats as Go treats a URL that is not a subscription's.
struct Url {
    scheme: Vec<u8>,
    has_user: bool,
    /// u.Host: unescaped, with an IP literal's brackets and the port.
    host: Vec<u8>,
    path: Vec<u8>,
    raw_path: Vec<u8>,
    raw_query: Option<Vec<u8>>,
    fragment: Vec<u8>,
}

/// The scheme, the host without brackets and the port of an http(s) URL without user information,
/// each read as Go reads it. None too when its port is no number up to 65535.
pub(crate) fn http_origin(input: &str) -> Option<(String, String, Option<u16>)> {
    let url = parse_url(input.as_bytes()).filter(|url| !url.has_user)?;
    let hostname = url.hostname();
    let bracketed = if url.host.starts_with(b"[") { 2 } else { 0 };
    let port = match &url.host[hostname.len() + bracketed..] {
        b"" | b":" => None,
        port => Some(std::str::from_utf8(&port[1..]).ok()?.parse().ok()?),
    };
    let text = |bytes: &[u8]| String::from_utf8(bytes.to_vec()).ok();
    Some((text(&url.scheme)?, text(hostname)?, port))
}

/// Check the original HTTP authority before URL normalization can discard an empty user
/// or infer a missing host from the path.
pub(crate) fn has_http_host_without_user(input: &str) -> bool {
    parse_url(input.as_bytes()).is_some_and(|url| !url.has_user && !url.host.is_empty())
}

fn parse_url(input: &[u8]) -> Option<Url> {
    // url.Parse cuts the fragment off before it looks for control characters.
    let (before, raw_fragment) = match input.iter().position(|&b| b == b'#') {
        Some(index) => (&input[..index], Some(&input[index + 1..])),
        None => (input, None),
    };
    if before.iter().any(|&b| b < 0x20 || b == 0x7f) {
        return None;
    }
    let (scheme, rest) = scheme(before)?;
    if scheme != b"http" && scheme != b"https" {
        return None;
    }
    let question_marks = rest.iter().filter(|&&b| b == b'?').count();
    let (rest, raw_query) = if rest.ends_with(b"?") && question_marks == 1 {
        (&rest[..rest.len() - 1], Some(Vec::new()))
    } else {
        match rest.iter().position(|&b| b == b'?') {
            Some(index) => (&rest[..index], Some(rest[index + 1..].to_vec())),
            None => (rest, None),
        }
    };
    let authority_and_path = rest.strip_prefix(b"//".as_slice())?;
    let (authority, raw_path) = match authority_and_path.iter().position(|&b| b == b'/') {
        Some(index) => authority_and_path.split_at(index),
        None => (authority_and_path, b"".as_slice()),
    };
    let (has_user, host) = parse_authority(&scheme, authority)?;
    let path = unescape(raw_path, Mode::Path)?;
    let raw_path = if escape(&path, Mode::Path) == raw_path {
        Vec::new()
    } else {
        raw_path.to_vec()
    };
    let fragment = match raw_fragment {
        Some(raw) => unescape(raw, Mode::Fragment)?,
        None => Vec::new(),
    };
    Some(Url {
        scheme,
        has_user,
        host,
        path,
        raw_path,
        raw_query,
        fragment,
    })
}

/// getScheme, lowercased; None when the URL has none.
fn scheme(raw: &[u8]) -> Option<(Vec<u8>, &[u8])> {
    for (index, &b) in raw.iter().enumerate() {
        match b {
            b'a'..=b'z' | b'A'..=b'Z' => {}
            b'0'..=b'9' | b'+' | b'-' | b'.' if index > 0 => {}
            b':' if index > 0 => {
                return Some((raw[..index].to_ascii_lowercase(), &raw[index + 1..]));
            }
            _ => return None,
        }
    }
    None
}

fn parse_authority(scheme: &[u8], authority: &[u8]) -> Option<(bool, Vec<u8>)> {
    let at = authority.iter().rposition(|&b| b == b'@');
    let host = parse_host(
        scheme,
        at.map_or(authority, |index| &authority[index + 1..]),
    )?;
    let Some(at) = at else {
        return Some((false, host));
    };
    let userinfo = &authority[..at];
    let valid = userinfo.iter().all(|&b| {
        b.is_ascii_alphanumeric()
            || matches!(
                b,
                b'-' | b'.'
                    | b'_'
                    | b':'
                    | b'~'
                    | b'!'
                    | b'$'
                    | b'&'
                    | b'\''
                    | b'('
                    | b')'
                    | b'*'
                    | b'+'
                    | b','
                    | b';'
                    | b'='
                    | b'%'
                    | b'@'
            )
    });
    if !valid {
        return None;
    }
    for part in userinfo.splitn(2, |&b| b == b':') {
        unescape(part, Mode::UserPassword)?;
    }
    Some((true, host))
}

/// parseHost of Go 1.27: an IP literal must be an IPv6 address, and an http(s) host has
/// at most one colon.
fn parse_host(scheme: &[u8], host: &[u8]) -> Option<Vec<u8>> {
    match host.iter().rposition(|&b| b == b'[') {
        Some(0) => {
            let close = host.iter().rposition(|&b| b == b']')?;
            let colon_port = &host[close + 1..];
            if !valid_optional_port(colon_port) {
                return None;
            }
            // RFC 6874: %25 starts the zone, which may escape what the address may not.
            let hostname = &host[1..close];
            let unescaped = match find(hostname, b"%25") {
                Some(zone) => {
                    let mut address = unescape(&hostname[..zone], Mode::Host)?;
                    address.extend(unescape(&hostname[zone..], Mode::Zone)?);
                    address
                }
                None => unescape(hostname, Mode::Host)?,
            };
            if !is_ipv6_literal(&unescaped) {
                return None;
            }
            let mut out = Vec::with_capacity(unescaped.len() + colon_port.len() + 2);
            out.push(b'[');
            out.extend(unescaped);
            out.push(b']');
            out.extend(colon_port);
            Some(out)
        }
        Some(_) => None,
        None => {
            if let Some(first) = host.iter().position(|&b| b == b':') {
                let last = host.iter().rposition(|&b| b == b':').unwrap_or(first);
                // Go keeps urlstrictcolons on for http and https.
                let colon = if scheme == b"http" || scheme == b"https" {
                    first
                } else {
                    last
                };
                if !valid_optional_port(&host[colon..]) {
                    return None;
                }
            }
            unescape(host, Mode::Host)
        }
    }
}

/// netip.ParseAddr succeeds and the address is not IPv4 (an IPv4-mapped one is fine).
fn is_ipv6_literal(literal: &[u8]) -> bool {
    match literal.iter().find(|&&b| matches!(b, b'.' | b':' | b'%')) {
        Some(b':') => {}
        _ => return false,
    }
    let (address, zone) = match literal.iter().position(|&b| b == b'%') {
        Some(index) => (&literal[..index], Some(&literal[index + 1..])),
        None => (literal, None),
    };
    zone.is_none_or(|zone| !zone.is_empty())
        && std::str::from_utf8(address).is_ok_and(|text| text.parse::<std::net::Ipv6Addr>().is_ok())
}

fn find(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}

fn valid_optional_port(port: &[u8]) -> bool {
    match port.split_first() {
        None => true,
        Some((b':', digits)) => digits.iter().all(u8::is_ascii_digit),
        Some(_) => false,
    }
}

impl Url {
    /// u.Hostname().
    fn hostname(&self) -> &[u8] {
        let mut host = self.host.as_slice();
        if let Some(colon) = host.iter().rposition(|&b| b == b':')
            && valid_optional_port(&host[colon..])
        {
            host = &host[..colon];
        }
        host.strip_prefix(b"[".as_slice())
            .and_then(|inner| inner.strip_suffix(b"]".as_slice()))
            .unwrap_or(host)
    }

    /// u.String() once the fragment is cleared, for a URL without user information.
    fn without_fragment(&self) -> Vec<u8> {
        let mut out = self.scheme.clone();
        out.extend(b"://");
        out.extend(escape(&self.host, Mode::Host));
        // EscapedPath: the path as written when it is a valid encoding of the path.
        if !self.raw_path.is_empty()
            && valid_encoded_path(&self.raw_path)
            && unescape(&self.raw_path, Mode::Path).as_deref() == Some(self.path.as_slice())
        {
            out.extend(&self.raw_path);
        } else {
            out.extend(escape(&self.path, Mode::Path));
        }
        if let Some(query) = &self.raw_query {
            out.push(b'?');
            out.extend(query);
        }
        out
    }
}

fn is_subscription_url(url: &Url, named: bool, crypt1: bool) -> bool {
    let hostname = url.hostname();
    if url.has_user
        || hostname.is_empty()
        || ((hostname.eq_ignore_ascii_case(b"t.me")
            || hostname.eq_ignore_ascii_case(b"telegram.me"))
            && url.path == b"/proxy")
    {
        return false;
    }
    if crypt1 {
        return true;
    }
    !url.path.is_empty() && (url.path != b"/" || (named && url.scheme == b"https"))
}

fn is_storable_subscription_url(text: &[u8]) -> bool {
    text.len() <= MAX_URL_BYTES
        && !text.contains(&b'#')
        && !go_string(text)
            .chars()
            .any(|r| r <= ' ' || r == '\u{007f}' || r.is_control() || r.is_whitespace())
}

/// url.ParseQuery giving exactly one key, "data", with one value.
fn single_data_query(query: &[u8]) -> Option<Vec<u8>> {
    if query.iter().filter(|&&b| b == b'&').count() + 1 > MAX_QUERY_PARAMS {
        return None;
    }
    let mut found = None;
    for part in query.split(|&b| b == b'&') {
        if part.contains(&b';') {
            return None;
        }
        if part.is_empty() {
            continue;
        }
        let (key, value) = match part.iter().position(|&b| b == b'=') {
            Some(index) => (&part[..index], &part[index + 1..]),
            None => (part, b"".as_slice()),
        };
        let key = unescape(key, Mode::QueryComponent)?;
        let value = unescape(value, Mode::QueryComponent)?;
        if key != b"data" || found.is_some() {
            return None;
        }
        found = Some(value);
    }
    found
}

/// net/url's encoding modes.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Mode {
    Path,
    PathSegment,
    Host,
    Zone,
    UserPassword,
    QueryComponent,
    Fragment,
}

/// net/url's shouldEscape.
fn should_escape(c: u8, mode: Mode) -> bool {
    if c.is_ascii_alphanumeric() {
        return false;
    }
    if matches!(mode, Mode::Host | Mode::Zone)
        && matches!(
            c,
            b'!' | b'$'
                | b'&'
                | b'\''
                | b'('
                | b')'
                | b'*'
                | b'+'
                | b','
                | b';'
                | b'='
                | b':'
                | b'['
                | b']'
                | b'<'
                | b'>'
                | b'"'
        )
    {
        return false;
    }
    match c {
        b'-' | b'_' | b'.' | b'~' => return false,
        b'$' | b'&' | b'+' | b',' | b'/' | b':' | b';' | b'=' | b'?' | b'@' => match mode {
            Mode::Path => return c == b'?',
            Mode::PathSegment => return matches!(c, b'/' | b';' | b',' | b'?'),
            Mode::UserPassword => return matches!(c, b'@' | b'/' | b'?' | b':'),
            Mode::QueryComponent => return true,
            Mode::Fragment => return false,
            Mode::Host | Mode::Zone => {}
        },
        _ => {}
    }
    !(mode == Mode::Fragment && matches!(c, b'!' | b'(' | b')' | b'*'))
}

fn hex(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// net/url's unescape: a host may escape only non-ASCII bytes (and a zone's %25), and
/// may not hold an ASCII byte it would have to escape.
fn unescape(input: &[u8], mode: Mode) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(input.len());
    let mut index = 0;
    while index < input.len() {
        match input[index] {
            b'%' => {
                let high = hex(*input.get(index + 1)?)?;
                let low = hex(*input.get(index + 2)?)?;
                let value = (high << 4) | low;
                let percent = high == 2 && low == 5;
                if mode == Mode::Host && high < 8 && !percent {
                    return None;
                }
                if mode == Mode::Zone
                    && !percent
                    && value != b' '
                    && should_escape(value, Mode::Host)
                {
                    return None;
                }
                out.push(value);
                index += 3;
            }
            b'+' => {
                out.push(if mode == Mode::QueryComponent {
                    b' '
                } else {
                    b'+'
                });
                index += 1;
            }
            b => {
                if matches!(mode, Mode::Host | Mode::Zone) && b < 0x80 && should_escape(b, mode) {
                    return None;
                }
                out.push(b);
                index += 1;
            }
        }
    }
    Some(out)
}

fn escape(input: &[u8], mode: Mode) -> Vec<u8> {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = Vec::with_capacity(input.len());
    for &b in input {
        if should_escape(b, mode) {
            out.extend([b'%', HEX[usize::from(b >> 4)], HEX[usize::from(b & 15)]]);
        } else {
            out.push(b);
        }
    }
    out
}

/// validEncoded(s, encodePath).
fn valid_encoded_path(raw: &[u8]) -> bool {
    raw.iter().all(|&b| {
        matches!(
            b,
            b'!' | b'$'
                | b'&'
                | b'\''
                | b'('
                | b')'
                | b'*'
                | b'+'
                | b','
                | b';'
                | b'='
                | b':'
                | b'@'
                | b'['
                | b']'
                | b'%'
        ) || !should_escape(b, Mode::Path)
    })
}
