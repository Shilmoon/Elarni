use std::sync::OnceLock;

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

// Published @incy/link-encoder crypt1 obfuscation constants (matching Vendor/libXray's
// github.com/INCY-DEV/incy-link-encoder/go v1.3.0; obfuscation, not secret material).
const SALT_P1: &[u8] = b"incy";
const SALT_P2: &[u8] = b"deep";
const SALT_P3: &[u8] = b"crypt1";
const SALT_P4: &[u8] = b"v2026.06";
const KEYMAT_A: [u8; 32] = [
    0xee, 0x87, 0x6a, 0x06, 0x3a, 0xf7, 0x04, 0xd7, 0xb4, 0x09, 0xf1, 0x91, 0x0d, 0x97, 0x31, 0xcc,
    0x14, 0x19, 0x08, 0x1e, 0xc0, 0x89, 0x93, 0xa0, 0x12, 0x70, 0x55, 0x68, 0x73, 0xe1, 0xef, 0x2d,
];
const KEYMAT_B: [u8; 32] = [
    0xcf, 0x51, 0x0d, 0xf4, 0x3b, 0x2a, 0xb9, 0x7e, 0xa9, 0x84, 0x78, 0xee, 0xe5, 0xf1, 0xb1, 0xcf,
    0x80, 0xe3, 0xa4, 0x84, 0xfc, 0x93, 0x69, 0x31, 0x6c, 0xcd, 0x87, 0xe5, 0x4b, 0x79, 0x97, 0xb7,
];
const EXPECTED_KEY_FINGERPRINT: [u8; 32] = [
    0xb6, 0xbf, 0x70, 0x84, 0x71, 0xcc, 0x90, 0x04, 0x32, 0x32, 0x96, 0x76, 0x60, 0xaa, 0xde, 0x86,
    0xa5, 0x0b, 0x4e, 0x57, 0x92, 0x9d, 0xb2, 0xe5, 0x3c, 0x5f, 0xa3, 0x4d, 0xb6, 0x24, 0xc0, 0x8c,
];

const CRYPT1_PREFIX: &str = "incy://crypt1/";
const CRYPT1_IV_LEN: usize = 12;
const CRYPT1_TAG_LEN: usize = 16;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum ClientInputKind {
    Subscription,
    Link,
}

/// Normalized client import text, matching Vendor/libXray/share/client_input.go's ClientInput.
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
/// Mirrors Vendor/libXray/share/client_input.go:NormalizeClientInput.
pub fn normalize_client_input(input: &str) -> Result<ClientInput, ClientInputError> {
    if input.len() > MAX_INPUT_BYTES {
        return Err(ClientInputError);
    }
    let normalized_crlf = input.replace("\r\n", "\n");
    let mut text = normalized_crlf
        .strip_prefix('\u{feff}')
        .unwrap_or(&normalized_crlf)
        .trim()
        .to_owned();
    let mut result_name: Option<String> = None;
    let mut result_share_link: Option<String> = None;

    for _ in 0..5 {
        if let Some(decoded) = decode_base64_text_go(&text) {
            text = decoded
                .strip_prefix('\u{feff}')
                .unwrap_or(&decoded)
                .trim()
                .to_owned();
        }
        // A mixed feed may start with an unrelated provider directive. It is
        // not a wrapper around all subsequent server lines.
        if text.contains('\n')
            && text.starts_with("incy://")
            && !text.starts_with("incy://import/[")
            && !text.starts_with("incy://import/{")
        {
            return Ok(ClientInput {
                text,
                name: result_name,
                share_link: result_share_link,
                kind: ClientInputKind::Link,
            });
        }
        if text.starts_with(CRYPT1_PREFIX) {
            if text.len() > MAX_CRYPT1_BYTES {
                return Err(ClientInputError);
            }
            let decoded = decrypt_crypt1_link(&text).ok_or(ClientInputError)?;
            let parsed = parse_go_http_url(&decoded.url).ok_or(ClientInputError)?;
            if decoded.url.len() > MAX_URL_BYTES
                || parsed.has_userinfo
                || parsed.hostname.is_empty()
                || decoded.url.chars().any(char::is_control)
            {
                return Err(ClientInputError);
            }
            result_share_link = Some(text);
            if decoded.name.chars().count() <= MAX_NAME_CHARS
                && !decoded.name.chars().any(char::is_control)
            {
                result_name = if decoded.name.is_empty() {
                    None
                } else {
                    Some(decoded.name)
                };
            }
            text = decoded.url;
            continue;
        }
        let wrapped = text
            .strip_prefix("incy://add/")
            .or_else(|| text.strip_prefix("incy://import/"))
            // Remnawave's subscription page writes happ://add/{{SUBSCRIPTION_LINK}}.
            .or_else(|| text.strip_prefix("happ://add/"));
        let Some(payload) = wrapped else {
            let parsed = parse_go_http_url(&text);
            let usable_name = parsed.as_ref().is_some_and(|u| {
                !u.fragment.is_empty()
                    && u.fragment.chars().count() <= MAX_NAME_CHARS
                    && !u.fragment.chars().any(char::is_control)
            });
            // Subscription QR links may carry a display name, which is not part of the HTTP target.
            let mut kind = ClientInputKind::Link;
            if let Some(u) = parsed
                && is_subscription_url(&u, usable_name, result_share_link.is_some())
            {
                if !u.fragment.is_empty() {
                    if result_name.is_none() && usable_name {
                        result_name = Some(u.fragment.clone());
                    }
                    text = u.to_string_without_fragment();
                }
                if is_storable_subscription_url(&text) {
                    kind = ClientInputKind::Subscription;
                }
            }
            return Ok(ClientInput {
                text,
                name: result_name,
                share_link: result_share_link,
                kind,
            });
        };

        let unwrapped = if let Some(query_str) = payload.strip_prefix('?')
            && payload.starts_with("?data=")
        {
            parse_single_data_query(query_str).ok_or(ClientInputError)?
        } else if !payload.contains("://") && !payload.starts_with('{') && !payload.starts_with('[')
        {
            go_unescape_lossy(payload, false).ok_or(ClientInputError)?
        } else {
            payload.to_owned()
        };
        text = unwrapped.trim().to_owned();
    }
    Err(ClientInputError)
}

/// Mirrors Vendor/libXray/share/parse_share.go:decodeBase64Text plus utf8.ValidString.
fn decode_base64_text_go(text: &str) -> Option<String> {
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return None;
    }
    // Go's encoding/base64 ignores '\r' and '\n' in StdEncoding and URLEncoding.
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
    let mut normalized = String::with_capacity(stripped.len() + 3);
    for c in stripped.chars() {
        match c {
            '-' => normalized.push('+'),
            '_' => normalized.push('/'),
            other => normalized.push(other),
        }
    }
    let rem = normalized.len() % 4;
    if rem != 0 {
        for _ in 0..(4 - rem) {
            normalized.push('=');
        }
    }
    let bytes = GO_STD_BASE64.decode(&normalized).ok()?;
    String::from_utf8(bytes).ok()
}

fn crypt1_key() -> Option<&'static [u8; 32]> {
    static KEY: OnceLock<Option<[u8; 32]>> = OnceLock::new();
    KEY.get_or_init(|| {
        let mut seed =
            Vec::with_capacity(SALT_P1.len() + SALT_P2.len() + SALT_P3.len() + SALT_P4.len() + 64);
        seed.extend_from_slice(SALT_P1);
        seed.extend_from_slice(SALT_P2);
        seed.extend_from_slice(SALT_P3);
        seed.extend_from_slice(SALT_P4);
        seed.extend_from_slice(&KEYMAT_A);
        seed.extend_from_slice(&KEYMAT_B);
        let key = sha256(&seed);
        if sha256(&key) != EXPECTED_KEY_FINGERPRINT {
            return None;
        }
        Some(key)
    })
    .as_ref()
}

struct DecryptedCrypt1 {
    url: String,
    name: String,
}

fn decrypt_crypt1_link(link: &str) -> Option<DecryptedCrypt1> {
    let rest = link.strip_prefix(CRYPT1_PREFIX)?;
    let payload = rest.trim_end_matches('/');
    if payload.is_empty() {
        return None;
    }
    // Go's base64.RawURLEncoding ignores '\r' and '\n'.
    let cleaned: String = payload
        .chars()
        .filter(|&c| c != '\r' && c != '\n')
        .collect();
    let wire = GO_RAW_URL_BASE64.decode(&cleaned).ok()?;
    if wire.len() < CRYPT1_IV_LEN + CRYPT1_TAG_LEN + 1 {
        return None;
    }
    let key = crypt1_key()?;
    let cipher = Aes256Gcm::new_from_slice(key).ok()?;
    let nonce = Nonce::from_slice(&wire[..CRYPT1_IV_LEN]);
    let plaintext = cipher.decrypt(nonce, &wire[CRYPT1_IV_LEN..]).ok()?;

    #[derive(Deserialize)]
    struct Payload {
        #[serde(default)]
        url: Option<String>,
        #[serde(default)]
        n: Option<String>,
    }
    let parsed: Payload = serde_json::from_slice(&plaintext).ok()?;
    let url = parsed.url.filter(|value| !value.is_empty())?;
    Some(DecryptedCrypt1 {
        url,
        name: parsed.n.unwrap_or_default(),
    })
}

/// Minimal parsed HTTP(S) URL following Go net/url.Parse rules needed by NormalizeClientInput.
struct GoHttpUrl {
    scheme: String,
    has_userinfo: bool,
    raw_host: String,
    host: String,
    hostname: String,
    raw_path: String,
    path: Vec<u8>,
    raw_query: Option<String>,
    fragment: String,
}

fn parse_go_http_url(input: &str) -> Option<GoHttpUrl> {
    // Go net/url.Parse rejects ASCII control characters anywhere in the raw URL.
    if input.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return None;
    }
    let (without_frag, raw_frag) = match input.split_once('#') {
        Some((before, frag)) => (before, Some(frag)),
        None => (input, None),
    };
    let fragment = match raw_frag {
        Some(raw) => go_unescape_lossy(raw, false)?,
        None => String::new(),
    };
    let (scheme_raw, after_colon) = without_frag.split_once(':')?;
    if !valid_scheme(scheme_raw) {
        return None;
    }
    let scheme = scheme_raw.to_ascii_lowercase();
    if scheme != "http" && scheme != "https" {
        return None;
    }
    let rest = after_colon.strip_prefix("//")?;
    let (authority_and_path, raw_query) = match rest.split_once('?') {
        Some((before, query)) => (before, Some(query.to_owned())),
        None => (rest, None),
    };
    let (authority, raw_path) = match authority_and_path.find('/') {
        Some(idx) => (&authority_and_path[..idx], &authority_and_path[idx..]),
        None => (authority_and_path, ""),
    };
    let (has_userinfo, raw_host) = match authority.rsplit_once('@') {
        Some((userinfo, host)) => {
            // Validate userinfo escapes as Go parseAuthority does.
            if !valid_userinfo(userinfo) {
                return None;
            }
            (true, host)
        }
        None => (false, authority),
    };
    let (host, hostname) = parse_go_host(raw_host)?;
    let path = go_unescape_bytes(raw_path, false)?;
    Some(GoHttpUrl {
        scheme,
        has_userinfo,
        raw_host: raw_host.to_owned(),
        host,
        hostname,
        raw_path: raw_path.to_owned(),
        path,
        raw_query,
        fragment,
    })
}

fn valid_scheme(scheme: &str) -> bool {
    let mut bytes = scheme.bytes();
    let Some(first) = bytes.next() else {
        return false;
    };
    if !first.is_ascii_alphabetic() {
        return false;
    }
    bytes.all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'))
}

fn valid_userinfo(userinfo: &str) -> bool {
    for b in userinfo.bytes() {
        if !(b.is_ascii_alphanumeric()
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
            ))
        {
            return false;
        }
    }
    if let Some((user, pass)) = userinfo.split_once(':') {
        go_unescape_lossy(user, false).is_some() && go_unescape_lossy(pass, false).is_some()
    } else {
        go_unescape_lossy(userinfo, false).is_some()
    }
}

/// Mirrors Go net/url.parseHost and (*URL).Hostname.
fn parse_go_host(raw: &str) -> Option<(String, String)> {
    if let Some(after_open) = raw.strip_prefix('[') {
        let close = after_open.find(']')?;
        let inside = &after_open[..close];
        let port = &after_open[close + 1..];
        if !valid_optional_port(port) {
            return None;
        }
        // Zone identifiers in IPv6 literals use %25 in RFC 6874; Go validates escapes inside brackets.
        let unescaped = if let Some((addr, zone)) = inside.split_once("%25") {
            let decoded_addr = go_unescape_lossy(addr, false)?;
            let decoded_zone = go_unescape_lossy(zone, false)?;
            format!("{decoded_addr}%{decoded_zone}")
        } else {
            go_unescape_lossy(inside, false)?
        };
        let host = format!("[{unescaped}]{port}");
        return Some((host, unescaped));
    }
    if raw.contains('[') || raw.contains(']') {
        return None;
    }
    if let Some(colon) = raw.rfind(':') {
        let port = &raw[colon..];
        if !valid_optional_port(port) {
            return None;
        }
    }
    let host = go_unescape_lossy(raw, false)?;
    let hostname = match host.rfind(':') {
        Some(colon) => host[..colon].to_owned(),
        None => host.clone(),
    };
    Some((host, hostname))
}

fn valid_optional_port(port: &str) -> bool {
    if port.is_empty() {
        return true;
    }
    let Some(digits) = port.strip_prefix(':') else {
        return false;
    };
    digits.bytes().all(|b| b.is_ascii_digit())
}

impl GoHttpUrl {
    /// Mirrors Go (*url.URL).String() when User == nil and Fragment == "".
    fn to_string_without_fragment(&self) -> String {
        let mut out = String::with_capacity(
            self.scheme.len() + 3 + self.raw_host.len() + self.raw_path.len() + 16,
        );
        out.push_str(&self.scheme);
        out.push_str("://");
        out.push_str(&escape_go_host(&self.host));
        if !self.raw_path.is_empty()
            && valid_encoded_path(&self.raw_path)
            && go_unescape_bytes(&self.raw_path, false).as_deref() == Some(self.path.as_slice())
        {
            out.push_str(&self.raw_path);
        } else {
            out.push_str(&escape_go_path_bytes(&self.path));
        }
        if let Some(query) = &self.raw_query {
            out.push('?');
            out.push_str(query);
        }
        out
    }
}

fn is_subscription_url(u: &GoHttpUrl, named: bool, crypt1: bool) -> bool {
    if (u.scheme != "https" && u.scheme != "http")
        || u.has_userinfo
        || u.hostname.is_empty()
        || ((u.hostname.eq_ignore_ascii_case("t.me")
            || u.hostname.eq_ignore_ascii_case("telegram.me"))
            && u.path == b"/proxy")
    {
        return false;
    }
    if crypt1 {
        return true;
    }
    !u.path.is_empty() && (u.path != b"/" || (named && u.scheme == "https"))
}

fn is_storable_subscription_url(text: &str) -> bool {
    text.len() <= MAX_URL_BYTES
        && !text.contains('#')
        && !text
            .chars()
            .any(|r| r <= ' ' || r == '\u{007f}' || r.is_control() || r.is_whitespace())
}

/// Mirrors Go url.ParseQuery with len(query) == 1 && len(query["data"]) == 1.
fn parse_single_data_query(query: &str) -> Option<String> {
    let mut found: Option<String> = None;
    for part in query.split('&') {
        if part.is_empty() {
            continue;
        }
        if part.contains(';') {
            return None;
        }
        let (key_raw, val_raw) = match part.split_once('=') {
            Some((k, v)) => (k, v),
            None => (part, ""),
        };
        let key = go_unescape_lossy(key_raw, true)?;
        let value = go_unescape_lossy(val_raw, true)?;
        if key != "data" || found.is_some() {
            return None;
        }
        found = Some(value);
    }
    found
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Percent-unescapes into raw bytes following Go's url.PathUnescape (`plus_as_space = false`)
/// or url.QueryUnescape (`plus_as_space = true`). Rejects malformed `%` escapes.
fn go_unescape_bytes(input: &str, plus_as_space: bool) -> Option<Vec<u8>> {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'%' => {
                if i + 2 >= bytes.len() {
                    return None;
                }
                let hi = hex_val(bytes[i + 1])?;
                let lo = hex_val(bytes[i + 2])?;
                out.push((hi << 4) | lo);
                i += 3;
            }
            b'+' if plus_as_space => {
                out.push(b' ');
                i += 1;
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    Some(out)
}

/// Lossy UTF-8 string wrapper around `go_unescape_bytes` for text fields (display names, query text).
fn go_unescape_lossy(input: &str, plus_as_space: bool) -> Option<String> {
    let out = go_unescape_bytes(input, plus_as_space)?;
    Some(match String::from_utf8(out) {
        Ok(valid) => valid,
        Err(err) => String::from_utf8_lossy(err.as_bytes()).into_owned(),
    })
}

fn should_escape_path(b: u8) -> bool {
    if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
        return false;
    }
    !matches!(
        b,
        b'$' | b'&' | b'+' | b',' | b'/' | b':' | b';' | b'=' | b'@'
    )
}

fn should_escape_host(b: u8) -> bool {
    if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
        return false;
    }
    !matches!(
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
            | b'['
            | b']'
            | b'<'
            | b'>'
            | b'"'
    )
}

fn valid_encoded_path(raw: &str) -> bool {
    let bytes = raw.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'%' {
            if i + 2 >= bytes.len()
                || hex_val(bytes[i + 1]).is_none()
                || hex_val(bytes[i + 2]).is_none()
            {
                return false;
            }
            i += 3;
            continue;
        }
        // Matches Go's validEncoded(s, encodePath): unreserved + sub-delims + ':' '@' '/' '[' ']'
        if !(b.is_ascii_alphanumeric()
            || matches!(
                b,
                b'-' | b'_'
                    | b'.'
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
                    | b':'
                    | b'@'
                    | b'/'
                    | b'['
                    | b']'
            ))
        {
            return false;
        }
        i += 1;
    }
    true
}

fn push_percent_encoded(out: &mut String, b: u8) {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    out.push('%');
    out.push(HEX[(b >> 4) as usize] as char);
    out.push(HEX[(b & 0x0f) as usize] as char);
}

fn escape_go_path_bytes(path: &[u8]) -> String {
    let mut out = String::with_capacity(path.len());
    for &b in path {
        if should_escape_path(b) {
            push_percent_encoded(&mut out, b);
        } else {
            out.push(b as char);
        }
    }
    out
}

fn escape_go_host(host: &str) -> String {
    let mut out = String::with_capacity(host.len());
    for b in host.bytes() {
        if should_escape_host(b) {
            push_percent_encoded(&mut out, b);
        } else {
            out.push(b as char);
        }
    }
    out
}

/// FIPS 180-4 SHA-256 used only to derive and verify the published crypt1 key.
fn sha256(data: &[u8]) -> [u8; 32] {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
        0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
        0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
        0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
        0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
        0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
        0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
        0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
        0xc67178f2,
    ];
    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];
    let bit_len = (data.len() as u64) * 8;
    let mut padded = Vec::with_capacity((data.len() + 9).div_ceil(64) * 64);
    padded.extend_from_slice(data);
    padded.push(0x80);
    while padded.len() % 64 != 56 {
        padded.push(0);
    }
    padded.extend_from_slice(&bit_len.to_be_bytes());

    for chunk in padded.as_chunks::<64>().0 {
        let mut w = [0u32; 64];
        for (i, word) in chunk.as_chunks::<4>().0.iter().enumerate() {
            w[i] = u32::from_be_bytes(*word);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);

            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }
        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
        h[5] = h[5].wrapping_add(f);
        h[6] = h[6].wrapping_add(g);
        h[7] = h[7].wrapping_add(hh);
    }

    let mut out = [0u8; 32];
    for (i, word) in h.iter().enumerate() {
        out[i * 4..(i + 1) * 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

#[cfg(test)]
pub(crate) fn encrypt_crypt1_for_test(url: &str, name: &str, iv: [u8; 12]) -> String {
    let mut payload = serde_json::Map::new();
    if !name.is_empty() {
        let truncated: String = name.chars().take(128).collect();
        payload.insert("n".to_owned(), serde_json::Value::String(truncated));
    }
    payload.insert("url".to_owned(), serde_json::Value::String(url.to_owned()));
    payload.insert("v".to_owned(), serde_json::Value::Number(1.into()));
    let plaintext = serde_json::to_vec(&payload).expect("serialize test crypt1 payload");
    let key = crypt1_key().expect("crypt1 key fingerprint matches");
    let cipher = Aes256Gcm::new_from_slice(key).expect("aes-256-gcm key");
    let nonce = Nonce::from_slice(&iv);
    let mut wire = Vec::with_capacity(CRYPT1_IV_LEN + plaintext.len() + CRYPT1_TAG_LEN);
    wire.extend_from_slice(&iv);
    wire.extend_from_slice(
        &cipher
            .encrypt(nonce, plaintext.as_slice())
            .expect("encrypt crypt1 test vector"),
    );
    format!("{CRYPT1_PREFIX}{}", GO_RAW_URL_BASE64.encode(&wire))
}
