//! A strict JSON reader that answers as Go's `decodeStrictJSON` does
//! (`Vendor/libXray/share/client_policy.go`): it refuses invalid UTF-8, trailing data, nesting
//! deeper than 128, a key an object holds twice and a key `encoding/json` would read as another.
//! `serde_json` keeps the last of two equal keys and drops number literals, so it cannot stand in.

use std::collections::BTreeSet;

/// A decoded value. An object keeps its members in the order written and holds no key twice.
#[derive(Debug, Clone, PartialEq)]
pub(crate) enum Json {
    Null,
    Bool(bool),
    /// The literal as written, so 53, 53.0 and 5.3e1 stay apart (Go's `json.Number`).
    Number(String),
    String(String),
    Array(Vec<Json>),
    Object(Vec<(String, Json)>),
}

pub(crate) type Members = [(String, Json)];

impl Json {
    pub(crate) fn as_str(&self) -> Option<&str> {
        match self {
            Json::String(text) => Some(text),
            _ => None,
        }
    }

    pub(crate) fn as_array(&self) -> Option<&[Json]> {
        match self {
            Json::Array(items) => Some(items),
            _ => None,
        }
    }

    pub(crate) fn as_object(&self) -> Option<&Members> {
        match self {
            Json::Object(members) => Some(members),
            _ => None,
        }
    }
}

/// The member under `key` in its exact spelling.
pub(crate) fn member<'a>(object: &'a Members, key: &str) -> Option<&'a Json> {
    object
        .iter()
        .find(|(name, _)| name == key)
        .map(|(_, value)| value)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum StrictJsonError {
    InvalidUtf8,
    NotStrict,
}

/// Go's `maxJSONNestingDepth`: a value may sit inside this many arrays and objects.
const MAX_DEPTH: usize = 128;

pub(crate) fn parse(raw: &[u8]) -> Result<Json, StrictJsonError> {
    // Go's decoder would read an invalid byte as U+FFFD instead of failing.
    let text = std::str::from_utf8(raw).map_err(|_| StrictJsonError::InvalidUtf8)?;
    let mut reader = Reader { text, at: 0 };
    let value = reader.value(0).ok_or(StrictJsonError::NotStrict)?;
    reader.skip_space();
    if reader.at != text.len() {
        return Err(StrictJsonError::NotStrict);
    }
    Ok(value)
}

/// Go's `strconv.ParseFloat(literal, 64)` for a JSON number: the float64 Go 1.27 reads, or none
/// where Go reports a value out of range. It is not always the float64 nearest to the literal:
/// Go stops reading an exponent at 10000 (`readFloat`), and where the first 19 digits do not
/// settle the rounding it places the point within the first 800 (`decimal.set`).
pub(crate) fn go_float64(literal: &str) -> Option<f64> {
    let (number, exponent) = literal.split_once(['e', 'E']).unwrap_or((literal, ""));
    // readFloat counts every digit after the leading zeros and keeps 19; decimal.set keeps 800.
    let (mut count, mut point, mut mantissa, mut held, mut cut) = (0i64, 0i64, 0u64, 0i64, false);
    let (mut kept, mut kept_point, mut kept_cut) = (String::new(), 0i64, false);
    for byte in number.bytes() {
        match byte {
            b'.' => (point, kept_point) = (count, kept.len() as i64),
            b'0' if count == 0 => (point, kept_point) = (point - 1, kept_point - 1),
            b'0'..=b'9' => {
                count += 1;
                if held < 19 {
                    (mantissa, held) = (mantissa * 10 + u64::from(byte - b'0'), held + 1);
                } else if byte != b'0' {
                    cut = true;
                }
                if kept.len() < 800 {
                    kept.push(char::from(byte));
                } else if byte != b'0' {
                    kept_cut = true;
                }
            }
            _ => {} // the sign
        }
    }
    if !number.contains('.') {
        (point, kept_point) = (count, kept.len() as i64);
    }
    let moved = exponent
        .trim_start_matches(['+', '-'])
        .bytes()
        .fold(0i64, |e, byte| {
            if e < 10000 {
                e * 10 + i64::from(byte - b'0')
            } else {
                e
            }
        });
    let moved = if exponent.starts_with('-') {
        -moved
    } else {
        moved
    };
    let sign = if literal.starts_with('-') { "-" } else { "" };
    let read = |text: String| text.parse::<f64>().ok();
    let power = point + moved - held;
    if mantissa == 0 || power < -345 {
        return read(format!("{sign}0"));
    }
    if power > 310 {
        return None;
    }
    let mut value = read(format!("{sign}{mantissa}e{power}"))?;
    if cut && read(format!("{sign}{}e{power}", mantissa + 1)) != Some(value) {
        let more = if kept_cut { "1" } else { "" };
        value = read(format!("{sign}0.{kept}{more}e{}", kept_point + moved))?;
    }
    value.is_finite().then_some(value)
}

/// Go's `jsonKey`: a key folded the way `encoding/json` matches field names. Each letter becomes
/// the lowercase of the first letter in its simple case folding orbit, so U+017F (long s) reads
/// as s and U+212A (Kelvin sign) as k.
pub(crate) fn json_key(key: &str) -> String {
    key.chars().map(fold).collect()
}

fn fold(c: char) -> char {
    match c {
        // It folds to no other letter, but its lowercase is i.
        '\u{130}' => 'i',
        // Its uppercase is I, but it folds to no other letter.
        '\u{131}' => c,
        // Orbits whose first letter is not the lowercase of their uppercase: the micro sign, the
        // combining iota, the unblended uk, and small letters that only fold to each other.
        '\u{b5}' | '\u{39c}' | '\u{3bc}' => '\u{b5}',
        '\u{345}' | '\u{399}' | '\u{3b9}' | '\u{1fbe}' => '\u{345}',
        '\u{1c88}' | '\u{a64a}' | '\u{a64b}' => '\u{1c88}',
        '\u{1fd3}' => '\u{390}',
        '\u{1fe3}' => '\u{3b0}',
        '\u{fb06}' => '\u{fb05}',
        _ => {
            let upper = single(c.to_uppercase()).unwrap_or(c);
            single(upper.to_lowercase()).unwrap_or(upper)
        }
    }
}

/// The letter of a case mapping that gives exactly one.
fn single(mut mapped: impl Iterator<Item = char>) -> Option<char> {
    match (mapped.next(), mapped.next()) {
        (Some(one), None) => Some(one),
        _ => None,
    }
}

struct Reader<'a> {
    text: &'a str,
    at: usize,
}

impl Reader<'_> {
    fn peek(&self) -> Option<u8> {
        self.text.as_bytes().get(self.at).copied()
    }

    fn eat(&mut self, byte: u8) -> Option<()> {
        (self.peek()? == byte).then(|| self.at += 1)
    }

    fn skip_space(&mut self) {
        while matches!(self.peek(), Some(b' ' | b'\t' | b'\r' | b'\n')) {
            self.at += 1;
        }
    }

    fn value(&mut self, depth: usize) -> Option<Json> {
        if depth > MAX_DEPTH {
            return None;
        }
        self.skip_space();
        match self.peek()? {
            b'{' => self.object(depth),
            b'[' => self.array(depth),
            b'"' => self.string().map(Json::String),
            b't' => self.word("true", Json::Bool(true)),
            b'f' => self.word("false", Json::Bool(false)),
            b'n' => self.word("null", Json::Null),
            _ => self.number(),
        }
    }

    fn word(&mut self, word: &str, value: Json) -> Option<Json> {
        self.text[self.at..].starts_with(word).then(|| {
            self.at += word.len();
            value
        })
    }

    fn object(&mut self, depth: usize) -> Option<Json> {
        self.at += 1;
        let mut members = Vec::new();
        let mut seen = BTreeSet::new();
        self.skip_space();
        if self.eat(b'}').is_some() {
            return Some(Json::Object(members));
        }
        loop {
            self.skip_space();
            let key = self.string()?;
            let folded = json_key(&key);
            if (!key.is_ascii() && folded.is_ascii()) || !seen.insert(folded) {
                return None;
            }
            self.skip_space();
            self.eat(b':')?;
            members.push((key, self.value(depth + 1)?));
            self.skip_space();
            if self.eat(b'}').is_some() {
                return Some(Json::Object(members));
            }
            self.eat(b',')?;
        }
    }

    fn array(&mut self, depth: usize) -> Option<Json> {
        self.at += 1;
        let mut items = Vec::new();
        self.skip_space();
        if self.eat(b']').is_some() {
            return Some(Json::Array(items));
        }
        loop {
            items.push(self.value(depth + 1)?);
            self.skip_space();
            if self.eat(b']').is_some() {
                return Some(Json::Array(items));
            }
            self.eat(b',')?;
        }
    }

    fn digits(&mut self) -> Option<()> {
        let start = self.at;
        while matches!(self.peek(), Some(b'0'..=b'9')) {
            self.at += 1;
        }
        (self.at > start).then_some(())
    }

    fn number(&mut self) -> Option<Json> {
        let start = self.at;
        let _ = self.eat(b'-');
        if self.eat(b'0').is_none() {
            self.digits()?;
        }
        if self.eat(b'.').is_some() {
            self.digits()?;
        }
        if matches!(self.peek(), Some(b'e' | b'E')) {
            self.at += 1;
            if matches!(self.peek(), Some(b'+' | b'-')) {
                self.at += 1;
            }
            self.digits()?;
        }
        let literal = &self.text[start..self.at];
        // Go reads the number as a float64 as well and fails on one beyond its range.
        go_float64(literal)?;
        Some(Json::Number(literal.to_owned()))
    }

    fn string(&mut self) -> Option<String> {
        self.eat(b'"')?;
        let mut out = String::new();
        loop {
            let c = self.text[self.at..].chars().next()?;
            self.at += c.len_utf8();
            match c {
                '"' => return Some(out),
                '\\' => {
                    let escape = self.peek()?;
                    self.at += 1;
                    out.push(match escape {
                        b'"' | b'\\' | b'/' => char::from(escape),
                        b'b' => '\u{8}',
                        b'f' => '\u{c}',
                        b'n' => '\n',
                        b'r' => '\r',
                        b't' => '\t',
                        b'u' => self.escaped()?,
                        _ => return None,
                    });
                }
                c if c < ' ' => return None,
                c => out.push(c),
            }
        }
    }

    fn hex4(&self, at: usize) -> Option<u32> {
        let digits = self.text.as_bytes().get(at..at + 4)?;
        digits.iter().try_fold(0, |value, digit| {
            Some(value * 16 + char::from(*digit).to_digit(16)?)
        })
    }

    /// The character of a `\u` escape whose four digits start here. Half a surrogate pair reads
    /// as U+FFFD, as Go has it, and what follows it is then read on its own.
    fn escaped(&mut self) -> Option<char> {
        let first = self.hex4(self.at)?;
        self.at += 4;
        if !(0xd800..0xe000).contains(&first) {
            return char::from_u32(first);
        }
        if first < 0xdc00
            && self.text[self.at..].starts_with("\\u")
            && let Some(second) = self.hex4(self.at + 2)
            && (0xdc00..0xe000).contains(&second)
        {
            self.at += 6;
            return char::from_u32(0x10000 + ((first - 0xd800) << 10) + (second - 0xdc00));
        }
        Some('\u{fffd}')
    }
}
