//! The closed provider grammar for one XDNS client profile: a port of `validateXDNSCandidate`
//! (`Vendor/libXray/share/xdns_policy.go`) that makes the same checks in the same order, so the
//! first failure gives Go's category and detail. `Vendor/libXray/share/testdata/xdns_cases.json`
//! holds both to the same answers. Nothing in production calls it: `validate_finalmask` refuses
//! every XDNS mask. `carries` and `resolvers` read an outbound for `profile_endpoints`, and
//! `carries` the outbounds of a server for the subscription merge.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use serde_json::Value;

use crate::compiler::CompileError;
use crate::profile::{selector_matches, validate_closed_provider_profile};
use crate::strict_json::{self, Json, Members, StrictJsonError, go_float64, json_key, member};

/// Why a profile is outside the grammar. The detail names a field class and never holds a name,
/// an address, an ID or other input text.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct XdnsRefusal {
    pub(crate) category: &'static str,
    pub(crate) detail: &'static str,
}

const JSON: &str = "json";
const GRAPH: &str = "graph";
const PROTOCOL: &str = "protocol";
const TRANSPORT: &str = "transport";
const TLS: &str = "tls";
const DOMAIN: &str = "domain";
const MASK: &str = "mask";
const CAPACITY: &str = "capacity";
const RESOLVER: &str = "resolver";
const ADDRESS: &str = "address";
const POLICY: &str = "policy";

fn refuse<T>(category: &'static str, detail: &'static str) -> Result<T, XdnsRefusal> {
    Err(XdnsRefusal { category, detail })
}

const MIN_CAPACITY: i64 = 64; // decoded bytes one question must carry
const MAX_QUESTIONS: i64 = 32; // questions one mKCP segment may take

/// Checks a full profile object or one bare outbound, which is wrapped as import wraps it.
///
/// The first failure wins, in this order, which the case corpus pins: json; graph; then, on the
/// XDNS outbound, protocol, transport, tls, domain, mask, capacity and resolver; address for the
/// server and the resolvers; and policy for the rest of the profile.
#[allow(
    dead_code,
    reason = "production refuses XDNS until the gate opens (PR 16)"
)]
pub(crate) fn validate_xdns_candidate(raw: &[u8]) -> Result<(), XdnsRefusal> {
    validate_candidate(raw, false)
}

/// `validate_xdns_candidate`, for tests with the documentation ranges taken as public addresses.
pub(crate) fn validate_candidate(
    raw: &[u8],
    documentation_is_public: bool,
) -> Result<(), XdnsRefusal> {
    let root = match strict_json::parse(raw) {
        Ok(Json::Object(root)) if member(&root, "protocol").is_some() => {
            vec![(
                "outbounds".to_owned(),
                Json::Array(vec![Json::Object(root)]),
            )]
        }
        Ok(Json::Object(root)) => root,
        Ok(_) => return refuse(JSON, "not an object"),
        Err(StrictJsonError::InvalidUtf8) => return refuse(JSON, "not valid UTF-8"),
        Err(StrictJsonError::NotStrict) => return refuse(JSON, "not strict JSON"),
    };
    let mut outbounds = Vec::new();
    if let Some(raw_outbounds) = member(&root, "outbounds") {
        let Some(items) = raw_outbounds.as_array() else {
            return refuse(JSON, "outbounds is not an array");
        };
        for item in items {
            let Some(outbound) = item.as_object() else {
                return refuse(JSON, "outbounds entry is not an object");
            };
            outbounds.push(outbound);
        }
    }
    graph(&root, &outbounds)?;
    let outbound = outbounds[0];
    let server = server(outbound)?;
    let stream = object(member(outbound, "streamSettings"));
    let mtu = transport(stream)?;
    tls(stream)?;
    let resolvers = mask(member(stream, "finalmask"), mtu)?;
    if server.is_some_and(|server| !public_address(server, documentation_is_public)) {
        return refuse(ADDRESS, "server address is not public");
    }
    if resolvers
        .iter()
        .any(|resolver| !public_address(*resolver, documentation_is_public))
    {
        return refuse(ADDRESS, "resolver address is not public");
    }
    // The provider policy skips provider inbounds, remarks and header maps; the mask is refused
    // there too.
    let rest = without_the_vetted_mask(&root);
    if mask_within(&rest) {
        return refuse(POLICY, "XDNS mask outside the first outbound");
    }
    let Some(rest) = to_value(&rest) else {
        return refuse(JSON, "not strict JSON");
    };
    if validate_closed_provider_profile(&rest).is_err() {
        return refuse(POLICY, "the rest of the profile fails the client policy");
    }
    Ok(())
}

/// The members of an object, or none where the value is absent or no object (Go's nil map).
fn object(value: Option<&Json>) -> &Members {
    value.and_then(Json::as_object).unwrap_or(&[])
}

/// Go's `foldedValue`: the member under a key in any case, as Xray reads it.
fn folded<'a>(object: &'a Members, want: &str) -> Option<&'a Json> {
    object
        .iter()
        .find(|(key, _)| json_key(key) == want)
        .map(|(_, value)| value)
}

fn is_text(value: Option<&Json>, want: &str) -> bool {
    value.and_then(Json::as_str) == Some(want)
}

/// The profile without the first outbound's stream FinalMask, which the grammar vetted.
fn without_the_vetted_mask(root: &Members) -> Json {
    let mut rest = root.to_vec();
    let at = |members: &Members, key: &str| members.iter().position(|(name, _)| name == key);
    if let Some(i) = at(&rest, "outbounds")
        && let Json::Array(outbounds) = &mut rest[i].1
        && let Some(Json::Object(first)) = outbounds.first_mut()
        && let Some(i) = at(first, "streamSettings")
        && let Json::Object(stream) = &mut first[i].1
    {
        stream.retain(|(key, _)| key != "finalmask");
    }
    Json::Object(rest)
}

/// The value for the provider policy, or none for a number that is no float64 to Go, which the
/// strict reader has refused already. An integer stays one, as `serde_json` reads it; any other
/// number is the float64 Go reads, which is not always the one `serde_json` would.
fn to_value(json: &Json) -> Option<Value> {
    Some(match json {
        Json::Null => Value::Null,
        Json::Bool(flag) => Value::Bool(*flag),
        Json::Number(literal) => match serde_json::from_str::<Value>(literal) {
            Ok(integer) if integer.is_u64() || integer.is_i64() => integer,
            _ => Value::Number(serde_json::Number::from_f64(go_float64(literal)?)?),
        },
        Json::String(text) => Value::String(text.clone()),
        Json::Array(items) => Value::Array(items.iter().map(to_value).collect::<Option<_>>()?),
        Json::Object(members) => Value::Object(
            members
                .iter()
                .map(|(key, value)| Some((key.clone(), to_value(value)?)))
                .collect::<Option<_>>()?,
        ),
    })
}

/// An outbound whose stream FinalMask lists a UDP mask of type xdns, under keys and a type in
/// any case, as Xray reads them.
fn carrier(outbound: &Members) -> bool {
    let stream = object(folded(outbound, "streamsettings"));
    mask_type(object(folded(stream, "finalmask")))
}

/// Go's strings.EqualFold: beside ASCII case, only the long s folds to a letter of "xdns".
fn is_xdns(kind: &str) -> bool {
    let fold = |c: char| {
        if c == '\u{17f}' {
            's'
        } else {
            c.to_ascii_lowercase()
        }
    };
    kind.chars().map(fold).eq("xdns".chars())
}

fn mask_type(mask: &Members) -> bool {
    folded(mask, "udp")
        .and_then(Json::as_array)
        .is_some_and(|udp| {
            udp.iter().any(|item| {
                let kind = folded(object(Some(item)), "type").and_then(Json::as_str);
                kind.is_some_and(is_xdns)
            })
        })
}

/// The members of `value` under a key in any case: a read value keeps every spelling.
fn spellings<'a>(value: &'a Value, want: &'a str) -> impl Iterator<Item = (&'a String, &'a Value)> {
    let members = value.as_object().into_iter().flatten();
    members.filter(move |(key, _)| json_key(key) == want)
}

fn is_xdns_entry(entry: &Value) -> bool {
    spellings(entry, "type").any(|(_, kind)| kind.as_str().is_some_and(is_xdns))
}

/// `carrier`, of an outbound as `profile_endpoints` holds it.
pub(crate) fn carries(outbound: &Value) -> bool {
    spellings(outbound, "streamsettings")
        .flat_map(|(_, stream)| spellings(stream, "finalmask"))
        .flat_map(|(_, mask)| spellings(mask, "udp"))
        .filter_map(|(_, udp)| udp.as_array())
        .flatten()
        .any(is_xdns_entry)
}

/// The addresses the XDNS masks of an outbound send to, each with its path under the outbound,
/// in the provider's order. An error where a resolver is not a `resolver_addr`, where the masks
/// name none (Xray starts no XDNS client without one), or where a key on the way has another
/// spelling: Xray reads keys in any case, and a path names one.
pub(crate) fn resolvers(outbound: &Value) -> Result<Vec<(String, IpAddr)>, CompileError> {
    const UNREADABLE: CompileError = CompileError::InvalidOutbound;
    fn sole<'a>(value: &'a Value, key: &str) -> Result<Option<&'a Value>, CompileError> {
        let folded = json_key(key);
        let mut found = spellings(value, &folded).map(|(spelling, _)| spelling == key);
        match (found.next(), found.next()) {
            (None, _) => Ok(None),
            (Some(true), None) => Ok(value.get(key)),
            _ => Err(UNREADABLE),
        }
    }
    fn list(value: Option<&Value>) -> Result<&Vec<Value>, CompileError> {
        value.and_then(Value::as_array).ok_or(UNREADABLE)
    }
    let stream = sole(outbound, "streamSettings")?.ok_or(UNREADABLE)?;
    let mask = sole(stream, "finalmask")?.ok_or(UNREADABLE)?;
    let mut found = Vec::new();
    for (u, entry) in list(sole(mask, "udp")?)?.iter().enumerate() {
        if !is_xdns_entry(entry) {
            continue;
        }
        let settings = sole(entry, "settings")?.ok_or(UNREADABLE)?;
        for (j, resolver) in list(sole(settings, "resolvers")?)?.iter().enumerate() {
            let Some(addrs) = sole(resolver, "addrs")? else {
                continue;
            };
            for (k, addr) in list(Some(addrs))?.iter().enumerate() {
                let addr = addr.as_str().and_then(resolver_addr).ok_or(UNREADABLE)?;
                let path =
                    format!("/streamSettings/finalmask/udp/{u}/settings/resolvers/{j}/addrs/{k}");
                found.push((path, addr));
            }
        }
    }
    if found.is_empty() {
        return Err(UNREADABLE);
    }
    Ok(found)
}

/// An XDNS mask in a FinalMask anywhere under `value`.
fn mask_within(value: &Json) -> bool {
    match value {
        Json::Object(members) => members.iter().any(|(key, child)| {
            let is_mask = json_key(key) == "finalmask" && child.as_object().is_some_and(mask_type);
            is_mask || mask_within(child)
        }),
        Json::Array(items) => items.iter().any(mask_within),
        _ => false,
    }
}

/// The profile around the XDNS outbound: it is the first outbound and the only carrier, the
/// others only send direct, block or answer DNS, and nothing chains to it, balances over it or
/// probes it.
fn graph(root: &Members, outbounds: &[&Members]) -> Result<(), XdnsRefusal> {
    let carriers = outbounds
        .iter()
        .filter(|outbound| carrier(outbound))
        .count();
    if carriers != 1 || !carrier(outbounds[0]) {
        return refuse(GRAPH, "the first outbound must be the only XDNS outbound");
    }
    let tag = member(outbounds[0], "tag")
        .and_then(Json::as_str)
        .unwrap_or("");
    for outbound in &outbounds[1..] {
        let protocol = member(outbound, "protocol").and_then(Json::as_str);
        if !matches!(protocol, Some("freedom" | "blackhole" | "dns")) {
            return refuse(GRAPH, "another outbound is not freedom, blackhole or dns");
        }
        if members_refer_to(outbound, tag) {
            return refuse(GRAPH, "another outbound refers to the XDNS outbound");
        }
    }
    // Anywhere else too, the XDNS outbound itself and the inbounds included.
    if !tag.is_empty() && members_refer_to(root, tag) {
        return refuse(GRAPH, "the profile refers to the XDNS outbound");
    }
    let routing = object(folded(root, "routing"));
    for balancer in folded(routing, "balancers")
        .and_then(Json::as_array)
        .unwrap_or(&[])
    {
        // Xray reads a selector as a list or as one comma-separated string (conf.StringList).
        let selects = match folded(object(Some(balancer)), "selector") {
            Some(Json::Array(selectors)) => selectors
                .iter()
                .filter_map(Json::as_str)
                .any(|selector| selector_matches(tag, selector)),
            Some(Json::String(text)) => text
                .split(',')
                .any(|selector| selector_matches(tag, selector)),
            _ => false,
        };
        if selects {
            return refuse(GRAPH, "a balancer selects the XDNS outbound");
        }
    }
    if root
        .iter()
        .any(|(key, _)| matches!(json_key(key).as_str(), "observatory" | "burstobservatory"))
    {
        return refuse(GRAPH, "observatory is present");
    }
    Ok(())
}

/// A proxySettings tag, sendThrough or dialerProxy under `value` equal to `tag`.
fn refers_to(value: &Json, tag: &str) -> bool {
    match value {
        Json::Object(members) => members_refer_to(members, tag),
        Json::Array(items) => items.iter().any(|item| refers_to(item, tag)),
        _ => false,
    }
}

fn members_refer_to(members: &Members, tag: &str) -> bool {
    members.iter().any(|(key, child)| {
        let name = match json_key(key).as_str() {
            "proxysettings" => folded(object(Some(child)), "tag").and_then(Json::as_str),
            "sendthrough" | "dialerproxy" => child.as_str(),
            _ => None,
        };
        name == Some(tag) || refers_to(child, tag)
    })
}

/// `object` has no key outside `allowed`, in the exact spelling.
fn only_keys(object: &Members, allowed: &[&str]) -> bool {
    object
        .iter()
        .all(|(key, _)| allowed.contains(&key.as_str()))
}

/// `object` has every key of `keys` and no other.
fn exact_keys(object: &Members, keys: &[&str]) -> bool {
    object.len() == keys.len() && only_keys(object, keys)
}

/// An integer field, or `default` where it is absent. Only a JSON integer counts: 53.0, 5.3e1
/// and -0 are refused, as Xray's builder refuses them for its integer fields.
fn int(object: &Members, key: &str, default: i64) -> Option<i64> {
    let Some(raw) = member(object, key) else {
        return Some(default);
    };
    let Json::Number(literal) = raw else {
        return None;
    };
    literal
        .parse::<i64>()
        .ok()
        .filter(|value| value.to_string() == *literal)
}

fn int_in(object: &Members, key: &str, default: i64, low: i64, high: i64) -> Option<i64> {
    int(object, key, default).filter(|value| (low..=high).contains(value))
}

/// A flag that is absent or false.
fn is_false(object: &Members, key: &str) -> bool {
    matches!(member(object, key), None | Some(Json::Bool(false)))
}

/// The only member of a one-object array.
fn one(value: Option<&Json>) -> Option<&Members> {
    match value.and_then(Json::as_array) {
        Some([only]) => only.as_object(),
        _ => None,
    }
}

/// Checks the outbound's own keys and its one VLESS server in either settings shape. It returns
/// the server address when that is an IP literal.
fn server(outbound: &Members) -> Result<Option<IpAddr>, XdnsRefusal> {
    let refuse = |detail| refuse(PROTOCOL, detail);
    if !only_keys(
        outbound,
        &["tag", "protocol", "settings", "streamSettings", "mux"],
    ) {
        return refuse("outbound key outside the grammar");
    }
    if member(outbound, "tag").is_some_and(|tag| tag.as_str().is_none()) {
        return refuse("tag is not a string");
    }
    if let Some(mux) = member(outbound, "mux") {
        let settings = object(Some(mux));
        if !exact_keys(settings, &["enabled"])
            || member(settings, "enabled") != Some(&Json::Bool(false))
        {
            return refuse("mux is not disabled");
        }
    }
    if !is_text(member(outbound, "protocol"), "vless") {
        return refuse("protocol is not vless");
    }
    let mut server = object(member(outbound, "settings"));
    let mut user = server;
    if member(server, "vnext").is_some() {
        if !exact_keys(server, &["vnext"]) {
            return refuse("settings hold another key beside vnext");
        }
        let only_server = one(member(server, "vnext"));
        server = only_server.unwrap_or(&[]);
        let only_user = one(member(server, "users"));
        user = only_user.unwrap_or(&[]);
        if only_server.is_none()
            || only_user.is_none()
            || !exact_keys(server, &["address", "port", "users"])
            || !exact_keys(user, &["id", "encryption"])
        {
            return refuse("settings are not one server with one user");
        }
    } else if !exact_keys(server, &["address", "port", "id", "encryption"]) {
        return refuse("settings are not one server with one user");
    }
    if !is_canonical_uuid(member(user, "id").and_then(Json::as_str).unwrap_or("")) {
        return refuse("id is not a canonical lowercase UUID");
    }
    if !is_text(member(user, "encryption"), "none") {
        return refuse("encryption is not none");
    }
    if int_in(server, "port", 0, 2, 65535).is_none() {
        return refuse("port is not an integer from 2 to 65535");
    }
    let address = member(server, "address")
        .and_then(Json::as_str)
        .unwrap_or("");
    if let Some(addr) = canonical_ip(address) {
        return Ok(Some(addr));
    }
    if dns_name(address).is_none() {
        return refuse("address is not a DNS name or a canonical IP literal");
    }
    Ok(None)
}

/// The canonical lowercase form, 8-4-4-4-12.
fn is_canonical_uuid(id: &str) -> bool {
    id.len() == 36
        && id.bytes().enumerate().all(|(i, byte)| match i {
            8 | 13 | 18 | 23 => byte == b'-',
            _ => matches!(byte, b'0'..=b'9' | b'a'..=b'f'),
        })
}

/// Checks that the stream is mKCP inside the qualified envelope and returns the effective MTU.
fn transport(stream: &Members) -> Result<i64, XdnsRefusal> {
    let refuse = |detail| refuse(TRANSPORT, detail);
    if !only_keys(
        stream,
        &[
            "network",
            "method",
            "security",
            "tlsSettings",
            "kcpSettings",
            "finalmask",
        ],
    ) {
        return refuse("streamSettings key outside the grammar");
    }
    let (network, method) = (member(stream, "network"), member(stream, "method"));
    let other = |value: Option<&Json>| {
        value.is_some_and(|value| !matches!(value.as_str(), Some("kcp" | "mkcp")))
    };
    if (network.is_none() && method.is_none()) || other(network) || other(method) {
        return refuse("network and method do not name mKCP alone");
    }
    let kcp: &Members = match member(stream, "kcpSettings") {
        None => &[],
        Some(Json::Object(kcp)) => kcp.as_slice(),
        Some(_) => return refuse("kcpSettings is not an object"),
    };
    let known = [
        "mtu",
        "tti",
        "uplinkCapacity",
        "downlinkCapacity",
        "cwndMultiplier",
        "maxSendingWindow",
        "congestion",
    ];
    if !only_keys(kcp, &known) {
        return refuse("kcpSettings key outside the grammar");
    }
    let Some(mtu) = int_in(kcp, "mtu", 1350, 512, 1350) else {
        return refuse("kcpSettings mtu outside 512 to 1350");
    };
    for (key, default, low, high, detail) in [
        (
            "tti",
            50,
            50,
            250,
            "kcpSettings tti outside the qualified range",
        ),
        (
            "uplinkCapacity",
            5,
            1,
            5,
            "kcpSettings uplinkCapacity outside the qualified range",
        ),
        (
            "downlinkCapacity",
            20,
            1,
            20,
            "kcpSettings downlinkCapacity outside the qualified range",
        ),
        (
            "cwndMultiplier",
            1,
            1,
            1,
            "kcpSettings cwndMultiplier outside the qualified range",
        ),
        (
            "maxSendingWindow",
            2097152,
            mtu,
            2097152,
            "kcpSettings maxSendingWindow outside the qualified range",
        ),
    ] {
        if int_in(kcp, key, default, low, high).is_none() {
            return refuse(detail);
        }
    }
    if !is_false(kcp, "congestion") {
        return refuse("kcpSettings congestion is not false");
    }
    Ok(mtu)
}

/// Checks verified TLS to a named server with no trust or resumption option.
fn tls(stream: &Members) -> Result<(), XdnsRefusal> {
    if !is_text(member(stream, "security"), "tls") {
        return refuse(TLS, "security is not tls");
    }
    let settings = member(stream, "tlsSettings").and_then(Json::as_object);
    let known = ["serverName", "allowInsecure", "enableSessionResumption"];
    let Some(settings) = settings.filter(|settings| only_keys(settings, &known)) else {
        return refuse(
            TLS,
            "tlsSettings is missing or has a key outside the grammar",
        );
    };
    if dns_name(
        member(settings, "serverName")
            .and_then(Json::as_str)
            .unwrap_or(""),
    )
    .is_none()
    {
        return refuse(TLS, "serverName is not a DNS name");
    }
    if !is_false(settings, "allowInsecure") || !is_false(settings, "enableSessionResumption") {
        return refuse(TLS, "allowInsecure or enableSessionResumption is not false");
    }
    Ok(())
}

const RESERVED_LAST_LABELS: [&str; 9] = [
    "local",
    "localhost",
    "internal",
    "invalid",
    "test",
    "lan",
    "home",
    "arpa",
    "onion",
];

/// A DNS name of the grammar in lowercase without its one optional trailing dot: ASCII
/// letter-digit-hyphen labels, at least two, each A-label valid for lookup and standing for text
/// of a few letters only, and a last label that is neither reserved for local use nor numeric, as
/// the last label of an IPv4 literal is.
fn dns_name(text: &str) -> Option<String> {
    let name = text.strip_suffix('.').unwrap_or(text).to_ascii_lowercase();
    if !text.is_ascii() || name.len() > 253 {
        return None;
    }
    let labels: Vec<&str> = name.split('.').collect();
    if labels.len() < 2 {
        return None;
    }
    for label in &labels {
        let ldh = |byte: u8| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-';
        if label.is_empty()
            || label.len() > 63
            || label.starts_with('-')
            || label.ends_with('-')
            || !label.bytes().all(ldh)
            || (label.starts_with("xn--") && !is_lookup_a_label(label))
        {
            return None;
        }
    }
    let last = labels[labels.len() - 1];
    // Go's looksLikeNumericIPv4LastLabel: all digits, or 0x and hex digits.
    let numeric = match last.strip_prefix("0x") {
        Some(hex) => hex.bytes().all(|byte| byte.is_ascii_hexdigit()),
        None => last.bytes().all(|byte| byte.is_ascii_digit()),
    };
    if RESERVED_LAST_LABELS.contains(&last) || numeric {
        return None;
    }
    Some(name)
}

/// Go's `idna.Lookup.ToASCII(label) == label` for a lowercase letter-digit-hyphen label that
/// starts with xn--: the label decodes to valid text that encodes back to the same label. The
/// text may hold only what Go's `xdnsOutsideALabelText` allows: lowercase ASCII letters, digits
/// and hyphens with Russian letters or the lowercase letters of Latin-1 except the sharp s. It
/// leaves out the joiners, combining marks and right-to-left scripts on which `url` and Go's
/// `idna` disagree.
fn is_lookup_a_label(label: &str) -> bool {
    if !matches!(url::Host::parse(label), Ok(url::Host::Domain(ascii)) if ascii == label) {
        return false;
    }
    // The rules behind `url` allow hyphens where Go's lookup profile does not: at either end of
    // the decoded label and in its third and fourth bytes.
    let Some(text) = punycode_decode(&label[4..]) else {
        return false;
    };
    let bytes = text.as_bytes();
    let allowed = |c| {
        matches!(c, 'a'..='z' | '0'..='9' | '-' | '\u{430}'..='\u{44f}' | '\u{451}')
            || matches!(c, '\u{e0}'..='\u{f6}' | '\u{f8}'..='\u{ff}')
    };
    text.chars().all(allowed)
        && !(text.starts_with('-')
            || text.ends_with('-')
            || (bytes.len() > 4 && &bytes[2..4] == b"--"))
}

/// The text a lowercase Punycode label stands for (RFC 3492, section 6.2).
fn punycode_decode(encoded: &str) -> Option<String> {
    let (basic, digits) = encoded.rsplit_once('-').unwrap_or(("", encoded));
    let mut text: Vec<char> = basic.chars().collect();
    let (mut point, mut at, mut bias) = (128u32, 0u32, 72u32);
    let mut digits = digits.bytes().peekable();
    while digits.peek().is_some() {
        let (before, mut weight, mut k) = (at, 1u32, 36u32);
        loop {
            let digit = match digits.next()? {
                byte @ b'a'..=b'z' => u32::from(byte - b'a'),
                byte @ b'0'..=b'9' => u32::from(byte - b'0') + 26,
                _ => return None,
            };
            at = at.checked_add(digit.checked_mul(weight)?)?;
            let threshold = k.saturating_sub(bias).clamp(1, 26);
            if digit < threshold {
                break;
            }
            weight = weight.checked_mul(36 - threshold)?;
            k += 36;
        }
        let length = u32::try_from(text.len()).ok()? + 1;
        let mut delta = (at - before) / if before == 0 { 700 } else { 2 };
        delta += delta / length;
        bias = 0;
        while delta > 455 {
            delta /= 35;
            bias += 36;
        }
        bias += 36 * delta / (delta + 38);
        point = point.checked_add(at / length)?;
        at %= length;
        text.insert(usize::try_from(at).ok()?, char::from_u32(point)?);
        at += 1;
    }
    Some(text.into_iter().collect())
}

/// Checks the FinalMask: one XDNS UDP mask, its tunnel names, the settings of each domain, what
/// a question carries and the resolvers. It returns the resolver addresses.
fn mask(raw: Option<&Json>, mtu: i64) -> Result<Vec<IpAddr>, XdnsRefusal> {
    let mask = object(raw);
    let entry = one(member(mask, "udp"));
    let settings = entry
        .and_then(|entry| member(entry, "settings"))
        .and_then(Json::as_object);
    let (Some(entry), Some(settings)) = (entry, settings) else {
        return refuse(DOMAIN, "finalmask is not one XDNS UDP mask with settings");
    };
    if !exact_keys(mask, &["udp"])
        || !exact_keys(entry, &["type", "settings"])
        || !is_text(member(entry, "type"), "xdns")
    {
        return refuse(DOMAIN, "finalmask is not one XDNS UDP mask with settings");
    }
    let raw_domains = member(settings, "domains")
        .and_then(Json::as_array)
        .unwrap_or(&[]);
    if !(1..=4).contains(&raw_domains.len()) {
        return refuse(DOMAIN, "domains is not a list of 1 to 4 objects");
    }
    let mut domains = Vec::new();
    let mut names: Vec<Vec<String>> = Vec::new(); // of each domain, normalized
    let mut total = 0;
    for item in raw_domains {
        let Some(domain) = item.as_object() else {
            return refuse(DOMAIN, "domains is not a list of 1 to 4 objects");
        };
        let mut own = Vec::new();
        if let Some(raw_names) = member(domain, "names") {
            let Some(items) = raw_names.as_array() else {
                return refuse(DOMAIN, "names is not a list");
            };
            for item in items {
                let Some(name) = dns_name(item.as_str().unwrap_or("")) else {
                    return refuse(DOMAIN, "a tunnel name is not a public DNS name");
                };
                total += 1;
                if total > 4 {
                    return refuse(DOMAIN, "not 1 to 4 tunnel names");
                }
                let overlaps = |other: &String| {
                    name == *other
                        || name.ends_with(&format!(".{other}"))
                        || other.ends_with(&format!(".{name}"))
                };
                if names.iter().flatten().chain(&own).any(overlaps) {
                    return refuse(DOMAIN, "tunnel names repeat or overlap");
                }
                own.push(name);
            }
        }
        domains.push(domain);
        names.push(own);
    }
    if total < 1 {
        return refuse(DOMAIN, "not 1 to 4 tunnel names");
    }

    if !only_keys(
        settings,
        &["domains", "resolvers", "extraPoll", "queriesPerSecond"],
    ) {
        return refuse(MASK, "mask settings key outside the grammar");
    }
    if int_in(settings, "queriesPerSecond", 100, 1, 1000).is_none() {
        return refuse(MASK, "queriesPerSecond is not 1 to 1000");
    }
    if int(settings, "extraPoll", 0) != Some(0) {
        return refuse(MASK, "extraPoll is not 0");
    }
    let mut effective = Vec::new(); // of each domain: lenLimit, labelLimit, edns0
    for domain in domains {
        if !only_keys(
            domain,
            &["names", "lenLimit", "labelLimit", "types", "edns0"],
        ) {
            return refuse(MASK, "domain key outside the grammar");
        }
        if let Some(types) = member(domain, "types")
            && !matches!(types.as_array(), Some([Json::Number(kind)]) if kind == "16")
        {
            return refuse(MASK, "types is not TXT alone");
        }
        let Some(edns0) =
            int(domain, "edns0", 0).filter(|edns0| *edns0 == 0 || (512..=16384).contains(edns0))
        else {
            return refuse(MASK, "edns0 is not 0 or 512 to 16384");
        };
        // 0 is Xray's spelling of the default, as an absent key is.
        let (Some(length), Some(label)) = (
            int_in(domain, "lenLimit", 0, 0, 255),
            int_in(domain, "labelLimit", 0, 0, 63),
        ) else {
            return refuse(MASK, "lenLimit or labelLimit outside the engine maxima");
        };
        let or = |value: i64, default: i64| if value == 0 { default } else { value };
        effective.push((or(length, 255), or(label, 63), edns0));
    }

    for (own, (length, label, edns0)) in names.iter().zip(effective) {
        for name in own {
            let Some(carried) =
                capacity(name, length, label, edns0).filter(|carried| *carried >= MIN_CAPACITY)
            else {
                return refuse(CAPACITY, "a question carries fewer than 64 bytes");
            };
            if !questions(mtu, carried).is_some_and(|questions| questions <= MAX_QUESTIONS) {
                return refuse(CAPACITY, "an mKCP segment takes more than 32 questions");
            }
        }
    }

    let raw_resolvers = member(settings, "resolvers")
        .and_then(Json::as_array)
        .unwrap_or(&[]);
    if !(1..=2).contains(&raw_resolvers.len()) {
        return refuse(RESOLVER, "resolvers is not a list of 1 to 2 objects");
    }
    let mut resolvers = Vec::new();
    for item in raw_resolvers {
        let Some(resolver) = item
            .as_object()
            .filter(|resolver| only_keys(resolver, &["addrs", "worker"]))
        else {
            return refuse(RESOLVER, "resolver key outside the grammar");
        };
        if !matches!(int(resolver, "worker", 0), Some(0 | 32)) {
            return refuse(RESOLVER, "worker is not 0 or 32");
        }
        let addrs: &[Json] = match member(resolver, "addrs") {
            None => &[],
            Some(Json::Array(addrs)) => addrs.as_slice(),
            Some(_) => return refuse(RESOLVER, "addrs is not a list"),
        };
        for item in addrs {
            let Some(addr) = resolver_addr(item.as_str().unwrap_or("")) else {
                return refuse(
                    RESOLVER,
                    "resolver address is not a canonical IP literal over UDP port 53",
                );
            };
            if resolvers.len() == 2 {
                return refuse(RESOLVER, "not 1 to 2 resolver addresses");
            }
            if resolvers.first() == Some(&addr) {
                return refuse(RESOLVER, "resolver addresses repeat");
            }
            resolvers.push(addr);
        }
    }
    if resolvers.is_empty() {
        return refuse(RESOLVER, "not 1 to 2 resolver addresses");
    }
    Ok(resolvers)
}

/// The bytes one TXT question under `name` carries: the engine's `xdns.NewDomain(...).Capacity()`
/// (`Vendor/Xray-core/transport/internet/finalmask/xdns/domain.go`), or none where it refuses the
/// domain. `name` is ASCII, which the engine's IDNA step leaves as written.
pub(crate) fn capacity(name: &str, len_limit: i64, label_limit: i64, edns0: i64) -> Option<i64> {
    if name.contains("..")
        || !(0..=255).contains(&len_limit)
        || !(0..=63).contains(&label_limit)
        || (edns0 != 0 && !(512..=16384).contains(&edns0))
    {
        return None;
    }
    let ascii = name.trim_matches('.');
    if ascii.is_empty()
        || ascii
            .split('.')
            .any(|label| label.is_empty() || label.len() > 63)
    {
        return None;
    }
    let wire = i64::try_from(ascii.len()).ok()? + 1; // with the root label's dot
    if wire > 255 || len_limit < wire + 1 {
        return None;
    }
    let room = len_limit - wire - 1;
    let (labels, left) = (room / (label_limit + 1), room % (label_limit + 1));
    let encoded = labels * label_limit + if left > 1 { left - 1 } else { 0 };
    let carried = encoded * 5 / 8; // base32 without padding
    (carried >= 17).then_some(carried)
}

/// How many questions one mKCP segment of `mtu` bytes takes at a question capacity: one behind a
/// 12-byte header, or fragments behind 15 bytes each (xdns/client.go).
pub(crate) fn questions(mtu: i64, capacity: i64) -> Option<i64> {
    if capacity <= 15 || !(0..=i64::from(i32::MAX)).contains(&mtu) {
        return None;
    }
    if mtu <= capacity - 12 {
        return Some(1);
    }
    let room = capacity - 15;
    Some((mtu + room - 1) / room)
}

/// An IP literal written exactly as it prints, with no zone and not IPv4-mapped, so one address
/// has one spelling.
fn canonical_ip(text: &str) -> Option<IpAddr> {
    let addr = text.parse::<IpAddr>().ok()?;
    let mapped = matches!(addr, IpAddr::V6(v6) if v6.to_ipv4_mapped().is_some());
    (!mapped && addr.to_string() == text).then_some(addr)
}

/// The accepted resolver spellings: udp://IPv4, udp://IPv4:53, udp://[IPv6], udp://[IPv6]:53,
/// IPv4, IPv4:53 and [IPv6]:53.
fn resolver_addr(text: &str) -> Option<IpAddr> {
    let (rest, scheme) = match text.strip_prefix("udp://") {
        Some(rest) => (rest, true),
        None => (text, false),
    };
    if let Some(bracketed) = rest.strip_prefix('[') {
        let (host, port) = bracketed.split_once(']')?;
        let addr = canonical_ip(host)?;
        return (addr.is_ipv6() && (port == ":53" || (port.is_empty() && scheme))).then_some(addr);
    }
    // A bare IPv6 literal is refused: Xray's builder takes its last group for a port.
    if let Some(addr) = canonical_ip(rest) {
        return addr.is_ipv4().then_some(addr);
    }
    canonical_ip(rest.strip_suffix(":53")?).filter(IpAddr::is_ipv4)
}

const DOCUMENTATION_V4: [(Ipv4Addr, u32); 3] = [
    (Ipv4Addr::new(192, 0, 2, 0), 24),
    (Ipv4Addr::new(198, 51, 100, 0), 24),
    (Ipv4Addr::new(203, 0, 113, 0), 24),
];
const DOCUMENTATION_V6: [(Ipv6Addr, u32); 1] =
    [(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 0), 32)];
// Benchmarking, IETF protocol assignments and 6to4 relays.
const SPECIAL_V4: [(Ipv4Addr, u32); 3] = [
    (Ipv4Addr::new(198, 18, 0, 0), 15),
    (Ipv4Addr::new(192, 0, 0, 0), 24),
    (Ipv4Addr::new(192, 88, 99, 0), 24),
];
// NAT64, Teredo, 6to4, ORCHID, ORCHIDv2, discard-only and unique local.
const SPECIAL_V6: [(Ipv6Addr, u32); 8] = [
    (Ipv6Addr::new(0x64, 0xff9b, 0, 0, 0, 0, 0, 0), 96),
    (Ipv6Addr::new(0x64, 0xff9b, 1, 0, 0, 0, 0, 0), 48),
    (Ipv6Addr::new(0x2001, 0, 0, 0, 0, 0, 0, 0), 32),
    (Ipv6Addr::new(0x2002, 0, 0, 0, 0, 0, 0, 0), 16),
    (Ipv6Addr::new(0x2001, 0x10, 0, 0, 0, 0, 0, 0), 28),
    (Ipv6Addr::new(0x2001, 0x20, 0, 0, 0, 0, 0, 0), 28),
    (Ipv6Addr::new(0x100, 0, 0, 0, 0, 0, 0, 0), 64),
    (Ipv6Addr::new(0xfc00, 0, 0, 0, 0, 0, 0, 0), 7),
];

/// An address the server or a resolver may have: Go's `xdnsPublicAddress`, which is
/// `isNonPublicIP` (`client_policy.go`) and `xdnsSpecialRanges`. Tests may take the
/// documentation ranges as public.
pub(crate) fn public_address(addr: IpAddr, documentation_is_public: bool) -> bool {
    match addr {
        IpAddr::V4(v4) => {
            let bits = u32::from(v4);
            let within = |ranges: &[(Ipv4Addr, u32)]| {
                ranges
                    .iter()
                    .any(|(net, len)| (bits ^ u32::from(*net)) >> (32 - len) == 0)
            };
            if within(&DOCUMENTATION_V4) {
                return documentation_is_public;
            }
            let [a, b, _, _] = v4.octets();
            let non_public = a == 0 // "this network"
                || (a == 100 && (64..=127).contains(&b)) // carrier-grade NAT
                || a >= 224 // multicast, reserved and broadcast
                || v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local();
            !non_public && !within(&SPECIAL_V4)
        }
        IpAddr::V6(v6) => {
            let bits = u128::from(v6);
            let within = |ranges: &[(Ipv6Addr, u32)]| {
                ranges
                    .iter()
                    .any(|(net, len)| (bits ^ u128::from(*net)) >> (128 - len) == 0)
            };
            if within(&DOCUMENTATION_V6) {
                return documentation_is_public;
            }
            let non_public = v6.to_ipv4_mapped().is_some()
                || v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || (v6.segments()[0] & 0xffc0) == 0xfe80; // link-local
            !non_public && !within(&SPECIAL_V6)
        }
    }
}
