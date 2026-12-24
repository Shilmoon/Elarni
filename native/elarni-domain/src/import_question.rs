//! The question every app asks before it adds something from a link or a file: what will be
//! added, and from which address. It is answered here once, without the network, and the apps
//! only show it. The core's importer reads the servers, so a text that is no subscription and no
//! routing profile is asked about twice: first alone, then with the importer's `profiles` and
//! `directives`.

use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;

use percent_encoding::percent_decode_str;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::client_input::{ClientInputKind, normalize_client_input};
use crate::dns_names::canonical_query_name;
use crate::model::{PacketBackend, RuntimeOptions};
use crate::profile::{
    POLICY_GROUP_IMPORT_V1, compile_profile, copies_overfill_reply, host_key, profile_endpoints,
};
use crate::routing::{RoutingImport, decode_routing};
use crate::shown_host::{ShownHost, shown_host, shown_origin};

/// How many addresses a question about several servers names; the rest are a number.
const LISTED: usize = 3;
/// How many places a profile's own hosts may lead one server to.
const LED: usize = 64;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ImportQuestionRequest {
    text: String,
    /// What importClientProfiles read from the same text, after the answer `link`.
    profiles: Option<Vec<ImportedProfile>>,
    /// What it read beside them, routing links among others.
    #[serde(default)]
    directives: Option<Vec<String>>,
}

#[derive(Debug, Deserialize)]
struct ImportedProfile {
    #[serde(default)]
    name: String,
    #[serde(default)]
    config: Value,
    /// A Telegram proxy's link, in place of a config.
    #[serde(default)]
    url: String,
}

#[derive(Debug, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", rename_all = "camelCase")]
pub(crate) enum ImportQuestion {
    /// The importer has to read the text; ask again with its `profiles`.
    Link,
    Subscription {
        addresses: [ShownHost; 1],
    },
    Servers {
        count: usize,
        /// The first server's own address, then those that mix alphabets, so the warning about one
        /// never speaks of an address that is not shown, then the other different ones, in order.
        addresses: Vec<ShownHost>,
        /// How many different addresses are not in `addresses`.
        more: usize,
        /// One server's protocol and the name the link gives it.
        #[serde(skip_serializing_if = "Option::is_none")]
        detail: Option<String>,
        /// The routing profile that comes with the servers.
        #[serde(skip_serializing_if = "Option::is_none")]
        routing: Option<RoutingName>,
    },
    Routing(RoutingName),
    /// The link turns the routing profile off.
    RoutingOff,
}

/// A routing profile by its own name, when it has one.
#[derive(Debug, PartialEq, Eq, Serialize)]
pub(crate) struct RoutingName {
    #[serde(skip_serializing_if = "Option::is_none")]
    name: Option<String>,
}

/// The question about [request], or None for a text that adds nothing: the app then says that it
/// could not be imported and asks nothing.
pub(crate) fn import_question(request: &ImportQuestionRequest) -> Option<ImportQuestion> {
    let input = normalize_client_input(&request.text).ok()?;
    if let Ok(routing) = decode_routing(&input.text) {
        return Some(match routing {
            RoutingImport::Off => ImportQuestion::RoutingOff,
            routing => ImportQuestion::Routing(RoutingName::of(&routing)),
        });
    }
    if input.kind == ClientInputKind::Subscription {
        return Some(ImportQuestion::Subscription {
            addresses: [shown_origin(&input.text)?],
        });
    }
    match &request.profiles {
        None => Some(ImportQuestion::Link),
        Some(profiles) => servers(profiles, request.directives.as_deref().unwrap_or(&[])),
    }
}

impl RoutingName {
    fn of(routing: &RoutingImport) -> Self {
        let name = match routing {
            RoutingImport::Add { profile, .. } => one_line(profile.name.as_deref().unwrap_or("")),
            RoutingImport::Off => String::new(),
        };
        Self {
            name: (!name.is_empty()).then_some(name),
        }
    }
}

/// The routing profile the apps import with a list of servers: the last one that can be read, of
/// the links addressed to Elarni when there are any.
fn routing_beside(directives: &[String]) -> Option<RoutingName> {
    let own = |link: &&String| link.starts_with("elarni://routing/");
    let addressed = directives.iter().any(|link| own(&link));
    directives
        .iter()
        .rev()
        .filter(|link| !addressed || own(link))
        .filter(|link| {
            ["happ://routing/", "incy://routing/", "elarni://routing/"]
                .iter()
                .any(|scheme| link.starts_with(scheme))
        })
        .find_map(|link| decode_routing(link).ok())
        .map(|routing| RoutingName::of(&routing))
}

fn servers(profiles: &[ImportedProfile], directives: &[String]) -> Option<ImportQuestion> {
    let mut count = 0;
    // The servers' own addresses come before every place a profile leads them to, so that no list
    // of such places can push one out of sight.
    let (mut hosts, mut led) = (Vec::new(), Vec::new());
    let mut detail = None;
    for profile in profiles {
        // The compiler refuses a profile without an address, and the import leaves it out.
        let own = server_hosts(profile);
        if own.is_empty() {
            continue;
        }
        count += 1;
        detail = Some(described(profile));
        let answers = OwnHosts::of(&profile.config);
        led.extend(own.iter().flat_map(|host| answers.lead(host)));
        hosts.extend(own);
    }
    // What is no name and no address is never told, as it can be a link with its keys. A server's
    // own is counted, since the compiler takes it; no lookup finds one that a profile leads to.
    let untold: BTreeSet<&String> = hosts
        .iter()
        .filter(|host| shown_host(host).is_none())
        .collect();
    let mut addresses: Vec<ShownHost> = Vec::new();
    for shown in hosts.iter().chain(&led).filter_map(|host| shown_host(host)) {
        if !addresses.contains(&shown) {
            addresses.push(shown);
        }
    }
    if addresses.is_empty() || !profiles.iter().any(usable) {
        return None;
    }
    addresses[1..].sort_by_key(|address| address.looks_like.is_none());
    let more = untold.len() + addresses.len().saturating_sub(LISTED);
    addresses.truncate(LISTED);
    Some(ImportQuestion::Servers {
        count,
        addresses,
        more,
        detail: detail.filter(|_| count == 1),
        routing: routing_beside(directives),
    })
}

/// Whether the import adds the profile: whether the compiler takes it, as the apps ask it then.
/// Automatic groups count as known; an app without them says so when it imports.
fn usable(profile: &ImportedProfile) -> bool {
    let runtime = RuntimeOptions {
        policy_group_import_version: POLICY_GROUP_IMPORT_V1,
        ..RuntimeOptions::default()
    };
    !profile.url.is_empty()
        || !copies_overfill_reply(&profile.config)
            && compile_profile(
                profile.config.clone(),
                None,
                1080,
                PacketBackend::default(),
                1500,
                &runtime,
                None,
            )
            .is_ok()
}

/// Every host the profile's servers are reached at.
fn server_hosts(profile: &ImportedProfile) -> Vec<String> {
    if !profile.url.is_empty() {
        return url::Url::parse(&profile.url)
            .ok()
            .and_then(|url| {
                url.query_pairs()
                    .find(|(key, _)| key == "server")
                    .map(|(_, server)| crate::compiler::server_host(&server).to_owned())
            })
            .into_iter()
            .collect();
    }
    profile_endpoints(&profile.config)
        .unwrap_or_default()
        .into_iter()
        .map(|endpoint| {
            // An "address:port" is read as a URL, which writes other alphabets in percent signs.
            if endpoint.endpoint_string {
                percent_decode_str(&endpoint.host)
                    .decode_utf8_lossy()
                    .into_owned()
            } else {
                endpoint.host
            }
        })
        .collect()
}

/// The hosts of a profile's DNS, which answer for its servers' names before any lookup, unless
/// the app's settings leave the profile's DNS out: the question names both.
#[derive(Default)]
struct OwnHosts {
    exact: BTreeMap<String, Vec<String>>,
    /// By the name that the ones below it end with.
    below: BTreeMap<String, Vec<String>>,
    /// What the rules lead to that only the core can match (lists, expressions, keywords): any
    /// name may be theirs. What leads nowhere blocks names, and is left out.
    other: Vec<String>,
}

/// A name as the core compares it. One it would never look up can still have an answer.
fn host_name(name: &str) -> String {
    canonical_query_name(name)
        .unwrap_or_else(|| name.strip_suffix('.').unwrap_or(name).to_lowercase())
}

impl OwnHosts {
    fn of(config: &Value) -> Self {
        let mut own = Self::default();
        for (rule, value) in config["dns"]["hosts"].as_object().into_iter().flatten() {
            let values = match value {
                Value::Array(values) => values.as_slice(),
                value => std::slice::from_ref(value),
            };
            let led = values
                .iter()
                .filter_map(Value::as_str)
                // "#3" is an answer without an address.
                .filter(|to| !to.starts_with('#'))
                .map(str::to_owned);
            if let Some(suffix) = rule.strip_prefix("domain:") {
                let suffix = host_name(suffix);
                own.exact
                    .entry(suffix.clone())
                    .or_default()
                    .extend(led.clone());
                own.below.entry(suffix).or_default().extend(led);
            } else if let Some(suffix) = rule.strip_prefix("*.") {
                own.below.entry(host_name(suffix)).or_default().extend(led);
            } else if let exact = host_key(rule)
                && !exact.contains(':')
            {
                own.exact.entry(host_name(&exact)).or_default().extend(led);
            } else {
                own.other.extend(led.filter(|to| {
                    !to.parse::<IpAddr>()
                        .is_ok_and(|to| to.is_loopback() || to.is_unspecified())
                }));
            }
        }
        own
    }

    /// Everywhere [host] is led to, through other names too.
    fn lead(&self, host: &str) -> Vec<String> {
        let (mut led, mut next) = (Vec::new(), vec![host.to_owned()]);
        while let Some(host) = next.pop() {
            let name = host_name(&host);
            let below = name
                .match_indices('.')
                .filter_map(|(dot, _)| self.below.get(&name[dot + 1..]));
            for to in self.exact.get(&name).into_iter().chain(below).flatten() {
                if led.len() < LED && !led.contains(to) {
                    led.push(to.clone());
                    next.push(to.clone());
                }
            }
        }
        if host.parse::<IpAddr>().is_err() {
            led.extend(self.other.iter().take(LED).cloned());
        }
        led
    }
}

fn outbounds(config: &Value) -> impl Iterator<Item = &Value> {
    config["outbounds"].as_array().into_iter().flatten()
}

/// "VLESS · DE Frankfurt": the protocol and the name the link gives the server. The core names a
/// server without one "VLESS · raw · tls", which says the protocol already.
fn described(profile: &ImportedProfile) -> String {
    let name = one_line(&profile.name);
    let mut protocols = outbounds(&profile.config)
        .filter_map(|outbound| outbound["protocol"].as_str())
        .filter(|protocol| crate::compiler::is_client_protocol(protocol));
    let first = protocols.next();
    let protocol = first
        .filter(|first| protocols.all(|other| other == *first))
        .map(protocol_name);
    match protocol {
        Some(protocol) if name.is_empty() => protocol.to_owned(),
        Some(protocol) if !name.starts_with(&format!("{protocol} · ")) => {
            format!("{protocol} · {name}")
        }
        _ => name,
    }
}

/// A protocol's name, as the core spells it in the names it makes (protocolNames).
fn protocol_name(protocol: &str) -> &str {
    match protocol {
        "vless" => "VLESS",
        "vmess" => "VMess",
        "trojan" => "Trojan",
        "shadowsocks" => "Shadowsocks",
        "socks" => "SOCKS",
        "http" => "HTTP",
        "hysteria" => "Hysteria2",
        "tuic" => "TUIC",
        "shadowquic" => "ShadowQUIC",
        "wireguard" => "WireGuard",
        "amneziawg" => "AmneziaWG",
        other => other,
    }
}

/// The sender's text on one line, without the characters that would draw it elsewhere or in
/// another order.
fn one_line(text: &str) -> String {
    let shown: String = text
        .chars()
        .filter(|&c| {
            c.is_whitespace()
                || !(c.is_control()
                    || matches!(c, '\u{200e}' | '\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}'))
        })
        .collect();
    shown.split_whitespace().collect::<Vec<_>>().join(" ")
}
