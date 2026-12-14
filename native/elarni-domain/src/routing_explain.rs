//! What a routing profile does, for the apps to show: its rule groups with readable labels and
//! list sizes, where a connection to a site or an address goes, which rules earlier groups take
//! first, where each DNS resolver's own lookups go, and what a typed rule means. Every decision
//! is made here; the apps only render and localize the data.
//!
//! Ported from the desktop app's former Dart routing logic (`rule_check.dart`, `profile_lists.dart`
//! and the rule helpers of `routing_overview.dart` and `routing_rules_editor.dart`); this module is
//! now the behavioural specification. The profile is read with [decode_routing], as the compiler runs it, and rule
//! prefixes are case-sensitive, as Xray's rule parser (common/geodata/rule_parser.go) and this
//! crate's own `punycode_site` read them.

use std::cmp::Reverse;
use std::collections::{BinaryHeap, HashMap, HashSet};
use std::net::{IpAddr, Ipv6Addr};
use std::sync::Arc;

use regex::Regex;
use serde::{Deserialize, Serialize};

use crate::geodata::{
    Addr, GEODATA, GeoEntries, GeoIndex, GeoListInfo, GeodataFiles, ListKind, Network,
    format_network, in_network, last_address, merge_ranges, network_range, next_address, width,
};
use crate::model::{RouteAction, RouteModel};
use crate::routing::{
    DnsType, DomainStrategy, HappRoutingProfile, ManagedDestination, RoutingError, RoutingImport,
    decode_routing,
};

/// A list rule's entries ("geosite:youtube", "geoip:ru") by kind and lowercase code; None when
/// they are not read. A code the read file lacks has empty entries.
pub type Lookup<'a> = &'a dyn Fn(ListKind, &str) -> Option<Arc<GeoEntries>>;

/// What a rule group of a routing profile does with the connections it takes.
#[derive(Clone, Copy, Debug, Deserialize, Eq, Hash, PartialEq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum RuleAction {
    Block,
    Direct,
    Proxy,
}

impl From<RouteAction> for RuleAction {
    fn from(value: RouteAction) -> Self {
        match value {
            RouteAction::Block => Self::Block,
            RouteAction::Direct => Self::Direct,
            RouteAction::Proxy => Self::Proxy,
        }
    }
}

/// One rule group: the sites and addresses it matches, each kept once as the profile writes it.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RuleGroup {
    pub action: RuleAction,
    pub sites: Vec<String>,
    pub ips: Vec<String>,
}

/// A downloaded list of a routing profile: its link and where its sites go.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct ManagedList {
    pub action: RuleAction,
    pub url: String,
}

/// A resolver of a routing profile as the compiler runs it: DoH with its URL, or DoU with its IP.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ProfileResolver {
    pub kind: DnsType,
    pub address: String,
    pub bootstrap_ips: Vec<String>,
    /// Its own sites; None when it is asked for every name in turn.
    pub domains: Option<Vec<String>>,
    /// The links of the downloaded DNS lists whose sites it answers too.
    pub lists: Vec<String>,
}

/// A routing profile as the explanations read it.
#[derive(Clone, Debug, PartialEq)]
pub struct RoutingRules {
    /// The rule groups in the order they run; one with no rules is left out.
    pub groups: Vec<RuleGroup>,
    /// The downloaded lists that route sites, in the profile's order: the core checks them
    /// after every rule of [groups] (merge_managed_routing).
    pub managed: Vec<ManagedList>,
    /// Whether a connection no rule takes goes to the server.
    pub proxy_fallback: bool,
    /// The resolvers in the order the core has them (remote, then domestic, or as listed).
    pub resolvers: Vec<ProfileResolver>,
    /// The names the network's own resolver is asked for first, as the profile writes them.
    pub system_names: Vec<String>,
    /// Fixed addresses by name, as the compiler writes them (canonical names, "*." wildcards,
    /// rule keys in lower case; sorted).
    pub hosts: Vec<(String, String)>,
    pub fake_dns: bool,
    pub domain_strategy: DomainStrategy,
}

fn kept_once(items: &[String]) -> Vec<String> {
    let mut seen = HashSet::new();
    items
        .iter()
        .filter(|item| seen.insert(item.as_str()))
        .cloned()
        .collect()
}

impl RoutingRules {
    /// The profile [text] holds, read with [decode_routing]: what it refuses is no profile.
    pub fn parse(text: &str) -> Result<Self, RoutingError> {
        match decode_routing(text)? {
            RoutingImport::Add {
                profile,
                route_model,
                ..
            } => Ok(Self::read(&profile, &route_model)),
            RoutingImport::Off => Err(RoutingError::InvalidJson),
        }
    }

    /// No profile: no rules, and what no rule takes goes to the server.
    pub fn empty() -> Self {
        Self {
            groups: Vec::new(),
            managed: Vec::new(),
            proxy_fallback: true,
            resolvers: Vec::new(),
            system_names: Vec::new(),
            hosts: Vec::new(),
            fake_dns: false,
            domain_strategy: DomainStrategy::IPIfNonMatch,
        }
    }

    fn read(profile: &HappRoutingProfile, model: &RouteModel) -> Self {
        let mut groups = Vec::new();
        for action in profile.route_order.actions() {
            let (sites, ips) = match action {
                RouteAction::Block => (&profile.block_sites, &profile.block_ip),
                RouteAction::Direct => (&profile.direct_sites, &profile.direct_ip),
                RouteAction::Proxy => (&profile.proxy_sites, &profile.proxy_ip),
            };
            if sites.is_empty() && ips.is_empty() {
                continue;
            }
            groups.push(RuleGroup {
                action: action.into(),
                sites: kept_once(sites),
                ips: kept_once(ips),
            });
        }
        let mut managed = Vec::new();
        for source in &profile.managed_sources {
            let action = match source.destination {
                ManagedDestination::Dns => continue,
                ManagedDestination::Block => RuleAction::Block,
                ManagedDestination::Direct => RuleAction::Direct,
                ManagedDestination::Proxy => RuleAction::Proxy,
            };
            managed.push(ManagedList {
                action,
                url: source.url.clone(),
            });
        }
        let resolvers = Self::read_resolvers(profile, model);
        Self {
            groups,
            managed,
            proxy_fallback: profile.global_proxy,
            resolvers,
            system_names: profile
                .dns_lookups
                .as_ref()
                .and_then(|lookups| lookups.system_domains.clone())
                .unwrap_or_default(),
            hosts: model
                .static_hosts
                .iter()
                .flat_map(|(name, addresses)| {
                    addresses
                        .iter()
                        .map(move |address| (name.clone(), address.clone()))
                })
                .collect(),
            fake_dns: profile.fake_dns,
            domain_strategy: profile.domain_strategy,
        }
    }
}

impl RoutingRules {
    /// Legacy DNS lists belong to Domestic. Versioned lists have explicit owners.
    fn read_resolvers(profile: &HappRoutingProfile, model: &RouteModel) -> Vec<ProfileResolver> {
        let Some(policy) = model.dns_policy.as_ref() else {
            return Vec::new();
        };
        let dns_sources: Vec<_> = profile
            .managed_sources
            .iter()
            .filter(|source| source.destination == ManagedDestination::Dns)
            .collect();
        let kinds: Vec<DnsType> = match &profile.dns_lookups {
            Some(lookups) => lookups.resolvers.iter().map(|row| row.kind).collect(),
            None => vec![profile.remote_dns_type, profile.domestic_dns_type],
        };
        let mut resolvers: Vec<ProfileResolver> = policy
            .ordered()
            .into_iter()
            .zip(kinds)
            .map(|(lookup, kind)| ProfileResolver {
                kind,
                address: lookup.address,
                bootstrap_ips: lookup.bootstrap_ips,
                domains: lookup.domains,
                lists: dns_sources
                    .iter()
                    .filter(|source| lookup.lists.contains(&source.id))
                    .map(|source| source.url.clone())
                    .collect(),
            })
            .collect();
        if policy.lookups.is_empty()
            && let Some(home) = resolvers.get_mut(1)
        {
            home.lists
                .extend(dns_sources.iter().map(|source| source.url.clone()));
        }
        resolvers
    }
}

/// A rule that matches what is checked, and the group it is in.
#[derive(Clone, Debug, Eq, Hash, PartialEq, Serialize)]
pub struct RuleHit {
    pub action: RuleAction,
    pub rule: String,
}

impl RuleHit {
    pub fn new(action: RuleAction, rule: &str) -> Self {
        Self {
            action,
            rule: rule.to_owned(),
        }
    }
}

/// What the check cannot tell from the name alone.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum CheckNote {
    /// No site rule takes the name: Xray resolves it and checks its address against the
    /// network rules next.
    AddressNext,
    /// A network rule before the match is checked against the resolved address first, and may
    /// take the name.
    AddressFirst,
}

/// Where a connection to the checked site or address goes.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RuleCheck {
    pub action: RuleAction,
    /// The rule that takes it; None when no rule does and it goes where everything else goes.
    pub hit: Option<RuleHit>,
    /// The first rule of each later group that also matches it.
    pub also_match: Vec<RuleHit>,
    /// Rules before the decision whose contents the check cannot see: lists not read,
    /// downloaded domain lists, ext: files.
    pub unchecked: Vec<String>,
    pub note: Option<CheckNote>,
    /// Whether an earlier unevaluated rule, downloaded list or resolved-address check could
    /// change [action].
    pub uncertain: bool,
}

/// A checked site or address, as a connection names it.
#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum Target {
    Name(String),
    Address(IpAddr),
}

fn strip_scheme(text: &str) -> Option<&str> {
    let bytes = text.as_bytes();
    if !bytes.first().is_some_and(u8::is_ascii_alphabetic) {
        return None;
    }
    let mut end = 1;
    while end < bytes.len()
        && (bytes[end].is_ascii_alphanumeric() || matches!(bytes[end], b'+' | b'.' | b'-'))
    {
        end += 1;
    }
    text[end..].strip_prefix("://")
}

fn is_port(text: &str) -> bool {
    text.strip_prefix(':').is_some_and(|digits| {
        (1..=5).contains(&digits.len()) && digits.bytes().all(|b| b.is_ascii_digit())
    })
}

/// The site name or address [input] is, as a connection names it: without a scheme, user,
/// path, port or final dot; a name in lower case with each label of other scripts in punycode,
/// as TLS and DNS carry it. None when it is neither.
pub fn check_target(input: &str) -> Option<Target> {
    let mut text = input.trim();
    let scheme = strip_scheme(text);
    if let Some(rest) = scheme {
        text = rest;
    }
    if let Some(end) = text.find(['/', '?', '#']) {
        text = &text[..end];
    }
    // A link may name a user before its host.
    if scheme.is_some()
        && let Some(at) = text.rfind('@')
    {
        text = &text[at + 1..];
    }
    if let Some(rest) = text.strip_prefix('[') {
        // [IPv6] or [IPv6]:port.
        let close = rest.find(']')?;
        let port = &rest[close + 1..];
        if !port.is_empty() && !is_port(port) {
            return None;
        }
        return rest[..close].parse().ok().map(Target::Address);
    }
    let mut host = text;
    // One colon parts a host from its port; a bare IPv6 address has more.
    if let Some(colon) = text.find(':')
        && Some(colon) == text.rfind(':')
    {
        if !is_port(&text[colon..]) {
            return None;
        }
        host = &text[..colon];
    }
    let host = host.strip_suffix(['.', '。', '．', '｡']).unwrap_or(host);
    if host.is_empty() {
        return None;
    }
    if let Ok(address) = host.parse::<IpAddr>() {
        return Some(Target::Address(address));
    }
    wire_name(host).map(Target::Name)
}

/// What a host name cannot hold (the URL standard's forbidden domain code points, which the
/// compiler's url::Host::parse refuses).
fn forbidden(c: char) -> bool {
    matches!(
        c,
        '\u{0}'
            ..='\u{20}'
                | '#'
                | '%'
                | '/'
                | ':'
                | '<'
                | '>'
                | '?'
                | '@'
                | '['
                | '\\'
                | ']'
                | '^'
                | '|'
                | '\u{7f}'
    )
}

/// [name] in lower case, with each label of other scripts in punycode ("xn--"), as the
/// compiler's punycode_site writes a site rule (url::Host::parse) and TLS and DNS carry a name.
/// None when it cannot be a host name.
fn wire_name(name: &str) -> Option<String> {
    if name.chars().any(forbidden) {
        return None;
    }
    if name.is_ascii() {
        return Some(name.to_ascii_lowercase());
    }
    match url::Host::parse(name) {
        Ok(url::Host::Domain(domain)) if !domain.is_empty() => Some(domain),
        _ => None,
    }
}

/// How a site rule matches, as Xray parses it.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum SiteKind {
    /// keyword:, and a rule without a known prefix: any name that contains it.
    Plain,
    Keyword,
    Domain,
    Full,
    Regexp,
    Dotless,
    Geosite,
    Ext,
}

/// Site [rule] as the core reads it once the compiler wrote it: punycode_site writes a
/// domain:, full:, keyword: or plain name of other scripts in punycode, compile_routes writes
/// domain:.ru as domain:ru, and the core compares those in lower case.
fn site_rule(rule: &str) -> (SiteKind, String) {
    let wire = crate::routing::punycode_site(rule.trim());
    let Some((prefix, value)) = wire.split_once(':') else {
        return (SiteKind::Plain, wire.to_lowercase());
    };
    match prefix {
        // Happ suffix lists write domain:.ru.
        "domain" => (
            SiteKind::Domain,
            value.strip_prefix('.').unwrap_or(value).to_lowercase(),
        ),
        "full" => (SiteKind::Full, value.to_lowercase()),
        "keyword" => (SiteKind::Keyword, value.to_lowercase()),
        "regexp" => (SiteKind::Regexp, value.to_owned()),
        "dotless" => (SiteKind::Dotless, value.to_owned()),
        "geosite" => (SiteKind::Geosite, value.to_owned()),
        "ext" | "ext-site" | "ext-domain" => (SiteKind::Ext, value.to_owned()),
        // An unknown prefix is part of a plain rule.
        _ => (SiteKind::Plain, wire.to_lowercase()),
    }
}

/// A geosite rule's lowercase code and attributes ("google@cn").
fn geosite(value: &str) -> (String, Vec<String>) {
    let lower = value.to_lowercase();
    let mut parts = lower.split('@').map(str::to_owned);
    let code = parts.next().unwrap_or_default();
    (code, parts.collect())
}

fn reg_exp(pattern: &str) -> Option<Regex> {
    Regex::new(pattern).ok()
}

/// The pattern the core makes of dotless:[value]; None when it refuses it.
fn dotless(value: &str) -> Option<Regex> {
    if value.is_empty() {
        reg_exp("^[^.]*$")
    } else if value.contains('.') {
        None
    } else {
        reg_exp(&format!("^[^.]*{value}[^.]*$"))
    }
}

/// Whether site [rule] matches [name] (as [check_target] writes it), as Xray parses a routing
/// domain rule; None when the check cannot see its contents.
pub(crate) fn site_matches(rule: &str, name: &str, entries: Lookup) -> Option<bool> {
    let (kind, value) = site_rule(rule);
    match kind {
        SiteKind::Geosite => {
            let (code, attributes) = geosite(&value);
            entries(ListKind::Sites, &code).map(|list| list.matches_name(name, &attributes))
        }
        SiteKind::Ext => None,
        SiteKind::Regexp => reg_exp(&value).map(|pattern| pattern.is_match(name)),
        SiteKind::Dotless => dotless(&value).map(|pattern| pattern.is_match(name)),
        SiteKind::Domain => Some(
            name == value
                || name
                    .strip_suffix(value.as_str())
                    .is_some_and(|head| head.ends_with('.')),
        ),
        SiteKind::Full => Some(name == value),
        SiteKind::Plain | SiteKind::Keyword => Some(name.contains(value.as_str())),
    }
}

/// One entry of a group's network rules, as the core parses it (ParseIPRules): a ! before the
/// rule or the list's code inverts it.
struct IpEntry {
    text: String,
    inverted: bool,
    /// Whether it is a list (geoip:, ext:); else a network.
    is_list: bool,
    /// A read list's networks; None for a list the check cannot see.
    list: Option<Arc<GeoEntries>>,
    /// A network's; None for a list, or a network the core refuses.
    network: Option<Network>,
}

impl IpEntry {
    fn known(&self) -> bool {
        self.list.is_some() || self.network.is_some()
    }

    /// Whether its networks hold [address].
    fn holds(&self, address: Addr) -> bool {
        match (&self.network, &self.list) {
            (Some(network), _) => in_network(address, network.address, network.prefix),
            (_, Some(list)) => list.holds(address),
            _ => false,
        }
    }

    /// Its networks of the family as sorted ranges.
    fn ranges(&self, v6: bool) -> Vec<(u128, u128)> {
        match (&self.network, &self.list) {
            (Some(network), _) if network.address.v6 == v6 => {
                vec![network_range(network.address, network.prefix)]
            }
            (Some(_), _) => Vec::new(),
            (_, Some(list)) => list.ranges(v6).to_vec(),
            _ => Vec::new(),
        }
    }

    fn has_ranges(&self, v6: bool) -> bool {
        match (&self.network, &self.list) {
            (Some(network), _) => network.address.v6 == v6,
            (_, Some(list)) => !list.ranges(v6).is_empty(),
            _ => false,
        }
    }
}

/// Whether network [rule] takes what is outside it, as the core reads a ! before the rule and
/// one before a geoip list's code ("geoip:!cn"); each further ! turns it back.
pub fn is_inverted_rule(rule: &str) -> bool {
    let mut text = rule.trim();
    let mut inverted = false;
    while let Some(rest) = text.strip_prefix('!') {
        inverted = !inverted;
        text = rest;
    }
    let Some((prefix, rest)) = text.split_once(':') else {
        return inverted;
    };
    if !matches!(prefix, "geoip" | "ext" | "ext-ip") {
        return inverted;
    }
    // ext:<file>:<code>
    let mut code = rest;
    if prefix != "geoip" {
        code = &code[code.find(':').map_or(0, |colon| colon + 1)..];
    }
    while let Some(rest) = code.strip_prefix('!') {
        inverted = !inverted;
        code = rest;
    }
    inverted
}

fn ip_entry(rule: &str, entries: Lookup) -> IpEntry {
    let mut text = rule.trim();
    let mut inverted = false;
    while let Some(rest) = text.strip_prefix('!') {
        inverted = !inverted;
        text = rest;
    }
    let geoip = text.starts_with("geoip:");
    let list = if geoip {
        Some(6)
    } else if text.starts_with("ext:") || text.starts_with("ext-ip:") {
        // ext:<file>:<code>
        let first = text.find(':').unwrap_or(0);
        Some(
            text[first + 1..]
                .find(':')
                .map_or(0, |second| first + second + 2),
        )
    } else {
        None
    };
    let Some(start) = list else {
        return IpEntry {
            text: rule.to_owned(),
            inverted,
            is_list: false,
            list: None,
            network: cidr(text),
        };
    };
    // Only the code is lowercased: a file name before it may change length in lower case.
    let lower = if start == 0 {
        String::new()
    } else {
        text[start..].to_lowercase()
    };
    let mut code = lower.as_str();
    while let Some(rest) = code.strip_prefix('!') {
        inverted = !inverted;
        code = rest;
    }
    IpEntry {
        text: rule.to_owned(),
        inverted,
        is_list: true,
        list: if geoip && !code.is_empty() {
            entries(ListKind::Networks, code)
        } else {
            None
        },
        network: None,
    }
}

/// The network [text] names, as the core's parseCIDR reads it: an address alone is itself, an
/// IPv4-mapped IPv6 address is IPv4, and a prefix past the address's bits is refused (None).
fn cidr(text: &str) -> Option<Network> {
    let (host, bits) = text.split_once('/').unwrap_or((text, ""));
    let host = host
        .strip_prefix('[')
        .and_then(|host| host.strip_suffix(']'))
        .unwrap_or(host);
    let address = Addr::unmapped(host.trim().parse().ok()?);
    if bits.is_empty() {
        return Some(Network {
            address,
            prefix: address.width(),
        });
    }
    if !bits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let prefix = bits.parse::<u32>().ok()?;
    (prefix <= address.width()).then_some(Network { address, prefix })
}

/// A group's network rules as the core builds them into one matcher (buildOptimizedIPMatcher):
/// its networks, its inverted networks, its lists and its inverted lists are four sets, and the
/// rule takes an address one of them takes. An inverted set takes an address outside every one
/// of its networks, of a family it holds networks of (HeuristicIPMatcher).
struct IpRule {
    entries: Vec<IpEntry>,
}

impl IpRule {
    fn new(rules: &[String], entries: Lookup) -> Self {
        Self {
            entries: rules.iter().map(|rule| ip_entry(rule, entries)).collect(),
        }
    }

    /// The entries of a set, with their places.
    fn set(&self, list: bool, inverted: bool) -> Vec<(usize, &IpEntry)> {
        self.entries
            .iter()
            .enumerate()
            .filter(|(_, entry)| entry.is_list == list && entry.inverted == inverted)
            .collect()
    }

    /// Whether a set takes [address]; None when an entry the check cannot see decides.
    fn takes(set: &[(usize, &IpEntry)], address: Addr, inverted: bool) -> Option<bool> {
        if set.is_empty() {
            return Some(false);
        }
        let held = set.iter().any(|(_, entry)| entry.holds(address));
        let known = set.iter().all(|(_, entry)| entry.known());
        if !inverted {
            return if held {
                Some(true)
            } else if known {
                Some(false)
            } else {
                None
            };
        }
        if held {
            return Some(false);
        }
        if !known {
            return None;
        }
        Some(set.iter().any(|(_, entry)| entry.has_ranges(address.v6)))
    }

    /// Whether the rule takes [address] (None when the check cannot tell), and the place of its
    /// first entry that takes it.
    fn matches(&self, address: Addr) -> (Option<bool>, Option<usize>) {
        let mut takes = [[Some(false); 2]; 2];
        for list in [false, true] {
            for inverted in [false, true] {
                takes[usize::from(list)][usize::from(inverted)] =
                    Self::takes(&self.set(list, inverted), address, inverted);
            }
        }
        if takes.iter().flatten().any(|take| *take == Some(true)) {
            for (index, entry) in self.entries.iter().enumerate() {
                let takes_it = if entry.inverted {
                    takes[usize::from(entry.is_list)][1] == Some(true)
                } else {
                    entry.holds(address)
                };
                if takes_it {
                    return (Some(true), Some(index));
                }
            }
        }
        let unknown = takes.iter().flatten().any(Option::is_none);
        (if unknown { None } else { Some(false) }, None)
    }
}

/// Whether the network rules of one routing rule take [address]; None when a list the check
/// cannot see decides.
pub(crate) fn network_rules_take(
    rules: &[String],
    address: IpAddr,
    entries: Lookup,
) -> Option<bool> {
    IpRule::new(rules, entries)
        .matches(Addr::unmapped(address))
        .0
}

fn found(
    action: RuleAction,
    rule: &str,
    hit: &mut Option<RuleHit>,
    also: &mut Vec<RuleHit>,
    group_matched: &mut bool,
) {
    match hit {
        None => *hit = Some(RuleHit::new(action, rule)),
        Some(first) if !*group_matched && action != first.action => {
            also.push(RuleHit::new(action, rule));
        }
        Some(_) => {}
    }
    *group_matched = true;
}

/// Where a connection to [input] goes under [rules], checked as Xray's router checks it: groups
/// in order, each group's site rules before its network rules; a name matches only site rules
/// and an address only network rules, while the domain strategy says when a name's address is
/// looked at, which the check cannot know. None when [input] is no site or address.
pub fn check_route(input: &str, rules: &RoutingRules, entries: Lookup) -> Option<RuleCheck> {
    let target = check_target(input)?;
    Some(check_target_route(&target, rules, entries))
}

fn check_target_route(target: &Target, rules: &RoutingRules, entries: Lookup) -> RuleCheck {
    let mut hit = None;
    let mut also = Vec::new();
    let mut unchecked = Vec::new();
    let mut unchecked_actions = Vec::new();
    let mut ip_actions = Vec::new();
    let mut earlier_ip_actions = Vec::new();
    let (mut network_rules_before, mut network_rules) = (false, false);
    for group in &rules.groups {
        let mut group_matched = false;
        let mut group_unchecked = Vec::new();
        match target {
            Target::Name(name) => {
                for rule in &group.sites {
                    match site_matches(rule, name, entries) {
                        Some(true) => {
                            found(group.action, rule, &mut hit, &mut also, &mut group_matched);
                        }
                        None if hit.is_none() => group_unchecked.push(rule.clone()),
                        _ => {}
                    }
                }
            }
            Target::Address(address) if !group.ips.is_empty() => {
                let rule = IpRule::new(&group.ips, entries);
                let (matches, by) = rule.matches(Addr::unmapped(*address));
                if hit.is_none() && matches.is_none() {
                    for entry in &rule.entries {
                        if !entry.known() {
                            group_unchecked.push(entry.text.clone());
                        }
                    }
                }
                if let Some(by) = by {
                    found(
                        group.action,
                        &rule.entries[by].text,
                        &mut hit,
                        &mut also,
                        &mut group_matched,
                    );
                }
            }
            Target::Address(_) => {}
        }
        // Unread rules in a group that already matched cannot change its outcome.
        if !group_matched && !group_unchecked.is_empty() {
            unchecked.extend(group_unchecked);
            unchecked_actions.push(group.action);
        }
        if !group.ips.is_empty() {
            network_rules = true;
            ip_actions.push(group.action);
            if hit.is_none() {
                network_rules_before = true;
                earlier_ip_actions.push(group.action);
            }
        }
    }
    let name = matches!(target, Target::Name(_));
    // The core checks downloaded lists after every rule above, and only it knows their sites.
    if name && hit.is_none() {
        for list in &rules.managed {
            unchecked.push(list.url.clone());
            unchecked_actions.push(list.action);
        }
    }
    let strategy = rules.domain_strategy;
    let action = hit.as_ref().map_or(
        if rules.proxy_fallback {
            RuleAction::Proxy
        } else {
            RuleAction::Direct
        },
        |hit| hit.action,
    );
    let note = if !name || strategy == DomainStrategy::AsIs {
        None
    } else if hit.is_none() && network_rules {
        Some(CheckNote::AddressNext)
    } else if hit.is_some() && strategy == DomainStrategy::IPOnDemand && network_rules_before {
        Some(CheckNote::AddressFirst)
    } else {
        None
    };
    let uncertain = unchecked_actions
        .iter()
        .any(|&candidate| candidate != action)
        || (note == Some(CheckNote::AddressFirst)
            && earlier_ip_actions
                .iter()
                .any(|&candidate| candidate != action))
        || (note == Some(CheckNote::AddressNext)
            && ip_actions.iter().any(|&candidate| candidate != action));
    RuleCheck {
        action,
        hit,
        also_match: also,
        unchecked,
        note,
        uncertain,
    }
}

/// One name or network an earlier group takes, with the rule that takes it.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct OverlapExample {
    pub item: String,
    pub hit: RuleHit,
}

/// What groups checked earlier take of a rule in a later group.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Overlap {
    /// Whether the rule holds sites; else networks.
    pub sites: bool,
    /// How many sites or networks of the rule go to an earlier group first: each of its sites
    /// or networks an earlier group takes whole, and inside one it takes only part of, each name
    /// or network an earlier rule takes.
    pub taken: usize,
    /// How many of the rule's sites or networks an earlier group takes whole: a site with every
    /// name under it, a network with every address.
    pub whole: usize,
    /// How many of them could be checked.
    pub checked: usize,
    /// Whether every one could: a list's name patterns cannot be listed.
    pub complete: bool,
    /// The first few taken, each with the rule that takes it.
    pub examples: Vec<OverlapExample>,
}

impl Overlap {
    /// Whether the rule takes nothing at all.
    pub fn never(&self) -> bool {
        self.complete && self.checked > 0 && self.whole == self.checked
    }
}

/// A rule names a list: its kind, lowercase code, and lowercase attributes. geosite:code@attr,
/// geoip:code; a ! inverts a network list, before the code or the whole rule.
fn list_rule(rule: &str) -> Option<(ListKind, String, Vec<String>)> {
    let text = rule.trim();
    let (kind, rest) = match text.strip_prefix("geosite:") {
        Some(rest) => (ListKind::Sites, rest),
        None => (
            ListKind::Networks,
            text.trim_start_matches('!').strip_prefix("geoip:")?,
        ),
    };
    let bare = if kind == ListKind::Networks {
        rest.trim_start_matches('!')
    } else {
        rest
    };
    let end = bare.find('@').unwrap_or(bare.len());
    let (code, attributes) = if end > 0 {
        (&bare[..end], &bare[end..])
    } else if bare.len() < rest.len() {
        // The pattern gives the last ! to the code when nothing else is left for it.
        ("!", bare)
    } else {
        return None;
    };
    let attributes = if kind == ListKind::Sites && !attributes.is_empty() {
        attributes[1..]
            .to_lowercase()
            .split('@')
            .map(str::to_owned)
            .collect()
    } else {
        Vec::new()
    };
    Some((kind, code.to_lowercase(), attributes))
}

/// The rules of [rules] whose sites or networks a group checked before their own takes, as
/// Xray's router would: a site name against earlier site rules, a network against earlier
/// network rules. A site or network counts whole only when earlier rules take all of it: a site
/// when a domain rule it is under or a keyword it holds takes every name under it, a network
/// when earlier networks hold every address of it; else only the names and networks an earlier
/// rule names inside it count. Lists of name patterns, inverted networks and downloaded lists
/// cannot be listed, so they are left out rather than guessed. None while a list rule's entries
/// are not read. In the order of the groups, each group's site rules before its network rules.
pub fn find_overlaps(rules: &RoutingRules, entries: Lookup) -> Option<Vec<(RuleHit, Overlap)>> {
    // Every list is asked for before giving up.
    let mut unread = false;
    for group in &rules.groups {
        for rule in group.sites.iter().chain(&group.ips) {
            if let Some((kind, code, _)) = list_rule(rule)
                && entries(kind, &code).is_none()
            {
                unread = true;
            }
        }
    }
    if unread {
        return None;
    }
    let mut result: Vec<(RuleHit, Overlap)> = Vec::new();
    let mut places: HashMap<RuleHit, usize> = HashMap::new();
    let mut record = |key: RuleHit, overlap: Overlap| match places.get(&key) {
        Some(&at) => result[at].1 = overlap,
        None => {
            places.insert(key.clone(), result.len());
            result.push((key, overlap));
        }
    };
    let mut hits: Vec<RuleHit> = Vec::new();
    let mut sites = SiteCover::default();
    let mut networks = NetworkCover::default();
    for (index, group) in rules.groups.iter().enumerate() {
        let ip_rule = IpRule::new(&group.ips, entries);
        if index > 0 {
            networks.prepare();
            for rule in &group.sites {
                if let Some(overlap) = site_overlap(rule, &sites, entries, &hits) {
                    record(RuleHit::new(group.action, rule), overlap);
                }
            }
            for entry in &ip_rule.entries {
                if let Some(overlap) = network_overlap(entry, &networks, &hits) {
                    record(RuleHit::new(group.action, &entry.text), overlap);
                }
            }
        }
        for rule in &group.sites {
            sites.add(rule, hits.len(), entries);
            hits.push(RuleHit::new(group.action, rule));
        }
        let ranks: Vec<usize> = (hits.len()..hits.len() + ip_rule.entries.len()).collect();
        hits.extend(
            ip_rule
                .entries
                .iter()
                .map(|entry| RuleHit::new(group.action, &entry.text)),
        );
        networks.add(&ip_rule, &ranks);
    }
    Some(result)
}

/// What the site rules of earlier groups take, indexed to look a name up without going through
/// each rule. A rule is ranked by where the router checks it: its place in `hits`.
#[derive(Default)]
struct SiteCover {
    full: HashMap<String, usize>,
    domains: HashMap<String, usize>,
    // The names of full: and domain: rules by each name they are under.
    under: HashMap<String, Vec<String>>,
    listed: HashSet<String>,
    substrings: Vec<(String, usize)>,
    patterns: Vec<(Regex, usize)>,
    lists: Vec<(Arc<GeoEntries>, Vec<String>, usize)>,
}

fn first(a: Option<usize>, b: Option<usize>) -> Option<usize> {
    match (a, b) {
        (Some(a), Some(b)) => Some(a.min(b)),
        (a, None) => a,
        (None, b) => b,
    }
}

impl SiteCover {
    fn add(&mut self, rule: &str, order: usize, entries: Lookup) {
        let (kind, value) = site_rule(rule);
        match kind {
            SiteKind::Domain | SiteKind::Full => {
                let names = if kind == SiteKind::Full {
                    &mut self.full
                } else {
                    &mut self.domains
                };
                names.entry(value.clone()).or_insert(order);
                if self.listed.insert(value.clone()) {
                    for (dot, _) in value.match_indices('.') {
                        self.under
                            .entry(value[dot + 1..].to_owned())
                            .or_default()
                            .push(value.clone());
                    }
                }
            }
            SiteKind::Keyword | SiteKind::Plain => self.substrings.push((value, order)),
            SiteKind::Regexp | SiteKind::Dotless => {
                let pattern = if kind == SiteKind::Regexp {
                    reg_exp(&value)
                } else {
                    dotless(&value)
                };
                if let Some(pattern) = pattern {
                    self.patterns.push((pattern, order));
                }
            }
            SiteKind::Geosite => {
                let (code, attributes) = geosite(&value);
                if let Some(list) = entries(ListKind::Sites, &code) {
                    self.lists.push((list, attributes, order));
                }
            }
            // ext: files cannot be seen.
            SiteKind::Ext => {}
        }
    }

    /// The first rule that takes [name] (as [check_target] writes it).
    fn hit_for(&self, name: &str) -> Option<usize> {
        let mut best = self.full.get(name).copied();
        let mut suffix = name;
        loop {
            best = first(best, self.domains.get(suffix).copied());
            match suffix.find('.') {
                Some(dot) => suffix = &suffix[dot + 1..],
                None => break,
            }
        }
        // Each kind is kept in the order the rules run: past the best, none can be first.
        let before = |best: Option<usize>, order: usize| best.is_none_or(|best| order < best);
        for (substring, order) in &self.substrings {
            if !before(best, *order) {
                break;
            }
            if name.contains(substring.as_str()) {
                best = Some(*order);
            }
        }
        for (pattern, order) in &self.patterns {
            if !before(best, *order) {
                break;
            }
            if pattern.is_match(name) {
                best = Some(*order);
            }
        }
        for (list, attributes, order) in &self.lists {
            if !before(best, *order) {
                break;
            }
            if list.matches_name(name, attributes) {
                best = Some(*order);
            }
        }
        best
    }

    /// Whether earlier rules take [domain] and every name under it: a domain rule it is under,
    /// or a keyword it holds, which each of them holds too.
    fn covers_all(&self, domain: &str) -> bool {
        let mut suffix = domain;
        loop {
            if self.domains.contains_key(suffix) {
                return true;
            }
            match suffix.find('.') {
                Some(dot) => suffix = &suffix[dot + 1..],
                None => break,
            }
        }
        self.substrings
            .iter()
            .any(|(substring, _)| domain.contains(substring.as_str()))
            || self
                .lists
                .iter()
                .any(|(list, attributes, _)| list.matches_all_under(domain, attributes))
    }

    /// The names earlier full: and domain: rules hold under [domain].
    fn under(&self, domain: &str) -> &[String] {
        self.under.get(domain).map_or(&[], Vec::as_slice)
    }
}

/// The names site [rule] matches, as far as they can be listed: each with whether its
/// subdomains match too, and whether every one could be listed. None when none can.
fn site_items(rule: &str, entries: Lookup) -> Option<(Vec<(String, bool)>, bool)> {
    let (kind, value) = site_rule(rule);
    match kind {
        SiteKind::Geosite => {
            let (code, attributes) = geosite(&value);
            let list = entries(ListKind::Sites, &code)?;
            let mut complete = true;
            let mut names = Vec::new();
            for entry in &list.sites {
                if !attributes
                    .iter()
                    .all(|want| entry.attributes.contains(want))
                {
                    continue;
                }
                match entry.kind {
                    crate::geodata::SiteMatch::Domain => names.push((entry.value.clone(), true)),
                    crate::geodata::SiteMatch::Full => names.push((entry.value.clone(), false)),
                    _ => complete = false,
                }
            }
            Some((names, complete))
        }
        SiteKind::Domain => Some((vec![(value, true)], true)),
        SiteKind::Full => Some((vec![(value, false)], true)),
        // A rule without a prefix: the name it holds, and the names under it.
        SiteKind::Plain => Some((vec![(value, true)], false)),
        _ => None,
    }
}

/// What earlier groups take of later site [rule], if anything.
fn site_overlap(
    rule: &str,
    cover: &SiteCover,
    entries: Lookup,
    hits: &[RuleHit],
) -> Option<Overlap> {
    let (names, complete) = site_items(rule, entries)?;
    let (mut taken, mut whole) = (0, 0);
    let mut examples = Vec::new();
    let mut take = |name: &str, by: usize, taken: &mut usize| {
        *taken += 1;
        if examples.len() < 3 {
            examples.push(OverlapExample {
                item: name.to_owned(),
                hit: hits[by].clone(),
            });
        }
    };
    for (name, subdomains) in &names {
        let own = cover.hit_for(name);
        if let Some(own) = own
            && (!subdomains || cover.covers_all(name))
        {
            whole += 1;
            take(name, own, &mut taken);
            continue;
        }
        if !subdomains {
            continue;
        }
        // Only some of the names under it go elsewhere: those earlier rules name.
        if let Some(own) = own {
            take(name, own, &mut taken);
        }
        for under in cover.under(name) {
            if let Some(by) = cover.hit_for(under) {
                take(under, by, &mut taken);
            }
        }
    }
    if taken == 0 {
        return None;
    }
    Some(Overlap {
        sites: true,
        taken,
        whole,
        checked: names.len(),
        complete,
        examples,
    })
}

/// A run of addresses and the earlier rule that takes them first.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Segment {
    first: u128,
    last: u128,
    by: usize,
}

/// What the network rules of earlier groups take, by family (IPv4, IPv6): runs of addresses,
/// sorted and apart, each with the first rule that takes it; and the same runs joined where they
/// touch.
#[derive(Default)]
struct NetworkCover {
    pieces: [Vec<Segment>; 2],
    segments: Option<[Vec<Segment>; 2]>,
    joined: Option<[Vec<(u128, u128)>; 2]>,
}

impl NetworkCover {
    /// Adds what [rule] takes, its entries ranked by [ranks].
    fn add(&mut self, rule: &IpRule, ranks: &[usize]) {
        for (index, entry) in rule.entries.iter().enumerate() {
            if entry.inverted {
                continue;
            }
            for v6 in [false, true] {
                for (first, last) in entry.ranges(v6) {
                    self.pieces[usize::from(v6)].push(Segment {
                        first,
                        last,
                        by: ranks[index],
                    });
                }
            }
        }
        // An inverted set takes what is outside its networks, in each family it holds networks
        // of; one the check cannot see proves nothing.
        for list in [false, true] {
            let set = rule.set(list, true);
            if set.is_empty() || !set.iter().all(|(_, entry)| entry.known()) {
                continue;
            }
            let by = ranks[set[0].0];
            for v6 in [false, true] {
                let held = merge_ranges(
                    set.iter().flat_map(|(_, entry)| entry.ranges(v6)).collect(),
                    v6,
                );
                if held.is_empty() {
                    continue;
                }
                let pieces = &mut self.pieces[usize::from(v6)];
                let mut start = Some(0u128);
                for (first, last) in held {
                    let from = start.expect("checked below");
                    if first > from {
                        pieces.push(Segment {
                            first: from,
                            last: first - 1,
                            by,
                        });
                    }
                    start = next_address(last, v6);
                    if start.is_none() {
                        break;
                    }
                }
                if let Some(from) = start {
                    pieces.push(Segment {
                        first: from,
                        last: last_address(v6),
                        by,
                    });
                }
            }
        }
        self.segments = None;
        self.joined = None;
    }

    /// Paints and joins what was added since the last call.
    fn prepare(&mut self) {
        if self.segments.is_none() {
            self.segments = Some([false, true].map(|v6| paint(&self.pieces[usize::from(v6)], v6)));
            self.joined = None;
        }
        if self.joined.is_none() {
            let segments = self.segments.as_ref().expect("painted above");
            self.joined = Some([false, true].map(|v6| {
                merge_ranges(
                    segments[usize::from(v6)]
                        .iter()
                        .map(|segment| (segment.first, segment.last))
                        .collect(),
                    v6,
                )
            }));
        }
    }

    fn segments(&self, v6: bool) -> &[Segment] {
        self.segments
            .as_ref()
            .map_or(&[], |segments| &segments[usize::from(v6)])
    }

    /// Whether earlier rules take every address from [first] to [last]; and the places of the
    /// runs that take some of them.
    fn find(&self, first: u128, last: u128, v6: bool) -> (bool, usize, usize) {
        let joined = self
            .joined
            .as_ref()
            .map_or(&[][..], |joined| &joined[usize::from(v6)]);
        let segments = self.segments(v6);
        // The last joined run that starts at or before first.
        let at = joined.partition_point(|run| run.0 <= first);
        let whole = at > 0 && last <= joined[at - 1].1;
        // The first run that ends at or after first, and the first that starts after last.
        let from = segments.partition_point(|segment| segment.last < first);
        let to = from + segments[from..].partition_point(|segment| segment.first <= last);
        (whole, from, to)
    }
}

/// [pieces] as runs that do not overlap, each address with the piece of the lowest order that
/// holds it, and runs of one piece that touch joined.
fn paint(pieces: &[Segment], v6: bool) -> Vec<Segment> {
    let mut sorted = pieces.to_vec();
    sorted.sort_by_key(|piece| piece.first);
    // Pieces by order, the lowest on top.
    let mut open: BinaryHeap<Reverse<(usize, u128)>> = BinaryHeap::new();
    let mut runs: Vec<Segment> = Vec::new();
    let mut next = 0;
    let mut at = 0u128;
    let pop_ended = |open: &mut BinaryHeap<Reverse<(usize, u128)>>, at: u128| {
        while open.peek().is_some_and(|Reverse((_, last))| *last < at) {
            open.pop();
        }
    };
    loop {
        pop_ended(&mut open, at);
        if open.is_empty() {
            if next == sorted.len() {
                break;
            }
            at = sorted[next].first;
        }
        while next < sorted.len() && sorted[next].first <= at {
            open.push(Reverse((sorted[next].by, sorted[next].last)));
            next += 1;
        }
        pop_ended(&mut open, at);
        let Some(&Reverse((by, top_last))) = open.peek() else {
            continue;
        };
        let mut end = top_last;
        if next < sorted.len() && sorted[next].first <= end {
            end = sorted[next].first - 1;
        }
        match runs.last_mut() {
            Some(last)
                if last.by == by && next_address(last.last, v6).unwrap_or(last.last) == at =>
            {
                last.last = end;
            }
            _ => runs.push(Segment {
                first: at,
                last: end,
                by,
            }),
        }
        match next_address(end, v6) {
            Some(after) => at = after,
            None => break,
        }
    }
    runs
}

/// What earlier groups take of later network [entry]'s networks, if anything. An inverted
/// entry, an ext: file or a network the core refuses cannot be listed.
fn network_overlap(entry: &IpEntry, cover: &NetworkCover, hits: &[RuleHit]) -> Option<Overlap> {
    if entry.inverted || !entry.known() {
        return None;
    }
    let networks: &[Network] = match (&entry.network, &entry.list) {
        (Some(network), _) => std::slice::from_ref(network),
        (_, Some(list)) => &list.networks,
        _ => return None,
    };
    let (mut taken, mut whole) = (0, 0);
    let mut examples = Vec::new();
    for network in networks {
        let v6 = network.address.v6;
        let (first, last) = network_range(network.address, network.prefix);
        let (covered, from, to) = cover.find(first, last, v6);
        if from >= to {
            continue;
        }
        let segments = cover.segments(v6);
        if covered {
            whole += 1;
            taken += 1;
            if examples.len() < 3 {
                examples.push(OverlapExample {
                    item: format_network(*network),
                    hit: hits[segments[from].by].clone(),
                });
            }
            continue;
        }
        // Only some of its addresses go elsewhere: each run that takes them.
        taken += to - from;
        for run in &segments[from..to] {
            if examples.len() >= 3 {
                break;
            }
            examples.push(OverlapExample {
                item: range_text(run.first.max(first), run.last.min(last), v6),
                hit: hits[run.by].clone(),
            });
        }
    }
    if taken == 0 {
        return None;
    }
    Some(Overlap {
        sites: false,
        taken,
        whole,
        checked: networks.len(),
        complete: true,
        examples,
    })
}

/// Addresses [first] to [last] as a network when they are one ("192.0.2.0/25"), else as their
/// bounds ("192.0.2.1–192.0.2.9").
fn range_text(first: u128, last: u128, v6: bool) -> String {
    let address = Addr { v6, bits: first };
    for prefix in (0..=width(v6)).rev() {
        let (low, high) = network_range(address, prefix);
        if low != first {
            break;
        }
        if high == last {
            return format_network(Network { address, prefix });
        }
    }
    format!("{}–{}", address.ip(), Addr { v6, bits: last }.ip())
}

/// A list a rule names, as far as the profile's files are read.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ListRef {
    pub kind: ListKind,
    pub code: String,
    pub attributes: Vec<String>,
    /// Its info when the file is read and has it; a site list's attributes keep only the
    /// entries that have them, so its size and examples are of those.
    pub info: Option<GeoListInfo>,
}

/// The paths of the FULL original geofiles of a profile. Either may be missing or empty: those
/// lists are then unread (sizes null, rules reported unchecked), never an error.
#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct GeoFiles {
    /// Absolute path of the full geosite file.
    #[serde(default)]
    pub sites: Option<String>,
    /// Absolute path of the full geoip file.
    #[serde(default)]
    pub networks: Option<String>,
}

/// The lists of a profile's site and network files, as far as they are read.
pub struct ProfileLists<'a> {
    pub sites: Option<Arc<GeoIndex>>,
    pub networks: Option<Arc<GeoIndex>>,
    files: Option<&'a GeodataFiles>,
    memory: HashMap<(ListKind, String), Arc<GeoEntries>>,
}

impl<'a> ProfileLists<'a> {
    /// The lists of the files at [paths], read through [files].
    pub fn open(files: &'a GeodataFiles, paths: &GeoFiles) -> Self {
        let index = |path: &Option<String>, kind| {
            path.as_deref()
                .filter(|path| !path.is_empty())
                .and_then(|path| files.index(path, kind))
        };
        Self {
            sites: index(&paths.sites, ListKind::Sites),
            networks: index(&paths.networks, ListKind::Networks),
            files: Some(files),
            memory: HashMap::new(),
        }
    }

    /// Lists held in memory: [entries] by kind and lowercase code; a code the index has but
    /// [entries] lacks is unread.
    pub fn memory(
        sites: Option<GeoIndex>,
        networks: Option<GeoIndex>,
        entries: Vec<(ListKind, &str, GeoEntries)>,
    ) -> ProfileLists<'static> {
        ProfileLists {
            sites: sites.map(Arc::new),
            networks: networks.map(Arc::new),
            files: None,
            memory: entries
                .into_iter()
                .map(|(kind, code, entries)| ((kind, code.to_owned()), Arc::new(entries)))
                .collect(),
        }
    }

    pub fn of(&self, kind: ListKind) -> Option<&Arc<GeoIndex>> {
        match kind {
            ListKind::Sites => self.sites.as_ref(),
            ListKind::Networks => self.networks.as_ref(),
        }
    }

    /// The entries of list [code] in the file of [kind]; None when the file is not read or
    /// cannot be. A code the read file lacks has no entries, as the core gives it none.
    pub fn lookup(&self, kind: ListKind, code: &str) -> Option<Arc<GeoEntries>> {
        let index = self.of(kind)?;
        if index.list(code).is_none() {
            return Some(Arc::new(GeoEntries::empty()));
        }
        if let Some(entries) = self.memory.get(&(kind, code.to_lowercase())) {
            return Some(entries.clone());
        }
        self.files?.entries(index, code)
    }

    /// The list [rule] names ("geosite:youtube@ads", "geoip:ru", "geoip:!ru"): its kind, its
    /// lowercase code and attributes, and its info when the file is read and has it.
    pub fn list(&self, rule: &str) -> Option<ListRef> {
        let (kind, code, attributes) = list_rule(rule)?;
        let info = self
            .of(kind)
            .and_then(|index| index.list_of(&code, &attributes));
        Some(ListRef {
            kind,
            code,
            attributes,
            info,
        })
    }

    /// The shortest [limit] names (or first networks) of [list]; None when they cannot be read.
    fn examples(&self, list: &ListRef, limit: usize) -> Option<Vec<String>> {
        let info = list.info.as_ref()?;
        match self.files {
            Some(files) => files.examples(self.of(list.kind)?, &list.code, &list.attributes, limit),
            None => Some(info.examples.iter().take(limit).cloned().collect()),
        }
    }
}

/// How the app names a rule, as data it localizes. Names are made up only where their meaning
/// is fixed: the rule's own form ("domain:ru"), country codes, the local network, and how
/// well-known services write their names. Any other list is named by its code, which in the
/// common list files is the list's name.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(tag = "kind", content = "value", rename_all = "camelCase")]
pub enum RuleLabel {
    /// geosite:private or geoip:private: the local network. Value: "private".
    Private(String),
    /// A list that names one service; value: its name ("YouTube").
    Brand(String),
    /// A geoip list of a country or region; value: its ISO 3166-1 code in upper case ("RU").
    Country(String),
    /// Any other list; value: its code as the rule writes it ("category-ru", "google@cn").
    List(String),
    /// domain: without a dot: every site of a top-level domain; value: the TLD ("ru").
    Tld(String),
    /// domain: or full:; value: the name as written.
    Site(String),
    /// Anything else; value: the rule as written.
    Raw(String),
}

/// Codes of the common lists (v2fly domain-list-community and the lists made from it) that
/// name one service.
fn brand(code: &str) -> Option<&'static str> {
    Some(match code {
        "amazon" => "Amazon",
        "apple" => "Apple",
        "cloudflare" => "Cloudflare",
        "discord" => "Discord",
        "epicgames" => "Epic Games",
        "escapefromtarkov" => "Escape from Tarkov",
        "facebook" => "Facebook",
        "faceit" => "FACEIT",
        "github" => "GitHub",
        "google" => "Google",
        "google-deepmind" => "Google DeepMind",
        "google-play" => "Google Play",
        "instagram" => "Instagram",
        "microsoft" => "Microsoft",
        "netflix" => "Netflix",
        "openai" => "OpenAI",
        "pinterest" => "Pinterest",
        "riot" => "Riot Games",
        "spotify" => "Spotify",
        "steam" => "Steam",
        "telegram" => "Telegram",
        "tiktok" => "TikTok",
        "twitch" => "Twitch",
        "twitter" => "X (Twitter)",
        "whatsapp" => "WhatsApp",
        "youtube" => "YouTube",
        _ => return None,
    })
}

/// The ISO 3166-1 codes the desktop app names a country or region by (CLDR, 2026-12-02).
const COUNTRIES: [&str; 257] = [
    "AC", "AD", "AE", "AF", "AG", "AI", "AL", "AM", "AO", "AQ", "AR", "AS", "AT", "AU", "AW", "AX",
    "AZ", "BA", "BB", "BD", "BE", "BF", "BG", "BH", "BI", "BJ", "BL", "BM", "BN", "BO", "BQ", "BR",
    "BS", "BT", "BV", "BW", "BY", "BZ", "CA", "CC", "CD", "CF", "CG", "CH", "CI", "CK", "CL", "CM",
    "CN", "CO", "CP", "CQ", "CR", "CU", "CV", "CW", "CX", "CY", "CZ", "DE", "DG", "DJ", "DK", "DM",
    "DO", "DZ", "EA", "EC", "EE", "EG", "EH", "ER", "ES", "ET", "FI", "FJ", "FK", "FM", "FO", "FR",
    "GA", "GB", "GD", "GE", "GF", "GG", "GH", "GI", "GL", "GM", "GN", "GP", "GQ", "GR", "GS", "GT",
    "GU", "GW", "GY", "HK", "HM", "HN", "HR", "HT", "HU", "IC", "ID", "IE", "IL", "IM", "IN", "IO",
    "IQ", "IR", "IS", "IT", "JE", "JM", "JO", "JP", "KE", "KG", "KH", "KI", "KM", "KN", "KP", "KR",
    "KW", "KY", "KZ", "LA", "LB", "LC", "LI", "LK", "LR", "LS", "LT", "LU", "LV", "LY", "MA", "MC",
    "MD", "ME", "MF", "MG", "MH", "MK", "ML", "MM", "MN", "MO", "MP", "MQ", "MR", "MS", "MT", "MU",
    "MV", "MW", "MX", "MY", "MZ", "NA", "NC", "NE", "NF", "NG", "NI", "NL", "NO", "NP", "NR", "NU",
    "NZ", "OM", "PA", "PE", "PF", "PG", "PH", "PK", "PL", "PM", "PN", "PR", "PS", "PT", "PW", "PY",
    "QA", "RE", "RO", "RS", "RU", "RW", "SA", "SB", "SC", "SD", "SE", "SG", "SH", "SI", "SJ", "SK",
    "SL", "SM", "SN", "SO", "SR", "SS", "ST", "SV", "SX", "SY", "SZ", "TA", "TC", "TD", "TF", "TG",
    "TH", "TJ", "TK", "TL", "TM", "TN", "TO", "TR", "TT", "TV", "TW", "TZ", "UA", "UG", "UM", "US",
    "UY", "UZ", "VA", "VC", "VE", "VG", "VI", "VN", "VU", "WF", "WS", "XK", "YE", "YT", "ZA", "ZM",
    "ZW",
];

/// A readable name for a routing [rule], as data.
pub fn rule_label(rule: &str) -> RuleLabel {
    let text = rule.trim();
    let body = text.trim_start_matches('!');
    let leading_bang = body.len() != text.len();
    let (prefix, value) = body.split_once(':').unwrap_or(("", body));
    let code = value.to_lowercase();
    match prefix {
        "geosite" if !leading_bang && code == "private" => RuleLabel::Private(code),
        "geosite" if !leading_bang => brand(&code).map_or_else(
            || RuleLabel::List(value.to_owned()),
            |name| RuleLabel::Brand(name.to_owned()),
        ),
        "geoip" => {
            let clean_value = value.trim_start_matches('!');
            let clean_code = clean_value.to_lowercase();
            if clean_code.is_empty() {
                RuleLabel::Raw(rule.to_owned())
            } else if clean_code == "private" {
                RuleLabel::Private(clean_code)
            } else {
                // Geoip files name a country's networks by its two-letter code.
                let upper = clean_code.to_ascii_uppercase();
                if clean_code.len() == 2
                    && clean_code.bytes().all(|b| b.is_ascii_lowercase())
                    && COUNTRIES.binary_search(&upper.as_str()).is_ok()
                {
                    RuleLabel::Country(upper)
                } else {
                    brand(&clean_code).map_or_else(
                        || RuleLabel::List(clean_value.to_owned()),
                        |name| RuleLabel::Brand(name.to_owned()),
                    )
                }
            }
        }
        "domain" if !leading_bang && !value.contains('.') && !value.is_empty() => {
            RuleLabel::Tld(code)
        }
        "domain" | "full" if !leading_bang => RuleLabel::Site(value.to_owned()),
        _ => RuleLabel::Raw(rule.to_owned()),
    }
}

/// Whether [rule] goes into a group's network rules rather than its site rules: an address, a
/// network, a geoip: list, or one inverted with !. Like the desktop editor, the geoip: and
/// ext-ip: prefixes are found in any case here, so a mistyped one lands where the compiler
/// refuses it (`valid: false`) instead of becoming a site rule that matches nothing.
pub fn is_network_rule(rule: &str) -> bool {
    let text = rule.trim();
    if text.starts_with('!') {
        return true;
    }
    let lower = text.to_ascii_lowercase();
    if lower.starts_with("geoip:") || lower.starts_with("ext-ip:") {
        return true;
    }
    text.split('/').next().is_some_and(|address| {
        address.parse::<IpAddr>().is_ok()
            || address
                .split_once('%')
                .is_some_and(|(host, scope)| !scope.is_empty() && host.parse::<Ipv6Addr>().is_ok())
    })
}

/// The prefixes Xray reads on a site rule; a rule without one matches any name containing it.
const SITE_PREFIXES: [&str; 9] = [
    "geosite",
    "ext",
    "ext-site",
    "ext-domain",
    "regexp",
    "domain",
    "full",
    "keyword",
    "dotless",
];

/// Whether [rule] stored in a site field has no recognized prefix, so Xray matches any name that
/// contains it (even if the text looks like an IP address or starts with `!`).
fn is_plain_site_rule(rule: &str) -> bool {
    match rule.trim().split_once(':') {
        None => true,
        Some((prefix, _)) => !SITE_PREFIXES.contains(&prefix),
    }
}

/// Whether typed [rule] has no prefix and is not a network rule, so it matches any name containing it.
pub fn is_plain_rule(rule: &str) -> bool {
    !is_network_rule(rule) && is_plain_site_rule(rule)
}

/// Whether the compiler takes [rule] as a network rule.
fn valid_network_rule(rule: &str) -> bool {
    !rule.is_empty()
        && rule.len() <= 512
        && !rule.chars().any(char::is_whitespace)
        && crate::compiler::valid_ip_target(rule)
        && !crate::compiler::unreadable_geodata(rule)
}

/// How much of a list rule's file is read.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum ListState {
    /// The file is read and has the list.
    Read,
    /// The file is read and has no such list: the core gives it no entries.
    Missing,
    /// The file is not given or cannot be read.
    Unread,
}

/// What a typed rule means, as data mirroring the desktop editor's describeRule. `form` names
/// the branch; the other fields are its parameters (camelCase).
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(
    tag = "form",
    rename_all = "camelCase",
    rename_all_fields = "camelCase"
)]
pub enum RuleMeaning {
    /// A link (http:// or https://): a downloaded list that sends its sites and their
    /// subdomains to the group's way, checked after every rule.
    ManagedList { url: String, match_mode: String },
    /// A list of the profile's files; `inverted`: every address outside it. `count` and
    /// `examples` (the shortest names, or the first networks) when `state` is "read".
    List {
        kind: ListKind,
        code: String,
        inverted: bool,
        state: ListState,
        count: Option<usize>,
        examples: Vec<String>,
    },
    /// A list in a file of its own (ext:<file>:<code> or ext-ip:<file>:<code>), which the check
    /// cannot see. `kind` distinguishes site vs network rules.
    ExtFile { file: String, kind: ListKind },
    /// Every address outside a network or address ("!192.0.2.0/24"); `valid`: the compiler
    /// takes it.
    NotNetwork { network: String, valid: bool },
    /// A network ("192.0.2.0/24").
    Network { network: String, valid: bool },
    /// One address ("192.0.2.1").
    Address { address: String, valid: bool },
    /// Names the pattern matches (Go RE2 syntax).
    Regexp { pattern: String },
    /// Every site of a top-level domain (domain: without a dot).
    Tld { tld: String },
    /// A site and its subdomains.
    Domain { domain: String },
    /// Exactly this name.
    Full { name: String },
    /// Names that contain the word.
    Keyword { keyword: String },
    /// Names without a dot that contain the value.
    Dotless { value: String },
    /// A rule without a prefix: names that contain it. `suggestion`: the rule to use instead
    /// (domain:<text>) when the text has no known prefix.
    Plain {
        text: String,
        suggestion: Option<String>,
    },
}

fn is_link(text: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    lower.starts_with("http://") || lower.starts_with("https://")
}

/// What [rule] matches, as data.
pub fn describe_rule(rule: &str, lists: &ProfileLists) -> RuleMeaning {
    let text = rule.trim();
    if is_link(text) {
        return RuleMeaning::ManagedList {
            url: text.to_owned(),
            match_mode: "subdomains".to_owned(),
        };
    }
    if let Some(list) = lists.list(text) {
        let state = match (&list.info, lists.of(list.kind)) {
            (Some(_), _) => ListState::Read,
            (None, Some(_)) => ListState::Missing,
            (None, None) => ListState::Unread,
        };
        return RuleMeaning::List {
            kind: list.kind,
            inverted: is_inverted_rule(text),
            state,
            count: list.info.as_ref().map(|info| info.count),
            examples: list
                .info
                .as_ref()
                .map(|info| info.examples.clone())
                .unwrap_or_default(),
            code: list.code,
        };
    }
    if is_network_rule(text) {
        let inverted = text.starts_with('!');
        let network = text.trim_start_matches('!');
        let lower = network.to_ascii_lowercase();
        if lower.starts_with("ext:") || lower.starts_with("ext-ip:") {
            return RuleMeaning::ExtFile {
                file: network.split(':').nth(1).unwrap_or_default().to_owned(),
                kind: ListKind::Networks,
            };
        }
        let valid = valid_network_rule(text);
        return if inverted {
            RuleMeaning::NotNetwork {
                network: network.to_owned(),
                valid,
            }
        } else if network.contains('/') {
            RuleMeaning::Network {
                network: network.to_owned(),
                valid,
            }
        } else {
            RuleMeaning::Address {
                address: network.to_owned(),
                valid,
            }
        };
    }
    let (prefix, value) = text.split_once(':').unwrap_or(("", text));
    let bare = value.strip_prefix('.').unwrap_or(value);
    match prefix {
        "ext" | "ext-site" | "ext-domain" => RuleMeaning::ExtFile {
            file: value.split(':').next().unwrap_or_default().to_owned(),
            kind: ListKind::Sites,
        },
        "regexp" => RuleMeaning::Regexp {
            pattern: value.to_owned(),
        },
        "domain" if !bare.contains('.') => RuleMeaning::Tld {
            tld: bare.to_owned(),
        },
        "domain" => RuleMeaning::Domain {
            domain: bare.to_owned(),
        },
        "full" => RuleMeaning::Full {
            name: value.to_owned(),
        },
        "keyword" => RuleMeaning::Keyword {
            keyword: value.to_owned(),
        },
        "dotless" => RuleMeaning::Dotless {
            value: value.to_owned(),
        },
        _ => RuleMeaning::Plain {
            text: text.to_owned(),
            suggestion: is_plain_rule(text).then(|| format!("domain:{text}")),
        },
    }
}

/// Whether the network routes keep [address] out of the VPN.
pub fn outside_vpn(address: IpAddr, routes: &NetworkRoutes) -> bool {
    let unmapped = Addr::unmapped(address);
    let holds = |route: &String| {
        let (network, bits) = match route.split_once('/') {
            Some((network, bits)) => (network, Some(bits)),
            None => (route.as_str(), None),
        };
        let Ok(network) = network.parse::<IpAddr>() else {
            return false;
        };
        let network = Addr::raw(network);
        // An IPv4-mapped IPv6 address travels as the IPv4 address it holds.
        let prefix = bits
            .and_then(|bits| bits.trim().parse::<i64>().ok())
            .map_or(network.width(), |bits| {
                bits.clamp(0, i64::from(network.width())) as u32
            });
        in_network(unmapped, network, prefix)
    };
    if routes.excluded.iter().any(holds) {
        return true;
    }
    let all = routes.include_all
        || ["0.0.0.0/0", "::/0"]
            .iter()
            .all(|route| routes.included.iter().any(|included| included == route));
    !all && !routes.included.iter().any(holds)
}

/// The index of the resolver the compiler asks first for the names no resolver has as its own
/// (compile_owned_config's primary): the first without sites of its own.
pub fn primary_resolver(rules: &RoutingRules) -> Option<usize> {
    rules
        .resolvers
        .iter()
        .position(|resolver| resolver.domains.is_none())
}

/// Where the lookups of the resolver at [index] of [rules] go, as the compiler routes them
/// (compile_owned_config): the primary resolver asked over UDP takes the server when the server
/// carries UDP, and a DoH resolver named by its host always takes it (forced); one at an address
/// follows the rules, as Xray dials it at that address and no site rule takes an address. None
/// while that cannot be told.
pub fn resolver_route(
    rules: &RoutingRules,
    index: usize,
    resolver: &ProfileResolver,
    server_carries_udp: bool,
    entries: Lookup,
) -> (Option<RuleAction>, bool) {
    let udp = resolver.kind == DnsType::DoU;
    let host = resolver_host(resolver);
    let address = host.parse::<IpAddr>();
    if udp && Some(index) == primary_resolver(rules) && server_carries_udp {
        return (Some(RuleAction::Proxy), true);
    }
    if !udp && address.is_err() && !host.is_empty() {
        return (Some(RuleAction::Proxy), true);
    }
    let Ok(address) = address else {
        return (None, false);
    };
    let check = check_target_route(&Target::Address(address), rules, entries);
    (check.unchecked.is_empty().then_some(check.action), false)
}

/// The host a resolver is reached at: a DoU's address, a DoH URL's host (an IPv6 address
/// without brackets).
fn resolver_host(resolver: &ProfileResolver) -> String {
    if resolver.kind == DnsType::DoU {
        return resolver.address.clone();
    }
    match url::Url::parse(&resolver.address)
        .ok()
        .and_then(|url| url.host().map(|host| host.to_owned()))
    {
        Some(url::Host::Domain(domain)) => domain,
        Some(url::Host::Ipv4(address)) => address.to_string(),
        Some(url::Host::Ipv6(address)) => address.to_string(),
        None => String::new(),
    }
}

// The JSON operations. Requests and responses are camelCase; every response also carries
// "schemaVersion": 1.

/// The network routes of the VPN (the app's included and excluded routes). Omit them where they
/// do not apply (outside the VPN mode): nothing is then outside the VPN.
#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct NetworkRoutes {
    /// Networks ("0.0.0.0/0", "10.0.0.0/8", an address alone) that go into the VPN.
    #[serde(default)]
    pub included: Vec<String>,
    /// Networks that stay outside the VPN, before the included ones.
    #[serde(default)]
    pub excluded: Vec<String>,
    /// Whether every address goes into the VPN whatever `included` says (Include all networks,
    /// Block without VPN). Without it, `included` holding both 0.0.0.0/0 and ::/0 means the same.
    #[serde(default)]
    pub include_all: bool,
}

/// `routingOverview` request: `{profile, files?, serverCarriesUdp?}`.
#[derive(Clone, Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct OverviewRequest {
    /// The routing profile JSON text, as decodeRouting reads it.
    pub profile: String,
    #[serde(default)]
    pub files: GeoFiles,
    /// Whether the chosen server carries UDP (false for an HTTP proxy server): the compiler then
    /// sends a first UDP resolver's lookups through it. Default true.
    #[serde(default = "default_true")]
    pub server_carries_udp: bool,
}

fn default_true() -> bool {
    true
}

/// A rule as a group shows it.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RuleView {
    /// The rule as the profile writes it.
    pub text: String,
    /// The profile field it is in: "sites" (<Group>Sites) or "ips" (<Group>Ip).
    pub field: RuleField,
    pub label: RuleLabel,
    /// The list it names, with its size; null for a rule that names no list.
    pub list: Option<ListView>,
    /// A network rule that takes what is outside it ("!192.0.2.0/24", "geoip:!ru").
    pub inverted: bool,
    /// A site rule without a recognized prefix, so Xray matches any name containing it.
    pub plain: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum RuleField {
    Sites,
    Ips,
}

/// A list a rule names.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ListView {
    pub kind: ListKind,
    /// Lowercase code, without attributes or !.
    pub code: String,
    /// How many entries the rule takes (with a site list's attributes, those that have them);
    /// null when the file is not read or has no such list.
    pub count: Option<usize>,
}

/// A rule group in run order.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct GroupView {
    pub action: RuleAction,
    /// Its site rules, then its network rules.
    pub rules: Vec<RuleView>,
}

/// A resolver in the order the core has them.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ResolverView {
    /// "DoH" or "DoU" (plain DNS over UDP).
    #[serde(rename = "type")]
    pub kind: DnsType,
    /// A DoH URL or a DoU address.
    pub address: String,
    /// The host to show: a DoH URL's host, a DoU address.
    pub host: String,
    /// Where its own lookups go; null while that cannot be told (a list the check cannot read
    /// decides).
    pub route: Option<RuleAction>,
    /// Whether the compiler sends them through the server whatever the rules say.
    pub forced: bool,
    /// Which names it is asked for.
    pub answers: ResolverAnswers,
    /// Its site rules, each as a group shows a rule.
    pub sites: Vec<RuleView>,
    /// Its downloaded DNS lists' links.
    pub lists: Vec<String>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum ResolverAnswers {
    /// Every name no resolver has as its own, in turn: the next one is asked when it fails or
    /// does not answer in time (2 s for the first).
    All,
    /// Its own sites (`sites`, `lists`) only; no later resolver is asked for them.
    Sites,
    /// Its site list is set but empty: it is asked for no name.
    None,
}

/// The names the network's own resolver is asked for before the resolvers (System DNS).
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SystemView {
    /// As the profile writes them.
    pub names: Vec<String>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct HostView {
    /// A name, "*." and a suffix, or a rule key.
    pub name: String,
    pub address: String,
    /// A "*." name: it answers the names under its suffix that no exact name or longer
    /// wildcard answers.
    pub wildcard: bool,
}

/// The profile's DNS.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DnsView {
    pub resolvers: Vec<ResolverView>,
    /// Null when the network's resolver is asked for no name.
    pub system: Option<SystemView>,
    /// Fixed addresses (DnsHosts), names sorted.
    pub hosts: Vec<HostView>,
    pub fake_dns: bool,
}

/// One name or network an earlier group takes.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct OverlapExampleView {
    /// A name ("youtube.ru"), a network ("77.88.0.0/18") or a range ("192.0.2.1–192.0.2.9").
    pub item: String,
    pub action: RuleAction,
    pub rule: String,
}

/// What earlier groups take of a rule; see [Overlap].
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct OverlapView {
    pub action: RuleAction,
    pub rule: String,
    pub sites: bool,
    pub taken: usize,
    pub whole: usize,
    pub checked: usize,
    pub complete: bool,
    /// The rule takes nothing at all: earlier groups take all of it.
    pub never: bool,
    /// Up to three.
    pub examples: Vec<OverlapExampleView>,
}

/// `routingOverview` response.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct OverviewResponse {
    /// The rule groups in run order; a group without rules is left out.
    pub groups: Vec<GroupView>,
    /// Downloaded lists by group, checked after every rule of `groups`.
    pub managed: Vec<ManagedList>,
    /// Whether what no rule takes goes to the server (else direct).
    pub proxy_fallback: bool,
    pub domain_strategy: DomainStrategy,
    /// How a name meets the network rules: the domain strategy, only when the profile has
    /// network rules; null otherwise.
    pub network_note: Option<DomainStrategy>,
    pub dns: DnsView,
    /// Rules whose sites or networks an earlier group takes; null while a list rule's file is
    /// not read.
    pub overlaps: Option<Vec<OverlapView>>,
}

fn rule_view(text: &str, field: RuleField, lists: &ProfileLists) -> RuleView {
    RuleView {
        text: text.to_owned(),
        field,
        label: rule_label(text),
        list: lists.list(text).map(|list| ListView {
            kind: list.kind,
            count: list.info.map(|info| info.count),
            code: list.code,
        }),
        inverted: field == RuleField::Ips && is_inverted_rule(text),
        plain: field == RuleField::Sites && is_plain_site_rule(text),
    }
}

/// The overview of [rules] with [lists].
pub fn overview(
    rules: &RoutingRules,
    lists: &ProfileLists,
    server_carries_udp: bool,
) -> OverviewResponse {
    let lookup = |kind: ListKind, code: &str| lists.lookup(kind, code);
    let groups = rules
        .groups
        .iter()
        .map(|group| GroupView {
            action: group.action,
            rules: group
                .sites
                .iter()
                .map(|text| rule_view(text, RuleField::Sites, lists))
                .chain(
                    group
                        .ips
                        .iter()
                        .map(|text| rule_view(text, RuleField::Ips, lists)),
                )
                .collect(),
        })
        .collect();
    let resolvers = rules
        .resolvers
        .iter()
        .enumerate()
        .map(|(index, resolver)| {
            let (route, forced) =
                resolver_route(rules, index, resolver, server_carries_udp, &lookup);
            let sites: Vec<RuleView> = resolver
                .domains
                .iter()
                .flatten()
                .map(|text| rule_view(text, RuleField::Sites, lists))
                .collect();
            let answers = if !sites.is_empty() || !resolver.lists.is_empty() {
                ResolverAnswers::Sites
            } else if resolver.domains.is_none() {
                ResolverAnswers::All
            } else {
                // A site list set but empty leaves it no site, and the core skips it as a
                // fallback too (skipFallback).
                ResolverAnswers::None
            };
            ResolverView {
                kind: resolver.kind,
                address: resolver.address.clone(),
                host: resolver_host(resolver),
                route,
                forced,
                answers,
                sites,
                lists: resolver.lists.clone(),
            }
        })
        .collect();
    OverviewResponse {
        groups,
        managed: rules.managed.clone(),
        proxy_fallback: rules.proxy_fallback,
        domain_strategy: rules.domain_strategy,
        // How a name meets the network lists matters only when there are any.
        network_note: rules
            .groups
            .iter()
            .any(|group| !group.ips.is_empty())
            .then_some(rules.domain_strategy),
        dns: DnsView {
            resolvers,
            system: (!rules.system_names.is_empty()).then(|| SystemView {
                names: rules.system_names.clone(),
            }),
            hosts: rules
                .hosts
                .iter()
                .map(|(name, address)| HostView {
                    name: name.clone(),
                    address: address.clone(),
                    wildcard: name.starts_with("*."),
                })
                .collect(),
            fake_dns: rules.fake_dns,
        },
        overlaps: find_overlaps(rules, &lookup).map(|found| {
            found
                .into_iter()
                .map(|(key, overlap)| OverlapView {
                    never: overlap.never(),
                    action: key.action,
                    rule: key.rule,
                    sites: overlap.sites,
                    taken: overlap.taken,
                    whole: overlap.whole,
                    checked: overlap.checked,
                    complete: overlap.complete,
                    examples: overlap
                        .examples
                        .into_iter()
                        .map(|example| OverlapExampleView {
                            item: example.item,
                            action: example.hit.action,
                            rule: example.hit.rule,
                        })
                        .collect(),
                })
                .collect()
        }),
    }
}

/// `routingOverview`: reads the profile and the files, then [overview].
pub fn routing_overview(request: &OverviewRequest) -> Result<OverviewResponse, RoutingError> {
    let rules = RoutingRules::parse(&request.profile)?;
    let lists = ProfileLists::open(&GEODATA, &request.files);
    Ok(overview(&rules, &lists, request.server_carries_udp))
}

/// `routingCheck` request: `{profile?, files?, target, routes?}`.
#[derive(Clone, Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CheckRequest {
    /// The routing profile JSON text; null or missing when no profile runs: no rules, and what
    /// no rule takes goes to the server.
    #[serde(default)]
    pub profile: Option<String>,
    #[serde(default)]
    pub files: GeoFiles,
    /// What the user typed: a site, an address, a link ("https://Example.com:8443/x"),
    /// "[2001:db8::1]:443".
    pub target: String,
    #[serde(default)]
    pub routes: Option<NetworkRoutes>,
}

/// `routingCheck` response.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CheckResponse {
    /// `{"name": "www.example.com"}` (lower case, punycode) or `{"address": "192.0.2.1"}`; null
    /// when the text names neither (every other field is then empty).
    pub target: Option<Target>,
    /// The network routes keep the address out of the VPN: the rules never see it, and the
    /// fields below are empty.
    pub outside_vpn: bool,
    /// Where it goes: the hit's group, else where everything else goes.
    pub action: Option<RuleAction>,
    /// The rule that takes it; null when no rule does.
    pub hit: Option<RuleHit>,
    /// The first rule of each later group of another way that also matches it.
    pub also_match: Vec<RuleHit>,
    /// Rules before the decision the check cannot see (unread lists, ext: files) and, for a
    /// name no rule takes, the downloaded lists' links.
    pub unchecked: Vec<String>,
    /// "addressNext": no site rule takes the name and the core checks its address against the
    /// network rules next; "addressFirst": IPOnDemand checks the address against an earlier
    /// network rule first. Null for an address or when nothing is left to tell.
    pub note: Option<CheckNote>,
    /// True when an earlier unread rule/list or a resolved-address check could change [action].
    pub uncertain: bool,
    /// How the profile's DNS answers a name, told apart from where its connection goes; null for
    /// an address, which no lookup precedes.
    pub dns: Option<DnsCheckView>,
}

/// How the DNS answers a name, without asking anyone.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DnsCheckView {
    /// The fixed address that answers it (an exact name before the longest "*." wildcard): no
    /// lookup leaves the device and nothing below is asked.
    pub fixed: Option<HostView>,
    /// The System DNS name that covers it: the network's own resolver is asked first, and the
    /// resolvers only when it has no answer; they then see the name.
    pub system: Option<String>,
    /// Fake DNS gives apps an address of its own before any resolver is asked.
    pub fake: bool,
    /// The resolvers asked when nothing above answers, by their index in the overview's list, in
    /// order.
    pub resolvers: Vec<usize>,
    /// A list the check cannot read (or a downloaded DNS list) could change [resolvers].
    pub uncertain: bool,
}

/// How [rules] answer a lookup of [name] (lower case, punycode).
pub fn dns_check(rules: &RoutingRules, name: &str, entries: Lookup) -> DnsCheckView {
    use crate::dns_names::{DnsName, parse_dns_name, winning};
    let host = |(key, address): &(String, String)| HostView {
        name: key.clone(),
        address: address.clone(),
        wildcard: key.starts_with("*."),
    };
    let named: Vec<(DnsName, &(String, String))> = rules
        .hosts
        .iter()
        .filter_map(|entry| {
            let key = entry.0.strip_prefix("full:").unwrap_or(&entry.0);
            if entry.0.starts_with("full:") || !crate::dns_names::has_rule_prefix(&entry.0) {
                parse_dns_name(key).map(|name| (name, entry))
            } else {
                None
            }
        })
        .collect();
    // As the core does: an exact name, then the longest wildcard, then Xray's own rule keys.
    let bootstrap = rules.resolvers.iter().find_map(|resolver| {
        let address = resolver.bootstrap_ips.first()?;
        let url = url::Url::parse(&resolver.address).ok()?;
        (url.scheme() == "https" && url.host_str() == Some(name)).then(|| HostView {
            name: name.to_owned(),
            address: address.clone(),
            wildcard: false,
        })
    });
    let fixed = bootstrap
        .or_else(|| {
            winning(named.iter().map(|(name, entry)| (name, *entry)), name)
                .map(|(_, entry)| host(entry))
        })
        .or_else(|| {
            rules
                .hosts
                .iter()
                .filter(|(key, _)| {
                    crate::dns_names::has_rule_prefix(key) && !key.starts_with("full:")
                })
                .find(|(key, _)| site_matches(key, name, entries) == Some(true))
                .map(host)
        });
    if fixed.is_some() {
        return DnsCheckView {
            fixed,
            system: None,
            fake: false,
            resolvers: Vec::new(),
            uncertain: false,
        };
    }
    let system = rules
        .system_names
        .iter()
        .find(|text| parse_dns_name(text).is_some_and(|parsed| parsed.matches(name)))
        .cloned();
    let mut uncertain = false;
    let mut matched = Vec::new();
    for (index, resolver) in rules.resolvers.iter().enumerate() {
        let Some(domains) = &resolver.domains else {
            if !resolver.lists.is_empty() {
                uncertain = true;
            }
            continue;
        };
        let mut hit = false;
        for rule in domains {
            match site_matches(rule, name, entries) {
                Some(true) => hit = true,
                None => uncertain = true,
                Some(false) => {}
            }
        }
        if hit {
            matched.push(index);
        } else if !resolver.lists.is_empty() {
            uncertain = true;
        }
    }
    let primary = primary_resolver(rules);
    let real_name = rules.fake_dns
        && crate::compiler::FAKE_DNS_REAL_NAMES
            .iter()
            .any(|rule| site_matches(rule, name, entries) == Some(true));
    let (resolvers, fake) = if real_name {
        let mut order = matched;
        if let Some(primary) = primary.filter(|primary| !order.contains(primary)) {
            order.push(primary);
        }
        (order, false)
    } else if !matched.is_empty() {
        (matched, false)
    } else {
        (
            rules
                .resolvers
                .iter()
                .enumerate()
                .filter(|(_, resolver)| resolver.domains.is_none() && resolver.lists.is_empty())
                .map(|(index, _)| index)
                .collect(),
            rules.fake_dns,
        )
    };
    DnsCheckView {
        fixed: None,
        system,
        fake,
        resolvers,
        uncertain,
    }
}

/// The check of [target] under [rules] with [lists].
pub fn check(
    rules: &RoutingRules,
    lists: &ProfileLists,
    target: &str,
    routes: Option<&NetworkRoutes>,
) -> CheckResponse {
    let empty = |target, outside_vpn| CheckResponse {
        target,
        outside_vpn,
        action: None,
        hit: None,
        also_match: Vec::new(),
        unchecked: Vec::new(),
        note: None,
        uncertain: false,
        dns: None,
    };
    let Some(target) = check_target(target) else {
        return empty(None, false);
    };
    if let (Target::Address(address), Some(routes)) = (&target, routes)
        && outside_vpn(*address, routes)
    {
        return empty(Some(target), true);
    }
    let lookup = |kind: ListKind, code: &str| lists.lookup(kind, code);
    let check = check_target_route(&target, rules, &lookup);
    let dns = match &target {
        Target::Name(name) => Some(dns_check(rules, name, &lookup)),
        Target::Address(_) => None,
    };
    CheckResponse {
        target: Some(target),
        outside_vpn: false,
        action: Some(check.action),
        hit: check.hit,
        also_match: check.also_match,
        unchecked: check.unchecked,
        note: check.note,
        uncertain: check.uncertain,
        dns,
    }
}

/// `routingCheck`: reads the profile and the files, then [check].
pub fn routing_check(request: &CheckRequest) -> Result<CheckResponse, RoutingError> {
    let rules = match &request.profile {
        Some(profile) => RoutingRules::parse(profile)?,
        None => RoutingRules::empty(),
    };
    let lists = ProfileLists::open(&GEODATA, &request.files);
    Ok(check(
        &rules,
        &lists,
        &request.target,
        request.routes.as_ref(),
    ))
}

/// `routingLists` request: `{files}`.
#[derive(Clone, Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ListsRequest {
    #[serde(default)]
    pub files: GeoFiles,
}

/// A list to add ("Add a list" picker).
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ListItem {
    /// The rule that adds it ("geosite:youtube", "geoip:ru").
    pub rule: String,
    /// Lowercase code.
    pub code: String,
    pub label: RuleLabel,
    pub count: usize,
    /// The attribute names its entries have ("cn", "ads"), sorted; a rule can want them
    /// (geosite:google@cn).
    pub attributes: Vec<String>,
}

/// `routingLists` response: each file's non-empty lists sorted by code; null for a file not
/// read.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ListsResponse {
    pub sites: Option<Vec<ListItem>>,
    pub networks: Option<Vec<ListItem>>,
}

/// The lists of [lists]' files to add one from.
pub fn list_items(lists: &ProfileLists) -> ListsResponse {
    let items = |kind: ListKind, prefix: &str| {
        lists.of(kind).map(|index| {
            let mut items: Vec<ListItem> = index
                .lists()
                .filter(|(_, info)| info.count > 0)
                .map(|(code, info)| {
                    let rule = format!("{prefix}:{code}");
                    ListItem {
                        label: rule_label(&rule),
                        rule,
                        code: code.to_owned(),
                        count: info.count,
                        attributes: index.attribute_names(code),
                    }
                })
                .collect();
            items.sort_by(|a, b| a.code.cmp(&b.code));
            items
        })
    };
    ListsResponse {
        sites: items(ListKind::Sites, "geosite"),
        networks: items(ListKind::Networks, "geoip"),
    }
}

/// `routingLists`.
pub fn routing_lists(request: &ListsRequest) -> ListsResponse {
    list_items(&ProfileLists::open(&GEODATA, &request.files))
}

/// `routingEntries` request: `{files, rule, limit?}`.
#[derive(Clone, Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct EntriesRequest {
    #[serde(default)]
    pub files: GeoFiles,
    /// A list rule: "geosite:google@cn", "geoip:ru", "geoip:!ru", "!geoip:ru".
    pub rule: String,
    /// How many examples at most (default 4, at most 1000).
    #[serde(default = "default_limit")]
    pub limit: usize,
}

fn default_limit() -> usize {
    4
}

/// `routingEntries` response: `{"unread": true}` when the list's file is not given or cannot be
/// read; else the list.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(untagged, rename_all_fields = "camelCase")]
pub enum EntriesResponse {
    Unread {
        unread: bool,
    },
    List {
        kind: ListKind,
        code: String,
        /// Every address outside the list.
        inverted: bool,
        /// The file has no such list: the core gives it no entries.
        missing: bool,
        /// How many entries the rule takes (a site list's attributes keep those with them).
        count: usize,
        /// The shortest site names (as the file writes them) or the first networks.
        examples: Vec<String>,
    },
}

/// The entries of list [rule]; None when [rule] names no list.
pub fn list_entries(lists: &ProfileLists, rule: &str, limit: usize) -> Option<EntriesResponse> {
    let list = lists.list(rule)?;
    let inverted = is_inverted_rule(rule);
    if lists.of(list.kind).is_none() {
        return Some(EntriesResponse::Unread { unread: true });
    }
    let Some(info) = &list.info else {
        return Some(EntriesResponse::List {
            kind: list.kind,
            code: list.code,
            inverted,
            missing: true,
            count: 0,
            examples: Vec::new(),
        });
    };
    let Some(examples) = lists.examples(&list, limit.min(1000)) else {
        return Some(EntriesResponse::Unread { unread: true });
    };
    Some(EntriesResponse::List {
        kind: list.kind,
        count: info.count,
        code: list.code,
        inverted,
        missing: false,
        examples,
    })
}

/// `routingEntries`; None when the rule names no list.
pub fn routing_entries(request: &EntriesRequest) -> Option<EntriesResponse> {
    let lists = ProfileLists::open(&GEODATA, &request.files);
    list_entries(&lists, &request.rule, request.limit)
}

/// `routingDescribe` request: `{rule, files?}`.
#[derive(Clone, Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct DescribeRequest {
    /// The typed text or a rule.
    pub rule: String,
    #[serde(default)]
    pub files: GeoFiles,
}

/// `routingDescribe`: [describe_rule].
pub fn routing_describe(request: &DescribeRequest) -> RuleMeaning {
    describe_rule(&request.rule, &ProfileLists::open(&GEODATA, &request.files))
}
