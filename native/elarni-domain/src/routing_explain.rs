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
use std::collections::{BTreeMap, BTreeSet, BinaryHeap, HashMap, HashSet};
use std::fmt;
use std::net::{IpAddr, Ipv6Addr};
use std::sync::Arc;

use regex::Regex;
use serde::{Deserialize, Deserializer, Serialize, de};

use crate::geodata::{
    Addr, GEODATA, GeoEntries, GeoFileState, GeoFileStatus, GeoIndex, GeoListInfo, GeodataFiles,
    ListKind, Network, format_network, in_network, last_address, merge_ranges, network_range,
    next_address, width,
};
use crate::model::{
    EffectiveRouteOrigin, EffectiveRuleV2, EffectiveTarget, ROUTE_MODEL_V2_VERSION, RouteAction,
    RouteDomainStrategy, RouteModel, RouteModelV2,
};
use crate::policy::{
    CatalogNode, MAX_POLICY_GROUP_MEMBERS, MAX_POLICY_GROUPS, ManagedListState,
    ManagedSourceStatus, MissingManagedListBehavior, NodeEligibility, PolicyCatalogContext,
    PolicyError, PolicyErrorCode, PolicyGroup, PolicyGroupStrategy, PolicySlotMap, PolicyTarget,
    ROUTING_POLICY_VERSION, ResolvedManagedSource, RouteModelV2Options, RoutingPolicy, ServerRef,
    TargetSlotResolution, UnavailableReason, ValidationMode, deserialize_object,
    deserialize_unique_map, ensure_limit, resolve_effective_route_model_v2, some_label,
    some_non_null, some_string_enum, validate_id,
};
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

#[derive(Clone)]
struct RawOverlap {
    sites: bool,
    taken: usize,
    whole: usize,
    checked: usize,
    complete: bool,
    examples: Vec<(String, usize)>,
}

/// Shared site-overlap calculation returning raw hit indices for both v1 and v2 callers.
fn site_overlap_raw(
    rule: &str,
    cover: &SiteCover,
    entries: Lookup,
    mut on_hit: impl FnMut(usize),
) -> Option<RawOverlap> {
    let (names, complete) = site_items(rule, entries)?;
    let (mut taken, mut whole) = (0, 0);
    let mut examples = Vec::new();
    let mut take = |name: &str, by: usize, taken: &mut usize| {
        on_hit(by);
        *taken += 1;
        if examples.len() < 3 {
            examples.push((name.to_owned(), by));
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
    Some(RawOverlap {
        sites: true,
        taken,
        whole,
        checked: names.len(),
        complete,
        examples,
    })
}

/// What earlier groups take of later site [rule], if anything.
fn site_overlap(
    rule: &str,
    cover: &SiteCover,
    entries: Lookup,
    hits: &[RuleHit],
) -> Option<Overlap> {
    let raw = site_overlap_raw(rule, cover, entries, |_| {})?;
    Some(Overlap {
        sites: raw.sites,
        taken: raw.taken,
        whole: raw.whole,
        checked: raw.checked,
        complete: raw.complete,
        examples: raw
            .examples
            .into_iter()
            .map(|(item, by)| OverlapExample {
                item,
                hit: hits[by].clone(),
            })
            .collect(),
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

fn inverted_set_ranges(set: &[(usize, &IpEntry)], v6: bool) -> Vec<(u128, u128)> {
    let held = merge_ranges(
        set.iter().flat_map(|(_, entry)| entry.ranges(v6)).collect(),
        v6,
    );
    if held.is_empty() {
        return Vec::new();
    }
    let mut ranges = Vec::with_capacity(held.len() + 1);
    let mut start = Some(0u128);
    for (first, last) in held {
        let from = start.expect("checked below");
        if first > from {
            ranges.push((from, first - 1));
        }
        start = next_address(last, v6);
        if start.is_none() {
            break;
        }
    }
    if let Some(from) = start {
        ranges.push((from, last_address(v6)));
    }
    ranges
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
                let pieces = &mut self.pieces[usize::from(v6)];
                for (first, last) in inverted_set_ranges(&set, v6) {
                    pieces.push(Segment { first, last, by });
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

/// Shared network-overlap calculation returning raw hit indices for both v1 and v2 callers.
fn network_overlap_raw(
    entry: &IpEntry,
    cover: &NetworkCover,
    mut on_hit: impl FnMut(usize),
) -> Option<RawOverlap> {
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
        for run in &segments[from..to] {
            on_hit(run.by);
        }
        if covered {
            whole += 1;
            taken += 1;
            if examples.len() < 3 {
                examples.push((format_network(*network), segments[from].by));
            }
            continue;
        }
        // Only some of its addresses go elsewhere: each run that takes them.
        taken += to - from;
        for run in &segments[from..to] {
            if examples.len() >= 3 {
                break;
            }
            examples.push((
                range_text(run.first.max(first), run.last.min(last), v6),
                run.by,
            ));
        }
    }
    if taken == 0 {
        return None;
    }
    Some(RawOverlap {
        sites: false,
        taken,
        whole,
        checked: networks.len(),
        complete: true,
        examples,
    })
}

/// Exact set-difference overlap for a pre-collected inverted IP set (CIDR or geoip list) against
/// earlier rules in [cover], matching Xray's `HeuristicIPMatcher` semantics where all negated
/// entries of the same kind in one rule combine into a single complement set.
fn inverted_set_overlap_raw(
    set: &[(usize, &IpEntry)],
    cover: &NetworkCover,
    mut on_hit: impl FnMut(usize),
) -> Option<RawOverlap> {
    if set.is_empty() || !set.iter().all(|(_, e)| e.known()) {
        return None;
    }
    let (mut taken, mut whole, mut checked) = (0usize, 0usize, 0usize);
    let mut examples = Vec::new();
    for v6 in [false, true] {
        for (first, last) in inverted_set_ranges(set, v6) {
            checked += 1;
            let (covered, from, to) = cover.find(first, last, v6);
            if from >= to {
                continue;
            }
            let segments = cover.segments(v6);
            for run in &segments[from..to] {
                on_hit(run.by);
            }
            if covered {
                whole += 1;
                taken += 1;
                if examples.len() < 3 {
                    examples.push((range_text(first, last, v6), segments[from].by));
                }
                continue;
            }
            taken += to - from;
            for run in &segments[from..to] {
                if examples.len() >= 3 {
                    break;
                }
                examples.push((
                    range_text(run.first.max(first), run.last.min(last), v6),
                    run.by,
                ));
            }
        }
    }
    if taken == 0 {
        return None;
    }
    Some(RawOverlap {
        sites: false,
        taken,
        whole,
        checked,
        complete: true,
        examples,
    })
}

/// What earlier groups take of later network [entry]'s networks, if anything. An inverted
/// entry, an ext: file or a network the core refuses cannot be listed.
fn network_overlap(entry: &IpEntry, cover: &NetworkCover, hits: &[RuleHit]) -> Option<Overlap> {
    let raw = network_overlap_raw(entry, cover, |_| {})?;
    Some(Overlap {
        sites: raw.sites,
        taken: raw.taken,
        whole: raw.whole,
        checked: raw.checked,
        complete: raw.complete,
        examples: raw
            .examples
            .into_iter()
            .map(|(item, by)| OverlapExample {
                item,
                hit: hits[by].clone(),
            })
            .collect(),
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
    pub sites_status: GeoFileStatus,
    pub networks_status: GeoFileStatus,
    files: Option<&'a GeodataFiles>,
    memory: HashMap<(ListKind, String), Arc<GeoEntries>>,
}

impl<'a> ProfileLists<'a> {
    /// The lists of the files at [paths], read through [files].
    pub fn open(files: &'a GeodataFiles, paths: &GeoFiles) -> Self {
        let (sites_status, sites) = files.inspect(paths.sites.as_deref(), ListKind::Sites);
        let (networks_status, networks) =
            files.inspect(paths.networks.as_deref(), ListKind::Networks);
        Self {
            sites,
            networks,
            sites_status,
            networks_status,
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
        let status = |index: &Option<Arc<GeoIndex>>, kind: ListKind| match index {
            Some(index) => GeoFileStatus {
                kind,
                state: GeoFileState::Ready,
                list_count: Some(index.list_count()),
                byte_length: index.byte_length(),
            },
            None => GeoFileStatus {
                kind,
                state: GeoFileState::NotProvided,
                list_count: None,
                byte_length: None,
            },
        };
        let sites = sites.map(Arc::new);
        let networks = networks.map(Arc::new);
        ProfileLists {
            sites_status: status(&sites, ListKind::Sites),
            networks_status: status(&networks, ListKind::Networks),
            sites,
            networks,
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

    /// Content digest of the loaded geofile of [kind] for cache invalidation when callers omit an
    /// explicit `assetRevision`. Uses the raw file SHA-256 when read from disk/bytes, or hashes
    /// in-memory list contents deterministically for [`ProfileLists::memory`].
    pub(crate) fn content_digest(&self, kind: ListKind) -> Option<String> {
        let index = self.of(kind)?;
        if let Some(digest) = index.content_digest() {
            return Some(digest.to_owned());
        }
        let mut hasher = crate::catalog::Sha256Hasher::new();
        for (code, info) in index.lists() {
            hasher.update(code.as_bytes());
            hasher.update(&[0]);
            hasher.update(&(info.count as u64).to_be_bytes());
            for ex in &info.examples {
                hasher.update(ex.as_bytes());
                hasher.update(&[1]);
            }
            if let Some(entries) = self.memory.get(&(kind, code.to_owned())) {
                for site in &entries.sites {
                    hasher.update(&[site.kind as u8]);
                    hasher.update(site.value.as_bytes());
                    hasher.update(&[2]);
                    for attr in &site.attributes {
                        hasher.update(attr.as_bytes());
                        hasher.update(&[3]);
                    }
                }
                for net in &entries.networks {
                    hasher.update(&[u8::from(net.address.v6)]);
                    hasher.update(&net.address.bits.to_be_bytes());
                    hasher.update(&net.prefix.to_be_bytes());
                }
            }
            hasher.update(&[0xff]);
        }
        Some(hasher.finish_hex())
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
#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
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

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq, Serialize)]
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

// ---------------------------------------------------------------------------
// Policy-aware v2 explanation model (PER_RULE_ROUTING_PLAN §§2.5, 2.6, 3.5, PR 22)
// Driven by the exact same effective RouteModelV2 sequence as compilation.
// ---------------------------------------------------------------------------

const MAX_EXPLAIN_REASON_BYTES: usize = 128;
const MAX_EXPLAIN_REVISION_BYTES: usize = 128;
const MAX_EXPLAIN_SERVERS: usize = 16_384;

/// Typed error returned by policy-versioned explanation calls.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum PolicyExplainError {
    Policy(PolicyError),
    Routing(RoutingError),
    ResponseTooLarge,
}

impl From<PolicyError> for PolicyExplainError {
    fn from(error: PolicyError) -> Self {
        Self::Policy(error)
    }
}

impl From<RoutingError> for PolicyExplainError {
    fn from(error: RoutingError) -> Self {
        Self::Routing(error)
    }
}

/// Validation mode for policy-versioned explanations. `Explain`, the default, says what a saved policy
/// does: repair-blocked targets, empty groups and servers that a connect would refuse block. The other two
/// check a policy and refuse such a server.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum PolicyValidationMode {
    UserEdit,
    TrustedRepair,
    #[default]
    Explain,
}

impl<'de> Deserialize<'de> for PolicyValidationMode {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        match String::deserialize(deserializer)?.as_str() {
            "userEdit" => Ok(Self::UserEdit),
            "trustedRepair" => Ok(Self::TrustedRepair),
            "explain" => Ok(Self::Explain),
            other => Err(de::Error::unknown_variant(
                other,
                &["userEdit", "trustedRepair", "explain"],
            )),
        }
    }
}

impl From<PolicyValidationMode> for ValidationMode {
    fn from(mode: PolicyValidationMode) -> Self {
        match mode {
            PolicyValidationMode::UserEdit => Self::UserEdit,
            PolicyValidationMode::TrustedRepair | PolicyValidationMode::Explain => {
                Self::TrustedRepair
            }
        }
    }
}

/// Distinguishes Default Proxy routing through a single node vs a provider profile's own graph.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum DefaultProxyKind {
    #[default]
    Node,
    ProviderProfile,
}

impl<'de> Deserialize<'de> for DefaultProxyKind {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        match String::deserialize(deserializer)?.as_str() {
            "node" => Ok(Self::Node),
            "providerProfile" => Ok(Self::ProviderProfile),
            other => Err(de::Error::unknown_variant(
                other,
                &["node", "providerProfile"],
            )),
        }
    }
}

/// Safe metadata describing the selected Default Proxy (no server secrets).
#[derive(Clone, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DefaultProxyMeta {
    pub kind: DefaultProxyKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_label: Option<String>,
    pub carries_udp: bool,
}

impl Default for DefaultProxyMeta {
    fn default() -> Self {
        Self {
            kind: DefaultProxyKind::Node,
            label: None,
            source_label: None,
            carries_udp: true,
        }
    }
}

impl fmt::Debug for DefaultProxyMeta {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "DefaultProxyMeta(kind={:?}, carries_udp={})",
            self.kind, self.carries_udp
        )
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RawDefaultProxyMeta {
    #[serde(default)]
    kind: DefaultProxyKind,
    #[serde(default, deserialize_with = "some_label")]
    label: Option<String>,
    #[serde(default, deserialize_with = "some_label")]
    source_label: Option<String>,
    #[serde(default = "default_true")]
    carries_udp: bool,
}

impl<'de> Deserialize<'de> for DefaultProxyMeta {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw: RawDefaultProxyMeta = deserialize_object(deserializer)?;
        Ok(Self {
            kind: raw.kind,
            label: raw.label,
            source_label: raw.source_label,
            carries_udp: raw.carries_udp,
        })
    }
}

/// Secret-free metadata for one catalog server node used in explanations.
#[derive(Clone, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ExplainServerMeta {
    pub server: ServerRef,
    pub label: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_label: Option<String>,
    pub hidden: bool,
    pub eligibility: NodeEligibility,
    pub carries_udp: bool,
}

impl fmt::Debug for ExplainServerMeta {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "ExplainServerMeta([REDACTED], hidden={}, eligibility={:?}, carries_udp={})",
            self.hidden, self.eligibility, self.carries_udp
        )
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RawExplainServerMeta {
    server: ServerRef,
    #[serde(deserialize_with = "some_label")]
    label: Option<String>,
    #[serde(default, deserialize_with = "some_label")]
    source_label: Option<String>,
    #[serde(default)]
    hidden: bool,
    #[serde(default)]
    eligibility: NodeEligibility,
    #[serde(default = "default_true")]
    carries_udp: bool,
}

impl<'de> Deserialize<'de> for ExplainServerMeta {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw: RawExplainServerMeta = deserialize_object(deserializer)?;
        Ok(Self {
            server: raw.server,
            label: raw.label.unwrap_or_else(|| "Server".to_owned()),
            source_label: raw.source_label,
            hidden: raw.hidden,
            eligibility: raw.eligibility,
            carries_udp: raw.carries_udp,
        })
    }
}

/// Secret-free catalog context for policy explanations (server metadata + shared PolicyGroups).
#[derive(Clone, Default, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ExplainCatalog {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub servers: Vec<ExplainServerMeta>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub groups: Vec<PolicyGroup>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub server_slots: Vec<ServerRef>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub group_slots: Vec<String>,
}

impl fmt::Debug for ExplainCatalog {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "ExplainCatalog(servers={}, groups={}, server_slots={}, group_slots={})",
            self.servers.len(),
            self.groups.len(),
            self.server_slots.len(),
            self.group_slots.len()
        )
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RawExplainCatalog {
    #[serde(default)]
    servers: Vec<ExplainServerMeta>,
    #[serde(default)]
    groups: Vec<PolicyGroup>,
    #[serde(default)]
    server_slots: Vec<ServerRef>,
    #[serde(default)]
    group_slots: Vec<String>,
}

impl<'de> Deserialize<'de> for ExplainCatalog {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw: RawExplainCatalog = deserialize_object(deserializer)?;
        Ok(Self {
            servers: raw.servers,
            groups: raw.groups,
            server_slots: raw.server_slots,
            group_slots: raw.group_slots,
        })
    }
}

/// Persisted managed domain list content and optional revision for explanation calls.
#[derive(Clone, Eq, PartialEq, Serialize)]
#[serde(
    tag = "state",
    rename_all = "camelCase",
    rename_all_fields = "camelCase"
)]
pub enum ManagedListInput {
    Ready {
        domains: Vec<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        revision: Option<String>,
    },
    Missing {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        revision: Option<String>,
    },
}

impl fmt::Debug for ManagedListInput {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Ready { domains, revision } => write!(
                f,
                "ManagedListInput::Ready(domains={}, has_revision={})",
                domains.len(),
                revision.is_some()
            ),
            Self::Missing { revision } => {
                write!(
                    f,
                    "ManagedListInput::Missing(has_revision={})",
                    revision.is_some()
                )
            }
        }
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RawManagedListInput {
    state: String,
    #[serde(default, deserialize_with = "some_non_null")]
    domains: Option<Vec<String>>,
    #[serde(default, deserialize_with = "some_non_null")]
    revision: Option<String>,
}

impl<'de> Deserialize<'de> for ManagedListInput {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw: RawManagedListInput = deserialize_object(deserializer)?;
        match raw.state.as_str() {
            "ready" => Ok(Self::Ready {
                domains: raw
                    .domains
                    .ok_or_else(|| de::Error::missing_field("domains"))?,
                revision: raw.revision,
            }),
            "missing" if raw.domains.is_none() => Ok(Self::Missing {
                revision: raw.revision,
            }),
            "missing" => Err(de::Error::custom("unexpected domains for missing list")),
            other => Err(de::Error::unknown_variant(other, &["ready", "missing"])),
        }
    }
}

/// Live policy group state (aligned with Go `xray.PolicyGroupState`).
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum ExplainGroupState {
    Inactive,
    Checking,
    Ready,
    Degraded,
    Blocked,
}

impl<'de> Deserialize<'de> for ExplainGroupState {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        match String::deserialize(deserializer)?.as_str() {
            "inactive" => Ok(Self::Inactive),
            "checking" => Ok(Self::Checking),
            "ready" => Ok(Self::Ready),
            "degraded" => Ok(Self::Degraded),
            "blocked" => Ok(Self::Blocked),
            other => Err(de::Error::unknown_variant(
                other,
                &["inactive", "checking", "ready", "degraded", "blocked"],
            )),
        }
    }
}

/// Live policy member state (aligned with Go `xray.PolicyMemberState`).
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum ExplainMemberState {
    Available,
    Active,
    Unavailable,
}

impl<'de> Deserialize<'de> for ExplainMemberState {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        match String::deserialize(deserializer)?.as_str() {
            "available" => Ok(Self::Available),
            "active" => Ok(Self::Active),
            "unavailable" => Ok(Self::Unavailable),
            other => Err(de::Error::unknown_variant(
                other,
                &["available", "active", "unavailable"],
            )),
        }
    }
}

/// Read-only runtime status of one member inside a policy group snapshot.
#[derive(Clone, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RuntimeMemberSnapshot {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub member_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub slot: Option<u32>,
    pub state: ExplainMemberState,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub latency_ms: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sample_age_ms: Option<i64>,
}

impl fmt::Debug for RuntimeMemberSnapshot {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "RuntimeMemberSnapshot(slot={:?}, state={:?})",
            self.slot, self.state
        )
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RawRuntimeMemberSnapshot {
    #[serde(default, deserialize_with = "some_non_null")]
    member_id: Option<String>,
    #[serde(default, deserialize_with = "some_non_null")]
    slot: Option<u32>,
    state: ExplainMemberState,
    #[serde(default, deserialize_with = "some_non_null")]
    reason: Option<String>,
    #[serde(default, deserialize_with = "some_non_null")]
    latency_ms: Option<i64>,
    #[serde(default, deserialize_with = "some_non_null")]
    sample_age_ms: Option<i64>,
}

impl<'de> Deserialize<'de> for RuntimeMemberSnapshot {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw: RawRuntimeMemberSnapshot = deserialize_object(deserializer)?;
        Ok(Self {
            member_id: raw.member_id,
            slot: raw.slot,
            state: raw.state,
            reason: raw.reason,
            latency_ms: raw.latency_ms,
            sample_age_ms: raw.sample_age_ms,
        })
    }
}

/// Read-only runtime status of one policy group in an active session snapshot.
#[derive(Clone, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RuntimeGroupSnapshot {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub group_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub slot: Option<u32>,
    pub generation: u64,
    pub state: ExplainGroupState,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_member_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_slot: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub members: Vec<RuntimeMemberSnapshot>,
}

impl fmt::Debug for RuntimeGroupSnapshot {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "RuntimeGroupSnapshot(slot={:?}, gen={}, state={:?}, members={})",
            self.slot,
            self.generation,
            self.state,
            self.members.len()
        )
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RawRuntimeGroupSnapshot {
    #[serde(default, deserialize_with = "some_non_null")]
    group_id: Option<String>,
    #[serde(default, deserialize_with = "some_non_null")]
    slot: Option<u32>,
    #[serde(default)]
    generation: u64,
    state: ExplainGroupState,
    #[serde(default, deserialize_with = "some_non_null")]
    active_member_id: Option<String>,
    #[serde(default, deserialize_with = "some_non_null")]
    active_slot: Option<u32>,
    #[serde(default, deserialize_with = "some_non_null")]
    reason: Option<String>,
    #[serde(default)]
    members: Vec<RuntimeMemberSnapshot>,
}

impl<'de> Deserialize<'de> for RuntimeGroupSnapshot {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw: RawRuntimeGroupSnapshot = deserialize_object(deserializer)?;
        Ok(Self {
            group_id: raw.group_id,
            slot: raw.slot,
            generation: raw.generation,
            state: raw.state,
            active_member_id: raw.active_member_id,
            active_slot: raw.active_slot,
            reason: raw.reason,
            members: raw.members,
        })
    }
}

/// Read-only runtime availability of one fixed policy server target.
#[derive(Clone, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RuntimeServerSnapshot {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub server: Option<ServerRef>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub slot: Option<u32>,
    pub available: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

impl fmt::Debug for RuntimeServerSnapshot {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "RuntimeServerSnapshot(slot={:?}, available={})",
            self.slot, self.available
        )
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RawRuntimeServerSnapshot {
    #[serde(default, deserialize_with = "some_non_null")]
    server: Option<ServerRef>,
    #[serde(default, deserialize_with = "some_non_null")]
    slot: Option<u32>,
    available: bool,
    #[serde(default, deserialize_with = "some_non_null")]
    reason: Option<String>,
}

impl<'de> Deserialize<'de> for RuntimeServerSnapshot {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw: RawRuntimeServerSnapshot = deserialize_object(deserializer)?;
        Ok(Self {
            server: raw.server,
            slot: raw.slot,
            available: raw.available,
            reason: raw.reason,
        })
    }
}

/// Optional read-only runtime session snapshot supplied to policy explanations (never runs probes
/// or advances selection).
#[derive(Clone, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RuntimeExplainSnapshot {
    pub version: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revision: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy_sequence: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub route_generation: Option<u64>,
    pub using_previous_config: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub groups: Vec<RuntimeGroupSnapshot>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub servers: Vec<RuntimeServerSnapshot>,
}

impl fmt::Debug for RuntimeExplainSnapshot {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "RuntimeExplainSnapshot(v{}, rev={:?}, seq={:?}, gen={:?}, prev={}, groups={}, servers={})",
            self.version,
            self.revision,
            self.policy_sequence,
            self.route_generation,
            self.using_previous_config,
            self.groups.len(),
            self.servers.len()
        )
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RawRuntimeExplainSnapshot {
    version: u32,
    #[serde(default, deserialize_with = "some_non_null")]
    revision: Option<u64>,
    #[serde(default, deserialize_with = "some_non_null")]
    policy_sequence: Option<u64>,
    #[serde(default, deserialize_with = "some_non_null")]
    route_generation: Option<u64>,
    #[serde(default)]
    using_previous_config: bool,
    #[serde(default)]
    groups: Vec<RuntimeGroupSnapshot>,
    #[serde(default)]
    servers: Vec<RuntimeServerSnapshot>,
}

impl<'de> Deserialize<'de> for RuntimeExplainSnapshot {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw: RawRuntimeExplainSnapshot = deserialize_object(deserializer)?;
        Ok(Self {
            version: raw.version,
            revision: raw.revision,
            policy_sequence: raw.policy_sequence,
            route_generation: raw.route_generation,
            using_previous_config: raw.using_previous_config,
            groups: raw.groups,
            servers: raw.servers,
        })
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RawStrictGeoFiles {
    #[serde(default, deserialize_with = "some_non_null")]
    sites: Option<String>,
    #[serde(default, deserialize_with = "some_non_null")]
    networks: Option<String>,
}

#[derive(Clone, Default)]
struct StrictGeoFiles(GeoFiles);

impl<'de> Deserialize<'de> for StrictGeoFiles {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw: RawStrictGeoFiles = deserialize_object(deserializer)?;
        Ok(Self(GeoFiles {
            sites: raw.sites,
            networks: raw.networks,
        }))
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RawStrictNetworkRoutes {
    #[serde(default)]
    included: Vec<String>,
    #[serde(default)]
    excluded: Vec<String>,
    #[serde(default)]
    include_all: bool,
}

#[derive(Clone)]
struct StrictNetworkRoutes(NetworkRoutes);

impl<'de> Deserialize<'de> for StrictNetworkRoutes {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw: RawStrictNetworkRoutes = deserialize_object(deserializer)?;
        Ok(Self(NetworkRoutes {
            included: raw.included,
            excluded: raw.excluded,
            include_all: raw.include_all,
        }))
    }
}

/// Versioned policy-aware `routingOverview` request (`policyVersion: 1`, secret-free).
#[derive(Clone)]
pub struct PolicyOverviewRequest {
    pub policy_version: u32,
    pub profile: Option<String>,
    pub policy: Option<RoutingPolicy>,
    pub routes_v2: Option<RouteModelV2>,
    pub catalog: Option<ExplainCatalog>,
    pub managed_lists: BTreeMap<String, ManagedListInput>,
    pub files: GeoFiles,
    pub default_proxy: Option<DefaultProxyMeta>,
    pub server_carries_udp: bool,
    pub system_dns_unavailable: bool,
    pub validation_mode: PolicyValidationMode,
    pub runtime_snapshot: Option<RuntimeExplainSnapshot>,
    pub draft_revision: Option<String>,
    pub asset_revision: Option<String>,
}

impl fmt::Debug for PolicyOverviewRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "PolicyOverviewRequest(v{}, has_profile={}, has_policy={}, has_routes_v2={}, managed={}, has_snapshot={})",
            self.policy_version,
            self.profile.is_some(),
            self.policy.is_some(),
            self.routes_v2.is_some(),
            self.managed_lists.len(),
            self.runtime_snapshot.is_some()
        )
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RawPolicyOverviewRequest {
    policy_version: u32,
    #[serde(default, deserialize_with = "some_non_null")]
    profile: Option<String>,
    #[serde(default, deserialize_with = "some_non_null")]
    policy: Option<RoutingPolicy>,
    #[serde(default, deserialize_with = "some_non_null")]
    routes_v2: Option<RouteModelV2>,
    #[serde(default, deserialize_with = "some_non_null")]
    catalog: Option<ExplainCatalog>,
    #[serde(default, deserialize_with = "deserialize_unique_map")]
    managed_lists: BTreeMap<String, ManagedListInput>,
    #[serde(default)]
    files: StrictGeoFiles,
    #[serde(default, deserialize_with = "some_non_null")]
    default_proxy: Option<DefaultProxyMeta>,
    #[serde(default = "default_true")]
    server_carries_udp: bool,
    #[serde(default)]
    system_dns_unavailable: bool,
    #[serde(default, deserialize_with = "some_string_enum")]
    validation_mode: Option<PolicyValidationMode>,
    #[serde(default, deserialize_with = "some_non_null")]
    runtime_snapshot: Option<RuntimeExplainSnapshot>,
    #[serde(default, deserialize_with = "some_non_null")]
    draft_revision: Option<String>,
    #[serde(default, deserialize_with = "some_non_null")]
    asset_revision: Option<String>,
}

impl<'de> Deserialize<'de> for PolicyOverviewRequest {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw: RawPolicyOverviewRequest = deserialize_object(deserializer)?;
        Ok(Self {
            policy_version: raw.policy_version,
            profile: raw.profile,
            policy: raw.policy,
            routes_v2: raw.routes_v2,
            catalog: raw.catalog,
            managed_lists: raw.managed_lists,
            files: raw.files.0,
            default_proxy: raw.default_proxy,
            server_carries_udp: raw.server_carries_udp,
            system_dns_unavailable: raw.system_dns_unavailable,
            validation_mode: raw.validation_mode.unwrap_or_default(),
            runtime_snapshot: raw.runtime_snapshot,
            draft_revision: raw.draft_revision,
            asset_revision: raw.asset_revision,
        })
    }
}

/// Versioned policy-aware `routingCheck` request (`policyVersion: 1`, secret-free).
#[derive(Clone)]
pub struct PolicyCheckRequest {
    pub policy_version: u32,
    pub profile: Option<String>,
    pub policy: Option<RoutingPolicy>,
    pub routes_v2: Option<RouteModelV2>,
    pub catalog: Option<ExplainCatalog>,
    pub managed_lists: BTreeMap<String, ManagedListInput>,
    pub files: GeoFiles,
    pub target: String,
    pub routes: Option<NetworkRoutes>,
    pub default_proxy: Option<DefaultProxyMeta>,
    pub server_carries_udp: bool,
    pub system_dns_unavailable: bool,
    pub validation_mode: PolicyValidationMode,
    pub runtime_snapshot: Option<RuntimeExplainSnapshot>,
    pub draft_revision: Option<String>,
    pub asset_revision: Option<String>,
}

impl fmt::Debug for PolicyCheckRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "PolicyCheckRequest(v{}, has_profile={}, has_policy={}, has_routes_v2={}, has_routes={}, has_snapshot={})",
            self.policy_version,
            self.profile.is_some(),
            self.policy.is_some(),
            self.routes_v2.is_some(),
            self.routes.is_some(),
            self.runtime_snapshot.is_some()
        )
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RawPolicyCheckRequest {
    policy_version: u32,
    #[serde(default)]
    profile: Option<String>,
    #[serde(default, deserialize_with = "some_non_null")]
    policy: Option<RoutingPolicy>,
    #[serde(default, deserialize_with = "some_non_null")]
    routes_v2: Option<RouteModelV2>,
    #[serde(default, deserialize_with = "some_non_null")]
    catalog: Option<ExplainCatalog>,
    #[serde(default, deserialize_with = "deserialize_unique_map")]
    managed_lists: BTreeMap<String, ManagedListInput>,
    #[serde(default)]
    files: StrictGeoFiles,
    target: String,
    #[serde(default)]
    routes: Option<StrictNetworkRoutes>,
    #[serde(default, deserialize_with = "some_non_null")]
    default_proxy: Option<DefaultProxyMeta>,
    #[serde(default = "default_true")]
    server_carries_udp: bool,
    #[serde(default)]
    system_dns_unavailable: bool,
    #[serde(default, deserialize_with = "some_string_enum")]
    validation_mode: Option<PolicyValidationMode>,
    #[serde(default, deserialize_with = "some_non_null")]
    runtime_snapshot: Option<RuntimeExplainSnapshot>,
    #[serde(default, deserialize_with = "some_non_null")]
    draft_revision: Option<String>,
    #[serde(default, deserialize_with = "some_non_null")]
    asset_revision: Option<String>,
}

impl<'de> Deserialize<'de> for PolicyCheckRequest {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw: RawPolicyCheckRequest = deserialize_object(deserializer)?;
        Ok(Self {
            policy_version: raw.policy_version,
            profile: raw.profile,
            policy: raw.policy,
            routes_v2: raw.routes_v2,
            catalog: raw.catalog,
            managed_lists: raw.managed_lists,
            files: raw.files.0,
            target: raw.target,
            routes: raw.routes.map(|r| r.0),
            default_proxy: raw.default_proxy,
            server_carries_udp: raw.server_carries_udp,
            system_dns_unavailable: raw.system_dns_unavailable,
            validation_mode: raw.validation_mode.unwrap_or_default(),
            runtime_snapshot: raw.runtime_snapshot,
            draft_revision: raw.draft_revision,
            asset_revision: raw.asset_revision,
        })
    }
}

// --- Policy-aware response DTOs ---

/// Logical origin of an effective rule in policy explanations.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(
    tag = "kind",
    rename_all = "camelCase",
    rename_all_fields = "camelCase"
)]
pub enum ExplainRuleOrigin {
    Builtin {
        action: RuleAction,
        index: u32,
    },
    Custom {
        index: u32,
    },
    Managed {
        source_id: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        url: Option<String>,
        index: u32,
    },
}

/// Origin of a `routingCheck` decision (either a matched rule or the profile fallback).
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(
    tag = "kind",
    rename_all = "camelCase",
    rename_all_fields = "camelCase"
)]
pub enum ExplainDecisionOrigin {
    Builtin {
        action: RuleAction,
        index: u32,
    },
    Custom {
        index: u32,
    },
    Managed {
        source_id: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        url: Option<String>,
        index: u32,
    },
    Fallback,
}

impl From<ExplainRuleOrigin> for ExplainDecisionOrigin {
    fn from(origin: ExplainRuleOrigin) -> Self {
        match origin {
            ExplainRuleOrigin::Builtin { action, index } => Self::Builtin { action, index },
            ExplainRuleOrigin::Custom { index } => Self::Custom { index },
            ExplainRuleOrigin::Managed {
                source_id,
                url,
                index,
            } => Self::Managed {
                source_id,
                url,
                index,
            },
        }
    }
}

/// Safe view of one member inside an explained policy server group.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ExplainGroupMember {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub member_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub slot: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub server: Option<ServerRef>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub server_slot: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source_label: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub state: Option<ExplainMemberState>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub latency_ms: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sample_age_ms: Option<i64>,
}

/// Rich v2 destination view shared across Overview, Check a site, overlaps, and DNS pinning.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(
    tag = "kind",
    rename_all = "camelCase",
    rename_all_fields = "camelCase"
)]
pub enum ExplainTarget {
    Block,
    Direct,
    Proxy {
        default_proxy_kind: DefaultProxyKind,
        #[serde(skip_serializing_if = "Option::is_none")]
        label: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        source_label: Option<String>,
    },
    Server {
        #[serde(skip_serializing_if = "Option::is_none")]
        slot: Option<u32>,
        #[serde(skip_serializing_if = "Option::is_none")]
        server: Option<ServerRef>,
        #[serde(skip_serializing_if = "Option::is_none")]
        label: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        source_label: Option<String>,
        available: bool,
        blocked: bool,
        #[serde(skip_serializing_if = "Option::is_none")]
        reason: Option<String>,
    },
    Group {
        #[serde(skip_serializing_if = "Option::is_none")]
        slot: Option<u32>,
        #[serde(skip_serializing_if = "Option::is_none")]
        group_id: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        name: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        strategy: Option<PolicyGroupStrategy>,
        state: ExplainGroupState,
        blocked: bool,
        #[serde(skip_serializing_if = "Option::is_none")]
        reason: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        generation: Option<u64>,
        #[serde(skip_serializing_if = "Option::is_none")]
        active_member: Option<Box<ExplainGroupMember>>,
        #[serde(skip_serializing_if = "Option::is_none")]
        intended_member: Option<Box<ExplainGroupMember>>,
        members: Vec<ExplainGroupMember>,
    },
    Unavailable {
        reason: UnavailableReason,
        blocked: bool,
    },
}

impl ExplainTarget {
    pub fn is_blocked(&self) -> bool {
        match self {
            Self::Block | Self::Unavailable { .. } => true,
            Self::Server { blocked, .. } | Self::Group { blocked, .. } => *blocked,
            Self::Direct | Self::Proxy { .. } => false,
        }
    }

    pub fn blocked_reason(&self) -> Option<String> {
        match self {
            Self::Unavailable { reason, .. } => Some(unavailable_reason_str(*reason).to_owned()),
            Self::Server {
                blocked: true,
                reason,
                ..
            }
            | Self::Group {
                blocked: true,
                reason,
                ..
            } => reason.clone(),
            _ => None,
        }
    }
}

/// Compact destination summary without full group member lists, used inside repeated overlap,
/// example, alternate-match, unchecked, and resolver-route views to avoid O(matchers × members)
/// memory blowup.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(
    tag = "kind",
    rename_all = "camelCase",
    rename_all_fields = "camelCase"
)]
pub enum ExplainTargetSummary {
    Block,
    Direct,
    Proxy {
        default_proxy_kind: DefaultProxyKind,
        #[serde(skip_serializing_if = "Option::is_none")]
        label: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        source_label: Option<String>,
    },
    Server {
        #[serde(skip_serializing_if = "Option::is_none")]
        slot: Option<u32>,
        #[serde(skip_serializing_if = "Option::is_none")]
        server: Option<ServerRef>,
        #[serde(skip_serializing_if = "Option::is_none")]
        label: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        source_label: Option<String>,
        available: bool,
        blocked: bool,
        #[serde(skip_serializing_if = "Option::is_none")]
        reason: Option<String>,
    },
    Group {
        #[serde(skip_serializing_if = "Option::is_none")]
        slot: Option<u32>,
        #[serde(skip_serializing_if = "Option::is_none")]
        group_id: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        name: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        strategy: Option<PolicyGroupStrategy>,
        state: ExplainGroupState,
        blocked: bool,
        #[serde(skip_serializing_if = "Option::is_none")]
        reason: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        generation: Option<u64>,
        member_count: usize,
    },
    Unavailable {
        reason: UnavailableReason,
        blocked: bool,
    },
}

/// DNS resolver protocol kind reported by policy-aware explanations (`DoH`, `DoU`, or plain `Tcp`).
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
pub enum PolicyDnsType {
    DoH,
    DoU,
    Tcp,
}

/// Concrete egress choice (actual, intended, or possible) for a `routingCheck` decision.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(
    tag = "kind",
    rename_all = "camelCase",
    rename_all_fields = "camelCase"
)]
pub enum ExplainChoice {
    Block,
    Direct,
    Proxy {
        default_proxy_kind: DefaultProxyKind,
        #[serde(skip_serializing_if = "Option::is_none")]
        label: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        source_label: Option<String>,
    },
    Server {
        #[serde(skip_serializing_if = "Option::is_none")]
        slot: Option<u32>,
        #[serde(skip_serializing_if = "Option::is_none")]
        server: Option<ServerRef>,
        #[serde(skip_serializing_if = "Option::is_none")]
        label: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        source_label: Option<String>,
    },
    GroupMember {
        #[serde(skip_serializing_if = "Option::is_none")]
        group_slot: Option<u32>,
        #[serde(skip_serializing_if = "Option::is_none")]
        group_id: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        group_name: Option<String>,
        member: ExplainGroupMember,
    },
    Blocked {
        #[serde(skip_serializing_if = "Option::is_none")]
        reason: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        group_id: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        group_name: Option<String>,
    },
}

/// Distinguishes identical-text target conflicts, shadowed rules, and same-target duplicates
/// (Plan §2.6).
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum OverlapKind {
    IdenticalTextDifferentTarget,
    Shadowed,
    DuplicateSameTarget,
}

/// Status of one referenced geosite/geoip/external list selector.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum SelectorAssetState {
    Read,
    Missing,
    Unread,
    External,
}

/// Policy-aware view of a list selector on a matcher.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PolicyListView {
    pub kind: ListKind,
    pub code: String,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub attributes: Vec<String>,
    pub state: SelectorAssetState,
    pub count: Option<usize>,
}

/// One matcher inside an ordered policy rule overview.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PolicyMatcherView {
    pub text: String,
    pub normalized: String,
    pub field: RuleField,
    pub label: RuleLabel,
    pub list: Option<PolicyListView>,
    pub inverted: bool,
    pub plain: bool,
}

/// One effective rule in exact compilation/evaluation order for Overview.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PolicyRuleOverview {
    pub id: String,
    pub origin: ExplainRuleOrigin,
    pub target: ExplainTarget,
    pub matchers: Vec<PolicyMatcherView>,
    pub matcher_count: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub managed_status: Option<ManagedSourceStatus>,
}

/// One example item taken by an earlier rule in `PolicyOverlapView`.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PolicyOverlapExampleView {
    pub item: String,
    pub rule_id: String,
    pub origin: ExplainRuleOrigin,
    pub target: ExplainTargetSummary,
    pub matcher: String,
    pub normalized_matcher: String,
}

/// Overlap finding keyed by `(ruleId, field, normalizedMatcher)` distinguishing same-target
/// duplicates from different-target shadowing and identical-text conflicts.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PolicyOverlapView {
    pub rule_id: String,
    pub origin: ExplainRuleOrigin,
    pub target: ExplainTargetSummary,
    pub field: RuleField,
    pub matcher: String,
    pub normalized_matcher: String,
    pub kind: OverlapKind,
    pub identical_matcher: bool,
    pub sites: bool,
    pub taken: usize,
    pub whole: usize,
    pub checked: usize,
    pub complete: bool,
    pub never: bool,
    pub examples: Vec<PolicyOverlapExampleView>,
}

/// Status of one referenced geosite/geoip/external selector in `AssetStatusSummary`.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ReferencedListStatus {
    pub kind: ListKind,
    pub selector: String,
    pub code: String,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub attributes: Vec<String>,
    pub state: SelectorAssetState,
    pub count: Option<usize>,
}

/// Status and optional revision of one declared managed source in `AssetStatusSummary`.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ManagedListStatusView {
    pub source_id: String,
    pub url: String,
    pub destination: ManagedDestination,
    pub status: ManagedSourceStatus,
    pub count: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub revision: Option<String>,
}

/// Path-free summary of geofile assets, referenced selectors, and managed lists.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AssetStatusSummary {
    pub sites: GeoFileStatus,
    pub networks: GeoFileStatus,
    pub referenced_lists: Vec<ReferencedListStatus>,
    pub managed_lists: Vec<ManagedListStatusView>,
}

/// Structured, secret-free validation or explanation diagnostic.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ExplainDiagnostic {
    pub code: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rule_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub group_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub domain: Option<String>,
}

/// Echoes live runtime snapshot metadata (absent during offline draft previews).
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RuntimeOverviewMeta {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub revision: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub policy_sequence: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub route_generation: Option<u64>,
    pub using_previous_config: bool,
}

/// Policy-aware DNS resolver overview row.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PolicyResolverView {
    #[serde(rename = "type")]
    pub kind: PolicyDnsType,
    pub address: String,
    pub host: String,
    pub route: Option<ExplainTargetSummary>,
    pub forced: bool,
    pub answers: ResolverAnswers,
    pub sites: Vec<PolicyMatcherView>,
    pub lists: Vec<String>,
}

/// Policy-aware DNS overview (with `SystemDomains` suppression and preliminary lookup flag).
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PolicyDnsOverview {
    pub resolvers: Vec<PolicyResolverView>,
    pub system: Option<SystemView>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub system_suppressed: Vec<crate::compiler::PolicyDnsWarning>,
    pub system_disabled_by_strict: bool,
    pub hosts: Vec<HostView>,
    pub fake_dns: bool,
    pub preliminary_lookup_possible: bool,
}

/// Versioned policy-aware `routingOverview` response (`policyVersion: 1`).
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PolicyOverviewResponse {
    pub policy_version: u32,
    pub rules: Vec<PolicyRuleOverview>,
    pub fallback: ExplainTarget,
    pub domain_strategy: DomainStrategy,
    pub network_note: Option<DomainStrategy>,
    pub dns: PolicyDnsOverview,
    pub overlaps: Vec<PolicyOverlapView>,
    pub overlaps_complete: bool,
    pub assets: AssetStatusSummary,
    pub warnings: Vec<ExplainDiagnostic>,
    pub runtime: Option<RuntimeOverviewMeta>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub draft_revision: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub asset_revision: Option<String>,
    pub cache_key: String,
}

/// First matching rule in a policy-aware `routingCheck` response.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PolicyRuleHit {
    pub rule_id: String,
    pub origin: ExplainRuleOrigin,
    pub target: ExplainTarget,
    pub field: RuleField,
    pub matcher: String,
    pub normalized_matcher: String,
}

/// Later matching rule in `PolicyCheckResponse::also_match`.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PolicyAlternateHit {
    pub rule_id: String,
    pub origin: ExplainRuleOrigin,
    pub target: ExplainTargetSummary,
    pub field: RuleField,
    pub matcher: String,
    pub normalized_matcher: String,
    pub kind: OverlapKind,
    pub identical_matcher: bool,
}

/// Reason an earlier rule/list could not be evaluated before the winning decision.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum UncheckedReason {
    UnreadGeofile,
    ExternalFile,
    MissingManagedList,
}

/// Earlier rule/list before the winning decision whose contents were unavailable.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct UncheckedEntry {
    pub rule_id: String,
    pub origin: ExplainRuleOrigin,
    pub target: ExplainTargetSummary,
    pub matcher: String,
    pub reason: UncheckedReason,
}

/// Reason a `routingCheck` outcome is uncertain.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum UncertaintyReason {
    UnreadGeofile,
    ExternalFile,
    MissingManagedList,
    AddressFirst,
    AddressNext,
}

/// Summary of how DNS answers a checked hostname in policy mode (Plan §2.5).
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum DnsResolutionPath {
    FixedHost,
    FakeDns,
    SystemThenResolvers,
    PinnedToTarget,
    PreliminaryPrimaryRemote,
    Resolvers,
    Blocked,
}

/// Policy-aware DNS path explanation for a checked hostname.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PolicyDnsCheckView {
    pub fixed: Option<HostView>,
    pub system: Option<String>,
    pub system_suppressed: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub system_suppressed_by_rule_id: Option<String>,
    pub system_disabled_by_strict: bool,
    pub fake: bool,
    pub resolvers: Vec<usize>,
    pub path: DnsResolutionPath,
    pub preliminary_lookup: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pinned_target: Option<ExplainTarget>,
    pub uncertain: bool,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<ExplainDiagnostic>,
}

/// Effective decision of a policy-aware `routingCheck`.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PolicyCheckDecision {
    pub target: ExplainTarget,
    pub blocked: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub blocked_reason: Option<String>,
    pub origin: ExplainDecisionOrigin,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub actual_choice: Option<ExplainChoice>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub intended_choice: Option<ExplainChoice>,
    pub possible_choices: Vec<ExplainChoice>,
}

/// Versioned policy-aware `routingCheck` response (`policyVersion: 1`).
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PolicyCheckResponse {
    pub policy_version: u32,
    pub target: Option<Target>,
    pub outside_vpn: bool,
    pub decision: Option<PolicyCheckDecision>,
    pub hit: Option<PolicyRuleHit>,
    pub also_match: Vec<PolicyAlternateHit>,
    pub unchecked: Vec<UncheckedEntry>,
    pub note: Option<CheckNote>,
    pub uncertain: bool,
    pub uncertainty_reasons: Vec<UncertaintyReason>,
    pub dns: Option<PolicyDnsCheckView>,
    pub assets: AssetStatusSummary,
    pub runtime: Option<RuntimeOverviewMeta>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub draft_revision: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub asset_revision: Option<String>,
    pub cache_key: String,
}

// --- Normalization and validation helpers ---

/// Normalizes a routing matcher consistently with compilation (`expand_effective_rule_v2`,
/// `punycode_site`, `normalize_ip_matcher`) so rule matching and overlap detection share one key.
pub fn normalize_explain_matcher(field: RuleField, text: &str) -> String {
    let trimmed = text.trim();
    match field {
        RuleField::Sites => {
            let wire = crate::routing::punycode_site(trimmed);
            let Some((prefix, value)) = wire.split_once(':') else {
                return wire.to_lowercase();
            };
            match prefix {
                "domain" => format!(
                    "domain:{}",
                    value.strip_prefix('.').unwrap_or(value).to_lowercase()
                ),
                "full" => format!("full:{}", value.to_lowercase()),
                "keyword" => format!("keyword:{}", value.to_lowercase()),
                "geosite" => format!("geosite:{}", value.to_lowercase()),
                "regexp" | "dotless" => wire,
                "ext" | "ext-site" | "ext-domain" => {
                    if let Some((file, code)) = value.split_once(':') {
                        format!("{prefix}:{file}:{}", code.to_lowercase())
                    } else {
                        wire
                    }
                }
                _ => wire.to_lowercase(),
            }
        }
        RuleField::Ips => {
            if let Ok(norm) = crate::policy::normalize_ip_matcher(trimmed) {
                let bare = norm.trim_start_matches('!');
                if let Some(rest) = bare.strip_prefix("geoip:") {
                    return format!("geoip:{}", rest.to_lowercase());
                }
                if let Some(rest) = bare
                    .strip_prefix("ext:")
                    .or_else(|| bare.strip_prefix("ext-ip:"))
                {
                    let prefix = if bare.starts_with("ext-ip:") {
                        "ext-ip"
                    } else {
                        "ext"
                    };
                    if let Some((file, code)) = rest.split_once(':') {
                        return format!("{prefix}:{file}:{}", code.to_lowercase());
                    }
                }
                return norm;
            }
            trimmed.to_owned()
        }
    }
}

/// Why a rule cannot use a server; None when it can.
fn unusable_reason(eligibility: NodeEligibility) -> Option<&'static str> {
    match eligibility {
        NodeEligibility::Eligible => None,
        NodeEligibility::Chained => Some("unsupportedChain"),
        NodeEligibility::IdentityChanged => Some("identityChanged"),
        NodeEligibility::Ineligible | NodeEligibility::Ambiguous | NodeEligibility::GroupCycle => {
            Some("unavailable")
        }
    }
}

fn unavailable_reason_str(reason: UnavailableReason) -> &'static str {
    match reason {
        UnavailableReason::Missing => "missing",
        UnavailableReason::IdentityChanged => "identityChanged",
        UnavailableReason::UnsupportedChain => "unsupportedChain",
        UnavailableReason::Excluded => "excluded",
    }
}

fn validate_safe_text(
    text: &str,
    max_bytes: usize,
    allow_empty: bool,
    field: &'static str,
) -> Result<(), PolicyError> {
    if text.len() > max_bytes
        || text.chars().any(char::is_control)
        || (!allow_empty && text.trim().is_empty())
    {
        return Err(PolicyError::InvalidField(field));
    }
    Ok(())
}

fn domain_strategy_from_v2(strategy: Option<RouteDomainStrategy>) -> DomainStrategy {
    match strategy.unwrap_or(RouteDomainStrategy::AsIs) {
        RouteDomainStrategy::AsIs => DomainStrategy::AsIs,
        RouteDomainStrategy::IpIfNonMatch => DomainStrategy::IPIfNonMatch,
        RouteDomainStrategy::IpOnDemand => DomainStrategy::IPOnDemand,
    }
}

/// Incremental serialized JSON byte budget enforced while assembling policy explanations so
/// oversized responses fail closed with `ResponseTooLarge` BEFORE large heap allocations.
struct ExplainByteBudget {
    used: u64,
    limit: u64,
}

impl ExplainByteBudget {
    fn new(limit: usize) -> Self {
        Self {
            // Reserve 18 bytes for `,"schemaVersion":1` injected at the FFI boundary.
            used: 18,
            limit: limit as u64,
        }
    }

    fn charge_json<T: Serialize>(
        &mut self,
        value: &T,
        extra: u64,
    ) -> Result<(), PolicyExplainError> {
        let remaining = self.limit.saturating_sub(self.used);
        if extra > remaining {
            return Err(PolicyExplainError::ResponseTooLarge);
        }
        let len = crate::policy_budget::serialized_json_len_within(
            value,
            remaining - extra,
            crate::policy_budget::BudgetDimension::FfiResponseBytes,
        )
        .map_err(|_| PolicyExplainError::ResponseTooLarge)?;
        self.used = self
            .used
            .checked_add(len)
            .and_then(|v| v.checked_add(extra))
            .filter(|&v| v <= self.limit)
            .ok_or(PolicyExplainError::ResponseTooLarge)?;
        Ok(())
    }
}

#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
enum CanonicalGroupKey {
    Id(String),
    SlotOnly(u32),
}

#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
enum CanonicalServerKey {
    Ref(ServerRef),
    SlotOnly(u32),
}

#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
enum CanonicalMemberKey {
    Id(String),
    SlotOnly(u32),
}

struct ResolvedGroupSnapshot {
    raw: RuntimeGroupSnapshot,
    members: BTreeMap<CanonicalMemberKey, RuntimeMemberSnapshot>,
}

struct ResolvedRuntimeSnapshot {
    raw: RuntimeExplainSnapshot,
    groups: BTreeMap<CanonicalGroupKey, ResolvedGroupSnapshot>,
    servers: BTreeMap<CanonicalServerKey, RuntimeServerSnapshot>,
}

struct PreparedPolicyResolver {
    kind: PolicyDnsType,
    transport: crate::compiler::DnsServerTransport,
    address: String,
    host: String,
    bootstrap_ips: Vec<String>,
    domains: Option<Vec<String>>,
    lists: Vec<String>,
}

fn ext_selector_parts(rule: &str, field: RuleField) -> Option<(ListKind, String, String)> {
    let trimmed = rule.trim().trim_start_matches('!');
    let (prefix, rest) = trimmed.split_once(':')?;
    match (field, prefix) {
        (RuleField::Sites, "ext" | "ext-site" | "ext-domain") => {
            let code = rest.split_once(':').map_or("", |(_, c)| c).to_lowercase();
            Some((ListKind::Sites, trimmed.to_owned(), code))
        }
        (RuleField::Ips, "ext" | "ext-ip") => {
            let code = rest
                .split_once(':')
                .map_or("", |(_, c)| c)
                .trim_start_matches('!')
                .to_lowercase();
            Some((ListKind::Networks, trimmed.to_owned(), code))
        }
        _ => None,
    }
}

// --- Unified prepared policy explanation context ---

struct EvaluatedGroupStatus {
    state: ExplainGroupState,
    active_idx: Option<usize>,
    intended_idx: Option<usize>,
    blocked: bool,
    reason: Option<String>,
    generation: Option<u64>,
    member_count: usize,
}

struct PreparedPolicyExplain {
    route_model: RouteModelV2,
    slots: PolicySlotMap,
    managed_sources: Vec<ResolvedManagedSource>,
    managed_revisions: BTreeMap<String, String>,
    servers_by_ref: BTreeMap<ServerRef, ExplainServerMeta>,
    groups_by_id: BTreeMap<String, PolicyGroup>,
    default_proxy: DefaultProxyMeta,
    system_dns_unavailable: bool,
    runtime_snapshot: Option<ResolvedRuntimeSnapshot>,
    draft_revision: Option<String>,
    asset_revision: Option<String>,
    resolvers: Vec<PreparedPolicyResolver>,
    system_names: Vec<String>,
    hosts: Vec<(String, String)>,
    missing_dns_lists: BTreeSet<String>,
    kept_system_names: Vec<String>,
    system_suppressed: Vec<crate::compiler::PolicyDnsWarning>,
    system_dns_conflict: bool,
}

impl PreparedPolicyExplain {
    #[allow(clippy::too_many_arguments)]
    fn build(
        policy_version: u32,
        profile_text: Option<&str>,
        policy: Option<&RoutingPolicy>,
        routes_v2: Option<&RouteModelV2>,
        catalog: Option<&ExplainCatalog>,
        managed_lists: &BTreeMap<String, ManagedListInput>,
        default_proxy: Option<&DefaultProxyMeta>,
        server_carries_udp: bool,
        system_dns_unavailable: bool,
        validation_mode: PolicyValidationMode,
        runtime_snapshot: Option<&RuntimeExplainSnapshot>,
        draft_revision: Option<&str>,
        asset_revision: Option<&str>,
        allow_empty_profile: bool,
    ) -> Result<Self, PolicyExplainError> {
        if policy_version != ROUTING_POLICY_VERSION {
            return Err(PolicyError::UnsupportedVersion {
                field: "policyVersion",
                version: policy_version,
            }
            .into());
        }
        if profile_text.is_some() && routes_v2.is_some() {
            return Err(PolicyError::InvalidField("routesV2").into());
        }
        if policy.is_some() && routes_v2.is_some() {
            return Err(PolicyError::InvalidField("policy").into());
        }
        if policy.is_some() && profile_text.is_none() {
            return Err(PolicyError::InvalidField("profile").into());
        }
        if !allow_empty_profile && profile_text.is_none() && routes_v2.is_none() {
            return Err(PolicyError::InvalidField("profile").into());
        }
        if let Some(rev) = draft_revision {
            validate_safe_text(rev, MAX_EXPLAIN_REVISION_BYTES, false, "draftRevision")?;
        }
        if let Some(rev) = asset_revision {
            validate_safe_text(rev, MAX_EXPLAIN_REVISION_BYTES, false, "assetRevision")?;
        }
        let default_proxy = match default_proxy {
            Some(meta) => meta.clone(),
            None => DefaultProxyMeta {
                kind: DefaultProxyKind::Node,
                label: None,
                source_label: None,
                carries_udp: server_carries_udp,
            },
        };

        // Validate secret-free catalog metadata & build PolicyCatalogContext.
        let mut servers_by_ref = BTreeMap::new();
        let mut groups_by_id = BTreeMap::new();
        let mut fixed_slots = None;
        let policy_catalog = if let Some(cat) = catalog {
            ensure_limit("catalog.servers", cat.servers.len(), MAX_EXPLAIN_SERVERS)?;
            ensure_limit("catalog.groups", cat.groups.len(), MAX_POLICY_GROUPS)?;
            let mut nodes = Vec::with_capacity(cat.servers.len());
            for meta in &cat.servers {
                meta.server.validate()?;
                if servers_by_ref
                    .insert(meta.server.clone(), meta.clone())
                    .is_some()
                {
                    return Err(PolicyError::InvalidField("catalog.servers").into());
                }
                nodes.push((
                    meta.server.clone(),
                    CatalogNode {
                        hidden: meta.hidden,
                        eligibility: match validation_mode {
                            PolicyValidationMode::Explain => NodeEligibility::Eligible,
                            _ => meta.eligibility,
                        },
                    },
                ));
            }
            let ctx = PolicyCatalogContext::from_nodes_and_groups(
                nodes,
                cat.groups.clone(),
                validation_mode.into(),
            )?;
            groups_by_id = ctx.groups.clone();
            if !cat.server_slots.is_empty() || !cat.group_slots.is_empty() {
                fixed_slots = Some(PolicySlotMap::from_slots(
                    cat.server_slots.clone(),
                    cat.group_slots.clone(),
                )?);
            }
            Some(ctx)
        } else {
            None
        };

        let mut managed_revisions = BTreeMap::new();
        let mut managed_states = BTreeMap::new();
        for (id, input) in managed_lists {
            match input {
                ManagedListInput::Ready { domains, revision } => {
                    if let Some(rev) = revision {
                        validate_safe_text(
                            rev,
                            MAX_EXPLAIN_REVISION_BYTES,
                            false,
                            "managedLists.revision",
                        )?;
                        managed_revisions.insert(id.clone(), rev.clone());
                    }
                    managed_states.insert(id.clone(), ManagedListState::Ready(domains.clone()));
                }
                ManagedListInput::Missing { revision } => {
                    if let Some(rev) = revision {
                        validate_safe_text(
                            rev,
                            MAX_EXPLAIN_REVISION_BYTES,
                            false,
                            "managedLists.revision",
                        )?;
                        managed_revisions.insert(id.clone(), rev.clone());
                    }
                    managed_states.insert(id.clone(), ManagedListState::Missing);
                }
            }
        }

        // Resolve the single effective RouteModelV2 sequence (same entry point as compilation).
        let mut has_explicit_routes = true;
        let (route_model, slots, managed_sources, parsed_profile) = if let Some(text) = profile_text
        {
            let profile = match crate::routing::decode_routing_strict(text)? {
                RoutingImport::Add { profile, .. } => profile,
                RoutingImport::Off => return Err(RoutingError::InvalidJson.into()),
            };
            let slot_resolution = match &fixed_slots {
                Some(fixed) => TargetSlotResolution::Fixed(fixed),
                None => TargetSlotResolution::Deterministic,
            };
            let options = RouteModelV2Options {
                validation_mode: validation_mode.into(),
                catalog: policy_catalog.as_ref(),
                missing_managed_lists: MissingManagedListBehavior::Record,
                slot_resolution,
            };
            let resolved =
                resolve_effective_route_model_v2(&profile, policy, &managed_states, &options)?;
            (
                resolved.route_model,
                resolved.slots,
                resolved.managed_sources,
                Some(profile),
            )
        } else if let Some(model) = routes_v2 {
            if !managed_lists.is_empty() {
                return Err(PolicyError::InvalidField("managedLists").into());
            }
            model.validate()?;
            let slots = fixed_slots.unwrap_or_default();
            let mode: ValidationMode = validation_mode.into();
            for rule in &model.rules {
                match rule.target {
                    EffectiveTarget::Block | EffectiveTarget::Direct | EffectiveTarget::Proxy => {}
                    EffectiveTarget::Unavailable { reason } => {
                        PolicyTarget::Unavailable { reason }.validate(mode)?;
                    }
                    EffectiveTarget::Server { slot } => {
                        if let Some(cat) = policy_catalog.as_ref() {
                            let server = slots
                                .servers()
                                .get(slot as usize)
                                .ok_or(PolicyError::ReferenceMissing("server"))?;
                            PolicyTarget::Server {
                                server: server.clone(),
                            }
                            .validate_in_catalog(mode, cat)?;
                        }
                    }
                    EffectiveTarget::Group { slot } => {
                        if let Some(cat) = policy_catalog.as_ref() {
                            let group_id = slots
                                .groups()
                                .get(slot as usize)
                                .ok_or(PolicyError::ReferenceMissing("groupId"))?;
                            PolicyTarget::Group {
                                group_id: group_id.clone(),
                            }
                            .validate_in_catalog(mode, cat)?;
                        }
                    }
                }
            }
            (model.clone(), slots, Vec::new(), None)
        } else {
            has_explicit_routes = false;
            let empty = RouteModelV2 {
                version: ROUTE_MODEL_V2_VERSION,
                rules: Vec::new(),
                dns_servers: Vec::new(),
                static_hosts: BTreeMap::new(),
                fallback_action: Some(RouteAction::Proxy),
                domain_strategy: Some(RouteDomainStrategy::IpIfNonMatch),
                fake_dns: false,
                dns_policy: None,
            };
            (empty, PolicySlotMap::new(), Vec::new(), None)
        };

        // Enforce compiler-identical strict DNS resolver & host syntax validation across ALL
        // versioned paths (`profile` and `routesV2`) before constructing any explanation views
        // (rejecting credentials, malformed URLs, invalid bootstrap IPs, and invalid hosts).
        if has_explicit_routes {
            crate::compiler::validate_policy_model_dns_syntax(&route_model)?;
        }

        // Validate optional live runtime snapshot (never probes or advances selection) and index
        // every group, server, and member by one canonical identity.
        let validated_snapshot = if let Some(snap) = runtime_snapshot {
            Some(resolve_runtime_snapshot(snap, &slots, &groups_by_id)?)
        } else {
            None
        };

        // Build DNS resolver & host views directly from the resolved RouteModelV2.
        let resolvers = if has_explicit_routes {
            build_resolvers_v2(&route_model, parsed_profile.as_ref())?
        } else {
            Vec::new()
        };
        let system_names = route_model
            .dns_policy
            .as_ref()
            .map(|p| p.system_domains.clone())
            .unwrap_or_default();
        let hosts: Vec<(String, String)> = route_model
            .static_hosts
            .iter()
            .flat_map(|(name, addrs)| addrs.iter().map(move |addr| (name.clone(), addr.clone())))
            .collect();
        let missing_dns_lists: BTreeSet<String> = managed_sources
            .iter()
            .filter(|s| {
                s.destination == ManagedDestination::Dns && s.status == ManagedSourceStatus::Missing
            })
            .map(|s| s.url.clone())
            .collect();

        let (kept_system_names, system_suppressed, system_dns_conflict) =
            match crate::compiler::resolve_system_domains_v2(
                &route_model,
                &system_names,
                system_dns_unavailable,
            ) {
                Ok((kept, warnings)) => (kept, warnings, false),
                Err(_) => (
                    if system_dns_unavailable {
                        Vec::new()
                    } else {
                        system_names.clone()
                    },
                    Vec::new(),
                    true,
                ),
            };

        Ok(Self {
            route_model,
            slots,
            managed_sources,
            managed_revisions,
            servers_by_ref,
            groups_by_id,
            default_proxy,
            system_dns_unavailable,
            runtime_snapshot: validated_snapshot,
            draft_revision: draft_revision.map(str::to_owned),
            asset_revision: asset_revision.map(str::to_owned),
            resolvers,
            system_names,
            hosts,
            missing_dns_lists,
            kept_system_names,
            system_suppressed,
            system_dns_conflict,
        })
    }

    fn domain_strategy(&self) -> DomainStrategy {
        domain_strategy_from_v2(self.route_model.domain_strategy)
    }

    fn fallback_effective_target(&self) -> EffectiveTarget {
        EffectiveTarget::from(
            self.route_model
                .fallback_action
                .unwrap_or(RouteAction::Proxy),
        )
    }

    fn origin_view(&self, origin: &EffectiveRouteOrigin) -> ExplainRuleOrigin {
        match origin {
            EffectiveRouteOrigin::Builtin { action, index } => ExplainRuleOrigin::Builtin {
                action: (*action).into(),
                index: *index,
            },
            EffectiveRouteOrigin::Custom { index } => ExplainRuleOrigin::Custom { index: *index },
            EffectiveRouteOrigin::Managed { source_id, index } => ExplainRuleOrigin::Managed {
                source_id: source_id.clone(),
                url: self
                    .managed_sources
                    .iter()
                    .find(|s| s.source_id == *source_id)
                    .map(|s| s.url.clone()),
                index: *index,
            },
        }
    }

    fn find_runtime_server(
        &self,
        server: Option<&ServerRef>,
        slot: Option<u32>,
    ) -> Option<&RuntimeServerSnapshot> {
        let snap = self.runtime_snapshot.as_ref()?;
        let key = match (server, slot) {
            (Some(s), _) => CanonicalServerKey::Ref(s.clone()),
            (None, Some(s)) => match self.slots.servers().get(s as usize) {
                Some(known) => CanonicalServerKey::Ref(known.clone()),
                None => CanonicalServerKey::SlotOnly(s),
            },
            (None, None) => return None,
        };
        snap.servers.get(&key)
    }

    fn find_runtime_group(
        &self,
        group_id: Option<&str>,
        slot: Option<u32>,
    ) -> Option<&ResolvedGroupSnapshot> {
        let snap = self.runtime_snapshot.as_ref()?;
        let key = match (group_id, slot) {
            (Some(id), _) => CanonicalGroupKey::Id(id.to_owned()),
            (None, Some(s)) => match self.slots.groups().get(s as usize) {
                Some(known) => CanonicalGroupKey::Id(known.clone()),
                None => CanonicalGroupKey::SlotOnly(s),
            },
            (None, None) => return None,
        };
        snap.groups.get(&key)
    }

    fn evaluate_group_status(
        &self,
        group: Option<&PolicyGroup>,
        rt: Option<&ResolvedGroupSnapshot>,
    ) -> EvaluatedGroupStatus {
        let canonical_rt_members: Vec<&RuntimeMemberSnapshot> = if group.is_none() {
            rt.map_or_else(Vec::new, |g| g.members.values().collect())
        } else {
            Vec::new()
        };
        let member_count = group.map_or(canonical_rt_members.len(), |g| g.members.len());
        let member_state = |idx: usize| -> Option<ExplainMemberState> {
            match (group, rt) {
                (Some(g), Some(rt)) => {
                    let member = g.members.get(idx)?;
                    rt.members
                        .get(&CanonicalMemberKey::Id(member.id.clone()))
                        .map(|rm| rm.state)
                }
                (None, Some(_)) => canonical_rt_members.get(idx).map(|rm| rm.state),
                _ => None,
            }
        };
        let intended_idx = group.and_then(|g| {
            let selected = g.selected_member_id.as_deref()?;
            g.members.iter().position(|m| m.id == selected)
        });
        let (state, active_idx, blocked, reason, generation) = if let Some(rt) = rt {
            let find_active = || -> Option<usize> {
                if let Some(id) = rt.raw.active_member_id.as_deref() {
                    return match group {
                        Some(g) => g.members.iter().position(|m| m.id == id),
                        None => canonical_rt_members
                            .iter()
                            .position(|rm| rm.member_id.as_deref() == Some(id)),
                    };
                }
                if let Some(s) = rt.raw.active_slot {
                    return match group {
                        Some(g) => ((s as usize) < g.members.len()).then_some(s as usize),
                        None => canonical_rt_members
                            .iter()
                            .position(|rm| rm.slot == Some(s)),
                    };
                }
                (0..member_count).find(|&idx| member_state(idx) == Some(ExplainMemberState::Active))
            };
            match rt.raw.state {
                ExplainGroupState::Ready | ExplainGroupState::Degraded => {
                    if let Some(active) = find_active()
                        .filter(|&idx| member_state(idx) != Some(ExplainMemberState::Unavailable))
                    {
                        (
                            rt.raw.state,
                            Some(active),
                            false,
                            rt.raw.reason.clone(),
                            Some(rt.raw.generation),
                        )
                    } else {
                        (
                            ExplainGroupState::Blocked,
                            None,
                            true,
                            rt.raw
                                .reason
                                .clone()
                                .or_else(|| Some("no_available_members".to_owned())),
                            Some(rt.raw.generation),
                        )
                    }
                }
                ExplainGroupState::Blocked
                | ExplainGroupState::Checking
                | ExplainGroupState::Inactive => {
                    // The core's own words (xray/policy.go): one set of names for the apps.
                    let default_reason = (rt.raw.state == ExplainGroupState::Blocked).then(|| {
                        group
                            .and_then(|g| g.blocked_reason.map(unavailable_reason_str))
                            .unwrap_or(if member_count == 0 {
                                "empty_group"
                            } else {
                                "no_available_members"
                            })
                    });
                    (
                        rt.raw.state,
                        None,
                        true,
                        rt.raw
                            .reason
                            .clone()
                            .or_else(|| default_reason.map(str::to_owned)),
                        Some(rt.raw.generation),
                    )
                }
            }
        } else if let Some(group) = group {
            let reason = if group.is_repair_blocked()
                || (group.strategy == PolicyGroupStrategy::Select && intended_idx.is_none())
            {
                Some(group.blocked_reason.map(unavailable_reason_str).unwrap_or(
                    if group.members.is_empty() {
                        "empty_group"
                    } else {
                        "missing"
                    },
                ))
            } else {
                // One such member and the connect is refused.
                group
                    .members
                    .iter()
                    .find_map(|member| self.unusable_server(&member.server))
            };
            match reason {
                Some(_) => (
                    ExplainGroupState::Blocked,
                    None,
                    true,
                    reason.map(str::to_owned),
                    None,
                ),
                None => (ExplainGroupState::Inactive, None, false, None, None),
            }
        } else {
            (ExplainGroupState::Inactive, None, false, None, None)
        };
        EvaluatedGroupStatus {
            state,
            active_idx,
            intended_idx,
            blocked,
            reason,
            generation,
            member_count,
        }
    }

    /// Why a rule's server blocks its traffic: what the running core says or, of one it does not run, what a
    /// connect would refuse.
    fn server_blocked_reason(
        &self,
        server: Option<&ServerRef>,
        slot: Option<u32>,
    ) -> Option<String> {
        match self.find_runtime_server(server, slot) {
            Some(rt) if rt.available => None,
            Some(rt) => Some(rt.reason.clone().unwrap_or_else(|| "unresolved".to_owned())),
            None => self.unusable_server(server?).map(str::to_owned),
        }
    }

    fn unusable_server(&self, server: &ServerRef) -> Option<&'static str> {
        unusable_reason(self.servers_by_ref.get(server)?.eligibility)
    }

    fn resolve_server_target(
        &self,
        server: Option<&ServerRef>,
        slot: Option<u32>,
    ) -> ExplainTarget {
        let meta = server.and_then(|s| self.servers_by_ref.get(s));
        let reason = self.server_blocked_reason(server, slot);
        ExplainTarget::Server {
            slot,
            server: server.cloned(),
            label: meta.map(|m| m.label.clone()),
            source_label: meta.and_then(|m| m.source_label.clone()),
            available: reason.is_none(),
            blocked: reason.is_some(),
            reason,
        }
    }

    fn resolve_server_target_summary(
        &self,
        server: Option<&ServerRef>,
        slot: Option<u32>,
    ) -> ExplainTargetSummary {
        let meta = server.and_then(|s| self.servers_by_ref.get(s));
        let reason = self.server_blocked_reason(server, slot);
        ExplainTargetSummary::Server {
            slot,
            server: server.cloned(),
            label: meta.map(|m| m.label.clone()),
            source_label: meta.and_then(|m| m.source_label.clone()),
            available: reason.is_none(),
            blocked: reason.is_some(),
            reason,
        }
    }

    fn resolve_group_target(&self, group_id: Option<&str>, slot: Option<u32>) -> ExplainTarget {
        let group = group_id.and_then(|id| self.groups_by_id.get(id));
        let rt = self.find_runtime_group(group_id, slot);
        let strategy = group.map(|g| g.strategy);

        let mut members = Vec::new();
        if let Some(group) = group {
            members.reserve(group.members.len());
            for (idx, member) in group.members.iter().enumerate() {
                let m_slot = idx as u32;
                let meta = self.servers_by_ref.get(&member.server);
                let rt_member =
                    rt.and_then(|g| g.members.get(&CanonicalMemberKey::Id(member.id.clone())));
                let unusable = match rt {
                    Some(_) => None,
                    None => self.unusable_server(&member.server),
                };
                members.push(ExplainGroupMember {
                    member_id: Some(member.id.clone()),
                    slot: Some(m_slot),
                    server: Some(member.server.clone()),
                    server_slot: self.slots.server_slot(&member.server),
                    label: meta.map(|m| m.label.clone()),
                    source_label: meta.and_then(|m| m.source_label.clone()),
                    state: rt_member
                        .map(|rm| rm.state)
                        .or(unusable.map(|_| ExplainMemberState::Unavailable)),
                    reason: rt_member
                        .and_then(|rm| rm.reason.clone())
                        .or(unusable.map(str::to_owned)),
                    latency_ms: rt_member.and_then(|rm| rm.latency_ms),
                    sample_age_ms: rt_member.and_then(|rm| rm.sample_age_ms),
                });
            }
        } else if let Some(rt) = rt {
            members.reserve(rt.members.len());
            for rm in rt.members.values() {
                members.push(ExplainGroupMember {
                    member_id: rm.member_id.clone(),
                    slot: rm.slot,
                    server: None,
                    server_slot: None,
                    label: None,
                    source_label: None,
                    state: Some(rm.state),
                    reason: rm.reason.clone(),
                    latency_ms: rm.latency_ms,
                    sample_age_ms: rm.sample_age_ms,
                });
            }
        }

        let evaluated = self.evaluate_group_status(group, rt);
        let active_member = evaluated
            .active_idx
            .and_then(|idx| members.get(idx).cloned());
        let intended_member = evaluated
            .intended_idx
            .and_then(|idx| members.get(idx).cloned());

        ExplainTarget::Group {
            slot,
            group_id: group_id.map(str::to_owned),
            name: group.map(|g| g.name.clone()),
            strategy,
            state: evaluated.state,
            blocked: evaluated.blocked,
            reason: evaluated.reason,
            generation: evaluated.generation,
            active_member: active_member.map(Box::new),
            intended_member: intended_member.map(Box::new),
            members,
        }
    }

    fn resolve_group_target_summary(
        &self,
        group_id: Option<&str>,
        slot: Option<u32>,
    ) -> ExplainTargetSummary {
        let group = group_id.and_then(|id| self.groups_by_id.get(id));
        let rt = self.find_runtime_group(group_id, slot);
        let evaluated = self.evaluate_group_status(group, rt);
        ExplainTargetSummary::Group {
            slot,
            group_id: group_id.map(str::to_owned),
            name: group.map(|g| g.name.clone()),
            strategy: group.map(|g| g.strategy),
            state: evaluated.state,
            blocked: evaluated.blocked,
            reason: evaluated.reason,
            generation: evaluated.generation,
            member_count: evaluated.member_count,
        }
    }

    fn explain_effective_target(&self, target: EffectiveTarget) -> ExplainTarget {
        match target {
            EffectiveTarget::Block => ExplainTarget::Block,
            EffectiveTarget::Direct => ExplainTarget::Direct,
            EffectiveTarget::Proxy => ExplainTarget::Proxy {
                default_proxy_kind: self.default_proxy.kind,
                label: self.default_proxy.label.clone(),
                source_label: self.default_proxy.source_label.clone(),
            },
            EffectiveTarget::Server { slot } => {
                let server = self.slots.servers().get(slot as usize);
                self.resolve_server_target(server, Some(slot))
            }
            EffectiveTarget::Group { slot } => {
                let group_id = self.slots.groups().get(slot as usize).map(String::as_str);
                self.resolve_group_target(group_id, Some(slot))
            }
            EffectiveTarget::Unavailable { reason } => ExplainTarget::Unavailable {
                reason,
                blocked: true,
            },
        }
    }

    fn explain_effective_target_summary(&self, target: EffectiveTarget) -> ExplainTargetSummary {
        match target {
            EffectiveTarget::Block => ExplainTargetSummary::Block,
            EffectiveTarget::Direct => ExplainTargetSummary::Direct,
            EffectiveTarget::Proxy => ExplainTargetSummary::Proxy {
                default_proxy_kind: self.default_proxy.kind,
                label: self.default_proxy.label.clone(),
                source_label: self.default_proxy.source_label.clone(),
            },
            EffectiveTarget::Server { slot } => {
                let server = self.slots.servers().get(slot as usize);
                self.resolve_server_target_summary(server, Some(slot))
            }
            EffectiveTarget::Group { slot } => {
                let group_id = self.slots.groups().get(slot as usize).map(String::as_str);
                self.resolve_group_target_summary(group_id, Some(slot))
            }
            EffectiveTarget::Unavailable { reason } => ExplainTargetSummary::Unavailable {
                reason,
                blocked: true,
            },
        }
    }

    fn explain_policy_target(&self, target: &PolicyTarget) -> ExplainTarget {
        match target {
            PolicyTarget::Block => ExplainTarget::Block,
            PolicyTarget::Direct => ExplainTarget::Direct,
            PolicyTarget::Proxy => self.explain_effective_target(EffectiveTarget::Proxy),
            PolicyTarget::Server { server } => {
                self.resolve_server_target(Some(server), self.slots.server_slot(server))
            }
            PolicyTarget::Group { group_id } => {
                self.resolve_group_target(Some(group_id), self.slots.group_slot(group_id))
            }
            PolicyTarget::Unavailable { reason } => ExplainTarget::Unavailable {
                reason: *reason,
                blocked: true,
            },
        }
    }

    fn explain_policy_target_summary(&self, target: &PolicyTarget) -> ExplainTargetSummary {
        match target {
            PolicyTarget::Block => ExplainTargetSummary::Block,
            PolicyTarget::Direct => ExplainTargetSummary::Direct,
            PolicyTarget::Proxy => self.explain_effective_target_summary(EffectiveTarget::Proxy),
            PolicyTarget::Server { server } => {
                self.resolve_server_target_summary(Some(server), self.slots.server_slot(server))
            }
            PolicyTarget::Group { group_id } => {
                self.resolve_group_target_summary(Some(group_id), self.slots.group_slot(group_id))
            }
            PolicyTarget::Unavailable { reason } => ExplainTargetSummary::Unavailable {
                reason: *reason,
                blocked: true,
            },
        }
    }

    fn policy_target_equals_effective(
        &self,
        policy_target: &PolicyTarget,
        effective: EffectiveTarget,
    ) -> bool {
        match (policy_target, effective) {
            (PolicyTarget::Block, EffectiveTarget::Block)
            | (PolicyTarget::Direct, EffectiveTarget::Direct)
            | (PolicyTarget::Proxy, EffectiveTarget::Proxy) => true,
            (
                PolicyTarget::Unavailable { reason: a },
                EffectiveTarget::Unavailable { reason: b },
            ) => *a == b,
            (PolicyTarget::Server { server }, EffectiveTarget::Server { slot }) => {
                self.slots.servers().get(slot as usize) == Some(server)
            }
            (PolicyTarget::Group { group_id }, EffectiveTarget::Group { slot }) => {
                self.slots.groups().get(slot as usize) == Some(group_id)
            }
            _ => false,
        }
    }

    fn target_carries_udp(&self, target: EffectiveTarget) -> bool {
        match target {
            EffectiveTarget::Block
            | EffectiveTarget::Direct
            | EffectiveTarget::Unavailable { .. } => true,
            EffectiveTarget::Proxy => self.default_proxy.carries_udp,
            EffectiveTarget::Server { slot } => self
                .slots
                .servers()
                .get(slot as usize)
                .and_then(|s| self.servers_by_ref.get(s))
                .is_none_or(|m| m.carries_udp),
            EffectiveTarget::Group { slot } => {
                let Some(group_id) = self.slots.groups().get(slot as usize) else {
                    return true;
                };
                let Some(group) = self.groups_by_id.get(group_id) else {
                    return true;
                };
                group.members.iter().all(|m| {
                    self.servers_by_ref
                        .get(&m.server)
                        .is_none_or(|meta| meta.carries_udp)
                })
            }
        }
    }

    fn decision_for(
        &self,
        effective: EffectiveTarget,
        origin: ExplainDecisionOrigin,
    ) -> PolicyCheckDecision {
        let target = self.explain_effective_target(effective);
        let blocked = target.is_blocked();
        let blocked_reason = target.blocked_reason();
        let (actual_choice, intended_choice, possible_choices) = match &target {
            ExplainTarget::Block => (Some(ExplainChoice::Block), None, vec![ExplainChoice::Block]),
            ExplainTarget::Direct => (
                Some(ExplainChoice::Direct),
                None,
                vec![ExplainChoice::Direct],
            ),
            ExplainTarget::Proxy {
                default_proxy_kind,
                label,
                source_label,
            } => {
                let c = ExplainChoice::Proxy {
                    default_proxy_kind: *default_proxy_kind,
                    label: label.clone(),
                    source_label: source_label.clone(),
                };
                (Some(c.clone()), None, vec![c])
            }
            ExplainTarget::Unavailable { reason, .. } => (
                Some(ExplainChoice::Blocked {
                    reason: Some(unavailable_reason_str(*reason).to_owned()),
                    group_id: None,
                    group_name: None,
                }),
                None,
                Vec::new(),
            ),
            ExplainTarget::Server {
                slot,
                server,
                label,
                source_label,
                blocked,
                reason,
                ..
            } => {
                if *blocked {
                    (
                        Some(ExplainChoice::Blocked {
                            reason: reason.clone(),
                            group_id: None,
                            group_name: None,
                        }),
                        None,
                        Vec::new(),
                    )
                } else {
                    let c = ExplainChoice::Server {
                        slot: *slot,
                        server: server.clone(),
                        label: label.clone(),
                        source_label: source_label.clone(),
                    };
                    (Some(c.clone()), None, vec![c])
                }
            }
            ExplainTarget::Group {
                slot,
                group_id,
                name,
                strategy,
                state,
                blocked,
                reason,
                active_member,
                intended_member,
                members,
                ..
            } => {
                let wrap = |member: ExplainGroupMember| ExplainChoice::GroupMember {
                    group_slot: *slot,
                    group_id: group_id.clone(),
                    group_name: name.clone(),
                    member,
                };
                let actual = if *blocked {
                    Some(ExplainChoice::Blocked {
                        reason: reason.clone(),
                        group_id: group_id.clone(),
                        group_name: name.clone(),
                    })
                } else {
                    active_member.as_deref().cloned().map(wrap)
                };
                let intended = if actual.is_none() {
                    intended_member.as_deref().cloned().map(wrap)
                } else {
                    None
                };
                let possible = if *blocked && *state != ExplainGroupState::Checking {
                    Vec::new()
                } else if *strategy == Some(PolicyGroupStrategy::Select) {
                    active_member
                        .as_deref()
                        .or(intended_member.as_deref())
                        .cloned()
                        .filter(|m| m.state != Some(ExplainMemberState::Unavailable))
                        .map(wrap)
                        .into_iter()
                        .collect()
                } else {
                    members
                        .iter()
                        .filter(|m| m.state != Some(ExplainMemberState::Unavailable))
                        .cloned()
                        .map(wrap)
                        .collect()
                };
                (actual, intended, possible)
            }
        };
        PolicyCheckDecision {
            target,
            blocked,
            blocked_reason,
            origin,
            actual_choice,
            intended_choice,
            possible_choices,
        }
    }

    fn runtime_meta(&self) -> Option<RuntimeOverviewMeta> {
        self.runtime_snapshot
            .as_ref()
            .map(|snap| RuntimeOverviewMeta {
                revision: snap.raw.revision,
                policy_sequence: snap.raw.policy_sequence,
                route_generation: snap.raw.route_generation,
                using_previous_config: snap.raw.using_previous_config,
            })
    }

    fn collect_assets(&self, lists: &ProfileLists) -> AssetStatusSummary {
        let mut seen = BTreeSet::new();
        let mut referenced_lists = Vec::new();
        let mut push_selector = |rule: &str, field: RuleField| {
            let norm = normalize_explain_matcher(field, rule);
            if let Some(list) = lists.list(rule) {
                let key = (list.kind, norm.clone());
                if !seen.insert(key) {
                    return;
                }
                let state = match (&list.info, lists.of(list.kind)) {
                    (Some(_), _) => SelectorAssetState::Read,
                    (None, Some(_)) => SelectorAssetState::Missing,
                    (None, None) => SelectorAssetState::Unread,
                };
                referenced_lists.push(ReferencedListStatus {
                    kind: list.kind,
                    selector: norm,
                    code: list.code,
                    attributes: list.attributes,
                    state,
                    count: list.info.map(|i| i.count),
                });
            } else if let Some((kind, selector, code)) = ext_selector_parts(rule, field) {
                let key = (kind, norm);
                if seen.insert(key) {
                    referenced_lists.push(ReferencedListStatus {
                        kind,
                        selector,
                        code,
                        attributes: Vec::new(),
                        state: SelectorAssetState::External,
                        count: None,
                    });
                }
            }
        };
        for rule in &self.route_model.rules {
            for site in &rule.domains {
                push_selector(site, RuleField::Sites);
            }
            for ip in &rule.ips {
                push_selector(ip, RuleField::Ips);
            }
        }
        for resolver in &self.resolvers {
            for site in resolver.domains.iter().flatten() {
                push_selector(site, RuleField::Sites);
            }
        }
        let managed_lists = self
            .managed_sources
            .iter()
            .map(|src| ManagedListStatusView {
                source_id: src.source_id.clone(),
                url: src.url.clone(),
                destination: src.destination,
                status: src.status,
                count: src.count,
                revision: self.managed_revisions.get(&src.source_id).cloned(),
            })
            .collect();
        AssetStatusSummary {
            sites: lists.sites_status.clone(),
            networks: lists.networks_status.clone(),
            referenced_lists,
            managed_lists,
        }
    }

    fn compute_cache_key(
        &self,
        assets: &AssetStatusSummary,
        lists: &ProfileLists,
        capture_routes: Option<&NetworkRoutes>,
    ) -> String {
        let servers: Vec<&ExplainServerMeta> = self.servers_by_ref.values().collect();
        let geo_digests = self.asset_revision.is_none().then(|| {
            (
                lists.content_digest(ListKind::Sites),
                lists.content_digest(ListKind::Networks),
            )
        });
        let managed_sources: Vec<_> = self
            .managed_sources
            .iter()
            .map(|s| {
                serde_json::json!({
                    "sourceId": &s.source_id,
                    "url": &s.url,
                    "destination": s.destination,
                    "status": s.status,
                    "count": s.count,
                    "index": s.index,
                    "target": &s.target,
                })
            })
            .collect();
        let canonical_snapshot = self.runtime_snapshot.as_ref().map(|s| {
            let groups: Vec<_> = s
                .groups
                .values()
                .map(|g| {
                    let members: Vec<&RuntimeMemberSnapshot> = g.members.values().collect();
                    serde_json::json!({
                        "groupId": &g.raw.group_id,
                        "slot": g.raw.slot,
                        "generation": g.raw.generation,
                        "state": g.raw.state,
                        "activeMemberId": &g.raw.active_member_id,
                        "activeSlot": g.raw.active_slot,
                        "reason": &g.raw.reason,
                        "members": members,
                    })
                })
                .collect();
            let servers: Vec<&RuntimeServerSnapshot> = s.servers.values().collect();
            serde_json::json!({
                "version": s.raw.version,
                "revision": s.raw.revision,
                "policySequence": s.raw.policy_sequence,
                "routeGeneration": s.raw.route_generation,
                "usingPreviousConfig": s.raw.using_previous_config,
                "groups": groups,
                "servers": servers,
            })
        });
        let payload = serde_json::json!({
            "policyVersion": ROUTING_POLICY_VERSION,
            "routeModel": &self.route_model,
            "serverSlots": self.slots.servers(),
            "groupSlots": self.slots.groups(),
            "defaultProxy": &self.default_proxy,
            "systemDnsUnavailable": self.system_dns_unavailable,
            "draftRevision": &self.draft_revision,
            "assetRevision": &self.asset_revision,
            "geoDigests": geo_digests,
            "assets": assets,
            "managedSources": managed_sources,
            "captureRoutes": capture_routes,
            "groups": &self.groups_by_id,
            "servers": servers,
            "runtimeSnapshot": canonical_snapshot,
        });
        let bytes = serde_json::to_vec(&payload).unwrap_or_default();
        crate::catalog::sha256_hex(&bytes)
    }
}

fn resolve_runtime_snapshot(
    snap: &RuntimeExplainSnapshot,
    slots: &PolicySlotMap,
    groups_by_id: &BTreeMap<String, PolicyGroup>,
) -> Result<ResolvedRuntimeSnapshot, PolicyError> {
    if snap.version != ROUTING_POLICY_VERSION {
        return Err(PolicyError::UnsupportedVersion {
            field: "runtimeSnapshot.version",
            version: snap.version,
        });
    }
    ensure_limit(
        "runtimeSnapshot.groups",
        snap.groups.len(),
        MAX_POLICY_GROUPS,
    )?;
    ensure_limit(
        "runtimeSnapshot.servers",
        snap.servers.len(),
        crate::policy_budget::COMMON_MAX_OUTBOUNDS,
    )?;
    let mut resolved_groups = BTreeMap::new();
    for group in &snap.groups {
        let group_key = match (&group.group_id, group.slot) {
            (Some(id), Some(slot)) => {
                validate_id(id, "groupId")?;
                let slot_matches = slots
                    .groups()
                    .get(slot as usize)
                    .is_some_and(|known| known == id)
                    && slots.group_slot(id) == Some(slot);
                if !slot_matches {
                    return Err(PolicyError::InvalidField("runtimeSnapshot.groups"));
                }
                CanonicalGroupKey::Id(id.clone())
            }
            (Some(id), None) => {
                validate_id(id, "groupId")?;
                CanonicalGroupKey::Id(id.clone())
            }
            (None, Some(slot)) => match slots.groups().get(slot as usize) {
                Some(known) => CanonicalGroupKey::Id(known.clone()),
                None => CanonicalGroupKey::SlotOnly(slot),
            },
            (None, None) => return Err(PolicyError::InvalidField("runtimeSnapshot.groups")),
        };
        if let Some(reason) = &group.reason {
            validate_safe_text(
                reason,
                MAX_EXPLAIN_REASON_BYTES,
                false,
                "runtimeSnapshot.reason",
            )?;
        }
        ensure_limit(
            "runtimeSnapshot.members",
            group.members.len(),
            MAX_POLICY_GROUP_MEMBERS,
        )?;
        let catalog_group = match &group_key {
            CanonicalGroupKey::Id(id) => groups_by_id.get(id),
            CanonicalGroupKey::SlotOnly(_) => None,
        };
        let mut resolved_members = BTreeMap::new();
        for member in &group.members {
            let member_key = match (member.member_id.as_deref(), member.slot) {
                (Some(mid), Some(mslot)) => {
                    validate_id(mid, "memberId")?;
                    let Some(cg) = catalog_group else {
                        return Err(PolicyError::InvalidField("runtimeSnapshot.members"));
                    };
                    if cg.member(mid).is_none() {
                        return Err(PolicyError::ReferenceMissing("memberId"));
                    }
                    if cg.members.get(mslot as usize).is_none_or(|m| m.id != mid) {
                        return Err(PolicyError::InvalidField("runtimeSnapshot.members"));
                    }
                    CanonicalMemberKey::Id(mid.to_owned())
                }
                (Some(mid), None) => {
                    validate_id(mid, "memberId")?;
                    if let Some(cg) = catalog_group
                        && cg.member(mid).is_none()
                    {
                        return Err(PolicyError::ReferenceMissing("memberId"));
                    }
                    CanonicalMemberKey::Id(mid.to_owned())
                }
                (None, Some(mslot)) => match catalog_group {
                    Some(cg) => {
                        let m = cg
                            .members
                            .get(mslot as usize)
                            .ok_or(PolicyError::InvalidField("runtimeSnapshot.members"))?;
                        CanonicalMemberKey::Id(m.id.clone())
                    }
                    None => CanonicalMemberKey::SlotOnly(mslot),
                },
                (None, None) => return Err(PolicyError::InvalidField("runtimeSnapshot.members")),
            };
            if let Some(reason) = &member.reason {
                validate_safe_text(
                    reason,
                    MAX_EXPLAIN_REASON_BYTES,
                    false,
                    "runtimeSnapshot.members.reason",
                )?;
            }
            if resolved_members
                .insert(member_key, member.clone())
                .is_some()
            {
                return Err(PolicyError::InvalidField("runtimeSnapshot.members"));
            }
        }
        if let Some(active_id) = &group.active_member_id {
            validate_id(active_id, "activeMemberId")?;
        }
        if matches!(
            group.state,
            ExplainGroupState::Blocked | ExplainGroupState::Checking | ExplainGroupState::Inactive
        ) && (group.active_member_id.is_some() || group.active_slot.is_some())
        {
            return Err(PolicyError::InvalidField("runtimeSnapshot.groups"));
        }
        if let Some(cg) = catalog_group {
            if let Some(active_id) = group.active_member_id.as_deref()
                && cg.member(active_id).is_none()
            {
                return Err(PolicyError::ReferenceMissing("activeMemberId"));
            }
            if let Some(active_slot) = group.active_slot
                && (active_slot as usize) >= cg.members.len()
            {
                return Err(PolicyError::InvalidField("runtimeSnapshot.groups"));
            }
            if let (Some(active_id), Some(active_slot)) =
                (group.active_member_id.as_deref(), group.active_slot)
                && cg
                    .members
                    .get(active_slot as usize)
                    .is_none_or(|m| m.id != active_id)
            {
                return Err(PolicyError::InvalidField("runtimeSnapshot.groups"));
            }
        } else if group.active_member_id.is_some() && group.active_slot.is_some() {
            return Err(PolicyError::InvalidField("runtimeSnapshot.groups"));
        }
        if resolved_groups
            .insert(
                group_key,
                ResolvedGroupSnapshot {
                    raw: group.clone(),
                    members: resolved_members,
                },
            )
            .is_some()
        {
            return Err(PolicyError::InvalidField("runtimeSnapshot.groups"));
        }
    }
    let mut resolved_servers = BTreeMap::new();
    for srv in &snap.servers {
        let server_key = match (&srv.server, srv.slot) {
            (Some(server), Some(slot)) => {
                server.validate()?;
                let slot_matches = slots.servers().get(slot as usize) == Some(server)
                    && slots.server_slot(server) == Some(slot);
                if !slot_matches {
                    return Err(PolicyError::InvalidField("runtimeSnapshot.servers"));
                }
                CanonicalServerKey::Ref(server.clone())
            }
            (Some(server), None) => {
                server.validate()?;
                CanonicalServerKey::Ref(server.clone())
            }
            (None, Some(slot)) => match slots.servers().get(slot as usize) {
                Some(known) => CanonicalServerKey::Ref(known.clone()),
                None => CanonicalServerKey::SlotOnly(slot),
            },
            (None, None) => return Err(PolicyError::InvalidField("runtimeSnapshot.servers")),
        };
        if let Some(reason) = &srv.reason {
            validate_safe_text(
                reason,
                MAX_EXPLAIN_REASON_BYTES,
                false,
                "runtimeSnapshot.servers.reason",
            )?;
        }
        if resolved_servers.insert(server_key, srv.clone()).is_some() {
            return Err(PolicyError::InvalidField("runtimeSnapshot.servers"));
        }
    }
    Ok(ResolvedRuntimeSnapshot {
        raw: snap.clone(),
        groups: resolved_groups,
        servers: resolved_servers,
    })
}

fn classify_policy_resolver(
    address: &str,
) -> Result<(PolicyDnsType, crate::compiler::DnsServerTransport, String), PolicyError> {
    let transport = crate::compiler::validate_dns_resolver_address(address, false)
        .map_err(|_| PolicyError::InvalidField("dnsServers"))?;
    if let Some(url) = crate::compiler::valid_doh_dns_server(address) {
        let host = match url.host() {
            Some(url::Host::Domain(domain)) => domain.to_owned(),
            Some(url::Host::Ipv4(ip)) => ip.to_string(),
            Some(url::Host::Ipv6(ip)) => ip.to_string(),
            None => String::new(),
        };
        return Ok((PolicyDnsType::DoH, transport, host));
    }
    if let Some((ip, _)) = crate::compiler::valid_tcp_dns_server(address) {
        return Ok((PolicyDnsType::Tcp, transport, ip.to_string()));
    }
    Ok((PolicyDnsType::DoU, transport, address.to_owned()))
}

fn build_resolvers_v2(
    model: &RouteModelV2,
    profile: Option<&HappRoutingProfile>,
) -> Result<Vec<PreparedPolicyResolver>, PolicyError> {
    let Some(policy) = model.dns_policy.as_ref() else {
        let scaffold = model.dns_scaffold();
        return scaffold
            .dns_servers
            .into_iter()
            .map(|address| {
                let (kind, transport, host) = classify_policy_resolver(&address)?;
                Ok(PreparedPolicyResolver {
                    kind,
                    transport,
                    address,
                    host,
                    bootstrap_ips: Vec::new(),
                    domains: None,
                    lists: Vec::new(),
                })
            })
            .collect();
    };
    let dns_sources: Vec<_> = profile
        .into_iter()
        .flat_map(|p| p.managed_sources.iter())
        .filter(|s| s.destination == ManagedDestination::Dns)
        .collect();
    let ordered = policy.ordered();
    let mut resolvers = Vec::with_capacity(ordered.len());
    for lookup in ordered {
        let (kind, transport, host) = classify_policy_resolver(&lookup.address)?;
        resolvers.push(PreparedPolicyResolver {
            kind,
            transport,
            address: lookup.address,
            host,
            bootstrap_ips: lookup.bootstrap_ips,
            domains: lookup.domains,
            lists: dns_sources
                .iter()
                .filter(|s| lookup.lists.contains(&s.id))
                .map(|s| s.url.clone())
                .collect(),
        });
    }
    if policy.lookups.is_empty()
        && let Some(home) = resolvers.get_mut(1)
    {
        home.lists.extend(dns_sources.iter().map(|s| s.url.clone()));
    }
    Ok(resolvers)
}

fn policy_matcher_view(text: &str, field: RuleField, lists: &ProfileLists) -> PolicyMatcherView {
    let normalized = normalize_explain_matcher(field, text);
    let list = if let Some(list) = lists.list(text) {
        let state = match (&list.info, lists.of(list.kind)) {
            (Some(_), _) => SelectorAssetState::Read,
            (None, Some(_)) => SelectorAssetState::Missing,
            (None, None) => SelectorAssetState::Unread,
        };
        Some(PolicyListView {
            kind: list.kind,
            code: list.code,
            attributes: list.attributes,
            state,
            count: list.info.map(|info| info.count),
        })
    } else {
        ext_selector_parts(text, field).map(|(kind, _, code)| PolicyListView {
            kind,
            code,
            attributes: Vec::new(),
            state: SelectorAssetState::External,
            count: None,
        })
    };
    PolicyMatcherView {
        text: text.to_owned(),
        normalized,
        field,
        label: rule_label(text),
        list,
        inverted: field == RuleField::Ips && is_inverted_rule(text),
        plain: field == RuleField::Sites && is_plain_site_rule(text),
    }
}

struct HitRefV2 {
    rule_id: String,
    origin: EffectiveRouteOrigin,
    target: EffectiveTarget,
    matcher: String,
    normalized: String,
    inverted_list_set: Option<std::sync::Arc<[String]>>,
}

fn find_overlaps_v2(
    prepared: &PreparedPolicyExplain,
    entries: Lookup,
    budget: &mut ExplainByteBudget,
) -> Result<(Vec<PolicyOverlapView>, bool), PolicyExplainError> {
    let mut complete = !prepared.managed_sources.iter().any(|s| {
        s.destination != ManagedDestination::Dns && s.status == ManagedSourceStatus::Missing
    });
    let mut overlaps = Vec::new();
    let mut hits: Vec<HitRefV2> = Vec::new();
    let mut exact_seen: HashMap<(RuleField, String), usize> = HashMap::new();
    let mut sites = SiteCover::default();
    let mut networks = NetworkCover::default();

    for rule in &prepared.route_model.rules {
        for text in rule.domains.iter().chain(&rule.ips) {
            if let Some((kind, code, _)) = list_rule(text)
                && entries(kind, &code).is_none()
            {
                complete = false;
            } else if ext_selector_parts(text, RuleField::Sites).is_some()
                || ext_selector_parts(text, RuleField::Ips).is_some()
            {
                complete = false;
            }
        }
        let ip_rule = IpRule::new(&rule.ips, entries);
        let inverted_cidr_set = ip_rule.set(false, true);
        let inverted_list_set = ip_rule.set(true, true);
        let inverted_cidr_known = inverted_cidr_set.iter().all(|(_, e)| e.known());
        let inverted_list_known = inverted_list_set.iter().all(|(_, e)| e.known());
        let inverted_list_keys: Option<std::sync::Arc<[String]>> = if inverted_list_set.is_empty() {
            None
        } else {
            let mut keys: Vec<String> = inverted_list_set
                .iter()
                .map(|(_, e)| normalize_explain_matcher(RuleField::Ips, &e.text))
                .collect();
            keys.sort();
            keys.dedup();
            Some(keys.into())
        };
        if !hits.is_empty() {
            networks.prepare();
            let inverted_cidr_overlap = if !inverted_cidr_set.is_empty() && inverted_cidr_known {
                let mut diff = false;
                let raw = inverted_set_overlap_raw(&inverted_cidr_set, &networks, |by| {
                    if hits[by].target != rule.target {
                        diff = true;
                    }
                });
                Some((raw, diff))
            } else {
                None
            };
            let inverted_list_overlap = if !inverted_list_set.is_empty() && inverted_list_known {
                let mut diff = false;
                let raw = inverted_set_overlap_raw(&inverted_list_set, &networks, |by| {
                    if hits[by].target != rule.target {
                        diff = true;
                    }
                });
                Some((raw, diff))
            } else {
                None
            };
            for text in &rule.domains {
                let norm = normalize_explain_matcher(RuleField::Sites, text);
                let exact_earlier = exact_seen.get(&(RuleField::Sites, norm.clone())).copied();
                let mut any_different = false;
                let raw = site_overlap_raw(text, &sites, entries, |by| {
                    if hits[by].target != rule.target {
                        any_different = true;
                    }
                });
                if let Some(view) = build_overlap_view_v2(
                    prepared,
                    rule,
                    RuleField::Sites,
                    text,
                    &norm,
                    false,
                    true,
                    None,
                    exact_earlier,
                    raw,
                    any_different,
                    &hits,
                ) {
                    budget.charge_json(&view, u64::from(!overlaps.is_empty()))?;
                    overlaps.push(view);
                }
            }
            for entry in &ip_rule.entries {
                let norm = normalize_explain_matcher(RuleField::Ips, &entry.text);
                let exact_earlier = exact_seen.get(&(RuleField::Ips, norm.clone())).copied();
                let mut any_different = false;
                let (entry_set_known, current_inverted_list_set, raw) = if entry.inverted {
                    let (known, keys, cached) = if entry.is_list {
                        (
                            inverted_list_known,
                            inverted_list_keys.as_deref(),
                            inverted_list_overlap.as_ref(),
                        )
                    } else {
                        (inverted_cidr_known, None, inverted_cidr_overlap.as_ref())
                    };
                    if let Some((raw, diff)) = cached {
                        any_different = *diff;
                        (known, keys, raw.clone())
                    } else {
                        (known, keys, None)
                    }
                } else {
                    let raw = network_overlap_raw(entry, &networks, |by| {
                        if hits[by].target != rule.target {
                            any_different = true;
                        }
                    });
                    (entry.known(), None, raw)
                };
                if let Some(view) = build_overlap_view_v2(
                    prepared,
                    rule,
                    RuleField::Ips,
                    &entry.text,
                    &norm,
                    entry.inverted,
                    entry_set_known,
                    current_inverted_list_set,
                    exact_earlier,
                    raw,
                    any_different,
                    &hits,
                ) {
                    budget.charge_json(&view, u64::from(!overlaps.is_empty()))?;
                    overlaps.push(view);
                }
            }
        }
        for text in &rule.domains {
            let norm = normalize_explain_matcher(RuleField::Sites, text);
            let order = hits.len();
            exact_seen
                .entry((RuleField::Sites, norm.clone()))
                .or_insert(order);
            sites.add(text, order, entries);
            hits.push(HitRefV2 {
                rule_id: rule.id.clone(),
                origin: rule.origin.clone(),
                target: rule.target,
                matcher: text.clone(),
                normalized: norm,
                inverted_list_set: None,
            });
        }
        let ranks: Vec<usize> = (hits.len()..hits.len() + ip_rule.entries.len()).collect();
        for entry in &ip_rule.entries {
            let norm = normalize_explain_matcher(RuleField::Ips, &entry.text);
            let order = hits.len();
            exact_seen
                .entry((RuleField::Ips, norm.clone()))
                .or_insert(order);
            let inverted_list_set = if entry.inverted && entry.is_list {
                inverted_list_keys.clone()
            } else {
                None
            };
            hits.push(HitRefV2 {
                rule_id: rule.id.clone(),
                origin: rule.origin.clone(),
                target: rule.target,
                matcher: entry.text.clone(),
                normalized: norm,
                inverted_list_set,
            });
        }
        networks.add(&ip_rule, &ranks);
    }

    Ok((overlaps, complete))
}

#[allow(clippy::too_many_arguments)]
fn build_overlap_view_v2(
    prepared: &PreparedPolicyExplain,
    rule: &EffectiveRuleV2,
    field: RuleField,
    text: &str,
    norm: &str,
    entry_inverted: bool,
    entry_set_known: bool,
    current_inverted_list_set: Option<&[String]>,
    exact_earlier: Option<usize>,
    raw: Option<RawOverlap>,
    any_different: bool,
    hits: &[HitRefV2],
) -> Option<PolicyOverlapView> {
    let to_example = |item: String, by: usize| PolicyOverlapExampleView {
        item,
        rule_id: hits[by].rule_id.clone(),
        origin: prepared.origin_view(&hits[by].origin),
        target: prepared.explain_effective_target_summary(hits[by].target),
        matcher: hits[by].matcher.clone(),
        normalized_matcher: hits[by].normalized.clone(),
    };
    if let Some(earlier_idx) = exact_earlier {
        let kind = if hits[earlier_idx].target != rule.target {
            OverlapKind::IdenticalTextDifferentTarget
        } else if any_different {
            OverlapKind::Shadowed
        } else {
            OverlapKind::DuplicateSameTarget
        };
        let (taken, whole, checked, complete, never, examples) = if entry_inverted {
            match raw {
                Some(raw) => {
                    let never = raw.complete && raw.checked > 0 && raw.whole == raw.checked;
                    (
                        raw.taken,
                        raw.whole,
                        raw.checked,
                        raw.complete,
                        never,
                        raw.examples
                            .into_iter()
                            .map(|(item, by)| to_example(item, by))
                            .collect(),
                    )
                }
                None if entry_set_known => return None,
                None => {
                    // Unread inverted geoip list: Xray's HeuristicIPMatcher activates IPv4 and
                    // IPv6 independently per inverted list set, so without loaded GeoIP assets
                    // an earlier inverted list rule provably covers this rule only when both rules
                    // share the exact same normalized inverted list set.
                    let complete = current_inverted_list_set.is_some_and(|current| {
                        hits[earlier_idx].inverted_list_set.as_deref() == Some(current)
                    });
                    (
                        1,
                        usize::from(complete),
                        1,
                        complete,
                        complete,
                        vec![to_example(norm.to_owned(), earlier_idx)],
                    )
                }
            }
        } else {
            match raw {
                Some(raw) => (
                    raw.taken,
                    raw.whole.max(raw.checked),
                    raw.checked,
                    true,
                    true,
                    raw.examples
                        .into_iter()
                        .map(|(item, by)| to_example(item, by))
                        .collect(),
                ),
                None => (
                    1,
                    1,
                    1,
                    true,
                    true,
                    vec![to_example(norm.to_owned(), earlier_idx)],
                ),
            }
        };
        return Some(PolicyOverlapView {
            rule_id: rule.id.clone(),
            origin: prepared.origin_view(&rule.origin),
            target: prepared.explain_effective_target_summary(rule.target),
            field,
            matcher: text.to_owned(),
            normalized_matcher: norm.to_owned(),
            kind,
            identical_matcher: true,
            sites: field == RuleField::Sites,
            taken,
            whole,
            checked,
            complete,
            never,
            examples,
        });
    }
    let raw = raw?;
    let kind = if any_different {
        OverlapKind::Shadowed
    } else {
        OverlapKind::DuplicateSameTarget
    };
    let never = raw.complete && raw.checked > 0 && raw.whole == raw.checked;
    Some(PolicyOverlapView {
        rule_id: rule.id.clone(),
        origin: prepared.origin_view(&rule.origin),
        target: prepared.explain_effective_target_summary(rule.target),
        field,
        matcher: text.to_owned(),
        normalized_matcher: norm.to_owned(),
        kind,
        identical_matcher: false,
        sites: raw.sites,
        taken: raw.taken,
        whole: raw.whole,
        checked: raw.checked,
        complete: raw.complete,
        never,
        examples: raw
            .examples
            .into_iter()
            .map(|(item, by)| to_example(item, by))
            .collect(),
    })
}

struct RouteCheckV2Result {
    winning_target: EffectiveTarget,
    hit: Option<(PolicyRuleHit, EffectiveTarget)>,
    also_match: Vec<PolicyAlternateHit>,
    unchecked: Vec<UncheckedEntry>,
    note: Option<CheckNote>,
    uncertainty_reasons: Vec<UncertaintyReason>,
}

fn check_target_route_v2(
    prepared: &PreparedPolicyExplain,
    target: &Target,
    entries: Lookup,
    mut budget: Option<&mut ExplainByteBudget>,
) -> Result<RouteCheckV2Result, PolicyExplainError> {
    enum Step<'a> {
        Rule(&'a EffectiveRuleV2),
        MissingManaged(&'a ResolvedManagedSource),
    }

    let mut steps: Vec<(u32, Step<'_>)> = prepared
        .route_model
        .rules
        .iter()
        .map(|rule| (rule.origin.index(), Step::Rule(rule)))
        .collect();
    for source in &prepared.managed_sources {
        if source.destination != ManagedDestination::Dns
            && source.status == ManagedSourceStatus::Missing
            && let Some(index) = source.index
        {
            steps.push((index, Step::MissingManaged(source)));
        }
    }
    steps.sort_by_key(|(index, _)| *index);

    let mut hit: Option<(PolicyRuleHit, EffectiveTarget)> = None;
    let mut also_match: Vec<PolicyAlternateHit> = Vec::new();
    let mut unchecked: Vec<(
        UncheckedEntry,
        Option<EffectiveTarget>,
        Option<PolicyTarget>,
    )> = Vec::new();
    let mut ip_targets: Vec<EffectiveTarget> = Vec::new();
    let mut earlier_ip_targets: Vec<EffectiveTarget> = Vec::new();
    let (mut network_rules_before, mut network_rules) = (false, false);

    #[allow(clippy::too_many_arguments)]
    fn record_match(
        prepared: &PreparedPolicyExplain,
        rule: &EffectiveRuleV2,
        field: RuleField,
        raw_matcher: &str,
        hit: &mut Option<(PolicyRuleHit, EffectiveTarget)>,
        also_match: &mut Vec<PolicyAlternateHit>,
        rule_matched: &mut bool,
        budget: &mut Option<&mut ExplainByteBudget>,
    ) -> Result<(), PolicyExplainError> {
        let norm = normalize_explain_matcher(field, raw_matcher);
        match hit {
            None => {
                let first_hit = PolicyRuleHit {
                    rule_id: rule.id.clone(),
                    origin: prepared.origin_view(&rule.origin),
                    target: prepared.explain_effective_target(rule.target),
                    field,
                    matcher: raw_matcher.to_owned(),
                    normalized_matcher: norm,
                };
                if let Some(b) = budget.as_deref_mut() {
                    b.charge_json(&first_hit, 0)?;
                }
                *hit = Some((first_hit, rule.target));
            }
            Some((first, first_target)) if !*rule_matched => {
                let identical = first.field == field && first.normalized_matcher == norm;
                let kind = if rule.target == *first_target {
                    OverlapKind::DuplicateSameTarget
                } else if identical {
                    OverlapKind::IdenticalTextDifferentTarget
                } else {
                    OverlapKind::Shadowed
                };
                let alt = PolicyAlternateHit {
                    rule_id: rule.id.clone(),
                    origin: prepared.origin_view(&rule.origin),
                    target: prepared.explain_effective_target_summary(rule.target),
                    field,
                    matcher: raw_matcher.to_owned(),
                    normalized_matcher: norm,
                    kind,
                    identical_matcher: identical,
                };
                if let Some(b) = budget.as_deref_mut() {
                    b.charge_json(&alt, u64::from(!also_match.is_empty()))?;
                }
                also_match.push(alt);
            }
            Some(_) => {}
        }
        *rule_matched = true;
        Ok(())
    }

    for (_, step) in steps {
        match step {
            Step::MissingManaged(source) => {
                if matches!(target, Target::Name(_)) && hit.is_none() {
                    let policy_target = source.target.clone().unwrap_or(PolicyTarget::Block);
                    let entry = UncheckedEntry {
                        rule_id: format!("managed:{}", source.source_id),
                        origin: ExplainRuleOrigin::Managed {
                            source_id: source.source_id.clone(),
                            url: Some(source.url.clone()),
                            index: source.index.unwrap_or(0),
                        },
                        target: prepared.explain_policy_target_summary(&policy_target),
                        matcher: source.url.clone(),
                        reason: UncheckedReason::MissingManagedList,
                    };
                    if let Some(b) = budget.as_deref_mut() {
                        b.charge_json(&entry, u64::from(!unchecked.is_empty()))?;
                    }
                    unchecked.push((entry, None, Some(policy_target)));
                }
            }
            Step::Rule(rule) => {
                let mut rule_matched = false;
                let mut rule_unchecked: Vec<(String, UncheckedReason)> = Vec::new();
                match target {
                    Target::Name(name) => {
                        for matcher in &rule.domains {
                            match site_matches(matcher, name, entries) {
                                Some(true) => {
                                    record_match(
                                        prepared,
                                        rule,
                                        RuleField::Sites,
                                        matcher,
                                        &mut hit,
                                        &mut also_match,
                                        &mut rule_matched,
                                        &mut budget,
                                    )?;
                                }
                                None if hit.is_none() => {
                                    let reason = if ext_selector_parts(matcher, RuleField::Sites)
                                        .is_some()
                                    {
                                        UncheckedReason::ExternalFile
                                    } else {
                                        UncheckedReason::UnreadGeofile
                                    };
                                    rule_unchecked.push((matcher.clone(), reason));
                                }
                                _ => {}
                            }
                        }
                    }
                    Target::Address(address) if !rule.ips.is_empty() => {
                        let ip_rule = IpRule::new(&rule.ips, entries);
                        let (matches, by) = ip_rule.matches(Addr::unmapped(*address));
                        if hit.is_none() && matches.is_none() {
                            for entry in &ip_rule.entries {
                                if !entry.known() {
                                    let reason = if ext_selector_parts(&entry.text, RuleField::Ips)
                                        .is_some()
                                    {
                                        UncheckedReason::ExternalFile
                                    } else {
                                        UncheckedReason::UnreadGeofile
                                    };
                                    rule_unchecked.push((entry.text.clone(), reason));
                                }
                            }
                        }
                        if let Some(by) = by {
                            record_match(
                                prepared,
                                rule,
                                RuleField::Ips,
                                &ip_rule.entries[by].text,
                                &mut hit,
                                &mut also_match,
                                &mut rule_matched,
                                &mut budget,
                            )?;
                        }
                    }
                    Target::Address(_) => {}
                }
                if !rule_matched && !rule_unchecked.is_empty() {
                    let origin = prepared.origin_view(&rule.origin);
                    let target_view = prepared.explain_effective_target_summary(rule.target);
                    for (matcher, reason) in rule_unchecked {
                        let entry = UncheckedEntry {
                            rule_id: rule.id.clone(),
                            origin: origin.clone(),
                            target: target_view.clone(),
                            matcher,
                            reason,
                        };
                        if let Some(b) = budget.as_deref_mut() {
                            b.charge_json(&entry, u64::from(!unchecked.is_empty()))?;
                        }
                        unchecked.push((entry, Some(rule.target), None));
                    }
                }
                if !rule.ips.is_empty() {
                    network_rules = true;
                    ip_targets.push(rule.target);
                    if hit.is_none() {
                        network_rules_before = true;
                        earlier_ip_targets.push(rule.target);
                    }
                }
            }
        }
    }

    let strategy = prepared.domain_strategy();
    let is_name = matches!(target, Target::Name(_));
    let winning_target = hit
        .as_ref()
        .map_or_else(|| prepared.fallback_effective_target(), |(_, t)| *t);
    let note = if !is_name || strategy == DomainStrategy::AsIs {
        None
    } else if hit.is_none() && network_rules {
        Some(CheckNote::AddressNext)
    } else if hit.is_some() && strategy == DomainStrategy::IPOnDemand && network_rules_before {
        Some(CheckNote::AddressFirst)
    } else {
        None
    };

    let mut reasons = BTreeSet::new();
    for (entry, eff_opt, pol_opt) in &unchecked {
        let differs = match (eff_opt, pol_opt) {
            (Some(eff), _) => *eff != winning_target,
            (None, Some(pol)) => !prepared.policy_target_equals_effective(pol, winning_target),
            (None, None) => true,
        };
        if differs {
            reasons.insert(match entry.reason {
                UncheckedReason::UnreadGeofile => UncertaintyReason::UnreadGeofile,
                UncheckedReason::ExternalFile => UncertaintyReason::ExternalFile,
                UncheckedReason::MissingManagedList => UncertaintyReason::MissingManagedList,
            });
        }
    }
    if note == Some(CheckNote::AddressFirst)
        && earlier_ip_targets.iter().any(|t| *t != winning_target)
    {
        reasons.insert(UncertaintyReason::AddressFirst);
    }
    if note == Some(CheckNote::AddressNext) && ip_targets.iter().any(|t| *t != winning_target) {
        reasons.insert(UncertaintyReason::AddressNext);
    }

    Ok(RouteCheckV2Result {
        winning_target,
        hit,
        also_match,
        unchecked: unchecked.into_iter().map(|(e, _, _)| e).collect(),
        note,
        uncertainty_reasons: reasons.into_iter().collect(),
    })
}

fn resolver_route_v2(
    prepared: &PreparedPolicyExplain,
    resolver: &PreparedPolicyResolver,
) -> (Option<ExplainTargetSummary>, bool) {
    let address = resolver.host.parse::<IpAddr>();
    // Align strictly with compiler.rs:1404-1547:
    // 1. Named DoH or any DoH with explicit bootstrap IPs dials through a bootstrap outbound
    //    pinned via `dialerProxy: elarni-proxy` regardless of routing rules.
    let named_doh =
        resolver.kind == PolicyDnsType::DoH && address.is_err() && !resolver.host.is_empty();
    if named_doh || !resolver.bootstrap_ips.is_empty() {
        return (
            Some(prepared.explain_effective_target_summary(EffectiveTarget::Proxy)),
            true,
        );
    }
    // 2. In policy v2 (`compiler.rs:1467` + `ensure_protected_dns_pin_rules` at
    //    `compiler.rs:5129-5230`), EVERY reachable resolver — both general and domain-scoped
    //    (`skipFallback: true` with non-empty `domains`) — has explicit `elarni-dns-client` pin
    //    rules ahead of user routing rules (TCP and IP-literal DoH always through `elarni-proxy`;
    //    plain-IP DoU through `elarni-proxy` when default proxy carries UDP, or `elarni-block`
    //    when default proxy is HTTP-only).
    let pinned_target = match resolver.kind {
        PolicyDnsType::Tcp | PolicyDnsType::DoH => EffectiveTarget::Proxy,
        PolicyDnsType::DoU => {
            if prepared.default_proxy.carries_udp {
                EffectiveTarget::Proxy
            } else {
                EffectiveTarget::Block
            }
        }
    };
    (
        Some(prepared.explain_effective_target_summary(pinned_target)),
        true,
    )
}

fn dns_check_v2(
    prepared: &PreparedPolicyExplain,
    name: &str,
    check: &RouteCheckV2Result,
    decision: &PolicyCheckDecision,
    entries: Lookup,
) -> PolicyDnsCheckView {
    use crate::dns_names::{DnsName, parse_dns_name, winning};
    let host = |(key, address): &(String, String)| HostView {
        name: key.clone(),
        address: address.clone(),
        wildcard: key.starts_with("*."),
    };
    let named: Vec<(DnsName, &(String, String))> = prepared
        .hosts
        .iter()
        .filter_map(|entry| {
            let key = entry.0.strip_prefix("full:").unwrap_or(&entry.0);
            if entry.0.starts_with("full:") || !crate::dns_names::has_rule_prefix(&entry.0) {
                parse_dns_name(key).map(|parsed| (parsed, entry))
            } else {
                None
            }
        })
        .collect();
    let bootstrap = prepared.resolvers.iter().find_map(|resolver| {
        let address = resolver.bootstrap_ips.first()?;
        let url = crate::compiler::valid_doh_dns_server(&resolver.address)?;
        (url.scheme() == "https" && url.host_str() == Some(name)).then(|| HostView {
            name: name.to_owned(),
            address: address.clone(),
            wildcard: false,
        })
    });
    let fixed = bootstrap
        .or_else(|| {
            winning(named.iter().map(|(parsed, entry)| (parsed, *entry)), name)
                .map(|(_, entry)| host(entry))
        })
        .or_else(|| {
            prepared
                .hosts
                .iter()
                .filter(|(key, _)| {
                    crate::dns_names::has_rule_prefix(key) && !key.starts_with("full:")
                })
                .find(|(key, _)| site_matches(key, name, entries) == Some(true))
                .map(host)
        });
    if fixed.is_some() {
        return PolicyDnsCheckView {
            fixed,
            system: None,
            system_suppressed: false,
            system_suppressed_by_rule_id: None,
            system_disabled_by_strict: false,
            fake: false,
            resolvers: Vec::new(),
            path: DnsResolutionPath::FixedHost,
            preliminary_lookup: false,
            pinned_target: None,
            uncertain: false,
            warnings: Vec::new(),
        };
    }

    let preliminary_lookup = matches!(
        check.note,
        Some(CheckNote::AddressNext | CheckNote::AddressFirst)
    );
    let mut warnings = Vec::new();
    let raw_system = prepared
        .system_names
        .iter()
        .find(|text| parse_dns_name(text).is_some_and(|parsed| parsed.matches(name)))
        .cloned();
    let (system, system_suppressed, system_suppressed_by_rule_id, system_disabled_by_strict) =
        match raw_system {
            None => (None, false, None, false),
            Some(_) if prepared.system_dns_unavailable => (None, false, None, true),
            Some(matched) => {
                if let Some(suppressed) = prepared
                    .system_suppressed
                    .iter()
                    .find(|w| w.domain == matched)
                {
                    warnings.push(ExplainDiagnostic {
                        code: suppressed.code.clone(),
                        rule_id: Some(suppressed.rule_id.clone()),
                        group_id: None,
                        source_id: None,
                        domain: Some(suppressed.domain.clone()),
                    });
                    (None, true, Some(suppressed.rule_id.clone()), false)
                } else if prepared.system_dns_conflict {
                    warnings.push(ExplainDiagnostic {
                        code: PolicyErrorCode::PolicyDnsConflict.as_str().to_owned(),
                        rule_id: check.hit.as_ref().map(|(h, _)| h.rule_id.clone()),
                        group_id: None,
                        source_id: None,
                        domain: Some(matched.clone()),
                    });
                    if preliminary_lookup
                        || (check.hit.is_some() && check.winning_target != EffectiveTarget::Direct)
                    {
                        (
                            None,
                            !preliminary_lookup,
                            (!preliminary_lookup)
                                .then(|| check.hit.as_ref().map(|(h, _)| h.rule_id.clone()))
                                .flatten(),
                            false,
                        )
                    } else {
                        (Some(matched), false, None, false)
                    }
                } else if preliminary_lookup {
                    // Xray skips System DNS for policy preliminary lookups (router.go:419).
                    (None, false, None, false)
                } else {
                    (Some(matched), false, None, false)
                }
            }
        };

    let mut uncertain = false;
    let mut matched = Vec::new();
    for (index, resolver) in prepared.resolvers.iter().enumerate() {
        let has_missing_list = resolver
            .lists
            .iter()
            .any(|url| prepared.missing_dns_lists.contains(url));
        let Some(domains) = &resolver.domains else {
            if has_missing_list {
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
        } else if has_missing_list {
            uncertain = true;
        }
    }

    let primary = prepared.resolvers.iter().position(|r| r.domains.is_none());
    let real_name = prepared.route_model.fake_dns
        && crate::compiler::FAKE_DNS_REAL_NAMES
            .iter()
            .any(|rule| site_matches(rule, name, entries) == Some(true));
    let (resolvers, fake) = if real_name {
        let mut order = matched;
        if let Some(primary) = primary.filter(|p| !order.contains(p)) {
            order.push(primary);
        }
        (order, false)
    } else if !matched.is_empty() {
        (matched, false)
    } else {
        (
            prepared
                .resolvers
                .iter()
                .enumerate()
                .filter(|(_, r)| {
                    r.domains.is_none()
                        && !r
                            .lists
                            .iter()
                            .any(|url| prepared.missing_dns_lists.contains(url))
                })
                .map(|(i, _)| i)
                .collect(),
            prepared.route_model.fake_dns,
        )
    };

    let unique_protected = check.hit.is_some()
        && !preliminary_lookup
        && check.winning_target != EffectiveTarget::Direct;

    // Align strictly with compiler.rs:4422,5549: every applicable resolver on the path must be
    // TCP-capable (`DoH` or `tcp://`) whenever the target (or preliminary default proxy) is
    // TCP-only.
    let all_tcp_capable = !resolvers.is_empty()
        && resolvers.iter().all(|&idx| {
            prepared
                .resolvers
                .get(idx)
                .is_some_and(|r| r.transport == crate::compiler::DnsServerTransport::TcpCapable)
        });
    let target_needs_tcp = (!prepared.target_carries_udp(check.winning_target)
        && check.winning_target != EffectiveTarget::Direct)
        || (preliminary_lookup && !prepared.default_proxy.carries_udp);
    if !prepared.resolvers.is_empty() && target_needs_tcp && !all_tcp_capable {
        warnings.push(ExplainDiagnostic {
            code: PolicyErrorCode::PolicyDnsConflict.as_str().to_owned(),
            rule_id: check.hit.as_ref().map(|(h, _)| h.rule_id.clone()),
            group_id: match &decision.target {
                ExplainTarget::Group { group_id, .. } => group_id.clone(),
                _ => None,
            },
            source_id: None,
            domain: None,
        });
    }

    let (path, pinned_target) = if preliminary_lookup {
        // Policy preliminary lookups skip System DNS and query the protected primary remote path
        // (router.go:419).
        (DnsResolutionPath::PreliminaryPrimaryRemote, None)
    } else if system.is_some() {
        (DnsResolutionPath::SystemThenResolvers, None)
    } else if fake {
        (
            DnsResolutionPath::FakeDns,
            unique_protected.then(|| decision.target.clone()),
        )
    } else if unique_protected && decision.blocked {
        (DnsResolutionPath::Blocked, Some(decision.target.clone()))
    } else if unique_protected {
        (
            DnsResolutionPath::PinnedToTarget,
            Some(decision.target.clone()),
        )
    } else {
        (DnsResolutionPath::Resolvers, None)
    };

    PolicyDnsCheckView {
        fixed: None,
        system,
        system_suppressed,
        system_suppressed_by_rule_id,
        system_disabled_by_strict,
        fake,
        resolvers,
        path,
        preliminary_lookup,
        pinned_target,
        uncertain,
        warnings,
    }
}

fn collect_overview_warnings(
    prepared: &PreparedPolicyExplain,
    assets: &AssetStatusSummary,
) -> Vec<ExplainDiagnostic> {
    let mut warnings = Vec::new();
    for suppressed in &prepared.system_suppressed {
        warnings.push(ExplainDiagnostic {
            code: suppressed.code.clone(),
            rule_id: Some(suppressed.rule_id.clone()),
            group_id: None,
            source_id: None,
            domain: Some(suppressed.domain.clone()),
        });
    }
    if prepared.system_dns_conflict {
        warnings.push(ExplainDiagnostic {
            code: PolicyErrorCode::PolicyDnsConflict.as_str().to_owned(),
            rule_id: None,
            group_id: None,
            source_id: None,
            domain: None,
        });
    }
    if !prepared.resolvers.is_empty() {
        let dns_json = crate::compiler::policy_model_dns_json(&prepared.route_model);
        let requires_default_proxy = prepared.fallback_effective_target() == EffectiveTarget::Proxy
            || prepared
                .route_model
                .rules
                .iter()
                .any(|r| r.target == EffectiveTarget::Proxy);
        let preliminary_possible = prepared.route_model.rules.iter().any(|r| !r.ips.is_empty())
            && prepared.domain_strategy() != DomainStrategy::AsIs;
        let default_is_http =
            !prepared.default_proxy.carries_udp && (requires_default_proxy || preliminary_possible);
        let http_server_slots: BTreeSet<u32> = prepared
            .slots
            .servers()
            .iter()
            .enumerate()
            .filter_map(|(idx, sref)| {
                prepared
                    .servers_by_ref
                    .get(sref)
                    .is_some_and(|m| !m.carries_udp)
                    .then_some(idx as u32)
            })
            .collect();
        let http_group_slots: BTreeSet<u32> = prepared
            .slots
            .groups()
            .iter()
            .enumerate()
            .filter_map(|(idx, gid)| {
                prepared
                    .groups_by_id
                    .get(gid)
                    .is_some_and(|g| {
                        g.members.iter().any(|m| {
                            prepared
                                .servers_by_ref
                                .get(&m.server)
                                .is_some_and(|meta| !meta.carries_udp)
                        })
                    })
                    .then_some(idx as u32)
            })
            .collect();
        let full_targets = crate::compiler::PolicyHttpTargets {
            default_is_http,
            http_server_slots,
            http_group_slots,
        };
        if matches!(
            crate::compiler::validate_policy_dns_compatibility_with_http_targets(
                &dns_json,
                &prepared.route_model,
                &full_targets,
                false,
            ),
            Err(crate::compiler::CompileError::PolicyDnsConflict(_))
        ) {
            let mut attributed = false;
            for (idx, rule) in prepared.route_model.rules.iter().enumerate() {
                if prepared.target_carries_udp(rule.target) {
                    continue;
                }
                let mut single_targets = crate::compiler::PolicyHttpTargets {
                    default_is_http: rule.target == EffectiveTarget::Proxy,
                    http_server_slots: BTreeSet::new(),
                    http_group_slots: BTreeSet::new(),
                };
                match rule.target {
                    EffectiveTarget::Server { slot } => {
                        single_targets.http_server_slots.insert(slot);
                    }
                    EffectiveTarget::Group { slot } => {
                        single_targets.http_group_slots.insert(slot);
                    }
                    _ => {}
                }
                let mut prefix_rules: Vec<EffectiveRuleV2> = prepared.route_model.rules[..idx]
                    .iter()
                    .filter(|r| r.target == EffectiveTarget::Direct)
                    .cloned()
                    .collect();
                prefix_rules.push(rule.clone());
                let slice_model = RouteModelV2 {
                    rules: prefix_rules,
                    ..prepared.route_model.clone()
                };
                if matches!(
                    crate::compiler::validate_policy_dns_compatibility_with_http_targets(
                        &dns_json,
                        &slice_model,
                        &single_targets,
                        false,
                    ),
                    Err(crate::compiler::CompileError::PolicyDnsConflict(_))
                ) {
                    attributed = true;
                    warnings.push(ExplainDiagnostic {
                        code: PolicyErrorCode::PolicyDnsConflict.as_str().to_owned(),
                        rule_id: Some(rule.id.clone()),
                        group_id: match rule.target {
                            EffectiveTarget::Group { slot } => {
                                prepared.slots.groups().get(slot as usize).cloned()
                            }
                            _ => None,
                        },
                        source_id: None,
                        domain: None,
                    });
                }
            }
            if !attributed {
                warnings.push(ExplainDiagnostic {
                    code: PolicyErrorCode::PolicyDnsConflict.as_str().to_owned(),
                    rule_id: None,
                    group_id: None,
                    source_id: None,
                    domain: None,
                });
            }
        }
    }
    for rule in &prepared.route_model.rules {
        match prepared.explain_effective_target_summary(rule.target) {
            ExplainTargetSummary::Unavailable { .. } => warnings.push(ExplainDiagnostic {
                code: PolicyErrorCode::PolicyReferenceMissing.as_str().to_owned(),
                rule_id: Some(rule.id.clone()),
                group_id: None,
                source_id: None,
                domain: None,
            }),
            ExplainTargetSummary::Server { blocked: true, .. } => {
                warnings.push(ExplainDiagnostic {
                    code: PolicyErrorCode::PolicyMemberUnavailable.as_str().to_owned(),
                    rule_id: Some(rule.id.clone()),
                    group_id: None,
                    source_id: None,
                    domain: None,
                })
            }
            ExplainTargetSummary::Group {
                blocked: true,
                group_id,
                member_count,
                ..
            } => warnings.push(ExplainDiagnostic {
                code: if member_count == 0 {
                    PolicyErrorCode::PolicyGroupEmpty.as_str().to_owned()
                } else {
                    PolicyErrorCode::PolicyMemberUnavailable.as_str().to_owned()
                },
                rule_id: Some(rule.id.clone()),
                group_id,
                source_id: None,
                domain: None,
            }),
            _ => {}
        }
    }
    for item in &assets.referenced_lists {
        if matches!(
            item.state,
            SelectorAssetState::Missing | SelectorAssetState::Unread
        ) {
            warnings.push(ExplainDiagnostic {
                code: PolicyErrorCode::PolicyAssetsMissing.as_str().to_owned(),
                rule_id: None,
                group_id: None,
                source_id: None,
                domain: Some(item.selector.clone()),
            });
        }
    }
    for managed in &assets.managed_lists {
        if managed.status == ManagedSourceStatus::Missing {
            warnings.push(ExplainDiagnostic {
                code: PolicyErrorCode::PolicyAssetsMissing.as_str().to_owned(),
                rule_id: None,
                group_id: None,
                source_id: Some(managed.source_id.clone()),
                domain: None,
            });
        }
    }
    if prepared
        .runtime_snapshot
        .as_ref()
        .is_some_and(|s| s.raw.using_previous_config)
    {
        warnings.push(ExplainDiagnostic {
            code: "using_previous_config".to_owned(),
            rule_id: None,
            group_id: None,
            source_id: None,
            domain: None,
        });
    }
    warnings
}

/// Policy-aware `routingOverview` driven by the single effective `RouteModelV2` sequence.
pub fn policy_overview_with_lists(
    request: &PolicyOverviewRequest,
    lists: &ProfileLists,
) -> Result<PolicyOverviewResponse, PolicyExplainError> {
    let prepared = PreparedPolicyExplain::build(
        request.policy_version,
        request.profile.as_deref(),
        request.policy.as_ref(),
        request.routes_v2.as_ref(),
        request.catalog.as_ref(),
        &request.managed_lists,
        request.default_proxy.as_ref(),
        request.server_carries_udp,
        request.system_dns_unavailable,
        request.validation_mode,
        request.runtime_snapshot.as_ref(),
        request.draft_revision.as_deref(),
        request.asset_revision.as_deref(),
        false,
    )?;
    let mut budget = ExplainByteBudget::new(crate::ffi::MAX_RESPONSE_BYTES);
    let lookup = |kind: ListKind, code: &str| lists.lookup(kind, code);
    let mut ordered_rules: Vec<(u32, PolicyRuleOverview)> =
        Vec::with_capacity(prepared.route_model.rules.len());
    for rule in &prepared.route_model.rules {
        let target = prepared.explain_effective_target(rule.target);
        budget.charge_json(&target, 0)?;
        let origin = prepared.origin_view(&rule.origin);
        budget.charge_json(&origin, 0)?;
        let mut matchers = Vec::with_capacity(rule.domains.len() + rule.ips.len());
        for text in &rule.domains {
            let view = policy_matcher_view(text, RuleField::Sites, lists);
            budget.charge_json(&view, u64::from(!matchers.is_empty()))?;
            matchers.push(view);
        }
        for text in &rule.ips {
            let view = policy_matcher_view(text, RuleField::Ips, lists);
            budget.charge_json(&view, u64::from(!matchers.is_empty()))?;
            matchers.push(view);
        }
        let managed_status = match &rule.origin {
            EffectiveRouteOrigin::Managed { .. } => Some(ManagedSourceStatus::Ready),
            _ => None,
        };
        let matcher_count = matchers.len();
        ordered_rules.push((
            rule.origin.index(),
            PolicyRuleOverview {
                id: rule.id.clone(),
                origin,
                target,
                matchers,
                matcher_count,
                managed_status,
            },
        ));
    }
    for source in &prepared.managed_sources {
        if source.destination != ManagedDestination::Dns
            && source.status != ManagedSourceStatus::Ready
            && let Some(index) = source.index
        {
            let target = source
                .target
                .as_ref()
                .map(|t| prepared.explain_policy_target(t))
                .unwrap_or(ExplainTarget::Block);
            let row = PolicyRuleOverview {
                id: format!("managed:{}", source.source_id),
                origin: ExplainRuleOrigin::Managed {
                    source_id: source.source_id.clone(),
                    url: Some(source.url.clone()),
                    index,
                },
                target,
                matchers: Vec::new(),
                matcher_count: 0,
                managed_status: Some(source.status),
            };
            budget.charge_json(&row, u64::from(!ordered_rules.is_empty()))?;
            ordered_rules.push((index, row));
        }
    }
    ordered_rules.sort_by_key(|(index, _)| *index);
    let rules: Vec<PolicyRuleOverview> = ordered_rules.into_iter().map(|(_, r)| r).collect();

    let mut resolvers = Vec::with_capacity(prepared.resolvers.len());
    for resolver in &prepared.resolvers {
        let (route, forced) = resolver_route_v2(&prepared, resolver);
        let mut sites = Vec::new();
        for text in resolver.domains.iter().flatten() {
            let view = policy_matcher_view(text, RuleField::Sites, lists);
            budget.charge_json(&view, u64::from(!sites.is_empty()))?;
            sites.push(view);
        }
        let has_missing_list = resolver
            .lists
            .iter()
            .any(|url| prepared.missing_dns_lists.contains(url));
        let answers = if !sites.is_empty() || has_missing_list {
            ResolverAnswers::Sites
        } else if resolver.domains.is_none() {
            ResolverAnswers::All
        } else {
            ResolverAnswers::None
        };
        let row = PolicyResolverView {
            kind: resolver.kind,
            address: resolver.address.clone(),
            host: resolver.host.clone(),
            route,
            forced,
            answers,
            sites,
            lists: resolver.lists.clone(),
        };
        resolvers.push(row);
    }

    let has_ip_rules = prepared.route_model.rules.iter().any(|r| !r.ips.is_empty());
    let domain_strategy = prepared.domain_strategy();
    let (overlaps, overlaps_complete) = find_overlaps_v2(&prepared, &lookup, &mut budget)?;
    let assets = prepared.collect_assets(lists);
    let warnings = collect_overview_warnings(&prepared, &assets);
    let cache_key = prepared.compute_cache_key(&assets, lists, None);

    let response = PolicyOverviewResponse {
        policy_version: ROUTING_POLICY_VERSION,
        rules,
        fallback: prepared.explain_effective_target(prepared.fallback_effective_target()),
        domain_strategy,
        network_note: has_ip_rules.then_some(domain_strategy),
        dns: PolicyDnsOverview {
            resolvers,
            system: (!prepared.kept_system_names.is_empty()).then(|| SystemView {
                names: prepared.kept_system_names.clone(),
            }),
            system_suppressed: prepared.system_suppressed.clone(),
            system_disabled_by_strict: prepared.system_dns_unavailable
                && !prepared.system_names.is_empty(),
            hosts: prepared
                .hosts
                .iter()
                .map(|(name, address)| HostView {
                    name: name.clone(),
                    address: address.clone(),
                    wildcard: name.starts_with("*."),
                })
                .collect(),
            fake_dns: prepared.route_model.fake_dns,
            preliminary_lookup_possible: has_ip_rules && domain_strategy != DomainStrategy::AsIs,
        },
        overlaps,
        overlaps_complete,
        assets,
        warnings,
        runtime: prepared.runtime_meta(),
        draft_revision: prepared.draft_revision,
        asset_revision: prepared.asset_revision,
        cache_key,
    };
    crate::policy_budget::serialized_json_len_within(
        &response,
        (crate::ffi::MAX_RESPONSE_BYTES - 18) as u64,
        crate::policy_budget::BudgetDimension::FfiResponseBytes,
    )
    .map_err(|_| PolicyExplainError::ResponseTooLarge)?;
    Ok(response)
}

/// Policy-aware `routingOverview` reading geofiles through [`GEODATA`].
pub fn routing_overview_policy(
    request: &PolicyOverviewRequest,
) -> Result<PolicyOverviewResponse, PolicyExplainError> {
    let lists = ProfileLists::open(&GEODATA, &request.files);
    policy_overview_with_lists(request, &lists)
}

/// Policy-aware `routingCheck` driven by the single effective `RouteModelV2` sequence.
pub fn policy_check_with_lists(
    request: &PolicyCheckRequest,
    lists: &ProfileLists,
) -> Result<PolicyCheckResponse, PolicyExplainError> {
    let prepared = PreparedPolicyExplain::build(
        request.policy_version,
        request.profile.as_deref(),
        request.policy.as_ref(),
        request.routes_v2.as_ref(),
        request.catalog.as_ref(),
        &request.managed_lists,
        request.default_proxy.as_ref(),
        request.server_carries_udp,
        request.system_dns_unavailable,
        request.validation_mode,
        request.runtime_snapshot.as_ref(),
        request.draft_revision.as_deref(),
        request.asset_revision.as_deref(),
        true,
    )?;
    let mut budget = ExplainByteBudget::new(crate::ffi::MAX_RESPONSE_BYTES);
    let assets = prepared.collect_assets(lists);
    budget.charge_json(&assets, 0)?;
    let cache_key = prepared.compute_cache_key(&assets, lists, request.routes.as_ref());
    let runtime = prepared.runtime_meta();
    let draft_revision = prepared.draft_revision.clone();
    let asset_revision = prepared.asset_revision.clone();

    let empty = |target, outside_vpn| PolicyCheckResponse {
        policy_version: ROUTING_POLICY_VERSION,
        target,
        outside_vpn,
        decision: None,
        hit: None,
        also_match: Vec::new(),
        unchecked: Vec::new(),
        note: None,
        uncertain: false,
        uncertainty_reasons: Vec::new(),
        dns: None,
        assets: assets.clone(),
        runtime: runtime.clone(),
        draft_revision: draft_revision.clone(),
        asset_revision: asset_revision.clone(),
        cache_key: cache_key.clone(),
    };

    let Some(target) = check_target(&request.target) else {
        return Ok(empty(None, false));
    };
    if let (Target::Address(address), Some(routes)) = (&target, request.routes.as_ref())
        && outside_vpn(*address, routes)
    {
        return Ok(empty(Some(target), true));
    }

    let lookup = |kind: ListKind, code: &str| lists.lookup(kind, code);
    let check = check_target_route_v2(&prepared, &target, &lookup, Some(&mut budget))?;
    let decision_origin = check
        .hit
        .as_ref()
        .map_or(ExplainDecisionOrigin::Fallback, |(h, _)| {
            h.origin.clone().into()
        });
    let decision = prepared.decision_for(check.winning_target, decision_origin);
    let dns = match &target {
        Target::Name(name) => Some(dns_check_v2(&prepared, name, &check, &decision, &lookup)),
        Target::Address(_) => None,
    };
    let uncertain = !check.uncertainty_reasons.is_empty();

    let response = PolicyCheckResponse {
        policy_version: ROUTING_POLICY_VERSION,
        target: Some(target),
        outside_vpn: false,
        decision: Some(decision),
        hit: check.hit.map(|(h, _)| h),
        also_match: check.also_match,
        unchecked: check.unchecked,
        note: check.note,
        uncertain,
        uncertainty_reasons: check.uncertainty_reasons,
        dns,
        assets,
        runtime,
        draft_revision,
        asset_revision,
        cache_key,
    };
    crate::policy_budget::serialized_json_len_within(
        &response,
        (crate::ffi::MAX_RESPONSE_BYTES - 18) as u64,
        crate::policy_budget::BudgetDimension::FfiResponseBytes,
    )
    .map_err(|_| PolicyExplainError::ResponseTooLarge)?;
    Ok(response)
}

/// Policy-aware `routingCheck` reading geofiles through [`GEODATA`].
pub fn routing_check_policy(
    request: &PolicyCheckRequest,
) -> Result<PolicyCheckResponse, PolicyExplainError> {
    let lists = ProfileLists::open(&GEODATA, &request.files);
    policy_check_with_lists(request, &lists)
}
