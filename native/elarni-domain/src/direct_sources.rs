//! `directSources`: whether the config a compile payload builds sends anything Direct, that is to
//! an outbound the core dials from the device itself (`freedom` not dialled through another
//! outbound), and which part of the request that traffic comes from. The Mac's and iPhone's strict
//! kill switch (`includeAllNetworks`) drops such sockets, so the apps warn when this is not empty.
//!
//! The answer is read off the compiled config, whose rules the core's router tries in order and
//! takes the first that matches: once for any connection of each listener, and once for each query
//! the core's own resolvers send. It is advisory: what cannot be told is `possible`, never left out.

use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr};

use serde::Serialize;
use serde_json::{Value, json};

use crate::compiler::{PER_APP_RULE_PREFIX, fallback_rule};
use crate::geodata::ListKind;
use crate::profile::{outbound_dependencies, selector_matches};
use crate::routing_explain::{
    Lookup, ProfileLists, Target, check_target, network_rules_take, site_matches,
};

/// The prefix of Elarni's own outbound tags in a `compileOutbound` config (compile_owned_config).
pub(crate) const OUTBOUND_PREFIX: &str = "elarni-";

/// Where Direct traffic comes from, in the order the response lists them.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) enum Source {
    /// A rule of the request's route model (managed lists are merged into it).
    Rules,
    /// What no rule takes: the route model's fallback, or else the profile's first outbound.
    DefaultRoute,
    /// The queries of one of the core's resolvers.
    Dns,
    /// Per-app routing: a listed app's own target, or the mode's.
    PerApp,
    /// The provider profile's own rules, balancers or first outbound.
    ProfileOwn,
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "lowercase")]
pub(crate) enum Certainty {
    Possible,
    Certain,
}

/// Each source once, the surer certainty kept.
#[derive(Default)]
pub(crate) struct Sources(BTreeMap<Source, Certainty>);

impl Sources {
    pub(crate) fn add(&mut self, source: Source, certainty: Certainty) {
        let kept = self.0.entry(source).or_insert(certainty);
        *kept = (*kept).max(certainty);
    }

    pub(crate) fn json(&self) -> Value {
        json!(
            self.0
                .iter()
                .map(|(id, certainty)| json!({"id": id, "certainty": certainty}))
                .collect::<Vec<_>>()
        )
    }
}

/// The strings of a field the core reads as a string list (infra/conf common.go StringList): a
/// list of them, or one string split at its commas and not trimmed; None for anything else.
fn strings(value: &Value) -> Option<Vec<&str>> {
    match value {
        Value::String(text) => Some(text.split(',').collect()),
        Value::Array(items) => items.iter().map(Value::as_str).collect(),
        _ => None,
    }
}

/// Which of tcp and udp a rule's networks name, read as the core reads them (infra/conf
/// common.go NetworkList: as a string list, each in lower case; any other name is no network
/// a connection has); None when they cannot be read.
fn networks(value: &Value) -> Option<BTreeSet<&'static str>> {
    let names = strings(value)?;
    let named = |network: &&str| names.iter().any(|name| name.eq_ignore_ascii_case(network));
    Some(["tcp", "udp"].into_iter().filter(named).collect())
}

/// Whether a rule field makes no condition: null, or an empty list or map (the core makes a
/// matcher only of a field with items, app/router config.go BuildCondition).
fn absent(value: &Value) -> bool {
    match value {
        Value::Null => true,
        Value::Array(items) => items.is_empty(),
        Value::Object(fields) => fields.is_empty(),
        _ => false,
    }
}

/// Whether site [rule] is read as the core reads it: site_matches trims it, writes it in punycode
/// and drops a dot after "domain:", which the core keeps (geodata rule_parser.go).
fn exact_site(rule: &str) -> bool {
    rule.trim() == rule && rule.is_ascii() && !rule.starts_with("domain:.")
}

/// A rule's port ranges (53, "53", "1-52,54-65535"); None when they cannot be read.
fn ports(value: &Value) -> Option<Vec<(u16, u16)>> {
    let text = match value {
        Value::Number(number) => number.to_string(),
        Value::String(text) => text.clone(),
        _ => return None,
    };
    text.split(',')
        .map(|part| {
            let (low, high) = part.split_once('-').unwrap_or((part, part));
            Some((low.trim().parse().ok()?, high.trim().parse().ok()?))
        })
        .collect()
}

/// A resolver's port; None when it is not set.
fn port(value: &Value) -> Option<u16> {
    value
        .as_u64()
        .and_then(|port| u16::try_from(port).ok())
        .filter(|port| *port != 0)
}

/// Some(true) when one matches, Some(false) when none can, None when that cannot be told.
fn any(results: impl Iterator<Item = Option<bool>>) -> Option<bool> {
    let mut result = Some(false);
    for item in results {
        match item {
            Some(true) => return Some(true),
            None => result = None,
            Some(false) => {}
        }
    }
    result
}

/// One query a resolver of the core sends: its network, destination and port.
#[derive(Clone, Eq, Ord, PartialEq, PartialOrd)]
struct Query {
    network: &'static str,
    host: Target,
    port: u16,
}

/// What the core does to reach a resolver.
enum Asks<'a> {
    /// Its queries enter the router from the inbound tag (None: one no rule names), as surely as
    /// the certainty.
    Routed(Option<&'a str>, Query, Certainty),
    /// It dials from the device by itself: the system resolver or a "+local" scheme.
    Local,
    /// Possibly Direct: a form this does not read, a DNS outbound that dials from the device, or
    /// one query more than are followed (MAX_ASKED).
    Unknown,
}

/// How many different queries of its resolvers one view follows before the rest count as possibly
/// Direct: a provider's profile may bring resolvers and DNS outbounds without end.
const MAX_ASKED: usize = 256;

/// What the resolvers of a view send: each query once, as surely as its surest asker.
#[derive(Default)]
struct Asked<'a> {
    routed: BTreeMap<(Option<&'a str>, Query), Certainty>,
    local: bool,
    unknown: bool,
}

impl<'a> Asked<'a> {
    /// Keeps [asks]; false for a query there is no room for, which leaves the rest unknown.
    fn add(&mut self, asks: Asks<'a>) -> bool {
        match asks {
            Asks::Local => self.local = true,
            Asks::Unknown => self.unknown = true,
            Asks::Routed(inbound, query, certainty) => {
                let key = (inbound, query);
                if self.routed.len() >= MAX_ASKED && !self.routed.contains_key(&key) {
                    self.unknown = true;
                    return false;
                }
                let kept = self.routed.entry(key).or_insert(certainty);
                *kept = (*kept).max(certainty);
            }
        }
        true
    }

    fn list(self) -> Vec<Asks<'a>> {
        let routed = |((inbound, query), certainty)| Asks::Routed(inbound, query, certainty);
        (self.routed.into_iter().map(routed))
            .chain(self.local.then_some(Asks::Local))
            .chain(self.unknown.then_some(Asks::Unknown))
            .collect()
    }
}

/// How the core reaches the resolver at [address] (app/dns nameserver.go NewServer); None for
/// FakeDNS, which sends nothing.
fn resolver<'a>(address: &str, port: Option<u16>, inbound: Option<&'a str>) -> Option<Asks<'a>> {
    if crate::profile::is_system_dns_address(address) {
        return Some(Asks::Local);
    }
    if crate::profile::uses_fake_dns(&json!({"servers": [address]})) {
        return None;
    }
    let routed = |network: &'static str, host: &str, port: u16| match check_target(host) {
        Some(host) => Asks::Routed(
            inbound,
            Query {
                network,
                host,
                port,
            },
            Certainty::Certain,
        ),
        None => Asks::Unknown,
    };
    let address = address.trim();
    let plain = address.trim_start_matches('[').trim_end_matches(']');
    if plain.parse::<std::net::IpAddr>().is_ok() {
        return Some(routed("udp", plain, port.unwrap_or(53)));
    }
    let Ok(url) = url::Url::parse(address) else {
        // A name: classic DNS over UDP.
        return Some(routed("udp", address, port.unwrap_or(53)));
    };
    let host = url.host_str().unwrap_or("");
    Some(match url.scheme().to_ascii_lowercase().as_str() {
        "https" => routed("tcp", host, url.port().unwrap_or(443)),
        "h2c" => routed("tcp", host, url.port().unwrap_or(80)),
        "tcp" => routed("tcp", host, url.port().unwrap_or(53)),
        _ => Asks::Unknown,
    })
}

/// Where the resolver at [address] answers plain DNS that a DNS outbound sends on to it (app/dns
/// nameserver.go plainEndpoint): an IP address on the network the query came by, or the IP host
/// of a tcp:// URL over TCP, on port 53 when the URL's is 0; nowhere for any other.
fn plain(address: &str, port: Option<u16>) -> Vec<Query> {
    let Some(Asks::Routed(_, query, _)) = resolver(address, port, None) else {
        return Vec::new();
    };
    let tcp = Query {
        network: "tcp",
        port: if query.port == 0 { 53 } else { query.port },
        ..query.clone()
    };
    let scheme = address.trim().get(..6).unwrap_or("");
    match (&query.host, query.network) {
        (Target::Address(_), "udp") => vec![query, tcp],
        (Target::Address(_), _) if scheme.eq_ignore_ascii_case("tcp://") => vec![tcp],
        _ => Vec::new(),
    }
}

/// A routing rule with its keys in lower case, as Xray reads them.
struct Rule<'a>(BTreeMap<String, &'a Value>);

impl<'a> Rule<'a> {
    /// Its fields that make conditions or targets.
    fn new(rule: &'a Value) -> Self {
        let mut fields: BTreeMap<String, &Value> = rule
            .as_object()
            .into_iter()
            .flatten()
            .map(|(key, value)| (key.chars().flat_map(char::to_lowercase).collect(), value))
            .collect();
        // "domains" stands in for "domain" when it is not null (infra/conf router.go).
        if fields.get("domains").is_some_and(|list| !list.is_null()) {
            fields.remove("domain");
        }
        fields.retain(|_, value| !absent(value));
        Self(fields)
    }

    /// Its conditions, alike for two rules that take the same.
    fn conditions(&self) -> String {
        let target = ["type", "outboundtag", "balancertag", "ruletag"];
        let conditions: BTreeMap<_, _> = (self.0.iter())
            .filter(|(key, _)| !target.contains(&key.as_str()))
            .collect();
        json!(conditions).to_string()
    }

    fn text(&self, key: &str) -> Option<&'a str> {
        self.0
            .get(key)
            .and_then(|value| value.as_str())
            .filter(|text| !text.is_empty())
    }

    fn fallback(&self) -> bool {
        self.0.get("fallback").is_some_and(|value| **value == true)
    }

    /// Whether its listeners let it take what enters from [inbound] (an empty tag is none a rule
    /// names, app/router condition.go InboundTagMatcher); None when they cannot be read.
    fn from(&self, inbound: Option<&str>) -> Option<bool> {
        let Some(tags) = self.0.get("inboundtag") else {
            return Some(true);
        };
        let tags = strings(tags)?;
        Some(inbound.is_some_and(|inbound| !inbound.is_empty() && tags.contains(&inbound)))
    }

    /// Whether it takes every connection of an inbound it is for; None when a field cannot be
    /// read.
    fn whole(&self) -> Option<bool> {
        any(self.0.iter().map(|(key, value)| match key.as_str() {
            "type" | "outboundtag" | "balancertag" | "ruletag" | "fallback" | "inboundtag" => {
                Some(false)
            }
            "network" => networks(value).map(|set| set.len() < 2),
            "port" => ports(value).map(|_| true),
            "ip" | "domain" | "domains" | "protocol" | "process" => strings(value).map(|_| true),
            "attrs" => value.is_object().then_some(true),
            _ => None,
        }))
        .map(|partial| !partial)
    }

    /// Certain when it surely takes something: each of its network and site lists names a
    /// network, a site or a list that was read; else possible.
    fn sure(&self, entries: Lookup) -> Certainty {
        let anywhere = IpAddr::V4(Ipv4Addr::UNSPECIFIED);
        let read = |key: &str, item: &str| match key {
            "ip" => network_rules_take(&[item.to_owned()], anywhere, entries).is_some(),
            _ => exact_site(item) && site_matches(item, "", entries).is_some(),
        };
        let sure = (self.0.iter())
            .filter(|(key, _)| matches!(key.as_str(), "ip" | "domain" | "domains"))
            .all(|(key, value)| {
                strings(value).is_some_and(|items| items.iter().any(|item| read(key, item)))
            });
        [Certainty::Possible, Certainty::Certain][usize::from(sure)]
    }

    /// Whether it takes [query] entering from [inbound]; None when that cannot be told.
    fn takes(
        &self,
        inbound: Option<&str>,
        query: &Query,
        as_is: bool,
        entries: Lookup,
    ) -> Option<bool> {
        let mut result = self.from(inbound);
        if result == Some(false) {
            return result;
        }
        for (key, value) in &self.0 {
            let takes = match key.as_str() {
                "type" | "outboundtag" | "balancertag" | "ruletag" | "fallback" | "inboundtag" => {
                    Some(true)
                }
                "network" => networks(value).map(|set| set.contains(query.network)),
                "port" => ports(value).map(|ranges| {
                    ranges
                        .iter()
                        .any(|(low, high)| (*low..=*high).contains(&query.port))
                }),
                "ip" => match &query.host {
                    Target::Address(address) => strings(value)
                        .map(|rules| rules.into_iter().map(str::to_owned).collect::<Vec<_>>())
                        .and_then(|rules| network_rules_take(&rules, *address, entries)),
                    // A name meets network rules only by its looked-up addresses.
                    Target::Name(_) if as_is => Some(false),
                    Target::Name(_) => None,
                },
                "domain" | "domains" => match &query.host {
                    Target::Name(name) => strings(value).and_then(|rules| {
                        any(rules.into_iter().map(|rule| {
                            exact_site(rule)
                                .then(|| site_matches(rule, name, entries))
                                .flatten()
                        }))
                    }),
                    Target::Address(_) => Some(false),
                },
                // The core's own queries carry no sniffed protocol, attributes or process
                // (app/router condition.go: each matcher refuses what it lacks).
                "protocol" | "attrs" | "process" => Some(false),
                _ => None,
            };
            match takes {
                Some(false) => return Some(false),
                None => result = None,
                Some(true) => {}
            }
        }
        result
    }
}

/// How many (inbound, certainty) states one walk of the rules follows before it gives up with
/// `possible`: a provider's profile may chain loopbacks through balancers without end.
const MAX_WALK: usize = 64;

/// Where a rule sends what it takes.
#[derive(Clone, Copy)]
enum Lead<'a> {
    /// To this Direct outbound.
    Direct(&'a str),
    /// Back into the router from this inbound tag (a loopback outbound).
    Reenter(&'a str),
}

/// The inbound tag a loopback outbound re-enters the router with: none is the empty tag
/// (infra/conf loopback.go); None when it cannot be read.
fn reentry(outbound: &Value) -> Option<&str> {
    match &outbound["settings"]["inboundTag"] {
        Value::Null => Some(""),
        tag => tag.as_str(),
    }
}

/// Where each freedom and loopback outbound leads: a loopback back into the router from its tag
/// (Some), a freedom where its socket dialer (sockopt's dialerProxy) leads, or from the device
/// (None) without one. And the freedoms that may also go Direct through another of their
/// dialers, which serve TLS or a split transport whose settings this does not read.
type Ends<'a> = (BTreeMap<&'a str, Option<&'a str>>, BTreeSet<&'a str>);

/// The [Ends] of [outbounds]: each is settled once however the dialers chain; a loop of dialers
/// leads nowhere.
fn ends<'a>(outbounds: &BTreeMap<&'a str, &'a Value>) -> Ends<'a> {
    // Each dialer's freedoms, and whether it is their socket dialer.
    let mut dialled: BTreeMap<&str, Vec<(&str, bool)>> = BTreeMap::new();
    let mut ready = Vec::new();
    for (tag, outbound) in outbounds {
        match outbound["protocol"].as_str() {
            Some("loopback") => ready.extend(reentry(outbound).map(|next| (*tag, Some(next)))),
            Some("freedom") => {
                let socket = outbound
                    .pointer("/streamSettings/sockopt/dialerProxy")
                    .and_then(Value::as_str)
                    .filter(|dialer| !dialer.is_empty());
                for dialer in outbound_dependencies(outbound) {
                    let through = (*tag, Some(dialer) == socket);
                    dialled.entry(dialer).or_default().push(through);
                }
                if socket.is_none() {
                    ready.push((*tag, None));
                }
            }
            _ => {}
        }
    }
    let mut ends = BTreeMap::new();
    while let Some((tag, end)) = ready.pop() {
        if ends.contains_key(tag) {
            continue;
        }
        ends.insert(tag, end);
        for &(through, socket) in dialled.get(tag).into_iter().flatten() {
            if socket {
                ready.push((through, end));
            }
        }
    }
    // What reaches a settled one through another dialer at least once may go Direct.
    let mut mixed = BTreeSet::new();
    let mut ready: Vec<(&str, bool)> = ends.keys().map(|tag| (*tag, false)).collect();
    while let Some((tag, is_mixed)) = ready.pop() {
        for &(through, socket) in dialled.get(tag).into_iter().flatten() {
            if (is_mixed || !socket) && mixed.insert(through) {
                ready.push((through, true));
            }
        }
    }
    (ends, mixed)
}

/// The outbounds [rule] may pick: its outbound, or its balancer's members and fallback, which
/// [members] keeps for the next rule of that balancer.
fn picks<'a>(
    rule: &Rule<'a>,
    balancers: &'a Value,
    outbounds: &BTreeMap<&'a str, &'a Value>,
    (first, watched): (Option<&'a str>, bool),
    members: &mut BTreeMap<&'a str, Vec<&'a str>>,
) -> Vec<&'a str> {
    if let Some(tag) = rule.text("outboundtag") {
        return outbounds
            .get_key_value(tag)
            .map(|(tag, _)| *tag)
            .into_iter()
            .collect();
    }
    let Some(tag) = rule.text("balancertag") else {
        return Vec::new();
    };
    members
        .entry(tag)
        .or_insert_with(|| {
            let Some(balancer) = balancers
                .as_array()
                .into_iter()
                .flatten()
                .find(|balancer| balancer["tag"] == tag)
            else {
                return Vec::new();
            };
            let selectors = strings(&balancer["selector"]).unwrap_or_default();
            let fallback = balancer["fallbackTag"].as_str();
            let mut picks: Vec<&str> = outbounds
                .keys()
                .copied()
                .filter(|tag| {
                    fallback == Some(*tag)
                        || selectors
                            .iter()
                            .any(|selector| selector_matches(tag, selector))
                })
                .collect();
            // Without a fallback, a balancer that picks nothing leaves it to the first outbound
            // (app/router balancing.go, app/dispatcher default.go): one that selects none, one
            // that picks by observations, which there may not be (strategy_leastping.go,
            // strategy_leastload.go), or any one under an observatory ([watched]), which may find
            // every selected outbound dead (strategy_random.go, balancing.go).
            let strategy = balancer["strategy"]["type"].as_str().unwrap_or("");
            let observed = watched
                || ["leastPing", "leastLoad"]
                    .iter()
                    .any(|observed| strategy.eq_ignore_ascii_case(observed));
            if fallback.is_none_or(str::is_empty) && (picks.is_empty() || observed) {
                picks.extend(first.filter(|first| !picks.contains(first)));
            }
            picks
        })
        .clone()
}

/// Where a rule that may pick [picks] sends what it takes, each with whether it surely goes there,
/// by where the outbounds lead ([ends]).
fn leads<'a>(picks: &[&'a str], (ends, mixed): &Ends<'a>) -> Vec<(Lead<'a>, Certainty)> {
    let sure = |all: bool| [Certainty::Possible, Certainty::Certain][usize::from(all)];
    let all_direct = picks.iter().all(|tag| ends.get(tag) == Some(&None));
    let mut leads = Vec::new();
    for &tag in picks {
        match ends.get(tag) {
            Some(None) => leads.push((Lead::Direct(tag), sure(all_direct))),
            Some(Some(next)) => leads.push((Lead::Reenter(next), sure(picks.len() == 1))),
            None => {}
        }
        if mixed.contains(tag) {
            leads.push((Lead::Direct(tag), Certainty::Possible));
        }
    }
    leads
}

/// One routing of a config: its main one, or a failover rule set's.
struct View<'a> {
    outbounds: BTreeMap<&'a str, &'a Value>,
    rules: Vec<Rule<'a>>,
    /// Where each of `rules` sends what it takes, each with whether it surely goes there.
    leads: Vec<Vec<(Lead<'a>, Certainty)>>,
    /// Whether each of `rules` surely takes something (Rule::sure).
    sure: Vec<Certainty>,
    as_is: bool,
    /// Where the freedom and loopback outbounds lead.
    ends: Ends<'a>,
    dns: &'a Value,
    /// A rule set's own settings of DNS outbounds, by tag (rule_sets.rs dnsOutbounds).
    dns_outbounds: &'a Value,
    /// What a walk of connections could find, all possible once it is cut short.
    beyond: BTreeSet<Source>,
    /// Elarni's own Direct outbound, which route model and per-app rules name.
    own_direct: String,
    /// Where Elarni's proxy outbound re-enters a profile's own rules (compile_tunnel).
    provider_entry: Option<&'a str>,
    profile: bool,
    entries: Lookup<'a>,
}

impl<'a> View<'a> {
    fn new(
        config: &'a Value,
        scope: &'a Value,
        default: Option<&'a Value>,
        (prefix, profile): (&str, bool),
        entries: Lookup<'a>,
    ) -> Self {
        let (routing, dns) = (&scope["routing"], &scope["dns"]);
        let outbounds: BTreeMap<&str, &Value> = config["outbounds"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|outbound| Some((outbound["tag"].as_str()?, outbound)))
            .collect();
        let provider_entry = outbounds
            .get(format!("{prefix}proxy").as_str())
            .filter(|outbound| profile && outbound["protocol"] == "loopback")
            .and_then(|outbound| outbound["settings"]["inboundTag"].as_str());
        // The first rule that matches wins (app/router router.go): one with an earlier rule's
        // conditions is never reached, unless that is a process rule, which may be skipped
        // (own_proxy.go guard).
        let mut taken = BTreeSet::new();
        let rules: Vec<Rule> = routing["rules"]
            .as_array()
            .into_iter()
            .flatten()
            .chain(default)
            .map(Rule::new)
            .filter(|rule| {
                let conditions = rule.conditions();
                if taken.contains(&conditions) {
                    return false;
                }
                if !rule.0.contains_key("process") {
                    taken.insert(conditions);
                }
                true
            })
            .collect();
        // Read once: a walk meets the same rule and the same dialers many times.
        let ends = ends(&outbounds);
        let first = config["outbounds"][0]["tag"].as_str();
        let watched = !config["observatory"].is_null() || !config["burstObservatory"].is_null();
        let mut members = BTreeMap::new();
        let leads = rules
            .iter()
            .map(|rule| {
                let (balancers, failing) = (&routing["balancers"], (first, watched));
                let picks = picks(rule, balancers, &outbounds, failing, &mut members);
                leads(&picks, &ends)
            })
            .collect();
        let sure = rules.iter().map(|rule| rule.sure(entries)).collect();
        let mut view = Self {
            rules,
            leads,
            sure,
            as_is: routing["domainStrategy"]
                .as_str()
                .is_none_or(|strategy| strategy.eq_ignore_ascii_case("AsIs")),
            outbounds,
            ends,
            dns,
            dns_outbounds: &scope["dnsOutbounds"],
            beyond: BTreeSet::from([[Source::Rules, Source::ProfileOwn][usize::from(profile)]]),
            own_direct: format!("{prefix}direct"),
            provider_entry,
            profile,
            entries,
        };
        for (rule, leads) in view.rules.iter().zip(&view.leads) {
            for &(lead, _) in leads {
                if let Lead::Direct(tag) = lead {
                    let source = view.source(rule, tag).unwrap_or(Source::Rules);
                    view.beyond.insert(source);
                    if source == Source::ProfileOwn && rule.fallback() {
                        view.beyond.insert(Source::DefaultRoute);
                    }
                }
            }
        }
        view
    }

    /// The part of the request [rule], sending to the Direct outbound [tag], comes from; None for
    /// a rule the compiler does not write in a form this knows.
    fn source(&self, rule: &Rule, tag: &str) -> Option<Source> {
        if tag != self.own_direct {
            return self.profile.then_some(Source::ProfileOwn);
        }
        if rule
            .text("ruletag")
            .is_some_and(|tag| tag.starts_with(PER_APP_RULE_PREFIX))
        {
            return Some(Source::PerApp);
        }
        if rule.fallback() {
            return Some(Source::DefaultRoute);
        }
        // compile_routes: one site or network list, with the listeners of a profile's overlay.
        rule.0
            .keys()
            .all(|key| {
                matches!(
                    key.as_str(),
                    "type" | "outboundtag" | "inboundtag" | "domain" | "ip"
                )
            })
            .then_some(Source::Rules)
    }

    /// Any connection entering from [inbound], reached as surely as [reach].
    fn connections(
        &self,
        inbound: &'a str,
        reach: Certainty,
        found: &mut Sources,
        seen: &mut BTreeSet<(&'a str, Certainty)>,
    ) {
        if seen.contains(&(inbound, reach)) {
            return;
        }
        if seen.len() >= MAX_WALK {
            for source in &self.beyond {
                found.add(*source, Certainty::Possible);
            }
            return;
        }
        seen.insert((inbound, reach));
        // How surely what enters gets past the rules so far.
        let mut past = reach;
        for ((rule, leads), sure) in self.rules.iter().zip(&self.leads).zip(&self.sure) {
            let from = rule.from(Some(inbound));
            if from == Some(false) {
                continue;
            }
            // A rule whose listeners cannot be read may or may not be for this one.
            let reach = [Certainty::Possible, past][usize::from(from.is_some())];
            let reach = reach.min(*sure);
            for &(lead, certainty) in leads {
                let certainty = reach.min(certainty);
                match lead {
                    Lead::Direct(tag) => match self.source(rule, tag) {
                        Some(source) => {
                            found.add(source, certainty);
                            // A profile's first outbound takes what no rule of the route model
                            // took, unless the route model sent it to the server.
                            if source == Source::ProfileOwn
                                && rule.fallback()
                                && Some(inbound) != self.provider_entry
                            {
                                found.add(Source::DefaultRoute, certainty);
                            }
                        }
                        None => found.add(Source::Rules, Certainty::Possible),
                    },
                    Lead::Reenter(next) => self.connections(next, certainty, found, seen),
                }
            }
            // One that may take all of it leaves what follows possible.
            match (from, rule.whole()) {
                (Some(true), Some(true)) => return,
                (_, Some(false)) => {}
                _ => past = Certainty::Possible,
            }
        }
    }

    /// One resolver query entering from [inbound], reached as surely as [reach].
    fn query(
        &self,
        inbound: Option<&'a str>,
        query: &Query,
        reach: Certainty,
        found: &mut Sources,
        seen: &mut BTreeSet<(Option<&'a str>, Certainty)>,
    ) {
        // The same inbound reached as surely adds nothing new.
        if seen.contains(&(inbound, reach)) {
            return;
        }
        if seen.len() >= MAX_WALK {
            return found.add(Source::Dns, Certainty::Possible);
        }
        seen.insert((inbound, reach));
        // Whether an earlier rule that may take the query sends it somewhere other than Direct:
        // what a later rule does is then unsure too.
        let mut diverted = false;
        for (rule, leads) in self.rules.iter().zip(&self.leads) {
            let takes = rule.takes(inbound, query, self.as_is, self.entries);
            if takes == Some(false) {
                continue;
            }
            let surely_direct = !leads.is_empty()
                && leads.iter().all(|(lead, certainty)| {
                    matches!(lead, Lead::Direct(_)) && *certainty == Certainty::Certain
                });
            let reach = match takes {
                Some(_) if !diverted => reach,
                _ => Certainty::Possible,
            };
            for &(lead, certainty) in leads {
                match lead {
                    Lead::Direct(_) => found.add(Source::Dns, reach.min(certainty)),
                    Lead::Reenter(next) => {
                        self.query(Some(next), query, reach.min(certainty), found, seen)
                    }
                }
            }
            if takes == Some(true) {
                return;
            }
            diverted |= !surely_direct;
        }
    }

    /// What the core's resolvers send, each query once: every server's own, and what a DNS
    /// outbound sends on by its dialer (compiler.rs dns_forward_settings, proxy/dns dns.go).
    fn asked(&self) -> Vec<Asks<'a>> {
        let tag = self.dns["tag"].as_str().filter(|tag| !tag.is_empty());
        let mut asked = Asked::default();
        // Where a DNS outbound sends a query for a resolver's own names (app/dns dns.go ServerFor,
        // proxy/dns dns.go scopedFor). Which resolver has names is not read: one written with
        // fields may, under a key in any case.
        let mut named = BTreeSet::new();
        for server in self.dns["servers"].as_array().into_iter().flatten() {
            let Some(address) = server.as_str().or_else(|| server["address"].as_str()) else {
                asked.add(Asks::Unknown);
                continue;
            };
            let port = port(&server["port"]);
            let own = server["tag"].as_str().filter(|tag| !tag.is_empty());
            if let Some(asks) = resolver(address, port, own.or(tag))
                && !asked.add(asks)
            {
                return asked.list();
            }
            if server.is_object() {
                named.extend(plain(address, port));
            }
        }
        for (tag, outbound) in &self.outbounds {
            if outbound["protocol"] != "dns" {
                continue;
            }
            // What it sends on leaves by its socket dialer, as a freedom's connections do (ends).
            let dialer = outbound
                .pointer("/streamSettings/sockopt/dialerProxy")
                .and_then(Value::as_str)
                .filter(|dialer| !dialer.is_empty());
            let end = match dialer {
                Some(dialer) => self.ends.0.get(dialer).copied(),
                None => Some(None),
            };
            // From the device, or through a freedom that may dial from it: possibly, as it may
            // answer every query itself.
            if end == Some(None) || dialer.is_some_and(|dialer| self.ends.1.contains(dialer)) {
                asked.add(Asks::Unknown);
            }
            let Some(Some(entry)) = end else {
                continue;
            };
            // A query for a resolver's own names: possibly, as a query of that kind is.
            for query in &named {
                if !asked.add(Asks::Routed(
                    Some(entry),
                    query.clone(),
                    Certainty::Possible,
                )) {
                    return asked.list();
                }
            }
            // A rule set has its own settings for it (rule_sets.rs dnsOutbounds).
            let own = self.dns_outbounds.get(*tag);
            let settings = own.unwrap_or(&outbound["settings"]);
            let address = settings["address"].as_str().unwrap_or("");
            let Some(Asks::Routed(_, udp, _)) =
                resolver(address, port(&settings["port"]), Some(entry))
            else {
                asked.add(Asks::Unknown);
                continue;
            };
            // Without a network each query keeps its own.
            let network = settings["network"].as_str().unwrap_or("");
            let tcp = Query {
                network: "tcp",
                ..udp.clone()
            };
            let sent = [(tcp, network != "udp"), (udp, network != "tcp")];
            for (query, _) in sent.into_iter().filter(|(_, sent)| *sent) {
                if !asked.add(Asks::Routed(Some(entry), query, Certainty::Certain)) {
                    return asked.list();
                }
            }
        }
        asked.list()
    }
}

/// The views of [config]: its routing, sure, and each failover rule set's (rule_sets.rs), which
/// apply only once the core moves to that set's server.
fn views<'a>(
    config: &'a Value,
    default: Option<&'a Value>,
    owner: (&str, bool),
    entries: Lookup<'a>,
) -> Vec<(View<'a>, Certainty)> {
    let sets = config
        .pointer(&format!("/{}/sets", crate::rule_sets::RULE_SETS_KEY))
        .and_then(Value::as_array);
    std::iter::once((config, Certainty::Certain))
        .chain(
            sets.into_iter()
                .flatten()
                .map(|set| (set, Certainty::Possible)),
        )
        .map(|(scope, reach)| (View::new(config, scope, default, owner, entries), reach))
        .collect()
}

/// The sources of Direct traffic in [config], compiled with Elarni's tags under [prefix], from a
/// provider profile when [profile]; network lists are read from [lists].
pub(crate) fn direct_sources(
    config: &Value,
    prefix: &str,
    profile: bool,
    lists: &ProfileLists,
) -> Value {
    let lookup = |kind: ListKind, code: &str| lists.lookup(kind, code);
    // Xray's own default for what no rule takes: the first outbound.
    let default = config["outbounds"][0]["tag"].as_str().map(fallback_rule);
    let mut found = Sources::default();
    for (view, reach) in views(config, default.as_ref(), (prefix, profile), &lookup) {
        let mut seen = BTreeSet::new();
        for inbound in config["inbounds"].as_array().into_iter().flatten() {
            if let Some(tag) = inbound["tag"].as_str() {
                view.connections(tag, reach, &mut found, &mut seen);
            }
        }
        for asks in view.asked() {
            match asks {
                Asks::Routed(inbound, query, surely) => {
                    let reach = reach.min(surely);
                    view.query(inbound, &query, reach, &mut found, &mut BTreeSet::new())
                }
                Asks::Local => found.add(Source::Dns, reach),
                Asks::Unknown => found.add(Source::Dns, Certainty::Possible),
            }
        }
    }
    found.json()
}

/// Every rule of [config] and its rule sets that may send to a Direct outbound, with the source it
/// counts as: none may be None.
#[cfg(test)]
pub(crate) fn classified(
    config: &Value,
    prefix: &str,
    profile: bool,
) -> Vec<(Value, Option<Source>)> {
    let unread = |_: ListKind, _: &str| None::<std::sync::Arc<crate::geodata::GeoEntries>>;
    let mut classified = Vec::new();
    for (view, _) in views(config, None, (prefix, profile), &unread) {
        for (rule, leads) in view.rules.iter().zip(&view.leads) {
            for &(lead, _) in leads {
                if let Lead::Direct(tag) = lead {
                    let text = json!(rule.0);
                    classified.push((text, view.source(rule, tag)));
                }
            }
        }
    }
    classified
}

/// How many resolver queries each view of [config] follows.
#[cfg(test)]
pub(crate) fn asked(config: &Value, prefix: &str, profile: bool) -> Vec<usize> {
    let unread = |_: ListKind, _: &str| None::<std::sync::Arc<crate::geodata::GeoEntries>>;
    let default = config["outbounds"][0]["tag"].as_str().map(fallback_rule);
    views(config, default.as_ref(), (prefix, profile), &unread)
        .iter()
        .map(|(view, _)| view.asked().len())
        .collect()
}
