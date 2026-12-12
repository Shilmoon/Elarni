//! `directSources`: whether the config a compile payload builds sends anything Direct, that is to
//! an outbound the core dials from the device itself (`freedom` not dialled through another
//! outbound), and which part of the request that traffic comes from. The Mac's and iPhone's strict
//! kill switch (`includeAllNetworks`) drops such sockets, so the apps warn when this is not empty.
//!
//! The answer is read off the compiled config, whose rules the core's router tries in order and
//! takes the first that matches: once for any connection of each listener, and once for each query
//! the core's own resolvers send. It is advisory: what cannot be told is `possible`, never left out.

use std::collections::{BTreeMap, BTreeSet};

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

/// The strings of a field that holds one or a list of them; None for anything else.
fn strings(value: &Value) -> Option<Vec<&str>> {
    match value {
        Value::String(text) => Some(vec![text.as_str()]),
        Value::Array(items) => items.iter().map(Value::as_str).collect(),
        _ => None,
    }
}

/// A rule's networks ("tcp,udp", or a list); None when one is not tcp or udp.
fn networks(value: &Value) -> Option<BTreeSet<String>> {
    strings(value)?
        .iter()
        .flat_map(|item| item.split(','))
        .map(|network| {
            let network = network.trim().to_ascii_lowercase();
            matches!(network.as_str(), "tcp" | "udp").then_some(network)
        })
        .collect()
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
struct Query {
    network: &'static str,
    host: Target,
    port: u16,
}

/// What the core does to reach a resolver.
enum Asks<'a> {
    /// Its queries enter the router from the inbound tag (None: one no rule names).
    Routed(Option<&'a str>, Query),
    /// It dials from the device by itself: the system resolver or a "+local" scheme.
    Local,
    /// A form this does not read: possibly Direct.
    Unknown,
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

/// A routing rule with its keys in lower case, as Xray reads them.
struct Rule<'a>(BTreeMap<String, &'a Value>);

impl<'a> Rule<'a> {
    fn new(rule: &'a Value) -> Self {
        Self(
            rule.as_object()
                .into_iter()
                .flatten()
                .map(|(key, value)| (key.chars().flat_map(char::to_lowercase).collect(), value))
                .collect(),
        )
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

    /// Whether it may take what enters from [inbound].
    fn from(&self, inbound: Option<&str>) -> bool {
        self.0.get("inboundtag").is_none_or(|tags| {
            inbound.is_some_and(|inbound| strings(tags).is_some_and(|tags| tags.contains(&inbound)))
        })
    }

    /// Whether it takes every connection of an inbound it is for.
    fn whole(&self) -> bool {
        self.0.iter().all(|(key, value)| match key.as_str() {
            "type" | "outboundtag" | "balancertag" | "ruletag" | "fallback" | "inboundtag" => true,
            "network" => networks(value).is_some_and(|set| set.len() == 2),
            _ => false,
        })
    }

    /// Whether it takes [query] entering from [inbound]; None when that cannot be told.
    fn takes(
        &self,
        inbound: Option<&str>,
        query: &Query,
        as_is: bool,
        entries: Lookup,
    ) -> Option<bool> {
        if !self.from(inbound) {
            return Some(false);
        }
        let mut result = Some(true);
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
                        any(rules
                            .into_iter()
                            .map(|rule| site_matches(rule, name, entries)))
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

/// The outbounds that dial from the device: freedom, through nothing but such freedom. Found from
/// those without a dialer up, so each is read once however the dialers chain, and a loop of
/// dialers is not Direct.
fn direct_outbounds<'a>(outbounds: &BTreeMap<&'a str, &'a Value>) -> BTreeSet<&'a str> {
    let mut pending: BTreeMap<&str, usize> = BTreeMap::new();
    let mut dialled: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
    let mut ready = Vec::new();
    for (tag, outbound) in outbounds {
        if outbound["protocol"] != "freedom" {
            continue;
        }
        let dialers = outbound_dependencies(outbound);
        if dialers.is_empty() {
            ready.push(*tag);
            continue;
        }
        pending.insert(*tag, dialers.len());
        for dialer in dialers {
            dialled.entry(dialer).or_default().push(*tag);
        }
    }
    let mut direct = BTreeSet::new();
    while let Some(tag) = ready.pop() {
        direct.insert(tag);
        for through in dialled.remove(tag).unwrap_or_default() {
            if let Some(left) = pending.get_mut(through) {
                *left -= 1;
                if *left == 0 {
                    ready.push(through);
                }
            }
        }
    }
    direct
}

/// The outbounds [rule] may pick: its outbound, or its balancer's members and fallback, which
/// [members] keeps for the next rule of that balancer.
fn picks<'a>(
    rule: &Rule<'a>,
    balancers: &'a Value,
    outbounds: &BTreeMap<&'a str, &'a Value>,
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
            outbounds
                .keys()
                .copied()
                .filter(|tag| {
                    fallback == Some(*tag)
                        || selectors
                            .iter()
                            .any(|selector| selector_matches(tag, selector))
                })
                .collect()
        })
        .clone()
}

/// Where a rule that may pick [picks] sends what it takes, each with whether it surely goes there.
fn leads<'a>(
    picks: &[&'a str],
    outbounds: &BTreeMap<&'a str, &'a Value>,
    direct: &BTreeSet<&'a str>,
) -> Vec<(Lead<'a>, Certainty)> {
    let sure = |all: bool| [Certainty::Possible, Certainty::Certain][usize::from(all)];
    let all_direct = picks.iter().all(|tag| direct.contains(tag));
    picks
        .iter()
        .filter_map(|&tag| {
            if direct.contains(tag) {
                Some((Lead::Direct(tag), sure(all_direct)))
            } else if outbounds[tag]["protocol"] == "loopback" {
                let next = outbounds[tag]["settings"]["inboundTag"].as_str()?;
                Some((Lead::Reenter(next), sure(picks.len() == 1)))
            } else {
                None
            }
        })
        .collect()
}

/// One routing of a config: its main one, or a failover rule set's.
struct View<'a> {
    outbounds: BTreeMap<&'a str, &'a Value>,
    rules: Vec<Rule<'a>>,
    /// Where each of `rules` sends what it takes, each with whether it surely goes there.
    leads: Vec<Vec<(Lead<'a>, Certainty)>>,
    as_is: bool,
    dns: &'a Value,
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
        routing: &'a Value,
        dns: &'a Value,
        default: Option<&'a Value>,
        (prefix, profile): (&str, bool),
        entries: Lookup<'a>,
    ) -> Self {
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
        let rules: Vec<Rule> = routing["rules"]
            .as_array()
            .into_iter()
            .flatten()
            .chain(default)
            .map(Rule::new)
            .collect();
        // Read once: a walk meets the same rule and the same dialers many times.
        let direct = direct_outbounds(&outbounds);
        let mut members = BTreeMap::new();
        let leads = rules
            .iter()
            .map(|rule| {
                let picks = picks(rule, &routing["balancers"], &outbounds, &mut members);
                leads(&picks, &outbounds, &direct)
            })
            .collect();
        Self {
            rules,
            leads,
            as_is: routing["domainStrategy"]
                .as_str()
                .is_none_or(|strategy| strategy.eq_ignore_ascii_case("AsIs")),
            outbounds,
            dns,
            own_direct: format!("{prefix}direct"),
            provider_entry,
            profile,
            entries,
        }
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
            let source = [Source::Rules, Source::ProfileOwn][usize::from(self.profile)];
            return found.add(source, Certainty::Possible);
        }
        seen.insert((inbound, reach));
        for (rule, leads) in self.rules.iter().zip(&self.leads) {
            if !rule.from(Some(inbound)) {
                continue;
            }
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
            if rule.whole() {
                return;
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

    /// What the core's resolvers send: each server's queries, and the queries the DNS outbound
    /// forwards through a loopback into the router (compiler.rs dns_forward_settings).
    fn asked(&self) -> Vec<Asks<'a>> {
        let tag = self.dns["tag"].as_str().filter(|tag| !tag.is_empty());
        let mut asked = Vec::new();
        for server in self.dns["servers"].as_array().into_iter().flatten() {
            let Some(address) = server.as_str().or_else(|| server["address"].as_str()) else {
                asked.push(Asks::Unknown);
                continue;
            };
            let own = server["tag"].as_str().filter(|tag| !tag.is_empty());
            asked.extend(resolver(address, port(&server["port"]), own.or(tag)));
        }
        for outbound in self.outbounds.values() {
            let Some(entry) = outbound
                .pointer("/streamSettings/sockopt/dialerProxy")
                .and_then(Value::as_str)
                .and_then(|dialer| self.outbounds.get(dialer))
                .filter(|dialer| outbound["protocol"] == "dns" && dialer["protocol"] == "loopback")
                .and_then(|dialer| dialer["settings"]["inboundTag"].as_str())
            else {
                continue;
            };
            let settings = &outbound["settings"];
            let address = settings["address"].as_str().unwrap_or("");
            let Some(Asks::Routed(_, udp)) =
                resolver(address, port(&settings["port"]), Some(entry))
            else {
                asked.push(Asks::Unknown);
                continue;
            };
            // Without a network each query keeps its own.
            if settings["network"].as_str().unwrap_or("") != "udp" {
                let tcp = Query {
                    network: "tcp",
                    host: udp.host.clone(),
                    port: udp.port,
                };
                asked.push(Asks::Routed(Some(entry), tcp));
            }
            if settings["network"].as_str().unwrap_or("") != "tcp" {
                asked.push(Asks::Routed(Some(entry), udp));
            }
        }
        asked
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
    std::iter::once((&config["routing"], &config["dns"], Certainty::Certain))
        .chain(
            sets.into_iter()
                .flatten()
                .map(|set| (&set["routing"], &set["dns"], Certainty::Possible)),
        )
        .map(|(routing, dns, reach)| {
            (
                View::new(config, routing, dns, default, owner, entries),
                reach,
            )
        })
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
                Asks::Routed(inbound, query) => {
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
