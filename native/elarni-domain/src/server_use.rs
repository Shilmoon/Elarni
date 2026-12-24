//! Whether what a tunnel carries reaches a server at all. A config may be connected and still
//! send every site from the device itself: the apps say so instead of "connected". It is read off
//! the compiled config, over the rules `directSources` reads.
//!
//! What cannot be told counts as a server, so the apps never warn about one that is used.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::compiler::fallback_rule;
use crate::direct_sources::{
    DirectSourcesContext, MAX_WALK, Rule, Source, View, networks, ports, reentry, strings,
};
use crate::geodata::{GeoEntries, ListKind};
use crate::model::PacketBackend;
use crate::policy_manifest::PolicyManifest;
use crate::profile::{outbound_dependencies_all, port_value_covers_all_ports};

/// What the user chose themselves, given with a compile that is to answer `serverUse`.
#[derive(Clone, Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct UserChoices {
    /// Whether the routing profile in the request is theirs: they assigned it, and it is not the
    /// provider's or they edited it.
    pub(crate) routing: bool,
    /// Their options in the profile's groups, by group.
    pub(crate) groups: BTreeMap<String, String>,
}

/// Why no app's traffic reaches a server.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) enum ServerUse {
    /// The configuration is so: the user has to know.
    Unused,
    /// The user chose Direct.
    Chosen,
}

/// The select groups of a profile, read before a compile takes them out.
#[derive(Default)]
pub(crate) struct Groups(BTreeMap<String, (Vec<String>, String)>);

impl Groups {
    pub(crate) fn of(profile: &Value) -> Self {
        let text = |value: &Value| value.as_str().map(str::to_owned);
        Self(
            (profile["elarniGroups"].as_array().into_iter().flatten())
                .filter(|group| group["type"] == "select")
                .filter_map(|group| {
                    let options = group["options"].as_array()?.iter().filter_map(text);
                    let selected = text(&group["selected"])?;
                    Some((text(&group["name"])?, (options.collect(), selected)))
                })
                .collect(),
        )
    }

    /// The group whose choice decides where [name] leads, through any groups chosen in it.
    fn deciding<'a>(&'a self, name: &'a str) -> Option<(&'a str, &'a str)> {
        let (mut group, mut seen) = (name, BTreeSet::new());
        loop {
            let (_, selected) = self.0.get(group)?;
            if !self.0.contains_key(selected) {
                return Some((group, selected));
            }
            if !seen.insert(group) {
                return None;
            }
            group = selected;
        }
    }

    /// Every option of [name] and of the groups among them.
    fn options<'a>(&'a self, name: &'a str) -> BTreeSet<&'a str> {
        let (mut found, mut next) = (BTreeSet::new(), vec![name]);
        while let Some(group) = next.pop() {
            for option in self
                .0
                .get(group)
                .into_iter()
                .flat_map(|(options, _)| options)
            {
                if found.insert(option.as_str()) {
                    next.push(option);
                }
            }
        }
        found
    }
}

/// Where the traffic of a config's apps ends up.
#[derive(Default)]
struct Reached<'a> {
    /// Some of it goes to a server, or may.
    server: bool,
    /// What sends the rest from the device.
    direct: BTreeSet<Source>,
    /// The outbounds it meets.
    outbounds: BTreeSet<&'a str>,
}

const NETWORKS: [&str; 2] = ["tcp", "udp"];

/// One step of the way of a network's connections.
#[derive(Clone, Copy, Eq, Ord, PartialEq, PartialOrd)]
enum Step<'a> {
    /// Into the router from an inbound tag.
    Router(&'a str),
    /// To an outbound, by a rule of this source.
    Outbound(&'a str, Source),
}

impl<'a> Reached<'a> {
    fn follow(view: &View<'a>, first: &[Step<'a>]) -> Self {
        let mut reached = Self::default();
        let mut seen = BTreeSet::new();
        let mut steps: Vec<(Step, &str)> = (NETWORKS.iter())
            .flat_map(|network| first.iter().map(|step| (*step, *network)))
            .collect();
        while let Some((step, network)) = steps.pop() {
            if !seen.insert((step, network)) {
                continue;
            }
            match step {
                Step::Router(inbound) => {
                    for (rule, targets) in view.rules.iter().zip(&view.targets) {
                        let takes = Takes::of(rule, inbound, network);
                        if takes == Takes::None || takes_no_site(view, rule) {
                            continue;
                        }
                        reached.server |= targets.unknown;
                        for &tag in targets.active.iter().chain(&targets.alternatives) {
                            let source = view.source(rule, tag).unwrap_or(Source::Rules);
                            steps.push((Step::Outbound(tag, source), network));
                        }
                        if takes == Takes::All {
                            break;
                        }
                    }
                }
                Step::Outbound(tag, source) => {
                    reached.outbounds.insert(tag);
                    let Some(outbound) = view.outbounds.get(tag) else {
                        continue;
                    };
                    match outbound["protocol"].as_str().unwrap_or_default() {
                        "blackhole" | "dns" => {}
                        "loopback" => steps
                            .extend(reentry(outbound).map(|next| (Step::Router(next), network))),
                        "freedom" => {
                            let dialers = outbound_dependencies_all(outbound);
                            if dialers.is_empty() {
                                reached.direct.insert(source);
                            }
                            for dialer in dialers {
                                steps.push((Step::Outbound(dialer, source), network));
                            }
                        }
                        // A server, or what this does not know.
                        _ => reached.server = true,
                    }
                }
            }
            // A profile may chain loopbacks through its rules without end.
            reached.server |= seen.len() > MAX_WALK * NETWORKS.len() * view.outbounds.len().max(1);
            if reached.server {
                break;
            }
        }
        reached
    }
}

/// How much of a network's connections from an inbound a rule takes.
#[derive(Eq, PartialEq)]
enum Takes {
    None,
    Some,
    All,
}

impl Takes {
    fn of(rule: &Rule, inbound: &str, network: &str) -> Self {
        let from = rule.from(Some(inbound));
        let networks = rule.0.get("network").map(|value| networks(value));
        let other =
            |set: &Option<BTreeSet<&str>>| set.as_ref().is_some_and(|set| !set.contains(network));
        if from == Some(false) || networks.as_ref().is_some_and(other) {
            return Self::None;
        }
        let whole = rule.whole_but(|key, value| match key {
            "network" => networks.as_ref().is_some_and(Option::is_some),
            "port" => port_value_covers_all_ports(value, false),
            _ => false,
        });
        match (from, whole) {
            (Some(true), Some(true)) => Self::All,
            _ => Self::Some,
        }
    }
}

/// Whether what [rule] takes says nothing about the apps' sites: port 53 alone, or flows whose app
/// was not found ("-1"), which the compiler keeps in the tunnel by a rule of its own into the
/// router again. One the user listed may have a target instead.
fn takes_no_site(view: &View, rule: &Rule) -> bool {
    let only_dns = (rule.0.get("port").and_then(|value| ports(value)))
        .is_some_and(|ranges| ranges.iter().all(|range| *range == (53, 53)));
    let no_app = (rule.0.get("process").and_then(|value| strings(value)))
        .is_some_and(|names| names.iter().all(|name| *name == "-1"))
        && (rule
            .text("outboundtag")
            .and_then(|tag| view.outbounds.get(tag)))
        .is_some_and(|outbound| outbound["protocol"] == "loopback");
    only_dns || no_app
}

/// The answer for [config], compiled with Elarni's tags under [prefix] from a profile with
/// [groups] when [profile]; None when some traffic reaches a server or none leaves at all.
pub(crate) fn server_use(
    config: &Value,
    scope: (&str, bool),
    manifest: Option<&PolicyManifest>,
    groups: &Groups,
    choices: &UserChoices,
) -> Option<ServerUse> {
    with_view(config, scope, manifest, |view| {
        server_use_in(view, config, groups, choices)
    })
}

/// Whether [config] sends some traffic Direct and none of it to a server.
pub(crate) fn uses_no_server(config: &Value, scope: (&str, bool)) -> bool {
    with_view(config, scope, None, |view| {
        let reached = Reached::follow(view, &entries(config));
        !reached.server && !reached.direct.is_empty()
    })
}

fn with_view<T>(
    config: &Value,
    scope: (&str, bool),
    policy_manifest: Option<&PolicyManifest>,
    read: impl FnOnce(&View) -> T,
) -> T {
    let context = DirectSourcesContext {
        policy_manifest,
        ..DirectSourcesContext::default()
    };
    let default = config["outbounds"][0]["tag"].as_str().map(fallback_rule);
    let unread = |_: ListKind, _: &str| None::<std::sync::Arc<GeoEntries>>;
    read(&View::of(
        config,
        default.as_ref(),
        scope,
        &context,
        &unread,
    ))
}

/// Where the apps' traffic enters [config]: by its TUN, beside which the proxy listeners are for
/// what names them itself, or by the listeners of a config without one.
fn entries(config: &Value) -> Vec<Step<'_>> {
    let inbounds = config["inbounds"].as_array().map_or(&[][..], Vec::as_slice);
    let tun = |inbound: &&Value| inbound["protocol"] == "tun";
    let has_tun = inbounds.iter().any(|inbound| tun(&inbound));
    (inbounds.iter())
        .filter(|inbound| !has_tun || tun(inbound))
        .filter_map(|inbound| inbound["tag"].as_str().map(Step::Router))
        .collect()
}

fn server_use_in<'a>(
    view: &View<'a>,
    config: &'a Value,
    groups: &Groups,
    choices: &UserChoices,
) -> Option<ServerUse> {
    let reached = Reached::follow(view, &entries(config));
    if reached.server || reached.direct.is_empty() {
        return None;
    }
    // Their pick of Direct in a group of the provider keeps the traffic from a server of that group.
    let picked = || {
        reached.outbounds.iter().any(|&tag| {
            let Some((group, selected)) = groups.deciding(tag) else {
                return false;
            };
            let sends = Reached::follow(view, &[Step::Outbound(tag, Source::ProfileOwn)]);
            choices
                .groups
                .get(group)
                .is_some_and(|choice| choice == selected)
                && !sends.direct.is_empty()
                && {
                    let options = groups.options(group).into_iter();
                    let options: Vec<Step> = options
                        .map(|tag| Step::Outbound(tag, Source::ProfileOwn))
                        .collect();
                    Reached::follow(view, &options).server
                }
        })
    };
    let chosen = if reached.direct.contains(&Source::ProfileOwn) {
        picked()
    } else {
        // The profile's own rules are never met: the routing profile or the apps' own targets
        // decide it all.
        choices.routing || reached.direct == BTreeSet::from([Source::PerApp])
    };
    Some([ServerUse::Unused, ServerUse::Chosen][usize::from(chosen)])
}

/// Whether [profile], a server's own config, sends Direct what none of its conditional rules
/// takes. One that does not compile says nothing: false.
pub(crate) fn rest_goes_direct(profile: Value) -> bool {
    let runtime = crate::model::RuntimeOptions {
        policy_group_import_version: 1,
        ..crate::model::RuntimeOptions::default()
    };
    let backend = PacketBackend::NativeTun2Proxy;
    let compiled =
        crate::profile::compile_profile(profile, None, 1080, backend, 1500, &runtime, None);
    let Ok(compiled) = compiled else {
        return false;
    };
    let Ok(config) = serde_json::from_slice::<Value>(&compiled.config) else {
        return false;
    };
    let scope = (compiled.prefix.as_str(), true);
    with_view(&config, scope, compiled.policy_manifest.as_ref(), |view| {
        let entry = entries(&config).first().copied();
        NETWORKS.iter().all(|network| rest_of(view, entry, network))
    })
}

/// Whether [view] sends Direct what enters by [entry] over [network] and no conditional rule
/// takes.
fn rest_of<'a>(view: &View<'a>, entry: Option<Step<'a>>, network: &str) -> bool {
    let Some(Step::Router(mut inbound)) = entry else {
        return false;
    };
    let mut entered = BTreeSet::new();
    while entered.insert(inbound) {
        let last = (view.rules.iter().zip(&view.targets))
            .find(|(rule, _)| Takes::of(rule, inbound, network) == Takes::All);
        let Some((_, targets)) = last.filter(|(_, targets)| !targets.unknown) else {
            return false;
        };
        let end = |tag: &str| view.ends.primary.get(tag).copied();
        match targets.active[..] {
            [] => return false,
            _ if targets.active.iter().all(|tag| end(tag) == Some(None)) => return true,
            [tag] => match end(tag) {
                Some(Some(next)) => inbound = next,
                _ => return false,
            },
            _ => return false,
        }
    }
    false
}

/// `subscriptionMove`: the hosts a subscription moved from and to, as they are shown; `moved` is
/// left out when its address still names the same host.
pub(crate) fn subscription_move(from: &str, to: &str) -> Value {
    let host = |address: &str| {
        let address = url::Url::parse(address).ok()?;
        address.host_str().map(str::to_owned)
    };
    match (host(from), host(to)) {
        (Some(from), Some(to)) if from != to => {
            json!({"schemaVersion": 1, "moved": {"from": from, "to": to}})
        }
        _ => json!({"schemaVersion": 1}),
    }
}
