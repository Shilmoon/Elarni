//! Servers that stand behind the selected one under rules of their own.
//!
//! The core's failover moves the tunnel to another server without a restart (libXray's
//! failover.go). A server whose own tunnel is the tunnel that runs is an outbound behind the
//! failover balancer (`RuntimeOptions::failover_servers`). One whose own tunnel has other routing
//! rules or another DNS, a server under another routing profile or of another subscription,
//! brings them as a rule set: the "routing" and "dns" sections its tunnel would have started
//! with, under the config's "elarniRuleSets". The core installs every rule set before it starts
//! and changes the rules with the server (libXray's rule_sets.go).
//!
//! A candidate is the request its own tunnel would be compiled from, and that tunnel is compiled
//! here as it would be by itself: what joins the running tunnel is read off the result, not
//! derived again. What a rule set cannot carry stays with a restart, and the candidate is left
//! out with the reason (`FailoverLeftOut`): the listeners, policy and FakeDNS pool are one per
//! core, the core holds one set of geodata files, and the apps route around the addresses the
//! tunnel dials when they start it. A candidate never keeps the selected server from starting.
use std::collections::{BTreeMap, BTreeSet};

use serde::Serialize;
use serde_json::{Map, Value, json};

use crate::compiler::{CompileError, fnv1a_64, per_app_name_settings};
use crate::model::{FailoverBudget, FailoverCandidate, PreferredIp, RouteModel};
use crate::profile::{
    FAILOVER_HOSTS_KEY, FAILOVER_SERVERS, OwnRules, ProfileEndpoint, ProfileFailover,
    ProfileFailoverMember, ServerIdentity, Tunnel, apply_group_selections, chooses_among_servers,
    host_key, lead_to_balancer, outbound_dependencies, outbound_dependency_paths,
    outbound_dns_view, own_hosts, own_rules, profile_endpoints, server_profile, standing_outbound,
    uses_fake_dns,
};

/// The key of the rule sets in a config, as libXray's rule_sets.go reads it.
pub(crate) const RULE_SETS_KEY: &str = "elarniRuleSets";

/// A failover candidate that does not stand in, by its place in the candidates, and why:
/// - `selected`: nothing stands in for the selected server (it is no server, or its profile's
///   rules choose among its servers);
/// - `invalid`: its own tunnel does not compile;
/// - `noClient`: its first outbound is no server, or dials through another outbound;
/// - `sameServer`: the server is already there;
/// - `choosesAmongServers`: its profile's rules choose among its servers;
/// - `limit`: the list is full;
/// - `tags`: its profile takes a tag prefix of Elarni's own outbounds;
/// - `observatory`: one of the two tunnels has an observatory, which is one per core;
/// - `fakeDns`: only one of the two uses FakeDNS, or their pools differ;
/// - `settings`: the tunnels differ outside routing, DNS and outbounds (listeners, policy);
/// - `geofiles`: its rules read geodata, and its files are not known to be the tunnel's;
/// - `dnsOutbound`: its DNS outbound is not the tunnel's with other settings;
/// - `endpoint`: its rules lead to an address of their own that the tunnel would dial;
/// - `budget`: the tunnel would grow past `RuntimeOptions::failover_budget`.
#[derive(Clone, Debug, Serialize)]
pub struct FailoverLeftOut {
    pub candidate: usize,
    pub reason: &'static str,
}

/// The limits of the boundary every platform hands a config over.
const BUDGET: FailoverBudget = FailoverBudget {
    config_bytes: 8 << 20,
    outbounds: 1024,
    rule_set_bytes: None,
};

/// What the candidates are compared with: the tunnel before any of them joined.
struct Own {
    first: String,
    prefix: String,
    rules: OwnRules,
    preferred_ip: Option<PreferredIp>,
}

/// The tunnel with the candidates taken so far.
#[derive(Clone)]
struct Combined {
    config: Value,
    failover: Option<ProfileFailover>,
    /// Its servers as their profiles give them (without tags) and their effective DNS-host view.
    servers: Vec<ServerIdentity>,
    /// Total serialized bytes of newly materialized rule sets so far.
    rule_set_bytes: usize,
}

/// The tunnel with the candidates that can stand in for its first outbound, what the core's
/// failover is started with, and the candidates left out. `alone` compiles a candidate's own
/// tunnel: its server, its routing profile (or the tunnel's own when `same_routes`), and its IP
/// preference.
pub(crate) fn stand_in<F>(
    tunnel: Tunnel,
    candidates: &[FailoverCandidate],
    budget: Option<FailoverBudget>,
    alone: F,
) -> (Value, Option<ProfileFailover>, Vec<FailoverLeftOut>)
where
    F: Fn(Value, Option<&RouteModel>, bool, Option<PreferredIp>) -> Result<Tunnel, CompileError>,
{
    let left = |candidate, reason| FailoverLeftOut { candidate, reason };
    if !tunnel.led {
        let left_out = (0..candidates.len())
            .map(|place| left(place, "selected"))
            .collect();
        return (tunnel.config, tunnel.failover, left_out);
    }
    let own = Own {
        first: tunnel.first,
        prefix: tunnel.prefix,
        rules: tunnel.own_rules,
        preferred_ip: tunnel.preferred_ip,
    };
    let budget = budget.unwrap_or(BUDGET);
    let mut combined = Combined {
        config: tunnel.config,
        failover: tunnel.failover,
        servers: tunnel.servers,
        rule_set_bytes: 0,
    };
    let mut left_out = Vec::new();
    for (place, candidate) in candidates.iter().enumerate() {
        match combined.with(&own, place, candidate, &budget, &alone) {
            Ok(next) => combined = next,
            Err(reason) => left_out.push(left(place, reason)),
        }
    }
    (combined.config, combined.failover, left_out)
}

/// Whether a server can stand in behind another at all, whatever the tunnel: its profile reads,
/// its first outbound is a server it dials itself, and its rules do not choose among its servers
/// (the checks of `Combined::with` that depend on the server alone).
pub(crate) fn can_stand_in(server: &Value) -> bool {
    let mut chosen = server_profile(server);
    if crate::compiler::reject_ambiguous_keys(&chosen).is_err()
        || apply_group_selections(&mut chosen).is_err()
    {
        return false;
    }
    if standing_outbound(&mut chosen).is_none() {
        return false;
    }
    // Only the compiler knows the effective tags of unnamed outbounds.
    crate::profile::compile_tunnel(
        server_profile(server),
        None,
        1080,
        crate::model::PacketBackend::NativeTun2Proxy,
        1500,
        &crate::model::RuntimeOptions::default(),
        None,
    )
    .is_ok_and(|tunnel| tunnel.led && profile_endpoints(&tunnel.config).is_ok())
}

impl Combined {
    /// The tunnel with one more candidate behind its first outbound, or why it does not stand in.
    fn with<F>(
        &self,
        own: &Own,
        place: usize,
        candidate: &FailoverCandidate,
        budget: &FailoverBudget,
        alone: &F,
    ) -> Result<Self, &'static str>
    where
        F: Fn(
            Value,
            Option<&RouteModel>,
            bool,
            Option<PreferredIp>,
        ) -> Result<Tunnel, CompileError>,
    {
        let profile = server_profile(&candidate.server);
        let mut chosen = profile.clone();
        if crate::compiler::reject_ambiguous_keys(&chosen).is_err()
            || apply_group_selections(&mut chosen).is_err()
        {
            return Err("invalid");
        }
        let chooses = chooses_among_servers(
            &chosen,
            chosen["outbounds"]
                .as_array()
                .map_or(&[][..], Vec::as_slice),
        );
        let candidate_own_rules = own_rules(&chosen, own.rules.reads_dns);
        let server = standing_outbound(&mut chosen).ok_or("noClient")?;
        if chooses {
            return Err("choosesAmongServers");
        }
        let members = self
            .failover
            .as_ref()
            .map_or(0, |failover| failover.members.len());
        if members > FAILOVER_SERVERS {
            return Err("limit");
        }
        let its = alone(
            profile,
            candidate.routes.as_ref(),
            candidate.same_routes,
            candidate.preferred_ip,
        )
        .map_err(|_| "invalid")?;
        let own_endpoints = profile_endpoints(&self.config).map_err(|_| "invalid")?;
        let its_endpoints = profile_endpoints(&its.config).map_err(|_| "invalid")?;
        let identity = (
            server,
            outbound_dns_view(&its_endpoints, 0, &its.config["dns"]["hosts"]),
        );
        if self.servers.contains(&identity) {
            return Err("sameServer");
        }
        if its.prefix != own.prefix {
            return Err("tags");
        }
        if let Some(reason) = one_per_core(&self.config, &its.config) {
            return Err(reason);
        }
        if !candidate.same_geofiles
            && (reads_geodata(&its.config["routing"]) || reads_geodata(&its.config["dns"]))
        {
            return Err("geofiles");
        }

        let mut next = self.clone();
        let balancer = next.lead(own)?;
        let own_dns_hosts = &self.config["dns"]["hosts"];
        let its_dns_hosts = &its.config["dns"]["hosts"];
        // The outbounds its rules lead to, and those its server dials through.
        let mut placed = Placed {
            outbounds: next.config["outbounds"].as_array_mut().ok_or("invalid")?,
            its: &its.config["outbounds"],
            own_endpoints: &own_endpoints,
            its_endpoints: &its_endpoints,
            own_dns_hosts,
            its_dns_hosts,
            prefix: &own.prefix,
            renamed: BTreeMap::new(),
            dns_outbounds: Map::new(),
            copies: BTreeSet::new(),
        };
        let mut rules = its.config["routing"]["rules"]
            .as_array()
            .cloned()
            .ok_or("invalid")?;
        for rule in &mut rules {
            let rule = rule.as_object_mut().ok_or("invalid")?;
            // Its tunnel was compiled without servers behind it, and its profile's rules
            // lead to no balancer (`chooses_among_servers`).
            if rule.contains_key("balancerTag") {
                return Err("invalid");
            }
            let tag = rule
                .get("outboundTag")
                .and_then(Value::as_str)
                .ok_or("invalid")?;
            if tag == its.first {
                rule.remove("outboundTag");
                rule.insert("balancerTag".into(), json!(balancer));
            } else {
                let name = placed.place(tag, 0)?;
                rule.insert("outboundTag".into(), json!(name));
            }
        }
        let mut member = its.config["outbounds"][0].clone();
        for dependency in outbound_dependencies(&its.config["outbounds"][0]) {
            placed.place(dependency, 0)?;
        }
        rename_dependencies(&mut member, &placed.renamed);
        // Check geodata references in effective outbounds used by the candidate (e.g. a DNS
        // outbound's `settings.rules[].domain`), including any `dnsOutbounds` overrides.
        if !candidate.same_geofiles
            && (reads_geodata(&Value::Object(placed.dns_outbounds.clone()))
                || its.config["outbounds"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .enumerate()
                    .any(|(i, outbound)| {
                        (i == 0
                            || outbound["tag"]
                                .as_str()
                                .is_some_and(|tag| placed.renamed.contains_key(tag)))
                            && reads_geodata(outbound)
                    }))
        {
            return Err("geofiles");
        }
        // Named after its settings without their secrets, as a server of the tunnel's own
        // rules is: the running tunnel takes a routing change only while every outbound keeps
        // its tag and settings.
        let named = format!(
            "{}failover-{:016x}",
            own.prefix,
            fnv1a_64(per_app_name_settings(&identity.0).to_string().as_bytes())
        );
        let tag = std::iter::once(named.clone())
            .chain((1..).map(|suffix| format!("{named}-{suffix}")))
            .find(|tag| {
                placed
                    .outbounds
                    .iter()
                    .all(|outbound| outbound["tag"] != tag.as_str())
            })
            .unwrap();
        member["tag"] = json!(tag);
        placed.outbounds.push(member);
        let Placed {
            dns_outbounds,
            copies,
            ..
        } = placed;

        let mut routing = its.config["routing"].clone();
        let section = routing.as_object_mut().ok_or("invalid")?;
        section.insert("rules".into(), json!(rules));
        // A rule set's balancer holds its first server; the core's failover names the one in use.
        section.insert(
            "balancers".into(),
            json!([{"tag": balancer, "selector": [format!("elarni-exact:{tag}")]}]),
        );
        let dns = &its.config["dns"];
        // A `same_routes` candidate whose own rules match the tunnel's (differing only in its own
        // server's `dns.hosts`, and whose bootstrap addresses are not overridden by the tunnel's
        // hosts) shares the tunnel's rules without creating a rule set, keeping its server hosts
        // under `elarniFailoverHosts` so it does not answer app lookups or duplicate large rules.
        let shares_with_own_hosts = candidate.same_routes
            && dns_outbounds.is_empty()
            && same_rules(&next.config["routing"], &routing)
            && &next.config["dns"] != dns
            && candidate
                .preferred_ip
                .unwrap_or_else(|| own.preferred_ip.unwrap_or(PreferredIp::Automatic))
                == own.preferred_ip.unwrap_or(PreferredIp::Automatic)
            && candidate_own_rules.same(&own.rules)
            && {
                let mut merged = next.config["dns"]["hosts"]
                    .as_object()
                    .cloned()
                    .unwrap_or_default();
                for (name, addresses) in own_hosts(&its_endpoints, 0) {
                    if !merged.keys().any(|key| host_key(key) == name) {
                        merged.insert(name, json!(addresses));
                    }
                }
                // Only share without a rule set when the IP-only `elarniFailoverHosts` overlay
                // produces the exact same effective DNS-host view (literal IPs, aliases, blocked
                // answers like `#3`/`[]`, and pattern rules) as the candidate's own DNS.
                outbound_dns_view(&its_endpoints, 0, &Value::Object(merged)) == identity.1
            };
        // Where its tunnel runs on this server: under the tunnel's own rules, under a rule set
        // that is there, or under a new one. It shares a DNS only with a server whose own tunnel
        // has that DNS, whole: what a profile's hosts say of its server's name answers every
        // program's question for that name, and is said only while the tunnel is on that
        // server. The rules and the DNS it runs under are those of its own tunnel.
        let sets = next.config[RULE_SETS_KEY]["sets"]
            .as_array()
            .map_or(&[][..], Vec::as_slice);
        let shared = sets.iter().position(|set| {
            set["dnsOutbounds"].as_object() == Some(&dns_outbounds)
                && same_rules(&set["routing"], &routing)
                && &set["dns"] == dns
        });
        let set = if dns_outbounds.is_empty()
            && same_rules(&next.config["routing"], &routing)
            && &next.config["dns"] == dns
        {
            None
        } else if shares_with_own_hosts {
            let own_server_hosts = own_hosts(&its_endpoints, 0);
            if !own_server_hosts.is_empty() {
                let root = next.config.as_object_mut().ok_or("invalid")?;
                let entry = root
                    .entry(FAILOVER_HOSTS_KEY)
                    .or_insert_with(|| json!({}))
                    .as_object_mut()
                    .ok_or("invalid")?;
                let map: Map<String, Value> = own_server_hosts
                    .into_iter()
                    .map(|(name, addresses)| (name, json!(addresses)))
                    .collect();
                entry.insert(tag.clone(), Value::Object(map));
            }
            None
        } else if let Some(index) = shared {
            let set = &mut next.config[RULE_SETS_KEY]["sets"][index];
            set["members"]
                .as_array_mut()
                .ok_or("invalid")?
                .push(json!(tag));
            Some(set["name"].as_str().ok_or("invalid")?.to_owned())
        } else {
            let name = format!("{}rules-{}", own.prefix, sets.len() + 1);
            let new_set = json!({
                "name": name, "members": [tag], "routing": routing, "dns": dns,
                "dnsOutbounds": dns_outbounds});
            if let Some(limit) = budget.rule_set_bytes {
                let added = serde_json::to_vec(&new_set).map_or(usize::MAX, |bytes| bytes.len());
                if next.rule_set_bytes.saturating_add(added) > limit {
                    return Err("budget");
                }
                next.rule_set_bytes += added;
            }
            let root = next.config.as_object_mut().ok_or("invalid")?;
            let sets = root
                .entry(RULE_SETS_KEY)
                .or_insert_with(|| json!({"sets": []}));
            sets["sets"].as_array_mut().ok_or("invalid")?.push(new_set);
            Some(name)
        };
        let after = profile_endpoints(&next.config).map_err(|_| "invalid")?;
        next.failover
            .as_mut()
            .ok_or("invalid")?
            .members
            .push(ProfileFailoverMember {
                tag,
                server: None,
                candidate: Some(place),
                set,
            });
        next.servers.push(identity);

        // The apps resolve and route around the tunnel's physical endpoints before they
        // start it; only a server is one that a candidate adds.
        let outbounds = next.config["outbounds"].as_array().ok_or("invalid")?;
        let dials_its_own = after
            .iter()
            .filter(|endpoint| endpoint.physical)
            .filter_map(|endpoint| {
                endpoint
                    .address_path
                    .split('/')
                    .nth(2)?
                    .parse::<usize>()
                    .ok()
            })
            .any(|index| {
                outbounds[index]["tag"]
                    .as_str()
                    .is_some_and(|tag| copies.contains(tag))
            });
        if dials_its_own {
            return Err("endpoint");
        }
        if outbounds.len() > budget.outbounds
            || serde_json::to_vec(&next.config)
                .map_or(true, |bytes| bytes.len() > budget.config_bytes)
        {
            return Err("budget");
        }
        Ok(next)
    }

    /// The failover balancer of the tunnel's own rules, made when no server stood in yet.
    fn lead(&mut self, own: &Own) -> Result<String, &'static str> {
        if let Some(failover) = &self.failover {
            return Ok(failover.balancer.clone());
        }
        let routing = self.config["routing"].as_object_mut().ok_or("invalid")?;
        let Some(Value::Array(mut rules)) = routing.remove("rules") else {
            return Err("invalid");
        };
        let balancer = lead_to_balancer(&mut rules, routing, &own.first, &own.prefix)
            .map_err(|_| "invalid")?;
        routing.insert("rules".into(), Value::Array(rules));
        self.failover = Some(ProfileFailover {
            balancer: balancer.clone(),
            members: vec![ProfileFailoverMember {
                tag: own.first.clone(),
                server: None,
                candidate: None,
                set: None,
            }],
        });
        Ok(balancer)
    }
}

/// The outbounds of a candidate's own tunnel as the running tunnel holds them.
struct Placed<'a> {
    /// The running tunnel's outbounds.
    outbounds: &'a mut Vec<Value>,
    /// The candidate's own tunnel's.
    its: &'a Value,
    own_endpoints: &'a [ProfileEndpoint],
    its_endpoints: &'a [ProfileEndpoint],
    own_dns_hosts: &'a Value,
    its_dns_hosts: &'a Value,
    prefix: &'a str,
    /// The tag each of its outbounds has in the running tunnel.
    renamed: BTreeMap<String, String>,
    /// The settings of its DNS outbounds that differ from the tunnel's, by their tags.
    dns_outbounds: Map<String, Value>,
    /// The tags of the outbounds it added.
    copies: BTreeSet<String>,
}

impl Placed<'_> {
    /// Whether the tunnel's outbound at `own_index` and the candidate's outbound at `its_index`
    /// resolve their physical endpoints to the same addresses under their respective `dns.hosts`.
    fn same_helper_endpoints(&self, own_index: usize, its_index: usize) -> bool {
        fn extract(endpoints: &[ProfileEndpoint], index: usize) -> Vec<(&str, u16, &[String])> {
            let base = format!("/outbounds/{index}/");
            endpoints
                .iter()
                .filter(|endpoint| endpoint.physical && endpoint.address_path.starts_with(&base))
                .map(|endpoint| {
                    (
                        endpoint.host.as_str(),
                        endpoint.port,
                        endpoint.addresses.as_slice(),
                    )
                })
                .collect()
        }
        let own = extract(self.own_endpoints, own_index);
        let its = extract(self.its_endpoints, its_index);
        if own != its {
            return false;
        }
        // Compare effective DNS-host views (literal IPs, aliases, blocked answers such as `#3` or
        // `[]`, and pattern-based host keys) before reusing a physical helper outbound.
        outbound_dns_view(self.own_endpoints, own_index, self.own_dns_hosts)
            == outbound_dns_view(self.its_endpoints, its_index, self.its_dns_hosts)
    }

    /// The tag in the running tunnel of the candidate's outbound `tag`: the tunnel's own
    /// outbound of that tag when the two are the same and dial through the same outbounds, or a
    /// copy named after its content, which the rule sets that need the same one share. A DNS
    /// outbound is never copied: the tunnel's answers for every rule set, with each one's
    /// settings.
    fn place(&mut self, tag: &str, depth: usize) -> Result<String, &'static str> {
        if let Some(name) = self.renamed.get(tag) {
            return Ok(name.clone());
        }
        let (its_index, mut outbound) = self
            .its
            .as_array()
            .and_then(|outbounds| {
                outbounds
                    .iter()
                    .enumerate()
                    .find(|(_, outbound)| outbound["tag"] == tag)
            })
            .filter(|_| depth < 16)
            .map(|(index, outbound)| (index, outbound.clone()))
            .ok_or("invalid")?;
        let dependencies: Vec<String> = outbound_dependencies(&outbound)
            .into_iter()
            .map(str::to_owned)
            .collect();
        for dependency in dependencies {
            self.place(&dependency, depth + 1)?;
        }
        // One that dials through a copy differs from the tunnel's own by its dialer's name.
        rename_dependencies(&mut outbound, &self.renamed);
        let is_dns = outbound["protocol"] == "dns";
        if let Some((held_index, held)) = self
            .outbounds
            .iter()
            .enumerate()
            .find(|(_, held)| held["tag"] == tag)
        {
            if *held == outbound && self.same_helper_endpoints(held_index, its_index) {
                self.renamed.insert(tag.to_owned(), tag.to_owned());
                return Ok(tag.to_owned());
            }
            let rest = |outbound: &Value| {
                let mut rest = outbound.clone();
                rest.as_object_mut().map(|rest| rest.remove("settings"));
                rest
            };
            if is_dns && rest(held) == rest(&outbound) {
                self.dns_outbounds
                    .insert(tag.to_owned(), outbound["settings"].take());
                self.renamed.insert(tag.to_owned(), tag.to_owned());
                return Ok(tag.to_owned());
            }
        }
        if is_dns {
            return Err("dnsOutbound");
        }
        outbound.as_object_mut().ok_or("invalid")?.remove("tag");
        let named = format!(
            "{}set-{:016x}",
            self.prefix,
            fnv1a_64(per_app_name_settings(&outbound).to_string().as_bytes())
        );
        // Two outbounds that differ only in their secrets share the hash: the first free suffix.
        let mut name = named.clone();
        let mut suffix = 0;
        let shared = loop {
            match self
                .outbounds
                .iter()
                .find(|held| held["tag"] == name.as_str())
            {
                None => break false,
                Some(held) => {
                    let mut content = held.clone();
                    content.as_object_mut().map(|content| content.remove("tag"));
                    if content == outbound {
                        break true;
                    }
                }
            }
            suffix += 1;
            name = format!("{named}-{suffix}");
        };
        if !shared {
            outbound["tag"] = json!(name);
            self.outbounds.push(outbound);
            self.copies.insert(name.clone());
        }
        self.renamed.insert(tag.to_owned(), name.clone());
        Ok(name)
    }
}

/// Points an outbound's dialers at the tags its dependencies have in the running tunnel.
fn rename_dependencies(outbound: &mut Value, renamed: &BTreeMap<String, String>) {
    for path in outbound_dependency_paths(outbound) {
        if let Some(dialer) = outbound.pointer_mut(&path)
            && let Some(name) = dialer.as_str().and_then(|tag| renamed.get(tag))
        {
            *dialer = json!(name);
        }
    }
}

/// Why a candidate's own tunnel cannot share a core with the running one, when it differs in
/// what a core has one of. The rule sets and the sections they carry are not compared here.
fn one_per_core(tunnel: &Value, its: &Value) -> Option<&'static str> {
    let has = |config: &Value, key: &str| config.get(key).is_some_and(|value| !value.is_null());
    for config in [tunnel, its] {
        if has(config, "observatory") || has(config, "burstObservatory") {
            return Some("observatory");
        }
    }
    // The pool's addresses follow the query strategy, and an address handed out under one rule
    // set is read back under another.
    let fake = uses_fake_dns(&tunnel["dns"]);
    if tunnel.get("fakeDns") != its.get("fakeDns")
        || fake != uses_fake_dns(&its["dns"])
        || (fake && tunnel["dns"]["queryStrategy"] != its["dns"]["queryStrategy"])
    {
        return Some("fakeDns");
    }
    // A backup of the tunnel's own rules keeps the addresses of its server beside them.
    let carried = [
        "routing",
        "dns",
        "outbounds",
        "fakeDns",
        RULE_SETS_KEY,
        FAILOVER_HOSTS_KEY,
    ];
    let keys: BTreeSet<&String> = [tunnel, its]
        .iter()
        .filter_map(|config| config.as_object())
        .flat_map(Map::keys)
        .filter(|key| !carried.contains(&key.as_str()))
        .collect();
    keys.into_iter()
        .any(|key| tunnel.get(key) != its.get(key))
        .then_some("settings")
}

/// Whether a routing or DNS section names an entry of a geodata file, in a value or a key.
fn reads_geodata(section: &Value) -> bool {
    let names = |text: &str| {
        let text = text.trim_start_matches('!').to_ascii_lowercase();
        [
            "geoip:",
            "geosite:",
            "ext:",
            "ext-ip:",
            "ext-domain:",
            "ext-site:",
        ]
        .iter()
        .any(|prefix| text.starts_with(prefix))
    };
    match section {
        Value::String(text) => names(text),
        Value::Array(items) => items.iter().any(reads_geodata),
        Value::Object(object) => object
            .iter()
            .any(|(key, value)| names(key) || reads_geodata(value)),
        _ => false,
    }
}

/// Whether two routing sections route alike: the same rules, led to the same outbounds, and the
/// same settings beside them. Each has its own balancers.
fn same_rules(one: &Value, other: &Value) -> bool {
    let rest = |routing: &Value| {
        let mut rest = routing.as_object().cloned().unwrap_or_default();
        rest.remove("balancers");
        rest
    };
    rest(one) == rest(other)
}
