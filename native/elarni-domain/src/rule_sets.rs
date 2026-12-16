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

use crate::compiler::CompileError;
use crate::model::{FailoverBudget, FailoverCandidate, PreferredIp, RouteModel};
use crate::outbound_registry::{
    EffectiveOutboundConfig, LogicalOwner, OutboundRegistry, OutboundRegistryError,
    OwnershipDomain, PlacementRequest, ReconciliationReport, RestartReason, RetainedOutbound,
    RuleReferenceOwnership, classify_rule_object_ownership, placed_endpoints_for_outbound,
    sanitized_outbound_hash,
};
use crate::policy_budget::{
    BudgetDimension, check_failover_config_budget, checked_add_serialized_json_bytes,
};
use crate::profile::{
    DnsHostViewIndex, FAILOVER_HOSTS_KEY, FAILOVER_SERVERS, OwnRules, ProfileEndpoint,
    ProfileFailover, ProfileFailoverMember, ServerIdentity, Tunnel, apply_group_selections,
    chooses_among_servers, host_key, lead_to_balancer, outbound_dependencies,
    outbound_dependency_paths, outbound_dns_view, own_hosts, own_rules, profile_endpoints,
    server_profile, standing_outbound, uses_fake_dns,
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
/// - `budget`: the tunnel would grow past `RuntimeOptions::failover_budget` or device-class limits;
/// - `policy`: candidate cannot preserve active policy routing rules (e.g. `sameRoutes: false`
///   before Recovery policy rule-set composition).
#[derive(Clone, Debug, Serialize)]
pub struct FailoverLeftOut {
    pub candidate: usize,
    pub reason: &'static str,
}

/// The limits of the boundary every platform hands a config over.
const BUDGET: FailoverBudget = FailoverBudget::common_ceiling();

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
    /// Committed combined input bytes accounted against the active device-class input budget.
    input_bytes: usize,
    /// Compile-scoped outbound ownership registry carried across primary + backup rule sets
    /// (F1: permanently reserves primary and Recovery tags; F4: full effective-config dedup).
    registry: OutboundRegistry,
    /// Accumulated F4 reconciliation restart reasons across accepted candidates.
    restart_reasons: Vec<RestartReason>,
}

/// The tunnel with the candidates that can stand in for its first outbound, what the core's
/// failover is started with, the candidates left out, the finalized outbound registry, and the
/// F4 reconciliation report. `alone` compiles a candidate's own tunnel: its server, its routing
/// profile (or the tunnel's own when `same_routes`), and its IP preference.
pub(crate) fn stand_in<F>(
    tunnel: Tunnel,
    candidates: &[FailoverCandidate],
    budget: Option<FailoverBudget>,
    policy_limits: Option<crate::policy_budget::PolicyBudgetLimits>,
    retained: &[RetainedOutbound],
    initial_restart_reasons: Vec<RestartReason>,
    alone: F,
) -> (
    Value,
    Option<ProfileFailover>,
    Vec<FailoverLeftOut>,
    OutboundRegistry,
    ReconciliationReport,
)
where
    F: Fn(Value, Option<&RouteModel>, bool, Option<PreferredIp>) -> Result<Tunnel, CompileError>,
{
    let left = |candidate, reason| FailoverLeftOut { candidate, reason };
    if !tunnel.led {
        let left_out = (0..candidates.len())
            .map(|place| left(place, "selected"))
            .collect();
        let reconciliation = tunnel
            .registry
            .finalize_reconciliation(retained, &initial_restart_reasons);
        return (
            tunnel.config,
            tunnel.failover,
            left_out,
            tunnel.registry,
            reconciliation,
        );
    }
    let own = Own {
        first: tunnel.first,
        prefix: tunnel.prefix,
        rules: tunnel.own_rules,
        preferred_ip: tunnel.preferred_ip,
    };
    let budget = budget.map_or(BUDGET, FailoverBudget::clamped_to_common_ceiling);
    let mut combined = Combined {
        config: tunnel.config,
        failover: tunnel.failover,
        servers: tunnel.servers,
        rule_set_bytes: 0,
        input_bytes: tunnel.input_bytes,
        registry: tunnel.registry,
        restart_reasons: initial_restart_reasons,
    };
    let mut left_out = Vec::new();
    for (place, candidate) in candidates.iter().enumerate() {
        match combined.with(
            &own,
            place,
            candidate,
            &budget,
            policy_limits,
            retained,
            &alone,
        ) {
            Ok(next) => combined = next,
            Err(reason) => left_out.push(left(place, reason)),
        }
    }
    let reconciliation = combined
        .registry
        .finalize_reconciliation(retained, &combined.restart_reasons);
    (
        combined.config,
        combined.failover,
        left_out,
        combined.registry,
        reconciliation,
    )
}

impl Combined {
    /// The tunnel with one more candidate behind its first outbound, or why it does not stand in.
    #[allow(clippy::too_many_arguments)]
    fn with<F>(
        &self,
        own: &Own,
        place: usize,
        candidate: &FailoverCandidate,
        budget: &FailoverBudget,
        policy_limits: Option<crate::policy_budget::PolicyBudgetLimits>,
        retained: &[RetainedOutbound],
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
        let staged_input_bytes = match policy_limits {
            Some(limits) => crate::compiler::stage_optional_policy_input_bytes(
                self.input_bytes,
                &candidate.server,
                candidate.routes.as_ref(),
                &limits,
            )
            .map_err(|_| "budget")?,
            None => self.input_bytes,
        };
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
        .map_err(|err| match err {
            CompileError::UnsupportedPolicyTarget | CompileError::PolicyGroupUnsupported => {
                "policy"
            }
            CompileError::PolicyBudgetExceeded { .. }
            | CompileError::PolicyLimitExceeded { .. } => "budget",
            _ => "invalid",
        })?;
        let own_endpoints = profile_endpoints(&self.config).map_err(|_| "invalid")?;
        let its_endpoints = profile_endpoints(&its.config).map_err(|_| "invalid")?;
        let own_dns_index = DnsHostViewIndex::new(&self.config["dns"]["hosts"]);
        let its_dns_index = DnsHostViewIndex::new(&its.config["dns"]["hosts"]);
        let identity = (server, its_dns_index.view_for(&its_endpoints, 0));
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
        next.input_bytes = staged_input_bytes;
        let balancer = next.lead(own)?;
        let its_preferred_ip = its.preferred_ip.unwrap_or(PreferredIp::Automatic);
        // The outbounds its rules lead to, and those its server dials through.
        let mut placed = Placed {
            outbounds: next.config["outbounds"].as_array_mut().ok_or("invalid")?,
            registry: &mut next.registry,
            its: &its.config["outbounds"],
            its_registry: &its.registry,
            own_endpoints: &own_endpoints,
            its_endpoints: &its_endpoints,
            own_dns_index: &own_dns_index,
            its_dns_index: &its_dns_index,
            retained,
            restart_reasons: &mut next.restart_reasons,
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
                .ok_or("invalid")?
                .to_owned();
            // F1: rewrite ONLY default-owned references to the Recovery balancer; never rewrite
            // Per-App, PolicyFixed, PolicyGroup, or explicit non-default rules.
            let ownership = classify_rule_object_ownership(rule, Some(&its.registry));
            if tag == its.first && ownership.allows_recovery_rewrite() {
                rule.remove("outboundTag");
                rule.insert("balancerTag".into(), json!(balancer));
            } else {
                let name = placed.place(&tag, ownership, 0)?;
                rule.insert("outboundTag".into(), json!(name));
            }
        }
        let mut member = its.config["outbounds"][0].clone();
        for dependency in outbound_dependencies(&its.config["outbounds"][0]) {
            placed.place(dependency, RuleReferenceOwnership::Default, 0)?;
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
        // Permanently reserve the Recovery member tag via `OutboundRegistry` (F1 & F4), named
        // after its sanitized settings without secrets so live reloads preserve tags/settings.
        let member_bootstrap: BTreeMap<String, Vec<String>> =
            own_hosts(&its_endpoints, 0).into_iter().collect();
        let member_effective = EffectiveOutboundConfig::new(
            member.clone(),
            its_preferred_ip,
            identity.1.clone(),
            member_bootstrap,
        )
        .map_err(|_| "invalid")?;
        let member_placed_eps =
            placed_endpoints_for_outbound(&its_endpoints, 0, Some(placed.outbounds.len()));
        let member_request = PlacementRequest::new(
            OwnershipDomain::Recovery,
            member_effective,
            LogicalOwner::RecoveryMember {
                server_index: None,
                candidate_index: Some(place),
                rule_set: None,
            },
            member_placed_eps,
        )
        .with_naming_hash(sanitized_outbound_hash(&identity.0));
        let tag = placed
            .registry
            .reconcile_retained_step(&[member_request], placed.retained, placed.restart_reasons)
            .map_err(registry_error_to_reason)?
            .into_iter()
            .next()
            .ok_or("invalid")?;
        if placed
            .outbounds
            .iter()
            .any(|existing| existing["tag"].as_str() == Some(tag.as_str()))
            || next
                .failover
                .as_ref()
                .is_some_and(|failover| failover.members.iter().any(|m| m.tag == tag))
        {
            return Err("sameServer");
        }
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
            let set_index = sets.len().checked_add(1).ok_or("budget")?;
            let name = format!("{}rules-{set_index}", own.prefix);
            let new_set = json!({
                "name": name, "members": [tag], "routing": routing, "dns": dns,
                "dnsOutbounds": dns_outbounds});
            if let Some(limit) = budget.rule_set_bytes {
                next.rule_set_bytes = checked_add_serialized_json_bytes(
                    next.rule_set_bytes,
                    &new_set,
                    limit,
                    BudgetDimension::RuleSetBytes,
                )
                .map_err(|_| "budget")?;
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
        check_failover_config_budget(&next.config, outbounds.len(), budget)
            .map_err(|_| "budget")?;
        if let Some(limits) = policy_limits {
            next.registry
                .check_final_config_budget(&next.config, &limits)
                .map_err(|_| "budget")?;
        }
        Ok(next)
    }

    /// The failover balancer of the tunnel's own rules, made when no server stood in yet.
    /// Scopes rewrites strictly to default-owned rules via `self.registry` (F1).
    fn lead(&mut self, own: &Own) -> Result<String, &'static str> {
        if let Some(failover) = &self.failover {
            return Ok(failover.balancer.clone());
        }
        let routing = self.config["routing"].as_object_mut().ok_or("invalid")?;
        let Some(Value::Array(mut rules)) = routing.remove("rules") else {
            return Err("invalid");
        };
        let balancer = lead_to_balancer(
            &mut rules,
            routing,
            &own.first,
            &own.prefix,
            Some(&self.registry),
        )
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

fn registry_error_to_reason(err: OutboundRegistryError) -> &'static str {
    match err {
        OutboundRegistryError::BudgetExceeded(_) => "budget",
        _ => "invalid",
    }
}

/// The outbounds of a candidate's own tunnel as the running tunnel holds them.
struct Placed<'a> {
    /// The running tunnel's outbounds.
    outbounds: &'a mut Vec<Value>,
    /// The running tunnel's compile-scoped outbound ownership registry.
    registry: &'a mut OutboundRegistry,
    /// The candidate's own tunnel's outbounds.
    its: &'a Value,
    /// The candidate's own tunnel's outbound ownership registry.
    its_registry: &'a OutboundRegistry,
    own_endpoints: &'a [ProfileEndpoint],
    its_endpoints: &'a [ProfileEndpoint],
    own_dns_index: &'a DnsHostViewIndex,
    its_dns_index: &'a DnsHostViewIndex,
    retained: &'a [RetainedOutbound],
    restart_reasons: &'a mut Vec<RestartReason>,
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
        self.own_dns_index.view_for(self.own_endpoints, own_index)
            == self.its_dns_index.view_for(self.its_endpoints, its_index)
    }

    /// The tag in the running tunnel of the candidate's outbound `tag`: the tunnel's own
    /// non-reserved, compatible-domain outbound of that tag when their full effective settings
    /// (including DNS view and dialers) match, or a copy placed through [`OutboundRegistry`] that
    /// compatible rule sets share. Never reuses permanently reserved `DefaultPrimary` or
    /// `Recovery` tags (F1). A DNS outbound is never copied: the tunnel's answers for every rule
    /// set, with each one's settings.
    fn place(
        &mut self,
        tag: &str,
        ownership: RuleReferenceOwnership,
        depth: usize,
    ) -> Result<String, &'static str> {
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
            self.place(&dependency, RuleReferenceOwnership::Default, depth + 1)?;
        }
        // One that dials through a copy differs from the tunnel's own by its dialer's name.
        rename_dependencies(&mut outbound, &self.renamed);
        let is_dns = outbound["protocol"] == "dns";
        let source_domain = match self.its_registry.entry(tag).map(|entry| entry.domain) {
            Some(OwnershipDomain::DefaultPrimary | OwnershipDomain::Recovery) => match ownership {
                RuleReferenceOwnership::PerApp => OwnershipDomain::PerApp,
                RuleReferenceOwnership::PolicyFixed => OwnershipDomain::PolicyFixed,
                RuleReferenceOwnership::PolicyGroup => OwnershipDomain::PolicyGroup,
                RuleReferenceOwnership::Default | RuleReferenceOwnership::ExplicitNonDefault => {
                    OwnershipDomain::Helper
                }
            },
            Some(domain) => domain,
            None => OwnershipDomain::Helper,
        };
        let its_effective = if source_domain == OwnershipDomain::PolicyFixed
            && let Some(its_entry) = self.its_registry.entry(tag)
        {
            its_entry.effective.clone()
        } else {
            let eff_ip = self
                .its_registry
                .entry(tag)
                .map(|entry| entry.effective.preferred_ip())
                .unwrap_or(PreferredIp::Automatic);
            let its_dns_view = self.its_dns_index.view_for(self.its_endpoints, its_index);
            EffectiveOutboundConfig::new(outbound.clone(), eff_ip, its_dns_view, BTreeMap::new())
                .map_err(|_| "invalid")?
        };

        if let Some((held_index, held)) = self
            .outbounds
            .iter()
            .enumerate()
            .find(|(_, held)| held["tag"] == tag)
        {
            if is_dns {
                if !self.registry.is_reserved(tag) {
                    if *held == outbound && self.same_helper_endpoints(held_index, its_index) {
                        self.renamed.insert(tag.to_owned(), tag.to_owned());
                        return Ok(tag.to_owned());
                    }
                    let rest = |outbound: &Value| {
                        let mut rest = outbound.clone();
                        rest.as_object_mut().map(|rest| rest.remove("settings"));
                        rest
                    };
                    if rest(held) == rest(&outbound) {
                        self.dns_outbounds
                            .insert(tag.to_owned(), outbound["settings"].take());
                        self.renamed.insert(tag.to_owned(), tag.to_owned());
                        return Ok(tag.to_owned());
                    }
                }
            } else if self
                .registry
                .find_reusable_by_tag(tag, source_domain, &its_effective)
                .is_some()
                && *held == outbound
                && (source_domain == OwnershipDomain::PolicyFixed
                    || self.same_helper_endpoints(held_index, its_index))
            {
                self.renamed.insert(tag.to_owned(), tag.to_owned());
                return Ok(tag.to_owned());
            }
        }
        if is_dns {
            return Err("dnsOutbound");
        }

        let placed_eps = placed_endpoints_for_outbound(
            self.its_endpoints,
            its_index,
            Some(self.outbounds.len()),
        );
        let name = match source_domain {
            OwnershipDomain::PerApp => {
                let req = PlacementRequest::new(
                    OwnershipDomain::PerApp,
                    its_effective,
                    LogicalOwner::PerApp {
                        process: format!("rule-set:{tag}"),
                    },
                    placed_eps,
                );
                self.registry
                    .reconcile_retained_step(&[req], self.retained, self.restart_reasons)
                    .map_err(registry_error_to_reason)?
                    .into_iter()
                    .next()
                    .ok_or("invalid")?
            }
            OwnershipDomain::PolicyFixed => {
                let req = PlacementRequest::new(
                    OwnershipDomain::PolicyFixed,
                    its_effective,
                    LogicalOwner::PolicyFixed {
                        rule_id: format!("rule-set:{tag}"),
                        server_slot: 0,
                    },
                    placed_eps,
                );
                self.registry
                    .reconcile_retained_step(&[req], self.retained, self.restart_reasons)
                    .map_err(registry_error_to_reason)?
                    .into_iter()
                    .next()
                    .ok_or("invalid")?
            }
            OwnershipDomain::PolicyGroup => {
                let req = PlacementRequest::new(
                    OwnershipDomain::PolicyGroup,
                    its_effective,
                    LogicalOwner::PolicyGroupMember {
                        group_slot: 0,
                        member_slot: 0,
                        server_slot: 0,
                    },
                    placed_eps,
                );
                self.registry
                    .reconcile_retained_step(&[req], self.retained, self.restart_reasons)
                    .map_err(registry_error_to_reason)?
                    .into_iter()
                    .next()
                    .ok_or("invalid")?
            }
            OwnershipDomain::Helper
            | OwnershipDomain::Provider
            | OwnershipDomain::DefaultPrimary
            | OwnershipDomain::Recovery => self
                .registry
                .place_rule_set_helper(its_effective, placed_eps)
                .map_err(registry_error_to_reason)?,
        };
        let already_materialized = self
            .outbounds
            .iter()
            .any(|held| held["tag"] == name.as_str());
        if !already_materialized {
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
