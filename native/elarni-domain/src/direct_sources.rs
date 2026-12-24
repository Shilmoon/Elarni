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

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::closed::{closed_input, closed_text};
use crate::compiler::{PER_APP_RULE_PREFIX, fallback_rule};
use crate::geodata::ListKind;
use crate::outbound_registry::{POLICY_RULE_PREFIX, RULE_SET_HELPER_ROLE_SEGMENT};
use crate::policy::some_non_null;
use crate::policy_manifest::{
    MAX_MANIFEST_GROUPS, MAX_MANIFEST_OWNERS, PRIMARY_FAILOVER_BALANCER, PolicyGroupLiveChoice,
    PolicyManifest, fold_key, folded_entry, has_duplicate_folded_keys, has_policy_prefix_fold,
};
use crate::profile::{outbound_dependencies_all, selected_tags};
use crate::routing_explain::{
    Lookup, ProfileLists, Target, check_target, network_rules_take, site_matches,
};

/// Maximum entries accepted in `failedOutbounds` or `manualGroups`.
pub(crate) const MAX_DIRECT_SOURCE_GROUPS: usize = 1_024;

closed_input!(
    DirectSourcesGroupState,
    DirectSourcesLiveState,
    UnpreparedMemberRef,
    ManualGroupSpec,
);
closed_text!(LiveGroupSelectionState);

/// Live selection state of one managed policy group (PR 23 `directSources` v2).
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(remote = "Self", rename_all = "camelCase")]
pub(crate) enum LiveGroupSelectionState {
    Active,
    Blocked,
    Unknown,
}

/// Live selection override for one declared `PolicyGroupManifest` slot.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq)]
#[serde(remote = "Self", rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct DirectSourcesGroupState {
    pub(crate) slot: u32,
    pub(crate) state: LiveGroupSelectionState,
    #[serde(default, deserialize_with = "some_non_null")]
    pub(crate) active_member: Option<u32>,
}

/// Optional live session state supplied to v2 `directSources`.
#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq)]
#[serde(remote = "Self", rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct DirectSourcesLiveState {
    #[serde(default)]
    pub(crate) groups: Vec<DirectSourcesGroupState>,
    #[serde(default, deserialize_with = "some_non_null")]
    pub(crate) active_rule_set: Option<String>,
    #[serde(default)]
    pub(crate) recovery_state_unknown: bool,
}

impl DirectSourcesLiveState {
    pub(crate) fn validate(
        &self,
        manifest: Option<&PolicyManifest>,
        config: &Value,
    ) -> Result<(), &'static str> {
        if self.groups.len() > MAX_MANIFEST_GROUPS {
            return Err("liveState.groups exceeds limit");
        }
        if self.recovery_state_unknown && self.active_rule_set.is_some() {
            return Err("liveState.activeRuleSet conflicts with recoveryStateUnknown");
        }
        if let Some(ref set_name) = self.active_rule_set {
            if set_name.is_empty() || set_name.chars().any(char::is_control) {
                return Err("invalid liveState.activeRuleSet");
            }
            let exists = rule_sets_array(config).into_iter().flatten().any(|set| {
                set.as_object()
                    .and_then(|obj| folded_entry(obj, "name"))
                    .and_then(Value::as_str)
                    == Some(set_name.as_str())
            });
            if !exists {
                return Err("unknown liveState.activeRuleSet");
            }
        }
        let mut seen_slots = BTreeSet::new();
        for entry in &self.groups {
            if !seen_slots.insert(entry.slot) {
                return Err("duplicate slot in liveState.groups");
            }
            match (entry.state, entry.active_member) {
                (LiveGroupSelectionState::Active, Some(_))
                | (LiveGroupSelectionState::Blocked | LiveGroupSelectionState::Unknown, None) => {}
                _ => return Err("invalid activeMember for liveState group state"),
            }
            if let Some(manifest) = manifest {
                let Some(group) = manifest.group_by_slot(entry.slot) else {
                    return Err("unknown group slot in liveState.groups");
                };
                if let Some(member) = entry.active_member
                    && (member as usize) >= group.members.len()
                {
                    return Err("out-of-range activeMember in liveState.groups");
                }
            }
        }
        Ok(())
    }

    fn choice_for(&self, group_slot: u32) -> Option<PolicyGroupLiveChoice> {
        self.groups
            .iter()
            .find(|g| g.slot == group_slot)
            .map(|g| match g.state {
                LiveGroupSelectionState::Active => {
                    PolicyGroupLiveChoice::Active(g.active_member.unwrap_or(u32::MAX))
                }
                LiveGroupSelectionState::Blocked => PolicyGroupLiveChoice::Blocked,
                LiveGroupSelectionState::Unknown => PolicyGroupLiveChoice::Unknown,
            })
    }
}

/// Identifies one policy group member `(group, member)` treated as unprepared/blocked.
#[derive(Clone, Copy, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd)]
#[serde(remote = "Self", rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct UnpreparedMemberRef {
    pub(crate) group: u32,
    pub(crate) member: u32,
}

pub(crate) fn validate_unprepared_members(
    items: &[UnpreparedMemberRef],
    manifest: Option<&PolicyManifest>,
) -> Result<BTreeSet<(u32, u32)>, &'static str> {
    if items.len() > MAX_MANIFEST_OWNERS {
        return Err("unpreparedMembers exceeds limit");
    }
    let mut set = BTreeSet::new();
    for item in items {
        if let Some(manifest) = manifest {
            let Some(group) = manifest.group_by_slot(item.group) else {
                return Err("unknown group slot in unpreparedMembers");
            };
            if (item.member as usize) >= group.members.len() {
                return Err("out-of-range member slot in unpreparedMembers");
            }
        }
        set.insert((item.group, item.member));
    }
    Ok(set)
}

/// Optional manual provider group spec passed beside a compiled/prepared config.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq)]
#[serde(remote = "Self", rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct ManualGroupSpec {
    pub(crate) name: String,
    pub(crate) options: Vec<String>,
    pub(crate) selected: String,
}

/// Inactive manual alternatives preserved from provider `elarniGroups` (or `manualGroups`).
#[derive(Clone, Default)]
pub(crate) struct ManualAlternatives {
    /// Group outbound tag -> transitive inactive leaf outbound tags still in `config["outbounds"]`.
    pub(crate) group_alt_tags: BTreeMap<String, Vec<String>>,
    /// Compiled outbound tags (e.g. admitted failover members) whose pre-compile manual group had
    /// an inactive Direct option that was not copied into `config["outbounds"]`.
    pub(crate) direct_alt_tags: BTreeSet<String>,
}

impl ManualAlternatives {
    fn has_direct_alt(&self, tag: &str, ends: &Ends<'_>, failed: &BTreeSet<String>) -> bool {
        if failed.contains(tag) {
            return false;
        }
        if self.direct_alt_tags.contains(tag) {
            return true;
        }
        self.group_alt_tags.get(tag).is_some_and(|alts| {
            alts.iter().any(|alt| {
                !failed.contains(alt.as_str())
                    && (ends.primary.get(alt.as_str()) == Some(&None)
                        || ends.mixed.contains(alt.as_str()))
            })
        })
    }

    fn alt_tags_in<'a>(
        &self,
        tag: &str,
        outbounds: &BTreeMap<&'a str, &'a Value>,
        failed: &BTreeSet<String>,
    ) -> Vec<&'a str> {
        if failed.contains(tag) {
            return Vec::new();
        }
        self.group_alt_tags
            .get(tag)
            .into_iter()
            .flatten()
            .filter(|alt| !failed.contains(alt.as_str()))
            .filter_map(|alt| outbounds.get_key_value(alt.as_str()).map(|(&k, _)| k))
            .collect()
    }
}

/// Supplemental manifest, live state, Strict DNS, preparation, and manual-group context for
/// [`direct_sources_with_context`].
#[derive(Default)]
pub(crate) struct DirectSourcesContext<'a> {
    pub(crate) policy_manifest: Option<&'a PolicyManifest>,
    pub(crate) failover: Option<&'a crate::profile::ProfileFailover>,
    pub(crate) live_state: Option<&'a DirectSourcesLiveState>,
    pub(crate) system_dns_unavailable: bool,
    pub(crate) failed_outbounds: BTreeSet<String>,
    pub(crate) unprepared_members: BTreeSet<(u32, u32)>,
    pub(crate) manual_alternatives: ManualAlternatives,
    /// Precomputed verified blackhole `blockTag` for the target config (`Some(tag)` avoids
    /// rescanning `config["outbounds"]` across manual-group validation and recovery views).
    pub(crate) verified_block_tag: Option<Option<&'a str>>,
}

/// The leaf options each group reaches through any groups it names, without the active one. The
/// groups and leaves a group names are bits, so groups that all name one another take milliseconds
/// to follow instead of seconds.
fn collect_manual_group_alternatives(
    groups: &[(&str, Vec<&str>, &str)],
) -> BTreeMap<String, Vec<String>> {
    fn set(bits: &mut [u64], index: usize) {
        bits[index / 64] |= 1 << (index % 64);
    }
    let group_index: BTreeMap<&str, usize> = groups
        .iter()
        .enumerate()
        .map(|(index, (name, _, _))| (*name, index))
        .collect();
    let leaves: BTreeSet<&str> = groups
        .iter()
        .flat_map(|(_, options, _)| options.iter().copied())
        .filter(|option| !group_index.contains_key(option))
        .collect();
    let leaf_index: BTreeMap<&str, usize> = leaves
        .iter()
        .enumerate()
        .map(|(index, leaf)| (*leaf, index))
        .collect();
    let no_groups = vec![0u64; groups.len().div_ceil(64)];
    let no_leaves = vec![0u64; leaves.len().div_ceil(64)];
    let named: Vec<(Vec<u64>, Vec<u64>)> = groups
        .iter()
        .map(|(_, options, _)| {
            let (mut inner, mut own) = (no_groups.clone(), no_leaves.clone());
            for option in options {
                if let Some(&index) = group_index.get(option) {
                    set(&mut inner, index);
                } else if let Some(&index) = leaf_index.get(option) {
                    set(&mut own, index);
                }
            }
            (inner, own)
        })
        .collect();
    let selected: BTreeMap<&str, &str> =
        groups.iter().map(|(name, _, sel)| (*name, *sel)).collect();
    let mut result = BTreeMap::new();
    for (&name, &start) in &group_index {
        // Resolve the currently active leaf (guarded against any cycle).
        let mut active = name;
        let mut seen_active = BTreeSet::new();
        while let Some(&next) = selected.get(active) {
            if !seen_active.insert(active) {
                break;
            }
            active = next;
        }
        let (mut visited, mut found) = (no_groups.clone(), no_leaves.clone());
        set(&mut visited, start);
        let mut stack = vec![start];
        while let Some(group) = stack.pop() {
            let (inner, own) = &named[group];
            for (found, own) in found.iter_mut().zip(own) {
                *found |= own;
            }
            for (word, (visited, inner)) in visited.iter_mut().zip(inner).enumerate() {
                let mut unvisited = inner & !*visited;
                *visited |= inner;
                while unvisited != 0 {
                    stack.push(word * 64 + unvisited.trailing_zeros() as usize);
                    unvisited &= unvisited - 1;
                }
            }
        }
        let alts: Vec<String> = leaves
            .iter()
            .enumerate()
            .filter(|&(index, &leaf)| found[index / 64] >> (index % 64) & 1 == 1 && leaf != active)
            .map(|(_, leaf)| (*leaf).to_owned())
            .collect();
        if !alts.is_empty() {
            result.insert(name.to_owned(), alts);
        }
    }
    result
}

/// Extracts inactive manual alternatives from a pre-compiled provider profile's `elarniGroups`
/// before `apply_group_selections` strips them.
pub(crate) fn extract_profile_manual_alternatives(profile: &Value) -> ManualAlternatives {
    let Some(groups) = profile.get("elarniGroups").and_then(Value::as_array) else {
        return ManualAlternatives::default();
    };
    if groups.len() > MAX_DIRECT_SOURCE_GROUPS {
        return ManualAlternatives::default();
    }
    let mut parsed: Vec<(&str, Vec<&str>, &str)> = Vec::new();
    for item in groups {
        let Some(obj) = item.as_object() else {
            continue;
        };
        if obj.get("type").and_then(Value::as_str) != Some("select") {
            continue;
        }
        let (Some(name), Some(sel), Some(opts_arr)) = (
            obj.get("name")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty()),
            obj.get("selected")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty()),
            obj.get("options").and_then(Value::as_array),
        ) else {
            continue;
        };
        if opts_arr.is_empty() || opts_arr.len() > MAX_DIRECT_SOURCE_GROUPS {
            continue;
        }
        let Some(opts) = opts_arr
            .iter()
            .map(Value::as_str)
            .collect::<Option<Vec<_>>>()
        else {
            continue;
        };
        if !opts.contains(&sel)
            || has_policy_prefix_fold(name)
            || name.eq_ignore_ascii_case(PRIMARY_FAILOVER_BALANCER)
            || has_policy_prefix_fold(sel)
            || sel.eq_ignore_ascii_case(PRIMARY_FAILOVER_BALANCER)
        {
            continue;
        }
        let filtered_opts: Vec<&str> = opts
            .into_iter()
            .filter(|opt| {
                !has_policy_prefix_fold(opt) && !opt.eq_ignore_ascii_case(PRIMARY_FAILOVER_BALANCER)
            })
            .collect();
        if filtered_opts.is_empty() {
            continue;
        }
        parsed.push((name, filtered_opts, sel));
    }
    ManualAlternatives {
        group_alt_tags: collect_manual_group_alternatives(&parsed),
        direct_alt_tags: BTreeSet::new(),
    }
}

fn starts_with_ignore_ascii_case(text: &str, prefix: &str) -> bool {
    text.len() >= prefix.len()
        && text
            .as_bytes()
            .get(..prefix.len())
            .is_some_and(|head| head.eq_ignore_ascii_case(prefix.as_bytes()))
}

fn outbound_is_blackhole_only(config: &Value, tag: &str) -> bool {
    let Some(outbounds) = config
        .as_object()
        .and_then(|root| folded_entry(root, "outbounds"))
        .and_then(Value::as_array)
    else {
        return false;
    };
    let mut matched = false;
    for ob in outbounds {
        let Some(obj) = ob.as_object() else {
            continue;
        };
        if folded_entry(obj, "tag").and_then(Value::as_str) != Some(tag) {
            continue;
        }
        matched = true;
        if !folded_entry(obj, "protocol")
            .and_then(Value::as_str)
            .is_some_and(|p| p.eq_ignore_ascii_case("blackhole"))
        {
            return false;
        }
    }
    matched
}

fn policy_marker_block_tag(config: &Value) -> Option<&str> {
    let root = config.as_object()?;
    let marker = folded_entry(root, "elarnipolicy")?.as_object()?;
    let tag = folded_entry(marker, "blocktag")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())?;
    outbound_is_blackhole_only(config, tag).then_some(tag)
}

pub(crate) fn effective_block_tag<'a>(
    config: &'a Value,
    manifest: Option<&'a PolicyManifest>,
) -> Option<&'a str> {
    manifest
        .map(|m| m.block_tag.as_str())
        .filter(|tag| outbound_is_blackhole_only(config, tag))
        .or_else(|| policy_marker_block_tag(config))
}

fn is_policy_reserved_tag(
    tag: &str,
    block_tag: Option<&str>,
    manifest: Option<&PolicyManifest>,
) -> bool {
    has_policy_prefix_fold(tag)
        || block_tag == Some(tag)
        || manifest.is_some_and(|m| {
            m.block_tag == tag
                || m.groups
                    .iter()
                    .any(|g| g.balancer == tag || g.members.iter().any(|member| member.tag == tag))
        })
}

fn strip_generated_elarni_prefix(tag: &str) -> Option<(&str, &str)> {
    const FALLBACK_PREFIXES: [&str; 18] = [
        "x-elarni-",
        "p-elarni-",
        "z-elarni-",
        "m-elarni-",
        "r-elarni-",
        "k-elarni-",
        "n-elarni-",
        "q-elarni-",
        "0-elarni-",
        "1-elarni-",
        "2-elarni-",
        "3-elarni-",
        "4-elarni-",
        "5-elarni-",
        "6-elarni-",
        "7-elarni-",
        "8-elarni-",
        "9-elarni-",
    ];
    for fallback in FALLBACK_PREFIXES {
        if starts_with_ignore_ascii_case(tag, fallback) {
            return Some((&tag[..fallback.len()], &tag[fallback.len()..]));
        }
    }
    if starts_with_ignore_ascii_case(tag, "elarni") {
        let rest = &tag["elarni".len()..];
        let digits = rest.bytes().take_while(|b| b.is_ascii_digit()).count();
        if rest.as_bytes().get(digits) == Some(&b'-') {
            let prefix_len = "elarni".len() + digits + 1;
            return Some((&tag[..prefix_len], &tag[prefix_len..]));
        }
    }
    None
}

fn detected_generated_prefix(config: &Value) -> Option<&str> {
    let inbounds = config
        .as_object()
        .and_then(|root| folded_entry(root, "inbounds"))
        .and_then(Value::as_array)?;
    for ib in inbounds {
        let Some(tag) = ib
            .as_object()
            .and_then(|obj| folded_entry(obj, "tag"))
            .and_then(Value::as_str)
        else {
            continue;
        };
        if let Some((ns_prefix, suffix)) = strip_generated_elarni_prefix(tag)
            && ["in", "tun", "socks", "dns-in", "dns-client"]
                .iter()
                .any(|known| suffix.eq_ignore_ascii_case(known))
        {
            return Some(ns_prefix);
        }
    }
    None
}

fn is_reserved_elarni_helper_tag(tag: &str) -> bool {
    if tag.eq_ignore_ascii_case(PRIMARY_FAILOVER_BALANCER)
        || starts_with_ignore_ascii_case(tag, PER_APP_RULE_PREFIX)
    {
        return true;
    }
    let Some((_, suffix)) = strip_generated_elarni_prefix(tag) else {
        return false;
    };
    [
        "direct",
        "block",
        "proxy",
        "provider",
        "dns",
        "dns-forward",
        "dns-proxy",
        "dns-reentry",
        "failover",
        "policy-block",
    ]
    .iter()
    .any(|reserved| suffix.eq_ignore_ascii_case(reserved))
        || [
            "app-",
            "dns-bootstrap-",
            "failover-",
            "set-",
            "frag-",
            "fragment-",
            "policy-",
        ]
        .iter()
        .any(|reserved| starts_with_ignore_ascii_case(suffix, reserved))
}

fn is_reserved_manual_group_tag(
    tag: &str,
    prefix: &str,
    detected_prefix: Option<&str>,
    block_tag: Option<&str>,
    manifest: Option<&PolicyManifest>,
) -> bool {
    is_policy_reserved_tag(tag, block_tag, manifest)
        || is_reserved_elarni_helper_tag(tag)
        || starts_with_ignore_ascii_case(tag, prefix)
        || detected_prefix.is_some_and(|detected| starts_with_ignore_ascii_case(tag, detected))
}

/// Validates and converts caller-supplied `manualGroups` specs for prepared-config analysis.
/// Rejects reserved policy tags (`elarni-policy-*`, `blockTag`, manifest tags) and Elarni helper
/// tags in both group names and options so manual metadata can never repurpose a forced blackhole
/// or managed outbound.
pub(crate) fn extract_manual_group_specs(
    specs: &[ManualGroupSpec],
    config: &Value,
    prefix: &str,
    manifest: Option<&PolicyManifest>,
    verified_block_tag: Option<Option<&str>>,
) -> Result<ManualAlternatives, &'static str> {
    if specs.len() > MAX_DIRECT_SOURCE_GROUPS {
        return Err("manualGroups exceeds limit");
    }
    let block_tag = verified_block_tag.unwrap_or_else(|| effective_block_tag(config, manifest));
    let detected_prefix = detected_generated_prefix(config);
    let tags: BTreeSet<&str> = config["outbounds"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|o| o["tag"].as_str().filter(|s| !s.is_empty()))
        .collect();
    let mut names = BTreeSet::new();
    let mut parsed: Vec<(&str, Vec<&str>, &str)> = Vec::with_capacity(specs.len());
    for spec in specs {
        if spec.name.is_empty()
            || spec.name.chars().any(char::is_control)
            || is_reserved_manual_group_tag(
                &spec.name,
                prefix,
                detected_prefix,
                block_tag,
                manifest,
            )
            || spec.options.is_empty()
            || spec.options.len() > MAX_DIRECT_SOURCE_GROUPS
            || !spec.options.iter().any(|o| o == &spec.selected)
            || !tags.contains(spec.name.as_str())
            || spec.options.iter().any(|o| {
                o.chars().any(char::is_control)
                    || !tags.contains(o.as_str())
                    || is_reserved_manual_group_tag(o, prefix, detected_prefix, block_tag, manifest)
            })
            || !names.insert(spec.name.as_str())
        {
            return Err("invalid manualGroups entry");
        }
        parsed.push((
            spec.name.as_str(),
            spec.options.iter().map(String::as_str).collect(),
            spec.selected.as_str(),
        ));
    }
    let edges: BTreeMap<&str, Vec<&str>> = parsed
        .iter()
        .map(|(name, opts, _)| {
            let next: Vec<&str> = opts
                .iter()
                .copied()
                .filter(|opt| names.contains(opt))
                .collect();
            (*name, next)
        })
        .collect();
    if crate::policy::validate_acyclic_group_graph(&edges).is_err() {
        return Err("cycle in manualGroups");
    }
    Ok(ManualAlternatives {
        group_alt_tags: collect_manual_group_alternatives(&parsed),
        direct_alt_tags: BTreeSet::new(),
    })
}

/// Returns whether a pre-compiled provider profile declares any manual `elarniGroups` select
/// groups with at least one inactive alternative.
pub(crate) fn profile_has_manual_groups(profile: &Value) -> bool {
    !extract_profile_manual_alternatives(profile)
        .group_alt_tags
        .is_empty()
}

/// Returns whether a `failoverServers` profile has an inactive manual Direct alternative on its
/// first outbound (`outbounds[0]`, the only outbound `failover_outbound` installs).
pub(crate) fn profile_first_outbound_has_manual_direct_alternative(server: &Value) -> bool {
    let manual = extract_profile_manual_alternatives(server);
    if manual.group_alt_tags.is_empty() {
        return false;
    }
    let Some(outbounds_arr) = server.get("outbounds").and_then(Value::as_array) else {
        return false;
    };
    let Some(first_tag) = outbounds_arr.first().and_then(|o| o["tag"].as_str()) else {
        return false;
    };
    let outbounds: BTreeMap<&str, &Value> = outbounds_arr
        .iter()
        .filter_map(|o| Some((o["tag"].as_str()?, o)))
        .collect();
    let empty_failed = BTreeSet::new();
    let ends = ends(
        &outbounds,
        &empty_failed,
        &manual,
        effective_block_tag(server, None),
        None,
    );
    ends.mixed.contains(first_tag) || manual.has_direct_alt(first_tag, &ends, &empty_failed)
}

fn canonical_field<'a>(
    obj: &'a serde_json::Map<String, Value>,
    canonical: &str,
) -> Result<Option<&'a Value>, &'static str> {
    let folded = fold_key(canonical);
    for (key, value) in obj {
        if fold_key(key) == folded {
            if key != canonical {
                return Err("non-canonical config key casing");
            }
            return Ok(Some(value));
        }
    }
    Ok(None)
}

fn validate_optional_string<'a>(
    val: Option<&'a Value>,
    allow_null: bool,
    allow_empty: bool,
    err: &'static str,
) -> Result<Option<&'a str>, &'static str> {
    match val {
        None => Ok(None),
        Some(Value::Null) if allow_null => Ok(None),
        Some(Value::String(s))
            if (allow_empty || !s.is_empty()) && !s.chars().any(char::is_control) =>
        {
            Ok(Some(s.as_str()))
        }
        _ => Err(err),
    }
}

fn validate_routing_section(routing: &Value) -> Result<(), &'static str> {
    let Some(obj) = routing.as_object() else {
        return Err("routing must be a JSON object");
    };
    validate_optional_string(
        canonical_field(obj, "domainStrategy")?,
        true,
        true,
        "invalid routing.domainStrategy",
    )?;
    if let Some(rules_val) = canonical_field(obj, "rules")?
        && !rules_val.is_null()
    {
        let Some(rules) = rules_val.as_array() else {
            return Err("routing.rules must be an array");
        };
        for rule in rules {
            let Some(rule_obj) = rule.as_object() else {
                return Err("routing rule must be an object");
            };
            for field in ["outboundtag", "balancertag", "ruletag"] {
                if let Some(v) = folded_entry(rule_obj, field)
                    && !v.is_null()
                    && !v.is_string()
                {
                    return Err("invalid routing rule target");
                }
            }
            if let Some(v) = folded_entry(rule_obj, "fallback")
                && !v.is_null()
                && !v.is_boolean()
            {
                return Err("invalid routing rule fallback");
            }
        }
    }
    if let Some(balancers_val) = canonical_field(obj, "balancers")?
        && !balancers_val.is_null()
    {
        let Some(balancers) = balancers_val.as_array() else {
            return Err("routing.balancers must be an array");
        };
        let mut seen_tags = BTreeSet::new();
        for balancer in balancers {
            let Some(b_obj) = balancer.as_object() else {
                return Err("routing balancer must be an object");
            };
            let Some(tag) = validate_optional_string(
                canonical_field(b_obj, "tag")?,
                false,
                false,
                "invalid balancer tag",
            )?
            else {
                return Err("balancer tag is required");
            };
            if !seen_tags.insert(tag) {
                return Err("duplicate balancer tag");
            }
            validate_optional_string(
                canonical_field(b_obj, "fallbackTag")?,
                true,
                true,
                "invalid balancer fallbackTag",
            )?;
            if let Some(sel) = canonical_field(b_obj, "selector")?
                && !sel.is_null()
            {
                let valid = match sel {
                    Value::String(_) => true,
                    Value::Array(items) => items.iter().all(Value::is_string),
                    _ => false,
                };
                if !valid {
                    return Err("invalid balancer selector");
                }
            }
            if let Some(strat) = canonical_field(b_obj, "strategy")?
                && !strat.is_null()
            {
                let Some(s_obj) = strat.as_object() else {
                    return Err("invalid balancer strategy");
                };
                validate_optional_string(
                    canonical_field(s_obj, "type")?,
                    true,
                    true,
                    "invalid balancer strategy type",
                )?;
            }
        }
    }
    Ok(())
}

fn validate_dns_section(dns: &Value) -> Result<(), &'static str> {
    let Some(obj) = dns.as_object() else {
        return Err("dns must be a JSON object");
    };
    validate_optional_string(canonical_field(obj, "tag")?, true, true, "invalid dns.tag")?;
    if let Some(hosts) = canonical_field(obj, "hosts")?
        && !hosts.is_null()
        && !hosts.is_object()
    {
        return Err("dns.hosts must be an object");
    }
    if let Some(servers_val) = canonical_field(obj, "servers")?
        && !servers_val.is_null()
    {
        let Some(servers) = servers_val.as_array() else {
            return Err("dns.servers must be an array");
        };
        for server in servers {
            match server {
                Value::String(s) if !s.is_empty() => {}
                Value::Object(s_obj) => {
                    if validate_optional_string(
                        canonical_field(s_obj, "address")?,
                        false,
                        false,
                        "invalid dns server address",
                    )?
                    .is_none()
                    {
                        return Err("dns server address is required");
                    }
                    if let Some(p) = canonical_field(s_obj, "port")?
                        && !p.is_null()
                        && p.as_u64().is_none()
                    {
                        return Err("invalid dns server port");
                    }
                    validate_optional_string(
                        canonical_field(s_obj, "tag")?,
                        true,
                        true,
                        "invalid dns server tag",
                    )?;
                }
                _ => return Err("invalid dns.servers entry"),
            }
        }
    }
    if let Some(sys) = canonical_field(obj, "systemLookup")?
        && !sys.is_null()
    {
        let Some(sys_obj) = sys.as_object() else {
            return Err("dns.systemLookup must be an object");
        };
        if let Some(domains_val) = canonical_field(sys_obj, "domains")?
            && !domains_val.is_null()
        {
            let Some(domains) = domains_val.as_array() else {
                return Err("dns.systemLookup.domains must be an array");
            };
            if domains.iter().any(|d| !d.is_string()) {
                return Err("invalid dns.systemLookup.domains entry");
            }
        }
    }
    Ok(())
}

fn validate_sockopt_and_tls(obj: &serde_json::Map<String, Value>) -> Result<(), &'static str> {
    if let Some(sockopt) = canonical_field(obj, "sockopt")?
        && !sockopt.is_null()
    {
        let Some(so_obj) = sockopt.as_object() else {
            return Err("outbound sockopt must be an object");
        };
        validate_optional_string(
            canonical_field(so_obj, "dialerProxy")?,
            true,
            true,
            "invalid dialerProxy",
        )?;
    }
    if let Some(tls) = canonical_field(obj, "tlsSettings")?
        && !tls.is_null()
    {
        let Some(tls_obj) = tls.as_object() else {
            return Err("outbound tlsSettings must be an object");
        };
        if let Some(ech) = canonical_field(tls_obj, "echSockopt")?
            && !ech.is_null()
        {
            let Some(ech_obj) = ech.as_object() else {
                return Err("outbound echSockopt must be an object");
            };
            validate_optional_string(
                canonical_field(ech_obj, "dialerProxy")?,
                true,
                true,
                "invalid echSockopt dialerProxy",
            )?;
        }
    }
    Ok(())
}

/// Structurally validates a prepared Xray config passed to `directSources` (`config` or
/// `configUtf8`), independently of whether a `policyManifest` is present. Rejects recursive
/// duplicate case-folded keys, non-canonical section/field key casing, and invalid types for
/// `outbounds`, `inbounds`, `routing`, `dns`, `observatory`, `elarniRuleSets`, and `elarniPolicy`.
pub(crate) fn validate_prepared_config(config: &Value) -> Result<(), &'static str> {
    let Some(root) = config.as_object() else {
        return Err("config must be a JSON object");
    };
    if has_duplicate_folded_keys(config) {
        return Err("duplicate case-folded keys in config");
    }
    let Some(outbounds_val) = canonical_field(root, "outbounds")? else {
        return Err("config.outbounds is required");
    };
    let Some(outbounds) = outbounds_val.as_array() else {
        return Err("config.outbounds must be an array");
    };
    if outbounds.is_empty() {
        return Err("config.outbounds must not be empty");
    }
    let mut seen_outbounds = BTreeSet::new();
    for item in outbounds {
        let Some(ob) = item.as_object() else {
            return Err("outbound entry must be an object");
        };
        let Some(proto) = validate_optional_string(
            canonical_field(ob, "protocol")?,
            false,
            false,
            "invalid outbound protocol",
        )?
        else {
            return Err("outbound protocol is required");
        };
        let Some(tag) = validate_optional_string(
            canonical_field(ob, "tag")?,
            false,
            false,
            "invalid outbound tag",
        )?
        else {
            return Err("outbound tag is required");
        };
        if !seen_outbounds.insert(tag) {
            return Err("duplicate outbound tag");
        }
        if let Some(settings) = canonical_field(ob, "settings")?
            && !settings.is_null()
        {
            let Some(s_obj) = settings.as_object() else {
                return Err("outbound settings must be an object");
            };
            if proto.eq_ignore_ascii_case("loopback") {
                validate_optional_string(
                    canonical_field(s_obj, "inboundTag")?,
                    true,
                    true,
                    "invalid loopback inboundTag",
                )?;
            } else if proto.eq_ignore_ascii_case("dns") {
                validate_optional_string(
                    canonical_field(s_obj, "address")?,
                    true,
                    true,
                    "invalid dns outbound address",
                )?;
                validate_optional_string(
                    canonical_field(s_obj, "network")?,
                    true,
                    true,
                    "invalid dns outbound network",
                )?;
                if let Some(p) = canonical_field(s_obj, "port")?
                    && !p.is_null()
                    && p.as_u64().is_none()
                {
                    return Err("invalid dns outbound port");
                }
            }
        }
        if let Some(stream) = canonical_field(ob, "streamSettings")?
            && !stream.is_null()
        {
            let Some(ss_obj) = stream.as_object() else {
                return Err("outbound streamSettings must be an object");
            };
            validate_sockopt_and_tls(ss_obj)?;
            for transport_key in ["xhttpSettings", "splithttpSettings"] {
                if let Some(transport) = canonical_field(ss_obj, transport_key)?
                    && !transport.is_null()
                {
                    let Some(t_obj) = transport.as_object() else {
                        return Err("outbound transport settings must be an object");
                    };
                    if let Some(dl) = canonical_field(t_obj, "downloadSettings")?
                        && !dl.is_null()
                    {
                        let Some(dl_obj) = dl.as_object() else {
                            return Err("outbound downloadSettings must be an object");
                        };
                        validate_sockopt_and_tls(dl_obj)?;
                    }
                }
            }
        }
        if let Some(proxy) = canonical_field(ob, "proxySettings")?
            && !proxy.is_null()
        {
            let Some(p_obj) = proxy.as_object() else {
                return Err("outbound proxySettings must be an object");
            };
            validate_optional_string(
                canonical_field(p_obj, "tag")?,
                true,
                true,
                "invalid proxySettings.tag",
            )?;
        }
    }
    if let Some(inbounds_val) = canonical_field(root, "inbounds")? {
        let Some(inbounds) = inbounds_val.as_array() else {
            return Err("config.inbounds must be an array");
        };
        for item in inbounds {
            let Some(ib) = item.as_object() else {
                return Err("inbound entry must be an object");
            };
            if validate_optional_string(
                canonical_field(ib, "tag")?,
                false,
                false,
                "invalid inbound tag",
            )?
            .is_none()
            {
                return Err("inbound tag is required");
            }
            validate_optional_string(
                canonical_field(ib, "protocol")?,
                true,
                false,
                "invalid inbound protocol",
            )?;
            if let Some(settings) = canonical_field(ib, "settings")?
                && !settings.is_null()
                && !settings.is_object()
            {
                return Err("inbound settings must be an object");
            }
        }
    }
    if let Some(routing) = canonical_field(root, "routing")? {
        validate_routing_section(routing)?;
    }
    if let Some(dns) = canonical_field(root, "dns")? {
        validate_dns_section(dns)?;
    }
    for obs_key in ["observatory", "burstObservatory"] {
        if let Some(obs) = canonical_field(root, obs_key)?
            && !obs.is_null()
            && !obs.is_object()
        {
            return Err("observatory must be an object");
        }
    }
    if let Some(marker) = canonical_field(root, "elarniPolicy")?
        && !marker.is_object()
    {
        return Err("elarniPolicy must be an object");
    }
    if let Some(hosts) = canonical_field(root, "elarniFailoverHosts")?
        && !hosts.is_object()
    {
        return Err("elarniFailoverHosts must be an object");
    }
    if let Some(rule_sets) = canonical_field(root, "elarniRuleSets")? {
        let Some(rs_obj) = rule_sets.as_object() else {
            return Err("elarniRuleSets must be an object");
        };
        if let Some(start) = canonical_field(rs_obj, "start")?
            && !start.is_null()
        {
            let Some(start_obj) = start.as_object() else {
                return Err("elarniRuleSets.start must be an object");
            };
            for key in ["set", "balancer", "member"] {
                validate_optional_string(
                    canonical_field(start_obj, key)?,
                    true,
                    true,
                    "invalid elarniRuleSets.start field",
                )?;
            }
        }
        if let Some(sets_val) = canonical_field(rs_obj, "sets")?
            && !sets_val.is_null()
        {
            let Some(sets) = sets_val.as_array() else {
                return Err("elarniRuleSets.sets must be an array");
            };
            for set in sets {
                let Some(set_obj) = set.as_object() else {
                    return Err("elarniRuleSets.sets entry must be an object");
                };
                validate_optional_string(
                    canonical_field(set_obj, "name")?,
                    true,
                    true,
                    "invalid rule set name",
                )?;
                if let Some(members_val) = canonical_field(set_obj, "members")?
                    && !members_val.is_null()
                {
                    let Some(members) = members_val.as_array() else {
                        return Err("rule set members must be an array");
                    };
                    if members.iter().any(|m| !m.is_string()) {
                        return Err("invalid rule set member");
                    }
                }
                if let Some(rs_routing) = canonical_field(set_obj, "routing")?
                    && !rs_routing.is_null()
                {
                    validate_routing_section(rs_routing)?;
                }
                if let Some(rs_dns) = canonical_field(set_obj, "dns")?
                    && !rs_dns.is_null()
                {
                    validate_dns_section(rs_dns)?;
                }
                if let Some(dns_obs) = canonical_field(set_obj, "dnsOutbounds")?
                    && !dns_obs.is_null()
                {
                    let Some(map) = dns_obs.as_object() else {
                        return Err("rule set dnsOutbounds must be an object");
                    };
                    if map.values().any(|v| !v.is_object()) {
                        return Err("rule set dnsOutbounds entry must be an object");
                    }
                }
            }
        }
    }
    Ok(())
}

fn rule_sets_section(config: &Value) -> Option<&serde_json::Map<String, Value>> {
    let root = config.as_object()?;
    folded_entry(root, "elarnirulesets")?.as_object()
}

fn rule_sets_array(config: &Value) -> Option<&[Value]> {
    let section = rule_sets_section(config)?;
    folded_entry(section, "sets")?.as_array().map(Vec::as_slice)
}

fn rule_sets_start_set(config: &Value) -> Option<&str> {
    let section = rule_sets_section(config)?;
    let start = folded_entry(section, "start")?.as_object()?;
    folded_entry(start, "set")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
}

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

    pub(crate) fn merge_capped(&mut self, other: &Self, cap: Certainty) {
        for (&source, &certainty) in &other.0 {
            self.add(source, certainty.min(cap));
        }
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
pub(crate) fn strings(value: &Value) -> Option<Vec<&str>> {
    match value {
        Value::String(text) => Some(text.split(',').collect()),
        Value::Array(items) => items.iter().map(Value::as_str).collect(),
        _ => None,
    }
}

/// Which of tcp and udp a rule's networks name, read as the core reads them (infra/conf
/// common.go NetworkList: as a string list, each in lower case; any other name is no network
/// a connection has); None when they cannot be read.
pub(crate) fn networks(value: &Value) -> Option<BTreeSet<&'static str>> {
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
pub(crate) fn ports(value: &Value) -> Option<Vec<(u16, u16)>> {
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
    let h2c = crate::compiler::valid_h2c_dns_server(address);
    let Ok(url) = h2c.map_or_else(|| url::Url::parse(address), Ok) else {
        // A name: classic DNS over UDP.
        return Some(routed("udp", address, port.unwrap_or(53)));
    };
    let host = url.host_str().unwrap_or("");
    Some(match url.scheme().to_ascii_lowercase().as_str() {
        "https" | "h2c" => routed("tcp", host, url.port().unwrap_or(443)),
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
pub(crate) struct Rule<'a>(pub(crate) BTreeMap<String, &'a Value>);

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

    pub(crate) fn text(&self, key: &str) -> Option<&'a str> {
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
    pub(crate) fn from(&self, inbound: Option<&str>) -> Option<bool> {
        let Some(tags) = self.0.get("inboundtag") else {
            return Some(true);
        };
        let tags = strings(tags)?;
        Some(inbound.is_some_and(|inbound| !inbound.is_empty() && tags.contains(&inbound)))
    }

    /// Whether it takes every connection of an inbound it is for; None when a field cannot be
    /// read.
    pub(crate) fn whole(&self) -> Option<bool> {
        self.whole_but(|_, _| false)
    }

    /// [Self::whole] without the fields that are no condition by [aside].
    pub(crate) fn whole_but(&self, aside: impl Fn(&str, &Value) -> bool) -> Option<bool> {
        any(self.0.iter().map(|(key, value)| match key.as_str() {
            "type" | "outboundtag" | "balancertag" | "ruletag" | "fallback" | "inboundtag" => {
                Some(false)
            }
            key if aside(key, value) => Some(false),
            "network" => networks(value).map(|set| set.len() < 2),
            "port" => ports(value).map(|_| true),
            "ip" | "domain" | "domains" | "protocol" | "process" => strings(value).map(|_| true),
            "attrs" => value.is_object().then_some(true),
            _ => None,
        }))
        .map(|partial| !partial)
    }

    /// Certain when it surely takes something: all fields are readable matchers (no unknown or
    /// opaque conditions such as `attrs` or `localOS`), `network`/`port` parse cleanly, and each
    /// site/network list names a site, network, or read list; else possible.
    fn sure(&self, entries: Lookup) -> Certainty {
        let anywhere = IpAddr::V4(Ipv4Addr::UNSPECIFIED);
        let read = |key: &str, item: &str| match key {
            "ip" => network_rules_take(&[item.to_owned()], anywhere, entries).is_some(),
            _ => exact_site(item) && site_matches(item, "", entries).is_some(),
        };
        let sure = self.0.iter().all(|(key, value)| match key.as_str() {
            "type" | "outboundtag" | "balancertag" | "ruletag" | "fallback" | "inboundtag"
            | "protocol" | "process" => true,
            "network" => networks(value).is_some_and(|set| !set.is_empty()),
            "port" => ports(value).is_some(),
            "ip" | "domain" | "domains" => {
                strings(value).is_some_and(|items| items.iter().any(|item| read(key, item)))
            }
            // Opaque or unknown matchers (including `attrs`, `localOS`, `source`, etc.) are
            // conservative `possible`, never `certain`.
            _ => false,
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
pub(crate) const MAX_WALK: usize = 64;

/// Where a rule sends what it takes.
#[derive(Clone, Copy)]
enum Lead<'a> {
    /// To this Direct outbound.
    Direct(&'a str),
    /// Back into the router from this inbound tag (a loopback outbound).
    Reenter(&'a str),
    /// Conservative unknown target (e.g. a managed policy balancer without a manifest, or an
    /// unreadable balancer selector): may send Direct with `Certainty::Possible`.
    Unknown,
}

/// The inbound tag a loopback outbound re-enters the router with: none is the empty tag
/// (infra/conf loopback.go); None when it cannot be read.
pub(crate) fn reentry(outbound: &Value) -> Option<&str> {
    match &outbound["settings"]["inboundTag"] {
        Value::Null => Some(""),
        tag => tag.as_str(),
    }
}

/// The socket dialer of a `freedom` or `dns` outbound: `streamSettings.sockopt.dialerProxy`, or
/// legacy `proxySettings.tag` when `dialerProxy` is absent.
fn socket_dialer(outbound: &Value) -> Option<&str> {
    outbound
        .pointer("/streamSettings/sockopt/dialerProxy")
        .and_then(Value::as_str)
        .filter(|dialer| !dialer.is_empty())
        .or_else(|| {
            outbound
                .pointer("/proxySettings/tag")
                .and_then(Value::as_str)
                .filter(|dialer| !dialer.is_empty())
        })
}

/// Where each freedom and loopback outbound leads:
/// - `primary`: a loopback back into the router from its tag (`Some`), a freedom where its socket
///   dialer (`sockopt.dialerProxy` / `proxySettings.tag`) leads, or from the device (`None`)
///   without one.
/// - `mixed`: freedoms that may also go Direct through another of their dialers (TLS/split
///   transport), or through a manual select group whose inactive alternative dials Direct.
/// - `alt_reentries`: inactive loopback re-entry inbound tags reachable through a freedom's dialer
///   chain via manual select alternatives (always propagated at `Certainty::Possible`).
pub(crate) struct Ends<'a> {
    pub(crate) primary: BTreeMap<&'a str, Option<&'a str>>,
    mixed: BTreeSet<&'a str>,
    alt_reentries: BTreeMap<&'a str, BTreeSet<&'a str>>,
}

/// The [Ends] of [outbounds]: each is settled once however the dialers chain; a loop of dialers,
/// any failed outbound, or the forced policy blackhole leads nowhere.
fn ends<'a>(
    outbounds: &BTreeMap<&'a str, &'a Value>,
    failed_outbounds: &BTreeSet<String>,
    manual: &ManualAlternatives,
    block_tag: Option<&str>,
    manifest: Option<&PolicyManifest>,
) -> Ends<'a> {
    // Each dialer's freedoms, and whether it is their socket dialer.
    let mut dialled: BTreeMap<&str, Vec<(&str, bool)>> = BTreeMap::new();
    let mut ready = Vec::new();
    for (tag, outbound) in outbounds {
        if failed_outbounds.contains(*tag) || block_tag == Some(*tag) {
            continue;
        }
        match outbound["protocol"].as_str() {
            Some("loopback") => ready.extend(reentry(outbound).map(|next| (*tag, Some(next)))),
            Some("freedom") => {
                let socket = socket_dialer(outbound);
                for dialer in outbound_dependencies_all(outbound) {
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
    let mut primary = BTreeMap::new();
    while let Some((tag, end)) = ready.pop() {
        if primary.contains_key(tag) {
            continue;
        }
        primary.insert(tag, end);
        for &(through, socket) in dialled.get(tag).into_iter().flatten() {
            if socket {
                ready.push((through, end));
            }
        }
    }
    // What reaches a settled one through another dialer at least once may go Direct.
    let mut mixed = BTreeSet::new();
    let mut ready: Vec<(&str, bool)> = primary.keys().map(|tag| (*tag, false)).collect();
    while let Some((tag, is_mixed)) = ready.pop() {
        for &(through, socket) in dialled.get(tag).into_iter().flatten() {
            if (is_mixed || !socket) && mixed.insert(through) {
                ready.push((through, true));
            }
        }
    }
    // Reverse edges from inactive manual option -> manual group (excluding failed and reserved
    // policy tags so forced blackholes / managed tags never inherit manual alternatives).
    let mut manual_parents: BTreeMap<&'a str, Vec<&'a str>> = BTreeMap::new();
    for &group_tag in outbounds.keys() {
        if failed_outbounds.contains(group_tag)
            || is_policy_reserved_tag(group_tag, block_tag, manifest)
        {
            continue;
        }
        for alt in manual.alt_tags_in(group_tag, outbounds, failed_outbounds) {
            if !is_policy_reserved_tag(alt, block_tag, manifest) {
                manual_parents.entry(alt).or_default().push(group_tag);
            }
        }
    }
    // Propagate freedoms that dial through manual select groups with inactive Direct alternatives
    // (across arbitrary chains of freedoms and nested manual groups).
    let mut seen_direct_source: BTreeSet<&'a str> = BTreeSet::new();
    let mut direct_ready: Vec<&'a str> = Vec::new();
    for &tag in outbounds.keys() {
        if failed_outbounds.contains(tag) || is_policy_reserved_tag(tag, block_tag, manifest) {
            continue;
        }
        let has_manual_direct = manual.direct_alt_tags.contains(tag)
            || manual.group_alt_tags.get(tag).is_some_and(|alts| {
                alts.iter().any(|alt| {
                    !failed_outbounds.contains(alt.as_str())
                        && !is_policy_reserved_tag(alt, block_tag, manifest)
                        && (primary.get(alt.as_str()) == Some(&None)
                            || mixed.contains(alt.as_str()))
                })
            });
        if has_manual_direct && seen_direct_source.insert(tag) {
            direct_ready.push(tag);
        }
    }
    while let Some(tag) = direct_ready.pop() {
        for &(through, _) in dialled.get(tag).into_iter().flatten() {
            if mixed.insert(through) && seen_direct_source.insert(through) {
                direct_ready.push(through);
            }
        }
        for &parent in manual_parents.get(tag).into_iter().flatten() {
            if seen_direct_source.insert(parent) {
                direct_ready.push(parent);
            }
        }
    }
    // Propagate inactive loopback re-entry targets reached through manual select alternatives and
    // dialer chains (e.g. `freedom` -> `dialerProxy: CHOICE` -> inactive `loopback`).
    let mut alt_reentries: BTreeMap<&'a str, BTreeSet<&'a str>> = BTreeMap::new();
    let mut seen_reentry: BTreeSet<(&'a str, &'a str)> = BTreeSet::new();
    let mut reentry_queue: Vec<(&'a str, &'a str)> = Vec::new();
    let max_reentry_pairs = MAX_WALK.saturating_mul(MAX_DIRECT_SOURCE_GROUPS);
    for &group_tag in outbounds.keys() {
        if failed_outbounds.contains(group_tag)
            || is_policy_reserved_tag(group_tag, block_tag, manifest)
        {
            continue;
        }
        for alt in manual.alt_tags_in(group_tag, outbounds, failed_outbounds) {
            if is_policy_reserved_tag(alt, block_tag, manifest) {
                continue;
            }
            if let Some(&Some(inbound)) = primary.get(alt)
                && seen_reentry.len() < max_reentry_pairs
                && seen_reentry.insert((group_tag, inbound))
            {
                reentry_queue.push((group_tag, inbound));
            }
        }
    }
    while let Some((tag, inbound)) = reentry_queue.pop() {
        for &(through, _) in dialled.get(tag).into_iter().flatten() {
            let set = alt_reentries.entry(through).or_default();
            if set.len() >= MAX_WALK && !set.contains(inbound) {
                // Bounded fan-out: fall back conservatively to `Possible Direct` rather than drop.
                mixed.insert(through);
                continue;
            }
            if set.insert(inbound) {
                if seen_reentry.len() < max_reentry_pairs && seen_reentry.insert((through, inbound))
                {
                    reentry_queue.push((through, inbound));
                } else {
                    mixed.insert(through);
                }
            }
        }
        for &parent in manual_parents.get(tag).into_iter().flatten() {
            if seen_reentry.len() < max_reentry_pairs && seen_reentry.insert((parent, inbound)) {
                reentry_queue.push((parent, inbound));
            } else if !seen_reentry.contains(&(parent, inbound)) {
                for &(through, _) in dialled.get(parent).into_iter().flatten() {
                    mixed.insert(through);
                }
            }
        }
    }
    Ends {
        primary,
        mixed,
        alt_reentries,
    }
}

/// Active choices, inactive alternatives, and conservative unknown evidence for a rule target.
#[derive(Clone, Default)]
pub(crate) struct TargetResolution<'a> {
    pub(crate) active: Vec<&'a str>,
    pub(crate) alternatives: Vec<&'a str>,
    pub(crate) unknown: bool,
}

/// Resolves [rule]'s target (single outbound, declared managed policy balancer via
/// [`PolicyManifest`], unexplained `elarni-policy-*` balancer, or ordinary Xray balancer) into its
/// active outbound tags, inactive manual/automatic alternatives, and unknown-evidence flag.
#[allow(clippy::too_many_arguments)]
fn resolve_target<'a>(
    rule: &Rule<'a>,
    balancers: &'a Value,
    outbounds: &BTreeMap<&'a str, &'a Value>,
    (first, watched): (Option<&'a str>, bool),
    view_set_name: Option<&'a str>,
    block_tag: Option<&str>,
    context: &'a DirectSourcesContext<'a>,
    members: &mut BTreeMap<&'a str, TargetResolution<'a>>,
) -> TargetResolution<'a> {
    let with_manual_alts = |active: Vec<&'a str>, mut alternatives: Vec<&'a str>| {
        let mut idx = 0;
        while idx < active.len() {
            let candidate = active[idx];
            if !is_policy_reserved_tag(candidate, block_tag, context.policy_manifest) {
                for alt in context.manual_alternatives.alt_tags_in(
                    candidate,
                    outbounds,
                    &context.failed_outbounds,
                ) {
                    if !is_policy_reserved_tag(alt, block_tag, context.policy_manifest)
                        && !alternatives.contains(&alt)
                    {
                        alternatives.push(alt);
                    }
                }
            }
            idx += 1;
        }
        TargetResolution {
            active,
            alternatives,
            unknown: false,
        }
    };
    if let Some(tag) = rule.text("outboundtag") {
        if block_tag == Some(tag) {
            return TargetResolution::default();
        }
        let active: Vec<&'a str> = if context.failed_outbounds.contains(tag) {
            Vec::new()
        } else {
            outbounds
                .get_key_value(tag)
                .map(|(&tag, _)| tag)
                .into_iter()
                .collect()
        };
        let alternatives = if is_policy_reserved_tag(tag, block_tag, context.policy_manifest) {
            Vec::new()
        } else {
            context
                .manual_alternatives
                .alt_tags_in(tag, outbounds, &context.failed_outbounds)
                .into_iter()
                .filter(|alt| !is_policy_reserved_tag(alt, block_tag, context.policy_manifest))
                .collect()
        };
        return TargetResolution {
            active,
            alternatives,
            unknown: false,
        };
    }
    let Some(tag) = rule.text("balancertag") else {
        return TargetResolution::default();
    };
    members
        .entry(tag)
        .or_insert_with(|| {
            // Managed policy balancer declared in PolicyManifest: resolve prepared members and
            // fail closed to `manifest.block_tag` (never `outbounds[0]`, even under observatory,
            // and never expanded through `manualGroups`).
            if let Some(manifest) = context.policy_manifest
                && let Some(group) = manifest.group_by_balancer(tag)
            {
                let live_choice = context
                    .live_state
                    .and_then(|live| live.choice_for(group.slot));
                let resolved = manifest.resolve_group_members(
                    group,
                    live_choice,
                    &context.failed_outbounds,
                    &context.unprepared_members,
                    |member_tag| {
                        outbounds
                            .get(member_tag)
                            .is_some_and(|ob| ob["protocol"].as_str() != Some("blackhole"))
                    },
                );
                return TargetResolution {
                    active: resolved.active,
                    alternatives: resolved.alternatives,
                    unknown: false,
                };
            }
            // An `elarni-policy-*` balancer without a manifest entry hides its selectable members
            // behind `["elarni-exact:<blockTag>"]`: treat conservatively as unknown (`possible`).
            if has_policy_prefix_fold(tag) {
                return TargetResolution {
                    active: Vec::new(),
                    alternatives: Vec::new(),
                    unknown: true,
                };
            }
            let Some(balancer) = balancers
                .as_array()
                .into_iter()
                .flatten()
                .find(|balancer| balancer["tag"] == tag)
            else {
                return TargetResolution::default();
            };
            let selector_val = &balancer["selector"];
            let selectors = match strings(selector_val) {
                Some(list) => list,
                None if selector_val.is_null() => Vec::new(),
                None => {
                    return TargetResolution {
                        active: Vec::new(),
                        alternatives: Vec::new(),
                        unknown: true,
                    };
                }
            };
            let fallback = balancer["fallbackTag"].as_str();
            let mut picked = selected_tags(
                |from| outbounds.range::<str, _>(from).map(|(tag, _)| *tag),
                selectors,
            );
            picked.extend(
                fallback
                    .and_then(|tag| outbounds.get_key_value(tag))
                    .map(|(tag, _)| *tag),
            );
            let mut picks: Vec<&str> = picked.into_iter().collect();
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
            let mut extra_alts = Vec::new();
            if let Some(failover) = context.failover
                && failover.balancer == tag
            {
                for member in &failover.members {
                    if member.set.as_deref() == view_set_name
                        && !context.failed_outbounds.contains(&member.tag)
                        && let Some((&canonical, ob)) = outbounds.get_key_value(member.tag.as_str())
                        && ob["protocol"].as_str() != Some("blackhole")
                        && !picks.contains(&canonical)
                        && !extra_alts.contains(&canonical)
                    {
                        extra_alts.push(canonical);
                    }
                }
            }
            with_manual_alts(picks, extra_alts)
        })
        .clone()
}

/// Where a rule whose target resolved to [resolved] sends what it takes, each with whether it
/// surely goes there, by where the outbounds lead ([ends]) and any manual alternatives ([manual]).
fn leads<'a>(
    resolved: &TargetResolution<'a>,
    ends: &Ends<'a>,
    manual: &ManualAlternatives,
    failed_outbounds: &BTreeSet<String>,
    block_tag: Option<&str>,
    manifest: Option<&PolicyManifest>,
) -> Vec<(Lead<'a>, Certainty)> {
    let sure = |all: bool| [Certainty::Possible, Certainty::Certain][usize::from(all)];
    let all_active_direct = !resolved.active.is_empty()
        && resolved.active.iter().all(|tag| {
            !failed_outbounds.contains(*tag)
                && block_tag != Some(*tag)
                && ends.primary.get(tag) == Some(&None)
        });
    let mut leads = Vec::new();
    let mut reenters: BTreeMap<&'a str, Certainty> = BTreeMap::new();
    let mut push_reenter = |next: &'a str, cert: Certainty| {
        let kept = reenters.entry(next).or_insert(cert);
        *kept = (*kept).max(cert);
    };
    for &tag in &resolved.active {
        if failed_outbounds.contains(tag) || block_tag == Some(tag) {
            continue;
        }
        match ends.primary.get(tag) {
            Some(None) => leads.push((Lead::Direct(tag), sure(all_active_direct))),
            Some(Some(next)) => push_reenter(next, sure(resolved.active.len() == 1)),
            None => {}
        }
        let reserved = is_policy_reserved_tag(tag, block_tag, manifest);
        if ends.mixed.contains(tag) || (!reserved && manual.direct_alt_tags.contains(tag)) {
            leads.push((Lead::Direct(tag), Certainty::Possible));
        }
        if let Some(alts) = ends.alt_reentries.get(tag) {
            for &next in alts {
                push_reenter(next, Certainty::Possible);
            }
        }
    }
    for &tag in &resolved.alternatives {
        if failed_outbounds.contains(tag) || block_tag == Some(tag) {
            continue;
        }
        match ends.primary.get(tag) {
            Some(None) => leads.push((Lead::Direct(tag), Certainty::Possible)),
            Some(Some(next)) => push_reenter(next, Certainty::Possible),
            None => {}
        }
        let reserved = is_policy_reserved_tag(tag, block_tag, manifest);
        if ends.mixed.contains(tag) || (!reserved && manual.direct_alt_tags.contains(tag)) {
            leads.push((Lead::Direct(tag), Certainty::Possible));
        }
        if let Some(alts) = ends.alt_reentries.get(tag) {
            for &next in alts {
                push_reenter(next, Certainty::Possible);
            }
        }
    }
    for (next, cert) in reenters {
        leads.push((Lead::Reenter(next), cert));
    }
    if resolved.unknown {
        leads.push((Lead::Unknown, Certainty::Possible));
    }
    leads
}

/// One routing of a config: its main one, or a failover rule set's.
pub(crate) struct View<'a> {
    block_tag: Option<&'a str>,
    pub(crate) outbounds: BTreeMap<&'a str, &'a Value>,
    pub(crate) rules: Vec<Rule<'a>>,
    /// The outbounds each of `rules` chooses.
    pub(crate) targets: Vec<TargetResolution<'a>>,
    /// Where each of `rules` sends what it takes, each with whether it surely goes there.
    leads: Vec<Vec<(Lead<'a>, Certainty)>>,
    /// Whether each of `rules` surely takes something (Rule::sure).
    sure: Vec<Certainty>,
    as_is: bool,
    /// Where the freedom and loopback outbounds lead.
    pub(crate) ends: Ends<'a>,
    dns: &'a Value,
    /// A rule set's own settings of DNS outbounds, by tag (rule_sets.rs dnsOutbounds).
    dns_outbounds: &'a Value,
    /// What a walk of connections could find, all possible once it is cut short.
    beyond: BTreeSet<Source>,
    /// Elarni's own Direct outbound, which route model and per-app rules name.
    own_direct: String,
    /// Prefix for rule-set helper outbound copies (`{prefix}set-`).
    copied_prefix: String,
    /// Listener and per-app reentry inbound tags belonging to Elarni's ingress overlay.
    ingress_inbounds: BTreeSet<&'a str>,
    /// Where Elarni's proxy outbound re-enters a profile's own rules (compile_tunnel).
    provider_entry: Option<&'a str>,
    profile: bool,
    is_rule_set: bool,
    context: &'a DirectSourcesContext<'a>,
    entries: Lookup<'a>,
}

impl<'a> View<'a> {
    /// The main routing of [config].
    pub(crate) fn of(
        config: &'a Value,
        default: Option<&'a Value>,
        (prefix, profile): (&str, bool),
        context: &'a DirectSourcesContext<'a>,
        entries: Lookup<'a>,
    ) -> Self {
        let block_tag = effective_block_tag(config, context.policy_manifest);
        let scope = (prefix, profile, None);
        Self::new(config, config, default, scope, block_tag, context, entries)
    }

    fn new(
        config: &'a Value,
        scope: &'a Value,
        default: Option<&'a Value>,
        (prefix, profile, view_set_name): (&str, bool, Option<&'a str>),
        block_tag: Option<&'a str>,
        context: &'a DirectSourcesContext<'a>,
        entries: Lookup<'a>,
    ) -> Self {
        let is_rule_set = view_set_name.is_some();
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
        let mut ingress_inbounds: BTreeSet<&str> = config["inbounds"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|inbound| inbound["tag"].as_str())
            .collect();
        for (&tag, outbound) in &outbounds {
            if tag.starts_with(PER_APP_RULE_PREFIX)
                && outbound["protocol"] == "loopback"
                && let Some(reentry_tag) = outbound["settings"]["inboundTag"].as_str()
            {
                ingress_inbounds.insert(reentry_tag);
            }
        }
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
        let ends = ends(
            &outbounds,
            &context.failed_outbounds,
            &context.manual_alternatives,
            block_tag,
            context.policy_manifest,
        );
        let first = config["outbounds"][0]["tag"].as_str();
        let watched = !config["observatory"].is_null() || !config["burstObservatory"].is_null();
        let mut members = BTreeMap::new();
        let targets: Vec<TargetResolution> = rules
            .iter()
            .map(|rule| {
                let (balancers, failing) = (&routing["balancers"], (first, watched));
                resolve_target(
                    rule,
                    balancers,
                    &outbounds,
                    failing,
                    view_set_name,
                    block_tag,
                    context,
                    &mut members,
                )
            })
            .collect();
        let leads = targets
            .iter()
            .map(|resolved| {
                leads(
                    resolved,
                    &ends,
                    &context.manual_alternatives,
                    &context.failed_outbounds,
                    block_tag,
                    context.policy_manifest,
                )
            })
            .collect();
        let sure = rules.iter().map(|rule| rule.sure(entries)).collect();
        let mut view = Self {
            block_tag,
            rules,
            targets,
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
            copied_prefix: format!("{prefix}{RULE_SET_HELPER_ROLE_SEGMENT}"),
            ingress_inbounds,
            provider_entry,
            profile,
            is_rule_set,
            context,
            entries,
        };
        for (rule, leads) in view.rules.iter().zip(&view.leads) {
            for &(lead, _) in leads {
                match lead {
                    Lead::Direct(tag) => {
                        let source = view.source(rule, tag).unwrap_or(Source::Rules);
                        view.beyond.insert(source);
                        if source == Source::ProfileOwn && rule.fallback() {
                            view.beyond.insert(Source::DefaultRoute);
                        }
                    }
                    Lead::Unknown => {
                        view.beyond.insert(view.unknown_source(rule));
                    }
                    Lead::Reenter(_) => {}
                }
            }
        }
        view
    }

    fn is_managed_policy_balancer(&self, tag: &str) -> bool {
        has_policy_prefix_fold(tag)
            || self
                .context
                .policy_manifest
                .is_some_and(|manifest| manifest.group_by_balancer(tag).is_some())
    }

    fn is_elarni_ingress_overlay(&self, rule: &Rule) -> bool {
        let Some(inbounds) = rule.0.get("inboundtag").and_then(|v| strings(v)) else {
            return false;
        };
        !inbounds.is_empty()
            && self
                .provider_entry
                .is_none_or(|entry| !inbounds.contains(&entry))
            && inbounds
                .iter()
                .all(|tag| self.ingress_inbounds.contains(tag))
    }

    fn unknown_source(&self, rule: &Rule) -> Source {
        if rule
            .text("ruletag")
            .is_some_and(|tag| tag.starts_with(PER_APP_RULE_PREFIX))
        {
            return Source::PerApp;
        }
        if rule
            .text("ruletag")
            .is_some_and(|tag| tag.starts_with(POLICY_RULE_PREFIX))
        {
            return Source::Rules;
        }
        if rule.fallback() {
            return Source::DefaultRoute;
        }
        if self.profile {
            Source::ProfileOwn
        } else {
            Source::Rules
        }
    }

    /// The part of the request [rule], sending to the Direct outbound [tag], comes from; None for
    /// a rule the compiler does not write in a form this knows.
    pub(crate) fn source(&self, rule: &Rule, tag: &str) -> Option<Source> {
        if rule
            .text("ruletag")
            .is_some_and(|tag| tag.starts_with(PER_APP_RULE_PREFIX))
        {
            return Some(Source::PerApp);
        }
        if rule
            .text("ruletag")
            .is_some_and(|tag| tag.starts_with(POLICY_RULE_PREFIX))
        {
            return Some(Source::Rules);
        }
        if tag == self.own_direct {
            if rule.fallback() {
                return Some(Source::DefaultRoute);
            }
            // compile_routes / compile_policy_layer: site or network list, with optional overlay inbounds.
            return rule
                .0
                .keys()
                .all(|key| {
                    matches!(
                        key.as_str(),
                        "type" | "outboundtag" | "inboundtag" | "domain" | "ip"
                    )
                })
                .then_some(Source::Rules);
        }
        if self.is_rule_set && tag.starts_with(&self.copied_prefix) {
            if rule.fallback() {
                return Some(Source::DefaultRoute);
            }
            if !self.profile
                || (rule.0.keys().all(|key| {
                    matches!(
                        key.as_str(),
                        "type" | "outboundtag" | "inboundtag" | "domain" | "ip"
                    )
                }) && self.is_elarni_ingress_overlay(rule))
            {
                return Some(Source::Rules);
            }
            return Some(Source::ProfileOwn);
        }
        if rule
            .text("balancertag")
            .is_some_and(|bal| self.is_managed_policy_balancer(bal))
        {
            return Some(if self.profile {
                Source::ProfileOwn
            } else {
                Source::Rules
            });
        }
        self.profile.then_some(Source::ProfileOwn)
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
                    Lead::Unknown => found.add(self.unknown_source(rule), Certainty::Possible),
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
                    Lead::Unknown => found.add(Source::Dns, Certainty::Possible),
                }
            }
            if takes == Some(true) {
                return;
            }
            diverted |= !surely_direct;
        }
    }

    /// What the core's resolvers send, each query once: every server's own, active `systemLookup`
    /// (unless suppressed under Strict / `systemDnsUnavailable`), and what a DNS outbound sends on
    /// by its dialer (compiler.rs dns_forward_settings, proxy/dns dns.go).
    fn asked(&self) -> Vec<Asks<'a>> {
        let dns_obj = self.dns.as_object();
        let tag = dns_obj
            .and_then(|obj| folded_entry(obj, "tag"))
            .and_then(Value::as_str)
            .filter(|tag| !tag.is_empty());
        let mut asked = Asked::default();
        // Active `systemLookup` asks the network's own resolver directly from the device unless
        // suppressed under Strict (`systemDnsUnavailable`).
        if !self.context.system_dns_unavailable
            && let Some(sys_lookup) = dns_obj
                .and_then(|obj| folded_entry(obj, "systemlookup"))
                .filter(|v| !v.is_null())
        {
            match sys_lookup
                .as_object()
                .and_then(|obj| folded_entry(obj, "domains"))
                .and_then(Value::as_array)
            {
                Some(domains) if domains.is_empty() => {}
                Some(domains)
                    if domains
                        .iter()
                        .all(|d| d.as_str().is_some_and(|s| !s.is_empty())) =>
                {
                    asked.add(Asks::Local);
                }
                _ => {
                    asked.add(Asks::Unknown);
                }
            }
        }
        // Where a DNS outbound sends a query for a resolver's own names (app/dns dns.go ServerFor,
        // proxy/dns dns.go scopedFor). Which resolver has names is not read: one written with
        // fields may, under a key in any case.
        let mut named = BTreeSet::new();
        let servers = dns_obj
            .and_then(|obj| folded_entry(obj, "servers"))
            .and_then(Value::as_array);
        for server in servers.into_iter().flatten() {
            let server_obj = server.as_object();
            let Some(address) = server.as_str().or_else(|| {
                server_obj
                    .and_then(|obj| folded_entry(obj, "address"))
                    .and_then(Value::as_str)
            }) else {
                asked.add(Asks::Unknown);
                continue;
            };
            let port_val = server_obj
                .and_then(|obj| folded_entry(obj, "port"))
                .unwrap_or(&Value::Null);
            let port = port(port_val);
            let own = server_obj
                .and_then(|obj| folded_entry(obj, "tag"))
                .and_then(Value::as_str)
                .filter(|tag| !tag.is_empty());
            if let Some(asks) = resolver(address, port, own.or(tag))
                && !asked.add(asks)
            {
                return asked.list();
            }
            if server.is_object() {
                named.extend(plain(address, port));
            }
        }
        let block_tag = self.block_tag;
        for (tag, outbound) in &self.outbounds {
            if self.context.failed_outbounds.contains(*tag)
                || block_tag == Some(*tag)
                || outbound["protocol"] != "dns"
            {
                continue;
            }
            // What it sends on leaves by its socket dialer, as a freedom's connections do (ends).
            let dialer = socket_dialer(outbound);
            if let Some(dialer) = dialer
                && block_tag == Some(dialer)
            {
                continue;
            }
            let dialer_reserved = dialer.is_some_and(|dialer| {
                is_policy_reserved_tag(dialer, block_tag, self.context.policy_manifest)
            });
            let end = match dialer {
                Some(dialer) => self.ends.primary.get(dialer).copied(),
                None => Some(None),
            };
            // From the device, or through a freedom/manual group that may dial from it: possibly,
            // as it may answer every query itself.
            if end == Some(None)
                || dialer.is_some_and(|dialer| {
                    self.ends.mixed.contains(dialer)
                        || (!dialer_reserved
                            && self.context.manual_alternatives.has_direct_alt(
                                dialer,
                                &self.ends,
                                &self.context.failed_outbounds,
                            ))
                })
            {
                asked.add(Asks::Unknown);
            }
            let mut entries: Vec<(&'a str, Certainty)> = Vec::new();
            let mut push_entry = |entry: &'a str, certainty: Certainty| {
                if let Some((_, existing)) = entries.iter_mut().find(|(e, _)| *e == entry) {
                    *existing = (*existing).max(certainty);
                } else {
                    entries.push((entry, certainty));
                }
            };
            if let Some(Some(entry)) = end {
                push_entry(entry, Certainty::Certain);
            }
            if let Some(dialer) = dialer {
                if let Some(alts) = self.ends.alt_reentries.get(dialer) {
                    for &entry in alts {
                        push_entry(entry, Certainty::Possible);
                    }
                }
                if !dialer_reserved {
                    for alt in self.context.manual_alternatives.alt_tags_in(
                        dialer,
                        &self.outbounds,
                        &self.context.failed_outbounds,
                    ) {
                        if is_policy_reserved_tag(alt, block_tag, self.context.policy_manifest) {
                            continue;
                        }
                        if let Some(Some(entry)) = self.ends.primary.get(alt).copied() {
                            push_entry(entry, Certainty::Possible);
                        }
                        if let Some(alts) = self.ends.alt_reentries.get(alt) {
                            for &entry in alts {
                                push_entry(entry, Certainty::Possible);
                            }
                        }
                    }
                }
            }
            if entries.is_empty() {
                continue;
            }
            // A rule set has its own settings for it (rule_sets.rs dnsOutbounds).
            let own = self.dns_outbounds.get(*tag);
            let settings = own.unwrap_or(&outbound["settings"]);
            let address = settings["address"].as_str().unwrap_or("");
            let network = settings["network"].as_str().unwrap_or("");
            for (entry, entry_certainty) in entries {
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
                let Some(Asks::Routed(_, udp, _)) =
                    resolver(address, port(&settings["port"]), Some(entry))
                else {
                    asked.add(Asks::Unknown);
                    continue;
                };
                // Without a network each query keeps its own.
                let tcp = Query {
                    network: "tcp",
                    ..udp.clone()
                };
                let sent = [(tcp, network != "udp"), (udp, network != "tcp")];
                for (query, _) in sent.into_iter().filter(|(_, sent)| *sent) {
                    if !asked.add(Asks::Routed(Some(entry), query, entry_certainty)) {
                        return asked.list();
                    }
                }
            }
        }
        asked.list()
    }
}

fn is_live_outbound_tag(
    outbounds: &BTreeMap<&str, &Value>,
    failed: &BTreeSet<String>,
    tag: &str,
) -> bool {
    !failed.contains(tag)
        && outbounds
            .get(tag)
            .is_some_and(|ob| ob["protocol"].as_str() != Some("blackhole"))
}

fn rule_set_has_live_member(
    set: &Value,
    outbounds: &BTreeMap<&str, &Value>,
    failed: &BTreeSet<String>,
) -> bool {
    let Some(members) = set
        .as_object()
        .and_then(|obj| folded_entry(obj, "members"))
        .and_then(Value::as_array)
    else {
        return true;
    };
    if members.is_empty() {
        return true;
    }
    members.iter().any(|member| {
        member
            .as_str()
            .is_some_and(|tag| is_live_outbound_tag(outbounds, failed, tag))
    })
}

fn base_routing_has_live_member(
    config: &Value,
    sets: &[Value],
    outbounds: &BTreeMap<&str, &Value>,
    failed: &BTreeSet<String>,
) -> bool {
    let set_members: BTreeSet<&str> = sets
        .iter()
        .filter_map(|set| {
            set.as_object()
                .and_then(|obj| folded_entry(obj, "members"))
                .and_then(Value::as_array)
        })
        .flatten()
        .filter_map(Value::as_str)
        .collect();
    if let Some(first) = config["outbounds"][0]["tag"].as_str()
        && !set_members.contains(first)
        && is_live_outbound_tag(outbounds, failed, first)
    {
        return true;
    }
    let Some(balancers) = config["routing"]["balancers"].as_array() else {
        return false;
    };
    let Some(fb) = balancers
        .iter()
        .find(|b| b["tag"] == crate::policy_manifest::PRIMARY_FAILOVER_BALANCER)
    else {
        return false;
    };
    let selectors = strings(&fb["selector"]).unwrap_or_default();
    let fallback = fb["fallbackTag"].as_str();
    let picked = selected_tags(
        |from| outbounds.range::<str, _>(from).map(|(tag, _)| *tag),
        selectors,
    );
    picked
        .into_iter()
        .chain(fallback)
        .any(|tag| !set_members.contains(tag) && is_live_outbound_tag(outbounds, failed, tag))
}

/// The views of [config]: its routing and each live failover rule set's (rule_sets.rs), honoring
/// `elarniRuleSets.start.set` (promoted Recovery startup) and optional `live_state`.
fn views<'a>(
    config: &'a Value,
    default: Option<&'a Value>,
    (prefix, profile): (&str, bool),
    context: &'a DirectSourcesContext<'a>,
    entries: Lookup<'a>,
) -> Vec<(View<'a>, Certainty)> {
    let outbounds: BTreeMap<&str, &Value> = config["outbounds"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|outbound| Some((outbound["tag"].as_str()?, outbound)))
        .collect();
    let sets = rule_sets_array(config).unwrap_or(&[]);
    let live_sets: Vec<(Option<&'a str>, &'a Value)> = sets
        .iter()
        .filter(|set| rule_set_has_live_member(set, &outbounds, &context.failed_outbounds))
        .map(|set| {
            let name = set
                .as_object()
                .and_then(|obj| folded_entry(obj, "name"))
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty());
            (name, set)
        })
        .collect();
    let recovery_unknown = context
        .live_state
        .is_some_and(|live| live.recovery_state_unknown);
    let active_set = context
        .live_state
        .and_then(|live| live.active_rule_set.as_deref())
        .or_else(|| rule_sets_start_set(config));
    let active_set_live =
        active_set.filter(|wanted| live_sets.iter().any(|(name, _)| *name == Some(*wanted)));

    let block_tag = context
        .verified_block_tag
        .unwrap_or_else(|| effective_block_tag(config, context.policy_manifest));
    let mut result = Vec::new();
    let include_base = match active_set_live {
        Some(_) => {
            base_routing_has_live_member(config, sets, &outbounds, &context.failed_outbounds)
        }
        None => true,
    };
    if include_base {
        let base_reach = if recovery_unknown || active_set_live.is_some() {
            Certainty::Possible
        } else {
            Certainty::Certain
        };
        result.push((
            View::new(
                config,
                config,
                default,
                (prefix, profile, None),
                block_tag,
                context,
                entries,
            ),
            base_reach,
        ));
    }
    for (name, set) in live_sets {
        let set_reach = if !recovery_unknown && active_set_live.is_some() && name == active_set_live
        {
            Certainty::Certain
        } else {
            Certainty::Possible
        };
        result.push((
            View::new(
                config,
                set,
                default,
                (prefix, profile, Some(name.unwrap_or(""))),
                block_tag,
                context,
                entries,
            ),
            set_reach,
        ));
    }
    result
}

/// The sources of Direct traffic in [config], compiled with Elarni's tags under [prefix], from a
/// provider profile when [profile]; network lists are read from [lists].
#[cfg(test)]
pub(crate) fn direct_sources(
    config: &Value,
    prefix: &str,
    profile: bool,
    lists: &ProfileLists,
) -> Value {
    direct_sources_with_context(
        config,
        prefix,
        profile,
        lists,
        &DirectSourcesContext::default(),
    )
}

/// Returns whether an admitted Recovery failover candidate (`member_tag`, optional `member_set`)
/// is live in [config] under [context].
pub(crate) fn recovery_candidate_is_live(
    config: &Value,
    member_tag: &str,
    member_set: Option<&str>,
    context: &DirectSourcesContext<'_>,
) -> bool {
    let outbounds: BTreeMap<&str, &Value> = config["outbounds"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|outbound| Some((outbound["tag"].as_str()?, outbound)))
        .collect();
    if !is_live_outbound_tag(&outbounds, &context.failed_outbounds, member_tag) {
        return false;
    }
    let Some(set_name) = member_set else {
        return true;
    };
    rule_sets_array(config).into_iter().flatten().any(|set| {
        set.as_object()
            .and_then(|obj| folded_entry(obj, "name"))
            .and_then(Value::as_str)
            == Some(set_name)
            && rule_set_has_live_member(set, &outbounds, &context.failed_outbounds)
    })
}

/// Policy- and manifest-aware Direct-source analysis over [config], returning typed [`Sources`].
pub(crate) fn collect_direct_sources_with_context(
    config: &Value,
    prefix: &str,
    profile: bool,
    lists: &ProfileLists,
    context: &DirectSourcesContext<'_>,
) -> Sources {
    let lookup = |kind: ListKind, code: &str| lists.lookup(kind, code);
    // Xray's own default for what no rule takes: the first outbound.
    let default = config["outbounds"][0]["tag"].as_str().map(fallback_rule);
    let mut found = Sources::default();
    for (view, reach) in views(
        config,
        default.as_ref(),
        (prefix, profile),
        context,
        &lookup,
    ) {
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
    found
}

/// Policy- and manifest-aware Direct-source analysis over [config], tracing managed policy
/// balancers through [`DirectSourcesContext::policy_manifest`], optional live selections, manual
/// alternatives, failed/unprepared members, Strict DNS suppression, and `elarniRuleSets` Recovery.
#[cfg_attr(not(test), allow(dead_code))]
pub(crate) fn direct_sources_with_context(
    config: &Value,
    prefix: &str,
    profile: bool,
    lists: &ProfileLists,
    context: &DirectSourcesContext<'_>,
) -> Value {
    collect_direct_sources_with_context(config, prefix, profile, lists, context).json()
}

/// Every rule of [config] and its rule sets that may send to a Direct outbound, with the source it
/// counts as: none may be None.
#[cfg(test)]
pub(crate) fn classified(
    config: &Value,
    prefix: &str,
    profile: bool,
) -> Vec<(Value, Option<Source>)> {
    classified_with_context(config, prefix, profile, &DirectSourcesContext::default())
}

#[cfg(test)]
pub(crate) fn classified_with_context(
    config: &Value,
    prefix: &str,
    profile: bool,
    context: &DirectSourcesContext<'_>,
) -> Vec<(Value, Option<Source>)> {
    let unread = |_: ListKind, _: &str| None::<std::sync::Arc<crate::geodata::GeoEntries>>;
    let mut classified = Vec::new();
    for (view, _) in views(config, None, (prefix, profile), context, &unread) {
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
    let context = DirectSourcesContext::default();
    views(
        config,
        default.as_ref(),
        (prefix, profile),
        &context,
        &unread,
    )
    .iter()
    .map(|(view, _)| view.asked().len())
    .collect()
}
