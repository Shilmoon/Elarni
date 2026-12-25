//! Pure routing-draft normalization, change diffing, independent per-change undo, and
//! pending-text resolver matching shared across desktop, Android, and Apple clients.

use std::collections::{BTreeSet, HashMap, HashSet};

use serde::{Deserialize, Serialize};
use serde_json::{Map, Number, Value};
use url::Url;

use crate::model::RouteAction;
use crate::policy::{PolicyRule, PolicyTarget, RoutingPolicy, portable_managed_destination};
use crate::policy_edit::write_into_profile;
use crate::routing::ManagedDestination;

const RULE_LISTS: [(&str, &str, bool); 6] = [
    ("BlockSites", "block", false),
    ("BlockIp", "block", true),
    ("DirectSites", "direct", false),
    ("DirectIp", "direct", true),
    ("ProxySites", "proxy", false),
    ("ProxyIp", "proxy", true),
];

const RULE_KEYS: [&str; 9] = [
    "BlockSites",
    "BlockIp",
    "DirectSites",
    "DirectIp",
    "ProxySites",
    "ProxyIp",
    "RouteOrder",
    "GlobalProxy",
    "ManagedSources",
];

const DNS_KEYS: [&str; 8] = [
    "RemoteDNSType",
    "RemoteDNSIP",
    "RemoteDNSDomain",
    "DomesticDNSType",
    "DomesticDNSIP",
    "DomesticDNSDomain",
    "DomesticDNSDomains",
    "DnsLookups",
];

const DEFAULT_ROUTE_ORDER: [&str; 3] = ["block", "proxy", "direct"];

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum RoutingDraftError {
    UnknownChangeId,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct NormalizeResponse {
    pub profile: Map<String, Value>,
    pub route_order: [&'static str; 3],
    pub proxy_fallback: Option<bool>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DescribeResponse {
    pub changes: Vec<RoutingChange>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub total: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub has_more: Option<bool>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct UndoResponse {
    pub profile: Value,
    /// The policy, unless the profile needs none again.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub policy: Option<RoutingPolicy>,
}

/// What the editor compares: a routing profile and, once it has one, its policy.
#[derive(Clone, Copy)]
pub struct Draft<'a> {
    pub profile: &'a Map<String, Value>,
    pub policy: Option<&'a RoutingPolicy>,
}

impl Draft<'_> {
    /// The policy's rules, or the ones the profile's order and lists stand for.
    fn rules(self) -> Vec<PolicyRule> {
        if let Some(policy) = self.policy {
            return policy.rules.clone();
        }
        let action = |name| match name {
            "direct" => RouteAction::Direct,
            "proxy" => RouteAction::Proxy,
            _ => RouteAction::Block,
        };
        let sections = resolve_route_order(self.profile).map(|name| PolicyRule::Builtin {
            action: action(name),
        });
        let lists = unique_sources(self.profile)
            .into_iter()
            .filter_map(|(source_id, source)| {
                let name = source_destination(source.get("destination"));
                (name != "dns").then(|| PolicyRule::Managed {
                    source_id,
                    target: action(name).into(),
                })
            });
        sections.into_iter().chain(lists).collect()
    }
}

/// What names a rule however it is edited or moved.
fn rule_key(rule: &PolicyRule) -> (&'static str, &str) {
    match rule {
        PolicyRule::Builtin { action } => match action {
            RouteAction::Block => ("block", ""),
            RouteAction::Direct => ("direct", ""),
            RouteAction::Proxy => ("proxy", ""),
        },
        PolicyRule::Custom { id, .. } => ("custom", id),
        PolicyRule::Managed { source_id, .. } => ("managed", source_id),
    }
}

fn find_rule<'a>(rules: &'a [PolicyRule], key: (&str, &str)) -> Option<&'a PolicyRule> {
    rules.iter().find(|rule| rule_key(rule) == key)
}

/// Where a rule's traffic goes in words the profile has.
fn portable_name(target: &PolicyTarget) -> &'static str {
    match portable_managed_destination(target) {
        ManagedDestination::Direct => "direct",
        ManagedDestination::Proxy => "proxy",
        ManagedDestination::Block | ManagedDestination::Dns => "block",
    }
}

/// The server or group a rule goes to, which those words cannot name.
fn local_target(target: Option<&PolicyTarget>) -> Option<PolicyTarget> {
    target
        .filter(|target| {
            !matches!(
                target,
                PolicyTarget::Block | PolicyTarget::Direct | PolicyTarget::Proxy
            )
        })
        .cloned()
}

#[derive(Clone, Debug, Eq, PartialEq, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PendingResolverRow {
    #[serde(rename = "type", default)]
    pub r#type: Option<String>,
    #[serde(default)]
    pub ip: String,
    #[serde(default)]
    pub url: String,
    #[serde(default)]
    pub domains: Option<Vec<String>>,
    #[serde(default)]
    pub lists: Vec<String>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct MatchPendingResponse {
    pub matches: Vec<Option<usize>>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RoutingChange {
    pub id: String,
    pub sign: &'static str,
    #[serde(flatten)]
    pub detail: ChangeDetail,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(tag = "kind", rename_all = "camelCase")]
pub enum ChangeDetail {
    RuleAdded {
        rule: String,
        to: &'static str,
        network: bool,
    },
    RuleMoved {
        rule: String,
        from: &'static str,
        to: &'static str,
        network: bool,
    },
    RuleRemoved {
        rule: String,
        from: &'static str,
        network: bool,
    },
    #[serde(rename_all = "camelCase")]
    SourceAdded {
        source_id: String,
        host: String,
        to: &'static str,
        #[serde(skip_serializing_if = "Option::is_none")]
        to_target: Option<PolicyTarget>,
    },
    #[serde(rename_all = "camelCase")]
    SourceMoved {
        source_id: String,
        host: String,
        from: &'static str,
        #[serde(skip_serializing_if = "Option::is_none")]
        from_target: Option<PolicyTarget>,
        to: &'static str,
        #[serde(skip_serializing_if = "Option::is_none")]
        to_target: Option<PolicyTarget>,
    },
    #[serde(rename_all = "camelCase")]
    SourceEdited {
        source_id: String,
        host: String,
    },
    #[serde(rename_all = "camelCase")]
    SourceRemoved {
        source_id: String,
        host: String,
        from: &'static str,
        #[serde(skip_serializing_if = "Option::is_none")]
        from_target: Option<PolicyTarget>,
    },
    #[serde(rename_all = "camelCase")]
    ManagedSourcesOrder {
        order_hosts: Vec<String>,
    },
    /// A rule of the policy, by its domains and addresses.
    #[serde(rename_all = "camelCase")]
    CustomAdded {
        matchers: Vec<String>,
        to: &'static str,
        #[serde(skip_serializing_if = "Option::is_none")]
        to_target: Option<PolicyTarget>,
    },
    #[serde(rename_all = "camelCase")]
    CustomMoved {
        matchers: Vec<String>,
        from: &'static str,
        #[serde(skip_serializing_if = "Option::is_none")]
        from_target: Option<PolicyTarget>,
        to: &'static str,
        #[serde(skip_serializing_if = "Option::is_none")]
        to_target: Option<PolicyTarget>,
    },
    CustomEdited {
        matchers: Vec<String>,
    },
    #[serde(rename_all = "camelCase")]
    CustomRemoved {
        matchers: Vec<String>,
        from: &'static str,
        #[serde(skip_serializing_if = "Option::is_none")]
        from_target: Option<PolicyTarget>,
    },
    /// The order of the policy's rules, when not just the three sections changed places.
    RuleOrder,
    Order {
        order: [&'static str; 3],
    },
    Fallback {
        proxy: bool,
    },
    #[serde(rename_all = "camelCase")]
    Setting {
        setting_id: String,
        #[serde(skip_serializing_if = "std::ops::Not::not")]
        raw_key: bool,
    },
}

enum UndoAction {
    DropRule {
        key: &'static str,
        rule: String,
    },
    RestoreRule {
        key: &'static str,
        rule: String,
    },
    MoveRuleBack {
        from_key: &'static str,
        from_rule: String,
        to_key: &'static str,
        to_rule: String,
    },
    /// The source with its rule.
    PutBackSource {
        id: String,
    },
    /// The source without where it goes, which its rule in the policy says.
    PutBackSourceFields {
        id: String,
    },
    RestoreSourceOrder {
        common_before: Vec<String>,
    },
    ResetKeys {
        keys: Vec<String>,
    },
    ReplaceRule(PolicyRule),
    PutBackRule {
        kind: &'static str,
        id: String,
    },
    RestoreRuleOrder,
}

/// Normalizes a routing profile's rule lists, resolves `routeOrder` and `proxyFallback`,
/// preserves unknown/provider keys, and drops legacy DNS / FakeDNS aliases after folding any
/// missing canonical values.
pub fn normalize_profile(profile: &Map<String, Value>) -> NormalizeResponse {
    let mut normalized = profile.clone();
    for (key, _, _) in RULE_LISTS {
        if let Some(raw) = normalized.get(key) {
            let cleaned = normalize_rule_list(raw);
            normalized.insert(
                key.to_owned(),
                Value::Array(cleaned.into_iter().map(Value::String).collect()),
            );
        }
    }

    for (canonical, aliases) in [
        ("RemoteDNSIP", ["RemoteDNSIp", "RemoteDns"]),
        ("DomesticDNSIP", ["DomesticDNSIp", "DomesticDns"]),
    ] {
        let current_empty = normalized
            .get(canonical)
            .and_then(Value::as_str)
            .is_none_or(str::is_empty);
        let mut promoted: Option<String> = None;
        for alias in aliases {
            if let Some(value) = normalized.remove(alias)
                && current_empty
                && promoted.is_none()
                && let Some(text) = value.as_str()
                && !text.is_empty()
            {
                promoted = Some(text.to_owned());
            }
        }
        if let Some(text) = promoted {
            normalized.insert(canonical.to_owned(), Value::String(text));
        }
    }

    if let Some(legacy_fake) = normalized.remove("FakeDns")
        && normalized.get("FakeDNS").is_none_or(Value::is_null)
        && !legacy_fake.is_null()
    {
        normalized.insert("FakeDNS".to_owned(), legacy_fake);
    }

    let route_order = resolve_route_order(&normalized);
    let proxy_fallback = resolve_proxy_fallback(&normalized);
    NormalizeResponse {
        profile: normalized,
        route_order,
        proxy_fallback,
    }
}

/// Computes the ordered list of user-facing changes between `before` and `after`.
pub fn describe_changes(before: Draft<'_>, after: Draft<'_>) -> DescribeResponse {
    let changes = describe_with_plans(before, after)
        .into_iter()
        .map(|(change, _)| change)
        .collect();
    DescribeResponse {
        changes,
        total: None,
        has_more: None,
    }
}

/// Computes a bounded page of user-facing changes between `before` and `after`, keeping
/// `total` and `has_more` so large valid edits stay under the FFI response size cap while
/// preserving every change's independent undo ID.
pub fn describe_changes_paged(
    before: Draft<'_>,
    after: Draft<'_>,
    offset: usize,
    limit: usize,
) -> DescribeResponse {
    let all: Vec<RoutingChange> = describe_with_plans(before, after)
        .into_iter()
        .map(|(change, _)| change)
        .collect();
    let total = all.len();
    let start = offset.min(total);
    let end = start.saturating_add(limit).min(total);
    let has_more = end < total;
    let changes = all.into_iter().skip(start).take(end - start).collect();
    DescribeResponse {
        changes,
        total: Some(total),
        has_more: Some(has_more),
    }
}

/// Independently reverts the single change named by `change_id` on a clone of `after`.
pub fn undo_change(
    before: Draft<'_>,
    after: Draft<'_>,
    change_id: &str,
) -> Result<UndoResponse, RoutingDraftError> {
    let plan = describe_with_plans(before, after)
        .into_iter()
        .find(|(change, _)| change.id == change_id)
        .map(|(_, action)| action)
        .ok_or(RoutingDraftError::UnknownChangeId)?;

    let mut profile = after.profile.clone();
    let (old_rules, mut rules) = (before.rules(), after.rules());
    match plan {
        UndoAction::DropRule { key, rule } => drop_rule(&mut profile, key, &rule),
        UndoAction::RestoreRule { key, rule } => {
            restore_rule(&mut profile, before.profile, key, &rule)
        }
        UndoAction::MoveRuleBack {
            from_key,
            from_rule,
            to_key,
            to_rule,
        } => {
            drop_rule(&mut profile, to_key, &to_rule);
            restore_rule(&mut profile, before.profile, from_key, &from_rule);
        }
        UndoAction::PutBackSource { id } => {
            put_back_source(&mut profile, before.profile, &id);
            put_back_rule(&mut rules, &old_rules, ("managed", &id));
        }
        // The rules give the source its destination below.
        UndoAction::PutBackSourceFields { id } => {
            put_back_source(&mut profile, before.profile, &id)
        }
        UndoAction::RestoreSourceOrder { common_before } => {
            restore_source_order(&mut profile, &common_before)
        }
        UndoAction::ResetKeys { keys } => {
            for key in keys {
                reset_key(&mut profile, before.profile, &key);
            }
        }
        UndoAction::ReplaceRule(old) => {
            put_back_rule(&mut rules, std::slice::from_ref(&old), rule_key(&old))
        }
        UndoAction::PutBackRule { kind, id } => put_back_rule(&mut rules, &old_rules, (kind, &id)),
        UndoAction::RestoreRuleOrder => restore_rule_order(&mut rules, &old_rules),
    }

    let Some(version) = before.policy.or(after.policy).map(|policy| policy.version) else {
        return Ok(UndoResponse {
            profile: Value::Object(profile),
            policy: None,
        });
    };
    let policy = RoutingPolicy { version, rules };
    let mut portable = Value::Object(profile);
    if let Some(order) = policy.route_order() {
        write_into_profile(&policy, order, &mut portable);
    }
    let Value::Object(mut profile) = portable else {
        unreachable!("the profile stays an object")
    };
    if resolve_route_order(&profile) == resolve_route_order(before.profile) {
        reset_key(&mut profile, before.profile, "RouteOrder");
    }
    // A profile that had no policy needs none again once it says the same itself.
    let own_rules = Draft {
        profile: &profile,
        policy: None,
    }
    .rules();
    let needed = before.policy.is_some() || policy.rules != own_rules;
    Ok(UndoResponse {
        profile: Value::Object(profile),
        policy: needed.then_some(policy),
    })
}

fn reset_key(profile: &mut Map<String, Value>, before: &Map<String, Value>, key: &str) {
    if let Some(value) = before.get(key) {
        profile.insert(key.to_owned(), value.clone());
    } else {
        profile.remove(key);
    }
}

/// Makes the rule `key` what it is in `before`: gone if it is not there, and if it was removed, back
/// after the nearest earlier rule that is left.
fn put_back_rule(rules: &mut Vec<PolicyRule>, before: &[PolicyRule], key: (&str, &str)) {
    let place = |rules: &[PolicyRule], key| rules.iter().position(|rule| rule_key(rule) == key);
    match (place(before, key), place(rules, key)) {
        (Some(old), Some(now)) => rules[now] = before[old].clone(),
        (None, Some(now)) => {
            rules.remove(now);
        }
        (Some(old), None) => {
            let earlier = before[..old]
                .iter()
                .rev()
                .find_map(|rule| place(rules, rule_key(rule)));
            rules.insert(earlier.map_or(0, |at| at + 1), before[old].clone());
        }
        (None, None) => {}
    }
}

/// Puts the rules that `before` has too back in its order; new ones keep their places.
fn restore_rule_order(rules: &mut [PolicyRule], before: &[PolicyRule]) {
    let mut in_order = before
        .iter()
        .filter_map(|rule| find_rule(rules, rule_key(rule)).cloned())
        .collect::<Vec<_>>()
        .into_iter();
    for rule in rules {
        if find_rule(before, rule_key(rule)).is_some()
            && let Some(next) = in_order.next()
        {
            *rule = next;
        }
    }
}

/// Maps each resolver row in `next` to at most one unique row index in `previous` so reordering,
/// scope toggles, and undo neither drop pending input nor duplicate it onto two rows.
pub fn match_pending(
    previous: &[PendingResolverRow],
    next: &[PendingResolverRow],
) -> MatchPendingResponse {
    let mut matches: Vec<Option<usize>> = vec![None; next.len()];
    let mut available: Vec<bool> = vec![true; previous.len()];

    let same_endpoint = |a: &PendingResolverRow, b: &PendingResolverRow| {
        a.r#type == b.r#type && a.ip == b.ip && a.url == b.url
    };
    let same_scope = |a: &PendingResolverRow, b: &PendingResolverRow| {
        same_endpoint(a, b) && a.domains == b.domains
    };
    let same_scope_and_lists =
        |a: &PendingResolverRow, b: &PendingResolverRow| same_scope(a, b) && a.lists == b.lists;

    // Pass 1: exact scope + lists match (same-index first, then reordered).
    match_pass(
        previous,
        next,
        &mut matches,
        &mut available,
        false,
        same_scope_and_lists,
    );
    // Pass 2, when a removed row comes back: exact scope, and the row that has the previous row's first
    // list. The removed row's lists went to the end of another row, so the first one is the row's own.
    if next.len() > previous.len() {
        match_pass(
            previous,
            next,
            &mut matches,
            &mut available,
            false,
            |old, row| {
                same_scope(old, row) && old.lists.first().is_some_and(|id| row.lists.contains(id))
            },
        );
    }
    // Pass 3: exact scope match (same-index first, then reordered).
    match_pass(
        previous,
        next,
        &mut matches,
        &mut available,
        false,
        same_scope,
    );
    // Pass 4: same endpoint (same-index first, then unique remaining candidate only).
    match_pass(
        previous,
        next,
        &mut matches,
        &mut available,
        true,
        same_endpoint,
    );

    MatchPendingResponse { matches }
}

fn match_pass(
    previous: &[PendingResolverRow],
    next: &[PendingResolverRow],
    matches: &mut [Option<usize>],
    available: &mut [bool],
    require_unique: bool,
    predicate: impl Fn(&PendingResolverRow, &PendingResolverRow) -> bool,
) {
    for (i, row) in next.iter().enumerate() {
        if matches[i].is_none()
            && i < previous.len()
            && available[i]
            && predicate(&previous[i], row)
        {
            matches[i] = Some(i);
            available[i] = false;
        }
    }
    for (i, row) in next.iter().enumerate() {
        if matches[i].is_some() {
            continue;
        }
        let mut found: Option<usize> = None;
        let mut ambiguous = false;
        for (j, old) in previous.iter().enumerate() {
            if available[j] && predicate(old, row) {
                if found.is_none() {
                    found = Some(j);
                    if !require_unique {
                        break;
                    }
                } else {
                    ambiguous = true;
                    break;
                }
            }
        }
        if !ambiguous && let Some(j) = found {
            matches[i] = Some(j);
            available[j] = false;
        }
    }
}

pub fn resolve_route_order(profile: &Map<String, Value>) -> [&'static str; 3] {
    let Some(raw) = profile.get("RouteOrder").and_then(Value::as_str) else {
        return DEFAULT_ROUTE_ORDER;
    };
    let lower = raw.to_ascii_lowercase().replace('_', "-");
    let parts: Vec<&str> = lower.split('-').collect();
    if parts.len() != 3 {
        return DEFAULT_ROUTE_ORDER;
    }
    let mut resolved = [""; 3];
    for (index, part) in parts.iter().enumerate() {
        let action = match *part {
            "block" => "block",
            "direct" => "direct",
            "proxy" => "proxy",
            _ => return DEFAULT_ROUTE_ORDER,
        };
        if resolved[..index].contains(&action) {
            return DEFAULT_ROUTE_ORDER;
        }
        resolved[index] = action;
    }
    resolved
}

pub fn resolve_proxy_fallback(profile: &Map<String, Value>) -> Option<bool> {
    match profile.get("GlobalProxy") {
        None | Some(Value::Null) => Some(true),
        Some(Value::Bool(value)) => Some(*value),
        Some(Value::String(text)) if text == "true" => Some(true),
        Some(Value::String(text)) if text == "false" => Some(false),
        _ => None,
    }
}

fn normalize_rule_list(value: &Value) -> Vec<String> {
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    let mut push = |raw: &str| {
        let trimmed = raw.trim();
        if !trimmed.is_empty() && seen.insert(trimmed.to_owned()) {
            out.push(trimmed.to_owned());
        }
    };
    match value {
        Value::Array(items) => {
            for item in items {
                if let Some(text) = item.as_str() {
                    push(text);
                }
            }
        }
        Value::String(text) => {
            for line in text.lines() {
                push(line);
            }
        }
        _ => {}
    }
    out
}

#[derive(Clone, Copy)]
struct Placed<'a> {
    rule: &'a str,
    key: &'static str,
    action: &'static str,
    network: bool,
}

fn placed(profile: &Map<String, Value>) -> Vec<Placed<'_>> {
    let mut items = Vec::new();
    for (key, action, network) in RULE_LISTS {
        let Some(entries) = profile.get(key).and_then(Value::as_array) else {
            continue;
        };
        let mut seen = HashSet::new();
        for entry in entries {
            if let Some(rule) = entry.as_str()
                && seen.insert(rule)
            {
                items.push(Placed {
                    rule,
                    key,
                    action,
                    network,
                });
            }
        }
    }
    items
}

fn describe_with_plans(
    before_draft: Draft<'_>,
    after_draft: Draft<'_>,
) -> Vec<(RoutingChange, UndoAction)> {
    let mut lines: Vec<(RoutingChange, UndoAction)> = Vec::new();
    let (before, after) = (before_draft.profile, after_draft.profile);
    // Without a policy on either side the profile's own fields say everything.
    let has_policy = before_draft.policy.is_some() || after_draft.policy.is_some();
    let (old_rules, new_rules) = if has_policy {
        (before_draft.rules(), after_draft.rules())
    } else {
        Default::default()
    };

    // 1. Rules (O(N) indexed by rule text).
    let was = placed(before);
    let now = placed(after);
    let was_set: HashSet<(&str, &str)> = was.iter().map(|p| (p.key, p.rule)).collect();
    let now_set: HashSet<(&str, &str)> = now.iter().map(|p| (p.key, p.rule)).collect();
    let added: Vec<Placed<'_>> = now
        .iter()
        .copied()
        .filter(|p| !was_set.contains(&(p.key, p.rule)))
        .collect();
    let removed: Vec<Placed<'_>> = was
        .iter()
        .copied()
        .filter(|p| !now_set.contains(&(p.key, p.rule)))
        .collect();

    let mut removed_by_rule: HashMap<&str, Vec<usize>> = HashMap::with_capacity(removed.len());
    for (index, item) in removed.iter().enumerate() {
        removed_by_rule.entry(item.rule).or_default().push(index);
    }
    let mut matched_removed = vec![false; removed.len()];

    for to in added {
        let match_index = removed_by_rule.get(to.rule).and_then(|candidates| {
            candidates
                .iter()
                .copied()
                .find(|&idx| !matched_removed[idx] && removed[idx].action != to.action)
        });
        if let Some(idx) = match_index {
            matched_removed[idx] = true;
            let from = removed[idx];
            lines.push((
                RoutingChange {
                    id: format!("rule:move:{}->{}:{}", from.key, to.key, to.rule),
                    sign: "→",
                    detail: ChangeDetail::RuleMoved {
                        rule: to.rule.to_owned(),
                        from: from.action,
                        to: to.action,
                        network: to.network,
                    },
                },
                UndoAction::MoveRuleBack {
                    from_key: from.key,
                    from_rule: from.rule.to_owned(),
                    to_key: to.key,
                    to_rule: to.rule.to_owned(),
                },
            ));
        } else {
            lines.push((
                RoutingChange {
                    id: format!("rule:add:{}:{}", to.key, to.rule),
                    sign: "+",
                    detail: ChangeDetail::RuleAdded {
                        rule: to.rule.to_owned(),
                        to: to.action,
                        network: to.network,
                    },
                },
                UndoAction::DropRule {
                    key: to.key,
                    rule: to.rule.to_owned(),
                },
            ));
        }
    }
    for (index, from) in removed.iter().enumerate() {
        if matched_removed[index] {
            continue;
        }
        lines.push((
            RoutingChange {
                id: format!("rule:remove:{}:{}", from.key, from.rule),
                sign: "−",
                detail: ChangeDetail::RuleRemoved {
                    rule: from.rule.to_owned(),
                    from: from.action,
                    network: from.network,
                },
            },
            UndoAction::RestoreRule {
                key: from.key,
                rule: from.rule.to_owned(),
            },
        ));
    }

    describe_custom_rules(&old_rules, &new_rules, &mut lines);

    // 2. ManagedSources.
    let old_target = |id: &str| find_rule(&old_rules, ("managed", id)).and_then(PolicyRule::target);
    let new_target = |id: &str| find_rule(&new_rules, ("managed", id)).and_then(PolicyRule::target);
    let old_sources = unique_sources(before);
    let new_sources = unique_sources(after);
    let old_by_id: HashMap<&str, &Map<String, Value>> = old_sources
        .iter()
        .map(|(id, source)| (id.as_str(), *source))
        .collect();
    let new_by_id: HashMap<&str, &Map<String, Value>> = new_sources
        .iter()
        .map(|(id, source)| (id.as_str(), *source))
        .collect();

    for (id, source) in &new_sources {
        let host = extract_host(source.get("url").and_then(Value::as_str).unwrap_or(""));
        if let Some(old) = old_by_id.get(id.as_str()) {
            // In a policy the list's rule says where it goes, so each is undone without the other.
            let rule = old_target(id).zip(new_target(id));
            let (moved, edited) = if let Some((from, to)) = rule {
                (from != to, !same_besides_destination(old, source))
            } else {
                let moved = !canonical_json_eq(old.get("destination"), source.get("destination"));
                (moved, !moved && !canonical_map_eq(old, source))
            };
            if moved {
                let (from_target, to_target) = match rule {
                    Some((from, to)) => (Some(from.clone()), Some(to.clone())),
                    None => (local_target(old_target(id)), local_target(new_target(id))),
                };
                lines.push((
                    RoutingChange {
                        id: format!("source:move:{id}"),
                        sign: "→",
                        detail: ChangeDetail::SourceMoved {
                            source_id: id.clone(),
                            host: host.clone(),
                            from: source_destination(old.get("destination")),
                            from_target,
                            to: source_destination(source.get("destination")),
                            to_target,
                        },
                    },
                    match rule {
                        Some(_) => UndoAction::PutBackRule {
                            kind: "managed",
                            id: id.clone(),
                        },
                        None => UndoAction::PutBackSource { id: id.clone() },
                    },
                ));
            }
            if edited {
                lines.push((
                    RoutingChange {
                        id: format!("source:edit:{id}"),
                        sign: "~",
                        detail: ChangeDetail::SourceEdited {
                            source_id: id.clone(),
                            host,
                        },
                    },
                    UndoAction::PutBackSourceFields { id: id.clone() },
                ));
            }
        } else {
            lines.push((
                RoutingChange {
                    id: format!("source:add:{id}"),
                    sign: "+",
                    detail: ChangeDetail::SourceAdded {
                        source_id: id.clone(),
                        host,
                        to: source_destination(source.get("destination")),
                        to_target: local_target(new_target(id)),
                    },
                },
                UndoAction::PutBackSource { id: id.clone() },
            ));
        }
    }
    for (id, source) in &old_sources {
        if !new_by_id.contains_key(id.as_str()) {
            let host = extract_host(source.get("url").and_then(Value::as_str).unwrap_or(""));
            lines.push((
                RoutingChange {
                    id: format!("source:remove:{id}"),
                    sign: "−",
                    detail: ChangeDetail::SourceRemoved {
                        source_id: id.clone(),
                        host,
                        from: source_destination(source.get("destination")),
                        from_target: local_target(old_target(id)),
                    },
                },
                UndoAction::PutBackSource { id: id.clone() },
            ));
        }
    }

    let common_before: Vec<String> = old_sources
        .iter()
        .filter(|(id, _)| new_by_id.contains_key(id.as_str()))
        .map(|(id, _)| id.clone())
        .collect();
    let common_after: Vec<String> = new_sources
        .iter()
        .filter(|(id, _)| old_by_id.contains_key(id.as_str()))
        .map(|(id, _)| id.clone())
        .collect();
    if common_before != common_after {
        let order_hosts: Vec<String> = common_after
            .iter()
            .map(|id| {
                let url = new_by_id
                    .get(id.as_str())
                    .and_then(|s| s.get("url"))
                    .and_then(Value::as_str)
                    .unwrap_or("");
                extract_host(url)
            })
            .collect();
        lines.push((
            RoutingChange {
                id: "source:order".to_owned(),
                sign: "~",
                detail: ChangeDetail::ManagedSourcesOrder { order_hosts },
            },
            UndoAction::RestoreSourceOrder { common_before },
        ));
    }

    // 3. The order of the policy's rules, or RouteOrder.
    let to_order = resolve_route_order(after);
    if has_policy {
        let common = |rules: &'_ [PolicyRule], others: &[PolicyRule]| -> Vec<PolicyRule> {
            rules
                .iter()
                .filter(|rule| find_rule(others, rule_key(rule)).is_some())
                .cloned()
                .collect()
        };
        let old_order = common(&old_rules, &new_rules);
        let new_order = common(&new_rules, &old_rules);
        if !old_order
            .iter()
            .map(rule_key)
            .eq(new_order.iter().map(rule_key))
        {
            let sections_only = new_order
                .iter()
                .all(|rule| matches!(rule, PolicyRule::Builtin { .. }));
            lines.push((
                RoutingChange {
                    id: "order".to_owned(),
                    sign: "~",
                    detail: if sections_only {
                        ChangeDetail::Order { order: to_order }
                    } else {
                        ChangeDetail::RuleOrder
                    },
                },
                UndoAction::RestoreRuleOrder,
            ));
        }
    } else if resolve_route_order(before) != to_order {
        lines.push((
            RoutingChange {
                id: "order".to_owned(),
                sign: "~",
                detail: ChangeDetail::Order { order: to_order },
            },
            UndoAction::ResetKeys {
                keys: vec!["RouteOrder".to_owned()],
            },
        ));
    }

    // 4. GlobalProxy fallback.
    if let (Some(was_proxy), Some(now_proxy)) = (
        resolve_proxy_fallback(before),
        resolve_proxy_fallback(after),
    ) && was_proxy != now_proxy
    {
        lines.push((
            RoutingChange {
                id: "fallback".to_owned(),
                sign: "~",
                detail: ChangeDetail::Fallback { proxy: now_proxy },
            },
            UndoAction::ResetKeys {
                keys: vec!["GlobalProxy".to_owned()],
            },
        ));
    }

    // 5. Grouped settings (including unknown/provider keys).
    // Match Dart/Kotlin/Swift: group all 8 DNS keys whenever "DnsLookups" is present on either
    // profile, including an explicit `null`.
    let has_lookups = before.contains_key("DnsLookups") || after.contains_key("DnsLookups");
    let all_keys: BTreeSet<&str> = before
        .keys()
        .chain(after.keys())
        .map(String::as_str)
        .collect();
    let mut settings: Vec<(SettingGroup, Vec<String>)> = Vec::new();
    for key in all_keys {
        if RULE_KEYS.contains(&key) {
            continue;
        }
        if setting_values_equal(key, before.get(key), after.get(key)) {
            continue;
        }
        let group = if has_lookups && DNS_KEYS.contains(&key) {
            SettingGroup::BuiltIn("dnsLookups")
        } else {
            setting_group(key)
        };
        if let Some((_, keys)) = settings.iter_mut().find(|(existing, _)| *existing == group) {
            keys.push(key.to_owned());
        } else {
            settings.push((group, vec![key.to_owned()]));
        }
    }
    for (group, keys) in settings {
        let reset_keys = if has_lookups && matches!(group, SettingGroup::BuiltIn("dnsLookups")) {
            DNS_KEYS.iter().map(|&k| k.to_owned()).collect()
        } else {
            keys
        };
        let (id, setting_id, raw_key) = match group {
            SettingGroup::BuiltIn(sid) => (format!("setting:{sid}"), sid.to_owned(), false),
            SettingGroup::RawKey(raw) => {
                let change_id =
                    if BUILT_IN_SETTING_IDS.contains(&raw.as_str()) || raw.starts_with("raw:") {
                        format!("setting:raw:{raw}")
                    } else {
                        format!("setting:{raw}")
                    };
                (change_id, raw, true)
            }
        };
        lines.push((
            RoutingChange {
                id,
                sign: "~",
                detail: ChangeDetail::Setting {
                    setting_id,
                    raw_key,
                },
            },
            UndoAction::ResetKeys { keys: reset_keys },
        ));
    }

    lines
}

fn describe_custom_rules(
    old_rules: &[PolicyRule],
    new_rules: &[PolicyRule],
    lines: &mut Vec<(RoutingChange, UndoAction)>,
) {
    let mut push = |change: &str, rule_id: &str, sign, detail, undo| {
        let id = format!("custom:{change}:{rule_id}");
        lines.push((RoutingChange { id, sign, detail }, undo));
    };
    let custom = |rule: &PolicyRule| match rule {
        PolicyRule::Custom {
            id,
            domains,
            ips,
            target,
        } => Some((
            id.clone(),
            [&domains[..], &ips[..]].concat(),
            target.clone(),
        )),
        _ => None,
    };
    for rule in new_rules {
        let Some((id, matchers, to)) = custom(rule) else {
            continue;
        };
        let Some(old) = find_rule(old_rules, rule_key(rule)) else {
            let detail = ChangeDetail::CustomAdded {
                matchers,
                to: portable_name(&to),
                to_target: Some(to.clone()),
            };
            let undo = UndoAction::PutBackRule {
                kind: "custom",
                id: id.clone(),
            };
            push("add", &id, "+", detail, undo);
            continue;
        };
        // Each is undone without the other.
        let (mut moved_back, mut matchers_back) = (rule.clone(), old.clone());
        if let (Some(target), Some(from)) = (moved_back.target_mut(), old.target())
            && *target != *from
        {
            target.clone_from(from);
            let detail = ChangeDetail::CustomMoved {
                matchers: matchers.clone(),
                from: portable_name(from),
                from_target: Some(from.clone()),
                to: portable_name(&to),
                to_target: Some(to.clone()),
            };
            push(
                "move",
                &id,
                "→",
                detail,
                UndoAction::ReplaceRule(moved_back),
            );
        }
        if let Some(target) = matchers_back.target_mut() {
            *target = to;
        }
        if matchers_back != *rule {
            let undo = UndoAction::ReplaceRule(matchers_back);
            push(
                "edit",
                &id,
                "~",
                ChangeDetail::CustomEdited { matchers },
                undo,
            );
        }
    }
    for rule in old_rules {
        if let Some((id, matchers, from)) = custom(rule)
            && find_rule(new_rules, rule_key(rule)).is_none()
        {
            let detail = ChangeDetail::CustomRemoved {
                matchers,
                from: portable_name(&from),
                from_target: Some(from.clone()),
            };
            let undo = UndoAction::PutBackRule {
                kind: "custom",
                id: id.clone(),
            };
            push("remove", &id, "−", detail, undo);
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
enum SettingGroup {
    BuiltIn(&'static str),
    RawKey(String),
}

const BUILT_IN_SETTING_IDS: &[&str] = &[
    "profileName",
    "remoteDns",
    "directDns",
    "domainsUsingDirectDns",
    "dnsLookups",
    "keepDomainIdentity",
    "staticDnsHosts",
    "resolveDomainsForRouting",
    "reduceRoutingDataSize",
    "geoipUrl",
    "geositeUrl",
];

fn setting_group(key: &str) -> SettingGroup {
    match key {
        "Name" => SettingGroup::BuiltIn("profileName"),
        "RemoteDNSType" | "RemoteDNSIP" | "RemoteDNSDomain" => SettingGroup::BuiltIn("remoteDns"),
        "DomesticDNSType" | "DomesticDNSIP" | "DomesticDNSDomain" => {
            SettingGroup::BuiltIn("directDns")
        }
        "DomesticDNSDomains" => SettingGroup::BuiltIn("domainsUsingDirectDns"),
        "DnsLookups" => SettingGroup::BuiltIn("dnsLookups"),
        "FakeDNS" | "FakeDns" => SettingGroup::BuiltIn("keepDomainIdentity"),
        "DnsHosts" => SettingGroup::BuiltIn("staticDnsHosts"),
        "DomainStrategy" => SettingGroup::BuiltIn("resolveDomainsForRouting"),
        "UseChunkFiles" => SettingGroup::BuiltIn("reduceRoutingDataSize"),
        "Geoipurl" | "GeoipUrl" => SettingGroup::BuiltIn("geoipUrl"),
        "Geositeurl" | "GeositeUrl" => SettingGroup::BuiltIn("geositeUrl"),
        other => SettingGroup::RawKey(other.to_owned()),
    }
}

fn is_decoder_bool_flag(key: &str) -> bool {
    matches!(key, "GlobalProxy" | "UseChunkFiles" | "FakeDNS" | "FakeDns")
}

fn as_flag_bool(value: Option<&Value>) -> Option<bool> {
    match value {
        Some(Value::Bool(b)) => Some(*b),
        Some(Value::String(s)) if s == "true" => Some(true),
        Some(Value::String(s)) if s == "false" => Some(false),
        _ => None,
    }
}

fn setting_values_equal(key: &str, before: Option<&Value>, after: Option<&Value>) -> bool {
    if is_decoder_bool_flag(key)
        && let (Some(a), Some(b)) = (as_flag_bool(before), as_flag_bool(after))
    {
        return a == b;
    }
    canonical_json_eq(before, after)
}

fn canonical_json_eq(a: Option<&Value>, b: Option<&Value>) -> bool {
    let a = a.filter(|value| !value.is_null());
    let b = b.filter(|value| !value.is_null());
    match (a, b) {
        (None, None) => true,
        (Some(x), Some(y)) => canonical_value_eq(x, y),
        _ => false,
    }
}

fn canonical_value_eq(a: &Value, b: &Value) -> bool {
    match (a, b) {
        (Value::Null, Value::Null) => true,
        (Value::Bool(x), Value::Bool(y)) => x == y,
        (Value::Number(x), Value::Number(y)) => numbers_equal(x, y),
        (Value::String(x), Value::String(y)) => x == y,
        (Value::Array(xs), Value::Array(ys)) => {
            xs.len() == ys.len()
                && xs
                    .iter()
                    .zip(ys.iter())
                    .all(|(x, y)| canonical_value_eq(x, y))
        }
        (Value::Object(xm), Value::Object(ym)) => canonical_map_eq(xm, ym),
        _ => false,
    }
}

fn same_besides_destination(a: &Map<String, Value>, b: &Map<String, Value>) -> bool {
    let [mut a, mut b] = [a, b].map(Map::clone);
    a.remove("destination");
    b.remove("destination");
    canonical_map_eq(&a, &b)
}

fn canonical_map_eq(a: &Map<String, Value>, b: &Map<String, Value>) -> bool {
    a.len() == b.len()
        && a.iter().all(|(key, value)| {
            b.get(key)
                .is_some_and(|other| canonical_value_eq(value, other))
        })
}

fn numbers_equal(a: &Number, b: &Number) -> bool {
    if a == b {
        return true;
    }
    if let (Some(x), Some(y)) = (a.as_i64(), b.as_i64()) {
        return x == y;
    }
    if let (Some(x), Some(y)) = (a.as_u64(), b.as_u64()) {
        return x == y;
    }
    // Compare integer and floating-point JSON numbers without rounding the integer to f64
    // (e.g. 9007199254740993 vs 9007199254740992.0 remain distinct).
    fn int_eq_f64(int_value: i128, float_value: f64) -> bool {
        const TWO_POW_64: f64 = 18_446_744_073_709_551_616.0;
        float_value.is_finite()
            && float_value.fract() == 0.0
            && float_value >= (i64::MIN as f64)
            && float_value < TWO_POW_64
            && (float_value as i128) == int_value
    }
    if let Some(x) = a
        .as_i64()
        .map(i128::from)
        .or_else(|| a.as_u64().map(i128::from))
    {
        return b.as_f64().is_some_and(|y| int_eq_f64(x, y));
    }
    if let Some(y) = b
        .as_i64()
        .map(i128::from)
        .or_else(|| b.as_u64().map(i128::from))
    {
        return a.as_f64().is_some_and(|x| int_eq_f64(y, x));
    }
    if let (Some(x), Some(y)) = (a.as_f64(), b.as_f64()) {
        return x == y;
    }
    false
}

fn source_id(source: &Map<String, Value>) -> String {
    match source.get("id") {
        Some(Value::String(s)) => s.clone(),
        None | Some(Value::Null) => String::new(),
        Some(other) => other.to_string(),
    }
}

fn raw_sources(profile: &Map<String, Value>) -> Vec<&Map<String, Value>> {
    profile
        .get("ManagedSources")
        .and_then(Value::as_array)
        .map(|items| items.iter().filter_map(Value::as_object).collect())
        .unwrap_or_default()
}

fn unique_sources(profile: &Map<String, Value>) -> Vec<(String, &Map<String, Value>)> {
    let mut seen = HashSet::new();
    let mut result = Vec::new();
    for source in raw_sources(profile) {
        let id = source_id(source);
        if seen.insert(id.clone()) {
            result.push((id, source));
        }
    }
    result
}

fn source_destination(value: Option<&Value>) -> &'static str {
    match value.and_then(Value::as_str) {
        Some("block") => "block",
        Some("direct") => "direct",
        Some("proxy") => "proxy",
        _ => "dns",
    }
}

fn extract_host(url: &str) -> String {
    Url::parse(url.trim())
        .ok()
        .and_then(|parsed| {
            parsed
                .host_str()
                .filter(|host| !host.is_empty())
                .map(str::to_owned)
        })
        .unwrap_or_else(|| url.to_owned())
}

fn drop_rule(profile: &mut Map<String, Value>, key: &str, rule: &str) {
    if let Some(Value::Array(items)) = profile.get_mut(key) {
        items.retain(|item| item.as_str() != Some(rule));
    }
}

fn restore_rule(
    profile: &mut Map<String, Value>,
    before: &Map<String, Value>,
    key: &str,
    rule: &str,
) {
    let mut rules: Vec<Value> = profile
        .get(key)
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let before_index = before
        .get(key)
        .and_then(Value::as_array)
        .and_then(|items| items.iter().position(|item| item.as_str() == Some(rule)))
        .unwrap_or(0);
    let at = before_index.min(rules.len());
    rules.insert(at, Value::String(rule.to_owned()));
    profile.insert(key.to_owned(), Value::Array(rules));
}

fn restore_source_order(profile: &mut Map<String, Value>, common_before: &[String]) {
    let current = raw_sources(profile);
    let mut by_id: HashMap<String, Value> = HashMap::new();
    for item in &current {
        by_id
            .entry(source_id(item))
            .or_insert_with(|| Value::Object((*item).clone()));
    }
    let ordered: Vec<Value> = common_before
        .iter()
        .filter_map(|id| by_id.get(id).cloned())
        .collect();
    let common_set: HashSet<&str> = common_before.iter().map(String::as_str).collect();
    let mut next_original = ordered.into_iter();
    let mut placed = HashSet::new();
    let mut updated = Vec::with_capacity(current.len());
    for item in current {
        let id = source_id(item);
        if common_set.contains(id.as_str()) && placed.insert(id) {
            if let Some(restored) = next_original.next() {
                updated.push(restored);
            }
        } else {
            updated.push(Value::Object(item.clone()));
        }
    }
    profile.insert("ManagedSources".to_owned(), Value::Array(updated));
}

fn put_back_source(profile: &mut Map<String, Value>, before: &Map<String, Value>, id: &str) {
    let before_sources = raw_sources(before);
    let at = before_sources.iter().position(|item| source_id(item) == id);
    let mut current: Vec<Map<String, Value>> = raw_sources(profile).into_iter().cloned().collect();
    let current_at = current.iter().position(|item| source_id(item) == id);

    match (at, current_at) {
        (Some(old_idx), Some(cur_idx)) => {
            current[cur_idx] = before_sources[old_idx].clone();
        }
        (None, _) => {
            current.retain(|item| source_id(item) != id);
        }
        (Some(old_idx), None) => {
            // Place the restored source before the earliest surviving neighbor that followed it
            // in `before`, so restoring one of several removed sources never introduces a reorder.
            let insert_at = before_sources[old_idx + 1..]
                .iter()
                .filter_map(|after_item| {
                    let after_id = source_id(after_item);
                    current.iter().position(|cur| source_id(cur) == after_id)
                })
                .min()
                .unwrap_or(current.len());
            current.insert(insert_at, before_sources[old_idx].clone());
        }
    }

    if current.is_empty() && !before.contains_key("ManagedSources") {
        profile.remove("ManagedSources");
    } else {
        profile.insert(
            "ManagedSources".to_owned(),
            Value::Array(current.into_iter().map(Value::Object).collect()),
        );
    }

    let before_is_dns = at.is_some_and(|old_idx| {
        before_sources[old_idx]
            .get("destination")
            .and_then(Value::as_str)
            == Some("dns")
    });
    if before_is_dns {
        restore_dns_list_owner(profile, before, id);
    } else {
        remove_dns_list_owner(profile, id);
    }
}

fn remove_dns_list_owner(profile: &mut Map<String, Value>, id: &str) {
    let Some(rows) = profile
        .get_mut("DnsLookups")
        .and_then(Value::as_object_mut)
        .and_then(|lookups| lookups.get_mut("Resolvers"))
        .and_then(Value::as_array_mut)
    else {
        return;
    };
    for row in rows.iter_mut() {
        let Some(map) = row.as_object_mut() else {
            continue;
        };
        let Some(lists) = map.get_mut("Lists").and_then(Value::as_array_mut) else {
            continue;
        };
        let before_len = lists.len();
        lists.retain(|entry| entry.as_str() != Some(id));
        if lists.len() != before_len && lists.is_empty() {
            map.remove("Lists");
        }
    }
}

fn restore_dns_list_owner(profile: &mut Map<String, Value>, before: &Map<String, Value>, id: &str) {
    let Some(previous) = before
        .get("DnsLookups")
        .and_then(Value::as_object)
        .and_then(|lookups| lookups.get("Resolvers"))
        .and_then(Value::as_array)
    else {
        return;
    };
    let Some(rows) = profile
        .get_mut("DnsLookups")
        .and_then(Value::as_object_mut)
        .and_then(|lookups| lookups.get_mut("Resolvers"))
        .and_then(Value::as_array_mut)
    else {
        return;
    };

    let Some(owner) = previous.iter().position(|row| {
        row.as_object()
            .is_some_and(|map| string_list(map, "Lists").iter().any(|item| item == id))
    }) else {
        return;
    };
    if rows.iter().any(|row| {
        row.as_object()
            .is_some_and(|map| string_list(map, "Lists").iter().any(|item| item == id))
    }) {
        return;
    }
    let Some(old) = previous[owner].as_object() else {
        return;
    };
    let old_lists = string_list(old, "Lists");
    let old_domains = optional_string_list(old, "Domains");
    let mut others = old_lists.clone();
    if let Some(pos) = others.iter().position(|item| item == id) {
        others.remove(pos);
    }

    let mut available: Vec<usize> = rows
        .iter()
        .enumerate()
        .filter_map(|(idx, row)| {
            row.as_object()
                .filter(|map| map.get("Domains").is_some_and(Value::is_array))
                .map(|_| idx)
        })
        .collect();

    // Exclude unchanged siblings first. The owner itself may have moved and had its endpoint or
    // domains edited since the profile was opened.
    for (sibling_idx, sibling_val) in previous.iter().enumerate() {
        if sibling_idx == owner {
            continue;
        }
        let Some(sibling) = sibling_val.as_object() else {
            continue;
        };
        let Some(sibling_domains) = optional_string_list(sibling, "Domains") else {
            continue;
        };
        let sibling_lists = string_list(sibling, "Lists");
        let unchanged: Vec<usize> = available
            .iter()
            .copied()
            .filter(|&idx| {
                rows[idx].as_object().is_some_and(|row| {
                    resolver_endpoint_eq(row, sibling)
                        && optional_string_list(row, "Domains").as_ref() == Some(&sibling_domains)
                        && string_list(row, "Lists") == sibling_lists
                })
            })
            .collect();
        if unchanged.len() == 1 {
            available.retain(|&idx| idx != unchanged[0]);
        }
    }
    if available.is_empty() {
        return;
    }

    let endpoint_matches: Vec<usize> = available
        .iter()
        .copied()
        .filter(|&idx| {
            rows[idx]
                .as_object()
                .is_some_and(|row| resolver_endpoint_eq(row, old))
        })
        .collect();
    let possible = if endpoint_matches.is_empty() {
        available
    } else {
        endpoint_matches
    };

    let same_lists: Vec<usize> = possible
        .iter()
        .copied()
        .filter(|&idx| {
            rows[idx]
                .as_object()
                .is_some_and(|row| string_list(row, "Lists") == others)
        })
        .collect();
    let candidates = if same_lists.is_empty() {
        possible
    } else {
        same_lists
    };

    let same_sites: Vec<usize> = candidates
        .iter()
        .copied()
        .filter(|&idx| {
            rows[idx]
                .as_object()
                .is_some_and(|row| optional_string_list(row, "Domains") == old_domains)
        })
        .collect();
    let owners = if same_sites.is_empty() {
        candidates
    } else {
        same_sites
    };

    let target_idx = if owners.contains(&owner) {
        owner
    } else {
        owners[0]
    };
    if let Some(target) = rows[target_idx].as_object_mut() {
        let mut lists = string_list(target, "Lists");
        let insert_at = old_lists
            .iter()
            .position(|item| item == id)
            .unwrap_or(lists.len())
            .min(lists.len());
        lists.insert(insert_at, id.to_owned());
        target.insert(
            "Lists".to_owned(),
            Value::Array(lists.into_iter().map(Value::String).collect()),
        );
    }
}

fn resolver_endpoint_eq(a: &Map<String, Value>, b: &Map<String, Value>) -> bool {
    a.get("Type").and_then(Value::as_str) == b.get("Type").and_then(Value::as_str)
        && str_field(a, "IP") == str_field(b, "IP")
        && str_field(a, "Url") == str_field(b, "Url")
}

fn str_field<'a>(map: &'a Map<String, Value>, key: &str) -> &'a str {
    map.get(key).and_then(Value::as_str).unwrap_or("")
}

fn string_list(map: &Map<String, Value>, key: &str) -> Vec<String> {
    map.get(key)
        .and_then(Value::as_array)
        .map(|items| {
            items
                .iter()
                .filter_map(Value::as_str)
                .map(str::to_owned)
                .collect()
        })
        .unwrap_or_default()
}

fn optional_string_list(map: &Map<String, Value>, key: &str) -> Option<Vec<String>> {
    map.get(key).and_then(Value::as_array).map(|items| {
        items
            .iter()
            .filter_map(Value::as_str)
            .map(str::to_owned)
            .collect()
    })
}
