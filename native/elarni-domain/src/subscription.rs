//! What a subscription's catalog does with a refresh, once for every app: when to refresh next
//! (`schedule`) and which stored server each fetched one continues (`merge`). Time, the jitter
//! draw and new IDs come from the caller, so the same input always gives the same answer.
use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::catalog::{identity, keep_short_ids, node_identity, stable_node_identity};

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum SubscriptionError {
    #[error("invalid subscription payload: {0}")]
    Invalid(&'static str),
    /// The feed listed servers and the app refused every one: a failed refresh, not an empty feed.
    #[error("every_server_refused")]
    EveryServerRefused,
}

const MIN_DELAY: f64 = 900.0;
const MAX_DELAY: f64 = 604_800.0;
const RETRY_DELAYS: [f64; 3] = [60.0, 300.0, 1800.0];
const APPROVAL_WAIT: f64 = 7200.0;
const DEFAULT_HOURS: i64 = 4;
/// Answers that a retry within minutes cannot change: the provider or the user must act.
const WAIT_INTERVAL_CODES: [&str; 6] = [
    "subscription_unavailable",
    "subscription_denied",
    "encrypted_feed",
    "unsupported_profile",
    "hwid_required",
    "hwid_limit",
];
const MAX_NODES: usize = 16_384;
const MAX_SKIPPED_KINDS: usize = 5;

#[derive(Debug, Clone, Default, Deserialize, Serialize, PartialEq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ScheduleState {
    #[serde(default)]
    pub status: Option<String>,
    #[serde(default)]
    pub next_refresh_at: Option<f64>,
    #[serde(default)]
    pub failures: u32,
    #[serde(default)]
    pub refresh_error: Option<String>,
    #[serde(default)]
    pub last_successful_fetch: Option<f64>,
    #[serde(default)]
    pub refresh_interval: Option<f64>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RefreshHours {
    /// The user's choice for this subscription, as stored: a whole number, or text holding one.
    #[serde(default, rename = "override")]
    pub user: Option<Value>,
    #[serde(default)]
    pub provider: Option<i64>,
    #[serde(default)]
    pub setting: Option<i64>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScheduleRequest {
    pub op: String,
    #[serde(default)]
    pub state: ScheduleState,
    #[serde(default)]
    pub hours: RefreshHours,
    pub now: f64,
    #[serde(default)]
    pub jitter: Option<f64>,
    #[serde(default)]
    pub code: Option<String>,
    #[serde(default)]
    pub manual: bool,
    #[serde(default)]
    pub at: Option<f64>,
}

/// The user's hours (any whole number, held to 1..168), else the provider's (1..168 only), else
/// the setting's (held to 1..168), else 4.
pub fn refresh_hours(hours: &RefreshHours) -> i64 {
    if let Some(user) = hours.user.as_ref().and_then(whole_hours) {
        return user.clamp(1, 168);
    }
    if let Some(provider) = hours.provider.filter(|hours| (1..=168).contains(hours)) {
        return provider;
    }
    hours.setting.unwrap_or(DEFAULT_HOURS).clamp(1, 168)
}

/// A whole number of hours: an integer, an integral float, or text of an optional sign and ASCII
/// digits; a value past the integer range saturates.
fn whole_hours(value: &Value) -> Option<i64> {
    match value {
        Value::Number(number) => number.as_i64().or_else(|| {
            number.as_u64().map(|_| i64::MAX).or_else(|| {
                number
                    .as_f64()
                    .filter(|f| f.is_finite() && f.fract() == 0.0)
                    .map(|f| f as i64)
            })
        }),
        Value::String(text) => {
            let text = text.trim();
            let (negative, digits) = match text.strip_prefix('-') {
                Some(rest) => (true, rest),
                None => (false, text.strip_prefix('+').unwrap_or(text)),
            };
            if digits.is_empty() || !digits.bytes().all(|byte| byte.is_ascii_digit()) {
                return None;
            }
            Some(match digits.parse::<i64>() {
                Ok(number) if negative => -number,
                Ok(number) => number,
                Err(_) if negative => i64::MIN,
                Err(_) => i64::MAX,
            })
        }
        _ => None,
    }
}

fn clamp_delay(seconds: f64) -> f64 {
    seconds.clamp(MIN_DELAY, MAX_DELAY)
}

/// One step of the refresh schedule. `success`, `failure` and `approval` return the new state;
/// `next` the time the subscription is eligible to refresh at; `due` whether `at` has come, or is
/// further ahead than any schedule can be (written under a clock that was wrong).
pub fn schedule(request: ScheduleRequest) -> Result<Value, SubscriptionError> {
    let now = request.now;
    if !now.is_finite() {
        return Err(SubscriptionError::Invalid("now"));
    }
    let interval = (refresh_hours(&request.hours) * 3600) as f64;
    let mut state = request.state;
    if !matches!(
        state.status.as_deref(),
        None | Some("pending" | "ready" | "failed" | "needsApproval")
    ) {
        return Err(SubscriptionError::Invalid("status"));
    }
    match request.op.as_str() {
        "success" => {
            let jitter = request
                .jitter
                .filter(|jitter| (0.0..=1.0).contains(jitter))
                .ok_or(SubscriptionError::Invalid("jitter"))?;
            state = ScheduleState {
                status: Some("ready".into()),
                next_refresh_at: Some(now + clamp_delay(interval * (0.9 + 0.2 * jitter))),
                failures: 0,
                refresh_error: None,
                last_successful_fetch: Some(now),
                refresh_interval: Some(interval),
            };
            Ok(json!({"state": state}))
        }
        "failure" => {
            let code = request
                .code
                .filter(|code| !code.is_empty() && code.len() <= 64)
                .ok_or(SubscriptionError::Invalid("code"))?;
            if WAIT_INTERVAL_CODES.contains(&code.as_str()) {
                state.failures = 0;
                state.next_refresh_at = Some(now + interval);
            } else {
                state.failures = if request.manual { 0 } else { state.failures }.saturating_add(1);
                let step = (state.failures as usize - 1).min(RETRY_DELAYS.len() - 1);
                state.next_refresh_at = Some(now + RETRY_DELAYS[step]);
            }
            state.status = Some("failed".into());
            state.refresh_error = Some(code);
            Ok(json!({"state": state}))
        }
        "approval" => {
            state.status = Some("needsApproval".into());
            state.failures = 0;
            state.next_refresh_at = Some(now + APPROVAL_WAIT.min(interval));
            Ok(json!({"state": state}))
        }
        "next" => Ok(json!({"at": next_refresh(&state, interval, now)})),
        "due" => {
            let horizon = clamp_delay(interval * 1.1) + 3600.0;
            let due = request
                .at
                .is_some_and(|at| at.is_finite() && (at <= now || at > now + horizon));
            Ok(json!({"due": due}))
        }
        _ => Err(SubscriptionError::Invalid("op")),
    }
}

fn next_refresh(state: &ScheduleState, interval: f64, now: f64) -> f64 {
    let status = state.status.as_deref();
    // A time an older version did not write is now: the subscription is not left waiting forever.
    if status == Some("needsApproval")
        || status == Some("failed")
        || state.refresh_error.is_some()
        || state.failures > 0
    {
        return state.next_refresh_at.unwrap_or(now);
    }
    if let Some(last) = state.last_successful_fetch {
        // The hours changed since the last refresh, or a record does not say which it used:
        // count the current interval from it.
        if state.refresh_interval != Some(interval) {
            return last + interval;
        }
        return state.next_refresh_at.unwrap_or(last + interval);
    }
    state.next_refresh_at.unwrap_or(now)
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PreviousNode {
    pub id: String,
    #[serde(default)]
    pub format: String,
    pub config: Value,
    /// The provider's name, not the user's rename.
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub hidden: bool,
    #[serde(default)]
    pub feed_index: Option<i64>,
    #[serde(default)]
    pub last_success_at: Option<f64>,
    #[serde(default)]
    pub group_overrides: BTreeMap<String, String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ImportedNode {
    pub format: String,
    pub config: Value,
    #[serde(default)]
    pub name: String,
    /// The app's compiler refused it with the current settings.
    #[serde(default)]
    pub refused: bool,
}

#[derive(Debug, Clone, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Skipped {
    #[serde(default)]
    pub count: u64,
    #[serde(default)]
    pub kinds: Vec<String>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Automation {
    #[serde(default)]
    pub enabled: bool,
    /// The recovery list, in its order.
    #[serde(default, rename = "nodeIDs")]
    pub node_ids: Vec<String>,
    /// The listed servers of other subscriptions that recovery may use now.
    #[serde(default)]
    pub eligible_elsewhere: Vec<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct MergeRequest {
    #[serde(default)]
    pub previous: Vec<PreviousNode>,
    pub imported: Vec<ImportedNode>,
    #[serde(default)]
    pub import_skipped: Skipped,
    #[serde(default)]
    pub selected: Option<String>,
    #[serde(default)]
    pub automation: Automation,
    #[serde(default)]
    pub explicit_import: bool,
    pub now: f64,
}

#[derive(Debug, Clone, Serialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct MergedNode {
    pub position: usize,
    pub previous_id: Option<String>,
    pub unchanged: bool,
    pub hidden: bool,
    /// Present when it differs from the imported config: a group choice applied again, or REALITY
    /// values kept.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub config: Option<Value>,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq, Hash)]
#[serde(untagged)]
pub enum Candidate {
    Elsewhere { id: String },
    Here { position: usize },
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct Selection {
    /// keep: leave the selection; replace: this refresh removed it, take the first usable
    /// candidate or, with none, clear it and end the connection intent; select: an import into
    /// an empty selection.
    pub action: &'static str,
    pub candidates: Vec<Candidate>,
}

#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct MergeReply {
    pub nodes: Vec<MergedNode>,
    pub selection: Selection,
    pub skipped: Skipped,
}

/// Apple stored a bare outbound without a format, or as "xrayOutbound"; it is an Xray profile.
fn normalized_format(format: &str) -> &str {
    match format {
        "" | "xrayOutbound" => "xrayProfile",
        other => other,
    }
}

fn canonical(value: &Value) -> String {
    // serde_json keeps object keys sorted here (no preserve_order), so equal values print alike.
    value.to_string()
}

/// What a server is besides its name: its format's class (the protocol, "Xray profile" for several
/// outbounds, MTProto for a Telegram proxy) and the first outbound's network and security as
/// written, an absent one as its own value.
fn server_class(format: &str, config: &Value) -> (String, Option<String>, Option<String>) {
    if format == "telegram" {
        return ("MTProto".into(), None, None);
    }
    let outbounds = match config.get("outbounds").and_then(Value::as_array) {
        Some(outbounds) => outbounds.as_slice(),
        None => std::slice::from_ref(config),
    };
    let Some(first) = outbounds.first() else {
        return ("Xray profile".into(), None, None);
    };
    let stream = first.get("streamSettings");
    let field = |key: &str| {
        stream
            .and_then(|stream| stream.get(key))
            .and_then(Value::as_str)
            .map(str::to_owned)
    };
    let class = if outbounds.len() > 1 {
        "Xray profile".to_owned()
    } else {
        first
            .get("protocol")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_owned()
    };
    (class, field("network"), field("security"))
}

type LogicalKey = (String, String, String, Option<String>, Option<String>);

fn logical_key(format: &str, name: &str, config: &Value) -> LogicalKey {
    let (class, network, security) = server_class(format, config);
    (format.to_owned(), name.to_owned(), class, network, security)
}

/// Applies a stored group choice while the group still offers it.
fn apply_group_overrides(config: &mut Value, overrides: &BTreeMap<String, String>) {
    if overrides.is_empty() {
        return;
    }
    let Some(groups) = config.get_mut("elarniGroups").and_then(Value::as_array_mut) else {
        return;
    };
    for group in groups {
        let Some(name) = group.get("name").and_then(Value::as_str) else {
            continue;
        };
        let Some(choice) = overrides.get(name) else {
            continue;
        };
        let offered = group
            .get("options")
            .and_then(Value::as_array)
            .is_some_and(|options| options.iter().any(|option| option.as_str() == Some(choice)));
        if offered && let Some(group) = group.as_object_mut() {
            group.insert("selected".into(), Value::String(choice.clone()));
        }
    }
}

/// Whether a profile compiles with neutral settings: the app compiled the provider's choice of each
/// group with its own; a restored choice is checked against that choice here.
fn compiles(profile: &Value) -> bool {
    crate::profile::compile_profile(
        profile.clone(),
        None,
        1080,
        crate::model::PacketBackend::NativeTun2Proxy,
        1500,
        &crate::model::RuntimeOptions::default(),
        None,
    )
    .is_ok()
}

/// Apple stored an Xray server as its bare outbound; it is the profile wrapping that outbound.
fn normalize_previous(node: &mut PreviousNode) {
    if matches!(node.format.as_str(), "" | "xrayOutbound")
        && node.config.get("protocol").is_some()
        && node.config.get("outbounds").is_none()
    {
        node.config = json!({"outbounds": [node.config.take()]});
    }
    node.format = normalized_format(&node.format).to_owned();
}

/// A refused server's kind for the skipped list: its first outbound's protocol.
fn refused_kind(node: &ImportedNode) -> String {
    if normalized_format(&node.format) == "telegram" {
        return "telegram".into();
    }
    let first = match node.config.get("outbounds").and_then(Value::as_array) {
        Some(outbounds) => outbounds.first(),
        None => Some(&node.config),
    };
    let protocol = first
        .and_then(|outbound| outbound.get("protocol"))
        .and_then(Value::as_str)
        .unwrap_or("");
    let valid = !protocol.is_empty()
        && protocol.len() <= 16
        && protocol.bytes().all(|byte| {
            byte.is_ascii_lowercase() || byte.is_ascii_digit() || b"+.-".contains(&byte)
        });
    if valid {
        protocol.into()
    } else {
        "xray".into()
    }
}

/// Pairs a fetched feed with the servers stored from it. Stages, each over what the earlier ones
/// left: refused servers leave; equal configs (the selected server first, then stored order);
/// equal configs but for the REALITY values a panel rotates; one fetched and one stored server of
/// the same name, protocol, transport and security; one fetched and one stored server of the same
/// name. Every stage keeps formats apart.
pub fn merge(mut request: MergeRequest) -> Result<MergeReply, SubscriptionError> {
    if !request.now.is_finite() {
        return Err(SubscriptionError::Invalid("now"));
    }
    if request.imported.iter().any(|node| {
        !matches!(node.format.as_str(), "xrayProfile" | "telegram") || !node.config.is_object()
    }) || request.previous.iter().any(|node| {
        !matches!(
            node.format.as_str(),
            "" | "xrayOutbound" | "xrayProfile" | "telegram"
        ) || !node.config.is_object()
    }) {
        return Err(SubscriptionError::Invalid("server"));
    }
    request.previous.iter_mut().for_each(normalize_previous);
    if request.previous.len() > MAX_NODES || request.imported.len() > MAX_NODES {
        return Err(SubscriptionError::Invalid("too many servers"));
    }
    let mut ids = HashSet::new();
    if request
        .previous
        .iter()
        .any(|node| node.id.is_empty() || !ids.insert(node.id.as_str()))
    {
        return Err(SubscriptionError::Invalid("previous ids"));
    }

    let mut skipped = request.import_skipped.clone();
    let mut accepted: Vec<&ImportedNode> = Vec::new();
    for node in &request.imported {
        if node.refused {
            skipped.count = skipped
                .count
                .checked_add(1)
                .ok_or(SubscriptionError::Invalid("skipped count"))?;
            skipped.kinds.push(refused_kind(node));
        } else {
            accepted.push(node);
        }
    }
    let mut kinds = Vec::new();
    for kind in skipped.kinds {
        if !kind.is_empty() && !kinds.contains(&kind) && kinds.len() < MAX_SKIPPED_KINDS {
            kinds.push(kind);
        }
    }
    skipped.kinds = kinds;
    if accepted.is_empty() && !request.imported.is_empty() {
        return Err(SubscriptionError::EveryServerRefused);
    }

    let previous = &request.previous;
    let selected = request.selected.as_deref();
    let formats: Vec<&str> = accepted
        .iter()
        .map(|node| normalized_format(&node.format))
        .collect();
    let old_formats: Vec<&str> = previous
        .iter()
        .map(|node| normalized_format(&node.format))
        .collect();
    let mut matches: Vec<Option<usize>> = vec![None; accepted.len()];
    let mut claimed = vec![false; previous.len()];

    // Equal configs. Within one config the selected server pairs first, then stored order.
    let mut exact: HashMap<(&str, String), VecDeque<usize>> = HashMap::new();
    let mut order: Vec<usize> = (0..previous.len()).collect();
    order.sort_by_key(|&index| Some(previous[index].id.as_str()) != selected);
    for index in order {
        let key = (
            old_formats[index],
            canonical(&node_identity(previous[index].config.clone())),
        );
        exact.entry(key).or_default().push_back(index);
    }
    for (position, node) in accepted.iter().enumerate() {
        let key = (
            formats[position],
            canonical(&node_identity(node.config.clone())),
        );
        if let Some(index) = exact.get_mut(&key).and_then(VecDeque::pop_front) {
            matches[position] = Some(index);
            claimed[index] = true;
        }
    }

    // Equal but for rotated REALITY values.
    let fresh: Vec<Fresh> = (0..accepted.len())
        .filter(|&position| matches[position].is_none())
        .map(|position| {
            let key = format!(
                "{}\n{}",
                formats[position],
                canonical(&stable_node_identity(accepted[position].config.clone()))
            );
            Fresh {
                position,
                key,
                name: accepted[position].name.as_str(),
            }
        })
        .collect();
    if !fresh.is_empty() {
        let stale: Vec<Stale> = (0..previous.len())
            .filter(|&index| !claimed[index])
            .map(|index| {
                let key = format!(
                    "{}\n{}",
                    old_formats[index],
                    canonical(&stable_node_identity(previous[index].config.clone()))
                );
                Stale {
                    index,
                    key,
                    name: previous[index].name.as_str(),
                    order: previous[index].feed_index.unwrap_or(index as i64),
                }
            })
            .collect();
        for (position, index) in pair_by_stable_identity(&fresh, &stale) {
            matches[position] = Some(index);
            claimed[index] = true;
        }
    }

    // One fetched and one stored server of a key, among those still unpaired.
    let mut pair_unique = |key_of_new: &dyn Fn(usize) -> LogicalKey,
                           key_of_old: &dyn Fn(usize) -> LogicalKey| {
        let mut fresh_counts: HashMap<LogicalKey, usize> = HashMap::new();
        for position in (0..accepted.len()).filter(|&position| matches[position].is_none()) {
            *fresh_counts.entry(key_of_new(position)).or_default() += 1;
        }
        let mut stale: HashMap<LogicalKey, Vec<usize>> = HashMap::new();
        for index in (0..previous.len()).filter(|&index| !claimed[index]) {
            stale.entry(key_of_old(index)).or_default().push(index);
        }
        for (position, matched) in matches.iter_mut().enumerate() {
            if matched.is_some() {
                continue;
            }
            let key = key_of_new(position);
            if fresh_counts.get(&key) == Some(&1)
                && let Some([index]) = stale.get(&key).map(Vec::as_slice)
            {
                *matched = Some(*index);
                claimed[*index] = true;
            }
        }
    };
    pair_unique(
        &|position| {
            logical_key(
                formats[position],
                &accepted[position].name,
                &accepted[position].config,
            )
        },
        &|index| {
            logical_key(
                old_formats[index],
                &previous[index].name,
                &previous[index].config,
            )
        },
    );
    pair_unique(
        &|position| {
            (
                formats[position].to_owned(),
                accepted[position].name.clone(),
                String::new(),
                None,
                None,
            )
        },
        &|index| {
            (
                old_formats[index].to_owned(),
                previous[index].name.clone(),
                String::new(),
                None,
                None,
            )
        },
    );

    let mut nodes = Vec::with_capacity(accepted.len());
    for (position, node) in accepted.iter().enumerate() {
        let old = matches[position].map(|index| &previous[index]);
        let mut config = node.config.clone();
        let mut unchanged = false;
        if let Some(old) = old {
            apply_group_overrides(&mut config, &old.group_overrides);
            // A restored choice the provider's feed no longer supports (a member that now dials
            // through its own group, say) gives way to the provider's choice, which the app accepted.
            if config != node.config && !compiles(&config) && compiles(&node.config) {
                config = node.config.clone();
            }
            let before = identity(old.config.clone());
            unchanged = before == identity(config.clone());
            if !unchanged && old.last_success_at.is_some() {
                config = keep_short_ids(&old.config, config, old.last_success_at, request.now);
                unchanged = before == identity(config.clone());
            }
        }
        nodes.push(MergedNode {
            position,
            previous_id: old.map(|old| old.id.clone()),
            unchanged,
            hidden: old.is_some_and(|old| old.hidden),
            config: (config != node.config).then_some(config),
        });
    }

    let selection = select_after_merge(&request, &formats, &nodes);
    Ok(MergeReply {
        nodes,
        selection,
        skipped,
    })
}

/// An unpaired fetched server for [`pair_by_stable_identity`].
struct Fresh<'a> {
    position: usize,
    key: String,
    name: &'a str,
}

/// An unclaimed stored server; `order` is its place in the feed it came from.
struct Stale<'a> {
    index: usize,
    key: String,
    name: &'a str,
    order: i64,
}

fn name_counts<'a>(names: impl Iterator<Item = &'a str>) -> HashMap<&'a str, usize> {
    let mut counts = HashMap::new();
    for name in names {
        *counts.entry(name).or_default() += 1;
    }
    counts
}

/// Pairs unpaired fetched servers with stored ones by stable identity: a key that occurs as often
/// on both sides pairs; within it a name that occurs once on each side first, the rest in feed
/// order, the stored servers in the order of the feed they came from.
fn pair_by_stable_identity(fresh: &[Fresh], stale: &[Stale]) -> Vec<(usize, usize)> {
    let mut ordered: Vec<(usize, &Stale)> = stale.iter().enumerate().collect();
    ordered.sort_by_key(|(at, old)| (old.order, *at));
    let mut olds: HashMap<&str, Vec<&Stale>> = HashMap::new();
    for (_, old) in ordered {
        olds.entry(old.key.as_str()).or_default().push(old);
    }
    // Keys in feed order, as the apps paired them.
    let mut news: Vec<(&str, Vec<&Fresh>)> = Vec::new();
    let mut slots: HashMap<&str, usize> = HashMap::new();
    for item in fresh {
        let slot = *slots.entry(item.key.as_str()).or_insert_with(|| {
            news.push((item.key.as_str(), Vec::new()));
            news.len() - 1
        });
        news[slot].1.push(item);
    }
    let mut matches = Vec::new();
    for (key, items) in news {
        let Some(same) = olds.get(key) else { continue };
        if same.len() != items.len() {
            continue;
        }
        let new_names = name_counts(items.iter().map(|item| item.name));
        let old_names = name_counts(same.iter().map(|old| old.name));
        let by_name: HashMap<&str, usize> = same
            .iter()
            .enumerate()
            .filter(|(_, old)| old_names.get(old.name) == Some(&1))
            .map(|(k, old)| (old.name, k))
            .collect();
        let mut taken = HashSet::new();
        let mut rest = Vec::new();
        for item in &items {
            let found = (new_names.get(item.name) == Some(&1))
                .then(|| by_name.get(item.name).copied())
                .flatten();
            match found {
                Some(k) => {
                    matches.push((item.position, same[k].index));
                    taken.insert(k);
                }
                None => rest.push(item.position),
            }
        }
        let left = same
            .iter()
            .enumerate()
            .filter(|(k, _)| !taken.contains(k))
            .map(|(_, old)| old.index);
        matches.extend(rest.into_iter().zip(left));
    }
    matches
}

fn select_after_merge(request: &MergeRequest, formats: &[&str], nodes: &[MergedNode]) -> Selection {
    let usable = |node: &&MergedNode| !node.hidden && formats[node.position] == "xrayProfile";
    let keep = Selection {
        action: "keep",
        candidates: Vec::new(),
    };
    let Some(selected) = request.selected.as_deref() else {
        if !request.explicit_import {
            return keep;
        }
        return match nodes.iter().find(usable) {
            Some(node) => Selection {
                action: "select",
                candidates: vec![Candidate::Here {
                    position: node.position,
                }],
            },
            None => keep,
        };
    };
    let ours = request.previous.iter().any(|node| node.id == selected);
    let survived = nodes
        .iter()
        .any(|node| node.previous_id.as_deref() == Some(selected));
    if !ours || survived {
        return keep;
    }
    // Indexed once: a large feed with a long recovery list stays linear.
    let here: HashMap<&str, usize> = nodes
        .iter()
        .filter(usable)
        .filter_map(|node| Some((node.previous_id.as_deref()?, node.position)))
        .collect();
    let mut candidates = Vec::new();
    let mut listed = HashSet::new();
    let mut add = |candidate: Candidate| {
        if listed.insert(candidate.clone()) {
            candidates.push(candidate);
        }
    };
    if request.automation.enabled {
        let elsewhere: HashSet<&str> = request
            .automation
            .eligible_elsewhere
            .iter()
            .map(String::as_str)
            .collect();
        for id in &request.automation.node_ids {
            if let Some(&position) = here.get(id.as_str()) {
                add(Candidate::Here { position });
            } else if elsewhere.contains(id.as_str()) {
                add(Candidate::Elsewhere { id: id.clone() });
            }
        }
    }
    for node in nodes.iter().filter(usable) {
        add(Candidate::Here {
            position: node.position,
        });
    }
    Selection {
        action: "replace",
        candidates,
    }
}

/// Wire format of a server node in backup export/restore planning.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum BackupNodeFormat {
    XrayProfile,
    Telegram,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct BackupExportSubscription {
    pub id: String,
    pub name: String,
    pub is_local: bool,
    pub hide_url: Option<bool>,
    pub has_hidden_local_node: bool,
    pub shown_node_ids: Vec<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct BackupRouteRef {
    pub id: String,
    pub provider_subscription_id: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct BackupExportRequest {
    #[allow(dead_code)]
    pub op: String,
    pub subscriptions: Vec<BackupExportSubscription>,
    pub routes: Vec<BackupRouteRef>,
    pub assignments: BTreeMap<String, String>,
    pub selected_node_id: Option<String>,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct BackupExcludedSubscription {
    pub id: String,
    pub name: String,
    pub reason: &'static str,
}

#[derive(Debug, Clone, Default, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct BackupExportReply {
    pub schema_version: u32,
    pub ok: bool,
    pub error: Option<&'static str>,
    pub included_source_ids: Vec<String>,
    pub excluded: Vec<BackupExcludedSubscription>,
    pub kept_route_ids: Vec<String>,
    pub kept_assignments: BTreeMap<String, String>,
    pub selected_node_id: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct BackupRestoreNode {
    pub id: String,
    pub format: BackupNodeFormat,
    pub identity: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct BackupRestoreSubscription {
    pub id: String,
    #[allow(dead_code)]
    pub is_local: bool,
    pub manual_routing: bool,
    pub nodes: Vec<BackupRestoreNode>,
    pub hidden_nodes: Vec<BackupRestoreNode>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct BackupHostIds {
    pub source_ids: Vec<String>,
    pub node_ids: Vec<String>,
    pub route_ids: Vec<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct BackupRestoreRequest {
    #[allow(dead_code)]
    pub op: String,
    pub subscriptions: Vec<BackupRestoreSubscription>,
    pub routes: Vec<BackupRouteRef>,
    pub assignments: BTreeMap<String, String>,
    pub selected_node_id: Option<String>,
    pub host_ids: BackupHostIds,
    pub previous_nodes: Vec<BackupRestoreNode>,
    pub per_app_targets: Option<BTreeMap<String, String>>,
    pub per_app_processes: Option<Vec<String>>,
    pub per_app_server_ids: Option<Vec<String>>,
}

#[derive(Debug, Clone, Default, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct BackupRestoreReply {
    pub schema_version: u32,
    pub ok: bool,
    pub error: Option<&'static str>,
    pub source_id_map: BTreeMap<String, String>,
    pub shown_node_id_map: BTreeMap<String, String>,
    pub all_node_id_map: BTreeMap<String, String>,
    pub route_id_map: BTreeMap<String, String>,
    pub route_provider_map: BTreeMap<String, String>,
    pub assignments: BTreeMap<String, String>,
    pub manual_routing_source_ids: Vec<String>,
    pub selected_node_id: Option<String>,
    pub restored_target_node_ids: BTreeMap<String, String>,
    pub remapped_per_app_targets: BTreeMap<String, String>,
    pub moved_apps: Vec<String>,
}

fn require_object_array<'a>(
    object: &'a serde_json::Map<String, Value>,
    key: &str,
) -> Result<&'a [Value], SubscriptionError> {
    match object.get(key) {
        Some(Value::Array(items)) if items.iter().all(Value::is_object) => Ok(items),
        _ => Err(SubscriptionError::Invalid("payload")),
    }
}

fn require_restore_node_array<'a>(
    object: &'a serde_json::Map<String, Value>,
    key: &str,
) -> Result<&'a [Value], SubscriptionError> {
    let items = require_object_array(object, key)?;
    for item in items {
        let Some(obj) = item.as_object() else {
            return Err(SubscriptionError::Invalid("payload"));
        };
        if !obj.get("format").is_some_and(Value::is_string) {
            return Err(SubscriptionError::Invalid("payload"));
        }
    }
    Ok(items)
}

/// Validates and dispatches the v1 `catalogBackup` FFI operation (`exportPlan` or `restorePlan`).
/// Rejects positional arrays, non-object nested structures, and non-string enum formats before serde deserialization.
pub fn catalog_backup(payload: Value) -> Result<Value, SubscriptionError> {
    let root = payload
        .as_object()
        .ok_or(SubscriptionError::Invalid("payload"))?;
    let op = root
        .get("op")
        .and_then(Value::as_str)
        .ok_or(SubscriptionError::Invalid("op"))?;
    match op {
        "exportPlan" => {
            require_object_array(root, "subscriptions")?;
            require_object_array(root, "routes")?;
            if !root.get("assignments").is_some_and(Value::is_object) {
                return Err(SubscriptionError::Invalid("payload"));
            }
            export_plan(
                serde_json::from_value(payload)
                    .map_err(|_| SubscriptionError::Invalid("payload"))?,
            )
        }
        "restorePlan" => {
            for sub in require_object_array(root, "subscriptions")? {
                let obj = sub
                    .as_object()
                    .ok_or(SubscriptionError::Invalid("payload"))?;
                require_restore_node_array(obj, "nodes")?;
                require_restore_node_array(obj, "hiddenNodes")?;
            }
            require_object_array(root, "routes")?;
            require_restore_node_array(root, "previousNodes")?;
            let valid_opt = |key: &str, check: fn(&Value) -> bool| {
                root.get(key)
                    .is_none_or(|value| value.is_null() || check(value))
            };
            if !root.get("assignments").is_some_and(Value::is_object)
                || !root.get("hostIds").is_some_and(Value::is_object)
                || !valid_opt("perAppTargets", Value::is_object)
                || !valid_opt("perAppProcesses", Value::is_array)
                || !valid_opt("perAppServerIds", Value::is_array)
            {
                return Err(SubscriptionError::Invalid("payload"));
            }
            restore_plan(
                serde_json::from_value(payload)
                    .map_err(|_| SubscriptionError::Invalid("payload"))?,
            )
        }
        _ => Err(SubscriptionError::Invalid("op")),
    }
}

fn export_plan(request: BackupExportRequest) -> Result<Value, SubscriptionError> {
    if request.subscriptions.len() > MAX_NODES || request.routes.len() > MAX_NODES {
        return Err(SubscriptionError::Invalid("too many items"));
    }
    let (mut included_source_ids, mut excluded) = (Vec::new(), Vec::new());
    let (mut included_ids, mut included_shown_nodes, mut excluded_ids) =
        (HashSet::new(), HashSet::new(), HashSet::new());
    for sub in &request.subscriptions {
        if sub.shown_node_ids.len() > MAX_NODES {
            return Err(SubscriptionError::Invalid("too many items"));
        }
        let reason = if sub.hide_url == Some(true) || sub.has_hidden_local_node {
            Some("sharing_disabled")
        } else if !sub.is_local && sub.hide_url.is_none() {
            Some("sharing_refresh_required")
        } else {
            None
        };
        if let Some(reason) = reason {
            excluded_ids.insert(sub.id.as_str());
            excluded.push(BackupExcludedSubscription {
                id: sub.id.clone(),
                name: sub.name.clone(),
                reason,
            });
        } else {
            included_ids.insert(sub.id.as_str());
            included_source_ids.push(sub.id.clone());
            included_shown_nodes.extend(sub.shown_node_ids.iter().map(String::as_str));
        }
    }
    let (mut kept_route_ids, mut kept_route_set) = (Vec::new(), HashSet::new());
    for route in &request.routes {
        let drop_route = route
            .provider_subscription_id
            .as_deref()
            .filter(|id| !id.is_empty())
            .is_some_and(|provider| excluded_ids.contains(provider));
        if !drop_route {
            kept_route_set.insert(route.id.as_str());
            kept_route_ids.push(route.id.clone());
        }
    }
    if included_source_ids.is_empty() && kept_route_ids.is_empty() && !excluded.is_empty() {
        return Ok(json!(BackupExportReply {
            schema_version: 1,
            error: Some(excluded[0].reason),
            excluded,
            ..BackupExportReply::default()
        }));
    }
    let kept_assignments = request
        .assignments
        .iter()
        .filter(|(s, r)| included_ids.contains(s.as_str()) && kept_route_set.contains(r.as_str()))
        .map(|(s, r)| (s.clone(), r.clone()))
        .collect();
    let selected_node_id = request
        .selected_node_id
        .as_deref()
        .filter(|id| !id.is_empty() && included_shown_nodes.contains(*id))
        .map(str::to_owned);
    Ok(json!(BackupExportReply {
        schema_version: 1,
        ok: true,
        error: None,
        included_source_ids,
        excluded,
        kept_route_ids,
        kept_assignments,
        selected_node_id,
    }))
}

fn invalid_backup_reply() -> Value {
    json!(BackupRestoreReply {
        schema_version: 1,
        error: Some("invalid_backup"),
        ..BackupRestoreReply::default()
    })
}

fn valid_host_ids<'a>(ids: &'a [String], expected: usize, seen: &mut HashSet<&'a str>) -> bool {
    ids.len() == expected
        && ids
            .iter()
            .all(|id| !id.is_empty() && seen.insert(id.as_str()))
}

fn restore_plan(request: BackupRestoreRequest) -> Result<Value, SubscriptionError> {
    let total_nodes = request.subscriptions.iter().try_fold(0usize, |acc, sub| {
        acc.checked_add(sub.nodes.len())
            .and_then(|n| n.checked_add(sub.hidden_nodes.len()))
    });
    let total_nodes = total_nodes.ok_or(SubscriptionError::Invalid("too many items"))?;
    if request.subscriptions.len() > MAX_NODES
        || request.routes.len() > MAX_NODES
        || total_nodes > MAX_NODES
    {
        return Err(SubscriptionError::Invalid("too many items"));
    }
    let mut seen_host_ids =
        HashSet::with_capacity(request.subscriptions.len() + total_nodes + request.routes.len());
    if !valid_host_ids(
        &request.host_ids.source_ids,
        request.subscriptions.len(),
        &mut seen_host_ids,
    ) || !valid_host_ids(&request.host_ids.node_ids, total_nodes, &mut seen_host_ids)
        || !valid_host_ids(
            &request.host_ids.route_ids,
            request.routes.len(),
            &mut seen_host_ids,
        )
    {
        return Ok(invalid_backup_reply());
    }

    let (mut source_id_map, mut shown_node_id_map, mut all_node_id_map) =
        (BTreeMap::new(), BTreeMap::new(), BTreeMap::new());
    let mut manual_routing_source_ids = Vec::new();
    let (mut shown_xray_by_old_id, mut first_shown_xray_by_identity) =
        (HashMap::new(), HashMap::new());
    let mut node_cursor = 0usize;
    for (sub_index, sub) in request.subscriptions.iter().enumerate() {
        if sub.id.is_empty() || source_id_map.contains_key(&sub.id) {
            return Ok(invalid_backup_reply());
        }
        let new_source_id = &request.host_ids.source_ids[sub_index];
        source_id_map.insert(sub.id.clone(), new_source_id.clone());
        if sub.manual_routing {
            manual_routing_source_ids.push(new_source_id.clone());
        }
        for node in &sub.nodes {
            if node.id.is_empty() || all_node_id_map.contains_key(&node.id) {
                return Ok(invalid_backup_reply());
            }
            let new_node_id = &request.host_ids.node_ids[node_cursor];
            node_cursor += 1;
            shown_node_id_map.insert(node.id.clone(), new_node_id.clone());
            all_node_id_map.insert(node.id.clone(), new_node_id.clone());
            if node.format == BackupNodeFormat::XrayProfile {
                shown_xray_by_old_id.insert(node.id.as_str(), new_node_id.as_str());
                if let Some(identity) = node.identity.as_deref().filter(|s| !s.is_empty()) {
                    first_shown_xray_by_identity
                        .entry(identity)
                        .or_insert(new_node_id.as_str());
                }
            }
        }
        for node in &sub.hidden_nodes {
            if node.id.is_empty() || all_node_id_map.contains_key(&node.id) {
                return Ok(invalid_backup_reply());
            }
            all_node_id_map.insert(
                node.id.clone(),
                request.host_ids.node_ids[node_cursor].clone(),
            );
            node_cursor += 1;
        }
    }

    let (mut route_id_map, mut route_provider_map) = (BTreeMap::new(), BTreeMap::new());
    for (route_index, route) in request.routes.iter().enumerate() {
        if route.id.is_empty() || route_id_map.contains_key(&route.id) {
            return Ok(invalid_backup_reply());
        }
        let new_route_id = &request.host_ids.route_ids[route_index];
        route_id_map.insert(route.id.clone(), new_route_id.clone());
        if let Some(old_provider) = route
            .provider_subscription_id
            .as_deref()
            .filter(|id| !id.is_empty())
            && let Some(new_source_id) = source_id_map.get(old_provider)
        {
            route_provider_map.insert(new_route_id.clone(), new_source_id.clone());
        }
    }

    let mut assignments = BTreeMap::new();
    for (old_source, old_route) in &request.assignments {
        let (Some(new_source), Some(new_route)) =
            (source_id_map.get(old_source), route_id_map.get(old_route))
        else {
            return Ok(invalid_backup_reply());
        };
        assignments.insert(new_source.clone(), new_route.clone());
    }

    let selected_node_id = request
        .selected_node_id
        .as_deref()
        .filter(|id| !id.is_empty())
        .and_then(|id| shown_xray_by_old_id.get(id).copied())
        .map(str::to_owned);

    let mut previous_by_id = HashMap::new();
    for node in &request.previous_nodes {
        previous_by_id.entry(node.id.as_str()).or_insert(node);
    }
    let resolve_target = |old_id: &str| -> Option<&str> {
        if old_id.is_empty() {
            return None;
        }
        if let Some(&new_id) = shown_xray_by_old_id.get(old_id) {
            return Some(new_id);
        }
        let prev = previous_by_id.get(old_id)?;
        if prev.format != BackupNodeFormat::XrayProfile {
            return None;
        }
        first_shown_xray_by_identity
            .get(prev.identity.as_deref().filter(|s| !s.is_empty())?)
            .copied()
    };

    let mut restored_target_node_ids = BTreeMap::new();
    for old_id in request.per_app_server_ids.as_deref().unwrap_or(&[]) {
        if let Some(new_id) = resolve_target(old_id) {
            restored_target_node_ids.insert(old_id.clone(), new_id.to_owned());
        }
    }
    let (mut remapped_per_app_targets, mut moved_apps) = (BTreeMap::new(), Vec::new());
    for (app, target) in request.per_app_targets.as_ref().into_iter().flatten() {
        if let Some(old_id) = target.strip_prefix("node:") {
            if let Some(new_id) = resolve_target(old_id) {
                restored_target_node_ids.insert(old_id.to_owned(), new_id.to_owned());
                remapped_per_app_targets.insert(app.clone(), format!("node:{new_id}"));
            } else {
                remapped_per_app_targets.insert(app.clone(), "routing".to_owned());
                moved_apps.push(app.clone());
            }
        } else {
            remapped_per_app_targets.insert(app.clone(), target.clone());
        }
    }
    let mut process_rank = HashMap::new();
    for (index, process) in request
        .per_app_processes
        .as_deref()
        .unwrap_or(&[])
        .iter()
        .enumerate()
    {
        process_rank.entry(process.as_str()).or_insert(index);
    }
    moved_apps.sort_by(|a, b| {
        process_rank
            .get(a.as_str())
            .copied()
            .unwrap_or(usize::MAX)
            .cmp(&process_rank.get(b.as_str()).copied().unwrap_or(usize::MAX))
            .then_with(|| a.cmp(b))
    });

    Ok(json!(BackupRestoreReply {
        schema_version: 1,
        ok: true,
        error: None,
        source_id_map,
        shown_node_id_map,
        all_node_id_map,
        route_id_map,
        route_provider_map,
        assignments,
        manual_routing_source_ids,
        selected_node_id,
        restored_target_node_ids,
        remapped_per_app_targets,
        moved_apps,
    }))
}
