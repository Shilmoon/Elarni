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
const CLOCK_DRIFT_GRACE: f64 = 3600.0;
const DEFAULT_MANAGED_INTERVAL: f64 = 86_400.0;
const APPLE_JITTER_SHARE: f64 = 0.1;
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
            let horizon = clamp_delay(interval * 1.1) + CLOCK_DRIFT_GRACE;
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

const MAX_FALLBACK_HOSTS: usize = 8;
const MAX_FALLBACK_HOST_LEN: usize = 253;

/// Allowed option keys in a subscription fetch-options object.
/// `"fallbackHosts"` is accepted inside `options` only when no separate `fallbackHosts` field is sent.
const FETCH_OPTION_KEYS: [&str; 7] = [
    "fallbackHosts",
    "userAgent",
    "connectAddress",
    "httpHost",
    "fragmentLength",
    "fragmentInterval",
    "refreshHours",
];

fn deserialize_present_value<'de, D>(deserializer: D) -> Result<Option<Value>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    Value::deserialize(deserializer).map(Some)
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct FetchOptionsRequest {
    pub options: Value,
    #[serde(default, deserialize_with = "deserialize_present_value")]
    pub fallback_hosts: Option<Value>,
    #[serde(default)]
    pub require_fallback_hosts: bool,
    #[serde(default)]
    pub deduplicate_fallback_hosts: bool,
}

#[derive(Debug, Clone, Serialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct FetchOptionsReply {
    pub schema_version: u32,
    pub ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub issue: Option<&'static str>,
    pub fallback_hosts: Vec<String>,
    pub fetch_options: BTreeMap<String, String>,
    pub transport_validation: BTreeMap<String, Value>,
}

impl FetchOptionsReply {
    fn invalid(issue: &'static str) -> Self {
        Self {
            schema_version: 1,
            ok: false,
            issue: Some(issue),
            fallback_hosts: Vec::new(),
            fetch_options: BTreeMap::new(),
            transport_validation: BTreeMap::new(),
        }
    }
}

/// Whole ASCII hours in 1..=168 with no leading zero or whitespace.
pub fn valid_refresh_hours(value: &str) -> bool {
    let bytes = value.as_bytes();
    if bytes.is_empty() || bytes.len() > 3 || bytes[0] == b'0' {
        return false;
    }
    if !bytes.iter().all(u8::is_ascii_digit) {
        return false;
    }
    matches!(value.parse::<u16>(), Ok(1..=168))
}

/// Host-only fallback mirror: non-empty ASCII <= 253 bytes, valid host/IPv4/bracketed IPv6,
/// with no userinfo, port (including default :443), path, query, fragment, or whitespace.
pub fn valid_fallback_host(host: &str) -> bool {
    if host.is_empty() || host.len() > MAX_FALLBACK_HOST_LEN {
        return false;
    }
    if !host.bytes().all(|byte| {
        byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-' | b':' | b'[' | b']')
    }) {
        return false;
    }
    // Reject colons/brackets outside a single bracketed IPv6 literal so default port :443
    // and bare trailing colons are not stripped by URL normalization.
    let bracketed = host.starts_with('[') && host.ends_with(']');
    if !bracketed && host.bytes().any(|byte| matches!(byte, b':' | b'[' | b']')) {
        return false;
    }
    let Ok(url) = url::Url::parse(&format!("https://{host}")) else {
        return false;
    };
    url.host_str().is_some_and(|parsed| !parsed.is_empty())
        && url.username().is_empty()
        && url.password().is_none()
        && url.port().is_none()
        && url.path() == "/"
        && url.query().is_none()
        && url.fragment().is_none()
}

/// Validates subscription fetch options field set, value types, `refreshHours`, and `fallbackHosts`.
/// Transport-level option checks (`connectAddress`, `httpHost`, `fragmentLength`, `fragmentInterval`,
/// `userAgent`, and HTTPS URL requirements) remain in Go (`validateSubscriptionFetchOptions`).
pub fn subscription_fetch_options(
    request: FetchOptionsRequest,
) -> Result<FetchOptionsReply, SubscriptionError> {
    let Some(options) = request.options.as_object() else {
        return Err(SubscriptionError::Invalid("options"));
    };
    let separate_hosts = request.fallback_hosts.is_some();
    for key in options.keys() {
        let allowed = FETCH_OPTION_KEYS.contains(&key.as_str())
            && !(separate_hosts && key == "fallbackHosts");
        if !allowed {
            return Ok(FetchOptionsReply::invalid("unknownField"));
        }
    }
    let mut fetch_options = BTreeMap::new();
    for (key, value) in options {
        if key == "fallbackHosts" {
            continue;
        }
        let Some(text) = value.as_str() else {
            return Ok(FetchOptionsReply::invalid("invalidFieldType"));
        };
        fetch_options.insert(key.clone(), text.to_owned());
    }
    if let Some(hours) = fetch_options.get("refreshHours")
        && !valid_refresh_hours(hours)
    {
        return Ok(FetchOptionsReply::invalid("invalidRefreshHours"));
    }
    let raw_hosts = request
        .fallback_hosts
        .as_ref()
        .or_else(|| options.get("fallbackHosts"));
    let mut fallback_hosts = match raw_hosts {
        None | Some(Value::Null) => {
            if request.require_fallback_hosts {
                return Ok(FetchOptionsReply::invalid("missingFallbackHosts"));
            }
            Vec::new()
        }
        Some(Value::Array(items)) => {
            let mut hosts = Vec::with_capacity(items.len());
            for item in items {
                let Some(host) = item.as_str() else {
                    return Ok(FetchOptionsReply::invalid("invalidFieldType"));
                };
                hosts.push(host.to_owned());
            }
            // Enforce the 8-host cap before deduplication to match Desktop's pre-dedup limit.
            if hosts.len() > MAX_FALLBACK_HOSTS {
                return Ok(FetchOptionsReply::invalid("tooManyFallbackHosts"));
            }
            if hosts.iter().any(|host| !valid_fallback_host(host)) {
                return Ok(FetchOptionsReply::invalid("invalidFallbackHost"));
            }
            hosts
        }
        Some(_) => return Ok(FetchOptionsReply::invalid("invalidFieldType")),
    };
    if request.deduplicate_fallback_hosts {
        let mut seen = HashSet::with_capacity(fallback_hosts.len());
        fallback_hosts.retain(|host| seen.insert(host.clone()));
    }
    let mut transport_validation = BTreeMap::new();
    for (key, value) in &fetch_options {
        if key != "refreshHours" {
            transport_validation.insert(key.clone(), Value::String(value.clone()));
        }
    }
    transport_validation.insert(
        "fallbackHosts".to_owned(),
        Value::Array(fallback_hosts.iter().cloned().map(Value::String).collect()),
    );
    Ok(FetchOptionsReply {
        schema_version: 1,
        ok: true,
        issue: None,
        fallback_hosts,
        fetch_options,
        transport_validation,
    })
}

fn default_managed_interval() -> f64 {
    DEFAULT_MANAGED_INTERVAL
}

#[derive(Debug, Clone, Copy, Default, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub enum RetryMode {
    #[default]
    Cap,
    Reset,
}

#[derive(Debug, Clone, Copy, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub enum AppleStepAction {
    Succeeded,
    Failed,
    Due,
}

#[derive(Debug, Clone, Copy, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub enum AppleFailureKind {
    Approval,
    Other,
}

#[derive(Debug, Clone, Deserialize, Serialize, PartialEq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AppleScheduleState {
    pub next_refresh_at: f64,
    pub retry_index: u32,
    #[serde(default)]
    pub retry_at: Option<f64>,
    #[serde(default)]
    pub error_category: Option<String>,
    pub paused: bool,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(tag = "op", rename_all = "camelCase", deny_unknown_fields)]
pub enum ManagedScheduleRequest {
    #[serde(rename_all = "camelCase")]
    RetryDelay {
        failures: u32,
        #[serde(default)]
        mode: RetryMode,
    },
    #[serde(rename_all = "camelCase")]
    ClockCheck {
        #[serde(default)]
        at: Option<f64>,
        now: f64,
        longest: f64,
    },
    #[serde(rename_all = "camelCase")]
    Interval {
        #[serde(default)]
        seconds: Option<f64>,
        default_seconds: f64,
    },
    #[serde(rename_all = "camelCase")]
    ApprovalWait {
        now: f64,
        #[serde(default = "default_managed_interval")]
        interval: f64,
        #[serde(default)]
        existing_at: Option<f64>,
    },
    #[serde(rename_all = "camelCase")]
    ManagedOutcome {
        now: f64,
        #[serde(default = "default_managed_interval")]
        interval: f64,
        failed: bool,
        previous_failures: u32,
        #[serde(default)]
        existing_next_at: Option<f64>,
        has_approval_required: bool,
        preserve_existing_approval: bool,
    },
    #[serde(rename_all = "camelCase")]
    AppleStep {
        action: AppleStepAction,
        state: AppleScheduleState,
        now: f64,
        interval: f64,
        #[serde(default)]
        jitter: Option<f64>,
        #[serde(default)]
        category: Option<String>,
        #[serde(default)]
        failure_kind: Option<AppleFailureKind>,
    },
}

fn retry_step(failures: u32, mode: RetryMode) -> (Option<f64>, u32) {
    match mode {
        RetryMode::Cap => {
            let index = (failures.saturating_sub(1) as usize).min(RETRY_DELAYS.len() - 1);
            (Some(RETRY_DELAYS[index]), failures)
        }
        RetryMode::Reset => {
            let attempt = failures.max(1) as usize;
            if attempt <= RETRY_DELAYS.len() {
                (Some(RETRY_DELAYS[attempt - 1]), attempt as u32)
            } else {
                (None, 0)
            }
        }
    }
}

fn clock_check(at: Option<f64>, now: f64, longest: f64) -> (bool, Option<f64>) {
    let Some(at) = at.filter(|at| at.is_finite()) else {
        return (false, None);
    };
    if at > now + longest + CLOCK_DRIFT_GRACE {
        (true, Some(now))
    } else {
        (at <= now, Some(at))
    }
}

fn approval_wait_at(now: f64, interval: f64, existing_at: Option<f64>) -> f64 {
    let base = now + APPROVAL_WAIT.min(interval);
    match existing_at {
        Some(at) if at.is_finite() && at > base => at,
        _ => base,
    }
}

fn require_finite(value: f64, field: &'static str) -> Result<f64, SubscriptionError> {
    value
        .is_finite()
        .then_some(value)
        .ok_or(SubscriptionError::Invalid(field))
}

fn require_span(value: f64, bound: f64, field: &'static str) -> Result<f64, SubscriptionError> {
    (value.is_finite() && value >= 0.0 && bound.is_finite())
        .then_some(value)
        .ok_or(SubscriptionError::Invalid(field))
}

/// Pure scheduling transitions for managed routing lists and geodata (kept separate from
/// [`schedule`] / `"subscriptionSchedule"`).
pub fn managed_refresh_schedule(
    request: ManagedScheduleRequest,
) -> Result<Value, SubscriptionError> {
    match request {
        ManagedScheduleRequest::RetryDelay { failures, mode } => {
            let (delay, next) = retry_step(failures, mode);
            Ok(match mode {
                RetryMode::Cap => json!({"schemaVersion": 1, "delay": delay, "nextFailures": next}),
                RetryMode::Reset => json!({"schemaVersion": 1, "delay": delay,
                    "nextFailures": next, "nextRetryIndex": next}),
            })
        }
        ManagedScheduleRequest::ClockCheck { at, now, longest } => {
            require_finite(now, "now")?;
            require_span(longest, now + longest + CLOCK_DRIFT_GRACE, "longest")?;
            let (due, effective_at) = clock_check(at, now, longest);
            Ok(json!({"schemaVersion": 1, "due": due, "effectiveAt": effective_at}))
        }
        ManagedScheduleRequest::Interval {
            seconds,
            default_seconds,
        } => {
            require_finite(default_seconds, "defaultSeconds")?;
            let resolved = seconds
                .filter(|v| v.is_finite())
                .map_or(default_seconds, clamp_delay);
            Ok(json!({"schemaVersion": 1, "seconds": resolved}))
        }
        ManagedScheduleRequest::ApprovalWait {
            now,
            interval,
            existing_at,
        } => {
            require_finite(now, "now")?;
            require_span(interval, now + APPROVAL_WAIT.min(interval), "interval")?;
            let retry_at = approval_wait_at(now, interval, existing_at);
            Ok(json!({"schemaVersion": 1, "retryAt": retry_at}))
        }
        ManagedScheduleRequest::ManagedOutcome {
            now,
            interval,
            failed,
            previous_failures,
            existing_next_at,
            has_approval_required,
            preserve_existing_approval,
        } => {
            require_finite(now, "now")?;
            require_span(interval, now + interval, "interval")?;
            let failures = if failed {
                previous_failures.saturating_add(1)
            } else {
                0
            };
            let delay = if failed {
                retry_step(failures, RetryMode::Cap).0.unwrap()
            } else {
                interval
            };
            let computed = require_finite(now + delay, "now")?;
            let keep = has_approval_required
                && existing_next_at.is_some_and(|prev| {
                    prev.is_finite()
                        && prev <= now + interval
                        && (preserve_existing_approval || prev > computed)
                });
            let next_refresh_at = if keep {
                existing_next_at.unwrap()
            } else {
                computed
            };
            Ok(json!({"schemaVersion": 1, "failures": failures, "nextRefreshAt": next_refresh_at}))
        }
        ManagedScheduleRequest::AppleStep {
            action,
            mut state,
            now,
            interval,
            jitter,
            category,
            failure_kind,
        } => {
            require_finite(now, "now")?;
            let longest = interval * (1.0 + APPLE_JITTER_SHARE);
            require_span(interval, now + longest + CLOCK_DRIFT_GRACE, "interval")?;
            require_finite(state.next_refresh_at, "nextRefreshAt")?;
            if let Some(at) = state.retry_at {
                require_finite(at, "retryAt")?;
            }
            match action {
                AppleStepAction::Due => {
                    let target = state.retry_at.unwrap_or(state.next_refresh_at);
                    let (_, due_at) = clock_check(Some(target), now, longest);
                    Ok(json!({"schemaVersion": 1, "dueAt": due_at}))
                }
                AppleStepAction::Succeeded => {
                    let bounded = jitter
                        .filter(|v| v.is_finite())
                        .map_or(0.0, |v| v.clamp(-1.0, 1.0));
                    state.next_refresh_at = now + interval * (1.0 + APPLE_JITTER_SHARE * bounded);
                    state.retry_index = 0;
                    state.retry_at = None;
                    state.error_category = None;
                    state.paused = false;
                    Ok(json!({"schemaVersion": 1, "state": state}))
                }
                AppleStepAction::Failed => {
                    let category = category.ok_or(SubscriptionError::Invalid("category"))?;
                    let kind = failure_kind.ok_or(SubscriptionError::Invalid("failureKind"))?;
                    if clock_check(Some(state.next_refresh_at), now, longest)
                        .1
                        .unwrap_or(now)
                        <= now
                    {
                        state.next_refresh_at = now + interval;
                    }
                    state.error_category = Some(category);
                    state.paused = false;
                    match kind {
                        AppleFailureKind::Approval => {
                            state.retry_at = Some(approval_wait_at(now, interval, None));
                            state.retry_index = 0;
                        }
                        AppleFailureKind::Other => {
                            let (delay, next) =
                                retry_step(state.retry_index.saturating_add(1), RetryMode::Reset);
                            state.retry_at = delay.map(|s| now + s);
                            state.retry_index = next;
                        }
                    }
                    Ok(json!({"schemaVersion": 1, "state": state}))
                }
            }
        }
    }
}

/// Xray outbound protocols for which `Vendor/libXray/share/generate_share.go` writes a share link.
pub(crate) const LINKABLE_PROTOCOLS: [&str; 9] = [
    "vless",
    "vmess",
    "trojan",
    "shadowsocks",
    "socks",
    "http",
    "hysteria",
    "tuic",
    "shadowquic",
];

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SourceSummary {
    pub id: String,
    #[serde(default)]
    pub name: String,
    pub is_local: bool,
    #[serde(default)]
    pub metadata_hide_url: Option<bool>,
    #[serde(default)]
    pub has_hidden_node: bool,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct NodeSummary {
    pub id: String,
    #[serde(default)]
    pub name: String,
    pub format: String,
    #[serde(default)]
    pub hide_url: bool,
    #[serde(default)]
    pub outbound_count: Option<u32>,
    #[serde(default)]
    pub protocol: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ShareSubscriptionRequest {
    source: SourceSummary,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ShareNodeRequest {
    source: SourceSummary,
    node: NodeSummary,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct NodeConfigRequest {
    source: SourceSummary,
    node: NodeSummary,
    #[serde(default)]
    format_first: bool,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ShareLinksRequest {
    source: SourceSummary,
    nodes: Vec<NodeSummary>,
    #[serde(default)]
    check_linkable: bool,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct LinkableNodesRequest {
    nodes: Vec<NodeSummary>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct BackupEligibilityRequest {
    sources: Vec<SourceSummary>,
    #[serde(default)]
    route_provider_ids: Vec<Option<String>>,
}

fn has_linkable_protocol(node: &NodeSummary) -> bool {
    node.protocol
        .as_deref()
        .is_some_and(|protocol| LINKABLE_PROTOCOLS.contains(&protocol))
}

fn is_linkable(node: &NodeSummary) -> bool {
    !node.hide_url
        && (node.format == "telegram"
            || (node.outbound_count == Some(1) && has_linkable_protocol(node)))
}

fn validate_object_fields(map: &serde_json::Map<String, Value>) -> Result<(), SubscriptionError> {
    for key in ["source", "node"] {
        if let Some(value) = map.get(key)
            && !value.is_object()
        {
            return Err(SubscriptionError::Invalid("object expected"));
        }
    }
    for key in ["sources", "nodes"] {
        if let Some(value) = map.get(key) {
            let Some(items) = value.as_array() else {
                return Err(SubscriptionError::Invalid("array expected"));
            };
            if items.iter().any(|item| !item.is_object()) {
                return Err(SubscriptionError::Invalid("object expected"));
            }
        }
    }
    Ok(())
}

/// Evaluates sharing, configuration-view, local share-link and backup eligibility once for every
/// app, taking only non-secret summaries and rejecting positional JSON arrays or object-shaped
/// action values.
pub fn sharing_eligibility(payload: Value) -> Result<Value, SubscriptionError> {
    let Value::Object(mut map) = payload else {
        return Err(SubscriptionError::Invalid("payload"));
    };
    let Some(Value::String(action)) = map.remove("action") else {
        return Err(SubscriptionError::Invalid("action"));
    };
    validate_object_fields(&map)?;
    let rest = Value::Object(map);
    match action.as_str() {
        "shareSubscription" => {
            let request: ShareSubscriptionRequest = serde_json::from_value(rest)
                .map_err(|_| SubscriptionError::Invalid("shareSubscription"))?;
            let reason = if request.source.metadata_hide_url == Some(true) {
                Some("sharing_disabled")
            } else if !request.source.is_local && request.source.metadata_hide_url.is_none() {
                Some("sharing_refresh_required")
            } else if request.source.is_local {
                Some("invalid_profile")
            } else {
                None
            };
            Ok(json!({
                "schemaVersion": 1,
                "allowed": reason.is_none(),
                "reason": reason,
            }))
        }
        "shareNode" => {
            let request: ShareNodeRequest = serde_json::from_value(rest)
                .map_err(|_| SubscriptionError::Invalid("shareNode"))?;
            let reason = if request.source.metadata_hide_url == Some(true) {
                Some("sharing_disabled")
            } else if !request.source.is_local && request.source.metadata_hide_url.is_none() {
                Some("sharing_refresh_required")
            } else if request.node.hide_url {
                Some("sharing_disabled")
            } else {
                None
            };
            Ok(json!({
                "schemaVersion": 1,
                "allowed": reason.is_none(),
                "reason": reason,
            }))
        }
        "nodeConfig" => {
            let request: NodeConfigRequest = serde_json::from_value(rest)
                .map_err(|_| SubscriptionError::Invalid("nodeConfig"))?;
            let reason = if request.format_first && request.node.format != "xrayProfile" {
                Some("unsupported_profile")
            } else if request.source.metadata_hide_url == Some(true) || request.node.hide_url {
                Some("sharing_disabled")
            } else if !request.source.is_local && request.source.metadata_hide_url.is_none() {
                Some("sharing_refresh_required")
            } else if !request.format_first && request.node.format != "xrayProfile" {
                Some("unsupported_profile")
            } else {
                None
            };
            Ok(json!({
                "schemaVersion": 1,
                "allowed": reason.is_none(),
                "reason": reason,
            }))
        }
        "shareLinks" => {
            let request: ShareLinksRequest = serde_json::from_value(rest)
                .map_err(|_| SubscriptionError::Invalid("shareLinks"))?;
            if !request.source.is_local {
                return Ok(json!({
                    "schemaVersion": 1,
                    "allowed": false,
                    "reason": "invalid_profile",
                    "nodeId": null,
                    "nodeName": null,
                    "linkableIds": [],
                }));
            }
            if request.source.metadata_hide_url == Some(true) {
                return Ok(json!({
                    "schemaVersion": 1,
                    "allowed": false,
                    "reason": "sharing_disabled",
                    "nodeId": null,
                    "nodeName": null,
                    "linkableIds": [],
                }));
            }
            let linkable_ids: Vec<&str> = request
                .nodes
                .iter()
                .filter(|node| is_linkable(node))
                .map(|node| node.id.as_str())
                .collect();
            if request.nodes.is_empty() {
                return Ok(json!({
                    "schemaVersion": 1,
                    "allowed": false,
                    "reason": "invalid_profile",
                    "nodeId": null,
                    "nodeName": null,
                    "linkableIds": [],
                }));
            }
            for node in &request.nodes {
                if node.hide_url {
                    return Ok(json!({
                        "schemaVersion": 1,
                        "allowed": false,
                        "reason": "sharing_disabled",
                        "nodeId": node.id,
                        "nodeName": node.name,
                        "linkableIds": linkable_ids,
                    }));
                }
                if node.format != "telegram"
                    && (node.outbound_count != Some(1)
                        || (request.check_linkable && !has_linkable_protocol(node)))
                {
                    return Ok(json!({
                        "schemaVersion": 1,
                        "allowed": false,
                        "reason": "no_share_link",
                        "nodeId": node.id,
                        "nodeName": node.name,
                        "linkableIds": linkable_ids,
                    }));
                }
            }
            Ok(json!({
                "schemaVersion": 1,
                "allowed": true,
                "reason": null,
                "nodeId": null,
                "nodeName": null,
                "linkableIds": linkable_ids,
            }))
        }
        "linkableNodes" => {
            let request: LinkableNodesRequest = serde_json::from_value(rest)
                .map_err(|_| SubscriptionError::Invalid("linkableNodes"))?;
            let linkable_ids: Vec<&str> = request
                .nodes
                .iter()
                .filter(|node| is_linkable(node))
                .map(|node| node.id.as_str())
                .collect();
            Ok(json!({
                "schemaVersion": 1,
                "linkableIds": linkable_ids,
            }))
        }
        "backup" => {
            let request: BackupEligibilityRequest =
                serde_json::from_value(rest).map_err(|_| SubscriptionError::Invalid("backup"))?;
            let mut included_ids: Vec<&str> = Vec::new();
            let mut excluded_ids: HashSet<&str> = HashSet::new();
            let mut excluded: Vec<(&str, &str, &'static str)> = Vec::new();
            for source in &request.sources {
                let reason = if source.metadata_hide_url == Some(true) || source.has_hidden_node {
                    Some("sharing_disabled")
                } else if !source.is_local && source.metadata_hide_url.is_none() {
                    Some("sharing_refresh_required")
                } else {
                    None
                };
                if let Some(reason) = reason {
                    excluded_ids.insert(source.id.as_str());
                    excluded.push((source.id.as_str(), source.name.as_str(), reason));
                } else {
                    included_ids.push(source.id.as_str());
                }
            }
            let kept_routes = request
                .route_provider_ids
                .iter()
                .filter(|provider_id| {
                    !provider_id
                        .as_deref()
                        .is_some_and(|id| !id.is_empty() && excluded_ids.contains(id))
                })
                .count();
            let empty_refusal =
                if !excluded.is_empty() && included_ids.is_empty() && kept_routes == 0 {
                    Some(excluded[0].2)
                } else {
                    None
                };
            let excluded_json: Vec<Value> = excluded
                .into_iter()
                .map(|(id, name, reason)| json!({"id": id, "name": name, "reason": reason}))
                .collect();
            Ok(json!({
                "schemaVersion": 1,
                "allowed": empty_refusal.is_none(),
                "reason": empty_refusal,
                "includedIds": included_ids,
                "excluded": excluded_json,
            }))
        }
        _ => Err(SubscriptionError::Invalid("action")),
    }
}

fn default_true() -> bool {
    true
}

/// Non-secret eligibility facts for consuming a one-time approval challenge.
/// Callers keep token generation, secret lookup/equality and atomic state mutation local.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ApprovalEligibilityRequest {
    pub has_entry: bool,
    #[serde(default = "default_true")]
    pub token_matches: bool,
    pub subject_matches: bool,
    #[serde(default = "default_true")]
    pub format_matches: bool,
    #[serde(default = "default_true")]
    pub revision_matches: bool,
    pub now: f64,
    #[serde(default)]
    pub expires_at: Option<f64>,
    #[serde(default)]
    pub strict_expiry: bool,
    #[serde(default)]
    pub clear_on_mismatch: bool,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ApprovalEligibilityReply {
    pub allowed: bool,
    pub consume: bool,
    pub reason: Option<&'static str>,
}

/// Decides whether an approval challenge may be consumed and whether its entry must be removed,
/// using only non-secret match flags and timestamps.
pub fn approval_eligibility(
    request: ApprovalEligibilityRequest,
) -> Result<ApprovalEligibilityReply, SubscriptionError> {
    let reply = |allowed, consume, reason| ApprovalEligibilityReply {
        allowed,
        consume,
        reason,
    };
    if !request.now.is_finite() {
        return Err(SubscriptionError::Invalid("now"));
    }
    if request
        .expires_at
        .is_some_and(|expires_at| !expires_at.is_finite())
    {
        return Err(SubscriptionError::Invalid("expiresAt"));
    }
    if !request.has_entry {
        return Ok(reply(false, false, Some("missing")));
    }
    let Some(expires_at) = request.expires_at else {
        return Err(SubscriptionError::Invalid("expiresAt"));
    };
    for (matches, reason) in [
        (request.token_matches, "tokenMismatch"),
        (request.subject_matches, "subjectMismatch"),
        (request.format_matches, "formatMismatch"),
        (request.revision_matches, "revisionChanged"),
    ] {
        if !matches {
            return Ok(reply(false, request.clear_on_mismatch, Some(reason)));
        }
    }
    let expired = if request.strict_expiry {
        request.now >= expires_at
    } else {
        request.now > expires_at
    };
    if expired {
        return Ok(reply(false, true, Some("expired")));
    }
    Ok(reply(true, true, None))
}
