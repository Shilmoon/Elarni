//! What a subscription's catalog does with a refresh, once for every app: when to refresh next
//! (`schedule`) and which stored server each fetched one continues (`merge`). Time, the jitter
//! draw and new IDs come from the caller, so the same input always gives the same answer.
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::fmt;

use serde::{Deserialize, Deserializer, Serialize, de};
use serde_json::{Value, json};

use crate::catalog::{
    identity, keep_short_ids, node_identity, node_identity_digest, stable_node_identity,
    stable_node_identity_digest,
};

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum SubscriptionError {
    #[error("invalid subscription payload: {0}")]
    Invalid(&'static str),
    #[error("unsupported policyVersion: {0}")]
    UnsupportedPolicyVersion(u32),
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

fn deserialize_unique_json_value<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<Value, D::Error> {
    crate::policy::UniqueJsonValue::deserialize(deserializer).map(|value| value.0)
}

#[derive(Clone)]
pub struct PreviousNode {
    pub id: String,
    pub format: String,
    pub config: Value,
    /// The provider's name, not the user's rename.
    pub name: String,
    pub hidden: bool,
    pub feed_index: Option<i64>,
    pub last_success_at: Option<f64>,
    pub group_overrides: BTreeMap<String, String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RawPreviousNode {
    id: String,
    #[serde(default)]
    format: String,
    #[serde(deserialize_with = "deserialize_unique_json_value")]
    config: Value,
    #[serde(default)]
    name: String,
    #[serde(default)]
    hidden: bool,
    #[serde(default)]
    feed_index: Option<i64>,
    #[serde(default)]
    last_success_at: Option<f64>,
    #[serde(default, deserialize_with = "crate::policy::deserialize_unique_map")]
    group_overrides: BTreeMap<String, String>,
}

impl<'de> Deserialize<'de> for PreviousNode {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw: RawPreviousNode = crate::policy::deserialize_object(deserializer)?;
        Ok(Self {
            id: raw.id,
            format: raw.format,
            config: raw.config,
            name: raw.name,
            hidden: raw.hidden,
            feed_index: raw.feed_index,
            last_success_at: raw.last_success_at,
            group_overrides: raw.group_overrides,
        })
    }
}

impl fmt::Debug for PreviousNode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "PreviousNode([REDACTED], hidden={}, has_feed_index={}, overrides={})",
            self.hidden,
            self.feed_index.is_some(),
            self.group_overrides.len()
        )
    }
}

#[derive(Clone)]
pub struct ImportedNode {
    pub format: String,
    pub config: Value,
    pub name: String,
    /// The app's compiler refused it with the current settings.
    pub refused: bool,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RawImportedNode {
    format: String,
    #[serde(deserialize_with = "deserialize_unique_json_value")]
    config: Value,
    #[serde(default)]
    name: String,
    #[serde(default)]
    refused: bool,
}

impl<'de> Deserialize<'de> for ImportedNode {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw: RawImportedNode = crate::policy::deserialize_object(deserializer)?;
        Ok(Self {
            format: raw.format,
            config: raw.config,
            name: raw.name,
            refused: raw.refused,
        })
    }
}

impl fmt::Debug for ImportedNode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "ImportedNode([REDACTED], refused={})", self.refused)
    }
}

#[derive(Debug, Clone, Default, Serialize, PartialEq, Eq)]
pub struct Skipped {
    pub count: u64,
    pub kinds: Vec<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawSkipped {
    #[serde(default)]
    count: u64,
    #[serde(default)]
    kinds: Vec<String>,
}

impl<'de> Deserialize<'de> for Skipped {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw: RawSkipped = crate::policy::deserialize_object(deserializer)?;
        Ok(Self {
            count: raw.count,
            kinds: raw.kinds,
        })
    }
}

#[derive(Clone, Default)]
pub struct Automation {
    pub enabled: bool,
    /// The recovery list, in its order.
    pub node_ids: Vec<String>,
    /// The listed servers of other subscriptions that recovery may use now.
    pub eligible_elsewhere: Vec<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RawAutomation {
    #[serde(default)]
    enabled: bool,
    #[serde(default, rename = "nodeIDs")]
    node_ids: Vec<String>,
    #[serde(default)]
    eligible_elsewhere: Vec<String>,
}

impl<'de> Deserialize<'de> for Automation {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw: RawAutomation = crate::policy::deserialize_object(deserializer)?;
        Ok(Self {
            enabled: raw.enabled,
            node_ids: raw.node_ids,
            eligible_elsewhere: raw.eligible_elsewhere,
        })
    }
}

impl fmt::Debug for Automation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "Automation(enabled={}, node_ids={}, elsewhere={})",
            self.enabled,
            self.node_ids.len(),
            self.eligible_elsewhere.len()
        )
    }
}

/// Match quality reported per accepted node when `policyVersion: 1` is requested (Plan §2.4).
#[derive(Debug, Clone, Copy, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub enum MergeMatchQuality {
    Exact,
    StableIdentity,
    UniqueTransportAndName,
    UniqueName,
    New,
}

impl<'de> Deserialize<'de> for MergeMatchQuality {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        match String::deserialize(deserializer)?.as_str() {
            "exact" => Ok(Self::Exact),
            "stableIdentity" => Ok(Self::StableIdentity),
            "uniqueTransportAndName" => Ok(Self::UniqueTransportAndName),
            "uniqueName" => Ok(Self::UniqueName),
            "new" => Ok(Self::New),
            other => Err(de::Error::unknown_variant(
                other,
                &[
                    "exact",
                    "stableIdentity",
                    "uniqueTransportAndName",
                    "uniqueName",
                    "new",
                ],
            )),
        }
    }
}

#[derive(Clone)]
pub struct MergeRequest {
    pub previous: Vec<PreviousNode>,
    pub imported: Vec<ImportedNode>,
    pub import_skipped: Skipped,
    pub selected: Option<String>,
    pub automation: Automation,
    pub explicit_import: bool,
    pub now: f64,
    /// Opt-in policy version (`1`) to include match quality, ambiguity, and identity digests
    /// while preserving v1 response shape when absent (Plan §2.4, §3.5).
    pub policy_version: Option<u32>,
    /// Trusted F7 capability version for raw `elarniGroups` admission (`0` = select-only default;
    /// `1` = allow validated `fallback`/`url-test` DTOs). Never read from provider configs.
    pub policy_group_import_version: u32,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RawMergeRequest {
    #[serde(default)]
    previous: Vec<PreviousNode>,
    imported: Vec<ImportedNode>,
    #[serde(default)]
    import_skipped: Skipped,
    #[serde(default)]
    selected: Option<String>,
    #[serde(default)]
    automation: Automation,
    #[serde(default)]
    explicit_import: bool,
    now: f64,
    #[serde(default, deserialize_with = "crate::policy::some_non_null")]
    policy_version: Option<u32>,
    #[serde(default)]
    policy_group_import_version: u32,
}

impl<'de> Deserialize<'de> for MergeRequest {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw: RawMergeRequest = crate::policy::deserialize_object(deserializer)?;
        Ok(Self {
            previous: raw.previous,
            imported: raw.imported,
            import_skipped: raw.import_skipped,
            selected: raw.selected,
            automation: raw.automation,
            explicit_import: raw.explicit_import,
            now: raw.now,
            policy_version: raw.policy_version,
            policy_group_import_version: raw.policy_group_import_version,
        })
    }
}

impl fmt::Debug for MergeRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "MergeRequest(previous={}, imported={}, has_selected={}, explicit={}, policy_version={:?}, policy_group_import_version={})",
            self.previous.len(),
            self.imported.len(),
            self.selected.is_some(),
            self.explicit_import,
            self.policy_version,
            self.policy_group_import_version
        )
    }
}

/// Strict closed-JSON decoder for opt-in `policyVersion` `subscriptionMerge` payloads:
/// rejects positional arrays on every struct/map, rejects explicit `null` on optional fields,
/// and rejects duplicate keys anywhere inside `config` or `groupOverrides`.
pub(crate) struct StrictMergeRequest(pub(crate) MergeRequest);

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RawStrictPreviousNode {
    id: String,
    #[serde(default)]
    format: String,
    config: crate::policy::UniqueJsonValue,
    #[serde(default)]
    name: String,
    #[serde(default)]
    hidden: bool,
    #[serde(default, deserialize_with = "crate::policy::some_non_null")]
    feed_index: Option<i64>,
    #[serde(default, deserialize_with = "crate::policy::some_non_null")]
    last_success_at: Option<f64>,
    #[serde(default, deserialize_with = "crate::policy::deserialize_unique_map")]
    group_overrides: BTreeMap<String, String>,
}

struct StrictPreviousNode(PreviousNode);

impl<'de> Deserialize<'de> for StrictPreviousNode {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw: RawStrictPreviousNode = crate::policy::deserialize_object(deserializer)?;
        Ok(Self(PreviousNode {
            id: raw.id,
            format: raw.format,
            config: raw.config.0,
            name: raw.name,
            hidden: raw.hidden,
            feed_index: raw.feed_index,
            last_success_at: raw.last_success_at,
            group_overrides: raw.group_overrides,
        }))
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RawStrictImportedNode {
    format: String,
    config: crate::policy::UniqueJsonValue,
    #[serde(default)]
    name: String,
    #[serde(default)]
    refused: bool,
}

struct StrictImportedNode(ImportedNode);

impl<'de> Deserialize<'de> for StrictImportedNode {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw: RawStrictImportedNode = crate::policy::deserialize_object(deserializer)?;
        Ok(Self(ImportedNode {
            format: raw.format,
            config: raw.config.0,
            name: raw.name,
            refused: raw.refused,
        }))
    }
}

#[derive(Default)]
struct StrictSkipped(Skipped);

impl<'de> Deserialize<'de> for StrictSkipped {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        Ok(Self(crate::policy::deserialize_object(deserializer)?))
    }
}

#[derive(Default)]
struct StrictAutomation(Automation);

impl<'de> Deserialize<'de> for StrictAutomation {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        Ok(Self(crate::policy::deserialize_object(deserializer)?))
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RawStrictMergeRequest {
    #[serde(default)]
    previous: Vec<StrictPreviousNode>,
    imported: Vec<StrictImportedNode>,
    #[serde(default)]
    import_skipped: StrictSkipped,
    #[serde(default, deserialize_with = "crate::policy::some_non_null")]
    selected: Option<String>,
    #[serde(default)]
    automation: StrictAutomation,
    #[serde(default)]
    explicit_import: bool,
    now: f64,
    #[serde(default, deserialize_with = "crate::policy::some_non_null")]
    policy_version: Option<u32>,
    #[serde(default, deserialize_with = "crate::policy::some_non_null")]
    policy_group_import_version: Option<u32>,
}

impl<'de> Deserialize<'de> for StrictMergeRequest {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw: RawStrictMergeRequest = crate::policy::deserialize_object(deserializer)?;
        Ok(Self(MergeRequest {
            previous: raw.previous.into_iter().map(|n| n.0).collect(),
            imported: raw.imported.into_iter().map(|n| n.0).collect(),
            import_skipped: raw.import_skipped.0,
            selected: raw.selected,
            automation: raw.automation.0,
            explicit_import: raw.explicit_import,
            now: raw.now,
            policy_version: raw.policy_version,
            policy_group_import_version: raw
                .policy_group_import_version
                .unwrap_or(crate::profile::POLICY_GROUP_IMPORT_DISABLED),
        }))
    }
}

#[derive(Clone, Serialize, PartialEq)]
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
    /// Present when `policyVersion: 1` is requested.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub match_quality: Option<MergeMatchQuality>,
    /// True when multiple old or multiple new nodes share the same exact or stable identity key.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ambiguous: Option<bool>,
    /// Secret-free SHA-256 hex digest of post-merge effective canonical identity.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub identity_digest: Option<String>,
    /// Secret-free SHA-256 hex digest of post-merge effective canonical stable identity.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub stable_identity_digest: Option<String>,
}

impl fmt::Debug for MergedNode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "MergedNode(pos={}, has_prev={}, unchanged={}, hidden={}, has_config={}, quality={:?}, ambiguous={:?}, has_digest={})",
            self.position,
            self.previous_id.is_some(),
            self.unchanged,
            self.hidden,
            self.config.is_some(),
            self.match_quality,
            self.ambiguous,
            self.identity_digest.is_some()
        )
    }
}

#[derive(Clone, Serialize, PartialEq, Eq, Hash)]
#[serde(untagged)]
pub enum Candidate {
    Elsewhere { id: String },
    Here { position: usize },
}

impl fmt::Debug for Candidate {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Elsewhere { .. } => f.write_str("Candidate::Elsewhere([REDACTED])"),
            Self::Here { position } => write!(f, "Candidate::Here({position})"),
        }
    }
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct Selection {
    /// keep: leave the selection; replace: this refresh removed it, take the first usable
    /// candidate or, with none, clear it and end the connection intent; select: an import into
    /// an empty selection.
    pub action: &'static str,
    pub candidates: Vec<Candidate>,
}

#[derive(Clone, Serialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct MergeReply {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub policy_version: Option<u32>,
    pub nodes: Vec<MergedNode>,
    pub selection: Selection,
    pub skipped: Skipped,
}

impl fmt::Debug for MergeReply {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "MergeReply(policy_version={:?}, nodes={}, selection={}, candidates={}, skipped={})",
            self.policy_version,
            self.nodes.len(),
            self.selection.action,
            self.selection.candidates.len(),
            self.skipped.count
        )
    }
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

/// Applies a single stored manual group choice when the group is still `select` and offers it.
fn apply_single_group_override(config: &mut Value, group_name: &str, choice: &str) -> bool {
    let Some(groups) = config.get_mut("elarniGroups").and_then(Value::as_array_mut) else {
        return false;
    };
    for group in groups {
        if group.get("type").and_then(Value::as_str) != Some("select") {
            continue;
        }
        if group.get("name").and_then(Value::as_str) != Some(group_name) {
            continue;
        }
        let offered = group
            .get("options")
            .and_then(Value::as_array)
            .is_some_and(|options| options.iter().any(|option| option.as_str() == Some(choice)));
        if offered && let Some(group) = group.as_object_mut() {
            group.insert("selected".into(), Value::String(choice.to_owned()));
            return true;
        }
    }
    false
}

/// Applies all stored manual group choices while each group is still `select` and offers its choice.
/// Never writes `selected` onto automatic (`fallback` / `url-test`) groups.
fn apply_group_overrides(config: &mut Value, overrides: &BTreeMap<String, String>) {
    if overrides.is_empty() {
        return;
    }
    for (name, choice) in overrides {
        apply_single_group_override(config, name, choice);
    }
}

fn group_map(config: &Value) -> BTreeMap<String, (String, Option<String>)> {
    config
        .get("elarniGroups")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|group| {
            let name = group.get("name").and_then(Value::as_str)?.to_owned();
            let kind = group.get("type").and_then(Value::as_str)?.to_owned();
            let selected = group
                .get("selected")
                .and_then(Value::as_str)
                .map(str::to_owned);
            Some((name, (kind, selected)))
        })
        .collect()
}

/// Effective previous group state used to determine which groups were previously non-Direct.
///
/// Explicit user `"DIRECT"` overrides take precedence over stale `old.config` selections on
/// `select` groups. Non-`"DIRECT"` overrides are applied only when they resolve to a non-Direct
/// destination (closing the loophole where a `DIRECT` default in `old.config` hid a non-Direct
/// override, while preventing a previously rejected indirect override like `PROXY -> one` after
/// `one` became `freedom` from fabricating prior consent to `DIRECT` on subsequent refreshes).
fn previous_effective_groups(old: &PreviousNode) -> BTreeMap<String, (String, Option<String>)> {
    let mut groups = group_map(&old.config);
    for (name, choice) in &old.group_overrides {
        if choice != "DIRECT" {
            continue;
        }
        match groups.get_mut(name) {
            Some((kind, selected)) if kind == "select" => {
                *selected = Some(choice.clone());
            }
            Some(_) => {}
            None => {
                groups.insert(name.clone(), ("select".to_owned(), Some(choice.clone())));
            }
        }
    }
    let non_direct_overrides: Vec<(&String, &String)> = old
        .group_overrides
        .iter()
        .filter(|(_, choice)| choice.as_str() != "DIRECT")
        .collect();
    for _pass in 0..non_direct_overrides.len() {
        let mut changed = false;
        for &(name, choice) in &non_direct_overrides {
            if target_resolves_to_direct_with_groups(&old.config, &groups, choice) {
                continue;
            }
            match groups.get_mut(name) {
                Some((kind, selected)) if kind == "select" => {
                    if selected.as_deref() != Some(choice.as_str()) {
                        *selected = Some(choice.clone());
                        changed = true;
                    }
                }
                Some(_) => {}
                None => {
                    groups.insert(name.clone(), ("select".to_owned(), Some(choice.clone())));
                    changed = true;
                }
            }
        }
        if !changed {
            break;
        }
    }
    groups
}

/// Whether `start_tag` transitively resolves (through `select` groups in `groups`) to a `freedom`
/// (`DIRECT`) outbound. Automatic groups never contain `DIRECT`, so they return `false`.
fn target_resolves_to_direct_with_groups(
    config: &Value,
    groups: &BTreeMap<String, (String, Option<String>)>,
    start_tag: &str,
) -> bool {
    let mut current = start_tag;
    let mut seen = BTreeSet::new();
    while let Some((kind, selected)) = groups.get(current) {
        if !seen.insert(current) {
            return false;
        }
        if kind != "select" {
            return false;
        }
        let Some(next) = selected.as_deref() else {
            return false;
        };
        current = next;
    }
    if let Some(outbounds) = config.get("outbounds").and_then(Value::as_array)
        && let Some(ob) = outbounds
            .iter()
            .find(|ob| ob.get("tag").and_then(Value::as_str) == Some(current))
    {
        return ob
            .get("protocol")
            .and_then(Value::as_str)
            .is_some_and(|proto| proto.eq_ignore_ascii_case("freedom"));
    }
    current == "DIRECT"
}

fn target_resolves_to_direct(config: &Value, start_tag: &str) -> bool {
    let groups = group_map(config);
    target_resolves_to_direct_with_groups(config, &groups, start_tag)
}

fn is_group_name(config: &Value, tag: &str) -> bool {
    config
        .get("elarniGroups")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .any(|group| group.get("name").and_then(Value::as_str) == Some(tag))
}

/// Whether `tag` names a true terminal `blackhole` outbound (and NOT an `elarniGroups` placeholder
/// outbound whose group selection could alias to `DIRECT` or another group).
fn outbound_is_terminal_blackhole(config: &Value, tag: &str) -> bool {
    !is_group_name(config, tag)
        && config
            .get("outbounds")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .find(|ob| ob.get("tag").and_then(Value::as_str) == Some(tag))
            .and_then(|ob| ob.get("protocol").and_then(Value::as_str))
            .is_some_and(|proto| proto.eq_ignore_ascii_case("blackhole"))
}

fn ensure_fail_closed_blackhole_tag(config: &mut Value) -> Option<String> {
    let outbounds = config.get("outbounds")?.as_array()?;
    for preferred in ["REJECT", "REJECT-DROP"] {
        if outbound_is_terminal_blackhole(config, preferred) {
            return Some(preferred.to_owned());
        }
    }
    if outbounds.len() >= 1024 {
        return outbounds
            .iter()
            .filter_map(|ob| ob.get("tag").and_then(Value::as_str))
            .find(|tag| outbound_is_terminal_blackhole(config, tag))
            .map(str::to_owned);
    }
    let mut existing: BTreeSet<String> = outbounds
        .iter()
        .filter_map(|ob| ob.get("tag").and_then(Value::as_str).map(str::to_owned))
        .collect();
    if let Some(groups) = config.get("elarniGroups").and_then(Value::as_array) {
        for group in groups {
            if let Some(name) = group.get("name").and_then(Value::as_str) {
                existing.insert(name.to_owned());
            }
        }
    }
    let mut tag = "elarni-refresh-block".to_owned();
    let mut suffix = 2usize;
    while existing.contains(&tag) {
        tag = format!("elarni-refresh-block-{suffix}");
        suffix += 1;
    }
    config
        .get_mut("outbounds")?
        .as_array_mut()?
        .push(json!({"tag": tag, "protocol": "blackhole", "settings": {}}));
    Some(tag)
}

/// Whether a profile compiles with neutral settings under the trusted `policy_group_import_version`
/// capability: the app compiled the provider's choice of each group with its own; a restored choice
/// is checked against that choice here.
fn compiles_with_version(profile: &Value, policy_group_import_version: u32) -> bool {
    let runtime = crate::model::RuntimeOptions {
        policy_group_import_version,
        ..Default::default()
    };
    crate::profile::compile_profile(
        profile.clone(),
        None,
        1080,
        crate::model::PacketBackend::NativeTun2Proxy,
        1500,
        &runtime,
        None,
    )
    .is_ok()
}

/// Restores valid manual `groupOverrides` onto a refreshed profile while validating group changes
/// (`select -> select`, `select -> fallback/url-test`, strategy changes, member removal, and
/// target retargeting). Never writes `selected` onto automatic groups, preserves explicit user
/// `DIRECT` overrides when still offered, and refuses to silently switch any previously non-Direct
/// group to `DIRECT` (replacing with a non-Direct option or true terminal blackhole, or failing the
/// refresh when no safe replacement fits within protocol/limit bounds).
fn restore_group_overrides(
    old: &PreviousNode,
    imported: &Value,
    policy_group_import_version: u32,
) -> Result<Value, SubscriptionError> {
    let mut config = imported.clone();
    if config
        .get("elarniGroups")
        .and_then(Value::as_array)
        .is_none()
    {
        return Ok(config);
    }
    let imported_compiles = compiles_with_version(imported, policy_group_import_version);
    let candidate_ok = |candidate: &Value| -> bool {
        crate::profile::validate_elarni_groups(candidate, policy_group_import_version).is_ok()
            && (compiles_with_version(candidate, policy_group_import_version) || !imported_compiles)
    };

    if !old.group_overrides.is_empty() {
        apply_group_overrides(&mut config, &old.group_overrides);
        if config != *imported && !candidate_ok(&config) {
            // Fall back to applying valid overrides one by one so one stale/cyclic override does
            // not discard unrelated valid manual choices.
            config = imported.clone();
            for (name, choice) in &old.group_overrides {
                let mut trial = config.clone();
                if apply_single_group_override(&mut trial, name, choice) && candidate_ok(&trial) {
                    config = trial;
                }
            }
        }
    }

    // Resolve each previous group's effective destination (with explicit user `groupOverrides`
    // taking precedence over stale `old.config` selections). Any group whose prior effective
    // destination was non-Direct must NEVER silently resolve to `DIRECT` after refresh.
    let old_effective = previous_effective_groups(old);
    let previously_non_direct: BTreeSet<String> = old_effective
        .iter()
        .filter_map(|(name, (kind, _))| {
            let was_direct = kind == "select"
                && target_resolves_to_direct_with_groups(&old.config, &old_effective, name);
            (!was_direct).then(|| name.clone())
        })
        .collect();

    let imported_defaults: BTreeMap<String, String> = imported
        .get("elarniGroups")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|group| {
            if group.get("type").and_then(Value::as_str) != Some("select") {
                return None;
            }
            let name = group.get("name").and_then(Value::as_str)?.to_owned();
            let sel = group.get("selected").and_then(Value::as_str)?.to_owned();
            Some((name, sel))
        })
        .collect();

    let group_count = config
        .get("elarniGroups")
        .and_then(Value::as_array)
        .map_or(0, Vec::len);
    for _pass in 0..group_count.max(1) {
        let mut changed = false;
        let select_groups: Vec<(usize, String, String, Vec<String>)> = config
            .get("elarniGroups")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .enumerate()
            .filter_map(|(idx, group)| {
                if group.get("type").and_then(Value::as_str) != Some("select") {
                    return None;
                }
                let name = group.get("name").and_then(Value::as_str)?.to_owned();
                let selected = group.get("selected").and_then(Value::as_str)?.to_owned();
                let options: Vec<String> = group
                    .get("options")
                    .and_then(Value::as_array)?
                    .iter()
                    .filter_map(|v| v.as_str().map(str::to_owned))
                    .collect();
                Some((idx, name, selected, options))
            })
            .collect();

        let needing_fix: BTreeSet<&str> = select_groups
            .iter()
            .filter(|(_, name, _, _)| {
                previously_non_direct.contains(name) && target_resolves_to_direct(&config, name)
            })
            .map(|(_, name, _, _)| name.as_str())
            .collect();
        if needing_fix.is_empty() {
            break;
        }
        // Fix leaf-most offending select groups first so fixing an inner select group can
        // naturally keep an outer `select -> select` reference non-Direct without discarding it.
        let has_leaf = select_groups.iter().any(|(_, name, selected, _)| {
            needing_fix.contains(name.as_str()) && !needing_fix.contains(selected.as_str())
        });

        for &(idx, ref name, ref current_selected, ref options) in &select_groups {
            if !needing_fix.contains(name.as_str()) {
                continue;
            }
            if has_leaf && needing_fix.contains(current_selected.as_str()) {
                continue;
            }
            if !target_resolves_to_direct(&config, name) {
                continue;
            }

            // Pick a safe non-Direct replacement: prefer the provider's non-Direct default when
            // valid, then any other surviving non-blackhole option, then a surviving terminal
            // blackhole option (e.g. REJECT), otherwise synthesize a true terminal blackhole
            // outbound and option so traffic never silently leaks to DIRECT.
            let mut non_blackhole_candidates = Vec::new();
            let mut blackhole_candidates = Vec::new();
            if let Some(default_opt) = imported_defaults.get(name)
                && options.iter().any(|o| o == default_opt)
                && !target_resolves_to_direct(&config, default_opt)
                && !outbound_is_terminal_blackhole(&config, default_opt)
            {
                non_blackhole_candidates.push(default_opt.as_str());
            }
            for opt in options {
                if target_resolves_to_direct(&config, opt) {
                    continue;
                }
                if outbound_is_terminal_blackhole(&config, opt) {
                    if !blackhole_candidates.contains(&opt.as_str()) {
                        blackhole_candidates.push(opt.as_str());
                    }
                } else if !non_blackhole_candidates.contains(&opt.as_str()) {
                    non_blackhole_candidates.push(opt.as_str());
                }
            }
            let mut replaced = false;
            for candidate_opt in non_blackhole_candidates
                .into_iter()
                .chain(blackhole_candidates)
            {
                let mut trial = config.clone();
                if let Some(obj) = trial["elarniGroups"][idx].as_object_mut() {
                    obj.insert("selected".into(), Value::String(candidate_opt.to_owned()));
                }
                if !target_resolves_to_direct(&trial, name) && candidate_ok(&trial) {
                    config = trial;
                    replaced = true;
                    changed = true;
                    break;
                }
            }
            if !replaced {
                let mut trial = config.clone();
                if let Some(block_tag) = ensure_fail_closed_blackhole_tag(&mut trial) {
                    if let Some(opts) = trial["elarniGroups"][idx]["options"].as_array_mut()
                        && !opts.iter().any(|o| o.as_str() == Some(block_tag.as_str()))
                    {
                        opts.push(Value::String(block_tag.clone()));
                    }
                    if let Some(obj) = trial["elarniGroups"][idx].as_object_mut() {
                        obj.insert("selected".into(), Value::String(block_tag));
                    }
                    if !target_resolves_to_direct(&trial, name) && candidate_ok(&trial) {
                        config = trial;
                        changed = true;
                    }
                }
            }
        }
        if !changed {
            break;
        }
    }

    // Fail closed if any previously non-Direct group still resolves to DIRECT (e.g., 1,024-option
    // ceiling prevented inserting a terminal blackhole replacement).
    if let Some(groups) = config.get("elarniGroups").and_then(Value::as_array) {
        for group in groups {
            if group.get("type").and_then(Value::as_str) != Some("select") {
                continue;
            }
            if let Some(name) = group.get("name").and_then(Value::as_str)
                && previously_non_direct.contains(name)
                && target_resolves_to_direct(&config, name)
            {
                return Err(SubscriptionError::Invalid("elarniGroups"));
            }
        }
    }
    Ok(config)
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
    let policy_version = match request.policy_version {
        None => None,
        Some(v) if v == crate::policy::ROUTING_POLICY_VERSION => Some(v),
        Some(v) => return Err(SubscriptionError::UnsupportedPolicyVersion(v)),
    };
    if !matches!(
        request.policy_group_import_version,
        crate::profile::POLICY_GROUP_IMPORT_DISABLED | crate::profile::POLICY_GROUP_IMPORT_V1
    ) {
        return Err(SubscriptionError::Invalid("policyGroupImportVersion"));
    }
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
        let is_xray = normalized_format(&node.format) == "xrayProfile";
        let has_policy_group_input =
            crate::profile::config_mentions_elarni_groups_or_capabilities(&node.config);
        if ((!node.refused && is_xray) || has_policy_group_input)
            && (!is_xray
                || crate::profile::validate_elarni_groups(
                    &node.config,
                    request.policy_group_import_version,
                )
                .is_err())
        {
            return Err(SubscriptionError::Invalid("elarniGroups"));
        }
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
    let mut match_qualities: Vec<MergeMatchQuality> = vec![MergeMatchQuality::New; accepted.len()];
    let mut claimed = vec![false; previous.len()];

    // Precompute exact canonical identities once so Stage 1 and optional ambiguity checks share them.
    let old_exact_canons: Vec<String> = previous
        .iter()
        .map(|node| canonical(&node_identity(node.config.clone())))
        .collect();
    let new_exact_canons: Vec<String> = accepted
        .iter()
        .map(|node| canonical(&node_identity(node.config.clone())))
        .collect();

    // Equal configs. Within one config the selected server pairs first, then stored order.
    let mut exact: HashMap<(&str, &str), VecDeque<usize>> = HashMap::new();
    let mut order: Vec<usize> = (0..previous.len()).collect();
    order.sort_by_key(|&index| Some(previous[index].id.as_str()) != selected);
    for index in order {
        let key = (old_formats[index], old_exact_canons[index].as_str());
        exact.entry(key).or_default().push_back(index);
    }
    for position in 0..accepted.len() {
        let key = (formats[position], new_exact_canons[position].as_str());
        if let Some(index) = exact.get_mut(&key).and_then(VecDeque::pop_front) {
            matches[position] = Some(index);
            match_qualities[position] = MergeMatchQuality::Exact;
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
            match_qualities[position] = MergeMatchQuality::StableIdentity;
            claimed[index] = true;
        }
    }

    // One fetched and one stored server of a key, among those still unpaired.
    let mut pair_unique = |quality: MergeMatchQuality,
                           key_of_new: &dyn Fn(usize) -> LogicalKey,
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
                match_qualities[position] = quality;
                claimed[*index] = true;
            }
        }
    };
    pair_unique(
        MergeMatchQuality::UniqueTransportAndName,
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
        MergeMatchQuality::UniqueName,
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

    let ambiguity_flags = policy_version.map(|_| {
        compute_ambiguity_flags(
            previous,
            &accepted,
            &old_formats,
            &formats,
            &old_exact_canons,
            &new_exact_canons,
            &matches,
        )
    });

    let mut nodes = Vec::with_capacity(accepted.len());
    for (position, node) in accepted.iter().enumerate() {
        let old = matches[position].map(|index| &previous[index]);
        let mut config = node.config.clone();
        let mut unchanged = false;
        if let Some(old) = old {
            config =
                restore_group_overrides(old, &node.config, request.policy_group_import_version)?;
            let before = identity(old.config.clone());
            unchanged = before == identity(config.clone());
            if !unchanged && old.last_success_at.is_some() {
                config = keep_short_ids(&old.config, config, old.last_success_at, request.now);
                unchanged = before == identity(config.clone());
            }
        }
        let (match_quality, ambiguous, identity_digest, stable_identity_digest) =
            if let Some(flags) = ambiguity_flags.as_ref() {
                (
                    Some(match_qualities[position]),
                    Some(flags[position]),
                    Some(node_identity_digest(&config)),
                    Some(stable_node_identity_digest(&config)),
                )
            } else {
                (None, None, None, None)
            };
        nodes.push(MergedNode {
            position,
            previous_id: old.map(|old| old.id.clone()),
            unchanged,
            hidden: old.is_some_and(|old| old.hidden),
            config: (config != node.config).then_some(config),
            match_quality,
            ambiguous,
            identity_digest,
            stable_identity_digest,
        });
    }

    let selection = select_after_merge(&request, &formats, &nodes);
    Ok(MergeReply {
        policy_version,
        nodes,
        selection,
        skipped,
    })
}

fn compute_ambiguity_flags(
    previous: &[PreviousNode],
    accepted: &[&ImportedNode],
    old_formats: &[&str],
    formats: &[&str],
    old_exact: &[String],
    new_exact: &[String],
    matches: &[Option<usize>],
) -> Vec<bool> {
    let old_stable: Vec<String> = previous
        .iter()
        .map(|node| canonical(&stable_node_identity(node.config.clone())))
        .collect();
    let new_stable: Vec<String> = accepted
        .iter()
        .map(|node| canonical(&stable_node_identity(node.config.clone())))
        .collect();

    fn count_keys<'a>(fmts: &[&'a str], keys: &'a [String]) -> HashMap<(&'a str, &'a str), usize> {
        let mut counts = HashMap::with_capacity(keys.len());
        for (&fmt, key) in fmts.iter().zip(keys.iter()) {
            *counts.entry((fmt, key.as_str())).or_default() += 1;
        }
        counts
    }
    let old_exact_counts = count_keys(old_formats, old_exact);
    let new_exact_counts = count_keys(formats, new_exact);
    let old_stable_counts = count_keys(old_formats, &old_stable);
    let new_stable_counts = count_keys(formats, &new_stable);

    let duplicated = |fmt: &str, exact_k: &str, stable_k: &str| {
        old_exact_counts.get(&(fmt, exact_k)).copied().unwrap_or(0) > 1
            || new_exact_counts.get(&(fmt, exact_k)).copied().unwrap_or(0) > 1
            || old_stable_counts
                .get(&(fmt, stable_k))
                .copied()
                .unwrap_or(0)
                > 1
            || new_stable_counts
                .get(&(fmt, stable_k))
                .copied()
                .unwrap_or(0)
                > 1
    };

    (0..accepted.len())
        .map(|position| {
            let new_dup = duplicated(
                formats[position],
                new_exact[position].as_str(),
                new_stable[position].as_str(),
            );
            let old_dup = matches[position].is_some_and(|index| {
                duplicated(
                    old_formats[index],
                    old_exact[index].as_str(),
                    old_stable[index].as_str(),
                )
            });
            new_dup || old_dup
        })
        .collect()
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
