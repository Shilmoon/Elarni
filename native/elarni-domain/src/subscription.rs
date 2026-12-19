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

/// A provider's reserve policy (docs/PROVIDERS.md): the ordinary servers of its automatic entry,
/// the first being that entry, and the metered reserve ones. A request names positions in
/// `imported`; a reply names positions among the servers the app kept.
#[derive(Debug, Clone, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ReserveGroup {
    pub primary: Vec<usize>,
    pub reserve: Vec<usize>,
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
    /// The feed's reserve policy, as the provider reply resolved it.
    pub reserve: Option<ReserveGroup>,
    /// The stored ID of the automatic entry of this subscription's last policy.
    pub previous_anchor: Option<String>,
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
    #[serde(default)]
    reserve: Option<ReserveGroup>,
    #[serde(default)]
    previous_anchor: Option<String>,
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
            reserve: raw.reserve,
            previous_anchor: raw.previous_anchor,
            policy_version: raw.policy_version,
            policy_group_import_version: raw.policy_group_import_version,
        })
    }
}

impl fmt::Debug for MergeRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "MergeRequest(previous={}, imported={}, has_selected={}, explicit={}, has_reserve={}, has_previous_anchor={}, policy_version={:?}, policy_group_import_version={})",
            self.previous.len(),
            self.imported.len(),
            self.selected.is_some(),
            self.explicit_import,
            self.reserve.is_some(),
            self.previous_anchor.is_some(),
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
struct StrictMergeSkipped(Skipped);

impl<'de> Deserialize<'de> for StrictMergeSkipped {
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

struct StrictReserveGroup(ReserveGroup);

impl<'de> Deserialize<'de> for StrictReserveGroup {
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
    import_skipped: StrictMergeSkipped,
    #[serde(default, deserialize_with = "crate::policy::some_non_null")]
    selected: Option<String>,
    #[serde(default)]
    automation: StrictAutomation,
    #[serde(default)]
    explicit_import: bool,
    now: f64,
    #[serde(default, deserialize_with = "crate::policy::some_non_null")]
    reserve: Option<StrictReserveGroup>,
    #[serde(default, deserialize_with = "crate::policy::some_non_null")]
    previous_anchor: Option<String>,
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
            reserve: raw.reserve.map(|r| r.0),
            previous_anchor: raw.previous_anchor,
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
    /// The reserve policy over the kept servers; absent when the feed has none that holds.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reserve: Option<ReserveGroup>,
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

    let reserve = request.reserve.as_ref().and_then(|group| {
        // Positions among the kept servers: a refused one has none.
        let mut kept = vec![None; request.imported.len()];
        let mut next = 0;
        for (index, node) in request.imported.iter().enumerate() {
            if !node.refused {
                kept[index] = Some(next);
                next += 1;
            }
        }
        reserve_group(
            group,
            &kept,
            &formats,
            &nodes,
            &accepted,
            request.policy_group_import_version,
        )
    });
    let mut selection = select_after_merge(&request, &formats, &nodes);
    if let Some(anchor) = reserve
        .as_ref()
        .and_then(|group| group.primary.first().copied())
    {
        follow_anchor(&request, &nodes, anchor, &mut selection);
    }
    Ok(MergeReply {
        policy_version,
        nodes,
        selection,
        skipped,
        reserve,
    })
}

/// The group over kept positions: 1 to 3 primaries and 1 to 2 reserves, each once, every one a
/// kept, shown Xray profile that compiles and can join a failover group; else none, and the
/// subscription has no reserve policy while its servers stay.
fn reserve_group(
    group: &ReserveGroup,
    kept: &[Option<usize>],
    formats: &[&str],
    nodes: &[MergedNode],
    accepted: &[&ImportedNode],
    policy_group_import_version: u32,
) -> Option<ReserveGroup> {
    if !(1..=3).contains(&group.primary.len()) || !(1..=2).contains(&group.reserve.len()) {
        return None;
    }
    let mut seen = HashSet::new();
    let mut map = |indexes: &[usize]| -> Option<Vec<usize>> {
        indexes
            .iter()
            .map(|&index| {
                let position = (*kept.get(index)?)?;
                let config = nodes[position]
                    .config
                    .as_ref()
                    .unwrap_or(&accepted[position].config);
                (seen.insert(index)
                    && formats[position] == "xrayProfile"
                    && !nodes[position].hidden
                    && crate::rule_sets::can_stand_in(config, policy_group_import_version))
                .then_some(position)
            })
            .collect()
    };
    Some(ReserveGroup {
        primary: map(&group.primary)?,
        reserve: map(&group.reserve)?,
    })
}

/// An explicit import into an empty selection starts on the automatic entry, even when
/// the first listed server is metered. A selection on the last policy's automatic entry
/// follows the entry this feed names, unless the user's own recovery list decides. A removed
/// entry hands over to the new one first; one that stays a server is no longer selected, so that
/// it does not become a manual, maybe metered, connection.
fn follow_anchor(
    request: &MergeRequest,
    nodes: &[MergedNode],
    anchor: usize,
    selection: &mut Selection,
) {
    if request.automation.enabled {
        return;
    }
    let first = Candidate::Here { position: anchor };
    if selection.action == "select" {
        selection.candidates = vec![first];
        return;
    }
    let (Some(selected), Some(previous)) = (
        request.selected.as_deref(),
        request.previous_anchor.as_deref(),
    ) else {
        return;
    };
    if selected != previous || nodes[anchor].previous_id.as_deref() == Some(selected) {
        return;
    }
    if selection.action == "replace" {
        selection.candidates.retain(|candidate| candidate != &first);
        selection.candidates.insert(0, first);
    } else if selection.action == "keep" {
        *selection = Selection {
            action: "anchor",
            candidates: vec![first],
        };
    }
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

const CATALOG_MUTATION_SCHEMA_VERSION: u32 = 1;
const FORMAT_LINK_KEYS: [&str; 3] = ["raw", "json", "clash"];

#[derive(Debug, Clone, Copy, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
enum RefreshOutcome {
    Feed,
    ApprovalRequired,
    Cancelled,
    StaleRevision,
    AllRefused,
    EmptyFeed,
}

#[derive(Debug, Clone, Copy, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
enum SelectionAction {
    Keep,
    Replace,
    Select,
    Anchor,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RefreshPreviousNode {
    id: String,
    format: String,
    hidden: bool,
    favorite: bool,
    group_overrides: Option<BTreeMap<String, String>>,
    ip_preference: Option<String>,
    manual_name: Option<String>,
    provider_name: Option<String>,
    last_success_at: Option<f64>,
    last_success_revision: Option<String>,
    last_success_session: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RefreshMergedNode {
    position: usize,
    previous_id: Option<String>,
    hidden: bool,
    unchanged: bool,
    format: String,
    name: String,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(untagged)]
enum RefreshMergeCandidate {
    Elsewhere {
        #[serde(rename = "id")]
        id: String,
    },
    Here {
        #[serde(rename = "position")]
        position: usize,
    },
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RefreshMergeSelection {
    action: SelectionAction,
    candidates: Vec<RefreshMergeCandidate>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RefreshRecovery {
    enabled: bool,
    node_ids: Vec<String>,
    eligible_elsewhere: Vec<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct StrictSkipped {
    count: u64,
    kinds: Vec<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RefreshFeedInput {
    imported_count: usize,
    notices: Vec<String>,
    previous_nodes: Vec<RefreshPreviousNode>,
    merged_nodes: Vec<RefreshMergedNode>,
    new_node_ids: Vec<String>,
    merge_selection: RefreshMergeSelection,
    selection_at_merge: Option<String>,
    current_selected: Option<String>,
    explicit_import: bool,
    recovery: RefreshRecovery,
    skipped: StrictSkipped,
    #[serde(rename = "providerHideURL")]
    provider_hide_url: bool,
    #[serde(rename = "previousHideURL")]
    previous_hide_url: bool,
    previous_format_links: BTreeMap<String, String>,
    feed_format_links: BTreeMap<String, String>,
    migrated_url: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RefreshPlanRequest {
    outcome: RefreshOutcome,
    expected_revision: u64,
    current_revision: u64,
    feed: Option<RefreshFeedInput>,
}

#[derive(Debug, Clone, Serialize, PartialEq)]
#[serde(rename_all = "camelCase")]
struct RefreshNodePlan {
    position: usize,
    id: String,
    previous_id: Option<String>,
    feed_index: usize,
    hidden: bool,
    keep_revision: bool,
    favorite: bool,
    group_overrides: Option<BTreeMap<String, String>>,
    ip_preference: Option<String>,
    manual_name: Option<String>,
    provider_name: String,
    last_success_at: Option<f64>,
    last_success_revision: Option<String>,
    last_success_session: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct DeleteSubscription {
    id: String,
    is_local: bool,
    node_ids: Vec<String>,
    hidden_node_ids: Vec<String>,
}

#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct MutationAutomation {
    enabled: bool,
    node_ids: Vec<String>,
    russian_entry_node_ids: Vec<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct DeleteNodesRequest {
    selected_node_id: Option<String>,
    subscriptions: Vec<DeleteSubscription>,
    target_ids: Vec<String>,
    per_app_targets: BTreeMap<String, String>,
    automation: MutationAutomation,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
struct DeleteSubscriptionPlan {
    id: String,
    hide_ids: Vec<String>,
    remove_ids: Vec<String>,
    node_ids: Vec<String>,
    hidden_node_ids: Vec<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ShowSubscription {
    id: String,
    node_ids: Vec<String>,
    hidden_node_ids: Vec<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ShowNodeRequest {
    subscriptions: Vec<ShowSubscription>,
    node_id: String,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ReconcileSubscription {
    id: String,
    node_ids: Vec<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ReconcileCatalogRequest {
    selected_node_id: Option<String>,
    subscriptions: Vec<ReconcileSubscription>,
    removed_source_id: Option<String>,
    assignments: BTreeMap<String, String>,
    per_app_targets: BTreeMap<String, String>,
    automation: MutationAutomation,
}

fn require_object<'a>(
    value: &'a Value,
    label: &'static str,
) -> Result<&'a serde_json::Map<String, Value>, SubscriptionError> {
    value.as_object().ok_or(SubscriptionError::Invalid(label))
}

fn require_object_field<'a>(
    map: &'a serde_json::Map<String, Value>,
    key: &str,
    label: &'static str,
) -> Result<&'a serde_json::Map<String, Value>, SubscriptionError> {
    map.get(key)
        .and_then(Value::as_object)
        .ok_or(SubscriptionError::Invalid(label))
}

fn require_optional_object_field(
    map: &serde_json::Map<String, Value>,
    key: &str,
    label: &'static str,
) -> Result<(), SubscriptionError> {
    match map.get(key) {
        None | Some(Value::Null) => Ok(()),
        Some(Value::Object(_)) => Ok(()),
        Some(_) => Err(SubscriptionError::Invalid(label)),
    }
}

fn require_array_of_objects<'a>(
    map: &'a serde_json::Map<String, Value>,
    key: &str,
    label: &'static str,
) -> Result<&'a [Value], SubscriptionError> {
    let items = map
        .get(key)
        .and_then(Value::as_array)
        .ok_or(SubscriptionError::Invalid(label))?;
    if items.iter().any(|item| !item.is_object()) {
        return Err(SubscriptionError::Invalid(label));
    }
    Ok(items.as_slice())
}

fn require_string_field<'a>(
    map: &'a serde_json::Map<String, Value>,
    key: &str,
    label: &'static str,
) -> Result<&'a str, SubscriptionError> {
    map.get(key)
        .and_then(Value::as_str)
        .ok_or(SubscriptionError::Invalid(label))
}

fn validate_refresh_feed_shape(
    feed: &serde_json::Map<String, Value>,
) -> Result<(), SubscriptionError> {
    for node in require_array_of_objects(feed, "previousNodes", "previousNodes")? {
        let obj = require_object(node, "previousNodes")?;
        require_optional_object_field(obj, "groupOverrides", "groupOverrides")?;
    }
    let _ = require_array_of_objects(feed, "mergedNodes", "mergedNodes")?;
    let merge_selection = require_object_field(feed, "mergeSelection", "mergeSelection")?;
    let _ = require_string_field(merge_selection, "action", "mergeSelection.action")?;
    for candidate in require_array_of_objects(merge_selection, "candidates", "candidates")? {
        let obj = require_object(candidate, "candidates")?;
        let valid_id = obj.len() == 1
            && obj
                .get("id")
                .and_then(Value::as_str)
                .is_some_and(|id| !id.is_empty());
        let valid_pos = obj.len() == 1 && obj.get("position").and_then(Value::as_u64).is_some();
        if !valid_id && !valid_pos {
            return Err(SubscriptionError::Invalid("candidates"));
        }
    }
    let _ = require_object_field(feed, "recovery", "recovery")?;
    let _ = require_object_field(feed, "skipped", "skipped")?;
    let _ = require_object_field(feed, "previousFormatLinks", "previousFormatLinks")?;
    let _ = require_object_field(feed, "feedFormatLinks", "feedFormatLinks")?;
    Ok(())
}

/// Pure catalog mutation planner around `subscriptionMerge`: refresh planning & outcome guards,
/// all-or-none hide/delete, unhide, and catalog reconciliation.
pub fn catalog_mutation(payload: Value) -> Result<Value, SubscriptionError> {
    let mut map = match payload {
        Value::Object(map) => map,
        _ => return Err(SubscriptionError::Invalid("payload")),
    };
    let op = match map.remove("op") {
        Some(Value::String(op)) => op,
        _ => return Err(SubscriptionError::Invalid("op")),
    };
    match op.as_str() {
        "refreshPlan" => {
            let _ = require_string_field(&map, "outcome", "outcome")?;
            if let Some(feed_val) = map.get("feed")
                && !feed_val.is_null()
            {
                let feed_obj = require_object(feed_val, "feed")?;
                validate_refresh_feed_shape(feed_obj)?;
            }
            let request: RefreshPlanRequest = serde_json::from_value(Value::Object(map))
                .map_err(|_| SubscriptionError::Invalid("refreshPlan"))?;
            refresh_plan(request)
        }
        "deleteNodes" => {
            let _ = require_array_of_objects(&map, "subscriptions", "subscriptions")?;
            let _ = require_object_field(&map, "perAppTargets", "perAppTargets")?;
            let _ = require_object_field(&map, "automation", "automation")?;
            let request: DeleteNodesRequest = serde_json::from_value(Value::Object(map))
                .map_err(|_| SubscriptionError::Invalid("deleteNodes"))?;
            delete_nodes(request)
        }
        "showNode" => {
            let _ = require_array_of_objects(&map, "subscriptions", "subscriptions")?;
            let request: ShowNodeRequest = serde_json::from_value(Value::Object(map))
                .map_err(|_| SubscriptionError::Invalid("showNode"))?;
            show_node(request)
        }
        "reconcileCatalog" => {
            let _ = require_array_of_objects(&map, "subscriptions", "subscriptions")?;
            let _ = require_object_field(&map, "assignments", "assignments")?;
            let _ = require_object_field(&map, "perAppTargets", "perAppTargets")?;
            let _ = require_object_field(&map, "automation", "automation")?;
            let request: ReconcileCatalogRequest = serde_json::from_value(Value::Object(map))
                .map_err(|_| SubscriptionError::Invalid("reconcileCatalog"))?;
            reconcile_catalog(request)
        }
        _ => Err(SubscriptionError::Invalid("op")),
    }
}

fn format_links_filtered(links: &BTreeMap<String, String>) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    for key in FORMAT_LINK_KEYS {
        if let Some(value) = links.get(key)
            && !value.is_empty()
        {
            out.insert(key.to_owned(), value.clone());
        }
    }
    out
}

fn summarized_skipped(skipped: &StrictSkipped) -> (Option<u64>, Option<String>) {
    if skipped.count == 0 {
        return (None, None);
    }
    let mut kinds = Vec::new();
    for kind in &skipped.kinds {
        if !kind.is_empty() && !kinds.contains(kind) && kinds.len() < MAX_SKIPPED_KINDS {
            kinds.push(kind.clone());
        }
    }
    (Some(skipped.count), Some(kinds.join(", ")))
}

fn refresh_plan(request: RefreshPlanRequest) -> Result<Value, SubscriptionError> {
    if let Some(feed) = request.feed.as_ref() {
        validate_refresh_feed_semantics(feed)?;
    } else if request.outcome == RefreshOutcome::Feed {
        return Err(SubscriptionError::Invalid("feed"));
    }

    if request.outcome == RefreshOutcome::Cancelled {
        return Ok(json!({
            "schemaVersion": CATALOG_MUTATION_SCHEMA_VERSION,
            "action": "discardCancelled",
            "apply": false,
        }));
    }
    if request.outcome == RefreshOutcome::StaleRevision
        || request.expected_revision != request.current_revision
    {
        return Ok(json!({
            "schemaVersion": CATALOG_MUTATION_SCHEMA_VERSION,
            "action": "discardStale",
            "apply": false,
        }));
    }
    match request.outcome {
        RefreshOutcome::ApprovalRequired => {
            return Ok(json!({
                "schemaVersion": CATALOG_MUTATION_SCHEMA_VERSION,
                "action": "awaitApproval",
                "apply": false,
            }));
        }
        RefreshOutcome::AllRefused => {
            return Ok(json!({
                "schemaVersion": CATALOG_MUTATION_SCHEMA_VERSION,
                "action": "rejectAllRefused",
                "apply": false,
                "error": "unsupported_profile",
            }));
        }
        RefreshOutcome::EmptyFeed => {
            return Ok(json!({
                "schemaVersion": CATALOG_MUTATION_SCHEMA_VERSION,
                "action": "rejectEmpty",
                "apply": false,
                "error": "unsupported_profile",
            }));
        }
        RefreshOutcome::Feed => {}
        RefreshOutcome::Cancelled | RefreshOutcome::StaleRevision => unreachable!(),
    }

    let feed = request.feed.expect("validated above for Feed");
    if feed.merged_nodes.is_empty() && feed.notices.is_empty() {
        let action = if feed.imported_count > 0 {
            "rejectAllRefused"
        } else {
            "rejectEmpty"
        };
        return Ok(json!({
            "schemaVersion": CATALOG_MUTATION_SCHEMA_VERSION,
            "action": action,
            "apply": false,
            "error": "unsupported_profile",
        }));
    }

    let previous_by_id: HashMap<&str, &RefreshPreviousNode> = feed
        .previous_nodes
        .iter()
        .map(|node| (node.id.as_str(), node))
        .collect();
    let mut ordered_merged = feed.merged_nodes.clone();
    ordered_merged.sort_by_key(|node| node.position);

    let mut next_new = feed.new_node_ids.iter();
    let mut node_plans = Vec::with_capacity(ordered_merged.len());
    let mut id_by_position = Vec::with_capacity(ordered_merged.len());
    for merged in &ordered_merged {
        let previous = merged
            .previous_id
            .as_deref()
            .and_then(|id| previous_by_id.get(id).copied());
        let id = match previous {
            Some(prev) => prev.id.clone(),
            None => next_new
                .next()
                .ok_or(SubscriptionError::Invalid("newNodeIds"))?
                .clone(),
        };
        id_by_position.push(id.clone());
        let keep_revision =
            previous.is_some_and(|prev| merged.unchanged && prev.format == merged.format);
        let provider_name = if !merged.name.is_empty() {
            merged.name.clone()
        } else {
            previous
                .and_then(|prev| prev.provider_name.clone())
                .unwrap_or_default()
        };
        node_plans.push(RefreshNodePlan {
            position: merged.position,
            id,
            previous_id: merged.previous_id.clone(),
            feed_index: merged.position,
            hidden: merged.hidden,
            keep_revision,
            favorite: previous.is_some_and(|prev| prev.favorite),
            group_overrides: previous.and_then(|prev| prev.group_overrides.clone()),
            ip_preference: previous.and_then(|prev| prev.ip_preference.clone()),
            manual_name: previous.and_then(|prev| prev.manual_name.clone()),
            provider_name,
            last_success_at: previous.and_then(|prev| prev.last_success_at),
            last_success_revision: previous.and_then(|prev| prev.last_success_revision.clone()),
            last_success_session: previous.and_then(|prev| prev.last_success_session.clone()),
        });
    }

    let (selected_action, selected_node_id, replacement_candidates) =
        resolve_refresh_selection(&feed, &ordered_merged, &node_plans, &id_by_position)?;
    let ended_selection = selected_action == SelectionAction::Replace && selected_node_id.is_none();

    let hide_url = feed.provider_hide_url || feed.previous_hide_url;
    let (skipped_servers, skipped_kinds) = summarized_skipped(&feed.skipped);
    let format_links = if feed
        .migrated_url
        .as_deref()
        .is_some_and(|url| !url.is_empty())
    {
        BTreeMap::new()
    } else {
        let from_feed = format_links_filtered(&feed.feed_format_links);
        if from_feed.is_empty() {
            format_links_filtered(&feed.previous_format_links)
        } else {
            from_feed
        }
    };

    Ok(json!({
        "schemaVersion": CATALOG_MUTATION_SCHEMA_VERSION,
        "action": "apply",
        "apply": true,
        "nodePlans": node_plans,
        "selectedAction": selected_action,
        "selectedNodeId": selected_node_id,
        "replacementCandidates": replacement_candidates,
        "endedSelection": ended_selection,
        "hideURL": hide_url,
        "skippedServers": skipped_servers,
        "skippedKinds": skipped_kinds,
        "formatLinks": format_links,
    }))
}

fn validate_refresh_feed_semantics(feed: &RefreshFeedInput) -> Result<(), SubscriptionError> {
    if feed.previous_nodes.len() > MAX_NODES || feed.merged_nodes.len() > MAX_NODES {
        return Err(SubscriptionError::Invalid("too many servers"));
    }
    let mut prev_ids = HashSet::with_capacity(feed.previous_nodes.len());
    for node in &feed.previous_nodes {
        if node.id.is_empty() || !prev_ids.insert(node.id.as_str()) {
            return Err(SubscriptionError::Invalid("previousNodes"));
        }
        if !matches!(
            node.format.as_str(),
            "" | "xrayOutbound" | "xrayProfile" | "telegram"
        ) {
            return Err(SubscriptionError::Invalid("previousNodes.format"));
        }
        if node.last_success_at.is_some_and(|at| !at.is_finite()) {
            return Err(SubscriptionError::Invalid("lastSuccessAt"));
        }
    }
    let mut seen_positions = vec![false; feed.merged_nodes.len()];
    let mut claimed_previous = HashSet::new();
    let mut needed_new_ids = 0usize;
    for node in &feed.merged_nodes {
        if node.position >= feed.merged_nodes.len() || seen_positions[node.position] {
            return Err(SubscriptionError::Invalid("mergedNodes.position"));
        }
        seen_positions[node.position] = true;
        if !matches!(node.format.as_str(), "xrayProfile" | "telegram") {
            return Err(SubscriptionError::Invalid("mergedNodes.format"));
        }
        match node.previous_id.as_deref() {
            Some(prev_id) => {
                if !prev_ids.contains(prev_id) || !claimed_previous.insert(prev_id) {
                    return Err(SubscriptionError::Invalid("mergedNodes.previousId"));
                }
            }
            None => needed_new_ids += 1,
        }
    }
    if feed.new_node_ids.len() < needed_new_ids {
        return Err(SubscriptionError::Invalid("newNodeIds"));
    }
    let mut seen_new_ids = HashSet::with_capacity(feed.new_node_ids.len());
    for id in &feed.new_node_ids {
        if id.is_empty()
            || !seen_new_ids.insert(id.as_str())
            || claimed_previous.contains(id.as_str())
        {
            return Err(SubscriptionError::Invalid("newNodeIds"));
        }
    }
    for candidate in &feed.merge_selection.candidates {
        match candidate {
            RefreshMergeCandidate::Elsewhere { id } if id.is_empty() => {
                return Err(SubscriptionError::Invalid("candidates"));
            }
            RefreshMergeCandidate::Here { position } if *position >= feed.merged_nodes.len() => {
                return Err(SubscriptionError::Invalid("candidates"));
            }
            _ => {}
        }
    }
    Ok(())
}

fn resolve_refresh_selection(
    feed: &RefreshFeedInput,
    ordered_merged: &[RefreshMergedNode],
    node_plans: &[RefreshNodePlan],
    id_by_position: &[String],
) -> Result<(SelectionAction, Option<String>, Vec<String>), SubscriptionError> {
    let previous_shown: HashSet<&str> = feed
        .previous_nodes
        .iter()
        .filter(|node| !node.hidden)
        .map(|node| node.id.as_str())
        .collect();
    let shown_here: HashSet<&str> = node_plans
        .iter()
        .filter(|plan| !plan.hidden)
        .map(|plan| plan.id.as_str())
        .collect();

    let selection_changed = feed.selection_at_merge != feed.current_selected;
    let removed_but_not_replacing = feed
        .current_selected
        .as_deref()
        .is_some_and(|sel| previous_shown.contains(sel) && !shown_here.contains(sel))
        && feed.merge_selection.action != SelectionAction::Replace;

    if !selection_changed && !removed_but_not_replacing {
        let mut mapped = Vec::new();
        let mut seen = HashSet::new();
        for candidate in &feed.merge_selection.candidates {
            let id = match candidate {
                RefreshMergeCandidate::Elsewhere { id } => id.clone(),
                RefreshMergeCandidate::Here { position } => id_by_position
                    .get(*position)
                    .ok_or(SubscriptionError::Invalid("candidates"))?
                    .clone(),
            };
            if seen.insert(id.clone()) {
                mapped.push(id);
            }
        }
        return Ok(match feed.merge_selection.action {
            SelectionAction::Keep => (
                SelectionAction::Keep,
                feed.current_selected.clone(),
                Vec::new(),
            ),
            SelectionAction::Select => (SelectionAction::Select, mapped.first().cloned(), mapped),
            SelectionAction::Replace => (SelectionAction::Replace, mapped.first().cloned(), mapped),
            SelectionAction::Anchor => (SelectionAction::Anchor, mapped.first().cloned(), mapped),
        });
    }

    let usable_here: Vec<&str> = node_plans
        .iter()
        .zip(ordered_merged)
        .filter(|(plan, merged)| !plan.hidden && merged.format == "xrayProfile")
        .map(|(plan, _)| plan.id.as_str())
        .collect();

    let Some(current) = feed.current_selected.as_deref() else {
        if feed.explicit_import
            && let Some(&first) = usable_here.first()
        {
            return Ok((
                SelectionAction::Select,
                Some(first.to_owned()),
                vec![first.to_owned()],
            ));
        }
        return Ok((SelectionAction::Keep, None, Vec::new()));
    };

    if !previous_shown.contains(current) || shown_here.contains(current) {
        return Ok((SelectionAction::Keep, Some(current.to_owned()), Vec::new()));
    }

    let here_set: HashSet<&str> = usable_here.iter().copied().collect();
    let elsewhere_set: HashSet<&str> = feed
        .recovery
        .eligible_elsewhere
        .iter()
        .map(String::as_str)
        .collect();
    let mut candidates = Vec::new();
    let mut seen = HashSet::new();
    if feed.recovery.enabled {
        for id in &feed.recovery.node_ids {
            if (here_set.contains(id.as_str()) || elsewhere_set.contains(id.as_str()))
                && seen.insert(id.as_str())
            {
                candidates.push(id.clone());
            }
        }
    }
    for &id in &usable_here {
        if seen.insert(id) {
            candidates.push(id.to_owned());
        }
    }
    Ok((
        SelectionAction::Replace,
        candidates.first().cloned(),
        candidates,
    ))
}

fn reconcile_automation_for_known(
    automation: &MutationAutomation,
    known: &HashSet<&str>,
) -> MutationAutomation {
    let node_ids: Vec<String> = automation
        .node_ids
        .iter()
        .filter(|id| known.contains(id.as_str()))
        .cloned()
        .collect();
    let kept_set: HashSet<&str> = node_ids.iter().map(String::as_str).collect();
    let russian_entry_node_ids: Vec<String> = automation
        .russian_entry_node_ids
        .iter()
        .filter(|id| kept_set.contains(id.as_str()))
        .cloned()
        .collect();
    MutationAutomation {
        enabled: automation.enabled && !node_ids.is_empty(),
        node_ids,
        russian_entry_node_ids,
    }
}

fn delete_nodes(request: DeleteNodesRequest) -> Result<Value, SubscriptionError> {
    let mut sub_ids = HashSet::with_capacity(request.subscriptions.len());
    let mut shown_owner: HashMap<&str, usize> = HashMap::new();
    for (idx, sub) in request.subscriptions.iter().enumerate() {
        if sub.id.is_empty() || !sub_ids.insert(sub.id.as_str()) {
            return Err(SubscriptionError::Invalid("subscriptions"));
        }
        for node_id in &sub.node_ids {
            if node_id.is_empty() || shown_owner.insert(node_id.as_str(), idx).is_some() {
                return Err(SubscriptionError::Invalid("nodeIds"));
            }
        }
        if sub.hidden_node_ids.iter().any(String::is_empty) {
            return Err(SubscriptionError::Invalid("hiddenNodeIds"));
        }
    }

    if request.target_ids.is_empty() {
        return Ok(json!({
            "schemaVersion": CATALOG_MUTATION_SCHEMA_VERSION,
            "ok": false,
            "error": "emptyTargets",
        }));
    }

    let mut deduped = Vec::with_capacity(request.target_ids.len());
    let mut target_set = HashSet::with_capacity(request.target_ids.len());
    for target in &request.target_ids {
        if target_set.insert(target.as_str()) {
            deduped.push(target.clone());
        }
    }

    if request
        .selected_node_id
        .as_deref()
        .is_some_and(|sel| target_set.contains(sel))
    {
        return Ok(json!({
            "schemaVersion": CATALOG_MUTATION_SCHEMA_VERSION,
            "ok": false,
            "error": "cannotDeleteSelected",
        }));
    }

    let mut targets_by_sub: BTreeMap<usize, Vec<String>> = BTreeMap::new();
    for target in &deduped {
        let Some(&sub_idx) = shown_owner.get(target.as_str()) else {
            return Ok(json!({
                "schemaVersion": CATALOG_MUTATION_SCHEMA_VERSION,
                "ok": false,
                "error": "notFound",
            }));
        };
        targets_by_sub
            .entry(sub_idx)
            .or_default()
            .push(target.clone());
    }

    for (&sub_idx, targets) in &targets_by_sub {
        if request.subscriptions[sub_idx].node_ids.len() <= targets.len() {
            return Ok(json!({
                "schemaVersion": CATALOG_MUTATION_SCHEMA_VERSION,
                "ok": false,
                "error": "cannotDeleteLastNode",
            }));
        }
    }

    let mut subscription_plans = Vec::with_capacity(targets_by_sub.len());
    for (sub_idx, targets) in targets_by_sub {
        let sub = &request.subscriptions[sub_idx];
        let sub_target_set: HashSet<&str> = targets.iter().map(String::as_str).collect();
        let remaining_nodes: Vec<String> = sub
            .node_ids
            .iter()
            .filter(|id| !sub_target_set.contains(id.as_str()))
            .cloned()
            .collect();
        let (hide_ids, remove_ids, hidden_node_ids) = if sub.is_local {
            (Vec::new(), targets, sub.hidden_node_ids.clone())
        } else {
            let mut hidden = sub.hidden_node_ids.clone();
            let mut hidden_set: HashSet<String> = hidden.iter().cloned().collect();
            for id in &targets {
                if hidden_set.insert(id.clone()) {
                    hidden.push(id.clone());
                }
            }
            (targets, Vec::new(), hidden)
        };
        subscription_plans.push(DeleteSubscriptionPlan {
            id: sub.id.clone(),
            hide_ids,
            remove_ids,
            node_ids: remaining_nodes,
            hidden_node_ids,
        });
    }

    let remapped_per_app_targets: BTreeMap<String, String> = request
        .per_app_targets
        .iter()
        .map(|(app, target)| {
            let rewritten = target
                .strip_prefix("node:")
                .filter(|id| target_set.contains(*id))
                .map_or_else(|| target.clone(), |_| "routing".to_owned());
            (app.clone(), rewritten)
        })
        .collect();

    let known_after: HashSet<&str> = request
        .subscriptions
        .iter()
        .flat_map(|sub| sub.node_ids.iter().map(String::as_str))
        .filter(|id| !target_set.contains(*id))
        .collect();
    let selected_after = request
        .selected_node_id
        .filter(|sel| known_after.contains(sel.as_str()));
    let automation = reconcile_automation_for_known(&request.automation, &known_after);

    Ok(json!({
        "schemaVersion": CATALOG_MUTATION_SCHEMA_VERSION,
        "ok": true,
        "selectedNodeId": selected_after,
        "subscriptions": subscription_plans,
        "remappedPerAppTargets": remapped_per_app_targets,
        "automation": automation,
    }))
}

fn show_node(request: ShowNodeRequest) -> Result<Value, SubscriptionError> {
    let mut sub_ids = HashSet::with_capacity(request.subscriptions.len());
    for sub in &request.subscriptions {
        if sub.id.is_empty() || !sub_ids.insert(sub.id.as_str()) {
            return Err(SubscriptionError::Invalid("subscriptions"));
        }
    }

    if request.node_id.is_empty() {
        return Ok(json!({
            "schemaVersion": CATALOG_MUTATION_SCHEMA_VERSION,
            "ok": false,
            "error": "notFound",
        }));
    }

    for sub in &request.subscriptions {
        if !sub.hidden_node_ids.iter().any(|id| id == &request.node_id) {
            continue;
        }
        let mut node_ids = sub.node_ids.clone();
        if !node_ids.iter().any(|id| id == &request.node_id) {
            node_ids.push(request.node_id.clone());
        }
        let hidden_node_ids: Vec<String> = sub
            .hidden_node_ids
            .iter()
            .filter(|id| *id != &request.node_id)
            .cloned()
            .collect();
        return Ok(json!({
            "schemaVersion": CATALOG_MUTATION_SCHEMA_VERSION,
            "ok": true,
            "subscriptionId": sub.id,
            "nodeIds": node_ids,
            "hiddenNodeIds": hidden_node_ids,
        }));
    }

    Ok(json!({
        "schemaVersion": CATALOG_MUTATION_SCHEMA_VERSION,
        "ok": false,
        "error": "notFound",
    }))
}

fn reconcile_catalog(request: ReconcileCatalogRequest) -> Result<Value, SubscriptionError> {
    let mut sub_ids = HashSet::with_capacity(request.subscriptions.len());
    let mut known_node_ids = Vec::new();
    let mut known_set = HashSet::new();
    let mut removed_node_set = HashSet::new();
    for sub in &request.subscriptions {
        if sub.id.is_empty() || !sub_ids.insert(sub.id.as_str()) {
            return Err(SubscriptionError::Invalid("subscriptions"));
        }
        if request.removed_source_id.as_deref() == Some(sub.id.as_str()) {
            for node_id in &sub.node_ids {
                if node_id.is_empty() {
                    return Err(SubscriptionError::Invalid("nodeIds"));
                }
                removed_node_set.insert(node_id.as_str());
            }
            continue;
        }
        for node_id in &sub.node_ids {
            if node_id.is_empty() {
                return Err(SubscriptionError::Invalid("nodeIds"));
            }
            if known_set.insert(node_id.as_str()) {
                known_node_ids.push(node_id.clone());
            }
        }
    }

    let selected_node_id = request
        .selected_node_id
        .filter(|sel| known_set.contains(sel.as_str()));
    let automation = reconcile_automation_for_known(&request.automation, &known_set);
    // When deleting a specific subscription, remap only targets pointing to servers owned by
    // that deleted subscription so pre-existing missing targets (e.g. from an earlier refresh)
    // remain intact for Connect's explicit missing-server error. When removedSourceId is absent,
    // general dangling-target cleanup rewrites any unknown server target to "routing".
    let per_app_targets: BTreeMap<String, String> = request
        .per_app_targets
        .iter()
        .map(|(app, target)| {
            let should_rewrite = target.strip_prefix("node:").is_some_and(|id| {
                if request.removed_source_id.is_some() {
                    removed_node_set.contains(id) && !known_set.contains(id)
                } else {
                    !known_set.contains(id)
                }
            });
            let rewritten = if should_rewrite {
                "routing".to_owned()
            } else {
                target.clone()
            };
            (app.clone(), rewritten)
        })
        .collect();
    let assignments: BTreeMap<String, String> = request
        .assignments
        .iter()
        .filter(|(source_id, _)| request.removed_source_id.as_deref() != Some(source_id.as_str()))
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect();

    Ok(json!({
        "schemaVersion": CATALOG_MUTATION_SCHEMA_VERSION,
        "knownNodeIds": known_node_ids,
        "selectedNodeId": selected_node_id,
        "automation": automation,
        "perAppTargets": per_app_targets,
        "assignments": assignments,
    }))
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
