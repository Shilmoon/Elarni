//! Shared connection-recovery decisions, editor plan derivation, and lifecycle
//! retry budgeting / stall classification / invalidation transitions.
//!
//! Exposed through two v1 FFI operations:
//! 1. `"recoveryDecision"` with seven sub-operations (`op`):
//!    - `"round"`: bounded candidate round rotation with cooldown/invalid filtering
//!      and deadline resume.
//!    - `"observe"`: whitelist-mode state transitions from foreign/Russian outcomes.
//!    - `"recoveryOrder"`: stable 0..3 rank ordering (Russian entry in whitelist
//!      mode, then TCP 443 after non-TCP-443 failure, else user order).
//!    - `"recoveryCandidates"`: bounded outage candidates (<= 10) for non-fixed
//!      policies.
//!    - `"choose"`: server choice with tie-breaking favoring current, 60 s switch
//!      cooldown, and `max(20, old * 0.2)` improvement threshold.
//!    - `"tcp443"`: detects TCP/443 TLS-like Xray profiles or bare outbounds.
//!    - `"planEditor"`: unifies editor backup/target/policy derivation across
//!      Desktop, Android, and Apple while preserving each host's readable target IDs.
//! 2. `"recoveryLifecycle"` with four sub-operations (`op`):
//!    - `"scheduleRetry"`: backoff/jitter retry scheduling (`continueSelected` vs
//!      `stopAtExhaustion`).
//!    - `"beginRetry"`: retry execution & backup budget enforcement.
//!    - `"classifyHealth"`: healthy reset and stall/endpoint failure threshold.
//!    - `"transition"`: invalidation and at-most-one-switch rules across manual stop/connect,
//!      network/offline/online, sleep/wake, core switch, episode expiry, and stale completions.

use std::collections::{BTreeMap, BTreeSet, HashSet};

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use url::Url;

const MAX_ROUND_CANDIDATES: usize = 10;
const SWITCH_COOLDOWN_SECONDS: f64 = 60.0;
const MIN_IMPROVEMENT_MS: f64 = 20.0;
const MIN_IMPROVEMENT_RATIO: f64 = 0.2;
const DEFAULT_PRIMARY_URL: &str = "https://www.gstatic.com/generate_204";
const DEFAULT_SECONDARY_URL: &str = "https://cp.cloudflare.com/generate_204";
const DEFAULT_SECONDARY_HOST: &str = "cp.cloudflare.com";
const DEFAULT_PRIMARY_HOST: &str = "www.gstatic.com";

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum RecoveryPolicy {
    Fixed,
    OrderedFallback,
    LowestLatency,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum ChooseReason {
    Fixed,
    OrderedKeepHealthy,
    OrderedFallback,
    LowestLatencyKeepCooldown,
    LowestLatencyKeepThreshold,
    LowestLatencyKeepMissingBaseline,
    LowestLatencySwitch,
    None,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct EditorTarget {
    pub id: String,
    pub url: String,
    pub expected_status: i64,
    pub expected_body: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RoundRequest {
    #[allow(dead_code)]
    op: String,
    nodes: Vec<String>,
    #[serde(default)]
    current: Option<String>,
    now: f64,
    cooldown: BTreeMap<String, f64>,
    #[serde(default)]
    invalid: Vec<String>,
    rotation: usize,
    #[serde(default)]
    resume_at: Option<String>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct RoundResponse {
    schema_version: u32,
    selected: Vec<String>,
    next_rotation: usize,
    next_resume_at: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ObserveRequest {
    #[allow(dead_code)]
    op: String,
    node_id: String,
    passed: bool,
    russian_entry: bool,
    whitelist: bool,
    foreign_failures: Vec<String>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ObserveResponse {
    schema_version: u32,
    whitelist: bool,
    foreign_failures: Vec<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RecoveryOrderRequest {
    #[allow(dead_code)]
    op: String,
    order: Vec<String>,
    current: String,
    whitelist: bool,
    tcp443: Vec<String>,
    russian_entry: Vec<String>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct RecoveryOrderResponse {
    schema_version: u32,
    ordered: Vec<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RecoveryCandidatesRequest {
    #[allow(dead_code)]
    op: String,
    policy: RecoveryPolicy,
    order: Vec<String>,
    current: String,
    now: f64,
    cooldown: BTreeMap<String, f64>,
    #[serde(default)]
    invalid: Vec<String>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct RecoveryCandidatesResponse {
    schema_version: u32,
    candidates: Vec<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ChooseRequest {
    #[allow(dead_code)]
    op: String,
    policy: RecoveryPolicy,
    order: Vec<String>,
    #[serde(default)]
    current: Option<String>,
    scores: BTreeMap<String, f64>,
    healthy: bool,
    now: f64,
    #[serde(default)]
    last_switch: Option<f64>,
    #[serde(default)]
    require_healthy_current_score: bool,
    #[serde(default)]
    exclude_unhealthy_current: bool,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ChooseResponse {
    schema_version: u32,
    chosen: Option<String>,
    reason: ChooseReason,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Tcp443Request {
    #[allow(dead_code)]
    op: String,
    config: Value,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct SavedPlan {
    #[allow(dead_code)]
    enabled: bool,
    policy: RecoveryPolicy,
    node_ids: Vec<String>,
    targets: Vec<EditorTarget>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct PlanEditorRequest {
    #[allow(dead_code)]
    op: String,
    default_primary_id: String,
    default_secondary_id: String,
    saved: SavedPlan,
    enabled: bool,
    plan_edited: bool,
    fastest: bool,
    own_address: bool,
    draft_nodes: Vec<String>,
    #[serde(default)]
    selected_id: Option<String>,
    available_ids: Vec<String>,
    #[serde(default)]
    typed_target: Option<EditorTarget>,
    #[serde(default)]
    saved_targets: Vec<EditorTarget>,
    #[serde(default)]
    preserve_target_ids: bool,
    #[serde(default)]
    fallback_primary_id: Option<String>,
    #[serde(default)]
    keep_unavailable_saved_nodes: bool,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct PlanEditorResponse {
    schema_version: u32,
    targets_are_automatic: bool,
    backups: Vec<String>,
    node_ids: Vec<String>,
    policy: RecoveryPolicy,
    targets: Vec<EditorTarget>,
    second_host: Option<String>,
    second_automatic: bool,
}

fn require_object<'a>(
    obj: &'a serde_json::Map<String, Value>,
    key: &str,
) -> Result<&'a serde_json::Map<String, Value>, String> {
    obj.get(key)
        .and_then(Value::as_object)
        .ok_or_else(|| format!("{key} must be an object"))
}

fn require_string<'a>(
    obj: &'a serde_json::Map<String, Value>,
    key: &str,
) -> Result<&'a str, String> {
    obj.get(key)
        .and_then(Value::as_str)
        .ok_or_else(|| format!("{key} must be a string"))
}

fn check_finite(name: &str, value: f64) -> Result<(), String> {
    if value.is_finite() {
        Ok(())
    } else {
        Err(format!("{name} must be finite"))
    }
}

fn check_finite_map(name: &str, map: &BTreeMap<String, f64>) -> Result<(), String> {
    for (key, value) in map {
        if !value.is_finite() {
            return Err(format!("{name}.{key} must be finite"));
        }
    }
    Ok(())
}

/// Dispatch one `"recoveryDecision"` FFI payload with strict shape validation.
pub fn handle_request(payload: Value) -> Result<Value, String> {
    let Some(obj) = payload.as_object() else {
        return Err("recoveryDecision payload must be an object".to_owned());
    };
    let op = require_string(obj, "op")?;
    match op {
        "round" => {
            require_object(obj, "cooldown")?;
            let req: RoundRequest = serde_json::from_value(payload)
                .map_err(|e| format!("invalid round payload: {e}"))?;
            check_finite("now", req.now)?;
            check_finite_map("cooldown", &req.cooldown)?;
            serde_json::to_value(round(req)).map_err(|e| e.to_string())
        }
        "observe" => {
            let req: ObserveRequest = serde_json::from_value(payload)
                .map_err(|e| format!("invalid observe payload: {e}"))?;
            serde_json::to_value(observe(req)).map_err(|e| e.to_string())
        }
        "recoveryOrder" => {
            let req: RecoveryOrderRequest = serde_json::from_value(payload)
                .map_err(|e| format!("invalid recoveryOrder payload: {e}"))?;
            serde_json::to_value(recovery_order(req)).map_err(|e| e.to_string())
        }
        "recoveryCandidates" => {
            require_string(obj, "policy")?;
            require_object(obj, "cooldown")?;
            let req: RecoveryCandidatesRequest = serde_json::from_value(payload)
                .map_err(|e| format!("invalid recoveryCandidates payload: {e}"))?;
            check_finite("now", req.now)?;
            check_finite_map("cooldown", &req.cooldown)?;
            serde_json::to_value(recovery_candidates(req)).map_err(|e| e.to_string())
        }
        "choose" => {
            require_string(obj, "policy")?;
            require_object(obj, "scores")?;
            let req: ChooseRequest = serde_json::from_value(payload)
                .map_err(|e| format!("invalid choose payload: {e}"))?;
            check_finite("now", req.now)?;
            if let Some(last_switch) = req.last_switch {
                check_finite("lastSwitch", last_switch)?;
            }
            check_finite_map("scores", &req.scores)?;
            serde_json::to_value(choose(req)).map_err(|e| e.to_string())
        }
        "tcp443" => {
            require_object(obj, "config")?;
            let req: Tcp443Request = serde_json::from_value(payload)
                .map_err(|e| format!("invalid tcp443 payload: {e}"))?;
            Ok(json!({
                "schemaVersion": 1,
                "tcp443": is_tcp443(&req.config),
            }))
        }
        "planEditor" => {
            let saved = require_object(obj, "saved")?;
            require_string(saved, "policy")?;
            if let Some(typed) = obj.get("typedTarget")
                && !typed.is_null()
                && !typed.is_object()
            {
                return Err("typedTarget must be an object or null".to_owned());
            }
            let req: PlanEditorRequest = serde_json::from_value(payload)
                .map_err(|e| format!("invalid planEditor payload: {e}"))?;
            serde_json::to_value(plan_editor(req)).map_err(|e| e.to_string())
        }
        other => Err(format!("unknown recoveryDecision op: {other}")),
    }
}

fn round(req: RoundRequest) -> RoundResponse {
    let invalid: HashSet<&str> = req.invalid.iter().map(String::as_str).collect();
    let eligible: Vec<&str> = req
        .nodes
        .iter()
        .map(String::as_str)
        .filter(|id| {
            !invalid.contains(id) && req.cooldown.get(*id).copied().unwrap_or(0.0) <= req.now
        })
        .collect();
    let current = req.current.as_deref();
    let rest: Vec<&str> = eligible
        .iter()
        .copied()
        .filter(|id| Some(*id) != current)
        .collect();
    let resume = req
        .resume_at
        .as_deref()
        .and_then(|target| rest.iter().position(|id| *id == target));
    let offset = if rest.is_empty() {
        0
    } else if let Some(index) = resume {
        index
    } else {
        req.rotation % rest.len()
    };
    let mut selected = Vec::with_capacity(MAX_ROUND_CANDIDATES);
    let mut current_included = 0usize;
    if let Some(cur) = current
        && eligible.contains(&cur)
    {
        selected.push(cur.to_owned());
        current_included = 1;
    }
    for &id in rest.iter().skip(offset).chain(rest.iter().take(offset)) {
        if selected.len() == MAX_ROUND_CANDIDATES {
            break;
        }
        selected.push(id.to_owned());
    }
    let next_rotation = if rest.is_empty() {
        req.rotation
    } else {
        (offset + selected.len().saturating_sub(current_included)) % rest.len()
    };
    RoundResponse {
        schema_version: 1,
        selected,
        next_rotation,
        next_resume_at: None,
    }
}

fn observe(req: ObserveRequest) -> ObserveResponse {
    let mut whitelist = req.whitelist;
    let mut failures: BTreeSet<String> = req.foreign_failures.into_iter().collect();
    if !req.russian_entry {
        if req.passed {
            whitelist = false;
            failures.clear();
        } else {
            failures.insert(req.node_id);
        }
    } else if req.passed && failures.len() >= 2 {
        whitelist = true;
    }
    ObserveResponse {
        schema_version: 1,
        whitelist,
        foreign_failures: failures.into_iter().collect(),
    }
}

fn recovery_order(req: RecoveryOrderRequest) -> RecoveryOrderResponse {
    let tcp443: HashSet<&str> = req.tcp443.iter().map(String::as_str).collect();
    let russian_entry: HashSet<&str> = req.russian_entry.iter().map(String::as_str).collect();
    let current_is_tcp443 = tcp443.contains(req.current.as_str());
    let rank = |id: &str| -> u8 {
        (if req.whitelist && !russian_entry.contains(id) {
            2
        } else {
            0
        }) + (if !current_is_tcp443 && !tcp443.contains(id) {
            1
        } else {
            0
        })
    };
    let mut ordered = Vec::with_capacity(req.order.len());
    for bucket in 0u8..4 {
        for id in &req.order {
            if rank(id.as_str()) == bucket {
                ordered.push(id.clone());
            }
        }
    }
    RecoveryOrderResponse {
        schema_version: 1,
        ordered,
    }
}

fn recovery_candidates(req: RecoveryCandidatesRequest) -> RecoveryCandidatesResponse {
    if req.policy == RecoveryPolicy::Fixed {
        return RecoveryCandidatesResponse {
            schema_version: 1,
            candidates: Vec::new(),
        };
    }
    let invalid: HashSet<&str> = req.invalid.iter().map(String::as_str).collect();
    let candidates = req
        .order
        .into_iter()
        .filter(|id| {
            id != &req.current
                && !invalid.contains(id.as_str())
                && req.cooldown.get(id).copied().unwrap_or(0.0) <= req.now
        })
        .take(MAX_ROUND_CANDIDATES)
        .collect();
    RecoveryCandidatesResponse {
        schema_version: 1,
        candidates,
    }
}

fn valid_score(scores: &BTreeMap<String, f64>, id: &str) -> Option<f64> {
    scores
        .get(id)
        .copied()
        .filter(|&s| s.is_finite() && s >= 0.0)
}

fn choose(req: ChooseRequest) -> ChooseResponse {
    let current_ref = req.current.as_deref();
    let eligible: Vec<&str> = req
        .order
        .iter()
        .map(String::as_str)
        .filter(|id| {
            valid_score(&req.scores, id).is_some()
                && (!req.exclude_unhealthy_current || req.healthy || Some(*id) != current_ref)
        })
        .collect();

    match req.policy {
        RecoveryPolicy::Fixed => {
            if let Some(cur) = current_ref
                && eligible.contains(&cur)
            {
                return ChooseResponse {
                    schema_version: 1,
                    chosen: Some(cur.to_owned()),
                    reason: ChooseReason::Fixed,
                };
            }
            ChooseResponse {
                schema_version: 1,
                chosen: None,
                reason: ChooseReason::None,
            }
        }
        RecoveryPolicy::OrderedFallback => {
            if req.healthy
                && let Some(cur) = current_ref
                && (!req.require_healthy_current_score || eligible.contains(&cur))
            {
                return ChooseResponse {
                    schema_version: 1,
                    chosen: Some(cur.to_owned()),
                    reason: ChooseReason::OrderedKeepHealthy,
                };
            }
            match eligible.first() {
                Some(&first) => ChooseResponse {
                    schema_version: 1,
                    chosen: Some(first.to_owned()),
                    reason: ChooseReason::OrderedFallback,
                },
                None => ChooseResponse {
                    schema_version: 1,
                    chosen: None,
                    reason: ChooseReason::None,
                },
            }
        }
        RecoveryPolicy::LowestLatency => {
            let mut best: Option<(&str, f64)> = None;
            for &id in &eligible {
                let score = req.scores[id];
                let better = match best {
                    None => true,
                    Some((best_id, best_score)) => {
                        if score < best_score {
                            true
                        } else if score == best_score {
                            Some(id) == current_ref && Some(best_id) != current_ref
                        } else {
                            false
                        }
                    }
                };
                if better {
                    best = Some((id, score));
                }
            }
            let Some((best_id, best_score)) = best else {
                return ChooseResponse {
                    schema_version: 1,
                    chosen: None,
                    reason: ChooseReason::None,
                };
            };
            if req.healthy
                && let Some(cur) = current_ref
                && best_id != cur
            {
                let Some(old) = valid_score(&req.scores, cur) else {
                    if req.order.iter().any(|id| id == cur) {
                        return ChooseResponse {
                            schema_version: 1,
                            chosen: Some(cur.to_owned()),
                            reason: ChooseReason::LowestLatencyKeepMissingBaseline,
                        };
                    }
                    return ChooseResponse {
                        schema_version: 1,
                        chosen: Some(best_id.to_owned()),
                        reason: ChooseReason::LowestLatencySwitch,
                    };
                };
                if req
                    .last_switch
                    .is_some_and(|ls| req.now - ls < SWITCH_COOLDOWN_SECONDS)
                {
                    return ChooseResponse {
                        schema_version: 1,
                        chosen: Some(cur.to_owned()),
                        reason: ChooseReason::LowestLatencyKeepCooldown,
                    };
                }
                let improvement = old - best_score;
                if improvement < MIN_IMPROVEMENT_MS || improvement < old * MIN_IMPROVEMENT_RATIO {
                    return ChooseResponse {
                        schema_version: 1,
                        chosen: Some(cur.to_owned()),
                        reason: ChooseReason::LowestLatencyKeepThreshold,
                    };
                }
            }
            ChooseResponse {
                schema_version: 1,
                chosen: Some(best_id.to_owned()),
                reason: ChooseReason::LowestLatencySwitch,
            }
        }
    }
}

/// DPI cuts UDP transports and unusual ports first; TCP 443 looks like HTTPS.
pub fn is_tcp443(config: &Value) -> bool {
    let Some(root) = config.as_object() else {
        return false;
    };
    let outbound = if let Some(outbounds) = root.get("outbounds") {
        let Some(first) = outbounds.as_array().and_then(|arr| arr.first()) else {
            return false;
        };
        let Some(obj) = first.as_object() else {
            return false;
        };
        obj
    } else {
        root
    };
    let Some(protocol) = outbound.get("protocol").and_then(Value::as_str) else {
        return false;
    };
    if protocol.is_empty()
        || matches!(
            protocol,
            "hysteria" | "tuic" | "shadowquic" | "wireguard" | "amneziawg"
        )
    {
        return false;
    }
    let stream = outbound.get("streamSettings").and_then(Value::as_object);
    if let Some(network) = stream
        .and_then(|s| s.get("network"))
        .and_then(Value::as_str)
        && matches!(network, "kcp" | "mkcp" | "quic" | "hysteria")
    {
        return false;
    }
    if let Some(alpn) = stream
        .and_then(|s| s.get("tlsSettings"))
        .and_then(Value::as_object)
        .and_then(|t| t.get("alpn"))
        .and_then(Value::as_array)
        && alpn.len() == 1
        && alpn[0].as_str() == Some("h3")
    {
        return false;
    }
    let Some(settings) = outbound.get("settings").and_then(Value::as_object) else {
        return false;
    };
    let servers = settings
        .get("vnext")
        .filter(|v| !v.is_null())
        .or_else(|| settings.get("servers"));
    let port = match servers {
        Some(Value::Array(list)) => list
            .first()
            .and_then(Value::as_object)
            .and_then(|s| s.get("port")),
        _ => settings.get("port"),
    };
    match port {
        Some(Value::Number(num)) => num.as_u64() == Some(443),
        Some(Value::String(text)) => text == "443",
        _ => false,
    }
}

fn target_host(raw: &str) -> Option<String> {
    let parsed = Url::parse(raw).ok()?;
    let host = parsed.host_str()?.to_ascii_lowercase();
    let trimmed = host.trim_end_matches('.');
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_owned())
    }
}

fn same_probe(a: &EditorTarget, b: &EditorTarget) -> bool {
    a.url == b.url && a.expected_status == b.expected_status && a.expected_body == b.expected_body
}

fn default_primary_target(id: String) -> EditorTarget {
    EditorTarget {
        id,
        url: DEFAULT_PRIMARY_URL.to_owned(),
        expected_status: 204,
        expected_body: String::new(),
    }
}

fn default_secondary_target(id: String) -> EditorTarget {
    EditorTarget {
        id,
        url: DEFAULT_SECONDARY_URL.to_owned(),
        expected_status: 204,
        expected_body: String::new(),
    }
}

fn are_targets_automatic(targets: &[EditorTarget]) -> bool {
    if targets.is_empty() {
        return true;
    }
    if targets.len() > 2 {
        return false;
    }
    let primary = default_primary_target(String::new());
    let secondary = default_secondary_target(String::new());
    same_probe(&targets[0], &primary) && (targets.len() == 1 || same_probe(&targets[1], &secondary))
}

fn valid_target_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 64
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

fn validate_targets(targets: &[EditorTarget]) -> bool {
    if targets.len() > 2 {
        return false;
    }
    let mut seen_ids = HashSet::new();
    let mut seen_hosts = HashSet::new();
    for target in targets {
        if !valid_target_id(&target.id) || !seen_ids.insert(target.id.as_str()) {
            return false;
        }
        if target.url.len() > 4096
            || target.expected_body.len() > 4096
            || !(200..=299).contains(&target.expected_status)
            || target.url.bytes().any(|b| b <= 0x20 || b == 0x7f)
        {
            return false;
        }
        let raw = target.url.as_bytes();
        if !(raw
            .get(..7)
            .is_some_and(|p| p.eq_ignore_ascii_case(b"http://"))
            || raw
                .get(..8)
                .is_some_and(|p| p.eq_ignore_ascii_case(b"https://")))
            || target.url.contains('\\')
        {
            return false;
        }
        let Ok(parsed) = Url::parse(&target.url) else {
            return false;
        };
        if !matches!(parsed.scheme(), "http" | "https")
            || !parsed.username().is_empty()
            || parsed.password().is_some()
            || parsed.fragment().is_some()
            || parsed.port() == Some(0)
        {
            return false;
        }
        let Some(host) = target_host(&target.url) else {
            return false;
        };
        if !seen_hosts.insert(host) {
            return false;
        }
    }
    true
}

fn plan_editor(req: PlanEditorRequest) -> PlanEditorResponse {
    let targets_are_automatic = are_targets_automatic(&req.saved_targets);
    let available: HashSet<&str> = req.available_ids.iter().map(String::as_str).collect();
    let mut seen_backups = HashSet::new();
    if let Some(ref selected) = req.selected_id {
        seen_backups.insert(selected.as_str());
    }
    let backups: Vec<String> = req
        .draft_nodes
        .iter()
        .filter(|id| available.contains(id.as_str()) && seen_backups.insert(id.as_str()))
        .cloned()
        .collect();
    let has_backups = !backups.is_empty();

    let default_primary = default_primary_target(req.default_primary_id.clone());
    let default_secondary = default_secondary_target(req.default_secondary_id.clone());

    let (resolved_targets, second_host, second_automatic) = if !req.own_address {
        let targets = if has_backups {
            vec![default_primary.clone(), default_secondary.clone()]
        } else {
            vec![default_primary.clone()]
        };
        (targets, None, false)
    } else {
        let raw_primary = req
            .typed_target
            .clone()
            .unwrap_or_else(|| default_primary.clone());
        let primary_host = target_host(&raw_primary.url);
        let kept_second = if !targets_are_automatic && req.saved_targets.len() >= 2 {
            let candidate = &req.saved_targets[1];
            target_host(&candidate.url)
                .filter(|host| Some(host.as_str()) != primary_host.as_deref())
                .map(|host| (candidate, host))
        } else {
            None
        };
        let (second, second_host, second_automatic) = if let Some((kept, host)) = kept_second {
            let id = if req.preserve_target_ids {
                kept.id.clone()
            } else {
                req.default_secondary_id.clone()
            };
            (
                Some(EditorTarget {
                    id,
                    url: kept.url.clone(),
                    expected_status: kept.expected_status,
                    expected_body: kept.expected_body.clone(),
                }),
                Some(host),
                false,
            )
        } else if has_backups {
            let uses_gstatic = primary_host.as_deref() == Some(DEFAULT_SECONDARY_HOST);
            let (base, host) = if uses_gstatic {
                (default_primary.clone(), DEFAULT_PRIMARY_HOST)
            } else {
                (default_secondary.clone(), DEFAULT_SECONDARY_HOST)
            };
            let id = if req.preserve_target_ids {
                base.id
            } else {
                req.default_secondary_id.clone()
            };
            (
                Some(EditorTarget {
                    id,
                    url: base.url,
                    expected_status: base.expected_status,
                    expected_body: base.expected_body,
                }),
                Some(host.to_owned()),
                true,
            )
        } else {
            (None, None, false)
        };

        let second_id = second.as_ref().map(|t| t.id.as_str());
        let primary_id = if req.preserve_target_ids {
            if !raw_primary.id.is_empty() && Some(raw_primary.id.as_str()) != second_id {
                raw_primary.id
            } else {
                req.fallback_primary_id
                    .clone()
                    .unwrap_or_else(|| req.default_primary_id.clone())
            }
        } else {
            req.default_primary_id.clone()
        };
        let mut targets = Vec::with_capacity(2);
        targets.push(EditorTarget {
            id: primary_id,
            url: raw_primary.url,
            expected_status: raw_primary.expected_status,
            expected_body: raw_primary.expected_body,
        });
        if let Some(second) = second {
            targets.push(second);
        }
        (targets, second_host, second_automatic)
    };

    let preserve = !req.enabled && !req.plan_edited;
    let (node_ids, policy, targets) = if preserve {
        let node_ids = if req.keep_unavailable_saved_nodes {
            req.saved.node_ids
        } else {
            let mut seen = HashSet::new();
            req.saved
                .node_ids
                .into_iter()
                .filter(|id| available.contains(id.as_str()) && seen.insert(id.clone()))
                .collect()
        };
        (node_ids, req.saved.policy, req.saved.targets)
    } else {
        let mut node_ids = Vec::with_capacity(backups.len() + 1);
        if let Some(selected) = req.selected_id {
            node_ids.push(selected);
        }
        node_ids.extend(backups.iter().cloned());
        let policy = if !has_backups {
            RecoveryPolicy::Fixed
        } else if req.fastest {
            RecoveryPolicy::LowestLatency
        } else {
            RecoveryPolicy::OrderedFallback
        };
        let targets = if !req.enabled
            && ((req.own_address && req.typed_target.is_none())
                || !validate_targets(&resolved_targets))
        {
            req.saved.targets
        } else {
            resolved_targets
        };
        (node_ids, policy, targets)
    };

    PlanEditorResponse {
        schema_version: 1,
        targets_are_automatic,
        backups,
        node_ids,
        policy,
        targets,
        second_host,
        second_automatic,
    }
}

const RETRY_DELAYS_SECONDS: [f64; 6] = [1.0, 2.0, 4.0, 8.0, 16.0, 30.0];
const SELECTED_RETRY_DELAY_SECONDS: f64 = 60.0;
const EPISODE_WINDOW_SECONDS: f64 = 120.0;
const MAX_RETRY_DELAY_WITH_JITTER_SECONDS: f64 = 30.0;
const RETRY_JITTER_RATIO: f64 = 0.2;
const HEALTH_JITTER_RATIO: f64 = 0.1;

const REQUIRED_STATE_KEYS: &[&str] = &[
    "epoch",
    "intent",
    "online",
    "sleeping",
    "attempts",
    "failures",
    "exhausted",
    "exhaustions",
    "interrupted",
    "episodeStarted",
    "retryAt",
    "healthAt",
    "status",
];

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct LifecycleState {
    pub epoch: u64,
    pub intent: bool,
    pub online: bool,
    pub sleeping: bool,
    pub attempts: u32,
    pub failures: u32,
    pub exhausted: bool,
    pub exhaustions: u32,
    pub interrupted: bool,
    pub episode_started: Option<f64>,
    pub retry_at: Option<f64>,
    pub health_at: Option<f64>,
    pub status: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum ExhaustionMode {
    ContinueSelected,
    StopAtExhaustion,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum FailureKind {
    None,
    EndpointFailure,
    OtherFailure,
    Stall,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum LifecycleEvent {
    ManualStop,
    ManualConnect,
    NetworkChange,
    Offline,
    Online,
    Sleep,
    Wake,
    CoreSwitch,
    StaleCompletion,
    ExpireEpisode,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ScheduleRetryRequest {
    #[allow(dead_code)]
    op: String,
    state: LifecycleState,
    now: f64,
    jitter: f64,
    exhaustion_mode: ExhaustionMode,
    apply_jitter: bool,
    allow_offline: bool,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ScheduleRetryResponse {
    schema_version: u32,
    state: LifecycleState,
    scheduled: bool,
    retry_at: Option<f64>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct BeginRetryRequest {
    #[allow(dead_code)]
    op: String,
    state: LifecycleState,
    now: f64,
    exhaustion_mode: ExhaustionMode,
    allow_offline: bool,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct BeginRetryResponse {
    schema_version: u32,
    state: LifecycleState,
    proceed: bool,
    backup_budget_available: bool,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ClassifyHealthRequest {
    #[allow(dead_code)]
    op: String,
    state: LifecycleState,
    failure_kind: FailureKind,
    now: f64,
    health_interval: f64,
    jitter: f64,
    failure_threshold: u32,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ClassifyHealthResponse {
    schema_version: u32,
    state: LifecycleState,
    trigger_recovery: bool,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct TransitionRequest {
    #[allow(dead_code)]
    op: String,
    state: LifecycleState,
    event: LifecycleEvent,
    #[serde(default)]
    completion_epoch: Option<u64>,
    now: f64,
    switch_count_in_event: u32,
    #[serde(default)]
    initial: bool,
    #[serde(default)]
    clear_retry: bool,
    #[serde(default)]
    preserve_pending_retry: bool,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct TransitionResponse {
    schema_version: u32,
    state: LifecycleState,
    accepted: bool,
    allow_switch: bool,
}

fn validate_state_object(obj: &serde_json::Map<String, Value>) -> Result<(), String> {
    let state = require_object(obj, "state")?;
    for key in REQUIRED_STATE_KEYS {
        if !state.contains_key(*key) {
            return Err(format!("state.{key} is required"));
        }
    }
    require_string(state, "status")?;
    Ok(())
}

fn validate_state_floats(state: &LifecycleState) -> Result<(), String> {
    if let Some(value) = state.episode_started {
        check_finite("state.episodeStarted", value)?;
    }
    if let Some(value) = state.retry_at {
        check_finite("state.retryAt", value)?;
    }
    if let Some(value) = state.health_at {
        check_finite("state.healthAt", value)?;
    }
    Ok(())
}

fn clamp_jitter(jitter: f64) -> f64 {
    jitter.clamp(-1.0, 1.0)
}

/// Dispatch one `"recoveryLifecycle"` FFI payload with strict shape validation.
pub fn handle_lifecycle_request(payload: Value) -> Result<Value, String> {
    let Some(obj) = payload.as_object() else {
        return Err("recoveryLifecycle payload must be an object".to_owned());
    };
    let op = require_string(obj, "op")?;
    match op {
        "scheduleRetry" => {
            validate_state_object(obj)?;
            require_string(obj, "exhaustionMode")?;
            let req: ScheduleRetryRequest = serde_json::from_value(payload)
                .map_err(|e| format!("invalid scheduleRetry payload: {e}"))?;
            check_finite("now", req.now)?;
            check_finite("jitter", req.jitter)?;
            validate_state_floats(&req.state)?;
            serde_json::to_value(schedule_retry(req)).map_err(|e| e.to_string())
        }
        "beginRetry" => {
            validate_state_object(obj)?;
            require_string(obj, "exhaustionMode")?;
            let req: BeginRetryRequest = serde_json::from_value(payload)
                .map_err(|e| format!("invalid beginRetry payload: {e}"))?;
            check_finite("now", req.now)?;
            validate_state_floats(&req.state)?;
            serde_json::to_value(begin_retry(req)).map_err(|e| e.to_string())
        }
        "classifyHealth" => {
            validate_state_object(obj)?;
            require_string(obj, "failureKind")?;
            let req: ClassifyHealthRequest = serde_json::from_value(payload)
                .map_err(|e| format!("invalid classifyHealth payload: {e}"))?;
            check_finite("now", req.now)?;
            check_finite("healthInterval", req.health_interval)?;
            if req.health_interval < 0.0 {
                return Err("healthInterval must be non-negative".to_owned());
            }
            check_finite("jitter", req.jitter)?;
            if req.failure_threshold == 0 {
                return Err("failureThreshold must be >= 1".to_owned());
            }
            validate_state_floats(&req.state)?;
            serde_json::to_value(classify_health(req)).map_err(|e| e.to_string())
        }
        "transition" => {
            validate_state_object(obj)?;
            require_string(obj, "event")?;
            let req: TransitionRequest = serde_json::from_value(payload)
                .map_err(|e| format!("invalid transition payload: {e}"))?;
            check_finite("now", req.now)?;
            validate_state_floats(&req.state)?;
            serde_json::to_value(transition(req)).map_err(|e| e.to_string())
        }
        other => Err(format!("unknown recoveryLifecycle op: {other}")),
    }
}

impl LifecycleState {
    fn clear_episode(&mut self) {
        self.attempts = 0;
        self.failures = 0;
        self.exhausted = false;
        self.exhaustions = 0;
        self.interrupted = false;
        self.episode_started = None;
        self.retry_at = None;
    }

    fn bump_epoch(&mut self) {
        self.epoch = self.epoch.wrapping_add(1);
    }

    fn exhaust(&mut self, clear_retry: bool) {
        self.exhausted = true;
        self.status = "exhausted".to_owned();
        self.health_at = None;
        if clear_retry {
            self.retry_at = None;
        }
    }
}

fn schedule_retry(req: ScheduleRetryRequest) -> ScheduleRetryResponse {
    let reply = |state, scheduled, retry_at| ScheduleRetryResponse {
        schema_version: 1,
        state,
        scheduled,
        retry_at,
    };
    let mut state = req.state;
    if !state.intent
        || !(state.online || req.allow_offline)
        || state.sleeping
        || (req.exhaustion_mode == ExhaustionMode::StopAtExhaustion && state.exhausted)
    {
        return reply(state, false, None);
    }
    if let Some(existing) = state.retry_at {
        return reply(state, false, Some(existing));
    }
    let started = *state.episode_started.get_or_insert(req.now);
    let idx = state.attempts as usize;
    let within_budget = idx < RETRY_DELAYS_SECONDS.len();
    let short_delay = if within_budget {
        let base = RETRY_DELAYS_SECONDS[idx];
        if req.apply_jitter {
            (base * (1.0 + clamp_jitter(req.jitter) * RETRY_JITTER_RATIO))
                .min(MAX_RETRY_DELAY_WITH_JITTER_SECONDS)
        } else {
            base
        }
    } else {
        SELECTED_RETRY_DELAY_SECONDS
    };
    let window_exceeded = req.now - started >= EPISODE_WINDOW_SECONDS
        || req.now + short_delay >= started + EPISODE_WINDOW_SECONDS;
    let budget_exhausted = state.exhausted || !within_budget || window_exceeded;
    match req.exhaustion_mode {
        ExhaustionMode::ContinueSelected => {
            let delay = if budget_exhausted {
                state.exhaust(false);
                SELECTED_RETRY_DELAY_SECONDS
            } else {
                short_delay
            };
            let due = req.now + delay;
            state.retry_at = Some(due);
            state.health_at = None;
            state.interrupted = true;
            reply(state, true, Some(due))
        }
        ExhaustionMode::StopAtExhaustion => {
            if budget_exhausted {
                state.exhaust(true);
                return reply(state, false, None);
            }
            let due = req.now + short_delay;
            state.retry_at = Some(due);
            state.health_at = None;
            state.interrupted = true;
            state.status = "retrying".to_owned();
            reply(state, true, Some(due))
        }
    }
}

fn begin_retry(req: BeginRetryRequest) -> BeginRetryResponse {
    let reply = |state: LifecycleState, proceed: bool| {
        let backup_budget_available = !state.exhausted;
        BeginRetryResponse {
            schema_version: 1,
            state,
            proceed,
            backup_budget_available,
        }
    };
    let mut state = req.state;
    if !state.intent
        || !(state.online || req.allow_offline)
        || state.sleeping
        || (req.exhaustion_mode == ExhaustionMode::StopAtExhaustion && state.exhausted)
    {
        return reply(state, false);
    }
    if state.retry_at.is_none_or(|due| req.now < due) {
        return reply(state, false);
    }
    state.retry_at = None;
    let budget_expired = (state.attempts as usize) >= RETRY_DELAYS_SECONDS.len()
        || state
            .episode_started
            .is_some_and(|started| req.now >= started + EPISODE_WINDOW_SECONDS);
    if budget_expired {
        state.exhaust(true);
        if req.exhaustion_mode == ExhaustionMode::StopAtExhaustion {
            return reply(state, false);
        }
    }
    state.attempts = state.attempts.saturating_add(1);
    state.interrupted = true;
    reply(state, true)
}

fn classify_health(req: ClassifyHealthRequest) -> ClassifyHealthResponse {
    let mut state = req.state;
    let jitter_factor = 1.0 + clamp_jitter(req.jitter) * HEALTH_JITTER_RATIO;
    let trigger_recovery = match req.failure_kind {
        FailureKind::None => {
            state.clear_episode();
            state.status = "healthy".to_owned();
            state.health_at = (state.online && !state.sleeping)
                .then_some(req.now + req.health_interval * jitter_factor);
            false
        }
        FailureKind::EndpointFailure | FailureKind::Stall if state.online && !state.sleeping => {
            state.failures = state.failures.saturating_add(1);
            state.status = "healthFailure".to_owned();
            if req.health_interval > 0.0 {
                state.health_at = Some(req.now + req.health_interval * jitter_factor);
            }
            state.failures >= req.failure_threshold
        }
        FailureKind::OtherFailure if state.online && !state.sleeping => {
            state.failures = 0;
            false
        }
        FailureKind::EndpointFailure | FailureKind::Stall | FailureKind::OtherFailure => false,
    };
    ClassifyHealthResponse {
        schema_version: 1,
        state,
        trigger_recovery,
    }
}

fn transition(req: TransitionRequest) -> TransitionResponse {
    let mut state = req.state;
    let can_switch = req.switch_count_in_event == 0;
    let (accepted, allow_switch) = match req.event {
        LifecycleEvent::ManualStop => {
            state.intent = false;
            state.bump_epoch();
            state.clear_episode();
            state.health_at = None;
            state.status = "stopped".to_owned();
            (true, false)
        }
        LifecycleEvent::ManualConnect => {
            state.intent = true;
            state.bump_epoch();
            state.clear_episode();
            state.health_at = Some(req.now);
            (true, false)
        }
        LifecycleEvent::StaleCompletion => {
            let ok = state.intent && req.completion_epoch == Some(state.epoch);
            (ok, ok && can_switch)
        }
        LifecycleEvent::Offline => {
            state.online = false;
            state.bump_epoch();
            state.failures = 0;
            state.health_at = None;
            if !req.preserve_pending_retry {
                state.retry_at = None;
            }
            (true, false)
        }
        LifecycleEvent::Online => {
            state.online = true;
            state.bump_epoch();
            state.failures = 0;
            if !req.initial {
                state.clear_episode();
            }
            state.health_at = (!state.exhausted && !state.sleeping).then_some(req.now);
            (true, state.intent && !state.sleeping && can_switch)
        }
        LifecycleEvent::NetworkChange => {
            state.bump_epoch();
            state.failures = 0;
            if !state.online || state.exhausted {
                state.health_at = None;
            } else {
                if req.clear_retry {
                    state.retry_at = None;
                    if state.attempts == 0 {
                        state.clear_episode();
                    }
                } else if state.attempts == 0 && !state.interrupted {
                    state.clear_episode();
                }
                state.health_at = (!state.sleeping).then_some(req.now);
            }
            (
                true,
                state.intent && state.online && !state.sleeping && can_switch,
            )
        }
        LifecycleEvent::Sleep => {
            state.sleeping = true;
            state.bump_epoch();
            state.failures = 0;
            state.health_at = None;
            if !req.preserve_pending_retry {
                state.retry_at = None;
            }
            (true, false)
        }
        LifecycleEvent::Wake => {
            state.sleeping = false;
            state.bump_epoch();
            state.failures = 0;
            state.health_at = None;
            if !state.exhausted {
                if state.attempts == 0 && (!state.interrupted || !req.preserve_pending_retry) {
                    state.clear_episode();
                    state.health_at = Some(req.now);
                } else if state.retry_at.is_none() {
                    state.health_at = Some(req.now);
                }
            }
            (true, state.intent && state.online && can_switch)
        }
        LifecycleEvent::CoreSwitch => {
            state.bump_epoch();
            state.clear_episode();
            state.health_at = (state.online && !state.sleeping).then_some(req.now);
            (
                true,
                state.intent && state.online && !state.sleeping && can_switch,
            )
        }
        LifecycleEvent::ExpireEpisode => {
            state.exhaust(true);
            (true, false)
        }
    };
    TransitionResponse {
        schema_version: 1,
        state,
        accepted,
        allow_switch,
    }
}
