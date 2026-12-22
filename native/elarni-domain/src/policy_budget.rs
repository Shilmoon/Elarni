//! Resource limits by trusted device class (PER_RULE_ROUTING_PLAN §2.2), checked before a policy is
//! saved (`routingPolicyBudget`) and again on what the compiler made.
//!
//! All internal cap constants are `pub(crate) const` (never `pub const`) so `cbindgen`
//! keeps `include/elarni_ffi.h` unchanged.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::io;

use serde::{Deserialize, Serialize};
use serde_json::Value;
use thiserror::Error;

pub use crate::model::DeviceClass;
use crate::model::FailoverBudget;
use crate::policy::{
    ManagedListState, PolicyCatalogContext, PolicyError, PolicyErrorCode, PolicyGroup, PolicyRule,
    PolicySlotMap, PolicyTarget, RoutingPolicy, ServerRef, ValidationMode,
};
use crate::policy_plan::PlanRoute;

// Common absolute ceilings shared across all platforms (Plan §2.2).
pub(crate) const COMMON_MAX_CONFIG_BYTES: usize = 8 * 1024 * 1024;
pub(crate) const COMMON_MAX_OUTBOUNDS: usize = 1_024;
pub(crate) const COMMON_MAX_ROUTE_MODEL_BYTES: usize = 8 * 1024 * 1024;

// Active policy hard admission limits per trusted device class (Plan §2.2).
pub(crate) const IOS_MAX_POLICY_SERVERS: u64 = 8;
pub(crate) const ANDROID_MAX_POLICY_SERVERS: u64 = 24;
pub(crate) const DESKTOP_MAX_POLICY_SERVERS: u64 = 64;

pub(crate) const IOS_MAX_REACHABLE_GROUPS: u64 = 4;
pub(crate) const ANDROID_MAX_REACHABLE_GROUPS: u64 = 12;
pub(crate) const DESKTOP_MAX_REACHABLE_GROUPS: u64 = 24;

pub(crate) const IOS_MAX_MEMBERS_PER_GROUP: u64 = 4;
pub(crate) const ANDROID_MAX_MEMBERS_PER_GROUP: u64 = 12;
pub(crate) const DESKTOP_MAX_MEMBERS_PER_GROUP: u64 = 16;

pub(crate) const IOS_MAX_ADDITIONAL_PHYSICAL_ENDPOINTS: u64 = 24;
pub(crate) const ANDROID_MAX_ADDITIONAL_PHYSICAL_ENDPOINTS: u64 = 96;
pub(crate) const DESKTOP_MAX_ADDITIONAL_PHYSICAL_ENDPOINTS: u64 = 256;

pub(crate) const IOS_MAX_ROUTE_MODEL_BYTES: u64 = 2 * 1024 * 1024;
pub(crate) const IOS_MAX_FINAL_CONFIG_BYTES: u64 = 1024 * 1024;
pub(crate) const IOS_MAX_FINAL_OUTBOUNDS: u64 = 32;
pub(crate) const IOS_MAX_INPUT_BYTES: u64 = 768 * 1024;

/// What is limited, as the apps name it.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum BudgetDimension {
    AdditionalUniquePolicyServers,
    ReachablePolicyGroups,
    MembersPerReachableGroup,
    AdditionalPhysicalEndpoints,
    EffectiveRouteModelBytes,
    FinalConfigBytes,
    FinalOutbounds,
    InputBytes,
    RuleSetBytes,
    FfiRequestBytes,
    FfiResponseBytes,
}

impl BudgetDimension {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::AdditionalUniquePolicyServers => "additionalUniquePolicyServers",
            Self::ReachablePolicyGroups => "reachablePolicyGroups",
            Self::MembersPerReachableGroup => "membersPerReachableGroup",
            Self::AdditionalPhysicalEndpoints => "additionalPhysicalEndpoints",
            Self::EffectiveRouteModelBytes => "effectiveRouteModelBytes",
            Self::FinalConfigBytes => "finalConfigBytes",
            Self::FinalOutbounds => "finalOutbounds",
            Self::InputBytes => "inputBytes",
            Self::RuleSetBytes => "ruleSetBytes",
            Self::FfiRequestBytes => "ffiRequestBytes",
            Self::FfiResponseBytes => "ffiResponseBytes",
        }
    }
}

impl fmt::Display for BudgetDimension {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Typed budget admission or arithmetic-overflow failure (always fails closed).
#[derive(Clone, Copy, Debug, Eq, Error, PartialEq)]
pub enum BudgetError {
    #[error("policy budget exceeded on {dimension}: actual {actual} > allowed {allowed}")]
    Exceeded {
        dimension: BudgetDimension,
        actual: u64,
        allowed: u64,
    },
    #[error("policy budget arithmetic overflow on {dimension} (allowed {allowed})")]
    Overflow {
        dimension: BudgetDimension,
        allowed: u64,
    },
    #[error(transparent)]
    Policy(#[from] PolicyError),
}

impl BudgetError {
    pub const fn code(&self) -> PolicyErrorCode {
        match self {
            Self::Exceeded { .. } | Self::Overflow { .. } => PolicyErrorCode::PolicyBudgetExceeded,
            Self::Policy(err) => err.code(),
        }
    }

    pub const fn code_str(&self) -> &'static str {
        self.code().as_str()
    }

    pub const fn dimension(&self) -> Option<BudgetDimension> {
        match self {
            Self::Exceeded { dimension, .. } | Self::Overflow { dimension, .. } => Some(*dimension),
            Self::Policy(_) => None,
        }
    }
}

/// The limits of a [`DeviceClass`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PolicyBudgetLimits {
    pub additional_unique_policy_servers: u64,
    pub reachable_policy_groups: u64,
    pub members_per_reachable_group: u64,
    pub additional_physical_endpoints: Option<u64>,
    pub effective_route_model_bytes: u64,
    pub final_config_bytes: u64,
    pub final_outbounds: u64,
    pub input_bytes: Option<u64>,
}

impl PolicyBudgetLimits {
    /// Without an active policy the common ceilings apply on every platform, iOS included.
    pub const fn for_device_class(device_class: DeviceClass, policy_active: bool) -> Self {
        let common = Self {
            additional_unique_policy_servers: 0,
            reachable_policy_groups: 0,
            members_per_reachable_group: 0,
            additional_physical_endpoints: None,
            effective_route_model_bytes: COMMON_MAX_ROUTE_MODEL_BYTES as u64,
            final_config_bytes: COMMON_MAX_CONFIG_BYTES as u64,
            final_outbounds: COMMON_MAX_OUTBOUNDS as u64,
            input_bytes: None,
        };
        if !policy_active {
            return common;
        }
        match device_class {
            DeviceClass::Ios => Self {
                additional_unique_policy_servers: IOS_MAX_POLICY_SERVERS,
                reachable_policy_groups: IOS_MAX_REACHABLE_GROUPS,
                members_per_reachable_group: IOS_MAX_MEMBERS_PER_GROUP,
                additional_physical_endpoints: Some(IOS_MAX_ADDITIONAL_PHYSICAL_ENDPOINTS),
                effective_route_model_bytes: IOS_MAX_ROUTE_MODEL_BYTES,
                final_config_bytes: IOS_MAX_FINAL_CONFIG_BYTES,
                final_outbounds: IOS_MAX_FINAL_OUTBOUNDS,
                input_bytes: Some(IOS_MAX_INPUT_BYTES),
            },
            DeviceClass::Android => Self {
                additional_unique_policy_servers: ANDROID_MAX_POLICY_SERVERS,
                reachable_policy_groups: ANDROID_MAX_REACHABLE_GROUPS,
                members_per_reachable_group: ANDROID_MAX_MEMBERS_PER_GROUP,
                additional_physical_endpoints: Some(ANDROID_MAX_ADDITIONAL_PHYSICAL_ENDPOINTS),
                ..common
            },
            DeviceClass::Desktop | DeviceClass::Cli => Self {
                additional_unique_policy_servers: DESKTOP_MAX_POLICY_SERVERS,
                reachable_policy_groups: DESKTOP_MAX_REACHABLE_GROUPS,
                members_per_reachable_group: DESKTOP_MAX_MEMBERS_PER_GROUP,
                additional_physical_endpoints: Some(DESKTOP_MAX_ADDITIONAL_PHYSICAL_ENDPOINTS),
                ..common
            },
        }
    }
}

/// Routing profiles as `policyPlan` takes them, to check against the limits of a device class.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct PolicyBudgetRequest {
    device_class: DeviceClass,
    routes: Vec<PlanRoute>,
    groups: Vec<PolicyGroup>,
    /// The sizes of the servers' configs, for the limit on the input of a tunnel.
    #[serde(default)]
    server_bytes: Vec<ServerBytes>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ServerBytes {
    server: ServerRef,
    bytes: u64,
}

/// The first limit that the policy of a route exceeds.
#[derive(Debug, Serialize)]
pub(crate) struct ExceededBudget {
    route: usize,
    dimension: BudgetDimension,
    actual: u64,
    allowed: u64,
}

/// The routes of [request] whose policy the device cannot run.
pub(crate) fn exceeded_budgets(
    request: PolicyBudgetRequest,
) -> Result<Vec<ExceededBudget>, PolicyError> {
    let limits = PolicyBudgetLimits::for_device_class(request.device_class, true);
    let catalog = PolicyCatalogContext::new(None, request.groups, ValidationMode::TrustedRepair)?;
    let bytes: BTreeMap<_, _> = request
        .server_bytes
        .into_iter()
        .map(|item| (item.server, item.bytes))
        .collect();
    let mut exceeded = Vec::new();
    for (index, route) in request.routes.iter().enumerate() {
        let Some(policy) = &route.policy else {
            continue;
        };
        let (fixed, grouped, groups) = policy_reach(policy, &catalog, &route.lists)?;
        let members = groups.iter().map(|group| group.members.len()).max();
        let config_bytes = fixed
            .union(&grouped)
            .filter_map(|server| bytes.get(*server))
            .fold(0, |sum: u64, bytes| sum.saturating_add(*bytes));
        let counts = [
            (
                BudgetDimension::AdditionalUniquePolicyServers,
                // The compiler gives a rule and a group an outbound each for the same server.
                (fixed.len() + grouped.len()) as u64,
                limits.additional_unique_policy_servers,
            ),
            (
                BudgetDimension::ReachablePolicyGroups,
                groups.len() as u64,
                limits.reachable_policy_groups,
            ),
            (
                BudgetDimension::MembersPerReachableGroup,
                members.unwrap_or(0) as u64,
                limits.members_per_reachable_group,
            ),
        ];
        let over = |&(_, actual, allowed): &(_, u64, u64)| actual > allowed;
        // Only rules within these are resolved: the draft of an editor may have no more.
        let found = match counts.into_iter().find(over) {
            Some(found) => Some(found),
            None => {
                let model = match route.resolve(&catalog, &PolicySlotMap::new()) {
                    Ok(resolved) => resolved.route_model.encoded_json_bytes()?,
                    Err(PolicyError::LimitExceeded {
                        field: "routeModelBytes",
                        actual,
                        ..
                    }) => actual as u64,
                    Err(error) => return Err(error),
                };
                [
                    (
                        BudgetDimension::EffectiveRouteModelBytes,
                        model,
                        limits.effective_route_model_bytes,
                    ),
                    (
                        BudgetDimension::InputBytes,
                        model.saturating_add(config_bytes),
                        limits.input_bytes.unwrap_or(u64::MAX),
                    ),
                ]
                .into_iter()
                .find(over)
            }
        };
        exceeded.extend(found.map(|(dimension, actual, allowed)| ExceededBudget {
            route: index,
            dimension,
            actual,
            allowed,
        }));
    }
    Ok(exceeded)
}

type Servers<'a> = BTreeSet<&'a ServerRef>;

/// The servers that the rules of [policy] name, those of the groups they name, and these groups. A
/// managed list that was not downloaded counts, for its rule applies once it is; an empty one has
/// no rule.
fn policy_reach<'a>(
    policy: &'a RoutingPolicy,
    catalog: &'a PolicyCatalogContext,
    managed_lists: &BTreeMap<String, ManagedListState>,
) -> Result<(Servers<'a>, Servers<'a>, Vec<&'a PolicyGroup>), PolicyError> {
    let mut fixed = BTreeSet::new();
    let mut groups = BTreeMap::new();
    for rule in &policy.rules {
        let target = match rule {
            PolicyRule::Builtin { .. } => continue,
            PolicyRule::Custom { target, .. } => target,
            PolicyRule::Managed { source_id, target } => match managed_lists.get(source_id) {
                Some(ManagedListState::Ready(domains)) if domains.is_empty() => continue,
                _ => target,
            },
        };
        match target {
            PolicyTarget::Server { server } => {
                fixed.insert(server);
            }
            PolicyTarget::Group { group_id } => {
                let group = catalog
                    .groups
                    .get(group_id)
                    .ok_or(PolicyError::ReferenceMissing("groupId"))?;
                groups.insert(group_id, group);
            }
            _ => {}
        }
    }
    let groups: Vec<_> = groups.into_values().collect();
    let members = groups.iter().flat_map(|group| &group.members);
    let grouped = members.map(|member| &member.server).collect();
    Ok((fixed, grouped, groups))
}

struct CountingWriter {
    bytes: u64,
    limit: Option<u64>,
    overflowed: bool,
    exceeded: bool,
}

impl io::Write for CountingWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let Ok(added) = u64::try_from(buf.len()) else {
            self.overflowed = true;
            return Err(io::Error::other("serialized length overflow"));
        };
        let Some(next) = self.bytes.checked_add(added) else {
            self.overflowed = true;
            return Err(io::Error::other("serialized length overflow"));
        };
        self.bytes = next;
        if let Some(limit) = self.limit
            && next > limit
        {
            self.exceeded = true;
            return Err(io::Error::other("serialized length limit exceeded"));
        }
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn serialized_json_len_for<T: Serialize + ?Sized>(
    value: &T,
    dimension: BudgetDimension,
    allowed: u64,
) -> Result<u64, BudgetError> {
    let mut writer = CountingWriter {
        bytes: 0,
        limit: None,
        overflowed: false,
        exceeded: false,
    };
    match serde_json::to_writer(&mut writer, value) {
        Ok(()) => Ok(writer.bytes),
        Err(_) if writer.overflowed => Err(BudgetError::Overflow { dimension, allowed }),
        Err(_) => Err(BudgetError::Policy(PolicyError::InvalidField("payload"))),
    }
}

/// Measures the exact compact UTF-8 serialized JSON byte length of `value` without allocating
/// an intermediate JSON buffer, using checked arithmetic throughout.
pub fn serialized_json_len<T: Serialize + ?Sized>(value: &T) -> Result<u64, BudgetError> {
    serialized_json_len_for(value, BudgetDimension::FinalConfigBytes, u64::MAX)
}

/// Early-stopping streaming JSON length check used strictly for FFI response-size refusal
/// (`MAX_RESPONSE_BYTES`) so oversized responses abort immediately without allocating.
/// Note: on `Exceeded`, the returned `actual` is an early-stopped lower bound, NOT an exact total.
pub(crate) fn serialized_json_len_within<T: Serialize + ?Sized>(
    value: &T,
    limit: u64,
    dimension: BudgetDimension,
) -> Result<u64, BudgetError> {
    let mut writer = CountingWriter {
        bytes: 0,
        limit: Some(limit),
        overflowed: false,
        exceeded: false,
    };
    match serde_json::to_writer(&mut writer, value) {
        Ok(()) => Ok(writer.bytes),
        Err(_) if writer.overflowed => Err(BudgetError::Overflow {
            dimension,
            allowed: limit,
        }),
        Err(_) if writer.exceeded => Err(BudgetError::Exceeded {
            dimension,
            actual: writer.bytes,
            allowed: limit,
        }),
        Err(_) => Err(BudgetError::Policy(PolicyError::InvalidField("payload"))),
    }
}

/// Checked addition + upper-bound admission check (`lhs + rhs <= limit`), failing closed on both
/// overflow and excess.
pub const fn checked_add_within(
    lhs: u64,
    rhs: u64,
    limit: u64,
    dimension: BudgetDimension,
) -> Result<u64, BudgetError> {
    match lhs.checked_add(rhs) {
        Some(sum) if sum <= limit => Ok(sum),
        Some(sum) => Err(BudgetError::Exceeded {
            dimension,
            actual: sum,
            allowed: limit,
        }),
        None => Err(BudgetError::Overflow {
            dimension,
            allowed: limit,
        }),
    }
}

/// Checked `current + serialized_json_len(value) <= limit` helper used by `rule_sets.rs` and
/// downstream compiler stages. Computes the exact streaming serialized byte count (zero heap
/// buffer allocation) and fails closed on both `u64` and `usize` overflow.
pub fn checked_add_serialized_json_bytes<T: Serialize + ?Sized>(
    current: usize,
    value: &T,
    limit: usize,
    dimension: BudgetDimension,
) -> Result<usize, BudgetError> {
    let current_u64 = u64::try_from(current).map_err(|_| BudgetError::Overflow {
        dimension,
        allowed: limit as u64,
    })?;
    let limit_u64 = u64::try_from(limit).map_err(|_| BudgetError::Overflow {
        dimension,
        allowed: u64::MAX,
    })?;
    let added = serialized_json_len_for(value, dimension, limit_u64)?;
    let total = checked_add_within(current_u64, added, limit_u64, dimension)?;
    usize::try_from(total).map_err(|_| BudgetError::Overflow {
        dimension,
        allowed: limit_u64,
    })
}

/// The size of a compiled Xray configuration within its limits.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct FinalConfigMeasurement {
    pub config_bytes: u64,
    pub outbounds: u64,
}

/// Checks a compiled Xray JSON configuration against `limits.final_outbounds` and
/// `limits.final_config_bytes`, always enforcing the common absolute ceilings (`8 MiB` config
/// bytes, `1,024` outbounds) even if caller-supplied `limits` were loosened.
pub fn check_final_xray_config_budget(
    config: &Value,
    limits: &PolicyBudgetLimits,
) -> Result<FinalConfigMeasurement, BudgetError> {
    let max_outbounds = limits.final_outbounds.min(COMMON_MAX_OUTBOUNDS as u64);
    let max_config_bytes = limits
        .final_config_bytes
        .min(COMMON_MAX_CONFIG_BYTES as u64);
    let outbounds = config
        .get("outbounds")
        .and_then(Value::as_array)
        .ok_or(BudgetError::Policy(PolicyError::InvalidField("outbounds")))?
        .len() as u64;
    checked_add_within(0, outbounds, max_outbounds, BudgetDimension::FinalOutbounds)?;
    let config_bytes =
        serialized_json_len_for(config, BudgetDimension::FinalConfigBytes, max_config_bytes)?;
    checked_add_within(
        0,
        config_bytes,
        max_config_bytes,
        BudgetDimension::FinalConfigBytes,
    )?;
    Ok(FinalConfigMeasurement {
        config_bytes,
        outbounds,
    })
}

/// Room for what the tunnel of Windows and Linux adds to a config (Vendor/libXray/share/windows_tun_config.go):
/// two DNS outbounds and their rule, and the rule again in each set of the servers in reserve.
pub(crate) fn check_desktop_tunnel_budget(config: &Value) -> Result<(), BudgetError> {
    let sets = config["elarniRuleSets"]["sets"]
        .as_array()
        .map_or(0, Vec::len);
    let mut limits = PolicyBudgetLimits::for_device_class(DeviceClass::Desktop, true);
    limits.final_outbounds -= 2;
    limits.final_config_bytes = limits
        .final_config_bytes
        .saturating_sub(1024 * (1 + sets as u64));
    check_final_xray_config_budget(config, &limits).map(drop)
}

/// [`check_final_xray_config_budget`] with the limits of a [`FailoverBudget`], for a config that
/// has `outbound_count` outbounds.
pub fn check_failover_config_budget(
    config: &Value,
    outbound_count: usize,
    budget: &FailoverBudget,
) -> Result<FinalConfigMeasurement, BudgetError> {
    if config["outbounds"].as_array().map(Vec::len) != Some(outbound_count) {
        return Err(BudgetError::Policy(PolicyError::InvalidField("outbounds")));
    }
    let limits = PolicyBudgetLimits {
        final_config_bytes: budget.config_bytes as u64,
        final_outbounds: budget.outbounds as u64,
        ..PolicyBudgetLimits::for_device_class(DeviceClass::Desktop, false)
    };
    check_final_xray_config_budget(config, &limits)
}

/// Checked FFI request size admission (`<= 64 MiB`).
pub fn check_ffi_request_size(len: usize) -> Result<(), BudgetError> {
    let allowed = crate::ffi::MAX_REQUEST_BYTES as u64;
    checked_add_within(0, len as u64, allowed, BudgetDimension::FfiRequestBytes).map(drop)
}

/// Checked FFI response size admission (`<= 12 MiB`).
pub fn check_ffi_response_size(len: usize) -> Result<(), BudgetError> {
    let allowed = crate::ffi::MAX_RESPONSE_BYTES as u64;
    checked_add_within(0, len as u64, allowed, BudgetDimension::FfiResponseBytes).map(drop)
}

/// Checked serialized `PolicyManifest` byte size admission (`<= 1 MiB`) without allocating.
pub(crate) fn check_policy_manifest_size<T: Serialize + ?Sized>(
    manifest: &T,
) -> Result<u64, BudgetError> {
    serialized_json_len_within(
        manifest,
        crate::policy_manifest::MAX_POLICY_MANIFEST_BYTES as u64,
        BudgetDimension::FfiResponseBytes,
    )
}
