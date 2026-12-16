//! Checked preflight and final serialized resource budgets by trusted device class
//! (PER_RULE_ROUTING_PLAN §§2.2, 3.2, 3.5, 3.8, 4.2 PR 06).
//!
//! All internal cap constants are `pub(crate) const` (never `pub const`) so `cbindgen`
//! keeps `include/elarni_ffi.h` unchanged.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::io;
use std::net::IpAddr;

use serde::{Deserialize, Deserializer, Serialize, de};
use serde_json::{Map, Value};
use thiserror::Error;

pub use crate::model::DeviceClass;
use crate::model::{FailoverBudget, RouteModelV2};
use crate::policy::{
    MAX_POLICY_MATCHER_BYTES, PolicyCatalogContext, PolicyError, PolicyErrorCode, PolicyTarget,
    ROUTING_POLICY_VERSION, RoutingPolicy, ServerRef, deserialize_object, some_non_null,
    validate_id,
};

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

pub(crate) const IOS_MAX_SIMULTANEOUS_PROBES_SESSION: u64 = 2;
pub(crate) const ANDROID_MAX_SIMULTANEOUS_PROBES_SESSION: u64 = 4;
pub(crate) const DESKTOP_MAX_SIMULTANEOUS_PROBES_SESSION: u64 = 8;
pub(crate) const MAX_SIMULTANEOUS_PROBES_PER_HOST_KEY: u64 = 2;

pub(crate) const IOS_MAX_ROUTE_MODEL_BYTES: u64 = 2 * 1024 * 1024;
pub(crate) const IOS_MAX_FINAL_CONFIG_BYTES: u64 = 1024 * 1024;
pub(crate) const IOS_MAX_FINAL_OUTBOUNDS: u64 = 32;
pub(crate) const IOS_MAX_INPUT_BYTES: u64 = 768 * 1024;

/// Structural request array bound strictly above every device admission limit so N+1
/// tests always report `policy_budget_exceeded` rather than structural `policy_invalid`.
const MAX_BUDGET_ITEMS: usize = 4_096;

fn default_true() -> bool {
    true
}

fn is_false(value: &bool) -> bool {
    !*value
}

macro_rules! string_enum {
    ($(#[$meta:meta])* pub enum $name:ident { $($(#[$vmeta:meta])* $variant:ident => $wire:literal),+ $(,)? }) => {
        $(#[$meta])*
        #[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize)]
        #[serde(rename_all = "camelCase")]
        pub enum $name { $($(#[$vmeta])* $variant),+ }
        impl<'de> Deserialize<'de> for $name {
            fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
                match String::deserialize(deserializer)?.as_str() {
                    $($wire => Ok(Self::$variant),)+
                    other => Err(de::Error::unknown_variant(other, &[$($wire),+])),
                }
            }
        }
        impl $name {
            pub const fn as_str(self) -> &'static str {
                match self { $(Self::$variant => $wire),+ }
            }
        }
        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(self.as_str())
            }
        }
    };
}

macro_rules! closed_struct {
    ($(#[$meta:meta])* pub struct $name:ident ($raw:ident) { $($(#[$fmeta:meta])* pub $field:ident : $ty:ty),* $(,)? }) => {
        $(#[$meta])*
        #[derive(Clone, Eq, PartialEq, Serialize)]
        #[serde(rename_all = "camelCase")]
        pub struct $name { $($(#[$fmeta])* pub $field: $ty,)* }
        #[derive(Deserialize)]
        #[serde(rename_all = "camelCase", deny_unknown_fields)]
        struct $raw { $($(#[$fmeta])* $field: $ty,)* }
        impl<'de> Deserialize<'de> for $name {
            fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
                let raw: $raw = deserialize_object(deserializer)?;
                Ok(Self { $($field: raw.$field,)* })
            }
        }
    };
}

macro_rules! redacted_debug {
    ($ty:ty, $fmt:literal $(, |$self:ident| $($arg:expr),+ )?) => {
        impl fmt::Debug for $ty {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                $(let $self = self;)?
                write!(f, $fmt $(, $($arg),+)?)
            }
        }
    };
}

string_enum! {
    /// Resource dimension enforced by policy and FFI admission checks (Plan §§2.2, 3.5).
    pub enum BudgetDimension {
        AdditionalUniquePolicyServers => "additionalUniquePolicyServers",
        ReachablePolicyGroups => "reachablePolicyGroups",
        MembersPerReachableGroup => "membersPerReachableGroup",
        AdditionalPhysicalEndpoints => "additionalPhysicalEndpoints",
        SimultaneousProbesSession => "simultaneousProbesSession",
        SimultaneousProbesPerHostKey => "simultaneousProbesPerHostKey",
        EffectiveRouteModelBytes => "effectiveRouteModelBytes",
        FinalConfigBytes => "finalConfigBytes",
        FinalOutbounds => "finalOutbounds",
        InputBytes => "inputBytes",
        RuleSetBytes => "ruleSetBytes",
        FfiRequestBytes => "ffiRequestBytes",
        FfiResponseBytes => "ffiResponseBytes",
    }
}

string_enum! {
    /// Classification of a required helper counted toward final outbounds and serialized bytes.
    #[derive(Default)]
    pub enum BudgetHelperKind {
        Dns => "dns",
        PerApp => "perApp",
        PolicyBlock => "policyBlock",
        Platform => "platform",
        Recovery => "recovery",
        #[default]
        Other => "other",
    }
}

string_enum! {
    /// Reason an optional Recovery candidate was excluded during admission.
    pub enum BudgetLeftOutReason {
        Budget => "budget",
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

    pub const fn to_violation(&self) -> Option<BudgetViolation> {
        match *self {
            Self::Exceeded {
                dimension,
                actual,
                allowed,
            } => Some(BudgetViolation {
                dimension,
                actual: Some(actual),
                allowed,
                overflow: false,
            }),
            Self::Overflow { dimension, allowed } => Some(BudgetViolation {
                dimension,
                actual: None,
                allowed,
                overflow: true,
            }),
            Self::Policy(_) => None,
        }
    }
}

/// Structured budget rejection detail carrying the violated dimension, actual count (absent on
/// arithmetic overflow so no wrapped/saturated number is ever fabricated), and allowed cap.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct BudgetViolation {
    pub dimension: BudgetDimension,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub actual: Option<u64>,
    pub allowed: u64,
    #[serde(default, skip_serializing_if = "is_false")]
    pub overflow: bool,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RawBudgetViolation {
    dimension: BudgetDimension,
    #[serde(default, deserialize_with = "some_non_null")]
    actual: Option<u64>,
    allowed: u64,
    #[serde(default)]
    overflow: bool,
}

impl<'de> Deserialize<'de> for BudgetViolation {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw: RawBudgetViolation = deserialize_object(deserializer)?;
        if raw.overflow && raw.actual.is_some() {
            return Err(de::Error::custom(
                "overflow budget violation must not carry actual",
            ));
        }
        if !raw.overflow && raw.actual.is_none() {
            return Err(de::Error::missing_field("actual"));
        }
        Ok(Self {
            dimension: raw.dimension,
            actual: raw.actual,
            allowed: raw.allowed,
            overflow: raw.overflow,
        })
    }
}

closed_struct! {
    /// Effective hard admission limits enforced for a trusted [`DeviceClass`] and activation mode.
    #[derive(Copy, Debug)]
    pub struct PolicyBudgetLimits (RawPolicyBudgetLimits) {
        pub additional_unique_policy_servers: u64,
        pub reachable_policy_groups: u64,
        pub members_per_reachable_group: u64,
        #[serde(default, skip_serializing_if = "Option::is_none", deserialize_with = "some_non_null")]
        pub additional_physical_endpoints: Option<u64>,
        pub simultaneous_probes_session: u64,
        pub simultaneous_probes_per_host_key: u64,
        pub effective_route_model_bytes: u64,
        pub final_config_bytes: u64,
        pub final_outbounds: u64,
        #[serde(default, skip_serializing_if = "Option::is_none", deserialize_with = "some_non_null")]
        pub input_bytes: Option<u64>,
        #[serde(default, skip_serializing_if = "Option::is_none", deserialize_with = "some_non_null")]
        pub rule_set_bytes: Option<u64>,
        pub ffi_request_bytes: u64,
        pub ffi_response_bytes: u64,
    }
}

impl PolicyBudgetLimits {
    /// Returns the exact Plan §2.2 admission limits for `device_class`.
    ///
    /// When `policy_active` is `false` (legacy profile without policy routing), the common legacy
    /// ceilings (`8 MiB` config/route model, `1,024` outbounds, no narrow iOS policy caps) apply
    /// even on `DeviceClass::Ios`.
    pub const fn for_device_class(device_class: DeviceClass, policy_active: bool) -> Self {
        let ffi_request_bytes = crate::ffi::MAX_REQUEST_BYTES as u64;
        let ffi_response_bytes = crate::ffi::MAX_RESPONSE_BYTES as u64;
        let probes_session = match device_class {
            DeviceClass::Ios => IOS_MAX_SIMULTANEOUS_PROBES_SESSION,
            DeviceClass::Android => ANDROID_MAX_SIMULTANEOUS_PROBES_SESSION,
            DeviceClass::Desktop | DeviceClass::Cli => DESKTOP_MAX_SIMULTANEOUS_PROBES_SESSION,
        };
        if !policy_active {
            return Self {
                additional_unique_policy_servers: 0,
                reachable_policy_groups: 0,
                members_per_reachable_group: 0,
                additional_physical_endpoints: None,
                simultaneous_probes_session: probes_session,
                simultaneous_probes_per_host_key: MAX_SIMULTANEOUS_PROBES_PER_HOST_KEY,
                effective_route_model_bytes: COMMON_MAX_ROUTE_MODEL_BYTES as u64,
                final_config_bytes: COMMON_MAX_CONFIG_BYTES as u64,
                final_outbounds: COMMON_MAX_OUTBOUNDS as u64,
                input_bytes: None,
                rule_set_bytes: None,
                ffi_request_bytes,
                ffi_response_bytes,
            };
        }
        match device_class {
            DeviceClass::Ios => Self {
                additional_unique_policy_servers: IOS_MAX_POLICY_SERVERS,
                reachable_policy_groups: IOS_MAX_REACHABLE_GROUPS,
                members_per_reachable_group: IOS_MAX_MEMBERS_PER_GROUP,
                additional_physical_endpoints: Some(IOS_MAX_ADDITIONAL_PHYSICAL_ENDPOINTS),
                simultaneous_probes_session: IOS_MAX_SIMULTANEOUS_PROBES_SESSION,
                simultaneous_probes_per_host_key: MAX_SIMULTANEOUS_PROBES_PER_HOST_KEY,
                effective_route_model_bytes: IOS_MAX_ROUTE_MODEL_BYTES,
                final_config_bytes: IOS_MAX_FINAL_CONFIG_BYTES,
                final_outbounds: IOS_MAX_FINAL_OUTBOUNDS,
                input_bytes: Some(IOS_MAX_INPUT_BYTES),
                rule_set_bytes: None,
                ffi_request_bytes,
                ffi_response_bytes,
            },
            DeviceClass::Android => Self {
                additional_unique_policy_servers: ANDROID_MAX_POLICY_SERVERS,
                reachable_policy_groups: ANDROID_MAX_REACHABLE_GROUPS,
                members_per_reachable_group: ANDROID_MAX_MEMBERS_PER_GROUP,
                additional_physical_endpoints: Some(ANDROID_MAX_ADDITIONAL_PHYSICAL_ENDPOINTS),
                simultaneous_probes_session: ANDROID_MAX_SIMULTANEOUS_PROBES_SESSION,
                simultaneous_probes_per_host_key: MAX_SIMULTANEOUS_PROBES_PER_HOST_KEY,
                effective_route_model_bytes: COMMON_MAX_ROUTE_MODEL_BYTES as u64,
                final_config_bytes: COMMON_MAX_CONFIG_BYTES as u64,
                final_outbounds: COMMON_MAX_OUTBOUNDS as u64,
                input_bytes: None,
                rule_set_bytes: None,
                ffi_request_bytes,
                ffi_response_bytes,
            },
            DeviceClass::Desktop | DeviceClass::Cli => Self {
                additional_unique_policy_servers: DESKTOP_MAX_POLICY_SERVERS,
                reachable_policy_groups: DESKTOP_MAX_REACHABLE_GROUPS,
                members_per_reachable_group: DESKTOP_MAX_MEMBERS_PER_GROUP,
                additional_physical_endpoints: Some(DESKTOP_MAX_ADDITIONAL_PHYSICAL_ENDPOINTS),
                simultaneous_probes_session: DESKTOP_MAX_SIMULTANEOUS_PROBES_SESSION,
                simultaneous_probes_per_host_key: MAX_SIMULTANEOUS_PROBES_PER_HOST_KEY,
                effective_route_model_bytes: COMMON_MAX_ROUTE_MODEL_BYTES as u64,
                final_config_bytes: COMMON_MAX_CONFIG_BYTES as u64,
                final_outbounds: COMMON_MAX_OUTBOUNDS as u64,
                input_bytes: None,
                rule_set_bytes: None,
                ffi_request_bytes,
                ffi_response_bytes,
            },
        }
    }

    /// Enforces the lower of `self` and any caller-requested caps (Plan §3.2).
    /// Never raises any limit above the trusted device class or common absolute ceiling.
    pub fn apply_requested(&self, requested: &RequestedBudgetLimits) -> Self {
        let min_u64 = |base: u64, req: Option<u64>| req.map_or(base, |r| base.min(r));
        let min_opt = |base: Option<u64>, req: Option<u64>| match (base, req) {
            (Some(b), Some(r)) => Some(b.min(r)),
            (Some(b), None) => Some(b),
            (None, Some(r)) => Some(r),
            (None, None) => None,
        };
        let final_config_bytes = min_u64(self.final_config_bytes, requested.final_config_bytes)
            .min(COMMON_MAX_CONFIG_BYTES as u64);
        let rule_set_bytes = min_opt(self.rule_set_bytes, requested.rule_set_bytes)
            .map(|v| v.min(final_config_bytes));
        Self {
            additional_unique_policy_servers: min_u64(
                self.additional_unique_policy_servers,
                requested.additional_unique_policy_servers,
            ),
            reachable_policy_groups: min_u64(
                self.reachable_policy_groups,
                requested.reachable_policy_groups,
            ),
            members_per_reachable_group: min_u64(
                self.members_per_reachable_group,
                requested.members_per_reachable_group,
            ),
            additional_physical_endpoints: min_opt(
                self.additional_physical_endpoints,
                requested.additional_physical_endpoints,
            ),
            simultaneous_probes_session: min_u64(
                self.simultaneous_probes_session,
                requested.simultaneous_probes_session,
            ),
            simultaneous_probes_per_host_key: min_u64(
                self.simultaneous_probes_per_host_key,
                requested.simultaneous_probes_per_host_key,
            ),
            effective_route_model_bytes: min_u64(
                self.effective_route_model_bytes,
                requested.effective_route_model_bytes,
            )
            .min(COMMON_MAX_ROUTE_MODEL_BYTES as u64),
            final_config_bytes,
            final_outbounds: min_u64(self.final_outbounds, requested.final_outbounds)
                .min(COMMON_MAX_OUTBOUNDS as u64),
            input_bytes: min_opt(self.input_bytes, requested.input_bytes),
            rule_set_bytes,
            ffi_request_bytes: self.ffi_request_bytes,
            ffi_response_bytes: self.ffi_response_bytes,
        }
    }

    /// Projects final config, outbound, and rule-set limits into a clamped [`FailoverBudget`].
    pub fn to_failover_budget(&self) -> FailoverBudget {
        FailoverBudget {
            config_bytes: usize::try_from(self.final_config_bytes).unwrap_or(usize::MAX),
            outbounds: usize::try_from(self.final_outbounds).unwrap_or(usize::MAX),
            rule_set_bytes: self
                .rule_set_bytes
                .map(|v| usize::try_from(v).unwrap_or(usize::MAX)),
        }
        .clamped_to_common_ceiling()
    }
}

closed_struct! {
    /// Optional narrower limits requested by the caller; intersected with device caps (never raised).
    #[derive(Copy, Debug, Default)]
    pub struct RequestedBudgetLimits (RawRequestedBudgetLimits) {
        #[serde(default, skip_serializing_if = "Option::is_none", deserialize_with = "some_non_null")]
        pub additional_unique_policy_servers: Option<u64>,
        #[serde(default, skip_serializing_if = "Option::is_none", deserialize_with = "some_non_null")]
        pub reachable_policy_groups: Option<u64>,
        #[serde(default, skip_serializing_if = "Option::is_none", deserialize_with = "some_non_null")]
        pub members_per_reachable_group: Option<u64>,
        #[serde(default, skip_serializing_if = "Option::is_none", deserialize_with = "some_non_null")]
        pub additional_physical_endpoints: Option<u64>,
        #[serde(default, skip_serializing_if = "Option::is_none", deserialize_with = "some_non_null")]
        pub simultaneous_probes_session: Option<u64>,
        #[serde(default, skip_serializing_if = "Option::is_none", deserialize_with = "some_non_null")]
        pub simultaneous_probes_per_host_key: Option<u64>,
        #[serde(default, skip_serializing_if = "Option::is_none", deserialize_with = "some_non_null")]
        pub effective_route_model_bytes: Option<u64>,
        #[serde(default, skip_serializing_if = "Option::is_none", deserialize_with = "some_non_null")]
        pub final_config_bytes: Option<u64>,
        #[serde(default, skip_serializing_if = "Option::is_none", deserialize_with = "some_non_null")]
        pub final_outbounds: Option<u64>,
        #[serde(default, skip_serializing_if = "Option::is_none", deserialize_with = "some_non_null")]
        pub input_bytes: Option<u64>,
        #[serde(default, skip_serializing_if = "Option::is_none", deserialize_with = "some_non_null")]
        pub rule_set_bytes: Option<u64>,
    }
}

impl From<FailoverBudget> for RequestedBudgetLimits {
    fn from(budget: FailoverBudget) -> Self {
        Self {
            final_config_bytes: Some(budget.config_bytes as u64),
            final_outbounds: Some(budget.outbounds as u64),
            rule_set_bytes: budget.rule_set_bytes.map(|v| v as u64),
            ..Self::default()
        }
    }
}

closed_struct! {
    /// Checked resource counts measured across required resources and admitted optional candidates.
    #[derive(Copy, Debug, Default)]
    pub struct PolicyBudgetCounts (RawPolicyBudgetCounts) {
        pub additional_unique_policy_servers: u64,
        pub reachable_policy_groups: u64,
        pub max_members_per_reachable_group: u64,
        pub additional_physical_endpoints: u64,
        pub simultaneous_probes_session: u64,
        pub max_simultaneous_probes_per_host_key: u64,
        pub effective_route_model_bytes: u64,
        pub final_config_bytes: u64,
        pub final_outbounds: u64,
        pub input_bytes: u64,
        pub rule_set_bytes: u64,
    }
}

/// Recursive JSON value deserializer rejecting duplicate object keys and non-finite numbers.
struct UniqueJsonValue(Value);

impl<'de> Deserialize<'de> for UniqueJsonValue {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct V;
        impl<'de> de::Visitor<'de> for V {
            type Value = UniqueJsonValue;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("valid JSON without duplicate keys")
            }
            fn visit_bool<E>(self, v: bool) -> Result<Self::Value, E> {
                Ok(UniqueJsonValue(Value::Bool(v)))
            }
            fn visit_i64<E>(self, v: i64) -> Result<Self::Value, E> {
                Ok(UniqueJsonValue(Value::Number(v.into())))
            }
            fn visit_u64<E>(self, v: u64) -> Result<Self::Value, E> {
                Ok(UniqueJsonValue(Value::Number(v.into())))
            }
            fn visit_f64<E: de::Error>(self, v: f64) -> Result<Self::Value, E> {
                serde_json::Number::from_f64(v)
                    .map(|n| UniqueJsonValue(Value::Number(n)))
                    .ok_or_else(|| de::Error::custom("non-finite JSON number"))
            }
            fn visit_str<E>(self, v: &str) -> Result<Self::Value, E> {
                Ok(UniqueJsonValue(Value::String(v.to_owned())))
            }
            fn visit_string<E>(self, v: String) -> Result<Self::Value, E> {
                Ok(UniqueJsonValue(Value::String(v)))
            }
            fn visit_unit<E>(self) -> Result<Self::Value, E> {
                Ok(UniqueJsonValue(Value::Null))
            }
            fn visit_none<E>(self) -> Result<Self::Value, E> {
                Ok(UniqueJsonValue(Value::Null))
            }
            fn visit_seq<A: de::SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
                let mut out = Vec::new();
                while let Some(item) = seq.next_element::<UniqueJsonValue>()? {
                    out.push(item.0);
                }
                Ok(UniqueJsonValue(Value::Array(out)))
            }
            fn visit_map<M: de::MapAccess<'de>>(self, mut map: M) -> Result<Self::Value, M::Error> {
                let mut out = Map::new();
                while let Some((k, v)) = map.next_entry::<String, UniqueJsonValue>()? {
                    if out.insert(k, v.0).is_some() {
                        return Err(de::Error::custom("duplicate object key"));
                    }
                }
                Ok(UniqueJsonValue(Value::Object(out)))
            }
        }
        deserializer.deserialize_any(V)
    }
}

/// Materialized payload whose exact compact UTF-8 serialized JSON byte length is measured.
#[derive(Clone, Eq, PartialEq, Serialize)]
#[serde(
    tag = "kind",
    rename_all = "camelCase",
    rename_all_fields = "camelCase"
)]
pub enum BudgetPayload {
    /// Structured JSON value; measured via `serde_json` streaming serialization (captures all
    /// nested string escaping, delimiters, and field overhead).
    Json { value: Value },
    /// Raw text that is serialized as a JSON string value (captures surrounding quotes and every
    /// `\"`, `\\`, `\n`, `\u00xx` escape expansion rather than naive `text.len()`).
    JsonString { text: String },
    /// Exact pre-measured serialized byte length (for digest-checked files or preflight checks).
    MeasuredBytes { bytes: u64 },
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RawBudgetPayload {
    kind: String,
    #[serde(default, deserialize_with = "some_non_null")]
    value: Option<UniqueJsonValue>,
    #[serde(default, deserialize_with = "some_non_null")]
    text: Option<String>,
    #[serde(default, deserialize_with = "some_non_null")]
    bytes: Option<u64>,
}

impl<'de> Deserialize<'de> for BudgetPayload {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw: RawBudgetPayload = deserialize_object(deserializer)?;
        match raw.kind.as_str() {
            "json" if raw.text.is_none() && raw.bytes.is_none() => Ok(Self::Json {
                value: raw
                    .value
                    .ok_or_else(|| de::Error::missing_field("value"))?
                    .0,
            }),
            "jsonString" if raw.value.is_none() && raw.bytes.is_none() => Ok(Self::JsonString {
                text: raw.text.ok_or_else(|| de::Error::missing_field("text"))?,
            }),
            "measuredBytes" if raw.value.is_none() && raw.text.is_none() => {
                Ok(Self::MeasuredBytes {
                    bytes: raw.bytes.ok_or_else(|| de::Error::missing_field("bytes"))?,
                })
            }
            "json" | "jsonString" | "measuredBytes" => Err(de::Error::custom(
                "unexpected field for budget payload kind",
            )),
            other => Err(de::Error::unknown_variant(
                other,
                &["json", "jsonString", "measuredBytes"],
            )),
        }
    }
}

impl fmt::Debug for BudgetPayload {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Json { .. } => f.write_str("BudgetPayload::Json([REDACTED])"),
            Self::JsonString { text } => {
                write!(
                    f,
                    "BudgetPayload::JsonString([REDACTED], rawLen={})",
                    text.len()
                )
            }
            Self::MeasuredBytes { bytes } => {
                write!(f, "BudgetPayload::MeasuredBytes({bytes})")
            }
        }
    }
}

impl BudgetPayload {
    pub fn from_json(value: Value) -> Self {
        Self::Json { value }
    }

    pub fn from_json_string(text: impl Into<String>) -> Self {
        Self::JsonString { text: text.into() }
    }

    pub const fn measured(bytes: u64) -> Self {
        Self::MeasuredBytes { bytes }
    }

    /// Returns the exact serialized JSON byte length of this payload.
    pub fn serialized_bytes(
        &self,
        dimension: BudgetDimension,
        allowed: u64,
    ) -> Result<u64, BudgetError> {
        match self {
            Self::Json { value } => serialized_json_len_for(value, dimension, allowed),
            Self::JsonString { text } => serialized_json_len_for(text, dimension, allowed),
            Self::MeasuredBytes { bytes } => Ok(*bytes),
        }
    }
}

closed_struct! {
    /// Materialized input item charged toward `inputBytes` (including iOS's 768 KiB cap).
    ///
    /// Shared inputs are counted once ONLY when they carry the same `shared_storage_id` (and the
    /// same serialized byte length). Items without `shared_storage_id` are distinct copies and are
    /// always charged separately.
    pub struct BudgetInput (RawBudgetInput) {
        #[serde(default, skip_serializing_if = "Option::is_none", deserialize_with = "some_non_null")]
        pub shared_storage_id: Option<String>,
        pub payload: BudgetPayload,
    }
}
redacted_debug!(
    BudgetInput,
    "BudgetInput(shared={}, payload={:?})",
    |s| s.shared_storage_id.is_some(),
    s.payload
);

impl BudgetInput {
    pub fn owned(payload: BudgetPayload) -> Self {
        Self {
            shared_storage_id: None,
            payload,
        }
    }

    pub fn shared(shared_storage_id: impl Into<String>, payload: BudgetPayload) -> Self {
        Self {
            shared_storage_id: Some(shared_storage_id.into()),
            payload,
        }
    }
}

closed_struct! {
    /// Reachable policy group counted toward `reachablePolicyGroups`, `membersPerReachableGroup`,
    /// and `additionalUniquePolicyServers` without ever truncating membership.
    pub struct ReachablePolicyGroupInput (RawReachablePolicyGroupInput) {
        pub group_id: String,
        #[serde(default)]
        pub members: Vec<ServerRef>,
    }
}
redacted_debug!(
    ReachablePolicyGroupInput,
    "ReachablePolicyGroupInput([REDACTED], members={})",
    |s| s.members.len()
);

closed_struct! {
    /// Unique policy server metadata for preflight input, physical endpoint, and outbound counting.
    pub struct PolicyServerBudgetItem (RawPolicyServerBudgetItem) {
        pub server: ServerRef,
        #[serde(default, skip_serializing_if = "Option::is_none", deserialize_with = "some_non_null")]
        pub config: Option<BudgetInput>,
        #[serde(default)]
        pub physical_endpoints: u64,
        #[serde(default)]
        pub outbounds: u64,
        #[serde(default, skip_serializing_if = "Option::is_none", deserialize_with = "some_non_null")]
        pub compiled_outbound: Option<BudgetPayload>,
    }
}
redacted_debug!(
    PolicyServerBudgetItem,
    "PolicyServerBudgetItem([REDACTED], hasConfig={}, endpoints={}, outbounds={}, hasCompiled={})",
    |s| s.config.is_some(),
    s.physical_endpoints,
    s.outbounds,
    s.compiled_outbound.is_some()
);

closed_struct! {
    /// Simultaneous probe demand attributed to a normalized host or SNI key.
    pub struct HostKeyProbeDemand (RawHostKeyProbeDemand) {
        pub host_key: String,
        pub simultaneous: u64,
    }
}
redacted_debug!(
    HostKeyProbeDemand,
    "HostKeyProbeDemand([REDACTED], simultaneous={})",
    |s| s.simultaneous
);

closed_struct! {
    /// Session-wide and per-overlapping-host/SNI simultaneous probe demand.
    #[derive(Default)]
    pub struct ProbeBudgetInput (RawProbeBudgetInput) {
        #[serde(default, skip_serializing_if = "Option::is_none", deserialize_with = "some_non_null")]
        pub simultaneous_session: Option<u64>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        pub host_key_probes: Vec<HostKeyProbeDemand>,
    }
}
redacted_debug!(
    ProbeBudgetInput,
    "ProbeBudgetInput(session={:?}, hostKeys={})",
    |s| s.simultaneous_session,
    s.host_key_probes.len()
);

closed_struct! {
    /// Required helper (DNS, Per-App, policy blackhole, platform, etc.) counted separately toward
    /// final outbounds, physical endpoints, serialized Xray JSON bytes, and optional input bytes.
    #[derive(Default)]
    pub struct BudgetHelper (RawBudgetHelper) {
        #[serde(default)]
        pub kind: BudgetHelperKind,
        #[serde(default)]
        pub outbounds: u64,
        #[serde(default)]
        pub physical_endpoints: u64,
        #[serde(default, skip_serializing_if = "Option::is_none", deserialize_with = "some_non_null")]
        pub payload: Option<BudgetPayload>,
        #[serde(default, skip_serializing_if = "Option::is_none", deserialize_with = "some_non_null")]
        pub input: Option<BudgetInput>,
    }
}
redacted_debug!(
    BudgetHelper,
    "BudgetHelper(kind={:?}, outbounds={}, endpoints={}, hasPayload={}, hasInput={})",
    |s| s.kind,
    s.outbounds,
    s.physical_endpoints,
    s.payload.is_some(),
    s.input.is_some()
);

closed_struct! {
    /// Optional Recovery backup candidate admitted one at a time in order (Plan §2.2, F1).
    ///
    /// Recovery instances are intentionally separate from policy servers and always count their own
    /// outbounds, physical endpoints, and compiled payloads separately. Input bytes (`config_input`
    /// and `route_model_input`) are deduplicated ONLY when they share an explicit `shared_storage_id`.
    #[derive(Default)]
    pub struct RecoveryCandidateBudgetInput (RawRecoveryCandidateBudgetInput) {
        #[serde(default, skip_serializing_if = "Option::is_none", deserialize_with = "some_non_null")]
        pub id: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none", deserialize_with = "some_non_null")]
        pub config_input: Option<BudgetInput>,
        #[serde(default, skip_serializing_if = "Option::is_none", deserialize_with = "some_non_null")]
        pub route_model_input: Option<BudgetInput>,
        #[serde(default, skip_serializing_if = "Option::is_none", deserialize_with = "some_non_null")]
        pub outbounds: Option<u64>,
        #[serde(default)]
        pub additional_physical_endpoints: u64,
        #[serde(default, skip_serializing_if = "Option::is_none", deserialize_with = "some_non_null")]
        pub outbound_payload: Option<BudgetPayload>,
        #[serde(default, skip_serializing_if = "Option::is_none", deserialize_with = "some_non_null")]
        pub rule_set_payload: Option<BudgetPayload>,
        #[serde(default, skip_serializing_if = "Option::is_none", deserialize_with = "some_non_null")]
        pub assembled_config: Option<BudgetPayload>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        pub policy_servers: Vec<ServerRef>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        pub reachable_groups: Vec<ReachablePolicyGroupInput>,
    }
}
redacted_debug!(
    RecoveryCandidateBudgetInput,
    "RecoveryCandidateBudgetInput(hasId={}, outbounds={:?}, endpoints={}, hasConfig={}, hasRouteModel={}, hasOutbound={}, hasRuleSet={}, hasAssembled={}, policyServers={}, groups={})",
    |s| s.id.is_some(),
    s.outbounds,
    s.additional_physical_endpoints,
    s.config_input.is_some(),
    s.route_model_input.is_some(),
    s.outbound_payload.is_some(),
    s.rule_set_payload.is_some(),
    s.assembled_config.is_some(),
    s.policy_servers.len(),
    s.reachable_groups.len()
);

closed_struct! {
    /// Request payload for `routingPolicyBudget` (Plan §§2.2, 3.5).
    pub struct PolicyBudgetRequest (RawPolicyBudgetRequest) {
        pub policy_version: u32,
        pub device_class: DeviceClass,
        #[serde(default = "default_true")]
        pub policy_active: bool,
        #[serde(default, skip_serializing_if = "Option::is_none", deserialize_with = "some_non_null")]
        pub requested_limits: Option<RequestedBudgetLimits>,
        #[serde(default, skip_serializing_if = "Option::is_none", deserialize_with = "some_non_null")]
        pub primary_config: Option<BudgetInput>,
        #[serde(default, skip_serializing_if = "Option::is_none", deserialize_with = "some_non_null")]
        pub effective_route_model: Option<BudgetInput>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        pub extra_configs: Vec<BudgetInput>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        pub direct_policy_servers: Vec<ServerRef>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        pub reachable_groups: Vec<ReachablePolicyGroupInput>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        pub policy_servers: Vec<PolicyServerBudgetItem>,
        #[serde(default, skip_serializing_if = "Option::is_none", deserialize_with = "some_non_null")]
        pub base_config: Option<BudgetPayload>,
        #[serde(default, skip_serializing_if = "Option::is_none", deserialize_with = "some_non_null")]
        pub base_outbounds: Option<u64>,
        #[serde(default)]
        pub required_additional_physical_endpoints: u64,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        pub helpers: Vec<BudgetHelper>,
        #[serde(default, skip_serializing_if = "Option::is_none", deserialize_with = "some_non_null")]
        pub probes: Option<ProbeBudgetInput>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        pub recovery_candidates: Vec<RecoveryCandidateBudgetInput>,
    }
}
redacted_debug!(
    PolicyBudgetRequest,
    "PolicyBudgetRequest(v{}, device={:?}, policyActive={}, hasRequestedLimits={}, hasPrimary={}, hasRouteModel={}, extraConfigs={}, directServers={}, groups={}, serverItems={}, hasBaseConfig={}, baseOutbounds={:?}, extraEndpoints={}, helpers={}, hasProbes={}, recoveryCandidates={})",
    |s| s.policy_version,
    s.device_class,
    s.policy_active,
    s.requested_limits.is_some(),
    s.primary_config.is_some(),
    s.effective_route_model.is_some(),
    s.extra_configs.len(),
    s.direct_policy_servers.len(),
    s.reachable_groups.len(),
    s.policy_servers.len(),
    s.base_config.is_some(),
    s.base_outbounds,
    s.required_additional_physical_endpoints,
    s.helpers.len(),
    s.probes.is_some(),
    s.recovery_candidates.len()
);

impl PolicyBudgetRequest {
    /// Creates a minimal valid request for `device_class` with `policy_version: 1`.
    pub fn new(device_class: DeviceClass, policy_active: bool) -> Self {
        Self {
            policy_version: ROUTING_POLICY_VERSION,
            device_class,
            policy_active,
            requested_limits: None,
            primary_config: None,
            effective_route_model: None,
            extra_configs: Vec::new(),
            direct_policy_servers: Vec::new(),
            reachable_groups: Vec::new(),
            policy_servers: Vec::new(),
            base_config: None,
            base_outbounds: None,
            required_additional_physical_endpoints: 0,
            helpers: Vec::new(),
            probes: None,
            recovery_candidates: Vec::new(),
        }
    }
}

/// Optional Recovery candidate excluded because admitting it would exceed an effective limit.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct BudgetLeftOutCandidate {
    pub candidate: usize,
    pub reason: BudgetLeftOutReason,
    pub dimension: BudgetDimension,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub actual: Option<u64>,
    pub allowed: u64,
    #[serde(default, skip_serializing_if = "is_false")]
    pub overflow: bool,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RawBudgetLeftOutCandidate {
    candidate: usize,
    reason: BudgetLeftOutReason,
    dimension: BudgetDimension,
    #[serde(default, deserialize_with = "some_non_null")]
    actual: Option<u64>,
    allowed: u64,
    #[serde(default)]
    overflow: bool,
}

impl<'de> Deserialize<'de> for BudgetLeftOutCandidate {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw: RawBudgetLeftOutCandidate = deserialize_object(deserializer)?;
        if raw.overflow && raw.actual.is_some() {
            return Err(de::Error::custom(
                "overflow leftOut entry must not carry actual",
            ));
        }
        if !raw.overflow && raw.actual.is_none() {
            return Err(de::Error::missing_field("actual"));
        }
        Ok(Self {
            candidate: raw.candidate,
            reason: raw.reason,
            dimension: raw.dimension,
            actual: raw.actual,
            allowed: raw.allowed,
            overflow: raw.overflow,
        })
    }
}

/// Structured response payload for `routingPolicyBudget` (Plan §§2.2, 3.5, 3.8).
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PolicyBudgetResponse {
    pub policy_version: u32,
    pub device_class: DeviceClass,
    pub policy_active: bool,
    pub admitted: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub code: Option<PolicyErrorCode>,
    pub counts: PolicyBudgetCounts,
    pub limits: PolicyBudgetLimits,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rejected: Option<BudgetViolation>,
    pub admitted_recovery_candidates: Vec<usize>,
    pub left_out: Vec<BudgetLeftOutCandidate>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RawPolicyBudgetResponse {
    policy_version: u32,
    device_class: DeviceClass,
    policy_active: bool,
    admitted: bool,
    #[serde(default, deserialize_with = "some_non_null")]
    code: Option<PolicyErrorCode>,
    counts: PolicyBudgetCounts,
    limits: PolicyBudgetLimits,
    #[serde(default, deserialize_with = "some_non_null")]
    rejected: Option<BudgetViolation>,
    #[serde(default)]
    admitted_recovery_candidates: Vec<usize>,
    #[serde(default)]
    left_out: Vec<BudgetLeftOutCandidate>,
}

impl<'de> Deserialize<'de> for PolicyBudgetResponse {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw: RawPolicyBudgetResponse = deserialize_object(deserializer)?;
        if raw.policy_version != ROUTING_POLICY_VERSION {
            return Err(de::Error::custom("unsupported policyVersion"));
        }
        if raw.admitted {
            if raw.code.is_some() || raw.rejected.is_some() {
                return Err(de::Error::custom(
                    "admitted budget response must not carry code or rejected details",
                ));
            }
        } else {
            if raw.code != Some(PolicyErrorCode::PolicyBudgetExceeded) || raw.rejected.is_none() {
                return Err(de::Error::custom(
                    "rejected budget response must carry policy_budget_exceeded and rejected details",
                ));
            }
            if !raw.admitted_recovery_candidates.is_empty() || !raw.left_out.is_empty() {
                return Err(de::Error::custom(
                    "rejected budget response must not admit or partially filter recovery candidates",
                ));
            }
        }
        Ok(Self {
            policy_version: raw.policy_version,
            device_class: raw.device_class,
            policy_active: raw.policy_active,
            admitted: raw.admitted,
            code: raw.code,
            counts: raw.counts,
            limits: raw.limits,
            rejected: raw.rejected,
            admitted_recovery_candidates: raw.admitted_recovery_candidates,
            left_out: raw.left_out,
        })
    }
}

/// Exact serialized measurement of a compiled Xray configuration checked against budget limits.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct FinalConfigMeasurement {
    pub config_bytes: u64,
    pub outbounds: u64,
}

// ---------------------------------------------------------------------------
// Checked arithmetic & streaming serialized JSON byte helpers (reusable by
// rule_sets.rs, ffi.rs, model.rs, and downstream PRs 07–11)
// ---------------------------------------------------------------------------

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

/// Measures the exact compact UTF-8 serialized JSON byte length of `value`, stopping immediately
/// once `limit` bytes are exceeded without allocating a JSON buffer.
pub fn serialized_json_len_within<T: Serialize + ?Sized>(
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

/// Checked addition failing closed with [`BudgetError::Overflow`] on `u64` wrap.
pub const fn checked_add_budget(
    lhs: u64,
    rhs: u64,
    dimension: BudgetDimension,
    allowed: u64,
) -> Result<u64, BudgetError> {
    match lhs.checked_add(rhs) {
        Some(sum) => Ok(sum),
        None => Err(BudgetError::Overflow { dimension, allowed }),
    }
}

/// Checked multiplication failing closed with [`BudgetError::Overflow`] on `u64` wrap.
pub const fn checked_mul_budget(
    lhs: u64,
    rhs: u64,
    dimension: BudgetDimension,
    allowed: u64,
) -> Result<u64, BudgetError> {
    match lhs.checked_mul(rhs) {
        Some(product) => Ok(product),
        None => Err(BudgetError::Overflow { dimension, allowed }),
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

/// Checked multiplication + upper-bound admission check (`lhs * rhs <= limit`), failing closed on
/// both overflow and excess.
pub const fn checked_mul_within(
    lhs: u64,
    rhs: u64,
    limit: u64,
    dimension: BudgetDimension,
) -> Result<u64, BudgetError> {
    match lhs.checked_mul(rhs) {
        Some(product) if product <= limit => Ok(product),
        Some(product) => Err(BudgetError::Exceeded {
            dimension,
            actual: product,
            allowed: limit,
        }),
        None => Err(BudgetError::Overflow {
            dimension,
            allowed: limit,
        }),
    }
}

/// Checked `current + serialized_json_len(value) <= limit` helper used by `rule_sets.rs` and
/// downstream compiler stages. Stops streaming as soon as `limit` is exceeded and fails closed
/// on both `u64` and `usize` overflow.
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
    if current_u64 > limit_u64 {
        return Err(BudgetError::Exceeded {
            dimension,
            actual: current_u64,
            allowed: limit_u64,
        });
    }
    let remaining = limit_u64 - current_u64;
    let added = match serialized_json_len_within(value, remaining, dimension) {
        Ok(added) => added,
        Err(BudgetError::Exceeded {
            actual: added_so_far,
            ..
        }) => {
            return match current_u64.checked_add(added_so_far) {
                Some(total) => Err(BudgetError::Exceeded {
                    dimension,
                    actual: total,
                    allowed: limit_u64,
                }),
                None => Err(BudgetError::Overflow {
                    dimension,
                    allowed: limit_u64,
                }),
            };
        }
        Err(BudgetError::Overflow { .. }) => {
            return Err(BudgetError::Overflow {
                dimension,
                allowed: limit_u64,
            });
        }
        Err(err) => return Err(err),
    };
    let total = checked_add_within(current_u64, added, limit_u64, dimension)?;
    usize::try_from(total).map_err(|_| BudgetError::Overflow {
        dimension,
        allowed: limit_u64,
    })
}

/// Checks a compiled Xray JSON configuration against `limits.final_outbounds` and
/// `limits.final_config_bytes`, measuring exact compact serialized JSON length (including all
/// helpers, rule sets, and nested string escaping).
pub fn check_final_xray_config_budget(
    config: &Value,
    limits: &PolicyBudgetLimits,
) -> Result<FinalConfigMeasurement, BudgetError> {
    let outbounds = config
        .get("outbounds")
        .and_then(Value::as_array)
        .ok_or(BudgetError::Policy(PolicyError::InvalidField("outbounds")))?;
    let outbound_count = u64::try_from(outbounds.len()).map_err(|_| BudgetError::Overflow {
        dimension: BudgetDimension::FinalOutbounds,
        allowed: limits.final_outbounds,
    })?;
    if outbound_count > limits.final_outbounds {
        return Err(BudgetError::Exceeded {
            dimension: BudgetDimension::FinalOutbounds,
            actual: outbound_count,
            allowed: limits.final_outbounds,
        });
    }
    let config_bytes = serialized_json_len_within(
        config,
        limits.final_config_bytes,
        BudgetDimension::FinalConfigBytes,
    )?;
    Ok(FinalConfigMeasurement {
        config_bytes,
        outbounds: outbound_count,
    })
}

/// Checked final config & outbound budget verification for `rule_sets.rs` (`FailoverBudget`).
/// Always clamps `budget` to the common absolute ceiling (`8 MiB`, `1,024` outbounds).
pub fn check_failover_config_budget(
    config: &Value,
    outbound_count: usize,
    budget: &FailoverBudget,
) -> Result<FinalConfigMeasurement, BudgetError> {
    let effective = budget.clamped_to_common_ceiling();
    let max_outbounds = effective.outbounds as u64;
    let max_config_bytes = effective.config_bytes as u64;
    let outbounds = u64::try_from(outbound_count).map_err(|_| BudgetError::Overflow {
        dimension: BudgetDimension::FinalOutbounds,
        allowed: max_outbounds,
    })?;
    if outbounds > max_outbounds {
        return Err(BudgetError::Exceeded {
            dimension: BudgetDimension::FinalOutbounds,
            actual: outbounds,
            allowed: max_outbounds,
        });
    }
    let config_bytes =
        serialized_json_len_within(config, max_config_bytes, BudgetDimension::FinalConfigBytes)?;
    Ok(FinalConfigMeasurement {
        config_bytes,
        outbounds,
    })
}

/// Checks an effective [`RouteModelV2`] against the trusted device class's route-model byte limit.
pub fn check_route_model_v2_budget(
    route_model: &RouteModelV2,
    device_class: DeviceClass,
    policy_active: bool,
) -> Result<u64, BudgetError> {
    route_model.validate()?;
    let limits = PolicyBudgetLimits::for_device_class(device_class, policy_active);
    serialized_json_len_within(
        route_model,
        limits.effective_route_model_bytes,
        BudgetDimension::EffectiveRouteModelBytes,
    )
}

/// Checked FFI request size admission (`<= 64 MiB`).
pub fn check_ffi_request_size(len: usize) -> Result<(), BudgetError> {
    let allowed = crate::ffi::MAX_REQUEST_BYTES as u64;
    let actual = u64::try_from(len).map_err(|_| BudgetError::Overflow {
        dimension: BudgetDimension::FfiRequestBytes,
        allowed,
    })?;
    if actual > allowed {
        return Err(BudgetError::Exceeded {
            dimension: BudgetDimension::FfiRequestBytes,
            actual,
            allowed,
        });
    }
    Ok(())
}

/// Checked FFI response size admission (`<= 12 MiB`).
pub fn check_ffi_response_size(len: usize) -> Result<(), BudgetError> {
    let allowed = crate::ffi::MAX_RESPONSE_BYTES as u64;
    let actual = u64::try_from(len).map_err(|_| BudgetError::Overflow {
        dimension: BudgetDimension::FfiResponseBytes,
        allowed,
    })?;
    if actual > allowed {
        return Err(BudgetError::Exceeded {
            dimension: BudgetDimension::FfiResponseBytes,
            actual,
            allowed,
        });
    }
    Ok(())
}

/// Extracts reachable fixed policy servers (preserving rule multiplicity) and reachable shared
/// groups from a [`RoutingPolicy`] and [`PolicyCatalogContext`] for preflight budget evaluation.
/// Unreferenced catalog groups are intentionally excluded.
pub fn preflight_from_policy(
    policy: &RoutingPolicy,
    catalog: &PolicyCatalogContext,
) -> Result<(Vec<ServerRef>, Vec<ReachablePolicyGroupInput>), PolicyError> {
    let mut direct_servers = Vec::new();
    let mut reachable_groups = Vec::new();
    let mut seen_groups = BTreeSet::new();
    for rule in &policy.rules {
        let Some(target) = rule.target() else {
            continue;
        };
        match target {
            PolicyTarget::Server { server } => {
                server.validate()?;
                direct_servers.push(server.clone());
            }
            PolicyTarget::Group { group_id } => {
                validate_id(group_id, "groupId")?;
                let group = catalog
                    .groups
                    .get(group_id)
                    .ok_or(PolicyError::ReferenceMissing("groupId"))?;
                if seen_groups.insert(group_id.as_str()) {
                    let members = group.members.iter().map(|m| m.server.clone()).collect();
                    reachable_groups.push(ReachablePolicyGroupInput {
                        group_id: group.id.clone(),
                        members,
                    });
                }
            }
            PolicyTarget::Block
            | PolicyTarget::Direct
            | PolicyTarget::Proxy
            | PolicyTarget::Unavailable { .. } => {}
        }
    }
    Ok((direct_servers, reachable_groups))
}

// ---------------------------------------------------------------------------
// Main Policy & Recovery Admission Engine (`routingPolicyBudget`)
// ---------------------------------------------------------------------------

/// Evaluates required policy/legacy admission and optional Recovery candidates one at a time in
/// order, returning structured counts, effective limits, rejection details (when required resources
/// exceed budget or overflow), and per-candidate admission/exclusion decisions.
///
/// Returns `Err(PolicyError)` only on unsupported `policyVersion` or malformed/inconsistent input.
pub fn evaluate_policy_budget(
    request: &PolicyBudgetRequest,
) -> Result<PolicyBudgetResponse, PolicyError> {
    if request.policy_version != ROUTING_POLICY_VERSION {
        return Err(PolicyError::UnsupportedVersion {
            field: "policyVersion",
            version: request.policy_version,
        });
    }
    validate_request_structure(request)?;

    let base_limits =
        PolicyBudgetLimits::for_device_class(request.device_class, request.policy_active);
    let limits = match &request.requested_limits {
        Some(requested) => base_limits.apply_requested(requested),
        None => base_limits,
    };

    // Measure every BudgetInput up front and verify global sharedStorageId size consistency
    // across the entire request (a shared storage object cannot report two different sizes).
    let mut storage_sizes: BTreeMap<String, u64> = BTreeMap::new();
    let input_validation_cap = limits.input_bytes.unwrap_or(u64::MAX);

    let primary_input = request
        .primary_config
        .as_ref()
        .map(|i| record_budget_input(i, &mut storage_sizes, input_validation_cap))
        .transpose()
        .map_err(budget_to_policy_for_validation)?;
    let route_model_input = request
        .effective_route_model
        .as_ref()
        .map(|i| record_budget_input(i, &mut storage_sizes, input_validation_cap))
        .transpose()
        .map_err(budget_to_policy_for_validation)?;
    let mut extra_inputs = Vec::with_capacity(request.extra_configs.len());
    for item in &request.extra_configs {
        extra_inputs.push(
            record_budget_input(item, &mut storage_sizes, input_validation_cap)
                .map_err(budget_to_policy_for_validation)?,
        );
    }
    let mut server_config_inputs = Vec::with_capacity(request.policy_servers.len());
    for item in &request.policy_servers {
        let measured = item
            .config
            .as_ref()
            .map(|i| record_budget_input(i, &mut storage_sizes, input_validation_cap))
            .transpose()
            .map_err(budget_to_policy_for_validation)?;
        server_config_inputs.push(measured);
    }
    let mut helper_inputs = Vec::with_capacity(request.helpers.len());
    for helper in &request.helpers {
        let measured = helper
            .input
            .as_ref()
            .map(|i| record_budget_input(i, &mut storage_sizes, input_validation_cap))
            .transpose()
            .map_err(budget_to_policy_for_validation)?;
        helper_inputs.push(measured);
    }

    struct MeasuredCandidate<'a> {
        config_input: Option<(Option<&'a str>, u64)>,
        route_model_input: Option<(Option<&'a str>, u64)>,
    }
    let mut measured_candidates = Vec::with_capacity(request.recovery_candidates.len());
    for cand in &request.recovery_candidates {
        let config_input = cand
            .config_input
            .as_ref()
            .map(|i| record_budget_input(i, &mut storage_sizes, input_validation_cap))
            .transpose()
            .map_err(budget_to_policy_for_validation)?;
        let route_model_input = cand
            .route_model_input
            .as_ref()
            .map(|i| record_budget_input(i, &mut storage_sizes, input_validation_cap))
            .transpose()
            .map_err(budget_to_policy_for_validation)?;
        measured_candidates.push(MeasuredCandidate {
            config_input,
            route_model_input,
        });
    }

    // Validate shared group consistency across required groups and optional candidates.
    let mut canonical_groups: BTreeMap<&str, &[ServerRef]> = BTreeMap::new();
    for group in &request.reachable_groups {
        if canonical_groups
            .insert(group.group_id.as_str(), group.members.as_slice())
            .is_some()
        {
            return Err(PolicyError::InvalidField("groupId"));
        }
    }
    for cand in &request.recovery_candidates {
        let mut cand_group_ids = BTreeSet::new();
        for group in &cand.reachable_groups {
            if !cand_group_ids.insert(group.group_id.as_str()) {
                return Err(PolicyError::InvalidField("groupId"));
            }
            if let Some(&existing) = canonical_groups.get(group.group_id.as_str()) {
                if existing != group.members.as_slice() {
                    return Err(PolicyError::InvalidField("groupId"));
                }
            } else {
                canonical_groups.insert(group.group_id.as_str(), group.members.as_slice());
            }
        }
    }

    // Derive required base outbounds and validate against base_config["outbounds"] if present.
    let derived_base_outbounds = derive_base_outbounds(
        request.base_config.as_ref(),
        request.base_outbounds,
        "baseConfig",
        "baseOutbounds",
    )?;

    let mut counts = PolicyBudgetCounts::default();
    let reject = |counts: PolicyBudgetCounts, violation: BudgetViolation| {
        Ok(PolicyBudgetResponse {
            policy_version: ROUTING_POLICY_VERSION,
            device_class: request.device_class,
            policy_active: request.policy_active,
            admitted: false,
            code: Some(PolicyErrorCode::PolicyBudgetExceeded),
            counts,
            limits,
            rejected: Some(violation),
            admitted_recovery_candidates: Vec::new(),
            left_out: Vec::new(),
        })
    };

    // 1. Required policy graph counts (deduplicating repeated server refs across rules & groups).
    let mut unique_policy_servers: BTreeSet<ServerRef> = BTreeSet::new();
    let mut active_group_ids: BTreeSet<String> = BTreeSet::new();
    for server in &request.direct_policy_servers {
        unique_policy_servers.insert(server.clone());
    }
    for group in &request.reachable_groups {
        active_group_ids.insert(group.group_id.clone());
        let member_count = group.members.len() as u64;
        if member_count > counts.max_members_per_reachable_group {
            counts.max_members_per_reachable_group = member_count;
        }
        for member in &group.members {
            unique_policy_servers.insert(member.clone());
        }
    }
    for item in &request.policy_servers {
        unique_policy_servers.insert(item.server.clone());
    }
    counts.additional_unique_policy_servers = unique_policy_servers.len() as u64;
    counts.reachable_policy_groups = active_group_ids.len() as u64;

    // 2. Required additional physical endpoints (checked sum).
    let mut endpoints = request.required_additional_physical_endpoints;
    let endpoint_cap = limits.additional_physical_endpoints.unwrap_or(u64::MAX);
    for item in &request.policy_servers {
        match checked_add_budget(
            endpoints,
            item.physical_endpoints,
            BudgetDimension::AdditionalPhysicalEndpoints,
            endpoint_cap,
        ) {
            Ok(next) => endpoints = next,
            Err(err) => return reject(counts, err.to_violation().unwrap()),
        }
    }
    for helper in &request.helpers {
        match checked_add_budget(
            endpoints,
            helper.physical_endpoints,
            BudgetDimension::AdditionalPhysicalEndpoints,
            endpoint_cap,
        ) {
            Ok(next) => endpoints = next,
            Err(err) => return reject(counts, err.to_violation().unwrap()),
        }
    }
    counts.additional_physical_endpoints = endpoints;

    // 3. Simultaneous probe counts (overlapping normalized host/SNI keys summed with checked add).
    if let Some(probes) = &request.probes {
        let mut per_key: BTreeMap<String, u64> = BTreeMap::new();
        for demand in &probes.host_key_probes {
            let key = normalize_probe_host_key(&demand.host_key)?;
            let current = per_key.get(&key).copied().unwrap_or(0);
            match checked_add_budget(
                current,
                demand.simultaneous,
                BudgetDimension::SimultaneousProbesPerHostKey,
                limits.simultaneous_probes_per_host_key,
            ) {
                Ok(next) => {
                    per_key.insert(key, next);
                }
                Err(err) => return reject(counts, err.to_violation().unwrap()),
            }
        }
        let max_per_key = per_key.values().copied().max().unwrap_or(0);
        counts.max_simultaneous_probes_per_host_key = max_per_key;
        counts.simultaneous_probes_session = probes.simultaneous_session.unwrap_or(max_per_key);
    }

    // 4. Required effective route model bytes.
    if let Some((_, rm_bytes)) = route_model_input {
        counts.effective_route_model_bytes = rm_bytes;
    }

    // 5. Required input bytes (primary + route model + extra configs + policy server configs +
    //    helper inputs), deduplicating ONLY matching explicit shared_storage_id values.
    let mut charged_storage: BTreeSet<String> = BTreeSet::new();
    let input_cap = limits.input_bytes.unwrap_or(u64::MAX);
    let mut input_bytes = 0u64;
    let required_inputs = primary_input
        .into_iter()
        .chain(route_model_input)
        .chain(extra_inputs)
        .chain(server_config_inputs.into_iter().flatten())
        .chain(helper_inputs.into_iter().flatten());
    for (shared_id, bytes) in required_inputs {
        let charge = match shared_id {
            Some(id) if !charged_storage.insert(id.to_owned()) => 0,
            _ => bytes,
        };
        match checked_add_budget(input_bytes, charge, BudgetDimension::InputBytes, input_cap) {
            Ok(next) => input_bytes = next,
            Err(err) => return reject(counts, err.to_violation().unwrap()),
        }
    }
    counts.input_bytes = input_bytes;

    // 6. Required final outbounds (base + policy servers + separate helpers, checked sum).
    let mut final_outbounds = derived_base_outbounds;
    for item in &request.policy_servers {
        match checked_add_budget(
            final_outbounds,
            item.outbounds,
            BudgetDimension::FinalOutbounds,
            limits.final_outbounds,
        ) {
            Ok(next) => final_outbounds = next,
            Err(err) => return reject(counts, err.to_violation().unwrap()),
        }
    }
    for helper in &request.helpers {
        match checked_add_budget(
            final_outbounds,
            helper.outbounds,
            BudgetDimension::FinalOutbounds,
            limits.final_outbounds,
        ) {
            Ok(next) => final_outbounds = next,
            Err(err) => return reject(counts, err.to_violation().unwrap()),
        }
    }
    counts.final_outbounds = final_outbounds;

    // 7. Required final Xray JSON serialized bytes (base + policy server outbounds + helpers).
    let mut final_config_bytes = match &request.base_config {
        Some(payload) => match payload
            .serialized_bytes(BudgetDimension::FinalConfigBytes, limits.final_config_bytes)
        {
            Ok(bytes) => bytes,
            Err(BudgetError::Policy(err)) => return Err(err),
            Err(err) => return reject(counts, err.to_violation().unwrap()),
        },
        None => 0,
    };
    for item in &request.policy_servers {
        if let Some(payload) = &item.compiled_outbound {
            let added = match payload
                .serialized_bytes(BudgetDimension::FinalConfigBytes, limits.final_config_bytes)
            {
                Ok(bytes) => bytes,
                Err(BudgetError::Policy(err)) => return Err(err),
                Err(err) => return reject(counts, err.to_violation().unwrap()),
            };
            match checked_add_budget(
                final_config_bytes,
                added,
                BudgetDimension::FinalConfigBytes,
                limits.final_config_bytes,
            ) {
                Ok(next) => final_config_bytes = next,
                Err(err) => return reject(counts, err.to_violation().unwrap()),
            }
        }
    }
    for helper in &request.helpers {
        if let Some(payload) = &helper.payload {
            let added = match payload
                .serialized_bytes(BudgetDimension::FinalConfigBytes, limits.final_config_bytes)
            {
                Ok(bytes) => bytes,
                Err(BudgetError::Policy(err)) => return Err(err),
                Err(err) => return reject(counts, err.to_violation().unwrap()),
            };
            match checked_add_budget(
                final_config_bytes,
                added,
                BudgetDimension::FinalConfigBytes,
                limits.final_config_bytes,
            ) {
                Ok(next) => final_config_bytes = next,
                Err(err) => return reject(counts, err.to_violation().unwrap()),
            }
        }
    }
    counts.final_config_bytes = final_config_bytes;

    // Check every required dimension against limits (never truncating groups or dropping required
    // rules: any required excess rejects the whole change).
    if let Some(violation) = check_counts_against_limits(&counts, &limits) {
        return reject(counts, violation);
    }

    // 8. Admit optional Recovery candidates one at a time in order.
    let mut admitted_recovery_candidates = Vec::new();
    let mut left_out = Vec::new();
    for (idx, (cand, measured)) in request
        .recovery_candidates
        .iter()
        .zip(measured_candidates.iter())
        .enumerate()
    {
        // Pre-validate candidate-level structural invariants (assembledConfig consistency).
        let assembled_bytes = match &cand.assembled_config {
            Some(payload) => match payload
                .serialized_bytes(BudgetDimension::FinalConfigBytes, limits.final_config_bytes)
            {
                Ok(bytes) => Some(bytes),
                Err(BudgetError::Policy(err)) => return Err(err),
                Err(err) => {
                    left_out.push(left_out_from_violation(idx, err.to_violation().unwrap()));
                    continue;
                }
            },
            None => None,
        };
        let rule_set_bytes = match &cand.rule_set_payload {
            Some(payload) => match payload.serialized_bytes(
                BudgetDimension::RuleSetBytes,
                limits.rule_set_bytes.unwrap_or(u64::MAX),
            ) {
                Ok(bytes) => Some(bytes),
                Err(BudgetError::Policy(err)) => return Err(err),
                Err(err) => {
                    left_out.push(left_out_from_violation(idx, err.to_violation().unwrap()));
                    continue;
                }
            },
            None => None,
        };
        if let Some(assembled) = assembled_bytes {
            if assembled < counts.final_config_bytes {
                return Err(PolicyError::InvalidField("assembledConfig"));
            }
            if rule_set_bytes.is_some_and(|rs| assembled < rs) {
                return Err(PolicyError::InvalidField("assembledConfig"));
            }
        }
        let outbound_bytes = match &cand.outbound_payload {
            Some(payload) => match payload
                .serialized_bytes(BudgetDimension::FinalConfigBytes, limits.final_config_bytes)
            {
                Ok(bytes) => Some(bytes),
                Err(BudgetError::Policy(err)) => return Err(err),
                Err(err) => {
                    left_out.push(left_out_from_violation(idx, err.to_violation().unwrap()));
                    continue;
                }
            },
            None => None,
        };
        let assembled_outbounds =
            extract_json_outbound_count(cand.assembled_config.as_ref(), "assembledConfig")?;
        if let Some(assembled_count) = assembled_outbounds {
            if let Some(delta) = cand.outbounds {
                if counts.final_outbounds.checked_add(delta) != Some(assembled_count) {
                    return Err(PolicyError::InvalidField("outbounds"));
                }
            } else if assembled_count < counts.final_outbounds {
                return Err(PolicyError::InvalidField("assembledConfig"));
            }
        }

        // Transactional candidate evaluation: clone mutable state so a budget-excluded candidate
        // never leaks shared_storage_id charges, servers, groups, or counts into later candidates.
        let mut next_counts = counts;
        let mut next_servers = unique_policy_servers.clone();
        let mut next_groups = active_group_ids.clone();
        let mut next_storage = charged_storage.clone();

        let candidate_result: Result<(), BudgetViolation> = (|| {
            // Optional candidate policy graph additions (if any).
            for server in &cand.policy_servers {
                next_servers.insert(server.clone());
            }
            for group in &cand.reachable_groups {
                next_groups.insert(group.group_id.clone());
                let member_count = group.members.len() as u64;
                if member_count > next_counts.max_members_per_reachable_group {
                    next_counts.max_members_per_reachable_group = member_count;
                }
                for member in &group.members {
                    next_servers.insert(member.clone());
                }
            }
            next_counts.additional_unique_policy_servers = next_servers.len() as u64;
            next_counts.reachable_policy_groups = next_groups.len() as u64;

            if next_counts.additional_unique_policy_servers
                > limits.additional_unique_policy_servers
            {
                return Err(exceeded(
                    BudgetDimension::AdditionalUniquePolicyServers,
                    next_counts.additional_unique_policy_servers,
                    limits.additional_unique_policy_servers,
                ));
            }
            if next_counts.reachable_policy_groups > limits.reachable_policy_groups {
                return Err(exceeded(
                    BudgetDimension::ReachablePolicyGroups,
                    next_counts.reachable_policy_groups,
                    limits.reachable_policy_groups,
                ));
            }
            if next_counts.max_members_per_reachable_group > limits.members_per_reachable_group {
                return Err(exceeded(
                    BudgetDimension::MembersPerReachableGroup,
                    next_counts.max_members_per_reachable_group,
                    limits.members_per_reachable_group,
                ));
            }

            // Additional physical endpoints.
            next_counts.additional_physical_endpoints = checked_add_budget(
                next_counts.additional_physical_endpoints,
                cand.additional_physical_endpoints,
                BudgetDimension::AdditionalPhysicalEndpoints,
                endpoint_cap,
            )
            .map_err(|e| e.to_violation().unwrap())?;
            if let Some(cap) = limits.additional_physical_endpoints
                && next_counts.additional_physical_endpoints > cap
            {
                return Err(exceeded(
                    BudgetDimension::AdditionalPhysicalEndpoints,
                    next_counts.additional_physical_endpoints,
                    cap,
                ));
            }

            // Candidate's own route model size against effectiveRouteModelBytes.
            if let Some((_, rm_bytes)) = measured.route_model_input {
                if rm_bytes > limits.effective_route_model_bytes {
                    return Err(exceeded(
                        BudgetDimension::EffectiveRouteModelBytes,
                        rm_bytes,
                        limits.effective_route_model_bytes,
                    ));
                }
                if rm_bytes > next_counts.effective_route_model_bytes {
                    next_counts.effective_route_model_bytes = rm_bytes;
                }
            }

            // Candidate's input bytes (deduplicated ONLY on explicit matching shared_storage_id).
            for (shared_id, bytes) in measured
                .config_input
                .into_iter()
                .chain(measured.route_model_input)
            {
                let charge = match shared_id {
                    Some(id) if !next_storage.insert(id.to_owned()) => 0,
                    _ => bytes,
                };
                next_counts.input_bytes = checked_add_budget(
                    next_counts.input_bytes,
                    charge,
                    BudgetDimension::InputBytes,
                    input_cap,
                )
                .map_err(|e| e.to_violation().unwrap())?;
            }
            if let Some(cap) = limits.input_bytes
                && next_counts.input_bytes > cap
            {
                return Err(exceeded(
                    BudgetDimension::InputBytes,
                    next_counts.input_bytes,
                    cap,
                ));
            }

            // Materialized rule-set bytes cap (if configured).
            if let Some(rs_bytes) = rule_set_bytes {
                let rs_cap = limits.rule_set_bytes.unwrap_or(u64::MAX);
                next_counts.rule_set_bytes = checked_add_budget(
                    next_counts.rule_set_bytes,
                    rs_bytes,
                    BudgetDimension::RuleSetBytes,
                    rs_cap,
                )
                .map_err(|e| e.to_violation().unwrap())?;
                if let Some(cap) = limits.rule_set_bytes
                    && next_counts.rule_set_bytes > cap
                {
                    return Err(exceeded(
                        BudgetDimension::RuleSetBytes,
                        next_counts.rule_set_bytes,
                        cap,
                    ));
                }
            }

            // Separate Recovery outbounds (F1).
            next_counts.final_outbounds = match (assembled_outbounds, cand.outbounds) {
                (Some(assembled_count), _) => assembled_count,
                (None, Some(delta)) => checked_add_budget(
                    next_counts.final_outbounds,
                    delta,
                    BudgetDimension::FinalOutbounds,
                    limits.final_outbounds,
                )
                .map_err(|e| e.to_violation().unwrap())?,
                (None, None) => next_counts.final_outbounds,
            };
            if next_counts.final_outbounds > limits.final_outbounds {
                return Err(exceeded(
                    BudgetDimension::FinalOutbounds,
                    next_counts.final_outbounds,
                    limits.final_outbounds,
                ));
            }

            // Final Xray JSON bytes including this candidate's outbound & rule set.
            next_counts.final_config_bytes = if let Some(assembled) = assembled_bytes {
                assembled
            } else {
                let mut total = next_counts.final_config_bytes;
                if let Some(ob_bytes) = outbound_bytes {
                    total = checked_add_budget(
                        total,
                        ob_bytes,
                        BudgetDimension::FinalConfigBytes,
                        limits.final_config_bytes,
                    )
                    .map_err(|e| e.to_violation().unwrap())?;
                }
                if let Some(rs_bytes) = rule_set_bytes {
                    total = checked_add_budget(
                        total,
                        rs_bytes,
                        BudgetDimension::FinalConfigBytes,
                        limits.final_config_bytes,
                    )
                    .map_err(|e| e.to_violation().unwrap())?;
                }
                total
            };
            if next_counts.final_config_bytes > limits.final_config_bytes {
                return Err(exceeded(
                    BudgetDimension::FinalConfigBytes,
                    next_counts.final_config_bytes,
                    limits.final_config_bytes,
                ));
            }

            Ok(())
        })();

        match candidate_result {
            Ok(()) => {
                counts = next_counts;
                unique_policy_servers = next_servers;
                active_group_ids = next_groups;
                charged_storage = next_storage;
                admitted_recovery_candidates.push(idx);
            }
            Err(violation) => {
                left_out.push(left_out_from_violation(idx, violation));
            }
        }
    }

    Ok(PolicyBudgetResponse {
        policy_version: ROUTING_POLICY_VERSION,
        device_class: request.device_class,
        policy_active: request.policy_active,
        admitted: true,
        code: None,
        counts,
        limits,
        rejected: None,
        admitted_recovery_candidates,
        left_out,
    })
}

/// Evaluates `request` and converts any required budget rejection into `Err(BudgetError)`.
pub fn admit_policy_budget(
    request: &PolicyBudgetRequest,
) -> Result<PolicyBudgetResponse, BudgetError> {
    let response = evaluate_policy_budget(request)?;
    if response.admitted {
        Ok(response)
    } else {
        let violation = response
            .rejected
            .expect("rejected response carries violation");
        if violation.overflow {
            Err(BudgetError::Overflow {
                dimension: violation.dimension,
                allowed: violation.allowed,
            })
        } else {
            Err(BudgetError::Exceeded {
                dimension: violation.dimension,
                actual: violation.actual.unwrap_or(u64::MAX),
                allowed: violation.allowed,
            })
        }
    }
}

fn check_counts_against_limits(
    counts: &PolicyBudgetCounts,
    limits: &PolicyBudgetLimits,
) -> Option<BudgetViolation> {
    if counts.additional_unique_policy_servers > limits.additional_unique_policy_servers {
        return Some(exceeded(
            BudgetDimension::AdditionalUniquePolicyServers,
            counts.additional_unique_policy_servers,
            limits.additional_unique_policy_servers,
        ));
    }
    if counts.reachable_policy_groups > limits.reachable_policy_groups {
        return Some(exceeded(
            BudgetDimension::ReachablePolicyGroups,
            counts.reachable_policy_groups,
            limits.reachable_policy_groups,
        ));
    }
    if counts.max_members_per_reachable_group > limits.members_per_reachable_group {
        return Some(exceeded(
            BudgetDimension::MembersPerReachableGroup,
            counts.max_members_per_reachable_group,
            limits.members_per_reachable_group,
        ));
    }
    if let Some(cap) = limits.additional_physical_endpoints
        && counts.additional_physical_endpoints > cap
    {
        return Some(exceeded(
            BudgetDimension::AdditionalPhysicalEndpoints,
            counts.additional_physical_endpoints,
            cap,
        ));
    }
    if counts.simultaneous_probes_session > limits.simultaneous_probes_session {
        return Some(exceeded(
            BudgetDimension::SimultaneousProbesSession,
            counts.simultaneous_probes_session,
            limits.simultaneous_probes_session,
        ));
    }
    if counts.max_simultaneous_probes_per_host_key > limits.simultaneous_probes_per_host_key {
        return Some(exceeded(
            BudgetDimension::SimultaneousProbesPerHostKey,
            counts.max_simultaneous_probes_per_host_key,
            limits.simultaneous_probes_per_host_key,
        ));
    }
    if counts.effective_route_model_bytes > limits.effective_route_model_bytes {
        return Some(exceeded(
            BudgetDimension::EffectiveRouteModelBytes,
            counts.effective_route_model_bytes,
            limits.effective_route_model_bytes,
        ));
    }
    if let Some(cap) = limits.input_bytes
        && counts.input_bytes > cap
    {
        return Some(exceeded(
            BudgetDimension::InputBytes,
            counts.input_bytes,
            cap,
        ));
    }
    if counts.final_outbounds > limits.final_outbounds {
        return Some(exceeded(
            BudgetDimension::FinalOutbounds,
            counts.final_outbounds,
            limits.final_outbounds,
        ));
    }
    if counts.final_config_bytes > limits.final_config_bytes {
        return Some(exceeded(
            BudgetDimension::FinalConfigBytes,
            counts.final_config_bytes,
            limits.final_config_bytes,
        ));
    }
    None
}

const fn exceeded(dimension: BudgetDimension, actual: u64, allowed: u64) -> BudgetViolation {
    BudgetViolation {
        dimension,
        actual: Some(actual),
        allowed,
        overflow: false,
    }
}

const fn left_out_from_violation(
    candidate: usize,
    violation: BudgetViolation,
) -> BudgetLeftOutCandidate {
    BudgetLeftOutCandidate {
        candidate,
        reason: BudgetLeftOutReason::Budget,
        dimension: violation.dimension,
        actual: violation.actual,
        allowed: violation.allowed,
        overflow: violation.overflow,
    }
}

fn budget_to_policy_for_validation(err: BudgetError) -> PolicyError {
    match err {
        BudgetError::Policy(policy_err) => policy_err,
        BudgetError::Overflow { .. } | BudgetError::Exceeded { .. } => {
            PolicyError::Code(PolicyErrorCode::PolicyBudgetExceeded)
        }
    }
}

fn validate_request_structure(request: &PolicyBudgetRequest) -> Result<(), PolicyError> {
    if request.extra_configs.len() > MAX_BUDGET_ITEMS
        || request.direct_policy_servers.len() > MAX_BUDGET_ITEMS
        || request.reachable_groups.len() > MAX_BUDGET_ITEMS
        || request.policy_servers.len() > MAX_BUDGET_ITEMS
        || request.helpers.len() > MAX_BUDGET_ITEMS
        || request.recovery_candidates.len() > MAX_BUDGET_ITEMS
    {
        return Err(PolicyError::InvalidField("requestItems"));
    }
    if !request.policy_active
        && (!request.direct_policy_servers.is_empty()
            || !request.reachable_groups.is_empty()
            || !request.policy_servers.is_empty()
            || request
                .helpers
                .iter()
                .any(|h| h.kind == BudgetHelperKind::PolicyBlock)
            || request
                .recovery_candidates
                .iter()
                .any(|c| !c.policy_servers.is_empty() || !c.reachable_groups.is_empty()))
    {
        return Err(PolicyError::InvalidField("policyActive"));
    }

    if let Some(input) = &request.primary_config {
        validate_budget_input(input)?;
    }
    if let Some(input) = &request.effective_route_model {
        validate_budget_input(input)?;
    }
    for input in &request.extra_configs {
        validate_budget_input(input)?;
    }
    for server in &request.direct_policy_servers {
        server.validate()?;
    }
    for group in &request.reachable_groups {
        validate_reachable_group(group)?;
    }
    let mut seen_server_items = BTreeSet::new();
    for item in &request.policy_servers {
        item.server.validate()?;
        if !seen_server_items.insert(&item.server) {
            return Err(PolicyError::InvalidField("policyServers"));
        }
        if let Some(input) = &item.config {
            validate_budget_input(input)?;
        }
    }
    for helper in &request.helpers {
        if let Some(input) = &helper.input {
            validate_budget_input(input)?;
        }
    }
    if let Some(probes) = &request.probes {
        if probes.host_key_probes.len() > MAX_BUDGET_ITEMS {
            return Err(PolicyError::InvalidField("hostKeyProbes"));
        }
        for demand in &probes.host_key_probes {
            normalize_probe_host_key(&demand.host_key)?;
        }
    }
    for cand in &request.recovery_candidates {
        if let Some(id) = &cand.id {
            validate_id(id, "candidateId")?;
        }
        if cand.assembled_config.is_some() && cand.outbound_payload.is_some() {
            return Err(PolicyError::InvalidField("assembledConfig"));
        }
        if cand.policy_servers.len() > MAX_BUDGET_ITEMS
            || cand.reachable_groups.len() > MAX_BUDGET_ITEMS
        {
            return Err(PolicyError::InvalidField("recoveryCandidates"));
        }
        if let Some(input) = &cand.config_input {
            validate_budget_input(input)?;
        }
        if let Some(input) = &cand.route_model_input {
            validate_budget_input(input)?;
        }
        for server in &cand.policy_servers {
            server.validate()?;
        }
        for group in &cand.reachable_groups {
            validate_reachable_group(group)?;
        }
    }
    Ok(())
}

fn record_budget_input<'a>(
    input: &'a BudgetInput,
    storage_sizes: &mut BTreeMap<String, u64>,
    input_cap: u64,
) -> Result<(Option<&'a str>, u64), BudgetError> {
    let bytes = input
        .payload
        .serialized_bytes(BudgetDimension::InputBytes, input_cap)?;
    if let Some(id) = input.shared_storage_id.as_deref() {
        if let Some(&existing) = storage_sizes.get(id) {
            if existing != bytes {
                return Err(BudgetError::Policy(PolicyError::InvalidField(
                    "sharedStorageId",
                )));
            }
        } else {
            storage_sizes.insert(id.to_owned(), bytes);
        }
        Ok((Some(id), bytes))
    } else {
        Ok((None, bytes))
    }
}

fn validate_budget_input(input: &BudgetInput) -> Result<(), PolicyError> {
    if let Some(id) = &input.shared_storage_id {
        validate_id(id, "sharedStorageId")?;
    }
    Ok(())
}

fn validate_reachable_group(group: &ReachablePolicyGroupInput) -> Result<(), PolicyError> {
    validate_id(&group.group_id, "groupId")?;
    if group.members.len() > MAX_BUDGET_ITEMS {
        return Err(PolicyError::InvalidField("members"));
    }
    let mut seen_members = BTreeSet::new();
    for member in &group.members {
        member.validate()?;
        if !seen_members.insert(member) {
            return Err(PolicyError::InvalidField("members"));
        }
    }
    Ok(())
}

fn extract_json_outbound_count(
    payload: Option<&BudgetPayload>,
    field: &'static str,
) -> Result<Option<u64>, PolicyError> {
    let Some(BudgetPayload::Json { value }) = payload else {
        return Ok(None);
    };
    let Some(outbounds) = value.as_object().and_then(|obj| obj.get("outbounds")) else {
        return Ok(None);
    };
    let arr = outbounds
        .as_array()
        .ok_or(PolicyError::InvalidField(field))?;
    Ok(Some(arr.len() as u64))
}

fn derive_base_outbounds(
    base_config: Option<&BudgetPayload>,
    explicit: Option<u64>,
    config_field: &'static str,
    outbounds_field: &'static str,
) -> Result<u64, PolicyError> {
    let from_json = extract_json_outbound_count(base_config, config_field)?;
    match (from_json, explicit) {
        (Some(json_count), Some(exp)) if json_count != exp => {
            Err(PolicyError::InvalidField(outbounds_field))
        }
        (Some(json_count), _) => Ok(json_count),
        (None, Some(exp)) => Ok(exp),
        (None, None) => Ok(0),
    }
}

fn normalize_probe_host_key(raw: &str) -> Result<String, PolicyError> {
    if raw.is_empty()
        || raw.len() > MAX_POLICY_MATCHER_BYTES
        || raw.chars().any(|c| c.is_control() || c.is_whitespace())
    {
        return Err(PolicyError::InvalidField("hostKey"));
    }
    let unwrapped = raw
        .strip_prefix('[')
        .and_then(|rest| rest.strip_suffix(']'))
        .unwrap_or(raw);
    if unwrapped.is_empty() {
        return Err(PolicyError::InvalidField("hostKey"));
    }
    if let Ok(ip) = unwrapped.parse::<IpAddr>() {
        let canonical = match ip {
            IpAddr::V4(v4) => IpAddr::V4(v4),
            IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(IpAddr::V6(v6), IpAddr::V4),
        };
        return Ok(canonical.to_string());
    }
    let lowered = raw.to_lowercase();
    let trimmed = lowered.strip_suffix('.').unwrap_or(&lowered);
    if trimmed.is_empty() {
        return Err(PolicyError::InvalidField("hostKey"));
    }
    Ok(trimmed.to_owned())
}
