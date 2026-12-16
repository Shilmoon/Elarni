//! Allowlisted portable Happ profile projection, loss preview, consent gating,
//! structural ordering proof, and legacy round-trip verification
//! (PER_RULE_ROUTING_PLAN §§3.3, 3.5, 3.8, 4.2 PR 05, 8).

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use base64::{Engine as _, engine::general_purpose};
use serde::{Deserialize, Deserializer, Serialize, Serializer, de};
use serde_json::{Map, Value};
use thiserror::Error;
use url::Url;

use crate::dns_names::{DnsName, canonical_query_name, parse_dns_name};
use crate::model::{RouteAction, RouteModel, RouteRule};
use crate::policy::{
    MAX_POLICY_MATCHER_BYTES, MAX_POLICY_RULES, ManagedListState, ManagedSourcesContext,
    PolicyError, PolicyErrorCode, PolicyRule, PolicyTarget, ROUTING_POLICY_VERSION, RoutingPolicy,
    ValidationMode, deserialize_object, deserialize_unique_map, ensure_limit,
    materialize_routing_policy, normalize_domain_matcher, normalize_ip_matcher, some_non_null,
    some_string_enum, validate_id, validate_managed_source_id,
};
use crate::routing::{
    DNS_LOOKUPS_VERSION, DnsLookups, DnsType, DomainStrategy, HappRoutingProfile, MAX_DNS_HOSTS,
    MAX_DNS_LOOKUPS, MAX_MANAGED_SOURCES, MAX_ROUTE_MODEL_BYTES, MAX_ROUTING_INPUT_BYTES,
    MAX_ROUTING_TARGETS, MAX_SYSTEM_DNS_NAMES, MAX_URL_BYTES, ManagedDestination, ManagedSource,
    RouteOrder, RoutingError, RoutingImport, checked_dns_policy_target_count, decode_routing,
    deduplicate, dns_site, encoded_json_len, merge_dns_managed_list, merge_managed_routing,
    negation_beside_code, preferred_ip, profile_field_names, punycode_site, serialize_text_bool,
    validate_effective_targets, validate_persisted_managed_domains, without_system_dns,
};

const MAX_RESTRICTED_URLS: usize = 1_024;
const MAX_PROFILE_NAME_BYTES: usize = 128;
const ELARNI_ROUTING_ADD_PREFIX: &str = "elarni://routing/add/";

macro_rules! string_enum {
    ($(#[$meta:meta])* pub enum $name:ident { $($(#[$vmeta:meta])* $variant:ident => $wire:literal),+ $(,)? }) => {
        $(#[$meta])*
        #[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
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
    /// Whether to preview exportability/loss or emit the portable Happ payload.
    pub enum ExportMode { Preview => "preview", Export => "export" }
}
string_enum! {
    /// Wire encoding of the exported portable Happ profile.
    #[derive(Default)]
    pub enum ExportFormat { #[default] Json => "json", Base64 => "base64" }
}
string_enum! {
    /// High-level outcome of [`export_routing_profile`].
    pub enum ExportStatus {
        Preview => "preview",
        Exported => "exported",
        ConsentRequired => "consentRequired",
        NotRepresentable => "notRepresentable",
    }
}
string_enum! {
    /// Secret-free refusal reason for non-representable or unconsented portable exports.
    pub enum ExportRefusalReason {
        UnsafeRuleOrdering => "unsafeRuleOrdering",
        ManagedSnapshotMissing => "managedSnapshotMissing",
        ManagedSnapshotConsentRequired => "managedSnapshotConsentRequired",
        LossConsentRequired => "lossConsentRequired",
        UnknownManagedList => "unknownManagedList",
        SensitiveUrl => "sensitiveUrl",
        UnsafeProfileName => "unsafeProfileName",
        UnsupportedSelector => "unsupportedSelector",
        DnsOverlapUnsafe => "dnsOverlapUnsafe",
        SizeLimitExceeded => "sizeLimitExceeded",
        RoundTripMismatch => "roundTripMismatch",
    }
}

/// Closed wire representation of a managed list's materialized state (ready vs missing).
#[derive(Clone, Eq, PartialEq, Serialize)]
#[serde(
    tag = "state",
    rename_all = "camelCase",
    rename_all_fields = "camelCase"
)]
pub enum ExportManagedListState {
    Ready { domains: Vec<String> },
    Missing,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RawExportManagedListState {
    state: String,
    #[serde(default, deserialize_with = "some_non_null")]
    domains: Option<Vec<String>>,
}

impl<'de> Deserialize<'de> for ExportManagedListState {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw: RawExportManagedListState = deserialize_object(deserializer)?;
        match raw.state.as_str() {
            "ready" => Ok(Self::Ready {
                domains: raw
                    .domains
                    .ok_or_else(|| de::Error::missing_field("domains"))?,
            }),
            "missing" if raw.domains.is_none() => Ok(Self::Missing),
            "missing" => Err(de::Error::custom("unexpected field for missing list state")),
            other => Err(de::Error::unknown_variant(other, &["ready", "missing"])),
        }
    }
}

impl fmt::Debug for ExportManagedListState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Ready { domains } => {
                write!(f, "ExportManagedListState::Ready(len={})", domains.len())
            }
            Self::Missing => f.write_str("ExportManagedListState::Missing"),
        }
    }
}

impl From<ManagedListState> for ExportManagedListState {
    fn from(v: ManagedListState) -> Self {
        match v {
            ManagedListState::Ready(domains) => Self::Ready { domains },
            ManagedListState::Missing => Self::Missing,
        }
    }
}

impl From<&ManagedListState> for ExportManagedListState {
    fn from(v: &ManagedListState) -> Self {
        match v {
            ManagedListState::Ready(d) => Self::Ready { domains: d.clone() },
            ManagedListState::Missing => Self::Missing,
        }
    }
}

impl From<ExportManagedListState> for ManagedListState {
    fn from(v: ExportManagedListState) -> Self {
        match v {
            ExportManagedListState::Ready { domains } => Self::Ready(domains),
            ExportManagedListState::Missing => Self::Missing,
        }
    }
}

/// Recursive JSON value that rejects duplicate keys in any nested object.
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

/// Input Happ routing profile for [`ExportRoutingRequest`].
///
/// Strictly requires a JSON object without duplicate keys or positional arrays, counts and
/// discards unknown top-level keys, and enforces non-null string-only wire types on known fields.
#[derive(Clone, Eq, PartialEq)]
pub struct ExportProfileInput {
    pub profile: HappRoutingProfile,
    pub(crate) stripped_unknown_fields: usize,
}

redacted_debug!(ExportProfileInput, "ExportProfileInput([REDACTED])");

impl From<HappRoutingProfile> for ExportProfileInput {
    fn from(profile: HappRoutingProfile) -> Self {
        Self {
            profile,
            stripped_unknown_fields: 0,
        }
    }
}

impl Serialize for ExportProfileInput {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let Ok(Value::Object(mut map)) = serde_json::to_value(&self.profile) else {
            return Err(serde::ser::Error::custom(
                "profile did not serialize to object",
            ));
        };
        if self.profile.name.is_none() {
            map.remove("Name");
        }
        if self.profile.last_updated.is_none() {
            map.remove("LastUpdated");
        }
        Value::Object(map).serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for ExportProfileInput {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let UniqueJsonValue(Value::Object(raw_map)) = UniqueJsonValue::deserialize(deserializer)?
        else {
            return Err(de::Error::custom("profile must be a JSON object"));
        };
        for (a, b) in [
            ("RemoteDNSIP", "RemoteDNSIp"),
            ("DomesticDNSIP", "DomesticDNSIp"),
            ("Geoipurl", "GeoipUrl"),
            ("Geositeurl", "GeositeUrl"),
            ("FakeDNS", "FakeDns"),
            ("UseChunkFiles", "useChunkFiles"),
        ] {
            if raw_map.contains_key(a) && raw_map.contains_key(b) {
                return Err(de::Error::custom("duplicate aliased profile field"));
            }
        }
        let known = profile_field_names();
        let (mut filtered, mut stripped_unknown_fields) = (Map::new(), 0usize);
        for (key, val) in raw_map {
            if known.contains(&key.as_str()) {
                if val.is_null() {
                    return Err(de::Error::custom("null is not allowed in profile fields"));
                }
                filtered.insert(key, val);
            } else {
                stripped_unknown_fields = stripped_unknown_fields.saturating_add(1);
            }
        }
        if filtered.is_empty() {
            return Err(de::Error::custom("profile has no recognized Happ fields"));
        }
        validate_profile_json_shapes(&filtered).map_err(de::Error::custom)?;
        let profile = serde_json::from_value(Value::Object(filtered)).map_err(de::Error::custom)?;
        Ok(Self {
            profile,
            stripped_unknown_fields,
        })
    }
}

fn validate_profile_json_shapes(map: &Map<String, Value>) -> Result<(), &'static str> {
    for key in [
        "RouteOrder",
        "DomainStrategy",
        "RemoteDNSType",
        "DomesticDNSType",
    ] {
        if map.get(key).is_some_and(|v| !v.is_string()) {
            return Err("profile enum field must be a string");
        }
    }
    if let Some(sources) = map.get("ManagedSources") {
        let items = sources
            .as_array()
            .ok_or("ManagedSources must be an array")?;
        for item in items {
            let obj = item
                .as_object()
                .ok_or("ManagedSources entry must be an object")?;
            if obj.values().any(Value::is_null)
                || !obj.get("destination").is_some_and(Value::is_string)
                || !obj.get("matchMode").is_some_and(Value::is_string)
            {
                return Err("invalid ManagedSources entry shape");
            }
        }
    }
    if let Some(lookups) = map.get("DnsLookups") {
        let obj = lookups.as_object().ok_or("DnsLookups must be an object")?;
        if obj.values().any(Value::is_null) {
            return Err("null is not allowed in DnsLookups");
        }
        if obj.get("Version").and_then(Value::as_u64) != Some(u64::from(DNS_LOOKUPS_VERSION)) {
            return Err("unsupported DnsLookups.Version");
        }
        let rows = obj
            .get("Resolvers")
            .and_then(Value::as_array)
            .ok_or("DnsLookups.Resolvers must be an array")?;
        for row in rows {
            let r = row
                .as_object()
                .ok_or("DnsLookups resolver must be an object")?;
            if r.values().any(Value::is_null) || !r.get("Type").is_some_and(Value::is_string) {
                return Err("invalid DnsLookups resolver shape");
            }
        }
    }
    if let Some(hosts) = map.get("DnsHosts")
        && !hosts
            .as_object()
            .is_some_and(|o| o.values().all(Value::is_string))
    {
        return Err("DnsHosts must map strings to strings");
    }
    Ok(())
}

closed_struct! {
    /// Request payload for `exportRoutingProfile` (Plan §§3.3, 3.5, 3.8).
    pub struct ExportRoutingRequest (RawExportRoutingRequest) {
        pub policy_version: u32,
        pub profile: ExportProfileInput,
        #[serde(default, skip_serializing_if = "Option::is_none", deserialize_with = "some_non_null")]
        pub policy: Option<RoutingPolicy>,
        #[serde(default, skip_serializing_if = "BTreeMap::is_empty", deserialize_with = "deserialize_unique_map")]
        pub managed_lists: BTreeMap<String, ExportManagedListState>,
        pub mode: ExportMode,
        #[serde(default)]
        pub format: ExportFormat,
        #[serde(default)]
        pub accept_loss: bool,
        #[serde(default)]
        pub allow_managed_snapshot: bool,
        #[serde(default)]
        pub hide_url: bool,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        pub restricted_urls: Vec<String>,
    }
}
redacted_debug!(
    ExportRoutingRequest,
    "ExportRoutingRequest(v{}, mode={:?}, format={:?}, has_policy={}, managed_lists={}, accept_loss={}, allow_snapshot={}, hide_url={}, restricted_urls={})",
    |s| s.policy_version,
    s.mode,
    s.format,
    s.policy.is_some(),
    s.managed_lists.len(),
    s.accept_loss,
    s.allow_managed_snapshot,
    s.hide_url,
    s.restricted_urls.len()
);

closed_struct! {
    /// Secret-free summary of projected losses and required consent gates.
    #[derive(Debug, Default)]
    pub struct ExportLossSummary (RawExportLossSummary) {
        pub has_loss: bool,
        pub downgraded_server_rules: usize,
        pub downgraded_group_rules: usize,
        pub downgraded_unavailable_rules: usize,
        pub downgraded_managed_rules: usize,
        pub snapshotted_managed_sources: usize,
        pub retained_managed_sources: usize,
        pub preserved_dns_managed_sources: usize,
        pub stripped_unknown_fields: usize,
        pub stripped_system_dns_domains: usize,
        pub requires_loss_consent: bool,
        pub requires_managed_snapshot_consent: bool,
    }
}

closed_struct! {
    /// Exported portable Happ payload emitted only after full proof, consent, and round-trip checks.
    pub struct ExportedProfilePayload (RawExportedProfilePayload) {
        pub format: ExportFormat,
        pub content: String,
        pub byte_len: usize,
    }
}
redacted_debug!(
    ExportedProfilePayload,
    "ExportedProfilePayload(format={:?}, bytes={})",
    |s| s.format,
    s.byte_len
);

/// Response payload for `exportRoutingProfile`.
#[derive(Clone, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ExportRoutingResponse {
    pub policy_version: u32,
    pub mode: ExportMode,
    pub status: ExportStatus,
    pub representable: bool,
    pub loss: ExportLossSummary,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub projected_route_order: Option<RouteOrder>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub refusal_code: Option<PolicyErrorCode>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub refusal_reason: Option<ExportRefusalReason>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exported: Option<ExportedProfilePayload>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RawExportRoutingResponse {
    policy_version: u32,
    mode: ExportMode,
    status: ExportStatus,
    representable: bool,
    loss: ExportLossSummary,
    #[serde(default, deserialize_with = "some_string_enum")]
    projected_route_order: Option<RouteOrder>,
    #[serde(default, deserialize_with = "some_non_null")]
    refusal_code: Option<PolicyErrorCode>,
    #[serde(default, deserialize_with = "some_non_null")]
    refusal_reason: Option<ExportRefusalReason>,
    #[serde(default, deserialize_with = "some_non_null")]
    exported: Option<ExportedProfilePayload>,
}

impl<'de> Deserialize<'de> for ExportRoutingResponse {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw: RawExportRoutingResponse = deserialize_object(deserializer)?;
        if raw.policy_version != ROUTING_POLICY_VERSION {
            return Err(de::Error::custom("unsupported policyVersion"));
        }
        Ok(Self {
            policy_version: raw.policy_version,
            mode: raw.mode,
            status: raw.status,
            representable: raw.representable,
            loss: raw.loss,
            projected_route_order: raw.projected_route_order,
            refusal_code: raw.refusal_code,
            refusal_reason: raw.refusal_reason,
            exported: raw.exported,
        })
    }
}
redacted_debug!(
    ExportRoutingResponse,
    "ExportRoutingResponse(v{}, mode={:?}, status={:?}, representable={}, order={:?}, refusal={:?}, exported={})",
    |s| s.policy_version,
    s.mode,
    s.status,
    s.representable,
    s.projected_route_order,
    s.refusal_reason,
    s.exported.is_some()
);

/// Strict allowlisted Happ profile serialized for portable export.
#[derive(Clone, Eq, PartialEq, Serialize)]
pub struct PortableHappProfile {
    #[serde(rename = "Name", skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(rename = "GlobalProxy", serialize_with = "serialize_text_bool")]
    pub global_proxy: bool,
    #[serde(rename = "RouteOrder")]
    pub route_order: RouteOrder,
    #[serde(rename = "RemoteDNSType")]
    pub remote_dns_type: DnsType,
    #[serde(rename = "RemoteDNSDomain", skip_serializing_if = "String::is_empty")]
    pub remote_dns_domain: String,
    #[serde(rename = "RemoteDNSIP", skip_serializing_if = "String::is_empty")]
    pub remote_dns_ip: String,
    #[serde(rename = "DomesticDNSType")]
    pub domestic_dns_type: DnsType,
    #[serde(rename = "DomesticDNSDomain", skip_serializing_if = "String::is_empty")]
    pub domestic_dns_domain: String,
    #[serde(rename = "DomesticDNSIP", skip_serializing_if = "String::is_empty")]
    pub domestic_dns_ip: String,
    #[serde(rename = "DomesticDNSDomains", skip_serializing_if = "Option::is_none")]
    pub domestic_dns_domains: Option<Vec<String>>,
    #[serde(rename = "DnsLookups", skip_serializing_if = "Option::is_none")]
    pub dns_lookups: Option<DnsLookups>,
    #[serde(rename = "Geoipurl", skip_serializing_if = "String::is_empty")]
    pub geoip_url: String,
    #[serde(rename = "Geositeurl", skip_serializing_if = "String::is_empty")]
    pub geosite_url: String,
    #[serde(rename = "DnsHosts", skip_serializing_if = "BTreeMap::is_empty")]
    pub dns_hosts: BTreeMap<String, String>,
    #[serde(rename = "BlockSites")]
    pub block_sites: Vec<String>,
    #[serde(rename = "DirectSites")]
    pub direct_sites: Vec<String>,
    #[serde(rename = "ProxySites")]
    pub proxy_sites: Vec<String>,
    #[serde(rename = "BlockIp")]
    pub block_ip: Vec<String>,
    #[serde(rename = "DirectIp")]
    pub direct_ip: Vec<String>,
    #[serde(rename = "ProxyIp")]
    pub proxy_ip: Vec<String>,
    #[serde(rename = "DomainStrategy")]
    pub domain_strategy: DomainStrategy,
    #[serde(rename = "FakeDNS", serialize_with = "serialize_text_bool")]
    pub fake_dns: bool,
    #[serde(rename = "UseChunkFiles", serialize_with = "serialize_text_bool")]
    pub use_chunk_files: bool,
    #[serde(rename = "ManagedSources", skip_serializing_if = "Vec::is_empty")]
    pub managed_sources: Vec<ManagedSource>,
}
redacted_debug!(
    PortableHappProfile,
    "PortableHappProfile(order={:?}, global_proxy={}, managed_sources={})",
    |s| s.route_order,
    s.global_proxy,
    s.managed_sources.len()
);

/// Error returned by [`export_routing_profile`].
#[derive(Clone, Copy, Debug, Eq, Error, PartialEq)]
pub enum ExportRoutingError {
    #[error(transparent)]
    Policy(#[from] PolicyError),
    #[error("routing profile is not representable for portable export: {reason:?}")]
    NotRepresentable { reason: ExportRefusalReason },
}

impl ExportRoutingError {
    pub const fn code(self) -> PolicyErrorCode {
        match self {
            Self::Policy(err) => err.code(),
            Self::NotRepresentable { .. } => PolicyErrorCode::RoutingExportNotRepresentable,
        }
    }
    pub const fn code_str(self) -> &'static str {
        self.code().as_str()
    }
    pub const fn refusal_reason(self) -> Option<ExportRefusalReason> {
        match self {
            Self::Policy(_) => None,
            Self::NotRepresentable { reason } => Some(reason),
        }
    }
}

/// Evaluates or executes an allowlisted portable Happ export without mutating any caller state.
pub fn export_routing_profile(
    request: &ExportRoutingRequest,
) -> Result<ExportRoutingResponse, ExportRoutingError> {
    if request.policy_version != ROUTING_POLICY_VERSION {
        return Err(PolicyError::UnsupportedVersion {
            field: "policyVersion",
            version: request.policy_version,
        }
        .into());
    }
    let restricted = parse_restricted_urls(&request.restricted_urls)?;
    let mut loss = ExportLossSummary {
        stripped_unknown_fields: request.profile.stripped_unknown_fields,
        ..Default::default()
    };

    let mut profile = request.profile.profile.clone();
    if profile.managed_sources.len() > MAX_MANAGED_SOURCES {
        return refuse(request.mode, loss, ExportRefusalReason::SizeLimitExceeded);
    }
    let managed_ctx = ManagedSourcesContext::from_sources(&profile.managed_sources)?;
    let has_unknown_managed_list_input = request
        .managed_lists
        .keys()
        .any(|id| !managed_ctx.routing_ids.contains(id) && !managed_ctx.dns_ids.contains(id));

    let active_policy = match &request.policy {
        Some(policy) => {
            match validate_and_normalize_policy(policy, &managed_ctx, &restricted, &mut loss)? {
                Ok(normalized) => normalized,
                Err(reason) => return refuse(request.mode, loss, reason),
            }
        }
        None => {
            let mat = materialize_routing_policy(&profile)?;
            count_downgrades(&mat.rules, &mut loss);
            mat
        }
    };
    if has_unknown_managed_list_input {
        return refuse(request.mode, loss, ExportRefusalReason::UnknownManagedList);
    }

    let outcome = project_and_verify(
        request,
        &mut profile,
        &active_policy,
        &managed_ctx,
        &restricted,
        &mut loss,
    )?;
    let (projected_route_order, wire_content) = match outcome {
        Ok(ok) => ok,
        Err(reason) => return refuse(request.mode, loss, reason),
    };

    if request.mode == ExportMode::Preview {
        return Ok(make_response(
            ExportMode::Preview,
            ExportStatus::Preview,
            true,
            loss,
            Some(projected_route_order),
            None,
            None,
        ));
    }
    if loss.requires_managed_snapshot_consent && !request.allow_managed_snapshot {
        return Ok(make_response(
            ExportMode::Export,
            ExportStatus::ConsentRequired,
            true,
            loss,
            Some(projected_route_order),
            Some(ExportRefusalReason::ManagedSnapshotConsentRequired),
            None,
        ));
    }
    if loss.requires_loss_consent && !request.accept_loss {
        return Ok(make_response(
            ExportMode::Export,
            ExportStatus::ConsentRequired,
            true,
            loss,
            Some(projected_route_order),
            Some(ExportRefusalReason::LossConsentRequired),
            None,
        ));
    }

    let byte_len = wire_content.len();
    Ok(make_response(
        ExportMode::Export,
        ExportStatus::Exported,
        true,
        loss,
        Some(projected_route_order),
        None,
        Some(ExportedProfilePayload {
            format: request.format,
            content: wire_content,
            byte_len,
        }),
    ))
}

fn make_response(
    mode: ExportMode,
    status: ExportStatus,
    representable: bool,
    loss: ExportLossSummary,
    projected_route_order: Option<RouteOrder>,
    refusal_reason: Option<ExportRefusalReason>,
    exported: Option<ExportedProfilePayload>,
) -> ExportRoutingResponse {
    ExportRoutingResponse {
        policy_version: ROUTING_POLICY_VERSION,
        mode,
        status,
        representable,
        loss,
        projected_route_order,
        refusal_code: refusal_reason.map(|_| PolicyErrorCode::RoutingExportNotRepresentable),
        refusal_reason,
        exported,
    }
}

fn refuse(
    mode: ExportMode,
    loss: ExportLossSummary,
    reason: ExportRefusalReason,
) -> Result<ExportRoutingResponse, ExportRoutingError> {
    match mode {
        ExportMode::Preview => Ok(make_response(
            ExportMode::Preview,
            ExportStatus::NotRepresentable,
            false,
            loss,
            None,
            Some(reason),
            None,
        )),
        ExportMode::Export => Err(ExportRoutingError::NotRepresentable { reason }),
    }
}

fn project_and_verify(
    request: &ExportRoutingRequest,
    profile: &mut HappRoutingProfile,
    active_policy: &RoutingPolicy,
    managed_ctx: &ManagedSourcesContext,
    restricted: &[RestrictedUrl],
    loss: &mut ExportLossSummary,
) -> Result<Result<(RouteOrder, String), ExportRefusalReason>, PolicyError> {
    if request.hide_url {
        return Ok(Err(ExportRefusalReason::SensitiveUrl));
    }
    if let Err(reason) = review_profile_name(profile, restricted)
        .and_then(|()| review_profile_urls_and_dns(profile, restricted))
        .and_then(|()| check_profile_limits_and_selectors(profile, managed_ctx, restricted))
    {
        return Ok(Err(reason));
    }
    if let Err(err) = profile.validate() {
        return match err {
            RoutingError::TooLarge => Ok(Err(ExportRefusalReason::SizeLimitExceeded)),
            RoutingError::InvalidField(field) => Err(PolicyError::InvalidField(field)),
            _ => Err(PolicyError::InvalidField("profile")),
        };
    }

    let source_by_id: BTreeMap<&str, &ManagedSource> = profile
        .managed_sources
        .iter()
        .map(|s| (s.id.as_str(), s))
        .collect();
    let mut ready_lists: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for (id, state) in &request.managed_lists {
        if let ExportManagedListState::Ready { domains } = state {
            if domains.len() > MAX_ROUTING_TARGETS {
                return Ok(Err(ExportRefusalReason::SizeLimitExceeded));
            }
            if domains
                .iter()
                .any(|d| d.is_empty() || d.len() > MAX_POLICY_MATCHER_BYTES)
            {
                return Ok(Err(ExportRefusalReason::UnsupportedSelector));
            }
            if domains
                .iter()
                .any(|d| text_has_sensitive_url(d, restricted))
            {
                return Ok(Err(ExportRefusalReason::SensitiveUrl));
            }
            match validate_persisted_managed_domains(domains, source_by_id[id.as_str()].match_mode)
            {
                Ok(validated) => {
                    ready_lists.insert(id.clone(), validated);
                }
                Err(RoutingError::TooLarge) => {
                    return Ok(Err(ExportRefusalReason::SizeLimitExceeded));
                }
                Err(_) => return Ok(Err(ExportRefusalReason::UnsupportedSelector)),
            }
        }
    }

    let builtin_buckets = normalized_builtin_buckets(profile);
    // Any downgraded (protected) managed rule must materialize statically into built-in buckets,
    // so any portable managed list appearing before it must also snapshot to preserve order.
    let last_static = active_policy.rules.iter().rposition(|rule| match rule {
        PolicyRule::Builtin { action } => {
            let (d, i) = &builtin_buckets[action_slot(*action)];
            !d.is_empty() || !i.is_empty()
        }
        PolicyRule::Custom { .. } => true,
        PolicyRule::Managed { target, .. } => project_target(target).1,
    });

    let (mut segments, mut retained_non_dns, mut protected_dns) =
        (Vec::new(), Vec::new(), Vec::new());
    for (idx, rule) in active_policy.rules.iter().enumerate() {
        match rule {
            PolicyRule::Builtin { action } => {
                let (domains, ips) = &builtin_buckets[action_slot(*action)];
                if !domains.is_empty() || !ips.is_empty() {
                    segments.push(ProjectedSegment {
                        action: *action,
                        domains: domains.clone(),
                        ips: ips.clone(),
                    });
                }
            }
            PolicyRule::Custom {
                domains,
                ips,
                target,
                ..
            } => {
                let (action, downgraded) = project_target(target);
                if downgraded && !domains.is_empty() {
                    protected_dns.push(domains.as_slice());
                }
                segments.push(ProjectedSegment {
                    action,
                    domains: domains.clone(),
                    ips: ips.clone(),
                });
            }
            PolicyRule::Managed { source_id, target } => {
                let (action, downgraded) = project_target(target);
                let is_trailing = last_static.is_none_or(|last| idx > last);
                if !downgraded && is_trailing {
                    let src = source_by_id[source_id.as_str()];
                    retained_non_dns.push(ManagedSource {
                        id: src.id.clone(),
                        url: src.url.clone(),
                        destination: action_to_managed_destination(action),
                        match_mode: src.match_mode,
                    });
                } else {
                    // Protected (Server/Group/Unavailable) or non-trailing managed lists MUST be
                    // materialized statically so a fresh recipient never loses protected rules.
                    let Some(domains) = ready_lists.get(source_id.as_str()) else {
                        return Ok(Err(ExportRefusalReason::ManagedSnapshotMissing));
                    };
                    loss.snapshotted_managed_sources =
                        loss.snapshotted_managed_sources.saturating_add(1);
                    loss.requires_managed_snapshot_consent = true;
                    if downgraded && !domains.is_empty() {
                        protected_dns.push(domains.as_slice());
                    }
                    if !domains.is_empty() {
                        segments.push(ProjectedSegment {
                            action,
                            domains: domains.clone(),
                            ips: Vec::new(),
                        });
                    }
                }
            }
        }
    }

    let mut managed_sources: Vec<ManagedSource> = profile
        .managed_sources
        .iter()
        .filter(|s| s.destination == ManagedDestination::Dns)
        .cloned()
        .collect();
    loss.preserved_dns_managed_sources = managed_sources.len();
    loss.retained_managed_sources = retained_non_dns.len();
    managed_sources.extend(retained_non_dns.iter().cloned());

    if let Some(lookups) = &profile.dns_lookups
        && let Some(raw_system) = &lookups.system_domains
        && !raw_system.is_empty()
    {
        loss.stripped_system_dns_domains = raw_system.len();
        loss.requires_loss_consent = true;
        loss.has_loss = true;
        if !protected_dns.is_empty() {
            let parsed: Vec<DnsName> = raw_system
                .iter()
                .filter_map(|name| parse_dns_name(name))
                .collect();
            if has_system_dns_overlap(&protected_dns, &parsed) {
                return Ok(Err(ExportRefusalReason::DnsOverlapUnsafe));
            }
        }
    }
    loss.has_loss = loss.requires_loss_consent || loss.requires_managed_snapshot_consent;

    let runs = match collapse_and_prove_order(&segments) {
        Ok(runs) => runs,
        Err(reason) => return Ok(Err(reason)),
    };
    let preferred = active_policy.route_order().unwrap_or(profile.route_order);
    let projected_order = derive_projected_route_order(&runs, preferred);
    if managed_sources.len() > MAX_MANAGED_SOURCES {
        return Ok(Err(ExportRefusalReason::SizeLimitExceeded));
    }

    let portable = build_portable_profile(profile, projected_order, &runs, managed_sources);
    let wire_content = match encode_and_check_size(&portable, request.format) {
        Ok(content) => content,
        Err(reason) => return Ok(Err(reason)),
    };
    let mut expected_profile = profile.clone();
    expected_profile.without_system_dns();
    let expected_base = match expected_profile.to_route_model() {
        Ok(model) => model,
        Err(RoutingError::TooLarge) => return Ok(Err(ExportRefusalReason::SizeLimitExceeded)),
        Err(_) => return Ok(Err(ExportRefusalReason::RoundTripMismatch)),
    };
    if let Err(reason) = verify_legacy_round_trip(
        &wire_content,
        &portable,
        &segments,
        &retained_non_dns,
        &ready_lists,
        &expected_base,
    ) {
        return Ok(Err(reason));
    }
    Ok(Ok((projected_order, wire_content)))
}

fn build_portable_profile(
    profile: &HappRoutingProfile,
    route_order: RouteOrder,
    runs: &[ProjectedSegment],
    managed_sources: Vec<ManagedSource>,
) -> PortableHappProfile {
    let mut buckets: [(Vec<String>, Vec<String>); 3] = Default::default();
    for run in runs {
        buckets[action_slot(run.action)] = (run.domains.clone(), run.ips.clone());
    }
    let [
        (block_sites, block_ip),
        (direct_sites, direct_ip),
        (proxy_sites, proxy_ip),
    ] = buckets;
    let dns_domain = |kind: DnsType, domain: &str| {
        if kind == DnsType::DoH {
            domain.to_owned()
        } else {
            String::new()
        }
    };
    PortableHappProfile {
        name: profile.name.clone(),
        global_proxy: profile.global_proxy,
        route_order,
        remote_dns_type: profile.remote_dns_type,
        remote_dns_domain: dns_domain(profile.remote_dns_type, &profile.remote_dns_domain),
        remote_dns_ip: preferred_ip(&profile.remote_dns_ip, &profile.legacy_remote_dns).to_owned(),
        domestic_dns_type: profile.domestic_dns_type,
        domestic_dns_domain: dns_domain(profile.domestic_dns_type, &profile.domestic_dns_domain),
        domestic_dns_ip: preferred_ip(&profile.domestic_dns_ip, &profile.legacy_domestic_dns)
            .to_owned(),
        domestic_dns_domains: profile.domestic_dns_domains.clone(),
        dns_lookups: profile.dns_lookups.clone().map(|mut lookups| {
            lookups.system_domains = None;
            for row in &mut lookups.resolvers {
                if row.kind == DnsType::DoU {
                    row.url.clear();
                }
            }
            lookups
        }),
        geoip_url: profile.geoip_url.clone(),
        geosite_url: profile.geosite_url.clone(),
        dns_hosts: profile.dns_hosts.clone(),
        block_sites,
        direct_sites,
        proxy_sites,
        block_ip,
        direct_ip,
        proxy_ip,
        domain_strategy: profile.domain_strategy,
        fake_dns: profile.fake_dns,
        use_chunk_files: profile.use_chunk_files,
        managed_sources,
    }
}

fn encode_and_check_size(
    portable: &PortableHappProfile,
    format: ExportFormat,
) -> Result<String, ExportRefusalReason> {
    let json_len =
        encoded_json_len(portable).map_err(|_| ExportRefusalReason::RoundTripMismatch)?;
    if json_len > MAX_ROUTING_INPUT_BYTES {
        return Err(ExportRefusalReason::SizeLimitExceeded);
    }
    let json_content =
        serde_json::to_string(portable).map_err(|_| ExportRefusalReason::RoundTripMismatch)?;
    let wire = match format {
        ExportFormat::Json => json_content,
        ExportFormat::Base64 => format!(
            "{ELARNI_ROUTING_ADD_PREFIX}{}",
            general_purpose::STANDARD.encode(json_content.as_bytes())
        ),
    };
    if wire.len() > MAX_ROUTING_INPUT_BYTES {
        return Err(ExportRefusalReason::SizeLimitExceeded);
    }
    Ok(wire)
}

#[derive(Clone)]
struct ProjectedSegment {
    action: RouteAction,
    domains: Vec<String>,
    ips: Vec<String>,
}

struct RestrictedUrl {
    raw_lower: String,
    unreserved_lower: String,
    parsed: Option<NormalizedUrlKey>,
}

#[derive(Eq, PartialEq)]
struct NormalizedUrlKey {
    scheme: String,
    host: String,
    port: Option<u16>,
    path: String,
    query: Option<String>,
    query_pairs: Vec<(String, String)>,
}

fn decode_unreserved_percent(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let (Some(hi), Some(lo)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2]))
        {
            let b = (hi << 4) | lo;
            if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
                out.push(b as char);
            } else {
                out.push('%');
                out.push(bytes[i + 1].to_ascii_uppercase() as char);
                out.push(bytes[i + 2].to_ascii_uppercase() as char);
            }
            i += 3;
            continue;
        }
        let ch = input[i..].chars().next().expect("valid utf8 boundary");
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn normalize_url_path(raw_path: &str) -> String {
    let decoded = decode_unreserved_percent(raw_path);
    let mut stack: Vec<&str> = Vec::new();
    for seg in decoded.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                stack.pop();
            }
            other => stack.push(other),
        }
    }
    if stack.is_empty() {
        "/".to_owned()
    } else {
        format!("/{}", stack.join("/")).to_ascii_lowercase()
    }
}

fn normalized_url_key(url: &Url) -> Option<NormalizedUrlKey> {
    let query = url
        .query()
        .filter(|q| !q.is_empty())
        .map(|q| decode_unreserved_percent(q).to_ascii_lowercase());
    let query_pairs = if query.is_some() {
        url.query_pairs()
            .map(|(k, v)| {
                (
                    decode_unreserved_percent(&k).to_ascii_lowercase(),
                    decode_unreserved_percent(&v).to_ascii_lowercase(),
                )
            })
            .collect()
    } else {
        Vec::new()
    };
    Some(NormalizedUrlKey {
        scheme: url.scheme().to_ascii_lowercase(),
        host: url.host_str()?.trim_end_matches('.').to_ascii_lowercase(),
        port: url.port_or_known_default(),
        path: normalize_url_path(url.path()),
        query,
        query_pairs,
    })
}

fn parse_restricted_urls(raw_urls: &[String]) -> Result<Vec<RestrictedUrl>, PolicyError> {
    ensure_limit("restrictedUrls", raw_urls.len(), MAX_RESTRICTED_URLS)?;
    raw_urls
        .iter()
        .map(|raw| {
            let trimmed = raw.trim();
            if trimmed.is_empty() || raw.len() > MAX_URL_BYTES || raw.chars().any(char::is_control)
            {
                return Err(PolicyError::InvalidField("restrictedUrls"));
            }
            Ok(RestrictedUrl {
                raw_lower: trimmed.to_ascii_lowercase(),
                unreserved_lower: decode_unreserved_percent(trimmed).to_ascii_lowercase(),
                parsed: Url::parse(trimmed)
                    .ok()
                    .and_then(|u| normalized_url_key(&u)),
            })
        })
        .collect()
}

fn percent_decode_lossy(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let (Some(hi), Some(lo)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2]))
        {
            out.push((hi << 4) | lo);
            i += 3;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn is_embedded_boundary_byte(b: u8) -> bool {
    matches!(b, b')' | b']' | b'\'' | b',' | b';')
}

fn key_matches_restricted(c: &NormalizedUrlKey, res: &NormalizedUrlKey, embedded: bool) -> bool {
    let path_matches = res.path == "/"
        || c.path == res.path
        || c.path.strip_prefix(&res.path).is_some_and(|rest| {
            rest.starts_with('/')
                || (embedded
                    && rest
                        .as_bytes()
                        .first()
                        .is_some_and(|&b| is_embedded_boundary_byte(b)))
        });
    if !(c.scheme == res.scheme && c.host == res.host && c.port == res.port && path_matches) {
        return false;
    }
    if res.query.is_none() || c.query == res.query {
        return true;
    }
    if embedded
        && let (Some(cq), Some(rq)) = (&c.query, &res.query)
        && cq
            .strip_prefix(rq.as_str())
            .and_then(|rest| rest.as_bytes().first())
            .is_some_and(|&b| is_embedded_boundary_byte(b))
    {
        return true;
    }
    !res.query_pairs.is_empty()
        && res.query_pairs.iter().all(|(rk, rv)| {
            c.query_pairs.iter().any(|(ck, cv)| {
                ck == rk
                    && (cv == rv
                        || (embedded
                            && cv
                                .strip_prefix(rv.as_str())
                                .and_then(|rest| rest.as_bytes().first())
                                .is_some_and(|&b| is_embedded_boundary_byte(b))))
            })
        })
}

fn key_is_restricted(c: &NormalizedUrlKey, restricted: &[RestrictedUrl], embedded: bool) -> bool {
    restricted.iter().any(|r| {
        r.parsed
            .as_ref()
            .is_some_and(|res| key_matches_restricted(c, res, embedded))
    })
}

fn url_is_restricted(raw: &str, parsed: Option<&Url>, restricted: &[RestrictedUrl]) -> bool {
    if restricted.is_empty() {
        return false;
    }
    let trimmed = raw.trim();
    let trimmed_lower = trimmed.to_ascii_lowercase();
    let unreserved_lower = if trimmed.contains('%') {
        Some(decode_unreserved_percent(trimmed).to_ascii_lowercase())
    } else {
        None
    };
    let cand_key = parsed.and_then(normalized_url_key);
    restricted.iter().any(|r| {
        trimmed_lower == r.raw_lower
            || unreserved_lower
                .as_deref()
                .is_some_and(|u| u == r.unreserved_lower)
            || matches!(
                (&cand_key, &r.parsed),
                (Some(c), Some(res)) if key_matches_restricted(c, res, false)
            )
    })
}

fn is_credential_param_name(name: &str) -> bool {
    let compact: String = decode_unreserved_percent(name)
        .chars()
        .filter(|c| !matches!(c, '_' | '-'))
        .map(|c| c.to_ascii_lowercase())
        .collect();
    matches!(
        compact.as_str(),
        "token"
            | "accesstoken"
            | "authtoken"
            | "idtoken"
            | "refreshtoken"
            | "sessiontoken"
            | "bearertoken"
            | "apikey"
            | "key"
            | "secret"
            | "secretkey"
            | "clientsecret"
            | "privatekey"
            | "signingkey"
            | "password"
            | "passwd"
            | "pwd"
            | "pass"
            | "passphrase"
            | "auth"
            | "authorization"
            | "credential"
            | "credentials"
            | "cred"
            | "signature"
            | "sig"
            | "xamzsignature"
            | "xamzcredential"
            | "xamzsecuritytoken"
            | "xgoogsignature"
            | "session"
            | "sessionid"
            | "sid"
            | "jwt"
            | "cookie"
            | "userinfo"
            | "username"
            | "user"
            | "login"
    ) || compact.ends_with("token")
        || compact.ends_with("secret")
        || compact.ends_with("password")
        || compact.ends_with("passwd")
        || compact.ends_with("apikey")
        || compact.ends_with("signature")
        || compact.ends_with("credential")
}

fn query_like_has_credentials(raw: &str) -> bool {
    raw.split(['&', ';']).any(|pair| {
        let key = pair.split_once('=').map_or(pair, |(k, _)| k).trim();
        !key.is_empty() && is_credential_param_name(key)
    })
}

fn url_has_credentials(raw: &str, parsed: Option<&Url>) -> bool {
    if has_authority_at_sign(raw) || raw.contains('\\') {
        return true;
    }
    if let Some(url) = parsed {
        if !url.username().is_empty() || url.password().is_some() {
            return true;
        }
        if url.query_pairs().any(|(k, _)| is_credential_param_name(&k)) {
            return true;
        }
        if url.query().is_some_and(query_like_has_credentials) {
            return true;
        }
        if url
            .fragment()
            .is_some_and(|f| query_like_has_credentials(f) || has_authority_at_sign(f))
        {
            return true;
        }
    } else if let Some((_, tail)) = raw.split_once('?')
        && query_like_has_credentials(tail)
    {
        return true;
    }
    false
}

fn has_authority_at_sign(raw: &str) -> bool {
    raw.split_once("://").is_some_and(|(_, after)| {
        after[..after.find(['/', '?', '#']).unwrap_or(after.len())].contains('@')
    })
}

fn scheme_start_before(bytes: &[u8], sep: usize) -> usize {
    let mut start = sep;
    while start > 0 {
        let b = bytes[start - 1];
        if b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.') {
            start -= 1;
        } else {
            break;
        }
    }
    start
}

fn check_single_url_candidate(
    cand: &str,
    restricted: &[RestrictedUrl],
    check_nested: bool,
) -> bool {
    let parsed = Url::parse(cand).ok();
    if url_has_credentials(cand, parsed.as_ref()) {
        return true;
    }
    if let Some(url) = parsed.as_ref() {
        if !restricted.is_empty()
            && normalized_url_key(url).is_some_and(|key| key_is_restricted(&key, restricted, true))
        {
            return true;
        }
        if check_nested && url_has_nested_sensitive(url, restricted) {
            return true;
        }
    }
    false
}

/// Finds bounded enclosing punctuation cut points (unmatched `)` / `]` after authority/IPv6,
/// closing `'`, `,`, `;`) so URLs embedded like `EU(https://...)-backup` or
/// `EU[https://[::1]/...]-backup` are still detected without truncating IPv6 brackets or
/// apostrophes in userinfo, in a single linear pass.
fn enclosed_url_cut_points(current: &str, after_sep: usize) -> [Option<usize>; 7] {
    let authority_end = current[after_sep..]
        .find(['/', '?', '#'])
        .map_or(current.len(), |off| after_sep + off);
    let host_start = current[after_sep..authority_end]
        .rfind('@')
        .map_or(after_sep, |off| after_sep + off + 1);
    let ipv6_end = if current[host_start..].starts_with('[') {
        current[host_start..authority_end]
            .find(']')
            .map_or(host_start, |off| host_start + off + 1)
    } else {
        host_start
    };

    let first_paren = current[after_sep..].find(')').map(|off| after_sep + off);
    let mut unmatched_paren = None;
    let mut paren_depth = 0usize;
    let mut unmatched_bracket = None;
    let mut bracket_depth = 0usize;
    let mut first_quote = None;
    let mut last_quote = None;
    let mut first_comma = None;
    let mut first_semicolon = None;

    for (rel, b) in current[host_start..].bytes().enumerate() {
        let idx = host_start + rel;
        match b {
            b'(' => paren_depth = paren_depth.saturating_add(1),
            b')' => {
                if paren_depth > 0 {
                    paren_depth -= 1;
                } else if unmatched_paren.is_none() {
                    unmatched_paren = Some(idx);
                }
            }
            b'[' if idx >= ipv6_end => bracket_depth = bracket_depth.saturating_add(1),
            b']' if idx >= ipv6_end => {
                if bracket_depth > 0 {
                    bracket_depth -= 1;
                } else if unmatched_bracket.is_none() {
                    unmatched_bracket = Some(idx);
                }
            }
            b'\'' => {
                if first_quote.is_none() {
                    first_quote = Some(idx);
                }
                last_quote = Some(idx);
            }
            b',' if first_comma.is_none() => first_comma = Some(idx),
            b';' if first_semicolon.is_none() => first_semicolon = Some(idx),
            _ => {}
        }
    }

    [
        unmatched_paren,
        first_paren.filter(|&p| Some(p) != unmatched_paren),
        unmatched_bracket,
        first_quote,
        last_quote.filter(|&q| Some(q) != first_quote),
        first_comma,
        first_semicolon,
    ]
}

/// Evaluates a candidate URL slice (with its full scheme and trimmed scheme prefix), preserving
/// RFC 3986 characters such as `[ipv6]` brackets and apostrophes before iteratively peeling
/// trailing enclosing punctuation (`'`, `)`, `]`, `,`, `;`, `.`) and checking enclosed boundaries.
fn check_url_candidate_variants(
    candidate: &str,
    scheme_end: usize,
    restricted: &[RestrictedUrl],
    check_nested: bool,
) -> bool {
    const TRAILING_WRAPPERS: [char; 6] = ['\'', ')', ']', ',', ';', '.'];
    let scheme_part = &candidate[..scheme_end];
    let alt_start = scheme_part
        .rfind(['-', '+', '.'])
        .filter(|&pos| pos + 1 < scheme_part.len())
        .map(|pos| pos + 1);
    for rel_start in [Some(0usize), alt_start].into_iter().flatten() {
        let after_sep = scheme_end.saturating_sub(rel_start) + 3;
        let full = &candidate[rel_start..];
        let mut current = full;
        if check_single_url_candidate(current, restricted, check_nested) {
            return true;
        }
        for _ in 0..4 {
            let Some(trimmed) = current.strip_suffix(TRAILING_WRAPPERS) else {
                break;
            };
            if trimmed.len() <= after_sep {
                break;
            }
            current = trimmed;
            if check_single_url_candidate(current, restricted, check_nested) {
                return true;
            }
        }
        let fully_trimmed = current.trim_end_matches(TRAILING_WRAPPERS);
        if fully_trimmed.len() < current.len()
            && fully_trimmed.len() > after_sep
            && check_single_url_candidate(fully_trimmed, restricted, check_nested)
        {
            return true;
        }
        if full.len() > after_sep {
            for cut in enclosed_url_cut_points(full, after_sep)
                .into_iter()
                .flatten()
            {
                if cut <= after_sep || cut >= full.len() {
                    continue;
                }
                let sliced = &full[..cut];
                if check_single_url_candidate(sliced, restricted, check_nested) {
                    return true;
                }
                let trimmed = sliced.trim_end_matches(TRAILING_WRAPPERS);
                if trimmed.len() < sliced.len()
                    && trimmed.len() > after_sep
                    && check_single_url_candidate(trimmed, restricted, check_nested)
                {
                    return true;
                }
            }
        }
    }
    false
}

/// Scans decoded path, query keys/values (both `&`- and `;`-delimited, including percent-encoded
/// inner URLs), and fragment of a parsed URL for nested restricted or credential-bearing URLs.
fn url_has_nested_sensitive(url: &Url, restricted: &[RestrictedUrl]) -> bool {
    let check_component = |raw_part: &str, decode_once: bool| -> bool {
        if raw_part.is_empty() {
            return false;
        }
        if scan_text_for_sensitive_url(raw_part, restricted, false) {
            return true;
        }
        if decode_once && raw_part.contains('%') {
            let decoded = percent_decode_lossy(raw_part);
            if decoded != raw_part && scan_text_for_sensitive_url(&decoded, restricted, false) {
                return true;
            }
        }
        false
    };

    if check_component(url.path(), true) {
        return true;
    }
    for (k, v) in url.query_pairs() {
        if check_component(&k, true) || check_component(&v, true) {
            return true;
        }
    }
    if let Some(q) = url.query()
        && q.contains(';')
    {
        for pair in q.split(['&', ';']) {
            let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
            if check_component(k, true) || check_component(v, true) {
                return true;
            }
        }
    }
    if let Some(frag) = url.fragment()
        && check_component(frag, true)
    {
        return true;
    }
    false
}

fn scan_text_for_sensitive_url(
    text: &str,
    restricted: &[RestrictedUrl],
    allow_nested: bool,
) -> bool {
    if !restricted.is_empty() {
        let lower = text.to_ascii_lowercase();
        let unreserved_lower = if text.contains('%') {
            Some(decode_unreserved_percent(text).to_ascii_lowercase())
        } else {
            None
        };
        if restricted.iter().any(|r| {
            lower.contains(&r.raw_lower)
                || unreserved_lower
                    .as_deref()
                    .is_some_and(|u| u.contains(&r.unreserved_lower))
        }) {
            return true;
        }
    }
    // Split on characters that never belong in a valid RFC 3986 URL (preserving `[ipv6]` brackets
    // and apostrophes), then scan in strictly linear time: parse the outermost URL span once and
    // any additional `://` occurrences as disjoint non-overlapping segments.
    for tok in text.split(|c: char| {
        c.is_whitespace() || c.is_control() || matches!(c, '"' | '<' | '>' | '{' | '}')
    }) {
        if !tok.contains("://") {
            continue;
        }
        let bytes = tok.as_bytes();
        let spans: Vec<(usize, usize)> = tok
            .match_indices("://")
            .map(|(sep, _)| (scheme_start_before(bytes, sep), sep))
            .collect();
        let (first_start, first_sep) = spans[0];
        if check_url_candidate_variants(
            &tok[first_start..],
            first_sep - first_start,
            restricted,
            allow_nested,
        ) {
            return true;
        }
        if spans.len() > 1 {
            for (idx, &(start, sep)) in spans.iter().enumerate() {
                let end = spans
                    .get(idx + 1)
                    .map_or(tok.len(), |&(next_start, _)| next_start.max(sep + 3));
                let seg = &tok[start..end];
                if check_url_candidate_variants(seg, sep - start, restricted, false) {
                    return true;
                }
                if idx + 1 < spans.len()
                    && seg.ends_with('=')
                    && let Some(amp) = seg.rfind(['&', ';'])
                    && amp > (sep - start) + 3
                    && check_url_candidate_variants(&seg[..amp], sep - start, restricted, false)
                {
                    return true;
                }
            }
        }
    }
    if allow_nested && text.contains('%') {
        let decoded = percent_decode_lossy(text);
        if decoded != text && scan_text_for_sensitive_url(&decoded, restricted, false) {
            return true;
        }
    }
    false
}

fn text_has_sensitive_url(text: &str, restricted: &[RestrictedUrl]) -> bool {
    scan_text_for_sensitive_url(text, restricted, true)
}

fn review_url(
    raw: &str,
    https_only: bool,
    restricted: &[RestrictedUrl],
) -> Result<(), ExportRefusalReason> {
    if raw.is_empty()
        || raw.len() > MAX_URL_BYTES
        || raw.chars().any(|c| c.is_whitespace() || c.is_control())
        || raw.contains('\\')
        || has_authority_at_sign(raw)
    {
        return Err(ExportRefusalReason::SensitiveUrl);
    }
    let parsed = Url::parse(raw).map_err(|_| ExportRefusalReason::SensitiveUrl)?;
    let scheme_ok = if https_only {
        parsed.scheme() == "https"
    } else {
        matches!(parsed.scheme(), "http" | "https")
    };
    if !scheme_ok
        || parsed.host_str().is_none()
        || url_has_credentials(raw, Some(&parsed))
        || url_is_restricted(raw, Some(&parsed), restricted)
        || url_has_nested_sensitive(&parsed, restricted)
    {
        return Err(ExportRefusalReason::SensitiveUrl);
    }
    Ok(())
}

fn review_unused_doh_url(
    raw: &str,
    restricted: &[RestrictedUrl],
) -> Result<(), ExportRefusalReason> {
    if raw.is_empty() {
        return Ok(());
    }
    if raw.len() > MAX_URL_BYTES {
        return Err(ExportRefusalReason::SensitiveUrl);
    }
    let parsed = Url::parse(raw).ok();
    if url_has_credentials(raw, parsed.as_ref())
        || url_is_restricted(raw, parsed.as_ref(), restricted)
        || text_has_sensitive_url(raw, restricted)
    {
        return Err(ExportRefusalReason::SensitiveUrl);
    }
    Ok(())
}

fn review_profile_name(
    profile: &mut HappRoutingProfile,
    restricted: &[RestrictedUrl],
) -> Result<(), ExportRefusalReason> {
    if profile.name.as_deref() == Some("") {
        profile.name = None;
    }
    let Some(name) = &profile.name else {
        return Ok(());
    };
    if name.trim().is_empty()
        || name.len() > MAX_PROFILE_NAME_BYTES
        || name.chars().any(|c| {
            c.is_control()
                || matches!(
                    c,
                    '\u{200E}' | '\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}'
                )
        })
        || text_has_sensitive_url(name, restricted)
    {
        return Err(ExportRefusalReason::UnsafeProfileName);
    }
    Ok(())
}

fn review_profile_urls_and_dns(
    profile: &mut HappRoutingProfile,
    restricted: &[RestrictedUrl],
) -> Result<(), ExportRefusalReason> {
    for url in [&profile.geoip_url, &profile.geosite_url] {
        if !url.is_empty() {
            review_url(url, false, restricted)?;
        }
    }
    for source in &profile.managed_sources {
        if source.id.len() > MAX_POLICY_MATCHER_BYTES {
            return Err(ExportRefusalReason::UnsupportedSelector);
        }
        if text_has_sensitive_url(&source.id, restricted) {
            return Err(ExportRefusalReason::SensitiveUrl);
        }
        review_url(&source.url, false, restricted)?;
    }
    profile.fill_happ_defaults();
    for ip_field in [
        &profile.remote_dns_ip,
        &profile.domestic_dns_ip,
        &profile.legacy_remote_dns,
        &profile.legacy_domestic_dns,
    ] {
        if ip_field.len() > MAX_POLICY_MATCHER_BYTES {
            return Err(ExportRefusalReason::UnsupportedSelector);
        }
        if !ip_field.is_empty() && text_has_sensitive_url(ip_field, restricted) {
            return Err(ExportRefusalReason::SensitiveUrl);
        }
    }
    for (kind, domain) in [
        (profile.remote_dns_type, profile.remote_dns_domain.as_str()),
        (
            profile.domestic_dns_type,
            profile.domestic_dns_domain.as_str(),
        ),
    ] {
        match kind {
            DnsType::DoH => review_url(domain, true, restricted)?,
            DnsType::DoU => review_unused_doh_url(domain, restricted)?,
        }
    }
    if let Some(lookups) = &profile.dns_lookups {
        for row in &lookups.resolvers {
            if row.ip.len() > MAX_POLICY_MATCHER_BYTES {
                return Err(ExportRefusalReason::UnsupportedSelector);
            }
            if !row.ip.is_empty() && text_has_sensitive_url(&row.ip, restricted) {
                return Err(ExportRefusalReason::SensitiveUrl);
            }
            match row.kind {
                DnsType::DoH => review_url(&row.url, true, restricted)?,
                DnsType::DoU => review_unused_doh_url(&row.url, restricted)?,
            }
        }
    }
    Ok(())
}

fn has_unsafe_ext_path(target: &str) -> bool {
    let bare = target.trim_start_matches('!');
    let Some(rest) = ["ext:", "ext-ip:", "ext-domain:", "ext-site:"]
        .iter()
        .find_map(|p| bare.strip_prefix(p))
    else {
        return false;
    };
    let Some((file, code)) = rest.split_once(':') else {
        return true;
    };
    file.is_empty()
        || file.starts_with('/')
        || file.contains('\\')
        || file.contains("://")
        || file
            .split('/')
            .any(|s| s.is_empty() || s == "." || s == "..")
        || code.contains(['/', '\\', ':'])
}

fn check_site_selector(t: &str) -> Result<(), ExportRefusalReason> {
    if t.is_empty()
        || t.len() > MAX_POLICY_MATCHER_BYTES
        || t.chars().any(|c| c.is_whitespace() || c.is_control())
        || crate::compiler::unreadable_geodata(t)
        || crate::compiler::invalid_regexp(t)
        || has_unsafe_ext_path(t)
    {
        return Err(ExportRefusalReason::UnsupportedSelector);
    }
    Ok(())
}

fn check_ip_selector(t: &str) -> Result<(), ExportRefusalReason> {
    if t.is_empty()
        || t.len() > MAX_POLICY_MATCHER_BYTES
        || t.chars().any(|c| c.is_whitespace() || c.is_control())
        || crate::compiler::unreadable_geodata(t)
        || has_unsafe_ext_path(t)
        || !crate::compiler::valid_ip_target(t)
    {
        return Err(ExportRefusalReason::UnsupportedSelector);
    }
    Ok(())
}

fn check_profile_limits_and_selectors(
    profile: &HappRoutingProfile,
    managed_ctx: &ManagedSourcesContext,
    restricted: &[RestrictedUrl],
) -> Result<(), ExportRefusalReason> {
    if profile.dns_hosts.len() > MAX_DNS_HOSTS
        || profile
            .raw_target_count()
            .is_none_or(|n| n > MAX_ROUTING_TARGETS)
    {
        return Err(ExportRefusalReason::SizeLimitExceeded);
    }
    for s in profile
        .block_sites
        .iter()
        .chain(&profile.direct_sites)
        .chain(&profile.proxy_sites)
    {
        if s.is_empty() || s.len() > MAX_POLICY_MATCHER_BYTES {
            return Err(ExportRefusalReason::UnsupportedSelector);
        }
        if text_has_sensitive_url(s, restricted) {
            return Err(ExportRefusalReason::SensitiveUrl);
        }
        check_site_selector(s)?;
    }
    for ip in profile
        .block_ip
        .iter()
        .chain(&profile.direct_ip)
        .chain(&profile.proxy_ip)
    {
        if ip.is_empty() || ip.len() > MAX_POLICY_MATCHER_BYTES {
            return Err(ExportRefusalReason::UnsupportedSelector);
        }
        if text_has_sensitive_url(ip, restricted) {
            return Err(ExportRefusalReason::SensitiveUrl);
        }
        check_ip_selector(ip)?;
    }
    let check_dns_list = |domains: &[String]| -> Result<(), ExportRefusalReason> {
        for d in domains {
            if d.is_empty() || d.len() > MAX_POLICY_MATCHER_BYTES {
                return Err(ExportRefusalReason::UnsupportedSelector);
            }
            if text_has_sensitive_url(d, restricted) {
                return Err(ExportRefusalReason::SensitiveUrl);
            }
            if !dns_site(d) {
                return Err(ExportRefusalReason::UnsupportedSelector);
            }
            check_site_selector(d)?;
        }
        Ok(())
    };
    if let Some(domains) = &profile.domestic_dns_domains {
        check_dns_list(domains)?;
    }
    if let Some(lookups) = &profile.dns_lookups
        && lookups.version == DNS_LOOKUPS_VERSION
        && lookups.resolvers.len() <= MAX_DNS_LOOKUPS
    {
        for row in &lookups.resolvers {
            if let Some(domains) = &row.domains {
                check_dns_list(domains)?;
            }
            for list_id in &row.lists {
                if list_id.is_empty() || list_id.len() > MAX_POLICY_MATCHER_BYTES {
                    return Err(ExportRefusalReason::UnknownManagedList);
                }
                if text_has_sensitive_url(list_id, restricted) {
                    return Err(ExportRefusalReason::SensitiveUrl);
                }
                if !managed_ctx.dns_ids.contains(list_id)
                    && !managed_ctx.routing_ids.contains(list_id)
                {
                    return Err(ExportRefusalReason::UnknownManagedList);
                }
            }
        }
        if let Some(system) = &lookups.system_domains {
            if system.len() > MAX_SYSTEM_DNS_NAMES {
                return Err(ExportRefusalReason::SizeLimitExceeded);
            }
            for s in system {
                if s.is_empty() || s.len() > MAX_POLICY_MATCHER_BYTES {
                    return Err(ExportRefusalReason::UnsupportedSelector);
                }
                if text_has_sensitive_url(s, restricted) {
                    return Err(ExportRefusalReason::SensitiveUrl);
                }
            }
        }
    }
    for (host, addr) in &profile.dns_hosts {
        if host.is_empty()
            || host.len() > MAX_POLICY_MATCHER_BYTES
            || addr.is_empty()
            || addr.len() > MAX_POLICY_MATCHER_BYTES
        {
            return Err(ExportRefusalReason::UnsupportedSelector);
        }
        if text_has_sensitive_url(host, restricted) || text_has_sensitive_url(addr, restricted) {
            return Err(ExportRefusalReason::SensitiveUrl);
        }
        if crate::compiler::unreadable_geodata(host)
            || crate::compiler::invalid_regexp(host)
            || has_unsafe_ext_path(host)
        {
            return Err(ExportRefusalReason::UnsupportedSelector);
        }
    }
    Ok(())
}

fn validate_and_normalize_policy(
    policy: &RoutingPolicy,
    managed_ctx: &ManagedSourcesContext,
    restricted: &[RestrictedUrl],
    loss: &mut ExportLossSummary,
) -> Result<Result<RoutingPolicy, ExportRefusalReason>, PolicyError> {
    if policy.version != ROUTING_POLICY_VERSION {
        return Err(PolicyError::UnsupportedVersion {
            field: "policy.version",
            version: policy.version,
        });
    }
    ensure_limit("rules", policy.rules.len(), MAX_POLICY_RULES)?;

    let (mut seen_builtins, mut custom_ids, mut managed_ids) =
        ([false; 3], BTreeSet::new(), BTreeSet::new());
    let (mut normalized_rules, mut total_matchers, mut deferred) =
        (Vec::with_capacity(policy.rules.len()), 0usize, None);

    for rule in &policy.rules {
        match rule {
            PolicyRule::Builtin { action } => {
                if std::mem::replace(&mut seen_builtins[action_slot(*action)], true) {
                    return Err(PolicyError::InvalidField("builtin"));
                }
                normalized_rules.push(rule.clone());
            }
            PolicyRule::Custom {
                id,
                domains,
                ips,
                target,
            } => {
                validate_id(id, "ruleId")?;
                if !custom_ids.insert(id.as_str()) {
                    return Err(PolicyError::InvalidField("ruleId"));
                }
                if domains.is_empty() && ips.is_empty() {
                    return Err(PolicyError::InvalidField("matchers"));
                }
                target.validate(ValidationMode::TrustedRepair)?;
                match total_matchers
                    .checked_add(domains.len())
                    .and_then(|n| n.checked_add(ips.len()))
                {
                    Some(n) if n <= MAX_ROUTING_TARGETS => total_matchers = n,
                    _ => {
                        deferred.get_or_insert(ExportRefusalReason::SizeLimitExceeded);
                        continue;
                    }
                }
                if deferred.is_some() {
                    continue;
                }
                if domains
                    .iter()
                    .chain(ips)
                    .any(|m| m.is_empty() || m.len() > MAX_POLICY_MATCHER_BYTES)
                {
                    deferred = Some(ExportRefusalReason::UnsupportedSelector);
                    continue;
                }
                if domains
                    .iter()
                    .chain(ips)
                    .any(|m| text_has_sensitive_url(m, restricted))
                {
                    deferred = Some(ExportRefusalReason::SensitiveUrl);
                    continue;
                }
                match normalize_export_custom_matchers(domains, ips) {
                    Ok((domains, ips)) => normalized_rules.push(PolicyRule::Custom {
                        id: id.clone(),
                        domains,
                        ips,
                        target: target.clone(),
                    }),
                    Err(reason) => deferred = Some(reason),
                }
            }
            PolicyRule::Managed { source_id, target } => {
                validate_managed_source_id(source_id)?;
                if !managed_ids.insert(source_id.as_str())
                    || managed_ctx.dns_ids.contains(source_id)
                {
                    return Err(PolicyError::InvalidField("sourceId"));
                }
                target.validate(ValidationMode::TrustedRepair)?;
                if !managed_ctx.routing_ids.contains(source_id) {
                    deferred.get_or_insert(ExportRefusalReason::UnknownManagedList);
                    continue;
                }
                normalized_rules.push(rule.clone());
            }
        }
    }
    if seen_builtins.iter().any(|present| !*present) {
        return Err(PolicyError::InvalidField("builtin"));
    }
    count_downgrades(&policy.rules, loss);
    if let Some(reason) = deferred {
        return Ok(Err(reason));
    }
    if managed_ctx
        .routing_ids
        .iter()
        .any(|id| !managed_ids.contains(id.as_str()))
    {
        return Err(PolicyError::InvalidField("managedSources"));
    }
    Ok(Ok(RoutingPolicy {
        version: policy.version,
        rules: normalized_rules,
    }))
}

fn normalize_export_custom_matchers(
    domains: &[String],
    ips: &[String],
) -> Result<(Vec<String>, Vec<String>), ExportRefusalReason> {
    let (mut norm_d, mut seen_d) = (Vec::with_capacity(domains.len()), BTreeSet::new());
    for d in domains {
        let n =
            normalize_domain_matcher(d).map_err(|_| ExportRefusalReason::UnsupportedSelector)?;
        if seen_d.insert(n.clone()) {
            norm_d.push(n);
        }
    }
    let (mut norm_i, mut seen_i) = (Vec::with_capacity(ips.len()), BTreeSet::new());
    for ip in ips {
        let n = normalize_ip_matcher(ip).map_err(|_| ExportRefusalReason::UnsupportedSelector)?;
        if seen_d.contains(&n) {
            return Err(ExportRefusalReason::UnsupportedSelector);
        }
        if seen_i.insert(n.clone()) {
            norm_i.push(n);
        }
    }
    Ok((norm_d, norm_i))
}

fn count_downgrades(rules: &[PolicyRule], loss: &mut ExportLossSummary) {
    for rule in rules {
        let (target, is_managed) = match rule {
            PolicyRule::Builtin { .. } => continue,
            PolicyRule::Custom { target, .. } => (target, false),
            PolicyRule::Managed { target, .. } => (target, true),
        };
        let downgraded = match target {
            PolicyTarget::Block | PolicyTarget::Direct | PolicyTarget::Proxy => false,
            PolicyTarget::Server { .. } => {
                loss.downgraded_server_rules += 1;
                true
            }
            PolicyTarget::Group { .. } => {
                loss.downgraded_group_rules += 1;
                true
            }
            PolicyTarget::Unavailable { .. } => {
                loss.downgraded_unavailable_rules += 1;
                true
            }
        };
        if downgraded && is_managed {
            loss.downgraded_managed_rules += 1;
        }
    }
    loss.requires_loss_consent = loss.downgraded_server_rules > 0
        || loss.downgraded_group_rules > 0
        || loss.downgraded_unavailable_rules > 0;
    loss.has_loss = loss.requires_loss_consent || loss.requires_managed_snapshot_consent;
}

fn normalized_builtin_buckets(profile: &HappRoutingProfile) -> [(Vec<String>, Vec<String>); 3] {
    let norm = |sites: &[String], ips: &[String]| {
        (
            deduplicate(&sites.iter().map(|s| punycode_site(s)).collect::<Vec<_>>()),
            deduplicate(
                &ips.iter()
                    .map(|ip| negation_beside_code(ip))
                    .collect::<Vec<_>>(),
            ),
        )
    };
    [
        norm(&profile.block_sites, &profile.block_ip),
        norm(&profile.direct_sites, &profile.direct_ip),
        norm(&profile.proxy_sites, &profile.proxy_ip),
    ]
}

fn project_target(target: &PolicyTarget) -> (RouteAction, bool) {
    match target {
        PolicyTarget::Block => (RouteAction::Block, false),
        PolicyTarget::Direct => (RouteAction::Direct, false),
        PolicyTarget::Proxy => (RouteAction::Proxy, false),
        PolicyTarget::Server { .. }
        | PolicyTarget::Group { .. }
        | PolicyTarget::Unavailable { .. } => (RouteAction::Block, true),
    }
}

fn action_to_managed_destination(action: RouteAction) -> ManagedDestination {
    match action {
        RouteAction::Block => ManagedDestination::Block,
        RouteAction::Direct => ManagedDestination::Direct,
        RouteAction::Proxy => ManagedDestination::Proxy,
    }
}

fn action_slot(action: RouteAction) -> usize {
    match action {
        RouteAction::Block => 0,
        RouteAction::Direct => 1,
        RouteAction::Proxy => 2,
    }
}

fn has_system_dns_overlap(protected: &[&[String]], system_names: &[DnsName]) -> bool {
    let ends_label = |h: &str, s: &str| h.strip_suffix(s).is_some_and(|head| head.ends_with('.'));
    let overlaps = |matcher: &str| {
        if let Some(exact) = matcher.strip_prefix("full:") {
            return canonical_query_name(exact)
                .is_none_or(|q| system_names.iter().any(|sys| sys.matches(&q)));
        }
        if let Some(suffix) = matcher.strip_prefix("domain:") {
            let suffix = suffix.strip_prefix('.').unwrap_or(suffix);
            return canonical_query_name(suffix).is_none_or(|dom| {
                system_names.iter().any(|sys| match sys {
                    DnsName::Exact(n) => n == &dom || ends_label(n, &dom),
                    DnsName::Wildcard(w) => w == &dom || ends_label(w, &dom) || ends_label(&dom, w),
                })
            });
        }
        true
    };
    protected.iter().any(|ms| ms.iter().any(|m| overlaps(m)))
}

/// Extracts Xray's two negated IP sub-matcher sets (`negCustom`, `negGeoip`) from one rule's `ips`
/// list, matching `Vendor/Xray-core/common/geodata/{rule_parser,ip_matcher}.go`.
///
/// Within a single Xray IP rule, `buildOptimizedIPMatcher` unions all negated CIDRs into one
/// reversed `IPSet` (`!(A ∪ B)`) and all negated GeoIP codes into one reversed `IPSet`
/// (`!(G1 ∪ G2)`). Merging two independent rules whose `negCustom` (or `negGeoip`) sets are both
/// non-empty and unequal would change `(!A) ∨ (!B)` into `!(A ∪ B)`.
fn ip_negation_sets(ips: &[String]) -> (BTreeSet<String>, BTreeSet<String>) {
    let (mut neg_custom, mut neg_geoip) = (BTreeSet::new(), BTreeSet::new());
    for raw in ips {
        let stripped = raw.trim_start_matches('!');
        let mut reverse = (raw.len() - stripped.len()) % 2 == 1;
        if let Some(rest) = stripped.strip_prefix("geoip:") {
            let bare = rest.trim_start_matches('!');
            reverse ^= (rest.len() - bare.len()) % 2 == 1;
            if reverse {
                neg_geoip.insert(format!("ext:geoip.dat:{}", bare.to_ascii_uppercase()));
            }
        } else if let Some(rest) = stripped
            .strip_prefix("ext:")
            .or_else(|| stripped.strip_prefix("ext-ip:"))
        {
            if let Some((file, code)) = rest.split_once(':') {
                let bare = code.trim_start_matches('!');
                reverse ^= (code.len() - bare.len()) % 2 == 1;
                if reverse {
                    neg_geoip.insert(format!("ext:{file}:{}", bare.to_ascii_uppercase()));
                }
            }
        } else if reverse {
            neg_custom.insert(canonical_cidr_key(stripped));
        }
    }
    (neg_custom, neg_geoip)
}

fn canonical_cidr_key(bare: &str) -> String {
    let (addr_str, prefix_opt) = bare
        .split_once('/')
        .map_or((bare, None), |(a, p)| (a, Some(p)));
    let Ok(parsed) = addr_str.parse::<IpAddr>() else {
        return bare.to_owned();
    };
    match (parsed, prefix_opt) {
        (IpAddr::V4(v4), None) => format!("{v4}/32"),
        (IpAddr::V4(v4), Some(p)) => p.parse::<u8>().ok().filter(|&bits| bits <= 32).map_or_else(
            || bare.to_owned(),
            |bits| {
                let mask = if bits == 0 { 0 } else { !0u32 << (32 - bits) };
                format!("{}/{bits}", Ipv4Addr::from(u32::from(v4) & mask))
            },
        ),
        (IpAddr::V6(v6), None) => format!("{v6}/128"),
        (IpAddr::V6(v6), Some(p)) => p
            .parse::<u8>()
            .ok()
            .filter(|&bits| bits <= 128)
            .map_or_else(
                || bare.to_owned(),
                |bits| {
                    let mask = if bits == 0 { 0 } else { !0u128 << (128 - bits) };
                    format!("{}/{bits}", Ipv6Addr::from(u128::from(v6) & mask))
                },
            ),
    }
}

fn collapse_and_prove_order(
    segments: &[ProjectedSegment],
) -> Result<Vec<ProjectedSegment>, ExportRefusalReason> {
    let mut runs: Vec<(ProjectedSegment, BTreeSet<String>, BTreeSet<String>)> = Vec::new();
    for seg in segments {
        if seg.domains.is_empty() && seg.ips.is_empty() {
            continue;
        }
        let (seg_neg_custom, seg_neg_geoip) = ip_negation_sets(&seg.ips);
        if let Some((last, last_neg_custom, last_neg_geoip)) = runs.last_mut()
            && last.action == seg.action
        {
            if (!last_neg_custom.is_empty()
                && !seg_neg_custom.is_empty()
                && *last_neg_custom != seg_neg_custom)
                || (!last_neg_geoip.is_empty()
                    && !seg_neg_geoip.is_empty()
                    && *last_neg_geoip != seg_neg_geoip)
            {
                return Err(ExportRefusalReason::UnsafeRuleOrdering);
            }
            if last_neg_custom.is_empty() {
                *last_neg_custom = seg_neg_custom;
            }
            if last_neg_geoip.is_empty() {
                *last_neg_geoip = seg_neg_geoip;
            }
            last.domains.extend(seg.domains.iter().cloned());
            last.ips.extend(seg.ips.iter().cloned());
        } else {
            runs.push((seg.clone(), seg_neg_custom, seg_neg_geoip));
        }
    }
    let mut seen = [false; 3];
    let mut collapsed = Vec::with_capacity(runs.len());
    for (mut run, _, _) in runs {
        if std::mem::replace(&mut seen[action_slot(run.action)], true) {
            return Err(ExportRefusalReason::UnsafeRuleOrdering);
        }
        run.domains = deduplicate(&run.domains);
        run.ips = deduplicate(&run.ips);
        let doms: BTreeSet<&str> = run.domains.iter().map(String::as_str).collect();
        if run.ips.iter().any(|ip| doms.contains(ip.as_str())) {
            return Err(ExportRefusalReason::UnsupportedSelector);
        }
        collapsed.push(run);
    }
    Ok(collapsed)
}

fn derive_projected_route_order(runs: &[ProjectedSegment], preferred: RouteOrder) -> RouteOrder {
    match runs {
        [a, b, c] => RouteOrder::from_actions([a.action, b.action, c.action]).unwrap_or(preferred),
        [a, b] => {
            let mut actions = preferred.actions();
            let pa = actions.iter().position(|&x| x == a.action).expect("action");
            let pb = actions.iter().position(|&x| x == b.action).expect("action");
            if pa > pb {
                actions.swap(pa, pb);
            }
            RouteOrder::from_actions(actions).unwrap_or(preferred)
        }
        _ => preferred,
    }
}

/// Independently verifies that the decoded legacy static rules preserve the exact uncollapsed
/// projected segment sequence and Xray's per-rule negated IP/GeoIP semantics.
fn decoded_rules_match_uncollapsed_segments(
    decoded_rules: &[RouteRule],
    uncollapsed_segments: &[ProjectedSegment],
) -> bool {
    let non_empty: Vec<&ProjectedSegment> = uncollapsed_segments
        .iter()
        .filter(|seg| !seg.domains.is_empty() || !seg.ips.is_empty())
        .collect();
    let mut groups: Vec<&[&ProjectedSegment]> = Vec::new();
    let mut start = 0usize;
    while start < non_empty.len() {
        let action = non_empty[start].action;
        let mut end = start + 1;
        while end < non_empty.len() && non_empty[end].action == action {
            end += 1;
        }
        groups.push(&non_empty[start..end]);
        start = end;
    }
    if decoded_rules.len() != groups.len() {
        return false;
    }
    let mut seen_actions = [false; 3];
    for (decoded, group) in decoded_rules.iter().zip(groups) {
        let action = group[0].action;
        if decoded.action != action
            || std::mem::replace(&mut seen_actions[action_slot(action)], true)
        {
            return false;
        }
        let expected_domains = deduplicate(
            &group
                .iter()
                .flat_map(|seg| seg.domains.iter().cloned())
                .collect::<Vec<_>>(),
        );
        let expected_ips = deduplicate(
            &group
                .iter()
                .flat_map(|seg| seg.ips.iter().cloned())
                .collect::<Vec<_>>(),
        );
        if decoded.domains != expected_domains || decoded.ips != expected_ips {
            return false;
        }
        let (decoded_neg_custom, decoded_neg_geoip) = ip_negation_sets(&decoded.ips);
        for seg in group {
            let (seg_neg_custom, seg_neg_geoip) = ip_negation_sets(&seg.ips);
            if (!seg_neg_custom.is_empty() && seg_neg_custom != decoded_neg_custom)
                || (!seg_neg_geoip.is_empty() && seg_neg_geoip != decoded_neg_geoip)
            {
                return false;
            }
        }
    }
    true
}

fn verify_legacy_round_trip(
    wire_content: &str,
    portable: &PortableHappProfile,
    uncollapsed_segments: &[ProjectedSegment],
    retained_non_dns: &[ManagedSource],
    ready_lists: &BTreeMap<String, Vec<String>>,
    expected_base: &RouteModel,
) -> Result<(), ExportRefusalReason> {
    // Re-prove equivalence from the uncollapsed projected segments rather than trusting post-
    // collapse buckets, ensuring negated IP/GeoIP semantics and ordering are verified end-to-end.
    let proven_runs = collapse_and_prove_order(uncollapsed_segments)
        .map_err(|_| ExportRefusalReason::RoundTripMismatch)?;
    let expected_static_rules: Vec<RouteRule> = proven_runs
        .into_iter()
        .map(|r| RouteRule {
            action: r.action,
            domains: r.domains,
            ips: r.ips,
        })
        .collect();
    let mut expected_populated_rules = expected_static_rules.clone();
    let (mut retained_ready, mut expected_populated_dns_policy) =
        (BTreeMap::new(), expected_base.dns_policy.clone());

    for src in &portable.managed_sources {
        let Some(domains) = ready_lists.get(&src.id) else {
            continue;
        };
        retained_ready.insert(src.id.clone(), domains.clone());
        if src.destination == ManagedDestination::Dns && !domains.is_empty() {
            merge_dns_managed_list(&mut expected_populated_dns_policy, &src.id, domains.clone())
                .map_err(|_| ExportRefusalReason::RoundTripMismatch)?;
        }
    }
    for src in retained_non_dns {
        let Some(domains) = ready_lists.get(&src.id).filter(|d| !d.is_empty()) else {
            continue;
        };
        let action = match src.destination {
            ManagedDestination::Block => RouteAction::Block,
            ManagedDestination::Direct => RouteAction::Direct,
            ManagedDestination::Proxy => RouteAction::Proxy,
            ManagedDestination::Dns => continue,
        };
        expected_populated_rules.push(RouteRule {
            action,
            domains: domains.clone(),
            ips: Vec::new(),
        });
    }

    let raw_targets = [
        &portable.block_sites,
        &portable.block_ip,
        &portable.direct_sites,
        &portable.direct_ip,
        &portable.proxy_sites,
        &portable.proxy_ip,
    ]
    .into_iter()
    .map(Vec::len)
    .chain(portable.domestic_dns_domains.iter().map(Vec::len))
    .chain(
        portable
            .dns_lookups
            .iter()
            .flat_map(|l| l.resolvers.iter())
            .filter_map(|r| r.domains.as_ref().map(Vec::len)),
    )
    .try_fold(0usize, usize::checked_add)
    .ok_or(ExportRefusalReason::SizeLimitExceeded)?;
    let mut eff_targets = expected_populated_rules
        .iter()
        .try_fold(0usize, |acc, r| {
            acc.checked_add(r.domains.len())?.checked_add(r.ips.len())
        })
        .ok_or(ExportRefusalReason::SizeLimitExceeded)?;
    if let Some(dns) = &expected_populated_dns_policy {
        eff_targets = checked_dns_policy_target_count(dns)
            .and_then(|n| eff_targets.checked_add(n))
            .ok_or(ExportRefusalReason::SizeLimitExceeded)?;
    }
    if raw_targets > MAX_ROUTING_TARGETS
        || eff_targets > MAX_ROUTING_TARGETS
        || expected_populated_rules.len() > MAX_POLICY_RULES
    {
        return Err(ExportRefusalReason::SizeLimitExceeded);
    }

    let map_err = |err| match err {
        RoutingError::TooLarge => ExportRefusalReason::SizeLimitExceeded,
        _ => ExportRefusalReason::RoundTripMismatch,
    };
    // Verify using public import filtering (`without_system_dns`) so round-trip matches what a
    // recipient importing the exported payload actually receives.
    let imported =
        without_system_dns(decode_routing(wire_content).map_err(map_err)?).map_err(map_err)?;
    let RoutingImport::Add {
        activate,
        profile: decoded_profile,
        route_model: decoded_base,
    } = imported
    else {
        return Err(ExportRefusalReason::RoundTripMismatch);
    };
    if activate
        || decoded_profile.route_order != portable.route_order
        || decoded_profile.global_proxy != portable.global_proxy
        || decoded_profile.domain_strategy != portable.domain_strategy
        || decoded_profile.fake_dns != portable.fake_dns
        || decoded_profile.use_chunk_files != portable.use_chunk_files
        || decoded_profile.name != portable.name
        || decoded_profile.geoip_url != portable.geoip_url
        || decoded_profile.geosite_url != portable.geosite_url
        || decoded_profile.managed_sources != portable.managed_sources
        || decoded_profile
            .dns_lookups
            .as_ref()
            .and_then(|l| l.system_domains.as_ref())
            .is_some()
    {
        return Err(ExportRefusalReason::RoundTripMismatch);
    }

    // 1. Fresh-recipient verification (empty managed-list cache): all static/protected rules must
    // already be materialized and match `expected_static_rules` with no remote fetch required.
    let decoded_fresh = if portable.managed_sources.is_empty() {
        validate_effective_targets(&decoded_base).map_err(map_err)?;
        decoded_base
    } else {
        merge_managed_routing(&decoded_profile, &BTreeMap::new()).map_err(map_err)?
    };
    if !encoded_json_len(&decoded_fresh).is_ok_and(|len| len <= MAX_ROUTE_MODEL_BYTES) {
        return Err(ExportRefusalReason::SizeLimitExceeded);
    }
    if !decoded_rules_match_uncollapsed_segments(&decoded_fresh.rules, uncollapsed_segments)
        || decoded_fresh.rules != expected_static_rules
        || decoded_fresh.fallback_action != expected_base.fallback_action
        || decoded_fresh.domain_strategy != expected_base.domain_strategy
        || decoded_fresh.fake_dns != expected_base.fake_dns
        || decoded_fresh.dns_servers != expected_base.dns_servers
        || decoded_fresh.static_hosts != expected_base.static_hosts
        || decoded_fresh.dns_policy != expected_base.dns_policy
    {
        return Err(ExportRefusalReason::RoundTripMismatch);
    }

    // 2. If ready lists were supplied for retained portable (non-protected / DNS) managed sources,
    // verify merging them stays within limits and matches the expected populated projection.
    if !retained_ready.is_empty() {
        let decoded_populated =
            merge_managed_routing(&decoded_profile, &retained_ready).map_err(map_err)?;
        if !encoded_json_len(&decoded_populated).is_ok_and(|len| len <= MAX_ROUTE_MODEL_BYTES) {
            return Err(ExportRefusalReason::SizeLimitExceeded);
        }
        if decoded_populated.rules != expected_populated_rules
            || decoded_populated.dns_policy != expected_populated_dns_policy
        {
            return Err(ExportRefusalReason::RoundTripMismatch);
        }
    }
    Ok(())
}
