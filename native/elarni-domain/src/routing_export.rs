//! Allowlisted portable Happ profile projection, loss preview, consent gating,
//! structural ordering proof, and legacy round-trip verification
//! (PER_RULE_ROUTING_PLAN §§3.3, 3.5, 3.8, 4.2 PR 05, 8).

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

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
    validate_effective_targets, validate_persisted_managed_domains,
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

closed_struct! {
    /// Response payload for `exportRoutingProfile`.
    pub struct ExportRoutingResponse (RawExportRoutingResponse) {
        pub policy_version: u32,
        pub mode: ExportMode,
        pub status: ExportStatus,
        pub representable: bool,
        pub loss: ExportLossSummary,
        #[serde(default, skip_serializing_if = "Option::is_none", deserialize_with = "some_string_enum")]
        pub projected_route_order: Option<RouteOrder>,
        #[serde(default, skip_serializing_if = "Option::is_none", deserialize_with = "some_non_null")]
        pub refusal_code: Option<PolicyErrorCode>,
        #[serde(default, skip_serializing_if = "Option::is_none", deserialize_with = "some_non_null")]
        pub refusal_reason: Option<ExportRefusalReason>,
        #[serde(default, skip_serializing_if = "Option::is_none", deserialize_with = "some_non_null")]
        pub exported: Option<ExportedProfilePayload>,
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
    if request
        .managed_lists
        .keys()
        .any(|id| !managed_ctx.routing_ids.contains(id) && !managed_ctx.dns_ids.contains(id))
    {
        return Err(PolicyError::InvalidField("managedLists").into());
    }

    let active_policy = match &request.policy {
        Some(policy) => match validate_and_normalize_policy(policy, &managed_ctx, &mut loss)? {
            Ok(normalized) => normalized,
            Err(reason) => return refuse(request.mode, loss, reason),
        },
        None => {
            let mat = materialize_routing_policy(&profile)?;
            count_downgrades(&mat.rules, &mut loss);
            mat
        }
    };

    let outcome = project_and_verify(
        request,
        &mut profile,
        &active_policy,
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
    restricted: &[RestrictedUrl],
    loss: &mut ExportLossSummary,
) -> Result<Result<(RouteOrder, String), ExportRefusalReason>, PolicyError> {
    if request.hide_url {
        return Ok(Err(ExportRefusalReason::SensitiveUrl));
    }
    if let Err(reason) = review_profile_name(profile, restricted)
        .and_then(|()| review_profile_urls_and_dns(profile, restricted))
        .and_then(|()| check_profile_limits_and_selectors(profile))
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
    let last_ordinary = active_policy.rules.iter().rposition(|rule| match rule {
        PolicyRule::Builtin { action } => {
            let (d, i) = &builtin_buckets[action_slot(*action)];
            !d.is_empty() || !i.is_empty()
        }
        PolicyRule::Custom { .. } => true,
        PolicyRule::Managed { .. } => false,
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
                    protected_dns.push(ProtectedDomains::Matchers(domains));
                }
                segments.push(ProjectedSegment {
                    action,
                    domains: domains.clone(),
                    ips: ips.clone(),
                });
            }
            PolicyRule::Managed { source_id, target } => {
                let (action, downgraded) = project_target(target);
                if last_ordinary.is_none_or(|last| idx > last) {
                    if downgraded {
                        protected_dns.push(ProtectedDomains::LiveManaged);
                    }
                    let src = source_by_id[source_id.as_str()];
                    retained_non_dns.push(ManagedSource {
                        id: src.id.clone(),
                        url: src.url.clone(),
                        destination: action_to_managed_destination(action),
                        match_mode: src.match_mode,
                    });
                } else {
                    let Some(domains) = ready_lists.get(source_id.as_str()) else {
                        return Ok(Err(ExportRefusalReason::ManagedSnapshotMissing));
                    };
                    loss.snapshotted_managed_sources =
                        loss.snapshotted_managed_sources.saturating_add(1);
                    loss.requires_managed_snapshot_consent = true;
                    if downgraded && !domains.is_empty() {
                        protected_dns.push(ProtectedDomains::Matchers(domains));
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
    loss.has_loss = loss.requires_loss_consent || loss.requires_managed_snapshot_consent;
    managed_sources.extend(retained_non_dns.iter().cloned());

    if let Some(lookups) = &profile.dns_lookups
        && let Some(raw_system) = &lookups.system_domains
        && !raw_system.is_empty()
        && !protected_dns.is_empty()
    {
        let parsed: Vec<DnsName> = raw_system
            .iter()
            .filter_map(|name| parse_dns_name(name))
            .collect();
        if has_system_dns_overlap(&protected_dns, &parsed) {
            return Ok(Err(ExportRefusalReason::DnsOverlapUnsafe));
        }
    }

    let runs = match collapse_and_prove_order(segments) {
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
    let expected_base = match profile.to_route_model() {
        Ok(model) => model,
        Err(RoutingError::TooLarge) => return Ok(Err(ExportRefusalReason::SizeLimitExceeded)),
        Err(_) => return Ok(Err(ExportRefusalReason::RoundTripMismatch)),
    };
    if let Err(reason) = verify_legacy_round_trip(
        &wire_content,
        &portable,
        &runs,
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

struct ProjectedSegment {
    action: RouteAction,
    domains: Vec<String>,
    ips: Vec<String>,
}

enum ProtectedDomains<'a> {
    Matchers(&'a [String]),
    LiveManaged,
}

struct RestrictedUrl {
    raw_lower: String,
    parsed: Option<NormalizedUrlKey>,
}

#[derive(Eq, PartialEq)]
struct NormalizedUrlKey {
    scheme: String,
    host: String,
    port: Option<u16>,
    path: String,
    query: Option<String>,
}

fn normalized_url_key(url: &Url) -> Option<NormalizedUrlKey> {
    let trimmed = url.path().trim_end_matches('/');
    Some(NormalizedUrlKey {
        scheme: url.scheme().to_ascii_lowercase(),
        host: url.host_str()?.to_ascii_lowercase(),
        port: url.port_or_known_default(),
        path: if trimmed.is_empty() {
            "/".to_owned()
        } else {
            trimmed.to_owned()
        },
        query: url.query().map(str::to_owned),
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
                parsed: Url::parse(trimmed)
                    .ok()
                    .and_then(|u| normalized_url_key(&u)),
            })
        })
        .collect()
}

fn url_is_restricted(raw: &str, parsed: Option<&Url>, restricted: &[RestrictedUrl]) -> bool {
    let trimmed_lower = raw.trim().to_ascii_lowercase();
    let cand_key = parsed.and_then(normalized_url_key);
    restricted.iter().any(|r| {
        trimmed_lower == r.raw_lower
            || matches!(
                (&cand_key, &r.parsed),
                (Some(c), Some(res))
                    if c.scheme == res.scheme
                        && c.host == res.host
                        && c.port == res.port
                        && (res.path == "/"
                            || c.path == res.path
                            || c.path
                                .strip_prefix(&res.path)
                                .is_some_and(|rest| rest.starts_with('/')))
                        && (res.query.is_none() || c.query == res.query)
            )
    })
}

fn has_authority_at_sign(raw: &str) -> bool {
    raw.split_once("://").is_some_and(|(_, after)| {
        after[..after.find(['/', '?', '#']).unwrap_or(after.len())].contains('@')
    })
}

fn contains_credentialed_url(mut rest: &str) -> bool {
    while let Some(idx) = rest.find("://") {
        let after = &rest[idx + 3..];
        let end = after
            .find(|c: char| c.is_whitespace() || matches!(c, '/' | '?' | '#'))
            .unwrap_or(after.len());
        if after[..end].contains('@') {
            return true;
        }
        rest = after;
    }
    false
}

fn review_url(
    raw: &str,
    https_only: bool,
    restricted: &[RestrictedUrl],
) -> Result<(), ExportRefusalReason> {
    if raw.is_empty()
        || raw.len() > MAX_URL_BYTES
        || raw.chars().any(|c| c.is_whitespace() || c.is_control())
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
        || !parsed.username().is_empty()
        || parsed.password().is_some()
        || url_is_restricted(raw, Some(&parsed), restricted)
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
    let parsed = Url::parse(raw).ok();
    let has_creds = has_authority_at_sign(raw)
        || parsed
            .as_ref()
            .is_some_and(|u| !u.username().is_empty() || u.password().is_some());
    if has_creds || url_is_restricted(raw, parsed.as_ref(), restricted) {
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
    let lower = name.to_ascii_lowercase();
    if name.trim().is_empty()
        || name.len() > MAX_PROFILE_NAME_BYTES
        || name.chars().any(|c| {
            c.is_control()
                || matches!(
                    c,
                    '\u{200E}' | '\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}'
                )
        })
        || contains_credentialed_url(name)
        || restricted.iter().any(|r| lower.contains(&r.raw_lower))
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
        review_url(&source.url, false, restricted)?;
    }
    profile.fill_happ_defaults();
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
        check_site_selector(s)?;
    }
    for ip in profile
        .block_ip
        .iter()
        .chain(&profile.direct_ip)
        .chain(&profile.proxy_ip)
    {
        check_ip_selector(ip)?;
    }
    let check_dns_list = |domains: &[String]| -> Result<(), ExportRefusalReason> {
        for d in domains {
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
        }
        if lookups
            .system_domains
            .as_ref()
            .is_some_and(|s| s.len() > MAX_SYSTEM_DNS_NAMES)
        {
            return Err(ExportRefusalReason::SizeLimitExceeded);
        }
    }
    for host in profile.dns_hosts.keys() {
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
                if !managed_ctx.routing_ids.contains(source_id) {
                    return Err(PolicyError::ReferenceMissing("sourceId"));
                }
                target.validate(ValidationMode::TrustedRepair)?;
                normalized_rules.push(rule.clone());
            }
        }
    }
    if seen_builtins.iter().any(|present| !*present) {
        return Err(PolicyError::InvalidField("builtin"));
    }
    if managed_ctx
        .routing_ids
        .iter()
        .any(|id| !managed_ids.contains(id.as_str()))
    {
        return Err(PolicyError::InvalidField("managedSources"));
    }
    count_downgrades(&policy.rules, loss);
    Ok(match deferred {
        Some(reason) => Err(reason),
        None => Ok(RoutingPolicy {
            version: policy.version,
            rules: normalized_rules,
        }),
    })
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

fn has_system_dns_overlap(protected: &[ProtectedDomains<'_>], system_names: &[DnsName]) -> bool {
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
    protected.iter().any(|item| match item {
        ProtectedDomains::LiveManaged => true,
        ProtectedDomains::Matchers(ms) => ms.iter().any(|m| overlaps(m)),
    })
}

fn collapse_and_prove_order(
    segments: Vec<ProjectedSegment>,
) -> Result<Vec<ProjectedSegment>, ExportRefusalReason> {
    let mut runs: Vec<ProjectedSegment> = Vec::new();
    for seg in segments {
        if seg.domains.is_empty() && seg.ips.is_empty() {
            continue;
        }
        if let Some(last) = runs.last_mut()
            && last.action == seg.action
        {
            last.domains.extend(seg.domains);
            last.ips.extend(seg.ips);
        } else {
            runs.push(seg);
        }
    }
    let mut seen = [false; 3];
    for run in &mut runs {
        if std::mem::replace(&mut seen[action_slot(run.action)], true) {
            return Err(ExportRefusalReason::UnsafeRuleOrdering);
        }
        run.domains = deduplicate(&run.domains);
        run.ips = deduplicate(&run.ips);
        let doms: BTreeSet<&str> = run.domains.iter().map(String::as_str).collect();
        if run.ips.iter().any(|ip| doms.contains(ip.as_str())) {
            return Err(ExportRefusalReason::UnsupportedSelector);
        }
    }
    Ok(runs)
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

fn verify_legacy_round_trip(
    wire_content: &str,
    portable: &PortableHappProfile,
    runs: &[ProjectedSegment],
    retained_non_dns: &[ManagedSource],
    ready_lists: &BTreeMap<String, Vec<String>>,
    expected_base: &RouteModel,
) -> Result<(), ExportRefusalReason> {
    let mut expected_rules: Vec<RouteRule> = runs
        .iter()
        .map(|r| RouteRule {
            action: r.action,
            domains: r.domains.clone(),
            ips: r.ips.clone(),
        })
        .collect();
    let (mut retained_ready, mut expected_dns_policy) =
        (BTreeMap::new(), expected_base.dns_policy.clone());

    for src in &portable.managed_sources {
        let Some(domains) = ready_lists.get(&src.id) else {
            continue;
        };
        retained_ready.insert(src.id.clone(), domains.clone());
        if src.destination == ManagedDestination::Dns && !domains.is_empty() {
            merge_dns_managed_list(&mut expected_dns_policy, &src.id, domains.clone())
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
        expected_rules.push(RouteRule {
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
    let mut eff_targets = expected_rules
        .iter()
        .try_fold(0usize, |acc, r| {
            acc.checked_add(r.domains.len())?.checked_add(r.ips.len())
        })
        .ok_or(ExportRefusalReason::SizeLimitExceeded)?;
    if let Some(dns) = &expected_dns_policy {
        eff_targets = checked_dns_policy_target_count(dns)
            .and_then(|n| eff_targets.checked_add(n))
            .ok_or(ExportRefusalReason::SizeLimitExceeded)?;
    }
    if raw_targets > MAX_ROUTING_TARGETS
        || eff_targets > MAX_ROUTING_TARGETS
        || expected_rules.len() > MAX_POLICY_RULES
    {
        return Err(ExportRefusalReason::SizeLimitExceeded);
    }

    let map_err = |err| match err {
        RoutingError::TooLarge => ExportRefusalReason::SizeLimitExceeded,
        _ => ExportRefusalReason::RoundTripMismatch,
    };
    let RoutingImport::Add {
        activate,
        profile: decoded_profile,
        route_model: decoded_base,
    } = decode_routing(wire_content).map_err(map_err)?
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
    {
        return Err(ExportRefusalReason::RoundTripMismatch);
    }

    let decoded_final = if portable.managed_sources.is_empty() {
        validate_effective_targets(&decoded_base).map_err(map_err)?;
        decoded_base
    } else {
        merge_managed_routing(&decoded_profile, &retained_ready).map_err(map_err)?
    };
    if !encoded_json_len(&decoded_final).is_ok_and(|len| len <= MAX_ROUTE_MODEL_BYTES) {
        return Err(ExportRefusalReason::SizeLimitExceeded);
    }
    if decoded_final.rules != expected_rules
        || decoded_final.fallback_action != expected_base.fallback_action
        || decoded_final.domain_strategy != expected_base.domain_strategy
        || decoded_final.fake_dns != expected_base.fake_dns
        || decoded_final.dns_servers != expected_base.dns_servers
        || decoded_final.static_hosts != expected_base.static_hosts
        || decoded_final.dns_policy != expected_dns_policy
    {
        return Err(ExportRefusalReason::RoundTripMismatch);
    }
    Ok(())
}
