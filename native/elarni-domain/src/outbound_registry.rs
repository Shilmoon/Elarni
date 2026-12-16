//! Compile-scoped outbound ownership registry and stable secret-free naming
//! (PER_RULE_ROUTING_PLAN §2.2 items 4–6, F1, F4, §4.3 PR 07).
//!
//! All internal constants are `pub(crate) const` (never `pub const`) so `cbindgen`
//! keeps `include/elarni_ffi.h` unchanged.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::sync::Arc;

use serde_json::{Map, Value, json};
use thiserror::Error;

use crate::compiler::{PER_APP_NAME_PLACEHOLDER, fnv1a_64};
use crate::model::PreferredIp;
use crate::policy_budget::{
    BudgetDimension, BudgetError, COMMON_MAX_OUTBOUNDS, FinalConfigMeasurement, PolicyBudgetLimits,
    check_final_xray_config_budget,
};
use crate::profile::{
    DnsHostViewIndex, OutboundDnsView, ProfileEndpoint, host_key, outbound_dependencies,
    profile_endpoints,
};

/// Default namespace prefix for Elarni-generated outbounds and balancers.
pub(crate) const DEFAULT_NAMESPACE_PREFIX: &str = "elarni-";
/// Disjoint role prefix segment for legacy and v2 Per-App outbounds (`{prefix}app-<16-hex>`).
pub(crate) const PER_APP_ROLE_SEGMENT: &str = "app-";
/// Disjoint role prefix segment for Recovery failover outbounds (`{prefix}failover-<16-hex>`).
pub(crate) const RECOVERY_ROLE_SEGMENT: &str = "failover-";
/// Disjoint role prefix segment for rule-set helper copies (`{prefix}set-<16-hex>`).
pub(crate) const RULE_SET_HELPER_ROLE_SEGMENT: &str = "set-";
/// Disjoint role prefix segment for explicit policy fixed-server outbounds
/// (`{prefix}policy-fixed-<16-hex>`).
pub(crate) const POLICY_FIXED_ROLE_SEGMENT: &str = "policy-fixed-";
/// Disjoint role prefix segment for policy server-group client outbounds
/// (`{prefix}policy-group-<16-hex>`).
pub(crate) const POLICY_GROUP_ROLE_SEGMENT: &str = "policy-group-";
/// Disjoint role prefix segment for imported provider policy-group member outbounds
/// (`elarni-policy-provider-<16-hex>`), strictly isolated from local `PolicyGroup` members.
pub(crate) const POLICY_PROVIDER_GROUP_ROLE_SEGMENT: &str = "policy-provider-";
/// Disjoint balancer prefix segment for imported provider policy-group balancers
/// (`elarni-policy-provider-group-<idx>`), strictly isolated from local `elarni-policy-group-*`.
pub(crate) const POLICY_PROVIDER_BALANCER_SEGMENT: &str = "policy-provider-group-";
/// Disjoint role prefix segment for policy helper outbounds (`{prefix}policy-helper-<16-hex>`).
pub(crate) const POLICY_HELPER_ROLE_SEGMENT: &str = "policy-helper-";
/// Reserved suffix for the fail-closed policy blackhole outbound (`{prefix}policy-block`).
pub(crate) const POLICY_BLOCK_SUFFIX: &str = "policy-block";
/// Rule-tag prefix for Elarni policy routing rules (never rewritten by Recovery).
pub(crate) const POLICY_RULE_PREFIX: &str = "elarni-policy-";
/// Rule-tag prefix for explicit policy fixed-target rules.
pub(crate) const POLICY_FIXED_RULE_PREFIX: &str = "elarni-policy-fixed-rule-";
/// Rule-tag prefix for policy server-group rules.
pub(crate) const POLICY_GROUP_RULE_PREFIX: &str = "elarni-policy-group-rule-";
/// Rule-tag prefix for imported provider policy-group rules (never rewritten by Recovery).
pub(crate) const POLICY_PROVIDER_GROUP_RULE_PREFIX: &str = "elarni-policy-provider-rule-";

/// Maximum accepted length in bytes for an outbound tag (matching `profile.rs`).
pub(crate) const MAX_TAG_BYTES: usize = 256;
/// Maximum deterministic numeric suffixes tried for an exact/hash collision (`-1` .. `-4096`).
pub(crate) const MAX_COLLISION_SUFFIXES: usize = 4_096;
/// Maximum `elarni{n}-` namespace escalations tried when avoiding provider wildcard selectors.
pub(crate) const MAX_ELARNI_PREFIX_INDEX: usize = 64;
/// Fallback root prefixes used only when a provider wildcard captures all `elarni*` tags
/// (e.g. `"selector": ["elarni"]` or `"selector": ["e"]`).
const FALLBACK_NAMESPACE_ROOTS: [&str; 18] = [
    "x-elarni", "p-elarni", "z-elarni", "m-elarni", "r-elarni", "k-elarni", "n-elarni", "q-elarni",
    "0-elarni", "1-elarni", "2-elarni", "3-elarni", "4-elarni", "5-elarni", "6-elarni", "7-elarni",
    "8-elarni", "9-elarni",
];

/// Credential and secret keys replaced with [`PER_APP_NAME_PLACEHOLDER`] at any depth before
/// hashing an outbound's public settings (F4).
///
/// Includes all 21 legacy `PER_APP_NAME_SECRETS` keys verbatim plus key-material (`echServerKeys`,
/// private/signing keys) and credential camelCase/snake_case variants so legacy Per-App and
/// Recovery hashes remain byte-for-byte compatible while excluding all credentials and key
/// material from outbound tag hashes.
const SANITIZED_SECRET_KEYS: [&str; 71] = [
    "access_key",
    "access_token",
    "accesskey",
    "accesstoken",
    "api-key",
    "api_key",
    "apikey",
    "auth",
    "auth_token",
    "authorization",
    "authtoken",
    "bearer",
    "client_key",
    "client_secret",
    "clientkey",
    "clientsecret",
    "cookie",
    "credential",
    "credentials",
    "decryption",
    "ech_key",
    "ech_private_key",
    "ech_server_keys",
    "echkey",
    "echprivatekey",
    "echserverkeys",
    "email",
    "encryption",
    "hmac",
    "id",
    "id_token",
    "idtoken",
    "jwt",
    "key",
    "master_key",
    "masterkey",
    "mldsa65seed",
    "mldsa65verify",
    "oauth",
    "obfs-password",
    "obfs_password",
    "obfspassword",
    "pass",
    "passphrase",
    "password",
    "pre_shared_key",
    "preshared_key",
    "presharedkey",
    "private_key",
    "privatekey",
    "proxy-authorization",
    "psk",
    "public_key",
    "publickey",
    "refresh_token",
    "refreshtoken",
    "secret",
    "secret_key",
    "secretkey",
    "secrets",
    "seed",
    "session",
    "session_id",
    "session_token",
    "sessionid",
    "sessiontoken",
    "set-cookie",
    "shared_secret",
    "sharedsecret",
    "shortid",
    "shortids",
];

/// Additional exact secret keys checked alongside [`SANITIZED_SECRET_KEYS`].
const SANITIZED_EXTRA_SECRET_KEYS: [&str; 9] = [
    "signature",
    "signing_key",
    "signingkey",
    "token",
    "user",
    "username",
    "uuid",
    "x-api-key",
    "x-auth-token",
];

/// Case-insensitive check for sensitive credential/auth keys outside `"headers"` maps.
fn is_sensitive_field_key(lower: &str) -> bool {
    SANITIZED_SECRET_KEYS.contains(&lower) || SANITIZED_EXTRA_SECRET_KEYS.contains(&lower)
}

/// Case-insensitive check for authentication/credential HTTP transport header names inside
/// `"headers"` maps (e.g. `Authorization`, `X-Auth-Token`, `X-Api-Key`, `X-Session-Id`,
/// `X-Signature`, `Cookie`), while preserving non-secret public headers such as `Host`,
/// `User-Agent`, `Accept`, and `Content-Type`.
fn is_sensitive_header_name(lower: &str) -> bool {
    if is_sensitive_field_key(lower) {
        return true;
    }
    if lower
        .split(|c: char| !c.is_ascii_alphanumeric())
        .any(|tok| {
            matches!(
                tok,
                "auth"
                    | "authenticate"
                    | "authorization"
                    | "token"
                    | "tokens"
                    | "key"
                    | "keys"
                    | "apikey"
                    | "secret"
                    | "secrets"
                    | "pass"
                    | "password"
                    | "passphrase"
                    | "pwd"
                    | "cookie"
                    | "cookies"
                    | "cred"
                    | "credential"
                    | "credentials"
                    | "session"
                    | "sessionid"
                    | "sig"
                    | "sign"
                    | "signature"
                    | "bearer"
                    | "jwt"
                    | "oauth"
                    | "csrf"
                    | "xsrf"
                    | "hmac"
            )
        })
    {
        return true;
    }
    [
        "auth",
        "token",
        "secret",
        "password",
        "passphrase",
        "cookie",
        "credential",
        "session",
        "signature",
        "bearer",
        "jwt",
        "oauth",
        "apikey",
        "clientkey",
        "privatekey",
        "secretkey",
        "accesskey",
        "signingkey",
    ]
    .iter()
    .any(|needle| lower.contains(needle))
}

/// Local identifiers, display labels, and session-slot metadata stripped from the top-level
/// outbound object before computing its sanitized settings hash (F4).
const TOP_LEVEL_STRIPPED_KEYS: [&str; 14] = [
    "groupid",
    "groupslot",
    "label",
    "memberid",
    "memberslot",
    "name",
    "nodeid",
    "remarks",
    "ruleid",
    "secretref",
    "serverslot",
    "slot",
    "subscriptionid",
    "tag",
];

/// Local identifiers and labels stripped at any depth outside arbitrary `"headers"` maps.
const NESTED_STRIPPED_LOCAL_KEYS: [&str; 11] = [
    "groupid",
    "groupslot",
    "label",
    "memberid",
    "memberslot",
    "nodeid",
    "remarks",
    "ruleid",
    "secretref",
    "serverslot",
    "subscriptionid",
];

/// Returns `outbound` with all credentials/secrets replaced by [`PER_APP_NAME_PLACEHOLDER`] and
/// all local IDs, display labels, and session slots removed, producing the canonical public
/// representation whose JSON text is hashed with 64-bit FNV-1a.
///
/// Preserves 100% hash compatibility with existing legacy Per-App and Recovery outbounds.
pub fn sanitized_outbound_name_settings(outbound: &Value) -> Value {
    sanitize_value(outbound, true, false)
}

/// Computes the 64-bit FNV-1a hash of [`sanitized_outbound_name_settings`].
pub fn sanitized_outbound_hash(outbound: &Value) -> u64 {
    fnv1a_64(
        sanitized_outbound_name_settings(outbound)
            .to_string()
            .as_bytes(),
    )
}

fn sanitize_value(value: &Value, is_root: bool, in_headers: bool) -> Value {
    match value {
        Value::Object(object) => {
            let mut sanitized = Map::new();
            for (key, child) in object {
                let lower = key.to_ascii_lowercase();
                if is_root && TOP_LEVEL_STRIPPED_KEYS.contains(&lower.as_str()) {
                    continue;
                }
                if !in_headers && NESTED_STRIPPED_LOCAL_KEYS.contains(&lower.as_str()) {
                    continue;
                }
                let is_secret = if in_headers {
                    is_sensitive_header_name(&lower)
                } else {
                    is_sensitive_field_key(&lower)
                };
                let next_value = if is_secret {
                    json!(PER_APP_NAME_PLACEHOLDER)
                } else {
                    sanitize_value(child, false, in_headers || lower == "headers")
                };
                sanitized.insert(key.clone(), next_value);
            }
            Value::Object(sanitized)
        }
        Value::Array(items) => Value::Array(
            items
                .iter()
                .map(|item| sanitize_value(item, false, in_headers))
                .collect(),
        ),
        other => other.clone(),
    }
}

/// Ownership domain governing outbound deduplication, tag prefix namespace, close/health
/// semantics, and Recovery rewrite eligibility (Plan §2.2 items 4–6, F1, F4).
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub enum OwnershipDomain {
    /// Selected profile's primary first outbound (index 0). Permanently reserved; never
    /// deduplicated with any other domain and the sole domain eligible for Recovery rewrites.
    DefaultPrimary,
    /// Non-first outbounds defined by the provider profile itself.
    Provider,
    /// Recovery / failover backup server outbounds (`{prefix}failover-<hash>`). Permanently
    /// reserved across the compile (including backup rule sets); never reused by Per-App,
    /// PolicyFixed, PolicyGroup, or Helper targets.
    Recovery,
    /// Per-App server and local-proxy targets (`{prefix}app-<hash>`). Deduplicates only within
    /// `PerApp` when full effective configuration matches.
    PerApp,
    /// Explicit per-rule / managed-list fixed server targets (`{prefix}policy-fixed-<hash>`).
    /// Deduplicates only within `PolicyFixed` when full effective configuration matches.
    PolicyFixed,
    /// Policy server-group member clients (`{prefix}policy-group-<hash>`). Deduplicates only
    /// within `PolicyGroup` when full effective configuration matches.
    PolicyGroup,
    /// Imported provider automatic policy-group member clients (`elarni-policy-provider-<hash>`).
    /// Strictly isolated from local `PolicyGroup` members even when group names or server settings
    /// collide; deduplicates only within `ProviderPolicyGroup`.
    ProviderPolicyGroup,
    /// Infrastructure helpers (`direct`, `block`, `dns`, `fragment`, `loopback`,
    /// `policy-block`, rule-set helper copies `{prefix}set-<hash>`).
    Helper,
}

impl OwnershipDomain {
    /// Whether tags in this domain are permanently reserved under F1 (`DefaultPrimary`, `Recovery`).
    pub const fn is_reserved_domain(self) -> bool {
        matches!(self, Self::DefaultPrimary | Self::Recovery)
    }

    /// Whether references to this domain may be rewritten to the Recovery failover balancer.
    pub const fn allows_recovery_rewrite(self) -> bool {
        matches!(self, Self::DefaultPrimary)
    }

    /// Disjoint role prefix segment appended after the namespace prefix for hash-named outbounds.
    pub const fn role_prefix_segment(self) -> Option<&'static str> {
        match self {
            Self::DefaultPrimary | Self::Provider => None,
            Self::Recovery => Some(RECOVERY_ROLE_SEGMENT),
            Self::PerApp => Some(PER_APP_ROLE_SEGMENT),
            Self::PolicyFixed => Some(POLICY_FIXED_ROLE_SEGMENT),
            Self::PolicyGroup => Some(POLICY_GROUP_ROLE_SEGMENT),
            Self::ProviderPolicyGroup => Some(POLICY_PROVIDER_GROUP_ROLE_SEGMENT),
            Self::Helper => Some(POLICY_HELPER_ROLE_SEGMENT),
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::DefaultPrimary => "defaultPrimary",
            Self::Provider => "provider",
            Self::Recovery => "recovery",
            Self::PerApp => "perApp",
            Self::PolicyFixed => "policyFixed",
            Self::PolicyGroup => "policyGroup",
            Self::ProviderPolicyGroup => "providerPolicyGroup",
            Self::Helper => "helper",
        }
    }
}

/// Kind of infrastructure helper tracked under [`OwnershipDomain::Helper`].
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub enum HelperOwnerKind {
    Direct,
    Block,
    Dns,
    DnsForward,
    DnsBootstrap,
    Fragment,
    ProviderReentry,
    PerAppReentry,
    RuleSetCopy,
    PolicyBlock,
    Other,
}

/// Logical owner attached to a placed outbound in the compile-scoped reverse map
/// (`placed_tag -> Vec<LogicalOwner>`) for diagnostics, manifest emission, readiness,
/// and cleanup (Plan §2.2 item 4, PRs 07–11).
///
/// `Debug` is redacted so process paths, rule IDs, and provider tags never leak.
#[derive(Clone, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub enum LogicalOwner {
    DefaultPrimary,
    Provider {
        original_tag: String,
    },
    RecoveryMember {
        server_index: Option<usize>,
        candidate_index: Option<usize>,
        rule_set: Option<String>,
    },
    PerApp {
        process: String,
    },
    /// Session `server_slot` is recorded for diagnostics/manifest only and never influences
    /// the placed outbound tag (slot independence, F4).
    PolicyFixed {
        rule_id: String,
        server_slot: u32,
    },
    /// Session slots (`group_slot`, `member_slot`, `server_slot`) are recorded for
    /// diagnostics/manifest only and never influence the placed outbound tag (F4).
    PolicyGroupMember {
        group_slot: u32,
        member_slot: u32,
        server_slot: u32,
    },
    /// Imported provider automatic group member; strictly separated from local `PolicyGroupMember`
    /// owners. `provider_group_name` is redacted in `Debug`.
    ProviderPolicyGroupMember {
        group_slot: u32,
        member_slot: u32,
        provider_group_name: String,
    },
    Helper {
        kind: HelperOwnerKind,
    },
}

impl LogicalOwner {
    pub const fn domain(&self) -> OwnershipDomain {
        match self {
            Self::DefaultPrimary => OwnershipDomain::DefaultPrimary,
            Self::Provider { .. } => OwnershipDomain::Provider,
            Self::RecoveryMember { .. } => OwnershipDomain::Recovery,
            Self::PerApp { .. } => OwnershipDomain::PerApp,
            Self::PolicyFixed { .. } => OwnershipDomain::PolicyFixed,
            Self::PolicyGroupMember { .. } => OwnershipDomain::PolicyGroup,
            Self::ProviderPolicyGroupMember { .. } => OwnershipDomain::ProviderPolicyGroup,
            Self::Helper { .. } => OwnershipDomain::Helper,
        }
    }
}

impl fmt::Debug for LogicalOwner {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::DefaultPrimary => f.write_str("LogicalOwner::DefaultPrimary"),
            Self::Provider { .. } => f.write_str("LogicalOwner::Provider([REDACTED])"),
            Self::RecoveryMember {
                server_index,
                candidate_index,
                rule_set,
            } => write!(
                f,
                "LogicalOwner::RecoveryMember(server={server_index:?}, candidate={candidate_index:?}, has_rule_set={})",
                rule_set.is_some()
            ),
            Self::PerApp { .. } => f.write_str("LogicalOwner::PerApp([REDACTED])"),
            Self::PolicyFixed { server_slot, .. } => {
                write!(
                    f,
                    "LogicalOwner::PolicyFixed([REDACTED], server_slot={server_slot})"
                )
            }
            Self::PolicyGroupMember {
                group_slot,
                member_slot,
                server_slot,
            } => write!(
                f,
                "LogicalOwner::PolicyGroupMember(group_slot={group_slot}, member_slot={member_slot}, server_slot={server_slot})"
            ),
            Self::ProviderPolicyGroupMember {
                group_slot,
                member_slot,
                ..
            } => write!(
                f,
                "LogicalOwner::ProviderPolicyGroupMember([REDACTED], group_slot={group_slot}, member_slot={member_slot})"
            ),
            Self::Helper { kind } => write!(f, "LogicalOwner::Helper({kind:?})"),
        }
    }
}

/// Logical ownership classification of a compiled routing rule used by `lead_to_balancer`
/// (`profile.rs`) and rule-set placement (`rule_sets.rs`) to enforce F1.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RuleReferenceOwnership {
    /// Default proxy / provider / fallback / primary DNS rule: follows Recovery.
    Default,
    /// Per-App gate rule (`elarni-per-app-*`): never rewritten to Recovery balancer.
    PerApp,
    /// Explicit policy fixed-server rule: never rewritten to Recovery balancer.
    PolicyFixed,
    /// Policy server-group rule: never rewritten to Recovery balancer.
    PolicyGroup,
    /// Other non-default explicit rule: never rewritten to Recovery balancer.
    ExplicitNonDefault,
}

impl RuleReferenceOwnership {
    pub const fn allows_recovery_rewrite(self) -> bool {
        matches!(self, Self::Default)
    }
}

/// Returns whether a compiled routing rule is default-owned and eligible for Recovery
/// balancer rewriting in `lead_to_balancer` and `rule_sets.rs` (F1).
pub fn is_default_owned_rule(rule: &Value) -> bool {
    classify_rule_ownership(rule, None).allows_recovery_rewrite()
}

/// Classifies the logical ownership of a compiled routing rule using its `ruleTag` and, when
/// available, the ownership domain of its target outbound in [`OutboundRegistry`].
pub fn classify_rule_ownership(
    rule: &Value,
    registry: Option<&OutboundRegistry>,
) -> RuleReferenceOwnership {
    let Some(obj) = rule.as_object() else {
        return RuleReferenceOwnership::ExplicitNonDefault;
    };
    classify_rule_object_ownership(obj, registry)
}

pub(crate) fn classify_rule_object_ownership(
    rule: &Map<String, Value>,
    registry: Option<&OutboundRegistry>,
) -> RuleReferenceOwnership {
    if let Some(rule_tag) = rule.get("ruleTag").and_then(Value::as_str) {
        if rule_tag.starts_with(crate::compiler::PER_APP_RULE_PREFIX) {
            return RuleReferenceOwnership::PerApp;
        }
        if rule_tag.starts_with(POLICY_FIXED_RULE_PREFIX) {
            return RuleReferenceOwnership::PolicyFixed;
        }
        if rule_tag.starts_with(POLICY_GROUP_RULE_PREFIX)
            || rule_tag.starts_with(POLICY_PROVIDER_GROUP_RULE_PREFIX)
        {
            return RuleReferenceOwnership::PolicyGroup;
        }
        if rule_tag.starts_with(POLICY_RULE_PREFIX) {
            return RuleReferenceOwnership::ExplicitNonDefault;
        }
    }
    if let Some(balancer_tag) = rule.get("balancerTag").and_then(Value::as_str)
        && crate::policy_manifest::has_policy_prefix_fold(balancer_tag)
    {
        return RuleReferenceOwnership::PolicyGroup;
    }
    if let Some(registry) = registry
        && let Some(target_tag) = rule.get("outboundTag").and_then(Value::as_str)
        && let Some(entry) = registry.entry(target_tag)
    {
        return match entry.domain {
            OwnershipDomain::DefaultPrimary | OwnershipDomain::Provider => {
                RuleReferenceOwnership::Default
            }
            OwnershipDomain::PerApp => RuleReferenceOwnership::PerApp,
            OwnershipDomain::PolicyFixed => RuleReferenceOwnership::PolicyFixed,
            OwnershipDomain::PolicyGroup | OwnershipDomain::ProviderPolicyGroup => {
                RuleReferenceOwnership::PolicyGroup
            }
            OwnershipDomain::Recovery => RuleReferenceOwnership::ExplicitNonDefault,
            OwnershipDomain::Helper => RuleReferenceOwnership::Default,
        };
    }
    RuleReferenceOwnership::Default
}

/// Physical endpoint path recorded for a placed outbound in [`OutboundRegistry`].
/// `Debug` is redacted so hosts and resolved IP addresses never leak.
#[derive(Clone, Eq, PartialEq)]
pub struct PlacedEndpointPath {
    pub outbound_index: Option<usize>,
    pub address_path: String,
    pub stream_path: Option<String>,
    pub host: String,
    pub port: u16,
    pub physical: bool,
    pub bootstrap_addresses: Vec<String>,
    pub domain_strategy: String,
}

impl fmt::Debug for PlacedEndpointPath {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "PlacedEndpointPath(outbound_index={:?}, port={}, physical={}, bootstrap_count={}, strategy={:?})",
            self.outbound_index,
            self.port,
            self.physical,
            self.bootstrap_addresses.len(),
            self.domain_strategy
        )
    }
}

/// Extracts [`PlacedEndpointPath`] records for outbound `source_index` directly from an
/// already-computed full-graph `profile_endpoints` slice, preserving `dialerProxy` dependency
/// physicality (`freedom` chains) and inherited `domain_strategy`, and rewriting paths to
/// `target_index` when placing into another outbounds array.
pub fn placed_endpoints_for_outbound(
    endpoints: &[ProfileEndpoint],
    source_index: usize,
    target_index: Option<usize>,
) -> Vec<PlacedEndpointPath> {
    let source_prefix = format!("/outbounds/{source_index}/");
    let source_root = format!("/outbounds/{source_index}");
    endpoints
        .iter()
        .filter(|ep| ep.address_path.starts_with(&source_prefix))
        .map(|ep| {
            let rewrite_path = |path: &str| -> String {
                match target_index {
                    Some(idx) if idx == source_index => path.to_owned(),
                    Some(idx) => path.strip_prefix(&source_prefix).map_or_else(
                        || path.to_owned(),
                        |rest| format!("/outbounds/{idx}/{rest}"),
                    ),
                    None => path
                        .strip_prefix(&source_root)
                        .map_or_else(|| path.to_owned(), str::to_owned),
                }
            };
            PlacedEndpointPath {
                outbound_index: target_index,
                address_path: rewrite_path(&ep.address_path),
                stream_path: ep.stream_path.as_deref().map(rewrite_path),
                host: ep.host.clone(),
                port: ep.port,
                physical: ep.physical,
                bootstrap_addresses: ep.addresses.clone(),
                domain_strategy: ep.domain_strategy.clone(),
            }
        })
        .collect()
}

/// Extracts [`PlacedEndpointPath`] records for a standalone (unchained) normalized outbound
/// against `dns_hosts`. Prefer [`placed_endpoints_for_outbound`] whenever the full compiled
/// outbound graph is available so `dialerProxy` dependencies preserve exact `physical` status.
pub fn extract_placed_endpoints(
    outbound: &Value,
    outbound_index: Option<usize>,
    dns_hosts: &Value,
) -> Vec<PlacedEndpointPath> {
    let synthetic = json!({
        "outbounds": [outbound],
        "dns": {"hosts": dns_hosts},
    });
    let Ok(endpoints) = profile_endpoints(&synthetic) else {
        return Vec::new();
    };
    placed_endpoints_for_outbound(&endpoints, 0, outbound_index)
}

/// Complete normalized effective configuration of a placed outbound held in memory for
/// value-for-value deduplication and retained-name reconciliation (Plan §2.2 items 4 & 6).
///
/// Compares the full normalized outbound JSON (without `"tag"`, retaining every credential,
/// transport, TLS/REALITY, ECH, mux, finalmask, and dialer field), `preferred_ip`, effective
/// `dns_view`, explicit `bootstrap_hosts`, and resolved `dependencies`.
///
/// `Debug` is redacted so credentials, hosts, and private mappings never leak.
#[derive(Clone, Eq, PartialEq)]
pub struct EffectiveOutboundConfig {
    outbound: Value,
    preferred_ip: PreferredIp,
    dns_view: OutboundDnsView,
    bootstrap_hosts: BTreeMap<String, Vec<String>>,
    dependencies: Vec<String>,
}

impl EffectiveOutboundConfig {
    /// Builds a normalized [`EffectiveOutboundConfig`] from an outbound JSON object and its
    /// effective IP preference, DNS-host resolution view, and per-outbound bootstrap hosts.
    pub fn new(
        mut outbound: Value,
        preferred_ip: PreferredIp,
        dns_view: OutboundDnsView,
        bootstrap_hosts: BTreeMap<String, Vec<String>>,
    ) -> Result<Self, OutboundRegistryError> {
        let obj = outbound
            .as_object_mut()
            .ok_or(OutboundRegistryError::InvalidOutbound)?;
        obj.remove("tag");
        let dependencies: Vec<String> = outbound_dependencies(&outbound)
            .into_iter()
            .map(str::to_owned)
            .collect();
        let normalized_bootstrap: BTreeMap<String, Vec<String>> = bootstrap_hosts
            .into_iter()
            .map(|(host, addrs)| {
                let norm_addrs = addrs
                    .into_iter()
                    .map(|addr| {
                        addr.parse::<std::net::IpAddr>()
                            .map_or_else(|_| addr.to_ascii_lowercase(), |ip| ip.to_string())
                    })
                    .collect();
                (host_key(&host), norm_addrs)
            })
            .collect();
        Ok(Self {
            outbound,
            preferred_ip,
            dns_view,
            bootstrap_hosts: normalized_bootstrap,
            dependencies,
        })
    }

    /// Convenience constructor for an outbound with `PreferredIp::Automatic` and empty DNS/bootstrap
    /// overrides.
    pub fn from_outbound(outbound: Value) -> Result<Self, OutboundRegistryError> {
        Self::new(
            outbound,
            PreferredIp::Automatic,
            OutboundDnsView::default(),
            BTreeMap::new(),
        )
    }

    /// Tag-free normalized outbound JSON (includes full credentials and operational settings).
    pub fn outbound(&self) -> &Value {
        &self.outbound
    }

    pub const fn preferred_ip(&self) -> PreferredIp {
        self.preferred_ip
    }

    pub fn dns_view(&self) -> &OutboundDnsView {
        &self.dns_view
    }

    pub fn bootstrap_hosts(&self) -> &BTreeMap<String, Vec<String>> {
        &self.bootstrap_hosts
    }

    pub fn dependencies(&self) -> &[String] {
        &self.dependencies
    }

    /// Returns the sanitized (secret-, ID-, and label-free) outbound JSON used for tag hashing.
    pub fn sanitized_outbound_json(&self) -> Value {
        sanitized_outbound_name_settings(&self.outbound)
    }

    /// Computes the 64-bit FNV-1a sanitized hash for `domain`.
    ///
    /// - Legacy domains (`PerApp`, `Recovery`, `Helper`, `DefaultPrimary`, `Provider`) hash
    ///   `sanitized_outbound_name_settings(&self.outbound)` directly for 100% legacy compatibility.
    /// - Policy client domains (`PolicyFixed`, `PolicyGroup`) match the exact same hash when
    ///   `preferred_ip` is `Automatic` and DNS/bootstrap overrides are empty, and include
    ///   non-default `preferred_ip` / `dns_view` / `bootstrap_hosts` canonically so IP-preference
    ///   and bootstrap variants remain order-independent without leaking any secrets, IDs, or labels.
    pub fn sanitized_hash(&self, domain: OwnershipDomain) -> u64 {
        let sanitized = sanitized_outbound_name_settings(&self.outbound);
        let include_env = matches!(
            domain,
            OwnershipDomain::PolicyFixed
                | OwnershipDomain::PolicyGroup
                | OwnershipDomain::ProviderPolicyGroup
        ) && (self.preferred_ip != PreferredIp::Automatic
            || !self.dns_view.is_empty()
            || !self.bootstrap_hosts.is_empty());
        if !include_env {
            return fnv1a_64(sanitized.to_string().as_bytes());
        }
        let mut envelope = Map::new();
        envelope.insert("outbound".to_owned(), sanitized);
        if self.preferred_ip != PreferredIp::Automatic {
            let ip_str = match self.preferred_ip {
                PreferredIp::Automatic => "automatic",
                PreferredIp::Ipv4 => "ipv4",
                PreferredIp::Ipv6 => "ipv6",
            };
            envelope.insert("preferredIp".to_owned(), json!(ip_str));
        }
        if !self.dns_view.is_empty() {
            let exact: Map<String, Value> = self
                .dns_view
                .exact
                .iter()
                .map(|(k, v)| (k.clone(), Value::Array(v.clone())))
                .collect();
            let patterns: Map<String, Value> = self
                .dns_view
                .patterns
                .iter()
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect();
            envelope.insert(
                "dnsView".to_owned(),
                json!({"exact": exact, "patterns": patterns}),
            );
        }
        if !self.bootstrap_hosts.is_empty() {
            envelope.insert("bootstrapHosts".to_owned(), json!(self.bootstrap_hosts));
        }
        fnv1a_64(Value::Object(envelope).to_string().as_bytes())
    }

    /// Returns a clone of the normalized outbound JSON with `"tag"` set to `tag`.
    pub fn materialize_with_tag(&self, tag: &str) -> Value {
        let mut out = self.outbound.clone();
        if let Some(obj) = out.as_object_mut() {
            obj.insert("tag".to_owned(), json!(tag));
        }
        out
    }
}

impl fmt::Debug for EffectiveOutboundConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let protocol = self
            .outbound
            .get("protocol")
            .and_then(Value::as_str)
            .unwrap_or("<unknown>");
        write!(
            f,
            "EffectiveOutboundConfig(protocol={protocol:?}, preferred_ip={:?}, dependencies={}, has_dns_view={}, bootstrap_hosts={})",
            self.preferred_ip,
            self.dependencies.len(),
            !self.dns_view.is_empty(),
            self.bootstrap_hosts.len()
        )
    }
}

/// Snapshot of every tag, string literal, and wildcard selector prefix already present in a
/// provider profile or base compiled config, used to prevent tag collisions and accidental
/// capture by provider balancer/observatory wildcards (F4).
///
/// Backed by copy-on-write `Arc<BTreeSet<String>>` so cloning a registry during speculative
/// candidate evaluation in `rule_sets.rs` is O(1) unless mutated.
#[derive(Clone, Default, Eq, PartialEq)]
pub struct ProviderNamespace {
    occupied: Arc<BTreeSet<String>>,
    wildcards: Arc<BTreeSet<String>>,
}

impl ProviderNamespace {
    pub fn new() -> Self {
        Self::default()
    }

    /// Inspects `config` (provider profile or compiled config) collecting all occupied exact tags,
    /// config keys/strings up to [`MAX_TAG_BYTES`], and all unexpanded prefix wildcards from
    /// `routing.balancers[].selector`, `observatory.subjectSelector`, and
    /// `burstObservatory.subjectSelector`.
    pub fn from_config(config: &Value) -> Self {
        let mut ns = Self::new();
        ns.collect_config(config, true);
        ns
    }

    /// Collects all occupied exact tags and config strings from `config` without importing
    /// unexpanded selector wildcards (used inside `compile_tunnel` when provider selectors are
    /// immediately rewritten to `elarni-exact:` before any Elarni helpers are added).
    pub fn from_config_ignoring_wildcards(config: &Value) -> Self {
        let mut ns = Self::new();
        ns.collect_config(config, false);
        ns
    }

    fn collect_config(&mut self, config: &Value, collect_wildcards: bool) {
        let occupied = Arc::make_mut(&mut self.occupied);
        // Iterative traversal avoids stack overflow on adversarial deep JSON.
        let mut stack = vec![config];
        while let Some(node) = stack.pop() {
            match node {
                Value::String(text) => {
                    if !text.is_empty() && text.len() <= MAX_TAG_BYTES {
                        occupied.insert(text.clone());
                    }
                }
                Value::Array(items) => {
                    for item in items {
                        stack.push(item);
                    }
                }
                Value::Object(map) => {
                    for (key, value) in map {
                        if !key.is_empty() && key.len() <= MAX_TAG_BYTES {
                            occupied.insert(key.clone());
                        }
                        stack.push(value);
                    }
                }
                _ => {}
            }
        }
        // Explicitly inspect balancers and observatory selectors for exact tags and wildcards.
        self.inspect_balancers(
            config
                .pointer("/routing/balancers")
                .and_then(Value::as_array),
            collect_wildcards,
        );
        if let Some(sets) = config
            .get(crate::rule_sets::RULE_SETS_KEY)
            .and_then(|section| section.get("sets"))
            .and_then(Value::as_array)
        {
            for set in sets {
                self.inspect_balancers(
                    set.pointer("/routing/balancers").and_then(Value::as_array),
                    collect_wildcards,
                );
            }
        }
        for section in ["observatory", "burstObservatory"] {
            if let Some(selectors) = config
                .get(section)
                .and_then(|s| s.get("subjectSelector"))
                .and_then(Value::as_array)
            {
                for sel in selectors.iter().filter_map(Value::as_str) {
                    self.record_selector_str(sel, collect_wildcards);
                }
            }
        }
    }

    fn record_selector_str(&mut self, sel: &str, collect_wildcards: bool) {
        if let Some(exact) = sel.strip_prefix("elarni-exact:") {
            if !exact.is_empty() && exact.len() <= MAX_TAG_BYTES {
                Arc::make_mut(&mut self.occupied).insert(exact.to_owned());
            }
        } else if collect_wildcards {
            Arc::make_mut(&mut self.wildcards).insert(sel.to_owned());
        }
    }

    fn inspect_balancers(&mut self, balancers: Option<&Vec<Value>>, collect_wildcards: bool) {
        let Some(balancers) = balancers else {
            return;
        };
        for balancer in balancers {
            if let Some(tag) = balancer.get("tag").and_then(Value::as_str)
                && !tag.is_empty()
                && tag.len() <= MAX_TAG_BYTES
            {
                Arc::make_mut(&mut self.occupied).insert(tag.to_owned());
            }
            if let Some(fallback) = balancer.get("fallbackTag").and_then(Value::as_str)
                && !fallback.is_empty()
                && fallback.len() <= MAX_TAG_BYTES
            {
                Arc::make_mut(&mut self.occupied).insert(fallback.to_owned());
            }
            if let Some(selectors) = balancer.get("selector").and_then(Value::as_array) {
                for sel in selectors.iter().filter_map(Value::as_str) {
                    self.record_selector_str(sel, collect_wildcards);
                }
            }
        }
    }

    /// Absorbs all strings, tags, and unexpanded wildcard selectors from `config` into this
    /// namespace (used as compilation adds DNS hosts or helper sections).
    pub fn merge_config(&mut self, config: &Value) {
        self.collect_config(config, true);
    }

    pub fn add_occupied(&mut self, tag: impl Into<String>) {
        let tag = tag.into();
        if !tag.is_empty() && tag.len() <= MAX_TAG_BYTES {
            Arc::make_mut(&mut self.occupied).insert(tag);
        }
    }

    /// Registers an Xray selector string (`"elarni-exact:foo"` marks `"foo"` occupied; any other
    /// string, including `""`, registers a prefix wildcard matching `tag.starts_with(prefix)`).
    pub fn add_selector(&mut self, selector: impl Into<String>) {
        let selector = selector.into();
        if let Some(exact) = selector.strip_prefix("elarni-exact:") {
            self.add_occupied(exact.to_owned());
        } else {
            Arc::make_mut(&mut self.wildcards).insert(selector);
        }
    }

    pub fn add_wildcard(&mut self, prefix: impl Into<String>) {
        Arc::make_mut(&mut self.wildcards).insert(prefix.into());
    }

    pub fn is_occupied(&self, candidate: &str) -> bool {
        self.occupied.contains(candidate)
    }

    /// Returns the first registered wildcard prefix that matches `candidate` under Xray prefix
    /// matching (`candidate.starts_with(wildcard)`), if any.
    pub fn matching_wildcard(&self, candidate: &str) -> Option<&str> {
        self.wildcards
            .iter()
            .find(|wildcard| candidate.starts_with(wildcard.as_str()))
            .map(String::as_str)
    }

    /// Returns `true` iff `candidate` is neither exact-occupied nor matched by any wildcard.
    pub fn is_available(&self, candidate: &str) -> bool {
        !self.is_occupied(candidate) && self.matching_wildcard(candidate).is_none()
    }

    /// Returns `true` if an empty-string wildcard (`""`) captures the entire tag namespace.
    pub fn captures_all(&self) -> bool {
        self.wildcards.contains("")
    }
}

impl fmt::Debug for ProviderNamespace {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "ProviderNamespace(occupied={}, wildcards={})",
            self.occupied.len(),
            self.wildcards.len()
        )
    }
}

/// One placed outbound entry tracked by [`OutboundRegistry`].
/// `Debug` is redacted so credentials, hosts, and private owner identifiers never leak.
#[derive(Clone, Eq, PartialEq)]
pub struct PlacedOutbound {
    pub tag: String,
    pub domain: OwnershipDomain,
    pub effective: EffectiveOutboundConfig,
    pub sanitized_hash: u64,
    pub reserved: bool,
    pub endpoints: Vec<PlacedEndpointPath>,
    pub owners: Vec<LogicalOwner>,
}

impl fmt::Debug for PlacedOutbound {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "PlacedOutbound([REDACTED], domain={:?}, hash={:016x}, reserved={}, endpoints={}, owners={})",
            self.domain,
            self.sanitized_hash,
            self.reserved,
            self.endpoints.len(),
            self.owners.len()
        )
    }
}

/// One placement request submitted to [`OutboundRegistry::reconcile_retained`].
#[derive(Clone, Eq, PartialEq)]
pub struct PlacementRequest {
    pub domain: OwnershipDomain,
    pub effective: EffectiveOutboundConfig,
    pub owner: LogicalOwner,
    pub endpoints: Vec<PlacedEndpointPath>,
    /// Optional explicit tag (for `DefaultPrimary`, `Provider`, or named `Helper` outbounds).
    pub preferred_tag: Option<String>,
    /// Optional naming-hash override for freshly allocated Recovery tags (hashes the standing
    /// outbound before fragmentation/mux/fingerprint for legacy `{prefix}failover-<hash>` parity).
    pub(crate) naming_hash_override: Option<u64>,
}

impl PlacementRequest {
    pub fn new(
        domain: OwnershipDomain,
        effective: EffectiveOutboundConfig,
        owner: LogicalOwner,
        endpoints: Vec<PlacedEndpointPath>,
    ) -> Self {
        Self {
            domain,
            effective,
            owner,
            endpoints,
            preferred_tag: None,
            naming_hash_override: None,
        }
    }

    pub fn with_preferred_tag(mut self, tag: impl Into<String>) -> Self {
        self.preferred_tag = Some(tag.into());
        self
    }

    pub(crate) fn with_naming_hash(mut self, hash: u64) -> Self {
        self.naming_hash_override = Some(hash);
        self
    }
}

impl fmt::Debug for PlacementRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "PlacementRequest(domain={:?}, owner={:?}, endpoints={}, has_preferred_tag={})",
            self.domain,
            self.owner,
            self.endpoints.len(),
            self.preferred_tag.is_some()
        )
    }
}

/// In-memory snapshot of a placed outbound from a previous compile/running session used for
/// F4 retained-name reconciliation. Never persisted as a tag registry.
#[derive(Clone, Eq, PartialEq)]
pub struct RetainedOutbound {
    pub tag: String,
    pub domain: OwnershipDomain,
    pub effective: EffectiveOutboundConfig,
}

impl fmt::Debug for RetainedOutbound {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "RetainedOutbound([REDACTED], domain={:?}, effective={:?})",
            self.domain, self.effective
        )
    }
}

/// Reason F4 retained-name reconciliation requires an explicit safe core restart instead of
/// in-place live routing reload.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub enum RestartReason {
    /// Two or more targets shared a secret-only hash bucket with churn (at least one retained
    /// secret removed and at least one unmatched new secret added), making in-place tag
    /// preservation ambiguous.
    AmbiguousSecretCollision,
    /// The retained snapshot contained conflicting/duplicate entries for the same tag or the
    /// same `(domain, effective)` configuration under multiple tags.
    AmbiguousRetainedTag,
    /// A retained tag could not be preserved because the new provider namespace, a provider
    /// wildcard selector, or a reserved tag of another domain now occupies/captures it.
    RetainedTagConflict,
    /// The primary first outbound tag or its effective settings changed.
    PrimaryOutboundChanged,
    /// A retained Recovery member changed effective settings.
    RecoveryOutboundChanged,
}

/// Outcome of [`OutboundRegistry::reconcile_retained`].
#[derive(Clone, Eq, PartialEq)]
pub struct ReconciliationReport {
    /// Placed tag assigned to each input request, in exact request order.
    pub assigned_tags: Vec<String>,
    /// Retained tags preserved verbatim with identical `(domain, effective)` settings.
    pub preserved_tags: BTreeSet<String>,
    /// Newly allocated tags that did not exist in the retained snapshot.
    pub added_tags: BTreeSet<String>,
    /// Retained tags retired (never reused for changed effective settings).
    pub retired_tags: BTreeSet<String>,
    /// True when safe live reload is ambiguous or touches a restart-only outbound.
    pub requires_restart: bool,
    /// Typed secret-free reasons why `requires_restart` is true.
    pub restart_reasons: Vec<RestartReason>,
}

impl fmt::Debug for ReconciliationReport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "ReconciliationReport(assigned={}, preserved={}, added={}, retired={}, requires_restart={}, reasons={:?})",
            self.assigned_tags.len(),
            self.preserved_tags.len(),
            self.added_tags.len(),
            self.retired_tags.len(),
            self.requires_restart,
            self.restart_reasons
        )
    }
}

/// Checked outbound and physical-endpoint counts across ownership domains in [`OutboundRegistry`].
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct RegistryBudgetSummary {
    pub total_outbounds: u64,
    pub default_primary_outbounds: u64,
    pub provider_outbounds: u64,
    pub recovery_outbounds: u64,
    pub per_app_outbounds: u64,
    pub policy_fixed_outbounds: u64,
    pub policy_group_outbounds: u64,
    pub helper_outbounds: u64,
    pub total_physical_endpoints: u64,
    pub additional_physical_endpoints: u64,
}

/// Typed failure returned by [`OutboundRegistry`] operations.
#[derive(Clone, Debug, Error, Eq, PartialEq)]
pub enum OutboundRegistryError {
    #[error("outbound configuration must be a JSON object")]
    InvalidOutbound,
    #[error("outbound tag is empty, oversized, or contains control characters")]
    InvalidTag,
    #[error("namespace prefix is empty, oversized, or contains control characters")]
    InvalidPrefix,
    #[error("logical owner does not match requested ownership domain")]
    OwnerDomainMismatch,
    #[error("primary outbound is already reserved in this compile")]
    PrimaryAlreadyReserved,
    #[error("tag conflicts with a permanently reserved primary or recovery tag")]
    ReservedTagConflict,
    #[error("tag is already placed in this compile")]
    TagAlreadyPlaced,
    #[error("provider wildcard selector captures all candidate outbound namespaces")]
    WildcardCapturesNamespace,
    #[error("no collision-free outbound tag suffix is available")]
    TagSpaceExhausted,
    #[error(transparent)]
    BudgetExceeded(#[from] BudgetError),
}

fn validate_tag_str(tag: &str) -> Result<(), OutboundRegistryError> {
    if tag.is_empty() || tag.len() > MAX_TAG_BYTES || tag.chars().any(char::is_control) {
        return Err(OutboundRegistryError::InvalidTag);
    }
    Ok(())
}

/// Compile-scoped registry tracking placed outbounds, ownership domains, full normalized
/// effective configurations, physical endpoint paths, permanently reserved primary/Recovery
/// tags (F1), provider namespace/wildcard collision avoidance (F4), and reverse owner maps.
#[derive(Clone)]
pub struct OutboundRegistry {
    base_prefix: String,
    namespace: ProviderNamespace,
    max_outbounds: usize,
    primary_tag: Option<String>,
    reserved_tags: BTreeSet<String>,
    entries: Vec<PlacedOutbound>,
    index_by_tag: BTreeMap<String, usize>,
}

impl fmt::Debug for OutboundRegistry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let owner_links: usize = self.entries.iter().map(|e| e.owners.len()).sum();
        write!(
            f,
            "OutboundRegistry(prefix={:?}, entries={}, reserved={}, owner_links={}, max_outbounds={})",
            self.base_prefix,
            self.entries.len(),
            self.reserved_tags.len(),
            owner_links,
            self.max_outbounds
        )
    }
}

impl OutboundRegistry {
    /// Creates an empty compile-scoped registry with the common absolute outbound ceiling
    /// (`COMMON_MAX_OUTBOUNDS = 1,024`).
    pub fn new(
        base_prefix: impl Into<String>,
        namespace: ProviderNamespace,
    ) -> Result<Self, OutboundRegistryError> {
        Self::with_max_outbounds(base_prefix, namespace, COMMON_MAX_OUTBOUNDS)
    }

    /// Creates an empty compile-scoped registry enforcing `max_outbounds` (clamped to
    /// `COMMON_MAX_OUTBOUNDS`).
    pub fn with_max_outbounds(
        base_prefix: impl Into<String>,
        namespace: ProviderNamespace,
        max_outbounds: usize,
    ) -> Result<Self, OutboundRegistryError> {
        let base_prefix = base_prefix.into();
        if base_prefix.is_empty()
            || base_prefix.len() > 64
            || base_prefix.chars().any(char::is_control)
        {
            return Err(OutboundRegistryError::InvalidPrefix);
        }
        Ok(Self {
            base_prefix,
            namespace,
            max_outbounds: max_outbounds.min(COMMON_MAX_OUTBOUNDS),
            primary_tag: None,
            reserved_tags: BTreeSet::new(),
            entries: Vec::new(),
            index_by_tag: BTreeMap::new(),
        })
    }

    /// Builds a compile-scoped registry from a raw provider profile JSON, preserving all
    /// provider tags, strings, and unexpanded wildcard selectors in [`ProviderNamespace`],
    /// choosing a prefix disjoint from provider outbound tags, permanently reserving the first
    /// outbound as [`OwnershipDomain::DefaultPrimary`], and registering remaining provider
    /// outbounds under [`OwnershipDomain::Provider`].
    pub fn from_provider_profile(profile: &Value) -> Result<Self, OutboundRegistryError> {
        let outbounds = profile
            .get("outbounds")
            .and_then(Value::as_array)
            .ok_or(OutboundRegistryError::InvalidOutbound)?;
        if outbounds.is_empty() {
            return Err(OutboundRegistryError::InvalidOutbound);
        }
        let mut provider_tags = BTreeSet::new();
        for outbound in outbounds {
            let tag = outbound["tag"]
                .as_str()
                .ok_or(OutboundRegistryError::InvalidTag)?;
            validate_tag_str(tag)?;
            if !provider_tags.insert(tag.to_owned()) {
                return Err(OutboundRegistryError::TagAlreadyPlaced);
            }
        }
        let base_prefix = (0..)
            .map(|index| {
                if index == 0 {
                    DEFAULT_NAMESPACE_PREFIX.to_owned()
                } else {
                    format!("elarni{index}-")
                }
            })
            .find(|prefix| provider_tags.iter().all(|tag| !tag.starts_with(prefix)))
            .unwrap();
        let namespace = ProviderNamespace::from_config(profile);
        let mut registry = Self::new(base_prefix, namespace)?;
        let dns_index = DnsHostViewIndex::new(&profile["dns"]["hosts"]);
        let all_endpoints = profile_endpoints(profile).unwrap_or_default();
        for (idx, outbound) in outbounds.iter().enumerate() {
            let tag = outbound["tag"].as_str().unwrap().to_owned();
            let dns_view = dns_index.view_for(&all_endpoints, idx);
            let endpoints = placed_endpoints_for_outbound(&all_endpoints, idx, Some(idx));
            let effective = EffectiveOutboundConfig::new(
                outbound.clone(),
                PreferredIp::Automatic,
                dns_view,
                BTreeMap::new(),
            )?;
            if idx == 0 {
                registry.reserve_primary(tag, effective, endpoints)?;
            } else {
                registry.register_provider_outbound(tag, effective, endpoints)?;
            }
        }
        Ok(registry)
    }

    /// Builds a registry from an already-compiled Xray config JSON, permanently reserving the
    /// first outbound (`DefaultPrimary`) and any `{prefix}failover-*` members (`Recovery`), while
    /// classifying existing Per-App, Policy, Helper, and Provider outbounds.
    pub fn from_compiled_config(
        config: &Value,
        base_prefix: &str,
    ) -> Result<Self, OutboundRegistryError> {
        Self::from_compiled_config_with_options(config, base_prefix, PreferredIp::Automatic, &[])
    }

    /// Like [`Self::from_compiled_config`], allowing callers to pass `preferred_ip` and explicit
    /// Recovery member tags (in case a Recovery member used an escalated prefix).
    pub(crate) fn from_compiled_config_with_options(
        config: &Value,
        base_prefix: &str,
        preferred_ip: PreferredIp,
        explicit_recovery_tags: &[String],
    ) -> Result<Self, OutboundRegistryError> {
        let namespace = ProviderNamespace::from_config(config);
        let mut registry = Self::new(base_prefix.to_owned(), namespace)?;
        let dns_index = DnsHostViewIndex::new(&config["dns"]["hosts"]);
        let all_endpoints = profile_endpoints(config).unwrap_or_default();
        let failover_prefix = format!("{base_prefix}{RECOVERY_ROLE_SEGMENT}");
        let per_app_prefix = format!("{base_prefix}{PER_APP_ROLE_SEGMENT}");
        let policy_fixed_prefix = format!("{base_prefix}{POLICY_FIXED_ROLE_SEGMENT}");
        let policy_group_prefix = format!("{base_prefix}{POLICY_GROUP_ROLE_SEGMENT}");
        let outbounds = config["outbounds"]
            .as_array()
            .ok_or(OutboundRegistryError::InvalidOutbound)?;
        for (idx, outbound) in outbounds.iter().enumerate() {
            let tag = outbound["tag"]
                .as_str()
                .ok_or(OutboundRegistryError::InvalidTag)?;
            validate_tag_str(tag)?;
            let dns_view = dns_index.view_for(&all_endpoints, idx);
            let endpoints = placed_endpoints_for_outbound(&all_endpoints, idx, Some(idx));
            if idx == 0 {
                let effective = EffectiveOutboundConfig::new(
                    outbound.clone(),
                    preferred_ip,
                    dns_view,
                    BTreeMap::new(),
                )?;
                registry.reserve_primary(tag.to_owned(), effective, endpoints)?;
                continue;
            }
            let is_recovery = explicit_recovery_tags.iter().any(|r| r == tag)
                || tag.starts_with(&failover_prefix);
            let is_helper_protocol = matches!(
                outbound["protocol"].as_str(),
                Some("freedom" | "blackhole" | "dns" | "loopback")
            );
            let (domain, owner, mut eff_ip) = if is_recovery {
                (
                    OwnershipDomain::Recovery,
                    LogicalOwner::RecoveryMember {
                        server_index: None,
                        candidate_index: None,
                        rule_set: None,
                    },
                    preferred_ip,
                )
            } else if tag.starts_with(&per_app_prefix) {
                (
                    OwnershipDomain::PerApp,
                    LogicalOwner::PerApp {
                        process: tag.to_owned(),
                    },
                    // Legacy Per-App outbounds do not inherit tunnel `preferred_ip`.
                    PreferredIp::Automatic,
                )
            } else if tag.starts_with(&policy_fixed_prefix)
                || tag.starts_with("elarni-policy-fixed-")
            {
                (
                    OwnershipDomain::PolicyFixed,
                    LogicalOwner::PolicyFixed {
                        rule_id: tag.to_owned(),
                        server_slot: 0,
                    },
                    preferred_ip,
                )
            } else if tag.starts_with(&policy_group_prefix)
                || tag.starts_with("elarni-policy-group-")
            {
                (
                    OwnershipDomain::PolicyGroup,
                    LogicalOwner::PolicyGroupMember {
                        group_slot: 0,
                        member_slot: 0,
                        server_slot: 0,
                    },
                    preferred_ip,
                )
            } else if tag.starts_with("elarni-policy-provider-") {
                (
                    OwnershipDomain::ProviderPolicyGroup,
                    LogicalOwner::ProviderPolicyGroupMember {
                        group_slot: 0,
                        member_slot: 0,
                        provider_group_name: String::new(),
                    },
                    preferred_ip,
                )
            } else if is_helper_protocol || tag.starts_with(base_prefix) {
                (
                    OwnershipDomain::Helper,
                    LogicalOwner::Helper {
                        kind: classify_helper_kind(tag, outbound, base_prefix),
                    },
                    PreferredIp::Automatic,
                )
            } else {
                (
                    OwnershipDomain::Provider,
                    LogicalOwner::Provider {
                        original_tag: tag.to_owned(),
                    },
                    preferred_ip,
                )
            };
            let mut bootstrap_hosts = BTreeMap::new();
            let mut entry_dns_view = dns_view;
            if is_recovery {
                let matched_rule_set = config
                    .get(crate::rule_sets::RULE_SETS_KEY)
                    .and_then(|section| section.get("sets"))
                    .and_then(Value::as_array)
                    .and_then(|sets| {
                        sets.iter().find(|set| {
                            set.get("members")
                                .and_then(Value::as_array)
                                .is_some_and(|members| {
                                    members.iter().any(|member| member.as_str() == Some(tag))
                                })
                        })
                    });
                if let Some(rule_set) = matched_rule_set {
                    eff_ip = infer_rule_set_preferred_ip(rule_set, outbounds, base_prefix, eff_ip);
                    entry_dns_view = crate::profile::outbound_dns_view(
                        &all_endpoints,
                        idx,
                        &rule_set["dns"]["hosts"],
                    );
                    bootstrap_hosts = crate::profile::own_hosts(&all_endpoints, idx)
                        .into_iter()
                        .collect();
                } else if let Some(own_hosts_obj) = config
                    .get(crate::profile::FAILOVER_HOSTS_KEY)
                    .and_then(|map| map.get(tag))
                    .and_then(Value::as_object)
                {
                    let mut merged = config["dns"]["hosts"]
                        .as_object()
                        .cloned()
                        .unwrap_or_default();
                    for (name, val) in own_hosts_obj {
                        let addrs: Vec<String> = match val {
                            Value::Array(items) => items
                                .iter()
                                .filter_map(Value::as_str)
                                .map(str::to_owned)
                                .collect(),
                            Value::String(s) => vec![s.clone()],
                            _ => Vec::new(),
                        };
                        if !addrs.is_empty() {
                            bootstrap_hosts.insert(name.clone(), addrs);
                        }
                        if !merged.keys().any(|key| host_key(key) == host_key(name)) {
                            merged.insert(name.clone(), val.clone());
                        }
                    }
                    entry_dns_view = crate::profile::outbound_dns_view(
                        &all_endpoints,
                        idx,
                        &Value::Object(merged),
                    );
                }
            }
            let effective = EffectiveOutboundConfig::new(
                outbound.clone(),
                eff_ip,
                entry_dns_view,
                bootstrap_hosts,
            )?;
            registry.insert_explicit_entry(
                tag.to_owned(),
                domain,
                effective,
                owner,
                endpoints,
                domain.is_reserved_domain(),
            )?;
        }
        Ok(registry)
    }

    pub fn base_prefix(&self) -> &str {
        &self.base_prefix
    }

    pub fn namespace(&self) -> &ProviderNamespace {
        &self.namespace
    }

    pub fn namespace_mut(&mut self) -> &mut ProviderNamespace {
        &mut self.namespace
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn primary_tag(&self) -> Option<&str> {
        self.primary_tag.as_deref()
    }

    pub fn is_reserved(&self, tag: &str) -> bool {
        self.reserved_tags.contains(tag)
    }

    pub fn reserved_tags(&self) -> &BTreeSet<String> {
        &self.reserved_tags
    }

    pub fn entry(&self, tag: &str) -> Option<&PlacedOutbound> {
        self.index_by_tag.get(tag).map(|&idx| &self.entries[idx])
    }

    pub fn entries(&self) -> impl Iterator<Item = &PlacedOutbound> {
        self.entries.iter()
    }

    pub fn entries_in_domain(&self, domain: OwnershipDomain) -> Vec<&PlacedOutbound> {
        self.entries
            .iter()
            .filter(|entry| entry.domain == domain)
            .collect()
    }

    /// Reverse owner lookup: returns all logical owners attached to `tag`.
    pub fn owners_of(&self, tag: &str) -> &[LogicalOwner] {
        self.entry(tag).map_or(&[], |entry| entry.owners.as_slice())
    }

    /// Complete reverse map `placed_tag -> &[LogicalOwner]` for diagnostics, manifest emission,
    /// readiness checks, and cleanup.
    pub fn reverse_owner_map(&self) -> BTreeMap<&str, &[LogicalOwner]> {
        self.entries
            .iter()
            .map(|entry| (entry.tag.as_str(), entry.owners.as_slice()))
            .collect()
    }

    pub fn endpoints_of(&self, tag: &str) -> &[PlacedEndpointPath] {
        self.entry(tag)
            .map_or(&[], |entry| entry.endpoints.as_slice())
    }

    /// Returns all logical owners whose placed outbound owns `address_path`.
    pub fn owners_of_endpoint_path(&self, address_path: &str) -> Vec<&LogicalOwner> {
        let mut owners = Vec::new();
        for entry in &self.entries {
            if entry
                .endpoints
                .iter()
                .any(|ep| ep.address_path == address_path)
            {
                owners.extend(entry.owners.iter());
            }
        }
        owners
    }

    /// Permanently reserves the primary first outbound tag (`OwnershipDomain::DefaultPrimary`, F1).
    pub fn reserve_primary(
        &mut self,
        tag: impl Into<String>,
        effective: EffectiveOutboundConfig,
        endpoints: Vec<PlacedEndpointPath>,
    ) -> Result<String, OutboundRegistryError> {
        if self.primary_tag.is_some() {
            return Err(OutboundRegistryError::PrimaryAlreadyReserved);
        }
        let tag = tag.into();
        validate_tag_str(&tag)?;
        self.insert_explicit_entry(
            tag.clone(),
            OwnershipDomain::DefaultPrimary,
            effective,
            LogicalOwner::DefaultPrimary,
            endpoints,
            true,
        )?;
        self.primary_tag = Some(tag.clone());
        Ok(tag)
    }

    /// Registers a non-first provider-defined outbound in the compile-scoped registry.
    pub fn register_provider_outbound(
        &mut self,
        tag: impl Into<String>,
        effective: EffectiveOutboundConfig,
        endpoints: Vec<PlacedEndpointPath>,
    ) -> Result<String, OutboundRegistryError> {
        let tag = tag.into();
        validate_tag_str(&tag)?;
        let owner = LogicalOwner::Provider {
            original_tag: tag.clone(),
        };
        self.insert_explicit_entry(
            tag.clone(),
            OwnershipDomain::Provider,
            effective,
            owner,
            endpoints,
            false,
        )?;
        Ok(tag)
    }

    /// Registers a known infrastructure helper with an explicit tag (e.g. `elarni-direct`,
    /// `elarni-block`, `elarni-dns`, `elarni-fragment-0`).
    pub fn register_helper_with_tag(
        &mut self,
        tag: impl Into<String>,
        effective: EffectiveOutboundConfig,
        kind: HelperOwnerKind,
        endpoints: Vec<PlacedEndpointPath>,
    ) -> Result<String, OutboundRegistryError> {
        let tag = tag.into();
        validate_tag_str(&tag)?;
        if self.reserved_tags.contains(&tag) {
            return Err(OutboundRegistryError::ReservedTagConflict);
        }
        self.insert_explicit_entry(
            tag.clone(),
            OwnershipDomain::Helper,
            effective,
            LogicalOwner::Helper { kind },
            endpoints,
            false,
        )?;
        Ok(tag)
    }

    /// Places a permanently reserved Recovery member (`OwnershipDomain::Recovery`, F1).
    ///
    /// Deduplicates ONLY within `OwnershipDomain::Recovery` on exact full effective config match
    /// (never reuses `DefaultPrimary`, `PerApp`, `PolicyFixed`, or `PolicyGroup`).
    pub fn place_recovery(
        &mut self,
        effective: EffectiveOutboundConfig,
        owner: LogicalOwner,
        endpoints: Vec<PlacedEndpointPath>,
    ) -> Result<String, OutboundRegistryError> {
        if owner.domain() != OwnershipDomain::Recovery {
            return Err(OutboundRegistryError::OwnerDomainMismatch);
        }
        let hash = effective.sanitized_hash(OwnershipDomain::Recovery);
        self.place_hashed_internal(
            OwnershipDomain::Recovery,
            RECOVERY_ROLE_SEGMENT,
            hash,
            effective,
            owner,
            endpoints,
            true,
            &BTreeSet::new(),
        )
    }

    /// Places a Per-App server or local-proxy target (`OwnershipDomain::PerApp`, `{prefix}app-<hash>`).
    ///
    /// Never reuses `DefaultPrimary`, `Recovery`, `PolicyFixed`, or `PolicyGroup` tags.
    pub fn place_per_app(
        &mut self,
        effective: EffectiveOutboundConfig,
        process: impl Into<String>,
        endpoints: Vec<PlacedEndpointPath>,
    ) -> Result<String, OutboundRegistryError> {
        let owner = LogicalOwner::PerApp {
            process: process.into(),
        };
        self.place(OwnershipDomain::PerApp, effective, owner, endpoints)
    }

    /// Places an explicit fixed-server policy target (`OwnershipDomain::PolicyFixed`,
    /// `{prefix}policy-fixed-<hash>`).
    ///
    /// Never reuses `DefaultPrimary`, `Recovery`, `PerApp`, or `PolicyGroup` tags.
    /// `server_slot` is recorded solely for diagnostics/manifest and never affects the tag (F4).
    pub fn place_policy_fixed(
        &mut self,
        effective: EffectiveOutboundConfig,
        rule_id: impl Into<String>,
        server_slot: u32,
        endpoints: Vec<PlacedEndpointPath>,
    ) -> Result<String, OutboundRegistryError> {
        let owner = LogicalOwner::PolicyFixed {
            rule_id: rule_id.into(),
            server_slot,
        };
        self.place(OwnershipDomain::PolicyFixed, effective, owner, endpoints)
    }

    /// Places a policy server-group member client (`OwnershipDomain::PolicyGroup`,
    /// `{prefix}policy-group-<hash>`).
    ///
    /// Deduplicates only within `OwnershipDomain::PolicyGroup` when complete effective
    /// configuration matches (e.g. common member shared by two groups). Never reuses
    /// `DefaultPrimary`, `Recovery`, `PerApp`, or `PolicyFixed` tags.
    /// Session slots never affect the assigned tag (F4).
    pub fn place_policy_group_member(
        &mut self,
        effective: EffectiveOutboundConfig,
        group_slot: u32,
        member_slot: u32,
        server_slot: u32,
        endpoints: Vec<PlacedEndpointPath>,
    ) -> Result<String, OutboundRegistryError> {
        let owner = LogicalOwner::PolicyGroupMember {
            group_slot,
            member_slot,
            server_slot,
        };
        self.place(OwnershipDomain::PolicyGroup, effective, owner, endpoints)
    }

    /// Places a rule-set helper copy (`OwnershipDomain::Helper`, `{prefix}set-<hash>`),
    /// deduplicating only against other `RuleSetCopy` helper entries whose full effective
    /// configuration (including DNS view and dependencies) matches. Never reuses `PolicyBlock`
    /// or reserved `DefaultPrimary`/`Recovery` tags.
    pub fn place_rule_set_helper(
        &mut self,
        effective: EffectiveOutboundConfig,
        endpoints: Vec<PlacedEndpointPath>,
    ) -> Result<String, OutboundRegistryError> {
        let hash = effective.sanitized_hash(OwnershipDomain::Helper);
        let owner = LogicalOwner::Helper {
            kind: HelperOwnerKind::RuleSetCopy,
        };
        if let Some(existing) = self.entries.iter().find(|entry| {
            entry.domain == OwnershipDomain::Helper
                && !entry.reserved
                && entry.sanitized_hash == hash
                && entry.owners.contains(&owner)
                && entry.effective == effective
        }) {
            return Ok(existing.tag.clone());
        }
        let tag = self.allocate_hashed_tag(RULE_SET_HELPER_ROLE_SEGMENT, hash, &BTreeSet::new())?;
        self.insert_entry_with_hash(
            tag.clone(),
            OwnershipDomain::Helper,
            effective,
            hash,
            owner,
            endpoints,
            false,
        )?;
        Ok(tag)
    }

    /// Allocates and registers the reserved fail-closed policy blackhole outbound
    /// (`{prefix}policy-block`), avoiding all provider tags, wildcards, and reserved tags.
    pub fn allocate_policy_block(&mut self) -> Result<String, OutboundRegistryError> {
        let effective = EffectiveOutboundConfig::from_outbound(json!({
            "protocol": "blackhole",
            "settings": {"response": {"type": "none"}}
        }))?;
        // Reuse existing PolicyBlock helper if already placed in this compile.
        if let Some(existing) = self.entries.iter().find(|entry| {
            entry.domain == OwnershipDomain::Helper
                && !entry.reserved
                && entry.owners.contains(&LogicalOwner::Helper {
                    kind: HelperOwnerKind::PolicyBlock,
                })
                && entry.effective == effective
        }) {
            return Ok(existing.tag.clone());
        }
        let tag = self.allocate_named_tag_for_policy(POLICY_BLOCK_SUFFIX, &BTreeSet::new())?;
        self.insert_explicit_entry(
            tag.clone(),
            OwnershipDomain::Helper,
            effective,
            LogicalOwner::Helper {
                kind: HelperOwnerKind::PolicyBlock,
            },
            Vec::new(),
            false,
        )?;
        Ok(tag)
    }

    /// Allocates a collision-free managed policy group balancer tag (`elarni-policy-group-<slot>`),
    /// avoiding all provider/Recovery balancer tags, wildcards, occupied strings, and outbound tags,
    /// and marks the allocated tag occupied in the registry namespace.
    pub fn allocate_policy_balancer_tag(
        &mut self,
        group_slot: u32,
    ) -> Result<String, OutboundRegistryError> {
        let mut blocked = BTreeSet::new();
        blocked.insert(crate::policy_manifest::PRIMARY_FAILOVER_BALANCER.to_owned());
        blocked.insert(format!("{}failover", self.base_prefix));
        let suffix = format!("{POLICY_GROUP_ROLE_SEGMENT}{group_slot}");
        let tag = self.allocate_named_tag_for_policy(&suffix, &blocked)?;
        self.namespace.add_occupied(tag.clone());
        Ok(tag)
    }

    /// Allocates a collision-free managed balancer tag for an imported provider automatic group
    /// (`elarni-policy-provider-group-<imported_idx>`), strictly disjoint from local
    /// `elarni-policy-group-*` balancers, provider/Recovery balancers, wildcards, and outbounds.
    pub fn allocate_provider_policy_balancer_tag(
        &mut self,
        imported_index: u32,
    ) -> Result<String, OutboundRegistryError> {
        let mut blocked = BTreeSet::new();
        blocked.insert(crate::policy_manifest::PRIMARY_FAILOVER_BALANCER.to_owned());
        blocked.insert(format!("{}failover", self.base_prefix));
        let suffix = format!("{POLICY_PROVIDER_BALANCER_SEGMENT}{imported_index}");
        let tag = self.allocate_named_tag_for_policy(&suffix, &blocked)?;
        self.namespace.add_occupied(tag.clone());
        Ok(tag)
    }

    /// Generic hash-named placement for `Recovery`, `PerApp`, `PolicyFixed`, `PolicyGroup`, and
    /// `Helper` domains. Enforces F1 ownership separation and F4 full-config deduplication.
    pub fn place(
        &mut self,
        domain: OwnershipDomain,
        effective: EffectiveOutboundConfig,
        owner: LogicalOwner,
        endpoints: Vec<PlacedEndpointPath>,
    ) -> Result<String, OutboundRegistryError> {
        if owner.domain() != domain {
            return Err(OutboundRegistryError::OwnerDomainMismatch);
        }
        let role_segment = domain
            .role_prefix_segment()
            .ok_or(OutboundRegistryError::OwnerDomainMismatch)?;
        let hash = effective.sanitized_hash(domain);
        self.place_hashed_internal(
            domain,
            role_segment,
            hash,
            effective,
            owner,
            endpoints,
            domain.is_reserved_domain(),
            &BTreeSet::new(),
        )
    }

    /// Checks whether an already-placed outbound with exact tag `tag` may be safely reused by
    /// another rule set or caller for `(domain, effective)`.
    ///
    /// Strictly returns `None` if `tag` is permanently reserved (`DefaultPrimary` or `Recovery`),
    /// belongs to an incompatible domain, or differs in any field of `effective`.
    pub fn find_reusable_by_tag(
        &self,
        tag: &str,
        domain: OwnershipDomain,
        effective: &EffectiveOutboundConfig,
    ) -> Option<&PlacedOutbound> {
        let entry = self.entry(tag)?;
        if entry.reserved || !domains_compatible_for_reuse(entry.domain, domain) {
            return None;
        }
        (entry.effective == *effective).then_some(entry)
    }

    /// Updates the stored effective outbound JSON for an already-placed tag (e.g. after applying
    /// compile-time TLS fingerprint, fragmentation, or mux transforms in `compile_tunnel`).
    pub fn update_effective_outbound(
        &mut self,
        tag: &str,
        updated_outbound: Value,
    ) -> Result<(), OutboundRegistryError> {
        let Some(&idx) = self.index_by_tag.get(tag) else {
            return Err(OutboundRegistryError::InvalidTag);
        };
        let prev = &self.entries[idx].effective;
        let next = EffectiveOutboundConfig::new(
            updated_outbound,
            prev.preferred_ip,
            prev.dns_view.clone(),
            prev.bootstrap_hosts.clone(),
        )?;
        self.entries[idx].effective = next;
        Ok(())
    }

    /// Updates the recorded physical endpoint paths for an already-placed tag.
    pub fn set_endpoints(
        &mut self,
        tag: &str,
        endpoints: Vec<PlacedEndpointPath>,
    ) -> Result<(), OutboundRegistryError> {
        let Some(&idx) = self.index_by_tag.get(tag) else {
            return Err(OutboundRegistryError::InvalidTag);
        };
        self.entries[idx].endpoints = endpoints;
        Ok(())
    }

    /// Updates both the effective configuration and recorded endpoints for an already-placed tag
    /// (used once final DNS hosts and post-runtime transforms are materialized in `compile_tunnel`).
    pub(crate) fn update_entry_effective(
        &mut self,
        tag: &str,
        effective: EffectiveOutboundConfig,
        endpoints: Vec<PlacedEndpointPath>,
    ) -> Result<(), OutboundRegistryError> {
        let Some(&idx) = self.index_by_tag.get(tag) else {
            return Err(OutboundRegistryError::InvalidTag);
        };
        self.entries[idx].effective = effective;
        self.entries[idx].endpoints = endpoints;
        Ok(())
    }

    /// Merges strings, tags, and wildcard selectors from `config` into the registry's namespace.
    pub fn sync_namespace_from_config(&mut self, config: &Value) {
        self.namespace.merge_config(config);
    }

    /// Returns an in-memory snapshot of all placed outbounds for F4 retained-name reconciliation
    /// on a subsequent compile.
    pub fn retained_snapshot(&self) -> Vec<RetainedOutbound> {
        self.entries
            .iter()
            .map(|entry| RetainedOutbound {
                tag: entry.tag.clone(),
                domain: entry.domain,
                effective: entry.effective.clone(),
            })
            .collect()
    }

    /// Places `requests` into `self` while reconciling against a previous compile's `retained`
    /// snapshot (F4):
    /// - Preserves unambiguous retained names across reorders, insertions, and removals —
    ///   including across secret-only hash collisions.
    /// - NEVER reuses a retained tag whose effective configuration changed (allocating a fresh
    ///   tag instead and recording the old tag in `retired_tags`).
    /// - Flags `requires_restart = true` with typed `restart_reasons` whenever secret-only
    ///   collision churn, duplicate retained tags, provider namespace conflicts, or reserved
    ///   primary/Recovery changes make live preservation ambiguous or unsafe.
    pub fn reconcile_retained(
        &mut self,
        requests: &[PlacementRequest],
        retained: &[RetainedOutbound],
    ) -> Result<ReconciliationReport, OutboundRegistryError> {
        let mut extra_reasons = Vec::new();
        let assigned_tags = self.reconcile_retained_step(requests, retained, &mut extra_reasons)?;
        let mut report = self.finalize_reconciliation(retained, &extra_reasons);
        report.assigned_tags = assigned_tags;
        Ok(report)
    }

    /// Incremental stage of F4 reconciliation used across compile phases (`compile_tunnel`,
    /// `apply_per_app_routing_with_registry`, `rule_sets::stand_in`):
    /// - Pass 1 preserves unambiguous exact `(domain, effective)` matches from `retained`.
    /// - Pass 2 allocates fresh tags for unmatched requests while blocking ALL retained tags not
    ///   preserved by `self`, ensuring a retired/changed retained tag is never reused.
    /// - Records immediate conflict/ambiguity reasons (`AmbiguousRetainedTag`,
    ///   `RetainedTagConflict`, `PrimaryOutboundChanged`) in `restart_reasons`.
    pub(crate) fn reconcile_retained_step(
        &mut self,
        requests: &[PlacementRequest],
        retained: &[RetainedOutbound],
        restart_reasons: &mut Vec<RestartReason>,
    ) -> Result<Vec<String>, OutboundRegistryError> {
        for req in requests {
            if req.owner.domain() != req.domain {
                return Err(OutboundRegistryError::OwnerDomainMismatch);
            }
        }
        if requests.is_empty() {
            return Ok(Vec::new());
        }

        let push_reason = |reasons: &mut Vec<RestartReason>, reason: RestartReason| {
            if !reasons.contains(&reason) {
                reasons.push(reason);
            }
        };

        // Index retained entries by tag and `(domain, sanitized_hash)` bucket.
        let mut retained_by_tag: BTreeMap<&str, Vec<usize>> = BTreeMap::new();
        let mut retained_by_bucket: BTreeMap<(OwnershipDomain, u64), Vec<usize>> = BTreeMap::new();
        for (idx, item) in retained.iter().enumerate() {
            retained_by_tag
                .entry(item.tag.as_str())
                .or_default()
                .push(idx);
            let hash = item.effective.sanitized_hash(item.domain);
            retained_by_bucket
                .entry((item.domain, hash))
                .or_default()
                .push(idx);
        }

        let mut ambiguous_retained_indices: BTreeSet<usize> = BTreeSet::new();
        for indices in retained_by_tag.values() {
            if indices.len() > 1 {
                push_reason(restart_reasons, RestartReason::AmbiguousRetainedTag);
                ambiguous_retained_indices.extend(indices.iter().copied());
            }
        }

        let retained_matches_for =
            |domain: OwnershipDomain, effective: &EffectiveOutboundConfig| -> Vec<usize> {
                let hash = effective.sanitized_hash(domain);
                retained_by_bucket
                    .get(&(domain, hash))
                    .map(|indices| {
                        indices
                            .iter()
                            .copied()
                            .filter(|&idx| retained[idx].effective == *effective)
                            .collect()
                    })
                    .unwrap_or_default()
            };

        // Deduplicate requests into unique `(domain, effective)` candidates within each domain.
        struct UniqueCandidate {
            domain: OwnershipDomain,
            effective: EffectiveOutboundConfig,
            sanitized_hash: u64,
            naming_hash: u64,
            endpoints: Vec<PlacedEndpointPath>,
            preferred_tag: Option<String>,
            owners: Vec<LogicalOwner>,
            assigned_tag: Option<String>,
        }
        let mut unique: Vec<UniqueCandidate> = Vec::new();
        let mut request_to_unique: Vec<usize> = Vec::with_capacity(requests.len());
        for req in requests {
            let hash = req.effective.sanitized_hash(req.domain);
            let naming_hash = req.naming_hash_override.unwrap_or(hash);
            let existing = unique.iter().position(|cand| {
                cand.domain == req.domain
                    && cand.sanitized_hash == hash
                    && cand.preferred_tag == req.preferred_tag
                    && cand.effective == req.effective
            });
            if let Some(u_idx) = existing {
                if !unique[u_idx].owners.contains(&req.owner) {
                    unique[u_idx].owners.push(req.owner.clone());
                }
                request_to_unique.push(u_idx);
            } else {
                let u_idx = unique.len();
                unique.push(UniqueCandidate {
                    domain: req.domain,
                    effective: req.effective.clone(),
                    sanitized_hash: hash,
                    naming_hash,
                    endpoints: req.endpoints.clone(),
                    preferred_tag: req.preferred_tag.clone(),
                    owners: vec![req.owner.clone()],
                    assigned_tag: None,
                });
                request_to_unique.push(u_idx);
            }
        }

        let mut preserved_retained_indices: BTreeSet<usize> = BTreeSet::new();
        let mut blocked_retained_tags: BTreeSet<String> = BTreeSet::new();

        // Preserve retained tags already matched by pre-existing entries in `self`.
        for (r_idx, item) in retained.iter().enumerate() {
            if ambiguous_retained_indices.contains(&r_idx) {
                continue;
            }
            if let Some(existing) = self.entry(&item.tag)
                && existing.domain == item.domain
                && existing.effective == item.effective
            {
                preserved_retained_indices.insert(r_idx);
            }
        }

        // Pass 1: preserve unambiguous retained tags whose exact `(domain, effective)` matches
        // and whose tag remains free of provider namespace/wildcard/cross-domain conflicts.
        for cand in &mut unique {
            let matches = retained_matches_for(cand.domain, &cand.effective);
            if matches.is_empty() {
                continue;
            }
            if matches.len() > 1
                || matches
                    .iter()
                    .any(|idx| ambiguous_retained_indices.contains(idx))
            {
                push_reason(restart_reasons, RestartReason::AmbiguousRetainedTag);
                for idx in matches {
                    blocked_retained_tags.insert(retained[idx].tag.clone());
                }
                continue;
            }
            let r_idx = matches[0];
            let old_tag = &retained[r_idx].tag;
            let explicit_matches_old = cand.preferred_tag.as_deref() == Some(old_tag.as_str());

            if let Some(existing) = self.entry(old_tag) {
                if existing.domain == cand.domain && existing.effective == cand.effective {
                    for owner in &cand.owners {
                        self.attach_owner(old_tag, owner.clone());
                    }
                    cand.assigned_tag = Some(old_tag.clone());
                    preserved_retained_indices.insert(r_idx);
                    continue;
                }
                push_reason(restart_reasons, RestartReason::RetainedTagConflict);
                blocked_retained_tags.insert(old_tag.clone());
                continue;
            }

            let can_preserve = if explicit_matches_old {
                self.namespace.matching_wildcard(old_tag).is_none()
                    && !self.reserved_tags.contains(old_tag)
            } else {
                self.namespace.is_available(old_tag)
                    && !self.reserved_tags.contains(old_tag)
                    && cand.preferred_tag.is_none()
            };

            if !can_preserve {
                push_reason(restart_reasons, RestartReason::RetainedTagConflict);
                blocked_retained_tags.insert(old_tag.clone());
                continue;
            }

            let first_owner = cand.owners[0].clone();
            if cand.domain == OwnershipDomain::DefaultPrimary {
                self.reserve_primary(
                    old_tag.clone(),
                    cand.effective.clone(),
                    cand.endpoints.clone(),
                )?;
            } else {
                self.insert_entry_with_hash(
                    old_tag.clone(),
                    cand.domain,
                    cand.effective.clone(),
                    cand.naming_hash,
                    first_owner,
                    cand.endpoints.clone(),
                    cand.domain.is_reserved_domain(),
                )?;
            }
            for owner in cand.owners.iter().skip(1) {
                self.attach_owner(old_tag, owner.clone());
            }
            cand.assigned_tag = Some(old_tag.clone());
            preserved_retained_indices.insert(r_idx);
        }

        // Every retained tag NOT preserved in Pass 1 MUST NEVER be reused in Pass 2!
        for (idx, item) in retained.iter().enumerate() {
            if !preserved_retained_indices.contains(&idx) {
                blocked_retained_tags.insert(item.tag.clone());
            }
        }

        // Pass 2: allocate fresh collision-free tags for all unmatched candidates, strictly
        // forbidding reuse of any tag in `blocked_retained_tags`.
        for cand in &mut unique {
            if cand.assigned_tag.is_some() {
                continue;
            }
            let first_owner = cand.owners[0].clone();
            let tag = if let Some(ref preferred) = cand.preferred_tag {
                validate_tag_str(preferred)?;
                if blocked_retained_tags.contains(preferred) {
                    match cand.domain {
                        OwnershipDomain::DefaultPrimary => {
                            push_reason(restart_reasons, RestartReason::PrimaryOutboundChanged);
                            self.reserve_primary(
                                preferred.clone(),
                                cand.effective.clone(),
                                cand.endpoints.clone(),
                            )?
                        }
                        _ => {
                            push_reason(restart_reasons, RestartReason::RetainedTagConflict);
                            let fresh =
                                self.allocate_named_tag(preferred, &blocked_retained_tags)?;
                            self.insert_explicit_entry(
                                fresh.clone(),
                                cand.domain,
                                cand.effective.clone(),
                                first_owner,
                                cand.endpoints.clone(),
                                cand.domain.is_reserved_domain(),
                            )?;
                            fresh
                        }
                    }
                } else if cand.domain == OwnershipDomain::DefaultPrimary {
                    self.reserve_primary(
                        preferred.clone(),
                        cand.effective.clone(),
                        cand.endpoints.clone(),
                    )?
                } else {
                    self.insert_explicit_entry(
                        preferred.clone(),
                        cand.domain,
                        cand.effective.clone(),
                        first_owner,
                        cand.endpoints.clone(),
                        cand.domain.is_reserved_domain(),
                    )?;
                    preferred.clone()
                }
            } else {
                let role_segment = cand
                    .domain
                    .role_prefix_segment()
                    .ok_or(OutboundRegistryError::OwnerDomainMismatch)?;
                self.place_hashed_internal(
                    cand.domain,
                    role_segment,
                    cand.naming_hash,
                    cand.effective.clone(),
                    first_owner,
                    cand.endpoints.clone(),
                    cand.domain.is_reserved_domain(),
                    &blocked_retained_tags,
                )?
            };
            for owner in cand.owners.iter().skip(1) {
                self.attach_owner(&tag, owner.clone());
            }
            cand.assigned_tag = Some(tag);
        }

        Ok(request_to_unique
            .into_iter()
            .map(|u_idx| {
                unique[u_idx]
                    .assigned_tag
                    .clone()
                    .expect("every unique candidate is assigned in pass 1 or pass 2")
            })
            .collect())
    }

    /// Evaluates the complete F4 [`ReconciliationReport`] for the finalized registry `self`
    /// against `retained`, merging any conflict/ambiguity reasons captured during placement.
    pub(crate) fn finalize_reconciliation(
        &self,
        retained: &[RetainedOutbound],
        extra_reasons: &[RestartReason],
    ) -> ReconciliationReport {
        let mut restart_reasons: Vec<RestartReason> = Vec::new();
        let mut push_reason = |reason: RestartReason| {
            if !restart_reasons.contains(&reason) {
                restart_reasons.push(reason);
            }
        };
        for &reason in extra_reasons {
            push_reason(reason);
        }

        let mut all_retained_tags: BTreeSet<String> = BTreeSet::new();
        let mut retained_by_tag: BTreeMap<&str, Vec<usize>> = BTreeMap::new();
        let mut retained_by_bucket: BTreeMap<(OwnershipDomain, u64), Vec<usize>> = BTreeMap::new();
        for (idx, item) in retained.iter().enumerate() {
            all_retained_tags.insert(item.tag.clone());
            retained_by_tag
                .entry(item.tag.as_str())
                .or_default()
                .push(idx);
            let hash = item.effective.sanitized_hash(item.domain);
            retained_by_bucket
                .entry((item.domain, hash))
                .or_default()
                .push(idx);
        }

        let mut ambiguous_retained_indices: BTreeSet<usize> = BTreeSet::new();
        for indices in retained_by_tag.values() {
            if indices.len() > 1 {
                push_reason(RestartReason::AmbiguousRetainedTag);
                ambiguous_retained_indices.extend(indices.iter().copied());
            }
        }

        let mut preserved_tags: BTreeSet<String> = BTreeSet::new();
        let mut preserved_retained_indices: BTreeSet<usize> = BTreeSet::new();
        for (r_idx, item) in retained.iter().enumerate() {
            if ambiguous_retained_indices.contains(&r_idx) {
                continue;
            }
            if let Some(existing) = self.entry(&item.tag) {
                if existing.domain == item.domain && existing.effective == item.effective {
                    preserved_tags.insert(item.tag.clone());
                    preserved_retained_indices.insert(r_idx);
                } else if item.domain == OwnershipDomain::DefaultPrimary {
                    push_reason(RestartReason::PrimaryOutboundChanged);
                } else if item.domain == OwnershipDomain::Recovery {
                    push_reason(RestartReason::RecoveryOutboundChanged);
                }
            } else if item.domain == OwnershipDomain::DefaultPrimary && self.primary_tag.is_some() {
                push_reason(RestartReason::PrimaryOutboundChanged);
            }
        }

        // Group finalized entries by `(domain, effective.sanitized_hash(domain))` bucket to detect
        // ambiguous secret-only collision churn and reserved-domain replacements.
        let mut new_by_bucket: BTreeMap<(OwnershipDomain, u64), Vec<usize>> = BTreeMap::new();
        for (e_idx, entry) in self.entries.iter().enumerate() {
            let hash = entry.effective.sanitized_hash(entry.domain);
            new_by_bucket
                .entry((entry.domain, hash))
                .or_default()
                .push(e_idx);
        }

        let mut all_buckets: BTreeSet<(OwnershipDomain, u64)> = BTreeSet::new();
        all_buckets.extend(retained_by_bucket.keys().copied());
        all_buckets.extend(new_by_bucket.keys().copied());

        for bucket @ (domain, _) in all_buckets {
            let ret_list = retained_by_bucket
                .get(&bucket)
                .map_or(&[][..], Vec::as_slice);
            let new_list = new_by_bucket.get(&bucket).map_or(&[][..], Vec::as_slice);

            let unmatched_retained = ret_list
                .iter()
                .filter(|idx| !preserved_retained_indices.contains(idx))
                .count();
            let unmatched_new = new_list
                .iter()
                .filter(|&&e_idx| !preserved_tags.contains(&self.entries[e_idx].tag))
                .count();

            if unmatched_retained > 0 && unmatched_new > 0 {
                match domain {
                    OwnershipDomain::DefaultPrimary => {
                        push_reason(RestartReason::PrimaryOutboundChanged);
                    }
                    OwnershipDomain::Recovery => {
                        push_reason(RestartReason::RecoveryOutboundChanged);
                    }
                    OwnershipDomain::PerApp
                    | OwnershipDomain::PolicyFixed
                    | OwnershipDomain::PolicyGroup
                    | OwnershipDomain::ProviderPolicyGroup => {
                        if ret_list.len() >= 2 || new_list.len() >= 2 {
                            push_reason(RestartReason::AmbiguousSecretCollision);
                        }
                    }
                    OwnershipDomain::Provider | OwnershipDomain::Helper => {}
                }
            }
        }

        let had_retained_primary = retained
            .iter()
            .any(|item| item.domain == OwnershipDomain::DefaultPrimary);
        let primary_preserved = retained.iter().enumerate().any(|(idx, item)| {
            item.domain == OwnershipDomain::DefaultPrimary
                && preserved_retained_indices.contains(&idx)
        });
        if had_retained_primary && !primary_preserved && self.primary_tag.is_some() {
            push_reason(RestartReason::PrimaryOutboundChanged);
        }

        let added_tags: BTreeSet<String> = self
            .entries
            .iter()
            .map(|e| &e.tag)
            .filter(|tag| !preserved_tags.contains(*tag))
            .cloned()
            .collect();
        let retired_tags: BTreeSet<String> = all_retained_tags
            .difference(&preserved_tags)
            .cloned()
            .collect();

        // Hard F4 invariant: no newly added client/recovery tag may ever reuse a retired retained tag.
        debug_assert!(
            added_tags
                .iter()
                .filter(|t| {
                    self.entry(t).is_some_and(|e| {
                        matches!(
                            e.domain,
                            OwnershipDomain::Recovery
                                | OwnershipDomain::PerApp
                                | OwnershipDomain::PolicyFixed
                                | OwnershipDomain::PolicyGroup
                                | OwnershipDomain::ProviderPolicyGroup
                        )
                    })
                })
                .all(|t| !retired_tags.contains(t))
        );

        ReconciliationReport {
            assigned_tags: Vec::new(),
            preserved_tags,
            added_tags,
            retired_tags,
            requires_restart: !restart_reasons.is_empty(),
            restart_reasons,
        }
    }

    /// Computes checked counts of placed physical outbound instances and physical endpoints per
    /// ownership domain, accurately counting intentionally separate F1 instances.
    pub fn budget_summary(&self) -> Result<RegistryBudgetSummary, BudgetError> {
        let mut summary = RegistryBudgetSummary::default();
        let add = |acc: u64, delta: u64, dim: BudgetDimension| -> Result<u64, BudgetError> {
            acc.checked_add(delta).ok_or(BudgetError::Overflow {
                dimension: dim,
                allowed: COMMON_MAX_OUTBOUNDS as u64,
            })
        };
        for entry in &self.entries {
            summary.total_outbounds =
                add(summary.total_outbounds, 1, BudgetDimension::FinalOutbounds)?;
            match entry.domain {
                OwnershipDomain::DefaultPrimary => {
                    summary.default_primary_outbounds = add(
                        summary.default_primary_outbounds,
                        1,
                        BudgetDimension::FinalOutbounds,
                    )?;
                }
                OwnershipDomain::Provider => {
                    summary.provider_outbounds = add(
                        summary.provider_outbounds,
                        1,
                        BudgetDimension::FinalOutbounds,
                    )?;
                }
                OwnershipDomain::Recovery => {
                    summary.recovery_outbounds = add(
                        summary.recovery_outbounds,
                        1,
                        BudgetDimension::FinalOutbounds,
                    )?;
                }
                OwnershipDomain::PerApp => {
                    summary.per_app_outbounds = add(
                        summary.per_app_outbounds,
                        1,
                        BudgetDimension::FinalOutbounds,
                    )?;
                }
                OwnershipDomain::PolicyFixed => {
                    summary.policy_fixed_outbounds = add(
                        summary.policy_fixed_outbounds,
                        1,
                        BudgetDimension::FinalOutbounds,
                    )?;
                }
                OwnershipDomain::PolicyGroup | OwnershipDomain::ProviderPolicyGroup => {
                    summary.policy_group_outbounds = add(
                        summary.policy_group_outbounds,
                        1,
                        BudgetDimension::FinalOutbounds,
                    )?;
                }
                OwnershipDomain::Helper => {
                    summary.helper_outbounds =
                        add(summary.helper_outbounds, 1, BudgetDimension::FinalOutbounds)?;
                }
            }
            let phys_count = entry.endpoints.iter().filter(|ep| ep.physical).count() as u64;
            summary.total_physical_endpoints = add(
                summary.total_physical_endpoints,
                phys_count,
                BudgetDimension::AdditionalPhysicalEndpoints,
            )?;
            if !matches!(
                entry.domain,
                OwnershipDomain::DefaultPrimary | OwnershipDomain::Provider
            ) {
                summary.additional_physical_endpoints = add(
                    summary.additional_physical_endpoints,
                    phys_count,
                    BudgetDimension::AdditionalPhysicalEndpoints,
                )?;
            }
        }
        Ok(summary)
    }

    /// Checks placed outbound instances and additional physical endpoints against PR 06's
    /// [`PolicyBudgetLimits`].
    pub fn check_budget(
        &self,
        limits: &PolicyBudgetLimits,
    ) -> Result<RegistryBudgetSummary, BudgetError> {
        let summary = self.budget_summary()?;
        let max_outbounds = limits.final_outbounds.min(COMMON_MAX_OUTBOUNDS as u64);
        if summary.total_outbounds > max_outbounds {
            return Err(BudgetError::Exceeded {
                dimension: BudgetDimension::FinalOutbounds,
                actual: summary.total_outbounds,
                allowed: max_outbounds,
            });
        }
        if let Some(max_endpoints) = limits.additional_physical_endpoints
            && summary.additional_physical_endpoints > max_endpoints
        {
            return Err(BudgetError::Exceeded {
                dimension: BudgetDimension::AdditionalPhysicalEndpoints,
                actual: summary.additional_physical_endpoints,
                allowed: max_endpoints,
            });
        }
        Ok(summary)
    }

    /// Cross-checks `config["outbounds"].len()` against `self.len()` and verifies the complete
    /// compiled Xray JSON against [`PolicyBudgetLimits`] via PR 06's checked budget helper.
    pub fn check_final_config_budget(
        &self,
        config: &Value,
        limits: &PolicyBudgetLimits,
    ) -> Result<FinalConfigMeasurement, BudgetError> {
        let outbounds = config
            .as_object()
            .and_then(|obj| obj.get("outbounds"))
            .and_then(Value::as_array)
            .ok_or(BudgetError::Policy(
                crate::policy::PolicyError::InvalidField("outbounds"),
            ))?;
        if outbounds.len() != self.entries.len() {
            return Err(BudgetError::Policy(
                crate::policy::PolicyError::InvalidField("outbounds"),
            ));
        }
        self.check_budget(limits)?;
        check_final_xray_config_budget(config, limits)
    }

    #[allow(clippy::too_many_arguments)]
    fn place_hashed_internal(
        &mut self,
        domain: OwnershipDomain,
        role_segment: &str,
        sanitized_hash: u64,
        effective: EffectiveOutboundConfig,
        owner: LogicalOwner,
        endpoints: Vec<PlacedEndpointPath>,
        reserved: bool,
        blocked_tags: &BTreeSet<String>,
    ) -> Result<String, OutboundRegistryError> {
        // Deduplicate ONLY within the exact same ownership domain AND ONLY when complete
        // normalized effective config matches value-for-value in memory (F1 + F4).
        // Never deduplicate against a reserved entry from another domain (nor across distinct
        // client domains with different close/health semantics).
        if let Some(existing_idx) = self.entries.iter().position(|entry| {
            entry.domain == domain
                && entry.effective == effective
                && !blocked_tags.contains(&entry.tag)
        }) {
            let entry = &mut self.entries[existing_idx];
            if !entry.owners.contains(&owner) {
                entry.owners.push(owner);
            }
            return Ok(entry.tag.clone());
        }

        let tag = if matches!(
            domain,
            OwnershipDomain::PolicyFixed
                | OwnershipDomain::PolicyGroup
                | OwnershipDomain::ProviderPolicyGroup
        ) {
            self.allocate_hashed_tag_for_policy(role_segment, sanitized_hash, blocked_tags)?
        } else {
            self.allocate_hashed_tag(role_segment, sanitized_hash, blocked_tags)?
        };
        self.insert_entry_with_hash(
            tag.clone(),
            domain,
            effective,
            sanitized_hash,
            owner,
            endpoints,
            reserved,
        )?;
        Ok(tag)
    }

    fn insert_explicit_entry(
        &mut self,
        tag: String,
        domain: OwnershipDomain,
        effective: EffectiveOutboundConfig,
        owner: LogicalOwner,
        endpoints: Vec<PlacedEndpointPath>,
        reserved: bool,
    ) -> Result<(), OutboundRegistryError> {
        let sanitized_hash = effective.sanitized_hash(domain);
        self.insert_entry_with_hash(
            tag,
            domain,
            effective,
            sanitized_hash,
            owner,
            endpoints,
            reserved,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn insert_entry_with_hash(
        &mut self,
        tag: String,
        domain: OwnershipDomain,
        effective: EffectiveOutboundConfig,
        sanitized_hash: u64,
        owner: LogicalOwner,
        endpoints: Vec<PlacedEndpointPath>,
        reserved: bool,
    ) -> Result<(), OutboundRegistryError> {
        validate_tag_str(&tag)?;
        if self.index_by_tag.contains_key(&tag) {
            return Err(OutboundRegistryError::TagAlreadyPlaced);
        }
        if !reserved && self.reserved_tags.contains(&tag) {
            return Err(OutboundRegistryError::ReservedTagConflict);
        }
        let next_len =
            self.entries
                .len()
                .checked_add(1)
                .ok_or(OutboundRegistryError::BudgetExceeded(
                    BudgetError::Overflow {
                        dimension: BudgetDimension::FinalOutbounds,
                        allowed: self.max_outbounds as u64,
                    },
                ))?;
        if next_len > self.max_outbounds {
            return Err(OutboundRegistryError::BudgetExceeded(
                BudgetError::Exceeded {
                    dimension: BudgetDimension::FinalOutbounds,
                    actual: next_len as u64,
                    allowed: self.max_outbounds as u64,
                },
            ));
        }
        let idx = self.entries.len();
        if reserved {
            self.reserved_tags.insert(tag.clone());
        }
        self.index_by_tag.insert(tag.clone(), idx);
        self.entries.push(PlacedOutbound {
            tag,
            domain,
            effective,
            sanitized_hash,
            reserved,
            endpoints,
            owners: vec![owner],
        });
        Ok(())
    }

    pub(crate) fn attach_owner(&mut self, tag: &str, owner: LogicalOwner) {
        if let Some(&idx) = self.index_by_tag.get(tag)
            && !self.entries[idx].owners.contains(&owner)
        {
            self.entries[idx].owners.push(owner);
        }
    }

    pub(crate) fn set_recovery_rule_set(&mut self, tag: &str, rule_set: Option<String>) {
        if let Some(&idx) = self.index_by_tag.get(tag) {
            for owner in &mut self.entries[idx].owners {
                if let LogicalOwner::RecoveryMember {
                    rule_set: slot_set, ..
                } = owner
                {
                    *slot_set = rule_set.clone();
                }
            }
        }
    }

    fn is_tag_taken(&self, candidate: &str, blocked_tags: &BTreeSet<String>) -> bool {
        self.namespace.is_occupied(candidate)
            || self.reserved_tags.contains(candidate)
            || self.index_by_tag.contains_key(candidate)
            || blocked_tags.contains(candidate)
    }

    fn candidate_prefixes(&self) -> Vec<String> {
        let mut prefixes =
            Vec::with_capacity(1 + MAX_ELARNI_PREFIX_INDEX + FALLBACK_NAMESPACE_ROOTS.len());
        prefixes.push(self.base_prefix.clone());
        for index in 1..=MAX_ELARNI_PREFIX_INDEX {
            let p = format!("elarni{index}-");
            if p != self.base_prefix {
                prefixes.push(p);
            }
        }
        for root in FALLBACK_NAMESPACE_ROOTS {
            let p = format!("{root}-");
            if p != self.base_prefix {
                prefixes.push(p);
            }
        }
        prefixes
    }

    /// Policy-owned tags (`elarni-policy-*`) prefer `DEFAULT_NAMESPACE_PREFIX` ("elarni-") first
    /// so they stay inside the reserved `elarni-policy-` namespace required by Go `PolicyManifest`
    /// validation even when an unrelated provider outbound (e.g. `elarni-custom`) escalated
    /// `base_prefix` to `elarni1-`, while still escaping any wildcard matching `elarni-policy-`.
    fn candidate_prefixes_for_policy(&self) -> Vec<String> {
        let mut prefixes =
            Vec::with_capacity(2 + MAX_ELARNI_PREFIX_INDEX + FALLBACK_NAMESPACE_ROOTS.len());
        prefixes.push(DEFAULT_NAMESPACE_PREFIX.to_owned());
        if self.base_prefix != DEFAULT_NAMESPACE_PREFIX {
            prefixes.push(self.base_prefix.clone());
        }
        for index in 1..=MAX_ELARNI_PREFIX_INDEX {
            let p = format!("elarni{index}-");
            if p != self.base_prefix {
                prefixes.push(p);
            }
        }
        for root in FALLBACK_NAMESPACE_ROOTS {
            let p = format!("{root}-");
            if p != self.base_prefix {
                prefixes.push(p);
            }
        }
        prefixes
    }

    fn allocate_hashed_tag(
        &self,
        role_segment: &str,
        sanitized_hash: u64,
        blocked_tags: &BTreeSet<String>,
    ) -> Result<String, OutboundRegistryError> {
        let suffix = format!("{role_segment}{sanitized_hash:016x}");
        self.allocate_named_tag(&suffix, blocked_tags)
    }

    fn allocate_hashed_tag_for_policy(
        &self,
        role_segment: &str,
        sanitized_hash: u64,
        blocked_tags: &BTreeSet<String>,
    ) -> Result<String, OutboundRegistryError> {
        let suffix = format!("{role_segment}{sanitized_hash:016x}");
        self.allocate_named_tag_for_policy(&suffix, blocked_tags)
    }

    fn allocate_named_tag(
        &self,
        suffix_name: &str,
        blocked_tags: &BTreeSet<String>,
    ) -> Result<String, OutboundRegistryError> {
        self.allocate_named_tag_with_prefixes(&self.candidate_prefixes(), suffix_name, blocked_tags)
    }

    fn allocate_named_tag_for_policy(
        &self,
        suffix_name: &str,
        blocked_tags: &BTreeSet<String>,
    ) -> Result<String, OutboundRegistryError> {
        self.allocate_named_tag_with_prefixes(
            &self.candidate_prefixes_for_policy(),
            suffix_name,
            blocked_tags,
        )
    }

    fn allocate_named_tag_with_prefixes(
        &self,
        prefixes: &[String],
        suffix_name: &str,
        blocked_tags: &BTreeSet<String>,
    ) -> Result<String, OutboundRegistryError> {
        if self.namespace.captures_all() {
            return Err(OutboundRegistryError::WildcardCapturesNamespace);
        }
        let mut saw_wildcard = false;
        for ns_prefix in prefixes {
            let base = format!("{ns_prefix}{suffix_name}");
            if base.len() > MAX_TAG_BYTES {
                continue;
            }
            if self.namespace.matching_wildcard(&base).is_some() {
                saw_wildcard = true;
                continue;
            }
            if !self.is_tag_taken(&base, blocked_tags) {
                return Ok(base);
            }
            let suffixed_prefix = format!("{base}-");
            if self.namespace.matching_wildcard(&suffixed_prefix).is_some() {
                saw_wildcard = true;
                continue;
            }
            for suffix in 1..=MAX_COLLISION_SUFFIXES {
                let candidate = format!("{base}-{suffix}");
                if candidate.len() > MAX_TAG_BYTES {
                    break;
                }
                if self.namespace.matching_wildcard(&candidate).is_some() {
                    saw_wildcard = true;
                    continue;
                }
                if !self.is_tag_taken(&candidate, blocked_tags) {
                    return Ok(candidate);
                }
            }
        }
        if saw_wildcard {
            Err(OutboundRegistryError::WildcardCapturesNamespace)
        } else {
            Err(OutboundRegistryError::TagSpaceExhausted)
        }
    }
}

fn domains_compatible_for_reuse(existing: OwnershipDomain, requested: OwnershipDomain) -> bool {
    if existing.is_reserved_domain() || requested.is_reserved_domain() {
        return false;
    }
    existing == requested
}

pub(crate) fn classify_helper_kind(
    tag: &str,
    outbound: &Value,
    base_prefix: &str,
) -> HelperOwnerKind {
    if let Some(rest) = tag.strip_prefix(base_prefix) {
        if rest == "direct" {
            return HelperOwnerKind::Direct;
        }
        if rest == "block" {
            return HelperOwnerKind::Block;
        }
        if rest == "dns" {
            return HelperOwnerKind::Dns;
        }
        if rest == "dns-forward" {
            return HelperOwnerKind::DnsForward;
        }
        if rest.starts_with("dns-bootstrap-") {
            return HelperOwnerKind::DnsBootstrap;
        }
        if rest.starts_with("fragment-") || rest == "fragment" {
            return HelperOwnerKind::Fragment;
        }
        if rest == "proxy" || rest == "dns-proxy" {
            return HelperOwnerKind::ProviderReentry;
        }
        if rest.starts_with("apps-") {
            return HelperOwnerKind::PerAppReentry;
        }
        if rest.starts_with(RULE_SET_HELPER_ROLE_SEGMENT) {
            return HelperOwnerKind::RuleSetCopy;
        }
        if rest == POLICY_BLOCK_SUFFIX || rest.starts_with(&format!("{POLICY_BLOCK_SUFFIX}-")) {
            return HelperOwnerKind::PolicyBlock;
        }
    }
    if tag.starts_with("elarni-apps-") {
        return HelperOwnerKind::PerAppReentry;
    }
    if tag == "elarni-policy-block" || tag.starts_with("elarni-policy-block-") {
        return HelperOwnerKind::PolicyBlock;
    }
    match outbound["protocol"].as_str() {
        Some("freedom") => HelperOwnerKind::Direct,
        Some("blackhole") => HelperOwnerKind::Block,
        Some("dns") => HelperOwnerKind::Dns,
        _ => HelperOwnerKind::Other,
    }
}

fn is_preference_bearing_direct_helper(outbound: &Value, base_prefix: &str) -> bool {
    let Some(tag) = outbound["tag"].as_str() else {
        return false;
    };
    let direct_tag = format!("{base_prefix}direct");
    let rule_set_prefix = format!("{base_prefix}{RULE_SET_HELPER_ROLE_SEGMENT}");
    if tag != direct_tag && !tag.starts_with(&rule_set_prefix) {
        return false;
    }
    if outbound["protocol"] != "freedom" {
        return false;
    }
    if outbound
        .get("streamSettings")
        .is_some_and(|value| !value.is_null())
    {
        return false;
    }
    let Some(settings) = outbound.get("settings").and_then(Value::as_object) else {
        return false;
    };
    if settings.contains_key("redirect") || settings.contains_key("fragment") {
        return false;
    }
    let Some(domain_strategy) = settings.get("domainStrategy").and_then(Value::as_str) else {
        return false;
    };
    outbound.get("targetStrategy").and_then(Value::as_str) == Some(domain_strategy)
}

fn infer_rule_set_preferred_ip(
    rule_set: &Value,
    outbounds: &[Value],
    base_prefix: &str,
    fallback: PreferredIp,
) -> PreferredIp {
    let referenced_tags: BTreeSet<&str> = rule_set
        .pointer("/routing/rules")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|rule| rule.get("outboundTag").and_then(Value::as_str))
        .collect();
    for outbound in outbounds {
        let Some(tag) = outbound["tag"].as_str() else {
            continue;
        };
        if !referenced_tags.contains(tag)
            || !is_preference_bearing_direct_helper(outbound, base_prefix)
        {
            continue;
        }
        match outbound
            .pointer("/settings/domainStrategy")
            .and_then(Value::as_str)
        {
            Some("ForceIPv4") => return PreferredIp::Ipv4,
            Some("ForceIPv6") => return PreferredIp::Ipv6,
            Some("AsIs") => return PreferredIp::Automatic,
            _ => {}
        }
    }
    match rule_set
        .pointer("/dns/queryStrategy")
        .and_then(Value::as_str)
    {
        Some("UseIPv4") => PreferredIp::Ipv4,
        Some("UseIPv6") => PreferredIp::Ipv6,
        Some("UseIP") => {
            if let Some(dns_overrides) = rule_set.get("dnsOutbounds").and_then(Value::as_object)
                && !dns_overrides.is_empty()
            {
                let checks_v6 = dns_overrides.values().any(|settings| {
                    settings.get("checkIPv6").and_then(Value::as_bool) == Some(true)
                });
                return if checks_v6 {
                    PreferredIp::Automatic
                } else {
                    PreferredIp::Ipv6
                };
            }
            for outbound in outbounds {
                if outbound["protocol"] == "dns"
                    && outbound["tag"]
                        .as_str()
                        .is_some_and(|tag| referenced_tags.contains(tag))
                {
                    return if outbound
                        .pointer("/settings/checkIPv6")
                        .and_then(Value::as_bool)
                        == Some(true)
                    {
                        PreferredIp::Automatic
                    } else {
                        PreferredIp::Ipv6
                    };
                }
            }
            PreferredIp::Automatic
        }
        _ => fallback,
    }
}
