//! Closed v1 supplemental `PolicyManifest`, `PolicyBudgetReport`, and independent
//! compiled-config self-validator matching `Vendor/libXray/xray/policy.go`
//! (PER_RULE_ROUTING_PLAN §§2.2 item 7, 3.2, 3.5, 4.3 PR 09).
//!
//! All internal constants are `pub(crate) const` (never `pub const`) so `cbindgen`
//! keeps `include/elarni_ffi.h` unchanged.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use serde::{Deserialize, Deserializer, Serialize};
use serde_json::{Value, json};
use thiserror::Error;

use crate::catalog::sha256_hex;
use crate::compiler::is_client_protocol;
use crate::policy::{PolicyGroupStrategy, UniqueJsonValue, deserialize_object, some_non_null};

/// Supported `PolicyManifest` contract version (matches Go `PolicyManifestVersion`).
pub(crate) const POLICY_MANIFEST_VERSION: u32 = 1;
/// Hard serialized byte cap for `PolicyManifest` JSON (matches Go `MaxPolicyManifestBytes`).
pub(crate) const MAX_POLICY_MANIFEST_BYTES: usize = 1024 * 1024;
/// Top-level compiled Xray config marker key paired with `PolicyManifest`.
pub(crate) const POLICY_MARKER_KEY: &str = "elarniPolicy";
/// Reserved tag prefix for all policy-owned tags and managed policy balancers.
pub(crate) const POLICY_MANAGED_PREFIX: &str = "elarni-policy-";
/// Exact-match Xray balancer selector prefix.
pub(crate) const EXACT_SELECTOR_PREFIX: &str = "elarni-exact:";
/// Reserved Recovery failover balancer tag.
pub(crate) const PRIMARY_FAILOVER_BALANCER: &str = "elarni-failover";

pub(crate) const MAX_MANIFEST_GROUPS: usize = 128;
pub(crate) const MAX_MANIFEST_MEMBERS_PER_GROUP: usize = 64;
pub(crate) const MAX_MANIFEST_RULES: usize = 4_096;
pub(crate) const MAX_MANIFEST_OWNERS: usize = 4_096;
pub(crate) const MAX_MANIFEST_REQUIRED_RULE_SETS: usize = 64;

/// Case-insensitive check for the reserved `elarni-policy-` namespace prefix
/// (matching Go `hasPolicyPrefixFold`).
pub(crate) fn has_policy_prefix_fold(tag: &str) -> bool {
    tag.len() >= POLICY_MANAGED_PREFIX.len()
        && tag
            .as_bytes()
            .get(..POLICY_MANAGED_PREFIX.len())
            .is_some_and(|prefix| prefix.eq_ignore_ascii_case(POLICY_MANAGED_PREFIX.as_bytes()))
}

/// Checks whether a tag is a valid non-empty string without control characters
/// in the reserved `elarni-policy-` namespace.
pub(crate) fn is_valid_policy_owned_tag(tag: &str) -> bool {
    tag.starts_with(POLICY_MANAGED_PREFIX)
        && tag.len() > POLICY_MANAGED_PREFIX.len()
        && !tag.chars().any(char::is_control)
}

/// Builds the top-level `"elarniPolicy"` compiled config marker JSON object.
pub(crate) fn policy_marker_json(revision: u64, block_tag: &str) -> Value {
    json!({
        "version": POLICY_MANIFEST_VERSION,
        "revision": revision,
        "blockTag": block_tag,
    })
}

/// Typed validation failure returned by [`PolicyManifest`] decoding and self-validation.
#[derive(Clone, Debug, Error, Eq, PartialEq)]
pub enum PolicyManifestError {
    #[error("policy manifest exceeds {max} bytes")]
    Oversized { max: usize },
    #[error("unsupported policy manifest version: {0}")]
    UnsupportedVersion(u32),
    #[error("malformed policy manifest JSON")]
    InvalidJson,
    #[error("invalid policy manifest field: {0}")]
    InvalidField(&'static str),
    #[error("compiled config digest does not match policyManifest.configDigest")]
    DigestMismatch,
    #[error("compiled config missing or invalid elarniPolicy marker")]
    InvalidMarker,
    #[error("policy blockTag is missing, not blackhole, or collides with reserved tag")]
    InvalidBlockTag,
    #[error("policy group or member collides with reserved primary/recovery tag")]
    ReservedTagCollision,
    #[error("policy member outbound is missing or uses a disallowed protocol")]
    InvalidMemberOutbound,
    #[error("managed policy balancer is missing, duplicated, or lacks exact blackhole selector")]
    InvalidManagedBalancer,
    #[error("undeclared policy-prefixed balancer in compiled routing.balancers")]
    UndeclaredPolicyBalancer,
    #[error("non-policy balancer selector or fallbackTag matches a policy-owned tag")]
    BalancerIsolationViolation,
    #[error("declared policy rule tag is missing or does not target its group balancer")]
    RuleTargetMismatch,
    #[error("required rule set is missing, duplicated, or invalid in elarniRuleSets")]
    InvalidRequiredRuleSet,
    #[error("policy owners table is incomplete or inconsistent with declared members")]
    OwnerMismatch,
}

/// Closed v1 supplemental policy manifest pairing a compiled Xray configuration with
/// its managed policy groups, rules, and logical owners (Plan §3.2, Go `xray.PolicyManifest`).
#[derive(Clone, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PolicyManifest {
    pub version: u32,
    pub revision: u64,
    pub config_digest: String,
    pub block_tag: String,
    pub requires_default_proxy: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub required_rule_sets: Vec<String>,
    pub groups: Vec<PolicyGroupManifest>,
    pub rules: Vec<PolicyRuleManifest>,
    pub owners: Vec<PolicyOwnerManifest>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RawPolicyManifest {
    version: u32,
    revision: u64,
    config_digest: String,
    block_tag: String,
    requires_default_proxy: bool,
    #[serde(default, deserialize_with = "some_non_null")]
    required_rule_sets: Option<Vec<String>>,
    groups: Vec<PolicyGroupManifest>,
    rules: Vec<PolicyRuleManifest>,
    owners: Vec<PolicyOwnerManifest>,
}

impl<'de> Deserialize<'de> for PolicyManifest {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw: RawPolicyManifest = deserialize_object(deserializer)?;
        Ok(Self {
            version: raw.version,
            revision: raw.revision,
            config_digest: raw.config_digest,
            block_tag: raw.block_tag,
            requires_default_proxy: raw.requires_default_proxy,
            required_rule_sets: raw.required_rule_sets.unwrap_or_default(),
            groups: raw.groups,
            rules: raw.rules,
            owners: raw.owners,
        })
    }
}

impl fmt::Debug for PolicyManifest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "PolicyManifest(version={}, revision={}, requires_default_proxy={}, required_rule_sets={}, groups={}, rules={}, owners={})",
            self.version,
            self.revision,
            self.requires_default_proxy,
            self.required_rule_sets.len(),
            self.groups.len(),
            self.rules.len(),
            self.owners.len()
        )
    }
}

/// One managed policy balancer and its ordered member slots (Go `xray.PolicyGroup`).
#[derive(Clone, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PolicyGroupManifest {
    pub slot: u32,
    pub balancer: String,
    pub strategy: PolicyGroupStrategy,
    pub members: Vec<PolicyMemberManifest>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub selected: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub interval_seconds: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tolerance_ms: Option<u32>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RawPolicyGroupManifest {
    slot: u32,
    balancer: String,
    strategy: PolicyGroupStrategy,
    members: Vec<PolicyMemberManifest>,
    #[serde(default, deserialize_with = "some_non_null")]
    selected: Option<u32>,
    #[serde(default, deserialize_with = "some_non_null")]
    interval_seconds: Option<u32>,
    #[serde(default, deserialize_with = "some_non_null")]
    tolerance_ms: Option<u32>,
}

impl<'de> Deserialize<'de> for PolicyGroupManifest {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw: RawPolicyGroupManifest = deserialize_object(deserializer)?;
        Ok(Self {
            slot: raw.slot,
            balancer: raw.balancer,
            strategy: raw.strategy,
            members: raw.members,
            selected: raw.selected,
            interval_seconds: raw.interval_seconds,
            tolerance_ms: raw.tolerance_ms,
        })
    }
}

impl fmt::Debug for PolicyGroupManifest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "PolicyGroupManifest(slot={}, strategy={:?}, members={}, selected={:?}, interval_seconds={:?}, tolerance_ms={:?})",
            self.slot,
            self.strategy,
            self.members.len(),
            self.selected,
            self.interval_seconds,
            self.tolerance_ms
        )
    }
}

/// One ordered member slot inside a [`PolicyGroupManifest`] (Go `xray.PolicyMember`).
#[derive(Clone, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PolicyMemberManifest {
    pub slot: u32,
    pub tag: String,
    pub prepared: bool,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RawPolicyMemberManifest {
    slot: u32,
    tag: String,
    prepared: bool,
}

impl<'de> Deserialize<'de> for PolicyMemberManifest {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw: RawPolicyMemberManifest = deserialize_object(deserializer)?;
        Ok(Self {
            slot: raw.slot,
            tag: raw.tag,
            prepared: raw.prepared,
        })
    }
}

impl fmt::Debug for PolicyMemberManifest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "PolicyMemberManifest(slot={}, prepared={})",
            self.slot, self.prepared
        )
    }
}

/// Maps one logical policy-group rule slot and its compiled Xray `ruleTag`s to a group slot
/// (Go `xray.PolicyRule`).
#[derive(Clone, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PolicyRuleManifest {
    pub slot: u32,
    pub tags: Vec<String>,
    pub group: u32,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RawPolicyRuleManifest {
    slot: u32,
    tags: Vec<String>,
    group: u32,
}

impl<'de> Deserialize<'de> for PolicyRuleManifest {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw: RawPolicyRuleManifest = deserialize_object(deserializer)?;
        Ok(Self {
            slot: raw.slot,
            tags: raw.tags,
            group: raw.group,
        })
    }
}

impl fmt::Debug for PolicyRuleManifest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "PolicyRuleManifest(slot={}, tags={}, group={})",
            self.slot,
            self.tags.len(),
            self.group
        )
    }
}

/// Maps a placed policy group-member outbound tag back to one owning `(group, member)` slot pair
/// (Go `xray.PolicyOwner`).
#[derive(Clone, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PolicyOwnerManifest {
    pub tag: String,
    pub group: u32,
    pub member: u32,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RawPolicyOwnerManifest {
    tag: String,
    group: u32,
    member: u32,
}

impl<'de> Deserialize<'de> for PolicyOwnerManifest {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw: RawPolicyOwnerManifest = deserialize_object(deserializer)?;
        Ok(Self {
            tag: raw.tag,
            group: raw.group,
            member: raw.member,
        })
    }
}

impl fmt::Debug for PolicyOwnerManifest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "PolicyOwnerManifest(group={}, member={})",
            self.group, self.member
        )
    }
}

/// Compact resource summary returned beside `policyManifest` in FFI compile responses (Plan §3.2).
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PolicyBudgetReport {
    pub config_bytes: u64,
    pub outbounds: u64,
    pub policy_servers: u64,
    pub policy_groups: u64,
}

/// Per-group preparation status emitted beside a re-prepared [`PolicyManifest`] (Plan §2.2 F2,
/// §2.4 F3, §4.3 PR 11).
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PolicyGroupPreparationStatus {
    pub slot: u32,
    pub balancer: String,
    pub strategy: PolicyGroupStrategy,
    pub total_members: usize,
    pub prepared_members: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub requested_selected: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub selected_prepared: Option<bool>,
    pub closed: bool,
}

/// Live runtime selection state for one declared [`PolicyGroupManifest`] when tracing a
/// prepared policy graph (PR 23 `directSources`).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum PolicyGroupLiveChoice {
    /// Live runtime currently selects this member slot (must still be prepared and non-blackhole).
    Active(u32),
    /// Live runtime holds the group fail-closed on `PolicyManifest::block_tag`.
    Blocked,
    /// Live runtime selection is unknown: any usable prepared member may be active.
    Unknown,
}

/// Active and inactive prepared outbound tags resolved for one [`PolicyGroupManifest`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct PolicyGroupResolvedMembers<'a> {
    /// Currently active outbound tag(s) — contains `PolicyManifest::block_tag` when closed,
    /// empty, or awaiting automatic/unknown selection.
    pub(crate) active: Vec<&'a str>,
    /// Usable prepared alternatives not proven to be the active choice (e.g. unselected manual
    /// choices or automatic candidates). Any Direct reached here is at most `Possible`.
    pub(crate) alternatives: Vec<&'a str>,
    /// Whether the group is currently fail-closed on `PolicyManifest::block_tag`.
    pub(crate) closed: bool,
}

/// Extracts `blockTag` from a compiled config's top-level `elarniPolicy` marker when present.
pub(crate) fn policy_marker_block_tag(config: &Value) -> Option<&str> {
    let root = config.as_object()?;
    let marker = folded_entry(root, "elarnipolicy")?.as_object()?;
    folded_entry(marker, "blocktag")
        .and_then(Value::as_str)
        .filter(|tag| !tag.is_empty())
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RawPolicyBudgetReport {
    config_bytes: u64,
    outbounds: u64,
    policy_servers: u64,
    policy_groups: u64,
}

impl<'de> Deserialize<'de> for PolicyBudgetReport {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw: RawPolicyBudgetReport = deserialize_object(deserializer)?;
        Ok(Self {
            config_bytes: raw.config_bytes,
            outbounds: raw.outbounds,
            policy_servers: raw.policy_servers,
            policy_groups: raw.policy_groups,
        })
    }
}

/// Pre-serialization manifest draft carried through compilation until final config bytes
/// and any `elarniRuleSets` names are finalized.
#[derive(Clone)]
pub(crate) struct PolicyManifestDraft {
    pub(crate) revision: u64,
    pub(crate) block_tag: String,
    pub(crate) requires_default_proxy: bool,
    pub(crate) groups: Vec<PolicyGroupManifest>,
    pub(crate) rules: Vec<PolicyRuleManifest>,
    pub(crate) owners: Vec<PolicyOwnerManifest>,
}

impl PolicyManifestDraft {
    pub(crate) fn finalize(
        self,
        config_bytes: &[u8],
        config: &Value,
        policy_servers: u64,
    ) -> Result<(PolicyManifest, PolicyBudgetReport), PolicyManifestError> {
        let mut required_rule_sets = Vec::new();
        if let Some(sets) = config
            .get(crate::rule_sets::RULE_SETS_KEY)
            .and_then(|section| section.get("sets"))
            .and_then(Value::as_array)
        {
            for set in sets {
                let Some(name) = set
                    .get("name")
                    .and_then(Value::as_str)
                    .filter(|name| !name.is_empty())
                else {
                    return Err(PolicyManifestError::InvalidRequiredRuleSet);
                };
                required_rule_sets.push(name.to_owned());
            }
        }
        let outbounds_count = config
            .get("outbounds")
            .and_then(Value::as_array)
            .map_or(0u64, |items| items.len() as u64);
        let policy_groups = self.groups.len() as u64;
        let manifest = PolicyManifest {
            version: POLICY_MANIFEST_VERSION,
            revision: self.revision,
            config_digest: sha256_hex(config_bytes),
            block_tag: self.block_tag,
            requires_default_proxy: self.requires_default_proxy,
            required_rule_sets,
            groups: self.groups,
            rules: self.rules,
            owners: self.owners,
        };
        manifest.validate_against_config(config_bytes)?;
        let budget = PolicyBudgetReport {
            config_bytes: config_bytes.len() as u64,
            outbounds: outbounds_count,
            policy_servers,
            policy_groups,
        };
        Ok((manifest, budget))
    }
}

impl PolicyManifest {
    /// Strictly decodes and structurally validates a closed v1 [`PolicyManifest`] from UTF-8 JSON.
    pub fn from_json_bytes(raw: &[u8]) -> Result<Self, PolicyManifestError> {
        if raw.len() > MAX_POLICY_MANIFEST_BYTES {
            return Err(PolicyManifestError::Oversized {
                max: MAX_POLICY_MANIFEST_BYTES,
            });
        }
        // Reject duplicate keys anywhere in the JSON document first.
        let unique: UniqueJsonValue =
            serde_json::from_slice(raw).map_err(|_| PolicyManifestError::InvalidJson)?;
        if !unique.0.is_object() || has_duplicate_folded_keys(&unique.0) {
            return Err(PolicyManifestError::InvalidJson);
        }
        if let Some(ver) = unique
            .0
            .get("version")
            .and_then(Value::as_u64)
            .and_then(|v| u32::try_from(v).ok())
            && ver != POLICY_MANIFEST_VERSION
        {
            return Err(PolicyManifestError::UnsupportedVersion(ver));
        }
        let manifest: Self =
            serde_json::from_slice(raw).map_err(|_| PolicyManifestError::InvalidJson)?;
        manifest.validate_structure()?;
        Ok(manifest)
    }

    /// Validates all structural invariants of this manifest (mirroring PR 13 Go
    /// `validatePolicyManifestStructure`).
    pub fn validate_structure(&self) -> Result<(), PolicyManifestError> {
        if self.version != POLICY_MANIFEST_VERSION {
            return Err(PolicyManifestError::UnsupportedVersion(self.version));
        }
        if !is_lower_hex_sha256(&self.config_digest) {
            return Err(PolicyManifestError::InvalidField("configDigest"));
        }
        if !is_valid_policy_owned_tag(&self.block_tag) {
            return Err(PolicyManifestError::InvalidBlockTag);
        }
        if self.required_rule_sets.len() > MAX_MANIFEST_REQUIRED_RULE_SETS {
            return Err(PolicyManifestError::InvalidField("requiredRuleSets"));
        }
        let mut seen_sets = BTreeSet::new();
        for name in &self.required_rule_sets {
            if !is_valid_tag(name) || !seen_sets.insert(name.as_str()) {
                return Err(PolicyManifestError::InvalidField("requiredRuleSets"));
            }
        }
        if self.groups.len() > MAX_MANIFEST_GROUPS {
            return Err(PolicyManifestError::InvalidField("groups"));
        }
        let mut balancers = BTreeSet::new();
        for (i, group) in self.groups.iter().enumerate() {
            if group.slot as usize != i {
                return Err(PolicyManifestError::InvalidField("groups.slot"));
            }
            if !is_valid_policy_owned_tag(&group.balancer)
                || !balancers.insert(group.balancer.as_str())
            {
                return Err(PolicyManifestError::InvalidField("groups.balancer"));
            }
            if group.members.len() > MAX_MANIFEST_MEMBERS_PER_GROUP {
                return Err(PolicyManifestError::InvalidField("groups.members"));
            }
            let mut seen_members = BTreeSet::new();
            for (j, member) in group.members.iter().enumerate() {
                if member.slot as usize != j {
                    return Err(PolicyManifestError::InvalidField("members.slot"));
                }
                if !is_valid_policy_owned_tag(&member.tag)
                    || !seen_members.insert(member.tag.as_str())
                {
                    return Err(PolicyManifestError::InvalidField("members.tag"));
                }
                if member.tag == self.block_tag {
                    return Err(PolicyManifestError::ReservedTagCollision);
                }
            }
            if group.strategy != PolicyGroupStrategy::Select && group.selected.is_some() {
                return Err(PolicyManifestError::InvalidField("groups.selected"));
            }
            if group.strategy == PolicyGroupStrategy::Select {
                if group.interval_seconds.is_some() {
                    return Err(PolicyManifestError::InvalidField("groups.intervalSeconds"));
                }
                if group.tolerance_ms.is_some() {
                    return Err(PolicyManifestError::InvalidField("groups.toleranceMs"));
                }
                if let Some(idx) = group.selected {
                    let Some(selected_member) = group.members.get(idx as usize) else {
                        return Err(PolicyManifestError::InvalidField("groups.selected"));
                    };
                    if !selected_member.prepared {
                        return Err(PolicyManifestError::InvalidField("groups.selected"));
                    }
                }
            } else {
                if let Some(interval) = group.interval_seconds
                    && !(crate::profile::MIN_CLASH_GROUP_INTERVAL_SECONDS
                        ..=crate::profile::MAX_CLASH_GROUP_INTERVAL_SECONDS)
                        .contains(&interval)
                {
                    return Err(PolicyManifestError::InvalidField("groups.intervalSeconds"));
                }
                if let Some(tolerance) = group.tolerance_ms
                    && (group.strategy != PolicyGroupStrategy::UrlTest
                        || tolerance > crate::profile::MAX_CLASH_GROUP_TOLERANCE_MS)
                {
                    return Err(PolicyManifestError::InvalidField("groups.toleranceMs"));
                }
            }
        }
        if self.rules.len() > MAX_MANIFEST_RULES {
            return Err(PolicyManifestError::InvalidField("rules"));
        }
        let mut seen_rule_tags = BTreeSet::new();
        for (i, rule) in self.rules.iter().enumerate() {
            if rule.slot as usize != i {
                return Err(PolicyManifestError::InvalidField("rules.slot"));
            }
            if (rule.group as usize) >= self.groups.len() {
                return Err(PolicyManifestError::InvalidField("rules.group"));
            }
            if rule.tags.is_empty() || rule.tags.len() > MAX_MANIFEST_RULES {
                return Err(PolicyManifestError::InvalidField("rules.tags"));
            }
            for tag in &rule.tags {
                if !is_valid_tag(tag) || !seen_rule_tags.insert(tag.as_str()) {
                    return Err(PolicyManifestError::InvalidField("rules.tags"));
                }
            }
        }
        if self.owners.len() > MAX_MANIFEST_OWNERS {
            return Err(PolicyManifestError::InvalidField("owners"));
        }
        let mut seen_owners = BTreeSet::new();
        for owner in &self.owners {
            if !is_valid_tag(&owner.tag) {
                return Err(PolicyManifestError::InvalidField("owners.tag"));
            }
            let Some(group) = self.groups.get(owner.group as usize) else {
                return Err(PolicyManifestError::OwnerMismatch);
            };
            let Some(member) = group.members.get(owner.member as usize) else {
                return Err(PolicyManifestError::OwnerMismatch);
            };
            if member.tag != owner.tag || !seen_owners.insert((owner.group, owner.member)) {
                return Err(PolicyManifestError::OwnerMismatch);
            }
        }
        for group in &self.groups {
            for member in &group.members {
                if member.prepared && !seen_owners.contains(&(group.slot, member.slot)) {
                    return Err(PolicyManifestError::OwnerMismatch);
                }
            }
        }
        Ok(())
    }

    /// Independently validates this manifest against exact serialized compiled Xray config bytes,
    /// mirroring PR 13's Go `ValidatePolicyManifestConfig` invariants:
    /// - SHA-256 `configDigest` match over exact bytes
    /// - Top-level `elarniPolicy` marker presence and version/revision/blockTag agreement
    /// - `blockTag` present in `outbounds` as `blackhole` and disjoint from primary/recovery
    /// - Disjoint reserved primary/recovery tags and balancers
    /// - Member outbound existence & client-proxy protocol allowlist
    /// - Exact `["elarni-exact:<blockTag>"]` initial selectors with no `fallbackTag` or `strategy`
    /// - Non-policy balancer isolation across primary routing and every rule set
    /// - Rule tags present and targeting exact declared group balancers
    /// - Owner table completeness and consistency
    pub fn validate_against_config(&self, config_bytes: &[u8]) -> Result<(), PolicyManifestError> {
        self.validate_structure()?;
        let actual_digest = sha256_hex(config_bytes);
        if actual_digest != self.config_digest {
            return Err(PolicyManifestError::DigestMismatch);
        }
        let unique: UniqueJsonValue =
            serde_json::from_slice(config_bytes).map_err(|_| PolicyManifestError::InvalidJson)?;
        if has_duplicate_folded_keys(&unique.0) {
            return Err(PolicyManifestError::InvalidJson);
        }
        let Some(root) = unique.0.as_object() else {
            return Err(PolicyManifestError::InvalidJson);
        };
        let graph = parse_compiled_graph(root)?;
        let Some(marker_val) = graph.marker_value else {
            return Err(PolicyManifestError::InvalidMarker);
        };
        validate_policy_marker(marker_val, self)?;
        if self.requires_default_proxy && graph.outbound_count == 0 {
            return Err(PolicyManifestError::InvalidField("requiresDefaultProxy"));
        }
        let Some(block_proto) = graph.outbounds.get(&self.block_tag) else {
            return Err(PolicyManifestError::InvalidBlockTag);
        };
        if block_proto != "blackhole" {
            return Err(PolicyManifestError::InvalidBlockTag);
        }

        let (reserved_tags, reserved_balancers) = collect_reserved_tags(&graph, &self.block_tag);
        if self.requires_default_proxy
            && !graph.first_outbound_tag.is_empty()
            && self.block_tag == graph.first_outbound_tag
        {
            return Err(PolicyManifestError::InvalidBlockTag);
        }
        if graph.start_member == self.block_tag
            || graph
                .rule_sets
                .iter()
                .any(|rs| rs.members.iter().any(|m| m == &self.block_tag))
        {
            return Err(PolicyManifestError::InvalidBlockTag);
        }

        let mut declared_balancers: BTreeMap<&str, u32> = BTreeMap::new();
        let mut policy_owned_tags: BTreeSet<&str> = BTreeSet::new();
        policy_owned_tags.insert(self.block_tag.as_str());

        for group in &self.groups {
            if reserved_balancers.contains(&group.balancer) {
                return Err(PolicyManifestError::ReservedTagCollision);
            }
            declared_balancers.insert(group.balancer.as_str(), group.slot);
            for member in &group.members {
                policy_owned_tags.insert(member.tag.as_str());
                if reserved_tags.contains(&member.tag) {
                    return Err(PolicyManifestError::ReservedTagCollision);
                }
                let proto = graph.outbounds.get(&member.tag);
                if member.prepared {
                    let Some(proto) = proto else {
                        return Err(PolicyManifestError::InvalidMemberOutbound);
                    };
                    if !is_client_protocol(proto) {
                        return Err(PolicyManifestError::InvalidMemberOutbound);
                    }
                } else if let Some(proto) = proto
                    && proto != "blackhole"
                {
                    return Err(PolicyManifestError::InvalidMemberOutbound);
                }
            }
        }

        validate_non_policy_balancer_isolation(
            &graph.base_routing,
            &declared_balancers,
            &policy_owned_tags,
        )?;
        for rs in &graph.rule_sets {
            if rs.routing.has_section {
                validate_non_policy_balancer_isolation(
                    &rs.routing,
                    &declared_balancers,
                    &policy_owned_tags,
                )?;
            }
        }

        validate_scope_routing(&graph.base_routing, self, &declared_balancers)?;
        let mut validated_names: BTreeSet<&str> = BTreeSet::new();
        if !self.required_rule_sets.is_empty() {
            let mut by_name: BTreeMap<&str, Vec<&CompiledRuleSet>> = BTreeMap::new();
            for rs in &graph.rule_sets {
                if !rs.name.is_empty() {
                    by_name.entry(rs.name.as_str()).or_default().push(rs);
                }
            }
            for req in &self.required_rule_sets {
                let Some(entries) = by_name.get(req.as_str()) else {
                    return Err(PolicyManifestError::InvalidRequiredRuleSet);
                };
                if entries.len() != 1 {
                    return Err(PolicyManifestError::InvalidRequiredRuleSet);
                }
                validate_scope_routing(&entries[0].routing, self, &declared_balancers)?;
                validated_names.insert(req.as_str());
            }
        }
        // Mirror Go `installPolicyManifest` (`policy.go:1612–1620`): every rule set in
        // `elarniRuleSets` must also satisfy scope routing so no backup scope can omit a
        // declared policy balancer or protected rule.
        for rs in &graph.rule_sets {
            if !rs.name.is_empty() && validated_names.contains(rs.name.as_str()) {
                continue;
            }
            validate_scope_routing(&rs.routing, self, &declared_balancers)?;
        }

        Ok(())
    }

    /// Re-prepares this manifest against a final prepared Xray config (`config` / `config_bytes`)
    /// after endpoint resolution, blackholing of failed outbounds (`failed`), and rule-set cleanup:
    /// - updates every group member's `prepared` bit from the live prepared outbounds,
    /// - clears `selected` on any `select` group whose chosen member became unprepared (matching
    ///   Go `validatePolicyManifestStructure` and keeping the group fail-closed on `blockTag`),
    /// - drops only failed Recovery rule sets removed from `elarniRuleSets`,
    /// - recomputes `configDigest` over `config_bytes`,
    /// - enforces `MAX_POLICY_MANIFEST_BYTES` and self-validates via [`Self::validate_against_config`].
    pub(crate) fn reprepare_against_config(
        &self,
        config: &Value,
        config_bytes: &[u8],
        failed: &BTreeSet<String>,
    ) -> Result<(Self, Vec<PolicyGroupPreparationStatus>, Vec<u32>), PolicyManifestError> {
        let mut live_outbounds: BTreeMap<&str, &str> = BTreeMap::new();
        if let Some(items) = config.get("outbounds").and_then(Value::as_array) {
            for item in items {
                if let (Some(tag), Some(proto)) = (
                    item.get("tag").and_then(Value::as_str),
                    item.get("protocol").and_then(Value::as_str),
                ) && !tag.is_empty()
                {
                    live_outbounds.insert(tag, proto);
                }
            }
        }
        let mut surviving_sets: BTreeSet<&str> = BTreeSet::new();
        if let Some(sets) = config
            .get(crate::rule_sets::RULE_SETS_KEY)
            .and_then(|section| section.get("sets"))
            .and_then(Value::as_array)
        {
            for set in sets {
                if let Some(name) = set
                    .get("name")
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty())
                {
                    surviving_sets.insert(name);
                }
            }
        }

        let mut next = self.clone();
        next.required_rule_sets
            .retain(|name| surviving_sets.contains(name.as_str()));

        let mut group_statuses = Vec::with_capacity(next.groups.len());
        let mut closed_groups = Vec::new();
        for group in &mut next.groups {
            let requested_selected = group.selected;
            let mut prepared_members = 0usize;
            for member in &mut group.members {
                let is_prepared = !failed.contains(&member.tag)
                    && live_outbounds
                        .get(member.tag.as_str())
                        .is_some_and(|proto| is_client_protocol(proto));
                member.prepared = is_prepared;
                if is_prepared {
                    prepared_members += 1;
                }
            }
            let selected_prepared = if group.strategy == PolicyGroupStrategy::Select {
                requested_selected.map(|idx| {
                    group
                        .members
                        .get(idx as usize)
                        .is_some_and(|member| member.prepared)
                })
            } else {
                None
            };
            if selected_prepared == Some(false) {
                group.selected = None;
            }
            let closed = prepared_members == 0
                || (group.strategy == PolicyGroupStrategy::Select
                    && selected_prepared != Some(true));
            if closed {
                closed_groups.push(group.slot);
            }
            group_statuses.push(PolicyGroupPreparationStatus {
                slot: group.slot,
                balancer: group.balancer.clone(),
                strategy: group.strategy,
                total_members: group.members.len(),
                prepared_members,
                requested_selected,
                selected_prepared,
                closed,
            });
        }
        closed_groups.sort_unstable();
        closed_groups.dedup();
        next.config_digest = sha256_hex(config_bytes);
        crate::policy_budget::check_policy_manifest_size(&next).map_err(|_| {
            PolicyManifestError::Oversized {
                max: MAX_POLICY_MANIFEST_BYTES,
            }
        })?;
        next.validate_against_config(config_bytes)?;
        Ok((next, group_statuses, closed_groups))
    }

    /// Returns the declared [`PolicyGroupManifest`] owned by managed balancer tag `balancer`.
    pub(crate) fn group_by_balancer(&self, balancer: &str) -> Option<&PolicyGroupManifest> {
        self.groups.iter().find(|group| group.balancer == balancer)
    }

    /// Returns the declared [`PolicyGroupManifest`] at logical slot `slot`.
    pub(crate) fn group_by_slot(&self, slot: u32) -> Option<&PolicyGroupManifest> {
        self.groups.get(slot as usize)
    }

    /// Resolves a declared managed policy group's active and inactive alternative outbound tags
    /// against its prepared membership, optional live selection override, failed/unprepared
    /// overrides, and live outbound table.
    ///
    /// Managed policy groups always fail closed to [`Self::block_tag`] (never `outbounds[0]`).
    /// Unprepared, failed, or blackholed members are never returned as active or alternative tags.
    pub(crate) fn resolve_group_members<'a>(
        &'a self,
        group: &'a PolicyGroupManifest,
        live_choice: Option<PolicyGroupLiveChoice>,
        failed_outbounds: &BTreeSet<String>,
        unprepared_members: &BTreeSet<(u32, u32)>,
        is_live_outbound: impl Fn(&str) -> bool,
    ) -> PolicyGroupResolvedMembers<'a> {
        let usable: Vec<&PolicyMemberManifest> = group
            .members
            .iter()
            .filter(|member| {
                member.prepared
                    && !unprepared_members.contains(&(group.slot, member.slot))
                    && !failed_outbounds.contains(&member.tag)
                    && member.tag != self.block_tag
                    && is_live_outbound(&member.tag)
            })
            .collect();
        if usable.is_empty() {
            return PolicyGroupResolvedMembers {
                active: vec![self.block_tag.as_str()],
                alternatives: Vec::new(),
                closed: true,
            };
        }
        let all_tags = || usable.iter().map(|m| m.tag.as_str()).collect::<Vec<_>>();
        let select_slot = |slot: u32| match usable.iter().find(|m| m.slot == slot) {
            Some(chosen) => PolicyGroupResolvedMembers {
                active: vec![chosen.tag.as_str()],
                alternatives: usable
                    .iter()
                    .filter(|m| m.slot != slot)
                    .map(|m| m.tag.as_str())
                    .collect(),
                closed: false,
            },
            None => PolicyGroupResolvedMembers {
                active: vec![self.block_tag.as_str()],
                alternatives: all_tags(),
                closed: true,
            },
        };
        let effective = match (group.strategy, live_choice) {
            (_, Some(choice)) => choice,
            (PolicyGroupStrategy::Select, None) => match group.selected {
                Some(slot) => PolicyGroupLiveChoice::Active(slot),
                None => PolicyGroupLiveChoice::Blocked,
            },
            (PolicyGroupStrategy::Fallback | PolicyGroupStrategy::UrlTest, None) => {
                PolicyGroupLiveChoice::Unknown
            }
        };
        match effective {
            PolicyGroupLiveChoice::Active(slot) => select_slot(slot),
            PolicyGroupLiveChoice::Blocked => PolicyGroupResolvedMembers {
                active: vec![self.block_tag.as_str()],
                alternatives: all_tags(),
                closed: true,
            },
            PolicyGroupLiveChoice::Unknown => PolicyGroupResolvedMembers {
                active: vec![self.block_tag.as_str()],
                alternatives: all_tags(),
                closed: false,
            },
        }
    }
}

struct CompiledBalancer {
    selectors: Vec<String>,
    selector_is_array: bool,
    selector_invalid: bool,
    fallback_tag: String,
    has_explicit_strategy: bool,
}

struct CompiledRule {
    rule_tag: String,
    balancer_tag: String,
    outbound_tag: String,
}

#[derive(Default)]
struct CompiledRouting {
    has_section: bool,
    dup_balancer: bool,
    balancers: BTreeMap<String, CompiledBalancer>,
    rules: Vec<CompiledRule>,
}

struct CompiledRuleSet {
    name: String,
    members: Vec<String>,
    routing: CompiledRouting,
}

struct CompiledGraph<'a> {
    marker_value: Option<&'a Value>,
    first_outbound_tag: String,
    outbound_count: usize,
    outbounds: BTreeMap<String, String>,
    base_routing: CompiledRouting,
    rule_sets: Vec<CompiledRuleSet>,
    start_balancer: String,
    start_member: String,
}

/// Folds a JSON object key identically to Go's `share.jsonKey`
/// (`unicode.SimpleFold` orbit minimum followed by `strings.ToLower`).
pub(crate) fn fold_key(key: &str) -> String {
    let mut out = String::with_capacity(key.len());
    for c in key.chars() {
        let mapped = match c {
            '\u{0130}' => Some('i'),
            '\u{017F}' => Some('s'),
            '\u{0399}' | '\u{03B9}' | '\u{1FBE}' => Some('\u{0345}'),
            '\u{039C}' | '\u{03BC}' => Some('\u{00B5}'),
            '\u{03C2}' => Some('\u{03C3}'),
            '\u{03D0}' => Some('\u{03B2}'),
            '\u{03D1}' => Some('\u{03B8}'),
            '\u{03D5}' => Some('\u{03C6}'),
            '\u{03D6}' => Some('\u{03C0}'),
            '\u{03F0}' => Some('\u{03BA}'),
            '\u{03F1}' => Some('\u{03C1}'),
            '\u{03F5}' => Some('\u{03B5}'),
            '\u{1C80}' => Some('\u{0432}'),
            '\u{1C81}' => Some('\u{0434}'),
            '\u{1C82}' => Some('\u{043E}'),
            '\u{1C83}' => Some('\u{0441}'),
            '\u{1C84}' | '\u{1C85}' => Some('\u{0442}'),
            '\u{1C86}' => Some('\u{044A}'),
            '\u{1C87}' => Some('\u{0463}'),
            '\u{1E9B}' => Some('\u{1E61}'),
            '\u{1FD3}' => Some('\u{0390}'),
            '\u{1FE3}' => Some('\u{03B0}'),
            '\u{A64A}' | '\u{A64B}' => Some('\u{1C88}'),
            '\u{FB06}' => Some('\u{FB05}'),
            _ => None,
        };
        if let Some(ch) = mapped {
            out.push(ch);
        } else {
            out.extend(c.to_lowercase());
        }
    }
    out
}

pub(crate) fn has_duplicate_folded_keys(value: &Value) -> bool {
    let mut stack = vec![value];
    while let Some(node) = stack.pop() {
        match node {
            Value::Object(map) => {
                let mut seen = BTreeSet::new();
                for (key, child) in map {
                    let folded = fold_key(key);
                    if (!key.is_ascii() && folded.is_ascii()) || !seen.insert(folded) {
                        return true;
                    }
                    stack.push(child);
                }
            }
            Value::Array(items) => {
                for item in items {
                    stack.push(item);
                }
            }
            _ => {}
        }
    }
    false
}

pub(crate) fn folded_entry<'a>(
    obj: &'a serde_json::Map<String, Value>,
    want: &str,
) -> Option<&'a Value> {
    obj.iter()
        .find(|(key, _)| fold_key(key) == want)
        .map(|(_, val)| val)
}

fn folded_string(obj: &serde_json::Map<String, Value>, want: &str) -> String {
    folded_entry(obj, want)
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_owned()
}

fn parse_compiled_graph<'a>(
    root: &'a serde_json::Map<String, Value>,
) -> Result<CompiledGraph<'a>, PolicyManifestError> {
    let mut graph = CompiledGraph {
        marker_value: folded_entry(root, "elarnipolicy"),
        first_outbound_tag: String::new(),
        outbound_count: 0,
        outbounds: BTreeMap::new(),
        base_routing: CompiledRouting::default(),
        rule_sets: Vec::new(),
        start_balancer: String::new(),
        start_member: String::new(),
    };
    if let Some(raw_outbounds) = folded_entry(root, "outbounds").and_then(Value::as_array) {
        graph.outbound_count = raw_outbounds.len();
        for (i, item) in raw_outbounds.iter().enumerate() {
            let Some(ob) = item.as_object() else {
                continue;
            };
            let tag = folded_string(ob, "tag");
            let proto = folded_string(ob, "protocol").to_ascii_lowercase();
            if i == 0 {
                graph.first_outbound_tag.clone_from(&tag);
            }
            if !tag.is_empty() && graph.outbounds.insert(tag, proto).is_some() {
                return Err(PolicyManifestError::InvalidJson);
            }
        }
    }
    if let Some(routing_obj) = folded_entry(root, "routing").and_then(Value::as_object) {
        graph.base_routing = parse_compiled_routing(routing_obj);
    }
    if let Some(rs_section) = folded_entry(root, "elarnirulesets").and_then(Value::as_object) {
        if let Some(raw_sets) = folded_entry(rs_section, "sets").and_then(Value::as_array) {
            for item in raw_sets {
                let Some(set_obj) = item.as_object() else {
                    continue;
                };
                let name = folded_string(set_obj, "name");
                let members: Vec<String> = folded_entry(set_obj, "members")
                    .and_then(Value::as_array)
                    .into_iter()
                    .flatten()
                    .filter_map(Value::as_str)
                    .filter(|s| !s.is_empty())
                    .map(str::to_owned)
                    .collect();
                let routing = folded_entry(set_obj, "routing")
                    .and_then(Value::as_object)
                    .map(parse_compiled_routing)
                    .unwrap_or_default();
                graph.rule_sets.push(CompiledRuleSet {
                    name,
                    members,
                    routing,
                });
            }
        }
        if let Some(raw_start) = folded_entry(rs_section, "start").and_then(Value::as_object) {
            graph.start_balancer = folded_string(raw_start, "balancer");
            graph.start_member = folded_string(raw_start, "member");
        }
    }
    Ok(graph)
}

fn parse_compiled_routing(obj: &serde_json::Map<String, Value>) -> CompiledRouting {
    let mut cr = CompiledRouting {
        has_section: true,
        dup_balancer: false,
        balancers: BTreeMap::new(),
        rules: Vec::new(),
    };
    if let Some(raw_balancers) = folded_entry(obj, "balancers").and_then(Value::as_array) {
        for item in raw_balancers {
            let Some(b_obj) = item.as_object() else {
                continue;
            };
            let tag = folded_string(b_obj, "tag");
            if tag.is_empty() {
                continue;
            }
            if cr.balancers.contains_key(&tag) {
                cr.dup_balancer = true;
            }
            let fallback_tag = folded_string(b_obj, "fallbacktag");
            let mut selectors = Vec::new();
            let mut selector_is_array = false;
            let mut selector_invalid = false;
            match folded_entry(b_obj, "selector") {
                Some(Value::Array(items)) => {
                    selector_is_array = true;
                    for el in items {
                        if let Some(s) = el.as_str() {
                            selectors.push(s.to_owned());
                        } else {
                            selector_invalid = true;
                            break;
                        }
                    }
                }
                Some(Value::String(s)) => {
                    selectors.extend(s.split(',').map(str::to_owned));
                }
                _ => {
                    selector_invalid = true;
                }
            }
            let has_explicit_strategy =
                if let Some(raw_strat) = folded_entry(b_obj, "strategy").filter(|v| !v.is_null()) {
                    if let Some(strat_obj) = raw_strat.as_object() {
                        !folded_string(strat_obj, "type").is_empty()
                            || folded_entry(strat_obj, "settings").is_some_and(|v| !v.is_null())
                    } else {
                        true
                    }
                } else {
                    false
                };
            cr.balancers.insert(
                tag,
                CompiledBalancer {
                    selectors,
                    selector_is_array,
                    selector_invalid,
                    fallback_tag,
                    has_explicit_strategy,
                },
            );
        }
    }
    if let Some(raw_rules) = folded_entry(obj, "rules").and_then(Value::as_array) {
        for item in raw_rules {
            let Some(r_obj) = item.as_object() else {
                continue;
            };
            cr.rules.push(CompiledRule {
                rule_tag: folded_string(r_obj, "ruletag"),
                balancer_tag: folded_string(r_obj, "balancertag"),
                outbound_tag: folded_string(r_obj, "outboundtag"),
            });
        }
    }
    cr
}

fn validate_policy_marker(
    val: &Value,
    manifest: &PolicyManifest,
) -> Result<(), PolicyManifestError> {
    if let Some(flag) = val.as_bool() {
        return flag.then_some(()).ok_or(PolicyManifestError::InvalidMarker);
    }
    let Some(obj) = val.as_object() else {
        return Err(PolicyManifestError::InvalidMarker);
    };
    for key in obj.keys() {
        if !matches!(key.as_str(), "version" | "revision" | "blockTag") {
            return Err(PolicyManifestError::InvalidMarker);
        }
    }
    let Some(ver) = obj
        .get("version")
        .and_then(Value::as_u64)
        .and_then(|v| u32::try_from(v).ok())
    else {
        return Err(PolicyManifestError::InvalidMarker);
    };
    if ver != manifest.version {
        return Err(PolicyManifestError::InvalidMarker);
    }
    if let Some(rev_val) = obj.get("revision") {
        let Some(rev) = rev_val.as_u64() else {
            return Err(PolicyManifestError::InvalidMarker);
        };
        if rev != manifest.revision {
            return Err(PolicyManifestError::InvalidMarker);
        }
    }
    if let Some(bt_val) = obj.get("blockTag") {
        let Some(bt) = bt_val.as_str().filter(|s| is_valid_tag(s)) else {
            return Err(PolicyManifestError::InvalidMarker);
        };
        if bt != manifest.block_tag {
            return Err(PolicyManifestError::InvalidMarker);
        }
    }
    Ok(())
}

fn collect_reserved_tags(
    graph: &CompiledGraph<'_>,
    block_tag: &str,
) -> (BTreeSet<String>, BTreeSet<String>) {
    let mut tags = BTreeSet::new();
    let mut balancers = BTreeSet::new();
    tags.insert(block_tag.to_owned());
    balancers.insert(PRIMARY_FAILOVER_BALANCER.to_owned());
    if !graph.first_outbound_tag.is_empty() {
        tags.insert(graph.first_outbound_tag.clone());
    }
    if !graph.start_member.is_empty() {
        tags.insert(graph.start_member.clone());
    }
    if !graph.start_balancer.is_empty() {
        balancers.insert(graph.start_balancer.clone());
    }
    for rs in &graph.rule_sets {
        for mem in &rs.members {
            tags.insert(mem.clone());
        }
    }
    (tags, balancers)
}

fn validate_non_policy_balancer_isolation(
    rt: &CompiledRouting,
    declared_balancers: &BTreeMap<&str, u32>,
    policy_owned_tags: &BTreeSet<&str>,
) -> Result<(), PolicyManifestError> {
    if rt.dup_balancer {
        return Err(PolicyManifestError::InvalidManagedBalancer);
    }
    for (btag, bal) in &rt.balancers {
        if declared_balancers.contains_key(btag.as_str()) {
            continue;
        }
        if bal.selector_invalid {
            return Err(PolicyManifestError::BalancerIsolationViolation);
        }
        for sel in &bal.selectors {
            for policy_tag in policy_owned_tags {
                if xray_selector_matches(policy_tag, sel) {
                    return Err(PolicyManifestError::BalancerIsolationViolation);
                }
            }
        }
        if !bal.fallback_tag.is_empty() && policy_owned_tags.contains(bal.fallback_tag.as_str()) {
            return Err(PolicyManifestError::BalancerIsolationViolation);
        }
    }
    Ok(())
}

fn validate_scope_routing(
    rt: &CompiledRouting,
    manifest: &PolicyManifest,
    declared_balancers: &BTreeMap<&str, u32>,
) -> Result<(), PolicyManifestError> {
    if !rt.has_section || rt.dup_balancer {
        return Err(PolicyManifestError::InvalidManagedBalancer);
    }
    let want_selector = format!("{EXACT_SELECTOR_PREFIX}{}", manifest.block_tag);
    for group in &manifest.groups {
        let Some(bal) = rt.balancers.get(&group.balancer) else {
            return Err(PolicyManifestError::InvalidManagedBalancer);
        };
        if bal.selector_invalid
            || !bal.selector_is_array
            || bal.selectors.len() != 1
            || bal.selectors[0] != want_selector
            || !bal.fallback_tag.is_empty()
            || bal.has_explicit_strategy
        {
            return Err(PolicyManifestError::InvalidManagedBalancer);
        }
    }
    for btag in rt.balancers.keys() {
        if has_policy_prefix_fold(btag) && !declared_balancers.contains_key(btag.as_str()) {
            return Err(PolicyManifestError::UndeclaredPolicyBalancer);
        }
    }
    // Reject duplicate non-empty ruleTags within a single routing scope (matching Xray's
    // `app/router/router.go:241`, which rejects duplicate ruleTags and would cause
    // `installRuleSets` to omit a required rule set and fail startup).
    let mut rule_targets: BTreeMap<&str, &CompiledRule> = BTreeMap::new();
    for rule in &rt.rules {
        if !rule.rule_tag.is_empty() && rule_targets.insert(rule.rule_tag.as_str(), rule).is_some()
        {
            return Err(PolicyManifestError::RuleTargetMismatch);
        }
    }
    for pr in &manifest.rules {
        let want_balancer = &manifest.groups[pr.group as usize].balancer;
        for tag in &pr.tags {
            let Some(cr) = rule_targets.get(tag.as_str()) else {
                return Err(PolicyManifestError::RuleTargetMismatch);
            };
            if !cr.outbound_tag.is_empty() || cr.balancer_tag != *want_balancer {
                return Err(PolicyManifestError::RuleTargetMismatch);
            }
        }
    }
    Ok(())
}

/// Checks whether a single JSON balancer object is a valid fail-closed managed policy balancer
/// with exact initial selector `["elarni-exact:<block_tag>"]` and no `fallbackTag` or custom
/// `strategy` (mirroring Go `validateManagedBalancer`).
pub(crate) fn is_valid_managed_balancer_object(balancer: &Value, block_tag: &str) -> bool {
    let Some(obj) = balancer.as_object() else {
        return false;
    };
    let parsed = parse_compiled_routing(&serde_json::Map::from_iter([(
        "balancers".to_owned(),
        Value::Array(vec![Value::Object(obj.clone())]),
    )]));
    let tag = folded_string(obj, "tag");
    if tag.is_empty() || parsed.dup_balancer {
        return false;
    }
    let Some(bal) = parsed.balancers.get(&tag) else {
        return false;
    };
    let want_selector = format!("{EXACT_SELECTOR_PREFIX}{block_tag}");
    !bal.selector_invalid
        && bal.selector_is_array
        && bal.selectors.len() == 1
        && bal.selectors[0] == want_selector
        && bal.fallback_tag.is_empty()
        && !bal.has_explicit_strategy
}

fn xray_selector_matches(tag: &str, selector: &str) -> bool {
    selector
        .strip_prefix(EXACT_SELECTOR_PREFIX)
        .map_or_else(|| tag.starts_with(selector), |exact| tag == exact)
}

fn is_valid_tag(tag: &str) -> bool {
    !tag.is_empty() && !tag.chars().any(char::is_control)
}

fn is_lower_hex_sha256(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}
