//! Closed typed contracts for local routing policies, shared server groups,
//! repair states, catalog validation caps, and stable policy error codes
//! (PER_RULE_ROUTING_PLAN §2.1, §2.4, §3.1, §3.2, §3.8, §8).

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use serde::{Deserialize, Deserializer, Serialize, de};
use thiserror::Error;

use crate::model::{
    EffectiveRouteOrigin, EffectiveRuleV2, EffectiveTarget, ROUTE_MODEL_V2_VERSION, RouteAction,
    RouteModelV2,
};
use crate::routing::{
    HappRoutingProfile, MAX_MANAGED_SOURCES, MAX_ROUTING_TARGETS, ManagedDestination,
    ManagedSource, RouteOrder, RoutingError,
};

pub(crate) const ROUTING_POLICY_VERSION: u32 = 1;
pub(crate) const MAX_POLICY_GROUPS: usize = 128;
pub(crate) const MAX_POLICY_GROUP_MEMBERS: usize = 64;
pub(crate) const MAX_POLICY_TOTAL_MEMBERSHIPS: usize = 1_024;
pub(crate) const MAX_POLICY_GROUP_NAME_BYTES: usize = 128;
pub(crate) const MAX_POLICY_RULES: usize = 128;
pub(crate) const MAX_POLICY_ID_BYTES: usize = 128;
pub(crate) const MAX_POLICY_MATCHER_BYTES: usize = 512;

/// Stable machine-readable error codes defined in Plan §3.8.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum PolicyErrorCode {
    PolicyInvalid,
    PolicyReferenceMissing,
    PolicyIdentityChanged,
    PolicyTargetChained,
    PolicyTargetAmbiguous,
    PolicyGroupCycle,
    PolicyGroupEmpty,
    PolicyGroupInUse,
    PolicyMemberUnavailable,
    PolicyStrategyUnsupported,
    PolicyBudgetExceeded,
    PolicyAssetsMissing,
    PolicyDnsConflict,
    PolicyRuntimeUnsupported,
    ConnectionFailed,
    PolicyRevisionConflict,
    PolicySessionChanged,
    RoutingExportNotRepresentable,
}

impl<'de> Deserialize<'de> for PolicyErrorCode {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let text = String::deserialize(deserializer)?;
        match text.as_str() {
            "policy_invalid" => Ok(Self::PolicyInvalid),
            "policy_reference_missing" => Ok(Self::PolicyReferenceMissing),
            "policy_identity_changed" => Ok(Self::PolicyIdentityChanged),
            "policy_target_chained" => Ok(Self::PolicyTargetChained),
            "policy_target_ambiguous" => Ok(Self::PolicyTargetAmbiguous),
            "policy_group_cycle" => Ok(Self::PolicyGroupCycle),
            "policy_group_empty" => Ok(Self::PolicyGroupEmpty),
            "policy_group_in_use" => Ok(Self::PolicyGroupInUse),
            "policy_member_unavailable" => Ok(Self::PolicyMemberUnavailable),
            "policy_strategy_unsupported" => Ok(Self::PolicyStrategyUnsupported),
            "policy_budget_exceeded" => Ok(Self::PolicyBudgetExceeded),
            "policy_assets_missing" => Ok(Self::PolicyAssetsMissing),
            "policy_dns_conflict" => Ok(Self::PolicyDnsConflict),
            "policy_runtime_unsupported" => Ok(Self::PolicyRuntimeUnsupported),
            "connection_failed" => Ok(Self::ConnectionFailed),
            "policy_revision_conflict" => Ok(Self::PolicyRevisionConflict),
            "policy_session_changed" => Ok(Self::PolicySessionChanged),
            "routing_export_not_representable" => Ok(Self::RoutingExportNotRepresentable),
            other => Err(de::Error::unknown_variant(
                other,
                &[
                    "policy_invalid",
                    "policy_reference_missing",
                    "policy_identity_changed",
                    "policy_target_chained",
                    "policy_target_ambiguous",
                    "policy_group_cycle",
                    "policy_group_empty",
                    "policy_group_in_use",
                    "policy_member_unavailable",
                    "policy_strategy_unsupported",
                    "policy_budget_exceeded",
                    "policy_assets_missing",
                    "policy_dns_conflict",
                    "policy_runtime_unsupported",
                    "connection_failed",
                    "policy_revision_conflict",
                    "policy_session_changed",
                    "routing_export_not_representable",
                ],
            )),
        }
    }
}

impl PolicyErrorCode {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::PolicyInvalid => "policy_invalid",
            Self::PolicyReferenceMissing => "policy_reference_missing",
            Self::PolicyIdentityChanged => "policy_identity_changed",
            Self::PolicyTargetChained => "policy_target_chained",
            Self::PolicyTargetAmbiguous => "policy_target_ambiguous",
            Self::PolicyGroupCycle => "policy_group_cycle",
            Self::PolicyGroupEmpty => "policy_group_empty",
            Self::PolicyGroupInUse => "policy_group_in_use",
            Self::PolicyMemberUnavailable => "policy_member_unavailable",
            Self::PolicyStrategyUnsupported => "policy_strategy_unsupported",
            Self::PolicyBudgetExceeded => "policy_budget_exceeded",
            Self::PolicyAssetsMissing => "policy_assets_missing",
            Self::PolicyDnsConflict => "policy_dns_conflict",
            Self::PolicyRuntimeUnsupported => "policy_runtime_unsupported",
            Self::ConnectionFailed => "connection_failed",
            Self::PolicyRevisionConflict => "policy_revision_conflict",
            Self::PolicySessionChanged => "policy_session_changed",
            Self::RoutingExportNotRepresentable => "routing_export_not_representable",
        }
    }
}

impl fmt::Display for PolicyErrorCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Typed policy error carrying only allowlisted static metadata (never user IDs, names,
/// domains, IPs, URLs or credentials).
#[derive(Clone, Copy, Debug, Eq, Error, PartialEq)]
pub enum PolicyError {
    #[error("invalid policy field: {0}")]
    InvalidField(&'static str),
    #[error("unsupported {field} version: {version}")]
    UnsupportedVersion { field: &'static str, version: u32 },
    #[error("{field} limit exceeded: {actual} > {max}")]
    LimitExceeded {
        field: &'static str,
        actual: usize,
        max: usize,
    },
    #[error("missing policy reference: {0}")]
    ReferenceMissing(&'static str),
    #[error("policy member is unavailable: {0}")]
    MemberUnavailable(&'static str),
    #[error("{0}")]
    Code(PolicyErrorCode),
}

impl PolicyError {
    pub const fn code(self) -> PolicyErrorCode {
        match self {
            Self::InvalidField(_) => PolicyErrorCode::PolicyInvalid,
            Self::UnsupportedVersion { .. } => PolicyErrorCode::PolicyRuntimeUnsupported,
            Self::LimitExceeded { .. } => PolicyErrorCode::PolicyBudgetExceeded,
            Self::ReferenceMissing(_) => PolicyErrorCode::PolicyReferenceMissing,
            Self::MemberUnavailable(_) => PolicyErrorCode::PolicyMemberUnavailable,
            Self::Code(code) => code,
        }
    }

    pub const fn code_str(self) -> &'static str {
        self.code().as_str()
    }
}

/// Controls whether repair-only states (`unavailable` targets, empty groups, `blockedReason`)
/// are permitted during validation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ValidationMode {
    UserEdit,
    TrustedRepair,
}

/// Closed catalog reference to a server node in a subscription or local source.
#[derive(Clone, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ServerRef {
    pub subscription_id: String,
    pub node_id: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RawServerRef {
    subscription_id: String,
    node_id: String,
}

impl<'de> Deserialize<'de> for ServerRef {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw: RawServerRef = deserialize_object(deserializer)?;
        Ok(Self {
            subscription_id: raw.subscription_id,
            node_id: raw.node_id,
        })
    }
}

impl fmt::Debug for ServerRef {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ServerRef([REDACTED])")
    }
}

impl ServerRef {
    pub fn validate(&self) -> Result<(), PolicyError> {
        validate_id(&self.subscription_id, "subscriptionId")?;
        validate_id(&self.node_id, "nodeId")
    }
}

/// Strategy of a shared local server group (Plan §3.1).
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum PolicyGroupStrategy {
    Select,
    Fallback,
    UrlTest,
}

impl<'de> Deserialize<'de> for PolicyGroupStrategy {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        match String::deserialize(deserializer)?.as_str() {
            "select" => Ok(Self::Select),
            "fallback" => Ok(Self::Fallback),
            "url-test" => Ok(Self::UrlTest),
            other => Err(de::Error::unknown_variant(
                other,
                &["select", "fallback", "url-test"],
            )),
        }
    }
}

/// Repair reason when a fixed target or manual group choice is unavailable (Plan §3.1, §8).
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum UnavailableReason {
    Missing,
    IdentityChanged,
    UnsupportedChain,
    Excluded,
}

impl<'de> Deserialize<'de> for UnavailableReason {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        match String::deserialize(deserializer)?.as_str() {
            "missing" => Ok(Self::Missing),
            "identityChanged" => Ok(Self::IdentityChanged),
            "unsupportedChain" => Ok(Self::UnsupportedChain),
            "excluded" => Ok(Self::Excluded),
            other => Err(de::Error::unknown_variant(
                other,
                &["missing", "identityChanged", "unsupportedChain", "excluded"],
            )),
        }
    }
}

/// One ordered server-only member inside a local [`PolicyGroup`] (Owner Decision #2).
#[derive(Clone, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PolicyGroupMember {
    pub id: String,
    pub server: ServerRef,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RawPolicyGroupMember {
    id: String,
    server: ServerRef,
}

impl<'de> Deserialize<'de> for PolicyGroupMember {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw: RawPolicyGroupMember = deserialize_object(deserializer)?;
        Ok(Self {
            id: raw.id,
            server: raw.server,
        })
    }
}

impl fmt::Debug for PolicyGroupMember {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("PolicyGroupMember([REDACTED])")
    }
}

impl PolicyGroupMember {
    pub fn validate(&self) -> Result<(), PolicyError> {
        validate_id(&self.id, "memberId")?;
        self.server.validate()
    }
}

/// Shared catalog-level server group referenced by one or more routing policies (Plan §3.1).
#[derive(Clone, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PolicyGroup {
    pub id: String,
    pub name: String,
    pub strategy: PolicyGroupStrategy,
    pub members: Vec<PolicyGroupMember>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub selected_member_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub blocked_reason: Option<UnavailableReason>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RawPolicyGroup {
    id: String,
    name: String,
    strategy: PolicyGroupStrategy,
    members: Vec<PolicyGroupMember>,
    #[serde(default, deserialize_with = "some_non_null")]
    selected_member_id: Option<String>,
    #[serde(default, deserialize_with = "some_non_null")]
    blocked_reason: Option<UnavailableReason>,
}

impl<'de> Deserialize<'de> for PolicyGroup {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw: RawPolicyGroup = deserialize_object(deserializer)?;
        Ok(Self {
            id: raw.id,
            name: raw.name,
            strategy: raw.strategy,
            members: raw.members,
            selected_member_id: raw.selected_member_id,
            blocked_reason: raw.blocked_reason,
        })
    }
}

impl fmt::Debug for PolicyGroup {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "PolicyGroup([REDACTED], {:?}, members={}, selected={}, blocked={:?})",
            self.strategy,
            self.members.len(),
            self.selected_member_id.is_some(),
            self.blocked_reason
        )
    }
}

impl PolicyGroup {
    pub fn trimmed_name(&self) -> &str {
        self.name.trim()
    }

    pub fn normalize(&mut self) {
        let trimmed = self.name.trim();
        if trimmed.len() != self.name.len() {
            self.name = trimmed.to_owned();
        }
    }

    pub fn member(&self, member_id: &str) -> Option<&PolicyGroupMember> {
        self.members.iter().find(|m| m.id == member_id)
    }

    pub fn is_repair_blocked(&self) -> bool {
        self.blocked_reason.is_some() || self.members.is_empty()
    }

    pub fn validate(&self, mode: ValidationMode) -> Result<(), PolicyError> {
        validate_id(&self.id, "groupId")?;
        validate_group_name(&self.name)?;
        ensure_limit("members", self.members.len(), MAX_POLICY_GROUP_MEMBERS)?;
        if self.members.is_empty() && mode == ValidationMode::UserEdit {
            return Err(PolicyError::Code(PolicyErrorCode::PolicyGroupEmpty));
        }
        let (mut member_ids, mut servers) = (BTreeSet::new(), BTreeSet::new());
        for member in &self.members {
            member.validate()?;
            if !member_ids.insert(member.id.as_str()) {
                return Err(PolicyError::InvalidField("memberId"));
            }
            if !servers.insert(&member.server) {
                return Err(PolicyError::InvalidField("members"));
            }
        }
        if self.blocked_reason.is_some() && mode == ValidationMode::UserEdit {
            return Err(PolicyError::InvalidField("blockedReason"));
        }
        match self.strategy {
            PolicyGroupStrategy::Select => {
                if self.selected_member_id.is_some() && self.blocked_reason.is_some() {
                    return Err(PolicyError::InvalidField("blockedReason"));
                }
                if let Some(selected_id) = &self.selected_member_id {
                    validate_id(selected_id, "selectedMemberId")?;
                    if !member_ids.contains(selected_id.as_str()) {
                        return Err(PolicyError::MemberUnavailable("selectedMemberId"));
                    }
                } else if self.blocked_reason.is_none() {
                    return Err(PolicyError::InvalidField("selectedMemberId"));
                }
            }
            PolicyGroupStrategy::Fallback | PolicyGroupStrategy::UrlTest => {
                if self.selected_member_id.is_some() {
                    return Err(PolicyError::InvalidField("selectedMemberId"));
                }
                if self.blocked_reason.is_some() && !self.members.is_empty() {
                    return Err(PolicyError::InvalidField("blockedReason"));
                }
            }
        }
        Ok(())
    }

    pub fn validate_in_catalog(
        &self,
        mode: ValidationMode,
        catalog: &PolicyCatalogContext,
    ) -> Result<(), PolicyError> {
        self.validate(mode)?;
        self.members
            .iter()
            .try_for_each(|m| validate_server_in_catalog(&m.server, catalog.nodes.as_ref()))
    }
}

/// Destination of a custom or managed rule in a profile-local [`RoutingPolicy`] (Plan §3.1).
#[derive(Clone, Eq, PartialEq, Serialize)]
#[serde(
    tag = "kind",
    rename_all = "camelCase",
    rename_all_fields = "camelCase"
)]
pub enum PolicyTarget {
    Block,
    Direct,
    Proxy,
    Server { server: ServerRef },
    Group { group_id: String },
    Unavailable { reason: UnavailableReason },
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RawPolicyTarget {
    kind: String,
    #[serde(default, deserialize_with = "some_non_null")]
    server: Option<ServerRef>,
    #[serde(default, deserialize_with = "some_non_null")]
    group_id: Option<String>,
    #[serde(default, deserialize_with = "some_non_null")]
    reason: Option<UnavailableReason>,
}

impl<'de> Deserialize<'de> for PolicyTarget {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let r: RawPolicyTarget = deserialize_object(deserializer)?;
        let bare = r.server.is_none() && r.group_id.is_none() && r.reason.is_none();
        match r.kind.as_str() {
            "block" if bare => Ok(Self::Block),
            "direct" if bare => Ok(Self::Direct),
            "proxy" if bare => Ok(Self::Proxy),
            "server" if r.group_id.is_none() && r.reason.is_none() => Ok(Self::Server {
                server: r.server.ok_or_else(|| de::Error::missing_field("server"))?,
            }),
            "group" if r.server.is_none() && r.reason.is_none() => Ok(Self::Group {
                group_id: r
                    .group_id
                    .ok_or_else(|| de::Error::missing_field("groupId"))?,
            }),
            "unavailable" if r.server.is_none() && r.group_id.is_none() => Ok(Self::Unavailable {
                reason: r.reason.ok_or_else(|| de::Error::missing_field("reason"))?,
            }),
            "block" | "direct" | "proxy" | "server" | "group" | "unavailable" => {
                Err(de::Error::custom("unexpected field for policy target kind"))
            }
            other => Err(de::Error::unknown_variant(
                other,
                &["block", "direct", "proxy", "server", "group", "unavailable"],
            )),
        }
    }
}

impl fmt::Debug for PolicyTarget {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Block => f.write_str("PolicyTarget::Block"),
            Self::Direct => f.write_str("PolicyTarget::Direct"),
            Self::Proxy => f.write_str("PolicyTarget::Proxy"),
            Self::Server { .. } => f.write_str("PolicyTarget::Server([REDACTED])"),
            Self::Group { .. } => f.write_str("PolicyTarget::Group([REDACTED])"),
            Self::Unavailable { reason } => write!(f, "PolicyTarget::Unavailable({reason:?})"),
        }
    }
}

impl From<RouteAction> for PolicyTarget {
    fn from(action: RouteAction) -> Self {
        match action {
            RouteAction::Block => Self::Block,
            RouteAction::Direct => Self::Direct,
            RouteAction::Proxy => Self::Proxy,
        }
    }
}

impl PolicyTarget {
    pub fn validate(&self, mode: ValidationMode) -> Result<(), PolicyError> {
        match self {
            Self::Block | Self::Direct | Self::Proxy => Ok(()),
            Self::Server { server } => server.validate(),
            Self::Group { group_id } => validate_id(group_id, "groupId"),
            Self::Unavailable { .. } if mode == ValidationMode::TrustedRepair => Ok(()),
            Self::Unavailable { .. } => Err(PolicyError::InvalidField("target")),
        }
    }

    pub fn validate_in_catalog(
        &self,
        mode: ValidationMode,
        catalog: &PolicyCatalogContext,
    ) -> Result<(), PolicyError> {
        self.validate(mode)?;
        match self {
            Self::Server { server } => validate_server_in_catalog(server, catalog.nodes.as_ref()),
            Self::Group { group_id } => catalog
                .groups
                .contains_key(group_id)
                .then_some(())
                .ok_or(PolicyError::ReferenceMissing("groupId")),
            _ => Ok(()),
        }
    }
}

/// One ordered rule entry inside a profile-local [`RoutingPolicy`] (Plan §3.1).
#[derive(Clone, Eq, PartialEq, Serialize)]
#[serde(
    tag = "kind",
    rename_all = "camelCase",
    rename_all_fields = "camelCase"
)]
pub enum PolicyRule {
    Builtin {
        action: RouteAction,
    },
    Custom {
        id: String,
        #[serde(default)]
        domains: Vec<String>,
        #[serde(default)]
        ips: Vec<String>,
        target: PolicyTarget,
    },
    Managed {
        source_id: String,
        target: PolicyTarget,
    },
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RawPolicyRule {
    kind: String,
    #[serde(default, deserialize_with = "some_string_enum")]
    action: Option<RouteAction>,
    #[serde(default, deserialize_with = "some_non_null")]
    id: Option<String>,
    #[serde(default, deserialize_with = "some_non_null")]
    domains: Option<Vec<String>>,
    #[serde(default, deserialize_with = "some_non_null")]
    ips: Option<Vec<String>>,
    #[serde(default, deserialize_with = "some_non_null")]
    source_id: Option<String>,
    #[serde(default, deserialize_with = "some_non_null")]
    target: Option<PolicyTarget>,
}

impl<'de> Deserialize<'de> for PolicyRule {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let r: RawPolicyRule = deserialize_object(deserializer)?;
        let no_custom = r.id.is_none() && r.domains.is_none() && r.ips.is_none();
        match r.kind.as_str() {
            "builtin" if no_custom && r.source_id.is_none() && r.target.is_none() => {
                Ok(Self::Builtin {
                    action: r.action.ok_or_else(|| de::Error::missing_field("action"))?,
                })
            }
            "custom" if r.action.is_none() && r.source_id.is_none() => Ok(Self::Custom {
                id: r.id.ok_or_else(|| de::Error::missing_field("id"))?,
                domains: r.domains.unwrap_or_default(),
                ips: r.ips.unwrap_or_default(),
                target: r.target.ok_or_else(|| de::Error::missing_field("target"))?,
            }),
            "managed" if no_custom && r.action.is_none() => Ok(Self::Managed {
                source_id: r
                    .source_id
                    .ok_or_else(|| de::Error::missing_field("sourceId"))?,
                target: r.target.ok_or_else(|| de::Error::missing_field("target"))?,
            }),
            "builtin" | "custom" | "managed" => {
                Err(de::Error::custom("unexpected field for policy rule kind"))
            }
            other => Err(de::Error::unknown_variant(
                other,
                &["builtin", "custom", "managed"],
            )),
        }
    }
}

impl fmt::Debug for PolicyRule {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Builtin { action } => write!(f, "PolicyRule::Builtin({action:?})"),
            Self::Custom {
                domains,
                ips,
                target,
                ..
            } => write!(
                f,
                "PolicyRule::Custom([REDACTED], domains={}, ips={}, target={target:?})",
                domains.len(),
                ips.len()
            ),
            Self::Managed { target, .. } => {
                write!(f, "PolicyRule::Managed([REDACTED], target={target:?})")
            }
        }
    }
}

impl PolicyRule {
    pub fn target(&self) -> Option<&PolicyTarget> {
        match self {
            Self::Builtin { .. } => None,
            Self::Custom { target, .. } | Self::Managed { target, .. } => Some(target),
        }
    }

    pub fn target_mut(&mut self) -> Option<&mut PolicyTarget> {
        match self {
            Self::Builtin { .. } => None,
            Self::Custom { target, .. } | Self::Managed { target, .. } => Some(target),
        }
    }
}

/// Profile-local versioned routing policy stored beside the portable Happ profile (Plan §3.1).
#[derive(Clone, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RoutingPolicy {
    pub version: u32,
    pub rules: Vec<PolicyRule>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RawRoutingPolicy {
    version: u32,
    rules: Vec<PolicyRule>,
}

impl<'de> Deserialize<'de> for RoutingPolicy {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw: RawRoutingPolicy = deserialize_object(deserializer)?;
        Ok(Self {
            version: raw.version,
            rules: raw.rules,
        })
    }
}

impl fmt::Debug for RoutingPolicy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "RoutingPolicy(v{}, rules={})",
            self.version,
            self.rules.len()
        )
    }
}

impl RoutingPolicy {
    /// Structural-only policy validation without catalog node/group or managed-source context.
    pub fn validate(&self, mode: ValidationMode) -> Result<(), PolicyError> {
        self.validate_with(mode, None, None)
    }

    /// Full policy validation against a validated catalog snapshot and profile managed sources.
    pub fn validate_in_catalog(
        &self,
        mode: ValidationMode,
        catalog: &PolicyCatalogContext,
        managed_sources: &ManagedSourcesContext,
    ) -> Result<(), PolicyError> {
        managed_sources.validate()?;
        self.validate_with(mode, Some(catalog), Some(managed_sources))
    }

    fn validate_with(
        &self,
        mode: ValidationMode,
        catalog: Option<&PolicyCatalogContext>,
        managed_sources: Option<&ManagedSourcesContext>,
    ) -> Result<(), PolicyError> {
        if self.version != ROUTING_POLICY_VERSION {
            return Err(PolicyError::UnsupportedVersion {
                field: "policy.version",
                version: self.version,
            });
        }
        ensure_limit("rules", self.rules.len(), MAX_POLICY_RULES)?;

        let mut seen_builtins = [false; 3];
        let (mut custom_ids, mut managed_ids, mut total_matchers) =
            (BTreeSet::new(), BTreeSet::new(), 0usize);

        for rule in &self.rules {
            match rule {
                PolicyRule::Builtin { action } => {
                    let slot = match action {
                        RouteAction::Block => 0,
                        RouteAction::Direct => 1,
                        RouteAction::Proxy => 2,
                    };
                    if std::mem::replace(&mut seen_builtins[slot], true) {
                        return Err(PolicyError::InvalidField("builtin"));
                    }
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
                    validate_rule_matchers(domains, ips, &mut total_matchers)?;
                    validate_target(target, mode, catalog)?;
                }
                PolicyRule::Managed { source_id, target } => {
                    validate_managed_source_id(source_id)?;
                    if !managed_ids.insert(source_id.as_str()) {
                        return Err(PolicyError::InvalidField("sourceId"));
                    }
                    if let Some(sources) = managed_sources {
                        if sources.dns_ids.contains(source_id) {
                            return Err(PolicyError::InvalidField("sourceId"));
                        }
                        if !sources.routing_ids.contains(source_id) {
                            return Err(PolicyError::ReferenceMissing("sourceId"));
                        }
                    }
                    validate_target(target, mode, catalog)?;
                }
            }
        }
        if seen_builtins.iter().any(|present| !*present) {
            return Err(PolicyError::InvalidField("builtin"));
        }
        if managed_sources.is_some_and(|s| {
            s.routing_ids
                .iter()
                .any(|id| !managed_ids.contains(id.as_str()))
        }) {
            return Err(PolicyError::InvalidField("managedSources"));
        }
        Ok(())
    }

    /// Derives the portable [`RouteOrder`] from the relative order of the three built-in rules.
    pub fn route_order(&self) -> Option<RouteOrder> {
        let order: Vec<RouteAction> = self
            .rules
            .iter()
            .filter_map(|r| match r {
                PolicyRule::Builtin { action } => Some(*action),
                _ => None,
            })
            .collect();
        let actions: [RouteAction; 3] = order.try_into().ok()?;
        RouteOrder::from_actions(actions)
    }

    /// Materializes an initial local [`RoutingPolicy`] from a legacy [`HappRoutingProfile`],
    /// preserving its `route_order` (whether decoder default `block-proxy-direct` or an explicit
    /// order) and placing non-DNS managed sources after the three built-in sections in declaration
    /// order. DNS managed sources never enter `policy.rules`.
    pub fn materialize_from_profile(profile: &HappRoutingProfile) -> Result<Self, PolicyError> {
        materialize_routing_policy(profile)
    }

    /// Normalizes all custom rule matchers (IDN punycode, CIDR canonicalization, negated GeoIP)
    /// and deduplicates within each custom rule while preserving cross-rule duplicates.
    pub fn normalize(&mut self) -> Result<(), PolicyError> {
        for rule in &mut self.rules {
            if let PolicyRule::Custom { domains, ips, .. } = rule {
                let (norm_domains, norm_ips) = normalize_custom_matchers(domains, ips)?;
                *domains = norm_domains;
                *ips = norm_ips;
            }
        }
        Ok(())
    }

    pub fn referenced_groups(&self) -> BTreeSet<&str> {
        self.rules
            .iter()
            .filter_map(|r| match r.target()? {
                PolicyTarget::Group { group_id } => Some(group_id.as_str()),
                _ => None,
            })
            .collect()
    }

    pub fn referenced_servers(&self) -> BTreeSet<&ServerRef> {
        self.rules
            .iter()
            .filter_map(|r| match r.target()? {
                PolicyTarget::Server { server } => Some(server),
                _ => None,
            })
            .collect()
    }
}

/// Eligibility of a catalog server node for local policy targeting (Plan §2.1, §2.2, §2.4).
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum NodeEligibility {
    #[default]
    Eligible,
    Ineligible,
    Chained,
    Ambiguous,
    GroupCycle,
    IdentityChanged,
}

impl<'de> Deserialize<'de> for NodeEligibility {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        match String::deserialize(deserializer)?.as_str() {
            "eligible" => Ok(Self::Eligible),
            "ineligible" => Ok(Self::Ineligible),
            "chained" => Ok(Self::Chained),
            "ambiguous" => Ok(Self::Ambiguous),
            "groupCycle" => Ok(Self::GroupCycle),
            "identityChanged" => Ok(Self::IdentityChanged),
            other => Err(de::Error::unknown_variant(
                other,
                &[
                    "eligible",
                    "ineligible",
                    "chained",
                    "ambiguous",
                    "groupCycle",
                    "identityChanged",
                ],
            )),
        }
    }
}

/// Catalog metadata for one server node without carrying credentials or raw configs.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CatalogNode {
    pub hidden: bool,
    pub eligibility: NodeEligibility,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RawCatalogNode {
    #[serde(default)]
    hidden: bool,
    #[serde(default)]
    eligibility: NodeEligibility,
}

impl<'de> Deserialize<'de> for CatalogNode {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw: RawCatalogNode = deserialize_object(deserializer)?;
        Ok(Self {
            hidden: raw.hidden,
            eligibility: raw.eligibility,
        })
    }
}

/// Profile-scoped managed source sets separating routing lists from DNS lists.
#[derive(Clone, Default, Eq, PartialEq)]
pub struct ManagedSourcesContext {
    pub routing_ids: BTreeSet<String>,
    pub dns_ids: BTreeSet<String>,
}

impl fmt::Debug for ManagedSourcesContext {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "ManagedSourcesContext(routing={}, dns={})",
            self.routing_ids.len(),
            self.dns_ids.len()
        )
    }
}

impl ManagedSourcesContext {
    pub fn empty() -> Self {
        Self::default()
    }

    pub fn from_sources(sources: &[ManagedSource]) -> Result<Self, PolicyError> {
        let mut ctx = Self::default();
        let mut seen = BTreeSet::new();
        for source in sources {
            validate_managed_source_id(&source.id)?;
            if !seen.insert(source.id.as_str()) {
                return Err(PolicyError::InvalidField("managedSources"));
            }
            if source.destination == ManagedDestination::Dns {
                ctx.dns_ids.insert(source.id.clone());
            } else {
                ctx.routing_ids.insert(source.id.clone());
            }
        }
        Ok(ctx)
    }

    pub fn validate(&self) -> Result<(), PolicyError> {
        for id in self.routing_ids.iter().chain(&self.dns_ids) {
            validate_managed_source_id(id)?;
        }
        if !self.routing_ids.is_disjoint(&self.dns_ids) {
            return Err(PolicyError::InvalidField("managedSources"));
        }
        Ok(())
    }
}

/// Validated catalog snapshot of visible/eligible nodes and shared policy groups.
#[derive(Clone, Default)]
pub struct PolicyCatalogContext {
    /// None when the app looks the servers up itself.
    pub nodes: Option<BTreeMap<ServerRef, CatalogNode>>,
    pub groups: BTreeMap<String, PolicyGroup>,
}

impl fmt::Debug for PolicyCatalogContext {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "PolicyCatalogContext(nodes={}, groups={})",
            self.nodes.as_ref().map_or(0, BTreeMap::len),
            self.groups.len()
        )
    }
}

impl PolicyCatalogContext {
    pub fn from_nodes_and_groups(
        nodes: impl IntoIterator<Item = (ServerRef, CatalogNode)>,
        groups: Vec<PolicyGroup>,
        mode: ValidationMode,
    ) -> Result<Self, PolicyError> {
        let mut node_map = BTreeMap::new();
        for (server, node) in nodes {
            server.validate()?;
            if node_map.insert(server, node).is_some() {
                return Err(PolicyError::InvalidField("nodes"));
            }
        }
        Self::new(Some(node_map), groups, mode)
    }

    pub(crate) fn new(
        nodes: Option<BTreeMap<ServerRef, CatalogNode>>,
        groups: Vec<PolicyGroup>,
        mode: ValidationMode,
    ) -> Result<Self, PolicyError> {
        validate_policy_groups(&groups, mode, nodes.as_ref())?;
        let groups = groups.into_iter().map(|g| (g.id.clone(), g)).collect();
        Ok(Self { nodes, groups })
    }

    pub fn validate_policy(
        &self,
        policy: &RoutingPolicy,
        mode: ValidationMode,
        managed_sources: &ManagedSourcesContext,
    ) -> Result<(), PolicyError> {
        policy.validate_in_catalog(mode, self, managed_sources)
    }
}

/// Validates catalog-level group caps (128 groups, 64 members/group, 1,024 total refs),
/// unique group IDs, strategy/selection invariants, and optional catalog node eligibility.
pub fn validate_policy_groups(
    groups: &[PolicyGroup],
    mode: ValidationMode,
    nodes: Option<&BTreeMap<ServerRef, CatalogNode>>,
) -> Result<(), PolicyError> {
    ensure_limit("policyGroups", groups.len(), MAX_POLICY_GROUPS)?;
    let (mut seen_ids, mut total_memberships) = (BTreeSet::new(), 0usize);
    for group in groups {
        group.validate(mode)?;
        if !seen_ids.insert(group.id.as_str()) {
            return Err(PolicyError::InvalidField("groupId"));
        }
        total_memberships = total_memberships.checked_add(group.members.len()).ok_or(
            PolicyError::LimitExceeded {
                field: "totalMemberships",
                actual: usize::MAX,
                max: MAX_POLICY_TOTAL_MEMBERSHIPS,
            },
        )?;
        ensure_limit(
            "totalMemberships",
            total_memberships,
            MAX_POLICY_TOTAL_MEMBERSHIPS,
        )?;
        for member in &group.members {
            validate_server_in_catalog(&member.server, nodes)?;
        }
    }
    Ok(())
}

/// Rejects any directed cycle (including self-loops and disconnected cycles) in a group graph.
pub fn validate_acyclic_group_graph<'a>(
    edges: &BTreeMap<&'a str, Vec<&'a str>>,
) -> Result<(), PolicyError> {
    fn dfs<'a>(
        node: &'a str,
        edges: &BTreeMap<&'a str, Vec<&'a str>>,
        state: &mut BTreeMap<&'a str, bool>,
    ) -> Result<(), PolicyError> {
        match state.get(node) {
            Some(false) => return Err(PolicyError::Code(PolicyErrorCode::PolicyGroupCycle)),
            Some(true) => return Ok(()),
            None => {}
        }
        state.insert(node, false);
        for &child in edges.get(node).into_iter().flatten() {
            dfs(child, edges, state)?;
        }
        state.insert(node, true);
        Ok(())
    }
    let mut state = BTreeMap::new();
    for &node in edges.keys() {
        dfs(node, edges, &mut state)?;
    }
    Ok(())
}

/// Rejects deleting a shared group that any routing policy still references (Plan §2.4).
pub fn ensure_group_unused<'a>(
    group_id: &str,
    policies: impl IntoIterator<Item = &'a RoutingPolicy>,
) -> Result<(), PolicyError> {
    validate_id(group_id, "groupId")?;
    if policies
        .into_iter()
        .any(|p| p.referenced_groups().contains(group_id))
    {
        return Err(PolicyError::Code(PolicyErrorCode::PolicyGroupInUse));
    }
    Ok(())
}

/// Materializes an initial local [`RoutingPolicy`] from a portable [`HappRoutingProfile`]
/// (Plan §2.1), preserving `profile.route_order` (decoder default `block-proxy-direct` vs explicit
/// new-profile order) followed by non-DNS managed sources in declaration order.
pub fn materialize_routing_policy(
    profile: &HappRoutingProfile,
) -> Result<RoutingPolicy, PolicyError> {
    ensure_limit(
        "managedSources",
        profile.managed_sources.len(),
        MAX_MANAGED_SOURCES,
    )?;
    ManagedSourcesContext::from_sources(&profile.managed_sources)?;
    let mut rules: Vec<PolicyRule> = profile
        .route_order
        .actions()
        .into_iter()
        .map(|action| PolicyRule::Builtin { action })
        .collect();
    for source in &profile.managed_sources {
        let target = match source.destination {
            ManagedDestination::Block => PolicyTarget::Block,
            ManagedDestination::Direct => PolicyTarget::Direct,
            ManagedDestination::Proxy => PolicyTarget::Proxy,
            ManagedDestination::Dns => continue,
        };
        rules.push(PolicyRule::Managed {
            source_id: source.id.clone(),
            target,
        });
    }
    ensure_limit("rules", rules.len(), MAX_POLICY_RULES)?;
    Ok(RoutingPolicy {
        version: ROUTING_POLICY_VERSION,
        rules,
    })
}

/// Synchronizes `profile.route_order` with the relative order of the three built-in rules.
pub fn sync_profile_route_order(
    profile: &mut HappRoutingProfile,
    policy: &RoutingPolicy,
) -> Result<RouteOrder, PolicyError> {
    let order = policy
        .route_order()
        .ok_or(PolicyError::InvalidField("builtin"))?;
    profile.route_order = order;
    Ok(order)
}

/// Validates `policy` against `profile`'s managed sources and optional catalog context.
pub fn validate_policy_for_profile(
    profile: &HappRoutingProfile,
    policy: &RoutingPolicy,
    mode: ValidationMode,
    catalog: Option<&PolicyCatalogContext>,
) -> Result<RouteOrder, PolicyError> {
    ensure_limit(
        "managedSources",
        profile.managed_sources.len(),
        MAX_MANAGED_SOURCES,
    )?;
    let managed = ManagedSourcesContext::from_sources(&profile.managed_sources)?;
    policy.validate_with(mode, catalog, Some(&managed))?;
    policy
        .route_order()
        .ok_or(PolicyError::InvalidField("builtin"))
}

/// Rollback/undo snapshot of a profile's rule sequence, synchronized [`RouteOrder`], and prior
/// non-DNS managed source destinations.
#[derive(Clone, Eq, PartialEq)]
pub struct PolicySequenceSnapshot {
    rules: Vec<PolicyRule>,
    route_order: RouteOrder,
    managed_destinations: BTreeMap<String, ManagedDestination>,
}

impl fmt::Debug for PolicySequenceSnapshot {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "PolicySequenceSnapshot(rules={}, route_order={:?})",
            self.rules.len(),
            self.route_order
        )
    }
}

impl PolicySequenceSnapshot {
    pub fn rules(&self) -> &[PolicyRule] {
        &self.rules
    }

    pub const fn route_order(&self) -> RouteOrder {
        self.route_order
    }
}

/// Atomically normalizes and replaces `policy.rules`, synchronizes `profile.route_order`, and
/// synchronizes non-DNS `profile.managed_sources` destinations (setting `ManagedDestination::Block`
/// whenever locally bound per Plan §3.1). Returns the prior snapshot for undo; leaves both inputs
/// untouched on any normalization or validation failure.
pub fn apply_policy_rules(
    profile: &mut HappRoutingProfile,
    policy: &mut RoutingPolicy,
    next_rules: Vec<PolicyRule>,
    mode: ValidationMode,
    catalog: Option<&PolicyCatalogContext>,
) -> Result<PolicySequenceSnapshot, PolicyError> {
    let mut candidate = RoutingPolicy {
        version: policy.version,
        rules: next_rules,
    };
    let next_order = prepare_candidate_policy(profile, &mut candidate, mode, catalog)?;
    let next_destinations: BTreeMap<&str, ManagedDestination> = candidate
        .rules
        .iter()
        .filter_map(|rule| match rule {
            PolicyRule::Managed { source_id, target } => {
                Some((source_id.as_str(), portable_managed_destination(target)))
            }
            _ => None,
        })
        .collect();
    if profile
        .managed_sources
        .iter()
        .filter(|s| s.destination != ManagedDestination::Dns)
        .any(|s| !next_destinations.contains_key(s.id.as_str()))
    {
        return Err(PolicyError::InvalidField("managedSources"));
    }

    let mut prior_destinations = BTreeMap::new();
    for source in &mut profile.managed_sources {
        if source.destination != ManagedDestination::Dns {
            let next = next_destinations[source.id.as_str()];
            prior_destinations.insert(
                source.id.clone(),
                std::mem::replace(&mut source.destination, next),
            );
        }
    }
    let prior = PolicySequenceSnapshot {
        rules: std::mem::replace(&mut policy.rules, candidate.rules),
        route_order: std::mem::replace(&mut profile.route_order, next_order),
        managed_destinations: prior_destinations,
    };
    Ok(prior)
}

/// Atomically inserts a rule at `index` and synchronizes `profile.route_order`.
pub fn insert_policy_rule(
    profile: &mut HappRoutingProfile,
    policy: &mut RoutingPolicy,
    index: usize,
    rule: PolicyRule,
    mode: ValidationMode,
    catalog: Option<&PolicyCatalogContext>,
) -> Result<PolicySequenceSnapshot, PolicyError> {
    if index > policy.rules.len() {
        return Err(PolicyError::InvalidField("index"));
    }
    let mut next_rules = policy.rules.clone();
    next_rules.insert(index, rule);
    apply_policy_rules(profile, policy, next_rules, mode, catalog)
}

/// Atomically moves the rule at `from` to `to` and synchronizes `profile.route_order`.
pub fn move_policy_rule(
    profile: &mut HappRoutingProfile,
    policy: &mut RoutingPolicy,
    from: usize,
    to: usize,
    mode: ValidationMode,
    catalog: Option<&PolicyCatalogContext>,
) -> Result<PolicySequenceSnapshot, PolicyError> {
    if from >= policy.rules.len() || to >= policy.rules.len() {
        return Err(PolicyError::InvalidField("index"));
    }
    let mut next_rules = policy.rules.clone();
    let item = next_rules.remove(from);
    next_rules.insert(to, item);
    apply_policy_rules(profile, policy, next_rules, mode, catalog)
}

/// Atomically removes the rule at `index` (rejecting built-ins or declared non-DNS managed lists).
pub fn remove_policy_rule(
    profile: &mut HappRoutingProfile,
    policy: &mut RoutingPolicy,
    index: usize,
    mode: ValidationMode,
    catalog: Option<&PolicyCatalogContext>,
) -> Result<(PolicyRule, PolicySequenceSnapshot), PolicyError> {
    if index >= policy.rules.len() {
        return Err(PolicyError::InvalidField("index"));
    }
    let mut next_rules = policy.rules.clone();
    let removed = next_rules.remove(index);
    let prior = apply_policy_rules(profile, policy, next_rules, mode, catalog)?;
    Ok((removed, prior))
}

/// Atomically reorders `policy.rules` by a complete permutation of `0..len` and syncs `RouteOrder`.
pub fn reorder_policy_rules(
    profile: &mut HappRoutingProfile,
    policy: &mut RoutingPolicy,
    order: &[usize],
    mode: ValidationMode,
    catalog: Option<&PolicyCatalogContext>,
) -> Result<PolicySequenceSnapshot, PolicyError> {
    let len = policy.rules.len();
    if order.len() != len {
        return Err(PolicyError::InvalidField("order"));
    }
    let mut seen = vec![false; len];
    let mut next_rules = Vec::with_capacity(len);
    for &idx in order {
        let slot = seen
            .get_mut(idx)
            .ok_or(PolicyError::InvalidField("order"))?;
        if std::mem::replace(slot, true) {
            return Err(PolicyError::InvalidField("order"));
        }
        next_rules.push(policy.rules[idx].clone());
    }
    apply_policy_rules(profile, policy, next_rules, mode, catalog)
}

/// Atomically restores a prior [`PolicySequenceSnapshot`] (exact sequence, `RouteOrder`, and
/// non-DNS managed source destinations).
pub fn undo_policy_sequence_edit(
    profile: &mut HappRoutingProfile,
    policy: &mut RoutingPolicy,
    snapshot: PolicySequenceSnapshot,
    mode: ValidationMode,
    catalog: Option<&PolicyCatalogContext>,
) -> Result<(), PolicyError> {
    let candidate = RoutingPolicy {
        version: policy.version,
        rules: snapshot.rules,
    };
    let derived_order = validate_policy_for_profile(profile, &candidate, mode, catalog)?;
    if derived_order != snapshot.route_order {
        return Err(PolicyError::InvalidField("routeOrder"));
    }
    let non_dns_count = profile
        .managed_sources
        .iter()
        .filter(|s| s.destination != ManagedDestination::Dns)
        .count();
    if snapshot.managed_destinations.len() != non_dns_count
        || snapshot
            .managed_destinations
            .values()
            .any(|&dest| dest == ManagedDestination::Dns)
        || profile
            .managed_sources
            .iter()
            .filter(|s| s.destination != ManagedDestination::Dns)
            .any(|s| !snapshot.managed_destinations.contains_key(&s.id))
    {
        return Err(PolicyError::InvalidField("managedSources"));
    }
    for source in &mut profile.managed_sources {
        if source.destination != ManagedDestination::Dns {
            source.destination = snapshot.managed_destinations[&source.id];
        }
    }
    policy.rules = candidate.rules;
    profile.route_order = snapshot.route_order;
    Ok(())
}

fn portable_managed_destination(target: &PolicyTarget) -> ManagedDestination {
    match target {
        PolicyTarget::Direct => ManagedDestination::Direct,
        PolicyTarget::Proxy => ManagedDestination::Proxy,
        PolicyTarget::Block
        | PolicyTarget::Server { .. }
        | PolicyTarget::Group { .. }
        | PolicyTarget::Unavailable { .. } => ManagedDestination::Block,
    }
}

fn prepare_candidate_policy(
    profile: &HappRoutingProfile,
    candidate: &mut RoutingPolicy,
    mode: ValidationMode,
    catalog: Option<&PolicyCatalogContext>,
) -> Result<RouteOrder, PolicyError> {
    if candidate.version != ROUTING_POLICY_VERSION {
        return Err(PolicyError::UnsupportedVersion {
            field: "policy.version",
            version: candidate.version,
        });
    }
    ensure_limit("rules", candidate.rules.len(), MAX_POLICY_RULES)?;
    let mut total_raw = 0usize;
    for rule in &candidate.rules {
        if let PolicyRule::Custom { domains, ips, .. } = rule {
            total_raw = total_raw
                .checked_add(domains.len())
                .and_then(|n| n.checked_add(ips.len()))
                .ok_or(PolicyError::LimitExceeded {
                    field: "matchers",
                    actual: usize::MAX,
                    max: MAX_ROUTING_TARGETS,
                })?;
            ensure_limit("matchers", total_raw, MAX_ROUTING_TARGETS)?;
        }
    }
    candidate.normalize()?;
    validate_policy_for_profile(profile, candidate, mode, catalog)
}

/// State of a declared managed domain list (Plan §3.1): distinguishes valid empty `Ready(vec![])`
/// from an absent or failed download (`Missing`).
#[derive(Clone, Eq, PartialEq)]
pub enum ManagedListState {
    Ready(Vec<String>),
    Missing,
}

impl fmt::Debug for ManagedListState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Ready(domains) => write!(f, "ManagedListState::Ready(len={})", domains.len()),
            Self::Missing => f.write_str("ManagedListState::Missing"),
        }
    }
}

/// How v2 resolution handles declared managed sources lacking validated list data.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum MissingManagedListBehavior {
    #[default]
    Reject,
    Record,
}

/// Deterministic mapping between catalog server/group references and session-local v2 slots.
#[derive(Clone, Default, Eq, PartialEq)]
pub struct PolicySlotMap {
    servers: Vec<ServerRef>,
    server_slots: BTreeMap<ServerRef, u32>,
    groups: Vec<String>,
    group_slots: BTreeMap<String, u32>,
}

impl fmt::Debug for PolicySlotMap {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "PolicySlotMap(servers={}, groups={})",
            self.servers.len(),
            self.groups.len()
        )
    }
}

impl PolicySlotMap {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn from_slots(servers: Vec<ServerRef>, groups: Vec<String>) -> Result<Self, PolicyError> {
        let mut map = Self::new();
        for s in servers {
            if map.server_slots.contains_key(&s) {
                return Err(PolicyError::InvalidField("servers"));
            }
            map.intern_server(&s)?;
        }
        for g in groups {
            if map.group_slots.contains_key(&g) {
                return Err(PolicyError::InvalidField("groups"));
            }
            map.intern_group(&g)?;
        }
        Ok(map)
    }

    pub fn servers(&self) -> &[ServerRef] {
        &self.servers
    }

    pub fn groups(&self) -> &[String] {
        &self.groups
    }

    pub fn server_slot(&self, server: &ServerRef) -> Option<u32> {
        self.server_slots.get(server).copied()
    }

    pub fn group_slot(&self, group_id: &str) -> Option<u32> {
        self.group_slots.get(group_id).copied()
    }

    pub fn intern_server(&mut self, server: &ServerRef) -> Result<u32, PolicyError> {
        if let Some(&slot) = self.server_slots.get(server) {
            return Ok(slot);
        }
        server.validate()?;
        intern_slot(
            &mut self.servers,
            &mut self.server_slots,
            server.clone(),
            "servers",
        )
    }

    pub fn intern_group(&mut self, group_id: &str) -> Result<u32, PolicyError> {
        if let Some(&slot) = self.group_slots.get(group_id) {
            return Ok(slot);
        }
        validate_id(group_id, "groupId")?;
        intern_slot(
            &mut self.groups,
            &mut self.group_slots,
            group_id.to_owned(),
            "groups",
        )
    }
}

fn intern_slot<K: Ord + Clone>(
    items: &mut Vec<K>,
    index: &mut BTreeMap<K, u32>,
    key: K,
    field: &'static str,
) -> Result<u32, PolicyError> {
    let slot = u32::try_from(items.len()).map_err(|_| PolicyError::LimitExceeded {
        field,
        actual: items.len(),
        max: u32::MAX as usize,
    })?;
    items.push(key.clone());
    index.insert(key, slot);
    Ok(slot)
}

/// Strategy for mapping [`PolicyTarget::Server`] and [`PolicyTarget::Group`] to v2 slots.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum TargetSlotResolution<'a> {
    #[default]
    Deterministic,
    /// New targets take the slots after those of another route of the same tunnel.
    After(&'a PolicySlotMap),
    Fixed(&'a PolicySlotMap),
}

/// Options controlling [`resolve_effective_route_model_v2`].
#[derive(Clone, Copy, Debug)]
pub struct RouteModelV2Options<'a> {
    pub validation_mode: ValidationMode,
    pub catalog: Option<&'a PolicyCatalogContext>,
    pub missing_managed_lists: MissingManagedListBehavior,
    pub slot_resolution: TargetSlotResolution<'a>,
}

impl Default for RouteModelV2Options<'_> {
    fn default() -> Self {
        Self {
            validation_mode: ValidationMode::UserEdit,
            catalog: None,
            missing_managed_lists: MissingManagedListBehavior::Reject,
            slot_resolution: TargetSlotResolution::Deterministic,
        }
    }
}

/// Resolution status of one declared managed source (Plan §3.1: distinguishes valid empty from
/// absent/failed download).
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum ManagedSourceStatus {
    Ready,
    Empty,
    Missing,
}

/// Ordered metadata for one declared managed source resolved alongside [`RouteModelV2`], preserving
/// policy position and target even when empty or missing.
#[derive(Clone, Eq, PartialEq)]
pub struct ResolvedManagedSource {
    pub source_id: String,
    pub url: String,
    pub destination: ManagedDestination,
    pub index: Option<u32>,
    pub target: Option<PolicyTarget>,
    pub status: ManagedSourceStatus,
    pub count: usize,
}

impl fmt::Debug for ResolvedManagedSource {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "ResolvedManagedSource([REDACTED], destination={:?}, index={:?}, status={:?}, count={})",
            self.destination, self.index, self.status, self.count
        )
    }
}

/// Effective ordered v2 route model, reachable slot map, and any recorded missing managed sources.
#[derive(Clone, Eq, PartialEq)]
pub struct ResolvedRouteModelV2 {
    pub route_model: RouteModelV2,
    pub slots: PolicySlotMap,
    pub missing_managed_sources: Vec<String>,
    pub managed_sources: Vec<ResolvedManagedSource>,
}

impl fmt::Debug for ResolvedRouteModelV2 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "ResolvedRouteModelV2(route_model={:?}, slots={:?}, missing_managed_sources={}, managed_sources={})",
            self.route_model,
            self.slots,
            self.missing_managed_sources.len(),
            self.managed_sources.len()
        )
    }
}

/// Derives an ordered [`RouteModelV2`] from a legacy [`HappRoutingProfile`] (`policy == None`)
/// or a local [`RoutingPolicy`] (`policy == Some(...)`) plus typed managed list states.
pub fn resolve_effective_route_model_v2(
    profile: &HappRoutingProfile,
    policy: Option<&RoutingPolicy>,
    managed_lists: &BTreeMap<String, ManagedListState>,
    options: &RouteModelV2Options<'_>,
) -> Result<ResolvedRouteModelV2, PolicyError> {
    ensure_limit(
        "managedSources",
        profile.managed_sources.len(),
        MAX_MANAGED_SOURCES,
    )?;
    let raw_targets = profile
        .raw_target_count()
        .ok_or(PolicyError::LimitExceeded {
            field: "matchers",
            actual: usize::MAX,
            max: MAX_ROUTING_TARGETS,
        })?;
    ensure_limit("matchers", raw_targets, MAX_ROUTING_TARGETS)?;

    let base_model = profile.to_route_model().map_err(routing_error_to_policy)?;
    let active_policy = match policy {
        Some(policy) => {
            let mut candidate = policy.clone();
            prepare_candidate_policy(
                profile,
                &mut candidate,
                options.validation_mode,
                options.catalog,
            )?;
            candidate
        }
        None => materialize_routing_policy(profile)?,
    };
    let source_ids: BTreeSet<&str> = profile
        .managed_sources
        .iter()
        .map(|s| s.id.as_str())
        .collect();
    if managed_lists
        .keys()
        .any(|id| !source_ids.contains(id.as_str()))
    {
        return Err(PolicyError::InvalidField("managedSources"));
    }

    let mut validated_routing_lists: BTreeMap<&str, Vec<String>> = BTreeMap::new();
    let mut missing_managed_sources = Vec::new();
    let mut managed_meta: BTreeMap<&str, (ManagedSourceStatus, usize)> = BTreeMap::new();
    let mut dns_policy = base_model.dns_policy;
    for source in &profile.managed_sources {
        match managed_lists.get(&source.id) {
            None | Some(ManagedListState::Missing) => match options.missing_managed_lists {
                MissingManagedListBehavior::Reject => {
                    return Err(PolicyError::Code(PolicyErrorCode::PolicyAssetsMissing));
                }
                MissingManagedListBehavior::Record => {
                    missing_managed_sources.push(source.id.clone());
                    managed_meta.insert(source.id.as_str(), (ManagedSourceStatus::Missing, 0));
                }
            },
            Some(ManagedListState::Ready(domains)) => {
                ensure_limit("matchers", domains.len(), MAX_ROUTING_TARGETS)?;
                let deduped =
                    crate::routing::validate_persisted_managed_domains(domains, source.match_mode)
                        .map_err(routing_error_to_policy)?;
                let count = deduped.len();
                let status = if count == 0 {
                    ManagedSourceStatus::Empty
                } else {
                    ManagedSourceStatus::Ready
                };
                managed_meta.insert(source.id.as_str(), (status, count));
                if source.destination == ManagedDestination::Dns {
                    if !deduped.is_empty() {
                        crate::routing::merge_dns_managed_list(
                            &mut dns_policy,
                            &source.id,
                            deduped,
                        )
                        .map_err(routing_error_to_policy)?;
                    }
                } else {
                    validated_routing_lists.insert(source.id.as_str(), deduped);
                }
            }
        }
    }
    if let Some(ref dns_policy) = dns_policy {
        validate_dns_policy_domains(dns_policy)?;
    }

    let mut builtin_rules: [Option<(Vec<String>, Vec<String>)>; 3] = [None, None, None];
    for rule in base_model.rules {
        builtin_rules[builtin_slot(rule.action)] = Some((rule.domains, rule.ips));
    }
    let mut slots = match options.slot_resolution {
        TargetSlotResolution::Deterministic => PolicySlotMap::new(),
        TargetSlotResolution::After(slots) | TargetSlotResolution::Fixed(slots) => slots.clone(),
    };
    let mut managed_rule_info: BTreeMap<&str, (u32, PolicyTarget)> = BTreeMap::new();
    let mut rules = Vec::with_capacity(active_policy.rules.len());
    for (idx, rule) in active_policy.rules.iter().enumerate() {
        let index = idx as u32;
        match rule {
            PolicyRule::Builtin { action } => {
                if let Some((domains, ips)) = builtin_rules[builtin_slot(*action)].take() {
                    rules.push(EffectiveRuleV2 {
                        id: builtin_rule_id(*action).to_owned(),
                        target: EffectiveTarget::from(*action),
                        domains,
                        ips,
                        origin: EffectiveRouteOrigin::Builtin {
                            action: *action,
                            index,
                        },
                    });
                }
            }
            PolicyRule::Custom {
                id,
                domains,
                ips,
                target,
            } => {
                let target = resolve_effective_target(
                    target,
                    &mut slots,
                    options.catalog,
                    options.slot_resolution,
                )?;
                rules.push(EffectiveRuleV2 {
                    id: id.clone(),
                    target,
                    domains: domains.clone(),
                    ips: ips.clone(),
                    origin: EffectiveRouteOrigin::Custom { index },
                });
            }
            PolicyRule::Managed { source_id, target } => {
                managed_rule_info.insert(source_id.as_str(), (index, target.clone()));
                if let Some(domains) = validated_routing_lists.get(source_id.as_str())
                    && !domains.is_empty()
                {
                    let target = resolve_effective_target(
                        target,
                        &mut slots,
                        options.catalog,
                        options.slot_resolution,
                    )?;
                    rules.push(EffectiveRuleV2 {
                        id: format!("managed:{source_id}"),
                        target,
                        domains: domains.clone(),
                        ips: Vec::new(),
                        origin: EffectiveRouteOrigin::Managed {
                            source_id: source_id.clone(),
                            index,
                        },
                    });
                }
            }
        }
    }

    let managed_sources = profile
        .managed_sources
        .iter()
        .map(|source| {
            let (status, count) = managed_meta
                .get(source.id.as_str())
                .copied()
                .unwrap_or((ManagedSourceStatus::Missing, 0));
            let (index, target) = managed_rule_info
                .get(source.id.as_str())
                .map(|(i, t)| (Some(*i), Some(t.clone())))
                .unwrap_or((None, None));
            ResolvedManagedSource {
                source_id: source.id.clone(),
                url: source.url.clone(),
                destination: source.destination,
                index,
                target,
                status,
                count,
            }
        })
        .collect();

    let route_model = RouteModelV2 {
        version: ROUTE_MODEL_V2_VERSION,
        rules,
        dns_servers: base_model.dns_servers,
        static_hosts: base_model.static_hosts,
        fallback_action: base_model.fallback_action,
        domain_strategy: base_model.domain_strategy,
        fake_dns: base_model.fake_dns,
        dns_policy,
    };
    route_model.validate()?;
    Ok(ResolvedRouteModelV2 {
        route_model,
        slots,
        missing_managed_sources,
        managed_sources,
    })
}

/// Validates and normalizes one custom domain matcher (IDN punycode for domain/full/keyword/bare).
pub fn normalize_domain_matcher(target: &str) -> Result<String, PolicyError> {
    validate_domain_matcher(target)?;
    let normalized = crate::routing::punycode_site(target);
    let preserve = [
        "regexp:",
        "geosite:",
        "ext:",
        "ext-domain:",
        "ext-site:",
        "dotless:",
    ]
    .iter()
    .any(|p| target.starts_with(p));
    if !target.is_ascii() && !preserve && !normalized.is_ascii() {
        return Err(PolicyError::InvalidField("domains"));
    }
    validate_domain_matcher(&normalized)?;
    Ok(normalized)
}

/// Validates and normalizes one custom IP/CIDR/GeoIP matcher (negated GeoIP beside code and
/// canonical IPv4/IPv6 CIDR host-bit masking, unmapping IPv4-mapped IPv6 addresses like Xray).
pub fn normalize_ip_matcher(target: &str) -> Result<String, PolicyError> {
    validate_ip_matcher(target)?;
    let bare = target.trim_start_matches('!');
    if bare.starts_with("geoip:") || bare.starts_with("ext:") || bare.starts_with("ext-ip:") {
        let normalized = crate::routing::negation_beside_code(target);
        validate_ip_matcher(&normalized)?;
        return Ok(normalized);
    }
    let negated = (target.len() - bare.len()) % 2 == 1;
    let (addr_str, prefix_opt) = bare
        .split_once('/')
        .map_or((bare, None), |(a, p)| (a, Some(p)));
    let parsed: IpAddr = addr_str
        .parse()
        .map_err(|_| PolicyError::InvalidField("ips"))?;
    let canonical = match parsed {
        IpAddr::V4(v4) => IpAddr::V4(v4),
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(IpAddr::V6(v6), IpAddr::V4),
    };
    let body = match (canonical, prefix_opt) {
        (IpAddr::V4(v4), None) => v4.to_string(),
        (IpAddr::V4(v4), Some(p)) => {
            let prefix: u8 = p.parse().map_err(|_| PolicyError::InvalidField("ips"))?;
            if prefix > 32 {
                return Err(PolicyError::InvalidField("ips"));
            }
            let mask = if prefix == 0 {
                0
            } else {
                !0u32 << (32 - prefix)
            };
            format!("{}/{prefix}", Ipv4Addr::from(u32::from(v4) & mask))
        }
        (IpAddr::V6(v6), None) => v6.to_string(),
        (IpAddr::V6(v6), Some(p)) => {
            let prefix: u8 = p.parse().map_err(|_| PolicyError::InvalidField("ips"))?;
            if prefix > 128 {
                return Err(PolicyError::InvalidField("ips"));
            }
            let mask = if prefix == 0 {
                0
            } else {
                !0u128 << (128 - prefix)
            };
            format!("{}/{prefix}", Ipv6Addr::from(u128::from(v6) & mask))
        }
    };
    let normalized = if negated { format!("!{body}") } else { body };
    validate_ip_matcher(&normalized)?;
    Ok(normalized)
}

fn normalize_custom_matchers(
    domains: &[String],
    ips: &[String],
) -> Result<(Vec<String>, Vec<String>), PolicyError> {
    if domains.is_empty() && ips.is_empty() {
        return Err(PolicyError::InvalidField("matchers"));
    }
    let (mut norm_domains, mut seen_domains) = (Vec::with_capacity(domains.len()), BTreeSet::new());
    for d in domains {
        let n = normalize_domain_matcher(d)?;
        if seen_domains.insert(n.clone()) {
            norm_domains.push(n);
        }
    }
    let (mut norm_ips, mut seen_ips) = (Vec::with_capacity(ips.len()), BTreeSet::new());
    for ip in ips {
        let n = normalize_ip_matcher(ip)?;
        if seen_domains.contains(&n) {
            return Err(PolicyError::InvalidField("ips"));
        }
        if seen_ips.insert(n.clone()) {
            norm_ips.push(n);
        }
    }
    Ok((norm_domains, norm_ips))
}

fn builtin_slot(action: RouteAction) -> usize {
    match action {
        RouteAction::Block => 0,
        RouteAction::Direct => 1,
        RouteAction::Proxy => 2,
    }
}

fn builtin_rule_id(action: RouteAction) -> &'static str {
    match action {
        RouteAction::Block => "builtin:block",
        RouteAction::Direct => "builtin:direct",
        RouteAction::Proxy => "builtin:proxy",
    }
}

fn resolve_effective_target(
    target: &PolicyTarget,
    slots: &mut PolicySlotMap,
    catalog: Option<&PolicyCatalogContext>,
    mode: TargetSlotResolution<'_>,
) -> Result<EffectiveTarget, PolicyError> {
    match target {
        PolicyTarget::Block => Ok(EffectiveTarget::Block),
        PolicyTarget::Direct => Ok(EffectiveTarget::Direct),
        PolicyTarget::Proxy => Ok(EffectiveTarget::Proxy),
        PolicyTarget::Unavailable { reason } => {
            Ok(EffectiveTarget::Unavailable { reason: *reason })
        }
        PolicyTarget::Server { server } => Ok(EffectiveTarget::Server {
            slot: match mode {
                TargetSlotResolution::Fixed(fixed) => fixed
                    .server_slot(server)
                    .ok_or(PolicyError::ReferenceMissing("server"))?,
                _ => slots.intern_server(server)?,
            },
        }),
        PolicyTarget::Group { group_id } => Ok(EffectiveTarget::Group {
            slot: match mode {
                TargetSlotResolution::Fixed(fixed) => fixed
                    .group_slot(group_id)
                    .ok_or(PolicyError::ReferenceMissing("groupId"))?,
                _ => {
                    if let Some(catalog) = catalog {
                        let group = catalog
                            .groups
                            .get(group_id)
                            .ok_or(PolicyError::ReferenceMissing("groupId"))?;
                        for member in &group.members {
                            slots.intern_server(&member.server)?;
                        }
                    }
                    slots.intern_group(group_id)?
                }
            },
        }),
    }
}

fn validate_dns_policy_domains(dns_policy: &crate::model::DnsPolicy) -> Result<(), PolicyError> {
    let bad = |d: &str| {
        d.is_empty()
            || d.len() > MAX_POLICY_MATCHER_BYTES
            || crate::compiler::unreadable_geodata(d)
            || crate::compiler::invalid_regexp(d)
            || d.chars().any(char::is_whitespace)
            || d.parse::<IpAddr>().is_ok()
            || d.contains('/')
    };
    if dns_policy
        .domestic_domains
        .as_ref()
        .is_some_and(|ds| ds.iter().any(|d| bad(d)))
    {
        return Err(PolicyError::InvalidField("dns"));
    }
    if dns_policy.lookups.iter().any(|r| {
        r.domains
            .as_ref()
            .is_some_and(|ds| ds.iter().any(|d| bad(d)))
    }) {
        return Err(PolicyError::InvalidField("dnsLookups"));
    }
    Ok(())
}

fn routing_error_to_policy(err: RoutingError) -> PolicyError {
    match err {
        RoutingError::TooLarge => PolicyError::Code(PolicyErrorCode::PolicyBudgetExceeded),
        RoutingError::InvalidField(field) => PolicyError::InvalidField(field),
        RoutingError::Empty
        | RoutingError::UnsupportedLink
        | RoutingError::InvalidBase64
        | RoutingError::InvalidJson => PolicyError::InvalidField("profile"),
    }
}

pub(crate) fn ensure_limit(
    field: &'static str,
    actual: usize,
    max: usize,
) -> Result<(), PolicyError> {
    (actual <= max)
        .then_some(())
        .ok_or(PolicyError::LimitExceeded { field, actual, max })
}

fn validate_target(
    target: &PolicyTarget,
    mode: ValidationMode,
    catalog: Option<&PolicyCatalogContext>,
) -> Result<(), PolicyError> {
    match catalog {
        Some(catalog) => target.validate_in_catalog(mode, catalog),
        None => target.validate(mode),
    }
}

pub(crate) fn validate_catalog_node_eligibility(node: &CatalogNode) -> Result<(), PolicyError> {
    if node.hidden {
        return Err(PolicyError::ReferenceMissing("hiddenNode"));
    }
    match node.eligibility {
        NodeEligibility::Eligible => Ok(()),
        NodeEligibility::Ineligible => Err(PolicyError::MemberUnavailable("ineligibleNode")),
        NodeEligibility::Chained => Err(PolicyError::Code(PolicyErrorCode::PolicyTargetChained)),
        NodeEligibility::Ambiguous => {
            Err(PolicyError::Code(PolicyErrorCode::PolicyTargetAmbiguous))
        }
        NodeEligibility::GroupCycle => Err(PolicyError::Code(PolicyErrorCode::PolicyGroupCycle)),
        NodeEligibility::IdentityChanged => {
            Err(PolicyError::Code(PolicyErrorCode::PolicyIdentityChanged))
        }
    }
}

fn validate_server_in_catalog(
    server: &ServerRef,
    nodes: Option<&BTreeMap<ServerRef, CatalogNode>>,
) -> Result<(), PolicyError> {
    server.validate()?;
    let Some(nodes) = nodes else {
        return Ok(());
    };
    let node = nodes
        .get(server)
        .ok_or(PolicyError::ReferenceMissing("server"))?;
    validate_catalog_node_eligibility(node)
}

fn validate_group_name(name: &str) -> Result<(), PolicyError> {
    let trimmed = name.trim();
    if name.len() > MAX_POLICY_GROUP_NAME_BYTES * 4
        || name.chars().any(char::is_control)
        || trimmed.is_empty()
        || trimmed.len() > MAX_POLICY_GROUP_NAME_BYTES
    {
        return Err(PolicyError::InvalidField("name"));
    }
    Ok(())
}

pub(crate) fn validate_id(value: &str, field: &'static str) -> Result<(), PolicyError> {
    validate_id_chars(value, field, false)
}

pub(crate) fn validate_effective_rule_id(
    value: &str,
    field: &'static str,
) -> Result<(), PolicyError> {
    if let Some(source_id) = value.strip_prefix("managed:") {
        return validate_managed_source_id(source_id).map_err(|_| PolicyError::InvalidField(field));
    }
    validate_id_chars(value, field, true)
}

/// Matches existing `ManagedSource.id` validation in `routing.rs:743-749` (1..=128 ASCII
/// alphanumeric or `-_.`, rejecting empty values, path separators, whitespace, and controls).
pub(crate) fn validate_managed_source_id(value: &str) -> Result<(), PolicyError> {
    let ok = !value.is_empty()
        && value.len() <= MAX_POLICY_ID_BYTES
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'));
    ok.then_some(())
        .ok_or(PolicyError::InvalidField("sourceId"))
}

fn validate_id_chars(
    value: &str,
    field: &'static str,
    allow_colon: bool,
) -> Result<(), PolicyError> {
    let ok = !value.is_empty()
        && value.len() <= MAX_POLICY_ID_BYTES
        && value != "."
        && !value.contains("..")
        && value.bytes().all(|b| {
            b.is_ascii_alphanumeric()
                || matches!(b, b'-' | b'_' | b'.')
                || (allow_colon && b == b':')
        });
    ok.then_some(()).ok_or(PolicyError::InvalidField(field))
}

pub(crate) fn validate_rule_matchers(
    domains: &[String],
    ips: &[String],
    total_matchers: &mut usize,
) -> Result<(), PolicyError> {
    if domains.is_empty() && ips.is_empty() {
        return Err(PolicyError::InvalidField("matchers"));
    }
    let count = domains
        .len()
        .checked_add(ips.len())
        .and_then(|n| total_matchers.checked_add(n))
        .ok_or(PolicyError::LimitExceeded {
            field: "matchers",
            actual: usize::MAX,
            max: MAX_ROUTING_TARGETS,
        })?;
    ensure_limit("matchers", count, MAX_ROUTING_TARGETS)?;
    *total_matchers = count;
    let mut seen = BTreeSet::new();
    for domain in domains {
        validate_domain_matcher(domain)?;
        if !seen.insert(domain.as_str()) {
            return Err(PolicyError::InvalidField("domains"));
        }
    }
    for ip in ips {
        validate_ip_matcher(ip)?;
        if !seen.insert(ip.as_str()) {
            return Err(PolicyError::InvalidField("ips"));
        }
    }
    Ok(())
}

fn has_unsafe_ext_path(target: &str) -> bool {
    let bare = target.trim_start_matches('!');
    let Some(rest) = ["ext:", "ext-ip:", "ext-domain:", "ext-site:"]
        .iter()
        .find_map(|prefix| bare.strip_prefix(prefix))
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

fn validate_matcher_base(target: &str, field: &'static str) -> Result<(), PolicyError> {
    let bad = target.is_empty()
        || target.len() > MAX_POLICY_MATCHER_BYTES
        || target.chars().any(|c| c.is_whitespace() || c.is_control())
        || crate::compiler::unreadable_geodata(target)
        || has_unsafe_ext_path(target);
    (!bad).then_some(()).ok_or(PolicyError::InvalidField(field))
}

fn validate_domain_matcher(target: &str) -> Result<(), PolicyError> {
    validate_matcher_base(target, "domains")?;
    if let Some(pattern) = target.strip_prefix("regexp:") {
        if pattern.is_empty() || crate::compiler::invalid_regexp(target) {
            return Err(PolicyError::InvalidField("domains"));
        }
        return Ok(());
    }
    if let Some(substring) = target.strip_prefix("dotless:") {
        if substring.contains('.')
            || crate::compiler::invalid_regexp(&format!("regexp:^[^.]*{substring}[^.]*$"))
        {
            return Err(PolicyError::InvalidField("domains"));
        }
        return Ok(());
    }
    if let Some(rest) = target.strip_prefix("domain:") {
        if rest.trim_start_matches('.').is_empty() {
            return Err(PolicyError::InvalidField("domains"));
        }
    } else if let Some(rest) = target
        .strip_prefix("full:")
        .or_else(|| target.strip_prefix("keyword:"))
        && rest.is_empty()
    {
        return Err(PolicyError::InvalidField("domains"));
    }
    let bare = target.trim_start_matches('!');
    let is_ext = bare.starts_with("ext:")
        || bare.starts_with("ext-domain:")
        || bare.starts_with("ext-site:");
    if bare.starts_with("geoip:")
        || bare.starts_with("ext-ip:")
        || target.contains("://")
        || target.contains('\\')
        || (!is_ext && target.contains('/'))
    {
        return Err(PolicyError::InvalidField("domains"));
    }
    Ok(())
}

fn validate_ip_matcher(target: &str) -> Result<(), PolicyError> {
    validate_matcher_base(target, "ips")?;
    crate::compiler::valid_ip_target(target)
        .then_some(())
        .ok_or(PolicyError::InvalidField("ips"))
}

pub(crate) fn some_non_null<'de, D: Deserializer<'de>, T: Deserialize<'de>>(
    deserializer: D,
) -> Result<Option<T>, D::Error> {
    T::deserialize(deserializer).map(Some)
}

const MAX_LABEL_BYTES: usize = 256;

/// The name of a server or a subscription as the policy carries it: a name is the provider's or the user's, so its control
/// characters go and a long one is cut instead of refused. `None` when nothing is left.
pub(crate) fn some_label<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<String>, D::Error> {
    let mut label = String::deserialize(deserializer)?;
    label.retain(|c| !c.is_control());
    let mut end = label.len().min(MAX_LABEL_BYTES);
    while !label.is_char_boundary(end) {
        end -= 1;
    }
    let label = label[..end].trim();
    Ok((!label.is_empty()).then(|| label.to_owned()))
}

/// Forces struct deserialization to accept only a JSON object (rejecting positional arrays).
pub(crate) fn deserialize_object<'de, D: Deserializer<'de>, T: Deserialize<'de>>(
    deserializer: D,
) -> Result<T, D::Error> {
    T::deserialize(MapOnlyDeserializer(deserializer))
}

struct MapOnlyDeserializer<D>(D);

impl<'de, D: Deserializer<'de>> Deserializer<'de> for MapOnlyDeserializer<D> {
    type Error = D::Error;

    fn deserialize_any<V: de::Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
        self.0.deserialize_map(visitor)
    }

    fn deserialize_struct<V: de::Visitor<'de>>(
        self,
        _name: &'static str,
        _fields: &'static [&'static str],
        visitor: V,
    ) -> Result<V::Value, Self::Error> {
        self.0.deserialize_map(visitor)
    }

    serde::forward_to_deserialize_any! {
        bool i8 i16 i32 i64 i128 u8 u16 u32 u64 u128 f32 f64 char str string bytes
        byte_buf option unit unit_struct newtype_struct seq tuple tuple_struct map
        enum identifier ignored_any
    }
}

/// Enforces string-only wire representation for enum fields (rejecting `{"v": null}` and `null`).
pub(crate) fn deserialize_string_enum<'de, D: Deserializer<'de>, T: Deserialize<'de>>(
    deserializer: D,
) -> Result<T, D::Error> {
    let text = String::deserialize(deserializer)?;
    T::deserialize(de::value::StringDeserializer::new(text))
}

/// Enforces string-only wire representation for optional enum fields (rejecting `{"v": null}` and `null`).
pub(crate) fn some_string_enum<'de, D: Deserializer<'de>, T: Deserialize<'de>>(
    deserializer: D,
) -> Result<Option<T>, D::Error> {
    deserialize_string_enum(deserializer).map(Some)
}

/// Deserializes an optional JSON object without duplicate keys, rejecting explicit `null` and non-objects.
pub(crate) fn some_non_null_json_object<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<serde_json::Value>, D::Error> {
    let value = UniqueJsonValue::deserialize(deserializer)?.0;
    if !value.is_object() {
        return Err(de::Error::custom("expected JSON object"));
    }
    Ok(Some(value))
}

/// Deserializes a JSON object without duplicate keys, rejecting `null` and non-objects.
pub(crate) fn non_null_json_object<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<serde_json::Value, D::Error> {
    let value = UniqueJsonValue::deserialize(deserializer)?.0;
    if !value.is_object() {
        return Err(de::Error::custom("expected JSON object"));
    }
    Ok(value)
}

/// Deserializes a JSON object into a `BTreeMap`, rejecting positional arrays and duplicate keys.
pub(crate) fn deserialize_unique_map<'de, D, K, V>(
    deserializer: D,
) -> Result<BTreeMap<K, V>, D::Error>
where
    D: Deserializer<'de>,
    K: Deserialize<'de> + Ord,
    V: Deserialize<'de>,
{
    struct Visitor<K, V>(std::marker::PhantomData<(K, V)>);
    impl<'de, K: Deserialize<'de> + Ord, V: Deserialize<'de>> de::Visitor<'de> for Visitor<K, V> {
        type Value = BTreeMap<K, V>;

        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("a JSON object with unique keys")
        }

        fn visit_map<M: de::MapAccess<'de>>(self, mut map: M) -> Result<Self::Value, M::Error> {
            let mut entries = BTreeMap::new();
            while let Some((key, value)) = map.next_entry()? {
                if entries.insert(key, value).is_some() {
                    return Err(de::Error::custom("duplicate object key"));
                }
            }
            Ok(entries)
        }
    }
    deserializer.deserialize_map(Visitor(std::marker::PhantomData))
}

/// Recursive JSON value deserializer rejecting duplicate object keys and non-finite numbers.
#[derive(Clone, Eq, PartialEq)]
pub(crate) struct UniqueJsonValue(pub(crate) serde_json::Value);

impl<'de> Deserialize<'de> for UniqueJsonValue {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct Visitor;
        impl<'de> de::Visitor<'de> for Visitor {
            type Value = UniqueJsonValue;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("valid JSON without duplicate object keys")
            }

            fn visit_bool<E>(self, v: bool) -> Result<Self::Value, E> {
                Ok(UniqueJsonValue(serde_json::Value::Bool(v)))
            }

            fn visit_i64<E>(self, v: i64) -> Result<Self::Value, E> {
                Ok(UniqueJsonValue(serde_json::Value::Number(v.into())))
            }

            fn visit_u64<E>(self, v: u64) -> Result<Self::Value, E> {
                Ok(UniqueJsonValue(serde_json::Value::Number(v.into())))
            }

            fn visit_f64<E: de::Error>(self, v: f64) -> Result<Self::Value, E> {
                serde_json::Number::from_f64(v)
                    .map(|n| UniqueJsonValue(serde_json::Value::Number(n)))
                    .ok_or_else(|| de::Error::custom("non-finite JSON number"))
            }

            fn visit_str<E>(self, v: &str) -> Result<Self::Value, E> {
                Ok(UniqueJsonValue(serde_json::Value::String(v.to_owned())))
            }

            fn visit_string<E>(self, v: String) -> Result<Self::Value, E> {
                Ok(UniqueJsonValue(serde_json::Value::String(v)))
            }

            fn visit_unit<E>(self) -> Result<Self::Value, E> {
                Ok(UniqueJsonValue(serde_json::Value::Null))
            }

            fn visit_none<E>(self) -> Result<Self::Value, E> {
                Ok(UniqueJsonValue(serde_json::Value::Null))
            }

            fn visit_seq<A: de::SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
                let mut out = Vec::new();
                while let Some(item) = seq.next_element::<UniqueJsonValue>()? {
                    out.push(item.0);
                }
                Ok(UniqueJsonValue(serde_json::Value::Array(out)))
            }

            fn visit_map<M: de::MapAccess<'de>>(self, mut map: M) -> Result<Self::Value, M::Error> {
                let mut out = serde_json::Map::new();
                while let Some((k, v)) = map.next_entry::<String, UniqueJsonValue>()? {
                    if out.insert(k, v.0).is_some() {
                        return Err(de::Error::custom("duplicate object key"));
                    }
                }
                Ok(UniqueJsonValue(serde_json::Value::Object(out)))
            }
        }
        deserializer.deserialize_any(Visitor)
    }
}

/// Validates per-target scoped endpoint DNS host mappings on a [`crate::model::PolicyServerTarget`].
pub(crate) fn validate_policy_server_dns_hosts(
    hosts: &BTreeMap<String, Vec<String>>,
) -> Result<(), PolicyError> {
    ensure_limit("dnsHosts", hosts.len(), crate::routing::MAX_DNS_HOSTS)?;
    let mut seen_folded = BTreeSet::new();
    for (domain, targets) in hosts {
        let Some(exact) = crate::profile::exact_host_key(domain) else {
            return Err(PolicyError::InvalidField("dnsHosts"));
        };
        if exact.is_empty()
            || domain.len() > 253
            || !domain.is_ascii()
            || domain.chars().any(|c| c.is_whitespace() || c.is_control())
            || !seen_folded.insert(exact)
            || targets.is_empty()
            || targets.len() > 4
        {
            return Err(PolicyError::InvalidField("dnsHosts"));
        }
        for target in targets {
            if target.is_empty()
                || target.len() > 253
                || !target.is_ascii()
                || target.chars().any(|c| c.is_whitespace() || c.is_control())
                || target.to_ascii_lowercase().starts_with("env:")
            {
                return Err(PolicyError::InvalidField("dnsHosts"));
            }
            if target.parse::<IpAddr>().is_err() && target.contains(['/', '\\', ':', '@', '?', '#'])
            {
                return Err(PolicyError::InvalidField("dnsHosts"));
            }
        }
    }
    Ok(())
}

/// Validates a v2 effective route model and optional [`crate::model::PolicyRoutingRuntime`]
/// closure (fixed server targets, reachable policy server groups, F6 DNS transport compatibility,
/// and `SystemDomains` overlap safety) before save/validation or compilation (Plan §§2.2, 2.5,
/// 3.2, PRs 08–09, 21).
pub fn validate_policy_routing(
    routes: &RouteModelV2,
    runtime: Option<&crate::model::PolicyRoutingRuntime>,
) -> Result<(), PolicyError> {
    validate_policy_routing_structure(routes, runtime)?;
    crate::compiler::validate_policy_model_dns(routes, runtime)
}

/// Validates structural invariants of a v2 effective route model and optional
/// [`crate::model::PolicyRoutingRuntime`] closure prior to effective DNS resolution
/// (where `customDns` or inherited provider DNS may override `routes`'s own resolvers).
pub(crate) fn validate_policy_routing_structure(
    routes: &RouteModelV2,
    runtime: Option<&crate::model::PolicyRoutingRuntime>,
) -> Result<(), PolicyError> {
    let mut servers_by_slot: BTreeMap<u32, &crate::model::PolicyServerTarget> = BTreeMap::new();
    let mut groups_by_slot: BTreeMap<u32, &crate::model::PolicyGroupRuntime> = BTreeMap::new();
    let mut limits = None;
    if let Some(rt) = runtime {
        if rt.version != ROUTING_POLICY_VERSION {
            return Err(PolicyError::UnsupportedVersion {
                field: "policyRouting.version",
                version: rt.version,
            });
        }
        routes.validate_for_device_class(rt.budget_class, true)?;
        ensure_limit(
            "servers",
            rt.servers.len(),
            crate::policy_budget::COMMON_MAX_OUTBOUNDS,
        )?;
        for target in &rt.servers {
            if servers_by_slot.insert(target.slot, target).is_some() {
                return Err(PolicyError::InvalidField("servers"));
            }
            if !target.server.is_object() {
                return Err(PolicyError::InvalidField("server"));
            }
        }
        ensure_limit("groups", rt.groups.len(), MAX_POLICY_GROUPS)?;
        for group in &rt.groups {
            if groups_by_slot.insert(group.slot, group).is_some() {
                return Err(PolicyError::InvalidField("groups.slot"));
            }
            ensure_limit(
                "groupMembers",
                group.members.len(),
                MAX_POLICY_GROUP_MEMBERS,
            )?;
            let mut seen_members = BTreeSet::new();
            for &member_server_slot in &group.members {
                if !servers_by_slot.contains_key(&member_server_slot) {
                    return Err(PolicyError::ReferenceMissing("server"));
                }
                if !seen_members.insert(member_server_slot) {
                    return Err(PolicyError::InvalidField("groups.members"));
                }
            }
            match group.strategy {
                PolicyGroupStrategy::Select => {
                    if let Some(selected_idx) = group.selected
                        && (selected_idx as usize) >= group.members.len()
                    {
                        return Err(PolicyError::InvalidField("groups.selected"));
                    }
                }
                PolicyGroupStrategy::Fallback | PolicyGroupStrategy::UrlTest => {
                    if group.selected.is_some() {
                        return Err(PolicyError::InvalidField("groups.selected"));
                    }
                }
            }
        }
        limits = Some(crate::policy_budget::PolicyBudgetLimits::for_device_class(
            rt.budget_class,
            true,
        ));
    } else {
        routes.validate()?;
    }

    let mut reachable_groups = BTreeSet::new();
    let mut reachable_servers = BTreeSet::new();
    for rule in &routes.rules {
        match rule.target {
            EffectiveTarget::Server { slot } => {
                if !servers_by_slot.contains_key(&slot) {
                    return Err(PolicyError::ReferenceMissing("server"));
                }
                reachable_servers.insert(slot);
            }
            EffectiveTarget::Group { slot } => {
                let Some(group) = groups_by_slot.get(&slot) else {
                    return Err(PolicyError::ReferenceMissing("group"));
                };
                reachable_groups.insert(slot);
                reachable_servers.extend(group.members.iter().copied());
            }
            EffectiveTarget::Block
            | EffectiveTarget::Direct
            | EffectiveTarget::Proxy
            | EffectiveTarget::Unavailable { .. } => {}
        }
    }

    for slot in &reachable_servers {
        validate_policy_server_dns_hosts(&servers_by_slot[slot].dns_hosts)?;
    }

    // Enforce contiguous 0..k manifest group slots for the reachable closure (Plan §3.2, Go
    // validatePolicyManifestStructure) so host slot maps and PolicyManifest.groups stay aligned.
    for (idx, &slot) in reachable_groups.iter().enumerate() {
        if slot as usize != idx {
            return Err(PolicyError::InvalidField("groups.slot"));
        }
    }

    if let Some(limits) = limits {
        let max_groups = usize::try_from(limits.reachable_policy_groups).unwrap_or(usize::MAX);
        ensure_limit("reachablePolicyGroups", reachable_groups.len(), max_groups)?;
        let max_members = usize::try_from(limits.members_per_reachable_group).unwrap_or(usize::MAX);
        for slot in &reachable_groups {
            let group = groups_by_slot[slot];
            ensure_limit("membersPerReachableGroup", group.members.len(), max_members)?;
        }
    }
    Ok(())
}

/// Backward-compatible alias for [`validate_policy_routing`].
pub fn validate_fixed_policy_routing(
    routes: &RouteModelV2,
    runtime: Option<&crate::model::PolicyRoutingRuntime>,
) -> Result<(), PolicyError> {
    validate_policy_routing(routes, runtime)
}
