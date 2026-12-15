//! Closed typed contracts for local routing policies, shared server groups,
//! repair states, catalog validation caps, and stable policy error codes
//! (PER_RULE_ROUTING_PLAN §2.1, §2.4, §3.1, §3.2, §3.8, §8).

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use serde::{Deserialize, Deserializer, Serialize, de};
use thiserror::Error;

use crate::model::RouteAction;
use crate::routing::{MAX_ROUTING_TARGETS, ManagedDestination, ManagedSource, RouteOrder};

pub const POLICY_CATALOG_VERSION: u32 = 2;
pub const ROUTING_POLICY_VERSION: u32 = 1;
pub const MAX_POLICY_GROUPS: usize = 128;
pub const MAX_POLICY_GROUP_MEMBERS: usize = 64;
pub const MAX_POLICY_TOTAL_MEMBERSHIPS: usize = 1_024;
pub const MAX_POLICY_GROUP_NAME_BYTES: usize = 128;
pub const MAX_POLICY_RULES: usize = 128;
pub const MAX_POLICY_ID_BYTES: usize = 128;
pub const MAX_POLICY_MATCHER_BYTES: usize = 512;

/// Stable machine-readable error codes defined in Plan §3.8.
#[derive(Clone, Copy, Debug, Deserialize, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize)]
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
            Self::InvalidField(_) | Self::UnsupportedVersion { .. } => {
                PolicyErrorCode::PolicyInvalid
            }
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
#[derive(Clone, Deserialize, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ServerRef {
    pub subscription_id: String,
    pub node_id: String,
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
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum PolicyGroupStrategy {
    Select,
    Fallback,
    UrlTest,
}

/// Repair reason when a fixed target or manual group choice is unavailable (Plan §3.1, §8).
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum UnavailableReason {
    Missing,
    IdentityChanged,
    UnsupportedChain,
    Excluded,
}

/// One ordered server-only member inside a local [`PolicyGroup`] (Owner Decision #2).
#[derive(Clone, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PolicyGroupMember {
    pub id: String,
    pub server: ServerRef,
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
#[derive(Clone, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PolicyGroup {
    pub id: String,
    pub name: String,
    pub strategy: PolicyGroupStrategy,
    pub members: Vec<PolicyGroupMember>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub selected_member_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub blocked_reason: Option<UnavailableReason>,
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
            .try_for_each(|m| validate_server_in_catalog(&m.server, &catalog.nodes))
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
        let r = RawPolicyTarget::deserialize(deserializer)?;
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
            Self::Server { server } => validate_server_in_catalog(server, &catalog.nodes),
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
        domains: Vec<String>,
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
    #[serde(default, deserialize_with = "some_non_null")]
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
        let r = RawPolicyRule::deserialize(deserializer)?;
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
}

/// Profile-local versioned routing policy stored beside the portable Happ profile (Plan §3.1).
#[derive(Clone, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RoutingPolicy {
    pub version: u32,
    pub rules: Vec<PolicyRule>,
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
    pub fn validate(&self, mode: ValidationMode) -> Result<(), PolicyError> {
        self.validate_with(mode, None, None)
    }

    pub fn validate_in_catalog(
        &self,
        mode: ValidationMode,
        catalog: &PolicyCatalogContext,
        managed_sources: Option<&ManagedSourcesContext>,
    ) -> Result<(), PolicyError> {
        self.validate_with(mode, Some(catalog), managed_sources)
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
                    validate_id(source_id, "sourceId")?;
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
        use RouteAction::{Block, Direct, Proxy};
        match order.as_slice() {
            [Block, Direct, Proxy] => Some(RouteOrder::BlockDirectProxy),
            [Block, Proxy, Direct] => Some(RouteOrder::BlockProxyDirect),
            [Direct, Block, Proxy] => Some(RouteOrder::DirectBlockProxy),
            [Direct, Proxy, Block] => Some(RouteOrder::DirectProxyBlock),
            [Proxy, Block, Direct] => Some(RouteOrder::ProxyBlockDirect),
            [Proxy, Direct, Block] => Some(RouteOrder::ProxyDirectBlock),
            _ => None,
        }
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
#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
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

/// Catalog metadata for one server node without carrying credentials or raw configs.
#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CatalogNode {
    #[serde(default)]
    pub hidden: bool,
    #[serde(default)]
    pub eligibility: NodeEligibility,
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
    pub fn from_sources(sources: &[ManagedSource]) -> Self {
        let mut ctx = Self::default();
        for source in sources {
            if source.destination == ManagedDestination::Dns {
                ctx.dns_ids.insert(source.id.clone());
            } else {
                ctx.routing_ids.insert(source.id.clone());
            }
        }
        ctx
    }
}

/// Validated catalog snapshot of visible/eligible nodes and shared policy groups.
#[derive(Clone, Default)]
pub struct PolicyCatalogContext {
    pub nodes: BTreeMap<ServerRef, CatalogNode>,
    pub groups: BTreeMap<String, PolicyGroup>,
}

impl fmt::Debug for PolicyCatalogContext {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "PolicyCatalogContext(nodes={}, groups={})",
            self.nodes.len(),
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
        let nodes: BTreeMap<ServerRef, CatalogNode> = nodes.into_iter().collect();
        validate_policy_groups(&groups, mode, Some(&nodes))?;
        let groups = groups.into_iter().map(|g| (g.id.clone(), g)).collect();
        Ok(Self { nodes, groups })
    }

    pub fn validate_policy(
        &self,
        policy: &RoutingPolicy,
        mode: ValidationMode,
        managed_sources: Option<&ManagedSourcesContext>,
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
        total_memberships = total_memberships.saturating_add(group.members.len());
        ensure_limit(
            "totalMemberships",
            total_memberships,
            MAX_POLICY_TOTAL_MEMBERSHIPS,
        )?;
        if let Some(nodes) = nodes {
            for member in &group.members {
                validate_server_in_catalog(&member.server, nodes)?;
            }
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

fn validate_server_in_catalog(
    server: &ServerRef,
    nodes: &BTreeMap<ServerRef, CatalogNode>,
) -> Result<(), PolicyError> {
    server.validate()?;
    let node = nodes
        .get(server)
        .ok_or(PolicyError::ReferenceMissing("server"))?;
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
    validate_id_chars(value, field, true)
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
        .ok_or(PolicyError::InvalidField("matchers"))?;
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
    if crate::compiler::invalid_regexp(target) {
        return Err(PolicyError::InvalidField("domains"));
    }
    if !target.starts_with("regexp:") {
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
