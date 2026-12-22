//! Cross-source dependency impact analysis, binding reconciliation, and revision-bound
//! identity-change confirmation for local routing policies and shared server groups
//! (PER_RULE_ROUTING_PLAN §§2.4, 3.1, 3.5, 3.8, 4.2 PR 04, 8).

use std::collections::hash_map::RandomState;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::hash::{BuildHasher, Hasher};
use std::net::IpAddr;

use serde::{Deserialize, Deserializer, Serialize, de};
use serde_json::{Map, Value, json};

use crate::catalog::is_valid_identity_digest;
use crate::policy::{
    CatalogNode, MAX_POLICY_GROUPS, ManagedSourcesContext, NodeEligibility, PolicyCatalogContext,
    PolicyError, PolicyErrorCode, PolicyGroup, PolicyGroupMember, PolicyGroupStrategy, PolicyRule,
    PolicyTarget, ROUTING_POLICY_VERSION, RoutingPolicy, ServerRef, UnavailableReason,
    UniqueJsonValue, ValidationMode, deserialize_object, deserialize_unique_map, ensure_limit,
    non_null_json_object, some_label, some_non_null, some_non_null_json_object,
    validate_catalog_node_eligibility, validate_id, validate_managed_source_id,
    validate_policy_groups,
};
use crate::policy_edit::{self, PolicyEdit};
use crate::policy_manifest::has_duplicate_folded_keys;
use crate::profile::{POLICY_GROUP_IMPORT_V1, validate_elarni_groups};
use crate::routing::{MAX_MANAGED_SOURCES, ManagedDestination, RouteOrder};
use crate::subscription::MergeMatchQuality;

const MAX_IMPACT_PROFILES: usize = 512;
const MAX_PER_APP_TARGETS: usize = 4_096;
const MAX_SOURCE_ASSIGNMENTS: usize = 1_024;
const MAX_RECONCILE_NODES: usize = 16_384;
const MAX_TRACKED_BINDINGS: usize = 16_384;
const MAX_CONFIRMATIONS: usize = 1_024;
const MAX_APP_ID_BYTES: usize = 512;
const ZERO_DIGEST: &str = "0000000000000000000000000000000000000000000000000000000000000000";

macro_rules! string_enum {
    ($(#[$meta:meta])* pub enum $name:ident { $($variant:ident => $wire:literal),+ $(,)? }) => {
        $(#[$meta])*
        #[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
        #[serde(rename_all = "camelCase")]
        pub enum $name { $($variant),+ }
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

fn is_false(value: &bool) -> bool {
    !*value
}

fn validate_policy_version(version: u32) -> Result<(), PolicyError> {
    if version != ROUTING_POLICY_VERSION {
        return Err(PolicyError::UnsupportedVersion {
            field: "policyVersion",
            version,
        });
    }
    Ok(())
}

fn validate_digest(digest: &str, field: &'static str) -> Result<(), PolicyError> {
    is_valid_identity_digest(digest)
        .then_some(())
        .ok_or(PolicyError::InvalidField(field))
}

fn validate_app_id(app_id: &str) -> Result<(), PolicyError> {
    let ok = !app_id.trim().is_empty()
        && app_id.len() <= MAX_APP_ID_BYTES
        && !app_id.chars().any(char::is_control);
    ok.then_some(()).ok_or(PolicyError::InvalidField("appId"))
}

// ---------------------------------------------------------------------------
// Cross-source dependency impact analysis (routingPolicyImpact)
// ---------------------------------------------------------------------------

closed_struct! {
    /// A routing or DNS list of a profile.
    pub struct ManagedSourceRef (RawManagedSourceRef) {
        pub id: String,
        pub destination: ManagedDestination,
    }
}

closed_struct! {
    /// One profile in a [`CatalogGraphSnapshot`], including disabled profiles and provider originals.
    pub struct CatalogProfileSnapshot (RawCatalogProfileSnapshot) {
        pub id: String,
        pub enabled: bool,
        #[serde(default, skip_serializing_if = "is_false")]
        pub is_provider_original: bool,
        #[serde(default, skip_serializing_if = "Option::is_none", deserialize_with = "some_non_null")]
        pub subscription_id: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none", deserialize_with = "some_non_null")]
        pub policy: Option<RoutingPolicy>,
        /// The lists and the order of the stored profile, when `policy` has to agree with them.
        #[serde(default, skip_serializing_if = "Option::is_none", deserialize_with = "some_non_null")]
        pub managed_sources: Option<Vec<ManagedSourceRef>>,
        #[serde(default, skip_serializing_if = "Option::is_none", deserialize_with = "some_non_null")]
        pub route_order: Option<RouteOrder>,
    }
}
redacted_debug!(
    CatalogProfileSnapshot,
    "CatalogProfileSnapshot([REDACTED], enabled={}, original={}, has_policy={})",
    |s| s.enabled,
    s.is_provider_original,
    s.policy.is_some()
);

closed_struct! {
    pub struct PerAppTargetRef (RawPerAppTargetRef) {
        pub app_id: String,
        pub server: ServerRef,
    }
}
redacted_debug!(PerAppTargetRef, "PerAppTargetRef([REDACTED])");

closed_struct! {
    pub struct SourceAssignmentRef (RawSourceAssignmentRef) {
        pub subscription_id: String,
        pub profile_id: String,
    }
}
redacted_debug!(SourceAssignmentRef, "SourceAssignmentRef([REDACTED])");

closed_struct! {
    /// Secret-free catalog graph snapshot evaluated by [`routing_policy_impact`].
    pub struct CatalogGraphSnapshot (RawCatalogGraphSnapshot) {
        pub revision: u64,
        #[serde(default)]
        pub policy_groups: Vec<PolicyGroup>,
        #[serde(default)]
        pub profiles: Vec<CatalogProfileSnapshot>,
        #[serde(default)]
        pub per_app_targets: Vec<PerAppTargetRef>,
        #[serde(default)]
        pub source_assignments: Vec<SourceAssignmentRef>,
        /// Only checked: an app that loads its catalog has them checked with the rest.
        #[serde(default)]
        pub policy_bindings: Vec<TrackedBinding>,
    }
}
redacted_debug!(
    CatalogGraphSnapshot,
    "CatalogGraphSnapshot(rev={}, groups={}, profiles={}, per_app={}, assignments={})",
    |s| s.revision,
    s.policy_groups.len(),
    s.profiles.len(),
    s.per_app_targets.len(),
    s.source_assignments.len()
);

/// One proposed catalog mutation previewed by [`routing_policy_impact`].
#[derive(Clone, Eq, PartialEq, Serialize)]
#[serde(
    tag = "kind",
    rename_all = "camelCase",
    rename_all_fields = "camelCase"
)]
pub enum CatalogMutation {
    DeleteServer { server: ServerRef },
    HideServer { server: ServerRef },
    RemoveSubscription { subscription_id: String },
    DeleteGroup { group_id: String },
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RawCatalogMutation {
    kind: String,
    #[serde(default, deserialize_with = "some_non_null")]
    server: Option<ServerRef>,
    #[serde(default, deserialize_with = "some_non_null")]
    subscription_id: Option<String>,
    #[serde(default, deserialize_with = "some_non_null")]
    group_id: Option<String>,
}

impl<'de> Deserialize<'de> for CatalogMutation {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let r: RawCatalogMutation = deserialize_object(deserializer)?;
        let (no_sub, no_grp) = (r.subscription_id.is_none(), r.group_id.is_none());
        match r.kind.as_str() {
            "deleteServer" if no_sub && no_grp => Ok(Self::DeleteServer {
                server: r.server.ok_or_else(|| de::Error::missing_field("server"))?,
            }),
            "hideServer" if no_sub && no_grp => Ok(Self::HideServer {
                server: r.server.ok_or_else(|| de::Error::missing_field("server"))?,
            }),
            "removeSubscription" if r.server.is_none() && no_grp => Ok(Self::RemoveSubscription {
                subscription_id: r
                    .subscription_id
                    .ok_or_else(|| de::Error::missing_field("subscriptionId"))?,
            }),
            "deleteGroup" if r.server.is_none() && no_sub => Ok(Self::DeleteGroup {
                group_id: r
                    .group_id
                    .ok_or_else(|| de::Error::missing_field("groupId"))?,
            }),
            "deleteServer" | "hideServer" | "removeSubscription" | "deleteGroup" => {
                Err(de::Error::custom("unexpected field for catalog mutation"))
            }
            other => Err(de::Error::unknown_variant(
                other,
                &[
                    "deleteServer",
                    "hideServer",
                    "removeSubscription",
                    "deleteGroup",
                ],
            )),
        }
    }
}

impl fmt::Debug for CatalogMutation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::DeleteServer { .. } => "CatalogMutation::DeleteServer([REDACTED])",
            Self::HideServer { .. } => "CatalogMutation::HideServer([REDACTED])",
            Self::RemoveSubscription { .. } => "CatalogMutation::RemoveSubscription([REDACTED])",
            Self::DeleteGroup { .. } => "CatalogMutation::DeleteGroup([REDACTED])",
        })
    }
}

closed_struct! {
    /// Request payload for `routingPolicyImpact` (Plan §3.5).
    pub struct PolicyImpactRequest (RawPolicyImpactRequest) {
        pub policy_version: u32,
        pub catalog: CatalogGraphSnapshot,
        /// Applied together: the report describes the catalog after all of them.
        pub mutations: Vec<CatalogMutation>,
    }
}
redacted_debug!(
    PolicyImpactRequest,
    "PolicyImpactRequest(v{}, {:?}, {:?})",
    |s| s.policy_version,
    s.catalog,
    s.mutations
);

string_enum! { pub enum GroupImpactConsequence { ContinuesWithRemainingMembers => "continuesWithRemainingMembers", SelectedMemberLostBlocked => "selectedMemberLostBlocked", BecomesEmptyBlocked => "becomesEmptyBlocked" } }
string_enum! { pub enum ImpactRuleKind { Custom => "custom", Managed => "managed" } }
string_enum! { pub enum RuleReferenceImpactKind { DirectServer => "directServer", DirectGroup => "directGroup", ViaGroup => "viaGroup" } }
string_enum! { pub enum RuleImpactConsequence { RequiresReplacementOrBlock => "requiresReplacementOrBlock", GroupBecomesBlocked => "groupBecomesBlocked", GroupMembershipChanged => "groupMembershipChanged" } }
string_enum! { pub enum PerAppImpactConsequence { FollowRoutingRules => "followRoutingRules" } }
string_enum! { pub enum AssignmentImpactReason { SubscriptionRemoved => "subscriptionRemoved", AssignedProfileAffected => "assignedProfileAffected" } }

#[derive(Clone, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AffectedGroup {
    pub group_id: String,
    pub strategy: PolicyGroupStrategy,
    pub affected_member_ids: Vec<String>,
    pub selected_member_affected: bool,
    pub remaining_member_count: usize,
    pub would_empty_group: bool,
    pub would_block_group: bool,
    pub consequence: GroupImpactConsequence,
}
redacted_debug!(
    AffectedGroup,
    "AffectedGroup([REDACTED], {:?}, affected={}, remaining={}, blocked={})",
    |s| s.strategy,
    s.affected_member_ids.len(),
    s.remaining_member_count,
    s.would_block_group
);

#[derive(Clone, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AffectedRule {
    pub rule_kind: ImpactRuleKind,
    pub position: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rule_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source_id: Option<String>,
    pub reference_kind: RuleReferenceImpactKind,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub server: Option<ServerRef>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub group_id: Option<String>,
    pub requires_decision: bool,
    pub consequence: RuleImpactConsequence,
}
redacted_debug!(
    AffectedRule,
    "AffectedRule({:?}, pos={}, {:?}, decision={})",
    |s| s.rule_kind,
    s.position,
    s.reference_kind,
    s.requires_decision
);

#[derive(Clone, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AffectedProfile {
    pub profile_id: String,
    pub enabled: bool,
    pub is_provider_original: bool,
    pub owned_by_removed_subscription: bool,
    pub affected_rules: Vec<AffectedRule>,
}
redacted_debug!(
    AffectedProfile,
    "AffectedProfile([REDACTED], enabled={}, original={}, owned_removed={}, rules={})",
    |s| s.enabled,
    s.is_provider_original,
    s.owned_by_removed_subscription,
    s.affected_rules.len()
);

#[derive(Clone, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AffectedPerAppTarget {
    pub app_id: String,
    pub server: ServerRef,
    pub consequence: PerAppImpactConsequence,
}
redacted_debug!(
    AffectedPerAppTarget,
    "AffectedPerAppTarget([REDACTED], {:?})",
    |s| s.consequence
);

#[derive(Clone, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AffectedAssignment {
    pub subscription_id: String,
    pub profile_id: String,
    pub reason: AssignmentImpactReason,
}
redacted_debug!(
    AffectedAssignment,
    "AffectedAssignment([REDACTED], {:?})",
    |s| s.reason
);

/// Response payload of [`routing_policy_impact`] (Plan §2.4, §3.5).
#[derive(Clone, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PolicyImpactReport {
    pub policy_version: u32,
    pub revision: u64,
    pub has_impact: bool,
    pub requires_resolution: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub blocking_error: Option<PolicyErrorCode>,
    pub affected_profiles: Vec<AffectedProfile>,
    pub affected_groups: Vec<AffectedGroup>,
    pub affected_per_app: Vec<AffectedPerAppTarget>,
    pub affected_assignments: Vec<AffectedAssignment>,
}
redacted_debug!(
    PolicyImpactReport,
    "PolicyImpactReport(v{}, rev={}, impact={}, resolution={}, err={:?}, profiles={}, groups={}, per_app={}, assignments={})",
    |s| s.policy_version,
    s.revision,
    s.has_impact,
    s.requires_resolution,
    s.blocking_error,
    s.affected_profiles.len(),
    s.affected_groups.len(),
    s.affected_per_app.len(),
    s.affected_assignments.len()
);

/// Computes the cross-source dependency impact of deleting/hiding servers, removing
/// subscriptions, and deleting shared policy groups together (Plan §2.4, §3.5).
pub fn routing_policy_impact(
    request: &PolicyImpactRequest,
) -> Result<PolicyImpactReport, PolicyError> {
    validate_policy_version(request.policy_version)?;
    validate_impact_snapshot(&request.catalog)?;
    let (mut servers, mut subscriptions, mut deleted_groups) =
        (BTreeSet::new(), BTreeSet::new(), BTreeSet::new());
    for mutation in &request.mutations {
        match mutation {
            CatalogMutation::DeleteServer { server } | CatalogMutation::HideServer { server } => {
                server.validate()?;
                servers.insert(server);
            }
            CatalogMutation::RemoveSubscription { subscription_id } => {
                validate_id(subscription_id, "subscriptionId")?;
                subscriptions.insert(subscription_id.as_str());
            }
            CatalogMutation::DeleteGroup { group_id } => {
                validate_id(group_id, "groupId")?;
                if !request
                    .catalog
                    .policy_groups
                    .iter()
                    .any(|g| g.id == *group_id)
                {
                    return Err(PolicyError::ReferenceMissing("groupId"));
                }
                deleted_groups.insert(group_id.as_str());
            }
        }
    }
    let server_matches = |server: &ServerRef| {
        servers.contains(server) || subscriptions.contains(server.subscription_id.as_str())
    };

    let (mut affected_groups, mut group_blocks) = (Vec::new(), BTreeMap::new());
    for group in &request.catalog.policy_groups {
        if deleted_groups.contains(group.id.as_str()) {
            continue;
        }
        let member_ids: Vec<String> = group
            .members
            .iter()
            .filter(|m| server_matches(&m.server))
            .map(|m| m.id.clone())
            .collect();
        if member_ids.is_empty() {
            continue;
        }
        let selected_member_affected = group
            .selected_member_id
            .as_deref()
            .is_some_and(|sel| member_ids.iter().any(|id| id == sel));
        let remaining_member_count = group.members.len() - member_ids.len();
        let would_empty_group = remaining_member_count == 0;
        let would_block_group = would_empty_group
            || (group.strategy == PolicyGroupStrategy::Select && selected_member_affected);
        let consequence = if would_empty_group {
            GroupImpactConsequence::BecomesEmptyBlocked
        } else if group.strategy == PolicyGroupStrategy::Select && selected_member_affected {
            GroupImpactConsequence::SelectedMemberLostBlocked
        } else {
            GroupImpactConsequence::ContinuesWithRemainingMembers
        };
        group_blocks.insert(group.id.as_str(), would_block_group);
        affected_groups.push(AffectedGroup {
            group_id: group.id.clone(),
            strategy: group.strategy,
            affected_member_ids: member_ids,
            selected_member_affected,
            remaining_member_count,
            would_empty_group,
            would_block_group,
            consequence,
        });
    }

    let (mut affected_profiles, mut affected_profile_ids) = (Vec::new(), BTreeSet::new());
    let mut direct_group_in_use = false;
    let mut requires_resolution = affected_groups.iter().any(|g| g.would_block_group);

    for profile in &request.catalog.profiles {
        let owned_by_removed_subscription = profile
            .subscription_id
            .as_deref()
            .is_some_and(|sub| subscriptions.contains(sub));
        let mut affected_rules = Vec::new();
        for (position, rule) in profile
            .policy
            .iter()
            .flat_map(|p| p.rules.iter().enumerate())
        {
            let (rule_kind, rule_id, source_id, target) = match rule {
                PolicyRule::Builtin { .. } => continue,
                PolicyRule::Custom { id, target, .. } => {
                    (ImpactRuleKind::Custom, Some(id.clone()), None, target)
                }
                PolicyRule::Managed { source_id, target } => (
                    ImpactRuleKind::Managed,
                    None,
                    Some(source_id.clone()),
                    target,
                ),
            };
            let hit = match target {
                PolicyTarget::Server { server } if server_matches(server) => {
                    requires_resolution = true;
                    Some((
                        RuleReferenceImpactKind::DirectServer,
                        Some(server.clone()),
                        None,
                        true,
                        RuleImpactConsequence::RequiresReplacementOrBlock,
                    ))
                }
                PolicyTarget::Group { group_id } if deleted_groups.contains(group_id.as_str()) => {
                    direct_group_in_use = true;
                    requires_resolution = true;
                    Some((
                        RuleReferenceImpactKind::DirectGroup,
                        None,
                        Some(group_id.clone()),
                        true,
                        RuleImpactConsequence::RequiresReplacementOrBlock,
                    ))
                }
                PolicyTarget::Group { group_id } => {
                    group_blocks.get(group_id.as_str()).map(|&blocks| {
                        (
                            RuleReferenceImpactKind::ViaGroup,
                            None,
                            Some(group_id.clone()),
                            blocks,
                            if blocks {
                                RuleImpactConsequence::GroupBecomesBlocked
                            } else {
                                RuleImpactConsequence::GroupMembershipChanged
                            },
                        )
                    })
                }
                _ => None,
            };
            if let Some((reference_kind, server, group_id, requires_decision, consequence)) = hit {
                affected_rules.push(AffectedRule {
                    rule_kind,
                    position,
                    rule_id,
                    source_id,
                    reference_kind,
                    server,
                    group_id,
                    requires_decision,
                    consequence,
                });
            }
        }
        if !affected_rules.is_empty() || owned_by_removed_subscription {
            affected_profile_ids.insert(profile.id.as_str());
            affected_profiles.push(AffectedProfile {
                profile_id: profile.id.clone(),
                enabled: profile.enabled,
                is_provider_original: profile.is_provider_original,
                owned_by_removed_subscription,
                affected_rules,
            });
        }
    }

    let affected_per_app: Vec<_> = request
        .catalog
        .per_app_targets
        .iter()
        .filter(|app| server_matches(&app.server))
        .map(|app| AffectedPerAppTarget {
            app_id: app.app_id.clone(),
            server: app.server.clone(),
            consequence: PerAppImpactConsequence::FollowRoutingRules,
        })
        .collect();

    let affected_assignments: Vec<_> = request
        .catalog
        .source_assignments
        .iter()
        .filter_map(|a| {
            let reason = if subscriptions.contains(a.subscription_id.as_str()) {
                AssignmentImpactReason::SubscriptionRemoved
            } else if affected_profile_ids.contains(a.profile_id.as_str()) {
                AssignmentImpactReason::AssignedProfileAffected
            } else {
                return None;
            };
            Some(AffectedAssignment {
                subscription_id: a.subscription_id.clone(),
                profile_id: a.profile_id.clone(),
                reason,
            })
        })
        .collect();

    let has_impact = !affected_profiles.is_empty()
        || !affected_groups.is_empty()
        || !affected_per_app.is_empty()
        || !affected_assignments.is_empty();
    Ok(PolicyImpactReport {
        policy_version: ROUTING_POLICY_VERSION,
        revision: request.catalog.revision,
        has_impact,
        requires_resolution,
        blocking_error: direct_group_in_use.then_some(PolicyErrorCode::PolicyGroupInUse),
        affected_profiles,
        affected_groups,
        affected_per_app,
        affected_assignments,
    })
}

fn validate_impact_snapshot(catalog: &CatalogGraphSnapshot) -> Result<(), PolicyError> {
    let mode = ValidationMode::TrustedRepair;
    let groups = PolicyCatalogContext::new(None, catalog.policy_groups.clone(), mode)?;
    ensure_limit("profiles", catalog.profiles.len(), MAX_IMPACT_PROFILES)?;
    ensure_limit(
        "perAppTargets",
        catalog.per_app_targets.len(),
        MAX_PER_APP_TARGETS,
    )?;
    ensure_limit(
        "sourceAssignments",
        catalog.source_assignments.len(),
        MAX_SOURCE_ASSIGNMENTS,
    )?;

    let (mut seen_profiles, mut seen_apps, mut seen_subs) =
        (BTreeSet::new(), BTreeSet::new(), BTreeSet::new());
    for profile in &catalog.profiles {
        validate_id(&profile.id, "profileId")?;
        if !seen_profiles.insert((profile.id.as_str(), profile.is_provider_original)) {
            return Err(PolicyError::InvalidField("profileId"));
        }
        if let Some(sub) = &profile.subscription_id {
            validate_id(sub, "subscriptionId")?;
        }
        if let Some(policy) = &profile.policy {
            let sources = profile
                .managed_sources
                .as_ref()
                .map(|sources| {
                    ensure_limit("managedSources", sources.len(), MAX_MANAGED_SOURCES)?;
                    let sources = sources.iter().map(|s| (s.id.as_str(), s.destination));
                    ManagedSourcesContext::from_destinations(sources)
                })
                .transpose()?;
            policy.validate_with(mode, Some(&groups), sources.as_ref())?;
            if profile.route_order.is_some() && profile.route_order != policy.route_order() {
                return Err(PolicyError::InvalidField("routeOrder"));
            }
        }
    }
    ensure_limit(
        "policyBindings",
        catalog.policy_bindings.len(),
        MAX_TRACKED_BINDINGS,
    )?;
    let mut seen_bindings = BTreeSet::new();
    for binding in &catalog.policy_bindings {
        binding.validate()?;
        if !seen_bindings.insert(&binding.locator) {
            return Err(PolicyError::InvalidField("policyBindings"));
        }
    }
    for app in &catalog.per_app_targets {
        validate_app_id(&app.app_id)?;
        app.server.validate()?;
        if !seen_apps.insert(app.app_id.as_str()) {
            return Err(PolicyError::InvalidField("appId"));
        }
    }
    for a in &catalog.source_assignments {
        validate_id(&a.subscription_id, "subscriptionId")?;
        validate_id(&a.profile_id, "profileId")?;
        if !seen_subs.insert(a.subscription_id.as_str()) {
            return Err(PolicyError::InvalidField("sourceAssignments"));
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Binding reconciliation & revision-bound confirmation (reconcileRoutingPolicy)
// ---------------------------------------------------------------------------

/// Stable locator for one fixed/managed rule binding or shared group member binding.
#[derive(Clone, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(
    tag = "kind",
    rename_all = "camelCase",
    rename_all_fields = "camelCase"
)]
pub enum BindingLocator {
    CustomRule {
        profile_id: String,
        rule_id: String,
    },
    ManagedRule {
        profile_id: String,
        source_id: String,
    },
    GroupMember {
        group_id: String,
        member_id: String,
    },
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RawBindingLocator {
    kind: String,
    #[serde(default, deserialize_with = "some_non_null")]
    profile_id: Option<String>,
    #[serde(default, deserialize_with = "some_non_null")]
    rule_id: Option<String>,
    #[serde(default, deserialize_with = "some_non_null")]
    source_id: Option<String>,
    #[serde(default, deserialize_with = "some_non_null")]
    group_id: Option<String>,
    #[serde(default, deserialize_with = "some_non_null")]
    member_id: Option<String>,
}

impl<'de> Deserialize<'de> for BindingLocator {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let r: RawBindingLocator = deserialize_object(deserializer)?;
        let no_grp = r.group_id.is_none() && r.member_id.is_none();
        match r.kind.as_str() {
            "customRule" if r.source_id.is_none() && no_grp => Ok(Self::CustomRule {
                profile_id: r
                    .profile_id
                    .ok_or_else(|| de::Error::missing_field("profileId"))?,
                rule_id: r
                    .rule_id
                    .ok_or_else(|| de::Error::missing_field("ruleId"))?,
            }),
            "managedRule" if r.rule_id.is_none() && no_grp => Ok(Self::ManagedRule {
                profile_id: r
                    .profile_id
                    .ok_or_else(|| de::Error::missing_field("profileId"))?,
                source_id: r
                    .source_id
                    .ok_or_else(|| de::Error::missing_field("sourceId"))?,
            }),
            "groupMember"
                if r.profile_id.is_none() && r.rule_id.is_none() && r.source_id.is_none() =>
            {
                Ok(Self::GroupMember {
                    group_id: r
                        .group_id
                        .ok_or_else(|| de::Error::missing_field("groupId"))?,
                    member_id: r
                        .member_id
                        .ok_or_else(|| de::Error::missing_field("memberId"))?,
                })
            }
            "customRule" | "managedRule" | "groupMember" => {
                Err(de::Error::custom("unexpected field for binding locator"))
            }
            other => Err(de::Error::unknown_variant(
                other,
                &["customRule", "managedRule", "groupMember"],
            )),
        }
    }
}

impl fmt::Debug for BindingLocator {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::CustomRule { .. } => "BindingLocator::CustomRule([REDACTED])",
            Self::ManagedRule { .. } => "BindingLocator::ManagedRule([REDACTED])",
            Self::GroupMember { .. } => "BindingLocator::GroupMember([REDACTED])",
        })
    }
}

impl BindingLocator {
    fn validate(&self) -> Result<(), PolicyError> {
        match self {
            Self::CustomRule {
                profile_id,
                rule_id,
            } => {
                validate_id(profile_id, "profileId")?;
                validate_id(rule_id, "ruleId")
            }
            Self::ManagedRule {
                profile_id,
                source_id,
            } => {
                validate_id(profile_id, "profileId")?;
                validate_managed_source_id(source_id)
            }
            Self::GroupMember {
                group_id,
                member_id,
            } => {
                validate_id(group_id, "groupId")?;
                validate_id(member_id, "memberId")
            }
        }
    }
}

closed_struct! {
    /// Original trusted binding evidence stored separately from pending candidates (Plan §2.4).
    pub struct BindingEvidence (RawBindingEvidence) {
        pub server: ServerRef,
        pub identity_digest: String,
        pub stable_identity_digest: String,
        #[serde(default, skip_serializing_if = "Option::is_none", deserialize_with = "some_label")]
        pub label: Option<String>,
    }
}
redacted_debug!(BindingEvidence, "BindingEvidence([REDACTED])");
impl BindingEvidence {
    fn validate(&self) -> Result<(), PolicyError> {
        self.server.validate()?;
        validate_digest(&self.identity_digest, "identityDigest")?;
        validate_digest(&self.stable_identity_digest, "stableIdentityDigest")?;
        Ok(())
    }
}

string_enum! {
    /// Why a candidate node requires explicit revision-bound confirmation (Plan §2.4).
    pub enum IdentityChangeReason {
        IdentityMismatch => "identityMismatch",
        WeakMatchTransportAndName => "weakMatchTransportAndName",
        WeakMatchNameOnly => "weakMatchNameOnly",
        AmbiguousMatch => "ambiguousMatch",
    }
}

closed_struct! {
    /// Unapproved candidate evidence kept separate from original [`BindingEvidence`].
    pub struct PendingIdentityChange (RawPendingIdentityChange) {
        pub candidate_server: ServerRef,
        pub candidate_identity_digest: String,
        pub candidate_stable_identity_digest: String,
        pub reason: IdentityChangeReason,
        pub detected_revision: u64,
        #[serde(default, skip_serializing_if = "Option::is_none", deserialize_with = "some_label")]
        pub candidate_label: Option<String>,
    }
}
redacted_debug!(
    PendingIdentityChange,
    "PendingIdentityChange([REDACTED], {:?}, rev={})",
    |s| s.reason,
    s.detected_revision
);
impl PendingIdentityChange {
    fn validate(&self) -> Result<(), PolicyError> {
        self.candidate_server.validate()?;
        validate_digest(&self.candidate_identity_digest, "candidateIdentityDigest")?;
        validate_digest(
            &self.candidate_stable_identity_digest,
            "candidateStableIdentityDigest",
        )?;
        Ok(())
    }
}

closed_struct! {
    /// Private host record pairing a [`BindingLocator`] with original [`BindingEvidence`] and
    /// optional [`PendingIdentityChange`].
    pub struct TrackedBinding (RawTrackedBinding) {
        pub locator: BindingLocator,
        pub evidence: BindingEvidence,
        #[serde(default, skip_serializing_if = "Option::is_none", deserialize_with = "some_non_null")]
        pub pending: Option<PendingIdentityChange>,
        #[serde(default, skip_serializing_if = "is_false")]
        pub was_selected: bool,
        #[serde(default, skip_serializing_if = "Option::is_none", deserialize_with = "some_non_null")]
        pub member_index: Option<usize>,
    }
}
redacted_debug!(
    TrackedBinding,
    "TrackedBinding({:?}, pending={}, was_selected={})",
    |s| s.locator,
    s.pending.is_some(),
    s.was_selected
);
impl TrackedBinding {
    /// Whether this is what is known of `server`, or of what a repair waits for (None).
    fn is_of(&self, server: Option<&ServerRef>) -> bool {
        server.is_none_or(|server| self.evidence.server == *server && self.pending.is_none())
    }

    fn validate(&self) -> Result<(), PolicyError> {
        self.locator.validate()?;
        self.evidence.validate()?;
        if let Some(pending) = &self.pending {
            pending.validate()?;
        }
        if !matches!(self.locator, BindingLocator::GroupMember { .. })
            && (self.was_selected || self.member_index.is_some())
        {
            return Err(PolicyError::InvalidField("bindings"));
        }
        if let Some(index) = self.member_index
            && index >= MAX_TRACKED_BINDINGS
        {
            return Err(PolicyError::InvalidField("memberIndex"));
        }
        Ok(())
    }
}

closed_struct! {
    /// Merge quality metadata produced by `subscriptionMerge` (`policyVersion: 1`) for one node.
    pub struct NodeMergeEvidence (RawNodeMergeEvidence) {
        #[serde(default, skip_serializing_if = "Option::is_none", deserialize_with = "some_non_null")]
        pub previous_node_id: Option<String>,
        pub match_quality: MergeMatchQuality,
        #[serde(default)]
        pub ambiguous: bool,
        #[serde(default)]
        pub unchanged: bool,
    }
}
redacted_debug!(
    NodeMergeEvidence,
    "NodeMergeEvidence(prev={}, {:?}, ambiguous={}, unchanged={})",
    |s| s.previous_node_id.is_some(),
    s.match_quality,
    s.ambiguous,
    s.unchanged
);

closed_struct! {
    /// Secret-free catalog node snapshot supplied to [`reconcile_routing_policy`].
    pub struct ReconcileCatalogNode (RawReconcileCatalogNode) {
        pub server: ServerRef,
        #[serde(default)]
        pub hidden: bool,
        #[serde(default)]
        pub eligibility: NodeEligibility,
        pub identity_digest: String,
        pub stable_identity_digest: String,
        #[serde(default, skip_serializing_if = "Option::is_none", deserialize_with = "some_label")]
        pub label: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none", deserialize_with = "some_non_null")]
        pub merge_evidence: Option<NodeMergeEvidence>,
    }
}
redacted_debug!(
    ReconcileCatalogNode,
    "ReconcileCatalogNode([REDACTED], hidden={}, {:?}, merge={:?})",
    |s| s.hidden,
    s.eligibility,
    s.merge_evidence
);
impl ReconcileCatalogNode {
    fn validate(&self) -> Result<(), PolicyError> {
        self.server.validate()?;
        validate_digest(&self.identity_digest, "identityDigest")?;
        validate_digest(&self.stable_identity_digest, "stableIdentityDigest")?;
        if let Some(prev) = self
            .merge_evidence
            .as_ref()
            .and_then(|m| m.previous_node_id.as_deref())
        {
            validate_id(prev, "previousNodeId")?;
        }
        Ok(())
    }

    pub(crate) fn as_catalog_node(&self) -> CatalogNode {
        CatalogNode {
            hidden: self.hidden,
            eligibility: self.eligibility,
        }
    }

    fn to_evidence(&self) -> BindingEvidence {
        BindingEvidence {
            server: self.server.clone(),
            identity_digest: self.identity_digest.clone(),
            stable_identity_digest: self.stable_identity_digest.clone(),
            label: self.label.clone(),
        }
    }
}

closed_struct! {
    /// Explicit `(oldServerRef -> newServerRef)` ID mapping used during backup restore (Plan §3.4).
    pub struct ServerIdRemap (RawServerIdRemap) {
        pub from: ServerRef,
        pub to: ServerRef,
    }
}
redacted_debug!(ServerIdRemap, "ServerIdRemap([REDACTED])");

/// Explicit user or headless decision for a pending identity change (Plan §2.4, §3.8).
#[derive(Clone, Eq, PartialEq, Serialize)]
#[serde(
    tag = "kind",
    rename_all = "camelCase",
    rename_all_fields = "camelCase"
)]
pub enum ConfirmationDecision {
    AcceptCandidate,
    ReplaceWith { server: ServerRef },
    Block,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RawConfirmationDecision {
    kind: String,
    #[serde(default, deserialize_with = "some_non_null")]
    server: Option<ServerRef>,
}

impl<'de> Deserialize<'de> for ConfirmationDecision {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let r: RawConfirmationDecision = deserialize_object(deserializer)?;
        match r.kind.as_str() {
            "acceptCandidate" if r.server.is_none() => Ok(Self::AcceptCandidate),
            "block" if r.server.is_none() => Ok(Self::Block),
            "replaceWith" => Ok(Self::ReplaceWith {
                server: r.server.ok_or_else(|| de::Error::missing_field("server"))?,
            }),
            "acceptCandidate" | "block" => Err(de::Error::custom(
                "unexpected field for confirmation decision",
            )),
            other => Err(de::Error::unknown_variant(
                other,
                &["acceptCandidate", "replaceWith", "block"],
            )),
        }
    }
}

impl fmt::Debug for ConfirmationDecision {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::AcceptCandidate => "ConfirmationDecision::AcceptCandidate",
            Self::ReplaceWith { .. } => "ConfirmationDecision::ReplaceWith([REDACTED])",
            Self::Block => "ConfirmationDecision::Block",
        })
    }
}

closed_struct! {
    /// Revision-bound confirmation payload for UI and headless confirmation (Plan §2.4, §3.8).
    pub struct IdentityConfirmation (RawIdentityConfirmation) {
        pub locator: BindingLocator,
        pub expected_revision: u64,
        pub candidate_server: ServerRef,
        pub candidate_identity_digest: String,
        pub decision: ConfirmationDecision,
    }
}
redacted_debug!(
    IdentityConfirmation,
    "IdentityConfirmation({:?}, expected_rev={}, {:?})",
    |s| s.locator,
    s.expected_revision,
    s.decision
);

closed_struct! {
    /// One profile entry carried into and returned from [`reconcile_routing_policy`].
    pub struct ReconcileProfileEntry (RawReconcileProfileEntry) {
        pub id: String,
        pub policy: RoutingPolicy,
    }
}
redacted_debug!(
    ReconcileProfileEntry,
    "ReconcileProfileEntry([REDACTED], {:?})",
    |s| s.policy
);

closed_struct! {
    /// Request payload for `reconcileRoutingPolicy` (Plan §2.4, §3.5, §3.8).
    pub struct ReconcileRequest (RawReconcileRequest) {
        pub policy_version: u32,
        pub revision: u64,
        #[serde(default)]
        pub catalog_nodes: Vec<ReconcileCatalogNode>,
        #[serde(default)]
        pub profiles: Vec<ReconcileProfileEntry>,
        #[serde(default)]
        pub policy_groups: Vec<PolicyGroup>,
        #[serde(default)]
        pub bindings: Vec<TrackedBinding>,
        #[serde(default)]
        pub restore_remaps: Vec<ServerIdRemap>,
        #[serde(default)]
        pub confirmations: Vec<IdentityConfirmation>,
        /// A change of the user, made before the rest.
        #[serde(default, skip_serializing_if = "Option::is_none", deserialize_with = "some_non_null")]
        pub edit: Option<PolicyEdit>,
    }
}
redacted_debug!(
    ReconcileRequest,
    "ReconcileRequest(v{}, rev={}, nodes={}, profiles={}, groups={}, bindings={}, remaps={}, confirmations={})",
    |s| s.policy_version,
    s.revision,
    s.catalog_nodes.len(),
    s.profiles.len(),
    s.policy_groups.len(),
    s.bindings.len(),
    s.restore_remaps.len(),
    s.confirmations.len()
);

string_enum! {
    pub enum ReconcileAction {
        Preserved => "preserved",
        PreservedStableRotation => "preservedStableRotation",
        ReboundExact => "reboundExact",
        ReboundStableRotation => "reboundStableRotation",
        RestoredFromUnavailable => "restoredFromUnavailable",
        RemappedOnRestore => "remappedOnRestore",
        MarkedIdentityChanged => "markedIdentityChanged",
        MarkedMissing => "markedMissing",
        MarkedUnsupportedChain => "markedUnsupportedChain",
        ConfirmedAccepted => "confirmedAccepted",
        ConfirmedReplaced => "confirmedReplaced",
        ConfirmedBlocked => "confirmedBlocked",
    }
}

#[derive(Clone, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct BindingReconcileOutcome {
    pub locator: BindingLocator,
    pub action: ReconcileAction,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub server: Option<ServerRef>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub unavailable_reason: Option<UnavailableReason>,
    pub cache_invalidated: bool,
    pub label_updated: bool,
    pub requires_confirmation: bool,
}
redacted_debug!(
    BindingReconcileOutcome,
    "BindingReconcileOutcome({:?}, {:?}, reason={:?}, cache_inv={}, label_upd={}, confirm={})",
    |s| s.locator,
    s.action,
    s.unavailable_reason,
    s.cache_invalidated,
    s.label_updated,
    s.requires_confirmation
);
impl BindingReconcileOutcome {
    fn bound(
        locator: BindingLocator,
        action: ReconcileAction,
        server: ServerRef,
        cache_invalidated: bool,
        label_updated: bool,
    ) -> Self {
        Self {
            locator,
            action,
            server: Some(server),
            unavailable_reason: None,
            cache_invalidated,
            label_updated,
            requires_confirmation: false,
        }
    }

    fn unavailable(
        locator: BindingLocator,
        action: ReconcileAction,
        reason: UnavailableReason,
        requires_confirmation: bool,
    ) -> Self {
        Self {
            locator,
            action,
            server: None,
            unavailable_reason: Some(reason),
            cache_invalidated: false,
            label_updated: false,
            requires_confirmation,
        }
    }
}

/// Response payload of [`reconcile_routing_policy`] (Plan §2.4, §3.5).
#[derive(Clone, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ReconcileReply {
    pub policy_version: u32,
    pub revision: u64,
    pub profiles: Vec<ReconcileProfileEntry>,
    pub policy_groups: Vec<PolicyGroup>,
    pub bindings: Vec<TrackedBinding>,
    pub outcomes: Vec<BindingReconcileOutcome>,
    pub cache_invalidated: bool,
    pub pending_identity_changes: usize,
    /// The routing profile of a saved policy, for the apps that read no policies.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub profile: Option<Value>,
}
redacted_debug!(
    ReconcileReply,
    "ReconcileReply(v{}, rev={}, profiles={}, groups={}, bindings={}, outcomes={}, cache_inv={}, pending={})",
    |s| s.policy_version,
    s.revision,
    s.profiles.len(),
    s.policy_groups.len(),
    s.bindings.len(),
    s.outcomes.len(),
    s.cache_invalidated,
    s.pending_identity_changes
);

struct CatalogIndex<'a> {
    by_server: BTreeMap<&'a ServerRef, &'a ReconcileCatalogNode>,
    by_prev_id: BTreeMap<(&'a str, &'a str), &'a ReconcileCatalogNode>,
    exact_counts: BTreeMap<(&'a str, &'a str), usize>,
    stable_counts: BTreeMap<(&'a str, &'a str), usize>,
    by_source_stable: BTreeMap<(&'a str, &'a str), Vec<&'a ReconcileCatalogNode>>,
    remaps: BTreeMap<&'a ServerRef, &'a ServerRef>,
    remapped_from_subs: BTreeSet<&'a str>,
}

enum EvalResult {
    Bound {
        server: ServerRef,
        action: ReconcileAction,
        evidence: BindingEvidence,
        cache_invalidated: bool,
        label_updated: bool,
    },
    Unavailable {
        reason: UnavailableReason,
        action: ReconcileAction,
        evidence: Option<BindingEvidence>,
        pending: Option<PendingIdentityChange>,
        candidate_missing: bool,
    },
}

struct ReconcileOutputs {
    bindings: BTreeMap<BindingLocator, TrackedBinding>,
    outcomes: BTreeMap<BindingLocator, BindingReconcileOutcome>,
    unresolved_pending: BTreeSet<BindingLocator>,
}

impl EvalResult {
    fn bound(
        node: &ReconcileCatalogNode,
        action: ReconcileAction,
        cache_invalidated: bool,
        label_updated: bool,
    ) -> Self {
        Self::Bound {
            server: node.server.clone(),
            action,
            evidence: node.to_evidence(),
            cache_invalidated,
            label_updated,
        }
    }

    fn unavailable(
        reason: UnavailableReason,
        action: ReconcileAction,
        evidence: Option<BindingEvidence>,
    ) -> Self {
        Self::Unavailable {
            reason,
            action,
            evidence,
            pending: None,
            candidate_missing: false,
        }
    }
}

/// Reconciles local policy fixed/managed rules and shared group members against current catalog
/// evidence, merge match quality, explicit restore ID remaps, and revision-bound confirmations.
///
/// A binding whose rule or member is gone or names another server now is replaced, so the apps
/// only store the bindings of the reply.
pub fn reconcile_routing_policy(request: &ReconcileRequest) -> Result<ReconcileReply, PolicyError> {
    validate_policy_version(request.policy_version)?;
    if let Some(edit) = &request.edit {
        validate_and_index_reconcile(request)?;
        let (edited, profile) = policy_edit::apply(request, edit)?;
        return Ok(ReconcileReply {
            profile,
            ..reconcile_routing_policy(&edited)?
        });
    }
    let index = validate_and_index_reconcile(request)?;

    let (mut profiles, mut groups) = (request.profiles.clone(), request.policy_groups.clone());
    let mut input_bindings: BTreeMap<_, _> = request
        .bindings
        .iter()
        .map(|b| (b.locator.clone(), b.clone()))
        .collect();
    let mut out = ReconcileOutputs {
        bindings: BTreeMap::new(),
        outcomes: BTreeMap::new(),
        unresolved_pending: BTreeSet::new(),
    };

    for profile in &mut profiles {
        for rule in &mut profile.policy.rules {
            let (locator, target) = match rule {
                PolicyRule::Builtin { .. } => continue,
                PolicyRule::Custom { id, target, .. } => (
                    BindingLocator::CustomRule {
                        profile_id: profile.id.clone(),
                        rule_id: id.clone(),
                    },
                    target,
                ),
                PolicyRule::Managed { source_id, target } => (
                    BindingLocator::ManagedRule {
                        profile_id: profile.id.clone(),
                        source_id: source_id.clone(),
                    },
                    target,
                ),
            };
            let existing = input_bindings.remove(&locator);
            let current_server = match target {
                PolicyTarget::Server { server } => Some(server.clone()),
                PolicyTarget::Unavailable { .. } => None,
                _ => continue,
            };
            let existing = existing.filter(|b| b.is_of(current_server.as_ref()));
            if matches!(
                target,
                PolicyTarget::Unavailable {
                    reason: UnavailableReason::Excluded
                }
            ) && existing.is_none()
            {
                continue;
            }
            let Some(eval) = evaluate_binding(
                current_server.as_ref(),
                existing.as_ref(),
                &index,
                request.revision,
            ) else {
                continue;
            };
            match eval {
                EvalResult::Bound {
                    server,
                    action,
                    evidence,
                    cache_invalidated,
                    label_updated,
                } => {
                    *target = PolicyTarget::Server {
                        server: server.clone(),
                    };
                    out.bindings.insert(
                        locator.clone(),
                        TrackedBinding {
                            locator: locator.clone(),
                            evidence,
                            pending: None,
                            was_selected: false,
                            member_index: None,
                        },
                    );
                    out.outcomes.insert(
                        locator.clone(),
                        BindingReconcileOutcome::bound(
                            locator,
                            action,
                            server,
                            cache_invalidated,
                            label_updated,
                        ),
                    );
                }
                EvalResult::Unavailable {
                    reason,
                    action,
                    evidence,
                    pending,
                    candidate_missing,
                } => {
                    *target = PolicyTarget::Unavailable { reason };
                    let confirm = pending.is_some();
                    if candidate_missing {
                        out.unresolved_pending.insert(locator.clone());
                    }
                    if let Some(evidence) = evidence {
                        out.bindings.insert(
                            locator.clone(),
                            TrackedBinding {
                                locator: locator.clone(),
                                evidence,
                                pending,
                                was_selected: false,
                                member_index: None,
                            },
                        );
                    }
                    out.outcomes.insert(
                        locator.clone(),
                        BindingReconcileOutcome::unavailable(locator, action, reason, confirm),
                    );
                }
            }
        }
    }

    for group in &mut groups {
        reconcile_group(
            group,
            &mut input_bindings,
            &mut out,
            &index,
            request.revision,
        )?;
    }

    for confirmation in &request.confirmations {
        apply_confirmation(
            confirmation,
            request.revision,
            &index,
            &mut profiles,
            &mut groups,
            &mut out,
        )?;
    }

    validate_policy_groups(&groups, ValidationMode::TrustedRepair, None)?;
    for profile in &profiles {
        profile.policy.validate(ValidationMode::TrustedRepair)?;
    }

    let bindings: Vec<_> = out.bindings.into_values().collect();
    let pending_identity_changes = bindings.iter().filter(|b| b.pending.is_some()).count();
    let outcome_list: Vec<_> = out.outcomes.into_values().collect();
    let cache_invalidated = outcome_list.iter().any(|o| o.cache_invalidated);
    Ok(ReconcileReply {
        policy_version: ROUTING_POLICY_VERSION,
        revision: request.revision,
        profiles,
        policy_groups: groups,
        bindings,
        outcomes: outcome_list,
        cache_invalidated,
        pending_identity_changes,
        profile: None,
    })
}

fn validate_and_index_reconcile(
    request: &ReconcileRequest,
) -> Result<CatalogIndex<'_>, PolicyError> {
    ensure_limit(
        "catalogNodes",
        request.catalog_nodes.len(),
        MAX_RECONCILE_NODES,
    )?;
    ensure_limit("profiles", request.profiles.len(), MAX_IMPACT_PROFILES)?;
    ensure_limit(
        "policyGroups",
        request.policy_groups.len(),
        MAX_POLICY_GROUPS,
    )?;
    ensure_limit("bindings", request.bindings.len(), MAX_TRACKED_BINDINGS)?;
    ensure_limit(
        "restoreRemaps",
        request.restore_remaps.len(),
        MAX_RECONCILE_NODES,
    )?;
    ensure_limit(
        "confirmations",
        request.confirmations.len(),
        MAX_CONFIRMATIONS,
    )?;

    validate_policy_groups(&request.policy_groups, ValidationMode::TrustedRepair, None)?;
    let group_ids: BTreeSet<&str> = request
        .policy_groups
        .iter()
        .map(|g| g.id.as_str())
        .collect();
    let mut seen_profiles = BTreeSet::new();
    for profile in &request.profiles {
        validate_id(&profile.id, "profileId")?;
        if !seen_profiles.insert(profile.id.as_str()) {
            return Err(PolicyError::InvalidField("profileId"));
        }
        profile.policy.validate(ValidationMode::TrustedRepair)?;
        if profile
            .policy
            .referenced_groups()
            .iter()
            .any(|gid| !group_ids.contains(gid))
        {
            return Err(PolicyError::ReferenceMissing("groupId"));
        }
    }

    let (mut by_server, mut by_prev_id) = (BTreeMap::new(), BTreeMap::new());
    let (mut exact_counts, mut stable_counts) = (BTreeMap::new(), BTreeMap::new());
    let mut by_source_stable: BTreeMap<(&str, &str), Vec<&ReconcileCatalogNode>> = BTreeMap::new();
    for node in &request.catalog_nodes {
        node.validate()?;
        if by_server.insert(&node.server, node).is_some() {
            return Err(PolicyError::InvalidField("catalogNodes"));
        }
        let sub = node.server.subscription_id.as_str();
        *exact_counts
            .entry((sub, node.identity_digest.as_str()))
            .or_default() += 1;
        *stable_counts
            .entry((sub, node.stable_identity_digest.as_str()))
            .or_default() += 1;
        by_source_stable
            .entry((sub, node.stable_identity_digest.as_str()))
            .or_default()
            .push(node);
        if let Some(prev) = node
            .merge_evidence
            .as_ref()
            .and_then(|m| m.previous_node_id.as_deref())
            && by_prev_id.insert((sub, prev), node).is_some()
        {
            return Err(PolicyError::InvalidField("catalogNodes"));
        }
    }

    let mut seen_bindings = BTreeSet::new();
    for b in &request.bindings {
        b.validate()?;
        if !seen_bindings.insert(&b.locator) {
            return Err(PolicyError::InvalidField("bindings"));
        }
    }
    let (mut remaps, mut remap_targets, mut remapped_from_subs) =
        (BTreeMap::new(), BTreeSet::new(), BTreeSet::new());
    for remap in &request.restore_remaps {
        remap.from.validate()?;
        remap.to.validate()?;
        if remaps.insert(&remap.from, &remap.to).is_some() || !remap_targets.insert(&remap.to) {
            return Err(PolicyError::InvalidField("restoreRemaps"));
        }
        remapped_from_subs.insert(remap.from.subscription_id.as_str());
    }
    let mut seen_confs = BTreeSet::new();
    for conf in &request.confirmations {
        conf.locator.validate()?;
        conf.candidate_server.validate()?;
        validate_digest(&conf.candidate_identity_digest, "candidateIdentityDigest")?;
        if let ConfirmationDecision::ReplaceWith { server } = &conf.decision {
            server.validate()?;
        }
        if !seen_confs.insert(&conf.locator) {
            return Err(PolicyError::InvalidField("confirmations"));
        }
    }

    Ok(CatalogIndex {
        by_server,
        by_prev_id,
        exact_counts,
        stable_counts,
        by_source_stable,
        remaps,
        remapped_from_subs,
    })
}

fn evaluate_binding(
    current_server: Option<&ServerRef>,
    existing: Option<&TrackedBinding>,
    index: &CatalogIndex<'_>,
    revision: u64,
) -> Option<EvalResult> {
    let original_server = existing.map(|b| &b.evidence.server).or(current_server)?;
    if let Some(existing_b) = existing
        && let Some(prior_pending) = existing_b.pending.as_ref()
    {
        return Some(evaluate_pending_binding(
            original_server,
            existing_b,
            prior_pending,
            index,
            revision,
        ));
    }
    let missing = || {
        EvalResult::unavailable(
            UnavailableReason::Missing,
            ReconcileAction::MarkedMissing,
            existing.map(|b| b.evidence.clone()),
        )
    };
    let (lookup_server, was_remapped) = if let Some(&to) = index.remaps.get(original_server) {
        (to, true)
    } else if index
        .remapped_from_subs
        .contains(original_server.subscription_id.as_str())
    {
        return Some(missing());
    } else {
        (original_server, false)
    };

    let direct_node = index.by_server.get(lookup_server).copied().or_else(|| {
        (!was_remapped)
            .then(|| {
                index
                    .by_prev_id
                    .get(&(
                        lookup_server.subscription_id.as_str(),
                        lookup_server.node_id.as_str(),
                    ))
                    .copied()
            })
            .flatten()
    });
    if let Some(node) = direct_node {
        return Some(evaluate_against_node(
            node,
            original_server,
            current_server.is_some(),
            was_remapped,
            existing,
            index,
            revision,
        ));
    }
    if was_remapped {
        return Some(missing());
    }

    // Bound node ID disappeared: search ONLY the same source for an unambiguous exact/stable match.
    let Some(existing_b) = existing else {
        return Some(missing());
    };
    let stable_matches = index
        .by_source_stable
        .get(&(
            lookup_server.subscription_id.as_str(),
            existing_b.evidence.stable_identity_digest.as_str(),
        ))
        .map(Vec::as_slice)
        .unwrap_or(&[]);
    match stable_matches {
        [] => Some(missing()),
        [node] => Some(evaluate_against_node(
            node,
            original_server,
            current_server.is_some(),
            false,
            Some(existing_b),
            index,
            revision,
        )),
        many => {
            let candidate = many
                .iter()
                .copied()
                .find(|n| !n.hidden && n.identity_digest == existing_b.evidence.identity_digest)
                .or_else(|| many.iter().copied().find(|n| !n.hidden));
            Some(match candidate {
                Some(node) => identity_changed_result(
                    node,
                    original_server,
                    IdentityChangeReason::AmbiguousMatch,
                    Some(existing_b),
                    revision,
                ),
                None => missing(),
            })
        }
    }
}

/// Evaluates a binding that already carries an unapproved [`PendingIdentityChange`].
/// Never transitions automatically back to `Bound` — preserves original [`BindingEvidence`],
/// tracks `prior_pending.candidate_server` across refreshes and unavailable states (source-scoped),
/// and keeps `pending` until explicit [`IdentityConfirmation`].
fn evaluate_pending_binding(
    original_server: &ServerRef,
    existing_b: &TrackedBinding,
    prior_pending: &PendingIdentityChange,
    index: &CatalogIndex<'_>,
    revision: u64,
) -> EvalResult {
    let pick_source_match = |sub: &str, stable: &str, exact: &str| {
        let matches = index
            .by_source_stable
            .get(&(sub, stable))
            .map(Vec::as_slice)
            .unwrap_or(&[]);
        matches
            .iter()
            .copied()
            .find(|n| !n.hidden && n.identity_digest == exact)
            .or_else(|| matches.iter().copied().find(|n| !n.hidden))
            .or_else(|| matches.first().copied())
    };

    let cand_srv = &prior_pending.candidate_server;
    let same_sub = cand_srv.subscription_id == original_server.subscription_id;
    let cand_node = if let Some(&to) = index.remaps.get(cand_srv) {
        index.by_server.get(to).copied()
    } else if index
        .remapped_from_subs
        .contains(cand_srv.subscription_id.as_str())
    {
        None
    } else {
        index
            .by_server
            .get(cand_srv)
            .copied()
            .or_else(|| {
                index
                    .by_prev_id
                    .get(&(cand_srv.subscription_id.as_str(), cand_srv.node_id.as_str()))
                    .copied()
            })
            .or_else(|| {
                pick_source_match(
                    cand_srv.subscription_id.as_str(),
                    prior_pending.candidate_stable_identity_digest.as_str(),
                    prior_pending.candidate_identity_digest.as_str(),
                )
            })
            .or_else(|| {
                same_sub
                    .then(|| index.by_server.get(original_server).copied())
                    .flatten()
            })
            .or_else(|| {
                same_sub
                    .then(|| {
                        index
                            .by_prev_id
                            .get(&(
                                original_server.subscription_id.as_str(),
                                original_server.node_id.as_str(),
                            ))
                            .copied()
                    })
                    .flatten()
            })
            .or_else(|| {
                same_sub
                    .then(|| {
                        pick_source_match(
                            original_server.subscription_id.as_str(),
                            existing_b.evidence.stable_identity_digest.as_str(),
                            existing_b.evidence.identity_digest.as_str(),
                        )
                    })
                    .flatten()
            })
    };

    let Some(node) = cand_node else {
        return EvalResult::Unavailable {
            reason: UnavailableReason::Missing,
            action: ReconcileAction::MarkedMissing,
            evidence: Some(existing_b.evidence.clone()),
            pending: Some(prior_pending.clone()),
            candidate_missing: true,
        };
    };

    let pending_reason = if node.eligibility == NodeEligibility::Ambiguous
        || is_source_ambiguous(node, Some(existing_b), index)
    {
        IdentityChangeReason::AmbiguousMatch
    } else {
        match node.merge_evidence.as_ref().map(|m| m.match_quality) {
            Some(MergeMatchQuality::UniqueTransportAndName) => {
                IdentityChangeReason::WeakMatchTransportAndName
            }
            Some(MergeMatchQuality::UniqueName) => IdentityChangeReason::WeakMatchNameOnly,
            _ if prior_pending.reason == IdentityChangeReason::AmbiguousMatch
                && node.identity_digest != existing_b.evidence.identity_digest
                && node.stable_identity_digest != existing_b.evidence.stable_identity_digest =>
            {
                IdentityChangeReason::IdentityMismatch
            }
            _ => prior_pending.reason,
        }
    };
    let updated_pending = build_pending(node, pending_reason, Some(prior_pending), revision);
    let (reason, action) = if node.hidden {
        (UnavailableReason::Missing, ReconcileAction::MarkedMissing)
    } else {
        match node.eligibility {
            NodeEligibility::Chained => (
                UnavailableReason::UnsupportedChain,
                ReconcileAction::MarkedUnsupportedChain,
            ),
            NodeEligibility::Ineligible | NodeEligibility::GroupCycle => {
                (UnavailableReason::Missing, ReconcileAction::MarkedMissing)
            }
            NodeEligibility::Eligible
            | NodeEligibility::Ambiguous
            | NodeEligibility::IdentityChanged => (
                UnavailableReason::IdentityChanged,
                ReconcileAction::MarkedIdentityChanged,
            ),
        }
    };
    EvalResult::Unavailable {
        reason,
        action,
        evidence: Some(existing_b.evidence.clone()),
        pending: Some(updated_pending),
        candidate_missing: false,
    }
}

fn is_source_ambiguous(
    node: &ReconcileCatalogNode,
    existing: Option<&TrackedBinding>,
    index: &CatalogIndex<'_>,
) -> bool {
    let sub = node.server.subscription_id.as_str();
    let dup = |exact: &str, stable: &str| {
        index.exact_counts.get(&(sub, exact)).copied().unwrap_or(0) > 1
            || index
                .stable_counts
                .get(&(sub, stable))
                .copied()
                .unwrap_or(0)
                > 1
    };
    // Without a refresh its id alone names a server.
    node.merge_evidence.as_ref().is_some_and(|merged| {
        merged.ambiguous
            || dup(&node.identity_digest, &node.stable_identity_digest)
            || existing.is_some_and(|b| {
                b.evidence.server.subscription_id == sub
                    && dup(
                        &b.evidence.identity_digest,
                        &b.evidence.stable_identity_digest,
                    )
            })
    })
}

fn bound_action(
    was_remapped: bool,
    was_currently_bound: bool,
    id_changed: bool,
    rotated: bool,
) -> ReconcileAction {
    if was_remapped {
        ReconcileAction::RemappedOnRestore
    } else if !was_currently_bound {
        ReconcileAction::RestoredFromUnavailable
    } else if id_changed {
        if rotated {
            ReconcileAction::ReboundStableRotation
        } else {
            ReconcileAction::ReboundExact
        }
    } else if rotated {
        ReconcileAction::PreservedStableRotation
    } else {
        ReconcileAction::Preserved
    }
}

fn evaluate_against_node(
    node: &ReconcileCatalogNode,
    original_server: &ServerRef,
    was_currently_bound: bool,
    was_remapped: bool,
    existing: Option<&TrackedBinding>,
    index: &CatalogIndex<'_>,
    revision: u64,
) -> EvalResult {
    let preserved = existing.map(|b| b.evidence.clone());
    if node.hidden {
        return EvalResult::unavailable(
            UnavailableReason::Missing,
            ReconcileAction::MarkedMissing,
            preserved,
        );
    }
    match node.eligibility {
        NodeEligibility::Chained => {
            return EvalResult::unavailable(
                UnavailableReason::UnsupportedChain,
                ReconcileAction::MarkedUnsupportedChain,
                preserved,
            );
        }
        NodeEligibility::Ineligible | NodeEligibility::GroupCycle => {
            return EvalResult::unavailable(
                UnavailableReason::Missing,
                ReconcileAction::MarkedMissing,
                preserved,
            );
        }
        NodeEligibility::Ambiguous => {
            return identity_changed_result(
                node,
                original_server,
                IdentityChangeReason::AmbiguousMatch,
                existing,
                revision,
            );
        }
        NodeEligibility::IdentityChanged => {
            return identity_changed_result(
                node,
                original_server,
                IdentityChangeReason::IdentityMismatch,
                existing,
                revision,
            );
        }
        NodeEligibility::Eligible => {}
    }

    if is_source_ambiguous(node, existing, index) {
        return identity_changed_result(
            node,
            original_server,
            IdentityChangeReason::AmbiguousMatch,
            existing,
            revision,
        );
    }

    if let Some(existing_b) = existing {
        let ev = &existing_b.evidence;
        let exact = node.identity_digest == ev.identity_digest;
        let stable = !exact && node.stable_identity_digest == ev.stable_identity_digest;
        if exact || stable {
            let action = bound_action(
                was_remapped,
                was_currently_bound,
                node.server != ev.server,
                stable,
            );
            return EvalResult::bound(node, action, stable, node.label != ev.label);
        }
        let reason = match node.merge_evidence.as_ref().map(|m| m.match_quality) {
            Some(MergeMatchQuality::UniqueTransportAndName) => {
                IdentityChangeReason::WeakMatchTransportAndName
            }
            Some(MergeMatchQuality::UniqueName) => IdentityChangeReason::WeakMatchNameOnly,
            _ => IdentityChangeReason::IdentityMismatch,
        };
        return identity_changed_result(node, original_server, reason, Some(existing_b), revision);
    }

    let rotated = match node.merge_evidence.as_ref() {
        Some(m) if m.match_quality == MergeMatchQuality::UniqueTransportAndName => {
            return identity_changed_result(
                node,
                original_server,
                IdentityChangeReason::WeakMatchTransportAndName,
                None,
                revision,
            );
        }
        Some(m) if m.match_quality == MergeMatchQuality::UniqueName => {
            return identity_changed_result(
                node,
                original_server,
                IdentityChangeReason::WeakMatchNameOnly,
                None,
                revision,
            );
        }
        Some(m) if m.match_quality == MergeMatchQuality::StableIdentity && !m.unchanged => true,
        _ => false,
    };
    let action = bound_action(was_remapped, true, node.server != *original_server, rotated);
    EvalResult::bound(node, action, rotated, false)
}

fn identity_changed_result(
    node: &ReconcileCatalogNode,
    original_server: &ServerRef,
    reason: IdentityChangeReason,
    existing: Option<&TrackedBinding>,
    revision: u64,
) -> EvalResult {
    let evidence = existing
        .map(|b| b.evidence.clone())
        .unwrap_or_else(|| BindingEvidence {
            server: original_server.clone(),
            identity_digest: ZERO_DIGEST.to_owned(),
            stable_identity_digest: ZERO_DIGEST.to_owned(),
            label: None,
        });
    let pending = build_pending(
        node,
        reason,
        existing.and_then(|b| b.pending.as_ref()),
        revision,
    );
    EvalResult::Unavailable {
        reason: UnavailableReason::IdentityChanged,
        action: ReconcileAction::MarkedIdentityChanged,
        evidence: Some(evidence),
        pending: Some(pending),
        candidate_missing: false,
    }
}

fn build_pending(
    node: &ReconcileCatalogNode,
    reason: IdentityChangeReason,
    prior: Option<&PendingIdentityChange>,
    revision: u64,
) -> PendingIdentityChange {
    if let Some(prev) = prior
        && prev.candidate_server == node.server
        && prev.candidate_identity_digest == node.identity_digest
        && prev.candidate_stable_identity_digest == node.stable_identity_digest
    {
        return PendingIdentityChange {
            candidate_label: node.label.clone().or_else(|| prev.candidate_label.clone()),
            ..prev.clone()
        };
    }
    PendingIdentityChange {
        candidate_server: node.server.clone(),
        candidate_identity_digest: node.identity_digest.clone(),
        candidate_stable_identity_digest: node.stable_identity_digest.clone(),
        reason,
        detected_revision: revision,
        candidate_label: node.label.clone(),
    }
}

struct GroupReconcileAcc<'a> {
    strategy: PolicyGroupStrategy,
    kept_members: Vec<(usize, PolicyGroupMember)>,
    kept_servers: BTreeSet<ServerRef>,
    kept_member_ids: BTreeSet<String>,
    selected_lost_reason: Option<UnavailableReason>,
    any_unavailable_reason: Option<UnavailableReason>,
    selected_member_id: Option<String>,
    out: &'a mut ReconcileOutputs,
    index: &'a CatalogIndex<'a>,
    revision: u64,
}

impl GroupReconcileAcc<'_> {
    fn record(
        &mut self,
        locator: BindingLocator,
        member_id: &str,
        member_index: usize,
        was_selected: bool,
        eval: EvalResult,
    ) {
        match eval {
            EvalResult::Bound {
                server,
                action,
                evidence,
                cache_invalidated,
                label_updated,
            } if self.kept_servers.insert(server.clone()) => {
                self.kept_members.push((
                    member_index,
                    PolicyGroupMember {
                        id: member_id.to_owned(),
                        server: server.clone(),
                    },
                ));
                self.kept_member_ids.insert(member_id.to_owned());
                if self.strategy == PolicyGroupStrategy::Select
                    && was_selected
                    && self.selected_member_id.is_none()
                {
                    self.selected_member_id = Some(member_id.to_owned());
                }
                self.out.bindings.insert(
                    locator.clone(),
                    TrackedBinding {
                        locator: locator.clone(),
                        evidence,
                        pending: None,
                        was_selected,
                        member_index: Some(member_index),
                    },
                );
                self.out.outcomes.insert(
                    locator.clone(),
                    BindingReconcileOutcome::bound(
                        locator,
                        action,
                        server,
                        cache_invalidated,
                        label_updated,
                    ),
                );
            }
            EvalResult::Bound {
                server, evidence, ..
            } => {
                let pending = self.index.by_server.get(&server).map(|n| {
                    build_pending(n, IdentityChangeReason::AmbiguousMatch, None, self.revision)
                });
                self.record_unavailable(
                    locator,
                    member_id,
                    member_index,
                    was_selected,
                    UnavailableReason::IdentityChanged,
                    ReconcileAction::MarkedIdentityChanged,
                    Some(evidence),
                    pending,
                );
            }
            EvalResult::Unavailable {
                reason,
                action,
                evidence,
                pending,
                candidate_missing,
            } => {
                if candidate_missing {
                    self.out.unresolved_pending.insert(locator.clone());
                }
                self.record_unavailable(
                    locator,
                    member_id,
                    member_index,
                    was_selected,
                    reason,
                    action,
                    evidence,
                    pending,
                );
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn record_unavailable(
        &mut self,
        locator: BindingLocator,
        member_id: &str,
        member_index: usize,
        was_selected: bool,
        reason: UnavailableReason,
        action: ReconcileAction,
        evidence: Option<BindingEvidence>,
        pending: Option<PendingIdentityChange>,
    ) {
        if was_selected {
            self.selected_lost_reason = Some(reason);
            if self.selected_member_id.as_deref() == Some(member_id) {
                self.selected_member_id = None;
            }
        }
        self.any_unavailable_reason = higher_priority_reason(self.any_unavailable_reason, reason);
        let confirm = pending.is_some();
        if let Some(evidence) = evidence {
            self.out.bindings.insert(
                locator.clone(),
                TrackedBinding {
                    locator: locator.clone(),
                    evidence,
                    pending,
                    was_selected,
                    member_index: Some(member_index),
                },
            );
        }
        self.out.outcomes.insert(
            locator.clone(),
            BindingReconcileOutcome::unavailable(locator, action, reason, confirm),
        );
    }
}

fn normalize_group_member_indices(
    group_id: &str,
    bindings: &mut BTreeMap<BindingLocator, TrackedBinding>,
) {
    let mut ordered: Vec<(usize, String, BindingLocator)> = bindings
        .iter()
        .filter_map(|(loc, b)| match loc {
            BindingLocator::GroupMember {
                group_id: gid,
                member_id,
            } if gid == group_id => Some((
                b.member_index.unwrap_or(usize::MAX),
                member_id.clone(),
                loc.clone(),
            )),
            _ => None,
        })
        .collect();
    ordered.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
    for (slot, (_, _, loc)) in ordered.into_iter().enumerate() {
        if let Some(b) = bindings.get_mut(&loc) {
            b.member_index = Some(slot);
        }
    }
}

fn sort_group_members_by_binding_order(
    group: &mut PolicyGroup,
    bindings: &BTreeMap<BindingLocator, TrackedBinding>,
) {
    let group_id = group.id.clone();
    group.members.sort_by(|a, b| {
        let idx = |mid: &str| {
            bindings
                .get(&BindingLocator::GroupMember {
                    group_id: group_id.clone(),
                    member_id: mid.to_owned(),
                })
                .and_then(|tb| tb.member_index)
                .unwrap_or(usize::MAX)
        };
        idx(&a.id).cmp(&idx(&b.id)).then_with(|| a.id.cmp(&b.id))
    });
}

fn retire_other_selected_markers(
    group_id: &str,
    keep_member_id: Option<&str>,
    bindings: &mut BTreeMap<BindingLocator, TrackedBinding>,
) {
    for (loc, binding) in bindings.iter_mut() {
        if let BindingLocator::GroupMember {
            group_id: gid,
            member_id,
        } = loc
            && gid == group_id
            && keep_member_id != Some(member_id.as_str())
        {
            binding.was_selected = false;
        }
    }
}

fn reconcile_group(
    group: &mut PolicyGroup,
    input_bindings: &mut BTreeMap<BindingLocator, TrackedBinding>,
    out: &mut ReconcileOutputs,
    index: &CatalogIndex<'_>,
    revision: u64,
) -> Result<(), PolicyError> {
    let prior_selected = group.selected_member_id.clone();

    // Extract active member bindings and absent tracked bindings together so configured full-group
    // priority indices stay stable across partial losses and recoveries.
    let mut active_entries = Vec::with_capacity(group.members.len());
    for member in &group.members {
        let locator = BindingLocator::GroupMember {
            group_id: group.id.clone(),
            member_id: member.id.clone(),
        };
        let existing = input_bindings.remove(&locator);
        let slot = existing.as_ref().and_then(|b| b.member_index);
        let existing = existing.filter(|b| b.is_of(Some(&member.server)));
        active_entries.push((member, locator, slot, existing));
    }

    let absent_keys: Vec<BindingLocator> = input_bindings
        .keys()
        .filter(|loc| {
            matches!(loc, BindingLocator::GroupMember { group_id, .. } if group_id == &group.id)
        })
        .cloned()
        .collect();
    let mut absent_entries = Vec::with_capacity(absent_keys.len());
    for locator in absent_keys {
        let binding = input_bindings.remove(&locator).expect("key exists");
        absent_entries.push((locator, binding));
    }

    if group.strategy == PolicyGroupStrategy::Select
        && prior_selected.is_none()
        && absent_entries
            .iter()
            .filter(|(_, b)| b.was_selected)
            .count()
            > 1
    {
        return Err(PolicyError::InvalidField("bindings"));
    }

    let mut next_slot = active_entries
        .iter()
        .filter_map(|(_, _, slot, _)| *slot)
        .chain(absent_entries.iter().filter_map(|(_, b)| b.member_index))
        .max()
        .map(|m| {
            m.checked_add(1)
                .ok_or(PolicyError::InvalidField("memberIndex"))
        })
        .transpose()?
        .unwrap_or(0);
    let mut alloc_slot = || -> Result<usize, PolicyError> {
        let slot = next_slot;
        next_slot = next_slot
            .checked_add(1)
            .ok_or(PolicyError::InvalidField("memberIndex"))?;
        Ok(slot)
    };

    let active_slots: Vec<usize> = if absent_entries.is_empty() {
        (0..active_entries.len()).collect()
    } else {
        let mut slots = Vec::with_capacity(active_entries.len());
        for (_, _, slot, _) in &active_entries {
            slots.push(match slot {
                Some(slot) => *slot,
                None => alloc_slot()?,
            });
        }
        slots.sort_unstable();
        slots
    };

    let mut absent_with_slots = Vec::with_capacity(absent_entries.len());
    for (loc, b) in absent_entries {
        let slot = match b.member_index {
            Some(idx) => idx,
            None => alloc_slot()?,
        };
        absent_with_slots.push((slot, loc, b));
    }
    absent_with_slots.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));

    let mut acc = GroupReconcileAcc {
        strategy: group.strategy,
        kept_members: Vec::with_capacity(group.members.len()),
        kept_servers: BTreeSet::new(),
        kept_member_ids: BTreeSet::new(),
        selected_lost_reason: None,
        any_unavailable_reason: None,
        selected_member_id: group.selected_member_id.clone(),
        out,
        index,
        revision,
    };

    for ((member, locator, _, existing), slot) in active_entries.into_iter().zip(active_slots) {
        let was_selected = group.strategy == PolicyGroupStrategy::Select
            && prior_selected.as_deref() == Some(member.id.as_str());
        let eval = evaluate_binding(Some(&member.server), existing.as_ref(), index, revision)
            .expect("live member always has a server");
        acc.record(locator, &member.id, slot, was_selected, eval);
    }

    for (slot, locator, binding) in absent_with_slots {
        let BindingLocator::GroupMember { ref member_id, .. } = locator else {
            continue;
        };
        if acc.kept_member_ids.contains(member_id.as_str()) {
            continue;
        }
        // Any active explicit selection in a manual `select` group supersedes historical
        // `wasSelected` markers on absent members so a superseded choice can never hijack selection.
        let was_selected = group.strategy == PolicyGroupStrategy::Select
            && prior_selected.is_none()
            && binding.was_selected;
        let eval = evaluate_binding(None, Some(&binding), index, revision)
            .expect("tracked binding always has evidence");
        acc.record(locator.clone(), member_id, slot, was_selected, eval);
    }

    acc.kept_members
        .sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.id.cmp(&b.1.id)));
    normalize_group_member_indices(&group.id, &mut acc.out.bindings);

    group.members = acc.kept_members.into_iter().map(|(_, m)| m).collect();
    group.selected_member_id = acc.selected_member_id;
    match group.strategy {
        PolicyGroupStrategy::Select => {
            if group
                .selected_member_id
                .as_deref()
                .is_some_and(|sel| !acc.kept_member_ids.contains(sel))
            {
                group.selected_member_id = None;
            }
            if let Some(ref sel) = group.selected_member_id {
                retire_other_selected_markers(&group.id, Some(sel.as_str()), &mut acc.out.bindings);
            }
            group.blocked_reason = group.selected_member_id.is_none().then(|| {
                acc.selected_lost_reason
                    .or(group.blocked_reason)
                    .or(acc.any_unavailable_reason)
                    .unwrap_or(UnavailableReason::Missing)
            });
        }
        PolicyGroupStrategy::Fallback | PolicyGroupStrategy::UrlTest => {
            group.selected_member_id = None;
            group.blocked_reason = group.members.is_empty().then(|| {
                acc.any_unavailable_reason
                    .or(group.blocked_reason)
                    .unwrap_or(UnavailableReason::Missing)
            });
        }
    }
    Ok(())
}

fn higher_priority_reason(
    current: Option<UnavailableReason>,
    next: UnavailableReason,
) -> Option<UnavailableReason> {
    let rank = |r: UnavailableReason| match r {
        UnavailableReason::IdentityChanged => 3,
        UnavailableReason::UnsupportedChain => 2,
        UnavailableReason::Missing => 1,
        UnavailableReason::Excluded => 0,
    };
    match current {
        Some(prev) if rank(prev) >= rank(next) => Some(prev),
        _ => Some(next),
    }
}

fn apply_confirmation(
    confirmation: &IdentityConfirmation,
    current_revision: u64,
    index: &CatalogIndex<'_>,
    profiles: &mut [ReconcileProfileEntry],
    groups: &mut [PolicyGroup],
    out: &mut ReconcileOutputs,
) -> Result<(), PolicyError> {
    if confirmation.expected_revision != current_revision {
        return Err(PolicyError::Code(PolicyErrorCode::PolicyRevisionConflict));
    }
    match &confirmation.locator {
        BindingLocator::CustomRule { .. } | BindingLocator::ManagedRule { .. } => {
            find_rule_target_mut(profiles, &confirmation.locator)?;
        }
        BindingLocator::GroupMember { group_id, .. } => {
            find_group_mut(groups, group_id)?;
        }
    }

    let pending = out
        .bindings
        .get(&confirmation.locator)
        .and_then(|b| b.pending.as_ref())
        .ok_or(PolicyError::Code(PolicyErrorCode::PolicyIdentityChanged))?;
    if pending.candidate_server != confirmation.candidate_server
        || pending.candidate_identity_digest != confirmation.candidate_identity_digest
    {
        return Err(PolicyError::Code(PolicyErrorCode::PolicyIdentityChanged));
    }

    let (target_server, action) = match &confirmation.decision {
        ConfirmationDecision::AcceptCandidate => (
            &confirmation.candidate_server,
            ReconcileAction::ConfirmedAccepted,
        ),
        ConfirmationDecision::ReplaceWith { server } => {
            (server, ReconcileAction::ConfirmedReplaced)
        }
        ConfirmationDecision::Block => {
            out.bindings.remove(&confirmation.locator);
            out.unresolved_pending.remove(&confirmation.locator);
            match &confirmation.locator {
                BindingLocator::CustomRule { .. } | BindingLocator::ManagedRule { .. } => {
                    *find_rule_target_mut(profiles, &confirmation.locator)? = PolicyTarget::Block;
                }
                BindingLocator::GroupMember {
                    group_id,
                    member_id,
                } => {
                    let group = find_group_mut(groups, group_id)?;
                    group.members.retain(|m| m.id != *member_id);
                    if group.selected_member_id.as_deref() == Some(member_id.as_str()) {
                        group.selected_member_id = None;
                    }
                    match group.strategy {
                        PolicyGroupStrategy::Select if group.selected_member_id.is_none() => {
                            group.blocked_reason = Some(UnavailableReason::Missing);
                        }
                        PolicyGroupStrategy::Fallback | PolicyGroupStrategy::UrlTest => {
                            group.blocked_reason = group
                                .members
                                .is_empty()
                                .then_some(UnavailableReason::Missing);
                        }
                        PolicyGroupStrategy::Select => {}
                    }
                    normalize_group_member_indices(group_id, &mut out.bindings);
                }
            }
            out.outcomes.insert(
                confirmation.locator.clone(),
                BindingReconcileOutcome {
                    locator: confirmation.locator.clone(),
                    action: ReconcileAction::ConfirmedBlocked,
                    server: None,
                    unavailable_reason: None,
                    cache_invalidated: true,
                    label_updated: false,
                    requires_confirmation: false,
                },
            );
            return Ok(());
        }
    };

    if action == ReconcileAction::ConfirmedAccepted
        && out.unresolved_pending.contains(&confirmation.locator)
    {
        return Err(PolicyError::ReferenceMissing("server"));
    }

    let node = index
        .by_server
        .get(target_server)
        .copied()
        .ok_or(PolicyError::ReferenceMissing("server"))?;
    validate_catalog_node_eligibility(&node.as_catalog_node())?;
    if action == ReconcileAction::ConfirmedAccepted
        && node.identity_digest != confirmation.candidate_identity_digest
    {
        return Err(PolicyError::Code(PolicyErrorCode::PolicyIdentityChanged));
    }

    let was_selected = out
        .bindings
        .get(&confirmation.locator)
        .is_some_and(|b| b.was_selected);
    let member_index = out
        .bindings
        .get(&confirmation.locator)
        .and_then(|b| b.member_index);
    let mut final_was_selected = false;
    let mut next_index = None;
    let mut group_to_finalize: Option<(String, Option<String>)> = None;

    match &confirmation.locator {
        BindingLocator::CustomRule { .. } | BindingLocator::ManagedRule { .. } => {
            *find_rule_target_mut(profiles, &confirmation.locator)? = PolicyTarget::Server {
                server: node.server.clone(),
            };
        }
        BindingLocator::GroupMember {
            group_id,
            member_id,
        } => {
            let preserved_slot = match member_index {
                Some(slot) => slot,
                None => out
                    .bindings
                    .iter()
                    .filter_map(|(loc, b)| match loc {
                        BindingLocator::GroupMember { group_id: gid, .. } if gid == group_id => {
                            b.member_index
                        }
                        _ => None,
                    })
                    .max()
                    .map(|m| {
                        m.checked_add(1)
                            .ok_or(PolicyError::InvalidField("memberIndex"))
                    })
                    .transpose()?
                    .unwrap_or(0),
            };
            let group = find_group_mut(groups, group_id)?;
            if group
                .members
                .iter()
                .any(|m| m.id != *member_id && m.server == node.server)
            {
                return Err(PolicyError::InvalidField("members"));
            }
            if let Some(existing) = group.members.iter_mut().find(|m| m.id == *member_id) {
                existing.server = node.server.clone();
            } else {
                group.members.push(PolicyGroupMember {
                    id: member_id.clone(),
                    server: node.server.clone(),
                });
            }
            match group.strategy {
                PolicyGroupStrategy::Select => {
                    if was_selected && group.selected_member_id.is_none() {
                        group.selected_member_id = Some(member_id.clone());
                        group.blocked_reason = None;
                    }
                    final_was_selected =
                        group.selected_member_id.as_deref() == Some(member_id.as_str());
                }
                PolicyGroupStrategy::Fallback | PolicyGroupStrategy::UrlTest => {
                    if !group.members.is_empty() {
                        group.blocked_reason = None;
                    }
                }
            }
            next_index = Some(preserved_slot);
            group_to_finalize = Some((group_id.clone(), group.selected_member_id.clone()));
        }
    }

    out.unresolved_pending.remove(&confirmation.locator);
    out.bindings.insert(
        confirmation.locator.clone(),
        TrackedBinding {
            locator: confirmation.locator.clone(),
            evidence: node.to_evidence(),
            pending: None,
            was_selected: final_was_selected,
            member_index: next_index,
        },
    );
    if let Some((group_id, active_selected)) = group_to_finalize {
        if let Some(ref sel) = active_selected {
            retire_other_selected_markers(&group_id, Some(sel.as_str()), &mut out.bindings);
        }
        normalize_group_member_indices(&group_id, &mut out.bindings);
        let group = find_group_mut(groups, &group_id)?;
        sort_group_members_by_binding_order(group, &out.bindings);
    }
    out.outcomes.insert(
        confirmation.locator.clone(),
        BindingReconcileOutcome::bound(
            confirmation.locator.clone(),
            action,
            node.server.clone(),
            true,
            false,
        ),
    );
    Ok(())
}

fn find_rule_target_mut<'a>(
    profiles: &'a mut [ReconcileProfileEntry],
    locator: &BindingLocator,
) -> Result<&'a mut PolicyTarget, PolicyError> {
    let profile_id = match locator {
        BindingLocator::CustomRule { profile_id, .. }
        | BindingLocator::ManagedRule { profile_id, .. } => profile_id.as_str(),
        BindingLocator::GroupMember { .. } => return Err(PolicyError::InvalidField("locator")),
    };
    let profile = profiles
        .iter_mut()
        .find(|p| p.id == profile_id)
        .ok_or(PolicyError::ReferenceMissing("profileId"))?;
    match locator {
        BindingLocator::CustomRule { rule_id, .. } => profile
            .policy
            .rules
            .iter_mut()
            .find_map(|r| match r {
                PolicyRule::Custom { id, target, .. } if id == rule_id => Some(target),
                _ => None,
            })
            .ok_or(PolicyError::ReferenceMissing("ruleId")),
        BindingLocator::ManagedRule { source_id, .. } => profile
            .policy
            .rules
            .iter_mut()
            .find_map(|r| match r {
                PolicyRule::Managed {
                    source_id: sid,
                    target,
                } if sid == source_id => Some(target),
                _ => None,
            })
            .ok_or(PolicyError::ReferenceMissing("sourceId")),
        BindingLocator::GroupMember { .. } => unreachable!(),
    }
}

fn find_group_mut<'a>(
    groups: &'a mut [PolicyGroup],
    group_id: &str,
) -> Result<&'a mut PolicyGroup, PolicyError> {
    groups
        .iter_mut()
        .find(|g| g.id == group_id)
        .ok_or(PolicyError::ReferenceMissing("groupId"))
}

// ---------------------------------------------------------------------------
// Encrypted Backup v2 policy-graph validation, sanitization & remapping
// (PER_RULE_ROUTING_PLAN §§3.4, 3.7 F7, 4.5 PR 26)
// ---------------------------------------------------------------------------

pub(crate) const CATALOG_BACKUP_V2_VERSION: u32 = 2;
pub(crate) const MAX_BACKUP_BYTES: usize = 8 * 1024 * 1024;
const MAX_BACKUP_SOURCES: usize = 1_024;
const MAX_BACKUP_ROUTES: usize = 256;
const MAX_BACKUP_NODES: usize = 4_096;
const MAX_BACKUP_NAME_BYTES: usize = 1_024;
const MAX_BACKUP_URL_BYTES: usize = 16 * 1024;
const MAX_BACKUP_GROUP_OVERRIDES: usize = 256;

string_enum! {
    pub enum BackupSharingStatus {
        Eligible => "eligible",
        SharingDisabled => "sharing_disabled",
        SharingRefreshRequired => "sharing_refresh_required",
        Unconfirmed => "unconfirmed",
    }
}

string_enum! {
    pub enum BackupNodeFormat {
        XrayProfile => "xrayProfile",
        Telegram => "telegram",
    }
}

closed_struct! {
    pub struct BackupNodeV2 (RawBackupNodeV2) {
        pub id: String,
        pub name: String,
        pub format: BackupNodeFormat,
        #[serde(deserialize_with = "non_null_json_object")]
        pub config: Value,
        #[serde(default, skip_serializing_if = "Option::is_none", deserialize_with = "some_non_null_unique_map")]
        pub group_overrides: Option<BTreeMap<String, String>>,
        #[serde(default, skip_serializing_if = "Option::is_none", deserialize_with = "some_non_null")]
        pub ip_preference: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none", deserialize_with = "some_non_null")]
        pub provider_name: Option<String>,
        #[serde(default, skip_serializing_if = "is_false")]
        pub favorite: bool,
    }
}
redacted_debug!(BackupNodeV2, "BackupNodeV2([REDACTED], {:?})", |s| s.format);

closed_struct! {
    pub struct BackupSubscriptionV2 (RawBackupSubscriptionV2) {
        pub id: String,
        pub name: String,
        #[serde(default, skip_serializing_if = "Option::is_none", deserialize_with = "some_non_null")]
        pub url: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none", deserialize_with = "some_non_null")]
        pub share_link: Option<String>,
        pub nodes: Vec<BackupNodeV2>,
        #[serde(default, skip_serializing_if = "Option::is_none", deserialize_with = "some_non_null")]
        pub fallback_hosts: Option<Vec<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none", deserialize_with = "some_non_null_unique_map")]
        pub fetch_options: Option<BTreeMap<String, String>>,
        #[serde(default, skip_serializing_if = "is_false")]
        pub manual_routing: bool,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        pub hidden_nodes: Vec<BackupNodeV2>,
    }
}
redacted_debug!(
    BackupSubscriptionV2,
    "BackupSubscriptionV2([REDACTED], nodes={}, hidden={})",
    |s| s.nodes.len(),
    s.hidden_nodes.len()
);

closed_struct! {
    pub struct BackupRouteV2 (RawBackupRouteV2) {
        pub id: String,
        #[serde(deserialize_with = "non_null_json_object")]
        pub profile: Value,
        #[serde(default, skip_serializing_if = "Option::is_none", deserialize_with = "some_non_null_json_object")]
        pub provider_profile: Option<Value>,
        #[serde(default, skip_serializing_if = "Option::is_none", deserialize_with = "some_non_null")]
        pub provider_subscription_id: Option<String>,
        pub enabled: bool,
        pub edited: bool,
        #[serde(default, skip_serializing_if = "Option::is_none", deserialize_with = "some_non_null")]
        pub policy: Option<RoutingPolicy>,
    }
}
redacted_debug!(
    BackupRouteV2,
    "BackupRouteV2([REDACTED], enabled={}, edited={}, policy={})",
    |s| s.enabled,
    s.edited,
    s.policy.is_some()
);

closed_struct! {
    /// Closed normalized backup v2 catalog graph matching Go `share.CatalogBackupV2`.
    pub struct BackupCatalogV2 (RawBackupCatalogV2) {
        pub version: u32,
        #[serde(default)]
        pub subscriptions: Vec<BackupSubscriptionV2>,
        #[serde(default)]
        pub routes: Vec<BackupRouteV2>,
        #[serde(default, deserialize_with = "deserialize_unique_map")]
        pub assignments: BTreeMap<String, String>,
        #[serde(default, skip_serializing_if = "Option::is_none", deserialize_with = "some_non_null")]
        pub selected_node_id: Option<String>,
        #[serde(default)]
        pub policy_groups: Vec<PolicyGroup>,
    }
}
redacted_debug!(
    BackupCatalogV2,
    "BackupCatalogV2(v{}, subs={}, routes={}, groups={})",
    |s| s.version,
    s.subscriptions.len(),
    s.routes.len(),
    s.policy_groups.len()
);

closed_struct! {
    pub struct BackupExportNodeV2 (RawBackupExportNodeV2) {
        pub id: String,
        pub name: String,
        pub format: BackupNodeFormat,
        #[serde(deserialize_with = "non_null_json_object")]
        pub config: Value,
        #[serde(default, skip_serializing_if = "Option::is_none", deserialize_with = "some_non_null_unique_map")]
        pub group_overrides: Option<BTreeMap<String, String>>,
        #[serde(default, skip_serializing_if = "Option::is_none", deserialize_with = "some_non_null")]
        pub ip_preference: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none", deserialize_with = "some_non_null")]
        pub provider_name: Option<String>,
        #[serde(default, skip_serializing_if = "is_false")]
        pub favorite: bool,
        #[serde(default, rename = "hideURL", skip_serializing_if = "is_false")]
        pub hide_url: bool,
    }
}
redacted_debug!(
    BackupExportNodeV2,
    "BackupExportNodeV2([REDACTED], {:?}, hide={})",
    |s| s.format,
    s.hide_url
);

closed_struct! {
    pub struct BackupExportSubscriptionV2 (RawBackupExportSubscriptionV2) {
        pub id: String,
        pub name: String,
        #[serde(default, skip_serializing_if = "Option::is_none", deserialize_with = "some_non_null")]
        pub url: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none", deserialize_with = "some_non_null")]
        pub share_link: Option<String>,
        pub nodes: Vec<BackupExportNodeV2>,
        #[serde(default, skip_serializing_if = "Option::is_none", deserialize_with = "some_non_null")]
        pub fallback_hosts: Option<Vec<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none", deserialize_with = "some_non_null_unique_map")]
        pub fetch_options: Option<BTreeMap<String, String>>,
        #[serde(default, skip_serializing_if = "is_false")]
        pub manual_routing: bool,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        pub hidden_nodes: Vec<BackupExportNodeV2>,
        #[serde(default, rename = "hideURL", skip_serializing_if = "is_false")]
        pub hide_url: bool,
        #[serde(default, skip_serializing_if = "Option::is_none", deserialize_with = "some_non_null")]
        pub sharing_status: Option<BackupSharingStatus>,
        #[serde(default, skip_serializing_if = "Option::is_none", deserialize_with = "some_non_null")]
        pub confirmed: Option<bool>,
    }
}
redacted_debug!(
    BackupExportSubscriptionV2,
    "BackupExportSubscriptionV2([REDACTED], nodes={}, hidden={}, hide={})",
    |s| s.nodes.len(),
    s.hidden_nodes.len(),
    s.hide_url
);

closed_struct! {
    pub struct BackupExportRouteV2 (RawBackupExportRouteV2) {
        pub id: String,
        #[serde(deserialize_with = "non_null_json_object")]
        pub profile: Value,
        #[serde(default, skip_serializing_if = "Option::is_none", deserialize_with = "some_non_null_json_object")]
        pub provider_profile: Option<Value>,
        #[serde(default, skip_serializing_if = "Option::is_none", deserialize_with = "some_non_null")]
        pub provider_subscription_id: Option<String>,
        pub enabled: bool,
        pub edited: bool,
        #[serde(default, skip_serializing_if = "Option::is_none", deserialize_with = "some_non_null")]
        pub policy: Option<RoutingPolicy>,
        #[serde(default, rename = "hideURL", skip_serializing_if = "is_false")]
        pub hide_url: bool,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        pub derived_from_subscription_ids: Vec<String>,
    }
}
redacted_debug!(
    BackupExportRouteV2,
    "BackupExportRouteV2([REDACTED], hide={}, deps={})",
    |s| s.hide_url,
    s.derived_from_subscription_ids.len()
);

closed_struct! {
    /// Pre-sanitization catalog graph input carrying local source sharing/eligibility metadata.
    pub struct BackupExportCatalogV2 (RawBackupExportCatalogV2) {
        pub version: u32,
        #[serde(default)]
        pub subscriptions: Vec<BackupExportSubscriptionV2>,
        #[serde(default)]
        pub routes: Vec<BackupExportRouteV2>,
        #[serde(default, deserialize_with = "deserialize_unique_map")]
        pub assignments: BTreeMap<String, String>,
        #[serde(default, skip_serializing_if = "Option::is_none", deserialize_with = "some_non_null")]
        pub selected_node_id: Option<String>,
        #[serde(default)]
        pub policy_groups: Vec<PolicyGroup>,
    }
}
redacted_debug!(
    BackupExportCatalogV2,
    "BackupExportCatalogV2(v{}, subs={}, routes={}, groups={})",
    |s| s.version,
    s.subscriptions.len(),
    s.routes.len(),
    s.policy_groups.len()
);

#[derive(Clone, Copy, Default, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct BackupExclusionCounts {
    pub total_excluded_sources: usize,
    pub sharing_disabled_sources: usize,
    pub sharing_refresh_required_sources: usize,
    pub unconfirmed_sources: usize,
    pub excluded_nodes: usize,
    pub excluded_hidden_nodes: usize,
    pub excluded_routes: usize,
    pub excluded_assignments: usize,
    pub unavailable_targets: usize,
    pub removed_group_members: usize,
    pub blocked_manual_groups: usize,
    pub retained_empty_groups: usize,
    pub dropped_empty_groups: usize,
    pub cleared_selection: bool,
}

#[derive(Clone, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct BackupSanitizeReply {
    pub version: u32,
    pub catalog: BackupCatalogV2,
    pub excluded: BackupExclusionCounts,
}
redacted_debug!(
    BackupSanitizeReply,
    "BackupSanitizeReply(v{}, {:?}, {:?})",
    |s| s.version,
    s.catalog,
    s.excluded
);

#[derive(Clone, Copy, Default, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct BackupRepairSummary {
    pub unavailable_targets: usize,
    pub blocked_manual_groups: usize,
    pub empty_groups: usize,
}

#[derive(Clone, Default, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct BackupIdRemap {
    pub subscriptions: BTreeMap<String, String>,
    pub nodes: BTreeMap<String, String>,
    pub routes: BTreeMap<String, String>,
    pub policy_groups: BTreeMap<String, String>,
    pub group_members: BTreeMap<String, BTreeMap<String, String>>,
    pub rules: BTreeMap<String, BTreeMap<String, String>>,
    pub server_remaps: Vec<ServerIdRemap>,
}
redacted_debug!(
    BackupIdRemap,
    "BackupIdRemap(subs={}, nodes={}, routes={}, groups={})",
    |s| s.subscriptions.len(),
    s.nodes.len(),
    s.routes.len(),
    s.policy_groups.len()
);

#[derive(Clone, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct BackupRestoreReply {
    pub version: u32,
    pub catalog: BackupCatalogV2,
    pub remap: BackupIdRemap,
    pub repair: BackupRepairSummary,
}
redacted_debug!(
    BackupRestoreReply,
    "BackupRestoreReply(v{}, {:?}, {:?})",
    |s| s.version,
    s.catalog,
    s.repair
);

fn some_non_null_unique_map<'de, D: Deserializer<'de>>(
    d: D,
) -> Result<Option<BTreeMap<String, String>>, D::Error> {
    deserialize_unique_map(d).map(Some)
}

fn check_backup_id(value: &str, field: &'static str) -> Result<(), PolicyError> {
    let ok = !value.is_empty()
        && value.len() <= 128
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-');
    ok.then_some(()).ok_or(PolicyError::InvalidField(field))
}

fn check_backup_header(
    version: u32,
    subs: usize,
    routes: usize,
    groups: usize,
    cap: u32,
) -> Result<(), PolicyError> {
    if cap > POLICY_GROUP_IMPORT_V1 {
        return Err(PolicyError::UnsupportedVersion {
            field: "policyGroupImportVersion",
            version: cap,
        });
    }
    if version != CATALOG_BACKUP_V2_VERSION {
        return Err(PolicyError::UnsupportedVersion {
            field: "version",
            version,
        });
    }
    ensure_limit("subscriptions", subs, MAX_BACKUP_SOURCES)?;
    ensure_limit("routes", routes, MAX_BACKUP_ROUTES)?;
    ensure_limit("policyGroups", groups, MAX_POLICY_GROUPS)
}

fn parse_strict_backup_json<T: for<'de> Deserialize<'de>>(raw: &[u8]) -> Result<T, PolicyError> {
    ensure_limit("backupBytes", raw.len(), MAX_BACKUP_BYTES)?;
    let unique: UniqueJsonValue =
        serde_json::from_slice(raw).map_err(|_| PolicyError::InvalidField("backup"))?;
    if has_duplicate_folded_keys(&unique.0) {
        return Err(PolicyError::InvalidField("backup"));
    }
    serde_json::from_slice(raw).map_err(|_| PolicyError::InvalidField("backup"))
}

fn valid_fetch_host(host: &str) -> bool {
    if host.is_empty()
        || host.len() > 253
        || !host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b".-:[]".contains(&b))
    {
        return false;
    }
    // Host-only: reject explicit ports (unless IPv6 literal in brackets).
    if host.contains(':') && !(host.starts_with('[') && host.ends_with(']')) {
        return false;
    }
    let Ok(u) = url::Url::parse(&format!("https://{host}")) else {
        return false;
    };
    u.port().is_none()
        && u.username().is_empty()
        && u.password().is_none()
        && u.path() == "/"
        && u.query().is_none()
        && u.fragment().is_none()
        && u.host_str().is_some_and(|h| h.eq_ignore_ascii_case(host))
}

fn valid_fetch_range(value: &str, low: u32, high: u32) -> bool {
    let parts: Vec<&str> = value.split('-').collect();
    if parts.is_empty() || parts.len() > 2 {
        return false;
    }
    let parse = |s: &str| -> Option<u32> {
        (!s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()))
            .then(|| s.parse::<u32>().ok())
            .flatten()
            .filter(|n| (low..=high).contains(n))
    };
    let Some(a) = parse(parts[0]) else {
        return false;
    };
    let b = if parts.len() == 2 {
        let Some(b) = parse(parts[1]) else {
            return false;
        };
        b
    } else {
        a
    };
    b >= a
}

fn validate_backup_sub_meta(sub: &mut BackupSubscriptionV2) -> Result<(), PolicyError> {
    if sub.name.len() > MAX_BACKUP_NAME_BYTES {
        return Err(PolicyError::InvalidField("subscriptionName"));
    }
    if sub.url.as_deref() == Some("") {
        sub.url = None;
    }
    let mut url_scheme: Option<String> = None;
    if let Some(u) = &sub.url {
        let parsed = url::Url::parse(u).map_err(|_| PolicyError::InvalidField("url"))?;
        if u.len() > MAX_BACKUP_URL_BYTES
            || u.bytes().any(|b| matches!(b, b'\r' | b'\n' | 0))
            || !matches!(parsed.scheme(), "http" | "https")
            || parsed.host_str().is_none()
            || parsed.port() == Some(0)
            || !parsed.username().is_empty()
            || parsed.password().is_some()
            || parsed.fragment().is_some()
        {
            return Err(PolicyError::InvalidField("url"));
        }
        url_scheme = Some(parsed.scheme().to_owned());
    }
    if sub.share_link.as_deref() == Some("") {
        sub.share_link = None;
    }
    if let Some(link) = &sub.share_link {
        let normalized = crate::client_input::normalize_client_input(link)
            .map_err(|_| PolicyError::InvalidField("shareLink"))?;
        if Some(normalized.text.as_str()) != sub.url.as_deref() {
            return Err(PolicyError::InvalidField("shareLink"));
        }
    }
    if sub.fallback_hosts.as_ref().is_some_and(Vec::is_empty) {
        sub.fallback_hosts = None;
    }
    if let Some(hosts) = &sub.fallback_hosts
        && (hosts.len() > 8 || hosts.iter().any(|h| !valid_fetch_host(h)))
    {
        return Err(PolicyError::InvalidField("fallbackHosts"));
    }
    if sub.fetch_options.as_ref().is_some_and(BTreeMap::is_empty) {
        sub.fetch_options = None;
    }
    if let Some(opts) = &sub.fetch_options {
        let (mut connect_addr, mut http_host, mut frag_len, mut frag_int) = ("", "", "", "");
        for (k, v) in opts {
            match k.as_str() {
                "userAgent" => {
                    if v.len() > 256 || v.bytes().any(|b| matches!(b, b'\r' | b'\n' | 0)) {
                        return Err(PolicyError::InvalidField("fetchOptions"));
                    }
                }
                "connectAddress" => {
                    if !v.is_empty() && !valid_fetch_host(v) {
                        return Err(PolicyError::InvalidField("fetchOptions"));
                    }
                    connect_addr = v.as_str();
                }
                "httpHost" => {
                    if !v.is_empty() && !valid_fetch_host(v) {
                        return Err(PolicyError::InvalidField("fetchOptions"));
                    }
                    http_host = v.as_str();
                }
                "fragmentLength" => frag_len = v.as_str(),
                "fragmentInterval" => frag_int = v.as_str(),
                "refreshHours"
                    if !v.is_empty()
                        && !v.starts_with('0')
                        && v.bytes().all(|b| b.is_ascii_digit())
                        && v.parse::<u16>().is_ok_and(|h| (1..=168).contains(&h)) => {}
                _ => return Err(PolicyError::InvalidField("fetchOptions")),
            }
        }
        if !frag_len.is_empty() {
            if !valid_fetch_range(frag_len, 1, 65535) || !valid_fetch_range(frag_int, 0, 1000) {
                return Err(PolicyError::InvalidField("fetchOptions"));
            }
        } else if !frag_int.is_empty() {
            return Err(PolicyError::InvalidField("fetchOptions"));
        }
        if (!connect_addr.is_empty() || !http_host.is_empty() || !frag_len.is_empty())
            && url_scheme.as_deref().is_some_and(|s| s != "https")
        {
            return Err(PolicyError::InvalidField("fetchOptions"));
        }
    }
    Ok(())
}

fn decode_hex_bytes(s: &str) -> Option<Vec<u8>> {
    if !s.len().is_multiple_of(2) {
        return None;
    }
    let mut out = Vec::with_capacity(s.len() / 2);
    for pair in s.as_bytes().as_chunks::<2>().0 {
        let hi = (pair[0] as char).to_digit(16)?;
        let lo = (pair[1] as char).to_digit(16)?;
        out.push(((hi << 4) | lo) as u8);
    }
    Some(out)
}

fn go_query_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(b as char);
            }
            b' ' => out.push('+'),
            _ => {
                const HEX: &[u8; 16] = b"0123456789ABCDEF";
                out.push('%');
                out.push(HEX[(b >> 4) as usize] as char);
                out.push(HEX[(b & 0xf) as usize] as char);
            }
        }
    }
    out
}

fn canonical_telegram_proxy_url(text: &str) -> Option<String> {
    if !text.starts_with("tg://proxy?") {
        return None;
    }
    let u = url::Url::parse(text).ok()?;
    if u.scheme() != "tg"
        || u.host_str() != Some("proxy")
        || !u.path().is_empty()
        || !u.username().is_empty()
        || u.password().is_some()
        || u.fragment().is_some()
    {
        return None;
    }
    let raw_query = u.query()?;
    if raw_query.is_empty() || raw_query.contains(';') {
        return None;
    }
    let mut params: BTreeMap<String, String> = BTreeMap::new();
    for (k, v) in url::form_urlencoded::parse(raw_query.as_bytes()) {
        if params.insert(k.into_owned(), v.into_owned()).is_some() {
            return None;
        }
    }
    if params.len() != 3 {
        return None;
    }
    let server = params.get("server")?;
    let port_raw = params.get("port")?;
    let secret_raw = params.get("secret")?;
    if server.is_empty()
        || server.len() > 253
        || server.bytes().any(|b| b" /?#@\r\n\t".contains(&b))
    {
        return None;
    }
    if port_raw.is_empty()
        || !port_raw.bytes().all(|b| b.is_ascii_digit())
        || port_raw.parse::<u16>().ok().is_none_or(|p| p == 0)
    {
        return None;
    }
    let secret = decode_hex_bytes(secret_raw)?;
    let valid_secret = secret.len() == 16
        || (secret.len() == 17 && secret[0] == 0xdd)
        || (secret.len() > 17 && secret[0] == 0xee);
    if !valid_secret {
        return None;
    }
    Some(format!(
        "tg://proxy?port={}&secret={}&server={}",
        go_query_escape(port_raw),
        go_query_escape(secret_raw),
        go_query_escape(server)
    ))
}

fn validate_backup_node(
    node: &mut BackupNodeV2,
    seen_nodes: &mut BTreeSet<String>,
    cap: u32,
) -> Result<(), PolicyError> {
    check_backup_id(&node.id, "nodeId")?;
    ensure_limit("nodes", seen_nodes.len() + 1, MAX_BACKUP_NODES)?;
    if !seen_nodes.insert(node.id.clone())
        || node.name.len() > MAX_BACKUP_NAME_BYTES
        || node
            .provider_name
            .as_deref()
            .is_some_and(|n| n.len() > MAX_BACKUP_NAME_BYTES)
    {
        return Err(PolicyError::InvalidField("node"));
    }
    if node.provider_name.as_deref() == Some("") {
        node.provider_name = None;
    }
    if node.ip_preference.as_deref() == Some("") {
        node.ip_preference = None;
    }
    if let Some(pref) = &node.ip_preference
        && (node.format != BackupNodeFormat::XrayProfile
            || !matches!(pref.as_str(), "automatic" | "ipv4" | "ipv6"))
    {
        return Err(PolicyError::InvalidField("ipPreference"));
    }
    if node
        .group_overrides
        .as_ref()
        .is_some_and(BTreeMap::is_empty)
    {
        node.group_overrides = None;
    }
    if let Some(overrides) = &node.group_overrides {
        ensure_limit(
            "groupOverrides",
            overrides.len(),
            MAX_BACKUP_GROUP_OVERRIDES,
        )?;
        if overrides
            .iter()
            .any(|(k, v)| k.len() > MAX_BACKUP_NAME_BYTES || v.len() > MAX_BACKUP_NAME_BYTES)
        {
            return Err(PolicyError::InvalidField("groupOverrides"));
        }
    }
    if has_duplicate_folded_keys(&node.config) || !node.config.is_object() {
        return Err(PolicyError::InvalidField("config"));
    }
    match node.format {
        BackupNodeFormat::XrayProfile => {
            node.config = validate_and_project_xray_config(&node.config, cap)?;
        }
        BackupNodeFormat::Telegram => {
            let cfg = node
                .config
                .as_object()
                .ok_or(PolicyError::InvalidField("config"))?;
            if cfg.len() != 1 {
                return Err(PolicyError::InvalidField("config"));
            }
            let raw_url = cfg
                .get("url")
                .and_then(Value::as_str)
                .ok_or(PolicyError::InvalidField("config"))?;
            let canonical =
                canonical_telegram_proxy_url(raw_url).ok_or(PolicyError::InvalidField("config"))?;
            node.config = json!({ "url": canonical });
        }
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn validate_route_entry(
    route_id: &str,
    profile: &mut Value,
    provider_sub: Option<&String>,
    provider_profile: Option<&mut Value>,
    policy: Option<&RoutingPolicy>,
    sub_ids: &BTreeSet<String>,
    route_ids: &mut BTreeSet<String>,
    catalog: &PolicyCatalogContext,
) -> Result<BTreeSet<String>, PolicyError> {
    check_backup_id(route_id, "routeId")?;
    if !route_ids.insert(route_id.to_owned()) {
        return Err(PolicyError::InvalidField("routeId"));
    }
    match (provider_sub, provider_profile) {
        (Some(psub), Some(pprof)) => {
            if !sub_ids.contains(psub) {
                return Err(PolicyError::ReferenceMissing("providerSubscriptionId"));
            }
            let (proj, _) = validate_and_project_happ_profile(pprof)?;
            *pprof = proj;
        }
        (None, None) => {}
        _ => return Err(PolicyError::InvalidField("providerProfile")),
    }
    let (proj_profile, managed) = validate_and_project_happ_profile(profile)?;
    *profile = proj_profile;
    let profile_order = match profile.as_object().and_then(|o| o.get("RouteOrder")) {
        None => None,
        Some(v) => {
            let s = v.as_str().ok_or(PolicyError::InvalidField("RouteOrder"))?;
            Some(
                serde_json::from_value::<RouteOrder>(Value::String(s.to_owned()))
                    .map_err(|_| PolicyError::InvalidField("RouteOrder"))?,
            )
        }
    };
    let Some(policy) = policy else {
        return Ok(BTreeSet::new());
    };
    policy.validate_in_catalog(ValidationMode::TrustedRepair, catalog, &managed)?;
    if let Some(expected) = profile_order
        && policy.route_order() != Some(expected)
    {
        return Err(PolicyError::InvalidField("RouteOrder"));
    }
    Ok(policy
        .referenced_groups()
        .into_iter()
        .map(str::to_owned)
        .collect())
}

/// Strictly decodes, validates, and normalizes a raw JSON `BackupCatalogV2`.
pub fn parse_backup_catalog_v2(
    raw: &[u8],
    policy_group_import_version: u32,
) -> Result<BackupCatalogV2, PolicyError> {
    if policy_group_import_version > POLICY_GROUP_IMPORT_V1 {
        return Err(PolicyError::UnsupportedVersion {
            field: "policyGroupImportVersion",
            version: policy_group_import_version,
        });
    }
    let parsed: BackupCatalogV2 = parse_strict_backup_json(raw)?;
    validate_backup_catalog_v2(&parsed, policy_group_import_version)
}

/// Validates and normalizes a closed `BackupCatalogV2` graph matching Go's exact contract.
pub fn validate_backup_catalog_v2(
    input: &BackupCatalogV2,
    policy_group_import_version: u32,
) -> Result<BackupCatalogV2, PolicyError> {
    check_backup_header(
        input.version,
        input.subscriptions.len(),
        input.routes.len(),
        input.policy_groups.len(),
        policy_group_import_version,
    )?;
    let mut out = input.clone();
    let (mut sub_ids, mut node_ids, mut route_ids, mut selectable) = (
        BTreeSet::new(),
        BTreeSet::new(),
        BTreeSet::new(),
        BTreeSet::new(),
    );
    let mut catalog_nodes = BTreeMap::new();
    for sub in &mut out.subscriptions {
        check_backup_id(&sub.id, "subscriptionId")?;
        if !sub_ids.insert(sub.id.clone()) {
            return Err(PolicyError::InvalidField("subscriptionId"));
        }
        ensure_limit(
            "nodes",
            sub.nodes.len().saturating_add(sub.hidden_nodes.len()),
            MAX_BACKUP_NODES,
        )?;
        validate_backup_sub_meta(sub)?;
        for node in &mut sub.nodes {
            validate_backup_node(node, &mut node_ids, policy_group_import_version)?;
            let eligibility = if node.format == BackupNodeFormat::XrayProfile {
                selectable.insert(node.id.clone());
                NodeEligibility::Eligible
            } else {
                NodeEligibility::Ineligible
            };
            catalog_nodes.insert(
                ServerRef {
                    subscription_id: sub.id.clone(),
                    node_id: node.id.clone(),
                },
                CatalogNode {
                    hidden: false,
                    eligibility,
                },
            );
        }
        for node in &mut sub.hidden_nodes {
            validate_backup_node(node, &mut node_ids, policy_group_import_version)?;
            catalog_nodes.insert(
                ServerRef {
                    subscription_id: sub.id.clone(),
                    node_id: node.id.clone(),
                },
                CatalogNode {
                    hidden: true,
                    eligibility: NodeEligibility::Eligible,
                },
            );
        }
    }
    for group in &mut out.policy_groups {
        group.normalize();
    }
    let policy_ctx = PolicyCatalogContext::from_nodes_and_groups(
        catalog_nodes,
        out.policy_groups.clone(),
        ValidationMode::TrustedRepair,
    )?;
    let mut referenced_groups = BTreeSet::new();
    for route in &mut out.routes {
        referenced_groups.extend(validate_route_entry(
            &route.id,
            &mut route.profile,
            route.provider_subscription_id.as_ref(),
            route.provider_profile.as_mut(),
            route.policy.as_ref(),
            &sub_ids,
            &mut route_ids,
            &policy_ctx,
        )?);
    }
    if out
        .policy_groups
        .iter()
        .any(|g| g.members.is_empty() && !referenced_groups.contains(&g.id))
    {
        return Err(PolicyError::Code(PolicyErrorCode::PolicyGroupEmpty));
    }
    if out
        .assignments
        .iter()
        .any(|(s, r)| !sub_ids.contains(s) || !route_ids.contains(r))
    {
        return Err(PolicyError::ReferenceMissing("assignments"));
    }
    if let Some(sel) = &out.selected_node_id
        && (sel.is_empty() || !selectable.contains(sel))
    {
        return Err(PolicyError::ReferenceMissing("selectedNodeId"));
    }
    let serialized_len = serde_json::to_vec(&out)
        .map_err(|_| PolicyError::InvalidField("backup"))?
        .len();
    ensure_limit("backupBytes", serialized_len, MAX_BACKUP_BYTES)?;
    Ok(out)
}

fn export_source_exclusion(sub: &BackupExportSubscriptionV2) -> Option<BackupSharingStatus> {
    if sub.hide_url
        || sub.sharing_status == Some(BackupSharingStatus::SharingDisabled)
        || sub.nodes.iter().any(|n| n.hide_url)
        || sub.hidden_nodes.iter().any(|n| n.hide_url)
    {
        return Some(BackupSharingStatus::SharingDisabled);
    }
    if sub.sharing_status == Some(BackupSharingStatus::SharingRefreshRequired) {
        return Some(BackupSharingStatus::SharingRefreshRequired);
    }
    if sub.sharing_status == Some(BackupSharingStatus::Unconfirmed)
        || sub.confirmed == Some(false)
        || (sub.url.as_deref().is_some_and(|u| !u.is_empty())
            && sub.confirmed.is_none()
            && sub.sharing_status.is_none())
    {
        return Some(BackupSharingStatus::Unconfirmed);
    }
    None
}

/// Strictly decodes and sanitizes raw pre-export backup v2 JSON into a normalized eligible
/// [`BackupCatalogV2`] plus local [`BackupExclusionCounts`] (never placed inside the catalog).
pub fn parse_and_sanitize_backup_v2(
    raw: &[u8],
    policy_group_import_version: u32,
) -> Result<BackupSanitizeReply, PolicyError> {
    if policy_group_import_version > POLICY_GROUP_IMPORT_V1 {
        return Err(PolicyError::UnsupportedVersion {
            field: "policyGroupImportVersion",
            version: policy_group_import_version,
        });
    }
    let parsed: BackupExportCatalogV2 = parse_strict_backup_json(raw)?;
    sanitize_backup_catalog_v2(&parsed, policy_group_import_version)
}

/// Sanitizes a typed pre-export backup v2 catalog graph matching Go `SanitizeCatalogBackupV2`.
pub fn sanitize_backup_catalog_v2(
    input: &BackupExportCatalogV2,
    policy_group_import_version: u32,
) -> Result<BackupSanitizeReply, PolicyError> {
    check_backup_header(
        input.version,
        input.subscriptions.len(),
        input.routes.len(),
        input.policy_groups.len(),
        policy_group_import_version,
    )?;
    let (mut all_subs, mut all_nodes, mut all_routes) =
        (BTreeSet::new(), BTreeSet::new(), BTreeSet::new());
    let (mut all_catalog_nodes, mut selectable_owner, mut excluded_subs) =
        (BTreeMap::new(), BTreeMap::new(), BTreeSet::new());
    let mut counts = BackupExclusionCounts::default();
    for sub in &input.subscriptions {
        check_backup_id(&sub.id, "subscriptionId")?;
        if !all_subs.insert(sub.id.clone()) || sub.name.len() > MAX_BACKUP_NAME_BYTES {
            return Err(PolicyError::InvalidField("subscriptionId"));
        }
        ensure_limit(
            "nodes",
            sub.nodes.len().saturating_add(sub.hidden_nodes.len()),
            MAX_BACKUP_NODES,
        )?;
        if let Some(reason) = export_source_exclusion(sub) {
            excluded_subs.insert(sub.id.clone());
            counts.total_excluded_sources += 1;
            match reason {
                BackupSharingStatus::SharingDisabled => counts.sharing_disabled_sources += 1,
                BackupSharingStatus::SharingRefreshRequired => {
                    counts.sharing_refresh_required_sources += 1
                }
                BackupSharingStatus::Unconfirmed => counts.unconfirmed_sources += 1,
                BackupSharingStatus::Eligible => {}
            }
            counts.excluded_nodes += sub.nodes.len();
            counts.excluded_hidden_nodes += sub.hidden_nodes.len();
        }
        for (node, hidden) in sub
            .nodes
            .iter()
            .map(|n| (n, false))
            .chain(sub.hidden_nodes.iter().map(|n| (n, true)))
        {
            check_backup_id(&node.id, "nodeId")?;
            ensure_limit("nodes", all_nodes.len() + 1, MAX_BACKUP_NODES)?;
            if !all_nodes.insert(node.id.clone())
                || node.name.len() > MAX_BACKUP_NAME_BYTES
                || node
                    .provider_name
                    .as_deref()
                    .is_some_and(|n| n.len() > MAX_BACKUP_NAME_BYTES)
                || !node.config.is_object()
            {
                return Err(PolicyError::InvalidField("node"));
            }
            let eligibility = if node.format == BackupNodeFormat::XrayProfile {
                if !hidden {
                    selectable_owner.insert(node.id.clone(), sub.id.clone());
                }
                NodeEligibility::Eligible
            } else {
                NodeEligibility::Ineligible
            };
            all_catalog_nodes.insert(
                ServerRef {
                    subscription_id: sub.id.clone(),
                    node_id: node.id.clone(),
                },
                CatalogNode {
                    hidden,
                    eligibility,
                },
            );
        }
    }
    let mut normalized_groups = input.policy_groups.clone();
    for g in &mut normalized_groups {
        g.normalize();
    }
    let full_ctx = PolicyCatalogContext::from_nodes_and_groups(
        all_catalog_nodes,
        normalized_groups.clone(),
        ValidationMode::TrustedRepair,
    )?;
    let mut excluded_routes = BTreeSet::new();
    for route in &input.routes {
        let mut prof_copy = route.profile.clone();
        let mut pprof_copy = route.provider_profile.clone();
        validate_route_entry(
            &route.id,
            &mut prof_copy,
            route.provider_subscription_id.as_ref(),
            pprof_copy.as_mut(),
            route.policy.as_ref(),
            &all_subs,
            &mut all_routes,
            &full_ctx,
        )?;
        let mut is_excluded = route.hide_url
            || route
                .provider_subscription_id
                .as_ref()
                .is_some_and(|s| excluded_subs.contains(s));
        for dep in &route.derived_from_subscription_ids {
            check_backup_id(dep, "derivedFromSubscriptionIds")?;
            if !all_subs.contains(dep) {
                return Err(PolicyError::ReferenceMissing("derivedFromSubscriptionIds"));
            }
            is_excluded |= excluded_subs.contains(dep);
        }
        if is_excluded {
            excluded_routes.insert(route.id.clone());
            counts.excluded_routes += 1;
        }
    }
    if input
        .assignments
        .iter()
        .any(|(s, r)| !all_subs.contains(s) || !all_routes.contains(r))
    {
        return Err(PolicyError::ReferenceMissing("assignments"));
    }
    if let Some(sel) = &input.selected_node_id {
        let owner = selectable_owner
            .get(sel)
            .ok_or(PolicyError::ReferenceMissing("selectedNodeId"))?;
        counts.cleared_selection = excluded_subs.contains(owner);
    }

    let strip_node = |n: BackupExportNodeV2| BackupNodeV2 {
        id: n.id,
        name: n.name,
        format: n.format,
        config: n.config,
        group_overrides: n.group_overrides,
        ip_preference: n.ip_preference,
        provider_name: n.provider_name,
        favorite: n.favorite,
    };
    let subscriptions = input
        .subscriptions
        .iter()
        .filter(|s| !excluded_subs.contains(&s.id))
        .cloned()
        .map(|s| BackupSubscriptionV2 {
            id: s.id,
            name: s.name,
            url: s.url,
            share_link: s.share_link,
            nodes: s.nodes.into_iter().map(strip_node).collect(),
            fallback_hosts: s.fallback_hosts,
            fetch_options: s.fetch_options,
            manual_routing: s.manual_routing,
            hidden_nodes: s.hidden_nodes.into_iter().map(strip_node).collect(),
        })
        .collect();

    let (mut referenced_by_retained, mut routes) = (BTreeSet::new(), Vec::new());
    for route in input
        .routes
        .iter()
        .filter(|r| !excluded_routes.contains(&r.id))
    {
        let mut policy = route.policy.clone();
        for target in policy
            .iter_mut()
            .flat_map(|p| &mut p.rules)
            .filter_map(PolicyRule::target_mut)
        {
            match target {
                PolicyTarget::Server { server }
                    if excluded_subs.contains(&server.subscription_id) =>
                {
                    *target = PolicyTarget::Unavailable {
                        reason: UnavailableReason::Excluded,
                    };
                    counts.unavailable_targets += 1;
                }
                PolicyTarget::Group { group_id } => {
                    referenced_by_retained.insert(group_id.clone());
                }
                _ => {}
            }
        }
        routes.push(BackupRouteV2 {
            id: route.id.clone(),
            profile: route.profile.clone(),
            provider_profile: route.provider_profile.clone(),
            provider_subscription_id: route.provider_subscription_id.clone(),
            enabled: route.enabled,
            edited: route.edited,
            policy,
        });
    }

    let mut policy_groups = Vec::new();
    for mut group in normalized_groups {
        let (mut kept, mut removed_any, mut selected_removed) =
            (Vec::with_capacity(group.members.len()), false, false);
        for member in group.members {
            if excluded_subs.contains(&member.server.subscription_id) {
                counts.removed_group_members += 1;
                removed_any = true;
                selected_removed |= group.strategy == PolicyGroupStrategy::Select
                    && group.selected_member_id.as_deref() == Some(member.id.as_str());
                continue;
            }
            kept.push(member);
        }
        group.members = kept;
        if selected_removed {
            group.selected_member_id = None;
            group.blocked_reason = Some(UnavailableReason::Excluded);
        }
        if group.members.is_empty() {
            if !referenced_by_retained.contains(&group.id) {
                counts.dropped_empty_groups += 1;
                continue;
            }
            if removed_any {
                group.blocked_reason = Some(UnavailableReason::Excluded);
            } else if group.strategy == PolicyGroupStrategy::Select
                && group.blocked_reason.is_none()
            {
                group.blocked_reason = Some(UnavailableReason::Missing);
            }
            counts.retained_empty_groups += 1;
        }
        if selected_removed {
            counts.blocked_manual_groups += 1;
        }
        policy_groups.push(group);
    }

    let mut assignments = BTreeMap::new();
    for (sub_id, route_id) in &input.assignments {
        if excluded_subs.contains(sub_id) || excluded_routes.contains(route_id) {
            counts.excluded_assignments += 1;
        } else {
            assignments.insert(sub_id.clone(), route_id.clone());
        }
    }
    let catalog = validate_backup_catalog_v2(
        &BackupCatalogV2 {
            version: CATALOG_BACKUP_V2_VERSION,
            subscriptions,
            routes,
            assignments,
            selected_node_id: (!counts.cleared_selection)
                .then(|| input.selected_node_id.clone())
                .flatten(),
            policy_groups,
        },
        policy_group_import_version,
    )?;
    Ok(BackupSanitizeReply {
        version: CATALOG_BACKUP_V2_VERSION,
        catalog,
        excluded: counts,
    })
}

/// Two-pass restore remapping on a validated [`BackupCatalogV2`]: Pass 1 allocates fresh disjoint IDs;
/// Pass 2 rewrites all entity IDs and references in place, never recovering lost rules by name.
pub fn remap_backup_catalog_v2<F: FnMut() -> String>(
    input: &BackupCatalogV2,
    policy_group_import_version: u32,
    mut alloc_id: F,
) -> Result<BackupRestoreReply, PolicyError> {
    let mut out = validate_backup_catalog_v2(input, policy_group_import_version)?;
    for route in &mut out.routes {
        if let Some(policy) = &route.policy
            && let Some(order) = policy.route_order()
        {
            crate::policy_edit::write_into_profile(policy, order, &mut route.profile);
        }
    }
    let mut forbidden = BTreeSet::new();
    for sub in &out.subscriptions {
        forbidden.insert(sub.id.clone());
        forbidden.extend(
            sub.nodes
                .iter()
                .chain(&sub.hidden_nodes)
                .map(|n| n.id.clone()),
        );
    }
    for r in &out.routes {
        forbidden.insert(r.id.clone());
        for rule in r.policy.iter().flat_map(|p| &p.rules) {
            if let PolicyRule::Custom { id, .. } = rule {
                forbidden.insert(id.clone());
            }
        }
    }
    for g in &out.policy_groups {
        forbidden.insert(g.id.clone());
        forbidden.extend(g.members.iter().map(|m| m.id.clone()));
    }
    let mut allocated = BTreeSet::new();
    let mut next_fresh = || -> Result<String, PolicyError> {
        for _ in 0..16 {
            let id = alloc_id();
            if check_backup_id(&id, "id").is_ok()
                && !forbidden.contains(&id)
                && allocated.insert(id.clone())
            {
                return Ok(id);
            }
        }
        Err(PolicyError::InvalidField("id"))
    };

    // Pass 1: allocate fresh disjoint IDs.
    let mut remap = BackupIdRemap::default();
    for sub in &out.subscriptions {
        let new_sub = next_fresh()?;
        remap.subscriptions.insert(sub.id.clone(), new_sub.clone());
        for n in &sub.nodes {
            let new_node = next_fresh()?;
            remap.nodes.insert(n.id.clone(), new_node.clone());
            remap.server_remaps.push(ServerIdRemap {
                from: ServerRef {
                    subscription_id: sub.id.clone(),
                    node_id: n.id.clone(),
                },
                to: ServerRef {
                    subscription_id: new_sub.clone(),
                    node_id: new_node,
                },
            });
        }
        for n in &sub.hidden_nodes {
            remap.nodes.insert(n.id.clone(), next_fresh()?);
        }
    }
    for r in &out.routes {
        remap.routes.insert(r.id.clone(), next_fresh()?);
        let mut rm = BTreeMap::new();
        for rule in r.policy.iter().flat_map(|p| &p.rules) {
            if let PolicyRule::Custom { id, .. } = rule {
                rm.insert(id.clone(), next_fresh()?);
            }
        }
        if !rm.is_empty() {
            remap.rules.insert(r.id.clone(), rm);
        }
    }
    for g in &out.policy_groups {
        remap.policy_groups.insert(g.id.clone(), next_fresh()?);
        let mut mm = BTreeMap::new();
        for m in &g.members {
            mm.insert(m.id.clone(), next_fresh()?);
        }
        remap.group_members.insert(g.id.clone(), mm);
    }

    // Pass 2: rewrite all entities and references strictly from Pass-1 maps.
    let mut repair = BackupRepairSummary::default();
    out.selected_node_id = out
        .selected_node_id
        .as_ref()
        .map(|id| remap.nodes[id].clone());
    for sub in &mut out.subscriptions {
        sub.id = remap.subscriptions[&sub.id].clone();
        for n in sub.nodes.iter_mut().chain(&mut sub.hidden_nodes) {
            n.id = remap.nodes[&n.id].clone();
        }
    }
    for g in &mut out.policy_groups {
        let mm = &remap.group_members[&g.id];
        g.id = remap.policy_groups[&g.id].clone();
        g.selected_member_id = g.selected_member_id.as_ref().map(|sel| mm[sel].clone());
        for m in &mut g.members {
            m.id = mm[&m.id].clone();
            m.server.subscription_id = remap.subscriptions[&m.server.subscription_id].clone();
            m.server.node_id = remap.nodes[&m.server.node_id].clone();
        }
        if g.members.is_empty() {
            repair.empty_groups += 1;
        }
        if g.strategy == PolicyGroupStrategy::Select && g.selected_member_id.is_none() {
            repair.blocked_manual_groups += 1;
        }
    }
    for r in &mut out.routes {
        let new_id = remap.routes[&r.id].clone();
        let old_id = std::mem::replace(&mut r.id, new_id);
        r.provider_subscription_id = r
            .provider_subscription_id
            .as_ref()
            .map(|s| remap.subscriptions[s].clone());
        for rule in r.policy.iter_mut().flat_map(|p| &mut p.rules) {
            if let PolicyRule::Custom { id, .. } = rule {
                *id = remap.rules[&old_id][id].clone();
            }
            if let Some(target) = rule.target_mut() {
                match target {
                    PolicyTarget::Server { server } => {
                        server.subscription_id =
                            remap.subscriptions[&server.subscription_id].clone();
                        server.node_id = remap.nodes[&server.node_id].clone();
                    }
                    PolicyTarget::Group { group_id } => {
                        *group_id = remap.policy_groups[group_id].clone()
                    }
                    PolicyTarget::Unavailable { .. } => repair.unavailable_targets += 1,
                    _ => {}
                }
            }
        }
    }
    out.assignments = out
        .assignments
        .iter()
        .map(|(s, r)| (remap.subscriptions[s].clone(), remap.routes[r].clone()))
        .collect();
    let catalog = validate_backup_catalog_v2(&out, policy_group_import_version)?;
    Ok(BackupRestoreReply {
        version: CATALOG_BACKUP_V2_VERSION,
        catalog,
        remap,
        repair,
    })
}

/// Convenience wrapper for [`remap_backup_catalog_v2`] allocating random UUID-shaped disjoint IDs.
pub fn remap_backup_catalog_v2_fresh(
    input: &BackupCatalogV2,
    policy_group_import_version: u32,
) -> Result<BackupRestoreReply, PolicyError> {
    let mut seq = 0u64;
    remap_backup_catalog_v2(input, policy_group_import_version, || {
        seq = seq.wrapping_add(1);
        let (mut h1, mut h2) = (
            RandomState::new().build_hasher(),
            RandomState::new().build_hasher(),
        );
        h1.write_u64(seq);
        h2.write_u64(seq ^ 0x9e37_79b9_7f4a_7c15);
        let v = (h1.finish() & 0xffff_ffff_ffff_0fff) | 0x0000_0000_0000_4000;
        let w = (h2.finish() & 0x3fff_ffff_ffff_ffff) | 0x8000_0000_0000_0000;
        format!(
            "{:08x}-{:04x}-{:04x}-{:04x}-{:012x}",
            (v >> 32) as u32,
            ((v >> 16) & 0xffff) as u16,
            (v & 0xffff) as u16,
            (w >> 48) as u16,
            w & 0xffff_ffff_ffff
        )
    })
}

// ---------------------------------------------------------------------------
// Closed Happ routing profile & Xray node config validation / projection
// ---------------------------------------------------------------------------

fn valid_happ_url(raw: &str, https_only: bool) -> bool {
    if raw.is_empty() || raw.len() > 8_192 || raw.chars().any(char::is_control) {
        return false;
    }
    let Ok(u) = url::Url::parse(raw) else {
        return false;
    };
    (u.scheme() == "https" || (!https_only && u.scheme() == "http"))
        && u.host_str().is_some()
        && u.username().is_empty()
        && u.password().is_none()
}

fn valid_happ_text_bool(v: &Value) -> Option<&'static str> {
    match v {
        Value::Bool(true) => Some("true"),
        Value::Bool(false) => Some("false"),
        Value::String(s) if s == "true" => Some("true"),
        Value::String(s) if s == "false" => Some("false"),
        _ => None,
    }
}

fn valid_happ_string_list(
    v: &Value,
    max_len: usize,
    check: impl Fn(&str) -> bool,
) -> Option<Vec<Value>> {
    let arr = v.as_array()?;
    if arr.len() > max_len {
        return None;
    }
    let mut out = Vec::with_capacity(arr.len());
    for item in arr {
        let s = item.as_str()?;
        if !check(s) {
            return None;
        }
        out.push(Value::String(s.to_owned()));
    }
    Some(out)
}

fn is_ip_addr_with_optional_zone(s: &str) -> bool {
    if s.parse::<IpAddr>().is_ok() {
        return true;
    }
    if let Some((addr, zone)) = s.split_once('%') {
        return !zone.is_empty() && addr.parse::<std::net::Ipv6Addr>().is_ok();
    }
    false
}

/// A copy of [value] without the null members of its objects: the core writes an option an imported
/// server does not set as null. A null in a list stays, and is refused.
fn without_nulls(value: &Value) -> Value {
    match value {
        Value::Object(fields) => fields
            .iter()
            .filter(|(_, field)| !field.is_null())
            .map(|(key, field)| (key.clone(), without_nulls(field)))
            .collect(),
        Value::Array(items) => items.iter().map(without_nulls).collect(),
        _ => value.clone(),
    }
}

fn validate_and_project_happ_profile(
    profile: &Value,
) -> Result<(Value, ManagedSourcesContext), PolicyError> {
    let err = || PolicyError::InvalidField("profile");
    if has_duplicate_folded_keys(profile) {
        return Err(err());
    }
    let profile = without_nulls(profile);
    let obj = profile
        .as_object()
        .filter(|m| !m.is_empty())
        .ok_or_else(err)?;
    let (mut out, mut managed, mut total_targets) = (
        Map::with_capacity(obj.len()),
        ManagedSourcesContext::empty(),
        0usize,
    );
    let site_ok = |s: &str| {
        !s.is_empty() && s.len() <= 512 && !s.chars().any(|c| c.is_whitespace() || c.is_control())
    };
    let dns_site_ok = |s: &str| site_ok(s) && !s.contains('/') && !is_ip_addr_with_optional_zone(s);
    let check_str = |v: &Value, pred: &dyn Fn(&str) -> bool| -> Result<Value, PolicyError> {
        v.as_str()
            .filter(|s| pred(s))
            .map(|s| Value::String(s.to_owned()))
            .ok_or_else(err)
    };

    for (raw_key, val) in obj {
        let key = match raw_key.as_str() {
            "RemoteDNSIp" => "RemoteDNSIP",
            "DomesticDNSIp" => "DomesticDNSIP",
            "GeoipUrl" => "Geoipurl",
            "GeositeUrl" => "Geositeurl",
            "FakeDns" => "FakeDNS",
            "useChunkFiles" => "UseChunkFiles",
            other => other,
        };
        if out.contains_key(key) {
            return Err(err());
        }
        let projected_val = match key {
            "ManagedSources" => {
                let arr = val.as_array().ok_or_else(err)?;
                ensure_limit("managedSources", arr.len(), MAX_MANAGED_SOURCES)?;
                let (mut seen, mut proj) = (BTreeSet::new(), Vec::with_capacity(arr.len()));
                for item in arr {
                    let e = item.as_object().filter(|m| m.len() == 4).ok_or_else(err)?;
                    let (Some(id), Some(u), Some(dest), Some(mode)) = (
                        e.get("id").and_then(Value::as_str),
                        e.get("url").and_then(Value::as_str),
                        e.get("destination").and_then(Value::as_str),
                        e.get("matchMode").and_then(Value::as_str),
                    ) else {
                        return Err(err());
                    };
                    validate_managed_source_id(id)?;
                    if !seen.insert(id)
                        || !valid_happ_url(u, false)
                        || !matches!(mode, "exact" | "subdomains")
                    {
                        return Err(err());
                    }
                    match dest {
                        "block" | "direct" | "proxy" => {
                            managed.routing_ids.insert(id.to_owned());
                        }
                        "dns" => {
                            managed.dns_ids.insert(id.to_owned());
                        }
                        _ => return Err(err()),
                    }
                    proj.push(json!({"id": id, "url": u, "destination": dest, "matchMode": mode}));
                }
                Value::Array(proj)
            }
            "Name" => check_str(val, &|s| {
                !s.is_empty() && s.len() <= 128 && !s.chars().any(char::is_control)
            })?,
            "GlobalProxy" | "FakeDNS" | "UseChunkFiles" => {
                Value::String(valid_happ_text_bool(val).ok_or_else(err)?.to_owned())
            }
            "RouteOrder" => check_str(val, &|s| {
                has_word(
                    "block-direct-proxy block-proxy-direct direct-block-proxy direct-proxy-block proxy-block-direct proxy-direct-block",
                    s,
                )
            })?,
            "DomainStrategy" => check_str(val, &|s| {
                matches!(s, "AsIs" | "IPIfNonMatch" | "IPOnDemand")
            })?,
            "RemoteDNSType" | "DomesticDNSType" => check_str(val, &|s| matches!(s, "DoH" | "DoU"))?,
            "RemoteDNSDomain" | "DomesticDNSDomain" => {
                check_str(val, &|s| s.is_empty() || valid_happ_url(s, true))?
            }
            "RemoteDNSIP" | "DomesticDNSIP" | "RemoteDns" | "DomesticDns" => {
                check_str(val, &|s| s.is_empty() || s.parse::<IpAddr>().is_ok())?
            }
            "Geoipurl" | "Geositeurl" => {
                check_str(val, &|s| s.is_empty() || valid_happ_url(s, false))?
            }
            "LastUpdated" => match val {
                Value::String(s) if s.len() <= 128 && !s.chars().any(char::is_control) => {
                    Value::String(s.clone())
                }
                Value::Number(n) if n.as_u64().is_some() => Value::Number(n.clone()),
                _ => return Err(err()),
            },
            "DomesticDNSDomains" | "DirectSites" | "ProxySites" | "BlockSites" | "DirectIp"
            | "ProxyIp" | "BlockIp" => {
                let list = match key {
                    "DomesticDNSDomains" => valid_happ_string_list(
                        val,
                        crate::routing::MAX_ROUTING_TARGETS,
                        dns_site_ok,
                    ),
                    "DirectIp" | "ProxyIp" | "BlockIp" => {
                        valid_happ_string_list(val, crate::routing::MAX_ROUTING_TARGETS, |s| {
                            site_ok(s) && crate::compiler::valid_ip_target(s)
                        })
                    }
                    _ => valid_happ_string_list(val, crate::routing::MAX_ROUTING_TARGETS, site_ok),
                }
                .ok_or_else(err)?;
                total_targets = total_targets.saturating_add(list.len());
                Value::Array(list)
            }
            "DnsHosts" => {
                let m = val
                    .as_object()
                    .filter(|m| m.len() <= crate::routing::MAX_DNS_HOSTS)
                    .ok_or_else(err)?;
                let mut proj = Map::with_capacity(m.len());
                for (hk, hv) in m {
                    let ip = hv.as_str().ok_or_else(err)?;
                    if hk.is_empty()
                        || hk.len() > 253
                        || hk.chars().any(|c| c.is_whitespace() || c.is_control())
                        || ip.parse::<IpAddr>().is_err()
                    {
                        return Err(err());
                    }
                    proj.insert(hk.clone(), Value::String(ip.to_owned()));
                }
                Value::Object(proj)
            }
            "DnsLookups" => val.clone(),
            _ => return Err(err()),
        };
        out.insert(key.to_owned(), projected_val);
    }

    if let Some(raw_lookups) = out.get("DnsLookups").cloned() {
        let lm = raw_lookups
            .as_object()
            .filter(|m| closed_keys(m, "Version Resolvers SystemDomains"))
            .ok_or_else(err)?;
        if lm.get("Version").and_then(Value::as_u64) != Some(1) {
            return Err(err());
        }
        let rows = lm
            .get("Resolvers")
            .and_then(Value::as_array)
            .filter(|r| !r.is_empty() && r.len() <= crate::routing::MAX_DNS_LOOKUPS)
            .ok_or_else(err)?;
        let (mut has_default, mut named_lists, mut proj_rows) =
            (false, BTreeSet::new(), Vec::with_capacity(rows.len()));
        for row in rows {
            let rm = row
                .as_object()
                .filter(|m| closed_keys(m, "Type Url IP Domains Lists"))
                .ok_or_else(err)?;
            let kind = rm.get("Type").and_then(Value::as_str).ok_or_else(err)?;
            let url_s = match rm.get("Url") {
                None => "",
                Some(v) => v.as_str().ok_or_else(err)?,
            };
            let ip_s = match rm.get("IP") {
                None => "",
                Some(v) => v.as_str().ok_or_else(err)?,
            };
            match kind {
                "DoH"
                    if valid_happ_url(url_s, true)
                        && (ip_s.is_empty() || ip_s.parse::<IpAddr>().is_ok()) => {}
                "DoU" if ip_s.parse::<IpAddr>().is_ok() && url_s.is_empty() => {}
                _ => return Err(err()),
            }
            let mut pr = Map::from_iter([("Type".to_owned(), Value::String(kind.to_owned()))]);
            if !url_s.is_empty() {
                pr.insert("Url".to_owned(), Value::String(url_s.to_owned()));
            }
            if !ip_s.is_empty() {
                pr.insert("IP".to_owned(), Value::String(ip_s.to_owned()));
            }
            let has_domains = if let Some(rd) = rm.get("Domains") {
                let doms =
                    valid_happ_string_list(rd, crate::routing::MAX_ROUTING_TARGETS, dns_site_ok)
                        .ok_or_else(err)?;
                total_targets = total_targets.saturating_add(doms.len());
                pr.insert("Domains".to_owned(), Value::Array(doms));
                true
            } else {
                has_default = true;
                false
            };
            if let Some(rl) = rm.get("Lists") {
                let lists = valid_happ_string_list(rl, MAX_MANAGED_SOURCES, |id| {
                    validate_managed_source_id(id).is_ok()
                })
                .ok_or_else(err)?;
                for lid in &lists {
                    let s = lid.as_str().unwrap_or_default();
                    if !has_domains
                        || !managed.dns_ids.contains(s)
                        || !named_lists.insert(s.to_owned())
                    {
                        return Err(err());
                    }
                }
                if !lists.is_empty() {
                    pr.insert("Lists".to_owned(), Value::Array(lists));
                }
            }
            proj_rows.push(Value::Object(pr));
        }
        if !has_default || named_lists != managed.dns_ids {
            return Err(err());
        }
        let mut pl = Map::from_iter([
            ("Version".to_owned(), json!(1)),
            ("Resolvers".to_owned(), Value::Array(proj_rows)),
        ]);
        if let Some(rs) = lm.get("SystemDomains") {
            let sys = valid_happ_string_list(rs, crate::routing::MAX_SYSTEM_DNS_NAMES, |n| {
                crate::dns_names::parse_dns_name(n).is_some()
            })
            .filter(|v| !v.is_empty())
            .ok_or_else(err)?;
            let mut seen = BTreeSet::new();
            for item in &sys {
                let key = crate::dns_names::parse_dns_name(item.as_str().unwrap_or_default())
                    .ok_or_else(err)?
                    .key();
                if !seen.insert(key) {
                    return Err(err());
                }
            }
            pl.insert("SystemDomains".to_owned(), Value::Array(sys));
        }
        out.insert("DnsLookups".to_owned(), Value::Object(pl));
    }
    if out.is_empty() {
        return Err(err());
    }
    if total_targets > crate::routing::MAX_ROUTING_TARGETS {
        return Err(PolicyError::InvalidField("rules"));
    }
    Ok((Value::Object(out), managed))
}

// Closed Xray client node config schema (byte-identical table shared with Go xraySchemaTable).
// Every field carries an explicit value type tag; there is no untyped fallback.
const XRAY_SCHEMA_TABLE: &str = "\
top|remarks:s name:s log:O:log outbounds:X inbounds:A64:inbound dns:O:dns routing:O:routing observatory:O:obs burstObservatory:O:bobs policy:O:policy stats:E fakeDns:F:fakeDns fakedns:F:fakeDns elarniGroups:X
log|access:s error:s loglevel:s logLevel:s dnsLog:b maskAddress:s
outbound|protocol:s tag:s settings:X streamSettings:O:stream mux:O:mux targetStrategy:s sendThrough:s
mux|enabled:b concurrency:n xudpConcurrency:n xudpProxyUDP443:s
stream|network:s security:s tlsSettings:O:tls realitySettings:O:reality tcpSettings:O:tcp rawSettings:O:tcp kcpSettings:O:kcp wsSettings:O:ws grpcSettings:O:grpc httpupgradeSettings:O:httpup splithttpSettings:O:xhttp xhttpSettings:O:xhttp hysteriaSettings:O:hysteria masqueSettings:O:masque xdriveSettings:O:xdrive sockopt:O:sockopt finalmask:O:finalmask address:s port:ns method:s
tls|allowInsecure:b alpn:sa certificates:A:tlsCert cipherSuites:s curvePreferences:sa disableSystemRoot:b echConfigList:s echServerKeys:s echSockopt:O:sockopt enableSessionResumption:b fingerprint:s masterKeyLog:s maxVersion:s minVersion:s pinnedPeerCertSha256:s rejectUnknownSni:b serverName:s useSystemCA:b verifyPeerCertByName:ss
tlsCert|buildChain:b certificate:sa certificateFile:s key:sa keyFile:s ocspStapling:n oneTimeLoading:b usage:s
reality|dest:ns fingerprint:s limitFallbackDownload:O:limitFb limitFallbackUpload:O:limitFb masterKeyLog:s maxClientVer:s maxTimeDiff:n minClientVer:s mldsa65Seed:s mldsa65Verify:s password:s privateKey:s publicKey:s serverName:s serverNames:sa shortId:s shortIds:sa show:b spiderX:s target:ns type:s xver:n
limitFb|afterBytes:n bytesPerSec:n burstBytesPerSec:n
sockopt|acceptProxyProtocol:b addressPortStrategy:s customSockopt:A:customSO dialerProxy:s domainStrategy:s happyEyeballs:O:happyEye interface:s mark:n penetrate:b tcpCongestion:s tcpFastOpen:bn tcpKeepAliveIdle:n tcpKeepAliveInterval:n tcpMaxSeg:n tcpMptcp:b tcpUserTimeout:n tcpWindowClamp:n tproxy:s trustedXForwardedFor:sa v6only:b
happyEye|interleave:n maxConcurrentTry:n prioritizeIPv6:b tryDelayMs:n
customSO|level:s network:s opt:s system:s type:s value:s
ws|acceptProxyProtocol:b headers:M heartbeatPeriod:n host:s path:s
httpup|acceptProxyProtocol:b headers:M host:s path:s
grpc|authority:s health_check_timeout:n idle_timeout:n initial_windows_size:n multiMode:b permit_without_stream:b serviceName:s user_agent:s
tcp|acceptProxyProtocol:b header:O:tcpHdr
tcpHdr|type:s request:O:tcpReq response:O:tcpResp
tcpReq|version:s method:s path:sa headers:M
tcpResp|version:s status:s reason:s headers:M
kcp|cwndMultiplier:n downlinkCapacity:n header:O:kcpHdr maxSendingWindow:n mtu:n seed:s tti:n uplinkCapacity:n
kcpHdr|type:s domain:s
xhttp|downloadSettings:O:stream extra:O:xhttp h2Params:O:h2Params headers:M host:s mode:s noGRPCHeader:b noSSEHeader:b path:s scMaxBufferedPosts:n scMaxEachPostBytes:ns scMinPostsIntervalMs:ns scStreamUpServerSecs:ns seqKey:s seqPlacement:s serverMaxHeaderBytes:n sessionIDKey:s sessionIDLength:ns sessionIDPlacement:s sessionIDTable:s uplinkChunkSize:ns uplinkDataKey:s uplinkDataPlacement:s uplinkHTTPMethod:s xPaddingBytes:ns xPaddingHeader:s xPaddingKey:s xPaddingMethod:s xPaddingObfsMode:b xPaddingPlacement:s xmux:O:xmux
h2Params|AllowHTTP:b MaxConcurrentStreams:n MaxDecoderHeaderTableSize:n MaxEncoderHeaderTableSize:n MaxReadFrameSize:n MaxReceiveBufferPerConnection:n MaxReceiveBufferPerStream:n SendPingTimeout:n PingTimeout:n WriteByteTimeout:n PermitProhibitedCipherSuites:b StrictMaxConcurrentStreams:b
xmux|cMaxReuseTimes:ns hKeepAlivePeriod:n hMaxRequestTimes:ns hMaxReusableSecs:ns maxConcurrency:ns maxConnections:ns
hysteria|auth:s masquerade:O:masq udpIdleTimeout:ns version:n up:s down:s udphop:O:udphop initStreamReceiveWindow:n maxStreamReceiveWindow:n initConnectionReceiveWindow:n maxConnectionReceiveWindow:n maxIdleTimeout:n keepAlivePeriod:n disablePathMTUDiscovery:b
masq|type:s dir:s url:s rewriteHost:b xForwarded:b insecure:b content:s headers:M statusCode:n
udphop|mode:s interval:ns remoteIPs:sa remotePorts:ns
masque|headers:M host:s pass:s path:s user:s warp:O:warp xmux:O:xmux
warp|privateKey:s publicKey:s address:ss
xdrive|concurrency:n eagerWindowMs:n flushIntervalMs:n holeTimeoutMs:n maxPollIntervalMs:n pollIntervalMs:n remoteFolder:s s3:O:s3 secrets:sa segmentBytes:n service:s sessionTtlSeconds:n template:s xmux:O:xmux
s3|endpoint:s region:s bucket:s pathStyle:b
finalmask|tcp:A:maskItem udp:A:maskItem quicParams:O:quic
maskItem|type:s settings:O:maskSet
maskSet|blockedSourceIPs:sa allowedSourceIPs:sa delay:ns rand:ns randRange:ns capture:s type:s reuse:s transform:O:fmXform packet:s clients:AA:fmItem servers:AA:fmItem errors:AA:fmItem packets:s length:ns lengths:nsa delays:nsa maxSplit:ns reset:ns noise:A:fmNoise script:s mode:s client:A:fmItem server:A:fmItem header:s value:s password:s packetSize:ns ascii:s customTable:s custom_table:s customTables:sa custom_tables:sa paddingMin:n padding_min:n paddingMax:n padding_max:n domains:A:fmDom resolvers:A:fmRes extraPoll:n queriesPerSecond:n hostname:s profiles:A:fmProf dgram:b ips:sa url:s stunServers:sa tlsConfig:O:tls ipMode:s interval:ns remoteIPs:sa remotePorts:ns
fmItem|delay:ns rand:n randRange:ns capture:s type:s reuse:s transform:O:fmXform packet:s
fmXform|op:s args:A:fmArg
fmArg|type:s bytes:s u64:n reuse:s metadata:s transform:O:fmXform
fmNoise|delay:ns rand:ns randRange:ns type:s packet:s
fmDom|names:sa lenLimit:n labelLimit:n types:na edns0:n
fmRes|addrs:sa worker:n tlsConfig:O:tls quicConfig:O:quic
fmProf|username:s uuid:s texturesValue:s texturesSignature:s
quic|congestion:s debug:b bbrProfile:s brutalUp:s brutalDown:s brutalDisableLossCompensation:b initStreamReceiveWindow:n maxStreamReceiveWindow:n initConnectionReceiveWindow:n maxConnectionReceiveWindow:n maxIdleTimeout:n keepAlivePeriod:n disablePathMTUDiscovery:b disableChromeParrot:b disableGSO:b maxIncomingStreams:n disableStatelessReset:b
routing|domainStrategy:s domainMatcher:s rules:A:rule balancers:A:balancer
rule|type:s domain:ss domains:ss ip:ss port:ns sourcePort:ns localPort:ns network:ss source:ss sourceIP:ss localIP:ss user:ss vlessRoute:ns inboundTag:ss protocol:ss attrs:Ms outboundTag:s balancerTag:s ruleTag:s process:ss localOS:ss fallback:b
balancer|tag:s selector:sa fallbackTag:s strategy:O:balStrat
balStrat|type:s settings:O:balSet
balSet|costs:A:balCost baselines:sa expected:n maxRTT:s tolerance:n
balCost|regexp:b match:s value:n
dns|hosts:M servers:S:dnsSrv clientIp:s queryStrategy:s disableCache:b disableFallback:b disableFallbackIfMatch:b useSystemHosts:b tag:s enableParallelQuery:b serveStale:b serveExpiredTTL:n
dnsSrv|address:s port:n domains:sa expectIPs:sa expectedIPs:sa unexpectedIPs:sa skipFallback:b clientIp:s queryStrategy:s tag:s disableCache:b finalQuery:b timeoutMs:n systemLookup:b
obs|subjectSelector:sa probeURL:s probeInterval:s enableConcurrency:b
bobs|subjectSelector:sa pingConfig:O:pingCfg
pingCfg|destination:s connectivity:s interval:s sampling:n timeout:s httpMethod:s
policy|levels:L:polLvl system:O:polSys
polLvl|handshake:n connIdle:n uplinkOnly:n downlinkOnly:n statsUserUplink:b statsUserDownlink:b statsUserOnline:b bufferSize:n
polSys|statsInboundUplink:b statsInboundDownlink:b statsOutboundUplink:b statsOutboundDownlink:b
fakeDns|ipPool:s poolSize:n
inbound|tag:s listen:s port:ns protocol:s settings:O:inSet streamSettings:O:stream sniffing:O:sniff allocate:O:alloc
inSet|auth:s accounts:A:account users:A:users udp:b ip:s userLevel:n allowTransparent:b address:s port:ns network:ss followRedirect:b udpSocketFlows:n
account|user:s pass:s
sniff|enabled:b destOverride:sa domainsExcluded:sa ipsExcluded:sa metadataOnly:b routeOnly:b
alloc|strategy:s refresh:n concurrency:n
users|id:s encryption:s flow:s level:n email:s seed:s testpre:n testseed:na security:s experiments:s alterId:n user:s pass:s
p_freedom|targetStrategy:s domainStrategy:s redirect:s userLevel:n fragment:O:n_fragment noise:F:n_noise noises:A:n_noise proxyProtocol:n ipsBlocked:ss finalRules:A:n_finalRules
p_direct|targetStrategy:s domainStrategy:s redirect:s userLevel:n fragment:O:n_fragment noise:F:n_noise noises:A:n_noise proxyProtocol:n ipsBlocked:ss finalRules:A:n_finalRules
p_blackhole|response:O:n_response
p_block|response:O:n_response
p_loopback|inboundTag:s
p_dns|network:s address:s port:n userLevel:n nonIPQuery:s blockTypes:na
p_socks|servers:A:n_servers address:s port:n level:n email:s user:s pass:s
p_http|servers:A:n_servers address:s port:n level:n email:s user:s pass:s headers:M
p_vless|vnext:A:n_vnext address:s port:n level:n email:s id:s flow:s seed:s encryption:s testpre:n testseed:na
p_vmess|vnext:A:n_vnext address:s port:n level:n email:s id:s security:s experiments:s
p_trojan|servers:A:n_servers address:s port:n level:n email:s password:s flow:s
p_shadowsocks|servers:A:n_servers address:s port:n level:n email:s method:s password:s network:s
p_wireguard|secretKey:s address:ss peers:A:n_peers mtu:n reserved:na domainStrategy:s noKernelTun:b keepAlive:n keepAliveRange:nsa
p_amneziawg|secretKey:s address:ss peers:A:n_peers mtu:n reserved:na domainStrategy:s noKernelTun:b keepAlive:n keepAliveRange:nsa amnezia:O:n_amnezia
p_hysteria|address:s port:n version:n auth:s level:n email:s
p_tuic|address:s port:n uuid:s password:s congestionControl:s udpRelayMode:s zeroRttHandshake:b heartbeat:n
p_shadowquic|address:s port:n username:s password:s serverName:s alpn:sa congestionControl:s zeroRtt:b udpOverStream:b initialMtu:n minMtu:n
n_vnext|address:s port:n users:A:users
n_servers|address:s port:n users:A:users password:s flow:s level:n email:s method:s uot:b UoTVersion:n ivCheck:b
n_peers|publicKey:s preSharedKey:s endpoint:s keepAlive:n keepAliveRange:nsa allowedIPs:sa reserved:na
n_response|type:s customResponseData:s
n_fragment|packets:s length:ns interval:ns maxSplit:ns
n_noise|type:s packet:s delay:ns applyTo:s
n_finalRules|action:s network:ss port:ns ip:ss delay:ns logLevel:s blockDelay:ns
n_amnezia|jc:n jmin:n jmax:n s1:n s2:n s3:n s4:n h1:ns h2:ns h3:ns h4:ns i1:s i2:s i3:s i4:s i5:s";

fn has_word(words: &str, needle: &str) -> bool {
    words.split_ascii_whitespace().any(|w| w == needle)
}

fn closed_keys(obj: &Map<String, Value>, words: &str) -> bool {
    obj.keys().all(|k| has_word(words, k))
}

fn xray_schema(name: &str) -> Option<&'static str> {
    XRAY_SCHEMA_TABLE.lines().find_map(|line| {
        let (schema_name, fields) = line.split_once('|')?;
        (schema_name == name).then_some(fields)
    })
}

fn check_str_map(v: &Value) -> bool {
    v.as_object()
        .is_some_and(|m| m.values().all(Value::is_string))
}

fn check_str_or_arr_map(v: &Value) -> bool {
    v.as_object().is_some_and(|m| {
        m.values().all(|val| match val {
            Value::String(_) => true,
            Value::Array(arr) => arr.iter().all(Value::is_string),
            _ => false,
        })
    })
}

fn is_ascii_digit_key(s: &str) -> bool {
    !s.is_empty() && s.len() <= 10 && s.bytes().all(|b| b.is_ascii_digit())
}

fn is_num_or_str(v: &Value) -> bool {
    v.is_string() || v.is_number()
}

fn check_xray_schema(v: &Value, name: &str, depth: usize) -> bool {
    if depth > 10 {
        return false;
    }
    let (Some(m), Some(fields)) = (v.as_object(), xray_schema(name)) else {
        return false;
    };
    for (k, val) in m {
        let Some(spec) = fields.split_ascii_whitespace().find_map(|entry| {
            let (f, rest) = entry.split_once(':')?;
            (f == k).then_some(rest)
        }) else {
            return false;
        };
        let (kind, target) = spec.split_once(':').unwrap_or((spec, ""));
        let ok = match kind {
            "X" => true,
            "s" => val.is_string(),
            "b" => val.is_boolean(),
            "n" => val.is_number(),
            "bn" => val.is_boolean() || val.is_number(),
            "ns" => is_num_or_str(val),
            "sa" => val
                .as_array()
                .is_some_and(|a| a.iter().all(Value::is_string)),
            "ss" => {
                val.is_string()
                    || val
                        .as_array()
                        .is_some_and(|a| a.iter().all(Value::is_string))
            }
            "na" => val
                .as_array()
                .is_some_and(|a| a.iter().all(Value::is_number)),
            "nsa" => {
                is_num_or_str(val) || val.as_array().is_some_and(|a| a.iter().all(is_num_or_str))
            }
            "O" => check_xray_schema(val, target, depth + 1),
            "A" | "A64" => val.as_array().is_some_and(|a| {
                (kind != "A64" || a.len() <= 64)
                    && a.iter().all(|e| check_xray_schema(e, target, depth + 1))
            }),
            "AA" => val.as_array().is_some_and(|outer| {
                outer.iter().all(|row| {
                    row.as_array().is_some_and(|inner| {
                        inner
                            .iter()
                            .all(|e| check_xray_schema(e, target, depth + 1))
                    })
                })
            }),
            "F" => match val {
                Value::Array(a) => a.iter().all(|e| check_xray_schema(e, target, depth + 1)),
                _ => check_xray_schema(val, target, depth + 1),
            },
            "S" => val.as_array().is_some_and(|a| {
                a.iter()
                    .all(|e| e.is_string() || check_xray_schema(e, target, depth + 1))
            }),
            "L" => val.as_object().is_some_and(|lm| {
                lm.iter().all(|(lk, lv)| {
                    is_ascii_digit_key(lk) && check_xray_schema(lv, target, depth + 1)
                })
            }),
            "M" => check_str_or_arr_map(val),
            "Ms" => check_str_map(val),
            "E" => val.as_object().is_some_and(Map::is_empty),
            _ => false,
        };
        if !ok {
            return false;
        }
    }
    true
}

fn non_empty_str(obj: &Map<String, Value>, k: &str) -> bool {
    obj.get(k)
        .and_then(Value::as_str)
        .is_some_and(|s| !s.is_empty())
}

fn has_valid_addr_port(obj: &Map<String, Value>) -> bool {
    non_empty_str(obj, "address")
        && obj
            .get("port")
            .and_then(Value::as_u64)
            .is_some_and(|p| (1..=65535).contains(&p))
}

fn check_closed_outbound_settings(proto: &str, raw: Option<&Value>) -> bool {
    let schema_name = format!("p_{proto}");
    if xray_schema(&schema_name).is_none() {
        return false;
    }
    let Some(raw) = raw else {
        return matches!(proto, "freedom" | "direct" | "blackhole" | "block" | "dns");
    };
    if !check_xray_schema(raw, &schema_name, 0) {
        return false;
    }
    let Some(m) = raw.as_object() else {
        return false;
    };
    let non_empty_arr = |k: &str, pred: &dyn Fn(&Map<String, Value>) -> bool| {
        m.get(k)
            .and_then(Value::as_array)
            .is_some_and(|a| !a.is_empty() && a.iter().all(|x| x.as_object().is_some_and(pred)))
    };
    let endpoint_with = |req: &str| {
        (has_valid_addr_port(m) && (req.is_empty() || non_empty_str(m, req)))
            || non_empty_arr("servers", &|sm| {
                has_valid_addr_port(sm) && (req.is_empty() || non_empty_str(sm, req))
            })
    };
    match proto {
        "freedom" | "direct" | "blackhole" | "block" | "dns" => true,
        "loopback" => non_empty_str(m, "inboundTag"),
        "socks" | "http" => endpoint_with(""),
        "trojan" => endpoint_with("password"),
        "shadowsocks" => endpoint_with("method"),
        "vless" | "vmess" => {
            (has_valid_addr_port(m) && non_empty_str(m, "id"))
                || non_empty_arr("vnext", &|vm| {
                    has_valid_addr_port(vm)
                        && vm.get("users").and_then(Value::as_array).is_some_and(|us| {
                            !us.is_empty()
                                && us.iter().all(|u| {
                                    u.as_object().is_some_and(|um| non_empty_str(um, "id"))
                                })
                        })
                })
        }
        "wireguard" | "amneziawg" => {
            non_empty_str(m, "secretKey")
                && non_empty_arr("peers", &|pm| {
                    non_empty_str(pm, "publicKey") && non_empty_str(pm, "endpoint")
                })
        }
        "hysteria" | "tuic" | "shadowquic" => has_valid_addr_port(m),
        _ => false,
    }
}

fn validate_and_project_xray_config(raw: &Value, cap: u32) -> Result<Value, PolicyError> {
    let mut wrapped = without_nulls(raw);
    if wrapped.get("protocol").is_some() && wrapped.get("outbounds").is_none() {
        wrapped = json!({ "outbounds": [wrapped] });
    }
    validate_elarni_groups(&wrapped, cap).map_err(|_| PolicyError::InvalidField("elarniGroups"))?;
    crate::profile::validate_provider_policy_profile(&wrapped)
        .map_err(|_| PolicyError::InvalidField("config"))?;
    if !check_xray_schema(&wrapped, "top", 0) {
        return Err(PolicyError::InvalidField("config"));
    }
    let obj = wrapped
        .as_object()
        .ok_or(PolicyError::InvalidField("config"))?;
    let outbounds = obj
        .get("outbounds")
        .and_then(Value::as_array)
        .filter(|a| !a.is_empty() && a.len() <= 1024)
        .ok_or(PolicyError::InvalidField("config"))?;
    for ob_val in outbounds {
        if !check_xray_schema(ob_val, "outbound", 0) {
            return Err(PolicyError::InvalidField("config"));
        }
        let ob = ob_val
            .as_object()
            .ok_or(PolicyError::InvalidField("config"))?;
        let proto = ob
            .get("protocol")
            .and_then(Value::as_str)
            .ok_or(PolicyError::InvalidField("config"))?;
        if !check_closed_outbound_settings(proto, ob.get("settings")) {
            return Err(PolicyError::InvalidField("config"));
        }
    }
    for sk in ["remarks", "name"] {
        if let Some(v) = obj.get(sk)
            && !v.as_str().is_some_and(|s| {
                s.len() <= MAX_BACKUP_NAME_BYTES && !s.chars().any(char::is_control)
            })
        {
            return Err(PolicyError::InvalidField("config"));
        }
    }
    Ok(wrapped)
}
