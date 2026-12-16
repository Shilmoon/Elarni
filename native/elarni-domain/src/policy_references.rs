//! Cross-source dependency impact analysis, binding reconciliation, and revision-bound
//! identity-change confirmation for local routing policies and shared server groups
//! (PER_RULE_ROUTING_PLAN §§2.4, 3.1, 3.5, 3.8, 4.2 PR 04, 8).

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use serde::{Deserialize, Deserializer, Serialize, de};

use crate::catalog::is_valid_identity_digest;
use crate::policy::{
    CatalogNode, MAX_POLICY_GROUPS, NodeEligibility, PolicyError, PolicyErrorCode, PolicyGroup,
    PolicyGroupMember, PolicyGroupStrategy, PolicyRule, PolicyTarget, ROUTING_POLICY_VERSION,
    RoutingPolicy, ServerRef, UnavailableReason, ValidationMode, deserialize_object, ensure_limit,
    some_non_null, validate_catalog_node_eligibility, validate_id, validate_managed_source_id,
    validate_policy_groups,
};
use crate::subscription::MergeMatchQuality;

const MAX_IMPACT_PROFILES: usize = 512;
const MAX_PER_APP_TARGETS: usize = 4_096;
const MAX_SOURCE_ASSIGNMENTS: usize = 1_024;
const MAX_RECONCILE_NODES: usize = 16_384;
const MAX_TRACKED_BINDINGS: usize = 16_384;
const MAX_CONFIRMATIONS: usize = 1_024;
const MAX_APP_ID_BYTES: usize = 512;
const MAX_LABEL_BYTES: usize = 256;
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

fn validate_label(label: &str) -> Result<(), PolicyError> {
    let ok = label.len() <= MAX_LABEL_BYTES && !label.chars().any(char::is_control);
    ok.then_some(()).ok_or(PolicyError::InvalidField("label"))
}

// ---------------------------------------------------------------------------
// Cross-source dependency impact analysis (routingPolicyImpact)
// ---------------------------------------------------------------------------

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

/// Proposed catalog mutation previewed by [`routing_policy_impact`].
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
        pub mutation: CatalogMutation,
    }
}
redacted_debug!(
    PolicyImpactRequest,
    "PolicyImpactRequest(v{}, {:?}, {:?})",
    |s| s.policy_version,
    s.catalog,
    s.mutation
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

/// Computes the cross-source dependency impact of deleting/hiding a server, removing a
/// subscription, or deleting a shared policy group (Plan §2.4, §3.5).
pub fn routing_policy_impact(
    request: &PolicyImpactRequest,
) -> Result<PolicyImpactReport, PolicyError> {
    validate_policy_version(request.policy_version)?;
    validate_impact_snapshot(&request.catalog)?;
    match &request.mutation {
        CatalogMutation::DeleteServer { server } | CatalogMutation::HideServer { server } => {
            server.validate()?
        }
        CatalogMutation::RemoveSubscription { subscription_id } => {
            validate_id(subscription_id, "subscriptionId")?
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
        }
    }

    let server_matches = |server: &ServerRef| match &request.mutation {
        CatalogMutation::DeleteServer { server: target }
        | CatalogMutation::HideServer { server: target } => server == target,
        CatalogMutation::RemoveSubscription { subscription_id } => {
            server.subscription_id == *subscription_id
        }
        CatalogMutation::DeleteGroup { .. } => false,
    };

    let (mut affected_groups, mut group_blocks) = (Vec::new(), BTreeMap::new());
    for group in &request.catalog.policy_groups {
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

    let removed_sub = match &request.mutation {
        CatalogMutation::RemoveSubscription { subscription_id } => Some(subscription_id.as_str()),
        _ => None,
    };
    let deleted_group = match &request.mutation {
        CatalogMutation::DeleteGroup { group_id } => Some(group_id.as_str()),
        _ => None,
    };

    let (mut affected_profiles, mut affected_profile_ids) = (Vec::new(), BTreeSet::new());
    let mut direct_group_in_use = false;
    let mut requires_resolution = affected_groups.iter().any(|g| g.would_block_group);

    for profile in &request.catalog.profiles {
        let owned_by_removed_subscription =
            removed_sub.is_some_and(|sub| profile.subscription_id.as_deref() == Some(sub));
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
                PolicyTarget::Group { group_id } if deleted_group == Some(group_id.as_str()) => {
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
            let reason = if removed_sub == Some(a.subscription_id.as_str()) {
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
    validate_policy_groups(&catalog.policy_groups, ValidationMode::TrustedRepair, None)?;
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
            policy.validate(ValidationMode::TrustedRepair)?;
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
        #[serde(default, skip_serializing_if = "Option::is_none", deserialize_with = "some_non_null")]
        pub label: Option<String>,
    }
}
redacted_debug!(BindingEvidence, "BindingEvidence([REDACTED])");
impl BindingEvidence {
    fn validate(&self) -> Result<(), PolicyError> {
        self.server.validate()?;
        validate_digest(&self.identity_digest, "identityDigest")?;
        validate_digest(&self.stable_identity_digest, "stableIdentityDigest")?;
        if let Some(label) = &self.label {
            validate_label(label)?;
        }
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
        #[serde(default, skip_serializing_if = "Option::is_none", deserialize_with = "some_non_null")]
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
        if let Some(label) = &self.candidate_label {
            validate_label(label)?;
        }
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
        #[serde(default, skip_serializing_if = "Option::is_none", deserialize_with = "some_non_null")]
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
        if let Some(label) = &self.label {
            validate_label(label)?;
        }
        if let Some(prev) = self
            .merge_evidence
            .as_ref()
            .and_then(|m| m.previous_node_id.as_deref())
        {
            validate_id(prev, "previousNodeId")?;
        }
        Ok(())
    }

    fn as_catalog_node(&self) -> CatalogNode {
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
pub fn reconcile_routing_policy(request: &ReconcileRequest) -> Result<ReconcileReply, PolicyError> {
    validate_policy_version(request.policy_version)?;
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
                _ => {
                    if existing.is_some() {
                        return Err(PolicyError::InvalidField("bindings"));
                    }
                    continue;
                }
            };
            if let (Some(b), Some(srv)) = (&existing, &current_server)
                && (b.evidence.server != *srv || b.pending.is_some())
            {
                return Err(PolicyError::InvalidField("bindings"));
            }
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
    if !input_bindings.is_empty() {
        return Err(PolicyError::ReferenceMissing("bindings"));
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
    node.merge_evidence.as_ref().is_some_and(|m| m.ambiguous)
        || dup(&node.identity_digest, &node.stable_identity_digest)
        || existing.is_some_and(|b| {
            b.evidence.server.subscription_id == sub
                && dup(
                    &b.evidence.identity_digest,
                    &b.evidence.stable_identity_digest,
                )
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
        if let Some(ref b) = existing
            && (b.evidence.server != member.server || b.pending.is_some())
        {
            return Err(PolicyError::InvalidField("bindings"));
        }
        active_entries.push((member, locator, existing));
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
        .filter_map(|(_, _, b)| b.as_ref().and_then(|tb| tb.member_index))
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
        for (_, _, b) in &active_entries {
            let slot = match b.as_ref().and_then(|tb| tb.member_index) {
                Some(idx) => idx,
                None => alloc_slot()?,
            };
            slots.push(slot);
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

    for ((member, locator, existing), slot) in active_entries.into_iter().zip(active_slots) {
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
