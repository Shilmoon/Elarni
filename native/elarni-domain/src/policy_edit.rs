//! One change of the stored routing policy, applied before `reconcile_routing_policy` settles what
//! its rules and groups are bound to.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::policy::{
    CatalogNode, PolicyCatalogContext, PolicyError, PolicyErrorCode, PolicyGroup,
    PolicyGroupStrategy, PolicyRule, PolicyTarget, RoutingPolicy, ServerRef, UnavailableReason,
    ValidationMode, portable_managed_destination, prepare_candidate_policy,
    validate_catalog_node_eligibility, validate_id, validate_server_in_catalog,
};
use crate::policy_references::{BindingLocator, ReconcileProfileEntry, ReconcileRequest};
use crate::routing::{HappRoutingProfile, RouteOrder};

/// What becomes of the rules and members that lose their server or group.
#[derive(Clone, Deserialize, Eq, PartialEq, Serialize)]
#[serde(
    tag = "action",
    rename_all = "camelCase",
    rename_all_fields = "camelCase",
    deny_unknown_fields
)]
pub enum Resolution {
    Block,
    /// They stay in the catalog as unavailable; a server that returns brings them back.
    Repair,
    ReplaceWith {
        target: PolicyTarget,
    },
}

#[derive(Clone, Deserialize, Eq, PartialEq, Serialize)]
#[serde(
    tag = "kind",
    rename_all = "camelCase",
    rename_all_fields = "camelCase",
    deny_unknown_fields
)]
pub enum PolicyEdit {
    /// `profile` is the stored routing profile; the reply has it with the rule order and the list
    /// destinations of `policy`.
    SavePolicy {
        profile_id: String,
        profile: Value,
        policy: RoutingPolicy,
    },
    /// Adds the group, or replaces the one with its id.
    SaveGroup {
        group: PolicyGroup,
    },
    SelectMember {
        group_id: String,
        member_id: String,
    },
    DeleteGroup {
        group_id: String,
        #[serde(default)]
        resolution: Option<Resolution>,
    },
    /// Servers deleted or hidden, one by one or with their subscriptions.
    RemoveServers {
        #[serde(default)]
        servers: BTreeSet<ServerRef>,
        #[serde(default)]
        subscription_ids: BTreeSet<String>,
        #[serde(default)]
        resolution: Option<Resolution>,
    },
}

type Nodes = BTreeMap<ServerRef, CatalogNode>;

/// `request` after its edit, and the portable profile of a saved policy.
pub(crate) fn apply(
    request: &ReconcileRequest,
    edit: &PolicyEdit,
) -> Result<(ReconcileRequest, Option<Value>), PolicyError> {
    let mut next = ReconcileRequest {
        edit: None,
        ..request.clone()
    };
    let nodes: Nodes = request
        .catalog_nodes
        .iter()
        .map(|node| (node.server.clone(), node.as_catalog_node()))
        .collect();
    let mut portable = None;
    match edit {
        PolicyEdit::SavePolicy {
            profile_id,
            profile,
            policy,
        } => portable = Some(save_policy(&mut next, nodes, profile_id, profile, policy)?),
        PolicyEdit::SaveGroup { group } => save_group(&mut next, &nodes, group.clone())?,
        PolicyEdit::SelectMember {
            group_id,
            member_id,
        } => select_member(&mut next, &nodes, group_id, member_id)?,
        PolicyEdit::DeleteGroup {
            group_id,
            resolution,
        } => delete_group(&mut next, nodes, group_id, resolution.as_ref())?,
        PolicyEdit::RemoveServers {
            servers,
            subscription_ids,
            resolution,
        } => remove_servers(
            &mut next,
            nodes,
            servers,
            subscription_ids,
            resolution.as_ref(),
        )?,
    }
    Ok((next, portable))
}

fn save_policy(
    next: &mut ReconcileRequest,
    nodes: Nodes,
    profile_id: &str,
    profile: &Value,
    policy: &RoutingPolicy,
) -> Result<Value, PolicyError> {
    validate_id(profile_id, "profileId")?;
    let catalog = catalog(nodes, &next.policy_groups)?;
    let place = next.profiles.iter().position(|p| p.id == profile_id);
    let earlier = place.map(|index| &next.profiles[index].policy);
    for rule in &policy.rules {
        let Some(target) = rule.target() else {
            continue;
        };
        // A rule that already waits for its server or group does not hold up the others.
        let same = |old: &PolicyRule| old.is_same_rule(rule) && old.target() == Some(target);
        if !earlier.is_some_and(|policy| policy.rules.iter().any(same)) {
            check_new_target(target, &catalog)?;
        }
    }
    if !profile.is_object() {
        return Err(PolicyError::InvalidField("profile"));
    }
    let decoded: HappRoutingProfile = serde_json::from_value(profile.clone())
        .map_err(|_| PolicyError::InvalidField("profile"))?;
    let order = prepare_candidate_policy(
        &decoded,
        &mut policy.clone(),
        ValidationMode::TrustedRepair,
        Some(&catalog),
    )?;
    let mut portable = profile.clone();
    write_into_profile(policy, order, &mut portable);

    let policy = policy.clone();
    match place {
        Some(index) => next.profiles[index].policy = policy,
        None => next.profiles.push(ReconcileProfileEntry {
            id: profile_id.to_owned(),
            policy,
        }),
    }
    Ok(portable)
}

/// Gives the stored `profile` the rule order and the list destinations of `policy`, for a version of
/// the app that knows no policies.
pub(crate) fn write_into_profile(policy: &RoutingPolicy, order: RouteOrder, profile: &mut Value) {
    profile["RouteOrder"] = json!(order);
    let sources = profile
        .get_mut("ManagedSources")
        .and_then(Value::as_array_mut);
    for source in sources.into_iter().flatten() {
        let target = policy.rules.iter().find_map(|rule| match rule {
            PolicyRule::Managed { source_id, target } if source["id"] == *source_id => Some(target),
            _ => None,
        });
        if let Some(target) = target {
            source["destination"] = json!(portable_managed_destination(target));
        }
    }
}

fn save_group(
    next: &mut ReconcileRequest,
    nodes: &Nodes,
    mut group: PolicyGroup,
) -> Result<(), PolicyError> {
    group.normalize();
    let place = next.policy_groups.iter().position(|g| g.id == group.id);
    let earlier = place.map(|index| next.policy_groups[index].clone());
    if group.members.is_empty() && earlier.as_ref().is_none_or(|old| !old.members.is_empty()) {
        return Err(PolicyError::Code(PolicyErrorCode::PolicyGroupEmpty));
    }
    // A blocked group can be renamed before it has a server again.
    group.blocked_reason = earlier
        .as_ref()
        .filter(|old| old.strategy == group.strategy && is_blocked(&group))
        .and_then(|old| old.blocked_reason);
    group.validate(match group.blocked_reason {
        Some(_) => ValidationMode::TrustedRepair,
        None => ValidationMode::UserEdit,
    })?;
    for member in &group.members {
        validate_server_in_catalog(&member.server, Some(nodes))?;
    }

    // Taken out by the user, unlike the members that wait for their server.
    let taken_out = |id: &str| {
        let was_in = earlier.as_ref().is_some_and(|old| old.member(id).is_some());
        was_in && group.member(id).is_none()
    };
    forget_members(next, |group_id, id| group_id == group.id && taken_out(id));
    match place {
        Some(index) => next.policy_groups[index] = group,
        None => next.policy_groups.push(group),
    }
    Ok(())
}

fn select_member(
    next: &mut ReconcileRequest,
    nodes: &Nodes,
    group_id: &str,
    member_id: &str,
) -> Result<(), PolicyError> {
    let group = next
        .policy_groups
        .iter_mut()
        .find(|group| group.id == group_id)
        .ok_or(PolicyError::ReferenceMissing("groupId"))?;
    if group.strategy != PolicyGroupStrategy::Select {
        return Err(PolicyError::Code(
            PolicyErrorCode::PolicyStrategyUnsupported,
        ));
    }
    group
        .member(member_id)
        .filter(|member| validate_server_in_catalog(&member.server, Some(nodes)).is_ok())
        .ok_or(PolicyError::MemberUnavailable("memberId"))?;
    group.selected_member_id = Some(member_id.to_owned());
    group.blocked_reason = None;
    Ok(())
}

fn delete_group(
    next: &mut ReconcileRequest,
    nodes: Nodes,
    group_id: &str,
    resolution: Option<&Resolution>,
) -> Result<(), PolicyError> {
    let place = next
        .policy_groups
        .iter()
        .position(|group| group.id == group_id)
        .ok_or(PolicyError::ReferenceMissing("groupId"))?;
    next.policy_groups.remove(place);
    let names = |target: &PolicyTarget| matches!(target, PolicyTarget::Group { group_id: named } if named == group_id);
    let in_use = PolicyError::Code(PolicyErrorCode::PolicyGroupInUse);
    retarget(next, nodes, names, resolution, in_use)
}

fn remove_servers(
    next: &mut ReconcileRequest,
    mut nodes: Nodes,
    servers: &BTreeSet<ServerRef>,
    subscription_ids: &BTreeSet<String>,
    resolution: Option<&Resolution>,
) -> Result<(), PolicyError> {
    if let Some(Resolution::ReplaceWith { target }) = resolution
        && !matches!(
            target,
            PolicyTarget::Server { .. } | PolicyTarget::Group { .. }
        )
    {
        return Err(PolicyError::InvalidField("target"));
    }
    let undecided = PolicyError::ReferenceMissing("server");
    let of_subscription = |server: &ServerRef| subscription_ids.contains(&server.subscription_id);
    let removed = |server: &ServerRef| servers.contains(server) || of_subscription(server);
    // `resolution` is about the servers that a rule names and the members a group cannot go on
    // without. Any other of `servers` keeps its place in its groups, for when it is shown again.
    let targets = next
        .profiles
        .iter()
        .flat_map(|profile| &profile.policy.rules);
    let mut decided: BTreeSet<ServerRef> = targets
        .filter_map(|rule| match rule.target() {
            Some(PolicyTarget::Server { server }) => Some(server.clone()),
            _ => None,
        })
        .collect();
    for group in &next.policy_groups {
        let emptied = group.members.iter().all(|member| removed(&member.server));
        let selected = group.selected_member_id.as_ref();
        let needed = group
            .members
            .iter()
            .filter(|m| emptied || Some(&m.id) == selected);
        decided.extend(needed.map(|member| member.server.clone()));
    }
    let lost = |server: &ServerRef| {
        of_subscription(server) || servers.contains(server) && decided.contains(server)
    };
    nodes.retain(|server, _| !removed(server));
    // Gone from the catalog, a server would be looked for among those that are the same as it.
    for node in &mut next.catalog_nodes {
        node.hidden |= removed(&node.server);
    }
    let mut gone = BTreeSet::new();
    for group in &mut next.policy_groups {
        let selected = group.selected_member_id.as_deref();
        let selected = selected.and_then(|id| group.member(id));
        let selected = selected.map(|member| member.server.clone());
        let selected_lost = selected.as_ref().is_some_and(&lost);
        let gone_members = group.members.iter().filter(|m| lost(&m.server)).count();
        let replacement = match resolution {
            _ if gone_members == 0 => continue,
            // The members wait for their servers.
            Some(Resolution::Repair) => continue,
            None if selected_lost || gone_members == group.members.len() => return Err(undecided),
            None => continue,
            Some(Resolution::ReplaceWith {
                target: PolicyTarget::Server { server },
            }) => Some(server),
            Some(_) => None,
        };
        let (group_id, mut seen) = (group.id.clone(), BTreeSet::new());
        group.members.retain_mut(|member| {
            if lost(&member.server)
                && let Some(server) = replacement
            {
                member.server = server.clone();
            }
            let stays = !lost(&member.server) && seen.insert(member.server.clone());
            if !stays {
                gone.insert((group_id.clone(), member.id.clone()));
            }
            stays
        });
        let selected = if selected_lost {
            replacement
        } else {
            selected.as_ref()
        };
        let selected = group.members.iter().find(|m| Some(&m.server) == selected);
        group.selected_member_id = selected.map(|member| member.id.clone());
        let reason = group.blocked_reason.unwrap_or(UnavailableReason::Missing);
        group.blocked_reason = is_blocked(group).then_some(reason);
    }
    forget_members(next, |group_id, id| {
        gone.contains(&(group_id.to_owned(), id.to_owned()))
    });
    let names = |target: &PolicyTarget| matches!(target, PolicyTarget::Server { server } if removed(server));
    retarget(next, nodes, names, resolution, undecided)
}

/// Gives every rule whose target `names` what is removed the target of `resolution`.
fn retarget(
    next: &mut ReconcileRequest,
    nodes: Nodes,
    names: impl Fn(&PolicyTarget) -> bool,
    resolution: Option<&Resolution>,
    undecided: PolicyError,
) -> Result<(), PolicyError> {
    let target = match resolution {
        None => None,
        Some(Resolution::Block) => Some(PolicyTarget::Block),
        Some(Resolution::Repair) => Some(PolicyTarget::Unavailable {
            reason: UnavailableReason::Missing,
        }),
        Some(Resolution::ReplaceWith { target }) => {
            check_new_target(target, &catalog(nodes, &next.policy_groups)?)?;
            Some(target.clone())
        }
    };
    next.profiles
        .iter_mut()
        .flat_map(|profile| &mut profile.policy.rules)
        .filter_map(PolicyRule::target_mut)
        .filter(|old| names(old))
        .try_for_each(|old| {
            *old = target.clone().ok_or(undecided)?;
            Ok(())
        })
}

fn catalog(nodes: Nodes, groups: &[PolicyGroup]) -> Result<PolicyCatalogContext, PolicyError> {
    // The servers of other groups are not this edit's: reconciling settles them.
    let groups = PolicyCatalogContext::new(None, groups.to_vec(), ValidationMode::TrustedRepair)?;
    Ok(PolicyCatalogContext {
        nodes: Some(nodes),
        ..groups
    })
}

fn check_new_target(
    target: &PolicyTarget,
    catalog: &PolicyCatalogContext,
) -> Result<(), PolicyError> {
    target.validate_in_catalog(ValidationMode::UserEdit, catalog)?;
    let PolicyTarget::Group { group_id } = target else {
        return Ok(());
    };
    let group = &catalog.groups[group_id];
    if group.is_repair_blocked() {
        return Err(PolicyError::Code(PolicyErrorCode::PolicyGroupEmpty));
    }
    // A connect refuses the whole group for such a member; one that is gone only leaves it.
    let nodes = catalog.nodes.iter();
    let members = nodes.flat_map(|nodes| group.members.iter().filter_map(|m| nodes.get(&m.server)));
    members
        .filter(|node| !node.hidden)
        .try_for_each(validate_catalog_node_eligibility)
}

fn is_blocked(group: &PolicyGroup) -> bool {
    group.members.is_empty()
        || group.strategy == PolicyGroupStrategy::Select && group.selected_member_id.is_none()
}

/// Members are followed after their server is gone; the ones `gone` names must not come back.
fn forget_members(next: &mut ReconcileRequest, gone: impl Fn(&str, &str) -> bool) {
    next.bindings.retain(|binding| match &binding.locator {
        BindingLocator::GroupMember {
            group_id,
            member_id,
        } => !gone(group_id, member_id),
        _ => true,
    });
}
