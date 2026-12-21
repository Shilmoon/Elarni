//! The routes of one tunnel under its routing policies, and the servers and groups they name, as
//! every platform compiles and shows them.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::model::{PolicyGroupRuntime, RouteModelV2};
use crate::policy::{
    ManagedListState, MissingManagedListBehavior, PolicyCatalogContext, PolicyError, PolicyGroup,
    PolicySlotMap, ROUTING_POLICY_VERSION, RouteModelV2Options, RoutingPolicy, ServerRef,
    TargetSlotResolution, ValidationMode, resolve_effective_route_model_v2,
};
use crate::routing::HappRoutingProfile;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct PolicyPlanRequest {
    /// The profile of the tunnel's server, then those of its backups.
    routes: Vec<PlanRoute>,
    groups: Vec<PolicyGroup>,
}

/// A routing profile as the catalogs keep it; one without a profile sends everything to the proxy.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PlanRoute {
    profile: Option<HappRoutingProfile>,
    policy: Option<RoutingPolicy>,
    /// The domains of the managed lists that were downloaded.
    #[serde(default)]
    lists: BTreeMap<String, Vec<String>>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct PolicyPlan {
    policy_version: u32,
    routes: Vec<PlannedRoute>,
    /// The server of each slot. The app adds its config: the plan has no secrets.
    servers: Vec<ServerRef>,
    group_ids: Vec<String>,
    /// `policyRouting.groups` for the groups of `group_ids`.
    groups: Vec<PolicyGroupRuntime>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct PlannedRoute {
    routes_v2: RouteModelV2,
    missing_managed_sources: Vec<String>,
}

pub(crate) fn policy_plan(request: PolicyPlanRequest) -> Result<PolicyPlan, PolicyError> {
    let mode = ValidationMode::TrustedRepair;
    let catalog = PolicyCatalogContext::new(None, request.groups, mode)?;
    let mut slots = PolicySlotMap::new();
    let mut routes = Vec::with_capacity(request.routes.len());
    for route in request.routes {
        let Some(profile) = route.profile else {
            routes.push(PlannedRoute {
                routes_v2: RouteModelV2::proxy_only(),
                missing_managed_sources: Vec::new(),
            });
            continue;
        };
        let lists = route
            .lists
            .into_iter()
            .map(|(id, domains)| (id, ManagedListState::Ready(domains)))
            .collect();
        let options = RouteModelV2Options {
            validation_mode: mode,
            catalog: Some(&catalog),
            missing_managed_lists: MissingManagedListBehavior::Record,
            slot_resolution: TargetSlotResolution::After(&slots),
        };
        let resolved =
            resolve_effective_route_model_v2(&profile, route.policy.as_ref(), &lists, &options)?;
        slots = resolved.slots;
        routes.push(PlannedRoute {
            routes_v2: resolved.route_model,
            missing_managed_sources: resolved.missing_managed_sources,
        });
    }
    let groups = (0..)
        .zip(slots.groups())
        .map(|(slot, id)| {
            let group = &catalog.groups[id];
            let selected = group
                .members
                .iter()
                .position(|member| Some(&member.id) == group.selected_member_id.as_ref());
            PolicyGroupRuntime {
                slot,
                strategy: group.strategy,
                members: group
                    .members
                    .iter()
                    .filter_map(|member| slots.server_slot(&member.server))
                    .collect(),
                selected: selected.map(|index| index as u32),
            }
        })
        .collect();
    Ok(PolicyPlan {
        policy_version: ROUTING_POLICY_VERSION,
        routes,
        servers: slots.servers().to_vec(),
        group_ids: slots.groups().to_vec(),
        groups,
    })
}
