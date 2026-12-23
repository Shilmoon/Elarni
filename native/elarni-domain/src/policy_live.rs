//! The live status of a running tunnel's server groups, as the core gives it by slot, checked and
//! joined with the groups the tunnel was made from.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::policy::{
    PolicyError, PolicyGroup, PolicyGroupStrategy, ROUTING_POLICY_VERSION, ServerRef,
};

const MAX_TEXT_BYTES: usize = 128;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct LiveStatusRequest {
    /// The reply of the core to `readPolicyGroups`, `selectPolicyMember` or `checkPolicyGroup`.
    status: LiveStatus,
    /// The groups of the revision in [status], by slot: as the catalog keeps them, with any `label` of a member.
    groups: Vec<InstalledGroup>,
}

#[derive(Deserialize)]
struct InstalledGroup {
    id: String,
    name: String,
    strategy: PolicyGroupStrategy,
    members: Vec<InstalledMember>,
}

#[derive(Deserialize)]
struct InstalledMember {
    id: String,
    label: Option<String>,
    server: ServerRef,
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct LiveStatus {
    #[serde(skip_deserializing)]
    policy_version: u32,
    session: String,
    revision: u64,
    policy_sequence: u64,
    groups: Vec<LiveGroup>,
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct LiveGroup {
    slot: usize,
    #[serde(skip_deserializing)]
    group_id: String,
    #[serde(skip_deserializing)]
    name: String,
    generation: u64,
    strategy: PolicyGroupStrategy,
    state: GroupState,
    #[serde(skip_serializing_if = "Option::is_none")]
    active: Option<usize>,
    #[serde(skip_deserializing, skip_serializing_if = "Option::is_none")]
    active_member_id: Option<String>,
    #[serde(skip_deserializing, skip_serializing_if = "Option::is_none")]
    active_member_label: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    reason: Option<String>,
    members: Vec<LiveMember>,
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct LiveMember {
    slot: usize,
    #[serde(skip_deserializing)]
    member_id: String,
    #[serde(skip_deserializing, skip_serializing_if = "Option::is_none")]
    label: Option<String>,
    #[serde(skip_deserializing)]
    server: Option<ServerRef>,
    state: MemberState,
    #[serde(skip_serializing_if = "Option::is_none")]
    reason: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    latency_ms: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    sample_age_ms: Option<u64>,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum GroupState {
    Inactive,
    Checking,
    Ready,
    Degraded,
    Blocked,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum MemberState {
    Available,
    Active,
    Unavailable,
}

/// The reply of [policy_live_status] as an explanation takes it back, with whether the tunnel runs an older catalog.
#[derive(Clone, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RunningStatus {
    pub(crate) revision: u64,
    pub(crate) policy_sequence: u64,
    #[serde(default)]
    pub(crate) using_previous_config: bool,
    pub(crate) groups: Vec<RunningGroup>,
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct RunningGroup {
    pub(crate) group_id: String,
    pub(crate) generation: u64,
    strategy: PolicyGroupStrategy,
    pub(crate) state: GroupState,
    pub(crate) active_member_id: Option<String>,
    pub(crate) reason: Option<String>,
    pub(crate) members: Vec<RunningMember>,
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct RunningMember {
    pub(crate) member_id: String,
    server: ServerRef,
    pub(crate) state: MemberState,
    pub(crate) reason: Option<String>,
    pub(crate) latency_ms: Option<i64>,
    pub(crate) sample_age_ms: Option<i64>,
}

impl RunningStatus {
    /// Without the groups that [groups], the catalog of today, has otherwise: what runs says nothing about those.
    pub(crate) fn still_in(&self, groups: &BTreeMap<String, PolicyGroup>) -> Self {
        let mut status = self.clone();
        status.groups.retain(|live| {
            groups.get(&live.group_id).is_some_and(|saved| {
                let members = saved.members.iter().map(|m| (&m.id, &m.server));
                saved.strategy == live.strategy
                    && members.eq(live.members.iter().map(|m| (&m.member_id, &m.server)))
            })
        });
        status
    }
}

/// [request]'s status with the IDs, names and servers of its groups and members. Refused as a whole
/// when it contradicts itself or those groups: a wrong name on a running server is worse than none.
pub(crate) fn policy_live_status(request: LiveStatusRequest) -> Result<LiveStatus, PolicyError> {
    let LiveStatusRequest { mut status, groups } = request;
    let session = &status.session;
    let blank = |c: char| c.is_control() || c.is_whitespace();
    ensure(
        !session.is_empty() && short(session) && !session.contains(blank),
        "session",
    )?;
    ensure(status.groups.len() == groups.len(), "groups")?;
    for (slot, (live, installed)) in status.groups.iter_mut().zip(groups).enumerate() {
        live.join(slot, installed)?;
    }
    status.policy_version = ROUTING_POLICY_VERSION;
    Ok(status)
}

impl LiveGroup {
    fn join(&mut self, slot: usize, installed: InstalledGroup) -> Result<(), PolicyError> {
        ensure(self.slot == slot, "slot")?;
        ensure(self.strategy == installed.strategy, "strategy")?;
        ensure(self.members.len() == installed.members.len(), "members")?;
        ensure(self.reason.as_deref().is_none_or(short), "reason")?;
        let running = matches!(self.state, GroupState::Ready | GroupState::Degraded);
        ensure(running == self.active.is_some(), "active")?;
        for (slot, (live, installed)) in self.members.iter_mut().zip(installed.members).enumerate()
        {
            ensure(live.slot == slot, "slot")?;
            ensure(live.reason.as_deref().is_none_or(short), "reason")?;
            let active = live.state == MemberState::Active;
            ensure(active == (self.active == Some(slot)), "active")?;
            if active {
                self.active_member_id = Some(installed.id.clone());
                self.active_member_label.clone_from(&installed.label);
            }
            live.member_id = installed.id;
            live.label = installed.label;
            live.server = Some(installed.server);
        }
        ensure(running == self.active_member_id.is_some(), "active")?;
        self.group_id = installed.id;
        self.name = installed.name;
        Ok(())
    }
}

fn short(text: &str) -> bool {
    text.len() <= MAX_TEXT_BYTES && !text.contains(char::is_control)
}

fn ensure(valid: bool, field: &'static str) -> Result<(), PolicyError> {
    if valid {
        return Ok(());
    }
    Err(PolicyError::InvalidField(field))
}

#[cfg(test)]
mod tests {
    use serde_json::{Value, json};

    use crate::policy_edit_tests::request;

    fn payload() -> Value {
        let server = |node: &str| json!({"subscriptionId": "source", "nodeId": node});
        json!({
            "policyVersion": 1,
            "status": {
                "session": "session-1", "revision": 7, "policySequence": 12,
                "groups": [
                    {
                        "slot": 0, "generation": 3, "strategy": "url-test", "state": "ready", "active": 1,
                        "members": [
                            {"slot": 0, "state": "unavailable", "reason": "timeout"},
                            {"slot": 1, "state": "active", "latencyMs": 40, "sampleAgeMs": 0},
                        ],
                    },
                    {
                        "slot": 1, "generation": 0, "strategy": "select", "state": "blocked",
                        "reason": "empty_group", "members": [],
                    },
                ],
            },
            "groups": [
                {
                    "id": "fast", "name": "Fast", "strategy": "url-test",
                    "members": [
                        {"id": "a", "label": "Berlin", "server": server("berlin")},
                        {"id": "b", "label": "Oslo", "server": server("oslo")},
                    ],
                },
                {"id": "empty", "name": "Empty", "strategy": "select", "members": []},
            ],
        })
    }

    #[test]
    fn a_live_status_names_its_groups_and_members() {
        let reply = request("policyLiveStatus", payload()).unwrap();
        assert_eq!(reply["policyVersion"], 1);
        assert_eq!(reply["session"], "session-1");
        assert_eq!(reply["revision"], 7);
        assert_eq!(reply["policySequence"], 12);
        assert_eq!(
            reply["groups"],
            json!([
                {
                    "slot": 0, "groupId": "fast", "name": "Fast", "generation": 3,
                    "strategy": "url-test", "state": "ready", "active": 1,
                    "activeMemberId": "b", "activeMemberLabel": "Oslo",
                    "members": [
                        {
                            "slot": 0, "memberId": "a", "label": "Berlin", "state": "unavailable",
                            "reason": "timeout",
                            "server": {"subscriptionId": "source", "nodeId": "berlin"},
                        },
                        {
                            "slot": 1, "memberId": "b", "label": "Oslo", "state": "active",
                            "latencyMs": 40, "sampleAgeMs": 0,
                            "server": {"subscriptionId": "source", "nodeId": "oslo"},
                        },
                    ],
                },
                {
                    "slot": 1, "groupId": "empty", "name": "Empty", "generation": 0,
                    "strategy": "select", "state": "blocked", "reason": "empty_group", "members": [],
                },
            ])
        );
    }

    // A wrong name on a running server is worse than none.
    #[test]
    fn a_status_that_does_not_fit_its_groups_is_refused() {
        let long = "x".repeat(129);
        for (path, value) in [
            ("/status/session", json!("")),
            ("/status/session", json!("two words")),
            ("/status/revision", json!(-1)),
            ("/status/policySequence", json!(1.5)),
            ("/status/groups", json!([])),
            ("/status/groups/0/slot", json!(1)),
            ("/status/groups/0/strategy", json!("fallback")),
            ("/status/groups/0/state", json!("blocked")),
            ("/status/groups/0/state", json!("Ready")),
            ("/status/groups/0/active", json!(0)),
            ("/status/groups/0/active", json!(2)),
            ("/status/groups/0/active", Value::Null),
            ("/status/groups/1/active", json!(0)),
            ("/status/groups/1/state", json!("ready")),
            ("/status/groups/1/reason", json!("two\nlines")),
            ("/status/groups/0/members/0/state", json!("active")),
            ("/status/groups/0/members/1/state", json!("available")),
            ("/status/groups/0/members/0/slot", json!(1)),
            ("/status/groups/0/members/0/reason", json!(long)),
            ("/status/groups/0/members/1/latencyMs", json!(-1)),
            ("/status/groups/0/groupId", json!("other")),
            ("/status/tag", json!("proxy")),
            ("/groups/1/members", json!([{"id": "c", "server": {}}])),
        ] {
            let mut payload = payload();
            let (parent, key) = path.rsplit_once('/').unwrap();
            payload.pointer_mut(parent).unwrap()[key] = value.clone();
            let refused = request("policyLiveStatus", payload).unwrap_err();
            assert_eq!(refused["code"], "policy_invalid", "{path} = {value}");
        }
    }
}
