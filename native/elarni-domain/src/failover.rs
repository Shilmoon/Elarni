//! Which servers a running core changes to by itself: the `"failoverPlan"` sub-operation of
//! `"recoveryDecision"`. The host sends compileProfile's `"failover"`, the servers it stands for
//! and what is left of the config once its addresses are resolved; the reply is the `"failover"`
//! of the core's start request (libXray's FailoverSpec) and the server each of its members is.

use std::collections::{HashMap, HashSet};

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

const MAX_PAGES: usize = 8;

fn whole_group() -> bool {
    true
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct FailoverPlanRequest {
    #[allow(dead_code)]
    op: String,
    /// compileProfile's `"failover"`; null when it made none.
    compiled: Value,
    /// The balancers of the resolved config, by tag.
    balancers: Vec<String>,
    /// Its outbounds, each with its `tag` and `protocol`. A server without an address is a
    /// `blackhole`.
    outbounds: Vec<Value>,
    selected: String,
    /// The servers a member's `candidate` counts in, and those its `server` counts in.
    #[serde(default)]
    candidates: Vec<String>,
    #[serde(default)]
    backups: Vec<String>,
    /// The order to try the servers in, where it is not the compiler's.
    #[serde(default)]
    order: Vec<String>,
    /// Pages that tell a server answers, and large files that tell a stalled one.
    targets: Vec<Value>,
    #[serde(default)]
    transfers: Vec<Value>,
    /// The pages of a provider's group, where they are not `targets`.
    #[serde(default)]
    group_targets: Vec<Value>,
    /// A provider group's reserve servers and its other members.
    #[serde(default)]
    reserve: Vec<String>,
    #[serde(default)]
    group: Vec<String>,
    /// The backup the tunnel starts on while the selected server's name has no address
    /// (prepareConfig's `"selectedRecoveryTag"`).
    #[serde(default)]
    promoted: Option<String>,
    /// No member's name is blocked or unusable on every network.
    #[serde(default = "whole_group")]
    whole: bool,
}

#[derive(Serialize)]
struct FailoverSpec<'a> {
    balancer: &'a str,
    members: Vec<&'a str>,
    targets: Vec<Value>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    transfers: Vec<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    reserve: Option<Vec<&'a str>>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    missing: Vec<&'a str>,
}

/// The reply: the core's `"failover"`, null when there is nothing to move to or no page to tell a
/// server that answers by, and `"servers"`, the server each of its members is.
pub(crate) fn reply(request: &FailoverPlanRequest) -> Value {
    let (spec, servers) = plan(request).unzip();
    json!({"schemaVersion": 1, "failover": spec, "servers": servers.unwrap_or_default()})
}

/// The core is told a group's reserve, and checks the pages strictly, only while the group is
/// whole and the compiler took every member; else the reserve is left out, never an ordinary
/// backup. A whole group keeps the members whose names had no address, the selected one too, as
/// `missing`: the core starts on another and asks for them again (docs/PROVIDERS.md).
fn plan(request: &FailoverPlanRequest) -> Option<(FailoverSpec<'_>, Vec<&str>)> {
    let balancer = request.compiled.get("balancer")?.as_str()?;
    if balancer.is_empty() || !request.balancers.iter().any(|tag| tag == balancer) {
        return None;
    }
    let open: HashSet<&str> = request
        .outbounds
        .iter()
        .filter(|outbound| text(outbound, "protocol") != Some("blackhole"))
        .filter_map(|outbound| text(outbound, "tag"))
        .collect();
    // Every server the compiler took, resolved or not, by its outbound; the first is the selected
    // server's own.
    let mut members: Vec<(&str, &str)> = Vec::new();
    for member in request.compiled.get("members")?.as_array()? {
        let tag = text(member, "tag")?;
        let server = if members.is_empty() {
            Some(request.selected.as_str())
        } else {
            server(request, member)
        };
        if let Some(server) = server
            && !members.iter().any(|(taken, _)| *taken == tag)
        {
            members.push((tag, server));
        }
    }
    let taken: HashSet<&str> = members.iter().map(|(_, server)| *server).collect();
    let reserved: HashSet<&str> = request.reserve.iter().map(String::as_str).collect();
    let strict = request.whole
        && !reserved.is_empty()
        && (request.group.iter().chain(&request.reserve)).all(|id| taken.contains(id.as_str()))
        && members.iter().any(|(tag, _)| open.contains(tag));
    if !strict {
        // Without a whole group the tunnel does not start without the selected server's own
        // outbound or the backup promoted in its place, and no metered server takes the traffic.
        if !open.contains(members.first()?.0) {
            let promoted = request.promoted.as_deref();
            let promoted = promoted.filter(|tag| open.contains(tag))?;
            let place = members.iter().position(|(tag, _)| *tag == promoted)?;
            members[..=place].rotate_right(1);
        }
        members.retain(|(tag, server)| open.contains(tag) && !reserved.contains(server));
    }
    let reserve = strict.then(|| {
        let metered = members.iter().filter(|(_, id)| reserved.contains(id));
        metered.map(|(tag, _)| *tag).collect()
    });
    if let Some(others) = members.get_mut(1..) {
        let mut place = HashMap::new();
        for (index, id) in request.order.iter().enumerate() {
            place.entry(id.as_str()).or_insert(index);
        }
        others.sort_by_key(|(_, id)| place.get(id).copied().unwrap_or(usize::MAX));
    }
    let targets = if strict && !request.group_targets.is_empty() {
        &request.group_targets
    } else {
        &request.targets
    };
    let spec = FailoverSpec {
        balancer,
        members: members.iter().map(|(tag, _)| *tag).collect(),
        targets: pages(targets, strict),
        transfers: pages(&request.transfers, false),
        reserve,
        missing: (members.iter().map(|(tag, _)| *tag))
            .filter(|tag| !open.contains(tag))
            .collect(),
    };
    (members.len() >= 2 && !request.targets.is_empty() && !spec.targets.is_empty())
        .then(|| (spec, members.into_iter().map(|(_, id)| id).collect()))
}

/// The server a member after the first is, by its place in its list.
fn server<'a>(request: &'a FailoverPlanRequest, member: &Value) -> Option<&'a str> {
    let (list, place) = match member.get("candidate").and_then(Value::as_u64) {
        Some(place) => (&request.candidates, place),
        None => (&request.backups, member.get("server")?.as_u64()?),
    };
    list.get(usize::try_from(place).ok()?).map(String::as_str)
}

fn pages(from: &[Value], expected: bool) -> Vec<Value> {
    (from.iter().take(MAX_PAGES))
        .filter_map(|page| {
            let mut kept = json!({"url": text(page, "url")?});
            if expected && let Some(status) = page.get("expectedStatus").and_then(Value::as_i64) {
                kept["expectedStatus"] = json!(status);
            }
            Some(kept)
        })
        .collect()
}

fn text<'a>(value: &'a Value, key: &str) -> Option<&'a str> {
    value.get(key)?.as_str().filter(|text| !text.is_empty())
}
