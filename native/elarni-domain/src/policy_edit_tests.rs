//! Edits of the stored policy as the apps send them: `reconcileRoutingPolicy` with an `edit`.

use serde_json::{Value, json};

use crate::ffi::{
    ElarniBuffer, elarni_buffer_free, elarni_handle_free, elarni_handle_new, elarni_request,
};
use crate::model::RouteAction;
use crate::routing::{HappRoutingProfile, ManagedDestination, merge_managed_routing};

pub(crate) fn request(operation: &str, payload: Value) -> Result<Value, Value> {
    let raw = json!({"schemaVersion": 1, "operation": operation, "payload": payload}).to_string();
    let handle = elarni_handle_new();
    let mut out = ElarniBuffer::default();
    // SAFETY: the handle and the request live through the call; the reply is copied, then freed.
    let (status, reply) = unsafe {
        let status = elarni_request(handle, raw.as_ptr(), raw.len(), &mut out);
        let reply = std::slice::from_raw_parts(out.data, out.len).to_vec();
        elarni_buffer_free(out);
        elarni_handle_free(handle);
        (status, serde_json::from_slice(&reply).unwrap())
    };
    if status == 0 { Ok(reply) } else { Err(reply) }
}

fn server(id: &str) -> Value {
    let (source, node) = id.split_once('/').unwrap();
    json!({"subscriptionId": source, "nodeId": node})
}

fn to_server(id: &str) -> Value {
    json!({"kind": "server", "server": server(id)})
}

fn to_group(id: &str) -> Value {
    json!({"kind": "group", "groupId": id})
}

fn unavailable(reason: &str) -> Value {
    json!({"kind": "unavailable", "reason": reason})
}

/// A member is named after its server.
fn group(id: &str, strategy: &str, servers: &[&str]) -> Value {
    let members = servers
        .iter()
        .map(|id| json!({"id": id.replace('/', "-"), "server": server(id)}));
    let mut group =
        json!({"id": id, "name": id, "strategy": strategy, "members": members.collect::<Vec<_>>()});
    if strategy == "select" && !servers.is_empty() {
        group["selectedMemberId"] = group["members"][0]["id"].clone();
    }
    group
}

fn rule(id: &str, target: Value) -> Value {
    json!({"kind": "custom", "id": id, "domains": [format!("domain:{id}.example")], "ips": [], "target": target})
}

fn list(id: &str, target: Value) -> Value {
    json!({"kind": "managed", "sourceId": id, "target": target})
}

fn policy(rules: &[Value]) -> Value {
    let built_in =
        ["block", "proxy", "direct"].map(|action| json!({"kind": "builtin", "action": action}));
    json!({"version": 1, "rules": ([&built_in[..], rules].concat())})
}

/// A stored routing profile with one routing list, "corp", and one DNS list.
fn profile() -> Value {
    let source = |id: &str, destination: &str| {
        json!({
            "id": id, "url": format!("https://lists.example.invalid/{id}.txt"),
            "destination": destination, "matchMode": "subdomains",
        })
    };
    json!({
        "Name": "Work", "GlobalProxy": "true", "RouteOrder": "block-direct-proxy",
        "RemoteDNSType": "DoU", "RemoteDNSIP": "1.1.1.1",
        "DomesticDNSType": "DoU", "DomesticDNSIP": "8.8.8.8",
        "DomainStrategy": "IPIfNonMatch", "UseTags": "kept as another app wrote it",
        "ManagedSources": [source("corp", "direct"), source("names", "dns")],
    })
}

/// What an app stores, changed only by the replies of Rust.
struct Catalog {
    nodes: Vec<Value>,
    profiles: Value,
    groups: Value,
    bindings: Value,
}

impl Catalog {
    /// Servers a/1, a/2, a/3 and b/1 with nothing bound to them.
    fn new() -> Self {
        let nodes = ["a/1", "a/2", "a/3", "b/1"].into_iter().enumerate();
        Self {
            nodes: nodes
                .map(|(index, id)| {
                    json!({
                        "server": server(id), "eligibility": "eligible", "label": id,
                        "identityDigest": format!("{:064x}", index + 1),
                        "stableIdentityDigest": format!("{:064x}", index + 101),
                    })
                })
                .collect(),
            profiles: json!([]),
            groups: json!([]),
            bindings: json!([]),
        }
    }

    fn with(groups: &[Value], rules: &[Value]) -> Self {
        let mut catalog = Self::new();
        for group in groups {
            catalog.edit(json!({"kind": "saveGroup", "group": group}));
        }
        catalog.save(rules);
        catalog
    }

    fn node(&mut self, id: &str) -> &mut Value {
        let named = server(id);
        self.nodes
            .iter_mut()
            .find(|node| node["server"] == named)
            .unwrap()
    }

    fn request(&self, edit: Value) -> Result<Value, Value> {
        let mut payload = json!({
            "policyVersion": 1, "revision": 7, "catalogNodes": self.nodes,
            "profiles": self.profiles, "policyGroups": self.groups, "bindings": self.bindings,
        });
        if !edit.is_null() {
            payload["edit"] = edit;
        }
        request("reconcileRoutingPolicy", payload)
    }

    fn keep(&mut self, reply: &Value) {
        self.profiles = reply["profiles"].clone();
        self.groups = reply["policyGroups"].clone();
        self.bindings = reply["bindings"].clone();
    }

    fn edit(&mut self, edit: Value) -> Value {
        let reply = self.request(edit.clone()).unwrap();
        self.keep(&reply);
        if edit["kind"] == "removeServers" {
            let named = |list: &str, value: &Value| {
                edit[list]
                    .as_array()
                    .is_some_and(|list| list.contains(value))
            };
            for node in &mut self.nodes {
                let server = &node["server"];
                if named("servers", server) || named("subscriptionIds", &server["subscriptionId"]) {
                    node["hidden"] = json!(true);
                }
            }
        }
        // Nothing is left for the next refresh to settle.
        let again = self.request(Value::Null).unwrap();
        for part in ["profiles", "policyGroups", "bindings"] {
            assert_eq!(again[part], reply[part], "{part}");
        }
        reply
    }

    fn refresh(&mut self) {
        let reply = self.request(Value::Null).unwrap();
        self.keep(&reply);
    }

    fn refused(&self, edit: Value) -> String {
        self.request(edit).unwrap_err()["code"]
            .as_str()
            .unwrap()
            .to_owned()
    }

    fn save(&mut self, rules: &[Value]) -> Value {
        self.edit(save(&policy(
            &[&[list("corp", json!({"kind": "direct"}))], rules].concat(),
        )))
    }

    /// The target of a rule of the profile.
    fn target(&self, id: &str) -> Value {
        let rules = self.profiles[0]["policy"]["rules"].as_array().unwrap();
        let named = |rule: &&Value| rule["id"] == id || rule["sourceId"] == id;
        rules.iter().find(named).unwrap()["target"].clone()
    }

    fn group(&self, id: &str) -> Value {
        let groups = self.groups.as_array().unwrap();
        groups
            .iter()
            .find(|group| group["id"] == id)
            .unwrap()
            .clone()
    }

    /// The members of a group as "id=server", in order.
    fn members(&self, id: &str) -> Vec<String> {
        let of = |member: &Value| {
            let server = &member["server"];
            let text = |value: &Value| value.as_str().unwrap().to_owned();
            format!(
                "{}={}/{}",
                text(&member["id"]),
                text(&server["subscriptionId"]),
                text(&server["nodeId"])
            )
        };
        self.group(id)["members"]
            .as_array()
            .unwrap()
            .iter()
            .map(of)
            .collect()
    }

    /// What is remembered of the servers of rules and members, by rule or member id.
    fn remembered(&self) -> Vec<String> {
        let id = |binding: &Value| {
            let locator = &binding["locator"];
            ["ruleId", "sourceId", "memberId"]
                .iter()
                .find_map(|key| locator[key].as_str())
                .unwrap()
                .to_owned()
        };
        self.bindings.as_array().unwrap().iter().map(id).collect()
    }
}

fn save(policy: &Value) -> Value {
    json!({"kind": "savePolicy", "profileId": "work", "profile": profile(), "policy": policy})
}

fn remove(servers: &[&str], resolution: Value) -> Value {
    let servers: Vec<_> = servers.iter().map(|id| server(id)).collect();
    json!({"kind": "removeServers", "servers": servers, "resolution": resolution})
}

fn replace_with(target: Value) -> Value {
    json!({"action": "replaceWith", "target": target})
}

// Serde reads a list as a profile whose fields come in order.
#[test]
fn a_policy_is_not_saved_with_a_profile_that_is_a_list() {
    let mut edit = save(&policy(&[]));
    edit["profile"] = json!([]);
    let error = Catalog::with(&[], &[]).request(edit).unwrap_err();
    assert_eq!(error["code"], "policy_invalid", "{error}");
}

#[test]
fn a_saved_policy_remembers_its_servers_and_sets_the_portable_profile() {
    let mut catalog = Catalog::with(&[group("office", "fallback", &["a/2"])], &[]);
    let lists = [("corp".to_owned(), vec!["domain:corp.example".to_owned()])].into();
    for (target, destination, action) in [
        (json!({"kind": "direct"}), "direct", RouteAction::Direct),
        (json!({"kind": "proxy"}), "proxy", RouteAction::Proxy),
        (json!({"kind": "block"}), "block", RouteAction::Block),
        (to_server("a/1"), "block", RouteAction::Block),
        (to_group("office"), "block", RouteAction::Block),
    ] {
        let reply = catalog.edit(save(&policy(&[list("corp", target.clone())])));
        let mut portable = profile();
        portable["RouteOrder"] = json!("block-proxy-direct");
        portable["ManagedSources"][0]["destination"] = json!(destination);
        assert_eq!(
            reply["profile"], portable,
            "only the order and the list may change"
        );
        assert_eq!(catalog.target("corp"), target);

        // An app that reads no policy sends the list there; its DNS list stays one.
        let portable: HappRoutingProfile = serde_json::from_value(portable).unwrap();
        assert_eq!(
            portable.managed_sources[1].destination,
            ManagedDestination::Dns
        );
        assert_eq!(
            merge_managed_routing(&portable, &lists).unwrap().rules[0].action,
            action
        );
    }

    // A rule given another server or none drops what was known of the first.
    let corp = list("corp", json!({"kind": "direct"}));
    catalog.edit(save(&policy(&[corp.clone(), rule("r", to_server("a/1"))])));
    assert_eq!(catalog.remembered(), ["r", "a-2"]);
    catalog.edit(save(&policy(&[corp.clone(), rule("r", to_server("b/1"))])));
    assert_eq!(catalog.bindings[0]["evidence"]["server"], server("b/1"));
    catalog.edit(save(&policy(&[
        corp.clone(),
        rule("r", json!({"kind": "block"})),
    ])));
    assert_eq!(catalog.remembered(), ["a-2"]);

    // So does a policy that is gone.
    catalog.edit(save(&policy(&[corp, rule("r", to_server("a/1"))])));
    catalog.profiles = json!([]);
    catalog.refresh();
    assert_eq!(catalog.remembered(), ["a-2"]);
}

#[test]
fn a_rule_that_waits_for_its_server_does_not_hold_up_the_others() {
    let mut catalog = Catalog::with(
        &[],
        &[rule("lost", to_server("a/1")), rule("r", to_server("a/2"))],
    );
    catalog.node("a/1")["hidden"] = json!(true);
    catalog.refresh();
    let waiting = |domain: &str| {
        let mut rule = rule("lost", unavailable("missing"));
        rule["domains"] = json!([domain]);
        rule
    };
    assert_eq!(catalog.target("lost"), unavailable("missing"));
    catalog.save(&[
        waiting("domain:other.example"),
        rule("r", json!({"kind": "direct"})),
    ]);
    assert_eq!(catalog.target("lost"), unavailable("missing"));

    // It still knows its server, and returns to it.
    catalog.node("a/1")["hidden"] = json!(false);
    catalog.refresh();
    assert_eq!(catalog.target("lost"), to_server("a/1"));

    // Only a rule that already waits may be saved so.
    let edit = save(&policy(&[
        list("corp", json!({"kind": "direct"})),
        rule("new", unavailable("missing")),
    ]));
    assert_eq!(catalog.refused(edit), "policy_invalid");
}

#[test]
fn a_policy_is_refused_for_a_target_no_connect_could_use() {
    let mut catalog = Catalog::with(
        &[
            group("office", "select", &["a/3"]),
            group("spare", "fallback", &["b/1"]),
            group("mixed", "fallback", &["a/1", "a/2"]),
        ],
        &[],
    );
    catalog.edit(remove(&["a/3"], json!({"action": "block"})));
    for (state, value) in [("hidden", json!(true)), ("eligibility", json!("chained"))] {
        let id = if state == "hidden" { "a/1" } else { "a/2" };
        catalog.node(id)[state] = value;
    }
    catalog.node("b/1")["eligibility"] = json!("ambiguous");
    let corp = list("corp", json!({"kind": "direct"}));
    for (target, code) in [
        (to_server("a/1"), "policy_reference_missing"),
        (to_server("a/9"), "policy_reference_missing"),
        (to_server("a/2"), "policy_target_chained"),
        (to_server("b/1"), "policy_target_ambiguous"),
        (to_group("unknown"), "policy_reference_missing"),
        (to_group("office"), "policy_group_empty"),
        (to_group("spare"), "policy_target_ambiguous"),
        (to_group("mixed"), "policy_target_chained"),
    ] {
        let rules = [corp.clone(), rule("r", target.clone())];
        assert_eq!(catalog.refused(save(&policy(&rules))), code, "{target}");
        assert_eq!(catalog.refused(remove(&[], replace_with(target))), code);
    }

    // Its rules must answer for exactly the lists of the profile, in a form the core takes.
    let bad = |domain: &str| {
        let mut rule = rule("r", json!({"kind": "block"}));
        rule["domains"] = json!([domain]);
        rule
    };
    for rules in [
        vec![],
        vec![corp.clone(), corp.clone()],
        vec![corp.clone(), list("names", json!({"kind": "block"}))],
        vec![corp.clone(), bad("domain:пример%zz.рф")],
        vec![corp.clone(), bad("dotless:(")],
    ] {
        assert_eq!(
            catalog.refused(save(&policy(&rules))),
            "policy_invalid",
            "{rules:?}"
        );
    }
    let unknown = [corp, list("unknown", json!({"kind": "block"}))];
    assert_eq!(
        catalog.refused(save(&policy(&unknown))),
        "policy_reference_missing"
    );
}

#[test]
fn a_saved_group_keeps_the_members_that_wait_and_not_the_ones_taken_out() {
    let mut catalog = Catalog::with(&[group("g", "fallback", &["a/1", "a/2", "a/3"])], &[]);
    let mut renamed = group("g", "fallback", &["a/1", "a/2", "a/3"]);
    renamed["name"] = json!("  Office  ");
    catalog.edit(json!({"kind": "saveGroup", "group": renamed}));
    assert_eq!(catalog.group("g")["name"], "Office");

    catalog.node("a/2")["hidden"] = json!(true);
    catalog.refresh();
    assert_eq!(catalog.members("g"), ["a-1=a/1", "a-3=a/3"]);
    // a/3 is taken out, a/1 gives its place to b/1; a/2 returns between them and what is added.
    let mut edited = group("g", "fallback", &["b/1"]);
    edited["members"][0]["id"] = json!("a-1");
    catalog.edit(json!({"kind": "saveGroup", "group": edited}));
    catalog.node("a/2")["hidden"] = json!(false);
    catalog.refresh();
    assert_eq!(catalog.members("g"), ["a-1=b/1", "a-2=a/2"]);
    assert_eq!(catalog.remembered(), ["a-1", "a-2"]);
}

#[test]
fn a_group_is_refused_without_a_server_it_can_use() {
    let mut catalog = Catalog::with(&[group("g", "select", &["a/1", "a/2"])], &[]);
    catalog.node("a/3")["eligibility"] = json!("chained");
    let mut unselected = group("new", "select", &["a/1"]);
    unselected["selectedMemberId"].take();
    unselected
        .as_object_mut()
        .unwrap()
        .remove("selectedMemberId");
    let mut blocked = unselected.clone();
    blocked["blockedReason"] = json!("missing");
    let mut twice = group("new", "fallback", &["a/1", "a/1"]);
    twice["members"][1]["id"] = json!("other");
    let mut unnamed = group("new", "fallback", &["a/1"]);
    unnamed["name"] = json!("  ");
    for (group, code) in [
        (group("new", "fallback", &[]), "policy_group_empty"),
        (group("g", "select", &[]), "policy_group_empty"),
        (group("new", "fallback", &["a/3"]), "policy_target_chained"),
        (
            group("new", "fallback", &["a/9"]),
            "policy_reference_missing",
        ),
        (unselected, "policy_invalid"),
        (blocked, "policy_invalid"),
        (twice, "policy_invalid"),
        (unnamed, "policy_invalid"),
    ] {
        let edit = json!({"kind": "saveGroup", "group": group});
        assert_eq!(catalog.refused(edit), code, "{group}");
    }

    // A group whose servers are all gone can still be renamed.
    catalog.edit(remove(&["a/1", "a/2"], json!({"action": "repair"})));
    let mut empty = catalog.group("g");
    assert_eq!(
        (&empty["members"], &empty["blockedReason"]),
        (&json!([]), &json!("missing"))
    );
    empty["name"] = json!("Later");
    catalog.edit(json!({"kind": "saveGroup", "group": empty}));
    assert_eq!(catalog.group("g")["name"], "Later");
    catalog.edit(json!({"kind": "saveGroup", "group": group("g", "select", &["b/1"])}));
    assert_eq!(catalog.group("g").get("blockedReason"), None);
}

// A provider may list one server twice. The ids are the app's own, so only a refresh can mix them up.
#[test]
fn servers_with_one_configuration_are_told_apart_by_their_ids() {
    let mut catalog = Catalog::new();
    for digest in ["identityDigest", "stableIdentityDigest"] {
        catalog.node("a/2")[digest] = catalog.node("a/1")[digest].clone();
    }
    catalog.edit(json!({"kind": "saveGroup", "group": group("g", "select", &["a/1", "a/2"])}));
    catalog.save(&[rule("r", to_server("a/2"))]);
    catalog.edit(json!({"kind": "selectMember", "groupId": "g", "memberId": "a-2"}));
    assert_eq!(catalog.members("g"), ["a-1=a/1", "a-2=a/2"]);
    assert_eq!(catalog.group("g")["selectedMemberId"], "a-2");
    assert_eq!(catalog.target("r"), to_server("a/2"));
}

#[test]
fn a_member_is_selected_only_where_the_user_chooses() {
    let mut catalog = Catalog::with(
        &[
            group("g", "select", &["a/1", "a/2", "a/3"]),
            group("f", "fallback", &["a/1"]),
        ],
        &[],
    );
    let select = |group: &str, member: &str| json!({"kind": "selectMember", "groupId": group, "memberId": member});
    catalog.node("a/3")["eligibility"] = json!("ambiguous");
    for (group, member, code) in [
        ("unknown", "a-1", "policy_reference_missing"),
        ("f", "a-1", "policy_strategy_unsupported"),
        ("g", "unknown", "policy_member_unavailable"),
        ("g", "a-3", "policy_member_unavailable"),
    ] {
        assert_eq!(catalog.refused(select(group, member)), code);
    }

    // Choosing another server unblocks the group, and the lost one does not take it back.
    catalog.node("a/1")["hidden"] = json!(true);
    catalog.refresh();
    assert_eq!(catalog.group("g")["blockedReason"], "missing");
    catalog.edit(select("g", "a-2"));
    assert_eq!(catalog.group("g").get("blockedReason"), None);
    catalog.node("a/1")["hidden"] = json!(false);
    catalog.refresh();
    assert_eq!(catalog.group("g")["selectedMemberId"], "a-2");
    assert_eq!(catalog.members("g")[0], "a-1=a/1");
}

#[test]
fn a_group_in_use_is_deleted_with_a_new_target_for_its_rules() {
    let groups = [
        group("g", "fallback", &["a/1"]),
        group("other", "fallback", &["b/1"]),
    ];
    let rules = [rule("r", to_group("g")), rule("other", to_group("other"))];
    let delete = |id: &str, resolution: Value| json!({"kind": "deleteGroup", "groupId": id, "resolution": resolution});
    let catalog = Catalog::with(&groups, &rules);
    for (id, resolution, code) in [
        ("g", Value::Null, "policy_group_in_use"),
        ("unknown", Value::Null, "policy_reference_missing"),
        ("g", replace_with(to_group("g")), "policy_reference_missing"),
        (
            "g",
            replace_with(to_server("a/9")),
            "policy_reference_missing",
        ),
        ("g", replace_with(unavailable("missing")), "policy_invalid"),
    ] {
        assert_eq!(catalog.refused(delete(id, resolution)), code);
    }
    for (resolution, target) in [
        (json!({"action": "block"}), json!({"kind": "block"})),
        (json!({"action": "repair"}), unavailable("missing")),
        (replace_with(to_server("a/2")), to_server("a/2")),
        (replace_with(to_group("other")), to_group("other")),
        (
            replace_with(json!({"kind": "direct"})),
            json!({"kind": "direct"}),
        ),
        (
            replace_with(json!({"kind": "proxy"})),
            json!({"kind": "proxy"}),
        ),
        (
            replace_with(json!({"kind": "block"})),
            json!({"kind": "block"}),
        ),
    ] {
        let mut catalog = Catalog::with(&groups, &rules);
        catalog.edit(delete("g", resolution));
        assert_eq!(catalog.target("r"), target);
        assert_eq!(catalog.target("other"), to_group("other"));
        assert!(!catalog.remembered().contains(&"a-1".to_owned()));
    }
    let mut unused = Catalog::with(&groups, &[]);
    unused.edit(delete("g", Value::Null));
    assert_eq!(unused.groups.as_array().unwrap().len(), 1);
}

#[test]
fn removed_servers_ask_for_a_decision_exactly_when_the_impact_says_so() {
    let groups = [
        group("select", "select", &["a/1", "a/2"]),
        group("fallback", "fallback", &["a/2", "a/3"]),
        group("test", "url-test", &["a/3"]),
    ];
    let mut catalog = Catalog::with(&groups, &[rule("r", to_server("b/1"))]);
    let mut decisions = 0;
    let all = ["a/1", "a/2", "a/3", "b/1"];
    for chosen in 0..1 << all.len() {
        let removed: Vec<_> = (0..all.len())
            .filter(|bit| chosen >> bit & 1 == 1)
            .map(|bit| all[bit])
            .collect();
        let hide = |id: &&str| json!({"kind": "hideServer", "server": server(id)});
        let impact = request("routingPolicyImpact", json!({
            "policyVersion": 1, "mutations": removed.iter().map(hide).collect::<Vec<_>>(),
            "catalog": {
                "revision": 7, "policyGroups": catalog.groups,
                "profiles": [{"id": "work", "enabled": true, "policy": catalog.profiles[0]["policy"]}],
            },
        })).unwrap();
        let reply = catalog.request(remove(&removed, Value::Null));
        assert_eq!(
            reply.is_err(),
            impact["requiresResolution"] == true,
            "{removed:?}"
        );
        if let Err(refusal) = reply {
            decisions += 1;
            assert_eq!(refusal["code"], "policy_reference_missing");
        }
    }
    assert_eq!(decisions, 15 - 1, "only a/2 alone goes without one");

    // A server shown again returns to where it was.
    catalog.edit(remove(&["a/2"], Value::Null));
    assert_eq!(catalog.members("fallback"), ["a-3=a/3"]);
    catalog.node("a/2")["hidden"] = json!(false);
    catalog.refresh();
    assert_eq!(catalog.members("fallback"), ["a-2=a/2", "a-3=a/3"]);
}

#[test]
fn removed_servers_leave_their_rules_and_groups_as_decided() {
    let groups = [
        group("select", "select", &["a/1", "a/2", "b/1"]),
        group("fallback", "fallback", &["a/2", "a/1", "a/3"]),
        group("only", "url-test", &["a/1"]),
    ];
    let rules = [
        rule("r", to_server("a/1")),
        rule("g", to_group("only")),
        rule("other", to_server("a/2")),
    ];
    let after = |resolution: Value| {
        let mut catalog = Catalog::with(&groups, &rules);
        let hidden = catalog.edit(remove(&["a/1"], resolution));
        assert_eq!(hidden.get("profile"), None);
        assert_eq!(catalog.target("g"), to_group("only"));
        assert_eq!(catalog.target("other"), to_server("a/2"));
        let mut shown = Catalog::new();
        shown.keep(&hidden);
        shown.refresh();
        (catalog, shown)
    };

    // Blocked for good.
    let (hidden, shown) = after(json!({"action": "block"}));
    assert_eq!(hidden.target("r"), json!({"kind": "block"}));
    assert_eq!(hidden.group("select")["blockedReason"], "missing");
    assert_eq!(hidden.group("only")["blockedReason"], "missing");
    assert_eq!(hidden.members("fallback"), ["a-2=a/2", "a-3=a/3"]);
    assert_eq!(
        (&shown.profiles, &shown.groups),
        (&hidden.profiles, &hidden.groups)
    );

    // Waiting for the server, which brings all of it back.
    let (hidden, shown) = after(json!({"action": "repair"}));
    assert_eq!(hidden.target("r"), unavailable("missing"));
    assert_eq!(hidden.group("select")["blockedReason"], "missing");
    let before = Catalog::with(&groups, &rules);
    assert_eq!(
        (&shown.profiles, &shown.groups),
        (&before.profiles, &before.groups)
    );

    // Another server takes over the place, the member and the selection.
    let (hidden, shown) = after(replace_with(to_server("a/3")));
    assert_eq!(hidden.target("r"), to_server("a/3"));
    assert_eq!(hidden.members("select"), ["a-1=a/3", "a-2=a/2", "b-1=b/1"]);
    assert_eq!(hidden.group("select")["selectedMemberId"], "a-1");
    assert_eq!(hidden.members("fallback"), ["a-2=a/2", "a-1=a/3"]);
    assert_eq!(hidden.members("only"), ["a-1=a/3"]);
    assert_eq!(
        (&shown.profiles, &shown.groups),
        (&hidden.profiles, &hidden.groups)
    );
    // One that is a member already is selected as that member.
    let (hidden, _) = after(replace_with(to_server("b/1")));
    assert_eq!(hidden.members("select"), ["a-1=b/1", "a-2=a/2"]);
    assert_eq!(hidden.group("select")["selectedMemberId"], "a-1");

    // A group is no member of a group.
    let (hidden, _) = after(replace_with(to_group("fallback")));
    assert_eq!(hidden.target("r"), to_group("fallback"));
    assert_eq!(hidden.group("only")["members"], json!([]));

    let catalog = Catalog::with(&groups, &rules);
    for target in [to_server("a/1"), to_group("unknown")] {
        assert_eq!(
            catalog.refused(remove(&["a/1"], replace_with(target))),
            "policy_reference_missing"
        );
    }
    assert_eq!(
        catalog.refused(remove(&["a/1"], replace_with(to_group("only")))),
        "policy_group_empty"
    );
    assert_eq!(
        catalog.refused(remove(&["a/1"], replace_with(json!({"kind": "direct"})))),
        "policy_invalid"
    );
}

#[test]
fn a_decision_leaves_alone_the_groups_that_go_on_without_a_removed_server() {
    let groups = [
        group("fallback", "fallback", &["a/2", "a/3"]),
        group("select", "select", &["a/3", "a/2"]),
    ];
    for (resolution, target) in [
        (replace_with(to_server("b/1")), to_server("b/1")),
        (json!({"action": "block"}), json!({"kind": "block"})),
    ] {
        let mut catalog = Catalog::with(&groups, &[rule("r", to_server("a/1"))]);
        catalog.edit(remove(&["a/1", "a/2"], resolution));
        assert_eq!(catalog.target("r"), target);
        assert_eq!(catalog.members("fallback"), ["a-3=a/3"]);
        assert_eq!(catalog.members("select"), ["a-3=a/3"]);

        catalog.node("a/2")["hidden"] = json!(false);
        catalog.refresh();
        assert_eq!(catalog.members("fallback"), ["a-2=a/2", "a-3=a/3"]);
        assert_eq!(catalog.members("select"), ["a-3=a/3", "a-2=a/2"]);
    }
}

// Two servers of a subscription may be the same but for their ids.
#[test]
fn a_removed_server_is_not_taken_for_its_twin() {
    let mut catalog = Catalog::new();
    for digest in ["identityDigest", "stableIdentityDigest"] {
        catalog.node("a/2")[digest] = catalog.node("a/1")[digest].clone();
    }
    catalog.edit(json!({"kind": "saveGroup", "group": group("g", "select", &["a/1", "a/2"])}));
    catalog.edit(json!({"kind": "selectMember", "groupId": "g", "memberId": "a-2"}));
    catalog.save(&[rule("r", to_server("a/1"))]);
    catalog.edit(remove(&["a/1"], json!({"action": "repair"})));
    assert_eq!(catalog.members("g"), ["a-2=a/2"]);
    assert_eq!(catalog.group("g")["selectedMemberId"], "a-2");
    assert_eq!(catalog.group("g").get("blockedReason"), None);
    assert_eq!(catalog.target("r"), unavailable("missing"));

    catalog.node("a/1")["hidden"] = json!(false);
    catalog.refresh();
    assert_eq!(catalog.members("g"), ["a-1=a/1", "a-2=a/2"]);
    assert_eq!(catalog.group("g")["selectedMemberId"], "a-2");
    assert_eq!(catalog.target("r"), to_server("a/1"));
}

#[test]
fn a_subscription_takes_all_its_servers_with_it() {
    let groups = [group("g", "fallback", &["b/1", "a/1", "a/2"])];
    let rules = [rule("r", to_server("a/3")), rule("g", to_group("g"))];
    let mut catalog = Catalog::with(&groups, &rules);
    let remove = |resolution: Value| json!({"kind": "removeServers", "subscriptionIds": ["a"], "resolution": resolution});
    assert_eq!(
        catalog.refused(remove(replace_with(to_server("a/1")))),
        "policy_reference_missing"
    );
    catalog.edit(remove(replace_with(to_server("b/1"))));
    assert_eq!(catalog.target("r"), to_server("b/1"));
    assert_eq!(catalog.members("g"), ["b-1=b/1"]);
}

#[test]
fn an_edit_is_read_strictly() {
    let catalog = Catalog::with(&[group("g", "select", &["a/1"])], &[]);
    let select = json!({"kind": "selectMember", "groupId": "g", "memberId": "a-1"});
    catalog.request(select.clone()).unwrap();
    let mut extra = select.clone();
    extra["force"] = json!(true);
    for edit in [
        extra,
        json!({"kind": "selectMember", "groupId": "g"}),
        json!({"kind": "unknown"}),
        json!([select]),
        json!({"kind": "deleteGroup", "groupId": "g", "resolution": {"action": "ignore"}}),
    ] {
        assert_eq!(catalog.refused(edit), "policy_invalid");
    }
}

// An app that loads its catalog asks what removing nothing changes: the answer needs a whole one.
#[test]
fn a_loaded_catalog_is_checked_whole() {
    let groups = [group("g", "fallback", &["a/1", "a/2"])];
    let rules = [rule("r", to_server("a/3")), rule("g", to_group("g"))];
    let catalog = Catalog::with(&groups, &rules);
    let whole = json!({
        "revision": 7, "policyGroups": catalog.groups, "policyBindings": catalog.bindings,
        "profiles": [{
            "id": "work", "enabled": true, "isProviderOriginal": false,
            "policy": catalog.profiles[0]["policy"], "routeOrder": "block-proxy-direct",
            "managedSources": [
                {"id": "corp", "destination": "direct"}, {"id": "names", "destination": "dns"},
            ],
        }],
    });
    let load = |catalog: &Value| {
        let payload = json!({"policyVersion": 1, "catalog": catalog, "mutations": []});
        request("routingPolicyImpact", payload)
    };
    assert_eq!(load(&whole).unwrap()["hasImpact"], false);

    let broken = |change: &dyn Fn(&mut Value)| {
        let mut catalog = whole.clone();
        change(&mut catalog);
        load(&catalog).unwrap_err()["code"].clone()
    };
    let no_group = broken(&|catalog| catalog["policyGroups"] = json!([]));
    assert_eq!(no_group, "policy_reference_missing");
    let digest = broken(&|catalog| {
        catalog["policyBindings"][0]["evidence"]["identityDigest"] = json!("not a digest");
    });
    assert_eq!(digest, "policy_invalid");
    let twice = broken(&|catalog| {
        let first = catalog["policyBindings"][0].clone();
        catalog["policyBindings"]
            .as_array_mut()
            .unwrap()
            .push(first);
    });
    assert_eq!(twice, "policy_invalid");

    // The profile and its policy name the same lists, in the same order.
    let lists =
        |lists: Value| broken(&|catalog| catalog["profiles"][0]["managedSources"] = lists.clone());
    let source = |id: &str, to: &str| json!({"id": id, "destination": to});
    assert_eq!(lists(json!([])), "policy_reference_missing");
    for wrong in [
        json!([source("corp", "dns")]),
        json!([source("corp", "direct"), source("other", "block")]),
        json!([source("corp", "direct"), source("corp", "dns")]),
    ] {
        assert_eq!(lists(wrong), "policy_invalid");
    }
    let order =
        broken(&|catalog| catalog["profiles"][0]["routeOrder"] = json!("direct-proxy-block"));
    assert_eq!(order, "policy_invalid");
}

// A backup may have the list's destination from before its rule was given a server.
#[test]
fn a_restored_profile_says_what_its_policy_does() {
    let restore = |profile: Value| {
        let catalog = json!({
            "version": 2, "subscriptions": [], "assignments": {}, "policyGroups": [],
            "routes": [{
                "id": "work", "enabled": true, "edited": true, "profile": profile,
                "policy": policy(&[list("corp", unavailable("missing"))]),
            }],
        });
        request(
            "validateCatalogBackupV2",
            json!({"catalog": catalog, "remapIds": true}),
        )
    };
    let mut stored = profile();
    let fields = stored.as_object_mut().unwrap();
    fields.remove("UseTags");
    fields.remove("RouteOrder");
    let reply = restore(stored.clone()).unwrap();
    let profile = &reply["catalog"]["routes"][0]["profile"];
    assert_eq!(profile["RouteOrder"], "block-proxy-direct");
    assert_eq!(profile["ManagedSources"][0]["destination"], "block");
    assert_eq!(profile["ManagedSources"][1]["destination"], "dns");

    stored["RouteOrder"] = json!("direct-proxy-block");
    assert_eq!(restore(stored).unwrap_err()["code"], "invalid_backup");
}
