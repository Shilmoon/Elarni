//! Contract, validation, boundary, cycle, redaction, and v1-compatibility tests
//! for typed local policies, shared groups, and v2 effective route targets (PR 02).

use std::collections::{BTreeMap, BTreeSet};

use serde::Deserialize;
use serde_json::{Value, json};

use crate::compiler::{
    CompileError, CompiledRouteArmKind, compile_routes_v2,
    compile_xray_outbound_config_with_options,
};
use crate::model::*;
use crate::policy::*;
use crate::routing::{
    HappRoutingProfile, ManagedDestination, ManagedMatchMode, ManagedSource, RouteOrder,
    RoutingImport, decode_routing, merge_managed_routing,
};
use crate::test_support::WorkClock;

const CONTRACT_FIXTURE: &str = include_str!("../tests/fixtures/policy_contract.json");

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ContractFixture {
    catalog_nodes: Vec<FixtureNode>,
    healthy_groups: Vec<Value>,
    repair_groups: Vec<Value>,
    healthy_policies: Vec<Value>,
    repair_policies: Vec<Value>,
    route_models_v2: Vec<Value>,
    reject_deserialize: Vec<RejectCase>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct FixtureNode {
    server: ServerRef,
    node: CatalogNode,
}

#[derive(Deserialize)]
struct RejectCase {
    name: String,
    #[serde(rename = "type")]
    kind: String,
    json: String,
}

fn fixture() -> ContractFixture {
    serde_json::from_str(CONTRACT_FIXTURE).expect("valid policy_contract.json fixture")
}

fn srv(sub: &str, node: &str) -> ServerRef {
    ServerRef {
        subscription_id: sub.into(),
        node_id: node.into(),
    }
}

fn mem(id: &str, sub: &str, node: &str) -> PolicyGroupMember {
    PolicyGroupMember {
        id: id.into(),
        server: srv(sub, node),
    }
}

fn grp(
    id: &str,
    name: &str,
    strat: PolicyGroupStrategy,
    members: Vec<PolicyGroupMember>,
) -> PolicyGroup {
    PolicyGroup {
        id: id.into(),
        name: name.into(),
        strategy: strat,
        members,
        selected_member_id: None,
        blocked_reason: None,
    }
}

fn fb(id: &str, name: &str, members: Vec<PolicyGroupMember>) -> PolicyGroup {
    grp(id, name, PolicyGroupStrategy::Fallback, members)
}

fn builtins(order: [RouteAction; 3]) -> Vec<PolicyRule> {
    order
        .into_iter()
        .map(|action| PolicyRule::Builtin { action })
        .collect()
}

fn policy_with(extra: impl IntoIterator<Item = PolicyRule>) -> RoutingPolicy {
    let mut rules = builtins([RouteAction::Block, RouteAction::Proxy, RouteAction::Direct]);
    rules.extend(extra);
    RoutingPolicy {
        version: ROUTING_POLICY_VERSION,
        rules,
    }
}

fn custom(id: &str, domains: &[&str], ips: &[&str], target: PolicyTarget) -> PolicyRule {
    PolicyRule::Custom {
        id: id.into(),
        domains: domains.iter().map(|s| (*s).into()).collect(),
        ips: ips.iter().map(|s| (*s).into()).collect(),
        target,
    }
}

fn managed_rule(source_id: &str, target: PolicyTarget) -> PolicyRule {
    PolicyRule::Managed {
        source_id: source_id.into(),
        target,
    }
}

fn err_code<T: std::fmt::Debug>(res: Result<T, PolicyError>, want: PolicyErrorCode) {
    assert_eq!(res.unwrap_err().code(), want);
}

fn err_field<T: std::fmt::Debug>(res: Result<T, PolicyError>, field: &'static str) {
    assert_eq!(res.unwrap_err(), PolicyError::InvalidField(field));
}

fn err_limit<T: std::fmt::Debug>(
    res: Result<T, PolicyError>,
    field: &'static str,
    actual: usize,
    max: usize,
) {
    assert_eq!(
        res.unwrap_err(),
        PolicyError::LimitExceeded { field, actual, max }
    );
}

fn fixture_catalog(f: &ContractFixture) -> PolicyCatalogContext {
    let nodes: BTreeMap<_, _> = f
        .catalog_nodes
        .iter()
        .map(|n| (n.server.clone(), n.node))
        .collect();
    let groups: Vec<PolicyGroup> = f
        .healthy_groups
        .iter()
        .map(|raw| serde_json::from_value(raw.clone()).unwrap())
        .collect();
    PolicyCatalogContext::from_nodes_and_groups(nodes, groups, ValidationMode::UserEdit).unwrap()
}

#[test]
fn fixture_healthy_and_repair_states_round_trip_and_validate() {
    use ValidationMode::{TrustedRepair as Repair, UserEdit as Edit};
    let f = fixture();
    for raw in &f.healthy_groups {
        let g: PolicyGroup = serde_json::from_value(raw.clone()).unwrap();
        assert_eq!(serde_json::to_value(&g).unwrap(), *raw);
        g.validate(Edit).unwrap();
        g.validate(Repair).unwrap();
    }
    let catalog = fixture_catalog(&f);

    for raw in &f.repair_groups {
        let g: PolicyGroup = serde_json::from_value(raw.clone()).unwrap();
        assert_eq!(serde_json::to_value(&g).unwrap(), *raw);
        assert!(g.validate(Edit).is_err());
        g.validate_in_catalog(Repair, &catalog).unwrap();
        assert!(g.is_repair_blocked());
    }

    let managed = ManagedSourcesContext::from_sources(&[
        ManagedSource {
            id: "list1".into(),
            url: "https://lists.example.invalid/media.txt".into(),
            destination: ManagedDestination::Block,
            match_mode: ManagedMatchMode::Subdomains,
        },
        ManagedSource {
            id: "dns1".into(),
            url: "https://lists.example.invalid/dns.txt".into(),
            destination: ManagedDestination::Dns,
            match_mode: ManagedMatchMode::Subdomains,
        },
    ])
    .unwrap();
    let empty_managed = ManagedSourcesContext::empty();

    for (idx, raw) in f.healthy_policies.iter().enumerate() {
        let p: RoutingPolicy = serde_json::from_value(raw.clone()).unwrap();
        assert_eq!(serde_json::to_value(&p).unwrap(), *raw);
        let src = if idx == 0 { &managed } else { &empty_managed };
        catalog.validate_policy(&p, Edit, src).unwrap();
        catalog.validate_policy(&p, Repair, src).unwrap();
    }

    for raw in &f.repair_policies {
        let p: RoutingPolicy = serde_json::from_value(raw.clone()).unwrap();
        assert_eq!(serde_json::to_value(&p).unwrap(), *raw);
        err_code(
            catalog.validate_policy(&p, Edit, &managed),
            PolicyErrorCode::PolicyInvalid,
        );
        catalog.validate_policy(&p, Repair, &managed).unwrap();
    }

    for raw in &f.route_models_v2 {
        let m: RouteModelV2 = serde_json::from_value(raw.clone()).unwrap();
        assert_eq!(serde_json::to_value(&m).unwrap(), *raw);
        m.validate().unwrap();
    }
}

#[test]
fn fixture_rejects_unknown_duplicate_and_malformed_json() {
    for c in &fixture().reject_deserialize {
        let bad = match c.kind.as_str() {
            "serverRef" => serde_json::from_str::<ServerRef>(&c.json).is_err(),
            "group" => serde_json::from_str::<PolicyGroup>(&c.json).is_err(),
            "target" => serde_json::from_str::<PolicyTarget>(&c.json).is_err(),
            "rule" => serde_json::from_str::<PolicyRule>(&c.json).is_err(),
            "policy" => serde_json::from_str::<RoutingPolicy>(&c.json).is_err(),
            "effectiveTarget" => serde_json::from_str::<EffectiveTarget>(&c.json).is_err(),
            "routeModelV2" => serde_json::from_str::<RouteModelV2>(&c.json).is_err(),
            other => panic!("unexpected fixture type {other}"),
        };
        assert!(bad, "expected deserialization failure: {}", c.name);
    }
}

#[test]
fn policy_group_strategy_selection_and_repair_rules() {
    use PolicyErrorCode::{PolicyGroupEmpty, PolicyInvalid, PolicyMemberUnavailable};
    use ValidationMode::{TrustedRepair as Repair, UserEdit as Edit};

    let mut sel = grp(
        "g-office",
        "  Office  ",
        PolicyGroupStrategy::Select,
        vec![mem("m-b", "s2", "n8"), mem("m-a", "s1", "n2")],
    );
    sel.selected_member_id = Some("m-a".into());
    sel.validate(Edit).unwrap();
    assert_eq!(sel.trimmed_name(), "Office");
    assert_eq!(sel.member("m-a").unwrap().server, srv("s1", "n2"));
    sel.normalize();
    assert_eq!(sel.name, "Office");

    let mut dup_id = sel.clone();
    dup_id.members[1].id = "m-b".into();
    err_code(dup_id.validate(Edit), PolicyInvalid);

    let mut dup_srv = sel.clone();
    dup_srv.members[1].server = srv("s2", "n8");
    err_code(dup_srv.validate(Edit), PolicyInvalid);

    let mut no_sel = sel.clone();
    no_sel.selected_member_id = None;
    err_code(no_sel.validate(Edit), PolicyInvalid);
    err_code(no_sel.validate(Repair), PolicyInvalid);

    let mut bad_sel = sel.clone();
    bad_sel.selected_member_id = Some("m-missing".into());
    err_code(bad_sel.validate(Edit), PolicyMemberUnavailable);

    let mut both = sel;
    both.blocked_reason = Some(UnavailableReason::Missing);
    err_code(both.validate(Edit), PolicyInvalid);
    err_code(both.validate(Repair), PolicyInvalid);

    let empty = fb("g-empty", "Empty", vec![]);
    err_code(empty.validate(Edit), PolicyGroupEmpty);
    empty.validate(Repair).unwrap();

    for strat in [PolicyGroupStrategy::Fallback, PolicyGroupStrategy::UrlTest] {
        let mut with_sel = grp("g-a", "A", strat, vec![mem("m1", "s1", "n1")]);
        with_sel.selected_member_id = Some("m1".into());
        err_code(with_sel.validate(Edit), PolicyInvalid);
        err_code(with_sel.validate(Repair), PolicyInvalid);

        let mut blocked = grp("g-a", "A", strat, vec![mem("m1", "s1", "n1")]);
        blocked.blocked_reason = Some(UnavailableReason::Missing);
        err_code(blocked.validate(Repair), PolicyInvalid);
    }
}

#[test]
fn routing_policy_validation_and_route_order_permutations() {
    use RouteAction::{Block, Direct, Proxy};
    let edit = ValidationMode::UserEdit;

    for v in [0, 2, 99] {
        let p = RoutingPolicy {
            version: v,
            rules: builtins([Block, Proxy, Direct]),
        };
        assert_eq!(
            p.validate(edit),
            Err(PolicyError::UnsupportedVersion {
                field: "policy.version",
                version: v
            })
        );
    }
    for v in [0, 1, 3] {
        let m: RouteModelV2 = serde_json::from_value(json!({"version": v, "rules": []})).unwrap();
        assert_eq!(
            m.validate(),
            Err(PolicyError::UnsupportedVersion {
                field: "routeModel.version",
                version: v
            })
        );
    }

    for (order, expected) in [
        ([Block, Direct, Proxy], RouteOrder::BlockDirectProxy),
        ([Block, Proxy, Direct], RouteOrder::BlockProxyDirect),
        ([Direct, Block, Proxy], RouteOrder::DirectBlockProxy),
        ([Direct, Proxy, Block], RouteOrder::DirectProxyBlock),
        ([Proxy, Block, Direct], RouteOrder::ProxyBlockDirect),
        ([Proxy, Direct, Block], RouteOrder::ProxyDirectBlock),
    ] {
        let p = RoutingPolicy {
            version: ROUTING_POLICY_VERSION,
            rules: builtins(order),
        };
        p.validate(edit).unwrap();
        assert_eq!(p.route_order(), Some(expected));
    }

    err_field(
        policy_with([PolicyRule::Builtin { action: Block }]).validate(edit),
        "builtin",
    );
    let one_builtin = RoutingPolicy {
        version: 1,
        rules: vec![PolicyRule::Builtin { action: Block }],
    };
    err_field(one_builtin.validate(edit), "builtin");
    let dup_rule = policy_with([
        custom("r1", &["domain:a.example"], &[], PolicyTarget::Block),
        custom("r1", &["domain:b.example"], &[], PolicyTarget::Direct),
    ]);
    err_field(dup_rule.validate(edit), "ruleId");
    let dup_src = policy_with([
        managed_rule("l1", PolicyTarget::Block),
        managed_rule("l1", PolicyTarget::Direct),
    ]);
    err_field(dup_src.validate(edit), "sourceId");

    // Duplicate matcher text across different rules is allowed and significant (Plan §2.1).
    let overlap = policy_with([
        custom("r1", &["geosite:youtube"], &[], PolicyTarget::Direct),
        custom("r2", &["geosite:youtube"], &[], PolicyTarget::Block),
    ]);
    overlap.validate(edit).unwrap();

    err_field(
        policy_with([custom("r0", &[], &[], PolicyTarget::Block)]).validate(edit),
        "matchers",
    );
    let dup_dom = custom("r0", &["a.example", "a.example"], &[], PolicyTarget::Block);
    err_field(policy_with([dup_dom]).validate(edit), "domains");
    for d in [
        "",
        "has space.com",
        "geosite:",
        "regexp:[unclosed",
        "https://example.com/p",
        "/etc/passwd",
        "../secret",
        "C:/Windows/System32",
        "ext:../geo.dat:ru",
        "ext:C:/geo.dat:ru",
        "geoip:ru",
    ] {
        err_field(
            policy_with([custom("r", &[d], &[], PolicyTarget::Block)]).validate(edit),
            "domains",
        );
    }
    for ip in [
        "not-an-ip",
        "10.0.0.1/33",
        "10.0.0.1/+24",
        "geosite:youtube",
        "ext:/etc/passwd:ru",
        "ext:C:/geoip.dat:ru",
    ] {
        err_field(
            policy_with([custom("r", &[], &[ip], PolicyTarget::Block)]).validate(edit),
            "ips",
        );
    }
}

#[test]
fn catalog_validation_rejects_hidden_ineligible_dangling_and_dns_sources() {
    use PolicyErrorCode::*;
    let edit = ValidationMode::UserEdit;
    let catalog = fixture_catalog(&fixture());

    for (server, want) in [
        (srv("s1", "n-missing"), PolicyReferenceMissing),
        (srv("s3", "n-hidden"), PolicyReferenceMissing),
        (srv("s3", "n-telegram"), PolicyMemberUnavailable),
        (srv("s3", "n-chained"), PolicyTargetChained),
        (srv("s3", "n-ambiguous"), PolicyTargetAmbiguous),
        (srv("s3", "n-cycle"), PolicyGroupCycle),
        (srv("s3", "n-changed"), PolicyIdentityChanged),
    ] {
        let g = fb(
            "g-t",
            "T",
            vec![PolicyGroupMember {
                id: "m1".into(),
                server: server.clone(),
            }],
        );
        err_code(g.validate_in_catalog(edit, &catalog), want);
        let p = policy_with([custom(
            "r1",
            &["domain:t.example"],
            &[],
            PolicyTarget::Server { server },
        )]);
        err_code(
            catalog.validate_policy(&p, edit, &ManagedSourcesContext::empty()),
            want,
        );
    }

    let managed = ManagedSourcesContext {
        routing_ids: BTreeSet::from(["list1".into()]),
        dns_ids: BTreeSet::from(["dns1".into()]),
    };
    let empty = ManagedSourcesContext::empty();
    let dangling = policy_with([custom(
        "r1",
        &["domain:t.example"],
        &[],
        PolicyTarget::Group {
            group_id: "g-x".into(),
        },
    )]);
    let dns_rule = policy_with([
        managed_rule("list1", PolicyTarget::Block),
        managed_rule("dns1", PolicyTarget::Direct),
    ]);
    let unknown_src = policy_with([managed_rule("unknown", PolicyTarget::Block)]);
    err_code(
        catalog.validate_policy(&dangling, edit, &empty),
        PolicyReferenceMissing,
    );
    err_code(
        catalog.validate_policy(&dns_rule, edit, &managed),
        PolicyInvalid,
    );
    err_code(
        catalog.validate_policy(&unknown_src, edit, &managed),
        PolicyReferenceMissing,
    );
    err_code(
        catalog.validate_policy(&unknown_src, edit, &empty),
        PolicyReferenceMissing,
    );
    err_code(
        catalog.validate_policy(&policy_with([]), edit, &managed),
        PolicyInvalid,
    );

    let dup = fb("g-dup", "A", vec![mem("m1", "s1", "n1")]);
    err_code(
        validate_policy_groups(&[dup.clone(), dup], edit, None),
        PolicyInvalid,
    );
}

#[test]
fn group_graph_cycle_and_in_use_checks() {
    let dag = BTreeMap::from([
        ("r", vec!["a", "b"]),
        ("a", vec!["leaf"]),
        ("b", vec!["leaf"]),
    ]);
    validate_acyclic_group_graph(&dag).unwrap();
    for cyclic in [
        BTreeMap::from([("a", vec!["a"])]),
        BTreeMap::from([("a", vec!["b"]), ("b", vec!["a"])]),
        BTreeMap::from([("a", vec!["b"]), ("b", vec!["c"]), ("c", vec!["a"])]),
        BTreeMap::from([("ok", vec!["leaf"]), ("x", vec!["y"]), ("y", vec!["x"])]),
    ] {
        err_code(
            validate_acyclic_group_graph(&cyclic),
            PolicyErrorCode::PolicyGroupCycle,
        );
    }
    let grp_target = PolicyTarget::Group {
        group_id: "g-media".into(),
    };
    let policy = policy_with([custom("r1", &["geosite:youtube"], &[], grp_target)]);
    err_code(
        ensure_group_unused("g-media", [&policy]),
        PolicyErrorCode::PolicyGroupInUse,
    );
    ensure_group_unused("g-unused", [&policy]).unwrap();
}

#[test]
fn exact_size_boundaries_for_names_ids_groups_members_refs_and_rules() {
    let edit = ValidationMode::UserEdit;
    let named = |n: &str| fb("g1", n, vec![mem("m1", "s1", "n1")]);
    let cyr128 = "Я".repeat(MAX_POLICY_GROUP_NAME_BYTES / 2);
    assert_eq!(cyr128.len(), 128);
    named(&"a".repeat(MAX_POLICY_GROUP_NAME_BYTES))
        .validate(edit)
        .unwrap();
    named(&cyr128).validate(edit).unwrap();
    for bad in [
        "a".repeat(129),
        format!("{cyr128}a"),
        "   ".into(),
        "A\nB".into(),
    ] {
        err_field(named(&bad).validate(edit), "name");
    }

    srv(&"s".repeat(MAX_POLICY_ID_BYTES), "n1")
        .validate()
        .unwrap();
    let long_id = "s".repeat(MAX_POLICY_ID_BYTES + 1);
    for bad in [
        long_id.as_str(),
        "",
        ".",
        "..",
        "a..b",
        "https://x",
        "/etc/passwd",
        "a b",
    ] {
        err_field(srv(bad, "n1").validate(), "subscriptionId");
    }

    let m64: Vec<_> = (0..MAX_POLICY_GROUP_MEMBERS)
        .map(|i| mem(&format!("m{i}"), "s1", &format!("n{i}")))
        .collect();
    fb("g64", "G", m64.clone()).validate(edit).unwrap();
    let mut m65 = m64.clone();
    m65.push(mem("m64", "s1", "n64"));
    err_limit(fb("g65", "G", m65).validate(edit), "members", 65, 64);

    let mut g128: Vec<_> = (0..MAX_POLICY_GROUPS)
        .map(|i| fb(&format!("g{i}"), "G", vec![mem("m0", "s1", "n0")]))
        .collect();
    validate_policy_groups(&g128, edit, None).unwrap();
    g128.push(fb("g128", "G", vec![mem("m0", "s1", "n0")]));
    err_limit(
        validate_policy_groups(&g128, edit, None),
        "policyGroups",
        129,
        128,
    );

    let mut g1024: Vec<_> = (0..16)
        .map(|i| fb(&format!("gf{i}"), "G", m64.clone()))
        .collect();
    validate_policy_groups(&g1024, edit, None).unwrap();
    g1024.push(fb("g-over", "G", vec![mem("m0", "s1", "n0")]));
    err_limit(
        validate_policy_groups(&g1024, edit, None),
        "totalMemberships",
        1_025,
        1_024,
    );

    let mut p128 = policy_with((0..MAX_POLICY_RULES - 3).map(|i| {
        custom(
            &format!("r{i}"),
            &[&format!("domain:s{i}.example.invalid")],
            &[],
            PolicyTarget::Block,
        )
    }));
    p128.validate(edit).unwrap();
    p128.rules.push(custom(
        "r-over",
        &["domain:over.example.invalid"],
        &[],
        PolicyTarget::Block,
    ));
    err_limit(p128.validate(edit), "rules", 129, 128);

    let mut v2: RouteModelV2 = serde_json::from_value(json!({
        "version": ROUTE_MODEL_V2_VERSION,
        "rules": (0..MAX_POLICY_RULES).map(|i| json!({
            "id": format!("r{i}"), "target": {"kind": "block"},
            "domains": [format!("domain:v2-{i}.example.invalid")], "ips": [],
            "origin": {"kind": "custom", "index": i}
        })).collect::<Vec<_>>()
    }))
    .unwrap();
    v2.validate().unwrap();
    v2.rules.push(EffectiveRuleV2 {
        id: "r128".into(),
        target: EffectiveTarget::Block,
        domains: vec!["domain:over.example.invalid".into()],
        ips: vec![],
        origin: EffectiveRouteOrigin::Custom { index: 128 },
    });
    err_limit(v2.validate(), "rules", 129, 128);
}

#[test]
fn all_plan_error_codes_match_exact_stable_strings() {
    use PolicyErrorCode::*;
    for (code, wire) in [
        (PolicyInvalid, "policy_invalid"),
        (PolicyReferenceMissing, "policy_reference_missing"),
        (PolicyIdentityChanged, "policy_identity_changed"),
        (PolicyTargetChained, "policy_target_chained"),
        (PolicyTargetAmbiguous, "policy_target_ambiguous"),
        (PolicyGroupCycle, "policy_group_cycle"),
        (PolicyGroupEmpty, "policy_group_empty"),
        (PolicyGroupInUse, "policy_group_in_use"),
        (PolicyMemberUnavailable, "policy_member_unavailable"),
        (PolicyStrategyUnsupported, "policy_strategy_unsupported"),
        (PolicyBudgetExceeded, "policy_budget_exceeded"),
        (PolicyAssetsMissing, "policy_assets_missing"),
        (PolicyDnsConflict, "policy_dns_conflict"),
        (PolicyRuntimeUnsupported, "policy_runtime_unsupported"),
        (ConnectionFailed, "connection_failed"),
        (PolicyRevisionConflict, "policy_revision_conflict"),
        (PolicySessionChanged, "policy_session_changed"),
        (
            RoutingExportNotRepresentable,
            "routing_export_not_representable",
        ),
    ] {
        assert_eq!((code.as_str(), code.to_string()), (wire, wire.to_owned()));
        assert_eq!(serde_json::to_value(code).unwrap(), json!(wire));
        assert_eq!(
            serde_json::from_value::<PolicyErrorCode>(json!(wire)).unwrap(),
            code
        );
    }
}

#[test]
fn debug_output_redacts_ids_names_domains_ips_and_dns() {
    let s = srv("SECRET_SUB_1", "SECRET_NODE_1");
    let m = mem("SECRET_MEMBER_1", "SECRET_SUB_1", "SECRET_NODE_1");
    let mut g = grp(
        "SECRET_GROUP_ID",
        "SECRET_GROUP_LABEL",
        PolicyGroupStrategy::Select,
        vec![m.clone()],
    );
    g.selected_member_id = Some("SECRET_MEMBER_1".into());
    let ts = PolicyTarget::Server { server: s.clone() };
    let tg = PolicyTarget::Group {
        group_id: "SECRET_GROUP_ID".into(),
    };
    let cr = custom(
        "SECRET_RULE_ID",
        &["domain:secret.corp.invalid"],
        &["198.51.100.77/32"],
        ts.clone(),
    );
    let mr = managed_rule("SECRET_SOURCE_ID", tg.clone());
    let pol = policy_with([cr.clone(), mr.clone()]);
    let cat = PolicyCatalogContext::from_nodes_and_groups(
        [(
            s.clone(),
            CatalogNode {
                hidden: false,
                eligibility: NodeEligibility::Eligible,
            },
        )],
        vec![g.clone()],
        ValidationMode::UserEdit,
    )
    .unwrap();
    let mctx = ManagedSourcesContext {
        routing_ids: BTreeSet::from(["SECRET_SOURCE_ID".into()]),
        dns_ids: BTreeSet::from(["SECRET_DNS_LIST_ID".into()]),
    };
    let v2: RouteModelV2 = serde_json::from_value(json!({
        "version": 2,
        "rules": [{"id": "SECRET_V2_RULE_ID", "target": {"kind": "group", "slot": 0},
            "domains": ["domain:secret.corp.invalid"], "ips": ["198.51.100.77/32"],
            "origin": {"kind": "managed", "sourceId": "SECRET_SOURCE_ID", "index": 2}}],
        "dnsServers": ["https://secret-dns.example.invalid/dns-query"],
        "staticHosts": {"secret-host.example.invalid": ["203.0.113.99"]},
        "fallbackAction": "proxy", "domainStrategy": "IPIfNonMatch", "fakeDns": true,
        "dnsPolicy": {
            "remote": {"address": "https://secret-dns.example.invalid/dns-query", "bootstrapIps": ["203.0.113.1"]},
            "domestic": {"address": "203.0.113.2", "bootstrapIps": []},
            "domesticDomains": ["domain:secret-domestic.invalid"], "systemDomains": ["secret-system.lan"]
        }
    }))
    .unwrap();

    let out = format!(
        "{s:?} {s:#?} {m:?} {g:?} {ts:?} {tg:?} {cr:?} {mr:?} {pol:?} {cat:?} {mctx:?} {:?} {v2:?} {v2:#?}",
        v2.rules[0]
    );
    for sentinel in [
        "SECRET_SUB_1",
        "SECRET_NODE_1",
        "SECRET_MEMBER_1",
        "SECRET_GROUP_ID",
        "SECRET_GROUP_LABEL",
        "SECRET_RULE_ID",
        "SECRET_SOURCE_ID",
        "SECRET_DNS_LIST_ID",
        "SECRET_V2_RULE_ID",
        "secret.corp.invalid",
        "198.51.100.77",
        "secret-dns.example.invalid",
        "secret-host.example.invalid",
        "203.0.113.99",
        "secret-domestic.invalid",
        "secret-system.lan",
    ] {
        assert!(
            !out.contains(sentinel),
            "debug output leaked `{sentinel}`:\n{out}"
        );
    }
    assert!(out.contains("[REDACTED]"));
}

#[test]
fn v1_route_model_and_compiler_remain_unchanged() {
    let raw_v1 = json!({
        "rules": [
            {"action": "block", "domains": ["geosite:category-ads-all"], "ips": []},
            {"action": "direct", "domains": ["domain:example.invalid"], "ips": ["geoip:private"]}
        ],
        "dnsServers": ["1.1.1.1", "8.8.8.8"], "staticHosts": {},
        "fallbackAction": "proxy", "domainStrategy": "IPIfNonMatch", "fakeDns": false
    });
    let model: RouteModel = serde_json::from_value(raw_v1.clone()).unwrap();
    assert_eq!(
        model.rules[0],
        RouteRule {
            action: RouteAction::Block,
            domains: vec!["geosite:category-ads-all".into()],
            ips: vec![]
        }
    );
    assert_eq!(serde_json::to_value(&model).unwrap(), raw_v1);

    let (compiled, _tag) = compile_xray_outbound_config_with_options(
        json!({"protocol": "vless", "settings": {"vnext": [{"address": "proxy.example.invalid", "port": 443,
            "users": [{"id": "11111111-1111-4111-8111-111111111111", "encryption": "none"}]}]}}),
        &model, 1080, PacketBackend::NativeTun2Proxy, 1500, &RuntimeOptions::default(),
    )
    .unwrap();
    let cfg: Value = serde_json::from_slice(&compiled).unwrap();
    assert_eq!(cfg["routing"]["domainStrategy"], "IPIfNonMatch");
    assert_eq!(cfg["routing"]["rules"][0]["outboundTag"], "elarni-block");
}

#[test]
fn rejects_non_string_wire_enums_and_non_object_catalog_nodes() {
    assert!(serde_json::from_str::<PolicyGroupStrategy>(r#"{"fallback":null}"#).is_err());
    assert!(serde_json::from_str::<PolicyGroupStrategy>(r#"["fallback"]"#).is_err());
    assert!(serde_json::from_str::<UnavailableReason>(r#"{"missing":null}"#).is_err());
    assert!(serde_json::from_str::<PolicyErrorCode>(r#"{"policy_invalid":null}"#).is_err());
    assert!(serde_json::from_str::<NodeEligibility>(r#"{"eligible":null}"#).is_err());
    assert!(serde_json::from_str::<CatalogNode>(r#"[false,"eligible"]"#).is_err());
    assert!(
        serde_json::from_str::<CatalogNode>(r#"{"hidden":false,"eligibility":{"eligible":null}}"#)
            .is_err()
    );
}

#[test]
fn direct_type_deserialize_enforces_object_and_string_contracts() {
    // Direct Type::deserialize calls must resolve to serde::Deserialize (no shadowing inherent
    // `deserialize` method from #[serde(remote = "Self")]).
    let mut de = serde_json::Deserializer::from_str(r#"["s1","n1"]"#);
    assert!(ServerRef::deserialize(&mut de).is_err());
    let mut de = serde_json::Deserializer::from_str(r#"{"subscriptionId":"s1","nodeId":"n1"}"#);
    assert_eq!(ServerRef::deserialize(&mut de).unwrap(), srv("s1", "n1"));

    let mut de =
        serde_json::Deserializer::from_str(r#"["m1",{"subscriptionId":"s1","nodeId":"n1"}]"#);
    assert!(PolicyGroupMember::deserialize(&mut de).is_err());

    let mut de = serde_json::Deserializer::from_str(r#"["g1","A","fallback",[]]"#);
    assert!(PolicyGroup::deserialize(&mut de).is_err());

    let mut de = serde_json::Deserializer::from_str(r#"[1,[]]"#);
    assert!(RoutingPolicy::deserialize(&mut de).is_err());

    let mut de = serde_json::Deserializer::from_str(r#"[false,"eligible"]"#);
    assert!(CatalogNode::deserialize(&mut de).is_err());

    let mut de = serde_json::Deserializer::from_str(
        r#"["r1",{"kind":"block"},["a.com"],[],{"kind":"custom","index":0}]"#,
    );
    assert!(EffectiveRuleV2::deserialize(&mut de).is_err());

    let mut de = serde_json::Deserializer::from_str(r#"[2,[]]"#);
    assert!(RouteModelV2::deserialize(&mut de).is_err());

    let mut de = serde_json::Deserializer::from_str(r#"{"fallback":null}"#);
    assert!(PolicyGroupStrategy::deserialize(&mut de).is_err());
    let mut de = serde_json::Deserializer::from_str(r#""url-test""#);
    assert_eq!(
        PolicyGroupStrategy::deserialize(&mut de).unwrap(),
        PolicyGroupStrategy::UrlTest
    );

    let mut de = serde_json::Deserializer::from_str(r#"{"missing":null}"#);
    assert!(UnavailableReason::deserialize(&mut de).is_err());
    let mut de = serde_json::Deserializer::from_str(r#""missing""#);
    assert_eq!(
        UnavailableReason::deserialize(&mut de).unwrap(),
        UnavailableReason::Missing
    );

    let mut de = serde_json::Deserializer::from_str(r#"{"policy_invalid":null}"#);
    assert!(PolicyErrorCode::deserialize(&mut de).is_err());
    let mut de = serde_json::Deserializer::from_str(r#""policy_invalid""#);
    assert_eq!(
        PolicyErrorCode::deserialize(&mut de).unwrap(),
        PolicyErrorCode::PolicyInvalid
    );

    let mut de = serde_json::Deserializer::from_str(r#"{"eligible":null}"#);
    assert!(NodeEligibility::deserialize(&mut de).is_err());
    let mut de = serde_json::Deserializer::from_str(r#""chained""#);
    assert_eq!(
        NodeEligibility::deserialize(&mut de).unwrap(),
        NodeEligibility::Chained
    );
}

#[test]
fn rejects_empty_matcher_payloads_and_preserves_dotless() {
    let edit = ValidationMode::UserEdit;
    let v2_with_domain = |domain: &str| RouteModelV2 {
        version: ROUTE_MODEL_V2_VERSION,
        rules: vec![EffectiveRuleV2 {
            id: "r1".into(),
            target: EffectiveTarget::Block,
            domains: vec![domain.into()],
            ips: vec![],
            origin: EffectiveRouteOrigin::Custom { index: 0 },
        }],
        dns_servers: vec![],
        static_hosts: BTreeMap::new(),
        fallback_action: None,
        domain_strategy: None,
        fake_dns: false,
        dns_policy: None,
    };

    for empty_payload in [
        "domain:",
        "domain:.",
        "domain:..",
        "full:",
        "keyword:",
        "regexp:",
        "geosite:",
        "ext:a.dat:",
    ] {
        err_field(
            policy_with([custom("r1", &[empty_payload], &[], PolicyTarget::Block)]).validate(edit),
            "domains",
        );
        err_field(v2_with_domain(empty_payload).validate(), "domains");
    }

    for valid_dotless in ["dotless:", "dotless:intranet"] {
        policy_with([custom("r1", &[valid_dotless], &[], PolicyTarget::Block)])
            .validate(edit)
            .unwrap();
        v2_with_domain(valid_dotless).validate().unwrap();
    }
}

#[test]
fn catalog_rejects_duplicate_and_invalid_server_refs_in_either_order() {
    let hidden = CatalogNode {
        hidden: true,
        eligibility: NodeEligibility::Eligible,
    };
    let eligible = CatalogNode {
        hidden: false,
        eligibility: NodeEligibility::Eligible,
    };
    let s = srv("s1", "n1");
    for dup_nodes in [
        vec![(s.clone(), hidden), (s.clone(), eligible)],
        vec![(s.clone(), eligible), (s.clone(), hidden)],
        vec![(s.clone(), eligible), (s.clone(), eligible)],
    ] {
        err_field(
            PolicyCatalogContext::from_nodes_and_groups(
                dup_nodes,
                vec![],
                ValidationMode::UserEdit,
            ),
            "nodes",
        );
    }
    err_field(
        PolicyCatalogContext::from_nodes_and_groups(
            [(srv("bad/id", "n1"), eligible)],
            vec![],
            ValidationMode::UserEdit,
        ),
        "subscriptionId",
    );
}

#[test]
fn managed_sources_reject_duplicates_and_match_routing_id_syntax() {
    let src = |id: &str, destination| ManagedSource {
        id: id.into(),
        url: "https://lists.example.invalid/list.txt".into(),
        destination,
        match_mode: ManagedMatchMode::Subdomains,
    };

    // Duplicate IDs rejected across routing-routing, dns-dns, and routing-dns.
    for dup in [
        vec![
            src("list1", ManagedDestination::Block),
            src("list1", ManagedDestination::Direct),
        ],
        vec![
            src("dns1", ManagedDestination::Dns),
            src("dns1", ManagedDestination::Dns),
        ],
        vec![
            src("shared", ManagedDestination::Block),
            src("shared", ManagedDestination::Dns),
        ],
    ] {
        err_field(ManagedSourcesContext::from_sources(&dup), "managedSources");
    }

    // Manually constructed overlapping context is rejected on catalog validation.
    let catalog = fixture_catalog(&fixture());
    let overlapping = ManagedSourcesContext {
        routing_ids: BTreeSet::from(["list1".into()]),
        dns_ids: BTreeSet::from(["list1".into()]),
    };
    err_field(
        catalog.validate_policy(
            &policy_with([managed_rule("list1", PolicyTarget::Block)]),
            ValidationMode::UserEdit,
            &overlapping,
        ),
        "managedSources",
    );

    // Managed sourceId syntax matches routing.rs:743-749 (allows "..", rejects paths/controls/empty).
    let dotted =
        ManagedSourcesContext::from_sources(&[src("list..1", ManagedDestination::Block)]).unwrap();
    catalog
        .validate_policy(
            &policy_with([managed_rule("list..1", PolicyTarget::Block)]),
            ValidationMode::UserEdit,
            &dotted,
        )
        .unwrap();
    for bad_id in ["", "a/b", "a\\b", "a\nb", "a b", &"x".repeat(129)] {
        err_field(
            ManagedSourcesContext::from_sources(&[src(bad_id, ManagedDestination::Block)]),
            "sourceId",
        );
    }
}

#[test]
fn route_model_v2_rejects_contradictory_identities_targets_and_indices() {
    let make_rule =
        |id: &str, target: EffectiveTarget, origin: EffectiveRouteOrigin| EffectiveRuleV2 {
            id: id.into(),
            target,
            domains: vec!["domain:a.example.invalid".into()],
            ips: vec![],
            origin,
        };
    let make_v2 = |rules: Vec<EffectiveRuleV2>| RouteModelV2 {
        version: ROUTE_MODEL_V2_VERSION,
        rules,
        dns_servers: vec![],
        static_hosts: BTreeMap::new(),
        fallback_action: None,
        domain_strategy: None,
        fake_dns: false,
        dns_policy: None,
    };

    // Valid non-contiguous strictly increasing indices within 0..128.
    make_v2(vec![
        make_rule(
            "builtin:block",
            EffectiveTarget::Block,
            EffectiveRouteOrigin::Builtin {
                action: RouteAction::Block,
                index: 1,
            },
        ),
        make_rule(
            "managed:list..1",
            EffectiveTarget::Server { slot: 0 },
            EffectiveRouteOrigin::Managed {
                source_id: "list..1".into(),
                index: 5,
            },
        ),
        make_rule(
            "r-last",
            EffectiveTarget::Direct,
            EffectiveRouteOrigin::Custom { index: 127 },
        ),
    ])
    .validate()
    .unwrap();

    // Duplicate rule ID rejected.
    err_field(
        make_v2(vec![
            make_rule(
                "r1",
                EffectiveTarget::Block,
                EffectiveRouteOrigin::Custom { index: 0 },
            ),
            make_rule(
                "r1",
                EffectiveTarget::Direct,
                EffectiveRouteOrigin::Custom { index: 1 },
            ),
        ])
        .validate(),
        "ruleId",
    );

    // Contradictory Builtin origin vs target rejected.
    for (action, bad_target) in [
        (RouteAction::Block, EffectiveTarget::Direct),
        (RouteAction::Block, EffectiveTarget::Proxy),
        (RouteAction::Block, EffectiveTarget::Server { slot: 0 }),
        (RouteAction::Block, EffectiveTarget::Group { slot: 0 }),
        (
            RouteAction::Block,
            EffectiveTarget::Unavailable {
                reason: UnavailableReason::Missing,
            },
        ),
        (RouteAction::Direct, EffectiveTarget::Block),
        (RouteAction::Proxy, EffectiveTarget::Direct),
    ] {
        err_field(
            make_v2(vec![make_rule(
                "builtin:bad",
                bad_target,
                EffectiveRouteOrigin::Builtin { action, index: 0 },
            )])
            .validate(),
            "target",
        );
    }

    // Duplicate Builtin action origin and duplicate Managed sourceId rejected.
    err_field(
        make_v2(vec![
            make_rule(
                "builtin:b1",
                EffectiveTarget::Block,
                EffectiveRouteOrigin::Builtin {
                    action: RouteAction::Block,
                    index: 0,
                },
            ),
            make_rule(
                "builtin:b2",
                EffectiveTarget::Block,
                EffectiveRouteOrigin::Builtin {
                    action: RouteAction::Block,
                    index: 1,
                },
            ),
        ])
        .validate(),
        "origin",
    );
    err_field(
        make_v2(vec![
            make_rule(
                "m1",
                EffectiveTarget::Block,
                EffectiveRouteOrigin::Managed {
                    source_id: "list1".into(),
                    index: 0,
                },
            ),
            make_rule(
                "m2",
                EffectiveTarget::Direct,
                EffectiveRouteOrigin::Managed {
                    source_id: "list1".into(),
                    index: 1,
                },
            ),
        ])
        .validate(),
        "sourceId",
    );

    // Out-of-bounds, duplicate, and out-of-order origin indices rejected.
    for bad_index in [MAX_POLICY_RULES as u32, u32::MAX] {
        err_field(
            make_v2(vec![make_rule(
                "r-oob",
                EffectiveTarget::Block,
                EffectiveRouteOrigin::Custom { index: bad_index },
            )])
            .validate(),
            "origin",
        );
    }
    for (i0, i1) in [(1, 1), (2, 1)] {
        err_field(
            make_v2(vec![
                make_rule(
                    "r1",
                    EffectiveTarget::Block,
                    EffectiveRouteOrigin::Custom { index: i0 },
                ),
                make_rule(
                    "r2",
                    EffectiveTarget::Direct,
                    EffectiveRouteOrigin::Custom { index: i1 },
                ),
            ])
            .validate(),
            "origin",
        );
    }
}

fn base_profile_json(order: Option<&str>) -> Value {
    let mut v = json!({
        "Name": "Test", "GlobalProxy": "true",
        "RemoteDNSType": "DoU", "RemoteDNSIP": "1.1.1.1",
        "DomesticDNSType": "DoU", "DomesticDNSIP": "8.8.8.8",
        "DomainStrategy": "IPIfNonMatch"
    });
    if let Some(order) = order {
        v["RouteOrder"] = json!(order);
    }
    v
}

fn decode_profile(v: &Value) -> HappRoutingProfile {
    let RoutingImport::Add { profile, .. } = decode_routing(&v.to_string()).unwrap() else {
        panic!("expected routing profile");
    };
    profile
}

fn res_v2(
    p: &HappRoutingProfile,
    pol: Option<&RoutingPolicy>,
    lists: &BTreeMap<String, ManagedListState>,
) -> Result<ResolvedRouteModelV2, PolicyError> {
    resolve_effective_route_model_v2(p, pol, lists, &RouteModelV2Options::default())
}

fn ready(items: &[&str]) -> ManagedListState {
    ManagedListState::Ready(items.iter().map(|s| (*s).into()).collect())
}

#[test]
fn materialize_policy_preserves_decoder_default_vs_explicit_order_and_excludes_dns() {
    use RouteAction::{Block, Direct, Proxy};
    let make = |order: Option<&str>| {
        let mut v = base_profile_json(order);
        v["ManagedSources"] = json!([
            {"id": "dns1", "url": "https://lists.example.invalid/dns.txt", "destination": "dns", "matchMode": "exact"},
            {"id": "m-direct", "url": "https://lists.example.invalid/d.txt", "destination": "direct", "matchMode": "subdomains"},
            {"id": "m-proxy", "url": "https://lists.example.invalid/p.txt", "destination": "proxy", "matchMode": "exact"}
        ]);
        decode_profile(&v)
    };

    let (omitted, new_profile) = (make(None), make(Some("block-direct-proxy")));
    assert_eq!(
        (omitted.route_order, new_profile.route_order),
        (RouteOrder::BlockProxyDirect, RouteOrder::BlockDirectProxy)
    );
    let p_omitted = materialize_routing_policy(&omitted).unwrap();
    let p_new = RoutingPolicy::materialize_from_profile(&new_profile).unwrap();
    assert_eq!(p_omitted.route_order(), Some(RouteOrder::BlockProxyDirect));
    assert_eq!(p_new.route_order(), Some(RouteOrder::BlockDirectProxy));
    assert_eq!(
        p_omitted.rules,
        vec![
            PolicyRule::Builtin { action: Block },
            PolicyRule::Builtin { action: Proxy },
            PolicyRule::Builtin { action: Direct },
            managed_rule("m-direct", PolicyTarget::Direct),
            managed_rule("m-proxy", PolicyTarget::Proxy),
        ]
    );
    assert_eq!(p_new.rules[..3], builtins([Block, Direct, Proxy]));
    assert!(
        !p_omitted
            .rules
            .iter()
            .any(|r| matches!(r, PolicyRule::Managed { source_id, .. } if source_id == "dns1"))
    );

    for (raw, expected) in [
        ("block-direct-proxy", RouteOrder::BlockDirectProxy),
        ("block-proxy-direct", RouteOrder::BlockProxyDirect),
        ("direct-block-proxy", RouteOrder::DirectBlockProxy),
        ("direct-proxy-block", RouteOrder::DirectProxyBlock),
        ("proxy-block-direct", RouteOrder::ProxyBlockDirect),
        ("proxy-direct-block", RouteOrder::ProxyDirectBlock),
    ] {
        assert_eq!(
            materialize_routing_policy(&make(Some(raw)))
                .unwrap()
                .route_order(),
            Some(expected)
        );
    }
}

#[test]
fn sequence_edits_move_reorder_undo_sync_route_order_and_fail_atomically() {
    let edit = ValidationMode::UserEdit;
    let mut v = base_profile_json(Some("block-direct-proxy"));
    v["ManagedSources"] = json!([
        {"id": "list1", "url": "https://lists.example.invalid/l.txt", "destination": "direct", "matchMode": "subdomains"},
        {"id": "dns1", "url": "https://lists.example.invalid/dns.txt", "destination": "dns", "matchMode": "exact"}
    ]);
    let mut prof = decode_profile(&v);
    let mut pol = materialize_routing_policy(&prof).unwrap();
    let init = pol.rules.clone();

    let r1 = custom("r1", &["geosite:youtube"], &[], PolicyTarget::Direct);
    let s1 = insert_policy_rule(&mut prof, &mut pol, 0, r1, edit, None).unwrap();
    assert_eq!(prof.route_order, RouteOrder::BlockDirectProxy);
    // Move Block past Direct & Proxy (no hidden Block priority).
    let s2 = move_policy_rule(&mut prof, &mut pol, 1, 4, edit, None).unwrap();
    assert_eq!(prof.route_order, RouteOrder::DirectProxyBlock);
    let s3 = move_policy_rule(&mut prof, &mut pol, 3, 0, edit, None).unwrap();
    assert!(matches!(&pol.rules[0], PolicyRule::Managed { source_id, .. } if source_id == "list1"));
    let s4 = reorder_policy_rules(&mut prof, &mut pol, &[3, 0, 4, 1, 2], edit, None).unwrap();
    assert_eq!(prof.route_order, RouteOrder::ProxyBlockDirect);

    // Every invalid edit fails atomically without mutating profile or policy.
    let (saved_prof, saved_pol) = (prof.clone(), pol.clone());
    for (rule, field) in [
        (
            PolicyRule::Builtin {
                action: RouteAction::Block,
            },
            "builtin",
        ),
        (managed_rule("list1", PolicyTarget::Block), "sourceId"),
        (managed_rule("dns1", PolicyTarget::Direct), "sourceId"),
        (
            custom("r1", &["domain:dup.example"], &[], PolicyTarget::Block),
            "ruleId",
        ),
        (custom("r-empty", &[], &[], PolicyTarget::Block), "matchers"),
    ] {
        err_field(
            insert_policy_rule(&mut prof, &mut pol, 0, rule, edit, None),
            field,
        );
    }
    err_field(
        remove_policy_rule(&mut prof, &mut pol, 0, edit, None),
        "builtin",
    );
    err_field(
        remove_policy_rule(&mut prof, &mut pol, 1, edit, None),
        "managedSources",
    );
    err_field(
        move_policy_rule(&mut prof, &mut pol, 0, 99, edit, None),
        "index",
    );
    err_field(
        reorder_policy_rules(&mut prof, &mut pol, &[0, 0, 1, 2, 3], edit, None),
        "order",
    );
    assert_eq!((&prof, &pol), (&saved_prof, &saved_pol));

    for (snap, want_order) in [
        (s4, RouteOrder::DirectProxyBlock),
        (s3, RouteOrder::DirectProxyBlock),
        (s2, RouteOrder::BlockDirectProxy),
        (s1, RouteOrder::BlockDirectProxy),
    ] {
        undo_policy_sequence_edit(&mut prof, &mut pol, snap, edit, None).unwrap();
        assert_eq!(prof.route_order, want_order);
    }
    assert_eq!(pol.rules, init);
    assert_eq!(
        sync_profile_route_order(&mut prof, &pol).unwrap(),
        RouteOrder::BlockDirectProxy
    );
}

#[test]
fn local_policy_normalizes_matchers_preserves_cross_rule_duplicates_and_assigns_slots() {
    use RouteAction::{Block, Direct, Proxy};
    let catalog = fixture_catalog(&fixture());
    let mut v = base_profile_json(Some("block-proxy-direct"));
    v["BlockSites"] = json!(["geosite:youtube", "domain:пример.рф"]);
    v["DirectIp"] = json!(["geoip:private"]);
    v["ManagedSources"] = json!([
        {"id": "list1", "url": "https://lists.example.invalid/m.txt", "destination": "direct", "matchMode": "subdomains"}
    ]);
    let profile = decode_profile(&v);
    let mut policy = RoutingPolicy {
        version: ROUTING_POLICY_VERSION,
        rules: vec![
            PolicyRule::Builtin { action: Block },
            custom(
                "r1",
                &[
                    "geosite:youtube",
                    "domain:пример.рф",
                    "domain:xn--e1afmkfd.xn--p1ai",
                    "full:Пример.рф",
                    "domain:.рф",
                    "regexp:^пример",
                ],
                &[
                    "10.20.0.5/16",
                    "10.20.0.0/16",
                    "2001:0DB8:0000:1234::1/32",
                    "2001:0DB8::0001",
                    "::ffff:192.0.2.5/24",
                    "!192.0.2.5/24",
                    "!geoip:cn",
                    "geoip:!cn",
                    "!!geoip:ru",
                    "!geoip:!us",
                    "!ext:lists/geoip.dat:de",
                ],
                PolicyTarget::Group {
                    group_id: "g-media".into(),
                },
            ),
            custom(
                "r2",
                &["geosite:youtube", "domain:office.example.invalid"],
                &["198.51.100.7/32"],
                PolicyTarget::Server {
                    server: srv("s1", "n2"),
                },
            ),
            PolicyRule::Builtin { action: Proxy },
            PolicyRule::Builtin { action: Direct },
            managed_rule(
                "list1",
                PolicyTarget::Group {
                    group_id: "g-office".into(),
                },
            ),
        ],
    };
    let lists = BTreeMap::from([("list1".into(), ready(&["domain:corp.example.invalid"]))]);
    let opts = RouteModelV2Options {
        catalog: Some(&catalog),
        ..Default::default()
    };
    let resolved =
        resolve_effective_route_model_v2(&profile, Some(&policy), &lists, &opts).unwrap();
    assert!(resolved.missing_managed_sources.is_empty());

    // Plan §3.2 slot numbers: g-media members -> servers 0,1; g-media -> group 0; r2 -> server 2; g-office -> group 1.
    assert_eq!(resolved.slots.group_slot("g-media"), Some(0));
    assert_eq!(resolved.slots.group_slot("g-office"), Some(1));
    assert_eq!(resolved.slots.server_slot(&srv("s1", "n1")), Some(0));
    assert_eq!(resolved.slots.server_slot(&srv("s2", "n7")), Some(1));
    assert_eq!(resolved.slots.server_slot(&srv("s1", "n2")), Some(2));
    assert_eq!(resolved.slots.server_slot(&srv("s2", "n8")), Some(3));

    let rules = &resolved.route_model.rules;
    assert_eq!(
        rules
            .iter()
            .map(|r| (r.id.as_str(), r.origin.index(), r.target))
            .collect::<Vec<_>>(),
        vec![
            ("builtin:block", 0, EffectiveTarget::Block),
            ("r1", 1, EffectiveTarget::Group { slot: 0 }),
            ("r2", 2, EffectiveTarget::Server { slot: 2 }),
            ("builtin:direct", 4, EffectiveTarget::Direct),
            ("managed:list1", 5, EffectiveTarget::Group { slot: 1 }),
        ]
    );
    assert_eq!(
        (rules[0].domains[0].as_str(), rules[2].domains[0].as_str()),
        ("geosite:youtube", "geosite:youtube")
    );
    assert_eq!(
        rules[1].domains,
        [
            "geosite:youtube",
            "domain:xn--e1afmkfd.xn--p1ai",
            "full:xn--e1afmkfd.xn--p1ai",
            "domain:.xn--p1ai",
            "regexp:^пример",
        ]
    );
    assert_eq!(
        rules[1].ips,
        [
            "10.20.0.0/16",
            "2001:db8::/32",
            "2001:db8::1",
            "192.0.2.0/24",
            "!192.0.2.0/24",
            "geoip:!cn",
            "geoip:ru",
            "geoip:us",
            "ext:lists/geoip.dat:!de",
        ]
    );

    // Fixed slot map resolution + unmapped rejection.
    let fixed_map = PolicySlotMap::from_slots(
        vec![srv("s1", "n2")],
        vec!["g-office".into(), "g-media".into()],
    )
    .unwrap();
    let fixed_opts = RouteModelV2Options {
        slot_resolution: TargetSlotResolution::Fixed(&fixed_map),
        ..opts
    };
    let fixed =
        resolve_effective_route_model_v2(&profile, Some(&policy), &lists, &fixed_opts).unwrap();
    assert_eq!(
        (
            fixed.route_model.rules[1].target,
            fixed.route_model.rules[2].target,
            fixed.route_model.rules[4].target
        ),
        (
            EffectiveTarget::Group { slot: 1 },
            EffectiveTarget::Server { slot: 0 },
            EffectiveTarget::Group { slot: 0 }
        )
    );
    let incomplete = PolicySlotMap::from_slots(vec![], vec!["g-media".into()]).unwrap();
    let bad_opts = RouteModelV2Options {
        slot_resolution: TargetSlotResolution::Fixed(&incomplete),
        ..opts
    };
    assert_eq!(
        resolve_effective_route_model_v2(&profile, Some(&policy), &lists, &bad_opts).unwrap_err(),
        PolicyError::ReferenceMissing("server")
    );

    policy.normalize().unwrap();
    if let PolicyRule::Custom { domains, ips, .. } = &policy.rules[1] {
        assert_eq!((domains, ips), (&rules[1].domains, &rules[1].ips));
    }
    assert_eq!(normalize_ip_matcher("10.0.0.1/0").unwrap(), "0.0.0.0/0");
    assert_eq!(normalize_ip_matcher("2001:db8::1/0").unwrap(), "::/0");
    err_field(normalize_domain_matcher("domain:пример#bad.рф"), "domains");
    err_field(normalize_domain_matcher("domain:пример%zz.рф"), "domains");
    for bad_ip in ["192.0.2.1/33", "2001:db8::/129", "::ffff:192.0.2.1/120"] {
        err_field(normalize_ip_matcher(bad_ip), "ips");
    }
}

#[test]
fn managed_lists_distinguish_missing_vs_empty_preserve_dns_and_revalidate_prefixes() {
    let mut v = base_profile_json(Some("block-direct-proxy"));
    v["BlockSites"] = json!(["geosite:category-ads-all"]);
    v["DnsLookups"] = json!({
        "Version": 1,
        "Resolvers": [
            {"Type": "DoU", "IP": "1.1.1.1"},
            {"Type": "DoU", "IP": "8.8.8.8", "Domains": ["domain:existing.example"], "Lists": ["dns1"]}
        ]
    });
    v["ManagedSources"] = json!([
        {"id": "list1", "url": "https://lists.example.invalid/l1.txt", "destination": "proxy", "matchMode": "subdomains"},
        {"id": "dns1", "url": "https://lists.example.invalid/dns.txt", "destination": "dns", "matchMode": "exact"}
    ]);
    let profile = decode_profile(&v);
    let mut policy = materialize_routing_policy(&profile).unwrap();
    let last = policy.rules.len() - 1;
    policy.rules[last] = managed_rule("list1", PolicyTarget::Direct);
    move_policy_rule(
        &mut profile.clone(),
        &mut policy,
        last,
        0,
        ValidationMode::UserEdit,
        None,
    )
    .unwrap();

    // Valid empty Ready(vec![]) succeeds under Reject, emits no Xray rule, and reports 0 missing (legacy and local).
    let empty_ready = BTreeMap::from([("list1".into(), ready(&[])), ("dns1".into(), ready(&[]))]);
    for pol_opt in [None, Some(&policy)] {
        let res_empty = res_v2(&profile, pol_opt, &empty_ready).unwrap();
        assert!(res_empty.missing_managed_sources.is_empty());
        assert_eq!(res_empty.route_model.rules.len(), 1);
        assert_eq!(res_empty.route_model.rules[0].id, "builtin:block");
    }
    err_code(
        res_v2(
            &profile,
            None,
            &BTreeMap::from([
                ("list1".into(), ManagedListState::Missing),
                ("dns1".into(), ready(&[])),
            ]),
        ),
        PolicyErrorCode::PolicyAssetsMissing,
    );

    // Missing (explicit or omitted) fails under Reject and records under Record.
    let record_opts = RouteModelV2Options {
        missing_managed_lists: MissingManagedListBehavior::Record,
        ..Default::default()
    };
    for missing_map in [
        BTreeMap::from([
            ("list1".into(), ManagedListState::Missing),
            ("dns1".into(), ready(&["full:dns.example"])),
        ]),
        BTreeMap::from([("dns1".into(), ready(&["full:dns.example"]))]),
    ] {
        err_code(
            res_v2(&profile, Some(&policy), &missing_map),
            PolicyErrorCode::PolicyAssetsMissing,
        );
        let rec =
            resolve_effective_route_model_v2(&profile, Some(&policy), &missing_map, &record_opts)
                .unwrap();
        assert_eq!(rec.missing_managed_sources, ["list1"]);
        assert_eq!(
            rec.route_model.dns_policy.unwrap().lookups[1].domains,
            Some(vec![
                "domain:existing.example".into(),
                "full:dns.example".into()
            ])
        );
    }

    // Populated list1 substitutes at index 0 as Direct (not trailed as Proxy); dns1 stays DNS-only.
    let populated = BTreeMap::from([
        ("list1".into(), ready(&["domain:media.example"])),
        ("dns1".into(), ready(&["full:dns.example"])),
    ]);
    let res = res_v2(&profile, Some(&policy), &populated).unwrap();
    assert_eq!(
        (
            res.route_model.rules[0].id.as_str(),
            res.route_model.rules[0].target
        ),
        ("managed:list1", EffectiveTarget::Direct)
    );
    assert_eq!(res.route_model.rules[1].id, "builtin:block");
    assert!(res.route_model.rules.iter().all(|r| r.id != "managed:dns1"));

    // DNS list in policy.rules is rejected as PolicyInvalid even when lists are absent.
    let mut bad_dns = policy.clone();
    bad_dns
        .rules
        .push(managed_rule("dns1", PolicyTarget::Direct));
    err_field(
        res_v2(&profile, Some(&bad_dns), &BTreeMap::new()),
        "sourceId",
    );

    for (id, entry, want_field) in [
        ("unknown", "domain:a.example", "managedSources"),
        ("list1", "full:wrong-mode.example", "managedDomain"),
        ("list1", "domain:UPPER.example", "managedDomain"),
        ("list1", "domain:127.0.0.1", "managedDomain"),
        ("dns1", "domain:wrong-dns-mode.example", "managedDomain"),
    ] {
        let mut bad = populated.clone();
        bad.insert(id.into(), ready(&[entry]));
        err_field(res_v2(&profile, Some(&policy), &bad), want_field);
    }
}

#[test]
fn v2_compiler_expands_mixed_arms_handles_unavailable_rejects_server_group_and_redacts_debug() {
    use RouteAction::{Block, Direct, Proxy};
    let mut v = base_profile_json(Some("block-proxy-direct"));
    v["BlockSites"] = json!(["geosite:youtube"]);
    let profile = decode_profile(&v);
    let empty = BTreeMap::new();
    let policy = RoutingPolicy {
        version: ROUTING_POLICY_VERSION,
        rules: vec![
            custom(
                "SECRET_RULE_MIXED",
                &["geosite:youtube", "domain:.рф"],
                &["10.20.0.5/16", "!geoip:cn"],
                PolicyTarget::Direct,
            ),
            PolicyRule::Builtin { action: Block },
            custom(
                "SECRET_RULE_UNAVAIL",
                &["domain:secret.corp.invalid"],
                &["198.51.100.7/32"],
                PolicyTarget::Unavailable {
                    reason: UnavailableReason::Missing,
                },
            ),
            PolicyRule::Builtin { action: Proxy },
            PolicyRule::Builtin { action: Direct },
        ],
    };
    err_field(res_v2(&profile, Some(&policy), &empty), "target");
    let repair_opts = RouteModelV2Options {
        validation_mode: ValidationMode::TrustedRepair,
        ..Default::default()
    };
    let resolved =
        resolve_effective_route_model_v2(&profile, Some(&policy), &empty, &repair_opts).unwrap();
    let compiled = compile_routes_v2(&resolved.route_model).unwrap();
    assert_eq!(compiled.arms.len(), 5);
    assert_eq!(
        (
            compiled.arms[0].logical_rule_id.as_str(),
            compiled.arms[0].logical_index,
            compiled.arms[0].arm
        ),
        ("SECRET_RULE_MIXED", 0, CompiledRouteArmKind::Domain)
    );
    assert_eq!(
        compiled.arms[0].rule,
        json!({"type": "field", "outboundTag": "elarni-direct", "domain": ["geosite:youtube", "domain:xn--p1ai"]})
    );
    assert_eq!(
        (
            compiled.arms[1].logical_rule_id.as_str(),
            compiled.arms[1].logical_index,
            compiled.arms[1].arm
        ),
        ("SECRET_RULE_MIXED", 0, CompiledRouteArmKind::Ip)
    );
    assert_eq!(
        compiled.arms[1].rule,
        json!({"type": "field", "outboundTag": "elarni-direct", "ip": ["10.20.0.0/16", "geoip:!cn"]})
    );
    assert_eq!(compiled.arms[2].logical_rule_id, "builtin:block");
    assert_eq!(compiled.arms[2].rule["outboundTag"], "elarni-block");
    assert_eq!(compiled.arms[3].logical_rule_id, "SECRET_RULE_UNAVAIL");
    assert_eq!(compiled.arms[3].rule["outboundTag"], "elarni-block");
    assert_eq!(compiled.arms[4].logical_rule_id, "SECRET_RULE_UNAVAIL");
    assert_eq!(compiled.arms[4].rule["outboundTag"], "elarni-block");

    for target in [
        PolicyTarget::Server {
            server: srv("s1", "n2"),
        },
        PolicyTarget::Group {
            group_id: "g-media".into(),
        },
    ] {
        let p = policy_with([custom("r-t", &["domain:a.example"], &[], target)]);
        let res = res_v2(&profile, Some(&p), &empty).unwrap();
        assert_eq!(
            compile_routes_v2(&res.route_model),
            Err(CompileError::UnsupportedPolicyTarget)
        );
    }

    let mut prof_copy = profile.clone();
    let mut pol_copy = materialize_routing_policy(&prof_copy).unwrap();
    let snap = move_policy_rule(
        &mut prof_copy,
        &mut pol_copy,
        0,
        2,
        ValidationMode::UserEdit,
        None,
    )
    .unwrap();
    let state = ready(&["domain:secret-managed.invalid"]);
    let slot_map = PolicySlotMap::from_slots(
        vec![srv("SECRET_SUB", "SECRET_NODE")],
        vec!["SECRET_GRP".into()],
    )
    .unwrap();
    let dbg = format!(
        "{snap:?} {state:?} {slot_map:?} {resolved:?} {:?} {compiled:?}",
        compiled.arms[0]
    );
    for sentinel in [
        "SECRET_RULE_MIXED",
        "SECRET_RULE_UNAVAIL",
        "secret.corp.invalid",
        "secret-managed.invalid",
        "SECRET_SUB",
        "SECRET_NODE",
        "SECRET_GRP",
        "198.51.100.7",
    ] {
        assert!(!dbg.contains(sentinel), "debug leaked `{sentinel}`: {dbg}");
    }
}

#[test]
fn v2_resolution_enforces_exact_128_129_rules_100000_100001_targets_and_8mib_ceiling() {
    let mut v = base_profile_json(Some("block-proxy-direct"));
    v["ManagedSources"] = json!([
        {"id": "m-route", "url": "https://lists.example.invalid/r.txt", "destination": "block", "matchMode": "exact"},
        {"id": "m-dns", "url": "https://lists.example.invalid/d.txt", "destination": "dns", "matchMode": "exact"}
    ]);
    let profile = decode_profile(&v);

    // 128 vs 129 logical rules.
    let mut rules_128 = materialize_routing_policy(&profile).unwrap().rules;
    for i in 0..(MAX_POLICY_RULES - rules_128.len()) {
        rules_128.push(custom(
            &format!("r{i}"),
            &[&format!("full:{i}.a")],
            &[],
            PolicyTarget::Block,
        ));
    }
    let lists_ok = BTreeMap::from([
        ("m-route".into(), ready(&["full:m.a"])),
        ("m-dns".into(), ready(&["full:d.a"])),
    ]);
    let mut p128 = RoutingPolicy {
        version: 1,
        rules: rules_128,
    };
    res_v2(&profile, Some(&p128), &lists_ok).unwrap();
    let over_rule = custom("r-over", &["full:over.a"], &[], PolicyTarget::Block);
    err_limit(
        insert_policy_rule(
            &mut profile.clone(),
            &mut p128,
            0,
            over_rule.clone(),
            ValidationMode::UserEdit,
            None,
        ),
        "rules",
        129,
        128,
    );
    assert_eq!(p128.rules.len(), 128);
    p128.rules.push(over_rule);
    err_limit(res_v2(&profile, Some(&p128), &lists_ok), "rules", 129, 128);

    // 100,000 vs 100,001 aggregate targets across built-in (25k) + custom (25k) + managed route (25k) + DNS (25k).
    let mut v100k = v.clone();
    v100k["DirectSites"] = json!(
        (0..25_000)
            .map(|i| format!("full:b{i}.a"))
            .collect::<Vec<_>>()
    );
    let prof_100k = decode_profile(&v100k);
    let mut pol_100k = materialize_routing_policy(&prof_100k).unwrap();
    pol_100k.rules.push(PolicyRule::Custom {
        id: "r-bulk".into(),
        domains: (0..25_000).map(|i| format!("full:c{i}.a")).collect(),
        ips: vec![],
        target: PolicyTarget::Direct,
    });
    let mut lists_100k = BTreeMap::from([
        (
            "m-route".into(),
            ManagedListState::Ready((0..25_000).map(|i| format!("full:m{i}.a")).collect()),
        ),
        (
            "m-dns".into(),
            ManagedListState::Ready((0..25_000).map(|i| format!("full:d{i}.a")).collect()),
        ),
    ]);
    res_v2(&prof_100k, Some(&pol_100k), &lists_100k).unwrap();
    if let Some(ManagedListState::Ready(dns)) = lists_100k.get_mut("m-dns") {
        dns.push("full:d25000.a".into());
    }
    err_limit(
        res_v2(&prof_100k, Some(&pol_100k), &lists_100k),
        "matchers",
        100_001,
        100_000,
    );

    // 8 MiB serialized ceiling (20,000 long matchers << 100,000 count, > 8 MiB encoded JSON).
    let pad = "a".repeat(440);
    let mut pol_8mib = policy_with([PolicyRule::Custom {
        id: "r-big".into(),
        domains: (0..20_000).map(|i| format!("full:{i}.{pad}")).collect(),
        ips: vec![],
        target: PolicyTarget::Block,
    }]);
    let plain = decode_profile(&base_profile_json(Some("block-proxy-direct")));
    let err = res_v2(&plain, Some(&pol_8mib), &BTreeMap::new()).unwrap_err();
    assert_eq!(err.code(), PolicyErrorCode::PolicyBudgetExceeded);
    assert!(matches!(
        err,
        PolicyError::LimitExceeded {
            field: "routeModelBytes",
            ..
        }
    ));
    if let PolicyRule::Custom { domains, .. } = &mut pol_8mib.rules[3] {
        domains.truncate(17_000);
    }
    res_v2(&plain, Some(&pol_8mib), &BTreeMap::new()).unwrap();
}

#[test]
fn local_managed_binding_sets_portable_destination_to_block_and_undo_restores() {
    let catalog = fixture_catalog(&fixture());
    let mut v = base_profile_json(Some("block-direct-proxy"));
    v["ManagedSources"] = json!([
        {"id": "list1", "url": "https://lists.example.invalid/l1.txt", "destination": "direct", "matchMode": "subdomains"},
        {"id": "dns1", "url": "https://lists.example.invalid/dns.txt", "destination": "dns", "matchMode": "exact"}
    ]);
    let mut profile = decode_profile(&v);
    let mut policy = materialize_routing_policy(&profile).unwrap();
    let legacy_lists = BTreeMap::from([
        ("list1".into(), vec!["domain:corp.example".into()]),
        ("dns1".into(), vec!["full:dns.example".into()]),
    ]);
    let v2_lists = BTreeMap::from([
        ("list1".into(), ready(&["domain:corp.example"])),
        ("dns1".into(), ready(&["full:dns.example"])),
    ]);
    assert_eq!(
        merge_managed_routing(&profile, &legacy_lists)
            .unwrap()
            .rules[0]
            .action,
        RouteAction::Direct
    );

    let apply_bind = |prof: &mut HappRoutingProfile,
                      pol: &mut RoutingPolicy,
                      target: PolicyTarget,
                      mode: ValidationMode| {
        let mut next = pol.rules.clone();
        let idx = next
            .iter()
            .position(
                |r| matches!(r, PolicyRule::Managed { source_id, .. } if source_id == "list1"),
            )
            .unwrap();
        next[idx] = managed_rule("list1", target);
        apply_policy_rules(prof, pol, next, mode, Some(&catalog))
    };

    // Binding Direct -> Group fails closed to Block in portable profile & legacy merge; DNS stays Dns.
    let s_group = apply_bind(
        &mut profile,
        &mut policy,
        PolicyTarget::Group {
            group_id: "g-office".into(),
        },
        ValidationMode::UserEdit,
    )
    .unwrap();
    assert_eq!(
        profile.managed_sources[0].destination,
        ManagedDestination::Block
    );
    assert_eq!(
        profile.managed_sources[1].destination,
        ManagedDestination::Dns
    );
    assert_eq!(
        merge_managed_routing(&profile, &legacy_lists)
            .unwrap()
            .rules[0]
            .action,
        RouteAction::Block
    );
    let resolved = resolve_effective_route_model_v2(
        &profile,
        Some(&policy),
        &v2_lists,
        &RouteModelV2Options {
            catalog: Some(&catalog),
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(
        resolved.route_model.rules[0].target,
        EffectiveTarget::Group { slot: 0 }
    );

    // Server & Unavailable also force Block; portable Proxy syncs to Proxy.
    let s_srv = apply_bind(
        &mut profile,
        &mut policy,
        PolicyTarget::Server {
            server: srv("s1", "n2"),
        },
        ValidationMode::UserEdit,
    )
    .unwrap();
    assert_eq!(
        profile.managed_sources[0].destination,
        ManagedDestination::Block
    );

    let s_proxy = apply_bind(
        &mut profile,
        &mut policy,
        PolicyTarget::Proxy,
        ValidationMode::UserEdit,
    )
    .unwrap();
    assert_eq!(
        profile.managed_sources[0].destination,
        ManagedDestination::Proxy
    );

    let s_unavail = apply_bind(
        &mut profile,
        &mut policy,
        PolicyTarget::Unavailable {
            reason: UnavailableReason::Missing,
        },
        ValidationMode::TrustedRepair,
    )
    .unwrap();
    assert_eq!(
        profile.managed_sources[0].destination,
        ManagedDestination::Block
    );

    // Failed edit leaves profile.managed_sources untouched.
    let before = (profile.clone(), policy.clone());
    err_code(
        apply_bind(
            &mut profile,
            &mut policy,
            PolicyTarget::Group {
                group_id: "g-missing".into(),
            },
            ValidationMode::UserEdit,
        ),
        PolicyErrorCode::PolicyReferenceMissing,
    );
    assert_eq!((&profile, &policy), (&before.0, &before.1));

    // Undo restores exact prior portable destinations all the way back to Direct.
    for (snap, mode, want_dest) in [
        (
            s_unavail,
            ValidationMode::UserEdit,
            ManagedDestination::Proxy,
        ),
        (s_proxy, ValidationMode::UserEdit, ManagedDestination::Block),
        (s_srv, ValidationMode::UserEdit, ManagedDestination::Block),
        (
            s_group,
            ValidationMode::UserEdit,
            ManagedDestination::Direct,
        ),
    ] {
        undo_policy_sequence_edit(&mut profile, &mut policy, snap, mode, Some(&catalog)).unwrap();
        assert_eq!(profile.managed_sources[0].destination, want_dest);
        assert_eq!(
            profile.managed_sources[1].destination,
            ManagedDestination::Dns
        );
    }
    assert_eq!(
        merge_managed_routing(&profile, &legacy_lists)
            .unwrap()
            .rules[0]
            .action,
        RouteAction::Direct
    );
}

#[test]
fn atomic_edits_normalize_consistently_reject_bad_idn_and_accept_escaped_dotless() {
    let edit = ValidationMode::UserEdit;
    let mut profile = decode_profile(&base_profile_json(Some("block-direct-proxy")));
    let mut policy = materialize_routing_policy(&profile).unwrap();
    let before = (profile.clone(), policy.clone());

    // Unresolvable IDN fails normalization BEFORE commit and leaves profile + policy untouched.
    for bad in ["domain:пример#bad.рф", "domain:пример%zz.рф"] {
        err_field(
            insert_policy_rule(
                &mut profile,
                &mut policy,
                0,
                custom("r-bad", &[bad], &[], PolicyTarget::Block),
                edit,
                None,
            ),
            "domains",
        );
    }
    // Invalid dotless regexes are still rejected atomically.
    for bad_dotless in [
        "dotless:a.b",
        "dotless:(",
        "dotless:)",
        "dotless:[z-a]",
        "dotless:\\x",
    ] {
        err_field(
            insert_policy_rule(
                &mut profile,
                &mut policy,
                0,
                custom("r-bad-dotless", &[bad_dotless], &[], PolicyTarget::Block),
                edit,
                None,
            ),
            "domains",
        );
    }
    assert_eq!((&profile, &policy), (&before.0, &before.1));

    // Raw duplicates + equivalent IDN/CIDR/negated-GeoIP spellings + escaped dotless normalize
    // consistently within a rule, while cross-rule duplicates stay preserved.
    insert_policy_rule(
        &mut profile,
        &mut policy,
        0,
        custom(
            "r1",
            &[
                "domain:dup.example",
                "domain:dup.example",
                "domain:пример.рф",
                "domain:xn--e1afmkfd.xn--p1ai",
                "dotless:",
                "dotless:\\d+",
                "dotless:app-[a-z]+\\d{1,3}",
            ],
            &["10.20.0.5/16", "10.20.0.0/16", "!geoip:cn", "geoip:!cn"],
            PolicyTarget::Direct,
        ),
        edit,
        None,
    )
    .unwrap();
    insert_policy_rule(
        &mut profile,
        &mut policy,
        1,
        custom(
            "r2",
            &["domain:dup.example", "dotless:\\d+"],
            &["10.20.0.0/16"],
            PolicyTarget::Block,
        ),
        edit,
        None,
    )
    .unwrap();

    let resolved = res_v2(&profile, Some(&policy), &BTreeMap::new()).unwrap();
    assert_eq!(
        resolved.route_model.rules[0].domains,
        [
            "domain:dup.example",
            "domain:xn--e1afmkfd.xn--p1ai",
            "dotless:",
            "dotless:\\d+",
            "dotless:app-[a-z]+\\d{1,3}",
        ]
    );
    assert_eq!(
        resolved.route_model.rules[0].ips,
        ["10.20.0.0/16", "geoip:!cn"]
    );
    assert_eq!(
        resolved.route_model.rules[1].domains,
        ["domain:dup.example", "dotless:\\d+"]
    );
    assert_eq!(resolved.route_model.rules[1].ips, ["10.20.0.0/16"]);
    let compiled = compile_routes_v2(&resolved.route_model).unwrap();
    let expected_v1_rules = vec![
        crate::model::RouteRule {
            action: RouteAction::Direct,
            domains: vec![
                "domain:dup.example".to_owned(),
                "domain:xn--e1afmkfd.xn--p1ai".to_owned(),
                "dotless:".to_owned(),
                "dotless:\\d+".to_owned(),
                "dotless:app-[a-z]+\\d{1,3}".to_owned(),
            ],
            ips: vec!["10.20.0.0/16".to_owned(), "geoip:!cn".to_owned()],
        },
        crate::model::RouteRule {
            action: RouteAction::Block,
            domains: vec!["domain:dup.example".to_owned(), "dotless:\\d+".to_owned()],
            ips: vec!["10.20.0.0/16".to_owned()],
        },
    ];
    let expected_v1_xray =
        crate::compiler::compile_routes(&expected_v1_rules, resolved.route_model.fallback_action)
            .unwrap();
    assert_eq!(compiled.arms.len(), 4);
    assert_eq!(
        compiled
            .arms
            .iter()
            .map(|arm| arm.logical_rule_id.as_str())
            .collect::<Vec<_>>(),
        ["r1", "r1", "r2", "r2"]
    );
    assert_eq!(compiled.xray_rules(), expected_v1_xray);

    // Direct resolver path also collapses raw + equivalent duplicates consistently, while strict
    // RoutingPolicy::validate() continues rejecting raw duplicates on already-normalized contracts.
    let unnormalized = policy_with([
        custom(
            "u1",
            &[
                "domain:dup.example",
                "domain:dup.example",
                "domain:пример.рф",
                "domain:xn--e1afmkfd.xn--p1ai",
            ],
            &["10.20.0.5/16", "10.20.0.0/16"],
            PolicyTarget::Direct,
        ),
        custom(
            "u2",
            &["domain:dup.example"],
            &["10.20.0.0/16"],
            PolicyTarget::Block,
        ),
    ]);
    err_field(unnormalized.validate(edit), "domains");
    let resolved_u = res_v2(&profile, Some(&unnormalized), &BTreeMap::new()).unwrap();
    assert_eq!(
        resolved_u.route_model.rules[0].domains,
        ["domain:dup.example", "domain:xn--e1afmkfd.xn--p1ai"]
    );
    assert_eq!(resolved_u.route_model.rules[0].ips, ["10.20.0.0/16"]);
    assert_eq!(
        resolved_u.route_model.rules[1].domains,
        ["domain:dup.example"]
    );
}

// ---------------------------------------------------------------------------
// PR 04: Cross-source impact, reconciliation, revision-bound confirmation, FFI
// ---------------------------------------------------------------------------

mod policy_references_tests {
    use super::*;
    use crate::catalog::{node_identity_digest, stable_node_identity_digest};
    use crate::ffi::{
        ELARNI_STATUS_INVALID_ARGUMENT, ELARNI_STATUS_OK, ELARNI_STATUS_UNSUPPORTED_VERSION,
        ElarniBuffer, ElarniStatus, elarni_buffer_free, elarni_handle_free, elarni_handle_new,
        elarni_request,
    };
    use crate::policy_references::*;
    use crate::subscription::{MergeMatchQuality, MergeReply, MergeRequest, merge};

    fn ffi_raw(raw_json: &str) -> (ElarniStatus, Value) {
        let handle = elarni_handle_new();
        let mut out = ElarniBuffer::default();
        unsafe {
            let status = elarni_request(handle, raw_json.as_ptr(), raw_json.len(), &mut out);
            let bytes = std::slice::from_raw_parts(out.data, out.len).to_vec();
            elarni_buffer_free(out);
            elarni_handle_free(handle);
            (status, serde_json::from_slice(&bytes).unwrap())
        }
    }

    fn ffi_call(op: &str, payload: Value) -> (ElarniStatus, Value) {
        ffi_raw(&json!({"schemaVersion": 1, "operation": op, "payload": payload}).to_string())
    }

    fn vless(addr: &str, uuid: &str, short_id: &str, sni: &str) -> Value {
        json!({"outbounds": [{"tag": "proxy", "protocol": "vless",
            "settings": {"vnext": [{"address": addr, "port": 443, "users": [{"id": uuid, "encryption": "none"}]}]},
            "streamSettings": {"network": "tcp", "security": "reality",
                "realitySettings": {"serverName": sni, "publicKey": "pub-1", "shortId": short_id, "fingerprint": "chrome"}}}]})
    }

    fn ws(addr: &str, uuid: &str) -> Value {
        json!({"outbounds": [{"tag": "proxy", "protocol": "vless",
            "settings": {"vnext": [{"address": addr, "port": 443, "users": [{"id": uuid, "encryption": "none"}]}]},
            "streamSettings": {"network": "ws", "security": "tls",
                "tlsSettings": {"serverName": addr}, "wsSettings": {"path": "/ws"}}}]})
    }

    #[test]
    fn a_long_or_odd_name_is_cut_not_refused() {
        let digest = "a".repeat(64);
        for (name, wanted) in [
            ("ñ".repeat(129), Some("ñ".repeat(128))),
            ("😀".repeat(65), Some("😀".repeat(64))),
            (" To\u{0}ky\no ".to_owned(), Some("Tokyo".to_owned())),
            ("\u{7} \t".to_owned(), None),
        ] {
            let server = json!({"subscriptionId": "s1", "nodeId": "n1"});
            let explained: crate::routing_explain::ExplainServerMeta = serde_json::from_value(
                json!({"server": server, "label": name, "sourceLabel": name}),
            )
            .unwrap();
            assert_eq!(
                explained.label,
                wanted.clone().unwrap_or_else(|| "Server".to_owned())
            );
            assert_eq!(explained.source_label, wanted);
            let selected: crate::routing_explain::DefaultProxyMeta =
                serde_json::from_value(json!({"label": name, "sourceLabel": name})).unwrap();
            assert_eq!(
                (selected.label, selected.source_label),
                (wanted.clone(), wanted.clone())
            );
            let evidence: BindingEvidence =
                serde_json::from_value(json!({"server": server, "identityDigest": digest,
                "stableIdentityDigest": digest, "label": name}))
                .unwrap();
            assert_eq!(evidence.label, wanted);
        }
    }

    #[test]
    fn node_facts_say_what_a_connect_would_answer_and_recognize_the_server() {
        use NodeEligibility::{Ambiguous, Chained, Eligible, GroupCycle, Ineligible};

        let vless = |tag: &str, extra: Value| {
            let mut outbound = json!({"tag": tag, "protocol": "vless",
                "settings": {"address": "a.example", "port": 443, "id": "11111111-1111-4111-8111-111111111111", "encryption": "none"}});
            outbound
                .as_object_mut()
                .unwrap()
                .extend(extra.as_object().unwrap().clone());
            outbound
        };
        let plain = || vless("one", json!({}));
        let dialer = || json!({"dialerProxy": "hop"});
        let stream =
            |stream: Value| json!({"outbounds": [vless("one", json!({"streamSettings": stream}))]});
        // The first outbound is the choice "Proxy", whose servers follow it.
        let choice = |server: Value, groups: Value| {
            json!({"outbounds": [{"tag": "Proxy", "protocol": "blackhole"}, server, {"tag": "Sub", "protocol": "blackhole"},
                vless("unused", json!({"streamSettings": {"sockopt": dialer()}}))], "elarniGroups": groups})
        };
        let select = |name: &str, option: &str| json!({"name": name, "type": "select", "options": [option], "selected": option});
        let cases = [
            (
                "a server beside a direct outbound",
                Eligible,
                json!({"outbounds": [plain(), {"tag": "direct", "protocol": "freedom"}]}),
            ),
            ("a bare outbound, as Apple stored it", Eligible, plain()),
            (
                "a server never routed to",
                Eligible,
                json!({"outbounds": [plain(), vless("two", json!({}))]}),
            ),
            (
                "a chosen server",
                Eligible,
                choice(plain(), json!([select("Proxy", "one")])),
            ),
            (
                "dialerProxy",
                Chained,
                stream(json!({"network": "tcp", "sockopt": dialer()})),
            ),
            (
                "the ECH dialer",
                Chained,
                stream(json!({"tlsSettings": {"echSockopt": dialer()}})),
            ),
            (
                "a download through another server",
                Chained,
                stream(json!({"network": "xhttp", "sockopt": {"penetrate": true},
                "xhttpSettings": {"extra": {"downloadSettings": {"sockopt": dialer()}}}})),
            ),
            (
                "a download's ECH dialer",
                Chained,
                stream(json!({"network": "splithttp",
                "splithttpSettings": {"downloadSettings": {"tlsSettings": {"echSockopt": dialer()}}}})),
            ),
            (
                "proxySettings",
                Chained,
                json!({"outbounds": [vless("one", json!({"proxySettings": {"tag": "hop"}}))]}),
            ),
            (
                "a chosen server that is chained",
                Chained,
                choice(
                    vless("one", json!({"streamSettings": {"sockopt": dialer()}})),
                    json!([select("Proxy", "Sub"), select("Sub", "one")]),
                ),
            ),
            (
                "no server first",
                Ambiguous,
                json!({"outbounds": [{"tag": "direct", "protocol": "freedom"}]}),
            ),
            (
                "a balancer",
                Ambiguous,
                json!({"outbounds": [plain(), vless("two", json!({}))], "routing": {
                "balancers": [{"tag": "all", "selector": ["one", "two"]}], "rules": [{"type": "field", "network": "tcp,udp", "balancerTag": "all"}]}}),
            ),
            (
                "a choice not made",
                Ambiguous,
                choice(
                    plain(),
                    json!([{"name": "Proxy", "type": "select", "options": ["one"]}]),
                ),
            ),
            (
                "an automatic group",
                Ambiguous,
                choice(
                    plain(),
                    json!([{"name": "Proxy", "type": "url-test", "options": ["one"]}]),
                ),
            ),
            (
                "groups in a circle",
                GroupCycle,
                choice(
                    plain(),
                    json!([select("Proxy", "Sub"), select("Sub", "Proxy")]),
                ),
            ),
            (
                "Hysteria 1",
                Ineligible,
                json!({"outbounds": [{"tag": "one", "protocol": "hysteria", "settings": {"address": "a.example", "port": 443}}]}),
            ),
            (
                "no address",
                Ineligible,
                json!({"outbounds": [{"tag": "one", "protocol": "vless", "settings": {}}]}),
            ),
        ];
        let nodes: Vec<Value> = cases
            .iter()
            .map(|(_, _, config)| json!({"format": "xrayProfile", "config": config}))
            .collect();
        let (status, reply) = ffi_call(
            "policyNodeFacts",
            json!({"policyVersion": 1, "nodes": nodes}),
        );
        assert_eq!(status, ELARNI_STATUS_OK, "{reply}");
        assert_eq!(reply["nodes"].as_array().unwrap().len(), cases.len());
        for ((name, eligibility, config), facts) in
            cases.iter().zip(reply["nodes"].as_array().unwrap())
        {
            assert_eq!(
                *facts,
                json!({"eligibility": eligibility,
                "identityDigest": node_identity_digest(config),
                "stableIdentityDigest": stable_node_identity_digest(config)}),
                "{name}"
            );
        }

        // FakeDNS is part of the server, however it is spelled.
        let config = json!({"outbounds": [plain()]});
        for key in ["fakeDns", "fakedns"] {
            let mut changed = config.clone();
            changed[key] = json!({"ipPool": "198.18.0.0/15"});
            assert_ne!(
                node_identity_digest(&config),
                node_identity_digest(&changed)
            );
            assert_ne!(
                stable_node_identity_digest(&config),
                stable_node_identity_digest(&changed)
            );
        }

        let telegram = json!({"format": "telegram", "config": {"server": "a.example"}});
        let (_, reply) = ffi_call(
            "policyNodeFacts",
            json!({"policyVersion": 1, "nodes": [telegram]}),
        );
        assert_eq!(reply["nodes"][0]["eligibility"], "ineligible");
        for (payload, code) in [
            (
                json!({"policyVersion": 2, "nodes": []}),
                "policy_runtime_unsupported",
            ),
            (json!({"policyVersion": 1}), "policy_invalid"),
        ] {
            let (_, refused) = ffi_call("policyNodeFacts", payload);
            assert_eq!(refused["code"], code);
        }
    }

    #[test]
    fn a_plan_shares_slots_between_the_routes_of_a_tunnel() {
        let server = |sub: &str, node: &str| json!({"subscriptionId": sub, "nodeId": node});
        let builtin = |action: &str| json!({"kind": "builtin", "action": action});
        let policy = |rules: Vec<Value>| {
            let builtins = ["block", "proxy", "direct"].map(builtin);
            let rules = [rules, builtins.to_vec()].concat();
            json!({"version": 1, "rules": rules})
        };
        let to_group = json!({"kind": "group", "groupId": "g"});
        let to_fixed = |node: &str| json!({"kind": "server", "server": server("s", node)});
        let list = |id: &str, destination: &str| {
            json!({"id": id, "url": format!("https://lists.example/{id}"),
                "destination": destination, "matchMode": "subdomains"})
        };
        let profile = |mut fields: Value| {
            fields["RemoteDNSType"] = json!("DoU");
            fields["RemoteDNSIP"] = json!("1.1.1.1");
            fields["DomesticDNSType"] = json!("DoU");
            fields["DomesticDNSIP"] = json!("8.8.8.8");
            fields
        };
        let request = json!({
            "policyVersion": 1,
            "routes": [
                {
                    "profile": profile(json!({"DirectSites": ["direct.example"], "DnsHosts": {"h.example": "192.0.2.1"},
                        "ManagedSources": [list("ready", "block"), list("empty", "block"),
                            list("absent", "block")]})),
                    "policy": policy(vec![
                        json!({"kind": "custom", "id": "fixed", "domains": ["one.example"], "ips": [],
                            "target": to_fixed("a")}),
                        json!({"kind": "managed", "sourceId": "empty", "target": to_fixed("unused")}),
                        json!({"kind": "managed", "sourceId": "absent", "target": to_fixed("later")}),
                        json!({"kind": "managed", "sourceId": "ready", "target": to_group}),
                    ]),
                    "lists": {"ready": ["domain:listed.example"], "empty": []},
                },
                {"profile": null, "policy": null},
                {"profile": profile(json!({"GlobalProxy": "false", "ManagedSources": [list("own", "direct")]})),
                    "lists": {"own": ["domain:own.example"]}},
                {"profile": profile(json!({})), "policy": policy(vec![json!({"kind": "custom", "id": "backup",
                    "domains": ["two.example"], "ips": [], "target": to_fixed("c")})])},
            ],
            "groups": [
                {"id": "other", "name": "Other", "strategy": "url-test",
                    "members": [{"id": "m", "server": server("s", "not-named")}]},
                {"id": "g", "name": "Group", "strategy": "select", "selectedMemberId": "m2",
                    "members": [{"id": "m1", "server": server("s", "a")},
                        {"id": "m2", "server": server("t", "b")}]},
            ],
        });
        let (status, plan) = ffi_call("policyPlan", request.clone());
        assert_eq!(status, ELARNI_STATUS_OK, "{plan}");
        assert_eq!(plan["policyVersion"], 1);
        assert_eq!(
            plan["servers"],
            json!([server("s", "a"), server("t", "b"), server("s", "c")])
        );
        assert_eq!(plan["groupIds"], json!(["g"]));
        assert_eq!(
            plan["groups"],
            json!([{"slot": 0, "strategy": "select", "members": [0, 1], "selected": 1}])
        );
        let targets = |route: usize| -> Vec<Value> {
            let rules = plan["routes"][route]["routesV2"]["rules"]
                .as_array()
                .unwrap();
            rules
                .iter()
                .map(|rule| json!([rule["id"], rule["target"], rule["origin"]["index"]]))
                .collect()
        };
        assert_eq!(
            targets(0),
            [
                json!(["fixed", {"kind": "server", "slot": 0}, 0]),
                json!(["managed:ready", {"kind": "group", "slot": 0}, 3]),
                json!(["builtin:direct", {"kind": "direct"}, 6]),
            ]
        );
        assert_eq!(
            plan["routes"][0]["routesV2"]["staticHosts"],
            json!({"h.example": ["192.0.2.1"]})
        );
        assert_eq!(
            plan["routes"][0]["missingManagedSources"],
            json!(["absent"])
        );
        assert_eq!(
            plan["routes"][1],
            json!({"routesV2": {"version": 2, "rules": [], "fallbackAction": "proxy",
                "domainStrategy": "IPIfNonMatch"}, "missingManagedSources": []})
        );
        assert_eq!(targets(2), [json!(["managed:own", {"kind": "direct"}, 3])]);
        assert_eq!(plan["routes"][2]["routesV2"]["fallbackAction"], "direct");
        assert_eq!(
            targets(3),
            [json!(["backup", {"kind": "server", "slot": 2}, 0])]
        );

        for (change, code) in [
            (json!({"groups": []}), "policy_reference_missing"),
            (json!({"policyVersion": 2}), "policy_runtime_unsupported"),
            (json!({"servers": []}), "policy_invalid"),
        ] {
            let mut request = request.clone();
            for (key, value) in change.as_object().unwrap() {
                request[key] = value.clone();
            }
            assert_eq!(ffi_call("policyPlan", request).1["code"], code, "{change}");
        }
    }

    fn node(
        sub: &str,
        id: &str,
        cfg: &Value,
        label: Option<&str>,
        hidden: bool,
        eligibility: NodeEligibility,
        merge_evidence: Option<NodeMergeEvidence>,
    ) -> ReconcileCatalogNode {
        ReconcileCatalogNode {
            server: srv(sub, id),
            hidden,
            eligibility,
            identity_digest: node_identity_digest(cfg),
            stable_identity_digest: stable_node_identity_digest(cfg),
            label: label.map(str::to_owned),
            merge_evidence,
        }
    }

    fn ev(sub: &str, id: &str, cfg: &Value, label: Option<&str>) -> BindingEvidence {
        BindingEvidence {
            server: srv(sub, id),
            identity_digest: node_identity_digest(cfg),
            stable_identity_digest: stable_node_identity_digest(cfg),
            label: label.map(str::to_owned),
        }
    }

    fn r_bind(
        loc: BindingLocator,
        sub: &str,
        id: &str,
        cfg: &Value,
        lbl: Option<&str>,
    ) -> TrackedBinding {
        TrackedBinding {
            locator: loc,
            evidence: ev(sub, id, cfg, lbl),
            pending: None,
            was_selected: false,
            member_index: None,
        }
    }

    fn m_bind(
        loc: BindingLocator,
        sub: &str,
        id: &str,
        cfg: &Value,
        lbl: Option<&str>,
        was_selected: bool,
        idx: usize,
    ) -> TrackedBinding {
        TrackedBinding {
            locator: loc,
            evidence: ev(sub, id, cfg, lbl),
            pending: None,
            was_selected,
            member_index: Some(idx),
        }
    }

    fn sel_grp(id: &str, name: &str, members: Vec<PolicyGroupMember>, sel: &str) -> PolicyGroup {
        PolicyGroup {
            id: id.into(),
            name: name.into(),
            strategy: PolicyGroupStrategy::Select,
            members,
            selected_member_id: Some(sel.into()),
            blocked_reason: None,
        }
    }

    fn rec_req(
        revision: u64,
        catalog_nodes: Vec<ReconcileCatalogNode>,
        profiles: Vec<ReconcileProfileEntry>,
        policy_groups: Vec<PolicyGroup>,
        bindings: Vec<TrackedBinding>,
    ) -> ReconcileRequest {
        ReconcileRequest {
            policy_version: 1,
            revision,
            catalog_nodes,
            profiles,
            policy_groups,
            bindings,
            restore_remaps: vec![],
            confirmations: vec![],
        }
    }

    fn confirm(
        locator: BindingLocator,
        expected_revision: u64,
        candidate_server: ServerRef,
        cfg: &Value,
        decision: ConfirmationDecision,
    ) -> IdentityConfirmation {
        IdentityConfirmation {
            locator,
            expected_revision,
            candidate_server,
            candidate_identity_digest: node_identity_digest(cfg),
            decision,
        }
    }

    fn find_b<'a>(reply: &'a ReconcileReply, loc: &BindingLocator) -> &'a TrackedBinding {
        reply.bindings.iter().find(|b| &b.locator == loc).unwrap()
    }

    fn cust_loc(p: &str, r: &str) -> BindingLocator {
        BindingLocator::CustomRule {
            profile_id: p.into(),
            rule_id: r.into(),
        }
    }

    fn mng_loc(p: &str, s: &str) -> BindingLocator {
        BindingLocator::ManagedRule {
            profile_id: p.into(),
            source_id: s.into(),
        }
    }

    fn mem_loc(g: &str, m: &str) -> BindingLocator {
        BindingLocator::GroupMember {
            group_id: g.into(),
            member_id: m.into(),
        }
    }

    fn srv_t(sub: &str, id: &str) -> PolicyTarget {
        PolicyTarget::Server {
            server: srv(sub, id),
        }
    }

    fn grp_t(id: &str) -> PolicyTarget {
        PolicyTarget::Group {
            group_id: id.into(),
        }
    }

    #[test]
    fn impact_cross_source_delete_hide_remove_subscription_and_in_use_group() {
        let catalog = CatalogGraphSnapshot {
            revision: 42,
            policy_groups: vec![
                sel_grp(
                    "g-sel",
                    "Office",
                    vec![mem("m1", "s1", "n1"), mem("m2", "s2", "n2")],
                    "m1",
                ),
                fb(
                    "g-fb",
                    "Media",
                    vec![mem("m3", "s1", "n1"), mem("m4", "s1", "n3")],
                ),
                fb("g-unused", "Unused", vec![mem("m5", "s2", "n2")]),
            ],
            profiles: vec![
                CatalogProfileSnapshot {
                    id: "p-main".into(),
                    enabled: true,
                    is_provider_original: false,
                    subscription_id: Some("s1".into()),
                    policy: Some(policy_with([
                        custom(
                            "r-srv",
                            &["domain:office.example.invalid"],
                            &[],
                            srv_t("s1", "n1"),
                        ),
                        managed_rule("list-media", grp_t("g-sel")),
                    ])),
                },
                CatalogProfileSnapshot {
                    id: "p-main".into(),
                    enabled: true,
                    is_provider_original: true,
                    subscription_id: Some("s1".into()),
                    policy: Some(policy_with([custom(
                        "r-orig",
                        &["domain:orig.example.invalid"],
                        &[],
                        grp_t("g-fb"),
                    )])),
                },
                CatalogProfileSnapshot {
                    id: "p-off".into(),
                    enabled: false,
                    is_provider_original: false,
                    subscription_id: None,
                    policy: Some(policy_with([
                        custom(
                            "r-off",
                            &["domain:off.example.invalid"],
                            &[],
                            srv_t("s1", "n1"),
                        ),
                        custom("r-fb", &["domain:fb.example.invalid"], &[], grp_t("g-fb")),
                    ])),
                },
            ],
            per_app_targets: vec![
                PerAppTargetRef {
                    app_id: "com.example.browser".into(),
                    server: srv("s1", "n1"),
                },
                PerAppTargetRef {
                    app_id: "com.example.other".into(),
                    server: srv("s2", "n2"),
                },
            ],
            source_assignments: vec![
                SourceAssignmentRef {
                    subscription_id: "s1".into(),
                    profile_id: "p-main".into(),
                },
                SourceAssignmentRef {
                    subscription_id: "s2".into(),
                    profile_id: "p-off".into(),
                },
            ],
        };

        for mutation in [
            CatalogMutation::DeleteServer {
                server: srv("s1", "n1"),
            },
            CatalogMutation::HideServer {
                server: srv("s1", "n1"),
            },
        ] {
            let r = routing_policy_impact(&PolicyImpactRequest {
                policy_version: 1,
                catalog: catalog.clone(),
                mutations: vec![mutation],
            })
            .unwrap();
            assert_eq!(
                (
                    r.policy_version,
                    r.revision,
                    r.has_impact,
                    r.requires_resolution,
                    r.blocking_error
                ),
                (1, 42, true, true, None)
            );
            assert_eq!(r.affected_profiles.len(), 3);
            assert!(
                r.affected_profiles
                    .iter()
                    .any(|p| p.profile_id == "p-main" && !p.is_provider_original && p.enabled)
            );
            assert!(
                r.affected_profiles
                    .iter()
                    .any(|p| p.profile_id == "p-main" && p.is_provider_original)
            );
            assert!(
                r.affected_profiles
                    .iter()
                    .any(|p| p.profile_id == "p-off" && !p.enabled)
            );

            let sel = r
                .affected_groups
                .iter()
                .find(|g| g.group_id == "g-sel")
                .unwrap();
            assert_eq!(
                (
                    sel.selected_member_affected,
                    sel.would_empty_group,
                    sel.would_block_group,
                    sel.consequence
                ),
                (
                    true,
                    false,
                    true,
                    GroupImpactConsequence::SelectedMemberLostBlocked
                )
            );
            let fb_g = r
                .affected_groups
                .iter()
                .find(|g| g.group_id == "g-fb")
                .unwrap();
            assert_eq!(
                (
                    fb_g.remaining_member_count,
                    fb_g.would_empty_group,
                    fb_g.would_block_group,
                    fb_g.consequence
                ),
                (
                    1,
                    false,
                    false,
                    GroupImpactConsequence::ContinuesWithRemainingMembers
                )
            );
            assert_eq!(r.affected_per_app.len(), 1);
            assert_eq!(
                r.affected_per_app[0].consequence,
                PerAppImpactConsequence::FollowRoutingRules
            );
            assert_eq!(r.affected_assignments.len(), 2);
            assert!(
                r.affected_assignments
                    .iter()
                    .all(|a| a.reason == AssignmentImpactReason::AssignedProfileAffected)
            );
        }

        let sub = routing_policy_impact(&PolicyImpactRequest {
            policy_version: 1,
            catalog: catalog.clone(),
            mutations: vec![CatalogMutation::RemoveSubscription {
                subscription_id: "s1".into(),
            }],
        })
        .unwrap();
        let fb_g = sub
            .affected_groups
            .iter()
            .find(|g| g.group_id == "g-fb")
            .unwrap();
        assert_eq!(
            (
                fb_g.would_empty_group,
                fb_g.would_block_group,
                fb_g.consequence
            ),
            (true, true, GroupImpactConsequence::BecomesEmptyBlocked)
        );
        assert!(
            sub.affected_profiles
                .iter()
                .any(|p| p.profile_id == "p-main" && p.owned_by_removed_subscription)
        );
        assert!(
            sub.affected_assignments
                .iter()
                .any(|a| a.subscription_id == "s1"
                    && a.reason == AssignmentImpactReason::SubscriptionRemoved)
        );
        assert!(
            sub.affected_assignments
                .iter()
                .any(|a| a.subscription_id == "s2"
                    && a.reason == AssignmentImpactReason::AssignedProfileAffected)
        );

        let in_use = routing_policy_impact(&PolicyImpactRequest {
            policy_version: 1,
            catalog: catalog.clone(),
            mutations: vec![CatalogMutation::DeleteGroup {
                group_id: "g-fb".into(),
            }],
        })
        .unwrap();
        assert_eq!(
            (
                in_use.blocking_error,
                in_use.requires_resolution,
                in_use.affected_profiles.len()
            ),
            (Some(PolicyErrorCode::PolicyGroupInUse), true, 2)
        );
        assert!(
            in_use
                .affected_profiles
                .iter()
                .flat_map(|p| &p.affected_rules)
                .all(|r| {
                    r.reference_kind == RuleReferenceImpactKind::DirectGroup
                        && r.consequence == RuleImpactConsequence::RequiresReplacementOrBlock
                })
        );

        let unused = routing_policy_impact(&PolicyImpactRequest {
            policy_version: 1,
            catalog: catalog.clone(),
            mutations: vec![CatalogMutation::DeleteGroup {
                group_id: "g-unused".into(),
            }],
        })
        .unwrap();
        assert_eq!(
            (
                unused.has_impact,
                unused.requires_resolution,
                unused.blocking_error
            ),
            (false, false, None)
        );

        // Several mutations are judged by what is left after all of them: each server alone leaves
        // the fallback group working, both together empty it.
        let delete = |node: &str| CatalogMutation::DeleteServer {
            server: srv("s1", node),
        };
        let both = |extra: Vec<CatalogMutation>| {
            let mutations = [vec![delete("n1"), delete("n3")], extra].concat();
            routing_policy_impact(&PolicyImpactRequest {
                policy_version: 1,
                catalog: catalog.clone(),
                mutations,
            })
            .unwrap()
        };
        let group = |report: &PolicyImpactReport, id: &str| {
            let found = report.affected_groups.iter().find(|g| g.group_id == id);
            found.map(|g| (g.affected_member_ids.clone(), g.consequence))
        };
        let emptied = both(vec![]);
        assert_eq!(
            group(&emptied, "g-fb"),
            Some((
                vec!["m3".into(), "m4".into()],
                GroupImpactConsequence::BecomesEmptyBlocked
            ))
        );
        let via_group = |report: &PolicyImpactReport| -> Vec<_> {
            report
                .affected_profiles
                .iter()
                .flat_map(|p| &p.affected_rules)
                .filter(|r| r.group_id.as_deref() == Some("g-fb"))
                .map(|r| (r.reference_kind, r.consequence, r.requires_decision))
                .collect()
        };
        assert_eq!(
            via_group(&emptied),
            [(
                RuleReferenceImpactKind::ViaGroup,
                RuleImpactConsequence::GroupBecomesBlocked,
                true
            ); 2]
        );
        // A group that goes with its servers is only a missing target, not a group to repair.
        let deleted = both(vec![CatalogMutation::DeleteGroup {
            group_id: "g-fb".into(),
        }]);
        assert_eq!(group(&deleted, "g-fb"), None);
        assert_eq!(
            via_group(&deleted),
            [(
                RuleReferenceImpactKind::DirectGroup,
                RuleImpactConsequence::RequiresReplacementOrBlock,
                true
            ); 2]
        );
        assert_eq!(
            deleted.blocking_error,
            Some(PolicyErrorCode::PolicyGroupInUse)
        );
        // An assignment lost with its subscription is reported once.
        let removed = both(vec![CatalogMutation::RemoveSubscription {
            subscription_id: "s1".into(),
        }]);
        let reasons: Vec<_> = removed
            .affected_assignments
            .iter()
            .map(|a| (a.subscription_id.as_str(), a.reason))
            .collect();
        assert_eq!(
            reasons,
            [
                ("s1", AssignmentImpactReason::SubscriptionRemoved),
                ("s2", AssignmentImpactReason::AssignedProfileAffected)
            ]
        );
        let nothing = routing_policy_impact(&PolicyImpactRequest {
            policy_version: 1,
            catalog: catalog.clone(),
            mutations: vec![],
        })
        .unwrap();
        assert!(!nothing.has_impact && !nothing.requires_resolution);

        err_code(
            routing_policy_impact(&PolicyImpactRequest {
                policy_version: 1,
                catalog,
                mutations: vec![CatalogMutation::DeleteGroup {
                    group_id: "g-missing".into(),
                }],
            }),
            PolicyErrorCode::PolicyReferenceMissing,
        );
    }

    #[test]
    fn reconcile_rename_exact_rebind_and_supported_reality_rotation() {
        let (a, b, c, c_rot, x) = (
            vless("a.example", "u-1", "aa", "s1.example"),
            vless("b.example", "u-2", "bb", "s2.example"),
            vless("c.example", "u-3", "cc", "s3.example"),
            vless("c.example", "u-3", "dd", "s4.example"),
            vless("x.example", "u-4", "ee", "s5.example"),
        );
        let prof = ReconcileProfileEntry {
            id: "p1".into(),
            policy: policy_with([
                custom("r-ren", &["domain:r1.example"], &[], srv_t("s1", "n1")),
                custom("r-reb", &["domain:r2.example"], &[], srv_t("s1", "n2")),
                managed_rule("m-rot", srv_t("s1", "n3")),
                custom("r-cross", &["domain:r4.example"], &[], srv_t("s1", "n4")),
            ]),
        };
        let reply = reconcile_routing_policy(&rec_req(
            7,
            vec![
                node(
                    "s1",
                    "n1",
                    &a,
                    Some("New Label"),
                    false,
                    NodeEligibility::Eligible,
                    None,
                ),
                node(
                    "s1",
                    "n2-fresh",
                    &b,
                    Some("B"),
                    false,
                    NodeEligibility::Eligible,
                    None,
                ),
                node(
                    "s1",
                    "n3",
                    &c_rot,
                    Some("C"),
                    false,
                    NodeEligibility::Eligible,
                    Some(NodeMergeEvidence {
                        previous_node_id: Some("n3".into()),
                        match_quality: MergeMatchQuality::StableIdentity,
                        ambiguous: false,
                        unchanged: false,
                    }),
                ),
                node(
                    "s2",
                    "n4-other",
                    &x,
                    Some("Cross"),
                    false,
                    NodeEligibility::Eligible,
                    None,
                ),
            ],
            vec![prof],
            vec![],
            vec![
                r_bind(cust_loc("p1", "r-ren"), "s1", "n1", &a, Some("Old Label")),
                r_bind(cust_loc("p1", "r-reb"), "s1", "n2", &b, Some("B")),
                r_bind(mng_loc("p1", "m-rot"), "s1", "n3", &c, Some("C")),
                r_bind(cust_loc("p1", "r-cross"), "s1", "n4", &x, Some("Cross")),
            ],
        ))
        .unwrap();

        assert_eq!(
            (
                reply.policy_version,
                reply.cache_invalidated,
                reply.pending_identity_changes
            ),
            (1, true, 0)
        );
        let rules = &reply.profiles[0].policy.rules;
        assert_eq!(rules[3].target(), Some(&srv_t("s1", "n1")));
        assert_eq!(rules[4].target(), Some(&srv_t("s1", "n2-fresh")));
        assert_eq!(rules[5].target(), Some(&srv_t("s1", "n3")));
        assert_eq!(
            rules[6].target(),
            Some(&PolicyTarget::Unavailable {
                reason: UnavailableReason::Missing
            })
        );

        let out = |loc: BindingLocator| reply.outcomes.iter().find(|o| o.locator == loc).unwrap();
        let o_ren = out(cust_loc("p1", "r-ren"));
        assert_eq!(
            (o_ren.action, o_ren.label_updated, o_ren.cache_invalidated),
            (ReconcileAction::Preserved, true, false)
        );
        let o_reb = out(cust_loc("p1", "r-reb"));
        assert_eq!(
            (o_reb.action, o_reb.cache_invalidated),
            (ReconcileAction::ReboundExact, false)
        );
        let o_rot = out(mng_loc("p1", "m-rot"));
        assert_eq!(
            (o_rot.action, o_rot.cache_invalidated),
            (ReconcileAction::PreservedStableRotation, true)
        );
        assert_eq!(
            find_b(&reply, &mng_loc("p1", "m-rot"))
                .evidence
                .identity_digest,
            node_identity_digest(&c_rot)
        );
    }

    #[test]
    fn reconcile_weak_match_ambiguity_two_refreshes_and_confirmations() {
        let (orig1, orig2, swap_name, swap_cred, dup, keep) = (
            vless("a1.example", "u-1", "aa", "s1.example"),
            vless("a2.example", "u-2", "bb", "s2.example"),
            ws("evil.example", "u-evil"),
            vless("a2.example", "u-cred-2", "bb", "s2.example"),
            vless("dup.example", "u-dup", "11", "d.example"),
            vless("keep.example", "u-keep", "22", "k.example"),
        );
        let run_merge = |prev: Value, imp: Value| -> MergeReply {
            let req: MergeRequest = serde_json::from_value(
                json!({"policyVersion": 1, "previous": prev, "imported": imp, "now": 1000.0}),
            )
            .unwrap();
            merge(req).unwrap()
        };
        let to_nodes =
            |rep: &MergeReply, specs: &[(&str, &Value, &str)]| -> Vec<ReconcileCatalogNode> {
                rep.nodes
                    .iter()
                    .zip(specs)
                    .map(|(mn, (id, cfg, lbl))| {
                        node(
                            "s1",
                            id,
                            cfg,
                            Some(lbl),
                            mn.hidden,
                            NodeEligibility::Eligible,
                            Some(NodeMergeEvidence {
                                previous_node_id: mn.previous_id.clone(),
                                match_quality: mn.match_quality.unwrap(),
                                ambiguous: mn.ambiguous.unwrap(),
                                unchanged: mn.unchanged,
                            }),
                        )
                    })
                    .collect()
            };

        let feed_after = json!([
            {"format": "xrayProfile", "config": swap_name, "name": "Office"},
            {"format": "xrayProfile", "config": swap_cred, "name": "Managed"},
            {"format": "xrayProfile", "config": dup, "name": "Dup A"},
            {"format": "xrayProfile", "config": dup, "name": "Dup B"},
            {"format": "xrayProfile", "config": keep, "name": "Spare"}
        ]);
        let m1 = run_merge(
            json!([
                {"id": "n1", "format": "xrayProfile", "config": orig1, "name": "Office"},
                {"id": "n2", "format": "xrayProfile", "config": orig2, "name": "Managed"},
                {"id": "n3", "format": "xrayProfile", "config": dup, "name": "Dup A"},
                {"id": "n4", "format": "xrayProfile", "config": dup, "name": "Dup B"},
                {"id": "n5", "format": "xrayProfile", "config": keep, "name": "Spare"}
            ]),
            feed_after.clone(),
        );
        assert_eq!(
            m1.nodes[0].match_quality,
            Some(MergeMatchQuality::UniqueName)
        );
        assert_eq!(
            m1.nodes[1].match_quality,
            Some(MergeMatchQuality::UniqueTransportAndName)
        );
        assert_eq!(
            (m1.nodes[2].match_quality, m1.nodes[2].ambiguous),
            (Some(MergeMatchQuality::Exact), Some(true))
        );

        let specs = [
            ("n1", &swap_name, "Office"),
            ("n2", &swap_cred, "Managed"),
            ("n3", &dup, "Dup A"),
            ("n4", &dup, "Dup B"),
            ("n5", &keep, "Spare"),
        ];
        let (l_fix, l_mng, l_dup, l_sel) = (
            cust_loc("p1", "r-fix"),
            mng_loc("p1", "m-list"),
            cust_loc("p1", "r-dup"),
            mem_loc("g-sel", "m-sel"),
        );

        let r10 = reconcile_routing_policy(&rec_req(
            10,
            to_nodes(&m1, &specs),
            vec![ReconcileProfileEntry {
                id: "p1".into(),
                policy: policy_with([
                    custom("r-fix", &["domain:o.example"], &[], srv_t("s1", "n1")),
                    managed_rule("m-list", srv_t("s1", "n2")),
                    custom("r-dup", &["domain:d.example"], &[], srv_t("s1", "n3")),
                ]),
            }],
            vec![sel_grp(
                "g-sel",
                "Office",
                vec![mem("m-sel", "s1", "n1"), mem("m-sp", "s1", "n5")],
                "m-sel",
            )],
            vec![
                r_bind(l_fix.clone(), "s1", "n1", &orig1, Some("Office")),
                r_bind(l_mng.clone(), "s1", "n2", &orig2, Some("Managed")),
                r_bind(l_dup.clone(), "s1", "n3", &dup, Some("Dup A")),
                m_bind(l_sel.clone(), "s1", "n1", &orig1, Some("Office"), true, 0),
                m_bind(
                    mem_loc("g-sel", "m-sp"),
                    "s1",
                    "n5",
                    &keep,
                    Some("Spare"),
                    false,
                    1,
                ),
            ],
        ))
        .unwrap();

        assert_eq!(r10.pending_identity_changes, 4);
        assert_eq!(r10.policy_groups[0].members.len(), 1);
        assert_eq!(
            (
                r10.policy_groups[0].selected_member_id.as_deref(),
                r10.policy_groups[0].blocked_reason
            ),
            (None, Some(UnavailableReason::IdentityChanged))
        );
        assert_eq!(
            find_b(&r10, &l_fix).evidence.identity_digest,
            node_identity_digest(&orig1)
        );
        assert_eq!(
            find_b(&r10, &l_fix).pending.as_ref().unwrap().reason,
            IdentityChangeReason::WeakMatchNameOnly
        );
        assert_eq!(
            find_b(&r10, &l_mng).pending.as_ref().unwrap().reason,
            IdentityChangeReason::WeakMatchTransportAndName
        );
        assert_eq!(
            find_b(&r10, &l_dup).pending.as_ref().unwrap().reason,
            IdentityChangeReason::AmbiguousMatch
        );

        // CRITICAL ANTI-BYPASS: Second consecutive refresh BEFORE approval where merge sees Exact + unchanged!
        let m2 = run_merge(
            json!([
                {"id": "n1", "format": "xrayProfile", "config": swap_name, "name": "Office"},
                {"id": "n2", "format": "xrayProfile", "config": swap_cred, "name": "Managed"},
                {"id": "n3", "format": "xrayProfile", "config": dup, "name": "Dup A"},
                {"id": "n4", "format": "xrayProfile", "config": dup, "name": "Dup B"},
                {"id": "n5", "format": "xrayProfile", "config": keep, "name": "Spare"}
            ]),
            feed_after,
        );
        assert_eq!(
            (
                m2.nodes[0].match_quality,
                m2.nodes[0].ambiguous,
                m2.nodes[0].unchanged
            ),
            (Some(MergeMatchQuality::Exact), Some(false), true)
        );

        let rev11_nodes = to_nodes(&m2, &specs);
        let r11 = reconcile_routing_policy(&rec_req(
            11,
            rev11_nodes.clone(),
            r10.profiles,
            r10.policy_groups,
            r10.bindings,
        ))
        .unwrap();
        assert_eq!(r11.pending_identity_changes, 4);
        assert_eq!(
            r11.profiles[0].policy.rules[3].target(),
            Some(&PolicyTarget::Unavailable {
                reason: UnavailableReason::IdentityChanged
            })
        );
        assert_eq!(
            (
                r11.policy_groups[0].selected_member_id.as_deref(),
                r11.policy_groups[0].blocked_reason
            ),
            (None, Some(UnavailableReason::IdentityChanged))
        );
        assert_eq!(
            find_b(&r11, &l_fix).evidence.identity_digest,
            node_identity_digest(&orig1)
        );
        assert_eq!(
            find_b(&r11, &l_fix)
                .pending
                .as_ref()
                .unwrap()
                .detected_revision,
            10
        );

        // Stale revision -> PolicyRevisionConflict; mismatched digest -> PolicyIdentityChanged.
        let try_conf = |nodes: Vec<ReconcileCatalogNode>, confs: Vec<IdentityConfirmation>| {
            let mut req = rec_req(
                11,
                nodes,
                r11.profiles.clone(),
                r11.policy_groups.clone(),
                r11.bindings.clone(),
            );
            req.confirmations = confs;
            reconcile_routing_policy(&req)
        };
        err_code(
            try_conf(
                rev11_nodes.clone(),
                vec![confirm(
                    l_fix.clone(),
                    10,
                    srv("s1", "n1"),
                    &swap_name,
                    ConfirmationDecision::AcceptCandidate,
                )],
            ),
            PolicyErrorCode::PolicyRevisionConflict,
        );
        err_code(
            try_conf(
                rev11_nodes.clone(),
                vec![confirm(
                    l_fix.clone(),
                    11,
                    srv("s1", "n1"),
                    &orig1,
                    ConfirmationDecision::AcceptCandidate,
                )],
            ),
            PolicyErrorCode::PolicyIdentityChanged,
        );

        // Ineligible ReplaceWith & duplicate group member rejected with exact error codes.
        let mut extra = rev11_nodes.clone();
        extra.push(node(
            "s1",
            "n-hid",
            &keep,
            None,
            true,
            NodeEligibility::Eligible,
            None,
        ));
        extra.push(node(
            "s1",
            "n-chn",
            &keep,
            None,
            false,
            NodeEligibility::Chained,
            None,
        ));
        extra.push(node(
            "s1",
            "n-amb",
            &keep,
            None,
            false,
            NodeEligibility::Ambiguous,
            None,
        ));
        for (bad, code) in [
            ("n-miss", PolicyErrorCode::PolicyReferenceMissing),
            ("n-hid", PolicyErrorCode::PolicyReferenceMissing),
            ("n-chn", PolicyErrorCode::PolicyTargetChained),
            ("n-amb", PolicyErrorCode::PolicyTargetAmbiguous),
        ] {
            err_code(
                try_conf(
                    extra.clone(),
                    vec![confirm(
                        l_fix.clone(),
                        11,
                        srv("s1", "n1"),
                        &swap_name,
                        ConfirmationDecision::ReplaceWith {
                            server: srv("s1", bad),
                        },
                    )],
                ),
                code,
            );
        }
        err_field(
            try_conf(
                rev11_nodes.clone(),
                vec![confirm(
                    l_sel.clone(),
                    11,
                    srv("s1", "n1"),
                    &swap_name,
                    ConfirmationDecision::ReplaceWith {
                        server: srv("s1", "n5"),
                    },
                )],
            ),
            "members",
        );

        // Block on lost manual select member removes its pending binding and keeps group blocked (Missing).
        let blk_sel = try_conf(
            rev11_nodes.clone(),
            vec![confirm(
                l_sel.clone(),
                11,
                srv("s1", "n1"),
                &swap_name,
                ConfirmationDecision::Block,
            )],
        )
        .unwrap();
        assert_eq!(
            (
                blk_sel.policy_groups[0].selected_member_id.as_deref(),
                blk_sel.policy_groups[0].blocked_reason
            ),
            (None, Some(UnavailableReason::Missing))
        );
        assert!(blk_sel.bindings.iter().all(|b| b.locator != l_sel));

        // Direct ID change outside merge (IdentityMismatch) & AcceptCandidate rejected on NodeEligibility::Ambiguous.
        let d_nodes = vec![
            node(
                "s1",
                "n1",
                &swap_name,
                Some("Office"),
                false,
                NodeEligibility::Eligible,
                None,
            ),
            node(
                "s1",
                "n2",
                &orig2,
                Some("Ambig"),
                false,
                NodeEligibility::Ambiguous,
                None,
            ),
        ];
        let d_rep = reconcile_routing_policy(&rec_req(
            30,
            d_nodes.clone(),
            vec![ReconcileProfileEntry {
                id: "p1".into(),
                policy: policy_with([
                    custom("r-dir", &["domain:d.example"], &[], srv_t("s1", "n1")),
                    custom("r-amb", &["domain:a.example"], &[], srv_t("s1", "n2")),
                ]),
            }],
            vec![],
            vec![
                r_bind(cust_loc("p1", "r-dir"), "s1", "n1", &orig1, Some("Office")),
                r_bind(cust_loc("p1", "r-amb"), "s1", "n2", &orig2, Some("Ambig")),
            ],
        ))
        .unwrap();
        assert_eq!(
            find_b(&d_rep, &cust_loc("p1", "r-dir"))
                .pending
                .as_ref()
                .unwrap()
                .reason,
            IdentityChangeReason::IdentityMismatch
        );
        let mut amb_req = rec_req(30, d_nodes, d_rep.profiles, vec![], d_rep.bindings);
        amb_req.confirmations = vec![confirm(
            cust_loc("p1", "r-amb"),
            30,
            srv("s1", "n2"),
            &orig2,
            ConfirmationDecision::AcceptCandidate,
        )];
        err_code(
            reconcile_routing_policy(&amb_req),
            PolicyErrorCode::PolicyTargetAmbiguous,
        );

        // Valid AcceptCandidate, ReplaceWith, and Block confirmations clear all pending items.
        let ok = try_conf(
            rev11_nodes,
            vec![
                confirm(
                    l_fix.clone(),
                    11,
                    srv("s1", "n1"),
                    &swap_name,
                    ConfirmationDecision::AcceptCandidate,
                ),
                confirm(
                    l_mng,
                    11,
                    srv("s1", "n2"),
                    &swap_cred,
                    ConfirmationDecision::ReplaceWith {
                        server: srv("s1", "n5"),
                    },
                ),
                confirm(
                    l_dup.clone(),
                    11,
                    srv("s1", "n3"),
                    &dup,
                    ConfirmationDecision::Block,
                ),
                confirm(
                    l_sel,
                    11,
                    srv("s1", "n1"),
                    &swap_name,
                    ConfirmationDecision::AcceptCandidate,
                ),
            ],
        )
        .unwrap();
        assert_eq!(
            (ok.pending_identity_changes, ok.cache_invalidated),
            (0, true)
        );
        assert_eq!(
            ok.profiles[0].policy.rules[3].target(),
            Some(&srv_t("s1", "n1"))
        );
        assert_eq!(
            ok.profiles[0].policy.rules[4].target(),
            Some(&srv_t("s1", "n5"))
        );
        assert_eq!(
            ok.profiles[0].policy.rules[5].target(),
            Some(&PolicyTarget::Block)
        );
        assert_eq!(
            (
                ok.policy_groups[0].selected_member_id.as_deref(),
                ok.policy_groups[0].blocked_reason,
                ok.policy_groups[0].members.len()
            ),
            (Some("m-sel"), None, 2)
        );
        assert_eq!(
            find_b(&ok, &l_fix).evidence.identity_digest,
            node_identity_digest(&swap_name)
        );
        assert!(ok.bindings.iter().all(|b| b.locator != l_dup));
    }

    #[test]
    fn reconcile_hide_unhide_chained_and_automatic_group_degradation() {
        let (c1, c2, c1_bad) = (
            vless("h1.example", "u-h1", "aa", "h1.example"),
            vless("h2.example", "u-h2", "bb", "h2.example"),
            ws("tampered.example", "u-bad"),
        );
        let prof = ReconcileProfileEntry {
            id: "p1".into(),
            policy: policy_with([custom("r1", &["domain:h.example"], &[], srv_t("s1", "n1"))]),
        };
        let groups = vec![
            sel_grp(
                "g-sel",
                "Manual",
                vec![mem("ms1", "s1", "n1"), mem("ms2", "s1", "n2")],
                "ms1",
            ),
            fb(
                "g-auto",
                "Auto",
                vec![mem("ma1", "s1", "n1"), mem("ma2", "s1", "n2")],
            ),
        ];
        let bindings = vec![
            r_bind(cust_loc("p1", "r1"), "s1", "n1", &c1, Some("H1")),
            m_bind(
                mem_loc("g-sel", "ms1"),
                "s1",
                "n1",
                &c1,
                Some("H1"),
                true,
                0,
            ),
            m_bind(
                mem_loc("g-sel", "ms2"),
                "s1",
                "n2",
                &c2,
                Some("H2"),
                false,
                1,
            ),
            m_bind(
                mem_loc("g-auto", "ma1"),
                "s1",
                "n1",
                &c1,
                Some("H1"),
                false,
                0,
            ),
            m_bind(
                mem_loc("g-auto", "ma2"),
                "s1",
                "n2",
                &c2,
                Some("H2"),
                false,
                1,
            ),
        ];

        // 1. Hide n1: fixed rule & manual select block; auto group continues with n2.
        let hid = reconcile_routing_policy(&rec_req(
            20,
            vec![
                node(
                    "s1",
                    "n1",
                    &c1,
                    Some("H1"),
                    true,
                    NodeEligibility::Eligible,
                    None,
                ),
                node(
                    "s1",
                    "n2",
                    &c2,
                    Some("H2"),
                    false,
                    NodeEligibility::Eligible,
                    None,
                ),
            ],
            vec![prof],
            groups,
            bindings,
        ))
        .unwrap();
        assert_eq!(
            hid.profiles[0].policy.rules[3].target(),
            Some(&PolicyTarget::Unavailable {
                reason: UnavailableReason::Missing
            })
        );
        assert_eq!(
            (
                hid.policy_groups[0].selected_member_id.as_deref(),
                hid.policy_groups[0].blocked_reason
            ),
            (None, Some(UnavailableReason::Missing))
        );
        assert_eq!(
            (
                hid.policy_groups[1].members.len(),
                hid.policy_groups[1].blocked_reason
            ),
            (1, None)
        );

        // 2. Unhide n1 with tampered identity: blocked as IdentityChanged (no silent weak restore!).
        let bad = reconcile_routing_policy(&rec_req(
            21,
            vec![
                node(
                    "s1",
                    "n1",
                    &c1_bad,
                    Some("H1"),
                    false,
                    NodeEligibility::Eligible,
                    None,
                ),
                node(
                    "s1",
                    "n2",
                    &c2,
                    Some("H2"),
                    false,
                    NodeEligibility::Eligible,
                    None,
                ),
            ],
            hid.profiles.clone(),
            hid.policy_groups.clone(),
            hid.bindings.clone(),
        ))
        .unwrap();
        assert_eq!(
            bad.profiles[0].policy.rules[3].target(),
            Some(&PolicyTarget::Unavailable {
                reason: UnavailableReason::IdentityChanged
            })
        );
        assert_eq!(
            (
                bad.policy_groups[0].blocked_reason,
                bad.pending_identity_changes
            ),
            (Some(UnavailableReason::IdentityChanged), 3)
        );

        // 3. Unhide n1 with original BindingEvidence: cleanly restores rule, manual select, & auto group.
        let restored = reconcile_routing_policy(&rec_req(
            22,
            vec![
                node(
                    "s1",
                    "n1",
                    &c1,
                    Some("H1"),
                    false,
                    NodeEligibility::Eligible,
                    None,
                ),
                node(
                    "s1",
                    "n2",
                    &c2,
                    Some("H2"),
                    false,
                    NodeEligibility::Eligible,
                    None,
                ),
            ],
            hid.profiles,
            hid.policy_groups,
            hid.bindings,
        ))
        .unwrap();
        assert_eq!(
            restored.profiles[0].policy.rules[3].target(),
            Some(&srv_t("s1", "n1"))
        );
        assert_eq!(
            (
                restored.policy_groups[0].selected_member_id.as_deref(),
                restored.policy_groups[0].blocked_reason
            ),
            (Some("ms1"), None)
        );
        assert_eq!(
            (
                restored.policy_groups[1].members.len(),
                restored.policy_groups[1].members[0].id.as_str()
            ),
            (2, "ma1")
        );

        // 4. Both nodes newly chained -> UnsupportedChain; auto group empties to repair state.
        let ch = reconcile_routing_policy(&rec_req(
            23,
            vec![
                node(
                    "s1",
                    "n1",
                    &c1,
                    Some("H1"),
                    false,
                    NodeEligibility::Chained,
                    None,
                ),
                node(
                    "s1",
                    "n2",
                    &c2,
                    Some("H2"),
                    false,
                    NodeEligibility::Chained,
                    None,
                ),
            ],
            restored.profiles,
            restored.policy_groups,
            restored.bindings,
        ))
        .unwrap();
        assert_eq!(
            ch.profiles[0].policy.rules[3].target(),
            Some(&PolicyTarget::Unavailable {
                reason: UnavailableReason::UnsupportedChain
            })
        );
        assert!(ch.policy_groups[1].members.is_empty());
        assert_eq!(
            ch.policy_groups[1].blocked_reason,
            Some(UnavailableReason::UnsupportedChain)
        );
    }

    #[test]
    fn reconcile_restore_with_new_ids_never_matches_by_name() {
        let (c1, c_local) = (
            vless("r1.example", "u-r1", "aa", "r1.example"),
            vless("local.example", "u-loc", "bb", "local.example"),
        );
        let mut req = rec_req(
            1,
            vec![
                node(
                    "new-s",
                    "new-n1",
                    &c1,
                    Some("Office"),
                    false,
                    NodeEligibility::Eligible,
                    None,
                ),
                node(
                    "new-s",
                    "new-n2",
                    &c_local,
                    Some("LostServer"),
                    false,
                    NodeEligibility::Eligible,
                    None,
                ),
            ],
            vec![ReconcileProfileEntry {
                id: "p1".into(),
                policy: policy_with([
                    custom(
                        "r-map",
                        &["domain:a.example"],
                        &[],
                        srv_t("old-s", "old-n1"),
                    ),
                    custom(
                        "r-lost",
                        &["domain:b.example"],
                        &[],
                        srv_t("old-s", "old-n2"),
                    ),
                ]),
            }],
            vec![sel_grp(
                "g1",
                "Restored",
                vec![mem("m1", "old-s", "old-n1"), mem("m2", "old-s", "old-n2")],
                "m2",
            )],
            vec![],
        );
        req.restore_remaps = vec![ServerIdRemap {
            from: srv("old-s", "old-n1"),
            to: srv("new-s", "new-n1"),
        }];
        let rep = reconcile_routing_policy(&req).unwrap();
        assert_eq!(
            rep.profiles[0].policy.rules[3].target(),
            Some(&srv_t("new-s", "new-n1"))
        );
        assert_eq!(
            rep.profiles[0].policy.rules[4].target(),
            Some(&PolicyTarget::Unavailable {
                reason: UnavailableReason::Missing
            })
        );
        assert_eq!(
            (
                rep.policy_groups[0].members.len(),
                &rep.policy_groups[0].members[0].server
            ),
            (1, &srv("new-s", "new-n1"))
        );
        assert_eq!(
            (
                rep.policy_groups[0].selected_member_id.as_deref(),
                rep.policy_groups[0].blocked_reason
            ),
            (None, Some(UnavailableReason::Missing))
        );
    }

    #[test]
    fn ffi_impact_and_reconcile_closed_json_rejections_and_redacted_debug() {
        let cfg = vless("edge.example", "secret-uuid-999", "aa", "sni.example");
        let (digest, stable) = (
            node_identity_digest(&cfg),
            stable_node_identity_digest(&cfg),
        );

        let (st, imp) = ffi_call(
            "routingPolicyImpact",
            json!({
                "policyVersion": 1,
                "catalog": {
                    "revision": 5,
                    "policyGroups": [{"id": "g1", "name": "Media", "strategy": "fallback", "members": [{"id": "m1", "server": {"subscriptionId": "s1", "nodeId": "n1"}}]}],
                    "profiles": [{"id": "p1", "enabled": false, "policy": {"version": 1, "rules": [
                        {"kind": "builtin", "action": "block"}, {"kind": "builtin", "action": "proxy"}, {"kind": "builtin", "action": "direct"},
                        {"kind": "custom", "id": "r1", "domains": ["domain:a.example"], "ips": [], "target": {"kind": "group", "groupId": "g1"}}
                    ]}}]
                },
                "mutations": [{"kind": "deleteGroup", "groupId": "g1"}]
            }),
        );
        assert_eq!(
            (
                st,
                imp["policyVersion"].as_u64(),
                imp["blockingError"].as_str()
            ),
            (ELARNI_STATUS_OK, Some(1), Some("policy_group_in_use"))
        );

        let (st, rec) = ffi_call(
            "reconcileRoutingPolicy",
            json!({
                "policyVersion": 1, "revision": 5,
                "catalogNodes": [{"server": {"subscriptionId": "s1", "nodeId": "n1"}, "identityDigest": digest, "stableIdentityDigest": stable, "label": "Renamed"}],
                "profiles": [{"id": "p1", "policy": {"version": 1, "rules": [
                    {"kind": "builtin", "action": "block"}, {"kind": "builtin", "action": "proxy"}, {"kind": "builtin", "action": "direct"},
                    {"kind": "custom", "id": "r1", "domains": ["domain:a.example"], "ips": [], "target": {"kind": "server", "server": {"subscriptionId": "s1", "nodeId": "n1"}}}
                ]}}]
            }),
        );
        assert_eq!(
            (
                st,
                rec["policyVersion"].as_u64(),
                rec["pendingIdentityChanges"].as_u64()
            ),
            (ELARNI_STATUS_OK, Some(1), Some(0))
        );

        // Stale revision confirmation via FFI returns stable code policy_revision_conflict.
        let (st, conflict) = ffi_call(
            "reconcileRoutingPolicy",
            json!({
                "policyVersion": 1, "revision": 6,
                "catalogNodes": [{"server": {"subscriptionId": "s1", "nodeId": "n1"}, "identityDigest": digest, "stableIdentityDigest": stable}],
                "profiles": [{"id": "p1", "policy": {"version": 1, "rules": [
                    {"kind": "builtin", "action": "block"}, {"kind": "builtin", "action": "proxy"}, {"kind": "builtin", "action": "direct"},
                    {"kind": "custom", "id": "r1", "domains": ["domain:a.example"], "ips": [], "target": {"kind": "unavailable", "reason": "identityChanged"}}
                ]}}],
                "confirmations": [{"locator": {"kind": "customRule", "profileId": "p1", "ruleId": "r1"}, "expectedRevision": 5,
                    "candidateServer": {"subscriptionId": "s1", "nodeId": "n1"}, "candidateIdentityDigest": digest, "decision": {"kind": "acceptCandidate"}}]
            }),
        );
        assert_eq!(
            (st, conflict["code"].as_str()),
            (
                ELARNI_STATUS_INVALID_ARGUMENT,
                Some("policy_revision_conflict")
            )
        );

        // Unsupported policyVersion returns ELARNI_STATUS_UNSUPPORTED_VERSION.
        let (st, err) = ffi_call(
            "routingPolicyImpact",
            json!({"policyVersion": 2, "catalog": {"revision": 1}, "mutations": [{"kind": "removeSubscription", "subscriptionId": "s1"}]}),
        );
        assert_eq!(
            (st, err["policyVersionMin"].as_u64()),
            (ELARNI_STATUS_UNSUPPORTED_VERSION, Some(1))
        );
        assert_eq!(
            ffi_call(
                "reconcileRoutingPolicy",
                json!({"policyVersion": 2, "revision": 1})
            )
            .0,
            ELARNI_STATUS_UNSUPPORTED_VERSION
        );

        // Closed JSON rejections via elarni_request: duplicate keys, unknown fields, explicit null,
        // positional arrays, and non-string enums.
        let z = "0".repeat(64);
        for bad_raw in [
            r#"[1,"routingPolicyImpact",{"policyVersion":1,"catalog":{"revision":1},"mutations":[{"kind":"removeSubscription","subscriptionId":"s1"}]}]"#.to_owned(),
            r#"[1,"reconcileRoutingPolicy",{"policyVersion":1,"revision":1}]"#.to_owned(),
            r#"{"schemaVersion":1,"operation":"routingPolicyImpact","payload":{"policyVersion":1,"policyVersion":1,"catalog":{"revision":1},"mutations":[{"kind":"removeSubscription","subscriptionId":"s1"}]}}"#.to_owned(),
            r#"{"schemaVersion":1,"operation":"routingPolicyImpact","payload":{"policyVersion":1,"catalog":{"revision":1,"extra":true},"mutations":[{"kind":"removeSubscription","subscriptionId":"s1"}]}}"#.to_owned(),
            r#"{"schemaVersion":1,"operation":"routingPolicyImpact","payload":{"policyVersion":1,"catalog":{"revision":1},"mutations":[{"kind":"removeSubscription","subscriptionId":"s1","groupId":null}]}}"#.to_owned(),
            r#"{"schemaVersion":1,"operation":"routingPolicyImpact","payload":[1,{"revision":1},[{"kind":"removeSubscription","subscriptionId":"s1"}]]}"#.to_owned(),
            r#"{"schemaVersion":1,"operation":"reconcileRoutingPolicy","payload":{"policyVersion":1,"revision":1,"revision":2}}"#.to_owned(),
            format!(r#"{{"schemaVersion":1,"operation":"reconcileRoutingPolicy","payload":{{"policyVersion":1,"revision":1,"catalogNodes":[{{"server":{{"subscriptionId":"s1","nodeId":"n1"}},"identityDigest":"{z}","stableIdentityDigest":"{z}","label":null}}]}}}}"#),
            format!(r#"{{"schemaVersion":1,"operation":"reconcileRoutingPolicy","payload":{{"policyVersion":1,"revision":1,"catalogNodes":[{{"server":{{"subscriptionId":"s1","nodeId":"n1"}},"identityDigest":"{z}","stableIdentityDigest":"{z}","mergeEvidence":{{"matchQuality":{{"exact":null}}}}}}]}}}}"#),
        ] {
            let (st, reply) = ffi_raw(&bad_raw);
            assert_eq!((st, reply["code"].as_str()), (ELARNI_STATUS_INVALID_ARGUMENT, Some("policy_invalid")), "{bad_raw}");
        }

        // Redacted Debug never leaks IDs, app names, labels, or secrets.
        let imp_req = PolicyImpactRequest {
            policy_version: 1,
            catalog: CatalogGraphSnapshot {
                revision: 1,
                policy_groups: vec![fb(
                    "SENTINEL_GRP",
                    "SENTINEL_GNAME",
                    vec![mem("SENTINEL_MEM", "SENTINEL_SUB", "SENTINEL_NODE")],
                )],
                profiles: vec![CatalogProfileSnapshot {
                    id: "SENTINEL_PROF".into(),
                    enabled: true,
                    is_provider_original: false,
                    subscription_id: Some("SENTINEL_SUB".into()),
                    policy: Some(policy_with([custom(
                        "SENTINEL_RULE",
                        &["domain:secret.example"],
                        &[],
                        srv_t("SENTINEL_SUB", "SENTINEL_NODE"),
                    )])),
                }],
                per_app_targets: vec![PerAppTargetRef {
                    app_id: "SENTINEL_APP".into(),
                    server: srv("SENTINEL_SUB", "SENTINEL_NODE"),
                }],
                source_assignments: vec![SourceAssignmentRef {
                    subscription_id: "SENTINEL_SUB".into(),
                    profile_id: "SENTINEL_PROF".into(),
                }],
            },
            mutations: vec![CatalogMutation::DeleteServer {
                server: srv("SENTINEL_SUB", "SENTINEL_NODE"),
            }],
        };
        let imp_rep = routing_policy_impact(&imp_req).unwrap();
        let rec_r = rec_req(
            1,
            vec![node(
                "SENTINEL_SUB",
                "SENTINEL_NODE",
                &cfg,
                Some("SENTINEL_LABEL"),
                false,
                NodeEligibility::Eligible,
                None,
            )],
            vec![ReconcileProfileEntry {
                id: "SENTINEL_PROF".into(),
                policy: policy_with([custom(
                    "SENTINEL_RULE",
                    &["domain:secret.example"],
                    &[],
                    srv_t("SENTINEL_SUB", "SENTINEL_NODE"),
                )]),
            }],
            vec![],
            vec![r_bind(
                cust_loc("SENTINEL_PROF", "SENTINEL_RULE"),
                "SENTINEL_SUB",
                "SENTINEL_NODE",
                &cfg,
                Some("SENTINEL_LABEL"),
            )],
        );
        let rec_rep = reconcile_routing_policy(&rec_r).unwrap();
        let dump = format!(
            "{imp_req:?} {imp_rep:?} {:?} {:?} {:?} {:?} {rec_r:?} {rec_rep:?} {:?}",
            imp_rep.affected_profiles,
            imp_rep.affected_groups,
            imp_rep.affected_per_app,
            imp_rep.affected_assignments,
            rec_rep.bindings
        );
        for s in [
            "SENTINEL_GRP",
            "SENTINEL_GNAME",
            "SENTINEL_MEM",
            "SENTINEL_SUB",
            "SENTINEL_NODE",
            "SENTINEL_PROF",
            "SENTINEL_RULE",
            "SENTINEL_APP",
            "SENTINEL_LABEL",
            "secret-uuid-999",
        ] {
            assert!(!dump.contains(s), "Debug leaked {s}: {dump}");
        }
    }

    #[test]
    fn pending_identity_change_never_auto_restores_across_all_binding_types() {
        let orig = vless("orig.example", "u-orig", "aa", "orig.example");
        let swapped = ws("evil.example", "u-evil");
        let spare = vless("spare.example", "u-spare", "bb", "spare.example");

        let make_initial = || {
            (
                vec![ReconcileProfileEntry {
                    id: "p1".into(),
                    policy: policy_with([
                        custom("r-fix", &["domain:f.example"], &[], srv_t("s1", "n1")),
                        managed_rule("m-list", srv_t("s1", "n1")),
                    ]),
                }],
                vec![
                    fb(
                        "g-auto",
                        "Auto",
                        vec![mem("ma1", "s1", "n1"), mem("ma2", "s1", "n-sp")],
                    ),
                    sel_grp(
                        "g-sel",
                        "Manual",
                        vec![mem("ms1", "s1", "n1"), mem("ms2", "s1", "n-sp")],
                        "ms1",
                    ),
                ],
                vec![
                    r_bind(cust_loc("p1", "r-fix"), "s1", "n1", &orig, Some("Orig")),
                    r_bind(mng_loc("p1", "m-list"), "s1", "n1", &orig, Some("Orig")),
                    m_bind(
                        mem_loc("g-auto", "ma1"),
                        "s1",
                        "n1",
                        &orig,
                        Some("Orig"),
                        false,
                        0,
                    ),
                    m_bind(
                        mem_loc("g-auto", "ma2"),
                        "s1",
                        "n-sp",
                        &spare,
                        Some("Spare"),
                        false,
                        1,
                    ),
                    m_bind(
                        mem_loc("g-sel", "ms1"),
                        "s1",
                        "n1",
                        &orig,
                        Some("Orig"),
                        true,
                        0,
                    ),
                    m_bind(
                        mem_loc("g-sel", "ms2"),
                        "s1",
                        "n-sp",
                        &spare,
                        Some("Spare"),
                        false,
                        1,
                    ),
                ],
            )
        };

        let assert_all_still_pending =
            |rep: &ReconcileReply, expected_cand: ServerRef, expected_cfg: &Value| {
                assert_eq!(rep.pending_identity_changes, 4);
                assert_eq!(
                    rep.profiles[0].policy.rules[3].target(),
                    Some(&PolicyTarget::Unavailable {
                        reason: UnavailableReason::IdentityChanged
                    })
                );
                assert_eq!(
                    rep.profiles[0].policy.rules[4].target(),
                    Some(&PolicyTarget::Unavailable {
                        reason: UnavailableReason::IdentityChanged
                    })
                );
                // Automatic group keeps only spare; manual select stays blocked with selectedMemberId == None.
                assert_eq!(rep.policy_groups[0].members.len(), 1);
                assert_eq!(rep.policy_groups[0].members[0].id, "ma2");
                assert_eq!(rep.policy_groups[1].members.len(), 1);
                assert_eq!(rep.policy_groups[1].selected_member_id, None);
                assert_eq!(
                    rep.policy_groups[1].blocked_reason,
                    Some(UnavailableReason::IdentityChanged)
                );
                for loc in [
                    cust_loc("p1", "r-fix"),
                    mng_loc("p1", "m-list"),
                    mem_loc("g-auto", "ma1"),
                    mem_loc("g-sel", "ms1"),
                ] {
                    let b = find_b(rep, &loc);
                    assert_eq!(b.evidence.identity_digest, node_identity_digest(&orig));
                    let p = b
                        .pending
                        .as_ref()
                        .expect("pending must remain until explicit confirmation");
                    assert_eq!(p.candidate_server, expected_cand);
                    assert_eq!(
                        p.candidate_identity_digest,
                        node_identity_digest(expected_cfg)
                    );
                }
            };

        // (a) Duplicate feed entry triggers AmbiguousMatch, then duplicate disappears back to unique.
        let (profs, grps, binds) = make_initial();
        let dup_r1 = reconcile_routing_policy(&rec_req(
            10,
            vec![
                node(
                    "s1",
                    "n1",
                    &orig,
                    Some("Orig"),
                    false,
                    NodeEligibility::Eligible,
                    Some(NodeMergeEvidence {
                        previous_node_id: Some("n1".into()),
                        match_quality: MergeMatchQuality::Exact,
                        ambiguous: true,
                        unchanged: true,
                    }),
                ),
                node(
                    "s1",
                    "n1-dup",
                    &orig,
                    Some("Orig Dup"),
                    false,
                    NodeEligibility::Eligible,
                    None,
                ),
                node(
                    "s1",
                    "n-sp",
                    &spare,
                    Some("Spare"),
                    false,
                    NodeEligibility::Eligible,
                    None,
                ),
            ],
            profs,
            grps,
            binds,
        ))
        .unwrap();
        assert_all_still_pending(&dup_r1, srv("s1", "n1"), &orig);

        let dup_r2 = reconcile_routing_policy(&rec_req(
            11,
            vec![
                node(
                    "s1",
                    "n1",
                    &orig,
                    Some("Orig"),
                    false,
                    NodeEligibility::Eligible,
                    Some(NodeMergeEvidence {
                        previous_node_id: Some("n1".into()),
                        match_quality: MergeMatchQuality::Exact,
                        ambiguous: false,
                        unchanged: true,
                    }),
                ),
                node(
                    "s1",
                    "n-sp",
                    &spare,
                    Some("Spare"),
                    false,
                    NodeEligibility::Eligible,
                    None,
                ),
            ],
            dup_r1.profiles,
            dup_r1.policy_groups,
            dup_r1.bindings,
        ))
        .unwrap();
        assert_all_still_pending(&dup_r2, srv("s1", "n1"), &orig);

        // (b) Credentials change then revert back to original under same ID.
        let (profs, grps, binds) = make_initial();
        let rev_r1 = reconcile_routing_policy(&rec_req(
            20,
            vec![
                node(
                    "s1",
                    "n1",
                    &swapped,
                    Some("Orig"),
                    false,
                    NodeEligibility::Eligible,
                    Some(NodeMergeEvidence {
                        previous_node_id: Some("n1".into()),
                        match_quality: MergeMatchQuality::UniqueName,
                        ambiguous: false,
                        unchanged: false,
                    }),
                ),
                node(
                    "s1",
                    "n-sp",
                    &spare,
                    Some("Spare"),
                    false,
                    NodeEligibility::Eligible,
                    None,
                ),
            ],
            profs,
            grps,
            binds,
        ))
        .unwrap();
        assert_all_still_pending(&rev_r1, srv("s1", "n1"), &swapped);

        let rev_r2 = reconcile_routing_policy(&rec_req(
            21,
            vec![
                node(
                    "s1",
                    "n1",
                    &orig,
                    Some("Orig"),
                    false,
                    NodeEligibility::Eligible,
                    None,
                ),
                node(
                    "s1",
                    "n-sp",
                    &spare,
                    Some("Spare"),
                    false,
                    NodeEligibility::Eligible,
                    None,
                ),
            ],
            rev_r1.profiles.clone(),
            rev_r1.policy_groups.clone(),
            rev_r1.bindings.clone(),
        ))
        .unwrap();
        assert_all_still_pending(&rev_r2, srv("s1", "n1"), &orig);

        // (c) Original identity reappears under a NEW ID while previous candidate disappears.
        let new_id_nodes = vec![
            node(
                "s1",
                "n1-reborn",
                &orig,
                Some("Orig Reborn"),
                false,
                NodeEligibility::Eligible,
                None,
            ),
            node(
                "s1",
                "n-sp",
                &spare,
                Some("Spare"),
                false,
                NodeEligibility::Eligible,
                None,
            ),
        ];
        let rev_r3 = reconcile_routing_policy(&rec_req(
            22,
            new_id_nodes.clone(),
            rev_r1.profiles,
            rev_r1.policy_groups,
            rev_r1.bindings,
        ))
        .unwrap();
        assert_all_still_pending(&rev_r3, srv("s1", "n1-reborn"), &orig);

        // Explicit confirmation resolves all 4 bindings cleanly.
        let mut conf_req = rec_req(
            22,
            new_id_nodes,
            rev_r3.profiles,
            rev_r3.policy_groups,
            rev_r3.bindings,
        );
        conf_req.confirmations = [
            cust_loc("p1", "r-fix"),
            mng_loc("p1", "m-list"),
            mem_loc("g-auto", "ma1"),
            mem_loc("g-sel", "ms1"),
        ]
        .into_iter()
        .map(|loc| {
            confirm(
                loc,
                22,
                srv("s1", "n1-reborn"),
                &orig,
                ConfirmationDecision::AcceptCandidate,
            )
        })
        .collect();
        let resolved = reconcile_routing_policy(&conf_req).unwrap();
        assert_eq!(resolved.pending_identity_changes, 0);
        assert_eq!(
            resolved.profiles[0].policy.rules[3].target(),
            Some(&srv_t("s1", "n1-reborn"))
        );
        assert_eq!(
            resolved.profiles[0].policy.rules[4].target(),
            Some(&srv_t("s1", "n1-reborn"))
        );
        assert_eq!(resolved.policy_groups[0].members.len(), 2);
        assert_eq!(resolved.policy_groups[0].members[0].id, "ma1");
        assert_eq!(
            resolved.policy_groups[1].selected_member_id.as_deref(),
            Some("ms1")
        );
        assert_eq!(resolved.policy_groups[1].blocked_reason, None);
    }

    #[test]
    fn pending_candidate_tracked_across_id_changes_and_unavailable_eligibility_errors() {
        let orig = vless("a.example", "u-a", "aa", "a.example");
        let cand_b = ws("b.example", "u-b");
        let cand_c = ws("c.example", "u-c");
        let fallback_srv = vless("ok.example", "u-ok", "cc", "ok.example");
        let loc = cust_loc("p1", "r1");

        // Refresh 1: original n-a weak-matches n-b (previousNodeId: n-a).
        let r1 = reconcile_routing_policy(&rec_req(
            10,
            vec![
                node(
                    "s1",
                    "n-b",
                    &cand_b,
                    Some("Office"),
                    false,
                    NodeEligibility::Eligible,
                    Some(NodeMergeEvidence {
                        previous_node_id: Some("n-a".into()),
                        match_quality: MergeMatchQuality::UniqueName,
                        ambiguous: false,
                        unchanged: false,
                    }),
                ),
                node(
                    "s1",
                    "n-ok",
                    &fallback_srv,
                    Some("OK"),
                    false,
                    NodeEligibility::Eligible,
                    None,
                ),
            ],
            vec![ReconcileProfileEntry {
                id: "p1".into(),
                policy: policy_with([custom("r1", &["domain:o.example"], &[], srv_t("s1", "n-a"))]),
            }],
            vec![],
            vec![r_bind(loc.clone(), "s1", "n-a", &orig, Some("Office"))],
        ))
        .unwrap();
        assert_eq!(
            find_b(&r1, &loc).pending.as_ref().unwrap().candidate_server,
            srv("s1", "n-b")
        );

        // Refresh 2: feed pairs n-b -> n-c (previousNodeId: n-b) while n-a is long gone!
        let r2_nodes = vec![
            node(
                "s1",
                "n-c",
                &cand_c,
                Some("Office"),
                false,
                NodeEligibility::Eligible,
                Some(NodeMergeEvidence {
                    previous_node_id: Some("n-b".into()),
                    match_quality: MergeMatchQuality::UniqueName,
                    ambiguous: false,
                    unchanged: false,
                }),
            ),
            node(
                "s1",
                "n-ok",
                &fallback_srv,
                Some("OK"),
                false,
                NodeEligibility::Eligible,
                None,
            ),
        ];
        let r2 = reconcile_routing_policy(&rec_req(
            11,
            r2_nodes.clone(),
            r1.profiles.clone(),
            vec![],
            r1.bindings.clone(),
        ))
        .unwrap();
        let p2 = find_b(&r2, &loc)
            .pending
            .as_ref()
            .expect("pending candidate must track n-b -> n-c");
        assert_eq!(p2.candidate_server, srv("s1", "n-c"));
        assert_eq!(p2.candidate_identity_digest, node_identity_digest(&cand_c));
        assert_eq!(find_b(&r2, &loc).evidence.server, srv("s1", "n-a"));

        // Confirming n-c succeeds; stale confirm for n-b is rejected.
        let mut stale_b = rec_req(
            11,
            r2_nodes.clone(),
            r2.profiles.clone(),
            vec![],
            r2.bindings.clone(),
        );
        stale_b.confirmations = vec![confirm(
            loc.clone(),
            11,
            srv("s1", "n-b"),
            &cand_b,
            ConfirmationDecision::AcceptCandidate,
        )];
        err_code(
            reconcile_routing_policy(&stale_b),
            PolicyErrorCode::PolicyIdentityChanged,
        );

        let mut accept_c = rec_req(11, r2_nodes, r2.profiles, vec![], r2.bindings);
        accept_c.confirmations = vec![confirm(
            loc.clone(),
            11,
            srv("s1", "n-c"),
            &cand_c,
            ConfirmationDecision::AcceptCandidate,
        )];
        let accepted = reconcile_routing_policy(&accept_c).unwrap();
        assert_eq!(accepted.pending_identity_changes, 0);
        assert_eq!(
            accepted.profiles[0].policy.rules[3].target(),
            Some(&srv_t("s1", "n-c"))
        );

        // Unavailable pending candidate (missing, hidden, chained, ambiguous) preserves pending
        // and surfaces exact eligibility errors on AcceptCandidate instead of policy_identity_changed.
        for (nodes, expected_target_reason, expected_confirm_err) in [
            (
                vec![node(
                    "s1",
                    "n-ok",
                    &fallback_srv,
                    Some("OK"),
                    false,
                    NodeEligibility::Eligible,
                    None,
                )],
                UnavailableReason::Missing,
                PolicyErrorCode::PolicyReferenceMissing,
            ),
            (
                vec![
                    node(
                        "s1",
                        "n-b",
                        &cand_b,
                        Some("Office"),
                        true,
                        NodeEligibility::Eligible,
                        None,
                    ),
                    node(
                        "s1",
                        "n-ok",
                        &fallback_srv,
                        Some("OK"),
                        false,
                        NodeEligibility::Eligible,
                        None,
                    ),
                ],
                UnavailableReason::Missing,
                PolicyErrorCode::PolicyReferenceMissing,
            ),
            (
                vec![
                    node(
                        "s1",
                        "n-b",
                        &cand_b,
                        Some("Office"),
                        false,
                        NodeEligibility::Chained,
                        None,
                    ),
                    node(
                        "s1",
                        "n-ok",
                        &fallback_srv,
                        Some("OK"),
                        false,
                        NodeEligibility::Eligible,
                        None,
                    ),
                ],
                UnavailableReason::UnsupportedChain,
                PolicyErrorCode::PolicyTargetChained,
            ),
            (
                vec![
                    node(
                        "s1",
                        "n-b",
                        &cand_b,
                        Some("Office"),
                        false,
                        NodeEligibility::Ambiguous,
                        None,
                    ),
                    node(
                        "s1",
                        "n-ok",
                        &fallback_srv,
                        Some("OK"),
                        false,
                        NodeEligibility::Eligible,
                        None,
                    ),
                ],
                UnavailableReason::IdentityChanged,
                PolicyErrorCode::PolicyTargetAmbiguous,
            ),
        ] {
            let unavail = reconcile_routing_policy(&rec_req(
                12,
                nodes.clone(),
                r1.profiles.clone(),
                vec![],
                r1.bindings.clone(),
            ))
            .unwrap();
            assert_eq!(
                unavail.profiles[0].policy.rules[3].target(),
                Some(&PolicyTarget::Unavailable {
                    reason: expected_target_reason
                })
            );
            assert_eq!(unavail.pending_identity_changes, 1);
            assert_eq!(
                find_b(&unavail, &loc)
                    .pending
                    .as_ref()
                    .unwrap()
                    .candidate_server,
                srv("s1", "n-b")
            );

            let mut accept_req = rec_req(
                12,
                nodes.clone(),
                unavail.profiles.clone(),
                vec![],
                unavail.bindings.clone(),
            );
            accept_req.confirmations = vec![confirm(
                loc.clone(),
                12,
                srv("s1", "n-b"),
                &cand_b,
                ConfirmationDecision::AcceptCandidate,
            )];
            err_code(reconcile_routing_policy(&accept_req), expected_confirm_err);

            // ReplaceWith an eligible server still resolves the pending binding cleanly.
            let mut replace_req = rec_req(12, nodes, unavail.profiles, vec![], unavail.bindings);
            replace_req.confirmations = vec![confirm(
                loc.clone(),
                12,
                srv("s1", "n-b"),
                &cand_b,
                ConfirmationDecision::ReplaceWith {
                    server: srv("s1", "n-ok"),
                },
            )];
            let replaced = reconcile_routing_policy(&replace_req).unwrap();
            assert_eq!(replaced.pending_identity_changes, 0);
            assert_eq!(
                replaced.profiles[0].policy.rules[3].target(),
                Some(&srv_t("s1", "n-ok"))
            );
        }
    }

    #[test]
    fn reconcile_static_group_selection_change_triggers_identity_changed() {
        let grouped = |selected: &str| {
            json!({
                "elarniGroups": [{"name": "auto", "type": "select", "options": ["a", "b"], "selected": selected}],
                "outbounds": [
                    {"tag": "auto", "protocol": "blackhole"},
                    {"tag": "a", "protocol": "vless", "settings": {"vnext": [{"address": "a.example", "port": 443, "users": [{"id": "u-a", "encryption": "none"}]}]}},
                    {"tag": "b", "protocol": "vless", "settings": {"vnext": [{"address": "b.example", "port": 443, "users": [{"id": "u-b", "encryption": "none"}]}]}}
                ]
            })
        };
        let (sel_a, sel_b) = (grouped("a"), grouped("b"));
        let loc = cust_loc("p1", "r1");
        let rep = reconcile_routing_policy(&rec_req(
            5,
            vec![node(
                "s1",
                "n1",
                &sel_b,
                Some("Auto"),
                false,
                NodeEligibility::Eligible,
                Some(NodeMergeEvidence {
                    previous_node_id: Some("n1".into()),
                    match_quality: MergeMatchQuality::Exact,
                    ambiguous: false,
                    unchanged: false,
                }),
            )],
            vec![ReconcileProfileEntry {
                id: "p1".into(),
                policy: policy_with([custom("r1", &["domain:g.example"], &[], srv_t("s1", "n1"))]),
            }],
            vec![],
            vec![r_bind(loc.clone(), "s1", "n1", &sel_a, Some("Auto"))],
        ))
        .unwrap();
        assert_eq!(rep.pending_identity_changes, 1);
        assert_eq!(
            rep.profiles[0].policy.rules[3].target(),
            Some(&PolicyTarget::Unavailable {
                reason: UnavailableReason::IdentityChanged
            })
        );
        assert_eq!(
            find_b(&rep, &loc)
                .pending
                .as_ref()
                .unwrap()
                .candidate_identity_digest,
            node_identity_digest(&sel_b)
        );
    }

    #[test]
    fn reconcile_fallback_partial_recovery_and_confirmation_preserve_member_priority() {
        let (ca, cb, cc, cb_new) = (
            vless("a.example", "u-a", "aa", "a.example"),
            vless("b.example", "u-b", "bb", "b.example"),
            vless("c.example", "u-c", "cc", "c.example"),
            ws("b2.example", "u-b2"),
        );
        let group = fb(
            "g-fb",
            "Ordered",
            vec![
                mem("ma", "s1", "na"),
                mem("mb", "s1", "nb"),
                mem("mc", "s1", "nc"),
            ],
        );
        let bindings = vec![
            m_bind(mem_loc("g-fb", "ma"), "s1", "na", &ca, Some("A"), false, 0),
            m_bind(mem_loc("g-fb", "mb"), "s1", "nb", &cb, Some("B"), false, 1),
            m_bind(mem_loc("g-fb", "mc"), "s1", "nc", &cc, Some("C"), false, 2),
        ];
        fn ids(rep: &ReconcileReply) -> Vec<&str> {
            rep.policy_groups[0]
                .members
                .iter()
                .map(|m| m.id.as_str())
                .collect()
        }

        // 1. Lose A & B -> leaves [C].
        let r1 = reconcile_routing_policy(&rec_req(
            1,
            vec![node(
                "s1",
                "nc",
                &cc,
                Some("C"),
                false,
                NodeEligibility::Eligible,
                None,
            )],
            vec![],
            vec![group.clone()],
            bindings.clone(),
        ))
        .unwrap();
        assert_eq!(ids(&r1), ["mc"]);

        // 2. Restore B while A stays missing -> MUST be [B, C] (NOT [C, B]!).
        let r2 = reconcile_routing_policy(&rec_req(
            2,
            vec![
                node(
                    "s1",
                    "nb",
                    &cb,
                    Some("B"),
                    false,
                    NodeEligibility::Eligible,
                    None,
                ),
                node(
                    "s1",
                    "nc",
                    &cc,
                    Some("C"),
                    false,
                    NodeEligibility::Eligible,
                    None,
                ),
            ],
            vec![],
            r1.policy_groups,
            r1.bindings,
        ))
        .unwrap();
        assert_eq!(ids(&r2), ["mb", "mc"]);

        // 3. Restore A -> MUST be [A, B, C].
        let r3 = reconcile_routing_policy(&rec_req(
            3,
            vec![
                node(
                    "s1",
                    "na",
                    &ca,
                    Some("A"),
                    false,
                    NodeEligibility::Eligible,
                    None,
                ),
                node(
                    "s1",
                    "nb",
                    &cb,
                    Some("B"),
                    false,
                    NodeEligibility::Eligible,
                    None,
                ),
                node(
                    "s1",
                    "nc",
                    &cc,
                    Some("C"),
                    false,
                    NodeEligibility::Eligible,
                    None,
                ),
            ],
            vec![],
            r2.policy_groups,
            r2.bindings,
        ))
        .unwrap();
        assert_eq!(ids(&r3), ["ma", "mb", "mc"]);

        // 4. Restoration via explicit IdentityConfirmation also preserves [B, C] then [A, B, C].
        let c1_nodes = vec![
            node(
                "s1",
                "nb",
                &cb_new,
                Some("B"),
                false,
                NodeEligibility::Eligible,
                None,
            ),
            node(
                "s1",
                "nc",
                &cc,
                Some("C"),
                false,
                NodeEligibility::Eligible,
                None,
            ),
        ];
        let c1 = reconcile_routing_policy(&rec_req(
            10,
            c1_nodes.clone(),
            vec![],
            vec![group],
            bindings,
        ))
        .unwrap();
        assert_eq!(ids(&c1), ["mc"]);

        let mut conf_b = rec_req(10, c1_nodes, vec![], c1.policy_groups, c1.bindings);
        conf_b.confirmations = vec![confirm(
            mem_loc("g-fb", "mb"),
            10,
            srv("s1", "nb"),
            &cb_new,
            ConfirmationDecision::AcceptCandidate,
        )];
        let c2 = reconcile_routing_policy(&conf_b).unwrap();
        assert_eq!(ids(&c2), ["mb", "mc"]);

        let c3 = reconcile_routing_policy(&rec_req(
            11,
            vec![
                node(
                    "s1",
                    "na",
                    &ca,
                    Some("A"),
                    false,
                    NodeEligibility::Eligible,
                    None,
                ),
                node(
                    "s1",
                    "nb",
                    &cb_new,
                    Some("B"),
                    false,
                    NodeEligibility::Eligible,
                    None,
                ),
                node(
                    "s1",
                    "nc",
                    &cc,
                    Some("C"),
                    false,
                    NodeEligibility::Eligible,
                    None,
                ),
            ],
            vec![],
            c2.policy_groups,
            c2.bindings,
        ))
        .unwrap();
        assert_eq!(ids(&c3), ["ma", "mb", "mc"]);
    }

    #[test]
    fn reconcile_superseded_manual_selection_cannot_reclaim_select_group() {
        let (ca, cb) = (
            vless("a.example", "u-a", "aa", "a.example"),
            vless("b.example", "u-b", "bb", "b.example"),
        );
        let group = sel_grp(
            "g-sel",
            "Manual",
            vec![mem("ma", "s1", "na"), mem("mb", "s1", "nb")],
            "ma",
        );
        let bindings = vec![
            m_bind(mem_loc("g-sel", "ma"), "s1", "na", &ca, Some("A"), true, 0),
            m_bind(mem_loc("g-sel", "mb"), "s1", "nb", &cb, Some("B"), false, 1),
        ];

        // 1. A disappears -> group blocks with Missing, absent A retains wasSelected: true.
        let r1 = reconcile_routing_policy(&rec_req(
            1,
            vec![node(
                "s1",
                "nb",
                &cb,
                Some("B"),
                false,
                NodeEligibility::Eligible,
                None,
            )],
            vec![],
            vec![group],
            bindings,
        ))
        .unwrap();
        assert_eq!(
            (
                r1.policy_groups[0].selected_member_id.as_deref(),
                r1.policy_groups[0].blocked_reason
            ),
            (None, Some(UnavailableReason::Missing))
        );
        assert!(find_b(&r1, &mem_loc("g-sel", "ma")).was_selected);

        // 2. User explicitly selects B (without mutating absent A's stale wasSelected: true!).
        let mut selected_b_groups = r1.policy_groups.clone();
        selected_b_groups[0].selected_member_id = Some("mb".into());
        selected_b_groups[0].blocked_reason = None;

        // 3a. B disappears in the SAME refresh that A returns -> A MUST NOT reclaim selection!
        let r2_swap = reconcile_routing_policy(&rec_req(
            2,
            vec![node(
                "s1",
                "na",
                &ca,
                Some("A"),
                false,
                NodeEligibility::Eligible,
                None,
            )],
            vec![],
            selected_b_groups.clone(),
            r1.bindings.clone(),
        ))
        .unwrap();
        assert_eq!(r2_swap.policy_groups[0].members.len(), 1);
        assert_eq!(r2_swap.policy_groups[0].members[0].id, "ma");
        assert_eq!(r2_swap.policy_groups[0].selected_member_id, None);
        assert_eq!(
            r2_swap.policy_groups[0].blocked_reason,
            Some(UnavailableReason::Missing)
        );
        assert!(!find_b(&r2_swap, &mem_loc("g-sel", "ma")).was_selected);
        assert!(find_b(&r2_swap, &mem_loc("g-sel", "mb")).was_selected);

        // 3b. Even on an intermediate refresh where B stays healthy, A's stale wasSelected is retired.
        let r2_keep = reconcile_routing_policy(&rec_req(
            2,
            vec![node(
                "s1",
                "nb",
                &cb,
                Some("B"),
                false,
                NodeEligibility::Eligible,
                None,
            )],
            vec![],
            selected_b_groups,
            r1.bindings,
        ))
        .unwrap();
        assert_eq!(
            r2_keep.policy_groups[0].selected_member_id.as_deref(),
            Some("mb")
        );
        assert!(!find_b(&r2_keep, &mem_loc("g-sel", "ma")).was_selected);
    }

    #[test]
    fn pending_candidate_stays_source_scoped_after_restore_and_rejects_missing_remap_accept() {
        let orig_a = vless(
            "orig-a.example.invalid",
            "u-orig-a",
            "0101",
            "orig-a.example",
        );
        let cand_b = vless(
            "cand-b.example.invalid",
            "u-cand-b",
            "0202",
            "cand-b.example",
        );
        let unrelated_a = vless(
            "unrelated.example.invalid",
            "u-unrelated",
            "0303",
            "unrelated.example",
        );
        let replacement_c = vless(
            "replace-c.example.invalid",
            "u-replace-c",
            "0404",
            "replace-c.example",
        );

        let loc = cust_loc("p1", "r1");
        let profiles = vec![ReconcileProfileEntry {
            id: "p1".into(),
            policy: policy_with([custom("r1", &["domain:o.example"], &[], srv_t("s1", "a"))]),
        }];
        let init_bindings = vec![r_bind(loc.clone(), "s1", "a", &orig_a, Some("Orig A"))];

        // 1. Restore remaps s1/a -> s2/b with changed identity -> pending candidate is in s2.
        let mut r1_req = rec_req(
            1,
            vec![node(
                "s2",
                "b",
                &cand_b,
                Some("Cand B"),
                false,
                NodeEligibility::Eligible,
                None,
            )],
            profiles,
            vec![],
            init_bindings,
        );
        r1_req.restore_remaps = vec![ServerIdRemap {
            from: srv("s1", "a"),
            to: srv("s2", "b"),
        }];
        let r1 = reconcile_routing_policy(&r1_req).unwrap();
        assert_eq!(r1.pending_identity_changes, 1);
        assert_eq!(
            find_b(&r1, &loc).pending.as_ref().unwrap().candidate_server,
            srv("s2", "b")
        );

        // 2. Next refresh has s2/c carrying s2/b's exact identity PLUS an unrelated node reusing
        // s1/a -> MUST stay in s2 on s2/c and NEVER cross back to s1/a.
        let r2 = reconcile_routing_policy(&rec_req(
            2,
            vec![
                node(
                    "s2",
                    "c",
                    &cand_b,
                    Some("Cand C"),
                    false,
                    NodeEligibility::Eligible,
                    None,
                ),
                node(
                    "s1",
                    "a",
                    &unrelated_a,
                    Some("Unrelated A"),
                    false,
                    NodeEligibility::Eligible,
                    None,
                ),
            ],
            r1.profiles.clone(),
            vec![],
            r1.bindings.clone(),
        ))
        .unwrap();
        let b2 = find_b(&r2, &loc);
        assert_eq!(b2.evidence.server, srv("s1", "a"));
        let p2 = b2.pending.as_ref().unwrap();
        assert_eq!(p2.candidate_server, srv("s2", "c"));
        assert_eq!(p2.candidate_identity_digest, node_identity_digest(&cand_b));

        // 3. Even if s2/c disappears while s1/a reappears with the original identity, pending MUST
        // stay in s2 (MarkedMissing) and NEVER cross back into s1.
        let r3 = reconcile_routing_policy(&rec_req(
            3,
            vec![node(
                "s1",
                "a",
                &orig_a,
                Some("Orig A Back"),
                false,
                NodeEligibility::Eligible,
                None,
            )],
            r2.profiles.clone(),
            vec![],
            r2.bindings.clone(),
        ))
        .unwrap();
        let b3 = find_b(&r3, &loc);
        assert_eq!(
            b3.pending.as_ref().unwrap().candidate_server,
            srv("s2", "c")
        );
        assert_eq!(
            r3.profiles[0].policy.rules[3],
            custom(
                "r1",
                &["domain:o.example"],
                &[],
                PolicyTarget::Unavailable {
                    reason: UnavailableReason::Missing
                }
            )
        );

        // 4a. Explicit restoreRemap maps pending candidate s2/c -> missing s3/missing while old
        // pre-remap s2/c still sits in catalogNodes -> AcceptCandidate MUST fail closed with
        // policy_reference_missing instead of binding pre-remap s2/c.
        let mut r4a_req = rec_req(
            4,
            vec![
                node(
                    "s2",
                    "c",
                    &cand_b,
                    Some("Stale Pre-Remap C"),
                    false,
                    NodeEligibility::Eligible,
                    None,
                ),
                node(
                    "s3",
                    "other",
                    &replacement_c,
                    Some("Replacement"),
                    false,
                    NodeEligibility::Eligible,
                    None,
                ),
            ],
            r2.profiles.clone(),
            vec![],
            r2.bindings.clone(),
        );
        r4a_req.restore_remaps = vec![ServerIdRemap {
            from: srv("s2", "c"),
            to: srv("s3", "missing"),
        }];
        r4a_req.confirmations = vec![confirm(
            loc.clone(),
            4,
            srv("s2", "c"),
            &cand_b,
            ConfirmationDecision::AcceptCandidate,
        )];
        let err4a = reconcile_routing_policy(&r4a_req).unwrap_err();
        assert_eq!(err4a.code(), PolicyErrorCode::PolicyReferenceMissing);

        // 4b. Subscription-scoped remap (s2/other -> s3/other, omitting s2/c) while pre-remap s2/c
        // is still in catalogNodes -> AcceptCandidate MUST also fail with policy_reference_missing.
        let mut r4b_req = r4a_req.clone();
        r4b_req.restore_remaps = vec![ServerIdRemap {
            from: srv("s2", "other"),
            to: srv("s3", "other"),
        }];
        let err4b = reconcile_routing_policy(&r4b_req).unwrap_err();
        assert_eq!(err4b.code(), PolicyErrorCode::PolicyReferenceMissing);

        // 4c. ReplaceWith an eligible replacement server still succeeds when candidate remap is missing.
        let mut r4c_req = r4a_req;
        r4c_req.confirmations = vec![confirm(
            loc.clone(),
            4,
            srv("s2", "c"),
            &cand_b,
            ConfirmationDecision::ReplaceWith {
                server: srv("s3", "other"),
            },
        )];
        let r4c = reconcile_routing_policy(&r4c_req).unwrap();
        assert_eq!(r4c.pending_identity_changes, 0);
        assert_eq!(
            r4c.profiles[0].policy.rules[3],
            custom("r1", &["domain:o.example"], &[], srv_t("s3", "other"))
        );

        // 4d. Same-subscription restore remap s2/c -> s2/d where s2/d exists -> AcceptCandidate on
        // s2/d succeeds cleanly.
        let mut r4d_req = rec_req(
            4,
            vec![node(
                "s2",
                "d",
                &cand_b,
                Some("Remapped D"),
                false,
                NodeEligibility::Eligible,
                None,
            )],
            r2.profiles,
            vec![],
            r2.bindings,
        );
        r4d_req.restore_remaps = vec![ServerIdRemap {
            from: srv("s2", "c"),
            to: srv("s2", "d"),
        }];
        r4d_req.confirmations = vec![confirm(
            loc.clone(),
            4,
            srv("s2", "d"),
            &cand_b,
            ConfirmationDecision::AcceptCandidate,
        )];
        let r4d = reconcile_routing_policy(&r4d_req).unwrap();
        assert_eq!(r4d.pending_identity_changes, 0);
        assert_eq!(
            r4d.profiles[0].policy.rules[3],
            custom("r1", &["domain:o.example"], &[], srv_t("s2", "d"))
        );
    }

    #[test]
    fn reconcile_rejects_overflowing_member_index_in_rust_and_ffi() {
        let ca = vless("ovf-a.example.invalid", "u-ovf-a", "a1a1", "ovf-a.example");
        let cb = vless("ovf-b.example.invalid", "u-ovf-b", "b2b2", "ovf-b.example");
        let group = fb("g-fb", "Fallback", vec![mem("mb", "s1", "nb")]);
        let nodes = vec![node(
            "s1",
            "nb",
            &cb,
            Some("B"),
            false,
            NodeEligibility::Eligible,
            None,
        )];

        // Absent member with memberIndex = usize::MAX alongside active member lacking an index
        // must fail cleanly with InvalidField("memberIndex"), never panic or wrap.
        let mut max_binding = m_bind(mem_loc("g-fb", "ma"), "s1", "na", &ca, Some("A"), false, 0);
        max_binding.member_index = Some(usize::MAX);
        let err = reconcile_routing_policy(&rec_req(
            1,
            nodes.clone(),
            vec![],
            vec![group.clone()],
            vec![max_binding.clone()],
        ))
        .unwrap_err();
        assert_eq!(err, PolicyError::InvalidField("memberIndex"));

        // Exact cap boundary: 16_384 (MAX_TRACKED_BINDINGS) is rejected; 16_383 succeeds and normalizes.
        let mut at_cap = max_binding.clone();
        at_cap.member_index = Some(16_384);
        assert_eq!(
            reconcile_routing_policy(&rec_req(
                1,
                nodes.clone(),
                vec![],
                vec![group.clone()],
                vec![at_cap],
            ))
            .unwrap_err(),
            PolicyError::InvalidField("memberIndex")
        );

        let mut below_cap = max_binding;
        below_cap.member_index = Some(16_383);
        let ok = reconcile_routing_policy(&rec_req(1, nodes, vec![], vec![group], vec![below_cap]))
            .unwrap();
        assert_eq!(find_b(&ok, &mem_loc("g-fb", "ma")).member_index, Some(0));
        assert_eq!(find_b(&ok, &mem_loc("g-fb", "mb")).member_index, Some(1));

        // Raw JSON / FFI check with u64::MAX (18446744073709551615) rejects cleanly with policy_invalid.
        let raw_u64_max = format!(
            r#"{{"schemaVersion":1,"operation":"reconcileRoutingPolicy","payload":{{"policyVersion":1,"revision":1,"catalogNodes":[{{"server":{{"subscriptionId":"s1","nodeId":"nb"}},"identityDigest":"{}","stableIdentityDigest":"{}","eligibility":"eligible"}}],"profiles":[],"policyGroups":[{{"id":"g-fb","name":"Fallback","strategy":"fallback","members":[{{"id":"mb","server":{{"subscriptionId":"s1","nodeId":"nb"}}}}]}}],"bindings":[{{"locator":{{"kind":"groupMember","groupId":"g-fb","memberId":"ma"}},"evidence":{{"server":{{"subscriptionId":"s1","nodeId":"na"}},"identityDigest":"{}","stableIdentityDigest":"{}"}},"memberIndex":18446744073709551615}}]}}}}"#,
            node_identity_digest(&cb),
            stable_node_identity_digest(&cb),
            node_identity_digest(&ca),
            stable_node_identity_digest(&ca),
        );
        let (status, reply) = ffi_raw(&raw_u64_max);
        assert_eq!(status, ELARNI_STATUS_INVALID_ARGUMENT, "{reply}");
        assert_eq!(reply["code"], "policy_invalid", "{reply}");
    }
}

// ---------------------------------------------------------------------------
// PR 05: Allowlisted portable Happ export, structural proof, and FFI contract
// ---------------------------------------------------------------------------

mod portable_export_tests {
    use base64::{Engine as _, engine::general_purpose};

    use super::*;
    use crate::ffi::{
        ELARNI_STATUS_INVALID_ARGUMENT, ELARNI_STATUS_OK, ELARNI_STATUS_UNSUPPORTED_VERSION,
        ElarniBuffer, ElarniStatus, elarni_buffer_free, elarni_handle_free, elarni_handle_new,
        elarni_request,
    };
    use crate::routing::{
        DnsLookupRow, DnsLookups, DnsType, DomainStrategy, MAX_DNS_HOSTS, MAX_ROUTING_INPUT_BYTES,
        MAX_ROUTING_TARGETS, without_system_dns,
    };
    use crate::routing_export::*;

    fn ffi_raw(raw_json: &str) -> (ElarniStatus, Value) {
        let handle = elarni_handle_new();
        let mut out = ElarniBuffer::default();
        unsafe {
            let status = elarni_request(handle, raw_json.as_ptr(), raw_json.len(), &mut out);
            let bytes = std::slice::from_raw_parts(out.data, out.len).to_vec();
            elarni_buffer_free(out);
            elarni_handle_free(handle);
            (status, serde_json::from_slice(&bytes).unwrap())
        }
    }

    fn ffi_export(payload: Value) -> (ElarniStatus, Value) {
        ffi_raw(
            &json!({"schemaVersion": 1, "operation": "exportRoutingProfile", "payload": payload})
                .to_string(),
        )
    }

    fn base_profile() -> HappRoutingProfile {
        match decode_routing(
            &json!({
                "Name": "Everyday",
                "GlobalProxy": "true",
                "RouteOrder": "block-proxy-direct",
                "BlockSites": ["geosite:category-ads-all"],
                "DirectIp": ["geoip:private"],
                "DomainStrategy": "IPIfNonMatch",
                "UseChunkFiles": "true"
            })
            .to_string(),
        )
        .unwrap()
        {
            RoutingImport::Add { profile, .. } => profile,
            RoutingImport::Off => unreachable!(),
        }
    }

    fn custom_rule(id: &str, domains: &[&str], ips: &[&str], target: PolicyTarget) -> PolicyRule {
        PolicyRule::Custom {
            id: id.into(),
            domains: domains.iter().map(|s| (*s).into()).collect(),
            ips: ips.iter().map(|s| (*s).into()).collect(),
            target,
        }
    }

    fn req(
        profile: HappRoutingProfile,
        policy: Option<RoutingPolicy>,
        mode: ExportMode,
    ) -> ExportRoutingRequest {
        ExportRoutingRequest {
            policy_version: 1,
            profile: profile.into(),
            policy,
            managed_lists: BTreeMap::new(),
            mode,
            format: ExportFormat::Json,
            accept_loss: false,
            allow_managed_snapshot: false,
            hide_url: false,
            restricted_urls: vec![],
        }
    }

    fn assert_refused(request: &ExportRoutingRequest, expected_reason: ExportRefusalReason) {
        let mut preview_req = request.clone();
        preview_req.mode = ExportMode::Preview;
        let preview = export_routing_profile(&preview_req).unwrap();
        assert_eq!(preview.status, ExportStatus::NotRepresentable);
        assert!(!preview.representable);
        assert_eq!(
            preview.refusal_code,
            Some(PolicyErrorCode::RoutingExportNotRepresentable)
        );
        assert_eq!(preview.refusal_reason, Some(expected_reason));
        assert!(preview.exported.is_none());

        let mut export_req = request.clone();
        export_req.mode = ExportMode::Export;
        let err = export_routing_profile(&export_req).unwrap_err();
        assert_eq!(err.code(), PolicyErrorCode::RoutingExportNotRepresentable);
        assert_eq!(err.refusal_reason(), Some(expected_reason));
    }

    #[test]
    fn projects_server_group_and_unavailable_targets_to_block_in_json_and_base64() {
        let profile = base_profile();
        let original_profile = profile.clone();
        let policy = RoutingPolicy {
            version: 1,
            rules: vec![
                PolicyRule::Builtin {
                    action: RouteAction::Block,
                },
                custom_rule(
                    "r-srv",
                    &["domain:office.пример.рф"],
                    &["192.168.1.42/24"],
                    PolicyTarget::Server {
                        server: srv("sub-alpha", "node-1"),
                    },
                ),
                custom_rule(
                    "r-grp",
                    &["geosite:youtube"],
                    &["!geoip:ru"],
                    PolicyTarget::Group {
                        group_id: "grp-media".into(),
                    },
                ),
                custom_rule(
                    "r-unavail",
                    &["full:legacy.example.invalid"],
                    &[],
                    PolicyTarget::Unavailable {
                        reason: UnavailableReason::Missing,
                    },
                ),
                PolicyRule::Builtin {
                    action: RouteAction::Proxy,
                },
                PolicyRule::Builtin {
                    action: RouteAction::Direct,
                },
            ],
        };
        let original_policy = policy.clone();

        // Preview never returns exported bytes and reports exact downgrade counts.
        let prev = export_routing_profile(&req(
            profile.clone(),
            Some(policy.clone()),
            ExportMode::Preview,
        ))
        .unwrap();
        assert_eq!(prev.status, ExportStatus::Preview);
        assert!(prev.representable);
        assert!(prev.exported.is_none());
        assert_eq!(
            prev.projected_route_order,
            Some(RouteOrder::BlockProxyDirect)
        );
        assert_eq!(
            (
                prev.loss.has_loss,
                prev.loss.downgraded_server_rules,
                prev.loss.downgraded_group_rules,
                prev.loss.downgraded_unavailable_rules,
                prev.loss.requires_loss_consent,
                prev.loss.requires_managed_snapshot_consent,
            ),
            (true, 1, 1, 1, true, false)
        );

        // Export without acceptLoss returns ConsentRequired with preview and zero exported bytes.
        let unconsented = export_routing_profile(&req(
            profile.clone(),
            Some(policy.clone()),
            ExportMode::Export,
        ))
        .unwrap();
        assert_eq!(unconsented.status, ExportStatus::ConsentRequired);
        assert!(unconsented.representable);
        assert_eq!(
            unconsented.refusal_code,
            Some(PolicyErrorCode::RoutingExportNotRepresentable)
        );
        assert_eq!(
            unconsented.refusal_reason,
            Some(ExportRefusalReason::LossConsentRequired)
        );
        assert!(unconsented.exported.is_none());

        // Export with acceptLoss=true succeeds in both Json and Base64 formats and decodes via
        // legacy decode_routing with all three protected targets strictly mapped to Block.
        for format in [ExportFormat::Json, ExportFormat::Base64] {
            let mut r = req(profile.clone(), Some(policy.clone()), ExportMode::Export);
            r.format = format;
            r.accept_loss = true;
            let res = export_routing_profile(&r).unwrap();
            assert_eq!(res.status, ExportStatus::Exported);
            let payload = res.exported.as_ref().unwrap();
            assert_eq!(payload.format, format);
            assert_eq!(payload.byte_len, payload.content.len());
            if format == ExportFormat::Base64 {
                assert!(payload.content.starts_with("elarni://routing/add/"));
            }

            let RoutingImport::Add {
                activate,
                profile: decoded_profile,
                route_model,
            } = decode_routing(&payload.content).unwrap()
            else {
                panic!("expected Add");
            };
            assert!(!activate);
            assert_eq!(decoded_profile.route_order, RouteOrder::BlockProxyDirect);
            assert_eq!(route_model.rules.len(), 2);
            assert_eq!(route_model.rules[0].action, RouteAction::Block);
            assert_eq!(
                route_model.rules[0].domains,
                vec![
                    "geosite:category-ads-all",
                    "domain:office.xn--e1afmkfd.xn--p1ai",
                    "geosite:youtube",
                    "full:legacy.example.invalid",
                ]
            );
            assert_eq!(
                route_model.rules[0].ips,
                vec!["192.168.1.0/24", "geoip:!ru"]
            );
            assert_eq!(route_model.rules[1].action, RouteAction::Direct);
            assert_eq!(route_model.rules[1].ips, vec!["geoip:private"]);
        }

        // Source profile and policy remain untouched.
        assert_eq!(profile, original_profile);
        assert_eq!(policy, original_policy);
    }

    #[test]
    fn sentinel_leak_audit_across_json_base64_loss_summary_and_debug() {
        let sentinels = [
            "SENTINEL_SUB_991",
            "SENTINEL_NODE_992",
            "SENTINEL_GROUP_993",
            "SENTINEL_RULE_994",
            "SENTINEL_LABEL_995",
            "SENTINEL_SECRET_996",
            "SENTINEL_RESTRICTED_997",
            "SENTINEL_STALE_DOH_998",
            "SENTINEL_CRED_USER_999",
            "SENTINEL_CRED_PASS_000",
        ];

        // Inject unknown keys, stale DoU domain, local IDs, and restricted URLs via FFI JSON.
        let payload = json!({
            "policyVersion": 1,
            "profile": {
                "Name": "CleanProfile",
                "GlobalProxy": "true",
                "RouteOrder": "block-proxy-direct",
                "RemoteDNSType": "DoU",
                "RemoteDNSDomain": "https://dns.example/SENTINEL_STALE_DOH_998",
                "RemoteDNSIP": "1.1.1.1",
                "DomesticDNSType": "DoU",
                "DomesticDNSIP": "8.8.8.8",
                "BlockSites": ["geosite:category-ads-all"],
                "policyGroups": [{"id": "SENTINEL_GROUP_993", "name": "SENTINEL_LABEL_995"}],
                "serverLabel": "SENTINEL_LABEL_995",
                "providerSecret": "SENTINEL_SECRET_996"
            },
            "policy": {
                "version": 1,
                "rules": [
                    {"kind": "builtin", "action": "block"},
                    {"kind": "custom", "id": "SENTINEL_RULE_994", "domains": ["domain:work.example"], "ips": [],
                     "target": {"kind": "server", "server": {"subscriptionId": "SENTINEL_SUB_991", "nodeId": "SENTINEL_NODE_992"}}},
                    {"kind": "custom", "id": "r-grp", "domains": ["domain:media.example"], "ips": [],
                     "target": {"kind": "group", "groupId": "SENTINEL_GROUP_993"}},
                    {"kind": "builtin", "action": "proxy"},
                    {"kind": "builtin", "action": "direct"}
                ]
            },
            "mode": "export",
            "format": "base64",
            "acceptLoss": true,
            "restrictedUrls": ["https://hidden.example/SENTINEL_RESTRICTED_997"]
        });

        let parsed_req: ExportRoutingRequest = serde_json::from_value(payload.clone()).unwrap();
        let req_debug = format!("{parsed_req:?}");
        let res = export_routing_profile(&parsed_req).unwrap();
        assert_eq!(res.status, ExportStatus::Exported);
        assert_eq!(res.loss.stripped_unknown_fields, 3);

        let b64_content = &res.exported.as_ref().unwrap().content;
        let b64_decoded = String::from_utf8(
            general_purpose::STANDARD
                .decode(b64_content.strip_prefix("elarni://routing/add/").unwrap())
                .unwrap(),
        )
        .unwrap();
        let res_json = serde_json::to_string(&res).unwrap();
        let res_debug = format!("{res:?}");
        let payload_debug = format!("{:?}", res.exported.as_ref().unwrap());
        let loss_debug = format!("{:?}", res.loss);

        let (ffi_status, ffi_reply) = ffi_export(payload);
        assert_eq!(ffi_status, ELARNI_STATUS_OK);
        let ffi_str = ffi_reply.to_string();

        for s in sentinels {
            for (where_name, haystack) in [
                ("b64_content", b64_content.as_str()),
                ("b64_decoded", b64_decoded.as_str()),
                ("res_json", res_json.as_str()),
                ("req_debug", req_debug.as_str()),
                ("res_debug", res_debug.as_str()),
                ("payload_debug", payload_debug.as_str()),
                ("loss_debug", loss_debug.as_str()),
                ("ffi_reply", ffi_str.as_str()),
            ] {
                assert!(
                    !haystack.contains(s),
                    "sentinel {s} leaked into {where_name}: {haystack}"
                );
            }
        }

        // Credentialed URL refusal must also leak zero sentinels in Error/FFI/Debug.
        let cred_payload = json!({
            "policyVersion": 1,
            "profile": {
                "Name": "CleanProfile",
                "Geoipurl": "https://SENTINEL_CRED_USER_999:SENTINEL_CRED_PASS_000@geo.example/geoip.dat",
                "GlobalProxy": "true"
            },
            "mode": "export"
        });
        let (st, err_reply) = ffi_export(cred_payload);
        assert_eq!(st, ELARNI_STATUS_INVALID_ARGUMENT);
        assert_eq!(err_reply["code"], "routing_export_not_representable");
        assert_eq!(err_reply["reason"], "sensitiveUrl");
        let err_str = err_reply.to_string();
        assert!(!err_str.contains("SENTINEL_CRED_USER_999"));
        assert!(!err_str.contains("SENTINEL_CRED_PASS_000"));
    }

    #[test]
    fn refuses_unsafe_interleavings_and_allows_empty_builtin_reordering() {
        // Direct -> Server (Block) -> Direct
        let mut p1 = base_profile();
        p1.block_sites.clear();
        p1.direct_sites = vec!["domain:d1.example".into()];
        let pol1 = RoutingPolicy {
            version: 1,
            rules: vec![
                PolicyRule::Builtin {
                    action: RouteAction::Direct,
                },
                custom_rule(
                    "r1",
                    &["domain:s1.example"],
                    &[],
                    PolicyTarget::Server {
                        server: srv("s1", "n1"),
                    },
                ),
                custom_rule("r2", &["domain:d2.example"], &[], PolicyTarget::Direct),
                PolicyRule::Builtin {
                    action: RouteAction::Block,
                },
                PolicyRule::Builtin {
                    action: RouteAction::Proxy,
                },
            ],
        };
        let mut r1 = req(p1, Some(pol1), ExportMode::Export);
        r1.accept_loss = true;
        assert_refused(&r1, ExportRefusalReason::UnsafeRuleOrdering);

        // Proxy -> Group (Block) -> Proxy
        let mut p2 = base_profile();
        p2.block_sites.clear();
        p2.proxy_sites = vec!["domain:p1.example".into()];
        let pol2 = RoutingPolicy {
            version: 1,
            rules: vec![
                PolicyRule::Builtin {
                    action: RouteAction::Proxy,
                },
                custom_rule(
                    "r1",
                    &["domain:g1.example"],
                    &[],
                    PolicyTarget::Group {
                        group_id: "g1".into(),
                    },
                ),
                custom_rule("r2", &["domain:p2.example"], &[], PolicyTarget::Proxy),
                PolicyRule::Builtin {
                    action: RouteAction::Block,
                },
                PolicyRule::Builtin {
                    action: RouteAction::Direct,
                },
            ],
        };
        let mut r2 = req(p2, Some(pol2), ExportMode::Export);
        r2.accept_loss = true;
        assert_refused(&r2, ExportRefusalReason::UnsafeRuleOrdering);

        // Block -> Direct -> Unavailable (Block)
        let p3 = base_profile(); // has non-empty BlockSites and non-empty DirectIp
        let pol3 = RoutingPolicy {
            version: 1,
            rules: vec![
                PolicyRule::Builtin {
                    action: RouteAction::Block,
                },
                PolicyRule::Builtin {
                    action: RouteAction::Direct,
                },
                custom_rule(
                    "r1",
                    &["domain:u.example"],
                    &[],
                    PolicyTarget::Unavailable {
                        reason: UnavailableReason::Excluded,
                    },
                ),
                PolicyRule::Builtin {
                    action: RouteAction::Proxy,
                },
            ],
        };
        let mut r3 = req(p3, Some(pol3), ExportMode::Export);
        r3.accept_loss = true;
        assert_refused(&r3, ExportRefusalReason::UnsafeRuleOrdering);

        // Empty Builtin(Block) before Direct -> Server(Block) -> Proxy collapses cleanly to DirectBlockProxy.
        let mut p4 = base_profile();
        p4.block_sites.clear();
        p4.proxy_sites = vec!["domain:p.example".into()];
        let pol4 = RoutingPolicy {
            version: 1,
            rules: vec![
                PolicyRule::Builtin {
                    action: RouteAction::Block,
                },
                PolicyRule::Builtin {
                    action: RouteAction::Direct,
                },
                custom_rule(
                    "r1",
                    &["domain:s.example"],
                    &[],
                    PolicyTarget::Server {
                        server: srv("s1", "n1"),
                    },
                ),
                PolicyRule::Builtin {
                    action: RouteAction::Proxy,
                },
            ],
        };
        let mut r4 = req(p4, Some(pol4), ExportMode::Export);
        r4.accept_loss = true;
        let ok4 = export_routing_profile(&r4).unwrap();
        assert_eq!(ok4.status, ExportStatus::Exported);
        assert_eq!(
            ok4.projected_route_order,
            Some(RouteOrder::DirectBlockProxy)
        );
    }

    #[test]
    fn managed_list_snapshots_trailing_retention_and_dns_managed_preservation() {
        let mut profile = base_profile();
        profile.proxy_sites = vec!["domain:work.example".into()];
        profile.managed_sources = vec![
            ManagedSource {
                id: "m-dns".into(),
                url: "https://lists.example/dns.txt".into(),
                destination: ManagedDestination::Dns,
                match_mode: ManagedMatchMode::Subdomains,
            },
            ManagedSource {
                id: "m-mid".into(),
                url: "https://lists.example/mid.txt".into(),
                destination: ManagedDestination::Block,
                match_mode: ManagedMatchMode::Subdomains,
            },
            ManagedSource {
                id: "m-tail".into(),
                url: "https://lists.example/tail.txt".into(),
                destination: ManagedDestination::Direct,
                match_mode: ManagedMatchMode::Exact,
            },
        ];
        profile.dns_lookups = Some(DnsLookups {
            version: 1,
            resolvers: vec![
                DnsLookupRow {
                    kind: DnsType::DoH,
                    url: "https://remote.example/dns-query".into(),
                    ip: "1.1.1.1".into(),
                    domains: None,
                    lists: vec![],
                },
                DnsLookupRow {
                    kind: DnsType::DoU,
                    url: String::new(),
                    ip: "77.88.8.8".into(),
                    domains: Some(vec!["geosite:ru".into()]),
                    lists: vec!["m-dns".into()],
                },
            ],
            system_domains: None,
        });

        let policy = RoutingPolicy {
            version: 1,
            rules: vec![
                PolicyRule::Builtin {
                    action: RouteAction::Block,
                },
                PolicyRule::Managed {
                    source_id: "m-mid".into(),
                    target: PolicyTarget::Server {
                        server: srv("s1", "n1"),
                    },
                },
                PolicyRule::Builtin {
                    action: RouteAction::Proxy,
                },
                PolicyRule::Builtin {
                    action: RouteAction::Direct,
                },
                PolicyRule::Managed {
                    source_id: "m-tail".into(),
                    target: PolicyTarget::Direct,
                },
            ],
        };

        // Missing m-mid fails closed even with consent.
        let mut r = req(profile.clone(), Some(policy.clone()), ExportMode::Export);
        r.accept_loss = true;
        r.allow_managed_snapshot = true;
        r.managed_lists
            .insert("m-mid".into(), ExportManagedListState::Missing);
        assert_refused(&r, ExportRefusalReason::ManagedSnapshotMissing);

        // Ready m-mid + m-dns + m-tail, but allowManagedSnapshot=false -> ConsentRequired.
        r.managed_lists.insert(
            "m-mid".into(),
            ExportManagedListState::Ready {
                domains: vec!["domain:mid.example".into()],
            },
        );
        r.managed_lists.insert(
            "m-dns".into(),
            ExportManagedListState::Ready {
                domains: vec!["domain:corp.example".into()],
            },
        );
        r.managed_lists.insert(
            "m-tail".into(),
            ExportManagedListState::Ready {
                domains: vec!["full:tail.example".into()],
            },
        );
        r.allow_managed_snapshot = false;
        let consent_res = export_routing_profile(&r).unwrap();
        assert_eq!(consent_res.status, ExportStatus::ConsentRequired);
        assert_eq!(
            consent_res.refusal_code,
            Some(PolicyErrorCode::RoutingExportNotRepresentable)
        );
        assert_eq!(
            consent_res.refusal_reason,
            Some(ExportRefusalReason::ManagedSnapshotConsentRequired)
        );
        assert!(consent_res.exported.is_none());
        assert_eq!(consent_res.loss.snapshotted_managed_sources, 1);
        assert_eq!(consent_res.loss.downgraded_managed_rules, 1);
        assert!(consent_res.loss.requires_managed_snapshot_consent);

        // With allowManagedSnapshot=true & acceptLoss=true: m-mid snapshotted into BlockSites,
        // m-dns preserved as Dns, portable trailing m-tail retained as Direct ManagedSource.
        r.allow_managed_snapshot = true;
        let exported = export_routing_profile(&r).unwrap();
        assert_eq!(exported.status, ExportStatus::Exported);
        assert_eq!(exported.loss.retained_managed_sources, 1);
        assert_eq!(exported.loss.preserved_dns_managed_sources, 1);
        let content = &exported.exported.as_ref().unwrap().content;
        let RoutingImport::Add {
            profile: decoded_profile,
            ..
        } = without_system_dns(decode_routing(content).unwrap()).unwrap()
        else {
            panic!("expected Add");
        };
        assert_eq!(
            decoded_profile.block_sites,
            vec!["geosite:category-ads-all", "domain:mid.example"]
        );
        assert_eq!(decoded_profile.managed_sources.len(), 2);
        assert_eq!(decoded_profile.managed_sources[0].id, "m-dns");
        assert_eq!(
            decoded_profile.managed_sources[0].destination,
            ManagedDestination::Dns
        );
        assert_eq!(decoded_profile.managed_sources[1].id, "m-tail");
        assert_eq!(
            decoded_profile.managed_sources[1].destination,
            ManagedDestination::Direct
        );

        // Fresh recipient (empty cache) still blocks snapshotted m-mid domains immediately.
        let fresh = merge_managed_routing(&decoded_profile, &BTreeMap::new()).unwrap();
        assert_eq!(fresh.rules[0].action, RouteAction::Block);
        assert!(
            fresh.rules[0]
                .domains
                .contains(&"domain:mid.example".to_owned())
        );

        let mut lists = BTreeMap::new();
        lists.insert("m-dns".into(), vec!["domain:corp.example".into()]);
        lists.insert("m-tail".into(), vec!["full:tail.example".into()]);
        let merged = merge_managed_routing(&decoded_profile, &lists).unwrap();
        assert_eq!(merged.rules.last().unwrap().action, RouteAction::Direct);
        assert_eq!(
            merged.rules.last().unwrap().domains,
            vec!["full:tail.example"]
        );
        assert!(
            merged.dns_policy.as_ref().unwrap().lookups[1]
                .domains
                .as_ref()
                .unwrap()
                .contains(&"domain:corp.example".to_owned())
        );
    }

    #[test]
    fn portable_only_profile_exports_losslessly_without_accept_loss() {
        let mut profile = base_profile();
        profile.domain_strategy = DomainStrategy::AsIs;
        profile.global_proxy = false;
        profile.fake_dns = true;
        profile.use_chunk_files = false;
        profile.geoip_url = "https://geo.example/geoip.dat".into();
        profile.geosite_url = "https://geo.example/geosite.dat".into();
        profile.managed_sources.push(ManagedSource {
            id: "dns-legacy".into(),
            url: "https://lists.example/dns-legacy.txt".into(),
            destination: ManagedDestination::Dns,
            match_mode: ManagedMatchMode::Subdomains,
        });
        let mut r = req(profile, None, ExportMode::Export);
        r.managed_lists.insert(
            "dns-legacy".into(),
            ExportManagedListState::Ready {
                domains: vec!["domain:dom.example".into()],
            },
        );
        let res = export_routing_profile(&r).unwrap();
        assert_eq!(res.status, ExportStatus::Exported);
        assert!(!res.loss.has_loss);
        assert!(!res.loss.requires_loss_consent);
        assert!(!res.loss.requires_managed_snapshot_consent);
        assert_eq!(res.loss.preserved_dns_managed_sources, 1);
        let RoutingImport::Add {
            profile: decoded, ..
        } = decode_routing(&res.exported.unwrap().content).unwrap()
        else {
            panic!("expected Add");
        };
        assert!(!decoded.global_proxy);
        assert!(decoded.fake_dns);
        assert!(!decoded.use_chunk_files);
        assert_eq!(decoded.domain_strategy, DomainStrategy::AsIs);
        assert_eq!(decoded.geoip_url, "https://geo.example/geoip.dat");
        assert_eq!(decoded.geosite_url, "https://geo.example/geosite.dat");
        assert_eq!(decoded.managed_sources.len(), 1);
        assert_eq!(decoded.managed_sources[0].id, "dns-legacy");
    }

    #[test]
    fn url_name_selector_dns_overlap_and_size_refusals() {
        // hideUrl refuses immediately.
        let mut r_hide = req(base_profile(), None, ExportMode::Export);
        r_hide.hide_url = true;
        assert_refused(&r_hide, ExportRefusalReason::SensitiveUrl);

        // Credentialed, invalid, disallowed-scheme, and restricted URLs across all URL fields.
        for mutate in [
            |p: &mut HappRoutingProfile| p.geoip_url = "https://u:p@geo.example/geoip.dat".into(),
            |p: &mut HappRoutingProfile| p.geosite_url = "file:///etc/passwd".into(),
            |p: &mut HappRoutingProfile| p.geoip_url = "https://@geo.example/geoip.dat".into(),
            |p: &mut HappRoutingProfile| {
                p.remote_dns_type = DnsType::DoH;
                p.remote_dns_domain = "http://insecure.example/dns-query".into();
            },
            |p: &mut HappRoutingProfile| {
                p.remote_dns_type = DnsType::DoU;
                p.remote_dns_ip = "1.1.1.1".into();
                p.remote_dns_domain = "https://user:pass@stale.example/dns-query".into();
            },
            |p: &mut HappRoutingProfile| {
                p.managed_sources.push(ManagedSource {
                    id: "bad".into(),
                    url: "ftp://files.example/list.txt".into(),
                    destination: ManagedDestination::Block,
                    match_mode: ManagedMatchMode::Exact,
                });
            },
            |p: &mut HappRoutingProfile| {
                p.managed_sources.push(ManagedSource {
                    id: "res".into(),
                    url: "https://PRIVATE.example:443/sub/token/list.txt?v=1".into(),
                    destination: ManagedDestination::Block,
                    match_mode: ManagedMatchMode::Exact,
                });
            },
            |p: &mut HappRoutingProfile| {
                p.geosite_url = "https://hidden-origin.example/assets/geosite.dat".into();
            },
            |p: &mut HappRoutingProfile| {
                p.dns_lookups = Some(DnsLookups {
                    version: 1,
                    resolvers: vec![DnsLookupRow {
                        kind: DnsType::DoH,
                        url: "https://u:p@doh.example/dns-query".into(),
                        ip: "1.1.1.1".into(),
                        domains: None,
                        lists: vec![],
                    }],
                    system_domains: None,
                });
            },
        ] {
            let mut p = base_profile();
            mutate(&mut p);
            let mut r = req(p, None, ExportMode::Export);
            r.restricted_urls = vec![
                "https://private.example/sub/token/".into(),
                "https://hidden-origin.example".into(),
            ];
            assert_refused(&r, ExportRefusalReason::SensitiveUrl);
        }

        // Unsafe profile names: control char, bidi override, too long, credentialed/restricted URL.
        for bad_name in [
            "Bad\nName".to_owned(),
            "Spoof\u{202E}Name".to_owned(),
            "   ".to_owned(),
            "a".repeat(129),
            "Copy https://u:p@host.example/sub".to_owned(),
            "From https://private.example/sub".to_owned(),
        ] {
            let mut p = base_profile();
            p.name = Some(bad_name);
            let mut r = req(p, None, ExportMode::Export);
            r.restricted_urls = vec!["https://private.example/sub".into()];
            assert_refused(&r, ExportRefusalReason::UnsafeProfileName);
        }

        // Unsupported selectors.
        for bad_site in ["dotless:a.b", "regexp:(", "ext:../secret.dat:ads"] {
            let mut p = base_profile();
            p.block_sites.push(bad_site.into());
            assert_refused(
                &req(p, None, ExportMode::Export),
                ExportRefusalReason::UnsupportedSelector,
            );
        }

        // SystemDomains overlap with downgraded protected rule vs provably disjoint rule.
        let mut p_dns = base_profile();
        p_dns.dns_lookups = Some(DnsLookups {
            version: 1,
            resolvers: vec![DnsLookupRow {
                kind: DnsType::DoU,
                url: String::new(),
                ip: "1.1.1.1".into(),
                domains: None,
                lists: vec![],
            }],
            system_domains: Some(vec!["*.corp.lan".into()]),
        });
        let pol_overlap = RoutingPolicy {
            version: 1,
            rules: vec![
                PolicyRule::Builtin {
                    action: RouteAction::Block,
                },
                custom_rule(
                    "r-ov",
                    &["domain:app.corp.lan"],
                    &[],
                    PolicyTarget::Server {
                        server: srv("s1", "n1"),
                    },
                ),
                PolicyRule::Builtin {
                    action: RouteAction::Proxy,
                },
                PolicyRule::Builtin {
                    action: RouteAction::Direct,
                },
            ],
        };
        let mut r_ov = req(p_dns.clone(), Some(pol_overlap), ExportMode::Export);
        r_ov.accept_loss = true;
        assert_refused(&r_ov, ExportRefusalReason::DnsOverlapUnsafe);

        let pol_disjoint = RoutingPolicy {
            version: 1,
            rules: vec![
                PolicyRule::Builtin {
                    action: RouteAction::Block,
                },
                custom_rule(
                    "r-ok",
                    &["domain:office.example.com"],
                    &[],
                    PolicyTarget::Server {
                        server: srv("s1", "n1"),
                    },
                ),
                PolicyRule::Builtin {
                    action: RouteAction::Proxy,
                },
                PolicyRule::Builtin {
                    action: RouteAction::Direct,
                },
            ],
        };
        let mut r_ok = req(p_dns, Some(pol_disjoint), ExportMode::Export);
        r_ok.accept_loss = true;
        let ok_res = export_routing_profile(&r_ok).unwrap();
        assert_eq!(ok_res.status, ExportStatus::Exported);
        assert_eq!(ok_res.loss.stripped_system_dns_domains, 1);
        let RoutingImport::Add {
            profile: decoded_disjoint,
            ..
        } = without_system_dns(decode_routing(&ok_res.exported.unwrap().content).unwrap()).unwrap()
        else {
            panic!("expected Add");
        };
        assert!(
            decoded_disjoint
                .dns_lookups
                .as_ref()
                .and_then(|l| l.system_domains.as_ref())
                .is_none()
        );

        // Size & count boundaries: 126 managed sources, MAX_DNS_HOSTS+1, MAX_ROUTING_TARGETS+1,
        // and >4 MiB Base64 expansion.
        let mut p_src = base_profile();
        p_src.managed_sources = (0..126)
            .map(|i| ManagedSource {
                id: format!("m{i}"),
                url: format!("https://lists.example/{i}.txt"),
                destination: ManagedDestination::Block,
                match_mode: ManagedMatchMode::Exact,
            })
            .collect();
        assert_refused(
            &req(p_src, None, ExportMode::Export),
            ExportRefusalReason::SizeLimitExceeded,
        );

        let mut p_hosts = base_profile();
        for i in 0..=MAX_DNS_HOSTS {
            p_hosts
                .dns_hosts
                .insert(format!("h{i}.example"), "192.0.2.1".into());
        }
        assert_refused(
            &req(p_hosts, None, ExportMode::Export),
            ExportRefusalReason::SizeLimitExceeded,
        );

        let mut p_targets = base_profile();
        p_targets.block_sites = (0..=MAX_ROUTING_TARGETS)
            .map(|i| format!("full:d{i}.e"))
            .collect();
        assert_refused(
            &req(p_targets, None, ExportMode::Export),
            ExportRefusalReason::SizeLimitExceeded,
        );

        // ~3.2 MiB JSON fits under 4 MiB as Json, but expands past 4 MiB as Base64.
        let mut p_b64 = base_profile();
        let pad = "a".repeat(200);
        p_b64.block_sites = (0..16_500)
            .map(|i| format!("full:h{i}.{pad}.test"))
            .collect();
        let r_json = req(p_b64.clone(), None, ExportMode::Export);
        let ok_json = export_routing_profile(&r_json).unwrap();
        assert!(ok_json.exported.as_ref().unwrap().byte_len > 3 * 1024 * 1024);
        assert!(ok_json.exported.as_ref().unwrap().byte_len <= MAX_ROUTING_INPUT_BYTES);
        let mut r_b64 = req(p_b64, None, ExportMode::Export);
        r_b64.format = ExportFormat::Base64;
        assert_refused(&r_b64, ExportRefusalReason::SizeLimitExceeded);
    }

    #[test]
    fn ffi_export_strict_closed_json_and_version_contract() {
        // Unsupported policyVersion -> ELARNI_STATUS_UNSUPPORTED_VERSION with bounds.
        let (st, reply) = ffi_export(json!({
            "policyVersion": 2,
            "profile": {"GlobalProxy": "true"},
            "mode": "preview"
        }));
        assert_eq!(st, ELARNI_STATUS_UNSUPPORTED_VERSION, "{reply}");
        assert_eq!(reply["code"], "policy_runtime_unsupported");
        assert_eq!(reply["policyVersionMin"], 1);
        assert_eq!(reply["policyVersionMax"], 1);

        // Reject unknown top-level field, duplicate keys, alias collisions, explicit null,
        // positional arrays, and non-string enum objects.
        for bad_raw in [
            r#"{"schemaVersion":1,"operation":"exportRoutingProfile","payload":{"policyVersion":1,"profile":{"GlobalProxy":"true"},"mode":"preview","extra":true}}"#,
            r#"{"schemaVersion":1,"operation":"exportRoutingProfile","payload":{"policyVersion":1,"policyVersion":1,"profile":{"GlobalProxy":"true"},"mode":"preview"}}"#,
            r#"{"schemaVersion":1,"operation":"exportRoutingProfile","payload":{"policyVersion":1,"profile":{"GlobalProxy":"true","GlobalProxy":"false"},"mode":"preview"}}"#,
            r#"{"schemaVersion":1,"operation":"exportRoutingProfile","payload":{"policyVersion":1,"profile":{"Geoipurl":"https://a.example/g","GeoipUrl":"https://b.example/g"},"mode":"preview"}}"#,
            r#"{"schemaVersion":1,"operation":"exportRoutingProfile","payload":{"policyVersion":1,"profile":{"GlobalProxy":"true","DnsHosts":{"a.test":"1.1.1.1","a.test":"2.2.2.2"}},"mode":"preview"}}"#,
            r#"{"schemaVersion":1,"operation":"exportRoutingProfile","payload":{"policyVersion":1,"profile":{"GlobalProxy":"true"},"policy":null,"mode":"preview"}}"#,
            r#"{"schemaVersion":1,"operation":"exportRoutingProfile","payload":{"policyVersion":1,"profile":{"GlobalProxy":"true","Name":null},"mode":"preview"}}"#,
            r#"{"schemaVersion":1,"operation":"exportRoutingProfile","payload":{"policyVersion":1,"profile":{"GlobalProxy":"true"},"acceptLoss":null,"mode":"preview"}}"#,
            r#"{"schemaVersion":1,"operation":"exportRoutingProfile","payload":[1,{"GlobalProxy":"true"},null,{},"preview","json",false,false,false,[]]}"#,
            r#"{"schemaVersion":1,"operation":"exportRoutingProfile","payload":{"policyVersion":1,"profile":["Everyday"],"mode":"preview"}}"#,
            r#"{"schemaVersion":1,"operation":"exportRoutingProfile","payload":{"policyVersion":1,"profile":{"GlobalProxy":"true"},"mode":{"preview":null}}}"#,
            r#"{"schemaVersion":1,"operation":"exportRoutingProfile","payload":{"policyVersion":1,"profile":{"RouteOrder":{"block-proxy-direct":null}},"mode":"preview"}}"#,
            r#"{"schemaVersion":1,"operation":"exportRoutingProfile","payload":{"policyVersion":1,"profile":{"GlobalProxy":"true","ManagedSources":[["l1","https://a.test/l","block","exact"]]},"mode":"preview"}}"#,
            r#"{"schemaVersion":1,"operation":"exportRoutingProfile","payload":{"policyVersion":1,"profile":{"GlobalProxy":"true"},"managedLists":{"l1":["missing"]},"mode":"preview"}}"#,
            r#"{"schemaVersion":1,"operation":"exportRoutingProfile","payload":{"policyVersion":1,"profile":{},"mode":"preview"}}"#,
        ] {
            let (status, reply) = ffi_raw(bad_raw);
            assert_eq!(
                status, ELARNI_STATUS_INVALID_ARGUMENT,
                "{bad_raw} -> {reply}"
            );
            assert_eq!(reply["code"], "policy_invalid", "{bad_raw} -> {reply}");
        }

        // Valid preview + export echoes policyVersion: 1.
        let (st, ok) = ffi_export(json!({
            "policyVersion": 1,
            "profile": {"Name": "Portable", "GlobalProxy": "true", "BlockSites": ["domain:ads.example"]},
            "mode": "export"
        }));
        assert_eq!(st, ELARNI_STATUS_OK, "{ok}");
        assert_eq!(ok["policyVersion"], 1);
        assert_eq!(ok["status"], "exported");
        assert!(ok["exported"]["content"].is_string());
    }

    #[test]
    fn negated_ip_and_geoip_collapse_refusal_and_sound_merges() {
        // Two adjacent Block rules with distinct negated CIDRs (`!A` then `!B`) cannot collapse
        // into one Xray IP bucket (`!(A ∪ B)` != `(!A) ∨ (!B)`): 192.0.2.1 would stop matching
        // and fall through to Direct when GlobalProxy=false.
        let mut p_cidr = base_profile();
        p_cidr.global_proxy = false;
        p_cidr.block_sites.clear();
        p_cidr.block_ip = vec!["!192.0.2.0/24".into()];
        let pol_cidr = RoutingPolicy {
            version: 1,
            rules: vec![
                PolicyRule::Builtin {
                    action: RouteAction::Block,
                },
                custom_rule(
                    "r-neg-2",
                    &[],
                    &["!198.51.100.0/24"],
                    PolicyTarget::Server {
                        server: srv("s1", "n1"),
                    },
                ),
                PolicyRule::Builtin {
                    action: RouteAction::Proxy,
                },
                PolicyRule::Builtin {
                    action: RouteAction::Direct,
                },
            ],
        };
        let mut r_cidr = req(p_cidr.clone(), Some(pol_cidr), ExportMode::Export);
        r_cidr.accept_loss = true;
        assert_refused(&r_cidr, ExportRefusalReason::UnsafeRuleOrdering);

        // Two adjacent custom rules with distinct negated CIDRs must also be refused.
        let mut p_empty_block = base_profile();
        p_empty_block.global_proxy = false;
        p_empty_block.block_sites.clear();
        let pol_two_custom = RoutingPolicy {
            version: 1,
            rules: vec![
                PolicyRule::Builtin {
                    action: RouteAction::Block,
                },
                custom_rule("c1", &[], &["!192.0.2.0/24"], PolicyTarget::Block),
                custom_rule(
                    "c2",
                    &[],
                    &["!198.51.100.0/24"],
                    PolicyTarget::Group {
                        group_id: "g1".into(),
                    },
                ),
                PolicyRule::Builtin {
                    action: RouteAction::Proxy,
                },
                PolicyRule::Builtin {
                    action: RouteAction::Direct,
                },
            ],
        };
        let mut r_two = req(
            p_empty_block.clone(),
            Some(pol_two_custom),
            ExportMode::Export,
        );
        r_two.accept_loss = true;
        assert_refused(&r_two, ExportRefusalReason::UnsafeRuleOrdering);

        // Distinct negated GeoIP rules (`!geoip:cn` + `!geoip:us`, and `geoip:!cn` + `!geoip:us`)
        // must also be refused.
        for (a, b) in [
            ("!geoip:cn", "!geoip:us"),
            ("geoip:!cn", "!geoip:us"),
            ("ext:custom.dat:!cn", "ext:custom.dat:!us"),
        ] {
            let pol_geo = RoutingPolicy {
                version: 1,
                rules: vec![
                    PolicyRule::Builtin {
                        action: RouteAction::Block,
                    },
                    custom_rule("g1", &[], &[a], PolicyTarget::Block),
                    custom_rule(
                        "g2",
                        &[],
                        &[b],
                        PolicyTarget::Server {
                            server: srv("s1", "n1"),
                        },
                    ),
                    PolicyRule::Builtin {
                        action: RouteAction::Proxy,
                    },
                    PolicyRule::Builtin {
                        action: RouteAction::Direct,
                    },
                ],
            };
            let mut r_geo = req(p_empty_block.clone(), Some(pol_geo), ExportMode::Export);
            r_geo.accept_loss = true;
            assert_refused(&r_geo, ExportRefusalReason::UnsafeRuleOrdering);
        }

        // Sound merges are still accepted and round-trip cleanly:
        // 1) Identical negated CIDR (including masked host bits),
        // 2) Identical negated GeoIP in alternate spellings,
        // 3) Positive CIDR + negated CIDR (separate Xray sub-matchers OR'd together),
        // 4) Negated CIDR + negated GeoIP (separate Xray sub-matchers OR'd together).
        for (a, b) in [
            ("!192.0.2.0/24", "!192.0.2.1/24"),
            ("!geoip:cn", "geoip:!cn"),
            ("198.51.100.0/24", "!192.0.2.0/24"),
            ("!192.0.2.0/24", "!geoip:cn"),
        ] {
            let pol_ok = RoutingPolicy {
                version: 1,
                rules: vec![
                    PolicyRule::Builtin {
                        action: RouteAction::Block,
                    },
                    custom_rule("ok1", &[], &[a], PolicyTarget::Block),
                    custom_rule(
                        "ok2",
                        &[],
                        &[b],
                        PolicyTarget::Server {
                            server: srv("s1", "n1"),
                        },
                    ),
                    PolicyRule::Builtin {
                        action: RouteAction::Proxy,
                    },
                    PolicyRule::Builtin {
                        action: RouteAction::Direct,
                    },
                ],
            };
            let mut r_ok = req(p_empty_block.clone(), Some(pol_ok), ExportMode::Export);
            r_ok.accept_loss = true;
            let res = export_routing_profile(&r_ok).unwrap();
            assert_eq!(res.status, ExportStatus::Exported, "{a} + {b}");
        }
    }

    #[test]
    fn trailing_protected_managed_lists_require_static_snapshots() {
        let mut profile = base_profile();
        profile.block_sites.clear();
        profile.proxy_sites = vec!["domain:work.example".into()];
        profile.route_order = RouteOrder::ProxyDirectBlock;
        profile.managed_sources = vec![ManagedSource {
            id: "m-prot".into(),
            url: "https://lists.example/protected.txt".into(),
            destination: ManagedDestination::Block,
            match_mode: ManagedMatchMode::Subdomains,
        }];

        for target in [
            PolicyTarget::Server {
                server: srv("s1", "n1"),
            },
            PolicyTarget::Group {
                group_id: "g-prot".into(),
            },
            PolicyTarget::Unavailable {
                reason: UnavailableReason::Missing,
            },
        ] {
            // Trailing protected managed list after Proxy -> Direct -> Block.
            let policy = RoutingPolicy {
                version: 1,
                rules: vec![
                    PolicyRule::Builtin {
                        action: RouteAction::Proxy,
                    },
                    PolicyRule::Builtin {
                        action: RouteAction::Direct,
                    },
                    PolicyRule::Builtin {
                        action: RouteAction::Block,
                    },
                    PolicyRule::Managed {
                        source_id: "m-prot".into(),
                        target: target.clone(),
                    },
                ],
            };

            // 1. Missing state -> MUST fail closed with ManagedSnapshotMissing (never live URL).
            let mut r_missing = req(profile.clone(), Some(policy.clone()), ExportMode::Export);
            r_missing.accept_loss = true;
            r_missing.allow_managed_snapshot = true;
            r_missing
                .managed_lists
                .insert("m-prot".into(), ExportManagedListState::Missing);
            assert_refused(&r_missing, ExportRefusalReason::ManagedSnapshotMissing);

            // 2. Ready without allowManagedSnapshot -> ConsentRequired, zero exported bytes.
            let mut r_no_consent = req(profile.clone(), Some(policy.clone()), ExportMode::Export);
            r_no_consent.accept_loss = true;
            r_no_consent.allow_managed_snapshot = false;
            r_no_consent.managed_lists.insert(
                "m-prot".into(),
                ExportManagedListState::Ready {
                    domains: vec!["domain:secret-app.example".into()],
                },
            );
            let consent = export_routing_profile(&r_no_consent).unwrap();
            assert_eq!(consent.status, ExportStatus::ConsentRequired);
            assert_eq!(
                consent.refusal_reason,
                Some(ExportRefusalReason::ManagedSnapshotConsentRequired)
            );
            assert_eq!(consent.loss.snapshotted_managed_sources, 1);
            assert_eq!(consent.loss.retained_managed_sources, 0);
            assert!(consent.exported.is_none());

            // 3. Ready with consent -> statically snapshotted into BlockSites, NO remote
            // ManagedSource emitted, and fresh recipient with EMPTY cache already blocks it.
            let mut r_ok = r_no_consent;
            r_ok.allow_managed_snapshot = true;
            let exported = export_routing_profile(&r_ok).unwrap();
            assert_eq!(exported.status, ExportStatus::Exported);
            assert_eq!(exported.loss.snapshotted_managed_sources, 1);
            assert_eq!(exported.loss.retained_managed_sources, 0);
            let content = &exported.exported.as_ref().unwrap().content;
            let RoutingImport::Add {
                profile: decoded_profile,
                route_model: decoded_fresh,
                ..
            } = without_system_dns(decode_routing(content).unwrap()).unwrap()
            else {
                panic!("expected Add");
            };
            assert!(
                decoded_profile.managed_sources.is_empty(),
                "protected managed list must not remain a live remote source"
            );
            assert_eq!(
                decoded_profile.block_sites,
                vec!["domain:secret-app.example"]
            );
            let block_rule = decoded_fresh
                .rules
                .iter()
                .find(|rule| rule.action == RouteAction::Block)
                .expect("fresh recipient must immediately have Block rule");
            assert_eq!(block_rule.domains, vec!["domain:secret-app.example"]);
        }

        // 4. Trailing protected managed list when non-empty Block ALREADY precedes Proxy ->
        // static snapshotting creates Block -> Proxy -> Block interleaving -> UnsafeRuleOrdering.
        let mut p_interleaved = profile.clone();
        p_interleaved.block_sites = vec!["domain:ads.example".into()];
        let pol_interleaved = RoutingPolicy {
            version: 1,
            rules: vec![
                PolicyRule::Builtin {
                    action: RouteAction::Block,
                },
                PolicyRule::Builtin {
                    action: RouteAction::Proxy,
                },
                PolicyRule::Builtin {
                    action: RouteAction::Direct,
                },
                PolicyRule::Managed {
                    source_id: "m-prot".into(),
                    target: PolicyTarget::Group {
                        group_id: "g-prot".into(),
                    },
                },
            ],
        };
        let mut r_interleaved = req(p_interleaved, Some(pol_interleaved), ExportMode::Export);
        r_interleaved.accept_loss = true;
        r_interleaved.allow_managed_snapshot = true;
        r_interleaved.managed_lists.insert(
            "m-prot".into(),
            ExportManagedListState::Ready {
                domains: vec!["domain:secret-app.example".into()],
            },
        );
        assert_refused(&r_interleaved, ExportRefusalReason::UnsafeRuleOrdering);

        // 5. A portable managed list placed BEFORE a trailing protected managed list must also
        // snapshot statically (never remain trailing behind the snapshotted protected list).
        let mut p_two_managed = profile;
        p_two_managed.managed_sources.insert(
            0,
            ManagedSource {
                id: "m-port".into(),
                url: "https://lists.example/portable.txt".into(),
                destination: ManagedDestination::Direct,
                match_mode: ManagedMatchMode::Subdomains,
            },
        );
        let pol_two_managed = RoutingPolicy {
            version: 1,
            rules: vec![
                PolicyRule::Builtin {
                    action: RouteAction::Proxy,
                },
                PolicyRule::Builtin {
                    action: RouteAction::Direct,
                },
                PolicyRule::Managed {
                    source_id: "m-port".into(),
                    target: PolicyTarget::Direct,
                },
                PolicyRule::Builtin {
                    action: RouteAction::Block,
                },
                PolicyRule::Managed {
                    source_id: "m-prot".into(),
                    target: PolicyTarget::Server {
                        server: srv("s1", "n1"),
                    },
                },
            ],
        };
        let mut r_two = req(p_two_managed, Some(pol_two_managed), ExportMode::Export);
        r_two.accept_loss = true;
        r_two.allow_managed_snapshot = true;
        r_two.managed_lists.insert(
            "m-prot".into(),
            ExportManagedListState::Ready {
                domains: vec!["domain:secret-app.example".into()],
            },
        );
        // m-port missing -> cannot reorder m-port after m-prot, so must refuse.
        r_two
            .managed_lists
            .insert("m-port".into(), ExportManagedListState::Missing);
        assert_refused(&r_two, ExportRefusalReason::ManagedSnapshotMissing);
        // With both ready, both snapshot in exact order Direct before Block.
        r_two.managed_lists.insert(
            "m-port".into(),
            ExportManagedListState::Ready {
                domains: vec!["domain:direct-list.example".into()],
            },
        );
        let ok_two = export_routing_profile(&r_two).unwrap();
        assert_eq!(ok_two.status, ExportStatus::Exported);
        assert_eq!(ok_two.loss.snapshotted_managed_sources, 2);
        assert_eq!(ok_two.loss.retained_managed_sources, 0);
        let RoutingImport::Add {
            profile: decoded_two,
            route_model: fresh_two,
            ..
        } = without_system_dns(decode_routing(&ok_two.exported.unwrap().content).unwrap()).unwrap()
        else {
            panic!("expected Add");
        };
        assert!(decoded_two.managed_sources.is_empty());
        let direct_pos = fresh_two
            .rules
            .iter()
            .position(|r| r.domains.contains(&"domain:direct-list.example".to_owned()))
            .expect("snapshotted direct list present");
        let block_pos = fresh_two
            .rules
            .iter()
            .position(|r| r.domains.contains(&"domain:secret-app.example".to_owned()))
            .expect("snapshotted protected list present");
        assert!(direct_pos < block_pos);
    }

    #[test]
    fn restricted_urls_and_credentials_blocked_in_matchers_and_dns_fields() {
        const RESTRICTED: &str = "https://private.invalid/sub/SECRET";
        const CRED_URL: &str = "https://user:pass@private.invalid/SECRET";

        let cases: [fn(&mut HappRoutingProfile); 8] = [
            |p| p.block_sites.push(RESTRICTED.into()),
            |p| p.direct_sites.push(CRED_URL.into()),
            |p| p.proxy_sites.push(format!("full:{RESTRICTED}")),
            |p| {
                p.dns_hosts.insert(RESTRICTED.into(), "192.0.2.1".into());
            },
            |p| {
                p.dns_hosts.insert("host.example".into(), CRED_URL.into());
            },
            |p| p.domestic_dns_domains = Some(vec![RESTRICTED.into()]),
            |p| {
                p.dns_lookups = Some(DnsLookups {
                    version: 1,
                    resolvers: vec![
                        DnsLookupRow {
                            kind: DnsType::DoU,
                            url: String::new(),
                            ip: "1.1.1.1".into(),
                            domains: None,
                            lists: vec![],
                        },
                        DnsLookupRow {
                            kind: DnsType::DoU,
                            url: String::new(),
                            ip: "8.8.8.8".into(),
                            domains: Some(vec![CRED_URL.into()]),
                            lists: vec![],
                        },
                    ],
                    system_domains: None,
                });
            },
            |p| {
                p.dns_lookups = Some(DnsLookups {
                    version: 1,
                    resolvers: vec![DnsLookupRow {
                        kind: DnsType::DoU,
                        url: String::new(),
                        ip: "1.1.1.1".into(),
                        domains: None,
                        lists: vec![],
                    }],
                    system_domains: Some(vec![RESTRICTED.into()]),
                });
            },
        ];

        for mutate in cases {
            let mut p = base_profile();
            mutate(&mut p);
            let mut r = req(p, None, ExportMode::Export);
            r.restricted_urls = vec![RESTRICTED.into()];
            assert_refused(&r, ExportRefusalReason::SensitiveUrl);
        }

        // Custom rule matchers carrying restricted or credential-bearing URLs.
        for bad_matcher in [
            RESTRICTED,
            CRED_URL,
            "https://private.invalid:443/%73ub/SECRET",
        ] {
            let pol = RoutingPolicy {
                version: 1,
                rules: vec![
                    PolicyRule::Builtin {
                        action: RouteAction::Block,
                    },
                    custom_rule("c-leak", &[bad_matcher], &[], PolicyTarget::Block),
                    PolicyRule::Builtin {
                        action: RouteAction::Proxy,
                    },
                    PolicyRule::Builtin {
                        action: RouteAction::Direct,
                    },
                ],
            };
            let mut r = req(base_profile(), Some(pol), ExportMode::Export);
            r.restricted_urls = vec![RESTRICTED.into()];
            assert_refused(&r, ExportRefusalReason::SensitiveUrl);
        }

        // Ready managed list domains carrying restricted/credential URLs.
        let mut p_managed = base_profile();
        p_managed.managed_sources.push(ManagedSource {
            id: "m1".into(),
            url: "https://lists.example/m1.txt".into(),
            destination: ManagedDestination::Block,
            match_mode: ManagedMatchMode::Exact,
        });
        let mut r_managed = req(p_managed, None, ExportMode::Export);
        r_managed.restricted_urls = vec![RESTRICTED.into()];
        r_managed.managed_lists.insert(
            "m1".into(),
            ExportManagedListState::Ready {
                domains: vec![CRED_URL.into()],
            },
        );
        assert_refused(&r_managed, ExportRefusalReason::SensitiveUrl);
    }

    #[test]
    fn normalized_restricted_urls_and_query_credentials_refused() {
        const RESTRICTED_HTTPS: &str = "https://private.invalid/sub/SECRET";
        const RESTRICTED_HTTP: &str = "http://private.invalid/sub/SECRET";
        const RESTRICTED_QUERY: &str = "https://private.invalid/feed?id=SECRET";

        // (a) Profile Name containing normalized equivalents of restrictedUrls or credentialed URLs.
        for bad_name in [
            "Mirror https://private.invalid:443/sub/SECRET",
            "backup-https://private.invalid:443/sub/SECRET",
            "Copy HTTPS://PRIVATE.INVALID./%73ub/SECRET",
            "Copy https://private.invalid/a/%2e%2e/sub/SECRET",
            "Copy http://private.invalid:80/sub/SECRET",
            "Copy https://geo.invalid/list?access_token=SENTINEL",
            "Copy https://private.invalid/feed?v=1&id=SECRET",
        ] {
            let mut p = base_profile();
            p.name = Some(bad_name.into());
            let mut r = req(p, None, ExportMode::Export);
            r.restricted_urls = vec![
                RESTRICTED_HTTPS.into(),
                RESTRICTED_HTTP.into(),
                RESTRICTED_QUERY.into(),
            ];
            assert_refused(&r, ExportRefusalReason::UnsafeProfileName);
        }

        // (b) Geoipurl / Geositeurl normalized equivalents of restrictedUrls (percent-encoded
        // unreserved chars, dot segments, default ports, case, trailing dot/slash).
        for equiv_url in [
            "https://private.invalid/%73ub/SECRET",
            "https://private.invalid/foo/%2e%2e/sub/SECRET",
            "https://PRIVATE.INVALID:443/sub/SECRET/",
            "https://private.invalid./sub/SECRET?v=1",
            "http://private.invalid:80/%73ub/SECRET",
            "https://private.invalid/feed?v=1&id=SECRET",
        ] {
            let mut p = base_profile();
            p.geoip_url = equiv_url.into();
            let mut r = req(p, None, ExportMode::Export);
            r.restricted_urls = vec![
                RESTRICTED_HTTPS.into(),
                RESTRICTED_HTTP.into(),
                RESTRICTED_QUERY.into(),
            ];
            assert_refused(&r, ExportRefusalReason::SensitiveUrl);
        }

        // (c) Credential-bearing query & fragment parameters across URL-bearing fields.
        for cred_url in [
            "https://geo.invalid/list?access_token=SENTINEL",
            "https://geo.invalid/list?token=SENTINEL",
            "https://geo.invalid/list?api_key=SENTINEL",
            "https://geo.invalid/list?apikey=SENTINEL",
            "https://geo.invalid/list?key=SENTINEL",
            "https://geo.invalid/list?secret=SENTINEL",
            "https://geo.invalid/list?password=SENTINEL",
            "https://geo.invalid/list?passwd=SENTINEL",
            "https://geo.invalid/list?auth=SENTINEL",
            "https://geo.invalid/list?signature=SENTINEL",
            "https://geo.invalid/list?sig=SENTINEL",
            "https://geo.invalid/list?%61ccess_token=SENTINEL",
            "https://geo.invalid/list?X-Amz-Signature=SENTINEL",
            "https://geo.invalid/list#access_token=SENTINEL",
        ] {
            let mut p = base_profile();
            p.geosite_url = cred_url.into();
            assert_refused(
                &req(p, None, ExportMode::Export),
                ExportRefusalReason::SensitiveUrl,
            );
        }

        // Clean non-credential query parameter still exports cleanly.
        let mut p_clean = base_profile();
        p_clean.geosite_url = "https://geo.example/geosite.dat?v=2&lang=en".into();
        let res = export_routing_profile(&req(p_clean, None, ExportMode::Export)).unwrap();
        assert_eq!(res.status, ExportStatus::Exported);
    }

    #[test]
    fn system_dns_domains_stripped_with_loss_consent_and_public_round_trip() {
        let mut profile = base_profile();
        profile.dns_lookups = Some(DnsLookups {
            version: 1,
            resolvers: vec![
                DnsLookupRow {
                    kind: DnsType::DoH,
                    url: "https://remote.example/dns-query".into(),
                    ip: "1.1.1.1".into(),
                    domains: None,
                    lists: vec![],
                },
                DnsLookupRow {
                    kind: DnsType::DoU,
                    url: String::new(),
                    ip: "77.88.8.8".into(),
                    domains: Some(vec!["geosite:ru".into()]),
                    lists: vec![],
                },
            ],
            system_domains: Some(vec!["*.corp.invalid".into(), "intranet.local".into()]),
        });

        // Preview reports local-only system DNS stripping as loss requiring consent.
        let prev =
            export_routing_profile(&req(profile.clone(), None, ExportMode::Preview)).unwrap();
        assert_eq!(prev.status, ExportStatus::Preview);
        assert!(prev.representable);
        assert!(prev.loss.has_loss);
        assert!(prev.loss.requires_loss_consent);
        assert_eq!(prev.loss.stripped_system_dns_domains, 2);
        assert!(prev.exported.is_none());

        // Export without acceptLoss returns ConsentRequired and no bytes.
        let unconsented =
            export_routing_profile(&req(profile.clone(), None, ExportMode::Export)).unwrap();
        assert_eq!(unconsented.status, ExportStatus::ConsentRequired);
        assert_eq!(
            unconsented.refusal_reason,
            Some(ExportRefusalReason::LossConsentRequired)
        );
        assert_eq!(unconsented.loss.stripped_system_dns_domains, 2);
        assert!(unconsented.exported.is_none());

        // Export with acceptLoss=true strips SystemDomains and matches public without_system_dns import.
        let mut r_ok = req(profile, None, ExportMode::Export);
        r_ok.accept_loss = true;
        let exported = export_routing_profile(&r_ok).unwrap();
        assert_eq!(exported.status, ExportStatus::Exported);
        assert_eq!(exported.loss.stripped_system_dns_domains, 2);
        let content = &exported.exported.as_ref().unwrap().content;
        assert!(!content.contains("SystemDomains"));
        assert!(!content.contains("corp.invalid"));
        let RoutingImport::Add {
            profile: decoded_profile,
            route_model,
            ..
        } = without_system_dns(decode_routing(content).unwrap()).unwrap()
        else {
            panic!("expected Add");
        };
        assert!(
            decoded_profile
                .dns_lookups
                .as_ref()
                .and_then(|l| l.system_domains.as_ref())
                .is_none()
        );
        assert!(
            route_model
                .dns_policy
                .as_ref()
                .unwrap()
                .system_domains
                .is_empty()
        );
    }

    #[test]
    fn versioned_export_dtos_reject_unsupported_versions() {
        let valid =
            export_routing_profile(&req(base_profile(), None, ExportMode::Preview)).unwrap();
        let mut wire = serde_json::to_value(&valid).unwrap();
        assert_eq!(wire["policyVersion"], 1);
        assert_eq!(
            serde_json::from_value::<ExportRoutingResponse>(wire.clone()).unwrap(),
            valid
        );

        for bad_ver in [json!(0), json!(2), json!(99), json!("1"), json!(null)] {
            wire["policyVersion"] = bad_ver.clone();
            assert!(
                serde_json::from_value::<ExportRoutingResponse>(wire.clone()).is_err(),
                "ExportRoutingResponse must reject policyVersion={bad_ver}"
            );
        }

        // Sibling versioned DTO: DnsLookups.Version != 1 must be rejected on deserialization/FFI.
        for bad_dns_ver in [0, 2] {
            let (status, reply) = ffi_export(json!({
                "policyVersion": 1,
                "profile": {
                    "GlobalProxy": "true",
                    "DnsLookups": {
                        "Version": bad_dns_ver,
                        "Resolvers": [{"Type": "DoU", "IP": "1.1.1.1"}]
                    }
                },
                "mode": "preview"
            }));
            assert_eq!(status, ELARNI_STATUS_INVALID_ARGUMENT, "{reply}");
            assert_eq!(reply["code"], "policy_invalid", "{reply}");
        }
    }

    #[test]
    fn unknown_managed_list_references_return_not_representable() {
        // 1. Unknown managed-list ID in policy.rules (both Rust and FFI, Preview and Export).
        let pol_unknown = RoutingPolicy {
            version: 1,
            rules: vec![
                PolicyRule::Builtin {
                    action: RouteAction::Block,
                },
                PolicyRule::Builtin {
                    action: RouteAction::Proxy,
                },
                PolicyRule::Builtin {
                    action: RouteAction::Direct,
                },
                PolicyRule::Managed {
                    source_id: "ghost-policy-list".into(),
                    target: PolicyTarget::Server {
                        server: srv("s1", "n1"),
                    },
                },
            ],
        };
        let mut r_pol = req(base_profile(), Some(pol_unknown), ExportMode::Export);
        r_pol.accept_loss = true;
        assert_refused(&r_pol, ExportRefusalReason::UnknownManagedList);

        // 2. Unknown managed-list ID in request.managed_lists.
        let mut r_state = req(base_profile(), None, ExportMode::Export);
        r_state.managed_lists.insert(
            "ghost-state-list".into(),
            ExportManagedListState::Ready {
                domains: vec!["domain:a.example".into()],
            },
        );
        assert_refused(&r_state, ExportRefusalReason::UnknownManagedList);

        // 3. Unknown managed-list ID in profile.dns_lookups.resolvers[].lists.
        let mut p_dns = base_profile();
        p_dns.dns_lookups = Some(DnsLookups {
            version: 1,
            resolvers: vec![
                DnsLookupRow {
                    kind: DnsType::DoU,
                    url: String::new(),
                    ip: "1.1.1.1".into(),
                    domains: None,
                    lists: vec![],
                },
                DnsLookupRow {
                    kind: DnsType::DoU,
                    url: String::new(),
                    ip: "8.8.8.8".into(),
                    domains: Some(vec!["geosite:ru".into()]),
                    lists: vec!["ghost-dns-list".into()],
                },
            ],
            system_domains: None,
        });
        assert_refused(
            &req(p_dns, None, ExportMode::Export),
            ExportRefusalReason::UnknownManagedList,
        );

        // Verify exact FFI wire contract across all 3 unknown-list paths in Preview and Export.
        let ffi_cases = [
            json!({
                "policyVersion": 1,
                "profile": {"GlobalProxy": "true"},
                "policy": {
                    "version": 1,
                    "rules": [
                        {"kind": "builtin", "action": "block"},
                        {"kind": "builtin", "action": "proxy"},
                        {"kind": "builtin", "action": "direct"},
                        {"kind": "managed", "sourceId": "ghost-policy-list", "target": {"kind": "block"}}
                    ]
                }
            }),
            json!({
                "policyVersion": 1,
                "profile": {"GlobalProxy": "true"},
                "managedLists": {
                    "ghost-state-list": {"state": "missing"}
                }
            }),
            json!({
                "policyVersion": 1,
                "profile": {
                    "GlobalProxy": "true",
                    "DnsLookups": {
                        "Version": 1,
                        "Resolvers": [
                            {"Type": "DoU", "IP": "1.1.1.1"},
                            {"Type": "DoU", "IP": "8.8.8.8", "Domains": ["geosite:ru"], "Lists": ["ghost-dns-list"]}
                        ]
                    }
                }
            }),
        ];
        for case in ffi_cases {
            let mut prev_payload = case.clone();
            prev_payload["mode"] = json!("preview");
            let (st_prev, rep_prev) = ffi_export(prev_payload);
            assert_eq!(st_prev, ELARNI_STATUS_OK, "{rep_prev}");
            assert_eq!(rep_prev["status"], "notRepresentable", "{rep_prev}");
            assert_eq!(rep_prev["representable"], false, "{rep_prev}");
            assert_eq!(
                rep_prev["refusalCode"], "routing_export_not_representable",
                "{rep_prev}"
            );
            assert_eq!(
                rep_prev["refusalReason"], "unknownManagedList",
                "{rep_prev}"
            );

            let mut exp_payload = case;
            exp_payload["mode"] = json!("export");
            let (st_exp, rep_exp) = ffi_export(exp_payload);
            assert_eq!(st_exp, ELARNI_STATUS_INVALID_ARGUMENT, "{rep_exp}");
            assert_eq!(
                rep_exp["code"], "routing_export_not_representable",
                "{rep_exp}"
            );
            assert_eq!(rep_exp["reason"], "unknownManagedList", "{rep_exp}");
        }
    }

    #[test]
    fn ipv6_and_apostrophe_embedded_urls_refused_across_fields() {
        const RESTRICTED_HOST: &str = "https://private.invalid/sub/SECRET";
        const RESTRICTED_COMMA: &str = "https://private.invalid/sub/part,SECRET";
        const RESTRICTED_SEMI: &str = "https://private.invalid/sub/part;SECRET";
        const RESTRICTED_QUERY: &str = "https://private.invalid/sub?a=1&b=part,SECRET";
        const RESTRICTED_IPV6: &str = "https://[::1]/sub/SECRET";
        const CASES: [&str; 15] = [
            "https://[::1]/list?access_token=SENTINEL",
            "https://user:pa'ss@private.invalid/SECRET",
            "https://[::1]:443/%73ub/SECRET",
            "Mirror 'https://[::1]/list?access_token=SENTINEL'",
            "Copy [https://[::1]:443/%73ub/SECRET]",
            "Copy (https://user:pa'ss@private.invalid/SECRET).",
            "EU(https://private.invalid:443/%73ub/SECRET)-backup",
            "EU(https://private.invalid:443/%73ub/SECRET)-backup(v2)",
            "EU[https://[::1]:443/%73ub/SECRET]-backup",
            "EU'https://user:pa'ss@private.invalid/SECRET'-backup",
            "EU(https://[::1]/list?access_token=SENTINEL)-backup",
            "tag,https://private.invalid:443/%73ub/SECRET,backup",
            "tag,https://private.invalid:443/%73ub/part,SECRET,backup",
            "tag;https://private.invalid:443/%73ub/part;SECRET;backup",
            "tag,https://private.invalid:443/%73ub?b=part,SECRET&a=1,backup",
        ];

        let restricted = vec![
            RESTRICTED_HOST.into(),
            RESTRICTED_COMMA.into(),
            RESTRICTED_SEMI.into(),
            RESTRICTED_QUERY.into(),
            RESTRICTED_IPV6.into(),
        ];

        for sample in CASES {
            // 1. Profile Name -> UnsafeProfileName (Preview and Export).
            let mut p_name = base_profile();
            p_name.name = Some(sample.into());
            let mut r_name = req(p_name, None, ExportMode::Export);
            r_name.restricted_urls = restricted.clone();
            assert_refused(&r_name, ExportRefusalReason::UnsafeProfileName);

            // 2. BlockSites -> SensitiveUrl (Preview and Export).
            let mut p_site = base_profile();
            p_site.block_sites.push(sample.into());
            let mut r_site = req(p_site, None, ExportMode::Export);
            r_site.restricted_urls = restricted.clone();
            assert_refused(&r_site, ExportRefusalReason::SensitiveUrl);

            // 3. DnsHosts key -> SensitiveUrl (Preview and Export).
            let mut p_host = base_profile();
            p_host.dns_hosts.insert(sample.into(), "192.0.2.1".into());
            let mut r_host = req(p_host, None, ExportMode::Export);
            r_host.restricted_urls = restricted.clone();
            assert_refused(&r_host, ExportRefusalReason::SensitiveUrl);
        }
    }

    #[test]
    fn nested_restricted_urls_and_credentials_refused_in_url_fields() {
        const RESTRICTED_HOST: &str = "https://private.invalid/sub/SECRET";
        const RESTRICTED_IPV6: &str = "https://[::1]/sub/SECRET";
        const NESTED_URLS: [&str; 12] = [
            "https://public.invalid/dns-query?next=https://private.invalid/sub/SECRET",
            "https://public.invalid/dns-query?next=https://private.invalid:443/%73ub/SECRET&v=1",
            "https://public.invalid/dns-query?next=https%3A%2F%2Fprivate.invalid%3A443%2F%2573ub%2FSECRET",
            "https://public.invalid/dns-query?next=https%253A%252F%252Fprivate.invalid%252Fsub%252FSECRET",
            "https://public.invalid/dns-query?next=https%3A%2F%2F%5B%3A%3A1%5D%3A443%2F%2573ub%2FSECRET",
            "https://public.invalid/dns-query?next=https://user:pass@private.invalid/SECRET",
            "https://public.invalid/dns-query?next=https://user:pa'ss@private.invalid/SECRET",
            "https://public.invalid/dns-query?next=https%3A%2F%2Fuser%3Apass%40private.invalid%2FSECRET",
            "https://public.invalid/dns-query?next=https://other.invalid/list?access_token=SENTINEL",
            "https://public.invalid/proxy/https%3A%2F%2Fprivate.invalid%2Fsub%2FSECRET",
            "https://public.invalid/dns-query#next=https%3A%2F%2Fprivate.invalid%2Fsub%2FSECRET",
            "https://public.invalid/dns-query?v=1;next=https://private.invalid/sub/SECRET",
        ];

        let setters: [fn(&mut HappRoutingProfile, &str); 6] = [
            |p, u| {
                p.dns_lookups = Some(DnsLookups {
                    version: 1,
                    resolvers: vec![DnsLookupRow {
                        kind: DnsType::DoH,
                        url: u.into(),
                        ip: "1.1.1.1".into(),
                        domains: None,
                        lists: vec![],
                    }],
                    system_domains: None,
                });
            },
            |p, u| {
                p.remote_dns_type = DnsType::DoH;
                p.remote_dns_domain = u.into();
            },
            |p, u| {
                p.domestic_dns_type = DnsType::DoH;
                p.domestic_dns_domain = u.into();
            },
            |p, u| p.geoip_url = u.into(),
            |p, u| p.geosite_url = u.into(),
            |p, u| {
                p.managed_sources.push(ManagedSource {
                    id: "m-nested".into(),
                    url: u.into(),
                    destination: ManagedDestination::Block,
                    match_mode: ManagedMatchMode::Exact,
                });
            },
        ];

        for bad_url in NESTED_URLS {
            for set_field in setters {
                let mut p = base_profile();
                set_field(&mut p, bad_url);
                let mut r = req(p, None, ExportMode::Export);
                r.restricted_urls = vec![RESTRICTED_HOST.into(), RESTRICTED_IPV6.into()];
                assert_refused(&r, ExportRefusalReason::SensitiveUrl);
            }
        }

        // Benign DoH resolver URL with ordinary non-sensitive query params still exports cleanly.
        let mut p_ok = base_profile();
        p_ok.dns_lookups = Some(DnsLookups {
            version: 1,
            resolvers: vec![DnsLookupRow {
                kind: DnsType::DoH,
                url: "https://public.invalid/dns-query?v=2&lang=en".into(),
                ip: "1.1.1.1".into(),
                domains: None,
                lists: vec![],
            }],
            system_domains: None,
        });
        let mut r_ok = req(p_ok, None, ExportMode::Export);
        r_ok.restricted_urls = vec![RESTRICTED_HOST.into(), RESTRICTED_IPV6.into()];
        assert_eq!(
            export_routing_profile(&r_ok).unwrap().status,
            ExportStatus::Exported
        );
    }

    #[test]
    fn oversized_matchers_and_repeated_scheme_separators_bounded_and_rejected() {
        const RESTRICTED: &str = "https://private.invalid/sub/SECRET";
        let oversized_matcher = "a://".repeat(768); // 3072 bytes (> MAX_POLICY_MATCHER_BYTES)
        assert_eq!(oversized_matcher.len(), 3072);
        let oversized_url = "a://".repeat(2049); // 8196 bytes (> MAX_URL_BYTES = 8192)
        assert_eq!(oversized_url.len(), 8196);

        // Oversized repeated-`://` strings across matchers, DNS fields, custom rules, managed
        // lists, profile name, and URL fields are rejected immediately by size bounds.
        let mut p_site = base_profile();
        p_site.block_sites.push(oversized_matcher.clone());
        let mut r_site = req(p_site, None, ExportMode::Export);
        r_site.restricted_urls = vec![RESTRICTED.into()];
        assert_refused(&r_site, ExportRefusalReason::UnsupportedSelector);

        let mut p_ip = base_profile();
        p_ip.direct_ip.push(oversized_matcher.clone());
        assert_refused(
            &req(p_ip, None, ExportMode::Export),
            ExportRefusalReason::UnsupportedSelector,
        );

        let mut p_host = base_profile();
        p_host
            .dns_hosts
            .insert(oversized_matcher.clone(), "192.0.2.1".into());
        assert_refused(
            &req(p_host, None, ExportMode::Export),
            ExportRefusalReason::UnsupportedSelector,
        );

        let mut p_dom_dns = base_profile();
        p_dom_dns.domestic_dns_domains = Some(vec![oversized_matcher.clone()]);
        assert_refused(
            &req(p_dom_dns, None, ExportMode::Export),
            ExportRefusalReason::UnsupportedSelector,
        );

        let pol_big = RoutingPolicy {
            version: 1,
            rules: vec![
                PolicyRule::Builtin {
                    action: RouteAction::Block,
                },
                custom_rule("c-big", &[&oversized_matcher], &[], PolicyTarget::Block),
                PolicyRule::Builtin {
                    action: RouteAction::Proxy,
                },
                PolicyRule::Builtin {
                    action: RouteAction::Direct,
                },
            ],
        };
        assert_refused(
            &req(base_profile(), Some(pol_big), ExportMode::Export),
            ExportRefusalReason::UnsupportedSelector,
        );

        let mut p_ready = base_profile();
        p_ready.managed_sources.push(ManagedSource {
            id: "m1".into(),
            url: "https://lists.example/m1.txt".into(),
            destination: ManagedDestination::Block,
            match_mode: ManagedMatchMode::Exact,
        });
        let mut r_ready = req(p_ready, None, ExportMode::Export);
        r_ready.managed_lists.insert(
            "m1".into(),
            ExportManagedListState::Ready {
                domains: vec![oversized_matcher.clone()],
            },
        );
        assert_refused(&r_ready, ExportRefusalReason::UnsupportedSelector);

        let mut p_name = base_profile();
        p_name.name = Some(oversized_matcher);
        assert_refused(
            &req(p_name, None, ExportMode::Export),
            ExportRefusalReason::UnsafeProfileName,
        );

        let mut p_big_geo = base_profile();
        p_big_geo.geoip_url = oversized_url.clone();
        assert_refused(
            &req(p_big_geo, None, ExportMode::Export),
            ExportRefusalReason::SensitiveUrl,
        );

        let mut p_unused_doh = base_profile();
        p_unused_doh.remote_dns_type = DnsType::DoU;
        p_unused_doh.remote_dns_ip = "1.1.1.1".into();
        p_unused_doh.remote_dns_domain = oversized_url;
        assert_refused(
            &req(p_unused_doh, None, ExportMode::Export),
            ExportRefusalReason::SensitiveUrl,
        );

        // Max-length repeated-`://` matcher & URL inputs stay strictly linear and still detect
        // trailing nested restricted URLs.
        let repeated_512 = "a://".repeat(128); // 512 bytes == MAX_POLICY_MATCHER_BYTES
        let mut p_max_matcher = base_profile();
        p_max_matcher.block_sites.push(repeated_512);
        let mut r_max_matcher = req(p_max_matcher, None, ExportMode::Export);
        r_max_matcher.restricted_urls = vec![RESTRICTED.into()];
        assert_eq!(
            export_routing_profile(&r_max_matcher).unwrap().status,
            ExportStatus::Exported
        );

        let repeated_with_restricted = format!("{}{RESTRICTED}", "a://".repeat(119));
        assert!(repeated_with_restricted.len() <= 512);
        let mut p_rep_site = base_profile();
        p_rep_site.block_sites.push(repeated_with_restricted);
        let mut r_rep_site = req(p_rep_site, None, ExportMode::Export);
        r_rep_site.restricted_urls = vec![RESTRICTED.into()];
        assert_refused(&r_rep_site, ExportRefusalReason::SensitiveUrl);

        let nested_in_repeated = format!(
            "https://public.invalid/dns-query?q={}&next={RESTRICTED}",
            "a://".repeat(2000)
        );
        assert!(nested_in_repeated.len() <= 8192);
        let mut p_nested_rep = base_profile();
        p_nested_rep.geoip_url = nested_in_repeated;
        let mut r_nested_rep = req(p_nested_rep, None, ExportMode::Export);
        r_nested_rep.restricted_urls = vec![RESTRICTED.into()];
        assert_refused(&r_nested_rep, ExportRefusalReason::SensitiveUrl);

        let start = WorkClock::start();
        for _ in 0..25 {
            assert_eq!(
                export_routing_profile(&r_site)
                    .unwrap_err()
                    .refusal_reason(),
                Some(ExportRefusalReason::UnsupportedSelector)
            );
            assert_eq!(
                export_routing_profile(&r_max_matcher).unwrap().status,
                ExportStatus::Exported
            );
            assert_eq!(
                export_routing_profile(&r_rep_site)
                    .unwrap_err()
                    .refusal_reason(),
                Some(ExportRefusalReason::SensitiveUrl)
            );
            assert_eq!(
                export_routing_profile(&r_nested_rep)
                    .unwrap_err()
                    .refusal_reason(),
                Some(ExportRefusalReason::SensitiveUrl)
            );
        }
        assert!(
            start.elapsed() < std::time::Duration::from_secs(2),
            "repeated `://` URL scanning took {:?}",
            start.elapsed()
        );
    }
}

// ===========================================================================
// PR 06 · Budget and FFI admission
// ===========================================================================

mod pr06_policy_budget_tests {
    use std::collections::BTreeMap;

    use serde_json::{Value, json};

    use crate::ffi::{
        ELARNI_STATUS_INVALID_ARGUMENT, ELARNI_STATUS_OK, ELARNI_STATUS_REQUEST_TOO_LARGE,
        ELARNI_STATUS_RESPONSE_TOO_LARGE, ELARNI_STATUS_UNSUPPORTED_VERSION, ElarniBuffer,
        ElarniStatus, MAX_REQUEST_BYTES, MAX_RESPONSE_BYTES, elarni_buffer_free,
        elarni_handle_free, elarni_handle_new, elarni_request,
    };
    use crate::model::{
        DeviceClass, EffectiveRouteOrigin, EffectiveRuleV2, EffectiveTarget, FailoverBudget,
        PacketBackend, RouteAction, RouteModel, RouteModelV2, RuntimeOptions,
    };
    use crate::policy::{
        CatalogNode, ManagedListState, MissingManagedListBehavior, PolicyCatalogContext,
        PolicyError, PolicyErrorCode, PolicyGroup, PolicyGroupMember, PolicyGroupStrategy,
        PolicyRule, PolicyTarget, RouteModelV2Options, RoutingPolicy, ServerRef, ValidationMode,
        resolve_effective_route_model_v2,
    };
    use crate::policy_budget::{
        BudgetDimension, BudgetError, BudgetHelper, BudgetHelperKind, BudgetInput,
        BudgetLeftOutReason, BudgetPayload, HostKeyProbeDemand, PolicyBudgetLimits,
        PolicyBudgetRequest, PolicyBudgetResponse, PolicyServerBudgetItem, ProbeBudgetInput,
        ReachablePolicyGroupInput, RecoveryCandidateBudgetInput, RequestedBudgetLimits,
        admit_policy_budget, check_failover_config_budget, check_ffi_request_size,
        check_ffi_response_size, check_final_xray_config_budget, check_route_model_v2_budget,
        checked_add_budget, checked_add_serialized_json_bytes, checked_add_within,
        checked_mul_budget, checked_mul_within, evaluate_policy_budget, preflight_from_policy,
        preflight_from_resolved_route_model_v2, serialized_json_len, serialized_json_len_within,
    };
    use crate::profile::compile_profile;
    use crate::profile_tests::node;
    use crate::routing::{
        HappRoutingProfile, ManagedDestination, ManagedMatchMode, ManagedSource, RoutingImport,
        decode_routing,
    };

    const ALL_DEVICES: [DeviceClass; 4] = [
        DeviceClass::Ios,
        DeviceClass::Android,
        DeviceClass::Desktop,
        DeviceClass::Cli,
    ];

    fn srv(sub: &str, id: &str) -> ServerRef {
        ServerRef {
            subscription_id: sub.into(),
            node_id: id.into(),
        }
    }

    fn ffi_raw_bytes(bytes: &[u8]) -> (ElarniStatus, Option<Vec<u8>>) {
        let handle = elarni_handle_new();
        let mut out = ElarniBuffer::default();
        unsafe {
            let status = elarni_request(handle, bytes.as_ptr(), bytes.len(), &mut out);
            let data = if out.data.is_null() {
                assert_eq!(out.len, 0);
                None
            } else {
                let vec = std::slice::from_raw_parts(out.data, out.len).to_vec();
                elarni_buffer_free(out);
                Some(vec)
            };
            elarni_handle_free(handle);
            (status, data)
        }
    }

    fn ffi_raw(raw_json: &str) -> (ElarniStatus, Value) {
        let (status, bytes) = ffi_raw_bytes(raw_json.as_bytes());
        let val = serde_json::from_slice(&bytes.expect("expected JSON response buffer")).unwrap();
        (status, val)
    }

    fn ffi_budget(payload: Value) -> (ElarniStatus, Value) {
        ffi_raw(
            &json!({
                "schemaVersion": 1,
                "operation": "routingPolicyBudget",
                "payload": payload,
            })
            .to_string(),
        )
    }

    fn assert_rejected(
        req: &PolicyBudgetRequest,
        expected_dim: BudgetDimension,
        expected_actual: Option<u64>,
        expected_allowed: u64,
        expected_overflow: bool,
    ) {
        let resp = evaluate_policy_budget(req).unwrap();
        assert!(!resp.admitted, "expected rejection on {expected_dim:?}");
        assert_eq!(resp.code, Some(PolicyErrorCode::PolicyBudgetExceeded));
        assert!(resp.admitted_recovery_candidates.is_empty());
        assert!(resp.left_out.is_empty());
        let v = resp
            .rejected
            .expect("rejected response must carry violation");
        assert_eq!(v.dimension, expected_dim);
        assert_eq!(v.actual, expected_actual);
        assert_eq!(v.allowed, expected_allowed);
        assert_eq!(v.overflow, expected_overflow);

        let err = admit_policy_budget(req).unwrap_err();
        assert_eq!(err.code(), PolicyErrorCode::PolicyBudgetExceeded);
        assert_eq!(err.dimension(), Some(expected_dim));
        if expected_overflow {
            assert_eq!(
                err,
                BudgetError::Overflow {
                    dimension: expected_dim,
                    allowed: expected_allowed,
                }
            );
        } else {
            assert_eq!(
                err,
                BudgetError::Exceeded {
                    dimension: expected_dim,
                    actual: expected_actual.unwrap(),
                    allowed: expected_allowed,
                }
            );
        }
    }

    #[test]
    fn device_class_limits_match_plan_table_and_desktop_cli_parity() {
        let ios = DeviceClass::Ios.policy_limits();
        assert_eq!(ios.additional_unique_policy_servers, 8);
        assert_eq!(ios.reachable_policy_groups, 4);
        assert_eq!(ios.members_per_reachable_group, 4);
        assert_eq!(ios.additional_physical_endpoints, Some(24));
        assert_eq!(ios.simultaneous_probes_session, 2);
        assert_eq!(ios.simultaneous_probes_per_host_key, 2);
        assert_eq!(ios.effective_route_model_bytes, 2 * 1024 * 1024);
        assert_eq!(ios.final_config_bytes, 1024 * 1024);
        assert_eq!(ios.final_outbounds, 32);
        assert_eq!(ios.input_bytes, Some(768 * 1024));
        assert_eq!(ios.ffi_request_bytes, 64 * 1024 * 1024);
        assert_eq!(ios.ffi_response_bytes, 12 * 1024 * 1024);

        let android = DeviceClass::Android.policy_limits();
        assert_eq!(android.additional_unique_policy_servers, 24);
        assert_eq!(android.reachable_policy_groups, 12);
        assert_eq!(android.members_per_reachable_group, 12);
        assert_eq!(android.additional_physical_endpoints, Some(96));
        assert_eq!(android.simultaneous_probes_session, 4);
        assert_eq!(android.simultaneous_probes_per_host_key, 2);
        assert_eq!(android.effective_route_model_bytes, 8 * 1024 * 1024);
        assert_eq!(android.final_config_bytes, 8 * 1024 * 1024);
        assert_eq!(android.final_outbounds, 1_024);
        assert_eq!(android.input_bytes, None);

        let desktop = DeviceClass::Desktop.policy_limits();
        let cli = DeviceClass::Cli.policy_limits();
        assert_eq!(desktop, cli);
        assert_eq!(desktop.additional_unique_policy_servers, 64);
        assert_eq!(desktop.reachable_policy_groups, 24);
        assert_eq!(desktop.members_per_reachable_group, 16);
        assert_eq!(desktop.additional_physical_endpoints, Some(256));
        assert_eq!(desktop.simultaneous_probes_session, 8);
        assert_eq!(desktop.simultaneous_probes_per_host_key, 2);
        assert_eq!(desktop.effective_route_model_bytes, 8 * 1024 * 1024);
        assert_eq!(desktop.final_config_bytes, 8 * 1024 * 1024);
        assert_eq!(desktop.final_outbounds, 1_024);
        assert_eq!(desktop.input_bytes, None);

        // Requested limits can only narrow caps, never raise above device or common ceilings.
        let trying_to_raise = RequestedBudgetLimits {
            additional_unique_policy_servers: Some(999),
            reachable_policy_groups: Some(999),
            members_per_reachable_group: Some(999),
            additional_physical_endpoints: Some(999),
            simultaneous_probes_session: Some(999),
            simultaneous_probes_per_host_key: Some(999),
            effective_route_model_bytes: Some(64 << 20),
            final_config_bytes: Some(64 << 20),
            final_outbounds: Some(9_999),
            input_bytes: Some(64 << 20),
            rule_set_bytes: Some(64 << 20),
        };
        let clamped_ios = ios.apply_requested(&trying_to_raise);
        assert_eq!(clamped_ios.additional_unique_policy_servers, 8);
        assert_eq!(clamped_ios.reachable_policy_groups, 4);
        assert_eq!(clamped_ios.members_per_reachable_group, 4);
        assert_eq!(clamped_ios.additional_physical_endpoints, Some(24));
        assert_eq!(clamped_ios.simultaneous_probes_session, 2);
        assert_eq!(clamped_ios.simultaneous_probes_per_host_key, 2);
        assert_eq!(clamped_ios.effective_route_model_bytes, 2 << 20);
        assert_eq!(clamped_ios.final_config_bytes, 1 << 20);
        assert_eq!(clamped_ios.final_outbounds, 32);
        assert_eq!(clamped_ios.input_bytes, Some(768 << 10));
        assert_eq!(clamped_ios.rule_set_bytes, Some(1 << 20));
    }

    #[test]
    fn exact_n_minus_1_n_and_n_plus_1_boundaries_across_all_device_classes_and_dimensions() {
        for device in ALL_DEVICES {
            let limits = PolicyBudgetLimits::for_device_class(device, true);

            // 1. additionalUniquePolicyServers: N-1, N, N+1
            let n = limits.additional_unique_policy_servers;
            for (count, ok) in [(n - 1, true), (n, true), (n + 1, false)] {
                let mut req = PolicyBudgetRequest::new(device, true);
                req.direct_policy_servers =
                    (0..count).map(|i| srv("s1", &format!("n-{i}"))).collect();
                if ok {
                    let resp = admit_policy_budget(&req).unwrap();
                    assert_eq!(resp.counts.additional_unique_policy_servers, count);
                } else {
                    assert_rejected(
                        &req,
                        BudgetDimension::AdditionalUniquePolicyServers,
                        Some(count),
                        n,
                        false,
                    );
                }
            }

            // 2. reachablePolicyGroups: N-1, N, N+1 (reusing 1 server so server cap is not hit)
            let n = limits.reachable_policy_groups;
            for (count, ok) in [(n - 1, true), (n, true), (n + 1, false)] {
                let mut req = PolicyBudgetRequest::new(device, true);
                req.reachable_groups = (0..count)
                    .map(|i| ReachablePolicyGroupInput {
                        group_id: format!("g-{i}"),
                        members: vec![srv("s1", "shared")],
                    })
                    .collect();
                if ok {
                    let resp = admit_policy_budget(&req).unwrap();
                    assert_eq!(resp.counts.reachable_policy_groups, count);
                } else {
                    assert_rejected(
                        &req,
                        BudgetDimension::ReachablePolicyGroups,
                        Some(count),
                        n,
                        false,
                    );
                }
            }

            // 3. membersPerReachableGroup: N-1, N, N+1 (never truncates group!)
            let n = limits.members_per_reachable_group;
            for (count, ok) in [(n - 1, true), (n, true), (n + 1, false)] {
                let mut req = PolicyBudgetRequest::new(device, true);
                req.reachable_groups = vec![ReachablePolicyGroupInput {
                    group_id: "g-only".into(),
                    members: (0..count).map(|i| srv("s1", &format!("m-{i}"))).collect(),
                }];
                if ok {
                    let resp = admit_policy_budget(&req).unwrap();
                    assert_eq!(resp.counts.max_members_per_reachable_group, count);
                } else {
                    assert_rejected(
                        &req,
                        BudgetDimension::MembersPerReachableGroup,
                        Some(count),
                        n,
                        false,
                    );
                }
            }

            // 4. additionalPhysicalEndpoints: N-1, N, N+1
            let n = limits.additional_physical_endpoints.unwrap();
            for (count, ok) in [(n - 1, true), (n, true), (n + 1, false)] {
                let mut req = PolicyBudgetRequest::new(device, true);
                req.required_additional_physical_endpoints = count;
                if ok {
                    let resp = admit_policy_budget(&req).unwrap();
                    assert_eq!(resp.counts.additional_physical_endpoints, count);
                } else {
                    assert_rejected(
                        &req,
                        BudgetDimension::AdditionalPhysicalEndpoints,
                        Some(count),
                        n,
                        false,
                    );
                }
            }

            // 5. simultaneousProbesSession: N-1, N, N+1
            let n = limits.simultaneous_probes_session;
            for (count, ok) in [(n - 1, true), (n, true), (n + 1, false)] {
                let mut req = PolicyBudgetRequest::new(device, true);
                req.probes = Some(ProbeBudgetInput {
                    simultaneous_session: Some(count),
                    host_key_probes: vec![],
                });
                if ok {
                    let resp = admit_policy_budget(&req).unwrap();
                    assert_eq!(resp.counts.simultaneous_probes_session, count);
                } else {
                    assert_rejected(
                        &req,
                        BudgetDimension::SimultaneousProbesSession,
                        Some(count),
                        n,
                        false,
                    );
                }
            }

            // 6. simultaneousProbesPerHostKey: N-1 (1), N (2), N+1 (3) with overlapping host/SNI keys
            let n = limits.simultaneous_probes_per_host_key;
            assert_eq!(n, 2);
            for (second, ok) in [(0, true), (1, true), (2, false)] {
                let mut req = PolicyBudgetRequest::new(device, true);
                req.probes = Some(ProbeBudgetInput {
                    simultaneous_session: Some(1 + second),
                    host_key_probes: vec![
                        HostKeyProbeDemand {
                            host_key: "Edge.Example.COM".into(),
                            simultaneous: 1,
                        },
                        HostKeyProbeDemand {
                            host_key: "edge.example.com.".into(),
                            simultaneous: second,
                        },
                    ],
                });
                if ok {
                    let resp = admit_policy_budget(&req).unwrap();
                    assert_eq!(resp.counts.max_simultaneous_probes_per_host_key, 1 + second);
                } else {
                    assert_rejected(
                        &req,
                        BudgetDimension::SimultaneousProbesPerHostKey,
                        Some(1 + second),
                        n,
                        false,
                    );
                }
            }

            // Overlapping IPv6 host key normalization ([2001:0DB8::1] == 2001:db8::1).
            let mut ipv6_req = PolicyBudgetRequest::new(device, true);
            ipv6_req.probes = Some(ProbeBudgetInput {
                simultaneous_session: Some(3),
                host_key_probes: vec![
                    HostKeyProbeDemand {
                        host_key: "[2001:0DB8::1]".into(),
                        simultaneous: 2,
                    },
                    HostKeyProbeDemand {
                        host_key: "2001:db8::1".into(),
                        simultaneous: 1,
                    },
                ],
            });
            assert_rejected(
                &ipv6_req,
                BudgetDimension::SimultaneousProbesPerHostKey,
                Some(3),
                2,
                false,
            );

            // 7. effectiveRouteModelBytes: N-1, N, N+1
            let n = limits.effective_route_model_bytes;
            for (bytes, ok) in [(n - 1, true), (n, true), (n + 1, false)] {
                let mut req = PolicyBudgetRequest::new(device, true);
                req.effective_route_model =
                    Some(BudgetInput::owned(BudgetPayload::measured(bytes)));
                if !ok {
                    assert_rejected(
                        &req,
                        BudgetDimension::EffectiveRouteModelBytes,
                        Some(bytes),
                        n,
                        false,
                    );
                } else if device == DeviceClass::Ios {
                    // On iOS active policy, 2 MiB - 1 / 2 MiB pass effectiveRouteModelBytes (2 MiB)
                    // and then hit the narrower 768 KiB inputBytes budget!
                    assert_rejected(
                        &req,
                        BudgetDimension::InputBytes,
                        Some(bytes),
                        768 * 1024,
                        false,
                    );
                } else {
                    let resp = admit_policy_budget(&req).unwrap();
                    assert_eq!(resp.counts.effective_route_model_bytes, bytes);
                }
            }

            // 8. finalConfigBytes: N-1, N, N+1
            let n = limits.final_config_bytes;
            for (bytes, ok) in [(n - 1, true), (n, true), (n + 1, false)] {
                let mut req = PolicyBudgetRequest::new(device, true);
                req.base_config = Some(BudgetPayload::measured(bytes));
                req.base_outbounds = Some(1);
                if ok {
                    let resp = admit_policy_budget(&req).unwrap();
                    assert_eq!(resp.counts.final_config_bytes, bytes);
                } else {
                    assert_rejected(
                        &req,
                        BudgetDimension::FinalConfigBytes,
                        Some(bytes),
                        n,
                        false,
                    );
                }
            }

            // 9. finalOutbounds: N-1, N, N+1
            let n = limits.final_outbounds;
            for (count, ok) in [(n - 1, true), (n, true), (n + 1, false)] {
                let mut req = PolicyBudgetRequest::new(device, true);
                req.base_outbounds = Some(count);
                if ok {
                    let resp = admit_policy_budget(&req).unwrap();
                    assert_eq!(resp.counts.final_outbounds, count);
                } else {
                    assert_rejected(&req, BudgetDimension::FinalOutbounds, Some(count), n, false);
                }
            }
        }

        // 10. iOS 768 KiB inputBytes boundary: N-1, N, N+1 (while non-iOS allows 10 MiB inputs).
        let cap = 768 * 1024;
        for (bytes, ok) in [(cap - 1, true), (cap, true), (cap + 1, false)] {
            let mut req = PolicyBudgetRequest::new(DeviceClass::Ios, true);
            req.primary_config = Some(BudgetInput::owned(BudgetPayload::measured(100 * 1024)));
            req.effective_route_model = Some(BudgetInput::owned(BudgetPayload::measured(
                bytes - 100 * 1024,
            )));
            if ok {
                let resp = admit_policy_budget(&req).unwrap();
                assert_eq!(resp.counts.input_bytes, bytes);
            } else {
                assert_rejected(&req, BudgetDimension::InputBytes, Some(bytes), cap, false);
            }
        }

        // Desktop/Android/CLI admit an 8 MiB route model + 2 MiB extra configs = 10 MiB total inputs.
        for device in [DeviceClass::Android, DeviceClass::Desktop, DeviceClass::Cli] {
            let mut req = PolicyBudgetRequest::new(device, true);
            req.primary_config = Some(BudgetInput::owned(BudgetPayload::measured(512 * 1024)));
            req.effective_route_model =
                Some(BudgetInput::owned(BudgetPayload::measured(8 * 1024 * 1024)));
            req.extra_configs
                .push(BudgetInput::owned(BudgetPayload::measured(2 * 1024 * 1024)));
            let resp = admit_policy_budget(&req).unwrap();
            assert_eq!(
                resp.counts.input_bytes,
                (512 * 1024) + (8 * 1024 * 1024) + (2 * 1024 * 1024)
            );
        }
    }

    #[test]
    fn route_model_v2_device_class_byte_boundaries_exact() {
        let make_model_of_size = |target_bytes: usize| -> RouteModelV2 {
            let mut model = RouteModelV2 {
                version: 2,
                rules: vec![EffectiveRuleV2 {
                    id: "r1".into(),
                    target: EffectiveTarget::Proxy,
                    domains: vec![],
                    ips: vec![],
                    origin: EffectiveRouteOrigin::Custom { index: 0 },
                }],
                dns_servers: vec!["1.1.1.1".into()],
                static_hosts: BTreeMap::new(),
                fallback_action: Some(RouteAction::Proxy),
                domain_strategy: None,
                fake_dns: false,
                dns_policy: None,
            };
            let base_bytes = model.encoded_json_bytes().unwrap() as usize;
            let suffix = ".example";
            let body = "a".repeat(480);
            // Each entry `"domain:k00000.<480 a's>.example"` is 502 bytes + 2 quotes + 1 comma
            // (first entry omits comma, so measure once after pushing all bulk items).
            let approx_step = 7 + 7 + 480 + suffix.len() + 3;
            let count = (target_bytes - base_bytes - 200) / approx_step;
            model.rules[0].domains.reserve(count + 1);
            for idx in 0..count {
                model.rules[0]
                    .domains
                    .push(format!("domain:k{idx:05}.{body}{suffix}"));
            }
            let current = model.encoded_json_bytes().unwrap() as usize;
            let rem = target_bytes - current;
            // Adding one final item `"domain:<pad>.test"` inside a non-empty array adds `,` + `""` + len.
            let prefix = "domain:";
            let end = ".test";
            let pad_len = rem - 3 - prefix.len() - end.len();
            model.rules[0]
                .domains
                .push(format!("{prefix}{}{end}", "b".repeat(pad_len)));
            assert_eq!(model.encoded_json_bytes().unwrap() as usize, target_bytes);
            model
        };

        let ios_cap = 2 * 1024 * 1024;
        let at_cap = make_model_of_size(ios_cap);
        let over_cap = make_model_of_size(ios_cap + 1);

        // Exactly 2 MiB passes on iOS active policy, 2 MiB + 1 fails on iOS active policy
        // but still passes on Android/Desktop/CLI AND on legacy iOS (`policy_active = false`).
        assert!(
            at_cap
                .validate_for_device_class(DeviceClass::Ios, true)
                .is_ok()
        );
        assert_eq!(
            check_route_model_v2_budget(&at_cap, DeviceClass::Ios, true).unwrap(),
            ios_cap as u64
        );
        assert_eq!(
            over_cap.validate_for_device_class(DeviceClass::Ios, true),
            Err(PolicyError::LimitExceeded {
                field: "effectiveRouteModelBytes",
                actual: ios_cap + 1,
                max: ios_cap,
            })
        );
        assert_eq!(
            check_route_model_v2_budget(&over_cap, DeviceClass::Ios, true),
            Err(BudgetError::Exceeded {
                dimension: BudgetDimension::EffectiveRouteModelBytes,
                actual: (ios_cap + 1) as u64,
                allowed: ios_cap as u64,
            })
        );
        assert!(
            over_cap
                .validate_for_device_class(DeviceClass::Ios, false)
                .is_ok()
        );
        assert!(
            over_cap
                .validate_for_device_class(DeviceClass::Android, true)
                .is_ok()
        );
        assert!(
            over_cap
                .validate_for_device_class(DeviceClass::Desktop, true)
                .is_ok()
        );
        assert!(
            over_cap
                .validate_for_device_class(DeviceClass::Cli, true)
                .is_ok()
        );
    }

    #[test]
    fn checked_arithmetic_overflows_fail_closed_across_helpers_and_admission() {
        // Direct checked helpers fail closed on u64 & usize overflow (never wrap or saturate).
        assert_eq!(
            checked_add_budget(u64::MAX, 1, BudgetDimension::InputBytes, 768 << 10),
            Err(BudgetError::Overflow {
                dimension: BudgetDimension::InputBytes,
                allowed: 768 << 10,
            })
        );
        assert_eq!(
            checked_add_within(
                u64::MAX - 5,
                10,
                u64::MAX,
                BudgetDimension::FinalConfigBytes
            ),
            Err(BudgetError::Overflow {
                dimension: BudgetDimension::FinalConfigBytes,
                allowed: u64::MAX,
            })
        );
        assert_eq!(
            checked_mul_budget(
                (u64::MAX / 2) + 1,
                2,
                BudgetDimension::AdditionalPhysicalEndpoints,
                256
            ),
            Err(BudgetError::Overflow {
                dimension: BudgetDimension::AdditionalPhysicalEndpoints,
                allowed: 256,
            })
        );
        assert_eq!(
            checked_mul_within(u64::MAX, 2, u64::MAX, BudgetDimension::FinalOutbounds),
            Err(BudgetError::Overflow {
                dimension: BudgetDimension::FinalOutbounds,
                allowed: u64::MAX,
            })
        );
        // Would have silently passed under `saturating_add(added) > limit` when limit == usize::MAX!
        assert_eq!(
            checked_add_serialized_json_bytes(
                usize::MAX,
                &json!({}),
                usize::MAX,
                BudgetDimension::RuleSetBytes,
            ),
            Err(BudgetError::Overflow {
                dimension: BudgetDimension::RuleSetBytes,
                allowed: usize::MAX as u64,
            })
        );
        assert_eq!(
            checked_add_serialized_json_bytes(
                usize::MAX - 1,
                &json!({}),
                usize::MAX,
                BudgetDimension::RuleSetBytes,
            ),
            Err(BudgetError::Overflow {
                dimension: BudgetDimension::RuleSetBytes,
                allowed: usize::MAX as u64,
            })
        );

        // Required inputBytes overflow fails closed on BOTH iOS and Desktop (even where input cap is None).
        for (device, expected_allowed) in [
            (DeviceClass::Ios, 768 * 1024),
            (DeviceClass::Desktop, u64::MAX),
        ] {
            let mut req = PolicyBudgetRequest::new(device, true);
            req.primary_config = Some(BudgetInput::owned(BudgetPayload::measured(u64::MAX - 4)));
            req.extra_configs
                .push(BudgetInput::owned(BudgetPayload::measured(10)));
            assert_rejected(
                &req,
                BudgetDimension::InputBytes,
                None,
                expected_allowed,
                true,
            );
        }

        // Required finalConfigBytes overflow fails closed.
        let mut req_cfg = PolicyBudgetRequest::new(DeviceClass::Android, true);
        req_cfg.base_config = Some(BudgetPayload::measured(u64::MAX));
        req_cfg.base_outbounds = Some(1);
        req_cfg.helpers.push(BudgetHelper {
            kind: BudgetHelperKind::Dns,
            outbounds: Some(1),
            payload: Some(BudgetPayload::measured(1)),
            ..BudgetHelper::default()
        });
        assert_rejected(
            &req_cfg,
            BudgetDimension::FinalConfigBytes,
            None,
            8 * 1024 * 1024,
            true,
        );

        // Required finalOutbounds overflow fails closed across count-only helpers,
        // materialized helpers, and materialized policy servers with the device ceiling (32 on iOS).
        let mut req_ob = PolicyBudgetRequest::new(DeviceClass::Ios, true);
        req_ob.base_outbounds = Some(u64::MAX);
        req_ob.helpers.push(BudgetHelper {
            kind: BudgetHelperKind::PerApp,
            outbounds: Some(1),
            ..BudgetHelper::default()
        });
        assert_rejected(&req_ob, BudgetDimension::FinalOutbounds, None, 32, true);

        let mut req_ob_mat_helper = PolicyBudgetRequest::new(DeviceClass::Ios, true);
        req_ob_mat_helper.base_outbounds = Some(u64::MAX);
        req_ob_mat_helper.helpers.push(BudgetHelper {
            kind: BudgetHelperKind::Dns,
            payload: Some(BudgetPayload::from_json(json!({"tag": "dns-h1"}))),
            ..BudgetHelper::default()
        });
        assert_rejected(
            &req_ob_mat_helper,
            BudgetDimension::FinalOutbounds,
            None,
            32,
            true,
        );
        // Verify identical device ceiling via live FFI too.
        let (ffi_status, ffi_reply) = ffi_budget(json!({
            "policyVersion": 1,
            "deviceClass": "ios",
            "policyActive": true,
            "baseOutbounds": u64::MAX,
            "helpers": [{
                "kind": "dns",
                "payload": {"kind": "json", "value": {"tag": "dns-h1"}}
            }]
        }));
        assert_eq!(ffi_status, ELARNI_STATUS_OK);
        assert_eq!(ffi_reply["admitted"], false);
        assert_eq!(ffi_reply["code"], "policy_budget_exceeded");
        assert_eq!(ffi_reply["rejected"]["dimension"], "finalOutbounds");
        assert_eq!(ffi_reply["rejected"]["allowed"], 32);
        assert_eq!(ffi_reply["rejected"]["overflow"], true);

        let mut req_ob_mat_server = PolicyBudgetRequest::new(DeviceClass::Ios, true);
        req_ob_mat_server.base_outbounds = Some(u64::MAX);
        req_ob_mat_server
            .policy_servers
            .push(PolicyServerBudgetItem {
                server: srv("s1", "n1"),
                config: None,
                physical_endpoints: 1,
                outbounds: None,
                compiled_outbound: Some(BudgetPayload::from_json(json!({"tag": "srv-1"}))),
            });
        assert_rejected(
            &req_ob_mat_server,
            BudgetDimension::FinalOutbounds,
            None,
            32,
            true,
        );

        // Required additionalPhysicalEndpoints overflow fails closed.
        let mut req_ep = PolicyBudgetRequest::new(DeviceClass::Cli, true);
        req_ep.required_additional_physical_endpoints = u64::MAX;
        req_ep.helpers.push(BudgetHelper {
            kind: BudgetHelperKind::Platform,
            physical_endpoints: 1,
            ..BudgetHelper::default()
        });
        assert_rejected(
            &req_ep,
            BudgetDimension::AdditionalPhysicalEndpoints,
            None,
            256,
            true,
        );

        // Overlapping probe host/SNI key sum overflow fails closed.
        let mut req_probe = PolicyBudgetRequest::new(DeviceClass::Desktop, true);
        req_probe.probes = Some(ProbeBudgetInput {
            simultaneous_session: None,
            host_key_probes: vec![
                HostKeyProbeDemand {
                    host_key: "sni.example.com".into(),
                    simultaneous: u64::MAX,
                },
                HostKeyProbeDemand {
                    host_key: "SNI.EXAMPLE.COM".into(),
                    simultaneous: 1,
                },
            ],
        });
        assert_rejected(
            &req_probe,
            BudgetDimension::SimultaneousProbesPerHostKey,
            None,
            2,
            true,
        );

        // Optional Recovery candidate overflows exclude ONLY that candidate without rejecting required config.
        let mut req_cand_ovf = PolicyBudgetRequest::new(DeviceClass::Desktop, true);
        req_cand_ovf.primary_config = Some(BudgetInput::owned(BudgetPayload::measured(100)));
        req_cand_ovf.base_config = Some(BudgetPayload::measured(1_000));
        req_cand_ovf.base_outbounds = Some(3);
        req_cand_ovf.required_additional_physical_endpoints = 2;
        req_cand_ovf.recovery_candidates = vec![
            RecoveryCandidateBudgetInput {
                config_input: Some(BudgetInput::owned(BudgetPayload::measured(u64::MAX))),
                ..Default::default()
            },
            RecoveryCandidateBudgetInput {
                outbounds: Some(u64::MAX),
                ..Default::default()
            },
            RecoveryCandidateBudgetInput {
                outbounds: Some(1),
                outbound_payload: Some(BudgetPayload::measured(u64::MAX)),
                ..Default::default()
            },
            RecoveryCandidateBudgetInput {
                additional_physical_endpoints: u64::MAX,
                ..Default::default()
            },
            RecoveryCandidateBudgetInput {
                outbounds: Some(1),
                outbound_payload: Some(BudgetPayload::measured(500)),
                additional_physical_endpoints: 1,
                ..Default::default()
            },
        ];
        let resp = admit_policy_budget(&req_cand_ovf).unwrap();
        assert_eq!(resp.admitted_recovery_candidates, vec![4]);
        assert_eq!(resp.left_out.len(), 4);
        assert_eq!(
            (
                resp.left_out[0].candidate,
                resp.left_out[0].reason,
                resp.left_out[0].dimension,
                resp.left_out[0].actual,
                resp.left_out[0].overflow
            ),
            (
                0,
                BudgetLeftOutReason::Budget,
                BudgetDimension::InputBytes,
                None,
                true
            )
        );
        assert_eq!(
            (
                resp.left_out[1].dimension,
                resp.left_out[1].actual,
                resp.left_out[1].overflow
            ),
            (BudgetDimension::FinalOutbounds, None, true)
        );
        assert_eq!(
            (
                resp.left_out[2].dimension,
                resp.left_out[2].actual,
                resp.left_out[2].overflow
            ),
            (BudgetDimension::FinalConfigBytes, None, true)
        );
        assert_eq!(
            (
                resp.left_out[3].dimension,
                resp.left_out[3].actual,
                resp.left_out[3].overflow
            ),
            (BudgetDimension::AdditionalPhysicalEndpoints, None, true)
        );
    }

    #[test]
    fn repeated_policy_server_refs_vs_separate_recovery_helpers_and_shared_storage() {
        // 1. Repeated references to the same policy servers across custom rules & groups count once;
        //    unreferenced catalog groups do NOT consume reachable budget.
        let s1 = srv("sub-a", "node-1");
        let s2 = srv("sub-a", "node-2");
        let s3 = srv("sub-b", "node-3");
        let unused_srv = srv("sub-c", "unused");
        let catalog = PolicyCatalogContext::from_nodes_and_groups(
            [
                (s1.clone(), CatalogNode::default()),
                (s2.clone(), CatalogNode::default()),
                (s3.clone(), CatalogNode::default()),
                (unused_srv.clone(), CatalogNode::default()),
            ],
            vec![
                PolicyGroup {
                    id: "g-1".into(),
                    name: "Media".into(),
                    strategy: PolicyGroupStrategy::Fallback,
                    members: vec![
                        PolicyGroupMember {
                            id: "m1".into(),
                            server: s1.clone(),
                        },
                        PolicyGroupMember {
                            id: "m2".into(),
                            server: s2.clone(),
                        },
                    ],
                    selected_member_id: None,
                    blocked_reason: None,
                },
                PolicyGroup {
                    id: "g-2".into(),
                    name: "Office".into(),
                    strategy: PolicyGroupStrategy::UrlTest,
                    members: vec![
                        PolicyGroupMember {
                            id: "m3".into(),
                            server: s1.clone(),
                        },
                        PolicyGroupMember {
                            id: "m4".into(),
                            server: s3.clone(),
                        },
                    ],
                    selected_member_id: None,
                    blocked_reason: None,
                },
                PolicyGroup {
                    id: "g-inactive".into(),
                    name: "Inactive".into(),
                    strategy: PolicyGroupStrategy::Fallback,
                    members: vec![PolicyGroupMember {
                        id: "m5".into(),
                        server: unused_srv,
                    }],
                    selected_member_id: None,
                    blocked_reason: None,
                },
            ],
            ValidationMode::UserEdit,
        )
        .unwrap();

        let policy = RoutingPolicy {
            version: 1,
            rules: vec![
                PolicyRule::Builtin {
                    action: RouteAction::Block,
                },
                PolicyRule::Custom {
                    id: "r1".into(),
                    domains: vec!["domain:a.example".into()],
                    ips: vec![],
                    target: PolicyTarget::Server { server: s1.clone() },
                },
                PolicyRule::Custom {
                    id: "r2".into(),
                    domains: vec!["domain:b.example".into()],
                    ips: vec![],
                    target: PolicyTarget::Server { server: s1.clone() },
                },
                PolicyRule::Custom {
                    id: "r3".into(),
                    domains: vec!["domain:c.example".into()],
                    ips: vec![],
                    target: PolicyTarget::Group {
                        group_id: "g-1".into(),
                    },
                },
                PolicyRule::Custom {
                    id: "r4".into(),
                    domains: vec!["domain:d.example".into()],
                    ips: vec![],
                    target: PolicyTarget::Group {
                        group_id: "g-2".into(),
                    },
                },
                PolicyRule::Builtin {
                    action: RouteAction::Proxy,
                },
                PolicyRule::Builtin {
                    action: RouteAction::Direct,
                },
            ],
        };

        let (direct_servers, reachable_groups) =
            preflight_from_policy(&policy, &catalog, &BTreeMap::new()).unwrap();
        assert_eq!(direct_servers.len(), 2); // repeated s1
        assert_eq!(reachable_groups.len(), 2); // g-inactive excluded

        // F1: Separate Per-App, DNS, PolicyBlock, and Recovery outbounds count separately toward
        // finalOutbounds even when the same server s1 is already a policy server.
        // Shared storage uses materialized JSON so SHA-256 content identity is verified.
        let cfg_s1_json = json!({"tag": "s1", "pad": "s".repeat(9_970)});
        let cfg_s1_len = serde_json::to_vec(&cfg_s1_json).unwrap().len() as u64;
        let primary_cfg_json = json!({"tag": "primary", "pad": "p".repeat(49_960)});
        let primary_cfg_len = serde_json::to_vec(&primary_cfg_json).unwrap().len() as u64;
        let rm_primary_json = json!({"version": 2, "rules": [], "pad": "r".repeat(299_950)});
        let rm_primary_len = serde_json::to_vec(&rm_primary_json).unwrap().len() as u64;

        let mut req = PolicyBudgetRequest::new(DeviceClass::Ios, true);
        req.direct_policy_servers = direct_servers;
        req.reachable_groups = reachable_groups;
        req.policy_servers = vec![
            PolicyServerBudgetItem {
                server: s1,
                config: Some(BudgetInput::shared(
                    "cfg-s1",
                    BudgetPayload::from_json(cfg_s1_json.clone()),
                )),
                physical_endpoints: 2,
                outbounds: Some(1),
                compiled_outbound: Some(BudgetPayload::measured(2_000)),
            },
            PolicyServerBudgetItem {
                server: s2,
                config: Some(BudgetInput::owned(BudgetPayload::measured(10_000))),
                physical_endpoints: 1,
                outbounds: Some(1),
                compiled_outbound: Some(BudgetPayload::measured(2_000)),
            },
            PolicyServerBudgetItem {
                server: s3,
                config: Some(BudgetInput::owned(BudgetPayload::measured(10_000))),
                physical_endpoints: 1,
                outbounds: Some(1),
                compiled_outbound: Some(BudgetPayload::measured(2_000)),
            },
        ];
        req.base_outbounds = Some(3); // primary + freedom + blackhole
        req.base_config = Some(BudgetPayload::measured(20_000));
        req.primary_config = Some(BudgetInput::shared(
            "cfg-primary",
            BudgetPayload::from_json(primary_cfg_json),
        ));
        req.effective_route_model = Some(BudgetInput::shared(
            "rm-primary",
            BudgetPayload::from_json(rm_primary_json.clone()),
        ));
        req.helpers = vec![
            BudgetHelper {
                kind: BudgetHelperKind::Dns,
                outbounds: Some(1),
                physical_endpoints: 0,
                section_key: None,
                payload: Some(BudgetPayload::measured(1_500)),
                input: None,
            },
            BudgetHelper {
                kind: BudgetHelperKind::PerApp,
                outbounds: Some(1),
                physical_endpoints: 1,
                section_key: None,
                payload: Some(BudgetPayload::measured(2_000)),
                // Truly shares storage with cfg-s1 (identical SHA-256) -> 0 additional input bytes!
                input: Some(BudgetInput::shared(
                    "cfg-s1",
                    BudgetPayload::from_json(cfg_s1_json),
                )),
            },
            BudgetHelper {
                kind: BudgetHelperKind::PolicyBlock,
                outbounds: Some(1),
                physical_endpoints: 0,
                section_key: None,
                payload: Some(BudgetPayload::measured(500)),
                input: None,
            },
        ];
        // Recovery candidate 0: intentionally separate Recovery instance (counts +1 outbound,
        // +1 endpoint, +2_500 + 1 comma final bytes), genuinely shares primary route model
        // `rm-primary` (0 additional input bytes), and has its own config copy (10_000 bytes).
        req.recovery_candidates.push(RecoveryCandidateBudgetInput {
            id: Some("rec-0".into()),
            config_input: Some(BudgetInput::owned(BudgetPayload::measured(10_000))),
            route_model_input: Some(BudgetInput::shared(
                "rm-primary",
                BudgetPayload::from_json(rm_primary_json),
            )),
            outbounds: Some(1),
            additional_physical_endpoints: 1,
            outbound_payload: Some(BudgetPayload::measured(2_500)),
            ..Default::default()
        });

        let resp = admit_policy_budget(&req).unwrap();
        assert_eq!(resp.counts.additional_unique_policy_servers, 3);
        assert_eq!(resp.counts.reachable_policy_groups, 2);
        assert_eq!(resp.counts.max_members_per_reachable_group, 2);
        // 3 base + 3 policy servers + 3 helpers (DNS, PerApp, PolicyBlock) + 1 separate Recovery = 10
        assert_eq!(resp.counts.final_outbounds, 10);
        // (2 + 1 + 1) policy servers + 1 PerApp helper + 1 Recovery = 6
        assert_eq!(resp.counts.additional_physical_endpoints, 6);
        assert_eq!(
            resp.counts.input_bytes,
            primary_cfg_len + rm_primary_len + cfg_s1_len + 10_000 + 10_000 + 10_000
        );
        // 20_000 base + 7 inserted outbounds (6_000 + 4_000 + 2_500) + 7 array commas = 32_507
        assert_eq!(resp.counts.final_config_bytes, 32_507);
        assert_eq!(resp.admitted_recovery_candidates, vec![0]);
        assert!(resp.left_out.is_empty());

        // 2. Shared storage vs distinct copies under iOS 768 KiB input budget:
        //    Two distinct 400 KiB copies with identical content (shared_storage_id: None)
        //    MUST count separately (800 KiB > 768 KiB -> rejected!).
        let blob = json!({"pad": "x".repeat(400 * 1024)});
        let mut distinct_req = PolicyBudgetRequest::new(DeviceClass::Ios, true);
        distinct_req.primary_config =
            Some(BudgetInput::owned(BudgetPayload::from_json(blob.clone())));
        distinct_req.effective_route_model =
            Some(BudgetInput::owned(BudgetPayload::from_json(blob.clone())));
        let single_len = serde_json::to_vec(&blob).unwrap().len() as u64;
        assert_rejected(
            &distinct_req,
            BudgetDimension::InputBytes,
            Some(single_len * 2),
            768 * 1024,
            false,
        );

        //    Two references with the SAME explicit sharedStorageId and identical JSON count ONCE.
        let mut shared_req = PolicyBudgetRequest::new(DeviceClass::Ios, true);
        shared_req.primary_config = Some(BudgetInput::shared(
            "same-blob",
            BudgetPayload::from_json(blob.clone()),
        ));
        shared_req.effective_route_model = Some(BudgetInput::shared(
            "same-blob",
            BudgetPayload::from_json(blob),
        ));
        let shared_resp = admit_policy_budget(&shared_req).unwrap();
        assert_eq!(shared_resp.counts.input_bytes, single_len);

        // 3. Mismatched JSON sizes under the same sharedStorageId fail closed as PolicyInvalid.
        let mut mismatch_req = PolicyBudgetRequest::new(DeviceClass::Ios, true);
        mismatch_req.primary_config = Some(BudgetInput::shared(
            "same-id",
            BudgetPayload::from_json(json!({"a": "1"})),
        ));
        mismatch_req.extra_configs.push(BudgetInput::shared(
            "same-id",
            BudgetPayload::from_json(json!({"a": "12"})),
        ));
        assert_eq!(
            evaluate_policy_budget(&mismatch_req),
            Err(PolicyError::InvalidField("sharedStorageId"))
        );

        // 4. Transactional rollback of rejected optional candidate's sharedStorageId:
        //    Candidate 0 introduces "cand-rm" (~500 KiB) + 300 KiB config > 768 KiB -> left out.
        //    Candidate 1 ALSO references "cand-rm" + 200 KiB config <= 768 KiB ->
        //    MUST pay the full ~500 KiB for "cand-rm" (not 0 from rejected candidate 0!),
        //    and candidate 2 referencing "cand-rm" + 50 KiB config pays 0 for "cand-rm"!
        let cand_rm_json = json!({"pad": "m".repeat(500 * 1024 - 10)});
        let cand_rm_len = serde_json::to_vec(&cand_rm_json).unwrap().len() as u64;
        let mut rollback_req = PolicyBudgetRequest::new(DeviceClass::Ios, true);
        rollback_req.recovery_candidates = vec![
            RecoveryCandidateBudgetInput {
                config_input: Some(BudgetInput::owned(BudgetPayload::measured(300 * 1024))),
                route_model_input: Some(BudgetInput::shared(
                    "cand-rm",
                    BudgetPayload::from_json(cand_rm_json.clone()),
                )),
                ..Default::default()
            },
            RecoveryCandidateBudgetInput {
                config_input: Some(BudgetInput::owned(BudgetPayload::measured(200 * 1024))),
                route_model_input: Some(BudgetInput::shared(
                    "cand-rm",
                    BudgetPayload::from_json(cand_rm_json.clone()),
                )),
                ..Default::default()
            },
            RecoveryCandidateBudgetInput {
                config_input: Some(BudgetInput::owned(BudgetPayload::measured(50 * 1024))),
                route_model_input: Some(BudgetInput::shared(
                    "cand-rm",
                    BudgetPayload::from_json(cand_rm_json),
                )),
                ..Default::default()
            },
        ];
        let rb_resp = admit_policy_budget(&rollback_req).unwrap();
        assert_eq!(rb_resp.admitted_recovery_candidates, vec![1, 2]);
        assert_eq!(rb_resp.left_out.len(), 1);
        assert_eq!(rb_resp.left_out[0].candidate, 0);
        assert_eq!(rb_resp.left_out[0].dimension, BudgetDimension::InputBytes);
        assert_eq!(rb_resp.left_out[0].actual, Some(300 * 1024 + cand_rm_len));
        assert_eq!(rb_resp.counts.input_bytes, 250 * 1024 + cand_rm_len);
    }

    #[test]
    fn nested_json_escaping_catches_serialized_expansion_missed_by_raw_lengths() {
        // Control byte `\x01` has raw len 1, but serializes in JSON as `\u0001` (6 bytes!).
        // Quotes `"` and backslashes `\` expand 1 -> 2 bytes (`\"`, `\\`).
        let ios_config_cap = 1024 * 1024; // 1 MiB

        // 200 KiB of `\x01` has raw len 204_800 (< 1 MiB) yet serializes to 1_228_800+ bytes (> 1 MiB)!
        let raw_ctrl = "\u{0001}".repeat(200 * 1024);
        assert!(raw_ctrl.len() < ios_config_cap);
        let cfg_value = json!({
            "outbounds": [{"tag": "proxy", "protocol": "freedom", "settings": {"note": raw_ctrl}}]
        });
        let exact_bytes = serde_json::to_vec(&cfg_value).unwrap().len() as u64;
        assert_eq!(serialized_json_len(&cfg_value).unwrap(), exact_bytes);
        assert!(exact_bytes > ios_config_cap as u64);

        let mut req = PolicyBudgetRequest::new(DeviceClass::Ios, true);
        req.base_config = Some(BudgetPayload::from_json(cfg_value.clone()));
        assert_rejected(
            &req,
            BudgetDimension::FinalConfigBytes,
            Some(exact_bytes),
            ios_config_cap as u64,
            false,
        );
        assert_eq!(
            check_final_xray_config_budget(&cfg_value, &DeviceClass::Ios.policy_limits()),
            Err(BudgetError::Exceeded {
                dimension: BudgetDimension::FinalConfigBytes,
                actual: exact_bytes,
                allowed: ios_config_cap as u64,
            })
        );

        // Nested JSON string (`JsonString` payload, e.g., an Xray JSON config object embedded as a
        // string): ~600 KiB valid JSON object containing `\"` and `\\` has raw len < 768 KiB yet
        // serializes as a JSON string to > 1 MiB (> 768 KiB iOS inputBytes)!
        let nested_quotes = json!({"pad": "\"\\".repeat(150 * 1024)}).to_string();
        assert!(nested_quotes.len() < 768 * 1024);
        let expected_escaped_len = serde_json::to_vec(&nested_quotes).unwrap().len() as u64;
        assert!(expected_escaped_len > 768 * 1024);
        assert_eq!(
            serialized_json_len(&nested_quotes).unwrap(),
            expected_escaped_len
        );

        let mut nested_req = PolicyBudgetRequest::new(DeviceClass::Ios, true);
        nested_req.primary_config = Some(BudgetInput::owned(BudgetPayload::from_json_string(
            nested_quotes.clone(),
        )));
        assert_rejected(
            &nested_req,
            BudgetDimension::InputBytes,
            Some(expected_escaped_len),
            768 * 1024,
            false,
        );

        // Also test `rule_sets.rs` checked serialized accounting with escaped characters in a
        // backup candidate's routing rules pushing serialized ruleSetBytes past the budget cap
        // even though raw string length is below the cap!
        // Each `regexp:` entry uses valid RE2 literals (`"` and `\\`) that double in JSON (`\"`, `\\\\`).
        let escaped_domains: Vec<String> = (0..30)
            .map(|i| format!("regexp:^k{i:03}{}$", "\"\\\\".repeat(100)))
            .collect();
        let raw_domains_len: usize = escaped_domains.iter().map(String::len).sum();
        let primary_routes: RouteModel = serde_json::from_value(json!({
            "rules": [{"action": "direct", "domains": ["full:one.test"], "ips": []}],
            "dnsServers": ["1.1.1.1"],
            "fallbackAction": "proxy"
        }))
        .unwrap();
        let backup_routes: RouteModel = serde_json::from_value(json!({
            "rules": [{"action": "direct", "domains": escaped_domains, "ips": []}],
            "dnsServers": ["9.9.9.9"],
            "fallbackAction": "proxy"
        }))
        .unwrap();
        let mut runtime = RuntimeOptions {
            failover_candidates: serde_json::from_value(json!([
                {"server": node("backup", "b.example.com"), "routes": backup_routes, "sameGeofiles": true}
            ]))
            .unwrap(),
            // First confirm the candidate compiles and stands in with a generous budget.
            failover_budget: Some(FailoverBudget {
                config_bytes: 8 << 20,
                outbounds: 1_024,
                rule_set_bytes: Some(raw_domains_len * 4),
            }),
            ..RuntimeOptions::default()
        };
        let admitted_compiled = compile_profile(
            json!({"outbounds": [node("proxy", "a.example.com")]}),
            Some(&primary_routes),
            1080,
            PacketBackend::XrayTun,
            1500,
            &runtime,
            None,
        )
        .unwrap();
        assert!(admitted_compiled.left_out.is_empty());

        // Now set ruleSetBytes strictly ABOVE raw string lengths + fixed JSON overhead (~11_500)
        // yet BELOW the actual JSON-escaped rule set length (~19_500+): checked serialized
        // accounting MUST reject with "budget".
        runtime.failover_budget = Some(FailoverBudget {
            config_bytes: 8 << 20,
            outbounds: 1_024,
            rule_set_bytes: Some(raw_domains_len + 3_000),
        });
        let compiled = compile_profile(
            json!({"outbounds": [node("proxy", "a.example.com")]}),
            Some(&primary_routes),
            1080,
            PacketBackend::XrayTun,
            1500,
            &runtime,
            None,
        )
        .unwrap();
        assert_eq!(compiled.left_out.len(), 1);
        assert_eq!(compiled.left_out[0].candidate, 0);
        assert_eq!(compiled.left_out[0].reason, "budget");
    }

    #[test]
    fn required_excess_rejects_whole_change_while_optional_recovery_candidates_filter_cleanly() {
        // 1. Required helper pushing iOS finalOutbounds from 32 -> 33 rejects the ENTIRE change
        //    (even when optional Recovery candidates are present; nothing is admitted or truncated).
        let mut req_fail = PolicyBudgetRequest::new(DeviceClass::Ios, true);
        req_fail.base_outbounds = Some(31);
        req_fail.helpers = vec![
            BudgetHelper {
                kind: BudgetHelperKind::Dns,
                outbounds: Some(1),
                ..Default::default()
            },
            BudgetHelper {
                kind: BudgetHelperKind::PerApp,
                outbounds: Some(1),
                ..Default::default()
            },
        ];
        req_fail.recovery_candidates = vec![RecoveryCandidateBudgetInput {
            outbounds: Some(1),
            ..Default::default()
        }];
        assert_rejected(
            &req_fail,
            BudgetDimension::FinalOutbounds,
            Some(33),
            32,
            false,
        );

        // 2. Required group with 5 members on iOS rejects the ENTIRE change with actual=5, allowed=4
        //    (never truncating the group to 4 members!).
        let mut group_fail = PolicyBudgetRequest::new(DeviceClass::Ios, true);
        group_fail.reachable_groups = vec![ReachablePolicyGroupInput {
            group_id: "g-oversized".into(),
            members: (0..5).map(|i| srv("s1", &format!("n-{i}"))).collect(),
        }];
        assert_rejected(
            &group_fail,
            BudgetDimension::MembersPerReachableGroup,
            Some(5),
            4,
            false,
        );

        // 3. Optional Recovery candidates admitted one at a time in order:
        //    - Required config sits at 30 outbounds, 950 KiB config, 600 KiB input on iOS.
        //    - Candidate 0: +1 outbound, +40 KiB config, +50 KiB input -> fits (31 ob, 990 KiB, 650 KiB) -> ADMITTED
        //    - Candidate 1: +1 outbound, +50 KiB config (would be 1_040 KiB > 1_024 KiB) -> EXCLUDED (FinalConfigBytes)
        //    - Candidate 2: +2 outbounds (would be 33 > 32) -> EXCLUDED (FinalOutbounds)
        //    - Candidate 3: +1 outbound, +30 KiB config, +20 KiB input -> fits (32 ob, 1_020 KiB, 670 KiB) -> ADMITTED
        //    - Candidate 4: +1 outbound (would be 33 > 32) -> EXCLUDED (FinalOutbounds)
        let mut opt_req = PolicyBudgetRequest::new(DeviceClass::Ios, true);
        opt_req.base_outbounds = Some(30);
        opt_req.base_config = Some(BudgetPayload::measured(950 * 1024));
        opt_req.primary_config = Some(BudgetInput::owned(BudgetPayload::measured(600 * 1024)));
        opt_req.recovery_candidates = vec![
            RecoveryCandidateBudgetInput {
                id: Some("c0".into()),
                config_input: Some(BudgetInput::owned(BudgetPayload::measured(50 * 1024))),
                outbounds: Some(1),
                outbound_payload: Some(BudgetPayload::measured(40 * 1024)),
                ..Default::default()
            },
            RecoveryCandidateBudgetInput {
                id: Some("c1".into()),
                config_input: Some(BudgetInput::owned(BudgetPayload::measured(10 * 1024))),
                outbounds: Some(1),
                outbound_payload: Some(BudgetPayload::measured(50 * 1024)),
                ..Default::default()
            },
            RecoveryCandidateBudgetInput {
                id: Some("c2".into()),
                outbounds: Some(2),
                outbound_payload: Some(BudgetPayload::measured(1024)),
                ..Default::default()
            },
            RecoveryCandidateBudgetInput {
                id: Some("c3".into()),
                config_input: Some(BudgetInput::owned(BudgetPayload::measured(20 * 1024))),
                outbounds: Some(1),
                outbound_payload: Some(BudgetPayload::measured(30 * 1024)),
                ..Default::default()
            },
            RecoveryCandidateBudgetInput {
                id: Some("c4".into()),
                outbounds: Some(1),
                outbound_payload: Some(BudgetPayload::measured(1024)),
                ..Default::default()
            },
        ];
        let resp = admit_policy_budget(&opt_req).unwrap();
        assert!(resp.admitted);
        assert_eq!(resp.admitted_recovery_candidates, vec![0, 3]);
        assert_eq!(resp.counts.final_outbounds, 32);
        // 950 KiB base + (40 KiB + 1 comma) + (30 KiB + 1 comma)
        assert_eq!(resp.counts.final_config_bytes, 1_020 * 1024 + 2);
        assert_eq!(resp.counts.input_bytes, 670 * 1024);
        assert_eq!(resp.left_out.len(), 3);
        assert_eq!(
            (
                resp.left_out[0].candidate,
                resp.left_out[0].dimension,
                resp.left_out[0].actual,
                resp.left_out[0].allowed
            ),
            (
                1,
                BudgetDimension::FinalConfigBytes,
                Some(1_040 * 1024 + 2),
                1_024 * 1024
            )
        );
        assert_eq!(
            (
                resp.left_out[1].candidate,
                resp.left_out[1].dimension,
                resp.left_out[1].actual,
                resp.left_out[1].allowed
            ),
            (2, BudgetDimension::FinalOutbounds, Some(33), 32)
        );
        assert_eq!(
            (
                resp.left_out[2].candidate,
                resp.left_out[2].dimension,
                resp.left_out[2].actual,
                resp.left_out[2].allowed
            ),
            (4, BudgetDimension::FinalOutbounds, Some(33), 32)
        );

        // 4. Optional Recovery candidate with `assembledConfig` JSON accurately counts actual
        //    outbounds and serialized bytes (and skips an over-budget candidate cleanly).
        let base_outbounds_json: Vec<Value> = (0..31)
            .map(|i| json!({"tag": format!("ob-{i}"), "protocol": "freedom", "settings": {}}))
            .collect();
        let mut with_32 = base_outbounds_json.clone();
        with_32.push(json!({"tag": "rec-ok", "protocol": "freedom", "settings": {}}));
        let mut with_33 = with_32.clone();
        with_33.push(json!({"tag": "rec-over", "protocol": "freedom", "settings": {}}));
        let mut assembled_req = PolicyBudgetRequest::new(DeviceClass::Ios, true);
        assembled_req.base_config = Some(BudgetPayload::from_json(
            json!({"outbounds": base_outbounds_json}),
        ));
        assembled_req.recovery_candidates = vec![
            RecoveryCandidateBudgetInput {
                assembled_config: Some(BudgetPayload::from_json(json!({"outbounds": with_33}))),
                ..Default::default()
            },
            RecoveryCandidateBudgetInput {
                assembled_config: Some(BudgetPayload::from_json(json!({"outbounds": with_32}))),
                ..Default::default()
            },
        ];
        let assembled_resp = admit_policy_budget(&assembled_req).unwrap();
        assert_eq!(assembled_resp.admitted_recovery_candidates, vec![1]);
        assert_eq!(assembled_resp.counts.final_outbounds, 32);
        assert_eq!(assembled_resp.left_out.len(), 1);
        assert_eq!(assembled_resp.left_out[0].candidate, 0);
        assert_eq!(
            assembled_resp.left_out[0].dimension,
            BudgetDimension::FinalOutbounds
        );
        assert_eq!(assembled_resp.left_out[0].actual, Some(33));
        assert_eq!(assembled_resp.left_out[0].allowed, 32);
    }

    #[test]
    fn legacy_profiles_above_ios_policy_limits_remain_admissible_without_policy_routing() {
        // Legacy profile on iOS (policyActive: false) exceeding narrower iOS policy caps:
        // 64 outbounds (> 32), 2.5 MiB final JSON (> 1 MiB), 3 MiB route model (> 2 MiB),
        // 4 MiB total inputs (> 768 KiB), 50 additional physical endpoints (> 24).
        let mut legacy = PolicyBudgetRequest::new(DeviceClass::Ios, false);
        legacy.base_outbounds = Some(60);
        legacy.helpers.push(BudgetHelper {
            kind: BudgetHelperKind::Dns,
            outbounds: Some(4),
            physical_endpoints: 10,
            section_key: None,
            payload: Some(BudgetPayload::measured(512 * 1024)),
            input: None,
        });
        legacy.base_config = Some(BudgetPayload::measured(2 * 1024 * 1024));
        legacy.primary_config = Some(BudgetInput::owned(BudgetPayload::measured(1024 * 1024)));
        legacy.effective_route_model =
            Some(BudgetInput::owned(BudgetPayload::measured(3 * 1024 * 1024)));
        legacy.required_additional_physical_endpoints = 40;

        let resp = admit_policy_budget(&legacy).unwrap();
        assert!(resp.admitted);
        assert!(!resp.policy_active);
        assert_eq!(resp.limits.final_config_bytes, 8 * 1024 * 1024);
        assert_eq!(resp.limits.final_outbounds, 1_024);
        assert_eq!(resp.limits.effective_route_model_bytes, 8 * 1024 * 1024);
        assert_eq!(resp.limits.input_bytes, None);
        assert_eq!(resp.counts.final_outbounds, 64);
        // 2 MiB base + 512 KiB helper + 4 array commas for 4 inserted outbounds
        assert_eq!(resp.counts.final_config_bytes, (2 * 1024 + 512) * 1024 + 4);

        // The exact same sizes with active policy on iOS MUST be rejected.
        let mut active = legacy.clone();
        active.policy_active = true;
        let active_resp = evaluate_policy_budget(&active).unwrap();
        assert!(!active_resp.admitted);
        assert_eq!(
            active_resp.code,
            Some(PolicyErrorCode::PolicyBudgetExceeded)
        );

        // Legacy profile exceeding the common 8 MiB / 1,024 absolute ceilings MUST still fail.
        let mut legacy_too_many_ob = PolicyBudgetRequest::new(DeviceClass::Ios, false);
        legacy_too_many_ob.base_outbounds = Some(1_025);
        assert_rejected(
            &legacy_too_many_ob,
            BudgetDimension::FinalOutbounds,
            Some(1_025),
            1_024,
            false,
        );

        let mut legacy_too_big_cfg = PolicyBudgetRequest::new(DeviceClass::Ios, false);
        legacy_too_big_cfg.base_config = Some(BudgetPayload::measured((8 << 20) + 1));
        legacy_too_big_cfg.base_outbounds = Some(1);
        assert_rejected(
            &legacy_too_big_cfg,
            BudgetDimension::FinalConfigBytes,
            Some((8 << 20) + 1),
            8 << 20,
            false,
        );

        // FailoverBudget clamping enforces 8 MiB / 1,024 absolute ceilings even if caller passes higher.
        let oversized_budget = FailoverBudget {
            config_bytes: 16 << 20,
            outbounds: 2_048,
            rule_set_bytes: Some(16 << 20),
        };
        let clamped = oversized_budget.clamped_to_common_ceiling();
        assert_eq!(clamped.config_bytes, 8 << 20);
        assert_eq!(clamped.outbounds, 1_024);
        assert_eq!(clamped.rule_set_bytes, Some(8 << 20));
        let cfg_1025 = json!({
            "outbounds": (0..1_025).map(|i| json!({"tag": format!("o{i}")})).collect::<Vec<_>>()
        });
        assert_eq!(
            check_failover_config_budget(&cfg_1025, 1_025, &oversized_budget),
            Err(BudgetError::Exceeded {
                dimension: BudgetDimension::FinalOutbounds,
                actual: 1_025,
                allowed: 1_024,
            })
        );

        // Smuggling policy servers, policy groups, or policyBlock under policyActive: false fails closed!
        let mut smuggle_srv = PolicyBudgetRequest::new(DeviceClass::Ios, false);
        smuggle_srv.direct_policy_servers.push(srv("s1", "n1"));
        assert_eq!(
            evaluate_policy_budget(&smuggle_srv),
            Err(PolicyError::InvalidField("policyActive"))
        );
        let mut smuggle_grp = PolicyBudgetRequest::new(DeviceClass::Ios, false);
        smuggle_grp
            .reachable_groups
            .push(ReachablePolicyGroupInput {
                group_id: "g1".into(),
                members: vec![srv("s1", "n1")],
            });
        assert_eq!(
            evaluate_policy_budget(&smuggle_grp),
            Err(PolicyError::InvalidField("policyActive"))
        );
        let mut smuggle_helper = PolicyBudgetRequest::new(DeviceClass::Ios, false);
        smuggle_helper.helpers.push(BudgetHelper {
            kind: BudgetHelperKind::PolicyBlock,
            outbounds: Some(1),
            ..Default::default()
        });
        assert_eq!(
            evaluate_policy_budget(&smuggle_helper),
            Err(PolicyError::InvalidField("policyActive"))
        );
    }

    #[test]
    fn ffi_routing_policy_budget_round_trip_version_checks_strict_json_and_redacted_debug() {
        // 1. Admitted FFI round-trip + response deserialization (validating policyVersion == 1).
        let (st, ok_wire) = ffi_budget(json!({
            "policyVersion": 1,
            "deviceClass": "ios",
            "policyActive": true,
            "primaryConfig": {"sharedStorageId": "p1", "payload": {"kind": "json", "value": {"tag": "primary"}}},
            "effectiveRouteModel": {"sharedStorageId": "rm1", "payload": {"kind": "json", "value": {"version": 2, "rules": []}}},
            "directPolicyServers": [{"subscriptionId": "sub1", "nodeId": "n1"}, {"subscriptionId": "sub1", "nodeId": "n1"}],
            "reachableGroups": [{"groupId": "g1", "members": [{"subscriptionId": "sub1", "nodeId": "n1"}]}],
            "baseConfig": {"kind": "json", "value": {"outbounds": [{"tag": "primary"}]}},
            "helpers": [{"kind": "dns", "outbounds": 1, "payload": {"kind": "json", "value": {"tag": "dns"}}}],
            "recoveryCandidates": [
                {"outbounds": 1, "outboundPayload": {"kind": "measuredBytes", "bytes": 1024}},
                {"outbounds": 40, "outboundPayload": {"kind": "measuredBytes", "bytes": 1024}}
            ]
        }));
        assert_eq!(st, ELARNI_STATUS_OK, "{ok_wire}");
        let parsed: PolicyBudgetResponse = serde_json::from_value(ok_wire.clone()).unwrap();
        assert_eq!(parsed.policy_version, 1);
        assert_eq!(parsed.device_class, DeviceClass::Ios);
        assert!(parsed.admitted);
        assert_eq!(parsed.counts.additional_unique_policy_servers, 1);
        assert_eq!(parsed.counts.final_outbounds, 3); // 1 base + 1 dns helper + 1 admitted recovery
        assert_eq!(parsed.admitted_recovery_candidates, vec![0]);
        assert_eq!(parsed.left_out.len(), 1);
        assert_eq!(parsed.left_out[0].candidate, 1);
        assert_eq!(
            parsed.left_out[0].dimension,
            BudgetDimension::FinalOutbounds
        );
        assert_eq!(parsed.left_out[0].actual, Some(43));
        assert_eq!(parsed.left_out[0].allowed, 32);

        // Response deserialization MUST reject unsupported policyVersion (0, 2) and inconsistent fields.
        for bad_ver in [0u32, 2, 99] {
            let mut tampered = ok_wire.clone();
            tampered["policyVersion"] = json!(bad_ver);
            assert!(
                serde_json::from_value::<PolicyBudgetResponse>(tampered).is_err(),
                "PolicyBudgetResponse must reject policyVersion={bad_ver}"
            );
        }
        let mut bad_admitted = ok_wire.clone();
        bad_admitted["code"] = json!("policy_budget_exceeded");
        assert!(serde_json::from_value::<PolicyBudgetResponse>(bad_admitted).is_err());

        // 2. Rejected required budget via FFI carries policy_budget_exceeded + dimension/actual/allowed.
        let (st, rej_wire) = ffi_budget(json!({
            "policyVersion": 1,
            "deviceClass": "ios",
            "baseOutbounds": 33
        }));
        assert_eq!(st, ELARNI_STATUS_OK, "{rej_wire}");
        let rej: PolicyBudgetResponse = serde_json::from_value(rej_wire).unwrap();
        assert!(!rej.admitted);
        assert_eq!(rej.code, Some(PolicyErrorCode::PolicyBudgetExceeded));
        let v = rej.rejected.unwrap();
        assert_eq!(v.dimension, BudgetDimension::FinalOutbounds);
        assert_eq!(v.actual, Some(33));
        assert_eq!(v.allowed, 32);
        assert!(!v.overflow);

        // 3. Unsupported policyVersion returns ELARNI_STATUS_UNSUPPORTED_VERSION + min/max 1.
        for bad_ver in [0u32, 2, 99] {
            let (st, err) = ffi_budget(json!({"policyVersion": bad_ver, "deviceClass": "desktop"}));
            assert_eq!(st, ELARNI_STATUS_UNSUPPORTED_VERSION, "{err}");
            assert_eq!(err["policyVersionMin"], 1);
            assert_eq!(err["policyVersionMax"], 1);
        }

        // 4. Strict closed JSON contract rejections via elarni_request:
        //    unknown fields, duplicate keys (envelope, payload, nested JSON), explicit nulls,
        //    positional arrays, non-string enum objects, contradictory baseOutbounds, mutually
        //    exclusive assembledConfig + outboundPayload.
        for bad_raw in [
            r#"{"schemaVersion":1,"operation":"routingPolicyBudget","payload":{"policyVersion":1,"deviceClass":"ios","extra":true}}"#,
            r#"{"schemaVersion":1,"operation":"routingPolicyBudget","payload":{"policyVersion":1,"policyVersion":1,"deviceClass":"ios"}}"#,
            r#"{"schemaVersion":1,"operation":"routingPolicyBudget","payload":{"policyVersion":1,"deviceClass":"ios","baseConfig":{"kind":"json","value":{"a":1,"a":2}}}}"#,
            r#"{"schemaVersion":1,"operation":"routingPolicyBudget","payload":{"policyVersion":1,"deviceClass":{"ios":null}}}"#,
            r#"{"schemaVersion":1,"operation":"routingPolicyBudget","payload":{"policyVersion":1,"deviceClass":"ios","policyActive":null}}"#,
            r#"{"schemaVersion":1,"operation":"routingPolicyBudget","payload":{"policyVersion":1,"deviceClass":"ios","requestedLimits":null}}"#,
            r#"{"schemaVersion":1,"operation":"routingPolicyBudget","payload":{"policyVersion":1,"deviceClass":"ios","baseOutbounds":null}}"#,
            r#"{"schemaVersion":1,"operation":"routingPolicyBudget","payload":{"policyVersion":1,"deviceClass":"ios","primaryConfig":{"sharedStorageId":null,"payload":{"kind":"measuredBytes","bytes":1}}}}"#,
            r#"{"schemaVersion":1,"operation":"routingPolicyBudget","payload":[1,"ios",true]}"#,
            r#"[1,"routingPolicyBudget",{"policyVersion":1,"deviceClass":"ios"}]"#,
            r#"{"schemaVersion":1,"operation":"routingPolicyBudget","payload":{"policyVersion":1,"deviceClass":"ios","helpers":[{"kind":{"dns":null}}]}}"#,
            r#"{"schemaVersion":1,"operation":"routingPolicyBudget","payload":{"policyVersion":1,"deviceClass":"ios","baseConfig":{"kind":"json","value":{"outbounds":[{"tag":"a"}]}},"baseOutbounds":5}}"#,
            r#"{"schemaVersion":1,"operation":"routingPolicyBudget","payload":{"policyVersion":1,"deviceClass":"ios","recoveryCandidates":[{"outboundPayload":{"kind":"measuredBytes","bytes":10},"assembledConfig":{"kind":"measuredBytes","bytes":100}}]}}"#,
            r#"{"schemaVersion":1,"operation":"routingPolicyBudget","payload":{"policyVersion":1,"deviceClass":"ios","baseConfig":{"kind":"json","value":{"outbounds":"not-array"}}}}"#,
        ] {
            let (status, reply) = ffi_raw(bad_raw);
            assert_eq!(
                status, ELARNI_STATUS_INVALID_ARGUMENT,
                "{bad_raw} -> {reply}"
            );
            assert_eq!(reply["code"], "policy_invalid", "{bad_raw} -> {reply}");
        }

        // 5. Redacted Debug output never leaks secrets, IDs, domains, hostnames, or SNIs.
        let secret_sentinel = "SENTINEL_SECRET_VALUE_999";
        let host_sentinel = "secret-sni.internal.invalid";
        let mut req = PolicyBudgetRequest::new(DeviceClass::Desktop, true);
        req.primary_config = Some(BudgetInput::shared(
            "secret-storage-id-42",
            BudgetPayload::from_json(json!({"password": secret_sentinel})),
        ));
        req.effective_route_model = Some(BudgetInput::owned(BudgetPayload::from_json_string(
            secret_sentinel,
        )));
        req.direct_policy_servers
            .push(srv("sub-secret", "node-secret"));
        req.reachable_groups.push(ReachablePolicyGroupInput {
            group_id: "group-secret-id".into(),
            members: vec![srv("sub-secret", "node-secret")],
        });
        req.policy_servers.push(PolicyServerBudgetItem {
            server: srv("sub-secret", "node-secret"),
            config: Some(BudgetInput::owned(BudgetPayload::from_json(
                json!({"token": secret_sentinel}),
            ))),
            physical_endpoints: 1,
            outbounds: Some(1),
            compiled_outbound: Some(BudgetPayload::from_json(json!({"uuid": secret_sentinel}))),
        });
        req.probes = Some(ProbeBudgetInput {
            simultaneous_session: Some(2),
            host_key_probes: vec![HostKeyProbeDemand {
                host_key: host_sentinel.into(),
                simultaneous: 1,
            }],
        });
        req.recovery_candidates.push(RecoveryCandidateBudgetInput {
            id: Some("cand-secret-id".into()),
            config_input: Some(BudgetInput::owned(BudgetPayload::from_json_string(
                secret_sentinel,
            ))),
            ..Default::default()
        });
        let dbg = format!("{req:?} {:?}", req.primary_config);
        for forbidden in [
            secret_sentinel,
            host_sentinel,
            "secret-storage-id-42",
            "sub-secret",
            "node-secret",
            "group-secret-id",
            "cand-secret-id",
        ] {
            assert!(
                !dbg.contains(forbidden),
                "Debug leaked {forbidden:?} in: {dbg}"
            );
        }
    }

    #[test]
    fn ffi_64mib_request_and_12mib_response_exact_boundaries() {
        // Helper-level exact checks for N-1, N, N+1.
        assert!(check_ffi_request_size(MAX_REQUEST_BYTES - 1).is_ok());
        assert!(check_ffi_request_size(MAX_REQUEST_BYTES).is_ok());
        assert_eq!(
            check_ffi_request_size(MAX_REQUEST_BYTES + 1),
            Err(BudgetError::Exceeded {
                dimension: BudgetDimension::FfiRequestBytes,
                actual: (MAX_REQUEST_BYTES + 1) as u64,
                allowed: MAX_REQUEST_BYTES as u64,
            })
        );
        assert!(check_ffi_response_size(MAX_RESPONSE_BYTES - 1).is_ok());
        assert!(check_ffi_response_size(MAX_RESPONSE_BYTES).is_ok());
        assert_eq!(
            check_ffi_response_size(MAX_RESPONSE_BYTES + 1),
            Err(BudgetError::Exceeded {
                dimension: BudgetDimension::FfiResponseBytes,
                actual: (MAX_RESPONSE_BYTES + 1) as u64,
                allowed: MAX_RESPONSE_BYTES as u64,
            })
        );

        // Live C FFI 64 MiB request boundary: N-1 (OK), N (OK), N+1 (REQUEST_TOO_LARGE, null buffer).
        let base_req =
            br#"{"schemaVersion":1,"operation":"routingPolicyBudget","payload":{"policyVersion":1,"deviceClass":"desktop"}}"#;
        let mut req_buf = Vec::with_capacity(MAX_REQUEST_BYTES + 1);
        req_buf.extend_from_slice(base_req);
        req_buf.resize(MAX_REQUEST_BYTES - 1, b' ');
        let (st_n_minus_1, body_n_minus_1) = ffi_raw_bytes(&req_buf);
        assert_eq!(st_n_minus_1, ELARNI_STATUS_OK);
        let parsed: PolicyBudgetResponse =
            serde_json::from_slice(&body_n_minus_1.unwrap()).unwrap();
        assert!(parsed.admitted);

        req_buf.push(b' ');
        assert_eq!(req_buf.len(), MAX_REQUEST_BYTES);
        let (st_n, body_n) = ffi_raw_bytes(&req_buf);
        assert_eq!(st_n, ELARNI_STATUS_OK);
        let parsed: PolicyBudgetResponse = serde_json::from_slice(&body_n.unwrap()).unwrap();
        assert!(parsed.admitted);

        req_buf.push(b' ');
        assert_eq!(req_buf.len(), MAX_REQUEST_BYTES + 1);
        assert_eq!(
            ffi_raw_bytes(&req_buf),
            (ELARNI_STATUS_REQUEST_TOO_LARGE, None)
        );
        drop(req_buf);

        // Live C FFI 12 MiB response boundary: N-1 (OK), N (OK), N+1 (RESPONSE_TOO_LARGE, null buffer).
        // `keepShortIds` without `lastSuccessAt` returns `{"config":{"p":"<pad>"}}` verbatim.
        let wrapper_len = br#"{"config":{"p":""}}"#.len();
        assert_eq!(wrapper_len, 19);
        let make_echo_req = |pad: &str| {
            let mut out = String::with_capacity(pad.len() + 128);
            out.push_str(
                r#"{"schemaVersion":1,"operation":"keepShortIds","payload":{"previous":{},"config":{"p":""#,
            );
            out.push_str(pad);
            out.push_str(r#""},"now":0}}"#);
            out.into_bytes()
        };

        let mut pad = "a".repeat(MAX_RESPONSE_BYTES - wrapper_len - 1);
        let (st_resp_minus_1, data_minus_1) = ffi_raw_bytes(&make_echo_req(&pad));
        assert_eq!(st_resp_minus_1, ELARNI_STATUS_OK);
        assert_eq!(data_minus_1.unwrap().len(), MAX_RESPONSE_BYTES - 1);

        pad.push('a');
        let (st_resp_exact, data_exact) = ffi_raw_bytes(&make_echo_req(&pad));
        assert_eq!(st_resp_exact, ELARNI_STATUS_OK);
        assert_eq!(data_exact.unwrap().len(), MAX_RESPONSE_BYTES);

        pad.push('a');
        assert_eq!(
            ffi_raw_bytes(&make_echo_req(&pad)),
            (ELARNI_STATUS_RESPONSE_TOO_LARGE, None)
        );

        // Escaping expansion across the 12 MiB FFI response boundary: replacing the last two ASCII
        // bytes with `\"` (1 raw char `"` -> 2 serialized bytes `\"`) stays at exact 12 MiB, and
        // adding one more raw char `"` (1 raw char -> 2 serialized bytes) crosses 12 MiB + 1!
        pad.truncate(MAX_RESPONSE_BYTES - wrapper_len - 2);
        let mut escaped_req = String::with_capacity(pad.len() + 128);
        escaped_req.push_str(
            r#"{"schemaVersion":1,"operation":"keepShortIds","payload":{"previous":{},"config":{"p":""#,
        );
        escaped_req.push_str(&pad);
        escaped_req.push_str(r#"\"\""},"now":0}}"#); // two `"` chars -> 4 serialized bytes -> exact 12 MiB + 2 -> too large!
        assert_eq!(
            ffi_raw_bytes(escaped_req.as_bytes()),
            (ELARNI_STATUS_RESPONSE_TOO_LARGE, None)
        );
        // Also verify `serialized_json_len_within` stops early without allocating the oversized buffer.
        assert_eq!(
            serialized_json_len_within(
                &json!({"p": "a".repeat(MAX_RESPONSE_BYTES)}),
                MAX_RESPONSE_BYTES as u64,
                BudgetDimension::FfiResponseBytes,
            )
            .unwrap_err()
            .code(),
            PolicyErrorCode::PolicyBudgetExceeded
        );
    }

    #[test]
    fn r1_f1_final_json_accounts_for_exact_commas_containers_and_escaped_keys() {
        let ios_cap = 1024 * 1024usize; // 1,048,576 bytes

        // 1. Non-empty `"outbounds"` + helper outbound at exact N (1,048,576) and N+1 (1,048,577):
        //    the single `,` array separator MUST push N+1 over budget.
        let helper_ob = json!({"tag": "dns", "protocol": "dns", "settings": {}});
        let probe_assembled = json!({
            "outbounds": [
                {"tag": "primary", "protocol": "freedom", "settings": {"pad": ""}},
                helper_ob.clone()
            ]
        });
        let base_overhead = serde_json::to_vec(&probe_assembled).unwrap().len();
        let make_helper_pair = |target_total: usize| {
            let pad = "a".repeat(target_total - base_overhead);
            let base = json!({
                "outbounds": [{"tag": "primary", "protocol": "freedom", "settings": {"pad": pad}}]
            });
            let assembled = json!({
                "outbounds": [base["outbounds"][0].clone(), helper_ob.clone()]
            });
            assert_eq!(serde_json::to_vec(&assembled).unwrap().len(), target_total);
            (base, assembled)
        };

        let (base_exact, assembled_exact) = make_helper_pair(ios_cap);
        let mut req_exact = PolicyBudgetRequest::new(DeviceClass::Ios, true);
        req_exact.base_config = Some(BudgetPayload::from_json(base_exact));
        req_exact.helpers.push(BudgetHelper {
            kind: BudgetHelperKind::Dns,
            payload: Some(BudgetPayload::from_json(helper_ob.clone())),
            ..Default::default()
        });
        let resp_exact = admit_policy_budget(&req_exact).unwrap();
        assert_eq!(
            resp_exact.counts.final_config_bytes,
            serde_json::to_vec(&assembled_exact).unwrap().len() as u64
        );

        let (base_over, assembled_over) = make_helper_pair(ios_cap + 1);
        let mut req_over = PolicyBudgetRequest::new(DeviceClass::Ios, true);
        req_over.base_config = Some(BudgetPayload::from_json(base_over));
        req_over.helpers.push(BudgetHelper {
            kind: BudgetHelperKind::Dns,
            payload: Some(BudgetPayload::from_json(helper_ob.clone())),
            ..Default::default()
        });
        assert_rejected(
            &req_over,
            BudgetDimension::FinalConfigBytes,
            Some(serde_json::to_vec(&assembled_over).unwrap().len() as u64),
            ios_cap as u64,
            false,
        );

        // 2. Empty `"outbounds": []` (0 comma for first item, 1 comma for second), missing
        //    `"outbounds"` (`{}` and `{"dns":{}}`), and array-of-outbounds insertion.
        let ob1 = json!({"tag": "ob-1"});
        let ob2 = json!({"tag": "ob-2"});
        let mut empty_arr_req = PolicyBudgetRequest::new(DeviceClass::Ios, true);
        empty_arr_req.base_config = Some(BudgetPayload::from_json(json!({"outbounds": []})));
        empty_arr_req.helpers.push(BudgetHelper {
            kind: BudgetHelperKind::Dns,
            payload: Some(BudgetPayload::from_json(ob1.clone())),
            ..Default::default()
        });
        empty_arr_req
            .recovery_candidates
            .push(RecoveryCandidateBudgetInput {
                outbound_payload: Some(BudgetPayload::from_json(ob2.clone())),
                ..Default::default()
            });
        let empty_arr_resp = admit_policy_budget(&empty_arr_req).unwrap();
        assert_eq!(
            empty_arr_resp.counts.final_config_bytes,
            serde_json::to_vec(&json!({"outbounds": [ob1.clone(), ob2.clone()]}))
                .unwrap()
                .len() as u64
        );

        let mut missing_ob_req = PolicyBudgetRequest::new(DeviceClass::Ios, true);
        missing_ob_req.base_config = Some(BudgetPayload::from_json(json!({"dns": {}})));
        missing_ob_req.helpers.push(BudgetHelper {
            kind: BudgetHelperKind::PerApp,
            payload: Some(BudgetPayload::from_json(json!([ob1.clone(), ob2.clone()]))),
            ..Default::default()
        });
        let missing_ob_resp = admit_policy_budget(&missing_ob_req).unwrap();
        assert_eq!(
            missing_ob_resp.counts.final_config_bytes,
            serde_json::to_vec(&json!({"dns": {}, "outbounds": [ob1.clone(), ob2.clone()]}))
                .unwrap()
                .len() as u64
        );

        // 3. First vs subsequent Recovery rule sets (`"elarniRuleSets":{"sets":[...]}` wrapper + `,`)
        //    at exact 1 MiB and 1 MiB + 1 boundaries compared directly against `serde_json::to_vec`.
        let rec_ob1 = json!({"tag": "rec-1"});
        let rec_ob2 = json!({"tag": "rec-2"});
        let rs1 = json!({"name": "elarni-rules-1", "members": ["rec-1"], "routing": {}, "dns": {}, "dnsOutbounds": {}});
        let rs2 = json!({"name": "elarni-rules-2", "members": ["rec-2"], "routing": {}, "dns": {}, "dnsOutbounds": {}});
        let full_two_probe = json!({
            "outbounds": [{"tag": "primary", "pad": ""}, rec_ob1.clone(), rec_ob2.clone()],
            "elarniRuleSets": {"sets": [rs1.clone(), rs2.clone()]}
        });
        let two_sets_overhead = serde_json::to_vec(&full_two_probe).unwrap().len();
        let pad_exact_two = "z".repeat(ios_cap - two_sets_overhead);
        let base_exact_two = json!({"outbounds": [{"tag": "primary", "pad": pad_exact_two}]});
        let assembled_one = json!({
            "outbounds": [base_exact_two["outbounds"][0].clone(), rec_ob1.clone()],
            "elarniRuleSets": {"sets": [rs1.clone()]}
        });
        let assembled_two = json!({
            "outbounds": [base_exact_two["outbounds"][0].clone(), rec_ob1.clone(), rec_ob2.clone()],
            "elarniRuleSets": {"sets": [rs1.clone(), rs2.clone()]}
        });
        assert_eq!(serde_json::to_vec(&assembled_two).unwrap().len(), ios_cap);

        let mut rs_exact_req = PolicyBudgetRequest::new(DeviceClass::Ios, true);
        rs_exact_req.base_config = Some(BudgetPayload::from_json(base_exact_two));
        rs_exact_req.recovery_candidates = vec![
            RecoveryCandidateBudgetInput {
                outbound_payload: Some(BudgetPayload::from_json(rec_ob1.clone())),
                rule_set_payload: Some(BudgetPayload::from_json(rs1.clone())),
                ..Default::default()
            },
            RecoveryCandidateBudgetInput {
                outbound_payload: Some(BudgetPayload::from_json(rec_ob2.clone())),
                rule_set_payload: Some(BudgetPayload::from_json(rs2.clone())),
                ..Default::default()
            },
        ];
        let rs_exact_resp = admit_policy_budget(&rs_exact_req).unwrap();
        assert_eq!(rs_exact_resp.admitted_recovery_candidates, vec![0, 1]);
        assert_eq!(rs_exact_resp.counts.final_config_bytes, ios_cap as u64);

        // One extra byte in base config makes candidate 0 fit while candidate 1 crosses 1,048,577!
        let pad_over_two = "z".repeat(ios_cap + 1 - two_sets_overhead);
        let base_over_two = json!({"outbounds": [{"tag": "primary", "pad": pad_over_two}]});
        let assembled_one_plus1 = json!({
            "outbounds": [base_over_two["outbounds"][0].clone(), rec_ob1.clone()],
            "elarniRuleSets": {"sets": [rs1.clone()]}
        });
        let assembled_two_plus1 = json!({
            "outbounds": [base_over_two["outbounds"][0].clone(), rec_ob1.clone(), rec_ob2.clone()],
            "elarniRuleSets": {"sets": [rs1.clone(), rs2.clone()]}
        });
        assert_eq!(
            serde_json::to_vec(&assembled_two_plus1).unwrap().len(),
            ios_cap + 1
        );
        let mut rs_over_req = PolicyBudgetRequest::new(DeviceClass::Ios, true);
        rs_over_req.base_config = Some(BudgetPayload::from_json(base_over_two));
        rs_over_req.recovery_candidates = vec![
            RecoveryCandidateBudgetInput {
                outbound_payload: Some(BudgetPayload::from_json(rec_ob1)),
                rule_set_payload: Some(BudgetPayload::from_json(rs1.clone())),
                ..Default::default()
            },
            RecoveryCandidateBudgetInput {
                outbound_payload: Some(BudgetPayload::from_json(rec_ob2)),
                rule_set_payload: Some(BudgetPayload::from_json(rs2.clone())),
                ..Default::default()
            },
        ];
        let rs_over_resp = admit_policy_budget(&rs_over_req).unwrap();
        assert_eq!(rs_over_resp.admitted_recovery_candidates, vec![0]);
        assert_eq!(
            rs_over_resp.counts.final_config_bytes,
            serde_json::to_vec(&assembled_one_plus1).unwrap().len() as u64
        );
        assert_eq!(rs_over_resp.left_out.len(), 1);
        assert_eq!(rs_over_resp.left_out[0].candidate, 1);
        assert_eq!(
            rs_over_resp.left_out[0].dimension,
            BudgetDimension::FinalConfigBytes
        );
        assert_eq!(rs_over_resp.left_out[0].actual, Some((ios_cap + 1) as u64));

        // 4. Pre-existing `elarniRuleSets` + helper with escaped `sectionKey` verified byte-for-byte.
        let escaped_key = "custom\"key\\1";
        let section_val = json!({"k": "v\"1"});
        let mut escaped_req = PolicyBudgetRequest::new(DeviceClass::Ios, true);
        escaped_req.base_config = Some(BudgetPayload::from_json(assembled_one.clone()));
        escaped_req.helpers.push(BudgetHelper {
            kind: BudgetHelperKind::Platform,
            outbounds: Some(0),
            section_key: Some(escaped_key.into()),
            payload: Some(BudgetPayload::from_json(section_val.clone())),
            ..Default::default()
        });
        escaped_req
            .recovery_candidates
            .push(RecoveryCandidateBudgetInput {
                rule_set_payload: Some(BudgetPayload::from_json(rs2.clone())),
                ..Default::default()
            });
        let escaped_resp = admit_policy_budget(&escaped_req).unwrap();
        let mut expected_assembled = assembled_one;
        expected_assembled[escaped_key] = section_val;
        let expected_without_rs2 = serde_json::to_vec(&expected_assembled).unwrap().len() as u64;
        expected_assembled["elarniRuleSets"]["sets"]
            .as_array_mut()
            .unwrap()
            .push(rs2);
        let expected_with_rs2 = serde_json::to_vec(&expected_assembled).unwrap().len() as u64;
        // On iOS, adding the escaped section stays under 1 MiB while adding rs2 exceeds 1 MiB!
        assert_eq!(escaped_resp.counts.final_config_bytes, expected_without_rs2);
        assert!(escaped_resp.admitted_recovery_candidates.is_empty());
        assert_eq!(escaped_resp.left_out.len(), 1);
        assert_eq!(escaped_resp.left_out[0].actual, Some(expected_with_rs2));
        // On Desktop (8 MiB), both the escaped section and rs2 are admitted with exact byte count.
        escaped_req.device_class = DeviceClass::Desktop;
        let desktop_escaped = admit_policy_budget(&escaped_req).unwrap();
        assert_eq!(desktop_escaped.admitted_recovery_candidates, vec![0]);
        assert_eq!(desktop_escaped.counts.final_config_bytes, expected_with_rs2);
    }

    #[test]
    fn r1_f2_shared_storage_requires_matching_sha256_and_rejects_opaque_measured_bytes() {
        // 1. Two distinct 409,610-byte JSON objects reusing the same `sharedStorageId` MUST fail
        //    closed (SHA-256 content mismatch), never collapsing into 409,610 bytes on iOS!
        let obj_a = json!({"pad": "a".repeat(409_600)});
        let obj_b = json!({"pad": "b".repeat(409_600)});
        let len_a = serde_json::to_vec(&obj_a).unwrap().len();
        let len_b = serde_json::to_vec(&obj_b).unwrap().len();
        assert_eq!(len_a, 409_610);
        assert_eq!(len_a, len_b);

        let mut spoof_req = PolicyBudgetRequest::new(DeviceClass::Ios, true);
        spoof_req.primary_config = Some(BudgetInput::shared(
            "impersonated-id",
            BudgetPayload::from_json(obj_a.clone()),
        ));
        spoof_req.effective_route_model = Some(BudgetInput::shared(
            "impersonated-id",
            BudgetPayload::from_json(obj_b),
        ));
        assert_eq!(
            evaluate_policy_budget(&spoof_req),
            Err(PolicyError::InvalidField("sharedStorageId"))
        );

        // 2. Canonical identical JSON objects (even constructed with different key insertion order)
        //    produce identical SHA-256 digests and ARE deduplicated cleanly.
        let canonical_1: Value = serde_json::from_str(r#"{"a":1,"b":"same"}"#).unwrap();
        let canonical_2: Value = serde_json::from_str(r#"{"b":"same","a":1}"#).unwrap();
        let mut canonical_req = PolicyBudgetRequest::new(DeviceClass::Ios, true);
        canonical_req.primary_config = Some(BudgetInput::shared(
            "canon-id",
            BudgetPayload::from_json(canonical_1.clone()),
        ));
        canonical_req.effective_route_model = Some(BudgetInput::shared(
            "canon-id",
            BudgetPayload::from_json(canonical_2),
        ));
        let canonical_resp = admit_policy_budget(&canonical_req).unwrap();
        assert_eq!(
            canonical_resp.counts.input_bytes,
            serde_json::to_vec(&canonical_1).unwrap().len() as u64
        );

        // 3. Opaque `MeasuredBytes` without verified content identity CANNOT claim shared storage.
        let mut opaque_req = PolicyBudgetRequest::new(DeviceClass::Ios, true);
        opaque_req.primary_config = Some(BudgetInput::shared(
            "opaque-id",
            BudgetPayload::measured(409_610),
        ));
        assert_eq!(
            evaluate_policy_budget(&opaque_req),
            Err(PolicyError::InvalidField("sharedStorageId"))
        );

        let (st, reply) = ffi_budget(json!({
            "policyVersion": 1,
            "deviceClass": "ios",
            "primaryConfig": {"sharedStorageId": "opaque-id", "payload": {"kind": "measuredBytes", "bytes": 409610}}
        }));
        assert_eq!(st, ELARNI_STATUS_INVALID_ARGUMENT, "{reply}");
        assert_eq!(reply["code"], "policy_invalid");

        // 4. Json vs JsonString reusing the same sharedStorageId is rejected (domain separation).
        let mut cross_kind = PolicyBudgetRequest::new(DeviceClass::Ios, true);
        cross_kind.primary_config = Some(BudgetInput::shared(
            "cross-id",
            BudgetPayload::from_json(json!({"k": "v"})),
        ));
        cross_kind.extra_configs.push(BudgetInput::shared(
            "cross-id",
            BudgetPayload::from_json_string(r#"{"k":"v"}"#),
        ));
        assert_eq!(
            evaluate_policy_budget(&cross_kind),
            Err(PolicyError::InvalidField("sharedStorageId"))
        );
    }

    #[test]
    fn r1_f3_materialized_outbound_counts_derived_and_cross_checked() {
        let base_32 = json!({
            "outbounds": (0..32).map(|i| json!({"tag": format!("ob-{i}")})).collect::<Vec<_>>()
        });
        let base_33 = json!({
            "outbounds": (0..33).map(|i| json!({"tag": format!("ob-{i}")})).collect::<Vec<_>>()
        });

        // 1. 32 base outbounds + DNS helper with JSON payload and OMITTED `outbounds` -> 33 > 32!
        let mut helper_omitted = PolicyBudgetRequest::new(DeviceClass::Ios, true);
        helper_omitted.base_config = Some(BudgetPayload::from_json(base_32.clone()));
        helper_omitted.helpers.push(BudgetHelper {
            kind: BudgetHelperKind::Dns,
            outbounds: None,
            payload: Some(BudgetPayload::from_json(
                json!({"tag": "dns", "protocol": "dns"}),
            )),
            ..Default::default()
        });
        assert_rejected(
            &helper_omitted,
            BudgetDimension::FinalOutbounds,
            Some(33),
            32,
            false,
        );

        // 2. 32 base outbounds + Recovery candidate with JSON `outboundPayload` and OMITTED
        //    `outbounds` -> candidate excluded with actual=33, allowed=32!
        let mut rec_omitted = PolicyBudgetRequest::new(DeviceClass::Ios, true);
        rec_omitted.base_config = Some(BudgetPayload::from_json(base_32.clone()));
        rec_omitted
            .recovery_candidates
            .push(RecoveryCandidateBudgetInput {
                outbounds: None,
                outbound_payload: Some(BudgetPayload::from_json(json!({"tag": "rec-0"}))),
                ..Default::default()
            });
        let rec_resp = admit_policy_budget(&rec_omitted).unwrap();
        assert!(rec_resp.admitted_recovery_candidates.is_empty());
        assert_eq!(rec_resp.left_out.len(), 1);
        assert_eq!(
            rec_resp.left_out[0].dimension,
            BudgetDimension::FinalOutbounds
        );
        assert_eq!(rec_resp.left_out[0].actual, Some(33));
        assert_eq!(rec_resp.left_out[0].allowed, 32);

        // 3. `jsonString` baseConfig containing 33 outbounds with omitted `baseOutbounds` -> 33 > 32!
        let mut str_base_req = PolicyBudgetRequest::new(DeviceClass::Ios, true);
        str_base_req.base_config = Some(BudgetPayload::from_json_string(base_33.to_string()));
        assert_rejected(
            &str_base_req,
            BudgetDimension::FinalOutbounds,
            Some(33),
            32,
            false,
        );

        // 4. Contradictory explicit counts against materialized Json / JsonString fail closed.
        let mut bad_base_str = PolicyBudgetRequest::new(DeviceClass::Ios, true);
        bad_base_str.base_config = Some(BudgetPayload::from_json_string(base_33.to_string()));
        bad_base_str.base_outbounds = Some(1);
        assert_eq!(
            evaluate_policy_budget(&bad_base_str),
            Err(PolicyError::InvalidField("baseOutbounds"))
        );

        let mut bad_helper = PolicyBudgetRequest::new(DeviceClass::Ios, true);
        bad_helper.helpers.push(BudgetHelper {
            kind: BudgetHelperKind::Dns,
            outbounds: Some(0),
            payload: Some(BudgetPayload::from_json(json!({"tag": "dns"}))),
            ..Default::default()
        });
        assert_eq!(
            evaluate_policy_budget(&bad_helper),
            Err(PolicyError::InvalidField("outbounds"))
        );

        let mut bad_rec_arr = PolicyBudgetRequest::new(DeviceClass::Ios, true);
        bad_rec_arr
            .recovery_candidates
            .push(RecoveryCandidateBudgetInput {
                outbounds: Some(1),
                outbound_payload: Some(BudgetPayload::from_json_string(
                    r#"[{"tag":"a"},{"tag":"b"}]"#,
                )),
                ..Default::default()
            });
        assert_eq!(
            evaluate_policy_budget(&bad_rec_arr),
            Err(PolicyError::InvalidField("outbounds"))
        );

        // 5. Opaque `MeasuredBytes` with omitted `outbounds` / `baseOutbounds` fail closed.
        let mut opaque_base = PolicyBudgetRequest::new(DeviceClass::Ios, true);
        opaque_base.base_config = Some(BudgetPayload::measured(1024));
        assert_eq!(
            evaluate_policy_budget(&opaque_base),
            Err(PolicyError::InvalidField("baseOutbounds"))
        );

        let mut opaque_helper = PolicyBudgetRequest::new(DeviceClass::Ios, true);
        opaque_helper.helpers.push(BudgetHelper {
            kind: BudgetHelperKind::Dns,
            outbounds: None,
            payload: Some(BudgetPayload::measured(128)),
            ..Default::default()
        });
        assert_eq!(
            evaluate_policy_budget(&opaque_helper),
            Err(PolicyError::InvalidField("outbounds"))
        );

        let mut opaque_rec = PolicyBudgetRequest::new(DeviceClass::Ios, true);
        opaque_rec
            .recovery_candidates
            .push(RecoveryCandidateBudgetInput {
                outbounds: None,
                outbound_payload: Some(BudgetPayload::measured(128)),
                ..Default::default()
            });
        assert_eq!(
            evaluate_policy_budget(&opaque_rec),
            Err(PolicyError::InvalidField("outbounds"))
        );
    }

    #[test]
    fn r1_f4_probe_session_total_not_understated_across_multiple_hosts() {
        let two_hosts = vec![
            HostKeyProbeDemand {
                host_key: "a.example.com".into(),
                simultaneous: 2,
            },
            HostKeyProbeDemand {
                host_key: "b.example.com".into(),
                simultaneous: 2,
            },
        ];

        // 1. Two distinct hosts with 2 probes each and OMITTED simultaneousSession on iOS:
        //    MUST sum conservatively to 4 (> 2) and reject on SimultaneousProbesSession!
        let mut ios_omitted = PolicyBudgetRequest::new(DeviceClass::Ios, true);
        ios_omitted.probes = Some(ProbeBudgetInput {
            simultaneous_session: None,
            host_key_probes: two_hosts.clone(),
        });
        assert_rejected(
            &ios_omitted,
            BudgetDimension::SimultaneousProbesSession,
            Some(4),
            2,
            false,
        );

        // 2. Same omitted total on Android (session cap 4, per-key cap 2) is admitted with total=4.
        let mut android_omitted = PolicyBudgetRequest::new(DeviceClass::Android, true);
        android_omitted.probes = Some(ProbeBudgetInput {
            simultaneous_session: None,
            host_key_probes: two_hosts.clone(),
        });
        let android_resp = admit_policy_budget(&android_omitted).unwrap();
        assert_eq!(android_resp.counts.simultaneous_probes_session, 4);
        assert_eq!(android_resp.counts.max_simultaneous_probes_per_host_key, 2);

        // 3. Explicit simultaneousSession=2 when caller asserts both keys belong to the same 2
        //    overlapping probes (e.g., resolved IP + SNI) is admitted on iOS (2 >= max_per_key=2).
        let mut ios_explicit_shared = PolicyBudgetRequest::new(DeviceClass::Ios, true);
        ios_explicit_shared.probes = Some(ProbeBudgetInput {
            simultaneous_session: Some(2),
            host_key_probes: two_hosts.clone(),
        });
        let shared_resp = admit_policy_budget(&ios_explicit_shared).unwrap();
        assert_eq!(shared_resp.counts.simultaneous_probes_session, 2);

        // 4. Inconsistent explicit simultaneousSession < max(perKey) is rejected fail-closed.
        let mut inconsistent = PolicyBudgetRequest::new(DeviceClass::Android, true);
        inconsistent.probes = Some(ProbeBudgetInput {
            simultaneous_session: Some(1),
            host_key_probes: two_hosts,
        });
        assert_eq!(
            evaluate_policy_budget(&inconsistent),
            Err(PolicyError::InvalidField("simultaneousSession"))
        );

        // 5. Omitted session total overflowing u64 across distinct hosts fails closed.
        let mut ovf_session = PolicyBudgetRequest::new(DeviceClass::Desktop, true);
        ovf_session.probes = Some(ProbeBudgetInput {
            simultaneous_session: None,
            host_key_probes: vec![
                HostKeyProbeDemand {
                    host_key: "a.example".into(),
                    simultaneous: u64::MAX,
                },
                HostKeyProbeDemand {
                    host_key: "b.example".into(),
                    simultaneous: 1,
                },
            ],
        });
        assert_rejected(
            &ovf_session,
            BudgetDimension::SimultaneousProbesSession,
            None,
            8,
            true,
        );
    }

    #[test]
    fn r1_f5_public_final_budget_helpers_enforce_common_ceilings_and_actual_outbounds() {
        let cfg_1025 = json!({
            "outbounds": (0..1_025).map(|i| json!({"tag": format!("o-{i}")})).collect::<Vec<_>>()
        });

        // 1. Caller-loosened PolicyBudgetLimits CANNOT bypass 1,024 outbounds or 8 MiB config.
        let mut loosened = DeviceClass::Desktop.policy_limits();
        loosened.final_outbounds = 4_096;
        loosened.final_config_bytes = 32 << 20;
        assert_eq!(
            check_final_xray_config_budget(&cfg_1025, &loosened),
            Err(BudgetError::Exceeded {
                dimension: BudgetDimension::FinalOutbounds,
                actual: 1_025,
                allowed: 1_024,
            })
        );

        let oversized_cfg = json!({
            "outbounds": [{"tag": "p", "pad": "x".repeat(8 << 20)}]
        });
        let exact_oversized_len = serde_json::to_vec(&oversized_cfg).unwrap().len() as u64;
        assert_eq!(
            check_final_xray_config_budget(&oversized_cfg, &loosened),
            Err(BudgetError::Exceeded {
                dimension: BudgetDimension::FinalConfigBytes,
                actual: exact_oversized_len,
                allowed: 8 << 20,
            })
        );

        // 2. `check_failover_config_budget` rejects understated explicit `outbound_count: 0` on
        //    a 1,025-outbound config instead of trusting the caller's count!
        let loosened_failover = FailoverBudget {
            config_bytes: 32 << 20,
            outbounds: 4_096,
            rule_set_bytes: None,
        };
        assert_eq!(
            check_failover_config_budget(&cfg_1025, 0, &loosened_failover),
            Err(BudgetError::Policy(PolicyError::InvalidField("outbounds")))
        );
        assert_eq!(
            check_failover_config_budget(&cfg_1025, 1_025, &loosened_failover),
            Err(BudgetError::Exceeded {
                dimension: BudgetDimension::FinalOutbounds,
                actual: 1_025,
                allowed: 1_024,
            })
        );
    }

    #[test]
    fn r1_f6_rejected_optional_candidate_does_not_poison_shared_storage_for_later_candidates() {
        let cand0_cfg = json!({"candidate": 0, "pad": "a".repeat(100)});
        let cand1_cfg = json!({"candidate": 1, "pad": "b".repeat(500)});
        let cand1_len = serde_json::to_vec(&cand1_cfg).unwrap().len() as u64;

        // Candidate 0 exceeds 32 outbounds on iOS and carries sharedStorageId "slot-s" with cand0_cfg.
        // Candidate 1 fits (1 outbound) and uses the SAME "slot-s" with DIFFERENT content/size cand1_cfg.
        // Candidate 2 fits and reuses "slot-s" with matching cand1_cfg -> 0 extra input bytes.
        let mut req = PolicyBudgetRequest::new(DeviceClass::Ios, true);
        req.base_outbounds = Some(1);
        req.recovery_candidates = vec![
            RecoveryCandidateBudgetInput {
                outbounds: Some(40),
                config_input: Some(BudgetInput::shared(
                    "slot-s",
                    BudgetPayload::from_json(cand0_cfg),
                )),
                reachable_groups: vec![ReachablePolicyGroupInput {
                    group_id: "g-cand".into(),
                    members: vec![srv("s1", "n1")],
                }],
                ..Default::default()
            },
            RecoveryCandidateBudgetInput {
                outbounds: Some(1),
                config_input: Some(BudgetInput::shared(
                    "slot-s",
                    BudgetPayload::from_json(cand1_cfg.clone()),
                )),
                reachable_groups: vec![ReachablePolicyGroupInput {
                    group_id: "g-cand".into(),
                    members: vec![srv("s1", "n2")],
                }],
                ..Default::default()
            },
            RecoveryCandidateBudgetInput {
                outbounds: Some(1),
                config_input: Some(BudgetInput::shared(
                    "slot-s",
                    BudgetPayload::from_json(cand1_cfg),
                )),
                ..Default::default()
            },
        ];

        let resp = admit_policy_budget(&req).unwrap();
        assert_eq!(resp.admitted_recovery_candidates, vec![1, 2]);
        assert_eq!(resp.left_out.len(), 1);
        assert_eq!(resp.left_out[0].candidate, 0);
        assert_eq!(resp.left_out[0].dimension, BudgetDimension::FinalOutbounds);
        assert_eq!(resp.counts.input_bytes, cand1_len);

        // Once candidate 1 IS admitted with "slot-s" = cand1_cfg, a later candidate reusing
        // "slot-s" with conflicting content MUST still fail closed!
        req.recovery_candidates.push(RecoveryCandidateBudgetInput {
            outbounds: Some(1),
            config_input: Some(BudgetInput::shared(
                "slot-s",
                BudgetPayload::from_json(json!({"candidate": 3, "pad": "c".repeat(500)})),
            )),
            ..Default::default()
        });
        assert_eq!(
            evaluate_policy_budget(&req),
            Err(PolicyError::InvalidField("sharedStorageId"))
        );
    }

    #[test]
    fn r1_f7_preflight_from_policy_matches_effective_managed_list_reachability() {
        let members: Vec<PolicyGroupMember> = (0..5)
            .map(|i| PolicyGroupMember {
                id: format!("m-{i}"),
                server: srv("s1", &format!("n-{i}")),
            })
            .collect();
        let catalog = PolicyCatalogContext::from_nodes_and_groups(
            (0..5).map(|i| (srv("s1", &format!("n-{i}")), CatalogNode::default())),
            vec![PolicyGroup {
                id: "g-five".into(),
                name: "Five".into(),
                strategy: PolicyGroupStrategy::Fallback,
                members,
                selected_member_id: None,
                blocked_reason: None,
            }],
            ValidationMode::UserEdit,
        )
        .unwrap();

        let mut profile: HappRoutingProfile = match decode_routing(
            &json!({
                "Name": "ManagedTest",
                "GlobalProxy": "true",
                "RouteOrder": "block-proxy-direct"
            })
            .to_string(),
        )
        .unwrap()
        {
            RoutingImport::Add { profile, .. } => profile,
            RoutingImport::Off => unreachable!(),
        };
        profile.managed_sources.push(ManagedSource {
            id: "list-media".into(),
            url: "https://lists.example/media.txt".into(),
            destination: ManagedDestination::Block,
            match_mode: ManagedMatchMode::Subdomains,
        });

        let policy = RoutingPolicy {
            version: 1,
            rules: vec![
                PolicyRule::Builtin {
                    action: RouteAction::Block,
                },
                PolicyRule::Builtin {
                    action: RouteAction::Proxy,
                },
                PolicyRule::Builtin {
                    action: RouteAction::Direct,
                },
                PolicyRule::Managed {
                    source_id: "list-media".into(),
                    target: PolicyTarget::Group {
                        group_id: "g-five".into(),
                    },
                },
            ],
        };

        // 1. Valid empty Ready managed list -> emits 0 effective rules -> NOT reachable on iOS!
        let empty_lists =
            BTreeMap::from([("list-media".to_owned(), ManagedListState::Ready(vec![]))]);
        let (direct_empty, groups_empty) =
            preflight_from_policy(&policy, &catalog, &empty_lists).unwrap();
        assert!(direct_empty.is_empty());
        assert!(groups_empty.is_empty());

        let resolved_empty = resolve_effective_route_model_v2(
            &profile,
            Some(&policy),
            &empty_lists,
            &RouteModelV2Options {
                catalog: Some(&catalog),
                missing_managed_lists: MissingManagedListBehavior::Reject,
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(
            preflight_from_resolved_route_model_v2(&resolved_empty, &catalog).unwrap(),
            (direct_empty.clone(), groups_empty.clone())
        );

        let mut ios_empty_req = PolicyBudgetRequest::new(DeviceClass::Ios, true);
        ios_empty_req.direct_policy_servers = direct_empty;
        ios_empty_req.reachable_groups = groups_empty;
        let ios_empty_resp = admit_policy_budget(&ios_empty_req).unwrap();
        assert_eq!(ios_empty_resp.counts.reachable_policy_groups, 0);
        assert_eq!(ios_empty_resp.counts.additional_unique_policy_servers, 0);

        // 2. Non-empty Ready managed list -> group IS reachable -> rejected on iOS (5 > 4)!
        let populated_lists = BTreeMap::from([(
            "list-media".to_owned(),
            ManagedListState::Ready(vec!["domain:video.example".into()]),
        )]);
        let (direct_pop, groups_pop) =
            preflight_from_policy(&policy, &catalog, &populated_lists).unwrap();
        assert_eq!(groups_pop.len(), 1);
        let resolved_pop = resolve_effective_route_model_v2(
            &profile,
            Some(&policy),
            &populated_lists,
            &RouteModelV2Options {
                catalog: Some(&catalog),
                missing_managed_lists: MissingManagedListBehavior::Reject,
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(
            preflight_from_resolved_route_model_v2(&resolved_pop, &catalog).unwrap(),
            (direct_pop.clone(), groups_pop.clone())
        );
        let mut ios_pop_req = PolicyBudgetRequest::new(DeviceClass::Ios, true);
        ios_pop_req.direct_policy_servers = direct_pop;
        ios_pop_req.reachable_groups = groups_pop;
        assert_rejected(
            &ios_pop_req,
            BudgetDimension::MembersPerReachableGroup,
            Some(5),
            4,
            false,
        );

        // 3. Missing (or absent) protected managed list -> conservatively counted as reachable!
        for lists in [
            BTreeMap::from([("list-media".to_owned(), ManagedListState::Missing)]),
            BTreeMap::new(),
        ] {
            let (direct_m, groups_m) = preflight_from_policy(&policy, &catalog, &lists).unwrap();
            assert_eq!(groups_m.len(), 1);
            let mut ios_missing_req = PolicyBudgetRequest::new(DeviceClass::Ios, true);
            ios_missing_req.direct_policy_servers = direct_m;
            ios_missing_req.reachable_groups = groups_m;
            assert_rejected(
                &ios_missing_req,
                BudgetDimension::MembersPerReachableGroup,
                Some(5),
                4,
                false,
            );
        }
    }

    #[test]
    fn r1_f8_closed_request_rejects_invalid_policy_version_and_null_json_payloads() {
        // 1. Direct Rust deserialization MUST reject unsupported policyVersion (0, 2, 99).
        for bad_ver in [0u32, 2, 99] {
            let raw = format!(r#"{{"policyVersion":{bad_ver},"deviceClass":"ios"}}"#);
            assert!(
                serde_json::from_str::<PolicyBudgetRequest>(&raw).is_err(),
                "PolicyBudgetRequest::deserialize must reject policyVersion={bad_ver}"
            );
        }

        // 2. Live FFI preserves ELARNI_STATUS_UNSUPPORTED_VERSION + min/max for valid object
        //    envelopes with unsupported policyVersion, while still rejecting duplicate keys or
        //    positional arrays as ELARNI_STATUS_INVALID_ARGUMENT (`policy_invalid`).
        for bad_ver in [0u32, 2] {
            let (st, reply) = ffi_budget(json!({"policyVersion": bad_ver, "deviceClass": "ios"}));
            assert_eq!(st, ELARNI_STATUS_UNSUPPORTED_VERSION, "{reply}");
            assert_eq!(reply["policyVersionMin"], 1);
            assert_eq!(reply["policyVersionMax"], 1);
        }
        for bad_envelope in [
            r#"{"schemaVersion":1,"operation":"routingPolicyBudget","payload":{"policyVersion":2,"policyVersion":2,"deviceClass":"ios"}}"#,
            r#"[1,"routingPolicyBudget",{"policyVersion":2,"deviceClass":"ios"}]"#,
            r#"{"schemaVersion":1,"operation":"routingPolicyBudget","payload":[2,"ios"]}"#,
        ] {
            let (st, reply) = ffi_raw(bad_envelope);
            assert_eq!(
                st, ELARNI_STATUS_INVALID_ARGUMENT,
                "{bad_envelope} -> {reply}"
            );
            assert_eq!(reply["code"], "policy_invalid");
        }

        // 3. Explicit `null` in `BudgetPayload::Json` and non-object/null config roots are rejected
        //    in BOTH Rust deserialization and live FFI (and in Rust-constructed structs).
        assert!(serde_json::from_str::<BudgetPayload>(r#"{"kind":"json","value":null}"#).is_err());

        for bad_raw in [
            r#"{"schemaVersion":1,"operation":"routingPolicyBudget","payload":{"policyVersion":1,"deviceClass":"ios","baseConfig":{"kind":"json","value":null}}}"#,
            r#"{"schemaVersion":1,"operation":"routingPolicyBudget","payload":{"policyVersion":1,"deviceClass":"ios","baseConfig":{"kind":"json","value":123}}}"#,
            r#"{"schemaVersion":1,"operation":"routingPolicyBudget","payload":{"policyVersion":1,"deviceClass":"ios","baseConfig":{"kind":"json","value":[]}}}"#,
            r#"{"schemaVersion":1,"operation":"routingPolicyBudget","payload":{"policyVersion":1,"deviceClass":"ios","baseConfig":{"kind":"jsonString","text":"null"}}}"#,
            r#"{"schemaVersion":1,"operation":"routingPolicyBudget","payload":{"policyVersion":1,"deviceClass":"ios","primaryConfig":{"payload":{"kind":"json","value":null}}}}"#,
            r#"{"schemaVersion":1,"operation":"routingPolicyBudget","payload":{"policyVersion":1,"deviceClass":"ios","primaryConfig":{"payload":{"kind":"json","value":42}}}}"#,
        ] {
            let (st, reply) = ffi_raw(bad_raw);
            assert_eq!(st, ELARNI_STATUS_INVALID_ARGUMENT, "{bad_raw} -> {reply}");
            assert_eq!(reply["code"], "policy_invalid");
        }

        let mut rust_null_req = PolicyBudgetRequest::new(DeviceClass::Ios, true);
        rust_null_req.base_config = Some(BudgetPayload::Json { value: Value::Null });
        assert_eq!(
            evaluate_policy_budget(&rust_null_req),
            Err(PolicyError::InvalidField("baseConfig"))
        );
    }

    #[test]
    fn r1_f9_exact_actual_reported_against_independent_serde_json_to_vec() {
        let target_bytes = (1024 * 1024) + 1; // 1,048,577 bytes
        let probe = json!({"outbounds": [{"tag": "p", "pad": ""}]});
        let overhead = serde_json::to_vec(&probe).unwrap().len();
        let cfg = json!({
            "outbounds": [{"tag": "p", "pad": "a".repeat(target_bytes - overhead)}]
        });
        let independent_len = serde_json::to_vec(&cfg).unwrap().len() as u64;
        assert_eq!(independent_len, 1_048_577);

        // Checking a 1,048,577-byte config against a 12-byte limit MUST report exact
        // `actual: 1_048_577` (NOT truncated `13` from an early-stopping writer!).
        let mut tiny_limits = DeviceClass::Ios.policy_limits();
        tiny_limits.final_config_bytes = 12;
        assert_eq!(
            check_final_xray_config_budget(&cfg, &tiny_limits),
            Err(BudgetError::Exceeded {
                dimension: BudgetDimension::FinalConfigBytes,
                actual: independent_len,
                allowed: 12,
            })
        );

        let tiny_failover = FailoverBudget {
            config_bytes: 12,
            outbounds: 32,
            rule_set_bytes: None,
        };
        assert_eq!(
            check_failover_config_budget(&cfg, 1, &tiny_failover),
            Err(BudgetError::Exceeded {
                dimension: BudgetDimension::FinalConfigBytes,
                actual: independent_len,
                allowed: 12,
            })
        );

        assert_eq!(
            checked_add_serialized_json_bytes(5, &cfg, 12, BudgetDimension::RuleSetBytes,),
            Err(BudgetError::Exceeded {
                dimension: BudgetDimension::RuleSetBytes,
                actual: independent_len + 5,
                allowed: 12,
            })
        );
    }

    #[test]
    fn r2_opaque_config_state_rejects_ambiguous_zero_outbound_and_preserves_assembled_presence() {
        // Direction A: An opaque MeasuredBytes baseConfig with 0 outbounds cannot prove whether
        // `"outbounds"` already exists (+0) or must be created (+15 bytes). Adding a helper or
        // optional Recovery outbound incrementally MUST fail closed as InvalidField("baseConfig")
        // instead of undercounting by 15 bytes.
        let dns_ob = json!({"tag": "dns", "protocol": "dns"});
        assert_eq!(serde_json::to_vec(&dns_ob).unwrap().len(), 30);

        let mut req_helper = PolicyBudgetRequest::new(DeviceClass::Ios, true);
        req_helper.base_config = Some(BudgetPayload::measured(1_048_532));
        req_helper.base_outbounds = Some(0);
        req_helper.helpers.push(BudgetHelper {
            kind: BudgetHelperKind::Dns,
            payload: Some(BudgetPayload::from_json(dns_ob.clone())),
            ..Default::default()
        });
        assert_eq!(
            evaluate_policy_budget(&req_helper),
            Err(PolicyError::InvalidField("baseConfig"))
        );

        let (ffi_status, ffi_reply) = ffi_budget(json!({
            "policyVersion": 1,
            "deviceClass": "ios",
            "policyActive": true,
            "baseConfig": {"kind": "measuredBytes", "bytes": 1_048_532},
            "baseOutbounds": 0,
            "helpers": [{
                "kind": "dns",
                "payload": {"kind": "json", "value": dns_ob}
            }]
        }));
        assert_eq!(ffi_status, ELARNI_STATUS_INVALID_ARGUMENT);
        assert_eq!(ffi_reply["code"], "policy_invalid");

        // Same ambiguous opaque 0-outbound base fails closed for an optional Recovery candidate too.
        let mut req_rec = PolicyBudgetRequest::new(DeviceClass::Ios, true);
        req_rec.base_config = Some(BudgetPayload::measured(1_048_532));
        req_rec.base_outbounds = Some(0);
        req_rec
            .recovery_candidates
            .push(RecoveryCandidateBudgetInput {
                id: Some("rec-0".into()),
                outbound_payload: Some(BudgetPayload::from_json(dns_ob.clone())),
                ..Default::default()
            });
        assert_eq!(
            evaluate_policy_budget(&req_rec),
            Err(PolicyError::InvalidField("baseConfig"))
        );

        // Direction B: An opaque `assembledConfig` with >= 1 outbound MUST preserve
        // `has_outbounds_key = Some(true)` so a subsequent candidate inserting a 20-byte outbound
        // charges only `1 + 20 = 21` bytes (not `34` bytes from creating `"outbounds":[...]`).
        let ob_20 = json!({"tag": "bbbb", "x": 1});
        assert_eq!(serde_json::to_vec(&ob_20).unwrap().len(), 20);
        let mut req_assembled = PolicyBudgetRequest::new(DeviceClass::Ios, true);
        req_assembled.base_outbounds = Some(0);
        // Set candidate 0's opaque assembled size so candidate 1 fits at +21 bytes (exact cap)
        // and would be wrongly excluded if it charged +34 bytes!
        let cap = DeviceClass::Ios.policy_limits().final_config_bytes; // 1_048_576
        req_assembled.recovery_candidates = vec![
            RecoveryCandidateBudgetInput {
                id: Some("c0".into()),
                outbounds: Some(1),
                assembled_config: Some(BudgetPayload::measured(cap - 21)),
                ..Default::default()
            },
            RecoveryCandidateBudgetInput {
                id: Some("c1".into()),
                outbound_payload: Some(BudgetPayload::from_json(ob_20)),
                ..Default::default()
            },
        ];
        let resp = evaluate_policy_budget(&req_assembled).expect("valid assembled transition");
        assert!(resp.admitted);
        assert_eq!(resp.admitted_recovery_candidates, vec![0, 1]);
        assert!(resp.left_out.is_empty());
        assert_eq!(resp.counts.final_outbounds, 2);
        assert_eq!(resp.counts.final_config_bytes, cap);

        // And an opaque `assembledConfig` with 0 outbounds followed by an incremental outbound
        // fails closed as InvalidField("assembledConfig") instead of panicking or undercounting.
        let mut req_assembled_zero = PolicyBudgetRequest::new(DeviceClass::Ios, true);
        req_assembled_zero.base_outbounds = Some(0);
        req_assembled_zero.recovery_candidates = vec![
            RecoveryCandidateBudgetInput {
                id: Some("c0".into()),
                outbounds: Some(0),
                assembled_config: Some(BudgetPayload::measured(100)),
                ..Default::default()
            },
            RecoveryCandidateBudgetInput {
                id: Some("c1".into()),
                outbound_payload: Some(BudgetPayload::from_json(dns_ob)),
                ..Default::default()
            },
        ];
        assert_eq!(
            evaluate_policy_budget(&req_assembled_zero),
            Err(PolicyError::InvalidField("assembledConfig"))
        );

        // Omitted `baseConfig` with positive `baseOutbounds` MUST still charge empty-container
        // bytes (`{"outbounds":[...]}` = 16 bytes) across helper, policy-server, and optional
        // Recovery insertions.
        let big_ob_target = (1024 * 1024) - 1; // 1,048,575 bytes
        let probe_big = json!({"tag": "big", "pad": ""});
        let probe_overhead = serde_json::to_vec(&probe_big).unwrap().len();
        let big_ob = json!({"tag": "big", "pad": "x".repeat(big_ob_target - probe_overhead)});
        assert_eq!(serde_json::to_vec(&big_ob).unwrap().len(), big_ob_target);
        let expected_with_container = (big_ob_target + 16) as u64; // 1,048,591 bytes

        // 1. Materialized helper
        let mut req_h = PolicyBudgetRequest::new(DeviceClass::Ios, true);
        req_h.base_outbounds = Some(1);
        req_h.helpers.push(BudgetHelper {
            kind: BudgetHelperKind::Dns,
            payload: Some(BudgetPayload::from_json(big_ob.clone())),
            ..Default::default()
        });
        assert_rejected(
            &req_h,
            BudgetDimension::FinalConfigBytes,
            Some(expected_with_container),
            cap,
            false,
        );

        // 2. Materialized policy server
        let mut req_s = PolicyBudgetRequest::new(DeviceClass::Ios, true);
        req_s.base_outbounds = Some(1);
        req_s.policy_servers.push(PolicyServerBudgetItem {
            server: srv("s1", "n1"),
            config: None,
            physical_endpoints: 1,
            outbounds: None,
            compiled_outbound: Some(BudgetPayload::from_json(big_ob.clone())),
        });
        assert_rejected(
            &req_s,
            BudgetDimension::FinalConfigBytes,
            Some(expected_with_container),
            cap,
            false,
        );

        // 3. Optional Recovery candidate
        let mut req_r = PolicyBudgetRequest::new(DeviceClass::Ios, true);
        req_r.base_outbounds = Some(1);
        req_r
            .recovery_candidates
            .push(RecoveryCandidateBudgetInput {
                id: Some("rec-big".into()),
                outbound_payload: Some(BudgetPayload::from_json(big_ob)),
                ..Default::default()
            });
        let resp_r = evaluate_policy_budget(&req_r).expect("optional recovery exclusion");
        assert!(resp_r.admitted);
        assert!(resp_r.admitted_recovery_candidates.is_empty());
        assert_eq!(resp_r.left_out.len(), 1);
        assert_eq!(
            resp_r.left_out[0].dimension,
            BudgetDimension::FinalConfigBytes
        );
        assert_eq!(resp_r.left_out[0].actual, Some(expected_with_container));
        assert_eq!(resp_r.left_out[0].allowed, cap);
    }

    #[test]
    fn r2_json_string_config_inputs_require_strict_json_objects() {
        for bad_text in [
            "[]",
            "null",
            "123",
            "\"hello\"",
            "{\"a\":1,\"a\":2}",
            "{bad",
        ] {
            // 1. primaryConfig (Rust + FFI)
            let mut req_primary = PolicyBudgetRequest::new(DeviceClass::Ios, true);
            req_primary.primary_config = Some(BudgetInput::owned(BudgetPayload::from_json_string(
                bad_text,
            )));
            assert_eq!(
                evaluate_policy_budget(&req_primary),
                Err(PolicyError::InvalidField("payload")),
                "primaryConfig accepted {bad_text}"
            );

            let (st_p, rep_p) = ffi_budget(json!({
                "policyVersion": 1,
                "deviceClass": "ios",
                "policyActive": true,
                "primaryConfig": {"payload": {"kind": "jsonString", "text": bad_text}}
            }));
            assert_eq!(st_p, ELARNI_STATUS_INVALID_ARGUMENT);
            assert_eq!(rep_p["code"], "policy_invalid");

            // 2. extraConfigs (Rust + FFI)
            let mut req_extra = PolicyBudgetRequest::new(DeviceClass::Ios, true);
            req_extra
                .extra_configs
                .push(BudgetInput::owned(BudgetPayload::from_json_string(
                    bad_text,
                )));
            assert_eq!(
                evaluate_policy_budget(&req_extra),
                Err(PolicyError::InvalidField("payload")),
                "extraConfigs accepted {bad_text}"
            );

            let (st_e, rep_e) = ffi_budget(json!({
                "policyVersion": 1,
                "deviceClass": "ios",
                "policyActive": true,
                "extraConfigs": [{"payload": {"kind": "jsonString", "text": bad_text}}]
            }));
            assert_eq!(st_e, ELARNI_STATUS_INVALID_ARGUMENT);
            assert_eq!(rep_e["code"], "policy_invalid");

            // 3. Recovery configInput (Rust + FFI)
            let mut req_rec = PolicyBudgetRequest::new(DeviceClass::Ios, true);
            req_rec
                .recovery_candidates
                .push(RecoveryCandidateBudgetInput {
                    id: Some("c0".into()),
                    config_input: Some(BudgetInput::owned(BudgetPayload::from_json_string(
                        bad_text,
                    ))),
                    ..Default::default()
                });
            assert_eq!(
                evaluate_policy_budget(&req_rec),
                Err(PolicyError::InvalidField("payload")),
                "recovery configInput accepted {bad_text}"
            );

            let (st_r, rep_r) = ffi_budget(json!({
                "policyVersion": 1,
                "deviceClass": "ios",
                "policyActive": true,
                "recoveryCandidates": [{
                    "id": "c0",
                    "configInput": {"payload": {"kind": "jsonString", "text": bad_text}}
                }]
            }));
            assert_eq!(st_r, ELARNI_STATUS_INVALID_ARGUMENT);
            assert_eq!(rep_r["code"], "policy_invalid");
        }

        // Valid JSON object encoded as JsonString still succeeds and charges exact escaped bytes.
        let escaped_obj = r#"{"k":"a\"b\\c"}"#;
        let expected_escaped_bytes = serde_json::to_vec(escaped_obj).unwrap().len() as u64;
        assert!(expected_escaped_bytes > escaped_obj.len() as u64);
        let mut ok_req = PolicyBudgetRequest::new(DeviceClass::Ios, true);
        ok_req.primary_config = Some(BudgetInput::owned(BudgetPayload::from_json_string(
            escaped_obj,
        )));
        let resp = evaluate_policy_budget(&ok_req).expect("valid JsonString object");
        assert!(resp.admitted);
        assert_eq!(resp.counts.input_bytes, expected_escaped_bytes);
    }
}

mod pr09_policy_manifest_tests {
    use serde_json::{Value, json};

    use crate::catalog::sha256_hex;
    use crate::model::{PolicyGroupRuntime, PolicyRoutingRuntime};
    use crate::policy::PolicyGroupStrategy;
    use crate::policy_manifest::{
        MAX_POLICY_MANIFEST_BYTES, PolicyBudgetReport, PolicyGroupManifest, PolicyManifest,
        PolicyManifestError, PolicyMemberManifest, PolicyOwnerManifest, PolicyRuleManifest,
    };

    fn sample_config_and_manifest() -> (Value, PolicyManifest) {
        let cfg = json!({
            "elarniPolicy": {"version": 1, "revision": 42, "blockTag": "elarni-policy-block"},
            "outbounds": [
                {"tag": "proxy", "protocol": "vless", "settings": {"address": "p.test", "port": 443, "id": "u0", "encryption": "none"}},
                {"tag": "elarni-policy-block", "protocol": "blackhole", "settings": {"response": {"type": "none"}}},
                {"tag": "elarni-policy-group-aaaa1111bbbb2222", "protocol": "vless", "settings": {"address": "a.test", "port": 443, "id": "u1", "encryption": "none"}},
                {"tag": "elarni-policy-group-cccc3333dddd4444", "protocol": "trojan", "settings": {"servers": [{"address": "b.test", "port": 443, "password": "pw"}]}}
            ],
            "routing": {
                "balancers": [
                    {"tag": "elarni-policy-group-0", "selector": ["elarni-exact:elarni-policy-block"]}
                ],
                "rules": [
                    {"type": "field", "ruleTag": "elarni-policy-group-rule-0-domain", "domain": ["full:media.test"], "balancerTag": "elarni-policy-group-0"}
                ]
            }
        });
        let bytes = serde_json::to_vec(&cfg).unwrap();
        let manifest = PolicyManifest {
            version: 1,
            revision: 42,
            config_digest: sha256_hex(&bytes),
            block_tag: "elarni-policy-block".into(),
            requires_default_proxy: true,
            required_rule_sets: Vec::new(),
            groups: vec![PolicyGroupManifest {
                slot: 0,
                balancer: "elarni-policy-group-0".into(),
                strategy: PolicyGroupStrategy::Select,
                members: vec![
                    PolicyMemberManifest {
                        slot: 0,
                        tag: "elarni-policy-group-aaaa1111bbbb2222".into(),
                        prepared: true,
                    },
                    PolicyMemberManifest {
                        slot: 1,
                        tag: "elarni-policy-group-cccc3333dddd4444".into(),
                        prepared: true,
                    },
                ],
                selected: Some(0),
                interval_seconds: None,
                tolerance_ms: None,
            }],
            rules: vec![PolicyRuleManifest {
                slot: 0,
                tags: vec!["elarni-policy-group-rule-0-domain".into()],
                group: 0,
            }],
            owners: vec![
                PolicyOwnerManifest {
                    tag: "elarni-policy-group-aaaa1111bbbb2222".into(),
                    group: 0,
                    member: 0,
                },
                PolicyOwnerManifest {
                    tag: "elarni-policy-group-cccc3333dddd4444".into(),
                    group: 0,
                    member: 1,
                },
            ],
        };
        (cfg, manifest)
    }

    #[test]
    fn manifest_closed_json_roundtrip_and_strict_decode_rejections() {
        let (cfg, manifest) = sample_config_and_manifest();
        let cfg_bytes = serde_json::to_vec(&cfg).unwrap();
        manifest
            .validate_against_config(&cfg_bytes)
            .expect("valid manifest");

        let raw = serde_json::to_vec(&manifest).unwrap();
        let decoded = PolicyManifest::from_json_bytes(&raw).expect("round-trip decode");
        assert_eq!(decoded, manifest);
        let as_json: Value = serde_json::from_slice(&raw).unwrap();
        assert!(as_json.get("requiredRuleSets").is_none());

        // Unsupported version & oversized manifest
        let mut bad_ver = as_json.clone();
        bad_ver["version"] = json!(2);
        assert_eq!(
            PolicyManifest::from_json_bytes(&serde_json::to_vec(&bad_ver).unwrap()),
            Err(PolicyManifestError::UnsupportedVersion(2))
        );
        let oversized = vec![b' '; MAX_POLICY_MANIFEST_BYTES + 1];
        assert_eq!(
            PolicyManifest::from_json_bytes(&oversized),
            Err(PolicyManifestError::Oversized {
                max: MAX_POLICY_MANIFEST_BYTES
            })
        );

        // Unknown field, explicit null, positional array, duplicate key, bad strategy
        let mut unknown = as_json.clone();
        unknown["extra"] = json!(true);
        let mut null_sel = as_json.clone();
        null_sel["groups"][0]["selected"] = Value::Null;
        let mut null_sets = as_json.clone();
        null_sets["requiredRuleSets"] = Value::Null;
        let mut bad_strat = as_json.clone();
        bad_strat["groups"][0]["strategy"] = json!("load-balance");
        let dup_key = format!(
            r#"{{"version":1,"version":1,"revision":1,"configDigest":"{}","blockTag":"elarni-policy-block","requiresDefaultProxy":true,"groups":[],"rules":[],"owners":[]}}"#,
            "a".repeat(64)
        );
        for raw_bad in [
            serde_json::to_string(&unknown).unwrap(),
            serde_json::to_string(&null_sel).unwrap(),
            serde_json::to_string(&null_sets).unwrap(),
            serde_json::to_string(&bad_strat).unwrap(),
            dup_key,
            "[1,0,\"\",\"elarni-policy-block\",true,[],[],[]]".into(),
        ] {
            assert_eq!(
                PolicyManifest::from_json_bytes(raw_bad.as_bytes()),
                Err(PolicyManifestError::InvalidJson),
                "must reject {raw_bad}"
            );
        }

        // Closed PolicyGroupRuntime / PolicyRoutingRuntime / PolicyBudgetReport
        for bad_rt in [
            r#"{"version":1,"revision":null,"budgetClass":"desktop"}"#,
            r#"{"version":1,"budgetClass":"desktop","groups":[{"slot":0,"strategy":"select","members":[],"selected":null}]}"#,
            r#"{"version":1,"budgetClass":"desktop","groups":[{"slot":0,"strategy":"random","members":[]}]}"#,
            r#"{"version":1,"budgetClass":"desktop","groups":[[0,"select",[],null]]}"#,
            r#"{"version":1,"budgetClass":"desktop","groups":[{"slot":0,"slot":0,"strategy":"select","members":[]}]}"#,
            r#"{"version":1,"budgetClass":"desktop","extra":1}"#,
        ] {
            assert!(
                serde_json::from_str::<PolicyRoutingRuntime>(bad_rt).is_err(),
                "must reject {bad_rt}"
            );
        }
        assert!(
            serde_json::from_str::<PolicyGroupRuntime>(
                r#"{"slot":0,"strategy":"select","members":[],"extra":true}"#
            )
            .is_err()
        );
        assert!(
            serde_json::from_str::<PolicyBudgetReport>(
                r#"{"configBytes":1,"outbounds":1,"policyServers":0,"policyGroups":0,"extra":1}"#
            )
            .is_err()
        );
    }

    #[test]
    fn manifest_self_validator_enforces_all_pr13_go_invariants() {
        let (base_cfg, base_manifest) = sample_config_and_manifest();

        // Helper re-digests modified config to test each semantic check independently.
        let check = |cfg: &Value, manifest: &PolicyManifest| {
            let bytes = serde_json::to_vec(cfg).unwrap();
            let mut m = manifest.clone();
            m.config_digest = sha256_hex(&bytes);
            m.validate_against_config(&bytes)
        };

        // 1. Digest mismatch
        let mut tampered = base_cfg.clone();
        tampered["elarniPolicy"]["revision"] = json!(99);
        assert_eq!(
            base_manifest.validate_against_config(&serde_json::to_vec(&tampered).unwrap()),
            Err(PolicyManifestError::DigestMismatch)
        );

        // 2. Missing marker, wrong revision, unknown marker key, duplicate folded marker key
        let mut no_marker = base_cfg.clone();
        no_marker.as_object_mut().unwrap().remove("elarniPolicy");
        assert_eq!(
            check(&no_marker, &base_manifest),
            Err(PolicyManifestError::InvalidMarker)
        );
        assert_eq!(
            check(&tampered, &base_manifest),
            Err(PolicyManifestError::InvalidMarker)
        );
        let mut bad_marker = base_cfg.clone();
        bad_marker["elarniPolicy"]["extra"] = json!(true);
        assert_eq!(
            check(&bad_marker, &base_manifest),
            Err(PolicyManifestError::InvalidMarker)
        );
        let folded_dup =
            r#"{"elarniPolicy":true,"ELARNIPOLICY":true,"outbounds":[],"routing":{"rules":[]}}"#;
        let mut m_dup = base_manifest.clone();
        m_dup.config_digest = sha256_hex(folded_dup.as_bytes());
        assert_eq!(
            m_dup.validate_against_config(folded_dup.as_bytes()),
            Err(PolicyManifestError::InvalidJson)
        );

        // 3. BlockTag missing or non-blackhole
        let mut freedom_block = base_cfg.clone();
        freedom_block["outbounds"][1]["protocol"] = json!("freedom");
        assert_eq!(
            check(&freedom_block, &base_manifest),
            Err(PolicyManifestError::InvalidBlockTag)
        );

        // 4. Managed balancer selector not exact blackhole, or carries fallbackTag / strategy
        let mut prefix_sel = base_cfg.clone();
        prefix_sel["routing"]["balancers"][0]["selector"] = json!(["elarni-policy-block"]);
        assert_eq!(
            check(&prefix_sel, &base_manifest),
            Err(PolicyManifestError::InvalidManagedBalancer)
        );
        let mut with_fallback = base_cfg.clone();
        with_fallback["routing"]["balancers"][0]["fallbackTag"] = json!("proxy");
        assert_eq!(
            check(&with_fallback, &base_manifest),
            Err(PolicyManifestError::InvalidManagedBalancer)
        );
        let mut with_strategy = base_cfg.clone();
        with_strategy["routing"]["balancers"][0]["strategy"] = json!({"type": "random"});
        assert_eq!(
            check(&with_strategy, &base_manifest),
            Err(PolicyManifestError::InvalidManagedBalancer)
        );

        // 5. Undeclared elarni-policy-* balancer (case-insensitive)
        let mut undeclared = base_cfg.clone();
        undeclared["routing"]["balancers"]
            .as_array_mut()
            .unwrap()
            .push(json!({"tag": "ELARNI-POLICY-spoof", "selector": ["elarni-exact:proxy"]}));
        assert_eq!(
            check(&undeclared, &base_manifest),
            Err(PolicyManifestError::UndeclaredPolicyBalancer)
        );

        // 6. Non-policy balancer isolation (wildcard "", prefix, fallbackTag)
        for bad_bal in [
            json!({"tag": "prov-wild", "selector": [""]}),
            json!({"tag": "prov-prefix", "selector": ["elarni-policy-"]}),
            json!({"tag": "prov-fb", "selector": ["elarni-exact:proxy"], "fallbackTag": "elarni-policy-block"}),
        ] {
            let mut iso = base_cfg.clone();
            iso["routing"]["balancers"]
                .as_array_mut()
                .unwrap()
                .push(bad_bal);
            assert_eq!(
                check(&iso, &base_manifest),
                Err(PolicyManifestError::BalancerIsolationViolation)
            );
        }

        // 7. Member using non-client protocol or colliding with reserved tag
        let mut non_client = base_cfg.clone();
        non_client["outbounds"][2]["protocol"] = json!("freedom");
        assert_eq!(
            check(&non_client, &base_manifest),
            Err(PolicyManifestError::InvalidMemberOutbound)
        );
        let mut rec_collision = base_cfg.clone();
        rec_collision["elarniRuleSets"] = json!({
            "sets": [{
                "name": "s1",
                "members": ["elarni-policy-group-aaaa1111bbbb2222"],
                "routing": {"rules": []}
            }]
        });
        assert_eq!(
            check(&rec_collision, &base_manifest),
            Err(PolicyManifestError::ReservedTagCollision)
        );

        // 8. Rule tag pointing to outboundTag instead of balancerTag
        let mut bad_rule = base_cfg.clone();
        bad_rule["routing"]["rules"][0] = json!({
            "type": "field",
            "ruleTag": "elarni-policy-group-rule-0-domain",
            "domain": ["full:media.test"],
            "outboundTag": "proxy"
        });
        assert_eq!(
            check(&bad_rule, &base_manifest),
            Err(PolicyManifestError::RuleTargetMismatch)
        );

        // 9. Missing owner, automatic group with selected, out-of-bounds selected, non-contiguous slot
        let mut missing_owner = base_manifest.clone();
        missing_owner.owners.pop();
        assert_eq!(
            check(&base_cfg, &missing_owner),
            Err(PolicyManifestError::OwnerMismatch)
        );
        let mut auto_selected = base_manifest.clone();
        auto_selected.groups[0].strategy = PolicyGroupStrategy::Fallback;
        assert_eq!(
            check(&base_cfg, &auto_selected),
            Err(PolicyManifestError::InvalidField("groups.selected"))
        );
        let mut oob_selected = base_manifest.clone();
        oob_selected.groups[0].selected = Some(9);
        assert_eq!(
            check(&base_cfg, &oob_selected),
            Err(PolicyManifestError::InvalidField("groups.selected"))
        );
        let mut bad_slot = base_manifest.clone();
        bad_slot.groups[0].slot = 1;
        assert_eq!(
            check(&base_cfg, &bad_slot),
            Err(PolicyManifestError::InvalidField("groups.slot"))
        );

        // 10. Redacted Debug contains no tag names or digest strings
        let dbg = format!(
            "{base_manifest:?} {:?} {:?} {:?} {:?}",
            base_manifest.groups[0],
            base_manifest.groups[0].members[0],
            base_manifest.rules[0],
            base_manifest.owners[0]
        );
        assert!(!dbg.contains("aaaa1111bbbb2222"));
        assert!(!dbg.contains(&base_manifest.config_digest));
    }

    #[test]
    fn fold_key_matches_go_json_key_and_rejects_ambiguous_or_duplicate_folded_keys() {
        use crate::policy_manifest::fold_key;

        // Cross-language fixture matching Go `share.jsonKey` (`unicode.SimpleFold` orbit minimum
        // followed by `strings.ToLower`) across multi-element Unicode case-fold orbits.
        let go_json_key_vectors: &[(&str, &str)] = &[
            ("Σ.test", "σ.test"),
            ("σ.test", "σ.test"),
            ("ς.test", "σ.test"),
            ("Μ", "µ"),
            ("μ", "µ"),
            ("µ", "µ"),
            ("Β", "β"),
            ("β", "β"),
            ("ϐ", "β"),
            ("Ε", "ε"),
            ("ε", "ε"),
            ("ϵ", "ε"),
            ("Θ", "θ"),
            ("θ", "θ"),
            ("ϑ", "θ"),
            ("Κ", "κ"),
            ("κ", "κ"),
            ("ϰ", "κ"),
            ("Π", "π"),
            ("π", "π"),
            ("ϖ", "π"),
            ("Ρ", "ρ"),
            ("ρ", "ρ"),
            ("ϱ", "ρ"),
            ("Φ", "φ"),
            ("φ", "φ"),
            ("ϕ", "φ"),
            ("Ṡ", "ṡ"),
            ("ṡ", "ṡ"),
            ("ẛ", "ṡ"),
            ("ſ", "s"),
            ("K", "k"),
            ("İ", "i"),
            ("Ι", "\u{0345}"),
            ("ι", "\u{0345}"),
            ("ι", "\u{0345}"),
            ("ᲀ", "в"),
            ("ᲁ", "д"),
            ("ᲂ", "о"),
            ("ᲃ", "с"),
            ("ᲄ", "т"),
            ("ᲅ", "т"),
            ("ᲆ", "ъ"),
            ("ᲇ", "ѣ"),
            ("ΐ", "ΐ"),
            ("ΰ", "ΰ"),
            ("Ꙋ", "ᲈ"),
            ("ꙋ", "ᲈ"),
            ("ﬆ", "ﬅ"),
        ];
        for &(input, expected) in go_json_key_vectors {
            assert_eq!(
                fold_key(input),
                expected,
                "fold_key({input:?}) drifted from Go share.jsonKey"
            );
        }

        let base_cfg = json!({
            "elarniPolicy": {"version": 1, "revision": 5, "blockTag": "elarni-policy-block"},
            "outbounds": [
                {"tag": "proxy", "protocol": "vless", "settings": {}},
                {"tag": "elarni-policy-block", "protocol": "blackhole", "settings": {}}
            ],
            "dns": {"hosts": {}},
            "routing": {"balancers": [], "rules": []}
        });
        let validate = |cfg: &Value| {
            let bytes = serde_json::to_vec(cfg).unwrap();
            let manifest = PolicyManifest {
                version: 1,
                revision: 5,
                config_digest: crate::catalog::sha256_hex(&bytes),
                block_tag: "elarni-policy-block".into(),
                requires_default_proxy: true,
                required_rule_sets: vec![],
                groups: vec![],
                rules: vec![],
                owners: vec![],
            };
            manifest.validate_against_config(&bytes)
        };
        assert!(validate(&base_cfg).is_ok());

        // Multi-element simple case-fold duplicates in dns.hosts (`σ.test` + `ς.test`, `β` + `ϐ`, `μ` + `µ`)
        for (k1, k2) in [
            ("σ.test", "ς.test"),
            ("β.test", "ϐ.test"),
            ("μ.test", "µ.test"),
        ] {
            let mut dup_cfg = base_cfg.clone();
            dup_cfg["dns"]["hosts"] = json!({k1: "1.1.1.1", k2: "2.2.2.2"});
            assert_eq!(
                validate(&dup_cfg),
                Err(PolicyManifestError::InvalidJson),
                "expected duplicate folded keys ({k1}, {k2}) to be rejected"
            );
        }

        // Standalone non-ASCII keys folding to ASCII (`ſ`, `K`, `İ`) rejected matching Go strict decoder
        for bad_key in ["ſ.test", "K.test", "İ.test"] {
            let mut non_ascii_cfg = base_cfg.clone();
            non_ascii_cfg["dns"]["hosts"] = json!({bad_key: "1.1.1.1"});
            assert_eq!(
                validate(&non_ascii_cfg),
                Err(PolicyManifestError::InvalidJson),
                "expected non-ASCII-folds-to-ASCII key {bad_key:?} to be rejected"
            );
        }

        // PolicyManifest JSON decoder also rejects non-ASCII-folds-to-ASCII keys (`verſion`)
        let bad_manifest_json = format!(
            r#"{{"verſion":1,"revision":0,"configDigest":"{}","blockTag":"elarni-policy-block","requiresDefaultProxy":false,"groups":[],"rules":[],"owners":[]}}"#,
            "0".repeat(64)
        );
        assert_eq!(
            PolicyManifest::from_json_bytes(bad_manifest_json.as_bytes()),
            Err(PolicyManifestError::InvalidJson)
        );
    }

    #[test]
    fn pr21_f6_http_targets_groups_and_fallbacks_enforce_tcp_or_doh_dns() {
        use crate::compiler::{CompileError, compile_xray_outbound_config_v2_with_manifest};
        use crate::ffi::{
            ELARNI_STATUS_COMPILE_ERROR, ELARNI_STATUS_OK, elarni_buffer_free, elarni_handle_free,
            elarni_handle_new, elarni_request,
        };
        use crate::model::{
            DeviceClass, DnsLookup, DnsPolicy, DnsResolver, EffectiveRouteOrigin, EffectiveRuleV2,
            EffectiveTarget, FailoverCandidate, PacketBackend, PolicyGroupRuntime,
            PolicyRoutingRuntime, PolicyServerTarget, PreferredIp, ROUTE_MODEL_V2_VERSION,
            RouteAction, RouteDomainStrategy, RouteModelV2, RuntimeOptions,
        };
        use crate::policy::{
            PolicyError, PolicyErrorCode, PolicyGroupStrategy, ROUTING_POLICY_VERSION,
            validate_policy_routing,
        };
        use crate::profile::compile_profile_v2;
        use serde_json::{Value, json};
        use std::collections::BTreeMap;

        let vless = |tag: &str, host: &str, uuid: &str| {
            json!({
                "tag": tag,
                "protocol": "vless",
                "settings": {"vnext": [{"address": host, "port": 443, "users": [{"id": uuid, "encryption": "none"}]}]},
                "streamSettings": {"network": "tcp", "security": "tls", "tlsSettings": {"serverName": host}}
            })
        };
        let http = |tag: &str, host: &str| {
            json!({
                "tag": tag,
                "protocol": "http",
                "settings": {"servers": [{"address": host, "port": 8080}]}
            })
        };
        let ffi_call = |operation: &str, payload: Value| -> (crate::ffi::ElarniStatus, Value) {
            let handle = elarni_handle_new();
            let req =
                json!({"schemaVersion": 1, "operation": operation, "payload": payload}).to_string();
            let mut out = crate::ffi::ElarniBuffer::default();
            let status = unsafe { elarni_request(handle, req.as_ptr(), req.len(), &mut out) };
            let body = if out.data.is_null() {
                Value::Null
            } else {
                let bytes = unsafe { std::slice::from_raw_parts(out.data, out.len) };
                serde_json::from_slice(bytes).unwrap()
            };
            unsafe {
                elarni_buffer_free(out);
                elarni_handle_free(handle);
            }
            (status, body)
        };

        let primary = vless(
            "proxy",
            "primary.example",
            "00000000-0000-4000-8000-000000000001",
        );
        let fixed_vless = vless("v1", "v1.example", "00000000-0000-4000-8000-000000000002");
        let http_srv = http("h1", "http.example");

        let make_rt = |strategy: Option<PolicyGroupStrategy>| -> PolicyRoutingRuntime {
            let servers = vec![
                PolicyServerTarget {
                    slot: 0,
                    server: fixed_vless.clone(),
                    preferred_ip: None,
                    dns_hosts: BTreeMap::new(),
                },
                PolicyServerTarget {
                    slot: 1,
                    server: http_srv.clone(),
                    preferred_ip: None,
                    dns_hosts: BTreeMap::new(),
                },
            ];
            let groups = match strategy {
                Some(PolicyGroupStrategy::Select) => vec![PolicyGroupRuntime {
                    slot: 0,
                    strategy: PolicyGroupStrategy::Select,
                    members: vec![0, 1], // VLESS selected, HTTP still selectable!
                    selected: Some(0),
                }],
                Some(st) => vec![PolicyGroupRuntime {
                    slot: 0,
                    strategy: st,
                    members: vec![0, 1],
                    selected: None,
                }],
                None => vec![],
            };
            PolicyRoutingRuntime {
                version: ROUTING_POLICY_VERSION,
                revision: Some(3),
                budget_class: DeviceClass::Desktop,
                servers,
                groups,
            }
        };

        // 1. Fixed HTTP target and every reachable policy group strategy (select, fallback, url-test)
        //    with plain UDP-only DNS or DoH+UDP fallback must be rejected at save, compile, and FFI.
        for (label, strategy, target) in [
            ("fixed-http", None, EffectiveTarget::Server { slot: 1 }),
            (
                "select-mixed",
                Some(PolicyGroupStrategy::Select),
                EffectiveTarget::Group { slot: 0 },
            ),
            (
                "fallback-mixed",
                Some(PolicyGroupStrategy::Fallback),
                EffectiveTarget::Group { slot: 0 },
            ),
            (
                "url-test-mixed",
                Some(PolicyGroupStrategy::UrlTest),
                EffectiveTarget::Group { slot: 0 },
            ),
        ] {
            let pr = make_rt(strategy);
            let rt = RuntimeOptions {
                policy_routing: Some(pr.clone()),
                ..Default::default()
            };

            for bad_servers in [
                vec!["1.1.1.1".to_owned()],
                vec!["https://1.1.1.1/dns-query".to_owned(), "8.8.8.8".to_owned()],
            ] {
                let routes = RouteModelV2 {
                    version: ROUTE_MODEL_V2_VERSION,
                    rules: vec![EffectiveRuleV2 {
                        id: "r0".into(),
                        target,
                        domains: vec!["domain:work.example".into()],
                        ips: vec![],
                        origin: EffectiveRouteOrigin::Custom { index: 0 },
                    }],
                    dns_servers: bad_servers.clone(),
                    static_hosts: BTreeMap::new(),
                    fallback_action: Some(RouteAction::Proxy),
                    domain_strategy: Some(RouteDomainStrategy::IpIfNonMatch),
                    fake_dns: false,
                    dns_policy: None,
                };
                assert_eq!(
                    validate_policy_routing(&routes, Some(&pr)),
                    Err(PolicyError::Code(PolicyErrorCode::PolicyDnsConflict)),
                    "{label} with {bad_servers:?} must fail validate_policy_routing"
                );
                assert!(matches!(
                    compile_profile_v2(
                        json!({"outbounds": [primary.clone()]}),
                        &routes,
                        10890,
                        PacketBackend::XrayTun,
                        1500,
                        &rt,
                        None,
                    ),
                    Err(CompileError::PolicyDnsConflict(_))
                ));
                let (st, resp) = ffi_call(
                    "compileProfile",
                    json!({
                        "policyVersion": ROUTING_POLICY_VERSION,
                        "profile": {"outbounds": [primary.clone()]},
                        "routesV2": routes,
                        "socksPort": 10890,
                        "packetBackend": "xrayTun",
                        "tunMtu": 1500,
                        "runtime": {"policyRouting": pr},
                    }),
                );
                assert_eq!(st, ELARNI_STATUS_COMPILE_ERROR, "{label}: {resp}");
                assert_eq!(resp["code"], "policy_dns_conflict", "{label}: {resp}");
            }

            // Same HTTP target/group SUCCEEDS with configured DoH or TCP DNS.
            for good_servers in [
                vec!["https://1.1.1.1/dns-query".to_owned()],
                vec!["tcp://9.9.9.9:53".to_owned()],
            ] {
                let routes = RouteModelV2 {
                    version: ROUTE_MODEL_V2_VERSION,
                    rules: vec![EffectiveRuleV2 {
                        id: "r0".into(),
                        target,
                        domains: vec!["domain:work.example".into()],
                        ips: vec![],
                        origin: EffectiveRouteOrigin::Custom { index: 0 },
                    }],
                    dns_servers: good_servers.clone(),
                    static_hosts: BTreeMap::new(),
                    fallback_action: Some(RouteAction::Proxy),
                    domain_strategy: Some(RouteDomainStrategy::IpIfNonMatch),
                    fake_dns: false,
                    dns_policy: None,
                };
                assert!(validate_policy_routing(&routes, Some(&pr)).is_ok());
                let (st, resp) = ffi_call(
                    "compileProfile",
                    json!({
                        "policyVersion": ROUTING_POLICY_VERSION,
                        "profile": {"outbounds": [primary.clone()]},
                        "routesV2": routes,
                        "socksPort": 10890,
                        "packetBackend": "xrayTun",
                        "tunMtu": 1500,
                        "runtime": {"policyRouting": pr},
                    }),
                );
                assert_eq!(
                    st, ELARNI_STATUS_OK,
                    "{label} with {good_servers:?}: {resp}"
                );
            }
        }

        // 2. Scoped DoH covering the HTTP rule's exact domains succeeds even with UDP general DNS,
        //    but an uncovered HTTP domain is refused.
        let pr_fixed = make_rt(None);
        let scoped_doh = DnsPolicy {
            remote: DnsResolver {
                address: "1.1.1.1".into(),
                bootstrap_ips: vec![],
            },
            domestic: DnsResolver {
                address: "1.1.1.1".into(),
                bootstrap_ips: vec![],
            },
            domestic_domains: None,
            lookups: vec![
                DnsLookup {
                    address: "1.1.1.1".into(),
                    bootstrap_ips: vec![],
                    domains: None,
                    lists: vec![],
                },
                DnsLookup {
                    address: "https://9.9.9.9/dns-query".into(),
                    bootstrap_ips: vec![],
                    domains: Some(vec!["domain:work.example".into()]),
                    lists: vec![],
                },
            ],
            system_domains: vec![],
        };
        let covered_routes = RouteModelV2 {
            version: ROUTE_MODEL_V2_VERSION,
            rules: vec![EffectiveRuleV2 {
                id: "r-work".into(),
                target: EffectiveTarget::Server { slot: 1 },
                domains: vec!["full:api.work.example".into()],
                ips: vec![],
                origin: EffectiveRouteOrigin::Custom { index: 0 },
            }],
            dns_servers: vec!["1.1.1.1".into()],
            static_hosts: BTreeMap::new(),
            fallback_action: Some(RouteAction::Proxy),
            domain_strategy: Some(RouteDomainStrategy::IpIfNonMatch),
            fake_dns: false,
            dns_policy: Some(scoped_doh),
        };
        assert!(validate_policy_routing(&covered_routes, Some(&pr_fixed)).is_ok());
        let mut uncovered = covered_routes.clone();
        uncovered.rules[0]
            .domains
            .push("domain:other.example".into());
        assert_eq!(
            validate_policy_routing(&uncovered, Some(&pr_fixed)),
            Err(PolicyError::Code(PolicyErrorCode::PolicyDnsConflict))
        );

        // 3. HTTP primary + DoH emits fail-closed UDP port-53 block rule; HTTP Recovery candidate
        //    under UDP-only DNS is excluded with reason "policy".
        let http_primary_routes = RouteModelV2 {
            version: ROUTE_MODEL_V2_VERSION,
            rules: vec![],
            dns_servers: vec!["https://1.1.1.1/dns-query".into()],
            static_hosts: BTreeMap::new(),
            fallback_action: Some(RouteAction::Direct),
            domain_strategy: Some(RouteDomainStrategy::IpIfNonMatch),
            fake_dns: false,
            dns_policy: None,
        };
        let (compiled_http_prim, _) = compile_xray_outbound_config_v2_with_manifest(
            http_srv.clone(),
            &http_primary_routes,
            10890,
            PacketBackend::XrayTun,
            1500,
            &RuntimeOptions::default(),
        )
        .unwrap();
        let http_cfg: Value = serde_json::from_slice(&compiled_http_prim.config).unwrap();
        assert!(
            http_cfg["routing"]["rules"]
                .as_array()
                .unwrap()
                .iter()
                .any(|r| {
                    r["inboundTag"] == json!(["elarni-dns-client"])
                        && r["network"] == "udp"
                        && r["port"] == 53
                        && r["outboundTag"] == "elarni-block"
                })
        );

        let udp_routes = RouteModelV2 {
            version: ROUTE_MODEL_V2_VERSION,
            rules: vec![],
            dns_servers: vec!["1.1.1.1".into()],
            static_hosts: BTreeMap::new(),
            fallback_action: Some(RouteAction::Proxy),
            domain_strategy: Some(RouteDomainStrategy::IpIfNonMatch),
            fake_dns: false,
            dns_policy: None,
        };
        let rec_rt = RuntimeOptions {
            failover_candidates: vec![FailoverCandidate {
                server: json!({"outbounds": [http_srv.clone()]}),
                routes: None,
                routes_v2: None,
                same_routes: true,
                preferred_ip: None,
                same_geofiles: true,
            }],
            ..Default::default()
        };
        let rec_compiled = compile_profile_v2(
            json!({"outbounds": [primary.clone()]}),
            &udp_routes,
            10890,
            PacketBackend::XrayTun,
            1500,
            &rec_rt,
            None,
        )
        .unwrap();
        assert_eq!(rec_compiled.left_out.len(), 1);
        assert_eq!(rec_compiled.left_out[0].reason, "policy");

        // 4. Per-member preferredIp: tunnel IPv4 + member IPv6/Automatic upgrades queryStrategy to
        //    UseIP, enables checkIPv6, and keeps ForceIPv4 on primary and inheriting members.
        let mixed_pref_rt = RuntimeOptions {
            preferred_ip: PreferredIp::Ipv4,
            policy_routing: Some(PolicyRoutingRuntime {
                version: ROUTING_POLICY_VERSION,
                revision: Some(4),
                budget_class: DeviceClass::Desktop,
                servers: vec![
                    PolicyServerTarget {
                        slot: 0,
                        server: fixed_vless.clone(),
                        preferred_ip: Some(PreferredIp::Ipv6),
                        dns_hosts: BTreeMap::new(),
                    },
                    PolicyServerTarget {
                        slot: 1,
                        server: vless("v2", "v2.example", "00000000-0000-4000-8000-000000000003"),
                        preferred_ip: Some(PreferredIp::Automatic),
                        dns_hosts: BTreeMap::new(),
                    },
                ],
                groups: vec![],
            }),
            ..RuntimeOptions::default()
        };
        let pref_routes = RouteModelV2 {
            version: ROUTE_MODEL_V2_VERSION,
            rules: vec![
                EffectiveRuleV2 {
                    id: "r-v6".into(),
                    target: EffectiveTarget::Server { slot: 0 },
                    domains: vec!["domain:v6.example".into()],
                    ips: vec![],
                    origin: EffectiveRouteOrigin::Custom { index: 0 },
                },
                EffectiveRuleV2 {
                    id: "r-auto".into(),
                    target: EffectiveTarget::Server { slot: 1 },
                    domains: vec!["domain:auto.example".into()],
                    ips: vec![],
                    origin: EffectiveRouteOrigin::Custom { index: 1 },
                },
            ],
            dns_servers: vec!["https://1.1.1.1/dns-query".into()],
            static_hosts: BTreeMap::new(),
            fallback_action: Some(RouteAction::Proxy),
            domain_strategy: Some(RouteDomainStrategy::IpIfNonMatch),
            fake_dns: false,
            dns_policy: None,
        };
        let (pref_compiled, _) = compile_xray_outbound_config_v2_with_manifest(
            primary,
            &pref_routes,
            10890,
            PacketBackend::XrayTun,
            1500,
            &mixed_pref_rt,
        )
        .unwrap();
        let pref_cfg: Value = serde_json::from_slice(&pref_compiled.config).unwrap();
        assert_eq!(pref_cfg["dns"]["queryStrategy"], "UseIP");
        assert_eq!(
            pref_cfg["outbounds"][0]["streamSettings"]["sockopt"]["domainStrategy"],
            "ForceIPv4"
        );
        let dns_ob = pref_cfg["outbounds"]
            .as_array()
            .unwrap()
            .iter()
            .find(|o| o["tag"] == "elarni-dns")
            .unwrap();
        assert_eq!(dns_ob["settings"]["checkIPv6"], true);
        assert!(pref_cfg["outbounds"].as_array().unwrap().iter().any(|o| {
            o["tag"]
                .as_str()
                .is_some_and(|t| t.starts_with("elarni-policy-fixed-"))
                && o["streamSettings"]["sockopt"]["domainStrategy"] == "ForceIPv6"
        }));
    }

    #[test]
    fn pr21_round1_preliminary_and_secondary_dns_never_escape_direct() {
        use crate::compiler::{CompileError, compile_xray_outbound_config_v2_with_manifest};
        use crate::model::{
            DeviceClass, DnsLookup, DnsPolicy, DnsResolver, EffectiveRouteOrigin, EffectiveRuleV2,
            EffectiveTarget, PacketBackend, PolicyRoutingRuntime, PolicyServerTarget,
            ProfileDnsMode, ROUTE_MODEL_V2_VERSION, RouteAction, RouteDomainStrategy, RouteModelV2,
            RuntimeOptions,
        };
        use crate::policy::ROUTING_POLICY_VERSION;
        use crate::profile::compile_profile_v2;
        use serde_json::json;
        use std::collections::BTreeMap;

        let vless = |tag: &str, host: &str, uuid: &str| {
            json!({
                "tag": tag,
                "protocol": "vless",
                "settings": {"vnext": [{"address": host, "port": 443, "users": [{"id": uuid, "encryption": "none"}]}]},
                "streamSettings": {"network": "tcp", "security": "tls", "tlsSettings": {"serverName": host}}
            })
        };
        let http_ob = |tag: &str, host: &str| {
            json!({
                "tag": tag,
                "protocol": "http",
                "settings": {"servers": [{"address": host, "port": 8080}]}
            })
        };

        // 1a. HTTP primary + UDP-only DNS + IPOnDemand + fixed IP rule + fallbackAction: Direct
        // must be rejected with PolicyDnsConflict (preliminary DNS cannot use UDP over HTTP).
        let pr_fixed_vless = PolicyRoutingRuntime {
            version: ROUTING_POLICY_VERSION,
            revision: Some(1),
            budget_class: DeviceClass::Desktop,
            servers: vec![PolicyServerTarget {
                slot: 0,
                server: vless(
                    "fixed-vless",
                    "fixed.example",
                    "00000000-0000-4000-8000-000000000010",
                ),
                preferred_ip: None,
                dns_hosts: BTreeMap::new(),
            }],
            groups: vec![],
        };
        let ip_on_demand_routes = RouteModelV2 {
            version: ROUTE_MODEL_V2_VERSION,
            rules: vec![EffectiveRuleV2 {
                id: "ip-rule".into(),
                target: EffectiveTarget::Server { slot: 0 },
                domains: vec![],
                ips: vec!["198.51.100.0/24".into()],
                origin: EffectiveRouteOrigin::Custom { index: 0 },
            }],
            dns_servers: vec!["1.1.1.1".into()],
            static_hosts: BTreeMap::new(),
            fallback_action: Some(RouteAction::Direct),
            domain_strategy: Some(RouteDomainStrategy::IpOnDemand),
            fake_dns: false,
            dns_policy: None,
        };
        let rt_fixed = RuntimeOptions {
            policy_routing: Some(pr_fixed_vless),
            ..Default::default()
        };
        let err = compile_xray_outbound_config_v2_with_manifest(
            http_ob("primary-http", "http.example"),
            &ip_on_demand_routes,
            10890,
            PacketBackend::XrayTun,
            1500,
            &rt_fixed,
        )
        .unwrap_err();
        assert!(
            matches!(err, CompileError::PolicyDnsConflict(_)),
            "1a standalone: expected PolicyDnsConflict, got {err:?}"
        );
        let err_prof = compile_profile_v2(
            json!({"outbounds": [http_ob("primary-http", "http.example")]}),
            &ip_on_demand_routes,
            10890,
            PacketBackend::XrayTun,
            1500,
            &rt_fixed,
            None,
        )
        .err()
        .expect("1a profile must fail");
        assert!(
            matches!(err_prof, CompileError::PolicyDnsConflict(_)),
            "1a profile: expected PolicyDnsConflict, got {err_prof:?}"
        );

        // 1b. Two UDP resolvers + fallbackAction: Direct must pin BOTH resolvers to elarni-proxy
        // ahead of elarni-direct (both via dns_servers and via dns_policy).
        let two_udp_routes = RouteModelV2 {
            version: ROUTE_MODEL_V2_VERSION,
            rules: vec![EffectiveRuleV2 {
                id: "ip-rule".into(),
                target: EffectiveTarget::Server { slot: 0 },
                domains: vec![],
                ips: vec!["198.51.100.0/24".into()],
                origin: EffectiveRouteOrigin::Custom { index: 0 },
            }],
            dns_servers: vec!["1.1.1.1".into(), "8.8.8.8".into()],
            static_hosts: BTreeMap::new(),
            fallback_action: Some(RouteAction::Direct),
            domain_strategy: Some(RouteDomainStrategy::IpOnDemand),
            fake_dns: false,
            dns_policy: None,
        };
        let (compiled_two, _) = compile_xray_outbound_config_v2_with_manifest(
            vless(
                "primary",
                "primary.example",
                "00000000-0000-4000-8000-000000000001",
            ),
            &two_udp_routes,
            10890,
            PacketBackend::XrayTun,
            1500,
            &rt_fixed,
        )
        .unwrap();
        let cfg_two: Value = serde_json::from_slice(&compiled_two.config).unwrap();
        let rules_two = cfg_two["routing"]["rules"].as_array().unwrap();
        let direct_fallback_idx = rules_two
            .iter()
            .position(|r| r["outboundTag"] == "elarni-direct" && r.get("ip").is_none())
            .expect("direct fallback rule");
        for resolver_ip in ["1.1.1.1", "8.8.8.8"] {
            let pin_idx = rules_two
                .iter()
                .position(|r| {
                    r["inboundTag"] == json!(["elarni-dns-client"])
                        && r["outboundTag"] == "elarni-proxy"
                        && r["ip"] == json!([resolver_ip])
                        && r["port"] == 53
                })
                .unwrap_or_else(|| panic!("1b missing pin for {resolver_ip}: {rules_two:?}"));
            assert!(
                pin_idx < direct_fallback_idx,
                "1b pin for {resolver_ip} must precede direct fallback"
            );
        }

        let mut two_udp_policy_routes = two_udp_routes.clone();
        two_udp_policy_routes.dns_policy = Some(DnsPolicy {
            remote: DnsResolver {
                address: "1.1.1.1".into(),
                bootstrap_ips: vec![],
            },
            domestic: DnsResolver {
                address: "8.8.8.8".into(),
                bootstrap_ips: vec![],
            },
            domestic_domains: None,
            lookups: vec![
                DnsLookup {
                    address: "1.1.1.1".into(),
                    bootstrap_ips: vec![],
                    domains: None,
                    lists: vec![],
                },
                DnsLookup {
                    address: "8.8.8.8".into(),
                    bootstrap_ips: vec![],
                    domains: None,
                    lists: vec![],
                },
            ],
            system_domains: vec![],
        });
        let (compiled_two_pol, _) = compile_xray_outbound_config_v2_with_manifest(
            vless(
                "primary",
                "primary.example",
                "00000000-0000-4000-8000-000000000001",
            ),
            &two_udp_policy_routes,
            10890,
            PacketBackend::XrayTun,
            1500,
            &rt_fixed,
        )
        .unwrap();
        let cfg_two_pol: Value = serde_json::from_slice(&compiled_two_pol.config).unwrap();
        let rules_two_pol = cfg_two_pol["routing"]["rules"].as_array().unwrap();
        for resolver_ip in ["1.1.1.1", "8.8.8.8"] {
            assert!(
                rules_two_pol.iter().any(|r| {
                    r["inboundTag"] == json!(["elarni-dns-client"])
                        && r["outboundTag"] == "elarni-proxy"
                        && r["ip"] == json!([resolver_ip])
                        && r["port"] == 53
                }),
                "1b dns_policy missing pin for {resolver_ip}"
            );
        }

        // 1c. Inherited provider DNS with a provider rule covering ONLY TCP 443 for
        // elarni-dns-client followed by MATCH,DIRECT must STILL pin UDP/TCP 53 ahead of direct.
        let provider_partial_dns = json!({
            "outbounds": [
                vless("proxy", "primary.example", "00000000-0000-4000-8000-000000000001"),
                {"tag": "direct", "protocol": "freedom", "settings": {}}
            ],
            "dns": {
                "tag": "elarni-dns-client",
                "servers": ["https://1.1.1.1/dns-query", "8.8.8.8"]
            },
            "routing": {
                "domainStrategy": "IPIfNonMatch",
                "rules": [
                    {"type": "field", "inboundTag": ["elarni-dns-client"], "network": "tcp", "port": 443, "outboundTag": "proxy"},
                    {"type": "field", "network": "tcp,udp", "outboundTag": "direct"}
                ]
            }
        });
        let inherit_rt = RuntimeOptions {
            profile_dns_mode: ProfileDnsMode::Inherit,
            ..Default::default()
        };
        let inherit_routes = RouteModelV2 {
            version: ROUTE_MODEL_V2_VERSION,
            rules: vec![],
            dns_servers: vec!["1.1.1.1".into()],
            static_hosts: BTreeMap::new(),
            fallback_action: None,
            domain_strategy: Some(RouteDomainStrategy::IpIfNonMatch),
            fake_dns: false,
            dns_policy: None,
        };
        let compiled_partial = compile_profile_v2(
            provider_partial_dns,
            &inherit_routes,
            10890,
            PacketBackend::XrayTun,
            1500,
            &inherit_rt,
            None,
        )
        .unwrap();
        let cfg_partial: Value = serde_json::from_slice(&compiled_partial.config).unwrap();
        let rules_partial = cfg_partial["routing"]["rules"].as_array().unwrap();
        let match_direct_idx = rules_partial
            .iter()
            .position(|r| r["outboundTag"] == "direct" && r.get("inboundTag").is_none())
            .expect("provider MATCH,DIRECT rule");
        for ip in ["1.1.1.1", "8.8.8.8"] {
            let pin53 = rules_partial
                .iter()
                .position(|r| {
                    r["inboundTag"] == json!(["elarni-dns-client"])
                        && r["outboundTag"] == "proxy"
                        && r["ip"] == json!([ip])
                        && r["port"] == 53
                        && r["network"].as_str().is_some_and(|n| n.contains("udp"))
                })
                .unwrap_or_else(|| panic!("1c missing UDP 53 pin for {ip}: {rules_partial:?}"));
            assert!(
                pin53 < match_direct_idx,
                "1c UDP 53 pin for {ip} must precede provider MATCH,DIRECT"
            );
        }
    }

    #[test]
    fn pr21_round1_provider_balancer_http_fallback_enforces_f6() {
        use crate::compiler::CompileError;
        use crate::model::{
            PacketBackend, ROUTE_MODEL_V2_VERSION, RouteAction, RouteDomainStrategy, RouteModelV2,
            RuntimeOptions,
        };
        use crate::profile::compile_profile_v2;
        use serde_json::json;
        use std::collections::BTreeMap;

        let provider = json!({
            "outbounds": [
                {
                    "tag": "vless-a",
                    "protocol": "vless",
                    "settings": {"vnext": [{"address": "a.example", "port": 443, "users": [{"id": "00000000-0000-4000-8000-000000000001", "encryption": "none"}]}]},
                    "streamSettings": {"network": "tcp", "security": "tls", "tlsSettings": {"serverName": "a.example"}}
                },
                {
                    "tag": "http-fb",
                    "protocol": "http",
                    "settings": {"servers": [{"address": "fb.example", "port": 8080}]}
                }
            ],
            "observatory": {"subjectSelector": ["vless-a"]},
            "routing": {
                "domainStrategy": "IPIfNonMatch",
                "balancers": [{
                    "tag": "lb-main",
                    "selector": ["vless-a"],
                    "fallbackTag": "http-fb",
                    "strategy": {"type": "leastPing"}
                }],
                "rules": [{
                    "type": "field",
                    "network": "tcp,udp",
                    "balancerTag": "lb-main"
                }]
            }
        });
        let udp_routes = RouteModelV2 {
            version: ROUTE_MODEL_V2_VERSION,
            rules: vec![],
            dns_servers: vec!["1.1.1.1".into()],
            static_hosts: BTreeMap::new(),
            fallback_action: Some(RouteAction::Proxy),
            domain_strategy: Some(RouteDomainStrategy::IpIfNonMatch),
            fake_dns: false,
            dns_policy: None,
        };
        let err = compile_profile_v2(
            provider.clone(),
            &udp_routes,
            10890,
            PacketBackend::XrayTun,
            1500,
            &RuntimeOptions::default(),
            None,
        )
        .err()
        .expect("provider balancer HTTP fallbackTag must fail");
        assert!(
            matches!(err, CompileError::PolicyDnsConflict(_)),
            "provider balancer HTTP fallbackTag with UDP-only DNS must fail with PolicyDnsConflict, got {err:?}"
        );

        let mut doh_routes = udp_routes;
        doh_routes.dns_servers = vec!["https://1.1.1.1/dns-query".into()];
        assert!(
            compile_profile_v2(
                provider,
                &doh_routes,
                10890,
                PacketBackend::XrayTun,
                1500,
                &RuntimeOptions::default(),
                None,
            )
            .is_ok()
        );
    }

    #[test]
    fn pr21_round1_named_doh_never_invents_unconfigured_1_1_1_1() {
        use crate::compiler::compile_xray_outbound_config_v2_with_manifest;
        use crate::model::{
            DnsLookup, DnsPolicy, DnsResolver, PacketBackend, ProfileDnsMode,
            ROUTE_MODEL_V2_VERSION, RouteAction, RouteDomainStrategy, RouteModelV2, RuntimeOptions,
        };
        use crate::profile::compile_profile_v2;
        use serde_json::json;
        use std::collections::BTreeMap;

        let vless = json!({
            "tag": "proxy",
            "protocol": "vless",
            "settings": {"vnext": [{"address": "p.example", "port": 443, "users": [{"id": "00000000-0000-4000-8000-000000000001", "encryption": "none"}]}]},
            "streamSettings": {"network": "tcp", "security": "tls", "tlsSettings": {"serverName": "p.example"}}
        });
        let named_doh_routes = RouteModelV2 {
            version: ROUTE_MODEL_V2_VERSION,
            rules: vec![],
            dns_servers: vec!["https://dns.example/dns-query".into()],
            static_hosts: BTreeMap::new(),
            fallback_action: Some(RouteAction::Proxy),
            domain_strategy: Some(RouteDomainStrategy::AsIs),
            fake_dns: false,
            dns_policy: Some(DnsPolicy {
                remote: DnsResolver {
                    address: "https://dns.example/dns-query".into(),
                    bootstrap_ips: vec![],
                },
                domestic: DnsResolver {
                    address: "https://dns.example/dns-query".into(),
                    bootstrap_ips: vec![],
                },
                domestic_domains: None,
                lookups: vec![DnsLookup {
                    address: "https://dns.example/dns-query".into(),
                    bootstrap_ips: vec![],
                    domains: None,
                    lists: vec![],
                }],
                system_domains: vec![],
            }),
        };

        let check_no_invented_1111 = |label: &str, bytes: &[u8]| {
            let cfg: Value = serde_json::from_slice(bytes).unwrap();
            let dns_ob = cfg["outbounds"]
                .as_array()
                .unwrap()
                .iter()
                .find(|o| o["protocol"] == "dns")
                .unwrap();
            assert!(
                dns_ob["settings"].get("address").is_none(),
                "{label}: named DoH must not invent forwarding address: {}",
                dns_ob["settings"]
            );
            assert_eq!(
                dns_ob["settings"]["rules"],
                json!([
                    {"action": "hijack", "qType": "1,28"},
                    {"action": "return"}
                ]),
                "{label}: non-A/AAAA (including TXT/HTTPS/SVCB) must return empty without forwarding"
            );
            let rules = cfg["routing"]["rules"].as_array().unwrap();
            assert!(
                !rules.iter().any(|r| r["ip"] == json!(["1.1.1.1"])),
                "{label}: must not emit synthetic 1.1.1.1 pin rule: {rules:?}"
            );
        };

        // Standalone v2
        let (standalone, _) = compile_xray_outbound_config_v2_with_manifest(
            vless.clone(),
            &named_doh_routes,
            10890,
            PacketBackend::XrayTun,
            1500,
            &RuntimeOptions::default(),
        )
        .unwrap();
        check_no_invented_1111("standalone-v2", &standalone.config);

        // Profile v2 with routing DNS
        let prof_routing = compile_profile_v2(
            json!({"outbounds": [vless.clone()]}),
            &named_doh_routes,
            10890,
            PacketBackend::XrayTun,
            1500,
            &RuntimeOptions::default(),
            None,
        )
        .unwrap();
        check_no_invented_1111("profile-v2-routing", &prof_routing.config);

        // Profile v2 with inherited provider named-DoH DNS
        let prof_inherit = compile_profile_v2(
            json!({
                "outbounds": [vless],
                "dns": {"servers": ["https://dns.example/dns-query"]}
            }),
            &named_doh_routes,
            10890,
            PacketBackend::XrayTun,
            1500,
            &RuntimeOptions {
                profile_dns_mode: ProfileDnsMode::Inherit,
                ..Default::default()
            },
            None,
        )
        .unwrap();
        check_no_invented_1111("profile-v2-inherited", &prof_inherit.config);
    }

    #[test]
    fn pr21_round1_invalid_resolvers_rejected_identically_in_save_standalone_and_inherited_dns() {
        use crate::compiler::{CompileError, compile_xray_outbound_config_v2_with_manifest};
        use crate::model::{
            DnsLookup, DnsPolicy, DnsResolver, PacketBackend, ProfileDnsMode,
            ROUTE_MODEL_V2_VERSION, RouteAction, RouteDomainStrategy, RouteModelV2, RuntimeOptions,
        };
        use crate::policy::validate_policy_routing;
        use crate::profile::compile_profile_v2;
        use serde_json::json;
        use std::collections::BTreeMap;

        let vless = json!({
            "tag": "proxy",
            "protocol": "vless",
            "settings": {"vnext": [{"address": "p.example", "port": 443, "users": [{"id": "00000000-0000-4000-8000-000000000001", "encryption": "none"}]}]},
            "streamSettings": {"network": "tcp", "security": "tls", "tlsSettings": {"serverName": "p.example"}}
        });

        for bad in [
            "tcp://192.0.2.1:0",
            "tcp://dns.example:53",
            "https://",
            "https:///dns-query",
            "https:dns.example",
            "tcp://192.0.2.1:+53",
            "tcp://[2001:db8::1]:+53",
            "https://dns.example/%ZZ",
            "https://dns.example/dns-query?a=%2",
            "https://dns.example:+443/dns-query",
            "https://dns.example:/dns-query",
            "https://dns.example\\foo",
        ] {
            let routes_servers = RouteModelV2 {
                version: ROUTE_MODEL_V2_VERSION,
                rules: vec![],
                dns_servers: vec![bad.to_owned()],
                static_hosts: BTreeMap::new(),
                fallback_action: Some(RouteAction::Proxy),
                domain_strategy: Some(RouteDomainStrategy::AsIs),
                fake_dns: false,
                dns_policy: None,
            };
            assert!(
                validate_policy_routing(&routes_servers, None).is_err(),
                "save validation (dns_servers) must reject {bad}"
            );
            assert!(
                matches!(
                    compile_xray_outbound_config_v2_with_manifest(
                        vless.clone(),
                        &routes_servers,
                        10890,
                        PacketBackend::XrayTun,
                        1500,
                        &RuntimeOptions::default(),
                    ),
                    Err(CompileError::InvalidDns)
                ),
                "standalone compile (dns_servers) must reject {bad} with InvalidDns"
            );

            let routes_policy = RouteModelV2 {
                dns_servers: vec!["https://1.1.1.1/dns-query".into()],
                dns_policy: Some(DnsPolicy {
                    remote: DnsResolver {
                        address: bad.to_owned(),
                        bootstrap_ips: vec![],
                    },
                    domestic: DnsResolver {
                        address: "https://1.1.1.1/dns-query".into(),
                        bootstrap_ips: vec![],
                    },
                    domestic_domains: None,
                    lookups: vec![DnsLookup {
                        address: bad.to_owned(),
                        bootstrap_ips: vec![],
                        domains: None,
                        lists: vec![],
                    }],
                    system_domains: vec![],
                }),
                ..routes_servers.clone()
            };
            assert!(
                validate_policy_routing(&routes_policy, None).is_err(),
                "save validation (dns_policy) must reject {bad}"
            );

            let valid_routes = RouteModelV2 {
                dns_servers: vec!["https://1.1.1.1/dns-query".into()],
                ..routes_servers
            };
            let inherit_err = compile_profile_v2(
                json!({"outbounds": [vless.clone()], "dns": {"servers": [bad]}}),
                &valid_routes,
                10890,
                PacketBackend::XrayTun,
                1500,
                &RuntimeOptions {
                    profile_dns_mode: ProfileDnsMode::Inherit,
                    ..Default::default()
                },
                None,
            )
            .err()
            .expect("inherited provider DNS must reject invalid resolver");
            assert!(
                matches!(inherit_err, CompileError::InvalidDns),
                "inherited provider DNS must reject {bad} with InvalidDns, got {inherit_err:?}"
            );
        }

        // Provider-only schemes must also reject malformed authority, non-decimal ports, and bad escapes.
        let valid_routes = RouteModelV2 {
            version: ROUTE_MODEL_V2_VERSION,
            rules: vec![],
            dns_servers: vec!["https://1.1.1.1/dns-query".into()],
            static_hosts: BTreeMap::new(),
            fallback_action: Some(RouteAction::Proxy),
            domain_strategy: Some(RouteDomainStrategy::AsIs),
            fake_dns: false,
            dns_policy: None,
        };
        for bad_provider in [
            "udp://192.0.2.1:+53",
            "udp://[2001:db8::1]:+53",
            "h2c:///dns-query",
            "h2c:dns.example",
            "h2c://dns.example/%ZZ",
            "h2c://dns.example:+80/dns-query",
            "quic:///dns-query",
            "quic:dns.example",
            "quic://dns.example/%ZZ",
            "quic://dns.example:+853",
        ] {
            let err = compile_profile_v2(
                json!({"outbounds": [vless.clone()], "dns": {"servers": [bad_provider]}}),
                &valid_routes,
                10890,
                PacketBackend::XrayTun,
                1500,
                &RuntimeOptions {
                    profile_dns_mode: ProfileDnsMode::Inherit,
                    ..Default::default()
                },
                None,
            )
            .err()
            .unwrap_or_else(|| panic!("inherited provider DNS must reject {bad_provider}"));
            assert!(
                matches!(err, CompileError::InvalidDns),
                "inherited provider DNS must reject {bad_provider} with InvalidDns, got {err:?}"
            );
        }
    }

    #[test]
    fn pr21_round1_dual_stack_fakedns_and_mixed_profile_preferred_ip() {
        use crate::compiler::compile_xray_outbound_config_v2_with_manifest;
        use crate::model::{
            DeviceClass, EffectiveRouteOrigin, EffectiveRuleV2, EffectiveTarget, PacketBackend,
            PolicyRoutingRuntime, PolicyServerTarget, PreferredIp, ROUTE_MODEL_V2_VERSION,
            RouteAction, RouteDomainStrategy, RouteModelV2, RuntimeOptions,
        };
        use crate::policy::ROUTING_POLICY_VERSION;
        use crate::profile::compile_profile_v2;
        use serde_json::json;
        use std::collections::BTreeMap;

        let vless = |tag: &str, host: &str, uuid: &str| {
            json!({
                "tag": tag,
                "protocol": "vless",
                "settings": {"vnext": [{"address": host, "port": 443, "users": [{"id": uuid, "encryption": "none"}]}]},
                "streamSettings": {"network": "tcp", "security": "tls", "tlsSettings": {"serverName": host}}
            })
        };

        let routes_fakedns = RouteModelV2 {
            version: ROUTE_MODEL_V2_VERSION,
            rules: vec![
                EffectiveRuleV2 {
                    id: "r-inherit".into(),
                    target: EffectiveTarget::Server { slot: 0 },
                    domains: vec!["domain:inherit.example".into()],
                    ips: vec![],
                    origin: EffectiveRouteOrigin::Custom { index: 0 },
                },
                EffectiveRuleV2 {
                    id: "r-v6".into(),
                    target: EffectiveTarget::Server { slot: 1 },
                    domains: vec!["domain:v6.example".into()],
                    ips: vec![],
                    origin: EffectiveRouteOrigin::Custom { index: 1 },
                },
            ],
            dns_servers: vec!["https://1.1.1.1/dns-query".into()],
            static_hosts: BTreeMap::new(),
            fallback_action: Some(RouteAction::Proxy),
            domain_strategy: Some(RouteDomainStrategy::IpIfNonMatch),
            fake_dns: true,
            dns_policy: None,
        };
        let pr_mixed = PolicyRoutingRuntime {
            version: ROUTING_POLICY_VERSION,
            revision: Some(1),
            budget_class: DeviceClass::Desktop,
            servers: vec![
                PolicyServerTarget {
                    slot: 0,
                    server: vless(
                        "inherit-srv",
                        "inherit.example",
                        "00000000-0000-4000-8000-000000000010",
                    ),
                    preferred_ip: None,
                    dns_hosts: BTreeMap::new(),
                },
                PolicyServerTarget {
                    slot: 1,
                    server: vless(
                        "v6-srv",
                        "v6.example",
                        "00000000-0000-4000-8000-000000000011",
                    ),
                    preferred_ip: Some(PreferredIp::Ipv6),
                    dns_hosts: BTreeMap::new(),
                },
            ],
            groups: vec![],
        };

        // Finding 6: Standalone IPv4 tunnel upgraded to UseIP by explicit IPv6 member emits both
        // IPv4 (198.18.0.0/15) and IPv6 (fc00::/18) pools in fakeDns.
        let rt_standalone = RuntimeOptions {
            preferred_ip: PreferredIp::Ipv4,
            policy_routing: Some(pr_mixed.clone()),
            ..Default::default()
        };
        let (standalone, _) = compile_xray_outbound_config_v2_with_manifest(
            vless(
                "primary",
                "primary.example",
                "00000000-0000-4000-8000-000000000001",
            ),
            &routes_fakedns,
            10890,
            PacketBackend::XrayTun,
            1500,
            &rt_standalone,
        )
        .unwrap();
        let cfg_sa: Value = serde_json::from_slice(&standalone.config).unwrap();
        assert_eq!(cfg_sa["dns"]["queryStrategy"], "UseIP");
        assert_eq!(
            cfg_sa["fakeDns"],
            json!([
                {"ipPool": "198.18.0.0/15", "poolSize": 65535},
                {"ipPool": "fc00::/18", "poolSize": 65535}
            ])
        );

        // Finding 7 + Finding 6: Profile compilation with unspecified preferred_ip (effective
        // Automatic) + one inheriting member + one explicit IPv6 member MUST keep dual-stack
        // fakeDns and MUST NOT stamp ForceIPv4 onto the inheriting member!
        let rt_profile = RuntimeOptions {
            preferred_ip: PreferredIp::Ipv4, // Default in RuntimeOptions; profile arg is None -> Automatic
            policy_routing: Some(pr_mixed),
            ..Default::default()
        };
        let compiled_prof = compile_profile_v2(
            json!({"outbounds": [vless("primary", "primary.example", "00000000-0000-4000-8000-000000000001")]}),
            &routes_fakedns,
            10890,
            PacketBackend::XrayTun,
            1500,
            &rt_profile,
            None,
        )
        .unwrap();
        let cfg_prof: Value = serde_json::from_slice(&compiled_prof.config).unwrap();
        assert_eq!(cfg_prof["dns"]["queryStrategy"], "UseIP");
        assert_eq!(
            cfg_prof["fakeDns"],
            json!([
                {"ipPool": "198.18.0.0/15", "poolSize": 65535},
                {"ipPool": "fc00::/18", "poolSize": 65535}
            ])
        );
        let obs = cfg_prof["outbounds"].as_array().unwrap();
        let inherit_ob = obs
            .iter()
            .find(|o| o["settings"]["vnext"][0]["address"] == "inherit.example")
            .expect("inheriting member outbound");
        let v6_ob = obs
            .iter()
            .find(|o| o["settings"]["vnext"][0]["address"] == "v6.example")
            .expect("v6 member outbound");
        assert!(
            inherit_ob
                .pointer("/streamSettings/sockopt/domainStrategy")
                .is_none(),
            "inheriting member under Automatic profile must not be forced to IPv4: {inherit_ob}"
        );
        assert_eq!(
            v6_ob.pointer("/streamSettings/sockopt/domainStrategy"),
            Some(&json!("ForceIPv6"))
        );
    }

    #[test]
    fn pr21_round2_preliminary_dns_custom_tag_skip_fallback_and_network_array() {
        use crate::model::{
            PacketBackend, ProfileDnsMode, ROUTE_MODEL_V2_VERSION, RouteDomainStrategy,
            RouteModelV2, RuntimeOptions,
        };
        use crate::profile::compile_profile_v2;
        use serde_json::json;
        use std::collections::BTreeMap;

        let vless = json!({
            "tag": "proxy",
            "protocol": "vless",
            "settings": {"vnext": [{"address": "primary.example", "port": 443, "users": [{"id": "00000000-0000-4000-8000-000000000001", "encryption": "none"}]}]},
            "streamSettings": {"network": "tcp", "security": "tls", "tlsSettings": {"serverName": "primary.example"}}
        });
        let inherit_rt = RuntimeOptions {
            profile_dns_mode: ProfileDnsMode::Inherit,
            ..Default::default()
        };
        let inherit_routes = RouteModelV2 {
            version: ROUTE_MODEL_V2_VERSION,
            rules: vec![],
            dns_servers: vec!["1.1.1.1".into()],
            static_hosts: BTreeMap::new(),
            fallback_action: None,
            domain_strategy: Some(RouteDomainStrategy::IpIfNonMatch),
            fake_dns: false,
            dns_policy: None,
        };

        // 1a. Secondary resolver with its own custom `tag` ahead of MATCH,DIRECT must pin under that tag.
        let compiled_tag = compile_profile_v2(
            json!({
                "outbounds": [vless.clone(), {"tag": "direct", "protocol": "freedom", "settings": {}}],
                "dns": {
                    "tag": "dns-main",
                    "servers": [
                        "192.0.2.53",
                        {"address": "192.0.2.54", "tag": "dns-sec"}
                    ]
                },
                "routing": {
                    "domainStrategy": "IPIfNonMatch",
                    "rules": [
                        {"type": "field", "inboundTag": ["dns-main"], "network": "tcp,udp", "port": 53, "outboundTag": "proxy"},
                        {"type": "field", "network": "tcp,udp", "outboundTag": "direct"}
                    ]
                }
            }),
            &inherit_routes,
            10890,
            PacketBackend::XrayTun,
            1500,
            &inherit_rt,
            None,
        )
        .unwrap();
        let cfg_tag: Value = serde_json::from_slice(&compiled_tag.config).unwrap();
        let rules_tag = cfg_tag["routing"]["rules"].as_array().unwrap();
        let direct_idx = rules_tag
            .iter()
            .position(|r| r["outboundTag"] == "direct" && r.get("inboundTag").is_none())
            .unwrap();
        let sec_pin = rules_tag
            .iter()
            .position(|r| {
                r["inboundTag"] == json!(["dns-sec"])
                    && r["outboundTag"] == "proxy"
                    && r["ip"] == json!(["192.0.2.54"])
                    && r["port"] == 53
                    && r["network"].as_str().is_some_and(|n| n.contains("udp"))
            })
            .unwrap_or_else(|| panic!("missing per-server tag pin for dns-sec: {rules_tag:?}"));
        assert!(sec_pin < direct_idx);

        // 1b. Domain-matched resolver with `skipFallback: true` ahead of MATCH,DIRECT must be pinned.
        let compiled_scoped = compile_profile_v2(
            json!({
                "outbounds": [vless.clone(), {"tag": "direct", "protocol": "freedom", "settings": {}}],
                "dns": {
                    "tag": "dns-main",
                    "servers": [
                        "192.0.2.53",
                        {"address": "192.0.2.55", "domains": ["domain:scoped.example"], "skipFallback": true}
                    ]
                },
                "routing": {
                    "domainStrategy": "IPIfNonMatch",
                    "rules": [
                        {"type": "field", "network": "tcp,udp", "outboundTag": "direct"}
                    ]
                }
            }),
            &inherit_routes,
            10890,
            PacketBackend::XrayTun,
            1500,
            &inherit_rt,
            None,
        )
        .unwrap();
        let cfg_scoped: Value = serde_json::from_slice(&compiled_scoped.config).unwrap();
        let rules_scoped = cfg_scoped["routing"]["rules"].as_array().unwrap();
        let direct_idx = rules_scoped
            .iter()
            .position(|r| r["outboundTag"] == "direct" && r.get("inboundTag").is_none())
            .unwrap();
        let scoped_pin = rules_scoped
            .iter()
            .position(|r| {
                r["inboundTag"] == json!(["dns-main"])
                    && r["outboundTag"] == "proxy"
                    && r["ip"] == json!(["192.0.2.55"])
                    && r["port"] == 53
                    && r["network"].as_str().is_some_and(|n| n.contains("udp"))
            })
            .unwrap_or_else(|| {
                panic!("missing pin for domain-matched skipFallback resolver: {rules_scoped:?}")
            });
        assert!(scoped_pin < direct_idx);

        // 1c. Provider DNS rule with array-valued `network: ["tcp"]`, port 53, followed by MATCH,DIRECT
        // must NOT be mistaken for unrestricted network; UDP/53 pin must be prepended ahead of direct.
        let compiled_arr = compile_profile_v2(
            json!({
                "outbounds": [vless.clone(), {"tag": "direct", "protocol": "freedom", "settings": {}}],
                "dns": {
                    "tag": "dns-main",
                    "servers": ["192.0.2.53"]
                },
                "routing": {
                    "domainStrategy": "IPIfNonMatch",
                    "rules": [
                        {"type": "field", "inboundTag": ["dns-main"], "network": ["tcp"], "port": 53, "outboundTag": "proxy"},
                        {"type": "field", "network": "tcp,udp", "outboundTag": "direct"}
                    ]
                }
            }),
            &inherit_routes,
            10890,
            PacketBackend::XrayTun,
            1500,
            &inherit_rt,
            None,
        )
        .unwrap();
        let cfg_arr: Value = serde_json::from_slice(&compiled_arr.config).unwrap();
        let rules_arr = cfg_arr["routing"]["rules"].as_array().unwrap();
        let direct_idx = rules_arr
            .iter()
            .position(|r| r["outboundTag"] == "direct" && r.get("inboundTag").is_none())
            .unwrap();
        let udp_pin = rules_arr
            .iter()
            .position(|r| {
                r["inboundTag"] == json!(["dns-main"])
                    && r["outboundTag"] == "proxy"
                    && r["ip"] == json!(["192.0.2.53"])
                    && r["port"] == 53
                    && r["network"].as_str().is_some_and(|n| n.contains("udp"))
            })
            .unwrap_or_else(|| {
                panic!("missing UDP/53 pin when provider rule only covers network: [\"tcp\"]: {rules_arr:?}")
            });
        assert!(udp_pin < direct_idx);

        // 1d. Sibling: provider rule targeting a balancer that can select `direct` is NOT protected.
        let compiled_bal = compile_profile_v2(
            json!({
                "outbounds": [vless, {"tag": "direct", "protocol": "freedom", "settings": {}}],
                "dns": {
                    "tag": "dns-main",
                    "servers": ["192.0.2.53"]
                },
                "routing": {
                    "domainStrategy": "IPIfNonMatch",
                    "balancers": [{"tag": "bal-direct", "selector": ["direct"]}],
                    "rules": [
                        {"type": "field", "inboundTag": ["dns-main"], "network": "tcp,udp", "port": 53, "balancerTag": "bal-direct"},
                        {"type": "field", "network": "tcp,udp", "outboundTag": "direct"}
                    ]
                }
            }),
            &inherit_routes,
            10890,
            PacketBackend::XrayTun,
            1500,
            &inherit_rt,
            None,
        )
        .unwrap();
        let cfg_bal: Value = serde_json::from_slice(&compiled_bal.config).unwrap();
        let rules_bal = cfg_bal["routing"]["rules"].as_array().unwrap();
        let bal_idx = rules_bal
            .iter()
            .position(|r| r["balancerTag"] == "bal-direct")
            .unwrap();
        let bal_pin = rules_bal
            .iter()
            .position(|r| {
                r["inboundTag"] == json!(["dns-main"])
                    && r["outboundTag"] == "proxy"
                    && r["ip"] == json!(["192.0.2.53"])
                    && r["port"] == 53
            })
            .unwrap_or_else(|| {
                panic!("missing pin ahead of direct-selecting balancer: {rules_bal:?}")
            });
        assert!(bal_pin < bal_idx);
    }

    #[test]
    fn pr21_round2_inherited_fakedns_preserves_dual_stack_pools() {
        use crate::model::{
            PacketBackend, ProfileDnsMode, ROUTE_MODEL_V2_VERSION, RouteDomainStrategy,
            RouteModelV2, RuntimeOptions,
        };
        use crate::profile::compile_profile_v2;
        use serde_json::json;
        use std::collections::BTreeMap;

        let vless = json!({
            "tag": "proxy",
            "protocol": "vless",
            "settings": {"vnext": [{"address": "primary.example", "port": 443, "users": [{"id": "00000000-0000-4000-8000-000000000001", "encryption": "none"}]}]},
            "streamSettings": {"network": "tcp", "security": "tls", "tlsSettings": {"serverName": "primary.example"}}
        });
        let routes = RouteModelV2 {
            version: ROUTE_MODEL_V2_VERSION,
            rules: vec![],
            dns_servers: vec!["192.0.2.53".into()],
            static_hosts: BTreeMap::new(),
            fallback_action: None,
            domain_strategy: Some(RouteDomainStrategy::AsIs),
            fake_dns: false,
            dns_policy: None,
        };
        let rt = RuntimeOptions {
            profile_dns_mode: ProfileDnsMode::Inherit,
            ..Default::default()
        };

        for (label, fakedns_field, fakedns_val) in [
            (
                "array-v4-only",
                "fakedns",
                json!([{"ipPool": "198.18.0.0/15", "poolSize": 65535}]),
            ),
            (
                "single-object-v4-only",
                "fakeDns",
                json!({"ipPool": "198.18.0.0/15", "poolSize": 65535}),
            ),
        ] {
            let mut provider = json!({
                "outbounds": [vless.clone()],
                "dns": {"servers": ["fakedns", "192.0.2.53"], "queryStrategy": "UseIP"}
            });
            provider[fakedns_field] = fakedns_val;
            let compiled = compile_profile_v2(
                provider,
                &routes,
                10890,
                PacketBackend::XrayTun,
                1500,
                &rt,
                None,
            )
            .unwrap();
            let cfg: Value = serde_json::from_slice(&compiled.config).unwrap();
            assert_eq!(cfg["dns"]["queryStrategy"], "UseIP", "{label}");
            assert_eq!(
                cfg["fakeDns"],
                json!([
                    {"ipPool": "198.18.0.0/15", "poolSize": 65535},
                    {"ipPool": "fc00::/18", "poolSize": 65535}
                ]),
                "{label}: inherited FakeDNS must preserve dual-stack v4 + v6 pools"
            );
        }
    }
}

#[cfg(test)]
mod backup_v2_tests {
    use std::collections::BTreeSet;

    use serde::Deserialize;
    use serde_json::{Value, json};

    use crate::ffi::{
        ELARNI_STATUS_INVALID_ARGUMENT, ELARNI_STATUS_OK, ELARNI_STATUS_UNSUPPORTED_VERSION,
        ElarniBuffer, elarni_buffer_free, elarni_handle_free, elarni_handle_new, elarni_request,
    };
    use crate::policy::{
        PolicyError, PolicyGroupStrategy, PolicyRule, PolicyTarget, UnavailableReason,
    };
    use crate::policy_references::{
        BackupCatalogV2, BackupExclusionCounts, BackupRepairSummary, MAX_BACKUP_BYTES,
        parse_and_sanitize_backup_v2, parse_backup_catalog_v2, remap_backup_catalog_v2_fresh,
    };

    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct Fixture {
        export_input: Value,
        expected_normalized: Value,
        forbidden_sentinels: Vec<String>,
        expected_excluded: BackupExclusionCounts,
        reject_cases: Vec<RejectCase>,
    }

    #[derive(Deserialize)]
    struct RejectCase {
        name: String,
        json: String,
    }

    fn load_fixture() -> Fixture {
        serde_json::from_str(include_str!("../tests/fixtures/policy_backup.json"))
            .expect("valid policy_backup.json")
    }

    fn ffi_call_raw(raw: &[u8]) -> (u32, Value) {
        let handle = elarni_handle_new();
        let mut out = ElarniBuffer::default();
        let status = unsafe { elarni_request(handle, raw.as_ptr(), raw.len(), &mut out) };
        let body = if out.data.is_null() {
            Value::Null
        } else {
            let bytes = unsafe { std::slice::from_raw_parts(out.data, out.len) };
            let v = serde_json::from_slice(bytes).unwrap_or(Value::Null);
            unsafe { elarni_buffer_free(out) };
            v
        };
        unsafe { elarni_handle_free(handle) };
        (status, body)
    }

    fn collect_ids(c: &BackupCatalogV2) -> BTreeSet<String> {
        let mut ids = BTreeSet::new();
        for s in &c.subscriptions {
            ids.insert(s.id.clone());
            for n in s.nodes.iter().chain(&s.hidden_nodes) {
                ids.insert(n.id.clone());
            }
        }
        for r in &c.routes {
            ids.insert(r.id.clone());
            for rule in r.policy.iter().flat_map(|p| &p.rules) {
                if let PolicyRule::Custom { id, .. } = rule {
                    ids.insert(id.clone());
                }
            }
        }
        for g in &c.policy_groups {
            ids.insert(g.id.clone());
            for m in &g.members {
                ids.insert(m.id.clone());
            }
        }
        ids
    }

    #[test]
    fn golden_fixture_sanitize_sentinels_reject_cases_and_remap() {
        let f = load_fixture();
        let raw_export = serde_json::to_vec(&f.export_input).unwrap();
        let sanitized = parse_and_sanitize_backup_v2(&raw_export, 0).expect("sanitize fixture");
        assert_eq!(sanitized.excluded, f.expected_excluded);

        // Serialized normalized catalog contains ZERO forbidden sentinels and normalized group name.
        let serialized = serde_json::to_string(&sanitized.catalog).unwrap();
        for sentinel in &f.forbidden_sentinels {
            assert!(
                !serialized.contains(sentinel),
                "serialized catalog leaked sentinel {sentinel}"
            );
        }
        assert!(
            serialized.contains("\"Manual Blocked\"") && !serialized.contains("  Manual Blocked  ")
        );
        assert!(!serialized.contains("totalExcludedSources"));
        // Cross-language byte-for-byte parity: Rust normalized catalog matches the exact raw
        // expectedNormalized compact bytes in policy_backup.json (3,281 bytes, identical to Go).
        assert_eq!(
            serde_json::to_value(&sanitized.catalog).unwrap(),
            f.expected_normalized
        );
        let raw_fixture_text = include_str!("../tests/fixtures/policy_backup.json");
        let start = raw_fixture_text.find("\"expectedNormalized\":").unwrap()
            + "\"expectedNormalized\":".len();
        let after = &raw_fixture_text[start..];
        let mut depth = 0usize;
        let mut in_str = false;
        let mut esc = false;
        let mut started = false;
        let mut raw_expected_compact = String::new();
        for ch in after.chars() {
            if !started {
                if ch.is_ascii_whitespace() {
                    continue;
                }
                started = true;
            }
            if in_str {
                raw_expected_compact.push(ch);
                if esc {
                    esc = false;
                } else if ch == '\\' {
                    esc = true;
                } else if ch == '"' {
                    in_str = false;
                }
            } else if !ch.is_ascii_whitespace() {
                raw_expected_compact.push(ch);
                match ch {
                    '"' => in_str = true,
                    '{' => depth += 1,
                    '}' => {
                        depth -= 1;
                        if depth == 0 {
                            break;
                        }
                    }
                    _ => {}
                }
            }
        }
        assert_eq!(
            serialized, raw_expected_compact,
            "Rust normalized bytes drifted from expectedNormalized exact bytes"
        );
        assert_eq!(
            serialized.len(),
            3281,
            "Rust normalized byte count drifted from Go parity: {serialized}"
        );
        assert!(
            !serialized.contains(r"\u0026")
                && serialized.contains("tg://proxy?port=443&secret=000102030405060708090a0b0c0d0e0f&server=proxy.invalid")
        );

        // Redacted Debug leaks zero sentinels or URLs.
        let dbg = format!("{sanitized:?} {:?}", sanitized.catalog.subscriptions);
        for s in [
            "sub-eligible",
            "eligible.invalid",
            "node-eu-1",
            "SecretHideSubLabel",
        ] {
            assert!(!dbg.contains(s), "Debug leaked {s}: {dbg}");
        }

        // Verify restricted member across 5 groups: blocked manual, kept manual, partial auto, retained empty, dropped empty.
        let cat = &sanitized.catalog;
        assert_eq!(
            (
                cat.subscriptions.len(),
                cat.routes.len(),
                cat.policy_groups.len(),
                cat.assignments.len()
            ),
            (2, 2, 4, 2)
        );
        assert_eq!(cat.selected_node_id, None);
        assert_eq!(cat.subscriptions[0].hidden_nodes.len(), 1);
        let grp = |id: &str| cat.policy_groups.iter().find(|g| g.id == id).unwrap();
        assert_eq!(grp("grp-manual-blocked").selected_member_id, None);
        assert_eq!(
            grp("grp-manual-blocked").blocked_reason,
            Some(UnavailableReason::Excluded)
        );
        assert_eq!(grp("grp-manual-blocked").members.len(), 1);
        assert_eq!(
            grp("grp-manual-ok").selected_member_id.as_deref(),
            Some("mem-mk-1")
        );
        assert_eq!(grp("grp-manual-ok").blocked_reason, None);
        assert_eq!(grp("grp-auto-partial").members.len(), 1);
        assert_eq!(grp("grp-auto-empty-ref").members.len(), 0);
        assert_eq!(
            grp("grp-auto-empty-ref").blocked_reason,
            Some(UnavailableReason::Excluded)
        );

        // Pass-1/Pass-2 restore remapping: disjoint fresh IDs, rewritten refs, blocked manual choice, no name-based recovery.
        let mut with_sel = cat.clone();
        with_sel.selected_node_id = Some("node-eu-1".into());
        let restored = remap_backup_catalog_v2_fresh(&with_sel, 0).expect("remap backup");
        assert_eq!(
            restored.repair,
            BackupRepairSummary {
                unavailable_targets: 2,
                blocked_manual_groups: 1,
                empty_groups: 1
            }
        );
        let (orig_ids, new_ids) = (collect_ids(&with_sel), collect_ids(&restored.catalog));
        assert_eq!(orig_ids.len(), new_ids.len());
        assert!(
            orig_ids.is_disjoint(&new_ids),
            "remapped IDs collided with original IDs"
        );
        assert_eq!(
            restored.catalog.selected_node_id.as_deref(),
            Some(restored.remap.nodes["node-eu-1"].as_str())
        );
        assert_eq!(
            restored
                .catalog
                .assignments
                .get(&restored.remap.subscriptions["sub-eligible"]),
            Some(&restored.remap.routes["route-retained"])
        );
        assert_eq!(
            restored.catalog.routes[0]
                .provider_subscription_id
                .as_deref(),
            Some(restored.remap.subscriptions["sub-eligible"].as_str())
        );
        let remapped_blocked = restored
            .catalog
            .policy_groups
            .iter()
            .find(|g| g.id == restored.remap.policy_groups["grp-manual-blocked"])
            .unwrap();
        assert_eq!(remapped_blocked.strategy, PolicyGroupStrategy::Select);
        assert_eq!(remapped_blocked.selected_member_id, None);
        assert_eq!(
            remapped_blocked.blocked_reason,
            Some(UnavailableReason::Excluded)
        );
        let unavail = restored.catalog.routes[0]
            .policy
            .as_ref()
            .unwrap()
            .rules
            .iter()
            .filter(|r| {
                matches!(
                    r.target(),
                    Some(PolicyTarget::Unavailable {
                        reason: UnavailableReason::Excluded
                    })
                )
            })
            .count();
        assert_eq!(
            unavail, 2,
            "unavailable targets must not recover via same-name local node"
        );

        // All reject cases in golden fixture must fail closed.
        for tc in &f.reject_cases {
            assert!(
                parse_backup_catalog_v2(tc.json.as_bytes(), 0).is_err(),
                "parse_backup_catalog_v2 unexpectedly accepted {}",
                tc.name
            );
            if !matches!(
                tc.name.as_str(),
                "unknown field inside subscription"
                    | "mismatched subscription shareLink"
                    | "invalid fetchOptions httpHost"
                    | "unused empty policy group"
            ) {
                assert!(
                    parse_and_sanitize_backup_v2(tc.json.as_bytes(), 0).is_err(),
                    "parse_and_sanitize_backup_v2 unexpectedly accepted {}",
                    tc.name
                );
            }
        }
    }

    #[test]
    fn capability_gating_oversized_and_ffi_contracts() {
        let socks = json!({"tag": "one", "protocol": "socks", "settings": {"servers": [{"address": "127.0.0.1", "port": 1080}]}});
        let auto_cfg = json!({
            "outbounds": [socks, {"tag": "AUTO", "protocol": "blackhole", "settings": {}}],
            "elarniGroups": [{"name": "AUTO", "type": "url-test", "options": ["one"], "intervalSeconds": 300, "toleranceMs": 50}]
        });
        let forged_cfg = json!({
            "policyGroupImportVersion": 1,
            "outbounds": [socks, {"tag": "AUTO", "protocol": "blackhole", "settings": {}}],
            "elarniGroups": [{"name": "AUTO", "type": "url-test", "options": ["one"], "intervalSeconds": 300, "toleranceMs": 50}]
        });
        let wrap = |cfg: &Value, hidden: bool| {
            let node = json!({"id": "n1", "name": "N", "format": "xrayProfile", "config": cfg});
            if hidden {
                json!({"version": 2, "subscriptions": [{"id": "s1", "name": "S", "nodes": [], "hiddenNodes": [node]}], "routes": [], "assignments": {}, "policyGroups": []})
            } else {
                json!({"version": 2, "subscriptions": [{"id": "s1", "name": "S", "nodes": [node]}], "routes": [], "assignments": {}, "policyGroups": []})
            }
        };
        let vis_auto = serde_json::to_vec(&wrap(&auto_cfg, false)).unwrap();
        let hid_auto = serde_json::to_vec(&wrap(&auto_cfg, true)).unwrap();
        let forged = serde_json::to_vec(&wrap(&forged_cfg, false)).unwrap();

        assert!(parse_backup_catalog_v2(&vis_auto, 0).is_err());
        assert!(parse_backup_catalog_v2(&hid_auto, 0).is_err());
        assert!(parse_backup_catalog_v2(&vis_auto, 1).is_ok());
        assert!(parse_backup_catalog_v2(&hid_auto, 1).is_ok());
        assert!(parse_backup_catalog_v2(&forged, 0).is_err());
        assert!(parse_backup_catalog_v2(&forged, 1).is_err());
        assert!(matches!(
            parse_backup_catalog_v2(&vis_auto, 2),
            Err(PolicyError::UnsupportedVersion {
                field: "policyGroupImportVersion",
                version: 2
            })
        ));

        // Oversized (>8 MiB) rejected directly and via FFI.
        let mut huge = Vec::with_capacity(8 * 1024 * 1024 + 256);
        huge.extend_from_slice(br#"{"version":2,"subscriptions":[{"id":"s1","name":""#);
        huge.resize(8 * 1024 * 1024 + 64, b'a');
        huge.extend_from_slice(
            br#"","nodes":[]}],"routes":[],"assignments":{},"policyGroups":[]}"#,
        );
        assert!(matches!(
            parse_backup_catalog_v2(&huge, 0),
            Err(PolicyError::LimitExceeded { .. })
        ));

        // Unknown derivedFromSubscriptionIds rejected during sanitization.
        let bad_deriv = br#"{"version":2,"subscriptions":[],"routes":[{"id":"r1","profile":{"RouteOrder":"block-proxy-direct"},"enabled":true,"edited":false,"derivedFromSubscriptionIds":["missing"]}],"assignments":{},"policyGroups":[]}"#;
        assert!(parse_and_sanitize_backup_v2(bad_deriv, 0).is_err());

        // Finding #4 parity: valid shareLink matching url + valid fetchOptions accepted; mismatched/bad rejected.
        let good_sub = br#"{"version":2,"subscriptions":[{"id":"s1","name":"S","url":"https://eligible.invalid/feed","shareLink":"https://eligible.invalid/feed","fallbackHosts":["mirror.invalid"],"fetchOptions":{"httpHost":"front.invalid","connectAddress":"198.51.100.1","fragmentLength":"10-20","fragmentInterval":"5-10","userAgent":"Elarni/1.0","refreshHours":"24"},"nodes":[]}],"routes":[],"assignments":{},"policyGroups":[]}"#;
        assert!(parse_backup_catalog_v2(good_sub, 0).is_ok());
        let bad_http_frag = br#"{"version":2,"subscriptions":[{"id":"s1","name":"S","url":"http://plain.invalid/feed","fetchOptions":{"httpHost":"front.invalid"},"nodes":[]}],"routes":[],"assignments":{},"policyGroups":[]}"#;
        assert!(parse_backup_catalog_v2(bad_http_frag, 0).is_err());

        // Finding #5: exact 8 MiB raw whitespace-padded catalog boundary in Rust FFI (8,388,608 OK; 8,388,609 rejected).
        let make_padded_ffi = |catalog_len: usize| -> Vec<u8> {
            let prefix = br#"{"version":2,"subscriptions":[],"routes":[],"assignments":{},"policyGroups":[]"#;
            let pad = catalog_len - prefix.len() - 1;
            let mut req = Vec::with_capacity(catalog_len + 128);
            req.extend_from_slice(
                br#"{"schemaVersion":1,"operation":"validateCatalogBackupV2","payload":{"catalog":"#,
            );
            req.extend_from_slice(prefix);
            req.resize(req.len() + pad, b' ');
            req.extend_from_slice(b"}}");
            req.push(b'}');
            req
        };
        let exact_8m = make_padded_ffi(8 * 1024 * 1024);
        assert_eq!(ffi_call_raw(&exact_8m).0, ELARNI_STATUS_OK);
        let over_8m = make_padded_ffi(8 * 1024 * 1024 + 1);
        let (over_st, over_body) = ffi_call_raw(&over_8m);
        assert_eq!(over_st, ELARNI_STATUS_INVALID_ARGUMENT);
        assert_eq!(over_body["dimension"], "backupBytes");

        // R2 Finding #5: oversized catalog containing `1e400` must hit `backupBytes` BEFORE
        // serde_json deserializes the request envelope into Value (both validate and sanitize).
        for op in ["validateCatalogBackupV2", "sanitizeCatalogBackupV2"] {
            let prefix = br#"{"version":2,"big":1e400,"subscriptions":[],"routes":[],"assignments":{},"policyGroups":[]"#;
            let cat_len = 8 * 1024 * 1024 + 1;
            let pad = cat_len - prefix.len() - 1;
            let mut req = Vec::with_capacity(cat_len + 128);
            req.extend_from_slice(
                format!(r#"{{"schemaVersion":1,"operation":"{op}","payload":{{"catalog":"#)
                    .as_bytes(),
            );
            req.extend_from_slice(prefix);
            req.resize(req.len() + pad, b' ');
            req.extend_from_slice(b"}}}");
            let (st_big, body_big) = ffi_call_raw(&req);
            assert_eq!(st_big, ELARNI_STATUS_INVALID_ARGUMENT, "{op}: {body_big}");
            assert_eq!(
                body_big["code"], "policy_budget_exceeded",
                "{op}: {body_big}"
            );
            assert_eq!(body_big["dimension"], "backupBytes", "{op}: {body_big}");
        }

        // Verify-1 P2: deeply nested (>128) oversized catalog containing `1e400` must STILL hit
        // `policy_budget_exceeded` (`backupBytes`) for both operations AND both envelope orders
        // (operation-first and payload-first).
        let deep_open = "[".repeat(130);
        let deep_close = "]".repeat(130);
        let deep_prefix = format!(
            r#"{{"version":2,"big":1e400,"deep":{deep_open}1{deep_close},"subscriptions":[],"routes":[],"assignments":{{}},"policyGroups":[]"#
        );
        let cat_len = 8 * 1024 * 1024 + 1;
        let deep_pad = cat_len - deep_prefix.len() - 1;
        let mut deep_catalog = Vec::with_capacity(cat_len);
        deep_catalog.extend_from_slice(deep_prefix.as_bytes());
        deep_catalog.resize(deep_catalog.len() + deep_pad, b' ');
        deep_catalog.push(b'}');
        assert_eq!(deep_catalog.len(), cat_len);
        for op in ["validateCatalogBackupV2", "sanitizeCatalogBackupV2"] {
            for payload_first in [false, true] {
                let mut req = Vec::with_capacity(cat_len + 128);
                if payload_first {
                    req.extend_from_slice(br#"{"payload":{"catalog":"#);
                    req.extend_from_slice(&deep_catalog);
                    req.extend_from_slice(
                        format!(r#"}},"operation":"{op}","schemaVersion":1}}"#).as_bytes(),
                    );
                } else {
                    req.extend_from_slice(
                        format!(r#"{{"schemaVersion":1,"operation":"{op}","payload":{{"catalog":"#)
                            .as_bytes(),
                    );
                    req.extend_from_slice(&deep_catalog);
                    req.extend_from_slice(b"}}");
                }
                let (st_deep, body_deep) = ffi_call_raw(&req);
                assert_eq!(
                    st_deep, ELARNI_STATUS_INVALID_ARGUMENT,
                    "{op} payload_first={payload_first}: {body_deep}"
                );
                assert_eq!(
                    body_deep["code"], "policy_budget_exceeded",
                    "{op} payload_first={payload_first}: {body_deep}"
                );
                assert_eq!(
                    body_deep["dimension"], "backupBytes",
                    "{op} payload_first={payload_first}: {body_deep}"
                );
            }
        }

        // R2 regressions under #1: profile emitted by Elarni's own `decode_routing` (with null
        // Name and LastUpdated) and Xray node configs with `log.logLevel` / `log.loglevel` pass.
        let crate::routing::RoutingImport::Add {
            profile: decoded_profile,
            ..
        } = crate::routing::decode_routing(r#"{"RouteOrder":"block-proxy-direct"}"#)
            .expect("decode_routing minimal")
        else {
            panic!("expected RoutingImport::Add");
        };
        let decoded_val = serde_json::to_value(&decoded_profile).unwrap();
        assert!(decoded_val["Name"].is_null() && decoded_val["LastUpdated"].is_null());
        let with_decoded_and_log = serde_json::to_vec(&json!({
            "version": 2,
            "subscriptions": [{
                "id": "s1",
                "name": "S",
                "nodes": [
                    {"id": "n1", "name": "N1", "format": "xrayProfile", "config": {"log": {"logLevel": "warning"}, "outbounds": [{"protocol": "freedom", "tag": "proxy"}]}},
                    {"id": "n2", "name": "N2", "format": "xrayProfile", "config": {"log": {"loglevel": "none"}, "outbounds": [{"protocol": "freedom", "tag": "proxy"}]}}
                ]
            }],
            "routes": [{
                "id": "r1",
                "profile": decoded_val,
                "enabled": true,
                "edited": false
            }],
            "assignments": {},
            "policyGroups": []
        }))
        .unwrap();
        let validated_nl = parse_backup_catalog_v2(&with_decoded_and_log, 0)
            .expect("decode_routing null Name/LastUpdated + log.logLevel should pass");
        assert!(validated_nl.routes[0].profile.get("Name").is_none());
        assert!(validated_nl.routes[0].profile.get("LastUpdated").is_none());
        assert!(parse_and_sanitize_backup_v2(&with_decoded_and_log, 0).is_ok());
        let bad_log = br#"{"version":2,"subscriptions":[{"id":"s1","name":"S","nodes":[{"id":"n1","name":"N","format":"xrayProfile","config":{"log":{"logLevel":{"leak":"tok-hide-999"}},"outbounds":[{"protocol":"freedom","tag":"proxy"}]}}]}],"routes":[],"assignments":{},"policyGroups":[]}"#;
        assert!(parse_backup_catalog_v2(bad_log, 0).is_err());

        // Rust FFI sanitizeCatalogBackupV2 + validateCatalogBackupV2 (remapIds, folded outer/inner keys, bad cap, >8 MiB).
        let f = load_fixture();
        let san_req = serde_json::to_vec(&json!({"schemaVersion": 1, "operation": "sanitizeCatalogBackupV2", "payload": {"catalog": f.export_input}})).unwrap();
        let (st, san_body) = ffi_call_raw(&san_req);
        assert_eq!(st, ELARNI_STATUS_OK);
        assert_eq!(san_body["excluded"]["totalExcludedSources"], 4);

        let val_req = serde_json::to_vec(&json!({"schemaVersion": 1, "operation": "validateCatalogBackupV2", "payload": {"catalog": san_body["catalog"], "remapIds": true}})).unwrap();
        let (st, val_body) = ffi_call_raw(&val_req);
        assert_eq!(st, ELARNI_STATUS_OK);
        assert_eq!(val_body["repair"]["blockedManualGroups"], 1);
        assert_ne!(
            val_body["remap"]["subscriptions"]["sub-eligible"],
            "sub-eligible"
        );

        let bad_cap = serde_json::to_vec(&json!({"schemaVersion": 1, "operation": "validateCatalogBackupV2", "payload": {"catalog": san_body["catalog"], "policyGroupImportVersion": 2}})).unwrap();
        let (st, body) = ffi_call_raw(&bad_cap);
        assert_eq!(st, ELARNI_STATUS_UNSUPPORTED_VERSION);
        assert_eq!(body["code"], "policy_runtime_unsupported");

        let dup_outer = br#"{"schemaVersion":1,"operation":"validateCatalogBackupV2","Operation":"validateCatalogBackupV2","payload":{"catalog":{"version":2}}}"#;
        assert_eq!(ffi_call_raw(dup_outer).0, ELARNI_STATUS_INVALID_ARGUMENT);
        let dup_inner = br#"{"schemaVersion":1,"operation":"validateCatalogBackupV2","payload":{"catalog":{"version":2},"remapId\u017f":true}}"#;
        let (st, body) = ffi_call_raw(dup_inner);
        assert_eq!(st, ELARNI_STATUS_INVALID_ARGUMENT);
        assert_eq!(body["code"], "invalid_backup");

        let mut huge_ffi = Vec::with_capacity(8 * 1024 * 1024 + 512);
        huge_ffi.extend_from_slice(
            br#"{"schemaVersion":1,"operation":"validateCatalogBackupV2","payload":{"catalog":"#,
        );
        huge_ffi.extend_from_slice(&huge);
        huge_ffi.extend_from_slice(b"}}");
        let (st, body) = ffi_call_raw(&huge_ffi);
        assert_eq!(st, ELARNI_STATUS_INVALID_ARGUMENT);
        assert_eq!(body["code"], "policy_budget_exceeded");
    }

    #[test]
    fn options_the_core_left_null_are_left_out() {
        let catalog = json!({
            "version": 2,
            "subscriptions": [{"id": "s1", "name": "S", "nodes": [{"id": "n1", "name": "N", "format": "xrayProfile", "config": {
                "dns": null,
                "outbounds": [{
                    "tag": "proxy", "protocol": "vless", "sendThrough": null, "proxySettings": null, "mux": null,
                    "settings": {"address": "a.invalid", "port": 443, "id": "11111111-1111-1111-1111-111111111111", "encryption": "none", "reverse": null, "testseed": null, "vnext": null},
                    "streamSettings": {"network": "tcp", "security": "tls", "address": null, "sockopt": null, "realitySettings": null,
                        "tlsSettings": {"serverName": "a.invalid", "alpn": null, "certificates": null}},
                }],
            }}]}],
            "routes": [{"id": "r1", "enabled": true, "edited": false, "profile": {
                "Name": null, "LastUpdated": null, "FakeDNS": null, "RouteOrder": "block-proxy-direct",
                "DnsHosts": {"a.invalid": "192.0.2.1", "b.invalid": null},
            }}],
            "assignments": {},
            "policyGroups": [],
        });
        let sanitized =
            parse_and_sanitize_backup_v2(&serde_json::to_vec(&catalog).unwrap(), 0).unwrap();
        let sealed = serde_json::to_value(&sanitized.catalog).unwrap();
        assert_eq!(
            sealed["subscriptions"][0]["nodes"][0]["config"],
            json!({"outbounds": [{
                "tag": "proxy", "protocol": "vless",
                "settings": {"address": "a.invalid", "port": 443, "id": "11111111-1111-1111-1111-111111111111", "encryption": "none"},
                "streamSettings": {"network": "tcp", "security": "tls", "tlsSettings": {"serverName": "a.invalid"}},
            }]})
        );
        assert_eq!(
            sealed["routes"][0]["profile"],
            json!({"RouteOrder": "block-proxy-direct", "DnsHosts": {"a.invalid": "192.0.2.1"}})
        );
    }

    #[test]
    fn a_choice_group_needs_no_capability() {
        let catalog = json!({
            "version": 2,
            "subscriptions": [{"id": "s1", "name": "S", "nodes": [{"id": "n1", "name": "N", "format": "xrayProfile", "config": {
                "outbounds": [
                    {"tag": "one", "protocol": "socks", "settings": {"servers": [{"address": "127.0.0.1", "port": 1080}]}},
                    {"tag": "PROXY", "protocol": "blackhole", "settings": {}},
                ],
                "elarniGroups": [{"name": "PROXY", "type": "select", "options": ["one"], "selected": "one"}],
            }}]}],
            "routes": [], "assignments": {}, "policyGroups": [],
        });
        assert!(parse_backup_catalog_v2(&serde_json::to_vec(&catalog).unwrap(), 0).is_ok());
    }

    /// The new IDs are longer than the short ones a file may hold.
    #[test]
    fn a_catalog_the_new_ids_make_too_large_is_refused() {
        let node = |i: usize, provider: usize| {
            json!({"id": format!("n{i}"), "name": "x".repeat(1024), "providerName": "y".repeat(provider), "format": "xrayProfile",
                "config": {"outbounds": [{"protocol": "freedom", "tag": "proxy"}]}})
        };
        let catalog = |provider: usize| {
            let nodes: Vec<Value> = (0..4096).map(|i| node(i, provider)).collect();
            serde_json::to_vec(
                &json!({"version": 2, "subscriptions": [{"id": "s1", "name": "S", "nodes": nodes}],
                "routes": [], "assignments": {}, "policyGroups": []}),
            )
            .unwrap()
        };
        let max = MAX_BACKUP_BYTES;
        let provider = 512 + (max - catalog(512).len()) / 4096;
        let raw = catalog(provider);
        assert!(raw.len() <= max && raw.len() > max - 4096);
        let parsed = parse_backup_catalog_v2(&raw, 0).unwrap();
        assert!(matches!(
            remap_backup_catalog_v2_fresh(&parsed, 0),
            Err(PolicyError::LimitExceeded {
                field: "backupBytes",
                ..
            })
        ));
    }
}
