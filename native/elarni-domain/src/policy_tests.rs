//! Contract, validation, boundary, cycle, redaction, and v1-compatibility tests
//! for typed local policies, shared groups, and v2 effective route targets (PR 02).

use std::collections::{BTreeMap, BTreeSet};

use serde::Deserialize;
use serde_json::{Value, json};

use crate::compiler::{
    CompileError, CompiledRouteArmKind, compile_xray_outbound_config_with_options,
};
use crate::model::*;
use crate::policy::*;
use crate::routing::{
    HappRoutingProfile, ManagedDestination, ManagedMatchMode, ManagedSource, RouteOrder,
    RoutingImport, decode_routing, merge_managed_routing,
};
use crate::test_support::{WorkClock, compile_policy_routes};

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
        validate_policy_groups(std::slice::from_ref(&g), Repair, catalog.nodes.as_ref()).unwrap();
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
        p.validate_in_catalog(Edit, &catalog, src).unwrap();
        p.validate_in_catalog(Repair, &catalog, src).unwrap();
    }

    for raw in &f.repair_policies {
        let p: RoutingPolicy = serde_json::from_value(raw.clone()).unwrap();
        assert_eq!(serde_json::to_value(&p).unwrap(), *raw);
        err_code(
            p.validate_in_catalog(Edit, &catalog, &managed),
            PolicyErrorCode::PolicyInvalid,
        );
        p.validate_in_catalog(Repair, &catalog, &managed).unwrap();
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
        err_code(
            validate_policy_groups(&[g], edit, catalog.nodes.as_ref()),
            want,
        );
        let p = policy_with([custom(
            "r1",
            &["domain:t.example"],
            &[],
            PolicyTarget::Server { server },
        )]);
        err_code(
            p.validate_in_catalog(edit, &catalog, &ManagedSourcesContext::empty()),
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
        dangling.validate_in_catalog(edit, &catalog, &empty),
        PolicyReferenceMissing,
    );
    err_code(
        dns_rule.validate_in_catalog(edit, &catalog, &managed),
        PolicyInvalid,
    );
    err_code(
        unknown_src.validate_in_catalog(edit, &catalog, &managed),
        PolicyReferenceMissing,
    );
    err_code(
        unknown_src.validate_in_catalog(edit, &catalog, &empty),
        PolicyReferenceMissing,
    );
    err_code(
        policy_with([]).validate_in_catalog(edit, &catalog, &managed),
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
    fn read<T: serde::de::DeserializeOwned>(text: &str) -> serde_json::Result<T> {
        serde_json::from_str(text)
    }
    assert!(read::<ServerRef>(r#"["s1","n1"]"#).is_err());
    assert_eq!(
        read::<ServerRef>(r#"{"subscriptionId":"s1","nodeId":"n1"}"#).unwrap(),
        srv("s1", "n1")
    );
    assert!(read::<PolicyGroupMember>(r#"["m1",{"subscriptionId":"s1","nodeId":"n1"}]"#).is_err());
    assert!(read::<PolicyGroup>(r#"["g1","A","fallback",[]]"#).is_err());
    assert!(read::<RoutingPolicy>(r#"[1,[]]"#).is_err());
    assert!(read::<CatalogNode>(r#"[false,"eligible"]"#).is_err());
    assert!(
        read::<EffectiveRuleV2>(
            r#"["r1",{"kind":"block"},["a.com"],[],{"kind":"custom","index":0}]"#
        )
        .is_err()
    );
    assert!(read::<RouteModelV2>(r#"[2,[]]"#).is_err());
    assert!(read::<PolicyGroupStrategy>(r#"{"fallback":null}"#).is_err());
    assert_eq!(
        read::<PolicyGroupStrategy>(r#""url-test""#).unwrap(),
        PolicyGroupStrategy::UrlTest
    );
    assert!(read::<UnavailableReason>(r#"{"missing":null}"#).is_err());
    assert_eq!(
        read::<UnavailableReason>(r#""missing""#).unwrap(),
        UnavailableReason::Missing
    );
    assert!(read::<PolicyErrorCode>(r#"{"policy_invalid":null}"#).is_err());
    assert_eq!(
        read::<PolicyErrorCode>(r#""policy_invalid""#).unwrap(),
        PolicyErrorCode::PolicyInvalid
    );
    assert!(read::<NodeEligibility>(r#"{"eligible":null}"#).is_err());
    assert_eq!(
        read::<NodeEligibility>(r#""chained""#).unwrap(),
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
        policy_with([managed_rule("list1", PolicyTarget::Block)]).validate_in_catalog(
            ValidationMode::UserEdit,
            &catalog,
            &overlapping,
        ),
        "managedSources",
    );

    // Managed sourceId syntax matches routing.rs:743-749 (allows "..", rejects paths/controls/empty).
    let dotted =
        ManagedSourcesContext::from_sources(&[src("list..1", ManagedDestination::Block)]).unwrap();
    policy_with([managed_rule("list..1", PolicyTarget::Block)])
        .validate_in_catalog(ValidationMode::UserEdit, &catalog, &dotted)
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
    let p_new = materialize_routing_policy(&new_profile).unwrap();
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
fn a_candidate_policy_gives_its_rule_order_and_is_refused_for_its_rules() {
    use RouteAction::{Block, Direct, Proxy};
    let mut v = base_profile_json(Some("block-direct-proxy"));
    v["ManagedSources"] = json!([
        {"id": "list1", "url": "https://lists.example.invalid/l.txt", "destination": "direct", "matchMode": "subdomains"},
        {"id": "dns1", "url": "https://lists.example.invalid/dns.txt", "destination": "dns", "matchMode": "exact"}
    ]);
    let prof = decode_profile(&v);
    let prepare = |rules: &[PolicyRule]| {
        let mut policy = RoutingPolicy {
            version: 1,
            rules: rules.to_vec(),
        };
        prepare_candidate_policy(&prof, &mut policy, ValidationMode::UserEdit, None)
    };
    let list1 = managed_rule("list1", PolicyTarget::Direct);
    let r1 = custom("r1", &["geosite:youtube"], &[], PolicyTarget::Direct);
    // The order is that of the built-in rules, wherever the others stand between them.
    for (order, want) in [
        ([Block, Direct, Proxy], RouteOrder::BlockDirectProxy),
        ([Direct, Proxy, Block], RouteOrder::DirectProxyBlock),
        ([Proxy, Block, Direct], RouteOrder::ProxyBlockDirect),
    ] {
        let mut rules = builtins(order);
        rules.insert(1, r1.clone());
        rules.insert(3, list1.clone());
        assert_eq!(prepare(&rules), Ok(want));
    }

    let mut rules = builtins([Block, Direct, Proxy]);
    rules.extend([list1.clone(), r1]);
    for (rule, field) in [
        (PolicyRule::Builtin { action: Block }, "builtin"),
        (managed_rule("list1", PolicyTarget::Block), "sourceId"),
        (managed_rule("dns1", PolicyTarget::Direct), "sourceId"),
        (
            custom("r1", &["domain:dup.example"], &[], PolicyTarget::Block),
            "ruleId",
        ),
        (custom("r-empty", &[], &[], PolicyTarget::Block), "matchers"),
    ] {
        err_field(prepare(&[&rules[..], &[rule]].concat()), field);
    }
    err_field(prepare(&rules[1..]), "builtin");
    rules.retain(|rule| *rule != list1);
    err_field(prepare(&rules), "managedSources");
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
    policy.rules.rotate_right(1);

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
    let compiled = compile_policy_routes(&resolved.route_model).unwrap();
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
    assert_eq!(compiled.arms[3].rule["outboundTag"], "elarni-policy-block");
    assert_eq!(compiled.arms[4].logical_rule_id, "SECRET_RULE_UNAVAIL");
    assert_eq!(compiled.arms[4].rule["outboundTag"], "elarni-policy-block");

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
            compile_policy_routes(&res.route_model),
            Err(CompileError::PolicyReferenceMissing)
        );
    }

    let state = ready(&["domain:secret-managed.invalid"]);
    let mut slot_map = PolicySlotMap::new();
    slot_map
        .intern_server(&srv("SECRET_SUB", "SECRET_NODE"))
        .unwrap();
    slot_map.intern_group("SECRET_GRP").unwrap();
    let dbg = format!(
        "{state:?} {slot_map:?} {resolved:?} {:?} {compiled:?}",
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
    p128.rules.push(over_rule);
    err_limit(
        prepare_candidate_policy(&profile, &mut p128.clone(), ValidationMode::UserEdit, None),
        "rules",
        129,
        128,
    );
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
fn candidate_rules_normalize_consistently_reject_bad_idn_and_accept_escaped_dotless() {
    let edit = ValidationMode::UserEdit;
    let profile = decode_profile(&base_profile_json(Some("block-direct-proxy")));
    // An IDN that does not resolve and a dotless regex the core refuses.
    for bad in [
        "domain:пример#bad.рф",
        "domain:пример%zz.рф",
        "dotless:a.b",
        "dotless:(",
        "dotless:)",
        "dotless:[z-a]",
        "dotless:\\x",
    ] {
        let mut policy = policy_with([custom("r-bad", &[bad], &[], PolicyTarget::Block)]);
        err_field(
            prepare_candidate_policy(&profile, &mut policy, edit, None),
            "domains",
        );
    }

    // Raw duplicates + equivalent IDN/CIDR/negated-GeoIP spellings + escaped dotless normalize
    // consistently within a rule, while cross-rule duplicates stay preserved.
    let mut policy = policy_with([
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
        custom(
            "r2",
            &["domain:dup.example", "dotless:\\d+"],
            &["10.20.0.0/16"],
            PolicyTarget::Block,
        ),
    ]);
    prepare_candidate_policy(&profile, &mut policy, edit, None).unwrap();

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
    let compiled = compile_policy_routes(&resolved.route_model).unwrap();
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
            json!({"routesV2": {"version": 2, "rules": [], "fallbackAction": "proxy"},
                "missingManagedSources": []})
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
            confirmations: vec![],
            edit: None,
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
            policy_bindings: vec![],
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
                    managed_sources: None,
                    route_order: None,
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
                    managed_sources: None,
                    route_order: None,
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
                    managed_sources: None,
                    route_order: None,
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
            (reply.policy_version, reply.pending_identity_changes),
            (1, 0)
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

        assert_eq!(
            find_b(&reply, &cust_loc("p1", "r-ren"))
                .evidence
                .label
                .as_deref(),
            Some("New Label")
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
        assert_eq!(ok.pending_identity_changes, 0);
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
        let c_local = vless("local.example", "u-loc", "bb", "local.example");
        let req = rec_req(
            1,
            vec![node(
                "new-s",
                "new-n2",
                &c_local,
                Some("LostServer"),
                false,
                NodeEligibility::Eligible,
                None,
            )],
            vec![ReconcileProfileEntry {
                id: "p1".into(),
                policy: policy_with([custom(
                    "r-lost",
                    &["domain:b.example"],
                    &[],
                    srv_t("old-s", "old-n2"),
                )]),
            }],
            vec![sel_grp(
                "g1",
                "Restored",
                vec![mem("m2", "old-s", "old-n2")],
                "m2",
            )],
            vec![],
        );
        let rep = reconcile_routing_policy(&req).unwrap();
        assert_eq!(
            rep.profiles[0].policy.rules[3].target(),
            Some(&PolicyTarget::Unavailable {
                reason: UnavailableReason::Missing
            })
        );
        assert!(rep.policy_groups[0].members.is_empty());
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
                policy_bindings: vec![],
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
                    managed_sources: None,
                    route_order: None,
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
    fn pending_candidate_stays_source_scoped_and_is_replaceable_while_missing() {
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
            policy: policy_with([custom(
                "r1",
                &["domain:o.example"],
                &[],
                PolicyTarget::Unavailable {
                    reason: UnavailableReason::IdentityChanged,
                },
            )]),
        }];

        // 1. A binding of s1/a waits for the user to accept a candidate of another subscription.
        let candidate = ev("s2", "b", &cand_b, Some("Cand B"));
        let mut binding = r_bind(loc.clone(), "s1", "a", &orig_a, Some("Orig A"));
        binding.pending = Some(PendingIdentityChange {
            candidate_server: candidate.server,
            candidate_identity_digest: candidate.identity_digest,
            candidate_stable_identity_digest: candidate.stable_identity_digest,
            reason: IdentityChangeReason::IdentityMismatch,
            detected_revision: 1,
            candidate_label: candidate.label,
        });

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
            profiles,
            vec![],
            vec![binding],
        ))
        .unwrap();
        let b2 = find_b(&r2, &loc);
        assert_eq!(b2.evidence.server, srv("s1", "a"));
        let p2 = b2.pending.as_ref().unwrap();
        assert_eq!(p2.candidate_server, srv("s2", "c"));
        assert_eq!(p2.candidate_identity_digest, node_identity_digest(&cand_b));

        // 3. Even if s2/c disappears while s1/a reappears with the original identity, pending MUST
        // stay in s2 (Missing) and NEVER cross back into s1.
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

        // 4. A candidate that is missing cannot be accepted, but an eligible server can replace it.
        let mut r4_req = rec_req(
            4,
            vec![node(
                "s3",
                "other",
                &replacement_c,
                Some("Replacement"),
                false,
                NodeEligibility::Eligible,
                None,
            )],
            r2.profiles,
            vec![],
            r2.bindings,
        );
        r4_req.confirmations = vec![confirm(
            loc.clone(),
            4,
            srv("s2", "c"),
            &cand_b,
            ConfirmationDecision::AcceptCandidate,
        )];
        assert_eq!(
            reconcile_routing_policy(&r4_req).unwrap_err().code(),
            PolicyErrorCode::PolicyReferenceMissing
        );
        r4_req.confirmations = vec![confirm(
            loc.clone(),
            4,
            srv("s2", "c"),
            &cand_b,
            ConfirmationDecision::ReplaceWith {
                server: srv("s3", "other"),
            },
        )];
        let r4 = reconcile_routing_policy(&r4_req).unwrap();
        assert_eq!(r4.pending_identity_changes, 0);
        assert_eq!(
            r4.profiles[0].policy.rules[3],
            custom("r1", &["domain:o.example"], &[], srv_t("s3", "other"))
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
        let reason = expected_reason;
        assert_eq!(err, ExportRoutingError::NotRepresentable { reason });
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
        let reply =
            export_routing_profile(&req(base_profile(), None, ExportMode::Preview)).unwrap();
        assert_eq!(serde_json::to_value(&reply).unwrap()["policyVersion"], 1);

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

        let refused = |reason| ExportRoutingError::NotRepresentable { reason };
        let start = WorkClock::start();
        for _ in 0..25 {
            assert_eq!(
                export_routing_profile(&r_site).unwrap_err(),
                refused(ExportRefusalReason::UnsupportedSelector)
            );
            assert_eq!(
                export_routing_profile(&r_max_matcher).unwrap().status,
                ExportStatus::Exported
            );
            assert_eq!(
                export_routing_profile(&r_rep_site).unwrap_err(),
                refused(ExportRefusalReason::SensitiveUrl)
            );
            assert_eq!(
                export_routing_profile(&r_nested_rep).unwrap_err(),
                refused(ExportRefusalReason::SensitiveUrl)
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

/// The limits of a device on a policy and on what the compiler makes of it.
mod policy_budget_tests {
    use std::collections::BTreeMap;
    use std::fmt::Display;

    use serde_json::{Value, json};

    use crate::compiler::{CompileError, budget_error_to_compile};
    use crate::ffi::{
        ELARNI_STATUS_COMPILE_ERROR, ELARNI_STATUS_INVALID_ARGUMENT, ELARNI_STATUS_OK,
        ELARNI_STATUS_REQUEST_TOO_LARGE, ELARNI_STATUS_RESPONSE_TOO_LARGE,
        ELARNI_STATUS_UNSUPPORTED_VERSION, MAX_REQUEST_BYTES, MAX_RESPONSE_BYTES,
    };
    use crate::model::{
        DeviceClass, EffectiveRouteOrigin, EffectiveRuleV2, EffectiveTarget, FailoverBudget,
        PacketBackend, RouteAction, RouteModel, RouteModelV2, RuntimeOptions,
    };
    use crate::policy::{PolicyError, PolicyErrorCode};
    use crate::policy_budget::{
        BudgetDimension, BudgetError, PolicyBudgetLimits, check_desktop_tunnel_budget,
        check_failover_config_budget, check_ffi_request_size, check_ffi_response_size,
        check_final_xray_config_budget, checked_add_serialized_json_bytes, checked_add_within,
        serialized_json_len, serialized_json_len_within,
    };
    use crate::profile::compile_profile;
    use crate::profile_tests::node;
    use crate::test_support::{ffi, ffi_json, ffi_raw};

    const INPUT: u64 = 768 << 10;

    fn server(id: impl Display) -> Value {
        json!({"subscriptionId": "s", "nodeId": format!("n{id}")})
    }

    fn to_server(id: usize) -> Value {
        json!({"kind": "server", "server": server(id)})
    }

    fn to_group(id: usize) -> Value {
        json!({"kind": "group", "groupId": format!("g{id}")})
    }

    /// A fallback group of the servers 0 to [members].
    fn group(id: usize, members: usize) -> Value {
        let members: Vec<_> = (0..members)
            .map(|member| json!({"id": format!("m{member}"), "server": server(member)}))
            .collect();
        json!({"id": format!("g{id}"), "name": format!("Group {id}"), "strategy": "fallback", "members": members})
    }

    /// A route with [rules] above its built-in ones.
    fn route(mut rules: Vec<Value>) -> Value {
        let mut profile = json!({"RemoteDNSType": "DoU", "RemoteDNSIP": "1.1.1.1",
            "DomesticDNSType": "DoU", "DomesticDNSIP": "8.8.8.8"});
        if rules.iter().any(|rule| rule["kind"] == "managed") {
            profile["ManagedSources"] = json!([{"id": "list", "url": "https://lists.example/list",
                "destination": "block", "matchMode": "subdomains"}]);
        }
        for action in ["block", "proxy", "direct"] {
            rules.push(json!({"kind": "builtin", "action": action}));
        }
        json!({"profile": profile, "policy": {"version": 1, "rules": rules}})
    }

    /// A route with one custom rule for each of [targets].
    fn route_to(targets: impl Iterator<Item = Value>) -> Value {
        route(
            targets
                .enumerate()
                .map(|(index, target)| {
                    json!({"kind": "custom", "id": format!("r{index}"), "ips": [],
                        "domains": [format!("full:r{index}.example")], "target": target})
                })
                .collect(),
        )
    }

    /// What `routingPolicyBudget` refuses.
    fn exceeded(device: &str, routes: &[Value], groups: &[Value]) -> Value {
        let (status, reply) = ffi(
            "routingPolicyBudget",
            json!({"policyVersion": 1, "deviceClass": device, "routes": routes, "groups": groups}),
        );
        assert_eq!(status, ELARNI_STATUS_OK, "{reply}");
        assert_eq!(reply["policyVersion"], 1);
        reply["exceeded"].clone()
    }

    fn outbounds(count: usize) -> Value {
        let outbounds: Vec<_> = (0..count).map(|index| json!({"tag": index})).collect();
        json!({"outbounds": outbounds})
    }

    #[test]
    fn device_class_limits_match_the_plan() {
        let limits = |device, active| {
            let limits = PolicyBudgetLimits::for_device_class(device, active);
            (
                [
                    limits.additional_unique_policy_servers,
                    limits.reachable_policy_groups,
                    limits.members_per_reachable_group,
                    limits.effective_route_model_bytes,
                    limits.final_config_bytes,
                    limits.final_outbounds,
                ],
                limits.additional_physical_endpoints,
                limits.input_bytes,
            )
        };
        let mib = 1 << 20;
        assert_eq!(
            limits(DeviceClass::Ios, true),
            ([8, 4, 4, 2 * mib, mib, 32], Some(24), Some(INPUT))
        );
        assert_eq!(
            limits(DeviceClass::Android, true),
            ([24, 12, 12, 8 * mib, 8 * mib, 1_024], Some(96), None)
        );
        for device in [DeviceClass::Desktop, DeviceClass::Cli] {
            assert_eq!(
                limits(device, true),
                ([64, 24, 16, 8 * mib, 8 * mib, 1_024], Some(256), None)
            );
        }
        // Without policy routing the narrower limits of iOS do not apply.
        for device in [
            DeviceClass::Ios,
            DeviceClass::Android,
            DeviceClass::Desktop,
            DeviceClass::Cli,
        ] {
            assert_eq!(
                limits(device, false),
                ([0, 0, 0, 8 * mib, 8 * mib, 1_024], None, None)
            );
        }
    }

    #[test]
    fn a_policy_is_refused_one_past_each_limit_of_the_device() {
        for (device, servers, groups, members) in [
            ("ios", 8, 4, 4),
            ("android", 24, 12, 12),
            ("desktop", 64, 24, 16),
            ("cli", 64, 24, 16),
        ] {
            let over = |dimension: &str, allowed: usize| json!([{"route": 0, "dimension": dimension, "actual": allowed + 1, "allowed": allowed}]);
            let to_servers = |count| [route_to((0..count).map(to_server))];
            assert_eq!(exceeded(device, &to_servers(servers), &[]), json!([]));
            assert_eq!(
                exceeded(device, &to_servers(servers + 1), &[]),
                over("additionalUniquePolicyServers", servers)
            );

            // The groups share their server, and one that no rule names does not count.
            let all: Vec<_> = (0..groups + 2).map(|id| group(id, 1)).collect();
            let to_groups = |count| [route_to((0..count).map(to_group))];
            assert_eq!(exceeded(device, &to_groups(groups), &all), json!([]));
            assert_eq!(
                exceeded(device, &to_groups(groups + 1), &all),
                over("reachablePolicyGroups", groups)
            );

            assert_eq!(
                exceeded(device, &to_groups(1), &[group(0, members)]),
                json!([])
            );
            assert_eq!(
                exceeded(device, &to_groups(1), &[group(0, members + 1)]),
                over("membersPerReachableGroup", members)
            );
        }
    }

    #[test]
    fn servers_of_rules_and_of_groups_are_counted_as_the_compiler_counts_them() {
        // Two groups share their servers, and one of these is the server of a rule too.
        for (fixed, fits) in [(6, true), (7, false)] {
            let targets = (0..fixed).map(to_server).chain([to_group(0), to_group(1)]);
            let over = json!([{"route": 0, "dimension": "additionalUniquePolicyServers", "actual": 9, "allowed": 8}]);
            assert_eq!(
                exceeded("ios", &[route_to(targets)], &[group(0, 2), group(1, 1)]),
                if fits { json!([]) } else { over }
            );

            let servers = (0..fixed).map(|slot| {
                json!({"slot": slot, "server": node(&format!("n{slot}"), &format!("n{slot}.example.com"))})
            });
            let target = |kind: &str, slot: usize| json!({"kind": kind, "slot": slot});
            let targets = (0..fixed)
                .map(|slot| target("server", slot))
                .chain([target("group", 0), target("group", 1)]);
            let rules = targets.enumerate().map(|(index, target)| {
                json!({"id": format!("r{index}"), "target": target, "ips": [],
                    "domains": [format!("full:r{index}.example")],
                    "origin": {"kind": "custom", "index": index}})
            });
            let (status, reply) = ffi(
                "compileProfile",
                json!({
                    "policyVersion": 1,
                    "profile": {"outbounds": [node("proxy", "a.example.com")]},
                    "routesV2": {"version": 2, "dnsServers": ["1.1.1.1"], "fallbackAction": "proxy",
                        "rules": rules.collect::<Vec<_>>()},
                    "socksPort": 1080,
                    "runtime": {"policyRouting": {"version": 1, "budgetClass": "ios", "revision": 1,
                        "servers": servers.collect::<Vec<_>>(), "groups": [
                            {"slot": 0, "strategy": "fallback", "members": [0, 1]},
                            {"slot": 1, "strategy": "fallback", "members": [0]}]}},
                }),
            );
            if fits {
                assert_eq!(status, ELARNI_STATUS_OK, "{reply}");
            } else {
                assert_eq!(status, ELARNI_STATUS_COMPILE_ERROR, "{reply}");
                assert_eq!(reply["code"], "policy_budget_exceeded");
                assert!(
                    reply["error"].as_str().unwrap().contains("Servers"),
                    "{reply}"
                );
            }
        }
    }

    #[test]
    fn each_refused_route_is_named_by_its_index() {
        let fits = route_to([to_server(0)].into_iter());
        let too_many = route_to((0..9).map(to_server));
        let mut without_policy = too_many.clone();
        without_policy["policy"] = Value::Null;
        let routes = [
            without_policy,
            json!({"profile": null}),
            too_many.clone(),
            fits,
            too_many,
        ];
        let reply = exceeded("ios", &routes, &[]);
        let indexes: Vec<_> = reply
            .as_array()
            .unwrap()
            .iter()
            .map(|item| &item["route"])
            .collect();
        assert_eq!(indexes, [2, 4]);
        assert_eq!(exceeded("desktop", &routes, &[]), json!([]));
    }

    #[test]
    fn a_managed_list_counts_until_it_is_known_to_be_empty() {
        let mut route = route(vec![
            json!({"kind": "managed", "sourceId": "list", "target": to_group(0)}),
        ]);
        let mut refused = |lists: Value| {
            route["lists"] = lists;
            exceeded("ios", std::slice::from_ref(&route), &[group(0, 5)])
        };
        let over = json!([{"route": 0, "dimension": "membersPerReachableGroup", "actual": 5, "allowed": 4}]);
        assert_eq!(refused(json!({})), over);
        assert_eq!(refused(json!({"list": ["domain:video.example"]})), over);
        assert_eq!(refused(json!({"list": []})), json!([]));
    }

    #[test]
    fn rules_and_the_configs_they_reach_are_measured_in_bytes() {
        let refused = |device: &str, bytes: [u64; 3]| {
            let bytes: Vec<_> = (0..3)
                .map(|id| json!({"server": server(id), "bytes": bytes[id]}))
                .collect();
            let (status, reply) = ffi(
                "routingPolicyBudget",
                json!({"policyVersion": 1, "deviceClass": device, "groups": [group(0, 2)],
                    "routes": [route_to([to_server(0), to_group(0)].into_iter())], "serverBytes": bytes}),
            );
            assert_eq!(status, ELARNI_STATUS_OK, "{reply}");
            reply["exceeded"].clone()
        };
        let over = |actual: u64| json!([{"route": 0, "dimension": "inputBytes", "actual": actual, "allowed": INPUT}]);
        let rules = refused("ios", [INPUT, 0, 0])[0]["actual"].as_u64().unwrap() - INPUT;
        assert!(rules > 100);
        // No rule reaches server 2; server 0 counts once, for its rule and for the group.
        assert_eq!(refused("ios", [INPUT - rules - 1, 1, u64::MAX]), json!([]));
        assert_eq!(refused("ios", [INPUT - rules, 1, 0]), over(INPUT + 1));
        assert_eq!(refused("ios", [u64::MAX, 1, 0]), over(u64::MAX));
        for device in ["android", "desktop", "cli"] {
            assert_eq!(refused(device, [u64::MAX, 1, 0]), json!([]));
        }

        let label = "a".repeat(60);
        let downloaded = |mib: usize| {
            let entries: Vec<_> = (0..mib * 5_100)
                .map(|entry| format!("domain:e{entry}.{label}.{label}.{label}.example"))
                .collect();
            let mut route = route(vec![
                json!({"kind": "managed", "sourceId": "list", "target": to_server(0)}),
            ]);
            route["lists"] = json!({"list": entries});
            [route]
        };
        let dimension = |device: &str, mib: usize| {
            let reply = exceeded(device, &downloaded(mib), &[]);
            assert!(reply.is_array());
            (reply[0]["dimension"].clone(), reply[0]["allowed"].clone())
        };
        assert_eq!(dimension("ios", 1), (json!("inputBytes"), json!(INPUT)));
        assert_eq!(
            dimension("ios", 3),
            (json!("effectiveRouteModelBytes"), json!(2 << 20))
        );
        assert_eq!(dimension("desktop", 3), (Value::Null, Value::Null));
        assert_eq!(
            dimension("desktop", 9),
            (json!("effectiveRouteModelBytes"), json!(8 << 20))
        );
    }

    #[test]
    fn a_route_model_is_measured_to_the_byte() {
        let of_size = |bytes: usize| {
            let mut model = RouteModelV2 {
                version: 2,
                rules: vec![EffectiveRuleV2 {
                    id: "r1".into(),
                    target: EffectiveTarget::Proxy,
                    domains: (0..4_100)
                        .map(|index| format!("domain:k{index:05}.{}.example", "a".repeat(480)))
                        .collect(),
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
            let missing = bytes - model.encoded_json_bytes().unwrap() as usize;
            let count = missing / 100 - 1;
            for index in 0..=count {
                let size = if index < count {
                    100
                } else {
                    missing - count * 100
                };
                let start = format!("domain:p{index}.");
                let padding = "b".repeat(size - 3 - start.len());
                model.rules[0].domains.push(start + &padding);
            }
            assert_eq!(model.encoded_json_bytes().unwrap() as usize, bytes);
            model
        };
        let allowed = 2 << 20;
        let over = of_size(allowed + 1);
        let active = |model: &RouteModelV2, device| model.validate_for_device_class(device, true);
        assert_eq!(active(&of_size(allowed), DeviceClass::Ios), Ok(()));
        assert_eq!(
            active(&over, DeviceClass::Ios),
            Err(PolicyError::LimitExceeded {
                field: "effectiveRouteModelBytes",
                actual: allowed + 1,
                max: allowed,
            })
        );
        assert_eq!(
            over.validate_for_device_class(DeviceClass::Ios, false),
            Ok(())
        );
        for device in [DeviceClass::Android, DeviceClass::Desktop, DeviceClass::Cli] {
            assert_eq!(active(&over, device), Ok(()));
        }
    }

    #[test]
    fn byte_counts_fail_closed_on_overflow() {
        let overflow = |dimension, allowed| BudgetError::Overflow { dimension, allowed };
        assert_eq!(
            checked_add_within(
                u64::MAX - 5,
                10,
                u64::MAX,
                BudgetDimension::FinalConfigBytes
            ),
            Err(overflow(BudgetDimension::FinalConfigBytes, u64::MAX))
        );
        for current in [usize::MAX, usize::MAX - 1] {
            assert_eq!(
                checked_add_serialized_json_bytes(
                    current,
                    &json!({}),
                    usize::MAX,
                    BudgetDimension::RuleSetBytes,
                ),
                Err(overflow(BudgetDimension::RuleSetBytes, usize::MAX as u64))
            );
        }
        let error = budget_error_to_compile(overflow(BudgetDimension::InputBytes, INPUT));
        assert_eq!(
            error.policy_error_code(),
            Some(PolicyErrorCode::PolicyBudgetExceeded)
        );
        assert!(matches!(
            error,
            CompileError::PolicyBudgetExceeded {
                dimension: BudgetDimension::InputBytes,
                ..
            }
        ));
    }

    #[test]
    fn a_compiled_config_is_measured_as_it_is_written() {
        // 200 KiB of control characters are over 1 MiB of JSON.
        let config = json!({"outbounds": [{"tag": "p", "note": "\u{1}".repeat(200 << 10)}]});
        let written = serde_json::to_vec(&config).unwrap().len() as u64;
        assert!(written > 1 << 20);
        assert_eq!(serialized_json_len(&config).unwrap(), written);
        let over = |dimension, actual, allowed| {
            Err(BudgetError::Exceeded {
                dimension,
                actual,
                allowed,
            })
        };
        let bytes = BudgetDimension::FinalConfigBytes;
        let mut limits = PolicyBudgetLimits::for_device_class(DeviceClass::Ios, true);
        assert_eq!(
            check_final_xray_config_budget(&config, &limits),
            over(bytes, written, 1 << 20)
        );
        // The size is the whole one, also where the limit is passed at once.
        limits.final_config_bytes = 12;
        assert_eq!(
            check_final_xray_config_budget(&config, &limits),
            over(bytes, written, 12)
        );
        let budget = |config_bytes, outbounds| FailoverBudget {
            config_bytes,
            outbounds,
            rule_set_bytes: Some(16 << 20),
        };
        assert_eq!(
            check_failover_config_budget(&config, 1, &budget(12, 32)),
            over(bytes, written, 12)
        );
        assert_eq!(
            checked_add_serialized_json_bytes(5, &config, 12, BudgetDimension::RuleSetBytes),
            Err(BudgetError::Exceeded {
                dimension: BudgetDimension::RuleSetBytes,
                actual: written + 5,
                allowed: 12,
            })
        );

        // No caller raises the limits above those of every platform.
        limits.final_config_bytes = 32 << 20;
        limits.final_outbounds = 4_096;
        let raised = budget(32 << 20, 4_096);
        let large = json!({"outbounds": [{"tag": "p", "pad": "x".repeat(8 << 20)}]});
        let written = serde_json::to_vec(&large).unwrap().len() as u64;
        let many = outbounds(1_025);
        let too_many = over(BudgetDimension::FinalOutbounds, 1_025, 1_024);
        assert_eq!(
            check_final_xray_config_budget(&large, &limits),
            over(bytes, written, 8 << 20)
        );
        assert_eq!(check_final_xray_config_budget(&many, &limits), too_many);
        assert_eq!(
            check_failover_config_budget(&large, 1, &raised),
            over(bytes, written, 8 << 20)
        );
        assert_eq!(
            check_failover_config_budget(&many, 1_025, &raised),
            too_many
        );
        assert_eq!(
            check_failover_config_budget(&many, 0, &raised),
            Err(BudgetError::Policy(PolicyError::InvalidField("outbounds")))
        );
        assert_eq!(
            raised.clamped_to_common_ceiling(),
            FailoverBudget {
                config_bytes: 8 << 20,
                outbounds: 1_024,
                rule_set_bytes: Some(8 << 20),
            }
        );
    }

    #[test]
    fn a_desktop_tunnel_keeps_room_for_its_dns() {
        assert_eq!(check_desktop_tunnel_budget(&outbounds(1_022)), Ok(()));
        assert_eq!(
            check_desktop_tunnel_budget(&outbounds(1_023)),
            Err(BudgetError::Exceeded {
                dimension: BudgetDimension::FinalOutbounds,
                actual: 1_023,
                allowed: 1_022,
            })
        );
        let sized = |bytes: usize, sets: usize| {
            let mut config = json!({"outbounds": [], "elarniRuleSets": {"sets": vec![json!({}); sets]}, "pad": ""});
            let missing = bytes - serde_json::to_vec(&config).unwrap().len();
            config["pad"] = json!("x".repeat(missing));
            config
        };
        for sets in [0, 3] {
            let allowed = (8 << 20) - 1024 * (1 + sets);
            assert_eq!(check_desktop_tunnel_budget(&sized(allowed, sets)), Ok(()));
            assert!(check_desktop_tunnel_budget(&sized(allowed + 1, sets)).is_err());
        }

        // `prepareConfig` keeps it for a config that the tunnel of Windows or Linux will take.
        let compiled = |extra: usize| {
            let mut all = vec![node("proxy", "a.example.com")];
            all.extend(
                (0..extra)
                    .map(|index| json!({"tag": format!("free{index}"), "protocol": "freedom"})),
            );
            let (status, compiled) = ffi(
                "compileProfile",
                json!({
                    "policyVersion": 1,
                    "profile": {"outbounds": all},
                    "routesV2": {"version": 2, "dnsServers": ["1.1.1.1"], "fallbackAction": "proxy", "rules": [
                        {"id": "r", "target": {"kind": "server", "slot": 0}, "domains": ["full:one.example"], "ips": [],
                            "origin": {"kind": "custom", "index": 0}}]},
                    "socksPort": 1080,
                    "runtime": {"policyRouting": {"version": 1, "budgetClass": "desktop", "revision": 1, "groups": [],
                        "servers": [{"slot": 0, "server": node("fixed", "b.example.com")}]}},
                }),
            );
            assert_eq!(status, ELARNI_STATUS_OK, "{compiled}");
            compiled
        };
        let count = |compiled: &Value| {
            let config: Value =
                serde_json::from_str(compiled["configUtf8"].as_str().unwrap()).unwrap();
            config["outbounds"].as_array().unwrap().len()
        };
        let own = count(&compiled(0));
        for (outbounds, fits) in [(1_022, true), (1_023, false)] {
            let compiled = compiled(outbounds - own);
            assert_eq!(count(&compiled), outbounds);
            let prepare = |tunnel: Value| {
                let resolved = json!({"a.example.com": "192.0.2.1", "b.example.com": "192.0.2.2"});
                let mut payload = json!({"configUtf8": compiled["configUtf8"],
                    "policyManifest": compiled["policyManifest"], "resolved": resolved});
                if !tunnel.is_null() {
                    payload["desktopTunnel"] = tunnel;
                }
                ffi("prepareConfig", payload)
            };
            for tunnel in [Value::Null, json!(false)] {
                let (status, reply) = prepare(tunnel);
                assert_eq!(status, ELARNI_STATUS_OK, "{reply}");
            }
            let (status, reply) = prepare(json!(true));
            if fits {
                assert_eq!(status, ELARNI_STATUS_OK, "{reply}");
            } else {
                assert_eq!(status, ELARNI_STATUS_COMPILE_ERROR, "{reply}");
                assert_eq!(reply["code"], "policy_budget_exceeded");
            }
        }
    }

    #[test]
    fn the_rule_set_of_a_backup_is_measured_as_it_is_written() {
        // Quotes and backslashes double in JSON.
        let domains: Vec<String> = (0..30)
            .map(|i| format!("regexp:^k{i:03}{}$", "\"\\\\".repeat(100)))
            .collect();
        let raw: usize = domains.iter().map(String::len).sum();
        let routes = |domains: Value, dns: &str| -> RouteModel {
            serde_json::from_value(json!({"dnsServers": [dns], "fallbackAction": "proxy",
                "rules": [{"action": "direct", "domains": domains, "ips": []}]}))
            .unwrap()
        };
        let backup = routes(json!(domains), "9.9.9.9");
        let left_out = |rule_set_bytes| {
            let runtime = RuntimeOptions {
                failover_candidates: serde_json::from_value(json!([
                    {"server": node("backup", "b.example.com"), "routes": backup, "sameGeofiles": true}
                ]))
                .unwrap(),
                failover_budget: Some(FailoverBudget {
                    config_bytes: 8 << 20,
                    outbounds: 1_024,
                    rule_set_bytes: Some(rule_set_bytes),
                }),
                ..RuntimeOptions::default()
            };
            let compiled = compile_profile(
                json!({"outbounds": [node("proxy", "a.example.com")]}),
                Some(&routes(json!(["full:one.test"]), "1.1.1.1")),
                1080,
                PacketBackend::XrayTun,
                1500,
                &runtime,
                None,
            )
            .unwrap();
            compiled
                .left_out
                .iter()
                .map(|item| (item.candidate, item.reason))
                .collect::<Vec<_>>()
        };
        assert_eq!(left_out(raw * 4), []);
        assert_eq!(left_out(raw + 3_000), [(0, "budget")]);
    }

    #[test]
    fn a_budget_request_is_read_strictly() {
        let request = json!({"policyVersion": 1, "deviceClass": "ios", "groups": [group(0, 1)],
            "routes": [route_to([to_group(0)].into_iter())], "serverBytes": []});
        let call = |change: Value| {
            let mut request = request.clone();
            for (key, value) in change.as_object().unwrap() {
                request[key] = value.clone();
            }
            ffi("routingPolicyBudget", request)
        };
        assert_eq!(call(json!({})).0, ELARNI_STATUS_OK);
        for version in [0, 2, 99] {
            let (status, reply) = call(json!({"policyVersion": version, "routes": "newer"}));
            assert_eq!(status, ELARNI_STATUS_UNSUPPORTED_VERSION, "{reply}");
            assert_eq!(reply["policyVersionMin"], 1);
            assert_eq!(reply["policyVersionMax"], 1);
        }
        let (_, reply) = call(json!({"groups": []}));
        assert_eq!(reply["code"], "policy_reference_missing");
        for change in [
            json!({"extra": true}),
            json!({"deviceClass": "watch"}),
            json!({"deviceClass": {"ios": null}}),
            json!({"groups": null}),
            json!({"routes": [{"rules": []}]}),
            json!({"serverBytes": [{"server": server(0), "bytes": -1}]}),
        ] {
            let (status, reply) = call(change);
            assert_eq!(status, ELARNI_STATUS_INVALID_ARGUMENT, "{reply}");
            assert_eq!(reply["code"], "policy_invalid", "{reply}");
        }
        for payload in [
            r#"{"policyVersion":1,"policyVersion":1,"deviceClass":"ios","routes":[],"groups":[]}"#,
            r#"{"policyVersion":1,"deviceClass":"ios","routes":[{"lists":{"a":[],"a":[]}}],"groups":[]}"#,
            r#"[1,"ios",[],[]]"#,
        ] {
            let request = format!(
                r#"{{"schemaVersion":1,"operation":"routingPolicyBudget","payload":{payload}}}"#
            );
            let (status, reply) = ffi_json(request.as_bytes());
            assert_eq!(status, ELARNI_STATUS_INVALID_ARGUMENT, "{payload}");
            assert_eq!(reply.unwrap()["code"], "policy_invalid", "{payload}");
        }
    }

    #[test]
    fn requests_and_responses_are_refused_one_byte_past_their_limits() {
        for (check, dimension, allowed) in [
            (
                check_ffi_request_size as fn(usize) -> Result<(), BudgetError>,
                BudgetDimension::FfiRequestBytes,
                MAX_REQUEST_BYTES,
            ),
            (
                check_ffi_response_size,
                BudgetDimension::FfiResponseBytes,
                MAX_RESPONSE_BYTES,
            ),
        ] {
            assert_eq!(check(allowed), Ok(()));
            assert_eq!(
                check(allowed + 1),
                Err(BudgetError::Exceeded {
                    dimension,
                    actual: allowed as u64 + 1,
                    allowed: allowed as u64,
                })
            );
        }

        let mut request = br#"{"schemaVersion":1,"operation":"routingPolicyBudget","payload":{"policyVersion":1,"deviceClass":"desktop","routes":[],"groups":[]}}"#.to_vec();
        request.resize(MAX_REQUEST_BYTES, b' ');
        assert_eq!(
            ffi_raw(&request),
            (
                ELARNI_STATUS_OK,
                Some(r#"{"exceeded":[],"policyVersion":1}"#.into())
            )
        );
        request.push(b' ');
        assert_eq!(ffi_raw(&request), (ELARNI_STATUS_REQUEST_TOO_LARGE, None));

        // Without `lastSuccessAt`, `keepShortIds` answers `{"config":{"p":"<pad>"}}`.
        let answer = |pad: &str| {
            let request = format!(
                r#"{{"schemaVersion":1,"operation":"keepShortIds","payload":{{"previous":{{}},"config":{{"p":"{pad}"}},"now":0}}}}"#
            );
            let (status, reply) = ffi_raw(request.as_bytes());
            (status, reply.map(|reply| reply.len()))
        };
        let pad = "a".repeat(MAX_RESPONSE_BYTES - r#"{"config":{"p":""}}"#.len());
        let refused = (ELARNI_STATUS_RESPONSE_TOO_LARGE, None);
        assert_eq!(answer(&pad), (ELARNI_STATUS_OK, Some(MAX_RESPONSE_BYTES)));
        assert_eq!(answer(&format!("{pad}a")), refused);
        // An escaped quote is two bytes of the response.
        let escaped = format!(r#"{}\""#, &pad[2..]);
        assert_eq!(
            answer(&escaped),
            (ELARNI_STATUS_OK, Some(MAX_RESPONSE_BYTES))
        );
        assert_eq!(answer(&format!(r#"{}\""#, &pad[1..])), refused);
        assert!(
            serialized_json_len_within(&pad, 12, BudgetDimension::FfiResponseBytes)
                .is_err_and(|error| matches!(error, BudgetError::Exceeded { .. }))
        );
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
        use crate::policy::{PolicyGroupStrategy, ROUTING_POLICY_VERSION};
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
        let rt_fixed = RuntimeOptions {
            policy_routing: Some(make_rt(None)),
            ..Default::default()
        };
        let compile = |routes: &RouteModelV2| {
            compile_profile_v2(
                json!({"outbounds": [primary.clone()]}),
                routes,
                10890,
                PacketBackend::XrayTun,
                1500,
                &rt_fixed,
                None,
            )
        };
        assert!(compile(&covered_routes).is_ok());
        let mut uncovered = covered_routes.clone();
        uncovered.rules[0]
            .domains
            .push("domain:other.example".into());
        assert!(matches!(
            compile(&uncovered),
            Err(CompileError::PolicyDnsConflict(_))
        ));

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

    /// The core dials an `h2c://` resolver on port 443 when its URL names no port (`app/dns`,
    /// `TestDoHDialsPort443WhenTheURLNamesNone`), so the rule that keeps it in the VPN names that port.
    #[test]
    fn an_h2c_resolver_without_a_port_keeps_its_own_connections_in_the_vpn() {
        use crate::model::{
            PacketBackend, ProfileDnsMode, ROUTE_MODEL_V2_VERSION, RouteAction,
            RouteDomainStrategy, RouteModelV2, RuntimeOptions,
        };
        use crate::profile::compile_profile_v2;
        use serde_json::{Value, json};
        use std::collections::BTreeMap;

        let routes = RouteModelV2 {
            version: ROUTE_MODEL_V2_VERSION,
            rules: vec![],
            dns_servers: vec!["https://1.1.1.1/dns-query".into()],
            static_hosts: BTreeMap::new(),
            fallback_action: Some(RouteAction::Direct),
            domain_strategy: Some(RouteDomainStrategy::AsIs),
            fake_dns: false,
            dns_policy: None,
        };
        let rules = |address: &str| -> Value {
            let compiled = compile_profile_v2(
                json!({
                    "outbounds": [{
                        "tag": "proxy",
                        "protocol": "vless",
                        "settings": {"vnext": [{"address": "p.example", "port": 443, "users": [{"id": "00000000-0000-4000-8000-000000000001", "encryption": "none"}]}]},
                        "streamSettings": {"network": "tcp", "security": "tls", "tlsSettings": {"serverName": "p.example"}}
                    }],
                    "dns": {"servers": [address]}
                }),
                &routes,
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
            serde_json::from_slice::<Value>(&compiled.config).unwrap()["routing"]["rules"].take()
        };
        for (host, dialed) in [
            ("192.0.2.53", "192.0.2.53"),
            ("dns.example", "dns.example"),
            (
                "dns.M\u{dc}nchen.example",
                "full:dns.xn--mnchen-3ya.example",
            ),
        ] {
            let named = rules(&format!("h2c://{host}:443/dns-query"));
            assert!(named.to_string().contains(dialed), "{named}");
            assert_eq!(rules(&format!("h2c://{host}/dns-query")), named, "{host}");
        }
    }

    /// Released versions save these spellings; the core gets the plain one beside each. What it asks then:
    /// `TestSavedDoHSpellingsAskTheServerTheyName` in Vendor/libXray/share.
    #[test]
    fn https_resolvers_of_released_versions_compile_as_their_plain_spelling() {
        use crate::compiler::compile_xray_outbound_config_v2_with_manifest;
        use crate::model::{
            DnsLookup, DnsPolicy, DnsResolver, PacketBackend, ProfileDnsMode,
            ROUTE_MODEL_V2_VERSION, RouteAction, RouteDomainStrategy, RouteModelV2, RuntimeOptions,
        };
        use crate::profile::compile_profile_v2;
        use serde_json::{Value, json};
        use std::collections::BTreeMap;

        let vless = json!({
            "tag": "proxy",
            "protocol": "vless",
            "settings": {"vnext": [{"address": "p.example", "port": 443, "users": [{"id": "00000000-0000-4000-8000-000000000001", "encryption": "none"}]}]},
            "streamSettings": {"network": "tcp", "security": "tls", "tlsSettings": {"serverName": "p.example"}}
        });
        let resolver = |address: &str, bootstrap_ips: &[&str]| DnsResolver {
            address: address.to_owned(),
            bootstrap_ips: bootstrap_ips.iter().map(|ip| (*ip).to_owned()).collect(),
        };
        // The three ways to a config: the resolver list, a DNS policy, the provider's own DNS.
        let compiled = |address: &str| -> [Value; 3] {
            let servers = RouteModelV2 {
                version: ROUTE_MODEL_V2_VERSION,
                rules: vec![],
                dns_servers: vec![address.to_owned()],
                static_hosts: BTreeMap::new(),
                fallback_action: Some(RouteAction::Direct),
                domain_strategy: Some(RouteDomainStrategy::AsIs),
                fake_dns: false,
                dns_policy: None,
            };
            let bootstrap: &[&str] = if address.contains("dns.example") {
                &["192.0.2.53"]
            } else {
                &[]
            };
            let policy = RouteModelV2 {
                dns_servers: vec!["https://1.1.1.1/dns-query".into()],
                dns_policy: Some(DnsPolicy {
                    remote: resolver(address, bootstrap),
                    domestic: resolver("https://1.1.1.1/dns-query", &[]),
                    domestic_domains: None,
                    lookups: vec![DnsLookup {
                        address: address.to_owned(),
                        bootstrap_ips: resolver(address, bootstrap).bootstrap_ips,
                        domains: None,
                        lists: vec![],
                    }],
                    system_domains: vec![],
                }),
                ..servers.clone()
            };
            let user = RouteModelV2 {
                dns_servers: vec!["https://1.1.1.1/dns-query".into()],
                ..servers.clone()
            };
            let standalone = |routes: &RouteModelV2| {
                compile_xray_outbound_config_v2_with_manifest(
                    vless.clone(),
                    routes,
                    10890,
                    PacketBackend::XrayTun,
                    1500,
                    &RuntimeOptions::default(),
                )
                .unwrap_or_else(|error| panic!("{address:?}: {error:?}"))
                .0
                .config
            };
            let inherited = compile_profile_v2(
                json!({"outbounds": [vless.clone()], "dns": {"servers": [address]}}),
                &user,
                10890,
                PacketBackend::XrayTun,
                1500,
                &RuntimeOptions {
                    profile_dns_mode: ProfileDnsMode::Inherit,
                    ..Default::default()
                },
                None,
            )
            .unwrap_or_else(|error| panic!("{address:?}: {error:?}"))
            .config;
            [standalone(&servers), standalone(&policy), inherited]
                .map(|config| serde_json::from_slice(&config).unwrap())
        };
        for (saved, plain) in [
            (
                " https://dns.example/dns-query\n",
                "https://dns.example/dns-query",
            ),
            (
                "https://dns.example/abc/My Phone",
                "https://dns.example/abc/My%20Phone",
            ),
            (
                "https://dns.example/dns-query?name=My Phone",
                "https://dns.example/dns-query?name=My%20Phone",
            ),
            (
                "https://dns.example:/dns-query",
                "https://dns.example/dns-query",
            ),
            (
                "https://192.0.2.1:/dns-query",
                "https://192.0.2.1/dns-query",
            ),
            (
                "https://[2001:db8::1]:/dns-query",
                "https://[2001:db8::1]/dns-query",
            ),
            (
                "https://dns.example/a%2Fb/My Phone",
                "https://dns.example/a%2Fb/My%20Phone",
            ),
        ] {
            let configs = compiled(saved);
            assert_eq!(configs, compiled(plain), "{saved:?}");
            for config in configs {
                assert!(config["dns"].to_string().contains(plain), "{config}");
            }
        }
    }

    #[test]
    fn pr21_round1_invalid_resolvers_rejected_identically_in_standalone_and_inherited_dns() {
        use crate::compiler::{CompileError, compile_xray_outbound_config_v2_with_manifest};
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
            "https://dns.example:0/dns-query",
            "https://dns.example:/%ZZ",
            "https://dns .example/dns-query",
            "https://dns.example /dns-query",
            "https://dns.example/dns\nquery",
            "https://dns.example\\foo",
            // The core takes these for names.
            "https://192.0.2.010/dns-query",
            "https://192.0.2.010:/dns-query",
            "https://0x7f.1/dns-query",
            "https://192.168.1/dns-query",
            "https://3221225985/dns-query",
            "https://192.0.2.1./dns-query",
            "https://\u{ff11}\u{ff19}\u{ff12}.0.2.1/dns-query",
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
            let compile = |routes: &RouteModelV2| {
                compile_xray_outbound_config_v2_with_manifest(
                    vless.clone(),
                    routes,
                    10890,
                    PacketBackend::XrayTun,
                    1500,
                    &RuntimeOptions::default(),
                )
            };
            assert!(
                matches!(compile(&routes_servers), Err(CompileError::InvalidDns)),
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
                matches!(compile(&routes_policy), Err(CompileError::InvalidDns)),
                "standalone compile (dns_policy) must reject {bad} with InvalidDns"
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
            "h2c:///dns-query",
            "h2c:dns.example",
            "h2c://dns.example/%ZZ",
            "h2c://dns.example:+80/dns-query",
            "h2c://dns.example:/dns-query",
            "h2c://dns.example/My Phone",
            " h2c://dns.example/dns-query",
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

        // The core knows no such resolver, so none is taken over, whatever follows the scheme.
        for unknown in [
            "quic://dns.example",
            "QUIC://192.0.2.1:853",
            "quic://dns.example/%ZZ",
            "quic:dns.example",
            "tls://192.0.2.1",
            "udp://192.0.2.1:+53",
            "udp://[2001:db8::1]:+53",
        ] {
            for others in [vec![], vec!["192.0.2.53"]] {
                let servers: Vec<_> = std::iter::once(unknown).chain(others.clone()).collect();
                let compiled = compile_profile_v2(
                    json!({"outbounds": [vless.clone()], "dns": {"servers": servers}}),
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
                .unwrap();
                let config: serde_json::Value = serde_json::from_slice(&compiled.config).unwrap();
                let left = if others.is_empty() {
                    vec!["https://1.1.1.1/dns-query"]
                } else {
                    others
                };
                assert_eq!(config["dns"]["servers"], json!(left), "{unknown}");
            }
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
                "outbounds": [vless.clone(), {"tag": "direct", "protocol": "freedom", "settings": {}}],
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

        // 1e. A Direct rule that writes the resolver's address in another way takes it all the same.
        for (server, written) in [
            ("2001:db8::53", "2001:db8::53"),
            ("2001:db8::53", "2001:0db8::53"),
            ("192.0.2.53", "::ffff:192.0.2.53"),
            ("2001:db8::53", "[2001:db8::53]"),
            ("2001:db8::53", "[2001:db8::53]/128"),
            ("192.0.2.53", " 192.0.2.53"),
        ] {
            let compiled = compile_profile_v2(
                json!({
                    "outbounds": [vless.clone(), {"tag": "direct", "protocol": "freedom", "settings": {}}],
                    "dns": {"tag": "dns-main", "servers": [server]},
                    "routing": {"rules": [
                        {"type": "field", "ip": [written], "outboundTag": "direct"},
                        {"type": "field", "inboundTag": ["dns-main"], "outboundTag": "proxy"}
                    ]}
                }),
                &inherit_routes,
                10890,
                PacketBackend::XrayTun,
                1500,
                &inherit_rt,
                None,
            )
            .unwrap();
            let config: Value = serde_json::from_slice(&compiled.config).unwrap();
            let rules = config["routing"]["rules"].as_array().unwrap();
            let direct = rules
                .iter()
                .position(|r| r["ip"] == json!([written]) && r["outboundTag"] == "direct");
            let pin = rules
                .iter()
                .position(|r| r["ip"] == json!([server]) && r["outboundTag"] == "proxy");
            assert!(pin.is_some() && pin < direct, "{written}: {rules:?}");
        }
    }

    /// Every resolver the core may ask, and the one that queries other than A and AAAA are sent on to under
    /// the tag of the whole DNS block, keeps its own route ahead of a provider's last rule to Direct.
    #[test]
    fn inherited_resolvers_never_follow_the_providers_direct_rule() {
        use crate::model::{
            PacketBackend, ProfileDnsMode, ROUTE_MODEL_V2_VERSION, RouteModelV2, RuntimeOptions,
        };
        use crate::profile::compile_profile_v2;
        use serde_json::json;

        let routes = RouteModelV2 {
            version: ROUTE_MODEL_V2_VERSION,
            rules: vec![],
            dns_servers: vec!["1.1.1.1".into()],
            static_hosts: Default::default(),
            fallback_action: None,
            domain_strategy: None,
            fake_dns: false,
            dns_policy: None,
        };
        let runtime = RuntimeOptions {
            profile_dns_mode: ProfileDnsMode::Inherit,
            ..Default::default()
        };
        for (servers, queries) in [
            (
                json!([{"address": "udp://192.0.2.53:5353", "tag": "dns-sec"}]),
                vec![
                    ("dns-sec", "192.0.2.53", 5353, "udp"),
                    ("dns-main", "192.0.2.53", 5353, "udp"),
                    ("dns-main", "192.0.2.53", 5353, "tcp"),
                ],
            ),
            (
                json!([{"address": "tcp://192.0.2.53:5353", "tag": "dns-sec"}]),
                vec![("dns-main", "192.0.2.53", 5353, "tcp")],
            ),
            (
                json!([{"address": "https://192.0.2.53/dns-query", "tag": "dns-sec"}]),
                vec![
                    ("dns-sec", "192.0.2.53", 443, "tcp"),
                    ("dns-main", "192.0.2.53", 53, "udp"),
                    ("dns-main", "192.0.2.53", 53, "tcp"),
                ],
            ),
            // The core asks the first server when no other is left, also one that skips the fallback.
            (
                json!(["tls://192.0.2.54", {"address": "192.0.2.53", "skipFallback": true}]),
                vec![("dns-main", "192.0.2.53", 53, "udp")],
            ),
            (
                json!([{"address": "udp://192.0.2.53:5353", "skipFallback": true, "tag": "dns-sec"}]),
                vec![("dns-sec", "192.0.2.53", 5353, "udp")],
            ),
        ] {
            let compiled = compile_profile_v2(
                json!({
                    "outbounds": [
                        {"tag": "proxy", "protocol": "vless",
                            "settings": {"address": "primary.example", "port": 443,
                                "id": "00000000-0000-4000-8000-000000000001", "encryption": "none"},
                            "streamSettings": {"network": "raw", "security": "tls",
                                "tlsSettings": {"serverName": "primary.example"}}},
                        {"tag": "direct", "protocol": "freedom", "settings": {}}
                    ],
                    "dns": {"tag": "dns-main", "servers": servers},
                    "routing": {"rules": [
                        {"type": "field", "network": "tcp,udp", "outboundTag": "direct"}
                    ]}
                }),
                &routes,
                10890,
                PacketBackend::XrayTun,
                1500,
                &runtime,
                None,
            )
            .unwrap();
            let config: Value = serde_json::from_slice(&compiled.config).unwrap();
            let rules = config["routing"]["rules"].as_array().unwrap();
            for (tag, ip, port, network) in queries {
                let own = rules.iter().position(|rule| {
                    rule["inboundTag"] == json!([tag])
                        && rule["ip"] == json!([ip])
                        && rule["port"] == port
                        && rule["network"].as_str().unwrap().contains(network)
                        && rule["outboundTag"] == "proxy"
                });
                let direct = rules
                    .iter()
                    .position(|rule| {
                        rule["outboundTag"] == "direct" && rule.get("inboundTag").is_none()
                    })
                    .unwrap();
                assert!(
                    own.is_some_and(|own| own < direct),
                    "{servers}: {tag} {ip}:{port}/{network}: {rules:?}"
                );
            }
        }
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
        BackupCatalogV2, BackupExclusionCounts, BackupRepairSummary, BackupSanitizeReply,
        MAX_BACKUP_BYTES, remap_backup_catalog_v2_fresh, validate_backup_catalog_v2,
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

    /// [catalog] through a backup operation of the core: its answer, or the code it refuses with.
    fn backup(operation: &str, catalog: &[u8], import_version: u32) -> Result<Value, String> {
        let mut request = format!(
            r#"{{"schemaVersion":1,"operation":"{operation}","payload":{{"policyGroupImportVersion":{import_version},"catalog":"#
        )
        .into_bytes();
        request.extend_from_slice(catalog);
        request.extend_from_slice(b"}}");
        let (status, body) = ffi_call_raw(&request);
        if status == ELARNI_STATUS_OK {
            return Ok(body);
        }
        Err(body["code"].as_str().expect("a refusal code").to_owned())
    }

    fn validate(catalog: &[u8], import_version: u32) -> Result<BackupCatalogV2, String> {
        backup("validateCatalogBackupV2", catalog, import_version)
            .map(|body| serde_json::from_value(body["catalog"].clone()).unwrap())
    }

    fn sanitize(catalog: &[u8]) -> Result<BackupSanitizeReply, String> {
        backup("sanitizeCatalogBackupV2", catalog, 0).map(|body| BackupSanitizeReply {
            version: serde_json::from_value(body["version"].clone()).unwrap(),
            catalog: serde_json::from_value(body["catalog"].clone()).unwrap(),
            excluded: serde_json::from_value(body["excluded"].clone()).unwrap(),
        })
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
        let sanitized = sanitize(&raw_export).expect("sanitize fixture");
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
                validate(tc.json.as_bytes(), 0).is_err(),
                "validateCatalogBackupV2 unexpectedly accepted {}",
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
                    sanitize(tc.json.as_bytes()).is_err(),
                    "sanitizeCatalogBackupV2 unexpectedly accepted {}",
                    tc.name
                );
            }
        }
    }

    #[test]
    fn a_routing_profile_the_import_accepts_can_be_backed_up() {
        let f = load_fixture();
        let mut refused = Vec::new();
        for (name, dns) in [
            (
                "no DNS name",
                json!({"RemoteDNSType": "DoU", "RemoteDNSIP": "8.8.8.8"}),
            ),
            (
                "a host name beside DoU",
                json!({"RemoteDNSType": "DoU", "RemoteDNSDomain": "dns.google", "RemoteDNSIP": "8.8.8.8"}),
            ),
            (
                "a legacy name beside an address",
                json!({"RemoteDNSType": "DoU", "RemoteDns": "dns.google", "RemoteDNSIP": "8.8.8.8"}),
            ),
            (
                "a type without its value",
                json!({"DomesticDNSType": "DoH", "DomesticDns": "192.0.2.53"}),
            ),
            (
                "a URL beside a DoU resolver",
                json!({"DnsLookups": {"Version": 1, "Resolvers": [
                    {"Type": "DoU", "IP": "8.8.8.8", "Url": "dns.google"},
                    {"Type": "DoU", "IP": "8.8.4.4", "Domains": [], "Lists": ["managed-dns"]},
                ]}, "ManagedSources": f.export_input["routes"][0]["profile"]["ManagedSources"]}),
            ),
        ] {
            let mut catalog = f.export_input.clone();
            let profile = catalog["routes"][0]["profile"].as_object_mut().unwrap();
            profile.extend(dns.as_object().unwrap().clone());
            let (status, body) = ffi_call_raw(
                &serde_json::to_vec(&json!({"schemaVersion": 1, "operation": "decodeRouting",
                    "payload": {"content": dns.to_string()}}))
                .unwrap(),
            );
            assert_eq!(
                status, ELARNI_STATUS_OK,
                "setup: {name} is not imported: {body}"
            );
            if let Err(code) = sanitize(&serde_json::to_vec(&catalog).unwrap()) {
                refused.push((name, code));
            }
        }
        assert!(
            refused.is_empty(),
            "imported, but no backup can be made: {refused:?}"
        );

        // What the import refuses is refused here too.
        for dns in [
            json!({"RemoteDNSType": "DoU", "RemoteDNSIP": "dns.google"}),
            json!({"RemoteDNSType": "DoH", "RemoteDNSDomain": "dns.google"}),
            json!({"DomesticDNSType": "DoH", "DomesticDNSDomain": "http://dns.invalid/dns-query"}),
        ] {
            let mut catalog = f.export_input.clone();
            let profile = catalog["routes"][0]["profile"].as_object_mut().unwrap();
            profile.extend(dns.as_object().unwrap().clone());
            assert!(crate::routing::decode_routing(&dns.to_string()).is_err());
            assert!(
                sanitize(&serde_json::to_vec(&catalog).unwrap()).is_err(),
                "{dns}"
            );
        }
    }

    #[test]
    fn a_host_the_subscription_settings_accept_can_be_backed_up() {
        for (host, valid) in [
            ("[2001:db8:0:0:0:0:0:1]", true),
            ("Mirror.Example", true),
            ("mirror.example:443", false),
            ("2001:db8::1", false),
        ] {
            for fields in [
                json!({"fallbackHosts": [host]}),
                json!({"fetchOptions": {"connectAddress": host}}),
                json!({"fetchOptions": {"httpHost": host}}),
            ] {
                let mut sub = json!({"id": "s1", "name": "S", "url": "https://eligible.invalid/feed", "nodes": []});
                sub.as_object_mut()
                    .unwrap()
                    .extend(fields.as_object().unwrap().clone());
                let catalog = json!({"version": 2, "subscriptions": [sub], "routes": [], "assignments": {}, "policyGroups": []});
                assert_eq!(
                    validate(&serde_json::to_vec(&catalog).unwrap(), 0).is_ok(),
                    valid,
                    "{fields}"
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

        assert!(validate(&vis_auto, 0).is_err());
        assert!(validate(&hid_auto, 0).is_err());
        assert!(validate(&vis_auto, 1).is_ok());
        assert!(validate(&hid_auto, 1).is_ok());
        assert!(validate(&forged, 0).is_err());
        assert!(validate(&forged, 1).is_err());
        assert_eq!(
            validate(&vis_auto, 2).unwrap_err(),
            "policy_runtime_unsupported"
        );

        // Oversized (>8 MiB) rejected directly and via FFI.
        let mut huge = Vec::with_capacity(8 * 1024 * 1024 + 256);
        huge.extend_from_slice(br#"{"version":2,"subscriptions":[{"id":"s1","name":""#);
        huge.resize(8 * 1024 * 1024 + 64, b'a');
        huge.extend_from_slice(
            br#"","nodes":[]}],"routes":[],"assignments":{},"policyGroups":[]}"#,
        );
        assert_eq!(validate(&huge, 0).unwrap_err(), "policy_budget_exceeded");

        // Unknown derivedFromSubscriptionIds rejected during sanitization.
        let bad_deriv = br#"{"version":2,"subscriptions":[],"routes":[{"id":"r1","profile":{"RouteOrder":"block-proxy-direct"},"enabled":true,"edited":false,"derivedFromSubscriptionIds":["missing"]}],"assignments":{},"policyGroups":[]}"#;
        assert!(sanitize(bad_deriv).is_err());

        // Finding #4 parity: valid shareLink matching url + valid fetchOptions accepted; mismatched/bad rejected.
        let good_sub = br#"{"version":2,"subscriptions":[{"id":"s1","name":"S","url":"https://eligible.invalid/feed","shareLink":"https://eligible.invalid/feed","fallbackHosts":["mirror.invalid"],"fetchOptions":{"httpHost":"front.invalid","connectAddress":"198.51.100.1","fragmentLength":"10-20","fragmentInterval":"5-10","userAgent":"Elarni/1.0","refreshHours":"24"},"nodes":[]}],"routes":[],"assignments":{},"policyGroups":[]}"#;
        assert!(validate(good_sub, 0).is_ok());
        let bad_http_frag = br#"{"version":2,"subscriptions":[{"id":"s1","name":"S","url":"http://plain.invalid/feed","fetchOptions":{"httpHost":"front.invalid"},"nodes":[]}],"routes":[],"assignments":{},"policyGroups":[]}"#;
        assert!(validate(bad_http_frag, 0).is_err());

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
        let validated_nl = validate(&with_decoded_and_log, 0)
            .expect("decode_routing null Name/LastUpdated + log.logLevel should pass");
        assert!(validated_nl.routes[0].profile.get("Name").is_none());
        assert!(validated_nl.routes[0].profile.get("LastUpdated").is_none());
        assert!(sanitize(&with_decoded_and_log).is_ok());
        let bad_log = br#"{"version":2,"subscriptions":[{"id":"s1","name":"S","nodes":[{"id":"n1","name":"N","format":"xrayProfile","config":{"log":{"logLevel":{"leak":"tok-hide-999"}},"outbounds":[{"protocol":"freedom","tag":"proxy"}]}}]}],"routes":[],"assignments":{},"policyGroups":[]}"#;
        assert!(validate(bad_log, 0).is_err());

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
        let sanitized = sanitize(&serde_json::to_vec(&catalog).unwrap()).unwrap();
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

        // Only an export has them: a file to restore was written without.
        assert!(validate(&serde_json::to_vec(&sealed).unwrap(), 0).is_ok());
        for path in [
            "/subscriptions/0/nodes/0/config",
            "/subscriptions/0/nodes/0/config/outbounds/0/settings",
            "/routes/0/profile",
        ] {
            let mut foreign = sealed.clone();
            foreign.pointer_mut(path).unwrap()["foreign"] = Value::Null;
            let raw = serde_json::to_vec(&foreign).unwrap();
            assert!(validate(&raw, 0).is_err(), "{path}");
        }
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
        assert!(validate(&serde_json::to_vec(&catalog).unwrap(), 0).is_ok());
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
        let parsed: BackupCatalogV2 = serde_json::from_slice(&raw).unwrap();
        validate_backup_catalog_v2(&parsed, 0).unwrap();
        assert!(matches!(
            remap_backup_catalog_v2_fresh(&parsed, 0),
            Err(PolicyError::LimitExceeded {
                field: "backupBytes",
                ..
            })
        ));
    }
}
