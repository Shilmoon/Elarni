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
