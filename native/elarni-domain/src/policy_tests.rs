//! Contract, validation, boundary, cycle, redaction, and v1-compatibility tests
//! for typed local policies, shared groups, and v2 effective route targets (PR 02).

use std::collections::{BTreeMap, BTreeSet};

use serde::Deserialize;
use serde_json::{Value, json};

use crate::compiler::compile_xray_outbound_config_with_options;
use crate::model::*;
use crate::policy::*;
use crate::routing::{ManagedDestination, ManagedMatchMode, ManagedSource, RouteOrder};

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
