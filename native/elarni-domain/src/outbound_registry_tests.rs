use std::collections::{BTreeMap, BTreeSet};

use serde_json::{Value, json};

use crate::compiler::PER_APP_NAME_PLACEHOLDER;
use crate::model::{DeviceClass, PreferredIp};
use crate::outbound_registry::{
    EffectiveOutboundConfig, HelperOwnerKind, OutboundRegistry, OutboundRegistryError,
    OwnershipDomain, PlacementRequest, ProviderNamespace, ReconciliationReport, RestartReason,
    RetainedOutbound, RuleReferenceOwnership, classify_rule_ownership, physical_endpoints,
    sanitized_outbound_hash, sanitized_outbound_name_settings,
};
use crate::policy_budget::{
    BudgetDimension, BudgetError, COMMON_MAX_OUTBOUNDS, PolicyBudgetLimits,
};
use crate::profile::{
    DnsHostViewIndex, OutboundDnsView, lead_to_balancer, lead_to_balancer_scoped,
    outbound_dns_view, profile_endpoints,
};

/// The compiler places every outbound through `reconcile_retained_step`; these are its requests.
impl OutboundRegistry {
    fn place(
        &mut self,
        domain: OwnershipDomain,
        effective: EffectiveOutboundConfig,
        physical_endpoints: u64,
    ) -> Result<String, OutboundRegistryError> {
        let request = PlacementRequest::new(domain, effective, physical_endpoints);
        self.reconcile_retained_step(&[request], &[], &mut Vec::new())
            .map(|mut tags| tags.remove(0))
    }

    fn reconcile_retained(
        &mut self,
        requests: &[PlacementRequest],
        retained: &[RetainedOutbound],
    ) -> Result<ReconciliationReport, OutboundRegistryError> {
        let mut reasons = Vec::new();
        let assigned_tags = self.reconcile_retained_step(requests, retained, &mut reasons)?;
        let mut report = self.finalize_reconciliation(retained, &reasons);
        report.assigned_tags = assigned_tags;
        Ok(report)
    }
}

/// The namespace of a provider profile whose one balancer has `selector`.
fn namespace_selecting(selector: &str) -> ProviderNamespace {
    ProviderNamespace::from_config(&json!({"routing": {"balancers": [{"selector": [selector]}]}}))
}

fn fixed_request(effective: EffectiveOutboundConfig) -> PlacementRequest {
    PlacementRequest::new(OwnershipDomain::PolicyFixed, effective, 0)
}

fn endpoints_of(outbound: &Value) -> u64 {
    physical_endpoints(
        &profile_endpoints(&json!({"outbounds": [outbound]})).unwrap(),
        0,
    )
}

fn vless_outbound(host: &str, port: u16, uuid: &str) -> Value {
    json!({
        "protocol": "vless",
        "settings": {
            "address": host,
            "port": port,
            "id": uuid,
            "encryption": "none"
        },
        "streamSettings": {
            "network": "raw",
            "security": "reality",
            "realitySettings": {
                "serverName": "cdn.example.com",
                "fingerprint": "chrome",
                "password": "reality-pub-key-1",
                "shortId": "0123abcd"
            }
        }
    })
}

fn effective_vless(host: &str, port: u16, uuid: &str) -> EffectiveOutboundConfig {
    EffectiveOutboundConfig::from_outbound(vless_outbound(host, port, uuid)).unwrap()
}

fn dns_view_for(outbound: &Value, hosts: Value) -> OutboundDnsView {
    let synthetic = json!({"outbounds": [outbound], "dns": {"hosts": hosts}});
    let eps = profile_endpoints(&synthetic).unwrap();
    outbound_dns_view(&eps, 0, &synthetic["dns"]["hosts"])
}

#[test]
fn same_server_across_all_roles_gets_disjoint_tags_and_counts() {
    let server = vless_outbound(
        "shared.example.com",
        443,
        "11111111-1111-4111-8111-111111111111",
    );
    let eff = EffectiveOutboundConfig::from_outbound(server.clone()).unwrap();
    let eps = endpoints_of(&server);
    assert_eq!(eps, 1);

    let mut reg = OutboundRegistry::new("elarni-", ProviderNamespace::new()).unwrap();

    let primary_tag = reg.reserve_primary("proxy", eff.clone(), eps).unwrap();
    let recovery_tag = reg
        .place(OwnershipDomain::Recovery, eff.clone(), eps)
        .unwrap();
    let per_app_tag = reg
        .place(OwnershipDomain::PerApp, eff.clone(), eps)
        .unwrap();
    let fixed_tag = reg
        .place(OwnershipDomain::PolicyFixed, eff.clone(), eps)
        .unwrap();
    let group_tag = reg
        .place(OwnershipDomain::PolicyGroup, eff.clone(), eps)
        .unwrap();

    // All five tags must be strictly distinct (zero cross-owner deduplication).
    let unique: BTreeSet<&str> = [
        primary_tag.as_str(),
        recovery_tag.as_str(),
        per_app_tag.as_str(),
        fixed_tag.as_str(),
        group_tag.as_str(),
    ]
    .into_iter()
    .collect();
    assert_eq!(
        unique.len(),
        5,
        "all 5 roles must get distinct tags: {unique:?}"
    );

    // Verify exact disjoint role prefixes.
    assert_eq!(primary_tag, "proxy");
    assert!(
        recovery_tag.starts_with("elarni-failover-"),
        "{recovery_tag}"
    );
    assert!(per_app_tag.starts_with("elarni-app-"), "{per_app_tag}");
    assert!(fixed_tag.starts_with("elarni-policy-fixed-"), "{fixed_tag}");
    assert!(group_tag.starts_with("elarni-policy-group-"), "{group_tag}");

    // F1 permanent reservation: primary and recovery are reserved; others are not.
    assert!(reg.is_reserved(&primary_tag));
    assert!(reg.is_reserved(&recovery_tag));
    assert!(!reg.is_reserved(&per_app_tag));
    assert!(!reg.is_reserved(&fixed_tag));
    assert!(!reg.is_reserved(&group_tag));
    assert_eq!(
        reg.entries()
            .filter(|entry| reg.is_reserved(&entry.tag))
            .count(),
        2
    );

    // find_reusable_by_tag MUST NEVER allow reusing reserved tags or cross-domain tags.
    for domain in [
        OwnershipDomain::PerApp,
        OwnershipDomain::PolicyFixed,
        OwnershipDomain::PolicyGroup,
        OwnershipDomain::Helper,
        OwnershipDomain::Provider,
        OwnershipDomain::DefaultPrimary,
        OwnershipDomain::Recovery,
    ] {
        assert!(
            reg.find_reusable_by_tag(&primary_tag, domain, &eff)
                .is_none()
        );
        assert!(
            reg.find_reusable_by_tag(&recovery_tag, domain, &eff)
                .is_none()
        );
    }
    assert!(
        reg.find_reusable_by_tag(&per_app_tag, OwnershipDomain::PolicyFixed, &eff)
            .is_none()
    );
    assert!(
        reg.find_reusable_by_tag(&fixed_tag, OwnershipDomain::PolicyGroup, &eff)
            .is_none()
    );
    assert!(
        reg.find_reusable_by_tag(&group_tag, OwnershipDomain::PerApp, &eff)
            .is_none()
    );
    assert!(
        reg.find_reusable_by_tag(&fixed_tag, OwnershipDomain::PolicyFixed, &eff)
            .is_some()
    );

    // The same server placed again within a domain keeps its tag.
    let per_app_tag_2 = reg
        .place(OwnershipDomain::PerApp, eff.clone(), eps)
        .unwrap();
    assert_eq!(per_app_tag_2, per_app_tag);

    let fixed_tag_2 = reg
        .place(OwnershipDomain::PolicyFixed, eff.clone(), eps)
        .unwrap();
    assert_eq!(fixed_tag_2, fixed_tag);

    let group_tag_2 = reg
        .place(OwnershipDomain::PolicyGroup, eff.clone(), eps)
        .unwrap();
    assert_eq!(group_tag_2, group_tag);

    assert_eq!(reg.entries().count(), 5);

    // Budget accounting counts all 5 separate physical outbound instances and their endpoints.
    let summary = reg.budget_summary();
    assert_eq!(summary.total_outbounds, 5);
    assert_eq!(summary.policy_servers, 2);
    assert_eq!(summary.additional_physical_endpoints, 4);

    let ios_limits = PolicyBudgetLimits::for_device_class(DeviceClass::Ios, true);
    assert!(reg.check_budget(&ios_limits).is_ok());

    // Final config cross-check with PR 06 budget helper.
    let outbounds: Vec<Value> = reg
        .entries()
        .map(|entry| {
            let mut outbound = entry.effective.outbound.clone();
            outbound["tag"] = json!(entry.tag);
            outbound
        })
        .collect();
    let compiled = json!({"outbounds": outbounds});
    let measured = reg
        .check_final_config_budget(&compiled, &ios_limits)
        .unwrap();
    assert_eq!(measured.outbounds, 5);
}

#[test]
fn separate_instances_enforce_device_and_registry_outbound_limits() {
    let mut reg = OutboundRegistry::new("elarni-", ProviderNamespace::new()).unwrap();
    let eff = effective_vless(
        "edge.example.com",
        443,
        "11111111-1111-4111-8111-111111111111",
    );
    let eps = endpoints_of(&eff.outbound);

    reg.reserve_primary("proxy", eff.clone(), eps).unwrap();
    reg.place(OwnershipDomain::PolicyFixed, eff.clone(), eps)
        .unwrap();
    reg.place(OwnershipDomain::PolicyGroup, eff.clone(), eps)
        .unwrap();

    let helper = EffectiveOutboundConfig::from_outbound(json!({"protocol": "freedom"})).unwrap();
    for index in 3..COMMON_MAX_OUTBOUNDS {
        reg.register_helper_with_tag(
            format!("helper-{index}"),
            helper.clone(),
            HelperOwnerKind::Other,
            0,
        )
        .unwrap();
    }

    // One more instance (PerApp on the same physical server) is over the limit.
    let err = reg
        .place(OwnershipDomain::PerApp, eff, eps)
        .expect_err("must reject a separate physical instance over the limit");
    assert_eq!(
        err,
        OutboundRegistryError::BudgetExceeded(BudgetError::Exceeded {
            dimension: BudgetDimension::FinalOutbounds,
            actual: 1_025,
            allowed: 1_024,
        })
    );

    // iOS additional physical endpoint cap (24) is enforced across separate instances.
    let mut reg_ios = OutboundRegistry::new("elarni-", ProviderNamespace::new()).unwrap();
    let ios_limits = PolicyBudgetLimits::for_device_class(DeviceClass::Ios, true);
    let primary = effective_vless("primary.example.com", 443, "u-0");
    reg_ios
        .reserve_primary("proxy", primary.clone(), endpoints_of(&primary.outbound))
        .unwrap();
    for i in 0..25 {
        let s = effective_vless(&format!("node-{i}.example.com"), 443, "u-1");
        let eps = endpoints_of(&s.outbound);
        reg_ios.place(OwnershipDomain::PolicyFixed, s, eps).unwrap();
    }
    let err = reg_ios
        .check_budget(&ios_limits)
        .expect_err("25 additional physical endpoints exceed iOS cap of 24");
    assert_eq!(
        err,
        BudgetError::Exceeded {
            dimension: BudgetDimension::AdditionalPhysicalEndpoints,
            actual: 25,
            allowed: 24,
        }
    );
}

#[test]
fn policy_block_helper_is_isolated_from_rule_set_copies_and_reserved_tags() {
    let mut reg = OutboundRegistry::new("elarni-", ProviderNamespace::new()).unwrap();
    let block_tag = reg.allocate_policy_block().unwrap();
    assert_eq!(block_tag, "elarni-policy-block");
    // Re-calling allocate_policy_block returns the same dedicated tag.
    assert_eq!(reg.allocate_policy_block().unwrap(), "elarni-policy-block");

    // Placing a rule-set blackhole copy with identical JSON must NOT hijack elarni-policy-block.
    let bh = EffectiveOutboundConfig::from_outbound(json!({
        "protocol": "blackhole",
        "settings": {"response": {"type": "none"}}
    }))
    .unwrap();
    let copy_tag = reg.place_rule_set_helper(bh.clone(), 0).unwrap();
    assert!(copy_tag.starts_with("elarni-set-"), "{copy_tag}");
    // A second rule-set blackhole copy deduplicates with the first rule-set copy.
    assert_eq!(reg.place_rule_set_helper(bh, 0).unwrap(), copy_tag);
}

#[test]
fn secret_only_differences_share_hash_never_deduplicate_and_get_deterministic_suffixes() {
    let s1 = effective_vless(
        "edge.example.com",
        443,
        "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
    );
    let s2 = effective_vless(
        "edge.example.com",
        443,
        "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb",
    );
    let s3 = effective_vless(
        "edge.example.com",
        443,
        "cccccccc-cccc-4ccc-8ccc-cccccccccccc",
    );

    // Sanitized hashes MUST be identical across all secret-only variants.
    let h1 = s1.sanitized_hash(OwnershipDomain::PolicyFixed);
    let h2 = s2.sanitized_hash(OwnershipDomain::PolicyFixed);
    let h3 = s3.sanitized_hash(OwnershipDomain::PolicyFixed);
    assert_eq!(h1, h2);
    assert_eq!(h2, h3);

    let mut reg = OutboundRegistry::new("elarni-", ProviderNamespace::new()).unwrap();
    let t1 = reg
        .place(OwnershipDomain::PolicyFixed, s1.clone(), 0)
        .unwrap();
    let t2 = reg
        .place(OwnershipDomain::PolicyFixed, s2.clone(), 0)
        .unwrap();
    let t3 = reg
        .place(OwnershipDomain::PolicyFixed, s3.clone(), 0)
        .unwrap();

    let expected_base = format!("elarni-policy-fixed-{h1:016x}");
    assert_eq!(t1, expected_base);
    assert_eq!(t2, format!("{expected_base}-1"));
    assert_eq!(t3, format!("{expected_base}-2"));

    // Placing exact s2 again DOES deduplicate to t2.
    let t2_again = reg.place(OwnershipDomain::PolicyFixed, s2, 0).unwrap();
    assert_eq!(t2_again, t2);

    // Materialized outbounds retain their distinct real credentials.
    assert_eq!(
        reg.entry(&t1).unwrap().effective.outbound["settings"]["id"],
        "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
    );
    assert_eq!(
        reg.entry(&t2).unwrap().effective.outbound["settings"]["id"],
        "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"
    );
    assert_eq!(
        reg.entry(&t3).unwrap().effective.outbound["settings"]["id"],
        "cccccccc-cccc-4ccc-8ccc-cccccccccccc"
    );
}

#[test]
fn sanitized_hash_excludes_all_credentials_headers_local_ids_labels_and_slots() {
    let base = json!({
        "protocol": "vless",
        "settings": {
            "address": "ws.example.com",
            "port": 443,
            "id": "secret-uuid-1",
            "encryption": "mlkem768x25519plus.native.0rtt.secretA"
        },
        "streamSettings": {
            "network": "ws",
            "security": "tls",
            "wsSettings": {
                "path": "/tunnel",
                "headers": {
                    "Host": "cdn.example.com",
                    "Authorization": "Bearer top-secret-token-1",
                    "Proxy-Authorization": "Basic dXNlcjpwYXNzMQ==",
                    "Cookie": "session=secret-cookie-1",
                    "X-Api-Key": "api-secret-1",
                    "X-Auth-Token": "auth-token-1",
                    "X-Session-Id": "session-id-1",
                    "X-Signature": "signature-1",
                    "User-Agent": "elarni/1.0"
                }
            },
            "tlsSettings": {
                "serverName": "cdn.example.com",
                "certificates": [{"key": "PRIVATE-KEY-1"}],
                "echServerKeys": "ech-key-1"
            }
        }
    });

    let mut mutated_secrets_and_labels = base.clone();
    mutated_secrets_and_labels["tag"] = json!("local-display-tag");
    mutated_secrets_and_labels["name"] = json!("Office DE #1");
    mutated_secrets_and_labels["remarks"] = json!("9.4 GB left");
    mutated_secrets_and_labels["label"] = json!("My Secret Server");
    mutated_secrets_and_labels["subscriptionId"] = json!("sub-local-42");
    mutated_secrets_and_labels["nodeId"] = json!("node-local-99");
    mutated_secrets_and_labels["groupId"] = json!("grp-media");
    mutated_secrets_and_labels["memberId"] = json!("mem-7");
    mutated_secrets_and_labels["ruleId"] = json!("rule-12");
    mutated_secrets_and_labels["secretRef"] = json!("keychain://elarni/item-9");
    mutated_secrets_and_labels["slot"] = json!(5);
    mutated_secrets_and_labels["serverSlot"] = json!(12);
    mutated_secrets_and_labels["settings"]["id"] = json!("secret-uuid-2");
    mutated_secrets_and_labels["settings"]["encryption"] = json!("different-encryption-key");
    mutated_secrets_and_labels["streamSettings"]["wsSettings"]["headers"]["Authorization"] =
        json!("Bearer completely-different-token");
    mutated_secrets_and_labels["streamSettings"]["wsSettings"]["headers"]["Proxy-Authorization"] =
        json!("Basic b3RoZXI6cGFzczI=");
    mutated_secrets_and_labels["streamSettings"]["wsSettings"]["headers"]["Cookie"] =
        json!("session=other-cookie");
    mutated_secrets_and_labels["streamSettings"]["wsSettings"]["headers"]["X-Api-Key"] =
        json!("api-secret-2");
    mutated_secrets_and_labels["streamSettings"]["tlsSettings"]["certificates"][0]["key"] =
        json!("PRIVATE-KEY-2");
    mutated_secrets_and_labels["streamSettings"]["tlsSettings"]["echServerKeys"] =
        json!("ech-key-2");
    for (header, value) in [
        ("X-Auth-Token", "auth-token-2"),
        ("X-Session-Id", "session-id-2"),
        ("X-Signature", "signature-2"),
    ] {
        mutated_secrets_and_labels["streamSettings"]["wsSettings"]["headers"][header] =
            json!(value);
    }

    let sanitized_base = sanitized_outbound_name_settings(&base);
    let sanitized_mutated = sanitized_outbound_name_settings(&mutated_secrets_and_labels);
    assert_eq!(sanitized_base, sanitized_mutated);
    assert_eq!(
        sanitized_outbound_hash(&base),
        sanitized_outbound_hash(&mutated_secrets_and_labels)
    );

    let text = sanitized_mutated.to_string();
    for forbidden in [
        "secret-uuid",
        "different-encryption",
        "completely-different-token",
        "b3RoZXI",
        "other-cookie",
        "api-secret-2",
        "PRIVATE-KEY-2",
        "ech-key-2",
        "auth-token-2",
        "session-id-2",
        "signature-2",
        "local-display-tag",
        "Office DE",
        "9.4 GB",
        "My Secret Server",
        "sub-local-42",
        "node-local-99",
        "grp-media",
        "mem-7",
        "rule-12",
        "keychain://",
    ] {
        assert!(
            !text.contains(forbidden),
            "sanitized JSON leaked {forbidden:?}"
        );
    }
    assert_eq!(
        sanitized_mutated["streamSettings"]["wsSettings"]["headers"]["Authorization"],
        PER_APP_NAME_PLACEHOLDER
    );
    // Non-secret public Host and User-Agent headers remain part of the hash.
    for (header, value, other) in [
        ("Host", "cdn.example.com", "other-cdn.example.com"),
        ("User-Agent", "elarni/1.0", "elarni/2.0"),
    ] {
        let headers = "/streamSettings/wsSettings/headers";
        assert_eq!(sanitized_mutated.pointer(headers).unwrap()[header], value);
        let mut changed = base.clone();
        changed.pointer_mut(headers).unwrap()[header] = json!(other);
        assert_ne!(
            sanitized_outbound_hash(&base),
            sanitized_outbound_hash(&changed),
            "{header}"
        );
    }
}

#[test]
fn bootstrap_dns_view_ip_preference_and_dependencies_prevent_deduplication() {
    let raw = vless_outbound(
        "edge.example.com",
        443,
        "11111111-1111-4111-8111-111111111111",
    );

    let eff = |ip, view, bootstrap| {
        EffectiveOutboundConfig::new(raw.clone(), ip, view, bootstrap).unwrap()
    };

    // (a) Different IP preferences.
    let eff_auto = eff(
        PreferredIp::Automatic,
        OutboundDnsView::default(),
        BTreeMap::new(),
    );
    let eff_v4 = eff(
        PreferredIp::Ipv4,
        OutboundDnsView::default(),
        BTreeMap::new(),
    );
    let eff_v6 = eff(
        PreferredIp::Ipv6,
        OutboundDnsView::default(),
        BTreeMap::new(),
    );

    // (b) Different DNS host views (exact IP, alias, blocked `#3`, pattern key).
    let view_ip1 = dns_view_for(&raw, json!({"edge.example.com": "192.0.2.1"}));
    let view_ip2 = dns_view_for(&raw, json!({"edge.example.com": "192.0.2.2"}));
    let view_blocked = dns_view_for(&raw, json!({"edge.example.com": "#3"}));
    let view_pattern = dns_view_for(&raw, json!({"domain:example.com": "198.51.100.9"}));

    let eff_dns1 = eff(PreferredIp::Automatic, view_ip1, BTreeMap::new());
    let eff_dns2 = eff(PreferredIp::Automatic, view_ip2, BTreeMap::new());
    let eff_dns_blocked = eff(PreferredIp::Automatic, view_blocked, BTreeMap::new());
    let eff_dns_pattern = eff(PreferredIp::Automatic, view_pattern, BTreeMap::new());

    // (c) Different explicit bootstrap hosts.
    let eff_boot1 = eff(
        PreferredIp::Automatic,
        OutboundDnsView::default(),
        BTreeMap::from([(
            "edge.example.com".to_owned(),
            vec!["203.0.113.1".to_owned()],
        )]),
    );
    let eff_boot2 = eff(
        PreferredIp::Automatic,
        OutboundDnsView::default(),
        BTreeMap::from([(
            "edge.example.com".to_owned(),
            vec!["203.0.113.2".to_owned()],
        )]),
    );

    // (d) Different dialer dependencies.
    let mut dep1_json = raw.clone();
    dep1_json["streamSettings"]["sockopt"] = json!({"dialerProxy": "elarni-fragment-0"});
    let mut dep2_json = raw;
    dep2_json["streamSettings"]["sockopt"] = json!({"dialerProxy": "elarni-fragment-1"});
    let eff_dep1 = EffectiveOutboundConfig::from_outbound(dep1_json).unwrap();
    let eff_dep2 = EffectiveOutboundConfig::from_outbound(dep2_json).unwrap();

    let variants = [
        eff_auto,
        eff_v4,
        eff_v6,
        eff_dns1,
        eff_dns2,
        eff_dns_blocked,
        eff_dns_pattern,
        eff_boot1,
        eff_boot2,
        eff_dep1,
        eff_dep2,
    ];

    // Check inside PolicyFixed AND inside PerApp: ZERO erroneous deduplication!
    let mut reg_policy = OutboundRegistry::new("elarni-", ProviderNamespace::new()).unwrap();
    let mut policy_tags = BTreeSet::new();
    for (idx, variant) in variants.iter().enumerate() {
        let tag = reg_policy
            .place(OwnershipDomain::PolicyFixed, variant.clone(), 0)
            .unwrap();
        assert!(
            policy_tags.insert(tag.clone()),
            "variant {idx} wrongly deduplicated onto {tag}"
        );
    }

    let mut reg_per_app = OutboundRegistry::new("elarni-", ProviderNamespace::new()).unwrap();
    let mut per_app_tags = BTreeSet::new();
    for (idx, variant) in variants.iter().enumerate() {
        let tag = reg_per_app
            .place(OwnershipDomain::PerApp, variant.clone(), 0)
            .unwrap();
        assert!(
            per_app_tags.insert(tag.clone()),
            "PerApp variant {idx} wrongly deduplicated onto {tag}"
        );
    }
}

#[test]
fn provider_balancer_and_observatory_wildcards_never_capture_placed_tags() {
    let eff = effective_vless(
        "edge.example.com",
        443,
        "11111111-1111-4111-8111-111111111111",
    );

    // Case 1: provider balancer with wildcard "elarni-" and unrelated "proxy-".
    let profile = json!({
        "outbounds": [
            {"tag": "proxy-a", "protocol": "vless", "settings": {"address": "a.example.com", "port": 443, "id": "u1", "encryption": "none"}}
        ],
        "routing": {
            "balancers": [
                {"tag": "prov-elarni", "selector": ["elarni-"]},
                {"tag": "prov-proxy", "selector": ["proxy-"]}
            ]
        }
    });
    let mut reg =
        OutboundRegistry::new("elarni-", ProviderNamespace::from_config(&profile)).unwrap();
    let t_app = reg.place(OwnershipDomain::PerApp, eff.clone(), 0).unwrap();
    let t_fixed = reg
        .place(OwnershipDomain::PolicyFixed, eff.clone(), 0)
        .unwrap();
    let t_group = reg
        .place(OwnershipDomain::PolicyGroup, eff.clone(), 0)
        .unwrap();
    let t_rec = reg
        .place(OwnershipDomain::Recovery, eff.clone(), 0)
        .unwrap();
    let t_block = reg.allocate_policy_block().unwrap();

    for tag in [&t_app, &t_fixed, &t_group, &t_rec, &t_block] {
        assert!(
            tag.starts_with("elarni1-"),
            "expected elarni1- escalation: {tag}"
        );
    }

    // Case 2: targeted wildcard "elarni-policy-" affects policy tags only; PerApp keeps "elarni-app-".
    let ns_policy_wild = namespace_selecting("elarni-policy-");
    let mut reg2 = OutboundRegistry::new("elarni-", ns_policy_wild).unwrap();
    let t2_app = reg2.place(OwnershipDomain::PerApp, eff.clone(), 0).unwrap();
    let t2_fixed = reg2
        .place(OwnershipDomain::PolicyFixed, eff.clone(), 0)
        .unwrap();
    let t2_block = reg2.allocate_policy_block().unwrap();
    assert!(t2_app.starts_with("elarni-app-"), "{t2_app}");
    assert!(t2_fixed.starts_with("elarni1-policy-fixed-"), "{t2_fixed}");
    assert_eq!(t2_block, "elarni1-policy-block");

    // Case 3: broad wildcard "elarni" (matches elarni-, elarni1-, ..., elarni64-) escalates to fallback root.
    let profile_broad = json!({
        "outbounds": [
            {"tag": "proxy", "protocol": "vless", "settings": {"address": "a.example.com", "port": 443, "id": "u1", "encryption": "none"}}
        ],
        "observatory": {
            "subjectSelector": ["elarni"]
        }
    });
    let mut reg3 =
        OutboundRegistry::new("elarni-", ProviderNamespace::from_config(&profile_broad)).unwrap();
    let t3_fixed = reg3
        .place(OwnershipDomain::PolicyFixed, eff.clone(), 0)
        .unwrap();
    assert!(t3_fixed.starts_with("x-elarni-policy-fixed-"), "{t3_fixed}");

    // Case 4: hash-specific prefix wildcard ("elarni-policy-fixed-<hash>") cannot be escaped by
    // appending "-1" (since "<base>-1".starts_with("<base>") is still true) and escalates prefix.
    let hash = eff.sanitized_hash(OwnershipDomain::PolicyFixed);
    let ns_targeted = namespace_selecting(&format!("elarni-policy-fixed-{hash:016x}"));
    let mut reg4 = OutboundRegistry::new("elarni-", ns_targeted).unwrap();
    let t4_fixed = reg4
        .place(OwnershipDomain::PolicyFixed, eff.clone(), 0)
        .unwrap();
    assert_eq!(t4_fixed, format!("elarni1-policy-fixed-{hash:016x}"));

    // Case 5: empty wildcard "" captures every possible tag -> fails closed!
    let profile_catchall = json!({
        "outbounds": [
            {"tag": "proxy", "protocol": "vless", "settings": {"address": "a.example.com", "port": 443, "id": "u1", "encryption": "none"}}
        ],
        "routing": {
            "balancers": [{"tag": "all", "selector": [""]}]
        }
    });
    let mut reg5 =
        OutboundRegistry::new("elarni-", ProviderNamespace::from_config(&profile_catchall))
            .unwrap();
    assert_eq!(
        reg5.place(OwnershipDomain::PolicyFixed, eff.clone(), 0),
        Err(OutboundRegistryError::WildcardCapturesNamespace)
    );
    assert_eq!(
        reg5.allocate_policy_block(),
        Err(OutboundRegistryError::WildcardCapturesNamespace)
    );

    // Case 6: exact selector "elarni-exact:foo" does NOT act as a wildcard for "foo-bar".
    let ns_exact = namespace_selecting("elarni-exact:elarni-");
    assert!(
        ns_exact
            .matching_wildcard("elarni-policy-fixed-0000000000000000")
            .is_none()
    );
    let mut reg6 = OutboundRegistry::new("elarni-", ns_exact).unwrap();
    let t6 = reg6.place(OwnershipDomain::PolicyFixed, eff, 0).unwrap();
    assert!(t6.starts_with("elarni-policy-fixed-"), "{t6}");
}

#[test]
fn malicious_provider_exact_tag_collisions_resolve_deterministically_without_reuse() {
    let eff = effective_vless(
        "target.example.com",
        443,
        "11111111-1111-4111-8111-111111111111",
    );
    let app_hash = eff.sanitized_hash(OwnershipDomain::PerApp);
    let fixed_hash = eff.sanitized_hash(OwnershipDomain::PolicyFixed);
    let group_hash = eff.sanitized_hash(OwnershipDomain::PolicyGroup);

    let app_base = format!("elarni-app-{app_hash:016x}");
    let fixed_base = format!("elarni-policy-fixed-{fixed_hash:016x}");
    let group_base = format!("elarni-policy-group-{group_hash:016x}");

    let malicious_config = json!({
        "outbounds": [{"tag": "proxy", "protocol": "vless", "settings": {"address": "a.example.com", "port": 443, "id": "u1", "encryption": "none"}}],
        "routing": {
            "balancers": [
                {"tag": fixed_base, "selector": ["elarni-exact:proxy"]},
                {"tag": format!("{fixed_base}-1"), "selector": ["elarni-exact:proxy"]}
            ]
        },
        "dns": {
            "hosts": {
                app_base.clone(): "192.0.2.1",
                group_base.clone(): "192.0.2.2",
                "elarni-policy-block": "192.0.2.3"
            }
        }
    });

    let ns = ProviderNamespace::from_config(&malicious_config);
    let mut reg = OutboundRegistry::new("elarni-", ns).unwrap();

    let t_app = reg.place(OwnershipDomain::PerApp, eff.clone(), 0).unwrap();
    let t_fixed = reg
        .place(OwnershipDomain::PolicyFixed, eff.clone(), 0)
        .unwrap();
    let t_group = reg.place(OwnershipDomain::PolicyGroup, eff, 0).unwrap();
    let t_block = reg.allocate_policy_block().unwrap();

    assert_eq!(t_app, format!("{app_base}-1"));
    assert_eq!(t_fixed, format!("{fixed_base}-2"));
    assert_eq!(t_group, format!("{group_base}-1"));
    assert_eq!(t_block, "elarni-policy-block-1");
}

#[test]
fn reordering_or_inserting_keeps_unambiguous_tags_identical() {
    let a = effective_vless("alpha.example.com", 443, "uuid-a");
    let b = effective_vless("beta.example.com", 443, "uuid-b");
    let c = effective_vless("gamma.example.com", 443, "uuid-c");
    let unrelated = effective_vless("unrelated.example.com", 8443, "uuid-u");
    let b_ipv6 = EffectiveOutboundConfig::new(
        vless_outbound("beta.example.com", 443, "uuid-b"),
        PreferredIp::Ipv6,
        OutboundDnsView::default(),
        BTreeMap::new(),
    )
    .unwrap();

    // Compile 1: [A, B, B_ipv6, C]
    let mut reg1 = OutboundRegistry::new("elarni-", ProviderNamespace::new()).unwrap();
    let a1 = reg1
        .place(OwnershipDomain::PolicyFixed, a.clone(), 0)
        .unwrap();
    let b1 = reg1
        .place(OwnershipDomain::PolicyFixed, b.clone(), 0)
        .unwrap();
    let bv6_1 = reg1
        .place(OwnershipDomain::PolicyFixed, b_ipv6.clone(), 0)
        .unwrap();
    let c1 = reg1
        .place(OwnershipDomain::PolicyGroup, c.clone(), 0)
        .unwrap();

    // Compile 2: insert unrelated first, reverse order!
    let mut reg2 = OutboundRegistry::new("elarni-", ProviderNamespace::new()).unwrap();
    let _u = reg2
        .place(OwnershipDomain::PolicyFixed, unrelated, 0)
        .unwrap();
    let c2 = reg2.place(OwnershipDomain::PolicyGroup, c, 0).unwrap();
    let bv6_2 = reg2.place(OwnershipDomain::PolicyFixed, b_ipv6, 0).unwrap();
    let b2 = reg2.place(OwnershipDomain::PolicyFixed, b, 0).unwrap();
    let a2 = reg2.place(OwnershipDomain::PolicyFixed, a, 0).unwrap();

    assert_eq!(a1, a2);
    assert_eq!(b1, b2);
    assert_eq!(bv6_1, bv6_2);
    assert_ne!(b1, bv6_1, "IPv6 preference must produce a distinct tag");
    assert_eq!(c1, c2);
}

#[test]
fn retained_reconciliation_preserves_unambiguous_secret_only_collisions_across_reorder_remove_and_add()
 {
    let primary = effective_vless("primary.example.com", 443, "uuid-primary");
    let s1 = effective_vless("shared.example.com", 443, "secret-1");
    let s2 = effective_vless("shared.example.com", 443, "secret-2");
    let s3 = effective_vless("shared.example.com", 443, "secret-3");

    // Initial compile: primary + two secret-only colliding PolicyFixed targets [s1, s2].
    let mut prev = OutboundRegistry::new("elarni-", ProviderNamespace::new()).unwrap();
    prev.reserve_primary("proxy", primary.clone(), 0).unwrap();
    let t1 = prev
        .place(OwnershipDomain::PolicyFixed, s1.clone(), 0)
        .unwrap();
    let t2 = prev
        .place(OwnershipDomain::PolicyFixed, s2.clone(), 0)
        .unwrap();
    assert_eq!(t2, format!("{t1}-1"));
    let retained = prev.retained_snapshot();

    // (a) Reorder [s2, s1] with unchanged pre-reserved primary -> BOTH preserve prior tags, NO restart!
    let mut next_reorder = OutboundRegistry::new("elarni-", ProviderNamespace::new()).unwrap();
    next_reorder
        .reserve_primary("proxy", primary.clone(), 0)
        .unwrap();
    let report = next_reorder
        .reconcile_retained(
            &[fixed_request(s2.clone()), fixed_request(s1.clone())],
            &retained,
        )
        .unwrap();
    assert!(!report.requires_restart, "{report:?}");
    assert_eq!(report.assigned_tags, vec![t2.clone(), t1.clone()]);
    assert!(report.preserved_tags.contains(&t1));
    assert!(report.preserved_tags.contains(&t2));
    assert!(report.preserved_tags.contains("proxy"));
    assert!(report.added_tags.is_empty());
    assert!(report.retired_tags.is_empty());

    // (b) Remove s1, keep only [s2] -> s2 keeps t2 (NEVER reuses t1!), t1 retired, NO restart!
    let mut next_remove = OutboundRegistry::new("elarni-", ProviderNamespace::new()).unwrap();
    next_remove
        .reserve_primary("proxy", primary.clone(), 0)
        .unwrap();
    let report = next_remove
        .reconcile_retained(&[fixed_request(s2.clone())], &retained)
        .unwrap();
    assert!(!report.requires_restart, "{report:?}");
    assert_eq!(report.assigned_tags, vec![t2.clone()]);
    assert!(report.retired_tags.contains(&t1));
    assert!(report.added_tags.is_empty());

    // (c) Insert brand-new colliding secret s3 BEFORE [s2, s1] -> s1/s2 preserve t1/t2, s3 gets -2!
    let mut next_add = OutboundRegistry::new("elarni-", ProviderNamespace::new()).unwrap();
    next_add.reserve_primary("proxy", primary, 0).unwrap();
    let report = next_add
        .reconcile_retained(
            &[fixed_request(s3), fixed_request(s2), fixed_request(s1)],
            &retained,
        )
        .unwrap();
    assert!(!report.requires_restart, "{report:?}");
    assert_eq!(
        report.assigned_tags,
        vec![format!("{t1}-2"), t2.clone(), t1.clone()]
    );
    assert!(report.added_tags.contains(&format!("{t1}-2")));
    assert!(report.retired_tags.is_empty());
}

#[test]
fn retained_reconciliation_never_reuses_tag_for_changed_settings_and_flags_ambiguous_collisions() {
    let s1 = effective_vless("shared.example.com", 443, "secret-1");
    let s2 = effective_vless("shared.example.com", 443, "secret-2");
    let s3 = effective_vless("shared.example.com", 443, "secret-3");
    let s4 = effective_vless("shared.example.com", 443, "secret-4");

    // Case 1: Single retained target rotates its secret -> MUST NEVER reuse retained tag t1!
    let mut prev1 = OutboundRegistry::new("elarni-", ProviderNamespace::new()).unwrap();
    let t1 = prev1
        .place(OwnershipDomain::PolicyFixed, s1.clone(), 0)
        .unwrap();
    let retained1 = prev1.retained_snapshot();

    let mut next1 = OutboundRegistry::new("elarni-", ProviderNamespace::new()).unwrap();
    let rep1 = next1
        .reconcile_retained(&[fixed_request(s2.clone())], &retained1)
        .unwrap();
    assert_eq!(rep1.assigned_tags[0], format!("{t1}-1"));
    assert!(rep1.retired_tags.contains(&t1));
    assert!(rep1.added_tags.contains(&format!("{t1}-1")));
    assert!(!rep1.preserved_tags.contains(&t1));

    // Case 2: Single retained target replaced by TWO colliding secrets -> ambiguous restart!
    let mut next1b = OutboundRegistry::new("elarni-", ProviderNamespace::new()).unwrap();
    let rep1b = next1b
        .reconcile_retained(
            &[fixed_request(s2.clone()), fixed_request(s3.clone())],
            &retained1,
        )
        .unwrap();
    assert!(rep1b.requires_restart);
    assert!(
        rep1b
            .restart_reasons
            .contains(&RestartReason::AmbiguousSecretCollision)
    );
    assert_eq!(
        rep1b.assigned_tags,
        vec![format!("{t1}-1"), format!("{t1}-2")]
    );

    // Case 3: Ambiguous secret-only collision churn ([s1, s2] -> [s1, s3]):
    // s1 keeps t1, s3 NEVER reuses t2 (gets -2), and requires_restart == true!
    let mut prev2 = OutboundRegistry::new("elarni-", ProviderNamespace::new()).unwrap();
    let p_t1 = prev2
        .place(OwnershipDomain::PolicyFixed, s1.clone(), 0)
        .unwrap();
    let p_t2 = prev2
        .place(OwnershipDomain::PolicyFixed, s2.clone(), 0)
        .unwrap();
    let retained2 = prev2.retained_snapshot();

    let mut next2 = OutboundRegistry::new("elarni-", ProviderNamespace::new()).unwrap();
    let rep2 = next2
        .reconcile_retained(
            &[fixed_request(s1.clone()), fixed_request(s3.clone())],
            &retained2,
        )
        .unwrap();
    assert!(rep2.requires_restart);
    assert!(
        rep2.restart_reasons
            .contains(&RestartReason::AmbiguousSecretCollision)
    );
    assert_eq!(rep2.assigned_tags[0], p_t1);
    assert_ne!(rep2.assigned_tags[1], p_t2);
    assert_eq!(rep2.assigned_tags[1], format!("{p_t1}-2"));
    assert!(rep2.retired_tags.contains(&p_t2));

    // Case 4: Both colliding secrets rotated ([s1, s2] -> [s3, s4]): neither reuses p_t1 or p_t2.
    let mut next3 = OutboundRegistry::new("elarni-", ProviderNamespace::new()).unwrap();
    let rep3 = next3
        .reconcile_retained(&[fixed_request(s3), fixed_request(s4)], &retained2)
        .unwrap();
    assert!(rep3.requires_restart);
    assert!(
        rep3.restart_reasons
            .contains(&RestartReason::AmbiguousSecretCollision)
    );
    assert_eq!(
        rep3.assigned_tags,
        vec![format!("{p_t1}-2"), format!("{p_t1}-3")]
    );
    assert!(rep3.retired_tags.contains(&p_t1));
    assert!(rep3.retired_tags.contains(&p_t2));

    // Case 5: Duplicate retained tags for identical (domain, effective) -> AmbiguousRetainedTag!
    let dup_retained = vec![
        crate::outbound_registry::RetainedOutbound {
            tag: p_t1.clone(),
            domain: OwnershipDomain::PolicyFixed,
            effective: s1.clone(),
        },
        crate::outbound_registry::RetainedOutbound {
            tag: p_t2.clone(),
            domain: OwnershipDomain::PolicyFixed,
            effective: s1.clone(),
        },
    ];
    let mut next4 = OutboundRegistry::new("elarni-", ProviderNamespace::new()).unwrap();
    let rep4 = next4
        .reconcile_retained(&[fixed_request(s1.clone())], &dup_retained)
        .unwrap();
    assert!(rep4.requires_restart);
    assert!(
        rep4.restart_reasons
            .contains(&RestartReason::AmbiguousRetainedTag)
    );
    assert_ne!(rep4.assigned_tags[0], p_t1);
    assert_ne!(rep4.assigned_tags[0], p_t2);

    // Case 6: New provider wildcard captures a retained tag -> RetainedTagConflict + safe escape!
    let ns_conflict = namespace_selecting("elarni-policy-");
    let mut next5 = OutboundRegistry::new("elarni-", ns_conflict).unwrap();
    let rep5 = next5
        .reconcile_retained(&[fixed_request(s1)], &retained1)
        .unwrap();
    assert!(rep5.requires_restart);
    assert!(
        rep5.restart_reasons
            .contains(&RestartReason::RetainedTagConflict)
    );
    assert!(rep5.assigned_tags[0].starts_with("elarni1-policy-fixed-"));

    // Case 7: Retained DefaultPrimary effective config changed -> PrimaryOutboundChanged!
    let mut prev_p = OutboundRegistry::new("elarni-", ProviderNamespace::new()).unwrap();
    prev_p
        .reserve_primary("proxy", effective_vless("a.example.com", 443, "uuid-1"), 0)
        .unwrap();
    let ret_p = prev_p.retained_snapshot();

    let mut next_p = OutboundRegistry::new("elarni-", ProviderNamespace::new()).unwrap();
    next_p
        .reserve_primary(
            "proxy",
            effective_vless("a.example.com", 443, "uuid-rotated"),
            0,
        )
        .unwrap();
    let rep_p = next_p.reconcile_retained(&[], &ret_p).unwrap();
    assert!(rep_p.requires_restart);
    assert!(
        rep_p
            .restart_reasons
            .contains(&RestartReason::PrimaryOutboundChanged)
    );
}

#[test]
fn debug_output_redacts_secrets_hosts_ips_and_provider_tags() {
    let secret_uuid = "99999999-dead-4bee-8fed-secretmarker";
    let secret_host = "private-corp-gateway.internal.example";
    let secret_ip = "198.51.100.77";
    let secret_provider_tag = "provider-secret-office-tag";

    let raw = vless_outbound(secret_host, 443, secret_uuid);
    let view = dns_view_for(&raw, json!({secret_host: secret_ip}));
    let eff = EffectiveOutboundConfig::new(
        raw.clone(),
        PreferredIp::Ipv4,
        view.clone(),
        BTreeMap::from([(secret_host.to_owned(), vec![secret_ip.to_owned()])]),
    )
    .unwrap();
    let eps = endpoints_of(&raw);

    let mut ns = namespace_selecting("secret-wildcard-prefix");
    ns.add_occupied(secret_provider_tag);
    let mut reg = OutboundRegistry::new("elarni-", ns.clone()).unwrap();
    reg.reserve_primary(secret_provider_tag, eff.clone(), eps)
        .unwrap();
    let fixed_tag = reg
        .place(OwnershipDomain::PolicyFixed, eff.clone(), eps)
        .unwrap();
    let app_tag = reg
        .place(OwnershipDomain::PerApp, eff.clone(), eps)
        .unwrap();
    let retained = reg.retained_snapshot();

    let mut reg2 = OutboundRegistry::new("elarni-", ProviderNamespace::new()).unwrap();
    let report = reg2
        .reconcile_retained(
            &[PlacementRequest::new(
                OwnershipDomain::PolicyFixed,
                eff.clone(),
                eps,
            )],
            &retained,
        )
        .unwrap();

    let dumps = [
        format!("{reg:?}"),
        format!("{:?}", reg.entry(secret_provider_tag).unwrap()),
        format!("{:?}", reg.entry(&fixed_tag).unwrap()),
        format!("{:?}", reg.entry(&app_tag).unwrap()),
        format!("{eff:?}"),
        format!("{view:?}"),
        format!("{ns:?}"),
        format!("{retained:?}"),
        format!("{report:?}"),
    ];

    for (index, dump) in dumps.iter().enumerate() {
        for (field, forbidden) in [
            secret_uuid,
            secret_host,
            secret_ip,
            secret_provider_tag,
            "reality-pub-key-1",
            "0123abcd",
            "secret-wildcard-prefix",
        ]
        .into_iter()
        .enumerate()
        {
            assert!(
                !dump.contains(forbidden),
                "Debug output {index} leaked field {field}"
            );
        }
    }
}

#[test]
fn lead_to_balancer_rewrites_only_default_owned_rules() {
    let mut reg = OutboundRegistry::new("elarni-", ProviderNamespace::new()).unwrap();
    let eff = effective_vless("a.example.com", 443, "uuid-1");
    reg.reserve_primary("proxy", eff.clone(), 0).unwrap();
    let fixed_tag = reg
        .place(OwnershipDomain::PolicyFixed, eff.clone(), 0)
        .unwrap();
    let group_tag = reg
        .place(OwnershipDomain::PolicyGroup, eff.clone(), 0)
        .unwrap();
    let app_tag = reg.place(OwnershipDomain::PerApp, eff, 0).unwrap();
    let _helper = reg
        .register_helper_with_tag(
            "elarni-direct",
            EffectiveOutboundConfig::from_outbound(json!({"protocol": "freedom", "settings": {}}))
                .unwrap(),
            HelperOwnerKind::Other,
            0,
        )
        .unwrap();

    let mut rules = vec![
        // Default-owned provider rule targeting first -> MUST be rewritten.
        json!({"type": "field", "domain": ["full:default.example"], "outboundTag": "proxy"}),
        // Default-owned fallback targeting first -> MUST be rewritten.
        json!({"type": "field", "network": "tcp,udp", "outboundTag": "proxy", "fallback": true}),
        // Adversarial Per-App rule carrying outboundTag == first -> MUST NOT be rewritten.
        json!({"type": "field", "process": ["telegram"], "outboundTag": "proxy", "ruleTag": "elarni-per-app-listed-0"}),
        // Per-App rule targeting its own disjoint tag -> MUST NOT be rewritten.
        json!({"type": "field", "process": ["steam"], "outboundTag": app_tag, "ruleTag": "elarni-per-app-listed-1"}),
        // Adversarial PolicyFixed rule carrying outboundTag == first -> MUST NOT be rewritten.
        json!({"type": "field", "domain": ["full:office.example"], "outboundTag": "proxy", "ruleTag": "elarni-policy-fixed-rule-0"}),
        // PolicyFixed rule targeting disjoint fixed tag -> MUST NOT be rewritten.
        json!({"type": "field", "domain": ["full:fixed.example"], "outboundTag": fixed_tag, "ruleTag": "elarni-policy-fixed-rule-1"}),
        // Adversarial PolicyGroup rule carrying outboundTag == first -> MUST NOT be rewritten.
        json!({"type": "field", "domain": ["full:media.example"], "outboundTag": "proxy", "ruleTag": "elarni-policy-group-rule-0"}),
        // PolicyGroup rule targeting disjoint group tag -> MUST NOT be rewritten.
        json!({"type": "field", "domain": ["full:group.example"], "outboundTag": group_tag, "ruleTag": "elarni-policy-group-rule-1"}),
        // Generic policy rule -> MUST NOT be rewritten.
        json!({"type": "field", "domain": ["full:pol.example"], "outboundTag": "proxy", "ruleTag": "elarni-policy-rule-0"}),
    ];

    // Verify ownership classification on every rule.
    assert!(classify_rule_ownership(&rules[0], None).allows_recovery_rewrite());
    assert!(classify_rule_ownership(&rules[1], None).allows_recovery_rewrite());
    assert_eq!(
        classify_rule_ownership(&rules[2], Some(&reg)),
        RuleReferenceOwnership::PerApp
    );
    assert_eq!(
        classify_rule_ownership(&rules[4], Some(&reg)),
        RuleReferenceOwnership::PolicyFixed
    );
    assert_eq!(
        classify_rule_ownership(&rules[6], Some(&reg)),
        RuleReferenceOwnership::PolicyGroup
    );
    assert_eq!(
        classify_rule_ownership(&rules[8], Some(&reg)),
        RuleReferenceOwnership::ExplicitNonDefault
    );
    // Even without a ruleTag, a rule pointing at a PolicyFixed tag in registry is classified PolicyFixed.
    assert_eq!(
        classify_rule_ownership(
            &json!({"type": "field", "domain": ["full:x.example"], "outboundTag": fixed_tag}),
            Some(&reg),
        ),
        RuleReferenceOwnership::PolicyFixed
    );

    let mut routing = serde_json::Map::new();
    let balancer =
        lead_to_balancer(&mut rules, &mut routing, "proxy", "elarni-", Some(&reg)).unwrap();
    assert_eq!(balancer, "elarni-failover");

    // Default-owned rules [0] and [1] moved to balancerTag.
    assert_eq!(rules[0]["balancerTag"], "elarni-failover");
    assert!(rules[0].get("outboundTag").is_none());
    assert_eq!(rules[1]["balancerTag"], "elarni-failover");
    assert!(rules[1].get("outboundTag").is_none());

    // ALL non-default rules [2..=8] remained untouched!
    for (idx, rule) in rules.iter().enumerate().skip(2) {
        assert!(
            rule.get("balancerTag").is_none(),
            "non-default rule {idx} was wrongly rewritten: {rule}"
        );
        assert!(
            rule.get("outboundTag").is_some(),
            "non-default rule {idx} lost outboundTag: {rule}"
        );
    }

    // Custom scope predicate in lead_to_balancer_scoped can further exclude arbitrary indices.
    let mut scoped_rules = vec![
        json!({"type": "field", "domain": ["full:a.example"], "outboundTag": "proxy"}),
        json!({"type": "field", "domain": ["full:b.example"], "outboundTag": "proxy"}),
    ];
    let mut scoped_routing = serde_json::Map::new();
    let scoped_bal = lead_to_balancer_scoped(
        &mut scoped_rules,
        &mut scoped_routing,
        "proxy",
        "elarni-",
        |i, _| i == 0,
    )
    .unwrap();
    assert_eq!(scoped_rules[0]["balancerTag"], scoped_bal);
    assert_eq!(scoped_rules[1]["outboundTag"], "proxy");
}

#[test]
fn from_compiled_config_reserves_primary_and_recovery_and_counts_endpoints() {
    let primary = vless_outbound("primary.example.com", 443, "uuid-primary");
    let backup = vless_outbound("backup.example.com", 443, "uuid-backup");
    let backup_hash = sanitized_outbound_hash(&backup);
    let backup_tag = format!("elarni-failover-{backup_hash:016x}");

    let mut primary_tagged = primary.clone();
    primary_tagged["tag"] = json!("proxy");
    let mut backup_tagged = backup.clone();
    backup_tagged["tag"] = json!(backup_tag);

    let compiled = json!({
        "outbounds": [
            primary_tagged,
            backup_tagged,
            {"tag": "elarni-direct", "protocol": "freedom", "settings": {}},
            {"tag": "elarni-block", "protocol": "blackhole", "settings": {"response": {"type": "none"}}}
        ],
        "dns": {"hosts": {"primary.example.com": "192.0.2.10"}}
    });

    let mut reg = OutboundRegistry::from_compiled_config_with_options(
        &compiled,
        "elarni-",
        PreferredIp::Automatic,
        &[],
    )
    .unwrap();
    assert_eq!(
        reg.entry("proxy").unwrap().domain,
        OwnershipDomain::DefaultPrimary
    );
    assert!(reg.is_reserved("proxy"));
    assert!(reg.is_reserved(&backup_tag));
    assert!(!reg.is_reserved("elarni-direct"));
    assert!(!reg.is_reserved("elarni-block"));

    assert_eq!(reg.entry("proxy").unwrap().physical_endpoints, 1);

    // Placing the exact same server as PolicyFixed NEVER reuses primary or Recovery.
    let eff_primary = EffectiveOutboundConfig::new(
        primary.clone(),
        PreferredIp::Automatic,
        dns_view_for(&primary, json!({"primary.example.com": "192.0.2.10"})),
        BTreeMap::new(),
    )
    .unwrap();
    let fixed_primary = reg
        .place(OwnershipDomain::PolicyFixed, eff_primary, 0)
        .unwrap();
    assert!(fixed_primary.starts_with("elarni-policy-fixed-"));

    let eff_backup = EffectiveOutboundConfig::from_outbound(backup).unwrap();
    let fixed_backup = reg
        .place(OwnershipDomain::PolicyFixed, eff_backup, 0)
        .unwrap();
    assert!(fixed_backup.starts_with("elarni-policy-fixed-"));
}

#[test]
fn from_compiled_config_preserves_freedom_chained_physical_endpoints() {
    let profile = json!({
        "outbounds": [
            {
                "tag": "primary",
                "protocol": "vless",
                "settings": {
                    "address": "primary.example.com",
                    "port": 443,
                    "id": "11111111-1111-4111-8111-111111111111",
                    "encryption": "none"
                }
            },
            {
                "tag": "via-freedom",
                "protocol": "vless",
                "settings": {
                    "address": "chained.example.com",
                    "port": 8443,
                    "id": "22222222-2222-4222-8222-222222222222",
                    "encryption": "none"
                },
                "streamSettings": {
                    "sockopt": {"dialerProxy": "direct-helper"}
                }
            },
            {
                "tag": "via-proxy",
                "protocol": "vless",
                "settings": {
                    "address": "hop2.example.com",
                    "port": 443,
                    "id": "33333333-3333-4333-8333-333333333333",
                    "encryption": "none"
                },
                "streamSettings": {
                    "sockopt": {"dialerProxy": "primary"}
                }
            },
            {
                "tag": "direct-helper",
                "protocol": "freedom",
                "settings": {"domainStrategy": "UseIPv6"}
            }
        ],
        "dns": {
            "hosts": {
                "chained.example.com": "203.0.113.99",
                "hop2.example.com": "198.51.100.88"
            }
        }
    });

    let reg = OutboundRegistry::from_compiled_config_with_options(
        &profile,
        "elarni-",
        PreferredIp::Automatic,
        &[],
    )
    .unwrap();
    let freedom_chained = reg.entry("via-freedom").expect("via-freedom entry");
    assert_eq!(
        freedom_chained.physical_endpoints, 1,
        "client dialing through freedom helper must be physical"
    );
    assert!(
        freedom_chained
            .effective
            .dns_view
            .exact()
            .any(|(name, _)| name == "chained.example.com")
    );

    let proxy_chained = reg.entry("via-proxy").expect("via-proxy entry");
    assert_eq!(
        proxy_chained.physical_endpoints, 0,
        "client dialing through another proxy outbound must remain non-physical"
    );
    assert!(proxy_chained.effective.dns_view.is_empty());
}

/// A view holds each entry its server's name and the patterns lead to, however many, and hashes like
/// the same view of another table.
#[test]
fn dns_views_hold_all_names_they_lead_to() {
    let name = |index: usize| format!("n{index:03}.example");
    let mut hosts = json!({
        "domain:p.example": [name(140), "192.0.2.7"], "keyword:q": "#3", "full:N140.example": name(141),
    });
    for index in 0..140 {
        hosts[name(index)] = json!(format!("192.0.2.{index}"));
    }
    hosts["n010.example"] = json!((20..130).map(name).collect::<Vec<_>>());
    hosts["n011.example"] = json!([name(12), name(10), "x\"y"]);
    hosts["n141.example"] = json!([]);
    let outbounds: Vec<Value> = [10, 11, 12, 300]
        .map(|index| {
            json!({
                "tag": format!("s{index}"), "protocol": "trojan",
                "settings": {"address": name(index), "port": 443, "password": "x"}
            })
        })
        .to_vec();
    let config = json!({"outbounds": outbounds, "dns": {"hosts": hosts}});
    let endpoints = profile_endpoints(&config).unwrap();
    let mut other = hosts.clone();
    other["n000.example"] = json!("192.0.2.200");
    other["n129.example"] = json!("192.0.2.200");
    let [table, other] = [&hosts, &other].map(DnsHostViewIndex::new);
    let led = |extra: &[usize]| -> Vec<usize> { [extra, &[140, 141]].concat() };
    let list: Vec<usize> = std::iter::once(10).chain(20..130).collect();
    for (at, names, differs) in [
        (0, led(&list), true),
        (1, led(&[&[10, 11, 12], &list[1..]].concat()), true),
        (2, led(&[12]), false),
        (3, led(&[]), false),
    ] {
        let value = |index: usize| match &hosts[name(index)] {
            Value::Null => vec![json!([name(141)])],
            Value::Array(values) => vec![json!(values)],
            value => vec![json!([value])],
        };
        let expected: Vec<_> = names.iter().map(|&i| (name(i), value(i))).collect();
        let [view, others] = [&table, &other].map(|table| table.view_for(&endpoints, at));
        assert!(view.exact().eq(&expected), "server {at}");
        assert_eq!(view.patterns.len(), 2);
        assert_eq!(
            (view != others, view.hash != others.hash),
            (differs, differs)
        );
    }
}

#[test]
fn dns_views_share_arc_pattern_storage_across_128_outbounds_and_512_patterns() {
    use std::sync::Arc;

    let mut outbounds = Vec::with_capacity(128);
    for idx in 0..128usize {
        outbounds.push(json!({
            "tag": format!("node-{idx:03}"),
            "protocol": "vless",
            "settings": {
                "address": format!("node-{idx:03}.edge.example"),
                "port": 443,
                "id": format!("00000000-0000-4000-8000-{idx:012}"),
                "encryption": "none"
            }
        }));
    }
    let mut hosts = serde_json::Map::new();
    for pat_idx in 0..512usize {
        hosts.insert(
            format!("domain:pat-{pat_idx:03}.example"),
            json!(format!("198.18.{}.{}", pat_idx / 256, pat_idx % 256)),
        );
    }
    hosts.insert("node-000.edge.example".to_owned(), json!("203.0.113.10"));
    hosts.insert("node-127.edge.example".to_owned(), json!("203.0.113.20"));

    let profile = json!({
        "outbounds": outbounds,
        "dns": {"hosts": Value::Object(hosts.clone())}
    });

    // 1. A registry built from a config shares one Arc<BTreeMap> across all 128 outbounds.
    let reg = OutboundRegistry::from_compiled_config_with_options(
        &profile,
        "elarni-",
        PreferredIp::Automatic,
        &[],
    )
    .unwrap();
    let v0 = &reg.entry("node-000").unwrap().effective.dns_view;
    assert_eq!(v0.patterns.len(), 512);
    assert!(v0.exact().any(|(name, _)| name == "node-000.edge.example"));
    for idx in 1..128usize {
        let vi = &reg
            .entry(&format!("node-{idx:03}"))
            .unwrap()
            .effective
            .dns_view;
        assert_eq!(vi.patterns.len(), 512);
        assert!(
            Arc::ptr_eq(&v0.patterns, &vi.patterns),
            "node-{idx:03} cloned DNS pattern map instead of sharing Arc"
        );
    }

    // Cloning the registry preserves shared Arc storage (no deep pattern-map copy).
    let cloned = reg.clone();
    let v0_cloned = &cloned.entry("node-000").unwrap().effective.dns_view;
    assert!(Arc::ptr_eq(&v0.patterns, &v0_cloned.patterns));

    // Value equality matches an independently built `outbound_dns_view`.
    let all_eps = crate::profile::profile_endpoints(&profile).unwrap();
    let independent_v0 = outbound_dns_view(&all_eps, 0, &profile["dns"]["hosts"]);
    assert_eq!(*v0, independent_v0);
    assert!(!Arc::ptr_eq(&v0.patterns, &independent_v0.patterns));

    // 2. Full `compile_tunnel` also shares one Arc<BTreeMap> across all 128 provider outbounds.
    let tunnel = crate::profile::compile_tunnel(
        profile,
        None,
        1080,
        crate::model::PacketBackend::XrayTun,
        1500,
        &crate::model::RuntimeOptions::default(),
        None,
    )
    .unwrap();
    let tv0 = &tunnel
        .registry
        .entry("node-000")
        .unwrap()
        .effective
        .dns_view;
    assert_eq!(tv0.patterns.len(), 512);
    for idx in 1..128usize {
        let tvi = &tunnel
            .registry
            .entry(&format!("node-{idx:03}"))
            .unwrap()
            .effective
            .dns_view;
        assert!(
            Arc::ptr_eq(&tv0.patterns, &tvi.patterns),
            "compile_tunnel node-{idx:03} failed to share DNS pattern Arc"
        );
    }
}
