//! The shared subscription cases (stage 0 of the subscription move), run through the FFI the
//! apps call, and the rules they do not cover.
use serde_json::{Value, json};

use crate::ffi::{
    ELARNI_STATUS_INVALID_ARGUMENT, ELARNI_STATUS_OK, ElarniBuffer, ElarniStatus,
    elarni_buffer_free, elarni_handle_free, elarni_handle_new, elarni_request,
};
use crate::subscription::{RefreshHours, refresh_hours};

const SCHEDULE: &str = include_str!("../tests/fixtures/subscription_schedule.json");
const MERGE: &str = include_str!("../tests/fixtures/subscription_merge.json");

fn call(operation: &str, payload: Value) -> (ElarniStatus, Value) {
    let request =
        json!({"schemaVersion": 1, "operation": operation, "payload": payload}).to_string();
    let handle = elarni_handle_new();
    let mut output = ElarniBuffer::default();
    // The test owns the handle, the request bytes and the returned buffer.
    unsafe {
        let status = elarni_request(handle, request.as_ptr(), request.len(), &mut output);
        let reply = std::slice::from_raw_parts(output.data, output.len).to_vec();
        elarni_buffer_free(output);
        elarni_handle_free(handle);
        (status, serde_json::from_slice(&reply).unwrap())
    }
}

/// Expected keys only, each present (a null too); numbers within a millisecond.
fn assert_subset(case: &str, path: &str, want: &Value, got: &Value) {
    match (want, got) {
        (Value::Object(want), Value::Object(got)) => {
            for (key, value) in want {
                let got = got
                    .get(key)
                    .unwrap_or_else(|| panic!("{case}: {path}.{key} missing"));
                assert_subset(case, &format!("{path}.{key}"), value, got);
            }
        }
        (Value::Number(want), Value::Number(got)) => {
            let (want, got) = (want.as_f64().unwrap(), got.as_f64().unwrap());
            assert!(
                (want - got).abs() < 0.001,
                "{case}: {path} want {want}, got {got}"
            );
        }
        _ => assert_eq!(want, got, "{case}: {path}"),
    }
}

#[test]
fn schedule_cases() {
    let fixture: Value = serde_json::from_str(SCHEDULE).unwrap();
    let now = &fixture["now"];
    let cases = fixture["cases"].as_array().unwrap();
    assert!(cases.len() >= 30);
    for case in cases {
        let name = case["name"].as_str().unwrap();
        let mut payload = json!({"op": case["op"], "now": now, "hours": case["hours"]});
        for key in ["state", "jitter", "code", "manual", "at"] {
            if let Some(value) = case.get(key) {
                payload[key] = value.clone();
            }
        }
        let (status, reply) = call("subscriptionSchedule", payload);
        if let Some(error) = case["expect"].get("error") {
            assert_eq!(status as u64, case["expect"]["status"], "{name}: {reply}");
            assert_eq!(&reply["error"], error, "{name}");
            continue;
        }
        assert_eq!(status, ELARNI_STATUS_OK, "{name}: {reply}");
        assert_subset(name, "", &case["expect"], &reply);
    }
}

/// The schedule only adds to and compares times, so every case answers the same with its times
/// counted from `now` (Apple sends them so: a Date counts from 2001, and converting it to Unix
/// seconds and back can move it by a rounding step).
#[test]
fn schedule_is_the_same_from_any_now() {
    fn shift(value: &mut Value, offset: f64) {
        for key in ["nextRefreshAt", "lastSuccessfulFetch", "at"] {
            if let Some(time) = value.get(key).and_then(Value::as_f64) {
                value[key] = json!(time - offset);
            }
        }
    }
    let fixture: Value = serde_json::from_str(SCHEDULE).unwrap();
    let now = fixture["now"].as_f64().unwrap();
    for case in fixture["cases"].as_array().unwrap() {
        let name = case["name"].as_str().unwrap();
        if case["expect"].get("error").is_some() {
            continue;
        }
        let mut payload = json!({"op": case["op"], "now": 0.0, "hours": case["hours"]});
        for key in ["state", "jitter", "code", "manual", "at"] {
            if let Some(value) = case.get(key) {
                payload[key] = value.clone();
            }
        }
        shift(&mut payload, now);
        if payload.get("state").is_some() {
            shift(&mut payload["state"], now);
        }
        let mut expect = case["expect"].clone();
        shift(&mut expect, now);
        if expect.get("state").is_some() {
            shift(&mut expect["state"], now);
        }
        let (status, reply) = call("subscriptionSchedule", payload);
        assert_eq!(status, ELARNI_STATUS_OK, "{name}: {reply}");
        assert_subset(name, "", &expect, &reply);
    }
}

fn resolve_configs(nodes: &Value, configs: &Value) -> Value {
    let mut nodes = nodes.clone();
    for node in nodes.as_array_mut().into_iter().flatten() {
        if let Some(name) = node["config"].as_str() {
            node["config"] = configs[name].clone();
        }
    }
    nodes
}

#[test]
fn merge_cases() {
    let fixture: Value = serde_json::from_str(MERGE).unwrap();
    let configs = &fixture["configs"];
    let cases = fixture["cases"].as_array().unwrap();
    assert!(cases.len() >= 20);
    for case in cases {
        let name = case["name"].as_str().unwrap();
        let mut payload = json!({
            "previous": resolve_configs(&case["previous"], configs),
            "imported": resolve_configs(&case["imported"], configs),
            "now": fixture["now"],
        });
        for key in ["selected", "automation", "explicitImport", "importSkipped"] {
            if let Some(value) = case.get(key) {
                payload[key] = value.clone();
            }
        }
        let (status, reply) = call("subscriptionMerge", payload);
        let expect = &case["expect"];
        if let Some(error) = expect.get("error") {
            assert_eq!(status as u64, expect["status"], "{name}: {reply}");
            assert_eq!(&reply["error"], error, "{name}");
            continue;
        }
        assert_eq!(status, ELARNI_STATUS_OK, "{name}: {reply}");
        if let Some(nodes) = expect.get("nodes") {
            let nodes = resolve_configs(nodes, configs);
            let got = reply["nodes"].as_array().unwrap();
            assert_eq!(
                got.len(),
                nodes.as_array().unwrap().len(),
                "{name}: {reply}"
            );
            for (want, got) in nodes.as_array().unwrap().iter().zip(got) {
                assert_subset(name, "node", want, got);
                // A config is returned only when it is not the imported one.
                if want.get("config").is_none() {
                    assert!(
                        got.get("config").is_none(),
                        "{name}: unexpected config {got}"
                    );
                }
            }
        }
        if let Some(selection) = expect.get("selection") {
            assert_eq!(
                reply["selection"]["action"], selection["action"],
                "{name}: {reply}"
            );
            assert_eq!(
                reply["selection"].get("candidates"),
                Some(&selection["candidates"]),
                "{name}: candidates"
            );
        }
        if let Some(skipped) = expect.get("skipped") {
            assert_eq!(&reply["skipped"], skipped, "{name}");
        }
    }
}

#[test]
fn refresh_hours_resolve_once() {
    let hours = |user: Value, provider: Option<i64>, setting: Option<i64>| {
        refresh_hours(&RefreshHours {
            user: (!user.is_null()).then_some(user),
            provider,
            setting,
        })
    };
    assert_eq!(hours(json!(" 12 "), Some(2), Some(4)), 12);
    assert_eq!(hours(json!(500), None, None), 168);
    assert_eq!(hours(json!("-3"), Some(2), None), 1);
    assert_eq!(hours(json!(6.0), None, None), 6);
    assert_eq!(hours(json!(6.5), Some(2), None), 2);
    assert_eq!(hours(json!("abc"), None, Some(0)), 1);
    assert_eq!(hours(json!(true), None, Some(400)), 168);
    assert_eq!(hours(Value::Null, Some(169), None), 4);
}

#[test]
fn malformed_requests_are_refused_without_a_panic() {
    for payload in [
        json!({"op": "success", "now": 1.0}),
        json!({"op": "success", "now": 1.0, "jitter": 1.5}),
        json!({"op": "failure", "now": 1.0}),
        json!({"op": "later", "now": 1.0}),
        json!({"op": "next"}),
        json!({"op": "next", "now": 1.0, "extra": 1}),
    ] {
        let (status, reply) = call("subscriptionSchedule", payload.clone());
        assert_eq!(status, ELARNI_STATUS_INVALID_ARGUMENT, "{payload}: {reply}");
    }
    let node = json!({"id": "a", "format": "xrayProfile", "config": {}});
    for payload in [
        json!({"imported": [], "now": 1.0, "previous": [node, node]}),
        json!({"imported": [], "now": 1.0, "previous": [{"id": "", "config": {}}]}),
        json!({"now": 1.0}),
        json!({"imported": [{"config": {}}], "now": 1.0}),
        json!({"imported": [{"format": "xrayProfile", "config": null}], "now": 1.0, "explicitImport": true}),
        json!({"imported": [{"format": "xrayOutbound", "config": {}}], "now": 1.0}),
        json!({"imported": [{"format": "xrayProfile", "config": {}, "refused": true}, {"format": "xrayProfile", "config": {}}],
            "importSkipped": {"count": u64::MAX}, "now": 1.0}),
    ] {
        let (status, reply) = call("subscriptionMerge", payload.clone());
        assert_eq!(status, ELARNI_STATUS_INVALID_ARGUMENT, "{payload}: {reply}");
    }
}

/// Apple stored bare outbounds without a format; they keep their IDs and health as Xray profiles.
#[test]
fn a_legacy_bare_outbound_matches_its_wrapped_profile() {
    let outbound = json!({"protocol": "trojan", "tag": "proxy", "settings": {"servers": [{"address": "d1.example", "port": 443, "password": "p"}]}});
    for format in ["xrayOutbound", ""] {
        let (status, reply) = call(
            "subscriptionMerge",
            json!({
                "previous": [{"id": "old", "format": format, "config": outbound, "name": "DE"}],
                // Renamed, so only the config can pair them.
                "imported": [{"format": "xrayProfile", "config": {"outbounds": [outbound]}, "name": "DE renamed"}],
                "now": 1.0,
            }),
        );
        assert_eq!(status, ELARNI_STATUS_OK, "{reply}");
        assert_eq!(reply["nodes"][0]["previousId"], "old", "{reply}");
        assert_eq!(reply["nodes"][0]["unchanged"], true, "{reply}");
    }
}

/// A stored server whose config the app can no longer read (a lost Keychain item on Apple) is sent
/// as an empty config: the name stage still continues its ID, and the refresh repairs it.
#[test]
fn a_server_whose_config_is_lost_keeps_its_id_by_name() {
    let outbound = json!({"protocol": "trojan", "tag": "proxy", "settings": {"servers": [{"address": "d1.example", "port": 443, "password": "p"}]}});
    let (status, reply) = call(
        "subscriptionMerge",
        json!({
            "previous": [{"id": "old", "format": "xrayProfile", "config": {}, "name": "DE",
                          "lastSuccessAt": 1.0}],
            "imported": [{"format": "xrayProfile", "config": {"outbounds": [outbound]}, "name": "DE"}],
            "selected": "old",
            "now": 2.0,
        }),
    );
    assert_eq!(status, ELARNI_STATUS_OK, "{reply}");
    assert_eq!(reply["nodes"][0]["previousId"], "old", "{reply}");
    assert_eq!(reply["nodes"][0]["unchanged"], false, "{reply}");
    assert_eq!(reply["selection"]["action"], "keep", "{reply}");
}

/// The merge fixture's Xray configs are ones the compiler accepts, so its cases test real servers.
#[test]
fn merge_fixture_configs_compile() {
    let fixture: Value = serde_json::from_str(MERGE).unwrap();
    for (name, config) in fixture["configs"].as_object().unwrap() {
        if config.get("outbounds").is_none() {
            continue; // a Telegram proxy
        }
        crate::profile::compile_profile(
            config.clone(),
            None,
            1080,
            crate::model::PacketBackend::NativeTun2Proxy,
            1500,
            &crate::model::RuntimeOptions::default(),
            None,
        )
        .unwrap_or_else(|error| panic!("{name}: {error}"));
    }
    // The looping group choice the merge case relies on does not compile.
    let mut looping = fixture["configs"]["group_loop"].clone();
    looping["elarniGroups"][0]["selected"] = json!("b");
    assert!(
        crate::profile::compile_profile(
            looping,
            None,
            1080,
            crate::model::PacketBackend::NativeTun2Proxy,
            1500,
            &crate::model::RuntimeOptions::default(),
            None,
        )
        .is_err()
    );
}

/// A provider that rotates every server's key keeps each ID by name, protocol, network and
/// security; the logical stage stays linear (the desktop test of 1,024 rotated keys moved here).
#[test]
fn rotated_keys_keep_their_ids_quickly() {
    let server = |index: usize, key: &str| {
        json!({"format": "xrayProfile", "name": format!("Server {index}"),
        "config": {"outbounds": [{"protocol": "vless", "settings": {"vnext": [{"address": format!("s{index}.example"), "port": 443,
            "users": [{"id": format!("{key}-{index}"), "encryption": "none"}]}]},
            "streamSettings": {"network": "tcp", "security": "reality"}}]}})
    };
    let previous: Vec<Value> = (0..4000)
        .map(|index| {
            let mut node = server(index, "old");
            node["id"] = json!(format!("id{index}"));
            node
        })
        .collect();
    let imported: Vec<Value> = (0..4000).map(|index| server(index, "new")).collect();
    let started = std::time::Instant::now();
    let (status, reply) = call(
        "subscriptionMerge",
        json!({"previous": previous, "imported": imported, "now": 1.0}),
    );
    assert_eq!(status, ELARNI_STATUS_OK, "{reply}");
    let nodes = reply["nodes"].as_array().unwrap();
    assert!(
        nodes
            .iter()
            .enumerate()
            .all(
                |(index, node)| node["previousId"] == json!(format!("id{index}"))
                    && node["unchanged"] == false
            )
    );
    assert!(started.elapsed().as_secs() < 5, "{:?}", started.elapsed());
}

/// Replacing a removed selection stays linear with a long recovery list.
#[test]
fn replacing_a_selection_in_a_large_feed_is_quick() {
    let server = |index: usize| json!({"outbounds": [{"protocol": "trojan", "settings": {"servers": [{"address": format!("s{index}.example"), "port": 443, "password": "p"}]}}]});
    let previous: Vec<Value> = (0..16_000)
        .map(|index| json!({"id": format!("id{index}"), "format": "xrayProfile", "config": server(index), "name": format!("S{index}")}))
        .collect();
    let imported: Vec<Value> = (1..16_000)
        .map(|index| json!({"format": "xrayProfile", "config": server(index), "name": format!("S{index}")}))
        .collect();
    let ids: Vec<String> = (0..16_000)
        .rev()
        .map(|index| format!("id{index}"))
        .collect();
    let started = std::time::Instant::now();
    let (status, reply) = call(
        "subscriptionMerge",
        json!({"previous": previous, "imported": imported, "now": 1.0, "selected": "id0",
            "automation": {"enabled": true, "nodeIDs": ids}}),
    );
    assert_eq!(status, ELARNI_STATUS_OK);
    assert_eq!(reply["selection"]["action"], "replace");
    let candidates = reply["selection"]["candidates"].as_array().unwrap();
    assert_eq!(candidates.len(), 15_999);
    assert_eq!(candidates[0], json!({"position": 15_998}));
    assert!(started.elapsed().as_secs() < 5, "{:?}", started.elapsed());
}

/// Equal configs pair in one pass, so a large feed costs one identity per server.
#[test]
fn a_large_feed_merges_quickly() {
    let server = |index: usize| json!({"outbounds": [{"protocol": "trojan", "settings": {"servers": [{"address": format!("s{index}.example"), "port": 443, "password": "p"}]}}]});
    let previous: Vec<Value> = (0..4000)
        .map(|index| json!({"id": format!("id{index}"), "format": "xrayProfile", "config": server(index), "name": format!("S{index}")}))
        .collect();
    let imported: Vec<Value> = (0..4000)
        .rev()
        .map(|index| json!({"format": "xrayProfile", "config": server(index), "name": format!("S{index}")}))
        .collect();
    let started = std::time::Instant::now();
    let (status, reply) = call(
        "subscriptionMerge",
        json!({"previous": previous, "imported": imported, "now": 1.0}),
    );
    assert_eq!(status, ELARNI_STATUS_OK);
    assert_eq!(reply["nodes"][0]["previousId"], "id3999");
    assert!(started.elapsed().as_secs() < 5, "{:?}", started.elapsed());
}

/// The apps write times as Unix seconds with every fraction bit (Apple's Date) and read the
/// replies exactly. A stored time read one step off comes back as another time, so a refresh due
/// at that very time waits (seen on macOS: an approval not retried after two hours).
#[test]
fn times_read_back_exactly() {
    // The reply's "at" as a platform reads it: correctly rounded, not through serde_json.
    fn next_at(stored: f64) -> f64 {
        let request = json!({"schemaVersion": 1, "operation": "subscriptionSchedule", "payload": {
            "op": "next", "state": {"status": "needsApproval", "nextRefreshAt": stored},
            "hours": {"setting": 4}, "now": 1_767_225_600.0}})
        .to_string();
        let handle = elarni_handle_new();
        let mut output = ElarniBuffer::default();
        // The test owns the handle, the request bytes and the returned buffer.
        let text = unsafe {
            let status = elarni_request(handle, request.as_ptr(), request.len(), &mut output);
            assert_eq!(status, ELARNI_STATUS_OK);
            let reply = std::slice::from_raw_parts(output.data, output.len).to_vec();
            elarni_buffer_free(output);
            elarni_handle_free(handle);
            String::from_utf8(reply).unwrap()
        };
        let number = text.split("\"at\":").nth(1).unwrap();
        let end = number.find([',', '}']).unwrap();
        number[..end].parse().unwrap()
    }
    let mut missed = Vec::new();
    let mut bits: u64 = 1;
    for _ in 0..2000 {
        // Times in 2026-2038 with every fraction bit used.
        bits = bits
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        let stored = f64::from_bits(0x41DA_0000_0000_0000 | (bits >> 12));
        if next_at(stored) != stored {
            missed.push(stored);
        }
    }
    assert!(
        missed.is_empty(),
        "{} of 2000 times read back off, e.g. {:?}",
        missed.len(),
        &missed[..missed.len().min(3)]
    );
}

const SHARING_FIXTURE: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/tests/fixtures/sharing_eligibility.json"
);

const SHARING_FIXTURE_ABOUT: &str = "Golden cases for sharingEligibility (shareSubscription, \
    shareNode, nodeConfig, shareLinks, linkableNodes, backup). Regenerate with \
    ELARNI_UPDATE_FIXTURES=1 cargo test -p elarni-domain sharing_eligibility_fixture.";

fn source_summary(
    id: &str,
    name: &str,
    is_local: bool,
    metadata_hide_url: Option<bool>,
    has_hidden_node: bool,
) -> Value {
    json!({
        "id": id,
        "name": name,
        "isLocal": is_local,
        "metadataHideUrl": metadata_hide_url,
        "hasHiddenNode": has_hidden_node,
    })
}

fn node_summary(
    id: &str,
    name: &str,
    format: &str,
    hide_url: bool,
    outbound_count: Option<u32>,
    protocol: Option<&str>,
) -> Value {
    json!({
        "id": id,
        "name": name,
        "format": format,
        "hideUrl": hide_url,
        "outboundCount": outbound_count,
        "protocol": protocol,
    })
}

#[test]
fn sharing_eligibility_fixture() {
    let remote_allowed = source_summary("remote-ok", "Allowed provider", false, Some(false), false);
    let remote_hidden = source_summary("remote-hidden", "No backups", false, Some(true), false);
    let remote_unrefreshed = source_summary("remote-fresh", "Never updated", false, None, false);
    let remote_unrefreshed_hidden_node =
        source_summary("remote-fresh-hidden", "Fresh hidden", false, None, true);
    let local_group = source_summary("local-ok", "My servers", true, None, false);
    let local_explicit =
        source_summary("local-explicit", "Local explicit", true, Some(false), false);
    let local_hidden_meta =
        source_summary("local-hidden-meta", "Hidden local", true, Some(true), false);
    let local_hidden_node = source_summary("local-hidden-node", "Hidden import", true, None, true);

    let vless = node_summary(
        "n-vless",
        "VLESS",
        "xrayProfile",
        false,
        Some(1),
        Some("vless"),
    );
    let telegram = node_summary("n-tg", "Telegram", "telegram", false, None, None);
    let multi = node_summary("n-multi", "Chain", "xrayProfile", false, Some(2), None);
    let wireguard = node_summary(
        "n-wg",
        "WG",
        "xrayProfile",
        false,
        Some(1),
        Some("wireguard"),
    );
    let hidden_vless = node_summary(
        "n-hidden",
        "Secret",
        "xrayProfile",
        true,
        Some(1),
        Some("vless"),
    );
    let bare_trojan = node_summary(
        "n-bare",
        "Bare Trojan",
        "xrayOutbound",
        false,
        Some(1),
        Some("trojan"),
    );

    let all_linkable: Vec<Value> = crate::subscription::LINKABLE_PROTOCOLS
        .iter()
        .map(|proto| {
            node_summary(
                &format!("p-{proto}"),
                proto,
                "xrayProfile",
                false,
                Some(1),
                Some(proto),
            )
        })
        .chain(std::iter::once(telegram.clone()))
        .collect();

    let non_linkable = vec![
        multi.clone(),
        node_summary("n-zero", "Zero", "xrayProfile", false, Some(0), None),
        wireguard.clone(),
        node_summary(
            "n-awg",
            "AmneziaWG",
            "xrayProfile",
            false,
            Some(1),
            Some("amneziawg"),
        ),
        node_summary(
            "n-upper",
            "Upper",
            "xrayProfile",
            false,
            Some(1),
            Some("VLESS"),
        ),
        node_summary(
            "n-unknown",
            "Unknown",
            "xrayProfile",
            false,
            Some(1),
            Some("freedom"),
        ),
        node_summary("n-no-proto", "Missing", "xrayProfile", false, Some(1), None),
        node_summary("n-unreadable", "Lost", "xrayProfile", false, None, None),
        hidden_vless.clone(),
        node_summary("n-hidden-tg", "Secret TG", "telegram", true, None, None),
    ];

    let specs: Vec<(&str, Value, Value)> = vec![
        // shareSubscription
        (
            "shareSubscription: remote with hideURL false allowed",
            json!({"action": "shareSubscription", "source": remote_allowed}),
            json!({"schemaVersion": 1, "allowed": true, "reason": null}),
        ),
        (
            "shareSubscription: remote with hideURL true refused sharing_disabled",
            json!({"action": "shareSubscription", "source": remote_hidden}),
            json!({"schemaVersion": 1, "allowed": false, "reason": "sharing_disabled"}),
        ),
        (
            "shareSubscription: remote with missing metadata refused sharing_refresh_required",
            json!({"action": "shareSubscription", "source": remote_unrefreshed}),
            json!({"schemaVersion": 1, "allowed": false, "reason": "sharing_refresh_required"}),
        ),
        (
            "shareSubscription: local group refused invalid_profile",
            json!({"action": "shareSubscription", "source": local_group}),
            json!({"schemaVersion": 1, "allowed": false, "reason": "invalid_profile"}),
        ),
        (
            "shareSubscription: local hidden metadata group refused sharing_disabled",
            json!({"action": "shareSubscription", "source": local_hidden_meta}),
            json!({"schemaVersion": 1, "allowed": false, "reason": "sharing_disabled"}),
        ),
        // shareNode
        (
            "shareNode: remote with hideURL false allowed",
            json!({"action": "shareNode", "source": remote_allowed, "node": vless}),
            json!({"schemaVersion": 1, "allowed": true, "reason": null}),
        ),
        (
            "shareNode: remote with hideURL true refused sharing_disabled",
            json!({"action": "shareNode", "source": remote_hidden, "node": vless}),
            json!({"schemaVersion": 1, "allowed": false, "reason": "sharing_disabled"}),
        ),
        (
            "shareNode: remote with missing metadata refused sharing_refresh_required",
            json!({"action": "shareNode", "source": remote_unrefreshed, "node": vless}),
            json!({"schemaVersion": 1, "allowed": false, "reason": "sharing_refresh_required"}),
        ),
        (
            "shareNode: local group with normal node allowed",
            json!({"action": "shareNode", "source": local_group, "node": vless}),
            json!({"schemaVersion": 1, "allowed": true, "reason": null}),
        ),
        (
            "shareNode: local group with hidden individual node refused sharing_disabled",
            json!({"action": "shareNode", "source": local_hidden_node, "node": hidden_vless}),
            json!({"schemaVersion": 1, "allowed": false, "reason": "sharing_disabled"}),
        ),
        (
            "shareNode: remote with missing metadata and hidden node refused sharing_refresh_required",
            json!({"action": "shareNode", "source": remote_unrefreshed_hidden_node, "node": hidden_vless}),
            json!({"schemaVersion": 1, "allowed": false, "reason": "sharing_refresh_required"}),
        ),
        // nodeConfig
        (
            "nodeConfig: local xrayProfile allowed",
            json!({"action": "nodeConfig", "source": local_group, "node": vless, "formatFirst": false}),
            json!({"schemaVersion": 1, "allowed": true, "reason": null}),
        ),
        (
            "nodeConfig: remote with hideURL false allowed",
            json!({"action": "nodeConfig", "source": remote_allowed, "node": vless, "formatFirst": false}),
            json!({"schemaVersion": 1, "allowed": true, "reason": null}),
        ),
        (
            "nodeConfig: remote with hideURL true refused sharing_disabled",
            json!({"action": "nodeConfig", "source": remote_hidden, "node": vless, "formatFirst": false}),
            json!({"schemaVersion": 1, "allowed": false, "reason": "sharing_disabled"}),
        ),
        (
            "nodeConfig: remote with missing metadata refused sharing_refresh_required",
            json!({"action": "nodeConfig", "source": remote_unrefreshed, "node": vless, "formatFirst": false}),
            json!({"schemaVersion": 1, "allowed": false, "reason": "sharing_refresh_required"}),
        ),
        (
            "nodeConfig: local hidden individual node refused sharing_disabled",
            json!({"action": "nodeConfig", "source": local_hidden_node, "node": hidden_vless, "formatFirst": false}),
            json!({"schemaVersion": 1, "allowed": false, "reason": "sharing_disabled"}),
        ),
        (
            "nodeConfig: telegram node in local group refused unsupported_profile",
            json!({"action": "nodeConfig", "source": local_group, "node": telegram, "formatFirst": false}),
            json!({"schemaVersion": 1, "allowed": false, "reason": "unsupported_profile"}),
        ),
        (
            "nodeConfig: telegram node in hidden subscription formatFirst false refused sharing_disabled",
            json!({"action": "nodeConfig", "source": remote_hidden, "node": telegram, "formatFirst": false}),
            json!({"schemaVersion": 1, "allowed": false, "reason": "sharing_disabled"}),
        ),
        (
            "nodeConfig: local xrayProfile formatFirst true allowed",
            json!({"action": "nodeConfig", "source": local_group, "node": vless, "formatFirst": true}),
            json!({"schemaVersion": 1, "allowed": true, "reason": null}),
        ),
        (
            "nodeConfig: telegram node in hidden subscription formatFirst true refused unsupported_profile",
            json!({"action": "nodeConfig", "source": remote_hidden, "node": telegram, "formatFirst": true}),
            json!({"schemaVersion": 1, "allowed": false, "reason": "unsupported_profile"}),
        ),
        (
            "nodeConfig: telegram node in unrefreshed remote formatFirst true refused unsupported_profile",
            json!({"action": "nodeConfig", "source": remote_unrefreshed, "node": telegram, "formatFirst": true}),
            json!({"schemaVersion": 1, "allowed": false, "reason": "unsupported_profile"}),
        ),
        (
            "nodeConfig: xrayProfile in unrefreshed remote formatFirst true refused sharing_refresh_required",
            json!({"action": "nodeConfig", "source": remote_unrefreshed, "node": vless, "formatFirst": true}),
            json!({"schemaVersion": 1, "allowed": false, "reason": "sharing_refresh_required"}),
        ),
        (
            "nodeConfig: xrayProfile in hidden subscription formatFirst true refused sharing_disabled",
            json!({"action": "nodeConfig", "source": remote_hidden, "node": vless, "formatFirst": true}),
            json!({"schemaVersion": 1, "allowed": false, "reason": "sharing_disabled"}),
        ),
        (
            "nodeConfig: xrayProfile with hidden individual node formatFirst true refused sharing_disabled",
            json!({"action": "nodeConfig", "source": local_hidden_node, "node": hidden_vless, "formatFirst": true}),
            json!({"schemaVersion": 1, "allowed": false, "reason": "sharing_disabled"}),
        ),
        // shareLinks
        (
            "shareLinks: local group with vless and telegram allowed",
            json!({"action": "shareLinks", "source": local_group, "nodes": [vless, telegram], "checkLinkable": true}),
            json!({"schemaVersion": 1, "allowed": true, "reason": null, "nodeId": null, "nodeName": null, "linkableIds": ["n-vless", "n-tg"]}),
        ),
        (
            "shareLinks: remote subscription refused invalid_profile",
            json!({"action": "shareLinks", "source": remote_allowed, "nodes": [vless], "checkLinkable": true}),
            json!({"schemaVersion": 1, "allowed": false, "reason": "invalid_profile", "nodeId": null, "nodeName": null, "linkableIds": []}),
        ),
        (
            "shareLinks: hidden remote subscription refused invalid_profile",
            json!({"action": "shareLinks", "source": remote_hidden, "nodes": [vless], "checkLinkable": true}),
            json!({"schemaVersion": 1, "allowed": false, "reason": "invalid_profile", "nodeId": null, "nodeName": null, "linkableIds": []}),
        ),
        (
            "shareLinks: local group with metadata hideURL true refused sharing_disabled",
            json!({"action": "shareLinks", "source": local_hidden_meta, "nodes": [vless], "checkLinkable": true}),
            json!({"schemaVersion": 1, "allowed": false, "reason": "sharing_disabled", "nodeId": null, "nodeName": null, "linkableIds": []}),
        ),
        (
            "shareLinks: local group with empty selection refused invalid_profile",
            json!({"action": "shareLinks", "source": local_group, "nodes": [], "checkLinkable": true}),
            json!({"schemaVersion": 1, "allowed": false, "reason": "invalid_profile", "nodeId": null, "nodeName": null, "linkableIds": []}),
        ),
        (
            "shareLinks: local group mixed selection hits hidden node first",
            json!({"action": "shareLinks", "source": local_hidden_node, "nodes": [vless, hidden_vless, multi, wireguard], "checkLinkable": true}),
            json!({"schemaVersion": 1, "allowed": false, "reason": "sharing_disabled", "nodeId": "n-hidden", "nodeName": "Secret", "linkableIds": ["n-vless"]}),
        ),
        (
            "shareLinks: local group mixed selection hits multi-outbound first",
            json!({"action": "shareLinks", "source": local_hidden_node, "nodes": [vless, multi, wireguard, hidden_vless], "checkLinkable": true}),
            json!({"schemaVersion": 1, "allowed": false, "reason": "no_share_link", "nodeId": "n-multi", "nodeName": "Chain", "linkableIds": ["n-vless"]}),
        ),
        (
            "shareLinks: local group mixed selection hits wireguard when checkLinkable true",
            json!({"action": "shareLinks", "source": local_group, "nodes": [vless, wireguard], "checkLinkable": true}),
            json!({"schemaVersion": 1, "allowed": false, "reason": "no_share_link", "nodeId": "n-wg", "nodeName": "WG", "linkableIds": ["n-vless"]}),
        ),
        (
            "shareLinks: local group wireguard allowed to pass through when checkLinkable false",
            json!({"action": "shareLinks", "source": local_group, "nodes": [vless, wireguard], "checkLinkable": false}),
            json!({"schemaVersion": 1, "allowed": true, "reason": null, "nodeId": null, "nodeName": null, "linkableIds": ["n-vless"]}),
        ),
        (
            "shareLinks: local group bare outbound count 1 allowed",
            json!({"action": "shareLinks", "source": local_group, "nodes": [bare_trojan], "checkLinkable": true}),
            json!({"schemaVersion": 1, "allowed": true, "reason": null, "nodeId": null, "nodeName": null, "linkableIds": ["n-bare"]}),
        ),
        // linkableNodes
        (
            "linkableNodes: all nine supported protocols plus telegram accepted",
            json!({"action": "linkableNodes", "nodes": all_linkable}),
            json!({"schemaVersion": 1, "linkableIds": ["p-vless", "p-vmess", "p-trojan", "p-shadowsocks", "p-socks", "p-http", "p-hysteria", "p-tuic", "p-shadowquic", "n-tg"]}),
        ),
        (
            "linkableNodes: excludes multi-outbound, zero-outbound, wireguard, amneziawg, uppercase, unknown, missing, unreadable, and hidden nodes",
            json!({"action": "linkableNodes", "nodes": non_linkable}),
            json!({"schemaVersion": 1, "linkableIds": []}),
        ),
        (
            "linkableNodes: mixed local group returns only linkable non-hidden ids in order",
            json!({"action": "linkableNodes", "nodes": [vless, multi, telegram, wireguard, hidden_vless, bare_trojan]}),
            json!({"schemaVersion": 1, "linkableIds": ["n-vless", "n-tg", "n-bare"]}),
        ),
        // backup
        (
            "backup: empty catalog allowed",
            json!({"action": "backup", "sources": [], "routeProviderIds": []}),
            json!({"schemaVersion": 1, "allowed": true, "reason": null, "includedIds": [], "excluded": []}),
        ),
        (
            "backup: mixed sources excludes hidden subscription, hidden individual node group, and unrefreshed remote",
            json!({
                "action": "backup",
                "sources": [local_explicit, remote_allowed, remote_hidden, local_hidden_node, remote_unrefreshed],
                "routeProviderIds": [null, "remote-ok", "remote-hidden", "remote-fresh"],
            }),
            json!({
                "schemaVersion": 1,
                "allowed": true,
                "reason": null,
                "includedIds": ["local-explicit", "remote-ok"],
                "excluded": [
                    {"id": "remote-hidden", "name": "No backups", "reason": "sharing_disabled"},
                    {"id": "local-hidden-node", "name": "Hidden import", "reason": "sharing_disabled"},
                    {"id": "remote-fresh", "name": "Never updated", "reason": "sharing_refresh_required"},
                ],
            }),
        ),
        (
            "backup: all excluded with only excluded provider route refused with first reason sharing_disabled",
            json!({
                "action": "backup",
                "sources": [remote_hidden, remote_unrefreshed],
                "routeProviderIds": ["remote-hidden"],
            }),
            json!({
                "schemaVersion": 1,
                "allowed": false,
                "reason": "sharing_disabled",
                "includedIds": [],
                "excluded": [
                    {"id": "remote-hidden", "name": "No backups", "reason": "sharing_disabled"},
                    {"id": "remote-fresh", "name": "Never updated", "reason": "sharing_refresh_required"},
                ],
            }),
        ),
        (
            "backup: all excluded with unrefreshed first refused with sharing_refresh_required",
            json!({
                "action": "backup",
                "sources": [remote_unrefreshed, remote_hidden],
                "routeProviderIds": [],
            }),
            json!({
                "schemaVersion": 1,
                "allowed": false,
                "reason": "sharing_refresh_required",
                "includedIds": [],
                "excluded": [
                    {"id": "remote-fresh", "name": "Never updated", "reason": "sharing_refresh_required"},
                    {"id": "remote-hidden", "name": "No backups", "reason": "sharing_disabled"},
                ],
            }),
        ),
        (
            "backup: all sources excluded but local route kept allowed",
            json!({
                "action": "backup",
                "sources": [remote_unrefreshed],
                "routeProviderIds": [null],
            }),
            json!({
                "schemaVersion": 1,
                "allowed": true,
                "reason": null,
                "includedIds": [],
                "excluded": [
                    {"id": "remote-fresh", "name": "Never updated", "reason": "sharing_refresh_required"},
                ],
            }),
        ),
        (
            "backup: local hidden metadata group refused sharing_disabled",
            json!({
                "action": "backup",
                "sources": [local_hidden_meta],
                "routeProviderIds": [],
            }),
            json!({
                "schemaVersion": 1,
                "allowed": false,
                "reason": "sharing_disabled",
                "includedIds": [],
                "excluded": [
                    {"id": "local-hidden-meta", "name": "Hidden local", "reason": "sharing_disabled"},
                ],
            }),
        ),
        (
            "backup: unrefreshed remote with hidden node refused sharing_disabled",
            json!({
                "action": "backup",
                "sources": [remote_unrefreshed_hidden_node],
                "routeProviderIds": [],
            }),
            json!({
                "schemaVersion": 1,
                "allowed": false,
                "reason": "sharing_disabled",
                "includedIds": [],
                "excluded": [
                    {"id": "remote-fresh-hidden", "name": "Fresh hidden", "reason": "sharing_disabled"},
                ],
            }),
        ),
    ];

    let mut expected_cases = Vec::with_capacity(specs.len());
    for (name, payload, want) in &specs {
        let (status, response) = call("sharingEligibility", payload.clone());
        assert_eq!(status, ELARNI_STATUS_OK, "{name}: {response}");
        assert_eq!(&response, want, "{name}");
        expected_cases.push(json!({
            "name": name,
            "operation": "sharingEligibility",
            "payload": payload,
            "response": response,
        }));
    }

    let mut expected_text = String::from("{\n \"about\": ");
    expected_text.push_str(&serde_json::to_string(SHARING_FIXTURE_ABOUT).unwrap());
    expected_text.push_str(",\n \"cases\": [\n");
    for (index, case) in expected_cases.iter().enumerate() {
        expected_text.push_str("  ");
        expected_text.push_str(&serde_json::to_string(case).unwrap());
        if index + 1 < expected_cases.len() {
            expected_text.push(',');
        }
        expected_text.push('\n');
    }
    expected_text.push_str(" ]\n}\n");
    if std::env::var_os("ELARNI_UPDATE_FIXTURES").is_some() {
        std::fs::write(SHARING_FIXTURE, &expected_text).unwrap();
    }

    let committed_text = std::fs::read_to_string(SHARING_FIXTURE).expect(
        "missing fixture: run ELARNI_UPDATE_FIXTURES=1 cargo test -p elarni-domain sharing_eligibility_fixture",
    );
    let committed: Value = serde_json::from_str(&committed_text).unwrap();
    let committed_cases = committed["cases"].as_array().unwrap();
    assert_eq!(
        committed_cases.len(),
        expected_cases.len(),
        "stale fixture case count: run ELARNI_UPDATE_FIXTURES=1 cargo test -p elarni-domain sharing_eligibility_fixture"
    );
    for (committed_case, expected_case) in committed_cases.iter().zip(&expected_cases) {
        let name = expected_case["name"].as_str().unwrap();
        assert_eq!(
            committed_case, expected_case,
            "stale fixture case '{name}': run ELARNI_UPDATE_FIXTURES=1 cargo test -p elarni-domain sharing_eligibility_fixture"
        );
        let operation = committed_case["operation"].as_str().unwrap();
        let (status, actual) = call(operation, committed_case["payload"].clone());
        assert_eq!(status, ELARNI_STATUS_OK, "{name}: {actual}");
        assert_eq!(actual, committed_case["response"], "{name}");
    }
    assert_eq!(
        committed_text.replace("\r\n", "\n"),
        expected_text,
        "stale fixture formatting: run ELARNI_UPDATE_FIXTURES=1 cargo test -p elarni-domain sharing_eligibility_fixture"
    );
}

#[test]
fn sharing_eligibility_rejects_malformed_payloads() {
    let valid_source = source_summary("s1", "S1", true, None, false);
    let valid_node = node_summary("n1", "N1", "xrayProfile", false, Some(1), Some("vless"));
    for payload in [
        // Non-object root payloads (positional arrays, primitives).
        json!(["shareSubscription", valid_source]),
        json!(null),
        json!("shareSubscription"),
        json!(42),
        // Missing, non-string, object-shaped enum, or unknown action.
        json!({"source": valid_source}),
        json!({"action": {"shareSubscription": null}, "source": valid_source}),
        json!({"action": ["shareSubscription"], "source": valid_source}),
        json!({"action": 1, "source": valid_source}),
        json!({"action": "unknownAction", "source": valid_source}),
        // Positional JSON arrays for nested structs and array elements.
        json!({"action": "shareSubscription", "source": ["s1", "S1", true, null, false]}),
        json!({"action": "shareNode", "source": ["s1", "S1", true, null, false], "node": valid_node}),
        json!({"action": "shareNode", "source": valid_source, "node": ["n1", "N1", "xrayProfile", false, 1, "vless"]}),
        json!({"action": "nodeConfig", "source": valid_source, "node": ["n1", "N1", "xrayProfile", false, 1, "vless"]}),
        json!({"action": "shareLinks", "source": valid_source, "nodes": [["n1", "N1", "xrayProfile", false, 1, "vless"]]}),
        json!({"action": "linkableNodes", "nodes": [["n1", "N1", "xrayProfile", false, 1, "vless"]]}),
        json!({"action": "backup", "sources": [["s1", "S1", true, null, false]]}),
        json!({"action": "linkableNodes", "nodes": "not-an-array"}),
        json!({"action": "backup", "sources": "not-an-array"}),
        // Unknown / secret-carrying fields and cross-action fields.
        json!({"action": "shareSubscription", "source": valid_source, "extra": true}),
        json!({"action": "shareSubscription", "source": {"id": "s1", "isLocal": false, "url": "https://secret.example/sub"}}),
        json!({"action": "shareNode", "source": valid_source, "node": {"id": "n1", "format": "xrayProfile", "config": {}}}),
        json!({"action": "shareNode", "source": valid_source, "node": valid_node, "formatFirst": true}),
        json!({"action": "linkableNodes", "nodes": [valid_node], "source": valid_source}),
        // Wrong field types.
        json!({"action": "shareSubscription", "source": {"id": "s1", "isLocal": false, "metadataHideUrl": "yes"}}),
        json!({"action": "nodeConfig", "source": valid_source, "node": valid_node, "formatFirst": "true"}),
        json!({"action": "linkableNodes", "nodes": [{"id": "n1", "format": "xrayProfile", "outboundCount": -1}]}),
    ] {
        let (status, reply) = call("sharingEligibility", payload.clone());
        assert_eq!(status, ELARNI_STATUS_INVALID_ARGUMENT, "{payload}: {reply}");
    }
}

#[test]
fn sharing_eligibility_accepts_omitted_optional_fields() {
    let (status, reply) = call(
        "sharingEligibility",
        json!({
            "action": "shareSubscription",
            "source": {"id": "s1", "isLocal": false},
        }),
    );
    assert_eq!(status, ELARNI_STATUS_OK, "{reply}");
    assert_eq!(reply["allowed"], false);
    assert_eq!(reply["reason"], "sharing_refresh_required");

    let (status, reply) = call(
        "sharingEligibility",
        json!({
            "action": "nodeConfig",
            "source": {"id": "s1", "isLocal": true},
            "node": {"id": "n1", "format": "xrayProfile"},
        }),
    );
    assert_eq!(status, ELARNI_STATUS_OK, "{reply}");
    assert_eq!(reply["allowed"], true);
    assert!(reply["reason"].is_null());

    let (status, reply) = call(
        "sharingEligibility",
        json!({
            "action": "backup",
            "sources": [{"id": "s1", "isLocal": true}],
        }),
    );
    assert_eq!(status, ELARNI_STATUS_OK, "{reply}");
    assert_eq!(reply["allowed"], true);
    assert_eq!(reply["includedIds"], json!(["s1"]));
}
