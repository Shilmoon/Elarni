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

#[test]
fn v1_merge_omits_policy_metadata_and_policy_v1_reports_qualities_and_ambiguity() {
    use crate::catalog::{
        is_valid_identity_digest, node_identity_digest, stable_node_identity_digest,
    };
    use crate::ffi::ELARNI_STATUS_UNSUPPORTED_VERSION;

    let fixture: Value = serde_json::from_str(MERGE).unwrap();
    let cfg = |name: &str| fixture["configs"][name].clone();

    // v1 call (no policyVersion) omits all new policy metadata keys.
    let (status, v1_reply) = call(
        "subscriptionMerge",
        json!({
            "previous": [{"id": "a", "format": "xrayProfile", "config": cfg("us1"), "name": "US"}],
            "imported": [{"format": "xrayProfile", "config": cfg("us1_remark"), "name": "US"}],
            "now": fixture["now"],
        }),
    );
    assert_eq!(status, ELARNI_STATUS_OK, "{v1_reply}");
    assert!(v1_reply.get("policyVersion").is_none());
    let v1_node = &v1_reply["nodes"][0];
    for key in [
        "matchQuality",
        "ambiguous",
        "identityDigest",
        "stableIdentityDigest",
    ] {
        assert!(
            v1_node.get(key).is_none(),
            "unexpected v1 key {key}: {v1_node}"
        );
    }

    // policyVersion: 1 reports all 5 match qualities and secret-free SHA-256 digests.
    let (status, reply) = call(
        "subscriptionMerge",
        json!({
            "policyVersion": 1,
            "previous": [
                {"id": "exact", "format": "xrayProfile", "config": cfg("us1"), "name": "US"},
                {"id": "stable", "format": "xrayProfile", "config": cfg("us2"), "name": "S2", "lastSuccessAt": 1767100000},
                {"id": "transport", "format": "xrayProfile", "config": cfg("de1"), "name": "DE"},
                {"id": "nameOnly", "format": "xrayProfile", "config": cfg("tuic_t1"), "name": "NameOnly"}
            ],
            "imported": [
                {"format": "xrayProfile", "config": cfg("us1_remark"), "name": "US Renamed"},
                {
                    "format": "xrayProfile",
                    "config": {
                        "outbounds": [{
                            "protocol": "vless", "tag": "proxy",
                            "settings": {"vnext": [{"address": "a2.example", "port": 443, "users": [{"id": "22222222-2222-4222-8222-222222222222", "encryption": "none"}]}]},
                            "streamSettings": {"network": "tcp", "security": "reality", "realitySettings": {"serverName": "rot.example", "shortId": "ff", "publicKey": "pk2", "fingerprint": "chrome"}}
                        }]
                    },
                    "name": "S2 Rotated"
                },
                {"format": "xrayProfile", "config": cfg("de2"), "name": "DE"},
                {"format": "xrayProfile", "config": cfg("us2_moved_to_ws"), "name": "NameOnly"},
                {"format": "xrayProfile", "config": cfg("tuic_raw_t2"), "name": "BrandNew"}
            ],
            "now": fixture["now"],
        }),
    );
    assert_eq!(status, ELARNI_STATUS_OK, "{reply}");
    assert_eq!(reply["policyVersion"], 1);
    let nodes = reply["nodes"].as_array().unwrap();
    let expected = [
        (Some("exact"), "exact", false, true),
        (Some("stable"), "stableIdentity", false, false),
        (Some("transport"), "uniqueTransportAndName", false, false),
        (Some("nameOnly"), "uniqueName", false, false),
        (None, "new", false, false),
    ];
    for (idx, (prev_id, quality, ambig, unchanged)) in expected.into_iter().enumerate() {
        assert_eq!(
            nodes[idx]["previousId"],
            json!(prev_id),
            "idx {idx}: {nodes:?}"
        );
        assert_eq!(nodes[idx]["matchQuality"], quality, "idx {idx}");
        assert_eq!(nodes[idx]["ambiguous"], ambig, "idx {idx}");
        assert_eq!(nodes[idx]["unchanged"], unchanged, "idx {idx}");
        assert!(is_valid_identity_digest(
            nodes[idx]["identityDigest"].as_str().unwrap()
        ));
        assert!(is_valid_identity_digest(
            nodes[idx]["stableIdentityDigest"].as_str().unwrap()
        ));
    }
    assert_eq!(
        nodes[0]["identityDigest"],
        node_identity_digest(&cfg("us1"))
    );
    assert_eq!(
        nodes[1]["stableIdentityDigest"],
        stable_node_identity_digest(&cfg("us2"))
    );
    assert_ne!(
        nodes[1]["identityDigest"],
        node_identity_digest(&cfg("us2"))
    );

    // REALITY rotation within 24h keeps the stored shortId/serverName, so post-merge identityDigest
    // stays equal to the original while matchQuality is stableIdentity and unchanged is true.
    let (status, kept_rot) = call(
        "subscriptionMerge",
        json!({
            "policyVersion": 1,
            "previous": [{"id": "a", "format": "xrayProfile", "config": cfg("us1"), "name": "US", "lastSuccessAt": 1767220000}],
            "imported": [{"format": "xrayProfile", "config": cfg("us1_rotated"), "name": "US Renamed"}],
            "now": fixture["now"],
        }),
    );
    assert_eq!(status, ELARNI_STATUS_OK, "{kept_rot}");
    assert_eq!(kept_rot["nodes"][0]["matchQuality"], "stableIdentity");
    assert_eq!(kept_rot["nodes"][0]["ambiguous"], false);
    assert_eq!(kept_rot["nodes"][0]["unchanged"], true);
    assert_eq!(
        kept_rot["nodes"][0]["identityDigest"],
        node_identity_digest(&cfg("us1"))
    );
    assert_eq!(
        kept_rot["nodes"][0]["stableIdentityDigest"],
        stable_node_identity_digest(&cfg("us1"))
    );

    // Duplicate exact and duplicate stable feed entries preserve pairing AND flag ambiguous: true.
    let (status, dup_exact) = call(
        "subscriptionMerge",
        json!({
            "policyVersion": 1,
            "previous": [
                {"id": "a", "format": "xrayProfile", "config": cfg("us1"), "name": "US"},
                {"id": "b", "format": "xrayProfile", "config": cfg("us1"), "name": "US"}
            ],
            "imported": [
                {"format": "xrayProfile", "config": cfg("us1"), "name": "US"},
                {"format": "xrayProfile", "config": cfg("us1"), "name": "US"}
            ],
            "selected": "b",
            "now": fixture["now"],
        }),
    );
    assert_eq!(status, ELARNI_STATUS_OK, "{dup_exact}");
    assert_eq!(dup_exact["nodes"][0]["previousId"], "b");
    assert_eq!(dup_exact["nodes"][0]["matchQuality"], "exact");
    assert_eq!(dup_exact["nodes"][0]["ambiguous"], true);
    assert_eq!(dup_exact["nodes"][1]["previousId"], "a");
    assert_eq!(dup_exact["nodes"][1]["matchQuality"], "exact");
    assert_eq!(dup_exact["nodes"][1]["ambiguous"], true);

    let (status, dup_stable) = call(
        "subscriptionMerge",
        json!({
            "policyVersion": 1,
            "previous": [
                {"id": "a", "format": "xrayProfile", "config": cfg("us1"), "name": "A", "feedIndex": 0},
                {"id": "b", "format": "xrayProfile", "config": cfg("us1_rotated"), "name": "B", "feedIndex": 1}
            ],
            "imported": [
                {"format": "xrayProfile", "config": cfg("us1_rot3"), "name": "B"},
                {"format": "xrayProfile", "config": cfg("us1_rot4"), "name": "A"}
            ],
            "now": fixture["now"],
        }),
    );
    assert_eq!(status, ELARNI_STATUS_OK, "{dup_stable}");
    assert_eq!(dup_stable["nodes"][0]["previousId"], "b");
    assert_eq!(dup_stable["nodes"][0]["matchQuality"], "stableIdentity");
    assert_eq!(dup_stable["nodes"][0]["ambiguous"], true);
    assert_eq!(dup_stable["nodes"][1]["previousId"], "a");
    assert_eq!(dup_stable["nodes"][1]["matchQuality"], "stableIdentity");
    assert_eq!(dup_stable["nodes"][1]["ambiguous"], true);

    // Unsupported policyVersion and explicit null are rejected.
    let (status, reply) = call(
        "subscriptionMerge",
        json!({"policyVersion": 2, "imported": [], "now": 1.0}),
    );
    assert_eq!(status, ELARNI_STATUS_UNSUPPORTED_VERSION, "{reply}");
    assert_eq!(reply["policyVersionMin"], 1);
    assert_eq!(reply["policyVersionMax"], 1);

    let (status, reply) = call(
        "subscriptionMerge",
        json!({"policyVersion": null, "imported": [], "now": 1.0}),
    );
    assert_eq!(status, ELARNI_STATUS_INVALID_ARGUMENT, "{reply}");
}

fn call_raw(raw_json: &str) -> (ElarniStatus, Value) {
    let handle = elarni_handle_new();
    let mut output = ElarniBuffer::default();
    unsafe {
        let status = elarni_request(handle, raw_json.as_ptr(), raw_json.len(), &mut output);
        let reply = std::slice::from_raw_parts(output.data, output.len).to_vec();
        elarni_buffer_free(output);
        elarni_handle_free(handle);
        (status, serde_json::from_slice(&reply).unwrap())
    }
}

#[test]
fn policy_v1_merge_enforces_strict_closed_json_and_tracks_static_group_digests() {
    use crate::catalog::{node_identity_digest, stable_node_identity_digest};

    // Strict raw-JSON rejections when policyVersion is requested: outer positional array,
    // positional payload/nested structs, duplicate keys in config/groupOverrides, explicit nulls.
    for bad_raw in [
        r#"[1,"subscriptionMerge",{"policyVersion":1,"imported":[],"now":1.0}]"#,
        r#"{"schemaVersion":1,"operation":"subscriptionMerge","payload":[[],[],{"count":0,"kinds":[]},null,{},false,1.0,1]}"#,
        r#"{"schemaVersion":1,"operation":"subscriptionMerge","payload":{"policyVersion":1,"previous":[["p1","xrayProfile",{},"",false,null,null,{}]],"imported":[],"now":1.0}}"#,
        r#"{"schemaVersion":1,"operation":"subscriptionMerge","payload":{"policyVersion":1,"imported":[["xrayProfile",{},"",false]],"now":1.0}}"#,
        r#"{"schemaVersion":1,"operation":"subscriptionMerge","payload":{"policyVersion":1,"imported":[],"importSkipped":[0,[]],"now":1.0}}"#,
        r#"{"schemaVersion":1,"operation":"subscriptionMerge","payload":{"policyVersion":1,"imported":[],"automation":[false,[],[]],"now":1.0}}"#,
        r#"{"schemaVersion":1,"operation":"subscriptionMerge","payload":{"policyVersion":1,"imported":[],"selected":null,"now":1.0}}"#,
        r#"{"schemaVersion":1,"operation":"subscriptionMerge","payload":{"policyVersion":1,"previous":[{"id":"p1","format":"xrayProfile","config":{},"feedIndex":null}],"imported":[],"now":1.0}}"#,
        r#"{"schemaVersion":1,"operation":"subscriptionMerge","payload":{"policyVersion":1,"previous":[{"id":"p1","format":"xrayProfile","config":{},"lastSuccessAt":null}],"imported":[],"now":1.0}}"#,
        r#"{"schemaVersion":1,"operation":"subscriptionMerge","payload":{"policyVersion":1,"previous":[{"id":"p1","format":"xrayProfile","config":{"outbounds":[{"tag":"a","tag":"b"}]}}],"imported":[],"now":1.0}}"#,
        r#"{"schemaVersion":1,"operation":"subscriptionMerge","payload":{"policyVersion":1,"imported":[{"format":"xrayProfile","config":{"a":1,"a":2}}],"now":1.0}}"#,
        r#"{"schemaVersion":1,"operation":"subscriptionMerge","payload":{"policyVersion":1,"previous":[{"id":"p1","format":"xrayProfile","config":{},"groupOverrides":{"auto":"a","auto":"b"}}],"imported":[],"now":1.0}}"#,
    ] {
        let (status, reply) = call_raw(bad_raw);
        assert_eq!(
            status, ELARNI_STATUS_INVALID_ARGUMENT,
            "expected strict reject: {bad_raw} -> {reply}"
        );
    }

    // Legacy v1 merge without policyVersion still accepts explicit nulls on optional fields.
    let (status, legacy) = call_raw(
        r#"{"schemaVersion":1,"operation":"subscriptionMerge","payload":{"previous":[{"id":"p1","format":"xrayProfile","config":{},"feedIndex":null,"lastSuccessAt":null}],"imported":[],"selected":null,"now":1.0}}"#,
    );
    assert_eq!(status, ELARNI_STATUS_OK, "{legacy}");
    assert!(legacy.get("policyVersion").is_none());

    // Selection-only static group switch changes both reported policy digests.
    let fixture: Value = serde_json::from_str(MERGE).unwrap();
    let (group_a, group_b) = (
        &fixture["configs"]["group_a"],
        &fixture["configs"]["group_b"],
    );
    let (status, reply) = call(
        "subscriptionMerge",
        json!({
            "policyVersion": 1,
            "previous": [{"id": "g", "format": "xrayProfile", "config": group_a, "name": "Auto"}],
            "imported": [{"format": "xrayProfile", "config": group_b, "name": "Auto"}],
            "now": fixture["now"],
        }),
    );
    assert_eq!(status, ELARNI_STATUS_OK, "{reply}");
    assert_eq!(reply["nodes"][0]["previousId"], "g");
    assert_eq!(reply["nodes"][0]["matchQuality"], "exact");
    assert_eq!(reply["nodes"][0]["unchanged"], false);
    assert_ne!(
        reply["nodes"][0]["identityDigest"],
        node_identity_digest(group_a)
    );
    assert_ne!(
        reply["nodes"][0]["stableIdentityDigest"],
        stable_node_identity_digest(group_a)
    );
    assert_eq!(
        reply["nodes"][0]["identityDigest"],
        node_identity_digest(group_b)
    );
}

#[test]
fn merge_types_redact_private_data_in_debug_output() {
    use crate::subscription::{MergeRequest, merge};

    let secret_cfg = json!({
        "outbounds": [{
            "tag": "proxy",
            "protocol": "trojan",
            "settings": {"servers": [{"address": "SENTINEL_HOST.example", "port": 443, "password": "SENTINEL_PASSWORD"}]}
        }]
    });
    let req: MergeRequest = serde_json::from_value(json!({
        "policyVersion": 1,
        "previous": [{
            "id": "SENTINEL_PREV_ID",
            "format": "xrayProfile",
            "config": secret_cfg,
            "name": "SENTINEL_NODE_NAME",
            "groupOverrides": {"SENTINEL_GRP_KEY": "SENTINEL_GRP_VAL"}
        }],
        "imported": [{
            "format": "xrayProfile",
            "config": secret_cfg,
            "name": "SENTINEL_IMPORT_NAME"
        }],
        "selected": "SENTINEL_SELECTED_ID",
        "automation": {
            "enabled": true,
            "nodeIDs": ["SENTINEL_AUTO_ID", "SENTINEL_ELSEWHERE_ID"],
            "eligibleElsewhere": ["SENTINEL_ELSEWHERE_ID"]
        },
        "now": 100.0
    }))
    .unwrap();
    let reply = merge(req.clone()).unwrap();
    let digest = reply.nodes[0].identity_digest.clone().unwrap();
    let stable_digest = reply.nodes[0].stable_identity_digest.clone().unwrap();

    // Also trigger Candidate::Elsewhere by removing the selected previous node.
    let mut replace_req = req.clone();
    replace_req.selected = Some("SENTINEL_PREV_ID".into());
    replace_req.imported = vec![];
    let replace_reply = merge(replace_req).unwrap();

    let dump = format!(
        "{req:?} {:?} {:?} {:?} {reply:?} {:?} {replace_reply:?} {:?}",
        req.previous, req.imported, req.automation, reply.nodes, replace_reply.selection.candidates
    );
    for sentinel in [
        "SENTINEL_HOST",
        "SENTINEL_PASSWORD",
        "SENTINEL_PREV_ID",
        "SENTINEL_NODE_NAME",
        "SENTINEL_GRP_KEY",
        "SENTINEL_GRP_VAL",
        "SENTINEL_IMPORT_NAME",
        "SENTINEL_SELECTED_ID",
        "SENTINEL_AUTO_ID",
        "SENTINEL_ELSEWHERE_ID",
        digest.as_str(),
        stable_digest.as_str(),
    ] {
        assert!(!dump.contains(sentinel), "Debug leaked {sentinel}: {dump}");
    }
}

#[test]
fn refresh_preserves_overrides_validates_group_changes_and_blocks_silent_direct() {
    let socks = |tag: &str, host: &str, port: u16| json!({"tag": tag, "protocol": "socks", "settings": {"servers": [{"address": host, "port": port}]}});
    let base_outbounds = |include_one: bool, include_reject: bool| -> Vec<Value> {
        let mut obs = Vec::new();
        if include_one {
            obs.push(socks("one", "one.test", 1081));
        }
        obs.push(socks("two", "two.test", 1082));
        obs.push(json!({"tag": "AUTO", "protocol": "blackhole", "settings": {}}));
        obs.push(json!({"tag": "FB", "protocol": "blackhole", "settings": {}}));
        obs.push(json!({"tag": "SUB", "protocol": "blackhole", "settings": {}}));
        obs.push(json!({"tag": "PROXY", "protocol": "blackhole", "settings": {}}));
        obs.push(json!({"tag": "DIRECT", "protocol": "freedom", "settings": {}}));
        if include_reject {
            obs.push(json!({"tag": "REJECT", "protocol": "blackhole", "settings": {}}));
        }
        obs
    };
    let make_cfg = |outbounds: Vec<Value>, groups: Value| {
        json!({
            "outbounds": outbounds,
            "elarniGroups": groups,
            "routing": {"rules": [{"type": "field", "network": "tcp,udp", "outboundTag": "PROXY"}]}
        })
    };
    let prev_cfg = make_cfg(
        base_outbounds(true, true),
        json!([
            {"name": "AUTO", "type": "url-test", "options": ["one", "two"], "intervalSeconds": 180, "toleranceMs": 50},
            {"name": "FB", "type": "fallback", "options": ["two", "one"], "intervalSeconds": 90},
            {"name": "SUB", "type": "select", "options": ["one", "FB"], "selected": "FB"},
            {"name": "PROXY", "type": "select", "options": ["one", "SUB", "AUTO", "DIRECT", "REJECT"], "selected": "SUB"}
        ]),
    );

    // 1. Preserve valid manual overrides (select->select, select->url-test/fallback) and NEVER write
    //    `selected` onto automatic groups even if stale groupOverrides mention them.
    let fresh_default = make_cfg(
        base_outbounds(true, true),
        json!([
            {"name": "AUTO", "type": "url-test", "options": ["one", "two"], "intervalSeconds": 180, "toleranceMs": 50},
            {"name": "FB", "type": "fallback", "options": ["two", "one"], "intervalSeconds": 90},
            {"name": "SUB", "type": "select", "options": ["one", "FB"], "selected": "one"},
            {"name": "PROXY", "type": "select", "options": ["one", "SUB", "AUTO", "DIRECT", "REJECT"], "selected": "one"}
        ]),
    );
    let (st, reply) = call(
        "subscriptionMerge",
        json!({
            "policyGroupImportVersion": 1,
            "previous": [{"id": "n1", "format": "xrayProfile", "config": prev_cfg, "name": "Clash",
                          "groupOverrides": {"PROXY": "SUB", "SUB": "FB", "AUTO": "one", "FB": "two"}}],
            "imported": [{"format": "xrayProfile", "config": fresh_default, "name": "Clash"}],
            "now": 100.0
        }),
    );
    assert_eq!(st, ELARNI_STATUS_OK, "{reply}");
    let merged_cfg = &reply["nodes"][0]["config"];
    let groups = merged_cfg["elarniGroups"].as_array().unwrap();
    assert!(
        groups[0].get("selected").is_none(),
        "AUTO must not get selected: {merged_cfg}"
    );
    assert!(
        groups[1].get("selected").is_none(),
        "FB must not get selected: {merged_cfg}"
    );
    assert_eq!(groups[2]["selected"], "FB");
    assert_eq!(groups[3]["selected"], "SUB");

    // 2. Removing selected member ("one") when refreshed default becomes DIRECT must NOT silently
    //    switch PROXY to DIRECT: picks a surviving non-Direct option ("AUTO") instead.
    let removed_with_auto = make_cfg(
        base_outbounds(false, true),
        json!([
            {"name": "AUTO", "type": "url-test", "options": ["two"], "intervalSeconds": 180},
            {"name": "FB", "type": "fallback", "options": ["two"], "intervalSeconds": 90},
            {"name": "SUB", "type": "select", "options": ["FB"], "selected": "FB"},
            {"name": "PROXY", "type": "select", "options": ["DIRECT", "AUTO", "REJECT"], "selected": "DIRECT"}
        ]),
    );
    let (st, reply) = call(
        "subscriptionMerge",
        json!({
            "policyGroupImportVersion": 1,
            "previous": [{"id": "n1", "format": "xrayProfile", "config": prev_cfg, "name": "Clash",
                          "groupOverrides": {"PROXY": "one"}}],
            "imported": [{"format": "xrayProfile", "config": removed_with_auto, "name": "Clash"}],
            "now": 100.0
        }),
    );
    assert_eq!(st, ELARNI_STATUS_OK, "{reply}");
    let merged_cfg = &reply["nodes"][0]["config"];
    let proxy_sel = merged_cfg["elarniGroups"][3]["selected"].as_str().unwrap();
    assert_eq!(
        proxy_sel, "AUTO",
        "must not silently fall back to DIRECT: {merged_cfg}"
    );

    // 3. Removing selected member when only DIRECT and REJECT remain -> fails closed to REJECT.
    let removed_direct_reject = make_cfg(
        base_outbounds(false, true),
        json!([
            {"name": "AUTO", "type": "url-test", "options": ["two"]},
            {"name": "FB", "type": "fallback", "options": ["two"]},
            {"name": "SUB", "type": "select", "options": ["FB"], "selected": "FB"},
            {"name": "PROXY", "type": "select", "options": ["DIRECT", "REJECT"], "selected": "DIRECT"}
        ]),
    );
    let (st, reply) = call(
        "subscriptionMerge",
        json!({
            "policyGroupImportVersion": 1,
            "previous": [{"id": "n1", "format": "xrayProfile", "config": prev_cfg, "name": "Clash",
                          "groupOverrides": {"PROXY": "one"}}],
            "imported": [{"format": "xrayProfile", "config": removed_direct_reject, "name": "Clash"}],
            "now": 100.0
        }),
    );
    assert_eq!(st, ELARNI_STATUS_OK, "{reply}");
    assert_eq!(
        reply["nodes"][0]["config"]["elarniGroups"][3]["selected"],
        "REJECT"
    );

    // 4. Removing selected member when ONLY DIRECT remains -> synthesizes fail-closed blackhole option.
    let removed_direct_only = make_cfg(
        base_outbounds(false, false),
        json!([
            {"name": "AUTO", "type": "url-test", "options": ["two"]},
            {"name": "FB", "type": "fallback", "options": ["two"]},
            {"name": "SUB", "type": "select", "options": ["FB"], "selected": "FB"},
            {"name": "PROXY", "type": "select", "options": ["DIRECT"], "selected": "DIRECT"}
        ]),
    );
    let (st, reply) = call(
        "subscriptionMerge",
        json!({
            "policyGroupImportVersion": 1,
            "previous": [{"id": "n1", "format": "xrayProfile", "config": prev_cfg, "name": "Clash",
                          "groupOverrides": {"PROXY": "one"}}],
            "imported": [{"format": "xrayProfile", "config": removed_direct_only, "name": "Clash"}],
            "now": 100.0
        }),
    );
    assert_eq!(st, ELARNI_STATUS_OK, "{reply}");
    let synthesized = &reply["nodes"][0]["config"];
    let sel = synthesized["elarniGroups"][3]["selected"].as_str().unwrap();
    assert_ne!(
        sel, "DIRECT",
        "must not silently land on DIRECT: {synthesized}"
    );
    let rt_v1 = crate::model::RuntimeOptions {
        policy_group_import_version: 1,
        ..Default::default()
    };
    assert!(
        crate::profile::compile_profile(
            synthesized.clone(),
            None,
            1080,
            crate::model::PacketBackend::NativeTun2Proxy,
            1500,
            &rt_v1,
            None
        )
        .is_ok()
    );

    // 5. Explicit user DIRECT override is preserved when DIRECT remains offered.
    let (st, reply) = call(
        "subscriptionMerge",
        json!({
            "policyGroupImportVersion": 1,
            "previous": [{"id": "n1", "format": "xrayProfile", "config": prev_cfg, "name": "Clash",
                          "groupOverrides": {"PROXY": "DIRECT"}}],
            "imported": [{"format": "xrayProfile", "config": fresh_default, "name": "Clash"}],
            "now": 100.0
        }),
    );
    assert_eq!(st, ELARNI_STATUS_OK, "{reply}");
    assert_eq!(
        reply["nodes"][0]["config"]["elarniGroups"][3]["selected"],
        "DIRECT"
    );

    // 6. Strategy change select -> url-test never writes `selected`; url-test -> select handles cleanly.
    let swapped = make_cfg(
        base_outbounds(true, true),
        json!([
            {"name": "AUTO", "type": "select", "options": ["one", "two"], "selected": "two"},
            {"name": "FB", "type": "fallback", "options": ["two", "one"], "intervalSeconds": 90},
            {"name": "SUB", "type": "select", "options": ["AUTO", "FB"], "selected": "AUTO"},
            {"name": "PROXY", "type": "url-test", "options": ["one", "two"], "intervalSeconds": 120, "toleranceMs": 30}
        ]),
    );
    let (st, reply) = call(
        "subscriptionMerge",
        json!({
            "policyGroupImportVersion": 1,
            "previous": [{"id": "n1", "format": "xrayProfile", "config": prev_cfg, "name": "Clash",
                          "groupOverrides": {"PROXY": "one", "SUB": "FB"}}],
            "imported": [{"format": "xrayProfile", "config": swapped, "name": "Clash"}],
            "now": 100.0
        }),
    );
    assert_eq!(st, ELARNI_STATUS_OK, "{reply}");
    let swapped_cfg = &reply["nodes"][0]["config"];
    assert_eq!(swapped_cfg["elarniGroups"][0]["selected"], "two");
    assert_eq!(swapped_cfg["elarniGroups"][2]["selected"], "FB");
    assert!(
        swapped_cfg["elarniGroups"][3].get("selected").is_none(),
        "automatic PROXY must not carry selected: {swapped_cfg}"
    );
}

#[test]
fn refresh_blocks_indirect_direct_retarget_fake_reject_1024_limits_and_preserves_explicit_direct() {
    let socks = |tag: &str, host: &str, port: u16| json!({"tag": tag, "protocol": "socks", "settings": {"servers": [{"address": host, "port": port}]}});
    let compiled_proxy_protocol = |cfg: &Value, cap: u32| -> String {
        let rt = crate::model::RuntimeOptions {
            policy_group_import_version: cap,
            ..Default::default()
        };
        let compiled = crate::profile::compile_profile(
            cfg.clone(),
            None,
            1080,
            crate::model::PacketBackend::NativeTun2Proxy,
            1500,
            &rt,
            None,
        )
        .expect("merged config must compile");
        let out: Value = serde_json::from_slice(&compiled.config).unwrap();
        out["outbounds"]
            .as_array()
            .unwrap()
            .iter()
            .find(|ob| ob["tag"] == "PROXY")
            .expect("PROXY outbound")["protocol"]
            .as_str()
            .unwrap()
            .to_owned()
    };

    for cap in [0u32, 1u32] {
        // Finding 1 (caps 0 & 1): previous PROXY -> one (SOCKS); refresh keeps option name "one"
        // but replaces "one" with a manual select group selecting DIRECT. Must NOT silently emit
        // PROXY as freedom.
        let prev_cfg = json!({
            "outbounds": [
                socks("one", "one.test", 1081),
                socks("two", "two.test", 1082),
                {"tag": "PROXY", "protocol": "blackhole", "settings": {}},
                {"tag": "DIRECT", "protocol": "freedom", "settings": {}}
            ],
            "elarniGroups": [
                {"name": "PROXY", "type": "select", "options": ["one", "two", "DIRECT"], "selected": "one"}
            ],
            "routing": {"rules": [{"type": "field", "network": "tcp,udp", "outboundTag": "PROXY"}]}
        });
        let retargeted_group_cfg = json!({
            "outbounds": [
                {"tag": "one", "protocol": "blackhole", "settings": {}},
                socks("two", "two.test", 1082),
                {"tag": "PROXY", "protocol": "blackhole", "settings": {}},
                {"tag": "DIRECT", "protocol": "freedom", "settings": {}}
            ],
            "elarniGroups": [
                {"name": "one", "type": "select", "options": ["DIRECT", "two"], "selected": "DIRECT"},
                {"name": "PROXY", "type": "select", "options": ["one", "two", "DIRECT"], "selected": "one"}
            ],
            "routing": {"rules": [{"type": "field", "network": "tcp,udp", "outboundTag": "PROXY"}]}
        });
        for overrides in [json!({"PROXY": "one"}), json!({})] {
            let (st, reply) = call(
                "subscriptionMerge",
                json!({
                    "policyGroupImportVersion": cap,
                    "previous": [{"id": "n1", "format": "xrayProfile", "config": prev_cfg, "name": "Clash",
                                  "groupOverrides": overrides}],
                    "imported": [{"format": "xrayProfile", "config": retargeted_group_cfg, "name": "Clash"}],
                    "now": 100.0
                }),
            );
            assert_eq!(st, ELARNI_STATUS_OK, "cap={cap} {reply}");
            let merged = &reply["nodes"][0]["config"];
            assert_eq!(
                merged["elarniGroups"][1]["selected"], "two",
                "cap={cap} must replace retargeted DIRECT group with non-Direct option: {merged}"
            );
            assert_ne!(
                compiled_proxy_protocol(merged, cap),
                "freedom",
                "cap={cap} compiled PROXY must not become freedom"
            );
        }

        // Finding 1 sibling: option "one" keeps its name but becomes a `freedom` outbound directly,
        // with no surviving client options in PROXY -> synthesizes true terminal blackhole.
        let retargeted_freedom_only = json!({
            "outbounds": [
                {"tag": "one", "protocol": "freedom", "settings": {}},
                socks("two", "two.test", 1082),
                {"tag": "PROXY", "protocol": "blackhole", "settings": {}},
                {"tag": "DIRECT", "protocol": "freedom", "settings": {}}
            ],
            "elarniGroups": [
                {"name": "PROXY", "type": "select", "options": ["one", "DIRECT"], "selected": "one"}
            ],
            "routing": {"rules": [{"type": "field", "network": "tcp,udp", "outboundTag": "PROXY"}]}
        });
        let (st, reply) = call(
            "subscriptionMerge",
            json!({
                "policyGroupImportVersion": cap,
                "previous": [{"id": "n1", "format": "xrayProfile", "config": prev_cfg, "name": "Clash",
                              "groupOverrides": {"PROXY": "one"}}],
                "imported": [{"format": "xrayProfile", "config": retargeted_freedom_only, "name": "Clash"}],
                "now": 100.0
            }),
        );
        assert_eq!(st, ELARNI_STATUS_OK, "cap={cap} {reply}");
        let merged_bh = &reply["nodes"][0]["config"];
        assert_eq!(
            compiled_proxy_protocol(merged_bh, cap),
            "blackhole",
            "cap={cap} must fail closed to terminal blackhole: {merged_bh}"
        );

        // Finding 2a (caps 0 & 1): remove selected client, leave only DIRECT in PROXY, and supply a
        // manual select group named REJECT whose placeholder outbound is blackhole and whose
        // selection is DIRECT -> merge must NOT reuse group REJECT; must synthesize terminal blackhole.
        let fake_reject_cfg = json!({
            "outbounds": [
                socks("two", "two.test", 1082),
                {"tag": "REJECT", "protocol": "blackhole", "settings": {}},
                {"tag": "PROXY", "protocol": "blackhole", "settings": {}},
                {"tag": "DIRECT", "protocol": "freedom", "settings": {}}
            ],
            "elarniGroups": [
                {"name": "REJECT", "type": "select", "options": ["DIRECT"], "selected": "DIRECT"},
                {"name": "PROXY", "type": "select", "options": ["DIRECT"], "selected": "DIRECT"}
            ],
            "routing": {"rules": [{"type": "field", "network": "tcp,udp", "outboundTag": "PROXY"}]}
        });
        let (st, reply) = call(
            "subscriptionMerge",
            json!({
                "policyGroupImportVersion": cap,
                "previous": [{"id": "n1", "format": "xrayProfile", "config": prev_cfg, "name": "Clash",
                              "groupOverrides": {"PROXY": "one"}}],
                "imported": [{"format": "xrayProfile", "config": fake_reject_cfg, "name": "Clash"}],
                "now": 100.0
            }),
        );
        assert_eq!(st, ELARNI_STATUS_OK, "cap={cap} {reply}");
        let merged_fake = &reply["nodes"][0]["config"];
        let selected = merged_fake["elarniGroups"][1]["selected"].as_str().unwrap();
        assert_ne!(
            selected, "REJECT",
            "cap={cap} must never reuse manual select group REJECT: {merged_fake}"
        );
        assert_ne!(selected, "DIRECT");
        assert_eq!(
            compiled_proxy_protocol(merged_fake, cap),
            "blackhole",
            "cap={cap} synthesized replacement must compile to blackhole, not freedom: {merged_fake}"
        );

        // Finding 2b (caps 0 & 1): 1,024-option boundary prevents inserting a synthesized blackhole ->
        // refresh MUST fail closed with INVALID_ARGUMENT instead of silently leaving DIRECT selected.
        let full_1024_options: Vec<Value> = (0..1024).map(|_| json!("DIRECT")).collect();
        let max_options_cfg = json!({
            "outbounds": [
                socks("two", "two.test", 1082),
                {"tag": "PROXY", "protocol": "blackhole", "settings": {}},
                {"tag": "DIRECT", "protocol": "freedom", "settings": {}}
            ],
            "elarniGroups": [
                {"name": "PROXY", "type": "select", "options": full_1024_options, "selected": "DIRECT"}
            ],
            "routing": {"rules": [{"type": "field", "network": "tcp,udp", "outboundTag": "PROXY"}]}
        });
        let (st, reply) = call(
            "subscriptionMerge",
            json!({
                "policyGroupImportVersion": cap,
                "previous": [{"id": "n1", "format": "xrayProfile", "config": prev_cfg, "name": "Clash",
                              "groupOverrides": {"PROXY": "one"}}],
                "imported": [{"format": "xrayProfile", "config": max_options_cfg, "name": "Clash"}],
                "now": 100.0
            }),
        );
        assert_eq!(
            st, ELARNI_STATUS_INVALID_ARGUMENT,
            "cap={cap} 1,024-option boundary must fail closed: {reply}"
        );

        // Finding 2b sibling (caps 0 & 1): 1,024 outbounds with NO terminal blackhole outbound ->
        // cannot synthesize another outbound, so refresh MUST fail closed.
        let mut full_1024_outbounds = Vec::with_capacity(1024);
        full_1024_outbounds.push(socks("two", "two.test", 1082));
        full_1024_outbounds.push(json!({"tag": "PROXY", "protocol": "blackhole", "settings": {}}));
        full_1024_outbounds.push(json!({"tag": "DIRECT", "protocol": "freedom", "settings": {}}));
        for i in 0..1021 {
            full_1024_outbounds
                .push(json!({"tag": format!("d-{i}"), "protocol": "freedom", "settings": {}}));
        }
        let max_outbounds_cfg = json!({
            "outbounds": full_1024_outbounds,
            "elarniGroups": [
                {"name": "PROXY", "type": "select", "options": ["DIRECT"], "selected": "DIRECT"}
            ],
            "routing": {"rules": [{"type": "field", "network": "tcp,udp", "outboundTag": "PROXY"}]}
        });
        let (st, reply) = call(
            "subscriptionMerge",
            json!({
                "policyGroupImportVersion": cap,
                "previous": [{"id": "n1", "format": "xrayProfile", "config": prev_cfg, "name": "Clash",
                              "groupOverrides": {"PROXY": "one"}}],
                "imported": [{"format": "xrayProfile", "config": max_outbounds_cfg, "name": "Clash"}],
                "now": 100.0
            }),
        );
        assert_eq!(
            st, ELARNI_STATUS_INVALID_ARGUMENT,
            "cap={cap} 1,024-outbound boundary without terminal blackhole must fail closed: {reply}"
        );

        // Finding 6 (caps 0 & 1): previous config selects "one", stored groupOverrides has
        // PROXY -> DIRECT, and refresh removes "one" while offering ["DIRECT", "two"] ->
        // explicit manual DIRECT override MUST be preserved instead of replaced with "two".
        let removed_one_offers_direct = json!({
            "outbounds": [
                socks("two", "two.test", 1082),
                {"tag": "PROXY", "protocol": "blackhole", "settings": {}},
                {"tag": "DIRECT", "protocol": "freedom", "settings": {}}
            ],
            "elarniGroups": [
                {"name": "PROXY", "type": "select", "options": ["DIRECT", "two"], "selected": "two"}
            ],
            "routing": {"rules": [{"type": "field", "network": "tcp,udp", "outboundTag": "PROXY"}]}
        });
        let (st, reply) = call(
            "subscriptionMerge",
            json!({
                "policyGroupImportVersion": cap,
                "previous": [{"id": "n1", "format": "xrayProfile", "config": prev_cfg, "name": "Clash",
                              "groupOverrides": {"PROXY": "DIRECT"}}],
                "imported": [{"format": "xrayProfile", "config": removed_one_offers_direct, "name": "Clash"}],
                "now": 100.0
            }),
        );
        assert_eq!(st, ELARNI_STATUS_OK, "cap={cap} {reply}");
        assert_eq!(
            reply["nodes"][0]["config"]["elarniGroups"][0]["selected"], "DIRECT",
            "cap={cap} valid explicit DIRECT override must be preserved when stale config option is removed: {reply}"
        );

        // Finding 6 symmetry: when old.config defaulted to DIRECT but explicit groupOverrides chose
        // non-Direct "one", removing "one" MUST still block silent switch to DIRECT and pick "two".
        let prev_direct_default = json!({
            "outbounds": [
                socks("one", "one.test", 1081),
                socks("two", "two.test", 1082),
                {"tag": "PROXY", "protocol": "blackhole", "settings": {}},
                {"tag": "DIRECT", "protocol": "freedom", "settings": {}}
            ],
            "elarniGroups": [
                {"name": "PROXY", "type": "select", "options": ["DIRECT", "one"], "selected": "DIRECT"}
            ],
            "routing": {"rules": [{"type": "field", "network": "tcp,udp", "outboundTag": "PROXY"}]}
        });
        let refreshed_direct_default = json!({
            "outbounds": [
                socks("two", "two.test", 1082),
                {"tag": "PROXY", "protocol": "blackhole", "settings": {}},
                {"tag": "DIRECT", "protocol": "freedom", "settings": {}}
            ],
            "elarniGroups": [
                {"name": "PROXY", "type": "select", "options": ["DIRECT", "two"], "selected": "DIRECT"}
            ],
            "routing": {"rules": [{"type": "field", "network": "tcp,udp", "outboundTag": "PROXY"}]}
        });
        let (st, reply) = call(
            "subscriptionMerge",
            json!({
                "policyGroupImportVersion": cap,
                "previous": [{"id": "n1", "format": "xrayProfile", "config": prev_direct_default, "name": "Clash",
                              "groupOverrides": {"PROXY": "one"}}],
                "imported": [{"format": "xrayProfile", "config": refreshed_direct_default, "name": "Clash"}],
                "now": 100.0
            }),
        );
        assert_eq!(st, ELARNI_STATUS_OK, "cap={cap} {reply}");
        assert_eq!(
            reply["nodes"][0]["config"]["elarniGroups"][0]["selected"], "two",
            "cap={cap} prior non-Direct override must still prevent implicit DIRECT fallback: {reply}"
        );

        // R2 Finding 1 (caps 0 & 1): repeated refreshes with retained stale indirect override
        // (`PROXY -> one` where `one` became `freedom` OR a `select -> DIRECT` group) must stay
        // non-Direct on the 2nd (and 3rd) refresh instead of treating the stale override as prior
        // consent to DIRECT.
        for (case_label, refreshed_cfg, expect_selected, expect_proto) in [
            (
                "retargeted freedom with surviving socks",
                json!({
                    "outbounds": [
                        {"tag": "one", "protocol": "freedom", "settings": {}},
                        socks("two", "two.test", 1082),
                        {"tag": "PROXY", "protocol": "blackhole", "settings": {}},
                        {"tag": "DIRECT", "protocol": "freedom", "settings": {}}
                    ],
                    "elarniGroups": [
                        {"name": "PROXY", "type": "select", "options": ["one", "two", "DIRECT"], "selected": "one"}
                    ],
                    "routing": {"rules": [{"type": "field", "network": "tcp,udp", "outboundTag": "PROXY"}]}
                }),
                Some("two"),
                "socks",
            ),
            (
                "retargeted nested select->DIRECT group",
                retargeted_group_cfg.clone(),
                Some("two"),
                "socks",
            ),
            (
                "retargeted freedom-only fails closed to blackhole",
                retargeted_freedom_only.clone(),
                None,
                "blackhole",
            ),
        ] {
            let (st1, reply1) = call(
                "subscriptionMerge",
                json!({
                    "policyGroupImportVersion": cap,
                    "previous": [{"id": "n1", "format": "xrayProfile", "config": prev_cfg, "name": "Clash",
                                  "groupOverrides": {"PROXY": "one"}}],
                    "imported": [{"format": "xrayProfile", "config": refreshed_cfg, "name": "Clash"}],
                    "now": 100.0
                }),
            );
            assert_eq!(st1, ELARNI_STATUS_OK, "cap={cap} {case_label} r1: {reply1}");
            let merged1 = reply1["nodes"][0]["config"]
                .as_object()
                .map(|_| reply1["nodes"][0]["config"].clone())
                .unwrap_or_else(|| refreshed_cfg.clone());
            assert_eq!(
                compiled_proxy_protocol(&merged1, cap),
                expect_proto,
                "cap={cap} {case_label} r1 protocol mismatch: {merged1}"
            );

            // Second identical refresh: callers retain `groupOverrides: {"PROXY": "one"}` on top
            // of the stored `merged1` config.
            let (st2, reply2) = call(
                "subscriptionMerge",
                json!({
                    "policyGroupImportVersion": cap,
                    "previous": [{"id": "n1", "format": "xrayProfile", "config": merged1, "name": "Clash",
                                  "groupOverrides": {"PROXY": "one"}}],
                    "imported": [{"format": "xrayProfile", "config": refreshed_cfg, "name": "Clash"}],
                    "now": 200.0
                }),
            );
            assert_eq!(st2, ELARNI_STATUS_OK, "cap={cap} {case_label} r2: {reply2}");
            let merged2 = reply2["nodes"][0]["config"]
                .as_object()
                .map(|_| reply2["nodes"][0]["config"].clone())
                .unwrap_or_else(|| refreshed_cfg.clone());
            if let Some(expected_sel) = expect_selected {
                let proxy_sel = merged2["elarniGroups"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .find(|g| g["name"] == "PROXY")
                    .and_then(|g| g["selected"].as_str());
                assert_eq!(
                    proxy_sel,
                    Some(expected_sel),
                    "cap={cap} {case_label} r2 must stay on {expected_sel}: {merged2}"
                );
            }
            assert_eq!(
                compiled_proxy_protocol(&merged2, cap),
                expect_proto,
                "cap={cap} {case_label} r2 must not revert to freedom: {merged2}"
            );
        }

        // R2 Finding 1 multi-hop non-Direct override symmetry: when old.config defaulted both
        // PROXY and SUB to DIRECT, but stored overrides chose PROXY -> SUB -> one (socks),
        // removing `one` and defaulting to DIRECT must still keep PROXY non-Direct (`two`).
        let prev_multihop_direct = json!({
            "outbounds": [
                socks("one", "one.test", 1081),
                socks("two", "two.test", 1082),
                {"tag": "SUB", "protocol": "blackhole", "settings": {}},
                {"tag": "PROXY", "protocol": "blackhole", "settings": {}},
                {"tag": "DIRECT", "protocol": "freedom", "settings": {}}
            ],
            "elarniGroups": [
                {"name": "SUB", "type": "select", "options": ["DIRECT", "one"], "selected": "DIRECT"},
                {"name": "PROXY", "type": "select", "options": ["DIRECT", "SUB"], "selected": "DIRECT"}
            ],
            "routing": {"rules": [{"type": "field", "network": "tcp,udp", "outboundTag": "PROXY"}]}
        });
        let (st, reply) = call(
            "subscriptionMerge",
            json!({
                "policyGroupImportVersion": cap,
                "previous": [{"id": "n1", "format": "xrayProfile", "config": prev_multihop_direct, "name": "Clash",
                              "groupOverrides": {"PROXY": "SUB", "SUB": "one"}}],
                "imported": [{"format": "xrayProfile", "config": refreshed_direct_default, "name": "Clash"}],
                "now": 100.0
            }),
        );
        assert_eq!(st, ELARNI_STATUS_OK, "cap={cap} multihop: {reply}");
        assert_eq!(
            reply["nodes"][0]["config"]["elarniGroups"][0]["selected"], "two",
            "cap={cap} multihop non-Direct override must still block silent DIRECT: {reply}"
        );
    }
}
