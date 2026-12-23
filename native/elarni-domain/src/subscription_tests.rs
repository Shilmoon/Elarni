//! The shared subscription cases (stage 0 of the subscription move), run through the FFI the
//! apps call, and the rules they do not cover.
use std::collections::HashSet;

use serde_json::{Value, json};

use crate::ffi::{ELARNI_STATUS_COMPILE_ERROR, ELARNI_STATUS_INVALID_ARGUMENT, ELARNI_STATUS_OK};
use crate::subscription::{
    AppleFailureKind, AppleScheduleState, AppleStepAction, ApprovalEligibilityRequest,
    ManagedScheduleRequest, RefreshHours, SubscriptionError, approval_eligibility,
    managed_refresh_schedule, refresh_hours, valid_fallback_host, valid_refresh_hours,
};
use crate::test_support::{
    WorkClock, assert_golden, ffi as call, ffi_json, ffi_raw, fixture_text, outbound,
};

const SCHEDULE: &str = include_str!("../tests/fixtures/subscription_schedule.json");
const MERGE: &str = include_str!("../tests/fixtures/subscription_merge.json");
const FETCH_OPTIONS_FIXTURE: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/tests/fixtures/subscription_fetch_options.json"
);
const FETCH_OPTIONS_ABOUT: &str = "Golden cases for subscriptionFetchOptions, refreshHours, and \
    fallbackHosts. Regenerate with ELARNI_UPDATE_FIXTURES=1 cargo test -p elarni-domain \
    subscription_fetch_options_fixture.";
const MANAGED_FIXTURE: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/tests/fixtures/managed_refresh_schedule.json"
);
const MANAGED_FIXTURE_ABOUT: &str = "Golden cases for managedRefreshSchedule (v1). Regenerate \
with ELARNI_UPDATE_FIXTURES=1 cargo test -p elarni-domain managed_refresh_schedule_fixture.";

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
    let started = WorkClock::start();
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
    let merge = |request: Value| {
        let started = WorkClock::start();
        let (status, reply) = call("subscriptionMerge", request);
        assert_eq!(status, ELARNI_STATUS_OK);
        (reply, started.elapsed())
    };
    let (_, plain) = merge(json!({"previous": previous, "imported": imported, "now": 1.0}));
    let (reply, replacing) = merge(
        json!({"previous": previous, "imported": imported, "now": 1.0, "selected": "id0",
            "automation": {"enabled": true, "nodeIDs": ids}}),
    );
    assert_eq!(reply["selection"]["action"], "replace");
    let candidates = reply["selection"]["candidates"].as_array().unwrap();
    assert_eq!(candidates.len(), 15_999);
    assert_eq!(candidates[0], json!({"position": 15_998}));
    // Against the same merge without a selection, so a busy machine slows both.
    assert!(replacing < plain * 2, "{replacing:?} against {plain:?}");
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
    let started = WorkClock::start();
    let (status, reply) = call(
        "subscriptionMerge",
        json!({"previous": previous, "imported": imported, "now": 1.0}),
    );
    assert_eq!(status, ELARNI_STATUS_OK);
    assert_eq!(reply["nodes"][0]["previousId"], "id3999");
    assert!(started.elapsed().as_secs() < 5, "{:?}", started.elapsed());
}

/// A provider that switches many groups to DIRECT costs one check of all replacements, not one of
/// each, and no group follows it; also beside a direct outbound that dials through something else.
#[test]
fn many_groups_that_turn_direct_refresh_quickly() {
    let profile = |selected: &str| {
        let server = |tag: &str| {
            json!({
                "tag": tag, "protocol": "trojan",
                "settings": {"address": "a.example", "port": 443, "password": "x"}
            })
        };
        let direct = |tag: &str, dialer: &str| json!({"tag": tag, "protocol": "freedom", "streamSettings": {"sockopt": {"dialerProxy": dialer}}});
        let mut servers = vec![server("a"), direct("D", ""), direct("unused", "a")];
        let options: Vec<String> = (0..300).map(|index| format!("o{index}")).collect();
        for tag in &options {
            servers.push(server(tag));
        }
        let groups: Vec<Value> = (0..300)
            .map(|index| {
                servers.push(json!({"tag": format!("g{index}"), "protocol": "blackhole"}));
                let mut offered = vec!["D", "a"];
                offered.extend(options.iter().map(String::as_str));
                json!({"name": format!("g{index}"), "type": "select", "selected": selected, "options": offered})
            })
            .collect();
        json!({"outbounds": servers, "elarniGroups": groups})
    };
    let before = crate::subscription::COMPILED.get();
    let (status, reply) = call(
        "subscriptionMerge",
        json!({
            "previous": [{"id": "s", "format": "xrayProfile", "config": profile("a"), "name": "S"}],
            "imported": [{"format": "xrayProfile", "config": profile("D"), "name": "S"}],
            "now": 1.0
        }),
    );
    assert_eq!(status, ELARNI_STATUS_OK, "{reply}");
    let compiled = crate::subscription::COMPILED.get() - before;
    assert!((1..10).contains(&compiled), "{compiled} compiled");
    let groups = reply["nodes"][0]["config"]["elarniGroups"]
        .as_array()
        .unwrap();
    assert!(groups.iter().all(|group| group["selected"] == "a"));
}

/// Where the replacements do not work together, each is checked by itself, also in a large profile;
/// and a group keeps the replacement that worked before those after it were made.
#[test]
fn groups_that_turn_direct_are_checked_one_by_one() {
    let server = |tag: &str, dialer: &str| {
        json!({
            "tag": tag, "protocol": "trojan",
            "settings": {"address": "a.example", "port": 443, "password": "x"},
            "streamSettings": {"sockopt": {"dialerProxy": dialer}}
        })
    };
    let direct = |dialer: &str| json!({"tag": "D", "protocol": "freedom", "streamSettings": {"sockopt": {"dialerProxy": dialer}}});
    let refreshed = |outbounds: Vec<Value>, groups: Vec<(String, Vec<&str>)>| -> Vec<Value> {
        let profile = |selected: usize| {
            let mut outbounds = outbounds.clone();
            let mut listed = Vec::new();
            for (name, options) in &groups {
                outbounds.push(json!({"tag": name, "protocol": "blackhole"}));
                let selected = options[selected.min(1) * (options.len() - 1)];
                listed.push(json!({"name": name, "type": "select", "selected": selected, "options": options}));
            }
            json!({"outbounds": outbounds, "elarniGroups": listed, "remarks": "x".repeat(3_500_000)})
        };
        let started = WorkClock::start();
        let (status, reply) = call(
            "subscriptionMerge",
            json!({
                "previous": [{"id": "s", "format": "xrayProfile", "config": profile(1), "name": "S"}],
                "imported": [{"format": "xrayProfile", "config": profile(0), "name": "S"}],
                "now": 1.0
            }),
        );
        assert_eq!(status, ELARNI_STATUS_OK, "{reply}");
        assert!(started.elapsed().as_secs() < 20, "{:?}", started.elapsed());
        let groups = reply["nodes"][0]["config"]["elarniGroups"].as_array();
        let groups = groups.unwrap().iter();
        groups.map(|group| group["selected"].clone()).collect()
    };

    // The first server g0 offers dials through g0.
    let outbounds = vec![server("a", ""), direct(""), server("via", "g0")];
    let mut groups = vec![("g0".to_owned(), vec!["D", "via", "a"])];
    groups.extend((1..40).map(|index| (format!("g{index}"), vec!["D", "a"])));
    assert_eq!(refreshed(outbounds, groups), vec![json!("a"); 40]);

    // `via` fails in g0 only as long as g1 leads to the DIRECT that dials through g0, by itself, in
    // the old spelling, or through a server and a group.
    let old = json!({"tag": "D", "protocol": "freedom", "proxySettings": {"tag": "g0"}});
    for direct in [direct("g0"), old, direct("hop")] {
        let outbounds = vec![
            server("a", ""),
            direct,
            json!({"tag": "E", "protocol": "freedom"}),
            server("via", "g1"),
            server("hop", "g2"),
        ];
        let groups = vec![
            ("g0".to_owned(), vec!["E", "via", "a"]),
            ("g1".to_owned(), vec!["D", "a"]),
            ("g2".to_owned(), vec!["g0", "a"]),
        ];
        let chosen = [json!("a"), json!("a"), json!("g0")];
        assert_eq!(refreshed(outbounds, groups), chosen);
    }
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
        let (status, text) = ffi_raw(request.as_bytes());
        assert_eq!(status, ELARNI_STATUS_OK);
        let text = text.unwrap();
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

/// Example A of the XDNS corpus, a provider XDNS profile: VLESS with TLS over mKCP, whose
/// FinalMask sends through DNS resolvers.
fn xdns() -> Value {
    serde_json::from_str(&crate::xdns_policy_tests::example_a()).unwrap()
}

/// Example A with another UUID: the provider rotated the credential, the transport stayed.
fn xdns_rotated() -> Value {
    let mut config = xdns();
    config["outbounds"][0]["settings"]["vnext"][0]["users"][0]["id"] =
        json!("00000000-0000-4000-8000-000000000002");
    config
}

/// Another XDNS server of the same provider, under another tunnel name.
fn xdns_sibling() -> Value {
    let mut config = xdns();
    config["outbounds"][0]["streamSettings"]["finalmask"]["udp"][0]["settings"]["domains"][0]["names"] =
        json!(["u.example.com"]);
    config
}

/// Example A without its mask: the same server, protocol, network and security, as a plain
/// mKCP server.
fn plain_kcp() -> Value {
    let mut config = xdns();
    config["outbounds"][0]["streamSettings"]
        .as_object_mut()
        .unwrap()
        .remove("finalmask");
    config
}

fn trojan(host: &str) -> Value {
    json!({"outbounds": [{"protocol": "trojan", "tag": "proxy",
        "settings": {"servers": [{"address": host, "port": 443, "password": "p"}]}}]})
}

fn stored(id: &str, name: &str, config: Value) -> Value {
    json!({"id": id, "format": "xrayProfile", "config": config, "name": name})
}

fn fetched(name: &str, config: Value) -> Value {
    json!({"format": "xrayProfile", "config": config, "name": name})
}

fn merge(payload: Value) -> Value {
    let (status, reply) = call("subscriptionMerge", payload);
    assert_eq!(status, ELARNI_STATUS_OK, "{reply}");
    reply
}

/// A server of the same name that does not send through XDNS never continues a selected XDNS
/// server, by name, protocol, network and security or by name alone, however the mask or the
/// stored server is spelled; nor does an XDNS server continue a selected one that does not.
#[test]
fn another_transport_of_the_same_name_does_not_continue_a_server() {
    let mut folded = xdns();
    let stream = folded["outbounds"][0]["streamSettings"]
        .as_object_mut()
        .unwrap();
    let mut mask = stream.remove("finalmask").unwrap();
    mask["UDP"] = mask.as_object_mut().unwrap().remove("udp").unwrap();
    mask["UDP"][0]["type"] = json!("XDNS");
    stream.insert("FinalMask".into(), mask);
    let bare = json!({"id": "x", "format": "xrayOutbound", "config": xdns()["outbounds"][0], "name": "DNS"});
    let bare_profile = stored("x", "DNS", xdns()["outbounds"][0].clone());
    for previous in [
        stored("x", "DNS", xdns()),
        stored("x", "DNS", folded),
        bare,
        bare_profile,
    ] {
        for replacement in [plain_kcp(), trojan("d1.example")] {
            let reply = merge(json!({
                "previous": [previous.clone(), stored("o", "Other", trojan("o.example"))],
                "imported": [fetched("DNS", replacement), fetched("Other", trojan("o.example"))],
                "selected": "x",
                "now": 1.0,
            }));
            assert_eq!(reply["nodes"][0]["previousId"], Value::Null, "{reply}");
            assert_eq!(reply["nodes"][1]["previousId"], "o", "{reply}");
            assert_eq!(
                reply["selection"],
                json!({"action": "replace", "candidates": []}),
                "{reply}"
            );
        }
    }
    // The other way: a plain server's selection does not move to an XDNS one of its name, and
    // no XDNS server takes it over unlisted; the plain servers of the feed still do.
    for previous in [plain_kcp(), trojan("d1.example")] {
        let reply = merge(json!({
            "previous": [stored("p", "DNS", previous)],
            "imported": [fetched("DNS", xdns()), fetched("Other", trojan("o.example"))],
            "selected": "p",
            "now": 1.0,
        }));
        assert_eq!(reply["nodes"][0]["previousId"], Value::Null, "{reply}");
        assert_eq!(
            reply["selection"],
            json!({"action": "replace", "candidates": [{"position": 1}]}),
            "{reply}"
        );
    }
}

/// A refresh that removes the selected XDNS server hands over only to a server recovery's list
/// names, in its order, that is still usable: not hidden, not a Telegram proxy, and of another
/// subscription only where the app says recovery may use it now. With recovery off or nothing
/// listed it hands over to none, and the app ends the connection under its protection.
#[test]
fn a_removed_xdns_selection_goes_only_to_a_listed_server() {
    let tg = json!({"url": "tg://proxy?server=t.example&port=443&secret=ee000000000000000000000000000000"});
    let mut hidden = stored("h", "Hidden", trojan("h.example"));
    hidden["hidden"] = json!(true);
    let previous = json!([
        stored("x", "DNS", xdns()),
        stored("s", "DNS 2", xdns_sibling()),
        stored("c", "Plain", plain_kcp()),
        hidden,
        {"id": "t", "format": "telegram", "config": tg, "name": "Telegram"},
    ]);
    let imported = json!([
        fetched("Hidden", trojan("h.example")),
        {"format": "telegram", "config": tg, "name": "Telegram"},
        fetched("Plain", plain_kcp()),
        fetched("DNS 2", xdns_sibling()),
        fetched("Spare", trojan("spare.example")),
    ]);
    let listed = json!(["x", "h", "t", "gone", "late", "c", "e", "s"]);
    let selection = |automation: Value| {
        let reply = merge(
            json!({"previous": previous, "imported": imported, "selected": "x",
            "automation": automation, "now": 1.0}),
        );
        let ids: Vec<&Value> = reply["nodes"]
            .as_array()
            .unwrap()
            .iter()
            .map(|node| &node["previousId"])
            .collect();
        assert_eq!(
            ids,
            [
                &json!("h"),
                &json!("t"),
                &json!("c"),
                &json!("s"),
                &Value::Null
            ]
        );
        reply["selection"].clone()
    };
    assert_eq!(
        selection(json!({"enabled": true, "nodeIDs": listed, "eligibleElsewhere": ["e"]})),
        json!({"action": "replace", "candidates": [{"position": 2}, {"id": "e"}, {"position": 3}]})
    );
    let none = json!({"action": "replace", "candidates": []});
    assert_eq!(
        selection(json!({"enabled": false, "nodeIDs": listed, "eligibleElsewhere": ["e"]})),
        none
    );
    assert_eq!(selection(json!({"enabled": true, "nodeIDs": []})), none);
    assert_eq!(
        selection(json!({"enabled": true, "nodeIDs": ["h", "t", "late"], "eligibleElsewhere": []})),
        none
    );
}

/// A provider that rotates an XDNS server's credential keeps its ID and selection, even beside a
/// plain server of the same name; the changed config tells the apps to drop what the old one
/// proved. An unchanged XDNS server stays as it was wherever the feed lists it.
#[test]
fn an_xdns_server_keeps_its_id_through_a_rotated_credential() {
    let previous = json!([
        stored("x", "DNS", xdns()),
        stored("o", "Other", trojan("o.example"))
    ]);
    for imported in [
        json!([
            fetched("DNS", xdns_rotated()),
            fetched("Other", trojan("o.example"))
        ]),
        json!([fetched("DNS", plain_kcp()), fetched("DNS", xdns_rotated())]),
    ] {
        let reply =
            merge(json!({"previous": previous, "imported": imported, "selected": "x", "now": 1.0}));
        let rotated = reply["nodes"]
            .as_array()
            .unwrap()
            .iter()
            .find(|node| node["previousId"] == "x")
            .unwrap_or_else(|| panic!("x not continued: {reply}"));
        let position = rotated["position"].as_u64().unwrap() as usize;
        assert_eq!(imported[position]["config"], xdns_rotated(), "{reply}");
        assert_eq!(rotated["unchanged"], false, "{reply}");
        assert_eq!(reply["selection"]["action"], "keep", "{reply}");
    }
    let reply = merge(json!({
        "previous": previous,
        "imported": [fetched("Other", trojan("o.example")), fetched("DNS renamed", xdns())],
        "selected": "x",
        "now": 1.0,
    }));
    assert_eq!(reply["nodes"][1]["previousId"], "x", "{reply}");
    assert_eq!(reply["nodes"][1]["unchanged"], true, "{reply}");
    assert_eq!(reply["selection"]["action"], "keep", "{reply}");
}

/// A feed whose every server the app refused is a failed refresh, which leaves the catalog and
/// the selection alone; a refused XDNS server beside accepted ones is gone, and a plain server
/// of its name does not take over its selection.
#[test]
fn a_refused_feed_changes_nothing_and_a_refused_xdns_server_hands_over_to_none() {
    let refused =
        json!({"format": "xrayProfile", "config": xdns(), "name": "DNS", "refused": true});
    let (status, reply) = call(
        "subscriptionMerge",
        json!({"previous": [stored("x", "DNS", xdns())], "imported": [refused],
            "selected": "x", "now": 1.0}),
    );
    assert_eq!(status, ELARNI_STATUS_COMPILE_ERROR, "{reply}");
    assert_eq!(reply["error"], "every_server_refused");
    let reply = merge(json!({
        "previous": [stored("x", "DNS", xdns())],
        "imported": [refused, fetched("DNS", plain_kcp())],
        "selected": "x",
        "now": 1.0,
    }));
    assert_eq!(reply["nodes"][0]["previousId"], Value::Null, "{reply}");
    assert_eq!(
        reply["selection"],
        json!({"action": "replace", "candidates": []})
    );
    assert_eq!(reply["skipped"]["count"], 1);
}

/// A removed plain selection still goes to recovery's list and then this feed's servers, as
/// before, except that only a listed XDNS server takes it over.
#[test]
fn a_removed_plain_selection_reaches_xdns_only_through_the_list() {
    let previous = json!([
        stored("a", "A", trojan("a.example")),
        stored("x", "DNS", xdns()),
        stored("b", "B", trojan("b.example")),
    ]);
    let imported = json!([fetched("DNS", xdns()), fetched("B", trojan("b.example"))]);
    let selection = |automation: Value| {
        merge(
            json!({"previous": previous, "imported": imported, "selected": "a",
            "automation": automation, "now": 1.0}),
        )["selection"]
            .clone()
    };
    assert_eq!(
        selection(json!({"enabled": false})),
        json!({"action": "replace", "candidates": [{"position": 1}]})
    );
    assert_eq!(
        selection(json!({"enabled": true, "nodeIDs": ["x"]})),
        json!({"action": "replace", "candidates": [{"position": 0}, {"position": 1}]})
    );
}

/// A mask only where the compiler drops it, a provider's own inbound, makes no server one that
/// sends through XDNS: it and a plain server of its name are one server either way round, and
/// fallback treats it as a plain server in both directions.
#[test]
fn a_mask_outside_the_outbounds_does_not_make_a_server_xdns() {
    let mut masked = plain_kcp();
    masked["inbounds"] = json!([{"protocol": "dokodemo-door", "port": 5353, "streamSettings":
        {"finalmask": xdns()["outbounds"][0]["streamSettings"]["finalmask"]}}]);
    for (before, after) in [(masked.clone(), plain_kcp()), (plain_kcp(), masked.clone())] {
        let reply = merge(json!({"previous": [stored("p", "DNS", before)],
            "imported": [fetched("DNS", after)], "selected": "p", "now": 1.0}));
        assert_eq!(reply["nodes"][0]["previousId"], "p", "{reply}");
        assert_eq!(reply["selection"]["action"], "keep", "{reply}");
    }
    for (removed, replacement) in [
        (trojan("a.example"), masked.clone()),
        (masked, trojan("a.example")),
    ] {
        let reply = merge(json!({"previous": [stored("a", "A", removed)],
            "imported": [fetched("B", replacement)], "selected": "a", "now": 1.0}));
        assert_eq!(
            reply["selection"],
            json!({"action": "replace", "candidates": [{"position": 0}]}),
            "{reply}"
        );
    }
}

/// Another XDNS server under a stored one's name, by name, protocol, network and security or by
/// name alone: the feed's sibling under the selected server's name, or another server in place
/// of a backup recovery lists. Neither continues the stored server's ID, selection or listing;
/// the listed backup with a rotated credential still takes over.
#[test]
fn another_xdns_server_of_the_same_name_does_not_continue_one() {
    let mut unrelated = xdns_sibling();
    unrelated["outbounds"][0]["settings"]["vnext"][0]["address"] = json!("192.0.2.99");
    unrelated["outbounds"][0]["streamSettings"]["security"] = json!("none");
    let mut other_resolver = xdns_sibling();
    other_resolver["outbounds"][0]["streamSettings"]["finalmask"]["udp"][0]["settings"]["resolvers"]
        [0]["addrs"] = json!(["udp://198.51.100.53:53"]);
    for other in [xdns_sibling(), other_resolver.clone(), unrelated.clone()] {
        let reply = merge(json!({"previous": [stored("x", "DNS", xdns())],
            "imported": [fetched("DNS", other)], "selected": "x", "now": 1.0}));
        assert_eq!(reply["nodes"][0]["previousId"], Value::Null, "{reply}");
        assert_eq!(
            reply["selection"],
            json!({"action": "replace", "candidates": []}),
            "{reply}"
        );
    }
    let mut rotated = xdns_sibling();
    rotated["outbounds"][0]["settings"]["vnext"][0]["users"][0]["id"] =
        json!("00000000-0000-4000-8000-000000000003");
    for (backup, id, candidates) in [
        (other_resolver, Value::Null, json!([])),
        (unrelated, Value::Null, json!([])),
        (rotated, json!("b"), json!([{"position": 0}])),
    ] {
        let reply = merge(json!({
            "previous": [stored("x", "DNS", xdns()), stored("b", "Backup", xdns_sibling())],
            "imported": [fetched("Backup", backup)],
            "selected": "x",
            "automation": {"enabled": true, "nodeIDs": ["b"]},
            "now": 1.0,
        }));
        assert_eq!(reply["nodes"][0]["previousId"], id, "{reply}");
        assert_eq!(
            reply["selection"],
            json!({"action": "replace", "candidates": candidates}),
            "{reply}"
        );
    }
}

/// In a feed with an XDNS member, a listed conventional backup keeps its ID and handover
/// permission only for the same server and transport: neither an unrelated VLESS WebSocket (by
/// name alone) nor a different Trojan server (by name, protocol, network and security) inherits
/// it, with or without another listed backup behind it; rotating its credential still does, and
/// ordinary-only feeds keep pairing by both weak stages.
#[test]
fn a_conventional_backup_for_xdns_keeps_its_identity_across_weak_stages() {
    let trojan_tls = |host: &str, password: &str| {
        json!({"outbounds": [{"protocol": "trojan", "tag": "proxy",
            "settings": {"servers": [{"address": host, "port": 443, "password": password}]},
            "streamSettings": {"network": "tcp", "security": "tls", "tlsSettings": {"serverName": host}}}]})
    };
    let vless_ws = |host: &str| {
        json!({"outbounds": [{"protocol": "vless", "tag": "proxy",
            "settings": {"vnext": [{"address": host, "port": 443,
                "users": [{"id": "00000000-0000-4000-8000-000000000009", "encryption": "none"}]}]},
            "streamSettings": {"network": "ws", "security": "tls",
                "tlsSettings": {"serverName": host}, "wsSettings": {"path": "/ws"}}}]})
    };
    let check = |reply: &Value, id: Value, candidates: Value| {
        assert_eq!(reply["nodes"][0]["previousId"], id, "{reply}");
        assert_eq!(
            reply["selection"],
            json!({"action": "replace", "candidates": candidates}),
            "{reply}"
        );
    };
    let backup = trojan_tls("b.example", "p1");
    let spare = trojan_tls("c.example", "p1");
    let unrelated = [vless_ws("v.example"), trojan_tls("other.example", "p1")];
    for name in ["DNS", "Backup"] {
        for replacement in &unrelated {
            for behind in [false, true] {
                let mut previous = vec![
                    stored("x", "DNS", xdns()),
                    stored("b", name, backup.clone()),
                ];
                let mut imported = vec![fetched(name, replacement.clone())];
                if behind {
                    previous.push(stored("c", "Spare", spare.clone()));
                    imported.push(fetched("Spare", spare.clone()));
                }
                let listed = if behind {
                    json!(["b", "c", "e"])
                } else {
                    json!(["b"])
                };
                let want = if behind {
                    json!([{"position": 1}, {"id": "e"}])
                } else {
                    json!([])
                };
                let reply = merge(json!({
                    "previous": previous, "imported": imported, "selected": "x",
                    "automation": {"enabled": true, "nodeIDs": listed, "eligibleElsewhere": ["e"]},
                    "now": 1.0,
                }));
                check(&reply, Value::Null, want);
            }
        }
    }
    let bare = json!({"id": "b", "format": "xrayOutbound", "config": backup["outbounds"][0], "name": "DNS"});
    for old_backup in [stored("b", "DNS", backup.clone()), bare] {
        let reply = merge(json!({
            "previous": [stored("x", "DNS", xdns()), old_backup],
            "imported": [fetched("DNS", trojan_tls("b.example", "p2"))],
            "selected": "x",
            "automation": {"enabled": true, "nodeIDs": ["b"]},
            "now": 1.0,
        }));
        assert_eq!(reply["nodes"][0]["unchanged"], false, "{reply}");
        check(&reply, json!("b"), json!([{"position": 0}]));
    }
    for replacement in &unrelated {
        let reply = merge(json!({
            "previous": [stored("a", "Other", spare.clone()), stored("b", "DNS", backup.clone())],
            "imported": [fetched("DNS", replacement.clone())],
            "selected": "a",
            "automation": {"enabled": true, "nodeIDs": ["b"]},
            "now": 1.0,
        }));
        check(&reply, json!("b"), json!([{"position": 0}]));
    }
}

/// A server stored before a restore that did not bring its Keychain item back (Apple): its config
/// is gone, and the app's stored fact says it sent through XDNS.
fn lost_xdns(id: &str, name: &str) -> Value {
    json!({"id": id, "format": "xrayProfile", "config": {}, "name": name, "xdns": true})
}

/// A selected XDNS server whose config is lost does not hand its ID or selection to a server of
/// its name that does not send through XDNS, and a refresh that leaves it out hands over only to
/// a server recovery's list names.
#[test]
fn a_lost_xdns_server_keeps_apart_from_other_transports() {
    for replacement in [plain_kcp(), trojan("d1.example")] {
        let reply = merge(json!({
            "previous": [lost_xdns("x", "DNS"), stored("o", "Other", trojan("o.example"))],
            "imported": [fetched("DNS", replacement), fetched("Other", trojan("o.example"))],
            "selected": "x",
            "now": 1.0,
        }));
        assert_eq!(reply["nodes"][0]["previousId"], Value::Null, "{reply}");
        assert_eq!(reply["nodes"][1]["previousId"], "o", "{reply}");
        assert_eq!(
            reply["selection"],
            json!({"action": "replace", "candidates": []}),
            "{reply}"
        );
    }
    let previous = json!([
        lost_xdns("x", "DNS"),
        stored("s", "DNS 2", xdns_sibling()),
        stored("c", "Plain", plain_kcp()),
    ]);
    let imported = json!([
        fetched("Plain", plain_kcp()),
        fetched("DNS 2", xdns_sibling()),
        fetched("Spare", trojan("spare.example")),
    ]);
    let selection = |automation: Value| {
        merge(
            json!({"previous": previous, "imported": imported, "selected": "x",
            "automation": automation, "now": 1.0}),
        )["selection"]
            .clone()
    };
    let none = json!({"action": "replace", "candidates": []});
    assert_eq!(selection(json!({"enabled": false})), none);
    assert_eq!(selection(json!({"enabled": true, "nodeIDs": []})), none);
    // The backups the user allowed still take over, in the list's order.
    assert_eq!(
        selection(json!({"enabled": true, "nodeIDs": ["e", "s"], "eligibleElsewhere": ["e"]})),
        json!({"action": "replace", "candidates": [{"id": "e"}, {"position": 1}]})
    );
}

/// A lost secret leaves no server identity to compare, even with one XDNS namesake.
#[test]
fn an_xdns_name_alone_cannot_restore_selection_or_backup_consent() {
    let reply = merge(json!({
        "previous": [lost_xdns("x", "DNS")],
        "imported": [fetched("DNS", plain_kcp()), fetched("DNS", xdns_rotated())],
        "selected": "x",
        "now": 1.0,
    }));
    assert_eq!(reply["nodes"][0]["previousId"], Value::Null, "{reply}");
    assert_eq!(reply["nodes"][1]["previousId"], Value::Null, "{reply}");
    assert_eq!(reply["nodes"][1]["unchanged"], false, "{reply}");
    let none = json!({"action": "replace", "candidates": []});
    assert_eq!(reply["selection"], none, "{reply}");
    let backup = merge(json!({
        "previous": [stored("a", "Active", xdns()), lost_xdns("b", "Backup")],
        "imported": [fetched("Backup", xdns_sibling())],
        "automation": {"enabled": true, "nodeIDs": ["b"]},
        "selected": "a",
        "now": 1.0,
    }));
    assert_eq!(backup["nodes"][0]["previousId"], Value::Null, "{backup}");
    assert_eq!(backup["selection"], none, "{backup}");
    let reply = merge(json!({
        "previous": [lost_xdns("x", "DNS")],
        "imported": [fetched("DNS", xdns()), fetched("DNS", xdns_sibling())],
        "selected": "x",
        "now": 1.0,
    }));
    assert_eq!(reply["nodes"][0]["previousId"], Value::Null, "{reply}");
    assert_eq!(reply["nodes"][1]["previousId"], Value::Null, "{reply}");
    assert_eq!(
        reply["selection"],
        json!({"action": "replace", "candidates": []}),
        "{reply}"
    );
}

/// Without the fact a lost server pairs by name as before; a config the app could read decides
/// over a fact that says otherwise.
#[test]
fn the_xdns_fact_counts_only_for_a_lost_config() {
    let mut unmarked = lost_xdns("p", "DNS");
    unmarked.as_object_mut().unwrap().remove("xdns");
    let mut unset = lost_xdns("p", "DNS");
    unset["xdns"] = json!(false);
    let mut marked_plain = stored("p", "DNS", plain_kcp());
    marked_plain["xdns"] = json!(true);
    for previous in [unmarked, unset, marked_plain] {
        let reply = merge(json!({
            "previous": [previous],
            "imported": [fetched("DNS", trojan("d1.example"))],
            "selected": "p",
            "now": 1.0,
        }));
        assert_eq!(reply["nodes"][0]["previousId"], "p", "{reply}");
        assert_eq!(reply["selection"]["action"], "keep", "{reply}");
    }
    let mut unmarked_xdns = stored("x", "DNS", xdns());
    unmarked_xdns["xdns"] = json!(false);
    let reply = merge(json!({
        "previous": [unmarked_xdns],
        "imported": [fetched("DNS", trojan("d1.example"))],
        "selected": "x",
        "now": 1.0,
    }));
    assert_eq!(reply["nodes"][0]["previousId"], Value::Null, "{reply}");
    assert_eq!(
        reply["selection"],
        json!({"action": "replace", "candidates": []}),
        "{reply}"
    );
}

fn reserve_server(index: usize) -> Value {
    json!({"outbounds": [{"protocol": "trojan", "settings": {"servers": [{"address": format!("r{index}.example"), "port": 443, "password": "p"}]}}]})
}

fn reserve_imported(count: usize) -> Vec<Value> {
    (0..count)
        .map(|index| json!({"format": "xrayProfile", "config": reserve_server(index), "name": format!("S{index}")}))
        .collect()
}

fn reserve_previous(count: usize) -> Vec<Value> {
    (0..count)
        .map(|index| json!({"id": format!("id{index}"), "format": "xrayProfile", "config": reserve_server(index), "name": format!("S{index}")}))
        .collect()
}

/// A provider's reserve policy names feed positions; the merge answers them as positions of the
/// servers the app kept, and drops the whole group when one of them is refused or hidden.
#[test]
fn a_reserve_policy_follows_the_kept_servers() {
    let (status, reply) = call(
        "subscriptionMerge",
        json!({"imported": reserve_imported(5), "now": 1.0,
            "reserve": {"primary": [1, 3], "reserve": [4]}}),
    );
    assert_eq!(status, ELARNI_STATUS_OK, "{reply}");
    assert_eq!(reply["reserve"], json!({"primary": [1, 3], "reserve": [4]}));
    // A refused server before the group moves its positions.
    let mut imported = reserve_imported(5);
    imported[0]["refused"] = json!(true);
    let (_, reply) = call(
        "subscriptionMerge",
        json!({"imported": imported, "now": 1.0, "reserve": {"primary": [1, 3], "reserve": [4]}}),
    );
    assert_eq!(reply["reserve"], json!({"primary": [0, 2], "reserve": [3]}));
    // A refused member ends the group, and a feed without a policy leaves none.
    let mut imported = reserve_imported(5);
    imported[4]["refused"] = json!(true);
    for payload in [
        json!({"imported": imported, "now": 1.0, "reserve": {"primary": [1], "reserve": [4]}}),
        json!({"imported": reserve_imported(5), "now": 1.0}),
        json!({"imported": reserve_imported(5), "now": 1.0, "reserve": {"primary": [1], "reserve": [9]}}),
        json!({"imported": reserve_imported(5), "now": 1.0, "reserve": {"primary": [1], "reserve": [1]}}),
        json!({"imported": reserve_imported(5), "now": 1.0, "reserve": {"primary": [], "reserve": [1]}}),
        json!({"imported": reserve_imported(5), "now": 1.0, "reserve": {"primary": [0, 1, 2, 3], "reserve": [4]}}),
    ] {
        let (status, reply) = call("subscriptionMerge", payload);
        assert_eq!(status, ELARNI_STATUS_OK, "{reply}");
        assert!(reply.get("reserve").is_none(), "{reply}");
    }
    // A server the user hid cannot be part of the group.
    let mut previous = reserve_previous(5);
    previous[4]["hidden"] = json!(true);
    let (_, reply) = call(
        "subscriptionMerge",
        json!({"previous": previous, "imported": reserve_imported(5), "now": 1.0,
            "reserve": {"primary": [1], "reserve": [4]}}),
    );
    assert!(reply.get("reserve").is_none(), "{reply}");
    // A Telegram proxy cannot carry the tunnel.
    let mut imported = reserve_imported(5);
    imported[4] = json!({"format": "telegram", "config": {"url": "tg://proxy?server=t.example"}, "name": "T"});
    let (_, reply) = call(
        "subscriptionMerge",
        json!({"imported": imported, "now": 1.0, "reserve": {"primary": [1], "reserve": [4]}}),
    );
    assert!(reply.get("reserve").is_none(), "{reply}");
}

#[test]
fn an_empty_import_selects_the_automatic_entry_even_when_a_reserve_is_first() {
    let mut imported = reserve_imported(5);
    imported[1]["refused"] = json!(true);
    let mut request = json!({
        "imported": imported, "now": 1.0, "explicitImport": true,
        "reserve": {"primary": [4, 2], "reserve": [0]}
    });
    let selection = |request: &Value| {
        let (status, reply) = call("subscriptionMerge", request.clone());
        assert_eq!(status, ELARNI_STATUS_OK, "{reply}");
        reply["selection"].clone()
    };
    // The automatic entry is fourth among the servers actually kept.
    assert_eq!(
        selection(&request),
        json!({"action": "select", "candidates": [{"position": 3}]})
    );
    request["explicitImport"] = json!(false);
    assert_eq!(selection(&request)["action"], "keep");
    request["explicitImport"] = json!(true);
    request["selected"] = json!("another-subscription");
    assert_eq!(selection(&request)["action"], "keep");
    request["selected"] = Value::Null;
    request["automation"] = json!({"enabled": true, "nodeIDs": ["mine"]});
    let ordinary = json!({"action": "select", "candidates": [{"position": 0}]});
    assert_eq!(selection(&request), ordinary);
    request["automation"]["enabled"] = json!(false);
    request["reserve"]["primary"] = json!([1]);
    assert_eq!(selection(&request), ordinary);
}

/// A selected automatic entry follows the provider's new entry; any other selection stays.
#[test]
fn a_selected_anchor_follows_the_new_anchor() {
    let payload = |selected: &str, enabled: bool, reserve: Value| {
        json!({"previous": reserve_previous(5), "imported": reserve_imported(5), "now": 1.0,
            "selected": selected, "previousAnchor": "id0", "reserve": reserve,
            "automation": {"enabled": enabled, "nodeIDs": ["id0", "id2"]}})
    };
    let moved = json!({"primary": [2, 0], "reserve": [4]});
    let (status, reply) = call("subscriptionMerge", payload("id0", false, moved.clone()));
    assert_eq!(status, ELARNI_STATUS_OK, "{reply}");
    assert_eq!(
        reply["selection"],
        json!({"action": "anchor", "candidates": [{"position": 2}]})
    );
    // The same anchor, a manual selection, the user's own recovery or a policy that is gone keep it.
    for (selected, enabled, reserve) in [
        ("id0", false, json!({"primary": [0, 2], "reserve": [4]})),
        ("id1", false, moved.clone()),
        ("id0", true, moved.clone()),
        ("id0", false, Value::Null),
    ] {
        let (_, reply) = call("subscriptionMerge", payload(selected, enabled, reserve));
        assert_eq!(reply["selection"]["action"], "keep", "{reply}");
    }
    // The old anchor is gone: the group's new anchor comes first in the usual handover.
    let mut imported = reserve_imported(5);
    imported.remove(0);
    let (_, reply) = call(
        "subscriptionMerge",
        json!({"previous": reserve_previous(5), "imported": imported, "now": 1.0,
            "selected": "id0", "previousAnchor": "id0", "reserve": {"primary": [2], "reserve": [3]}}),
    );
    assert_eq!(reply["selection"]["action"], "replace", "{reply}");
    assert_eq!(reply["selection"]["candidates"][0], json!({"position": 2}));
}

/// The provider's automatic entry carries no selection across XDNS: an XDNS server it had chosen
/// stays selected while it stays, and removed, or with its config lost, goes to no server the
/// recovery list does not name, whatever the new entry is.
#[test]
fn a_provider_anchor_does_not_carry_a_selection_across_xdns() {
    let plain = |host: &str| json!({"outbounds": [{"protocol": "trojan", "settings": {"servers": [{"address": host, "port": 443, "password": "p"}]}}]});
    let selection = |previous: Value, imported: Value, reserve: Value| {
        let (status, reply) = call(
            "subscriptionMerge",
            json!({"previous": previous, "imported": imported, "now": 1.0, "selected": "x",
                "previousAnchor": "x", "reserve": reserve, "automation": {"enabled": false}}),
        );
        assert_eq!(status, ELARNI_STATUS_OK, "{reply}");
        assert!(reply.get("reserve").is_some(), "{reply}");
        reply["selection"].clone()
    };
    let others = [
        stored("a", "A", plain("a.example")),
        stored("r", "R", plain("r.example")),
    ];
    let stays = json!([
        fetched("DNS", xdns()),
        fetched("A", plain("a.example")),
        fetched("R", plain("r.example"))
    ]);
    let gone = json!([
        fetched("A", plain("a.example")),
        fetched("R", plain("r.example"))
    ]);
    assert_eq!(
        selection(
            json!([stored("x", "DNS", xdns()), others[0], others[1]]),
            stays,
            json!({"primary": [1], "reserve": [2]})
        )["action"],
        "keep"
    );
    let none = json!({"action": "replace", "candidates": []});
    for x in [stored("x", "DNS", xdns()), lost_xdns("x", "DNS")] {
        assert_eq!(
            selection(
                json!([x, others[0], others[1]]),
                gone.clone(),
                json!({"primary": [0], "reserve": [1]})
            ),
            none
        );
    }
}

/// A member whose own profile cannot stand in a failover group (its rules choose among its
/// servers, or it dials through another outbound) refuses the policy before any selection
/// follows it; the servers stay, and a selected old anchor stays selected.
#[test]
fn a_reserve_member_that_cannot_join_failover_refuses_the_policy() {
    let chooser = json!({"outbounds": [
        {"tag": "proxy", "protocol": "trojan", "settings": {"servers": [{"address": "c1.example", "port": 443, "password": "p"}]}},
        {"tag": "other", "protocol": "trojan", "settings": {"servers": [{"address": "c2.example", "port": 443, "password": "p"}]}}],
        "routing": {"rules": [{"type": "field", "domain": ["full:x.example"], "outboundTag": "other"}]}});
    let chained = json!({"outbounds": [
        {"tag": "proxy", "protocol": "trojan", "settings": {"servers": [{"address": "d1.example", "port": 443, "password": "p"}]},
            "streamSettings": {"sockopt": {"dialerProxy": "hop"}}},
        {"tag": "hop", "protocol": "trojan", "settings": {"servers": [{"address": "d2.example", "port": 443, "password": "p"}]}}]});
    let mut implicit = chooser.clone();
    for outbound in implicit["outbounds"].as_array_mut().unwrap() {
        outbound.as_object_mut().unwrap().remove("tag");
    }
    implicit["routing"]["rules"][0]["outboundTag"] = json!("provider-1");
    for (place, config) in [(2, chooser), (2, implicit), (4, chained)] {
        let mut imported = reserve_imported(5);
        imported[place]["config"] = config;
        let (status, reply) = call(
            "subscriptionMerge",
            json!({"previous": reserve_previous(5), "imported": imported, "now": 1.0,
                "selected": "id0", "previousAnchor": "id0",
                "reserve": {"primary": [2, 0], "reserve": [4]}}),
        );
        assert_eq!(status, ELARNI_STATUS_OK, "{reply}");
        assert!(reply.get("reserve").is_none(), "{reply}");
        assert_eq!(reply["selection"]["action"], "keep", "{reply}");
        assert_eq!(reply["nodes"].as_array().unwrap().len(), 5, "{reply}");
    }
}

#[test]
fn subscription_fetch_options_fixture() {
    let max_host = format!(
        "{}.{}.{}.{}",
        "a".repeat(63),
        "b".repeat(63),
        "c".repeat(63),
        "d".repeat(61)
    );
    let over_max_host = format!("{max_host}e");
    assert_eq!(max_host.len(), 253);
    assert_eq!(over_max_host.len(), 254);

    let refresh_hours_cases: Vec<Value> = [
        ("1", true),
        ("2", true),
        ("9", true),
        ("10", true),
        ("99", true),
        ("100", true),
        ("159", true),
        ("160", true),
        ("168", true),
        ("", false),
        ("0", false),
        ("00", false),
        ("01", false),
        ("09", false),
        ("012", false),
        ("169", false),
        ("999", false),
        ("-1", false),
        ("+1", false),
        ("1.5", false),
        ("2h", false),
        (" 2", false),
        ("2 ", false),
        ("soon", false),
    ]
    .into_iter()
    .map(|(value, expected)| {
        assert_eq!(
            valid_refresh_hours(value),
            expected,
            "refreshHours {value:?}"
        );
        json!({"value": value, "valid": expected})
    })
    .collect();

    let fallback_host_cases: Vec<Value> = [
        ("mirror.example", true),
        ("Mirror.Example", true),
        ("sub-1.mirror.example", true),
        ("localhost", true),
        ("127.0.0.1", true),
        ("192.0.2.1", true),
        ("[::1]", true),
        ("[2001:db8::1]", true),
        ("[2001:DB8::1]", true),
        ("[::ffff:192.0.2.1]", true),
        ("127.0.0.1.", true),
        ("a..b", true),
        ("-bad.example", true),
        (max_host.as_str(), true),
        ("", false),
        (" ", false),
        (" mirror.example", false),
        ("mirror.example ", false),
        ("mirror.example:443", false),
        ("mirror.example:8443", false),
        ("[::1]:443", false),
        ("[::1]:8443", false),
        ("::1", false),
        ("2001:db8::1", false),
        ("[]", false),
        ("[not-ip]", false),
        ("[::1", false),
        ("::1]", false),
        ("[::1][::2]", false),
        ("https://mirror.example", false),
        ("mirror.example/feed", false),
        ("mirror.example?a=1", false),
        ("mirror.example#frag", false),
        ("user@mirror.example", false),
        ("foo_bar.example", false),
        ("m\u{00fc}nchen.example", false),
        ("foo:bar", false),
        (":443", false),
        (over_max_host.as_str(), false),
    ]
    .into_iter()
    .map(|(host, expected)| {
        assert_eq!(valid_fallback_host(host), expected, "fallbackHost {host:?}");
        json!({"host": host, "valid": expected})
    })
    .collect();

    let eight_hosts: Vec<String> = (1..=8).map(|i| format!("mirror{i}.example")).collect();
    let nine_hosts: Vec<String> = (1..=9).map(|i| format!("mirror{i}.example")).collect();
    let nine_with_dupes = [
        "a.example",
        "b.example",
        "a.example",
        "c.example",
        "d.example",
        "e.example",
        "f.example",
        "g.example",
        "a.example",
    ];
    let desktop = |options: Value| json!({"options": options, "requireFallbackHosts": false, "deduplicateFallbackHosts": true});
    let apple = |options: Value| json!({"options": options, "requireFallbackHosts": true, "deduplicateFallbackHosts": false});
    let android = |options: Value, hosts: Value| json!({"options": options, "fallbackHosts": hosts, "requireFallbackHosts": false, "deduplicateFallbackHosts": false});

    let raw_cases: Vec<(&str, Value)> = vec![
        (
            "desktop: missing override and omitted fallbackHosts",
            desktop(json!({})),
        ),
        (
            "desktop: explicit null fallbackHosts defaults to empty",
            desktop(json!({"fallbackHosts": null})),
        ),
        (
            "desktop: all fields with refreshHours 1 and dedup order preserved",
            desktop(json!({
                "fallbackHosts": ["b.example", "127.0.0.1", "b.example", "[::1]", "127.0.0.1"],
                "userAgent": "ElarniTest/1.0",
                "connectAddress": "192.0.2.10",
                "httpHost": "cdn.example",
                "fragmentLength": "10-20",
                "fragmentInterval": "5-10",
                "refreshHours": "1"
            })),
        ),
        (
            "desktop: refreshHours upper bound 168",
            desktop(json!({"fallbackHosts": [], "refreshHours": "168"})),
        ),
        (
            "desktop: 8 valid hosts accepted",
            desktop(json!({"fallbackHosts": eight_hosts})),
        ),
        (
            "desktop: 9 hosts rejected before deduplication",
            desktop(json!({"fallbackHosts": nine_with_dupes})),
        ),
        (
            "desktop: leading zero refreshHours 01 rejected",
            desktop(json!({"fallbackHosts": [], "refreshHours": "01"})),
        ),
        (
            "desktop: leading zero refreshHours 012 rejected",
            desktop(json!({"fallbackHosts": [], "refreshHours": "012"})),
        ),
        (
            "desktop: refreshHours 0 rejected",
            desktop(json!({"fallbackHosts": [], "refreshHours": "0"})),
        ),
        (
            "desktop: refreshHours 169 rejected",
            desktop(json!({"fallbackHosts": [], "refreshHours": "169"})),
        ),
        (
            "desktop: whitespace refreshHours rejected",
            desktop(json!({"fallbackHosts": [], "refreshHours": " 2"})),
        ),
        (
            "desktop: non-string refreshHours rejected",
            desktop(json!({"fallbackHosts": [], "refreshHours": 2})),
        ),
        (
            "desktop: null refreshHours rejected",
            desktop(json!({"fallbackHosts": [], "refreshHours": null})),
        ),
        (
            "desktop: non-string transport option rejected",
            desktop(json!({"fallbackHosts": [], "userAgent": 123})),
        ),
        (
            "desktop: unknown option key rejected",
            desktop(json!({"fallbackHosts": [], "unknown": "x"})),
        ),
        (
            "desktop: non-array fallbackHosts rejected",
            desktop(json!({"fallbackHosts": "mirror.example"})),
        ),
        (
            "desktop: non-string fallbackHost entry rejected",
            desktop(json!({"fallbackHosts": ["mirror.example", 42]})),
        ),
        (
            "desktop: fallbackHost with default port 443 rejected",
            desktop(json!({"fallbackHosts": ["mirror.example:443"]})),
        ),
        (
            "desktop: fallbackHost unbracketed IPv6 rejected",
            desktop(json!({"fallbackHosts": ["::1"]})),
        ),
        (
            "apple: missing fallbackHosts rejected when required",
            apple(json!({"refreshHours": "6"})),
        ),
        (
            "apple: null fallbackHosts rejected when required",
            apple(json!({"fallbackHosts": null})),
        ),
        (
            "apple: missing override with empty fallbackHosts accepted",
            apple(json!({"fallbackHosts": []})),
        ),
        (
            "apple: duplicates kept in order when deduplicate is false",
            apple(
                json!({"fallbackHosts": ["b.example", "a.example", "b.example"], "refreshHours": "12"}),
            ),
        ),
        (
            "apple: 9 hosts rejected",
            apple(json!({"fallbackHosts": nine_hosts})),
        ),
        (
            "apple: invalid fallback host rejected",
            apple(json!({"fallbackHosts": ["https://mirror.example"]})),
        ),
        (
            "android: separate fallbackHosts accepted with missing override",
            android(
                json!({"userAgent": "Synthetic/1.0"}),
                json!(["mirror.example", "[2001:db8::1]"]),
            ),
        ),
        (
            "android: separate fallbackHosts with 8 hosts and refreshHours 168",
            android(json!({"refreshHours": "168"}), json!(eight_hosts)),
        ),
        (
            "android: separate fallbackHosts with 9 hosts rejected as tooManyFallbackHosts",
            android(json!({}), json!(nine_hosts)),
        ),
        (
            "android: separate fallbackHosts with invalid host rejected as invalidFallbackHost",
            android(json!({}), json!(["[::1]:443"])),
        ),
        (
            "android: fallbackHosts inside options rejected when separate fallbackHosts sent",
            android(json!({"fallbackHosts": ["a.example"]}), json!([])),
        ),
        (
            "android: invalid refreshHours wins over invalid fallbackHosts",
            android(json!({"refreshHours": "0"}), json!(nine_hosts)),
        ),
        (
            "android: empty refreshHours rejected",
            android(json!({"refreshHours": ""}), json!([])),
        ),
        (
            "android: unknown option key rejected",
            android(json!({"customRefresh": "true"}), json!([])),
        ),
    ];

    let mut expected_cases = Vec::with_capacity(raw_cases.len());
    for (name, payload) in raw_cases {
        let (status, response) = call("subscriptionFetchOptions", payload.clone());
        assert_eq!(status, ELARNI_STATUS_OK, "{name}: {response}");
        assert_eq!(response["schemaVersion"], 1, "{name}: {response}");
        expected_cases.push(json!({
            "name": name,
            "payload": payload,
            "response": response,
        }));
    }

    let expected_text = fixture_text(
        &[("about", json!(FETCH_OPTIONS_ABOUT))],
        &[
            ("refreshHoursCases", &refresh_hours_cases),
            ("fallbackHostCases", &fallback_host_cases),
            ("cases", &expected_cases),
        ],
        1,
    );
    assert_golden(
        FETCH_OPTIONS_FIXTURE,
        &expected_text,
        "subscription_fetch_options_fixture",
        |case| call("subscriptionFetchOptions", case["payload"].clone()),
    );
}

#[test]
fn subscription_fetch_options_malformed_requests_and_boundaries() {
    for hours in 0u16..=1000 {
        let text = hours.to_string();
        assert_eq!(
            valid_refresh_hours(&text),
            (1..=168).contains(&hours),
            "{text}"
        );
    }
    for host in ["mirror.example:", "[::1]:", "bad]host", "bad[host"] {
        assert!(!valid_fallback_host(host), "{host}");
    }
    for payload in [
        // Positional JSON arrays must be rejected rather than deserialized into struct fields.
        json!([{}, null, false, false]),
        json!([]),
        json!(null),
        json!("options"),
        json!(123),
        json!({}),
        json!({"options": []}),
        json!({"options": null}),
        json!({"options": "bad"}),
        json!({"options": {}, "extra": true}),
        json!({"options": {}, "requireFallbackHosts": "true"}),
        json!({"options": {}, "deduplicateFallbackHosts": 1}),
    ] {
        let (status, reply) = call("subscriptionFetchOptions", payload.clone());
        assert_eq!(status, ELARNI_STATUS_INVALID_ARGUMENT, "{payload}: {reply}");
    }
    // Explicit `fallbackHosts: null` still counts as supplying the separate field and must not
    // silently bypass duplicate-field rejection when `options.fallbackHosts` is also present.
    for require in [true, false] {
        let (status, reply) = call(
            "subscriptionFetchOptions",
            json!({
                "options": {"fallbackHosts": ["a.example"]},
                "fallbackHosts": null,
                "requireFallbackHosts": require,
            }),
        );
        assert_eq!(status, ELARNI_STATUS_OK, "{reply}");
        assert_eq!(reply["ok"], false, "{reply}");
        assert_eq!(reply["issue"], "unknownField", "{reply}");
    }
    // Standalone separate `fallbackHosts: null` keeps required vs optional behavior.
    let (status, required_null) = call(
        "subscriptionFetchOptions",
        json!({"options": {}, "fallbackHosts": null, "requireFallbackHosts": true}),
    );
    assert_eq!(status, ELARNI_STATUS_OK, "{required_null}");
    assert_eq!(required_null["ok"], false, "{required_null}");
    assert_eq!(
        required_null["issue"], "missingFallbackHosts",
        "{required_null}"
    );
    let (status, optional_null) = call(
        "subscriptionFetchOptions",
        json!({"options": {}, "fallbackHosts": null, "requireFallbackHosts": false}),
    );
    assert_eq!(status, ELARNI_STATUS_OK, "{optional_null}");
    assert_eq!(optional_null["ok"], true, "{optional_null}");
    assert_eq!(optional_null["fallbackHosts"], json!([]), "{optional_null}");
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
        "eligibility",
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
        assert_eq!(nodes[idx]["eligibility"], "eligible", "idx {idx}");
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
    assert_eq!(reply["code"], "policy_runtime_unsupported");
    assert_eq!(reply["policyVersionMin"], 1);
    assert_eq!(reply["policyVersionMax"], 1);

    let (status, reply) = call(
        "subscriptionMerge",
        json!({"policyVersion": null, "imported": [], "now": 1.0}),
    );
    assert_eq!(status, ELARNI_STATUS_INVALID_ARGUMENT, "{reply}");
}

fn managed_fixture_cases() -> Vec<(String, Value)> {
    // Each row is [name, payload]; times are anchored at 2026-01-01T00:00:00Z (1767225600.0).
    const CASES: &str = r#"[
        ["retryDelay cap: failures 0 treated as 1 -> 60 s", {"op":"retryDelay","failures":0,"mode":"cap"}],
        ["retryDelay cap: omitted mode defaults to cap -> 60 s", {"op":"retryDelay","failures":1}],
        ["retryDelay cap: failure 1 -> 60 s", {"op":"retryDelay","failures":1,"mode":"cap"}],
        ["retryDelay cap: failure 2 -> 300 s", {"op":"retryDelay","failures":2,"mode":"cap"}],
        ["retryDelay cap: failure 3 -> 1800 s", {"op":"retryDelay","failures":3,"mode":"cap"}],
        ["retryDelay cap: 4th consecutive failure caps at 1800 s", {"op":"retryDelay","failures":4,"mode":"cap"}],
        ["retryDelay cap: 9th consecutive failure stays capped at 1800 s", {"op":"retryDelay","failures":9,"mode":"cap"}],
        ["retryDelay reset: failure 1 (retryIndex 0 -> 1) -> 60 s", {"op":"retryDelay","failures":1,"mode":"reset"}],
        ["retryDelay reset: failure 2 (retryIndex 1 -> 2) -> 300 s", {"op":"retryDelay","failures":2,"mode":"reset"}],
        ["retryDelay reset: failure 3 (retryIndex 2 -> 3) -> 1800 s", {"op":"retryDelay","failures":3,"mode":"reset"}],
        ["retryDelay reset: 4th consecutive failure resets retryIndex to 0 with null delay", {"op":"retryDelay","failures":4,"mode":"reset"}],
        ["retryDelay reset: 5th consecutive failure also resets", {"op":"retryDelay","failures":5,"mode":"reset"}],
        ["clockCheck: null time is not due", {"op":"clockCheck","at":null,"now":1767225600.0,"longest":86400.0}],
        ["clockCheck: past time is due", {"op":"clockCheck","at":1767225599.0,"now":1767225600.0,"longest":86400.0}],
        ["clockCheck: exact now is due", {"op":"clockCheck","at":1767225600.0,"now":1767225600.0,"longest":86400.0}],
        ["clockCheck: within longest interval is not due", {"op":"clockCheck","at":1767312000.0,"now":1767225600.0,"longest":86400.0}],
        ["clockCheck: exact longest plus 3600 s grace is not due", {"op":"clockCheck","at":1767315600.0,"now":1767225600.0,"longest":86400.0}],
        ["clockCheck: 1 s past longest plus 3600 s grace is due and clamped to now", {"op":"clockCheck","at":1767315601.0,"now":1767225600.0,"longest":86400.0}],
        ["clockCheck: clock set back years is due and clamped to now", {"op":"clockCheck","at":1798761600.0,"now":1767225600.0,"longest":604800.0}],
        ["interval: null uses defaultSeconds", {"op":"interval","seconds":null,"defaultSeconds":14400.0}],
        ["interval: below 900 clamps to 900", {"op":"interval","seconds":60.0,"defaultSeconds":14400.0}],
        ["interval: in-range value passes through", {"op":"interval","seconds":86400.0,"defaultSeconds":14400.0}],
        ["interval: above 604800 clamps to 604800", {"op":"interval","seconds":900000.0,"defaultSeconds":14400.0}],
        ["approvalWait: daily interval waits 7200 s when existingAt is null", {"op":"approvalWait","now":1767225600.0,"interval":86400.0,"existingAt":null}],
        ["approvalWait: omitted interval defaults to 86400 s", {"op":"approvalWait","now":1767225600.0}],
        ["approvalWait: short 3600 s interval caps wait at interval", {"op":"approvalWait","now":1767225600.0,"interval":3600.0,"existingAt":null}],
        ["approvalWait: earlier existingAt is raised to now + 7200", {"op":"approvalWait","now":1767225600.0,"interval":86400.0,"existingAt":1767226000.0}],
        ["approvalWait: later existingAt is preserved", {"op":"approvalWait","now":1767225600.0,"interval":86400.0,"existingAt":1767250000.0}],
        ["managedOutcome: failure 1 schedules 60 s", {"op":"managedOutcome","now":1767225600.0,"interval":86400.0,"failed":true,"previousFailures":0,"existingNextAt":null,"hasApprovalRequired":false,"preserveExistingApproval":false}],
        ["managedOutcome: failure 2 schedules 300 s", {"op":"managedOutcome","now":1767225600.0,"interval":86400.0,"failed":true,"previousFailures":1,"existingNextAt":1767225660.0,"hasApprovalRequired":false,"preserveExistingApproval":false}],
        ["managedOutcome: failure 3 schedules 1800 s", {"op":"managedOutcome","now":1767225600.0,"interval":86400.0,"failed":true,"previousFailures":2,"existingNextAt":1767225900.0,"hasApprovalRequired":false,"preserveExistingApproval":false}],
        ["managedOutcome: 4th consecutive failure caps at 1800 s", {"op":"managedOutcome","now":1767225600.0,"interval":86400.0,"failed":true,"previousFailures":3,"existingNextAt":1767227400.0,"hasApprovalRequired":false,"preserveExistingApproval":false}],
        ["managedOutcome: success resets failures and schedules interval", {"op":"managedOutcome","now":1767225600.0,"interval":86400.0,"failed":false,"previousFailures":4,"existingNextAt":1767227400.0,"hasApprovalRequired":false,"preserveExistingApproval":false}],
        ["managedOutcome: full refresh failure preserves later approval backoff", {"op":"managedOutcome","now":1767225600.0,"interval":86400.0,"failed":true,"previousFailures":0,"existingNextAt":1767232800.0,"hasApprovalRequired":true,"preserveExistingApproval":false}],
        ["managedOutcome: sibling failure preserves earlier approval deadline when preserveExistingApproval is true", {"op":"managedOutcome","now":1767225600.0,"interval":86400.0,"failed":true,"previousFailures":1,"existingNextAt":1767225610.0,"hasApprovalRequired":true,"preserveExistingApproval":true}],
        ["managedOutcome: clock-ahead existingNextAt past now + interval is not preserved", {"op":"managedOutcome","now":1767225600.0,"interval":86400.0,"failed":true,"previousFailures":0,"existingNextAt":1767322000.0,"hasApprovalRequired":true,"preserveExistingApproval":true}],
        ["managedOutcome: full refresh success overrides sooner approval backoff with interval", {"op":"managedOutcome","now":1767225600.0,"interval":86400.0,"failed":false,"previousFailures":2,"existingNextAt":1767232800.0,"hasApprovalRequired":true,"preserveExistingApproval":false}],
        ["appleStep succeeded: zero jitter clears retries, error and legacy paused", {"op":"appleStep","action":"succeeded","state":{"nextRefreshAt":1767225600.0,"retryIndex":2,"retryAt":1767225900.0,"errorCategory":"refresh","paused":true},"now":1767225600.0,"interval":86400.0,"jitter":0.0}],
        ["appleStep succeeded: jitter above 1 clamps to +1 (+10%)", {"op":"appleStep","action":"succeeded","state":{"nextRefreshAt":1767225600.0,"retryIndex":0,"retryAt":null,"errorCategory":null,"paused":false},"now":1767225600.0,"interval":86400.0,"jitter":2.5}],
        ["appleStep succeeded: jitter below -1 clamps to -1 (-10%)", {"op":"appleStep","action":"succeeded","state":{"nextRefreshAt":1767225600.0,"retryIndex":0,"retryAt":null,"errorCategory":null,"paused":false},"now":1767225600.0,"interval":86400.0,"jitter":-3.0}],
        ["appleStep succeeded: null jitter defaults to 0", {"op":"appleStep","action":"succeeded","state":{"nextRefreshAt":1767225600.0,"retryIndex":0,"retryAt":null,"errorCategory":null,"paused":false},"now":1767225600.0,"interval":3600.0,"jitter":null}],
        ["appleStep failed: failure 1 (retryIndex 0 -> 1, retryAt +60 s)", {"op":"appleStep","action":"failed","state":{"nextRefreshAt":1767225600.0,"retryIndex":0,"retryAt":null,"errorCategory":null,"paused":false},"now":1767225600.0,"interval":86400.0,"category":"refresh","failureKind":"other"}],
        ["appleStep failed: failure 2 (retryIndex 1 -> 2, retryAt +300 s, keeps future nextRefreshAt)", {"op":"appleStep","action":"failed","state":{"nextRefreshAt":1767312000.0,"retryIndex":1,"retryAt":1767225600.0,"errorCategory":"refresh","paused":false},"now":1767225600.0,"interval":86400.0,"category":"refresh","failureKind":"other"}],
        ["appleStep failed: failure 3 (retryIndex 2 -> 3, retryAt +1800 s)", {"op":"appleStep","action":"failed","state":{"nextRefreshAt":1767312000.0,"retryIndex":2,"retryAt":1767225600.0,"errorCategory":"refresh","paused":false},"now":1767225600.0,"interval":86400.0,"category":"refresh","failureKind":"other"}],
        ["appleStep failed: 4th consecutive failure resets retryIndex to 0 and clears retryAt", {"op":"appleStep","action":"failed","state":{"nextRefreshAt":1767312000.0,"retryIndex":3,"retryAt":1767225600.0,"errorCategory":"refresh","paused":false},"now":1767225600.0,"interval":86400.0,"category":"refresh","failureKind":"other"}],
        ["appleStep failed: approval waits 7200 s on daily interval, resets retryIndex and clears legacy paused", {"op":"appleStep","action":"failed","state":{"nextRefreshAt":1767226200.0,"retryIndex":2,"retryAt":null,"errorCategory":null,"paused":true},"now":1767225600.0,"interval":86400.0,"category":"authorization","failureKind":"approval"}],
        ["appleStep failed: approval caps wait at shorter 3600 s interval", {"op":"appleStep","action":"failed","state":{"nextRefreshAt":1767225600.0,"retryIndex":0,"retryAt":null,"errorCategory":null,"paused":false},"now":1767225600.0,"interval":3600.0,"category":"authorization","failureKind":"approval"}],
        ["appleStep failed: clock-ahead nextRefreshAt resets to now + interval", {"op":"appleStep","action":"failed","state":{"nextRefreshAt":1769817600.0,"retryIndex":0,"retryAt":null,"errorCategory":null,"paused":false},"now":1767225600.0,"interval":14400.0,"category":"refresh","failureKind":"other"}],
        ["appleStep failed: nextRefreshAt within jittered horizon stays untouched", {"op":"appleStep","action":"failed","state":{"nextRefreshAt":1767241440.0,"retryIndex":0,"retryAt":null,"errorCategory":null,"paused":false},"now":1767225600.0,"interval":14400.0,"category":"refresh","failureKind":"other"}],
        ["appleStep due: prefers retryAt over nextRefreshAt", {"op":"appleStep","action":"due","state":{"nextRefreshAt":1767312000.0,"retryIndex":1,"retryAt":1767225660.0,"errorCategory":"refresh","paused":false},"now":1767225600.0,"interval":86400.0}],
        ["appleStep due: legacy paused schedule is still due at nextRefreshAt", {"op":"appleStep","action":"due","state":{"nextRefreshAt":1767229200.0,"retryIndex":0,"retryAt":null,"errorCategory":"authorization","paused":true},"now":1767225600.0,"interval":86400.0}],
        ["appleStep due: clock-ahead schedule clamps dueAt to now", {"op":"appleStep","action":"due","state":{"nextRefreshAt":1769817600.0,"retryIndex":0,"retryAt":null,"errorCategory":"authorization","paused":true},"now":1767225600.0,"interval":86400.0}],
        ["appleStep due: max jittered schedule within horizon is not clamped", {"op":"appleStep","action":"due","state":{"nextRefreshAt":1767320640.0,"retryIndex":0,"retryAt":null,"errorCategory":null,"paused":false},"now":1767225600.0,"interval":86400.0}]
    ]"#;
    serde_json::from_str(CASES).unwrap()
}

#[test]
fn managed_refresh_schedule_fixture_matches_the_library() {
    let mut seen_names = HashSet::new();
    let mut seen_requests = HashSet::new();
    let mut expected_cases = Vec::new();
    for (name, payload) in managed_fixture_cases() {
        assert!(
            seen_names.insert(name.clone()),
            "duplicate fixture case: {name}"
        );
        let key = serde_json::to_string(&payload).unwrap();
        assert!(
            seen_requests.insert(key),
            "duplicate payload in fixture: {name}"
        );
        let (status, response) = call("managedRefreshSchedule", payload.clone());
        assert_eq!(status, ELARNI_STATUS_OK, "{name}: {response}");
        assert_eq!(response["schemaVersion"], 1, "{name}: {response}");
        expected_cases.push(json!({"name": name, "payload": payload, "response": response}));
    }

    // Spot-check critical semantics directly so broken math cannot silently pin wrong goldens.
    let by_name = |target: &str| -> &Value {
        &expected_cases
            .iter()
            .find(|case| case["name"] == target)
            .unwrap()["response"]
    };
    assert_eq!(
        by_name("retryDelay cap: 4th consecutive failure caps at 1800 s")["delay"],
        json!(1800.0)
    );
    assert_eq!(
        by_name("retryDelay reset: 4th consecutive failure resets retryIndex to 0 with null delay"),
        &json!({"schemaVersion": 1, "delay": null, "nextFailures": 0, "nextRetryIndex": 0})
    );
    let apple_4th = &by_name(
        "appleStep failed: 4th consecutive failure resets retryIndex to 0 and clears retryAt",
    )["state"];
    assert_eq!(apple_4th["retryIndex"], json!(0));
    assert_eq!(apple_4th["retryAt"], Value::Null);
    let clock_back =
        by_name("clockCheck: 1 s past longest plus 3600 s grace is due and clamped to now");
    assert_eq!(clock_back["due"], json!(true));
    assert_eq!(clock_back["effectiveAt"], json!(1_767_225_600.0));

    let expected_text = fixture_text(
        &[("about", json!(MANAGED_FIXTURE_ABOUT))],
        &[("cases", &expected_cases)],
        1,
    );
    assert_golden(
        MANAGED_FIXTURE,
        &expected_text,
        "managed_refresh_schedule_fixture",
        |case| call("managedRefreshSchedule", case["payload"].clone()),
    );
}

#[test]
fn managed_refresh_schedule_is_shift_invariant() {
    fn shift(value: &mut Value, offset: f64) {
        for key in [
            "now",
            "at",
            "effectiveAt",
            "existingAt",
            "retryAt",
            "existingNextAt",
            "nextRefreshAt",
            "dueAt",
        ] {
            if let Some(time) = value.get(key).and_then(Value::as_f64) {
                value[key] = json!(time - offset);
            }
        }
        if let Some(state) = value.get_mut("state") {
            shift(state, offset);
        }
    }

    let committed: Value =
        serde_json::from_str(&std::fs::read_to_string(MANAGED_FIXTURE).unwrap()).unwrap();
    for case in committed["cases"].as_array().unwrap() {
        let name = case["name"].as_str().unwrap();
        let Some(offset) = case["payload"].get("now").and_then(Value::as_f64) else {
            continue;
        };
        let mut payload = case["payload"].clone();
        shift(&mut payload, offset);
        let mut expect = case["response"].clone();
        shift(&mut expect, offset);
        let (status, reply) = call("managedRefreshSchedule", payload);
        assert_eq!(status, ELARNI_STATUS_OK, "{name}: {reply}");
        assert_subset(name, "", &expect, &reply);
    }
}

#[test]
fn managed_refresh_schedule_rejects_invalid_positional_and_non_finite_payloads() {
    for payload in [
        // Positional JSON arrays and non-objects (top-level and nested `state` struct).
        json!(["retryDelay", 1, "cap"]),
        json!(["clockCheck", 100.0, 100.0, 86_400.0]),
        json!(null),
        json!(42),
        json!("retryDelay"),
        json!({"op": "appleStep", "action": "due", "state": [1000.0, 0, null, null, false], "now": 1000.0, "interval": 3600.0}),
        json!({"op": "appleStep", "action": "due", "state": null, "now": 1000.0, "interval": 3600.0}),
        // Unknown ops, unknown fields, object-shaped enums, missing required fields, and invalid bounds.
        json!({"op": "unknown"}),
        json!({"op": "retryDelay", "failures": 1, "mode": "bogus"}),
        json!({"op": "retryDelay", "failures": 1, "mode": {"cap": null}}),
        json!({"op": "retryDelay", "failures": 1, "extra": true}),
        json!({"op": "retryDelay"}),
        json!({"op": "clockCheck", "now": 100.0, "longest": -1.0}),
        json!({"op": "clockCheck", "now": "NaN", "longest": 100.0}),
        json!({"op": "interval", "seconds": 100.0}),
        json!({"op": "approvalWait", "now": 100.0, "interval": -1.0}),
        json!({"op": "managedOutcome", "now": 100.0, "interval": -1.0, "failed": true, "previousFailures": 0, "hasApprovalRequired": false, "preserveExistingApproval": false}),
        // Missing required scheduling state fields must never silently default.
        json!({"op": "managedOutcome", "now": 100.0, "interval": 86_400.0, "failed": true, "hasApprovalRequired": false, "preserveExistingApproval": false}),
        json!({"op": "managedOutcome", "now": 100.0, "interval": 86_400.0, "failed": true, "previousFailures": 3, "existingNextAt": 110.0, "preserveExistingApproval": true}),
        json!({"op": "managedOutcome", "now": 100.0, "interval": 86_400.0, "failed": true, "previousFailures": 3, "existingNextAt": 110.0, "hasApprovalRequired": true}),
        json!({"op": "appleStep", "action": "failed", "state": {"nextRefreshAt": 100.0, "paused": false}, "now": 100.0, "interval": 3600.0, "category": "refresh", "failureKind": "other"}),
        json!({"op": "appleStep", "action": "failed", "state": {"nextRefreshAt": 100.0, "retryIndex": 3}, "now": 100.0, "interval": 3600.0, "category": "refresh", "failureKind": "other"}),
        json!({"op": "appleStep", "action": {"due": null}, "state": {"nextRefreshAt": 100.0, "retryIndex": 0, "paused": false}, "now": 100.0, "interval": 3600.0}),
        json!({"op": "appleStep", "action": "failed", "state": {"nextRefreshAt": 100.0, "retryIndex": 0, "paused": false}, "now": 100.0, "interval": 3600.0, "category": "refresh", "failureKind": {"approval": null}}),
        json!({"op": "appleStep", "action": "failed", "state": {"nextRefreshAt": 100.0, "retryIndex": 0, "paused": false}, "now": 100.0, "interval": 3600.0, "failureKind": "other"}),
        json!({"op": "appleStep", "action": "failed", "state": {"nextRefreshAt": 100.0, "retryIndex": 0, "paused": false}, "now": 100.0, "interval": 3600.0, "category": "refresh"}),
        json!({"op": "appleStep", "action": "due", "state": {"nextRefreshAt": 100.0, "retryIndex": 0, "paused": false, "extra": 1}, "now": 100.0, "interval": 3600.0}),
        json!({"op": "appleStep", "action": "due", "state": {"nextRefreshAt": 100.0, "retryIndex": 0, "paused": false}, "now": 100.0, "interval": -10.0}),
    ] {
        let (status, reply) = call("managedRefreshSchedule", payload.clone());
        assert_eq!(status, ELARNI_STATUS_INVALID_ARGUMENT, "{payload}: {reply}");
    }
    for raw in [
        r#"{"schemaVersion":1,"operation":"managedRefreshSchedule","payload":{"op":"clockCheck","now":1e309,"longest":100}}"#,
        r#"{"schemaVersion":1,"operation":"managedRefreshSchedule","payload":{"op":"clockCheck","at":100,"now":1e308,"longest":1e308}}"#,
    ] {
        // A refusal comes with its JSON error.
        let (status, reply) = ffi_json(raw.as_bytes());
        let reply = reply.unwrap();
        assert_eq!(status, ELARNI_STATUS_INVALID_ARGUMENT, "{reply}");
    }
    let base = AppleScheduleState {
        next_refresh_at: 1000.0,
        retry_index: 0,
        retry_at: None,
        error_category: None,
        paused: false,
    };
    assert_eq!(
        managed_refresh_schedule(ManagedScheduleRequest::ClockCheck {
            at: Some(f64::NAN),
            now: 1000.0,
            longest: 86_400.0
        }),
        Ok(json!({"schemaVersion": 1, "due": false, "effectiveAt": null}))
    );
    assert_eq!(
        managed_refresh_schedule(ManagedScheduleRequest::ClockCheck {
            at: Some(1000.0),
            now: f64::NAN,
            longest: 86_400.0
        }),
        Err(SubscriptionError::Invalid("now"))
    );
    assert_eq!(
        managed_refresh_schedule(ManagedScheduleRequest::ClockCheck {
            at: Some(1000.0),
            now: 1000.0,
            longest: f64::INFINITY
        }),
        Err(SubscriptionError::Invalid("longest"))
    );
    assert_eq!(
        managed_refresh_schedule(ManagedScheduleRequest::Interval {
            seconds: Some(f64::NAN),
            default_seconds: 14_400.0
        }),
        Ok(json!({"schemaVersion": 1, "seconds": 14_400.0}))
    );
    assert_eq!(
        managed_refresh_schedule(ManagedScheduleRequest::Interval {
            seconds: Some(1000.0),
            default_seconds: f64::INFINITY
        }),
        Err(SubscriptionError::Invalid("defaultSeconds"))
    );
    assert_eq!(
        managed_refresh_schedule(ManagedScheduleRequest::AppleStep {
            action: AppleStepAction::Succeeded,
            state: base.clone(),
            now: 1000.0,
            interval: 3600.0,
            jitter: Some(f64::NAN),
            category: None,
            failure_kind: None,
        })
        .unwrap()["state"]["nextRefreshAt"],
        json!(4600.0)
    );
    assert_eq!(
        managed_refresh_schedule(ManagedScheduleRequest::AppleStep {
            action: AppleStepAction::Failed,
            state: AppleScheduleState {
                next_refresh_at: f64::INFINITY,
                ..base
            },
            now: 1000.0,
            interval: 3600.0,
            jitter: None,
            category: Some("refresh".into()),
            failure_kind: Some(AppleFailureKind::Other),
        }),
        Err(SubscriptionError::Invalid("nextRefreshAt"))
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

    let expected_text = fixture_text(
        &[("about", json!(SHARING_FIXTURE_ABOUT))],
        &[("cases", &expected_cases)],
        1,
    );
    assert_golden(
        SHARING_FIXTURE,
        &expected_text,
        "sharing_eligibility_fixture",
        |case| call(case["operation"].as_str().unwrap(), case["payload"].clone()),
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

const APPROVAL_FIXTURE: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/tests/fixtures/approval_eligibility.json"
);

const APPROVAL_FIXTURE_ABOUT: &str = "Golden cases for approvalEligibility (v1). Regenerate with \
    ELARNI_UPDATE_FIXTURES=1 cargo test -p elarni-domain approval_eligibility_fixture.";

fn approval_eligibility_fixture_cases() -> Vec<(&'static str, Value, Value)> {
    // Columns: name | hasEntry,token,subject,format,revision,strict,clear | now | expiresAt | allowed | consume | reason
    const TABLE: &str = "\
valid: desktop/android before expiry | TTTTTFT | 1000 | 1300 | T | T |
valid: desktop/android at exact expiry boundary | TTTTTFT | 1300 | 1300 | T | T |
valid: apple before expiry | TTTTTTF | 1000 | 1300 | T | T |
valid: apple just before expiry | TTTTTTF | 1299.999 | 1300 | T | T |
replay: desktop missing entry with null expiresAt | FTFTTFT | 1000 | null | F | F | missing
replay: desktop missing entry with format specified | FTFFTFT | 1000 | null | F | F | missing
replay: missing entry beats token/subject/format/revision mismatches | FFFFFTT | 1400 | 1300 | F | F | missing
wrong token: android clears on mismatch | TFTTTFT | 1000 | 1300 | F | T | tokenMismatch
wrong token: keeps entry when clearOnMismatch is false | TFTTTTF | 1000 | 1300 | F | F | tokenMismatch
wrong subscription: desktop/android clears on mismatch | TTFTTFT | 1000 | 1300 | F | T | subjectMismatch
wrong subscription: apple preserves entry when clearOnMismatch is false | TTFTTTF | 1000 | 1300 | F | F | subjectMismatch
wrong subscription: apple subject check runs before expiry | TTFTTTF | 1300 | 1300 | F | F | subjectMismatch
format mismatch: desktop clears on mismatch | TTTFTFT | 1000 | 1300 | F | T | formatMismatch
format mismatch: keeps entry when clearOnMismatch is false | TTTFTFF | 1000 | 1300 | F | F | formatMismatch
revision changed: android edit during confirmation clears | TTTTFFT | 1000 | 1300 | F | T | revisionChanged
revision changed: keeps entry when clearOnMismatch is false | TTTTFFF | 1000 | 1300 | F | F | revisionChanged
expired: apple strict boundary at now == expiresAt consumes | TTTTTTF | 1300 | 1300 | F | T | expired
expired: apple past expiry always consumes even with clearOnMismatch false | TTTTTTF | 1301 | 1300 | F | T | expired
expired: desktop/android past expiry consumes | TTTTTFT | 1301 | 1300 | F | T | expired
precedence: tokenMismatch beats subject, format, revision and expiry | TFFFFFT | 1400 | 1300 | F | T | tokenMismatch
precedence: subjectMismatch beats format, revision and expiry | TTFFFFT | 1400 | 1300 | F | T | subjectMismatch
precedence: formatMismatch beats revision and expiry | TTTFFFT | 1400 | 1300 | F | T | formatMismatch
precedence: revisionChanged beats expiry | TTTTFFT | 1400 | 1300 | F | T | revisionChanged";

    let mut cases: Vec<(&'static str, Value, Value)> = TABLE
        .lines()
        .map(|line| {
            let cols: Vec<&str> = line.split('|').map(str::trim).collect();
            let b: Vec<bool> = cols[1].bytes().map(|c| c == b'T').collect();
            assert_eq!((cols.len(), b.len()), (7, 7), "{line}");
            let exp: Option<f64> = (cols[3] != "null").then(|| cols[3].parse().unwrap());
            let reason = (!cols[6].is_empty()).then_some(cols[6]);
            (
                cols[0],
                json!({
                    "hasEntry": b[0], "tokenMatches": b[1], "subjectMatches": b[2],
                    "formatMatches": b[3], "revisionMatches": b[4],
                    "now": cols[2].parse::<f64>().unwrap(), "expiresAt": exp,
                    "strictExpiry": b[5], "clearOnMismatch": b[6],
                }),
                json!({"allowed": cols[4] == "T", "consume": cols[5] == "T", "reason": reason}),
            )
        })
        .collect();
    cases.push((
        "valid: defaults apply when optional flags are omitted",
        json!({"hasEntry": true, "subjectMatches": true, "now": 1300.0, "expiresAt": 1300.0}),
        json!({"allowed": true, "consume": true, "reason": Value::Null}),
    ));
    cases.push((
        "replay: apple missing entry without expiresAt",
        json!({
            "hasEntry": false, "tokenMatches": true, "subjectMatches": false,
            "formatMatches": true, "revisionMatches": true,
            "now": 1000.0, "strictExpiry": true, "clearOnMismatch": false,
        }),
        json!({"allowed": false, "consume": false, "reason": "missing"}),
    ));
    cases
}

#[test]
fn approval_eligibility_fixture_matches_the_library() {
    let (mut seen_names, mut seen_payloads, mut expected_cases) =
        (HashSet::new(), HashSet::new(), Vec::new());
    for (name, payload, want) in approval_eligibility_fixture_cases() {
        assert!(seen_names.insert(name), "duplicate fixture case: {name}");
        assert!(
            seen_payloads.insert(serde_json::to_string(&payload).unwrap()),
            "duplicate payload in fixture: {name}"
        );
        let (status, reply) = call("approvalEligibility", payload.clone());
        assert_eq!(status, ELARNI_STATUS_OK, "{name}: {reply}");
        assert_eq!(reply, want, "{name}");
        expected_cases.push(json!({"name": name, "payload": payload, "response": reply}));
    }

    let header = [
        ("about", json!(APPROVAL_FIXTURE_ABOUT)),
        ("operation", json!("approvalEligibility")),
    ];
    let expected_text = fixture_text(&header, &[("cases", &expected_cases)], 1);
    assert_golden(
        APPROVAL_FIXTURE,
        &expected_text,
        "approval_eligibility_fixture",
        |case| call("approvalEligibility", case["payload"].clone()),
    );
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
        let (status, reply) = ffi_json(bad_raw.as_bytes());
        assert_eq!(
            status, ELARNI_STATUS_INVALID_ARGUMENT,
            "expected strict reject: {bad_raw} -> {reply:?}"
        );
    }

    // Legacy v1 merge without policyVersion still accepts explicit nulls on optional fields.
    let (status, legacy) = ffi_json(
        r#"{"schemaVersion":1,"operation":"subscriptionMerge","payload":{"previous":[{"id":"p1","format":"xrayProfile","config":{},"feedIndex":null,"lastSuccessAt":null}],"imported":[],"selected":null,"now":1.0}}"#.as_bytes(),
    );
    let legacy = legacy.expect("a response");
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
fn approval_eligibility_rejects_malformed_requests() {
    let valid =
        json!({"hasEntry": true, "subjectMatches": true, "now": 1000.0, "expiresAt": 1300.0});
    for payload in [
        // Positional JSON array and non-objects must be rejected rather than mapped onto fields.
        json!([true, true, true, true, true, 1000.0, 1300.0, false, true]),
        json!(null),
        json!(true),
        json!(42),
        json!("approval"),
        // Secret fields and unknown keys must never be accepted.
        json!({"hasEntry": true, "subjectMatches": true, "now": 1000.0, "expiresAt": 1300.0, "token": "secret"}),
        json!({"hasEntry": true, "subjectMatches": true, "now": 1000.0, "expiresAt": 1300.0, "chain": ["a"]}),
        json!({"hasEntry": true, "subjectMatches": true, "now": 1000.0, "expiresAt": 1300.0, "url": "http://127.0.0.1"}),
        // Missing required fields, missing/null expiresAt when hasEntry is true, and wrong types.
        json!({"subjectMatches": true, "now": 1000.0, "expiresAt": 1300.0}),
        json!({"hasEntry": true, "now": 1000.0, "expiresAt": 1300.0}),
        json!({"hasEntry": true, "subjectMatches": true, "expiresAt": 1300.0}),
        json!({"hasEntry": true, "subjectMatches": true, "now": 1000.0}),
        json!({"hasEntry": true, "subjectMatches": true, "now": 1000.0, "expiresAt": null}),
        json!({"hasEntry": true, "tokenMatches": false, "subjectMatches": true, "now": 1000.0}),
        json!({"hasEntry": true, "subjectMatches": true, "now": "1000", "expiresAt": 1300.0}),
        json!({"hasEntry": 1, "subjectMatches": true, "now": 1000.0, "expiresAt": 1300.0}),
    ] {
        let (status, reply) = call("approvalEligibility", payload.clone());
        assert_eq!(status, ELARNI_STATUS_INVALID_ARGUMENT, "{payload}: {reply}");
    }
    let raw = r#"{"schemaVersion":1,"operation":"approvalEligibility","payload":{"hasEntry":true,"subjectMatches":true,"now":1e309,"expiresAt":1300.0}}"#;
    assert_eq!(ffi_raw(raw.as_bytes()).0, ELARNI_STATUS_INVALID_ARGUMENT);
    let base: ApprovalEligibilityRequest = serde_json::from_value(valid).unwrap();
    for bad in [f64::NAN, f64::INFINITY, f64::NEG_INFINITY] {
        let mut r = base.clone();
        r.now = bad;
        assert_eq!(
            approval_eligibility(r),
            Err(SubscriptionError::Invalid("now"))
        );
        for has_entry in [true, false] {
            let mut r = base.clone();
            r.has_entry = has_entry;
            r.expires_at = Some(bad);
            assert_eq!(
                approval_eligibility(r),
                Err(SubscriptionError::Invalid("expiresAt"))
            );
        }
    }
}

const CATALOG_MUTATIONS_FIXTURE: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/tests/fixtures/catalog_mutations.json"
);

const CATALOG_MUTATIONS_ABOUT: &str = "Golden cases for catalogMutation (refreshPlan, deleteNodes, \
    showNode, reconcileCatalog). Regenerate with ELARNI_UPDATE_FIXTURES=1 cargo test -p \
    elarni-domain --locked catalog_mutation_fixture.";

fn base_feed() -> Value {
    json!({
        "importedCount": 1,
        "notices": [],
        "previousNodes": [
            {
                "id": "n1",
                "format": "xrayProfile",
                "hidden": false,
                "favorite": false,
                "groupOverrides": null,
                "ipPreference": null,
                "manualName": null,
                "providerName": "US 1",
                "lastSuccessAt": null,
                "lastSuccessRevision": null,
                "lastSuccessSession": null
            }
        ],
        "mergedNodes": [
            {
                "position": 0,
                "previousId": "n1",
                "hidden": false,
                "unchanged": true,
                "format": "xrayProfile",
                "name": "US 1"
            }
        ],
        "newNodeIds": [],
        "mergeSelection": { "action": "keep", "candidates": [] },
        "selectionAtMerge": "n1",
        "currentSelected": "n1",
        "explicitImport": false,
        "recovery": { "enabled": false, "nodeIds": [], "eligibleElsewhere": [] },
        "skipped": { "count": 0, "kinds": [] },
        "providerHideURL": false,
        "previousHideURL": false,
        "previousFormatLinks": {},
        "feedFormatLinks": {},
        "migratedUrl": null
    })
}

fn feed_request(feed: Value) -> Value {
    json!({
        "op": "refreshPlan",
        "outcome": "feed",
        "expectedRevision": 1,
        "currentRevision": 1,
        "feed": feed
    })
}

fn catalog_mutation_cases() -> Vec<(&'static str, Value)> {
    let mut cases: Vec<(&'static str, Value)> = Vec::new();

    // --- 1. User-field preservation & keepRevision ---
    {
        let mut feed = base_feed();
        feed["previousNodes"][0] = json!({
            "id": "n1",
            "format": "xrayProfile",
            "hidden": false,
            "favorite": true,
            "groupOverrides": {"auto": "b", "region": "eu"},
            "ipPreference": "ipv4",
            "manualName": "My Favorite",
            "providerName": "US 1",
            "lastSuccessAt": 1767220000.5,
            "lastSuccessRevision": "rev-1",
            "lastSuccessSession": "sess-1"
        });
        feed["mergedNodes"][0]["name"] = json!("US 1 (10GB)");
        cases.push((
            "refresh: preserves all user fields and keeps revision when unchanged and same format",
            feed_request(feed),
        ));
    }
    {
        let mut feed = base_feed();
        feed["previousNodes"][0]["favorite"] = json!(true);
        feed["previousNodes"][0]["ipPreference"] = json!("ipv6");
        feed["previousNodes"][0]["lastSuccessAt"] = json!(1767220000.0);
        feed["previousNodes"][0]["lastSuccessRevision"] = json!("rev-1");
        feed["mergedNodes"][0]["unchanged"] = json!(false);
        cases.push((
            "refresh: config change resets keepRevision while preserving user fields",
            feed_request(feed),
        ));
    }
    {
        let mut feed = base_feed();
        feed["previousNodes"][0]["format"] = json!("xrayOutbound");
        feed["mergedNodes"][0]["unchanged"] = json!(true);
        feed["mergedNodes"][0]["format"] = json!("xrayProfile");
        cases.push((
            "refresh: legacy xrayOutbound format upgrade resets keepRevision despite unchanged",
            feed_request(feed),
        ));
    }
    {
        let mut feed = base_feed();
        feed["previousNodes"][0]["format"] = json!("");
        feed["mergedNodes"][0]["unchanged"] = json!(true);
        feed["mergedNodes"][0]["format"] = json!("xrayProfile");
        cases.push((
            "refresh: empty legacy format upgrade resets keepRevision",
            feed_request(feed),
        ));
    }
    {
        let mut feed = base_feed();
        feed["importedCount"] = json!(2);
        feed["mergedNodes"] = json!([
            {"position": 0, "previousId": "n1", "hidden": false, "unchanged": true, "format": "xrayProfile", "name": "US 1"},
            {"position": 1, "previousId": null, "hidden": false, "unchanged": false, "format": "xrayProfile", "name": "DE New"}
        ]);
        feed["newNodeIds"] = json!(["new-1"]);
        cases.push((
            "refresh: unmatched node receives host-supplied newNodeId with default user fields",
            feed_request(feed),
        ));
    }
    {
        let mut feed = base_feed();
        feed["importedCount"] = json!(3);
        feed["mergedNodes"] = json!([
            {"position": 2, "previousId": null, "hidden": false, "unchanged": false, "format": "xrayProfile", "name": "Third"},
            {"position": 0, "previousId": null, "hidden": false, "unchanged": false, "format": "xrayProfile", "name": "First"},
            {"position": 1, "previousId": "n1", "hidden": false, "unchanged": true, "format": "xrayProfile", "name": "Second"}
        ]);
        feed["newNodeIds"] = json!(["fresh-0", "fresh-2"]);
        cases.push((
            "refresh: out-of-order mergedNodes normalize into feed order before assigning newNodeIds",
            feed_request(feed),
        ));
    }
    {
        let mut feed = base_feed();
        feed["previousNodes"][0]["manualName"] = json!("Custom Name");
        feed["previousNodes"][0]["providerName"] = json!("Old Provider");
        feed["mergedNodes"][0]["name"] = json!("New Provider");
        cases.push((
            "refresh: renamed node preserves manualName and updates providerName",
            feed_request(feed),
        ));
    }
    {
        let mut feed = base_feed();
        feed["previousNodes"][0]["hidden"] = json!(true);
        feed["previousNodes"][0]["favorite"] = json!(true);
        feed["mergedNodes"][0]["hidden"] = json!(true);
        cases.push((
            "refresh: hidden matched node stays hidden and preserves user fields",
            feed_request(feed),
        ));
    }

    // --- 2. Sticky hideURL, formatLinks, skipped ---
    {
        let mut feed = base_feed();
        feed["previousHideURL"] = json!(true);
        feed["providerHideURL"] = json!(false);
        cases.push((
            "refresh: sticky hideURL stays true when provider sends false (D-9b)",
            feed_request(feed),
        ));
    }
    {
        let mut feed = base_feed();
        feed["previousHideURL"] = json!(false);
        feed["providerHideURL"] = json!(true);
        cases.push((
            "refresh: hideURL becomes true when provider sets true",
            feed_request(feed),
        ));
    }
    {
        let mut feed = base_feed();
        feed["previousHideURL"] = json!(false);
        feed["providerHideURL"] = json!(false);
        cases.push((
            "refresh: hideURL stays false when both previous and provider are false",
            feed_request(feed),
        ));
    }
    {
        let mut feed = base_feed();
        feed["previousFormatLinks"] = json!({
            "raw": "https://provider.example/raw",
            "json": "https://provider.example/json",
            "other": "https://provider.example/ignored"
        });
        feed["feedFormatLinks"] = json!({});
        cases.push((
            "refresh: formatLinks preserves previous raw/json/clash when feed formatLinks empty (N-1)",
            feed_request(feed),
        ));
    }
    {
        let mut feed = base_feed();
        feed["previousFormatLinks"] = json!({
            "raw": "https://provider.example/old-raw",
            "json": "https://provider.example/old-json"
        });
        feed["feedFormatLinks"] = json!({
            "clash": "https://provider.example/new-clash"
        });
        cases.push((
            "refresh: formatLinks replaces previous when feed provides non-empty formatLinks (N-1)",
            feed_request(feed),
        ));
    }
    {
        let mut feed = base_feed();
        feed["previousFormatLinks"] = json!({
            "raw": "https://provider.example/raw",
            "clash": "https://provider.example/clash"
        });
        feed["feedFormatLinks"] = json!({"json": "https://provider.example/json"});
        feed["migratedUrl"] = json!("https://moved.example/sub");
        cases.push((
            "refresh: formatLinks resets to empty when migratedUrl is non-empty",
            feed_request(feed),
        ));
    }
    {
        let mut feed = base_feed();
        feed["skipped"] = json!({
            "count": 12,
            "kinds": ["ssh", "", "naive", "ssh", "mieru", "juicity", "anytls", "snell"]
        });
        cases.push((
            "refresh: skipped deduplicates, drops empty kinds, and caps at 5",
            feed_request(feed),
        ));
    }
    {
        let mut feed = base_feed();
        feed["skipped"] = json!({
            "count": 0,
            "kinds": ["ssh", "naive"]
        });
        cases.push((
            "refresh: skipped count 0 clears skippedServers and skippedKinds",
            feed_request(feed),
        ));
    }

    // --- 3. Selection resolution & D-5 handover ---
    {
        let feed = base_feed();
        cases.push((
            "refresh: selection keep leaves current selected node unchanged",
            feed_request(feed),
        ));
    }
    {
        let mut feed = base_feed();
        feed["importedCount"] = json!(2);
        feed["mergedNodes"] = json!([
            {"position": 0, "previousId": null, "hidden": false, "unchanged": false, "format": "xrayProfile", "name": "DE"},
            {"position": 1, "previousId": null, "hidden": false, "unchanged": false, "format": "xrayProfile", "name": "NL"}
        ]);
        feed["newNodeIds"] = json!(["new-de", "new-nl"]);
        feed["mergeSelection"] = json!({
            "action": "replace",
            "candidates": [{"id": "elsewhere-1"}, {"position": 0}, {"id": "elsewhere-1"}, {"position": 1}]
        });
        cases.push((
            "refresh: selection replace maps elsewhere ids and feed positions to concrete deduplicated IDs",
            feed_request(feed),
        ));
    }
    {
        let mut feed = base_feed();
        feed["mergedNodes"] = json!([
            {"position": 0, "previousId": null, "hidden": false, "unchanged": false, "format": "telegram", "name": "TG"}
        ]);
        feed["newNodeIds"] = json!(["tg-1"]);
        feed["mergeSelection"] = json!({"action": "replace", "candidates": []});
        cases.push((
            "refresh: selection replace with empty candidates clears selectedNodeId and sets endedSelection",
            feed_request(feed),
        ));
    }
    {
        let mut feed = base_feed();
        feed["previousNodes"] = json!([]);
        feed["importedCount"] = json!(2);
        feed["mergedNodes"] = json!([
            {"position": 0, "previousId": null, "hidden": false, "unchanged": false, "format": "telegram", "name": "TG"},
            {"position": 1, "previousId": null, "hidden": false, "unchanged": false, "format": "xrayProfile", "name": "DE"}
        ]);
        feed["newNodeIds"] = json!(["tg-1", "de-1"]);
        feed["selectionAtMerge"] = Value::Null;
        feed["currentSelected"] = Value::Null;
        feed["explicitImport"] = json!(true);
        feed["mergeSelection"] = json!({"action": "select", "candidates": [{"position": 1}]});
        cases.push((
            "refresh: explicit import selects first tunnel server mapped from position",
            feed_request(feed),
        ));
    }
    {
        let mut feed = base_feed();
        feed["importedCount"] = json!(3);
        feed["previousNodes"] = json!([
            {"id": "n1", "format": "xrayProfile", "hidden": false, "favorite": false},
            {"id": "n2", "format": "xrayProfile", "hidden": false, "favorite": false},
            {"id": "n3", "format": "xrayProfile", "hidden": false, "favorite": false}
        ]);
        feed["mergedNodes"] = json!([
            {"position": 0, "previousId": "n1", "hidden": false, "unchanged": true, "format": "xrayProfile", "name": "US 1"},
            {"position": 1, "previousId": null, "hidden": false, "unchanged": false, "format": "telegram", "name": "TG"},
            {"position": 2, "previousId": "n3", "hidden": false, "unchanged": true, "format": "xrayProfile", "name": "US 3"}
        ]);
        feed["newNodeIds"] = json!(["tg-new"]);
        feed["mergeSelection"] = json!({"action": "keep", "candidates": []});
        feed["selectionAtMerge"] = json!("n1");
        feed["currentSelected"] = json!("n2");
        feed["recovery"] = json!({
            "enabled": true,
            "nodeIds": ["n2", "other-1", "n3", "tg-new", "other-ineligible", "n3"],
            "eligibleElsewhere": ["other-1"]
        });
        cases.push((
            "refresh: selection changed between merge and publish recomputes D-5 handover with recovery enabled",
            feed_request(feed),
        ));
    }
    {
        let mut feed = base_feed();
        feed["importedCount"] = json!(3);
        feed["previousNodes"] = json!([
            {"id": "n1", "format": "xrayProfile", "hidden": false, "favorite": false},
            {"id": "n2", "format": "xrayProfile", "hidden": false, "favorite": false},
            {"id": "h1", "format": "xrayProfile", "hidden": true, "favorite": false}
        ]);
        feed["mergedNodes"] = json!([
            {"position": 0, "previousId": "h1", "hidden": true, "unchanged": true, "format": "xrayProfile", "name": "Hidden"},
            {"position": 1, "previousId": null, "hidden": false, "unchanged": false, "format": "telegram", "name": "TG"},
            {"position": 2, "previousId": "n1", "hidden": false, "unchanged": true, "format": "xrayProfile", "name": "US 1"}
        ]);
        feed["newNodeIds"] = json!(["tg-1"]);
        feed["mergeSelection"] = json!({"action": "keep", "candidates": []});
        feed["selectionAtMerge"] = json!("n1");
        feed["currentSelected"] = json!("n2");
        feed["recovery"] = json!({
            "enabled": false,
            "nodeIds": ["other-1"],
            "eligibleElsewhere": ["other-1"]
        });
        cases.push((
            "refresh: selection changed with recovery disabled hands over to shown non-telegram nodes only",
            feed_request(feed),
        ));
    }
    {
        let mut feed = base_feed();
        feed["mergedNodes"] = json!([
            {"position": 0, "previousId": null, "hidden": false, "unchanged": false, "format": "xrayProfile", "name": "DE"}
        ]);
        feed["newNodeIds"] = json!(["de-1"]);
        feed["mergeSelection"] = json!({"action": "replace", "candidates": [{"position": 0}]});
        feed["selectionAtMerge"] = json!("n1");
        feed["currentSelected"] = json!("other-sub-node");
        cases.push((
            "refresh: selection switched to another subscription between merge and publish keeps new selection",
            feed_request(feed),
        ));
    }
    {
        let mut feed = base_feed();
        feed["previousNodes"] = json!([
            {"id": "n1", "format": "xrayProfile", "hidden": false, "favorite": false},
            {"id": "n2", "format": "xrayProfile", "hidden": false, "favorite": false}
        ]);
        feed["mergedNodes"] = json!([
            {"position": 0, "previousId": "n2", "hidden": false, "unchanged": true, "format": "xrayProfile", "name": "US 2"}
        ]);
        feed["mergeSelection"] = json!({"action": "replace", "candidates": [{"position": 0}]});
        feed["selectionAtMerge"] = json!("n1");
        feed["currentSelected"] = json!("n2");
        cases.push((
            "refresh: selection switched to surviving node between merge and publish keeps new selection",
            feed_request(feed),
        ));
    }
    {
        let mut feed = base_feed();
        feed["previousNodes"] = json!([
            {"id": "n1", "format": "xrayProfile", "hidden": false, "favorite": false},
            {"id": "n2", "format": "xrayProfile", "hidden": false, "favorite": false}
        ]);
        feed["mergedNodes"] = json!([
            {"position": 0, "previousId": null, "hidden": false, "unchanged": false, "format": "telegram", "name": "TG"}
        ]);
        feed["newNodeIds"] = json!(["tg-1"]);
        feed["mergeSelection"] = json!({"action": "keep", "candidates": []});
        feed["selectionAtMerge"] = json!("n1");
        feed["currentSelected"] = json!("n2");
        cases.push((
            "refresh: selection changed to removed node with no usable replacements ends selection",
            feed_request(feed),
        ));
    }

    // --- 4. Explicit refresh outcomes & revision/cancellation guards ---
    cases.push((
        "refresh: outcome cancelled discards without applying",
        json!({
            "op": "refreshPlan",
            "outcome": "cancelled",
            "expectedRevision": 4,
            "currentRevision": 4
        }),
    ));
    cases.push((
        "refresh: outcome staleRevision discards without applying",
        json!({
            "op": "refreshPlan",
            "outcome": "staleRevision",
            "expectedRevision": 4,
            "currentRevision": 4
        }),
    ));
    {
        let feed = base_feed();
        cases.push((
            "refresh: feed with stale expectedRevision discards without replacing newer catalog",
            json!({
                "op": "refreshPlan",
                "outcome": "feed",
                "expectedRevision": 4,
                "currentRevision": 5,
                "feed": feed
            }),
        ));
    }
    cases.push((
        "refresh: outcome approvalRequired awaits approval without touching nodes",
        json!({
            "op": "refreshPlan",
            "outcome": "approvalRequired",
            "expectedRevision": 2,
            "currentRevision": 2
        }),
    ));
    cases.push((
        "refresh: outcome approvalRequired with stale revision discards stale",
        json!({
            "op": "refreshPlan",
            "outcome": "approvalRequired",
            "expectedRevision": 2,
            "currentRevision": 3
        }),
    ));
    cases.push((
        "refresh: outcome allRefused rejects with unsupported_profile (M-13)",
        json!({
            "op": "refreshPlan",
            "outcome": "allRefused",
            "expectedRevision": 1,
            "currentRevision": 1
        }),
    ));
    {
        let mut feed = base_feed();
        feed["importedCount"] = json!(3);
        feed["mergedNodes"] = json!([]);
        feed["notices"] = json!([]);
        feed["mergeSelection"] = json!({"action": "replace", "candidates": []});
        cases.push((
            "refresh: feed with importedCount > 0 and empty mergedNodes/notices rejects allRefused (M-13)",
            feed_request(feed),
        ));
    }
    cases.push((
        "refresh: outcome emptyFeed rejects with unsupported_profile",
        json!({
            "op": "refreshPlan",
            "outcome": "emptyFeed",
            "expectedRevision": 1,
            "currentRevision": 1
        }),
    ));
    {
        let mut feed = base_feed();
        feed["importedCount"] = json!(0);
        feed["mergedNodes"] = json!([]);
        feed["notices"] = json!([]);
        feed["mergeSelection"] = json!({"action": "replace", "candidates": []});
        cases.push((
            "refresh: feed with 0 imported and 0 notices rejects emptyFeed",
            feed_request(feed),
        ));
    }
    {
        let mut feed = base_feed();
        feed["importedCount"] = json!(0);
        feed["mergedNodes"] = json!([]);
        feed["notices"] = json!(["Subscription expired"]);
        feed["mergeSelection"] = json!({"action": "replace", "candidates": []});
        cases.push((
            "refresh: notices-only feed with 0 servers applies cleanly (M-10)",
            feed_request(feed),
        ));
    }

    // --- 5. deleteNodes ---
    cases.push((
        "deleteNodes: remote subscription hides target, remaps perAppTargets, and prunes automation",
        json!({
            "op": "deleteNodes",
            "selectedNodeId": "n1",
            "subscriptions": [
                {"id": "remote", "isLocal": false, "nodeIds": ["n1", "n2", "n3"], "hiddenNodeIds": ["h0"]}
            ],
            "targetIds": ["n2"],
            "perAppTargets": {"app.a": "node:n2", "app.b": "node:n1", "app.c": "direct"},
            "automation": {"enabled": true, "nodeIds": ["n1", "n2"], "russianEntryNodeIds": ["n2", "n1"]}
        }),
    ));
    cases.push((
        "deleteNodes: local subscription removes target permanently without hiding",
        json!({
            "op": "deleteNodes",
            "selectedNodeId": "l1",
            "subscriptions": [
                {"id": "local", "isLocal": true, "nodeIds": ["l1", "l2"], "hiddenNodeIds": []}
            ],
            "targetIds": ["l2"],
            "perAppTargets": {"app.a": "node:l2", "app.b": "proxy:127.0.0.1:1080"},
            "automation": {"enabled": true, "nodeIds": ["l2"], "russianEntryNodeIds": ["l2"]}
        }),
    ));
    cases.push((
        "deleteNodes: cross-subscription batch hides remote and removes local atomically",
        json!({
            "op": "deleteNodes",
            "selectedNodeId": "r1",
            "subscriptions": [
                {"id": "remote", "isLocal": false, "nodeIds": ["r1", "r2", "r3"], "hiddenNodeIds": []},
                {"id": "local", "isLocal": true, "nodeIds": ["l1", "l2"], "hiddenNodeIds": []}
            ],
            "targetIds": ["r2", "l2", "r3"],
            "perAppTargets": {"app.r": "node:r3", "app.l": "node:l2", "app.keep": "node:l1"},
            "automation": {"enabled": true, "nodeIds": ["r1", "r2", "l2"], "russianEntryNodeIds": ["r2"]}
        }),
    ));
    cases.push((
        "deleteNodes: duplicate targetIds deduplicate cleanly",
        json!({
            "op": "deleteNodes",
            "selectedNodeId": "n1",
            "subscriptions": [
                {"id": "remote", "isLocal": false, "nodeIds": ["n1", "n2"], "hiddenNodeIds": []}
            ],
            "targetIds": ["n2", "n2"],
            "perAppTargets": {},
            "automation": {"enabled": false, "nodeIds": [], "russianEntryNodeIds": []}
        }),
    ));
    cases.push((
        "deleteNodes: empty targetIds fails with emptyTargets",
        json!({
            "op": "deleteNodes",
            "selectedNodeId": "n1",
            "subscriptions": [
                {"id": "remote", "isLocal": false, "nodeIds": ["n1", "n2"], "hiddenNodeIds": []}
            ],
            "targetIds": [],
            "perAppTargets": {},
            "automation": {"enabled": false, "nodeIds": [], "russianEntryNodeIds": []}
        }),
    ));
    cases.push((
        "deleteNodes: batch containing selectedNodeId fails atomically with cannotDeleteSelected",
        json!({
            "op": "deleteNodes",
            "selectedNodeId": "n1",
            "subscriptions": [
                {"id": "remote", "isLocal": false, "nodeIds": ["n1", "n2", "n3"], "hiddenNodeIds": []}
            ],
            "targetIds": ["n2", "n1"],
            "perAppTargets": {"app.a": "node:n2"},
            "automation": {"enabled": true, "nodeIds": ["n1", "n2"], "russianEntryNodeIds": []}
        }),
    ));
    cases.push((
        "deleteNodes: missing or already-hidden target fails atomically with notFound",
        json!({
            "op": "deleteNodes",
            "selectedNodeId": "n1",
            "subscriptions": [
                {"id": "remote", "isLocal": false, "nodeIds": ["n1", "n2"], "hiddenNodeIds": ["h1"]}
            ],
            "targetIds": ["n2", "h1"],
            "perAppTargets": {},
            "automation": {"enabled": false, "nodeIds": [], "russianEntryNodeIds": []}
        }),
    ));
    cases.push((
        "deleteNodes: batch removing last shown node in a subscription fails atomically with cannotDeleteLastNode",
        json!({
            "op": "deleteNodes",
            "selectedNodeId": "other",
            "subscriptions": [
                {"id": "s1", "isLocal": false, "nodeIds": ["n1", "n2"], "hiddenNodeIds": []},
                {"id": "s2", "isLocal": true, "nodeIds": ["other"], "hiddenNodeIds": []}
            ],
            "targetIds": ["n1", "n2"],
            "perAppTargets": {},
            "automation": {"enabled": false, "nodeIds": [], "russianEntryNodeIds": []}
        }),
    ));

    // --- 6. showNode ---
    cases.push((
        "showNode: appends hidden node to shown nodeIds and removes from hiddenNodeIds",
        json!({
            "op": "showNode",
            "subscriptions": [
                {"id": "s1", "nodeIds": ["n1"], "hiddenNodeIds": ["h1", "h2"]}
            ],
            "nodeId": "h1"
        }),
    ));
    cases.push((
        "showNode: locates hidden node in second subscription",
        json!({
            "op": "showNode",
            "subscriptions": [
                {"id": "s1", "nodeIds": ["n1"], "hiddenNodeIds": []},
                {"id": "s2", "nodeIds": ["n2"], "hiddenNodeIds": ["h2"]}
            ],
            "nodeId": "h2"
        }),
    ));
    cases.push((
        "showNode: unknown or already-shown node returns notFound",
        json!({
            "op": "showNode",
            "subscriptions": [
                {"id": "s1", "nodeIds": ["n1"], "hiddenNodeIds": ["h1"]}
            ],
            "nodeId": "n1"
        }),
    ));

    // --- 7. reconcileCatalog ---
    cases.push((
        "reconcileCatalog: preserves valid selection, automation, perAppTargets, and assignments",
        json!({
            "op": "reconcileCatalog",
            "selectedNodeId": "n1",
            "subscriptions": [
                {"id": "s1", "nodeIds": ["n1", "n2"]}
            ],
            "removedSourceId": null,
            "assignments": {"s1": "r1"},
            "perAppTargets": {"app.a": "node:n2", "app.b": "direct"},
            "automation": {"enabled": true, "nodeIds": ["n1", "n2"], "russianEntryNodeIds": ["n2"]}
        }),
    ));
    cases.push((
        "reconcileCatalog: clears missing selection and prunes automation and russianEntryNodeIds",
        json!({
            "op": "reconcileCatalog",
            "selectedNodeId": "gone",
            "subscriptions": [
                {"id": "s1", "nodeIds": ["n1"]}
            ],
            "removedSourceId": null,
            "assignments": {"s1": "r1"},
            "perAppTargets": {"app.a": "node:n1"},
            "automation": {"enabled": true, "nodeIds": ["gone", "n1"], "russianEntryNodeIds": ["gone", "n1"]}
        }),
    ));
    cases.push((
        "reconcileCatalog: disables automation when no listed node survives",
        json!({
            "op": "reconcileCatalog",
            "selectedNodeId": "n1",
            "subscriptions": [
                {"id": "s1", "nodeIds": ["n1"]}
            ],
            "removedSourceId": null,
            "assignments": {},
            "perAppTargets": {},
            "automation": {"enabled": true, "nodeIds": ["gone1", "gone2"], "russianEntryNodeIds": ["gone1"]}
        }),
    ));
    cases.push((
        "reconcileCatalog: removedSourceId excludes source nodes, drops assignment, rewrites perAppTargets, clears selection",
        json!({
            "op": "reconcileCatalog",
            "selectedNodeId": "s2-n1",
            "subscriptions": [
                {"id": "s1", "nodeIds": ["s1-n1"]},
                {"id": "s2", "nodeIds": ["s2-n1", "s2-n2"]}
            ],
            "removedSourceId": "s2",
            "assignments": {"s1": "r1", "s2": "r2"},
            "perAppTargets": {"app.gone": "node:s2-n2", "app.keep": "node:s1-n1", "app.proxy": "proxy:127.0.0.1:8080"},
            "automation": {"enabled": true, "nodeIds": ["s2-n1", "s1-n1"], "russianEntryNodeIds": ["s2-n1"]}
        }),
    ));
    cases.push((
        "reconcileCatalog: removedSourceId scopes perAppTargets remapping to removed source and keeps unrelated missing targets",
        json!({
            "op": "reconcileCatalog",
            "selectedNodeId": "s1-n1",
            "subscriptions": [
                {"id": "s1", "nodeIds": ["s1-n1"]},
                {"id": "s2", "nodeIds": ["s2-n1"]}
            ],
            "removedSourceId": "s2",
            "assignments": {"s1": "r1", "s2": "r2"},
            "perAppTargets": {
                "app.missing": "node:gone",
                "app.removed": "node:s2-n1",
                "app.kept": "node:s1-n1"
            },
            "automation": {"enabled": false, "nodeIds": [], "russianEntryNodeIds": []}
        }),
    ));
    cases.push((
        "reconcileCatalog: rewrites dangling node targets to routing while keeping non-node targets",
        json!({
            "op": "reconcileCatalog",
            "selectedNodeId": null,
            "subscriptions": [
                {"id": "s1", "nodeIds": ["n1"]}
            ],
            "removedSourceId": null,
            "assignments": {},
            "perAppTargets": {
                "app.dangling": "node:missing",
                "app.live": "node:n1",
                "app.direct": "direct",
                "app.routing": "routing",
                "app.proxy": "proxy:socks5://127.0.0.1:1080"
            },
            "automation": {"enabled": false, "nodeIds": [], "russianEntryNodeIds": []}
        }),
    ));

    cases
}

#[test]
fn catalog_mutation_fixture() {
    let cases = catalog_mutation_cases();
    assert!(
        cases.len() >= 40,
        "expected >= 40 cases, got {}",
        cases.len()
    );
    let mut expected_cases = Vec::with_capacity(cases.len());
    for (name, payload) in cases {
        let (status, response) = call("catalogMutation", payload.clone());
        assert_eq!(status, ELARNI_STATUS_OK, "{name}: {response}");
        assert_eq!(response["schemaVersion"], 1, "{name}: {response}");
        expected_cases.push(json!({
            "name": name,
            "payload": payload,
            "response": response,
        }));
    }

    let header = [
        ("schemaVersion", json!(1)),
        ("about", json!(CATALOG_MUTATIONS_ABOUT)),
    ];
    let expected_text = fixture_text(&header, &[("cases", &expected_cases)], 1);
    assert_golden(
        CATALOG_MUTATIONS_FIXTURE,
        &expected_text,
        "catalog_mutation_fixture",
        |case| call("catalogMutation", case["payload"].clone()),
    );
}

#[test]
fn catalog_mutation_rejects_malformed_and_positional_payloads() {
    let valid_feed = base_feed();
    let valid_delete = json!({
        "op": "deleteNodes",
        "selectedNodeId": "n1",
        "subscriptions": [{"id": "s1", "isLocal": false, "nodeIds": ["n1", "n2"], "hiddenNodeIds": []}],
        "targetIds": ["n2"],
        "perAppTargets": {},
        "automation": {"enabled": false, "nodeIds": [], "russianEntryNodeIds": []}
    });
    let valid_reconcile = json!({
        "op": "reconcileCatalog",
        "selectedNodeId": "n1",
        "subscriptions": [{"id": "s1", "nodeIds": ["n1"]}],
        "removedSourceId": null,
        "assignments": {},
        "perAppTargets": {},
        "automation": {"enabled": false, "nodeIds": [], "russianEntryNodeIds": []}
    });

    let mut bad_payloads = vec![
        // Non-object top-level payload & missing/non-string/unknown op
        json!(null),
        json!([]),
        json!(["refreshPlan", "cancelled", 1, 1]),
        json!("refreshPlan"),
        json!(42),
        json!({}),
        json!({"op": null}),
        json!({"op": 0}),
        json!({"op": ["refreshPlan"]}),
        json!({"op": {"refreshPlan": null}}),
        json!({"op": "unknownOp"}),
        // refreshPlan: non-string outcome, missing required fields, unknown fields, positional feed/nested arrays
        json!({"op": "refreshPlan", "outcome": 0, "expectedRevision": 1, "currentRevision": 1}),
        json!({"op": "refreshPlan", "outcome": {"cancelled": null}, "expectedRevision": 1, "currentRevision": 1}),
        json!({"op": "refreshPlan", "outcome": "unknown", "expectedRevision": 1, "currentRevision": 1}),
        json!({"op": "refreshPlan", "outcome": "cancelled", "expectedRevision": 1}),
        json!({"op": "refreshPlan", "outcome": "cancelled", "currentRevision": 1}),
        json!({"op": "refreshPlan", "outcome": "cancelled", "expectedRevision": 1, "currentRevision": 1, "extra": true}),
        json!({"op": "refreshPlan", "outcome": "feed", "expectedRevision": 1, "currentRevision": 1}),
        json!({"op": "refreshPlan", "outcome": "feed", "expectedRevision": 1, "currentRevision": 1, "feed": null}),
        json!({"op": "refreshPlan", "outcome": "feed", "expectedRevision": 1, "currentRevision": 1, "feed": []}),
        json!({"op": "refreshPlan", "outcome": "cancelled", "expectedRevision": 1, "currentRevision": 1, "feed": "bad"}),
        // deleteNodes: positional arrays, missing required fields, unknown fields, duplicate subs/nodes
        json!({"op": "deleteNodes", "subscriptions": [["s1", false, ["n1"], []]], "targetIds": ["n1"], "perAppTargets": {}, "automation": {"enabled": false, "nodeIds": [], "russianEntryNodeIds": []}}),
        json!({"op": "deleteNodes", "subscriptions": [], "targetIds": ["n1"], "perAppTargets": [], "automation": {"enabled": false, "nodeIds": [], "russianEntryNodeIds": []}}),
        json!({"op": "deleteNodes", "subscriptions": [], "targetIds": ["n1"], "perAppTargets": {}, "automation": [false, [], []]}),
        json!({"op": "deleteNodes", "subscriptions": [], "perAppTargets": {}, "automation": {"enabled": false, "nodeIds": [], "russianEntryNodeIds": []}}),
        json!({"op": "deleteNodes", "subscriptions": [], "targetIds": [], "perAppTargets": {}, "automation": {"enabled": false, "nodeIds": [], "russianEntryNodeIds": []}, "extra": 1}),
        json!({"op": "deleteNodes", "selectedNodeId": "n1", "subscriptions": [{"id": "s1", "isLocal": false, "nodeIds": ["n1", "n2"], "hiddenNodeIds": []}], "targetIds": ["n2"], "perAppTargets": {}, "automation": {"enabled": false, "nodeIds": [], "russianEntryNodeIds": []}, "allowDeleteSelected": true}),
        json!({"op": "deleteNodes", "selectedNodeId": "n1", "subscriptions": [{"id": "s1", "isLocal": false, "nodeIds": ["n1", "n2"], "hiddenNodeIds": []}], "targetIds": ["n2"], "perAppTargets": {}, "automation": {"enabled": false, "nodeIds": [], "russianEntryNodeIds": []}, "allowDeleteLastNode": true}),
        json!({"op": "deleteNodes", "subscriptions": [{"id": "s1", "isLocal": false, "nodeIds": ["n1"], "hiddenNodeIds": []}, {"id": "s1", "isLocal": false, "nodeIds": ["n2"], "hiddenNodeIds": []}], "targetIds": ["n2"], "perAppTargets": {}, "automation": {"enabled": false, "nodeIds": [], "russianEntryNodeIds": []}}),
        json!({"op": "deleteNodes", "subscriptions": [{"id": "s1", "isLocal": false, "nodeIds": ["n1"], "hiddenNodeIds": []}, {"id": "s2", "isLocal": false, "nodeIds": ["n1"], "hiddenNodeIds": []}], "targetIds": ["n1"], "perAppTargets": {}, "automation": {"enabled": false, "nodeIds": [], "russianEntryNodeIds": []}}),
        // showNode: positional arrays, missing required fields, unknown fields
        json!({"op": "showNode", "subscriptions": [["s1", [], ["h1"]]], "nodeId": "h1"}),
        json!({"op": "showNode", "subscriptions": []}),
        json!({"op": "showNode", "nodeId": "h1"}),
        json!({"op": "showNode", "subscriptions": [], "nodeId": "h1", "extra": 1}),
        // reconcileCatalog: positional arrays, missing required fields, unknown fields
        json!({"op": "reconcileCatalog", "subscriptions": [["s1", ["n1"]]], "assignments": {}, "perAppTargets": {}, "automation": {"enabled": false, "nodeIds": [], "russianEntryNodeIds": []}}),
        json!({"op": "reconcileCatalog", "subscriptions": [], "assignments": [], "perAppTargets": {}, "automation": {"enabled": false, "nodeIds": [], "russianEntryNodeIds": []}}),
        json!({"op": "reconcileCatalog", "subscriptions": [], "assignments": {}, "perAppTargets": [], "automation": {"enabled": false, "nodeIds": [], "russianEntryNodeIds": []}}),
        json!({"op": "reconcileCatalog", "subscriptions": [], "assignments": {}, "perAppTargets": {}, "automation": [false, [], []]}),
        json!({"op": "reconcileCatalog", "subscriptions": [], "perAppTargets": {}, "automation": {"enabled": false, "nodeIds": [], "russianEntryNodeIds": []}}),
        json!({"op": "reconcileCatalog", "subscriptions": [], "assignments": {}, "perAppTargets": {}, "automation": {"enabled": false, "nodeIds": [], "russianEntryNodeIds": []}, "extra": 1}),
    ];

    // Nested feed mutations: positional arrays, non-string action, unknown keys, missing required fields, bad refs
    let bad_feed = |change: fn(&mut Value)| {
        let mut feed = valid_feed.clone();
        change(&mut feed);
        feed_request(feed)
    };
    bad_payloads.extend([
        bad_feed(|feed| feed["previousNodes"] = json!([["n1", "xrayProfile", false, false]])),
        bad_feed(|feed| feed["previousNodes"][0]["groupOverrides"] = json!([])),
        bad_feed(|feed| {
            feed["mergedNodes"] = json!([[0, "n1", false, true, "xrayProfile", "US 1"]]);
        }),
        bad_feed(|feed| feed["mergeSelection"] = json!(["keep", []])),
        bad_feed(|feed| feed["mergeSelection"] = json!({"action": 0, "candidates": []})),
        bad_feed(|feed| {
            feed["mergeSelection"] =
                json!({"action": "replace", "candidates": [{"id": "a", "position": 0}]});
        }),
        bad_feed(|feed| {
            feed["mergeSelection"] = json!({"action": "replace", "candidates": [{"position": 5}]});
        }),
        bad_feed(|feed| feed["recovery"] = json!([false, [], []])),
        bad_feed(|feed| feed["skipped"] = json!([0, []])),
        bad_feed(|feed| feed["previousFormatLinks"] = json!([])),
        bad_feed(|feed| feed["feedFormatLinks"] = json!([])),
        bad_feed(|feed| {
            feed.as_object_mut().unwrap().remove("importedCount");
        }),
        bad_feed(|feed| {
            feed.as_object_mut().unwrap().remove("providerHideURL");
        }),
        bad_feed(|feed| feed["extra"] = json!(1)),
        bad_feed(|feed| feed["mergedNodes"][0]["previousId"] = json!("missing-prev")),
        bad_feed(|feed| {
            feed["mergedNodes"][0]["previousId"] = Value::Null;
            feed["newNodeIds"] = json!([]);
        }),
        bad_feed(|feed| {
            feed["importedCount"] = json!(2);
            feed["mergedNodes"] = json!([
                {"position": 0, "previousId": "n1", "hidden": false, "unchanged": true, "format": "xrayProfile", "name": "A"},
                {"position": 1, "previousId": null, "hidden": false, "unchanged": false, "format": "xrayProfile", "name": "B"}
            ]);
            feed["newNodeIds"] = json!(["n1"]);
        }),
    ]);
    {
        let mut req = valid_delete.clone();
        req["automation"].as_object_mut().unwrap().remove("enabled");
        bad_payloads.push(req);
    }
    {
        let mut req = valid_reconcile.clone();
        req["automation"]
            .as_object_mut()
            .unwrap()
            .remove("russianEntryNodeIds");
        bad_payloads.push(req);
    }

    for payload in bad_payloads {
        let (status, reply) = call("catalogMutation", payload.clone());
        assert_eq!(status, ELARNI_STATUS_INVALID_ARGUMENT, "{payload}: {reply}");
    }
}

#[test]
fn catalog_mutation_handles_multi_subscription_catalog_above_per_subscription_cap() {
    let sub_a: Vec<String> = (0..9000).map(|i| format!("a-{i}")).collect();
    let sub_b: Vec<String> = (0..9000).map(|i| format!("b-{i}")).collect();

    let (status, del_reply) = call(
        "catalogMutation",
        json!({
            "op": "deleteNodes",
            "selectedNodeId": "a-0",
            "subscriptions": [
                {"id": "sub-a", "isLocal": false, "nodeIds": sub_a, "hiddenNodeIds": []},
                {"id": "sub-b", "isLocal": true, "nodeIds": sub_b, "hiddenNodeIds": []}
            ],
            "targetIds": ["b-8999"],
            "perAppTargets": {"app.b": "node:b-8999"},
            "automation": {"enabled": true, "nodeIds": ["a-0", "b-8999"], "russianEntryNodeIds": []}
        }),
    );
    assert_eq!(status, ELARNI_STATUS_OK, "{del_reply}");
    assert_eq!(del_reply["ok"], true);
    assert_eq!(del_reply["remappedPerAppTargets"]["app.b"], "routing");

    let (status, show_reply) = call(
        "catalogMutation",
        json!({
            "op": "showNode",
            "subscriptions": [
                {"id": "sub-a", "nodeIds": sub_a, "hiddenNodeIds": ["a-hidden"]},
                {"id": "sub-b", "nodeIds": sub_b, "hiddenNodeIds": []}
            ],
            "nodeId": "a-hidden"
        }),
    );
    assert_eq!(status, ELARNI_STATUS_OK, "{show_reply}");
    assert_eq!(show_reply["ok"], true);
    assert_eq!(show_reply["subscriptionId"], "sub-a");

    let (status, rec_reply) = call(
        "catalogMutation",
        json!({
            "op": "reconcileCatalog",
            "selectedNodeId": "a-0",
            "subscriptions": [
                {"id": "sub-a", "nodeIds": sub_a},
                {"id": "sub-b", "nodeIds": sub_b}
            ],
            "removedSourceId": "sub-b",
            "assignments": {"sub-a": "r1", "sub-b": "r2"},
            "perAppTargets": {"app.b": "node:b-0", "app.missing": "node:gone"},
            "automation": {"enabled": true, "nodeIds": ["a-0", "b-0"], "russianEntryNodeIds": []}
        }),
    );
    assert_eq!(status, ELARNI_STATUS_OK, "{rec_reply}");
    assert_eq!(rec_reply["knownNodeIds"].as_array().unwrap().len(), 9000);
    assert_eq!(rec_reply["perAppTargets"]["app.b"], "routing");
    assert_eq!(rec_reply["perAppTargets"]["app.missing"], "node:gone");
}

const CATALOG_BACKUP_FIXTURE: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/tests/fixtures/catalog_backup.json"
);

#[test]
fn catalog_backup_fixture_matches_the_library() {
    let committed_text = std::fs::read_to_string(CATALOG_BACKUP_FIXTURE)
        .expect("missing catalog_backup.json fixture");
    let committed: Value = serde_json::from_str(&committed_text).unwrap();
    assert_eq!(committed["schemaVersion"], json!(1));
    let about = committed["about"].as_str().unwrap();
    let cases = committed["cases"].as_array().unwrap();
    assert!(cases.len() >= 30, "expected 30+ cases, got {}", cases.len());

    let mut seen_names = std::collections::HashSet::new();
    let mut saw_hidden_fallback_regression = false;
    let mut regenerated = Vec::with_capacity(cases.len());
    for case in cases {
        let name = case["name"].as_str().unwrap();
        assert!(seen_names.insert(name), "duplicate fixture case: {name}");
        assert_eq!(case["operation"], json!("catalogBackup"), "{name}");
        let payload = case["payload"].clone();
        let (status, actual) = call("catalogBackup", payload.clone());
        assert_eq!(status, ELARNI_STATUS_OK, "{name}: {actual}");
        assert_eq!(actual["schemaVersion"], json!(1), "{name}: {actual}");
        if name == "restore_per_app_hidden_direct_id_falls_back_to_shown_identity" {
            saw_hidden_fallback_regression = true;
            assert_eq!(actual["ok"], json!(true), "{name}: {actual}");
            assert_eq!(
                actual["restoredTargetNodeIds"],
                json!({"dev-h": "new-shown-h-1"}),
                "{name}: {actual}"
            );
            assert_eq!(
                actual["remappedPerAppTargets"],
                json!({"com.app": "node:new-shown-h-1"}),
                "{name}: {actual}"
            );
            assert_eq!(actual["movedApps"], json!([]), "{name}: {actual}");
        }
        regenerated.push(json!({
            "name": name,
            "operation": "catalogBackup",
            "payload": payload,
            "response": actual,
        }));
    }
    assert!(
        saw_hidden_fallback_regression,
        "missing hidden-direct-ID shown-identity fallback regression case"
    );

    let header = [("schemaVersion", json!(1)), ("about", json!(about))];
    let expected_text = fixture_text(&header, &[("cases", &regenerated)], 1);
    assert_golden(
        CATALOG_BACKUP_FIXTURE,
        &expected_text,
        "catalog_backup_fixture",
        |case| call("catalogBackup", case["payload"].clone()),
    );
}

#[test]
fn catalog_backup_malformed_requests_are_refused() {
    let valid_export = json!({
        "op": "exportPlan",
        "subscriptions": [],
        "routes": [],
        "assignments": {},
        "selectedNodeId": null,
    });
    let valid_restore = json!({
        "op": "restorePlan",
        "subscriptions": [],
        "routes": [],
        "assignments": {},
        "selectedNodeId": null,
        "hostIds": {"sourceIds": [], "nodeIds": [], "routeIds": []},
        "previousNodes": [],
    });

    for payload in [
        // Non-object top-level payload & positional arrays.
        json!(null),
        json!(true),
        json!(42),
        json!("exportPlan"),
        json!(["exportPlan", [], [], {}, null]),
        json!(["restorePlan", [], [], {}, null, [[], [], []], []]),
        // Missing, non-string, or unknown op.
        json!({}),
        json!({"op": null}),
        json!({"op": 1}),
        json!({"op": "unknownOp"}),
        // Missing required fields (no #[serde(default)]).
        json!({"op": "exportPlan"}),
        json!({"op": "exportPlan", "subscriptions": [], "routes": []}),
        json!({"op": "exportPlan", "subscriptions": [{"id": "s1", "name": "S1"}], "routes": [], "assignments": {}}),
        json!({"op": "restorePlan"}),
        json!({"op": "restorePlan", "subscriptions": [], "routes": [], "assignments": {}, "previousNodes": []}),
        json!({"op": "restorePlan", "subscriptions": [], "routes": [], "assignments": {}, "hostIds": {"sourceIds": [], "nodeIds": []}, "previousNodes": []}),
        json!({"op": "restorePlan", "subscriptions": [{"id": "s1", "isLocal": true, "nodes": [], "hiddenNodes": []}], "routes": [], "assignments": {}, "hostIds": {"sourceIds": ["a"], "nodeIds": [], "routeIds": []}, "previousNodes": []}),
        // Positional arrays for nested structs/maps.
        json!({"op": "exportPlan", "subscriptions": [["s1", "S1", true, false, false, []]], "routes": [], "assignments": {}}),
        json!({"op": "exportPlan", "subscriptions": [], "routes": [["r1", null]], "assignments": {}}),
        json!({"op": "exportPlan", "subscriptions": [], "routes": [], "assignments": []}),
        json!({"op": "restorePlan", "subscriptions": [["s1", true, false, [], []]], "routes": [], "assignments": {}, "hostIds": {"sourceIds": ["a"], "nodeIds": [], "routeIds": []}, "previousNodes": []}),
        json!({"op": "restorePlan", "subscriptions": [{"id": "s1", "isLocal": true, "manualRouting": false, "nodes": [["n1", "xrayProfile", null]], "hiddenNodes": []}], "routes": [], "assignments": {}, "hostIds": {"sourceIds": ["a"], "nodeIds": ["b"], "routeIds": []}, "previousNodes": []}),
        json!({"op": "restorePlan", "subscriptions": [{"id": "s1", "isLocal": true, "manualRouting": false, "nodes": [], "hiddenNodes": [["h1", "xrayProfile", null]]}], "routes": [], "assignments": {}, "hostIds": {"sourceIds": ["a"], "nodeIds": ["b"], "routeIds": []}, "previousNodes": []}),
        json!({"op": "restorePlan", "subscriptions": [], "routes": [["r1", null]], "assignments": {}, "hostIds": {"sourceIds": [], "nodeIds": [], "routeIds": ["r"]}, "previousNodes": []}),
        json!({"op": "restorePlan", "subscriptions": [], "routes": [], "assignments": {}, "hostIds": [[], [], []], "previousNodes": []}),
        json!({"op": "restorePlan", "subscriptions": [], "routes": [], "assignments": {}, "hostIds": {"sourceIds": [], "nodeIds": [], "routeIds": []}, "previousNodes": [["p1", "xrayProfile", null]]}),
        json!({"op": "restorePlan", "subscriptions": [], "routes": [], "assignments": [], "hostIds": {"sourceIds": [], "nodeIds": [], "routeIds": []}, "previousNodes": []}),
        json!({"op": "restorePlan", "subscriptions": [], "routes": [], "assignments": {}, "hostIds": {"sourceIds": [], "nodeIds": [], "routeIds": []}, "previousNodes": [], "perAppTargets": []}),
        json!({"op": "restorePlan", "subscriptions": [], "routes": [], "assignments": {}, "hostIds": {"sourceIds": [], "nodeIds": [], "routeIds": []}, "previousNodes": [], "perAppProcesses": {}}),
        json!({"op": "restorePlan", "subscriptions": [], "routes": [], "assignments": {}, "hostIds": {"sourceIds": [], "nodeIds": [], "routeIds": []}, "previousNodes": [], "perAppServerIds": "n1"}),
        // Unknown fields (deny_unknown_fields at every level).
        json!({"op": "exportPlan", "subscriptions": [], "routes": [], "assignments": {}, "extra": 1}),
        json!({"op": "exportPlan", "subscriptions": [{"id": "s1", "name": "S1", "isLocal": true, "hideUrl": false, "hasHiddenLocalNode": false, "shownNodeIds": [], "extra": 1}], "routes": [], "assignments": {}}),
        json!({"op": "exportPlan", "subscriptions": [], "routes": [{"id": "r1", "extra": 1}], "assignments": {}}),
        json!({"op": "restorePlan", "subscriptions": [], "routes": [], "assignments": {}, "hostIds": {"sourceIds": [], "nodeIds": [], "routeIds": []}, "previousNodes": [], "extra": 1}),
        json!({"op": "restorePlan", "subscriptions": [], "routes": [], "assignments": {}, "hostIds": {"sourceIds": [], "nodeIds": [], "routeIds": [], "extra": []}, "previousNodes": []}),
        json!({"op": "restorePlan", "subscriptions": [{"id": "s1", "isLocal": true, "manualRouting": false, "nodes": [{"id": "n1", "format": "xrayProfile", "extra": 1}], "hiddenNodes": []}], "routes": [], "assignments": {}, "hostIds": {"sourceIds": ["a"], "nodeIds": ["b"], "routeIds": []}, "previousNodes": []}),
        // Invalid enum / field types (including serde unit-enum object shapes).
        json!({"op": "restorePlan", "subscriptions": [{"id": "s1", "isLocal": true, "manualRouting": false, "nodes": [{"id": "n1", "format": "xrayOutbound"}], "hiddenNodes": []}], "routes": [], "assignments": {}, "hostIds": {"sourceIds": ["a"], "nodeIds": ["b"], "routeIds": []}, "previousNodes": []}),
        json!({"op": "restorePlan", "subscriptions": [{"id": "s1", "isLocal": true, "manualRouting": false, "nodes": [{"id": "n1", "format": {"xrayProfile": null}}], "hiddenNodes": []}], "routes": [], "assignments": {}, "hostIds": {"sourceIds": ["a"], "nodeIds": ["b"], "routeIds": []}, "previousNodes": []}),
        json!({"op": "restorePlan", "subscriptions": [{"id": "s1", "isLocal": true, "manualRouting": false, "nodes": [{"id": "n1", "format": {"telegram": null}}], "hiddenNodes": []}], "routes": [], "assignments": {}, "hostIds": {"sourceIds": ["a"], "nodeIds": ["b"], "routeIds": []}, "previousNodes": []}),
        json!({"op": "restorePlan", "subscriptions": [{"id": "s1", "isLocal": true, "manualRouting": false, "nodes": [], "hiddenNodes": [{"id": "h1", "format": {"xrayProfile": null}}]}], "routes": [], "assignments": {}, "hostIds": {"sourceIds": ["a"], "nodeIds": ["b"], "routeIds": []}, "previousNodes": []}),
        json!({"op": "restorePlan", "subscriptions": [{"id": "s1", "isLocal": true, "manualRouting": false, "nodes": [], "hiddenNodes": [{"id": "h1", "format": {"telegram": null}}]}], "routes": [], "assignments": {}, "hostIds": {"sourceIds": ["a"], "nodeIds": ["b"], "routeIds": []}, "previousNodes": []}),
        json!({"op": "restorePlan", "subscriptions": [], "routes": [], "assignments": {}, "hostIds": {"sourceIds": [], "nodeIds": [], "routeIds": []}, "previousNodes": [{"id": "p1", "format": "bogus"}]}),
        json!({"op": "restorePlan", "subscriptions": [], "routes": [], "assignments": {}, "hostIds": {"sourceIds": [], "nodeIds": [], "routeIds": []}, "previousNodes": [{"id": "p1", "format": {"xrayProfile": null}}]}),
        json!({"op": "restorePlan", "subscriptions": [], "routes": [], "assignments": {}, "hostIds": {"sourceIds": [], "nodeIds": [], "routeIds": []}, "previousNodes": [{"id": "p1", "format": {"telegram": null}}]}),
        json!({"op": "exportPlan", "subscriptions": [{"id": "s1", "name": "S1", "isLocal": true, "hideUrl": "yes", "hasHiddenLocalNode": false, "shownNodeIds": []}], "routes": [], "assignments": {}}),
        json!({"op": "exportPlan", "subscriptions": [], "routes": [], "assignments": {}, "selectedNodeId": 123}),
    ] {
        let (status, reply) = call("catalogBackup", payload.clone());
        assert_eq!(status, ELARNI_STATUS_INVALID_ARGUMENT, "{payload}: {reply}");
    }

    // Sanity check valid baselines succeed.
    assert_eq!(call("catalogBackup", valid_export).0, ELARNI_STATUS_OK);
    assert_eq!(call("catalogBackup", valid_restore).0, ELARNI_STATUS_OK);
}

#[test]
fn catalog_backup_restore_handles_16385_previous_nodes_without_targets() {
    let previous_nodes: Vec<Value> = (0..16_385)
        .map(|i| json!({"id": format!("prev-{i}"), "format": "telegram", "identity": null}))
        .collect();
    let (status, reply) = call(
        "catalogBackup",
        json!({
            "op": "restorePlan",
            "subscriptions": [],
            "routes": [],
            "assignments": {},
            "selectedNodeId": null,
            "hostIds": {"sourceIds": [], "nodeIds": [], "routeIds": []},
            "previousNodes": previous_nodes,
        }),
    );
    assert_eq!(status, ELARNI_STATUS_OK, "{reply}");
    assert_eq!(reply["ok"], json!(true), "{reply}");
}

#[test]
fn catalog_backup_cross_writer_profile_compiles_with_select_group() {
    let profile = json!({
        "outbounds": [
            {"tag": "one", "protocol": "socks", "settings": {"servers": [{"address": "127.0.0.1", "port": 1081}]}},
            {"tag": "two", "protocol": "socks", "settings": {"servers": [{"address": "127.0.0.1", "port": 1082}]}},
            {"tag": "PROXY", "protocol": "blackhole"}
        ],
        "elarniGroups": [
            {"name": "PROXY", "type": "select", "options": ["one", "two"], "selected": "two"}
        ],
        "routing": {"rules": [{"type": "field", "network": "tcp,udp", "outboundTag": "PROXY"}]}
    });
    let (status, compiled) = call(
        "compileProfile",
        json!({
            "profile": profile,
            "socksPort": 10808
        }),
    );
    assert_eq!(status, ELARNI_STATUS_OK, "{compiled}");
    let cfg: Value = serde_json::from_str(compiled["configUtf8"].as_str().unwrap()).unwrap();
    let proxy = outbound(&cfg, "PROXY");
    assert_eq!(proxy["settings"]["servers"][0]["port"], json!(1082));
}

#[test]
fn refresh_plan_preserves_anchor_selection_from_provider_reserve() {
    let (status, reply) = call(
        "catalogMutation",
        json!({
            "op": "refreshPlan",
            "outcome": "feed",
            "expectedRevision": 1,
            "currentRevision": 1,
            "feed": {
                "importedCount": 2,
                "notices": [],
                "previousNodes": [
                    {"id": "n-auto", "format": "xrayProfile", "hidden": false, "favorite": false, "providerName": "Auto"},
                    {"id": "n-nl", "format": "xrayProfile", "hidden": false, "favorite": false, "providerName": "NL"}
                ],
                "mergedNodes": [
                    {"position": 0, "previousId": "n-auto", "hidden": false, "unchanged": true, "format": "xrayProfile", "name": "Auto"},
                    {"position": 1, "previousId": "n-nl", "hidden": false, "unchanged": true, "format": "xrayProfile", "name": "NL"}
                ],
                "newNodeIds": [],
                "mergeSelection": {"action": "anchor", "candidates": [{"position": 1}]},
                "selectionAtMerge": "n-auto",
                "currentSelected": "n-auto",
                "explicitImport": false,
                "recovery": {"enabled": false, "nodeIds": [], "eligibleElsewhere": []},
                "skipped": {"count": 0, "kinds": []},
                "providerHideURL": false,
                "previousHideURL": false,
                "previousFormatLinks": {},
                "feedFormatLinks": {},
                "migratedUrl": null
            }
        }),
    );
    assert_eq!(status, ELARNI_STATUS_OK, "{reply}");
    assert_eq!(reply["action"], json!("apply"));
    assert_eq!(reply["apply"], json!(true));
    assert_eq!(reply["selectedAction"], json!("anchor"));
    assert_eq!(reply["selectedNodeId"], json!("n-nl"));
    assert_eq!(reply["replacementCandidates"], json!(["n-nl"]));
    assert_eq!(reply["endedSelection"], json!(false));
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
    let facts = reply.nodes[0].facts.clone().unwrap();
    let (digest, stable_digest) = (facts.identity_digest, facts.stable_identity_digest);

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

#[test]
fn subscription_merge_reserve_group_respects_policy_group_import_version() {
    let socks = |tag: &str, host: &str, port: u16| json!({"tag": tag, "protocol": "socks", "settings": {"servers": [{"address": host, "port": port}]}});
    let auto_profile = |host: &str, port: u16| {
        json!({
            "outbounds": [
                {"tag": "PROXY", "protocol": "blackhole", "settings": {}},
                socks("main", host, port),
                socks("aux", "aux.reserve.test", port + 100),
                {"tag": "AUTO", "protocol": "blackhole", "settings": {}}
            ],
            "elarniGroups": [
                {"name": "AUTO", "type": "fallback", "options": ["main", "aux"], "intervalSeconds": 120},
                {"name": "PROXY", "type": "select", "options": ["main", "AUTO"], "selected": "main"}
            ],
            "routing": {
                "rules": [
                    {"type": "field", "network": "tcp,udp", "outboundTag": "PROXY"}
                ]
            }
        })
    };
    let make_payload = |cap: u32| {
        json!({
            "policyGroupImportVersion": cap,
            "previous": [],
            "imported": [
                {"format": "xrayProfile", "config": auto_profile("primary.reserve.test", 1081), "name": "Primary"},
                {"format": "xrayProfile", "config": auto_profile("backup.reserve.test", 1082), "name": "Backup"}
            ],
            "reserve": {"primary": [0], "reserve": [1]},
            "now": 100.0
        })
    };

    // With policyGroupImportVersion == 1, profiles with valid Clash automatic elarniGroups can
    // stand in and preserve the provider reserve group.
    assert!(crate::rule_sets::can_stand_in(
        &auto_profile("primary.reserve.test", 1081),
        1
    ));
    let (st1, rep1) = call("subscriptionMerge", make_payload(1));
    assert_eq!(st1, ELARNI_STATUS_OK, "{rep1}");
    assert_eq!(
        rep1["reserve"],
        json!({"primary": [0], "reserve": [1]}),
        "policyGroupImportVersion=1 must preserve provider reserve group: {rep1}"
    );

    // With policyGroupImportVersion == 0, Clash automatic elarniGroups are disallowed by both
    // `can_stand_in` and `subscriptionMerge`.
    assert!(!crate::rule_sets::can_stand_in(
        &auto_profile("primary.reserve.test", 1081),
        0
    ));
    let (st0, rep0) = call("subscriptionMerge", make_payload(0));
    assert_eq!(
        st0, ELARNI_STATUS_INVALID_ARGUMENT,
        "policyGroupImportVersion=0 must reject automatic elarniGroups: {rep0}"
    );
    assert!(
        rep0["error"]
            .as_str()
            .is_some_and(|e| e.contains("elarniGroups")),
        "unexpected error: {rep0}"
    );
}
