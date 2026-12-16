//! Golden fixture pin, FFI validation, and compiler parity tests for `perAppTargetEligibility` v1.
use std::collections::HashSet;

use serde_json::{Map, Value, json};

use crate::compiler::CompileError;
use crate::ffi::{
    ELARNI_STATUS_INVALID_ARGUMENT, ELARNI_STATUS_OK, ElarniBuffer, ElarniStatus,
    elarni_buffer_free, elarni_handle_free, elarni_handle_new, elarni_request,
};
use crate::model::{PacketBackend, PerAppMode, PerAppTarget, RuntimeOptions};
use crate::profile::compile_profile;

const FIXTURE_PATH: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/tests/fixtures/per_app_target_eligibility.json"
);

const FIXTURE_ABOUT: &str = "Golden cases for perAppTargetEligibility v1. Regenerate with \
ELARNI_UPDATE_FIXTURES=1 cargo test -p elarni-domain per_app_target_eligibility_fixture.";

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

fn bare(stream: Value) -> Value {
    json!({
        "protocol": "vless",
        "settings": {"vnext": [{"address": "proxy.example.com", "port": 443,
            "users": [{"id": "00000000-0000-4000-8000-000000000000", "encryption": "none"}]}]},
        "streamSettings": stream
    })
}

fn wrapped(stream: Value) -> Value {
    json!({"outbounds": [bare(stream), {"tag": "hop", "protocol": "freedom"}]})
}

fn batch(servers: Vec<(&str, Value)>, rules: Vec<(&str, &str)>) -> Value {
    let server_map: Map<String, Value> = servers
        .into_iter()
        .map(|(id, server)| (id.to_owned(), server))
        .collect();
    let rule_list: Vec<Value> = rules
        .into_iter()
        .map(|(id, server_id)| json!({"id": id, "serverId": server_id}))
        .collect();
    json!({"servers": Value::Object(server_map), "rules": rule_list})
}

fn self_rules(entries: Vec<(&str, Value)>) -> Value {
    let rules = entries.iter().map(|(id, _)| (*id, *id)).collect();
    batch(entries, rules)
}

fn format_fixture(about: &str, cases: &[Value]) -> String {
    let mut out = format!(
        "{{\n \"about\": {},\n \"cases\": [\n",
        serde_json::to_string(about).unwrap()
    );
    for (index, case) in cases.iter().enumerate() {
        out.push_str("  ");
        out.push_str(&serde_json::to_string(case).unwrap());
        if index + 1 < cases.len() {
            out.push(',');
        }
        out.push('\n');
    }
    out.push_str(" ]\n}\n");
    out
}

fn fixture_cases() -> Vec<(&'static str, Value)> {
    let hop_dl = || json!({"sockopt": {"dialerProxy": "hop"}});
    let ech_dl = || json!({"tlsSettings": {"echSockopt": {"dialerProxy": "hop"}}});
    vec![
        ("empty batch", batch(vec![], vec![])),
        (
            "single outbound and full profile with chained second outbound",
            batch(
                vec![
                    ("bare-plain", bare(json!({}))),
                    (
                        "second-chained",
                        json!({"outbounds": [
                            bare(json!({})),
                            {"tag": "hop", "protocol": "vless", "streamSettings": {"sockopt": {"dialerProxy": "outer"}}}
                        ]}),
                    ),
                ],
                vec![("app.bare", "bare-plain"), ("app.second", "second-chained")],
            ),
        ),
        (
            "malformed server shapes are unchained",
            batch(
                vec![
                    ("empty-outbounds", json!({"outbounds": []})),
                    ("null-outbounds", json!({"outbounds": null})),
                    ("string-outbounds", json!({"outbounds": "not-an-array"})),
                    ("nonobj-first", json!({"outbounds": [123, bare(hop_dl())]})),
                    ("null-server", Value::Null),
                    ("int-server", json!(42)),
                    ("string-server", json!("vless://example")),
                    ("array-server", json!([bare(hop_dl())])),
                    ("bool-server", json!(true)),
                ],
                vec![
                    ("r.empty", "empty-outbounds"),
                    ("r.null-ob", "null-outbounds"),
                    ("r.str-ob", "string-outbounds"),
                    ("r.nonobj", "nonobj-first"),
                    ("r.null", "null-server"),
                    ("r.int", "int-server"),
                    ("r.str", "string-server"),
                    ("r.arr", "array-server"),
                    ("r.bool", "bool-server"),
                ],
            ),
        ),
        (
            "path 1: streamSettings.sockopt.dialerProxy wrapped and bare",
            batch(
                vec![
                    ("wrapped-plain", wrapped(json!({}))),
                    ("wrapped-chained", wrapped(hop_dl())),
                    ("bare-chained", bare(hop_dl())),
                ],
                vec![
                    ("plain.exe", "wrapped-plain"),
                    ("wrapped.exe", "wrapped-chained"),
                    ("bare.exe", "bare-chained"),
                ],
            ),
        ),
        (
            "path 2: streamSettings.tlsSettings.echSockopt.dialerProxy",
            batch(
                vec![
                    ("wrapped-ech", wrapped(ech_dl())),
                    ("bare-ech", bare(ech_dl())),
                ],
                vec![("ech-wrapped", "wrapped-ech"), ("ech-bare", "bare-ech")],
            ),
        ),
        (
            "path 3: xhttp and splithttp downloadSettings.sockopt.dialerProxy",
            self_rules(vec![
                (
                    "xhttp-direct",
                    wrapped(
                        json!({"network": "xhttp", "xhttpSettings": {"downloadSettings": hop_dl()}}),
                    ),
                ),
                (
                    "xhttp-extra",
                    wrapped(
                        json!({"network": "xhttp", "xhttpSettings": {"extra": {"downloadSettings": hop_dl()}}}),
                    ),
                ),
                (
                    "splithttp-direct",
                    wrapped(
                        json!({"network": "splithttp", "splithttpSettings": {"downloadSettings": hop_dl()}}),
                    ),
                ),
                (
                    "splithttp-extra",
                    wrapped(
                        json!({"network": "splithttp", "splithttpSettings": {"extra": {"downloadSettings": hop_dl()}}}),
                    ),
                ),
                (
                    "method-xhttp-case",
                    wrapped(
                        json!({"network": "tcp", "method": "XHTTP", "xhttpSettings": {"downloadSettings": hop_dl()}}),
                    ),
                ),
                (
                    "method-splithttp-case",
                    wrapped(
                        json!({"network": "ws", "method": "SplitHTTP", "splithttpSettings": {"extra": {"downloadSettings": hop_dl()}}}),
                    ),
                ),
                (
                    "method-null-fallback",
                    wrapped(
                        json!({"method": null, "network": "xhttp", "xhttpSettings": {"downloadSettings": hop_dl()}}),
                    ),
                ),
                (
                    "method-overrides-to-tcp",
                    wrapped(
                        json!({"method": "tcp", "network": "xhttp", "xhttpSettings": {"downloadSettings": hop_dl()}}),
                    ),
                ),
                (
                    "method-nonstring-overrides",
                    wrapped(
                        json!({"method": 123, "network": "xhttp", "xhttpSettings": {"downloadSettings": hop_dl()}}),
                    ),
                ),
            ]),
        ),
        (
            "path 4: downloadSettings.tlsSettings.echSockopt with and without penetrate",
            batch(
                vec![
                    (
                        "xhttp-ech-no-pen",
                        wrapped(
                            json!({"network": "xhttp", "sockopt": {"penetrate": false}, "xhttpSettings": {"downloadSettings": ech_dl()}}),
                        ),
                    ),
                    (
                        "xhttp-ech-pen",
                        wrapped(
                            json!({"network": "xhttp", "sockopt": {"penetrate": true}, "xhttpSettings": {"extra": {"downloadSettings": ech_dl()}}}),
                        ),
                    ),
                    (
                        "splithttp-ech-pen",
                        wrapped(
                            json!({"method": "SplitHTTP", "sockopt": {"penetrate": true}, "splithttpSettings": {"downloadSettings": ech_dl()}}),
                        ),
                    ),
                ],
                vec![
                    ("no-pen", "xhttp-ech-no-pen"),
                    ("pen-extra", "xhttp-ech-pen"),
                    ("splithttp-pen", "splithttp-ech-pen"),
                ],
            ),
        ),
        (
            "penetrate true suppresses downloadSettings.sockopt only",
            batch(
                vec![
                    (
                        "pen-download-sockopt",
                        wrapped(
                            json!({"network": "xhttp", "sockopt": {"penetrate": true}, "xhttpSettings": {"extra": {"downloadSettings": hop_dl()}}}),
                        ),
                    ),
                    (
                        "pen-main-sockopt",
                        wrapped(
                            json!({"network": "xhttp", "sockopt": {"penetrate": true, "dialerProxy": "hop"}, "xhttpSettings": {"extra": {"downloadSettings": hop_dl()}}}),
                        ),
                    ),
                    (
                        "pen-main-ech",
                        wrapped(
                            json!({"network": "xhttp", "sockopt": {"penetrate": true}, "tlsSettings": {"echSockopt": {"dialerProxy": "hop"}}, "xhttpSettings": {"extra": {"downloadSettings": hop_dl()}}}),
                        ),
                    ),
                    (
                        "pen-download-ech",
                        wrapped(
                            json!({"network": "xhttp", "sockopt": {"penetrate": true}, "xhttpSettings": {"extra": {"downloadSettings": {"sockopt": {"dialerProxy": "hop"}, "tlsSettings": {"echSockopt": {"dialerProxy": "hop"}}}}}}),
                        ),
                    ),
                    (
                        "pen-string-true",
                        wrapped(
                            json!({"network": "xhttp", "sockopt": {"penetrate": "true"}, "xhttpSettings": {"extra": {"downloadSettings": hop_dl()}}}),
                        ),
                    ),
                ],
                vec![
                    ("only-dl-sockopt", "pen-download-sockopt"),
                    ("with-main-sockopt", "pen-main-sockopt"),
                    ("with-main-ech", "pen-main-ech"),
                    ("with-dl-ech", "pen-download-ech"),
                    ("string-penetrate", "pen-string-true"),
                ],
            ),
        ),
        (
            "non-xhttp transports ignore downloadSettings",
            batch(
                vec![
                    (
                        "ws",
                        wrapped(
                            json!({"network": "ws", "xhttpSettings": {"downloadSettings": hop_dl()}}),
                        ),
                    ),
                    (
                        "grpc",
                        wrapped(
                            json!({"network": "grpc", "xhttpSettings": {"extra": {"downloadSettings": ech_dl()}}}),
                        ),
                    ),
                    (
                        "raw",
                        wrapped(
                            json!({"network": "raw", "splithttpSettings": {"downloadSettings": hop_dl()}}),
                        ),
                    ),
                    (
                        "tcp",
                        wrapped(
                            json!({"network": "tcp", "xhttpSettings": {"downloadSettings": hop_dl()}}),
                        ),
                    ),
                    (
                        "default-raw",
                        wrapped(json!({"xhttpSettings": {"downloadSettings": hop_dl()}})),
                    ),
                ],
                vec![
                    ("ws", "ws"),
                    ("grpc", "grpc"),
                    ("raw", "raw"),
                    ("tcp", "tcp"),
                    ("default", "default-raw"),
                ],
            ),
        ),
        (
            "xhttpSettings precedence and extra handling",
            batch(
                vec![
                    (
                        "xhttp-wins-unchained",
                        wrapped(
                            json!({"network": "splithttp", "xhttpSettings": {}, "splithttpSettings": {"downloadSettings": hop_dl()}}),
                        ),
                    ),
                    (
                        "xhttp-null-falls-back",
                        wrapped(
                            json!({"network": "xhttp", "xhttpSettings": null, "splithttpSettings": {"downloadSettings": hop_dl()}}),
                        ),
                    ),
                    (
                        "xhttp-nonobj-falls-back",
                        wrapped(
                            json!({"network": "xhttp", "xhttpSettings": "bad", "splithttpSettings": {"downloadSettings": hop_dl()}}),
                        ),
                    ),
                    (
                        "extra-null-uses-transport",
                        wrapped(
                            json!({"network": "xhttp", "xhttpSettings": {"extra": null, "downloadSettings": hop_dl()}}),
                        ),
                    ),
                    (
                        "extra-nonobj-shadows-transport",
                        wrapped(
                            json!({"network": "xhttp", "xhttpSettings": {"extra": "bad", "downloadSettings": hop_dl()}}),
                        ),
                    ),
                    (
                        "extra-empty-obj-shadows-transport",
                        wrapped(
                            json!({"network": "xhttp", "xhttpSettings": {"extra": {}, "downloadSettings": hop_dl()}}),
                        ),
                    ),
                    (
                        "extra-null-download",
                        wrapped(
                            json!({"network": "xhttp", "xhttpSettings": {"extra": {"downloadSettings": null}}}),
                        ),
                    ),
                ],
                vec![
                    ("xhttp-wins", "xhttp-wins-unchained"),
                    ("xhttp-null", "xhttp-null-falls-back"),
                    ("xhttp-nonobj", "xhttp-nonobj-falls-back"),
                    ("extra-null", "extra-null-uses-transport"),
                    ("extra-nonobj", "extra-nonobj-shadows-transport"),
                    ("extra-empty", "extra-empty-obj-shadows-transport"),
                    ("extra-null-dl", "extra-null-download"),
                ],
            ),
        ),
        (
            "empty and null dialerProxy across all four slots are unchained",
            self_rules(vec![
                (
                    "empty-all",
                    wrapped(
                        json!({"network": "xhttp", "sockopt": {"dialerProxy": ""}, "tlsSettings": {"echSockopt": {"dialerProxy": ""}}, "xhttpSettings": {"extra": {"downloadSettings": {"sockopt": {"dialerProxy": ""}, "tlsSettings": {"echSockopt": {"dialerProxy": ""}}}}}}),
                    ),
                ),
                (
                    "null-all",
                    wrapped(
                        json!({"network": "xhttp", "sockopt": {"dialerProxy": null}, "tlsSettings": {"echSockopt": {"dialerProxy": null}}, "xhttpSettings": {"extra": {"downloadSettings": {"sockopt": {"dialerProxy": null}, "tlsSettings": {"echSockopt": {"dialerProxy": null}}}}}}),
                    ),
                ),
            ]),
        ),
        (
            "invalid non-string dialerProxy returns unchained even when another slot is valid",
            batch(
                vec![
                    ("main-int", wrapped(json!({"sockopt": {"dialerProxy": 1}}))),
                    (
                        "ech-bool",
                        wrapped(json!({"tlsSettings": {"echSockopt": {"dialerProxy": true}}})),
                    ),
                    (
                        "dl-sockopt-obj",
                        wrapped(
                            json!({"network": "xhttp", "xhttpSettings": {"downloadSettings": {"sockopt": {"dialerProxy": {}}}}}),
                        ),
                    ),
                    (
                        "dl-ech-arr",
                        wrapped(
                            json!({"network": "xhttp", "xhttpSettings": {"downloadSettings": {"tlsSettings": {"echSockopt": {"dialerProxy": []}}}}}),
                        ),
                    ),
                    (
                        "mixed-main-valid-ech-int",
                        wrapped(
                            json!({"sockopt": {"dialerProxy": "hop"}, "tlsSettings": {"echSockopt": {"dialerProxy": 1}}}),
                        ),
                    ),
                    (
                        "mixed-main-valid-dl-bool-under-penetrate",
                        wrapped(
                            json!({"network": "xhttp", "sockopt": {"dialerProxy": "hop", "penetrate": true}, "xhttpSettings": {"extra": {"downloadSettings": {"sockopt": {"dialerProxy": true}}}}}),
                        ),
                    ),
                    (
                        "mixed-main-valid-dl-ech-arr",
                        wrapped(
                            json!({"network": "xhttp", "sockopt": {"dialerProxy": "hop"}, "xhttpSettings": {"extra": {"downloadSettings": {"tlsSettings": {"echSockopt": {"dialerProxy": []}}}}}}),
                        ),
                    ),
                    (
                        "mixed-dl-valid-main-obj",
                        wrapped(
                            json!({"network": "xhttp", "sockopt": {"dialerProxy": {}}, "xhttpSettings": {"extra": {"downloadSettings": hop_dl()}}}),
                        ),
                    ),
                ],
                vec![
                    ("main-int", "main-int"),
                    ("ech-bool", "ech-bool"),
                    ("dl-sockopt-obj", "dl-sockopt-obj"),
                    ("dl-ech-arr", "dl-ech-arr"),
                    ("mixed-ech", "mixed-main-valid-ech-int"),
                    ("mixed-dl-pen", "mixed-main-valid-dl-bool-under-penetrate"),
                    ("mixed-dl-ech", "mixed-main-valid-dl-ech-arr"),
                    ("mixed-main-obj", "mixed-dl-valid-main-obj"),
                ],
            ),
        ),
        (
            "missing serverId reported in missing in rule order",
            batch(
                vec![("plain", wrapped(json!({})))],
                vec![
                    ("z-missing", "gone-2"),
                    ("ok", "plain"),
                    ("a-missing", "gone-1"),
                ],
            ),
        ),
        (
            "mixed batch preserves rule order, shared servers, and sorted unique chainedServers",
            batch(
                vec![
                    ("srv-z", wrapped(hop_dl())),
                    ("srv-a", wrapped(ech_dl())),
                    ("srv-m", wrapped(json!({}))),
                    (
                        "srv-unused-chained",
                        wrapped(
                            json!({"network": "xhttp", "xhttpSettings": {"downloadSettings": hop_dl()}}),
                        ),
                    ),
                ],
                vec![
                    ("rule-z-1", "srv-z"),
                    ("rule-miss-2", "srv-gone-b"),
                    ("rule-plain", "srv-m"),
                    ("rule-a-1", "srv-a"),
                    ("rule-z-2", "srv-z"),
                    ("rule-miss-1", "srv-gone-a"),
                    ("rule-a-2", "srv-a"),
                ],
            ),
        ),
    ]
}

#[test]
fn per_app_target_eligibility_fixture() {
    let mut seen_names = HashSet::new();
    let mut seen_payloads = HashSet::new();
    let mut expected_cases = Vec::new();
    for (name, payload) in fixture_cases() {
        assert!(seen_names.insert(name), "duplicate fixture case: {name}");
        let key = serde_json::to_string(&payload).unwrap();
        assert!(seen_payloads.insert(key), "duplicate payload: {name}");
        let (status, response) = call("perAppTargetEligibility", payload.clone());
        assert_eq!(status, ELARNI_STATUS_OK, "{name}: {response}");
        expected_cases.push(json!({
            "name": name, "operation": "perAppTargetEligibility",
            "payload": payload, "response": response,
        }));
    }

    let expected_text = format_fixture(FIXTURE_ABOUT, &expected_cases);
    if std::env::var_os("ELARNI_UPDATE_FIXTURES").is_some() {
        std::fs::write(FIXTURE_PATH, &expected_text).unwrap();
    }

    let committed_text = std::fs::read_to_string(FIXTURE_PATH).expect(
        "missing fixture: run ELARNI_UPDATE_FIXTURES=1 cargo test -p elarni-domain per_app_target_eligibility_fixture",
    );
    let committed: Value = serde_json::from_str(&committed_text).unwrap();
    let committed_cases = committed["cases"].as_array().unwrap();
    assert_eq!(
        committed_cases.len(),
        expected_cases.len(),
        "stale fixture case count"
    );
    for (committed_case, expected_case) in committed_cases.iter().zip(&expected_cases) {
        let name = expected_case["name"].as_str().unwrap();
        assert_eq!(committed_case, expected_case, "stale fixture case '{name}'");
        let operation = committed_case["operation"].as_str().unwrap();
        let (status, actual) = call(operation, committed_case["payload"].clone());
        assert_eq!(status, ELARNI_STATUS_OK, "{name}: {actual}");
        assert_eq!(actual, committed_case["response"], "{name}");
    }
    assert_eq!(
        committed_text.replace("\r\n", "\n"),
        expected_text,
        "stale fixture formatting"
    );
}

#[test]
fn per_app_target_eligibility_rejects_invalid_payloads() {
    let invalid_payloads = [
        ("null payload", Value::Null),
        ("array payload", json!([])),
        ("string payload", json!("servers")),
        ("int payload", json!(1)),
        ("bool payload", json!(true)),
        ("missing servers", json!({"rules": []})),
        ("missing rules", json!({"servers": {}})),
        ("servers is array", json!({"servers": [], "rules": []})),
        ("servers is null", json!({"servers": null, "rules": []})),
        ("rules is object", json!({"servers": {}, "rules": {}})),
        ("rules is null", json!({"servers": {}, "rules": null})),
        (
            "unknown top-level field",
            json!({"servers": {}, "rules": [], "extra": 1}),
        ),
        (
            "unknown rule field",
            json!({"servers": {}, "rules": [{"id": "a", "serverId": "s", "extra": true}]}),
        ),
        (
            "missing rule id",
            json!({"servers": {}, "rules": [{"serverId": "s"}]}),
        ),
        (
            "missing rule serverId",
            json!({"servers": {}, "rules": [{"id": "a"}]}),
        ),
        (
            "non-string rule id",
            json!({"servers": {}, "rules": [{"id": 123, "serverId": "s"}]}),
        ),
        (
            "null rule id",
            json!({"servers": {}, "rules": [{"id": null, "serverId": "s"}]}),
        ),
        (
            "non-string rule serverId",
            json!({"servers": {}, "rules": [{"id": "a", "serverId": 456}]}),
        ),
        (
            "null rule serverId",
            json!({"servers": {}, "rules": [{"id": "a", "serverId": null}]}),
        ),
        ("rule is not object", json!({"servers": {}, "rules": ["a"]})),
        ("positional array payload", json!([{}, []])),
        (
            "positional array rule",
            json!({"servers": {}, "rules": [["app", "s"]]}),
        ),
    ];
    for (name, payload) in invalid_payloads {
        let (status, reply) = call("perAppTargetEligibility", payload);
        assert_eq!(status, ELARNI_STATUS_INVALID_ARGUMENT, "{name}: {reply}");
    }
}

#[test]
fn per_app_target_eligibility_matches_compiler_for_valid_outbounds() {
    let main_profile = wrapped(json!({}));
    let dl = |extra: Value| {
        let mut object = json!({"address": "dl.example.com", "port": 443, "network": "xhttp"});
        for (k, v) in extra.as_object().unwrap() {
            object[k] = v.clone();
        }
        object
    };
    let cases = [
        ("plain", wrapped(json!({})), false, false),
        (
            "empty dialerProxy",
            wrapped(json!({"sockopt": {"dialerProxy": ""}})),
            false,
            false,
        ),
        (
            "null dialerProxy",
            wrapped(json!({"sockopt": {"dialerProxy": null}})),
            false,
            false,
        ),
        (
            "main sockopt chained",
            wrapped(json!({"sockopt": {"dialerProxy": "hop"}})),
            true,
            false,
        ),
        (
            "echSockopt chained",
            wrapped(json!({"tlsSettings": {"echSockopt": {"dialerProxy": "hop"}}})),
            true,
            false,
        ),
        (
            "xhttp download sockopt chained",
            wrapped(
                json!({"network": "xhttp", "xhttpSettings": {"extra": {"downloadSettings": dl(json!({"sockopt": {"dialerProxy": "hop"}}))}}}),
            ),
            true,
            false,
        ),
        (
            "xhttp download sockopt suppressed by penetrate",
            wrapped(
                json!({"network": "xhttp", "sockopt": {"penetrate": true}, "xhttpSettings": {"extra": {"downloadSettings": dl(json!({"sockopt": {"dialerProxy": "hop"}}))}}}),
            ),
            false,
            false,
        ),
        (
            "xhttp download echSockopt chained under penetrate",
            wrapped(
                json!({"network": "xhttp", "sockopt": {"penetrate": true}, "xhttpSettings": {"extra": {"downloadSettings": dl(json!({"tlsSettings": {"echSockopt": {"dialerProxy": "hop"}}}))}}}),
            ),
            true,
            false,
        ),
        (
            "non-string dialerProxy leaves error to compiler",
            wrapped(json!({"sockopt": {"dialerProxy": 1}})),
            false,
            true,
        ),
        (
            "mixed valid and invalid dialerProxy leaves error to compiler",
            wrapped(
                json!({"sockopt": {"dialerProxy": "hop"}, "tlsSettings": {"echSockopt": {"dialerProxy": 1}}}),
            ),
            false,
            true,
        ),
    ];

    for (name, server, expect_chained, expect_invalid_outbound) in cases {
        let (status, reply) = call(
            "perAppTargetEligibility",
            batch(vec![("s", server.clone())], vec![("app", "s")]),
        );
        assert_eq!(status, ELARNI_STATUS_OK, "{name}: {reply}");
        assert_eq!(
            reply["chained"].as_array().unwrap().len() == 1,
            expect_chained,
            "{name}: {reply}"
        );
        let runtime = RuntimeOptions {
            per_app_mode: PerAppMode::Bypass,
            per_app_processes: vec!["app".to_owned()],
            per_app_targets: vec![PerAppTarget {
                process: "app".to_owned(),
                target: "server".to_owned(),
                server: Some(server),
                proxy: None,
            }],
            ..RuntimeOptions::default()
        };
        let compiled = compile_profile(
            main_profile.clone(),
            None,
            1080,
            PacketBackend::XrayTun,
            1500,
            &runtime,
            None,
        )
        .map(|_| ());
        if expect_invalid_outbound {
            assert!(
                matches!(compiled, Err(CompileError::InvalidOutbound)),
                "{name}: {compiled:?}"
            );
        } else if expect_chained {
            assert!(
                matches!(compiled, Err(CompileError::PerAppTargetChained)),
                "{name}: {compiled:?}"
            );
        } else {
            assert!(compiled.is_ok(), "{name}: {compiled:?}");
        }
    }
}
