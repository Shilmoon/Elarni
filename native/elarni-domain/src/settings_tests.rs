//! Golden fixture and strict FFI contract tests for `"settingsPlan"`.

use serde_json::{Value, json};

use crate::ffi::{
    ELARNI_STATUS_INVALID_ARGUMENT, ELARNI_STATUS_OK, ElarniBuffer, ElarniStatus,
    elarni_buffer_free, elarni_handle_free, elarni_handle_new, elarni_request,
};
use crate::model::RuntimeOptions;

const FIXTURE_PATH: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/tests/fixtures/settings_plan.json"
);

fn call_raw(payload: Value) -> (ElarniStatus, Value) {
    let request =
        json!({"schemaVersion": 1, "operation": "settingsPlan", "payload": payload}).to_string();
    let handle = elarni_handle_new();
    let mut output = ElarniBuffer::default();
    // Safety: the test owns the handle, request buffer, and returned buffer.
    unsafe {
        let status = elarni_request(handle, request.as_ptr(), request.len(), &mut output);
        let reply = std::slice::from_raw_parts(output.data, output.len).to_vec();
        elarni_buffer_free(output);
        elarni_handle_free(handle);
        (status, serde_json::from_slice(&reply).unwrap())
    }
}

fn valid_custom_dns() -> Value {
    json!({
        "RemoteDNSType": "DoU",
        "RemoteDNSIP": "9.9.9.9",
        "DomesticDNSType": "DoU",
        "DomesticDNSIP": "77.88.8.8",
        "FakeDNS": "false",
    })
}

fn invalid_custom_dns() -> Value {
    json!({
        "RemoteDNSType": "DoU",
        "RemoteDNSIP": "dns.example",
        "DomesticDNSType": "DoU",
        "DomesticDNSIP": "1.1.1.1",
    })
}

fn golden_cases() -> Vec<(&'static str, Value)> {
    let wifi_65: Vec<String> = (0..65).map(|i| format!("Net-{i}")).collect();
    vec![
        (
            "defaults: shared portable defaults",
            json!({"op": "defaults"}),
        ),
        (
            "validate: omitted fields take shared defaults on windows",
            json!({"op": "validate", "platform": "windows", "settings": {}, "hasCredentials": false}),
        ),
        (
            "validate: omitted fields on macos omit inherit profilePreferredIP",
            json!({"op": "validate", "platform": "macos", "settings": {}, "hasCredentials": false}),
        ),
        (
            "validate: explicit valid settings on android",
            json!({
                "op": "validate",
                "platform": "android",
                "hasCredentials": true,
                "settings": {
                    "schemaVersion": 1,
                    "socksPort": 20890,
                    "httpPort": 20891,
                    "httpInboundEnabled": true,
                    "allowLAN": true,
                    "inboundAuthEnabled": true,
                    "subscriptionAutoUpdateHours": 12,
                    "preferredIP": "ipv6",
                    "profilePreferredIP": "automatic",
                    "profileDNSMode": "routing",
                    "sniffingEnabled": false,
                    "fragmentationEnabled": true,
                    "fragmentPackets": "1-3",
                    "fragmentLength": "50-100",
                    "fragmentInterval": "5-10",
                    "muxEnabled": true,
                    "tlsFingerprint": "firefox",
                    "memoryLimitMB": 256,
                    "idleTimeoutSeconds": 300,
                    "tcpMaxConnections": 512,
                    "udpMaxConnections": 256,
                    "logLevel": "debug",
                    "includedRoutes": ["10.0.0.0/8"],
                    "excludedRoutes": ["10.1.0.0/16"],
                    "trustedWiFiNetworks": ["Home Wi-Fi", "Кафе"],
                    "probeMode": "tcp"
                }
            }),
        ),
        (
            "validate: equal ports rejected on windows even when httpInboundEnabled is false",
            json!({
                "op": "validate",
                "platform": "windows",
                "hasCredentials": false,
                "settings": {"socksPort": 10890, "httpPort": 10890, "httpInboundEnabled": false}
            }),
        ),
        (
            "validate: equal ports rejected on linux even when httpInboundEnabled is false",
            json!({
                "op": "validate",
                "platform": "linux",
                "hasCredentials": false,
                "settings": {"socksPort": 10890, "httpPort": 10890, "httpInboundEnabled": false}
            }),
        ),
        (
            "validate: equal ports rejected on android even when httpInboundEnabled is false",
            json!({
                "op": "validate",
                "platform": "android",
                "hasCredentials": false,
                "settings": {"socksPort": 10890, "httpPort": 10890, "httpInboundEnabled": false}
            }),
        ),
        (
            "validate: equal ports allowed on macos when httpInboundEnabled is false",
            json!({
                "op": "validate",
                "platform": "macos",
                "hasCredentials": false,
                "settings": {"socksPort": 10890, "httpPort": 10890, "httpInboundEnabled": false}
            }),
        ),
        (
            "validate: equal ports rejected on macos when httpInboundEnabled is true",
            json!({
                "op": "validate",
                "platform": "macos",
                "hasCredentials": false,
                "settings": {"socksPort": 10890, "httpPort": 10890, "httpInboundEnabled": true}
            }),
        ),
        (
            "validate: equal ports allowed on ios when httpInboundEnabled is false",
            json!({
                "op": "validate",
                "platform": "ios",
                "hasCredentials": false,
                "settings": {"socksPort": 10890, "httpPort": 10890, "httpInboundEnabled": false}
            }),
        ),
        (
            "validate: equal ports rejected on ios when httpInboundEnabled is true",
            json!({
                "op": "validate",
                "platform": "ios",
                "hasCredentials": false,
                "settings": {"socksPort": 10890, "httpPort": 10890, "httpInboundEnabled": true}
            }),
        ),
        (
            "validate: macos initialLoad migrates legacy memoryLimitMB 40 to 0",
            json!({
                "op": "validate",
                "platform": "macos",
                "hasCredentials": false,
                "initialLoad": true,
                "settings": {"memoryLimitMB": 40}
            }),
        ),
        (
            "validate: macos initialLoad migrates legacy memoryLimitMB 50 to 0",
            json!({
                "op": "validate",
                "platform": "macos",
                "hasCredentials": false,
                "initialLoad": true,
                "settings": {"memoryLimitMB": 50}
            }),
        ),
        (
            "validate: macos new save rejects memoryLimitMB 45",
            json!({
                "op": "validate",
                "platform": "macos",
                "hasCredentials": false,
                "initialLoad": false,
                "settings": {"memoryLimitMB": 45}
            }),
        ),
        (
            "validate: macos new save accepts memoryLimitMB 51",
            json!({
                "op": "validate",
                "platform": "macos",
                "hasCredentials": false,
                "initialLoad": false,
                "settings": {"memoryLimitMB": 51}
            }),
        ),
        (
            "validate: android accepts memoryLimitMB 40",
            json!({
                "op": "validate",
                "platform": "android",
                "hasCredentials": false,
                "settings": {"memoryLimitMB": 40}
            }),
        ),
        (
            "validate: windows accepts memoryLimitMB 45",
            json!({
                "op": "validate",
                "platform": "windows",
                "hasCredentials": false,
                "settings": {"memoryLimitMB": 45}
            }),
        ),
        (
            "validate: ios accepts memoryLimitMB 40",
            json!({
                "op": "validate",
                "platform": "ios",
                "hasCredentials": false,
                "settings": {"memoryLimitMB": 40}
            }),
        ),
        (
            "validate: memoryLimitMB below 40 rejected on android",
            json!({
                "op": "validate",
                "platform": "android",
                "hasCredentials": false,
                "settings": {"memoryLimitMB": 39}
            }),
        ),
        (
            "validate: memoryLimitMB above 4096 rejected on windows",
            json!({
                "op": "validate",
                "platform": "windows",
                "hasCredentials": false,
                "settings": {"memoryLimitMB": 4097}
            }),
        ),
        (
            "validate: legacy probeMode activeProxy migrates to proxy",
            json!({
                "op": "validate",
                "platform": "android",
                "hasCredentials": false,
                "settings": {"probeMode": "activeProxy"}
            }),
        ),
        (
            "validate: legacy useDNSFromJSON false without profileDNSMode migrates to default",
            json!({
                "op": "validate",
                "platform": "windows",
                "hasCredentials": false,
                "settings": {"useDNSFromJSON": false}
            }),
        ),
        (
            "validate: explicit profileDNSMode routing overrides stale useDNSFromJSON false",
            json!({
                "op": "validate",
                "platform": "android",
                "hasCredentials": false,
                "settings": {"profileDNSMode": "routing", "useDNSFromJSON": false}
            }),
        ),
        (
            "validate: profileDNSMode default derives useDNSFromJSON false",
            json!({
                "op": "validate",
                "platform": "ios",
                "hasCredentials": false,
                "settings": {"profileDNSMode": "default", "useDNSFromJSON": true}
            }),
        ),
        (
            "validate: inactive customDNS draft validated and kept when profileDNSMode is routing",
            json!({
                "op": "validate",
                "platform": "windows",
                "hasCredentials": false,
                "settings": {
                    "profileDNSMode": "routing",
                    "customDNS": valid_custom_dns()
                }
            }),
        ),
        (
            "validate: invalid inactive customDNS draft rejected even when profileDNSMode is inherit",
            json!({
                "op": "validate",
                "platform": "android",
                "hasCredentials": false,
                "settings": {
                    "profileDNSMode": "inherit",
                    "customDNS": invalid_custom_dns()
                }
            }),
        ),
        (
            "validate: active customDNS accepted when profileDNSMode is custom",
            json!({
                "op": "validate",
                "platform": "macos",
                "hasCredentials": false,
                "settings": {
                    "profileDNSMode": "custom",
                    "customDNS": valid_custom_dns()
                }
            }),
        ),
        (
            "validate: malformed non-object customDNS rejected",
            json!({
                "op": "validate",
                "platform": "windows",
                "hasCredentials": false,
                "settings": {"customDNS": "invalid"}
            }),
        ),
        (
            "validate: allowLAN without inboundAuthEnabled requires credentials",
            json!({
                "op": "validate",
                "platform": "android",
                "hasCredentials": true,
                "settings": {"allowLAN": true, "inboundAuthEnabled": false}
            }),
        ),
        (
            "validate: inboundAuthEnabled without credentials requires credentials",
            json!({
                "op": "validate",
                "platform": "android",
                "hasCredentials": false,
                "settings": {"inboundAuthEnabled": true}
            }),
        ),
        (
            "validate: unsupported preferredIP rejected",
            json!({
                "op": "validate",
                "platform": "windows",
                "hasCredentials": false,
                "settings": {"preferredIP": "ipv5"}
            }),
        ),
        (
            "validate: unsupported profileDNSMode rejected",
            json!({
                "op": "validate",
                "platform": "ios",
                "hasCredentials": false,
                "settings": {"profileDNSMode": "mine"}
            }),
        ),
        (
            "validate: unsupported tlsFingerprint rejected",
            json!({
                "op": "validate",
                "platform": "macos",
                "hasCredentials": false,
                "settings": {"tlsFingerprint": "edge"}
            }),
        ),
        (
            "validate: unsupported logLevel rejected",
            json!({
                "op": "validate",
                "platform": "linux",
                "hasCredentials": false,
                "settings": {"logLevel": "trace"}
            }),
        ),
        (
            "validate: unsupported schemaVersion rejected",
            json!({
                "op": "validate",
                "platform": "windows",
                "hasCredentials": false,
                "settings": {"schemaVersion": 2}
            }),
        ),
        (
            "validate: socksPort 0 rejected",
            json!({
                "op": "validate",
                "platform": "ios",
                "hasCredentials": false,
                "settings": {"socksPort": 0}
            }),
        ),
        (
            "validate: idleTimeoutSeconds 29 rejected",
            json!({
                "op": "validate",
                "platform": "windows",
                "hasCredentials": false,
                "settings": {"idleTimeoutSeconds": 29}
            }),
        ),
        (
            "validate: subscriptionAutoUpdateHours 169 rejected",
            json!({
                "op": "validate",
                "platform": "macos",
                "hasCredentials": false,
                "settings": {"subscriptionAutoUpdateHours": 169}
            }),
        ),
        (
            "validate: fragmentPackets reversed range rejected",
            json!({
                "op": "validate",
                "platform": "android",
                "hasCredentials": false,
                "settings": {"fragmentPackets": "10-5"}
            }),
        ),
        (
            "validate: fragmentLength non-ASCII digit rejected",
            json!({
                "op": "validate",
                "platform": "ios",
                "hasCredentials": false,
                "settings": {"fragmentLength": "١٠-٢٠"}
            }),
        ),
        (
            "validate: fragmentInterval above 1000 rejected",
            json!({
                "op": "validate",
                "platform": "windows",
                "hasCredentials": false,
                "settings": {"fragmentInterval": "0-1001"}
            }),
        ),
        (
            "validate: trustedWiFiNetworks control character returns invalid_trusted_wifi",
            json!({
                "op": "validate",
                "platform": "android",
                "hasCredentials": false,
                "settings": {"trustedWiFiNetworks": ["Cafe\nBad"]}
            }),
        ),
        (
            "validate: trustedWiFiNetworks exceeding 32 UTF-8 bytes returns invalid_trusted_wifi",
            json!({
                "op": "validate",
                "platform": "macos",
                "hasCredentials": false,
                "settings": {"trustedWiFiNetworks": ["aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"]}
            }),
        ),
        (
            "validate: trustedWiFiNetworks exceeding 64 entries returns invalid_trusted_wifi",
            json!({
                "op": "validate",
                "platform": "windows",
                "hasCredentials": false,
                "settings": {"trustedWiFiNetworks": wifi_65}
            }),
        ),
        (
            "runtime: strips non-runtime UI and probe keys while preserving OS runtime keys on android",
            json!({
                "op": "runtime",
                "platform": "android",
                "settings": {
                    "schemaVersion": 1,
                    "theme": "dark",
                    "accent": "teal",
                    "sort": "latency",
                    "favoritesFirst": false,
                    "expiryReminders": true,
                    "subscriptionAutoUpdateHours": 12,
                    "onDemandEnabled": true,
                    "disconnectOnSleep": true,
                    "monitoringEnabled": true,
                    "launchAtBoot": true,
                    "logLevel": "debug",
                    "updateFeedURL": "https://example.test/releases.json",
                    "autoUpdate": false,
                    "allowExternalControl": true,
                    "connectOnUntrustedWiFi": true,
                    "trustedWiFiNetworks": ["Home"],
                    "probeMode": "proxy",
                    "probeTimeout": 7,
                    "probeMethod": "HEAD",
                    "probeVariant": "double",
                    "probeURL": "https://example.test/204",
                    "probeExpectedStatus": 204,
                    "probeExpectedBody": "",
                    "xrayTunEnabled": true,
                    "bootstrapDNS": "1.1.1.1",
                    "perAppMode": "bypass",
                    "perAppProcesses": ["com.example.app"],
                    "perAppTargets": {"com.example.app": "direct"}
                }
            }),
        ),
        (
            "runtime: inactive customDNS draft stripped from runtimeSettings and compilerRuntime",
            json!({
                "op": "runtime",
                "platform": "windows",
                "settings": {
                    "profileDNSMode": "routing",
                    "customDNS": valid_custom_dns()
                }
            }),
        ),
        (
            "runtime: active customDNS included in runtimeSettings and compilerRuntime",
            json!({
                "op": "runtime",
                "platform": "windows",
                "settings": {
                    "profileDNSMode": "custom",
                    "customDNS": valid_custom_dns()
                }
            }),
        ),
        (
            "runtime: IP precedence falls back to preferredIP when profilePreferredIP is inherit",
            json!({
                "op": "runtime",
                "platform": "linux",
                "settings": {
                    "preferredIP": "ipv6",
                    "profilePreferredIP": "inherit"
                }
            }),
        ),
        (
            "runtime: explicit profilePreferredIP sets effectivePreferredIp and profilePreferredIp without altering outbound preferredIp",
            json!({
                "op": "runtime",
                "platform": "ios",
                "settings": {
                    "preferredIP": "ipv4",
                    "profilePreferredIP": "ipv6"
                }
            }),
        ),
        (
            "runtime: nodeIpPreference overrides both profilePreferredIP and preferredIP",
            json!({
                "op": "runtime",
                "platform": "ios",
                "settings": {
                    "preferredIP": "ipv4",
                    "profilePreferredIP": "ipv6"
                },
                "nodeIpPreference": "automatic"
            }),
        ),
        (
            "runtime: apple omits inherit profilePreferredIP and unset tlsFingerprint in runtimeSettings while compilerRuntime uses server",
            json!({
                "op": "runtime",
                "platform": "macos",
                "settings": {
                    "protectOnFailure": true,
                    "profileDNSMode": "default",
                    "useDNSFromJSON": true,
                    "xrayTunEnabled": true
                }
            }),
        ),
        (
            "runtime: omitted fields take portable defaults on windows",
            json!({
                "op": "runtime",
                "platform": "windows",
                "settings": {}
            }),
        ),
    ]
}

fn build_fixture() -> Value {
    let mut cases = Vec::new();
    for (name, payload) in golden_cases() {
        let (status, response) = call_raw(payload.clone());
        assert_eq!(status, ELARNI_STATUS_OK, "{name}: {response}");
        assert_eq!(response["schemaVersion"], json!(1), "{name}: {response}");
        cases.push(json!({
            "name": name,
            "payload": payload,
            "response": response,
        }));
    }
    json!({
        "about": "Golden cases for settingsPlan (defaults, validate, runtime). Regenerate with ELARNI_UPDATE_FIXTURES=1 cargo test -p elarni-domain settings_plan_golden_fixture.",
        "schemaVersion": 1,
        "cases": cases,
    })
}

fn format_fixture(fixture: &Value) -> String {
    let about = serde_json::to_string(&fixture["about"]).unwrap();
    let cases = fixture["cases"]
        .as_array()
        .unwrap()
        .iter()
        .map(|case| format!("  {}", serde_json::to_string(case).unwrap()))
        .collect::<Vec<_>>()
        .join(",\n");
    format!("{{\n \"about\": {about},\n \"schemaVersion\": 1,\n \"cases\": [\n{cases}\n ]\n}}\n")
}

#[test]
fn settings_plan_golden_fixture() {
    let generated = build_fixture();
    if std::env::var_os("ELARNI_UPDATE_FIXTURES").is_some() {
        std::fs::create_dir_all(std::path::Path::new(FIXTURE_PATH).parent().unwrap()).unwrap();
        std::fs::write(FIXTURE_PATH, format_fixture(&generated)).unwrap();
    }
    let expected: Value =
        serde_json::from_str(&std::fs::read_to_string(FIXTURE_PATH).unwrap()).unwrap();
    let expected_cases = expected["cases"].as_array().unwrap();
    let generated_cases = generated["cases"].as_array().unwrap();
    assert_eq!(generated_cases.len(), expected_cases.len());
    for (got, want) in generated_cases.iter().zip(expected_cases) {
        assert_eq!(got, want, "{}", want["name"]);
    }
    assert_eq!(generated, expected);
}

#[test]
fn runtime_compiler_options_deserialize_into_runtime_options() {
    let fixture: Value =
        serde_json::from_str(&std::fs::read_to_string(FIXTURE_PATH).unwrap()).unwrap();
    let mut runtime_cases = 0;
    for case in fixture["cases"].as_array().unwrap() {
        if case["payload"]["op"] != "runtime" {
            continue;
        }
        runtime_cases += 1;
        let name = case["name"].as_str().unwrap();
        let runtime = case["response"]["compilerRuntime"].clone();
        serde_json::from_value::<RuntimeOptions>(runtime).unwrap_or_else(|error| {
            panic!("{name}: compilerRuntime rejected by RuntimeOptions: {error}")
        });
    }
    assert!(runtime_cases >= 8);
}

#[test]
fn settings_plan_rejects_malformed_ffi_shapes_and_credentials() {
    let invalid_payloads = [
        // Non-object top-level payloads & positional arrays
        json!(null),
        json!(true),
        json!(42),
        json!("defaults"),
        json!([]),
        json!(["defaults"]),
        json!(["validate", "windows", {}, false, false]),
        json!(["runtime", "windows", {}, null]),
        // Externally-tagged enum objects for op / platform / nodeIpPreference
        json!({"op": {"defaults": null}}),
        json!({"op": {"validate": null}, "platform": "windows", "settings": {}, "hasCredentials": false}),
        json!({"op": "validate", "platform": {"macos": null}, "settings": {}, "hasCredentials": false}),
        json!({"op": "runtime", "platform": {"android": null}, "settings": {}}),
        json!({"op": "runtime", "platform": "ios", "settings": {}, "nodeIpPreference": {"ipv4": null}}),
        // Non-object settings
        json!({"op": "validate", "platform": "windows", "settings": [], "hasCredentials": false}),
        json!({"op": "validate", "platform": "windows", "settings": null, "hasCredentials": false}),
        json!({"op": "validate", "platform": "windows", "settings": "{}", "hasCredentials": false}),
        json!({"op": "runtime", "platform": "windows", "settings": []}),
        json!({"op": "runtime", "platform": "windows", "settings": null}),
        // Missing required fields (no serde default on required fields)
        json!({}),
        json!({"op": "validate", "platform": "windows", "settings": {}}),
        json!({"op": "validate", "platform": "windows", "hasCredentials": false}),
        json!({"op": "validate", "settings": {}, "hasCredentials": false}),
        json!({"op": "runtime", "platform": "windows"}),
        json!({"op": "runtime", "settings": {}}),
        // Unknown fields (deny_unknown_fields)
        json!({"op": "defaults", "extra": 1}),
        json!({"op": "defaults", "platform": "windows"}),
        json!({"op": "validate", "platform": "windows", "settings": {}, "hasCredentials": false, "extra": 1}),
        json!({"op": "validate", "platform": "windows", "settings": {}, "hasCredentials": false, "nodeIpPreference": "ipv4"}),
        json!({"op": "runtime", "platform": "windows", "settings": {}, "hasCredentials": false}),
        json!({"op": "runtime", "platform": "windows", "settings": {}, "extra": true}),
        // Wrong primitive types for boolean/enum fields
        json!({"op": "validate", "platform": "windows", "settings": {}, "hasCredentials": "false"}),
        json!({"op": "validate", "platform": "windows", "settings": {}, "hasCredentials": false, "initialLoad": 1}),
        json!({"op": "validate", "platform": "solaris", "settings": {}, "hasCredentials": false}),
        json!({"op": "unknownOp"}),
        json!({"op": "runtime", "platform": "windows", "settings": {}, "nodeIpPreference": "ipv5"}),
        // Credentials & inboundCredentialRef must never cross into settingsPlan
        json!({"op": "validate", "platform": "macos", "settings": {"inboundCredentialRef": "inbound.1"}, "hasCredentials": true}),
        json!({"op": "validate", "platform": "android", "settings": {"inboundCredentials": {"username": "u", "password": "p"}}, "hasCredentials": true}),
        json!({"op": "validate", "platform": "windows", "settings": {"inboundAuth": {"username": "u", "password": "p"}}, "hasCredentials": true}),
        json!({"op": "runtime", "platform": "macos", "settings": {"inboundCredentialRef": "inbound.1"}}),
        json!({"op": "runtime", "platform": "ios", "settings": {"inboundAuth": {"username": "u", "password": "p"}}}),
    ];

    for payload in invalid_payloads {
        let (status, reply) = call_raw(payload.clone());
        assert_eq!(
            status, ELARNI_STATUS_INVALID_ARGUMENT,
            "expected INVALID_ARGUMENT for {payload}, got status {status}: {reply}"
        );
    }
}
