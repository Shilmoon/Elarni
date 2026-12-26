//! What the tests share: requests through the C ABI and the golden fixture files.

use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;

use serde_json::{Value, json};

use crate::compiler::{CompileError, CompiledRoutesV2, PolicyRouteTargets, compile_policy_layer};
use crate::ffi::{
    ELARNI_STATUS_OK, ELARNI_STATUS_RESPONSE_TOO_LARGE, ElarniBuffer, ElarniStatus,
    elarni_buffer_free, elarni_handle_free, elarni_handle_new, elarni_request,
};
use crate::model::{
    EffectiveRouteOrigin, EffectiveRuleV2, EffectiveTarget, PolicyServerTarget, PreferredIp,
    RouteModelV2, RuntimeOptions,
};
use crate::outbound_registry::{OutboundRegistry, ProviderNamespace};
use crate::profile::{PrepareOptions, PreparedConfigReport, evaluate_prepare_config_with_reserve};

/// [request] through `elarni_request` on a handle of its own: the status and the response text,
/// none without a buffer. The handle and the buffer are freed before the text is checked.
pub(crate) fn ffi_raw(request: &[u8]) -> (ElarniStatus, Option<String>) {
    let handle = elarni_handle_new();
    assert!(!handle.is_null());
    let mut output = ElarniBuffer::default();
    // The call owns the handle, the request bytes and the returned buffer.
    let (status, bytes) = unsafe {
        let status = elarni_request(handle, request.as_ptr(), request.len(), &mut output);
        let bytes = (!output.data.is_null())
            .then(|| std::slice::from_raw_parts(output.data, output.len).to_vec());
        elarni_buffer_free(output);
        elarni_handle_free(handle);
        (status, bytes)
    };
    let text = bytes.map(|bytes| String::from_utf8(bytes).expect("a UTF-8 response"));
    (status, text)
}

/// [request] as [ffi_raw] sends it: the status and the response read as JSON, none without a
/// buffer.
pub(crate) fn ffi_json(request: &[u8]) -> (ElarniStatus, Option<Value>) {
    let (status, text) = ffi_raw(request);
    (
        status,
        text.map(|text| serde_json::from_str(&text).unwrap()),
    )
}

/// [operation] with [payload] at schema version 1: the status and the response, null only when it
/// is too large to answer.
pub(crate) fn ffi(operation: &str, payload: Value) -> (ElarniStatus, Value) {
    let request = json!({"schemaVersion": 1, "operation": operation, "payload": payload});
    let (status, response) = ffi_json(request.to_string().as_bytes());
    if status == ELARNI_STATUS_RESPONSE_TOO_LARGE {
        return (status, response.unwrap_or_default());
    }
    (status, response.expect("a response"))
}

/// The routes of [model] as a compile without a server target makes them.
pub(crate) fn compile_policy_routes(
    model: &RouteModelV2,
) -> Result<CompiledRoutesV2, CompileError> {
    let targets = PolicyRouteTargets {
        proxy_tag: "elarni-proxy",
        direct_tag: "elarni-direct",
        block_tag: "elarni-block",
        fallback_when_none: "elarni-block",
        fallback_when_none_uses_proxy: false,
        default_graph_has_client: true,
    };
    compile_policy_layer(
        model,
        None,
        &RuntimeOptions::default(),
        PreferredIp::Automatic,
        &json!({}),
        &mut OutboundRegistry::new("elarni-", ProviderNamespace::new()).unwrap(),
        &[],
        &mut Vec::new(),
        targets,
    )
    .map(|layer| layer.routes)
}

/// `evaluate_prepare_config_with_reserve` without a server reserve.
pub(crate) fn evaluate_prepare_config(
    config: Value,
    resolved: &BTreeMap<String, String>,
    unavailable: &BTreeSet<String>,
    pin: bool,
    pin_hosts: &BTreeSet<String>,
    options: &PrepareOptions<'_>,
) -> Result<PreparedConfigReport, CompileError> {
    evaluate_prepare_config_with_reserve(
        config,
        resolved,
        unavailable,
        pin,
        pin_hosts,
        options,
        None,
    )
}

/// [evaluate_prepare_config], refused as `prepareConfig` refuses a config without a default path.
pub(crate) fn prepare_config_with_manifest(
    config: Value,
    resolved: &BTreeMap<String, String>,
    unavailable: &BTreeSet<String>,
    pin: bool,
    pin_hosts: &BTreeSet<String>,
    options: &PrepareOptions<'_>,
) -> Result<PreparedConfigReport, CompileError> {
    evaluate_prepare_config(config, resolved, unavailable, pin, pin_hosts, options).and_then(
        |report| {
            if report.readiness.default_ready {
                return Ok(report);
            }
            Err(CompileError::InvalidOutbound)
        },
    )
}

/// A golden fixture as the tests write it: the [header] fields, then each of [arrays] with one
/// item per line, [indent] spaces deep per level.
pub(crate) fn fixture_text(
    header: &[(&str, Value)],
    arrays: &[(&str, &[Value])],
    indent: usize,
) -> String {
    let (field, item) = (" ".repeat(indent), " ".repeat(2 * indent));
    let mut fields: Vec<String> = header
        .iter()
        .map(|(key, value)| format!("{field}{}: {value}", json!(key)))
        .collect();
    for (key, items) in arrays {
        let lines: Vec<String> = items.iter().map(|value| format!("{item}{value}")).collect();
        let lines = lines.join(",\n");
        fields.push(format!("{field}{}: [\n{lines}\n{field}]", json!(key)));
    }
    format!("{{\n{}\n}}\n", fields.join(",\n"))
}

/// Checks the fixture at [path] against [expected_text], written there first under
/// ELARNI_UPDATE_FIXTURES: each field and array item, each case's response again from [replay],
/// then the bytes. [test] is the cargo test filter that rewrites it.
pub(crate) fn assert_golden(
    path: &str,
    expected_text: &str,
    test: &str,
    replay: impl Fn(&Value) -> (ElarniStatus, Value),
) {
    let hint = format!("run ELARNI_UPDATE_FIXTURES=1 cargo test -p elarni-domain {test}");
    if std::env::var_os("ELARNI_UPDATE_FIXTURES").is_some() {
        std::fs::write(path, expected_text).unwrap();
    }
    let committed_text =
        std::fs::read_to_string(path).unwrap_or_else(|_| panic!("missing fixture {path}: {hint}"));
    let committed: Value = serde_json::from_str(&committed_text)
        .unwrap_or_else(|error| panic!("unreadable fixture {path}: {error}: {hint}"));
    let expected: Value = serde_json::from_str(expected_text).unwrap();
    for (key, want) in expected.as_object().unwrap() {
        let got = &committed[key];
        let (Some(got), Some(want)) = (got.as_array(), want.as_array()) else {
            assert_eq!(got, want, "stale fixture field {key}: {hint}");
            continue;
        };
        assert_eq!(got.len(), want.len(), "stale fixture {key} count: {hint}");
        for (got, want) in got.iter().zip(want) {
            let name = want.get("name").unwrap_or(want);
            assert_eq!(got, want, "stale fixture {key} item {name}: {hint}");
        }
    }
    let cases = expected.get("cases").and(committed["cases"].as_array());
    for case in cases.into_iter().flatten() {
        let (status, actual) = replay(case);
        assert_eq!(status, ELARNI_STATUS_OK, "{}: {actual}", case["name"]);
        assert_eq!(actual, case["response"], "{}", case["name"]);
    }
    assert_eq!(
        committed_text.replace("\r\n", "\n"),
        expected_text,
        "stale fixture formatting: {hint}"
    );
}

/// Sends each payload of the committed fixture at [path] to [operation], sets its response and
/// checks the file ([assert_golden]): [fields] are the fields before `cases`, in the file's order.
/// New cases are written in the file. Returns the fixture for further checks.
pub(crate) fn replay_fixture(path: &str, fields: &[&str], operation: &str, test: &str) -> Value {
    let text = std::fs::read_to_string(path).unwrap_or_else(|_| panic!("missing fixture {path}"));
    let mut fixture: Value = serde_json::from_str(&text).unwrap();
    let mut names = BTreeSet::new();
    for case in fixture["cases"].as_array_mut().unwrap() {
        let name = case["name"].as_str().unwrap().to_owned();
        let (status, response) = ffi(operation, case["payload"].clone());
        assert_eq!(status, ELARNI_STATUS_OK, "{name}: {response}");
        assert_eq!(response["schemaVersion"], 1, "{name}: {response}");
        case["response"] = response;
        assert!(
            names.insert(name),
            "duplicate fixture case: {}",
            case["name"]
        );
    }
    let (mut header, mut arrays) = (Vec::new(), Vec::new());
    for &field in fields.iter().chain(&["cases"]) {
        match fixture[field].as_array() {
            Some(items) => arrays.push((field, items.as_slice())),
            None => header.push((field, fixture[field].clone())),
        }
    }
    assert_golden(path, &fixture_text(&header, &arrays, 1), test, |case| {
        ffi(operation, case["payload"].clone())
    });
    fixture
}

/// The policy rule at `index` that a user wrote.
pub(crate) fn custom_rule(
    index: u32,
    target: EffectiveTarget,
    domains: &[&str],
    ips: &[&str],
) -> EffectiveRuleV2 {
    EffectiveRuleV2 {
        id: format!("r-{index}"),
        target,
        domains: domains.iter().map(|s| (*s).to_owned()).collect(),
        ips: ips.iter().map(|s| (*s).to_owned()).collect(),
        origin: EffectiveRouteOrigin::Custom { index },
    }
}

pub(crate) fn server_target(
    slot: u32,
    server: Value,
    preferred_ip: Option<PreferredIp>,
    dns_hosts: BTreeMap<String, Vec<String>>,
) -> PolicyServerTarget {
    PolicyServerTarget {
        slot,
        server,
        preferred_ip,
        dns_hosts,
    }
}

/// The one outbound tagged `tag` in a compiled Xray config.
pub(crate) fn outbound<'a>(config: &'a Value, tag: &str) -> &'a Value {
    let found: Vec<&Value> = config["outbounds"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|outbound| outbound["tag"] == tag)
        .collect();
    assert_eq!(found.len(), 1, "outbounds tagged {tag}");
    found[0]
}

/// How many outbounds of a compiled Xray config belong to policy rules and groups.
pub(crate) fn policy_servers(config: &Value) -> usize {
    let outbounds = config["outbounds"].as_array().unwrap();
    let tags = outbounds
        .iter()
        .filter_map(|outbound| outbound["tag"].as_str());
    tags.filter(|tag| {
        tag.starts_with("elarni-policy-fixed-") || tag.starts_with("elarni-policy-group-")
    })
    .count()
}

/// Measures work done on the calling thread, for tests that limit it. On Unix it counts the
/// processor time of that thread, so a busy machine does not use up the limit; elsewhere it is the
/// time passed. Requests run on the thread that sends them.
pub(crate) struct WorkClock(Duration);

impl WorkClock {
    pub(crate) fn start() -> Self {
        Self(Self::now())
    }

    pub(crate) fn elapsed(&self) -> Duration {
        Self::now() - self.0
    }

    #[cfg(unix)]
    fn now() -> Duration {
        let mut time = libc::timespec {
            tv_sec: 0,
            tv_nsec: 0,
        };
        // The call only fills the struct it is given.
        let result = unsafe { libc::clock_gettime(libc::CLOCK_THREAD_CPUTIME_ID, &mut time) };
        assert_eq!(result, 0, "the thread's processor time");
        Duration::new(time.tv_sec as u64, time.tv_nsec as u32)
    }

    #[cfg(not(unix))]
    fn now() -> Duration {
        static START: std::sync::OnceLock<std::time::Instant> = std::sync::OnceLock::new();
        START.get_or_init(std::time::Instant::now).elapsed()
    }
}
