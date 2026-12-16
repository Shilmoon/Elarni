use std::collections::HashSet;

use serde_json::{Value, json};

use crate::ffi::{
    ELARNI_STATUS_INVALID_ARGUMENT, ELARNI_STATUS_OK, ElarniBuffer, ElarniStatus,
    elarni_buffer_free, elarni_handle_free, elarni_handle_new, elarni_request,
};

const FIXTURE: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/tests/fixtures/link_actions.json"
);
const FIXTURE_ABOUT: &str = "Golden cases for classifyLinkAction. Regenerate with \
    ELARNI_UPDATE_FIXTURES=1 cargo test -p elarni-domain link_action_fixture.";

const CASES: &[(&str, &str, Option<&str>)] = &[
    ("elarni connect", "elarni://connect", Some("connect")),
    ("elarni connect slash", "elarni://connect/", Some("connect")),
    ("elarni open", "elarni://open", Some("connect")),
    ("elarni open slash", "elarni://open/", Some("connect")),
    (
        "elarni disconnect",
        "elarni://disconnect",
        Some("disconnect"),
    ),
    (
        "elarni disconnect slash",
        "elarni://disconnect/",
        Some("disconnect"),
    ),
    ("elarni close", "elarni://close", Some("disconnect")),
    ("elarni close slash", "elarni://close/", Some("disconnect")),
    ("elarni toggle", "elarni://toggle", Some("toggle")),
    ("elarni toggle slash", "elarni://toggle/", Some("toggle")),
    ("elarni status", "elarni://status", Some("status")),
    ("elarni status slash", "elarni://status/", Some("status")),
    ("incy connect", "incy://connect", Some("connect")),
    ("incy open slash", "incy://open/", Some("connect")),
    ("incy disconnect", "incy://disconnect", Some("disconnect")),
    ("incy close slash", "incy://close/", Some("disconnect")),
    ("incy toggle", "incy://toggle", Some("toggle")),
    ("incy status slash", "incy://status/", Some("status")),
    ("happ connect slash", "happ://connect/", Some("connect")),
    ("happ open", "happ://open", Some("connect")),
    (
        "happ disconnect slash",
        "happ://disconnect/",
        Some("disconnect"),
    ),
    ("happ close", "happ://close", Some("disconnect")),
    ("happ toggle slash", "happ://toggle/", Some("toggle")),
    ("happ status", "happ://status", Some("status")),
    ("mixed case incy connect", "INCY://CONNECT", Some("connect")),
    (
        "mixed case elarni open slash",
        "Elarni://Open/",
        Some("connect"),
    ),
    (
        "mixed case happ close slash",
        "Happ://Close/",
        Some("disconnect"),
    ),
    (
        "mixed case elarni toggle",
        "ELARNI://TOGGLE",
        Some("toggle"),
    ),
    (
        "mixed case incy status slash",
        "Incy://Status/",
        Some("status"),
    ),
    ("leading space", " elarni://connect", None),
    ("trailing space", "elarni://connect ", None),
    ("trailing newline", "elarni://disconnect\n", None),
    ("leading nbsp", "\u{00A0}elarni://connect", None),
    ("empty query", "elarni://connect?", None),
    ("query param", "elarni://connect?x=1", None),
    ("empty fragment", "elarni://connect#", None),
    ("fragment", "elarni://connect#frag", None),
    ("empty userinfo", "elarni://@connect", None),
    ("userinfo", "elarni://user@connect", None),
    ("empty port", "elarni://connect:", None),
    ("numeric port", "elarni://connect:443", None),
    ("double slash path", "elarni://connect//", None),
    ("extra path", "elarni://connect/extra", None),
    (
        "import link",
        "elarni://import/https://example.test/sub",
        None,
    ),
    ("routing off link", "elarni://routing/off", None),
    ("https scheme", "https://connect", None),
    ("vless link", "vless://uuid@example.test:443", None),
    ("empty string", "", None),
    ("unknown host", "elarni://unknown", None),
    ("missing slashes", "elarni:connect", None),
];

fn call(payload: Value) -> (ElarniStatus, Value) {
    let request =
        json!({"schemaVersion": 1, "operation": "classifyLinkAction", "payload": payload})
            .to_string();
    let handle = elarni_handle_new();
    let mut output = ElarniBuffer::default();
    unsafe {
        let status = elarni_request(handle, request.as_ptr(), request.len(), &mut output);
        let reply = std::slice::from_raw_parts(output.data, output.len).to_vec();
        elarni_buffer_free(output);
        elarni_handle_free(handle);
        (status, serde_json::from_slice(&reply).unwrap())
    }
}

#[test]
fn link_action_fixture_matches_the_library() {
    let (mut names, mut links, mut cases) = (HashSet::new(), HashSet::new(), Vec::new());
    for &(name, link, want_action) in CASES {
        assert!(names.insert(name), "duplicate fixture case: {name}");
        assert!(links.insert(link), "duplicate link in fixture: {name}");
        let payload = json!({"link": link});
        let (status, response) = call(payload.clone());
        assert_eq!(status, ELARNI_STATUS_OK, "{name}: {response}");
        let expected = match want_action {
            Some(action) => json!({"schemaVersion": 1, "kind": "action", "action": action}),
            None => json!({"schemaVersion": 1, "kind": "nonCommand", "action": null}),
        };
        assert_eq!(response, expected, "{name}");
        cases.push(json!({"name": name, "operation": "classifyLinkAction", "payload": payload, "response": response}));
    }
    let body = cases
        .iter()
        .map(|case| format!("  {}", serde_json::to_string(case).unwrap()))
        .collect::<Vec<_>>()
        .join(",\n");
    let expected_text = format!(
        "{{\n \"about\": {},\n \"cases\": [\n{body}\n ]\n}}\n",
        serde_json::to_string(FIXTURE_ABOUT).unwrap()
    );
    if std::env::var_os("ELARNI_UPDATE_FIXTURES").is_some() {
        std::fs::write(FIXTURE, &expected_text).unwrap();
    }
    let committed_text = std::fs::read_to_string(FIXTURE).expect(
        "missing fixture: run ELARNI_UPDATE_FIXTURES=1 cargo test -p elarni-domain link_action_fixture",
    );
    let committed: Value = serde_json::from_str(&committed_text).unwrap();
    let committed_cases = committed["cases"].as_array().unwrap();
    assert_eq!(committed_cases.len(), cases.len());
    for (committed_case, expected_case) in committed_cases.iter().zip(&cases) {
        let name = expected_case["name"].as_str().unwrap();
        assert_eq!(committed_case, expected_case, "{name}");
        let (status, actual) = call(committed_case["payload"].clone());
        assert_eq!(
            (status, actual),
            (ELARNI_STATUS_OK, committed_case["response"].clone()),
            "{name}"
        );
    }
    assert_eq!(committed_text.replace("\r\n", "\n"), expected_text);
}

#[test]
fn all_scheme_and_host_combinations_classify() {
    for scheme in ["elarni", "incy", "happ"] {
        for (host, action) in [
            ("connect", "connect"),
            ("open", "connect"),
            ("disconnect", "disconnect"),
            ("close", "disconnect"),
            ("toggle", "toggle"),
            ("status", "status"),
        ] {
            for suffix in ["", "/"] {
                let link = format!("{scheme}://{host}{suffix}");
                let (status, response) = call(json!({"link": link}));
                assert_eq!(
                    (status, response),
                    (
                        ELARNI_STATUS_OK,
                        json!({"schemaVersion": 1, "kind": "action", "action": action})
                    ),
                    "{link}"
                );
            }
        }
    }
}

#[test]
fn invalid_classify_link_action_payloads_are_rejected() {
    for payload in [
        json!({}),
        json!({"link": null}),
        json!({"link": 42}),
        json!({"link": true}),
        json!({"link": ["elarni://connect"]}),
        json!({"link": "elarni://connect", "extra": true}),
        json!(["elarni://connect"]),
        json!("elarni://connect"),
        json!(null),
    ] {
        let (status, reply) = call(payload.clone());
        assert_eq!(status, ELARNI_STATUS_INVALID_ARGUMENT, "{payload}: {reply}");
    }
}
