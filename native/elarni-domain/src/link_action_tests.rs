use std::collections::HashSet;

use serde_json::{Value, json};

use crate::ffi::{ELARNI_STATUS_INVALID_ARGUMENT, ELARNI_STATUS_OK, ElarniStatus};
use crate::test_support::{assert_golden, ffi, fixture_text};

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
    ffi("classifyLinkAction", payload)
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
    let expected_text = fixture_text(&[("about", json!(FIXTURE_ABOUT))], &[("cases", &cases)], 1);
    assert_golden(FIXTURE, &expected_text, "link_action_fixture", |case| {
        call(case["payload"].clone())
    });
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
