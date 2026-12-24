use serde_json::{Value, json};

use crate::ffi::{ELARNI_STATUS_INVALID_ARGUMENT, ELARNI_STATUS_OK, ELARNI_STATUS_PARSE_ERROR};
use crate::shown_host::mixes_alphabets;
use crate::test_support::ffi;

/// Links and files with the question each one asks. import_question_cases_test.go holds
/// `profiles` and `directives` to the core's importer, and `resolves` to the name a download looks up.
const CASES: &str =
    include_str!("../../../Vendor/libXray/share/testdata/import_question_cases.json");

/// The question about the case's input as an app gets it, or null when it adds nothing.
fn question(case: &Value) -> Value {
    let input = &case["input"];
    let (status, reply) = ffi("importQuestion", json!({"text": input}));
    let (status, reply) = match case.get("profiles") {
        Some(profiles) if reply["kind"] == "link" => ffi(
            "importQuestion",
            json!({"text": input, "profiles": profiles, "directives": case["directives"]}),
        ),
        _ => (status, reply),
    };
    if status == ELARNI_STATUS_OK {
        return reply;
    }
    assert_eq!(status, ELARNI_STATUS_PARSE_ERROR, "{input}: {reply}");
    assert_eq!(reply["code"], "invalidClientInput", "{input}");
    Value::Null
}

#[test]
fn names_what_a_link_adds_and_from_where() {
    let cases: Vec<Value> = serde_json::from_str(CASES).expect("import question cases");
    assert!(cases.len() >= 100, "import question cases went missing");
    let mut wrong = Vec::new();
    for case in &cases {
        let mut got = question(case);
        // Without `profiles` the importer refused the text, and the app says so.
        if got["kind"] == "link" && case.get("profiles").is_none() {
            got = Value::Null;
        }
        if got != case["want"] {
            wrong.push(format!("{}: {got}, want {}", case["name"], case["want"]));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

#[test]
fn a_question_holds_no_key_of_the_link() {
    let (_, reply) = ffi(
        "importQuestion",
        json!({"text": "https://sub.bovpn.example/api/secret-path?key=secret-query#secret-name"}),
    );
    assert_eq!(
        reply,
        json!({"kind": "subscription", "addresses": [{"text": "sub.bovpn.example"}]})
    );
}

/// The importer refuses such an address before it gets here.
#[test]
fn a_link_in_place_of_an_address_is_not_told() {
    let server = |address: &str| {
        json!({"protocol": "vless", "settings": {"vnext": [{"address": address, "port": 443,
            "users": [{"id": "00000000-0000-4000-8000-000000000001", "encryption": "none"}]}]}})
    };
    let ask = |outbounds: Value| {
        let profiles = json!([{"name": "DE", "config": {"outbounds": outbounds}}]);
        ffi(
            "importQuestion",
            json!({"text": "socks://a:1", "profiles": profiles}),
        )
    };
    let keys = "https://user:pass@example.org/path?key=hidden";
    let (status, reply) = ask(json!([server(keys)]));
    assert_eq!(
        (status, &reply["code"]),
        (ELARNI_STATUS_PARSE_ERROR, &json!("invalidClientInput"))
    );
    let (status, reply) = ask(json!([server("de1.bovpn.example"), server(keys)]));
    assert_eq!(status, ELARNI_STATUS_OK);
    assert_eq!(reply["addresses"], json!([{"text": "de1.bovpn.example"}]));
    assert_eq!(reply["more"], 1);
}

#[test]
fn a_request_with_other_fields_is_refused() {
    for payload in [
        json!({}),
        json!({"text": 1}),
        json!({"text": "", "extra": 1}),
    ] {
        let (status, reply) = ffi("importQuestion", payload);
        assert_eq!(status, ELARNI_STATUS_INVALID_ARGUMENT);
        assert_eq!(reply["code"], "invalidPayload");
    }
}

#[test]
fn alphabets() {
    for one in [
        "bovpn.example",
        "sub_1.bovpn-2.example.",
        "münchen.example",
        "подписка.рф",
        "впн-24.рф",
        "παράδειγμα.ελ",
        "उदाहरण.भारत",
        "مثال.إختبار",
        "דוגמה.קום",
        "ตัวอย่าง.ไทย",
        "みんなの漢字カナー.みんな",
        "漢字.中国",
        "漢字.한국",
        "한국漢字.한국",
        "203.0.113.7",
    ] {
        assert!(!mixes_alphabets(one), "{one}");
    }
    for mixed in [
        "bоvpn.example",              // a Cyrillic o
        "сбер.example",               // a Cyrillic label beside a Latin one
        "подписка.pф",                // a Latin p in a Cyrillic label
        "пοдписка.рф",                // a Greek o
        "подписка.ελ",                // a Greek label beside a Cyrillic one
        "bovpn.example⁄feed.рф",      // a fraction slash
        "bovpn\u{200d}.example",      // a joiner nobody sees
        "bovpn.exampleノfeed.みんな", // a Japanese letter like a slash
        "bovpn.examp\u{0337}le",      // a mark that strikes a letter through
        "ᚠᚢᚦ.example",                // an alphabet no name is written in today
    ] {
        assert!(mixes_alphabets(mixed), "{mixed}");
    }
}
