use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use serde_json::{Value, json};

use crate::client_input::{ClientInput, ClientInputKind, normalize_client_input};
use crate::ffi::{ELARNI_STATUS_INVALID_ARGUMENT, ELARNI_STATUS_OK, ELARNI_STATUS_PARSE_ERROR};
use crate::test_support::ffi;

const PINNED_CRYPT1_VECTOR: &str = "incy://crypt1/AAECAwQFBgcICQoLNyIQL3rDwRZqnyoD8pGKSLXP6o8NdSXQVSSALNbbUyIr__tWGFUexdIfKvvmDnuDGbmBvuppfNef6aKNZUwOm4c-Sg";

/// Vendor/libXray/share/testdata/client_input_cases.json: Go's NormalizeClientInput wrote each
/// answer (client_input_cases_test.go), crypt1 links included, and the Mac GUI must give the same.
const GO_CASES: &str =
    include_str!("../../../Vendor/libXray/share/testdata/client_input_cases.json");

#[test]
fn matches_go_on_shared_cases() {
    let cases: Vec<Value> = serde_json::from_str(GO_CASES).expect("client input cases");
    assert!(cases.len() >= 60, "client input cases went missing");
    for case in cases {
        let name = case["name"].as_str().expect("case name");
        let input = case["input"].as_str().expect("case input");
        let got = normalize_client_input(input).ok().map(|value| json!(value));
        let want = (!case["want"].is_null()).then(|| case["want"].clone());
        assert_eq!(got, want, "{name}: {input:?}");
    }
}

#[test]
fn malformed_too_deep_and_oversized_incy_links_are_refused() {
    // Malformed payload, excess nesting depth, and oversized links fail.
    let profile =
        "vless://00000000-0000-4000-8000-000000000001@192.0.2.1:443?encryption=none#Fixture";
    let too_deep = format!("{}{profile}", "incy://add/".repeat(6));
    let oversized_crypt1 = format!("incy://crypt1/{}", "A".repeat(32 * 1024));
    for bad in [
        "incy://crypt1/invalid",
        "incy://crypt1/",
        too_deep.as_str(),
        oversized_crypt1.as_str(),
    ] {
        assert!(
            normalize_client_input(bad).is_err(),
            "accepted invalid {bad:?}"
        );
    }
}

#[test]
fn incy_and_happ_wrappers_and_query_encoding() {
    // Matches client_compatibility_test.go and client_import_test.go:TestHappAddLinksUnwrapLikeIncy.
    let profile = "vless://00000000-0000-4000-8000-000000000001@192.0.2.1:443?encryption=none&security=tls&sni=example.com#Fixture";
    let encoded_query = "vless%3A%2F%2F00000000-0000-4000-8000-000000000001%40192.0.2.1%3A443%3Fencryption%3Dnone%26security%3Dtls%26sni%3Dexample.com%23Fixture";
    for input in [
        format!("incy://add/{profile}"),
        format!("incy://import/{}", STANDARD.encode(profile)),
        format!("incy://import/?data={encoded_query}"),
    ] {
        let got = normalize_client_input(&input).expect("unwrap incy profile");
        assert_eq!(got.text, profile);
        assert_eq!(got.kind, ClientInputKind::Link);
        assert_eq!(got.name, None);
        assert_eq!(got.share_link, None);
    }

    let target = "https://sub.example.com/feed/token?key=a%2Bb";
    for (input, want) in [
        (
            format!("happ://add/{target}"),
            ClientInput {
                text: target.to_owned(),
                name: None,
                share_link: None,
                kind: ClientInputKind::Subscription,
            },
        ),
        (
            format!("happ://add/{target}#Happ%20name"),
            ClientInput {
                text: target.to_owned(),
                name: Some("Happ name".to_owned()),
                share_link: None,
                kind: ClientInputKind::Subscription,
            },
        ),
        (
            "happ://routing/onadd/fixture".to_owned(),
            ClientInput {
                text: "happ://routing/onadd/fixture".to_owned(),
                name: None,
                share_link: None,
                kind: ClientInputKind::Link,
            },
        ),
        (
            "happ://crypt3/fixture".to_owned(),
            ClientInput {
                text: "happ://crypt3/fixture".to_owned(),
                name: None,
                share_link: None,
                kind: ClientInputKind::Link,
            },
        ),
    ] {
        let got = normalize_client_input(&input).expect("normalize happ input");
        assert_eq!(got, want, "input={input}");
    }

    // A repeated ?data= key and a bad percent-escape in it fail.
    for bad in ["incy://import/?data=a&data=b", "incy://import/?data=%ZZ"] {
        assert!(normalize_client_input(bad).is_err(), "accepted bad {bad}");
    }
}

#[test]
fn subscription_import_separates_fragment_name_and_distinguishes_http_proxies() {
    // Panel root subscription when https + valid fragment name; regular paths stay subscriptions.
    for (input, text, name) in [
        (
            "https://sub.example.com/?token=a%2Bb#Root",
            "https://sub.example.com/?token=a%2Bb",
            Some("Root"),
        ),
        (
            "happ://add/https://sub.example.com/#Wrapped",
            "https://sub.example.com/",
            Some("Wrapped"),
        ),
        (
            "http://192.0.2.1:2096/sub/token#Feed",
            "http://192.0.2.1:2096/sub/token",
            Some("Feed"),
        ),
        (
            "https://sub.example.com/feed",
            "https://sub.example.com/feed",
            None,
        ),
    ] {
        let got = normalize_client_input(input).expect("normalize subscription");
        assert_eq!(
            got,
            ClientInput {
                text: text.to_owned(),
                name: name.map(str::to_owned),
                share_link: None,
                kind: ClientInputKind::Subscription,
            },
            "input={input}"
        );
    }

    let long_frag = format!("https://sub.example.com/#{}", "n".repeat(129));
    for input in [
        "vless://00000000-0000-4000-8000-000000000001@192.0.2.1:443#VPN",
        "https://user:secret@example.com:443/path#Proxy",
        "https://example.com:443#Proxy",
        "https://telegram.me/proxy?server=192.0.2.1&port=443&secret=fixture",
        long_frag.as_str(),
        "http://192.0.2.1:2096/#Root",
        "https://sub.example.com",
        "https://sub.example.com/feed#",
    ] {
        let got = normalize_client_input(input).expect("normalize link");
        assert_eq!(
            got,
            ClientInput {
                text: input.to_owned(),
                name: None,
                share_link: None,
                kind: ClientInputKind::Link,
            },
            "input={input}"
        );
    }

    // Text the importer reads is a link, whatever URL it starts with.
    for input in [
        "https://sub.example.com/feed\nhttps://sub.example.com/other",
        "https://sub.example.com/a b",
    ] {
        let got = normalize_client_input(input).expect("normalize multiline or spaced");
        assert_eq!(got.kind, ClientInputKind::Link, "input={input}");
        assert_eq!(got.text, input);
    }

    // Oversized input rejected.
    let huge = "a".repeat(4 * 1024 * 1024 + 1);
    assert!(normalize_client_input(&huge).is_err());

    // A BOM inside base64, and 4-deep unwrap.
    let bom_b64 = STANDARD.encode("\u{feff}https://sub.example.com/sub\r\n");
    let got_bom = normalize_client_input(&bom_b64).expect("base64 with BOM");
    assert_eq!(got_bom.text, "https://sub.example.com/sub");
    assert_eq!(got_bom.kind, ClientInputKind::Subscription);

    // 4 wrappers succeed (depth 0..4 unwrap, depth 4 returns leaf).
    let leaf = "https://sub.example.com/feed";
    let four_deep = format!("{}{leaf}", "incy://add/".repeat(4));
    let got_four = normalize_client_input(&four_deep).expect("4 wrappers allowed");
    assert_eq!(got_four.text, leaf);
    assert_eq!(got_four.kind, ClientInputKind::Subscription);

    // Empty input returns empty Link without error, matching Go.
    let got_empty = normalize_client_input("   ").expect("whitespace input");
    assert_eq!(got_empty.text, "");
    assert_eq!(got_empty.kind, ClientInputKind::Link);
}

#[test]
fn url_path_preserves_opaque_bytes_and_brackets_when_stripping_fragment() {
    let opaque = normalize_client_input("https://example.test/café/%FF#Plan")
        .expect("opaque byte path with fragment");
    assert_eq!(opaque.text, "https://example.test/caf%C3%A9/%FF");
    assert_eq!(opaque.name.as_deref(), Some("Plan"));
    assert_eq!(opaque.kind, ClientInputKind::Subscription);

    let bracketed = normalize_client_input("https://example.test/a[b]/c%2Fd#Plan")
        .expect("bracketed path with escaped slash");
    assert_eq!(bracketed.text, "https://example.test/a[b]/c%2Fd");
    assert_eq!(bracketed.name.as_deref(), Some("Plan"));
    assert_eq!(bracketed.kind, ClientInputKind::Subscription);
}

#[test]
fn base64_accepts_nonzero_unused_trailing_bits_matching_go() {
    // Flip an unused trailing bit on the published crypt1 vector (-Sg -> -Sh).
    let crypt1_trailing = format!(
        "{}-Sh",
        PINNED_CRYPT1_VECTOR
            .strip_suffix("-Sg")
            .expect("pinned vector ends with -Sg")
    );
    let got_crypt1 =
        normalize_client_input(&crypt1_trailing).expect("crypt1 with nonzero trailing bit");
    assert_eq!(got_crypt1.text, "https://sub.example.com/test-vector");
    assert_eq!(
        got_crypt1.share_link.as_deref(),
        Some(crypt1_trailing.as_str())
    );
    assert_eq!(got_crypt1.kind, ClientInputKind::Subscription);

    // Standard padded Base64 subscription URL with a nonzero unused trailing bit (ZA== -> ZB==).
    let url = "https://sub.example.com/feed";
    let encoded = STANDARD.encode(url);
    assert!(
        encoded.ends_with("ZA=="),
        "unexpected base64 tail: {encoded}"
    );
    let std_trailing = format!("{}ZB==", &encoded[..encoded.len() - 4]);
    let got_std =
        normalize_client_input(&std_trailing).expect("plain base64 subscription with trailing bit");
    assert_eq!(got_std.text, url);
    assert_eq!(got_std.kind, ClientInputKind::Subscription);

    // Raw unpadded Base64 subscription URL with a nonzero unused trailing bit.
    let raw_trailing = std_trailing.trim_end_matches('=');
    let got_raw =
        normalize_client_input(raw_trailing).expect("raw base64 subscription with trailing bit");
    assert_eq!(got_raw.text, url);
    assert_eq!(got_raw.kind, ClientInputKind::Subscription);
}

#[test]
fn ffi_normalize_client_input_roundtrip_and_errors() {
    let (status, body) = ffi(
        "normalizeClientInput",
        json!({"text": PINNED_CRYPT1_VECTOR}),
    );
    assert_eq!(status, ELARNI_STATUS_OK);
    assert_eq!(body["text"], "https://sub.example.com/test-vector");
    assert_eq!(body["shareLink"], PINNED_CRYPT1_VECTOR);
    assert_eq!(body["kind"], "subscription");
    assert!(body.get("name").is_none());

    let (status, body) = ffi(
        "normalizeClientInput",
        json!({"text": "incy://crypt1/invalid"}),
    );
    assert_eq!(status, ELARNI_STATUS_PARSE_ERROR);
    assert_eq!(body["code"], "invalidClientInput");

    let (status, body) = ffi("normalizeClientInput", json!({"unexpected": 1}));
    assert_eq!(status, ELARNI_STATUS_INVALID_ARGUMENT);
    assert_eq!(body["code"], "invalidPayload");
}
