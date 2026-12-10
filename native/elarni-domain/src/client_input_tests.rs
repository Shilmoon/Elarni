use base64::Engine;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use serde_json::{Value, json};

use crate::client_input::{
    ClientInput, ClientInputKind, encrypt_crypt1_for_test, normalize_client_input,
};
use crate::ffi::{
    ELARNI_STATUS_INVALID_ARGUMENT, ELARNI_STATUS_OK, ELARNI_STATUS_PARSE_ERROR, ElarniBuffer,
    elarni_buffer_free, elarni_handle_free, elarni_handle_new, elarni_request,
};

const PINNED_CRYPT1_VECTOR: &str = "incy://crypt1/AAECAwQFBgcICQoLNyIQL3rDwRZqnyoD8pGKSLXP6o8NdSXQVSSALNbbUyIr__tWGFUexdIfKvvmDnuDGbmBvuppfNef6aKNZUwOm4c-Sg";

fn call_ffi(request: Value) -> (u32, Value) {
    let bytes = serde_json::to_vec(&request).expect("serialize ffi request");
    let handle = elarni_handle_new();
    let mut output = ElarniBuffer::default();
    let status = unsafe { elarni_request(handle, bytes.as_ptr(), bytes.len(), &mut output) };
    let body = if output.data.is_null() {
        Value::Null
    } else {
        let slice = unsafe { std::slice::from_raw_parts(output.data, output.len) };
        serde_json::from_slice(slice).expect("valid json response")
    };
    unsafe {
        elarni_buffer_free(output);
        elarni_handle_free(handle);
    }
    (status, body)
}

#[test]
fn incy_crypt1_published_vector_and_roots() {
    // Matches Vendor/libXray/share/client_compatibility_test.go:TestIncyInputsPreserveProfilesAndValidateCrypt1.
    let deterministic = encrypt_crypt1_for_test(
        "https://sub.example.com/test-vector",
        "",
        [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11],
    );
    assert_eq!(deterministic, PINNED_CRYPT1_VECTOR);

    let got = normalize_client_input(PINNED_CRYPT1_VECTOR).expect("decrypt pinned crypt1 vector");
    assert_eq!(
        got,
        ClientInput {
            text: "https://sub.example.com/test-vector".to_owned(),
            name: None,
            share_link: Some(PINNED_CRYPT1_VECTOR.to_owned()),
            kind: ClientInputKind::Subscription,
        }
    );

    // Trailing slash on crypt1 payload is stripped by DecryptLink.
    let with_slash = format!("{PINNED_CRYPT1_VECTOR}/");
    let got_slash =
        normalize_client_input(&with_slash).expect("decrypt crypt1 with trailing slash");
    assert_eq!(got_slash.text, "https://sub.example.com/test-vector");
    assert_eq!(got_slash.share_link.as_deref(), Some(with_slash.as_str()));
    assert_eq!(got_slash.kind, ClientInputKind::Subscription);

    // crypt1 carries only subscription URLs: a panel's root is one with a name or without.
    for (idx, (target, name)) in [
        ("https://sub.example.com/", ""),
        ("https://sub.example.com/", "Root"),
        ("http://192.0.2.1:2096/", ""),
        ("https://sub.example.com", ""),
    ]
    .into_iter()
    .enumerate()
    {
        let link = encrypt_crypt1_for_test(target, name, [idx as u8; 12]);
        let want = ClientInput {
            text: target.to_owned(),
            name: (!name.is_empty()).then(|| name.to_owned()),
            share_link: Some(link.clone()),
            kind: ClientInputKind::Subscription,
        };
        assert_eq!(
            normalize_client_input(&link).expect("valid crypt1 root"),
            want
        );
    }

    // Tampered tag, malformed payload, excess nesting depth, and unsafe inner URLs fail.
    let profile =
        "vless://00000000-0000-4000-8000-000000000001@192.0.2.1:443?encryption=none#Fixture";
    let tampered = format!(
        "{}AAAAAAAA",
        &PINNED_CRYPT1_VECTOR[..PINNED_CRYPT1_VECTOR.len() - 8]
    );
    let too_deep = format!("{}{profile}", "incy://add/".repeat(6));
    let non_http = encrypt_crypt1_for_test("vless://127.0.0.1:443", "", [9; 12]);
    let with_userinfo =
        encrypt_crypt1_for_test("https://user:pass@sub.example.com/feed", "", [10; 12]);
    let with_control = encrypt_crypt1_for_test("https://sub.example.com/feed\n", "", [11; 12]);
    let oversized_crypt1 = format!("incy://crypt1/{}", "A".repeat(32 * 1024));

    for bad in [
        tampered.as_str(),
        "incy://crypt1/invalid",
        "incy://crypt1/",
        too_deep.as_str(),
        non_http.as_str(),
        with_userinfo.as_str(),
        with_control.as_str(),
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
    let path_escaped_target = "https%3A%2F%2Fsub.example.com%2Ffeed%2Ftoken%3Fkey%3Da%252Bb";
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
            format!("happ://add/{path_escaped_target}"),
            ClientInput {
                text: target.to_owned(),
                name: None,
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

    // Invalid ?data= queries and bad percent-escapes fail.
    for bad in [
        "incy://import/?data=a&extra=b",
        "incy://import/?data=a&data=b",
        "incy://import/?data=a;b=c",
        "incy://import/?data=%ZZ",
        "incy://add/%ZZ",
    ] {
        assert!(normalize_client_input(bad).is_err(), "accepted bad {bad}");
    }

    // JSON wrapper stays intact without path-unescaping.
    let wrapped_json = "incy://import/{\"outbounds\":[\n]}";
    let got_json = normalize_client_input(wrapped_json).expect("unwrap multiline json");
    assert_eq!(got_json.text, "{\"outbounds\":[\n]}");
    assert_eq!(got_json.kind, ClientInputKind::Link);
}

#[test]
fn subscription_import_separates_fragment_name_and_distinguishes_http_proxies() {
    // Matches client_compatibility_test.go:TestSubscriptionImportSeparatesFragmentNameFromDownloadURL.
    let target = "https://sub.example.com:2096/sub/encoded%2Ftoken?key=a%2Bb%23c";
    let labelled = format!("{target}#VPN%20%D0%A2%D0%B5%D1%81%D1%82");
    for input in [
        labelled.clone(),
        format!("incy://add/{labelled}"),
        STANDARD.encode(&labelled),
        URL_SAFE_NO_PAD.encode(&labelled),
        format!("\u{feff}  {labelled}\r\n"),
    ] {
        let got = normalize_client_input(&input).expect("normalize labelled subscription");
        assert_eq!(got.text, target, "input={input}");
        assert_eq!(got.name.as_deref(), Some("VPN Тест"), "input={input}");
        assert_eq!(got.kind, ClientInputKind::Subscription, "input={input}");
    }

    // Panel root subscription when https + valid fragment name; regular paths stay subscriptions.
    for (input, text, name) in [
        (
            "https://sub.example.com/#VPN%20Name",
            "https://sub.example.com/",
            Some("VPN Name"),
        ),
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
        "https://t.me/proxy?server=192.0.2.1&port=443&secret=fixture#Telegram",
        "https://telegram.me/proxy?server=192.0.2.1&port=443&secret=fixture",
        long_frag.as_str(),
        "http://203.0.113.5:8080/#Office",
        "http://192.0.2.1:2096/#Root",
        "https://sub.example.com/",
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

    // Mixed feed starting with an incy:// directive stays a link instead of unwrapping.
    let mixed = "incy://crypt1/unsupported-provider-directive\nvless://00000000-0000-4000-8000-000000000001@192.0.2.1:443#Fixture";
    let got_mixed = normalize_client_input(mixed).expect("mixed feed");
    assert_eq!(got_mixed.text, mixed);
    assert_eq!(got_mixed.kind, ClientInputKind::Link);

    // Oversized input rejected.
    let huge = "a".repeat(4 * 1024 * 1024 + 1);
    assert!(normalize_client_input(&huge).is_err());

    // Crypt1 with embedded fragment name falls back to fragment when crypt1 name is empty.
    let crypt1_frag =
        encrypt_crypt1_for_test("https://sub.example.com/feed#Frag%20Name", "", [42; 12]);
    let got_cf = normalize_client_input(&crypt1_frag).expect("crypt1 with fragment");
    assert_eq!(got_cf.text, "https://sub.example.com/feed");
    assert_eq!(got_cf.name.as_deref(), Some("Frag Name"));
    assert_eq!(got_cf.share_link.as_deref(), Some(crypt1_frag.as_str()));
    assert_eq!(got_cf.kind, ClientInputKind::Subscription);

    // Crypt1 with its own name keeps crypt1 name over fragment while still stripping fragment.
    let crypt1_named = encrypt_crypt1_for_test(
        "https://sub.example.com/feed#Ignored",
        "Crypt Name",
        [43; 12],
    );
    let got_cn = normalize_client_input(&crypt1_named).expect("crypt1 named with fragment");
    assert_eq!(got_cn.text, "https://sub.example.com/feed");
    assert_eq!(got_cn.name.as_deref(), Some("Crypt Name"));
    assert_eq!(got_cn.kind, ClientInputKind::Subscription);

    // Edge cases matching Go net/url.Parse: IPv6 host, uppercase scheme, BOM inside base64,
    // spaces in path escaped when fragment stripped, trailing '?' preserved, 4-deep vs 5-deep unwrap.
    let bom_b64 = STANDARD.encode("\u{feff}https://sub.example.com/sub\r\n");
    let got_bom = normalize_client_input(&bom_b64).expect("base64 with BOM");
    assert_eq!(got_bom.text, "https://sub.example.com/sub");
    assert_eq!(got_bom.kind, ClientInputKind::Subscription);

    let got_ipv6 =
        normalize_client_input("https://[2001:db8::1]:2096/feed#IPv6").expect("ipv6 subscription");
    assert_eq!(got_ipv6.text, "https://[2001:db8::1]:2096/feed");
    assert_eq!(got_ipv6.name.as_deref(), Some("IPv6"));
    assert_eq!(got_ipv6.kind, ClientInputKind::Subscription);

    let got_upper = normalize_client_input("HTTPS://sub.example.com/feed#Upper").expect("upper");
    assert_eq!(got_upper.text, "https://sub.example.com/feed");
    assert_eq!(got_upper.name.as_deref(), Some("Upper"));
    assert_eq!(got_upper.kind, ClientInputKind::Subscription);

    let got_spaced_frag =
        normalize_client_input("https://sub.example.com/a b#Spaced").expect("spaced frag");
    assert_eq!(got_spaced_frag.text, "https://sub.example.com/a%20b");
    assert_eq!(got_spaced_frag.name.as_deref(), Some("Spaced"));
    assert_eq!(got_spaced_frag.kind, ClientInputKind::Subscription);

    let got_empty_query =
        normalize_client_input("https://sub.example.com/feed?#EmptyQ").expect("empty query");
    assert_eq!(got_empty_query.text, "https://sub.example.com/feed?");
    assert_eq!(got_empty_query.name.as_deref(), Some("EmptyQ"));
    assert_eq!(got_empty_query.kind, ClientInputKind::Subscription);

    // 4 wrappers succeed (depth 0..4 unwrap, depth 4 returns leaf), 5 wrappers exceed the 5-step bound.
    let leaf = "https://sub.example.com/feed";
    let four_deep = format!("{}{leaf}", "incy://add/".repeat(4));
    let got_four = normalize_client_input(&four_deep).expect("4 wrappers allowed");
    assert_eq!(got_four.text, leaf);
    assert_eq!(got_four.kind, ClientInputKind::Subscription);
    let five_deep = format!("{}{leaf}", "incy://add/".repeat(5));
    assert!(normalize_client_input(&five_deep).is_err());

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
    let (status, body) = call_ffi(json!({
        "schemaVersion": 1,
        "operation": "normalizeClientInput",
        "payload": {"text": PINNED_CRYPT1_VECTOR}
    }));
    assert_eq!(status, ELARNI_STATUS_OK);
    assert_eq!(body["text"], "https://sub.example.com/test-vector");
    assert_eq!(body["shareLink"], PINNED_CRYPT1_VECTOR);
    assert_eq!(body["kind"], "subscription");
    assert!(body.get("name").is_none());

    let (status, body) = call_ffi(json!({
        "schemaVersion": 1,
        "operation": "normalizeClientInput",
        "payload": {"text": "incy://crypt1/invalid"}
    }));
    assert_eq!(status, ELARNI_STATUS_PARSE_ERROR);
    assert_eq!(body["code"], "invalidClientInput");

    let (status, body) = call_ffi(json!({
        "schemaVersion": 1,
        "operation": "normalizeClientInput",
        "payload": {"unexpected": 1}
    }));
    assert_eq!(status, ELARNI_STATUS_INVALID_ARGUMENT);
    assert_eq!(body["code"], "invalidPayload");
}
