use std::net::IpAddr;

use serde_json::{Value, json};

use crate::model::{PacketBackend, RuntimeOptions};
use crate::profile::compile_profile;
use crate::strict_json::{self, Json, StrictJsonError};
use crate::xdns_policy::{
    XdnsRefusal, capacity, public_address, questions, validate_candidate, validate_xdns_candidate,
};

/// Vendor/libXray/share/testdata/xdns_cases.json: Go's validateXDNSCandidate wrote each detail
/// (xdns_policy_test.go) and this grammar must give the same answer to every case.
const GO_CASES: &str = include_str!("../../../Vendor/libXray/share/testdata/xdns_cases.json");

/// Vendor/libXray/share/testdata/xdns_capacity_cases.json: the engine's xdns.NewDomain wrote each
/// capacity.
const GO_CAPACITY_CASES: &str =
    include_str!("../../../Vendor/libXray/share/testdata/xdns_capacity_cases.json");

fn cases(file: &str) -> Vec<Value> {
    let file: Value = serde_json::from_str(file).expect("case file");
    assert_eq!(file["version"], 1);
    file["cases"].as_array().expect("cases").clone()
}

pub(crate) fn example_a() -> String {
    let cases = cases(GO_CASES);
    let case = cases
        .iter()
        .find(|case| case["name"] == "accept: example A")
        .expect("example A is in the corpus");
    case["raw"].as_str().expect("raw").to_owned()
}

fn refusal(category: &'static str, detail: &'static str) -> Result<(), XdnsRefusal> {
    Err(XdnsRefusal { category, detail })
}

#[test]
fn matches_go_on_the_shared_corpus() {
    let cases = cases(GO_CASES);
    assert!(cases.len() >= 190, "XDNS cases went missing");
    let mut wrong = Vec::new();
    for case in &cases {
        let name = case["name"].as_str().expect("name");
        let raw = case["raw"].as_str().expect("raw");
        let documentation_is_public = case["documentationAddressesArePublic"]
            .as_bool()
            .expect("documentationAddressesArePublic");
        let want = (
            case["accept"].as_bool().expect("accept"),
            case["category"].as_str().expect("category"),
            case["detail"].as_str().expect("detail"),
        );
        assert_eq!(want.0, want.1.is_empty(), "{name}: accept and category");
        assert_eq!(want.0, want.2.is_empty(), "{name}: accept and detail");
        let got = match validate_candidate(raw.as_bytes(), documentation_is_public) {
            Ok(()) => (true, "", ""),
            Err(refusal) => (false, refusal.category, refusal.detail),
        };
        if got != want {
            wrong.push(format!("{name}: got {got:?}, want {want:?}"));
        }
    }
    assert!(
        wrong.is_empty(),
        "{} cases differ from Go:\n{}",
        wrong.len(),
        wrong.join("\n")
    );
}

#[test]
fn reads_numbers_as_go_does() {
    // The literals and Go's answers of TestXDNSCandidateNumbersAreWhatStrconvReads: Go keeps only
    // the first digits of a long exponent, so a number is not always what its literal says.
    let cases = cases(GO_CASES);
    let raw = |name: &str| {
        let case = cases.iter().find(|case| case["name"] == name);
        case.expect("case")["raw"].as_str().expect("raw").to_owned()
    };
    let remarks = "\"Example DNS\"";
    let files = r#"{"certificateFile":"/tmp/client.crt","keyFile":"/tmp/client.key"}"#;
    let supporting = "policy: certificate file in a supporting outbound";
    let zeros = |count: usize| "0".repeat(count);
    let file = |number: &str| format!("{{\"certificateFile\":{number}}}");
    let mut wrong = Vec::new();
    for (base, old, text, want) in [
        (
            "accept: A-label name",
            remarks,
            format!("0.{}1e100000", zeros(9999)),
            Ok(()),
        ),
        (
            "accept: A-label name",
            remarks,
            format!("0.{}1e100000", zeros(9691)),
            Ok(()),
        ),
        (
            "accept: A-label name",
            remarks,
            format!("0.{}1e100000", zeros(9690)),
            refusal("json", "not strict JSON"),
        ),
        (
            "accept: A-label name",
            remarks,
            format!("1{}e-100000", zeros(10308)),
            Ok(()),
        ),
        (
            "accept: A-label name",
            remarks,
            format!("1{}e-100000", zeros(10309)),
            refusal("json", "not strict JSON"),
        ),
        (
            "accept: A-label name",
            remarks,
            format!("1{}e-100000", zeros(10400)),
            refusal("json", "not strict JSON"),
        ),
        // The first 19 digits do not settle the rounding, so Go places the point within the
        // first 800 and reads about 1.8e288, where the literal says more than a float64 holds.
        (
            "accept: A-label name",
            remarks,
            format!("17976931348623158079{}e-511", "9".repeat(800)),
            Ok(()),
        ),
        (supporting, files, file("null"), Ok(())),
        (
            supporting,
            files,
            file(&format!("0.{}1e1000000", zeros(99999))),
            refusal("policy", "the rest of the profile fails the client policy"),
        ),
    ] {
        let base = raw(base);
        assert_eq!(base.matches(old).count(), 1, "{old}");
        let got = validate_candidate(base.replacen(old, &text, 1).as_bytes(), true);
        if got != want {
            let shown: String = text.chars().take(32).collect();
            wrong.push(format!(
                "{shown} ({} bytes): got {got:?}, want {want:?}",
                text.len()
            ));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));

    let read = |literal: String| strict_json::go_float64(&literal);
    assert_eq!(read(format!("0.{}1e100000", zeros(9999))), Some(1.0));
    assert_eq!(read(format!("-0.{}1e1000000", zeros(99999))), Some(-0.0));
    assert_eq!(read(format!("1{}e-100000", zeros(10400))), None);
    let capped = read(format!("17976931348623158079{}e-511", "9".repeat(800)));
    assert!(
        matches!(capped, Some(value) if (1e288..2e288).contains(&value)),
        "{capped:?}"
    );
    for (literal, value) in [
        ("0", Some(0.0)),
        ("-0", Some(-0.0)),
        ("53", Some(53.0)),
        ("5.3e1", Some(53.0)),
        ("0e999999", Some(0.0)),
        ("1.7976931348623157e308", Some(f64::MAX)),
        ("1.7976931348623159e308", None),
        ("-1e309", None),
        ("4.9e-324", Some(f64::from_bits(1))),
        ("2.4703282292062327e-324", Some(0.0)),
        ("9007199254740993", Some(9_007_199_254_740_992.0)),
    ] {
        let got = strict_json::go_float64(literal);
        assert_eq!(got.map(f64::to_bits), value.map(f64::to_bits), "{literal}");
    }
}

#[test]
fn documentation_addresses_are_public_only_on_request() {
    // The corpus takes the documentation ranges as public; production does not.
    let raw = example_a();
    assert_eq!(validate_candidate(raw.as_bytes(), true), Ok(()));
    assert_eq!(
        validate_xdns_candidate(raw.as_bytes()),
        refusal("address", "server address is not public")
    );
}

#[test]
fn production_still_refuses_every_accepted_case() {
    let mut accepted = 0;
    for case in cases(GO_CASES) {
        if case["accept"] != true {
            continue;
        }
        accepted += 1;
        let mut profile: Value =
            serde_json::from_str(case["raw"].as_str().expect("raw")).expect("an accepted case");
        if profile.get("protocol").is_some() {
            profile = json!({"outbounds": [profile]});
        }
        let compiled = compile_profile(
            profile,
            None,
            1080,
            PacketBackend::NativeTun2Proxy,
            1500,
            &RuntimeOptions::default(),
            None,
        );
        assert!(compiled.is_err(), "{}: compiled", case["name"]);
    }
    assert!(accepted >= 20, "accepted cases went missing");
}

// Go's decoder reads an invalid byte as U+FFFD, so the JSON corpus cannot hold this case.
#[test]
fn refuses_invalid_utf8() {
    let raw = example_a();
    let at = raw
        .find(r#""tag": "proxy""#)
        .expect("example A has a proxy tag")
        + 8;
    let mut broken = raw.into_bytes();
    broken[at] = 0xff;
    assert_eq!(
        validate_candidate(&broken, true),
        refusal("json", "not valid UTF-8")
    );
    assert_eq!(
        strict_json::parse(b"\"\xff\""),
        Err(StrictJsonError::InvalidUtf8)
    );
    // An overlong form and a surrogate are invalid UTF-8 as well.
    assert_eq!(
        strict_json::parse(b"\"\xc0\xaf\""),
        Err(StrictJsonError::InvalidUtf8)
    );
    assert_eq!(
        strict_json::parse(b"\"\xed\xa0\x80\""),
        Err(StrictJsonError::InvalidUtf8)
    );
}

#[test]
fn refuses_nesting_over_the_limit() {
    let nested = |depth: usize, inner: &str| "[".repeat(depth) + inner + &"]".repeat(depth);
    // A value may sit inside 128 containers, as Go's maxJSONNestingDepth has it.
    assert!(strict_json::parse(nested(128, "1").as_bytes()).is_ok());
    assert!(strict_json::parse(nested(129, "").as_bytes()).is_ok());
    assert_eq!(
        strict_json::parse(nested(129, "1").as_bytes()),
        Err(StrictJsonError::NotStrict)
    );
    assert_eq!(
        strict_json::parse(nested(130, "").as_bytes()),
        Err(StrictJsonError::NotStrict)
    );
    let objects = |depth: usize| r#"{"a":"#.repeat(depth) + "1" + &"}".repeat(depth);
    assert!(strict_json::parse(objects(128).as_bytes()).is_ok());
    assert_eq!(
        strict_json::parse(objects(129).as_bytes()),
        Err(StrictJsonError::NotStrict)
    );

    let raw = example_a();
    assert!(raw.contains(r#""remarks": "Example DNS""#));
    let with_remarks = |remarks: String| {
        raw.replace(
            r#""remarks": "Example DNS""#,
            &format!(r#""remarks":{remarks}"#),
        )
    };
    assert_eq!(
        validate_candidate(with_remarks(nested(127, "1")).as_bytes(), true),
        Ok(())
    );
    assert_eq!(
        validate_candidate(with_remarks(nested(128, "1")).as_bytes(), true),
        refusal("json", "not strict JSON")
    );
}

#[test]
fn strict_json_keeps_literals_and_member_order() {
    let parsed =
        strict_json::parse(br#" {"b":53.0,"a":[5.3e1,-0,1E+2,null,true,false,"x"],"c":{}} "#);
    let number = |text: &str| Json::Number(text.to_owned());
    assert_eq!(
        parsed,
        Ok(Json::Object(vec![
            ("b".to_owned(), number("53.0")),
            (
                "a".to_owned(),
                Json::Array(vec![
                    number("5.3e1"),
                    number("-0"),
                    number("1E+2"),
                    Json::Null,
                    Json::Bool(true),
                    Json::Bool(false),
                    Json::String("x".to_owned()),
                ])
            ),
            ("c".to_owned(), Json::Object(Vec::new())),
        ]))
    );
}

#[test]
fn strict_json_reads_strings_as_go_does() {
    let text = |raw: &str| match strict_json::parse(raw.as_bytes()) {
        Ok(Json::String(text)) => Some(text),
        _ => None,
    };
    assert_eq!(
        text(r#""a\"\\\/\b\f\n\r\tAé""#).as_deref(),
        Some("a\"\\/\u{8}\u{c}\n\r\tA\u{e9}")
    );
    assert_eq!(text(r#""😀""#).as_deref(), Some("\u{1f600}"));
    // Go reads half a surrogate pair as U+FFFD and then reads what follows on its own.
    assert_eq!(text(r#""\ud83dx""#).as_deref(), Some("\u{fffd}x"));
    assert_eq!(
        text(r#""\ude00\ud83d""#).as_deref(),
        Some("\u{fffd}\u{fffd}")
    );
    assert_eq!(text(r#""\ud83dA""#).as_deref(), Some("\u{fffd}A"));
    assert_eq!(text(r#""\ud83d😀""#).as_deref(), Some("\u{fffd}\u{1f600}"));
    for bad in [
        r#""\x41""#,
        r#""\u12""#,
        r#""\u12g4""#,
        r#""\'""#,
        "\"a\tb\"",
        "\"a\u{0}b\"",
        r#""a"#,
        r#""\"#,
    ] {
        assert_eq!(text(bad), None, "{bad:?}");
    }
}

#[test]
fn strict_json_refuses_what_go_refuses() {
    for bad in [
        "",
        " ",
        "{} {}",
        "{}x",
        "{},",
        "[1,]",
        "[,1]",
        "[1 2]",
        r#"{"a":1,}"#,
        r#"{"a" 1}"#,
        r#"{"a":1 "b":2}"#,
        r#"{a:1}"#,
        r#"{1:2}"#,
        r#"{"a":}"#,
        r#"{"a":1]"#,
        "[1}",
        "[",
        r#"{"a":1"#,
        "01",
        "[01]",
        "1.",
        ".5",
        "+1",
        "-",
        "1e",
        "1e+",
        "0x10",
        "NaN",
        "Infinity",
        "tru",
        "True",
        "nul",
        "'a'",
        "\u{feff}{}",
        "{}\u{a0}",
        "// c\n{}",
        // A number Go cannot read as a float64.
        "1e999",
        "-1e999",
        // The same key twice, in exact or folded spelling.
        r#"{"a":1,"a":2}"#,
        r#"{"a":1,"A":2}"#,
        r#"{"é":1,"É":2}"#,
        r#"{"a":1,"\u0061":2}"#,
        // Two small letters that fold together.
        "{\"\u{390}\":1,\"\u{1fd3}\":2}",
        "{\"\u{fb05}\":1,\"\u{fb06}\":2}",
        // A letter outside ASCII that encoding/json reads as an ASCII one.
        "{\"\u{17f}ettings\":1}",
        "{\"\u{212a}ey\":1}",
        "{\"\u{130}d\":1}",
    ] {
        assert_eq!(
            strict_json::parse(bad.as_bytes()),
            Err(StrictJsonError::NotStrict),
            "{bad:?}"
        );
    }
    for good in [
        "1",
        "null",
        " \t\r\n{} \t\r\n",
        "1e-999",
        "0e999",
        "1.7976931348623157e308",
        r#"{"a":1,"b":2,"é":3,"ı":4,"ß":5}"#,
        r#"{"a":{"a":1},"b":[{"a":1},{"a":2}]}"#,
        // The dotless i is no spelling of i, and the dotted capital only folds to it alone.
        "{\"\u{131}d\":1,\"id\":2}",
        "{\"\u{130}x\u{e9}\":1}",
    ] {
        assert!(strict_json::parse(good.as_bytes()).is_ok(), "{good:?}");
    }
}

#[test]
fn folds_keys_as_go_does() {
    for (key, folded) in [
        ("streamSettings", "streamsettings"),
        ("FINALMASK", "finalmask"),
        ("\u{17f}ettings", "settings"),
        ("\u{212a}ey", "key"),
        ("\u{130}d", "id"),
        ("\u{131}d", "\u{131}d"),
        ("\u{c9}", "\u{e9}"),
        ("\u{3a3}\u{3c3}\u{3c2}", "\u{3c3}\u{3c3}\u{3c3}"),
        ("\u{1e9e}", "\u{df}"),
        ("\u{df}", "\u{df}"),
        ("\u{1c5}", "\u{1c6}"),
        ("\u{13a0}\u{ab70}", "\u{ab70}\u{ab70}"),
        // Orbits whose first letter is not the lowercase of their uppercase.
        ("\u{b5}\u{39c}\u{3bc}", "\u{b5}\u{b5}\u{b5}"),
        (
            "\u{345}\u{399}\u{3b9}\u{1fbe}",
            "\u{345}\u{345}\u{345}\u{345}",
        ),
        ("\u{1c88}\u{a64a}\u{a64b}", "\u{1c88}\u{1c88}\u{1c88}"),
        ("\u{390}\u{1fd3}", "\u{390}\u{390}"),
        ("\u{3b0}\u{1fe3}", "\u{3b0}\u{3b0}"),
        ("\u{fb05}\u{fb06}", "\u{fb05}\u{fb05}"),
        ("a-b_1", "a-b_1"),
    ] {
        assert_eq!(strict_json::json_key(key), folded, "{key:?}");
    }
}

#[test]
fn capacity_matches_the_engine() {
    let cases = cases(GO_CAPACITY_CASES);
    assert!(cases.len() >= 60, "capacity cases went missing");
    let mut carried = 0;
    for case in cases {
        let name = case["name"].as_str().expect("name");
        let limit = |key: &str| case[key].as_i64().expect("limit");
        let got = capacity(name, limit("lenLimit"), limit("labelLimit"), limit("edns0"));
        assert_eq!(got, case["capacity"].as_i64(), "{case}");
        carried += usize::from(got.is_some());
    }
    assert!(carried >= 40, "cases with a capacity went missing");
}

// Go's TestXDNSQuestionBudget: no corpus case reaches the question budget.
#[test]
fn question_budget_matches_go() {
    for (mtu, capacity, want) in [
        (135, 147, 1),
        (136, 147, 2),
        (1350, 147, 11),
        (1350, 64, 28),
        (1350, 57, 33),
        (512, 31, 32),
        (513, 31, 33),
        (4, 16, 1),
    ] {
        assert_eq!(
            questions(mtu, capacity),
            Some(want),
            "mtu {mtu} at capacity {capacity}"
        );
    }
    for capacity in [15, 0, -1] {
        assert_eq!(questions(1350, capacity), None, "capacity {capacity}");
    }
    assert_eq!(questions(-1, 147), None);
    assert_eq!(questions(i64::from(i32::MAX) + 1, 147), None);
}

// Go's isNonPublicIP and xdnsSpecialRanges at their edges (xdnsPublicAddress gave each answer).
#[test]
fn public_address_matches_go_at_the_edges() {
    let public = |text: &str, documentation: bool| {
        public_address(text.parse::<IpAddr>().expect(text), documentation)
    };
    for text in [
        "1.1.1.1",
        "8.8.8.8",
        "9.255.255.255",
        "11.0.0.0",
        "100.63.255.255",
        "100.128.0.0",
        "126.255.255.255",
        "128.0.0.0",
        "169.253.255.255",
        "169.255.0.0",
        "172.15.255.255",
        "172.32.0.0",
        "191.255.255.255",
        "192.0.1.255",
        "192.0.3.0",
        "192.88.98.255",
        "192.88.100.0",
        "192.167.255.255",
        "192.169.0.0",
        "198.17.255.255",
        "198.20.0.0",
        "198.51.99.255",
        "198.51.101.0",
        "203.0.112.255",
        "203.0.114.0",
        "223.255.255.255",
        "2606:4700:4700::1111",
        "2001:4860:4860::8888",
        "64:ff9a::1",
        "64:ff9b:2::1",
        "64:ff9b:0:0:0:1::",
        "100:0:0:1::1",
        "2001:1::1",
        "2001:30::1",
        "2001:db7::1",
        "2001:db9::1",
        "2003::1",
        "fbff::1",
        "fe00::1",
        "fe7f::1",
        "fec0::1",
        "::2",
        "::1.2.3.4",
    ] {
        assert!(public(text, false), "{text} is public");
        assert!(public(text, true), "{text} is public");
    }
    for text in [
        "0.0.0.0",
        "0.1.2.3",
        "10.0.0.0",
        "10.255.255.255",
        "100.64.0.0",
        "100.127.255.255",
        "127.0.0.1",
        "127.255.255.255",
        "169.254.0.0",
        "169.254.255.255",
        "172.16.0.0",
        "172.31.255.255",
        "192.0.0.0",
        "192.0.0.255",
        "192.88.99.0",
        "192.88.99.255",
        "192.168.0.0",
        "192.168.255.255",
        "198.18.0.0",
        "198.19.255.255",
        "224.0.0.0",
        "239.255.255.255",
        "240.0.0.0",
        "255.255.255.255",
        "::",
        "::1",
        "::ffff:1.1.1.1",
        "::ffff:10.0.0.1",
        "64:ff9b::1.1.1.1",
        "64:ff9b:1::1",
        "100::1",
        "2001::1",
        "2001:0:ffff::1",
        "2001:10::1",
        "2001:1f::1",
        "2001:20::1",
        "2001:2f::1",
        "2002::1",
        "2002:ffff::1",
        "fc00::1",
        "fdff::1",
        "fe80::1",
        "febf::1",
        "ff00::1",
        "ff02::1",
        "ffff::1",
    ] {
        assert!(!public(text, false), "{text} is not public");
        assert!(!public(text, true), "{text} is not public");
    }
    for text in [
        "192.0.2.0",
        "192.0.2.255",
        "198.51.100.0",
        "198.51.100.255",
        "203.0.113.0",
        "203.0.113.255",
        "2001:db8::",
        "2001:db8:ffff:ffff:ffff:ffff:ffff:ffff",
    ] {
        assert!(!public(text, false), "{text} is a documentation address");
        assert!(public(text, true), "{text} is public on request");
    }
}
