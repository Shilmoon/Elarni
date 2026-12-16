use std::collections::HashSet;

use serde_json::{Value, json};

use crate::cidr::{
    CidrPrefix, MAX_ROUTE_ENTRIES, RoutePlatform, has_uncovered_cidr, subtract_cidrs,
    subtract_cidrs_capped,
};
use crate::ffi::{
    ELARNI_STATUS_INVALID_ARGUMENT, ELARNI_STATUS_OK, ElarniBuffer, ElarniStatus,
    elarni_buffer_free, elarni_handle_free, elarni_handle_new, elarni_request,
};

const ROUTE_PLANS_FIXTURE: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/tests/fixtures/route_plans.json"
);
const FIXTURE_ABOUT: &str = "Golden cases for routePlan v1 and canonical CIDR parsing across Windows, Linux, macOS, iOS, and Android. Regenerate with ELARNI_UPDATE_FIXTURES=1 cargo test -p elarni-domain route_plan_fixture.";

fn call_ffi(operation: &str, payload: Value) -> (ElarniStatus, Value) {
    let request =
        json!({"schemaVersion": 1, "operation": operation, "payload": payload}).to_string();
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

fn req(platform: &str, inc: &[&str], exc: &[&str], flags: &[(&str, bool)]) -> Value {
    let mut obj = json!({"platform": platform, "includedRoutes": inc, "excludedRoutes": exc});
    for &(key, val) in flags {
        obj[key] = json!(val);
    }
    obj
}

fn cidr_check_cases() -> Vec<(&'static str, Option<&'static str>)> {
    vec![
        ("0.0.0.0/0", Some("0.0.0.0/0")),
        ("255.255.255.255/0", Some("0.0.0.0/0")),
        ("10.1.2.3/8", Some("10.0.0.0/8")),
        ("172.31.255.255/12", Some("172.16.0.0/12")),
        ("198.51.100.254/30", Some("198.51.100.252/30")),
        ("192.168.1.42/32", Some("192.168.1.42/32")),
        ("::/0", Some("::/0")),
        ("ffff:ffff::/0", Some("::/0")),
        ("::1/128", Some("::1/128")),
        (
            "2001:0db8:0000:0000:0000:0000:0000:0001/32",
            Some("2001:db8::/32"),
        ),
        ("2001:db8:0:0:1::1/64", Some("2001:db8::/64")),
        ("fcff:ffff:ffff:ffff::1/7", Some("fc00::/7")),
        ("fd76:6f75:7465::2/126", Some("fd76:6f75:7465::/126")),
        ("::ffff:192.0.2.1/128", None),
        ("::ffff:0:0/96", None),
        ("::ffff:192.0.2.1/24", None),
        ("10.0.0.0/33", None),
        ("2001:db8::/129", None),
        ("10.0.0.0/-1", None),
        ("10.0.0.0/+8", None),
        ("10.0.0.0/08", None),
        ("10.0.0.0", None),
        ("10.0.0.0/", None),
        ("/8", None),
        ("10.0.0.0/8/16", None),
        ("example.com/24", None),
        ("", None),
        ("fe80::1%en0/64", None),
        ("10.0.0.0 /8", None),
        (" 10.0.0.0/8 ", None),
        ("10.0.0.0/abc", None),
    ]
}

fn plan_fixture_cases() -> Vec<(&'static str, Value)> {
    let all = &["0.0.0.0/0", "::/0"];
    let ten = &["10.0.0.0/8"];
    let split = &["10.0.0.0/9", "10.128.0.0/9"];
    let over_limit: Vec<String> = (0..=MAX_ROUTE_ENTRIES)
        .map(|i| format!("10.0.0.{i}/32"))
        .collect();
    // 36 distinct IPv6 /128 exclusions split ::/0 past Android's 4096-prefix cap.
    let android_overflow: Vec<String> = (1u16..=36)
        .map(|i| format!("{:04x}::1/128", i << 8))
        .collect();
    // Overlapping IPv6 includes ::/0..::/36 (37 prefixes -> 4076 <= 4096 before dedup)
    // vs ::/0..::/37 (38 prefixes -> 4161 > 4096 before dedup) when excluding ::2/128.
    let android_overlap_ok: Vec<String> = (0u8..=36).map(|bits| format!("::/{bits}")).collect();
    let android_overlap_overflow: Vec<String> =
        (0u8..=37).map(|bits| format!("::/{bits}")).collect();

    vec![
        // Windows
        (
            "windows: default dual-stack excludes discovery",
            req("windows", all, &[], &[]),
        ),
        (
            "windows: blockWithoutVpn keeps discovery and captures all",
            req("windows", ten, &[], &[("blockWithoutVpn", true)]),
        ),
        (
            "windows: ipv4-only custom omits ipv6 required ranges",
            req("windows", ten, &[], &[]),
        ),
        (
            "windows: dual-stack custom with ipv6 fully excluded",
            req(
                "windows",
                &["10.0.0.0/8", "2001:db8::/32"],
                &["2001:db8::/32"],
                &[],
            ),
        ),
        (
            "windows: exclusions overlapping fakedns and tunnel dns protected",
            req(
                "windows",
                all,
                &[
                    "198.18.0.0/15",
                    "fc00::/7",
                    "198.51.100.0/24",
                    "fd76:6f75:7465::/64",
                ],
                &[],
            ),
        ),
        (
            "windows: partial split subtraction with enforceRoutes",
            req(
                "windows",
                &["10.0.0.0/8", "2001:db8::/32"],
                &["10.1.0.0/16", "2001:db8:1::/48"],
                &[("enforceRoutes", true)],
            ),
        ),
        (
            "windows: hideVpnIcon excludes 0.0.0.0/8 and ::/128",
            req("windows", all, &[], &[("hideVpnIcon", true)]),
        ),
        (
            "windows: hideVpnIcon alone fully excludes 0.0.0.0/8",
            req("windows", &["0.0.0.0/8"], &[], &[("hideVpnIcon", true)]),
        ),
        (
            "windows: fully excluded exact match",
            req("windows", ten, ten, &[]),
        ),
        (
            "windows: fully excluded by split halves",
            req("windows", ten, split, &[]),
        ),
        (
            "windows: enforceRoutes rejects /0 default",
            req("windows", &["0.0.0.0/0"], &[], &[("enforceRoutes", true)]),
        ),
        (
            "windows: enforceRoutes rejects includeAllNetworks",
            req(
                "windows",
                ten,
                &[],
                &[("includeAllNetworks", true), ("enforceRoutes", true)],
            ),
        ),
        (
            "windows: enforceRoutes rejects blockWithoutVpn",
            req(
                "windows",
                ten,
                &[],
                &[("blockWithoutVpn", true), ("enforceRoutes", true)],
            ),
        ),
        (
            "windows: empty includedRoutes rejected without capture-all",
            req("windows", &[], &[], &[]),
        ),
        (
            "windows: invalid CIDR rejected",
            req("windows", &["10.0.0.0/33"], &[], &[]),
        ),
        (
            "windows: canonicalizes host bits and deduplicates",
            req(
                "windows",
                &["10.1.2.3/8", "10.9.9.9/8"],
                &["10.1.2.3/16"],
                &[],
            ),
        ),
        (
            "windows: tooManyRoutes over 64 rejected",
            json!({"platform": "windows", "includedRoutes": over_limit, "excludedRoutes": []}),
        ),
        (
            "windows: keepDiscovery without blockWithoutVpn keeps discovery for proxy-mode validation",
            req("windows", &["224.0.0.0/4"], &[], &[("keepDiscovery", true)]),
        ),
        (
            "windows: default dual-stack with keepDiscovery for proxy-mode validation",
            req("windows", all, &[], &[("keepDiscovery", true)]),
        ),
        (
            "windows: default dual-stack with excluded 192.168.0.0/16",
            req("windows", all, &["192.168.0.0/16"], &[]),
        ),
        (
            "windows: blockWithoutVpn on default dual-stack keeps discovery",
            req("windows", all, &[], &[("blockWithoutVpn", true)]),
        ),
        (
            "windows: discovery-only include rejected in tun mode",
            req("windows", &["224.0.0.0/4"], &[], &[]),
        ),
        (
            "windows: discovery-only remainder rejected in tun mode",
            req("windows", &["10.0.0.0/8", "ff00::/8"], ten, &[]),
        ),
        (
            "windows: blockWithoutVpn keeps discovery when other include excluded",
            req(
                "windows",
                &["10.0.0.0/8", "ff00::/8"],
                ten,
                &[("blockWithoutVpn", true)],
            ),
        ),
        (
            "windows: hideVpnIcon alone fully excludes ::/128",
            req("windows", &["::/128"], &[], &[("hideVpnIcon", true)]),
        ),
        (
            "windows: ::/128 accepted without hideVpnIcon",
            req("windows", &["::/128"], &[], &[]),
        ),
        (
            "windows: proxy-mode fully excluded exact match",
            req("windows", ten, ten, &[("keepDiscovery", true)]),
        ),
        (
            "windows: proxy-mode fully excluded by split halves",
            req("windows", ten, split, &[("keepDiscovery", true)]),
        ),
        (
            "windows: proxy-mode default dual-stack fully excluded",
            req("windows", all, all, &[("keepDiscovery", true)]),
        ),
        (
            "windows: proxy-mode partial split accepted",
            req("windows", ten, &["10.0.0.0/9"], &[("keepDiscovery", true)]),
        ),
        (
            "windows: default dual-stack fully excluded",
            req("windows", all, all, &[]),
        ),
        (
            "windows: partial split accepted",
            req("windows", ten, &["10.0.0.0/9"], &[]),
        ),
        (
            "windows: canonicalized 10.0.0.0/8 minus 10.1.0.0/16",
            req("windows", ten, &["10.1.0.0/16"], &[]),
        ),
        // Linux
        (
            "linux: default dual-stack excludes discovery",
            req("linux", all, &[], &[]),
        ),
        (
            "linux: hideVpnIcon ignored on linux",
            req("linux", all, &[], &[("hideVpnIcon", true)]),
        ),
        (
            "linux: hideVpnIcon does not drop 0.0.0.0/8 include",
            req("linux", &["0.0.0.0/8"], &[], &[("hideVpnIcon", true)]),
        ),
        (
            "linux: blockWithoutVpn keeps discovery",
            req("linux", ten, &[], &[("blockWithoutVpn", true)]),
        ),
        (
            "linux: partial split subtraction with enforceRoutes",
            req("linux", ten, &["10.1.0.0/16"], &[("enforceRoutes", true)]),
        ),
        (
            "linux: keepDiscovery without blockWithoutVpn keeps discovery for proxy-mode validation",
            req("linux", &["224.0.0.0/4"], &[], &[("keepDiscovery", true)]),
        ),
        (
            "linux: default dual-stack with keepDiscovery for proxy-mode validation",
            req("linux", all, &[], &[("keepDiscovery", true)]),
        ),
        (
            "linux: discovery-only include rejected in tun mode",
            req("linux", &["224.0.0.0/4"], &[], &[]),
        ),
        (
            "linux: discovery-only remainder rejected in tun mode",
            req("linux", &["10.0.0.0/8", "ff00::/8"], ten, &[]),
        ),
        (
            "linux: blockWithoutVpn keeps discovery when other include excluded",
            req(
                "linux",
                &["10.0.0.0/8", "ff00::/8"],
                ten,
                &[("blockWithoutVpn", true)],
            ),
        ),
        (
            "linux: hideVpnIcon does not drop ::/128 include",
            req("linux", &["::/128"], &[], &[("hideVpnIcon", true)]),
        ),
        (
            "linux: ::/128 accepted without hideVpnIcon",
            req("linux", &["::/128"], &[], &[]),
        ),
        (
            "linux: proxy-mode fully excluded exact match",
            req("linux", ten, ten, &[("keepDiscovery", true)]),
        ),
        (
            "linux: proxy-mode fully excluded by split halves",
            req("linux", ten, split, &[("keepDiscovery", true)]),
        ),
        (
            "linux: proxy-mode default dual-stack fully excluded",
            req("linux", all, all, &[("keepDiscovery", true)]),
        ),
        (
            "linux: proxy-mode partial split accepted",
            req("linux", ten, &["10.0.0.0/9"], &[("keepDiscovery", true)]),
        ),
        (
            "linux: blockWithoutVpn on default dual-stack keeps discovery",
            req("linux", all, &[], &[("blockWithoutVpn", true)]),
        ),
        (
            "linux: fully excluded exact match",
            req("linux", ten, ten, &[]),
        ),
        (
            "linux: fully excluded by split halves",
            req("linux", ten, split, &[]),
        ),
        (
            "linux: default dual-stack fully excluded",
            req("linux", all, all, &[]),
        ),
        (
            "linux: partial split accepted",
            req("linux", ten, &["10.0.0.0/9"], &[]),
        ),
        // macOS
        (
            "macos: default dual-stack excludes discovery",
            req("macos", all, &[], &[]),
        ),
        (
            "macos: includeAllNetworks keeps discovery",
            req("macos", all, &[], &[("includeAllNetworks", true)]),
        ),
        (
            "macos: ipv4-only custom omits ipv6 required ranges",
            req("macos", ten, &[], &[]),
        ),
        (
            "macos: dual-stack custom with ipv6 fully excluded",
            req(
                "macos",
                &["10.0.0.0/8", "2001:db8::/32"],
                &["2001:db8::/32"],
                &[],
            ),
        ),
        (
            "macos: exclusions overlapping fakedns and dns protected",
            req(
                "macos",
                all,
                &["198.18.0.0/15", "fc00::/7", "2001:2::/32"],
                &[],
            ),
        ),
        (
            "macos: hideVpnIcon excludes 0.0.0.0/8 and ::/128",
            req("macos", all, &[], &[("hideVpnIcon", true)]),
        ),
        (
            "macos: enforceRoutes rejects /0",
            req("macos", &["0.0.0.0/0"], &[], &[("enforceRoutes", true)]),
        ),
        (
            "macos: includeAllNetworks with ipv4-only include captures ipv6",
            req("macos", ten, &[], &[("includeAllNetworks", true)]),
        ),
        // iOS
        (
            "ios: default dual-stack excludes discovery",
            req("ios", all, &[], &[]),
        ),
        (
            "ios: includeAllNetworks keeps discovery",
            req("ios", all, &[], &[("includeAllNetworks", true)]),
        ),
        (
            "ios: ipv4-only custom omits ipv6 required ranges",
            req("ios", ten, &[], &[]),
        ),
        (
            "ios: exclusions overlapping fakedns and dns protected",
            req("ios", all, &["198.18.0.0/15", "fc00::/7"], &[]),
        ),
        (
            "ios: hideVpnIcon excludes 0.0.0.0/8 and ::/128",
            req("ios", all, &[], &[("hideVpnIcon", true)]),
        ),
        (
            "ios: fully excluded routes rejected",
            req("ios", ten, split, &[]),
        ),
        // Android
        (
            "android: default dual-stack excludes discovery",
            req("android", all, &[], &[]),
        ),
        (
            "android: keepDiscovery lockdown keeps discovery while preview excludes loopback",
            req("android", all, &[], &[("keepDiscovery", true)]),
        ),
        (
            "android: includeAllNetworks expands to dual-stack",
            req(
                "android",
                ten,
                &["10.1.0.0/16"],
                &[("includeAllNetworks", true)],
            ),
        ),
        (
            "android: ipv4-only custom omits ipv6 required ranges",
            req("android", ten, &[], &[]),
        ),
        (
            "android: exclusions overlapping fakedns and tunnel dns protected",
            req(
                "android",
                all,
                &["10.0.0.0/8", "198.18.0.0/15", "198.51.100.0/24", "fc00::/7"],
                &[],
            ),
        ),
        (
            "android: partial split subtraction",
            req("android", ten, &["10.1.0.0/16"], &[]),
        ),
        (
            "android: loopback-only include rejected as noEffectiveRoutes",
            req("android", &["127.0.0.0/8"], &[], &[]),
        ),
        (
            "android: 0.0.0.0/0 excludes loopback in preview",
            req("android", &["0.0.0.0/0"], &[], &[]),
        ),
        (
            "android: 0.0.0.0/0 minus 126.0.0.0/8 drops 127.0.0.0/8 loopback sibling",
            req("android", &["0.0.0.0/0"], &["126.0.0.0/8"], &[]),
        ),
        (
            "android: discovery-only ipv6 include drops ipv6 required ranges",
            req("android", &["10.0.0.0/8", "ff00::/8"], &[], &[]),
        ),
        (
            "android: discovery-only ipv6 alone rejected as noEffectiveRoutes",
            req("android", &["ff00::/8"], &[], &[]),
        ),
        (
            "android: fully excluded by split halves",
            req("android", ten, split, &[]),
        ),
        (
            "android: tooManyExpandedRoutes over 4096 rejected",
            json!({"platform": "android", "includedRoutes": ["::/0"], "excludedRoutes": android_overflow}),
        ),
        (
            "android: overlapping includes within 4096 before dedup accepted",
            json!({"platform": "android", "includedRoutes": android_overlap_ok, "excludedRoutes": ["::2/128"]}),
        ),
        (
            "android: overlapping includes exceeding 4096 before dedup rejected",
            json!({"platform": "android", "includedRoutes": android_overlap_overflow, "excludedRoutes": ["::2/128"]}),
        ),
        (
            "android: partial fakedns exclusion restores carved subrange",
            req("android", &["0.0.0.0/0"], &["198.18.0.0/16"], &[]),
        ),
        (
            "android: wide dual-stack custom includes ipv6 required ranges",
            req("android", &["198.0.0.0/8", "2001:db8::/32"], &[], &[]),
        ),
        (
            "android: excluding all ipv6 omits ipv6 required ranges",
            req("android", all, &["::/0"], &[]),
        ),
        (
            "android: fully excluded exact match rejected",
            req("android", ten, ten, &[]),
        ),
        (
            "android: keepDiscovery lockdown with user exclusions keeps discovery and required ranges",
            req(
                "android",
                all,
                &["10.0.0.0/8", "fc00::/7"],
                &[("keepDiscovery", true)],
            ),
        ),
        (
            "android: exclusions overlapping fakedns and tunnel dns protected without extra exclusion",
            req(
                "android",
                all,
                &["198.18.0.0/15", "198.51.100.0/24", "fc00::/7"],
                &[],
            ),
        ),
        (
            "android: excluding all ipv6 and ipv4 fakedns protects ipv4 fakedns only",
            req("android", all, &["::/0", "198.18.0.0/15"], &[]),
        ),
        (
            "android: canonicalizes host bits and deduplicates",
            req(
                "android",
                &["10.1.2.3/8", "10.9.9.9/8"],
                &["10.1.2.3/16"],
                &[],
            ),
        ),
        (
            "android: invalid CIDR rejected",
            req("android", &["10.0.0.0/33"], &[], &[]),
        ),
        (
            "android: empty includedRoutes rejected",
            req("android", &[], &[], &[]),
        ),
        // Apple extraProtectedDns & keepDiscovery extensions
        (
            "ios: extraProtectedDns protects custom ipv4 and ipv6 resolvers when routesIpv6 is true",
            json!({
                "platform": "ios",
                "includedRoutes": all,
                "excludedRoutes": ["1.0.0.0/8", "2606:4700::/32"],
                "extraProtectedDns": ["1.1.1.1", "2606:4700:4700::1111"]
            }),
        ),
        (
            "ios: extraProtectedDns skips ipv6 resolver when routesIpv6 is false",
            json!({
                "platform": "ios",
                "includedRoutes": ten,
                "excludedRoutes": ["1.0.0.0/8", "2606:4700::/32"],
                "extraProtectedDns": ["1.1.1.1", "2606:4700:4700::1111"]
            }),
        ),
        (
            "ios: keepDiscovery without includeAllNetworks keeps discovery and custom included",
            json!({
                "platform": "ios",
                "includedRoutes": ["0.0.0.0/0", "2001:db8::/32"],
                "excludedRoutes": ["192.0.2.0/24", "2001:db8:1::/48"],
                "keepDiscovery": true
            }),
        ),
        (
            "ios: extraProtectedDns rejects CIDR entry as invalidCidr",
            json!({
                "platform": "ios",
                "includedRoutes": all,
                "excludedRoutes": [],
                "extraProtectedDns": ["1.1.1.1/32"]
            }),
        ),
        (
            "macos: dual-stack defaults with explicit more-specific routes keep all configured includes",
            json!({
                "platform": "macos",
                "includedRoutes": ["0.0.0.0/0", "::/0", "10.0.0.0/8", "2001:db8::/32"],
                "excludedRoutes": [],
                "includeAllNetworks": false
            }),
        ),
        (
            "ios: dual-stack defaults with explicit more-specific routes keep all configured includes",
            json!({
                "platform": "ios",
                "includedRoutes": ["0.0.0.0/0", "::/0", "10.0.0.0/8", "2001:db8::/32"],
                "excludedRoutes": [],
                "includeAllNetworks": false
            }),
        ),
    ]
}

fn format_fixture(about: &str, cidr_checks: &[Value], cases: &[Value]) -> String {
    let mut out = format!(
        "{{\n \"about\": {},\n \"cidrChecks\": [\n",
        serde_json::to_string(about).unwrap()
    );
    for (i, item) in cidr_checks.iter().enumerate() {
        out.push_str("  ");
        out.push_str(&serde_json::to_string(item).unwrap());
        out.push_str(if i + 1 < cidr_checks.len() {
            ",\n"
        } else {
            "\n"
        });
    }
    out.push_str(" ],\n \"cases\": [\n");
    for (i, item) in cases.iter().enumerate() {
        out.push_str("  ");
        out.push_str(&serde_json::to_string(item).unwrap());
        out.push_str(if i + 1 < cases.len() { ",\n" } else { "\n" });
    }
    out.push_str(" ]\n}\n");
    out
}

#[test]
fn cidr_algebra_exact_subtraction_and_coverage() {
    let base = CidrPrefix::parse("10.0.0.0/8").unwrap();
    let hole = CidrPrefix::parse("10.1.0.0/16").unwrap();
    let pieces = base.subtract(hole);
    assert_eq!(pieces.len(), 8);
    for (i, &a) in pieces.iter().enumerate() {
        assert!(base.covers(a) && !a.overlaps(hole));
        for &b in &pieces[i + 1..] {
            assert!(!a.overlaps(b));
        }
    }
    assert_eq!(subtract_cidrs(&[base], &pieces), vec![hole]);
    assert!(has_uncovered_cidr(&[base], &[hole]));
    assert!(!has_uncovered_cidr(
        &[base],
        &[
            CidrPrefix::parse("10.0.0.0/9").unwrap(),
            CidrPrefix::parse("10.128.0.0/9").unwrap(),
        ]
    ));
    assert!(subtract_cidrs_capped(&[base], &[hole], 7).is_none());
    assert_eq!(subtract_cidrs_capped(&[base], &[hole], 8).unwrap().len(), 8);

    // Android also drops IPv4-mapped IPv6 prefixes synthesized by subtraction (::ffff:0:0/96).
    let (status, reply) = call_ffi(
        "routePlan",
        req("android", &["::/0"], &["::fffe:0:0/96"], &[]),
    );
    assert_eq!(status, ELARNI_STATUS_OK);
    let installed = reply["installed"].as_array().unwrap();
    assert!(
        !installed
            .iter()
            .any(|v| v.as_str().unwrap().starts_with("::ffff:")),
        "android must filter synthesized IPv4-mapped IPv6 sibling"
    );

    // 32 scattered IPv6 /128 exclusions plus overlapping FakeDNS/DNS exclusions stay below
    // Android's 4096-prefix cap and restore all four required tunnel DNS / FakeDNS ranges.
    let mut scattered: Vec<String> = (1u16..=32)
        .map(|i| format!("2001:db8:{i:x}::1/128"))
        .collect();
    scattered.push("198.18.0.0/15".to_owned());
    scattered.push("fc00::/7".to_owned());
    let (status, reply) = call_ffi(
        "routePlan",
        json!({"platform": "android", "includedRoutes": ["0.0.0.0/0", "::/0"], "excludedRoutes": scattered}),
    );
    assert_eq!(status, ELARNI_STATUS_OK);
    assert_eq!(reply["ok"], true);
    let prefixes: Vec<CidrPrefix> = reply["installed"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| CidrPrefix::parse(v.as_str().unwrap()).unwrap())
        .collect();
    let covers = |ip: &str| {
        let p = CidrPrefix::parse(ip).unwrap();
        prefixes.iter().any(|r| r.covers(p))
    };
    assert!(covers("198.51.100.254/32"));
    assert!(covers("198.18.0.81/32"));
    assert!(covers("fdfe:dcba:9876::2/128"));
    assert!(covers("fc00::5/128"));
    assert!(!covers("2001:db8:1::1/128"));
}

#[test]
fn ffi_rejects_malformed_route_plan_payloads() {
    for payload in [
        json!(null),
        json!([]),
        json!([
            "windows",
            ["10.0.0.0/8"],
            [],
            false,
            false,
            false,
            false,
            false
        ]),
        json!("windows"),
        json!({}),
        json!({"platform": "freebsd", "includedRoutes": ["10.0.0.0/8"]}),
        json!({"platform": {"windows": null}, "includedRoutes": ["10.0.0.0/8"], "excludedRoutes": []}),
        json!({"platform": {"android": null}, "includedRoutes": ["10.0.0.0/8"], "excludedRoutes": []}),
        json!({"platform": "windows"}),
        json!({"platform": "windows", "includedRoutes": [123]}),
        json!({"platform": "windows", "includedRoutes": ["10.0.0.0/8"], "excludedRoutes": [null]}),
        json!({"platform": "windows", "includedRoutes": ["10.0.0.0/8"], "unknownField": true}),
        json!({"platform": "windows", "includedRoutes": ["10.0.0.0/8"], "hideVpnIcon": "yes"}),
        json!({"platform": "ios", "includedRoutes": ["10.0.0.0/8"], "extraProtectedDns": [123]}),
        json!({"platform": "macos", "includedRoutes": ["10.0.0.0/8"], "extraProtectedDns": "1.1.1.1"}),
    ] {
        let (status, reply) = call_ffi("routePlan", payload.clone());
        assert_eq!(
            status, ELARNI_STATUS_INVALID_ARGUMENT,
            "expected INVALID_ARGUMENT for {payload}, got {status}: {reply}"
        );
    }
}

#[test]
fn extra_protected_dns_and_keep_discovery_on_apple_platforms() {
    for platform in ["macos", "ios"] {
        // 1. Custom IPv4 + IPv6 DNS protected when IPv6 is routed.
        let (status, dual) = call_ffi(
            "routePlan",
            json!({
                "platform": platform,
                "includedRoutes": ["0.0.0.0/0", "::/0"],
                "excludedRoutes": ["1.0.0.0/8", "2606:4700::/32"],
                "extraProtectedDns": ["1.1.1.1", "2606:4700:4700::1111"]
            }),
        );
        assert_eq!(status, ELARNI_STATUS_OK);
        assert_eq!(dual["ok"], true);
        assert_eq!(dual["routesIpv6"], true);
        assert_eq!(
            dual["requiredRoutes"],
            json!(["198.18.0.0/15", "fc00::/18", "2001:2::1/128"])
        );
        let dual_excl: Vec<CidrPrefix> = dual["preview"]["excluded"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| CidrPrefix::parse(v.as_str().unwrap()).unwrap())
            .collect();
        let v4_dns = CidrPrefix::parse_host("1.1.1.1").unwrap();
        let v6_dns = CidrPrefix::parse_host("2606:4700:4700::1111").unwrap();
        assert!(!dual_excl.iter().any(|p| p.covers(v4_dns)));
        assert!(!dual_excl.iter().any(|p| p.covers(v6_dns)));
        assert!(
            dual_excl
                .iter()
                .any(|p| p.covers(CidrPrefix::parse_host("1.0.0.1").unwrap()))
        );
        assert!(
            dual_excl
                .iter()
                .any(|p| p.covers(CidrPrefix::parse_host("2606:4700::1").unwrap()))
        );

        // 2. When routesIpv6 is false, IPv4 DNS is protected and IPv6 DNS is ignored.
        let (status, v4_only) = call_ffi(
            "routePlan",
            json!({
                "platform": platform,
                "includedRoutes": ["10.0.0.0/8"],
                "excludedRoutes": ["1.0.0.0/8", "2606:4700::/32"],
                "extraProtectedDns": ["1.1.1.1", "2606:4700:4700::1111"]
            }),
        );
        assert_eq!(status, ELARNI_STATUS_OK);
        assert_eq!(v4_only["ok"], true);
        assert_eq!(v4_only["routesIpv6"], false);
        let v4_excl: Vec<&str> = v4_only["preview"]["excluded"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap())
            .collect();
        assert!(!v4_excl.contains(&"1.0.0.0/8"));
        assert!(v4_excl.contains(&"2606:4700::/32"));

        // 3. Built-in tunnel DNS already covered by required ranges produces identical output.
        let (_, plain) = call_ffi(
            "routePlan",
            json!({
                "platform": platform,
                "includedRoutes": ["0.0.0.0/0", "::/0"],
                "excludedRoutes": ["198.18.0.0/15", "fc00::/7", "2001:2::/48"]
            }),
        );
        let (_, with_builtin) = call_ffi(
            "routePlan",
            json!({
                "platform": platform,
                "includedRoutes": ["0.0.0.0/0", "::/0"],
                "excludedRoutes": ["198.18.0.0/15", "fc00::/7", "2001:2::/48"],
                "extraProtectedDns": ["198.18.0.1", "2001:2::1"]
            }),
        );
        assert_eq!(plain, with_builtin);

        // 4. keepDiscovery: true without includeAllNetworks keeps discovery and does not expand includes.
        let (status, keep) = call_ffi(
            "routePlan",
            json!({
                "platform": platform,
                "includedRoutes": ["0.0.0.0/0", "2001:db8::/32"],
                "excludedRoutes": ["192.0.2.0/24", "2001:db8:1::/48"],
                "keepDiscovery": true
            }),
        );
        assert_eq!(status, ELARNI_STATUS_OK);
        assert_eq!(keep["ok"], true);
        assert_eq!(keep["routesIpv6"], true);
        assert_eq!(keep["preview"]["includeAll"], false);
        assert_eq!(
            keep["preview"]["included"],
            json!(["0.0.0.0/0", "2001:db8::/32", "fc00::/18", "2001:2::1/128"])
        );
        assert_eq!(
            keep["preview"]["excluded"],
            json!(["192.0.2.0/24", "2001:db8:1::/48"])
        );

        // 5. Reject malformed, whitespace, CIDR, IPv4-mapped, zone-ID, or non-IP extraProtectedDns.
        for bad in [
            "",
            " 1.1.1.1",
            "1.1.1.1 ",
            "1.1.1.1/32",
            "2001:2::1/128",
            "::ffff:192.0.2.1",
            "::ffff:0:0",
            "fe80::1%en0",
            "dns.example",
            "01.1.1.1",
        ] {
            let (status, reply) = call_ffi(
                "routePlan",
                json!({
                    "platform": platform,
                    "includedRoutes": ["10.0.0.0/8"],
                    "excludedRoutes": [],
                    "extraProtectedDns": [bad]
                }),
            );
            assert_eq!(status, ELARNI_STATUS_OK, "{platform} {bad}");
            assert_eq!(reply["ok"], false, "{platform} {bad}");
            assert_eq!(reply["error"], "invalidCidr", "{platform} {bad}");
        }

        // 6. Over-limit extraProtectedDns rejected with tooManyRoutes.
        let over_limit: Vec<String> = (0..=MAX_ROUTE_ENTRIES)
            .map(|i| format!("192.0.2.{i}"))
            .collect();
        let (status, reply) = call_ffi(
            "routePlan",
            json!({
                "platform": platform,
                "includedRoutes": ["10.0.0.0/8"],
                "excludedRoutes": [],
                "extraProtectedDns": over_limit
            }),
        );
        assert_eq!(status, ELARNI_STATUS_OK);
        assert_eq!(reply["ok"], false);
        assert_eq!(reply["error"], "tooManyRoutes");
    }

    // macOS and iOS produce identical responses for the same request.
    let (_, mac_res) = call_ffi(
        "routePlan",
        json!({
            "platform": "macos",
            "includedRoutes": ["0.0.0.0/0", "2001:db8::/32"],
            "excludedRoutes": ["1.0.0.0/8", "2606:4700::/32"],
            "keepDiscovery": true,
            "extraProtectedDns": ["1.1.1.1", "2606:4700:4700::1111"]
        }),
    );
    let (_, ios_res) = call_ffi(
        "routePlan",
        json!({
            "platform": "ios",
            "includedRoutes": ["0.0.0.0/0", "2001:db8::/32"],
            "excludedRoutes": ["1.0.0.0/8", "2606:4700::/32"],
            "keepDiscovery": true,
            "extraProtectedDns": ["1.1.1.1", "2606:4700:4700::1111"]
        }),
    );
    assert_eq!(mac_res, ios_res);

    // Explicit more-specific routes alongside dual-stack defaults stay in canonicalIncluded
    // while preview.includeAll stays true and preview.included stays canonical dual-stack defaults
    // (preserving Dart desktop preview parity while PacketTunnel installs canonicalIncluded).
    for platform in ["macos", "ios"] {
        let (status, reply) = call_ffi(
            "routePlan",
            json!({
                "platform": platform,
                "includedRoutes": ["0.0.0.0/0", "::/0", "10.0.0.0/8", "2001:db8::/32"],
                "excludedRoutes": [],
                "includeAllNetworks": false
            }),
        );
        assert_eq!(status, ELARNI_STATUS_OK, "{platform}");
        assert_eq!(reply["ok"], true, "{platform}");
        assert_eq!(
            reply["canonicalIncluded"],
            json!(["0.0.0.0/0", "::/0", "10.0.0.0/8", "2001:db8::/32"]),
            "{platform}"
        );
        assert_eq!(reply["preview"]["includeAll"], true, "{platform}");
        assert_eq!(
            reply["preview"]["included"],
            json!(["0.0.0.0/0", "::/0"]),
            "{platform}"
        );
    }
}

#[test]
fn route_plan_fixture_matches_the_library() {
    let mut expected_cidr_checks = Vec::new();
    let mut seen_inputs = HashSet::new();
    for (input, want) in cidr_check_cases() {
        assert!(seen_inputs.insert(input), "duplicate cidrCheck: {input}");
        let parsed = CidrPrefix::parse(input).map(|p| p.to_string());
        assert_eq!(parsed.as_deref(), want, "cidrCheck '{input}'");
        expected_cidr_checks.push(json!({"input": input, "canonical": parsed}));
    }
    assert!(expected_cidr_checks.len() >= 20);

    let mut expected_cases = Vec::new();
    let mut seen_names = HashSet::new();
    let mut seen_payloads = HashSet::new();
    let mut platforms = HashSet::new();
    let mut errors = HashSet::new();

    for (name, payload) in plan_fixture_cases() {
        assert!(seen_names.insert(name), "duplicate fixture case: {name}");
        assert!(
            seen_payloads.insert(serde_json::to_string(&payload).unwrap()),
            "duplicate payload in fixture: {name}"
        );
        let platform: RoutePlatform = serde_json::from_value(payload["platform"].clone()).unwrap();
        platforms.insert(format!("{platform:?}"));

        let (status, response) = call_ffi("routePlan", payload.clone());
        assert_eq!(status, ELARNI_STATUS_OK, "{name}: {response}");
        assert_eq!(response["schemaVersion"], 1, "{name}");
        if platform == RoutePlatform::Android && response["ok"] == true {
            let loopback = [
                CidrPrefix::parse("127.0.0.0/8").unwrap(),
                CidrPrefix::parse("::1/128").unwrap(),
            ];
            for item in response["installed"].as_array().unwrap() {
                let p = CidrPrefix::parse(item.as_str().unwrap()).unwrap();
                assert!(
                    !loopback.iter().any(|lb| p.overlaps(*lb)),
                    "{name}: Android installed prefix {p} must not cover loopback"
                );
            }
        }
        if let Some(err) = response["error"].as_str() {
            errors.insert(err.to_owned());
        }
        expected_cases.push(json!({"name": name, "payload": payload, "response": response}));
    }

    assert_eq!(platforms.len(), 5, "all 5 platforms must be covered");
    for required_error in [
        "invalidCidr",
        "emptyIncludedRoutes",
        "tooManyRoutes",
        "invalidRouteEnforcement",
        "noEffectiveRoutes",
        "tooManyExpandedRoutes",
    ] {
        assert!(
            errors.contains(required_error),
            "missing error case in fixture: {required_error}"
        );
    }

    let expected_text = format_fixture(FIXTURE_ABOUT, &expected_cidr_checks, &expected_cases);
    if std::env::var_os("ELARNI_UPDATE_FIXTURES").is_some() {
        std::fs::write(ROUTE_PLANS_FIXTURE, &expected_text).unwrap();
    }

    let committed_text = std::fs::read_to_string(ROUTE_PLANS_FIXTURE).expect(
        "missing fixture: run ELARNI_UPDATE_FIXTURES=1 cargo test -p elarni-domain route_plan_fixture",
    );
    let committed: Value = serde_json::from_str(&committed_text).unwrap();
    assert_eq!(
        committed["cidrChecks"].as_array().unwrap(),
        &expected_cidr_checks
    );
    let committed_cases = committed["cases"].as_array().unwrap();
    assert_eq!(committed_cases.len(), expected_cases.len());
    for (committed_case, expected_case) in committed_cases.iter().zip(&expected_cases) {
        let name = expected_case["name"].as_str().unwrap();
        assert_eq!(committed_case, expected_case, "stale fixture case '{name}'");
        let (status, actual) = call_ffi("routePlan", committed_case["payload"].clone());
        assert_eq!(status, ELARNI_STATUS_OK, "{name}: {actual}");
        assert_eq!(actual, committed_case["response"], "{name}");
    }
    assert_eq!(
        committed_text.replace("\r\n", "\n"),
        expected_text,
        "stale fixture formatting: run ELARNI_UPDATE_FIXTURES=1 cargo test -p elarni-domain route_plan_fixture"
    );
}
