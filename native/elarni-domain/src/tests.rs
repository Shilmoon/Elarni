use crate::model::{InboundAuth, ParsedHy2, SecretRef};
use crate::parser::{ParseError, parse_hy2_uri};

fn reference(id: &str) -> SecretRef {
    SecretRef { id: id.to_owned() }
}

fn parse(uri: &str) -> Result<ParsedHy2, ParseError> {
    parse_hy2_uri(
        uri,
        reference("profile.auth"),
        Some(reference("profile.obfs")),
    )
}

fn assert_parse_error(uri: &str, expected: ParseError) {
    // ParsedHy2 deliberately has no Debug implementation exposing its secrets.
    assert_eq!(parse(uri).err(), Some(expected), "URI: {uri}");
}

#[test]
fn parses_both_schemes_with_secure_defaults() {
    for scheme in ["hy2", "hysteria2"] {
        let parsed = parse(&format!("{scheme}://test-secret@EXAMPLE.COM:443")).unwrap();
        let endpoint = parsed.endpoint;
        assert_eq!(parsed.authentication, "test-secret");
        assert_eq!(parsed.obfuscation_password, None);
        assert_eq!(endpoint.schema_version, 1);
        assert_eq!(endpoint.host, "example.com");
        assert_eq!(endpoint.port, 443);
        assert_eq!(endpoint.secret_ref, reference("profile.auth"));
        assert_eq!(endpoint.server_name, None);
        assert!(endpoint.alpn.is_empty());
        assert_eq!(endpoint.obfuscation, None);
        assert_eq!(endpoint.port_hop, None);
        assert!(endpoint.unknown_parameters.is_empty());
    }
}

#[test]
fn parses_ipv4_and_ipv6_hosts() {
    for (authority, host) in [
        ("192.0.2.1:443", "192.0.2.1"),
        ("[2001:db8::1]:65535", "2001:db8::1"),
    ] {
        assert_eq!(
            parse(&format!("hy2://secret@{authority}"))
                .unwrap()
                .endpoint
                .host,
            host
        );
    }
}

#[test]
fn decodes_userinfo_and_query_authentication() {
    for uri in [
        "hy2://user:p%40ss%3Aword@example.com:443",
        "hy2://example.com:443?auth=user%3Ap%40ss%3Aword",
        "hy2://user:p%40ss%3Aword@example.com:443?auth=user%3Ap%40ss%3Aword",
    ] {
        assert_eq!(parse(uri).unwrap().authentication, "user:p@ss:word");
    }
}

#[test]
fn rejects_missing_and_conflicting_authentication() {
    for uri in ["hy2://example.com:443", "hy2://example.com:443?auth="] {
        assert_parse_error(uri, ParseError::MissingAuthentication);
    }
    assert_parse_error(
        "hy2://first@example.com:443?auth=second",
        ParseError::ConflictingAuthentication,
    );
}

#[test]
fn rejects_invalid_uri_scheme_and_ports() {
    for (uri, error) in [
        ("not a URI", ParseError::InvalidUri),
        ("https://secret@example.com:8443", ParseError::InvalidScheme),
        ("hy2://secret@example.com", ParseError::InvalidPort),
        ("hy2://secret@example.com:0", ParseError::InvalidPort),
        ("hy2://secret@example.com:65536", ParseError::InvalidUri),
        ("hy2://%FF@example.com:443", ParseError::InvalidEncoding),
    ] {
        assert_parse_error(uri, error);
    }
}

#[test]
fn rejects_control_characters_and_oversized_input() {
    for control in ['\0', '\n', '\r', '\t', '\u{7f}'] {
        assert_parse_error(
            &format!("hy2://secret@example.com:443#{control}"),
            ParseError::InvalidUri,
        );
    }
    let prefix = "hy2://secret@example.com:443#";
    let at_limit = format!("{prefix}{}", "x".repeat(64 * 1024 - prefix.len()));
    assert!(parse(&at_limit).is_ok());
    assert_parse_error(&(at_limit + "x"), ParseError::InvalidUri);
}

#[test]
fn rejects_duplicate_security_and_transport_parameters() {
    for key in [
        "auth",
        "insecure",
        "security",
        "sni",
        "alpn",
        "fp",
        "obfs",
        "obfs-password",
        "port",
        "ports",
        "mportHopInt",
        "hop-interval",
        "up",
        "down",
    ] {
        assert_parse_error(
            &format!("hy2://secret@example.com:443?{key}=first&{key}=second"),
            ParseError::DuplicateParameter(key.to_owned()),
        );
    }
    assert_parse_error(
        "hy2://secret@example.com:443?auth=secret&%61uth=secret",
        ParseError::DuplicateParameter("auth".to_owned()),
    );
}

#[test]
fn rejects_conflicting_port_hopping_aliases() {
    for (query, first, second) in [
        ("port=443&ports=443", "port", "ports"),
        (
            "mportHopInt=5&hop-interval=5",
            "mportHopInt",
            "hop-interval",
        ),
    ] {
        assert_parse_error(
            &format!("hy2://secret@example.com:443?{query}"),
            ParseError::ConflictingAliases(first, second),
        );
    }
}

#[test]
fn rejects_tls_relaxation_and_non_tls_security() {
    for value in ["1", "true", "yes"] {
        assert_parse_error(
            &format!("hy2://secret@example.com:443?insecure={value}"),
            ParseError::UnsafeTls,
        );
    }
    assert_parse_error(
        "hy2://secret@example.com:443?security=none",
        ParseError::UnsupportedSecurity,
    );
    assert!(parse("hy2://secret@example.com:443?security=tls&insecure=0").is_ok());
}

#[test]
fn preserves_transport_options_and_repeated_unknown_parameters() {
    let parsed = parse(
        "hy2://secret@example.com:443?sni=tls.example.com&alpn=h3%2C%2Ch2&fp=chrome\
         &up=10%20Mbps&down=100%20Mbps&custom=one&custom=two#Office",
    )
    .unwrap();
    let endpoint = parsed.endpoint;
    assert_eq!(endpoint.server_name.as_deref(), Some("tls.example.com"));
    assert_eq!(endpoint.alpn, ["h3", "h2"]);
    assert_eq!(endpoint.fingerprint.as_deref(), Some("chrome"));
    assert_eq!(endpoint.bandwidth.upload.as_deref(), Some("10 Mbps"));
    assert_eq!(endpoint.bandwidth.download.as_deref(), Some("100 Mbps"));
    assert_eq!(endpoint.display_name.as_deref(), Some("Office"));
    assert_eq!(endpoint.unknown_parameters.len(), 1);
    assert_eq!(endpoint.unknown_parameters["custom"], ["one", "two"]);
}

#[test]
fn accepts_port_hopping_aliases_and_interval_boundaries() {
    for ports_key in ["port", "ports"] {
        for interval_key in ["mportHopInt", "hop-interval"] {
            for interval in [5, 3600] {
                let uri = format!(
                    "hy2://secret@example.com:443?{ports_key}=1,443-445,65535&{interval_key}={interval}"
                );
                let hop = parse(&uri).unwrap().endpoint.port_hop.unwrap();
                assert_eq!(hop.ports, "1,443-445,65535");
                assert_eq!(hop.interval_seconds, Some(interval));
            }
        }
    }
    let hop = parse("hy2://secret@example.com:443?ports=443")
        .unwrap()
        .endpoint
        .port_hop
        .unwrap();
    assert_eq!(hop.interval_seconds, None);
}

#[test]
fn rejects_invalid_port_sets() {
    for ports in [
        "", "0", "65536", "445-443", "443-", "-443", "1-2-3", "443,", "443,,444", "abc",
    ] {
        assert_parse_error(
            &format!("hy2://secret@example.com:443?ports={ports}"),
            ParseError::InvalidPortSet,
        );
    }
    // All segments are valid, but the full set exceeds the 512-byte limit.
    let ports = vec!["443"; 129].join(",");
    assert_parse_error(
        &format!("hy2://secret@example.com:443?ports={ports}"),
        ParseError::InvalidPortSet,
    );
}

#[test]
fn rejects_invalid_or_unpaired_hopping_intervals() {
    for interval in ["", "0", "4", "3601", "-5", "5.0", "4294967296"] {
        assert_parse_error(
            &format!("hy2://secret@example.com:443?ports=443&hop-interval={interval}"),
            ParseError::InvalidHopInterval,
        );
    }
    assert_parse_error(
        "hy2://secret@example.com:443?hop-interval=5",
        ParseError::InvalidPortSet,
    );
}

#[test]
fn keeps_authentication_and_obfuscation_secrets_out_of_endpoint_json() {
    let parsed = parse(
        "hy2://test-auth-secret@example.com:443?obfs=salamander&obfs-password=test-obfs-secret",
    )
    .unwrap();
    assert_eq!(parsed.authentication, "test-auth-secret");
    assert_eq!(
        parsed.obfuscation_password.as_deref(),
        Some("test-obfs-secret")
    );
    let obfuscation = parsed.endpoint.obfuscation.as_ref().unwrap();
    assert_eq!(obfuscation.kind, "salamander");
    assert_eq!(obfuscation.password_ref, reference("profile.obfs"));
    let serialized = serde_json::to_string(&parsed.endpoint).unwrap();
    assert!(!serialized.contains("test-auth-secret"));
    assert!(!serialized.contains("test-obfs-secret"));
    let restored = serde_json::from_str(&serialized).unwrap();
    assert_eq!(parsed.endpoint, restored);
}

#[test]
fn rejects_incomplete_and_unsupported_obfuscation() {
    for (query, error) in [
        ("obfs=salamander", ParseError::MissingObfuscationPassword),
        (
            "obfs=salamander&obfs-password=",
            ParseError::MissingObfuscationPassword,
        ),
        (
            "obfs=unknown&obfs-password=secret",
            ParseError::UnsupportedObfuscation,
        ),
        ("obfs-password=secret", ParseError::UnsupportedObfuscation),
    ] {
        assert_parse_error(&format!("hy2://secret@example.com:443?{query}"), error);
    }
    assert_eq!(
        parse_hy2_uri(
            "hy2://secret@example.com:443?obfs=salamander&obfs-password=secret",
            reference("profile.auth"),
            None,
        )
        .err(),
        Some(ParseError::InvalidSecretRef),
    );
}

#[test]
fn validates_secret_reference_length_and_character_boundaries() {
    for id in [
        "a".to_owned(),
        "Profile_1.auth-key".to_owned(),
        "a".repeat(128),
    ] {
        assert!(reference(&id).validate().is_ok());
    }
    for id in [
        "".to_owned(),
        "a".repeat(129),
        "a/b".to_owned(),
        "a b".to_owned(),
        "a\n".to_owned(),
        "пароль".to_owned(),
    ] {
        assert!(reference(&id).validate().is_err());
        assert_eq!(
            parse_hy2_uri("hy2://secret@example.com:443", reference(&id), None).err(),
            Some(ParseError::InvalidSecretRef),
        );
        assert_eq!(
            parse_hy2_uri(
                "hy2://secret@example.com:443",
                reference("valid"),
                Some(reference(&id))
            )
            .err(),
            Some(ParseError::InvalidSecretRef),
        );
    }
}

#[test]
fn inbound_auth_debug_never_discloses_credentials() {
    let auth = InboundAuth {
        username: "test-private-user".to_owned(),
        password: "test-private-password".to_owned(),
    };
    for debug in [format!("{auth:?}"), format!("{auth:#?}")] {
        assert!(!debug.contains(&auth.username));
        assert!(!debug.contains(&auth.password));
        assert!(debug.contains("REDACTED"));
    }
}

use crate::compiler::{CompileError, compile_xray_config};
use crate::ffi::*;
use crate::model::{CompileRequest, PacketBackend, RouteAction, RuntimeOptions, SecretMaterial};
use crate::routing::{
    HappRoutingProfile, ManagedMatchMode, RUSSIAN_SITES_PRESET, RoutingImport, apply_site_preset,
    decode_routing, default_custom_dns, default_routing_profile, merge_managed_routing,
    parse_managed_domains,
};
use base64::{Engine as _, engine::general_purpose};
use serde_json::{Value, json};
use std::collections::BTreeMap;

fn routing_profile() -> Value {
    json!({"RemoteDNSType":"DoU", "RemoteDNSIP":"1.1.1.1",
        "DomesticDNSType":"DoU", "DomesticDNSIP":"8.8.8.8"})
}

// Full geofiles cost about 90 MB of core memory with Russian routing and are refused over 64 MiB on
// Apple, so a profile that does not say otherwise is reduced, as Happ's routing builder does.
#[test]
fn routing_profiles_reduce_geofiles_unless_they_opt_out() {
    for (value, expected) in [
        (None, true),
        (Some(json!("true")), true),
        (Some(json!("false")), false),
        (Some(json!(false)), false),
    ] {
        let mut input = routing_profile();
        if let Some(value) = value {
            input["UseChunkFiles"] = value;
        }
        let RoutingImport::Add { profile, .. } = decode_routing(&input.to_string()).unwrap() else {
            panic!("expected routing profile")
        };
        assert_eq!(profile.use_chunk_files, expected, "{input}");
        let stored = serde_json::to_value(&profile).unwrap();
        assert_eq!(stored["UseChunkFiles"], json!(expected.to_string()));
    }
}

fn compile_request() -> CompileRequest {
    let parsed = parse("hy2://fixture-auth@proxy.example.com:443?sni=tls.example.com&alpn=h3%2Ch2&fp=chrome&ports=443-445&hop-interval=30&up=10%20Mbps&down=100%20Mbps&obfs=salamander&obfs-password=fixture-obfs").unwrap();
    CompileRequest {
        endpoint: parsed.endpoint,
        authentication: SecretMaterial {
            secret_ref: reference("profile.auth"),
            value: parsed.authentication,
        },
        obfuscation_password: Some(SecretMaterial {
            secret_ref: reference("profile.obfs"),
            value: parsed.obfuscation_password.unwrap(),
        }),
        routes: serde_json::from_value(json!({"rules":[],"dnsServers":["192.0.2.53"]})).unwrap(),
        socks_port: 10890,
        packet_backend: PacketBackend::NativeTun2Proxy,
        tun_mtu: 1500,
        runtime: RuntimeOptions::default(),
    }
}

pub(crate) fn compile_request_for_tests() -> CompileRequest {
    compile_request()
}

fn compiled(request: &CompileRequest) -> Value {
    serde_json::from_slice(&compile_xray_config(request).unwrap()).unwrap()
}

fn tagged<'a>(config: &'a Value, collection: &str, tag: &str) -> &'a Value {
    config[collection]
        .as_array()
        .unwrap()
        .iter()
        .find(|value| value["tag"] == tag)
        .unwrap()
}

#[test]
fn routing_import_formats_preserve_rules_and_explicit_activation() {
    let mut profile = routing_profile();
    profile["DirectSites"] = json!(["full:example.com", "full:example.com"]);
    let raw = profile.to_string();
    let base64 = general_purpose::STANDARD.encode(&raw);
    for (input, activate) in [
        (raw, false),
        (base64.clone(), false),
        (format!("happ://routing/add/{base64}"), false),
        (format!("happ://routing/onadd/{base64}"), true),
        (format!("incy://routing/add/{base64}"), false),
        (format!("incy://routing/onadd/{base64}"), true),
        (format!("elarni://routing/add/{base64}"), false),
        (format!("elarni://routing/onadd/{base64}"), true),
    ] {
        let RoutingImport::Add {
            activate: actual,
            route_model,
            ..
        } = decode_routing(&input).unwrap()
        else {
            panic!("expected routing profile")
        };
        assert_eq!(actual, activate);
        assert_eq!(route_model.rules[0].domains, ["full:example.com"]);
        assert_eq!(route_model.fallback_action, Some(RouteAction::Proxy));
    }
    assert!(matches!(
        decode_routing("happ://routing/off").unwrap(),
        RoutingImport::Off
    ));
    assert!(matches!(
        decode_routing("incy://routing/off").unwrap(),
        RoutingImport::Off
    ));
    assert!(matches!(
        decode_routing("elarni://routing/off").unwrap(),
        RoutingImport::Off
    ));
    assert_eq!(
        decode_routing("elarni://routing/unknown"),
        Err(crate::routing::RoutingError::UnsupportedLink)
    );
    for invalid in ["", "happ://routing/unknown", "not base64", "{}"] {
        assert!(decode_routing(invalid).is_err());
    }
    assert!(decode_routing(&" ".repeat(4 * 1024 * 1024 + 1)).is_err());
}

#[test]
fn routing_projection_preserves_order_aliases_dns_and_fallback() {
    let mut value = routing_profile();
    value.as_object_mut().unwrap().remove("RemoteDNSIP");
    value["RemoteDNSIp"] = json!("9.9.9.9");
    value["FakeDns"] = json!("true");
    value["GlobalProxy"] = json!("false");
    value["RouteOrder"] = json!("proxy-block-direct");
    value["ProxySites"] = json!(["proxy.example"]);
    value["BlockSites"] = json!(["block.example"]);
    value["DirectIp"] = json!(["192.0.2.0/24", "192.0.2.0/24"]);
    value["DomesticDNSDomains"] = json!(["full:example.cn", "full:example.cn"]);
    value["DnsHosts"] = json!({"EXAMPLE.TEST":"192.0.2.5"});
    let profile: HappRoutingProfile = serde_json::from_value(value).unwrap();
    let routes = profile.to_route_model().unwrap();
    assert_eq!(
        routes.rules.iter().map(|r| r.action).collect::<Vec<_>>(),
        [RouteAction::Proxy, RouteAction::Block, RouteAction::Direct]
    );
    assert_eq!(routes.rules[2].ips, ["192.0.2.0/24"]);
    assert_eq!(routes.dns_servers, ["9.9.9.9", "8.8.8.8"]);
    assert_eq!(routes.static_hosts["example.test"], ["192.0.2.5"]);
    assert_eq!(
        routes.dns_policy.unwrap().domestic_domains.unwrap(),
        ["full:example.cn"]
    );
    assert!(routes.fake_dns);
    assert_eq!(routes.fallback_action, Some(RouteAction::Direct));
}

#[test]
fn managed_domains_normalize_comments_duplicates_and_match_modes() {
    let text = "# provider list\n Example.COM \nexample.com\nsub.example.com\n";
    assert_eq!(
        parse_managed_domains(text, ManagedMatchMode::Exact).unwrap(),
        ["full:example.com", "full:sub.example.com"]
    );
    assert_eq!(
        parse_managed_domains(text, ManagedMatchMode::Subdomains).unwrap(),
        ["domain:example.com", "domain:sub.example.com"]
    );
    for invalid in [
        "https://example.com",
        "*.example.com",
        "example.com/path",
        "127.0.0.1",
        "a..example",
        "-a.example",
        "a example",
        "example.com\0",
    ] {
        assert!(
            parse_managed_domains(invalid, ManagedMatchMode::Exact).is_err(),
            "accepted {invalid:?}"
        );
    }
}

#[test]
fn managed_merge_routes_destinations_and_revalidates_persisted_data() {
    let mut value = routing_profile();
    value["DomesticDNSDomains"] = json!(["domain:existing.example"]);
    value["ManagedSources"] = json!([
        {"id":"block","url":"https://lists.example/block","destination":"block","matchMode":"subdomains"},
        {"id":"dns","url":"https://lists.example/dns","destination":"dns","matchMode":"exact"}
    ]);
    let profile: HappRoutingProfile = serde_json::from_value(value).unwrap();
    let lists = BTreeMap::from([
        ("block".to_owned(), vec!["domain:ads.example".to_owned()]),
        ("dns".to_owned(), vec!["full:resolver.example".to_owned()]),
    ]);
    let routes = merge_managed_routing(&profile, &lists).unwrap();
    assert_eq!(routes.rules[0].action, RouteAction::Block);
    assert_eq!(routes.rules[0].domains, ["domain:ads.example"]);
    assert_eq!(
        routes.dns_policy.unwrap().domestic_domains.unwrap(),
        ["domain:existing.example", "full:resolver.example"]
    );
    for (id, domain) in [
        ("unknown", "domain:ads.example"),
        ("block", "full:ads.example"),
        ("block", "domain:UPPER.example"),
        ("block", "domain:127.0.0.1"),
    ] {
        assert!(
            merge_managed_routing(
                &profile,
                &BTreeMap::from([(id.to_owned(), vec![domain.to_owned()])])
            )
            .is_err()
        );
    }
}

#[test]
fn routing_rejects_invalid_cidrs_dns_and_source_identities() {
    for (key, invalid) in [
        ("DirectIp", json!(["192.0.2.0/33"])),
        ("BlockIp", json!(["2001:db8::/129"])),
        ("DomesticDNSDomains", json!(["192.0.2.1"])),
        ("RemoteDNSIP", json!("invalid")),
        (
            "ManagedSources",
            json!([{"id":"../bad","url":"https://lists.example/a","destination":"direct","matchMode":"exact"}]),
        ),
    ] {
        let mut value = routing_profile();
        value[key] = invalid;
        assert!(
            decode_routing(&value.to_string()).is_err(),
            "accepted {key}"
        );
    }
    let mut request = compile_request();
    request.routes.rules = vec![crate::model::RouteRule {
        action: RouteAction::Direct,
        domains: (0..100_001).map(|i| format!("full:{i}.example")).collect(),
        ips: vec![],
    }];
    assert_eq!(
        compile_xray_config(&request).unwrap_err(),
        CompileError::InvalidRoute
    );
}

// Geofile reducers find codes only after the geoip: or ext: prefix; Xray reads a
// leading ! the same as one before the code.
#[test]
fn routing_moves_geo_negation_next_to_the_code() {
    let mut value = routing_profile();
    value["DirectIp"] = json!([
        "!geoip:ru",
        "!!geoip:cn",
        "!geoip:!us",
        "!ext:lists/geoip.dat:de",
        "!ext-ip:geoip.dat:private",
        "!192.0.2.0/24"
    ]);
    let profile: HappRoutingProfile = serde_json::from_value(value).unwrap();
    assert_eq!(
        profile.to_route_model().unwrap().rules[0].ips,
        [
            "geoip:!ru",
            "geoip:cn",
            "geoip:us",
            "ext:lists/geoip.dat:!de",
            "ext-ip:geoip.dat:!private",
            "!192.0.2.0/24"
        ]
    );
}

// TLS and DNS carry punycode names, so a site written in Cyrillic never matched.
#[test]
fn routing_converts_non_ascii_sites_to_punycode() {
    let mut value = routing_profile();
    value["DirectSites"] = json!([
        "domain:госуслуги.рф",
        "full:Пример.рф",
        "domain:.рф",
        "госуслуги.рф",
        "regexp:^пример",
        "domain:example.com"
    ]);
    value["DomesticDNSDomains"] = json!(["domain:госуслуги.рф"]);
    let profile: HappRoutingProfile = serde_json::from_value(value).unwrap();
    let routes = profile.to_route_model().unwrap();
    assert_eq!(
        routes.rules[0].domains,
        [
            "domain:xn--c1aapkosapc.xn--p1ai",
            "full:xn--e1afmkfd.xn--p1ai",
            "domain:.xn--p1ai",
            "xn--c1aapkosapc.xn--p1ai",
            "regexp:^пример",
            "domain:example.com"
        ]
    );
    assert_eq!(
        routes.dns_policy.unwrap().domestic_domains.unwrap(),
        ["domain:xn--c1aapkosapc.xn--p1ai"]
    );
}

// Providers need to know which list holds the bad entry.
#[test]
fn routing_names_the_ip_list_that_holds_a_bad_entry() {
    for (key, invalid) in [
        ("DirectIp", "10.0.0.0/33"),
        ("ProxyIp", "example.com"),
        ("BlockIp", "2001:db8::/129"),
    ] {
        let mut value = routing_profile();
        value[key] = json!([invalid]);
        assert_eq!(
            decode_routing(&value.to_string()).unwrap_err(),
            crate::routing::RoutingError::InvalidField(key)
        );
    }
}

// Xray reads IPv4-mapped IPv6 addresses as IPv4, so their prefixes stop at 32.
#[test]
fn ipv4_mapped_cidrs_use_the_ipv4_prefix_bound() {
    for (target, valid) in [
        ("::ffff:192.0.2.0/32", true),
        ("2001:db8::/32", true),
        ("::ffff:192.0.2.0/120", false),
        ("::ffff:0:0/96", false),
    ] {
        assert_eq!(crate::compiler::valid_ip_target(target), valid, "{target}");
        let mut value = routing_profile();
        value["BlockIp"] = json!([target]);
        assert_eq!(
            decode_routing(&value.to_string()).is_ok(),
            valid,
            "{target}"
        );
    }
}

// For DoH the IP only spares resolving the DNS server's own name.
#[test]
fn routing_accepts_doh_without_a_bootstrap_ip() {
    let mut value = routing_profile();
    value["RemoteDNSType"] = json!("DoH");
    value["RemoteDNSDomain"] = json!("https://dns.example/dns-query");
    value["RemoteDNSIP"] = json!("");
    let RoutingImport::Add { route_model, .. } = decode_routing(&value.to_string()).unwrap() else {
        panic!("expected routing profile")
    };
    assert_eq!(route_model.dns_servers[0], "https://dns.example/dns-query");
    assert!(
        route_model
            .dns_policy
            .unwrap()
            .remote
            .bootstrap_ips
            .is_empty()
    );
    // DoU needs an IP; with only a DoH URL the side is DoH, as Happ reads it.
    value["RemoteDNSType"] = json!("DoU");
    let RoutingImport::Add {
        profile,
        route_model,
        ..
    } = decode_routing(&value.to_string()).unwrap()
    else {
        panic!("expected routing profile")
    };
    assert_eq!(profile.remote_dns_type, crate::routing::DnsType::DoH);
    assert_eq!(route_model.dns_servers[0], "https://dns.example/dns-query");
}

// Happ's default profile "fills in missing or incorrect parameters". A value in another letter
// case, or a DNS type another client defines, failed the whole import as invalid JSON.
#[test]
fn routing_profiles_accept_values_in_any_case_and_other_dns_types() {
    use crate::routing::{DnsType, DomainStrategy, RouteOrder, RoutingError};
    let decode = |value: Value| {
        let RoutingImport::Add {
            profile,
            route_model,
            ..
        } = decode_routing(&value.to_string()).unwrap()
        else {
            panic!("expected routing profile")
        };
        (profile, route_model)
    };
    let (profile, _) = decode(json!({
        "Name": "Case", "RouteOrder": "BLOCK_DIRECT_PROXY", "DomainStrategy": "ipifnonmatch",
        "RemoteDNSType": "doh", "RemoteDNSDomain": "https://dns.example/dns-query",
        "DomesticDNSType": "UDP", "DomesticDNSIP": "9.9.9.9"
    }));
    assert_eq!(profile.route_order, RouteOrder::BlockDirectProxy);
    assert_eq!(profile.domain_strategy, DomainStrategy::IPIfNonMatch);
    assert_eq!(profile.remote_dns_type, DnsType::DoH);
    assert_eq!(profile.domestic_dns_type, DnsType::DoU);
    // The stored profile carries the names this client writes.
    let stored = serde_json::to_value(&profile).unwrap();
    assert_eq!(stored["RouteOrder"], "block-direct-proxy");
    assert_eq!(stored["DomesticDNSType"], "DoU");

    // A type this client cannot speak takes the default resolver of its side, not plain DNS to
    // the same address; the other side keeps what the profile says.
    let (profile, route_model) = decode(json!({
        "Name": "DoT", "RemoteDNSType": "DoT", "RemoteDNSDomain": "dns.example",
        "RemoteDNSIP": "9.9.9.9", "RemoteDns": "9.9.9.9",
        "DomesticDNSType": "DoU", "DomesticDNSIP": "77.88.8.8"
    }));
    assert_eq!(profile.remote_dns_type, DnsType::DoH);
    assert_eq!(
        route_model.dns_servers,
        ["https://cloudflare-dns.com/dns-query", "77.88.8.8"]
    );

    // An order that is not one of the six, and a value of the wrong type, still fail.
    for value in [
        json!({"Name": "Order", "RouteOrder": "proxy-first"}),
        json!({"Name": "Order", "RouteOrder": 1}),
        json!({"Name": "Type", "RemoteDNSType": true}),
        json!({"Name": "Strategy", "DomainStrategy": "UseIP"}),
    ] {
        assert!(
            matches!(
                decode_routing(&value.to_string()),
                Err(RoutingError::InvalidJson)
            ),
            "{value}"
        );
    }
}

// Happ fills missing or empty DNS settings from its default profile; its documented header
// example and its routing builders leave them out, and a name may be empty.
#[test]
fn routing_profiles_fill_missing_dns_from_happ_defaults() {
    use crate::routing::DnsType;
    let happ_header = "happ://routing/onadd/ewogICAgIk5hbWUiOiAidGVzdCIsCiAgICAiR2xvYmFsUHJveHkiOiAidHJ1ZSIsCiAgICAiUmVtb3RlRG5zIjogIiIsCiAgICAiRG9tZXN0aWNEbnMiOiAiIiwKICAgICJHZW9pcHVybCI6ICIiLAogICAgIkdlb3NpdGV1cmwiOiAiIiwKICAgICJEbnNIb3N0cyI6IHt9LAogICAgIkRpcmVjdFNpdGVzIjogW10sCiAgICAiRGlyZWN0SXAiOiBbXSwKICAgICJQcm94eVNpdGVzIjogW10sCiAgICAiUHJveHlJcCI6IFtdLAogICAgIkJsb2NrU2l0ZXMiOiBbXSwKICAgICJCbG9ja0lwIjogW10sCiAgICAiRG9tYWluU3RyYXRlZ3kiOiAiQXNJcyIKfQ==";
    let minimal = r#"{"Name":"Minimal","GlobalProxy":"true","DomainStrategy":"AsIs"}"#;
    let both_dou_empty = json!({"RemoteDNSType": "DoU", "DomesticDNSType": "DoU"}).to_string();
    for (input, name) in [
        (happ_header, Some("test")),
        (minimal, Some("Minimal")),
        (both_dou_empty.as_str(), None),
    ] {
        let RoutingImport::Add {
            profile,
            route_model,
            ..
        } = decode_routing(input).unwrap()
        else {
            panic!("expected routing profile")
        };
        assert_eq!(profile.name.as_deref(), name, "{input}");
        assert_eq!(
            (
                profile.remote_dns_type,
                profile.remote_dns_domain.as_str(),
                profile.remote_dns_ip.as_str()
            ),
            (
                DnsType::DoH,
                "https://cloudflare-dns.com/dns-query",
                "1.1.1.1"
            ),
            "{input}"
        );
        assert_eq!(
            (
                profile.domestic_dns_type,
                profile.domestic_dns_domain.as_str(),
                profile.domestic_dns_ip.as_str()
            ),
            (DnsType::DoH, "https://dns.google/dns-query", "8.8.8.8"),
            "{input}"
        );
        assert_eq!(
            route_model.dns_servers,
            [
                "https://cloudflare-dns.com/dns-query",
                "https://dns.google/dns-query"
            ]
        );
        let policy = route_model.dns_policy.unwrap();
        assert_eq!(policy.remote.bootstrap_ips, ["1.1.1.1"]);
        assert_eq!(policy.domestic.bootstrap_ips, ["8.8.8.8"]);
        assert_eq!(route_model.fallback_action, Some(RouteAction::Proxy));
    }
    // Old profiles carry only the legacy IP; a DoU side with only a URL is DoH. The stored
    // profile says what the route model does.
    let RoutingImport::Add {
        profile,
        route_model,
        ..
    } = decode_routing(
        &json!({"Name": "", "RemoteDns": "9.9.9.9", "DomesticDNSType": "DoU",
            "DomesticDNSDomain": "https://dns.example/dns-query"})
        .to_string(),
    )
    .unwrap()
    else {
        panic!("expected routing profile")
    };
    assert_eq!(profile.name, None);
    assert_eq!(profile.remote_dns_type, DnsType::DoU);
    assert_eq!(profile.domestic_dns_type, DnsType::DoH);
    assert_eq!(
        route_model.dns_servers,
        ["9.9.9.9", "https://dns.example/dns-query"]
    );
    let stored = serde_json::to_value(&profile).unwrap();
    assert_eq!(stored["Name"], Value::Null);
    assert_eq!(stored["RemoteDNSType"], "DoU");
    assert_eq!(stored["DomesticDNSType"], "DoH");
    // A value that is there but wrong is still refused, as is an empty profile.
    for (key, invalid) in [
        ("RemoteDNSIP", json!("invalid")),
        ("RemoteDNSDomain", json!("http://dns.example/dns-query")),
        ("DomesticDns", json!("dns.example")),
        ("Name", json!("n".repeat(129))),
    ] {
        assert!(
            decode_routing(&json!({key: invalid}).to_string()).is_err(),
            "accepted {key} {invalid}"
        );
    }
    for empty in [" { } ", "happ://routing/add/e30="] {
        assert!(decode_routing(empty).is_err(), "accepted {empty}");
    }
}

// Providers also write a bare `off`, Happ's query form of a link and a link without a scheme.
#[test]
fn routing_links_accept_bare_off_query_data_and_no_scheme() {
    use crate::routing::RoutingError;
    for off in ["off", " OFF\n", "Off", "://routing/off"] {
        assert_eq!(decode_routing(off), Ok(RoutingImport::Off), "{off:?}");
    }
    let raw = r#"{"DomesticDNSIP":"8.8.8.8","DomesticDNSType":"DoU","Name":"Query ~????","RemoteDNSIP":"1.1.1.1","RemoteDNSType":"DoU"}"#;
    let base64 = general_purpose::STANDARD.encode(raw);
    // A query keeps '+' literal; percent-encoding hides '+', '/' and '='.
    assert!(base64.contains('+') && base64.contains('/') && base64.ends_with('='));
    let encoded =
        percent_encoding::utf8_percent_encode(&base64, percent_encoding::NON_ALPHANUMERIC)
            .to_string();
    for (link, activate) in [
        (format!("happ://routing/onadd?data={encoded}"), true),
        (format!("happ://routing/add?data={base64}"), false),
        (format!("incy://routing/add?data={encoded}"), false),
        (format!("incy://routing/onadd?data={base64}"), true),
        (format!("elarni://routing/onadd?data={encoded}"), true),
        (format!("elarni://routing/add?data={base64}"), false),
        (format!("://routing/onadd/{base64}"), true),
        (format!("://routing/add?data={encoded}"), false),
    ] {
        let RoutingImport::Add {
            activate: actual,
            profile,
            ..
        } = decode_routing(&link).unwrap()
        else {
            panic!("expected routing profile")
        };
        assert_eq!(actual, activate, "{link}");
        assert_eq!(profile.name.as_deref(), Some("Query ~????"), "{link}");
    }
    // A profile elsewhere is not fetched.
    assert!(decode_routing("incy://routing/onadd/https://lists.example/routing.json").is_err());
    assert_eq!(
        decode_routing("://routing/unknown"),
        Err(RoutingError::UnsupportedLink)
    );
}

// Other clients add fields of their own. Every app tries pasted text as routing first, so
// JSON with none of the routing profile's own fields (a server config) stays refused.
#[test]
fn routing_ignores_other_clients_fields_but_not_other_json() {
    use crate::routing::RoutingError;
    let mut value = routing_profile();
    value["GeositeHash"] = json!("0123abcd");
    value["UseTags"] = json!(true);
    value["UpdateUrl"] = json!("https://lists.example/routing");
    value["DirectSites"] = json!(["full:example.com"]);
    let RoutingImport::Add {
        profile,
        route_model,
        ..
    } = decode_routing(&value.to_string()).unwrap()
    else {
        panic!("expected routing profile")
    };
    assert_eq!(route_model.rules[0].domains, ["full:example.com"]);
    assert!(
        serde_json::to_value(&profile)
            .unwrap()
            .get("GeositeHash")
            .is_none()
    );
    // An alias is one of the profile's own fields.
    for alias in [
        json!({"RemoteDNSIp": "9.9.9.9", "UseTags": true}),
        json!({"useChunkFiles": "false"}),
    ] {
        assert!(decode_routing(&alias.to_string()).is_ok(), "{alias}");
    }
    // Known fields keep their types.
    value["GlobalProxy"] = json!("yes");
    assert!(decode_routing(&value.to_string()).is_err());
    let server = json!({"remarks": "NL", "outbounds": [{"protocol": "vless"}]}).to_string();
    for input in [
        server.clone(),
        general_purpose::STANDARD.encode(&server),
        "{}".to_owned(),
        json!({"remoteDNSIP": "9.9.9.9"}).to_string(),
    ] {
        assert_eq!(
            decode_routing(&input),
            Err(RoutingError::InvalidJson),
            "{input}"
        );
    }
}

#[test]
fn compiler_preserves_valid_ip_boundaries_negation_and_geodata_references() {
    let mut request = compile_request();
    let ips = [
        "0.0.0.0/0",
        "192.0.2.1/32",
        "::/0",
        "2001:db8::1/128",
        "!192.0.2.2",
        "geoip:!cn",
        "ext:lists/geoip.dat:cn",
        "ext-ip:geoip.dat:private",
    ];
    request.routes.rules = vec![crate::model::RouteRule {
        action: RouteAction::Direct,
        domains: vec![],
        ips: ips.map(str::to_owned).to_vec(),
    }];
    let config = compiled(&request);
    assert!(
        config["routing"]["rules"]
            .as_array()
            .unwrap()
            .iter()
            .any(|rule| rule["ip"] == json!(ips))
    );
    for invalid in [
        "192.0.2.1/33",
        "2001:db8::1/129",
        "192.0.2.1/-1",
        "192.0.2.1/24/1",
        "not-an-ip",
    ] {
        request.routes.rules[0].ips = vec![invalid.into()];
        assert_eq!(
            compile_xray_config(&request).unwrap_err(),
            CompileError::InvalidRoute
        );
    }
}

#[test]
fn hysteria2_compilation_preserves_transport_tls_and_secret_material() {
    let request = compile_request();
    let config = compiled(&request);
    let proxy = tagged(&config, "outbounds", "elarni-proxy");
    assert_eq!(proxy["protocol"], "hysteria");
    assert_eq!(
        proxy["settings"],
        json!({"version":2,"address":"proxy.example.com","port":443})
    );
    let stream = &proxy["streamSettings"];
    assert_eq!(stream["network"], "hysteria");
    assert_eq!(stream["security"], "tls");
    assert_eq!(
        stream["tlsSettings"],
        json!({"allowInsecure":false,"serverName":"tls.example.com","alpn":["h3","h2"],"fingerprint":"chrome"})
    );
    assert_eq!(stream["hysteriaSettings"]["auth"], "fixture-auth");
    assert_eq!(
        stream["finalmask"]["quicParams"],
        json!({"congestion":"brutal","brutalUp":"10 Mbps","brutalDown":"100 Mbps"})
    );
    // Xray 26.10.29 hops ports in the udphop mask. It dials, and Xray applies masks last to first.
    assert_eq!(
        stream["finalmask"]["udp"],
        json!([
            {"type":"salamander","settings":{"password":"fixture-obfs"}},
            {"type":"udphop","settings":{"mode":"intervalLocal,intervalRemote","interval":30,"remotePorts":"443-445"}}
        ])
    );
    // Hopping alone needs no QUIC parameters.
    let mut request = compile_request();
    request.endpoint.bandwidth = Default::default();
    request.endpoint.obfuscation = None;
    request.endpoint.port_hop.as_mut().unwrap().interval_seconds = None;
    let config = compiled(&request);
    assert_eq!(
        tagged(&config, "outbounds", "elarni-proxy")["streamSettings"]["finalmask"],
        json!({"udp":[{"type":"udphop","settings":{"mode":"intervalLocal,intervalRemote","remotePorts":"443-445"}}]})
    );
    assert_eq!(
        config["routing"]["rules"]
            .as_array()
            .unwrap()
            .last()
            .unwrap()["outboundTag"],
        "elarni-block"
    );
}

#[test]
fn hysteria2_compile_rejects_missing_and_mismatched_secrets() {
    let mut request = compile_request();
    request.authentication.secret_ref = reference("wrong.auth");
    assert_eq!(
        compile_xray_config(&request).unwrap_err(),
        CompileError::SecretReference
    );
    request.authentication.secret_ref = reference("profile.auth");
    request.authentication.value.clear();
    assert_eq!(
        compile_xray_config(&request).unwrap_err(),
        CompileError::EmptySecret
    );
    for obfs in [
        None,
        Some(SecretMaterial {
            secret_ref: reference("wrong.obfs"),
            value: "fixture".into(),
        }),
        Some(SecretMaterial {
            secret_ref: reference("profile.obfs"),
            value: String::new(),
        }),
    ] {
        let mut request = compile_request();
        request.obfuscation_password = obfs;
        assert_eq!(
            compile_xray_config(&request).unwrap_err(),
            CompileError::ObfuscationSecret
        );
    }
}

// Without a bootstrap IP the proxy resolves the DoH server's name. Routed any
// other way, Xray's DNS would have to resolve that name through itself.
#[test]
fn doh_without_a_bootstrap_ip_still_reaches_its_server_through_the_proxy() {
    let mut request = compile_request();
    let mut value = routing_profile();
    value["GlobalProxy"] = json!("false");
    value["RemoteDNSType"] = json!("DoH");
    value["RemoteDNSDomain"] = json!("https://remote.example/dns-query");
    value["RemoteDNSIP"] = json!("");
    value["DomesticDNSDomains"] = json!(["full:example.cn"]);
    request.routes = serde_json::from_value::<HappRoutingProfile>(value)
        .unwrap()
        .to_route_model()
        .unwrap();
    let pinned = |config: &Value| {
        config["routing"]["rules"]
            .as_array()
            .unwrap()
            .iter()
            .any(|rule| {
                rule["inboundTag"] == json!(["elarni-dns-client"])
                    && rule["domain"] == json!(["full:remote.example"])
                    && rule["outboundTag"] == "elarni-dns-bootstrap-0"
            })
    };
    let config = compiled(&request);
    assert!(pinned(&config), "{}", config["routing"]["rules"]);
    let bootstrap = tagged(&config, "outbounds", "elarni-dns-bootstrap-0");
    assert_eq!(
        bootstrap["streamSettings"]["sockopt"]["dialerProxy"],
        "elarni-proxy"
    );
    assert!(bootstrap["settings"].get("redirect").is_none());
    assert!(config["dns"]["hosts"].get("remote.example").is_none());
    let profile = crate::profile::compile_profile(
        json!({"outbounds": [{"tag": "server", "protocol": "vless", "settings": {
            "address": "server.example.com", "port": 443,
            "id": "00000000-0000-4000-8000-000000000001", "encryption": "none"}}]}),
        Some(&request.routes),
        1080,
        PacketBackend::NativeTun2Proxy,
        1500,
        &request.runtime,
        None,
    )
    .unwrap();
    assert!(pinned(&serde_json::from_slice(&profile.config).unwrap()));
}

#[test]
fn dns_compilation_uses_bootstrap_through_proxy_and_explicit_domestic_rules() {
    let mut request = compile_request();
    let mut value = routing_profile();
    value["RemoteDNSType"] = json!("DoH");
    value["RemoteDNSDomain"] = json!("https://remote.example/dns-query");
    value["RemoteDNSIP"] = json!("192.0.2.1");
    value["DomesticDNSType"] = json!("DoH");
    value["DomesticDNSDomain"] = json!("https://domestic.example/dns-query");
    value["DomesticDNSIP"] = json!("2001:db8::53");
    value["DomesticDNSDomains"] = json!(["full:example.cn"]);
    request.routes = serde_json::from_value::<HappRoutingProfile>(value)
        .unwrap()
        .to_route_model()
        .unwrap();
    let config = compiled(&request);
    assert_eq!(
        config["dns"]["servers"],
        json!([
            {"address":"https://remote.example/dns-query","timeoutMs":2000},
            {"address":"https://domestic.example/dns-query","domains":["full:example.cn"],"skipFallback":true}
        ])
    );
    assert_eq!(
        config["dns"]["hosts"]["remote.example"],
        json!(["192.0.2.1"])
    );
    assert_eq!(config["dns"]["disableFallbackIfMatch"], true);
    for (index, address) in ["192.0.2.1:443", "[2001:db8::53]:443"].iter().enumerate() {
        let bootstrap = tagged(
            &config,
            "outbounds",
            &format!("elarni-dns-bootstrap-{index}"),
        );
        assert_eq!(bootstrap["settings"]["redirect"], *address);
        assert_eq!(
            bootstrap["streamSettings"]["sockopt"]["dialerProxy"],
            "elarni-proxy"
        );
        assert_eq!(bootstrap["targetStrategy"], "AsIs");
    }
    request.routes.dns_policy.as_mut().unwrap().domestic_domains = None;
    let legacy = compiled(&request);
    assert!(legacy["dns"]["servers"][1].get("skipFallback").is_none());
    request.routes.fake_dns = true;
    let fake = compiled(&request);
    assert_eq!(fake["dns"]["servers"][0], "fakedns");
    // Names whose address is the point keep it: Windows compares the answer for dns.msftncsi.com
    // and shows "No internet", and a name of the user's own machine or LAN must not reach the server.
    let servers = fake["dns"]["servers"].as_array().unwrap();
    let real = servers.last().unwrap();
    assert_eq!(real["address"], servers[1]["address"]);
    assert_eq!(real["skipFallback"], true);
    assert_eq!(real["finalQuery"], true);
    let kept = real["domains"].as_array().unwrap();
    for name in [
        "full:dns.msftncsi.com",
        "domain:msftconnecttest.com",
        "full:localhost.ptlogin2.qq.com",
        "domain:lan",
        "domain:home.arpa",
    ] {
        assert!(kept.contains(&json!(name)), "{name}");
    }
    assert_eq!(
        legacy["dns"]["servers"].as_array().unwrap().len() + 2,
        servers.len()
    );
    // Domestic and AAAA answers are real IPs; only sniffing gives them a domain to route by.
    assert_eq!(
        tagged(&fake, "inbounds", "elarni-socks")["sniffing"],
        json!({"enabled": true, "destOverride": ["fakedns", "http", "tls", "quic"], "routeOnly": true})
    );
    request.runtime.use_dns_from_json = false;
    let defaults = compiled(&request);
    assert_eq!(defaults["dns"]["servers"], json!(["1.1.1.1"]));
    assert!(
        !defaults["outbounds"]
            .as_array()
            .unwrap()
            .iter()
            .any(|value| value["tag"]
                .as_str()
                .unwrap()
                .starts_with("elarni-dns-bootstrap"))
    );
}

// With a direct fallback, the remote resolver's own plain-UDP queries would follow it and
// cross the ISP in clear. The domestic resolver keeps following the rules.
#[test]
fn plain_udp_remote_resolver_reaches_its_server_through_the_proxy() {
    use crate::compiler::compile_xray_outbound_config_with_options;
    let mut value = routing_profile();
    value["GlobalProxy"] = json!("false");
    let routes = serde_json::from_value::<HappRoutingProfile>(value)
        .unwrap()
        .to_route_model()
        .unwrap();
    let pin = |resolver: &str| {
        json!({"type": "field", "network": "tcp,udp", "port": 53, "inboundTag": ["elarni-dns-client"],
            "ip": [resolver], "outboundTag": "elarni-proxy"})
    };
    let mut request = compile_request();
    request.routes = routes.clone();
    let config = compiled(&request);
    let rules = crate::profile_tests::after_socks_own_subnet_block(&config);
    assert_eq!(rules[1], pin("1.1.1.1"), "{rules:?}");
    assert_eq!(rules.last().unwrap()["outboundTag"], "elarni-direct");
    assert!(!rules.contains(&pin("8.8.8.8")));
    // The pin matches by inbound first, so it gives hostnames no reason to resolve.
    assert_eq!(config["routing"]["domainStrategy"], "IPIfNonMatch");
    // An HTTP proxy carries no UDP: the resolver would fail instead.
    let (http, _) = compile_xray_outbound_config_with_options(
        json!({"protocol": "http", "settings": {"servers": [{"address": "proxy.example.com", "port": 8080}]}}),
        &routes,
        10890,
        PacketBackend::NativeTun2Proxy,
        1500,
        &RuntimeOptions::default(),
    )
    .unwrap();
    let http: Value = serde_json::from_slice(&http).unwrap();
    assert!(
        http["routing"]["rules"]
            .as_array()
            .unwrap()
            .iter()
            .all(|rule| rule["inboundTag"] != json!(["elarni-dns-client"]))
    );
}

// Apps resolve through Xray's DNS: an expired answer is served while it refreshes, and an
// IPv4 preference keeps apps off IPv6 the server may not reach.
#[test]
fn dns_serves_stale_answers_and_follows_an_ipv4_preference() {
    use crate::model::PreferredIp;
    for (preference, strategy) in [
        (PreferredIp::Ipv4, "UseIPv4"),
        (PreferredIp::Ipv6, "UseIP"),
        (PreferredIp::Automatic, "UseIP"),
    ] {
        let mut request = compile_request();
        request.runtime.preferred_ip = preference;
        let config = compiled(&request);
        assert_eq!(config["dns"]["queryStrategy"], strategy, "{preference:?}");
        assert_eq!(config["dns"]["serveStale"], true);
        // Automatic follows the server: IPv6 answers only while it reaches IPv6. An IPv4
        // preference has none to check, and an IPv6 one is the user's own choice.
        let dns_settings = &tagged(&config, "outbounds", "elarni-dns")["settings"];
        assert_eq!(
            dns_settings.get("checkIPv6"),
            (preference == PreferredIp::Automatic).then_some(&json!(true)),
            "{preference:?}"
        );
        // Without a bound Xray never cleans its cache.
        assert_eq!(config["dns"]["serveExpiredTTL"], 3600);
        // Blackholing needs no lookup first.
        assert_eq!(
            *tagged(&config, "outbounds", "elarni-block"),
            json!({"tag": "elarni-block", "protocol": "blackhole", "settings": {"response": {"type": "none"}}})
        );
        // A profile keeps its own addressing unless its override names a family.
        for (requested, strategy) in [(None, "UseIP"), (Some(preference), strategy)] {
            let profile = crate::profile::compile_profile(
                json!({"outbounds": [{"tag": "server", "protocol": "vless", "settings": {
                    "address": "server.example.com", "port": 443,
                    "id": "00000000-0000-4000-8000-000000000001", "encryption": "none"}}]}),
                None,
                1080,
                PacketBackend::NativeTun2Proxy,
                1500,
                &request.runtime,
                requested,
            )
            .unwrap();
            let profile: Value = serde_json::from_slice(&profile.config).unwrap();
            assert_eq!(
                profile["dns"]["queryStrategy"], strategy,
                "{preference:?} {requested:?}"
            );
            assert_eq!(
                tagged(&profile, "outbounds", "elarni-dns")["settings"].get("checkIPv6"),
                (requested.unwrap_or(PreferredIp::Automatic) == PreferredIp::Automatic)
                    .then_some(&json!(true)),
                "{preference:?} {requested:?}"
            );
            assert_eq!(profile["dns"]["serveStale"], true);
        }
    }
}

// Apple's tunnel tells a dead server from an idle one by these counters,
// whatever the packet backend.
#[test]
fn every_packet_backend_counts_inbound_traffic() {
    let mut request = compile_request();
    for backend in [PacketBackend::NativeTun2Proxy, PacketBackend::XrayTun] {
        request.packet_backend = backend;
        let config = compiled(&request);
        assert_eq!(config["stats"], json!({}), "{backend:?}");
        assert_eq!(
            config["policy"]["system"],
            json!({"statsInboundUplink": true, "statsInboundDownlink": true}),
            "{backend:?}"
        );
    }
}

// The Apple packet bridge relays each app socket's UDP over one SOCKS association: the core gives
// that association one outbound socket for every destination and names each reply's sender as the
// app knows it. Only the bridge's own compile asks for this: the native backend also means
// proxy-only mode on Android and desktop, whose SOCKS clients keep the stock UDP handling.
#[test]
fn only_the_packet_bridge_asks_for_udp_flows_per_app_socket() {
    let bridge: RuntimeOptions = serde_json::from_value(json!({"udpSocketFlows": true})).unwrap();
    let mut request = compile_request();
    for backend in [PacketBackend::NativeTun2Proxy, PacketBackend::XrayTun] {
        for (runtime, expected) in [
            (RuntimeOptions::default(), None),
            (bridge.clone(), Some(json!(true))),
        ] {
            let asked = runtime.udp_socket_flows;
            request.packet_backend = backend;
            request.runtime = runtime;
            let config = compiled(&request);
            let settings = &tagged(&config, "inbounds", "elarni-socks")["settings"];
            assert_eq!(
                settings.get("udpSocketFlows"),
                expected.as_ref(),
                "{backend:?}, asked: {asked}"
            );
            assert_eq!(settings["udp"], true, "{backend:?}, asked: {asked}");
        }
    }
}

#[test]
fn runtime_listener_authentication_and_idle_limits_are_enforced() {
    let mut request = compile_request();
    request.runtime.allow_lan = true;
    assert_eq!(
        compile_xray_config(&request).unwrap_err(),
        CompileError::InvalidInbound
    );
    request.runtime.inbound_auth = Some(InboundAuth {
        username: "fixture-user".into(),
        password: "fixture-pass".into(),
    });
    request.runtime.http_inbound_enabled = true;
    request.runtime.http_port = Some(18080);
    request.runtime.connection_idle_seconds = 600;
    let config = compiled(&request);
    for tag in ["elarni-socks", "elarni-http"] {
        let inbound = tagged(&config, "inbounds", tag);
        assert_eq!(inbound["listen"], "0.0.0.0");
        assert_eq!(
            inbound["settings"]["accounts"],
            json!([{"user":"fixture-user","pass":"fixture-pass"}])
        );
    }
    assert_eq!(tagged(&config, "inbounds", "elarni-http")["port"], 18080);
    assert_eq!(config["policy"]["levels"]["0"]["connIdle"], 600);
    assert_eq!(config["policy"]["levels"]["0"]["downlinkOnly"], 0);
    request.runtime.http_port = Some(request.socks_port);
    assert_eq!(
        compile_xray_config(&request).unwrap_err(),
        CompileError::InvalidInbound
    );
    request.runtime.http_port = Some(18080);
    for seconds in [29, 3601] {
        request.runtime.connection_idle_seconds = seconds;
        assert_eq!(
            compile_xray_config(&request).unwrap_err(),
            CompileError::InvalidConnectionIdle
        );
    }
}

struct FfiHandle(*mut ElarniHandle);
impl FfiHandle {
    fn new() -> Self {
        Self(elarni_handle_new())
    }
    fn request(&self, bytes: &[u8]) -> (ElarniStatus, Option<Value>) {
        let mut output = ElarniBuffer::default();
        // This fixture owns the handle, input bytes and output allocation for the call.
        unsafe {
            let status = elarni_request(self.0, bytes.as_ptr(), bytes.len(), &mut output);
            let response = if output.data.is_null() {
                None
            } else {
                Some(std::slice::from_raw_parts(output.data, output.len).to_vec())
            };
            elarni_buffer_free(output);
            (
                status,
                response.map(|bytes| serde_json::from_slice(&bytes).unwrap()),
            )
        }
    }
}
impl Drop for FfiHandle {
    fn drop(&mut self) {
        unsafe { elarni_handle_free(self.0) }
    }
}

#[test]
fn ffi_rejects_invalid_envelopes_versions_and_operations_without_echoing_input() {
    let handle = FfiHandle::new();
    for request in [
        json!({}),
        json!({"schemaVersion":1,"operation":"unknown","payload":{"secret":"fixture-private"}}),
        json!({"schemaVersion":1,"operation":"decodeRouting","payload":{},"unexpected":true}),
    ] {
        let (status, response) = handle.request(&serde_json::to_vec(&request).unwrap());
        assert_eq!(status, ELARNI_STATUS_INVALID_ARGUMENT);
        assert!(!response.unwrap().to_string().contains("fixture-private"));
    }
    assert_eq!(
        handle.request(b"{bad json").0,
        ELARNI_STATUS_INVALID_ARGUMENT
    );
    let (status, response) =
        handle.request(br#"{"schemaVersion":2,"operation":"decodeRouting","payload":{}}"#);
    assert_eq!(status, ELARNI_STATUS_UNSUPPORTED_VERSION);
    assert_eq!(response.unwrap()["schemaMin"], 1);
}

// Every app decodes provider "base64:" titles through this one operation.
#[test]
fn base64_text_decodes_every_alphabet_and_padding_alike() {
    let handle = FfiHandle::new();
    let decode = |text: &str| {
        let request =
            json!({"schemaVersion":1,"operation":"decodeBase64Text","payload":{"text":text}});
        let (status, response) = handle.request(&serde_json::to_vec(&request).unwrap());
        (status == ELARNI_STATUS_OK).then(|| response.unwrap()["text"].as_str().unwrap().to_owned())
    };
    // Encodes with '+', '/' and padding in the standard alphabet.
    let title = "Провайдер ✓?>!";
    for encoded in [
        general_purpose::STANDARD.encode(title),
        general_purpose::STANDARD_NO_PAD.encode(title),
        general_purpose::URL_SAFE.encode(title),
        general_purpose::URL_SAFE_NO_PAD.encode(title),
        format!(" {} \n", general_purpose::STANDARD.encode(title)),
    ] {
        assert_eq!(decode(&encoded).as_deref(), Some(title), "{encoded}");
    }
    for invalid in [
        "%%%",
        "",
        general_purpose::STANDARD.encode([0xff, 0xfe]).as_str(),
    ] {
        assert_eq!(decode(invalid), None, "{invalid}");
    }
}

// Every app matches a refreshed server by this identity when the exact one changed with the remark.
#[test]
fn catalog_stable_identity_is_an_operation_beside_the_exact_one() {
    let handle = FfiHandle::new();
    let identity = |operation: &str, short_id: &str| {
        let request = json!({"schemaVersion":1,"operation":operation,"payload":{
            "outbounds":[{"protocol":"vless","settings":{"address":"de.example.com","port":443,
                "id":"00000000-0000-4000-8000-000000000001","encryption":"none"},
                "streamSettings":{"security":"reality","realitySettings":{
                    "serverName":"www.example.com","publicKey":"key-1","shortId":short_id}}}]}});
        let (status, response) = handle.request(&serde_json::to_vec(&request).unwrap());
        assert_eq!(status, ELARNI_STATUS_OK, "{operation}");
        response.unwrap()["identity"].as_str().unwrap().to_owned()
    };
    assert_eq!(
        identity("catalogStableIdentity", "0a1b"),
        identity("catalogStableIdentity", "c2d3")
    );
    assert_ne!(
        identity("catalogIdentity", "0a1b"),
        identity("catalogIdentity", "c2d3")
    );
}

#[test]
fn ffi_size_and_pointer_errors_have_no_owned_buffer() {
    let handle = FfiHandle::new();
    let valid = br#"{"schemaVersion":1,"operation":"decodeRouting","payload":{"content":"happ://routing/off"}}"#;
    assert_eq!(handle.request(valid).0, ELARNI_STATUS_OK);
    let mut bytes = vec![b' '; crate::ffi::MAX_REQUEST_BYTES];
    assert_eq!(handle.request(&bytes).0, ELARNI_STATUS_INVALID_ARGUMENT);
    bytes.push(b' ');
    assert_eq!(
        handle.request(&bytes),
        (ELARNI_STATUS_REQUEST_TOO_LARGE, None)
    );
    assert_eq!(handle.request(&[]), (ELARNI_STATUS_INVALID_ARGUMENT, None));
    unsafe {
        assert_eq!(
            elarni_request(handle.0, valid.as_ptr(), valid.len(), std::ptr::null_mut()),
            ELARNI_STATUS_INVALID_ARGUMENT
        );
        let mut output = ElarniBuffer::default();
        assert_eq!(
            elarni_request(
                std::ptr::null_mut(),
                valid.as_ptr(),
                valid.len(),
                &mut output
            ),
            ELARNI_STATUS_INVALID_ARGUMENT
        );
        assert!(output.data.is_null());
    }
}

#[test]
fn ffi_compile_hy2_reports_parse_and_compile_errors_and_owned_config() {
    let handle = FfiHandle::new();
    let mut request = json!({"schemaVersion":1,"operation":"compileHy2Uri","payload":{
        "uri":"hy2://fixture-auth@proxy.example.com:443", "authenticationRef":{"id":"profile.auth"},
        "routes":{"rules":[],"dnsServers":["192.0.2.53"]},"socksPort":10890
    }});
    let (status, response) = handle.request(&serde_json::to_vec(&request).unwrap());
    assert_eq!(status, ELARNI_STATUS_OK);
    let response = response.unwrap();
    let config: Value = serde_json::from_str(response["configUtf8"].as_str().unwrap()).unwrap();
    assert_eq!(
        tagged(&config, "outbounds", "elarni-proxy")["settings"]["address"],
        "proxy.example.com"
    );
    request["payload"]["socksPort"] = json!(0);
    assert_eq!(
        handle.request(&serde_json::to_vec(&request).unwrap()).0,
        ELARNI_STATUS_COMPILE_ERROR
    );
    request["payload"]["uri"] = json!("hy2://fixture-auth@proxy.example.com:443?insecure=1");
    let (status, response) = handle.request(&serde_json::to_vec(&request).unwrap());
    assert_eq!(status, ELARNI_STATUS_PARSE_ERROR);
    assert!(!response.unwrap().to_string().contains("fixture-auth"));
}

// A chained per-app server has a status of its own, which the apps word; every other compile
// error keeps the compile error status.
#[test]
fn ffi_compile_profile_reports_a_chained_per_app_server_by_its_own_status() {
    let handle = FfiHandle::new();
    let node = crate::profile_tests::node;
    let request = |server: Value| {
        json!({"schemaVersion": 1, "operation": "compileProfile", "payload": {
            "profile": {"outbounds": [node("proxy", "edge.example.com")]},
            "socksPort": 10890, "packetBackend": "xrayTun",
            "runtime": {"perAppMode": "bypass", "perAppProcesses": ["curl"],
                "perAppTargets": [{"process": "curl", "target": "server", "server": server}]}}})
    };
    let compile = |server: Value| handle.request(&serde_json::to_vec(&request(server)).unwrap());
    let chained = json!({"outbounds": [{"tag": "hop", "protocol": "vless",
        "settings": node("x", "nl.example.com")["settings"],
        "streamSettings": {"sockopt": {"dialerProxy": "direct"}}},
        {"tag": "direct", "protocol": "freedom", "settings": {}}]});
    let (status, response) = compile(chained);
    assert_eq!(status, ELARNI_STATUS_PER_APP_TARGET_CHAINED, "{response:?}");
    assert_eq!(ELARNI_STATUS_PER_APP_TARGET_CHAINED, 8);
    assert_eq!(
        response.unwrap()["error"],
        CompileError::PerAppTargetChained.to_string()
    );
    let (status, response) = compile(json!({"outbounds": []}));
    assert_eq!(status, ELARNI_STATUS_COMPILE_ERROR, "{response:?}");
    assert_eq!(
        response.unwrap()["error"],
        CompileError::InvalidOutbound.to_string()
    );
    let (status, response) = compile(node("x", "nl.example.com"));
    assert_eq!(status, ELARNI_STATUS_OK, "{response:?}");
}

// The apps start the core's failover with what the compile says of it: the balancer, and the
// members with the place each has in the servers they gave. Without failover the key is absent.
#[test]
fn ffi_compile_profile_reports_the_failover_it_compiled() {
    let handle = FfiHandle::new();
    let node = crate::profile_tests::node;
    let compile = |runtime: Value| {
        let request = json!({"schemaVersion": 1, "operation": "compileProfile", "payload": {
            "profile": {"outbounds": [node("proxy", "edge.example.com")]},
            "socksPort": 10890, "packetBackend": "xrayTun", "runtime": runtime}});
        let (status, response) = handle.request(&serde_json::to_vec(&request).unwrap());
        assert_eq!(status, ELARNI_STATUS_OK, "{response:?}");
        response.unwrap()
    };
    let response = compile(json!({"failoverServers": [
        {"outbounds": []}, {"outbounds": [node("backup", "nl.example.com")]}]}));
    let failover = &response["failover"];
    assert_eq!(failover["balancer"], "elarni-failover");
    let members = failover["members"].as_array().unwrap();
    assert_eq!(members.len(), 2);
    assert_eq!(members[0], json!({"tag": "proxy"}));
    assert_eq!(members[1]["server"], 1);
    let config: Value = serde_json::from_str(response["configUtf8"].as_str().unwrap()).unwrap();
    assert_eq!(
        tagged(&config, "outbounds", members[1]["tag"].as_str().unwrap())["settings"]["address"],
        "nl.example.com"
    );
    assert!(compile(json!({})).get("failover").is_none());
    assert!(
        compile(json!({"failoverServers": []}))
            .get("failover")
            .is_none()
    );
    assert!(response.get("failoverLeftOut").is_none());
    // Servers under rules of their own: each member says where it was in the candidates and the
    // rule set it runs under, and each candidate that does not stand in says why.
    let response = compile(
        json!({"failoverBudget": {"configBytes": 1 << 20, "outbounds": 64},
        "failoverCandidates": [
            {"server": node("same", "edge.example.com")},
            {"server": node("backup", "nl.example.com"), "preferredIp": "ipv4", "sameGeofiles": true,
                "routes": {"rules": [], "dnsServers": ["192.0.2.53"], "fallbackAction": "proxy"}}]}),
    );
    let members = response["failover"]["members"].as_array().unwrap();
    assert_eq!(members.len(), 2);
    assert_eq!(members[1]["candidate"], 1);
    assert_eq!(members[1]["set"], "elarni-rules-1");
    assert_eq!(
        response["failoverLeftOut"],
        json!([{"candidate": 0, "reason": "sameServer"}])
    );
    let config: Value = serde_json::from_str(response["configUtf8"].as_str().unwrap()).unwrap();
    assert_eq!(
        config["elarniRuleSets"]["sets"][0]["members"],
        json!([members[1]["tag"]])
    );
    assert!(
        response["endpoints"]
            .as_array()
            .unwrap()
            .iter()
            .any(|endpoint| endpoint["host"] == "nl.example.com")
    );
    let all =
        compile(json!({"failoverCandidates": [{"server": node("backup", "nl.example.com")}]}));
    assert_eq!(all["failoverLeftOut"], json!([]));
    assert_eq!(
        all["failover"]["members"][1],
        json!({"tag": all["failover"]["members"][1]["tag"], "candidate": 0})
    );
}

// Fragmentation is best effort for a single server too (the Apple apps compile bare outbounds
// and Hysteria2 links one by one): one that cannot carry fragments connects without them.
#[test]
fn single_server_compiles_skip_fragmentation_the_server_cannot_carry() {
    let handle = FfiHandle::new();
    let routes = json!({"rules": [], "dnsServers": ["192.0.2.53"]});
    let trojan = json!({"protocol": "trojan",
        "settings": {"address": "trojan.example.com", "port": 443, "password": "fixture-secret"},
        "streamSettings": {"network": "tcp", "security": "tls", "tlsSettings": {"serverName": "trojan.example.com"}}});
    let requests = |runtime: Value| {
        [
            json!({"schemaVersion": 1, "operation": "compileOutbound", "payload": {
                "outbound": trojan, "routes": routes, "socksPort": 10890, "runtime": runtime}}),
            json!({"schemaVersion": 1, "operation": "compileHy2Uri", "payload": {
                "uri": "hy2://fixture-auth@proxy.example.com:443", "authenticationRef": {"id": "profile.auth"},
                "routes": routes, "socksPort": 10890, "runtime": runtime}}),
        ]
    };
    for request in requests(json!({"fragmentationEnabled": true, "muxEnabled": true})) {
        let (status, response) = handle.request(&serde_json::to_vec(&request).unwrap());
        assert_eq!(status, ELARNI_STATUS_OK, "{request}: {response:?}");
        let config: Value =
            serde_json::from_str(response.unwrap()["configUtf8"].as_str().unwrap()).unwrap();
        let proxy = tagged(&config, "outbounds", "elarni-proxy");
        assert!(
            proxy
                .pointer("/streamSettings/sockopt/dialerProxy")
                .is_none(),
            "{proxy}"
        );
        assert!(
            !config["outbounds"]
                .as_array()
                .unwrap()
                .iter()
                .any(|outbound| outbound["settings"]["fragment"].is_object())
        );
    }
    // Invalid fragment settings are still refused.
    for request in requests(json!({"fragmentationEnabled": true, "fragmentLength": "0"})) {
        let (status, response) = handle.request(&serde_json::to_vec(&request).unwrap());
        assert_eq!(status, ELARNI_STATUS_COMPILE_ERROR, "{request}");
        assert_eq!(
            response.unwrap()["error"],
            CompileError::InvalidFragmentation.to_string()
        );
    }
}

// Xray retries rules with resolved IPs only when none matched, and the explicit fallback always
// matches. The strategy stays as chosen and the rule is marked as the fallback, which the core
// applies after that retry.
#[test]
fn chosen_strategy_is_kept_and_the_explicit_fallback_is_marked() {
    use crate::model::{RouteDomainStrategy, RouteRule};
    let mut request = compile_request();
    request.routes.fallback_action = Some(RouteAction::Proxy);
    for (strategy, ips, expected) in [
        (
            Some(RouteDomainStrategy::IpIfNonMatch),
            vec!["192.0.2.0/24"],
            "IPIfNonMatch",
        ),
        (
            Some(RouteDomainStrategy::IpIfNonMatch),
            vec![],
            "IPIfNonMatch",
        ),
        (
            Some(RouteDomainStrategy::IpOnDemand),
            vec!["192.0.2.0/24"],
            "IPOnDemand",
        ),
        (
            Some(RouteDomainStrategy::AsIs),
            vec!["192.0.2.0/24"],
            "AsIs",
        ),
        (None, vec!["192.0.2.0/24"], "AsIs"),
    ] {
        request.routes.domain_strategy = strategy;
        request.routes.rules = vec![RouteRule {
            action: RouteAction::Direct,
            domains: vec!["full:direct.example".into()],
            ips: ips.iter().map(|ip| ip.to_string()).collect(),
        }];
        let config = compiled(&request);
        assert_eq!(
            config["routing"]["domainStrategy"], expected,
            "{strategy:?} {ips:?}"
        );
        let fallbacks: Vec<&Value> = config["routing"]["rules"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|rule| rule.get("fallback").is_some())
            .collect();
        assert_eq!(
            fallbacks,
            [
                &json!({"type": "field", "network": "tcp,udp", "outboundTag": "elarni-proxy", "fallback": true})
            ]
        );
    }
}

// Server IP type picks the family of the server address only; proxied
// destinations must reach the server as hostnames.
#[test]
fn server_ip_preference_leaves_proxied_destinations_unresolved() {
    use crate::compiler::compile_xray_outbound_config_with_options;
    use crate::model::PreferredIp;
    let vless = json!({"protocol": "vless", "settings": {"address": "proxy.example.com", "port": 443,
        "id": "00000000-0000-4000-8000-000000000001", "encryption": "none"}});
    for preference in [PreferredIp::Ipv4, PreferredIp::Ipv6, PreferredIp::Automatic] {
        let mut request = compile_request();
        request.runtime.preferred_ip = preference;
        let (outbound, _) = compile_xray_outbound_config_with_options(
            vless.clone(),
            &request.routes,
            10890,
            PacketBackend::NativeTun2Proxy,
            1500,
            &request.runtime,
        )
        .unwrap();
        for config in [
            compiled(&request),
            serde_json::from_slice(&outbound).unwrap(),
        ] {
            let proxy = tagged(&config, "outbounds", "elarni-proxy");
            assert!(
                proxy
                    .get("targetStrategy")
                    .is_none_or(|strategy| strategy == "AsIs"),
                "{preference:?}: {proxy}"
            );
        }
    }
    // A strategy the outbound itself carries is not the app's preference.
    let mut own = vless;
    own["targetStrategy"] = json!("UseIPv6v4");
    let (config, _) = compile_xray_outbound_config_with_options(
        own,
        &compile_request().routes,
        10890,
        PacketBackend::NativeTun2Proxy,
        1500,
        &RuntimeOptions::default(),
    )
    .unwrap();
    let config: Value = serde_json::from_slice(&config).unwrap();
    assert_eq!(
        tagged(&config, "outbounds", "elarni-proxy")["targetStrategy"],
        "UseIPv6v4"
    );
}

// Xray answers only A and AAAA itself. Other lookups go to the first resolver with an
// address, along the route of Xray's own queries; HTTPS records stay empty. A query keeps
// its own network ("" in Xray), so a TCP retry of a truncated answer is not truncated again.
#[test]
fn dns_outbound_forwards_other_query_types_along_the_dns_route() {
    for (servers, address) in [
        (json!(["192.0.2.53", "198.51.100.53"]), "192.0.2.53"),
        (
            json!([
                "https://dns.example/dns-query",
                "https://[2001:db8::53]/dns-query"
            ]),
            "2001:db8::53",
        ),
        (json!(["https://dns.example/dns-query"]), "1.1.1.1"),
    ] {
        let mut request = compile_request();
        request.routes =
            serde_json::from_value(json!({"rules": [], "dnsServers": servers})).unwrap();
        let config = compiled(&request);
        let dns = tagged(&config, "outbounds", "elarni-dns");
        assert_eq!(dns["settings"]["address"], address, "{servers}");
        assert_eq!(dns["settings"]["port"], 53);
        assert_eq!(dns["settings"]["network"], "", "{servers}");
        assert_eq!(
            dns["settings"]["rules"],
            json!([
                {"action": "hijack", "qType": "1,28"},
                {"action": "return", "qType": "64,65"},
                {"action": "direct"}
            ])
        );
        let forward = tagged(
            &config,
            "outbounds",
            dns["streamSettings"]["sockopt"]["dialerProxy"]
                .as_str()
                .unwrap(),
        );
        assert_eq!(forward["protocol"], "loopback");
        assert_eq!(forward["settings"]["inboundTag"], config["dns"]["tag"]);
    }
}

// Xray refuses to load a geodata reference without its code, so the whole config
// failed only at connect.
#[test]
fn rejects_geodata_references_without_a_code() {
    for (key, invalid) in [
        ("DirectIp", json!(["geoip:"])),
        ("BlockIp", json!(["!geoip:"])),
        ("DirectSites", json!(["geosite:"])),
        ("DomesticDNSDomains", json!(["geosite:"])),
    ] {
        let mut value = routing_profile();
        value[key] = invalid.clone();
        assert!(
            decode_routing(&value.to_string()).is_err(),
            "accepted {key} {invalid}"
        );
    }
}

// Xray's geodata parser also needs a file, an attribute after each '@', and no dot in a
// dotless rule; these too failed only at connect.
#[test]
fn rejects_geodata_forms_xray_cannot_read() {
    for (key, invalid) in [
        ("BlockSites", "geosite:@ads"),
        ("BlockSites", "geosite:category-ads@"),
        ("BlockSites", "geosite:category-ads@@ads"),
        ("BlockSites", "ext:custom.dat"),
        ("BlockSites", "ext-site::ads"),
        ("BlockSites", "dotless:a.b"),
        // Xray wraps a dotless rule's text in a regexp, which a stray bracket breaks.
        ("BlockSites", "dotless:("),
        ("DirectIp", "ext:custom.dat"),
        ("DirectIp", "ext::RU"),
        ("DirectIp", "ext-ip:custom.dat:!"),
        ("DomesticDNSDomains", "geosite:@cn"),
    ] {
        let mut value = routing_profile();
        value[key] = json!([invalid]);
        assert!(
            decode_routing(&value.to_string()).is_err(),
            "accepted {key} {invalid}"
        );
    }
    for (key, valid) in [
        ("BlockSites", "geosite:category-ads-all@ads"),
        ("BlockSites", "ext:custom.dat:ads"),
        ("BlockSites", "dotless:intranet"),
        ("BlockSites", "dotless:"),
        ("DirectIp", "ext:custom.dat:!ru"),
    ] {
        let mut value = routing_profile();
        value[key] = json!([valid]);
        assert!(
            decode_routing(&value.to_string()).is_ok(),
            "rejected {key} {valid}"
        );
    }
}

// Xray compiles regexp: rules with Go's regexp package, so a bad pattern failed only at
// connect. Each pattern here was checked against Go's regexp.Compile.
#[test]
fn rejects_regexp_rules_go_cannot_compile() {
    for (key, invalid) in [
        ("BlockSites", "regexp:*.example.com"),
        ("DirectSites", "regexp:(example\\.com"),
        ("ProxySites", "regexp:example\\.com)"),
        ("BlockSites", "regexp:[a-z"),
        ("BlockSites", "regexp:[]"),
        ("BlockSites", "regexp:example\\"),
        ("BlockSites", "regexp:[a\\"),
        ("BlockSites", "regexp:a|+b"),
        ("BlockSites", "regexp:(*)"),
        ("BlockSites", "regexp:?a"),
        ("DomesticDNSDomains", "regexp:(cn"),
    ] {
        let mut value = routing_profile();
        value[key] = json!([invalid]);
        assert!(
            decode_routing(&value.to_string()).is_err(),
            "accepted {key} {invalid}"
        );
    }
    for valid in [
        "regexp:^(.+\\.)?example\\.com$",
        "regexp:(?i)^ads?\\.",
        "regexp:(?P<n>a)|b*",
        "regexp:[]a]",
        "regexp:[^]a]x",
        "regexp:[[:alpha:]](x)",
        "regexp:[[:]]",
        "regexp:[(]\\(",
        "regexp:\\Q(\\E",
        "regexp:^*",
        "regexp:a]{",
    ] {
        let mut value = routing_profile();
        value["BlockSites"] = json!([valid]);
        assert!(
            decode_routing(&value.to_string()).is_ok(),
            "rejected {valid}"
        );
    }
}

// Each verdict is Go's regexp.Compile on the pattern (Go 1.26). `\\p{Nope}` is left out: any
// Unicode class name passes (compiler.rs shortcut).
#[test]
fn regexp_validation_matches_go() {
    for (pattern, compiles) in [
        ("a", true),
        ("a*", true),
        ("a**", false),
        ("a*?", true),
        ("a*??", false),
        ("a+*", false),
        ("a?+", false),
        ("a{2}", true),
        ("a{2}*", false),
        ("a{2}?", true),
        ("a{2}??", false),
        ("a{2,}", true),
        ("a{2,5}", true),
        ("a{5,2}", false),
        ("a{,5}", true),
        ("a{1001}", false),
        ("a{1000}", true),
        ("a{2}{3}", false),
        ("x{", true),
        ("x{a}", true),
        ("{2}", false),
        ("*a", false),
        ("+a", false),
        ("?a", false),
        ("a|*b", false),
        ("a|(?i)*", false),
        ("(?i)*x", false),
        ("(?i)x*", true),
        ("(?i:x)*", true),
        ("(?P<n>x)*", true),
        ("(?<n>x)", true),
        ("(?P<n>x", false),
        ("(?P<>x)", false),
        ("(?P<1a>x)", true),
        ("(?z)", false),
        ("(?)", true),
        ("(?i-s:x)", true),
        ("(?-)", false),
        ("(?i-)", false),
        ("()*", true),
        ("(a)(b)", true),
        ("(a))", false),
        ("((a)", false),
        ("\\é", false),
        ("\\.", true),
        ("\\d+", true),
        ("\\pL", true),
        ("\\p{Greek}", true),
        ("\\PL", true),
        ("\\pZ", true),
        ("\\x7F", true),
        ("\\x{10FFFF}", true),
        ("\\x{110000}", false),
        ("\\xZ", false),
        ("\\x{}", false),
        ("\\1", false),
        ("\\0", true),
        ("\\8", false),
        ("\\123", true),
        ("\\Q*\\E*", true),
        ("\\Q.*", true),
        ("\\Qa\\E+", true),
        ("\\E", false),
        ("[\\Q]", false),
        ("[a]", true),
        ("[]a]", true),
        ("[^]a]", true),
        ("[a-]", true),
        ("[z-a]", false),
        ("[a-\\d]", false),
        ("[[:alpha:]]", true),
        ("[[:nope:]]", false),
        ("[[:^alpha:]]", true),
        ("[\\d]", true),
        ("[\\b]", false),
        ("[\\pL]", true),
        ("[\\é]", false),
        ("[\\.]", true),
        ("[a", false),
        ("a]", true),
        ("^*", true),
        ("$+", true),
        ("\\b*", true),
        ("\\A*", true),
        ("\\z", true),
        ("\\Z", false),
        ("\\e", false),
        ("\\cA", false),
        ("\\N", false),
        ("\\a\\f\\t\\n\\r\\v", true),
        ("\\_", true),
        ("\\-", true),
        ("\\", false),
        (".*\\.example\\.com$", true),
        ("^(www\\.)?example\\.(com|org)$", true),
        ("(?s).*", true),
        ("(?U)a*", true),
        ("(?m)^a$", true),
        ("a|", true),
        ("|", true),
        ("(|a)", true),
    ] {
        assert_eq!(
            !crate::compiler::invalid_regexp(&format!("regexp:{pattern}")),
            compiles,
            "{pattern:?}"
        );
    }
}

// Rust's integer parsing accepts a leading '+', which Xray rejects in a CIDR
// prefix and in a port set, so the whole config failed to start.
#[test]
fn rejects_plus_signs_xray_does_not_read() {
    assert_parse_error(
        "hy2://secret@example.com:443?ports=%2B443-445",
        ParseError::InvalidPortSet,
    );
    let mut value = routing_profile();
    value["DirectIp"] = json!(["10.0.0.0/+8"]);
    assert!(decode_routing(&value.to_string()).is_err());
    let mut request = compile_request();
    request.routes.rules = vec![crate::model::RouteRule {
        action: RouteAction::Direct,
        domains: vec![],
        ips: vec!["10.0.0.0/+8".into()],
    }];
    assert_eq!(
        compile_xray_config(&request).unwrap_err(),
        CompileError::InvalidRoute
    );
}

#[test]
fn ffi_profile_endpoints_returns_endpoints_and_probe_lanes() {
    let handle = FfiHandle::new();
    let request = json!({
        "schemaVersion": 1,
        "operation": "profileEndpoints",
        "payload": {
            "config": {
                "dns": {"hosts": {"hop.example": "192.0.2.9"}},
                "outbounds": [
                    {
                        "tag": "proxy",
                        "protocol": "vless",
                        "settings": {"address": "inner.example", "port": 443},
                        "streamSettings": {
                            "security": "reality",
                            "realitySettings": {"serverName": "inner-sni.example"},
                            "sockopt": {"dialerProxy": "hop"}
                        }
                    },
                    {
                        "tag": "hop",
                        "protocol": "trojan",
                        "settings": {"servers": [{"address": "Hop.Example", "port": 443}]},
                        "streamSettings": {
                            "security": "tls",
                            "tlsSettings": {"serverName": " Hop-SNI.Example "}
                        }
                    }
                ]
            }
        }
    });
    let (status, response) = handle.request(&serde_json::to_vec(&request).unwrap());
    assert_eq!(status, ELARNI_STATUS_OK, "{response:?}");
    let reply = response.unwrap();
    assert_eq!(reply["schemaVersion"], 1);
    let endpoints = reply["endpoints"].as_array().unwrap();
    assert_eq!(endpoints.len(), 2);
    assert_eq!(endpoints[0]["host"], "inner.example");
    assert_eq!(endpoints[0]["physical"], false);
    assert_eq!(endpoints[1]["host"], "Hop.Example");
    assert_eq!(endpoints[1]["physical"], true);
    assert_eq!(endpoints[1]["addresses"], json!(["192.0.2.9"]));
    assert_eq!(
        reply["probeLanes"],
        json!([
            " hop-sni.example ",
            "192.0.2.9",
            "hop-sni.example",
            "hop.example"
        ])
    );

    let invalid = json!({
        "schemaVersion": 1,
        "operation": "profileEndpoints",
        "payload": {"config": {"url": "tg://proxy?server=1"}}
    });
    let (status, response) = handle.request(&serde_json::to_vec(&invalid).unwrap());
    assert_eq!(status, ELARNI_STATUS_COMPILE_ERROR, "{response:?}");
    assert!(response.unwrap()["error"].is_string());
}

// New server answers an Xray object in a one-element array (share/compose_server.go), which every client's
// import checks as a routing profile first: an array is never one, whatever names its server carries.
#[test]
fn a_new_server_in_an_array_is_no_routing_profile() {
    let server = json!({"Name": "Office", "outbounds": [{"protocol": "socks",
        "settings": {"address": "127.0.0.1", "port": 1080}}]});
    assert!(
        decode_routing(&server.to_string()).is_ok(),
        "the object alone reads as a profile"
    );
    assert!(decode_routing(&json!([server]).to_string()).is_err());
}

// Settings > DNS checks Custom DNS with the domain before saving it, as the tunnel reads it: DNS
// fields only, valid resolvers and hosts, and sites that name no geodata list.
#[test]
fn custom_dns_is_checked_as_the_tunnel_reads_it() {
    let handle = FfiHandle::new();
    let check = |custom: Value| {
        let request =
            json!({"schemaVersion": 1, "operation": "customDns", "payload": {"customDns": custom}});
        handle.request(request.to_string().as_bytes())
    };
    let valid = json!({"RemoteDNSType": "DoH", "RemoteDNSDomain": "https://dns.example/dns-query",
        "RemoteDNSIP": "192.0.2.53", "DomesticDNSType": "DoU", "DomesticDNSIP": "192.0.2.54",
        "DomesticDNSDomains": ["domain:example.cn", "full:nas.example"], "DnsHosts": {"nas.home": "192.0.2.10"},
        "FakeDNS": "true"});
    let (status, response) = check(valid.clone());
    assert_eq!(status, ELARNI_STATUS_OK, "{response:?}");
    assert_eq!(response.unwrap()["customDns"], valid);
    // Each refusal changes one field of the valid payload, so nothing else could be why.
    let with = |changes: Value| {
        let mut custom = valid.clone();
        for (key, value) in changes.as_object().unwrap() {
            custom[key] = value.clone();
        }
        custom
    };
    for invalid in [
        // Each resolver needs its address, as a routing profile's does.
        json!({}),
        with(json!({"RemoteDNSDomain": "not a url"})),
        with(json!({"DomesticDNSIP": "dns.example"})),
        with(json!({"DnsHosts": {"nas.home": "not an address"}})),
        // Everything the compiler refuses: a broken pattern, a dotless rule with a dot, a DoH URL
        // with a fragment, a fixed address against a bootstrap one, one host with two bootstraps.
        with(json!({"DomesticDNSDomains": ["regexp:["]})),
        with(json!({"DomesticDNSDomains": ["dotless:a.b"]})),
        with(json!({"RemoteDNSDomain": "https://dns.example/dns-query#part"})),
        with(json!({"DnsHosts": {"dns.example": "192.0.2.99"}})),
        with(
            json!({"DomesticDNSType": "DoH", "DomesticDNSDomain": "https://dns.example/dns-query", "DomesticDNSIP": "192.0.2.99"}),
        ),
        // No profile's geodata files stand behind Custom DNS, in its sites or its fixed names.
        with(json!({"DomesticDNSDomains": ["geosite:cn"]})),
        with(json!({"DomesticDNSDomains": ["EXT:custom.dat:cn"]})),
        with(json!({"DomesticDNSDomains": ["ext-site:missing.dat:test"]})),
        with(json!({"DomesticDNSDomains": ["Ext-Domain:missing.dat:test"]})),
        with(json!({"DomesticDNSDomains": ["!geosite:cn"]})),
        with(json!({"DnsHosts": {"geosite:": "192.0.2.1"}})),
        with(json!({"DnsHosts": {"geosite:cn": "192.0.2.1"}})),
        with(json!({"DnsHosts": {"ext:custom.dat:cn": "192.0.2.1"}})),
        with(json!({"DnsHosts": {"regexp:[": "192.0.2.1"}})),
        with(json!({"DnsHosts": {"dotless:a.b": "192.0.2.1"}})),
        with(json!({"DnsHosts": {"dotless:(": "192.0.2.1"}})),
        with(json!({"DomesticDNSDomains": ["dotless:("]})),
        // Fixed names reach Xray in lower case, so they are checked in it.
        with(json!({"DnsHosts": {"Dotless:a.b": "192.0.2.1"}})),
        with(json!({"DnsHosts": {"REGEXP:[": "192.0.2.1"}})),
        with(json!({"DnsHosts": {"GeoSite:cn": "192.0.2.1"}})),
        with(json!({"DirectSites": ["domain:example.cn"]})),
        // Ordered lookups: no downloaded DNS list or geodata site in a resolver either.
        with(
            json!({"DnsLookups": {"Version": 1, "Resolvers": [{"Type": "DoU", "IP": "192.0.2.53"},
            {"Type": "DoU", "IP": "192.0.2.54", "Domains": [], "Lists": ["corp"]}]}}),
        ),
        with(
            json!({"DnsLookups": {"Version": 1, "Resolvers": [{"Type": "DoU", "IP": "192.0.2.53"},
            {"Type": "DoU", "IP": "192.0.2.54", "Domains": ["geosite:cn"]}]}}),
        ),
        json!(["RemoteDNSIP"]),
    ] {
        let (status, response) = check(invalid.clone());
        assert_eq!(status, ELARNI_STATUS_PARSE_ERROR, "{invalid}");
        assert_eq!(response.unwrap()["code"], "invalidDns", "{invalid}");
    }
    // Ordered lookups pass, as the routing editor's DNS tab writes them.
    let lookups = with(json!({"DnsLookups": {"Version": 1, "Resolvers": [
        {"Type": "DoU", "IP": "192.0.2.54", "Domains": ["full:nas.example"]},
        {"Type": "DoU", "IP": "192.0.2.53"}, {"Type": "DoU", "IP": "192.0.2.55"}],
        "SystemDomains": ["*.internal.lan"]}}));
    assert_eq!(check(lookups.clone()).0, ELARNI_STATUS_OK, "{lookups}");
    // Fixed names that are patterns still pass when the tunnel reads them.
    let patterns = with(
        json!({"DnsHosts": {"domain:nas.home": "192.0.2.10", "regexp:^nas[0-9]+\\.home$": "192.0.2.11"}}),
    );
    assert_eq!(check(patterns.clone()).0, ELARNI_STATUS_OK, "{patterns}");
    let unknown = json!({"schemaVersion": 1, "operation": "customDns", "payload": {"customDns": {}, "other": 1}});
    assert_eq!(
        handle.request(unknown.to_string().as_bytes()).0,
        ELARNI_STATUS_INVALID_ARGUMENT
    );
}

const VERSION_FOLDER_FIXTURE: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/tests/fixtures/version_folder_cases.json"
);

#[test]
fn version_folder_fixture() {
    let handle = FfiHandle::new();
    let call = |payload: Value| {
        let req = json!({"schemaVersion": 1, "operation": "versionFolderRule", "payload": payload});
        let (status, response) = handle.request(&serde_json::to_vec(&req).unwrap());
        assert_eq!(status, ELARNI_STATUS_OK, "{payload} -> {response:?}");
        let reply = response.unwrap();
        assert_eq!(reply["schemaVersion"], 1, "{payload}");
        reply
    };

    #[rustfmt::skip]
    let version_name_cases: &[(&str, bool)] = &[
        ("1.0", true), ("2.1.314", true), ("0.0.1", true), ("2026.12.15.1", true),
        ("0.0", true), ("10.20.30.40.50", true), ("", false), (".", false), ("..", false),
        ("1", false), ("2026", false), (".1.0", false), ("1.0.", false), ("1..0", false),
        ("v1.0", false), ("1.0-beta", false), ("1.0_rc1", false), (" 1.0", false),
        ("1.0 ", false), ("1/0", false), ("1\\0", false), ("1.0a", false),
        ("app-1.0.9265", false), ("1.0.0-alpha.1", false), ("\u{0661}.\u{0660}", false),
    ];
    let mut pinned_names = Vec::with_capacity(version_name_cases.len());
    for &(name, expected) in version_name_cases {
        let reply = call(json!({"action": "isVersionName", "name": name}));
        assert_eq!(reply["isVersion"], expected, "isVersionName({name:?})");
        pinned_names.push(json!({"name": name, "expected": expected}));
    }

    let entries = |list: &[&str]| json!({"status": "entries", "entries": list});
    let denied = || json!({"status": "permissionDenied"});
    let unavailable = || json!({"status": "unavailable"});
    // (name, platform, path, home, directory, expectedCandidateRoot, expectedFolder)
    #[rustfmt::skip]
    let folder_cases = vec![
        ("windows_claude_code_nested", "windows", r"C:\Users\u\AppData\Local\Claude\claude-code\2.1.317\9078b9c1d466\claude.exe", None, entries(&[".", "..", "2.1.309", "2.1.317"]), Some(r"C:\Users\u\AppData\Local\Claude\claude-code"), Some(r"C:\Users\u\AppData\Local\Claude\claude-code\")),
        ("windows_direct_version_parent", "windows", r"C:\Users\u\node\22.1.0\node.exe", None, entries(&[".", "..", "22.1.0"]), Some(r"C:\Users\u\node"), Some(r"C:\Users\u\node\")),
        ("windows_fourth_parent_accepted", "windows", r"C:\a\b\1.0\p3\p2\p1\app.exe", None, entries(&[".", "..", "1.0", "2.0"]), Some(r"C:\a\b"), Some(r"C:\a\b\")),
        ("windows_fifth_parent_rejected", "windows", r"C:\a\b\1.0\p4\p3\p2\p1\app.exe", None, entries(&[".", "..", "1.0"]), None, None),
        ("windows_version_leaf_not_matched", "windows", r"C:\Users\u\claude\versions\2.1.314", None, entries(&[".", "..", "2.1.314"]), None, None),
        ("windows_shallow_depth_one_rejected", "windows", r"C:\Tools\1.0\tool.exe", None, entries(&[".", "..", "1.0"]), None, None),
        ("windows_drive_root_rejected", "windows", r"C:\1.0\tool.exe", None, entries(&[".", "..", "1.0"]), None, None),
        ("windows_shallow_double_slash_rejected", "windows", r"C:\Tools\\1.0\tool.exe", None, entries(&[".", "..", "1.0"]), None, None),
        ("windows_mixed_directory_refused", "windows", r"C:\Users\u\Mixed\1.0\tool.exe", None, entries(&[".", "..", "1.0", "plugins"]), Some(r"C:\Users\u\Mixed"), None),
        ("windows_dotfiles_allowed", "windows", r"C:\Users\u\claude\1.0\app.exe", None, entries(&[".", "..", ".keep", "1.0", "2.0"]), Some(r"C:\Users\u\claude"), Some(r"C:\Users\u\claude\")),
        ("windows_empty_directory_dots_only", "windows", r"C:\Users\u\claude\2.1.300\build\claude.exe", None, entries(&[".", ".."]), Some(r"C:\Users\u\claude"), Some(r"C:\Users\u\claude\")),
        ("windows_unavailable_directory", "windows", r"C:\Users\u\claude\2.1.300\claude.exe", None, unavailable(), Some(r"C:\Users\u\claude"), None),
        ("windows_squirrel_not_version", "windows", r"C:\Users\u\AppData\Local\Discord\app-1.0.9265\Discord.exe", None, entries(&[".", "..", "app-1.0.9265", "Update.exe"]), None, None),
        ("windows_unc_path_rejected", "windows", r"\\server.invalid\share\a\b\1.0\app.exe", None, entries(&[".", "..", "1.0"]), None, None),
        ("windows_nested_version_nearest_mixed_stops", "windows", r"C:\Users\u\apps\1.0\2.0\tool.exe", None, entries(&[".", "..", "2.0", "notes.txt"]), Some(r"C:\Users\u\apps\1.0"), None),
        ("windows_saved_folder_nested_mixed_stops", "windows", r"C:\Users\u\apps\1.0\2.0\", None, entries(&[".", "..", "2.0", "plugins"]), Some(r"C:\Users\u\apps\1.0"), None),
        ("windows_saved_folder_forward_slash_nested_mixed_stops", "windows", "C:/Users/u/apps/1.0/2.0/", None, entries(&[".", "..", "2.0", "plugins"]), Some("C:/Users/u/apps/1.0"), None),
        ("windows_saved_folder_clean_widens", "windows", r"C:\Users\u\apps\1.0\", None, entries(&[".", "..", "1.0", "1.1"]), Some(r"C:\Users\u\apps"), Some(r"C:\Users\u\apps\")),
        ("windows_forward_slash_separator", "windows", "C:/Users/u/node/22.1.0/node.exe", None, entries(&[".", "..", "22.1.0"]), Some("C:/Users/u/node"), Some(r"C:/Users/u/node\")),
        ("linux_claude_code_leaf_binary", "linux", "/home/u/.local/share/claude/versions/2.1.314", None, entries(&["2.1.300", "2.1.314"]), Some("/home/u/.local/share/claude/versions"), Some("/home/u/.local/share/claude/versions/")),
        ("linux_fourth_parent_accepted", "linux", "/a/b/1.0/p3/p2/p1/app", None, entries(&["1.0", "2.0"]), Some("/a/b"), Some("/a/b/")),
        ("linux_fifth_parent_rejected", "linux", "/a/b/1.0/p4/p3/p2/p1/app", None, entries(&["1.0"]), None, None),
        ("linux_shallow_opt_parent_rejected", "linux", "/opt/1.0/tool", None, entries(&["1.0"]), None, None),
        ("linux_shallow_opt_leaf_rejected", "linux", "/opt/2.1.314", None, entries(&["2.1.314"]), None, None),
        ("linux_shallow_double_slash_rejected", "linux", "/opt//1.0/tool", None, entries(&["1.0"]), None, None),
        ("linux_dotdot_traversal_rejected", "linux", "/opt/../a/1.0/tool", None, entries(&["1.0"]), None, None),
        ("linux_mixed_directory_refused", "linux", "/home/u/tools/1.0/tool", None, entries(&["1.0", "plugins"]), Some("/home/u/tools"), None),
        ("linux_dotfiles_allowed", "linux", "/home/u/claude/versions/2.1.314", None, entries(&[".keep", "2.1.300", "2.1.314"]), Some("/home/u/claude/versions"), Some("/home/u/claude/versions/")),
        ("linux_empty_directory_removed_version", "linux", "/home/u/claude/versions/2.1.200", None, entries(&[]), Some("/home/u/claude/versions"), Some("/home/u/claude/versions/")),
        ("linux_unavailable_directory", "linux", "/home/u/claude/versions/2.1.314", None, unavailable(), Some("/home/u/claude/versions"), None),
        ("linux_snap_not_version", "linux", "/snap/firefox/5134/usr/lib/firefox/firefox", None, entries(&["5134", "current"]), None, None),
        ("linux_permission_denied_no_sandbox_exception", "linux", "/home/u/Library/Claude/claude-code/2.1.317/claude", Some("/home/u"), denied(), Some("/home/u/Library/Claude/claude-code"), None),
        ("macos_claude_code_nested_dotfiles", "macos", "/Users/u/Library/Application Support/Claude/claude-code/2.1.317/91184d3d9ba3/claude.app", Some("/Users/u"), entries(&[".DS_Store", "2.1.309", "2.1.317"]), Some("/Users/u/Library/Application Support/Claude/claude-code"), Some("/Users/u/Library/Application Support/Claude/claude-code/")),
        ("macos_saved_bundle_trailing_slash", "macos", "/Users/u/apps/claude-code/2.1.300/0f1e2d3c4b5a/claude.app/", Some("/Users/u"), entries(&[".DS_Store", "2.1.309", "2.1.317"]), Some("/Users/u/apps/claude-code"), Some("/Users/u/apps/claude-code/")),
        ("macos_fourth_parent_accepted", "macos", "/Users/u/1.0/p3/p2/p1/Tool.app", Some("/Users/u"), entries(&["1.0", "2.0"]), Some("/Users/u"), Some("/Users/u/")),
        ("macos_fifth_parent_rejected", "macos", "/Users/u/1.0/p4/p3/p2/p1/Tool.app", Some("/Users/u"), entries(&["1.0"]), None, None),
        ("macos_version_leaf_not_matched", "macos", "/Users/u/claude/versions/2.1.314", Some("/Users/u"), entries(&["2.1.314"]), None, None),
        ("macos_shallow_opt_rejected", "macos", "/opt/1.0/Tool.app", Some("/Users/u"), entries(&["1.0"]), None, None),
        ("macos_shallow_applications_rejected", "macos", "/Applications/1.0/Tool.app", Some("/Users/u"), entries(&["1.0"]), None, None),
        ("macos_mixed_directory_refused", "macos", "/Users/u/Mixed/1.0/Tool.app", Some("/Users/u"), entries(&["1.0", "Plugins"]), Some("/Users/u/Mixed"), None),
        ("macos_empty_directory", "macos", "/Users/u/claude/2.1.300/build/claude.app", Some("/Users/u"), entries(&[]), Some("/Users/u/claude"), Some("/Users/u/claude/")),
        ("macos_sandbox_library_allowed", "macos", "/Users/fixture/Library/Application Support/Claude/claude-code/2.1.317/91184d3d9ba3/claude.app", Some("/Users/fixture"), denied(), Some("/Users/fixture/Library/Application Support/Claude/claude-code"), Some("/Users/fixture/Library/Application Support/Claude/claude-code/")),
        ("macos_sandbox_tools_refused", "macos", "/Users/fixture/Tools/1.0/Tool.app", Some("/Users/fixture"), denied(), Some("/Users/fixture/Tools"), None),
        ("macos_sandbox_library_itself_refused", "macos", "/Users/fixture/Library/1.0/Tool.app", Some("/Users/fixture"), denied(), Some("/Users/fixture/Library"), None),
        ("macos_sandbox_traversal_refused", "macos", "/Users/fixture/Library/../Tools/1.0/Tool.app", Some("/Users/fixture"), denied(), None, None),
        ("macos_sandbox_missing_home_refused", "macos", "/Users/fixture/Library/Application Support/Claude/claude-code/2.1.317/claude.app", None, denied(), Some("/Users/fixture/Library/Application Support/Claude/claude-code"), None),
        ("macos_unavailable_in_library_refused", "macos", "/Users/fixture/Library/Application Support/Claude/claude-code/2.1.317/claude.app", Some("/Users/fixture"), unavailable(), Some("/Users/fixture/Library/Application Support/Claude/claude-code"), None),
        ("macos_nested_version_nearest_mixed_stops", "macos", "/Users/u/apps/1.0/2.0/Tool.app", Some("/Users/u"), entries(&["2.0", "README.md"]), Some("/Users/u/apps/1.0"), None),
        ("macos_relative_path_rejected", "macos", "relative/a/b/1.0/Tool.app", Some("/Users/u"), entries(&["1.0"]), None, None),
    ];

    let mut pinned_folders = Vec::with_capacity(folder_cases.len());
    for (name, platform, path, home, directory, expected_root, expected_folder) in folder_cases {
        let root_reply =
            call(json!({"action": "candidateRoot", "platform": platform, "path": path}));
        assert_eq!(
            root_reply["root"],
            json!(expected_root),
            "candidateRoot({name})"
        );
        let mut resolve_payload = json!({
            "action": "resolve",
            "platform": platform,
            "path": path,
            "directory": directory,
        });
        if let Some(home) = home {
            resolve_payload["home"] = json!(home);
        }
        let folder_reply = call(resolve_payload);
        assert_eq!(
            folder_reply["folder"],
            json!(expected_folder),
            "resolve({name})"
        );
        let mut case = json!({
            "name": name,
            "platform": platform,
            "path": path,
            "directory": directory,
            "expectedCandidateRoot": expected_root,
            "expectedFolder": expected_folder,
        });
        if let Some(home) = home {
            case["home"] = json!(home);
        }
        pinned_folders.push(case);
    }

    let mut formatted = String::from(
        "{\n \"about\": \"Shared version-folder predicate and folder-rule cases pinned against elarni_request (versionFolderRule) and replayed across Rust, C++ (Windows/Linux char+wchar_t), and macOS Swift. Regenerate with ELARNI_UPDATE_FIXTURES=1 cargo test -p elarni-domain version_folder_fixture.\",\n \"schemaVersion\": 1,\n \"versionNameCases\": [\n",
    );
    for (index, item) in pinned_names.iter().enumerate() {
        let comma = if index + 1 < pinned_names.len() {
            ","
        } else {
            ""
        };
        formatted.push_str(&format!(
            "  {}{comma}\n",
            serde_json::to_string(item).unwrap()
        ));
    }
    formatted.push_str(" ],\n \"folderRuleCases\": [\n");
    for (index, item) in pinned_folders.iter().enumerate() {
        let comma = if index + 1 < pinned_folders.len() {
            ","
        } else {
            ""
        };
        formatted.push_str(&format!(
            "  {}{comma}\n",
            serde_json::to_string(item).unwrap()
        ));
    }
    formatted.push_str(" ]\n}\n");

    if std::env::var_os("ELARNI_UPDATE_FIXTURES").is_some() {
        std::fs::write(VERSION_FOLDER_FIXTURE, &formatted).unwrap();
    }
    let committed = std::fs::read_to_string(VERSION_FOLDER_FIXTURE).expect(
        "missing fixture: run ELARNI_UPDATE_FIXTURES=1 cargo test -p elarni-domain version_folder_fixture",
    );
    assert_eq!(
        committed.replace("\r\n", "\n"),
        formatted,
        "stale fixture: run ELARNI_UPDATE_FIXTURES=1 cargo test -p elarni-domain version_folder_fixture"
    );
}

const ROUTING_PRESETS_FIXTURE: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/tests/fixtures/routing_presets.json"
);

#[test]
fn routing_presets_fixture_matches_ffi_response() {
    let handle = FfiHandle::new();
    let request = json!({"schemaVersion": 1, "operation": "routingPresets", "payload": {}});
    let (status, response) = handle.request(request.to_string().as_bytes());
    assert_eq!(status, ELARNI_STATUS_OK, "{response:?}");
    let response = response.unwrap();

    let expected_text = format!("{}\n", serde_json::to_string_pretty(&response).unwrap());
    if std::env::var_os("ELARNI_UPDATE_FIXTURES").is_some() {
        std::fs::write(ROUTING_PRESETS_FIXTURE, &expected_text).unwrap();
    }
    let committed_text = std::fs::read_to_string(ROUTING_PRESETS_FIXTURE).expect(
        "missing fixture: run ELARNI_UPDATE_FIXTURES=1 cargo test -p elarni-domain routing_presets_fixture_matches_ffi_response",
    );
    let committed: Value = serde_json::from_str(&committed_text).unwrap();
    assert_eq!(
        committed, response,
        "stale fixture: run ELARNI_UPDATE_FIXTURES=1 cargo test -p elarni-domain routing_presets_fixture_matches_ffi_response"
    );
    assert_eq!(
        committed_text.replace("\r\n", "\n"),
        expected_text,
        "stale fixture formatting: run ELARNI_UPDATE_FIXTURES=1 cargo test -p elarni-domain routing_presets_fixture_matches_ffi_response"
    );

    assert_eq!(response["schemaVersion"], 1);
    assert_eq!(RUSSIAN_SITES_PRESET.len(), 38);
    let mut default_profile = default_routing_profile();
    assert!(matches!(
        decode_routing(&default_profile.to_string()),
        Ok(RoutingImport::Add { .. })
    ));
    default_profile["DirectSites"] = json!(RUSSIAN_SITES_PRESET.as_slice());
    assert!(matches!(
        decode_routing(&default_profile.to_string()),
        Ok(RoutingImport::Add { .. })
    ));
    assert!(crate::compiler::validate_custom_dns(&default_custom_dns()).is_ok());
}

#[test]
fn routing_presets_apply_site_preset_preserves_order_and_is_idempotent() {
    let from_empty = apply_site_preset(&[], &RUSSIAN_SITES_PRESET);
    let preset_strings: Vec<String> = RUSSIAN_SITES_PRESET
        .iter()
        .map(|s| (*s).to_owned())
        .collect();
    assert_eq!(from_empty, preset_strings);

    let existing: Vec<String> = [
        " domain:example.test ",
        "",
        "   ",
        " domain:vk.com\r\n",
        "domain:example.test",
        "full:a.example",
    ]
    .into_iter()
    .map(str::to_owned)
    .collect();
    let once = apply_site_preset(&existing, &RUSSIAN_SITES_PRESET);
    let mut expected = vec![
        "domain:example.test".to_owned(),
        "domain:vk.com".to_owned(),
        "full:a.example".to_owned(),
    ];
    expected.extend(
        RUSSIAN_SITES_PRESET
            .iter()
            .filter(|site| **site != "domain:vk.com")
            .map(|site| (*site).to_owned()),
    );
    assert_eq!(once, expected);
    assert_eq!(apply_site_preset(&once, &RUSSIAN_SITES_PRESET), once);
    assert_eq!(
        apply_site_preset(
            &["  a.test ".to_owned()],
            &["", "  b.test ", "a.test", "b.test"]
        ),
        vec!["a.test".to_owned(), "b.test".to_owned()]
    );
}

#[test]
fn version_folder_ffi_rejects_malformed_payloads() {
    let handle = FfiHandle::new();
    for payload in [
        json!(["isVersionName", "1.0"]),
        json!(["candidateRoot", "macos", "/a/b/1.0/c"]),
        json!("isVersionName"),
        json!({}),
        json!({"action": {"isVersionName": null}, "name": "1.0"}),
        json!({"action": "unknown"}),
        json!({"action": "isVersionName", "name": 1}),
        json!({"action": "isVersionName", "name": "1.0", "extra": true}),
        json!({"action": "candidateRoot", "platform": {"macos": null}, "path": "/a/b/1.0/c"}),
        json!({"action": "candidateRoot", "platform": "android", "path": "/a/b/1.0/c"}),
        json!({"action": "candidateRoot", "platform": "macos", "path": 42}),
        json!({"action": "resolve", "platform": {"macos": null}, "path": "/a/b/1.0/c", "directory": {"status": "entries", "entries": ["1.0"]}}),
        json!({"action": "resolve", "platform": "macos", "path": "/a/b/1.0/c", "directory": ["entries", ["1.0"]]}),
        json!({"action": "resolve", "platform": "macos", "path": "/a/b/1.0/c", "directory": {"status": {"entries": null}, "entries": ["1.0"]}}),
        json!({"action": "resolve", "platform": "macos", "path": "/a/b/1.0/c", "directory": {"status": "entries"}}),
        json!({"action": "resolve", "platform": "macos", "path": "/a/b/1.0/c", "directory": {"status": "entries", "entries": null}}),
        json!({"action": "resolve", "platform": "macos", "path": "/a/b/1.0/c", "directory": {"status": "permissionDenied", "entries": []}}),
        json!({"action": "resolve", "platform": "macos", "path": "/a/b/1.0/c", "directory": {"status": "unavailable", "entries": null}}),
        json!({"action": "resolve", "platform": "macos", "path": "/a/b/1.0/c", "directory": {"status": "entries", "entries": ["1.0"], "extra": 1}}),
        json!({"action": "resolve", "platform": "macos", "path": "/a/b/1.0/c", "directory": {"status": "entries", "entries": ["1.0"]}, "home": 123}),
    ] {
        let req = json!({"schemaVersion": 1, "operation": "versionFolderRule", "payload": payload});
        let (status, response) = handle.request(&serde_json::to_vec(&req).unwrap());
        assert_eq!(
            status, ELARNI_STATUS_INVALID_ARGUMENT,
            "expected INVALID_ARGUMENT for {payload}, got {status} {response:?}"
        );
    }
}

#[test]
fn v2_legacy_derivation_and_compiler_match_all_six_orders_and_new_profile_default() {
    use crate::compiler::{CompiledRouteArmKind, compile_routes, compile_routes_v2};
    use crate::model::{EffectiveRouteOrigin, EffectiveTarget, RouteDomainStrategy};
    use crate::policy::{
        ManagedListState, RouteModelV2Options, materialize_routing_policy,
        resolve_effective_route_model_v2,
    };
    use crate::routing::{RouteOrder, validate_effective_targets_v2};

    let all_orders = [
        (None, RouteOrder::BlockProxyDirect),
        (Some("block-direct-proxy"), RouteOrder::BlockDirectProxy),
        (Some("block-proxy-direct"), RouteOrder::BlockProxyDirect),
        (Some("direct-block-proxy"), RouteOrder::DirectBlockProxy),
        (Some("direct-proxy-block"), RouteOrder::DirectProxyBlock),
        (Some("proxy-block-direct"), RouteOrder::ProxyBlockDirect),
        (Some("proxy-direct-block"), RouteOrder::ProxyDirectBlock),
    ];
    for (raw_order, expected_order) in all_orders {
        let mut value = routing_profile();
        if let Some(order) = raw_order {
            value["RouteOrder"] = json!(order);
        }
        value["GlobalProxy"] = json!("false");
        value["DomainStrategy"] = json!("IPOnDemand");
        value["FakeDNS"] = json!("true");
        value["DnsHosts"] = json!({"Office.Example.Invalid": "198.51.100.10"});
        value["BlockSites"] = json!(["geosite:category-ads-all", "domain:пример.рф"]);
        value["BlockIp"] = json!(["!geoip:cn"]);
        value["DirectSites"] = json!(["domain:.рф", "domain:overlap.example"]);
        value["DirectIp"] = json!(["geoip:private", "192.0.2.0/24"]);
        value["ProxySites"] = json!(["geosite:youtube", "domain:overlap.example"]);
        value["ProxyIp"] = json!(["2001:db8::/32"]);
        value["DnsLookups"] = json!({
            "Version": 1,
            "Resolvers": [
                {"Type": "DoU", "IP": "1.1.1.1"},
                {"Type": "DoU", "IP": "8.8.8.8", "Domains": ["domain:ru"], "Lists": ["dns-list"]}
            ],
            "SystemDomains": ["*.internal.lan"]
        });
        value["ManagedSources"] = json!([
            {"id": "dns-list", "url": "https://lists.example.invalid/dns.txt", "destination": "dns", "matchMode": "exact"},
            {"id": "m-block", "url": "https://lists.example.invalid/b.txt", "destination": "block", "matchMode": "subdomains"},
            {"id": "m-direct", "url": "https://lists.example.invalid/d.txt", "destination": "direct", "matchMode": "exact"}
        ]);
        let RoutingImport::Add { profile, .. } = decode_routing(&value.to_string()).unwrap() else {
            panic!("expected routing profile");
        };
        assert_eq!(profile.route_order, expected_order);

        let legacy_lists = BTreeMap::from([
            ("dns-list".to_owned(), vec!["full:bank.example".to_owned()]),
            ("m-block".to_owned(), vec!["domain:ads.example".to_owned()]),
            ("m-direct".to_owned(), vec!["full:local.example".to_owned()]),
        ]);
        let v1 = merge_managed_routing(&profile, &legacy_lists).unwrap();
        let v1_xray = compile_routes(&v1.rules, v1.fallback_action).unwrap();

        let v2_lists: BTreeMap<_, _> = legacy_lists
            .iter()
            .map(|(k, v)| (k.clone(), ManagedListState::Ready(v.clone())))
            .collect();
        let resolved_legacy = resolve_effective_route_model_v2(
            &profile,
            None,
            &v2_lists,
            &RouteModelV2Options::default(),
        )
        .unwrap();
        let materialized = materialize_routing_policy(&profile).unwrap();
        let resolved_materialized = resolve_effective_route_model_v2(
            &profile,
            Some(&materialized),
            &v2_lists,
            &RouteModelV2Options::default(),
        )
        .unwrap();
        assert_eq!(resolved_legacy, resolved_materialized);
        validate_effective_targets_v2(&resolved_legacy.route_model).unwrap();

        let m = &resolved_legacy.route_model;
        assert_eq!(m.fallback_action, Some(RouteAction::Direct));
        assert_eq!(m.domain_strategy, Some(RouteDomainStrategy::IpOnDemand));
        assert!(m.fake_dns);
        assert_eq!(m.dns_servers, v1.dns_servers);
        assert_eq!(m.static_hosts, v1.static_hosts);
        assert_eq!(m.dns_policy, v1.dns_policy);
        // Built-ins follow RouteOrder; non-DNS managed lists trail in declaration order; DNS never enters rules.
        let targets: Vec<_> = m.rules.iter().map(|r| r.target).collect();
        let mut expected_targets: Vec<_> = expected_order
            .actions()
            .into_iter()
            .map(EffectiveTarget::from)
            .collect();
        expected_targets.extend([EffectiveTarget::Block, EffectiveTarget::Direct]);
        assert_eq!(targets, expected_targets, "order={raw_order:?}");
        assert!(m.rules.iter().all(|r| r.id != "managed:dns-list"));
        assert_eq!(
            m.rules[3].origin,
            EffectiveRouteOrigin::Managed {
                source_id: "m-block".into(),
                index: 3
            }
        );

        let compiled_v2 = compile_routes_v2(m).unwrap();
        assert_eq!(compiled_v2.xray_rules(), v1_xray, "order={raw_order:?}");
        // Each mixed built-in rule expands into adjacent Domain then IP arms sharing one logical ID.
        assert_eq!(compiled_v2.arms[0].arm, CompiledRouteArmKind::Domain);
        assert_eq!(compiled_v2.arms[1].arm, CompiledRouteArmKind::Ip);
        assert_eq!(
            compiled_v2.arms[0].logical_rule_id,
            compiled_v2.arms[1].logical_rule_id
        );
    }
}

#[test]
fn validate_effective_targets_v2_enforces_exact_target_and_size_bounds() {
    use crate::model::{
        EffectiveRouteOrigin, EffectiveRuleV2, EffectiveTarget, ROUTE_MODEL_V2_VERSION,
        RouteModelV2,
    };
    use crate::routing::{RoutingError, validate_effective_targets_v2};

    let make_model = |domains: Vec<String>| RouteModelV2 {
        version: ROUTE_MODEL_V2_VERSION,
        rules: vec![EffectiveRuleV2 {
            id: "r0".into(),
            target: EffectiveTarget::Block,
            domains,
            ips: vec![],
            origin: EffectiveRouteOrigin::Custom { index: 0 },
        }],
        dns_servers: vec![],
        static_hosts: BTreeMap::new(),
        fallback_action: Some(RouteAction::Proxy),
        domain_strategy: None,
        fake_dns: false,
        dns_policy: None,
    };

    let at_100k = make_model((0..100_000).map(|i| format!("full:{i}.a")).collect());
    validate_effective_targets_v2(&at_100k).unwrap();
    let over_100k = make_model((0..100_001).map(|i| format!("full:{i}.a")).collect());
    assert_eq!(
        validate_effective_targets_v2(&over_100k),
        Err(RoutingError::TooLarge)
    );

    // 8 MiB serialized ceiling triggered independently of the 100,000 target count cap.
    let pad = "a".repeat(440);
    let under_8mib = make_model((0..17_000).map(|i| format!("full:{i}.{pad}")).collect());
    validate_effective_targets_v2(&under_8mib).unwrap();
    let over_8mib = make_model((0..20_000).map(|i| format!("full:{i}.{pad}")).collect());
    assert_eq!(
        validate_effective_targets_v2(&over_8mib),
        Err(RoutingError::TooLarge)
    );
}

#[test]
fn v2_legacy_derivation_matches_v1_for_escaped_dotless_regexp_matchers() {
    use crate::compiler::{compile_routes, compile_routes_v2};
    use crate::policy::{RouteModelV2Options, resolve_effective_route_model_v2};

    let mut value = routing_profile();
    value["RouteOrder"] = json!("block-direct-proxy");
    value["DirectSites"] = json!(["dotless:", "dotless:\\d+", "dotless:app-[a-z]+\\d{1,3}"]);
    let RoutingImport::Add {
        profile,
        route_model: v1,
        ..
    } = decode_routing(&value.to_string()).unwrap()
    else {
        panic!("expected routing profile");
    };
    let v1_xray = compile_routes(&v1.rules, v1.fallback_action).unwrap();
    let v2 = resolve_effective_route_model_v2(
        &profile,
        None,
        &BTreeMap::new(),
        &RouteModelV2Options::default(),
    )
    .unwrap();
    assert_eq!(v2.route_model.rules[0].domains, v1.rules[0].domains);
    assert_eq!(
        compile_routes_v2(&v2.route_model).unwrap().xray_rules(),
        v1_xray
    );
}

#[test]
fn ffi_policy_fixed_server_roundtrip_v1_compat_and_closed_json_validation() {
    use crate::model::{
        DeviceClass, PolicyGroupRuntime, PolicyRoutingRuntime, PolicyServerTarget, PreferredIp,
    };
    use crate::policy::{PolicyGroupStrategy, ROUTING_POLICY_VERSION};

    let handle = FfiHandle::new();
    let vless = |tag: &str, host: &str, id: &str| {
        json!({
            "tag": tag,
            "protocol": "vless",
            "settings": {"address": host, "port": 443, "id": id, "encryption": "none"},
            "streamSettings": {"network": "raw", "security": "tls", "tlsSettings": {"serverName": host}}
        })
    };
    let primary_node = vless(
        "proxy",
        "primary.ffi.test",
        "00000000-0000-4000-8000-000000000001",
    );
    let fixed_node = vless(
        "fixed",
        "fixed.ffi.test",
        "00000000-0000-4000-8000-000000000002",
    );
    let v1_routes = json!({
        "rules": [{"action": "direct", "domains": ["full:local.test"], "ips": []}],
        "dnsServers": ["1.1.1.1"],
        "fallbackAction": "proxy"
    });
    let routes_v2 = json!({
        "version": 2,
        "rules": [{
            "id": "r-fixed",
            "target": {"kind": "server", "slot": 0},
            "domains": ["full:policy.ffi.test"],
            "ips": [],
            "origin": {"kind": "custom", "index": 0}
        }],
        "dnsServers": ["1.1.1.1"],
        "fallbackAction": "proxy"
    });
    let policy_routing = json!({
        "version": 1,
        "budgetClass": "desktop",
        "servers": [{
            "slot": 0,
            "server": fixed_node,
            "preferredIp": "ipv4",
            "dnsHosts": {"fixed.ffi.test": ["198.51.100.20"]}
        }]
    });

    // 1. Exact v1 backward compatibility when policy fields are absent (no policyVersion key).
    for (op, payload) in [
        (
            "compileProfile",
            json!({"profile": {"outbounds": [primary_node]}, "routes": v1_routes, "socksPort": 1080}),
        ),
        (
            "compileOutbound",
            json!({"outbound": primary_node, "routes": v1_routes, "socksPort": 1080}),
        ),
        (
            "compileHy2Uri",
            json!({
                "uri": "hy2://supersecret@hy2.ffi.test:443?sni=hy2.ffi.test",
                "authenticationRef": {"id": "profile.auth"},
                "routes": v1_routes,
                "socksPort": 1080
            }),
        ),
    ] {
        let req = json!({"schemaVersion": 1, "operation": op, "payload": payload});
        let (status, resp) = handle.request(req.to_string().as_bytes());
        assert_eq!(status, ELARNI_STATUS_OK, "v1 {op}");
        let body = resp.unwrap();
        assert_eq!(body["schemaVersion"], 1, "v1 {op}");
        assert!(
            body.get("policyVersion").is_none(),
            "v1 {op} must omit policyVersion"
        );
    }

    // 2. Policy fixed-server round-trip across compileProfile, compileOutbound, and compileHy2Uri.
    for (op, payload) in [
        (
            "compileProfile",
            json!({
                "policyVersion": 1,
                "profile": {"outbounds": [primary_node]},
                "routesV2": routes_v2,
                "socksPort": 1080,
                "runtime": {"policyRouting": policy_routing}
            }),
        ),
        (
            "compileOutbound",
            json!({
                "policyVersion": 1,
                "outbound": primary_node,
                "routesV2": routes_v2,
                "socksPort": 1080,
                "runtime": {"policyRouting": policy_routing}
            }),
        ),
        (
            "compileHy2Uri",
            json!({
                "policyVersion": 1,
                "uri": "hy2://supersecret@hy2.ffi.test:443?sni=hy2.ffi.test",
                "authenticationRef": {"id": "profile.auth"},
                "routesV2": routes_v2,
                "socksPort": 1080,
                "runtime": {"policyRouting": policy_routing}
            }),
        ),
    ] {
        let req = json!({"schemaVersion": 1, "operation": op, "payload": payload});
        let (status, resp) = handle.request(req.to_string().as_bytes());
        assert_eq!(status, ELARNI_STATUS_OK, "v2 {op}: {resp:?}");
        let body = resp.unwrap();
        assert_eq!(body["schemaVersion"], 1);
        assert_eq!(body["policyVersion"], 1);
        let cfg: Value = serde_json::from_str(body["configUtf8"].as_str().unwrap()).unwrap();
        let has_fixed = cfg["outbounds"].as_array().unwrap().iter().any(|o| {
            o["tag"]
                .as_str()
                .is_some_and(|t| t.starts_with("elarni-policy-fixed-"))
        });
        assert!(has_fixed, "v2 {op} must materialize PolicyFixed outbound");
    }

    // 3. Closed JSON validation: missing policyVersion, unsupported version, explicit null,
    // unknown field, duplicate keys (nested), mutual exclusion, and positional arrays.
    let invalid_cases = [
        // Missing policyVersion
        json!({
            "schemaVersion": 1, "operation": "compileProfile",
            "payload": {"profile": {"outbounds": [primary_node]}, "routesV2": routes_v2, "socksPort": 1080, "runtime": {"policyRouting": policy_routing}}
        })
        .to_string(),
        // Unknown field
        json!({
            "schemaVersion": 1, "operation": "compileProfile",
            "payload": {"policyVersion": 1, "extraField": true, "profile": {"outbounds": [primary_node]}, "routesV2": routes_v2, "socksPort": 1080, "runtime": {"policyRouting": policy_routing}}
        })
        .to_string(),
        // Explicit null on policyVersion / routesV2 / preferredIp
        json!({
            "schemaVersion": 1, "operation": "compileProfile",
            "payload": {"policyVersion": null, "profile": {"outbounds": [primary_node]}, "socksPort": 1080}
        })
        .to_string(),
        json!({
            "schemaVersion": 1, "operation": "compileProfile",
            "payload": {"policyVersion": 1, "profile": {"outbounds": [primary_node]}, "routesV2": null, "socksPort": 1080}
        })
        .to_string(),
        json!({
            "schemaVersion": 1, "operation": "compileProfile",
            "payload": {"policyVersion": 1, "profile": {"outbounds": [primary_node]}, "routesV2": routes_v2, "socksPort": 1080, "preferredIp": null, "runtime": {"policyRouting": policy_routing}}
        })
        .to_string(),
        json!({
            "schemaVersion": 1, "operation": "compileProfile",
            "payload": {"policyVersion": 1, "profile": {"outbounds": [primary_node]}, "routesV2": routes_v2, "socksPort": 1080, "runtime": {"policyRouting": {"version": 1, "budgetClass": "desktop", "servers": [{"slot": 0, "server": fixed_node, "preferredIp": null}]}}}
        })
        .to_string(),
        // routes + routesV2 mutually exclusive
        json!({
            "schemaVersion": 1, "operation": "compileOutbound",
            "payload": {"policyVersion": 1, "outbound": primary_node, "routes": v1_routes, "routesV2": routes_v2, "socksPort": 1080, "runtime": {"policyRouting": policy_routing}}
        })
        .to_string(),
        // policyRouting without routesV2
        json!({
            "schemaVersion": 1, "operation": "compileProfile",
            "payload": {"policyVersion": 1, "profile": {"outbounds": [primary_node]}, "routes": v1_routes, "socksPort": 1080, "runtime": {"policyRouting": policy_routing}}
        })
        .to_string(),
        // Nested duplicate JSON key inside server target
        format!(
            r#"{{"schemaVersion":1,"operation":"compileProfile","payload":{{"policyVersion":1,"profile":{{"outbounds":[{primary_node}]}},"routesV2":{routes_v2},"socksPort":1080,"runtime":{{"policyRouting":{{"version":1,"budgetClass":"desktop","servers":[{{"slot":0,"slot":0,"server":{fixed_node}}}]}}}}}}}}"#
        ),
        // Positional array for PolicyServerTarget
        json!({
            "schemaVersion": 1, "operation": "compileProfile",
            "payload": {"policyVersion": 1, "profile": {"outbounds": [primary_node]}, "routesV2": routes_v2, "socksPort": 1080, "runtime": {"policyRouting": {"version": 1, "budgetClass": "desktop", "servers": [[0, fixed_node, "ipv4", {}]]}}}
        })
        .to_string(),
    ];
    for raw in invalid_cases {
        let (status, resp) = handle.request(raw.as_bytes());
        assert_eq!(
            status, ELARNI_STATUS_INVALID_ARGUMENT,
            "expected invalid for {raw}"
        );
        assert_eq!(resp.unwrap()["code"], "policy_invalid", "raw={raw}");
    }

    // Unsupported version -> ELARNI_STATUS_UNSUPPORTED_VERSION with version bounds.
    let unsup = json!({
        "schemaVersion": 1,
        "operation": "compileProfile",
        "payload": {"policyVersion": 2, "profile": {"outbounds": [primary_node]}, "routesV2": routes_v2, "socksPort": 1080}
    });
    let (status, resp) = handle.request(unsup.to_string().as_bytes());
    assert_eq!(status, ELARNI_STATUS_UNSUPPORTED_VERSION);
    let body = resp.unwrap();
    assert_eq!(body["policyVersionMin"], 1);
    assert_eq!(body["policyVersionMax"], 1);

    // 4. Typed policy error codes round-trip cleanly.
    let mut chained = fixed_node.clone();
    chained["streamSettings"]["sockopt"] = json!({"dialerProxy": "hop"});
    let chained_req = json!({
        "schemaVersion": 1,
        "operation": "compileProfile",
        "payload": {
            "policyVersion": 1,
            "profile": {"outbounds": [primary_node]},
            "routesV2": routes_v2,
            "socksPort": 1080,
            "runtime": {"policyRouting": {"version": 1, "budgetClass": "desktop", "servers": [{"slot": 0, "server": chained}]}}
        }
    });
    let (status, resp) = handle.request(chained_req.to_string().as_bytes());
    assert_eq!(status, ELARNI_STATUS_COMPILE_ERROR);
    assert_eq!(resp.unwrap()["code"], "policy_target_chained");

    let group_req = json!({
        "schemaVersion": 1,
        "operation": "compileProfile",
        "payload": {
            "policyVersion": 1,
            "profile": {"outbounds": [primary_node]},
            "routesV2": {
                "version": 2,
                "rules": [{
                    "id": "r-grp",
                    "target": {"kind": "group", "slot": 0},
                    "domains": ["full:g.test"],
                    "ips": [],
                    "origin": {"kind": "custom", "index": 0}
                }],
                "dnsServers": ["1.1.1.1"],
                "fallbackAction": "proxy"
            },
            "socksPort": 1080,
            "runtime": {"policyRouting": {"version": 1, "budgetClass": "desktop", "servers": []}}
        }
    });
    let (status, resp) = handle.request(group_req.to_string().as_bytes());
    assert_eq!(status, ELARNI_STATUS_COMPILE_ERROR);
    assert_eq!(resp.unwrap()["code"], "policy_reference_missing");

    let missing_slot_req = json!({
        "schemaVersion": 1,
        "operation": "compileProfile",
        "payload": {
            "policyVersion": 1,
            "profile": {"outbounds": [primary_node]},
            "routesV2": routes_v2,
            "socksPort": 1080,
            "runtime": {"policyRouting": {"version": 1, "budgetClass": "desktop", "servers": []}}
        }
    });
    let (status, resp) = handle.request(missing_slot_req.to_string().as_bytes());
    assert_eq!(status, ELARNI_STATUS_COMPILE_ERROR);
    assert_eq!(resp.unwrap()["code"], "policy_reference_missing");

    let ambiguous_req = json!({
        "schemaVersion": 1,
        "operation": "compileProfile",
        "payload": {
            "policyVersion": 1,
            "profile": {"outbounds": [primary_node]},
            "routesV2": routes_v2,
            "socksPort": 1080,
            "runtime": {"policyRouting": {"version": 1, "budgetClass": "desktop", "servers": [{
                "slot": 0,
                "server": {"outbounds": [{"tag": "direct", "protocol": "freedom", "settings": {}}]}
            }]}}
        }
    });
    let (status, resp) = handle.request(ambiguous_req.to_string().as_bytes());
    assert_eq!(status, ELARNI_STATUS_COMPILE_ERROR);
    assert_eq!(resp.unwrap()["code"], "policy_target_ambiguous");

    let ios_rules: Vec<Value> = (0..9)
        .map(|i| {
            json!({
                "id": format!("r-{i}"),
                "target": {"kind": "server", "slot": i},
                "domains": [format!("full:ios-{i}.ffi.test")],
                "ips": [],
                "origin": {"kind": "custom", "index": i}
            })
        })
        .collect();
    let ios_servers: Vec<Value> = (0..9)
        .map(|i| {
            json!({
                "slot": i,
                "server": vless("s", &format!("s{i}.ffi.test"), "00000000-0000-4000-8000-000000000002")
            })
        })
        .collect();
    let budget_req = json!({
        "schemaVersion": 1,
        "operation": "compileProfile",
        "payload": {
            "policyVersion": 1,
            "profile": {"outbounds": [primary_node]},
            "routesV2": {"version": 2, "rules": ios_rules, "dnsServers": ["1.1.1.1"], "fallbackAction": "proxy"},
            "socksPort": 1080,
            "runtime": {"policyRouting": {"version": 1, "budgetClass": "ios", "servers": ios_servers}}
        }
    });
    let (status, resp) = handle.request(budget_req.to_string().as_bytes());
    assert_eq!(status, ELARNI_STATUS_COMPILE_ERROR);
    let body = resp.unwrap();
    assert_eq!(body["code"], "policy_budget_exceeded");
    assert_eq!(body["actual"], 9);
    assert_eq!(body["allowed"], 8);

    // 5. Redacted Debug output on PolicyServerTarget, PolicyGroupRuntime, PolicyRoutingRuntime.
    let secret_target = PolicyServerTarget {
        slot: 0,
        server: json!({"protocol": "vless", "settings": {"address": "secret-host.internal", "id": "SECRET-UUID-9999"}}),
        preferred_ip: Some(PreferredIp::Ipv4),
        dns_hosts: BTreeMap::from([("secret-host.internal".into(), vec!["198.51.100.77".into()])]),
    };
    let secret_rt = PolicyRoutingRuntime {
        version: ROUTING_POLICY_VERSION,
        revision: Some(42),
        budget_class: DeviceClass::Ios,
        servers: vec![secret_target.clone()],
        groups: vec![PolicyGroupRuntime {
            slot: 1,
            strategy: PolicyGroupStrategy::Fallback,
            members: vec![0],
            selected: Some(0),
        }],
    };
    let dbg_target = format!("{secret_target:?}");
    let dbg_rt = format!("{secret_rt:?}");
    for leaked in ["SECRET-UUID-9999", "secret-host.internal", "198.51.100.77"] {
        assert!(
            !dbg_target.contains(leaked),
            "leaked {leaked} in {dbg_target}"
        );
        assert!(!dbg_rt.contains(leaked), "leaked {leaked} in {dbg_rt}");
    }
}

#[test]
fn routing_presets_ffi_rejects_unknown_fields_and_invalid_payloads() {
    let handle = FfiHandle::new();
    for payload in [
        json!({"unknown": 1}),
        json!(null),
        json!([]),
        json!("text"),
        json!(42),
        json!(true),
    ] {
        let request =
            json!({"schemaVersion": 1, "operation": "routingPresets", "payload": payload});
        let (status, response) = handle.request(request.to_string().as_bytes());
        assert_eq!(status, ELARNI_STATUS_INVALID_ARGUMENT, "{payload}");
        assert_eq!(response.unwrap()["code"], "invalidPayload", "{payload}");
    }
}

#[test]
fn ffi_policy_strict_nested_json_typed_errors_and_ios_input_budget() {
    let handle = FfiHandle::new();
    let vless = |tag: &str, host: &str, id: &str| {
        json!({
            "tag": tag,
            "protocol": "vless",
            "settings": {"address": host, "port": 443, "id": id, "encryption": "none"},
            "streamSettings": {"network": "raw", "security": "tls", "tlsSettings": {"serverName": host}}
        })
    };
    let primary_node = vless(
        "proxy",
        "primary.strict.test",
        "00000000-0000-4000-8000-000000000001",
    );
    let fixed_node = vless(
        "fixed",
        "fixed.strict.test",
        "00000000-0000-4000-8000-000000000002",
    );
    let routes_v2 = json!({
        "version": 2,
        "rules": [{
            "id": "r0",
            "target": {"kind": "server", "slot": 0},
            "domains": ["full:strict.test"],
            "ips": [],
            "origin": {"kind": "custom", "index": 0}
        }],
        "dnsServers": ["1.1.1.1"],
        "fallbackAction": "proxy"
    });
    let policy_routing = json!({
        "version": 1,
        "budgetClass": "desktop",
        "servers": [{"slot": 0, "server": fixed_node}]
    });

    // Finding 5: Strict policy requests reject nested invalid shapes and explicit nulls.
    for bad_payload in [
        // runtime.inboundAuth positional array
        json!({
            "policyVersion": 1,
            "profile": {"outbounds": [primary_node]},
            "routesV2": routes_v2,
            "socksPort": 1080,
            "runtime": {"inboundAuth": ["user", "pass"], "policyRouting": policy_routing}
        }),
        // runtime.httpPort explicit null
        json!({
            "policyVersion": 1,
            "profile": {"outbounds": [primary_node]},
            "routesV2": routes_v2,
            "socksPort": 1080,
            "runtime": {"httpPort": null, "policyRouting": policy_routing}
        }),
        // runtime.failoverBudget explicit null
        json!({
            "policyVersion": 1,
            "profile": {"outbounds": [primary_node]},
            "routesV2": routes_v2,
            "socksPort": 1080,
            "runtime": {"failoverBudget": null, "policyRouting": policy_routing}
        }),
        // packetBackend externally-tagged enum object
        json!({
            "policyVersion": 1,
            "profile": {"outbounds": [primary_node]},
            "routesV2": routes_v2,
            "socksPort": 1080,
            "packetBackend": {"xrayTun": null},
            "runtime": {"policyRouting": policy_routing}
        }),
        // runtime.customDns explicit null
        json!({
            "policyVersion": 1,
            "profile": {"outbounds": [primary_node]},
            "routesV2": routes_v2,
            "socksPort": 1080,
            "runtime": {"customDns": null, "policyRouting": policy_routing}
        }),
        // routesV2.dnsPolicy.domesticDomains explicit null
        json!({
            "policyVersion": 1,
            "profile": {"outbounds": [primary_node]},
            "routesV2": {
                "version": 2,
                "rules": [],
                "dnsServers": ["1.1.1.1"],
                "dnsPolicy": {
                    "remote": {"address": "1.1.1.1"},
                    "domestic": {"address": "8.8.8.8"},
                    "domesticDomains": null
                }
            },
            "socksPort": 1080
        }),
    ] {
        let req =
            json!({"schemaVersion": 1, "operation": "compileProfile", "payload": bad_payload});
        let (status, resp) = handle.request(req.to_string().as_bytes());
        assert_eq!(
            status, ELARNI_STATUS_INVALID_ARGUMENT,
            "expected strict rejection for {bad_payload}"
        );
        assert_eq!(resp.unwrap()["code"], "policy_invalid");
    }

    // v1 non-policy compileProfile remains 100% backward-compatible with explicit nulls on optional fields.
    let v1_req = json!({
        "schemaVersion": 1,
        "operation": "compileProfile",
        "payload": {
            "profile": {"outbounds": [primary_node]},
            "routes": null,
            "preferredIp": null,
            "socksPort": 1080,
            "runtime": {"httpPort": null, "failoverBudget": null, "inboundAuth": null}
        }
    });
    let (status, resp) = handle.request(v1_req.to_string().as_bytes());
    assert_eq!(status, ELARNI_STATUS_OK, "v1 compat failed: {resp:?}");
    assert!(resp.unwrap().get("policyVersion").is_none());

    // Finding 6: 129 rules reports exact dimension "rules" (never "finalOutbounds").
    let rules_129: Vec<Value> = (0..129)
        .map(|i| {
            json!({
                "id": format!("r-{i}"),
                "target": {"kind": "block"},
                "domains": [format!("full:d{i}.strict.test")],
                "ips": [],
                "origin": {"kind": "custom", "index": i}
            })
        })
        .collect();
    let req_129 = json!({
        "schemaVersion": 1,
        "operation": "compileProfile",
        "payload": {
            "policyVersion": 1,
            "profile": {"outbounds": [primary_node]},
            "routesV2": {"version": 2, "rules": rules_129, "dnsServers": ["1.1.1.1"]},
            "socksPort": 1080
        }
    });
    let (status, resp) = handle.request(req_129.to_string().as_bytes());
    assert_eq!(status, ELARNI_STATUS_COMPILE_ERROR);
    let body = resp.unwrap();
    assert_eq!(body["code"], "policy_budget_exceeded");
    assert_eq!(body["dimension"], "rules");
    assert_eq!(body["actual"], 129);
    assert_eq!(body["allowed"], 128);

    // Finding 6: distinct typed codes & messages for unsupported protocol, missing client,
    // non-client first outbound, and malformed settings.
    let compile_target = |server: Value| {
        let req = json!({
            "schemaVersion": 1,
            "operation": "compileProfile",
            "payload": {
                "policyVersion": 1,
                "profile": {"outbounds": [primary_node]},
                "routesV2": routes_v2,
                "socksPort": 1080,
                "runtime": {"policyRouting": {"version": 1, "budgetClass": "desktop", "servers": [{"slot": 0, "server": server}]}}
            }
        });
        handle.request(req.to_string().as_bytes())
    };
    let (s_unsup, r_unsup) = compile_target(
        json!({"protocol": "anytls", "settings": {"address": "a.test", "port": 443}}),
    );
    assert_eq!(s_unsup, ELARNI_STATUS_COMPILE_ERROR);
    let r_unsup = r_unsup.unwrap();
    assert_eq!(r_unsup["code"], "policy_runtime_unsupported");
    assert!(
        r_unsup["error"]
            .as_str()
            .unwrap()
            .contains("unsupported client protocol")
    );

    let (s_missing, r_missing) = compile_target(json!({"outbounds": []}));
    assert_eq!(s_missing, ELARNI_STATUS_COMPILE_ERROR);
    let r_missing = r_missing.unwrap();
    assert_eq!(r_missing["code"], "policy_target_ambiguous");
    assert!(
        r_missing["error"]
            .as_str()
            .unwrap()
            .contains("no client outbound")
    );

    let (s_non_client, r_non_client) = compile_target(
        json!({"outbounds": [{"tag": "direct", "protocol": "freedom", "settings": {}}]}),
    );
    assert_eq!(s_non_client, ELARNI_STATUS_COMPILE_ERROR);
    let r_non_client = r_non_client.unwrap();
    assert_eq!(r_non_client["code"], "policy_target_ambiguous");
    assert!(
        r_non_client["error"]
            .as_str()
            .unwrap()
            .contains("unambiguous standalone client")
    );

    let (s_malformed, r_malformed) =
        compile_target(json!({"protocol": "vless", "settings": {"port": 443}}));
    assert_eq!(s_malformed, ELARNI_STATUS_COMPILE_ERROR);
    let r_malformed = r_malformed.unwrap();
    assert_eq!(r_malformed["code"], "policy_invalid");
    assert!(r_malformed["error"].as_str().unwrap().contains("malformed"));

    // Malformed Hysteria settings shapes must classify as `policy_invalid`, whereas an integer
    // unsupported version (e.g. version 1) classifies as `policy_runtime_unsupported`.
    for malformed_hy in [
        json!({"protocol": "hysteria", "settings": []}),
        json!({"protocol": "hysteria", "settings": null}),
        json!({"protocol": "hysteria", "settings": {"version": "2"}}),
        json!({"protocol": "hysteria", "settings": {}}),
    ] {
        let (status, body) = compile_target(malformed_hy.clone());
        assert_eq!(status, ELARNI_STATUS_COMPILE_ERROR, "case: {malformed_hy}");
        let body = body.unwrap();
        assert_eq!(body["code"], "policy_invalid", "case: {malformed_hy}");
    }
    let (s_hy_v1, r_hy_v1) = compile_target(json!({
        "protocol": "hysteria",
        "settings": {"version": 1, "address": "hy1.strict.test", "port": 443}
    }));
    assert_eq!(s_hy_v1, ELARNI_STATUS_COMPILE_ERROR);
    assert_eq!(r_hy_v1.unwrap()["code"], "policy_runtime_unsupported");

    // Finding 3 (FFI): 800,000-byte target transport path on iOS returns policy_budget_exceeded / inputBytes.
    let huge_req = json!({
        "schemaVersion": 1,
        "operation": "compileProfile",
        "payload": {
            "policyVersion": 1,
            "profile": {"outbounds": [primary_node]},
            "routesV2": routes_v2,
            "socksPort": 1080,
            "runtime": {
                "policyRouting": {
                    "version": 1,
                    "budgetClass": "ios",
                    "servers": [{
                        "slot": 0,
                        "server": {
                            "protocol": "vless",
                            "settings": {"address": "huge.strict.test", "port": 443, "id": "00000000-0000-4000-8000-000000000002", "encryption": "none"},
                            "streamSettings": {"network": "ws", "security": "tls", "wsSettings": {"path": format!("/{}", "x".repeat(800_000))}}
                        }
                    }]
                }
            }
        }
    });
    let (status, resp) = handle.request(huge_req.to_string().as_bytes());
    assert_eq!(status, ELARNI_STATUS_COMPILE_ERROR);
    let body = resp.unwrap();
    assert_eq!(body["code"], "policy_budget_exceeded");
    assert_eq!(body["dimension"], "inputBytes");
    assert_eq!(body["allowed"], 786_432);
}

#[test]
fn ffi_policy_group_manifest_roundtrip_budget_caps_and_v1_compat() {
    use crate::catalog::sha256_hex;
    use crate::policy_manifest::{PolicyBudgetReport, PolicyManifest};

    let handle = FfiHandle::new();
    let node = |tag: &str, host: &str, uuid: &str| {
        json!({
            "tag": tag,
            "protocol": "vless",
            "settings": {"address": host, "port": 443, "id": uuid, "encryption": "none"},
            "streamSettings": {"network": "tcp", "security": "tls", "tlsSettings": {"serverName": host}}
        })
    };
    let primary_node = node(
        "proxy",
        "primary.grp.ffi.test",
        "00000000-0000-4000-8000-000000000001",
    );
    let member_a = node(
        "a",
        "a.grp.ffi.test",
        "00000000-0000-4000-8000-000000000002",
    );
    let member_b = node(
        "b",
        "b.grp.ffi.test",
        "00000000-0000-4000-8000-000000000003",
    );
    let routes_v2 = json!({
        "version": 2,
        "rules": [
            {"id": "r-media", "target": {"kind": "group", "slot": 0}, "domains": ["geosite:youtube"], "ips": [], "origin": {"kind": "custom", "index": 0}},
            {"id": "r-empty", "target": {"kind": "group", "slot": 1}, "domains": ["full:repair.test"], "ips": [], "origin": {"kind": "custom", "index": 1}}
        ],
        "dnsServers": ["1.1.1.1"],
        "fallbackAction": "proxy",
        "domainStrategy": "IPIfNonMatch"
    });
    let policy_routing = json!({
        "version": 1,
        "revision": 42,
        "budgetClass": "ios",
        "servers": [
            {"slot": 0, "server": member_a},
            {"slot": 1, "server": member_b}
        ],
        "groups": [
            {"slot": 0, "strategy": "select", "members": [0, 1], "selected": 1},
            {"slot": 1, "strategy": "url-test", "members": []}
        ]
    });

    // 1. Round-trip across compileProfile, compileOutbound, and compileHy2Uri with manifest & budget.
    for (op, payload) in [
        (
            "compileProfile",
            json!({
                "policyVersion": 1,
                "profile": {"outbounds": [primary_node]},
                "routesV2": routes_v2,
                "socksPort": 1080,
                "runtime": {"policyRouting": policy_routing}
            }),
        ),
        (
            "compileOutbound",
            json!({
                "policyVersion": 1,
                "outbound": primary_node,
                "routesV2": routes_v2,
                "socksPort": 1080,
                "runtime": {"policyRouting": policy_routing}
            }),
        ),
        (
            "compileHy2Uri",
            json!({
                "policyVersion": 1,
                "uri": "hy2://supersecret@hy2.grp.ffi.test:443?sni=hy2.grp.ffi.test",
                "authenticationRef": {"id": "profile.auth"},
                "routesV2": routes_v2,
                "socksPort": 1080,
                "runtime": {"policyRouting": policy_routing}
            }),
        ),
    ] {
        let req = json!({"schemaVersion": 1, "operation": op, "payload": payload});
        let (status, resp) = handle.request(req.to_string().as_bytes());
        assert_eq!(status, ELARNI_STATUS_OK, "{op}: {resp:?}");
        let body = resp.unwrap();
        assert_eq!(body["policyVersion"], 1);
        let cfg_utf8 = body["configUtf8"].as_str().unwrap();
        let manifest_raw = serde_json::to_vec(&body["policyManifest"]).unwrap();
        let manifest = PolicyManifest::from_json_bytes(&manifest_raw).expect("decode manifest");
        manifest
            .validate_against_config(cfg_utf8.as_bytes())
            .expect("validate manifest against FFI configUtf8");
        assert_eq!(manifest.revision, 42);
        assert_eq!(manifest.config_digest, sha256_hex(cfg_utf8.as_bytes()));
        assert_eq!(manifest.groups.len(), 2);
        assert_eq!(manifest.groups[0].selected, Some(1));
        assert_eq!(manifest.groups[1].members.len(), 0);
        assert_eq!(manifest.groups[1].selected, None);
        let budget: PolicyBudgetReport =
            serde_json::from_value(body["budget"].clone()).expect("decode budget");
        assert_eq!(budget.config_bytes, cfg_utf8.len() as u64);
        assert_eq!(budget.policy_servers, 2);
        assert_eq!(budget.policy_groups, 2);
    }

    // 2. v1 request omits policyVersion, policyManifest, and budget completely.
    let v1_req = json!({
        "schemaVersion": 1,
        "operation": "compileProfile",
        "payload": {
            "profile": {"outbounds": [primary_node]},
            "routes": {"rules": [], "dnsServers": ["1.1.1.1"], "fallbackAction": "proxy"},
            "socksPort": 1080
        }
    });
    let (status, resp) = handle.request(v1_req.to_string().as_bytes());
    assert_eq!(status, ELARNI_STATUS_OK);
    let body = resp.unwrap();
    assert!(body.get("policyVersion").is_none());
    assert!(body.get("policyManifest").is_none());
    assert!(body.get("budget").is_none());

    // 3. Closed JSON errors (null revision / null selected / unknown group field) & typed budget error.
    for bad_pr in [
        json!({"version": 1, "revision": null, "budgetClass": "ios", "servers": [], "groups": []}),
        json!({"version": 1, "budgetClass": "ios", "servers": [], "groups": [{"slot": 0, "strategy": "select", "members": [], "selected": null}]}),
        json!({"version": 1, "budgetClass": "ios", "servers": [], "groups": [{"slot": 0, "strategy": "select", "members": [], "extra": 1}]}),
    ] {
        let req = json!({
            "schemaVersion": 1,
            "operation": "compileProfile",
            "payload": {
                "policyVersion": 1,
                "profile": {"outbounds": [primary_node]},
                "routesV2": routes_v2,
                "socksPort": 1080,
                "runtime": {"policyRouting": bad_pr}
            }
        });
        let (st, rep) = handle.request(req.to_string().as_bytes());
        assert_eq!(st, ELARNI_STATUS_INVALID_ARGUMENT);
        assert_eq!(rep.unwrap()["code"], "policy_invalid");
    }

    let over_groups_rules: Vec<Value> = (0..5)
        .map(|i| {
            json!({
                "id": format!("r{i}"),
                "target": {"kind": "group", "slot": i},
                "domains": [format!("full:g{i}.test")],
                "ips": [],
                "origin": {"kind": "custom", "index": i}
            })
        })
        .collect();
    let over_groups: Vec<Value> = (0..5)
        .map(|i| json!({"slot": i, "strategy": "fallback", "members": []}))
        .collect();
    let over_req = json!({
        "schemaVersion": 1,
        "operation": "compileProfile",
        "payload": {
            "policyVersion": 1,
            "profile": {"outbounds": [primary_node]},
            "routesV2": {"version": 2, "rules": over_groups_rules, "dnsServers": ["1.1.1.1"], "fallbackAction": "proxy"},
            "socksPort": 1080,
            "runtime": {"policyRouting": {"version": 1, "budgetClass": "ios", "servers": [], "groups": over_groups}}
        }
    });
    let (st, rep) = handle.request(over_req.to_string().as_bytes());
    assert_eq!(st, ELARNI_STATUS_COMPILE_ERROR);
    let body = rep.unwrap();
    assert_eq!(body["code"], "policy_budget_exceeded");
    assert_eq!(body["dimension"], "reachablePolicyGroups");
    assert_eq!(body["actual"], 5);
    assert_eq!(body["allowed"], 4);

    // 4. FFI pinning: transitive freedom -> dialerProxy -> client yields requiresDefaultProxy: true,
    // while unchained freedom yields requiresDefaultProxy: false.
    let v2_proxy_only = json!({
        "version": 2,
        "rules": [],
        "dnsServers": ["1.1.1.1"],
        "fallbackAction": "proxy"
    });
    let chain_req = json!({
        "schemaVersion": 1,
        "operation": "compileProfile",
        "payload": {
            "policyVersion": 1,
            "profile": {
                "outbounds": [
                    {
                        "tag": "f0",
                        "protocol": "freedom",
                        "settings": {},
                        "streamSettings": {"sockopt": {"dialerProxy": "proxy"}}
                    },
                    primary_node
                ]
            },
            "routesV2": v2_proxy_only,
            "socksPort": 1080
        }
    });
    let (st, rep) = handle.request(chain_req.to_string().as_bytes());
    assert_eq!(st, ELARNI_STATUS_OK);
    assert_eq!(rep.unwrap()["policyManifest"]["requiresDefaultProxy"], true);

    let unchained_req = json!({
        "schemaVersion": 1,
        "operation": "compileProfile",
        "payload": {
            "policyVersion": 1,
            "profile": {
                "outbounds": [
                    {"tag": "f0", "protocol": "freedom", "settings": {}},
                    primary_node
                ]
            },
            "routesV2": v2_proxy_only,
            "socksPort": 1080
        }
    });
    let (st, rep) = handle.request(unchained_req.to_string().as_bytes());
    assert_eq!(st, ELARNI_STATUS_OK);
    assert_eq!(
        rep.unwrap()["policyManifest"]["requiresDefaultProxy"],
        false
    );

    // 5. FFI pinning: provider dns.hosts with σ.test + ς.test or non-ASCII-folds-to-ASCII keys
    // fails closed so FFI never emits JSON that Go's strict decoder rejects.
    for bad_hosts in [
        json!({"σ.test": "1.1.1.1", "ς.test": "2.2.2.2"}),
        json!({"ſ.test": "1.1.1.1"}),
        json!({"K.test": "1.1.1.1"}),
        json!({"İ.test": "1.1.1.1"}),
    ] {
        let bad_hosts_req = json!({
            "schemaVersion": 1,
            "operation": "compileProfile",
            "payload": {
                "policyVersion": 1,
                "profile": {
                    "outbounds": [primary_node],
                    "dns": {"hosts": bad_hosts}
                },
                "routesV2": v2_proxy_only,
                "socksPort": 1080
            }
        });
        let (st, rep) = handle.request(bad_hosts_req.to_string().as_bytes());
        assert!(matches!(
            st,
            ELARNI_STATUS_INVALID_ARGUMENT | ELARNI_STATUS_COMPILE_ERROR
        ));
        assert_eq!(rep.unwrap()["code"], "policy_invalid");
    }
}

#[test]
fn ffi_compile_profile_recovery_rule_set_composition_and_v1_compat() {
    use crate::policy_manifest::PolicyManifest;

    let handle = FfiHandle::new();
    let vless = |tag: &str, host: &str, id: &str| {
        json!({
            "tag": tag,
            "protocol": "vless",
            "settings": {"address": host, "port": 443, "id": id, "encryption": "none"},
            "streamSettings": {"network": "raw", "security": "tls", "tlsSettings": {"serverName": host}}
        })
    };
    let primary = vless(
        "proxy",
        "a.pr10.test",
        "00000000-0000-4000-8000-000000000001",
    );
    let backup_same = vless("b0", "b0.pr10.test", "00000000-0000-4000-8000-000000000002");
    let backup_distinct = vless("b1", "b1.pr10.test", "00000000-0000-4000-8000-000000000003");
    let backup_missing_grp = vless("b2", "b2.pr10.test", "00000000-0000-4000-8000-000000000004");
    let member_0 = vless("m0", "m0.pr10.test", "00000000-0000-4000-8000-000000000010");
    let fixed_a = primary.clone();

    let routes_v2 = json!({
        "version": 2,
        "rules": [
            {
                "id": "r-grp",
                "target": {"kind": "group", "slot": 0},
                "domains": ["domain:media.pr10.test"],
                "ips": [],
                "origin": {"kind": "custom", "index": 0}
            },
            {
                "id": "r-fixed-a",
                "target": {"kind": "server", "slot": 1},
                "domains": ["full:pinned-a.pr10.test"],
                "ips": [],
                "origin": {"kind": "custom", "index": 1}
            }
        ],
        "dnsServers": ["1.1.1.1"],
        "fallbackAction": "proxy"
    });
    let distinct_routes_v2 = json!({
        "version": 2,
        "rules": [
            {
                "id": "r-grp",
                "target": {"kind": "group", "slot": 0},
                "domains": ["domain:media.pr10.test"],
                "ips": [],
                "origin": {"kind": "custom", "index": 0}
            },
            {
                "id": "r-fixed-a",
                "target": {"kind": "server", "slot": 1},
                "domains": ["full:pinned-a.pr10.test"],
                "ips": [],
                "origin": {"kind": "custom", "index": 1}
            },
            {
                "id": "r-direct",
                "target": {"kind": "direct"},
                "domains": ["full:backup-direct.pr10.test"],
                "ips": [],
                "origin": {"kind": "custom", "index": 2}
            }
        ],
        "dnsServers": ["9.9.9.9"],
        "fallbackAction": "proxy"
    });
    let missing_group_routes_v2 = json!({
        "version": 2,
        "rules": [{
            "id": "r-only-fixed",
            "target": {"kind": "server", "slot": 1},
            "domains": ["full:pinned-a.pr10.test"],
            "ips": [],
            "origin": {"kind": "custom", "index": 0}
        }],
        "dnsServers": ["9.9.9.9"],
        "fallbackAction": "proxy"
    });

    // 1. Full FFI round-trip: compileProfile with policy groups, fixed target on primary A, and
    //    mixed Recovery candidates (sameRoutes: true w/ IPv6, sameRoutes: false compatible v2,
    //    sameRoutes: false missing required group).
    let req = json!({
        "schemaVersion": 1,
        "operation": "compileProfile",
        "payload": {
            "policyVersion": 1,
            "profile": {"outbounds": [primary]},
            "routesV2": routes_v2,
            "socksPort": 1080,
            "preferredIp": "ipv4",
            "runtime": {
                "policyRouting": {
                    "version": 1,
                    "revision": 7,
                    "budgetClass": "desktop",
                    "servers": [
                        {"slot": 0, "server": member_0},
                        {"slot": 1, "server": fixed_a}
                    ],
                    "groups": [{
                        "slot": 0,
                        "strategy": "select",
                        "members": [0],
                        "selected": 0
                    }]
                },
                "failoverCandidates": [
                    {
                        "server": backup_same,
                        "sameRoutes": true,
                        "preferredIp": "ipv6",
                        "sameGeofiles": true
                    },
                    {
                        "server": backup_distinct,
                        "routesV2": distinct_routes_v2,
                        "sameRoutes": false,
                        "sameGeofiles": true
                    },
                    {
                        "server": backup_missing_grp,
                        "routesV2": missing_group_routes_v2,
                        "sameRoutes": false,
                        "sameGeofiles": true
                    }
                ]
            }
        }
    });
    let (status, resp) = handle.request(req.to_string().as_bytes());
    assert_eq!(status, ELARNI_STATUS_OK, "{resp:?}");
    let body = resp.unwrap();
    assert_eq!(body["policyVersion"], 1);
    assert_eq!(
        body["failoverLeftOut"],
        json!([{"candidate": 2, "reason": "policy"}])
    );
    let members = body["failover"]["members"].as_array().unwrap();
    assert_eq!(members.len(), 3);
    assert_eq!(members[1]["candidate"], 0);
    assert_eq!(members[1]["set"], "elarni-rules-1");
    assert_eq!(members[2]["candidate"], 1);
    assert_eq!(members[2]["set"], "elarni-rules-2");

    let config_utf8 = body["configUtf8"].as_str().unwrap();
    let manifest_bytes = serde_json::to_vec(&body["policyManifest"]).unwrap();
    let manifest = PolicyManifest::from_json_bytes(&manifest_bytes).expect("parse manifest");
    assert_eq!(
        manifest.required_rule_sets,
        vec!["elarni-rules-1", "elarni-rules-2"]
    );
    assert_eq!(
        manifest.config_digest,
        crate::catalog::sha256_hex(config_utf8.as_bytes())
    );
    manifest
        .validate_against_config(config_utf8.as_bytes())
        .expect("FFI manifest must validate against exact configUtf8 bytes");
    assert_eq!(body["budget"]["policyGroups"], 1);
    assert_eq!(body["budget"]["policyServers"], 2);
    assert_eq!(body["budget"]["configBytes"], config_utf8.len() as u64);

    // 2. Strict JSON enforcement on candidate `routesV2`: missing policyVersion, unsupported
    //    routesV2 version, and duplicate keys inside candidate `routesV2` fail closed.
    let no_policy_ver = json!({
        "schemaVersion": 1,
        "operation": "compileProfile",
        "payload": {
            "profile": {"outbounds": [primary]},
            "socksPort": 1080,
            "runtime": {
                "failoverCandidates": [{
                    "server": backup_same,
                    "routesV2": distinct_routes_v2
                }]
            }
        }
    });
    let (st, rep) = handle.request(no_policy_ver.to_string().as_bytes());
    assert_eq!(st, ELARNI_STATUS_INVALID_ARGUMENT);
    assert_eq!(rep.unwrap()["code"], "policy_invalid");

    let bad_cand_ver = json!({
        "schemaVersion": 1,
        "operation": "compileProfile",
        "payload": {
            "policyVersion": 1,
            "profile": {"outbounds": [primary]},
            "routesV2": routes_v2,
            "socksPort": 1080,
            "runtime": {
                "failoverCandidates": [{
                    "server": backup_same,
                    "routesV2": {"version": 99, "rules": []}
                }]
            }
        }
    });
    let (st, rep) = handle.request(bad_cand_ver.to_string().as_bytes());
    assert_eq!(st, ELARNI_STATUS_UNSUPPORTED_VERSION);
    assert_eq!(rep.unwrap()["policyVersionMax"], 1);

    let dup_cand_v2 = format!(
        r#"{{"schemaVersion":1,"operation":"compileProfile","payload":{{"policyVersion":1,"profile":{{"outbounds":[{primary}]}},"routesV2":{routes_v2},"socksPort":1080,"runtime":{{"failoverCandidates":[{{"server":{backup_same},"routesV2":{{"version":2,"version":2,"rules":[]}}}}]}}}}}}"#
    );
    let (st, rep) = handle.request(dup_cand_v2.as_bytes());
    assert_eq!(st, ELARNI_STATUS_INVALID_ARGUMENT);
    assert_eq!(rep.unwrap()["code"], "policy_invalid");

    // 3. v1 compileProfile with failoverCandidates preserves exact legacy response shape.
    let v1_req = json!({
        "schemaVersion": 1,
        "operation": "compileProfile",
        "payload": {
            "profile": {"outbounds": [primary]},
            "routes": {
                "rules": [{"action": "direct", "domains": ["full:one.test"], "ips": []}],
                "dnsServers": ["1.1.1.1"],
                "fallbackAction": "proxy"
            },
            "socksPort": 1080,
            "runtime": {
                "failoverCandidates": [{
                    "server": backup_same,
                    "sameRoutes": true,
                    "preferredIp": "ipv6"
                }]
            }
        }
    });
    let (st, rep) = handle.request(v1_req.to_string().as_bytes());
    assert_eq!(st, ELARNI_STATUS_OK, "{rep:?}");
    let v1_body = rep.unwrap();
    assert!(v1_body.get("policyVersion").is_none());
    assert!(v1_body.get("policyManifest").is_none());
    assert!(v1_body.get("budget").is_none());
    assert_eq!(v1_body["failoverLeftOut"], json!([]));
    assert_eq!(v1_body["failover"]["members"][1]["set"], "elarni-rules-1");
}

#[test]
fn ffi_profile_endpoints_and_prepare_config_f2_f3_roundtrip_and_v1_compat() {
    use crate::policy_manifest::PolicyManifest;

    let handle = FfiHandle::new();
    let vless = |tag: &str, host: &str, id: &str| {
        json!({
            "tag": tag,
            "protocol": "vless",
            "settings": {"address": host, "port": 443, "id": id, "encryption": "none"},
            "streamSettings": {"network": "raw", "security": "tls", "tlsSettings": {"serverName": host}}
        })
    };
    let primary = vless(
        "main-a",
        "a.ffi.test",
        "00000000-0000-4000-8000-000000000081",
    );
    let fixed_srv = vless(
        "fixed-b",
        "fixed.ffi.test",
        "00000000-0000-4000-8000-000000000082",
    );
    let grp_srv = vless(
        "grp-c",
        "grp.ffi.test",
        "00000000-0000-4000-8000-000000000083",
    );
    let rec_srv = vless(
        "rec-r",
        "rec.ffi.test",
        "00000000-0000-4000-8000-000000000084",
    );

    // 1. Compile v2 profile with fixed server, select group, and Recovery rule-set candidate.
    let compile_req = json!({
        "schemaVersion": 1,
        "operation": "compileProfile",
        "payload": {
            "policyVersion": 1,
            "profile": {"outbounds": [primary.clone()]},
            "routesV2": {
                "version": 2,
                "rules": [
                    {
                        "id": "r-fixed",
                        "target": {"kind": "server", "slot": 0},
                        "domains": ["full:office.ffi.test"],
                        "ips": [],
                        "origin": {"kind": "custom", "index": 0}
                    },
                    {
                        "id": "r-grp",
                        "target": {"kind": "group", "slot": 0},
                        "domains": ["full:media.ffi.test"],
                        "ips": [],
                        "origin": {"kind": "custom", "index": 1}
                    }
                ],
                "dnsServers": ["1.1.1.1"],
                "fallbackAction": "proxy"
            },
            "socksPort": 1080,
            "runtime": {
                "policyRouting": {
                    "version": 1,
                    "budgetClass": "desktop",
                    "revision": 77,
                    "servers": [
                        {"slot": 0, "server": fixed_srv},
                        {"slot": 1, "server": grp_srv}
                    ],
                    "groups": [{
                        "slot": 0,
                        "strategy": "select",
                        "members": [1],
                        "selected": 0
                    }]
                },
                "failoverCandidates": [{
                    "server": rec_srv,
                    "sameRoutes": true,
                    "preferredIp": "ipv6",
                    "sameGeofiles": true
                }]
            }
        }
    });
    let (st, rep) = handle.request(compile_req.to_string().as_bytes());
    assert_eq!(st, ELARNI_STATUS_OK, "{rep:?}");
    let compiled = rep.unwrap();
    let config_utf8 = compiled["configUtf8"].as_str().unwrap().to_owned();
    let manifest_val = compiled["policyManifest"].clone();
    let failover_val = compiled["failover"].clone();
    let rec_tag = failover_val["members"][1]["tag"]
        .as_str()
        .unwrap()
        .to_owned();

    // 2. profileEndpoints with configUtf8 + policyManifest + failover returns ownership & slots.
    let ep_req = json!({
        "schemaVersion": 1,
        "operation": "profileEndpoints",
        "payload": {
            "configUtf8": config_utf8,
            "policyManifest": manifest_val,
            "failover": failover_val
        }
    });
    let (st, rep) = handle.request(ep_req.to_string().as_bytes());
    assert_eq!(st, ELARNI_STATUS_OK, "{rep:?}");
    let ep_body = rep.unwrap();
    let eps = ep_body["endpoints"].as_array().unwrap();
    let find_ep = |host: &str| eps.iter().find(|e| e["host"] == host).unwrap();
    assert_eq!(find_ep("a.ffi.test")["ownerKind"], "defaultPrimary");
    assert_eq!(find_ep("a.ffi.test")["outboundTag"], "main-a");
    assert_eq!(find_ep("fixed.ffi.test")["ownerKind"], "policyFixed");
    assert_eq!(find_ep("rec.ffi.test")["ownerKind"], "recovery");
    assert_eq!(find_ep("grp.ffi.test")["ownerKind"], "policyGroup");
    assert_eq!(find_ep("grp.ffi.test")["groupSlots"], json!([0]));
    assert_eq!(
        find_ep("grp.ffi.test")["memberSlots"],
        json!([{"group": 0, "member": 0}])
    );

    // 3. Invalid / tampered manifest or unsupported version fails strictly on profileEndpoints.
    let mut bad_digest = manifest_val.clone();
    bad_digest["configDigest"] = json!("f".repeat(64));
    let (st, rep) = handle.request(
        json!({
            "schemaVersion": 1,
            "operation": "profileEndpoints",
            "payload": {"configUtf8": config_utf8, "policyManifest": bad_digest}
        })
        .to_string()
        .as_bytes(),
    );
    assert_eq!(st, ELARNI_STATUS_INVALID_ARGUMENT);
    assert_eq!(rep.unwrap()["code"], "policy_invalid");

    let mut bad_ver = manifest_val.clone();
    bad_ver["version"] = json!(9);
    let (st, rep) = handle.request(
        json!({
            "schemaVersion": 1,
            "operation": "profileEndpoints",
            "payload": {"configUtf8": config_utf8, "policyManifest": bad_ver}
        })
        .to_string()
        .as_bytes(),
    );
    assert_eq!(st, ELARNI_STATUS_UNSUPPORTED_VERSION);
    assert_eq!(rep.unwrap()["policyVersionMax"], 1);

    let dup_manifest_req = format!(
        r#"{{"schemaVersion":1,"operation":"prepareConfig","payload":{{"configUtf8":{},"policyManifest":{{"version":1,"version":1}}}}}}"#,
        serde_json::to_string(&config_utf8).unwrap()
    );
    let (st, rep) = handle.request(dup_manifest_req.as_bytes());
    assert_eq!(st, ELARNI_STATUS_INVALID_ARGUMENT);
    assert_eq!(rep.unwrap()["code"], "policy_invalid");

    // 4. prepareConfig: healthy A + failed group member -> closes group 0, returns valid manifest + digest D1.
    let prep1_req = json!({
        "schemaVersion": 1,
        "operation": "prepareConfig",
        "payload": {
            "configUtf8": config_utf8,
            "policyManifest": manifest_val,
            "failover": failover_val,
            "resolved": {
                "a.ffi.test": "198.51.100.1",
                "fixed.ffi.test": "198.51.100.2",
                "rec.ffi.test": "2001:db8::4"
            },
            "unavailable": ["grp.ffi.test"],
            "pin": true
        }
    });
    let (st, rep) = handle.request(prep1_req.to_string().as_bytes());
    assert_eq!(st, ELARNI_STATUS_OK, "{rep:?}");
    let p1 = rep.unwrap();
    let p1_utf8 = p1["configUtf8"].as_str().unwrap();
    assert!(
        p1.get("config").is_none(),
        "policy prepareConfig must not duplicate config alongside configUtf8"
    );
    let m1 = PolicyManifest::from_json_bytes(&serde_json::to_vec(&p1["policyManifest"]).unwrap())
        .expect("decode re-prepared manifest 1");
    assert_eq!(
        m1.config_digest,
        crate::catalog::sha256_hex(p1_utf8.as_bytes())
    );
    m1.validate_against_config(p1_utf8.as_bytes())
        .expect("valid manifest 1");
    assert!(!m1.groups[0].members[0].prepared);
    assert_eq!(m1.groups[0].selected, None);
    assert_eq!(p1["closedGroups"], json!([0]));
    assert_eq!(p1["readiness"]["defaultReady"], true);
    assert_eq!(p1["readiness"]["primaryUsable"], true);
    assert_eq!(p1["readiness"]["preparedPolicyGroups"], 0);
    let d1 = p1["preparationDigest"].as_str().unwrap().to_owned();

    // 5. Re-prepare original immutable configUtf8 with grp.ffi.test recovered to 198.51.100.1
    //    (same address union as p1!) -> restores group 0 and yields distinct preparationDigest D2 != D1.
    let prep2_req = json!({
        "schemaVersion": 1,
        "operation": "prepareConfig",
        "payload": {
            "configUtf8": config_utf8,
            "policyManifest": manifest_val,
            "failover": failover_val,
            "resolved": {
                "a.ffi.test": "198.51.100.1",
                "fixed.ffi.test": "198.51.100.2",
                "grp.ffi.test": "198.51.100.1",
                "rec.ffi.test": "2001:db8::4"
            },
            "unavailable": [],
            "pin": true
        }
    });
    let (st, rep) = handle.request(prep2_req.to_string().as_bytes());
    assert_eq!(st, ELARNI_STATUS_OK, "{rep:?}");
    let p2 = rep.unwrap();
    let p2_utf8 = p2["configUtf8"].as_str().unwrap();
    let m2 = PolicyManifest::from_json_bytes(&serde_json::to_vec(&p2["policyManifest"]).unwrap())
        .expect("decode re-prepared manifest 2");
    m2.validate_against_config(p2_utf8.as_bytes())
        .expect("valid manifest 2");
    assert!(m2.groups[0].members[0].prepared);
    assert_eq!(m2.groups[0].selected, Some(0));
    assert_eq!(p2["closedGroups"], json!([]));
    assert_eq!(p2["readiness"]["preparedPolicyGroups"], 1);
    let d2 = p2["preparationDigest"].as_str().unwrap().to_owned();
    assert_ne!(d1, d2);

    // 6. Primary A fails + compatible Recovery backup R survives -> succeeds with recoveryRequired=true.
    let prep_rec_req = json!({
        "schemaVersion": 1,
        "operation": "prepareConfig",
        "payload": {
            "configUtf8": config_utf8,
            "policyManifest": manifest_val,
            "failover": failover_val,
            "resolved": {
                "fixed.ffi.test": "198.51.100.2",
                "grp.ffi.test": "198.51.100.3",
                "rec.ffi.test": "2001:db8::4"
            },
            "unavailable": ["a.ffi.test"],
            "pin": true
        }
    });
    let (st, rep) = handle.request(prep_rec_req.to_string().as_bytes());
    assert_eq!(st, ELARNI_STATUS_OK, "{rep:?}");
    let pr = rep.unwrap();
    assert_eq!(pr["readiness"]["defaultReady"], true);
    assert_eq!(pr["readiness"]["primaryUsable"], false);
    assert_eq!(pr["readiness"]["recoveryRequired"], true);
    assert_eq!(pr["readiness"]["usableRecoveryTags"], json!([rec_tag]));
    let mr = PolicyManifest::from_json_bytes(&serde_json::to_vec(&pr["policyManifest"]).unwrap())
        .expect("decode recovery manifest");
    mr.validate_against_config(pr["configUtf8"].as_str().unwrap().as_bytes())
        .expect("valid recovery manifest");

    // 7. Primary A AND Recovery R both fail while fixed + group are healthy -> fails closed!
    let prep_fail_req = json!({
        "schemaVersion": 1,
        "operation": "prepareConfig",
        "payload": {
            "configUtf8": config_utf8,
            "policyManifest": manifest_val,
            "failover": failover_val,
            "resolved": {
                "fixed.ffi.test": "198.51.100.2",
                "grp.ffi.test": "198.51.100.3"
            },
            "unavailable": ["a.ffi.test", "rec.ffi.test"],
            "pin": true
        }
    });
    let (st, rep) = handle.request(prep_fail_req.to_string().as_bytes());
    assert_eq!(st, ELARNI_STATUS_COMPILE_ERROR);
    let pf = rep.unwrap();
    assert_eq!(pf["code"], "connection_failed");
    assert_eq!(pf["readiness"]["defaultReady"], false);
    assert_eq!(pf["readiness"]["requiresDefaultProxy"], true);
    assert_eq!(pf["readiness"]["primaryUsable"], false);
    assert!(pf["preparationDigest"].is_string());

    // 8. Legacy v1 prepareConfig without policyManifest remains 100% backward compatible.
    let v1_prep = json!({
        "schemaVersion": 1,
        "operation": "prepareConfig",
        "payload": {
            "config": {"outbounds": [primary]},
            "resolved": {"a.ffi.test": "198.51.100.9"},
            "unavailable": [],
            "pin": true
        }
    });
    let (st, rep) = handle.request(v1_prep.to_string().as_bytes());
    assert_eq!(st, ELARNI_STATUS_OK, "{rep:?}");
    let v1_body = rep.unwrap();
    assert_eq!(v1_body["schemaVersion"], 1);
    assert_eq!(
        v1_body["config"]["outbounds"][0]["settings"]["address"],
        "198.51.100.9"
    );
    assert!(v1_body.get("policyManifest").is_none());
    assert!(v1_body.get("configUtf8").is_none());
    assert_eq!(v1_body["readiness"]["defaultReady"], true);
    assert_eq!(v1_body["readiness"]["primaryUsable"], true);
    assert!(v1_body["preparationDigest"].is_string());
}

#[test]
fn ffi_pr11_round1_regressions_recovery_auth_default_route_direct_precedence_bogus_ip_and_large_config()
 {
    use crate::policy_manifest::PolicyManifest;

    let handle = FfiHandle::new();
    let vless = |tag: &str, host: &str, id: &str| {
        json!({
            "tag": tag,
            "protocol": "vless",
            "settings": {
                "address": host,
                "port": 443,
                "id": id,
                "encryption": "none"
            },
            "streamSettings": {
                "network": "raw",
                "security": "tls",
                "tlsSettings": {"serverName": host}
            }
        })
    };

    // 1. P1 — Unapproved provider outbound named `elarni-failover-deadbeef` must NEVER be promoted
    //    to Recovery, even when primary A and approved Recovery R both fail.
    let spoofed_tag = "elarni-failover-deadbeef";
    let compile_f1 = json!({
        "schemaVersion": 1,
        "operation": "compileProfile",
        "payload": {
            "profile": {
                "outbounds": [
                    vless("main-a", "a.r1f1.test", "10000000-0000-4000-8000-000000000001"),
                    vless(spoofed_tag, "spoof.r1f1.test", "10000000-0000-4000-8000-000000000002")
                ]
            },
            "socksPort": 1080,
            "runtime": {
                "failoverServers": [
                    vless("rec-r", "r.r1f1.test", "10000000-0000-4000-8000-000000000003")
                ]
            }
        }
    });
    let (st, rep) = handle.request(compile_f1.to_string().as_bytes());
    assert_eq!(st, ELARNI_STATUS_OK, "{rep:?}");
    let c1 = rep.unwrap();
    let cfg1_utf8 = c1["configUtf8"].as_str().unwrap().to_owned();
    let failover1 = c1["failover"].clone();
    let fb_tag = failover1["balancer"].as_str().unwrap();
    assert_ne!(
        fb_tag, "elarni-failover",
        "compiler namespace must isolate Recovery away from provider `elarni-failover-*` tags"
    );
    let approved_r_tag = failover1["members"][1]["tag"].as_str().unwrap().to_owned();
    assert_ne!(approved_r_tag, spoofed_tag);

    // Check profileEndpoints BOTH with and without `failover`: spoofed outbound stays `provider`.
    for with_failover in [true, false] {
        let mut ep_payload = json!({"configUtf8": cfg1_utf8});
        if with_failover {
            ep_payload["failover"] = failover1.clone();
        }
        let (st, rep) = handle.request(
            json!({"schemaVersion": 1, "operation": "profileEndpoints", "payload": ep_payload})
                .to_string()
                .as_bytes(),
        );
        assert_eq!(st, ELARNI_STATUS_OK, "{rep:?}");
        let eps = rep.unwrap()["endpoints"].as_array().unwrap().clone();
        let spoof_ep = eps
            .iter()
            .find(|e| e["outboundTag"] == spoofed_tag)
            .expect("spoofed outbound endpoint present");
        assert_eq!(spoof_ep["ownerKind"], "provider");
    }

    // Fail A and approved R while spoofed outbound resolves cleanly -> MUST fail closed!
    for with_failover in [true, false] {
        let mut prep_payload = json!({
            "configUtf8": cfg1_utf8,
            "resolved": {"spoof.r1f1.test": "198.51.100.99"},
            "unavailable": ["a.r1f1.test", "r.r1f1.test"],
            "pin": true,
            "allowRecoveryFallback": true
        });
        if with_failover {
            prep_payload["failover"] = failover1.clone();
        }
        let (st, rep) = handle.request(
            json!({"schemaVersion": 1, "operation": "prepareConfig", "payload": prep_payload})
                .to_string()
                .as_bytes(),
        );
        assert_eq!(
            st, ELARNI_STATUS_COMPILE_ERROR,
            "spoofed outbound must not satisfy Recovery (with_failover={with_failover}): {rep:?}"
        );
        let body = rep.unwrap();
        assert_eq!(body["readiness"]["defaultReady"], false);
        assert_eq!(body["readiness"]["primaryUsable"], false);
        assert!(body["readiness"].get("selectedRecoveryTag").is_none());
        assert!(
            body["readiness"]
                .get("usableRecoveryTags")
                .and_then(Value::as_array)
                .is_none_or(Vec::is_empty)
        );
    }

    // 2a. P1 — Healthy single-site provider route B must NOT conceal a dead default A.
    let compile_f2a = json!({
        "schemaVersion": 1,
        "operation": "compileProfile",
        "payload": {
            "policyVersion": 1,
            "profile": {
                "outbounds": [
                    vless("main-a", "a.r1f2.test", "20000000-0000-4000-8000-000000000001"),
                    vless("site-b", "b.r1f2.test", "20000000-0000-4000-8000-000000000002")
                ],
                "routing": {
                    "rules": [{
                        "type": "field",
                        "domain": ["full:b.test"],
                        "outboundTag": "site-b"
                    }]
                }
            },
            "routesV2": {
                "version": 2,
                "rules": [],
                "dnsServers": ["1.1.1.1"],
                "fallbackAction": "proxy"
            },
            "socksPort": 1080,
            "runtime": {
                "policyRouting": {
                    "version": 1,
                    "budgetClass": "desktop",
                    "revision": 11,
                    "servers": [],
                    "groups": []
                }
            }
        }
    });
    let (st, rep) = handle.request(compile_f2a.to_string().as_bytes());
    assert_eq!(st, ELARNI_STATUS_OK, "{rep:?}");
    let c2a = rep.unwrap();
    assert_eq!(c2a["policyManifest"]["requiresDefaultProxy"], true);
    let (st, rep) = handle.request(
        json!({
            "schemaVersion": 1,
            "operation": "prepareConfig",
            "payload": {
                "configUtf8": c2a["configUtf8"],
                "policyManifest": c2a["policyManifest"],
                "resolved": {"b.r1f2.test": "198.51.100.2"},
                "unavailable": ["a.r1f2.test"],
                "pin": true
            }
        })
        .to_string()
        .as_bytes(),
    );
    assert_eq!(st, ELARNI_STATUS_COMPILE_ERROR, "{rep:?}");
    let b2a = rep.unwrap();
    assert_eq!(b2a["readiness"]["primaryUsable"], false);
    assert_eq!(b2a["readiness"]["defaultReady"], false);

    // 2b. P1 — Legitimate provider catch-all balancer [A, B]: failing A leaves B serving default.
    let compile_f2b = json!({
        "schemaVersion": 1,
        "operation": "compileProfile",
        "payload": {
            "policyVersion": 1,
            "profile": {
                "outbounds": [
                    vless("main-a", "a.r1f2b.test", "20000000-0000-4000-8000-000000000011"),
                    vless("pool-b", "b.r1f2b.test", "20000000-0000-4000-8000-000000000012")
                ],
                "routing": {
                    "balancers": [{
                        "tag": "pool",
                        "selector": ["main-a", "pool-b"],
                        "strategy": {"type": "random"}
                    }],
                    "rules": [{
                        "type": "field",
                        "network": "tcp,udp",
                        "balancerTag": "pool"
                    }]
                }
            },
            "routesV2": {
                "version": 2,
                "rules": [],
                "dnsServers": ["1.1.1.1"],
                "fallbackAction": "proxy"
            },
            "socksPort": 1080,
            "runtime": {
                "policyRouting": {
                    "version": 1,
                    "budgetClass": "desktop",
                    "revision": 12,
                    "servers": [],
                    "groups": []
                }
            }
        }
    });
    let (st, rep) = handle.request(compile_f2b.to_string().as_bytes());
    assert_eq!(st, ELARNI_STATUS_OK, "{rep:?}");
    let c2b = rep.unwrap();
    let (st, rep) = handle.request(
        json!({
            "schemaVersion": 1,
            "operation": "prepareConfig",
            "payload": {
                "configUtf8": c2b["configUtf8"],
                "policyManifest": c2b["policyManifest"],
                "resolved": {"b.r1f2b.test": "198.51.100.22"},
                "unavailable": ["a.r1f2b.test"],
                "pin": true
            }
        })
        .to_string()
        .as_bytes(),
    );
    assert_eq!(st, ELARNI_STATUS_OK, "{rep:?}");
    let b2b = rep.unwrap();
    assert_eq!(b2b["readiness"]["primaryUsable"], true);
    assert_eq!(b2b["readiness"]["defaultReady"], true);
    // And when both A and B fail, the catch-all balancer fails closed.
    let (st, rep) = handle.request(
        json!({
            "schemaVersion": 1,
            "operation": "prepareConfig",
            "payload": {
                "configUtf8": c2b["configUtf8"],
                "policyManifest": c2b["policyManifest"],
                "resolved": {},
                "unavailable": ["a.r1f2b.test", "b.r1f2b.test"],
                "pin": true
            }
        })
        .to_string()
        .as_bytes(),
    );
    assert_eq!(st, ELARNI_STATUS_COMPILE_ERROR, "{rep:?}");
    let b2b_fail = rep.unwrap();
    assert_eq!(b2b_fail["readiness"]["primaryUsable"], false);
    assert_eq!(b2b_fail["readiness"]["defaultReady"], false);

    // 3a. P1 — Proxy catch-all followed by unreachable Direct catch-all must NOT exempt profile.
    let unreachable_direct = json!({
        "outbounds": [
            vless("main-a", "a.r1f3.test", "30000000-0000-4000-8000-000000000001"),
            {"tag": "direct", "protocol": "freedom"}
        ],
        "routing": {
            "rules": [
                {"type": "field", "network": "tcp,udp", "outboundTag": "main-a"},
                {"type": "field", "network": "tcp,udp", "outboundTag": "direct"}
            ]
        }
    });
    let (st, rep) = handle.request(
        json!({
            "schemaVersion": 1,
            "operation": "prepareConfig",
            "payload": {
                "config": unreachable_direct,
                "resolved": {},
                "unavailable": ["a.r1f3.test"],
                "pin": true
            }
        })
        .to_string()
        .as_bytes(),
    );
    assert_eq!(st, ELARNI_STATUS_COMPILE_ERROR, "{rep:?}");
    let b3a = rep.unwrap();
    assert_eq!(b3a["readiness"]["requiresDefaultProxy"], true);
    assert_eq!(b3a["readiness"]["explicitDirectFallback"], false);
    assert_eq!(b3a["readiness"]["defaultReady"], false);

    // 3b. P1 — Direct rule restricted to an unrelated inboundTag must NOT exempt profile.
    for inbounds in [
        None,
        Some(json!([
            {"tag": "elarni-socks", "protocol": "socks"},
            {"tag": "elarni-tun", "protocol": "tun"}
        ])),
    ] {
        let mut narrow_inbound = json!({
            "outbounds": [
                vless("main-a", "a.r1f3b.test", "30000000-0000-4000-8000-000000000002"),
                {"tag": "direct", "protocol": "freedom"}
            ],
            "routing": {
                "rules": [
                    {"type": "field", "inboundTag": ["unrelated-in"], "network": "tcp,udp", "outboundTag": "direct"}
                ]
            }
        });
        if let Some(ibs) = inbounds {
            narrow_inbound["inbounds"] = ibs;
        }
        let (st, rep) = handle.request(
            json!({
                "schemaVersion": 1,
                "operation": "prepareConfig",
                "payload": {
                    "config": narrow_inbound,
                    "resolved": {},
                    "unavailable": ["a.r1f3b.test"],
                    "pin": true
                }
            })
            .to_string()
            .as_bytes(),
        );
        assert_eq!(st, ELARNI_STATUS_COMPILE_ERROR, "{rep:?}");
        let b3b = rep.unwrap();
        assert_eq!(b3b["readiness"]["requiresDefaultProxy"], true);
        assert_eq!(b3b["readiness"]["explicitDirectFallback"], false);
        assert_eq!(b3b["readiness"]["defaultReady"], false);
    }

    // 3c. P1 — Legitimate first Direct catch-all remains exempt when proxy fails.
    let legit_direct = json!({
        "outbounds": [
            vless("main-a", "a.r1f3c.test", "30000000-0000-4000-8000-000000000003"),
            {"tag": "direct", "protocol": "freedom"}
        ],
        "routing": {
            "rules": [
                {"type": "field", "domain": ["full:one.test"], "outboundTag": "main-a"},
                {"type": "field", "network": "tcp,udp", "outboundTag": "direct"},
                {"type": "field", "network": "tcp,udp", "outboundTag": "main-a"}
            ]
        }
    });
    let (st, rep) = handle.request(
        json!({
            "schemaVersion": 1,
            "operation": "prepareConfig",
            "payload": {
                "config": legit_direct,
                "resolved": {},
                "unavailable": ["a.r1f3c.test"],
                "pin": true
            }
        })
        .to_string()
        .as_bytes(),
    );
    assert_eq!(st, ELARNI_STATUS_OK, "{rep:?}");
    let b3c = rep.unwrap();
    assert_eq!(b3c["readiness"]["explicitDirectFallback"], true);
    assert_eq!(b3c["readiness"]["requiresDefaultProxy"], false);
    assert_eq!(b3c["readiness"]["defaultReady"], true);

    // 4. P2 — Invalid non-IP path resolution must NOT override host-level unavailability.
    let f4_cfg = json!({
        "outbounds": [
            vless("main-a", "a.test", "40000000-0000-4000-8000-000000000001")
        ]
    });
    let (st, rep) = handle.request(
        json!({
            "schemaVersion": 1,
            "operation": "prepareConfig",
            "payload": {
                "config": f4_cfg,
                "resolved": {"/outbounds/0/settings/address": "bogus"},
                "unavailable": ["a.test"],
                "pin": false
            }
        })
        .to_string()
        .as_bytes(),
    );
    assert_eq!(st, ELARNI_STATUS_COMPILE_ERROR, "{rep:?}");
    let b4 = rep.unwrap();
    assert_eq!(b4["readiness"]["defaultReady"], false);
    assert_eq!(b4["pathOutcomes"][0]["status"], "failed");
    assert!(b4["pathOutcomes"][0].get("resolvedAddress").is_none());

    // 5. P2 — Large (~6.8 MiB, 37,000 provider domains) desktop policy config must complete
    //    `prepareConfig` with `ELARNI_STATUS_OK`, returning `configUtf8` without duplicating `config`.
    let pad_a = "a".repeat(52);
    let pad_b = "b".repeat(52);
    let pad_c = "c".repeat(52);
    let large_domains: Vec<String> = (0..37_000usize)
        .map(|i| format!("full:d{i:05}.{pad_a}.{pad_b}.{pad_c}.example.test"))
        .collect();
    let grp_srv = vless(
        "grp-s",
        "grp.large.test",
        "50000000-0000-4000-8000-000000000002",
    );
    let compile_large = json!({
        "schemaVersion": 1,
        "operation": "compileProfile",
        "payload": {
            "policyVersion": 1,
            "profile": {
                "outbounds": [
                    vless("main-a", "a.large.test", "50000000-0000-4000-8000-000000000001"),
                    {"tag": "provider-direct", "protocol": "freedom"}
                ],
                "routing": {
                    "rules": [{
                        "type": "field",
                        "domain": large_domains,
                        "outboundTag": "provider-direct"
                    }]
                }
            },
            "routesV2": {
                "version": 2,
                "rules": [{
                    "id": "r-grp",
                    "target": {"kind": "group", "slot": 0},
                    "domains": ["full:group.large.test"],
                    "ips": [],
                    "origin": {"kind": "custom", "index": 0}
                }],
                "dnsServers": ["1.1.1.1"],
                "fallbackAction": "proxy"
            },
            "socksPort": 1080,
            "runtime": {
                "policyRouting": {
                    "version": 1,
                    "budgetClass": "desktop",
                    "revision": 55,
                    "servers": [{"slot": 0, "server": grp_srv}],
                    "groups": [{
                        "slot": 0,
                        "strategy": "select",
                        "members": [0],
                        "selected": 0
                    }]
                }
            }
        }
    });
    let (st, rep) = handle.request(compile_large.to_string().as_bytes());
    assert_eq!(st, ELARNI_STATUS_OK, "{rep:?}");
    let c_large = rep.unwrap();
    let large_utf8 = c_large["configUtf8"].as_str().unwrap();
    assert!(
        large_utf8.len() > 6_000_000 && large_utf8.len() < 8 * 1024 * 1024,
        "expected ~6.8 MiB compiled policy config, got {} bytes",
        large_utf8.len()
    );
    let (st, rep) = handle.request(
        json!({
            "schemaVersion": 1,
            "operation": "prepareConfig",
            "payload": {
                "configUtf8": large_utf8,
                "policyManifest": c_large["policyManifest"],
                "resolved": {
                    "a.large.test": "198.51.100.1",
                    "grp.large.test": "198.51.100.2"
                },
                "unavailable": [],
                "pin": true
            }
        })
        .to_string()
        .as_bytes(),
    );
    assert_eq!(
        st, ELARNI_STATUS_OK,
        "large policy config must not fail with RESPONSE_TOO_LARGE: {rep:?}"
    );
    let p_large = rep.unwrap();
    assert!(
        p_large.get("config").is_none(),
        "policy prepareConfig must omit duplicate `config` object"
    );
    let prep_utf8 = p_large["configUtf8"].as_str().unwrap();
    let m_large =
        PolicyManifest::from_json_bytes(&serde_json::to_vec(&p_large["policyManifest"]).unwrap())
            .expect("decode large re-prepared manifest");
    assert_eq!(
        m_large.config_digest,
        crate::catalog::sha256_hex(prep_utf8.as_bytes())
    );
    m_large
        .validate_against_config(prep_utf8.as_bytes())
        .expect("large re-prepared manifest must validate against configUtf8");
    assert_eq!(p_large["readiness"]["defaultReady"], true);
    assert_eq!(p_large["readiness"]["primaryUsable"], true);
    assert_eq!(p_large["readiness"]["preparedPolicyGroups"], 1);
}

#[test]
fn ffi_pr11_round2_regressions_network_arrays_scoped_proxy_provider_balancers_and_per_app_scope() {
    let handle = FfiHandle::new();
    let vless = |tag: &str, host: &str, id: &str| {
        json!({
            "tag": tag,
            "protocol": "vless",
            "settings": {
                "address": host,
                "port": 443,
                "id": id,
                "encryption": "none"
            },
            "streamSettings": {
                "network": "raw",
                "security": "tls",
                "tlsSettings": {"serverName": host}
            }
        })
    };

    // 1. P1 — Valid Xray `network` JSON arrays (`["tcp", "udp"]`) must be recognized identically
    //    to `"tcp,udp"` across default-client, explicit-direct, and unreachable-Recovery checks.
    for net_repr in [json!(["tcp", "udp"]), json!("tcp,udp")] {
        // 1a. Failed A first catch-all followed by healthy B -> must fail closed.
        let cfg_b = json!({
            "outbounds": [
                vless("main-a", "a.r2net.test", "60000000-0000-4000-8000-000000000001"),
                vless("backup-b", "b.r2net.test", "60000000-0000-4000-8000-000000000002")
            ],
            "routing": {
                "rules": [
                    {"type": "field", "network": net_repr, "outboundTag": "main-a"},
                    {"type": "field", "network": net_repr, "outboundTag": "backup-b"}
                ]
            }
        });
        let (st, rep) = handle.request(
            json!({
                "schemaVersion": 1,
                "operation": "prepareConfig",
                "payload": {
                    "config": cfg_b,
                    "resolved": {"b.r2net.test": "198.51.100.12"},
                    "unavailable": ["a.r2net.test"],
                    "pin": true
                }
            })
            .to_string()
            .as_bytes(),
        );
        assert_eq!(
            st, ELARNI_STATUS_COMPILE_ERROR,
            "healthy B behind failed A ({net_repr}) must fail closed: {rep:?}"
        );
        let body = rep.unwrap();
        assert_eq!(body["readiness"]["primaryUsable"], false);
        assert_eq!(body["readiness"]["defaultReady"], false);

        // 1b. Failed A first catch-all followed by unreachable Direct -> must fail closed.
        let cfg_dir = json!({
            "outbounds": [
                vless("main-a", "a.r2net.test", "60000000-0000-4000-8000-000000000003"),
                {"tag": "direct", "protocol": "freedom"}
            ],
            "routing": {
                "rules": [
                    {"type": "field", "network": net_repr, "outboundTag": "main-a"},
                    {"type": "field", "network": net_repr, "outboundTag": "direct"}
                ]
            }
        });
        let (st, rep) = handle.request(
            json!({
                "schemaVersion": 1,
                "operation": "prepareConfig",
                "payload": {
                    "config": cfg_dir,
                    "resolved": {},
                    "unavailable": ["a.r2net.test"],
                    "pin": true
                }
            })
            .to_string()
            .as_bytes(),
        );
        assert_eq!(
            st, ELARNI_STATUS_COMPILE_ERROR,
            "unreachable Direct behind failed A ({net_repr}) must fail closed: {rep:?}"
        );
        let body = rep.unwrap();
        assert_eq!(body["readiness"]["explicitDirectFallback"], false);
        assert_eq!(body["readiness"]["defaultReady"], false);

        // 1c. Failed A first catch-all followed by unreachable Recovery balancer -> must fail closed.
        let cfg_rec = json!({
            "outbounds": [
                vless("main-a", "a.r2net.test", "60000000-0000-4000-8000-000000000004"),
                vless("rec-r", "r.r2net.test", "60000000-0000-4000-8000-000000000005")
            ],
            "routing": {
                "balancers": [
                    {"tag": "fb-pool", "selector": ["elarni-exact:main-a"]}
                ],
                "rules": [
                    {"type": "field", "network": net_repr, "outboundTag": "main-a"},
                    {"type": "field", "network": net_repr, "balancerTag": "fb-pool"}
                ]
            }
        });
        let (st, rep) = handle.request(
            json!({
                "schemaVersion": 1,
                "operation": "prepareConfig",
                "payload": {
                    "config": cfg_rec,
                    "failover": {
                        "balancer": "fb-pool",
                        "members": [{"tag": "main-a"}, {"tag": "rec-r"}]
                    },
                    "resolved": {"r.r2net.test": "198.51.100.15"},
                    "unavailable": ["a.r2net.test"],
                    "pin": true,
                    "allowRecoveryFallback": true
                }
            })
            .to_string()
            .as_bytes(),
        );
        assert_eq!(
            st, ELARNI_STATUS_COMPILE_ERROR,
            "unreachable Recovery behind failed A ({net_repr}) must fail closed: {rep:?}"
        );
        let body = rep.unwrap();
        assert_eq!(body["readiness"]["defaultReady"], false);
        assert!(body["readiness"].get("selectedRecoveryTag").is_none());
        assert!(
            body["readiness"]
                .get("usableRecoveryTags")
                .and_then(Value::as_array)
                .is_none_or(Vec::is_empty)
        );
    }

    // 2. P1 — Healthy scoped Proxy policies with Direct or Block fallback must succeed when
    //    primary A (or Recovery R) is healthy, and still fail closed when primary A fails.
    for fallback_action in ["direct", "block"] {
        let scoped_routes_v2 = json!({
            "version": 2,
            "rules": [
                {
                    "id": "p1",
                    "target": {"kind": "proxy"},
                    "domains": ["full:one.test"],
                    "ips": [],
                    "origin": {"kind": "custom", "index": 0}
                }
            ],
            "dnsServers": ["1.1.1.1"],
            "fallbackAction": fallback_action
        });
        let policy_rt = json!({
            "version": 1,
            "budgetClass": "desktop",
            "revision": 21,
            "servers": [],
            "groups": []
        });

        // 2a/2b. Provider profile with single-site rule `b.test -> site-b` + scoped Proxy rule.
        let compile_req = json!({
            "schemaVersion": 1,
            "operation": "compileProfile",
            "payload": {
                "policyVersion": 1,
                "profile": {
                    "outbounds": [
                        vless("main-a", "a.r2scoped.test", "61000000-0000-4000-8000-000000000001"),
                        vless("site-b", "b.r2scoped.test", "61000000-0000-4000-8000-000000000002")
                    ],
                    "routing": {
                        "rules": [
                            {"type": "field", "domain": ["full:b.test"], "outboundTag": "site-b"}
                        ]
                    }
                },
                "routesV2": scoped_routes_v2,
                "socksPort": 1080,
                "runtime": {"policyRouting": policy_rt}
            }
        });
        let (st, rep) = handle.request(compile_req.to_string().as_bytes());
        assert_eq!(st, ELARNI_STATUS_OK, "compile ({fallback_action}): {rep:?}");
        let compiled = rep.unwrap();
        assert_eq!(compiled["policyManifest"]["requiresDefaultProxy"], true);

        // 2a. Healthy primary A -> OK, primaryUsable=true, defaultReady=true.
        let (st, rep) = handle.request(
            json!({
                "schemaVersion": 1,
                "operation": "prepareConfig",
                "payload": {
                    "configUtf8": compiled["configUtf8"],
                    "policyManifest": compiled["policyManifest"],
                    "resolved": {
                        "a.r2scoped.test": "198.51.100.21",
                        "b.r2scoped.test": "198.51.100.22"
                    },
                    "unavailable": [],
                    "pin": true
                }
            })
            .to_string()
            .as_bytes(),
        );
        assert_eq!(
            st, ELARNI_STATUS_OK,
            "healthy scoped Proxy + {fallback_action} fallback must succeed: {rep:?}"
        );
        let ok_body = rep.unwrap();
        assert_eq!(ok_body["readiness"]["requiresDefaultProxy"], true);
        assert_eq!(ok_body["readiness"]["primaryUsable"], true);
        assert_eq!(ok_body["readiness"]["defaultReady"], true);
        assert_eq!(
            ok_body["readiness"]["explicitDirectFallback"],
            fallback_action == "direct"
        );

        // 2b. Dead primary A + healthy single-site B -> must fail closed!
        let (st, rep) = handle.request(
            json!({
                "schemaVersion": 1,
                "operation": "prepareConfig",
                "payload": {
                    "configUtf8": compiled["configUtf8"],
                    "policyManifest": compiled["policyManifest"],
                    "resolved": {"b.r2scoped.test": "198.51.100.22"},
                    "unavailable": ["a.r2scoped.test"],
                    "pin": true
                }
            })
            .to_string()
            .as_bytes(),
        );
        assert_eq!(
            st, ELARNI_STATUS_COMPILE_ERROR,
            "dead primary A with scoped Proxy + {fallback_action} fallback must fail closed: {rep:?}"
        );
        let fail_body = rep.unwrap();
        assert_eq!(fail_body["readiness"]["primaryUsable"], false);
        assert_eq!(fail_body["readiness"]["defaultReady"], false);

        // 2c. Scoped Proxy + Recovery backup R: dead A promotes R and succeeds; dead A+R fails.
        let compile_rec = json!({
            "schemaVersion": 1,
            "operation": "compileProfile",
            "payload": {
                "policyVersion": 1,
                "profile": {
                    "outbounds": [
                        vless("main-a", "a.r2scoped.test", "61000000-0000-4000-8000-000000000001")
                    ]
                },
                "routesV2": scoped_routes_v2,
                "socksPort": 1080,
                "runtime": {
                    "failoverServers": [
                        vless("rec-r", "r.r2scoped.test", "61000000-0000-4000-8000-000000000003")
                    ],
                    "policyRouting": policy_rt
                }
            }
        });
        let (st, rep) = handle.request(compile_rec.to_string().as_bytes());
        assert_eq!(
            st, ELARNI_STATUS_OK,
            "compile rec ({fallback_action}): {rep:?}"
        );
        let compiled_rec = rep.unwrap();
        let r_tag = compiled_rec["failover"]["members"][1]["tag"]
            .as_str()
            .unwrap()
            .to_owned();
        let (st, rep) = handle.request(
            json!({
                "schemaVersion": 1,
                "operation": "prepareConfig",
                "payload": {
                    "configUtf8": compiled_rec["configUtf8"],
                    "policyManifest": compiled_rec["policyManifest"],
                    "failover": compiled_rec["failover"],
                    "resolved": {"r.r2scoped.test": "198.51.100.23"},
                    "unavailable": ["a.r2scoped.test"],
                    "pin": true,
                    "allowRecoveryFallback": true
                }
            })
            .to_string()
            .as_bytes(),
        );
        assert_eq!(
            st, ELARNI_STATUS_OK,
            "healthy Recovery R with scoped Proxy + {fallback_action} fallback must succeed: {rep:?}"
        );
        let rec_body = rep.unwrap();
        assert_eq!(rec_body["readiness"]["primaryUsable"], false);
        assert_eq!(rec_body["readiness"]["defaultReady"], true);
        assert_eq!(rec_body["readiness"]["selectedRecoveryTag"], r_tag);
    }

    // 3. P1 — Provider balancer names (`elarni-failover`, `elarni9-failover`) without failover
    //    metadata or `elarniRuleSets` must NEVER be mistaken for Recovery.
    let provider_failover_names = json!({
        "schemaVersion": 1,
        "operation": "compileProfile",
        "payload": {
            "profile": {
                "outbounds": [
                    vless("main-a", "a.r2bal.test", "62000000-0000-4000-8000-000000000001"),
                    vless("pool-b", "b.r2bal.test", "62000000-0000-4000-8000-000000000002"),
                    vless("other-r", "r.r2bal.test", "62000000-0000-4000-8000-000000000003")
                ],
                "routing": {
                    "balancers": [
                        {"tag": "elarni-failover", "selector": ["other-r"], "strategy": {"type": "random"}},
                        {"tag": "elarni9-failover", "selector": ["main-a", "pool-b"], "strategy": {"type": "random"}}
                    ],
                    "rules": [
                        {"type": "field", "network": "tcp,udp", "balancerTag": "elarni9-failover"}
                    ]
                }
            },
            "socksPort": 1080
        }
    });
    let (st, rep) = handle.request(provider_failover_names.to_string().as_bytes());
    assert_eq!(st, ELARNI_STATUS_OK, "{rep:?}");
    let c3 = rep.unwrap();
    assert!(c3.get("failover").is_none());
    let (st, rep) = handle.request(
        json!({
            "schemaVersion": 1,
            "operation": "profileEndpoints",
            "payload": {"configUtf8": c3["configUtf8"]}
        })
        .to_string()
        .as_bytes(),
    );
    assert_eq!(st, ELARNI_STATUS_OK, "{rep:?}");
    let eps3 = rep.unwrap()["endpoints"].as_array().unwrap().clone();
    for tag in ["pool-b", "other-r"] {
        let ep = eps3
            .iter()
            .find(|e| e["outboundTag"] == tag)
            .expect("provider endpoint present");
        assert_eq!(
            ep["ownerKind"], "provider",
            "{tag} must remain provider without failover metadata"
        );
    }
    let (st, rep) = handle.request(
        json!({
            "schemaVersion": 1,
            "operation": "prepareConfig",
            "payload": {
                "configUtf8": c3["configUtf8"],
                "resolved": {
                    "b.r2bal.test": "198.51.100.32",
                    "r.r2bal.test": "198.51.100.33"
                },
                "unavailable": ["a.r2bal.test"],
                "pin": true,
                "allowRecoveryFallback": true
            }
        })
        .to_string()
        .as_bytes(),
    );
    assert_eq!(st, ELARNI_STATUS_OK, "{rep:?}");
    let b3 = rep.unwrap();
    assert_eq!(b3["readiness"]["primaryUsable"], true);
    assert_eq!(b3["readiness"]["defaultReady"], true);
    assert!(b3["readiness"].get("selectedRecoveryTag").is_none());
    assert!(
        b3["readiness"]
            .get("usableRecoveryTags")
            .and_then(Value::as_array)
            .is_none_or(Vec::is_empty)
    );

    // 4. P1 — TUN-only Direct rule tagged `elarni-per-app-other` must NOT exempt a profile when
    //    another app inbound (SOCKS) still reaches failed A.
    let tun_only_per_app = json!({
        "inbounds": [
            {"tag": "elarni-socks", "protocol": "socks"},
            {"tag": "elarni-tun", "protocol": "tun"}
        ],
        "outbounds": [
            vless("main-a", "a.r2app.test", "63000000-0000-4000-8000-000000000001"),
            {"tag": "direct", "protocol": "freedom"}
        ],
        "routing": {
            "rules": [
                {
                    "type": "field",
                    "ruleTag": "elarni-per-app-other",
                    "inboundTag": ["elarni-tun"],
                    "network": "tcp,udp",
                    "outboundTag": "direct"
                },
                {
                    "type": "field",
                    "network": "tcp,udp",
                    "outboundTag": "main-a"
                }
            ]
        }
    });
    let (st, rep) = handle.request(
        json!({
            "schemaVersion": 1,
            "operation": "prepareConfig",
            "payload": {
                "config": tun_only_per_app,
                "resolved": {},
                "unavailable": ["a.r2app.test"],
                "pin": true
            }
        })
        .to_string()
        .as_bytes(),
    );
    assert_eq!(
        st, ELARNI_STATUS_COMPILE_ERROR,
        "TUN-only elarni-per-app-other Direct rule must not exempt SOCKS reaching failed A: {rep:?}"
    );
    let b4 = rep.unwrap();
    assert_eq!(b4["readiness"]["explicitDirectFallback"], false);
    assert_eq!(b4["readiness"]["primaryUsable"], false);
    assert_eq!(b4["readiness"]["defaultReady"], false);

    // 5. P1 — Removing an empty balancer must preserve an existing non-empty `outboundTag`
    //    (Xray `parseFieldRule` prioritizes `outboundTag` over `balancerTag`).
    let dual_target_rule = json!({
        "outbounds": [
            vless("main-a", "a.r2dual.test", "64000000-0000-4000-8000-000000000001"),
            vless("healthy-b", "b.r2dual.test", "64000000-0000-4000-8000-000000000002")
        ],
        "routing": {
            "balancers": [
                {"tag": "fb", "selector": ["elarni-exact:main-a"]}
            ],
            "rules": [
                {
                    "type": "field",
                    "network": "tcp,udp",
                    "outboundTag": "healthy-b",
                    "balancerTag": "fb"
                }
            ]
        }
    });
    let (st, rep) = handle.request(
        json!({
            "schemaVersion": 1,
            "operation": "prepareConfig",
            "payload": {
                "config": dual_target_rule,
                "resolved": {"b.r2dual.test": "198.51.100.42"},
                "unavailable": ["a.r2dual.test"],
                "pin": true
            }
        })
        .to_string()
        .as_bytes(),
    );
    assert_eq!(st, ELARNI_STATUS_OK, "{rep:?}");
    let b5 = rep.unwrap();
    assert_eq!(b5["readiness"]["primaryUsable"], true);
    assert_eq!(b5["readiness"]["defaultReady"], true);
    let emitted_rule = &b5["config"]["routing"]["rules"][0];
    assert_eq!(
        emitted_rule["outboundTag"], "healthy-b",
        "empty balancer cleanup must not overwrite effective outboundTag: {emitted_rule}"
    );
    assert!(emitted_rule.get("balancerTag").is_none());

    // 6. P1 — Mixed tagged TUN + untagged SOCKS app inbounds must still evaluate untagged SOCKS.
    let untagged_socks_cfg = json!({
        "inbounds": [
            {"protocol": "socks"},
            {"tag": "elarni-tun", "protocol": "tun"}
        ],
        "outbounds": [
            vless("main-a", "a.r2untag.test", "65000000-0000-4000-8000-000000000001"),
            {"tag": "direct", "protocol": "freedom"}
        ],
        "routing": {
            "rules": [
                {
                    "type": "field",
                    "ruleTag": "elarni-per-app-other",
                    "inboundTag": ["elarni-tun"],
                    "network": "tcp,udp",
                    "outboundTag": "direct"
                },
                {
                    "type": "field",
                    "network": "tcp,udp",
                    "outboundTag": "main-a"
                }
            ]
        }
    });
    let (st, rep) = handle.request(
        json!({
            "schemaVersion": 1,
            "operation": "prepareConfig",
            "payload": {
                "config": untagged_socks_cfg,
                "resolved": {},
                "unavailable": ["a.r2untag.test"],
                "pin": true
            }
        })
        .to_string()
        .as_bytes(),
    );
    assert_eq!(
        st, ELARNI_STATUS_COMPILE_ERROR,
        "untagged SOCKS reaching failed A must fail closed: {rep:?}"
    );
    let b6 = rep.unwrap();
    assert_eq!(b6["readiness"]["explicitDirectFallback"], false);
    assert_eq!(b6["readiness"]["primaryUsable"], false);
    assert_eq!(b6["readiness"]["defaultReady"], false);

    // 7. P1 — Direct-first outbound ordering `[Direct, A]` must still detect that SOCKS requires A.
    let direct_first_cfg = json!({
        "inbounds": [
            {"tag": "elarni-socks", "protocol": "socks"},
            {"tag": "elarni-tun", "protocol": "tun"}
        ],
        "outbounds": [
            {"tag": "direct", "protocol": "freedom"},
            vless("main-a", "a.r2dirfirst.test", "66000000-0000-4000-8000-000000000001")
        ],
        "routing": {
            "rules": [
                {
                    "type": "field",
                    "ruleTag": "elarni-per-app-other",
                    "inboundTag": ["elarni-tun"],
                    "network": "tcp,udp",
                    "outboundTag": "direct"
                },
                {
                    "type": "field",
                    "network": "tcp,udp",
                    "outboundTag": "main-a"
                }
            ]
        }
    });
    let (st, rep) = handle.request(
        json!({
            "schemaVersion": 1,
            "operation": "prepareConfig",
            "payload": {
                "config": direct_first_cfg,
                "resolved": {},
                "unavailable": ["a.r2dirfirst.test"],
                "pin": true
            }
        })
        .to_string()
        .as_bytes(),
    );
    assert_eq!(
        st, ELARNI_STATUS_COMPILE_ERROR,
        "[Direct, A] with SOCKS reaching failed A must fail closed: {rep:?}"
    );
    let b7_fail = rep.unwrap();
    assert_eq!(b7_fail["readiness"]["requiresDefaultProxy"], true);
    assert_eq!(b7_fail["readiness"]["primaryUsable"], false);
    assert_eq!(b7_fail["readiness"]["defaultReady"], false);

    let (st, rep) = handle.request(
        json!({
            "schemaVersion": 1,
            "operation": "prepareConfig",
            "payload": {
                "config": direct_first_cfg,
                "resolved": {"a.r2dirfirst.test": "198.51.100.66"},
                "unavailable": [],
                "pin": true
            }
        })
        .to_string()
        .as_bytes(),
    );
    assert_eq!(
        st, ELARNI_STATUS_OK,
        "[Direct, A] with healthy A must succeed: {rep:?}"
    );
    let b7_ok = rep.unwrap();
    assert_eq!(b7_ok["readiness"]["requiresDefaultProxy"], true);
    assert_eq!(b7_ok["readiness"]["primaryUsable"], true);
    assert_eq!(b7_ok["readiness"]["defaultReady"], true);
}

#[test]
fn pr21_tcp_dns_validation_and_http_v2_ffi_conflict() {
    use crate::compiler::{CompileError, compile_xray_outbound_config_v2_with_manifest};
    use crate::model::{
        ROUTE_MODEL_V2_VERSION, RouteAction, RouteDomainStrategy, RouteModelV2, RuntimeOptions,
    };
    use crate::policy::ROUTING_POLICY_VERSION;

    let http_outbound = json!({
        "protocol": "http",
        "settings": {"servers": [{"address": "proxy.example.com", "port": 8080}]}
    });
    let mk_routes = |servers: Vec<&str>| RouteModelV2 {
        version: ROUTE_MODEL_V2_VERSION,
        rules: vec![],
        dns_servers: servers.into_iter().map(str::to_owned).collect(),
        static_hosts: BTreeMap::new(),
        fallback_action: Some(RouteAction::Proxy),
        domain_strategy: Some(RouteDomainStrategy::IpIfNonMatch),
        fake_dns: false,
        dns_policy: None,
    };

    // Malformed / local tcp:// DNS resolvers are rejected cleanly.
    for bad in [
        "tcp+local://1.1.1.1:53",
        "tcp://dns.example:53",
        "tcp://1.1.1.1:0",
        "tcp://1.1.1.1/dns-query",
    ] {
        assert_eq!(
            compile_xray_outbound_config_v2_with_manifest(
                http_outbound.clone(),
                &mk_routes(vec![bad]),
                10890,
                PacketBackend::NativeTun2Proxy,
                1500,
                &RuntimeOptions::default(),
            ),
            Err(CompileError::InvalidDns),
            "bad tcp resolver {bad}"
        );
    }

    // Validated tcp:// IPv4 and IPv6 resolvers succeed with HTTP primary and pin TCP.
    for good in ["tcp://1.1.1.1:53", "tcp://[2606:4700:4700::1111]:53"] {
        let (compiled, _) = compile_xray_outbound_config_v2_with_manifest(
            http_outbound.clone(),
            &mk_routes(vec![good]),
            10890,
            PacketBackend::NativeTun2Proxy,
            1500,
            &RuntimeOptions::default(),
        )
        .unwrap();
        let cfg: Value = serde_json::from_slice(&compiled.config).unwrap();
        let dns_ob = cfg["outbounds"]
            .as_array()
            .unwrap()
            .iter()
            .find(|o| o["tag"] == "elarni-dns")
            .unwrap();
        assert_eq!(dns_ob["settings"]["network"], "tcp");
    }

    // FFI compileOutbound returns policy_dns_conflict for HTTP primary + plain UDP DNS.
    let handle = FfiHandle::new();
    let (st, rep) = handle.request(
        json!({
            "schemaVersion": 1,
            "operation": "compileOutbound",
            "payload": {
                "policyVersion": ROUTING_POLICY_VERSION,
                "outbound": http_outbound,
                "routesV2": mk_routes(vec!["1.1.1.1"]),
                "socksPort": 10890,
                "packetBackend": "nativeTun2Proxy",
                "tunMtu": 1500,
                "runtime": {}
            }
        })
        .to_string()
        .as_bytes(),
    );
    assert_eq!(st, ELARNI_STATUS_COMPILE_ERROR);
    assert_eq!(rep.unwrap()["code"], "policy_dns_conflict");
}

#[test]
fn reserve_failover_endpoints_and_mismatched_balancer_readiness() {
    let handle = FfiHandle::new();
    let vless = |tag: &str, host: &str, id: &str| {
        json!({
            "tag": tag,
            "protocol": "vless",
            "settings": {
                "vnext": [{
                    "address": host,
                    "port": 443,
                    "users": [{"id": id, "encryption": "none"}]
                }]
            }
        })
    };

    // (a) same_routes reserve failover config (no elarniRuleSets): FailoverInput::Reserve must
    // classify the reserve member as `recovery` in both `profileEndpoints` and `prepareConfig`.
    let same_routes_cfg = json!({
        "outbounds": [
            vless("primary-srv", "primary.res.test", "00000000-0000-4000-8000-000000000101"),
            vless("reserve-srv", "reserve.res.test", "00000000-0000-4000-8000-000000000102"),
            {"tag": "direct", "protocol": "freedom", "settings": {}}
        ],
        "routing": {
            "domainStrategy": "AsIs",
            "balancers": [
                {"tag": "elarni-failover", "selector": ["elarni-exact:primary-srv"]}
            ],
            "rules": [
                {"type": "field", "network": "tcp,udp", "balancerTag": "elarni-failover"}
            ]
        }
    });
    let reserve_input = json!({
        "balancer": "elarni-failover",
        "members": ["primary-srv", "reserve-srv"]
    });

    let (ep_st, ep_rep) = handle.request(
        json!({
            "schemaVersion": 1,
            "operation": "profileEndpoints",
            "payload": {
                "config": same_routes_cfg,
                "failover": reserve_input
            }
        })
        .to_string()
        .as_bytes(),
    );
    assert_eq!(ep_st, ELARNI_STATUS_OK, "{ep_rep:?}");
    let endpoints = ep_rep.unwrap()["endpoints"].as_array().unwrap().clone();
    let kind_for = |tag: &str| {
        endpoints
            .iter()
            .find(|ep| ep["outboundTag"] == tag)
            .and_then(|ep| ep["ownerKind"].as_str())
            .unwrap_or("")
            .to_owned()
    };
    assert_eq!(kind_for("primary-srv"), "defaultPrimary");
    assert_eq!(kind_for("reserve-srv"), "recovery");

    let (prep_st, prep_rep) = handle.request(
        json!({
            "schemaVersion": 1,
            "operation": "prepareConfig",
            "payload": {
                "config": same_routes_cfg,
                "failover": reserve_input,
                "resolved": {"reserve.res.test": "198.51.100.22"},
                "unavailable": ["primary.res.test"],
                "pin": true
            }
        })
        .to_string()
        .as_bytes(),
    );
    assert_eq!(prep_st, ELARNI_STATUS_OK, "{prep_rep:?}");
    let prep_body = prep_rep.unwrap();
    assert_eq!(prep_body["readiness"]["defaultReady"], true);
    let reserve_outcome = prep_body["pathOutcomes"]
        .as_array()
        .unwrap()
        .iter()
        .find(|o| o["outboundTag"] == "reserve-srv")
        .expect("reserve-srv pathOutcome");
    assert_eq!(reserve_outcome["ownerKind"], "recovery");

    // (b) Mismatched reserve balancer tag MUST NOT report defaultReady: true even when another
    // failover balancer in `elarniRuleSets` has a surviving backup.
    let rule_set_cfg = json!({
        "outbounds": [
            vless("primary-srv", "primary.res.test", "00000000-0000-4000-8000-000000000101"),
            vless("reserve-srv", "reserve.res.test", "00000000-0000-4000-8000-000000000102"),
            {"tag": "direct", "protocol": "freedom", "settings": {}}
        ],
        "routing": {
            "domainStrategy": "AsIs",
            "balancers": [
                {"tag": "elarni-failover", "selector": ["elarni-exact:primary-srv"]}
            ],
            "rules": [
                {"type": "field", "network": "tcp,udp", "balancerTag": "elarni-failover"}
            ]
        },
        "elarniRuleSets": {
            "sets": [{
                "name": "set-reserve",
                "members": ["reserve-srv"],
                "routing": {
                    "domainStrategy": "AsIs",
                    "balancers": [
                        {"tag": "elarni-failover", "selector": ["elarni-exact:reserve-srv"]}
                    ],
                    "rules": [
                        {"type": "field", "network": "tcp,udp", "balancerTag": "elarni-failover"}
                    ]
                }
            }]
        }
    });
    let mismatched_reserve = json!({
        "balancer": "wrong-failover-balancer",
        "members": ["primary-srv", "reserve-srv"]
    });
    let (bad_st, bad_rep) = handle.request(
        json!({
            "schemaVersion": 1,
            "operation": "prepareConfig",
            "payload": {
                "config": rule_set_cfg,
                "failover": mismatched_reserve,
                "resolved": {"reserve.res.test": "198.51.100.22"},
                "unavailable": ["primary.res.test"],
                "pin": true
            }
        })
        .to_string()
        .as_bytes(),
    );
    assert_eq!(
        bad_st, ELARNI_STATUS_COMPILE_ERROR,
        "mismatched reserve balancer must not mark default_ready=true: {bad_rep:?}"
    );
    assert_eq!(bad_rep.unwrap()["readiness"]["defaultReady"], false);
}
