//! The DNS that legacy routing profiles (RemoteDNS*/DomesticDNS*/DomesticDNSDomains, managed DNS
//! lists) compile to, captured before ordered DNS lookups were added: a profile that does not use
//! them must keep compiling to exactly this.

use std::collections::BTreeMap;

use serde_json::{Value, json};

use crate::compiler::compile_xray_outbound_config_with_options;
use crate::model::{PacketBackend, RouteModel, RuntimeOptions};
use crate::profile::compile_profile;
use crate::routing::{RoutingImport, decode_routing, merge_managed_routing};

const FIXTURE: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/tests/fixtures/dns_legacy.json"
);

fn route_model(profile: Value, lists: &[(&str, &[&str])]) -> RouteModel {
    let RoutingImport::Add { profile, .. } = decode_routing(&profile.to_string()).unwrap() else {
        panic!("expected a routing profile")
    };
    let lists: BTreeMap<String, Vec<String>> = lists
        .iter()
        .map(|(id, domains)| {
            (
                (*id).to_owned(),
                domains.iter().map(|domain| (*domain).to_owned()).collect(),
            )
        })
        .collect();
    merge_managed_routing(&profile, &lists).unwrap()
}

/// What of a compiled config the DNS decides: the DNS section, the routing rules and the
/// outbounds that carry DNS.
pub(crate) fn dns_parts(config: &[u8]) -> Value {
    let config: Value = serde_json::from_slice(config).unwrap();
    let outbounds: Vec<Value> = config["outbounds"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|outbound| {
            outbound["tag"]
                .as_str()
                .is_some_and(|tag| tag.contains("dns"))
        })
        .cloned()
        .collect();
    json!({
        "dns": config["dns"],
        "rules": config["routing"]["rules"],
        "outbounds": outbounds,
        "fakeDns": config.get("fakeDns"),
    })
}

fn outbound(protocol: &str) -> Value {
    match protocol {
        "http" => {
            json!({"protocol": "http", "settings": {"servers": [{"address": "proxy.example.com", "port": 8080}]}})
        }
        _ => {
            json!({"protocol": "vless", "settings": {"vnext": [{"address": "proxy.example.com", "port": 443,
            "users": [{"id": "00000000-0000-4000-8000-000000000000", "encryption": "none"}]}]}})
        }
    }
}

/// A legacy case: name, profile, managed lists and outbound protocol.
type Case = (
    &'static str,
    Value,
    Vec<(&'static str, &'static [&'static str])>,
    &'static str,
);

/// The legacy cases.
fn cases() -> Vec<Case> {
    let source = |destination: &str| {
        json!([{"id": "list-a", "url": "https://lists.example/a.txt", "destination": destination,
            "matchMode": "subdomains"}])
    };
    vec![
        (
            "happ-defaults",
            json!({"Name": "Defaults"}),
            vec![],
            "vless",
        ),
        (
            "dou-pair",
            json!({"RemoteDNSType":"DoU", "RemoteDNSIP":"1.1.1.1", "DomesticDNSType":"DoU",
                "DomesticDNSIP":"8.8.8.8"}),
            vec![],
            "vless",
        ),
        (
            "dou-pair-direct-fallback",
            json!({"RemoteDNSType":"DoU", "RemoteDNSIP":"1.1.1.1", "DomesticDNSType":"DoU",
                "DomesticDNSIP":"8.8.8.8", "GlobalProxy": "false", "DirectIp": ["geoip:private"]}),
            vec![],
            "vless",
        ),
        (
            "doh-bootstrap-explicit-domains",
            json!({"RemoteDNSType":"DoH", "RemoteDNSDomain":"https://remote.example/dns-query",
                "RemoteDNSIP":"192.0.2.1", "DomesticDNSType":"DoH",
                "DomesticDNSDomain":"https://domestic.example/dns-query", "DomesticDNSIP":"2001:db8::53",
                "DomesticDNSDomains":["full:example.cn", "geosite:cn"]}),
            vec![],
            "vless",
        ),
        (
            "explicit-empty-domains",
            json!({"RemoteDNSType":"DoU", "RemoteDNSIP":"1.1.1.1", "DomesticDNSType":"DoU",
                "DomesticDNSIP":"8.8.8.8", "DomesticDNSDomains": []}),
            vec![],
            "vless",
        ),
        (
            "named-doh-without-bootstrap",
            json!({"RemoteDNSType":"DoH", "RemoteDNSDomain":"https://dns.example/dns-query",
                "DomesticDNSType":"DoH", "DomesticDNSDomain":"https://domestic.example/dns-query",
                "DomesticDNSDomains":["domain:example.ru"]}),
            vec![],
            "vless",
        ),
        (
            "ip-doh",
            json!({"RemoteDNSType":"DoH", "RemoteDNSDomain":"https://1.1.1.1/dns-query",
                "DomesticDNSType":"DoU", "DomesticDNSIP":"77.88.8.8"}),
            vec![],
            "vless",
        ),
        (
            "managed-dns-list",
            json!({"RemoteDNSType":"DoU", "RemoteDNSIP":"1.1.1.1", "DomesticDNSType":"DoU",
                "DomesticDNSIP":"8.8.8.8", "ManagedSources": source("dns")}),
            vec![(
                "list-a",
                &["domain:corp.example", "domain:git.corp.example"][..],
            )],
            "vless",
        ),
        (
            "managed-dns-list-empty",
            json!({"RemoteDNSType":"DoU", "RemoteDNSIP":"1.1.1.1", "DomesticDNSType":"DoU",
                "DomesticDNSIP":"8.8.8.8", "ManagedSources": source("dns")}),
            vec![("list-a", &[][..])],
            "vless",
        ),
        (
            "managed-dns-list-and-domains",
            json!({"RemoteDNSType":"DoU", "RemoteDNSIP":"1.1.1.1", "DomesticDNSType":"DoU",
                "DomesticDNSIP":"8.8.8.8", "DomesticDNSDomains": ["geosite:ru"],
                "ManagedSources": source("dns")}),
            vec![("list-a", &["domain:corp.example"][..])],
            "vless",
        ),
        (
            "fake-dns-explicit",
            json!({"RemoteDNSType":"DoU", "RemoteDNSIP":"1.1.1.1", "DomesticDNSType":"DoU",
                "DomesticDNSIP":"8.8.8.8", "DomesticDNSDomains": ["geosite:ru"], "FakeDNS": "true"}),
            vec![],
            "vless",
        ),
        (
            "hosts",
            json!({"RemoteDNSType":"DoH", "RemoteDNSDomain":"https://remote.example/dns-query",
                "RemoteDNSIP":"192.0.2.1", "DomesticDNSType":"DoU", "DomesticDNSIP":"8.8.8.8",
                "DnsHosts": {"NAS.Home.Example": "192.0.2.10", "domain:printer.example": "192.0.2.11"}}),
            vec![],
            "vless",
        ),
        (
            "http-proxy",
            json!({"RemoteDNSType":"DoH", "RemoteDNSDomain":"https://1.1.1.1/dns-query",
                "DomesticDNSType":"DoU", "DomesticDNSIP":"8.8.8.8"}),
            vec![],
            "http",
        ),
    ]
}

fn snapshot() -> Value {
    let mut out = serde_json::Map::new();
    for (name, profile, lists, protocol) in cases() {
        let routes = route_model(profile, &lists);
        let config = compile_xray_outbound_config_with_options(
            outbound(protocol),
            &routes,
            10890,
            PacketBackend::NativeTun2Proxy,
            1500,
            &RuntimeOptions::default(),
        )
        .unwrap();
        // The route model itself is stored by the apps: its JSON stays as it was too.
        out.insert(
            name.to_owned(),
            json!({"routeModel": routes, "outbound": dns_parts(&config)}),
        );
        // A full-config profile compiled under the routing profile's DNS.
        let full = json!({"outbounds": [outbound(protocol)], "dns": {"servers": ["192.0.2.99"]}});
        let options = RuntimeOptions {
            profile_dns_mode: crate::model::ProfileDnsMode::Routing,
            ..RuntimeOptions::default()
        };
        let compiled = compile_profile(
            full,
            Some(&routes),
            1080,
            PacketBackend::NativeTun2Proxy,
            1500,
            &options,
            None,
        )
        .unwrap();
        out.insert(format!("{name}/profile"), dns_parts(&compiled.config));
    }
    Value::Object(out)
}

#[test]
fn legacy_profiles_compile_their_dns_as_before() {
    let current = snapshot();
    if std::env::var_os("ELARNI_WRITE_DNS_FIXTURE").is_some() {
        std::fs::write(
            FIXTURE,
            serde_json::to_string_pretty(&current).unwrap() + "\n",
        )
        .unwrap();
    }
    let expected: Value = serde_json::from_str(&std::fs::read_to_string(FIXTURE).unwrap()).unwrap();
    for (name, value) in expected.as_object().unwrap() {
        assert_eq!(&current[name], value, "{name}");
    }
    assert_eq!(current, expected);
}
