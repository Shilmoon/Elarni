//! Shared portable settings defaults, migration, validation, and runtime projection
//! for the v1 `"settingsPlan"` FFI operation.
//!
//! Credentials, `inboundCredentialRef`, OS-only fields, fresh-install On Demand
//! defaults, CIDR route algebra, and per-app validation stay in each platform host.

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};

use crate::compiler::validate_custom_dns;
use crate::model::{PreferredIp, ProfileDnsMode, RuntimeOptions, TlsFingerprint};

const DEFAULT_SOCKS_PORT: u16 = 10_890;
const DEFAULT_HTTP_PORT: u16 = 10_891;
const DEFAULT_SUBSCRIPTION_AUTO_UPDATE_HOURS: u32 = 4;
const DEFAULT_MEMORY_LIMIT_MB: u32 = 0;
const DEFAULT_TCP_MAX_CONNECTIONS: u32 = 2_048;
const DEFAULT_UDP_MAX_CONNECTIONS: u32 = 1_024;
const DEFAULT_LOG_LEVEL: &str = "warning";
const DEFAULT_INCLUDED_ROUTES: &[&str] = &["0.0.0.0/0", "::/0"];

const LOG_LEVELS: &[&str] = &["none", "error", "warning", "info", "debug"];
const PROBE_MODES: &[&str] = &["proxy", "tcp", "icmp"];

/// Credential keys that must never cross into `settingsPlan`.
const FORBIDDEN_CREDENTIAL_KEYS: &[&str] =
    &["inboundCredentialRef", "inboundCredentials", "inboundAuth"];

/// Non-runtime UI and preference keys stripped from `runtimeSettings`.
/// Keys beginning with `"probe"` are also stripped.
const NON_RUNTIME_KEYS: &[&str] = &[
    "theme",
    "accent",
    "sort",
    "favoritesFirst",
    "expiryReminders",
    "subscriptionAutoUpdateHours",
    "onDemandEnabled",
    "disconnectOnSleep",
    "monitoringEnabled",
    "launchAtBoot",
    "logLevel",
    "updateFeedURL",
    "autoUpdate",
    "allowExternalControl",
    "connectOnUntrustedWiFi",
    "trustedWiFiNetworks",
    "protectOnFailure",
];

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum SettingsPlatform {
    Windows,
    Linux,
    Macos,
    Ios,
    Android,
}

impl SettingsPlatform {
    fn is_apple(self) -> bool {
        matches!(self, Self::Macos | Self::Ios)
    }

    fn rejects_equal_ports(self, http_inbound_enabled: bool) -> bool {
        if self.is_apple() {
            http_inbound_enabled
        } else {
            true
        }
    }

    fn min_memory_limit_mb(self) -> u32 {
        if self == Self::Macos { 51 } else { 40 }
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct DefaultsRequest {
    #[allow(dead_code)]
    pub op: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ValidateRequest {
    #[allow(dead_code)]
    pub op: String,
    pub platform: SettingsPlatform,
    pub settings: Map<String, Value>,
    pub has_credentials: bool,
    #[serde(default)]
    pub initial_load: bool,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RuntimeRequest {
    #[allow(dead_code)]
    pub op: String,
    pub platform: SettingsPlatform,
    pub settings: Map<String, Value>,
    #[serde(default)]
    pub node_ip_preference: Option<String>,
}

fn preferred_ip_str(value: PreferredIp) -> &'static str {
    match value {
        PreferredIp::Ipv4 => "ipv4",
        PreferredIp::Ipv6 => "ipv6",
        PreferredIp::Automatic => "automatic",
    }
}

fn parse_preferred_ip(value: &str) -> Option<PreferredIp> {
    serde_json::from_value(Value::String(value.to_owned())).ok()
}

fn profile_dns_mode_str(value: ProfileDnsMode) -> &'static str {
    match value {
        ProfileDnsMode::Inherit => "inherit",
        ProfileDnsMode::Routing => "routing",
        ProfileDnsMode::Default => "default",
        ProfileDnsMode::Custom => "custom",
    }
}

fn parse_profile_dns_mode(value: &str) -> Option<ProfileDnsMode> {
    serde_json::from_value(Value::String(value.to_owned())).ok()
}

fn tls_fingerprint_str(value: TlsFingerprint) -> &'static str {
    value.xray_name().unwrap_or("server")
}

fn parse_tls_fingerprint(value: &str) -> Option<TlsFingerprint> {
    serde_json::from_value(Value::String(value.to_owned())).ok()
}

fn has_forbidden_credential_key(settings: &Map<String, Value>) -> bool {
    FORBIDDEN_CREDENTIAL_KEYS
        .iter()
        .any(|key| settings.contains_key(*key))
}

fn is_non_runtime_key(key: &str) -> bool {
    NON_RUNTIME_KEYS.contains(&key) || key.starts_with("probe")
}

fn opt_bool(map: &Map<String, Value>, key: &str, default: bool) -> Result<bool, &'static str> {
    match map.get(key) {
        None => Ok(default),
        Some(Value::Bool(flag)) => Ok(*flag),
        Some(_) => Err("invalid_settings"),
    }
}

fn opt_i64(map: &Map<String, Value>, key: &str, default: i64) -> Result<i64, &'static str> {
    match map.get(key) {
        None => Ok(default),
        Some(Value::Number(num)) => num.as_i64().ok_or("invalid_settings"),
        Some(_) => Err("invalid_settings"),
    }
}

fn opt_str<'a>(
    map: &'a Map<String, Value>,
    key: &str,
    default: &'a str,
) -> Result<&'a str, &'static str> {
    match map.get(key) {
        None => Ok(default),
        Some(Value::String(text)) => Ok(text.as_str()),
        Some(_) => Err("invalid_settings"),
    }
}

fn opt_nullable_str<'a>(
    map: &'a Map<String, Value>,
    key: &str,
    default: &'a str,
) -> Result<(&'a str, bool), &'static str> {
    match map.get(key) {
        None | Some(Value::Null) => Ok((default, false)),
        Some(Value::String(text)) => Ok((text.as_str(), true)),
        Some(_) => Err("invalid_settings"),
    }
}

fn opt_string_vec(
    map: &Map<String, Value>,
    key: &str,
    default: &[&str],
    error: &'static str,
) -> Result<Vec<String>, &'static str> {
    match map.get(key) {
        None => Ok(default.iter().map(|item| (*item).to_owned()).collect()),
        Some(Value::Array(items)) => items
            .iter()
            .map(|item| item.as_str().map(str::to_owned).ok_or(error))
            .collect(),
        Some(_) => Err(error),
    }
}

fn valid_fragment_range(value: &str, min: u32, max: u32) -> bool {
    if value.len() > 11 {
        return false;
    }
    let mut parts = value.split('-');
    let Some(first) = parts.next() else {
        return false;
    };
    let second = parts.next();
    if parts.next().is_some() {
        return false;
    }
    let parse = |part: &str| -> Option<u32> {
        if part.is_empty() || !part.bytes().all(|byte| byte.is_ascii_digit()) {
            return None;
        }
        part.parse::<u64>().ok().and_then(|n| u32::try_from(n).ok())
    };
    let Some(low) = parse(first) else {
        return false;
    };
    let high = match second {
        Some(part) => match parse(part) {
            Some(value) => value,
            None => return false,
        },
        None => low,
    };
    low >= min && low <= high && high <= max
}

fn valid_trusted_wifi(networks: &[String]) -> bool {
    networks.len() <= 64
        && networks.iter().all(|name| {
            !name.is_empty()
                && name.len() <= 32
                && name
                    .chars()
                    .all(|ch| (ch as u32) >= 0x20 && (ch as u32) != 0x7f)
        })
}

/// Shared portable defaults (`op: "defaults"`). Platform-only fields and OS-specific
/// fresh-install On Demand defaults stay in each host.
pub fn defaults() -> Value {
    let runtime = RuntimeOptions::default();
    json!({
        "schemaVersion": 1,
        "socksPort": DEFAULT_SOCKS_PORT,
        "httpPort": DEFAULT_HTTP_PORT,
        "httpInboundEnabled": runtime.http_inbound_enabled,
        "allowLAN": runtime.allow_lan,
        "inboundAuthEnabled": false,
        "subscriptionAutoUpdateHours": DEFAULT_SUBSCRIPTION_AUTO_UPDATE_HOURS,
        "preferredIP": preferred_ip_str(runtime.preferred_ip),
        "profilePreferredIP": "inherit",
        "profileDNSMode": profile_dns_mode_str(runtime.profile_dns_mode),
        "useDNSFromJSON": runtime.use_dns_from_json,
        "sniffingEnabled": runtime.sniffing_enabled,
        "fragmentationEnabled": runtime.fragmentation_enabled,
        "fragmentPackets": runtime.fragment_packets,
        "fragmentLength": runtime.fragment_length,
        "fragmentInterval": runtime.fragment_interval,
        "muxEnabled": runtime.mux_enabled,
        "tlsFingerprint": tls_fingerprint_str(runtime.tls_fingerprint),
        "memoryLimitMB": DEFAULT_MEMORY_LIMIT_MB,
        "idleTimeoutSeconds": runtime.connection_idle_seconds,
        "tcpMaxConnections": DEFAULT_TCP_MAX_CONNECTIONS,
        "udpMaxConnections": DEFAULT_UDP_MAX_CONNECTIONS,
        "logLevel": DEFAULT_LOG_LEVEL,
        "includedRoutes": DEFAULT_INCLUDED_ROUTES,
        "excludedRoutes": [],
        "trustedWiFiNetworks": [],
    })
}

/// Validates and normalizes portable settings (`op: "validate"`).
/// Returns `Err` only for protocol/security violations (mapped to `ELARNI_STATUS_INVALID_ARGUMENT`);
/// user validation errors return `Ok({"schemaVersion": 1, "ok": false, "error": <code>})`.
pub fn validate(req: &ValidateRequest) -> Result<Value, &'static str> {
    if has_forbidden_credential_key(&req.settings) {
        return Err("settings must not contain credentials");
    }
    Ok(match validate_inner(req) {
        Ok(reply) => reply,
        Err(error) => json!({
            "schemaVersion": 1,
            "ok": false,
            "error": error,
        }),
    })
}

fn validate_inner(req: &ValidateRequest) -> Result<Value, &'static str> {
    let defaults = RuntimeOptions::default();
    let s = &req.settings;

    if opt_i64(s, "schemaVersion", 1)? != 1 {
        return Err("invalid_settings");
    }

    let socks_port = opt_i64(s, "socksPort", i64::from(DEFAULT_SOCKS_PORT))?;
    let http_port = opt_i64(s, "httpPort", i64::from(DEFAULT_HTTP_PORT))?;
    if !(1..=65_535).contains(&socks_port) || !(1..=65_535).contains(&http_port) {
        return Err("invalid_settings");
    }
    let socks_port = socks_port as u16;
    let http_port = http_port as u16;

    let http_inbound_enabled = opt_bool(s, "httpInboundEnabled", defaults.http_inbound_enabled)?;
    let allow_lan = opt_bool(s, "allowLAN", defaults.allow_lan)?;
    let inbound_auth_enabled = opt_bool(s, "inboundAuthEnabled", false)?;
    if socks_port == http_port && req.platform.rejects_equal_ports(http_inbound_enabled) {
        return Err("invalid_settings");
    }

    let auto_update_hours = opt_i64(
        s,
        "subscriptionAutoUpdateHours",
        i64::from(DEFAULT_SUBSCRIPTION_AUTO_UPDATE_HOURS),
    )?;
    if !(1..=168).contains(&auto_update_hours) {
        return Err("invalid_settings");
    }

    let idle_timeout_seconds = opt_i64(
        s,
        "idleTimeoutSeconds",
        i64::from(defaults.connection_idle_seconds),
    )?;
    if !(30..=3_600).contains(&idle_timeout_seconds) {
        return Err("invalid_settings");
    }

    let tcp_max_connections = opt_i64(
        s,
        "tcpMaxConnections",
        i64::from(DEFAULT_TCP_MAX_CONNECTIONS),
    )?;
    let udp_max_connections = opt_i64(
        s,
        "udpMaxConnections",
        i64::from(DEFAULT_UDP_MAX_CONNECTIONS),
    )?;
    if !(1..=4_096).contains(&tcp_max_connections) || !(1..=4_096).contains(&udp_max_connections) {
        return Err("invalid_settings");
    }

    let raw_memory = opt_i64(s, "memoryLimitMB", i64::from(DEFAULT_MEMORY_LIMIT_MB))?;
    if !(0..=4_096).contains(&raw_memory) {
        return Err("invalid_settings");
    }
    let mut memory_limit_mb = raw_memory as u32;
    let mut migrated_memory_limit = false;
    if req.platform == SettingsPlatform::Macos
        && req.initial_load
        && (40..=50).contains(&memory_limit_mb)
    {
        memory_limit_mb = 0;
        migrated_memory_limit = true;
    } else if memory_limit_mb != 0
        && !(req.platform.min_memory_limit_mb()..=4_096).contains(&memory_limit_mb)
    {
        return Err("invalid_settings");
    }

    let preferred_ip = parse_preferred_ip(opt_str(
        s,
        "preferredIP",
        preferred_ip_str(defaults.preferred_ip),
    )?)
    .ok_or("invalid_settings")?;

    let (profile_ip_raw, _) = opt_nullable_str(s, "profilePreferredIP", "inherit")?;
    let profile_preferred_ip = if profile_ip_raw == "inherit" {
        None
    } else {
        Some(parse_preferred_ip(profile_ip_raw).ok_or("invalid_settings")?)
    };

    let raw_use_dns = opt_bool(s, "useDNSFromJSON", defaults.use_dns_from_json)?;
    let (dns_mode_raw, dns_mode_explicit) = opt_nullable_str(
        s,
        "profileDNSMode",
        profile_dns_mode_str(defaults.profile_dns_mode),
    )?;
    let profile_dns_mode = if dns_mode_explicit {
        parse_profile_dns_mode(dns_mode_raw).ok_or("invalid_settings")?
    } else if !raw_use_dns {
        ProfileDnsMode::Default
    } else {
        ProfileDnsMode::Inherit
    };
    let use_dns_from_json = profile_dns_mode != ProfileDnsMode::Default;

    let (tls_fp_raw, _) = opt_nullable_str(
        s,
        "tlsFingerprint",
        tls_fingerprint_str(defaults.tls_fingerprint),
    )?;
    let tls_fingerprint = parse_tls_fingerprint(tls_fp_raw).ok_or("invalid_settings")?;

    let log_level = opt_str(s, "logLevel", DEFAULT_LOG_LEVEL)?;
    if !LOG_LEVELS.contains(&log_level) {
        return Err("invalid_settings");
    }

    let probe_mode = match s.get("probeMode") {
        None | Some(Value::Null) => None,
        Some(Value::String(mode)) if mode == "activeProxy" => Some("proxy"),
        Some(Value::String(mode)) if PROBE_MODES.contains(&mode.as_str()) => Some(mode.as_str()),
        Some(_) => return Err("invalid_settings"),
    };

    let sniffing_enabled = opt_bool(s, "sniffingEnabled", defaults.sniffing_enabled)?;
    let fragmentation_enabled =
        opt_bool(s, "fragmentationEnabled", defaults.fragmentation_enabled)?;
    let mux_enabled = opt_bool(s, "muxEnabled", defaults.mux_enabled)?;

    let fragment_packets = opt_str(s, "fragmentPackets", &defaults.fragment_packets)?;
    let fragment_length = opt_str(s, "fragmentLength", &defaults.fragment_length)?;
    let fragment_interval = opt_str(s, "fragmentInterval", &defaults.fragment_interval)?;
    if (fragment_packets != "tlshello" && !valid_fragment_range(fragment_packets, 1, 65_535))
        || !valid_fragment_range(fragment_length, 1, 65_535)
        || !valid_fragment_range(fragment_interval, 0, 1_000)
    {
        return Err("invalid_settings");
    }

    // Inactive Custom DNS drafts are still validated on save so a refused draft never persists.
    let custom_dns = match s.get("customDNS") {
        None | Some(Value::Null) => None,
        Some(custom @ Value::Object(_)) => {
            validate_custom_dns(custom).map_err(|_| "invalid_settings")?;
            Some(custom.clone())
        }
        Some(_) => return Err("invalid_settings"),
    };

    if (allow_lan && !inbound_auth_enabled) || (inbound_auth_enabled && !req.has_credentials) {
        return Err("inbound_credentials_required");
    }

    let trusted_wifi = opt_string_vec(s, "trustedWiFiNetworks", &[], "invalid_trusted_wifi")?;
    if !valid_trusted_wifi(&trusted_wifi) {
        return Err("invalid_trusted_wifi");
    }

    let included_routes = opt_string_vec(
        s,
        "includedRoutes",
        DEFAULT_INCLUDED_ROUTES,
        "invalid_settings",
    )?;
    let excluded_routes = opt_string_vec(s, "excludedRoutes", &[], "invalid_settings")?;
    if included_routes.is_empty() || included_routes.len() > 64 || excluded_routes.len() > 64 {
        return Err("invalid_settings");
    }

    let mut normalized = Map::new();
    normalized.insert("schemaVersion".into(), json!(1));
    normalized.insert("socksPort".into(), json!(socks_port));
    normalized.insert("httpPort".into(), json!(http_port));
    normalized.insert("httpInboundEnabled".into(), json!(http_inbound_enabled));
    normalized.insert("allowLAN".into(), json!(allow_lan));
    normalized.insert("inboundAuthEnabled".into(), json!(inbound_auth_enabled));
    normalized.insert(
        "subscriptionAutoUpdateHours".into(),
        json!(auto_update_hours),
    );
    normalized.insert("preferredIP".into(), json!(preferred_ip_str(preferred_ip)));
    match profile_preferred_ip {
        Some(ip) => {
            normalized.insert("profilePreferredIP".into(), json!(preferred_ip_str(ip)));
        }
        None if req.platform != SettingsPlatform::Macos => {
            normalized.insert("profilePreferredIP".into(), json!("inherit"));
        }
        None => {}
    }
    normalized.insert(
        "profileDNSMode".into(),
        json!(profile_dns_mode_str(profile_dns_mode)),
    );
    normalized.insert("useDNSFromJSON".into(), json!(use_dns_from_json));
    if let Some(custom) = custom_dns {
        normalized.insert("customDNS".into(), custom);
    }
    if let Some(mode) = probe_mode {
        normalized.insert("probeMode".into(), json!(mode));
    }
    normalized.insert("sniffingEnabled".into(), json!(sniffing_enabled));
    normalized.insert("fragmentationEnabled".into(), json!(fragmentation_enabled));
    normalized.insert("fragmentPackets".into(), json!(fragment_packets));
    normalized.insert("fragmentLength".into(), json!(fragment_length));
    normalized.insert("fragmentInterval".into(), json!(fragment_interval));
    normalized.insert("muxEnabled".into(), json!(mux_enabled));
    normalized.insert(
        "tlsFingerprint".into(),
        json!(tls_fingerprint_str(tls_fingerprint)),
    );
    normalized.insert("memoryLimitMB".into(), json!(memory_limit_mb));
    normalized.insert("idleTimeoutSeconds".into(), json!(idle_timeout_seconds));
    normalized.insert("tcpMaxConnections".into(), json!(tcp_max_connections));
    normalized.insert("udpMaxConnections".into(), json!(udp_max_connections));
    normalized.insert("logLevel".into(), json!(log_level));
    normalized.insert("includedRoutes".into(), json!(included_routes));
    normalized.insert("excludedRoutes".into(), json!(excluded_routes));
    normalized.insert("trustedWiFiNetworks".into(), json!(trusted_wifi));

    Ok(json!({
        "schemaVersion": 1,
        "ok": true,
        "migratedMemoryLimit": migrated_memory_limit,
        "normalized": Value::Object(normalized),
    }))
}

/// Projects validated settings into `effectivePreferredIp`, `profilePreferredIp`,
/// `runtimeSettings` (with UI/preference/probe keys and inactive Custom DNS stripped),
/// and `compilerRuntime` ready for `compileProfile` (`op: "runtime"`).
pub fn runtime(req: &RuntimeRequest) -> Result<Value, &'static str> {
    if has_forbidden_credential_key(&req.settings) {
        return Err("settings must not contain credentials");
    }
    let defaults = RuntimeOptions::default();
    let s = &req.settings;

    if opt_i64(s, "schemaVersion", 1)? != 1 {
        return Err("invalid schemaVersion");
    }
    let socks_port = opt_i64(s, "socksPort", i64::from(DEFAULT_SOCKS_PORT))?;
    let http_port = opt_i64(s, "httpPort", i64::from(DEFAULT_HTTP_PORT))?;
    if !(1..=65_535).contains(&socks_port) || !(1..=65_535).contains(&http_port) {
        return Err("invalid port");
    }
    let socks_port = socks_port as u16;
    let http_port = http_port as u16;

    let http_inbound_enabled = opt_bool(s, "httpInboundEnabled", defaults.http_inbound_enabled)?;
    let allow_lan = opt_bool(s, "allowLAN", defaults.allow_lan)?;
    let inbound_auth_enabled = opt_bool(s, "inboundAuthEnabled", false)?;

    let preferred_ip = parse_preferred_ip(opt_str(
        s,
        "preferredIP",
        preferred_ip_str(defaults.preferred_ip),
    )?)
    .ok_or("invalid preferredIP")?;

    let (profile_ip_raw, _) = opt_nullable_str(s, "profilePreferredIP", "inherit")?;
    let profile_preferred_ip = if profile_ip_raw == "inherit" {
        None
    } else {
        Some(parse_preferred_ip(profile_ip_raw).ok_or("invalid profilePreferredIP")?)
    };

    let node_ip = match req.node_ip_preference.as_deref() {
        None | Some("") | Some("inherit") => None,
        Some(value) => Some(parse_preferred_ip(value).ok_or("invalid nodeIpPreference")?),
    };

    let raw_use_dns = opt_bool(s, "useDNSFromJSON", defaults.use_dns_from_json)?;
    let (dns_mode_raw, dns_mode_explicit) = opt_nullable_str(
        s,
        "profileDNSMode",
        profile_dns_mode_str(defaults.profile_dns_mode),
    )?;
    let profile_dns_mode = if dns_mode_explicit {
        parse_profile_dns_mode(dns_mode_raw).ok_or("invalid profileDNSMode")?
    } else if !raw_use_dns {
        ProfileDnsMode::Default
    } else {
        ProfileDnsMode::Inherit
    };
    let use_dns_from_json = profile_dns_mode != ProfileDnsMode::Default;

    let sniffing_enabled = opt_bool(s, "sniffingEnabled", defaults.sniffing_enabled)?;
    let fragmentation_enabled =
        opt_bool(s, "fragmentationEnabled", defaults.fragmentation_enabled)?;
    let fragment_packets = opt_str(s, "fragmentPackets", &defaults.fragment_packets)?;
    let fragment_length = opt_str(s, "fragmentLength", &defaults.fragment_length)?;
    let fragment_interval = opt_str(s, "fragmentInterval", &defaults.fragment_interval)?;
    let mux_enabled = opt_bool(s, "muxEnabled", defaults.mux_enabled)?;

    let (tls_fp_raw, tls_fp_explicit) = opt_nullable_str(
        s,
        "tlsFingerprint",
        tls_fingerprint_str(defaults.tls_fingerprint),
    )?;
    let tls_fingerprint = parse_tls_fingerprint(tls_fp_raw).ok_or("invalid tlsFingerprint")?;

    let memory_limit_mb = opt_i64(s, "memoryLimitMB", i64::from(DEFAULT_MEMORY_LIMIT_MB))?;
    let idle_timeout_seconds = opt_i64(
        s,
        "idleTimeoutSeconds",
        i64::from(defaults.connection_idle_seconds),
    )?;
    let tcp_max_connections = opt_i64(
        s,
        "tcpMaxConnections",
        i64::from(DEFAULT_TCP_MAX_CONNECTIONS),
    )?;
    let udp_max_connections = opt_i64(
        s,
        "udpMaxConnections",
        i64::from(DEFAULT_UDP_MAX_CONNECTIONS),
    )?;
    if memory_limit_mb < 0
        || idle_timeout_seconds < 0
        || tcp_max_connections < 0
        || udp_max_connections < 0
    {
        return Err("invalid runtime limits");
    }

    let included_routes = opt_string_vec(
        s,
        "includedRoutes",
        DEFAULT_INCLUDED_ROUTES,
        "invalid routes",
    )?;
    let excluded_routes = opt_string_vec(s, "excludedRoutes", &[], "invalid routes")?;

    let custom_dns = match s.get("customDNS") {
        None | Some(Value::Null) => None,
        Some(custom @ Value::Object(_)) => Some(custom.clone()),
        Some(_) => return Err("invalid customDNS"),
    };

    // Full-profile override (`profilePreferredIP`) stays scoped to full profiles; a per-server
    // `nodeIpPreference` overrides both ordinary outbounds and full profiles.
    let outbound_preferred_ip = node_ip.unwrap_or(preferred_ip);
    let profile_preferred_ip_override = node_ip.or(profile_preferred_ip);
    let effective_preferred_ip = profile_preferred_ip_override.unwrap_or(preferred_ip);

    let mut runtime_settings = Map::new();
    for (key, value) in s {
        if !is_non_runtime_key(key) && key != "customDNS" {
            runtime_settings.insert(key.clone(), value.clone());
        }
    }
    runtime_settings.insert("schemaVersion".into(), json!(1));
    runtime_settings.insert("socksPort".into(), json!(socks_port));
    runtime_settings.insert("httpPort".into(), json!(http_port));
    runtime_settings.insert("httpInboundEnabled".into(), json!(http_inbound_enabled));
    runtime_settings.insert("allowLAN".into(), json!(allow_lan));
    runtime_settings.insert("inboundAuthEnabled".into(), json!(inbound_auth_enabled));
    runtime_settings.insert(
        "preferredIP".into(),
        json!(preferred_ip_str(outbound_preferred_ip)),
    );
    match profile_preferred_ip_override {
        Some(ip) => {
            runtime_settings.insert("profilePreferredIP".into(), json!(preferred_ip_str(ip)));
        }
        None if req.platform.is_apple() => {
            runtime_settings.remove("profilePreferredIP");
        }
        None => {
            runtime_settings.insert("profilePreferredIP".into(), json!("inherit"));
        }
    }
    runtime_settings.insert(
        "profileDNSMode".into(),
        json!(profile_dns_mode_str(profile_dns_mode)),
    );
    runtime_settings.insert("useDNSFromJSON".into(), json!(use_dns_from_json));
    if profile_dns_mode == ProfileDnsMode::Custom
        && let Some(custom) = &custom_dns
    {
        runtime_settings.insert("customDNS".into(), custom.clone());
    }
    runtime_settings.insert("sniffingEnabled".into(), json!(sniffing_enabled));
    runtime_settings.insert("fragmentationEnabled".into(), json!(fragmentation_enabled));
    runtime_settings.insert("fragmentPackets".into(), json!(fragment_packets));
    runtime_settings.insert("fragmentLength".into(), json!(fragment_length));
    runtime_settings.insert("fragmentInterval".into(), json!(fragment_interval));
    runtime_settings.insert("muxEnabled".into(), json!(mux_enabled));
    if req.platform.is_apple() && !tls_fp_explicit {
        runtime_settings.remove("tlsFingerprint");
    } else {
        runtime_settings.insert(
            "tlsFingerprint".into(),
            json!(tls_fingerprint_str(tls_fingerprint)),
        );
    }
    runtime_settings.insert("memoryLimitMB".into(), json!(memory_limit_mb));
    runtime_settings.insert("idleTimeoutSeconds".into(), json!(idle_timeout_seconds));
    runtime_settings.insert("tcpMaxConnections".into(), json!(tcp_max_connections));
    runtime_settings.insert("udpMaxConnections".into(), json!(udp_max_connections));
    runtime_settings.insert("includedRoutes".into(), json!(included_routes));
    runtime_settings.insert("excludedRoutes".into(), json!(excluded_routes));

    let mut compiler_runtime = Map::new();
    compiler_runtime.insert("fragmentationEnabled".into(), json!(fragmentation_enabled));
    compiler_runtime.insert("fragmentPackets".into(), json!(fragment_packets));
    compiler_runtime.insert("fragmentLength".into(), json!(fragment_length));
    compiler_runtime.insert("fragmentInterval".into(), json!(fragment_interval));
    compiler_runtime.insert("muxEnabled".into(), json!(mux_enabled));
    compiler_runtime.insert(
        "tlsFingerprint".into(),
        json!(tls_fingerprint_str(tls_fingerprint)),
    );
    compiler_runtime.insert(
        "preferredIp".into(),
        json!(preferred_ip_str(outbound_preferred_ip)),
    );
    compiler_runtime.insert("connectionIdleSeconds".into(), json!(idle_timeout_seconds));
    compiler_runtime.insert("sniffingEnabled".into(), json!(sniffing_enabled));
    compiler_runtime.insert("httpInboundEnabled".into(), json!(http_inbound_enabled));
    compiler_runtime.insert("httpPort".into(), json!(http_port));
    compiler_runtime.insert("allowLan".into(), json!(allow_lan));
    compiler_runtime.insert("useDnsFromJson".into(), json!(use_dns_from_json));
    compiler_runtime.insert(
        "profileDnsMode".into(),
        json!(profile_dns_mode_str(profile_dns_mode)),
    );
    if profile_dns_mode == ProfileDnsMode::Custom
        && let Some(custom) = custom_dns
    {
        compiler_runtime.insert("customDns".into(), custom);
    }

    let mut reply = Map::new();
    reply.insert("schemaVersion".into(), json!(1));
    reply.insert(
        "effectivePreferredIp".into(),
        json!(preferred_ip_str(effective_preferred_ip)),
    );
    if let Some(ip) = profile_preferred_ip_override {
        reply.insert("profilePreferredIp".into(), json!(preferred_ip_str(ip)));
    }
    reply.insert("runtimeSettings".into(), Value::Object(runtime_settings));
    reply.insert("compilerRuntime".into(), Value::Object(compiler_runtime));
    Ok(Value::Object(reply))
}
