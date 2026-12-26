//! Shared portable settings defaults, migration, validation, and runtime projection
//! for the v1 `"settingsPlan"` FFI operation.
//!
//! Credentials, `inboundCredentialRef`, OS-only fields, fresh-install On Demand
//! defaults, CIDR route algebra, and per-app validation stay in each platform host.

use serde::{Deserialize, Serialize, de::DeserializeOwned};
use serde_json::{Map, Value, json};

use crate::compiler::{valid_fragment_range, validate_custom_dns};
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

/// Exhaustive allowlist of portable settings keys accepted by `settingsPlan`.
/// OS-only settings (per-app rules, kill-switch/On Demand flags, bootstrap DNS,
/// update/UI preferences) must stay in each platform host.
const PORTABLE_SETTINGS_KEYS: &[&str] = &[
    "schemaVersion",
    "socksPort",
    "httpPort",
    "httpInboundEnabled",
    "allowLAN",
    "inboundAuthEnabled",
    "subscriptionAutoUpdateHours",
    "preferredIP",
    "profilePreferredIP",
    "profileDNSMode",
    "useDNSFromJSON",
    "customDNS",
    "probeMode",
    "sniffingEnabled",
    "fragmentationEnabled",
    "fragmentPackets",
    "fragmentLength",
    "fragmentInterval",
    "muxEnabled",
    "tlsFingerprint",
    "memoryLimitMB",
    "idleTimeoutSeconds",
    "tcpMaxConnections",
    "udpMaxConnections",
    "logLevel",
    "includedRoutes",
    "excludedRoutes",
    "trustedWiFiNetworks",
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

fn has_non_portable_key(settings: &Map<String, Value>) -> bool {
    settings
        .keys()
        .any(|key| !PORTABLE_SETTINGS_KEYS.contains(&key.as_str()))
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

/// An enum by its name; none when [value] is.
fn opt_enum<T: DeserializeOwned>(value: Option<&Value>) -> Result<Option<T>, &'static str> {
    match value {
        None => Ok(None),
        Some(name @ Value::String(_)) => T::deserialize(name)
            .map(Some)
            .map_err(|_| "invalid_settings"),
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
        "preferredIP": runtime.preferred_ip,
        "profilePreferredIP": "inherit",
        "profileDNSMode": runtime.profile_dns_mode,
        "useDNSFromJSON": runtime.use_dns_from_json,
        "sniffingEnabled": runtime.sniffing_enabled,
        "fragmentationEnabled": runtime.fragmentation_enabled,
        "fragmentPackets": runtime.fragment_packets,
        "fragmentLength": runtime.fragment_length,
        "fragmentInterval": runtime.fragment_interval,
        "muxEnabled": runtime.mux_enabled,
        "tlsFingerprint": runtime.tls_fingerprint,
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

/// The settings that both operations read, before the ranges that only a save checks.
struct PortableSettings<'a> {
    socks_port: u16,
    http_port: u16,
    http_inbound_enabled: bool,
    allow_lan: bool,
    inbound_auth_enabled: bool,
    preferred_ip: PreferredIp,
    profile_preferred_ip: Option<PreferredIp>,
    profile_dns_mode: ProfileDnsMode,
    custom_dns: Option<&'a Value>,
    tls_fingerprint: Option<TlsFingerprint>,
    sniffing_enabled: bool,
    fragmentation_enabled: bool,
    fragment_packets: &'a str,
    fragment_length: &'a str,
    fragment_interval: &'a str,
    mux_enabled: bool,
    memory_limit_mb: i64,
    idle_timeout_seconds: i64,
    tcp_max_connections: i64,
    udp_max_connections: i64,
}

impl<'a> PortableSettings<'a> {
    fn read(s: &'a Map<String, Value>, defaults: &'a RuntimeOptions) -> Result<Self, &'static str> {
        if opt_i64(s, "schemaVersion", 1)? != 1 {
            return Err("invalid_settings");
        }
        let port = |key, default: u16| match u16::try_from(opt_i64(s, key, default.into())?) {
            Ok(port) if port != 0 => Ok(port),
            _ => Err("invalid_settings"),
        };
        let given = |key| s.get(key).filter(|value| !value.is_null());
        let use_dns_from_json = opt_bool(s, "useDNSFromJSON", defaults.use_dns_from_json)?;
        let without_mode = if use_dns_from_json {
            ProfileDnsMode::Inherit
        } else {
            ProfileDnsMode::Default
        };
        Ok(Self {
            socks_port: port("socksPort", DEFAULT_SOCKS_PORT)?,
            http_port: port("httpPort", DEFAULT_HTTP_PORT)?,
            http_inbound_enabled: opt_bool(s, "httpInboundEnabled", defaults.http_inbound_enabled)?,
            allow_lan: opt_bool(s, "allowLAN", defaults.allow_lan)?,
            inbound_auth_enabled: opt_bool(s, "inboundAuthEnabled", false)?,
            preferred_ip: opt_enum(s.get("preferredIP"))?.unwrap_or(defaults.preferred_ip),
            profile_preferred_ip: opt_enum(
                given("profilePreferredIP").filter(|value| *value != "inherit"),
            )?,
            profile_dns_mode: opt_enum(given("profileDNSMode"))?.unwrap_or(without_mode),
            custom_dns: match given("customDNS") {
                Some(custom) if !custom.is_object() => return Err("invalid_settings"),
                custom => custom,
            },
            tls_fingerprint: opt_enum(given("tlsFingerprint"))?,
            sniffing_enabled: opt_bool(s, "sniffingEnabled", defaults.sniffing_enabled)?,
            fragmentation_enabled: opt_bool(
                s,
                "fragmentationEnabled",
                defaults.fragmentation_enabled,
            )?,
            fragment_packets: opt_str(s, "fragmentPackets", &defaults.fragment_packets)?,
            fragment_length: opt_str(s, "fragmentLength", &defaults.fragment_length)?,
            fragment_interval: opt_str(s, "fragmentInterval", &defaults.fragment_interval)?,
            mux_enabled: opt_bool(s, "muxEnabled", defaults.mux_enabled)?,
            memory_limit_mb: opt_i64(s, "memoryLimitMB", DEFAULT_MEMORY_LIMIT_MB.into())?,
            idle_timeout_seconds: opt_i64(
                s,
                "idleTimeoutSeconds",
                defaults.connection_idle_seconds.into(),
            )?,
            tcp_max_connections: opt_i64(
                s,
                "tcpMaxConnections",
                DEFAULT_TCP_MAX_CONNECTIONS.into(),
            )?,
            udp_max_connections: opt_i64(
                s,
                "udpMaxConnections",
                DEFAULT_UDP_MAX_CONNECTIONS.into(),
            )?,
        })
    }

    fn use_dns_from_json(&self) -> bool {
        self.profile_dns_mode != ProfileDnsMode::Default
    }
}

/// Validates and normalizes portable settings (`op: "validate"`).
/// Returns `Err` only for protocol/security violations (mapped to `ELARNI_STATUS_INVALID_ARGUMENT`);
/// user validation errors return `Ok({"schemaVersion": 1, "ok": false, "error": <code>})`.
pub fn validate(req: &ValidateRequest) -> Result<Value, &'static str> {
    if has_non_portable_key(&req.settings) {
        return Err("settings must contain portable keys only");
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
    let read = PortableSettings::read(s, &defaults)?;
    if read.socks_port == read.http_port
        && req.platform.rejects_equal_ports(read.http_inbound_enabled)
    {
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

    if !(30..=3_600).contains(&read.idle_timeout_seconds)
        || !(1..=4_096).contains(&read.tcp_max_connections)
        || !(1..=4_096).contains(&read.udp_max_connections)
        || !(0..=4_096).contains(&read.memory_limit_mb)
    {
        return Err("invalid_settings");
    }
    let mut memory_limit_mb = read.memory_limit_mb as u32;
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

    if (read.fragment_packets != "tlshello"
        && !valid_fragment_range(read.fragment_packets, 1, 65_535))
        || !valid_fragment_range(read.fragment_length, 1, 65_535)
        || !valid_fragment_range(read.fragment_interval, 0, 1_000)
    {
        return Err("invalid_settings");
    }

    // Inactive Custom DNS drafts are still validated on save so a refused draft never persists.
    if let Some(custom) = read.custom_dns {
        validate_custom_dns(custom).map_err(|_| "invalid_settings")?;
    }

    if (read.allow_lan && !read.inbound_auth_enabled)
        || (read.inbound_auth_enabled && !req.has_credentials)
    {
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

    let mut normalized = json!({
        "schemaVersion": 1,
        "socksPort": read.socks_port,
        "httpPort": read.http_port,
        "httpInboundEnabled": read.http_inbound_enabled,
        "allowLAN": read.allow_lan,
        "inboundAuthEnabled": read.inbound_auth_enabled,
        "subscriptionAutoUpdateHours": auto_update_hours,
        "preferredIP": read.preferred_ip,
        "profileDNSMode": read.profile_dns_mode,
        "useDNSFromJSON": read.use_dns_from_json(),
        "sniffingEnabled": read.sniffing_enabled,
        "fragmentationEnabled": read.fragmentation_enabled,
        "fragmentPackets": read.fragment_packets,
        "fragmentLength": read.fragment_length,
        "fragmentInterval": read.fragment_interval,
        "muxEnabled": read.mux_enabled,
        "tlsFingerprint": read.tls_fingerprint.unwrap_or(defaults.tls_fingerprint),
        "memoryLimitMB": memory_limit_mb,
        "idleTimeoutSeconds": read.idle_timeout_seconds,
        "tcpMaxConnections": read.tcp_max_connections,
        "udpMaxConnections": read.udp_max_connections,
        "logLevel": log_level,
        "includedRoutes": included_routes,
        "excludedRoutes": excluded_routes,
        "trustedWiFiNetworks": trusted_wifi,
    });
    if let Some(ip) = read.profile_preferred_ip {
        normalized["profilePreferredIP"] = json!(ip);
    } else if req.platform != SettingsPlatform::Macos {
        normalized["profilePreferredIP"] = json!("inherit");
    }
    if let Some(custom) = read.custom_dns {
        normalized["customDNS"] = custom.clone();
    }
    if let Some(mode) = probe_mode {
        normalized["probeMode"] = json!(mode);
    }

    Ok(json!({
        "schemaVersion": 1,
        "ok": true,
        "migratedMemoryLimit": migrated_memory_limit,
        "normalized": normalized,
    }))
}

/// Projects validated settings into `profilePreferredIp`,
/// `runtimeSettings` (with UI/preference/probe keys and inactive Custom DNS stripped),
/// and `compilerRuntime` ready for `compileProfile` (`op: "runtime"`).
pub fn runtime(req: &RuntimeRequest) -> Result<Value, &'static str> {
    if has_non_portable_key(&req.settings) {
        return Err("settings must contain portable keys only");
    }
    let defaults = RuntimeOptions::default();
    let s = &req.settings;
    let read = PortableSettings::read(s, &defaults)?;
    let node_ip = match req.node_ip_preference.as_deref() {
        None | Some("" | "inherit") => None,
        Some(name) => opt_enum(Some(&json!(name)))?,
    };
    if read.memory_limit_mb < 0
        || read.idle_timeout_seconds < 0
        || read.tcp_max_connections < 0
        || read.udp_max_connections < 0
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

    // Full-profile override (`profilePreferredIP`) stays scoped to full profiles; a per-server
    // `nodeIpPreference` overrides both ordinary outbounds and full profiles.
    let outbound_preferred_ip = node_ip.unwrap_or(read.preferred_ip);
    let profile_preferred_ip = node_ip.or(read.profile_preferred_ip);
    let tls_fingerprint = read.tls_fingerprint.unwrap_or(defaults.tls_fingerprint);
    let custom_dns = read
        .custom_dns
        .filter(|_| read.profile_dns_mode == ProfileDnsMode::Custom);

    let mut runtime_settings = json!({
        "schemaVersion": 1,
        "socksPort": read.socks_port,
        "httpPort": read.http_port,
        "httpInboundEnabled": read.http_inbound_enabled,
        "allowLAN": read.allow_lan,
        "inboundAuthEnabled": read.inbound_auth_enabled,
        "preferredIP": outbound_preferred_ip,
        "profileDNSMode": read.profile_dns_mode,
        "useDNSFromJSON": read.use_dns_from_json(),
        "sniffingEnabled": read.sniffing_enabled,
        "fragmentationEnabled": read.fragmentation_enabled,
        "fragmentPackets": read.fragment_packets,
        "fragmentLength": read.fragment_length,
        "fragmentInterval": read.fragment_interval,
        "muxEnabled": read.mux_enabled,
        "memoryLimitMB": read.memory_limit_mb,
        "idleTimeoutSeconds": read.idle_timeout_seconds,
        "tcpMaxConnections": read.tcp_max_connections,
        "udpMaxConnections": read.udp_max_connections,
        "includedRoutes": included_routes,
        "excludedRoutes": excluded_routes,
    });
    if let Some(ip) = profile_preferred_ip {
        runtime_settings["profilePreferredIP"] = json!(ip);
    } else if !req.platform.is_apple() {
        runtime_settings["profilePreferredIP"] = json!("inherit");
    }
    if !req.platform.is_apple() || read.tls_fingerprint.is_some() {
        runtime_settings["tlsFingerprint"] = json!(tls_fingerprint);
    }

    let mut compiler_runtime = json!({
        "fragmentationEnabled": read.fragmentation_enabled,
        "fragmentPackets": read.fragment_packets,
        "fragmentLength": read.fragment_length,
        "fragmentInterval": read.fragment_interval,
        "muxEnabled": read.mux_enabled,
        "tlsFingerprint": tls_fingerprint,
        "preferredIp": outbound_preferred_ip,
        "connectionIdleSeconds": read.idle_timeout_seconds,
        "sniffingEnabled": read.sniffing_enabled,
        "httpInboundEnabled": read.http_inbound_enabled,
        "httpPort": read.http_port,
        "allowLan": read.allow_lan,
        "useDnsFromJson": read.use_dns_from_json(),
        "profileDnsMode": read.profile_dns_mode,
    });
    if let Some(custom) = custom_dns {
        runtime_settings["customDNS"] = custom.clone();
        compiler_runtime["customDns"] = custom.clone();
    }

    let mut reply = json!({
        "schemaVersion": 1,
        "runtimeSettings": runtime_settings,
        "compilerRuntime": compiler_runtime,
    });
    if let Some(ip) = profile_preferred_ip {
        reply["profilePreferredIp"] = json!(ip);
    }
    Ok(reply)
}
