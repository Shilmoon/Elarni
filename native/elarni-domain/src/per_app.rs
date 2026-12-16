//! Shared per-app routing validation, profile import/export, loopback proxy checks,
//! and server-target deletion/remapping across Desktop, Android, and macOS (excludes iOS).
//!
//! `parse_per_app_proxy` and `valid_per_app_process` are shared directly with `compiler.rs`
//! so UI/settings validation and Xray config compilation never diverge.

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::net::IpAddr;

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};

pub(crate) const PER_APP_SCHEMA_VERSION: u32 = 1;
pub(crate) const MAX_PER_APP_RULES: usize = 256;
pub(crate) const MAX_PER_APP_RULE_BYTES: usize = 1024;
pub(crate) const MAX_PER_APP_PROFILE_BYTES: usize = 2 * 1024 * 1024;
pub(crate) const MAX_PER_APP_NODE_ID_BYTES: usize = 128;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum ProxyProblem {
    Scheme,
    NotLocal,
    NoPort,
    Extra,
    OwnPort,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedPerAppProxy {
    pub protocol: &'static str,
    pub host: String,
    pub port: u16,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PerAppPlatform {
    Windows,
    Linux,
    Macos,
    Android,
}

impl PerAppPlatform {
    fn parse(value: &str) -> Option<Self> {
        match value {
            "windows" => Some(Self::Windows),
            "linux" => Some(Self::Linux),
            "macos" => Some(Self::Macos),
            "android" => Some(Self::Android),
            _ => None,
        }
    }
}

/// Parses a per-app local proxy URL (`socks://`, `socks5://`, or `http://`) on loopback /
/// `localhost`, port `1..=65535` (HTTP defaults to `80`), without userinfo, path beyond `/`,
/// query, or fragment. Shared by both `compiler.rs` and the `perAppRouting` FFI operation.
pub fn parse_per_app_proxy(text: &str) -> Result<ParsedPerAppProxy, ProxyProblem> {
    let trimmed = text.trim();
    if trimmed.is_empty()
        || trimmed
            .chars()
            .any(|ch| ch.is_control() || ch.is_whitespace())
    {
        return Err(ProxyProblem::Scheme);
    }
    let url = url::Url::parse(trimmed).map_err(|_| ProxyProblem::Scheme)?;
    let protocol = match url.scheme() {
        "socks" | "socks5" => "socks",
        "http" => "http",
        _ => return Err(ProxyProblem::Scheme),
    };
    // socks:// hosts are opaque to the URL parser, so it never reads them as IPs.
    let host = match url.host_str().map(|host| host.trim_matches(['[', ']'])) {
        Some(host) if host.eq_ignore_ascii_case("localhost") => "127.0.0.1".to_owned(),
        Some(host) => host
            .parse::<IpAddr>()
            .ok()
            .filter(IpAddr::is_loopback)
            .ok_or(ProxyProblem::NotLocal)?
            .to_string(),
        None => return Err(ProxyProblem::NotLocal),
    };
    let port = url
        .port_or_known_default()
        .filter(|port| *port != 0)
        .ok_or(ProxyProblem::NoPort)?;
    if !url.username().is_empty()
        || url.password().is_some()
        || !matches!(url.path(), "" | "/")
        || url.query().is_some()
        || url.fragment().is_some()
    {
        return Err(ProxyProblem::Extra);
    }
    Ok(ParsedPerAppProxy {
        protocol,
        host,
        port,
    })
}

/// Generic per-app process rule syntax shared with `compiler.rs`.
pub fn valid_per_app_process(name: &str) -> bool {
    if name.is_empty()
        || name.len() > MAX_PER_APP_RULE_BYTES
        || name.trim() != name
        || name.chars().any(char::is_control)
    {
        return false;
    }
    // "children:" wraps one rule of a program.
    if let Some(inner) = name.strip_prefix("children:")
        && (inner.is_empty() || inner == "-1" || inner.starts_with("children:"))
    {
        return false;
    }
    // "exact:" names a path.
    name.strip_prefix("children:").unwrap_or(name) != "exact:"
}

/// Strips optional `children:` and `exact:` wrappers to inspect the underlying path or app tag.
fn rule_path(rule: &str) -> &str {
    let inner = rule.strip_prefix("children:").unwrap_or(rule);
    inner.strip_prefix("exact:").unwrap_or(inner)
}

/// Matches `^[A-Za-z][A-Za-z0-9_]*(\.[A-Za-z0-9_]+)+$`.
fn is_valid_android_package(name: &str) -> bool {
    let mut parts = name.split('.');
    let Some(first) = parts.next() else {
        return false;
    };
    let first_bytes = first.as_bytes();
    if first_bytes.is_empty()
        || !first_bytes[0].is_ascii_alphabetic()
        || !first_bytes[1..]
            .iter()
            .all(|byte| byte.is_ascii_alphanumeric() || *byte == b'_')
    {
        return false;
    }
    let mut rest_count = 0usize;
    for part in parts {
        rest_count += 1;
        if part.is_empty()
            || !part
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
        {
            return false;
        }
    }
    rest_count > 0
}

fn is_windows_path(path: &str) -> bool {
    if path.starts_with(r"\\") {
        return true;
    }
    let bytes = path.as_bytes();
    bytes.len() >= 3
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':'
        && matches!(bytes[2], b'\\' | b'/')
}

fn has_macos_app_bundle_segment(path: &str) -> bool {
    path.split('/').any(|part| part.ends_with(".app"))
}

fn is_unix_path(path: &str) -> bool {
    path.starts_with('/') && !path.starts_with("//")
}

fn is_own_port(
    port: u16,
    socks_port: Option<u16>,
    http_port: Option<u16>,
    http_inbound_enabled: bool,
) -> bool {
    socks_port == Some(port) || (http_inbound_enabled && http_port == Some(port))
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ValidateProxyRequest {
    #[allow(dead_code)]
    pub op: String,
    pub text: String,
    #[serde(default)]
    pub socks_port: Option<u16>,
    #[serde(default)]
    pub http_port: Option<u16>,
    #[serde(default)]
    pub http_inbound_enabled: bool,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ValidateProxyResponse {
    pub schema_version: u32,
    pub ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub problem: Option<ProxyProblem>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub protocol: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub host: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub port: Option<u16>,
    pub own_port: bool,
}

pub fn validate_proxy(request: &ValidateProxyRequest) -> ValidateProxyResponse {
    match parse_per_app_proxy(&request.text) {
        Err(problem) => ValidateProxyResponse {
            schema_version: PER_APP_SCHEMA_VERSION,
            ok: false,
            problem: Some(problem),
            protocol: None,
            host: None,
            port: None,
            own_port: false,
        },
        Ok(parsed) => {
            let own_port = is_own_port(
                parsed.port,
                request.socks_port,
                request.http_port,
                request.http_inbound_enabled,
            );
            ValidateProxyResponse {
                schema_version: PER_APP_SCHEMA_VERSION,
                ok: !own_port,
                problem: own_port.then_some(ProxyProblem::OwnPort),
                protocol: Some(parsed.protocol),
                host: Some(parsed.host),
                port: Some(parsed.port),
                own_port,
            }
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ValidateSettingsRequest {
    #[allow(dead_code)]
    pub op: String,
    pub platform: String,
    pub mode: String,
    #[serde(default)]
    pub processes: Vec<String>,
    #[serde(default)]
    pub targets: BTreeMap<String, String>,
    #[serde(default = "default_true")]
    pub xray_tun_enabled: bool,
    #[serde(default)]
    pub socks_port: Option<u16>,
    #[serde(default)]
    pub http_port: Option<u16>,
    #[serde(default)]
    pub http_inbound_enabled: bool,
    #[serde(default)]
    pub edited: bool,
    #[serde(default)]
    pub self_package: Option<String>,
    #[serde(default)]
    pub clean: bool,
    #[serde(default = "default_true")]
    pub check_platform_rules: bool,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ValidateSettingsResponse {
    pub schema_version: u32,
    pub ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cause: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rule: Option<String>,
    pub own_port_rules: Vec<String>,
    pub cleaned_mode: String,
    pub cleaned_processes: Vec<String>,
    pub cleaned_targets: BTreeMap<String, String>,
}

pub fn validate_settings(request: &ValidateSettingsRequest) -> ValidateSettingsResponse {
    let mut cleaned_mode = request.mode.clone();
    let mut cleaned_processes = request.processes.clone();
    let mut cleaned_targets = request.targets.clone();

    if request.clean {
        let mut seen = HashSet::new();
        cleaned_processes.retain(|item| {
            request.self_package.as_deref() != Some(item.as_str()) && seen.insert(item.clone())
        });
        if let Some(self_pkg) = request.self_package.as_deref() {
            cleaned_targets.remove(self_pkg);
        }
        if cleaned_processes.is_empty()
            && !request.processes.is_empty()
            && matches!(cleaned_mode.as_str(), "bypass" | "proxyOnly")
        {
            cleaned_mode = "off".to_owned();
        }
    }

    let fail =
        |cause: &'static str,
         rule: Option<String>,
         own_port_rules: Vec<String>,
         cleaned_mode: String,
         cleaned_processes: Vec<String>,
         cleaned_targets: BTreeMap<String, String>| ValidateSettingsResponse {
            schema_version: PER_APP_SCHEMA_VERSION,
            ok: false,
            cause: Some(cause),
            rule,
            own_port_rules,
            cleaned_mode,
            cleaned_processes,
            cleaned_targets,
        };

    let Some(platform) = PerAppPlatform::parse(&request.platform) else {
        return fail(
            "platform",
            None,
            Vec::new(),
            cleaned_mode,
            cleaned_processes,
            cleaned_targets,
        );
    };

    if !matches!(cleaned_mode.as_str(), "off" | "bypass" | "proxyOnly") {
        return fail(
            "mode",
            None,
            Vec::new(),
            cleaned_mode,
            cleaned_processes,
            cleaned_targets,
        );
    }

    // Per-rule validation runs before count/VPN/empty/own-port checks so malformed input
    // keeps its own error even when combined with a user-reachable state.
    for process in &cleaned_processes {
        if !valid_per_app_process(process) {
            let rule = process.clone();
            return fail(
                "rule",
                Some(rule),
                Vec::new(),
                cleaned_mode,
                cleaned_processes,
                cleaned_targets,
            );
        }
        if request.check_platform_rules {
            let path = rule_path(process);
            if platform != PerAppPlatform::Linux
                && (path.starts_with("flatpak:") || path.starts_with("appimage:"))
            {
                let rule = process.clone();
                return fail(
                    "linuxRule",
                    Some(rule),
                    Vec::new(),
                    cleaned_mode,
                    cleaned_processes,
                    cleaned_targets,
                );
            }
            if platform != PerAppPlatform::Windows && path.starts_with("service:") {
                let rule = process.clone();
                return fail(
                    "serviceRule",
                    Some(rule),
                    Vec::new(),
                    cleaned_mode,
                    cleaned_processes,
                    cleaned_targets,
                );
            }
            if platform == PerAppPlatform::Android {
                if !request.clean && request.self_package.as_deref() == Some(process.as_str()) {
                    let rule = process.clone();
                    return fail(
                        "ownApp",
                        Some(rule),
                        Vec::new(),
                        cleaned_mode,
                        cleaned_processes,
                        cleaned_targets,
                    );
                }
                if !is_valid_android_package(process) {
                    let rule = process.clone();
                    return fail(
                        "androidPackages",
                        Some(rule),
                        Vec::new(),
                        cleaned_mode,
                        cleaned_processes,
                        cleaned_targets,
                    );
                }
            }
            if platform != PerAppPlatform::Windows && is_windows_path(path) {
                let rule = process.clone();
                return fail(
                    "windowsPath",
                    Some(rule),
                    Vec::new(),
                    cleaned_mode,
                    cleaned_processes,
                    cleaned_targets,
                );
            }
            if platform == PerAppPlatform::Linux && has_macos_app_bundle_segment(path) {
                let rule = process.clone();
                return fail(
                    "macBundle",
                    Some(rule),
                    Vec::new(),
                    cleaned_mode,
                    cleaned_processes,
                    cleaned_targets,
                );
            }
            if platform == PerAppPlatform::Windows && is_unix_path(path) {
                let rule = process.clone();
                return fail(
                    "unixPath",
                    Some(rule),
                    Vec::new(),
                    cleaned_mode,
                    cleaned_processes,
                    cleaned_targets,
                );
            }
        }
    }

    let process_set: HashSet<&str> = cleaned_processes.iter().map(String::as_str).collect();
    let mut own_port_set: HashSet<&str> = HashSet::new();
    for (rule, target) in &cleaned_targets {
        if !process_set.contains(rule.as_str()) {
            let bad = rule.clone();
            return fail(
                "target",
                Some(bad),
                Vec::new(),
                cleaned_mode,
                cleaned_processes,
                cleaned_targets,
            );
        }
        match target.as_str() {
            "direct" | "routing" | "block" => {}
            _ if target.starts_with("node:") => {
                let node_id = &target[5..];
                if node_id.is_empty() || node_id.len() > MAX_PER_APP_NODE_ID_BYTES {
                    let bad = rule.clone();
                    return fail(
                        "target",
                        Some(bad),
                        Vec::new(),
                        cleaned_mode,
                        cleaned_processes,
                        cleaned_targets,
                    );
                }
            }
            _ if target.starts_with("proxy:") => match parse_per_app_proxy(&target[6..]) {
                Ok(parsed) => {
                    if is_own_port(
                        parsed.port,
                        request.socks_port,
                        request.http_port,
                        request.http_inbound_enabled,
                    ) {
                        own_port_set.insert(rule.as_str());
                    }
                }
                Err(_) => {
                    let bad = rule.clone();
                    return fail(
                        "target",
                        Some(bad),
                        Vec::new(),
                        cleaned_mode,
                        cleaned_processes,
                        cleaned_targets,
                    );
                }
            },
            _ => {
                let bad = rule.clone();
                return fail(
                    "target",
                    Some(bad),
                    Vec::new(),
                    cleaned_mode,
                    cleaned_processes,
                    cleaned_targets,
                );
            }
        }
    }

    let mut seen_own = HashSet::new();
    let own_port_rules: Vec<String> = cleaned_processes
        .iter()
        .filter(|rule| seen_own.insert(rule.as_str()) && own_port_set.contains(rule.as_str()))
        .cloned()
        .collect();

    if cleaned_processes.len() > MAX_PER_APP_RULES {
        return fail(
            "count",
            None,
            own_port_rules,
            cleaned_mode,
            cleaned_processes,
            cleaned_targets,
        );
    }
    if cleaned_mode != "off" && !request.xray_tun_enabled {
        return fail(
            "needsVpn",
            None,
            own_port_rules,
            cleaned_mode,
            cleaned_processes,
            cleaned_targets,
        );
    }
    if cleaned_mode != "off" && cleaned_processes.is_empty() {
        return fail(
            if request.edited { "needsApp" } else { "empty" },
            None,
            own_port_rules,
            cleaned_mode,
            cleaned_processes,
            cleaned_targets,
        );
    }
    if !own_port_rules.is_empty() {
        let first = own_port_rules.first().cloned();
        return fail(
            "ownPort",
            first,
            own_port_rules,
            cleaned_mode,
            cleaned_processes,
            cleaned_targets,
        );
    }

    ValidateSettingsResponse {
        schema_version: PER_APP_SCHEMA_VERSION,
        ok: true,
        cause: None,
        rule: None,
        own_port_rules,
        cleaned_mode,
        cleaned_processes,
        cleaned_targets,
    }
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct DecodeProfileRequest {
    #[allow(dead_code)]
    pub op: String,
    pub text: String,
    pub platform: String,
    #[serde(default)]
    pub socks_port: Option<u16>,
    #[serde(default)]
    pub http_port: Option<u16>,
    #[serde(default)]
    pub http_inbound_enabled: bool,
    #[serde(default)]
    pub self_package: Option<String>,
    #[serde(default)]
    pub clean: bool,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DecodeProfileResponse {
    pub schema_version: u32,
    pub ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cause: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rule: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub profile_platform: Option<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub own_port_rules: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub version: Option<u8>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub platform: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mode: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub processes: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub targets: Option<BTreeMap<String, String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cleaned_mode: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cleaned_processes: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cleaned_targets: Option<BTreeMap<String, String>>,
}

impl DecodeProfileResponse {
    fn err(cause: &'static str) -> Self {
        Self {
            schema_version: PER_APP_SCHEMA_VERSION,
            ok: false,
            cause: Some(cause),
            rule: None,
            profile_platform: None,
            own_port_rules: Vec::new(),
            version: None,
            platform: None,
            mode: None,
            processes: None,
            targets: None,
            cleaned_mode: None,
            cleaned_processes: None,
            cleaned_targets: None,
        }
    }
}

pub fn decode_profile(request: &DecodeProfileRequest) -> DecodeProfileResponse {
    if PerAppPlatform::parse(&request.platform).is_none() {
        return DecodeProfileResponse::err("platform");
    }
    if request.text.len() > MAX_PER_APP_PROFILE_BYTES {
        return DecodeProfileResponse::err("tooLarge");
    }
    let Ok(Value::Object(obj)) = serde_json::from_str::<Value>(&request.text) else {
        return DecodeProfileResponse::err("unsupportedProfile");
    };
    let version = match obj.get("version") {
        Some(Value::Number(num)) if num.as_u64() == Some(1) => 1u8,
        Some(Value::Number(num)) if num.as_u64() == Some(2) => 2u8,
        _ => return DecodeProfileResponse::err("unsupportedProfile"),
    };
    let expected_keys = if version == 2 { 6 } else { 5 };
    if obj.len() != expected_keys
        || obj.get("format").and_then(Value::as_str) != Some("elarni-per-app")
    {
        return DecodeProfileResponse::err("unsupportedProfile");
    }
    let Some(profile_platform) = obj.get("platform").and_then(Value::as_str) else {
        return DecodeProfileResponse::err("unsupportedProfile");
    };
    let Some(mode) = obj.get("mode").and_then(Value::as_str) else {
        return DecodeProfileResponse::err("unsupportedProfile");
    };
    let Some(raw_processes) = obj.get("processes").and_then(Value::as_array) else {
        return DecodeProfileResponse::err("unsupportedProfile");
    };
    let mut processes = Vec::with_capacity(raw_processes.len());
    for item in raw_processes {
        let Some(text) = item.as_str() else {
            return DecodeProfileResponse::err("unsupportedProfile");
        };
        processes.push(text.to_owned());
    }
    let mut targets = BTreeMap::new();
    if version == 2 {
        let Some(raw_targets) = obj.get("targets").and_then(Value::as_object) else {
            return DecodeProfileResponse::err("unsupportedProfile");
        };
        for (key, value) in raw_targets {
            let Some(target) = value.as_str() else {
                return DecodeProfileResponse::err("unsupportedProfile");
            };
            if target.starts_with("node:") {
                return DecodeProfileResponse::err("unsupportedProfile");
            }
            targets.insert(key.clone(), target.to_owned());
        }
    }

    if PerAppPlatform::parse(profile_platform).is_none() {
        let mut response = DecodeProfileResponse::err("platform");
        response.profile_platform = Some(profile_platform.to_owned());
        return response;
    }
    if profile_platform != request.platform {
        let mut response = DecodeProfileResponse::err("otherPlatform");
        response.profile_platform = Some(profile_platform.to_owned());
        return response;
    }

    let validation = validate_settings(&ValidateSettingsRequest {
        op: "validateSettings".to_owned(),
        platform: profile_platform.to_owned(),
        mode: mode.to_owned(),
        processes: processes.clone(),
        targets: targets.clone(),
        xray_tun_enabled: true,
        socks_port: request.socks_port,
        http_port: request.http_port,
        http_inbound_enabled: request.http_inbound_enabled,
        edited: false,
        self_package: request.self_package.clone(),
        clean: request.clean,
        check_platform_rules: true,
    });
    if !validation.ok {
        return DecodeProfileResponse {
            schema_version: PER_APP_SCHEMA_VERSION,
            ok: false,
            cause: validation.cause,
            rule: validation.rule,
            profile_platform: Some(profile_platform.to_owned()),
            own_port_rules: validation.own_port_rules,
            version: None,
            platform: None,
            mode: None,
            processes: None,
            targets: None,
            cleaned_mode: None,
            cleaned_processes: None,
            cleaned_targets: None,
        };
    }

    DecodeProfileResponse {
        schema_version: PER_APP_SCHEMA_VERSION,
        ok: true,
        cause: None,
        rule: None,
        profile_platform: None,
        own_port_rules: Vec::new(),
        version: Some(version),
        platform: Some(profile_platform.to_owned()),
        mode: Some(mode.to_owned()),
        processes: Some(processes),
        targets: Some(targets),
        cleaned_mode: Some(validation.cleaned_mode),
        cleaned_processes: Some(validation.cleaned_processes),
        cleaned_targets: Some(validation.cleaned_targets),
    }
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct EncodeProfileRequest {
    #[allow(dead_code)]
    pub op: String,
    pub platform: String,
    pub mode: String,
    #[serde(default)]
    pub processes: Vec<String>,
    #[serde(default)]
    pub targets: BTreeMap<String, String>,
    #[serde(default)]
    pub allow_empty: bool,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct EncodeProfileResponse {
    pub schema_version: u32,
    pub ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cause: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rule: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub version: Option<u8>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub text: Option<String>,
    pub portable_targets: BTreeMap<String, String>,
}

pub fn encode_profile(request: &EncodeProfileRequest) -> EncodeProfileResponse {
    let portable_targets: BTreeMap<String, String> = request
        .targets
        .iter()
        .filter(|(_, value)| !value.starts_with("node:"))
        .map(|(key, value)| (key.clone(), value.clone()))
        .collect();

    let validation = validate_settings(&ValidateSettingsRequest {
        op: "validateSettings".to_owned(),
        platform: request.platform.clone(),
        mode: request.mode.clone(),
        processes: request.processes.clone(),
        targets: request.targets.clone(),
        xray_tun_enabled: true,
        socks_port: None,
        http_port: None,
        http_inbound_enabled: false,
        edited: false,
        self_package: None,
        clean: false,
        check_platform_rules: true,
    });
    if !validation.ok && !(request.allow_empty && validation.cause == Some("empty")) {
        return EncodeProfileResponse {
            schema_version: PER_APP_SCHEMA_VERSION,
            ok: false,
            cause: validation.cause,
            rule: validation.rule,
            version: None,
            text: None,
            portable_targets,
        };
    }

    let version: u8 = if portable_targets.is_empty() { 1 } else { 2 };
    let mut envelope = Map::new();
    envelope.insert("format".to_owned(), json!("elarni-per-app"));
    envelope.insert("version".to_owned(), json!(version));
    envelope.insert("platform".to_owned(), json!(&request.platform));
    envelope.insert("mode".to_owned(), json!(&request.mode));
    envelope.insert("processes".to_owned(), json!(&request.processes));
    if version == 2 {
        envelope.insert("targets".to_owned(), json!(&portable_targets));
    }
    let Ok(text) = serde_json::to_string_pretty(&Value::Object(envelope)) else {
        return EncodeProfileResponse {
            schema_version: PER_APP_SCHEMA_VERSION,
            ok: false,
            cause: Some("unsupportedProfile"),
            rule: None,
            version: None,
            text: None,
            portable_targets,
        };
    };
    if text.len() > MAX_PER_APP_PROFILE_BYTES {
        return EncodeProfileResponse {
            schema_version: PER_APP_SCHEMA_VERSION,
            ok: false,
            cause: Some("tooLarge"),
            rule: None,
            version: None,
            text: None,
            portable_targets,
        };
    }

    EncodeProfileResponse {
        schema_version: PER_APP_SCHEMA_VERSION,
        ok: true,
        cause: None,
        rule: None,
        version: Some(version),
        text: Some(text),
        portable_targets,
    }
}

fn order_moved(affected: &BTreeSet<String>, processes: &[String]) -> Vec<String> {
    let mut seen = HashSet::new();
    let mut moved = Vec::with_capacity(affected.len());
    for rule in processes {
        if affected.contains(rule) && seen.insert(rule.as_str()) {
            moved.push(rule.clone());
        }
    }
    for rule in affected {
        if seen.insert(rule.as_str()) {
            moved.push(rule.clone());
        }
    }
    moved
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct DeleteTargetsRequest {
    #[allow(dead_code)]
    pub op: String,
    pub targets: BTreeMap<String, String>,
    pub deleted_node_ids: Vec<String>,
    #[serde(default)]
    pub processes: Vec<String>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DeleteTargetsResponse {
    pub schema_version: u32,
    pub targets: BTreeMap<String, String>,
    pub moved: Vec<String>,
    pub changed: bool,
}

/// Rewrites every `node:<id>` target naming one of `deleted_node_ids` to `"routing"`.
/// Never drops a target key: in Bypass mode a missing entry would silently bypass the VPN.
pub fn delete_targets(request: &DeleteTargetsRequest) -> DeleteTargetsResponse {
    let deleted: HashSet<&str> = request
        .deleted_node_ids
        .iter()
        .map(String::as_str)
        .collect();
    let mut updated = BTreeMap::new();
    let mut affected = BTreeSet::new();

    for (rule, target) in &request.targets {
        if target
            .strip_prefix("node:")
            .is_some_and(|id| deleted.contains(id))
        {
            updated.insert(rule.clone(), "routing".to_owned());
            affected.insert(rule.clone());
        } else {
            updated.insert(rule.clone(), target.clone());
        }
    }

    let changed = !affected.is_empty();
    let moved = order_moved(&affected, &request.processes);
    DeleteTargetsResponse {
        schema_version: PER_APP_SCHEMA_VERSION,
        targets: updated,
        moved,
        changed,
    }
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RemapTargetsRequest {
    #[allow(dead_code)]
    pub op: String,
    pub targets: BTreeMap<String, String>,
    pub node_id_map: BTreeMap<String, String>,
    #[serde(default)]
    pub shown_node_ids: Option<Vec<String>>,
    #[serde(default)]
    pub identity_fallback: BTreeMap<String, String>,
    #[serde(default)]
    pub processes: Vec<String>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RemapTargetsResponse {
    pub schema_version: u32,
    pub targets: BTreeMap<String, String>,
    pub moved: Vec<String>,
}

/// Remaps `node:<oldId>` targets after backup restore using `node_id_map` (filtered by
/// `shown_node_ids` when supplied) and `identity_fallback`. Unrestored or hidden server
/// targets become `"routing"` and are NEVER dropped.
pub fn remap_targets(request: &RemapTargetsRequest) -> RemapTargetsResponse {
    let shown: Option<HashSet<&str>> = request
        .shown_node_ids
        .as_ref()
        .map(|ids| ids.iter().map(String::as_str).collect());
    let is_shown = |id: &str| !id.is_empty() && shown.as_ref().is_none_or(|set| set.contains(id));

    let mut updated = BTreeMap::new();
    let mut affected = BTreeSet::new();

    for (rule, target) in &request.targets {
        if let Some(old_id) = target.strip_prefix("node:") {
            let resolved = request
                .node_id_map
                .get(old_id)
                .filter(|id| is_shown(id))
                .or_else(|| {
                    request
                        .identity_fallback
                        .get(old_id)
                        .filter(|id| is_shown(id))
                });
            if let Some(new_id) = resolved {
                updated.insert(rule.clone(), format!("node:{new_id}"));
            } else {
                updated.insert(rule.clone(), "routing".to_owned());
                affected.insert(rule.clone());
            }
        } else {
            updated.insert(rule.clone(), target.clone());
        }
    }

    let moved = order_moved(&affected, &request.processes);
    RemapTargetsResponse {
        schema_version: PER_APP_SCHEMA_VERSION,
        targets: updated,
        moved,
    }
}

/// Dispatches a `perAppRouting` payload after FFI shape guards have validated its JSON object,
/// string discriminant fields, and nested map shapes.
pub fn per_app_routing(op: &str, payload: Value) -> Result<Value, &'static str> {
    let serialized = match op {
        "validateProxy" => {
            let req: ValidateProxyRequest =
                serde_json::from_value(payload).map_err(|_| "invalid validateProxy payload")?;
            serde_json::to_value(validate_proxy(&req))
        }
        "validateSettings" => {
            let req: ValidateSettingsRequest =
                serde_json::from_value(payload).map_err(|_| "invalid validateSettings payload")?;
            serde_json::to_value(validate_settings(&req))
        }
        "decodeProfile" => {
            let req: DecodeProfileRequest =
                serde_json::from_value(payload).map_err(|_| "invalid decodeProfile payload")?;
            serde_json::to_value(decode_profile(&req))
        }
        "encodeProfile" => {
            let req: EncodeProfileRequest =
                serde_json::from_value(payload).map_err(|_| "invalid encodeProfile payload")?;
            serde_json::to_value(encode_profile(&req))
        }
        "deleteTargets" => {
            let req: DeleteTargetsRequest =
                serde_json::from_value(payload).map_err(|_| "invalid deleteTargets payload")?;
            serde_json::to_value(delete_targets(&req))
        }
        "remapTargets" => {
            let req: RemapTargetsRequest =
                serde_json::from_value(payload).map_err(|_| "invalid remapTargets payload")?;
            serde_json::to_value(remap_targets(&req))
        }
        _ => return Err("unknown perAppRouting op"),
    };
    serialized.map_err(|_| "unserializable perAppRouting response")
}
