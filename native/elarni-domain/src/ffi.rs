use std::panic::{AssertUnwindSafe, catch_unwind};
use std::ptr;
use std::slice;

use serde::Deserialize;
use serde::de::DeserializeOwned;
use serde_json::{Value, json};

use crate::compiler::{
    CompileError, compile_xray_config, compile_xray_outbound_config_with_options,
};
use crate::model::{
    CompileRequest, PacketBackend, RouteModel, RuntimeOptions, SecretMaterial, SecretRef,
};
use crate::parser::parse_hy2_uri;
use crate::routing::decode_routing;

pub const ELARNI_ABI_VERSION: u32 = 1;
pub const ELARNI_SCHEMA_MIN: u32 = 1;
pub const ELARNI_SCHEMA_MAX: u32 = 1;
// A change preview carries every node's compiled config twice; large
// subscriptions with long routing lists exceed 8 MiB.
pub(crate) const MAX_REQUEST_BYTES: usize = 64 * 1024 * 1024;
const MAX_RESPONSE_BYTES: usize = 12 * 1024 * 1024;

pub type ElarniStatus = u32;
pub const ELARNI_STATUS_OK: ElarniStatus = 0;
pub const ELARNI_STATUS_INVALID_ARGUMENT: ElarniStatus = 1;
pub const ELARNI_STATUS_UNSUPPORTED_VERSION: ElarniStatus = 2;
pub const ELARNI_STATUS_REQUEST_TOO_LARGE: ElarniStatus = 3;
pub const ELARNI_STATUS_RESPONSE_TOO_LARGE: ElarniStatus = 4;
pub const ELARNI_STATUS_PARSE_ERROR: ElarniStatus = 6;
pub const ELARNI_STATUS_COMPILE_ERROR: ElarniStatus = 7;
// A per-app target server dials through another server, which its lone outbound cannot.
pub const ELARNI_STATUS_PER_APP_TARGET_CHAINED: ElarniStatus = 8;
pub const ELARNI_STATUS_PANIC: ElarniStatus = 255;

/// A refused request: its status and the error the apps read.
type Refused = (ElarniStatus, Value);

fn invalid(error: Value) -> Refused {
    (ELARNI_STATUS_INVALID_ARGUMENT, error)
}

/// An invalid argument with [error]'s text as its "error".
fn invalid_error(error: impl std::fmt::Display) -> Refused {
    invalid(json!({"error": error.to_string()}))
}

fn invalid_routing(error: impl std::fmt::Display) -> Refused {
    let error = json!({"code": "invalidRouting", "error": error.to_string()});
    (ELARNI_STATUS_PARSE_ERROR, error)
}

/// A compile failure: a chained per-app target has its own status, so the apps can say what to
/// change.
fn compile_refused(error: CompileError) -> Refused {
    let status = if error == CompileError::PerAppTargetChained {
        ELARNI_STATUS_PER_APP_TARGET_CHAINED
    } else {
        ELARNI_STATUS_COMPILE_ERROR
    };
    (status, json!({"error": error.to_string()}))
}

/// [payload] read as `T`, or refused with [error].
fn decode<T: DeserializeOwned>(payload: Value, error: Value) -> Result<T, Refused> {
    serde_json::from_value(payload).map_err(|_| invalid(error))
}

/// [payload] read as `T` when it is an object (serde reads an array as a struct), or refused
/// with [error].
fn decode_object<T: DeserializeOwned>(payload: Value, error: Value) -> Result<T, Refused> {
    if !payload.is_object() {
        return Err(invalid(error));
    }
    decode(payload, error)
}

#[repr(C)]
pub struct ElarniBuffer {
    pub data: *mut u8,
    pub len: usize,
    pub capacity: usize,
}

impl Default for ElarniBuffer {
    fn default() -> Self {
        Self {
            data: ptr::null_mut(),
            len: 0,
            capacity: 0,
        }
    }
}

/// Owns nothing yet: every request is independent.
pub struct ElarniHandle;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RequestEnvelope {
    schema_version: u32,
    operation: String,
    payload: Value,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RoutingRequest {
    content: String,
    /// The user's own profile (an editor's save, a backup the user restores): its System DNS
    /// names stay. Anything else is an import, whose names the user has not chosen.
    #[serde(default)]
    keep_system_dns: bool,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct CompileUriRequest {
    uri: String,
    authentication_ref: SecretRef,
    obfuscation_ref: Option<SecretRef>,
    routes: RouteModel,
    socks_port: u16,
    #[serde(default)]
    packet_backend: PacketBackend,
    #[serde(default = "default_tun_mtu")]
    tun_mtu: u16,
    #[serde(default)]
    runtime: RuntimeOptions,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct CompileOutboundRequest {
    outbound: Value,
    routes: RouteModel,
    socks_port: u16,
    #[serde(default)]
    packet_backend: PacketBackend,
    #[serde(default = "default_tun_mtu")]
    tun_mtu: u16,
    #[serde(default)]
    runtime: RuntimeOptions,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct CompileProfileRequest {
    profile: Value,
    routes: Option<RouteModel>,
    socks_port: u16,
    #[serde(default)]
    packet_backend: PacketBackend,
    #[serde(default = "default_tun_mtu")]
    tun_mtu: u16,
    #[serde(default)]
    runtime: RuntimeOptions,
    preferred_ip: Option<crate::model::PreferredIp>,
}

fn default_tun_mtu() -> u16 {
    1500
}

fn dns_editor_reply<Req: DeserializeOwned>(
    payload: Value,
    array_object_keys: &[&str],
    run: impl FnOnce(Req) -> Result<Value, &'static str>,
) -> Result<Value, Refused> {
    crate::dns_editor::check_object_shape(&payload, array_object_keys)
        .and_then(|()| serde_json::from_value(payload).map_err(|_| "invalid DNS editor payload"))
        .and_then(run)
        .map_err(|err| invalid(json!({"code": "invalidPayload", "error": err})))
}

/// A routing explanation's response object with "schemaVersion": 1.
fn explained(response: impl serde::Serialize) -> Result<Value, Refused> {
    match serde_json::to_value(response) {
        Ok(Value::Object(mut fields)) => {
            fields.insert("schemaVersion".to_owned(), json!(1));
            Ok(Value::Object(fields))
        }
        _ => Err((
            ELARNI_STATUS_PANIC,
            json!({"error": "unserializable routing explanation"}),
        )),
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn elarni_abi_version() -> u32 {
    ELARNI_ABI_VERSION
}

#[unsafe(no_mangle)]
pub extern "C" fn elarni_schema_min() -> u32 {
    ELARNI_SCHEMA_MIN
}

#[unsafe(no_mangle)]
pub extern "C" fn elarni_schema_max() -> u32 {
    ELARNI_SCHEMA_MAX
}

#[unsafe(no_mangle)]
pub extern "C" fn elarni_handle_new() -> *mut ElarniHandle {
    Box::into_raw(Box::new(ElarniHandle))
}

/// # Safety
/// `handle` must be null or a pointer returned by `elarni_handle_new` that has not been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn elarni_handle_free(handle: *mut ElarniHandle) {
    if !handle.is_null() {
        drop(unsafe { Box::from_raw(handle) });
    }
}

/// # Safety
/// `buffer` must be null or point to a buffer returned by this library and not yet freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn elarni_buffer_free(buffer: ElarniBuffer) {
    if !buffer.data.is_null() && buffer.capacity >= buffer.len {
        drop(unsafe { Vec::from_raw_parts(buffer.data, buffer.len, buffer.capacity) });
    }
}

/// # Safety
/// `handle` and `output` must be live writable pointers. `request` must point to `request_len`
/// readable bytes for this call. Input and output memory must not overlap.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn elarni_request(
    handle: *mut ElarniHandle,
    request: *const u8,
    request_len: usize,
    output: *mut ElarniBuffer,
) -> ElarniStatus {
    if handle.is_null() {
        return ELARNI_STATUS_INVALID_ARGUMENT;
    }
    let Some(output) = (unsafe { output.as_mut() }) else {
        return ELARNI_STATUS_INVALID_ARGUMENT;
    };
    *output = ElarniBuffer::default();
    if request.is_null() || request_len == 0 {
        return ELARNI_STATUS_INVALID_ARGUMENT;
    }
    if request_len > MAX_REQUEST_BYTES {
        return ELARNI_STATUS_REQUEST_TOO_LARGE;
    }

    let request = unsafe { slice::from_raw_parts(request, request_len) };
    let result = catch_unwind(AssertUnwindSafe(|| execute(request)));
    let (status, response) = match result {
        Ok(value) => value,
        Err(_) => (
            ELARNI_STATUS_PANIC,
            json!({"error": "internal panic contained"}),
        ),
    };
    let Ok(mut bytes) = serde_json::to_vec(&response) else {
        return ELARNI_STATUS_PANIC;
    };
    // Refused without a response, whether this one or the one an operation stands in for is too
    // large.
    if status == ELARNI_STATUS_RESPONSE_TOO_LARGE || bytes.len() > MAX_RESPONSE_BYTES {
        return ELARNI_STATUS_RESPONSE_TOO_LARGE;
    }
    output.data = bytes.as_mut_ptr();
    output.len = bytes.len();
    output.capacity = bytes.capacity();
    std::mem::forget(bytes);
    status
}

fn execute(request: &[u8]) -> (ElarniStatus, Value) {
    let envelope: RequestEnvelope = match serde_json::from_slice(request) {
        Ok(envelope) => envelope,
        Err(_) => {
            return (
                ELARNI_STATUS_INVALID_ARGUMENT,
                json!({"error": "invalid request envelope"}),
            );
        }
    };
    if !(ELARNI_SCHEMA_MIN..=ELARNI_SCHEMA_MAX).contains(&envelope.schema_version) {
        return (
            ELARNI_STATUS_UNSUPPORTED_VERSION,
            json!({
                "error": "unsupported schema version",
                "schemaMin": ELARNI_SCHEMA_MIN,
                "schemaMax": ELARNI_SCHEMA_MAX
            }),
        );
    }
    match reply(&envelope.operation, envelope.payload) {
        Ok(response) => (ELARNI_STATUS_OK, response),
        Err(refused) => refused,
    }
}

/// What [operation] answers [payload] with, or how it refuses it.
fn reply(operation: &str, payload: Value) -> Result<Value, Refused> {
    Ok(match operation {
        "catalogIdentity" => {
            json!({"identity": crate::catalog::node_identity(payload).to_string()})
        }
        "catalogStableIdentity" => {
            json!({"identity": crate::catalog::stable_node_identity(payload).to_string()})
        }
        "serverLocation" => {
            let error = json!({"error": "invalid server location payload"});
            crate::server_location::handle_request(&decode(payload, error)?)
                .map_err(invalid_error)?
        }
        "keepShortIds" => {
            #[derive(Deserialize)]
            #[serde(deny_unknown_fields)]
            struct Payload {
                previous: Value,
                config: Value,
                #[serde(default, rename = "lastSuccessAt")]
                last_success_at: Option<f64>,
                now: f64,
            }
            let error = json!({"error": "invalid short id payload"});
            let payload: Payload = decode(payload, error)?;
            json!({"config": crate::catalog::keep_short_ids(
                &payload.previous,
                payload.config,
                payload.last_success_at,
                payload.now,
            )})
        }
        "subscriptionSchedule" => {
            let error = json!({"error": "invalid subscription schedule payload"});
            crate::subscription::schedule(decode(payload, error)?).map_err(invalid_error)?
        }
        "managedRefreshSchedule" => {
            // Guard top-level payload, nested struct fields, and string enum discriminants so
            // serde never accepts positional JSON arrays or externally-tagged enum objects.
            let valid_shape = payload.as_object().is_some_and(|fields| {
                fields.get("op").is_some_and(Value::is_string)
                    && fields.get("mode").is_none_or(Value::is_string)
                    && fields.get("action").is_none_or(Value::is_string)
                    && fields
                        .get("failureKind")
                        .is_none_or(|value| value.is_null() || value.is_string())
                    && fields.get("state").is_none_or(Value::is_object)
            });
            let error = json!({"error": "invalid managed refresh schedule payload"});
            if !valid_shape {
                return Err(invalid(error));
            }
            crate::subscription::managed_refresh_schedule(decode(payload, error)?)
                .map_err(invalid_error)?
        }
        "subscriptionMerge" => {
            let error = json!({"error": "invalid subscription merge payload"});
            match crate::subscription::merge(decode(payload, error)?) {
                Ok(reply) => json!(reply),
                // The app reports the refusals it found, as for any refused server.
                Err(error @ crate::subscription::SubscriptionError::EveryServerRefused) => {
                    let error = json!({"error": error.to_string()});
                    return Err((ELARNI_STATUS_COMPILE_ERROR, error));
                }
                Err(error) => return Err(invalid_error(error)),
            }
        }
        "subscriptionFetchOptions" => {
            let error = json!({"error": "invalid subscription fetch options payload"});
            let request = decode_object(payload, error)?;
            json!(crate::subscription::subscription_fetch_options(request).map_err(invalid_error)?)
        }
        "sharingEligibility" => {
            if !payload.is_object() {
                return Err(invalid(
                    json!({"error": "invalid sharing eligibility payload"}),
                ));
            }
            crate::subscription::sharing_eligibility(payload).map_err(invalid_error)?
        }
        "approvalEligibility" => {
            let error = json!({"error": "invalid approval eligibility payload"});
            let request = decode_object(payload, error)?;
            json!(crate::subscription::approval_eligibility(request).map_err(invalid_error)?)
        }
        "catalogMutation" => {
            if !payload.is_object() {
                return Err(invalid(
                    json!({"error": "invalid catalog mutation payload"}),
                ));
            }
            if !payload.get("op").is_some_and(Value::is_string) {
                return Err(invalid(json!({"error": "invalid catalog mutation op"})));
            }
            crate::subscription::catalog_mutation(payload).map_err(invalid_error)?
        }
        "catalogBackup" => crate::subscription::catalog_backup(payload).map_err(invalid_error)?,
        "profileEndpoints" | "prepareConfig" => {
            #[derive(Deserialize)]
            #[serde(deny_unknown_fields)]
            struct Payload {
                config: Value,
                #[serde(default)]
                resolved: std::collections::BTreeMap<String, String>,
                #[serde(default)]
                unavailable: std::collections::BTreeSet<String>,
                #[serde(default)]
                pin: bool,
                #[serde(default, rename = "pinHosts")]
                pin_hosts: std::collections::BTreeSet<String>,
                /// The balancer the core's selector moves among its members, and those members.
                #[serde(default)]
                failover: Option<FailoverBalancer>,
            }
            #[derive(Deserialize)]
            #[serde(deny_unknown_fields)]
            struct FailoverBalancer {
                balancer: String,
                members: std::collections::BTreeSet<String>,
            }
            let payload: Payload = decode(payload, json!({"error": "invalid endpoint payload"}))?;
            if operation == "profileEndpoints" {
                let (endpoints, probe_lanes) =
                    crate::profile::profile_endpoints_with_lanes(&payload.config)
                        .map_err(compile_refused)?;
                json!({"schemaVersion": 1, "endpoints": endpoints, "probeLanes": probe_lanes})
            } else {
                let failover = payload.failover.as_ref();
                let config = crate::profile::prepare_config_with_failover(
                    payload.config,
                    &payload.resolved,
                    &payload.unavailable,
                    payload.pin,
                    &payload.pin_hosts,
                    failover.map(|failover| (failover.balancer.as_str(), &failover.members)),
                )
                .map_err(compile_refused)?;
                json!({"schemaVersion": 1, "config": config})
            }
        }
        "parseManagedDomains" => {
            #[derive(Deserialize)]
            #[serde(rename_all = "camelCase", deny_unknown_fields)]
            struct Payload {
                text: String,
                match_mode: crate::routing::ManagedMatchMode,
            }
            let payload: Payload = decode(payload, json!({"code":"invalidPayload"}))?;
            let domains = crate::routing::parse_managed_domains(&payload.text, payload.match_mode)
                .map_err(|_| {
                    (
                        ELARNI_STATUS_PARSE_ERROR,
                        json!({"code":"invalidManagedDomains"}),
                    )
                })?;
            json!({"schemaVersion":1, "domains":domains})
        }
        "mergeManagedRouting" => {
            #[derive(Deserialize)]
            #[serde(deny_unknown_fields)]
            struct Payload {
                profile: crate::routing::HappRoutingProfile,
                lists: std::collections::BTreeMap<String, Vec<String>>,
            }
            let payload: Payload = decode(payload, json!({"code":"invalidPayload"}))?;
            let routes = crate::routing::merge_managed_routing(&payload.profile, &payload.lists)
                .map_err(|_| {
                    (
                        ELARNI_STATUS_PARSE_ERROR,
                        json!({"code":"invalidManagedRouting"}),
                    )
                })?;
            json!({"schemaVersion":1, "routeModel":routes})
        }
        "customDns" => {
            #[derive(Deserialize)]
            #[serde(rename_all = "camelCase", deny_unknown_fields)]
            struct CustomDnsRequest {
                custom_dns: Value,
            }
            let error = json!({"code": "invalidPayload", "error": "invalid custom DNS payload"});
            let payload: CustomDnsRequest = decode(payload, error)?;
            // Settings > DNS checks Custom DNS here before it is saved, as the tunnel reads it.
            crate::compiler::validate_custom_dns(&payload.custom_dns)
                .map_err(|_| (ELARNI_STATUS_PARSE_ERROR, json!({"code": "invalidDns"})))?;
            json!({"schemaVersion": 1, "customDns": payload.custom_dns})
        }
        "dnsDraft" => dns_editor_reply(payload, &[], crate::dns_editor::dns_draft)?,
        "dnsCompose" => {
            dns_editor_reply(payload, &["rows", "hosts"], crate::dns_editor::dns_compose)?
        }
        "routingPresets" => {
            #[derive(Deserialize)]
            #[serde(deny_unknown_fields)]
            struct Payload {}
            let error =
                json!({"code": "invalidPayload", "error": "invalid routing presets payload"});
            decode_object::<Payload>(payload, error)?;
            json!({
                "schemaVersion": 1,
                "presets": {
                    "russianSites": crate::routing::RUSSIAN_SITES_PRESET.as_slice(),
                },
                "defaults": {
                    "profile": crate::routing::default_routing_profile(),
                    "customDns": crate::routing::default_custom_dns(),
                    "customDnsFields": crate::compiler::CUSTOM_DNS_FIELDS.as_slice(),
                },
            })
        }
        "decodeRouting" => {
            let error = json!({"code": "invalidPayload", "error": "invalid routing payload"});
            let payload: RoutingRequest = decode(payload, error)?;
            let import = decode_routing(&payload.content)
                .and_then(|import| {
                    // Only the editor's visible JSON can grant permission. Encoded links
                    // pasted into the same field still go through import filtering.
                    if payload.keep_system_dns && payload.content.trim_start().starts_with('{') {
                        return Ok(import);
                    }
                    crate::routing::without_system_dns(import)
                })
                .map_err(invalid_routing)?;
            json!({"schemaVersion": 1, "import": import})
        }
        "decodeBase64Text" => {
            #[derive(Deserialize)]
            #[serde(deny_unknown_fields)]
            struct Payload {
                text: String,
            }
            let payload: Payload = decode(payload, json!({"code":"invalidPayload"}))?;
            let text = crate::routing::decode_base64_text(&payload.text)
                .ok_or_else(|| (ELARNI_STATUS_PARSE_ERROR, json!({"code":"invalidBase64"})))?;
            json!({"schemaVersion":1, "text":text})
        }
        "normalizeClientInput" => {
            #[derive(Deserialize)]
            #[serde(deny_unknown_fields)]
            struct Payload {
                text: String,
            }
            let payload: Payload = decode(payload, json!({"code":"invalidPayload"}))?;
            match crate::client_input::normalize_client_input(&payload.text) {
                Ok(normalized) => json!(normalized),
                Err(error) => {
                    return Err((
                        ELARNI_STATUS_PARSE_ERROR,
                        json!({"code":"invalidClientInput", "error": error.to_string()}),
                    ));
                }
            }
        }
        "classifyLinkAction" => {
            let error = json!({"code": "invalidPayload", "error": "invalid link action payload"});
            let payload: crate::link_action::ClassifyLinkActionRequest =
                decode_object(payload, error)?;
            json!(crate::link_action::classify_link_action(&payload.link))
        }
        // Routing explanations (routing_explain.rs documents each request and response).
        "routingOverview" => {
            let request = decode(payload, json!({"code":"invalidPayload"}))?;
            explained(crate::routing_explain::routing_overview(&request).map_err(invalid_routing)?)?
        }
        "routingCheck" => {
            let request = decode(payload, json!({"code":"invalidPayload"}))?;
            explained(crate::routing_explain::routing_check(&request).map_err(invalid_routing)?)?
        }
        "routingLists" => {
            let request = decode(payload, json!({"code":"invalidPayload"}))?;
            explained(crate::routing_explain::routing_lists(&request))?
        }
        "routingEntries" => {
            let request = decode(payload, json!({"code":"invalidPayload"}))?;
            let entries = crate::routing_explain::routing_entries(&request)
                .ok_or_else(|| (ELARNI_STATUS_PARSE_ERROR, json!({"code":"notAListRule"})))?;
            explained(entries)?
        }
        "routingDescribe" => {
            let request = decode(payload, json!({"code":"invalidPayload"}))?;
            explained(crate::routing_explain::routing_describe(&request))?
        }
        "routingDraft" => routing_draft(payload)?,
        "compileHy2Uri" => {
            let payload: CompileUriRequest =
                decode(payload, json!({"error": "invalid compile URI payload"}))?;
            let parsed = match parse_hy2_uri(
                &payload.uri,
                payload.authentication_ref,
                payload.obfuscation_ref,
            ) {
                Ok(parsed) => parsed,
                Err(error) => {
                    return Err((
                        ELARNI_STATUS_PARSE_ERROR,
                        json!({"error": error.to_string()}),
                    ));
                }
            };
            let endpoint_host = parsed.endpoint.host.clone();
            let authentication_ref = parsed.endpoint.secret_ref.clone();
            let obfuscation_password = parsed.obfuscation_password.map(|value| SecretMaterial {
                secret_ref: parsed
                    .endpoint
                    .obfuscation
                    .as_ref()
                    .expect("parser requires obfuscation metadata")
                    .password_ref
                    .clone(),
                value,
            });
            let request = CompileRequest {
                endpoint: parsed.endpoint,
                authentication: SecretMaterial {
                    secret_ref: authentication_ref,
                    value: parsed.authentication,
                },
                obfuscation_password,
                routes: payload.routes,
                socks_port: payload.socks_port,
                packet_backend: payload.packet_backend,
                tun_mtu: payload.tun_mtu,
                runtime: payload.runtime,
            };
            let config = compile_xray_config(&request).map_err(compile_refused)?;
            json!({
                "schemaVersion": 1,
                "configUtf8": String::from_utf8_lossy(&config),
                "endpointHost": endpoint_host
            })
        }
        "compileProfile" => {
            let (result, candidates) = compiled_profile(payload)?;
            profile_response(&result, candidates)
        }
        "compileOutbound" => {
            let (config, endpoint_host) = compiled_outbound(payload)?;
            outbound_response(&config, &endpoint_host)
        }
        "directSources" => direct_sources(payload)?,
        "recoveryDecision" => crate::recovery::handle_request(payload).map_err(invalid_error)?,
        "recoveryLifecycle" => {
            crate::recovery::handle_lifecycle_request(payload).map_err(invalid_error)?
        }
        "versionFolderRule" => version_folder_rule_request(payload)?,
        "routePlan" => {
            let error = json!({"code": "invalidPayload", "error": "invalid route plan payload"});
            if !payload.get("platform").is_some_and(Value::is_string) {
                return Err(invalid(error));
            }
            json!(crate::cidr::plan_routes(&decode(payload, error)?))
        }
        "perAppTargetEligibility" => {
            let error = json!({"error": "invalid per-app target eligibility payload"});
            let valid_objects = payload
                .get("rules")
                .and_then(Value::as_array)
                .is_some_and(|rules| rules.iter().all(Value::is_object));
            if !valid_objects {
                return Err(invalid(error));
            }
            json!(crate::profile::per_app_target_eligibility(&decode(
                payload, error
            )?))
        }
        "perAppRouting" => per_app_routing_request(payload)?,
        "settingsPlan" => settings_plan(payload)?,
        "geodataRequirements" => {
            let error =
                json!({"code": "invalidPayload", "error": "invalid geodata requirements payload"});
            let result = crate::geodata::geodata_requirements(&decode(payload, error)?)
                .map_err(|error| invalid(json!({"code": "invalidPayload", "error": error})))?;
            explained(result)?
        }
        _ => return Err(invalid(json!({"error": "unknown operation"}))),
    })
}

fn settings_plan(payload: Value) -> Result<Value, Refused> {
    let error = json!({"error": "invalid settings plan payload"});
    let Some(obj) = payload.as_object() else {
        return Err(invalid(error));
    };
    match obj.get("op").and_then(Value::as_str) {
        Some("defaults") => {
            decode::<crate::settings::DefaultsRequest>(payload, error)?;
            Ok(crate::settings::defaults())
        }
        Some("validate") => {
            if !obj.get("platform").is_some_and(Value::is_string)
                || !obj.get("settings").is_some_and(Value::is_object)
                || !obj.get("hasCredentials").is_some_and(Value::is_boolean)
                || !obj.get("initialLoad").is_none_or(Value::is_boolean)
            {
                return Err(invalid(error));
            }
            crate::settings::validate(&decode(payload, error)?).map_err(invalid_error)
        }
        Some("runtime") => {
            if !obj.get("platform").is_some_and(Value::is_string)
                || !obj.get("settings").is_some_and(Value::is_object)
                || !obj
                    .get("nodeIpPreference")
                    .is_none_or(|value| value.is_null() || value.is_string())
            {
                return Err(invalid(error));
            }
            crate::settings::runtime(&decode(payload, error)?).map_err(invalid_error)
        }
        _ => Err(invalid(error)),
    }
}

/// What `compileProfile` answers for [result], compiled from a payload that names failover
/// candidates when [candidates].
fn profile_response(result: &crate::profile::CompiledProfile, candidates: bool) -> Value {
    let mut response = json!({
        "schemaVersion": 1, "configUtf8": String::from_utf8_lossy(&result.config),
        "endpoints": result.endpoints,
    });
    if let Some(failover) = &result.failover {
        response["failover"] = json!(failover);
    }
    // Present whenever candidates were given, so the apps tell "all stand in"
    // from a compile that does not read candidates.
    if candidates {
        response["failoverLeftOut"] = json!(result.left_out);
    }
    response
}

/// What `compileOutbound` answers for [config], compiled for the server at [endpoint_host].
fn outbound_response(config: &[u8], endpoint_host: &str) -> Value {
    json!({
        "schemaVersion": 1,
        "configUtf8": String::from_utf8_lossy(config),
        "endpointHost": endpoint_host
    })
}

/// `compileProfile`'s payload compiled, with whether it names failover candidates; or the status
/// and error the operation answers with.
fn compiled_profile(payload: Value) -> Result<(crate::profile::CompiledProfile, bool), Refused> {
    let error = json!({"error": "invalid profile compile payload"});
    let payload: CompileProfileRequest = decode(payload, error)?;
    crate::profile::compile_profile(
        payload.profile,
        payload.routes.as_ref(),
        payload.socks_port,
        payload.packet_backend,
        payload.tun_mtu,
        &payload.runtime,
        payload.preferred_ip,
    )
    .map(|result| (result, !payload.runtime.failover_candidates.is_empty()))
    .map_err(compile_refused)
}

/// `compileOutbound`'s payload compiled, with its endpoint host; or the status and error the
/// operation answers with.
fn compiled_outbound(payload: Value) -> Result<(Vec<u8>, String), Refused> {
    let error = json!({"error": "invalid outbound compile payload"});
    let payload: CompileOutboundRequest = decode(payload, error)?;
    compile_xray_outbound_config_with_options(
        payload.outbound,
        &payload.routes,
        payload.socks_port,
        payload.packet_backend,
        payload.tun_mtu,
        &payload.runtime,
    )
    .map_err(compile_refused)
}

/// `directSources`: the payload of `compileProfile` (with "profile") or of `compileOutbound`, and
/// optional `files` (`GeoFiles`). Answers `{schemaVersion, sources: [{id, certainty}]}`
/// (direct_sources.rs), or what that compile operation answers when it refuses the payload.
fn direct_sources(mut payload: Value) -> Result<Value, Refused> {
    let files = match payload
        .as_object_mut()
        .and_then(|fields| fields.remove("files"))
    {
        None => crate::routing_explain::GeoFiles::default(),
        Some(files) => decode(files, json!({"error": "invalid direct sources payload"}))?,
    };
    let profile = payload.get("profile").is_some();
    let (response, config, prefix) = if profile {
        let (result, candidates) = compiled_profile(payload)?;
        let response = profile_response(&result, candidates);
        (response, result.config, result.prefix)
    } else {
        let (config, endpoint_host) = compiled_outbound(payload)?;
        let response = outbound_response(&config, &endpoint_host);
        let prefix = crate::direct_sources::OUTBOUND_PREFIX.to_owned();
        (response, config, prefix)
    };
    // The compile operation's response is refused when it is too large (elarni_request).
    if serde_json::to_vec(&response).is_ok_and(|bytes| bytes.len() > MAX_RESPONSE_BYTES) {
        return Err((ELARNI_STATUS_RESPONSE_TOO_LARGE, Value::Null));
    }
    let Ok(config) = serde_json::from_slice::<Value>(&config) else {
        let error = json!({"error": "unreadable compiled config"});
        return Err((ELARNI_STATUS_PANIC, error));
    };
    let lists = crate::routing_explain::ProfileLists::open(&crate::geodata::GEODATA, &files);
    Ok(json!({
        "schemaVersion": 1,
        "sources": crate::direct_sources::direct_sources(&config, &prefix, profile, &lists),
    }))
}

/// `versionFolderRule`: pure version-name predicate, candidate root walk, and folder-of-versions
/// resolution using caller-supplied local filesystem facts.
fn version_folder_rule_request(payload: Value) -> Result<Value, Refused> {
    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase", deny_unknown_fields)]
    struct VersionNamePayload {
        #[serde(rename = "action")]
        _action: String,
        name: String,
    }
    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase", deny_unknown_fields)]
    struct CandidateRootPayload {
        #[serde(rename = "action")]
        _action: String,
        platform: crate::routing::VersionFolderPlatform,
        path: String,
    }
    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase", deny_unknown_fields)]
    struct DirectoryPayload {
        status: String,
        #[serde(default)]
        entries: Option<Vec<String>>,
    }
    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase", deny_unknown_fields)]
    struct ResolvePayload {
        #[serde(rename = "action")]
        _action: String,
        platform: crate::routing::VersionFolderPlatform,
        path: String,
        directory: DirectoryPayload,
        #[serde(default)]
        home: Option<String>,
    }

    // Reject positional JSON arrays and externally-tagged object enums before serde runs.
    let error = json!({"error": "invalid version folder payload"});
    let Some(object) = payload.as_object() else {
        return Err(invalid(error));
    };
    let platform_and_path = object.get("platform").is_some_and(Value::is_string)
        && object.get("path").is_some_and(Value::is_string);
    match object.get("action").and_then(Value::as_str) {
        Some("isVersionName") => {
            if !object.get("name").is_some_and(Value::is_string) {
                return Err(invalid(error));
            }
            let request: VersionNamePayload = decode(payload, error)?;
            Ok(json!({
                "schemaVersion": 1,
                "isVersion": crate::routing::is_version_name(&request.name),
            }))
        }
        Some("candidateRoot") => {
            if !platform_and_path {
                return Err(invalid(error));
            }
            let request: CandidateRootPayload = decode(payload, error)?;
            Ok(json!({
                "schemaVersion": 1,
                "root": crate::routing::version_folder_candidate_root(
                    request.platform,
                    &request.path,
                ),
            }))
        }
        Some("resolve") => {
            let directory = object.get("directory").and_then(Value::as_object);
            let valid_directory = directory.is_some_and(|directory| {
                match directory.get("status").and_then(Value::as_str) {
                    Some("entries") => directory.get("entries").is_some_and(Value::is_array),
                    Some("permissionDenied" | "unavailable") => !directory.contains_key("entries"),
                    _ => false,
                }
            });
            if !platform_and_path || !valid_directory {
                return Err(invalid(error));
            }
            let request: ResolvePayload = decode(payload, error.clone())?;
            let listing = match request.directory.status.as_str() {
                "entries" => crate::routing::VersionFolderDirectory::Entries(
                    request.directory.entries.unwrap_or_default(),
                ),
                "permissionDenied" => crate::routing::VersionFolderDirectory::PermissionDenied,
                "unavailable" => crate::routing::VersionFolderDirectory::Unavailable,
                _ => return Err(invalid(error)),
            };
            Ok(json!({
                "schemaVersion": 1,
                "folder": crate::routing::version_folder_rule(
                    request.platform,
                    &request.path,
                    &listing,
                    request.home.as_deref(),
                ),
            }))
        }
        _ => Err(invalid(error)),
    }
}

/// `perAppRouting`: strict shape guards reject positional arrays, externally-tagged enum objects,
/// and non-object map fields before typed deserialization.
fn per_app_routing_request(payload: Value) -> Result<Value, Refused> {
    let error = || invalid(json!({"error": "invalid per-app routing payload"}));
    let fields = payload.as_object().ok_or_else(error)?;
    let op = fields.get("op").and_then(Value::as_str).ok_or_else(error)?;
    let op = op.to_owned();
    let all = |keys: &[&str], shape: fn(&Value) -> bool| {
        keys.iter().all(|key| fields.get(*key).is_none_or(shape))
    };
    if !all(&["platform", "mode"], Value::is_string)
        || !all(
            &["targets", "nodeIdMap", "identityFallback"],
            Value::is_object,
        )
    {
        return Err(error());
    }
    crate::per_app::per_app_routing(&op, payload).map_err(invalid_error)
}

/// `routingDraft`: profile normalization, change diffing, independent per-change undo, and
/// pending-text resolver matching (routing_draft.rs).
fn routing_draft(payload: Value) -> Result<Value, Refused> {
    let error = json!({"code": "invalidPayload", "error": "invalid routingDraft payload"});
    let Some(obj) = payload.as_object() else {
        return Err(invalid(error));
    };
    let is_object = |key: &str| obj.get(key).is_some_and(Value::is_object);
    match obj.get("op").and_then(Value::as_str) {
        Some("normalize") => {
            if !is_object("profile") {
                return Err(invalid(error));
            }
            #[derive(Deserialize)]
            #[serde(rename_all = "camelCase", deny_unknown_fields)]
            struct Payload {
                #[serde(rename = "op")]
                _op: String,
                profile: serde_json::Map<String, Value>,
            }
            let request: Payload = decode(payload, error)?;
            explained(crate::routing_draft::normalize_profile(&request.profile))
        }
        Some("describe") => {
            if !is_object("before")
                || !is_object("after")
                || (obj.contains_key("offset") && !obj.contains_key("limit"))
                || obj
                    .get("offset")
                    .is_some_and(|offset| offset.as_u64().is_none())
                || obj
                    .get("limit")
                    .is_some_and(|limit| !limit.as_u64().is_some_and(|n| n > 0))
            {
                return Err(invalid(error));
            }
            #[derive(Deserialize)]
            #[serde(rename_all = "camelCase", deny_unknown_fields)]
            struct Payload {
                #[serde(rename = "op")]
                _op: String,
                before: serde_json::Map<String, Value>,
                after: serde_json::Map<String, Value>,
                #[serde(default)]
                offset: Option<usize>,
                #[serde(default)]
                limit: Option<usize>,
            }
            let request: Payload = decode(payload, error)?;
            if let Some(limit) = request.limit {
                explained(crate::routing_draft::describe_changes_paged(
                    &request.before,
                    &request.after,
                    request.offset.unwrap_or(0),
                    limit,
                ))
            } else {
                explained(crate::routing_draft::describe_changes(
                    &request.before,
                    &request.after,
                ))
            }
        }
        Some("undo") => {
            if !is_object("before")
                || !is_object("after")
                || !obj.get("changeId").is_some_and(Value::is_string)
            {
                return Err(invalid(error));
            }
            #[derive(Deserialize)]
            #[serde(rename_all = "camelCase", deny_unknown_fields)]
            struct Payload {
                #[serde(rename = "op")]
                _op: String,
                before: serde_json::Map<String, Value>,
                after: serde_json::Map<String, Value>,
                change_id: String,
            }
            let request: Payload = decode(payload, error)?;
            match crate::routing_draft::undo_change(
                &request.before,
                &request.after,
                &request.change_id,
            ) {
                Ok(response) => explained(response),
                Err(crate::routing_draft::RoutingDraftError::UnknownChangeId) => Err(invalid(
                    json!({"code": "unknownChangeId", "error": "unknown changeId"}),
                )),
            }
        }
        Some("matchPending") => {
            let valid_rows = |key: &str| {
                obj.get(key)
                    .and_then(Value::as_array)
                    .is_some_and(|rows| rows.iter().all(Value::is_object))
            };
            if !valid_rows("previous") || !valid_rows("next") {
                return Err(invalid(error));
            }
            #[derive(Deserialize)]
            #[serde(rename_all = "camelCase", deny_unknown_fields)]
            struct Payload {
                #[serde(rename = "op")]
                _op: String,
                previous: Vec<crate::routing_draft::PendingResolverRow>,
                next: Vec<crate::routing_draft::PendingResolverRow>,
            }
            let request: Payload = decode(payload, error)?;
            explained(crate::routing_draft::match_pending(
                &request.previous,
                &request.next,
            ))
        }
        _ => Err(invalid(error)),
    }
}
