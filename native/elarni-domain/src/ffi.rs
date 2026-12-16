use std::panic::{AssertUnwindSafe, catch_unwind};
use std::ptr;
use std::slice;

use serde::Deserialize;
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

/// A compile failure's status: a chained per-app target has its own, so the apps can say what to change.
fn compile_error_status(error: &CompileError) -> ElarniStatus {
    if *error == CompileError::PerAppTargetChained {
        ELARNI_STATUS_PER_APP_TARGET_CHAINED
    } else {
        ELARNI_STATUS_COMPILE_ERROR
    }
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

fn dns_editor_reply<Req: serde::de::DeserializeOwned>(
    payload: Value,
    array_object_keys: &[&str],
    run: impl FnOnce(Req) -> Result<Value, &'static str>,
) -> (ElarniStatus, Value) {
    let res = crate::dns_editor::check_object_shape(&payload, array_object_keys)
        .and_then(|()| serde_json::from_value(payload).map_err(|_| "invalid DNS editor payload"))
        .and_then(run);
    match res {
        Ok(reply) => (ELARNI_STATUS_OK, reply),
        Err(err) => (
            ELARNI_STATUS_INVALID_ARGUMENT,
            json!({"code": "invalidPayload", "error": err}),
        ),
    }
}

/// A routing explanation's response object with "schemaVersion": 1.
fn explained(response: impl serde::Serialize) -> (ElarniStatus, Value) {
    match serde_json::to_value(response) {
        Ok(Value::Object(mut fields)) => {
            fields.insert("schemaVersion".to_owned(), json!(1));
            (ELARNI_STATUS_OK, Value::Object(fields))
        }
        _ => (
            ELARNI_STATUS_PANIC,
            json!({"error": "unserializable routing explanation"}),
        ),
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
    match envelope.operation.as_str() {
        "catalogIdentity" => (
            ELARNI_STATUS_OK,
            json!({"identity": crate::catalog::node_identity(envelope.payload).to_string()}),
        ),
        "catalogStableIdentity" => (
            ELARNI_STATUS_OK,
            json!({"identity": crate::catalog::stable_node_identity(envelope.payload).to_string()}),
        ),
        "serverLocation" => {
            let Ok(payload) =
                serde_json::from_value::<crate::server_location::LocationRequest>(envelope.payload)
            else {
                return (
                    ELARNI_STATUS_INVALID_ARGUMENT,
                    json!({"error": "invalid server location payload"}),
                );
            };
            match crate::server_location::handle_request(&payload) {
                Ok(response) => (ELARNI_STATUS_OK, response),
                Err(error) => (ELARNI_STATUS_INVALID_ARGUMENT, json!({"error": error})),
            }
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
            let Ok(payload) = serde_json::from_value::<Payload>(envelope.payload) else {
                return (
                    ELARNI_STATUS_INVALID_ARGUMENT,
                    json!({"error": "invalid short id payload"}),
                );
            };
            (
                ELARNI_STATUS_OK,
                json!({"config": crate::catalog::keep_short_ids(
                    &payload.previous,
                    payload.config,
                    payload.last_success_at,
                    payload.now,
                )}),
            )
        }
        "subscriptionSchedule" => {
            let Ok(payload) =
                serde_json::from_value::<crate::subscription::ScheduleRequest>(envelope.payload)
            else {
                return (
                    ELARNI_STATUS_INVALID_ARGUMENT,
                    json!({"error": "invalid subscription schedule payload"}),
                );
            };
            match crate::subscription::schedule(payload) {
                Ok(reply) => (ELARNI_STATUS_OK, reply),
                Err(error) => (
                    ELARNI_STATUS_INVALID_ARGUMENT,
                    json!({"error": error.to_string()}),
                ),
            }
        }
        "managedRefreshSchedule" => {
            // Guard top-level payload, nested struct fields, and string enum discriminants so
            // serde never accepts positional JSON arrays or externally-tagged enum objects.
            let valid_shape = envelope.payload.as_object().is_some_and(|fields| {
                fields.get("op").is_some_and(Value::is_string)
                    && fields.get("mode").is_none_or(Value::is_string)
                    && fields.get("action").is_none_or(Value::is_string)
                    && fields
                        .get("failureKind")
                        .is_none_or(|value| value.is_null() || value.is_string())
                    && fields.get("state").is_none_or(Value::is_object)
            });
            if !valid_shape {
                return (
                    ELARNI_STATUS_INVALID_ARGUMENT,
                    json!({"error": "invalid managed refresh schedule payload"}),
                );
            }
            let Ok(payload) = serde_json::from_value::<crate::subscription::ManagedScheduleRequest>(
                envelope.payload,
            ) else {
                return (
                    ELARNI_STATUS_INVALID_ARGUMENT,
                    json!({"error": "invalid managed refresh schedule payload"}),
                );
            };
            match crate::subscription::managed_refresh_schedule(payload) {
                Ok(reply) => (ELARNI_STATUS_OK, reply),
                Err(error) => (
                    ELARNI_STATUS_INVALID_ARGUMENT,
                    json!({"error": error.to_string()}),
                ),
            }
        }
        "subscriptionMerge" => {
            let Ok(payload) =
                serde_json::from_value::<crate::subscription::MergeRequest>(envelope.payload)
            else {
                return (
                    ELARNI_STATUS_INVALID_ARGUMENT,
                    json!({"error": "invalid subscription merge payload"}),
                );
            };
            match crate::subscription::merge(payload) {
                Ok(reply) => (ELARNI_STATUS_OK, json!(reply)),
                // The app reports the refusals it found, as for any refused server.
                Err(error @ crate::subscription::SubscriptionError::EveryServerRefused) => (
                    ELARNI_STATUS_COMPILE_ERROR,
                    json!({"error": error.to_string()}),
                ),
                Err(error) => (
                    ELARNI_STATUS_INVALID_ARGUMENT,
                    json!({"error": error.to_string()}),
                ),
            }
        }
        "subscriptionFetchOptions" => {
            if !envelope.payload.is_object() {
                return (
                    ELARNI_STATUS_INVALID_ARGUMENT,
                    json!({"error": "invalid subscription fetch options payload"}),
                );
            }
            let Ok(payload) = serde_json::from_value::<crate::subscription::FetchOptionsRequest>(
                envelope.payload,
            ) else {
                return (
                    ELARNI_STATUS_INVALID_ARGUMENT,
                    json!({"error": "invalid subscription fetch options payload"}),
                );
            };
            match crate::subscription::subscription_fetch_options(payload) {
                Ok(reply) => (ELARNI_STATUS_OK, json!(reply)),
                Err(error) => (
                    ELARNI_STATUS_INVALID_ARGUMENT,
                    json!({"error": error.to_string()}),
                ),
            }
        }
        "sharingEligibility" => {
            if !envelope.payload.is_object() {
                return (
                    ELARNI_STATUS_INVALID_ARGUMENT,
                    json!({"error": "invalid sharing eligibility payload"}),
                );
            }
            match crate::subscription::sharing_eligibility(envelope.payload) {
                Ok(reply) => (ELARNI_STATUS_OK, reply),
                Err(error) => (
                    ELARNI_STATUS_INVALID_ARGUMENT,
                    json!({"error": error.to_string()}),
                ),
            }
        }
        "approvalEligibility" => {
            if !envelope.payload.is_object() {
                return (
                    ELARNI_STATUS_INVALID_ARGUMENT,
                    json!({"error": "invalid approval eligibility payload"}),
                );
            }
            let Ok(payload) = serde_json::from_value::<
                crate::subscription::ApprovalEligibilityRequest,
            >(envelope.payload) else {
                return (
                    ELARNI_STATUS_INVALID_ARGUMENT,
                    json!({"error": "invalid approval eligibility payload"}),
                );
            };
            match crate::subscription::approval_eligibility(payload) {
                Ok(reply) => (ELARNI_STATUS_OK, json!(reply)),
                Err(error) => (
                    ELARNI_STATUS_INVALID_ARGUMENT,
                    json!({"error": error.to_string()}),
                ),
            }
        }
        "catalogMutation" => {
            if !envelope.payload.is_object() {
                return (
                    ELARNI_STATUS_INVALID_ARGUMENT,
                    json!({"error": "invalid catalog mutation payload"}),
                );
            }
            if !envelope.payload.get("op").is_some_and(Value::is_string) {
                return (
                    ELARNI_STATUS_INVALID_ARGUMENT,
                    json!({"error": "invalid catalog mutation op"}),
                );
            }
            match crate::subscription::catalog_mutation(envelope.payload) {
                Ok(reply) => (ELARNI_STATUS_OK, reply),
                Err(error) => (
                    ELARNI_STATUS_INVALID_ARGUMENT,
                    json!({"error": error.to_string()}),
                ),
            }
        }
        "catalogBackup" => match crate::subscription::catalog_backup(envelope.payload) {
            Ok(reply) => (ELARNI_STATUS_OK, reply),
            Err(error) => (
                ELARNI_STATUS_INVALID_ARGUMENT,
                json!({"error": error.to_string()}),
            ),
        },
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
            let Ok(payload) = serde_json::from_value::<Payload>(envelope.payload) else {
                return (
                    ELARNI_STATUS_INVALID_ARGUMENT,
                    json!({"error": "invalid endpoint payload"}),
                );
            };
            if envelope.operation == "profileEndpoints" {
                match crate::profile::profile_endpoints_with_lanes(&payload.config) {
                    Ok((endpoints, probe_lanes)) => (
                        ELARNI_STATUS_OK,
                        json!({
                            "schemaVersion": 1,
                            "endpoints": endpoints,
                            "probeLanes": probe_lanes,
                        }),
                    ),
                    Err(error) => (
                        compile_error_status(&error),
                        json!({"error": error.to_string()}),
                    ),
                }
            } else {
                match crate::profile::prepare_config_with_failover(
                    payload.config,
                    &payload.resolved,
                    &payload.unavailable,
                    payload.pin,
                    &payload.pin_hosts,
                    payload
                        .failover
                        .as_ref()
                        .map(|failover| (failover.balancer.as_str(), &failover.members)),
                ) {
                    Ok(config) => (
                        ELARNI_STATUS_OK,
                        json!({"schemaVersion": 1, "config": config}),
                    ),
                    Err(error) => (
                        compile_error_status(&error),
                        json!({"error": error.to_string()}),
                    ),
                }
            }
        }
        "parseManagedDomains" => {
            #[derive(Deserialize)]
            #[serde(rename_all = "camelCase", deny_unknown_fields)]
            struct Payload {
                text: String,
                match_mode: crate::routing::ManagedMatchMode,
            }
            let Ok(payload) = serde_json::from_value::<Payload>(envelope.payload) else {
                return (
                    ELARNI_STATUS_INVALID_ARGUMENT,
                    json!({"code":"invalidPayload"}),
                );
            };
            match crate::routing::parse_managed_domains(&payload.text, payload.match_mode) {
                Ok(domains) => (
                    ELARNI_STATUS_OK,
                    json!({"schemaVersion":1, "domains":domains}),
                ),
                Err(_) => (
                    ELARNI_STATUS_PARSE_ERROR,
                    json!({"code":"invalidManagedDomains"}),
                ),
            }
        }
        "mergeManagedRouting" => {
            #[derive(Deserialize)]
            #[serde(deny_unknown_fields)]
            struct Payload {
                profile: crate::routing::HappRoutingProfile,
                lists: std::collections::BTreeMap<String, Vec<String>>,
            }
            let Ok(payload) = serde_json::from_value::<Payload>(envelope.payload) else {
                return (
                    ELARNI_STATUS_INVALID_ARGUMENT,
                    json!({"code":"invalidPayload"}),
                );
            };
            match crate::routing::merge_managed_routing(&payload.profile, &payload.lists) {
                Ok(routes) => (
                    ELARNI_STATUS_OK,
                    json!({"schemaVersion":1, "routeModel":routes}),
                ),
                Err(_) => (
                    ELARNI_STATUS_PARSE_ERROR,
                    json!({"code":"invalidManagedRouting"}),
                ),
            }
        }
        "customDns" => {
            #[derive(Deserialize)]
            #[serde(rename_all = "camelCase", deny_unknown_fields)]
            struct CustomDnsRequest {
                custom_dns: Value,
            }
            let payload: CustomDnsRequest = match serde_json::from_value(envelope.payload) {
                Ok(payload) => payload,
                Err(_) => {
                    return (
                        ELARNI_STATUS_INVALID_ARGUMENT,
                        json!({"code": "invalidPayload", "error": "invalid custom DNS payload"}),
                    );
                }
            };
            // Settings > DNS checks Custom DNS here before it is saved, as the tunnel reads it.
            match crate::compiler::validate_custom_dns(&payload.custom_dns) {
                Ok(_) => (
                    ELARNI_STATUS_OK,
                    json!({"schemaVersion": 1, "customDns": payload.custom_dns}),
                ),
                Err(_) => (ELARNI_STATUS_PARSE_ERROR, json!({"code": "invalidDns"})),
            }
        }
        "dnsDraft" => dns_editor_reply(envelope.payload, &[], crate::dns_editor::dns_draft),
        "dnsCompose" => dns_editor_reply(
            envelope.payload,
            &["rows", "hosts"],
            crate::dns_editor::dns_compose,
        ),
        "routingPresets" => {
            #[derive(Deserialize)]
            #[serde(deny_unknown_fields)]
            struct Payload {}
            if !envelope.payload.is_object()
                || serde_json::from_value::<Payload>(envelope.payload).is_err()
            {
                return (
                    ELARNI_STATUS_INVALID_ARGUMENT,
                    json!({"code": "invalidPayload", "error": "invalid routing presets payload"}),
                );
            }
            (
                ELARNI_STATUS_OK,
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
                }),
            )
        }
        "decodeRouting" => {
            let payload: RoutingRequest = match serde_json::from_value(envelope.payload) {
                Ok(payload) => payload,
                Err(_) => {
                    return (
                        ELARNI_STATUS_INVALID_ARGUMENT,
                        json!({"code": "invalidPayload", "error": "invalid routing payload"}),
                    );
                }
            };
            match decode_routing(&payload.content).and_then(|import| {
                // Only the editor's visible JSON can grant permission. Encoded links
                // pasted into the same field still go through import filtering.
                if payload.keep_system_dns && payload.content.trim_start().starts_with('{') {
                    return Ok(import);
                }
                crate::routing::without_system_dns(import)
            }) {
                Ok(import) => (
                    ELARNI_STATUS_OK,
                    json!({"schemaVersion": 1, "import": import}),
                ),
                Err(error) => (
                    ELARNI_STATUS_PARSE_ERROR,
                    json!({"code": "invalidRouting", "error": error.to_string()}),
                ),
            }
        }
        "decodeBase64Text" => {
            #[derive(Deserialize)]
            #[serde(deny_unknown_fields)]
            struct Payload {
                text: String,
            }
            let Ok(payload) = serde_json::from_value::<Payload>(envelope.payload) else {
                return (
                    ELARNI_STATUS_INVALID_ARGUMENT,
                    json!({"code":"invalidPayload"}),
                );
            };
            match crate::routing::decode_base64_text(&payload.text) {
                Some(text) => (ELARNI_STATUS_OK, json!({"schemaVersion":1, "text":text})),
                None => (ELARNI_STATUS_PARSE_ERROR, json!({"code":"invalidBase64"})),
            }
        }
        "normalizeClientInput" => {
            #[derive(Deserialize)]
            #[serde(deny_unknown_fields)]
            struct Payload {
                text: String,
            }
            let Ok(payload) = serde_json::from_value::<Payload>(envelope.payload) else {
                return (
                    ELARNI_STATUS_INVALID_ARGUMENT,
                    json!({"code":"invalidPayload"}),
                );
            };
            match crate::client_input::normalize_client_input(&payload.text) {
                Ok(normalized) => (ELARNI_STATUS_OK, json!(normalized)),
                Err(error) => (
                    ELARNI_STATUS_PARSE_ERROR,
                    json!({"code":"invalidClientInput", "error": error.to_string()}),
                ),
            }
        }
        "classifyLinkAction" => {
            if !envelope.payload.is_object() {
                return (
                    ELARNI_STATUS_INVALID_ARGUMENT,
                    json!({"code": "invalidPayload", "error": "invalid link action payload"}),
                );
            }
            let Ok(payload) = serde_json::from_value::<crate::link_action::ClassifyLinkActionRequest>(
                envelope.payload,
            ) else {
                return (
                    ELARNI_STATUS_INVALID_ARGUMENT,
                    json!({"code": "invalidPayload", "error": "invalid link action payload"}),
                );
            };
            (
                ELARNI_STATUS_OK,
                json!(crate::link_action::classify_link_action(&payload.link)),
            )
        }
        // Routing explanations (routing_explain.rs documents each request and response).
        "routingOverview" => {
            let Ok(payload) =
                serde_json::from_value::<crate::routing_explain::OverviewRequest>(envelope.payload)
            else {
                return (
                    ELARNI_STATUS_INVALID_ARGUMENT,
                    json!({"code":"invalidPayload"}),
                );
            };
            match crate::routing_explain::routing_overview(&payload) {
                Ok(overview) => explained(overview),
                Err(error) => (
                    ELARNI_STATUS_PARSE_ERROR,
                    json!({"code": "invalidRouting", "error": error.to_string()}),
                ),
            }
        }
        "routingCheck" => {
            let Ok(payload) =
                serde_json::from_value::<crate::routing_explain::CheckRequest>(envelope.payload)
            else {
                return (
                    ELARNI_STATUS_INVALID_ARGUMENT,
                    json!({"code":"invalidPayload"}),
                );
            };
            match crate::routing_explain::routing_check(&payload) {
                Ok(check) => explained(check),
                Err(error) => (
                    ELARNI_STATUS_PARSE_ERROR,
                    json!({"code": "invalidRouting", "error": error.to_string()}),
                ),
            }
        }
        "routingLists" => {
            let Ok(payload) =
                serde_json::from_value::<crate::routing_explain::ListsRequest>(envelope.payload)
            else {
                return (
                    ELARNI_STATUS_INVALID_ARGUMENT,
                    json!({"code":"invalidPayload"}),
                );
            };
            explained(crate::routing_explain::routing_lists(&payload))
        }
        "routingEntries" => {
            let Ok(payload) =
                serde_json::from_value::<crate::routing_explain::EntriesRequest>(envelope.payload)
            else {
                return (
                    ELARNI_STATUS_INVALID_ARGUMENT,
                    json!({"code":"invalidPayload"}),
                );
            };
            match crate::routing_explain::routing_entries(&payload) {
                Some(entries) => explained(entries),
                None => (ELARNI_STATUS_PARSE_ERROR, json!({"code":"notAListRule"})),
            }
        }
        "routingDescribe" => {
            let Ok(payload) =
                serde_json::from_value::<crate::routing_explain::DescribeRequest>(envelope.payload)
            else {
                return (
                    ELARNI_STATUS_INVALID_ARGUMENT,
                    json!({"code":"invalidPayload"}),
                );
            };
            explained(crate::routing_explain::routing_describe(&payload))
        }
        "routingDraft" => routing_draft(envelope.payload),
        "compileHy2Uri" => {
            let payload: CompileUriRequest = match serde_json::from_value(envelope.payload) {
                Ok(payload) => payload,
                Err(_) => {
                    return (
                        ELARNI_STATUS_INVALID_ARGUMENT,
                        json!({"error": "invalid compile URI payload"}),
                    );
                }
            };
            let parsed = match parse_hy2_uri(
                &payload.uri,
                payload.authentication_ref,
                payload.obfuscation_ref,
            ) {
                Ok(parsed) => parsed,
                Err(error) => {
                    return (
                        ELARNI_STATUS_PARSE_ERROR,
                        json!({"error": error.to_string()}),
                    );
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
            match compile_xray_config(&request) {
                Ok(config) => (
                    ELARNI_STATUS_OK,
                    json!({
                        "schemaVersion": 1,
                        "configUtf8": String::from_utf8_lossy(&config),
                        "endpointHost": endpoint_host
                    }),
                ),
                Err(error) => (
                    compile_error_status(&error),
                    json!({"error": error.to_string()}),
                ),
            }
        }
        "compileProfile" => match compiled_profile(envelope.payload) {
            Ok((result, candidates)) => (ELARNI_STATUS_OK, profile_response(&result, candidates)),
            Err(refused) => refused,
        },
        "compileOutbound" => match compiled_outbound(envelope.payload) {
            Ok((config, endpoint_host)) => {
                (ELARNI_STATUS_OK, outbound_response(&config, &endpoint_host))
            }
            Err(refused) => refused,
        },
        "directSources" => direct_sources(envelope.payload),
        "recoveryDecision" => match crate::recovery::handle_request(envelope.payload) {
            Ok(response) => (ELARNI_STATUS_OK, response),
            Err(error) => (ELARNI_STATUS_INVALID_ARGUMENT, json!({"error": error})),
        },
        "recoveryLifecycle" => match crate::recovery::handle_lifecycle_request(envelope.payload) {
            Ok(response) => (ELARNI_STATUS_OK, response),
            Err(error) => (ELARNI_STATUS_INVALID_ARGUMENT, json!({"error": error})),
        },
        "versionFolderRule" => version_folder_rule_request(envelope.payload),
        "routePlan" => {
            let payload = if envelope.payload.is_object()
                && envelope
                    .payload
                    .get("platform")
                    .is_some_and(Value::is_string)
            {
                serde_json::from_value::<crate::cidr::RoutePlanRequest>(envelope.payload).ok()
            } else {
                None
            };
            let Some(payload) = payload else {
                return (
                    ELARNI_STATUS_INVALID_ARGUMENT,
                    json!({"code": "invalidPayload", "error": "invalid route plan payload"}),
                );
            };
            (ELARNI_STATUS_OK, json!(crate::cidr::plan_routes(&payload)))
        }
        "perAppTargetEligibility" => {
            let valid_objects = envelope.payload.as_object().is_some_and(|map| {
                map.get("rules")
                    .and_then(Value::as_array)
                    .is_some_and(|rules| rules.iter().all(Value::is_object))
            });
            let Some(payload) = valid_objects
                .then(|| {
                    serde_json::from_value::<crate::profile::PerAppTargetEligibilityRequest>(
                        envelope.payload,
                    )
                    .ok()
                })
                .flatten()
            else {
                return (
                    ELARNI_STATUS_INVALID_ARGUMENT,
                    json!({"error": "invalid per-app target eligibility payload"}),
                );
            };
            (
                ELARNI_STATUS_OK,
                json!(crate::profile::per_app_target_eligibility(&payload)),
            )
        }
        "perAppRouting" => per_app_routing_request(envelope.payload),
        "settingsPlan" => settings_plan(envelope.payload),
        "geodataRequirements" => {
            let Ok(payload) = serde_json::from_value(envelope.payload) else {
                return (
                    ELARNI_STATUS_INVALID_ARGUMENT,
                    json!({"code": "invalidPayload", "error": "invalid geodata requirements payload"}),
                );
            };
            match crate::geodata::geodata_requirements(&payload) {
                Ok(result) => explained(result),
                Err(error) => (
                    ELARNI_STATUS_INVALID_ARGUMENT,
                    json!({"code": "invalidPayload", "error": error}),
                ),
            }
        }
        _ => (
            ELARNI_STATUS_INVALID_ARGUMENT,
            json!({"error": "unknown operation"}),
        ),
    }
}

fn settings_plan(payload: Value) -> (ElarniStatus, Value) {
    let invalid = || {
        (
            ELARNI_STATUS_INVALID_ARGUMENT,
            json!({"error": "invalid settings plan payload"}),
        )
    };
    let Some(obj) = payload.as_object() else {
        return invalid();
    };
    let Some(op) = obj.get("op").and_then(Value::as_str) else {
        return invalid();
    };
    match op {
        "defaults" => {
            if serde_json::from_value::<crate::settings::DefaultsRequest>(payload).is_err() {
                return invalid();
            }
            (ELARNI_STATUS_OK, crate::settings::defaults())
        }
        "validate" => {
            if !obj.get("platform").is_some_and(Value::is_string)
                || !obj.get("settings").is_some_and(Value::is_object)
                || !obj.get("hasCredentials").is_some_and(Value::is_boolean)
                || !obj.get("initialLoad").is_none_or(Value::is_boolean)
            {
                return invalid();
            }
            let Ok(request) = serde_json::from_value::<crate::settings::ValidateRequest>(payload)
            else {
                return invalid();
            };
            match crate::settings::validate(&request) {
                Ok(reply) => (ELARNI_STATUS_OK, reply),
                Err(error) => (ELARNI_STATUS_INVALID_ARGUMENT, json!({"error": error})),
            }
        }
        "runtime" => {
            if !obj.get("platform").is_some_and(Value::is_string)
                || !obj.get("settings").is_some_and(Value::is_object)
                || !obj
                    .get("nodeIpPreference")
                    .is_none_or(|value| value.is_null() || value.is_string())
            {
                return invalid();
            }
            let Ok(request) = serde_json::from_value::<crate::settings::RuntimeRequest>(payload)
            else {
                return invalid();
            };
            match crate::settings::runtime(&request) {
                Ok(reply) => (ELARNI_STATUS_OK, reply),
                Err(error) => (ELARNI_STATUS_INVALID_ARGUMENT, json!({"error": error})),
            }
        }
        _ => invalid(),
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
fn compiled_profile(
    payload: Value,
) -> Result<(crate::profile::CompiledProfile, bool), (ElarniStatus, Value)> {
    let Ok(payload) = serde_json::from_value::<CompileProfileRequest>(payload) else {
        return Err((
            ELARNI_STATUS_INVALID_ARGUMENT,
            json!({"error": "invalid profile compile payload"}),
        ));
    };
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
    .map_err(|error| {
        (
            compile_error_status(&error),
            json!({"error": error.to_string()}),
        )
    })
}

/// `compileOutbound`'s payload compiled, with its endpoint host; or the status and error the
/// operation answers with.
fn compiled_outbound(payload: Value) -> Result<(Vec<u8>, String), (ElarniStatus, Value)> {
    let Ok(payload) = serde_json::from_value::<CompileOutboundRequest>(payload) else {
        return Err((
            ELARNI_STATUS_INVALID_ARGUMENT,
            json!({"error": "invalid outbound compile payload"}),
        ));
    };
    compile_xray_outbound_config_with_options(
        payload.outbound,
        &payload.routes,
        payload.socks_port,
        payload.packet_backend,
        payload.tun_mtu,
        &payload.runtime,
    )
    .map_err(|error| {
        (
            compile_error_status(&error),
            json!({"error": error.to_string()}),
        )
    })
}

/// `directSources`: the payload of `compileProfile` (with "profile") or of `compileOutbound`, and
/// optional `files` (`GeoFiles`). Answers `{schemaVersion, sources: [{id, certainty}]}`
/// (direct_sources.rs), or what that compile operation answers when it refuses the payload.
fn direct_sources(mut payload: Value) -> (ElarniStatus, Value) {
    let files = match payload
        .as_object_mut()
        .and_then(|fields| fields.remove("files"))
    {
        None => crate::routing_explain::GeoFiles::default(),
        Some(files) => match serde_json::from_value(files) {
            Ok(files) => files,
            Err(_) => {
                return (
                    ELARNI_STATUS_INVALID_ARGUMENT,
                    json!({"error": "invalid direct sources payload"}),
                );
            }
        },
    };
    let profile = payload.get("profile").is_some();
    let compiled = if profile {
        compiled_profile(payload).map(|(result, candidates)| {
            let response = profile_response(&result, candidates);
            (response, result.config, result.prefix)
        })
    } else {
        compiled_outbound(payload).map(|(config, endpoint_host)| {
            let response = outbound_response(&config, &endpoint_host);
            let prefix = crate::direct_sources::OUTBOUND_PREFIX.to_owned();
            (response, config, prefix)
        })
    };
    let (response, config, prefix) = match compiled {
        Ok(compiled) => compiled,
        Err(refused) => return refused,
    };
    // The compile operation's response is refused when it is too large (elarni_request).
    if serde_json::to_vec(&response).is_ok_and(|bytes| bytes.len() > MAX_RESPONSE_BYTES) {
        return (ELARNI_STATUS_RESPONSE_TOO_LARGE, Value::Null);
    }
    let Ok(config) = serde_json::from_slice::<Value>(&config) else {
        return (
            ELARNI_STATUS_PANIC,
            json!({"error": "unreadable compiled config"}),
        );
    };
    let lists = crate::routing_explain::ProfileLists::open(&crate::geodata::GEODATA, &files);
    (
        ELARNI_STATUS_OK,
        json!({
            "schemaVersion": 1,
            "sources": crate::direct_sources::direct_sources(&config, &prefix, profile, &lists),
        }),
    )
}

fn invalid_version_folder_payload() -> (ElarniStatus, Value) {
    (
        ELARNI_STATUS_INVALID_ARGUMENT,
        json!({"error": "invalid version folder payload"}),
    )
}

/// `versionFolderRule`: pure version-name predicate, candidate root walk, and folder-of-versions
/// resolution using caller-supplied local filesystem facts.
fn version_folder_rule_request(payload: Value) -> (ElarniStatus, Value) {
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
    let Some(object) = payload.as_object() else {
        return invalid_version_folder_payload();
    };
    let Some(action) = object.get("action").and_then(Value::as_str) else {
        return invalid_version_folder_payload();
    };
    match action {
        "isVersionName" => {
            if !object.get("name").is_some_and(Value::is_string) {
                return invalid_version_folder_payload();
            }
            let Ok(request) = serde_json::from_value::<VersionNamePayload>(payload) else {
                return invalid_version_folder_payload();
            };
            (
                ELARNI_STATUS_OK,
                json!({
                    "schemaVersion": 1,
                    "isVersion": crate::routing::is_version_name(&request.name),
                }),
            )
        }
        "candidateRoot" => {
            if !object.get("platform").is_some_and(Value::is_string)
                || !object.get("path").is_some_and(Value::is_string)
            {
                return invalid_version_folder_payload();
            }
            let Ok(request) = serde_json::from_value::<CandidateRootPayload>(payload) else {
                return invalid_version_folder_payload();
            };
            (
                ELARNI_STATUS_OK,
                json!({
                    "schemaVersion": 1,
                    "root": crate::routing::version_folder_candidate_root(
                        request.platform,
                        &request.path,
                    ),
                }),
            )
        }
        "resolve" => {
            if !object.get("platform").is_some_and(Value::is_string)
                || !object.get("path").is_some_and(Value::is_string)
            {
                return invalid_version_folder_payload();
            }
            let Some(directory_object) = object.get("directory").and_then(Value::as_object) else {
                return invalid_version_folder_payload();
            };
            let Some(status) = directory_object.get("status").and_then(Value::as_str) else {
                return invalid_version_folder_payload();
            };
            match status {
                "entries" if directory_object.get("entries").is_some_and(Value::is_array) => {}
                "permissionDenied" | "unavailable" if !directory_object.contains_key("entries") => {
                }
                _ => return invalid_version_folder_payload(),
            }
            let Ok(request) = serde_json::from_value::<ResolvePayload>(payload) else {
                return invalid_version_folder_payload();
            };
            let listing = match request.directory.status.as_str() {
                "entries" => crate::routing::VersionFolderDirectory::Entries(
                    request.directory.entries.unwrap_or_default(),
                ),
                "permissionDenied" => crate::routing::VersionFolderDirectory::PermissionDenied,
                "unavailable" => crate::routing::VersionFolderDirectory::Unavailable,
                _ => return invalid_version_folder_payload(),
            };
            (
                ELARNI_STATUS_OK,
                json!({
                    "schemaVersion": 1,
                    "folder": crate::routing::version_folder_rule(
                        request.platform,
                        &request.path,
                        &listing,
                        request.home.as_deref(),
                    ),
                }),
            )
        }
        _ => invalid_version_folder_payload(),
    }
}

/// `perAppRouting`: strict shape guards reject positional arrays, externally-tagged enum objects,
/// and non-object map fields before typed deserialization.
fn per_app_routing_request(payload: Value) -> (ElarniStatus, Value) {
    let invalid = || {
        (
            ELARNI_STATUS_INVALID_ARGUMENT,
            json!({"error": "invalid per-app routing payload"}),
        )
    };
    let Some(fields) = payload.as_object() else {
        return invalid();
    };
    let Some(op) = fields.get("op").and_then(Value::as_str).map(str::to_owned) else {
        return invalid();
    };
    for key in ["platform", "mode"] {
        if let Some(value) = fields.get(key)
            && !value.is_string()
        {
            return invalid();
        }
    }
    for key in ["targets", "nodeIdMap", "identityFallback"] {
        if let Some(value) = fields.get(key)
            && !value.is_object()
        {
            return invalid();
        }
    }
    match crate::per_app::per_app_routing(&op, payload) {
        Ok(response) => (ELARNI_STATUS_OK, response),
        Err(error) => (ELARNI_STATUS_INVALID_ARGUMENT, json!({"error": error})),
    }
}

/// `routingDraft`: profile normalization, change diffing, independent per-change undo, and
/// pending-text resolver matching (routing_draft.rs).
fn routing_draft(payload: Value) -> (ElarniStatus, Value) {
    let invalid = || {
        (
            ELARNI_STATUS_INVALID_ARGUMENT,
            json!({"code": "invalidPayload", "error": "invalid routingDraft payload"}),
        )
    };
    let Some(obj) = payload.as_object() else {
        return invalid();
    };
    let Some(op) = obj.get("op").and_then(Value::as_str) else {
        return invalid();
    };
    match op {
        "normalize" => {
            if !obj.get("profile").is_some_and(Value::is_object) {
                return invalid();
            }
            #[derive(Deserialize)]
            #[serde(rename_all = "camelCase", deny_unknown_fields)]
            struct Payload {
                #[serde(rename = "op")]
                _op: String,
                profile: serde_json::Map<String, Value>,
            }
            let Ok(request) = serde_json::from_value::<Payload>(payload) else {
                return invalid();
            };
            explained(crate::routing_draft::normalize_profile(&request.profile))
        }
        "describe" => {
            if !obj.get("before").is_some_and(Value::is_object)
                || !obj.get("after").is_some_and(Value::is_object)
            {
                return invalid();
            }
            if obj.contains_key("offset") && !obj.contains_key("limit") {
                return invalid();
            }
            if let Some(raw_offset) = obj.get("offset")
                && raw_offset.as_u64().is_none()
            {
                return invalid();
            }
            if let Some(raw_limit) = obj.get("limit")
                && !raw_limit.as_u64().is_some_and(|n| n > 0)
            {
                return invalid();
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
            let Ok(request) = serde_json::from_value::<Payload>(payload) else {
                return invalid();
            };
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
        "undo" => {
            if !obj.get("before").is_some_and(Value::is_object)
                || !obj.get("after").is_some_and(Value::is_object)
                || !obj.get("changeId").is_some_and(Value::is_string)
            {
                return invalid();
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
            let Ok(request) = serde_json::from_value::<Payload>(payload) else {
                return invalid();
            };
            match crate::routing_draft::undo_change(
                &request.before,
                &request.after,
                &request.change_id,
            ) {
                Ok(response) => explained(response),
                Err(crate::routing_draft::RoutingDraftError::UnknownChangeId) => (
                    ELARNI_STATUS_INVALID_ARGUMENT,
                    json!({"code": "unknownChangeId", "error": "unknown changeId"}),
                ),
            }
        }
        "matchPending" => {
            let valid_rows = |key: &str| {
                obj.get(key)
                    .and_then(Value::as_array)
                    .is_some_and(|rows| rows.iter().all(Value::is_object))
            };
            if !valid_rows("previous") || !valid_rows("next") {
                return invalid();
            }
            #[derive(Deserialize)]
            #[serde(rename_all = "camelCase", deny_unknown_fields)]
            struct Payload {
                #[serde(rename = "op")]
                _op: String,
                previous: Vec<crate::routing_draft::PendingResolverRow>,
                next: Vec<crate::routing_draft::PendingResolverRow>,
            }
            let Ok(request) = serde_json::from_value::<Payload>(payload) else {
                return invalid();
            };
            explained(crate::routing_draft::match_pending(
                &request.previous,
                &request.next,
            ))
        }
        _ => invalid(),
    }
}
