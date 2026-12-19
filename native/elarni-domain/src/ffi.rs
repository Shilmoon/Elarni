use std::panic::{AssertUnwindSafe, catch_unwind};
use std::ptr;
use std::slice;

use serde::Deserialize;
use serde_json::{Value, json};

use crate::compiler::{
    CompileError, compile_xray_config, compile_xray_config_v2_with_manifest,
    compile_xray_outbound_config_v2_with_manifest, compile_xray_outbound_config_with_options,
};
use crate::model::{
    CompileRequest, PacketBackend, PreferredIp, RouteModel, RouteModelV2, RuntimeOptions,
    SecretMaterial, SecretRef,
};
use crate::parser::parse_hy2_uri;
use crate::routing::decode_routing;

pub const ELARNI_ABI_VERSION: u32 = 1;
pub const ELARNI_SCHEMA_MIN: u32 = 1;
pub const ELARNI_SCHEMA_MAX: u32 = 1;
// A change preview carries every node's compiled config twice; large
// subscriptions with long routing lists exceed 8 MiB.
pub(crate) const MAX_REQUEST_BYTES: usize = 64 * 1024 * 1024;
pub(crate) const MAX_RESPONSE_BYTES: usize = 12 * 1024 * 1024;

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

/// Typed envelope deserialized directly from raw JSON bytes as a JSON object only (rejecting
/// positional arrays and duplicate keys anywhere in the envelope or payload).
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RawTypedRequestEnvelope<P> {
    #[allow(dead_code)]
    schema_version: u32,
    #[allow(dead_code)]
    operation: String,
    payload: P,
}

struct TypedRequestEnvelope<P> {
    payload: P,
}

impl<'de, P: Deserialize<'de>> Deserialize<'de> for TypedRequestEnvelope<P> {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw: RawTypedRequestEnvelope<P> = crate::policy::deserialize_object(deserializer)?;
        Ok(Self {
            payload: raw.payload,
        })
    }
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
    preferred_ip: Option<PreferredIp>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RawStrictCompileUriRequest {
    uri: String,
    authentication_ref: crate::model::StrictSecretRef,
    #[serde(default, deserialize_with = "crate::policy::some_non_null")]
    obfuscation_ref: Option<crate::model::StrictSecretRef>,
    #[serde(default, deserialize_with = "crate::policy::some_non_null")]
    routes: Option<crate::model::StrictRouteModel>,
    #[serde(default, deserialize_with = "crate::policy::some_non_null")]
    routes_v2: Option<RouteModelV2>,
    socks_port: u16,
    #[serde(default, deserialize_with = "crate::policy::deserialize_string_enum")]
    packet_backend: PacketBackend,
    #[serde(default = "default_tun_mtu")]
    tun_mtu: u16,
    #[serde(default)]
    runtime: crate::model::StrictRuntimeOptions,
    #[serde(default, deserialize_with = "crate::policy::some_non_null")]
    policy_version: Option<u32>,
}

struct StrictCompileUriRequest(RawStrictCompileUriRequest);

impl<'de> Deserialize<'de> for StrictCompileUriRequest {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        crate::policy::deserialize_object(deserializer).map(Self)
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RawStrictCompileOutboundRequest {
    outbound: crate::policy::UniqueJsonValue,
    #[serde(default, deserialize_with = "crate::policy::some_non_null")]
    routes: Option<crate::model::StrictRouteModel>,
    #[serde(default, deserialize_with = "crate::policy::some_non_null")]
    routes_v2: Option<RouteModelV2>,
    socks_port: u16,
    #[serde(default, deserialize_with = "crate::policy::deserialize_string_enum")]
    packet_backend: PacketBackend,
    #[serde(default = "default_tun_mtu")]
    tun_mtu: u16,
    #[serde(default)]
    runtime: crate::model::StrictRuntimeOptions,
    #[serde(default, deserialize_with = "crate::policy::some_non_null")]
    policy_version: Option<u32>,
}

struct StrictCompileOutboundRequest(RawStrictCompileOutboundRequest);

impl<'de> Deserialize<'de> for StrictCompileOutboundRequest {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        crate::policy::deserialize_object(deserializer).map(Self)
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RawStrictCompileProfileRequest {
    profile: crate::policy::UniqueJsonValue,
    #[serde(default, deserialize_with = "crate::policy::some_non_null")]
    routes: Option<crate::model::StrictRouteModel>,
    #[serde(default, deserialize_with = "crate::policy::some_non_null")]
    routes_v2: Option<RouteModelV2>,
    socks_port: u16,
    #[serde(default, deserialize_with = "crate::policy::deserialize_string_enum")]
    packet_backend: PacketBackend,
    #[serde(default = "default_tun_mtu")]
    tun_mtu: u16,
    #[serde(default)]
    runtime: crate::model::StrictRuntimeOptions,
    #[serde(default, deserialize_with = "crate::policy::some_string_enum")]
    preferred_ip: Option<PreferredIp>,
    #[serde(default, deserialize_with = "crate::policy::some_non_null")]
    policy_version: Option<u32>,
    #[serde(default, deserialize_with = "crate::policy::some_non_null")]
    policy_group_import_version: Option<u32>,
}

struct StrictCompileProfileRequest(RawStrictCompileProfileRequest);

impl<'de> Deserialize<'de> for StrictCompileProfileRequest {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        crate::policy::deserialize_object(deserializer).map(Self)
    }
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

enum ExecuteBody {
    Json(Value),
    Bytes(Vec<u8>),
}

/// A routing explanation's response object with `"schemaVersion": 1`, measured and serialized
/// directly into UTF-8 JSON bytes without allocating an intermediate `serde_json::Value` tree.
fn explained(response: impl serde::Serialize) -> (ElarniStatus, ExecuteBody) {
    const SCHEMA_SUFFIX: &[u8] = b",\"schemaVersion\":1}";
    const EMPTY_SCHEMA: &[u8] = b"{\"schemaVersion\":1}";
    let max_inner = MAX_RESPONSE_BYTES.saturating_sub(SCHEMA_SUFFIX.len() - 1) as u64;
    let exact_len = match crate::policy_budget::serialized_json_len_within(
        &response,
        max_inner,
        crate::policy_budget::BudgetDimension::FfiResponseBytes,
    ) {
        Ok(len) => match usize::try_from(len) {
            Ok(len) => len,
            Err(_) => {
                return (
                    ELARNI_STATUS_RESPONSE_TOO_LARGE,
                    ExecuteBody::Json(Value::Null),
                );
            }
        },
        Err(
            crate::policy_budget::BudgetError::Exceeded { .. }
            | crate::policy_budget::BudgetError::Overflow { .. },
        ) => {
            return (
                ELARNI_STATUS_RESPONSE_TOO_LARGE,
                ExecuteBody::Json(Value::Null),
            );
        }
        Err(crate::policy_budget::BudgetError::Policy(_)) => {
            return (
                ELARNI_STATUS_PANIC,
                ExecuteBody::Json(json!({"error": "unserializable routing explanation"})),
            );
        }
    };
    let mut bytes = Vec::with_capacity(exact_len.saturating_add(SCHEMA_SUFFIX.len()));
    if serde_json::to_writer(&mut bytes, &response).is_err()
        || bytes.first() != Some(&b'{')
        || bytes.last() != Some(&b'}')
    {
        return (
            ELARNI_STATUS_PANIC,
            ExecuteBody::Json(json!({"error": "unserializable routing explanation"})),
        );
    }
    if bytes.len() == 2 {
        bytes.clear();
        bytes.extend_from_slice(EMPTY_SCHEMA);
    } else {
        bytes.pop();
        bytes.extend_from_slice(SCHEMA_SUFFIX);
    }
    if crate::policy_budget::check_ffi_response_size(bytes.len()).is_err() {
        return (
            ELARNI_STATUS_RESPONSE_TOO_LARGE,
            ExecuteBody::Json(Value::Null),
        );
    }
    (ELARNI_STATUS_OK, ExecuteBody::Bytes(bytes))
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
    if crate::policy_budget::check_ffi_request_size(request_len).is_err() {
        return ELARNI_STATUS_REQUEST_TOO_LARGE;
    }

    let request = unsafe { slice::from_raw_parts(request, request_len) };
    let result = catch_unwind(AssertUnwindSafe(|| execute_request(request)));
    let (status, response) = match result {
        Ok(value) => value,
        Err(_) => (
            ELARNI_STATUS_PANIC,
            ExecuteBody::Json(json!({"error": "internal panic contained"})),
        ),
    };
    // Refused without a response, whether this one or the one an operation stands in for is too
    // large. Measure serialized size before allocating so oversized responses never allocate
    // unbounded memory.
    if status == ELARNI_STATUS_RESPONSE_TOO_LARGE {
        return ELARNI_STATUS_RESPONSE_TOO_LARGE;
    }
    let mut bytes = match response {
        ExecuteBody::Bytes(bytes) => {
            if crate::policy_budget::check_ffi_response_size(bytes.len()).is_err() {
                return ELARNI_STATUS_RESPONSE_TOO_LARGE;
            }
            bytes
        }
        ExecuteBody::Json(response) => {
            let exact_len = match crate::policy_budget::serialized_json_len_within(
                &response,
                MAX_RESPONSE_BYTES as u64,
                crate::policy_budget::BudgetDimension::FfiResponseBytes,
            ) {
                Ok(len) => match usize::try_from(len) {
                    Ok(len) => len,
                    Err(_) => return ELARNI_STATUS_RESPONSE_TOO_LARGE,
                },
                Err(
                    crate::policy_budget::BudgetError::Exceeded { .. }
                    | crate::policy_budget::BudgetError::Overflow { .. },
                ) => return ELARNI_STATUS_RESPONSE_TOO_LARGE,
                Err(crate::policy_budget::BudgetError::Policy(_)) => return ELARNI_STATUS_PANIC,
            };
            let mut bytes = Vec::with_capacity(exact_len);
            if serde_json::to_writer(&mut bytes, &response).is_err() {
                return ELARNI_STATUS_PANIC;
            }
            if crate::policy_budget::check_ffi_response_size(bytes.len()).is_err() {
                return ELARNI_STATUS_RESPONSE_TOO_LARGE;
            }
            bytes
        }
    };
    output.data = bytes.as_mut_ptr();
    output.len = bytes.len();
    output.capacity = bytes.capacity();
    std::mem::forget(bytes);
    status
}

fn execute_request(request: &[u8]) -> (ElarniStatus, ExecuteBody) {
    if let Some((os, oe)) = find_json_field_span(request, "operation")
        && let Ok(op) = serde_json::from_slice::<String>(&request[os..oe])
        && matches!(
            op.as_str(),
            "sanitizeCatalogBackupV2" | "validateCatalogBackupV2"
        )
        && let Some((vs, ve)) = find_json_field_span(request, "schemaVersion")
        && let Ok(ver) = serde_json::from_slice::<u32>(&request[vs..ve])
    {
        if !(ELARNI_SCHEMA_MIN..=ELARNI_SCHEMA_MAX).contains(&ver) {
            return (
                ELARNI_STATUS_UNSUPPORTED_VERSION,
                ExecuteBody::Json(json!({
                    "error": "unsupported schema version",
                    "schemaMin": ELARNI_SCHEMA_MIN,
                    "schemaMax": ELARNI_SCHEMA_MAX
                })),
            );
        }
        let (status, value) = handle_backup_v2_operation(request, &op);
        return (status, ExecuteBody::Json(value));
    }
    let envelope: RequestEnvelope = match serde_json::from_slice(request) {
        Ok(envelope) => envelope,
        Err(_) => {
            return (
                ELARNI_STATUS_INVALID_ARGUMENT,
                ExecuteBody::Json(json!({"error": "invalid request envelope"})),
            );
        }
    };
    if !(ELARNI_SCHEMA_MIN..=ELARNI_SCHEMA_MAX).contains(&envelope.schema_version) {
        return (
            ELARNI_STATUS_UNSUPPORTED_VERSION,
            ExecuteBody::Json(json!({
                "error": "unsupported schema version",
                "schemaMin": ELARNI_SCHEMA_MIN,
                "schemaMax": ELARNI_SCHEMA_MAX
            })),
        );
    }
    match envelope.operation.as_str() {
        // Routing explanations stream directly into UTF-8 bytes without an intermediate Value tree.
        "routingOverview" => handle_routing_overview(request, envelope.payload),
        "routingCheck" => handle_routing_check(request, envelope.payload),
        "routingLists" => {
            let Ok(payload) =
                serde_json::from_value::<crate::routing_explain::ListsRequest>(envelope.payload)
            else {
                return (
                    ELARNI_STATUS_INVALID_ARGUMENT,
                    ExecuteBody::Json(json!({"code":"invalidPayload"})),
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
                    ExecuteBody::Json(json!({"code":"invalidPayload"})),
                );
            };
            match crate::routing_explain::routing_entries(&payload) {
                Some(entries) => explained(entries),
                None => (
                    ELARNI_STATUS_PARSE_ERROR,
                    ExecuteBody::Json(json!({"code":"notAListRule"})),
                ),
            }
        }
        "routingDescribe" => {
            let Ok(payload) =
                serde_json::from_value::<crate::routing_explain::DescribeRequest>(envelope.payload)
            else {
                return (
                    ELARNI_STATUS_INVALID_ARGUMENT,
                    ExecuteBody::Json(json!({"code":"invalidPayload"})),
                );
            };
            explained(crate::routing_explain::routing_describe(&payload))
        }
        "routingDraft" => routing_draft(envelope.payload),
        "geodataRequirements" => {
            let Ok(payload) = serde_json::from_value(envelope.payload) else {
                return (
                    ELARNI_STATUS_INVALID_ARGUMENT,
                    ExecuteBody::Json(
                        json!({"code": "invalidPayload", "error": "invalid geodata requirements payload"}),
                    ),
                );
            };
            match crate::geodata::geodata_requirements(&payload) {
                Ok(result) => explained(result),
                Err(error) => (
                    ELARNI_STATUS_INVALID_ARGUMENT,
                    ExecuteBody::Json(json!({"code": "invalidPayload", "error": error})),
                ),
            }
        }
        _ => {
            let (status, value) = execute(request, envelope);
            (status, ExecuteBody::Json(value))
        }
    }
}

fn execute(request: &[u8], envelope: RequestEnvelope) -> (ElarniStatus, Value) {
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
            let parsed = if !envelope.payload.is_object() {
                None
            } else if envelope.payload.get("policyVersion").is_some() {
                serde_json::from_slice::<
                    TypedRequestEnvelope<crate::subscription::StrictMergeRequest>,
                >(request)
                .map(|typed| typed.payload.0)
                .ok()
            } else {
                serde_json::from_slice::<TypedRequestEnvelope<crate::subscription::MergeRequest>>(
                    request,
                )
                .map(|typed| typed.payload)
                .ok()
            };
            let Some(payload) = parsed else {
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
                Err(
                    error @ crate::subscription::SubscriptionError::UnsupportedPolicyVersion(_),
                ) => (
                    ELARNI_STATUS_UNSUPPORTED_VERSION,
                    json!({
                        "error": error.to_string(),
                        "policyVersionMin": crate::policy::ROUTING_POLICY_VERSION,
                        "policyVersionMax": crate::policy::ROUTING_POLICY_VERSION,
                    }),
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
            handle_endpoint_operation(request, &envelope.operation, envelope.payload)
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
        "compileHy2Uri" => match compiled_hy2_uri(request, envelope.payload) {
            Ok((config, endpoint_host, policy_version, manifest, budget, dns_warnings)) => (
                ELARNI_STATUS_OK,
                outbound_response(
                    &config,
                    &endpoint_host,
                    policy_version,
                    manifest.as_ref(),
                    budget,
                    &dns_warnings,
                ),
            ),
            Err(refused) => refused,
        },
        "compileProfile" => match compiled_profile_request(request, envelope.payload) {
            Ok((result, candidates, policy_version)) => (
                ELARNI_STATUS_OK,
                profile_response(&result, candidates, policy_version),
            ),
            Err(refused) => refused,
        },
        "compileOutbound" => match compiled_outbound_request(request, envelope.payload) {
            Ok((config, endpoint_host, policy_version, manifest, budget, dns_warnings)) => (
                ELARNI_STATUS_OK,
                outbound_response(
                    &config,
                    &endpoint_host,
                    policy_version,
                    manifest.as_ref(),
                    budget,
                    &dns_warnings,
                ),
            ),
            Err(refused) => refused,
        },
        "directSources" => direct_sources(request, envelope.payload),
        "routingPolicyImpact" => {
            let Ok(typed) = serde_json::from_slice::<
                TypedRequestEnvelope<crate::policy_references::PolicyImpactRequest>,
            >(request) else {
                return (
                    ELARNI_STATUS_INVALID_ARGUMENT,
                    json!({
                        "code": crate::policy::PolicyErrorCode::PolicyInvalid.as_str(),
                        "error": "invalid routing policy impact payload",
                    }),
                );
            };
            match crate::policy_references::routing_policy_impact(&typed.payload) {
                Ok(report) => (ELARNI_STATUS_OK, json!(report)),
                Err(error) => policy_error_response(error),
            }
        }
        "reconcileRoutingPolicy" => {
            let Ok(typed) = serde_json::from_slice::<
                TypedRequestEnvelope<crate::policy_references::ReconcileRequest>,
            >(request) else {
                return (
                    ELARNI_STATUS_INVALID_ARGUMENT,
                    json!({
                        "code": crate::policy::PolicyErrorCode::PolicyInvalid.as_str(),
                        "error": "invalid routing policy reconciliation payload",
                    }),
                );
            };
            match crate::policy_references::reconcile_routing_policy(&typed.payload) {
                Ok(reply) => (ELARNI_STATUS_OK, json!(reply)),
                Err(error) => policy_error_response(error),
            }
        }
        "exportRoutingProfile" => {
            let Ok(typed) = serde_json::from_slice::<
                TypedRequestEnvelope<crate::routing_export::ExportRoutingRequest>,
            >(request) else {
                return (
                    ELARNI_STATUS_INVALID_ARGUMENT,
                    json!({
                        "code": crate::policy::PolicyErrorCode::PolicyInvalid.as_str(),
                        "error": "invalid routing export payload",
                    }),
                );
            };
            match crate::routing_export::export_routing_profile(&typed.payload) {
                Ok(reply) => (ELARNI_STATUS_OK, json!(reply)),
                Err(crate::routing_export::ExportRoutingError::Policy(error)) => {
                    policy_error_response(error)
                }
                Err(
                    error @ crate::routing_export::ExportRoutingError::NotRepresentable { reason },
                ) => (
                    ELARNI_STATUS_INVALID_ARGUMENT,
                    json!({
                        "code": error.code_str(),
                        "reason": reason,
                        "error": error.to_string(),
                    }),
                ),
            }
        }
        "routingPolicyBudget" => {
            if let Ok(probe) = serde_json::from_slice::<
                TypedRequestEnvelope<crate::policy_budget::UniqueJsonObject>,
            >(request)
                && let Some(ver) = probe
                    .payload
                    .0
                    .get("policyVersion")
                    .and_then(Value::as_u64)
                    .and_then(|v| u32::try_from(v).ok())
                && ver != crate::policy::ROUTING_POLICY_VERSION
            {
                return policy_error_response(crate::policy::PolicyError::UnsupportedVersion {
                    field: "policyVersion",
                    version: ver,
                });
            }
            let Ok(typed) = serde_json::from_slice::<
                TypedRequestEnvelope<crate::policy_budget::PolicyBudgetRequest>,
            >(request) else {
                return (
                    ELARNI_STATUS_INVALID_ARGUMENT,
                    json!({
                        "code": crate::policy::PolicyErrorCode::PolicyInvalid.as_str(),
                        "error": "invalid routing policy budget payload",
                    }),
                );
            };
            match crate::policy_budget::evaluate_policy_budget(&typed.payload) {
                Ok(reply) => (ELARNI_STATUS_OK, json!(reply)),
                Err(error) => policy_error_response(error),
            }
        }
        "sanitizeCatalogBackupV2" | "validateCatalogBackupV2" => {
            handle_backup_v2_operation(request, &envelope.operation)
        }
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

fn skip_ws(raw: &[u8], mut p: usize) -> usize {
    while p < raw.len() && matches!(raw[p], b' ' | b'\t' | b'\r' | b'\n') {
        p += 1;
    }
    p
}

fn scan_str(raw: &[u8], mut p: usize) -> Option<usize> {
    if raw.get(p) != Some(&b'"') {
        return None;
    }
    p += 1;
    while let Some(&b) = raw.get(p) {
        match b {
            b'"' => return Some(p + 1),
            b'\\' => p += 2,
            0..=0x1f => return None,
            _ => p += 1,
        }
    }
    None
}

fn scan_val(raw: &[u8], start: usize) -> Option<usize> {
    let mut p = skip_ws(raw, start);
    let mut stack: Vec<u8> = Vec::new();
    loop {
        match *raw.get(p)? {
            b'"' => {
                p = scan_str(raw, p)?;
            }
            b'{' => {
                p = skip_ws(raw, p + 1);
                if raw.get(p) == Some(&b'}') {
                    p += 1;
                } else {
                    stack.push(b'}');
                    p = skip_ws(raw, scan_str(raw, p)?);
                    if raw.get(p) != Some(&b':') {
                        return None;
                    }
                    p = skip_ws(raw, p + 1);
                    continue;
                }
            }
            b'[' => {
                p = skip_ws(raw, p + 1);
                if raw.get(p) == Some(&b']') {
                    p += 1;
                } else {
                    stack.push(b']');
                    continue;
                }
            }
            b'}' | b']' | b',' | b':' => return None,
            _ => {
                let mut q = p;
                while q < raw.len()
                    && !matches!(
                        raw[q],
                        b' ' | b'\t'
                            | b'\r'
                            | b'\n'
                            | b','
                            | b'}'
                            | b']'
                            | b':'
                            | b'"'
                            | b'{'
                            | b'['
                    )
                {
                    q += 1;
                }
                if q == p {
                    return None;
                }
                p = q;
            }
        }
        loop {
            let Some(&close) = stack.last() else {
                return Some(p);
            };
            p = skip_ws(raw, p);
            match *raw.get(p)? {
                b',' => {
                    p = skip_ws(raw, p + 1);
                    if close == b'}' {
                        p = skip_ws(raw, scan_str(raw, p)?);
                        if raw.get(p) != Some(&b':') {
                            return None;
                        }
                        p = skip_ws(raw, p + 1);
                    }
                    break;
                }
                b if b == close => {
                    stack.pop();
                    p += 1;
                }
                _ => return None,
            }
        }
    }
}

fn find_json_field_span(raw: &[u8], target: &str) -> Option<(usize, usize)> {
    let mut p = skip_ws(raw, 0);
    if raw.get(p) != Some(&b'{') {
        return None;
    }
    p = skip_ws(raw, p + 1);
    if raw.get(p) == Some(&b'}') {
        return None;
    }
    loop {
        let ke = scan_str(raw, p)?;
        let key: String = serde_json::from_slice(&raw[p..ke]).ok()?;
        p = skip_ws(raw, ke);
        if raw.get(p) != Some(&b':') {
            return None;
        }
        let vs = skip_ws(raw, p + 1);
        let ve = scan_val(raw, vs)?;
        if key == target {
            return Some((vs, ve));
        }
        p = skip_ws(raw, ve);
        match *raw.get(p)? {
            b',' => p = skip_ws(raw, p + 1),
            b'}' => return None,
            _ => return None,
        }
    }
}

fn max_json_field_len(raw: &[u8], target: &str) -> Option<usize> {
    let mut p = skip_ws(raw, 0);
    if raw.get(p) != Some(&b'{') {
        return None;
    }
    p = skip_ws(raw, p + 1);
    if raw.get(p) == Some(&b'}') {
        return None;
    }
    let mut max_len: Option<usize> = None;
    loop {
        let ke = scan_str(raw, p)?;
        let key: String = serde_json::from_slice(&raw[p..ke]).ok()?;
        p = skip_ws(raw, ke);
        if raw.get(p) != Some(&b':') {
            return None;
        }
        let vs = skip_ws(raw, p + 1);
        let ve = scan_val(raw, vs)?;
        if key == target {
            let len = ve - vs;
            max_len = Some(max_len.map_or(len, |cur| cur.max(len)));
        }
        p = skip_ws(raw, ve);
        match *raw.get(p)? {
            b',' => p = skip_ws(raw, p + 1),
            b'}' => return max_len,
            _ => return None,
        }
    }
}

fn raw_payload_catalog_len(raw_request: &[u8]) -> Option<usize> {
    let (ps, pe) = find_json_field_span(raw_request, "payload")?;
    max_json_field_len(&raw_request[ps..pe], "catalog")
}

fn handle_backup_v2_operation(raw_request: &[u8], operation: &str) -> (ElarniStatus, Value) {
    let max_bytes = crate::policy_references::MAX_BACKUP_BYTES;
    if raw_request.len() > max_bytes.saturating_add(4096) {
        return policy_error_response(crate::policy::PolicyError::LimitExceeded {
            field: "backupBytes",
            actual: raw_request.len(),
            max: max_bytes,
        });
    }
    if let Some(raw_cat_len) = raw_payload_catalog_len(raw_request)
        && raw_cat_len > max_bytes
    {
        return policy_error_response(crate::policy::PolicyError::LimitExceeded {
            field: "backupBytes",
            actual: raw_cat_len,
            max: max_bytes,
        });
    }
    let Ok(raw_unique) = serde_json::from_slice::<crate::policy::UniqueJsonValue>(raw_request)
    else {
        return policy_invalid_response("invalid backup v2 payload");
    };
    if crate::policy_manifest::has_duplicate_folded_keys(&raw_unique.0) {
        return policy_invalid_response("invalid backup v2 payload");
    }
    if let Some(cat) = raw_unique.0.get("payload").and_then(|p| p.get("catalog"))
        && serde_json::to_vec(cat).is_ok_and(|b| b.len() > max_bytes)
    {
        return policy_error_response(crate::policy::PolicyError::LimitExceeded {
            field: "backupBytes",
            actual: max_bytes + 1,
            max: max_bytes,
        });
    }
    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase", deny_unknown_fields)]
    struct RawPayload<C> {
        catalog: C,
        #[serde(default, deserialize_with = "crate::policy::some_non_null")]
        policy_group_import_version: Option<u32>,
    }
    struct Payload<C>(RawPayload<C>);
    impl<'de, C: Deserialize<'de>> Deserialize<'de> for Payload<C> {
        fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
            crate::policy::deserialize_object(d).map(Self)
        }
    }
    if operation == "sanitizeCatalogBackupV2" {
        let Ok(typed) = serde_json::from_slice::<
            TypedRequestEnvelope<Payload<crate::policy_references::BackupExportCatalogV2>>,
        >(raw_request) else {
            return policy_invalid_response("invalid backup v2 payload");
        };
        return match crate::policy_references::sanitize_backup_catalog_v2(
            &typed.payload.0.catalog,
            typed.payload.0.policy_group_import_version.unwrap_or(0),
        ) {
            Ok(reply) => (ELARNI_STATUS_OK, json!(reply)),
            Err(error) => policy_error_response(error),
        };
    }
    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase", deny_unknown_fields)]
    struct RawValidatePayload {
        catalog: crate::policy_references::BackupCatalogV2,
        #[serde(default, deserialize_with = "crate::policy::some_non_null")]
        policy_group_import_version: Option<u32>,
        #[serde(default)]
        remap_ids: bool,
    }
    struct ValidatePayload(RawValidatePayload);
    impl<'de> Deserialize<'de> for ValidatePayload {
        fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
            crate::policy::deserialize_object(d).map(Self)
        }
    }
    let Ok(typed) = serde_json::from_slice::<TypedRequestEnvelope<ValidatePayload>>(raw_request)
    else {
        return policy_invalid_response("invalid backup v2 payload");
    };
    let cap = typed.payload.0.policy_group_import_version.unwrap_or(0);
    if typed.payload.0.remap_ids {
        match crate::policy_references::remap_backup_catalog_v2_fresh(&typed.payload.0.catalog, cap)
        {
            Ok(reply) => (ELARNI_STATUS_OK, json!(reply)),
            Err(error) => policy_error_response(error),
        }
    } else {
        match crate::policy_references::validate_backup_catalog_v2(&typed.payload.0.catalog, cap) {
            Ok(catalog) => (
                ELARNI_STATUS_OK,
                json!({
                    "version": crate::policy_references::CATALOG_BACKUP_V2_VERSION,
                    "catalog": catalog,
                }),
            ),
            Err(error) => policy_error_response(error),
        }
    }
}

fn policy_manifest_error_response(
    error: crate::policy_manifest::PolicyManifestError,
) -> (ElarniStatus, Value) {
    match error {
        crate::policy_manifest::PolicyManifestError::UnsupportedVersion(ver) => {
            policy_unsupported_version_response("policyManifest.version", ver)
        }
        crate::policy_manifest::PolicyManifestError::Oversized { max } => (
            ELARNI_STATUS_INVALID_ARGUMENT,
            json!({
                "code": crate::policy::PolicyErrorCode::PolicyBudgetExceeded.as_str(),
                "dimension": "policyManifestBytes",
                "allowed": max,
                "error": error.to_string(),
            }),
        ),
        other => policy_invalid_response(&other.to_string()),
    }
}

fn handle_endpoint_operation(
    raw_request: &[u8],
    operation: &str,
    payload: Value,
) -> (ElarniStatus, Value) {
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct ReserveFailover {
        balancer: String,
        members: std::collections::BTreeSet<String>,
    }
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum FailoverInput {
        Full(crate::profile::ProfileFailover),
        Reserve(ReserveFailover),
    }
    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase", deny_unknown_fields)]
    struct EndpointPayload {
        #[serde(default, deserialize_with = "crate::policy::some_non_null")]
        config: Option<Value>,
        #[serde(default, deserialize_with = "crate::policy::some_non_null")]
        config_utf8: Option<String>,
        #[serde(default)]
        resolved: std::collections::BTreeMap<String, String>,
        #[serde(default)]
        unavailable: std::collections::BTreeSet<String>,
        #[serde(default)]
        pin: bool,
        #[serde(default)]
        pin_hosts: std::collections::BTreeSet<String>,
        #[serde(default, deserialize_with = "crate::policy::some_non_null")]
        policy_manifest: Option<Value>,
        #[serde(default, deserialize_with = "crate::policy::some_non_null")]
        failover: Option<FailoverInput>,
        #[serde(default, deserialize_with = "crate::policy::some_non_null")]
        preserve_failover_members: Option<bool>,
        #[serde(default, deserialize_with = "crate::policy::some_non_null")]
        allow_recovery_fallback: Option<bool>,
    }

    let has_manifest_field = payload
        .as_object()
        .is_some_and(|obj| obj.contains_key("policyManifest"));
    let invalid_payload = |msg: &str| {
        if has_manifest_field {
            policy_invalid_response(msg)
        } else {
            (ELARNI_STATUS_INVALID_ARGUMENT, json!({"error": msg}))
        }
    };
    if has_manifest_field
        && serde_json::from_slice::<TypedRequestEnvelope<crate::policy::UniqueJsonValue>>(
            raw_request,
        )
        .is_err()
    {
        return invalid_payload("invalid endpoint payload");
    }
    let Ok(payload) = serde_json::from_value::<EndpointPayload>(payload) else {
        return invalid_payload("invalid endpoint payload");
    };

    let (config, owned_raw_bytes): (Value, Option<Vec<u8>>) =
        match (payload.config, payload.config_utf8) {
            (Some(config), None) => (config, None),
            (None, Some(config_utf8)) => {
                let parsed = if payload.policy_manifest.is_some() {
                    serde_json::from_str::<crate::policy::UniqueJsonValue>(&config_utf8)
                        .map(|unique| unique.0)
                } else {
                    serde_json::from_str::<Value>(&config_utf8)
                };
                let Ok(config) = parsed else {
                    return invalid_payload("invalid configUtf8 payload");
                };
                (config, Some(config_utf8.into_bytes()))
            }
            _ => return invalid_payload("invalid endpoint payload"),
        };

    let manifest = match payload.policy_manifest {
        Some(raw_manifest) => match decode_and_validate_policy_manifest(
            raw_manifest,
            &config,
            owned_raw_bytes.as_deref(),
        ) {
            Ok(decoded) => Some(decoded),
            Err(refused) => return refused,
        },
        None => None,
    };

    let (full_failover, reserve_owned): (
        Option<&crate::profile::ProfileFailover>,
        Option<(String, std::collections::BTreeSet<String>)>,
    ) = match payload.failover.as_ref() {
        Some(FailoverInput::Full(pf)) => {
            let reserve = if payload.preserve_failover_members.unwrap_or(false) {
                let tags = pf.members.iter().map(|m| m.tag.clone()).collect();
                Some((pf.balancer.clone(), tags))
            } else {
                None
            };
            (Some(pf), reserve)
        }
        Some(FailoverInput::Reserve(rf)) => (None, Some((rf.balancer.clone(), rf.members.clone()))),
        None => (None, None),
    };

    if operation == "profileEndpoints" {
        let context = crate::profile::EndpointContext {
            policy_manifest: manifest.as_ref(),
            failover: full_failover,
            reserve_failover: reserve_owned
                .as_ref()
                .map(|(bal, members)| (bal.as_str(), members)),
            raw_config_bytes: owned_raw_bytes.as_deref(),
        };
        return match crate::profile::profile_endpoints_with_context(&config, &context) {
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
        };
    }

    let allow_recovery_fallback = payload
        .allow_recovery_fallback
        .unwrap_or(manifest.is_some() || full_failover.is_some());
    let options = crate::profile::PrepareOptions {
        policy_manifest: manifest.as_ref(),
        failover: full_failover,
        allow_recovery_fallback,
        raw_config_bytes: owned_raw_bytes.as_deref(),
    };
    match crate::profile::evaluate_prepare_config_with_reserve(
        config,
        &payload.resolved,
        &payload.unavailable,
        payload.pin,
        &payload.pin_hosts,
        &options,
        reserve_owned
            .as_ref()
            .map(|(bal, members)| (bal.as_str(), members)),
    ) {
        Ok(report) if !report.readiness.default_ready => {
            let mut body = json!({
                "error": CompileError::InvalidOutbound.to_string(),
                "code": crate::policy::PolicyErrorCode::ConnectionFailed.as_str(),
                "readiness": report.readiness,
                "pathOutcomes": report.path_outcomes,
                "closedOutbounds": report.closed_outbounds,
                "closedGroups": report.closed_groups,
                "preparationDigest": report.preparation_digest,
            });
            if manifest.is_some() {
                body["groupStatuses"] = json!(report.group_statuses);
            }
            (ELARNI_STATUS_COMPILE_ERROR, body)
        }
        Ok(report) => {
            let mut body = json!({
                "schemaVersion": 1,
                "readiness": report.readiness,
                "pathOutcomes": report.path_outcomes,
                "closedOutbounds": report.closed_outbounds,
                "closedGroups": report.closed_groups,
                "preparationDigest": report.preparation_digest,
            });
            if let Some(reprepared) = report.policy_manifest {
                // Avoid duplicating large policy configs as both JSON object and UTF-8 string;
                // `configUtf8` carries the exact bytes hashed by `policyManifest.configDigest`.
                body["configUtf8"] = json!(String::from_utf8_lossy(&report.config_bytes));
                body["policyManifest"] = json!(reprepared);
                body["groupStatuses"] = json!(report.group_statuses);
            } else {
                body["config"] = report.config;
            }
            (ELARNI_STATUS_OK, body)
        }
        Err(error) if manifest.is_some() => policy_compile_error_response(&error),
        Err(error) => (
            compile_error_status(&error),
            json!({"error": error.to_string()}),
        ),
    }
}

fn payload_requests_policy_explain(payload: &Value) -> bool {
    let Some(obj) = payload.as_object() else {
        return false;
    };
    const POLICY_EXPLAIN_KEYS: [&str; 11] = [
        "policyVersion",
        "policy",
        "routesV2",
        "catalog",
        "managedLists",
        "defaultProxy",
        "systemDnsUnavailable",
        "validationMode",
        "runtimeSnapshot",
        "draftRevision",
        "assetRevision",
    ];
    POLICY_EXPLAIN_KEYS.iter().any(|key| obj.contains_key(*key))
}

fn probe_policy_explain_request(raw_request: &[u8]) -> Result<(), (ElarniStatus, Value)> {
    let Ok(probe) =
        serde_json::from_slice::<TypedRequestEnvelope<crate::policy::UniqueJsonValue>>(raw_request)
    else {
        return Err(policy_invalid_response("invalid policy explain payload"));
    };
    let Some(map) = probe.payload.0.as_object() else {
        return Err(policy_invalid_response("invalid policy explain payload"));
    };
    let Some(ver_val) = map.get("policyVersion") else {
        return Err(policy_invalid_response(
            "policyVersion is required for policy routing explanations",
        ));
    };
    let Some(ver) = ver_val.as_u64().and_then(|v| u32::try_from(v).ok()) else {
        return Err(policy_invalid_response("invalid policyVersion"));
    };
    if ver != crate::policy::ROUTING_POLICY_VERSION {
        return Err(policy_unsupported_version_response("policyVersion", ver));
    }
    if let Some(p_ver) = map
        .get("policy")
        .and_then(|p| p.get("version"))
        .and_then(Value::as_u64)
        .and_then(|v| u32::try_from(v).ok())
        && p_ver != crate::policy::ROUTING_POLICY_VERSION
    {
        return Err(policy_unsupported_version_response("policy.version", p_ver));
    }
    if let Some(r2_ver) = map
        .get("routesV2")
        .and_then(|r| r.get("version"))
        .and_then(Value::as_u64)
        .and_then(|v| u32::try_from(v).ok())
        && r2_ver != crate::model::ROUTE_MODEL_V2_VERSION
    {
        return Err(policy_unsupported_version_response(
            "routesV2.version",
            r2_ver,
        ));
    }
    if let Some(rt_ver) = map
        .get("runtimeSnapshot")
        .and_then(|r| r.get("version"))
        .and_then(Value::as_u64)
        .and_then(|v| u32::try_from(v).ok())
        && rt_ver != crate::policy::ROUTING_POLICY_VERSION
    {
        return Err(policy_unsupported_version_response(
            "runtimeSnapshot.version",
            rt_ver,
        ));
    }
    Ok(())
}

fn handle_routing_overview(raw_request: &[u8], payload: Value) -> (ElarniStatus, ExecuteBody) {
    if !payload_requests_policy_explain(&payload) {
        let Ok(payload) =
            serde_json::from_value::<crate::routing_explain::OverviewRequest>(payload)
        else {
            return (
                ELARNI_STATUS_INVALID_ARGUMENT,
                ExecuteBody::Json(json!({"code":"invalidPayload"})),
            );
        };
        return match crate::routing_explain::routing_overview(&payload) {
            Ok(overview) => explained(overview),
            Err(error) => (
                ELARNI_STATUS_PARSE_ERROR,
                ExecuteBody::Json(json!({"code": "invalidRouting", "error": error.to_string()})),
            ),
        };
    }
    if let Err((status, value)) = probe_policy_explain_request(raw_request) {
        return (status, ExecuteBody::Json(value));
    }
    let Ok(typed) = serde_json::from_slice::<
        TypedRequestEnvelope<crate::routing_explain::PolicyOverviewRequest>,
    >(raw_request) else {
        let (status, value) = policy_invalid_response("invalid policy routing overview payload");
        return (status, ExecuteBody::Json(value));
    };
    match crate::routing_explain::routing_overview_policy(&typed.payload) {
        Ok(overview) => explained(overview),
        Err(crate::routing_explain::PolicyExplainError::Policy(error)) => {
            let (status, value) = policy_error_response(error);
            (status, ExecuteBody::Json(value))
        }
        Err(crate::routing_explain::PolicyExplainError::Routing(error)) => (
            ELARNI_STATUS_PARSE_ERROR,
            ExecuteBody::Json(json!({"code": "invalidRouting", "error": error.to_string()})),
        ),
        Err(crate::routing_explain::PolicyExplainError::ResponseTooLarge) => (
            ELARNI_STATUS_RESPONSE_TOO_LARGE,
            ExecuteBody::Json(Value::Null),
        ),
    }
}

fn handle_routing_check(raw_request: &[u8], payload: Value) -> (ElarniStatus, ExecuteBody) {
    if !payload_requests_policy_explain(&payload) {
        let Ok(payload) = serde_json::from_value::<crate::routing_explain::CheckRequest>(payload)
        else {
            return (
                ELARNI_STATUS_INVALID_ARGUMENT,
                ExecuteBody::Json(json!({"code":"invalidPayload"})),
            );
        };
        return match crate::routing_explain::routing_check(&payload) {
            Ok(check) => explained(check),
            Err(error) => (
                ELARNI_STATUS_PARSE_ERROR,
                ExecuteBody::Json(json!({"code": "invalidRouting", "error": error.to_string()})),
            ),
        };
    }
    if let Err((status, value)) = probe_policy_explain_request(raw_request) {
        return (status, ExecuteBody::Json(value));
    }
    let Ok(typed) = serde_json::from_slice::<
        TypedRequestEnvelope<crate::routing_explain::PolicyCheckRequest>,
    >(raw_request) else {
        let (status, value) = policy_invalid_response("invalid policy routing check payload");
        return (status, ExecuteBody::Json(value));
    };
    match crate::routing_explain::routing_check_policy(&typed.payload) {
        Ok(check) => explained(check),
        Err(crate::routing_explain::PolicyExplainError::Policy(error)) => {
            let (status, value) = policy_error_response(error);
            (status, ExecuteBody::Json(value))
        }
        Err(crate::routing_explain::PolicyExplainError::Routing(error)) => (
            ELARNI_STATUS_PARSE_ERROR,
            ExecuteBody::Json(json!({"code": "invalidRouting", "error": error.to_string()})),
        ),
        Err(crate::routing_explain::PolicyExplainError::ResponseTooLarge) => (
            ELARNI_STATUS_RESPONSE_TOO_LARGE,
            ExecuteBody::Json(Value::Null),
        ),
    }
}

fn policy_error_response(error: crate::policy::PolicyError) -> (ElarniStatus, Value) {
    match error {
        crate::policy::PolicyError::UnsupportedVersion { .. } => (
            ELARNI_STATUS_UNSUPPORTED_VERSION,
            json!({
                "code": error.code_str(),
                "error": error.to_string(),
                "policyVersionMin": crate::policy::ROUTING_POLICY_VERSION,
                "policyVersionMax": crate::policy::ROUTING_POLICY_VERSION,
            }),
        ),
        crate::policy::PolicyError::LimitExceeded { field, actual, max } => (
            ELARNI_STATUS_INVALID_ARGUMENT,
            json!({
                "code": error.code_str(),
                "dimension": field,
                "actual": actual,
                "allowed": max,
                "error": error.to_string(),
            }),
        ),
        other => (
            ELARNI_STATUS_INVALID_ARGUMENT,
            json!({"code": other.code_str(), "error": other.to_string()}),
        ),
    }
}

/// What `compileProfile` answers for [result], compiled from a payload that names failover
/// candidates when [candidates] and policy routing when [policy_version] is `Some`.
fn profile_response(
    result: &crate::profile::CompiledProfile,
    candidates: bool,
    policy_version: Option<u32>,
) -> Value {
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
    if let Some(version) = policy_version {
        response["policyVersion"] = json!(version);
    }
    if let Some(manifest) = &result.policy_manifest {
        response["policyManifest"] = json!(manifest);
    }
    if let Some(budget) = result.budget {
        response["budget"] = json!(budget);
    }
    if policy_version.is_some() && !result.dns_warnings.is_empty() {
        response["dnsWarnings"] = json!(result.dns_warnings);
    }
    response
}

/// What `compileOutbound` and `compileHy2Uri` answer for [config], compiled for the server at
/// [endpoint_host], preserving the exact v1 shape when [policy_version] is `None`.
fn outbound_response(
    config: &[u8],
    endpoint_host: &str,
    policy_version: Option<u32>,
    policy_manifest: Option<&crate::policy_manifest::PolicyManifest>,
    budget: Option<crate::policy_manifest::PolicyBudgetReport>,
    dns_warnings: &[crate::compiler::PolicyDnsWarning],
) -> Value {
    let mut response = json!({
        "schemaVersion": 1,
        "configUtf8": String::from_utf8_lossy(config),
        "endpointHost": endpoint_host
    });
    if let Some(version) = policy_version {
        response["policyVersion"] = json!(version);
    }
    if let Some(manifest) = policy_manifest {
        response["policyManifest"] = json!(manifest);
    }
    if let Some(budget) = budget {
        response["budget"] = json!(budget);
    }
    if policy_version.is_some() && !dns_warnings.is_empty() {
        response["dnsWarnings"] = json!(dns_warnings);
    }
    response
}

fn payload_requests_policy_compilation(payload: &Value) -> bool {
    let Some(obj) = payload.as_object() else {
        return false;
    };
    obj.contains_key("policyVersion")
        || obj.contains_key("policyGroupImportVersion")
        || obj.contains_key("routesV2")
        || obj
            .get("runtime")
            .and_then(Value::as_object)
            .is_some_and(|rt| {
                rt.contains_key("policyRouting")
                    || rt.contains_key("policyGroupImportVersion")
                    || rt
                        .get("failoverCandidates")
                        .and_then(Value::as_array)
                        .is_some_and(|cands| {
                            cands.iter().any(|cand| {
                                cand.as_object()
                                    .is_some_and(|map| map.contains_key("routesV2"))
                            })
                        })
            })
}

fn policy_invalid_response(message: &str) -> (ElarniStatus, Value) {
    (
        ELARNI_STATUS_INVALID_ARGUMENT,
        json!({
            "code": crate::policy::PolicyErrorCode::PolicyInvalid.as_str(),
            "error": message,
        }),
    )
}

fn policy_unsupported_version_response(field: &str, version: u32) -> (ElarniStatus, Value) {
    (
        ELARNI_STATUS_UNSUPPORTED_VERSION,
        json!({
            "code": crate::policy::PolicyErrorCode::PolicyInvalid.as_str(),
            "error": format!("unsupported {field} version: {version}"),
            "policyVersionMin": crate::policy::ROUTING_POLICY_VERSION,
            "policyVersionMax": crate::policy::ROUTING_POLICY_VERSION,
        }),
    )
}

fn policy_compile_error_response(error: &CompileError) -> (ElarniStatus, Value) {
    match error {
        CompileError::UnsupportedPolicyVersion(ver) => {
            policy_unsupported_version_response("policyVersion", *ver)
        }
        CompileError::PolicyBudgetExceeded {
            dimension,
            actual,
            allowed,
        } => {
            let mut body = json!({
                "code": error.policy_error_code().as_str(),
                "dimension": dimension,
                "allowed": allowed,
                "error": error.to_string(),
            });
            if let Some(actual) = actual {
                body["actual"] = json!(actual);
            }
            (ELARNI_STATUS_COMPILE_ERROR, body)
        }
        CompileError::PolicyLimitExceeded {
            dimension,
            actual,
            allowed,
        } => (
            ELARNI_STATUS_COMPILE_ERROR,
            json!({
                "code": error.policy_error_code().as_str(),
                "dimension": dimension,
                "actual": actual,
                "allowed": allowed,
                "error": error.to_string(),
            }),
        ),
        CompileError::InvalidPolicy(_) => (
            ELARNI_STATUS_INVALID_ARGUMENT,
            json!({
                "code": error.policy_error_code().as_str(),
                "error": error.to_string(),
            }),
        ),
        other => (
            compile_error_status(other),
            json!({
                "code": other.policy_error_code().as_str(),
                "error": other.to_string(),
            }),
        ),
    }
}

type CompiledOutboundResult = Result<
    (
        Vec<u8>,
        String,
        Option<u32>,
        Option<crate::policy_manifest::PolicyManifest>,
        Option<crate::policy_manifest::PolicyBudgetReport>,
        Vec<crate::compiler::PolicyDnsWarning>,
    ),
    (ElarniStatus, Value),
>;
type CompiledProfileResult =
    Result<(crate::profile::CompiledProfile, bool, Option<u32>), (ElarniStatus, Value)>;

/// Decodes and validates a closed v1 `PolicyManifest` against exact compiled config bytes.
fn decode_and_validate_policy_manifest(
    raw_manifest: Value,
    config: &Value,
    owned_raw_bytes: Option<&[u8]>,
) -> Result<crate::policy_manifest::PolicyManifest, (ElarniStatus, Value)> {
    if crate::policy_budget::check_policy_manifest_size(&raw_manifest).is_err() {
        return Err(policy_manifest_error_response(
            crate::policy_manifest::PolicyManifestError::Oversized {
                max: crate::policy_manifest::MAX_POLICY_MANIFEST_BYTES,
            },
        ));
    }
    let Ok(manifest_bytes) = serde_json::to_vec(&raw_manifest) else {
        return Err(policy_invalid_response("malformed policy manifest JSON"));
    };
    let decoded = crate::policy_manifest::PolicyManifest::from_json_bytes(&manifest_bytes)
        .map_err(policy_manifest_error_response)?;
    let validation_bytes;
    let bytes_ref = match owned_raw_bytes {
        Some(bytes) => bytes,
        None => {
            let Ok(serialized) = serde_json::to_vec(config) else {
                return Err(policy_invalid_response("invalid compiled config JSON"));
            };
            validation_bytes = serialized;
            &validation_bytes
        }
    };
    decoded
        .validate_against_config(bytes_ref)
        .map_err(policy_manifest_error_response)?;
    Ok(decoded)
}

/// Strictly probes raw request bytes for duplicate keys and version markers before typed decode.
fn probe_policy_compile_request(
    request: &[u8],
) -> Result<serde_json::Map<String, Value>, (ElarniStatus, Value)> {
    let Ok(probe) =
        serde_json::from_slice::<TypedRequestEnvelope<crate::policy::UniqueJsonValue>>(request)
    else {
        return Err(policy_invalid_response("invalid policy compile payload"));
    };
    let Value::Object(map) = probe.payload.0 else {
        return Err(policy_invalid_response("invalid policy compile payload"));
    };
    let Some(ver_val) = map.get("policyVersion") else {
        return Err(policy_invalid_response(
            "policyVersion is required for policy routing compilation",
        ));
    };
    let Some(ver) = ver_val.as_u64().and_then(|v| u32::try_from(v).ok()) else {
        return Err(policy_invalid_response("invalid policyVersion"));
    };
    if ver != crate::policy::ROUTING_POLICY_VERSION {
        return Err(policy_unsupported_version_response("policyVersion", ver));
    }
    if let Some(pgi_val) = map.get("policyGroupImportVersion") {
        let Some(pgi_ver) = pgi_val.as_u64().and_then(|v| u32::try_from(v).ok()) else {
            return Err(policy_invalid_response("invalid policyGroupImportVersion"));
        };
        if !matches!(
            pgi_ver,
            crate::profile::POLICY_GROUP_IMPORT_DISABLED | crate::profile::POLICY_GROUP_IMPORT_V1
        ) {
            return Err(policy_invalid_response("invalid policyGroupImportVersion"));
        }
    }
    if let Some(pr_ver) = map
        .get("runtime")
        .and_then(|rt| rt.get("policyRouting"))
        .and_then(|pr| pr.get("version"))
        .and_then(Value::as_u64)
        .and_then(|v| u32::try_from(v).ok())
        && pr_ver != crate::policy::ROUTING_POLICY_VERSION
    {
        return Err(policy_unsupported_version_response(
            "policyRouting.version",
            pr_ver,
        ));
    }
    if let Some(r2_ver) = map
        .get("routesV2")
        .and_then(|r| r.get("version"))
        .and_then(Value::as_u64)
        .and_then(|v| u32::try_from(v).ok())
        && r2_ver != crate::model::ROUTE_MODEL_V2_VERSION
    {
        return Err(policy_unsupported_version_response(
            "routesV2.version",
            r2_ver,
        ));
    }
    if let Some(cands) = map
        .get("runtime")
        .and_then(|rt| rt.get("failoverCandidates"))
        .and_then(Value::as_array)
    {
        for cand in cands {
            if let Some(r2_ver) = cand
                .get("routesV2")
                .and_then(|r| r.get("version"))
                .and_then(Value::as_u64)
                .and_then(|v| u32::try_from(v).ok())
                && r2_ver != crate::model::ROUTE_MODEL_V2_VERSION
            {
                return Err(policy_unsupported_version_response(
                    "routesV2.version",
                    r2_ver,
                ));
            }
        }
    }
    Ok(map)
}

fn compiled_hy2_uri(raw_request: &[u8], payload: Value) -> CompiledOutboundResult {
    if !payload_requests_policy_compilation(&payload) {
        let payload: CompileUriRequest = serde_json::from_value(payload).map_err(|_| {
            (
                ELARNI_STATUS_INVALID_ARGUMENT,
                json!({"error": "invalid compile URI payload"}),
            )
        })?;
        let parsed = parse_hy2_uri(
            &payload.uri,
            payload.authentication_ref,
            payload.obfuscation_ref,
        )
        .map_err(|error| {
            (
                ELARNI_STATUS_PARSE_ERROR,
                json!({"error": error.to_string()}),
            )
        })?;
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
        let config = compile_xray_config(&request).map_err(|error| {
            (
                compile_error_status(&error),
                json!({"error": error.to_string()}),
            )
        })?;
        return Ok((config, endpoint_host, None, None, None, Vec::new()));
    }

    probe_policy_compile_request(raw_request)?;
    let Ok(typed) =
        serde_json::from_slice::<TypedRequestEnvelope<StrictCompileUriRequest>>(raw_request)
    else {
        return Err(policy_invalid_response("invalid compile URI payload"));
    };
    let req = typed.payload.0;
    let policy_version = req
        .policy_version
        .ok_or_else(|| policy_invalid_response("policyVersion is required"))?;
    if req.routes.is_some() && req.routes_v2.is_some() {
        return Err(policy_invalid_response(
            "routes and routesV2 are mutually exclusive",
        ));
    }
    if req.routes.is_none() && req.routes_v2.is_none() {
        return Err(policy_invalid_response("routes or routesV2 is required"));
    }
    let runtime = req.runtime.0;
    if runtime.policy_routing.is_some() && req.routes_v2.is_none() {
        return Err(policy_invalid_response(
            "routesV2 is required when policyRouting is present",
        ));
    }
    let parsed = parse_hy2_uri(
        &req.uri,
        req.authentication_ref.0,
        req.obfuscation_ref.map(|r| r.0),
    )
    .map_err(|error| {
        (
            ELARNI_STATUS_PARSE_ERROR,
            json!({
                "code": crate::policy::PolicyErrorCode::PolicyInvalid.as_str(),
                "error": error.to_string(),
            }),
        )
    })?;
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
    let authentication = SecretMaterial {
        secret_ref: authentication_ref,
        value: parsed.authentication,
    };
    let compiled = if let Some(routes_v2) = req.routes_v2 {
        compile_xray_config_v2_with_manifest(
            &parsed.endpoint,
            &authentication,
            obfuscation_password.as_ref(),
            &routes_v2,
            req.socks_port,
            req.packet_backend,
            req.tun_mtu,
            &runtime,
        )
        .map(|c| {
            (
                c.config,
                Some(c.policy_manifest),
                Some(c.budget),
                c.dns_warnings,
            )
        })
    } else {
        compile_xray_config(&CompileRequest {
            endpoint: parsed.endpoint,
            authentication,
            obfuscation_password,
            routes: req.routes.expect("checked above").0,
            socks_port: req.socks_port,
            packet_backend: req.packet_backend,
            tun_mtu: req.tun_mtu,
            runtime,
        })
        .map(|config| (config, None, None, Vec::new()))
    };
    compiled
        .map(|(config, manifest, budget, dns_warnings)| {
            (
                config,
                endpoint_host,
                Some(policy_version),
                manifest,
                budget,
                dns_warnings,
            )
        })
        .map_err(|error| policy_compile_error_response(&error))
}

fn compiled_profile_request(raw_request: &[u8], payload: Value) -> CompiledProfileResult {
    if !payload_requests_policy_compilation(&payload) {
        let Ok(unique) = serde_json::from_slice::<
            TypedRequestEnvelope<crate::policy::UniqueJsonValue>,
        >(raw_request) else {
            return Err((
                ELARNI_STATUS_INVALID_ARGUMENT,
                json!({"error": "invalid profile compile payload"}),
            ));
        };
        if !unique.payload.0.is_object() {
            return Err((
                ELARNI_STATUS_INVALID_ARGUMENT,
                json!({"error": "invalid profile compile payload"}),
            ));
        }
        return compiled_profile(unique.payload.0)
            .map(|(result, candidates)| (result, candidates, None));
    }
    probe_policy_compile_request(raw_request)?;
    let Ok(typed) =
        serde_json::from_slice::<TypedRequestEnvelope<StrictCompileProfileRequest>>(raw_request)
    else {
        return Err(policy_invalid_response("invalid profile compile payload"));
    };
    let req = typed.payload.0;
    let policy_version = req
        .policy_version
        .ok_or_else(|| policy_invalid_response("policyVersion is required"))?;
    if !req.profile.0.is_object() {
        return Err(policy_invalid_response("profile must be a JSON object"));
    }
    if req.routes.is_some() && req.routes_v2.is_some() {
        return Err(policy_invalid_response(
            "routes and routesV2 are mutually exclusive",
        ));
    }
    let mut runtime = req.runtime.0;
    runtime.policy_group_import_version = req
        .policy_group_import_version
        .unwrap_or(crate::profile::POLICY_GROUP_IMPORT_DISABLED);
    if runtime.policy_routing.is_some() && req.routes_v2.is_none() {
        return Err(policy_invalid_response(
            "routesV2 is required when policyRouting is present",
        ));
    }
    let has_candidates = !runtime.failover_candidates.is_empty();
    let compiled = if let Some(routes_v2) = req.routes_v2 {
        crate::profile::compile_profile_v2(
            req.profile.0,
            &routes_v2,
            req.socks_port,
            req.packet_backend,
            req.tun_mtu,
            &runtime,
            req.preferred_ip,
        )
    } else {
        let routes = req.routes.map(|r| r.0);
        crate::profile::compile_profile(
            req.profile.0,
            routes.as_ref(),
            req.socks_port,
            req.packet_backend,
            req.tun_mtu,
            &runtime,
            req.preferred_ip,
        )
    };
    compiled
        .map(|result| (result, has_candidates, Some(policy_version)))
        .map_err(|error| policy_compile_error_response(&error))
}

fn compiled_outbound_request(raw_request: &[u8], payload: Value) -> CompiledOutboundResult {
    if !payload_requests_policy_compilation(&payload) {
        return compiled_outbound(payload)
            .map(|(config, host)| (config, host, None, None, None, Vec::new()));
    }
    probe_policy_compile_request(raw_request)?;
    let Ok(typed) =
        serde_json::from_slice::<TypedRequestEnvelope<StrictCompileOutboundRequest>>(raw_request)
    else {
        return Err(policy_invalid_response("invalid outbound compile payload"));
    };
    let req = typed.payload.0;
    let policy_version = req
        .policy_version
        .ok_or_else(|| policy_invalid_response("policyVersion is required"))?;
    if !req.outbound.0.is_object() {
        return Err(policy_invalid_response("outbound must be a JSON object"));
    }
    if req.routes.is_some() && req.routes_v2.is_some() {
        return Err(policy_invalid_response(
            "routes and routesV2 are mutually exclusive",
        ));
    }
    if req.routes.is_none() && req.routes_v2.is_none() {
        return Err(policy_invalid_response("routes or routesV2 is required"));
    }
    let runtime = req.runtime.0;
    if runtime.policy_routing.is_some() && req.routes_v2.is_none() {
        return Err(policy_invalid_response(
            "routesV2 is required when policyRouting is present",
        ));
    }
    let compiled = if let Some(routes_v2) = req.routes_v2 {
        compile_xray_outbound_config_v2_with_manifest(
            req.outbound.0,
            &routes_v2,
            req.socks_port,
            req.packet_backend,
            req.tun_mtu,
            &runtime,
        )
        .map(|(c, host)| {
            (
                c.config,
                host,
                Some(c.policy_manifest),
                Some(c.budget),
                c.dns_warnings,
            )
        })
    } else {
        compile_xray_outbound_config_with_options(
            req.outbound.0,
            &req.routes.expect("checked above").0,
            req.socks_port,
            req.packet_backend,
            req.tun_mtu,
            &runtime,
        )
        .map(|(config, host)| (config, host, None, None, Vec::new()))
    };
    compiled
        .map(|(config, host, manifest, budget, dns_warnings)| {
            (
                config,
                host,
                Some(policy_version),
                manifest,
                budget,
                dns_warnings,
            )
        })
        .map_err(|error| policy_compile_error_response(&error))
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

fn payload_requests_policy_direct_sources(payload: &Value) -> bool {
    if payload_requests_policy_compilation(payload) {
        return true;
    }
    let Some(obj) = payload.as_object() else {
        return false;
    };
    [
        "config",
        "configUtf8",
        "policyManifest",
        "strictKillSwitch",
        "systemDnsUnavailable",
        "liveState",
        "failedOutbounds",
        "unpreparedMembers",
        "manualGroups",
        "isProfile",
        "prefix",
    ]
    .iter()
    .any(|key| obj.contains_key(*key))
}

struct StrictGeoFiles(crate::routing_explain::GeoFiles);

impl<'de> Deserialize<'de> for StrictGeoFiles {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        crate::policy::deserialize_object(deserializer).map(Self)
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RawStrictDirectSourcesPreparedRequest {
    policy_version: u32,
    #[serde(default, deserialize_with = "crate::policy::some_non_null")]
    config: Option<crate::policy::UniqueJsonValue>,
    #[serde(default, deserialize_with = "crate::policy::some_non_null")]
    config_utf8: Option<String>,
    #[serde(default, deserialize_with = "crate::policy::some_non_null")]
    policy_manifest: Option<Value>,
    #[serde(default, deserialize_with = "crate::policy::some_non_null")]
    failover: Option<crate::profile::ProfileFailover>,
    #[serde(default, deserialize_with = "crate::policy::some_non_null")]
    prefix: Option<String>,
    #[serde(default, deserialize_with = "crate::policy::some_non_null")]
    is_profile: Option<bool>,
    #[serde(default, deserialize_with = "crate::policy::some_non_null")]
    files: Option<StrictGeoFiles>,
    #[serde(default, deserialize_with = "crate::policy::some_non_null")]
    strict_kill_switch: Option<bool>,
    #[serde(default, deserialize_with = "crate::policy::some_non_null")]
    system_dns_unavailable: Option<bool>,
    #[serde(default, deserialize_with = "crate::policy::some_non_null")]
    live_state: Option<crate::direct_sources::DirectSourcesLiveState>,
    #[serde(default, deserialize_with = "crate::policy::some_non_null")]
    failed_outbounds: Option<std::collections::BTreeSet<String>>,
    #[serde(default, deserialize_with = "crate::policy::some_non_null")]
    unprepared_members: Option<Vec<crate::direct_sources::UnpreparedMemberRef>>,
    #[serde(default, deserialize_with = "crate::policy::some_non_null")]
    manual_groups: Option<Vec<crate::direct_sources::ManualGroupSpec>>,
}

struct StrictDirectSourcesPreparedRequest(RawStrictDirectSourcesPreparedRequest);

impl<'de> Deserialize<'de> for StrictDirectSourcesPreparedRequest {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        crate::policy::deserialize_object(deserializer).map(Self)
    }
}

struct DirectSourcesV2Options {
    files: crate::routing_explain::GeoFiles,
    strict_or_sys_dns_unavailable: bool,
    live_state: Option<crate::direct_sources::DirectSourcesLiveState>,
    failed_outbounds: std::collections::BTreeSet<String>,
    unprepared_members: Vec<crate::direct_sources::UnpreparedMemberRef>,
}

fn take_non_null_opt<T: for<'de> Deserialize<'de>>(
    map: &mut serde_json::Map<String, Value>,
    key: &str,
) -> Result<Option<T>, (ElarniStatus, Value)> {
    let Some(val) = map.remove(key) else {
        return Ok(None);
    };
    if val.is_null() {
        return Err(policy_invalid_response("invalid direct sources option"));
    }
    serde_json::from_value::<T>(val)
        .map(Some)
        .map_err(|_| policy_invalid_response("invalid direct sources option"))
}

fn take_direct_sources_v2_options(
    map: &mut serde_json::Map<String, Value>,
) -> Result<DirectSourcesV2Options, (ElarniStatus, Value)> {
    let files = take_non_null_opt::<StrictGeoFiles>(map, "files")?
        .map(|f| f.0)
        .unwrap_or_default();
    let strict = take_non_null_opt::<bool>(map, "strictKillSwitch")?.unwrap_or(false);
    let sys_unavail = take_non_null_opt::<bool>(map, "systemDnsUnavailable")?.unwrap_or(false);
    let live_state =
        take_non_null_opt::<crate::direct_sources::DirectSourcesLiveState>(map, "liveState")?;
    let failed_outbounds =
        validate_direct_sources_failed_outbounds(take_non_null_opt(map, "failedOutbounds")?)?;
    let unprepared_members = take_non_null_opt::<Vec<crate::direct_sources::UnpreparedMemberRef>>(
        map,
        "unpreparedMembers",
    )?
    .unwrap_or_default();
    Ok(DirectSourcesV2Options {
        files,
        strict_or_sys_dns_unavailable: strict || sys_unavail,
        live_state,
        failed_outbounds,
        unprepared_members,
    })
}

fn collect_failover_server_manual_direct_tags(
    failover_servers: &[bool],
    failover: Option<&crate::profile::ProfileFailover>,
) -> std::collections::BTreeSet<String> {
    let mut tags = std::collections::BTreeSet::new();
    for member in failover.into_iter().flat_map(|f| &f.members) {
        if member
            .server
            .and_then(|idx| failover_servers.get(idx))
            .copied()
            .unwrap_or(false)
        {
            tags.insert(member.tag.clone());
        }
    }
    tags
}

struct CandidateManualEvalContext<'a> {
    primary_routes: Option<&'a RouteModel>,
    primary_routes_v2: Option<&'a RouteModelV2>,
    socks_port: u16,
    packet_backend: PacketBackend,
    tun_mtu: u16,
    runtime: &'a RuntimeOptions,
    preferred_ip: Option<PreferredIp>,
}

/// Evaluates admitted Recovery failover candidates that declare provider `elarniGroups` by
/// compiling and analyzing each live candidate's own standalone tunnel (matching `profile.rs`
/// `stand_in` compilation), preserving exact routing reachability, shadowing, loopback traversal,
/// and `Source` provenance without collapsing unreachable rules onto the failover member tag.
fn merge_admitted_candidate_manual_sources(
    found: &mut crate::direct_sources::Sources,
    config: &Value,
    failover: Option<&crate::profile::ProfileFailover>,
    eval: &CandidateManualEvalContext<'_>,
    lists: &crate::routing_explain::ProfileLists,
    primary_context: &crate::direct_sources::DirectSourcesContext<'_>,
) {
    let Some(failover) = failover else {
        return;
    };
    if eval.runtime.failover_candidates.is_empty() {
        return;
    }
    let mut own_runtime = eval.runtime.clone();
    own_runtime.failover_servers.clear();
    own_runtime.failover_candidates.clear();
    own_runtime.failover_budget = None;
    let mut v1_own_runtime = own_runtime.clone();
    v1_own_runtime.policy_routing = None;

    for member in &failover.members {
        let Some(idx) = member.candidate else {
            continue;
        };
        let Some(candidate) = eval.runtime.failover_candidates.get(idx) else {
            continue;
        };
        if !crate::direct_sources::profile_has_manual_groups(&candidate.server) {
            continue;
        }
        if !crate::direct_sources::recovery_candidate_is_live(
            config,
            &member.tag,
            member.set.as_deref(),
            primary_context,
        ) {
            continue;
        }
        let manual_alternatives =
            crate::direct_sources::extract_profile_manual_alternatives(&candidate.server);
        let eff_ip = if candidate.same_routes && candidate.preferred_ip.is_none() {
            eval.preferred_ip
        } else {
            candidate.preferred_ip
        };
        let compiled = if candidate.same_routes {
            if let Some(routes_v2) = eval.primary_routes_v2 {
                crate::profile::compile_profile_v2(
                    candidate.server.clone(),
                    routes_v2,
                    eval.socks_port,
                    eval.packet_backend,
                    eval.tun_mtu,
                    &own_runtime,
                    eff_ip,
                )
            } else {
                crate::profile::compile_profile(
                    candidate.server.clone(),
                    eval.primary_routes,
                    eval.socks_port,
                    eval.packet_backend,
                    eval.tun_mtu,
                    &own_runtime,
                    eff_ip,
                )
            }
        } else if let Some(ref cand_routes_v2) = candidate.routes_v2 {
            crate::profile::compile_profile_v2(
                candidate.server.clone(),
                cand_routes_v2,
                eval.socks_port,
                eval.packet_backend,
                eval.tun_mtu,
                &own_runtime,
                eff_ip,
            )
        } else {
            crate::profile::compile_profile(
                candidate.server.clone(),
                candidate.routes.as_ref(),
                eval.socks_port,
                eval.packet_backend,
                eval.tun_mtu,
                &v1_own_runtime,
                eff_ip,
            )
        };
        let Ok(cand_result) = compiled else {
            continue;
        };
        let Ok(cand_config) = serde_json::from_slice::<Value>(&cand_result.config) else {
            continue;
        };
        let cand_manifest = cand_result.policy_manifest.as_ref();
        let cand_live_state = primary_context.live_state.map(|live| {
            let groups = match cand_manifest {
                Some(cm) => live
                    .groups
                    .iter()
                    .filter(|g| {
                        cm.group_by_slot(g.slot).is_some_and(|cg| {
                            g.active_member
                                .is_none_or(|m| (m as usize) < cg.members.len())
                        })
                    })
                    .cloned()
                    .collect(),
                None => Vec::new(),
            };
            crate::direct_sources::DirectSourcesLiveState {
                groups,
                active_rule_set: None,
                recovery_state_unknown: live.recovery_state_unknown,
            }
        });
        let cand_unprepared: std::collections::BTreeSet<(u32, u32)> = match cand_manifest {
            Some(cm) => primary_context
                .unprepared_members
                .iter()
                .copied()
                .filter(|&(g, m)| {
                    cm.group_by_slot(g)
                        .is_some_and(|cg| (m as usize) < cg.members.len())
                })
                .collect(),
            None => std::collections::BTreeSet::new(),
        };
        let cand_ctx = crate::direct_sources::DirectSourcesContext {
            policy_manifest: cand_manifest,
            failover: None,
            live_state: cand_live_state.as_ref(),
            system_dns_unavailable: primary_context.system_dns_unavailable,
            failed_outbounds: primary_context.failed_outbounds.clone(),
            unprepared_members: cand_unprepared,
            manual_alternatives,
            verified_block_tag: None,
        };
        let cand_sources = crate::direct_sources::collect_direct_sources_with_context(
            &cand_config,
            &cand_result.prefix,
            true,
            lists,
            &cand_ctx,
        );
        found.merge_capped(&cand_sources, crate::direct_sources::Certainty::Possible);
    }
}

fn validate_direct_sources_failed_outbounds(
    failed: Option<std::collections::BTreeSet<String>>,
) -> Result<std::collections::BTreeSet<String>, (ElarniStatus, Value)> {
    let set = failed.unwrap_or_default();
    if set.len() > crate::direct_sources::MAX_DIRECT_SOURCE_GROUPS
        || set
            .iter()
            .any(|tag| tag.is_empty() || tag.chars().any(char::is_control))
    {
        return Err(policy_invalid_response("invalid failedOutbounds"));
    }
    Ok(set)
}

#[allow(clippy::too_many_arguments)]
fn finish_direct_sources_v2(
    policy_version: u32,
    config: &Value,
    prefix: &str,
    is_profile: bool,
    manifest: Option<&crate::policy_manifest::PolicyManifest>,
    failover: Option<&crate::profile::ProfileFailover>,
    opts: DirectSourcesV2Options,
    system_dns_unavailable: bool,
    manual_alternatives: crate::direct_sources::ManualAlternatives,
    verified_block_tag: Option<Option<&str>>,
    candidate_eval: Option<&CandidateManualEvalContext<'_>>,
) -> (ElarniStatus, Value) {
    let unprepared_members = match crate::direct_sources::validate_unprepared_members(
        &opts.unprepared_members,
        manifest,
    ) {
        Ok(set) => set,
        Err(msg) => return policy_invalid_response(msg),
    };
    if let Some(ref live) = opts.live_state
        && let Err(msg) = live.validate(manifest, config)
    {
        return policy_invalid_response(msg);
    }
    let lists = crate::routing_explain::ProfileLists::open(&crate::geodata::GEODATA, &opts.files);
    let context = crate::direct_sources::DirectSourcesContext {
        policy_manifest: manifest,
        failover,
        live_state: opts.live_state.as_ref(),
        system_dns_unavailable,
        failed_outbounds: opts.failed_outbounds,
        unprepared_members,
        manual_alternatives,
        verified_block_tag,
    };
    let mut found = crate::direct_sources::collect_direct_sources_with_context(
        config, prefix, is_profile, &lists, &context,
    );
    if let Some(eval) = candidate_eval {
        merge_admitted_candidate_manual_sources(
            &mut found, config, failover, eval, &lists, &context,
        );
    }
    (
        ELARNI_STATUS_OK,
        json!({
            "schemaVersion": 1,
            "policyVersion": policy_version,
            "sources": found.json(),
        }),
    )
}

/// `directSources`: the payload of `compileProfile` (with "profile") or of `compileOutbound`, and
/// optional `files` (`GeoFiles`) on v1, or a versioned (`policyVersion: 1`) compile/prepared-config
/// payload with `PolicyManifest`, Strict DNS suppression, live selection state, and prepared/failed
/// member overrides on v2. Answers `{schemaVersion: 1, [policyVersion: 1], sources: [{id, certainty}]}`,
/// or what the compile operation answers when it refuses the payload.
fn direct_sources(raw_request: &[u8], payload: Value) -> (ElarniStatus, Value) {
    if payload_requests_policy_direct_sources(&payload) {
        return direct_sources_v2(raw_request);
    }
    direct_sources_v1(raw_request)
}

fn direct_sources_v1(raw_request: &[u8]) -> (ElarniStatus, Value) {
    let Ok(unique) =
        serde_json::from_slice::<TypedRequestEnvelope<crate::policy::UniqueJsonValue>>(raw_request)
    else {
        return (
            ELARNI_STATUS_INVALID_ARGUMENT,
            json!({"error": "invalid direct sources payload"}),
        );
    };
    let mut payload = unique.payload.0;
    if !payload.is_object() {
        return (
            ELARNI_STATUS_INVALID_ARGUMENT,
            json!({"error": "invalid outbound compile payload"}),
        );
    }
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
    if profile {
        let Ok(req) = serde_json::from_value::<CompileProfileRequest>(payload) else {
            return (
                ELARNI_STATUS_INVALID_ARGUMENT,
                json!({"error": "invalid profile compile payload"}),
            );
        };
        let system_dns_unavailable = req.runtime.system_dns_unavailable;
        let mut manual_alternatives =
            crate::direct_sources::extract_profile_manual_alternatives(&req.profile);
        let failover_server_direct: Vec<bool> = req
            .runtime
            .failover_servers
            .iter()
            .map(|s| {
                crate::direct_sources::profile_first_outbound_has_manual_direct_alternative(&s.0)
            })
            .collect();
        let has_candidates = !req.runtime.failover_candidates.is_empty();
        let result = match crate::profile::compile_profile(
            req.profile,
            req.routes.as_ref(),
            req.socks_port,
            req.packet_backend,
            req.tun_mtu,
            &req.runtime,
            req.preferred_ip,
        ) {
            Ok(result) => result,
            Err(error) => {
                return (
                    compile_error_status(&error),
                    json!({"error": error.to_string()}),
                );
            }
        };
        let response = profile_response(&result, has_candidates, None);
        if crate::policy_budget::serialized_json_len_within(
            &response,
            MAX_RESPONSE_BYTES as u64,
            crate::policy_budget::BudgetDimension::FfiResponseBytes,
        )
        .is_err()
        {
            return (ELARNI_STATUS_RESPONSE_TOO_LARGE, Value::Null);
        }
        let Ok(config) = serde_json::from_slice::<Value>(&result.config) else {
            return (
                ELARNI_STATUS_PANIC,
                json!({"error": "unreadable compiled config"}),
            );
        };
        manual_alternatives.direct_alt_tags = collect_failover_server_manual_direct_tags(
            &failover_server_direct,
            result.failover.as_ref(),
        );
        let context = crate::direct_sources::DirectSourcesContext {
            failover: result.failover.as_ref(),
            system_dns_unavailable,
            manual_alternatives,
            ..crate::direct_sources::DirectSourcesContext::default()
        };
        let lists = crate::routing_explain::ProfileLists::open(&crate::geodata::GEODATA, &files);
        let mut found = crate::direct_sources::collect_direct_sources_with_context(
            &config,
            &result.prefix,
            true,
            &lists,
            &context,
        );
        if has_candidates {
            let eval = CandidateManualEvalContext {
                primary_routes: req.routes.as_ref(),
                primary_routes_v2: None,
                socks_port: req.socks_port,
                packet_backend: req.packet_backend,
                tun_mtu: req.tun_mtu,
                runtime: &req.runtime,
                preferred_ip: req.preferred_ip,
            };
            merge_admitted_candidate_manual_sources(
                &mut found,
                &config,
                result.failover.as_ref(),
                &eval,
                &lists,
                &context,
            );
        }
        return (
            ELARNI_STATUS_OK,
            json!({
                "schemaVersion": 1,
                "sources": found.json(),
            }),
        );
    }

    let system_dns_unavailable = payload
        .pointer("/runtime/systemDnsUnavailable")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let (config, endpoint_host) = match compiled_outbound(payload) {
        Ok(compiled) => compiled,
        Err(refused) => return refused,
    };
    let response = outbound_response(&config, &endpoint_host, None, None, None, &[]);
    // The compile operation's response is refused when it is too large (elarni_request).
    if crate::policy_budget::serialized_json_len_within(
        &response,
        MAX_RESPONSE_BYTES as u64,
        crate::policy_budget::BudgetDimension::FfiResponseBytes,
    )
    .is_err()
    {
        return (ELARNI_STATUS_RESPONSE_TOO_LARGE, Value::Null);
    }
    let Ok(config) = serde_json::from_slice::<Value>(&config) else {
        return (
            ELARNI_STATUS_PANIC,
            json!({"error": "unreadable compiled config"}),
        );
    };
    let context = crate::direct_sources::DirectSourcesContext {
        system_dns_unavailable,
        ..crate::direct_sources::DirectSourcesContext::default()
    };
    let lists = crate::routing_explain::ProfileLists::open(&crate::geodata::GEODATA, &files);
    (
        ELARNI_STATUS_OK,
        json!({
            "schemaVersion": 1,
            "sources": crate::direct_sources::collect_direct_sources_with_context(
                &config,
                crate::direct_sources::OUTBOUND_PREFIX,
                false,
                &lists,
                &context,
            )
            .json(),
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
fn routing_draft(payload: Value) -> (ElarniStatus, ExecuteBody) {
    let invalid = || {
        (
            ELARNI_STATUS_INVALID_ARGUMENT,
            ExecuteBody::Json(
                json!({"code": "invalidPayload", "error": "invalid routingDraft payload"}),
            ),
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
                    ExecuteBody::Json(
                        json!({"code": "unknownChangeId", "error": "unknown changeId"}),
                    ),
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

fn direct_sources_v2(raw_request: &[u8]) -> (ElarniStatus, Value) {
    let mut map = match probe_policy_compile_request(raw_request) {
        Ok(map) => map,
        Err(refused) => return refused,
    };
    if map.contains_key("config") || map.contains_key("configUtf8") {
        return direct_sources_v2_prepared(raw_request);
    }
    let has_profile = map.contains_key("profile");
    if has_profile && map.contains_key("outbound") {
        return policy_invalid_response("profile and outbound are mutually exclusive");
    }
    let opts = match take_direct_sources_v2_options(&mut map) {
        Ok(opts) => opts,
        Err(refused) => return refused,
    };
    if has_profile {
        let Ok(StrictCompileProfileRequest(req)) =
            serde_json::from_value::<StrictCompileProfileRequest>(Value::Object(map))
        else {
            return policy_invalid_response("invalid profile direct sources payload");
        };
        let policy_version = req
            .policy_version
            .unwrap_or(crate::policy::ROUTING_POLICY_VERSION);
        if !req.profile.0.is_object() {
            return policy_invalid_response("profile must be a JSON object");
        }
        if req.routes.is_some() && req.routes_v2.is_some() {
            return policy_invalid_response("routes and routesV2 are mutually exclusive");
        }
        let mut runtime = req.runtime.0;
        if runtime.policy_routing.is_some() && req.routes_v2.is_none() {
            return policy_invalid_response("routesV2 is required when policyRouting is present");
        }
        let sys_dns_unavail = runtime.system_dns_unavailable || opts.strict_or_sys_dns_unavailable;
        runtime.system_dns_unavailable = sys_dns_unavail;
        let mut manual = crate::direct_sources::extract_profile_manual_alternatives(&req.profile.0);
        let srv_direct: Vec<bool> = runtime
            .failover_servers
            .iter()
            .map(|s| {
                crate::direct_sources::profile_first_outbound_has_manual_direct_alternative(&s.0)
            })
            .collect();
        let has_candidates = !runtime.failover_candidates.is_empty();
        let routes = req.routes.map(|r| r.0);
        let routes_v2 = req.routes_v2;
        let compiled = if let Some(ref routes_v2) = routes_v2 {
            crate::profile::compile_profile_v2(
                req.profile.0,
                routes_v2,
                req.socks_port,
                req.packet_backend,
                req.tun_mtu,
                &runtime,
                req.preferred_ip,
            )
        } else {
            crate::profile::compile_profile(
                req.profile.0,
                routes.as_ref(),
                req.socks_port,
                req.packet_backend,
                req.tun_mtu,
                &runtime,
                req.preferred_ip,
            )
        };
        let result = match compiled {
            Ok(result) => result,
            Err(error) => return policy_compile_error_response(&error),
        };
        manual.direct_alt_tags =
            collect_failover_server_manual_direct_tags(&srv_direct, result.failover.as_ref());
        let response = profile_response(&result, has_candidates, Some(policy_version));
        if crate::policy_budget::serialized_json_len_within(
            &response,
            MAX_RESPONSE_BYTES as u64,
            crate::policy_budget::BudgetDimension::FfiResponseBytes,
        )
        .is_err()
        {
            return (ELARNI_STATUS_RESPONSE_TOO_LARGE, Value::Null);
        }
        let Ok(config) = serde_json::from_slice::<Value>(&result.config) else {
            return (
                ELARNI_STATUS_PANIC,
                json!({"error": "unreadable compiled config"}),
            );
        };
        let eval = CandidateManualEvalContext {
            primary_routes: routes.as_ref(),
            primary_routes_v2: routes_v2.as_ref(),
            socks_port: req.socks_port,
            packet_backend: req.packet_backend,
            tun_mtu: req.tun_mtu,
            runtime: &runtime,
            preferred_ip: req.preferred_ip,
        };
        return finish_direct_sources_v2(
            policy_version,
            &config,
            &result.prefix,
            true,
            result.policy_manifest.as_ref(),
            result.failover.as_ref(),
            opts,
            sys_dns_unavail,
            manual,
            None,
            has_candidates.then_some(&eval),
        );
    }

    let Ok(StrictCompileOutboundRequest(req)) =
        serde_json::from_value::<StrictCompileOutboundRequest>(Value::Object(map))
    else {
        return policy_invalid_response("invalid outbound direct sources payload");
    };
    let policy_version = req
        .policy_version
        .unwrap_or(crate::policy::ROUTING_POLICY_VERSION);
    if !req.outbound.0.is_object() {
        return policy_invalid_response("outbound must be a JSON object");
    }
    if req.routes.is_some() && req.routes_v2.is_some() {
        return policy_invalid_response("routes and routesV2 are mutually exclusive");
    }
    if req.routes.is_none() && req.routes_v2.is_none() {
        return policy_invalid_response("routes or routesV2 is required");
    }
    let mut runtime = req.runtime.0;
    if runtime.policy_routing.is_some() && req.routes_v2.is_none() {
        return policy_invalid_response("routesV2 is required when policyRouting is present");
    }
    let sys_dns_unavail = runtime.system_dns_unavailable || opts.strict_or_sys_dns_unavailable;
    runtime.system_dns_unavailable = sys_dns_unavail;
    let compiled = if let Some(routes_v2) = req.routes_v2 {
        compile_xray_outbound_config_v2_with_manifest(
            req.outbound.0,
            &routes_v2,
            req.socks_port,
            req.packet_backend,
            req.tun_mtu,
            &runtime,
        )
        .map(|(c, host)| {
            (
                c.config,
                host,
                Some(c.policy_manifest),
                Some(c.budget),
                c.dns_warnings,
            )
        })
    } else {
        compile_xray_outbound_config_with_options(
            req.outbound.0,
            &req.routes.expect("checked above").0,
            req.socks_port,
            req.packet_backend,
            req.tun_mtu,
            &runtime,
        )
        .map(|(config, host)| (config, host, None, None, Vec::new()))
    };
    let (config_bytes, host, manifest, budget, dns_warnings) = match compiled {
        Ok(compiled) => compiled,
        Err(error) => return policy_compile_error_response(&error),
    };
    let response = outbound_response(
        &config_bytes,
        &host,
        Some(policy_version),
        manifest.as_ref(),
        budget,
        &dns_warnings,
    );
    if crate::policy_budget::serialized_json_len_within(
        &response,
        MAX_RESPONSE_BYTES as u64,
        crate::policy_budget::BudgetDimension::FfiResponseBytes,
    )
    .is_err()
    {
        return (ELARNI_STATUS_RESPONSE_TOO_LARGE, Value::Null);
    }
    let Ok(config) = serde_json::from_slice::<Value>(&config_bytes) else {
        return (
            ELARNI_STATUS_PANIC,
            json!({"error": "unreadable compiled config"}),
        );
    };
    finish_direct_sources_v2(
        policy_version,
        &config,
        crate::direct_sources::OUTBOUND_PREFIX,
        false,
        manifest.as_ref(),
        None,
        opts,
        sys_dns_unavail,
        crate::direct_sources::ManualAlternatives::default(),
        None,
        None,
    )
}

fn direct_sources_v2_prepared(raw_request: &[u8]) -> (ElarniStatus, Value) {
    let Ok(typed) = serde_json::from_slice::<
        TypedRequestEnvelope<StrictDirectSourcesPreparedRequest>,
    >(raw_request) else {
        return policy_invalid_response("invalid prepared direct sources payload");
    };
    let req = typed.payload.0;
    let (config, owned_raw_bytes): (Value, Option<Vec<u8>>) = match (req.config, req.config_utf8) {
        (Some(unique), None) if unique.0.is_object() => (unique.0, None),
        (None, Some(config_utf8)) => {
            let Ok(unique) = serde_json::from_str::<crate::policy::UniqueJsonValue>(&config_utf8)
            else {
                return policy_invalid_response("invalid configUtf8 payload");
            };
            if !unique.0.is_object() {
                return policy_invalid_response("configUtf8 must decode to a JSON object");
            }
            (unique.0, Some(config_utf8.into_bytes()))
        }
        _ => return policy_invalid_response("config or configUtf8 object is required"),
    };
    if let Err(msg) = crate::direct_sources::validate_prepared_config(&config) {
        return policy_invalid_response(msg);
    }
    let manifest = match req.policy_manifest {
        Some(raw_manifest) => match decode_and_validate_policy_manifest(
            raw_manifest,
            &config,
            owned_raw_bytes.as_deref(),
        ) {
            Ok(decoded) => Some(decoded),
            Err(refused) => return refused,
        },
        None => None,
    };
    let prefix = match req.prefix {
        Some(prefix) => {
            if prefix.is_empty() || prefix.len() > 64 || prefix.chars().any(char::is_control) {
                return policy_invalid_response("invalid prefix");
            }
            prefix
        }
        None => crate::direct_sources::OUTBOUND_PREFIX.to_owned(),
    };
    let failed_outbounds = match validate_direct_sources_failed_outbounds(req.failed_outbounds) {
        Ok(set) => set,
        Err(refused) => return refused,
    };
    let verified_block_tag = crate::direct_sources::effective_block_tag(&config, manifest.as_ref());
    let manual_alternatives = match req.manual_groups {
        Some(specs) => match crate::direct_sources::extract_manual_group_specs(
            &specs,
            &config,
            &prefix,
            manifest.as_ref(),
            Some(verified_block_tag),
        ) {
            Ok(alts) => alts,
            Err(msg) => return policy_invalid_response(msg),
        },
        None => crate::direct_sources::ManualAlternatives::default(),
    };
    let sys_dns_unavail =
        req.strict_kill_switch.unwrap_or(false) || req.system_dns_unavailable.unwrap_or(false);
    let opts = DirectSourcesV2Options {
        files: req.files.map(|f| f.0).unwrap_or_default(),
        strict_or_sys_dns_unavailable: sys_dns_unavail,
        live_state: req.live_state,
        failed_outbounds,
        unprepared_members: req.unprepared_members.unwrap_or_default(),
    };
    finish_direct_sources_v2(
        req.policy_version,
        &config,
        &prefix,
        req.is_profile.unwrap_or(false),
        manifest.as_ref(),
        req.failover.as_ref(),
        opts,
        sys_dns_unavail,
        manual_alternatives,
        Some(verified_block_tag),
        None,
    )
}
