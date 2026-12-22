use std::panic::{AssertUnwindSafe, catch_unwind};
use std::ptr;
use std::slice;

use serde::Deserialize;
use serde::de::DeserializeOwned;
use serde_json::{Value, json};

use crate::compiler::{
    CompileError, CompiledPolicyConfig, PolicyDnsWarning, compile_xray_config,
    compile_xray_config_v2_with_manifest, compile_xray_outbound_config_v2_with_manifest,
    compile_xray_outbound_config_with_options,
};
use crate::model::{
    CompileRequest, PacketBackend, PreferredIp, RouteModel, RouteModelV2, RuntimeOptions,
    SecretMaterial, SecretRef, StrictRouteModel, StrictRuntimeOptions, StrictSecretRef,
};
use crate::parser::parse_hy2_uri;
use crate::policy::{PolicyError, PolicyErrorCode, ROUTING_POLICY_VERSION, UniqueJsonValue};
use crate::policy_manifest::{PolicyBudgetReport, PolicyManifest, PolicyManifestError};
use crate::profile::{CompiledProfile, ProfileFailover};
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

/// The payload of the request [raw] read as `T` from the bytes themselves, so `T` sees the
/// duplicate keys a `Value` would hide, or [refused]. The envelope is an object, not an array.
fn strict<T: DeserializeOwned>(raw: &[u8], refused: Refused) -> Result<T, Refused> {
    serde_json::from_slice::<ObjectOnly<TypedRequestEnvelope<T>>>(raw)
        .map(|envelope| envelope.0.payload)
        .map_err(|_| refused)
}

/// A refused policy payload: its "code" is always there, unlike in the v1 refusals.
fn policy_invalid(message: impl std::fmt::Display) -> Refused {
    let code = PolicyErrorCode::PolicyInvalid.as_str();
    invalid(json!({"code": code, "error": message.to_string()}))
}

/// [error] with the policy versions this library reads.
fn unsupported_policy(mut error: Value) -> Refused {
    error["code"] = json!(PolicyErrorCode::PolicyRuntimeUnsupported.as_str());
    error["policyVersionMin"] = json!(ROUTING_POLICY_VERSION);
    error["policyVersionMax"] = json!(ROUTING_POLICY_VERSION);
    (ELARNI_STATUS_UNSUPPORTED_VERSION, error)
}

fn unsupported_policy_field(field: &str, version: u32) -> Refused {
    let message = format!("unsupported {field} version: {version}");
    unsupported_policy(json!({"error": message}))
}

fn policy_refused(error: PolicyError) -> Refused {
    let mut body = json!({"code": error.code_str(), "error": error.to_string()});
    match error {
        PolicyError::UnsupportedVersion { .. } => return unsupported_policy(body),
        PolicyError::LimitExceeded { field, actual, max } => {
            body["dimension"] = json!(field);
            body["actual"] = json!(actual);
            body["allowed"] = json!(max);
        }
        _ => {}
    }
    invalid(body)
}

fn policy_manifest_refused(error: PolicyManifestError) -> Refused {
    match error {
        PolicyManifestError::UnsupportedVersion(version) => {
            unsupported_policy_field("policyManifest.version", version)
        }
        PolicyManifestError::Oversized { max } => invalid(json!({
            "code": PolicyErrorCode::PolicyBudgetExceeded.as_str(),
            "dimension": "policyManifestBytes",
            "allowed": max,
            "error": error.to_string(),
        })),
        other => policy_invalid(other),
    }
}

/// [compile_refused] for a policy payload: with the policy's code when the policy is at fault, and
/// what a budget allows.
fn policy_compile_refused(error: CompileError) -> Refused {
    if let CompileError::UnsupportedPolicyVersion(version) = error {
        return unsupported_policy_field("policyVersion", version);
    }
    let mut body = json!({"error": error.to_string()});
    if let Some(code) = error.policy_error_code() {
        body["code"] = json!(code.as_str());
    }
    match &error {
        CompileError::PolicyBudgetExceeded {
            dimension,
            actual,
            allowed,
        } => {
            body["dimension"] = json!(dimension);
            body["allowed"] = json!(allowed);
            if let Some(actual) = actual {
                body["actual"] = json!(actual);
            }
        }
        CompileError::PolicyLimitExceeded {
            dimension,
            actual,
            allowed,
        } => {
            body["dimension"] = json!(dimension);
            body["actual"] = json!(actual);
            body["allowed"] = json!(allowed);
        }
        CompileError::InvalidPolicy(_) => return invalid(body),
        _ => {}
    }
    (compile_refused(error).0, body)
}

/// How a compile fails for a payload of [policy_version], none for v1.
fn compile_refused_for(policy_version: Option<u32>, error: CompileError) -> Refused {
    match policy_version {
        Some(_) => policy_compile_refused(error),
        None => compile_refused(error),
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

/// The envelope with the payload read as `P`, straight from the request's bytes ([strict]).
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct TypedRequestEnvelope<P> {
    #[allow(dead_code)]
    schema_version: u32,
    #[allow(dead_code)]
    operation: String,
    payload: P,
}

/// `T` read from a JSON object only: serde alone also reads a struct from an array.
struct ObjectOnly<T>(T);

impl<'de, T: Deserialize<'de>> Deserialize<'de> for ObjectOnly<T> {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        crate::policy::deserialize_object(deserializer).map(Self)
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

/// The routes a server is compiled with. A v1 payload names only the first kind, a policy payload
/// either ("routes" or "routesV2").
enum Routes {
    V1(RouteModel),
    V2(RouteModelV2),
}

impl<'de> Deserialize<'de> for Routes {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        RouteModel::deserialize(deserializer).map(Self::V1)
    }
}

/// A policy payload's routes, if any: one kind, and the policy's own under policy routing.
fn policy_routes(
    routes: Option<StrictRouteModel>,
    routes_v2: Option<RouteModelV2>,
    runtime: &RuntimeOptions,
) -> Result<Option<Routes>, Refused> {
    match (routes, routes_v2) {
        (Some(_), Some(_)) => Err(policy_invalid("routes and routesV2 are mutually exclusive")),
        (None, Some(routes)) => Ok(Some(Routes::V2(routes))),
        (_, None) if runtime.policy_routing.is_some() => Err(policy_invalid(
            "routesV2 is required when policyRouting is present",
        )),
        (routes, None) => Ok(routes.map(|routes| Routes::V1(routes.0))),
    }
}

/// [policy_routes] for a lone server, which has no routes of its own.
fn required_policy_routes(
    routes: Option<StrictRouteModel>,
    routes_v2: Option<RouteModelV2>,
    runtime: &RuntimeOptions,
) -> Result<Routes, Refused> {
    let missing = || policy_invalid("routes or routesV2 is required");
    if routes.is_none() && routes_v2.is_none() {
        return Err(missing());
    }
    policy_routes(routes, routes_v2, runtime)?.ok_or_else(missing)
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct CompileUriRequest {
    uri: String,
    authentication_ref: SecretRef,
    obfuscation_ref: Option<SecretRef>,
    routes: Routes,
    socks_port: u16,
    #[serde(default)]
    packet_backend: PacketBackend,
    #[serde(default = "default_tun_mtu")]
    tun_mtu: u16,
    #[serde(default)]
    runtime: RuntimeOptions,
    /// Set for a policy request, never read from a v1 payload.
    #[serde(skip)]
    policy_version: Option<u32>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct CompileOutboundRequest {
    outbound: Value,
    routes: Routes,
    socks_port: u16,
    #[serde(default)]
    packet_backend: PacketBackend,
    #[serde(default = "default_tun_mtu")]
    tun_mtu: u16,
    #[serde(default)]
    runtime: RuntimeOptions,
    /// Set for a policy request, never read from a v1 payload.
    #[serde(skip)]
    policy_version: Option<u32>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct CompileProfileRequest {
    profile: Value,
    routes: Option<Routes>,
    socks_port: u16,
    #[serde(default)]
    packet_backend: PacketBackend,
    #[serde(default = "default_tun_mtu")]
    tun_mtu: u16,
    #[serde(default)]
    runtime: RuntimeOptions,
    preferred_ip: Option<PreferredIp>,
    /// Set for a policy request, never read from a v1 payload.
    #[serde(skip)]
    policy_version: Option<u32>,
}

/// The policy forms of the compile requests ([policy_compile_payload]): no nulls, no arrays for
/// objects, no duplicate keys.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct StrictCompileUriRequest {
    uri: String,
    authentication_ref: StrictSecretRef,
    #[serde(default, deserialize_with = "crate::policy::some_non_null")]
    obfuscation_ref: Option<StrictSecretRef>,
    #[serde(default, deserialize_with = "crate::policy::some_non_null")]
    routes: Option<StrictRouteModel>,
    #[serde(default, deserialize_with = "crate::policy::some_non_null")]
    routes_v2: Option<RouteModelV2>,
    socks_port: u16,
    #[serde(default, deserialize_with = "crate::policy::deserialize_string_enum")]
    packet_backend: PacketBackend,
    #[serde(default = "default_tun_mtu")]
    tun_mtu: u16,
    #[serde(default)]
    runtime: StrictRuntimeOptions,
    policy_version: u32,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct StrictCompileOutboundRequest {
    outbound: UniqueJsonValue,
    #[serde(default, deserialize_with = "crate::policy::some_non_null")]
    routes: Option<StrictRouteModel>,
    #[serde(default, deserialize_with = "crate::policy::some_non_null")]
    routes_v2: Option<RouteModelV2>,
    socks_port: u16,
    #[serde(default, deserialize_with = "crate::policy::deserialize_string_enum")]
    packet_backend: PacketBackend,
    #[serde(default = "default_tun_mtu")]
    tun_mtu: u16,
    #[serde(default)]
    runtime: StrictRuntimeOptions,
    policy_version: u32,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct StrictCompileProfileRequest {
    profile: UniqueJsonValue,
    #[serde(default, deserialize_with = "crate::policy::some_non_null")]
    routes: Option<StrictRouteModel>,
    #[serde(default, deserialize_with = "crate::policy::some_non_null")]
    routes_v2: Option<RouteModelV2>,
    socks_port: u16,
    #[serde(default, deserialize_with = "crate::policy::deserialize_string_enum")]
    packet_backend: PacketBackend,
    #[serde(default = "default_tun_mtu")]
    tun_mtu: u16,
    #[serde(default)]
    runtime: StrictRuntimeOptions,
    #[serde(default, deserialize_with = "crate::policy::some_string_enum")]
    preferred_ip: Option<PreferredIp>,
    policy_version: u32,
    #[serde(default, deserialize_with = "crate::policy::some_non_null")]
    policy_group_import_version: Option<u32>,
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

/// What an operation answers: a value still to be written, or its JSON as written.
enum ExecuteBody {
    Json(Value),
    Bytes(Vec<u8>),
}

/// The length of [response] as JSON, at most `MAX_RESPONSE_BYTES` with [room] bytes to spare, or
/// the status that refuses it. Nothing is allocated for a response that is too large.
fn response_len(response: &impl serde::Serialize, room: usize) -> Result<usize, ElarniStatus> {
    use crate::policy_budget::{BudgetDimension, BudgetError, serialized_json_len_within};
    let max = MAX_RESPONSE_BYTES.saturating_sub(room) as u64;
    match serialized_json_len_within(response, max, BudgetDimension::FfiResponseBytes) {
        Ok(len) => usize::try_from(len).map_err(|_| ELARNI_STATUS_RESPONSE_TOO_LARGE),
        Err(BudgetError::Exceeded { .. } | BudgetError::Overflow { .. }) => {
            Err(ELARNI_STATUS_RESPONSE_TOO_LARGE)
        }
        Err(BudgetError::Policy(_)) => Err(ELARNI_STATUS_PANIC),
    }
}

/// [response] as JSON in a buffer with [room] bytes to spare, or the status that refuses it.
fn response_bytes(response: &impl serde::Serialize, room: usize) -> Result<Vec<u8>, ElarniStatus> {
    let mut bytes = Vec::with_capacity(response_len(response, room)?.saturating_add(room));
    serde_json::to_writer(&mut bytes, response).map_err(|_| ELARNI_STATUS_PANIC)?;
    Ok(bytes)
}

/// A routing explanation's response object with "schemaVersion": 1, written straight to JSON
/// without a `Value` of it all.
fn explained(response: impl serde::Serialize) -> Result<ExecuteBody, Refused> {
    const SCHEMA_FIELD: &[u8] = b"\"schemaVersion\":1}";
    let unserializable = || {
        (
            ELARNI_STATUS_PANIC,
            json!({"error": "unserializable routing explanation"}),
        )
    };
    let mut bytes =
        response_bytes(&response, SCHEMA_FIELD.len()).map_err(|status| match status {
            ELARNI_STATUS_RESPONSE_TOO_LARGE => (status, Value::Null),
            _ => unserializable(),
        })?;
    if bytes.first() != Some(&b'{') || bytes.pop() != Some(b'}') {
        return Err(unserializable());
    }
    if bytes.len() > 1 {
        bytes.push(b',');
    }
    bytes.extend_from_slice(SCHEMA_FIELD);
    Ok(ExecuteBody::Bytes(bytes))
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
    let result = catch_unwind(AssertUnwindSafe(|| execute(request)));
    let (status, response) = match result {
        Ok(Ok(response)) => (ELARNI_STATUS_OK, response),
        Ok(Err((status, error))) => (status, ExecuteBody::Json(error)),
        Err(_) => (
            ELARNI_STATUS_PANIC,
            ExecuteBody::Json(json!({"error": "internal panic contained"})),
        ),
    };
    // Refused without a response, whether this one or the one an operation stands in for is too
    // large.
    if status == ELARNI_STATUS_RESPONSE_TOO_LARGE {
        return status;
    }
    let bytes = match response {
        ExecuteBody::Bytes(bytes) => Ok(bytes),
        ExecuteBody::Json(response) => response_bytes(&response, 0),
    };
    let mut bytes = match bytes {
        Ok(bytes) => bytes,
        Err(status) => return status,
    };
    if crate::policy_budget::check_ffi_response_size(bytes.len()).is_err() {
        return ELARNI_STATUS_RESPONSE_TOO_LARGE;
    }
    output.data = bytes.as_mut_ptr();
    output.len = bytes.len();
    output.capacity = bytes.capacity();
    std::mem::forget(bytes);
    status
}

fn check_schema_version(version: u32) -> Result<(), Refused> {
    if (ELARNI_SCHEMA_MIN..=ELARNI_SCHEMA_MAX).contains(&version) {
        return Ok(());
    }
    Err((
        ELARNI_STATUS_UNSUPPORTED_VERSION,
        json!({
            "error": "unsupported schema version",
            "schemaMin": ELARNI_SCHEMA_MIN,
            "schemaMax": ELARNI_SCHEMA_MAX
        }),
    ))
}

fn execute(request: &[u8]) -> Result<ExecuteBody, Refused> {
    // A v2 backup's size is checked on the raw bytes, before anything reads the whole request.
    if let Some(operation) = json_field::<String>(request, "operation")
        && matches!(
            operation.as_str(),
            "sanitizeCatalogBackupV2" | "validateCatalogBackupV2"
        )
        && let Some(version) = json_field::<u32>(request, "schemaVersion")
    {
        check_schema_version(version)?;
        return backup_v2_operation(request, &operation).map(ExecuteBody::Json);
    }
    let envelope: RequestEnvelope =
        serde_json::from_slice(request).map_err(|_| invalid_error("invalid request envelope"))?;
    check_schema_version(envelope.schema_version)?;
    reply(&envelope.operation, envelope.payload, request)
}

/// What [operation] answers [payload] with, or how it refuses it. [raw] is the whole request, for
/// the operations that read their payload from its bytes ([strict]).
fn reply(operation: &str, payload: Value, raw: &[u8]) -> Result<ExecuteBody, Refused> {
    Ok(ExecuteBody::Json(match operation {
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
            let request = if payload.get("policyVersion").is_some() {
                strict::<crate::subscription::StrictMergeRequest>(raw, invalid(error))?.0
            } else {
                strict(raw, invalid(error))?
            };
            match crate::subscription::merge(request) {
                Ok(reply) => json!(reply),
                // The app reports the refusals it found, as for any refused server.
                Err(error @ crate::subscription::SubscriptionError::EveryServerRefused) => {
                    let error = json!({"error": error.to_string()});
                    return Err((ELARNI_STATUS_COMPILE_ERROR, error));
                }
                Err(
                    error @ crate::subscription::SubscriptionError::UnsupportedPolicyVersion(_),
                ) => return Err(unsupported_policy(json!({"error": error.to_string()}))),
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
        "profileEndpoints" | "prepareConfig" => endpoint_operation(raw, operation, payload)?,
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
            return explained_rules(
                raw,
                payload,
                "invalid policy routing overview payload",
                crate::routing_explain::routing_overview,
                crate::routing_explain::routing_overview_policy,
            );
        }
        "routingCheck" => {
            return explained_rules(
                raw,
                payload,
                "invalid policy routing check payload",
                crate::routing_explain::routing_check,
                crate::routing_explain::routing_check_policy,
            );
        }
        "routingLists" => {
            let request = decode(payload, json!({"code":"invalidPayload"}))?;
            return explained(crate::routing_explain::routing_lists(&request));
        }
        "routingEntries" => {
            let request = decode(payload, json!({"code":"invalidPayload"}))?;
            let entries = crate::routing_explain::routing_entries(&request)
                .ok_or_else(|| (ELARNI_STATUS_PARSE_ERROR, json!({"code":"notAListRule"})))?;
            return explained(entries);
        }
        "routingDescribe" => {
            let request = decode(payload, json!({"code":"invalidPayload"}))?;
            return explained(crate::routing_explain::routing_describe(&request));
        }
        "routingDraft" => return routing_draft(payload),
        "compileHy2Uri" => {
            let request = if payload_requests_policy_compilation(&payload) {
                policy_compile_payload(raw)?;
                CompileUriRequest::from_policy(strict(
                    raw,
                    policy_invalid("invalid compile URI payload"),
                )?)?
            } else {
                decode(payload, json!({"error": "invalid compile URI payload"}))?
            };
            request.compile()?.response()
        }
        "compileProfile" => {
            let mut request = if payload_requests_policy_compilation(&payload) {
                policy_compile_payload(raw)?;
                let request: ObjectOnly<StrictCompileProfileRequest> =
                    strict(raw, policy_invalid("invalid profile compile payload"))?;
                let import_version = request.0.policy_group_import_version;
                let mut request = CompileProfileRequest::from_policy(request)?;
                request.runtime.policy_group_import_version =
                    import_version.unwrap_or(crate::profile::POLICY_GROUP_IMPORT_DISABLED);
                request
            } else {
                let error = json!({"error": "invalid profile compile payload"});
                let UniqueJsonValue(payload) = strict(raw, invalid(error.clone()))?;
                decode_object(payload, error)?
            };
            let compiled = request.compile()?;
            request.response(&compiled)
        }
        "compileOutbound" => {
            let request = if payload_requests_policy_compilation(&payload) {
                policy_compile_payload(raw)?;
                CompileOutboundRequest::from_policy(strict(
                    raw,
                    policy_invalid("invalid outbound compile payload"),
                )?)?
            } else {
                decode(
                    payload,
                    json!({"error": "invalid outbound compile payload"}),
                )?
            };
            request.compile()?.response()
        }
        "directSources" => direct_sources(raw, &payload)?,
        "routingPolicyImpact" => {
            let refused = policy_invalid("invalid routing policy impact payload");
            let request = strict(raw, refused)?;
            json!(
                crate::policy_references::routing_policy_impact(&request)
                    .map_err(policy_refused)?
            )
        }
        "reconcileRoutingPolicy" => {
            let refused = policy_invalid("invalid routing policy reconciliation payload");
            let request = strict(raw, refused)?;
            json!(
                crate::policy_references::reconcile_routing_policy(&request)
                    .map_err(policy_refused)?
            )
        }
        "policyNodeFacts" => {
            #[derive(Deserialize)]
            #[serde(deny_unknown_fields)]
            struct Node {
                format: String,
                config: Value,
            }
            let refused = "invalid policy node facts payload";
            let mut payload = policy_payload(raw, refused, "node facts")?;
            let nodes = payload.remove("nodes").unwrap_or_default();
            let nodes: Vec<Node> = decode(nodes, policy_invalid(refused).1)?;
            let facts = |node: &Node| crate::catalog::policy_node_facts(&node.format, &node.config);
            json!({
                "policyVersion": ROUTING_POLICY_VERSION,
                "nodes": nodes.iter().map(facts).collect::<Vec<_>>(),
            })
        }
        "policyPlan" => {
            let refused = "invalid policy plan payload";
            let mut payload = policy_payload(raw, refused, "plan")?;
            payload.remove("policyVersion");
            let request = decode(Value::Object(payload), policy_invalid(refused).1)?;
            json!(crate::policy_plan::policy_plan(request).map_err(policy_refused)?)
        }
        "policyLiveStatus" => {
            let refused = "invalid live policy status payload";
            let mut payload = policy_payload(raw, refused, "live status")?;
            payload.remove("policyVersion");
            let request = decode(Value::Object(payload), policy_invalid(refused).1)?;
            json!(crate::policy_live::policy_live_status(request).map_err(policy_refused)?)
        }
        "exportRoutingProfile" => {
            use crate::routing_export::ExportRoutingError;
            let request = strict(raw, policy_invalid("invalid routing export payload"))?;
            match crate::routing_export::export_routing_profile(&request) {
                Ok(reply) => json!(reply),
                Err(ExportRoutingError::Policy(error)) => return Err(policy_refused(error)),
                Err(error @ ExportRoutingError::NotRepresentable { reason }) => {
                    return Err(invalid(json!({
                        "code": error.code_str(),
                        "reason": reason,
                        "error": error.to_string(),
                    })));
                }
            }
        }
        "routingPolicyBudget" => {
            let refused = "invalid routing policy budget payload";
            let mut payload = policy_payload(raw, refused, "budget")?;
            payload.remove("policyVersion");
            let request = decode(Value::Object(payload), policy_invalid(refused).1)?;
            let exceeded =
                crate::policy_budget::exceeded_budgets(request).map_err(policy_refused)?;
            json!({"policyVersion": ROUTING_POLICY_VERSION, "exceeded": exceeded})
        }
        "sanitizeCatalogBackupV2" | "validateCatalogBackupV2" => {
            backup_v2_operation(raw, operation)?
        }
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
            return explained(result);
        }
        _ => return Err(invalid(json!({"error": "unknown operation"}))),
    }))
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

/// The spans of the values of [target] in the object [raw] holds, up to the first one when [first].
/// None when [raw] is no object, or breaks off as far as it is read.
fn json_field_spans(raw: &[u8], target: &str, first: bool) -> Option<Vec<(usize, usize)>> {
    let mut spans = Vec::new();
    let mut p = skip_ws(raw, 0);
    if raw.get(p) != Some(&b'{') {
        return None;
    }
    p = skip_ws(raw, p + 1);
    if raw.get(p) == Some(&b'}') {
        return Some(spans);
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
            spans.push((vs, ve));
            if first {
                return Some(spans);
            }
        }
        p = skip_ws(raw, ve);
        match *raw.get(p)? {
            b',' => p = skip_ws(raw, p + 1),
            b'}' => return Some(spans),
            _ => return None,
        }
    }
}

/// The bytes of the first [target] in the object [raw] holds.
fn json_field_bytes<'a>(raw: &'a [u8], target: &str) -> Option<&'a [u8]> {
    let &(start, end) = json_field_spans(raw, target, true)?.first()?;
    Some(&raw[start..end])
}

/// The first [target] in the object [raw] holds, read as `T`.
fn json_field<T: DeserializeOwned>(raw: &[u8], target: &str) -> Option<T> {
    serde_json::from_slice(json_field_bytes(raw, target)?).ok()
}

/// The length of the longest "catalog" in the payload of the request [raw].
fn raw_catalog_len(raw: &[u8]) -> Option<usize> {
    json_field_spans(json_field_bytes(raw, "payload")?, "catalog", false)?
        .into_iter()
        .map(|(start, end)| end - start)
        .max()
}

/// [backup_v2], where what reads elsewhere as an invalid policy is an invalid backup.
fn backup_v2_operation(raw: &[u8], operation: &str) -> Result<Value, Refused> {
    backup_v2(raw, operation).map_err(|(status, mut body)| {
        if body["code"] == PolicyErrorCode::PolicyInvalid.as_str() {
            body["code"] = json!("invalid_backup");
        }
        (status, body)
    })
}

/// `sanitizeCatalogBackupV2` and `validateCatalogBackupV2` (policy_references.rs).
fn backup_v2(raw: &[u8], operation: &str) -> Result<Value, Refused> {
    use crate::policy_references as references;
    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase", deny_unknown_fields)]
    struct SanitizePayload {
        catalog: references::BackupExportCatalogV2,
        #[serde(default, deserialize_with = "crate::policy::some_non_null")]
        policy_group_import_version: Option<u32>,
    }
    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase", deny_unknown_fields)]
    struct ValidatePayload {
        catalog: references::BackupCatalogV2,
        #[serde(default, deserialize_with = "crate::policy::some_non_null")]
        policy_group_import_version: Option<u32>,
        #[serde(default)]
        remap_ids: bool,
    }

    let max = references::MAX_BACKUP_BYTES;
    let too_large = |actual: usize| {
        policy_refused(PolicyError::LimitExceeded {
            field: "backupBytes",
            actual,
            max,
        })
    };
    let refused = || policy_invalid("invalid backup v2 payload");
    if raw.len() > max.saturating_add(4096) {
        return Err(too_large(raw.len()));
    }
    if let Some(len) = raw_catalog_len(raw).filter(|&len| len > max) {
        return Err(too_large(len));
    }
    let UniqueJsonValue(request) = serde_json::from_slice(raw).map_err(|_| refused())?;
    if crate::policy_manifest::has_duplicate_folded_keys(&request) {
        return Err(refused());
    }
    if let Some(catalog) = request.pointer("/payload/catalog")
        && serde_json::to_vec(catalog).is_ok_and(|bytes| bytes.len() > max)
    {
        return Err(too_large(max + 1));
    }
    if operation == "sanitizeCatalogBackupV2" {
        let ObjectOnly(payload): ObjectOnly<SanitizePayload> = strict(raw, refused())?;
        let import_version = payload.policy_group_import_version.unwrap_or(0);
        return references::sanitize_backup_catalog_v2(&payload.catalog, import_version)
            .map(|reply| json!(reply))
            .map_err(policy_refused);
    }
    let ObjectOnly(payload): ObjectOnly<ValidatePayload> = strict(raw, refused())?;
    let import_version = payload.policy_group_import_version.unwrap_or(0);
    if payload.remap_ids {
        return references::remap_backup_catalog_v2_fresh(&payload.catalog, import_version)
            .map(|reply| json!(reply))
            .map_err(policy_refused);
    }
    let catalog = references::validate_backup_catalog_v2(&payload.catalog, import_version)
        .map_err(policy_refused)?;
    Ok(json!({"version": references::CATALOG_BACKUP_V2_VERSION, "catalog": catalog}))
}

/// `profileEndpoints` and `prepareConfig`: a compiled config, with its policy manifest when it has
/// one.
fn endpoint_operation(raw: &[u8], operation: &str, payload: Value) -> Result<Value, Refused> {
    /// The balancer the core's selector moves among its members, and those members.
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct ReserveFailover {
        balancer: String,
        members: std::collections::BTreeSet<String>,
    }
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum FailoverInput {
        Full(ProfileFailover),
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
        /// The config is for the tunnel of Windows or Linux, which adds its own DNS to it.
        #[serde(default)]
        desktop_tunnel: bool,
    }

    let has_manifest = payload.get("policyManifest").is_some();
    let refused = |message: &str| {
        if has_manifest {
            policy_invalid(message)
        } else {
            invalid_error(message)
        }
    };
    if has_manifest {
        strict::<UniqueJsonValue>(raw, refused("invalid endpoint payload"))?;
    }
    let payload: EndpointPayload =
        serde_json::from_value(payload).map_err(|_| refused("invalid endpoint payload"))?;

    let (config, config_bytes): (Value, Option<Vec<u8>>) =
        match (payload.config, payload.config_utf8) {
            (Some(config), None) => (config, None),
            (None, Some(text)) => {
                let config = if has_manifest {
                    serde_json::from_str(&text).map(|UniqueJsonValue(config)| config)
                } else {
                    serde_json::from_str(&text)
                }
                .map_err(|_| refused("invalid configUtf8 payload"))?;
                (config, Some(text.into_bytes()))
            }
            _ => return Err(refused("invalid endpoint payload")),
        };
    let manifest = payload
        .policy_manifest
        .map(|manifest| decode_policy_manifest(&manifest, &config, config_bytes.as_deref()))
        .transpose()?;

    let (failover, reserve) = match payload.failover {
        Some(FailoverInput::Full(failover)) => {
            let reserve =
                payload
                    .preserve_failover_members
                    .unwrap_or(false)
                    .then(|| ReserveFailover {
                        balancer: failover.balancer.clone(),
                        members: failover.members.iter().map(|m| m.tag.clone()).collect(),
                    });
            (Some(failover), reserve)
        }
        Some(FailoverInput::Reserve(reserve)) => (None, Some(reserve)),
        None => (None, None),
    };
    let reserve = reserve
        .as_ref()
        .map(|reserve| (reserve.balancer.as_str(), &reserve.members));

    if operation == "profileEndpoints" {
        let context = crate::profile::EndpointContext {
            policy_manifest: manifest.as_ref(),
            failover: failover.as_ref(),
            reserve_failover: reserve,
            raw_config_bytes: config_bytes.as_deref(),
        };
        let found = crate::profile::profile_endpoints_with_context(&config, &context)
            .map_err(compile_refused)?;
        return Ok(json!({
            "schemaVersion": 1,
            "endpoints": found.endpoints,
            "probeLanes": found.probe_lanes,
            "dnsSections": found.dns_sections,
        }));
    }

    let options = crate::profile::PrepareOptions {
        policy_manifest: manifest.as_ref(),
        failover: failover.as_ref(),
        allow_recovery_fallback: payload
            .allow_recovery_fallback
            .unwrap_or(manifest.is_some() || failover.is_some()),
        raw_config_bytes: config_bytes.as_deref(),
    };
    let report = crate::profile::evaluate_prepare_config_with_reserve(
        config,
        &payload.resolved,
        &payload.unavailable,
        payload.pin,
        &payload.pin_hosts,
        &options,
        reserve,
    )
    .map_err(|error| {
        if has_manifest {
            policy_compile_refused(error)
        } else {
            compile_refused(error)
        }
    })?;
    let mut body = json!({
        "readiness": report.readiness,
        "pathOutcomes": report.path_outcomes,
        "closedOutbounds": report.closed_outbounds,
        "closedGroups": report.closed_groups,
        "preparationDigest": report.preparation_digest,
    });
    if !report.readiness.default_ready {
        body["error"] = json!(CompileError::InvalidOutbound.to_string());
        body["code"] = json!(PolicyErrorCode::ConnectionFailed.as_str());
        if has_manifest {
            body["groupStatuses"] = json!(report.group_statuses);
        }
        return Err((ELARNI_STATUS_COMPILE_ERROR, body));
    }
    if payload.desktop_tunnel && has_manifest {
        crate::policy_budget::check_desktop_tunnel_budget(&report.config).map_err(|error| {
            policy_compile_refused(crate::compiler::budget_error_to_compile(error))
        })?;
    }
    body["schemaVersion"] = json!(1);
    if let Some(manifest) = report.policy_manifest {
        // Avoid duplicating large policy configs as both JSON object and UTF-8 string;
        // `configUtf8` carries the exact bytes hashed by `policyManifest.configDigest`.
        body["configUtf8"] = json!(String::from_utf8_lossy(&report.config_bytes));
        body["policyManifest"] = json!(manifest);
        body["groupStatuses"] = json!(report.group_statuses);
    } else {
        body["config"] = report.config;
    }
    Ok(body)
}

/// Decodes a closed v1 `PolicyManifest` and checks it against the exact compiled config bytes:
/// [config_bytes], or [config] serialized when it came as an object.
fn decode_policy_manifest(
    manifest: &Value,
    config: &Value,
    config_bytes: Option<&[u8]>,
) -> Result<PolicyManifest, Refused> {
    if crate::policy_budget::check_policy_manifest_size(manifest).is_err() {
        return Err(policy_manifest_refused(PolicyManifestError::Oversized {
            max: crate::policy_manifest::MAX_POLICY_MANIFEST_BYTES,
        }));
    }
    let manifest = serde_json::to_vec(manifest)
        .map_err(|_| policy_invalid("malformed policy manifest JSON"))?;
    let manifest = PolicyManifest::from_json_bytes(&manifest).map_err(policy_manifest_refused)?;
    let config = match config_bytes {
        Some(bytes) => std::borrow::Cow::Borrowed(bytes),
        None => serde_json::to_vec(config)
            .map_err(|_| policy_invalid("invalid compiled config JSON"))?
            .into(),
    };
    manifest
        .validate_against_config(&config)
        .map_err(policy_manifest_refused)?;
    Ok(manifest)
}

fn version_number(value: &Value) -> Option<u32> {
    u32::try_from(value.as_u64()?).ok()
}

/// Refuses [value], the payload's [field], for a "version" other than [supported]. One that is
/// missing or no number is left to the typed decode.
fn check_version(value: Option<&Value>, field: &str, supported: u32) -> Result<(), Refused> {
    match value
        .and_then(|value| value.get("version"))
        .and_then(version_number)
    {
        Some(version) if version != supported => Err(unsupported_policy_field(
            &format!("{field}.version"),
            version,
        )),
        _ => Ok(()),
    }
}

/// The payload of the policy request [raw] for [purpose], without duplicate keys and with a policy
/// version this library reads.
fn policy_payload(
    raw: &[u8],
    invalid_payload: &str,
    purpose: &str,
) -> Result<serde_json::Map<String, Value>, Refused> {
    let refused = || policy_invalid(invalid_payload);
    let UniqueJsonValue(Value::Object(payload)) = strict(raw, refused())? else {
        return Err(refused());
    };
    let version = payload.get("policyVersion").ok_or_else(|| {
        policy_invalid(format!(
            "policyVersion is required for policy routing {purpose}"
        ))
    })?;
    let version = version_number(version).ok_or_else(|| policy_invalid("invalid policyVersion"))?;
    if version != ROUTING_POLICY_VERSION {
        return Err(unsupported_policy_field("policyVersion", version));
    }
    Ok(payload)
}

/// `routingOverview` and `routingCheck`: a payload with any policy field is a policy request, read
/// strictly from [raw]; the rest are v1.
fn explained_rules<V1, V1Reply, Policy, PolicyReply>(
    raw: &[u8],
    payload: Value,
    invalid_policy: &str,
    explain: fn(&V1) -> Result<V1Reply, crate::routing::RoutingError>,
    explain_policy: fn(&Policy) -> Result<PolicyReply, crate::routing_explain::PolicyExplainError>,
) -> Result<ExecuteBody, Refused>
where
    V1: DeserializeOwned,
    V1Reply: serde::Serialize,
    Policy: DeserializeOwned,
    PolicyReply: serde::Serialize,
{
    use crate::routing_explain::PolicyExplainError;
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
    if !has_any_key(&payload, &POLICY_EXPLAIN_KEYS) {
        let request = decode(payload, json!({"code":"invalidPayload"}))?;
        return explained(explain(&request).map_err(invalid_routing)?);
    }
    let probe = policy_payload(raw, "invalid policy explain payload", "explanations")?;
    check_version(probe.get("policy"), "policy", ROUTING_POLICY_VERSION)?;
    check_version(
        probe.get("routesV2"),
        "routesV2",
        crate::model::ROUTE_MODEL_V2_VERSION,
    )?;
    check_version(
        probe.get("runtimeSnapshot"),
        "runtimeSnapshot",
        ROUTING_POLICY_VERSION,
    )?;
    let request = strict(raw, policy_invalid(invalid_policy))?;
    explained(explain_policy(&request).map_err(|error| match error {
        PolicyExplainError::Policy(error) => policy_refused(error),
        PolicyExplainError::Routing(error) => invalid_routing(error),
        PolicyExplainError::ResponseTooLarge => (ELARNI_STATUS_RESPONSE_TOO_LARGE, Value::Null),
    })?)
}

fn has_any_key(payload: &Value, keys: &[&str]) -> bool {
    keys.iter().any(|key| payload.get(key).is_some())
}

/// Whether a compile payload is a policy one, by any field v1 does not have.
fn payload_requests_policy_compilation(payload: &Value) -> bool {
    let runtime = payload.get("runtime").unwrap_or(&Value::Null);
    let candidates = runtime.get("failoverCandidates").and_then(Value::as_array);
    has_any_key(
        payload,
        &["policyVersion", "policyGroupImportVersion", "routesV2"],
    ) || has_any_key(runtime, &["policyRouting", "policyGroupImportVersion"])
        || candidates
            .into_iter()
            .flatten()
            .any(|candidate| candidate.get("routesV2").is_some())
}

/// The payload of a policy compile request, checked for duplicate keys and for every version it
/// names before the typed decode.
fn policy_compile_payload(raw: &[u8]) -> Result<serde_json::Map<String, Value>, Refused> {
    use crate::profile::{POLICY_GROUP_IMPORT_DISABLED, POLICY_GROUP_IMPORT_V1};
    let payload = policy_payload(raw, "invalid policy compile payload", "compilation")?;
    if let Some(version) = payload.get("policyGroupImportVersion")
        && !matches!(
            version_number(version),
            Some(POLICY_GROUP_IMPORT_DISABLED | POLICY_GROUP_IMPORT_V1)
        )
    {
        return Err(policy_invalid("invalid policyGroupImportVersion"));
    }
    let runtime = payload.get("runtime").unwrap_or(&Value::Null);
    check_version(
        runtime.get("policyRouting"),
        "policyRouting",
        ROUTING_POLICY_VERSION,
    )?;
    let candidates = runtime.get("failoverCandidates").and_then(Value::as_array);
    let candidate_routes = candidates
        .into_iter()
        .flatten()
        .map(|candidate| candidate.get("routesV2"));
    for routes in std::iter::once(payload.get("routesV2")).chain(candidate_routes) {
        check_version(routes, "routesV2", crate::model::ROUTE_MODEL_V2_VERSION)?;
    }
    Ok(payload)
}

/// [response] with what a policy compile adds to it; a v1 response stays as it is.
fn add_policy_fields(
    response: &mut Value,
    policy_version: Option<u32>,
    manifest: Option<&PolicyManifest>,
    budget: Option<PolicyBudgetReport>,
    dns_warnings: &[PolicyDnsWarning],
) {
    if let Some(version) = policy_version {
        response["policyVersion"] = json!(version);
    }
    if let Some(manifest) = manifest {
        response["policyManifest"] = json!(manifest);
    }
    if let Some(budget) = budget {
        response["budget"] = json!(budget);
    }
    if policy_version.is_some() && !dns_warnings.is_empty() {
        response["dnsWarnings"] = json!(dns_warnings);
    }
}

/// One server compiled by `compileOutbound` or `compileHy2Uri`.
struct CompiledOutbound {
    config: Vec<u8>,
    endpoint_host: String,
    policy_version: Option<u32>,
    policy_manifest: Option<PolicyManifest>,
    budget: Option<PolicyBudgetReport>,
    dns_warnings: Vec<PolicyDnsWarning>,
}

impl CompiledOutbound {
    fn v1(config: Vec<u8>, endpoint_host: String, policy_version: Option<u32>) -> Self {
        Self {
            config,
            endpoint_host,
            policy_version,
            policy_manifest: None,
            budget: None,
            dns_warnings: Vec::new(),
        }
    }

    fn v2(
        compiled: CompiledPolicyConfig,
        endpoint_host: String,
        policy_version: Option<u32>,
    ) -> Self {
        Self {
            config: compiled.config,
            endpoint_host,
            policy_version,
            policy_manifest: Some(compiled.policy_manifest),
            budget: Some(compiled.budget),
            dns_warnings: compiled.dns_warnings,
        }
    }

    fn response(&self) -> Value {
        let mut response = json!({
            "schemaVersion": 1,
            "configUtf8": String::from_utf8_lossy(&self.config),
            "endpointHost": self.endpoint_host
        });
        add_policy_fields(
            &mut response,
            self.policy_version,
            self.policy_manifest.as_ref(),
            self.budget,
            &self.dns_warnings,
        );
        response
    }
}

impl CompileUriRequest {
    fn from_policy(
        ObjectOnly(request): ObjectOnly<StrictCompileUriRequest>,
    ) -> Result<Self, Refused> {
        let runtime = request.runtime.0;
        Ok(Self {
            uri: request.uri,
            authentication_ref: request.authentication_ref.0,
            obfuscation_ref: request.obfuscation_ref.map(|secret| secret.0),
            routes: required_policy_routes(request.routes, request.routes_v2, &runtime)?,
            socks_port: request.socks_port,
            packet_backend: request.packet_backend,
            tun_mtu: request.tun_mtu,
            runtime,
            policy_version: Some(request.policy_version),
        })
    }

    fn compile(self) -> Result<CompiledOutbound, Refused> {
        let policy_version = self.policy_version;
        let parsed = parse_hy2_uri(&self.uri, self.authentication_ref, self.obfuscation_ref)
            .map_err(|error| {
                let (_, body) = match policy_version {
                    Some(_) => policy_invalid(error),
                    None => invalid_error(error),
                };
                (ELARNI_STATUS_PARSE_ERROR, body)
            })?;
        let endpoint_host = parsed.endpoint.host.clone();
        let authentication = SecretMaterial {
            secret_ref: parsed.endpoint.secret_ref.clone(),
            value: parsed.authentication,
        };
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
        match self.routes {
            Routes::V1(routes) => compile_xray_config(&CompileRequest {
                endpoint: parsed.endpoint,
                authentication,
                obfuscation_password,
                routes,
                socks_port: self.socks_port,
                packet_backend: self.packet_backend,
                tun_mtu: self.tun_mtu,
                runtime: self.runtime,
            })
            .map(|config| CompiledOutbound::v1(config, endpoint_host, policy_version)),
            Routes::V2(routes) => compile_xray_config_v2_with_manifest(
                &parsed.endpoint,
                &authentication,
                obfuscation_password.as_ref(),
                &routes,
                self.socks_port,
                self.packet_backend,
                self.tun_mtu,
                &self.runtime,
            )
            .map(|compiled| CompiledOutbound::v2(compiled, endpoint_host, policy_version)),
        }
        .map_err(|error| compile_refused_for(policy_version, error))
    }
}

impl CompileOutboundRequest {
    fn from_policy(
        ObjectOnly(request): ObjectOnly<StrictCompileOutboundRequest>,
    ) -> Result<Self, Refused> {
        if !request.outbound.0.is_object() {
            return Err(policy_invalid("outbound must be a JSON object"));
        }
        let runtime = request.runtime.0;
        Ok(Self {
            outbound: request.outbound.0,
            routes: required_policy_routes(request.routes, request.routes_v2, &runtime)?,
            socks_port: request.socks_port,
            packet_backend: request.packet_backend,
            tun_mtu: request.tun_mtu,
            runtime,
            policy_version: Some(request.policy_version),
        })
    }

    fn compile(self) -> Result<CompiledOutbound, Refused> {
        let policy_version = self.policy_version;
        match &self.routes {
            Routes::V1(routes) => compile_xray_outbound_config_with_options(
                self.outbound,
                routes,
                self.socks_port,
                self.packet_backend,
                self.tun_mtu,
                &self.runtime,
            )
            .map(|(config, host)| CompiledOutbound::v1(config, host, policy_version)),
            Routes::V2(routes) => compile_xray_outbound_config_v2_with_manifest(
                self.outbound,
                routes,
                self.socks_port,
                self.packet_backend,
                self.tun_mtu,
                &self.runtime,
            )
            .map(|(compiled, host)| CompiledOutbound::v2(compiled, host, policy_version)),
        }
        .map_err(|error| compile_refused_for(policy_version, error))
    }
}

impl CompileProfileRequest {
    fn from_policy(
        ObjectOnly(request): ObjectOnly<StrictCompileProfileRequest>,
    ) -> Result<Self, Refused> {
        if !request.profile.0.is_object() {
            return Err(policy_invalid("profile must be a JSON object"));
        }
        let runtime = request.runtime.0;
        Ok(Self {
            profile: request.profile.0,
            routes: policy_routes(request.routes, request.routes_v2, &runtime)?,
            socks_port: request.socks_port,
            packet_backend: request.packet_backend,
            tun_mtu: request.tun_mtu,
            runtime,
            preferred_ip: request.preferred_ip,
            policy_version: Some(request.policy_version),
        })
    }

    /// Compiles the profile, which is taken out of the request.
    fn compile(&mut self) -> Result<CompiledProfile, Refused> {
        let profile = std::mem::take(&mut self.profile);
        let (routes, routes_v2) = self.routes();
        self.compile_with(profile, routes, routes_v2, &self.runtime, self.preferred_ip)
            .map_err(|error| compile_refused_for(self.policy_version, error))
    }

    fn routes(&self) -> (Option<&RouteModel>, Option<&RouteModelV2>) {
        match &self.routes {
            Some(Routes::V1(routes)) => (Some(routes), None),
            Some(Routes::V2(routes)) => (None, Some(routes)),
            None => (None, None),
        }
    }

    /// [profile] compiled for this request's tunnel under [routes_v2], or else [routes].
    fn compile_with(
        &self,
        profile: Value,
        routes: Option<&RouteModel>,
        routes_v2: Option<&RouteModelV2>,
        runtime: &RuntimeOptions,
        preferred_ip: Option<PreferredIp>,
    ) -> Result<CompiledProfile, CompileError> {
        match routes_v2 {
            Some(routes) => crate::profile::compile_profile_v2(
                profile,
                routes,
                self.socks_port,
                self.packet_backend,
                self.tun_mtu,
                runtime,
                preferred_ip,
            ),
            None => crate::profile::compile_profile(
                profile,
                routes,
                self.socks_port,
                self.packet_backend,
                self.tun_mtu,
                runtime,
                preferred_ip,
            ),
        }
    }

    /// What `compileProfile` answers for [result], compiled from this request.
    fn response(&self, result: &CompiledProfile) -> Value {
        let mut response = json!({
            "schemaVersion": 1, "configUtf8": String::from_utf8_lossy(&result.config),
            "endpoints": result.endpoints,
        });
        if let Some(failover) = &result.failover {
            response["failover"] = json!(failover);
        }
        // Present whenever candidates were given, so the apps tell "all stand in"
        // from a compile that does not read candidates.
        if !self.runtime.failover_candidates.is_empty() {
            response["failoverLeftOut"] = json!(result.left_out);
        }
        add_policy_fields(
            &mut response,
            self.policy_version,
            result.policy_manifest.as_ref(),
            result.budget,
            &result.dns_warnings,
        );
        response
    }
}

/// `directSources`: the payload of `compileProfile` (with "profile") or of `compileOutbound`, and
/// optional `files` (`GeoFiles`) on v1, or a versioned (`policyVersion: 1`) compile/prepared-config
/// payload with `PolicyManifest`, Strict DNS suppression, live selection state, and prepared/failed
/// member overrides on v2. Answers `{schemaVersion: 1, [policyVersion: 1], sources: [{id, certainty}]}`,
/// or what the compile operation answers when it refuses the payload.
fn direct_sources(raw: &[u8], payload: &Value) -> Result<Value, Refused> {
    const POLICY_DIRECT_SOURCES_KEYS: [&str; 11] = [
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
    ];
    if payload_requests_policy_compilation(payload)
        || has_any_key(payload, &POLICY_DIRECT_SOURCES_KEYS)
    {
        return policy_direct_sources(raw);
    }
    let error = json!({"error": "invalid direct sources payload"});
    let UniqueJsonValue(mut payload) = strict(raw, invalid(error.clone()))?;
    let outbound_error = json!({"error": "invalid outbound compile payload"});
    let Some(fields) = payload.as_object_mut() else {
        return Err(invalid(outbound_error));
    };
    let options = DirectSourcesOptions {
        files: match fields.remove("files") {
            None => crate::routing_explain::GeoFiles::default(),
            Some(files) => decode(files, error)?,
        },
        ..DirectSourcesOptions::default()
    };
    if fields.contains_key("profile") {
        let error = json!({"error": "invalid profile compile payload"});
        profile_direct_sources(decode(payload, error)?, options)
    } else {
        outbound_direct_sources(decode(payload, outbound_error)?, options)
    }
}

fn policy_direct_sources(raw: &[u8]) -> Result<Value, Refused> {
    let mut payload = policy_compile_payload(raw)?;
    if payload.contains_key("config") || payload.contains_key("configUtf8") {
        return prepared_direct_sources(raw);
    }
    let profile = payload.contains_key("profile");
    if profile && payload.contains_key("outbound") {
        return Err(policy_invalid(
            "profile and outbound are mutually exclusive",
        ));
    }
    let options = DirectSourcesOptions::take(&mut payload)?;
    let payload = Value::Object(payload);
    if profile {
        let request = serde_json::from_value(payload)
            .map_err(|_| policy_invalid("invalid profile direct sources payload"))?;
        profile_direct_sources(CompileProfileRequest::from_policy(request)?, options)
    } else {
        let request = serde_json::from_value(payload)
            .map_err(|_| policy_invalid("invalid outbound direct sources payload"))?;
        outbound_direct_sources(CompileOutboundRequest::from_policy(request)?, options)
    }
}

/// What `directSources` reads beside the config; a v1 payload names only the files.
#[derive(Default)]
struct DirectSourcesOptions {
    files: crate::routing_explain::GeoFiles,
    /// Under the Strict kill switch, or as the payload says.
    system_dns_unavailable: bool,
    live_state: Option<crate::direct_sources::DirectSourcesLiveState>,
    failed_outbounds: std::collections::BTreeSet<String>,
    unprepared_members: Vec<crate::direct_sources::UnpreparedMemberRef>,
}

impl DirectSourcesOptions {
    /// The options taken out of a policy compile [payload].
    fn take(payload: &mut serde_json::Map<String, Value>) -> Result<Self, Refused> {
        fn option<T: DeserializeOwned>(
            payload: &mut serde_json::Map<String, Value>,
            key: &str,
        ) -> Result<Option<T>, Refused> {
            payload
                .remove(key)
                .map(serde_json::from_value)
                .transpose()
                .map_err(|_| policy_invalid("invalid direct sources option"))
        }
        let files: Option<ObjectOnly<_>> = option(payload, "files")?;
        let strict_kill_switch = option(payload, "strictKillSwitch")?.unwrap_or(false);
        let system_dns_unavailable = option(payload, "systemDnsUnavailable")?.unwrap_or(false);
        Ok(Self {
            files: files.map(|files| files.0).unwrap_or_default(),
            system_dns_unavailable: strict_kill_switch || system_dns_unavailable,
            live_state: option(payload, "liveState")?,
            failed_outbounds: checked_failed_outbounds(option(payload, "failedOutbounds")?)?,
            unprepared_members: option(payload, "unpreparedMembers")?.unwrap_or_default(),
        })
    }
}

fn checked_failed_outbounds(
    failed: Option<std::collections::BTreeSet<String>>,
) -> Result<std::collections::BTreeSet<String>, Refused> {
    let failed = failed.unwrap_or_default();
    if failed.len() > crate::direct_sources::MAX_DIRECT_SOURCE_GROUPS
        || failed
            .iter()
            .any(|tag| tag.is_empty() || tag.chars().any(char::is_control))
    {
        return Err(policy_invalid("invalid failedOutbounds"));
    }
    Ok(failed)
}

/// [config] read back for `directSources`, unless its compile operation could not answer with
/// [response]: elarni_request refuses one that is too large.
fn compiled_config(response: &Value, config: &[u8]) -> Result<Value, Refused> {
    response_len(response, 0).map_err(|_| (ELARNI_STATUS_RESPONSE_TOO_LARGE, Value::Null))?;
    serde_json::from_slice(config).map_err(|_| {
        (
            ELARNI_STATUS_PANIC,
            json!({"error": "unreadable compiled config"}),
        )
    })
}

fn profile_direct_sources(
    mut request: CompileProfileRequest,
    mut options: DirectSourcesOptions,
) -> Result<Value, Refused> {
    options.system_dns_unavailable |= request.runtime.system_dns_unavailable;
    request.runtime.system_dns_unavailable = options.system_dns_unavailable;
    let mut manual_alternatives =
        crate::direct_sources::extract_profile_manual_alternatives(&request.profile);
    let result = request.compile()?;
    let config = compiled_config(&request.response(&result), &result.config)?;
    // The failover servers with a manual Direct alternative, by the tags they were compiled to.
    let servers = &request.runtime.failover_servers;
    manual_alternatives.direct_alt_tags = result
        .failover
        .iter()
        .flat_map(|failover| &failover.members)
        .filter(|member| {
            member
                .server
                .and_then(|index| servers.get(index))
                .is_some_and(|server| {
                    crate::direct_sources::profile_first_outbound_has_manual_direct_alternative(
                        &server.0,
                    )
                })
        })
        .map(|member| member.tag.clone())
        .collect();
    DirectSourcesInput {
        policy_version: request.policy_version,
        config: &config,
        prefix: &result.prefix,
        is_profile: true,
        policy_manifest: result.policy_manifest.as_ref(),
        failover: result.failover.as_ref(),
        manual_alternatives,
        verified_block_tag: None,
        compiled_from: Some(&request),
    }
    .sources(options)
}

fn outbound_direct_sources(
    mut request: CompileOutboundRequest,
    mut options: DirectSourcesOptions,
) -> Result<Value, Refused> {
    options.system_dns_unavailable |= request.runtime.system_dns_unavailable;
    request.runtime.system_dns_unavailable = options.system_dns_unavailable;
    let compiled = request.compile()?;
    let config = compiled_config(&compiled.response(), &compiled.config)?;
    DirectSourcesInput {
        policy_version: compiled.policy_version,
        config: &config,
        prefix: crate::direct_sources::OUTBOUND_PREFIX,
        is_profile: false,
        policy_manifest: compiled.policy_manifest.as_ref(),
        failover: None,
        manual_alternatives: crate::direct_sources::ManualAlternatives::default(),
        verified_block_tag: None,
        compiled_from: None,
    }
    .sources(options)
}

/// `directSources` for a config already compiled, and possibly prepared.
fn prepared_direct_sources(raw: &[u8]) -> Result<Value, Refused> {
    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase", deny_unknown_fields)]
    struct Payload {
        policy_version: u32,
        #[serde(default, deserialize_with = "crate::policy::some_non_null")]
        config: Option<UniqueJsonValue>,
        #[serde(default, deserialize_with = "crate::policy::some_non_null")]
        config_utf8: Option<String>,
        #[serde(default, deserialize_with = "crate::policy::some_non_null")]
        policy_manifest: Option<Value>,
        #[serde(default, deserialize_with = "crate::policy::some_non_null")]
        failover: Option<ProfileFailover>,
        #[serde(default, deserialize_with = "crate::policy::some_non_null")]
        prefix: Option<String>,
        #[serde(default, deserialize_with = "crate::policy::some_non_null")]
        is_profile: Option<bool>,
        #[serde(default, deserialize_with = "crate::policy::some_non_null")]
        files: Option<ObjectOnly<crate::routing_explain::GeoFiles>>,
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
    let refused = policy_invalid("invalid prepared direct sources payload");
    let ObjectOnly(request): ObjectOnly<Payload> = strict(raw, refused)?;
    let (config, config_bytes): (Value, Option<Vec<u8>>) =
        match (request.config, request.config_utf8) {
            (Some(UniqueJsonValue(config)), None) if config.is_object() => (config, None),
            (None, Some(text)) => {
                let UniqueJsonValue(config) = serde_json::from_str(&text)
                    .map_err(|_| policy_invalid("invalid configUtf8 payload"))?;
                if !config.is_object() {
                    return Err(policy_invalid("configUtf8 must decode to a JSON object"));
                }
                (config, Some(text.into_bytes()))
            }
            _ => return Err(policy_invalid("config or configUtf8 object is required")),
        };
    crate::direct_sources::validate_prepared_config(&config).map_err(policy_invalid)?;
    let manifest = request
        .policy_manifest
        .map(|manifest| decode_policy_manifest(&manifest, &config, config_bytes.as_deref()))
        .transpose()?;
    let prefix = request
        .prefix
        .unwrap_or_else(|| crate::direct_sources::OUTBOUND_PREFIX.to_owned());
    if prefix.is_empty() || prefix.len() > 64 || prefix.chars().any(char::is_control) {
        return Err(policy_invalid("invalid prefix"));
    }
    let failed_outbounds = checked_failed_outbounds(request.failed_outbounds)?;
    let block_tag = crate::direct_sources::effective_block_tag(&config, manifest.as_ref());
    let manual_alternatives = crate::direct_sources::extract_manual_group_specs(
        &request.manual_groups.unwrap_or_default(),
        &config,
        &prefix,
        manifest.as_ref(),
        Some(block_tag),
    )
    .map_err(policy_invalid)?;
    DirectSourcesInput {
        policy_version: Some(request.policy_version),
        config: &config,
        prefix: &prefix,
        is_profile: request.is_profile.unwrap_or(false),
        policy_manifest: manifest.as_ref(),
        failover: request.failover.as_ref(),
        manual_alternatives,
        verified_block_tag: Some(block_tag),
        compiled_from: None,
    }
    .sources(DirectSourcesOptions {
        files: request.files.map(|files| files.0).unwrap_or_default(),
        system_dns_unavailable: request.strict_kill_switch.unwrap_or(false)
            || request.system_dns_unavailable.unwrap_or(false),
        live_state: request.live_state,
        failed_outbounds,
        unprepared_members: request.unprepared_members.unwrap_or_default(),
    })
}

/// A config `directSources` looks through, and what is known of its tags.
struct DirectSourcesInput<'a> {
    policy_version: Option<u32>,
    config: &'a Value,
    prefix: &'a str,
    is_profile: bool,
    policy_manifest: Option<&'a PolicyManifest>,
    failover: Option<&'a ProfileFailover>,
    manual_alternatives: crate::direct_sources::ManualAlternatives,
    verified_block_tag: Option<Option<&'a str>>,
    /// The request [config] was compiled from, for its failover candidates.
    compiled_from: Option<&'a CompileProfileRequest>,
}

impl DirectSourcesInput<'_> {
    fn sources(self, options: DirectSourcesOptions) -> Result<Value, Refused> {
        let unprepared_members = crate::direct_sources::validate_unprepared_members(
            &options.unprepared_members,
            self.policy_manifest,
        )
        .map_err(policy_invalid)?;
        if let Some(live) = &options.live_state {
            live.validate(self.policy_manifest, self.config)
                .map_err(policy_invalid)?;
        }
        let lists =
            crate::routing_explain::ProfileLists::open(&crate::geodata::GEODATA, &options.files);
        let context = crate::direct_sources::DirectSourcesContext {
            policy_manifest: self.policy_manifest,
            failover: self.failover,
            live_state: options.live_state.as_ref(),
            system_dns_unavailable: options.system_dns_unavailable,
            failed_outbounds: options.failed_outbounds,
            unprepared_members,
            manual_alternatives: self.manual_alternatives,
            verified_block_tag: self.verified_block_tag,
        };
        let mut found = crate::direct_sources::collect_direct_sources_with_context(
            self.config,
            self.prefix,
            self.is_profile,
            &lists,
            &context,
        );
        if let (Some(request), Some(failover)) = (self.compiled_from, self.failover) {
            merge_admitted_candidate_manual_sources(
                &mut found,
                self.config,
                failover,
                request,
                &lists,
                &context,
            );
        }
        let mut response = json!({"schemaVersion": 1, "sources": found.json()});
        if let Some(version) = self.policy_version {
            response["policyVersion"] = json!(version);
        }
        Ok(response)
    }
}

/// Evaluates admitted Recovery failover candidates that declare provider `elarniGroups` by
/// compiling and analyzing each live candidate's own standalone tunnel (matching `profile.rs`
/// `stand_in` compilation), preserving exact routing reachability, shadowing, loopback traversal,
/// and `Source` provenance without collapsing unreachable rules onto the failover member tag.
fn merge_admitted_candidate_manual_sources(
    found: &mut crate::direct_sources::Sources,
    config: &Value,
    failover: &ProfileFailover,
    request: &CompileProfileRequest,
    lists: &crate::routing_explain::ProfileLists,
    primary_context: &crate::direct_sources::DirectSourcesContext<'_>,
) {
    if request.runtime.failover_candidates.is_empty() {
        return;
    }
    let mut own_runtime = request.runtime.clone();
    own_runtime.failover_servers.clear();
    own_runtime.failover_candidates.clear();
    own_runtime.failover_budget = None;
    let mut v1_own_runtime = own_runtime.clone();
    v1_own_runtime.policy_routing = None;

    for member in &failover.members {
        let Some(candidate) = member
            .candidate
            .and_then(|index| request.runtime.failover_candidates.get(index))
        else {
            continue;
        };
        if !crate::direct_sources::profile_has_manual_groups(&candidate.server)
            || !crate::direct_sources::recovery_candidate_is_live(
                config,
                &member.tag,
                member.set.as_deref(),
                primary_context,
            )
        {
            continue;
        }
        let (routes, routes_v2) = if candidate.same_routes {
            request.routes()
        } else {
            (candidate.routes.as_ref(), candidate.routes_v2.as_ref())
        };
        let runtime = if candidate.same_routes || routes_v2.is_some() {
            &own_runtime
        } else {
            &v1_own_runtime
        };
        let Ok(result) = request.compile_with(
            candidate.server.clone(),
            routes,
            routes_v2,
            runtime,
            candidate.preferred_ip,
        ) else {
            continue;
        };
        let Ok(candidate_config) = serde_json::from_slice::<Value>(&result.config) else {
            continue;
        };
        // The primary's live groups and unprepared members, where the candidate has the same slots.
        let manifest = result.policy_manifest.as_ref();
        let has_slot = |group: u32, member: Option<u32>| {
            manifest
                .and_then(|manifest| manifest.group_by_slot(group))
                .is_some_and(|group| {
                    member.is_none_or(|member| (member as usize) < group.members.len())
                })
        };
        let live_state =
            primary_context
                .live_state
                .map(|live| crate::direct_sources::DirectSourcesLiveState {
                    groups: live
                        .groups
                        .iter()
                        .filter(|group| has_slot(group.slot, group.active_member))
                        .cloned()
                        .collect(),
                    active_rule_set: None,
                    recovery_state_unknown: live.recovery_state_unknown,
                });
        let context = crate::direct_sources::DirectSourcesContext {
            policy_manifest: manifest,
            failover: None,
            live_state: live_state.as_ref(),
            system_dns_unavailable: primary_context.system_dns_unavailable,
            failed_outbounds: primary_context.failed_outbounds.clone(),
            unprepared_members: primary_context
                .unprepared_members
                .iter()
                .copied()
                .filter(|&(group, member)| has_slot(group, Some(member)))
                .collect(),
            manual_alternatives: crate::direct_sources::extract_profile_manual_alternatives(
                &candidate.server,
            ),
            verified_block_tag: None,
        };
        let sources = crate::direct_sources::collect_direct_sources_with_context(
            &candidate_config,
            &result.prefix,
            true,
            lists,
            &context,
        );
        found.merge_capped(&sources, crate::direct_sources::Certainty::Possible);
    }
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
fn routing_draft(payload: Value) -> Result<ExecuteBody, Refused> {
    use crate::routing_draft::Draft;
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
                before_policy: Option<crate::policy::RoutingPolicy>,
                #[serde(default)]
                after_policy: Option<crate::policy::RoutingPolicy>,
                #[serde(default)]
                offset: Option<usize>,
                #[serde(default)]
                limit: Option<usize>,
            }
            let request: Payload = decode(payload, error)?;
            let before = Draft {
                profile: &request.before,
                policy: request.before_policy.as_ref(),
            };
            let after = Draft {
                profile: &request.after,
                policy: request.after_policy.as_ref(),
            };
            if let Some(limit) = request.limit {
                explained(crate::routing_draft::describe_changes_paged(
                    before,
                    after,
                    request.offset.unwrap_or(0),
                    limit,
                ))
            } else {
                explained(crate::routing_draft::describe_changes(before, after))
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
                #[serde(default)]
                before_policy: Option<crate::policy::RoutingPolicy>,
                #[serde(default)]
                after_policy: Option<crate::policy::RoutingPolicy>,
                change_id: String,
            }
            let request: Payload = decode(payload, error)?;
            let before = Draft {
                profile: &request.before,
                policy: request.before_policy.as_ref(),
            };
            let after = Draft {
                profile: &request.after,
                policy: request.after_policy.as_ref(),
            };
            match crate::routing_draft::undo_change(before, after, &request.change_id) {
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
