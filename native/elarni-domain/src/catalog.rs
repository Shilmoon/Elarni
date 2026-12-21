//! Server identity of the same configurations consumed by the compiler.
use serde::Serialize;
use serde_json::{Value, json};

/// Display metadata is not server identity, nor are the top-level profile keys the compiler
/// drops (a provider "meta" may change on every fetch). Everything below the profile root
/// remains significant (including group names, credentials and bind addresses).
pub fn identity(mut config: Value) -> Value {
    if let Some(root) = config.as_object_mut() {
        root.remove("name");
        root.remove("remarks");
        // Only a profile: a bare outbound's own fields sit at its root.
        if root.contains_key("outbounds") {
            root.retain(|key, _| !crate::profile::ignored_top_level_key(key));
        }
    }
    config
}

pub fn node_identity(config: Value) -> Value {
    let mut config = identity(config);
    if config.get("protocol").is_some() {
        config = json!({"outbounds": [config]});
    }
    if let Some(groups) = config.get_mut("elarniGroups").and_then(Value::as_array_mut) {
        for group in groups {
            if let Some(group) = group.as_object_mut()
                && group.get("type").and_then(Value::as_str) == Some("select")
            {
                group.remove("selected");
            }
        }
    }
    if config.as_object().is_some_and(|root| root.len() == 1)
        && let Some(members) = config.get_mut("outbounds").and_then(Value::as_array_mut)
        && members.len() == 1
        && let Some(member) = members[0].as_object_mut()
    {
        // A wrapped bare outbound keeps its display metadata on the member.
        for field in ["tag", "name", "remarks"] {
            member.remove(field);
        }
    }
    config
}

/// Gates and validates provider-local `elarniGroups` on a catalog node config under the trusted
/// F7 capability (`0` = select-only default; `1` = allow supported `fallback`/`url-test` DTOs).
pub fn validate_node_policy_groups(
    config: &Value,
    policy_group_import_version: u32,
) -> Result<Vec<crate::profile::ImportedPolicyGroup>, crate::compiler::CompileError> {
    crate::profile::validate_elarni_groups(config, policy_group_import_version)
}

/// Validates provider-local `elarniGroups` under `policy_group_import_version` before computing
/// canonical [`node_identity`].
pub fn validated_node_identity(
    config: Value,
    policy_group_import_version: u32,
) -> Result<Value, crate::compiler::CompileError> {
    validate_node_policy_groups(&config, policy_group_import_version)?;
    Ok(node_identity(config))
}

/// The REALITY values a panel such as 3x-ui picks anew on each fetch.
const ROTATED_REALITY_FIELDS: [&str; 3] = ["shortId", "serverName", "spiderX"];

/// [`node_identity`] without the REALITY values a panel rotates per fetch, wherever a stream's
/// REALITY settings appear. A refresh that changed them together with the remark matches the
/// server by this identity; address, port, credentials, public key and transport still count.
pub fn stable_node_identity(config: Value) -> Value {
    let mut config = node_identity(config);
    forget_rotated_reality(&mut config);
    config
}

/// Effective server identity for policy digests: like [`node_identity`], but preserves static
/// `elarniGroups[].selected` choices so a selection-only endpoint/credential switch changes both
/// policy identity digests while legacy [`node_identity`] / [`stable_node_identity`] keep their
/// exact pairing semantics for `subscription::merge`.
fn effective_node_identity(config: Value) -> Value {
    let mut config = identity(config);
    if config.get("protocol").is_some() {
        config = json!({"outbounds": [config]});
    }
    if config.as_object().is_some_and(|root| root.len() == 1)
        && let Some(members) = config.get_mut("outbounds").and_then(Value::as_array_mut)
        && members.len() == 1
        && let Some(member) = members[0].as_object_mut()
    {
        for field in ["tag", "name", "remarks"] {
            member.remove(field);
        }
    }
    config
}

/// Secret-free lowercase hex SHA-256 digest of canonical effective server identity (including
/// static `elarniGroups[].selected` choices).
pub fn node_identity_digest(config: &Value) -> String {
    sha256_hex(
        effective_node_identity(config.clone())
            .to_string()
            .as_bytes(),
    )
}

/// Secret-free lowercase hex SHA-256 digest of canonical effective stable server identity
/// (excluding rotated REALITY fields, while still incorporating static `elarniGroups[].selected`).
pub fn stable_node_identity_digest(config: &Value) -> String {
    let mut effective = effective_node_identity(config.clone());
    forget_rotated_reality(&mut effective);
    sha256_hex(effective.to_string().as_bytes())
}

/// What the routing policy needs to know about a server, none of it secret: whether a rule may name
/// it, and the digests that recognize it after a refresh.
#[derive(Clone, Debug, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PolicyNodeFacts {
    pub eligibility: crate::policy::NodeEligibility,
    pub identity_digest: String,
    pub stable_identity_digest: String,
}

pub fn policy_node_facts(format: &str, config: &Value) -> PolicyNodeFacts {
    PolicyNodeFacts {
        eligibility: match crate::subscription::normalized_format(format) {
            "xrayProfile" => crate::compiler::policy_target_eligibility(config),
            _ => crate::policy::NodeEligibility::Ineligible,
        },
        identity_digest: node_identity_digest(config),
        stable_identity_digest: stable_node_identity_digest(config),
    }
}

/// Whether `digest` is a valid 64-character lowercase hexadecimal SHA-256 digest.
pub fn is_valid_identity_digest(digest: &str) -> bool {
    digest.len() == 64
        && digest
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

const SHA256_INIT: [u32; 8] = [
    0x6a09_e667,
    0xbb67_ae85,
    0x3c6e_f372,
    0xa54f_f53a,
    0x510e_527f,
    0x9b05_688c,
    0x1f83_d9ab,
    0x5be0_cd19,
];

const SHA256_K: [u32; 64] = [
    0x428a_2f98,
    0x7137_4491,
    0xb5c0_fbcf,
    0xe9b5_dba5,
    0x3956_c25b,
    0x59f1_11f1,
    0x923f_82a4,
    0xab1c_5ed5,
    0xd807_aa98,
    0x1283_5b01,
    0x2431_85be,
    0x550c_7dc3,
    0x72be_5d74,
    0x80de_b1fe,
    0x9bdc_06a7,
    0xc19b_f174,
    0xe49b_69c1,
    0xefbe_4786,
    0x0fc1_9dc6,
    0x240c_a1cc,
    0x2de9_2c6f,
    0x4a74_84aa,
    0x5cb0_a9dc,
    0x76f9_88da,
    0x983e_5152,
    0xa831_c66d,
    0xb003_27c8,
    0xbf59_7fc7,
    0xc6e0_0bf3,
    0xd5a7_9147,
    0x06ca_6351,
    0x1429_2967,
    0x27b7_0a85,
    0x2e1b_2138,
    0x4d2c_6dfc,
    0x5338_0d13,
    0x650a_7354,
    0x766a_0abb,
    0x81c2_c92e,
    0x9272_2c85,
    0xa2bf_e8a1,
    0xa81a_664b,
    0xc24b_8b70,
    0xc76c_51a3,
    0xd192_e819,
    0xd699_0624,
    0xf40e_3585,
    0x106a_a070,
    0x19a4_c116,
    0x1e37_6c08,
    0x2748_774c,
    0x34b0_bcb5,
    0x391c_0cb3,
    0x4ed8_aa4a,
    0x5b9c_ca4f,
    0x682e_6ff3,
    0x748f_82ee,
    0x78a5_636f,
    0x84c8_7814,
    0x8cc7_0208,
    0x90be_fffa,
    0xa450_6ceb,
    0xbef9_a3f7,
    0xc671_78f2,
];

/// Streaming FIPS 180-4 SHA-256 hasher reusing the crate's pure-Rust compression function.
pub(crate) struct Sha256Hasher {
    state: [u32; 8],
    pending: [u8; 64],
    pending_len: usize,
    total_bytes: u64,
}

impl Sha256Hasher {
    pub(crate) const fn new() -> Self {
        Self {
            state: SHA256_INIT,
            pending: [0u8; 64],
            pending_len: 0,
            total_bytes: 0,
        }
    }

    pub(crate) fn update(&mut self, mut bytes: &[u8]) {
        self.total_bytes = self.total_bytes.wrapping_add(bytes.len() as u64);
        if self.pending_len > 0 {
            let take = (64 - self.pending_len).min(bytes.len());
            self.pending[self.pending_len..self.pending_len + take].copy_from_slice(&bytes[..take]);
            self.pending_len += take;
            bytes = &bytes[take..];
            if self.pending_len == 64 {
                compress_sha256(&mut self.state, &self.pending);
                self.pending_len = 0;
            }
        }
        let (blocks, rem) = bytes.as_chunks::<64>();
        for block in blocks {
            compress_sha256(&mut self.state, block);
        }
        if !rem.is_empty() {
            self.pending[..rem.len()].copy_from_slice(rem);
            self.pending_len = rem.len();
        }
    }

    pub(crate) fn finish_bytes(mut self) -> [u8; 32] {
        let bit_len = self.total_bytes.wrapping_mul(8);
        let mut tail = [0u8; 128];
        tail[..self.pending_len].copy_from_slice(&self.pending[..self.pending_len]);
        tail[self.pending_len] = 0x80;
        let total = if self.pending_len < 56 { 64 } else { 128 };
        tail[total - 8..total].copy_from_slice(&bit_len.to_be_bytes());
        for block in tail[..total].as_chunks::<64>().0 {
            compress_sha256(&mut self.state, block);
        }
        let mut digest = [0u8; 32];
        for (chunk, word) in digest.as_chunks_mut::<4>().0.iter_mut().zip(self.state) {
            *chunk = word.to_be_bytes();
        }
        digest
    }

    pub(crate) fn finish_hex(self) -> String {
        let digest = self.finish_bytes();
        let mut out = String::with_capacity(64);
        for byte in digest {
            use std::fmt::Write;
            let _ = write!(&mut out, "{byte:02x}");
        }
        out
    }
}

/// FIPS 180-4 SHA-256 returning a 64-character lowercase hex digest.
pub(crate) fn sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256Hasher::new();
    hasher.update(bytes);
    hasher.finish_hex()
}

fn compress_sha256(state: &mut [u32; 8], block: &[u8; 64]) {
    let mut w = [0u32; 64];
    for (i, word) in block.as_chunks::<4>().0.iter().enumerate() {
        w[i] = u32::from_be_bytes(*word);
    }
    for i in 16..64 {
        let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
        let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16]
            .wrapping_add(s0)
            .wrapping_add(w[i - 7])
            .wrapping_add(s1);
    }
    let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = *state;
    for i in 0..64 {
        let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
        let ch = (e & f) ^ ((!e) & g);
        let temp1 = h
            .wrapping_add(s1)
            .wrapping_add(ch)
            .wrapping_add(SHA256_K[i])
            .wrapping_add(w[i]);
        let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
        let maj = (a & b) ^ (a & c) ^ (b & c);
        let temp2 = s0.wrapping_add(maj);
        h = g;
        g = f;
        f = e;
        e = d.wrapping_add(temp1);
        d = c;
        c = b;
        b = a;
        a = temp1.wrapping_add(temp2);
    }
    for (slot, delta) in state.iter_mut().zip([a, b, c, d, e, f, g, h]) {
        *slot = slot.wrapping_add(delta);
    }
}

fn forget_rotated_reality(value: &mut Value) {
    match value {
        Value::Object(object) => {
            if let Some(Value::Object(reality)) = object.get_mut("realitySettings") {
                for field in ROTATED_REALITY_FIELDS {
                    reality.remove(field);
                }
            }
            object.values_mut().for_each(forget_rotated_reality);
        }
        Value::Array(items) => items.iter_mut().for_each(forget_rotated_reality),
        _ => {}
    }
}

/// A stored REALITY shortId or serverName outlives a fetch that rotates it only this long after
/// the node's last good connect: a value the panel retired then fails every connect, and the
/// first refresh past the window takes the fetched one.
pub const KEEP_ROTATED_SECONDS: f64 = 86400.0;

/// Panels such as 3x-ui send one of a REALITY server's valid shortIds and serverNames at random
/// on each fetch. A refreshed config that differs from the stored one only there (display
/// metadata aside) keeps the stored values, so the refresh leaves the running tunnel alone,
/// while the node connected within `KEEP_ROTATED_SECONDS`; otherwise `config` returns as it came.
pub fn keep_short_ids(
    previous: &Value,
    config: Value,
    last_success_at: Option<f64>,
    now: f64,
) -> Value {
    if !last_success_at.is_some_and(|at| now - at < KEEP_ROTATED_SECONDS) {
        return config;
    }
    let mut kept = config.clone();
    adopt_short_ids(&mut kept, previous);
    if identity(kept.clone()) == identity(previous.clone()) {
        kept
    } else {
        config
    }
}

fn adopt_short_ids(config: &mut Value, previous: &Value) {
    match (config, previous) {
        (Value::Object(config), Value::Object(previous)) => {
            for (key, value) in config.iter_mut() {
                if let Some(old) = previous.get(key) {
                    adopt_short_ids(value, old);
                }
            }
            if let (Some(Value::Object(reality)), Some(Value::Object(old))) = (
                config.get_mut("realitySettings"),
                previous.get("realitySettings"),
            ) {
                for field in ["shortId", "serverName"] {
                    match old.get(field) {
                        Some(value) => reality.insert(field.into(), value.clone()),
                        None => reality.remove(field),
                    };
                }
            }
        }
        (Value::Array(config), Value::Array(previous)) => {
            for (value, old) in config.iter_mut().zip(previous) {
                adopt_short_ids(value, old);
            }
        }
        _ => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_refresh_that_only_rotates_the_reality_short_id_keeps_the_stored_one() {
        let keep = |previous: &Value, config: Value| {
            keep_short_ids(previous, config, Some(1_000.0), 1_060.0)
        };
        // As a 3x-ui JSON subscription sends it.
        let server = |short_id: &str| {
            json!({"remarks":"NL","outbounds":[
                {"tag":"proxy","protocol":"vless","settings":{"vnext":[{"address":"nl.example.com","port":443,
                    "users":[{"id":"00000000-0000-4000-8000-000000000001","encryption":"none"}]}]},
                 "streamSettings":{"network":"tcp","security":"reality","realitySettings":{
                    "serverName":"example.com","publicKey":"key-1","shortId":short_id,"fingerprint":"chrome"}}},
                {"tag":"direct","protocol":"freedom"}]})
        };
        let stored = server("0a1b");
        assert_eq!(keep(&stored, server("c2d3")), stored);
        // Display metadata follows the provider; the shortId stays.
        let mut renamed = server("c2d3");
        renamed["remarks"] = json!("NL 2 GB left");
        let mut expected = stored.clone();
        expected["remarks"] = json!("NL 2 GB left");
        assert_eq!(keep(&stored, renamed), expected);
        let mut bare = server("");
        bare["outbounds"][0]["streamSettings"]["realitySettings"]
            .as_object_mut()
            .unwrap()
            .remove("shortId");
        assert_eq!(keep(&bare, server("c2d3")), bare);
        // 3x-ui also picks one of the server's serverNames at random.
        let mut sni = server("c2d3");
        sni["outbounds"][0]["streamSettings"]["realitySettings"]["serverName"] =
            json!("www.example.com");
        assert_eq!(keep(&stored, sni.clone()), stored);
        // A node that hasn't connected within the window takes the fetched values, so a
        // shortId the panel retired doesn't stay forever.
        assert_eq!(keep_short_ids(&stored, sni.clone(), None, 1_060.0), sni);
        assert_eq!(
            keep_short_ids(
                &stored,
                sni.clone(),
                Some(1_000.0),
                1_000.0 + KEEP_ROTATED_SECONDS
            ),
            sni
        );
        // Any other change takes the new values, shortId included.
        for (pointer, value) in [
            (
                "/outbounds/0/settings/vnext/0/address",
                json!("de.example.com"),
            ),
            ("/outbounds/0/settings/vnext/0/port", json!(8443)),
            (
                "/outbounds/0/settings/vnext/0/users/0/id",
                json!("00000000-0000-4000-8000-000000000002"),
            ),
            (
                "/outbounds/0/streamSettings/realitySettings/publicKey",
                json!("key-2"),
            ),
            (
                "/outbounds/0/streamSettings/realitySettings/fingerprint",
                json!("firefox"),
            ),
        ] {
            let mut changed = server("c2d3");
            *changed.pointer_mut(pointer).unwrap() = value;
            assert_eq!(keep(&stored, changed.clone()), changed, "{pointer}");
        }
    }

    // 3x-ui picks a REALITY server's shortId and serverName at random per fetch and puts the
    // traffic left into the remark: the stable identity still names the same server.
    #[test]
    fn stable_identity_leaves_out_only_the_reality_values_a_panel_rotates() {
        let server = |short_id: &str, server_name: &str, spider_x: &str| {
            json!({"remarks":"DE-1-9.52GB","outbounds":[
                {"tag":"proxy","protocol":"vless","settings":{"vnext":[{"address":"de.example.com","port":443,
                    "users":[{"id":"00000000-0000-4000-8000-000000000001","encryption":"none","flow":"xtls-rprx-vision"}]}]},
                 "streamSettings":{"network":"tcp","security":"reality","realitySettings":{
                    "serverName":server_name,"publicKey":"key-1","shortId":short_id,"spiderX":spider_x,
                    "fingerprint":"chrome"}}},
                {"tag":"direct","protocol":"freedom"}]})
        };
        let stored = server("0a1b", "www.example.com", "/");
        let mut rotated = server("c2d3", "cdn.example.org", "/a");
        rotated["remarks"] = json!("DE-1-9.47GB");
        assert_eq!(
            stable_node_identity(stored.clone()),
            stable_node_identity(rotated.clone())
        );
        // The exact identity still tells them apart.
        assert_ne!(node_identity(stored.clone()), node_identity(rotated));
        // A missing value is the same as a rotated one.
        let mut bare = stored.clone();
        bare["outbounds"][0]["streamSettings"]["realitySettings"] = json!({
            "publicKey":"key-1","fingerprint":"chrome"});
        assert_eq!(
            stable_node_identity(bare),
            stable_node_identity(stored.clone())
        );
        // Everything else still names another server.
        for (pointer, value) in [
            (
                "/outbounds/0/settings/vnext/0/address",
                json!("nl.example.com"),
            ),
            ("/outbounds/0/settings/vnext/0/port", json!(8443)),
            (
                "/outbounds/0/settings/vnext/0/users/0/id",
                json!("00000000-0000-4000-8000-000000000002"),
            ),
            ("/outbounds/0/settings/vnext/0/users/0/flow", json!("")),
            (
                "/outbounds/0/streamSettings/realitySettings/publicKey",
                json!("key-2"),
            ),
            (
                "/outbounds/0/streamSettings/realitySettings/fingerprint",
                json!("firefox"),
            ),
            ("/outbounds/0/streamSettings/network", json!("xhttp")),
            ("/outbounds/1/protocol", json!("blackhole")),
        ] {
            let mut changed = stored.clone();
            *changed.pointer_mut(pointer).unwrap() = value;
            assert_ne!(
                stable_node_identity(changed),
                stable_node_identity(stored.clone()),
                "{pointer}"
            );
        }
        // A field of that name elsewhere is not a REALITY value.
        let mut tls = stored.clone();
        tls["outbounds"][0]["streamSettings"] = json!({"security":"tls",
            "tlsSettings":{"serverName":"www.example.com"}});
        let mut other_tls = tls.clone();
        other_tls["outbounds"][0]["streamSettings"]["tlsSettings"]["serverName"] =
            json!("cdn.example.org");
        assert_ne!(stable_node_identity(tls), stable_node_identity(other_tls));
    }

    #[test]
    fn stable_identity_covers_bare_wrapped_and_nested_reality_settings() {
        let outbound = |short_id: &str, server_name: &str| {
            json!({"tag":"DE-1","protocol":"vless","settings":{"address":"de.example.com","port":443,
                "id":"00000000-0000-4000-8000-000000000001","encryption":"none"},
             "streamSettings":{"network":"xhttp","security":"reality","realitySettings":{
                "serverName":server_name,"publicKey":"key-1","shortId":short_id},
                "xhttpSettings":{"extra":{"downloadSettings":{"address":"dl.example.com","port":443,
                    "network":"xhttp","security":"reality","realitySettings":{
                        "serverName":server_name,"publicKey":"key-2","shortId":short_id}}}}}})
        };
        let bare = outbound("0a1b", "www.example.com");
        let wrapped =
            json!({"remarks":"Renamed","outbounds":[outbound("c2d3", "cdn.example.org")]});
        assert_eq!(
            stable_node_identity(bare.clone()),
            stable_node_identity(wrapped)
        );
        // The download side's own REALITY key still counts.
        let mut other_key = bare.clone();
        other_key["streamSettings"]["xhttpSettings"]["extra"]["downloadSettings"]["realitySettings"]
            ["publicKey"] = json!("key-3");
        assert_ne!(stable_node_identity(bare), stable_node_identity(other_key));
    }

    #[test]
    fn identity_preserves_nested_semantics_and_ignores_only_display_metadata() {
        assert_eq!(
            identity(json!({"name":"A","outbounds":[]})),
            identity(json!({"remarks":"B","outbounds":[]}))
        );
        assert_ne!(
            identity(json!({"groups":[{"name":"A"}]})),
            identity(json!({"groups":[{"name":"B"}]}))
        );
        assert_ne!(
            identity(json!({"sendThrough":"a"})),
            identity(json!({"sendThrough":"b"}))
        );
    }

    // compile_profile drops top-level keys Xray ignores, so a provider "meta" that changes on
    // every fetch must not make the same server look new.
    #[test]
    fn identity_ignores_top_level_keys_the_compiler_drops() {
        let server = |meta: &str, address: &str| {
            json!({"remarks":"NL","meta":{"updated":meta},"version":{"min":meta},"outbounds":[
                {"tag":"proxy","protocol":"vless","settings":{"address":address,"port":443,
                    "id":"00000000-0000-4000-8000-000000000001","encryption":"none"}}]})
        };
        assert_eq!(
            identity(server("1", "a.example.com")),
            identity(server("2", "a.example.com"))
        );
        assert_eq!(
            node_identity(server("1", "a.example.com")),
            node_identity(server("2", "a.example.com"))
        );
        assert_ne!(
            identity(server("1", "a.example.com")),
            identity(server("1", "b.example.com"))
        );
        // Group choices and keys Xray reads still count.
        for (key, value) in [
            ("elarniGroups", json!([{"name":"PROXY"}])),
            ("policy", json!({"levels":{}})),
            ("Policy", json!({})),
        ] {
            let mut changed = server("1", "a.example.com");
            changed[key] = value;
            assert_ne!(
                identity(changed),
                identity(server("1", "a.example.com")),
                "{key}"
            );
        }
    }

    #[test]
    fn stable_matching_tolerates_single_outbound_wrapping_and_preserves_binding() {
        let outbound = json!({"tag":"display","protocol":"vless","settings":{"id":"secret"}});
        assert_eq!(
            node_identity(outbound.clone()),
            node_identity(json!({"remarks":"Renamed","outbounds":[outbound.clone()]}))
        );
        let mut rebound = outbound.clone();
        rebound["sendThrough"] = json!("192.0.2.1");
        assert_ne!(node_identity(outbound), node_identity(rebound));
    }

    // The importer wraps a bare outbound and keeps its remarks as the name.
    #[test]
    fn renaming_a_wrapped_single_outbound_keeps_its_identity() {
        let named =
            |name: &str| json!({"remarks":name,"protocol":"vless","settings":{"id":"secret"}});
        assert_eq!(
            node_identity(json!({"outbounds":[named("Server A")]})),
            node_identity(json!({"outbounds":[named("Server B")]}))
        );
        assert_eq!(
            node_identity(named("Server A")),
            node_identity(json!({"outbounds":[named("Server A")]}))
        );
    }

    #[test]
    fn sha256_matches_fips_180_4_test_vectors() {
        assert_eq!(
            sha256_hex(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(
            sha256_hex(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"),
            "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
        );
        assert_eq!(
            sha256_hex("a".repeat(64).as_bytes()),
            "ffe054fe7ae0cb6dc65c3af9b61d5209f439851db43d0ba5997337df154668eb"
        );
    }

    #[test]
    fn identity_digests_are_secret_free_and_follow_canonical_identity_rules() {
        let server = |remarks: &str, short_id: &str, secret: &str| {
            json!({
                "remarks": remarks,
                "outbounds": [{
                    "tag": "proxy",
                    "protocol": "vless",
                    "settings": {"vnext": [{
                        "address": "edge.example.invalid",
                        "port": 443,
                        "users": [{"id": secret, "encryption": "none"}]
                    }]},
                    "streamSettings": {
                        "network": "tcp",
                        "security": "reality",
                        "realitySettings": {
                            "serverName": "cdn.example.invalid",
                            "publicKey": "pub-key-1",
                            "shortId": short_id,
                            "fingerprint": "chrome"
                        }
                    }
                }]
            })
        };
        let base = server("DE 1", "0a1b", "secret-uuid-sentinel");
        let renamed = server("DE Renamed", "0a1b", "secret-uuid-sentinel");
        let rotated = server("DE Rotated", "c2d3", "secret-uuid-sentinel");
        let changed = server("DE 1", "0a1b", "other-uuid-sentinel");

        let d_base = node_identity_digest(&base);
        let s_base = stable_node_identity_digest(&base);
        assert!(is_valid_identity_digest(&d_base));
        assert!(is_valid_identity_digest(&s_base));
        assert!(!d_base.contains("secret-uuid-sentinel"));
        assert!(!d_base.contains("edge.example.invalid"));
        assert!(!s_base.contains("secret-uuid-sentinel"));

        assert_eq!(d_base, node_identity_digest(&renamed));
        assert_eq!(s_base, stable_node_identity_digest(&renamed));
        assert_ne!(d_base, node_identity_digest(&rotated));
        assert_eq!(s_base, stable_node_identity_digest(&rotated));
        assert_ne!(d_base, node_identity_digest(&changed));
        assert_ne!(s_base, stable_node_identity_digest(&changed));

        assert!(!is_valid_identity_digest("short"));
        assert!(!is_valid_identity_digest(&d_base.to_uppercase()));
        assert!(!is_valid_identity_digest(&format!("{}z", &d_base[..63])));
    }

    #[test]
    fn policy_identity_digests_incorporate_static_group_selections_while_preserving_legacy_identity()
     {
        let grouped = |remarks: &str, selected: &str, short_id: &str| {
            json!({
                "remarks": remarks,
                "elarniGroups": [{"name": "auto", "type": "select", "options": ["a", "b"], "selected": selected}],
                "outbounds": [
                    {"tag": "auto", "protocol": "blackhole"},
                    {"tag": "a", "protocol": "vless",
                     "settings": {"vnext": [{"address": "a.example.invalid", "port": 443, "users": [{"id": "u-a", "encryption": "none"}]}]},
                     "streamSettings": {"network": "tcp", "security": "reality",
                         "realitySettings": {"serverName": "s1.example", "publicKey": "pk-a", "shortId": short_id, "fingerprint": "chrome"}}},
                    {"tag": "b", "protocol": "vless",
                     "settings": {"vnext": [{"address": "b.example.invalid", "port": 443, "users": [{"id": "u-b", "encryption": "none"}]}]},
                     "streamSettings": {"network": "tcp", "security": "tls"}}
                ]
            })
        };
        let sel_a = grouped("Auto", "a", "0a1b");
        let sel_a_renamed = grouped("Auto Renamed", "a", "0a1b");
        let sel_a_rotated = grouped("Auto", "a", "c2d3");
        let sel_b = grouped("Auto", "b", "0a1b");

        // Legacy pairing identities still strip elarniGroups[].selected.
        assert_eq!(node_identity(sel_a.clone()), node_identity(sel_b.clone()));
        assert_eq!(
            stable_node_identity(sel_a.clone()),
            stable_node_identity(sel_b.clone())
        );

        // Policy identity digests incorporate static group selections so selection-only endpoint
        // switches alter both exact and stable digests.
        assert_ne!(node_identity_digest(&sel_a), node_identity_digest(&sel_b));
        assert_ne!(
            stable_node_identity_digest(&sel_a),
            stable_node_identity_digest(&sel_b)
        );
        // Remarks still do not affect digests; REALITY rotation with unchanged selection keeps stable digest.
        assert_eq!(
            node_identity_digest(&sel_a),
            node_identity_digest(&sel_a_renamed)
        );
        assert_ne!(
            node_identity_digest(&sel_a),
            node_identity_digest(&sel_a_rotated)
        );
        assert_eq!(
            stable_node_identity_digest(&sel_a),
            stable_node_identity_digest(&sel_a_rotated)
        );
    }
}
