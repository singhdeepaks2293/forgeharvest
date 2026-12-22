//! ForgeReplica credential broker client (plan v1.8 §8, consumer side).
//!
//! Flow: `POST {FORGEREPLICA_API}/api/credentials/lease` with an
//! adapter/operator bearer token returns an *opaque* lease reference plus a
//! per-identity Unix `redeem_socket` — never plaintext. The lease is then
//! redeemed over that local socket with length-prefixed JSON
//! (u32 big-endian length + JSON body, both directions; request
//! `{lease,identity,device,operation}`, response `{secret,username}` or
//! `{error}`). Plaintext exists only in this process's memory (inside
//! [`crate::Lease`], zeroized on drop) and in the device auth exchange:
//! it is never logged, stored, returned over REST, or put in an error.
//! Device transport stays direct from Harvest to the device endpoint;
//! ForgeReplica never proxies it. Every mismatch (scope, identity, socket
//! binding, replay/expiry/revocation reported by the core, plaintext in a
//! REST response) fails closed with no fallback to another credential.

use serde_json::{json, Value};
use std::io::{Read, Write};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::time::Duration;

/// Closed operation enum (§8); a lease for one never redeems for another.
pub const OPERATIONS: [&str; 4] = ["ssh-auth", "snmp-v2c", "snmp-v3", "enable-auth"];
const MAX_REDEEM_BYTES: usize = 65_536;
const IO_TIMEOUT: Duration = Duration::from_secs(5);
/// Local lease lifetime stamped on the redeemed credential (matches the
/// existing env-vault collect lease); the core enforces its own virtual
/// TTL + wall cap at redemption, single-use.
const LOCAL_TTL_SECS: i64 = 300;

#[derive(Clone)]
pub struct BrokerConfig {
    pub api: String,
    adapter_token: String,
    pub identity: Option<String>,
}
impl std::fmt::Debug for BrokerConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "BrokerConfig(api={} identity={:?} adapter_token=<redacted>)",
               self.api, self.identity)
    }
}

impl BrokerConfig {
    /// Config from env, with optional CLI overrides for the non-secret
    /// parts. The adapter token is env-only (`FORGEREPLICA_ADAPTER_TOKEN`,
    /// falling back to `FORGEREPLICA_TOKEN`) so it never appears in argv.
    /// Missing API/token fails closed; there is no default lab target.
    pub fn from_env(api_override: Option<&str>, identity_override: Option<&str>)
        -> Result<Self, String>
    {
        let api = api_override.map(|s| s.to_string())
            .or_else(|| std::env::var("FORGEREPLICA_API").ok())
            .filter(|s| !s.trim().is_empty())
            .ok_or("forgereplica: FORGEREPLICA_API not set (or --forgereplica-api), fail closed")?;
        let adapter_token = std::env::var("FORGEREPLICA_ADAPTER_TOKEN")
            .or_else(|_| std::env::var("FORGEREPLICA_TOKEN"))
            .ok().filter(|s| !s.is_empty())
            .ok_or("forgereplica: FORGEREPLICA_ADAPTER_TOKEN not set, fail closed")?;
        let identity = identity_override.map(|s| s.to_string())
            .or_else(|| std::env::var("FORGEREPLICA_IDENTITY").ok())
            .filter(|s| !s.trim().is_empty());
        Self::new(api, adapter_token, identity)
    }

    pub fn new(api: String, adapter_token: String, identity: Option<String>)
        -> Result<Self, String>
    {
        let api = validate_api(&api)?;
        if adapter_token.is_empty() {
            return Err("forgereplica: adapter token empty, fail closed".into());
        }
        if let Some(id) = &identity {
            validate_identity(id)?;
        }
        Ok(Self { api, adapter_token, identity })
    }
}

/// Bearer token must not cross the wire in clear: https anywhere, or
/// plain http only to loopback (the co-located lab shape; the redeem
/// socket is local-only anyway). No userinfo/query/fragment.
fn validate_api(api: &str) -> Result<String, String> {
    let api = api.trim().trim_end_matches('/');
    let (scheme, rest) = api.split_once("://")
        .ok_or("forgereplica: FORGEREPLICA_API must be http(s)://host[:port]")?;
    if rest.contains(['@', '?', '#']) || rest.is_empty() {
        return Err("forgereplica: FORGEREPLICA_API must not carry userinfo/query/fragment".into());
    }
    let host = rest.split('/').next().unwrap_or("");
    let host = host.strip_prefix('[')
        .and_then(|h| h.split(']').next())
        .unwrap_or_else(|| host.rsplit_once(':').map(|(h, _)| h).unwrap_or(host));
    let loopback = matches!(host, "127.0.0.1" | "localhost" | "::1")
        || host.starts_with("127.");
    match scheme {
        "https" => Ok(api.to_string()),
        "http" if loopback => Ok(api.to_string()),
        "http" => Err("forgereplica: http API only to loopback (bearer token); use https or a tunnel, fail closed".into()),
        _ => Err("forgereplica: FORGEREPLICA_API scheme must be http or https".into()),
    }
}

fn validate_identity(id: &str) -> Result<(), String> {
    if id.is_empty() || id.len() > 128
        || !id.chars().all(|c| c.is_ascii_alphanumeric() || "-_.@".contains(c))
    {
        return Err("forgereplica: invalid identity".into());
    }
    Ok(())
}

fn validate_device(device: &str) -> Result<(), String> {
    if device.is_empty() || device.len() > 128
        || !device.chars().all(|c| c.is_ascii_alphanumeric() || "-_".contains(c))
    {
        return Err(format!("forgereplica: invalid device id {device:?}"));
    }
    if device == "unknown1" {
        // Pre-auth identification only: no credential_ref, not lease-able,
        // no credential spray (§8/test-identities).
        return Err("forgereplica: unknown1 is pre-auth only, not lease-able".into());
    }
    Ok(())
}

/// `forgereplica:<device>` credential ref → device id.
pub fn parse_ref(cred_ref: &str) -> Option<Result<String, String>> {
    cred_ref.strip_prefix("forgereplica:")
        .map(|d| validate_device(d).map(|_| d.to_string()))
}
pub fn is_forgereplica_ref(cred_ref: &str) -> bool {
    cred_ref.starts_with("forgereplica:")
}

/// A redeemed credential: the secret lives only inside `lease`
/// (zeroized on drop); `username` is broker-supplied metadata.
pub struct BrokerCredential {
    pub lease: crate::Lease,
    pub username: Option<String>,
    pub device: String,
    pub operation: String,
}
impl std::fmt::Debug for BrokerCredential {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "BrokerCredential(device={} operation={} username={:?} secret=<redacted>)",
               self.device, self.operation, self.username)
    }
}

fn http_agent() -> ureq::Agent {
    static ONCE: std::sync::Once = std::sync::Once::new();
    ONCE.call_once(|| {
        let _ = rustls::crypto::ring::default_provider().install_default();
    });
    ureq::Agent::config_builder()
        .timeout_global(Some(IO_TIMEOUT))
        .http_status_as_error(false)
        .max_redirects(0)
        .build().into()
}

fn zeroize(buf: &mut [u8]) {
    for b in buf.iter_mut() { *b = 0; }
}

/// Lease (REST, opaque reference only) + redeem (local Unix socket).
/// Fail-closed on every scope/identity/socket mismatch; error strings
/// never contain the secret or the adapter token, and server error
/// bodies are not echoed (status/denial only).
pub fn broker_lease(cfg: &BrokerConfig, device: &str, operation: &str, now_unix: i64)
    -> Result<BrokerCredential, String>
{
    validate_device(device)?;
    if !OPERATIONS.contains(&operation) {
        return Err(format!("forgereplica: unknown operation {operation:?} (closed enum)"));
    }
    let protocol = if operation.starts_with("snmp") { "snmp" } else { "ssh" };
    let body = json!({"device": device, "protocol": protocol,
                      "operation": operation, "ttl_virtual": 600}).to_string();
    let mut resp = http_agent()
        .post(&format!("{}/api/credentials/lease", cfg.api))
        .header("content-type", "application/json")
        .header("accept", "application/json")
        .header("authorization", &format!("Bearer {}", cfg.adapter_token))
        .send(body.as_str())
        .map_err(|_| "forgereplica: lease request failed (unreachable/timeout), fail closed".to_string())?;
    let status = resp.status().as_u16();
    let text = resp.body_mut().read_to_string()
        .map_err(|_| "forgereplica: lease response unreadable, fail closed".to_string())?;
    if !(200..300).contains(&status) {
        // Do not echo the body: denial reason classes (unknown device,
        // forbidden role) are for the core's audit log, not our logs.
        return Err(format!("forgereplica: lease denied HTTP {status} device={device} operation={operation}, fail closed"));
    }
    let v: Value = serde_json::from_str(&text)
        .map_err(|_| "forgereplica: lease response not JSON, fail closed".to_string())?;
    if v.get("secret").is_some() || v.get("password").is_some() {
        // Plaintext over REST is a protocol violation (§8): refuse to use
        // or log it, even if the rest of the response looks valid.
        return Err("forgereplica: lease response carried plaintext over REST, refused".into());
    }
    let lease_ref = v["lease"].as_str().filter(|s| !s.is_empty())
        .ok_or("forgereplica: lease response missing opaque reference, fail closed")?;
    if v["device"].as_str() != Some(device) || v["operation"].as_str() != Some(operation) {
        return Err("forgereplica: lease scope mismatch (device/operation), fail closed".into());
    }
    let acting = v["acting_identity"].as_str().filter(|s| !s.is_empty())
        .ok_or("forgereplica: lease response missing acting_identity, fail closed")?;
    validate_identity(acting)?;
    if let Some(want) = &cfg.identity {
        if want != acting {
            return Err("forgereplica: lease acting_identity does not match configured identity, fail closed".into());
        }
    }
    let socket = v["redeem_socket"].as_str().filter(|s| !s.is_empty())
        .ok_or("forgereplica: lease response missing redeem_socket, fail closed")?;
    // Per-identity socket binding is pre-provisioned, never caller-asserted:
    // the socket must be the acting identity's own redeem socket.
    let sock_path = Path::new(socket);
    let expected_name = format!("redeem-{acting}.sock");
    if !sock_path.is_absolute()
        || sock_path.file_name().and_then(|n| n.to_str()) != Some(expected_name.as_str())
    {
        return Err("forgereplica: redeem_socket is not the acting identity's socket, fail closed".into());
    }
    let (secret, username) = redeem(sock_path, lease_ref, acting, device, operation)?;
    Ok(BrokerCredential {
        lease: crate::lease_from_secret(
            format!("forgereplica:{device}"), secret, now_unix + LOCAL_TTL_SECS),
        username,
        device: device.to_string(),
        operation: operation.to_string(),
    })
}

/// Length-prefixed JSON over the per-identity Unix socket:
/// u32 BE length + JSON, request and response (exact core protocol).
fn redeem(socket: &Path, lease_ref: &str, identity: &str, device: &str, operation: &str)
    -> Result<(String, Option<String>), String>
{
    let mut stream = UnixStream::connect(socket)
        .map_err(|_| "forgereplica: redeem socket unreachable, fail closed".to_string())?;
    let _ = stream.set_read_timeout(Some(IO_TIMEOUT));
    let _ = stream.set_write_timeout(Some(IO_TIMEOUT));
    let req = json!({"lease": lease_ref, "identity": identity,
                     "device": device, "operation": operation}).to_string();
    stream.write_all(&(req.len() as u32).to_be_bytes())
        .and_then(|_| stream.write_all(req.as_bytes()))
        .map_err(|_| "forgereplica: redeem write failed, fail closed".to_string())?;
    let mut lenb = [0u8; 4];
    stream.read_exact(&mut lenb)
        .map_err(|_| "forgereplica: redeem response truncated, fail closed".to_string())?;
    let len = u32::from_be_bytes(lenb) as usize;
    if len == 0 || len > MAX_REDEEM_BYTES {
        return Err("forgereplica: redeem response length out of bounds, fail closed".into());
    }
    let mut buf = vec![0u8; len];
    if stream.read_exact(&mut buf).is_err() {
        zeroize(&mut buf);
        return Err("forgereplica: redeem response truncated, fail closed".into());
    }
    let mut v: Value = match serde_json::from_slice(&buf) {
        Ok(v) => v,
        Err(_) => {
            zeroize(&mut buf);
            return Err("forgereplica: redeem response not JSON, fail closed".into());
        }
    };
    zeroize(&mut buf);
    if v.get("error").is_some() {
        // Replay / scope mismatch / expiry / revocation / stale epoch all
        // land here. Server text is not echoed into our logs/errors.
        return Err(format!(
            "forgereplica: redeem denied device={device} operation={operation} (replay/scope/expiry/revoked), fail closed"));
    }
    let secret = v["secret"].as_str().filter(|s| !s.is_empty()).map(|s| s.to_string());
    // Scrub the parsed copy; the returned String is the only plaintext,
    // moved straight into crate::Lease by the caller.
    if let Some(obj) = v.as_object_mut() {
        if let Some(Value::String(s)) = obj.get_mut("secret") {
            zeroize(unsafe { s.as_bytes_mut() });
            s.clear();
        }
    }
    let secret = secret
        .ok_or("forgereplica: redeem response missing secret, fail closed")?;
    let username = v["username"].as_str().filter(|s| !s.is_empty())
        .map(|s| s.to_string());
    Ok((secret, username))
}

/// Single credential-resolution path for collect: `forgereplica:<device>`
/// goes through the broker; anything else keeps the existing env-vault
/// path (`env:VAR`) unchanged. No cross-fallback either way.
pub fn resolve_credential(
    cred_ref: &str,
    operation: &str,
    api_override: Option<&str>,
    identity_override: Option<&str>,
    now_unix: i64,
) -> Result<BrokerCredential, String> {
    match parse_ref(cred_ref) {
        Some(Ok(device)) => {
            let cfg = BrokerConfig::from_env(api_override, identity_override)?;
            broker_lease(&cfg, &device, operation, now_unix)
        }
        Some(Err(e)) => Err(e),
        None => {
            let lease = crate::m2::env_lease(cred_ref, now_unix, LOCAL_TTL_SECS)?;
            Ok(BrokerCredential {
                lease, username: None,
                device: String::new(), operation: operation.to_string(),
            })
        }
    }
}
