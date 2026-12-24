//! M6: Molecule OIDC relying party (SSO). ES256 only.
//!
//! Contract (env, values never logged/stored in DB):
//!   MOLECULE_OIDC_ISSUER        e.g. http://192.168.1.18:30880 (or https)
//!   MOLECULE_OIDC_CLIENT_ID     default "forgeharvest"
//!   MOLECULE_OIDC_CLIENT_SECRET confidential-client secret (env only)
//!   MOLECULE_OIDC_REDIRECT_URI  e.g. http://127.0.0.1:8790/auth/oidc/callback
//! Configured only when issuer + secret + redirect URI are all set; when
//! unset the OIDC routes answer 503 and break-glass local token auth is
//! the only path. A local `admin`/`admin` token account migrates to
//! the `breakglass-admin` identity (see `load_users` in main.rs) so a
//! Molecule OIDC `admin` shadow user never collides with it.
//!
//! Flow: authorization-code + PKCE S256 + state + nonce. id_token and API
//! Bearer JWTs are verified against the issuer JWKS (discovery document),
//! ES256 signature, iss, aud (client id), exp/nbf/iat with 60s skew, and
//! nonce on the callback. Role claim (`role` string, or highest mapped
//! entry of `roles` array) maps admin->admin, l3->operator,
//! operator->operator, viewer->viewer; anything else is denied (403).
//! Shadow users (sub-keyed, no password/token) + server-side sessions
//! live in SQLite; role is re-applied on every login/Bearer verify. A
//! privilege *downgrade* revokes all live sessions for the subject
//! immediately (the fresh login that detected it mints a new session
//! at the lower role), and a sync that finds the subject unmapped or
//! disabled revokes live sessions and marks the shadow disabled — a
//! stale admin session never survives its 12h TTL after Molecule has
//! taken the role away. Session use also re-checks the shadow row:
//! disabled, unmapped, or role-mismatched sessions are deleted.
use crate::*;
use rusqlite::{params, Connection};
use serde_json::{json, Value};
use std::sync::Mutex;
use std::time::Duration;

pub const SKEW_SECS: i64 = 60;
pub const PENDING_TTL_SECS: i64 = 600;
pub const SESSION_TTL_SECS: i64 = 12 * 3600;
pub const SESSION_COOKIE: &str = "fh_session";

#[derive(Clone)]
pub struct OidcConfig {
    pub issuer: String, // no trailing slash
    pub client_id: String,
    client_secret: String,
    pub redirect_uri: String,
}
impl std::fmt::Debug for OidcConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "OidcConfig(issuer={} client_id={} secret=[REDACTED])",
               self.issuer, self.client_id)
    }
}
impl OidcConfig {
    pub fn new(issuer: &str, client_id: &str, client_secret: String,
               redirect_uri: &str) -> Option<Self> {
        let issuer = issuer.trim().trim_end_matches('/').to_string();
        let redirect_uri = redirect_uri.trim().to_string();
        if issuer.is_empty() || client_secret.is_empty() || redirect_uri.is_empty()
            || !(issuer.starts_with("http://") || issuer.starts_with("https://")) {
            return None;
        }
        Some(Self { issuer,
            client_id: if client_id.trim().is_empty() { "forgeharvest".into() }
                       else { client_id.trim().into() },
            client_secret, redirect_uri })
    }
    pub fn from_env() -> Option<Self> {
        Self::new(&std::env::var("MOLECULE_OIDC_ISSUER").unwrap_or_default(),
                  &std::env::var("MOLECULE_OIDC_CLIENT_ID")
                      .unwrap_or_else(|_| "forgeharvest".into()),
                  std::env::var("MOLECULE_OIDC_CLIENT_SECRET").unwrap_or_default(),
                  &std::env::var("MOLECULE_OIDC_REDIRECT_URI").unwrap_or_default())
    }
    pub fn secure_cookie(&self) -> bool { self.redirect_uri.starts_with("https://") }
}

#[derive(Clone, Debug)]
pub struct Claims {
    pub sub: String,
    pub name: String,
    pub raw_role: String,
    pub role: String, // mapped Harvest role: admin|operator|viewer
}

/// Molecule role -> Harvest role. l3 is net-full in Molecule but not
/// identity-admin, so it maps to operator (collect/confirm/handoff),
/// not admin (consumers/settings/repin/raw). Unmapped roles are denied.
pub fn map_role(raw: &str) -> Option<&'static str> {
    match raw {
        "admin" => Some("admin"),
        "l3" | "operator" => Some("operator"),
        "viewer" => Some("viewer"),
        _ => None,
    }
}
/// Prefix for "signature valid but subject no longer entitled"
/// (unmapped role / disabled account). Callers that have a DB handle
/// must revoke the subject's live sessions when they see this —
/// see `verify_jwt_sync`.
pub const UNENTITLED_PREFIX: &str = "forbidden: unentitled:";
fn claims_disabled(p: &Value) -> bool {
    p["disabled"].as_bool() == Some(true)
        || p["enabled"].as_bool() == Some(false)
        || p["active"].as_bool() == Some(false)
        || matches!(p["status"].as_str(),
                    Some("disabled" | "inactive" | "suspended"))
}
fn role_from_claims(p: &Value) -> Result<(String, &'static str), String> {
    if claims_disabled(p) {
        return Err(format!("{UNENTITLED_PREFIX} account disabled"));
    }
    if let Some(r) = p["role"].as_str() {
        return map_role(r).map(|m| (r.to_string(), m))
            .ok_or_else(|| format!("{UNENTITLED_PREFIX} role {r} not mapped for ForgeHarvest"));
    }
    if let Some(arr) = p["roles"].as_array() {
        // highest mapped privilege wins
        for want in ["admin", "l3", "operator", "viewer"] {
            if arr.iter().any(|v| v.as_str() == Some(want)) {
                return Ok((want.into(), map_role(want).unwrap()));
            }
        }
        return Err(format!("{UNENTITLED_PREFIX} no mapped role in roles claim"));
    }
    Err(format!("{UNENTITLED_PREFIX} id_token has no role claim"))
}

// ---------- small encoders (no extra deps) ----------
pub fn b64url_encode(bytes: &[u8]) -> String {
    const T: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::new();
    for ch in bytes.chunks(3) {
        let n = ((ch[0] as u32) << 16)
            | ((*ch.get(1).unwrap_or(&0) as u32) << 8)
            | (*ch.get(2).unwrap_or(&0) as u32);
        out.push(T[(n >> 18) as usize & 63] as char);
        out.push(T[(n >> 12) as usize & 63] as char);
        if ch.len() > 1 { out.push(T[(n >> 6) as usize & 63] as char); }
        if ch.len() > 2 { out.push(T[n as usize & 63] as char); }
    }
    out
}
pub fn b64url_decode(s: &str) -> Result<Vec<u8>, String> {
    let val = |c: u8| -> Result<u32, String> {
        match c {
            b'A'..=b'Z' => Ok((c - b'A') as u32),
            b'a'..=b'z' => Ok((c - b'a' + 26) as u32),
            b'0'..=b'9' => Ok((c - b'0' + 52) as u32),
            b'-' => Ok(62), b'_' => Ok(63),
            _ => Err("bad base64url".into()),
        }
    };
    let s = s.trim_end_matches('=');
    if s.len() % 4 == 1 { return Err("bad base64url length".into()); }
    let mut out = Vec::new();
    for ch in s.as_bytes().chunks(4) {
        let mut n: u32 = 0;
        for (i, c) in ch.iter().enumerate() { n |= val(*c)? << (18 - 6 * i); }
        out.push((n >> 16) as u8);
        if ch.len() > 2 { out.push((n >> 8) as u8); }
        if ch.len() > 3 { out.push(n as u8); }
    }
    Ok(out)
}
pub fn url_encode(s: &str) -> String {
    let mut out = String::new();
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' =>
                out.push(b as char),
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}
pub fn url_decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'+' => { out.push(b' '); i += 1; }
            b'%' if i + 2 < b.len() => {
                let h = std::str::from_utf8(&b[i + 1..i + 3]).unwrap_or("");
                match u8::from_str_radix(h, 16) {
                    Ok(v) => { out.push(v); i += 3; }
                    Err(_) => { out.push(b[i]); i += 1; }
                }
            }
            c => { out.push(c); i += 1; }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}
fn random_hex(bytes: usize) -> Result<String, String> {
    use std::io::Read;
    let mut buf = vec![0u8; bytes];
    std::fs::File::open("/dev/urandom")
        .and_then(|mut f| f.read_exact(&mut buf))
        .map_err(|_| "no /dev/urandom (Linux only)".to_string())?;
    Ok(hex::encode(buf))
}

// ---------- discovery + JWKS (cached, refresh on unknown kid) ----------
struct Cached { issuer: String, fetched_unix: i64, discovery: Value, jwks: Value }
static CACHE: Mutex<Option<Cached>> = Mutex::new(None);
const CACHE_TTL_SECS: i64 = 300;

fn http_agent() -> ureq::Agent {
    // ring crypto provider (ureq rustls-no-provider; avoids aws-lc/cmake)
    static ONCE: std::sync::Once = std::sync::Once::new();
    ONCE.call_once(|| {
        let _ = rustls::crypto::ring::default_provider().install_default();
    });
    ureq::Agent::config_builder()
        .timeout_global(Some(Duration::from_secs(5)))
        .http_status_as_error(false)
        .max_redirects(0)
        .build().into()
}
fn http_get_json(url: &str) -> Result<Value, String> {
    let mut resp = http_agent().get(url)
        .header("accept", "application/json").call()
        .map_err(|e| format!("issuer fetch failed: {e}"))?;
    let code = resp.status().as_u16();
    let text = resp.body_mut().read_to_string()
        .map_err(|_| "issuer response unreadable".to_string())?;
    if !(200..300).contains(&code) {
        return Err(format!("issuer returned HTTP {code} for discovery/jwks"));
    }
    serde_json::from_str(&text).map_err(|_| "issuer returned non-JSON".to_string())
}
fn fetch_discovery_jwks(cfg: &OidcConfig) -> Result<(Value, Value), String> {
    let discovery = http_get_json(
        &format!("{}/.well-known/openid-configuration", cfg.issuer))?;
    let iss = discovery["issuer"].as_str().unwrap_or("")
        .trim_end_matches('/');
    if iss != cfg.issuer {
        return Err(format!("discovery issuer mismatch: {iss}"));
    }
    for k in ["authorization_endpoint", "token_endpoint", "jwks_uri"] {
        if discovery[k].as_str().unwrap_or("").is_empty() {
            return Err(format!("discovery missing {k}"));
        }
    }
    let jwks = http_get_json(discovery["jwks_uri"].as_str().unwrap())?;
    Ok((discovery, jwks))
}
fn discovery_jwks(cfg: &OidcConfig, now: i64, force: bool)
    -> Result<(Value, Value), String> {
    {
        let cache = CACHE.lock().unwrap();
        if !force {
            if let Some(c) = cache.as_ref() {
                if c.issuer == cfg.issuer && now - c.fetched_unix < CACHE_TTL_SECS {
                    return Ok((c.discovery.clone(), c.jwks.clone()));
                }
            }
        }
    }
    let (discovery, jwks) = fetch_discovery_jwks(cfg)?;
    *CACHE.lock().unwrap() = Some(Cached { issuer: cfg.issuer.clone(),
        fetched_unix: now, discovery: discovery.clone(), jwks: jwks.clone() });
    Ok((discovery, jwks))
}

// ---------- JWT verification (ES256) ----------
fn jwk_point(jwks: &Value, kid: Option<&str>) -> Option<Vec<u8>> {
    let keys = jwks["keys"].as_array()?;
    let key = match kid {
        Some(k) => keys.iter().find(|j| j["kid"].as_str() == Some(k))?,
        None if keys.len() == 1 => &keys[0],
        None => return None,
    };
    if key["kty"].as_str() != Some("EC") || key["crv"].as_str() != Some("P-256") {
        return None;
    }
    let x = b64url_decode(key["x"].as_str()?).ok()?;
    let y = b64url_decode(key["y"].as_str()?).ok()?;
    if x.len() != 32 || y.len() != 32 { return None; }
    let mut point = vec![0x04u8];
    point.extend_from_slice(&x);
    point.extend_from_slice(&y);
    Some(point)
}

/// Verify an ES256 JWT (id_token or API access token) against issuer JWKS.
/// Checks signature, iss, aud=client_id, exp/nbf/iat (60s skew), and
/// nonce when `expected_nonce` is given (callback). Role must map.
pub fn verify_jwt(cfg: &OidcConfig, token: &str,
                  expected_nonce: Option<&str>, now: i64) -> Result<Claims, String> {
    verify_jwt_inner(cfg, token, expected_nonce, now).map_err(|(e, _)| e)
}

/// Verify + entitlement sync: on an unentitled subject (unmapped role
/// / disabled account, signature otherwise valid) the subject's live
/// sessions are revoked and the shadow marked disabled *before* the
/// error returns, so a Molecule downgrade to unmapped/disabled lands
/// immediately instead of at the 12h session expiry.
pub fn verify_jwt_sync(c: &Connection, cfg: &OidcConfig, token: &str,
                       expected_nonce: Option<&str>, now: i64)
    -> Result<Claims, String>
{
    match verify_jwt_inner(cfg, token, expected_nonce, now) {
        Ok(claims) => Ok(claims),
        Err((e, Some((sub, name)))) if e.starts_with(UNENTITLED_PREFIX) => {
            revoke_subject(c, &sub, &name, now);
            Err(e)
        }
        Err((e, _)) => Err(e),
    }
}

/// Inner verify: failures after signature/iss/aud/exp/nonce checks
/// carry the verified (sub, name) so unentitled subjects can be
/// revoked; earlier failures carry None (identity not established).
fn verify_jwt_inner(cfg: &OidcConfig, token: &str,
                    expected_nonce: Option<&str>, now: i64)
    -> Result<Claims, (String, Option<(String, String)>)>
{
    let mut identity: Option<(String, String)> = None;
    let result = (|| -> Result<Claims, String> {
    let parts: Vec<&str> = token.split('.').collect();
    if parts.len() != 3 { return Err("malformed JWT".into()); }
    let header: Value = serde_json::from_slice(&b64url_decode(parts[0])?)
        .map_err(|_| "bad JWT header".to_string())?;
    if header["alg"].as_str() != Some("ES256") {
        return Err(format!("JWT alg {:?} rejected: ES256 only", header["alg"]));
    }
    let kid = header["kid"].as_str();
    let sig = b64url_decode(parts[2])?;
    if sig.len() != 64 { return Err("ES256 signature must be 64 bytes (r||s)".into()); }
    let signing_input = format!("{}.{}", parts[0], parts[1]);
    let mut verified = false;
    for force in [false, true] { // second pass: JWKS refresh (key rotation)
        let (_, jwks) = discovery_jwks(cfg, now, force)?;
        if let Some(point) = jwk_point(&jwks, kid) {
            let key = ring::signature::UnparsedPublicKey::new(
                &ring::signature::ECDSA_P256_SHA256_FIXED, &point);
            verified = key.verify(signing_input.as_bytes(), &sig).is_ok();
            break;
        }
        if kid.is_none() { break; }
    }
    if !verified { return Err("JWT signature verification failed".into()); }

    let p: Value = serde_json::from_slice(&b64url_decode(parts[1])?)
        .map_err(|_| "bad JWT payload".to_string())?;
    let iss = p["iss"].as_str().unwrap_or("").trim_end_matches('/');
    if iss != cfg.issuer { return Err(format!("JWT iss mismatch: {iss}")); }
    let aud_ok = match &p["aud"] {
        Value::String(a) => a == &cfg.client_id,
        Value::Array(a) => a.iter().any(|v| v.as_str() == Some(&cfg.client_id)),
        _ => false,
    };
    if !aud_ok { return Err("JWT aud mismatch (expected client id)".into()); }
    if let Some(azp) = p["azp"].as_str() {
        if azp != cfg.client_id { return Err("JWT azp mismatch".into()); }
    }
    let exp = p["exp"].as_i64().ok_or("JWT exp missing")?;
    if now > exp + SKEW_SECS { return Err("JWT expired".into()); }
    if let Some(nbf) = p["nbf"].as_i64() {
        if nbf > now + SKEW_SECS { return Err("JWT not yet valid (nbf)".into()); }
    }
    if let Some(iat) = p["iat"].as_i64() {
        if iat > now + SKEW_SECS { return Err("JWT iat in future".into()); }
    }
    if let Some(want) = expected_nonce {
        if p["nonce"].as_str() != Some(want) {
            return Err("JWT nonce mismatch".into());
        }
    }
    let sub = p["sub"].as_str().filter(|s| !s.is_empty())
        .ok_or("JWT sub missing")?.to_string();
    let name = ["preferred_username", "name", "email"].iter()
        .find_map(|k| p[*k].as_str().filter(|s| !s.is_empty()))
        .unwrap_or(&sub).chars()
        .filter(|c| !c.is_control()).take(128).collect::<String>();
    // Identity is established (signature/iss/aud/exp/nonce passed):
    // an entitlement failure from here must be able to revoke this
    // subject's live sessions.
    identity = Some((sub.clone(), name.clone()));
    let (raw_role, role) = role_from_claims(&p)?;
    Ok(Claims { sub, name, raw_role, role: role.into() })
    })();
    result.map_err(|e| (e, identity))
}

// ---------- shadow users + sessions (SQLite) ----------
pub fn ensure_tables(c: &Connection) {
    let _ = c.execute_batch(
        "CREATE TABLE IF NOT EXISTS oidc_users(sub TEXT PRIMARY KEY,name TEXT,
           raw_role TEXT,role TEXT,created_unix INTEGER,updated_unix INTEGER,
           last_login_unix INTEGER,disabled INTEGER DEFAULT 0);
         CREATE TABLE IF NOT EXISTS oidc_sessions(token_hash TEXT PRIMARY KEY,
           sub TEXT,name TEXT,role TEXT,created_unix INTEGER,expires_unix INTEGER);
         CREATE TABLE IF NOT EXISTS oidc_pending(state_hash TEXT PRIMARY KEY,
           nonce TEXT,code_verifier TEXT,created_unix INTEGER,expires_unix INTEGER);");
    // Pre-existing DBs: add the disabled flag (ignore "duplicate column").
    let _ = c.execute(
        "ALTER TABLE oidc_users ADD COLUMN disabled INTEGER DEFAULT 0", []);
}
fn role_rank(role: &str) -> i64 {
    match role { "admin" => 3, "operator" => 2, "viewer" => 1, _ => 0 }
}
/// Delete every live session for a subject. Returns rows removed.
pub fn revoke_sessions(c: &Connection, sub: &str) -> usize {
    ensure_tables(c);
    c.execute("DELETE FROM oidc_sessions WHERE sub=?1", params![sub])
        .unwrap_or(0)
}
/// Subject is no longer entitled (unmapped role / disabled): revoke
/// live sessions immediately and mark the shadow disabled so session
/// use and future syncs see it. A later entitled login clears the
/// flag via upsert_shadow.
pub fn revoke_subject(c: &Connection, sub: &str, name: &str, now: i64) {
    ensure_tables(c);
    revoke_sessions(c, sub);
    let _ = c.execute(
        "INSERT INTO oidc_users(sub,name,raw_role,role,created_unix,
           updated_unix,last_login_unix,disabled)
         VALUES(?1,?2,'','',?3,?3,0,1)
         ON CONFLICT(sub) DO UPDATE SET disabled=1,updated_unix=?3",
        params![sub, name, now]);
}

/// Create/refresh the shadow user (no password, no token) and re-apply
/// the mapped role. A privilege downgrade (or re-entitlement after a
/// disabled period at a lower role) revokes all live sessions for the
/// sub immediately — the login/Bearer sync that detected it proceeds
/// at the new role, but no pre-downgrade session survives. Same-role
/// and upgrade syncs refresh live session name/role in place.
pub fn upsert_shadow(c: &Connection, claims: &Claims, now: i64) -> Result<(), String> {
    ensure_tables(c);
    let prior: Option<(String, i64)> = c.query_row(
        "SELECT role,COALESCE(disabled,0) FROM oidc_users WHERE sub=?1",
        params![claims.sub],
        |r| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?))).ok();
    c.execute("INSERT INTO oidc_users(sub,name,raw_role,role,created_unix,
                 updated_unix,last_login_unix,disabled)
               VALUES(?1,?2,?3,?4,?5,?5,?5,0)
               ON CONFLICT(sub) DO UPDATE SET name=?2,raw_role=?3,role=?4,
               updated_unix=?5,last_login_unix=?5,disabled=0",
        params![claims.sub, claims.name, claims.raw_role, claims.role, now])
        .map_err(|e| e.to_string())?;
    let downgraded = prior.as_ref().map(|(old, _)| {
        role_rank(&claims.role) < role_rank(old)
    }).unwrap_or(false);
    if downgraded {
        revoke_sessions(c, &claims.sub);
    } else {
        c.execute("UPDATE oidc_sessions SET role=?2,name=?3 WHERE sub=?1",
            params![claims.sub, claims.role, claims.name])
            .map_err(|e| e.to_string())?;
    }
    Ok(())
}
pub fn shadow_user(c: &Connection, sub: &str) -> Option<Value> {
    ensure_tables(c);
    c.query_row("SELECT sub,name,raw_role,role,COALESCE(disabled,0) \
                 FROM oidc_users WHERE sub=?1",
        params![sub], |r| Ok(json!({"sub": r.get::<_, String>(0)?,
            "name": r.get::<_, String>(1)?, "raw_role": r.get::<_, String>(2)?,
            "role": r.get::<_, String>(3)?,
            "disabled": r.get::<_, i64>(4)? != 0,
            "password": Value::Null,
            "kind": "oidc-shadow"}))).ok()
}
fn create_session(c: &Connection, claims: &Claims, now: i64) -> Result<String, String> {
    let token = random_hex(32)?;
    c.execute("INSERT INTO oidc_sessions VALUES(?1,?2,?3,?4,?5,?6)",
        params![sha256_hex(token.as_bytes()), claims.sub, claims.name,
                claims.role, now, now + SESSION_TTL_SECS])
        .map_err(|e| e.to_string())?;
    Ok(token)
}
/// Resolve a session cookie token to (name, role, sub). Hash at rest only.
pub fn session_user(c: &Connection, token: &str, now: i64)
    -> Option<(String, String, String)> {
    if token.is_empty() { return None; }
    ensure_tables(c);
    let hash = sha256_hex(token.as_bytes());
    let row = c.query_row(
        "SELECT name,role,sub,expires_unix FROM oidc_sessions WHERE token_hash=?1",
        params![hash], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?,
                                r.get::<_, String>(2)?, r.get::<_, i64>(3)?))).ok()?;
    if row.3 <= now {
        let _ = c.execute("DELETE FROM oidc_sessions WHERE token_hash=?1",
                          params![hash]);
        return None;
    }
    // Re-check entitlement at use time, not only at login: a shadow
    // marked disabled, left with an unmapped role, or downgraded
    // below the session's role kills the session on the spot instead
    // of riding out the 12h TTL. (A missing shadow row means the
    // session predates the shadow store shape — also fail closed.)
    let shadow: Option<(String, i64)> = c.query_row(
        "SELECT role,COALESCE(disabled,0) FROM oidc_users WHERE sub=?1",
        params![row.2],
        |r| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?))).ok();
    let entitled = match &shadow {
        Some((role, disabled)) => *disabled == 0
            && role_rank(role) > 0 && role == &row.1,
        None => false,
    };
    if !entitled {
        let _ = c.execute("DELETE FROM oidc_sessions WHERE token_hash=?1",
                          params![hash]);
        return None;
    }
    Some((row.0, row.1, row.2))
}
pub fn delete_session(c: &Connection, token: &str) {
    ensure_tables(c);
    let _ = c.execute("DELETE FROM oidc_sessions WHERE token_hash=?1",
                      params![sha256_hex(token.as_bytes())]);
}
pub fn session_cookie_header(cfg: &OidcConfig, token: &str) -> String {
    format!("{SESSION_COOKIE}={token}; Path=/; HttpOnly; SameSite=Lax; \
             Max-Age={SESSION_TTL_SECS}{}",
            if cfg.secure_cookie() { "; Secure" } else { "" })
}
pub fn clear_cookie_header(cfg: Option<&OidcConfig>) -> String {
    format!("{SESSION_COOKIE}=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0{}",
            if cfg.map(|c| c.secure_cookie()).unwrap_or(false) { "; Secure" } else { "" })
}

// ---------- authorization-code flow ----------
/// Start login: persist state/nonce/PKCE verifier (state hashed), return
/// the issuer authorization URL to redirect the browser to.
pub fn begin_login(c: &Connection, cfg: &OidcConfig, now: i64) -> Result<String, String> {
    ensure_tables(c);
    let (discovery, _) = discovery_jwks(cfg, now, false)?;
    let state = random_hex(32)?;
    let nonce = random_hex(32)?;
    let verifier = b64url_encode(&hex::decode(random_hex(32)?).unwrap());
    let challenge = b64url_encode(&{
        use sha2::Digest;
        sha2::Sha256::digest(verifier.as_bytes()).to_vec()
    });
    let _ = c.execute("DELETE FROM oidc_pending WHERE expires_unix<=?1", params![now]);
    c.execute("INSERT INTO oidc_pending VALUES(?1,?2,?3,?4,?5)",
        params![sha256_hex(state.as_bytes()), nonce, verifier, now,
                now + PENDING_TTL_SECS]).map_err(|e| e.to_string())?;
    Ok(format!("{}?response_type=code&client_id={}&redirect_uri={}\
                &scope=openid%20profile%20email&state={}&nonce={}\
                &code_challenge={}&code_challenge_method=S256",
        discovery["authorization_endpoint"].as_str().unwrap(),
        url_encode(&cfg.client_id), url_encode(&cfg.redirect_uri),
        url_encode(&state), url_encode(&nonce), url_encode(&challenge)))
}

/// Finish login: single-use state check, code exchange (confidential
/// client, client_secret_post + PKCE verifier), id_token verification
/// incl. nonce, shadow upsert (downgrade applied), session creation.
/// Returns (claims, session cookie token).
pub fn complete_callback(c: &Connection, cfg: &OidcConfig, code: &str,
                         state: &str, now: i64)
    -> Result<(Claims, String), String> {
    ensure_tables(c);
    if code.is_empty() || state.is_empty() {
        return Err("callback missing code/state".into());
    }
    let state_hash = sha256_hex(state.as_bytes());
    let pending = c.query_row(
        "SELECT nonce,code_verifier,expires_unix FROM oidc_pending WHERE state_hash=?1",
        params![state_hash], |r| Ok((r.get::<_, String>(0)?,
                                      r.get::<_, String>(1)?,
                                      r.get::<_, i64>(2)?))).ok();
    // single-use: consume whatever was found, valid or not
    let _ = c.execute("DELETE FROM oidc_pending WHERE state_hash=?1",
                      params![state_hash]);
    let (nonce, verifier, expires) =
        pending.ok_or("state mismatch (unknown or replayed state)")?;
    if expires <= now { return Err("state expired: restart login".into()); }

    let (discovery, _) = discovery_jwks(cfg, now, false)?;
    let form = format!("grant_type=authorization_code&code={}&redirect_uri={}\
                        &client_id={}&client_secret={}&code_verifier={}",
        url_encode(code), url_encode(&cfg.redirect_uri),
        url_encode(&cfg.client_id), url_encode(&cfg.client_secret),
        url_encode(&verifier));
    let mut resp = http_agent()
        .post(discovery["token_endpoint"].as_str().unwrap())
        .header("content-type", "application/x-www-form-urlencoded")
        .header("accept", "application/json")
        .send(form.as_str())
        .map_err(|e| format!("token exchange failed: {e}"))?;
    let code_http = resp.status().as_u16();
    let text = resp.body_mut().read_to_string()
        .map_err(|_| "token response unreadable".to_string())?;
    if !(200..300).contains(&code_http) {
        // never echo the body: it may sit next to secrets in logs
        return Err(format!("token exchange rejected (HTTP {code_http})"));
    }
    let body: Value = serde_json::from_str(&text)
        .map_err(|_| "token response non-JSON".to_string())?;
    let id_token = body["id_token"].as_str()
        .ok_or("token response has no id_token")?;
    // Sync variant: an unmapped/disabled subject loses live sessions
    // here, not at their expiry.
    let claims = verify_jwt_sync(c, cfg, id_token, Some(&nonce), now)?;
    upsert_shadow(c, &claims, now)?;
    let session = create_session(c, &claims, now)?;
    Ok((claims, session))
}

/// API Bearer path: verify JWT (JWKS/aud/expiry, no nonce), refresh the
/// shadow user so role downgrades apply to API access too.
pub fn verify_bearer(c: &Connection, cfg: &OidcConfig, token: &str, now: i64)
    -> Result<Claims, String> {
    // Sync variant: unmapped/disabled Bearer revokes cookie sessions.
    let claims = verify_jwt_sync(c, cfg, token, None, now)?;
    // write only when something changed (Bearer is per-request)
    let cur = shadow_user(c, &claims.sub);
    let changed = cur.as_ref().map(|u| u["role"] != claims.role.as_str()
        || u["name"] != claims.name.as_str()
        || u["disabled"] == json!(true)).unwrap_or(true);
    if changed { upsert_shadow(c, &claims, now)?; }
    Ok(claims)
}

/// RP-initiated logout URL when the issuer advertises one, else local "/".
pub fn logout_url(cfg: &OidcConfig, now: i64) -> String {
    if let Ok((discovery, _)) = discovery_jwks(cfg, now, false) {
        if let Some(end) = discovery["end_session_endpoint"].as_str() {
            // post-logout landing: origin of our redirect URI
            let origin = cfg.redirect_uri.split('/').take(3)
                .collect::<Vec<_>>().join("/");
            return format!("{end}?client_id={}&post_logout_redirect_uri={}",
                url_encode(&cfg.client_id), url_encode(&format!("{origin}/")));
        }
    }
    "/".into()
}

#[cfg(test)]
mod tests {
    use super::*;
    fn claims(role: &str) -> Claims {
        Claims { sub: "user-1".into(), name: "alice".into(),
                 raw_role: role.into(), role: role.into() }
    }
    fn db() -> Connection {
        let c = Connection::open_in_memory().unwrap();
        ensure_tables(&c);
        c
    }

    #[test]
    fn downgrade_revokes_live_sessions_immediately() {
        let c = db();
        upsert_shadow(&c, &claims("admin"), 100).unwrap();
        let admin_session = create_session(&c, &claims("admin"), 100).unwrap();
        assert_eq!(session_user(&c, &admin_session, 101).unwrap().1, "admin");
        // Downgrade sync (login or Bearer): old session dies now, not
        // at the 12h TTL; a fresh session at the new role works.
        upsert_shadow(&c, &claims("viewer"), 200).unwrap();
        assert!(session_user(&c, &admin_session, 201).is_none(),
                "pre-downgrade admin session must be revoked");
        let viewer_session = create_session(&c, &claims("viewer"), 200).unwrap();
        assert_eq!(session_user(&c, &viewer_session, 201).unwrap().1, "viewer");
        // Same-role sync keeps the live session.
        upsert_shadow(&c, &claims("viewer"), 300).unwrap();
        assert!(session_user(&c, &viewer_session, 301).is_some());
    }

    #[test]
    fn unmapped_or_disabled_revokes_and_blocks_session_use() {
        let c = db();
        upsert_shadow(&c, &claims("admin"), 100).unwrap();
        let session = create_session(&c, &claims("admin"), 100).unwrap();
        assert!(session_user(&c, &session, 101).is_some());
        // Unmapped/disabled sync path.
        revoke_subject(&c, "user-1", "alice", 200);
        assert!(session_user(&c, &session, 201).is_none(),
                "revoked subject session must not resolve");
        assert_eq!(shadow_user(&c, "user-1").unwrap()["disabled"], json!(true));
        // Even a re-planted session row is blocked at use time while
        // the shadow is disabled.
        let planted = create_session(&c, &claims("admin"), 300).unwrap();
        assert!(session_user(&c, &planted, 301).is_none(),
                "disabled shadow must block session use");
        // Re-entitlement clears disabled; new session works.
        upsert_shadow(&c, &claims("operator"), 400).unwrap();
        assert_eq!(shadow_user(&c, "user-1").unwrap()["disabled"], json!(false));
        let fresh = create_session(&c, &claims("operator"), 400).unwrap();
        assert_eq!(session_user(&c, &fresh, 401).unwrap().1, "operator");
    }

    #[test]
    fn session_use_rechecks_shadow_role() {
        let c = db();
        upsert_shadow(&c, &claims("admin"), 100).unwrap();
        let session = create_session(&c, &claims("admin"), 100).unwrap();
        // Shadow downgraded out-of-band (session row untouched):
        // use-time check must kill the stale admin session.
        c.execute("UPDATE oidc_users SET role='viewer' WHERE sub='user-1'", [])
            .unwrap();
        assert!(session_user(&c, &session, 101).is_none());
    }

    #[test]
    fn disabled_and_unmapped_claims_are_unentitled() {
        for p in [json!({"role": "admin", "disabled": true}),
                  json!({"role": "admin", "enabled": false}),
                  json!({"role": "admin", "status": "disabled"}),
                  json!({"role": "l1"}),
                  json!({"roles": ["l1", "consumer"]}),
                  json!({})] {
            let e = role_from_claims(&p).unwrap_err();
            assert!(e.starts_with(UNENTITLED_PREFIX), "{p}: {e}");
        }
        assert_eq!(role_from_claims(&json!({"role": "admin"})).unwrap().1,
                   "admin");
    }
}
