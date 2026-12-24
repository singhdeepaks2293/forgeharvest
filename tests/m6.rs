//! M6 SSO: fake Molecule OIDC issuer (ES256) + real binary over HTTP.
//! Callback roles, downgrade, expired, wrong aud, state/nonce, replay,
//! Bearer JWT, viewer read-only, logout, break-glass local preserved.
use forgeharvest::*;
use ring::rand::SystemRandom;
use ring::signature::{EcdsaKeyPair, KeyPair, ECDSA_P256_SHA256_FIXED_SIGNING};
use serde_json::{json, Value};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

#[derive(Clone)]
struct FakeState {
    role: String,
    sub: String,
    name: String,
    exp_offset: i64,
    aud: String,
    nonce_override: Option<String>,
    expect_nonce: String,
    expect_challenge: String,
}
struct Fake {
    issuer: String,
    state: Arc<Mutex<FakeState>>,
    key: Arc<Mutex<EcdsaKeyPair>>,
    client_value: String, // expected confidential-client credential
}
impl Fake {
    fn mint(&self, role: &str, exp_offset: i64, aud: &str, nonce: &str) -> String {
        self.mint_extra(role, exp_offset, aud, nonce, json!({}))
    }
    fn mint_extra(&self, role: &str, exp_offset: i64, aud: &str,
                  nonce: &str, extra: Value) -> String {
        let now = now_unix();
        let st = self.state.lock().unwrap().clone();
        let mut payload = json!({"iss": self.issuer, "aud": aud, "sub": st.sub,
            "preferred_username": st.name, "role": role,
            "iat": now, "exp": now + exp_offset, "nonce": nonce});
        if let (Some(p), Some(e)) = (payload.as_object_mut(), extra.as_object()) {
            for (k, v) in e { p.insert(k.clone(), v.clone()); }
        }
        self.sign(payload)
    }
    fn sign(&self, payload: Value) -> String {
        let head = m6::b64url_encode(
            br#"{"alg":"ES256","typ":"JWT","kid":"fake-1"}"#);
        let body = m6::b64url_encode(canonical(&payload).as_bytes());
        let input = format!("{head}.{body}");
        let sig = self.key.lock().unwrap()
            .sign(&SystemRandom::new(), input.as_bytes()).unwrap();
        format!("{input}.{}", m6::b64url_encode(sig.as_ref()))
    }
}
fn now_unix() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH).unwrap().as_secs() as i64
}

fn start_fake() -> Fake {
    let rng = SystemRandom::new();
    let pkcs8 = EcdsaKeyPair::generate_pkcs8(
        &ECDSA_P256_SHA256_FIXED_SIGNING, &rng).unwrap();
    let key = EcdsaKeyPair::from_pkcs8(
        &ECDSA_P256_SHA256_FIXED_SIGNING, pkcs8.as_ref(), &rng).unwrap();
    let public = key.public_key().as_ref().to_vec();
    assert_eq!(public.len(), 65);
    let jwks = json!({"keys": [{"kty": "EC", "crv": "P-256", "kid": "fake-1",
        "use": "sig", "alg": "ES256",
        "x": m6::b64url_encode(&public[1..33]),
        "y": m6::b64url_encode(&public[33..65])}]});
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let issuer = format!("http://{}", listener.local_addr().unwrap());
    let state = Arc::new(Mutex::new(FakeState {
        role: "viewer".into(), sub: "user-1".into(), name: "alice".into(),
        exp_offset: 3600, aud: "forgeharvest".into(), nonce_override: None,
        expect_nonce: String::new(), expect_challenge: String::new(),
    }));
    let client_value = format!("fake-{}-value", "client-credential");
    let fake = Fake { issuer: issuer.clone(), state: state.clone(),
        key: Arc::new(Mutex::new(key)), client_value: client_value.clone() };
    let signer = Fake { issuer: issuer.clone(), state: state.clone(),
        key: fake.key.clone(), client_value: client_value.clone() };
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { continue };
            let mut buf = Vec::new();
            let mut chunk = [0u8; 8192];
            loop {
                match stream.read(&mut chunk) {
                    Ok(0) => break,
                    Ok(n) => {
                        buf.extend_from_slice(&chunk[..n]);
                        let text = String::from_utf8_lossy(&buf);
                        if let Some(pos) = text.find("\r\n\r\n") {
                            let want: usize = text[..pos].lines().find_map(|l| {
                                let (k, v) = l.split_once(':')?;
                                if k.trim().eq_ignore_ascii_case("content-length") {
                                    v.trim().parse().ok()
                                } else { None }
                            }).unwrap_or(0);
                            if buf.len() >= pos + 4 + want { break; }
                        }
                    }
                    Err(_) => break,
                }
            }
            let text = String::from_utf8_lossy(&buf).to_string();
            let first = text.lines().next().unwrap_or("").to_string();
            let path = first.split_whitespace().nth(1).unwrap_or("").to_string();
            let req_body = text.split("\r\n\r\n").nth(1).unwrap_or("").to_string();
            let (status, body) = if path == "/.well-known/openid-configuration" {
                (200, json!({"issuer": issuer,
                    "authorization_endpoint": format!("{issuer}/authorize"),
                    "token_endpoint": format!("{issuer}/token"),
                    "jwks_uri": format!("{issuer}/jwks"),
                    "end_session_endpoint": format!("{issuer}/endsession"),
                    "id_token_signing_alg_values_supported": ["ES256"]}))
            } else if path == "/jwks" {
                (200, jwks.clone())
            } else if path == "/token" {
                let form: std::collections::BTreeMap<String, String> = req_body
                    .split('&').filter_map(|p| p.split_once('='))
                    .map(|(k, v)| (k.to_string(), m6::url_decode(v))).collect();
                let st = state.lock().unwrap().clone();
                let verifier = form.get("code_verifier").cloned().unwrap_or_default();
                let challenge = m6::b64url_encode(&{
                    use sha2::Digest;
                    sha2::Sha256::digest(verifier.as_bytes()).to_vec()
                });
                let ok = form.get("grant_type").map(|s| s.as_str())
                        == Some("authorization_code")
                    && form.get("client_id").map(|s| s.as_str())
                        == Some("forgeharvest")
                    && form.get("client_secret") == Some(&client_value)
                    && challenge == st.expect_challenge
                    && !verifier.is_empty();
                if !ok {
                    (400, json!({"error": "invalid_grant_or_pkce_or_client"}))
                } else {
                    let nonce = st.nonce_override.clone()
                        .unwrap_or_else(|| st.expect_nonce.clone());
                    let idt = signer.mint(&st.role, st.exp_offset, &st.aud, &nonce);
                    (200, json!({"token_type": "Bearer",
                                 "expires_in": 3600, "id_token": idt}))
                }
            } else {
                (404, json!({"error": "not found"}))
            };
            let body = canonical(&body);
            let _ = stream.write_all(format!(
                "HTTP/1.1 {status} X\r\nContent-Type: application/json\r\n\
                 Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()).as_bytes());
        }
    });
    fake
}

// ---------- spawn real binary ----------
struct App { port: u16, state_dir: PathBuf, users_path: PathBuf,
             child: std::process::Child, bg_value: String }
impl Drop for App {
    fn drop(&mut self) { let _ = self.child.kill(); let _ = self.child.wait(); }
}
fn start_app(name: &str, fake: Option<&Fake>) -> App {
    start_app_opts(name, fake, None, "127.0.0.1")
}
fn start_app_opts(name: &str, fake: Option<&Fake>,
                  allowed_hosts: Option<&str>, redirect_host: &str) -> App {
    let bg_value = format!("break-{}-value", "glass");
    let users = json!([
        {"name": "bg-admin", "role": "admin",
         "token_hash": sha256_hex(bg_value.as_bytes()), "revoked": false},
    ]);
    start_app_inner(name, fake, allowed_hosts, redirect_host, users, bg_value)
}
/// Variant with a caller-supplied users file (e.g. a legacy local
/// `admin`/`admin` break-glass account awaiting migration).
fn start_app_users(name: &str, fake: Option<&Fake>, users: Value,
                   bg_value: String) -> App {
    start_app_inner(name, fake, None, "127.0.0.1", users, bg_value)
}
fn start_app_inner(name: &str, fake: Option<&Fake>,
                   allowed_hosts: Option<&str>, redirect_host: &str,
                   users_json: Value, bg_value: String) -> App {
    let port = TcpListener::bind("127.0.0.1:0").unwrap()
        .local_addr().unwrap().port();
    let dir = std::env::temp_dir()
        .join(format!("fh-m6-{name}-{}-{port}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let users = dir.join("users.json");
    std::fs::write(&users, serde_json::to_string(&users_json).unwrap()).unwrap();
    let state_dir = dir.join("state");
    let mut cmd = std::process::Command::new(env!("CARGO_BIN_EXE_forgeharvest"));
    cmd.args(["serve", "--bind", &format!("127.0.0.1:{port}"),
              "--users", users.to_str().unwrap(),
              "--state-dir", state_dir.to_str().unwrap()])
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null());
    if let Some(fake) = fake {
        cmd.env("MOLECULE_OIDC_ISSUER", &fake.issuer)
            .env("MOLECULE_OIDC_CLIENT_ID", "forgeharvest")
            .env("MOLECULE_OIDC_CLIENT_SECRET", &fake.client_value)
            .env("MOLECULE_OIDC_REDIRECT_URI",
                 format!("http://{redirect_host}:{port}/auth/oidc/callback"));
    } else {
        for k in ["MOLECULE_OIDC_ISSUER", "MOLECULE_OIDC_CLIENT_ID",
                  "MOLECULE_OIDC_CLIENT_SECRET", "MOLECULE_OIDC_REDIRECT_URI"] {
            cmd.env_remove(k);
        }
    }
    match allowed_hosts {
        Some(value) => { cmd.env("FORGEHARVEST_ALLOWED_HOSTS", value); }
        None => { cmd.env_remove("FORGEHARVEST_ALLOWED_HOSTS"); }
    }
    let child = cmd.spawn().unwrap();
    let app = App { port, state_dir, users_path: users, child, bg_value };
    for _ in 0..100 {
        if http(&app, "GET", "/auth/oidc/status", &[], "").0 == 200 { return app; }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    panic!("forgeharvest did not start on {}", app.port);
}
fn http(app: &App, method: &str, path: &str,
        headers: &[(&str, &str)], body: &str)
    -> (u16, std::collections::BTreeMap<String, String>, String) {
    http_host(app, method, path, &format!("127.0.0.1:{}", app.port),
              headers, body)
}
fn http_host(app: &App, method: &str, path: &str, host: &str,
             headers: &[(&str, &str)], body: &str)
    -> (u16, std::collections::BTreeMap<String, String>, String) {
    let Ok(mut stream) = TcpStream::connect(("127.0.0.1", app.port)) else {
        return (0, Default::default(), String::new());
    };
    let mut req = format!("{method} {path} HTTP/1.1\r\nHost: {host}\r\n\
                           Connection: close\r\nContent-Length: {}\r\n",
                          body.len());
    for (k, v) in headers { req.push_str(&format!("{k}: {v}\r\n")); }
    req.push_str("\r\n");
    req.push_str(body);
    let _ = stream.write_all(req.as_bytes());
    let mut raw = String::new();
    let _ = stream.read_to_string(&mut raw);
    let (head, body) = raw.split_once("\r\n\r\n").unwrap_or((&raw, ""));
    let status: u16 = head.split_whitespace().nth(1)
        .and_then(|s| s.parse().ok()).unwrap_or(0);
    let mut map = std::collections::BTreeMap::new();
    for line in head.lines().skip(1) {
        if let Some((k, v)) = line.split_once(':') {
            map.insert(k.trim().to_lowercase(), v.trim().to_string());
        }
    }
    (status, map, body.to_string())
}
fn qparam(url: &str, key: &str) -> String {
    url.split('?').nth(1).unwrap_or("").split('&')
        .filter_map(|p| p.split_once('='))
        .find(|(k, _)| *k == key)
        .map(|(_, v)| m6::url_decode(v)).unwrap_or_default()
}
/// Drive login redirect -> callback. Returns (status, set-cookie, body).
fn login(app: &App, fake: &Fake) -> (u16, String, String) {
    login_host(app, fake, &format!("127.0.0.1:{}", app.port))
}
fn login_host(app: &App, fake: &Fake, host: &str) -> (u16, String, String) {
    let (status, headers, _) =
        http_host(app, "GET", "/auth/oidc/login", host, &[], "");
    assert_eq!(status, 302, "login must redirect to issuer");
    let loc = headers.get("location").cloned().unwrap_or_default();
    assert!(loc.starts_with(&format!("{}/authorize?", fake.issuer)), "{loc}");
    assert_eq!(qparam(&loc, "response_type"), "code");
    assert_eq!(qparam(&loc, "client_id"), "forgeharvest");
    assert_eq!(qparam(&loc, "code_challenge_method"), "S256");
    assert!(qparam(&loc, "scope").contains("openid"));
    assert!(!qparam(&loc, "state").is_empty());
    assert!(!qparam(&loc, "nonce").is_empty());
    assert!(!qparam(&loc, "code_challenge").is_empty());
    {
        let mut st = fake.state.lock().unwrap();
        st.expect_nonce = qparam(&loc, "nonce");
        st.expect_challenge = qparam(&loc, "code_challenge");
    }
    let cb = format!("/auth/oidc/callback?code=fake-code&state={}",
                     m6::url_encode(&qparam(&loc, "state")));
    let (status, headers, body) = http_host(app, "GET", &cb, host, &[], "");
    (status, headers.get("set-cookie").cloned().unwrap_or_default(), body)
}
fn cookie_pair(set_cookie: &str) -> String {
    set_cookie.split(';').next().unwrap_or("").trim().to_string()
}
fn health_role(app: &App, headers: &[(&str, &str)]) -> (u16, String) {
    let (status, _, role) = health_user_role(app, headers);
    (status, role)
}
/// Health identity: (status, `user`, `role`) as the server sees the
/// caller — local break-glass vs OIDC shadow must stay distinct here.
fn health_user_role(app: &App, headers: &[(&str, &str)])
    -> (u16, String, String) {
    let (status, _, body) = http(app, "GET", "/api/v1/health", headers, "");
    let v: Value = serde_json::from_str(&body).unwrap_or(json!({}));
    (status, v["user"].as_str().unwrap_or("").to_string(),
     v["role"].as_str().unwrap_or("").to_string())
}

#[test]
fn callback_roles_downgrade_logout_shadow() {
    let fake = start_fake();
    let app = start_app("roles", Some(&fake));
    // GUI carries the SSO button (shown when status says configured)
    let (status, _, body) = http(&app, "GET", "/", &[], "");
    assert_eq!(status, 200);
    assert!(body.contains("Login with Molecule"), "GUI SSO button");
    let (_, _, body) = http(&app, "GET", "/auth/oidc/status", &[], "");
    assert!(body.contains("\"sso_configured\":true"), "{body}");

    let mut admin_cookie = String::new();
    for (raw, mapped) in [("admin", "admin"), ("l3", "operator"),
                          ("operator", "operator"), ("viewer", "viewer")] {
        fake.state.lock().unwrap().role = raw.into();
        let (status, set_cookie, body) = login(&app, &fake);
        assert_eq!(status, 302, "callback {raw}: {body}");
        assert!(set_cookie.contains("HttpOnly"), "{set_cookie}");
        assert!(set_cookie.contains("SameSite=Lax"), "{set_cookie}");
        let cookie = cookie_pair(&set_cookie);
        assert!(cookie.starts_with("fh_session="), "{cookie}");
        let (status, role) = health_role(&app, &[("Cookie", &cookie)]);
        assert_eq!((status, role.as_str()), (200, mapped), "role {raw}");
        // admin-only write: only mapped admin may create devices
        let (status, _, _) = http(&app, "POST", "/api/v1/devices",
            &[("Cookie", &cookie), ("X-Harvest-Request", "1")],
            &format!("{{\"id\":\"dev-{raw}\"}}"));
        assert_eq!(status, if mapped == "admin" { 201 } else { 403 },
                   "device write as {raw}");
        // viewer is read-only even for collect
        if mapped == "viewer" {
            let (status, _, _) = http(&app, "POST", "/api/v1/collect",
                &[("Cookie", &cookie), ("X-Harvest-Request", "1")], "{}");
            assert_eq!(status, 403, "viewer collect must be denied");
        }
        if raw == "admin" { admin_cookie = cookie; }
    }
    // downgrade on login: admin -> viewer; pre-downgrade live session
    // is revoked immediately (not merely re-roled, never rides TTL)
    fake.state.lock().unwrap().role = "viewer".into();
    let (status, set_cookie, _) = login(&app, &fake);
    assert_eq!(status, 302);
    let new_cookie = cookie_pair(&set_cookie);
    assert_eq!(health_role(&app, &[("Cookie", &new_cookie)]).1, "viewer");
    assert_eq!(health_role(&app, &[("Cookie", &admin_cookie)]).0, 401,
               "pre-downgrade session must be revoked");
    // Downgrade to unmapped via Bearer sync revokes live sessions too:
    // re-login as admin, then an l1 Bearer must kill the cookie.
    fake.state.lock().unwrap().role = "admin".into();
    let (status, set_cookie, _) = login(&app, &fake);
    assert_eq!(status, 302);
    let admin2 = cookie_pair(&set_cookie);
    assert_eq!(health_role(&app, &[("Cookie", &admin2)]),
               (200, "admin".to_string()));
    let jwt = fake.mint("l1", 3600, "forgeharvest", "n/a");
    let auth = format!("Bearer {jwt}");
    assert_eq!(health_role(&app, &[("Authorization", &auth)]).0, 403,
               "unmapped role denied");
    assert_eq!(health_role(&app, &[("Cookie", &admin2)]).0, 401,
               "unmapped sync must revoke the live admin session");
    // Disabled account sync does the same.
    let (status, set_cookie, _) = login(&app, &fake);
    assert_eq!(status, 302, "re-entitled login after unmapped sync");
    let admin3 = cookie_pair(&set_cookie);
    assert_eq!(health_role(&app, &[("Cookie", &admin3)]).1, "admin");
    let jwt = fake.mint_extra("admin", 3600, "forgeharvest", "n/a",
                              json!({"disabled": true}));
    let auth = format!("Bearer {jwt}");
    assert_eq!(health_role(&app, &[("Authorization", &auth)]).0, 403,
               "disabled account denied");
    assert_eq!(health_role(&app, &[("Cookie", &admin3)]).0, 401,
               "disabled sync must revoke the live admin session");
    // Restore viewer state for the shadow/logout assertions below.
    fake.state.lock().unwrap().role = "viewer".into();
    let (status, set_cookie, _) = login(&app, &fake);
    assert_eq!(status, 302);
    let new_cookie = cookie_pair(&set_cookie);
    // shadow user: sub-keyed, no password, mapped role stored
    let c = m4::open_db(&app.state_dir).unwrap();
    let shadow = m6::shadow_user(&c, "user-1").expect("shadow user");
    assert_eq!(shadow["role"], "viewer");
    assert_eq!(shadow["raw_role"], "viewer");
    assert!(shadow["password"].is_null());
    drop(c);
    // logout clears server session + cookie, redirects to issuer end-session
    let (status, headers, _) =
        http(&app, "GET", "/auth/oidc/logout", &[("Cookie", &new_cookie)], "");
    assert_eq!(status, 302);
    assert!(headers.get("location").cloned().unwrap_or_default()
        .starts_with(&format!("{}/endsession", fake.issuer)));
    assert!(headers.get("set-cookie").cloned().unwrap_or_default()
        .contains("Max-Age=0"));
    assert_eq!(health_role(&app, &[("Cookie", &new_cookie)]).0, 401,
               "session must be gone after logout");
}

#[test]
fn callback_state_nonce_expired_wrong_aud_replay() {
    let fake = start_fake();
    let app = start_app("neg", Some(&fake));
    fake.state.lock().unwrap().role = "operator".into();

    // wrong state
    let (status, headers, _) = http(&app, "GET", "/auth/oidc/login", &[], "");
    assert_eq!(status, 302);
    let loc = headers.get("location").cloned().unwrap_or_default();
    {
        let mut st = fake.state.lock().unwrap();
        st.expect_nonce = qparam(&loc, "nonce");
        st.expect_challenge = qparam(&loc, "code_challenge");
    }
    let (status, _, body) = http(&app, "GET",
        "/auth/oidc/callback?code=fake-code&state=wrong-state", &[], "");
    assert_eq!(status, 401, "wrong state: {body}");
    assert!(body.contains("state"), "{body}");

    // nonce mismatch (issuer returns a different nonce in id_token)
    fake.state.lock().unwrap().nonce_override = Some("other-nonce".into());
    let (status, _, body) = login(&app, &fake);
    assert_eq!(status, 401, "nonce: {body}");
    assert!(body.contains("nonce"), "{body}");
    fake.state.lock().unwrap().nonce_override = None;

    // expired id_token (beyond 60s skew)
    fake.state.lock().unwrap().exp_offset = -3600;
    let (status, _, body) = login(&app, &fake);
    assert_eq!(status, 401, "expired: {body}");
    assert!(body.contains("expired"), "{body}");
    fake.state.lock().unwrap().exp_offset = 3600;

    // wrong audience
    fake.state.lock().unwrap().aud = "some-other-client".into();
    let (status, _, body) = login(&app, &fake);
    assert_eq!(status, 401, "aud: {body}");
    assert!(body.contains("aud"), "{body}");
    fake.state.lock().unwrap().aud = "forgeharvest".into();

    // unmapped role denied
    fake.state.lock().unwrap().role = "l1".into();
    let (status, _, body) = login(&app, &fake);
    assert_eq!(status, 403, "unmapped role: {body}");
    fake.state.lock().unwrap().role = "operator".into();

    // replay: same state twice, second must fail
    let (status, headers, _) = http(&app, "GET", "/auth/oidc/login", &[], "");
    assert_eq!(status, 302);
    let loc = headers.get("location").cloned().unwrap_or_default();
    {
        let mut st = fake.state.lock().unwrap();
        st.expect_nonce = qparam(&loc, "nonce");
        st.expect_challenge = qparam(&loc, "code_challenge");
    }
    let cb = format!("/auth/oidc/callback?code=fake-code&state={}",
                     m6::url_encode(&qparam(&loc, "state")));
    assert_eq!(http(&app, "GET", &cb, &[], "").0, 302, "first callback");
    assert_eq!(http(&app, "GET", &cb, &[], "").0, 401, "replayed state");
}

#[test]
fn bearer_jwt_and_break_glass_preserved() {
    let fake = start_fake();
    let app = start_app("bearer", Some(&fake));
    // break-glass local token still works with SSO configured
    let bg = format!("Bearer {}", app.bg_value);
    assert_eq!(health_role(&app, &[("Authorization", &bg)]),
               (200, "admin".to_string()));
    assert_eq!(health_role(&app,
        &[("Authorization", "Bearer not-a-real-value")]).0, 401);
    // Bearer JWT: viewer read-only
    let jwt = fake.mint("viewer", 3600, "forgeharvest", "n/a");
    let auth = format!("Bearer {jwt}");
    assert_eq!(health_role(&app, &[("Authorization", &auth)]),
               (200, "viewer".to_string()));
    let (status, _, _) = http(&app, "POST", "/api/v1/collect",
        &[("Authorization", &auth), ("X-Harvest-Request", "1")], "{}");
    assert_eq!(status, 403, "viewer Bearer must be read-only");
    // Bearer JWT: l3 -> operator
    let jwt = fake.mint("l3", 3600, "forgeharvest", "n/a");
    let auth = format!("Bearer {jwt}");
    assert_eq!(health_role(&app, &[("Authorization", &auth)]),
               (200, "operator".to_string()));
    // expired / wrong-aud Bearer rejected
    let jwt = fake.mint("admin", -3600, "forgeharvest", "n/a");
    let auth = format!("Bearer {jwt}");
    assert_eq!(health_role(&app, &[("Authorization", &auth)]).0, 401);
    let jwt = fake.mint("admin", 3600, "other-client", "n/a");
    let auth = format!("Bearer {jwt}");
    assert_eq!(health_role(&app, &[("Authorization", &auth)]).0, 401);

    // SSO unconfigured: routes 503, break-glass still the way in
    let app2 = start_app("noconfig", None);
    let (_, _, body) = http(&app2, "GET", "/auth/oidc/status", &[], "");
    assert!(body.contains("\"sso_configured\":false"), "{body}");
    assert_eq!(http(&app2, "GET", "/auth/oidc/login", &[], "").0, 503);
    let bg2 = format!("Bearer {}", app2.bg_value);
    assert_eq!(health_role(&app2, &[("Authorization", &bg2)]),
               (200, "admin".to_string()));
}

#[test]
fn role_mapping_and_encoders() {
    assert_eq!(m6::map_role("admin"), Some("admin"));
    assert_eq!(m6::map_role("l3"), Some("operator"));
    assert_eq!(m6::map_role("operator"), Some("operator"));
    assert_eq!(m6::map_role("viewer"), Some("viewer"));
    assert_eq!(m6::map_role("l1"), None);
    assert_eq!(m6::map_role("consumer"), None);
    for raw in [&b""[..], b"a", b"ab", b"abc", b"hello world?",
                &[0u8, 255, 16, 200][..]] {
        assert_eq!(m6::b64url_decode(&m6::b64url_encode(raw)).unwrap(), raw);
    }
    assert!(m6::b64url_decode("!!").is_err());
    assert_eq!(m6::url_decode(&m6::url_encode("a b&c=d/e")), "a b&c=d/e");
    // config: partial env = not configured; client id defaults
    assert!(m6::OidcConfig::new("http://issuer", "", "x".into(),
                                 "http://h/cb").is_some());
    assert!(m6::OidcConfig::new("", "forgeharvest", "x".into(),
                                 "http://h/cb").is_none());
    assert!(m6::OidcConfig::new("http://issuer", "forgeharvest",
                                 String::new(), "http://h/cb").is_none());
}

#[test]
fn allowed_hosts_lab_ip_gui_and_oidc_callback() {
    // Parser: exact entries only; invalid/wildcard/URL config fails.
    let defaults = host_guard::AllowedHosts::parse(None).unwrap();
    assert!(defaults.allows_host_header("localhost:8790"));
    assert!(defaults.allows_host_header("127.0.0.1:8790"));
    assert!(defaults.allows_host_header("[::1]:8790"));
    assert!(!defaults.allows_host_header("192.168.1.18:30882"));
    for bad in ["", " ", "*.lab", "http://192.168.1.18",
                "192.168.1.18/path", "192.168.1.999",
                "forgeharvest.lab:0", "forgeharvest.lab:99999",
                "192.168.1.18,,forgeharvest.lab", "bad_host"] {
        assert!(host_guard::AllowedHosts::parse(Some(bad)).is_err(),
                "config {bad:?} must be rejected");
    }
    let pinned = host_guard::AllowedHosts::parse(
        Some("192.168.1.18:30882")).unwrap();
    assert!(pinned.allows_host_header("192.168.1.18:30882"));
    assert!(!pinned.allows_host_header("192.168.1.18:30883"));
    assert!(!pinned.allows_host_header("192.168.1.18"));

    let fake = start_fake();
    fake.state.lock().unwrap().role = "admin".into();

    // Default: lab IP is denied before GUI/OIDC routing.
    let app = start_app("host-default", Some(&fake));
    let lab_host = format!("192.168.1.18:{}", app.port);
    for path in ["/", "/auth/oidc/status",
                 "/auth/oidc/callback?code=x&state=y"] {
        let (status, _, body) =
            http_host(&app, "GET", path, &lab_host, &[], "");
        assert_eq!(status, 403, "default lab Host {path}: {body}");
        assert!(body.contains("host not allowed"), "{body}");
    }
    drop(app);

    // Configured exact lab IP + DNS name: GUI and the full OIDC
    // login/callback flow work at the lab address.
    let app = start_app_opts(
        "host-lab", Some(&fake),
        Some("192.168.1.18, ForgeHarvest.Lab."),
        "192.168.1.18");
    let lab_host = format!("192.168.1.18:{}", app.port);
    let (status, _, body) = http_host(&app, "GET", "/", &lab_host, &[], "");
    assert_eq!(status, 200, "lab GUI: {body}");
    assert!(body.contains("Login with Molecule"));
    assert_eq!(http_host(&app, "GET", "/auth/oidc/status",
                         &lab_host, &[], "").0, 200);
    assert_eq!(http_host(&app, "GET", "/",
                         &format!("forgeharvest.lab:{}", app.port),
                         &[], "").0, 200);
    // Loopback defaults remain available for Molecule's gateway probe.
    assert_eq!(http_host(&app, "GET", "/auth/oidc/status",
                         &format!("localhost:{}", app.port), &[], "").0, 200);
    assert_eq!(http(&app, "GET", "/auth/oidc/status", &[], "").0, 200);

    let (status, set_cookie, body) = login_host(&app, &fake, &lab_host);
    assert_eq!(status, 302, "lab OIDC callback: {body}");
    let cookie = cookie_pair(&set_cookie);
    let (status, _, body) = http_host(
        &app, "GET", "/api/v1/health", &lab_host,
        &[("Cookie", &cookie)], "");
    assert_eq!(status, 200, "lab health with SSO cookie: {body}");
    assert!(body.contains("\"role\":\"admin\""), "{body}");

    // Origin must still match the trusted Host exactly.
    let good_origin = format!("http://{lab_host}");
    assert_eq!(http_host(&app, "GET", "/", &lab_host,
                         &[("Origin", &good_origin)], "").0, 200);
    assert_eq!(http_host(&app, "GET", "/", &lab_host,
                         &[("Origin", "http://192.168.1.19")], "").0, 403);

    // No suffix, neighbouring-IP, or lookalike trust.
    for denied in [format!("192.168.1.19:{}", app.port),
                   format!("192.168.1.18.evil.example:{}", app.port),
                   format!("evil192.168.1.18:{}", app.port),
                   format!("forgeharvest.lab.evil.example:{}", app.port),
                   format!("sub.forgeharvest.lab:{}", app.port),
                   "192.168.1.18:notaport".to_string(),
                   "192.168.1.18:0".to_string()] {
        let (status, _, body) =
            http_host(&app, "GET", "/", &denied, &[], "");
        assert_eq!(status, 403, "Host {denied} must be denied: {body}");
    }
}

#[test]
fn local_admin_migrates_to_breakglass_oidc_admin_separate() {
    let fake = start_fake();
    {
        let mut st = fake.state.lock().unwrap();
        st.name = "admin".into(); // Molecule preferred_username
        st.sub = "molecule-admin".into();
        st.role = "admin".into();
    }
    let legacy = format!("legacy-{}-value", "admin");
    let viewer = format!("viewer-{}-value", "admin");
    let consumer = format!("consumer-{}-value", "admin");
    let legacy_users = json!([
        {"name": "admin", "role": "admin",
         "token_hash": sha256_hex(legacy.as_bytes()), "revoked": false},
        {"name": "admin", "role": "viewer",
         "token_hash": sha256_hex(viewer.as_bytes()), "revoked": false},
        {"name": "admin", "role": "consumer",
         "token_hash": sha256_hex(consumer.as_bytes()), "revoked": false},
    ]);
    let app = start_app_users("bg-migrate", Some(&fake),
                              legacy_users.clone(), legacy.clone());

    // Startup persisted the rename (file writable here): token_hash,
    // role, revoked preserved; viewer/consumer `admin` untouched; no
    // local admin/admin entry remains to collide with the OIDC admin.
    let on_disk: Value = serde_json::from_str(
        &std::fs::read_to_string(&app.users_path).unwrap()).unwrap();
    let entries = on_disk.as_array().unwrap();
    assert_eq!(entries.len(), 3, "no account dropped: {on_disk}");
    let bg = entries.iter().find(|u| u["name"] == "breakglass-admin")
        .expect("breakglass-admin persisted");
    assert_eq!(bg["role"], "admin");
    assert_eq!(bg["token_hash"], sha256_hex(legacy.as_bytes()));
    assert_eq!(bg["revoked"], false);
    assert!(!entries.iter().any(|u| u["name"] == "admin"
                                 && u["role"] == "admin"),
            "local admin/admin must be gone: {on_disk}");
    for (role, value) in [("viewer", &viewer), ("consumer", &consumer)] {
        let u = entries.iter()
            .find(|u| u["name"] == "admin" && u["role"] == role)
            .unwrap_or_else(|| panic!("{role} admin untouched: {on_disk}"));
        assert_eq!(u["token_hash"], sha256_hex(value.as_bytes()));
    }

    // Token auth identity is breakglass-admin; the non-admin-role
    // `admin` accounts keep their own identity.
    let bg_auth = format!("Bearer {}", app.bg_value);
    assert_eq!(health_user_role(&app, &[("Authorization", &bg_auth)]),
               (200, "breakglass-admin".to_string(), "admin".to_string()));
    let viewer_auth = format!("Bearer {viewer}");
    assert_eq!(health_user_role(&app, &[("Authorization", &viewer_auth)]),
               (200, "admin".to_string(), "viewer".to_string()));
    let consumer_auth = format!("Bearer {consumer}");
    assert_eq!(health_user_role(&app, &[("Authorization", &consumer_auth)]),
               (200, "admin".to_string(), "consumer".to_string()));

    // OIDC preferred_username=admin: callback session and Bearer JWT
    // are the separate shadow `admin`, role admin — not breakglass.
    let (status, set_cookie, body) = login(&app, &fake);
    assert_eq!(status, 302, "OIDC admin callback: {body}");
    let cookie = cookie_pair(&set_cookie);
    assert_eq!(health_user_role(&app, &[("Cookie", &cookie)]),
               (200, "admin".to_string(), "admin".to_string()));
    let jwt = fake.mint("admin", 3600, "forgeharvest", "n/a");
    let jwt_auth = format!("Bearer {jwt}");
    assert_eq!(health_user_role(&app, &[("Authorization", &jwt_auth)]),
               (200, "admin".to_string(), "admin".to_string()));
    let c = m4::open_db(&app.state_dir).unwrap();
    let shadow = m6::shadow_user(&c, "molecule-admin").expect("shadow admin");
    assert_eq!(shadow["name"], "admin");
    assert_eq!(shadow["role"], "admin");
    assert!(shadow["password"].is_null());
    drop(c);

    // Read-only secret mount simulation: the file serves the
    // pre-migration content again. load_users must re-apply the
    // migration in memory on every load, so identities do not flip.
    std::fs::write(&app.users_path,
                   serde_json::to_string(&legacy_users).unwrap()).unwrap();
    assert_eq!(health_user_role(&app, &[("Authorization", &bg_auth)]),
               (200, "breakglass-admin".to_string(), "admin".to_string()),
               "in-memory migration on every load");
    assert_eq!(health_user_role(&app, &[("Cookie", &cookie)]),
               (200, "admin".to_string(), "admin".to_string()));

    // A conflict introduced after startup fails loudly at load (500),
    // never silently merging/dropping either account.
    std::fs::write(&app.users_path, serde_json::to_string(&json!([
        {"name": "admin", "role": "admin",
         "token_hash": sha256_hex(legacy.as_bytes()), "revoked": false},
        {"name": "breakglass-admin", "role": "admin",
         "token_hash": sha256_hex(viewer.as_bytes()), "revoked": false},
    ])).unwrap()).unwrap();
    let (status, _, body) = http(&app, "GET", "/api/v1/health",
                                 &[("Authorization", &bg_auth)], "");
    assert_eq!(status, 500, "conflict at load must fail loudly: {body}");
    assert!(body.contains("users conflict"), "{body}");
    assert!(body.contains("breakglass-admin"), "{body}");
}

#[test]
fn breakglass_admin_conflict_fails_startup() {
    // Both a legacy admin/admin and a different breakglass-admin
    // account exist: serve must refuse to start, file untouched.
    let dir = std::env::temp_dir().join(format!(
        "fh-m6-bg-conflict-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let legacy = format!("legacy-{}-value", "admin");
    let other = format!("other-{}-value", "breakglass");
    let users_json = json!([
        {"name": "admin", "role": "admin",
         "token_hash": sha256_hex(legacy.as_bytes()), "revoked": false},
        {"name": "breakglass-admin", "role": "admin",
         "token_hash": sha256_hex(other.as_bytes()), "revoked": false},
    ]);
    let users = dir.join("users.json");
    std::fs::write(&users, serde_json::to_string(&users_json).unwrap())
        .unwrap();
    let port = TcpListener::bind("127.0.0.1:0").unwrap()
        .local_addr().unwrap().port();
    let mut cmd = std::process::Command::new(env!("CARGO_BIN_EXE_forgeharvest"));
    cmd.args(["serve", "--bind", &format!("127.0.0.1:{port}"),
              "--users", users.to_str().unwrap(),
              "--state-dir", dir.join("state").to_str().unwrap()])
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::piped());
    for k in ["MOLECULE_OIDC_ISSUER", "MOLECULE_OIDC_CLIENT_ID",
              "MOLECULE_OIDC_CLIENT_SECRET", "MOLECULE_OIDC_REDIRECT_URI",
              "FORGEHARVEST_ALLOWED_HOSTS"] {
        cmd.env_remove(k);
    }
    let mut child = cmd.spawn().unwrap();
    let mut status = None;
    for _ in 0..100 {
        if let Some(s) = child.try_wait().unwrap() { status = Some(s); break; }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    let Some(status) = status else {
        let _ = child.kill();
        let _ = child.wait();
        panic!("serve must fail startup on breakglass-admin conflict");
    };
    assert!(!status.success(), "conflict startup must exit non-zero");
    let mut stderr = String::new();
    child.stderr.take().unwrap().read_to_string(&mut stderr).unwrap();
    assert!(stderr.contains("users conflict"), "{stderr}");
    assert!(stderr.contains("breakglass-admin"), "{stderr}");
    // Never merge/drop: the file is byte-for-byte the operator's.
    let on_disk: Value = serde_json::from_str(
        &std::fs::read_to_string(&users).unwrap()).unwrap();
    assert_eq!(on_disk, users_json);
}
