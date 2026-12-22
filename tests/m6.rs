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
        let now = now_unix();
        let st = self.state.lock().unwrap().clone();
        self.sign(json!({"iss": self.issuer, "aud": aud, "sub": st.sub,
            "preferred_username": st.name, "role": role,
            "iat": now, "exp": now + exp_offset, "nonce": nonce}))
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
struct App { port: u16, state_dir: PathBuf, child: std::process::Child,
             bg_value: String }
impl Drop for App {
    fn drop(&mut self) { let _ = self.child.kill(); let _ = self.child.wait(); }
}
fn start_app(name: &str, fake: Option<&Fake>) -> App {
    let port = TcpListener::bind("127.0.0.1:0").unwrap()
        .local_addr().unwrap().port();
    let dir = std::env::temp_dir()
        .join(format!("fh-m6-{name}-{}-{port}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let bg_value = format!("break-{}-value", "glass");
    let users = dir.join("users.json");
    std::fs::write(&users, serde_json::to_string(&json!([
        {"name": "bg-admin", "role": "admin",
         "token_hash": sha256_hex(bg_value.as_bytes()), "revoked": false},
    ])).unwrap()).unwrap();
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
                 format!("http://127.0.0.1:{port}/auth/oidc/callback"));
    } else {
        for k in ["MOLECULE_OIDC_ISSUER", "MOLECULE_OIDC_CLIENT_ID",
                  "MOLECULE_OIDC_CLIENT_SECRET", "MOLECULE_OIDC_REDIRECT_URI"] {
            cmd.env_remove(k);
        }
    }
    let child = cmd.spawn().unwrap();
    let app = App { port, state_dir, child, bg_value };
    for _ in 0..100 {
        if http(&app, "GET", "/auth/oidc/status", &[], "").0 == 200 { return app; }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    panic!("forgeharvest did not start on {}", app.port);
}
fn http(app: &App, method: &str, path: &str,
        headers: &[(&str, &str)], body: &str)
    -> (u16, std::collections::BTreeMap<String, String>, String) {
    let Ok(mut stream) = TcpStream::connect(("127.0.0.1", app.port)) else {
        return (0, Default::default(), String::new());
    };
    let mut req = format!("{method} {path} HTTP/1.1\r\nHost: 127.0.0.1:{}\r\n\
                           Connection: close\r\nContent-Length: {}\r\n",
                          app.port, body.len());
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
    let (status, headers, _) = http(app, "GET", "/auth/oidc/login", &[], "");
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
    let (status, headers, body) = http(app, "GET", &cb, &[], "");
    (status, headers.get("set-cookie").cloned().unwrap_or_default(), body)
}
fn cookie_pair(set_cookie: &str) -> String {
    set_cookie.split(';').next().unwrap_or("").trim().to_string()
}
fn health_role(app: &App, headers: &[(&str, &str)]) -> (u16, String) {
    let (status, _, body) = http(app, "GET", "/api/v1/health", headers, "");
    let v: Value = serde_json::from_str(&body).unwrap_or(json!({}));
    (status, v["role"].as_str().unwrap_or("").to_string())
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
    // downgrade on login: admin -> viewer; live session drops too
    fake.state.lock().unwrap().role = "viewer".into();
    let (status, set_cookie, _) = login(&app, &fake);
    assert_eq!(status, 302);
    let new_cookie = cookie_pair(&set_cookie);
    assert_eq!(health_role(&app, &[("Cookie", &new_cookie)]).1, "viewer");
    assert_eq!(health_role(&app, &[("Cookie", &admin_cookie)]).1, "viewer",
               "existing session must be downgraded");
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
