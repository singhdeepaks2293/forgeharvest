//! ForgeReplica broker client vs mock lease HTTP + mock redeem Unix
//! socket (exact wire shapes from forgereplica src/main.rs). No live
//! ForgeReplica: parent runs that smoke sequentially on fixed ports.
use forgeharvest::forgereplica::*;
use serde_json::{json, Value};
use std::io::{Read, Write};
use std::os::unix::net::UnixListener;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

const CANARY: &str = concat!("canary-", "s3cr3t-value");
const TOK: &str = concat!("adapter-", "tok-value");
static SEQ: AtomicUsize = AtomicUsize::new(0);

fn tmp(name: &str) -> PathBuf {
    let n = SEQ.fetch_add(1, Ordering::SeqCst);
    let p = std::env::temp_dir().join(format!("fh-fr-{name}-{}-{n}", std::process::id()));
    let _ = std::fs::remove_dir_all(&p);
    std::fs::create_dir_all(&p).unwrap();
    p
}

type Captured = Arc<Mutex<Vec<(String, Value)>>>;

/// Mock POST /api/credentials/lease. Handler gets (auth header, body).
fn mock_lease<F>(handler: F) -> (String, Captured)
where F: Fn(&str, &Value) -> (u16, Value) + Send + 'static {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let api = format!("http://{}", listener.local_addr().unwrap());
    let captured: Captured = Arc::new(Mutex::new(Vec::new()));
    let cap = captured.clone();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut s) = stream else { continue };
            let mut buf = Vec::new();
            let mut chunk = [0u8; 4096];
            let (mut header_end, mut content_len) = (None, 0usize);
            loop {
                let n = s.read(&mut chunk).unwrap_or(0);
                if n == 0 { break; }
                buf.extend_from_slice(&chunk[..n]);
                if header_end.is_none() {
                    if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                        header_end = Some(pos + 4);
                        let head = String::from_utf8_lossy(&buf[..pos]).to_lowercase();
                        content_len = head.lines()
                            .find_map(|l| l.strip_prefix("content-length:"))
                            .and_then(|v| v.trim().parse().ok()).unwrap_or(0);
                    }
                }
                if let Some(he) = header_end {
                    if buf.len() >= he + content_len { break; }
                }
            }
            let he = header_end.unwrap_or(buf.len());
            let head = String::from_utf8_lossy(&buf[..he]).to_string();
            let auth = head.lines()
                .find(|l| l.to_lowercase().starts_with("authorization:"))
                .map(|l| l.split_once(':').unwrap().1.trim().to_string())
                .unwrap_or_default();
            assert!(head.starts_with("POST /api/credentials/lease"), "path: {head}");
            let body: Value = serde_json::from_slice(&buf[he..]).unwrap_or(json!({}));
            cap.lock().unwrap().push((auth.clone(), body.clone()));
            let (status, resp) = handler(&auth, &body);
            let text = resp.to_string();
            let _ = write!(s, "HTTP/1.1 {status} X\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{text}", text.len());
        }
    });
    (api, captured)
}

/// Mock redeem socket: u32 BE length-prefixed JSON both ways.
fn mock_redeem<F>(dir: &PathBuf, identity: &str, handler: F) -> (String, Arc<Mutex<Vec<Value>>>)
where F: Fn(&Value) -> Value + Send + 'static {
    let path = dir.join(format!("redeem-{identity}.sock"));
    let listener = UnixListener::bind(&path).unwrap();
    let captured = Arc::new(Mutex::new(Vec::new()));
    let cap = captured.clone();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut s) = stream else { continue };
            let mut lenb = [0u8; 4];
            if s.read_exact(&mut lenb).is_err() { continue; }
            let len = u32::from_be_bytes(lenb) as usize;
            let mut buf = vec![0u8; len];
            if s.read_exact(&mut buf).is_err() { continue; }
            let req: Value = serde_json::from_slice(&buf).unwrap_or(json!({}));
            cap.lock().unwrap().push(req.clone());
            let out = handler(&req).to_string();
            let _ = s.write_all(&(out.len() as u32).to_be_bytes());
            let _ = s.write_all(out.as_bytes());
        }
    });
    (path.to_string_lossy().into(), captured)
}

fn cfg(api: String, identity: Option<&str>) -> BrokerConfig {
    BrokerConfig::new(api, TOK.into(), identity.map(|s| s.to_string())).unwrap()
}
fn lease_body(socket: &str, device: &str, operation: &str, identity: &str) -> Value {
    json!({"lease": "lease-1-abcd", "device": device, "operation": operation,
           "acting_identity": identity, "redeem_socket": socket,
           "note": "opaque reference only"})
}

#[test]
fn happy_ssh_auth_lease_then_redeem_no_plaintext_in_debug() {
    let dir = tmp("happy");
    let (sock, redeem_reqs) = mock_redeem(&dir, "harvest-adapter",
        |_| json!({"secret": CANARY, "username": "admin"}));
    let (api, lease_reqs) = mock_lease(move |_, body| {
        (201, lease_body(&sock, body["device"].as_str().unwrap(),
                         body["operation"].as_str().unwrap(), "harvest-adapter"))
    });
    let c = cfg(api, Some("harvest-adapter"));
    let cred = broker_lease(&c, "leaf1", "ssh-auth", 1_000).unwrap();
    assert_eq!(cred.lease.secret(), CANARY);
    assert_eq!(cred.lease.cred_ref, "forgereplica:leaf1");
    assert_eq!(cred.username.as_deref(), Some("admin"));
    assert!(!cred.lease.is_expired(1_000));
    let (auth, body) = &lease_reqs.lock().unwrap()[0];
    assert_eq!(auth, &format!("Bearer {TOK}"));
    assert_eq!(body["device"], "leaf1");
    assert_eq!(body["protocol"], "ssh");
    assert_eq!(body["operation"], "ssh-auth");
    let reqs = redeem_reqs.lock().unwrap();
    assert_eq!(reqs.len(), 1);
    assert_eq!(reqs[0]["lease"], "lease-1-abcd");
    assert_eq!(reqs[0]["identity"], "harvest-adapter");
    assert_eq!(reqs[0]["device"], "leaf1");
    assert_eq!(reqs[0]["operation"], "ssh-auth");
    for dbg in [format!("{cred:?}"), format!("{c:?}"), format!("{:?}", cred.lease)] {
        assert!(!dbg.contains(CANARY), "plaintext in Debug: {dbg}");
        assert!(!dbg.contains(TOK), "token in Debug: {dbg}");
    }
}

#[test]
fn snmp_v2c_uses_snmp_protocol() {
    let dir = tmp("snmp");
    let (sock, _) = mock_redeem(&dir, "harvest-adapter",
        |_| json!({"secret": CANARY, "username": "admin"}));
    let (api, lease_reqs) = mock_lease(move |_, body| {
        (201, lease_body(&sock, "leaf1", body["operation"].as_str().unwrap(), "harvest-adapter"))
    });
    let cred = broker_lease(&cfg(api, None), "leaf1", "snmp-v2c", 0).unwrap();
    assert_eq!(cred.lease.secret(), CANARY);
    assert_eq!(lease_reqs.lock().unwrap()[0].1["protocol"], "snmp");
}

#[test]
fn lease_denied_fails_closed_without_echoing_body() {
    let dir = tmp("denied");
    let (sock, redeem_reqs) = mock_redeem(&dir, "harvest-adapter",
        |_| json!({"secret": CANARY, "username": "admin"}));
    let _ = sock;
    let (api, _) = mock_lease(|_, _| (403, json!({"error": CANARY})));
    let err = broker_lease(&cfg(api, Some("harvest-adapter")), "leaf1", "ssh-auth", 0)
        .unwrap_err();
    assert!(err.contains("403") && err.contains("fail closed"), "{err}");
    assert!(!err.contains(CANARY) && !err.contains(TOK), "{err}");
    assert!(redeem_reqs.lock().unwrap().is_empty(), "redeem must not be attempted");
}

#[test]
fn plaintext_in_lease_response_refused() {
    let dir = tmp("plain");
    let (sock, redeem_reqs) = mock_redeem(&dir, "harvest-adapter",
        |_| json!({"secret": CANARY, "username": "admin"}));
    let (api, _) = mock_lease(move |_, _| {
        let mut b = lease_body(&sock, "leaf1", "ssh-auth", "harvest-adapter");
        b["secret"] = json!(CANARY);
        (201, b)
    });
    let err = broker_lease(&cfg(api, None), "leaf1", "ssh-auth", 0).unwrap_err();
    assert!(err.contains("plaintext"), "{err}");
    assert!(!err.contains(CANARY), "{err}");
    assert!(redeem_reqs.lock().unwrap().is_empty());
}

#[test]
fn scope_identity_and_socket_mismatches_fail_closed() {
    // device scope mismatch
    let dir = tmp("scope");
    let (sock, redeem_reqs) = mock_redeem(&dir, "harvest-adapter",
        |_| json!({"secret": CANARY, "username": "admin"}));
    let s2 = sock.clone();
    let (api, _) = mock_lease(move |_, _| (201, lease_body(&s2, "core1", "ssh-auth", "harvest-adapter")));
    let err = broker_lease(&cfg(api, None), "leaf1", "ssh-auth", 0).unwrap_err();
    assert!(err.contains("scope mismatch"), "{err}");
    assert!(redeem_reqs.lock().unwrap().is_empty());

    // configured identity != acting identity
    let s3 = sock.clone();
    let (api, _) = mock_lease(move |_, _| (201, lease_body(&s3, "leaf1", "ssh-auth", "other-adapter")));
    let err = broker_lease(&cfg(api, Some("harvest-adapter")), "leaf1", "ssh-auth", 0)
        .unwrap_err();
    assert!(err.contains("identity"), "{err}");
    assert!(redeem_reqs.lock().unwrap().is_empty());

    // socket not bound to acting identity
    let wrong = dir.join("redeem-someone-else.sock").to_string_lossy().to_string();
    let (api, _) = mock_lease(move |_, _| (201, lease_body(&wrong, "leaf1", "ssh-auth", "harvest-adapter")));
    let err = broker_lease(&cfg(api, None), "leaf1", "ssh-auth", 0).unwrap_err();
    assert!(err.contains("redeem_socket"), "{err}");
    assert!(redeem_reqs.lock().unwrap().is_empty());
}

#[test]
fn redeem_replay_and_error_body_fail_closed_no_echo() {
    let dir = tmp("replay");
    let uses = Arc::new(AtomicUsize::new(0));
    let u = uses.clone();
    let (sock, _) = mock_redeem(&dir, "harvest-adapter", move |_| {
        if u.fetch_add(1, Ordering::SeqCst) == 0 {
            json!({"secret": CANARY, "username": "admin"})
        } else {
            // core replay denial; body deliberately carries the canary to
            // prove the client never echoes server error text
            json!({"error": format!("lease replay or revoked {CANARY}")})
        }
    });
    let (api, _) = mock_lease(move |_, _| {
        (201, lease_body(&sock, "leaf1", "ssh-auth", "harvest-adapter"))
    });
    let c = cfg(api, Some("harvest-adapter"));
    assert_eq!(broker_lease(&c, "leaf1", "ssh-auth", 0).unwrap().lease.secret(), CANARY);
    let err = broker_lease(&c, "leaf1", "ssh-auth", 0).unwrap_err();
    assert!(err.contains("redeem denied") && err.contains("fail closed"), "{err}");
    assert!(!err.contains(CANARY) && !err.contains(TOK), "{err}");
}

#[test]
fn oversized_redeem_response_fails_closed() {
    let dir = tmp("oversize");
    let path = dir.join("redeem-harvest-adapter.sock");
    let listener = UnixListener::bind(&path).unwrap();
    std::thread::spawn(move || {
        if let Ok((mut s, _)) = listener.accept() {
            let mut lenb = [0u8; 4];
            let _ = s.read_exact(&mut lenb);
            let len = u32::from_be_bytes(lenb) as usize;
            let mut buf = vec![0u8; len];
            let _ = s.read_exact(&mut buf);
            let _ = s.write_all(&((MAX_HUGE) as u32).to_be_bytes());
        }
    });
    const MAX_HUGE: usize = 10_000_000;
    let sock = path.to_string_lossy().to_string();
    let (api, _) = mock_lease(move |_, _| {
        (201, lease_body(&sock, "leaf1", "ssh-auth", "harvest-adapter"))
    });
    let err = broker_lease(&cfg(api, None), "leaf1", "ssh-auth", 0).unwrap_err();
    assert!(err.contains("out of bounds"), "{err}");
}

#[test]
fn unknown1_bad_operation_and_bad_device_never_reach_wire() {
    let c = cfg("http://127.0.0.1:1".into(), None);
    assert!(broker_lease(&c, "unknown1", "ssh-auth", 0).unwrap_err().contains("unknown1"));
    assert!(broker_lease(&c, "leaf1", "telnet-auth", 0).unwrap_err().contains("operation"));
    assert!(broker_lease(&c, "../leaf1", "ssh-auth", 0).unwrap_err().contains("device"));
    assert!(parse_ref("forgereplica:leaf1").unwrap().is_ok());
    assert!(parse_ref("forgereplica:unknown1").unwrap().is_err());
    assert!(parse_ref("env:PW").is_none());
}

#[test]
fn api_url_policy() {
    assert!(BrokerConfig::new("http://192.168.1.18:8421".into(), TOK.into(), None).is_err(),
            "bearer over clear http to LAN must fail closed");
    assert!(BrokerConfig::new("https://192.168.1.18:8421".into(), TOK.into(), None).is_ok());
    assert!(BrokerConfig::new("http://127.0.0.1:8421/".into(), TOK.into(), None).is_ok());
    assert!(BrokerConfig::new("http://user@127.0.0.1:8421".into(), TOK.into(), None).is_err());
    assert!(BrokerConfig::new("http://127.0.0.1:8421".into(), String::new(), None).is_err());
}

#[test]
fn env_vault_path_unchanged_and_no_cross_fallback() {
    let var = format!("FH_FR_TEST_PW_{}", std::process::id());
    std::env::set_var(&var, CANARY);
    let cred = resolve_credential(&format!("env:{var}"), "ssh-auth", None, None, 0).unwrap();
    assert_eq!(cred.lease.secret(), CANARY);
    assert!(cred.username.is_none());
    std::env::remove_var(&var);
    assert!(resolve_credential(&format!("env:{var}"), "ssh-auth", None, None, 0).is_err());
    // unsupported refs still fail, never silently brokered
    assert!(resolve_credential("vault:whatever", "ssh-auth", None, None, 0).is_err());
}

#[test]
fn device_registration_accepts_forgereplica_ref_only_well_formed() {
    let state = tmp("device");
    let c = forgeharvest::m4::open_db(&state).unwrap();
    let d = forgeharvest::m4::upsert_device(&c, &json!({"id":"leaf1","host":"127.0.0.1",
        "port":2201,"adapter":"arista-eos","transport":"ssh","username":"",
        "cred_ref":"forgereplica:leaf1"}), "t").unwrap();
    assert_eq!(d["cred_ref"], "forgereplica:leaf1");
    assert!(forgeharvest::m4::upsert_device(&c,
        &json!({"id":"x","cred_ref":"forgereplica:unknown1"}), "t").is_err());
    assert!(forgeharvest::m4::upsert_device(&c,
        &json!({"id":"y","cred_ref":"forgereplica:../etc"}), "t").is_err());
}
