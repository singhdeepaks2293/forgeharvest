//! ECC P1 regression tests: ForgeReplica API pinning, run_id path
//! traversal, GUI stored-XSS/token storage, honest token persistence
//! (unit side lives in main.rs; session revocation in m6.rs/tests).
use forgeharvest::forgereplica::BrokerConfig;
use forgeharvest::*;
use serde_json::{json, Value};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;

const TOK: &str = concat!("adapter-", "tok-value");

#[test]
fn forgereplica_api_url_policy_metadata_and_encoded_hosts() {
    let ok = |u: &str| BrokerConfig::new(u.into(), TOK.into(), None).is_ok();
    // Explicitly configured loopback (env/CLI) is the lab shape.
    assert!(ok("http://127.0.0.1:8421"));
    assert!(ok("http://localhost:8421"));
    assert!(ok("http://[::1]:8421"));
    assert!(ok("https://192.168.1.18:8421"));
    assert!(ok("https://replica.lab.example:8421"));
    // Metadata / link-local never, even over https.
    for u in ["https://169.254.169.254", "https://169.254.170.2",
              "https://100.100.100.200", "https://169.254.10.1:8421",
              "https://[fe80::1]:8421", "https://[fd00:ec2::254]",
              "https://metadata.google.internal",
              "https://0.0.0.0:8421", "http://169.254.169.254"] {
        assert!(!ok(u), "metadata/link-local must be refused: {u}");
    }
    // Encoded / non-canonical numeric hosts are refused, not
    // reinterpreted by the resolver as loopback.
    for u in ["http://0x7f000001:8421", "http://2130706433:8421",
              "http://0177.0.0.1:8421", "http://127.1:8421",
              "http://127.000.0.1:8421", "https://%31%32%37.0.0.1:8421"] {
        assert!(!ok(u), "encoded host must be refused: {u}");
    }
    // Clear http to non-loopback, bad ports, userinfo.
    for u in ["http://192.168.1.18:8421", "http://replica.lab.example",
              "https://replica.lab.example:0",
              "https://replica.lab.example:99999",
              "https://user@replica.lab.example",
              "ftp://127.0.0.1"] {
        assert!(!ok(u), "must be refused: {u}");
    }
}

#[test]
fn run_id_validation_and_contained_store() {
    for good in ["run-1", "run.sched_2", "A9._-x", "r"] {
        assert!(validate_run_id(good).is_ok(), "{good}");
    }
    for bad in ["", ".", "..", "../evil", "..\\evil", "a/b", "a\\b",
                "/abs/path", ".hidden", "-rf", "a..b", "run id",
                "run'id", "run\"id", "<script>", "run;id", "é"] {
        assert!(validate_run_id(bad).is_err(), "must reject {bad:?}");
    }
    assert!(validate_run_id(&"x".repeat(129)).is_err());

    // finalize/load/mark_interrupted all refuse traversal and write
    // nothing outside the state dir.
    let base = std::env::temp_dir()
        .join(format!("fh-ecc-runid-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&base);
    let state = base.join("state");
    std::fs::create_dir_all(&state).unwrap();
    let opts = CollectOpts { run_id: "run-ecc".into(),
        collected_at: "2026-12-24T00:00:00Z".into(), raw_opt_in: false };
    let mut export = collect_fixture("arista-eos",
        std::path::Path::new("fixtures/eos"), &opts).unwrap();
    export["manifest"]["run_id"] = json!("../evil");
    assert!(finalize_run(&state, &export).is_err());
    assert!(!base.join("evil.export.json").exists(),
            "traversal write escaped the store");
    assert!(load_finalized(&state, "../evil").is_err());
    assert!(mark_interrupted(&state, "../../evil").is_err());
    assert!(!base.join("evil.state.json").exists());

    // Symlink planted in the store must not turn a pull into an
    // arbitrary read, nor a finalize into an arbitrary write.
    export["manifest"]["run_id"] = json!("run-ecc");
    finalize_run(&state, &export).unwrap();
    assert!(load_finalized(&state, "run-ecc").is_ok());
    let outside = base.join("outside.json");
    let outside_before = canonical(&export);
    std::fs::write(&outside, &outside_before).unwrap();
    let link = state.join("run-link.export.json");
    std::os::unix::fs::symlink(&outside, &link).unwrap();
    assert!(load_finalized(&state, "run-link").is_err(),
            "symlinked export must not be pullable");
    export["manifest"]["run_id"] = json!("run-link");
    finalize_run(&state, &export).unwrap();
    assert_eq!(std::fs::read_to_string(&outside).unwrap(), outside_before,
               "finalize must replace the link, not write through it");
    assert!(!link.symlink_metadata().unwrap().file_type().is_symlink());
    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn gui_no_inline_handlers_no_token_storage() {
    let gui = std::fs::read_to_string(
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("src/gui.html"))
        .unwrap();
    assert!(!gui.contains("onclick"), "inline handlers must be gone");
    assert!(!gui.contains("sessionStorage"), "token must not be stored");
    assert!(!gui.contains("localStorage"), "token must not be stored");
    assert!(gui.contains("let memToken"), "memory-only token");
    assert!(gui.contains("addEventListener(\"click\""), "delegated handler");
    // Server data travels via attribute-escaped data-* attributes.
    assert!(gui.contains("data-action=\"view-run\" data-run-id=\"${esc(r.run_id)}\""));
    assert!(gui.contains("data-action=\"identify\" data-id=\"${esc(x.id)}\""));
    assert!(gui.contains("data-delivery-id=\"${esc(r.delivery_id)}\""));
    // esc() covers both quote kinds for attribute context.
    assert!(gui.contains("'\"':\"&quot;\"") && gui.contains("\"'\":\"&#39;\""));
}

// ---------- real binary: operator override + traversal over HTTP ----------
struct App { port: u16, dir: PathBuf, child: std::process::Child,
             op: String, admin: String }
impl Drop for App {
    fn drop(&mut self) { let _ = self.child.kill(); let _ = self.child.wait(); }
}
fn start_app() -> App {
    let port = TcpListener::bind("127.0.0.1:0").unwrap()
        .local_addr().unwrap().port();
    let dir = std::env::temp_dir()
        .join(format!("fh-ecc-app-{}-{port}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let (op, admin) = (format!("op-{}-value", "ecc"),
                       format!("admin-{}-value", "ecc"));
    let users = json!([
        {"name": "op1", "role": "operator",
         "token_hash": sha256_hex(op.as_bytes()), "revoked": false},
        {"name": "breakglass-admin", "role": "admin",
         "token_hash": sha256_hex(admin.as_bytes()), "revoked": false},
        {"name": "consumer1", "role": "consumer",
         "token_hash": sha256_hex(b"consumer-ecc"), "revoked": false},
    ]);
    let users_path = dir.join("users.json");
    std::fs::write(&users_path, users.to_string()).unwrap();
    let child = std::process::Command::new(env!("CARGO_BIN_EXE_forgeharvest"))
        .args(["serve", "--bind", &format!("127.0.0.1:{port}"),
               "--users", users_path.to_str().unwrap(),
               "--state-dir", dir.join("state").to_str().unwrap()])
        .env_remove("FORGEREPLICA_API")
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn().unwrap();
    let app = App { port, dir, child, op, admin };
    for _ in 0..100 {
        if http(&app, "GET", "/", &[], "").0 == 200 { return app; }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    panic!("forgeharvest did not start");
}
fn http(app: &App, method: &str, path: &str,
        headers: &[(&str, &str)], body: &str) -> (u16, String) {
    let Ok(mut stream) = TcpStream::connect(("127.0.0.1", app.port)) else {
        return (0, String::new());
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
    let status: u16 = raw.split_whitespace().nth(1)
        .and_then(|s| s.parse().ok()).unwrap_or(0);
    (status, raw.split_once("\r\n\r\n").map(|(_, b)| b.to_string())
        .unwrap_or_default())
}

#[test]
fn operator_cannot_override_forgereplica_or_traverse_run_id() {
    let app = start_app();
    let op = format!("Bearer {}", app.op);
    let hdrs = [("Authorization", op.as_str()), ("X-Harvest-Request", "1")];
    // Attacker HTTPS and loopback SSRF overrides both rejected before
    // any collect work (adapter token never leaves for them).
    for api in ["https://attacker.example", "http://127.0.0.1:2379",
                "https://169.254.169.254"] {
        let body = json!({"adapter": "arista-eos", "dir": "fixtures/eos",
            "run_id": "run-ecc-override", "forgereplica_api": api}).to_string();
        let (status, resp) = http(&app, "POST", "/api/v1/collect", &hdrs, &body);
        assert_eq!(status, 400, "{api}: {resp}");
        assert!(resp.contains("pinned to server env/config"), "{resp}");
    }
    // Async enqueue rejects too (not just the worker later).
    let body = json!({"async": true, "adapter": "arista-eos",
        "forgereplica_identity": "other"}).to_string();
    let (status, resp) = http(&app, "POST", "/api/v1/jobs", &hdrs, &body);
    assert_eq!(status, 400, "{resp}");

    // run_id traversal rejected; nothing written outside the store.
    for run_id in ["../evil", "../../evil", "/tmp/evil", "a/b", ".."] {
        let body = json!({"adapter": "arista-eos", "dir": "fixtures/eos",
            "run_id": run_id}).to_string();
        let (status, resp) = http(&app, "POST", "/api/v1/collect", &hdrs, &body);
        assert_eq!(status, 400, "{run_id}: {resp}");
        assert!(resp.contains("invalid run_id"), "{resp}");
    }
    assert!(!app.dir.join("evil.export.json").exists());
    assert!(!PathBuf::from("/tmp/evil.export.json").exists());

    // A normal collect still works end to end.
    let body = json!({"adapter": "arista-eos", "dir": "fixtures/eos",
        "run_id": "run-ecc-ok"}).to_string();
    let (status, resp) = http(&app, "POST", "/api/v1/collect", &hdrs, &body);
    assert_eq!(status, 200, "{resp}");
    assert!(resp.contains("run-ecc-ok"), "{resp}");

    // GUI over HTTP carries the same protections.
    let (status, gui) = http(&app, "GET", "/", &[], "");
    assert_eq!(status, 200);
    assert!(!gui.contains("onclick") && !gui.contains("sessionStorage"));

    // Token revoke success path still works when the file is writable
    // (failure honesty is unit-tested in main.rs persist_users).
    let admin = format!("Bearer {}", app.admin);
    let hdrs = [("Authorization", admin.as_str()),
                ("X-Harvest-Request", "1")];
    let (status, resp) = http(&app, "POST", "/api/v1/consumers/consumer1/revoke",
                              &hdrs, "{}");
    assert_eq!(status, 200, "{resp}");
    let on_disk: Value = serde_json::from_str(
        &std::fs::read_to_string(app.dir.join("users.json")).unwrap()).unwrap();
    assert_eq!(on_disk[2]["revoked"], json!(true));
}
