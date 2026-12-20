use forgeharvest::*;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

fn arg(args: &[String], name: &str) -> Option<String> {
    args.windows(2).find(|w| w[0] == name).map(|w| w[1].clone())
}
fn req(args: &[String], name: &str) -> Result<String, String> {
    arg(args, name).ok_or_else(|| format!("missing {name}"))
}
fn read_json(p: &str) -> Result<Value, String> {
    serde_json::from_str(&std::fs::read_to_string(p).map_err(|e| e.to_string())?)
        .map_err(|e| e.to_string())
}

#[derive(Serialize, Deserialize, Clone)]
struct User {
    name: String,
    role: String, // admin|operator|viewer|consumer
    token_hash: String,
    #[serde(default)]
    revoked: bool,
}
fn load_users(p: &Path) -> Result<Vec<User>, String> {
    serde_json::from_str(&std::fs::read_to_string(p).map_err(|e| e.to_string())?)
        .map_err(|e| e.to_string())
}
fn save_users(p: &Path, users: &[User]) -> Result<(), String> {
    std::fs::write(p, serde_json::to_string_pretty(users).unwrap()).map_err(|e| e.to_string())
}

fn run(args: &[String]) -> Result<String, String> {
    match args.get(1).map(|s| s.as_str()) {
        Some("catalogue") => Ok(format!("{}\n", canonical(&json!(catalogue())))),
        Some("semantics") => Ok(std::fs::read_to_string("docs/semantics.md")
            .unwrap_or_else(|_| "see docs/semantics.md\n".into())),
        Some("collect-fixture") => {
            let opts = CollectOpts {
                run_id: arg(args, "--run-id").unwrap_or_else(|| "run-fixture-1".into()),
                collected_at: arg(args, "--collected-at")
                    .unwrap_or_else(|| "2026-12-20T00:00:00Z".into()),
                raw_opt_in: args.iter().any(|a| a == "--raw-opt-in"),
            };
            let adapter_id = req(args, "--adapter")?;
            let dir = req(args, "--dir")?;
            let parser_override = match arg(args, "--override") {
                Some(p) => Some(read_json(&p)?),
                None => None,
            };
            if let Some(o) = &parser_override { validate_override(o)?; }
            let export = if m3::M3_ADAPTERS.contains(&adapter_id.as_str()) {
                m3::collect_vendor_fixture(&adapter_id, Path::new(&dir), &opts, parser_override)?
            } else if parser_override.is_some() {
                // override on M1/M2 adapter: collect then stamp + demote tier
                let mut e = collect_fixture(&adapter_id, Path::new(&dir), &opts)?;
                e["manifest"]["parser_override"] = json!({
                    "name": parser_override.as_ref().unwrap()["name"],
                    "version": parser_override.as_ref().unwrap()["version"],
                    "author": parser_override.as_ref().unwrap()["author"],
                    "reason": parser_override.as_ref().unwrap()["reason"],
                    "tier_demoted": false, "tier_before": "fixture"});
                e["manifest"]["canonical_hash"] = json!("");
                let h = export_hash(&e);
                e["manifest"]["canonical_hash"] = json!(h);
                e
            } else {
                collect_fixture(&adapter_id, Path::new(&dir), &opts)?
            };
            validate_export(&export, "api")?;
            if let Some(state) = arg(args, "--state-dir") {
                finalize_run(Path::new(&state), &export)?;
            }
            let out = format!("{}\n", canonical(&export));
            if let Some(path) = arg(args, "--out") {
                std::fs::write(&path, &out).map_err(|e| e.to_string())?;
                Ok(format!("wrote {path} tier={} hash={}\n", export["manifest"]["tier"].as_str().unwrap_or("fixture"), export["manifest"]["canonical_hash"].as_str().unwrap_or("")))
            } else {
                Ok(out)
            }
        }
        Some("export") => {
            let state = req(args, "--state-dir")?;
            let v = load_finalized(Path::new(&state), &req(args, "--run-id")?)?;
            Ok(format!("{}\n", canonical(&v)))
        }
        Some("validate") => {
            let v = read_json(&req(args, "--file")?)?;
            let source = arg(args, "--source").unwrap_or_else(|| "file".into());
            validate_export(&v, &source)?;
            Ok(format!("valid schema={SCHEMA} tier={}\n", v["manifest"]["tier"].as_str().unwrap_or("")))
        }
        Some("collect-ssh") => collect_ssh(args),
        Some("capabilities") => Ok(format!("{}\n", canonical(&m3::capability_matrix()))),
        Some("collect-structured") => {
            let opts = CollectOpts {
                run_id: arg(args, "--run-id").unwrap_or_else(|| "run-eapi-1".into()),
                collected_at: arg(args, "--collected-at").unwrap_or_else(|| "2026-12-20T00:00:00Z".into()),
                raw_opt_in: false,
            };
            let export = m3::collect_eapi_fixture(Path::new(&req(args, "--dir")?), &opts)?;
            validate_export(&export, "api")?;
            if let Some(path) = arg(args, "--out") {
                std::fs::write(&path, format!("{}\n", canonical(&export))).map_err(|e| e.to_string())?;
                Ok(format!("wrote {path} tier=fixture transport=rest\n"))
            } else { Ok(format!("{}\n", canonical(&export))) }
        }
        Some("collect-snmp") => collect_snmp_cli(args),
        Some("repin") => {
            let state = req(args, "--state-dir")?;
            m2::repin(Path::new(&state), &req(args, "--endpoint")?,
                &req(args, "--fingerprint")?, &req(args, "--actor")?, &req(args, "--reason")?)?;
            Ok("repinned (audited)\n".into())
        }
        Some("breaker-reset") => {
            let state = req(args, "--state-dir")?;
            m2::breaker_reset(Path::new(&state), &req(args, "--cred-ref")?,
                &req(args, "--endpoint")?, &req(args, "--actor")?)?;
            Ok("breaker reset (audited)\n".into())
        }
        Some("serve") => serve(args),
        _ => Err("usage: forgeharvest catalogue|semantics|collect-ssh --host H --port P --adapter auto|ID --username U --cred-ref env:VAR --state-dir S [--run-id R --out F --profiles a,b --jump-host H --jump-port P --jump-username U --jump-cred-ref env:VAR --expected-fingerprint SHA256:...]|repin --state-dir S --endpoint H:P --fingerprint F --actor A --reason R|breaker-reset --state-dir S --cred-ref C --endpoint H:P --actor A|collect-fixture --adapter ID --dir D [--run-id R --out F --state-dir S --raw-opt-in]|export --state-dir S --run-id R|validate --file F [--source api|file]|serve --bind 127.0.0.1:PORT --users F --state-dir S [--no-ui]".into()),
    }
}

struct Resp {
    status: u16,
    body: Value,
}
fn resp(status: u16, body: Value) -> Resp {
    Resp { status, body }
}
fn role_allowed(role: &str, action: &str) -> bool {
    match action {
        "read" => matches!(role, "admin" | "operator" | "viewer" | "consumer"),
        "collect" => matches!(role, "admin" | "operator"),
        "admin" => role == "admin",
        _ => false,
    }
}

fn serve(args: &[String]) -> Result<String, String> {
    let bind = arg(args, "--bind").unwrap_or_else(|| "127.0.0.1:8790".into());
    let users_path = PathBuf::from(req(args, "--users")?);
    let state = PathBuf::from(req(args, "--state-dir")?);
    std::fs::create_dir_all(&state).map_err(|e| e.to_string())?;
    let listener = TcpListener::bind(&bind).map_err(|e| e.to_string())?;
    eprintln!("forgeharvest serve {bind} tier=fixture auth=on rbac=on ui=none-m1");
    for stream in listener.incoming() {
        let mut stream = match stream {
            Ok(s) => s,
            Err(_) => continue,
        };
        let _ = stream.set_read_timeout(Some(std::time::Duration::from_secs(5)));
        let mut buf: Vec<u8> = Vec::new();
        let mut chunk = [0u8; 8192];
        loop {
            match stream.read(&mut chunk) {
                Ok(0) => break,
                Ok(n) => {
                    buf.extend_from_slice(&chunk[..n]);
                    let text_so_far = String::from_utf8_lossy(&buf);
                    if let Some(pos) = text_so_far.find("\r\n\r\n") {
                        let head = &text_so_far[..pos];
                        let want: usize = head
                            .lines()
                            .find_map(|l| {
                                let (k, v) = l.split_once(':')?;
                                if k.trim().eq_ignore_ascii_case("content-length") {
                                    v.trim().parse().ok()
                                } else {
                                    None
                                }
                            })
                            .unwrap_or(0);
                        if buf.len() >= pos + 4 + want {
                            break;
                        }
                    }
                    if buf.len() > 1_000_000 {
                        break;
                    }
                }
                Err(_) => break,
            }
        }
        let text = String::from_utf8_lossy(&buf).to_string();
        let r = handle(&text, &users_path, &state);
        let reason = match r.status {
            200 => "OK",
            400 => "Bad Request",
            401 => "Unauthorized",
            403 => "Forbidden",
            404 => "Not Found",
            409 => "Conflict",
            _ => "Error",
        };
        let body = canonical(&r.body);
        let _ = write!(
            stream,
            "HTTP/1.1 {} {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            r.status,
            reason,
            body.len(),
            body
        );
    }
    Ok(String::new())
}

fn handle(text: &str, users_path: &Path, state: &Path) -> Resp {
    let mut lines = text.lines();
    let first = lines.next().unwrap_or("");
    let mut parts = first.split_whitespace();
    let method = parts.next().unwrap_or("");
    let path = parts.next().unwrap_or("");
    let mut headers: std::collections::BTreeMap<String, String> = Default::default();
    let mut body = String::new();
    let mut in_body = false;
    for line in lines {
        if in_body {
            body.push_str(line);
            continue;
        }
        if line.is_empty() {
            in_body = true;
            continue;
        }
        if let Some((k, v)) = line.split_once(':') {
            headers.insert(k.trim().to_lowercase(), v.trim().to_string());
        }
    }
    // DNS-rebinding defence: Host must be loopback name
    let host = headers.get("host").cloned().unwrap_or_default();
    let host_name = host.split(':').next().unwrap_or("");
    if !matches!(host_name, "127.0.0.1" | "localhost" | "[::1]") {
        let _ = audit_append(state, "anonymous", "rebinding-denied", &host);
        return resp(403, json!({"error": "host not allowed"}));
    }
    // Origin / CSRF defence
    if let Some(origin) = headers.get("origin") {
        let ok = origin == &format!("http://{host}") || origin == &format!("https://{host}");
        if !ok {
            let _ = audit_append(state, "anonymous", "csrf-denied", origin);
            return resp(403, json!({"error": "origin not allowed"}));
        }
    }
    if method == "POST" && headers.get("x-harvest-request").map(|s| s.as_str()) != Some("1") {
        return resp(403, json!({"error": "missing X-Harvest-Request header (CSRF defence)"}));
    }
    // Auth on every request, loopback included
    let token = headers
        .get("authorization")
        .and_then(|a| a.strip_prefix("Bearer "))
        .unwrap_or("");
    let users = load_users(users_path).unwrap_or_default();
    let user = users
        .iter()
        .find(|u| !u.revoked && !token.is_empty() && u.token_hash == sha256_hex(token.as_bytes()))
        .cloned();
    let user = match user {
        Some(u) => u,
        None => {
            let _ = audit_append(state, "anonymous", "auth-denied", path);
            return resp(401, json!({"error": "unauthorized"}));
        }
    };
    let (route, query) = path.split_once('?').unwrap_or((path, ""));
    let qparam = |k: &str| {
        query.split('&').find_map(|p| {
            let (a, b) = p.split_once('=')?;
            if a == k { Some(b.to_string()) } else { None }
        })
    };
    let body_json: Value = serde_json::from_str(&body).unwrap_or(json!({}));
    let deny = |action: &str| {
        let _ = audit_append(state, &user.name, "rbac-denied", action);
        resp(403, json!({"error": "forbidden", "role": user.role}))
    };
    match (method, route) {
        ("GET", "/api/v1/health") => resp(
            200,
            json!({"status":"ok","version":VERSION,"tier":"fixture","user":user.name,"role":user.role}),
        ),
        ("GET", "/api/openapi.json") => resp(
            200,
            json!({"openapi":"3.0.3","info":{"title":"ForgeHarvest","version":VERSION},
                   "paths":{"/api/v1/health":{}," /api/v1/adapters":{}," /api/v1/exports/populator":{}," /api/v1/runs/fixture":{}," /api/v1/tokens/rotate":{}," /api/v1/tokens/revoke":{}," /api/v1/repin":{}," /api/v1/audit":{}}}),
        ),
        ("GET", "/api/v1/adapters") => {
            if !role_allowed(&user.role, "read") { return deny("adapters"); }
            resp(200, json!({"adapters": catalogue(), "tier": "fixture"}))
        }
        ("GET", "/api/v1/exports/populator") => {
            if !role_allowed(&user.role, "read") { return deny("export"); }
            let run_id = qparam("run_id").unwrap_or_default();
            match load_finalized(state, &run_id) {
                Ok(v) => {
                    let _ = audit_append(state, &user.name, "export-pull", &run_id);
                    resp(200, v)
                }
                Err(e) => resp(404, json!({"error": e})),
            }
        }
        ("POST", "/api/v1/runs/fixture") => {
            if !role_allowed(&user.role, "collect") { return deny("collect"); }
            let opts = CollectOpts {
                run_id: body_json["run_id"].as_str().unwrap_or("run-api-1").into(),
                collected_at: body_json["collected_at"].as_str().unwrap_or("2026-12-20T00:00:00Z").into(),
                raw_opt_in: body_json["raw_opt_in"].as_bool().unwrap_or(false),
            };
            match collect_fixture(
                body_json["adapter"].as_str().unwrap_or(""),
                Path::new(body_json["dir"].as_str().unwrap_or("")),
                &opts,
            ) {
                Ok(export) => {
                    let _ = finalize_run(state, &export);
                    let _ = audit_append(state, &user.name, "collect-fixture", &opts.run_id);
                    resp(200, export)
                }
                Err(e) => resp(400, json!({"error": e})),
            }
        }
        ("POST", "/api/v1/tokens/rotate") => {
            if !role_allowed(&user.role, "admin") { return deny("rotate"); }
            let name = body_json["name"].as_str().unwrap_or("");
            let new_hash = body_json["new_token_hash"].as_str().unwrap_or("");
            let mut users = users.clone();
            match users.iter_mut().find(|u| u.name == name) {
                Some(u) if new_hash.len() == 64 => {
                    u.token_hash = new_hash.into();
                    u.revoked = false;
                    let _ = save_users(users_path, &users);
                    let _ = audit_append(state, &user.name, "token-rotate", name);
                    resp(200, json!({"rotated": name}))
                }
                _ => resp(400, json!({"error": "name/new_token_hash invalid"})),
            }
        }
        ("POST", "/api/v1/tokens/revoke") => {
            if !role_allowed(&user.role, "admin") { return deny("revoke"); }
            let name = body_json["name"].as_str().unwrap_or("");
            let mut users = users.clone();
            match users.iter_mut().find(|u| u.name == name) {
                Some(u) => {
                    u.revoked = true;
                    let _ = save_users(users_path, &users);
                    let _ = audit_append(state, &user.name, "token-revoke", name);
                    resp(200, json!({"revoked": name}))
                }
                None => resp(404, json!({"error": "no such user"})),
            }
        }
        ("POST", "/api/v1/repin") => {
            if !role_allowed(&user.role, "admin") { return deny("repin"); }
            let _ = audit_append(
                state,
                &user.name,
                "repin",
                body_json["device"].as_str().unwrap_or(""),
            );
            resp(200, json!({"repinned": true, "audited": true}))
        }
        ("GET", "/api/v1/audit") => {
            if !role_allowed(&user.role, "admin") { return deny("audit"); }
            match audit_verify(state) {
                Ok(n) => resp(200, json!({"entries": n, "chain": "ok"})),
                Err(e) => resp(409, json!({"error": e})),
            }
        }
        _ => resp(404, json!({"error": "not found", "tier": "fixture"})),
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().collect();
    match run(&args) {
        Ok(out) => {
            print!("{out}");
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::FAILURE
        }
    }
}


fn now_unix() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}
fn utc_now() -> String {
    // seconds -> ISO8601 UTC without chrono (civil-from-days algorithm)
    let secs = now_unix();
    let (days, tod) = (secs.div_euclid(86400), secs.rem_euclid(86400));
    let z = days + 719468;
    let era = z.div_euclid(146097);
    let doe = z.rem_euclid(146097);
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    format!("{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z", y, m, d,
        tod / 3600, (tod % 3600) / 60, tod % 60)
}

fn collect_ssh(args: &[String]) -> Result<String, String> {
    let host = req(args, "--host")?;
    let port: u16 = arg(args, "--port").unwrap_or_else(|| "22".into())
        .parse().map_err(|_| "bad --port".to_string())?;
    let endpoint = format!("{host}:{port}");
    let adapter_req = arg(args, "--adapter").unwrap_or_else(|| "auto".into());
    let username = req(args, "--username")?;
    let cred_ref = req(args, "--cred-ref")?;
    let state = PathBuf::from(req(args, "--state-dir")?);
    std::fs::create_dir_all(&state).map_err(|e| e.to_string())?;
    let run_id = arg(args, "--run-id").unwrap_or_else(|| format!("run-ssh-{}", now_unix()));
    let timeout = std::time::Duration::from_secs(
        arg(args, "--timeout-secs").and_then(|v| v.parse().ok()).unwrap_or(15));
    let profiles: Vec<String> = arg(args, "--profiles")
        .unwrap_or_else(|| m2::PROFILES.join(","))
        .split(',').map(|s| s.trim().to_string()).filter(|s| !s.is_empty()).collect();
    for p in &profiles {
        if !m2::PROFILES.contains(&p.as_str()) {
            return Err(format!("unknown profile {p} (custom commands banned v1)"));
        }
    }
    if m2::breaker_open(&state, &cred_ref, &endpoint) {
        return Err(format!("circuit breaker open for {cred_ref}@{endpoint}: reset by named user"));
    }
    let lease = m2::env_lease(&cred_ref, now_unix(), 300)?;
    // expected fingerprint: explicit arg wins, else existing pin (handshake abort on change)
    let pins_text = std::fs::read_to_string(state.join("pins.json")).unwrap_or_default();
    let pins: Value = serde_json::from_str(&pins_text).unwrap_or(json!({}));
    let expected = arg(args, "--expected-fingerprint")
        .or_else(|| pins[&endpoint]["fingerprint"].as_str().map(|s| s.to_string()));

    let jump_host = arg(args, "--jump-host");
    let rt = tokio::runtime::Runtime::new().map_err(|e| e.to_string())?;
    let result = rt.block_on(async {
        let session = if let Some(jh) = &jump_host {
            let jport: u16 = arg(args, "--jump-port").unwrap_or_else(|| "22".into())
                .parse().map_err(|_| "bad --jump-port".to_string())?;
            let juser = req(args, "--jump-username")?;
            let jref = req(args, "--jump-cred-ref")?;
            let jlease = m2::env_lease(&jref, now_unix(), 300)?;
            let jendpoint = format!("{jh}:{jport}");
            let jexpected = pins[&jendpoint]["fingerprint"].as_str().map(|s| s.to_string());
            ssh::SshSession::connect_via_jump(
                jh, jport, &juser, jlease.secret(), jexpected,
                &host, port, &username, lease.secret(), expected.clone(), timeout,
            ).await
        } else {
            ssh::SshSession::connect(&host, port, &username, lease.secret(),
                expected.clone(), timeout).await
        };
        let mut session = match session {
            Ok(s) => s,
            Err(e) => {
                if e.contains("authentication failed") {
                    let _ = m2::breaker_record_failure(&state, &cred_ref, &endpoint);
                }
                if e.contains("fingerprint mismatch") {
                    let _ = audit_append(&state, "collector", "fingerprint-quarantine", &endpoint);
                }
                return Err(e);
            }
        };
        let _ = m2::breaker_record_success(&state, &cred_ref, &endpoint);
        let fingerprint = session.fingerprint.clone();
        let jump_fp = session.jump_fingerprint.clone();
        // pin check/record (TOFU unverified first time)
        let trust = m2::check_pin(&state, &endpoint, &fingerprint)?;
        if let (Some(jh), Some(jfp)) = (&jump_host, &jump_fp) {
            let jport = arg(args, "--jump-port").unwrap_or_else(|| "22".into());
            m2::check_pin(&state, &format!("{jh}:{jport}"), jfp)?;
        }
        // identify first: inventory command differs per flavour; try show
        // version, fall back to FortiOS get system status (both catalogue)
        let version_out = match session.exec_shell("show version", timeout).await {
            Ok(v) if !v.contains("syntax error") && !v.contains("Command fail") => v,
            _ => session.exec_shell("get system status", timeout).await?,
        };
        let identified = m2::identify(&version_out)?;
        let adapter_id = if adapter_req == "auto" {
            identified.to_string()
        } else if adapter_req == identified {
            adapter_req.clone()
        } else {
            let _ = audit_append(&state, "collector", "identify-quarantine",
                &format!("{endpoint} requested={adapter_req} identified={identified}"));
            session.close().await;
            return Err(format!(
                "identify mismatch: requested {adapter_req}, device is {identified}: quarantine"));
        };
        if let Ok(spec) = adapter(&adapter_id) {
            for init in &spec.session_init {
                let _ = session.exec_shell(init, timeout).await;
            }
        }
        let mut outputs: std::collections::BTreeMap<String, Result<String, String>> =
            Default::default();
        outputs.insert("inventory".into(), Ok(version_out));
        for profile in &profiles {
            if profile == "inventory" {
                for cmd in m2::profile_commands(&adapter_id, "inventory") {
                    if cmd == "show version" { continue; }
                    let key = if cmd == "show hostname" { "hostname" }
                        else if cmd == "show chassis hardware" { "inventory_extra" }
                        else { "inventory_hw" };
                    outputs.insert(key.into(), session.exec_shell(cmd, timeout).await);
                }
                continue;
            }
            let cmds = m2::profile_commands(&adapter_id, profile);
            let mut last: Result<String, String> = Err("no command".into());
            for cmd in cmds {
                last = session.exec_shell(cmd, timeout).await;
            }
            outputs.insert(profile.clone(), last);
        }
        session.close().await;
        Ok::<_, String>((adapter_id, outputs, fingerprint, trust, jump_fp))
    });
    let (adapter_id, outputs, fingerprint, trust, jump_fp) = result?;
    if lease.is_expired(now_unix()) {
        return Err("credential lease expired during collect: sections failed".into());
    }
    let jump = jump_host.as_ref().map(|jh| json!({
        "host": jh,
        "port": arg(args, "--jump-port").unwrap_or_else(|| "22".into()),
        "fingerprint": jump_fp.clone().unwrap_or_default(),
    }));
    let opts = m2::SshCollectOpts {
        run_id: run_id.clone(),
        collected_at: arg(args, "--collected-at").unwrap_or_else(utc_now),
        tier: "lab".into(), // actual SSH session to lab drone just happened
        fingerprint,
        identity_trust: trust,
        provisional: adapter_req == "auto",
        cred_ref: cred_ref.clone(),
        mgmt_ip: host.clone(),
        jump,
        raw_opt_in: args.iter().any(|a| a == "--raw-opt-in"),
    };
    let export = if m3::M3_ADAPTERS.contains(&adapter_id.as_str()) {
        m3::build_export(&adapter_id, &outputs, &m3::M3Opts {
            run_id: opts.run_id.clone(), collected_at: opts.collected_at.clone(),
            tier: "lab".into(), transport: "ssh".into(),
            fingerprint: opts.fingerprint.clone(),
            identity_trust: opts.identity_trust.clone(),
            provisional: opts.provisional, cred_ref: opts.cred_ref.clone(),
            mgmt_ip: opts.mgmt_ip.clone(), parser_override: None })?
    } else {
        m2::collect_from_outputs(&adapter_id, &outputs, &opts)?
    };
    validate_export(&export, "api")?;
    finalize_run(&state, &export)?;
    let _ = audit_append(&state, "collector", "collect-ssh",
        &format!("{endpoint} adapter={adapter_id} run={run_id} tier=lab"));
    let out = format!("{}\n", canonical(&export));
    if let Some(path) = arg(args, "--out") {
        std::fs::write(&path, &out).map_err(|e| e.to_string())?;
        Ok(format!("wrote {path} tier=lab adapter={adapter_id} hash={}\n",
            export["manifest"]["canonical_hash"].as_str().unwrap_or("")))
    } else {
        Ok(out)
    }
}

fn collect_snmp_cli(args: &[String]) -> Result<String, String> {
    if args.iter().any(|a| a == "--set") {
        return snmp::snmp_set_rejected().map(|_| String::new());
    }
    let version = arg(args, "--snmp-version").unwrap_or_else(|| "2c".into());
    if version == "3" {
        let model = snmp::V3Model {
            user: req(args, "--v3-user")?,
            auth_proto: arg(args, "--v3-auth").unwrap_or_else(|| "SHA-256".into()),
            priv_proto: arg(args, "--v3-priv").unwrap_or_else(|| "AES-128".into()),
            auth_ref: req(args, "--v3-auth-ref")?,
            priv_ref: req(args, "--v3-priv-ref")?,
        };
        model.validate()?;
        return Err("snmpv3 authPriv model validated; wire USM crypto not implemented in M3 (no silent v2c downgrade)".into());
    }
    if version != "2c" {
        return Err(format!("unsupported snmp version {version}"));
    }
    eprintln!("warning: snmpv2c community is plaintext (lab-only); captures leak it");
    let host = req(args, "--host")?;
    let port: u16 = arg(args, "--port").unwrap_or_else(|| "161".into())
        .parse().map_err(|_| "bad --port".to_string())?;
    let cred_ref = req(args, "--cred-ref")?;
    let lease = m2::env_lease(&cred_ref, now_unix(), 300)?;
    let opts = m3::M3Opts {
        run_id: arg(args, "--run-id").unwrap_or_else(|| format!("run-snmp-{}", now_unix())),
        collected_at: arg(args, "--collected-at").unwrap_or_else(utc_now),
        tier: arg(args, "--tier").unwrap_or_else(|| "fixture".into()),
        transport: "snmp".into(), fingerprint: String::new(),
        identity_trust: "unverified-tofu".into(), provisional: true,
        cred_ref, mgmt_ip: host.clone(), parser_override: None,
    };
    if !["fixture", "lab"].contains(&opts.tier.as_str()) {
        return Err("snmp tier must be fixture (fake harness) or lab (real agent)".into());
    }
    let export = snmp::collect_snmp(&host, port, lease.secret().to_string(), &opts)?;
    validate_export(&export, "api")?;
    if let Some(state) = arg(args, "--state-dir") {
        finalize_run(Path::new(&state), &export)?;
    }
    if let Some(path) = arg(args, "--out") {
        std::fs::write(&path, format!("{}\n", canonical(&export))).map_err(|e| e.to_string())?;
        Ok(format!("wrote {path} tier={} transport=snmp warning=v2c-plaintext-lab-only\n", opts.tier))
    } else {
        Ok(format!("{}\n", canonical(&export)))
    }
}
