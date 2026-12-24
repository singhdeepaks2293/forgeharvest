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

/// Local break-glass admin identity after migration. A Molecule OIDC
/// user named `admin` is a separate shadow user (SQLite, sub-keyed);
/// the local token account must not share that identity, so a local
/// `name=admin, role=admin` entry is renamed to this. The token
/// itself (token_hash), role, and revoked flag are preserved exactly.
const BREAKGLASS_ADMIN: &str = "breakglass-admin";
const USERS_CONFLICT_PREFIX: &str = "users conflict:";

/// Rename a local `admin`/`admin` token account to
/// `breakglass-admin` in place. Returns true when a rename happened.
/// Only that exact name+role pair is touched: a consumer/viewer/
/// operator named `admin` is a different account and stays as-is.
/// If `breakglass-admin` already exists as a different account (or
/// there are several local `admin`/`admin` accounts), this fails
/// loudly — accounts are never merged or dropped silently.
fn migrate_breakglass_admin(users: &mut [User]) -> Result<bool, String> {
    let legacy: Vec<usize> = users.iter().enumerate()
        .filter(|(_, u)| u.name == "admin" && u.role == "admin")
        .map(|(i, _)| i).collect();
    if legacy.is_empty() { return Ok(false); }
    if legacy.len() > 1 {
        return Err(format!(
            "{USERS_CONFLICT_PREFIX} {} local accounts named 'admin' with \
             role 'admin'; rename all but one manually — refusing to \
             merge or drop any account", legacy.len()));
    }
    if users.iter().any(|u| u.name == BREAKGLASS_ADMIN) {
        return Err(format!(
            "{USERS_CONFLICT_PREFIX} local 'admin' (role 'admin') cannot \
             migrate to '{BREAKGLASS_ADMIN}': that name already exists as \
             a different account; rename or remove one manually — \
             refusing to merge or drop either account"));
    }
    users[legacy[0]].name = BREAKGLASS_ADMIN.into();
    Ok(true)
}

/// Load the users file, applying the break-glass migration in memory
/// on every load. The file may be a read-only secret mount that keeps
/// serving the pre-migration `admin` entry, so the rename must not
/// depend on having persisted it. The bool reports whether a rename
/// happened (serve startup uses it to best-effort persist).
fn load_users_migrated(p: &Path) -> Result<(Vec<User>, bool), String> {
    let mut users: Vec<User> =
        serde_json::from_str(&std::fs::read_to_string(p).map_err(|e| e.to_string())?)
            .map_err(|e| e.to_string())?;
    let migrated = migrate_breakglass_admin(&mut users)?;
    Ok((users, migrated))
}
fn load_users(p: &Path) -> Result<Vec<User>, String> {
    Ok(load_users_migrated(p)?.0)
}
fn save_users(p: &Path, users: &[User]) -> Result<(), String> {
    std::fs::write(p, serde_json::to_string_pretty(users).unwrap()).map_err(|e| e.to_string())
}
/// Persist a consumer/token change or fail honestly: a save failure
/// (read-only secret mount, full disk, ...) must never be reported as
/// a successful create/rotate/revoke — the old token would silently
/// keep working while the admin believes it was revoked/rotated.
fn persist_users(p: &Path, users: &[User], what: &str) -> Result<(), Resp> {
    save_users(p, users).map_err(|e| resp(500, json!({
        "error": format!("{what} NOT persisted (users file {}): {e}; \
                          no change took effect", p.display()),
        "persisted": false})))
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
            validate_run_id(&opts.run_id)?;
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
            validate_run_id(&req(args, "--run-id")?)?;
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
        Some("broker-check") => broker_check(args),
        Some("capabilities") => Ok(format!("{}\n", canonical(&m3::capability_matrix()))),
        Some("collect-structured") => {
            let opts = CollectOpts {
                run_id: arg(args, "--run-id").unwrap_or_else(|| "run-eapi-1".into()),
                collected_at: arg(args, "--collected-at").unwrap_or_else(|| "2026-12-20T00:00:00Z".into()),
                raw_opt_in: false,
            };
            validate_run_id(&opts.run_id)?;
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
        Some("bench") => {
            let state = PathBuf::from(req(args, "--state-dir")?);
            let o = m5::BenchOpts {
                devices: arg(args, "--devices").and_then(|v| v.parse().ok()).unwrap_or(500),
                cycles: arg(args, "--cycles").and_then(|v| v.parse().ok()).unwrap_or(1),
                concurrency: arg(args, "--concurrency").and_then(|v| v.parse().ok()).unwrap_or(16),
                fake_ssh_ms: arg(args, "--fake-ssh-ms").and_then(|v| v.parse().ok()).unwrap_or(5),
                fail_every: arg(args, "--fail-every").and_then(|v| v.parse().ok()).unwrap_or(0),
                sites: arg(args, "--sites").and_then(|v| v.parse().ok()).unwrap_or(10),
                adapter: arg(args, "--adapter").unwrap_or_else(|| "arista-eos".into()),
                dir: PathBuf::from(arg(args, "--dir").unwrap_or_else(|| "fixtures/eos".into())),
                run_prefix: arg(args, "--run-prefix").unwrap_or_else(|| "bench".into()),
            };
            let report = m5::bench(&state, &o, &utc_now())?;
            if let Some(path) = arg(args, "--out") {
                std::fs::write(&path, format!("{}\n", canonical(&report)))
                    .map_err(|e| e.to_string())?;
            }
            Ok(format!("{}\n", canonical(&report)))
        }
        Some("prune") => {
            let state = PathBuf::from(req(args, "--state-dir")?);
            let c = m4::open_db(&state)?;
            let days = arg(args, "--retention-days").and_then(|v| v.parse().ok())
                .unwrap_or_else(|| m5::limits(&c).retention_days);
            let dry = args.iter().any(|a| a == "--dry-run");
            Ok(format!("{}\n", canonical(&m5::prune(&c, days, now_unix(), dry)?)))
        }
        Some("backup") => {
            let state = PathBuf::from(req(args, "--state-dir")?);
            let out = PathBuf::from(req(args, "--out")?);
            Ok(format!("{}\n", canonical(&m5::backup(&state, &out, now_unix())?)))
        }
        Some("restore") => {
            let state = PathBuf::from(req(args, "--state-dir")?);
            let src = PathBuf::from(req(args, "--in")?);
            let force = args.iter().any(|a| a == "--force");
            Ok(format!("{}\n", canonical(&m5::restore(&state, &src, force, now_unix())?)))
        }
        Some("recover") => {
            let state = PathBuf::from(req(args, "--state-dir")?);
            Ok(format!("{}\n", canonical(&m5::recover(&state, &utc_now())?)))
        }
        Some("metrics") => {
            let state = PathBuf::from(req(args, "--state-dir")?);
            if args.iter().any(|a| a == "--prometheus") {
                Ok(m5::metrics_prometheus(&state, now_unix()))
            } else {
                Ok(format!("{}\n", canonical(&m5::metrics(&state, now_unix()))))
            }
        }
        _ => Err("usage: forgeharvest catalogue|semantics|collect-ssh --host H --port P --adapter auto|ID --username U --cred-ref env:VAR|forgereplica:<device> --state-dir S [--forgereplica-api URL --forgereplica-identity ID] | broker-check --forgereplica-device ID [--operation ssh-auth|snmp-v2c|snmp-v3|enable-auth --forgereplica-api URL --forgereplica-identity ID] (env FORGEREPLICA_API/FORGEREPLICA_ADAPTER_TOKEN/FORGEREPLICA_IDENTITY) [--run-id R --out F --profiles a,b --jump-host H --jump-port P --jump-username U --jump-cred-ref env:VAR --expected-fingerprint SHA256:...]|repin --state-dir S --endpoint H:P --fingerprint F --actor A --reason R|breaker-reset --state-dir S --cred-ref C --endpoint H:P --actor A|collect-fixture --adapter ID --dir D [--run-id R --out F --state-dir S --raw-opt-in]|export --state-dir S --run-id R|validate --file F [--source api|file]|bench --state-dir S [--devices 500 --cycles 1 --concurrency 16 --fake-ssh-ms 5 --fail-every 0 --sites 10 --out F]|prune --state-dir S [--dry-run --retention-days N]|backup --state-dir S --out F|restore --state-dir S --in F [--force]|recover --state-dir S|metrics --state-dir S [--prometheus]|serve --bind 127.0.0.1:PORT --users F --state-dir S [--no-ui] (env FORGEHARVEST_ALLOWED_HOSTS=exact-host[,host:port] adds trusted GUI/API/OIDC Host values; loopback always allowed)".into()),
    }
}

struct Resp {
    status: u16,
    body: Value,
    text: Option<(String, String)>, // (content-type, body) for GUI HTML
    headers: Vec<(String, String)>, // extra headers (OIDC Location/Set-Cookie)
}
fn resp(status: u16, body: Value) -> Resp {
    Resp { status, body, text: None, headers: Vec::new() }
}
fn redirect(location: &str, set_cookie: Option<String>) -> Resp {
    let mut headers = vec![("Location".into(), location.to_string())];
    if let Some(c) = set_cookie { headers.push(("Set-Cookie".into(), c)); }
    Resp { status: 302, body: json!({"redirect": location}),
           text: Some(("text/plain".into(), String::new())), headers }
}
fn role_allowed(role: &str, action: &str) -> bool {
    match action {
        "read" => matches!(role, "admin" | "operator" | "viewer"),
        "collect" => matches!(role, "admin" | "operator"),
        "admin" => role == "admin",
        "consumer" => matches!(role, "admin" | "consumer"),
        "any" => matches!(role, "admin" | "operator" | "viewer" | "consumer"),
        _ => false,
    }
}
fn audit(state: &Path, actor: &str, action: &str, detail: &str) {
    let hash = audit_append(state, actor, action, detail).unwrap_or_default();
    if let Ok(c) = m4::open_db(state) {
        m4::audit_db(&c, actor, action, detail, &hash, &utc_now());
    }
}

/// Device cred_ref wins; a bare `forgereplica_device` in the collect body
/// only fills an empty cred_ref (never overrides a configured credential).
fn collect_cred_ref(device: &Value, body: &Value) -> String {
    let cred = device["cred_ref"].as_str().unwrap_or("");
    if !cred.is_empty() { return cred.to_string(); }
    match body["forgereplica_device"].as_str().filter(|s| !s.is_empty()) {
        Some(d) => format!("forgereplica:{d}"),
        None => String::new(),
    }
}
/// The ForgeReplica broker base URL and identity are pinned to the
/// serve process env/config (FORGEREPLICA_API / FORGEREPLICA_IDENTITY).
/// An operator collect request must never redirect the adapter token
/// to an attacker HTTPS endpoint or a loopback SSRF target, so the
/// override fields are rejected outright (not silently honoured).
fn reject_forgereplica_override(body: &Value) -> Result<(), String> {
    for field in ["forgereplica_api", "forgereplica_identity"] {
        if body.get(field).map(|v| !v.is_null()).unwrap_or(false) {
            return Err(format!(
                "{field} override rejected: ForgeReplica API/identity are \
                 pinned to server env/config, not per-request"));
        }
    }
    Ok(())
}

/// Metadata-only broker smoke: lease + redeem, report device/operation/
/// username and that a secret was present — never the secret itself.
/// Burns one single-use lease (a fresh lease is issued per check).
fn broker_check(args: &[String]) -> Result<String, String> {
    let device = req(args, "--forgereplica-device")?;
    let operation = arg(args, "--operation").unwrap_or_else(|| "ssh-auth".into());
    let cfg = forgereplica::BrokerConfig::from_env(
        arg(args, "--forgereplica-api").as_deref(),
        arg(args, "--forgereplica-identity").as_deref())?;
    let cred = forgereplica::broker_lease(&cfg, &device, &operation, now_unix())?;
    Ok(format!("forgereplica broker ok device={} operation={} username={} secret_present={}\n",
        cred.device, cred.operation,
        cred.username.as_deref().unwrap_or(""),
        cred.lease.secret_len() > 0))
}

/// Execute one collect (fixture dir, device fixture/ssh/snmp). Job + run in SQLite.
fn execute_collect(state: &Path, body: &Value, actor: &str, kind: &str) -> Result<Value, (u16, String)> {
    reject_forgereplica_override(body).map_err(|e| (400, e))?;
    if let Some(r) = body["run_id"].as_str() {
        validate_run_id(r).map_err(|e| (400, e))?;
    }
    let c = m4::open_db(state).map_err(|e| (500, e))?;
    let device_id = body["device_id"].as_str().unwrap_or("").to_string();
    let device = if device_id.is_empty() { None } else {
        Some(m4::get_device(&c, &device_id).map_err(|e| (500, e))?
            .ok_or((404, format!("no such device {device_id}")))?)
    };
    if let Some(d) = &device {
        if d["status"] == "quarantined" || d["status"] == "rejected" {
            return Err((409, format!("device {device_id} is {}: confirm/repin first", d["status"])));
        }
        // per-device single-flight (excluding own pre-claimed worker job)
        let own_job = body["job_id"].as_str().unwrap_or("");
        let running = m4::list_jobs(&c).unwrap_or_default().into_iter()
            .any(|j| j["device_id"] == device_id.as_str() && j["status"] == "running"
                 && j["id"].as_str() != Some(own_job));
        if running { return Err((409, format!("collect already running for {device_id} (single-flight)"))); }
    }
    let run_id = body["run_id"].as_str().map(|s| s.to_string())
        .unwrap_or_else(|| format!("run-{}", now_unix()));
    let job_id = body["job_id"].as_str().map(|s| s.to_string())
        .unwrap_or_else(|| format!("job-{run_id}"));
    // M5: queue backpressure + circuit breaker + bounded concurrency
    let limits = m5::limits(&c);
    let site = device.as_ref().and_then(|d| d["site"].as_str()).unwrap_or("default").to_string();
    let cred_ref = device.as_ref().and_then(|d| d["cred_ref"].as_str()).unwrap_or("").to_string();
    let breaker_key = m5::breaker_key(&site, &cred_ref);
    let preclaimed = m4::get_job(&c, &job_id).ok().flatten()
        .map(|j| j["status"] == "running").unwrap_or(false);
    if !preclaimed {
        if let Err(retry) = m5::check_queue(&c, &limits, &device_id) {
            return Err((429, canonical(&json!({"error": "queue full (backpressure)",
                "queue_capacity": limits.queue_capacity, "retry_after_secs": retry}))));
        }
    }
    if let Err(retry) = m5::breaker_check(&c, &breaker_key, now_unix()) {
        if preclaimed { let _ = m4::update_job(&c, &job_id, "queued", "", "breaker open", &utc_now()); }
        return Err((429, canonical(&json!({"error": "circuit breaker open",
            "breaker_key": breaker_key, "retry_after_secs": retry}))));
    }
    let permit_key = if device_id.is_empty() { run_id.clone() } else { device_id.clone() };
    let _permit = match m5::try_acquire(&limits, &permit_key, &site, &cred_ref) {
        Ok(p) => p,
        Err(scope) => {
            if preclaimed { let _ = m4::update_job(&c, &job_id, "queued", "", "admission full", &utc_now()); }
            return Err((429, canonical(&json!({"error": "concurrency limit (backpressure)",
                "scope": scope, "retry_after_secs": 1 + m5::jitter_secs(&permit_key, 5)}))));
        }
    };
    if !preclaimed {
        m4::create_job_body(&c, &job_id, &device_id, kind, body, &utc_now())
            .map_err(|e| (500, e))?;
    }
    m4::update_job(&c, &job_id, "running", &run_id, "", &utc_now()).map_err(|e| (500, e))?;
    let result: Result<Value, String> = (|| {
        let transport = device.as_ref().map(|d| d["transport"].as_str().unwrap_or("fixture").to_string())
            .unwrap_or_else(|| "fixture".into());
        match transport.as_str() {
            "ssh" => {
                let d = device.as_ref().unwrap();
                let cred = collect_cred_ref(d, body);
                let mut a: Vec<String> = vec!["forgeharvest".into(), "collect-ssh".into(),
                    "--host".into(), d["host"].as_str().unwrap_or("").into(),
                    "--port".into(), d["port"].as_i64().unwrap_or(22).to_string(),
                    "--adapter".into(), body["adapter"].as_str()
                        .unwrap_or(d["adapter"].as_str().unwrap_or("auto")).into(),
                    "--username".into(), d["username"].as_str().unwrap_or("").into(),
                    "--cred-ref".into(), cred,
                    "--state-dir".into(), state.to_string_lossy().into(),
                    "--run-id".into(), run_id.clone()];
                if body["raw_opt_in"].as_bool().unwrap_or(false) { a.push("--raw-opt-in".into()); }
                collect_ssh(&a)?;
                load_finalized(state, &run_id)
            }
            "snmp" => {
                let d = device.as_ref().unwrap();
                let a: Vec<String> = vec!["forgeharvest".into(), "collect-snmp".into(),
                    "--host".into(), d["host"].as_str().unwrap_or("").into(),
                    "--port".into(), d["port"].as_i64().unwrap_or(161).to_string(),
                    "--cred-ref".into(), collect_cred_ref(d, body),
                    "--state-dir".into(), state.to_string_lossy().into(),
                    "--run-id".into(), run_id.clone(), "--tier".into(), "lab".into()];
                collect_snmp_cli(&a)?;
                load_finalized(state, &run_id)
            }
            _ => {
                let adapter_id = body["adapter"].as_str()
                    .or_else(|| device.as_ref().and_then(|d| d["adapter"].as_str()))
                    .unwrap_or("").to_string();
                let dir = body["dir"].as_str()
                    .or_else(|| device.as_ref().and_then(|d| d["fixture_dir"].as_str()))
                    .unwrap_or("").to_string();
                if adapter_id.is_empty() || adapter_id == "auto" || dir.is_empty() {
                    return Err("fixture collect needs adapter + dir (or device with fixture_dir)".into());
                }
                let opts = CollectOpts { run_id: run_id.clone(),
                    collected_at: body["collected_at"].as_str().unwrap_or(&utc_now()).into(),
                    raw_opt_in: body["raw_opt_in"].as_bool().unwrap_or(false) };
                let export = if m3::M3_ADAPTERS.contains(&adapter_id.as_str()) {
                    m3::collect_vendor_fixture(&adapter_id, Path::new(&dir), &opts, None)?
                } else {
                    collect_fixture(&adapter_id, Path::new(&dir), &opts)?
                };
                validate_export(&export, "api")?;
                finalize_run(state, &export)?;
                Ok(export)
            }
        }
    })();
    match result {
        Ok(export) => {
            let _ = m5::breaker_record(&c, &limits, &breaker_key, true, now_unix());
            m4::record_run(&c, &device_id, &export, &utc_now()).map_err(|e| (500, e))?;
            m4::update_job(&c, &job_id, "done", &run_id,
                &format!("tier={}", export["manifest"]["tier"].as_str().unwrap_or("")), &utc_now())
                .map_err(|e| (500, e))?;
            audit(state, actor, "collect", &format!("{kind} device={device_id} run={run_id} tier={}",
                export["manifest"]["tier"].as_str().unwrap_or("")));
            let job = m4::get_job(&c, &job_id).ok().flatten().unwrap_or(json!({}));
            Ok(json!({"job": job, "run_id": run_id, "tier": export["manifest"]["tier"],
                      "canonical_hash": export["manifest"]["canonical_hash"], "export": export}))
        }
        Err(e) => {
            let opened = m5::breaker_record(&c, &limits, &breaker_key, false, now_unix())
                .unwrap_or(false);
            if opened { audit(state, actor, "breaker-open", &breaker_key); }
            let _ = m4::update_job(&c, &job_id, "failed", &run_id, &e, &utc_now());
            audit(state, actor, "collect-failed", &format!("{kind} device={device_id} run={run_id}: {e}"));
            Err((400, e))
        }
    }
}

fn scheduler_tick(state: &Path, actor: &str) -> Value {
    let mut ran = Vec::new();
    if let Ok(c) = m4::open_db(state) {
        let enabled = m4::get_settings(&c).map(|s| s["schedule_enabled"] != "false").unwrap_or(true);
        if enabled {
            for s in m4::due_schedules(&c, now_unix()).unwrap_or_default() {
                let body = json!({"device_id": s["device_id"],
                    "run_id": format!("run-sched-{}-{}", s["id"].as_str().unwrap_or(""), now_unix())});
                let r = execute_collect(state, &body, actor, "scheduled");
                let _ = m4::mark_schedule_ran(&c, s["id"].as_str().unwrap_or(""), now_unix());
                // M5 jitter: spread next runs so fleet does not stampede
                let jit = m5::jitter_secs(&format!("{}-{}", s["id"].as_str().unwrap_or(""),
                    now_unix() / 86400), m5::limits(&c).jitter_secs);
                let _ = c.execute("UPDATE schedules SET next_run_unix=next_run_unix+?2 WHERE id=?1",
                    rusqlite::params![s["id"].as_str().unwrap_or(""), jit]);
                ran.push(json!({"schedule": s["id"], "ok": r.is_ok(),
                    "run_id": r.as_ref().map(|v| v["run_id"].clone()).unwrap_or(Value::Null),
                    "error": r.err().map(|(_, e)| e)}));
            }
        }
    }
    json!({"ran": ran, "note": "scheduled collect is read-only; never triggers Populator apply/ticket"})
}

fn serve(args: &[String]) -> Result<String, String> {
    let bind = arg(args, "--bind").unwrap_or_else(|| "127.0.0.1:8790".into());
    let users_path = PathBuf::from(req(args, "--users")?);
    let state = PathBuf::from(req(args, "--state-dir")?);
    let ui = !args.iter().any(|a| a == "--no-ui");
    // Validate trusted Host configuration before opening state or
    // accepting work: a typo must fail loudly, never widen or silently
    // narrow the DNS-rebinding defence.
    let allowed_hosts = host_guard::AllowedHosts::from_env()?;
    // Validate the users file before accepting work: a local
    // `admin`/`admin` break-glass account migrates to
    // `breakglass-admin` (token unchanged) so the Molecule OIDC
    // `admin` shadow user stays a separate identity. Persist the
    // rename best-effort — the file may be a read-only secret mount,
    // in which case warn and continue: load_users re-applies the
    // migration in memory on every load. A name conflict (a different
    // `breakglass-admin` already exists) fails startup loudly;
    // accounts are never merged or dropped.
    match load_users_migrated(&users_path) {
        Ok((users, true)) => match save_users(&users_path, &users) {
            Ok(()) => eprintln!(
                "forgeharvest: migrated local break-glass admin 'admin' -> \
                 '{BREAKGLASS_ADMIN}' in {} (token unchanged; Molecule OIDC \
                 'admin' is a separate shadow user)", users_path.display()),
            Err(e) => eprintln!(
                "warning: migrated local break-glass admin 'admin' -> \
                 '{BREAKGLASS_ADMIN}' in memory but could not persist {} \
                 ({e}); continuing — the migration is re-applied on every \
                 load (read-only users file?)", users_path.display()),
        },
        Ok((_, false)) => {}
        Err(e) if e.starts_with(USERS_CONFLICT_PREFIX) => {
            return Err(format!("users file {}: {e}", users_path.display()));
        }
        Err(e) => eprintln!(
            "warning: could not load users file {} ({e}); local token auth \
             will deny until it is fixed (OIDC unaffected)",
            users_path.display()),
    }
    std::fs::create_dir_all(&state).map_err(|e| e.to_string())?;
    if let Ok(c) = m4::open_db(&state) { m4::import_legacy_runs(&c, &state, &utc_now()); }
    // M5 crash recovery before accepting work
    match m5::recover(&state, &utc_now()) {
        Ok(v) if !v["interrupted_jobs"].as_array().map(|a| a.is_empty()).unwrap_or(true) =>
            eprintln!("forgeharvest recover: {}", canonical(&v)),
        _ => {}
    }
    // M5 worker pool for async queued jobs (bounded; admission inside execute)
    {
        let workers = m4::open_db(&state).map(|c| m5::limits(&c).workers).unwrap_or(4);
        for _ in 0..workers {
            let st = state.clone();
            std::thread::spawn(move || loop {
                let claimed = m4::open_db(&st).ok()
                    .and_then(|c| m4::claim_next_job(&c, &utc_now()).ok().flatten());
                match claimed {
                    Some(v) => {
                        let mut body = v["body"].clone();
                        body["job_id"] = v["job"]["id"].clone();
                        if body["run_id"].as_str().unwrap_or("").is_empty() {
                            body["run_id"] = json!(format!("run-{}-{}",
                                v["job"]["id"].as_str().unwrap_or("job"), now_unix()));
                        }
                        match execute_collect(&st, &body, "worker", "queued") {
                            Err((400, e)) => {
                                // e.g. queued body carrying a rejected
                                // forgereplica override / bad run_id:
                                // fail the job, never leave it running.
                                if let Ok(c) = m4::open_db(&st) {
                                    let _ = m4::update_job(&c,
                                        v["job"]["id"].as_str().unwrap_or(""),
                                        "failed", "", &e, &utc_now());
                                }
                            }
                            Err((429, _)) | Err((409, _)) => {
                                // backpressure/single-flight: requeue, retry later
                                if let Ok(c) = m4::open_db(&st) {
                                    let _ = c.execute(
                                        "UPDATE jobs SET status='queued' WHERE id=?1 AND status='running'",
                                        rusqlite::params![v["job"]["id"].as_str().unwrap_or("")]);
                                }
                                std::thread::sleep(std::time::Duration::from_millis(200));
                            }
                            _ => {}
                        }
                    }
                    None => std::thread::sleep(std::time::Duration::from_millis(200)),
                }
            });
        }
    }
    // scheduler thread: due schedules -> collect queue execution
    {
        let st = state.clone();
        std::thread::spawn(move || loop {
            std::thread::sleep(std::time::Duration::from_secs(2));
            let _ = scheduler_tick(&st, "scheduler");
        });
    }
    let listener = TcpListener::bind(&bind).map_err(|e| e.to_string())?;
    eprintln!("forgeharvest serve {bind} ui={} auth=on rbac=on allowed_hosts={} sqlite={}",
        if ui { "on" } else { "off" }, allowed_hosts.display_list(),
        m4::db_path(&state).display());
    for stream in listener.incoming() {
        let stream = match stream { Ok(s) => s, Err(_) => continue };
        let (users_path, state, allowed_hosts) =
            (users_path.clone(), state.clone(), allowed_hosts.clone());
        std::thread::spawn(move || {
        let mut stream = stream;
        let _ = stream.set_read_timeout(Some(std::time::Duration::from_secs(10)));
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
                        let want: usize = head.lines().find_map(|l| {
                            let (k, v) = l.split_once(':')?;
                            if k.trim().eq_ignore_ascii_case("content-length") {
                                v.trim().parse().ok()
                            } else { None }
                        }).unwrap_or(0);
                        if buf.len() >= pos + 4 + want { break; }
                    }
                    if buf.len() > 2_000_000 { break; }
                }
                Err(_) => break,
            }
        }
        let text = String::from_utf8_lossy(&buf).to_string();
        let r = handle(&text, &users_path, &state, ui, &allowed_hosts);
        let reason = match r.status {
            200 => "OK", 201 => "Created", 400 => "Bad Request", 401 => "Unauthorized",
            302 => "Found", 403 => "Forbidden", 404 => "Not Found", 409 => "Conflict",
            429 => "Too Many Requests", 503 => "Service Unavailable", _ => "Error",
        };
        let (ctype, body) = match &r.text {
            Some((ct, b)) => (ct.clone(), b.clone()),
            None => ("application/json".into(), canonical(&r.body)),
        };
        let retry = if r.status == 429 {
            r.body["retry_after_secs"].as_i64()
                .map(|n| format!("Retry-After: {n}\r\n")).unwrap_or_default()
        } else { String::new() };
        let extra: String = r.headers.iter()
            .map(|(k, v)| format!("{k}: {v}\r\n")).collect();
        let response = format!(
            "HTTP/1.1 {} {}\r\nContent-Type: {}\r\nContent-Length: {}\r\nConnection: close\r\nX-Content-Type-Options: nosniff\r\n{}{}\r\n{}",
            r.status, reason, ctype, body.len(), retry, extra, body);
        let _ = stream.write_all(response.as_bytes());
        });
    }
    Ok(String::new())
}

fn governance(state: &Path) -> Value {
    let c = m4::open_db(state).ok();
    let devices = c.as_ref().and_then(|c| m4::list_devices(c).ok()).unwrap_or_default();
    let audit_rows = c.as_ref().and_then(|c| m4::list_audit(c, 500).ok()).unwrap_or_default();
    let count = |action: &str| audit_rows.iter().filter(|a| a["action"] == action).count();
    let breakers: Value = std::fs::read_to_string(state.join("breakers.json"))
        .ok().and_then(|t| serde_json::from_str(&t).ok()).unwrap_or(json!({}));
    json!({
        "auth_denied": count("auth-denied"), "rbac_denied": count("rbac-denied"),
        "csrf_denied": count("csrf-denied"), "rebinding_denied": count("rebinding-denied"),
        "fingerprint_quarantine": count("fingerprint-quarantine"),
        "identify_quarantine": count("identify-quarantine"),
        "quarantined_devices": devices.iter()
            .filter(|d| d["status"] == "quarantined" || d["status"] == "rejected")
            .map(|d| json!({"id": d["id"], "status": d["status"], "since": d["updated_at"]}))
            .collect::<Vec<_>>(),
        "provisional_devices": devices.iter().filter(|d| d["status"] == "provisional").count(),
        "breakers": breakers,
        "raw_evidence": c.as_ref().and_then(|c| m4::raw_meta(c).ok()).unwrap_or_default(),
    })
}

fn handle(text: &str, users_path: &Path, state: &Path, ui: bool,
          allowed_hosts: &host_guard::AllowedHosts) -> Resp {
    let mut lines = text.lines();
    let first = lines.next().unwrap_or("");
    let mut parts = first.split_whitespace();
    let method = parts.next().unwrap_or("").to_string();
    let path = parts.next().unwrap_or("").to_string();
    let mut headers: std::collections::BTreeMap<String, String> = Default::default();
    let mut body = String::new();
    let mut in_body = false;
    for line in lines {
        if in_body { body.push_str(line); continue; }
        if line.is_empty() { in_body = true; continue; }
        if let Some((k, v)) = line.split_once(':') {
            headers.insert(k.trim().to_lowercase(), v.trim().to_string());
        }
    }
    let host = headers.get("host").cloned().unwrap_or_default();
    if !allowed_hosts.allows_host_header(&host) {
        audit(state, "anonymous", "rebinding-denied", &host);
        return resp(403, json!({"error": "host not allowed"}));
    }
    if let Some(origin) = headers.get("origin") {
        if !allowed_hosts.origin_matches_host(origin, &host) {
            audit(state, "anonymous", "csrf-denied", origin);
            return resp(403, json!({"error": "origin not allowed"}));
        }
    }
    let (route, query) = path.split_once('?').unwrap_or((path.as_str(), ""));
    let route = route.to_string();
    let query = query.to_string();
    // GUI shell carries no data; all data APIs below require auth.
    if method == "GET" && route == "/" {
        if !ui { return resp(404, json!({"error": "ui disabled (--no-ui)", "api": "/api/openapi.json"})); }
        return Resp { status: 200, body: json!({}), headers: Vec::new(),
            text: Some(("text/html; charset=utf-8".into(), include_str!("gui.html").into())) };
    }
    // --- M6 Molecule OIDC relying party (public; state/nonce protect
    // the callback, session cookie is HttpOnly+SameSite=Lax) ---
    if route.starts_with("/auth/oidc/") {
        let cfg = m6::OidcConfig::from_env();
        let qparam = |k: &str| query.split('&').find_map(|p| {
            let (a, b) = p.split_once('=')?;
            if a == k { Some(m6::url_decode(b)) } else { None }
        });
        let cookie_token = headers.get("cookie").map(|h| h.split(';')
            .filter_map(|p| p.trim().split_once('='))
            .find(|(k, _)| *k == m6::SESSION_COOKIE)
            .map(|(_, v)| v.to_string()).unwrap_or_default())
            .unwrap_or_default();
        match (method.as_str(), route.as_str()) {
            ("GET", "/auth/oidc/status") => return resp(200, json!({
                "sso_configured": cfg.is_some(),
                "client_id": cfg.as_ref().map(|c| c.client_id.clone()),
                "login": "/auth/oidc/login",
                "break_glass": "local token sign-in (local admin identity: breakglass-admin)"})),
            ("GET", "/auth/oidc/login") => {
                let Some(cfg) = cfg else {
                    return resp(503, json!({"error":
                        "SSO not configured (MOLECULE_OIDC_* env unset)"}));
                };
                let c = match m4::open_db(state) {
                    Ok(c) => c, Err(e) => return resp(500, json!({"error": e})) };
                return match m6::begin_login(&c, &cfg, now_unix()) {
                    Ok(url) => redirect(&url, None),
                    Err(e) => { audit(state, "anonymous", "oidc-login-denied", &e);
                                resp(503, json!({"error": e})) }
                };
            }
            ("GET", "/auth/oidc/callback") => {
                let Some(cfg) = cfg else {
                    return resp(503, json!({"error": "SSO not configured"}));
                };
                if let Some(e) = qparam("error") {
                    audit(state, "anonymous", "oidc-login-denied",
                          &format!("issuer error {e}"));
                    return resp(401, json!({"error": format!("issuer error: {e}")}));
                }
                let c = match m4::open_db(state) {
                    Ok(c) => c, Err(e) => return resp(500, json!({"error": e})) };
                return match m6::complete_callback(&c, &cfg,
                        &qparam("code").unwrap_or_default(),
                        &qparam("state").unwrap_or_default(), now_unix()) {
                    Ok((claims, session)) => {
                        audit(state, &claims.name, "oidc-login",
                            &format!("sub={} role {}->{}", claims.sub,
                                     claims.raw_role, claims.role));
                        redirect("/", Some(m6::session_cookie_header(&cfg, &session)))
                    }
                    Err(e) => {
                        audit(state, "anonymous", "oidc-login-denied", &e);
                        let status = if e.starts_with("forbidden:") { 403 } else { 401 };
                        resp(status, json!({"error": e}))
                    }
                };
            }
            ("GET", "/auth/oidc/logout") | ("POST", "/auth/oidc/logout") => {
                if method == "POST"
                    && headers.get("x-harvest-request").map(|s| s.as_str()) != Some("1") {
                    return resp(403, json!({"error":
                        "missing X-Harvest-Request header (CSRF defence)"}));
                }
                if let Ok(c) = m4::open_db(state) {
                    if let Some((name, _, _)) =
                        m6::session_user(&c, &cookie_token, now_unix()) {
                        audit(state, &name, "oidc-logout", "");
                    }
                    m6::delete_session(&c, &cookie_token);
                }
                let target = cfg.as_ref()
                    .map(|c| m6::logout_url(c, now_unix()))
                    .unwrap_or_else(|| "/".into());
                return redirect(&target,
                                Some(m6::clear_cookie_header(cfg.as_ref())));
            }
            _ => return resp(404, json!({"error": "not found"})),
        }
    }
    if matches!(method.as_str(), "POST" | "PUT" | "DELETE")
        && headers.get("x-harvest-request").map(|s| s.as_str()) != Some("1") {
        return resp(403, json!({"error": "missing X-Harvest-Request header (CSRF defence)"}));
    }
    let token = headers.get("authorization")
        .and_then(|a| a.strip_prefix("Bearer ")).unwrap_or("").to_string();
    // load_users re-applies the break-glass `admin` ->
    // `breakglass-admin` migration in memory on every load (the file
    // may be a read-only secret mount). A name conflict introduced
    // after startup fails loudly here instead of silently dropping
    // local accounts; other load errors keep the legacy behaviour
    // (no local users, OIDC still possible).
    let users = match load_users(users_path) {
        Ok(users) => users,
        Err(e) if e.starts_with(USERS_CONFLICT_PREFIX) => {
            audit(state, "anonymous", "users-conflict", &e);
            return resp(500, json!({"error": e}));
        }
        Err(_) => Vec::new(),
    };
    // 1) break-glass local token (identity `breakglass-admin` after
    // migration), 2) OIDC Bearer JWT, 3) OIDC session cookie — the
    // OIDC `admin` shadow user is separate from the local account.
    // Viewer stays read-only via role_allowed.
    let mut user = users.iter()
        .find(|u| !u.revoked && !token.is_empty() && u.token_hash == sha256_hex(token.as_bytes()))
        .cloned();
    if user.is_none() && token.matches('.').count() == 2 {
        if let Some(cfg) = m6::OidcConfig::from_env() {
            match m4::open_db(state) {
                Ok(c) => match m6::verify_bearer(&c, &cfg, &token, now_unix()) {
                    Ok(claims) => user = Some(User { name: claims.name,
                        role: claims.role, token_hash: String::new(),
                        revoked: false }),
                    Err(e) => {
                        audit(state, "anonymous", "oidc-bearer-denied", &e);
                        let status = if e.starts_with("forbidden:") { 403 } else { 401 };
                        return resp(status, json!({"error": e}));
                    }
                },
                Err(e) => return resp(500, json!({"error": e})),
            }
        }
    }
    if user.is_none() {
        let cookie_token = headers.get("cookie").map(|h| h.split(';')
            .filter_map(|p| p.trim().split_once('='))
            .find(|(k, _)| *k == m6::SESSION_COOKIE)
            .map(|(_, v)| v.to_string()).unwrap_or_default())
            .unwrap_or_default();
        if !cookie_token.is_empty() {
            if let Ok(c) = m4::open_db(state) {
                if let Some((name, role, _sub)) =
                    m6::session_user(&c, &cookie_token, now_unix()) {
                    user = Some(User { name, role, token_hash: String::new(),
                                       revoked: false });
                }
            }
        }
    }
    let user = match user {
        Some(u) => u,
        None => {
            audit(state, "anonymous", "auth-denied", &route);
            return resp(401, json!({"error": "unauthorized"}));
        }
    };
    let qparam = |k: &str| query.split('&').find_map(|p| {
        let (a, b) = p.split_once('=')?;
        if a == k { Some(b.replace("%2F", "/")) } else { None }
    });
    let body_json: Value = serde_json::from_str(&body).unwrap_or(json!({}));
    let seg: Vec<&str> = route.trim_matches('/').split('/').collect();
    let c = match m4::open_db(state) {
        Ok(c) => c,
        Err(e) => return resp(500, json!({"error": e})),
    };
    let deny = |action: &str| {
        audit(state, &user.name, "rbac-denied", action);
        resp(403, json!({"error": "forbidden", "role": user.role, "action": action}))
    };
    let need = |action: &str| role_allowed(&user.role, action);
    let err = |status: u16, e: String| {
        if e.starts_with('{') {
            if let Ok(v) = serde_json::from_str::<Value>(&e) { return resp(status, v); }
        }
        resp(status, json!({"error": e}))
    };
    let m = method.as_str();

    // --- health / openapi / dashboard ---
    if m == "GET" && route == "/api/v1/health" {
        let m = m5::metrics(state, now_unix());
        let degraded = m["breakers_open"].as_u64().unwrap_or(0) > 0;
        return resp(200, json!({"status": if degraded {"degraded"} else {"ok"},
            "version":VERSION,"ui":ui,"user":user.name,"role":user.role,
            "storage":"sqlite","queue_depth":m["queue_depth"],
            "breakers_open":m["breakers_open"],"db_bytes":m["db_bytes"],
            "consumer_lag_oldest_unacked_secs":m["consumer_lag_oldest_unacked_secs"],
            "sso_configured": m6::OidcConfig::from_env().is_some(),
            "ha":"none (single binary)"}));
    }
    if m == "GET" && route == "/api/openapi.json" {
        if !need("any") { return deny("openapi"); }
        return resp(200, m4::openapi());
    }
    if m == "GET" && route == "/api/v1/dashboard" {
        if !need("read") { return deny("dashboard"); }
        let devices = m4::list_devices(&c).unwrap_or_default();
        let runs = m4::list_runs(&c).unwrap_or_default();
        let jobs = m4::list_jobs(&c).unwrap_or_default();
        let mut tiers: std::collections::BTreeMap<String, usize> = Default::default();
        for r in &runs { *tiers.entry(r["tier"].as_str().unwrap_or("").into()).or_default() += 1; }
        return resp(200, json!({
            "devices": devices.len(), "runs": runs.len(),
            "jobs_queued": jobs.iter().filter(|j| j["status"] == "queued").count(),
            "jobs_failed": jobs.iter().filter(|j| j["status"] == "failed").count(),
            "quarantined": devices.iter().filter(|d| d["status"] == "quarantined").count(),
            "schedules": m4::list_schedules(&c).map(|s| s.len()).unwrap_or(0),
            "deliveries_queued": m4::list_deliveries(&c, None).unwrap_or_default()
                .iter().filter(|d| d["status"] == "queued").count(),
            "runs_by_tier": tiers.iter().map(|(t, n)| json!({"tier": t, "count": n})).collect::<Vec<_>>(),
            "governance": governance(state)}));
    }
    if m == "GET" && route == "/api/v1/metrics" {
        if !need("read") { return deny("metrics"); }
        if qparam("format").as_deref() == Some("prometheus") {
            return Resp { status: 200, body: json!({}), headers: Vec::new(),
                text: Some(("text/plain; version=0.0.4".into(),
                            m5::metrics_prometheus(state, now_unix()))) };
        }
        return resp(200, m5::metrics(state, now_unix()));
    }
    if m == "GET" && route == "/api/v1/limits" {
        if !need("read") { return deny("limits"); }
        return resp(200, json!({"limits": m5::limits_json(&m5::limits(&c)),
            "inflight": m5::inflight(), "queue_depth": m5::queue_depth(&c)}));
    }
    if m == "POST" && route == "/api/v1/retention/prune" {
        if !need("admin") { return deny("prune"); }
        let days = body_json["retention_days"].as_i64()
            .unwrap_or_else(|| m5::limits(&c).retention_days);
        let dry = body_json["dry_run"].as_bool().unwrap_or(true);
        return match m5::prune(&c, days, now_unix(), dry) {
            Ok(v) => { audit(state, &user.name, "retention-prune",
                &format!("days={days} dry_run={dry}")); resp(200, v) }
            Err(e) => err(500, e),
        };
    }
    if m == "POST" && route == "/api/v1/backup" {
        if !need("admin") { return deny("backup"); }
        let out = state.join("backups")
            .join(format!("forgeharvest-{}.db", now_unix()));
        return match m5::backup(state, &out, now_unix()) {
            Ok(v) => { audit(state, &user.name, "backup", out.to_string_lossy().as_ref());
                        resp(201, v) }
            Err(e) => err(400, e),
        };
    }
    if m == "POST" && route == "/api/v1/recover" {
        if !need("admin") { return deny("recover"); }
        return match m5::recover(state, &utc_now()) {
            Ok(v) => { audit(state, &user.name, "recover", ""); resp(200, v) }
            Err(e) => err(500, e),
        };
    }
    if m == "GET" && route == "/api/v1/governance" {
        if !need("read") { return deny("governance"); }
        return resp(200, governance(state));
    }
    // --- devices ---
    if route == "/api/v1/devices" {
        if m == "GET" {
            if !need("read") { return deny("devices"); }
            return resp(200, json!({"devices": m4::list_devices(&c).unwrap_or_default()}));
        }
        if m == "POST" {
            if !need("admin") { return deny("device-write"); }
            return match m4::upsert_device(&c, &body_json, &utc_now()) {
                Ok(d) => { audit(state, &user.name, "device-upsert", d["id"].as_str().unwrap_or(""));
                           resp(201, json!({"device": d})) }
                Err(e) => err(400, e),
            };
        }
    }
    if seg.len() == 4 && seg[..3] == ["api", "v1", "devices"] {
        let id = seg[3];
        if m == "GET" {
            if !need("read") { return deny("device"); }
            return match m4::get_device(&c, id) {
                Ok(Some(d)) => resp(200, json!({"device": d})),
                _ => err(404, format!("no such device {id}")),
            };
        }
        if m == "PUT" {
            if !need("admin") { return deny("device-write"); }
            let mut b = body_json.clone();
            b["id"] = json!(id);
            return match m4::upsert_device(&c, &b, &utc_now()) {
                Ok(d) => { audit(state, &user.name, "device-upsert", id); resp(200, json!({"device": d})) }
                Err(e) => err(400, e),
            };
        }
        if m == "DELETE" {
            if !need("admin") { return deny("device-delete"); }
            return match m4::delete_device(&c, id) {
                Ok(true) => { audit(state, &user.name, "device-delete", id); resp(200, json!({"deleted": id})) }
                _ => err(404, format!("no such device {id}")),
            };
        }
    }
    // --- adapters / commands / overrides ---
    if m == "GET" && route == "/api/v1/adapters" {
        if !need("any") { return deny("adapters"); }
        return resp(200, json!({"adapters": catalogue()}));
    }
    if m == "GET" && seg.len() == 4 && seg[..3] == ["api", "v1", "adapters"] {
        if !need("any") { return deny("adapter"); }
        return match adapter(seg[3]) {
            Ok(a) => resp(200, json!({"adapter": a})),
            Err(e) => err(404, e),
        };
    }
    if m == "GET" && route == "/api/v1/capabilities" {
        if !need("any") { return deny("capabilities"); }
        return resp(200, m3::capability_matrix());
    }
    if m == "GET" && route == "/api/v1/commands" {
        if !need("read") { return deny("commands"); }
        let mut cmds = Vec::new();
        for a in catalogue() {
            for cmd in &a.commands {
                cmds.push(json!({"adapter": a.id, "tier": a.tier, "profile": cmd.profile,
                    "command": cmd.command, "parser": cmd.parser, "cost": cmd.cost,
                    "sensitivity": cmd.sensitivity, "privilege": cmd.privilege}));
            }
        }
        return resp(200, json!({"commands": cmds,
            "note": "static catalogue only; custom commands banned v1 (D4)"}));
    }
    if route == "/api/v1/parser-overrides" {
        if m == "GET" {
            if !need("read") { return deny("overrides"); }
            return resp(200, json!({"overrides": m4::list_overrides(&c).unwrap_or_default()}));
        }
        if m == "POST" {
            if !need("admin") { return deny("override-write"); }
            return match m4::put_override(&c, &body_json) {
                Ok(v) => { audit(state, &user.name, "parser-override",
                    body_json["name"].as_str().unwrap_or("")); resp(201, v) }
                Err(e) => err(400, e),
            };
        }
    }
    // --- collect / runs ---
    if m == "POST" && (route == "/api/v1/collect" || route == "/api/v1/runs/fixture") {
        if !need("collect") { return deny("collect"); }
        return match execute_collect(state, &body_json, &user.name, "manual") {
            Ok(v) => resp(200, v),
            Err((s, e)) => err(s, e),
        };
    }
    if m == "GET" && route == "/api/v1/runs" {
        if !need("read") { return deny("runs"); }
        return resp(200, json!({"runs": m4::list_runs(&c).unwrap_or_default()}));
    }
    if m == "GET" && seg.len() >= 4 && seg[..3] == ["api", "v1", "runs"] {
        if !need("read") && !need("consumer") { return deny("run"); }
        let run_id = seg[3];
        if seg.len() == 4 {
            let run = m4::list_runs(&c).unwrap_or_default()
                .into_iter().find(|r| r["run_id"] == run_id);
            return match run { Some(r) => resp(200, json!({"run": r})),
                None => err(404, format!("no such run {run_id}")) };
        }
        let export = m4::get_observed(&c, run_id).ok().flatten()
            .or_else(|| load_finalized(state, run_id).ok());
        return match (seg[4], export) {
            ("observed", Some(e)) => resp(200, e),
            ("manifest", Some(e)) => resp(200, json!({"manifest": e["manifest"]})),
            _ => err(404, format!("run {run_id} not finalized / not pullable")),
        };
    }
    // --- identify / repin / breaker ---
    if m == "GET" && route == "/api/v1/identify" {
        if !need("read") { return deny("identify"); }
        let queue: Vec<Value> = m4::list_devices(&c).unwrap_or_default().into_iter()
            .filter(|d| matches!(d["status"].as_str(), Some("provisional" | "quarantined" | "rejected")))
            .collect();
        return resp(200, json!({"queue": queue}));
    }
    if m == "POST" && seg.len() == 5 && seg[..3] == ["api", "v1", "identify"] {
        if !need("collect") { return deny("identify-decide"); }
        let (id, act) = (seg[3], seg[4]);
        let (status, trust) = match act {
            "confirm" => ("confirmed", Some("pinned")),
            "reject" => ("rejected", None),
            _ => return err(404, "confirm|reject".into()),
        };
        return match m4::set_device_status(&c, id, status, trust, &utc_now()) {
            Ok(true) => { audit(state, &user.name, &format!("identify-{act}"),
                &format!("{id} {}", body_json["reason"].as_str().unwrap_or("")));
                resp(200, json!({"device": id, "status": status})) }
            _ => err(404, format!("no such device {id}")),
        };
    }
    if m == "POST" && route == "/api/v1/repin" {
        if !need("admin") { return deny("repin"); }
        let device_id = body_json["device_id"].as_str()
            .or_else(|| body_json["device"].as_str()).unwrap_or("");
        let fingerprint = body_json["fingerprint"].as_str().unwrap_or("");
        let reason = body_json["reason"].as_str().unwrap_or("");
        if fingerprint.is_empty() || reason.is_empty() {
            return err(400, "repin needs fingerprint + reason (named user, audited)".into());
        }
        if let Ok(Some(d)) = m4::get_device(&c, device_id) {
            let endpoint = format!("{}:{}", d["host"].as_str().unwrap_or(""),
                d["port"].as_i64().unwrap_or(22));
            let _ = m2::repin(state, &endpoint, fingerprint, &user.name, reason);
            let _ = c.execute("UPDATE devices SET fingerprint=?2 WHERE id=?1",
                rusqlite::params![device_id, fingerprint]);
            let _ = m4::set_device_status(&c, device_id, "confirmed", Some("pinned"), &utc_now());
        }
        audit(state, &user.name, "repin", &format!("{device_id} {reason}"));
        return resp(200, json!({"repinned": device_id, "audited": true, "identity_trust": "pinned"}));
    }
    if m == "POST" && route == "/api/v1/breaker/reset" {
        if !need("admin") { return deny("breaker-reset"); }
        let cred = body_json["cred_ref"].as_str().unwrap_or("");
        let endpoint = body_json["endpoint"].as_str().unwrap_or("");
        return match m2::breaker_reset(state, cred, endpoint, &user.name) {
            Ok(()) => { audit(state, &user.name, "breaker-reset", endpoint);
                        resp(200, json!({"breaker_reset": endpoint, "audited": true})) }
            Err(e) => err(400, e),
        };
    }
    // --- populator export / handoff / consumer queue ---
    if m == "GET" && route == "/api/v1/exports/populator" {
        if !need("consumer") && !need("read") { return deny("export"); }
        let run_id = qparam("run_id").unwrap_or_default();
        let export = m4::get_observed(&c, &run_id).ok().flatten()
            .or_else(|| load_finalized(state, &run_id).ok());
        return match export {
            Some(v) => { audit(state, &user.name, "export-pull", &run_id); resp(200, v) }
            None => err(404, format!("run {run_id} not finalized / not pullable")),
        };
    }
    if m == "POST" && route == "/api/v1/handoff/populator" {
        if !need("collect") { return deny("handoff"); }
        let run_id = body_json["run_id"].as_str().unwrap_or("");
        let export = m4::get_observed(&c, run_id).ok().flatten()
            .or_else(|| load_finalized(state, run_id).ok());
        return match export {
            Some(v) => {
                let hash = v["manifest"]["canonical_hash"].as_str().unwrap_or("").to_string();
                match m4::record_handoff(&c, run_id, "populator", &hash, &user.name, &utc_now()) {
                    Ok(h) => { audit(state, &user.name, "handoff-populator", run_id);
                        let mut h = h; h["tier"] = v["manifest"]["tier"].clone(); resp(200, h) }
                    Err(e) => err(500, e),
                }
            }
            None => err(404, format!("run {run_id} not finalized")),
        };
    }
    if m == "GET" && route == "/api/v1/handoffs" {
        if !need("read") { return deny("handoffs"); }
        return resp(200, json!({"handoffs": m4::list_handoffs(&c).unwrap_or_default()}));
    }
    if m == "GET" && route == "/api/v1/consumer/queue" {
        if !need("consumer") && !need("read") { return deny("consumer-queue"); }
        let who = if user.role == "consumer" { Some(user.name.as_str()) } else { None };
        return resp(200, json!({"queue": m4::list_deliveries(&c, who).unwrap_or_default()}));
    }
    if m == "POST" && route == "/api/v1/consumer/pull" {
        if !need("consumer") { return deny("consumer-pull"); }
        let who = body_json["consumer"].as_str()
            .filter(|_| user.role == "admin").unwrap_or(&user.name).to_string();
        return match m4::pull_delivery(&c, &who, &utc_now()) {
            Ok(Some(d)) => { audit(state, &user.name, "consumer-pull",
                d["delivery_id"].as_str().unwrap_or("")); resp(200, d) }
            Ok(None) => resp(200, json!({"delivery_id": Value::Null, "status": "empty"})),
            Err(e) => err(500, e),
        };
    }
    if m == "POST" && route == "/api/v1/consumer/ack" {
        if !need("consumer") { return deny("consumer-ack"); }
        let id = body_json["delivery_id"].as_str().unwrap_or("");
        return match m4::ack_delivery(&c, id, &utc_now()) {
            Ok(true) => { audit(state, &user.name, "consumer-ack", id);
                          resp(200, json!({"acked": id})) }
            _ => err(404, format!("no unacked delivery {id}")),
        };
    }
    // --- jobs / schedules ---
    if route == "/api/v1/jobs" {
        if m == "GET" {
            if !need("read") { return deny("jobs"); }
            return resp(200, json!({"jobs": m4::list_jobs(&c).unwrap_or_default()}));
        }
        if m == "POST" {
            if !need("collect") { return deny("job-create"); }
            if body_json["async"].as_bool().unwrap_or(false) {
                if let Err(e) = reject_forgereplica_override(&body_json) {
                    return err(400, e);
                }
                if let Some(r) = body_json["run_id"].as_str() {
                    if let Err(e) = validate_run_id(r) { return err(400, e); }
                }
                // M5 async enqueue: worker pool executes, bounded by admission;
                // queue full -> 429 backpressure with Retry-After
                let limits = m5::limits(&c);
                let device_id = body_json["device_id"].as_str().unwrap_or("").to_string();
                if let Err(retry) = m5::check_queue(&c, &limits, &device_id) {
                    return resp(429, json!({"error": "queue full (backpressure)",
                        "queue_capacity": limits.queue_capacity,
                        "retry_after_secs": retry}));
                }
                let job_id = body_json["job_id"].as_str().map(|s| s.to_string())
                    .unwrap_or_else(|| format!("job-{}-{}", now_unix(),
                        m5::jitter_secs(&device_id, 100000)));
                return match m4::create_job_body(&c, &job_id, &device_id, "queued",
                                                &body_json, &utc_now()) {
                    Ok(j) => { audit(state, &user.name, "job-enqueue", &job_id);
                               resp(202, json!({"job": j, "status": "queued"})) }
                    Err(e) => err(500, e),
                };
            }
            // sync enqueue = execute now (M4 contract); status recorded
            return match execute_collect(state, &body_json, &user.name, "queued") {
                Ok(v) => resp(201, v), Err((s, e)) => err(s, e),
            };
        }
    }
    if seg.len() >= 4 && seg[..3] == ["api", "v1", "jobs"] {
        let id = seg[3];
        if m == "GET" && seg.len() == 4 {
            if !need("read") { return deny("job"); }
            return match m4::get_job(&c, id) {
                Ok(Some(j)) => resp(200, json!({"job": j})),
                _ => err(404, format!("no such job {id}")),
            };
        }
        if m == "POST" && seg.len() == 5 && seg[4] == "cancel" {
            if !need("collect") { return deny("job-cancel"); }
            let job = m4::get_job(&c, id).ok().flatten();
            return match job {
                Some(j) if j["status"] == "queued" => {
                    let _ = m4::update_job(&c, id, "cancelled", "", "by user", &utc_now());
                    audit(state, &user.name, "job-cancel", id);
                    resp(200, json!({"cancelled": id}))
                }
                Some(j) => err(409, format!("job {id} is {}, only queued can cancel", j["status"])),
                None => err(404, format!("no such job {id}")),
            };
        }
        if m == "POST" && seg.len() == 5 && seg[4] == "retry" {
            if !need("collect") { return deny("job-retry"); }
            let job = m4::get_job(&c, id).ok().flatten();
            return match job {
                Some(j) if j["status"] == "failed" || j["status"] == "interrupted" => {
                    let detail = j["detail"].as_str().unwrap_or("").to_lowercase();
                    if detail.contains("authentication") || detail.contains("identify")
                        || detail.contains("fingerprint") || detail.contains("quarantine") {
                        return err(409, "never retry auth/identify/fingerprint failures".into());
                    }
                    let body = json!({"device_id": j["device_id"],
                        "run_id": format!("run-retry-{}", now_unix())});
                    match execute_collect(state, &body, &user.name, "retry") {
                        Ok(v) => resp(200, v), Err((s, e)) => err(s, e),
                    }
                }
                Some(j) => err(409, format!("job {id} is {}, only failed/interrupted can retry", j["status"])),
                None => err(404, format!("no such job {id}")),
            };
        }
    }
    if route == "/api/v1/schedules" {
        if m == "GET" {
            if !need("read") { return deny("schedules"); }
            return resp(200, json!({"schedules": m4::list_schedules(&c).unwrap_or_default()}));
        }
        if m == "POST" {
            if !need("admin") { return deny("schedule-write"); }
            return match m4::upsert_schedule(&c, &body_json, now_unix()) {
                Ok(s) => { audit(state, &user.name, "schedule-upsert",
                    s["id"].as_str().unwrap_or("")); resp(201, json!({"schedule": s})) }
                Err(e) => err(400, e),
            };
        }
    }
    if seg.len() >= 4 && seg[..3] == ["api", "v1", "schedules"] {
        let id = seg[3];
        if m == "PUT" && seg.len() == 4 {
            if !need("admin") { return deny("schedule-write"); }
            let mut b = body_json.clone(); b["id"] = json!(id);
            return match m4::upsert_schedule(&c, &b, now_unix()) {
                Ok(s) => resp(200, json!({"schedule": s})), Err(e) => err(400, e),
            };
        }
        if m == "DELETE" && seg.len() == 4 {
            if !need("admin") { return deny("schedule-delete"); }
            let n = c.execute("DELETE FROM schedules WHERE id=?1", rusqlite::params![id])
                .unwrap_or(0);
            if n > 0 { audit(state, &user.name, "schedule-delete", id);
                return resp(200, json!({"deleted": id})); }
            return err(404, format!("no such schedule {id}"));
        }
        if m == "POST" && seg.len() == 5 && seg[4] == "run-now" {
            if !need("collect") { return deny("schedule-run"); }
            let sched = m4::list_schedules(&c).unwrap_or_default()
                .into_iter().find(|s| s["id"] == id);
            return match sched {
                Some(s) => {
                    let body = json!({"device_id": s["device_id"],
                        "run_id": format!("run-sched-{id}-{}", now_unix())});
                    let r = execute_collect(state, &body, &user.name, "scheduled");
                    let _ = m4::mark_schedule_ran(&c, id, now_unix());
                    match r { Ok(v) => resp(200, v), Err((st, e)) => err(st, e) }
                }
                None => err(404, format!("no such schedule {id}")),
            };
        }
    }
    if m == "POST" && route == "/api/v1/scheduler/tick" {
        if !need("collect") { return deny("scheduler-tick"); }
        return resp(200, scheduler_tick(state, &user.name));
    }
    // --- consumers / tokens ---
    if route == "/api/v1/consumers" {
        if !need("admin") { return deny("consumers"); }
        if m == "GET" {
            let list: Vec<Value> = users.iter().filter(|u| u.role == "consumer")
                .map(|u| json!({"name": u.name, "role": u.role, "revoked": u.revoked})).collect();
            return resp(200, json!({"consumers": list}));
        }
        if m == "POST" {
            let name = body_json["name"].as_str().unwrap_or("");
            let hash = body_json["token_hash"].as_str().unwrap_or("");
            if name.is_empty() || hash.len() != 64 {
                return err(400, "name + token_hash (sha256 hex) required; value never stored".into());
            }
            let mut users = users.clone();
            if users.iter().any(|u| u.name == name) {
                return err(409, format!("user {name} exists; rotate instead"));
            }
            users.push(User { name: name.into(), role: "consumer".into(),
                token_hash: hash.into(), revoked: false });
            if let Err(r) = persist_users(users_path, &users, "consumer create") {
                audit(state, &user.name, "consumer-create-failed", name);
                return r;
            }
            audit(state, &user.name, "consumer-create", name);
            return resp(201, json!({"consumer": name, "role": "consumer"}));
        }
    }
    if m == "POST" && seg.len() == 5 && seg[..3] == ["api", "v1", "consumers"] {
        if !need("admin") { return deny("consumer-admin"); }
        let (name, act) = (seg[3], seg[4]);
        let mut users = users.clone();
        let Some(u) = users.iter_mut().find(|u| u.name == name && u.role == "consumer") else {
            return err(404, format!("no such consumer {name}"));
        };
        match act {
            "rotate" => {
                let hash = body_json["new_token_hash"].as_str()
                    .or_else(|| body_json["token_hash"].as_str()).unwrap_or("");
                if hash.len() != 64 { return err(400, "new_token_hash sha256 hex required".into()); }
                u.token_hash = hash.into(); u.revoked = false;
            }
            "revoke" => u.revoked = true,
            _ => return err(404, "rotate|revoke".into()),
        }
        if let Err(r) = persist_users(users_path, &users,
                                      &format!("consumer {act}")) {
            audit(state, &user.name, &format!("consumer-{act}-failed"), name);
            return r;
        }
        audit(state, &user.name, &format!("consumer-{act}"), name);
        return resp(200, json!({"consumer": name, "action": act}));
    }
    if m == "POST" && (route == "/api/v1/tokens/rotate" || route == "/api/v1/tokens/revoke") {
        if !need("admin") { return deny("tokens"); }
        let name = body_json["name"].as_str().unwrap_or("");
        let mut users = users.clone();
        let Some(u) = users.iter_mut().find(|u| u.name == name) else {
            return err(404, "no such user".into());
        };
        if route.ends_with("rotate") {
            let hash = body_json["new_token_hash"].as_str().unwrap_or("");
            if hash.len() != 64 { return err(400, "new_token_hash invalid".into()); }
            u.token_hash = hash.into(); u.revoked = false;
        } else { u.revoked = true; }
        let act = if route.ends_with("rotate") { "rotate" } else { "revoke" };
        if let Err(r) = persist_users(users_path, &users,
                                      &format!("token {act}")) {
            audit(state, &user.name, &format!("token-{act}-failed"), name);
            return r;
        }
        audit(state, &user.name, &format!("token-{act}"), name);
        return resp(200, json!({"user": name}));
    }
    // --- settings / audit / raw ---
    if route == "/api/v1/settings" {
        if m == "GET" {
            if !need("read") { return deny("settings"); }
            return resp(200, json!({"settings": m4::get_settings(&c).unwrap_or(json!({})),
                "roles": ["admin", "operator", "viewer", "consumer"]}));
        }
        if m == "PUT" {
            if !need("admin") { return deny("settings-write"); }
            return match m4::put_settings(&c, &body_json) {
                Ok(s) => { audit(state, &user.name, "settings-update", "");
                           resp(200, json!({"settings": s})) }
                Err(e) => err(400, e),
            };
        }
    }
    if m == "GET" && route == "/api/v1/audit" {
        if !need("admin") { return deny("audit"); }
        return match audit_verify(state) {
            Ok(n) => resp(200, json!({"entries": n, "chain": "ok",
                "recent": m4::list_audit(&c, 50).unwrap_or_default()})),
            Err(e) => err(409, e),
        };
    }
    if seg.len() == 4 && seg[..3] == ["api", "v1", "raw"] {
        let run_id = seg[3];
        if m == "POST" {
            if !need("collect") { return deny("raw-store"); }
            let retention = m4::get_settings(&c).ok()
                .and_then(|s| s["raw_retention_days"].as_str().and_then(|v| v.parse().ok()))
                .unwrap_or(7);
            return match m4::store_raw(&c, state, run_id,
                body_json["raw_text"].as_str().unwrap_or(""), retention, &utc_now(), now_unix()) {
                Ok(v) => { audit(state, &user.name, "raw-store", run_id); resp(201, v) }
                Err(e) => err(400, e),
            };
        }
        if m == "GET" {
            if !need("admin") { return deny("raw-read"); }
            return match m4::read_raw(&c, state, run_id, now_unix()) {
                Ok(v) => { audit(state, &user.name, "raw-read", run_id); resp(200, v) }
                Err(e) => err(404, e),
            };
        }
        if m == "DELETE" {
            if !need("admin") { return deny("raw-delete"); }
            return match m4::delete_raw(&c, run_id) {
                Ok(true) => { audit(state, &user.name, "raw-delete", run_id);
                              resp(200, json!({"deleted": run_id})) }
                _ => err(404, format!("no raw for {run_id}")),
            };
        }
    }
    err(404, "not found".into())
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
    let username_arg = arg(args, "--username").unwrap_or_default();
    let cred_ref = req(args, "--cred-ref")?;
    let state = PathBuf::from(req(args, "--state-dir")?);
    std::fs::create_dir_all(&state).map_err(|e| e.to_string())?;
    let run_id = arg(args, "--run-id").unwrap_or_else(|| format!("run-ssh-{}", now_unix()));
    validate_run_id(&run_id)?;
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
    let broker = forgereplica::resolve_credential(&cred_ref, "ssh-auth",
        arg(args, "--forgereplica-api").as_deref(),
        arg(args, "--forgereplica-identity").as_deref(), now_unix())?;
    // Broker username is authoritative for a ForgeReplica device; the
    // env-vault path keeps requiring --username exactly as before.
    let username = broker.username.clone()
        .filter(|_| forgereplica::is_forgereplica_ref(&cred_ref))
        .unwrap_or(username_arg);
    if username.is_empty() {
        return Err("missing --username (broker supplied none)".into());
    }
    let lease = broker.lease;
    // expected fingerprint: explicit arg wins, else existing pin (handshake abort on change)
    let pins_text = std::fs::read_to_string(state.join("pins.json")).unwrap_or_default();
    let pins: Value = serde_json::from_str(&pins_text).unwrap_or(json!({}));
    let expected = arg(args, "--expected-fingerprint")
        .or_else(|| pins[&endpoint]["fingerprint"].as_str().map(|s| s.to_string()));

    let jump_host = arg(args, "--jump-host");
    let jump_cred = match &jump_host {
        Some(_) => {
            let juser_arg = arg(args, "--jump-username").unwrap_or_default();
            let jref = req(args, "--jump-cred-ref")?;
            let jb = forgereplica::resolve_credential(&jref, "ssh-auth",
                arg(args, "--forgereplica-api").as_deref(),
                arg(args, "--forgereplica-identity").as_deref(), now_unix())?;
            let juser = jb.username.clone()
                .filter(|_| forgereplica::is_forgereplica_ref(&jref))
                .unwrap_or(juser_arg);
            if juser.is_empty() {
                return Err("missing --jump-username (broker supplied none)".into());
            }
            Some((juser, jb.lease))
        }
        None => None,
    };
    let rt = tokio::runtime::Runtime::new().map_err(|e| e.to_string())?;
    let result = rt.block_on(async {
        let session = if let Some(jh) = &jump_host {
            let jport: u16 = arg(args, "--jump-port").unwrap_or_else(|| "22".into())
                .parse().map_err(|_| "bad --jump-port".to_string())?;
            let (juser, jlease) = jump_cred.as_ref().unwrap();
            let jendpoint = format!("{jh}:{jport}");
            let jexpected = pins[&jendpoint]["fingerprint"].as_str().map(|s| s.to_string());
            ssh::SshSession::connect_via_jump(
                jh, jport, juser, jlease.secret(), jexpected,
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
    let broker = forgereplica::resolve_credential(&cred_ref, "snmp-v2c",
        arg(args, "--forgereplica-api").as_deref(),
        arg(args, "--forgereplica-identity").as_deref(), now_unix())?;
    let lease = broker.lease;
    let opts = m3::M3Opts {
        run_id: arg(args, "--run-id").unwrap_or_else(|| format!("run-snmp-{}", now_unix())),
        collected_at: arg(args, "--collected-at").unwrap_or_else(utc_now),
        tier: arg(args, "--tier").unwrap_or_else(|| "fixture".into()),
        transport: "snmp".into(), fingerprint: String::new(),
        identity_trust: "unverified-tofu".into(), provisional: true,
        cred_ref, mgmt_ip: host.clone(), parser_override: None,
    };
    validate_run_id(&opts.run_id)?;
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

#[cfg(test)]
mod tests {
    use super::*;

    fn user(name: &str, role: &str, hash: &str, revoked: bool) -> User {
        User { name: name.into(), role: role.into(),
               token_hash: hash.into(), revoked }
    }

    #[test]
    fn breakglass_admin_migration_renames_only_admin_admin() {
        // admin/admin migrates, preserving token_hash/role/revoked;
        // consumer/viewer/operator named `admin` are untouched.
        let mut users = vec![
            user("admin", "admin", "hash-bg", true),
            user("admin", "consumer", "hash-consumer", false),
            user("admin", "viewer", "hash-viewer", false),
            user("admin", "operator", "hash-operator", false),
            user("alice", "admin", "hash-alice", false),
        ];
        assert!(migrate_breakglass_admin(&mut users).unwrap());
        assert_eq!(users[0].name, "breakglass-admin");
        assert_eq!(users[0].role, "admin");
        assert_eq!(users[0].token_hash, "hash-bg");
        assert!(users[0].revoked, "revoked flag preserved");
        for (u, role) in users[1..4].iter()
            .zip(["consumer", "viewer", "operator"]) {
            assert_eq!((u.name.as_str(), u.role.as_str()), ("admin", role),
                       "non-admin-role `admin` must not be renamed");
        }
        assert_eq!(users[4].name, "alice");
        // Idempotent: a second load of the migrated set is a no-op.
        assert!(!migrate_breakglass_admin(&mut users).unwrap());
    }

    #[test]
    fn persist_users_failure_is_honest_500_never_success() {
        // Save target is a directory: write must fail and be reported
        // as NOT persisted (revoke/rotate must not claim success while
        // the old token keeps working).
        let dir = std::env::temp_dir().join(format!(
            "fh-persist-fail-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let users = vec![user("consumer1", "consumer", "hash", true)];
        let r = persist_users(&dir, &users, "consumer revoke")
            .err().expect("save to a directory must fail");
        assert_eq!(r.status, 500);
        assert_eq!(r.body["persisted"], json!(false));
        assert!(r.body["error"].as_str().unwrap()
            .contains("NOT persisted"), "{}", r.body);
        // Success path still persists.
        let file = dir.join("users.json");
        assert!(persist_users(&file, &users, "consumer revoke").is_ok());
        assert!(std::fs::read_to_string(&file).unwrap()
            .contains("consumer1"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn forgereplica_override_in_request_rejected() {
        assert!(reject_forgereplica_override(&json!({})).is_ok());
        assert!(reject_forgereplica_override(
            &json!({"forgereplica_api": null})).is_ok());
        for body in [json!({"forgereplica_api": "https://attacker.example"}),
                     json!({"forgereplica_api": "http://127.0.0.1:2379"}),
                     json!({"forgereplica_identity": "other"})] {
            let e = reject_forgereplica_override(&body).unwrap_err();
            assert!(e.contains("pinned to server env/config"), "{e}");
        }
    }

    #[test]
    fn breakglass_admin_migration_noop_without_legacy_admin() {
        let mut users = vec![
            user("breakglass-admin", "admin", "hash-bg", false),
            user("admin", "viewer", "hash-viewer", false),
        ];
        assert!(!migrate_breakglass_admin(&mut users).unwrap());
        assert_eq!(users[0].name, "breakglass-admin");
        assert_eq!(users[1].name, "admin");
    }

    #[test]
    fn breakglass_admin_conflict_fails_loudly_never_merges() {
        // A different pre-existing breakglass-admin account: refuse,
        // leave both accounts exactly as they were.
        let mut users = vec![
            user("admin", "admin", "hash-legacy", false),
            user("breakglass-admin", "admin", "hash-other", false),
        ];
        let err = migrate_breakglass_admin(&mut users).unwrap_err();
        assert!(err.starts_with(USERS_CONFLICT_PREFIX), "{err}");
        assert!(err.contains("breakglass-admin"), "{err}");
        assert_eq!(users.len(), 2, "no account dropped");
        assert_eq!((users[0].name.as_str(), users[0].token_hash.as_str()),
                   ("admin", "hash-legacy"));
        assert_eq!((users[1].name.as_str(), users[1].token_hash.as_str()),
                   ("breakglass-admin", "hash-other"));

        // Several legacy admin/admin accounts: also refuse.
        let mut users = vec![
            user("admin", "admin", "hash-1", false),
            user("admin", "admin", "hash-2", false),
        ];
        let err = migrate_breakglass_admin(&mut users).unwrap_err();
        assert!(err.starts_with(USERS_CONFLICT_PREFIX), "{err}");
        assert!(users.iter().all(|u| u.name == "admin"),
                "nothing renamed on conflict");
    }
}
