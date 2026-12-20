//! M5 scale/soak: bounded concurrency admission, queue backpressure,
//! jitter, circuit breaker, retention/prune, metrics, SQLite
//! backup/restore, crash recovery, simulated-fleet bench/soak.
//! Bench devices are SIMULATED (fixture parse + simulated latency);
//! numbers measure this binary+SQLite, never real devices/SSH. No HA.
use crate::*;
use rusqlite::{params, Connection};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Mutex;
use std::time::{Duration, Instant};

#[derive(Clone, Debug)]
pub struct Limits {
    pub global: usize, pub per_site: usize, pub per_credential: usize,
    pub queue_capacity: usize, pub jitter_secs: i64,
    pub breaker_threshold: i64, pub breaker_cooldown_secs: i64,
    pub retention_days: i64, pub workers: usize,
}
impl Default for Limits {
    fn default() -> Self { Self { global: 16, per_site: 4, per_credential: 4,
        queue_capacity: 1000, jitter_secs: 60, breaker_threshold: 5,
        breaker_cooldown_secs: 300, retention_days: 30, workers: 4 } }
}
pub const SETTING_KEYS: &[&str] = &["max_concurrent_global","max_concurrent_per_site",
    "max_concurrent_per_credential","queue_capacity","jitter_secs","breaker_threshold",
    "breaker_cooldown_secs","retention_days","workers"];
pub fn validate_setting(k: &str, v: &str) -> Result<(), String> {
    let n: i64 = v.parse().map_err(|_| format!("{k} must be integer"))?;
    let ok = match k {
        "max_concurrent_global" => (1..=256).contains(&n),
        "max_concurrent_per_site" | "max_concurrent_per_credential" => (1..=64).contains(&n),
        "queue_capacity" => (1..=100_000).contains(&n),
        "jitter_secs" => (0..=3600).contains(&n),
        "breaker_threshold" => (1..=100).contains(&n),
        "breaker_cooldown_secs" => (1..=86400).contains(&n),
        "retention_days" => (1..=3650).contains(&n),
        "workers" => (0..=32).contains(&n), // 0 = paused queue
        _ => return Err(format!("unknown setting {k}")),
    };
    if ok { Ok(()) } else { Err(format!("{k} out of range")) }
}
pub fn limits(c: &Connection) -> Limits {
    let s = m4::get_settings(c).unwrap_or(json!({}));
    let get = |k: &str, d: i64| s[k].as_str().and_then(|v| v.parse().ok()).unwrap_or(d);
    let d = Limits::default();
    Limits { global: get("max_concurrent_global", d.global as i64) as usize,
        per_site: get("max_concurrent_per_site", d.per_site as i64) as usize,
        per_credential: get("max_concurrent_per_credential", d.per_credential as i64) as usize,
        queue_capacity: get("queue_capacity", d.queue_capacity as i64) as usize,
        jitter_secs: get("jitter_secs", d.jitter_secs),
        breaker_threshold: get("breaker_threshold", d.breaker_threshold),
        breaker_cooldown_secs: get("breaker_cooldown_secs", d.breaker_cooldown_secs),
        retention_days: get("retention_days", d.retention_days),
        workers: get("workers", d.workers as i64) as usize }
}
pub fn limits_json(l: &Limits) -> Value {
    json!({"max_concurrent_global": l.global, "max_concurrent_per_site": l.per_site,
        "max_concurrent_per_credential": l.per_credential,
        "queue_capacity": l.queue_capacity, "jitter_secs": l.jitter_secs,
        "breaker_threshold": l.breaker_threshold,
        "breaker_cooldown_secs": l.breaker_cooldown_secs,
        "retention_days": l.retention_days, "workers": l.workers,
        "per_device": 1, "note": "per-device single-flight always 1"})
}

/// Deterministic jitter in [0, window): same key spreads fleet, no RNG state.
pub fn jitter_secs(key: &str, window: i64) -> i64 {
    if window <= 0 { return 0; }
    let h = sha256_hex(key.as_bytes());
    (u64::from_str_radix(&h[..8], 16).unwrap_or(0) % window as u64) as i64
}

// ---- admission control (in-process; single binary, no HA claim) ----
static INFLIGHT: Mutex<Option<BTreeMap<String, usize>>> = Mutex::new(None);
pub struct Permit { keys: Vec<String> }
impl Drop for Permit {
    fn drop(&mut self) {
        if let Ok(mut g) = INFLIGHT.lock() {
            if let Some(m) = g.as_mut() {
                for k in &self.keys {
                    if let Some(n) = m.get_mut(k) { *n = n.saturating_sub(1); }
                }
            }
        }
    }
}
/// Try acquire global+site+credential+device slots atomically.
/// Err(scope) names the saturated scope -> caller returns 429.
pub fn try_acquire(l: &Limits, device: &str, site: &str, cred_ref: &str)
    -> Result<Permit, String> {
    let checks = [("global".to_string(), l.global, "global"),
        (format!("site:{site}"), l.per_site, "per_site"),
        (format!("cred:{cred_ref}"), l.per_credential, "per_credential"),
        (format!("device:{device}"), 1usize, "per_device")];
    let mut g = INFLIGHT.lock().map_err(|_| "admission lock poisoned".to_string())?;
    let m = g.get_or_insert_with(BTreeMap::new);
    for (k, cap, scope) in &checks {
        if m.get(k).copied().unwrap_or(0) >= *cap {
            return Err(scope.to_string());
        }
    }
    let mut keys = Vec::new();
    for (k, _, _) in checks { *m.entry(k.clone()).or_default() += 1; keys.push(k); }
    Ok(Permit { keys })
}
pub fn inflight() -> Value {
    let g = INFLIGHT.lock().unwrap();
    match g.as_ref() {
        Some(m) => json!(m.iter().filter(|(_, n)| **n > 0)
            .map(|(k, n)| json!({"scope": k, "inflight": n})).collect::<Vec<_>>()),
        None => json!([]),
    }
}
pub fn queue_depth(c: &Connection) -> i64 {
    c.query_row("SELECT COUNT(*) FROM jobs WHERE status IN ('queued','running')",
        [], |r| r.get(0)).unwrap_or(0)
}
/// Backpressure: Err(retry_after_secs) when queued+running >= capacity.
pub fn check_queue(c: &Connection, l: &Limits, key: &str) -> Result<(), i64> {
    if queue_depth(c) as usize >= l.queue_capacity {
        Err(5 + jitter_secs(key, 30))
    } else { Ok(()) }
}

// ---- circuit breaker (persisted; per site+credential key) ----
pub fn ensure_m5_tables(c: &Connection) -> Result<(), String> {
    c.execute_batch(
        "CREATE TABLE IF NOT EXISTS breakers_m5(key TEXT PRIMARY KEY,
           failures INTEGER DEFAULT 0, opened_until_unix INTEGER DEFAULT 0,
           updated_unix INTEGER DEFAULT 0);
         CREATE INDEX IF NOT EXISTS idx_jobs_status ON jobs(status);
         CREATE INDEX IF NOT EXISTS idx_runs_device ON runs(device_id,created_at);
         CREATE INDEX IF NOT EXISTS idx_deliveries_status ON deliveries(status,created_at);",
    ).map_err(|e| e.to_string())
}
pub fn breaker_key(site: &str, cred_ref: &str) -> String { format!("{site}|{cred_ref}") }
/// Ok(()) closed/half-open; Err(retry_after) open.
pub fn breaker_check(c: &Connection, key: &str, now_unix: i64) -> Result<(), i64> {
    let _ = ensure_m5_tables(c);
    let opened: i64 = c.query_row(
        "SELECT opened_until_unix FROM breakers_m5 WHERE key=?1",
        params![key], |r| r.get(0)).unwrap_or(0);
    if opened > now_unix { Err(opened - now_unix) } else { Ok(()) }
}
pub fn breaker_record(c: &Connection, l: &Limits, key: &str, success: bool, now_unix: i64)
    -> Result<bool, String> {
    ensure_m5_tables(c)?;
    if success {
        c.execute("INSERT INTO breakers_m5 VALUES(?1,0,0,?2)
                   ON CONFLICT(key) DO UPDATE SET failures=0,opened_until_unix=0,updated_unix=?2",
            params![key, now_unix]).map_err(|e| e.to_string())?;
        return Ok(false);
    }
    c.execute("INSERT INTO breakers_m5 VALUES(?1,1,0,?2)
               ON CONFLICT(key) DO UPDATE SET failures=failures+1,updated_unix=?2",
        params![key, now_unix]).map_err(|e| e.to_string())?;
    let failures: i64 = c.query_row("SELECT failures FROM breakers_m5 WHERE key=?1",
        params![key], |r| r.get(0)).unwrap_or(0);
    if failures >= l.breaker_threshold {
        c.execute("UPDATE breakers_m5 SET opened_until_unix=?2 WHERE key=?1",
            params![key, now_unix + l.breaker_cooldown_secs]).map_err(|e| e.to_string())?;
        return Ok(true);
    }
    Ok(false)
}
pub fn breakers(c: &Connection, now_unix: i64) -> Vec<Value> {
    let _ = ensure_m5_tables(c);
    let mut out = Vec::new();
    if let Ok(mut st) = c.prepare(
        "SELECT key,failures,opened_until_unix FROM breakers_m5 ORDER BY key") {
        if let Ok(rows) = st.query_map([], |r| Ok((r.get::<_, String>(0)?,
            r.get::<_, i64>(1)?, r.get::<_, i64>(2)?))) {
            for r in rows.flatten() {
                out.push(json!({"key": r.0, "failures": r.1,
                    "state": if r.2 > now_unix { "open" } else if r.1 > 0 { "closed-failing" } else { "closed" },
                    "retry_after_secs": (r.2 - now_unix).max(0)}));
            }
        }
    }
    out
}

// ---- time helpers (ISO <-> unix, UTC) ----
pub fn iso_from_unix(secs: i64) -> String {
    let days = secs.div_euclid(86400); let rem = secs.rem_euclid(86400);
    // civil from days (Howard Hinnant algorithm)
    let z = days + 719468;
    let era = z.div_euclid(146097);
    let doe = z.rem_euclid(146097);
    let yoe = (doe - doe/1460 + doe/36524 - doe/146096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365*yoe + yoe/4 - yoe/100);
    let mp = (5*doy + 2)/153;
    let d = doy - (153*mp+2)/5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    format!("{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}Z", rem/3600, (rem%3600)/60, rem%60)
}
pub fn unix_from_iso(s: &str) -> Option<i64> {
    let p: Vec<i64> = s.split(|c: char| !c.is_ascii_digit())
        .filter(|x| !x.is_empty()).filter_map(|x| x.parse().ok()).collect();
    if p.len() < 6 { return None; }
    let (y, m, d) = (p[0], p[1], p[2]);
    let y_adj = if m <= 2 { y - 1 } else { y };
    let era = y_adj.div_euclid(400);
    let yoe = y_adj.rem_euclid(400);
    let mp = if m > 2 { m - 3 } else { m + 9 };
    let doy = (153*mp + 2)/5 + d - 1;
    let doe = yoe*365 + yoe/4 - yoe/100 + doy;
    let days = era*146097 + doe - 719468;
    Some(days*86400 + p[3]*3600 + p[4]*60 + p[5])
}

// ---- retention / prune ----
/// Prune old runs (keep latest per device always), acked deliveries,
/// finished jobs, expired raw, old handoffs. Audit never pruned.
/// dry_run counts only. Returns per-table counts.
pub fn prune(c: &Connection, retention_days: i64, now_unix: i64, dry_run: bool)
    -> Result<Value, String> {
    let cutoff = iso_from_unix(now_unix - retention_days * 86400);
    let count = |sql: &str| -> i64 {
        c.query_row(sql, params![cutoff], |r| r.get(0)).unwrap_or(0) };
    // runs older than cutoff except newest per device
    let runs_sql = "SELECT COUNT(*) FROM runs r WHERE r.created_at < ?1 AND EXISTS (
        SELECT 1 FROM runs n WHERE n.device_id=r.device_id
        AND (n.created_at > r.created_at OR (n.created_at=r.created_at AND n.run_id>r.run_id)))";
    let mut out = serde_json::Map::new();
    out.insert("cutoff".into(), json!(cutoff));
    out.insert("retention_days".into(), json!(retention_days));
    out.insert("dry_run".into(), json!(dry_run));
    out.insert("runs_prunable".into(), json!(count(runs_sql)));
    out.insert("deliveries_acked_prunable".into(), json!(count(
        "SELECT COUNT(*) FROM deliveries WHERE status='acked' AND created_at < ?1")));
    out.insert("jobs_finished_prunable".into(), json!(count(
        "SELECT COUNT(*) FROM jobs WHERE status IN ('done','failed','cancelled','interrupted') AND created_at < ?1")));
    out.insert("handoffs_prunable".into(), json!(count(
        "SELECT COUNT(*) FROM handoffs WHERE created_at < ?1")));
    let raw_expired: i64 = c.query_row(
        "SELECT COUNT(*) FROM raw_evidence WHERE expires_unix < ?1",
        params![now_unix], |r| r.get(0)).unwrap_or(0);
    out.insert("raw_expired_prunable".into(), json!(raw_expired));
    out.insert("audit_pruned".into(), json!(0));
    if !dry_run {
        c.execute("DELETE FROM observed WHERE run_id IN (
            SELECT r.run_id FROM runs r WHERE r.created_at < ?1 AND EXISTS (
            SELECT 1 FROM runs n WHERE n.device_id=r.device_id
            AND (n.created_at > r.created_at OR (n.created_at=r.created_at AND n.run_id>r.run_id))))",
            params![cutoff]).map_err(|e| e.to_string())?;
        let del = |sql: &str| c.execute(sql, params![cutoff]).unwrap_or(0);
        out.insert("runs_deleted".into(), json!(del(
            "DELETE FROM runs WHERE created_at < ?1 AND run_id NOT IN (SELECT run_id FROM observed)")));
        out.insert("deliveries_deleted".into(), json!(del(
            "DELETE FROM deliveries WHERE status='acked' AND created_at < ?1")));
        out.insert("jobs_deleted".into(), json!(del(
            "DELETE FROM jobs WHERE status IN ('done','failed','cancelled','interrupted') AND created_at < ?1")));
        out.insert("handoffs_deleted".into(), json!(del(
            "DELETE FROM handoffs WHERE created_at < ?1")));
        out.insert("raw_deleted".into(), json!(c.execute(
            "DELETE FROM raw_evidence WHERE expires_unix < ?1",
            params![now_unix]).unwrap_or(0)));
        let _ = c.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);");
    }
    Ok(Value::Object(out))
}

// ---- crash recovery ----
/// Jobs left 'running' by a crash -> 'interrupted' (never silently done,
/// never auto-retried: auth/identify safety). Partial .tmp exports removed;
/// interrupted runs stay unpullable (no finalized export written).
pub fn recover(state: &Path, now_iso: &str) -> Result<Value, String> {
    let c = m4::open_db(state)?;
    ensure_m5_tables(&c)?;
    let mut st = c.prepare("SELECT id,run_id FROM jobs WHERE status='running'")
        .map_err(|e| e.to_string())?;
    let running: Vec<(String, String)> = st.query_map([], |r|
        Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))
        .map_err(|e| e.to_string())?.flatten().collect();
    drop(st);
    for (job, run) in &running {
        m4::update_job(&c, job, "interrupted", run,
            "crash recovery: was running at restart; not auto-retried", now_iso)?;
        if !run.is_empty() && m4::get_observed(&c, run)?.is_none() {
            let _ = mark_interrupted(state, run);
        }
    }
    let mut tmp_removed = 0;
    if let Ok(rd) = std::fs::read_dir(state) {
        for e in rd.flatten() {
            let name = e.file_name().to_string_lossy().to_string();
            if name.starts_with('.') && name.ends_with(".tmp") {
                if std::fs::remove_file(e.path()).is_ok() { tmp_removed += 1; }
            }
        }
    }
    Ok(json!({"interrupted_jobs": running.iter().map(|(j, _)| j).collect::<Vec<_>>(),
              "partial_tmp_removed": tmp_removed,
              "note": "interrupted jobs need explicit retry; auth/identify/fingerprint never auto-retried"}))
}

// ---- backup / restore ----
pub fn backup(state: &Path, out: &Path, now_unix: i64) -> Result<Value, String> {
    let c = m4::open_db(state)?;
    if out.exists() { return Err(format!("backup target exists: {}", out.display())); }
    if let Some(p) = out.parent() { std::fs::create_dir_all(p).map_err(|e| e.to_string())?; }
    let _ = c.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);");
    c.execute("VACUUM INTO ?1", params![out.to_string_lossy()])
        .map_err(|e| e.to_string())?;
    let bytes = std::fs::read(out).map_err(|e| e.to_string())?;
    let hash = sha256_hex(&bytes);
    let manifest = json!({"format": "forgeharvest-backup/1", "created_unix": now_unix,
        "db_file": out.file_name().map(|s| s.to_string_lossy().to_string()).unwrap_or_default(),
        "sha256": hash, "bytes": bytes.len(), "version": VERSION,
        "note": "SQLite only; users file, pins.json, breakers.json, raw.key are separate state - back them up separately, raw.key loss = raw evidence unreadable"});
    let mpath = PathBuf::from(format!("{}.manifest.json", out.display()));
    std::fs::write(&mpath, canonical(&manifest)).map_err(|e| e.to_string())?;
    Ok(json!({"backup": out.display().to_string(), "manifest": mpath.display().to_string(),
              "sha256": hash, "bytes": bytes.len()}))
}
pub fn verify_backup(path: &Path) -> Result<Value, String> {
    let bytes = std::fs::read(path).map_err(|e| e.to_string())?;
    let hash = sha256_hex(&bytes);
    let mpath = PathBuf::from(format!("{}.manifest.json", path.display()));
    if let Ok(t) = std::fs::read_to_string(&mpath) {
        let m: Value = serde_json::from_str(&t).map_err(|e| e.to_string())?;
        if m["sha256"].as_str() != Some(hash.as_str()) {
            return Err("backup hash mismatch vs manifest".into());
        }
    }
    let c = Connection::open_with_flags(path,
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY).map_err(|e| e.to_string())?;
    let integrity: String = c.query_row("PRAGMA integrity_check", [], |r| r.get(0))
        .map_err(|e| e.to_string())?;
    if integrity != "ok" { return Err(format!("integrity_check: {integrity}")); }
    for t in ["devices", "jobs", "runs", "observed", "audit", "deliveries"] {
        let n: i64 = c.query_row(
            "SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name=?1",
            params![t], |r| r.get(0)).map_err(|e| e.to_string())?;
        if n == 0 { return Err(format!("backup missing table {t}")); }
    }
    let runs: i64 = c.query_row("SELECT COUNT(*) FROM runs", [], |r| r.get(0)).unwrap_or(0);
    Ok(json!({"sha256": hash, "bytes": bytes.len(), "integrity": "ok", "runs": runs}))
}
pub fn restore(state: &Path, src: &Path, force: bool, now_unix: i64) -> Result<Value, String> {
    let v = verify_backup(src)?;
    std::fs::create_dir_all(state).map_err(|e| e.to_string())?;
    let dest = m4::db_path(state);
    let mut aside = Value::Null;
    if dest.exists() {
        if !force {
            return Err("state DB exists; pass --force to restore over it (existing DB kept aside)".into());
        }
        let keep = state.join(format!("forgeharvest.db.pre-restore-{now_unix}"));
        std::fs::rename(&dest, &keep).map_err(|e| e.to_string())?;
        for ext in ["-wal", "-shm"] {
            let p = PathBuf::from(format!("{}{}", dest.display(), ext));
            if p.exists() { let _ = std::fs::remove_file(p); }
        }
        aside = json!(keep.display().to_string());
    }
    std::fs::copy(src, &dest).map_err(|e| e.to_string())?;
    let c = m4::open_db(state)?;
    let integrity: String = c.query_row("PRAGMA integrity_check", [], |r| r.get(0))
        .unwrap_or_else(|_| "unknown".into());
    Ok(json!({"restored_from": src.display().to_string(), "sha256": v["sha256"],
              "integrity": integrity, "previous_db_kept_aside": aside,
              "note": "restart serve after restore; users/pins/raw.key not in backup"}))
}

// ---- metrics / health ----
pub fn rss_bytes() -> u64 {
    std::fs::read_to_string("/proc/self/status").ok()
        .and_then(|t| t.lines().find(|l| l.starts_with("VmRSS:"))
            .and_then(|l| l.split_whitespace().nth(1))
            .and_then(|n| n.parse::<u64>().ok()))
        .map(|kb| kb * 1024).unwrap_or(0)
}
fn count_by(c: &Connection, sql: &str) -> Vec<Value> {
    let mut out = Vec::new();
    if let Ok(mut st) = c.prepare(sql) {
        if let Ok(rows) = st.query_map([], |r|
            Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?))) {
            for r in rows.flatten() { out.push(json!({"key": r.0, "count": r.1})); }
        }
    }
    out
}
pub fn metrics(state: &Path, now_unix: i64) -> Value {
    let c = m4::open_db(state).ok();
    let (mut jobs, mut tiers, mut deliveries) = (vec![], vec![], vec![]);
    let (mut queue, mut oldest_lag, mut devices) = (0i64, 0i64, 0i64);
    let mut brk = vec![];
    if let Some(c) = &c {
        let _ = ensure_m5_tables(c);
        jobs = count_by(c, "SELECT status,COUNT(*) FROM jobs GROUP BY status ORDER BY status");
        tiers = count_by(c, "SELECT tier,COUNT(*) FROM runs GROUP BY tier ORDER BY tier");
        deliveries = count_by(c,
            "SELECT status,COUNT(*) FROM deliveries GROUP BY status ORDER BY status");
        queue = queue_depth(c);
        devices = c.query_row("SELECT COUNT(*) FROM devices", [], |r| r.get(0)).unwrap_or(0);
        let oldest: Option<String> = c.query_row(
            "SELECT MIN(created_at) FROM deliveries WHERE status IN ('queued','pulled')",
            [], |r| r.get(0)).ok().flatten();
        if let Some(t) = oldest.and_then(|s| unix_from_iso(&s)) {
            oldest_lag = (now_unix - t).max(0);
        }
        brk = breakers(c, now_unix);
    }
    let db_bytes = std::fs::metadata(m4::db_path(state)).map(|m| m.len()).unwrap_or(0);
    let wal_bytes = std::fs::metadata(format!("{}-wal", m4::db_path(state).display()))
        .map(|m| m.len()).unwrap_or(0);
    json!({"version": VERSION, "devices": devices, "jobs_by_status": jobs,
        "runs_by_tier": tiers, "deliveries_by_status": deliveries,
        "queue_depth": queue, "consumer_lag_oldest_unacked_secs": oldest_lag,
        "inflight": inflight(), "breakers": brk,
        "breakers_open": brk.iter().filter(|b| b["state"] == "open").count(),
        "db_bytes": db_bytes, "wal_bytes": wal_bytes, "rss_bytes": rss_bytes(),
        "limits": c.as_ref().map(|c| limits_json(&limits(c))).unwrap_or(json!({})),
        "ha": "none: single binary, in-process admission; no HA claim"})
}
pub fn metrics_prometheus(state: &Path, now_unix: i64) -> String {
    let m = metrics(state, now_unix);
    let mut s = String::from("# ForgeHarvest metrics (simulated/lab tiers labelled in runs_by_tier)\n");
    s += &format!("forgeharvest_devices {}\n", m["devices"]);
    s += &format!("forgeharvest_queue_depth {}\n", m["queue_depth"]);
    s += &format!("forgeharvest_consumer_lag_oldest_unacked_secs {}\n",
        m["consumer_lag_oldest_unacked_secs"]);
    s += &format!("forgeharvest_db_bytes {}\n", m["db_bytes"]);
    s += &format!("forgeharvest_rss_bytes {}\n", m["rss_bytes"]);
    s += &format!("forgeharvest_breakers_open {}\n", m["breakers_open"]);
    for j in m["jobs_by_status"].as_array().cloned().unwrap_or_default() {
        s += &format!("forgeharvest_jobs{{status=\"{}\"}} {}\n", j["key"].as_str().unwrap_or(""), j["count"]);
    }
    for t in m["runs_by_tier"].as_array().cloned().unwrap_or_default() {
        s += &format!("forgeharvest_runs{{tier=\"{}\"}} {}\n", t["key"].as_str().unwrap_or(""), t["count"]);
    }
    s
}

// ---- simulated bench / soak ----
pub struct BenchOpts {
    pub devices: usize, pub cycles: usize, pub concurrency: usize,
    pub fake_ssh_ms: u64, pub fail_every: usize, pub sites: usize,
    pub adapter: String, pub dir: PathBuf, pub run_prefix: String,
}
/// Simulated fleet: fixture parse per device + simulated SSH latency sleep.
/// Admission limits enforced; SQLite writes serialized via one connection
/// mutex (honest bottleneck, measured). Consumer pull/ack lag sampled.
pub fn bench(state: &Path, o: &BenchOpts, now_iso: &str) -> Result<Value, String> {
    std::fs::create_dir_all(state).map_err(|e| e.to_string())?;
    let c = Mutex::new(m4::open_db(state)?);
    { let cc = c.lock().unwrap(); ensure_m5_tables(&cc)?; }
    let l = Limits { global: o.concurrency.max(1), per_site: o.concurrency.max(1),
        per_credential: o.concurrency.max(1), ..Limits::default() };
    let started = Instant::now();
    let rss0 = rss_bytes();
    let db0 = std::fs::metadata(m4::db_path(state)).map(|m| m.len()).unwrap_or(0);
    let mut cycle_reports = Vec::new();
    let mut total_ok = 0usize; let mut total_fail = 0usize; let mut total_429 = 0usize;
    for cycle in 0..o.cycles {
        let cyc_start = Instant::now();
        let next = AtomicUsize::new(0);
        let ok = AtomicUsize::new(0); let fail = AtomicUsize::new(0);
        let rejected = AtomicUsize::new(0);
        let lat_ms: Mutex<Vec<u64>> = Mutex::new(Vec::new());
        std::thread::scope(|scope| {
            for _ in 0..o.concurrency.max(1) {
                scope.spawn(|| loop {
                    let i = next.fetch_add(1, Ordering::SeqCst);
                    if i >= o.devices { break; }
                    let device = format!("sim-{i:05}");
                    let site = format!("site-{}", i % o.sites.max(1));
                    let cred = format!("env:SIM_{}", i % 8);
                    let _permit = match try_acquire(&l, &device, &site, &cred) {
                        Ok(p) => p,
                        Err(_) => { rejected.fetch_add(1, Ordering::SeqCst); continue; }
                    };
                    let t0 = Instant::now();
                    if o.fake_ssh_ms > 0 {
                        std::thread::sleep(Duration::from_millis(o.fake_ssh_ms));
                    }
                    if o.fail_every > 0 && i % o.fail_every == o.fail_every - 1 {
                        fail.fetch_add(1, Ordering::SeqCst);
                        continue;
                    }
                    let opts = CollectOpts { run_id: format!("{}-c{cycle}-{i:05}", o.run_prefix),
                        collected_at: now_iso.into(), raw_opt_in: false };
                    let export = if m3::M3_ADAPTERS.contains(&o.adapter.as_str()) {
                        m3::collect_vendor_fixture(&o.adapter, &o.dir, &opts, None)
                    } else { collect_fixture(&o.adapter, &o.dir, &opts) };
                    match export {
                        Ok(e) => {
                            let cc = c.lock().unwrap();
                            if m4::record_run(&cc, &device, &e, now_iso).is_ok() {
                                ok.fetch_add(1, Ordering::SeqCst);
                            } else { fail.fetch_add(1, Ordering::SeqCst); }
                        }
                        Err(_) => { fail.fetch_add(1, Ordering::SeqCst); }
                    }
                    lat_ms.lock().unwrap().push(t0.elapsed().as_millis() as u64);
                });
            }
        });
        // consumer drain sample: pull+ack up to 100, measure lag of remainder
        let drain_start = Instant::now();
        let mut drained = 0;
        {
            let cc = c.lock().unwrap();
            for _ in 0..100 {
                match m4::pull_delivery(&cc, "populator", now_iso) {
                    Ok(Some(d)) => {
                        let id = d["delivery_id"].as_str().unwrap_or("").to_string();
                        if m4::ack_delivery(&cc, &id, now_iso).unwrap_or(false) { drained += 1; }
                    }
                    _ => break,
                }
            }
        }
        let (ok_n, fail_n, rej_n) = (ok.load(Ordering::SeqCst),
            fail.load(Ordering::SeqCst), rejected.load(Ordering::SeqCst));
        total_ok += ok_n; total_fail += fail_n; total_429 += rej_n;
        let mut lats = lat_ms.lock().unwrap().clone();
        lats.sort_unstable();
        let pct = |p: usize| if lats.is_empty() { 0 }
            else { lats[((lats.len() * p) / 100).min(lats.len() - 1)] };
        let db_bytes = std::fs::metadata(m4::db_path(state)).map(|m| m.len()).unwrap_or(0);
        cycle_reports.push(json!({"cycle": cycle, "ok": ok_n, "failed": fail_n,
            "admission_rejected_429": rej_n,
            "wall_ms": cyc_start.elapsed().as_millis() as u64,
            "latency_ms_p50": pct(50), "latency_ms_p95": pct(95),
            "latency_ms_max": lats.last().copied().unwrap_or(0),
            "consumer_drained_sample": drained,
            "consumer_drain_ms": drain_start.elapsed().as_millis() as u64,
            "db_bytes": db_bytes, "rss_bytes": rss_bytes()}));
    }
    let wall = started.elapsed();
    let total = o.devices * o.cycles;
    Ok(json!({
        "kind": "simulated-fleet bench (fixture parse + simulated SSH latency sleep)",
        "tier": "fixture", "devices_per_cycle": o.devices, "cycles": o.cycles,
        "concurrency": o.concurrency, "sites": o.sites,
        "fake_ssh_ms_per_device": o.fake_ssh_ms, "fail_every": o.fail_every,
        "total_attempted": total, "total_ok": total_ok, "total_failed": total_fail,
        "admission_rejected_429": total_429,
        "wall_ms": wall.as_millis() as u64,
        "devices_per_sec": if wall.as_secs_f64() > 0.0 {
            (total_ok as f64 / wall.as_secs_f64() * 10.0).round() / 10.0 } else { 0.0 },
        "db_bytes_before": db0,
        "db_bytes_after": std::fs::metadata(m4::db_path(state)).map(|m| m.len()).unwrap_or(0),
        "rss_bytes_before": rss0, "rss_bytes_after": rss_bytes(),
        "cycles_detail": cycle_reports,
        "measured": "this binary fixture-parse + SQLite record_run + consumer pull/ack on this VM",
        "simulated": "device count, SSH latency (sleep), failure injection; no real SSH/device/network",
        "ha": "none claimed"}))
}
