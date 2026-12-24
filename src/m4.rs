//! M4: SQLite persistence, route table/OpenAPI, encrypted raw evidence.
//! GUI is an API client; every GUI action has an API route below.
use crate::*;
use aes_gcm::aead::{Aead, KeyInit};
use aes_gcm::{Aes256Gcm, Key, Nonce};
use rusqlite::{params, Connection};
use serde_json::{json, Value};
use std::path::{Path, PathBuf};

pub fn db_path(state: &Path) -> PathBuf { state.join("forgeharvest.db") }

pub fn open_db(state: &Path) -> Result<Connection, String> {
    std::fs::create_dir_all(state).map_err(|e| e.to_string())?;
    let c = Connection::open(db_path(state)).map_err(|e| e.to_string())?;
    c.execute_batch(
        "PRAGMA journal_mode=WAL; PRAGMA foreign_keys=ON; PRAGMA busy_timeout=5000; PRAGMA synchronous=NORMAL;
         CREATE TABLE IF NOT EXISTS devices(id TEXT PRIMARY KEY,name TEXT,host TEXT,port INTEGER,
           adapter TEXT,transport TEXT,username TEXT,cred_ref TEXT,fixture_dir TEXT,
           status TEXT DEFAULT 'provisional',identity_trust TEXT DEFAULT 'unverified-tofu',
           fingerprint TEXT DEFAULT '',tier TEXT DEFAULT 'fixture',created_at TEXT,updated_at TEXT);
         CREATE TABLE IF NOT EXISTS jobs(id TEXT PRIMARY KEY,device_id TEXT,kind TEXT,status TEXT,
           run_id TEXT,detail TEXT,created_at TEXT,updated_at TEXT,attempts INTEGER DEFAULT 0);
         CREATE TABLE IF NOT EXISTS runs(run_id TEXT PRIMARY KEY,device_id TEXT,adapter TEXT,
           tier TEXT,status TEXT,canonical_hash TEXT,collected_at TEXT,created_at TEXT);
         CREATE TABLE IF NOT EXISTS observed(run_id TEXT PRIMARY KEY,export_json TEXT,manifest_json TEXT);
         CREATE TABLE IF NOT EXISTS audit(id INTEGER PRIMARY KEY AUTOINCREMENT,actor TEXT,action TEXT,
           detail TEXT,hash TEXT,created_at TEXT);
         CREATE TABLE IF NOT EXISTS schedules(id TEXT PRIMARY KEY,name TEXT,device_id TEXT,
           interval_secs INTEGER,enabled INTEGER DEFAULT 1,next_run_unix INTEGER,last_run_unix INTEGER DEFAULT 0);
         CREATE TABLE IF NOT EXISTS deliveries(id TEXT PRIMARY KEY,consumer TEXT,run_id TEXT,
           status TEXT DEFAULT 'queued',created_at TEXT,acked_at TEXT DEFAULT '');
         CREATE TABLE IF NOT EXISTS handoffs(id TEXT PRIMARY KEY,run_id TEXT,target TEXT,
           payload_hash TEXT,status TEXT,created_at TEXT,actor TEXT);
         CREATE TABLE IF NOT EXISTS settings(key TEXT PRIMARY KEY,value TEXT);
         CREATE TABLE IF NOT EXISTS raw_evidence(run_id TEXT PRIMARY KEY,ciphertext BLOB,nonce BLOB,
           raw_hash TEXT,retention_days INTEGER,created_at TEXT,expires_unix INTEGER);
         CREATE TABLE IF NOT EXISTS parser_overrides(name TEXT,version TEXT,body_json TEXT,
           PRIMARY KEY(name,version));
         INSERT OR IGNORE INTO settings VALUES('raw_retention_days','7');
         INSERT OR IGNORE INTO settings VALUES('raw_opt_in_default','false');
         INSERT OR IGNORE INTO settings VALUES('schedule_enabled','true');",
    ).map_err(|e| e.to_string())?;
    // M5 migrations (additive): device site, job body for worker pool
    for (table, col, ddl) in [("devices","site","ALTER TABLE devices ADD COLUMN site TEXT DEFAULT 'default'"),
                              ("jobs","body_json","ALTER TABLE jobs ADD COLUMN body_json TEXT DEFAULT '{}'")] {
        let has: i64 = c.query_row(
            "SELECT COUNT(*) FROM pragma_table_info(?1) WHERE name=?2",
            params![table, col], |r| r.get(0)).unwrap_or(0);
        if has == 0 { let _ = c.execute(ddl, []); }
    }
    let _ = crate::m5::ensure_m5_tables(&c);
    crate::m6::ensure_tables(&c);
    for (k, v) in [("max_concurrent_global","16"),("max_concurrent_per_site","4"),
        ("max_concurrent_per_credential","4"),("queue_capacity","1000"),
        ("jitter_secs","60"),("breaker_threshold","5"),
        ("breaker_cooldown_secs","300"),("retention_days","30"),("workers","4")] {
        let _ = c.execute("INSERT OR IGNORE INTO settings VALUES(?1,?2)", params![k, v]);
    }
    Ok(c)
}

fn rows(c: &Connection, sql: &str, cols: &[&str]) -> Result<Vec<Value>, String> {
    let mut st = c.prepare(sql).map_err(|e| e.to_string())?;
    let n = cols.len();
    let mapped = st.query_map([], |r| {
        let mut m = serde_json::Map::new();
        for (i, col) in cols.iter().enumerate() {
            let v: rusqlite::types::Value = r.get(i)?;
            m.insert(col.to_string(), match v {
                rusqlite::types::Value::Null => Value::Null,
                rusqlite::types::Value::Integer(i) => json!(i),
                rusqlite::types::Value::Real(f) => json!(f),
                rusqlite::types::Value::Text(t) => json!(t),
                rusqlite::types::Value::Blob(b) => json!(format!("<{} bytes>", b.len())),
            });
        }
        let _ = n;
        Ok(Value::Object(m))
    }).map_err(|e| e.to_string())?;
    let mut out = Vec::new();
    for r in mapped { out.push(r.map_err(|e| e.to_string())?); }
    Ok(out)
}

pub const DEVICE_COLS: &[&str] = &["id","name","host","port","adapter","transport","username",
    "cred_ref","fixture_dir","status","identity_trust","fingerprint","tier","created_at","updated_at","site"];
pub fn list_devices(c: &Connection) -> Result<Vec<Value>, String> {
    rows(c, &format!("SELECT {} FROM devices ORDER BY id", DEVICE_COLS.join(",")), DEVICE_COLS)
}
pub fn get_device(c: &Connection, id: &str) -> Result<Option<Value>, String> {
    let mut st = c.prepare(&format!("SELECT {} FROM devices WHERE id=?1",
        DEVICE_COLS.join(","))).map_err(|e| e.to_string())?;
    let mut q = st.query(params![id]).map_err(|e| e.to_string())?;
    match q.next().map_err(|e| e.to_string())? {
        Some(r) => {
            let mut m = serde_json::Map::new();
            for (i, col) in DEVICE_COLS.iter().enumerate() {
                let v: rusqlite::types::Value = r.get(i).map_err(|e| e.to_string())?;
                m.insert(col.to_string(), match v {
                    rusqlite::types::Value::Null => Value::Null,
                    rusqlite::types::Value::Integer(i) => json!(i),
                    rusqlite::types::Value::Real(f) => json!(f),
                    rusqlite::types::Value::Text(t) => json!(t),
                    rusqlite::types::Value::Blob(b) => json!(format!("<{} bytes>", b.len())),
                });
            }
            Ok(Some(Value::Object(m)))
        }
        None => Ok(None),
    }
}
pub fn upsert_device(c: &Connection, d: &Value, now: &str) -> Result<Value, String> {
    let id = d["id"].as_str().filter(|s| !s.is_empty())
        .ok_or("device id required")?.to_string();
    if id.chars().any(|ch| !(ch.is_ascii_alphanumeric() || "-_".contains(ch))) {
        return Err("device id: alnum/-/_ only".into());
    }
    let cred = d["cred_ref"].as_str().unwrap_or("");
    if !cred.is_empty() && !cred.starts_with("env:") && !cred.starts_with("vault:")
        && !crate::forgereplica::is_forgereplica_ref(cred) {
        return Err("cred_ref must be env:VAR, vault:ref or forgereplica:<device> (values never stored)".into());
    }
    if let Some(r) = crate::forgereplica::parse_ref(cred) { r?; }
    let transport = d["transport"].as_str().unwrap_or("fixture");
    if !matches!(transport, "fixture" | "ssh" | "snmp" | "rest") {
        return Err("transport must be fixture|ssh|snmp|rest".into());
    }
    c.execute("INSERT INTO devices(id,name,host,port,adapter,transport,username,cred_ref,fixture_dir,
        status,identity_trust,fingerprint,tier,created_at,updated_at,site)
        VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?14,?15)
        ON CONFLICT(id) DO UPDATE SET name=?2,host=?3,port=?4,adapter=?5,transport=?6,username=?7,
        cred_ref=?8,fixture_dir=?9,status=?10,identity_trust=?11,fingerprint=?12,tier=?13,updated_at=?14,site=?15",
        params![id, d["name"].as_str().unwrap_or(&id), d["host"].as_str().unwrap_or(""),
            d["port"].as_i64().unwrap_or(22), d["adapter"].as_str().unwrap_or("auto"), transport,
            d["username"].as_str().unwrap_or(""), cred, d["fixture_dir"].as_str().unwrap_or(""),
            d["status"].as_str().unwrap_or("provisional"),
            d["identity_trust"].as_str().unwrap_or("unverified-tofu"),
            d["fingerprint"].as_str().unwrap_or(""),
            // tier never claimed above fixture at registration; collect stamps real tier
            "fixture", now, d["site"].as_str().unwrap_or("default")]).map_err(|e| e.to_string())?;
    get_device(c, &id)?.ok_or_else(|| "device vanished".into())
}
pub fn delete_device(c: &Connection, id: &str) -> Result<bool, String> {
    Ok(c.execute("DELETE FROM devices WHERE id=?1", params![id]).map_err(|e| e.to_string())? > 0)
}
pub fn set_device_status(c: &Connection, id: &str, status: &str, trust: Option<&str>, now: &str)
    -> Result<bool, String> {
    let n = match trust {
        Some(t) => c.execute("UPDATE devices SET status=?2,identity_trust=?3,updated_at=?4 WHERE id=?1",
            params![id, status, t, now]),
        None => c.execute("UPDATE devices SET status=?2,updated_at=?3 WHERE id=?1",
            params![id, status, now]),
    }.map_err(|e| e.to_string())?;
    Ok(n > 0)
}

pub fn record_run(c: &Connection, device_id: &str, export: &Value, now: &str) -> Result<(), String> {
    let m = &export["manifest"];
    let run_id = m["run_id"].as_str().ok_or("run_id missing")?;
    validate_run_id(run_id)?;
    c.execute("INSERT OR REPLACE INTO runs VALUES(?1,?2,?3,?4,'finalized',?5,?6,?7)",
        params![run_id, device_id, m["adapter"].as_str().unwrap_or(""),
            m["tier"].as_str().unwrap_or("fixture"), m["canonical_hash"].as_str().unwrap_or(""),
            m["collected_at"].as_str().unwrap_or(""), now]).map_err(|e| e.to_string())?;
    c.execute("INSERT OR REPLACE INTO observed VALUES(?1,?2,?3)",
        params![run_id, canonical(export), canonical(m)]).map_err(|e| e.to_string())?;
    // queue for every known consumer is explicit via pull; seed populator delivery
    c.execute("INSERT OR IGNORE INTO deliveries(id,consumer,run_id,status,created_at)
               VALUES(?1,'populator',?2,'queued',?3)",
        params![format!("del-{run_id}"), run_id, now]).map_err(|e| e.to_string())?;
    Ok(())
}
pub fn list_runs(c: &Connection) -> Result<Vec<Value>, String> {
    rows(c, "SELECT run_id,device_id,adapter,tier,status,canonical_hash,collected_at,created_at
             FROM runs ORDER BY created_at DESC,run_id",
        &["run_id","device_id","adapter","tier","status","canonical_hash","collected_at","created_at"])
}
pub fn get_observed(c: &Connection, run_id: &str) -> Result<Option<Value>, String> {
    let mut st = c.prepare("SELECT export_json FROM observed WHERE run_id=?1").map_err(|e| e.to_string())?;
    let mut q = st.query(params![run_id]).map_err(|e| e.to_string())?;
    match q.next().map_err(|e| e.to_string())? {
        Some(r) => Ok(Some(serde_json::from_str(&r.get::<_, String>(0).map_err(|e| e.to_string())?)
            .map_err(|e| e.to_string())?)),
        None => Ok(None),
    }
}
/// Import pre-M4 finalized export files so old runs stay pullable.
pub fn import_legacy_runs(c: &Connection, state: &Path, now: &str) -> usize {
    let mut n = 0;
    if let Ok(rd) = std::fs::read_dir(state) {
        for e in rd.flatten() {
            let name = e.file_name().to_string_lossy().to_string();
            if let Some(run_id) = name.strip_suffix(".export.json") {
                if get_observed(c, run_id).ok().flatten().is_none() {
                    if let Ok(v) = load_finalized(state, run_id) {
                        if record_run(c, "", &v, now).is_ok() { n += 1; }
                    }
                }
            }
        }
    }
    n
}

pub fn create_job(c: &Connection, id: &str, device_id: &str, kind: &str, now: &str) -> Result<Value, String> {
    c.execute("INSERT OR REPLACE INTO jobs(id,device_id,kind,status,run_id,detail,created_at,updated_at,attempts)
               VALUES(?1,?2,?3,'queued','', '',?4,?4,0)", params![id, device_id, kind, now])
        .map_err(|e| e.to_string())?;
    get_job(c, id)?.ok_or_else(|| "job vanished".into())
}
pub fn create_job_body(c: &Connection, id: &str, device_id: &str, kind: &str,
                       body: &Value, now: &str) -> Result<Value, String> {
    create_job(c, id, device_id, kind, now)?;
    c.execute("UPDATE jobs SET body_json=?2 WHERE id=?1",
        params![id, canonical(body)]).map_err(|e| e.to_string())?;
    get_job(c, id)?.ok_or_else(|| "job vanished".into())
}
pub fn claim_next_job(c: &Connection, now: &str) -> Result<Option<Value>, String> {
    // atomic claim: only one worker wins queued->running
    let id: Option<String> = c.query_row(
        "SELECT id FROM jobs WHERE status='queued' ORDER BY created_at,id LIMIT 1",
        [], |r| r.get(0)).ok();
    let Some(id) = id else { return Ok(None) };
    let n = c.execute("UPDATE jobs SET status='running',updated_at=?2,
                       attempts=attempts+1 WHERE id=?1 AND status='queued'",
        params![id, now]).map_err(|e| e.to_string())?;
    if n == 0 { return Ok(None); }
    let body: String = c.query_row("SELECT body_json FROM jobs WHERE id=?1",
        params![id], |r| r.get(0)).unwrap_or_else(|_| "{}".into());
    Ok(Some(json!({"job": get_job(c, &id)?.unwrap_or(json!({})),
                   "body": serde_json::from_str::<Value>(&body).unwrap_or(json!({}))})))
}
pub fn update_job(c: &Connection, id: &str, status: &str, run_id: &str, detail: &str, now: &str)
    -> Result<(), String> {
    c.execute("UPDATE jobs SET status=?2,run_id=?3,detail=?4,updated_at=?5,
               attempts=attempts+CASE WHEN ?2='running' THEN 1 ELSE 0 END WHERE id=?1",
        params![id, status, run_id, detail, now]).map_err(|e| e.to_string())?;
    Ok(())
}
pub const JOB_COLS: &[&str] = &["id","device_id","kind","status","run_id","detail","created_at","updated_at","attempts"];
pub fn list_jobs(c: &Connection) -> Result<Vec<Value>, String> {
    rows(c, &format!("SELECT {} FROM jobs ORDER BY created_at DESC,id", JOB_COLS.join(",")), JOB_COLS)
}
pub fn get_job(c: &Connection, id: &str) -> Result<Option<Value>, String> {
    let mut st = c.prepare(&format!("SELECT {} FROM jobs WHERE id=?1",
        JOB_COLS.join(","))).map_err(|e| e.to_string())?;
    let mut q = st.query(params![id]).map_err(|e| e.to_string())?;
    match q.next().map_err(|e| e.to_string())? {
        Some(r) => {
            let mut m = serde_json::Map::new();
            for (i, col) in JOB_COLS.iter().enumerate() {
                let v: rusqlite::types::Value = r.get(i).map_err(|e| e.to_string())?;
                m.insert(col.to_string(), match v {
                    rusqlite::types::Value::Null => Value::Null,
                    rusqlite::types::Value::Integer(i) => json!(i),
                    rusqlite::types::Value::Real(f) => json!(f),
                    rusqlite::types::Value::Text(t) => json!(t),
                    rusqlite::types::Value::Blob(b) => json!(format!("<{} bytes>", b.len())),
                });
            }
            Ok(Some(Value::Object(m)))
        }
        None => Ok(None),
    }
}

pub const SCHED_COLS: &[&str] = &["id","name","device_id","interval_secs","enabled","next_run_unix","last_run_unix"];
pub fn list_schedules(c: &Connection) -> Result<Vec<Value>, String> {
    rows(c, &format!("SELECT {} FROM schedules ORDER BY id", SCHED_COLS.join(",")), SCHED_COLS)
}
pub fn upsert_schedule(c: &Connection, s: &Value, now_unix: i64) -> Result<Value, String> {
    let id = s["id"].as_str().filter(|x| !x.is_empty()).ok_or("schedule id required")?;
    let interval = s["interval_secs"].as_i64().unwrap_or(3600);
    if interval < 60 { return Err("interval_secs must be >= 60".into()); }
    let device = s["device_id"].as_str().unwrap_or("");
    if get_device(c, device)?.is_none() { return Err(format!("no such device {device}")); }
    c.execute("INSERT INTO schedules VALUES(?1,?2,?3,?4,?5,?6,0)
               ON CONFLICT(id) DO UPDATE SET name=?2,device_id=?3,interval_secs=?4,enabled=?5,next_run_unix=?6",
        params![id, s["name"].as_str().unwrap_or(id), device, interval,
            if s["enabled"].as_bool().unwrap_or(true) {1} else {0},
            s["next_run_unix"].as_i64().unwrap_or(now_unix + interval)])
        .map_err(|e| e.to_string())?;
    Ok(list_schedules(c)?.into_iter().find(|x| x["id"] == id).unwrap())
}
pub fn due_schedules(c: &Connection, now_unix: i64) -> Result<Vec<Value>, String> {
    Ok(list_schedules(c)?.into_iter()
        .filter(|s| s["enabled"].as_i64() == Some(1)
            && s["next_run_unix"].as_i64().unwrap_or(i64::MAX) <= now_unix).collect())
}
pub fn mark_schedule_ran(c: &Connection, id: &str, now_unix: i64) -> Result<(), String> {
    c.execute("UPDATE schedules SET last_run_unix=?2,next_run_unix=?2+interval_secs WHERE id=?1",
        params![id, now_unix]).map_err(|e| e.to_string())?;
    Ok(())
}

pub fn list_deliveries(c: &Connection, consumer: Option<&str>) -> Result<Vec<Value>, String> {
    Ok(rows(c, "SELECT id,consumer,run_id,status,created_at,acked_at FROM deliveries ORDER BY created_at,id",
        &["id","consumer","run_id","status","created_at","acked_at"])?
        .into_iter().filter(|d| consumer.map(|x| d["consumer"] == x).unwrap_or(true)).collect())
}
pub fn pull_delivery(c: &Connection, consumer: &str, now: &str) -> Result<Option<Value>, String> {
    // M5: indexed oldest-first claim (was full scan; bench showed O(n^2) drain)
    let claim = |c: &Connection| -> Option<(String, String)> {
        c.query_row("SELECT id,run_id FROM deliveries
                     WHERE consumer=?1 AND status IN ('queued','pulled')
                     ORDER BY created_at,id LIMIT 1",
            params![consumer], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))).ok()
    };
    let found = match claim(c) {
        Some(x) => Some(x),
        None => {
            // seed one delivery from newest run for a first-time consumer
            let run_id: Option<String> = c.query_row(
                "SELECT run_id FROM runs ORDER BY created_at DESC,run_id DESC LIMIT 1",
                [], |r| r.get(0)).ok();
            match run_id {
                Some(run_id) => {
                    c.execute("INSERT OR IGNORE INTO deliveries(id,consumer,run_id,status,created_at)
                               VALUES(?1,?2,?3,'queued',?4)",
                        params![format!("del-{consumer}-{run_id}"), consumer, run_id, now])
                        .map_err(|e| e.to_string())?;
                    claim(c)
                }
                None => None,
            }
        }
    };
    let Some((delivery_id, run_id)) = found else { return Ok(None) };
    c.execute("UPDATE deliveries SET status='pulled' WHERE id=?1", params![delivery_id])
        .map_err(|e| e.to_string())?;
    let export = get_observed(c, &run_id)?;
    Ok(Some(json!({"delivery_id": delivery_id, "consumer": consumer, "run_id": run_id,
                   "status": "pulled", "export": export})))
}
pub fn ack_delivery(c: &Connection, id: &str, now: &str) -> Result<bool, String> {
    Ok(c.execute("UPDATE deliveries SET status='acked',acked_at=?2 WHERE id=?1 AND status!='acked'",
        params![id, now]).map_err(|e| e.to_string())? > 0)
}

pub fn record_handoff(c: &Connection, run_id: &str, target: &str, hash: &str, actor: &str, now: &str)
    -> Result<Value, String> {
    let id = format!("ho-{}-{}", target, &hash[..hash.len().min(12)]);
    c.execute("INSERT OR REPLACE INTO handoffs VALUES(?1,?2,?3,?4,'prepared',?5,?6)",
        params![id, run_id, target, hash, now, actor]).map_err(|e| e.to_string())?;
    Ok(json!({"id": id, "run_id": run_id, "target": target, "payload_hash": hash,
              "status": "prepared", "note": "pull model: consumer pulls, Harvest never pushes into Populator/ForgeSoT"}))
}
pub fn list_handoffs(c: &Connection) -> Result<Vec<Value>, String> {
    rows(c, "SELECT id,run_id,target,payload_hash,status,created_at,actor FROM handoffs ORDER BY created_at,id",
        &["id","run_id","target","payload_hash","status","created_at","actor"])
}

pub fn get_settings(c: &Connection) -> Result<Value, String> {
    let mut m = serde_json::Map::new();
    for r in rows(c, "SELECT key,value FROM settings ORDER BY key", &["key", "value"])? {
        m.insert(r["key"].as_str().unwrap_or("").into(), r["value"].clone());
    }
    Ok(Value::Object(m))
}
pub fn put_settings(c: &Connection, body: &Value) -> Result<Value, String> {
    let obj = body.as_object().ok_or("settings object required")?;
    for (k, v) in obj {
        if crate::m5::SETTING_KEYS.contains(&k.as_str()) {
            let val0 = match v { Value::String(s) => s.clone(), other => other.to_string() };
            crate::m5::validate_setting(k, &val0)?;
        } else if !matches!(k.as_str(), "raw_retention_days" | "raw_opt_in_default" | "schedule_enabled") {
            return Err(format!("unknown setting {k}"));
        }
        let val = match v { Value::String(s) => s.clone(), other => other.to_string() };
        if k == "raw_retention_days" && val.parse::<i64>().map(|n| !(1..=90).contains(&n)).unwrap_or(true) {
            return Err("raw_retention_days must be 1..90".into());
        }
        if k == "raw_opt_in_default" && val == "true" {
            return Err("raw_opt_in_default cannot be true (D1 parsed-only default)".into());
        }
        c.execute("INSERT OR REPLACE INTO settings VALUES(?1,?2)", params![k, val])
            .map_err(|e| e.to_string())?;
    }
    get_settings(c)
}

pub fn audit_db(c: &Connection, actor: &str, action: &str, detail: &str, hash: &str, now: &str) {
    let (d, _) = redact(detail);
    let _ = c.execute("INSERT INTO audit(actor,action,detail,hash,created_at) VALUES(?1,?2,?3,?4,?5)",
        params![actor, action, d.trim(), hash, now]);
}
pub fn list_audit(c: &Connection, limit: i64) -> Result<Vec<Value>, String> {
    rows(c, &format!("SELECT id,actor,action,detail,hash,created_at FROM audit ORDER BY id DESC LIMIT {}",
            limit.clamp(1, 500)),
        &["id","actor","action","detail","hash","created_at"])
}

pub fn list_overrides(c: &Connection) -> Result<Vec<Value>, String> {
    let raw = rows(c, "SELECT name,version,body_json FROM parser_overrides ORDER BY name,version",
        &["name","version","body_json"])?;
    Ok(raw.into_iter().map(|r| json!({"name": r["name"], "version": r["version"],
        "body": serde_json::from_str::<Value>(r["body_json"].as_str().unwrap_or("{}")).unwrap_or(json!({}))}))
        .collect())
}
pub fn put_override(c: &Connection, body: &Value) -> Result<Value, String> {
    validate_override(body)?;
    c.execute("INSERT OR REPLACE INTO parser_overrides VALUES(?1,?2,?3)",
        params![body["name"].as_str().unwrap_or(""), body["version"].as_str().unwrap_or(""),
                canonical(body)]).map_err(|e| e.to_string())?;
    Ok(json!({"stored": body["name"], "version": body["version"],
              "note": "parse-only; using an override demotes tier lab->fixture"}))
}

// ---- raw evidence: opt-in, redacted before storage, AES-256-GCM at rest ----
fn raw_key(state: &Path) -> Result<[u8; 32], String> {
    // key from env ref if set, else state-dir key file 0600 generated once
    if let Ok(v) = std::env::var("FORGEHARVEST_RAW_KEY") {
        let h = sha256_hex(v.as_bytes());
        let mut k = [0u8; 32];
        k.copy_from_slice(&hex::decode(&h).map_err(|e| e.to_string())?);
        return Ok(k);
    }
    let p = state.join("raw.key");
    if let Ok(t) = std::fs::read_to_string(&p) {
        let b = hex::decode(t.trim()).map_err(|e| e.to_string())?;
        if b.len() == 32 { let mut k = [0u8; 32]; k.copy_from_slice(&b); return Ok(k); }
        return Err("raw.key corrupt".into());
    }
    let seed = format!("{}-{}-{}", std::process::id(),
        std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos()).unwrap_or(0), state.display());
    let h = sha256_hex(seed.as_bytes());
    std::fs::write(&p, &h).map_err(|e| e.to_string())?;
    #[cfg(unix)]
    { use std::os::unix::fs::PermissionsExt;
      let _ = std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o600)); }
    let mut k = [0u8; 32];
    k.copy_from_slice(&hex::decode(&h).map_err(|e| e.to_string())?);
    Ok(k)
}
pub fn store_raw(c: &Connection, state: &Path, run_id: &str, raw_text: &str,
                 retention_days: i64, now: &str, now_unix: i64) -> Result<Value, String> {
    validate_run_id(run_id)?;
    if get_observed(c, run_id)?.is_none() { return Err(format!("no such run {run_id}")); }
    let (redacted, n) = redact(&sanitize(raw_text)?);
    let key = raw_key(state)?;
    let cipher = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(&key));
    let nonce_seed = sha256_hex(format!("{run_id}-{now_unix}").as_bytes());
    let nonce_bytes = hex::decode(&nonce_seed[..24]).map_err(|e| e.to_string())?;
    let ct = cipher.encrypt(Nonce::from_slice(&nonce_bytes), redacted.as_bytes())
        .map_err(|_| "raw encrypt failed".to_string())?;
    let hash = sha256_hex(redacted.as_bytes());
    c.execute("INSERT OR REPLACE INTO raw_evidence VALUES(?1,?2,?3,?4,?5,?6,?7)",
        params![run_id, ct, nonce_bytes, hash, retention_days, now,
                now_unix + retention_days * 86400]).map_err(|e| e.to_string())?;
    Ok(json!({"run_id": run_id, "raw_ref": format!("raw://{run_id}/{hash}"), "raw_hash": hash,
              "redactions": n, "encrypted": "aes-256-gcm", "retention_days": retention_days,
              "note": "hash-ref only in export; ciphertext in SQLite, never inline"}))
}
pub fn read_raw(c: &Connection, state: &Path, run_id: &str, now_unix: i64) -> Result<Value, String> {
    let mut st = c.prepare("SELECT ciphertext,nonce,raw_hash,expires_unix FROM raw_evidence WHERE run_id=?1")
        .map_err(|e| e.to_string())?;
    let mut q = st.query(params![run_id]).map_err(|e| e.to_string())?;
    let Some(r) = q.next().map_err(|e| e.to_string())? else {
        return Err(format!("no raw evidence for {run_id} (parsed-only default)"));
    };
    let ct: Vec<u8> = r.get(0).map_err(|e| e.to_string())?;
    let nonce: Vec<u8> = r.get(1).map_err(|e| e.to_string())?;
    let hash: String = r.get(2).map_err(|e| e.to_string())?;
    let expires: i64 = r.get(3).map_err(|e| e.to_string())?;
    if expires < now_unix {
        drop(q); drop(st);
        let _ = c.execute("DELETE FROM raw_evidence WHERE run_id=?1", params![run_id]);
        return Err("raw evidence expired and deleted".into());
    }
    let key = raw_key(state)?;
    let cipher = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(&key));
    let pt = cipher.decrypt(Nonce::from_slice(&nonce), ct.as_ref())
        .map_err(|_| "raw decrypt failed (key changed?)".to_string())?;
    let text = String::from_utf8(pt).map_err(|e| e.to_string())?;
    if sha256_hex(text.as_bytes()) != hash { return Err("raw hash mismatch".into()); }
    Ok(json!({"run_id": run_id, "raw_hash": hash, "redacted_raw": text}))
}
pub fn delete_raw(c: &Connection, run_id: &str) -> Result<bool, String> {
    Ok(c.execute("DELETE FROM raw_evidence WHERE run_id=?1", params![run_id])
        .map_err(|e| e.to_string())? > 0)
}
pub fn raw_meta(c: &Connection) -> Result<Vec<Value>, String> {
    rows(c, "SELECT run_id,raw_hash,retention_days,created_at,expires_unix FROM raw_evidence ORDER BY run_id",
        &["run_id","raw_hash","retention_days","created_at","expires_unix"])
}

/// (method, path, action, summary) — single source for OpenAPI + GUI parity.
pub const ROUTES: &[(&str, &str, &str, &str)] = &[
    ("GET","/","gui","GUI shell (11 screens); --no-ui returns 404"),
    ("GET","/api/v1/health","read","health + identity"),
    ("GET","/api/openapi.json","read","OpenAPI 3 document"),
    ("GET","/api/v1/dashboard","read","counts, tiers, quarantine, jobs"),
    ("GET","/api/v1/devices","read","list devices"),
    ("POST","/api/v1/devices","admin","create/update device (cred ref only)"),
    ("GET","/api/v1/devices/{id}","read","one device"),
    ("PUT","/api/v1/devices/{id}","admin","update device"),
    ("DELETE","/api/v1/devices/{id}","admin","delete device"),
    ("GET","/api/v1/adapters","read","adapter catalogue + tiers"),
    ("GET","/api/v1/adapters/{id}","read","one adapter"),
    ("GET","/api/v1/capabilities","read","capability matrix"),
    ("GET","/api/v1/commands","read","commands + parsers catalogue"),
    ("GET","/api/v1/parser-overrides","read","list parser overrides"),
    ("POST","/api/v1/parser-overrides","admin","store versioned parse-only override"),
    ("POST","/api/v1/collect","collect","collect device/fixture (job + run)"),
    ("POST","/api/v1/runs/fixture","collect","fixture collect (M1 compat)"),
    ("GET","/api/v1/runs","read","list runs"),
    ("GET","/api/v1/runs/{id}","read","run summary"),
    ("GET","/api/v1/runs/{id}/observed","read","observed/1 export"),
    ("GET","/api/v1/runs/{id}/manifest","read","manifest only"),
    ("GET","/api/v1/identify","read","identify/quarantine queue"),
    ("POST","/api/v1/identify/{id}/confirm","collect","human-confirm identity (D3)"),
    ("POST","/api/v1/identify/{id}/reject","collect","reject identity, stay quarantined"),
    ("POST","/api/v1/repin","admin","re-pin fingerprint, named + reason, audited"),
    ("POST","/api/v1/breaker/reset","admin","reset credential breaker, audited"),
    ("GET","/api/v1/exports/populator","consumer","Populator pull finalized export"),
    ("POST","/api/v1/handoff/populator","collect","prepare Populator handoff (pull model)"),
    ("GET","/api/v1/handoffs","read","handoff records"),
    ("GET","/api/v1/jobs","read","job queue"),
    ("POST","/api/v1/jobs","collect","enqueue collect job"),
    ("GET","/api/v1/jobs/{id}","read","one job"),
    ("POST","/api/v1/jobs/{id}/cancel","collect","cancel queued job"),
    ("POST","/api/v1/jobs/{id}/retry","collect","retry failed job (never auth/identify)"),
    ("GET","/api/v1/schedules","read","schedules"),
    ("POST","/api/v1/schedules","admin","create/update schedule"),
    ("PUT","/api/v1/schedules/{id}","admin","update schedule"),
    ("DELETE","/api/v1/schedules/{id}","admin","delete schedule"),
    ("POST","/api/v1/schedules/{id}/run-now","collect","run schedule now"),
    ("POST","/api/v1/scheduler/tick","collect","run due schedules (deterministic)"),
    ("GET","/api/v1/consumers","admin","consumer tokens (hashes never shown)"),
    ("POST","/api/v1/consumers","admin","create consumer token (hash in, value never stored)"),
    ("POST","/api/v1/consumers/{name}/rotate","admin","rotate consumer token"),
    ("POST","/api/v1/consumers/{name}/revoke","admin","revoke consumer token"),
    ("GET","/api/v1/consumer/queue","consumer","delivery queue"),
    ("POST","/api/v1/consumer/pull","consumer","pull next finalized export"),
    ("POST","/api/v1/consumer/ack","consumer","ack delivery"),
    ("GET","/api/v1/settings","read","settings"),
    ("PUT","/api/v1/settings","admin","update settings (raw default locked off)"),
    ("GET","/api/v1/audit","admin","hash-chained audit"),
    ("GET","/api/v1/governance","read","auth failures, quarantine, breaker, ageing"),
    ("POST","/api/v1/raw/{run_id}","collect","opt-in encrypted raw evidence"),
    ("GET","/api/v1/raw/{run_id}","admin","read redacted raw (audited)"),
    ("DELETE","/api/v1/raw/{run_id}","admin","delete raw ciphertext"),
    ("POST","/api/v1/tokens/rotate","admin","rotate any token (M1 compat)"),
    ("POST","/api/v1/tokens/revoke","admin","revoke any token (M1 compat)"),
    ("GET","/api/v1/metrics","read","metrics JSON: queue, lag, breakers, db/rss (M5)"),
    ("GET","/api/v1/limits","read","concurrency/queue/breaker/retention limits (M5)"),
    ("POST","/api/v1/retention/prune","admin","retention prune (dry_run supported, audit kept) (M5)"),
    ("POST","/api/v1/backup","admin","SQLite backup to state/backups + manifest (M5)"),
    ("POST","/api/v1/recover","admin","crash recovery: running jobs -> interrupted (M5)"),
    ("GET","/auth/oidc/status","any","SSO configured? (public, no secrets) (M6)"),
    ("GET","/auth/oidc/login","any","Molecule OIDC login redirect: state/nonce/PKCE S256 (M6)"),
    ("GET","/auth/oidc/callback","any","OIDC code exchange + id_token verify -> session cookie (M6)"),
    ("GET","/auth/oidc/logout","any","clear session + issuer end-session redirect (M6)"),
    ("POST","/auth/oidc/logout","any","clear session (CSRF header required) (M6)"),
];
pub fn openapi() -> Value {
    let mut paths = serde_json::Map::new();
    for (method, path, action, summary) in ROUTES {
        let entry = paths.entry(path.to_string()).or_insert_with(|| json!({}));
        entry[method.to_lowercase()] = json!({
            "summary": summary, "x-rbac-action": action,
            "responses": {"200": {"description": "ok"}, "401": {"description": "unauthorized"},
                          "403": {"description": "forbidden / CSRF / rebinding"},
                          "404": {"description": "not found"}}
        });
    }
    json!({"openapi": "3.0.3",
           "info": {"title": "ForgeHarvest", "version": VERSION,
                    "description": "Read-only collector. Tier/trust honest on every response. GUI is an API client."},
           "paths": paths})
}
