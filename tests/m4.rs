use forgeharvest::*;
use serde_json::json;
use std::path::PathBuf;

fn tmp(name: &str) -> PathBuf {
    let p = std::env::temp_dir().join(format!("fh-m4-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&p);
    std::fs::create_dir_all(&p).unwrap();
    p
}

#[test]
fn sqlite_devices_runs_jobs_persist() {
    let state = tmp("persist");
    let c = m4::open_db(&state).unwrap();
    let d = m4::upsert_device(&c, &json!({"id":"eos-1","name":"eos-1","host":"127.0.0.1",
        "port":2222,"adapter":"arista-eos","transport":"fixture","fixture_dir":"fixtures/eos",
        "cred_ref":"env:PW"}), "2026-12-21T00:00:00Z").unwrap();
    assert_eq!(d["tier"], "fixture"); // registration never claims lab
    assert!(m4::upsert_device(&c, &json!({"id":"x","cred_ref":"hunter2"}), "t").is_err());
    let opts = CollectOpts { run_id: "run-m4".into(),
        collected_at: "2026-12-21T00:00:00Z".into(), raw_opt_in: false };
    let export = collect_fixture("arista-eos", std::path::Path::new("fixtures/eos"), &opts).unwrap();
    m4::record_run(&c, "eos-1", &export, "2026-12-21T00:00:00Z").unwrap();
    m4::create_job(&c, "job-1", "eos-1", "manual", "t").unwrap();
    drop(c);
    let c = m4::open_db(&state).unwrap(); // reopen = persistence
    assert_eq!(m4::list_devices(&c).unwrap().len(), 1);
    assert_eq!(m4::list_runs(&c).unwrap()[0]["tier"], "fixture");
    assert!(m4::get_observed(&c, "run-m4").unwrap().is_some());
    assert_eq!(m4::list_jobs(&c).unwrap().len(), 1);
    assert_eq!(m4::list_deliveries(&c, Some("populator")).unwrap().len(), 1);
}

#[test]
fn consumer_pull_ack_once() {
    let state = tmp("pull");
    let c = m4::open_db(&state).unwrap();
    let opts = CollectOpts { run_id: "run-p".into(),
        collected_at: "2026-12-21T00:00:00Z".into(), raw_opt_in: false };
    let export = collect_fixture("cisco-iosxe", std::path::Path::new("fixtures/iosxe"), &opts).unwrap();
    m4::record_run(&c, "", &export, "t").unwrap();
    let d = m4::pull_delivery(&c, "populator", "t").unwrap().unwrap();
    assert_eq!(d["export"]["manifest"]["tier"], "fixture");
    let id = d["delivery_id"].as_str().unwrap().to_string();
    assert!(m4::ack_delivery(&c, &id, "t").unwrap());
    assert!(!m4::ack_delivery(&c, &id, "t").unwrap()); // second ack no-op
}

#[test]
fn schedule_due_and_settings_guard() {
    let state = tmp("sched");
    let c = m4::open_db(&state).unwrap();
    m4::upsert_device(&c, &json!({"id":"d1","transport":"fixture","adapter":"arista-eos",
        "fixture_dir":"fixtures/eos"}), "t").unwrap();
    assert!(m4::upsert_schedule(&c, &json!({"id":"s1","device_id":"d1","interval_secs":30}), 1000).is_err());
    assert!(m4::upsert_schedule(&c, &json!({"id":"s1","device_id":"ghost","interval_secs":3600}), 1000).is_err());
    m4::upsert_schedule(&c, &json!({"id":"s1","device_id":"d1","interval_secs":3600,
        "next_run_unix": 500}), 1000).unwrap();
    assert_eq!(m4::due_schedules(&c, 1000).unwrap().len(), 1);
    m4::mark_schedule_ran(&c, "s1", 1000).unwrap();
    assert_eq!(m4::due_schedules(&c, 1000).unwrap().len(), 0);
    assert!(m4::put_settings(&c, &json!({"raw_opt_in_default":"true"})).is_err());
    assert!(m4::put_settings(&c, &json!({"raw_retention_days":"0"})).is_err());
    assert!(m4::put_settings(&c, &json!({"raw_retention_days":"14"})).is_ok());
}

#[test]
fn raw_encrypted_redacted_expiry() {
    let state = tmp("raw");
    let c = m4::open_db(&state).unwrap();
    let opts = CollectOpts { run_id: "run-r".into(),
        collected_at: "2026-12-21T00:00:00Z".into(), raw_opt_in: true };
    let export = collect_fixture("arista-eos", std::path::Path::new("fixtures/eos"), &opts).unwrap();
    m4::record_run(&c, "", &export, "t").unwrap();
    let meta = m4::store_raw(&c, &state, "run-r",
        "show version\npassword CANARY-SECRET-123\n", 7, "t", 1_000_000).unwrap();
    assert!(meta["raw_ref"].as_str().unwrap().starts_with("raw://run-r/"));
    // ciphertext at rest must not contain the secret or plaintext
    let db = std::fs::read(m4::db_path(&state)).unwrap();
    assert!(!String::from_utf8_lossy(&db).contains("CANARY-SECRET"));
    let back = m4::read_raw(&c, &state, "run-r", 1_000_100).unwrap();
    assert!(!back["redacted_raw"].as_str().unwrap().contains("CANARY-SECRET"));
    // expired read deletes
    assert!(m4::read_raw(&c, &state, "run-r", 1_000_000 + 8 * 86400).is_err());
    assert!(m4::raw_meta(&c).unwrap().is_empty());
}

#[test]
fn openapi_covers_every_route_and_gui_screens() {
    let doc = m4::openapi();
    let paths = doc["paths"].as_object().unwrap();
    assert_eq!(paths.len(), m4::ROUTES.iter().map(|r| r.1)
        .collect::<std::collections::BTreeSet<_>>().len());
    assert!(m4::ROUTES.len() >= 50, "routes={}", m4::ROUTES.len());
    for (_, _, action, _) in m4::ROUTES {
        assert!(matches!(*action, "read"|"collect"|"admin"|"consumer"|"any"|"gui"));
    }
}
