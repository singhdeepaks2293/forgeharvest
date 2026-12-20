use forgeharvest::*;
use serde_json::json;
use std::path::PathBuf;

fn tmp(name: &str) -> PathBuf {
    let p = std::env::temp_dir().join(format!("fh-m5-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&p);
    std::fs::create_dir_all(&p).unwrap();
    p
}

#[test]
fn admission_bounds_global_site_cred_device() {
    let l = m5::Limits { global: 2, per_site: 1, per_credential: 1,
        ..m5::Limits::default() };
    let p1 = m5::try_acquire(&l, "d1", "s1", "env:A").unwrap();
    // same site blocked even with different device/cred
    assert_eq!(m5::try_acquire(&l, "d2", "s1", "env:B").err().unwrap(), "per_site");
    // same credential blocked at another site
    assert_eq!(m5::try_acquire(&l, "d2", "s2", "env:A").err().unwrap(), "per_credential");
    // same device blocked (single-flight) - global=2 not yet full, site differs
    let l2 = m5::Limits { global: 4, per_site: 4, per_credential: 4,
        ..m5::Limits::default() };
    assert_eq!(m5::try_acquire(&l2, "d1", "s9", "env:Z").err().unwrap(), "per_device");
    let p2 = m5::try_acquire(&l, "d2", "s2", "env:B").unwrap();
    // global full now
    assert_eq!(m5::try_acquire(&l, "d3", "s3", "env:C").err().unwrap(), "global");
    drop(p1); drop(p2);
    assert!(m5::try_acquire(&l, "d3", "s3", "env:C").is_ok());
}

#[test]
fn jitter_deterministic_bounded() {
    assert_eq!(m5::jitter_secs("sched-1", 60), m5::jitter_secs("sched-1", 60));
    for i in 0..50 {
        let j = m5::jitter_secs(&format!("dev-{i}"), 60);
        assert!((0..60).contains(&j));
    }
    assert_eq!(m5::jitter_secs("x", 0), 0);
    // spread: not all same
    let vals: std::collections::BTreeSet<i64> =
        (0..50).map(|i| m5::jitter_secs(&format!("dev-{i}"), 60)).collect();
    assert!(vals.len() > 10);
}

#[test]
fn queue_backpressure_and_breaker() {
    let state = tmp("queue");
    let c = m4::open_db(&state).unwrap();
    let l = m5::Limits { queue_capacity: 2, breaker_threshold: 3,
        breaker_cooldown_secs: 60, ..m5::Limits::default() };
    assert!(m5::check_queue(&c, &l, "d1").is_ok());
    m4::create_job(&c, "j1", "d1", "queued", "t").unwrap();
    m4::create_job(&c, "j2", "d2", "queued", "t").unwrap();
    let retry = m5::check_queue(&c, &l, "d3").unwrap_err();
    assert!((5..35).contains(&retry));
    // breaker: 3 failures open, success resets
    let key = m5::breaker_key("site-a", "env:A");
    assert!(m5::breaker_check(&c, &key, 1000).is_ok());
    assert!(!m5::breaker_record(&c, &l, &key, false, 1000).unwrap());
    assert!(!m5::breaker_record(&c, &l, &key, false, 1000).unwrap());
    assert!(m5::breaker_record(&c, &l, &key, false, 1000).unwrap());
    assert_eq!(m5::breaker_check(&c, &key, 1010).unwrap_err(), 50);
    assert!(m5::breaker_check(&c, &key, 2000).is_ok()); // cooldown passed
    m5::breaker_record(&c, &l, &key, true, 2000).unwrap();
    assert_eq!(m5::breakers(&c, 2000)[0]["state"], "closed");
}

#[test]
fn retention_prune_keeps_latest_and_audit() {
    let state = tmp("prune");
    let c = m4::open_db(&state).unwrap();
    for (run, when) in [("run-old", "2020-01-01T00:00:00Z"),
                        ("run-new", "2026-12-21T00:00:00Z")] {
        let opts = CollectOpts { run_id: run.into(), collected_at: when.into(),
            raw_opt_in: false };
        let e = collect_fixture("arista-eos",
            std::path::Path::new("fixtures/eos"), &opts).unwrap();
        m4::record_run(&c, "dev-1", &e, when).unwrap();
    }
    m4::create_job(&c, "job-old", "dev-1", "manual", "2020-01-01T00:00:00Z").unwrap();
    m4::update_job(&c, "job-old", "done", "run-old", "", "2020-01-01T00:00:00Z").unwrap();
    let now = m5::unix_from_iso("2026-12-21T00:00:00Z").unwrap();
    let dry = m5::prune(&c, 30, now, true).unwrap();
    assert_eq!(dry["runs_prunable"], 1);
    assert_eq!(m4::list_runs(&c).unwrap().len(), 2); // dry run deletes nothing
    let done = m5::prune(&c, 30, now, false).unwrap();
    assert_eq!(done["runs_deleted"], 1);
    assert_eq!(done["audit_pruned"], 0);
    let runs = m4::list_runs(&c).unwrap();
    assert_eq!(runs.len(), 1);
    assert_eq!(runs[0]["run_id"], "run-new"); // latest per device kept
    assert!(m4::get_observed(&c, "run-old").unwrap().is_none());
}

#[test]
fn backup_restore_verify_and_refuse_overwrite() {
    let state = tmp("backup");
    let c = m4::open_db(&state).unwrap();
    m4::upsert_device(&c, &json!({"id":"d1","transport":"fixture","site":"pune"}),
        "t").unwrap();
    drop(c);
    let out = state.join("bk.db");
    let b = m5::backup(&state, &out, 1000).unwrap();
    assert_eq!(b["sha256"].as_str().unwrap().len(), 64);
    assert!(m5::backup(&state, &out, 1000).is_err()); // no overwrite
    let v = m5::verify_backup(&out).unwrap();
    assert_eq!(v["integrity"], "ok");
    // tampered copy fails hash vs manifest
    let bad = state.join("bad.db");
    std::fs::copy(&out, &bad).unwrap();
    std::fs::copy(format!("{}.manifest.json", out.display()),
                  format!("{}.manifest.json", bad.display())).unwrap();
    let mut bytes = std::fs::read(&bad).unwrap();
    bytes[100] ^= 0xff;
    std::fs::write(&bad, bytes).unwrap();
    assert!(m5::verify_backup(&bad).is_err());
    // restore into fresh state, refuse overwrite without force
    let state2 = tmp("restore");
    let r = m5::restore(&state2, &out, false, 1001).unwrap();
    assert_eq!(r["integrity"], "ok");
    assert!(m5::restore(&state2, &out, false, 1002).is_err());
    let r2 = m5::restore(&state2, &out, true, 1003).unwrap();
    assert!(r2["previous_db_kept_aside"].as_str().is_some());
    let c2 = m4::open_db(&state2).unwrap();
    assert_eq!(m4::list_devices(&c2).unwrap()[0]["site"], "pune");
}

#[test]
fn crash_recovery_interrupts_running() {
    let state = tmp("recover");
    let c = m4::open_db(&state).unwrap();
    m4::create_job(&c, "job-run", "d1", "manual", "t").unwrap();
    m4::update_job(&c, "job-run", "running", "run-x", "", "t").unwrap();
    m4::create_job(&c, "job-done", "d1", "manual", "t").unwrap();
    m4::update_job(&c, "job-done", "done", "run-y", "", "t").unwrap();
    drop(c);
    std::fs::write(state.join(".run-x.tmp"), "partial").unwrap();
    let v = m5::recover(&state, "2026-12-21T00:00:00Z").unwrap();
    assert_eq!(v["interrupted_jobs"], json!(["job-run"]));
    assert_eq!(v["partial_tmp_removed"], 1);
    let c = m4::open_db(&state).unwrap();
    assert_eq!(m4::get_job(&c, "job-run").unwrap().unwrap()["status"], "interrupted");
    assert_eq!(m4::get_job(&c, "job-done").unwrap().unwrap()["status"], "done");
    assert!(load_finalized(&state, "run-x").is_err()); // never pullable
    // idempotent
    assert!(m5::recover(&state, "t").unwrap()["interrupted_jobs"]
        .as_array().unwrap().is_empty());
}

#[test]
fn metrics_and_settings_validation() {
    let state = tmp("metrics");
    let c = m4::open_db(&state).unwrap();
    assert!(m4::put_settings(&c, &json!({"queue_capacity": "0"})).is_err());
    assert!(m4::put_settings(&c, &json!({"max_concurrent_global": "9999"})).is_err());
    assert!(m4::put_settings(&c, &json!({"queue_capacity": "50",
        "max_concurrent_per_site": "2"})).is_ok());
    assert_eq!(m5::limits(&c).queue_capacity, 50);
    assert_eq!(m5::limits(&c).per_site, 2);
    let m = m5::metrics(&state, 1_800_000_000);
    assert_eq!(m["queue_depth"], 0);
    assert!(m["db_bytes"].as_u64().unwrap() > 0);
    assert!(m["ha"].as_str().unwrap().contains("no HA"));
    assert!(m5::metrics_prometheus(&state, 1_800_000_000)
        .contains("forgeharvest_queue_depth"));
    // iso roundtrip
    for ts in [0i64, 1_800_000_000, 1_767_225_600] {
        assert_eq!(m5::unix_from_iso(&m5::iso_from_unix(ts)), Some(ts));
    }
}

#[test]
fn bench_simulated_small_and_soak_cycles() {
    let state = tmp("bench");
    let o = m5::BenchOpts { devices: 50, cycles: 3, concurrency: 8,
        fake_ssh_ms: 1, fail_every: 10, sites: 5,
        adapter: "arista-eos".into(), dir: PathBuf::from("fixtures/eos"), run_prefix: "bench".into() };
    let r = m5::bench(&state, &o, "2026-12-21T00:00:00Z").unwrap();
    assert_eq!(r["total_attempted"], 150);
    assert_eq!(r["total_ok"], 135);
    assert_eq!(r["total_failed"], 15);
    assert_eq!(r["tier"], "fixture");
    assert!(r["simulated"].as_str().unwrap().contains("no real SSH"));
    assert_eq!(r["cycles_detail"].as_array().unwrap().len(), 3);
    assert!(r["db_bytes_after"].as_u64().unwrap() >= r["db_bytes_before"].as_u64().unwrap());
}
