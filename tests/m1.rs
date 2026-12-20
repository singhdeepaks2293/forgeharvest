use forgeharvest::*;
use serde_json::json;
use std::path::{Path, PathBuf};

fn opts(run: &str) -> CollectOpts {
    CollectOpts { run_id: run.into(), collected_at: "2026-12-20T00:00:00Z".into(), raw_opt_in: false }
}
fn eos() -> serde_json::Value {
    collect_fixture("arista-eos", Path::new("fixtures/eos"), &opts("run-test")).unwrap()
}
fn tmpdir(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("forgeharvest-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}
fn copy_fixture(src: &str, dst: &Path) {
    for f in std::fs::read_dir(src).unwrap() {
        let f = f.unwrap();
        std::fs::copy(f.path(), dst.join(f.file_name())).unwrap();
    }
}

#[test]
fn eos_fixture_shape_and_tier() {
    let e = eos();
    assert_eq!(e["schema"], "observed/1");
    assert_eq!(e["manifest"]["tier"], "fixture");
    assert_eq!(e["manifest"]["raw_ref"], serde_json::Value::Null);
    let d = &e["devices"][0];
    assert_eq!(d["serial"], "SN001");
    assert_eq!(d["interfaces"][0]["name"], "GigabitEthernet1/0/1");
    assert_eq!(d["interfaces"][0]["raw_name"], "Gi1/0/1");
    assert_eq!(d["interfaces"][1]["oper_status"], "down");
    assert_eq!(d["interfaces"][1]["admin_status"], "up");
    assert_eq!(d["neighbours"][0]["protocol"], "lldp");
    validate_export(&e, "api").unwrap();
}

#[test]
fn iosxe_neighbours_supported_missing_fixture_failed() {
    let e = collect_fixture("cisco-iosxe", Path::new("fixtures/iosxe"), &opts("r2")).unwrap();
    assert_eq!(e["devices"][0]["sections"]["neighbours"]["state"], "failed");
    assert_eq!(e["devices"][0]["platform"], "IOS-XE");
}

#[test]
fn deterministic_and_tamper_detected() {
    let a = eos();
    let b = eos();
    assert_eq!(canonical(&a), canonical(&b));
    let mut tampered = a.clone();
    tampered["devices"][0]["hostname"] = json!("evil");
    assert!(validate_export(&tampered, "api").is_err());
}

#[test]
fn forged_tier_file_import_rejected() {
    let mut e = eos();
    e["manifest"]["tier"] = json!("device-verified");
    let h = export_hash(&e);
    e["manifest"]["canonical_hash"] = json!(h);
    assert!(validate_export(&e, "file").is_err(), "file cap must reject");
    assert!(validate_export(&e, "api").is_ok());
}

#[test]
fn secret_canary_never_in_export() {
    let e = eos();
    let text = canonical(&e);
    assert!(!text.contains("CANARY-SECRET-123"), "canary leaked: {text}");
    assert!(text.contains("[REDACTED]"));
    assert_eq!(e["manifest"]["redaction_report"]["redacted_fields"], 1);
}

#[test]
fn truncated_section_failed_not_empty_complete() {
    let d = tmpdir("trunc");
    copy_fixture("fixtures/eos", &d);
    std::fs::write(d.join("interfaces.txt"), "Interface Admin Oper MTU Mode VLANs VRF Description\nGi1/0/1 up up 1500 trunk 10 - x\n").unwrap();
    let e = collect_fixture("arista-eos", &d, &opts("r3")).unwrap();
    assert_eq!(e["devices"][0]["sections"]["interfaces"]["state"], "truncated");
    assert_eq!(e["devices"][0]["completeness"]["interfaces"], false);
}

#[test]
fn absent_serial_unknown_and_quarantine() {
    let d = tmpdir("noserial");
    copy_fixture("fixtures/eos", &d);
    let v = std::fs::read_to_string(d.join("version.txt")).unwrap().replace("Serial: SN001", "Serial:");
    std::fs::write(d.join("version.txt"), v).unwrap();
    let e = collect_fixture("arista-eos", &d, &opts("r4")).unwrap();
    assert_eq!(e["devices"][0]["serial"], serde_json::Value::Null);
    assert_eq!(e["devices"][0]["serial_observability"], "unknown");
    assert_eq!(e["devices"][0]["quarantined"], true);
}

#[test]
fn duplicate_serial_and_fingerprint_conflicts() {
    let mut e = eos();
    let dev = e["devices"][0].clone();
    e["devices"] = json!([dev.clone(), dev]);
    let h = export_hash(&e);
    e["manifest"]["canonical_hash"] = json!(h);
    assert!(validate_export(&e, "api").is_err());
    let a = json!({"serial":"S1","identity":{"fingerprint":"fp1"}});
    let b = json!({"serial":"S1","identity":{"fingerprint":"fp2"}});
    let c = json!({"serial":"S2","identity":{"fingerprint":"fp1"}});
    assert_eq!(identity_conflicts(&[a.clone(), b]).len(), 1);
    assert_eq!(identity_conflicts(&[a, c]).len(), 1);
}

#[test]
fn catalogue_lint_write_rejection() {
    lint_catalogue().unwrap();
    for bad in [
        "show run | redirect flash:x", "show x | tee y", "debug ip packet",
        "configure terminal", "copy run start", "show tech-support",
        "write memory", "show vlan | save file",
    ] {
        assert!(lint_command(bad).is_err(), "{bad} must reject");
    }
    assert!(catalogue().iter().all(|a| a.commands.iter().all(|c| c.profile != "config-backup")));
}

#[test]
fn adversarial_output_sandbox() {
    assert!(sanitize("<!DOCTYPE x [<!ENTITY e 'boom'>]>").is_err());
    let ansi = sanitize("\u{1b}[31mred\u{1b}[0m\u{7}").unwrap();
    assert_eq!(ansi, "red");
    assert!(sanitize(&"x".repeat(MAX_OUTPUT_BYTES + 1)).is_err());
    assert!(validate_override(&json!({"pattern":"(a+)+$"})).is_err());
    assert!(validate_override(&json!({"command":"show run"})).is_err());
    assert!(validate_override(&json!({"pattern":"^Gi.*$"})).is_ok());
}

#[test]
fn vault_fail_closed_lease_breaker() {
    let mut v = MockVault::new();
    let lease = v.lease("cred-ref-1", 1000, 60).unwrap();
    assert!(!lease.is_expired(1030));
    assert!(lease.is_expired(2000), "lease expiry = section failed upstream");
    assert!(!format!("{lease:?}").contains("mock-secret"));
    v.down = true;
    assert!(v.lease("cred-ref-1", 1000, 60).is_err());
    let mut v2 = MockVault::new();
    assert!(!v2.record_auth_failure("c1", "dev1"));
    assert!(!v2.record_auth_failure("c1", "dev1"));
    assert!(v2.record_auth_failure("c1", "dev1"), "breaker opens at threshold");
    assert!(v2.breaker_open("c1", "dev1"));
    assert!(!v2.breaker_open("c1", "dev2"), "per credential+device");
    v2.reset_breaker("c1", "dev1");
    assert!(!v2.breaker_open("c1", "dev1"));
}

#[test]
fn interrupted_run_not_pullable_and_audit_chain() {
    let d = tmpdir("state");
    mark_interrupted(&d, "run-dead").unwrap();
    assert!(load_finalized(&d, "run-dead").is_err());
    let e = eos();
    finalize_run(&d, &e).unwrap();
    assert!(load_finalized(&d, "run-test").is_ok());
    audit_append(&d, "admin", "test", "password CANARY-XYZ").unwrap();
    audit_append(&d, "admin", "test2", "ok").unwrap();
    assert_eq!(audit_verify(&d).unwrap(), 2);
    let log = std::fs::read_to_string(d.join("audit.jsonl")).unwrap();
    assert!(!log.contains("CANARY-XYZ"), "canary in audit log");
}

#[test]
fn canonical_jcs_like() {
    let v = json!({"b": 1, "a": [true, null, -0.0, 1.50]});
    assert_eq!(canonical(&v), "{\"a\":[true,null,0,1.5],\"b\":1}");
}
