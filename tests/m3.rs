//! M3 tests: vendor parsers/identify, SNMP BER/SET-reject/v3 model,
//! override tier demotion, capability matrix, structured eAPI.
use forgeharvest::m3::*;
use forgeharvest::snmp::*;
use forgeharvest::*;
use serde_json::json;
use std::path::PathBuf;

fn opts() -> CollectOpts {
    CollectOpts { run_id: "run-m3-test".into(), collected_at: "2026-12-21T00:00:00Z".into(), raw_opt_in: false }
}
fn fixture(adapter: &str, dir: &str) -> serde_json::Value {
    let p = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("fixtures").join(dir);
    collect_vendor_fixture(adapter, &p, &opts(), None).unwrap()
}

#[test]
fn all_six_fixture_adapters_collect() {
    for (a, d, host) in [
        ("cisco-nxos", "nxos", "nx-pune-01"),
        ("juniper-junos", "junos", "jun-pune-01"),
        ("nokia-sros", "sros", "sros-pune-01"),
        ("nokia-srlinux", "srlinux", "srl-pune-01"),
        ("fortinet-fortios", "fortios", "fgt-pune-01"),
        ("paloalto-panos", "panos", "pan-pune-01"),
    ] {
        let e = fixture(a, d);
        assert_eq!(e["manifest"]["tier"], "fixture", "{a}");
        assert_eq!(e["devices"][0]["hostname"], host, "{a}");
        assert!(e["devices"][0]["serial"].is_string(), "{a}");
        assert!(!e["devices"][0]["interfaces"].as_array().unwrap().is_empty(), "{a}");
        validate_export(&e, "file").unwrap();
    }
}

#[test]
fn unsupported_distinct_from_failed() {
    let e = fixture("fortinet-fortios", "fortios");
    assert_eq!(e["devices"][0]["sections"]["vlans"]["state"], "unsupported");
    assert_eq!(e["devices"][0]["sections"]["interfaces"]["state"], "observed");
    // fortios 0.0.0.0 ip is unassigned, never an observed IP
    let e2 = parse_fortios_interfaces(
        "name: port3 mode: static ip: 0.0.0.0 0.0.0.0 status: up mtu: 1500 role: dmz\n").unwrap();
    assert!(e2[0]["ips"].as_array().unwrap().is_empty());
}

#[test]
fn identify_m3_and_ambiguous() {
    assert_eq!(identify_m3("Cisco Nexus NX-OS").unwrap(), "cisco-nxos");
    assert_eq!(identify_m3("Junos: 22.4").unwrap(), "juniper-junos");
    assert_eq!(identify_m3("FortiGate-100F").unwrap(), "fortinet-fortios");
    assert!(identify_m3("unknown box").is_err());
    assert!(identify_m3("Junos FortiGate").is_err());
}

#[test]
fn canary_redacted_in_nxos_fixture() {
    let e = fixture("cisco-nxos", "nxos");
    assert!(!canonical(&e).contains("CANARY-SECRET-123"));
    assert!(e["manifest"]["redaction_report"]["redacted_fields"].as_u64().unwrap() >= 1);
}

#[test]
fn truncated_and_write_rejected() {
    let dir = std::env::temp_dir().join(format!("fh-m3-trunc-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    for f in ["version.txt", "interfaces.txt", "ips.txt", "vlans.txt", "neighbours.txt"] {
        std::fs::copy(PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("fixtures/nxos").join(f),
                      dir.join(f)).unwrap();
    }
    std::fs::write(dir.join("interfaces.txt"), "Eth1/1 up up 1500 trunk 10 - x\n").unwrap();
    let e = collect_vendor_fixture("cisco-nxos", &dir, &opts(), None).unwrap();
    assert_eq!(e["devices"][0]["sections"]["interfaces"]["state"], "truncated");
    assert!(lint_command("show vlan | save flash:x").is_err());
    assert!(lint_command("configure terminal").is_err());
    assert!(lint_command("set cli screen-length 0").is_ok());
    assert!(lint_command("info from state interface").is_ok());
    assert!(lint_command("get system status").is_ok());
}

#[test]
fn override_parse_only_and_tier_demotion() {
    let bad = json!({"name": "x", "version": "1", "command": "show evil"});
    assert!(validate_override(&bad).is_err());
    let good = json!({"name": "nxos-if-override", "version": "2",
                      "author": "admin", "reason": "lab parser fix", "pattern": "^Eth"});
    validate_override(&good).unwrap();
    // lab-tier build with override demotes to fixture
    let mut outputs = std::collections::BTreeMap::new();
    outputs.insert("inventory".into(), Ok(
        "Hostname: jun-1\nModel: mx204\nJunos: 22.4\n".to_string()));
    outputs.insert("inventory_extra".into(), Ok("Chassis JN999 MX204\n".to_string()));
    outputs.insert("interfaces".into(), Ok(
        "Interface Admin Link Proto Local Remote\nge-0/0/0 up up\n".to_string()));
    let e = build_export("juniper-junos", &outputs, &M3Opts {
        run_id: "r".into(), collected_at: "2026-12-21T00:00:00Z".into(),
        tier: "lab".into(), transport: "ssh".into(), fingerprint: "SHA256:x".into(),
        identity_trust: "pinned".into(), provisional: false, cred_ref: "env:X".into(),
        mgmt_ip: "127.0.0.1".into(), parser_override: Some(good),
    }).unwrap();
    assert_eq!(e["manifest"]["tier"], "fixture");
    assert_eq!(e["manifest"]["parser_override"]["tier_demoted"], true);
    assert_eq!(e["manifest"]["parser_override"]["tier_before"], "lab");
}

#[test]
fn snmp_ber_roundtrip_and_set_rejected() {
    assert!(snmp_set_rejected().is_err());
    let enc = oid_encode("1.3.6.1.2.1.1.5.0").unwrap();
    assert_eq!(oid_decode(&enc[2..]), "1.3.6.1.2.1.1.5.0");
    assert!(oid_encode("bad").is_err());
    // hand-built v2c response: sysName.0 = "sw1"
    fn tlv(tag: u8, body: &[u8]) -> Vec<u8> {
        let mut o = vec![tag, body.len() as u8]; o.extend_from_slice(body); o
    }
    let vb = tlv(0x30, &[oid_encode("1.3.6.1.2.1.1.5.0").unwrap(),
                         tlv(0x04, b"sw1")].concat());
    let pdu = tlv(0xa2, &[tlv(0x02, &[1]), tlv(0x02, &[0]), tlv(0x02, &[0]),
                          tlv(0x30, &vb)].concat());
    let msg = tlv(0x30, &[tlv(0x02, &[1]), tlv(0x04, b"public"), pdu].concat());
    let vbs = parse_response(&msg).unwrap();
    assert_eq!(vbs[0].oid, "1.3.6.1.2.1.1.5.0");
    assert_eq!(vbs[0].value.as_str(), "sw1");
    assert!(parse_response(&[0x30, 0x03, 0x02, 0x01]).is_err());
}

#[test]
fn snmp_v3_model_validation() {
    let ok = V3Model { user: "harvest".into(), auth_proto: "SHA-256".into(),
        priv_proto: "AES-128".into(), auth_ref: "env:A".into(), priv_ref: "vault:b".into() };
    ok.validate().unwrap();
    let mut bad = ok.clone(); bad.priv_proto = "none".into();
    assert!(bad.validate().is_err()); // authNoPriv not accepted
    let mut bad2 = ok.clone(); bad2.auth_ref = "plaintext".into();
    assert!(bad2.validate().is_err());
}

#[test]
fn capability_matrix_covers_catalogue() {
    let m = capability_matrix();
    let adapters = m["adapters"].as_array().unwrap();
    assert_eq!(adapters.len(), catalogue().len());
    assert_eq!(adapters.len(), 8);
    for a in adapters {
        assert!(["fixture", "lab"].contains(&a["tier"].as_str().unwrap()));
    }
    assert_eq!(m["snmp"]["set"], "rejected");
    lint_catalogue().unwrap();
}

#[test]
fn eapi_structured_fixture() {
    let p = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("fixtures/eapi");
    let e = collect_eapi_fixture(&p, &opts()).unwrap();
    assert_eq!(e["manifest"]["transport"], "rest");
    assert_eq!(e["manifest"]["tier"], "fixture");
    assert_eq!(e["devices"][0]["serial"], "SN001");
    validate_export(&e, "file").unwrap();
}

#[test]
fn junos_fortios_drone_format_parsers() {
    // recorded drone shapes (M3 probe 2026-12-21)
    let inv = parse_inventory("juniper-junos",
        "Hostname: drone-jun\nModel: drn-jun\nDrones OS Base boot [1.0R1]\n",
        "Chassis DRN-JUN-000001 Drones DRN-JUN\n").unwrap();
    assert_eq!(inv.serial.as_deref(), Some("DRN-JUN-000001"));
    let ifs = parse_junos_interfaces(
        "Interface Admin Link Proto Local Remote\nge-0/0/0 up down\nge-0/0/0.0 up down inet 10.0.0.1/31\nlo0 up up\n").unwrap();
    assert_eq!(ifs[0]["ips"][0]["address"], "10.0.0.1/31");
    let finv = parse_inventory("fortinet-fortios",
        "Version: DRN-FGT v7.4.1,build2463 (GA.F)\nSerial-Number: DRN-FGT-000001\nHostname: DRN-FGT\n", "").unwrap();
    assert_eq!(finv.version, "7.4.1");
    assert_eq!(finv.serial.as_deref(), Some("DRN-FGT-000001"));
    assert!(parse_neighbours_m3("syntax error, expecting <command>\n").is_err());
}
