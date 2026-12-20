//! M2 parser/identity tests over recorded-format text (fixture tier here;
//! lab tier is only stamped by the live SSH path, proven in e2e_m2.py).
use forgeharvest::m2::*;
use forgeharvest::*;
use std::collections::BTreeMap;
use std::path::PathBuf;

const EOS_VERSION: &str = "Drones DRN-7050X\nSerial number:       DRN7050X123\nSoftware image version: Drones EOS-flavour 1.0.0\n";
const IOS_VERSION: &str = "Drones IOS-XE Software, Version 1.0.0\nDrones iosxe-router-1 uptime is 1 hour\nProcessor board ID DRN9300123\n";

fn tmpdir(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("forgeharvest-m2-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

#[test]
fn identify_both_and_ambiguous_quarantine() {
    assert_eq!(identify(EOS_VERSION).unwrap(), "arista-eos");
    assert_eq!(identify(IOS_VERSION).unwrap(), "cisco-iosxe");
    assert!(identify("some unknown box\n").is_err());
    assert!(identify(&format!("{EOS_VERSION}{IOS_VERSION}")).is_err());
}

#[test]
fn parse_inventory_both() {
    let e = parse_inventory("arista-eos", EOS_VERSION, "Hostname: eos-1\nFQDN: eos-1\n", "").unwrap();
    assert_eq!(e.hostname, "eos-1");
    assert_eq!(e.serial.as_deref(), Some("DRN7050X123"));
    assert_eq!(e.model, "DRN-7050X");
    assert_eq!(e.version, "1.0.0");
    let i = parse_inventory("cisco-iosxe", IOS_VERSION, "", "PID: DRN-9300, VID: 1.0, SN: DRN9300123\n").unwrap();
    assert_eq!(i.hostname, "iosxe-router-1");
    assert_eq!(i.serial.as_deref(), Some("DRN9300123"));
    assert_eq!(i.version, "1.0.0");
    assert!(parse_inventory("arista-eos", "garbage\n", "", "").is_err());
}

#[test]
fn parse_interfaces_admin_oper_and_truncated() {
    let text = "Ethernet1 is up, line protocol is up (connected)\n  Description: \"uplink\"\n  Internet address is 10.0.0.1/30\n  Ethernet MTU 1500 bytes , BW 1000000 kbit\nEthernet2 is administratively down, line protocol is down (disabled)\n  Ethernet MTU 9000 bytes , BW 1000000 kbit\n";
    let (ifs, trunc, _) = parse_interfaces(text).unwrap();
    assert_eq!(ifs.len(), 2);
    assert!(!trunc);
    assert_eq!(ifs[0]["ips"][0]["address"], "10.0.0.1/30");
    assert_eq!(ifs[1]["admin_status"], "down");
    assert_eq!(ifs[1]["mtu_effective"], 9000);
    // truncated: last block has no MTU line
    let (_, trunc2, _) = parse_interfaces("Ethernet1 is up, line protocol is up\n  Internet address is 10.0.0.1/30\n").unwrap();
    assert!(trunc2);
    assert!(parse_interfaces("% Invalid input detected\n").is_err());
    assert!(parse_interfaces("no blocks here\n").is_err());
}

#[test]
fn vlans_unsupported_vs_observed() {
    assert!(parse_vlans("% Invalid input detected at '^' marker.\n")
        .unwrap_err().starts_with("unsupported"));
    let v = parse_vlans("VLAN Name Status Ports\n---- ---- ------ -----\n10 users active Et1\n").unwrap();
    assert_eq!(v[0]["id"], 10);
}

#[test]
fn neighbours_and_vrfs_both_flavours() {
    let eos = "Port      Neighbor Device ID             Neighbor Port ID           TTL\nEt1       iosxe-router-1                 GigabitEthernet1/0/1       120\n";
    let n = parse_neighbours("arista-eos", eos).unwrap();
    assert_eq!(n[0]["local_if"], "Ethernet1");
    assert_eq!(n[0]["remote_host"], "iosxe-router-1");
    let ios = "Device ID           Local Intf     Hold-time  Capability      Port ID\neos-router-1         GigabitEthernet1/0/1 120        R               Ethernet1\nTotal entries displayed: 1\n";
    let n = parse_neighbours("cisco-iosxe", ios).unwrap();
    assert_eq!(n[0]["remote_if"], "Ethernet1");
    let v = parse_vrfs("arista-eos", "VRF        RD\n----------- ----------\ndefault    -\nmgmt       65001:1\n").unwrap();
    assert_eq!(v.len(), 1);
    assert_eq!(v[0]["name"], "mgmt");
}

#[test]
fn collect_from_outputs_fixture_tier_and_sections() {
    let mut outputs: BTreeMap<String, Result<String, String>> = Default::default();
    outputs.insert("inventory".into(), Ok(EOS_VERSION.into()));
    outputs.insert("hostname".into(), Ok("Hostname: eos-1\n".into()));
    outputs.insert("inventory_hw".into(), Ok(String::new()));
    outputs.insert("interfaces".into(), Ok(
        "Ethernet1 is up, line protocol is up (connected)\n  Internet address is 10.0.0.1/30\n  Ethernet MTU 1500 bytes , BW 1 kbit\n".into()));
    outputs.insert("ips".into(), Ok(
        "Interface   IP Address  Status  Protocol   MTU    Owner\nEthernet1   10.0.0.1/30 up      up         1500   \n".into()));
    outputs.insert("vlans".into(), Ok("% Invalid input detected\n".into()));
    outputs.insert("vrfs".into(), Ok("VRF RD\n--- --\ndefault -\n".into()));
    outputs.insert("neighbours".into(), Ok(
        "Port Neighbor Device ID Neighbor Port ID TTL\nEt1 ios-1 GigabitEthernet1/0/1 120\n".into()));
    let opts = SshCollectOpts {
        run_id: "run-test".into(), collected_at: "2026-12-21T00:00:00Z".into(),
        tier: "fixture".into(), fingerprint: "SHA256:test".into(),
        identity_trust: "unverified-tofu".into(), provisional: true,
        cred_ref: "env:TEST".into(), mgmt_ip: "127.0.0.1".into(),
        jump: None, raw_opt_in: false,
    };
    let e = collect_from_outputs("arista-eos", &outputs, &opts).unwrap();
    assert_eq!(e["manifest"]["tier"], "fixture"); // parser tests never claim lab
    assert_eq!(e["devices"][0]["sections"]["vlans"]["state"], "unsupported");
    assert_eq!(e["devices"][0]["sections"]["interfaces"]["state"], "observed");
    assert_eq!(e["devices"][0]["neighbours"][0]["remote_host"], "ios-1");
    validate_export(&e, "api").unwrap();
}

#[test]
fn pin_tofu_change_quarantine_repin() {
    let state = tmpdir("pins");
    assert_eq!(check_pin(&state, "127.0.0.1:2222", "SHA256:aaa").unwrap(), "unverified-tofu");
    assert_eq!(check_pin(&state, "127.0.0.1:2222", "SHA256:aaa").unwrap(), "unverified-tofu");
    assert!(check_pin(&state, "127.0.0.1:2222", "SHA256:bbb").is_err());
    assert!(repin(&state, "127.0.0.1:2222", "SHA256:bbb", "", "").is_err());
    repin(&state, "127.0.0.1:2222", "SHA256:bbb", "admin-1", "lab rebuild").unwrap();
    assert_eq!(check_pin(&state, "127.0.0.1:2222", "SHA256:bbb").unwrap(), "pinned");
    assert!(audit_verify(&state).unwrap() >= 2);
}

#[test]
fn breaker_trips_and_resets() {
    let state = tmpdir("breaker");
    for _ in 0..3 {
        breaker_record_failure(&state, "env:X", "127.0.0.1:2222").unwrap();
    }
    assert!(breaker_open(&state, "env:X", "127.0.0.1:2222"));
    assert!(!breaker_open(&state, "env:Y", "127.0.0.1:2222")); // per-credential
    breaker_reset(&state, "env:X", "127.0.0.1:2222", "admin-1").unwrap();
    assert!(!breaker_open(&state, "env:X", "127.0.0.1:2222"));
}

#[test]
fn env_vault_fail_closed_and_write_rejection() {
    std::env::remove_var("FORGEHARVEST_TEST_MISSING_PW");
    assert!(env_lease("env:FORGEHARVEST_TEST_MISSING_PW", 0, 60).is_err());
    assert!(env_lease("vault:whatever", 0, 60).is_err());
    for bad in ["configure terminal", "show version | tee flash:x", "debug ip packet",
                "copy running-config startup-config", "show tech-support", "write memory"] {
        assert!(lint_command(bad).is_err(), "{bad}");
    }
    for good in ["show version", "terminal length 0", "show lldp neighbors"] {
        assert!(lint_command(good).is_ok(), "{good}");
    }
    // every catalogue command for both adapters lints clean
    lint_catalogue().unwrap();
    for a in catalogue().into_iter()
        .filter(|a| ["arista-eos", "cisco-iosxe"].contains(&a.id.as_str())) {
        assert!(a.transports.contains(&"ssh".to_string()));
        for p in PROFILES {
            assert!(!profile_commands(&a.id, p).is_empty(), "{} {p}", a.id);
        }
    }
}
