//! M2: real EOS/IOS-XE CLI parsers (fail-closed), identify, pins, breaker,
//! env vault lease. Tier `lab` is stamped only by the SSH collect path in
//! main.rs after an actual drone session; parsers themselves are tier-neutral
//! and unit tests over recorded text stay fixture-tier.
use crate::*;
use serde_json::{json, Map, Value};
use std::collections::BTreeMap;
use std::path::Path;

pub const PROFILES: [&str; 6] = ["inventory", "interfaces", "ips", "vlans", "vrfs", "neighbours"];

/// Commands per adapter/profile. Static catalogue only; no device-derived
/// interpolation anywhere (plan §3). Session-init is separate.
pub fn profile_commands(adapter_id: &str, profile: &str) -> Vec<&'static str> {
    if matches!(adapter_id, "juniper-junos" | "fortinet-fortios") {
        return crate::m3::profile_commands(adapter_id, profile);
    }
    match (adapter_id, profile) {
        ("arista-eos", "inventory") => vec!["show version", "show hostname", "show inventory"],
        ("cisco-iosxe", "inventory") => vec!["show version", "show inventory"],
        (_, "interfaces") => vec!["show interfaces"],
        (_, "ips") => vec!["show ip interface brief"],
        ("arista-eos", "vlans") => vec!["show vlan"],
        ("cisco-iosxe", "vlans") => vec!["show vlan brief"],
        (_, "vrfs") => vec!["show vrf"],
        (_, "neighbours") => vec!["show lldp neighbors"],
        _ => vec![],
    }
}

/// Identify flavour from `show version` text. Ambiguous/neither = quarantine.
pub fn identify(version_text: &str) -> Result<&'static str, String> {
    let t = version_text;
    let eos = t.contains("Arista") || t.contains("EOS version") || t.contains("Drones EOS")
        || t.contains("Software image version");
    let ios = t.contains("IOS-XE") || t.contains("IOS Software")
        || t.contains("Processor board ID") || t.contains("Cisco IOS");
    match (eos, ios) {
        (true, false) => Ok("arista-eos"),
        (false, true) => Ok("cisco-iosxe"),
        (false, false) => crate::m3::identify_m3(t)
            .map_err(|_| "identify ambiguous: quarantine, never guessed".to_string()),
        _ => Err("identify ambiguous: quarantine, never guessed".into()),
    }
}

fn is_cli_error(t: &str) -> bool {
    t.lines().any(|l| {
        let l = l.trim();
        l.starts_with("% ") || l.starts_with("%Invalid") || l.contains("% Invalid")
            || l.contains("% Incomplete") || l.contains("Invalid input")
    })
}

#[derive(Default, Debug)]
pub struct Inventory {
    pub hostname: String,
    pub serial: Option<String>,
    pub model: String,
    pub version: String,
}

pub fn parse_inventory(adapter_id: &str, version: &str, hostname: &str, inventory: &str) -> Result<Inventory, String> {
    if is_cli_error(version) {
        return Err("inventory command rejected by device".into());
    }
    let mut inv = Inventory::default();
    if adapter_id == "arista-eos" {
        inv.serial = kv(version, "Serial number").filter(|s| !s.is_empty());
        inv.version = kv(version, "Software image version")
            .map(|v| v.split_whitespace().last().unwrap_or("").to_string())
            .unwrap_or_default();
        inv.hostname = kv(hostname, "Hostname").unwrap_or_default();
        // model: "Drones DRN-7050X" / "Arista DCS-7050..." first line, else inventory System line
        for line in version.lines().chain(inventory.lines()) {
            for tok in line.split_whitespace() {
                if tok.starts_with("DRN-") || tok.starts_with("DCS-") {
                    inv.model = tok.trim_matches(|c| c == ',' || c == '"').to_string();
                    break;
                }
            }
            if !inv.model.is_empty() { break; }
        }
    } else {
        inv.serial = version.lines().find_map(|l| {
            l.trim().strip_prefix("Processor board ID").map(|s| s.trim().to_string())
        }).filter(|s| !s.is_empty());
        if inv.serial.is_none() {
            inv.serial = inventory.split("SN:").nth(1)
                .map(|s| s.split_whitespace().next().unwrap_or("").trim_matches(',').to_string())
                .filter(|s| !s.is_empty());
        }
        inv.version = version.split("Version ").nth(1)
            .map(|s| s.split_whitespace().next().unwrap_or("").trim_matches(',').to_string())
            .unwrap_or_default();
        inv.hostname = version.lines().find_map(|l| {
            l.split(" uptime is ").next().filter(|_| l.contains(" uptime is "))
                .map(|s| s.split_whitespace().last().unwrap_or("").to_string())
        }).unwrap_or_default();
        for line in inventory.lines().chain(version.lines()) {
            for tok in line.split_whitespace() {
                let tok = tok.trim_matches(|c| c == ',' || c == '"');
                if tok.starts_with("DRN-") || tok.starts_with("ISR") || tok.starts_with("C9") {
                    inv.model = tok.to_string();
                    break;
                }
            }
            if !inv.model.is_empty() { break; }
        }
    }
    if inv.serial.is_none() && inv.model.is_empty() {
        return Err("inventory parse failed: no serial/model (fail-closed)".into());
    }
    Ok(inv)
}

/// Parse `show interfaces` blocks (EOS + IOS-XE shapes). Returns
/// (interfaces, truncated). A block without MTU line = truncated evidence.
pub fn parse_interfaces(text: &str) -> Result<(Vec<Value>, bool, usize), String> {
    if is_cli_error(text) {
        return Err("interfaces command rejected by device".into());
    }
    let mut out: Vec<Value> = Vec::new();
    let mut redactions = 0usize;
    let mut cur: Option<Value> = None;
    let mut cur_has_mtu = false;
    let mut truncated = false;
    let flush = |cur: &mut Option<Value>, has_mtu: bool, out: &mut Vec<Value>, truncated: &mut bool| {
        if let Some(v) = cur.take() {
            if !has_mtu { *truncated = true; }
            out.push(v);
        }
    };
    for line in text.lines() {
        let is_header = !line.starts_with([' ', '\t'])
            && line.contains(" is ")
            && line.contains("line protocol is");
        if is_header {
            flush(&mut cur, cur_has_mtu, &mut out, &mut truncated);
            cur_has_mtu = false;
            let name = line.split_whitespace().next().unwrap_or("").to_string();
            let admin = if line.contains("administratively down") { "down" } else { "up" };
            let oper = if line.contains("line protocol is up") { "up" } else { "down" };
            cur = Some(json!({
                "name": canonical_if_name(&name), "raw_name": name,
                "admin_status": admin, "oper_status": oper,
                "mtu_effective": 0, "mode": "unknown", "vlans": [],
                "vrf": "", "description": "", "ips": []
            }));
            continue;
        }
        if let Some(v) = cur.as_mut() {
            let l = line.trim();
            if let Some(d) = l.strip_prefix("Description:") {
                let (desc, n) = redact(d.trim().trim_matches('"'));
                redactions += n;
                v["description"] = json!(desc.trim());
            } else if let Some(rest) = l.strip_prefix("Internet address is ") {
                let addr = rest.split_whitespace().next().unwrap_or("");
                if addr.contains('/') {
                    v["ips"].as_array_mut().unwrap()
                        .push(json!({"address": addr, "kind": "static"}));
                }
            } else if l.contains("MTU ") && l.contains("bytes") {
                if let Some(m) = l.split("MTU ").nth(1)
                    .and_then(|s| s.split_whitespace().next())
                    .and_then(|s| s.parse::<i64>().ok()) {
                    if v["mtu_effective"].as_i64() == Some(0) {
                        v["mtu_effective"] = json!(m);
                    }
                    cur_has_mtu = true;
                }
            }
        }
    }
    flush(&mut cur, cur_has_mtu, &mut out, &mut truncated);
    if out.is_empty() {
        return Err("interfaces parse failed: no blocks (fail-closed)".into());
    }
    Ok((out, truncated, redactions))
}

/// Merge `show ip interface brief` addresses into interfaces.
pub fn merge_ips_brief(adapter_id: &str, text: &str, interfaces: &mut [Value]) -> Result<usize, String> {
    if is_cli_error(text) {
        return Err("ips command rejected by device".into());
    }
    let mut merged = 0usize;
    for line in text.lines() {
        let f: Vec<&str> = line.split_whitespace().collect();
        if f.len() < 2 || f[0] == "Interface" || f[0].starts_with('-') {
            continue;
        }
        let addr = f[1];
        if addr == "unassigned" || !addr.chars().next().map(|c| c.is_ascii_digit()).unwrap_or(false) {
            continue;
        }
        let canon = canonical_if_name(f[0]);
        // EOS brief abbreviates Ethernet1 -> Et1 in some tables; brief uses full names on drones
        let alt = if let Some(r) = f[0].strip_prefix("Et") { format!("Ethernet{r}") } else { canon.clone() };
        if let Some(iface) = interfaces.iter_mut()
            .find(|i| i["name"] == canon || i["name"] == alt || i["raw_name"] == f[0]) {
            let ips = iface["ips"].as_array_mut().unwrap();
            let base = addr.split('/').next().unwrap_or(addr);
            if !ips.iter().any(|ip| ip["address"].as_str()
                .map(|a| a.split('/').next() == Some(base)).unwrap_or(false)) {
                let kind = if adapter_id == "arista-eos" { "static" } else { "static" };
                ips.push(json!({"address": addr, "kind": kind}));
                merged += 1;
            }
        }
    }
    Ok(merged)
}

pub fn parse_vlans(text: &str) -> Result<Vec<Value>, String> {
    if is_cli_error(text) {
        return Err("unsupported: device rejected vlan command".into());
    }
    let mut out = Vec::new();
    for line in text.lines() {
        let f: Vec<&str> = line.split_whitespace().collect();
        if f.len() >= 2 {
            if let Ok(id) = f[0].parse::<i64>() {
                if (1..=4094).contains(&id) && f[1] != "Name" {
                    out.push(json!({"id": id, "name": f[1]}));
                }
            }
        }
    }
    if out.is_empty() && !text.contains("VLAN") {
        return Err("vlans parse failed: no table (fail-closed)".into());
    }
    Ok(out)
}

pub fn parse_vrfs(adapter_id: &str, text: &str) -> Result<Vec<Value>, String> {
    if is_cli_error(text) {
        return Err("vrfs command rejected by device".into());
    }
    let mut out = Vec::new();
    for line in text.lines() {
        let f: Vec<&str> = line.split_whitespace().collect();
        if f.is_empty() || f[0].starts_with('-') || f[0] == "VRF" || f[0] == "Name" {
            continue;
        }
        // EOS: "name RD" ; IOS-XE: "name RD ipv4 ifaces"
        if adapter_id == "cisco-iosxe" && f.len() < 3 {
            continue;
        }
        if f[0] == "default" {
            continue; // default VRF is not a documented VRF object
        }
        out.push(json!({"name": f[0]}));
    }
    Ok(out)
}

pub fn parse_neighbours(adapter_id: &str, text: &str) -> Result<Vec<Value>, String> {
    if is_cli_error(text) {
        return Err("unsupported: device rejected lldp command".into());
    }
    let mut out = Vec::new();
    for line in text.lines() {
        let f: Vec<&str> = line.split_whitespace().collect();
        if adapter_id == "arista-eos" {
            // Port NeighborDeviceID NeighborPortID TTL
            if f.len() >= 4 && f[3].parse::<i64>().is_ok() && f[0] != "Port" {
                let local = if let Some(r) = f[0].strip_prefix("Et") {
                    format!("Ethernet{r}")
                } else if let Some(r) = f[0].strip_prefix("Lo") {
                    format!("Loopback{r}")
                } else { canonical_if_name(f[0]) };
                out.push(json!({"local_if": local, "remote_host": f[1],
                    "remote_if": canonical_if_name(f[2]), "protocol": "lldp"}));
            }
        } else {
            // DeviceID LocalIntf Hold Capability PortID
            if f.len() >= 5 && f[2].parse::<i64>().is_ok() && f[0] != "Device" {
                out.push(json!({"local_if": canonical_if_name(f[1]), "remote_host": f[0],
                    "remote_if": canonical_if_name(f[4]), "protocol": "lldp"}));
            }
        }
    }
    if out.is_empty() && !text.contains("LLDP") && !text.contains("Capability") && !text.contains("Port") {
        return Err("neighbours parse failed: no table (fail-closed)".into());
    }
    Ok(out)
}

pub struct SshCollectOpts {
    pub run_id: String,
    pub collected_at: String,
    pub tier: String, // "lab" only from real SSH path; tests pass "fixture"
    pub fingerprint: String,
    pub identity_trust: String,
    pub provisional: bool,
    pub cred_ref: String,
    pub mgmt_ip: String,
    pub jump: Option<Value>,
    pub raw_opt_in: bool,
}

/// Build finalized export from command outputs: profile -> Result<text,error>.
/// Inventory profile text is the three commands joined with \n--cmd--\n markers
/// handled by caller passing separate keys: inventory, hostname, inventory_hw.
pub fn collect_from_outputs(
    adapter_id: &str,
    outputs: &BTreeMap<String, Result<String, String>>,
    opts: &SshCollectOpts,
) -> Result<Value, String> {
    lint_catalogue()?;
    let spec = adapter(adapter_id)?;
    let mut sections = Map::new();
    let mut completeness = Map::new();
    let mut redactions = 0usize;
    let set_section = |sections: &mut Map<String, Value>, completeness: &mut Map<String, Value>,
                           name: &str, state: &str| {
        sections.insert(name.into(), json!({"state": state, "collected_at": opts.collected_at}));
        completeness.insert(name.into(), json!(state == "observed"));
    };
    let get = |k: &str| outputs.get(k).cloned().unwrap_or_else(|| Err("not requested".into()));

    // inventory
    let inv = match get("inventory") {
        Ok(v) => {
            let host = get("hostname").unwrap_or_default();
            let hw = get("inventory_hw").unwrap_or_default();
            match parse_inventory(adapter_id, &sanitize(&v)?, &host, &hw) {
                Ok(i) => { set_section(&mut sections, &mut completeness, "inventory", "observed"); i }
                Err(_) => { set_section(&mut sections, &mut completeness, "inventory", "failed"); Inventory::default() }
            }
        }
        Err(_) => { set_section(&mut sections, &mut completeness, "inventory", "failed"); Inventory::default() }
    };

    // interfaces
    let (mut interfaces, if_trunc) = match get("interfaces") {
        Ok(t) => match sanitize(&t).and_then(|c| parse_interfaces(&c)) {
            Ok((ifs, trunc, n)) => {
                redactions += n;
                set_section(&mut sections, &mut completeness, "interfaces",
                    if trunc { "truncated" } else { "observed" });
                (ifs, trunc)
            }
            Err(_) => { set_section(&mut sections, &mut completeness, "interfaces", "failed"); (vec![], false) }
        },
        Err(e) if e == "not requested" => {
            set_section(&mut sections, &mut completeness, "interfaces", "unsupported"); (vec![], false)
        }
        Err(_) => { set_section(&mut sections, &mut completeness, "interfaces", "failed"); (vec![], false) }
    };
    let _ = if_trunc;

    // ips
    match get("ips") {
        Ok(t) => match sanitize(&t).and_then(|c| merge_ips_brief(adapter_id, &c, &mut interfaces)) {
            Ok(_) => set_section(&mut sections, &mut completeness, "ips", "observed"),
            Err(_) => set_section(&mut sections, &mut completeness, "ips", "failed"),
        },
        Err(e) if e == "not requested" =>
            set_section(&mut sections, &mut completeness, "ips", "unsupported"),
        Err(_) => set_section(&mut sections, &mut completeness, "ips", "failed"),
    }

    // vlans / vrfs / neighbours
    let mut vlans = Vec::new();
    match get("vlans") {
        Ok(t) => match sanitize(&t).and_then(|c| parse_vlans(&c)) {
            Ok(v) => { vlans = v; set_section(&mut sections, &mut completeness, "vlans", "observed"); }
            Err(e) if e.starts_with("unsupported") =>
                set_section(&mut sections, &mut completeness, "vlans", "unsupported"),
            Err(_) => set_section(&mut sections, &mut completeness, "vlans", "failed"),
        },
        Err(e) if e == "not requested" =>
            set_section(&mut sections, &mut completeness, "vlans", "unsupported"),
        Err(_) => set_section(&mut sections, &mut completeness, "vlans", "failed"),
    }
    let mut vrfs = Vec::new();
    match get("vrfs") {
        Ok(t) => match sanitize(&t).and_then(|c| parse_vrfs(adapter_id, &c)) {
            Ok(v) => { vrfs = v; set_section(&mut sections, &mut completeness, "vrfs", "observed"); }
            Err(_) => set_section(&mut sections, &mut completeness, "vrfs", "failed"),
        },
        Err(e) if e == "not requested" =>
            set_section(&mut sections, &mut completeness, "vrfs", "unsupported"),
        Err(_) => set_section(&mut sections, &mut completeness, "vrfs", "failed"),
    }
    let mut neighbours = Vec::new();
    match get("neighbours") {
        Ok(t) => match sanitize(&t).and_then(|c| parse_neighbours(adapter_id, &c)) {
            Ok(v) => { neighbours = v; set_section(&mut sections, &mut completeness, "neighbours", "observed"); }
            Err(e) if e.starts_with("unsupported") =>
                set_section(&mut sections, &mut completeness, "neighbours", "unsupported"),
            Err(_) => set_section(&mut sections, &mut completeness, "neighbours", "failed"),
        },
        Err(e) if e == "not requested" =>
            set_section(&mut sections, &mut completeness, "neighbours", "unsupported"),
        Err(_) => set_section(&mut sections, &mut completeness, "neighbours", "failed"),
    }

    let quarantined = inv.serial.is_none() || inv.hostname.is_empty();
    let device = json!({
        "serial": inv.serial,
        "serial_observability": if inv.serial.is_some() { "observed" } else { "unknown" },
        "hostname": inv.hostname,
        "mgmt_ip": opts.mgmt_ip,
        "vendor": spec.vendor,
        "model": inv.model,
        "platform": spec.os,
        "version": inv.version,
        "identity": {"transport": "ssh", "fingerprint": opts.fingerprint,
                     "identity_trust": opts.identity_trust, "provisional": opts.provisional},
        "quarantined": quarantined,
        "completeness": {
            "interfaces": completeness.get("interfaces").cloned().unwrap_or(json!(false)),
            "vlans": completeness.get("vlans").cloned().unwrap_or(json!(false)),
            "ips": completeness.get("ips").cloned().unwrap_or(json!(false))
        },
        "sections": Value::Object(sections),
        "interfaces": interfaces,
        "vlans": vlans,
        "vrfs": vrfs,
        "neighbours": neighbours,
        "evidence_only": {"arp": [], "mac": [], "routes": [], "evidence_only": true}
    });
    let mut export = json!({
        "schema": SCHEMA,
        "manifest": {
            "run_id": opts.run_id,
            "collected_at": opts.collected_at,
            "collector_version": VERSION,
            "adapter": spec.id,
            "adapter_version": spec.version,
            "parser_version": "ssh-v2",
            "transport": "ssh",
            "tier": opts.tier,
            "identity_trust": opts.identity_trust,
            "provisional": opts.provisional,
            "credential_ref": opts.cred_ref,
            "jump": opts.jump.clone().unwrap_or(Value::Null),
            "finalized": true,
            "raw_ref": if opts.raw_opt_in { json!(format!("raw://{}/{}", opts.run_id, sha256_hex(opts.run_id.as_bytes()))) } else { Value::Null },
            "redaction_report": {"redacted_fields": redactions},
            "device_account_scope": "unknown-broader-than-readonly-possible",
            "canonical_hash": ""
        },
        "devices": [device]
    });
    let hash = export_hash(&export);
    export["manifest"]["canonical_hash"] = json!(hash);
    Ok(export)
}

// ---------- Pins + breaker (persisted in state dir) ----------
fn load_json_map(path: &Path) -> Map<String, Value> {
    std::fs::read_to_string(path).ok()
        .and_then(|t| serde_json::from_str::<Value>(&t).ok())
        .and_then(|v| v.as_object().cloned())
        .unwrap_or_default()
}
fn save_json_map(path: &Path, map: &Map<String, Value>) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    }
    let tmp = path.with_extension("tmp");
    std::fs::write(&tmp, canonical(&Value::Object(map.clone()))).map_err(|e| e.to_string())?;
    std::fs::rename(&tmp, path).map_err(|e| e.to_string())
}

/// Check/record host-key pin. Returns identity_trust.
/// First seen = unverified-tofu recorded; match = stored trust;
/// mismatch = Err quarantine (never auto-accept).
pub fn check_pin(state: &Path, endpoint: &str, fingerprint: &str) -> Result<String, String> {
    let path = state.join("pins.json");
    let mut pins = load_json_map(&path);
    if let Some(existing) = pins.get(endpoint) {
        if existing["fingerprint"].as_str() == Some(fingerprint) {
            return Ok(existing["trust"].as_str().unwrap_or("unverified-tofu").to_string());
        }
        let _ = audit_append(state, "collector", "fingerprint-quarantine", endpoint);
        return Err(format!(
            "host-key fingerprint changed for {endpoint}: quarantine, re-pin needs named user + reason"));
    }
    pins.insert(endpoint.into(), json!({"fingerprint": fingerprint, "trust": "unverified-tofu"}));
    save_json_map(&path, &pins)?;
    let _ = audit_append(state, "collector", "fingerprint-tofu", endpoint);
    Ok("unverified-tofu".into())
}

pub fn repin(state: &Path, endpoint: &str, fingerprint: &str, actor: &str, reason: &str) -> Result<(), String> {
    if actor.is_empty() || reason.is_empty() {
        return Err("re-pin needs named user + reason".into());
    }
    let path = state.join("pins.json");
    let mut pins = load_json_map(&path);
    pins.insert(endpoint.into(), json!({"fingerprint": fingerprint, "trust": "pinned",
        "repinned_by": actor, "reason": reason}));
    save_json_map(&path, &pins)?;
    audit_append(state, actor, "repin", &format!("{endpoint} {reason}"))?;
    Ok(())
}

pub fn breaker_key(cred_ref: &str, endpoint: &str) -> String {
    format!("{cred_ref}@{endpoint}")
}
pub fn breaker_open(state: &Path, cred_ref: &str, endpoint: &str) -> bool {
    load_json_map(&state.join("breaker.json"))
        .get(&breaker_key(cred_ref, endpoint))
        .and_then(|v| v.as_u64()).unwrap_or(0) >= 3
}
pub fn breaker_record_failure(state: &Path, cred_ref: &str, endpoint: &str) -> Result<bool, String> {
    let path = state.join("breaker.json");
    let mut map = load_json_map(&path);
    let key = breaker_key(cred_ref, endpoint);
    let n = map.get(&key).and_then(|v| v.as_u64()).unwrap_or(0) + 1;
    map.insert(key, json!(n));
    save_json_map(&path, &map)?;
    let open = n >= 3;
    if open {
        let _ = audit_append(state, "collector", "breaker-open", &format!("{cred_ref}@{endpoint}"));
    }
    Ok(open)
}
pub fn breaker_record_success(state: &Path, cred_ref: &str, endpoint: &str) -> Result<(), String> {
    let path = state.join("breaker.json");
    let mut map = load_json_map(&path);
    map.remove(&breaker_key(cred_ref, endpoint));
    save_json_map(&path, &map)
}
pub fn breaker_reset(state: &Path, cred_ref: &str, endpoint: &str, actor: &str) -> Result<(), String> {
    if actor.is_empty() {
        return Err("breaker reset needs named user".into());
    }
    breaker_record_success(state, cred_ref, endpoint)?;
    audit_append(state, actor, "breaker-reset", &format!("{cred_ref}@{endpoint}"))?;
    Ok(())
}

/// Env vault: cred_ref `env:VAR_NAME`, value is the device password.
/// Missing/empty = vault-down fail-closed. Lease expires after ttl.
pub fn env_lease(cred_ref: &str, now_unix: i64, ttl_secs: i64) -> Result<Lease, String> {
    let var = cred_ref.strip_prefix("env:")
        .ok_or_else(|| format!("unsupported credential ref {cred_ref} (env:VAR only in M2)"))?;
    if var.is_empty() || !var.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
        return Err("invalid env credential ref".into());
    }
    let secret = std::env::var(var)
        .map_err(|_| "vault unavailable: credential env ref not set, fail closed".to_string())?;
    if secret.is_empty() {
        return Err("vault unavailable: credential empty, fail closed".into());
    }
    // Lease fields are crate-visible via constructor in lib (MockVault path);
    // build through a helper to keep secret out of Debug/logs.
    Ok(crate::lease_from_secret(cred_ref.to_string(), secret, now_unix + ttl_secs))
}
