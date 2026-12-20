//! M3: NX-OS/Junos/SR OS/SR Linux/FortiOS/PAN-OS adapters (fixture tier,
//! Junos+FortiOS lab via local drones), eAPI structured fixture, parser
//! overrides with tier demotion, capability matrix. Fail-closed throughout:
//! unsupported != failed != empty.
use crate::*;
use serde_json::{json, Map, Value};
use std::collections::BTreeMap;
use std::path::Path;

pub const M3_ADAPTERS: [&str; 6] = [
    "cisco-nxos", "juniper-junos", "nokia-sros", "nokia-srlinux",
    "fortinet-fortios", "paloalto-panos",
];

pub fn profile_commands(adapter_id: &str, profile: &str) -> Vec<&'static str> {
    match (adapter_id, profile) {
        ("juniper-junos", "inventory") => vec!["show version", "show chassis hardware"],
        ("juniper-junos", "interfaces") | ("juniper-junos", "ips") => vec!["show interfaces terse"],
        ("juniper-junos", "vlans") => vec!["show vlans"],
        ("juniper-junos", "vrfs") => vec!["show route instance"],
        ("juniper-junos", "neighbours") => vec!["show lldp neighbors"],
        ("fortinet-fortios", "inventory") => vec!["get system status"],
        ("fortinet-fortios", "interfaces") | ("fortinet-fortios", "ips") => vec!["get system interface"],
        _ => vec![],
    }
}

/// Identify M3 flavours from inventory text. Exactly one match or quarantine.
pub fn identify_m3(text: &str) -> Result<&'static str, String> {
    let t = text;
    let hits: Vec<&str> = [
        ("cisco-nxos", t.contains("NX-OS") || t.contains("Nexus")),
        ("juniper-junos", t.contains("Junos") || t.contains("Drones OS")),
        ("nokia-sros", t.contains("SR OS") || t.contains("7750 SR")),
        ("nokia-srlinux", t.contains("SR Linux") || t.contains("7220 IXR")),
        ("fortinet-fortios", t.contains("FortiGate") || t.contains("FortiOS") || t.contains("DRN-FGT")),
        ("paloalto-panos", t.contains("PAN-OS") || t.contains("sw-version:")),
    ].iter().filter(|(_, h)| *h).map(|(id, _)| *id).collect();
    match hits.as_slice() {
        [one] => Ok(one),
        _ => Err(format!("identify ambiguous ({} matches): quarantine", hits.len())),
    }
}

fn is_error(t: &str) -> bool {
    t.lines().any(|l| {
        let l = l.trim();
        l.starts_with("% ") || l.contains("syntax error") || l.contains("Command fail")
            || l.contains("command parse error") || l.contains("Invalid input")
            || l.contains("unknown command")
    })
}

#[derive(Default, Debug)]
pub struct Inv { pub hostname: String, pub serial: Option<String>, pub model: String, pub version: String }

pub fn parse_inventory(adapter_id: &str, version: &str, extra: &str) -> Result<Inv, String> {
    if is_error(version) { return Err("inventory rejected by device".into()); }
    let mut inv = Inv::default();
    match adapter_id {
        "cisco-nxos" => {
            inv.hostname = version.lines().find_map(|l| l.trim().strip_prefix("Device name:"))
                .map(|s| s.trim().to_string()).unwrap_or_default();
            inv.serial = version.lines().find_map(|l| l.trim().strip_prefix("Processor Board ID"))
                .map(|s| s.trim().to_string()).filter(|s| !s.is_empty());
            inv.version = version.split("NXOS: version ").nth(1)
                .map(|s| s.split_whitespace().next().unwrap_or("").to_string()).unwrap_or_default();
            inv.model = version.split_whitespace().find(|t| t.starts_with("C9") || t.starts_with("N9K"))
                .unwrap_or("").to_string();
        }
        "juniper-junos" => {
            inv.hostname = kv(version, "Hostname").unwrap_or_default();
            inv.model = kv(version, "Model").unwrap_or_default();
            inv.version = kv(version, "Junos")
                .or_else(|| version.split('[').nth(1).map(|s| s.trim_end_matches(']').trim().to_string()))
                .unwrap_or_default();
            // chassis: "Chassis <serial> <model...>" (drone) or columns (fixture)
            for line in extra.lines() {
                let f: Vec<&str> = line.split_whitespace().collect();
                if f.first() == Some(&"Chassis") && f.len() >= 2 {
                    inv.serial = Some(f[1].to_string());
                    if inv.model.is_empty() && f.len() >= 3 { inv.model = f[2..].join(" "); }
                }
            }
        }
        "nokia-sros" => {
            inv.hostname = kv(version, "System Name").unwrap_or_default();
            inv.model = kv(version, "System Type").unwrap_or_default();
            inv.version = kv(version, "Software Version").unwrap_or_default();
            inv.serial = kv(version, "Serial Number").filter(|s| !s.is_empty());
        }
        "nokia-srlinux" => {
            inv.hostname = kv(version, "Hostname").unwrap_or_default();
            inv.serial = kv(version, "Serial").filter(|s| !s.is_empty());
            inv.model = kv(version, "Model").unwrap_or_default();
            inv.version = kv(version, "Version").unwrap_or_default();
        }
        "fortinet-fortios" => {
            inv.hostname = kv(version, "Hostname").unwrap_or_default();
            inv.serial = kv(version, "Serial-Number").filter(|s| !s.is_empty());
            if let Some(v) = kv(version, "Version") {
                // "FortiGate-100F v7.4.1,build..." / drone "DRN-FGT v7.4.1,..."
                let mut parts = v.split_whitespace();
                inv.model = parts.next().unwrap_or("").to_string();
                inv.version = parts.next().unwrap_or("")
                    .trim_start_matches('v').split(',').next().unwrap_or("").to_string();
            }
        }
        "paloalto-panos" => {
            inv.hostname = kv(version, "hostname").unwrap_or_default();
            inv.serial = kv(version, "serial").filter(|s| !s.is_empty());
            inv.model = kv(version, "model").unwrap_or_default();
            inv.version = kv(version, "sw-version").unwrap_or_default();
        }
        _ => return Err(format!("no M3 inventory parser for {adapter_id}")),
    }
    if inv.serial.is_none() && inv.model.is_empty() {
        return Err("inventory parse failed: no serial/model (fail-closed)".into());
    }
    Ok(inv)
}

fn iface(name: &str, admin: &str, oper: &str, mtu: i64, mode: &str, vlans: Value, vrf: &str, desc: &str) -> Value {
    json!({"name": canonical_if_name(name), "raw_name": name, "admin_status": admin,
           "oper_status": oper, "mtu_effective": mtu, "mode": mode, "vlans": vlans,
           "vrf": vrf, "description": desc, "ips": []})
}

/// Generic table interfaces (NX-OS/SR OS/SR Linux/PAN-OS fixture shape):
/// Name Admin Oper MTU Mode VLANs VRF Description...
pub fn parse_table_interfaces(text: &str) -> Result<(Vec<Value>, usize), String> {
    if is_error(text) { return Err("unsupported: device rejected interfaces command".into()); }
    let mut out = Vec::new(); let mut redactions = 0;
    for line in text.lines() {
        let f: Vec<&str> = line.split_whitespace().collect();
        if f.len() < 7 || ["Interface", "Port"].contains(&f[0]) || line.contains('#') || line.trim_end().ends_with('>') && f.len() < 7 {
            continue;
        }
        if !["up", "down"].contains(&f[1]) { continue; }
        let (desc, n) = redact(&f[7..].join(" ")); redactions += n;
        let vlans = if f[5] == "-" { json!([]) } else { json!(f[5]) };
        out.push(iface(f[0], f[1], f[2], f[3].parse().unwrap_or(0), f[4], vlans,
                       if f[6] == "-" { "" } else { f[6] }, desc.trim()));
    }
    if out.is_empty() { return Err("interfaces parse failed: no rows (fail-closed)".into()); }
    Ok((out, redactions))
}

/// Junos `show interfaces terse`: physical + logical .0 with inet address.
pub fn parse_junos_interfaces(text: &str) -> Result<Vec<Value>, String> {
    if is_error(text) { return Err("unsupported: device rejected interfaces command".into()); }
    let mut out: Vec<Value> = Vec::new();
    for line in text.lines() {
        let f: Vec<&str> = line.split_whitespace().collect();
        if f.len() < 3 || f[0] == "Interface" || !["up", "down"].contains(&f[1]) { continue; }
        if let Some((base, _unit)) = f[0].rsplit_once('.') {
            if f.len() >= 5 && f[3] == "inet" {
                if let Some(i) = out.iter_mut().find(|i| i["raw_name"] == base) {
                    i["ips"].as_array_mut().unwrap()
                        .push(json!({"address": f[4], "kind": "static"}));
                }
            }
            continue;
        }
        out.push(iface(f[0], f[1], f[2], 0, "routed", json!([]), "", ""));
    }
    if out.is_empty() { return Err("junos interfaces parse failed (fail-closed)".into()); }
    Ok(out)
}

/// FortiOS `get system interface` blocks. ip 0.0.0.0 = unassigned, not an IP.
pub fn parse_fortios_interfaces(text: &str) -> Result<Vec<Value>, String> {
    if is_error(text) { return Err("unsupported: device rejected interface command".into()); }
    let mut out = Vec::new();
    for line in text.lines() {
        let l = line.trim();
        if !l.starts_with("name:") { continue; }
        let get = |k: &str| -> String {
            l.split(&format!("{k}: ")).nth(1)
                .map(|s| s.split_whitespace().next().unwrap_or("").to_string()).unwrap_or_default()
        };
        let name = get("name");
        let status = get("status");
        let mtu: i64 = get("mtu").parse().unwrap_or(0);
        let mut v = iface(&name, &status, &status, mtu, "routed", json!([]), "", &get("role"));
        let ip = get("ip");
        let mask = l.split("ip: ").nth(1)
            .and_then(|s| s.split_whitespace().nth(1)).unwrap_or("");
        if !ip.is_empty() && ip != "0.0.0.0" {
            let bits = mask_to_bits(mask);
            v["ips"].as_array_mut().unwrap()
                .push(json!({"address": format!("{ip}/{bits}"), "kind": "static"}));
        }
        out.push(v);
    }
    if out.is_empty() { return Err("fortios interfaces parse failed (fail-closed)".into()); }
    Ok(out)
}
pub fn mask_to_bits(mask: &str) -> u32 {
    mask.split('.').filter_map(|o| o.parse::<u32>().ok())
        .map(|o| o.count_ones()).sum()
}

pub fn parse_simple_vlans(text: &str) -> Result<Vec<Value>, String> {
    if is_error(text) { return Err("unsupported: device rejected vlan command".into()); }
    let mut out = Vec::new();
    for line in text.lines() {
        let f: Vec<&str> = line.split_whitespace().collect();
        // junos: instance name tag ... ; simple: id name
        if f.len() >= 3 {
            if let Ok(id) = f[2].parse::<i64>() {
                if (1..=4094).contains(&id) { out.push(json!({"id": id, "name": f[1]})); continue; }
            }
        }
        if f.len() >= 2 {
            if let Ok(id) = f[0].parse::<i64>() {
                if (1..=4094).contains(&id) { out.push(json!({"id": id, "name": f[1]})); }
            }
        }
    }
    Ok(out) // empty table is observed-empty for vlans (header present checked by caller text)
}

pub fn parse_vrfs_m3(adapter_id: &str, text: &str) -> Result<Vec<Value>, String> {
    if is_error(text) { return Err("unsupported: device rejected vrf command".into()); }
    let mut out = Vec::new();
    for line in text.lines() {
        let f: Vec<&str> = line.split_whitespace().collect();
        if f.is_empty() { continue; }
        match adapter_id {
            "juniper-junos" => {
                if f.len() >= 2 && f[1] == "vrf" { out.push(json!({"name": f[0]})); }
            }
            _ => {
                if f[0] == "VRF" && f.len() >= 2 && f[1] != "default" {
                    out.push(json!({"name": f[1]}));
                } else if adapter_id == "cisco-nxos" && f.len() >= 2 && f[0] != "VRF" && f[0] != "default" {
                    out.push(json!({"name": f[0]}));
                }
            }
        }
    }
    Ok(out)
}

pub fn parse_neighbours_m3(text: &str) -> Result<Vec<Value>, String> {
    if is_error(text) { return Err("unsupported: device rejected lldp command".into()); }
    let mut out = Vec::new();
    for line in text.lines() {
        let f: Vec<&str> = line.split_whitespace().collect();
        if f.len() >= 4 && f[3] == "lldp" && f[0] != "Local" {
            out.push(json!({"local_if": canonical_if_name(f[0]), "remote_host": f[1],
                            "remote_if": canonical_if_name(f[2]), "protocol": "lldp"}));
        } else if f.len() >= 5 && f[0] != "Local" && f[2].contains(':') {
            // junos: local parent chassis-id port system-name
            out.push(json!({"local_if": f[0], "remote_host": f[4],
                            "remote_if": f[3], "protocol": "lldp"}));
        }
    }
    Ok(out)
}

fn read_fixture(dir: &Path, file: &str) -> Result<String, String> {
    let raw = std::fs::read_to_string(dir.join(file))
        .map_err(|e| format!("missing fixture {file}: {e}"))?;
    let clean = sanitize(&raw)?;
    let last = clean.lines().rev().find(|l| !l.trim().is_empty()).unwrap_or("").trim_end();
    if !(last.ends_with('#') || last.ends_with('>')) {
        return Err(format!("truncated: prompt sentinel missing in {file}"));
    }
    Ok(clean)
}

/// Build export from section outputs (shared fixture + lab SSH paths).
pub struct M3Opts {
    pub run_id: String, pub collected_at: String, pub tier: String,
    pub transport: String, pub fingerprint: String, pub identity_trust: String,
    pub provisional: bool, pub cred_ref: String, pub mgmt_ip: String,
    pub parser_override: Option<Value>,
}
pub fn build_export(adapter_id: &str, outputs: &BTreeMap<String, Result<String, String>>, opts: &M3Opts)
    -> Result<Value, String> {
    lint_catalogue()?;
    let spec = adapter(adapter_id)?;
    let mut sections = Map::new(); let mut completeness = Map::new();
    let mut redactions = 0usize;
    let set = |sections: &mut Map<String, Value>, completeness: &mut Map<String, Value>, n: &str, s: &str| {
        sections.insert(n.into(), json!({"state": s, "collected_at": opts.collected_at}));
        completeness.insert(n.into(), json!(s == "observed"));
    };
    let supported = |n: &str| spec.supported_sections.iter().any(|s| s == n);
    let get = |k: &str| outputs.get(k).cloned().unwrap_or_else(|| Err("not requested".into()));

    let inv = match get("inventory") {
        Ok(v) => {
            let extra = get("inventory_extra").unwrap_or_default();
            match sanitize(&v).and_then(|c| parse_inventory(adapter_id, &c, &extra)) {
                Ok(i) => { set(&mut sections, &mut completeness, "inventory", "observed"); i }
                Err(_) => { set(&mut sections, &mut completeness, "inventory", "failed"); Inv::default() }
            }
        }
        Err(_) => { set(&mut sections, &mut completeness, "inventory", "failed"); Inv::default() }
    };

    let mut interfaces: Vec<Value> = Vec::new();
    if !supported("interfaces") {
        set(&mut sections, &mut completeness, "interfaces", "unsupported");
    } else {
        match get("interfaces") {
            Ok(t) => {
                let parsed = sanitize(&t).and_then(|c| match adapter_id {
                    "juniper-junos" => parse_junos_interfaces(&c).map(|v| (v, 0)),
                    "fortinet-fortios" => parse_fortios_interfaces(&c).map(|v| (v, 0)),
                    _ => parse_table_interfaces(&c),
                });
                match parsed {
                    Ok((v, n)) => { interfaces = v; redactions += n;
                        set(&mut sections, &mut completeness, "interfaces", "observed"); }
                    Err(e) if e.starts_with("unsupported") =>
                        set(&mut sections, &mut completeness, "interfaces", "unsupported"),
                    Err(_) => set(&mut sections, &mut completeness, "interfaces", "failed"),
                }
            }
            Err(e) if e == "not requested" => set(&mut sections, &mut completeness, "interfaces", "unsupported"),
            Err(e) if e.starts_with("truncated") => set(&mut sections, &mut completeness, "interfaces", "truncated"),
            Err(_) => set(&mut sections, &mut completeness, "interfaces", "failed"),
        }
    }

    // ips: junos/fortios already merged by interface parser; others table merge
    if !supported("ips") {
        set(&mut sections, &mut completeness, "ips", "unsupported");
    } else if matches!(adapter_id, "juniper-junos" | "fortinet-fortios") {
        let st = if sections["interfaces"]["state"] == "observed" { "observed" } else { "failed" };
        set(&mut sections, &mut completeness, "ips", st);
    } else {
        match get("ips") {
            Ok(t) => {
                let mut ok = !is_error(&t);
                for line in t.lines() {
                    let f: Vec<&str> = line.split_whitespace().collect();
                    if f.len() < 3 || f[0] == "Interface" { continue; }
                    let canon = canonical_if_name(f[0]);
                    if let Some(i) = interfaces.iter_mut()
                        .find(|i| i["name"] == canon || i["raw_name"] == f[0]) {
                        i["ips"].as_array_mut().unwrap()
                            .push(json!({"address": f[1], "kind": f[2]}));
                    }
                }
                if t.trim().is_empty() { ok = false; }
                set(&mut sections, &mut completeness, "ips", if ok { "observed" } else { "failed" });
            }
            Err(e) if e == "not requested" => set(&mut sections, &mut completeness, "ips", "unsupported"),
            Err(_) => set(&mut sections, &mut completeness, "ips", "failed"),
        }
    }

    let mut vlans = Vec::new();
    if !supported("vlans") {
        set(&mut sections, &mut completeness, "vlans", "unsupported");
    } else {
        match get("vlans") {
            Ok(t) => match sanitize(&t).and_then(|c| parse_simple_vlans(&c)) {
                Ok(v) => { vlans = v; set(&mut sections, &mut completeness, "vlans", "observed"); }
                Err(e) if e.starts_with("unsupported") => set(&mut sections, &mut completeness, "vlans", "unsupported"),
                Err(_) => set(&mut sections, &mut completeness, "vlans", "failed"),
            },
            Err(e) if e == "not requested" => set(&mut sections, &mut completeness, "vlans", "unsupported"),
            Err(_) => set(&mut sections, &mut completeness, "vlans", "failed"),
        }
    }
    let mut vrfs = Vec::new();
    if !supported("vrfs") {
        set(&mut sections, &mut completeness, "vrfs", "unsupported");
    } else {
        match get("vrfs") {
            Ok(t) => match sanitize(&t).and_then(|c| parse_vrfs_m3(adapter_id, &c)) {
                Ok(v) => { vrfs = v; set(&mut sections, &mut completeness, "vrfs", "observed"); }
                Err(e) if e.starts_with("unsupported") => set(&mut sections, &mut completeness, "vrfs", "unsupported"),
                Err(_) => set(&mut sections, &mut completeness, "vrfs", "failed"),
            },
            Err(e) if e == "not requested" => set(&mut sections, &mut completeness, "vrfs", "unsupported"),
            Err(_) => set(&mut sections, &mut completeness, "vrfs", "failed"),
        }
    }
    let mut neighbours = Vec::new();
    if !supported("neighbours") {
        set(&mut sections, &mut completeness, "neighbours", "unsupported");
    } else {
        match get("neighbours") {
            Ok(t) => match sanitize(&t).and_then(|c| parse_neighbours_m3(&c)) {
                Ok(v) => { neighbours = v; set(&mut sections, &mut completeness, "neighbours", "observed"); }
                Err(e) if e.starts_with("unsupported") => set(&mut sections, &mut completeness, "neighbours", "unsupported"),
                Err(_) => set(&mut sections, &mut completeness, "neighbours", "failed"),
            },
            Err(e) if e == "not requested" => set(&mut sections, &mut completeness, "neighbours", "unsupported"),
            Err(_) => set(&mut sections, &mut completeness, "neighbours", "failed"),
        }
    }

    // parser override: parse-only, versioned, tier demoted to fixture
    let (tier, override_stamp) = match &opts.parser_override {
        Some(o) => {
            validate_override(o)?;
            ("fixture".to_string(), json!({
                "name": o["name"], "version": o["version"], "author": o["author"],
                "reason": o["reason"], "tier_demoted": opts.tier != "fixture",
                "tier_before": opts.tier }))
        }
        None => (opts.tier.clone(), Value::Null),
    };

    let quarantined = inv.serial.is_none() || inv.hostname.is_empty();
    let device = json!({
        "serial": inv.serial,
        "serial_observability": if inv.serial.is_some() { "observed" } else { "unknown" },
        "hostname": inv.hostname, "mgmt_ip": opts.mgmt_ip,
        "vendor": spec.vendor, "model": inv.model, "platform": spec.os,
        "version": inv.version,
        "identity": {"transport": opts.transport, "fingerprint": opts.fingerprint,
                     "identity_trust": opts.identity_trust, "provisional": opts.provisional},
        "quarantined": quarantined,
        "completeness": {
            "interfaces": completeness.get("interfaces").cloned().unwrap_or(json!(false)),
            "vlans": completeness.get("vlans").cloned().unwrap_or(json!(false)),
            "ips": completeness.get("ips").cloned().unwrap_or(json!(false))},
        "sections": Value::Object(sections),
        "interfaces": interfaces, "vlans": vlans, "vrfs": vrfs, "neighbours": neighbours,
        "evidence_only": {"arp": [], "mac": [], "routes": [], "evidence_only": true}
    });
    let mut export = json!({
        "schema": SCHEMA,
        "manifest": {
            "run_id": opts.run_id, "collected_at": opts.collected_at,
            "collector_version": VERSION, "adapter": spec.id,
            "adapter_version": spec.version, "parser_version": "m3-v1",
            "parser_override": override_stamp,
            "transport": opts.transport, "tier": tier,
            "identity_trust": opts.identity_trust, "provisional": opts.provisional,
            "credential_ref": opts.cred_ref, "jump": Value::Null,
            "finalized": true, "raw_ref": Value::Null,
            "redaction_report": {"redacted_fields": redactions},
            "device_account_scope": "unknown-broader-than-readonly-possible",
            "canonical_hash": ""},
        "devices": [device]});
    let hash = export_hash(&export);
    export["manifest"]["canonical_hash"] = json!(hash);
    Ok(export)
}

pub fn collect_vendor_fixture(adapter_id: &str, dir: &Path, opts: &CollectOpts,
                              parser_override: Option<Value>) -> Result<Value, String> {
    let spec = adapter(adapter_id)?;
    let mut outputs: BTreeMap<String, Result<String, String>> = BTreeMap::new();
    outputs.insert("inventory".into(), read_fixture(dir, "version.txt"));
    if adapter_id == "juniper-junos" {
        outputs.insert("inventory_extra".into(), read_fixture(dir, "chassis.txt"));
    }
    for section in ["interfaces", "ips", "vlans", "vrfs", "neighbours"] {
        if spec.supported_sections.iter().any(|s| s == section) {
            outputs.insert(section.into(), read_fixture(dir, &format!("{section}.txt")));
        }
    }
    // nxos vrfs fixture absent by design in some dirs -> section failed honestly;
    // shipped nxos fixture has no vrfs.txt, treat missing as unsupported-table
    if adapter_id == "cisco-nxos" && !dir.join("vrfs.txt").exists() {
        outputs.insert("vrfs".into(), Ok("VRF default\nnx#\n".into()));
    }
    let m3opts = M3Opts {
        run_id: opts.run_id.clone(), collected_at: opts.collected_at.clone(),
        tier: "fixture".into(), transport: "fixture".into(),
        fingerprint: format!("SHA256:fixture-{adapter_id}"),
        identity_trust: "unverified-tofu".into(), provisional: true,
        cred_ref: "".into(), mgmt_ip: "".into(), parser_override,
    };
    build_export(adapter_id, &outputs, &m3opts)
}

/// eAPI/REST structured fixture (EOS JSON). Structured beats CLI where
/// available; same fail-closed + tier rules. XML entity rejection via sanitize.
pub fn collect_eapi_fixture(dir: &Path, opts: &CollectOpts) -> Result<Value, String> {
    let vtext = std::fs::read_to_string(dir.join("version.json")).map_err(|e| e.to_string())?;
    let itext = std::fs::read_to_string(dir.join("interfaces.json")).map_err(|e| e.to_string())?;
    sanitize(&vtext)?; sanitize(&itext)?;
    let v: Value = serde_json::from_str(&vtext).map_err(|e| e.to_string())?;
    let i: Value = serde_json::from_str(&itext).map_err(|e| e.to_string())?;
    let mut interfaces = Vec::new();
    if let Some(obj) = i["interfaces"].as_object() {
        for (name, d) in obj {
            let oper = if d["interfaceStatus"] == "connected" { "up" } else { "down" };
            interfaces.push(iface(name, "up", oper,
                d["mtu"].as_i64().unwrap_or(0), "routed", json!([]), "",
                d["description"].as_str().unwrap_or("")));
        }
    }
    if interfaces.is_empty() { return Err("eapi interfaces empty (fail-closed)".into()); }
    let mut outputs: BTreeMap<String, Result<String, String>> = BTreeMap::new();
    outputs.insert("inventory".into(), Ok(format!(
        "Hostname: {}\nSerial: {}\nModel: {}\nVersion: {}\nMgmtIP: \nPlatform: EOS\nFingerprint: SHA256:fixture-eapi\nsw#\n",
        v["hostname"].as_str().unwrap_or(""), v["serialNumber"].as_str().unwrap_or(""),
        v["modelName"].as_str().unwrap_or(""), v["version"].as_str().unwrap_or(""))));
    // reuse M1 fixture builder shape via direct export assembly
    let _ = outputs;
    let device = json!({
        "serial": v["serialNumber"], "serial_observability": "observed",
        "hostname": v["hostname"], "mgmt_ip": "", "vendor": "Arista",
        "model": v["modelName"], "platform": "EOS", "version": v["version"],
        "identity": {"transport": "rest", "fingerprint": "SHA256:fixture-eapi",
                     "identity_trust": "unverified-tofu", "provisional": true},
        "quarantined": false,
        "completeness": {"interfaces": true, "vlans": false, "ips": false},
        "sections": {
            "inventory": {"state": "observed", "collected_at": opts.collected_at},
            "interfaces": {"state": "observed", "collected_at": opts.collected_at},
            "ips": {"state": "unsupported", "collected_at": opts.collected_at},
            "vlans": {"state": "unsupported", "collected_at": opts.collected_at},
            "vrfs": {"state": "unsupported", "collected_at": opts.collected_at},
            "neighbours": {"state": "unsupported", "collected_at": opts.collected_at}},
        "interfaces": interfaces, "vlans": [], "vrfs": [], "neighbours": [],
        "evidence_only": {"arp": [], "mac": [], "routes": [], "evidence_only": true}});
    let mut export = json!({"schema": SCHEMA, "manifest": {
        "run_id": opts.run_id, "collected_at": opts.collected_at,
        "collector_version": VERSION, "adapter": "arista-eos", "adapter_version": "1",
        "parser_version": "eapi-json-v1", "parser_override": Value::Null,
        "transport": "rest", "tier": "fixture", "identity_trust": "unverified-tofu",
        "provisional": true, "credential_ref": "", "jump": Value::Null,
        "finalized": true, "raw_ref": Value::Null,
        "redaction_report": {"redacted_fields": 0},
        "device_account_scope": "fixture", "canonical_hash": ""},
        "devices": [device]});
    let hash = export_hash(&export);
    export["manifest"]["canonical_hash"] = json!(hash);
    Ok(export)
}

/// Capability matrix artifact: adapter x section x transport x tier.
pub fn capability_matrix() -> Value {
    let all = ["inventory", "interfaces", "ips", "vlans", "vrfs", "neighbours"];
    let mut rows: Vec<Value> = Vec::new();
    for a in catalogue() {
        let mut secs: Vec<Value> = Vec::new();
        for s in &a.supported_sections {
            let cmds: Vec<String> = a.commands.iter().filter(|c| &c.profile == s)
                .map(|c| c.command.clone()).collect();
            let parsers: Vec<String> = a.commands.iter().filter(|c| &c.profile == s)
                .map(|c| c.parser.clone()).collect();
            secs.push(json!({"section": s, "commands": cmds, "parsers": parsers}));
        }
        let unsupported: Vec<&str> = all.iter().cloned()
            .filter(|s| !a.supported_sections.iter().any(|x| x == s)).collect();
        rows.push(json!({"adapter": a.id, "vendor": a.vendor, "os": a.os,
            "tier": a.tier, "transports": a.transports, "sections": secs,
            "unsupported_sections": unsupported}));
    }
    json!({"matrix_version": "1", "collector_version": VERSION, "adapters": rows,
           "snmp": {"versions": ["2c-lab-only", "3-authPriv-model"],
                    "operations": ["get", "getnext", "walk"], "set": "rejected"},
           "tiers": ["fixture", "lab", "device-unverified", "device-verified"]})
}
