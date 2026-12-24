//! ForgeHarvest: observed/1 schema, fixture + SSH lab adapters, deterministic
//! export, vault/breaker, adversarial-output sandbox, identity quarantine.
//! M1 tier=fixture; M2 tier=lab only for actual drone SSH collection.
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

pub const SCHEMA: &str = "observed/1";
pub const VERSION: &str = "0.6.0";
pub mod forgereplica;
pub mod host_guard;
pub mod m2;
pub mod m3;
pub mod m4;
pub mod m5;
pub mod m6;
pub mod snmp;
pub mod ssh;
pub const MAX_OUTPUT_BYTES: usize = 1_000_000;
pub const MAX_OUTPUT_LINES: usize = 50_000;

pub fn sha256_hex(bytes: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(bytes);
    hex::encode(h.finalize())
}

/// JCS-like (RFC 8785 subset) canonical JSON: sorted keys, no whitespace,
/// integers exact, floats shortest round-trip, -0 normalised to 0.
pub fn canonical(v: &Value) -> String {
    match v {
        Value::Null => "null".into(),
        Value::Bool(b) => b.to_string(),
        Value::Number(n) => {
            if let Some(i) = n.as_i64() {
                i.to_string()
            } else if let Some(u) = n.as_u64() {
                u.to_string()
            } else {
                let f = n.as_f64().unwrap_or(0.0);
                if f == 0.0 {
                    "0".into()
                } else if f.fract() == 0.0 && f.abs() < 1e15 {
                    format!("{}", f as i64)
                } else {
                    let s = format!("{f:.15}");
                    s.trim_end_matches('0').trim_end_matches('.').to_string()
                }
            }
        }
        Value::String(s) => serde_json::to_string(s).unwrap(),
        Value::Array(a) => format!(
            "[{}]",
            a.iter().map(canonical).collect::<Vec<_>>().join(",")
        ),
        Value::Object(o) => {
            let mut keys: Vec<&String> = o.keys().collect();
            keys.sort();
            format!(
                "{{{}}}",
                keys.iter()
                    .map(|k| format!(
                        "{}:{}",
                        serde_json::to_string(k).unwrap(),
                        canonical(&o[*k])
                    ))
                    .collect::<Vec<_>>()
                    .join(",")
            )
        }
    }
}
pub fn hash_value(v: &Value) -> String {
    sha256_hex(canonical(v).as_bytes())
}

/// Redact secret-looking values. Returns (text, count). Field allowlist is
/// primary; this is secondary defence before storage/export/log.
pub fn redact(input: &str) -> (String, usize) {
    let keys = [
        "password", "passwd", "secret", "community", "psk", "api-key", "apikey", "token",
    ];
    let mut count = 0usize;
    let mut out = String::new();
    for line in input.lines() {
        let lower = line.to_lowercase();
        let mut replaced = line.to_string();
        for k in keys {
            if let Some(pos) = lower.find(k) {
                let rest = &line[pos + k.len()..];
                let rest_trim = rest.trim_start_matches([' ', ':', '=', '\t']);
                if !rest_trim.is_empty() && !rest_trim.starts_with("[REDACTED]") {
                    let prefix_len = line.len() - rest_trim.len();
                    // redact only the first token after the key, keep trailing words
                    let tok_end = rest_trim.find(char::is_whitespace).unwrap_or(rest_trim.len());
                    replaced = format!(
                        "{}[REDACTED]{}",
                        &line[..prefix_len],
                        &rest_trim[tok_end..]
                    );
                    count += 1;
                    break;
                }
            }
        }
        out.push_str(&replaced);
        out.push('\n');
    }
    if !input.ends_with('\n') && out.ends_with('\n') {
        out.pop();
    }
    (out, count)
}

/// Adversarial device-output sandbox: size/line caps, ANSI/control stripping,
/// XML entity-expansion rejection. Deadline checked by caller per section.
pub fn sanitize(raw: &str) -> Result<String, String> {
    if raw.len() > MAX_OUTPUT_BYTES {
        return Err(format!("output exceeds {MAX_OUTPUT_BYTES} byte cap"));
    }
    if raw.lines().count() > MAX_OUTPUT_LINES {
        return Err("output exceeds line cap".into());
    }
    let lower = raw.to_lowercase();
    if lower.contains("<!entity") || lower.contains("<!doctype") {
        return Err("xml entity/doctype rejected".into());
    }
    let mut out = String::with_capacity(raw.len());
    let mut chars = raw.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\u{1b}' {
            // skip CSI sequence ESC [ ... final byte
            if chars.peek() == Some(&'[') {
                chars.next();
                for n in chars.by_ref() {
                    if ('\u{40}'..='\u{7e}').contains(&n) {
                        break;
                    }
                }
            }
            continue;
        }
        if c == '\n' || c == '\t' || !c.is_control() {
            out.push(c);
        }
    }
    Ok(out)
}

/// Parser overrides are parse-layer only: no command/transport keys, pattern
/// length-capped, nested-quantifier (ReDoS shape) rejected.
pub fn validate_override(v: &Value) -> Result<(), String> {
    let o = v.as_object().ok_or("override must be object")?;
    for bad in ["command", "commands", "transport", "session_init", "profile"] {
        if o.contains_key(bad) {
            return Err(format!("override may not set {bad}: parse-layer only"));
        }
    }
    if let Some(p) = o.get("pattern").and_then(|x| x.as_str()) {
        if p.len() > 512 {
            return Err("override pattern too long".into());
        }
        for shape in ["+)+", "*)*", "+)*", "*)+", "++)", "**"] {
            if p.contains(shape) {
                return Err("override pattern rejected: nested quantifier".into());
            }
        }
    }
    Ok(())
}

// ---------- Catalogue ----------
#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct CommandSpec {
    pub profile: String,
    pub command: String,
    pub parser: String,
    pub cost: String,        // normal | heavy
    pub sensitivity: String, // normal | sensitive
    pub privilege: bool,
}
#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct AdapterSpec {
    pub id: String,
    pub vendor: String,
    pub os: String,
    pub version: String,
    pub tier: String,
    pub transports: Vec<String>,
    pub session_init: Vec<String>,
    pub supported_sections: Vec<String>,
    pub commands: Vec<CommandSpec>,
}
fn cmd(p: &str, c: &str, parser: &str) -> CommandSpec {
    CommandSpec {
        profile: p.into(),
        command: c.into(),
        parser: parser.into(),
        cost: "normal".into(),
        sensitivity: "normal".into(),
        privilege: false,
    }
}
pub fn catalogue() -> Vec<AdapterSpec> {
    let sections = |_n: bool| {
        vec![
            "inventory".into(),
            "interfaces".into(),
            "ips".into(),
            "vlans".into(),
            "vrfs".into(),
            "neighbours".into(),
        ]
    };
    vec![
        AdapterSpec {
            id: "arista-eos".into(),
            vendor: "Arista".into(),
            os: "EOS".into(),
            version: "1".into(),
            tier: "lab".into(),
            transports: vec!["fixture".into(), "ssh".into()],
            session_init: vec!["terminal length 0".into()],
            supported_sections: sections(true),
            commands: vec![
                cmd("inventory", "show version", "eos_version_v1"),
                cmd("interfaces", "show interfaces", "eos_interfaces_v2"),
                cmd("ips", "show ip interface brief", "eos_ips_v1"),
                cmd("vlans", "show vlan", "eos_vlans_v2"),
                cmd("vrfs", "show vrf", "eos_vrfs_v2"),
                cmd("neighbours", "show lldp neighbors", "eos_neighbours_v2"),
            ],
        },
        AdapterSpec {
            id: "cisco-iosxe".into(),
            vendor: "Cisco".into(),
            os: "IOS-XE".into(),
            version: "1".into(),
            tier: "lab".into(),
            transports: vec!["fixture".into(), "ssh".into()],
            session_init: vec!["terminal length 0".into()],
            supported_sections: sections(false),
            commands: vec![
                cmd("inventory", "show version", "iosxe_version_v1"),
                cmd("interfaces", "show interfaces", "iosxe_interfaces_v2"),
                cmd("ips", "show ip interface brief", "iosxe_ips_v1"),
                cmd("vlans", "show vlan brief", "iosxe_vlans_v2"),
                cmd("vrfs", "show vrf", "iosxe_vrfs_v2"),
                cmd("neighbours", "show lldp neighbors", "iosxe_neighbours_v2"),
            ],
        },
        AdapterSpec {
            id: "cisco-nxos".into(), vendor: "Cisco".into(), os: "NX-OS".into(),
            version: "1".into(), tier: "fixture".into(),
            transports: vec!["fixture".into(), "snmp".into()],
            session_init: vec!["terminal length 0".into()],
            supported_sections: sections(true),
            commands: vec![
                cmd("inventory", "show version", "nxos_version_v1"),
                cmd("interfaces", "show interface brief", "nxos_interfaces_v1"),
                cmd("ips", "show ip interface brief", "nxos_ips_v1"),
                cmd("vlans", "show vlan brief", "nxos_vlans_v1"),
                cmd("vrfs", "show vrf", "nxos_vrfs_v1"),
                cmd("neighbours", "show lldp neighbors", "nxos_neighbours_v1"),
            ],
        },
        AdapterSpec {
            id: "juniper-junos".into(), vendor: "Juniper".into(), os: "Junos".into(),
            version: "1".into(), tier: "lab".into(),
            transports: vec!["fixture".into(), "ssh".into(), "snmp".into()],
            session_init: vec!["set cli screen-length 0".into()],
            supported_sections: sections(true),
            commands: vec![
                cmd("inventory", "show version", "junos_version_v1"),
                cmd("inventory", "show chassis hardware", "junos_chassis_v1"),
                cmd("interfaces", "show interfaces terse", "junos_interfaces_v1"),
                cmd("ips", "show interfaces terse", "junos_ips_v1"),
                cmd("vlans", "show vlans", "junos_vlans_v1"),
                cmd("vrfs", "show route instance", "junos_vrfs_v1"),
                cmd("neighbours", "show lldp neighbors", "junos_neighbours_v1"),
            ],
        },
        AdapterSpec {
            id: "nokia-sros".into(), vendor: "Nokia".into(), os: "SR OS".into(),
            version: "1".into(), tier: "fixture".into(),
            transports: vec!["fixture".into(), "snmp".into()],
            session_init: vec![],
            supported_sections: vec!["inventory".into(),"interfaces".into(),"ips".into(),"vrfs".into()],
            commands: vec![
                cmd("inventory", "show system information", "sros_system_v1"),
                cmd("interfaces", "show port", "sros_port_v1"),
                cmd("ips", "show router interface", "sros_ips_v1"),
                cmd("vrfs", "show router route-table", "sros_vrfs_v1"),
            ],
        },
        AdapterSpec {
            id: "nokia-srlinux".into(), vendor: "Nokia".into(), os: "SR Linux".into(),
            version: "1".into(), tier: "fixture".into(),
            transports: vec!["fixture".into()],
            session_init: vec![],
            supported_sections: vec!["inventory".into(),"interfaces".into(),"ips".into(),"vrfs".into(),"neighbours".into()],
            commands: vec![
                cmd("inventory", "info from state platform information", "srl_platform_v1"),
                cmd("interfaces", "info from state interface", "srl_interfaces_v1"),
                cmd("ips", "info from state network-instance", "srl_ips_v1"),
                cmd("vrfs", "info from state network-instance", "srl_vrfs_v1"),
                cmd("neighbours", "info from state system lldp neighbor", "srl_neighbours_v1"),
            ],
        },
        AdapterSpec {
            id: "fortinet-fortios".into(), vendor: "Fortinet".into(), os: "FortiOS".into(),
            version: "1".into(), tier: "lab".into(),
            transports: vec!["fixture".into(), "ssh".into(), "snmp".into()],
            session_init: vec![],
            supported_sections: vec!["inventory".into(),"interfaces".into(),"ips".into()],
            commands: vec![
                cmd("inventory", "get system status", "fortios_status_v1"),
                cmd("interfaces", "get system interface", "fortios_interfaces_v1"),
                cmd("ips", "get system interface", "fortios_ips_v1"),
            ],
        },
        AdapterSpec {
            id: "paloalto-panos".into(), vendor: "Palo Alto".into(), os: "PAN-OS".into(),
            version: "1".into(), tier: "fixture".into(),
            transports: vec!["fixture".into(), "snmp".into(), "rest".into()],
            session_init: vec!["set cli pager off".into()],
            supported_sections: vec!["inventory".into(),"interfaces".into(),"ips".into(),"vrfs".into()],
            commands: vec![
                cmd("inventory", "show system info", "panos_info_v1"),
                cmd("interfaces", "show interface all", "panos_interfaces_v1"),
                cmd("ips", "show interface all", "panos_ips_v1"),
                cmd("vrfs", "show virtual-router", "panos_vrfs_v1"),
            ],
        },
    ]
}
pub fn adapter(id: &str) -> Result<AdapterSpec, String> {
    catalogue()
        .into_iter()
        .find(|a| a.id == id)
        .ok_or_else(|| format!("unknown adapter {id}"))
}

/// Catalogue lint: write paths, pipe-writes, debug, config-backup banned v1.
pub fn lint_command(command: &str) -> Result<(), String> {
    let c = command.to_lowercase();
    if c == "set cli screen-length 0" || c == "set cli pager off" {
        return Ok(()); // catalogued session-init exceptions (paging), plan v2.1
    }
    for bad in [
        "| redirect", "| append", "| tee", "| save", "copy ", "write", "save",
        "debug", "configure", "config terminal", "erase", "reload", "delete",
        "tech-support", "set ", "edit-config", "snmp set",
    ] {
        if c.contains(bad) {
            return Err(format!("command rejected by read-only lint: {command}"));
        }
    }
    if !(c.starts_with("show ") || c.starts_with("get ") || c.starts_with("terminal ")
        || c.starts_with("info from state ")) {
        return Err(format!("command not in show/get allowlist: {command}"));
    }
    Ok(())
}
pub fn lint_catalogue() -> Result<(), String> {
    for a in catalogue() {
        for c in &a.commands {
            lint_command(&c.command)?;
            if c.profile == "config-backup" {
                return Err("config-backup profile banned in v1 (D7)".into());
            }
        }
        for s in &a.session_init {
            lint_command(s)?;
        }
    }
    Ok(())
}

// ---------- Fixture parsing (fail-closed) ----------
fn read_section(dir: &Path, file: &str) -> Result<String, String> {
    let raw = std::fs::read_to_string(dir.join(file))
        .map_err(|e| format!("missing fixture {file}: {e}"))?;
    let clean = sanitize(&raw)?;
    // prompt sentinel: last non-empty line must contain '#'
    let last = clean.lines().rev().find(|l| !l.trim().is_empty()).unwrap_or("");
    if !last.contains('#') {
        return Err(format!("truncated: prompt sentinel missing in {file}"));
    }
    Ok(clean)
}
fn kv(text: &str, key: &str) -> Option<String> {
    text.lines().find_map(|l| {
        let (k, v) = l.split_once(':')?;
        if k.trim().eq_ignore_ascii_case(key) {
            Some(v.trim().to_string())
        } else {
            None
        }
    })
}
pub fn canonical_if_name(raw: &str) -> String {
    for (p, full) in [
        ("Gi", "GigabitEthernet"),
        ("Te", "TenGigabitEthernet"),
        ("Fa", "FastEthernet"),
        ("Eth", "Ethernet"),
        ("Po", "PortChannel"),
    ] {
        if let Some(rest) = raw.strip_prefix(p) {
            if rest.chars().next().map(|c| c.is_ascii_digit()).unwrap_or(false)
                && !raw.starts_with(full)
            {
                return format!("{full}{rest}");
            }
        }
    }
    raw.to_string()
}

pub struct CollectOpts {
    pub run_id: String,
    pub collected_at: String,
    pub raw_opt_in: bool,
}

/// Collect one fixture device directory into a finalized observed/1 export.
/// Partial failure = section failed + completeness false, never empty-as-absent.
pub fn collect_fixture(adapter_id: &str, dir: &Path, opts: &CollectOpts) -> Result<Value, String> {
    lint_catalogue()?;
    let spec = adapter(adapter_id)?;
    let deadline = Instant::now() + Duration::from_secs(5);
    let mut sections = Map::new();
    let mut completeness = Map::new();
    let mut redaction_count = 0usize;
    let mut section = |name: &str, state: &str, completeness: &mut Map<String, Value>| {
        sections.insert(
            name.into(),
            json!({"state": state, "collected_at": opts.collected_at}),
        );
        completeness.insert(name.into(), json!(state == "observed"));
    };

    // inventory (required for identity; failure = quarantine device, still export)
    let version_text = read_section(dir, "version.txt");
    let (hostname, serial, model, version, mgmt_ip, platform, fingerprint) = match &version_text {
        Ok(t) => {
            section("inventory", "observed", &mut completeness);
            (
                kv(t, "Hostname").unwrap_or_default(),
                kv(t, "Serial").filter(|s| !s.is_empty()),
                kv(t, "Model").unwrap_or_default(),
                kv(t, "Version").unwrap_or_default(),
                kv(t, "MgmtIP").unwrap_or_default(),
                kv(t, "Platform").unwrap_or_else(|| spec.os.clone()),
                kv(t, "Fingerprint").unwrap_or_default(),
            )
        }
        Err(_) => {
            section("inventory", "failed", &mut completeness);
            Default::default()
        }
    };

    // interfaces
    let mut interfaces: Vec<Value> = Vec::new();
    match read_section(dir, "interfaces.txt") {
        Ok(t) if t.contains("Interface") => {
            for line in t.lines() {
                if Instant::now() > deadline {
                    return Err("parse deadline exceeded (hard-kill)".into());
                }
                let f: Vec<&str> = line.split_whitespace().collect();
                if f.len() < 7 || f[0] == "Interface" || line.contains('#') {
                    continue;
                }
                let desc_raw = f[7..].join(" ");
                let (desc, n) = redact(&desc_raw);
                redaction_count += n;
                let vlans: Value = if f[5] == "-" {
                    json!([])
                } else {
                    json!(f[5])
                };
                interfaces.push(json!({
                    "name": canonical_if_name(f[0]),
                    "raw_name": f[0],
                    "admin_status": f[1],
                    "oper_status": f[2],
                    "mtu_effective": f[3].parse::<i64>().unwrap_or(0),
                    "mode": f[4],
                    "vlans": vlans,
                    "vrf": if f[6] == "-" { "" } else { f[6] },
                    "description": desc.trim(),
                    "ips": []
                }));
            }
            if interfaces.is_empty() {
                section("interfaces", "failed", &mut completeness);
            } else {
                section("interfaces", "observed", &mut completeness);
            }
        }
        Ok(_) => section("interfaces", "failed", &mut completeness),
        Err(e) if e.starts_with("truncated") => {
            section("interfaces", "truncated", &mut completeness)
        }
        Err(_) => section("interfaces", "failed", &mut completeness),
    }

    // ips merged into interfaces by raw/canonical name
    match read_section(dir, "ips.txt") {
        Ok(t) => {
            for line in t.lines() {
                let f: Vec<&str> = line.split_whitespace().collect();
                if f.len() < 3 || f[0] == "Interface" || line.contains('#') {
                    continue;
                }
                let canon = canonical_if_name(f[0]);
                if let Some(iface) = interfaces
                    .iter_mut()
                    .find(|i| i["name"] == canon || i["raw_name"] == f[0])
                {
                    iface["ips"]
                        .as_array_mut()
                        .unwrap()
                        .push(json!({"address": f[1], "kind": f[2]}));
                }
            }
            section("ips", "observed", &mut completeness);
        }
        Err(_) => section("ips", "failed", &mut completeness),
    }

    // vlans + vrfs derived
    let mut vlans: Vec<Value> = Vec::new();
    match read_section(dir, "vlans.txt") {
        Ok(t) => {
            for line in t.lines() {
                let f: Vec<&str> = line.split_whitespace().collect();
                if f.len() < 2 || line.contains('#') {
                    continue;
                }
                if let Ok(id) = f[0].parse::<i64>() {
                    vlans.push(json!({"id": id, "name": f[1]}));
                }
            }
            section(
                "vlans",
                if vlans.is_empty() { "failed" } else { "observed" },
                &mut completeness,
            );
        }
        Err(_) => section("vlans", "failed", &mut completeness),
    }
    let mut vrf_names: Vec<String> = interfaces
        .iter()
        .filter_map(|i| i["vrf"].as_str())
        .filter(|s| !s.is_empty())
        .map(|s| s.to_string())
        .collect();
    vrf_names.sort();
    vrf_names.dedup();
    section("vrfs", "observed", &mut completeness);

    // neighbours: unsupported is distinct from failed
    let mut neighbours: Vec<Value> = Vec::new();
    if !spec.supported_sections.iter().any(|s| s == "neighbours") {
        section("neighbours", "unsupported", &mut completeness);
    } else {
        match read_section(dir, "neighbours.txt") {
            Ok(t) => {
                for line in t.lines() {
                    let f: Vec<&str> = line.split_whitespace().collect();
                    if f.len() < 4 || f[0] == "Local" || line.contains('#') {
                        continue;
                    }
                    neighbours.push(json!({
                        "local_if": canonical_if_name(f[0]),
                        "remote_host": f[1],
                        "remote_if": canonical_if_name(f[2]),
                        "protocol": f[3]
                    }));
                }
                section("neighbours", "observed", &mut completeness);
            }
            Err(_) => section("neighbours", "failed", &mut completeness),
        }
    }

    let quarantined = serial.is_none() || hostname.is_empty();
    let device = json!({
        "serial": serial,
        "serial_observability": if serial.is_some() { "observed" } else { "unknown" },
        "hostname": hostname,
        "mgmt_ip": mgmt_ip,
        "vendor": spec.vendor,
        "model": model,
        "platform": platform,
        "version": version,
        "identity": {"transport": "fixture", "fingerprint": fingerprint, "identity_trust": "unverified-tofu"},
        "quarantined": quarantined,
        "completeness": {
            "interfaces": completeness.get("interfaces").cloned().unwrap_or(json!(false)),
            "vlans": completeness.get("vlans").cloned().unwrap_or(json!(false)),
            "ips": completeness.get("ips").cloned().unwrap_or(json!(false))
        },
        "sections": Value::Object(sections),
        "interfaces": interfaces,
        "vlans": vlans,
        "vrfs": vrf_names.iter().map(|v| json!({"name": v})).collect::<Vec<_>>(),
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
            "parser_version": "fixture-v1",
            "transport": "fixture",
            "tier": "fixture",
            "identity_trust": "unverified-tofu",
            "finalized": true,
            "raw_ref": if opts.raw_opt_in { json!(format!("raw://{}/{}", opts.run_id, sha256_hex(opts.run_id.as_bytes()))) } else { Value::Null },
            "redaction_report": {"redacted_fields": redaction_count},
            "device_account_scope": "fixture",
            "canonical_hash": ""
        },
        "devices": [device]
    });
    let hash = export_hash(&export);
    export["manifest"]["canonical_hash"] = json!(hash);
    Ok(export)
}

pub fn export_hash(export: &Value) -> String {
    let mut clone = export.clone();
    if let Some(m) = clone.get_mut("manifest").and_then(|m| m.as_object_mut()) {
        m.insert("canonical_hash".into(), json!(""));
    }
    hash_value(&clone)
}

/// Validate an export. `source` = "api" (authenticated Harvest ingest) or
/// "file" (on-disk import, capped below device-verified per v2.1).
pub fn validate_export(export: &Value, source: &str) -> Result<(), String> {
    if export["schema"] != SCHEMA {
        return Err(format!("unsupported schema {}", export["schema"]));
    }
    let tier = export["manifest"]["tier"].as_str().unwrap_or("");
    if !["fixture", "lab", "device-unverified", "device-verified"].contains(&tier) {
        return Err(format!("unknown tier {tier}"));
    }
    if source == "file" && tier == "device-verified" {
        return Err("forged tier: file import capped below device-verified".into());
    }
    if export["manifest"]["finalized"] != json!(true) {
        return Err("export not finalized".into());
    }
    // run_id becomes a filename in the run store: a crafted export must
    // not smuggle a path traversal in through the manifest.
    validate_run_id(export["manifest"]["run_id"].as_str()
        .ok_or("run_id missing")?)?;
    let claimed = export["manifest"]["canonical_hash"].as_str().unwrap_or("");
    if claimed.is_empty() || claimed != export_hash(export) {
        return Err("canonical hash mismatch (tampered or forged)".into());
    }
    let devices = export["devices"].as_array().ok_or("devices must be array")?;
    // duplicate serial = quarantine, never merge
    let mut seen: BTreeMap<String, usize> = BTreeMap::new();
    for d in devices {
        if let Some(s) = d["serial"].as_str() {
            *seen.entry(s.into()).or_default() += 1;
        }
        for i in d["interfaces"].as_array().cloned().unwrap_or_default() {
            if i.get("admin_status").is_none() || i.get("oper_status").is_none() {
                return Err("interface missing admin/oper status".into());
            }
        }
    }
    for (s, n) in seen {
        if n > 1 {
            return Err(format!("duplicate serial {s}: quarantine, no merge"));
        }
    }
    Ok(())
}

/// Cross-transport fingerprint conflict: same serial/different fingerprint or
/// same fingerprint/different serial => quarantine.
pub fn identity_conflicts(devices: &[Value]) -> Vec<String> {
    let mut by_serial: BTreeMap<String, String> = BTreeMap::new();
    let mut by_fp: BTreeMap<String, String> = BTreeMap::new();
    let mut out = Vec::new();
    for d in devices {
        let serial = d["serial"].as_str().unwrap_or("").to_string();
        let fp = d["identity"]["fingerprint"].as_str().unwrap_or("").to_string();
        if serial.is_empty() || fp.is_empty() {
            continue;
        }
        if let Some(prev) = by_serial.get(&serial) {
            if prev != &fp {
                out.push(format!("serial {serial} fingerprint conflict"));
            }
        }
        if let Some(prev) = by_fp.get(&fp) {
            if prev != &serial {
                out.push(format!("fingerprint {fp} serial conflict"));
            }
        }
        by_serial.insert(serial.clone(), fp.clone());
        by_fp.insert(fp, serial);
    }
    out
}

// ---------- Vault mock + breaker ----------
pub fn lease_from_secret(cred_ref: String, secret: String, expires_at_unix: i64) -> Lease {
    Lease { cred_ref, expires_at_unix, secret }
}
pub struct Lease {
    pub cred_ref: String,
    pub expires_at_unix: i64,
    secret: String,
}
impl std::fmt::Debug for Lease {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Lease({} expires={} secret=[REDACTED])", self.cred_ref, self.expires_at_unix)
    }
}
impl Lease {
    pub fn is_expired(&self, now_unix: i64) -> bool {
        now_unix >= self.expires_at_unix
    }
    pub fn secret_len(&self) -> usize {
        self.secret.len()
    }
    pub fn secret(&self) -> &str {
        &self.secret
    }
}
impl Drop for Lease {
    fn drop(&mut self) {
        // best-effort zeroize before free
        let bytes = unsafe { self.secret.as_bytes_mut() };
        for b in bytes.iter_mut() {
            *b = 0;
        }
        self.secret.clear();
    }
}
#[derive(Default)]
pub struct MockVault {
    pub down: bool,
    pub failures: BTreeMap<String, u32>, // cred_ref@device -> consecutive auth failures
    pub breaker_threshold: u32,
}
impl MockVault {
    pub fn new() -> Self {
        Self { down: false, failures: BTreeMap::new(), breaker_threshold: 3 }
    }
    pub fn lease(&self, cred_ref: &str, now_unix: i64, ttl_secs: i64) -> Result<Lease, String> {
        if self.down {
            return Err("vault unavailable: fail closed, no cached fallback".into());
        }
        Ok(Lease {
            cred_ref: cred_ref.into(),
            expires_at_unix: now_unix + ttl_secs,
            secret: format!("mock-secret-for-{cred_ref}"),
        })
    }
    pub fn record_auth_failure(&mut self, cred_ref: &str, device: &str) -> bool {
        let key = format!("{cred_ref}@{device}");
        let n = self.failures.entry(key).or_default();
        *n += 1;
        *n >= self.breaker_threshold // breaker open
    }
    pub fn breaker_open(&self, cred_ref: &str, device: &str) -> bool {
        self.failures
            .get(&format!("{cred_ref}@{device}"))
            .map(|n| *n >= self.breaker_threshold)
            .unwrap_or(false)
    }
    pub fn reset_breaker(&mut self, cred_ref: &str, device: &str) {
        self.failures.remove(&format!("{cred_ref}@{device}"));
    }
}

// ---------- Run store + audit ----------
/// A run_id is used as a filename component in the run store, so it is
/// restricted to a single safe component: `^[A-Za-z0-9._-]+$`, never
/// `.`/`..`, never containing `..`, never starting with `.`/`-` (hidden
/// tmp-file / option confusion), no separators, never absolute. Every
/// path built from a run_id goes through here first.
pub fn validate_run_id(run_id: &str) -> Result<(), String> {
    let ok = !run_id.is_empty() && run_id.len() <= 128
        && run_id.chars().all(|c| c.is_ascii_alphanumeric() || "._-".contains(c))
        && !run_id.starts_with(['.', '-'])
        && !run_id.contains("..");
    if ok { Ok(()) } else {
        Err(format!("invalid run_id {run_id:?}: must match ^[A-Za-z0-9._-]+$ \
                     with no '..', separators, or leading '.'/'-'"))
    }
}

/// Contained run-store path for `run_id` + suffix. Validates the id,
/// then canonicalises the state dir (which must exist) and checks the
/// resulting file's parent is exactly that directory — a symlinked
/// state component or a traversal id cannot escape the store.
fn run_store_path(state: &Path, run_id: &str, suffix: &str)
    -> Result<PathBuf, String>
{
    validate_run_id(run_id)?;
    let base = state.canonicalize()
        .map_err(|e| format!("run store {}: {e}", state.display()))?;
    let dest = base.join(format!("{run_id}{suffix}"));
    if dest.parent() != Some(base.as_path()) {
        return Err(format!("run_id {run_id:?} escapes the run store"));
    }
    Ok(dest)
}
pub fn run_path(state: &Path, run_id: &str) -> Result<PathBuf, String> {
    run_store_path(state, run_id, ".export.json")
}

/// Write `contents` to a contained run-store file via a tmp file +
/// rename. The tmp file is created with O_EXCL after removing any
/// pre-planted entry (a symlink there is unlinked, never followed),
/// and rename replaces the destination link itself rather than
/// writing through a symlinked destination.
fn write_run_store(state: &Path, run_id: &str, suffix: &str, contents: &str)
    -> Result<PathBuf, String>
{
    std::fs::create_dir_all(state).map_err(|e| e.to_string())?;
    let dest = run_store_path(state, run_id, suffix)?;
    let tmp = dest.with_file_name(format!(".{run_id}{suffix}.tmp"));
    let _ = std::fs::remove_file(&tmp);
    {
        use std::io::Write;
        let mut f = std::fs::OpenOptions::new().write(true).create_new(true)
            .open(&tmp).map_err(|e| e.to_string())?;
        f.write_all(contents.as_bytes()).map_err(|e| e.to_string())?;
    }
    std::fs::rename(&tmp, &dest).map_err(|e| e.to_string())?;
    // Post-rename containment: the file now in the store must resolve
    // inside the canonical state dir.
    let base = state.canonicalize().map_err(|e| e.to_string())?;
    let real = dest.canonicalize().map_err(|e| e.to_string())?;
    if real.parent() != Some(base.as_path()) {
        let _ = std::fs::remove_file(&dest);
        return Err(format!("run_id {run_id:?} escapes the run store"));
    }
    Ok(dest)
}
pub fn finalize_run(state: &Path, export: &Value) -> Result<PathBuf, String> {
    let run_id = export["manifest"]["run_id"].as_str().ok_or("run_id missing")?;
    validate_run_id(run_id)?;
    write_run_store(state, run_id, ".export.json", &canonical(export))
}
pub fn mark_interrupted(state: &Path, run_id: &str) -> Result<(), String> {
    validate_run_id(run_id)?;
    write_run_store(state, run_id, ".state.json",
        &canonical(&json!({"run_id": run_id, "status": "interrupted",
                           "finalized": false})))?;
    Ok(())
}
pub fn load_finalized(state: &Path, run_id: &str) -> Result<Value, String> {
    let p = run_path(state, run_id)
        .map_err(|_| format!("run {run_id} not finalized / not pullable"))?;
    // A pre-planted symlink in the store must not turn a pull into an
    // arbitrary file read: the resolved file stays inside the store.
    if let (Ok(base), Ok(real)) = (state.canonicalize(), p.canonicalize()) {
        if real.parent() != Some(base.as_path()) {
            return Err(format!("run {run_id} not finalized / not pullable"));
        }
    }
    let text = std::fs::read_to_string(&p)
        .map_err(|_| format!("run {run_id} not finalized / not pullable"))?;
    let v: Value = serde_json::from_str(&text).map_err(|e| e.to_string())?;
    validate_export(&v, "api")?;
    Ok(v)
}
pub fn audit_append(state: &Path, actor: &str, action: &str, detail: &str) -> Result<String, String> {
    std::fs::create_dir_all(state).map_err(|e| e.to_string())?;
    let path = state.join("audit.jsonl");
    let prev = std::fs::read_to_string(&path)
        .ok()
        .and_then(|t| t.lines().last().map(|l| l.to_string()))
        .and_then(|l| serde_json::from_str::<Value>(&l).ok())
        .and_then(|v| v["hash"].as_str().map(|s| s.to_string()))
        .unwrap_or_else(|| "genesis".into());
    let (detail_redacted, _) = redact(detail);
    let entry = json!({"actor": actor, "action": action, "detail": detail_redacted.trim(), "prev": prev});
    let hash = hash_value(&entry);
    let mut full = entry.clone();
    full["hash"] = json!(hash);
    use std::io::Write;
    let mut f = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(&path)
        .map_err(|e| e.to_string())?;
    writeln!(f, "{}", canonical(&full)).map_err(|e| e.to_string())?;
    Ok(hash)
}
pub fn audit_verify(state: &Path) -> Result<usize, String> {
    let text = std::fs::read_to_string(state.join("audit.jsonl")).unwrap_or_default();
    let mut prev = "genesis".to_string();
    let mut n = 0;
    for line in text.lines() {
        let v: Value = serde_json::from_str(line).map_err(|e| e.to_string())?;
        if v["prev"] != prev {
            return Err("audit chain broken".into());
        }
        let mut clone = v.clone();
        clone.as_object_mut().unwrap().remove("hash");
        if hash_value(&clone) != v["hash"].as_str().unwrap_or("") {
            return Err("audit hash mismatch".into());
        }
        prev = v["hash"].as_str().unwrap().to_string();
        n += 1;
    }
    Ok(n)
}
