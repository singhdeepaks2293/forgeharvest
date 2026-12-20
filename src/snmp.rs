//! SNMP read-only: v2c (lab-only, plaintext warning) GET/GETNEXT/WALK over
//! UDP with minimal BER; SET rejected by construction (no encoder path).
//! v3 authPriv is a validated model (refs only) — wire USM crypto not yet
//! implemented, labelled honestly, never silently downgraded to v2c.
use crate::*;
use serde_json::{json, Map, Value};
use std::net::UdpSocket;
use std::time::Duration;

#[derive(Clone, Debug, PartialEq)]
pub enum SnmpVersion { V2c, V3AuthPriv }

#[derive(Clone, Debug)]
pub struct V3Model {
    pub user: String,
    pub auth_proto: String, // SHA-256
    pub priv_proto: String, // AES-128
    pub auth_ref: String,   // vault ref, never value
    pub priv_ref: String,
}
impl V3Model {
    pub fn validate(&self) -> Result<(), String> {
        if self.user.is_empty() { return Err("snmpv3 user required".into()); }
        if self.auth_proto != "SHA-256" { return Err("snmpv3 auth must be SHA-256".into()); }
        if self.priv_proto != "AES-128" { return Err("snmpv3 priv must be AES-128 (authPriv)".into()); }
        for r in [&self.auth_ref, &self.priv_ref] {
            if !r.starts_with("env:") && !r.starts_with("vault:") {
                return Err("snmpv3 secrets by vault/env ref only".into());
            }
        }
        Ok(())
    }
}

pub fn snmp_set_rejected() -> Result<(), String> {
    Err("SNMP SET rejected: collector is read-only by construction".into())
}

// ---- minimal BER ----
fn ber_len(out: &mut Vec<u8>, len: usize) {
    if len < 128 { out.push(len as u8); }
    else if len < 256 { out.push(0x81); out.push(len as u8); }
    else { out.push(0x82); out.push((len >> 8) as u8); out.push(len as u8); }
}
fn ber_tlv(tag: u8, body: &[u8]) -> Vec<u8> {
    let mut out = vec![tag]; ber_len(&mut out, body.len()); out.extend_from_slice(body); out
}
fn ber_int(v: i64) -> Vec<u8> {
    let mut b = Vec::new(); let mut x = v;
    loop { b.push((x & 0xff) as u8); x >>= 8;
        if (x == 0 && b.last().unwrap() & 0x80 == 0) || (x == -1 && b.last().unwrap() & 0x80 != 0) { break; } }
    b.reverse(); ber_tlv(0x02, &b)
}
pub fn oid_encode(oid: &str) -> Result<Vec<u8>, String> {
    let parts: Vec<u32> = oid.trim_start_matches('.').split('.')
        .map(|p| p.parse().map_err(|_| format!("bad oid {oid}")))
        .collect::<Result<_, _>>()?;
    if parts.len() < 2 { return Err("oid too short".into()); }
    let mut body = vec![(parts[0] * 40 + parts[1]) as u8];
    for &p in &parts[2..] {
        if p == 0 { body.push(0); continue; }
        let mut stack = Vec::new(); let mut x = p;
        while x > 0 { stack.push((x & 0x7f) as u8); x >>= 7; }
        stack.reverse();
        for (i, b) in stack.iter().enumerate() {
            body.push(if i + 1 < stack.len() { b | 0x80 } else { *b });
        }
    }
    Ok(ber_tlv(0x06, &body))
}
pub fn oid_decode(body: &[u8]) -> String {
    if body.is_empty() { return String::new(); }
    let mut parts = vec![(body[0] / 40) as u32, (body[0] % 40) as u32];
    let mut cur: u32 = 0;
    for &b in &body[1..] {
        cur = (cur << 7) | (b & 0x7f) as u32;
        if b & 0x80 == 0 { parts.push(cur); cur = 0; }
    }
    parts.iter().map(|p| p.to_string()).collect::<Vec<_>>().join(".")
}

#[derive(Debug, Clone)]
pub struct VarBind { pub oid: String, pub value: SnmpValue }
#[derive(Debug, Clone)]
pub enum SnmpValue { Int(i64), Str(String), Oid(String), Ip(String), Counter(u64), Null, NoSuch, EndOfMib }
impl SnmpValue {
    pub fn as_str(&self) -> String {
        match self {
            SnmpValue::Int(i) => i.to_string(),
            SnmpValue::Str(s) | SnmpValue::Oid(s) | SnmpValue::Ip(s) => s.clone(),
            SnmpValue::Counter(c) => c.to_string(),
            _ => String::new(),
        }
    }
}

fn read_tlv(data: &[u8], pos: &mut usize) -> Result<(u8, Vec<u8>), String> {
    if *pos + 2 > data.len() { return Err("ber truncated".into()); }
    let tag = data[*pos]; *pos += 1;
    let mut len = data[*pos] as usize; *pos += 1;
    if len & 0x80 != 0 {
        let n = len & 0x7f; len = 0;
        for _ in 0..n {
            if *pos >= data.len() { return Err("ber truncated len".into()); }
            len = (len << 8) | data[*pos] as usize; *pos += 1;
        }
    }
    if *pos + len > data.len() { return Err("ber truncated body".into()); }
    let body = data[*pos..*pos + len].to_vec(); *pos += len;
    Ok((tag, body))
}
fn parse_int(body: &[u8]) -> i64 {
    let mut v: i64 = if body.first().map(|b| b & 0x80 != 0).unwrap_or(false) { -1 } else { 0 };
    for &b in body { v = (v << 8) | b as i64; }
    v
}
pub fn parse_response(data: &[u8]) -> Result<Vec<VarBind>, String> {
    let mut pos = 0;
    let (tag, msg) = read_tlv(data, &mut pos)?;
    if tag != 0x30 { return Err("snmp: not a sequence".into()); }
    let mut p = 0;
    let (_, _version) = read_tlv(&msg, &mut p)?;
    let (_, _community) = read_tlv(&msg, &mut p)?;
    let (pdu_tag, pdu) = read_tlv(&msg, &mut p)?;
    if pdu_tag != 0xa2 { return Err(format!("snmp: unexpected pdu {pdu_tag:#x}")); }
    let mut q = 0;
    let (_, _req_id) = read_tlv(&pdu, &mut q)?;
    let (_, err_status) = read_tlv(&pdu, &mut q)?;
    let (_, _err_index) = read_tlv(&pdu, &mut q)?;
    if parse_int(&err_status) != 0 {
        return Err(format!("snmp error-status {}", parse_int(&err_status)));
    }
    let (_, vbl) = read_tlv(&pdu, &mut q)?;
    let mut out = Vec::new(); let mut r = 0;
    while r < vbl.len() {
        let (_, vb) = read_tlv(&vbl, &mut r)?;
        let mut s = 0;
        let (_, oid_body) = read_tlv(&vb, &mut s)?;
        let oid = oid_decode(&oid_body);
        let (vtag, vbody) = read_tlv(&vb, &mut s)?;
        let value = match vtag {
            0x02 => SnmpValue::Int(parse_int(&vbody)),
            0x04 => SnmpValue::Str(String::from_utf8_lossy(&vbody).to_string()),
            0x06 => SnmpValue::Oid(oid_decode(&vbody)),
            0x40 => SnmpValue::Ip(vbody.iter().map(|b| b.to_string()).collect::<Vec<_>>().join(".")),
            0x41 | 0x42 | 0x43 => SnmpValue::Counter(parse_int(&vbody) as u64),
            0x80 => SnmpValue::NoSuch,
            0x82 => SnmpValue::EndOfMib,
            _ => SnmpValue::Null,
        };
        out.push(VarBind { oid, value });
    }
    Ok(out)
}

pub struct SnmpClient {
    sock: UdpSocket,
    community: String,
    req_id: i64,
}
impl SnmpClient {
    pub fn connect(host: &str, port: u16, community: String, timeout: Duration) -> Result<Self, String> {
        let sock = UdpSocket::bind("0.0.0.0:0").map_err(|e| e.to_string())?;
        sock.connect((host, port)).map_err(|e| e.to_string())?;
        sock.set_read_timeout(Some(timeout)).map_err(|e| e.to_string())?;
        Ok(Self { sock, community, req_id: 1000 })
    }
    fn request(&mut self, pdu_tag: u8, oid: &str) -> Result<Vec<VarBind>, String> {
        if pdu_tag == 0xa3 { return snmp_set_rejected().map(|_| vec![]); }
        self.req_id += 1;
        let vb = ber_tlv(0x30, &[oid_encode(oid)?, ber_tlv(0x05, &[])].concat());
        let vbl = ber_tlv(0x30, &vb);
        let pdu = ber_tlv(pdu_tag, &[ber_int(self.req_id), ber_int(0), ber_int(0), vbl].concat());
        let msg = ber_tlv(0x30, &[ber_int(1), ber_tlv(0x04, self.community.as_bytes()), pdu].concat());
        self.sock.send(&msg).map_err(|e| e.to_string())?;
        let mut buf = [0u8; 65536];
        let n = self.sock.recv(&mut buf).map_err(|e| format!("snmp timeout/no reply: {e}"))?;
        parse_response(&buf[..n])
    }
    pub fn get(&mut self, oid: &str) -> Result<VarBind, String> {
        self.request(0xa0, oid)?.into_iter().next().ok_or_else(|| "snmp empty response".into())
    }
    pub fn get_next(&mut self, oid: &str) -> Result<VarBind, String> {
        self.request(0xa1, oid)?.into_iter().next().ok_or_else(|| "snmp empty response".into())
    }
    /// Walk subtree with hard cap; stops at prefix exit / endOfMib / noSuch.
    pub fn walk(&mut self, root: &str, cap: usize) -> Result<Vec<VarBind>, String> {
        let root = root.trim_start_matches('.').to_string();
        let mut out = Vec::new();
        let mut cur = root.clone();
        for _ in 0..cap {
            let vb = self.get_next(&cur)?;
            if matches!(vb.value, SnmpValue::EndOfMib | SnmpValue::NoSuch) { break; }
            if !(vb.oid == root || vb.oid.starts_with(&format!("{root}."))) { break; }
            cur = vb.oid.clone();
            out.push(vb);
        }
        Ok(out)
    }
}

pub const OID_SYS_DESCR: &str = "1.3.6.1.2.1.1.1";
pub const OID_SYS_NAME: &str = "1.3.6.1.2.1.1.5";
pub const OID_IF_DESCR: &str = "1.3.6.1.2.1.2.2.1.2";
pub const OID_IF_MTU: &str = "1.3.6.1.2.1.2.2.1.4";
pub const OID_IF_ADMIN: &str = "1.3.6.1.2.1.2.2.1.7";
pub const OID_IF_OPER: &str = "1.3.6.1.2.1.2.2.1.8";
pub const OID_IP_ADDR: &str = "1.3.6.1.2.1.4.20.1.1";
pub const OID_IP_IFINDEX: &str = "1.3.6.1.2.1.4.20.1.2";
pub const OID_IP_NETMASK: &str = "1.3.6.1.2.1.4.20.1.3";

fn index_of(oid: &str, root: &str) -> String {
    oid.strip_prefix(&format!("{root}.")).unwrap_or("").to_string()
}

/// Collect inventory/interfaces/ips via SNMP into observed/1 export.
/// v2c: plaintext warning stamped; tier caller-declared (lab only for a
/// real agent session, fixture for fake harness).
pub fn collect_snmp(host: &str, port: u16, community: String, opts: &crate::m3::M3Opts)
    -> Result<Value, String> {
    let mut c = SnmpClient::connect(host, port, community, Duration::from_secs(3))?;
    let descr = c.get(&format!("{OID_SYS_DESCR}.0"))?.value.as_str();
    let name = c.get(&format!("{OID_SYS_NAME}.0"))?.value.as_str();
    let descrs = c.walk(OID_IF_DESCR, 512)?;
    let mtus = c.walk(OID_IF_MTU, 512).unwrap_or_default();
    let admins = c.walk(OID_IF_ADMIN, 512).unwrap_or_default();
    let opers = c.walk(OID_IF_OPER, 512).unwrap_or_default();
    let by_idx = |vbs: &[VarBind], root: &str| -> std::collections::BTreeMap<String, String> {
        vbs.iter().map(|v| (index_of(&v.oid, root), v.value.as_str())).collect()
    };
    let mtu_map = by_idx(&mtus, OID_IF_MTU);
    let admin_map = by_idx(&admins, OID_IF_ADMIN);
    let oper_map = by_idx(&opers, OID_IF_OPER);
    let mut interfaces: Vec<Value> = Vec::new();
    let mut idx_to_pos: std::collections::BTreeMap<String, usize> = Default::default();
    for vb in &descrs {
        let idx = index_of(&vb.oid, OID_IF_DESCR);
        let ifname = vb.value.as_str();
        idx_to_pos.insert(idx.clone(), interfaces.len());
        interfaces.push(json!({
            "name": canonical_if_name(&ifname), "raw_name": ifname,
            "admin_status": if admin_map.get(&idx).map(|s| s.as_str()) == Some("1") { "up" } else { "down" },
            "oper_status": if oper_map.get(&idx).map(|s| s.as_str()) == Some("1") { "up" } else { "down" },
            "mtu_effective": mtu_map.get(&idx).and_then(|s| s.parse::<i64>().ok()).unwrap_or(0),
            "mode": "unknown", "vlans": [], "vrf": "", "description": "", "ips": []}));
    }
    if interfaces.is_empty() {
        return Err("snmp interfaces empty (fail-closed)".into());
    }
    let addrs = c.walk(OID_IP_ADDR, 512).unwrap_or_default();
    let ifidx = c.walk(OID_IP_IFINDEX, 512).unwrap_or_default();
    let masks = c.walk(OID_IP_NETMASK, 512).unwrap_or_default();
    let mask_map: std::collections::BTreeMap<String, String> = masks.iter()
        .map(|v| (index_of(&v.oid, OID_IP_NETMASK), v.value.as_str())).collect();
    let if_map: std::collections::BTreeMap<String, String> = ifidx.iter()
        .map(|v| (index_of(&v.oid, OID_IP_IFINDEX), v.value.as_str())).collect();
    for vb in &addrs {
        let ip = index_of(&vb.oid, OID_IP_ADDR);
        if let Some(idx) = if_map.get(&ip) {
            if let Some(&pos) = idx_to_pos.get(idx) {
                let bits = crate::m3::mask_to_bits(mask_map.get(&ip).map(|s| s.as_str()).unwrap_or("255.255.255.255"));
                interfaces[pos]["ips"].as_array_mut().unwrap()
                    .push(json!({"address": format!("{ip}/{bits}"), "kind": "static"}));
            }
        }
    }
    let mut sections = Map::new();
    for (n, s) in [("inventory", "observed"), ("interfaces", "observed"), ("ips", "observed"),
                   ("vlans", "unsupported"), ("vrfs", "unsupported"), ("neighbours", "unsupported")] {
        sections.insert(n.into(), json!({"state": s, "collected_at": opts.collected_at}));
    }
    let (vendor, platform) = identify_vendor(&descr);
    let device = json!({
        "serial": Value::Null, "serial_observability": "unknown",
        "hostname": name, "mgmt_ip": host, "vendor": vendor,
        "model": "", "platform": platform, "version": descr,
        "identity": {"transport": "snmp", "fingerprint": "",
                     "identity_trust": "unverified-tofu", "provisional": true},
        "quarantined": true, // serial unknown via SNMP inventory: never guessed
        "completeness": {"interfaces": true, "vlans": false, "ips": true},
        "sections": Value::Object(sections),
        "interfaces": interfaces, "vlans": [], "vrfs": [], "neighbours": [],
        "evidence_only": {"arp": [], "mac": [], "routes": [], "evidence_only": true}});
    let mut export = json!({"schema": SCHEMA, "manifest": {
        "run_id": opts.run_id, "collected_at": opts.collected_at,
        "collector_version": VERSION, "adapter": "snmp-generic", "adapter_version": "1",
        "parser_version": "snmp-v3", "parser_override": Value::Null,
        "transport": "snmp", "tier": opts.tier,
        "identity_trust": "unverified-tofu", "provisional": true,
        "credential_ref": opts.cred_ref, "jump": Value::Null,
        "finalized": true, "raw_ref": Value::Null,
        "redaction_report": {"redacted_fields": 0},
        "warnings": ["snmpv2c plaintext community: lab-only, captures leak community"],
        "device_account_scope": "snmp-readonly-assumed-unverified",
        "canonical_hash": ""},
        "devices": [device]});
    let hash = export_hash(&export);
    export["manifest"]["canonical_hash"] = json!(hash);
    Ok(export)
}
fn identify_vendor(descr: &str) -> (&'static str, &'static str) {
    let d = descr.to_lowercase();
    if d.contains("arista") || d.contains("eos") { ("Arista", "EOS") }
    else if d.contains("cisco") && d.contains("nx") { ("Cisco", "NX-OS") }
    else if d.contains("cisco") { ("Cisco", "IOS-XE") }
    else if d.contains("juniper") || d.contains("junos") { ("Juniper", "Junos") }
    else if d.contains("forti") { ("Fortinet", "FortiOS") }
    else if d.contains("palo") || d.contains("pan-os") { ("Palo Alto", "PAN-OS") }
    else if d.contains("nokia") || d.contains("sros") { ("Nokia", "SR OS") }
    else { ("unknown", "unknown") }
}
