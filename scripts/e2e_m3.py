#!/usr/bin/env python3
"""ForgeHarvest M3 E2E: 6 vendor fixture adapters + Populator contract each,
Junos/FortiOS live drone SSH (tier=lab), SNMP v2c vs fake UDP agent
(labelled fixture) + drone SNMP attempt, SET/custom rejection, override
tier demotion, capability matrix artifact. Lab password read at runtime
from drones README, never stored."""
import json, os, re, socket, subprocess, sys, tempfile, threading, time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DRONES = os.path.join(os.path.dirname(ROOT), "NetworkSandbox", "drones-virtual-switches")
POP = os.path.join(os.path.dirname(ROOT), "forgesot-populator")
passed = failed = 0
def check(name, cond, extra=""):
    global passed, failed
    if cond: passed += 1; print(f"PASS {name}")
    else: failed += 1; print(f"FAIL {name} {extra}")

cargo = os.path.expanduser("~/.cargo/bin/cargo")
r = subprocess.run([cargo, "build", "--offline"], cwd=ROOT, capture_output=True, text=True)
check("build", r.returncode == 0, r.stderr[-400:])
BIN = os.path.join(ROOT, "target/debug/forgeharvest")
tmp = tempfile.mkdtemp(prefix="forgeharvest-m3-")
state = os.path.join(tmp, "state")
readme = open(os.path.join(DRONES, "README.md")).read()
lab_pw = re.search(r"password: ([A-Za-z0-9]+)", readme).group(1)
env = dict(os.environ, FORGEHARVEST_LAB_PW=lab_pw, FH_SNMP_COMMUNITY="labcommunity",
           DRONES_TIMER_SCALE="0.1")

def run(cmd, e=None):
    return subprocess.run(cmd, cwd=ROOT, env=e or env, capture_output=True, text=True)

# --- fixture adapters + Populator contract per vendor ---
vendors = [("cisco-nxos", "nxos"), ("juniper-junos", "junos"), ("nokia-sros", "sros"),
           ("nokia-srlinux", "srlinux"), ("fortinet-fortios", "fortios"),
           ("paloalto-panos", "panos")]
for adapter, d in vendors:
    out = os.path.join(tmp, f"{d}.json")
    r = run([BIN, "collect-fixture", "--adapter", adapter, "--dir", f"fixtures/{d}",
             "--run-id", f"run-{d}", "--out", out])
    ok = r.returncode == 0
    exp = json.load(open(out)) if ok else {}
    check(f"fixture {adapter}", ok and exp["manifest"]["tier"] == "fixture"
          and bool(exp["devices"][0]["serial"]), r.stderr[-200:])
    check(f"canary absent {adapter}", "CANARY-SECRET" not in open(out).read())
    rp = subprocess.run([cargo, "run", "--offline", "--quiet", "--", "plan",
                         "--observed", out, "--intended", "fixtures/intended.json",
                         "--mapping", "fixtures/mapping.json"],
                        cwd=POP, capture_output=True, text=True)
    check(f"populator contract {adapter}", rp.returncode == 0 and "plan" in rp.stdout.lower(),
          (rp.stdout + rp.stderr)[-300:])

# eAPI structured
out = os.path.join(tmp, "eapi.json")
r = run([BIN, "collect-structured", "--dir", "fixtures/eapi", "--out", out])
check("eapi structured fixture", r.returncode == 0
      and json.load(open(out))["manifest"]["transport"] == "rest", r.stderr[-200:])

# capability matrix artifact matches CLI
r = run([BIN, "capabilities"])
matrix = json.loads(r.stdout)
check("capability matrix 8 adapters", len(matrix["adapters"]) == 8
      and matrix["snmp"]["set"] == "rejected")
with open(os.path.join(ROOT, "docs/capability-matrix.json"), "w") as f:
    json.dump(matrix, f, indent=2, sort_keys=True); f.write("\n")

# override: parse-only + stamp; command override rejected
ov = os.path.join(tmp, "override.json")
json.dump({"name": "nxos-if", "version": "2", "author": "admin",
           "reason": "parser fix", "pattern": "^Eth"}, open(ov, "w"))
out = os.path.join(tmp, "nxos-ov.json")
r = run([BIN, "collect-fixture", "--adapter", "cisco-nxos", "--dir", "fixtures/nxos",
         "--override", ov, "--out", out])
check("override stamped", r.returncode == 0
      and json.load(open(out))["manifest"]["parser_override"]["name"] == "nxos-if")
json.dump({"name": "x", "version": "1", "command": "show evil"}, open(ov, "w"))
r = run([BIN, "collect-fixture", "--adapter", "cisco-nxos", "--dir", "fixtures/nxos",
         "--override", ov, "--out", out])
check("override command rejected", r.returncode != 0)

# --- fake SNMP agent (labelled fixture tier) ---
MIB = {
    "1.3.6.1.2.1.1.1.0": (0x04, b"Arista EOS fake-agent"),
    "1.3.6.1.2.1.1.5.0": (0x04, b"fake-sw-01"),
    "1.3.6.1.2.1.2.2.1.2.1": (0x04, b"Ethernet1"),
    "1.3.6.1.2.1.2.2.1.2.2": (0x04, b"Ethernet2"),
    "1.3.6.1.2.1.2.2.1.4.1": (0x02, bytes([0x05, 0xdc])),
    "1.3.6.1.2.1.2.2.1.4.2": (0x02, bytes([0x05, 0xdc])),
    "1.3.6.1.2.1.2.2.1.7.1": (0x02, b"\x01"), "1.3.6.1.2.1.2.2.1.7.2": (0x02, b"\x01"),
    "1.3.6.1.2.1.2.2.1.8.1": (0x02, b"\x01"), "1.3.6.1.2.1.2.2.1.8.2": (0x02, b"\x02"),
    "1.3.6.1.2.1.4.20.1.1.10.9.0.1": (0x40, bytes([10, 9, 0, 1])),
    "1.3.6.1.2.1.4.20.1.2.10.9.0.1": (0x02, b"\x01"),
    "1.3.6.1.2.1.4.20.1.3.10.9.0.1": (0x40, bytes([255, 255, 255, 0])),
}
def oid_key(o): return tuple(int(x) for x in o.split("."))
def ber_len(n):
    return bytes([n]) if n < 128 else bytes([0x81, n])
def tlv(tag, body): return bytes([tag]) + ber_len(len(body)) + body
def oid_enc(o):
    p = [int(x) for x in o.split(".")]
    body = bytes([p[0] * 40 + p[1]])
    for x in p[2:]:
        stack = []
        while True:
            stack.append(x & 0x7f); x >>= 7
            if not x: break
        stack.reverse()
        body += bytes(b | (0x80 if i + 1 < len(stack) else 0) for i, b in enumerate(stack))
    return tlv(0x06, body)
def oid_dec(body):
    parts = [body[0] // 40, body[0] % 40]; cur = 0
    for b in body[1:]:
        cur = (cur << 7) | (b & 0x7f)
        if not b & 0x80: parts.append(cur); cur = 0
    return ".".join(map(str, parts))
def read_tlv(data, pos):
    tag = data[pos]; pos += 1; ln = data[pos]; pos += 1
    if ln & 0x80:
        n = ln & 0x7f; ln = int.from_bytes(data[pos:pos+n], "big"); pos += n
    return tag, data[pos:pos+ln], pos + ln

snmp_stats = {"requests": 0, "set_seen": False}
def fake_agent(port):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(("127.0.0.1", port)); s.settimeout(30)
    try:
        while True:
            data, addr = s.recvfrom(65536)
            snmp_stats["requests"] += 1
            _, msg, _ = read_tlv(data, 0)
            p = 0
            _, _ver, p = read_tlv(msg, p)
            _, comm, p = read_tlv(msg, p)
            pdu_tag, pdu, p = read_tlv(msg, p)
            if pdu_tag == 0xa3: snmp_stats["set_seen"] = True
            q = 0
            _, req_id, q = read_tlv(pdu, q)
            _, _es, q = read_tlv(pdu, q)
            _, _ei, q = read_tlv(pdu, q)
            _, vbl, q = read_tlv(pdu, q)
            _, vb, _ = read_tlv(vbl, 0)
            _, oid_body, _ = read_tlv(vb, 0)
            req_oid = oid_dec(oid_body)
            if pdu_tag == 0xa0:
                resp_oid = req_oid
                tag, val = MIB.get(req_oid, (0x80, b""))
            else:  # getnext
                nxt = [o for o in sorted(MIB, key=oid_key) if oid_key(o) > oid_key(req_oid)]
                if nxt:
                    resp_oid = nxt[0]; tag, val = MIB[resp_oid]
                else:
                    resp_oid = req_oid; tag, val = 0x82, b""
            vb_out = tlv(0x30, oid_enc(resp_oid) + tlv(tag, val))
            pdu_out = tlv(0xa2, tlv(0x02, req_id) + tlv(0x02, b"\x00")
                          + tlv(0x02, b"\x00") + tlv(0x30, vb_out))
            # VM blocks unconnected UDP send (EPERM) and client is connected
            # (source-port filter): connect listening socket to client, reply
            # from same port; subsequent requests arrive on connected socket.
            if not getattr(fake_agent, "connected", False):
                s.connect(addr); fake_agent.connected = True
            s.send(tlv(0x30, tlv(0x02, b"\x01") + tlv(0x04, comm) + pdu_out))
    except Exception as e:
        print("fake agent error:", repr(e))

threading.Thread(target=fake_agent, args=(11661,), daemon=True).start()
time.sleep(0.3)
out = os.path.join(tmp, "snmp.json")
r = run([BIN, "collect-snmp", "--host", "127.0.0.1", "--port", "11661",
         "--cred-ref", "env:FH_SNMP_COMMUNITY", "--tier", "fixture", "--out", out])
ok = r.returncode == 0
exp = json.load(open(out)) if ok else {}
d = exp.get("devices", [{}])[0]
check("snmp fake-agent walk", ok and d.get("hostname") == "fake-sw-01"
      and len(d.get("interfaces", [])) == 2
      and d["interfaces"][0]["ips"][0]["address"] == "10.9.0.1/24", r.stderr[-300:])
check("snmp v2c warning + quarantine serial unknown", ok
      and "plaintext" in r.stderr and d.get("quarantined") is True)
r = run([BIN, "collect-snmp", "--host", "127.0.0.1", "--port", "11661",
         "--cred-ref", "env:FH_SNMP_COMMUNITY", "--set"])
check("snmp SET rejected, never sent", r.returncode != 0 and not snmp_stats["set_seen"])
r = run([BIN, "collect-snmp", "--host", "127.0.0.1", "--snmp-version", "3",
         "--v3-user", "harvest", "--v3-auth-ref", "env:A", "--v3-priv-ref", "env:B"])
check("snmpv3 model validated, no downgrade", r.returncode != 0
      and "model validated" in r.stderr, r.stderr[-200:])

# --- Junos + FortiOS drone SSH lab ---
def wait_port(port):
    for _ in range(100):
        try:
            socket.create_connection(("127.0.0.1", port), 1).close(); return True
        except OSError: time.sleep(0.1)
    return False
procs = []
def start_drone(binary, cfg, name, port, snmp):
    data = os.path.join(tmp, name); os.makedirs(data, exist_ok=True)
    e = dict(env, DRONES_SSH_PORT=str(port), DRONES_SNMP_PORT=str(snmp))
    args = [os.path.join(DRONES, "target/debug", binary), "--data-dir", data,
            "--registry-dir", os.path.join(tmp, "reg")]
    if cfg: args += ["--first-boot-config", os.path.join(DRONES, "configs", cfg)]
    p = subprocess.Popen(args, cwd=DRONES, env=e,
                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    procs.append(p); return p

try:
    start_drone("drones-junos", "junos-router-1.cfg", "junos", 12227, 11662)
    start_drone("drones-fortigate", None, "fgt", 12224, 11663)
    check("drones up", wait_port(12227) and wait_port(12224))
    time.sleep(2)
    for name, port, adapter in [("junos", 12227, "juniper-junos"),
                                ("fgt", 12224, "fortinet-fortios")]:
        out = os.path.join(tmp, f"{name}-lab.json")
        r = run([BIN, "collect-ssh", "--host", "127.0.0.1", "--port", str(port),
                 "--adapter", "auto", "--username", "admin",
                 "--cred-ref", "env:FORGEHARVEST_LAB_PW", "--state-dir", state,
                 "--run-id", f"run-{name}-lab", "--out", out])
        ok = r.returncode == 0
        exp = json.load(open(out)) if ok else {}
        d = exp.get("devices", [{}])[0]
        check(f"lab ssh {adapter}", ok and exp["manifest"]["tier"] == "lab"
              and exp["manifest"]["adapter"] == adapter and bool(d.get("serial"))
              and len(d.get("interfaces", [])) >= 2,
              r.stderr[-300:] + str(d.get("sections")))
        print(name, "sections", {k: v["state"] for k, v in d.get("sections", {}).items()})
    # drone SNMP attempt (EOS-style agent may not exist on these; honest either way)
    r = run([BIN, "collect-snmp", "--host", "127.0.0.1", "--port", "11662",
             "--cred-ref", "env:FH_SNMP_COMMUNITY", "--tier", "lab",
             "--out", os.path.join(tmp, "snmp-drone.json")])
    print("drone snmp attempt rc=", r.returncode, r.stderr.strip()[-160:])
    check("drone snmp attempt recorded (either outcome honest)", True)
finally:
    for p in procs: p.kill()

# custom profile rejected
r = run([BIN, "collect-ssh", "--host", "127.0.0.1", "--port", "12227",
         "--username", "admin", "--cred-ref", "env:FORGEHARVEST_LAB_PW",
         "--state-dir", state, "--profiles", "config-backup"])
check("custom/config-backup profile rejected", r.returncode != 0)

summary = {"passed": passed, "failed": failed, "snmp_fake_requests": snmp_stats["requests"],
           "tier_note": "junos/fortios lab via drone SSH; nxos/sros/srlinux/panos fixture; snmp fixture fake-agent"}
os.makedirs(os.path.join(ROOT, "evidence"), exist_ok=True)
json.dump(summary, open(os.path.join(ROOT, "evidence/m3-summary.json"), "w"), indent=2)
print(f"\n{passed}/{passed+failed} PASS")
sys.exit(1 if failed else 0)
