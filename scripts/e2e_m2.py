#!/usr/bin/env python3
"""ForgeHarvest M2 E2E: live SSH collect from local NetworkSandbox drones
(EOS + IOS-XE), pin/quarantine/repin, auth breaker, jump rejection,
recording-proxy wire evidence, Populator contract on lab export.
Lab password is read at runtime from the drones README (never stored here).
Tier=lab is claimed only for these actual drone SSH sessions."""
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
check("build", r.returncode == 0, r.stderr[-500:])
BIN = os.path.join(ROOT, "target/debug/forgeharvest")
eos_bin = os.path.join(DRONES, "target/debug/drones-eos-router")
ios_bin = os.path.join(DRONES, "target/debug/drones-iosxe-router")
if not (os.path.exists(eos_bin) and os.path.exists(ios_bin)):
    r = subprocess.run([cargo, "build", "--offline"], cwd=DRONES, capture_output=True, text=True)
    check("drones build", r.returncode == 0, r.stderr[-500:])

readme = open(os.path.join(DRONES, "README.md")).read()
lab_pw = re.search(r"password: ([A-Za-z0-9]+)", readme).group(1)
tmp = tempfile.mkdtemp(prefix="forgeharvest-m2-")
state = os.path.join(tmp, "state")
env = dict(os.environ, FORGEHARVEST_LAB_PW=lab_pw, DRONES_TIMER_SCALE="0.1")
EOS_PORT, IOS_PORT, PROXY_PORT = 12222, 12223, 12224
procs = []
def start_drone(binary, cfg, name, port, snmp):
    data = os.path.join(tmp, name); os.makedirs(data, exist_ok=True)
    e = dict(env, DRONES_SSH_PORT=str(port), DRONES_SNMP_PORT=str(snmp))
    p = subprocess.Popen([binary, "--first-boot-config", os.path.join(DRONES, "configs", cfg),
                          "--data-dir", data, "--registry-dir", os.path.join(tmp, "reg")],
                         cwd=DRONES, env=e, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    procs.append(p); return p
def wait_port(port):
    for _ in range(100):
        try:
            s = socket.create_connection(("127.0.0.1", port), 1); s.close(); return True
        except OSError: time.sleep(0.1)
    return False

# recording TCP proxy (wire evidence; true pcap impossible in VM, see CAPTURE-LOG)
proxy_stats = {"connections": 0, "bytes_c2s": 0, "bytes_s2c": 0}
def proxy():
    srv = socket.socket(); srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", PROXY_PORT)); srv.listen(5)
    while True:
        try: client, _ = srv.accept()
        except OSError: return
        proxy_stats["connections"] += 1
        upstream = socket.create_connection(("127.0.0.1", EOS_PORT), 5)
        def pump(src, dst, key):
            try:
                while True:
                    data = src.recv(65536)
                    if not data: break
                    proxy_stats[key] += len(data); dst.sendall(data)
            except OSError: pass
            finally:
                try: dst.shutdown(socket.SHUT_WR)
                except OSError: pass
        threading.Thread(target=pump, args=(client, upstream, "bytes_c2s"), daemon=True).start()
        threading.Thread(target=pump, args=(upstream, client, "bytes_s2c"), daemon=True).start()

def collect(port, run_id, extra=None, pw_env=None):
    cmd = [BIN, "collect-ssh", "--host", "127.0.0.1", "--port", str(port),
           "--adapter", "auto", "--username", "admin",
           "--cred-ref", "env:FORGEHARVEST_LAB_PW", "--state-dir", state,
           "--run-id", run_id, "--out", os.path.join(tmp, f"{run_id}.json")]
    if extra: cmd += extra
    e = dict(env)
    if pw_env is not None: e["FORGEHARVEST_LAB_PW"] = pw_env
    return subprocess.run(cmd, cwd=ROOT, env=e, capture_output=True, text=True)

try:
    eos = start_drone(eos_bin, "eos-router-1.cfg", "eos", EOS_PORT, 11611)
    ios = start_drone(ios_bin, "iosxe-router-1.cfg", "ios", IOS_PORT, 11612)
    check("drones up", wait_port(EOS_PORT) and wait_port(IOS_PORT))
    time.sleep(4)  # LLDP neighbour registry convergence (emulated adjacency)
    threading.Thread(target=proxy, daemon=True).start(); time.sleep(0.3)

    r = collect(EOS_PORT, "run-eos-lab")
    check("collect eos lab", r.returncode == 0, r.stderr[-400:])
    eos_exp = json.load(open(os.path.join(tmp, "run-eos-lab.json")))
    d = eos_exp["devices"][0]
    check("eos tier lab + adapter", eos_exp["manifest"]["tier"] == "lab"
          and eos_exp["manifest"]["adapter"] == "arista-eos")
    check("eos identity", d["hostname"] == "eos-router-1" and bool(d["serial"])
          and d["model"] == "DRN-7050X" and not d["quarantined"], str(d)[:300])
    check("eos sections", d["sections"]["interfaces"]["state"] == "observed"
          and d["sections"]["neighbours"]["state"] == "observed"
          and d["sections"]["vlans"]["state"] == "unsupported", str(d["sections"]))
    check("eos neighbour is ios drone",
          any(n["remote_host"] == "iosxe-router-1" for n in d["neighbours"]), str(d["neighbours"]))
    check("eos tofu trust", eos_exp["manifest"]["identity_trust"] == "unverified-tofu")

    r = collect(IOS_PORT, "run-ios-lab")
    check("collect iosxe lab", r.returncode == 0, r.stderr[-400:])
    ios_exp = json.load(open(os.path.join(tmp, "run-ios-lab.json")))
    d = ios_exp["devices"][0]
    check("iosxe tier lab + adapter", ios_exp["manifest"]["tier"] == "lab"
          and ios_exp["manifest"]["adapter"] == "cisco-iosxe")
    check("iosxe identity", d["hostname"] == "iosxe-router-1" and bool(d["serial"])
          and d["version"] == "1.0.0", str(d)[:300])
    check("iosxe neighbour is eos drone",
          any(n["remote_host"] == "eos-router-1" for n in d["neighbours"]), str(d["neighbours"]))

    # second collect same pin ok; collect via recording proxy = wire evidence
    r = collect(PROXY_PORT, "run-eos-proxy")
    check("collect via proxy", r.returncode == 0, r.stderr[-300:])
    check("proxy wire bytes", proxy_stats["connections"] >= 1
          and proxy_stats["bytes_c2s"] > 0 and proxy_stats["bytes_s2c"] > 0, str(proxy_stats))
    print("proxy stats", proxy_stats)

    # Populator contract on lab export
    plan_out = os.path.join(tmp, "plan-lab.json")
    r = subprocess.run([cargo, "run", "--offline", "--quiet", "--", "plan",
                        "--observed", os.path.join(tmp, "run-eos-lab.json"),
                        "--intended", "fixtures/intended.json",
                        "--mapping", "fixtures/mapping.json", "--out", plan_out],
                       cwd=POP, capture_output=True, text=True)
    check("populator plan on lab export", r.returncode == 0, r.stderr[-400:])
    if r.returncode == 0:
        print("lab plan counts", json.load(open(plan_out)).get("counts"))

    # write rejection: unknown/custom profile refused before any session
    r = collect(EOS_PORT, "run-bad", extra=["--profiles", "inventory,config-backup"])
    check("custom/config-backup profile rejected", r.returncode != 0)
    # identify mismatch quarantine
    r = subprocess.run([BIN, "collect-ssh", "--host", "127.0.0.1", "--port", str(EOS_PORT),
                        "--adapter", "cisco-iosxe", "--username", "admin",
                        "--cred-ref", "env:FORGEHARVEST_LAB_PW", "--state-dir", state,
                        "--run-id", "run-mismatch"], cwd=ROOT, env=env,
                       capture_output=True, text=True)
    check("identify mismatch quarantine", r.returncode != 0 and "quarantine" in r.stderr, r.stderr[-200:])
    # truncated: zero timeout
    r = collect(EOS_PORT, "run-trunc", extra=["--timeout-secs", "0"])
    check("truncated on timeout", r.returncode != 0, r.stderr[-200:])

    # auth breaker: 3 wrong, then correct still blocked, reset, ok
    for i in range(3):
        r = collect(IOS_PORT, f"run-badpw-{i}", pw_env="wrong-password-value")
    check("auth failures recorded", r.returncode != 0)
    r = collect(IOS_PORT, "run-breaker")
    check("breaker blocks correct password", r.returncode != 0 and "breaker" in r.stderr, r.stderr[-200:])
    r = subprocess.run([BIN, "breaker-reset", "--state-dir", state,
                        "--cred-ref", "env:FORGEHARVEST_LAB_PW",
                        "--endpoint", f"127.0.0.1:{IOS_PORT}", "--actor", "admin-1"],
                       cwd=ROOT, capture_output=True, text=True)
    check("breaker reset", r.returncode == 0, r.stderr)
    r = collect(IOS_PORT, "run-after-reset")
    check("collect after breaker reset", r.returncode == 0, r.stderr[-300:])

    # jump: drone refuses direct-tcpip forwarding (honest unverified success path)
    r = collect(IOS_PORT, "run-jump", extra=["--jump-host", "127.0.0.1", "--jump-port", str(EOS_PORT),
                "--jump-username", "admin", "--jump-cred-ref", "env:FORGEHARVEST_LAB_PW"])
    check("jump forwarding rejected by drone (labelled)", r.returncode != 0
          and "direct-tcpip" in r.stderr, r.stderr[-200:])

    # host-key change: restart EOS with fresh data dir (new host key), same port
    eos.terminate(); eos.wait(timeout=5); procs.remove(eos); time.sleep(0.5)
    eos2 = start_drone(eos_bin, "eos-router-1.cfg", "eos-fresh", EOS_PORT, 11611)
    check("eos restarted fresh key", wait_port(EOS_PORT))
    r = collect(EOS_PORT, "run-keychange")
    check("host-key change quarantine", r.returncode != 0 and "quarantine" in r.stderr, r.stderr[-300:])
    # repin with fingerprint from keyscan
    scan = subprocess.run(["ssh-keyscan", "-p", str(EOS_PORT), "127.0.0.1"],
                          capture_output=True, text=True)
    fp = subprocess.run(["ssh-keygen", "-lf", "-"], input=scan.stdout,
                        capture_output=True, text=True).stdout.split()[1]
    r = subprocess.run([BIN, "repin", "--state-dir", state, "--endpoint", f"127.0.0.1:{EOS_PORT}",
                        "--fingerprint", fp, "--actor", "admin-1", "--reason", "lab rebuild"],
                       cwd=ROOT, capture_output=True, text=True)
    check("repin audited", r.returncode == 0, r.stderr)
    r = collect(EOS_PORT, "run-after-repin")
    check("collect after repin", r.returncode == 0, r.stderr[-300:])
    if r.returncode == 0:
        exp = json.load(open(os.path.join(tmp, "run-after-repin.json")))
        check("trust pinned after repin", exp["manifest"]["identity_trust"] == "pinned")
    # evidence summary (no secrets)
    ev = {"proxy": proxy_stats, "eos_tier": eos_exp["manifest"]["tier"],
          "ios_tier": ios_exp["manifest"]["tier"],
          "eos_sections": {k: v["state"] for k, v in eos_exp["devices"][0]["sections"].items()},
          "ios_sections": {k: v["state"] for k, v in ios_exp["devices"][0]["sections"].items()}}
    os.makedirs(os.path.join(ROOT, "evidence"), exist_ok=True)
    json.dump(ev, open(os.path.join(ROOT, "evidence", "m2-summary.json"), "w"), indent=2)
finally:
    for p in procs:
        try: p.terminate()
        except Exception: pass
print(f"E2E M2 {passed}/{passed+failed} PASS")
sys.exit(1 if failed else 0)
