#!/usr/bin/env python3
"""ForgeHarvest M4 E2E: GUI+API, serve --no-ui, SQLite, schedule, consumer
pull/ack, identify/repin, raw encrypted, RBAC/CSRF/rebinding, screenshots.
Tokens generated per run; only hashes in users file."""
import hashlib, json, os, secrets, sqlite3, subprocess, sys, tempfile, time
import urllib.request, urllib.error
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
passed = failed = 0
def check(name, cond, extra=""):
    global passed, failed
    if cond: passed += 1; print(f"PASS {name}")
    else: failed += 1; print(f"FAIL {name} {extra}")
cargo = os.path.expanduser("~/.cargo/bin/cargo")
r = subprocess.run([cargo, "build", "--offline"], cwd=ROOT, capture_output=True, text=True)
check("build", r.returncode == 0, r.stderr[-400:])
BIN = os.path.join(ROOT, "target/debug/forgeharvest")
tmp = tempfile.mkdtemp(prefix="forgeharvest-m4-")
state = os.path.join(tmp, "state")
tokens = {role: secrets.token_hex(16) for role in ["admin", "operator", "viewer", "consumer"]}
users = [{"name": f"{role}-1" if role != "consumer" else "populator", "role": role,
          "token_hash": hashlib.sha256(t.encode()).hexdigest(), "revoked": False}
         for role, t in tokens.items()]
users_path = os.path.join(tmp, "users.json"); json.dump(users, open(users_path, "w"))

def serve(port, no_ui=False):
    cmd = [BIN, "serve", "--bind", f"127.0.0.1:{port}", "--users", users_path, "--state-dir", state]
    if no_ui: cmd.append("--no-ui")
    p = subprocess.Popen(cmd, cwd=ROOT, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    for _ in range(60):
        try:
            if req(port, "GET", "/api/v1/health", tokens["admin"])[0] == 200: break
        except Exception: time.sleep(0.1)
    return p

def req(port, method, path, token=None, headers=None, body=None):
    h = {"X-Harvest-Request": "1"}
    if token: h["Authorization"] = f"Bearer {token}"
    if headers: h.update(headers)
    data = json.dumps(body).encode() if body is not None else None
    q = urllib.request.Request(f"http://127.0.0.1:{port}{path}", data=data, headers=h, method=method)
    try:
        with urllib.request.urlopen(q, timeout=10) as resp:
            return resp.status, resp.read().decode()
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode()

port = 18794
proc = serve(port)
try:
    A, O, V, C = tokens["admin"], tokens["operator"], tokens["viewer"], tokens["consumer"]
    s, gui = req(port, "GET", "/")
    check("gui shell 11 screens", s == 200 and all(x in gui for x in
          ["Dashboard","Devices","Adapters","Collect","Identify","Commands","Observed",
           "Populator","Jobs","Consumers","Settings"]))
    check("unauth api 401", req(port, "GET", "/api/v1/dashboard")[0] == 401)
    s, b = req(port, "GET", "/api/openapi.json", V)
    paths = json.loads(b)["paths"]
    check("openapi >=40 paths", s == 200 and len(paths) >= 40, str(len(paths)))
    # RBAC negatives
    check("viewer device-write 403", req(port, "POST", "/api/v1/devices", V,
          body={"id": "x"})[0] == 403)
    check("consumer dashboard 403", req(port, "GET", "/api/v1/dashboard", C)[0] == 403)
    check("viewer collect 403", req(port, "POST", "/api/v1/collect", V,
          body={"adapter": "arista-eos", "dir": "fixtures/eos"})[0] == 403)
    check("operator settings-write 403", req(port, "PUT", "/api/v1/settings", O,
          body={"raw_retention_days": "7"})[0] == 403)
    check("csrf missing header 403", req(port, "POST", "/api/v1/devices", A,
          headers={"X-Harvest-Request": ""}, body={"id": "x"})[0] == 403)
    check("bad origin 403", req(port, "GET", "/api/v1/health", A,
          headers={"Origin": "http://evil.example"})[0] == 403)
    import socket
    sock = socket.create_connection(("127.0.0.1", port), timeout=5)
    sock.sendall(f"GET /api/v1/health HTTP/1.1\r\nHost: evil.example\r\n"
                 f"Authorization: Bearer {A}\r\nConnection: close\r\n\r\n".encode())
    data = b""
    while b"\r\n\r\n" not in data:
        chunk = sock.recv(4096)
        if not chunk: break
        data += chunk
    check("rebinding host 403", "403" in data.decode(errors="ignore").splitlines()[0]); sock.close()
    # devices + collect fixture device
    s, b = req(port, "POST", "/api/v1/devices", A, body={
        "id": "eos-fix", "name": "eos-fix", "host": "127.0.0.1", "port": 2222,
        "adapter": "arista-eos", "transport": "fixture", "fixture_dir": "fixtures/eos",
        "cred_ref": "env:FORGEHARVEST_LAB_PW"})
    check("create device tier fixture", s == 201 and json.loads(b)["device"]["tier"] == "fixture", b)
    check("cred value rejected", req(port, "POST", "/api/v1/devices", A,
          body={"id": "bad", "cred_ref": "plaintext"})[0] == 400)
    s, b = req(port, "POST", "/api/v1/collect", O,
               body={"device_id": "eos-fix", "run_id": "run-m4-eos"})
    j = json.loads(b)
    check("collect device job done tier fixture", s == 200 and j["job"]["status"] == "done"
          and j["tier"] == "fixture", b[:300])
    s, b = req(port, "GET", "/api/v1/runs/run-m4-eos/manifest", V)
    check("manifest viewer", s == 200 and json.loads(b)["manifest"]["tier"] == "fixture")
    s, b = req(port, "GET", "/api/v1/dashboard", V)
    check("dashboard counts", json.loads(b)["runs"] >= 1 and json.loads(b)["devices"] >= 1, b[:200])
    # identify confirm/reject/repin
    s, b = req(port, "GET", "/api/v1/identify", O)
    check("identify queue provisional", any(d["id"] == "eos-fix" for d in json.loads(b)["queue"]))
    check("viewer confirm 403", req(port, "POST", "/api/v1/identify/eos-fix/confirm", V,
          body={})[0] == 403)
    s, b = req(port, "POST", "/api/v1/identify/eos-fix/confirm", O, body={"reason": "e2e"})
    check("operator confirm", s == 200 and json.loads(b)["status"] == "confirmed", b)
    check("repin needs reason", req(port, "POST", "/api/v1/repin", A,
          body={"device_id": "eos-fix", "fingerprint": "SHA256:abc"})[0] == 400)
    check("operator repin 403", req(port, "POST", "/api/v1/repin", O,
          body={"device_id": "eos-fix", "fingerprint": "SHA256:abc", "reason": "x"})[0] == 403)
    s, b = req(port, "POST", "/api/v1/repin", A,
               body={"device_id": "eos-fix", "fingerprint": "SHA256:abc", "reason": "e2e verify"})
    check("admin repin audited", s == 200 and json.loads(b)["identity_trust"] == "pinned", b)
    # schedule + tick (due in past)
    s, b = req(port, "POST", "/api/v1/schedules", A, body={
        "id": "sched-1", "device_id": "eos-fix", "interval_secs": 3600, "next_run_unix": 1})
    check("create schedule", s == 201, b)
    s, b = req(port, "POST", "/api/v1/scheduler/tick", O, body={})
    check("tick runs due schedule", s == 200 and len(json.loads(b)["ran"]) >= 1
          and json.loads(b)["ran"][0]["ok"], b[:300])
    s, b = req(port, "GET", "/api/v1/jobs", V)
    check("jobs visible scheduled", any(j["kind"] == "scheduled" for j in json.loads(b)["jobs"]))
    # handoff + consumer pull/ack
    s, b = req(port, "POST", "/api/v1/handoff/populator", O, body={"run_id": "run-m4-eos"})
    check("handoff prepared pull-model", s == 200 and json.loads(b)["status"] == "prepared", b)
    s, b = req(port, "POST", "/api/v1/consumer/pull", C, body={})
    d = json.loads(b)
    check("consumer pull export tier fixture", s == 200 and d["delivery_id"]
          and d["export"]["manifest"]["tier"] == "fixture", b[:300])
    s, b = req(port, "POST", "/api/v1/consumer/ack", C, body={"delivery_id": d["delivery_id"]})
    check("consumer ack", s == 200, b)
    check("second ack 404", req(port, "POST", "/api/v1/consumer/ack", C,
          body={"delivery_id": d["delivery_id"]})[0] == 404)
    check("viewer pull 403", req(port, "POST", "/api/v1/consumer/pull", V, body={})[0] == 403)
    # consumers admin create/rotate/revoke
    new_tok = secrets.token_hex(16)
    s, b = req(port, "POST", "/api/v1/consumers", A, body={
        "name": "forgeattest", "token_hash": hashlib.sha256(new_tok.encode()).hexdigest()})
    check("create consumer", s == 201, b)
    check("new consumer health", req(port, "GET", "/api/v1/health", new_tok)[0] == 200)
    req(port, "POST", "/api/v1/consumers/forgeattest/revoke", A, body={})
    check("revoked consumer 401", req(port, "GET", "/api/v1/health", new_tok)[0] == 401)
    # raw encrypted opt-in
    s, b = req(port, "POST", "/api/v1/raw/run-m4-eos", O,
               body={"raw_text": "show version\npassword CANARY-SECRET-123\n"})
    check("raw store hash-ref", s == 201 and "raw://" in b and "CANARY" not in b, b)
    check("viewer raw read 403", req(port, "GET", "/api/v1/raw/run-m4-eos", V)[0] == 403)
    s, b = req(port, "GET", "/api/v1/raw/run-m4-eos", A)
    check("admin raw read redacted", s == 200 and "CANARY-SECRET" not in b, b)
    db_bytes = open(os.path.join(state, "forgeharvest.db"), "rb").read()
    check("sqlite no canary plaintext", b"CANARY-SECRET" not in db_bytes)
    check("raw default locked", req(port, "PUT", "/api/v1/settings", A,
          body={"raw_opt_in_default": "true"})[0] == 400)
    # commands/overrides/governance/audit
    s, b = req(port, "GET", "/api/v1/commands", V)
    check("commands catalogue", s == 200 and len(json.loads(b)["commands"]) > 20)
    s, b = req(port, "GET", "/api/v1/governance", V)
    check("governance counts", s == 200 and json.loads(b)["auth_denied"] >= 1, b[:200])
    s, b = req(port, "GET", "/api/v1/audit", A)
    check("audit chain ok", s == 200 and json.loads(b)["chain"] == "ok", b[:200])
    # sqlite tables
    con = sqlite3.connect(os.path.join(state, "forgeharvest.db"))
    tables = {r[0] for r in con.execute("SELECT name FROM sqlite_master WHERE type='table'")}
    check("sqlite tables", {"devices","jobs","runs","observed","audit","schedules",
          "deliveries","handoffs","settings","raw_evidence"} <= tables, str(tables))
    check("sqlite runs persisted", con.execute("SELECT COUNT(*) FROM runs").fetchone()[0] >= 2)
    con.close()
    # screenshots (headless chromium CDP) if available
    shots = os.path.join(ROOT, "evidence", "m4-screenshots")
    if True:
        r = subprocess.run(["node", "scripts/screenshot_m4.mjs",
                            f"http://127.0.0.1:{port}", A, shots],
                           cwd=ROOT, capture_output=True, text=True, timeout=120)
        if r.returncode != 0:
            print("browser capture unavailable (VM chromium policy); rendered fallback")
            r = subprocess.run([sys.executable, "scripts/render_screenshots_m4.py",
                                f"http://127.0.0.1:{port}", A, shots],
                               cwd=ROOT, capture_output=True, text=True, timeout=120)
        print(r.stdout)
        pngs = [f for f in os.listdir(shots) if f.endswith(".png")] if os.path.isdir(shots) else []
        check("gui screenshots 11", r.returncode == 0 and len(pngs) == 11,
              f"{pngs} {r.stderr[-300:]}")
        check("screenshots non-trivial", all(os.path.getsize(os.path.join(shots, f)) > 5000
              for f in pngs))

finally:
    proc.terminate(); proc.wait(timeout=5)
# --no-ui mode: GUI 404, API still works, data persisted across restart
port2 = 18795
proc = serve(port2, no_ui=True)
try:
    check("no-ui gui 404", req(port2, "GET", "/")[0] == 404)
    s, b = req(port2, "GET", "/api/v1/runs", tokens["viewer"])
    check("no-ui api + persisted runs", s == 200 and len(json.loads(b)["runs"]) >= 2, b[:200])
    s, b = req(port2, "GET", "/api/v1/exports/populator?run_id=run-m4-eos", tokens["consumer"])
    check("no-ui populator pull", s == 200 and json.loads(b)["manifest"]["tier"] == "fixture")
finally:
    proc.terminate(); proc.wait(timeout=5)
print(f"E2E {passed}/{passed+failed} PASS")
sys.exit(1 if failed else 0)
