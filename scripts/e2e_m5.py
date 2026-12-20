#!/usr/bin/env python3
"""ForgeHarvest M5 E2E: bounded concurrency/backpressure 429, async worker
pool, circuit breaker, metrics/health, retention prune, backup/restore,
crash recovery, simulated bench 500. Simulated fleet only, tier fixture."""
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
tmp = tempfile.mkdtemp(prefix="forgeharvest-m5-")
state = os.path.join(tmp, "state")
tokens = {role: secrets.token_hex(16) for role in ["admin", "operator", "viewer", "consumer"]}
users = [{"name": f"{role}-1" if role != "consumer" else "populator", "role": role,
          "token_hash": hashlib.sha256(t.encode()).hexdigest(), "revoked": False}
         for role, t in tokens.items()]
users_path = os.path.join(tmp, "users.json"); json.dump(users, open(users_path, "w"))
def req(port, method, path, token=None, body=None):
    h = {"X-Harvest-Request": "1"}
    if token: h["Authorization"] = f"Bearer {token}"
    data = json.dumps(body).encode() if body is not None else None
    q = urllib.request.Request(f"http://127.0.0.1:{port}{path}", data=data, headers=h, method=method)
    try:
        with urllib.request.urlopen(q, timeout=15) as resp:
            return resp.status, resp.read().decode(), dict(resp.headers)
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode(), dict(e.headers)
def serve(port):
    p = subprocess.Popen([BIN, "serve", "--bind", f"127.0.0.1:{port}", "--users", users_path,
                          "--state-dir", state, "--no-ui"], cwd=ROOT,
                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    for _ in range(60):
        try:
            if req(port, "GET", "/api/v1/health", tokens["admin"])[0] == 200: break
        except Exception: time.sleep(0.1)
    return p
port = 18795
A, O, V, C = tokens["admin"], tokens["operator"], tokens["viewer"], tokens["consumer"]
proc = serve(port)
try:
    s, b, _ = req(port, "GET", "/api/v1/health", A)
    h = json.loads(b)
    check("health queue/breaker/ha", s == 200 and "queue_depth" in h and "none" in h["ha"], b[:200])
    s, b, _ = req(port, "GET", "/api/openapi.json", V)
    paths = json.loads(b)["paths"]
    check("openapi m5 paths", all(p in paths for p in
          ["/api/v1/metrics", "/api/v1/limits", "/api/v1/retention/prune",
           "/api/v1/backup", "/api/v1/recover"]), str(len(paths)))
    # device + limits
    s, b, _ = req(port, "POST", "/api/v1/devices", A, body={
        "id": "eos-sim", "host": "127.0.0.1", "adapter": "arista-eos",
        "transport": "fixture", "fixture_dir": "fixtures/eos", "site": "pune",
        "cred_ref": "env:SIM_PW", "status": "confirmed"})
    check("device with site", s == 201 and json.loads(b)["device"]["site"] == "pune", b[:200])
    s, b, _ = req(port, "PUT", "/api/v1/settings", A,
                  body={"queue_capacity": "2", "workers": "0",
                        "breaker_threshold": "2", "breaker_cooldown_secs": "60"})
    check("limits settings", s == 200, b[:200])
    check("bad limit rejected", req(port, "PUT", "/api/v1/settings", A,
          body={"queue_capacity": "0"})[0] == 400)
    s, b, _ = req(port, "GET", "/api/v1/limits", V)
    check("limits api", json.loads(b)["limits"]["queue_capacity"] == 2, b[:200])
finally:
    proc.terminate(); proc.wait(timeout=10)
# restart with workers=0 (paused queue): fill queue, next = 429 backpressure
proc = serve(port)
try:
    ids = []
    for i in range(2):
        s, b, _ = req(port, "POST", "/api/v1/jobs", O, body={
            "async": True, "device_id": "eos-sim", "job_id": f"job-q{i}",
            "run_id": f"run-q{i}"})
        ids.append(s)
    check("async enqueue 202 x2", ids == [202, 202], str(ids))
    s, b, hdrs = req(port, "POST", "/api/v1/jobs", O, body={
        "async": True, "device_id": "eos-sim", "job_id": "job-q3"})
    check("queue full 429 + Retry-After", s == 429 and "retry_after_secs" in b
          and hdrs.get("Retry-After") is not None, f"{s} {b[:150]} {hdrs.get('Retry-After')}")
    s, b, _ = req(port, "GET", "/api/v1/metrics", V)
    m = json.loads(b)
    check("metrics queue depth 2", m["queue_depth"] == 2 and m["db_bytes"] > 0, b[:200])
    s, b, _ = req(port, "GET", "/api/v1/metrics?format=prometheus", V)
    check("metrics prometheus", s == 200 and "forgeharvest_queue_depth 2" in b, b[:150])
    check("consumer metrics 403", req(port, "GET", "/api/v1/metrics", C)[0] == 403)
    # raise capacity + workers, restart drains queue
    req(port, "PUT", "/api/v1/settings", A, body={"queue_capacity": "100", "workers": "2"})
finally:
    proc.terminate(); proc.wait(timeout=10)
proc = serve(port)
try:
    done = False
    for _ in range(50):
        s, b, _ = req(port, "GET", "/api/v1/jobs", V)
        jobs = {j["id"]: j["status"] for j in json.loads(b)["jobs"]}
        if jobs.get("job-q0") == "done" and jobs.get("job-q1") == "done":
            done = True; break
        time.sleep(0.2)
    check("worker pool drains queued jobs", done, str(jobs))
    # circuit breaker: bad fixture device, threshold 2
    req(port, "POST", "/api/v1/devices", A, body={
        "id": "bad-1", "adapter": "bogus-adapter", "transport": "fixture",
        "fixture_dir": "fixtures/does-not-exist", "site": "breaker-site",
        "cred_ref": "env:BAD_PW", "status": "confirmed"})
    codes = [req(port, "POST", "/api/v1/collect", O,
                 body={"device_id": "bad-1", "run_id": f"run-bad{i}"})[0] for i in range(3)]
    check("breaker opens after threshold -> 429", codes[0] == 400 and codes[2] == 429, str(codes))
    s, b, _ = req(port, "GET", "/api/v1/health", A)
    check("health degraded breaker open", json.loads(b)["status"] == "degraded", b[:200])
    # retention prune: old finished job inserted directly
    db = sqlite3.connect(os.path.join(state, "forgeharvest.db"))
    db.execute("INSERT INTO jobs(id,device_id,kind,status,run_id,detail,created_at,updated_at,attempts,body_json)"
               " VALUES('job-ancient','eos-sim','manual','done','','','2020-01-01T00:00:00Z','2020-01-01T00:00:00Z',1,'{}')")
    db.commit(); db.close()
    s, b, _ = req(port, "POST", "/api/v1/retention/prune", A,
                  body={"retention_days": 30, "dry_run": True})
    check("prune dry-run counts", s == 200 and json.loads(b)["jobs_finished_prunable"] >= 1, b[:200])
    check("viewer prune 403", req(port, "POST", "/api/v1/retention/prune", V,
          body={"dry_run": False})[0] == 403)
    s, b, _ = req(port, "POST", "/api/v1/retention/prune", A,
                  body={"retention_days": 30, "dry_run": False})
    check("prune deletes old, audit kept", s == 200 and json.loads(b)["jobs_deleted"] >= 1
          and json.loads(b)["audit_pruned"] == 0, b[:200])
    # backup via API
    s, b, _ = req(port, "POST", "/api/v1/backup", A, body={})
    bk = json.loads(b)
    check("backup api + manifest", s == 201 and os.path.exists(bk["backup"])
          and os.path.exists(bk["manifest"]), b[:200])
    check("operator backup 403", req(port, "POST", "/api/v1/backup", O, body={})[0] == 403)
finally:
    proc.terminate(); proc.wait(timeout=10)
# CLI restore + recover + metrics (server stopped)
state2 = os.path.join(tmp, "state2")
r = subprocess.run([BIN, "restore", "--state-dir", state2, "--in", bk["backup"]],
                   cwd=ROOT, capture_output=True, text=True)
check("cli restore", r.returncode == 0 and json.loads(r.stdout)["integrity"] == "ok", r.stderr[-200:])
r = subprocess.run([BIN, "restore", "--state-dir", state2, "--in", bk["backup"]],
                   cwd=ROOT, capture_output=True, text=True)
check("restore refuses overwrite", r.returncode != 0)
db = sqlite3.connect(os.path.join(state, "forgeharvest.db"))
db.execute("INSERT INTO jobs(id,device_id,kind,status,run_id,detail,created_at,updated_at,attempts,body_json)"
           " VALUES('job-crashed','eos-sim','manual','running','run-crashed','','t','t',1,'{}')")
db.commit(); db.close()
r = subprocess.run([BIN, "recover", "--state-dir", state], cwd=ROOT,
                   capture_output=True, text=True)
check("cli recover interrupts running", r.returncode == 0
      and json.loads(r.stdout)["interrupted_jobs"] == ["job-crashed"], r.stdout[:200])
r = subprocess.run([BIN, "metrics", "--state-dir", state, "--prometheus"],
                   cwd=ROOT, capture_output=True, text=True)
check("cli metrics prometheus", "forgeharvest_devices" in r.stdout)
# simulated bench 500 x 2 cycles
bench_state = os.path.join(tmp, "bench-state")
r = subprocess.run([BIN, "bench", "--state-dir", bench_state, "--devices", "500",
                    "--cycles", "2", "--concurrency", "16", "--fake-ssh-ms", "2",
                    "--fail-every", "20", "--sites", "10"],
                   cwd=ROOT, capture_output=True, text=True)
rep = json.loads(r.stdout) if r.returncode == 0 else {}
check("bench 500 simulated", r.returncode == 0 and rep.get("total_ok") == 950
      and rep.get("total_failed") == 50 and rep.get("tier") == "fixture",
      r.stderr[-200:] + str(rep)[:200])
print(f"bench: {rep.get('devices_per_sec')} dev/s wall={rep.get('wall_ms')}ms "
      f"db={rep.get('db_bytes_after')} rss={rep.get('rss_bytes_after')}")
print(f"\n{passed}/{passed+failed} passed")
sys.exit(1 if failed else 0)
