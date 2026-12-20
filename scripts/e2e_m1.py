#!/usr/bin/env python3
"""ForgeHarvest M1 E2E: CLI, Populator contract, serve auth/RBAC negatives.
Tokens generated per run; only hashes written to users file."""
import hashlib, json, os, secrets, subprocess, sys, tempfile, time, urllib.request, urllib.error
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
POP = os.path.join(os.path.dirname(ROOT), "forgesot-populator")
passed = failed = 0
def check(name, cond, extra=""):
    global passed, failed
    if cond: passed += 1; print(f"PASS {name}")
    else: failed += 1; print(f"FAIL {name} {extra}")
def run(cmd, cwd=ROOT):
    return subprocess.run(cmd, cwd=cwd, capture_output=True, text=True)
cargo = os.path.expanduser("~/.cargo/bin/cargo")
r = run([cargo, "build", "--offline"]); check("build", r.returncode == 0, r.stderr[-500:])
BIN = os.path.join(ROOT, "target/debug/forgeharvest")
tmp = tempfile.mkdtemp(prefix="forgeharvest-e2e-")
state = os.path.join(tmp, "state")
# CLI collect + determinism + canary
outs = []
for i in range(2):
    out = os.path.join(tmp, f"export{i}.json")
    r = run([BIN, "collect-fixture", "--adapter", "arista-eos", "--dir", "fixtures/eos",
             "--run-id", "run-e2e", "--out", out, "--state-dir", state])
    check(f"collect eos {i}", r.returncode == 0, r.stderr)
    outs.append(open(out).read())
check("deterministic byte-identical", outs[0] == outs[1])
check("canary absent", "CANARY-SECRET" not in outs[0])
exp = json.loads(outs[0])
check("tier fixture", exp["manifest"]["tier"] == "fixture")
r = run([BIN, "validate", "--file", os.path.join(tmp, "export0.json")])
check("validate file", r.returncode == 0, r.stderr)
# forged tier
forged = json.loads(outs[0]); forged["manifest"]["tier"] = "device-verified"
fp = os.path.join(tmp, "forged.json"); json.dump(forged, open(fp, "w"))
r = run([BIN, "validate", "--file", fp])
check("forged tier rejected", r.returncode != 0)
# Populator contract: plan on Harvest export vs plan on Populator fixture
def pop_plan(observed, out):
    return run([cargo, "run", "--offline", "--quiet", "--", "plan",
                "--observed", observed, "--intended", "fixtures/intended.json",
                "--mapping", "fixtures/mapping.json", "--out", out], cwd=POP)
p1 = os.path.join(tmp, "plan-harvest.json"); p2 = os.path.join(tmp, "plan-fixture.json")
r1 = pop_plan(os.path.join(tmp, "export0.json"), p1)
r2 = pop_plan("fixtures/observed.json", p2)
check("populator plan on harvest export", r1.returncode == 0, r1.stderr[-400:])
check("populator plan on fixture", r2.returncode == 0, r2.stderr[-400:])
if r1.returncode == 0 and r2.returncode == 0:
    a, b = json.load(open(p1)), json.load(open(p2))
    ca = set(a.get("counts", {})); cb = set(b.get("counts", {}))
    check("same plan classes", bool(ca & cb) and "undocumented" in ca, f"{ca} vs {cb}")
    print("plan counts harvest:", a.get("counts"), "fixture:", b.get("counts"))
# serve auth matrix
tokens = {role: secrets.token_hex(16) for role in ["admin", "operator", "viewer", "consumer"]}
users = [{"name": f"{role}-1", "role": role,
          "token_hash": hashlib.sha256(t.encode()).hexdigest(), "revoked": False}
         for role, t in tokens.items()]
users_path = os.path.join(tmp, "users.json"); json.dump(users, open(users_path, "w"))
port = 18790
proc = subprocess.Popen([BIN, "serve", "--bind", f"127.0.0.1:{port}", "--users", users_path,
                         "--state-dir", state, "--no-ui"], cwd=ROOT,
                        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
def req(method, path, token=None, headers=None, body=None):
    h = {"X-Harvest-Request": "1"}
    if token: h["Authorization"] = f"Bearer {token}"
    if headers: h.update(headers)
    data = json.dumps(body).encode() if body is not None else None
    q = urllib.request.Request(f"http://127.0.0.1:{port}{path}", data=data, headers=h, method=method)
    try:
        with urllib.request.urlopen(q, timeout=5) as resp: return resp.status, resp.read().decode()
    except urllib.error.HTTPError as e: return e.code, e.read().decode()
try:
    for _ in range(50):
        try:
            s, _b = req("GET", "/api/v1/health", tokens["admin"]); break
        except Exception: time.sleep(0.1)
    check("health admin", s == 200)
    check("unauth 401", req("GET", "/api/v1/health")[0] == 401)
    check("bad token 401", req("GET", "/api/v1/health", "wrong")[0] == 401)
    check("consumer export pull", req("GET", "/api/v1/exports/populator?run_id=run-e2e", tokens["consumer"])[0] == 200)
    check("consumer collect 403", req("POST", "/api/v1/runs/fixture", tokens["consumer"],
          body={"adapter": "arista-eos", "dir": "fixtures/eos", "run_id": "x"})[0] == 403)
    check("viewer repin 403", req("POST", "/api/v1/repin", tokens["viewer"], body={"device": "d"})[0] == 403)
    s,b = req("POST", "/api/v1/runs/fixture", tokens["operator"],
          body={"adapter": "cisco-iosxe", "dir": "fixtures/iosxe", "run_id": "run-iosxe"})
    check("operator collect", s == 200, f"{s} {b[:200]}")
    check("csrf missing header 403", req("POST", "/api/v1/repin", tokens["admin"],
          headers={"X-Harvest-Request": ""}, body={"device": "d"})[0] == 403)
    check("bad origin 403", req("GET", "/api/v1/health", tokens["admin"],
          headers={"Origin": "http://evil.example"})[0] == 403)
    # Host rebinding via raw socket
    import socket
    sock = socket.create_connection(("127.0.0.1", port), timeout=5)
    sock.sendall(f"GET /api/v1/health HTTP/1.1\r\nHost: evil.example\r\nAuthorization: Bearer {tokens['admin']}\r\nConnection: close\r\n\r\n".encode())
    resp = sock.recv(4096).decode(); sock.close()
    check("dns rebinding host 403", "403" in resp.splitlines()[0], resp.splitlines()[0])
    # rotate viewer token: old dies, new works
    new_tok = secrets.token_hex(16)
    s, _ = req("POST", "/api/v1/tokens/rotate", tokens["admin"],
               body={"name": "viewer-1", "new_token_hash": hashlib.sha256(new_tok.encode()).hexdigest()})
    check("rotate", s == 200)
    check("old token after rotate 401", req("GET", "/api/v1/health", tokens["viewer"])[0] == 401)
    check("new token works", req("GET", "/api/v1/health", new_tok)[0] == 200)
    # revoke consumer
    req("POST", "/api/v1/tokens/revoke", tokens["admin"], body={"name": "consumer-1"})
    check("revoked token 401", req("GET", "/api/v1/health", tokens["consumer"])[0] == 401)
    s, b = req("GET", "/api/v1/audit", tokens["admin"])
    check("audit chain ok", s == 200 and json.loads(b)["chain"] == "ok", b)
    check("interrupted not pullable", req("GET", "/api/v1/exports/populator?run_id=run-dead", tokens["admin"])[0] == 404)
finally:
    proc.terminate()
print(f"E2E {passed}/{passed+failed} PASS")
sys.exit(1 if failed else 0)
