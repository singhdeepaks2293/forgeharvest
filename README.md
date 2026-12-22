# ForgeHarvest (working name) — M6 Molecule SSO

Separate read-only network collector. **M1 = schema + fixture +
Populator contract + authenticated API. M2 = SSH lab EOS/IOS-XE.
M3 = NX-OS/Junos/SR OS/SR Linux/FortiOS/PAN-OS adapters + SNMP +
eAPI structured + parser overrides. M4 = GUI/API ops completion.
M5 = scale/soak (bounded concurrency, backpressure, retention,
backup/restore, crash recovery, simulated-fleet bench).
M6 = Molecule OIDC relying party (SSO, break-glass local kept).**
Plan v2.1 agreed 3/3 (Muse + Qwen4-Max + ChatGPT), 2026-12-20.
Owner: Deepak Singh. Contributor: Muse.

## ForgeReplica broker client (mock-verified; live smoke owed)
- Credential ref `forgereplica:<device>` (device record, `collect-ssh`,
  `collect-snmp`, jump ref) leases via
  `POST /api/credentials/lease` (adapter/operator bearer, opaque
  reference only) and redeems over the per-identity Unix socket
  (u32-BE length-prefixed JSON). Plaintext lives only in Harvest memory
  for the direct device auth exchange — never logged/stored/REST,
  ForgeReplica never proxies transport. Replay/scope/identity/socket
  mismatch, expiry, or plaintext in a lease response all fail closed;
  no fallback to `env:` (existing env-vault path unchanged).
- Config: `FORGEREPLICA_API` + `FORGEREPLICA_ADAPTER_TOKEN` (env only,
  never argv) + optional `FORGEREPLICA_IDENTITY`; CLI overrides
  `--forgereplica-api/--forgereplica-identity`. http API is loopback-only
  (bearer in clear), https anywhere. Broker username wins for
  `forgereplica:` SSH targets; `unknown1` is never lease-able.
- Smoke (metadata only, burns one single-use lease, prints no secret):
  `forgeharvest broker-check --forgereplica-device leaf1`.
  Verified vs mock lease/redeem in `tests/forgereplica.rs` (11 tests);
  live ForgeReplica smoke not yet run — not a device-verified claim.
  SNMPv3 wire and enable-auth dialogue remain unimplemented in Harvest
  (client enum supports both operations; collect uses ssh-auth/snmp-v2c).

## M6 Molecule SSO (OIDC relying party, verified vs fake issuer)
- **Config (env only, secret never logged/stored):**
  `MOLECULE_OIDC_ISSUER`, `MOLECULE_OIDC_CLIENT_ID=forgeharvest`,
  `MOLECULE_OIDC_CLIENT_SECRET`, `MOLECULE_OIDC_REDIRECT_URI`
  (e.g. `http://127.0.0.1:8790/auth/oidc/callback`). All of issuer +
  secret + redirect URI required; unset/partial = SSO off, OIDC
  routes 503, GUI button hidden, break-glass local token unchanged.
- **Trusted Hosts (GUI/API/OIDC callback):** loopback
  (`localhost`, `127.0.0.1`, `[::1]`) is always allowed. Serving the
  GUI/callback at a LAN address additionally requires the exact host
  in `FORGEHARVEST_ALLOWED_HOSTS`, e.g.
  `FORGEHARVEST_ALLOWED_HOSTS=192.168.1.18` with redirect URI
  `http://192.168.1.18:<port>/auth/oidc/callback`. Comma-separated
  exact host names/IPs only — no wildcards, schemes, paths, or suffix
  matching; an entry may pin a port (`192.168.1.18:30882`), otherwise
  that exact host is trusted on any port. Invalid values fail serve
  startup; every other Host still gets 403 `host not allowed`, and a
  present Origin must match the Host authority.
- **Routes:** `GET /auth/oidc/status` (public, configured? only),
  `GET /auth/oidc/login` (302 to issuer; state + nonce + PKCE S256,
  scope `openid profile email`), `GET /auth/oidc/callback`
  (single-use state, code exchange with `client_secret_post` + PKCE
  verifier, id_token verified, session cookie, 302 `/`),
  `GET|POST /auth/oidc/logout` (server session deleted, cookie
  cleared, issuer `end_session_endpoint` redirect when advertised).
  **66 routes / 54 OpenAPI paths.**
- **id_token / Bearer verification:** discovery document (issuer must
  match exactly) + JWKS cached 5 min, refreshed once on unknown
  `kid` (key rotation); **ES256 only** (other algs rejected),
  signature, `iss`, `aud` = client id (string or array; `azp`
  checked when present), `exp`/`nbf`/`iat` with **60s skew**, `nonce`
  on callback. API `Authorization: Bearer <JWT>` uses the same
  verification (no nonce); viewer Bearer is read-only (existing RBAC).
- **Role mapping:** Molecule `admin`->admin, `l3`->operator,
  `operator`->operator, `viewer`->viewer (claim `role`, or highest
  mapped entry of `roles`). Unmapped roles (l1/l2/…) are denied 403.
  l3 is operator, not admin: no consumers/settings/repin/raw.
- **Shadow user + session:** SQLite `oidc_users` keyed by `sub`
  (name/roles only, **no password, no token**), `oidc_sessions`
  (sha256 of cookie token at rest, 12h), cookie `fh_session`
  HttpOnly + SameSite=Lax (+Secure when redirect URI is https).
  Role re-applied on every login and Bearer verify — a downgrade in
  Molecule lands on next login **and** on live sessions.
- **Break-glass:** local users-file tokens (admin/operator/viewer/
  consumer) work exactly as before, with or without SSO configured;
  consumer pull/ack tokens unchanged. Auth order: local token, then
  OIDC Bearer JWT, then session cookie. CSRF header + Origin/Host
  defences unchanged (POST logout needs the CSRF header too).
  **Admin collision:** a local `name=admin, role=admin` token account
  migrates to the **`breakglass-admin`** identity (token value,
  `token_hash`, role, and `revoked` preserved exactly; health/audit
  show `breakglass-admin`), so a Molecule OIDC user with
  `preferred_username=admin` stays a separate shadow `admin` with
  role admin (callback session + Bearer JWT). The migration is
  applied in memory on **every** users-file load, so a read-only
  secret mount that keeps serving the pre-migration file still
  works; serve startup additionally persists the renamed file
  best-effort when writable, and warns + continues in-memory when
  it is not. Only the exact `admin`+`admin` pair is renamed — a
  consumer/viewer/operator named `admin` is untouched. If a
  different `breakglass-admin` account already exists, startup/load
  **fails loudly** (`users conflict: …`); accounts are never merged
  or dropped — rename or remove one manually. Token rotate/revoke
  by name uses `breakglass-admin` after migration.
- **GUI:** "Login with Molecule" button appears only when
  `/auth/oidc/status` says configured; break-glass token field kept
  (labelled `breakglass-admin`); Sign out clears the SSO session.
  Cookie session auto-loads.
- Tests: cargo **67/67** (M1 13 + M2 9 + M3 11 + M4 5 + M5 8 + M6 7
  + ForgeReplica broker 11 + binary unit 3, incl. configured lab-IP
  Host GUI + full OIDC callback and exact-host rejection cases);
  M6 runs the real binary against a fake ES256 issuer: callback
  roles admin/l3/operator/viewer, downgrade incl. live session,
  expired, wrong aud, state mismatch + replay, nonce mismatch,
  unmapped role, Bearer viewer read-only, logout, break-glass with
  and without SSO, local `admin`/`admin` migrating to
  `breakglass-admin` (persisted + in-memory on re-load, OIDC
  `admin` shadow separate via callback/Bearer), and the
  `breakglass-admin` conflict failing startup/load. E2E M4 48/48,
  M5 25/25 regression.
- **Not yet real:** no live Molecule issuer tested (fake issuer only,
  tier honest); issuer must serve discovery/JWKS/token + ES256
  id_tokens with a `role` claim and accept `client_secret_post`.
  Register client `forgeharvest` + the exact redirect URI in
  Molecule before enabling. No commit/push/deploy in M6 build.

### Replicate M6 (simple steps)
1. `export PATH=$HOME/.cargo/bin:$PATH && cargo test --offline --test m6`
2. Set the four `MOLECULE_OIDC_*` env vars (secret from vault, never
   commit it), then `serve` as in M4 and open the GUI: the
   "Login with Molecule" button appears; break-glass still works.
3. API: `curl -H "Authorization: Bearer <Molecule JWT>" /api/v1/health`.

## M5 scale/soak (verified this machine, simulated fleet)
- **Bounded concurrency:** admission control global (16) / per-site (4) /
  per-credential (4) / per-device (1, single-flight), all settings-tunable
  (`PUT /api/v1/settings`, validated ranges); saturated scope = **429**
  with `retry_after_secs` + `Retry-After` header. Devices carry `site`.
- **Queue backpressure:** `queue_capacity` (1000) on queued+running jobs;
  full = 429, never unbounded growth. Async jobs (`POST /api/v1/jobs`
  `{"async":true}` -> 202) run on a bounded worker pool (`workers`, 0 =
  paused queue); sync job contract from M4 unchanged. Serve is threaded.
- **Jitter:** deterministic hash jitter spreads schedule next-runs and
  retry-after values (no fleet stampede, reproducible).
- **Circuit breaker:** per site+credential, persisted; threshold failures
  (5) open it for cooldown (300s), collect = 429, health = `degraded`,
  success resets. (Auth breaker from M2 is separate and unchanged.)
- **Retention/prune:** `POST /api/v1/retention/prune` (admin, dry-run
  default) + `prune` CLI; old runs (latest per device always kept),
  acked deliveries, finished jobs, handoffs, expired raw. Audit never pruned.
- **Metrics/health:** `GET /api/v1/metrics` (+ `?format=prometheus`),
  `GET /api/v1/limits`, health carries queue depth/breakers/DB bytes/
  consumer lag. **61 routes / 50 OpenAPI paths.**
- **Backup/restore:** `backup` CLI + `POST /api/v1/backup` (VACUUM INTO +
  sha256 manifest); `restore` CLI verifies hash + integrity + tables,
  refuses overwrite without `--force` (old DB kept aside). SQLite only:
  users/pins/raw.key are separate state.
- **Crash recovery:** serve startup + `recover` CLI/API: running jobs ->
  `interrupted` (explicit retry only, never auto), partial `.tmp` exports
  removed, interrupted runs never pullable.
- **Bench/soak (simulated):** `bench` CLI, fixture parse + simulated SSH
  latency + failure injection. 500x2: 950 ok, 687 dev/s; **5000x1: 4900 ok,
  841 dev/s, DB 22.3 MB, RSS 20.8 MB**; soak 500x10: 4750 ok, DB linear
  ~2.1 MB/cycle, RSS flat. Consumer-pull O(n) scan found by bench and
  fixed to indexed claim (drain-100 3896 -> 279 ms). Full report:
  `docs/m5-bench-report.md`. **No HA claim** (single binary/SQLite).
- Tests: cargo **46/46** (M1 13 + M2 9 + M3 11 + M4 5 + M5 8);
  E2E M5 **25/25**, M1 27/27, M4 48/48 regression.

### Replicate M5 (simple steps)
1. `export PATH=$HOME/.cargo/bin:$PATH && cargo test --offline`
2. `python3 scripts/e2e_m5.py`
3. `./target/debug/forgeharvest bench --state-dir /tmp/fh-bench5000 --devices 5000 --cycles 1 --concurrency 32 --fake-ssh-ms 5 --fail-every 50 --sites 20`
4. `./target/debug/forgeharvest metrics --state-dir /tmp/fh-bench5000`
5. Backup/restore: `backup --state-dir S --out /tmp/bk.db`, then
   `restore --state-dir S2 --in /tmp/bk.db`. Prune: `prune --state-dir S --dry-run`.

## M4 GUI/API ops (verified this machine)
- `serve` = GUI + API, `serve --no-ui` = API only (GUI 404, API same).
  GUI is an API client: 11 screens (Dashboard, Devices, Adapters,
  Collect, Identify, Commands, Observed, Populator, Jobs, Consumers,
  Settings); **every GUI action has an API route** — 56 routes /
  45 OpenAPI paths at `GET /api/openapi.json` (route table is the
  single source for OpenAPI).
- **SQLite persistence** (`<state-dir>/forgeharvest.db`): devices,
  jobs, runs, observed exports, audit, schedules, consumer
  deliveries, handoffs, settings, raw evidence, parser overrides.
  Pre-M4 finalized export files are imported on startup; data
  survives restart (E2E proves GUI mode then `--no-ui` restart).
- Auth/RBAC server-side on every API request (loopback included):
  admin (devices/schedules/consumers/settings/re-pin/raw),
  operator (collect/confirm/reject/handoff), viewer (read),
  consumer (pull/ack/export only). CSRF header + Origin + Host
  DNS-rebinding defence; token rotate/revoke; hashes only at rest.
- Collect from GUI/API: fixture device, SSH device (real M2/M3 SSH
  path, tier `lab` only for actual drone sessions), SNMP device.
  Job queued/running/done/failed, per-device single-flight,
  cancel queued, retry failed (never auth/identify/fingerprint).
- Schedule: Harvest owns it (D5); background scheduler thread +
  `POST /api/v1/scheduler/tick`; scheduled collect is read-only and
  never triggers Populator apply/ticket. Interval >=60s.
- Identify/quarantine queue with confirm/reject; re-pin admin +
  fingerprint + reason, audited; breaker reset admin, audited.
- Consumers: create/rotate/revoke (token hash in, value never
  stored/shown), delivery queue, pull finalized export + ack
  (second ack 404). Populator handoff is pull-model: Harvest never
  pushes into Populator/ForgeSoT.
- Raw evidence opt-in only (D1, default locked off in settings):
  redacted before storage, AES-256-GCM ciphertext in SQLite,
  hash-ref only, admin read audited, retention expiry deletes.
- Tests: cargo **38/38** (M1 13 + M2 9 + M3 11 + M4 5);
  E2E M4 **48/48** both modes; E2E M1 **27/27** regression.
- Screenshots: `evidence/m4-screenshots/gui-*.png` (11) rendered
  from live API data — headless Chromium is policy-blocked in this
  VM, so these are labelled rendered, not browser-captured;
  `scripts/screenshot_m4.mjs` does true CDP browser capture on a
  normal Linux box. Dockerfile added, **not build-verified**.

### Replicate M4 (simple steps)
1. `export PATH=$HOME/.cargo/bin:$PATH && cargo test --offline`
2. `python3 scripts/e2e_m4.py`
3. Make a users file with token hashes only (see e2e_m4.py for shape),
   then `./target/debug/forgeharvest serve --bind 127.0.0.1:8790
   --users /tmp/fh-users.json --state-dir /tmp/fh-state`
4. Open http://127.0.0.1:8790/ , paste token, Sign in.
   API-only: add `--no-ui`. OpenAPI: `GET /api/openapi.json` + Bearer.

## Verified (lab, this machine)
- M3: cargo 33/33; E2E M1 27/27, M2 28/28, M3 32/32 (M4 counts above).
- **M3 tiers per vendor:** Junos + FortiOS **lab** (live drone SSH
  collect, identify auto, sections observed; Junos neighbours
  `unsupported` on drone, FortiOS vlans/vrfs/neighbours unsupported);
  NX-OS, SR OS, SR Linux, PAN-OS **fixture** parsers/catalogues;
  EOS/IOS-XE lab (M2). Populator `plan` contract passes per vendor
  fixture. Capability matrix: `docs/capability-matrix.json`
  (`forgeharvest capabilities`).
- **SNMP:** v2c GET/GETNEXT/WALK inventory/interfaces/IPs verified
  vs fake UDP agent (tier=fixture, plaintext warning stamped,
  serial unknown = quarantine); SET rejected, never sent;
  v3 authPriv model validated (SHA-256/AES-128, refs only), wire
  USM not implemented, no silent v2c downgrade. Drone SNMP attempt
  refused — no real-agent claim.
- eAPI JSON structured fixture (`collect-structured`); parser
  overrides parse-only/versioned, lab tier demoted to fixture when
  an override is used.
- **Live SSH collect from local NetworkSandbox drones** (EOS 12222,
  IOS-XE 12223 in E2E): identify auto (provisional), session-init
  `terminal length 0`, static catalogue only
  (inventory/interfaces/ips/vlans/vrfs/neighbours), shell channel with
  prompt sentinel, tier **`lab`** stamped only for these actual sessions.
- Both drones: inventory/interfaces/ips/vrfs/neighbours `observed`,
  LLDP neighbours cross-verified (each sees the other), **vlans
  `unsupported`** — drone `show vlan` is a not-implemented stub,
  reported honestly, never empty-as-absent.
- Host-key pinning: first seen = `unverified-tofu` recorded in
  `pins.json`; fresh-data-dir restart (new key) = quarantine;
  `repin --actor --reason` audited, then trust `pinned`.
- Credentials: `env:VAR` vault ref only, lease, vault-down fail-closed,
  per-credential+endpoint breaker (3 auth failures → blocked even with
  correct password → named-user `breaker-reset` → collect works).
- Write rejection: custom/config-backup profile refused; catalogue lint
  rejects configure/debug/pipe-write/tech-support before the wire.
- Identify mismatch (EOS device, IOS-XE adapter requested) = quarantine.
  Zero timeout = truncated failure, never partial-as-complete.
- **Populator contract on lab export:** Populator `plan` runs unchanged
  on the EOS lab export (counts: baseline-create 1,
  direct-delete allowed/blocked 1/1, documented-not-observed 2).
- Wire evidence: recording-proxy byte counts in
  `evidence/m2-summary.json`; true pcap impossible in VM
  (no tcpdump, CAP_NET_RAW dropped) — see `CAPTURE-LOG.md`, pcap owed
  on owner's server.

## Honest labels / not yet real
- Tier `lab` = drone/emulator SSH only. **Not device-verified**, no real
  hardware, no prod. Fixture collect still stamps `fixture`.
- Jump host: direct-tcpip code path implemented and exercised, but the
  drone **rejects forwarding** (`AdministrativelyProhibited`), so a
  successful jump collect is **unverified**.
- Vault is env-ref only (no LightVault/molecule lease API yet);
  device account scope stamped unknown/broader-possible.
- No NETCONF/gNMI, config-backup absent v1 (D7),
  custom commands banned v1 (D4), raw parsed-only default (D1).

## Replicate (simple steps)
```bash
export PATH=$HOME/.cargo/bin:$PATH
cargo test --offline
python3 scripts/e2e_m3.py   # vendor fixtures, Junos/Forti drones, fake SNMP
python3 scripts/e2e_m2.py   # EOS/IOS-XE drones
./target/debug/forgeharvest collect-fixture --adapter cisco-nxos --dir fixtures/nxos
./target/debug/forgeharvest capabilities
# Manual: start drones (see ../NetworkSandbox/drones-virtual-switches/README.md),
# set the lab password env var from that README (never commit it), then:
export FORGEHARVEST_LAB_PW='<drone lab password>'
cargo run --offline -- collect-ssh --host 127.0.0.1 --port 2222 \
  --adapter auto --username admin --cred-ref env:FORGEHARVEST_LAB_PW \
  --state-dir /tmp/harvest-state --run-id run-eos-lab --out /tmp/eos.json
cargo run --offline -- validate --file /tmp/eos.json
# Populator contract:
cd ../forgesot-populator && cargo run --offline -- plan \
  --observed /tmp/eos.json --intended fixtures/intended.json \
  --mapping fixtures/mapping.json
```

## Gaps / next gates
SNMPv3 wire + real agent, successful jump
verification, true pcap on owner's server, real-device access,
browser-captured GUI screenshots, Dockerfile build verification —
each needs owner say-so.
Working name; re-check before relying on it as final.
