# ForgeHarvest (working name) — M4 GUI/API ops

Separate read-only network collector. **M1 = schema + fixture +
Populator contract + authenticated API. M2 = SSH lab EOS/IOS-XE.
M3 = NX-OS/Junos/SR OS/SR Linux/FortiOS/PAN-OS adapters + SNMP +
eAPI structured + parser overrides. M4 = GUI/API ops completion.**
Plan v2.1 agreed 3/3 (Muse + Qwen4-Max + ChatGPT), 2026-12-20.
Owner: Deepak Singh. Contributor: Muse.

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
M5 scale/soak, SNMPv3 wire + real agent, successful jump
verification, true pcap on owner's server, real-device access,
browser-captured GUI screenshots, Dockerfile build verification —
each needs owner say-so.
Working name; re-check before relying on it as final.
