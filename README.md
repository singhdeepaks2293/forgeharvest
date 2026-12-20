# ForgeHarvest (working name) — M3 more vendors + SNMP

Separate read-only network collector. **M1 = schema + fixture +
Populator contract + authenticated API. M2 = SSH lab EOS/IOS-XE.
M3 = NX-OS/Junos/SR OS/SR Linux/FortiOS/PAN-OS adapters + SNMP +
eAPI structured + parser overrides.**
Plan v2.1 agreed 3/3 (Muse + Qwen4-Max + ChatGPT), 2026-12-20.
Owner: Deepak Singh. Contributor: Muse.

## Verified (lab, this machine)
- `cargo test --offline` **33/33** (M1 13 + M2 9 + M3 11);
  E2E M1 **27/27**, M2 **28/28**, M3 **32/32**.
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
- No NETCONF/gNMI, no GUI (M4), config-backup absent v1 (D7),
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
M4 GUI/API ops, SNMPv3 wire + real agent, successful jump
verification, true pcap on owner's server, real-device access —
each needs owner say-so.
Working name; re-check before relying on it as final.
