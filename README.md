# ForgeHarvest (working name) — M1

Separate read-only network collector. **M1 = schema + fixture adapters +
Populator contract + authenticated API skeleton. Zero device contact.**
Plan v2.1 agreed 3/3 (Muse + Qwen4-Max + ChatGPT), 2026-12-20.
Owner: Deepak Singh. Contributor: Muse.

## Verified (lab, this machine)
- `cargo test --offline` **13/13**; `python3 scripts/e2e_m1.py` **27/27**.
- EOS + IOS-XE fixture adapters parse recorded output fail-closed
  (truncated = section truncated, completeness false, never empty-as-absent;
  neighbours unsupported on IOS-XE is distinct from failed).
- Deterministic JCS-like canonical export: same input twice byte-identical,
  tamper detected by hash, forged `device-verified` file import rejected
  (file cap below device-verified, v2.1 trust anchor).
- **Populator contract:** Populator `plan` runs unchanged on Harvest EOS
  export; plan classes match Populator fixture plan
  (harvest counts: documented-not-observed 3, no-op 2, undocumented 2,
  direct-delete allowed/blocked 1/1; fixture adds baseline-create 1 for its
  second device, absent in Harvest single-device export).
- Secret canary in fixture description never reaches export or audit log
  (redacted, count in manifest). Raw absent by default (`raw_ref: null`).
- Serve API first listener: auth on every request (401 unauth/bad/rotated/
  revoked), RBAC (consumer collect 403, viewer repin 403), CSRF header +
  Origin + Host/DNS-rebinding defence, token rotate/revoke, hash-chained
  audit, interrupted run not pullable.
- Vault mock model: vault-down fail-closed, lease expiry, per-credential+
  device breaker, secret never in Debug/logs. Adversarial sandbox: ANSI
  strip, XML entity reject, size caps, override parse-only + ReDoS-shape reject.
- Catalogue lint rejects pipe-write/debug/config/tech-support; no
  config-backup profile in v1; custom commands banned.

## Fixture / not yet real
- Tier is **fixture** everywhere. No SSH/SNMP/API device collection (M2+),
  no GUI (M4; `serve --no-ui` API only), vault is a mock interface,
  fingerprints are fixture strings, identity_trust `unverified-tofu`.
- Schema: `schema/observed-1.schema.json`; semantics: `docs/semantics.md`.
  Validation in code is structural; full JSON-Schema engine not bundled.

## Replicate (simple steps)
```bash
export PATH=$HOME/.cargo/bin:$PATH
cargo test --offline
python3 scripts/e2e_m1.py
cargo run --offline -- collect-fixture --adapter arista-eos --dir fixtures/eos \
  --run-id run-1 --out /tmp/export.json --state-dir /tmp/harvest-state
cargo run --offline -- validate --file /tmp/export.json
# Populator contract:
cd ../forgesot-populator && cargo run --offline -- plan \
  --observed /tmp/export.json --intended fixtures/intended.json \
  --mapping fixtures/mapping.json
# Serve (users file: [{name, role, token_hash=sha256(token), revoked}]):
cd ../forgeharvest && cargo run --offline -- serve --bind 127.0.0.1:8790 \
  --users users.json --state-dir /tmp/harvest-state --no-ui
```

## Gaps / next gates
M2 SSH lab EOS/IOS-XE + identity/vault hardening + packet capture needs
owner say-so. Name final re-check before public repo. No push/deploy done.
