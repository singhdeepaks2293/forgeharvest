# CAPTURE-LOG — ForgeHarvest

## M2 SSH lab collect (2026-12-21)

**Symptom:** first live collect failed `identify ambiguous: quarantine`
although OpenSSH `show version` against the same EOS drone worked.

**Capture evidence:** true packet capture impossible in this VM —
`tcpdump`/`tshark` not installed, `AF_PACKET` raw socket =
`PermissionError: Operation not permitted`, `CAP_NET_RAW` dropped from
bounding set. Fallback wire evidence used instead (honest, not a pcap):
recording TCP proxy in `scripts/e2e_m2.py` between collector and EOS
drone counted 1 connection, 1786 bytes client→server, 6186 bytes
server→client for a full collect (`evidence/m2-summary.json`), plus
SSH banner/host-key via `ssh-keyscan` and OpenSSH exec comparison.

**Root-cause reasoning from evidence:** a probe using one SSH exec
channel per command showed the first command (`terminal length 0`)
returned output and every later exec channel returned empty. Drone
server code sets its CLI session to `None` on channel close, so each
new exec channel had no session. The wire was fine; the transport
shape was wrong for this server (and fragile generally).

**Root cause:** exec-channel-per-command transport vs drone session
lifecycle.

**Fix:** single interactive shell channel (PTY + shell), session-init
`terminal length 0` once, static catalogue commands sent sequentially,
completion proven by prompt sentinel, echo/prompt stripped,
timeout/close = `truncated`, never empty-as-absent.

**Verification capture:** E2E M2 28/28 including collect through the
recording proxy (bytes above), both drones collected tier=`lab`,
LLDP neighbours cross-verified (EOS sees IOS-XE drone and vice versa),
host-key change after fresh-data-dir restart quarantined, repin
audited, auth breaker tripped/reset.

**Still owed:** true pcap (decoded summary + saved .pcap) on the
owner's server where CAP_NET_RAW/tcpdump exist, before any
device-verified claim. Lab tier here rests on drone SSH + proxy wire
evidence, labelled exactly that.

## M3 vendors + SNMP (2026-12-21)
**Symptom:** SNMP fake-agent replies never arrived; FortiOS drone collect
failed `ssh send failed: channel closed`.
**Capture evidence:** true pcap still impossible in VM (no tcpdump,
CAP_NET_RAW dropped). Fallback: fake-agent instrumentation showed
`PermissionError: Operation not permitted` on unconnected UDP `sendto`
(VM restriction, same class as M2), and FortiOS prompt is `DRN-FGT # `
(name + space + #) vs prompt-sentinel rule "no spaces".
**Root cause:** (1) VM blocks unconnected UDP send; connected client
also filters replies by source port, so agent must connect its listening
socket to the client and reply from the same port. (2) Prompt sentinel
too strict for FortiOS prompt shape.
**Fix:** fake agent connects before replying; prompt rule allows
`NAME #`/`NAME >` (<=2 words, no colon). Drone SNMP attempt
(Junos drone UDP) = connection refused, recorded honestly; SNMP
verified only against fake UDP agent, tier=fixture.
**Verification:** E2E M3 32/32 (Junos+FortiOS drone SSH tier=lab,
SNMP walk vs fake agent, SET never sent), M1 27/27, M2 28/28.
**Still owed:** true pcap on owner's server; real SNMP agent + v3 wire.
