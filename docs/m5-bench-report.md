# ForgeHarvest M5 bench/soak report (simulated fleet)

Date: 2026-12-21 IST. Binary: debug build, this VM (1.5 CPU). Tier: fixture.

## Measured vs simulated (read first)
- **Measured:** this binary's fixture parse + observed/1 build + SQLite
  `record_run` + consumer pull/ack, admission control, DB/RSS growth.
- **Simulated:** device count (500/5000 logical devices, same EOS fixture),
  SSH latency (`--fake-ssh-ms` sleep per device), failure injection
  (`--fail-every`). No real SSH, device, or network was touched.
  Real-device throughput will be dominated by SSH/command latency and
  per-site/per-credential limits, not these numbers.
- **No HA claim:** single binary, in-process admission, SQLite WAL.

## Results
| devices x cycles | concurrency | fake SSH ms | ok | failed (injected) | wall ms | dev/s | latency p50/p95/max ms | DB bytes | RSS bytes |
|---|---|---|---|---|---|---|---|---|---|
| 500 x 2 | 16 | 2 | 950 | 50 | 1381 | 687.5 | 13/68/86 | 4415488 | 15847424 |
| 5000 x 1 | 32 | 5 | 4900 | 100 | 5825 | 841.1 | 21/81/175 | 22269952 | 20811776 |
| 500 x 10 | 16 | 2 | 4750 | 250 | 6740 | 704.7 | 9/60/82 | 21512192 | 15900672 |

Soak = 500 devices x 10 accelerated cycles (4750 ok, 250 injected failures):
DB grew ~2.1 MB/cycle (linear, ~4.5 KB/run incl. observed JSON + delivery),
RSS flat 15605760 -> 15900672 bytes,
cycle wall 570 -> 777 ms,
consumer drain of 100: 88 -> 265 ms
(queue remainder 3750 queued = consumer lag if consumer slower than collector;
retention prune + ack discipline bound it, collector never blocks on consumer).

## Finding fixed during bench
Consumer pull was O(n) scan per pull: drain 100 took 3896 ms at 4900 queued.
Indexed oldest-first claim (M5): 279 ms; 5000-device wall 9751 -> 5825 ms.

## Replicate
```bash
export PATH=$HOME/.cargo/bin:$PATH && cargo build --offline
./target/debug/forgeharvest bench --state-dir /tmp/fh-bench5000 --devices 5000 \
  --cycles 1 --concurrency 32 --fake-ssh-ms 5 --fail-every 50 --sites 20
./target/debug/forgeharvest bench --state-dir /tmp/fh-soak --devices 500 \
  --cycles 10 --concurrency 16 --fake-ssh-ms 2 --fail-every 20 --sites 10 --run-prefix soak
./target/debug/forgeharvest metrics --state-dir /tmp/fh-soak
```
Raw JSON: `evidence/m5-bench-500.json`, `evidence/m5-bench-5000.json`,
`evidence/m5-soak.json`.
