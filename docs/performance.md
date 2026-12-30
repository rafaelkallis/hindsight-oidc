# Performance budget (TC-NFR-01)

This document records the methodology and measured results for the
hindsight-oidc overhead and memory budget, as required by `tests.md`
TC-NFR-01 and `specification.md` section 4.

## Budgets

| Metric | Threshold | Measurement |
| --- | --- | --- |
| p99 latency overhead | companion p99 − baseline p99 < 5 ms | loadgen client-observed latency, full request → response body read |
| Container RSS | < 30 MiB | `docker stats --no-stream --format '{{.MemUsage}}'` on the companion container |
| Correctness | 0 non-200 responses / 0 errors in both passes | loadgen `statuses` and `errors` |

## Methodology

The performance stage is built into `e2e/run.sh` (stage 8) and runs on
push-to-main CI; pull-request runs pass `--skip-loadgen`. It drives the
compose stack from `e2e/docker-compose.e2e.yml`:

- **mockhindsight** — in-memory Go HTTP mock returning a tiny JSON body
  (`{"status":"ok"}`) with no external dependencies; it records requests and
  serves SSE on demand.
- **companion** — the real image built from the repository `Dockerfile`
  (distroless static, nonroot), configured by `e2e/config.e2e.yaml` and
  issuing OIDC validation against `mockoidc` with a cached JWKS (production
  default 15 m refresh interval).
- **loadgen** — `e2e/loadgen` (Go stdlib), `--rps 160 --workers 8 --duration
  25s --warmup 3s`, warmup samples discarded. Each worker paces requests
  evenly across the configured RPS. Request body: `{"query":"ping"}`;
  authenticated with a short-lived RS256 token carrying `memory:read`.

Two passes are run against the same stack and reused connections:

1. **baseline** — direct to `http://mockhindsight:9092/v1/default/banks/e2e-bank/memories/recall`.
2. **companion** — through `http://companion:8080/v1/default/banks/e2e-bank/memories/recall`.

Both passes must return only HTTP 200. Artifacts (loadgen JSON, RSS line,
`overhead.txt`, container logs) are written to `e2e/report/`, which is
gitignored.

Transport tuning underpinning connection reuse (TC-NFR-04) is pinned by the
proxy unit tests: `MaxIdleConns >= 200`, `MaxIdleConnsPerHost >= 100`,
`IdleConnTimeout = 90s`, `DisableCompression = true`, and an idle-connection
reuse test.

**Budget verdicts:** the script prints both `BUDGET` lines and exits
non-zero (recording a FAIL) if either budget is violated or the reports are
missing/invalid.

## Measured result (2026-12-30)

Full local run: `bash e2e/run.sh` — 93 PASS, 0 FAIL (incl. all sweep stages
and TC-NFR-01).

| Pass | Requests | Errors | Throughput | p50 | p95 | p99 | max |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| baseline (direct) | 4002 | 0 | 160.08 rps | 1.05 ms | 1.42 ms | 1.75 ms | 2.65 ms |
| companion | 4005 | 0 | 160.20 rps | 3.10 ms | 4.72 ms | 5.68 ms | 9.16 ms |

- **p99 overhead:** `+3.94 ms` — **PASS** (< 5 ms)
- **p50 / p95 overhead:** `+2.05 ms` / `+3.30 ms`
- **Companion RSS during/after load:** `8.38 MiB` (`8.383MiB / 15.31GiB`) — **PASS** (< 30 MiB)
- **Statuses:** 4002/4002 baseline 200; 4005/4005 companion 200; 0 errors.

These are single-host Docker Desktop/Linux benchmark numbers (the shared
runner's CPU scheduling dominates the baseline latency); the budget check
exists to catch regressions such as per-request JWKS fetches, connection
churn, or response buffering, not to compare absolute latencies across
machines.
