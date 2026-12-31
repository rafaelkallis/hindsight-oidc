# AGENTS.md — Working in `hindsight-oidc`

## What this repo is

Stateless Go reverse proxy that authenticates requests with Pocket-ID OIDC
RS256 JWTs and enforces `memory:read` / `memory:write` scopes in front of a
self-hosted Hindsight memory API. Normative design: `specification.md`;
acceptance suite: `tests.md`; example config: `config.example.yaml`.

### Integration contract

- **Audience:** Pocket-ID per-app API resource `aud = https://memory.int.logarithmus.ch` (immutable once created; inference audience is rejected). Permissions are `memory:read` and `memory:write`, accepted from `scope` (space-delimited string) and/or `scp` (string array), fail-closed when absent.
- **Routes/scopes:** ordered default-deny route→scope table (`internal/config/config.go` `DefaultRoutes`, matching `specification.md` FR-2.4). Blocked prefixes (`/mcp`, `/ui`, `/docs`, `/redoc`, `/openapi.json` by default) are rejected `403 path_blocked` after auth; unmatched routes `403 route_not_allowed`; missing scope `403 insufficient_scope`.
- **Identity:** exactly one injected `x-user-id: <sub>` (override via `headers.user_id_header`); every client-x-user-id variant and `headers.strip_prefixes` (`x-hindsight-*`) is stripped. The client `Authorization` header is replaced with `Bearer <HINDSIGHT_API_KEY>` where the key is resolved from `hindsight.api_key_env` (default env `HINDSIGHT_API_KEY`; inline `hindsight.api_key` fallback, env wins).
- **Bank ACL (separate deliverable):** Hindsight-side Python `OperationValidatorExtension` must enforce `bank_id == "user:" + sub` (bank path form `/v1/default/banks/user:<sub>/...`) on every operation. It is out of scope for this repo; the companion only supplies trusted `x-user-id`. Do not rely on isolation until that extension is live.
- **Edge context:** internal host `memory.int.logarithmus.ch` on Traefik `websec-int` (NetBird-only); deployment manifests live in the infra repo, not here.

## Repo layout

- `cmd/companion/main.go` — flag parsing (`-config`), startup, SIGHUP reload watcher, SIGINT/SIGTERM graceful shutdown/drain.
- `internal/config` — strict YAML schema, defaults, `HINDSIGHT_OIDC_<SECTION>_<FIELD>` env overrides, validation, reloadables.
- `internal/oidc` — RS256 validation, JWKS cache (background refresh, singleflight, cooldown, fail-closed startup).
- `internal/authz` — route pattern matching and scope extraction/membership.
- `internal/headers` — strip/inject sanitization and trace-id resolution/echo.
- `internal/proxy` — streaming proxy (SSE/chunked, flush per read, body cap, hop-by-hop strip, tuned transport).
- `internal/server` — request pipeline, health/metrics endpoints, access log, runtime config snapshot.
- `internal/obs` — Prometheus metrics + structured JSON access log.
- `internal/testutil` — in-memory mocks (OIDC/JWKS, Hindsight), JWT minting, log/metrics helpers (no external network).
- `e2e/` — its own Go module (`e2e/go.mod`): `mockoidc`, `mockhindsight`, `loadgen`, Dockerfiles, `docker-compose.e2e.yml`, `config.e2e.yaml`, `run.sh`.
- `docs/performance.md` — TC-NFR-01 methodology, thresholds, measured numbers.
- `.github/workflows/validate.yml` (lint, vet+race, docker smoke, e2e) and `publish.yml` (multi-arch digest builds, cosign keyless sign/verify, report-only trivy).
- `Dockerfile` (golang:1.26-alpine → distroless static nonroot), `Makefile`, `docker-compose.yml`, `compose.dev.yml`.

## Working conventions

- **Docs updated with code** in the same commit/PR; do not let docs drift.
- **Frequent incremental commits**, push branches, **never push `main`**. Branch state: `docs/spec` holds the specification/test plan/example config (commit `4cfa0d5`); `feat/companion` is the implementation branch created off `docs/spec`.
- **No secrets in git.** API keys/tokens come from env/Secret at runtime; tests and the e2e compose file use explicit test-only literals (`e2e-service-key-secret`). Access logs/metrics must never contain JWTs, `Authorization` values, API keys, bodies, or query strings.
- **Host has no Go toolchain.** Use dockerized Go, e.g. `make docker-test` (runs gofmt check, vet, tests, build in `golang:1.26-alpine` with a module cache volume). For race tests, use a Debian `golang:1.26` image or add `gcc musl-dev` with `CGO_ENABLED=1`:
  `docker run --rm -v "$PWD":/src -w /src -e GOCACHE=/tmp/gocache -e GOFLAGS=-mod=readonly golang:1.26-alpine sh -c 'apk add --no-cache gcc musl-dev >/dev/null && CGO_ENABLED=1 go test -race -count=1 ./...'`.
- **Lint:** dockerized `golangci/golangci-lint:v2.13.2 golangci-lint run ./...` (config `.golangci.yml`; must report 0 issues).
- **E2E:** `bash e2e/run.sh` (full incl. TC-NFR-01 loadgen; artifacts gitignored under `e2e/report/`); PRs use `bash e2e/run.sh --skip-loadgen`. Requires Docker Compose v2, curl, jq, python3.
- **Specs:** `specification.md` and `tests.md` are normative and committed on `docs/spec`; do not edit their content without an explicit decision (record deviations here/report instead).
- **License:** `AGPL-3.0-only` (GNU Affero General Public License v3.0, see `LICENSE`); third-party notices in `THIRD_PARTY_NOTICES.md`. Because this is a network service, AGPL Section 13 (source offer to network users) applies.

## Related context

- `rafaelkallis/infra` issue #460 (companion integration work) and ADR 0019; Pocket-ID API resource/group conventions in the infra repo's `docs/runbooks/pocket-id-groups.md`.
- Sibling reference `rafaelkallis/litellm-oidc` supplied the patterns mirrored here: streaming proxy + tuned transport, JWKS cache/singleflight/cooldown, header sanitization/trace propagation, SIGHUP reload semantics, Prometheus/access-log layout, in-memory test harness, e2e compose/loadgen, and multi-arch cosign publish pipeline.

## Carried TODOs / ASSUMPTIONS (from `specification.md`)

- **TODO (re-verify):** default route table (FR-2.4) derived from Hindsight API reference research (2026-12-30). Re-verify exact paths/methods against the pinned Hindsight OpenAPI; table is config-overridable and default-deny bounds mismatches. Bank collection/config/knowledge-base routes are intentionally not exposed.
- **TODO (verify live):** Pocket-ID scope claim names/shape (`scope` string and/or `scp` array) and exact scope strings from a live token; both shapes are accepted.
- **TODO (pending):** Hindsight deployment/spike and K8s manifests (Deployment/ConfigMap/Secret/Service/NetworkPolicy, resources, SIGHUP delivery in distroless K8s — restart fallback). In-cluster Hindsight address/namespace names are placeholders.
- **TODO / assumption (verify manifests):** Hindsight runs with `HINDSIGHT_API_TENANT_API_KEY`, `HINDSIGHT_API_EXTENSION_PASSTHROUGH_HEADERS=x-user-id`, `HINDSIGHT_API_ENABLE_KB=false`, `HINDSIGHT_API_MCP_ENABLED=false`; API on `:8888`; single `x-user-id` only.
- **Out of scope dependency:** Hindsight-side `OperationValidatorExtension` bank ACL enforcement (`bank_id == "user:<sub>"`) — separate deliverable; companion-side bank enforcement is listed as future defense-in-depth.
- **Skipped:** `upstream-watch.yml` (analogous to `litellm-oidc`). Config-discovery of routes from pinned Hindsight OpenAPI is future work.
- **Pinned behavior:** explicit `authorization.routes: []` is a validation error (omitted routes apply the default table); explicit `authorization.subject_claim: ""` is rejected; trailing-slash paths (e.g. `/v1/default/banks/user:abc/`, TC-SCOPE-09's knowledge-base path) return `400 invalid_path` because FR-4.3 path canonicalization runs before authz; non-trailing-slash unknown routes return `403 route_not_allowed`.
