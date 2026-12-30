# Specification: `hindsight-oidc`

## 1. Goal & Scope

### Goal
Build `hindsight-oidc`, a low-overhead, stateless, containerized Go reverse-proxy companion deployed in Kubernetes directly in front of a self-hosted **Hindsight** memory server. It authenticates incoming requests with **Pocket-ID** OIDC JWTs (per-app audience `https://memory.int.logarithmus.ch`), authorizes each request against the token's Hindsight permissions (`memory:read`, `memory:write`) using a small default-deny route table, sanitizes untrusted client headers, injects the Hindsight static tenant API key plus exactly one trusted `x-user-id: <sub>` header, and streams requests and responses (SSE, chunked, large bodies) back with minimal overhead.

### In Scope
- Validating `Authorization: Bearer <jwt>` against Pocket-ID's OIDC discovery / JWKS endpoint (RS256 only; `iss`, `aud`, `exp`, `nbf`, signature; 30 s clock skew).
- Caching Pocket-ID JWKS keys in memory with background refresh (15 m), on-demand refresh on unknown `kid` (singleflight + 10 s min cooldown), and fail-closed behavior during outages.
- Parsing scope claims (`scope` / `scp`) and enforcing a static, ordered, default-deny route→scope table (`memory:read` vs `memory:write`).
- Stripping untrusted client headers (`x-user-id`, `x-hindsight-*`), replacing `Authorization` with `Bearer <Hindsight API key>`, injecting exactly one `x-user-id: <sub>`, and trace-ID propagation/echo.
- Streaming HTTP proxy to the Hindsight API (:8888) with no response buffering, no JSON body inspection, and an optional streaming request-body size cap.
- `/healthz`, `/readyz`, `/metrics` endpoints, structured JSON access logs that never log tokens/keys/bodies.
- YAML config (ConfigMap) + environment-variable overrides + atomic `SIGHUP` reload without dropping active streams.

### Out of Scope
- Hindsight core changes, Hindsight source code, Hindsight configuration/deployment manifests.
- The **Hindsight-side Python `OperationValidatorExtension`** that enforces per-user bank ACL (`bank_id == "user:" + sub`). It is a separate deliverable; this document defines only the integration contract (section 6).
- Pocket-ID IdP configuration (the API resource `https://memory.int.logarithmus.ch`, permissions `memory:read` / `memory:write`, client/group setup).
- The inference gateway (`litellm-oidc` / `https://inference.logarithmus.ch`) and any multi-app token reuse.
- Browser login UI, human user management, or OAuth code exchange (clients obtain tokens from Pocket-ID directly).
- Hindsight control-plane UI (:9999), Hindsight MCP server, and Hindsight knowledge bases (all disabled/not proxied in deployment).
- Rate limiting (edge/Traefik/CrowdSec concerns), TLS termination (Traefik `websec-int` terminates TLS; companion speaks plain HTTP in-cluster).

### Actors & Trust Boundaries
| Actor | Trust | Notes |
| --- | --- | --- |
| Client (agent/CLI) | Untrusted | Presents a Pocket-ID JWT; may send arbitrary headers, paths, and bodies. Must never influence trusted identity headers or upstream auth. |
| Traefik `websec-int` | Edge boundary | TLS terminates here; `*.int.logarithmus.ch` is NetBird-only via edge SNI split / `int_allowed` ACL. Forwards HTTP to the companion. |
| Pocket-ID (`https://id.logarithmus.ch`) | Trusted IdP | Issues JWTs with `aud: https://memory.int.logarithmus.ch`; its JWKS is the companion's trust anchor. |
| `hindsight-oidc` (this service) | Enforcement point | Authenticates, authorizes by scope/route, strips/injects headers, injects the Hindsight service key. |
| Hindsight API (:8888) | Trusted upstream (restricted) | Accepts only the static tenant key (`HINDSIGHT_API_TENANT_API_KEY`); forwards allow-listed `x-user-id` to its validator extension. MUST be reachable only from the companion (Kubernetes NetworkPolicy). |
| Hindsight `OperationValidatorExtension` | Trusted policy (out of scope) | Receives `context.extra_headers["x-user-id"]` and enforces `bank_id == "user:<sub>"` on every operation. |
| Hindsight control-plane UI (:9999) | Not proxied | Not exposed through the companion or ingress. |

**Trust assumptions:** the Hindsight static key never leaves the companion/Secret; tokens minted for another audience (e.g. `https://inference.logarithmus.ch`) are rejected here (`aud` mismatch); the companion alone is not sufficient for bank ownership until the Hindsight-side validator extension is deployed (see section 8).

---

## 2. Architecture & Request Flow

```text
[Client (agent/CLI)]
       |  Authorization: Bearer <Pocket-ID JWT>
       v
[Traefik websec-int]  (TLS termination, NetBird-only ACL, memory.int.logarithmus.ch)
       |
       v
[hindsight-oidc companion]  (K8s Deployment/Service, plain HTTP :8080)
       |  1. Health/metrics bypass; method allow-list; path canonicalization
       |  2. Extract Bearer JWT -> validate RS256/iss/aud/exp/nbf via Pocket-ID JWKS
       |  3. Strip client x-user-id / x-hindsight-* headers
       |  4. Blocked-prefix check, route->scope match (default-deny), scope check
       |  5. Inject Authorization: Bearer <Hindsight API key>, exactly one x-user-id: <sub>,
       |     trace header
       v
[Hindsight API :8888]  (HINDSIGHT_API_TENANT_API_KEY; ENABLE_KB=false; MCP_ENABLED=false)
       |  HINDSIGHT_API_EXTENSION_PASSTHROUGH_HEADERS=x-user-id
       v
[OperationValidatorExtension]  (out of scope; enforces bank_id == "user:" + x-user-id)
```

Per-request pipeline order (normative):
1. Exact-match health/metrics paths (`observability.*_path`) bypass auth and return immediately.
2. Method allow-list (`server.allowed_methods`) → `405 Method Not Allowed` with `Allow` header; path canonicalization check → `400 Bad Request`. Checked before auth so bogus requests never consume JWKS work.
3. Extract Bearer token; OIDC validation → `401 Unauthorized` (`WWW-Authenticate: Bearer`) on any failure.
4. Validate `authorization.subject_claim` (`sub` by default) is a usable string → `401 Unauthorized` (`invalid_subject`).
5. Strip client-supplied `x-user-id` (all case variants/occurrences) and all headers matching `headers.strip_prefixes` (default `x-hindsight-`).
6. Blocked path prefixes → `403 Forbidden` (`path_blocked`). Route-table match (first match wins) → `403 Forbidden` (`route_not_allowed`) if unmatched. Required scope check → `403 Forbidden` (`insufficient_scope`, `WWW-Authenticate: Bearer error="insufficient_scope", scope="<required>"`).
7. Inject trusted headers: `Authorization: Bearer <hindsight api key>`, exactly one `x-user-id: <sub>`, trace header.
8. Proxy to `hindsight.base_url` (path + raw query preserved), enforcing the request-body cap; stream request and response bodies, flushing SSE chunks; echo trace header on the response.
9. Emit one structured access-log line and update Prometheus metrics (success and rejection paths alike).

Error response body (all companion-generated 4xx/5xx): `Content-Type: application/json`, body `{"error":"<reason>"}` where `<reason>` is the machine-readable code from FR-1/FR-2/FR-4 (e.g. `missing_token`, `audience_mismatch`, `insufficient_scope`, `route_not_allowed`, `path_blocked`, `method_not_allowed`, `invalid_path`, `request_body_too_large`). Tokens, keys, and bodies are never echoed.

---

## 3. Functional Requirements

### FR-1: OIDC JWT Authentication
- FR-1.1 Read the bearer token from `Authorization: Bearer <token>` (scheme matched case-insensitively per RFC 7235; exactly one `Authorization` header). Missing, malformed, or duplicate header → `401 Unauthorized` with `WWW-Authenticate: Bearer` and reason `missing_token` / `malformed`. Upstream is never called.
- FR-1.2 Verify the JWT with **RS256 only**. Reject `alg: none`, HMAC (`HS256`/`HS384`/`HS512`), and any non-RS256 algorithm with `401` reason `algorithm_rejected` (never use a token-supplied algorithm to select key type).
- FR-1.3 Validate `iss` (exact match against `oidc.issuer_url`), `aud` (must contain at least one configured `oidc.audiences` entry; default and only deployed audience is `https://memory.int.logarithmus.ch`), signature against a JWKS key matching `kid`, and time claims: `exp` required; `nbf` validated when present; `iat` ignored; ±`oidc.clock_skew` (default 30 s) leeway on `exp`/`nbf`. Reasons: `issuer_mismatch`, `audience_mismatch`, `invalid_signature`, `expired`, `not_yet_valid`.
- FR-1.4 Fetch `oidc.jwks_url`; when empty, discover via `oidc.issuer_url` + `/.well-known/openid-configuration`. Discovery/JWKS fetches use a short timeout and never carry the client token.
- FR-1.5 Cache JWKS keys in memory keyed by `kid`. Background refresh every `oidc.jwks_refresh_interval` (default 15 m). On unknown `kid`, trigger an on-demand refresh coalesced via singleflight and throttled by `oidc.jwks_min_refresh_cooldown` (default 10 s): repeated unknown-kid requests within the cooldown must not hammer the JWKS endpoint.
- FR-1.6 A failed refresh never evicts previously cached keys; tokens signed by still-cached keys continue to validate during an IdP outage. `/readyz` reports ready only after the initial JWKS load succeeded (`503` before that / if the initial load has never succeeded). If validation needs keys and the cache is completely empty → `401` reason `jwks_unavailable` (fail closed). If `kid` is unknown after a refresh attempt → `401` reason `invalid_signature`.
- FR-1.7 Tokens whose `sub` (or configured `authorization.subject_claim`) is missing, empty, non-string, longer than 256 bytes, or contains characters outside visible ASCII (0x21–0x7E) are rejected with `401` reason `invalid_subject` (prevents header injection).

### FR-2: Scope Extraction & Authorization Policy
- FR-2.1 **Scope claims:** read claims named by `authorization.scope_claim_names` (default `["scope", "scp"]`) in order and union them. A claim value may be a whitespace-delimited string (standard OAuth `scope`) or an array of strings; other types are ignored. Missing claims yield an empty scope set.
- FR-2.2 **Strict matching, no implication:** a route requiring `memory:read` is allowed iff the token's scope set contains exactly `memory:read`; `memory:write` does **not** imply `memory:read` (and vice versa). The required scope is granted only by an exact set-member match (`memory:readonly` does not satisfy `memory:read`).
- FR-2.3 **Missing scope claim policy — fail closed:** a valid token with no `scope`/`scp` claim (empty scope set) is denied `403 insufficient_scope` on every proxied route. There is no no-scope route; only health/metrics bypass auth.
- FR-2.4 **Route→scope table (default-deny):** authorization is an ordered allow-list of `(methods, path pattern, scope)` rules; first match wins. Any route/method pair not matched is denied with `403 route_not_allowed` before the upstream is contacted. Built-in default rules (also the default value of `authorization.routes`, overridable in YAML only):

| # | Methods | Path pattern | Required scope |
| --- | --- | --- | --- |
| 1 | `POST` | `/v1/default/banks/{bank_id}/memories/recall` | `memory:read` |
| 2 | `POST` | `/v1/default/banks/{bank_id}/reflect` | `memory:read` |
| 3 | `GET` | `/v1/default/banks/{bank_id}/graph` | `memory:read` |
| 4 | `GET` | `/v1/default/banks/{bank_id}/profile` | `memory:read` |
| 5 | `GET` | `/v1/default/banks/{bank_id}/memories/{memory_id}` | `memory:read` |
| 6 | `GET` | `/v1/default/banks/{bank_id}/audit/*` | `memory:read` |
| 7 | `GET` | `/v1/default/banks/{bank_id}/export` | `memory:read` |
| 8 | `GET` | `/v1/default/banks/{bank_id}/mental-models` | `memory:read` |
| 9 | `GET` | `/v1/default/banks/{bank_id}/mental-models/{mental_model_id}` | `memory:read` |
| 10 | `GET` | `/v1/default/banks/{bank_id}/operations/{operation_id}` | `memory:read` |
| 11 | `POST` | `/v1/default/banks/{bank_id}/memories` | `memory:write` |
| 12 | `DELETE` | `/v1/default/banks/{bank_id}/memories` | `memory:write` |
| 13 | `DELETE` | `/v1/default/banks/{bank_id}/memories/{memory_id}` | `memory:write` |
| 14 | `POST` | `/v1/default/banks/{bank_id}/memories/clear` | `memory:write` |
| 15 | `POST` | `/v1/default/banks/{bank_id}/mental-models` | `memory:write` |
| 16 | `PATCH` | `/v1/default/banks/{bank_id}/mental-models/{mental_model_id}` | `memory:write` |
| 17 | `DELETE` | `/v1/default/banks/{bank_id}/mental-models/{mental_model_id}` | `memory:write` |
| 18 | `POST` | `/v1/default/banks/{bank_id}/mental-models/{mental_model_id}/refresh` | `memory:write` |

  - **Pattern semantics:** matching is exact and case-sensitive on the decoded path (query string excluded from matching). Literal segments match themselves; `{name}` matches one non-empty segment; a trailing `/*` matches the prefix path itself and any suffix (e.g. `/audit/*` matches `/audit` and `/audit/export`). Rules MUST be evaluated in order; exact literals precede parameterized patterns. If upstream supports additional methods (e.g. `PUT` on a mental model), operators add them in `authorization.routes` (YAML-only).
  - **POST-as-read:** `POST .../memories/recall` is a read operation (rule 1); `POST .../reflect` is a non-mutating synthesis and is mapped to `memory:read` (rule 2). Mental-model `refresh` mutates stored model content and is mapped to `memory:write` (rule 18).
  - **Bank collection and bank-config endpoints are NOT exposed:** `GET/POST /v1/default/banks` (list/create) and all `/v1/default/banks/{bank_id}` metadata/config routes are absent from the allow-list, so they hit default-deny (`403 route_not_allowed`). Per-user banks are addressed directly by `user:<sub>` (section 6); cross-bank listing is intentionally unreachable through the companion. Knowledge-base routes (`/v1/default/banks/{bank_id}/knowledge-base/...`) are likewise denied by default-deny (and disabled upstream via `HINDSIGHT_API_ENABLE_KB=false`).
  - **TODO (re-verify):** the table was derived from Hindsight API reference research (2026-12-30). Re-verify exact paths/methods against the pinned Hindsight OpenAPI at implementation time; the table is config-overridable so corrections need no code change, and default-deny bounds the blast radius of any mismatch.
- FR-2.5 Authorization failure responses: `403` with JSON `{"error":"<reason>"}`; for `insufficient_scope` additionally `WWW-Authenticate: Bearer error="insufficient_scope", scope="<required_scope>"`. Upstream is never called on `route_not_allowed`, `path_blocked`, or `insufficient_scope`.
- FR-2.6 Authentication precedes authorization: unauthenticated requests to unknown/blocked routes receive `401`, never `403` (no route-existence oracle without a valid token).

### FR-3: Header Sanitization & Identity Injection
- FR-3.1 **Strip before injection (case-insensitive, all occurrences):** remove every client-supplied header named `headers.user_id_header` (default `x-user-id`) and every header whose name starts with any entry in `headers.strip_prefixes` (default `["x-hindsight-"]`). Multiple `x-user-id` headers, mixed-case variants (`X-User-Id`, `X-USER-ID`), and comma-joined duplicates MUST all be removed. Per the Hindsight passthrough contract (section 6), a duplicated header is not forwarded at all and logs a warning — the companion must guarantee exactly one.
- FR-3.2 **Upstream authentication:** unconditionally overwrite `Authorization` with `Bearer <hindsight.api_key>` (resolved from the env var named by `hindsight.api_key_env`, default `HINDSIGHT_API_KEY`, or the dev-only inline `hindsight.api_key`). The client's OIDC JWT MUST NOT reach the upstream. The key is never logged and never appears in error messages.
- FR-3.3 **Trusted identity:** set `x-user-id` (header name configurable via `headers.user_id_header`) to the subject claim value, exactly once (`Set` semantics). The value is the raw `sub`; bank mapping to `user:<sub>` happens in Hindsight/the validator extension, not in the companion.
- FR-3.4 **Trace ID:** resolve a trace ID from the first valid incoming header in `headers.trace_id_incoming_headers` order (default `["x-trace-id", "x-request-id", "traceparent"]`): valid = non-empty, ≤ 128 chars, printable ASCII without whitespace/control characters; for `traceparent` (W3C `00-<trace-id>-<span-id>-<flags>`) extract the 32-hex `trace-id` field. Otherwise generate a UUIDv4. Send the resolved value upstream in `headers.trace_id_header` (default `x-trace-id`) and echo the same value in that response header.
- FR-3.5 **Passthrough:** all other end-to-end client headers (`Content-Type`, `Accept`, custom headers) and the request body are forwarded unmodified (hop-by-hop headers handled by the proxy, FR-4). No optional metadata headers are added in v1.
- FR-3.6 **Sanitization scope:** stripping happens for every authenticated request before routing/injection; rejected requests never reach upstream.

### FR-4: Route Filtering, Body Handling & Streaming Proxy
- FR-4.1 **Method allow-list:** only methods in `server.allowed_methods` (default `GET`, `POST`, `PUT`, `PATCH`, `DELETE`) are proxied; others (`TRACE`, `CONNECT`, `OPTIONS`, `HEAD`, unknown) → `405 Method Not Allowed` with `Allow: <comma-separated configured methods>` before auth.
- FR-4.2 **Blocked path prefixes:** requests whose decoded path equals or starts with an entry in `hindsight.blocked_path_prefixes` (default `/mcp`, `/ui`, `/docs`, `/redoc`, `/openapi.json` — MCP disabled via `HINDSIGHT_API_MCP_ENABLED=false`; control-plane/UI not proxied) are rejected with `403 path_blocked` after authentication and before proxying.
- FR-4.3 **Path canonicalization (fail closed):** reject with `400 invalid_path` any request whose raw (escaped) path contains `%2F`/`%2f`/`%5C`/`%5c` (encoded slashes/backslashes) or dot segments (`.`/`..`), and any decoded path with an empty segment (leading `//` or trailing `/`). Checked before auth together with FR-4.1. Valid paths and the raw query string are forwarded byte-for-byte to `hindsight.base_url`.
- FR-4.4 **Minimal body handling — no inspection or modification:** the companion never parses, buffers, or rewrites request or response bodies (no tag-merge/body-policy logic). JSON and non-JSON bodies stream through unchanged. Optional cap `server.max_request_body_bytes` (default 10 MiB; `0` = unlimited): if a known `Content-Length` exceeds the cap → `413 request_body_too_large` before upstream; for unknown-length/chunked bodies, stream through a capped reader and, if the cap is exceeded before upstream response headers are sent, abort the upstream request and return `413` (if the response already started, terminate the connection). Response bodies are never size-capped or buffered.
- FR-4.5 **Streaming proxy:** preserve method, path, raw query string, and status; copy end-to-end response headers, strip hop-by-hop headers (`Connection`, `Keep-Alive`, `TE`, `Trailer`, `Transfer-Encoding`, `Upgrade`, and any headers listed in `Connection`). Flush the response writer after every read so SSE (`text/event-stream`) and chunked responses reach the client incrementally. No `WriteTimeout`/`ReadTimeout` on the HTTP server; stall detection is `server.stream_response_timeout` (default 300 s) bounding only the wait for upstream response headers (→ `504` on timeout; unreachable upstream → `502`). Upstream errors are logged cleanly without secrets.
- FR-4.6 **Disconnect propagation:** the upstream request is bound to the inbound request context; client disconnect cancels the upstream request promptly (no leaked goroutines/connections/FDs).
- FR-4.7 **Health & metrics bypass:** exact-match `GET` on `observability.healthz_path` (`/healthz`, always `200` while the process is up), `observability.readyz_path` (`/readyz`, `200` when config loaded and initial JWKS load succeeded, else `503`), and `observability.metrics_path` (`/metrics`, Prometheus text) bypass auth, route matching, and blocked-prefix filtering. Non-`GET` on these paths → `405`.

### FR-5: Configuration, Validation & Hot Reload
- FR-5.1 **Load:** YAML config file from `-config <path>` (default `config.yaml`), decoded with strict unknown-field rejection (`KnownFields(true)`); unknown keys fail startup with a clear error naming the key. Missing values are filled with the defaults in section 5. Missing config file or invalid YAML → startup error, exit non-zero.
- FR-5.2 **Env overrides:** every scalar, string-list, and string→string-list map field is overridable as `HINDSIGHT_OIDC_<SECTION>_<FIELD>` (uppercase; nested blocks joined by underscores, e.g. `HINDSIGHT_OIDC_HINDSIGHT_BASE_URL`, `HINDSIGHT_OIDC_OIDC_AUDIENCES`, `HINDSIGHT_OIDC_HEADERS_STRIP_PREFIXES`, `HINDSIGHT_OIDC_AUTHORIZATION_SCOPE_CLAIM_NAMES`). Lists are comma-separated; maps `k=v1:v2,...`. Empty env vars are treated as unset. The structured list `authorization.routes` is YAML-only (not env-overridable).
- FR-5.3 **Secrets:** the Hindsight API key is read from the env var named by `hindsight.api_key_env` (default `HINDSIGHT_API_KEY`), with dev-only fallback to inline `hindsight.api_key`; env wins over inline. If neither is set, startup fails with a generic error naming the environment variable (never printing any key value). The key is excluded from logs, prompts, and error strings at all levels.
- FR-5.4 **Validation:** reject invalid configs at load (both startup and reload) with clear error messages: invalid http(s) URLs (`oidc.issuer_url`, `oidc.jwks_url`, `hindsight.base_url`), empty `oidc.audiences`, non-positive `server.read_header_timeout`/`stream_response_timeout`/`shutdown_timeout`/`max_header_bytes`/`jwks_refresh_interval`, negative `jwks_min_refresh_cooldown`/`clock_skew`/`max_request_body_bytes`, invalid methods in `server.allowed_methods`, route entries missing method/path/scope or with a path not starting with `/`, blocked prefixes not starting with `/`, empty `authorization.subject_claim`/`scope_claim_names`/header names.
- FR-5.5 **Hot reload (`SIGHUP`):** re-read the config file (and env key resolution), validate, build an immutable runtime snapshot, and swap it atomically. Reloadable: `authorization.*` (routes/scopes/subject claim), `hindsight.blocked_path_prefixes`, `headers.*`, `server.allowed_methods`, `server.max_request_body_bytes`, `observability.log_level`. Restart-only: `oidc.*`, `hindsight.base_url`, `server.listen_addr`/timeouts/limits (the OIDC validator and upstream transport are shared across reloads). An active in-flight stream completes on the snapshot it started with; subsequent requests use the new snapshot.
- FR-5.6 **Safe failed reload:** malformed YAML, unknown fields, or validation errors on reload log an error and keep the last known good snapshot active; the process stays up.
- FR-5.7 **Shutdown:** on `SIGINT`/`SIGTERM`, stop accepting new connections and drain in-flight requests/streams for up to `server.shutdown_timeout` (default 30 s), then exit.

### FR-6: Observability & Health
- FR-6.1 **Structured access log:** one JSON line per request (via `log/slog`) with typed fields: `ts`, `msg:"access"`, `trace_id`, `user_id` (the `sub`; omitted when unavailable), `method`, `path` (concrete decoded path, **never** the query string), `route` (matched route pattern, or `blocked` / `denied` / `unknown`), `required_scope`, `status`, `upstream_status`, `latency_ms`, `bytes_in`, `bytes_out`, `reason` (machine error code on rejections/errors). It MUST NOT contain JWTs, API keys, `Authorization` values, request/response bodies, or query strings. Auth/authz rejections and upstream errors are logged with their reason.
- FR-6.2 **Prometheus metrics** on `observability.metrics_path` (fresh registry, `hindsight_oidc_` prefix): `hindsight_oidc_requests_total{method,path_template,status}`, `hindsight_oidc_auth_failures_total{reason}`, `hindsight_oidc_authz_failures_total{reason}` (`insufficient_scope`, `route_not_allowed`, `path_blocked`), `hindsight_oidc_upstream_latency_seconds{status}` (histogram), `hindsight_oidc_active_streams` (gauge for in-flight `text/event-stream` responses), `hindsight_oidc_ready` (0/1). `path_template` is the matched route pattern or `blocked`/`denied`/`unknown` — concrete paths, bank IDs, and user IDs are never used as label values (bounded cardinality).
- FR-6.3 **Health semantics:** `/healthz` = liveness (process up, always `200` while serving); `/readyz` = config loaded AND initial JWKS load succeeded (`200`) else `503`; `/readyz` stays `200` with cached keys during an IdP outage after a successful initial load.

---

## 4. Non-Functional Requirements & Concerns

- **Runtime & footprint:** Go 1.26; dependencies limited to `github.com/golang-jwt/jwt/v5`, `gopkg.in/yaml.v3`, `github.com/prometheus/client_golang`, `golang.org/x/sync` (singleflight). Single static binary (`CGO_ENABLED=0`, `-trimpath -ldflags "-s -w"`); distroless `static-debian12:nonroot` image, no shell, no package manager, no `HEALTHCHECK` (Kubernetes uses `httpGet` probes). Targets: `< 30 MiB` steady-state RSS and `< 5 ms` p99 added proxy latency under 160 RPS against a fast mock upstream (measured per `tests.md` TC-NFR-01, documented in `docs/performance.md`).
- **Security & anti-spoofing:** RS256 only; never trust client `x-user-id` or `x-hindsight-*`; path canonicalization fail-closed; default-deny route table; the Hindsight API must only be reachable from the companion (Kubernetes NetworkPolicy) and only the companion holds `HINDSIGHT_API_KEY`; secrets/tokens/bodies never logged; TLS terminated by Traefik `websec-int` (NetBird-only), companion listens plain HTTP in-cluster.
- **Reliability & timeouts:** distinct timeouts — short JWKS/metadata fetch timeout, `server.stream_response_timeout` for upstream header stall detection only, context cancellation on client disconnect, graceful drain on SIGTERM. No server `WriteTimeout` (long streams). Singleflight + cooldown guards JWKS refresh storms; failed refresh retains cached keys.
- **Streaming efficiency:** no response buffering, per-read flush; upstream `http.Transport` tuned (`MaxIdleConnsPerHost: 100`, idle-connection reuse) and pinned by a unit test to avoid TIME_WAIT churn (mirrors the `litellm-oidc` performance fix).
- **Configurability:** YAML ConfigMap + `HINDSIGHT_OIDC_*` env overrides + atomic `SIGHUP` reload without dropping active streams; strict schema (unknown keys rejected).
- **Portability:** multi-arch `linux/amd64` + `linux/arm64` image; no cluster-specific code paths; all deployment facts (URLs, namespaces, keys) come from config/Secret.

---

## 5. Configuration Schema (Reference)

Normative schema; `config.example.yaml` mirrors this block 1:1 (with comments). Defaults stated in FR/§3 apply when a field is omitted. `hindsight.api_key` (yaml, runtime-only) is a dev-only inline alternative to the env var and is never present in `config.example.yaml` as a live key.

```yaml
server:
  listen_addr: ":8080"
  read_header_timeout: "5s"
  stream_response_timeout: "300s"
  shutdown_timeout: "30s"
  max_header_bytes: 32768
  max_request_body_bytes: 10485760   # bytes; 0 disables the cap
  allowed_methods: ["GET", "POST", "PUT", "PATCH", "DELETE"]

oidc:
  issuer_url: "https://id.logarithmus.ch"
  jwks_url: "https://id.logarithmus.ch/.well-known/jwks.json"  # empty -> discovery
  audiences: ["https://memory.int.logarithmus.ch"]
  jwks_refresh_interval: "15m"
  jwks_min_refresh_cooldown: "10s"
  clock_skew: "30s"

hindsight:
  base_url: "http://hindsight.memory.svc.cluster.local:8888"
  api_key_env: "HINDSIGHT_API_KEY"
  blocked_path_prefixes:
    - "/mcp"
    - "/ui"
    - "/docs"
    - "/redoc"
    - "/openapi.json"

authorization:
  subject_claim: "sub"
  scope_claim_names: ["scope", "scp"]
  routes:
    - methods: ["POST"]
      path: "/v1/default/banks/{bank_id}/memories/recall"
      scope: "memory:read"
    - methods: ["POST"]
      path: "/v1/default/banks/{bank_id}/reflect"
      scope: "memory:read"
    - methods: ["GET"]
      path: "/v1/default/banks/{bank_id}/graph"
      scope: "memory:read"
    - methods: ["GET"]
      path: "/v1/default/banks/{bank_id}/profile"
      scope: "memory:read"
    - methods: ["GET"]
      path: "/v1/default/banks/{bank_id}/memories/{memory_id}"
      scope: "memory:read"
    - methods: ["GET"]
      path: "/v1/default/banks/{bank_id}/audit/*"
      scope: "memory:read"
    - methods: ["GET"]
      path: "/v1/default/banks/{bank_id}/export"
      scope: "memory:read"
    - methods: ["GET"]
      path: "/v1/default/banks/{bank_id}/mental-models"
      scope: "memory:read"
    - methods: ["GET"]
      path: "/v1/default/banks/{bank_id}/mental-models/{mental_model_id}"
      scope: "memory:read"
    - methods: ["GET"]
      path: "/v1/default/banks/{bank_id}/operations/{operation_id}"
      scope: "memory:read"
    - methods: ["POST"]
      path: "/v1/default/banks/{bank_id}/memories"
      scope: "memory:write"
    - methods: ["DELETE"]
      path: "/v1/default/banks/{bank_id}/memories"
      scope: "memory:write"
    - methods: ["DELETE"]
      path: "/v1/default/banks/{bank_id}/memories/{memory_id}"
      scope: "memory:write"
    - methods: ["POST"]
      path: "/v1/default/banks/{bank_id}/memories/clear"
      scope: "memory:write"
    - methods: ["POST"]
      path: "/v1/default/banks/{bank_id}/mental-models"
      scope: "memory:write"
    - methods: ["PATCH"]
      path: "/v1/default/banks/{bank_id}/mental-models/{mental_model_id}"
      scope: "memory:write"
    - methods: ["DELETE"]
      path: "/v1/default/banks/{bank_id}/mental-models/{mental_model_id}"
      scope: "memory:write"
    - methods: ["POST"]
      path: "/v1/default/banks/{bank_id}/mental-models/{mental_model_id}/refresh"
      scope: "memory:write"

headers:
  user_id_header: "x-user-id"
  strip_prefixes: ["x-hindsight-"]
  trace_id_header: "x-trace-id"
  trace_id_incoming_headers: ["x-trace-id", "x-request-id", "traceparent"]

observability:
  log_level: "info"
  metrics_path: "/metrics"
  healthz_path: "/healthz"
  readyz_path: "/readyz"
```

---

## 6. Integration Contract with Hindsight

Verified research (2026-12-30); deployment facts marked TODO/ASSUMPTION where not yet live-confirmed.

- **Upstream auth (static tenant key):** Hindsight runs `ApiKeyTenantExtension` with one static key (`HINDSIGHT_API_TENANT_API_KEY`). Clients authenticate with `Authorization: Bearer <static key>`; the companion replaces the user JWT with this key (`Authorization: Bearer <hindsight.api_key>`).
- **Identity passthrough:** Hindsight forwards only allow-listed headers to its `OperationValidatorExtension`:
  - `HINDSIGHT_API_EXTENSION_PASSTHROUGH_HEADERS=x-user-id` (comma-separated list, exactly as deployed)
  - The extension reads `context.extra_headers["x-user-id"]`.
  - **Gotcha:** "A header sent more than once is not forwarded at all, and a warning is logged." Therefore the companion MUST strip all client-supplied `x-user-id` variants and emit exactly one `x-user-id: <sub>` on every authenticated request. A missing or duplicated value fails closed in the validator.
- **Per-user bank convention:** `bank_id = "user:" + sub` (URL path form `/v1/default/banks/user:<sub>/...`). The **Hindsight-side `OperationValidatorExtension`** receives `x-user-id` and enforces the bank ACL (reject any request whose `bank_id` differs from `user:<sub>`), including reads (`recall`, `graph`, `profile`, `audit`, `export`, mental-model reads), writes (`retain`, delete/clear, mental-model mutations), and any async operations. **This extension is out of scope for this repository** (separate deliverable); the companion only supplies the trusted `x-user-id` and relies on Hindsight/validator for bank ownership.
- **Per-user memory only:** Hindsight knowledge banks and MCP are disabled in deployment: `HINDSIGHT_API_ENABLE_KB=false`, `HINDSIGHT_API_MCP_ENABLED=false`. Companion blocks `/mcp` and defaults-close knowledge-base routes.
- **Ports:** Hindsight API listens on `:8888` (proxied via `hindsight.base_url`); control-plane UI `:9999` is NOT proxied and not reachable through the companion.
- **Network boundary (TODO verify manifests):** `hindsight.base_url` should target the in-cluster Hindsight Service (`http://hindsight.<ns>.svc.cluster.local:8888`); a NetworkPolicy should allow ingress to Hindsight :8888 only from the companion pods. Ingress: Traefik `websec-int` terminates TLS for `memory.int.logarithmus.ch` (NetBird-only `int_allowed` edge ACL) and routes to the companion Service. No public CNAME/DNS for the internal host.
- **Hindsight-facing request headers after companion processing:**
  - `Authorization: Bearer <HINDSIGHT_API_KEY>` (single value)
  - `x-user-id: <sub>` (exactly one value, configurable header name)
  - `x-trace-id: <trace id>` (injected/echoed; Hindsight does not forward it to the extension — correlation only)
  - all other end-to-end client headers passed through; `x-hindsight-*` stripped.

---

## 7. Deployment, Build & CI Notes

- **Image & entrypoint:** multi-stage Dockerfile (pinned `golang:1.26-alpine` builder → `gcr.io/distroless/static-debian12:nonroot`), binary `/hindsight-oidc`, `EXPOSE 8080`, `USER nonroot:nonroot`, `ENTRYPOINT ["/hindsight-oidc"]`, `CMD ["-config", "/etc/hindsight-oidc/config.yaml"]`. No shell/HEALTHCHECK (K8s `httpGet` probes). Images published to `ghcr.io/rafaelkallis/hindsight-oidc` (repo remote `git@github.com:rafaelkallis/hindsight-oidc.git`).
- **Kubernetes runtime (TODO verify manifests; mirrors sibling layout):** Deployment in the memory/hindsight namespace; ConfigMap mounted read-only at `/etc/hindsight-oidc/config.yaml`; Secret providing env `HINDSIGHT_API_KEY` (value = Hindsight `HINDSIGHT_API_TENANT_API_KEY`); Service `hindsight-oidc` port 8080; liveness `httpGet /healthz :8080`, readiness `httpGet /readyz :8080`; `runAsNonRoot: true`, read-only root filesystem, no capabilities. Suggested (TODO tune): requests 10m CPU / 32 MiB, limits 200m CPU / 64 MiB. ConfigMap changes require either a pod restart or an out-of-band `SIGHUP` (distroless has no shell; delivery mechanism in K8s is a TODO — restart is the fallback).
- **CI — validate workflow (mirrors `litellm-oidc`):** on PR and push to `main`, four parallel jobs: `lint` (golangci-lint v2, pinned version + `.golangci.yml`), `test` (`go vet ./...` + `go test -race -count=1 ./...` with Go 1.26 via `go.mod`), `docker-build` (single-arch amd64 build, startup smoke with minimal config against unreachable endpoints asserting the `"hindsight-oidc starting"` log line, trivy CRITICAL/HIGH report-only), `e2e` (compose sweep per `tests.md` §8; PRs pass `--skip-loadgen`). All third-party actions pinned to full commit SHAs.
- **CI — publish workflow (mirrors `litellm-oidc`):** triggers push to `main` and tags `v*`; per-arch native builds (`linux/amd64` on ubuntu-24.04, `linux/arm64` on ubuntu-24.04-arm) pushed by digest with `provenance: mode=max` + SBOM attestations; `merge-and-sign` creates the multi-arch manifest + tags (semver `x.y.z`, `x.y`, `latest` on tag; `main`, `sha-<long>` on main, `latest=false` flavor), keyless cosign signature (`id-token: write` scoped to this job) with bounded retry on GHCR signature propagation, then `verify`; `scan` runs report-only trivy on the pushed digest. No GitHub Releases created.
- **Performance budget:** `docs/performance.md` records the TC-NFR-01 measurement methodology and latest verified numbers (to be created with the implementation; mirrors `litellm-oidc`'s doc).

---

## 8. Open Questions & Assumptions

- **ASSUMPTION (owner decision):** Pocket-ID API resource audience is exactly `https://memory.int.logarithmus.ch` (JWT `aud`, immutable once created), carrying permissions `memory:read` and `memory:write`. Inference (`https://inference.logarithmus.ch`) is untouched; this companion ONLY accepts `https://memory.int.logarithmus.ch`.
- **TODO (verify live):** Pocket-ID emits permissions in `scope` (space-delimited string) and/or `scp` (array); confirm claim names and exact scope strings from a live token before release. Both shapes are accepted per FR-2.1.
- **TODO (verify):** Hindsight API route list in FR-2.4 was derived from API reference research (2026-12-30); re-verify every path/method against the pinned Hindsight OpenAPI (mental models CRUD/refresh, audit/export subroutes, operations polling, clear route). Table is config-overridable and default-deny bounds mismatches.
- **ASSUMPTION:** Hindsight forwards `x-user-id` to the validator extension only when exactly one such header is present (duplicates are dropped with a warning, per verified research 2026-12-30). The companion must therefore always emit exactly one.
- **ASSUMPTION:** Hindsight runs with `HINDSIGHT_API_TENANT_API_KEY` (single tenant key), `HINDSIGHT_API_EXTENSION_PASSTHROUGH_HEADERS=x-user-id`, `HINDSIGHT_API_ENABLE_KB=false`, `HINDSIGHT_API_MCP_ENABLED=false`; API on `:8888`, UI `:9999` not proxied.
- **OUT-OF-SCOPE dependency (must exist before relying on isolation):** the Hindsight-side Python `OperationValidatorExtension` enforcing `bank_id == "user:<sub>"` is a separate deliverable. Until it is deployed, the companion alone authenticates users and forwards `x-user-id`, but Hindsight would accept arbitrary `bank_id` values from any authenticated user. Do not expose the companion to users before the validator extension is live (or implement companion-side bank enforcement as future work).
- **DECISION:** write scope (`memory:write`) does not imply read scope (`memory:read`); client tokens should be granted both permissions if both operations are needed. Missing scope claims fail closed (403).
- **DECISION:** bank collection endpoints (`GET/POST /v1/default/banks`) and bank-config/metadata routes are not proxied (default-deny 403); the companion never lists banks.
- **DECISION:** `POST .../reflect` is authorized as `memory:read` (non-mutating synthesis); mental-model `refresh` is authorized as `memory:write` (mutates stored model content). Revisit if upstream semantics differ.
- **ASSUMPTION:** in-cluster Hindsight service address `http://hindsight.memory.svc.cluster.local:8888` and namespace names are placeholders until the deployment manifests land (TODO); config is the source of truth.
- **ASSUMPTION:** `memory.int.logarithmus.ch` is exposed only on Traefik `websec-int` (NetBird-only), consistent with the infra hostname scheme; no public DNS record. No CORS handling in the companion (non-browser clients).
- **TODO:** SIGHUP reload delivery in Kubernetes (distroless, no shell): use pod restart, or a node-level signal, or a watcher; document the chosen operational procedure in the deployment runbook.
- **TODO:** Kubernetes resource requests/limits and NetworkPolicy manifests (separate infra-repo change); companion has no dependency on the infra repo at runtime.

---

## 9. Future Work

- **Hindsight-side `OperationValidatorExtension`** (separate deliverable): Python extension enforcing `bank_id == "user:" + context.extra_headers["x-user-id"]` for all operations, unit tests, and deployment wiring.
- **Companion-side bank enforcement** (defense in depth): validate `{bank_id}` path segment equals `user:<sub>` in the companion if the Hindsight-side extension is unavailable or for belt-and-braces isolation.
- **Audit log sink / OpenTelemetry propagation:** ship structured access/denial events to an append-only store (Loki/ClickHouse) and propagate W3C `traceparent` spans across Traefik → companion → Hindsight; optionally add a `x-hindsight-trace-id` passthrough once Hindsight supports it.
- **Per-scope/rate governance:** request quotas or per-user limits (e.g. write burst limits) once edge rate limits are insufficient; dataset export restrictions or redaction hooks.
- **Config-discovery of routes:** optional OpenAPI ingestion to keep `authorization.routes` in sync with Hindsight upstream releases; or a contract test against the pinned OpenAPI baseline (analogous to `litellm-oidc`'s `upstream-watch.yml`).
- **Multi-audience reuse:** if another app needs Hindsight access with its own audience, extend `oidc.audiences` and the route→scope policy rather than sharing tokens.
