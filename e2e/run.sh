#!/usr/bin/env bash
# e2e/run.sh — end-to-end container verification + TC-NFR-01 performance
# budget check for hindsight-oidc.
#
# Stages (tests.md section 8):
#   1. compose up --build (mockoidc + mockhindsight + companion), wait readyz.
#   2. Auth sweep: read/write/both/no-scope/wrong-audience/expired tokens,
#      unauthenticated reject; upstream not called on rejects.
#   3. Header sweep: spoofed/duplicate/mixed-case x-user-id + x-hindsight-*;
#      exactly one x-user-id == sub, Authorization replaced, trace echoed.
#   4. Scope & route sweep: recall/retain/delete, unknown route, bank list,
#      /mcp, /ui, TRACE -> 405, bad path (%2F) -> 400.
#   5. Streaming sweep: incremental SSE delivery + client disconnect cancels
#      upstream.
#   6. Health/metrics sweep: /healthz, /readyz, /metrics families; stop
#      mockoidc -> cached-key auth still works and readyz stays 200; restart
#      mockoidc -> recovery; scrape metrics.
#   7. Recovery/errors: forced upstream 500 passthrough, unreachable upstream
#      502, logs contain no secrets.
#   8. Performance (TC-NFR-01; push-to-main only, skipped by
#      --skip-loadgen): baseline direct at mockhindsight vs companion;
#      160 RPS, 8 workers, 25 s, 3 s warmup; RSS budget; artifacts in
#      e2e/report/ (gitignored).
#   9. Teardown (--keep optional); exit non-zero if any check fails.
#
# Usage: bash e2e/run.sh [--keep] [--skip-loadgen]
set -uo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
E2E_DIR="$REPO_ROOT/e2e"
REPORT_DIR="$E2E_DIR/report"
COMPOSE="docker compose -f $E2E_DIR/docker-compose.e2e.yml"
KEEP=0
SKIP_LOADGEN=0
for arg in "$@"; do
  case "$arg" in
    --keep) KEEP=1 ;;
    --skip-loadgen) SKIP_LOADGEN=1 ;;
    *) echo "unknown flag: $arg (supported: --keep, --skip-loadgen)"; exit 2 ;;
  esac
done

# Service key shared between the companion env and sweep assertions.
SERVICE_KEY="e2e-service-key-secret"
SWEEP_SUB="e2e-sweep-user"
API_BANK="e2e-bank"
RECALL_PATH="/v1/default/banks/$API_BANK/memories/recall"
MEMORIES_PATH="/v1/default/banks/$API_BANK/memories"
MEMORY_ITEM_PATH="/v1/default/banks/$API_BANK/memories/mem-1"

COMPANION="http://127.0.0.1:18080"
MOCKOIDC_HOST="http://127.0.0.1:19091"
MOCKHINDSIGHT_HOST="http://127.0.0.1:19092"

PASS=0
FAIL=0
declare -a RESULTS=()
declare -a ALL_TOKENS=()

record() { # record <PASS|FAIL> <label> [detail]
  local status="$1" label="$2" detail="${3:-}"
  if [[ "$status" == "PASS" ]]; then
    PASS=$((PASS + 1)); RESULTS+=("PASS $label ${detail}")
    echo "  PASS: $label ${detail}"
  else
    FAIL=$((FAIL + 1)); RESULTS+=("FAIL $label ${detail}")
    echo "  FAIL: $label ${detail}"
  fi
}

section() { echo; echo "== $1 =="; }

# ---------------------------------------------------------------- helpers --

wait_readyz() {
  local url="$1" tries="${2:-60}"
  for _ in $(seq 1 "$tries"); do
    code="$(curl -s -o /dev/null -w '%{http_code}' "$url" 2>/dev/null || echo 000)"
    [[ "$code" == "200" ]] && return 0
    sleep 1
  done
  return 1
}

mint_token() { # mint_token [query params...] -> prints access_token
  local qs="$*"
  local out
  for _ in 1 2 3 4 5; do
    out="$(curl -s -X POST "$MOCKOIDC_HOST/token?$qs" | jq -r '.access_token // empty')"
    if [[ -n "$out" && "$out" != "null" ]]; then
      ALL_TOKENS+=("$out")
      echo "$out"
      return 0
    fi
    sleep 1
  done
  return 1
}

reset_mock() {
  curl -s -X POST "$MOCKHINDSIGHT_HOST/_reset" -o /dev/null
}

inspect_filter() { # inspect_filter <jq filter> [n]
  local n="${2:-10}"
  curl -s "$MOCKHINDSIGHT_HOST/_inspect?n=$n" | jq -r "$1"
}

check_status() { # check_status <label> <actual> <expected>
  if [[ "$2" == "$3" ]]; then
    record PASS "$1" "status=$2"
  else
    record FAIL "$1" "got=[$2] want=[$3]"
  fi
}

check_json_error() { # check_json_error <label> <file> <expected-reason>
  local got
  got="$(jq -r '.error // empty' "$2" 2>/dev/null)"
  if [[ "$got" == "$3" ]]; then
    record PASS "$1" "error=$got"
  else
    record FAIL "$1" "got=[$got] want=[$3]"
  fi
}

check_eq() { # check_eq <label> <actual> <expected>
  if [[ "$2" == "$3" ]]; then
    record PASS "$1"
  else
    record FAIL "$1" "got=[$2] want=[$3]"
  fi
}

# ------------------------------------------------------------------ stage 1 --

section "Stage 1: build and start the e2e compose stack"
cd "$REPO_ROOT"
$COMPOSE down --remove-orphans >/dev/null 2>&1 || true
mkdir -p "$REPORT_DIR"
if ! $COMPOSE up -d --build 2>&1 | tee "$REPORT_DIR/compose-up.log"; then
  echo "compose up failed; aborting"
  exit 1
fi

echo "waiting for companion /readyz ..."
if wait_readyz "$COMPANION/readyz" 90; then
  record PASS "readyz-200-after-startup"
else
  record FAIL "readyz-200-after-startup" "timed out"
  $COMPOSE logs companion > "$REPORT_DIR/companion-startup.log" 2>&1 || true
  $COMPOSE down --remove-orphans >/dev/null 2>&1 || true
  exit 1
fi

# ---------------------------------------------------------------- stage 2 --

section "Stage 2: auth sweep"

TOKEN_READ="$(mint_token "sub=$SWEEP_SUB&scope=openid%20memory:read")"
TOKEN_WRITE="$(mint_token "sub=$SWEEP_SUB&scope=openid%20memory:write")"
TOKEN_BOTH="$(mint_token "sub=$SWEEP_SUB&scope=openid%20memory:read%20memory:write")"
TOKEN_NOSCOPE="$(mint_token "sub=$SWEEP_SUB")"
TOKEN_WRONGAUD="$(mint_token "sub=$SWEEP_SUB&scope=openid%20memory:read&aud=wrong-audience")"
TOKEN_EXPIRED="$(mint_token "sub=$SWEEP_SUB&scope=openid%20memory:read&iat_offset=-10m&ttl=1m")"
for t in "$TOKEN_READ" "$TOKEN_WRITE" "$TOKEN_BOTH" "$TOKEN_NOSCOPE" "$TOKEN_WRONGAUD" "$TOKEN_EXPIRED"; do
  if [[ -z "$t" || "$t" == "null" ]]; then
    record FAIL "mint-token"
    echo "cannot continue without sweep tokens; aborting"
    $COMPOSE down --remove-orphans >/dev/null 2>&1 || true
    exit 1
  fi
done
record PASS "mint-tokens" "(read/write/both/no-scope/wrong-aud/expired)"

reset_mock

post_recall() { # post_recall <name> <token-or-empty> [body]
  local name="$1" token="$2" body="${3:-{\"query\":\"e2e\"}}"
  local -a auth_args=()
  if [[ -n "$token" ]]; then auth_args=(-H "Authorization: Bearer $token"); fi
  curl -s -o "$REPORT_DIR/auth-$name.json" -w '%{http_code}' \
    -X POST "$COMPANION$RECALL_PATH" \
    "${auth_args[@]}" -H "Content-Type: application/json" -d "$body"
}

check_status "auth-read-200" "$(post_recall read "$TOKEN_READ")" "200"
check_status "auth-write-only-403" "$(post_recall write-only "$TOKEN_WRITE")" "403"
check_json_error "auth-write-only-insufficient-scope" "$REPORT_DIR/auth-write-only.json" "insufficient_scope"
check_status "auth-both-200" "$(post_recall both "$TOKEN_BOTH")" "200"
check_status "auth-no-scope-403" "$(post_recall no-scope "$TOKEN_NOSCOPE")" "403"
check_json_error "auth-no-scope-insufficient-scope" "$REPORT_DIR/auth-no-scope.json" "insufficient_scope"
check_status "auth-wrong-audience-401" "$(post_recall wrong-aud "$TOKEN_WRONGAUD")" "401"
check_json_error "auth-wrong-audience-reason" "$REPORT_DIR/auth-wrong-aud.json" "audience_mismatch"
check_status "auth-expired-401" "$(post_recall expired "$TOKEN_EXPIRED")" "401"
check_json_error "auth-expired-reason" "$REPORT_DIR/auth-expired.json" "expired"
check_status "auth-unauthenticated-401" "$(post_recall unauth "" '{}')" "401"
check_json_error "auth-unauthenticated-reason" "$REPORT_DIR/auth-unauth.json" "missing_token"

# WWW-Authenticate challenges.
curl -s -D "$REPORT_DIR/auth-unauth-headers.txt" -o /dev/null -X POST "$COMPANION$RECALL_PATH" -d '{}'
if tr -d '\r' < "$REPORT_DIR/auth-unauth-headers.txt" | grep -qi '^www-authenticate: Bearer$'; then
  record PASS "auth-unauth-www-authenticate-bearer"
else
  record FAIL "auth-unauth-www-authenticate-bearer" "$(tr -d '\r' < "$REPORT_DIR/auth-unauth-headers.txt" | grep -i '^www-authenticate:' || true)"
fi
curl -s -D "$REPORT_DIR/auth-scope-headers.txt" -o /dev/null -X POST "$COMPANION$RECALL_PATH" \
  -H "Authorization: Bearer $TOKEN_WRITE" -H "Content-Type: application/json" -d '{}'
if tr -d '\r' < "$REPORT_DIR/auth-scope-headers.txt" | grep -qi 'insufficient_scope.*scope="memory:read"\|scope="memory:read".*insufficient_scope'; then
  record PASS "auth-403-www-authenticate-insufficient-scope"
else
  record FAIL "auth-403-www-authenticate-insufficient-scope" "$(tr -d '\r' < "$REPORT_DIR/auth-scope-headers.txt" | grep -i '^www-authenticate:' || true)"
fi

# Only the two accepted requests (read, both) reached upstream.
AUTH_RECORDED="$(inspect_filter '.requests | length' 100)"
check_eq "auth-upstream-called-on-accepts-only" "$AUTH_RECORDED" "2"
check_eq "auth-upstream-paths-recall" \
  "$(inspect_filter '[.requests[].path] | unique | join(",")')" "$RECALL_PATH"

# ---------------------------------------------------------------- stage 3 --

section "Stage 3: header sweep"
reset_mock

curl -s -o "$REPORT_DIR/hdr-body.json" -w '%{http_code}' \
  -D "$REPORT_DIR/hdr-response-headers.txt" \
  -X POST "$COMPANION$RECALL_PATH?probe=1" \
  -H "Authorization: Bearer $TOKEN_READ" \
  -H "x-user-id: spoofed-one" \
  -H "X-User-Id: spoofed-two" \
  -H "x-UsEr-Id: spoofed-three" \
  -H "x-hindsight-user-id: spoofed-hindsight" \
  -H "x-hindsight-evil: drop-me" \
  -H "x-trace-id: trace-e2e-abc-123" \
  -H "x-request-id: req-should-not-win" \
  -H "Content-Type: application/json" \
  -d '{"query":"e2e header sweep"}' > "$REPORT_DIR/hdr-status.txt"
check_status "hdr-proxy-200" "$(cat "$REPORT_DIR/hdr-status.txt")" "200"
check_eq "hdr-response-body-ok" "$(jq -r '.status // empty' "$REPORT_DIR/hdr-body.json")" "ok"

check_eq "hdr-x-user-id-single-value" \
  "$(inspect_filter '.requests[0].headers["X-User-Id"] | length' 1)" "1"
check_eq "hdr-x-user-id-is-sub" \
  "$(inspect_filter '.requests[0].headers["X-User-Id"][0]' 1)" "$SWEEP_SUB"
check_eq "hdr-user-id-count" "$(inspect_filter '.requests[0].user_id_count' 1)" "1"
check_eq "hdr-duplicate-user-id-flag" "$(inspect_filter '.requests[0].duplicate_user_id' 1)" "false"
check_eq "hdr-authorization-length" \
  "$(inspect_filter '.requests[0].headers.Authorization | length' 1)" "1"
check_eq "hdr-authorization-is-service-key" \
  "$(inspect_filter '.requests[0].headers.Authorization[0]' 1)" "Bearer $SERVICE_KEY"
check_eq "hdr-no-spoofed-values" \
  "$(inspect_filter '.requests[0].headers | tostring | contains("spoof") | not' 1)" "true"
check_eq "hdr-no-x-hindsight-headers" \
  "$(inspect_filter '[.requests[0].headers | keys[] | select(ascii_downcase | startswith("x-hindsight-"))] | length' 1)" "0"
check_eq "hdr-trace-upstream" \
  "$(inspect_filter '.requests[0].headers["X-Trace-Id"] | join(",")' 1)" "trace-e2e-abc-123"
check_eq "hdr-query-preserved" \
  "$(inspect_filter '.requests[0].path' 1)" "$RECALL_PATH?probe=1"
check_eq "hdr-body-preserved" \
  "$(inspect_filter '.requests[0].body | contains("e2e header sweep")' 1)" "true"
TRACE_RESP_COUNT="$(tr -d '\r' < "$REPORT_DIR/hdr-response-headers.txt" | grep -ci '^x-trace-id:' || true)"
check_eq "hdr-response-trace-once" "$TRACE_RESP_COUNT" "1"
TRACE_RESP_VAL="$(tr -d '\r' < "$REPORT_DIR/hdr-response-headers.txt" | grep -i '^x-trace-id:' | awk '{print $2}')"
check_eq "hdr-response-trace-echoed" "$TRACE_RESP_VAL" "trace-e2e-abc-123"

# ---------------------------------------------------------------- stage 4 --

section "Stage 4: scope & route sweep"
reset_mock

route_req() { # route_req <name> <method> <path> <token> [extra curl args...]
  local name="$1" method="$2" path="$3" token="$4"; shift 4
  curl -s -o "$REPORT_DIR/route-$name.json" -w '%{http_code}' \
    -X "$method" "$COMPANION$path" \
    -H "Authorization: Bearer $token" \
    -H "Content-Type: application/json" "$@"
}

check_status "route-recall-read-200" "$(route_req recall-read POST "$RECALL_PATH" "$TOKEN_READ" -d '{"query":"e2e"}')" "200"
check_status "route-recall-write-only-403" "$(route_req recall-write POST "$RECALL_PATH" "$TOKEN_WRITE" -d '{}')" "403"
check_json_error "route-recall-write-reason" "$REPORT_DIR/route-recall-write.json" "insufficient_scope"
check_status "route-retain-read-only-403" "$(route_req retain-read POST "$MEMORIES_PATH" "$TOKEN_READ" -d '{}')" "403"
check_json_error "route-retain-read-reason" "$REPORT_DIR/route-retain-read.json" "insufficient_scope"
check_status "route-retain-write-200" "$(route_req retain-write POST "$MEMORIES_PATH" "$TOKEN_WRITE" -d '{}')" "200"
check_status "route-delete-read-only-403" "$(route_req delete-read DELETE "$MEMORY_ITEM_PATH" "$TOKEN_READ")" "403"
check_json_error "route-delete-read-reason" "$REPORT_DIR/route-delete-read.json" "insufficient_scope"
check_status "route-unknown-403" "$(route_req unknown GET "/v1/default/banks/$API_BANK/does-not-exist" "$TOKEN_READ")" "403"
check_json_error "route-unknown-reason" "$REPORT_DIR/route-unknown.json" "route_not_allowed"
check_status "route-bank-list-403" "$(route_req bank-list GET "/v1/default/banks" "$TOKEN_READ")" "403"
check_json_error "route-bank-list-reason" "$REPORT_DIR/route-bank-list.json" "route_not_allowed"
check_status "route-mcp-403" "$(route_req mcp GET "/mcp" "$TOKEN_READ")" "403"
check_json_error "route-mcp-reason" "$REPORT_DIR/route-mcp.json" "path_blocked"
check_status "route-ui-403" "$(route_req ui GET "/ui" "$TOKEN_READ")" "403"
check_json_error "route-ui-reason" "$REPORT_DIR/route-ui.json" "path_blocked"

TRACE_STATUS="$(curl -s -o "$REPORT_DIR/route-trace.json" -w '%{http_code}' \
  -X TRACE "$COMPANION$RECALL_PATH" -H "Authorization: Bearer $TOKEN_READ")"
check_status "route-trace-405" "$TRACE_STATUS" "405"
check_json_error "route-trace-reason" "$REPORT_DIR/route-trace.json" "method_not_allowed"

BAD_PATH_STATUS="$(curl -s --path-as-is -o "$REPORT_DIR/route-bad-path.json" -w '%{http_code}' \
  -X GET "$COMPANION/v1/default/banks/${API_BANK}%2Fmemories/recall" \
  -H "Authorization: Bearer $TOKEN_READ")"
check_status "route-bad-path-400" "$BAD_PATH_STATUS" "400"
check_json_error "route-bad-path-reason" "$REPORT_DIR/route-bad-path.json" "invalid_path"

check_eq "route-upstream-called-on-accepts-only" "$(inspect_filter '.requests | length' 100)" "2"
check_eq "route-upstream-accepted-paths" \
  "$(inspect_filter '[.requests[].path] | sort | join(",")' 100)" "$MEMORIES_PATH,$RECALL_PATH"

# ---------------------------------------------------------------- stage 5 --

section "Stage 5: streaming sweep"
reset_mock

SSE_TIMING="$(curl -sN -D "$REPORT_DIR/sse-headers.txt" -o "$REPORT_DIR/sse-body.txt" \
  -w '%{http_code} %{time_starttransfer} %{time_total}' \
  -X POST "$COMPANION$RECALL_PATH?sse=1&sse_delay=200ms" \
  -H "Authorization: Bearer $TOKEN_READ")"
read -r SSE_CODE SSE_START SSE_TOTAL <<< "$SSE_TIMING"
check_status "sse-status-200" "$SSE_CODE" "200"
if awk "BEGIN{exit !(($SSE_TOTAL - $SSE_START) >= 0.4)}"; then
  record PASS "sse-incremental-first-event-early" "starttransfer=${SSE_START}s total=${SSE_TOTAL}s"
else
  record FAIL "sse-incremental-first-event-early" "starttransfer=${SSE_START}s total=${SSE_TOTAL}s"
fi
if grep -q '"content":"chunk 0"' "$REPORT_DIR/sse-body.txt" && \
   grep -q '"content":"chunk 4"' "$REPORT_DIR/sse-body.txt" && \
   grep -q 'data: \[DONE\]' "$REPORT_DIR/sse-body.txt"; then
  record PASS "sse-body-complete"
else
  record FAIL "sse-body-complete" "$(head -c 200 "$REPORT_DIR/sse-body.txt")"
fi
if tr -d '\r' < "$REPORT_DIR/sse-headers.txt" | grep -qi '^content-type: text/event-stream'; then
  record PASS "sse-content-type"
else
  record FAIL "sse-content-type"
fi

# Client disconnect mid-stream must cancel the upstream request.
reset_mock
curl -sN --max-time 10 -o /dev/null \
  -X POST "$COMPANION$RECALL_PATH?sse=1&sse_delay=500ms" \
  -H "Authorization: Bearer $TOKEN_READ" &
SSE_PID=$!
sleep 0.4
kill "$SSE_PID" 2>/dev/null || true
wait "$SSE_PID" 2>/dev/null || true
DISC_OK=0
for _ in $(seq 1 50); do
  if [[ "$(inspect_filter '.requests[0].disconnected // false' 1)" == "true" ]]; then
    DISC_OK=1
    break
  fi
  sleep 0.2
done
if [[ "$DISC_OK" == "1" ]]; then
  record PASS "sse-client-disconnect-cancels-upstream"
else
  record FAIL "sse-client-disconnect-cancels-upstream" "mock did not observe upstream cancellation"
fi
wait_sse_interrupt() { sleep 1; }
wait_sse_interrupt

# ---------------------------------------------------------------- stage 6 --

section "Stage 6: health/metrics sweep"

check_status "healthz-200" "$(curl -s -o "$REPORT_DIR/healthz.json" -w '%{http_code}' "$COMPANION/healthz")" "200"
check_eq "healthz-body" "$(jq -r '.status // empty' "$REPORT_DIR/healthz.json")" "ok"
check_status "readyz-200" "$(curl -s -o "$REPORT_DIR/readyz.json" -w '%{http_code}' "$COMPANION/readyz")" "200"
check_eq "readyz-body" "$(jq -r '.status // empty' "$REPORT_DIR/readyz.json")" "ready"

curl -s "$COMPANION/metrics" > "$REPORT_DIR/metrics.txt"
for family in hindsight_oidc_requests_total hindsight_oidc_auth_failures_total \
              hindsight_oidc_authz_failures_total hindsight_oidc_upstream_latency_seconds \
              hindsight_oidc_active_streams hindsight_oidc_ready; do
  if grep -q "^# HELP $family" "$REPORT_DIR/metrics.txt"; then
    record PASS "metrics-family-$family"
  else
    record FAIL "metrics-family-$family"
  fi
done
REQUESTS_TOTAL="$(grep '^hindsight_oidc_requests_total{' "$REPORT_DIR/metrics.txt" | awk '{s+=$2} END {print s+0}')"
if awk "BEGIN{exit !($REQUESTS_TOTAL >= 1)}"; then
  record PASS "metrics-requests-total-counts" "sum=$REQUESTS_TOTAL"
else
  record FAIL "metrics-requests-total-counts" "sum=$REQUESTS_TOTAL"
fi
for reason in missing_token expired audience_mismatch; do
  if grep -q "hindsight_oidc_auth_failures_total{reason=\"$reason\"}" "$REPORT_DIR/metrics.txt"; then
    record PASS "metrics-auth-failure-$reason"
  else
    record FAIL "metrics-auth-failure-$reason"
  fi
done
for reason in insufficient_scope route_not_allowed path_blocked; do
  if grep -q "hindsight_oidc_authz_failures_total{reason=\"$reason\"}" "$REPORT_DIR/metrics.txt"; then
    record PASS "metrics-authz-failure-$reason"
  else
    record FAIL "metrics-authz-failure-$reason"
  fi
done
if grep -q '^hindsight_oidc_ready 1$' "$REPORT_DIR/metrics.txt"; then
  record PASS "metrics-ready-gauge-1"
else
  record FAIL "metrics-ready-gauge-1"
fi
if grep -q '^hindsight_oidc_active_streams 0$' "$REPORT_DIR/metrics.txt"; then
  record PASS "metrics-active-streams-0"
else
  record FAIL "metrics-active-streams-0" "$(grep '^hindsight_oidc_active_streams' "$REPORT_DIR/metrics.txt" || true)"
fi
if grep -q '^hindsight_oidc_upstream_latency_seconds_count{status="200"}' "$REPORT_DIR/metrics.txt"; then
  record PASS "metrics-upstream-latency-status-200"
else
  record FAIL "metrics-upstream-latency-status-200"
fi

# Stop the issuer: cached JWKS keys must keep the data plane working and
# /readyz 200.
$COMPOSE stop mockoidc >/dev/null 2>&1
sleep 1
READYZ_NO_OIDC="$(curl -s -o /dev/null -w '%{http_code}' "$COMPANION/readyz")"
check_status "readyz-200-while-oidc-down" "$READYZ_NO_OIDC" "200"
NOIDC_STATUS="$(curl -s -o "$REPORT_DIR/oidc-down.json" -w '%{http_code}' \
  -X POST "$COMPANION$RECALL_PATH" -H "Authorization: Bearer $TOKEN_READ" \
  -H "Content-Type: application/json" -d '{"query":"cached"}')"
check_status "cached-key-auth-200-while-oidc-down" "$NOIDC_STATUS" "200"

# Restart the issuer and recover.
$COMPOSE start mockoidc >/dev/null 2>&1
if wait_readyz "$MOCKOIDC_HOST/_health" 30; then
  record PASS "mockoidc-restarted"
else
  record FAIL "mockoidc-restarted" "issuer did not come back"
fi
if wait_readyz "$COMPANION/readyz" 30; then
  record PASS "readyz-200-after-oidc-restart"
else
  record FAIL "readyz-200-after-oidc-restart"
fi
TOKEN_POST_RESTART="$(mint_token "sub=after-restart&scope=openid%20memory:read")"
POST_RESTART_STATUS="$(curl -s -o "$REPORT_DIR/post-restart.json" -w '%{http_code}' \
  -X POST "$COMPANION$RECALL_PATH" -H "Authorization: Bearer $TOKEN_POST_RESTART" \
  -H "Content-Type: application/json" -d '{"query":"restart"}')"
check_status "auth-200-after-oidc-restart" "$POST_RESTART_STATUS" "200"
curl -s "$COMPANION/metrics" > "$REPORT_DIR/metrics-after-restart.txt"
if grep -q '^hindsight_oidc_ready 1$' "$REPORT_DIR/metrics-after-restart.txt"; then
  record PASS "metrics-ready-gauge-1-after-restart"
else
  record FAIL "metrics-ready-gauge-1-after-restart"
fi

# ---------------------------------------------------------------- stage 7 --

section "Stage 7: recovery/errors and log secret sweep"

MOCK500_STATUS="$(curl -s -o "$REPORT_DIR/upstream-500.json" -w '%{http_code}' \
  -X POST "$COMPANION$RECALL_PATH?mock_status=500" \
  -H "Authorization: Bearer $TOKEN_READ" -H "Content-Type: application/json" -d '{}')"
check_status "upstream-500-passthrough" "$MOCK500_STATUS" "500"
check_eq "upstream-500-body" "$(jq -r '.mock_status // empty' "$REPORT_DIR/upstream-500.json")" "500"

$COMPOSE stop mockhindsight >/dev/null 2>&1
sleep 1
UNREACHABLE_STATUS="$(curl -s -o "$REPORT_DIR/upstream-unreachable.json" -w '%{http_code}' \
  -X POST "$COMPANION$RECALL_PATH" \
  -H "Authorization: Bearer $TOKEN_READ" -H "Content-Type: application/json" -d '{}')"
check_status "upstream-unreachable-502" "$UNREACHABLE_STATUS" "502"
check_json_error "upstream-unreachable-reason" "$REPORT_DIR/upstream-unreachable.json" "upstream_error"

$COMPOSE start mockhindsight >/dev/null 2>&1
if wait_readyz "$MOCKHINDSIGHT_HOST/_health" 30; then
  record PASS "mockhindsight-restarted"
else
  record FAIL "mockhindsight-restarted" "upstream did not come back"
fi
sleep 1
RECOVERED_STATUS="$(curl -s -o "$REPORT_DIR/upstream-recovered.json" -w '%{http_code}' \
  -X POST "$COMPANION$RECALL_PATH" \
  -H "Authorization: Bearer $TOKEN_READ" -H "Content-Type: application/json" -d '{}')"
check_status "upstream-recovered-200" "$RECOVERED_STATUS" "200"

$COMPOSE logs companion > "$REPORT_DIR/companion.log" 2>&1 || true
LOG_SECRETS=( "$SERVICE_KEY" "Authorization" "Bearer " "e2e header sweep" )
LOG_SECRETS+=( "${ALL_TOKENS[@]}" )
LOG_LEAK=0
for secret in "${LOG_SECRETS[@]}"; do
  [[ -z "$secret" ]] && continue
  if grep -Fq "$secret" "$REPORT_DIR/companion.log"; then
    record FAIL "logs-no-secret" "found forbidden value (len=${#secret})"
    LOG_LEAK=1
    break
  fi
done
if [[ "$LOG_LEAK" == "0" ]]; then
  record PASS "logs-no-secrets"
fi

# ---------------------------------------------------------------- stage 8 --

section "Stage 8: TC-NFR-01 performance budget check"

if [[ "$SKIP_LOADGEN" == "1" ]]; then
  echo "-- skipping loadgen stage (--skip-loadgen) --"
else
LOAD_ARGS=(--rps 160 --workers 8 --duration 25s --warmup 3s)
echo "load: ${LOAD_ARGS[*]} (recall JSON endpoint, token-authenticated)"

LOAD_TOKEN="$(mint_token "sub=load-user&scope=openid%20memory:read&ttl=1h")"
if [[ -z "$LOAD_TOKEN" || "$LOAD_TOKEN" == "null" ]]; then
  record FAIL "load-token-mint" "empty token; perf run would be invalid"
  LOAD_TOKEN=""
else
  record PASS "load-token-mint"
fi
AUTH="Bearer $LOAD_TOKEN"

if [[ -n "$LOAD_TOKEN" ]]; then
  SMOKE_STATUS="$(curl -s -o /dev/null -w '%{http_code}' -X POST "$COMPANION$RECALL_PATH" \
    -H "Authorization: $AUTH" -H "Content-Type: application/json" -d '{"query":"ping"}')"
  if [[ "$SMOKE_STATUS" == "200" ]]; then
    record PASS "load-path-smoke-200"
  else
    record FAIL "load-path-smoke-200" "status=$SMOKE_STATUS; companion perf numbers would measure rejections"
  fi
fi

echo "-- pre-build loadgen image --"
LOADGEN_READY=0
if $COMPOSE build loadgen >"$REPORT_DIR/loadgen-build.log" 2>&1; then
  record PASS "loadgen-build"
  LOADGEN_READY=1
else
  record FAIL "loadgen-build" "see $REPORT_DIR/loadgen-build.log"
fi

run_loadgen() { # run_loadgen <label> <url> <json-file>
  local label="$1" url="$2" out="$3"
  if ! $COMPOSE run --rm loadgen "${LOAD_ARGS[@]}" -url "$url" -auth "$AUTH" \
       >"$out" 2>"${out%.json}.log"; then
    record FAIL "loadgen-$label" "loadgen exited non-zero (see ${out%.json}.log)"
    return 1
  fi
  if ! jq -e . "$out" >/dev/null 2>&1; then
    record FAIL "loadgen-$label-json-valid" "not valid JSON (see ${out%.json}.log)"
    return 1
  fi
  record PASS "loadgen-$label-json-valid"
  echo "  $label: $(jq -r '"\(.requests) req, \(.errors) errors, \(.throughput_rps | floor) rps"' "$out")"
  return 0
}

BASE_JSON_OK=0
COMP_JSON_OK=0
echo "-- run A: direct to mockhindsight (baseline) --"
if [[ "$LOADGEN_READY" == "1" ]] && \
   run_loadgen baseline "http://mockhindsight:9092$RECALL_PATH" "$REPORT_DIR/load-baseline.json"; then
  BASE_JSON_OK=1
fi
echo "-- run B: through the companion --"
if [[ "$LOADGEN_READY" == "1" ]] && \
   run_loadgen companion "http://companion:8080$RECALL_PATH" "$REPORT_DIR/load-companion.json"; then
  COMP_JSON_OK=1
fi

if [[ "$BASE_JSON_OK" == "1" && "$COMP_JSON_OK" == "1" ]]; then
  B_STATUS_OK="$(jq '.statuses["200"] // 0' "$REPORT_DIR/load-baseline.json")"
  B_STATUS_BAD="$(jq '[.statuses | to_entries[] | select(.key != "200") | .value] | add // 0' "$REPORT_DIR/load-baseline.json")"
  C_STATUS_OK="$(jq '.statuses["200"] // 0' "$REPORT_DIR/load-companion.json")"
  C_STATUS_BAD="$(jq '[.statuses | to_entries[] | select(.key != "200") | .value] | add // 0' "$REPORT_DIR/load-companion.json")"
  if [[ "$B_STATUS_BAD" == "0" && "$C_STATUS_BAD" == "0" && "$B_STATUS_OK" -gt 0 && "$C_STATUS_OK" -gt 0 ]]; then
    record PASS "load-all-200" "baseline=$B_STATUS_OK companion=$C_STATUS_OK"
  else
    record FAIL "load-all-200" "baseline ok=$B_STATUS_OK bad=$B_STATUS_BAD; companion ok=$C_STATUS_OK bad=$C_STATUS_BAD"
  fi
else
  record FAIL "load-all-200" "loadgen report missing or invalid"
fi

RSS_LINE="$(docker stats --no-stream --format '{{.MemUsage}}' "$($COMPOSE ps -q companion)" 2>/dev/null || echo unknown)"
echo "companion RSS during/after load: $RSS_LINE"
echo "$RSS_LINE" > "$REPORT_DIR/companion-rss.txt"

python3 - "$REPORT_DIR/load-baseline.json" "$REPORT_DIR/load-companion.json" "$REPORT_DIR/companion-rss.txt" > "$REPORT_DIR/overhead.txt" 2> "$REPORT_DIR/overhead.err" <<'PYEOF'
import json, re, sys

def load(path):
    try:
        with open(path) as f:
            return json.load(f)
    except (OSError, json.JSONDecodeError) as e:
        print(f"cannot parse {path}: {e}", file=sys.stderr)
        return None

def latency(d):
    return (d or {}).get("latency_ms") or {}

def fmt(v, spec=".2f"):
    return "n/a" if v is None else format(v, spec)

def summary(name, d):
    if d is None:
        print(f"{name}: unavailable (report missing or not JSON)")
        return
    lat = latency(d)
    print(f"{name}: {d.get('requests')} req, {d.get('errors')} errors, "
          f"{fmt(d.get('throughput_rps'), '.0f')} rps, "
          f"p50={fmt(lat.get('p50'))}ms p95={fmt(lat.get('p95'))}ms p99={fmt(lat.get('p99'))}ms")

base = load(sys.argv[1])
comp = load(sys.argv[2])
summary("baseline ", base)
summary("companion", comp)

if base is not None and comp is not None:
    bl, cl = latency(base), latency(comp)
    for p in ("p50", "p95", "p99"):
        if bl.get(p) is not None and cl.get(p) is not None:
            print(f"overhead {p}: {cl[p]-bl[p]:+.2f} ms")

try:
    rss_line = open(sys.argv[3]).read().strip()
except OSError:
    rss_line = ""
m = re.match(r"([0-9.]+)([KMGT])iB", rss_line)
rss_mib = None
if m:
    mult = {"K": 1/1024, "M": 1, "G": 1024, "T": 1024*1024}[m.group(2)]
    rss_mib = float(m.group(1)) * mult
    print(f"companion RSS: {rss_mib:.2f} MiB ({rss_line})")
else:
    print(f"companion RSS: unparseable ({rss_line!r})")

failed = False
base_p99 = latency(base).get("p99") if base is not None else None
comp_p99 = latency(comp).get("p99") if comp is not None else None
if base_p99 is not None and comp_p99 is not None:
    ov = comp_p99 - base_p99
    ok = ov < 5
    print(f"BUDGET overhead-p99<5ms : {'PASS' if ok else 'FAIL'} ({ov:+.2f} ms)")
    failed = failed or not ok
else:
    print("BUDGET overhead-p99<5ms : FAIL (latency data missing)")
    failed = True

if rss_mib is not None:
    ok = rss_mib < 30
    print(f"BUDGET rss<30MiB        : {'PASS' if ok else 'FAIL'} ({rss_mib:.2f} MiB)")
    failed = failed or not ok
else:
    print(f"BUDGET rss<30MiB        : FAIL (unparseable: {rss_line!r})")
    failed = True

sys.exit(1 if failed else 0)
PYEOF
BUDGET_RC=$?
cat "$REPORT_DIR/overhead.txt"
if [[ "$BUDGET_RC" -ne 0 ]]; then
  record FAIL "nfr-budget" "violated or report unavailable (rc=$BUDGET_RC; see $REPORT_DIR/overhead.err)"
else
  record PASS "nfr-budget"
fi
fi # --skip-loadgen

# ---------------------------------------------------------------- stage 9 --

section "Stage 9: teardown"
$COMPOSE logs companion > "$REPORT_DIR/companion.log" 2>&1 || true
$COMPOSE logs mockoidc > "$REPORT_DIR/mockoidc.log" 2>&1 || true
$COMPOSE logs mockhindsight > "$REPORT_DIR/mockhindsight.log" 2>&1 || true
if [[ "$KEEP" != "1" ]]; then
  $COMPOSE down --remove-orphans >/dev/null 2>&1 || true
  echo "stack torn down (re-run with --keep to leave it up)"
fi

# ----------------------------------------------------------------- summary --

section "Summary"
echo "PASS: $PASS  FAIL: $FAIL"
for r in "${RESULTS[@]}"; do echo "  $r"; done
{ echo "PASS: $PASS  FAIL: $FAIL"; printf '%s\n' "${RESULTS[@]}"; } > "$REPORT_DIR/final-report.txt"

if [[ "$FAIL" -gt 0 ]]; then
  echo
  echo "e2e run had failures; artifacts in $REPORT_DIR"
  exit 1
fi
echo
echo "e2e run fully green; artifacts in $REPORT_DIR"
