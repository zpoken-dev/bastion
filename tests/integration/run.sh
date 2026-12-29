#!/usr/bin/env bash
# Live checks for features that need real processes: Redis-shared decisions across two replicas,
# state that survives a restart, the throttle and challenge actions, and the data-plane API token.
#
# Usage: tests/integration/run.sh <bastiond image> <model bundle dir>
# Needs docker and curl. Uses host ports 18080-18086 and removes everything it starts.
set -uo pipefail
IMG="$1"; BUNDLE="$(cd "$2" && pwd)"
NET="bastion-it-$$"; VOL="bastion-it-state-$$"; ADMIN="it-admin-token"; API="it-api-token"
fail=0; ok(){ echo "  PASS  $*"; }; bad(){ echo "  FAIL  $*"; fail=1; }
SQLI="GET /search?q=1' UNION SELECT password FROM users-- HTTP/1.1"
cleanup(){ docker rm -f it-redis it-a it-b it-c it-d it-e it-f >/dev/null 2>&1; docker volume rm "$VOL" >/dev/null 2>&1; docker network rm "$NET" >/dev/null 2>&1; }
trap cleanup EXIT
cleanup; docker network create "$NET" >/dev/null; docker volume create "$VOL" >/dev/null

run(){ # name port extra-args...
  local name="$1" port="$2"; shift 2
  docker run -d --name "$name" --network "$NET" -p "127.0.0.1:$port:8080" \
    -e BASTION_ADMIN_TOKEN="$ADMIN" -v "$BUNDLE:/models/onnx:ro" "$@" >/dev/null
}
wait_up(){ for _ in $(seq 1 90); do curl -fsS "http://127.0.0.1:$1/healthz" >/dev/null 2>&1 && return 0; sleep 1; done; docker logs "$2" 2>&1 | tail -5; return 1; }
tier(){ # port entity [api-key]
  local hdr=(); [ -n "${3:-}" ] && hdr=(-H "x-bastion-api-key: $3")
  curl -s "http://127.0.0.1:$1/v1/score" -H 'Content-Type: application/json' ${hdr[@]+"${hdr[@]}"} \
    -d "$(printf '{"raw": %s, "entity_id": "%s", "tenant_id": "it", "surface": "http_waf"}' "$(python3 -c 'import json,sys;print(json.dumps(sys.argv[1]))' "$SQLI")" "$2")" \
    | python3 -c 'import json,sys; print(json.load(sys.stdin).get("tier", "?"))' 2>/dev/null || echo "?"
}
feedback(){ # port entity fp(true|false)
  curl -s "http://127.0.0.1:$1/v1/feedback" -H "Authorization: Bearer $ADMIN" -H 'Content-Type: application/json' \
    -d "{\"tenant_id\":\"it\",\"surface\":\"http_waf\",\"is_false_positive\":$3,\"entity_id\":\"$2\"}"
}
authz(){ # port [extra curl args...] -> prints "status|location|retry-after"
  local port="$1"; shift
  curl -s -o /dev/null -D - -X POST "http://127.0.0.1:$port/v1/envoy/ext_authz" \
    -H "X-Original-Method: GET" -H "X-Original-Uri: /search?q=1'+UNION+SELECT+password+FROM+users--" \
    -H "X-Forwarded-For: 198.51.100.9" "$@" | tr -d '\r' | awk '/^HTTP\//{s=$2} /^location:/{l=$2} /^retry-after:/{r=$2} END{print s"|"l"|"r}'
}

echo "== shared decisions across replicas (Redis)"
docker run -d --name it-redis --network "$NET" redis:7-alpine >/dev/null
sleep 1
run it-a 18080 "$IMG" --redis-url redis://it-redis:6379/0 --redis-sync-sec 1
run it-b 18081 "$IMG" --redis-url redis://it-redis:6379/0 --redis-sync-sec 1
wait_up 18080 it-a && wait_up 18081 it-b || bad "replicas did not start"
[ "$(tier 18081 ci-bot)" = auto_block ] && ok "replica B blocks ci-bot before feedback" || bad "baseline on B"
r=$(feedback 18080 ci-bot true); echo "$r" | grep -q '"shared":"published"' && ok "feedback on A published to Redis" || bad "publish: $r"
sleep 3
[ "$(tier 18081 ci-bot)" = allowlisted ] && ok "replica B applies A's allowlist entry" || bad "B did not pick up the allowlist"
feedback 18081 ci-bot false >/dev/null; sleep 3
[ "$(tier 18080 ci-bot)" = auto_block ] && ok "true-positive on B removes the entry on A" || bad "removal did not propagate"
off_a=$(curl -s http://127.0.0.1:18080/v1/feedback -H "Authorization: Bearer $ADMIN" -H 'Content-Type: application/json' -d '{"tenant_id":"it","surface":"http_waf","is_false_positive":true}' | python3 -c 'import json,sys;print(json.load(sys.stdin)["threshold_offset"])')
off_b=$(curl -s http://127.0.0.1:18081/v1/feedback -H "Authorization: Bearer $ADMIN" -H 'Content-Type: application/json' -d '{"tenant_id":"it","surface":"http_waf","is_false_positive":true}' | python3 -c 'import json,sys;print(json.load(sys.stdin)["threshold_offset"])')
python3 -c "import sys; a,b=float('$off_a'),float('$off_b'); sys.exit(0 if b>a else 1)" && ok "threshold offset accumulates across replicas ($off_a -> $off_b)" || bad "offsets: $off_a then $off_b"

echo "== state survives a restart"
run it-c 18082 -v "$VOL:/var/lib/bastion" "$IMG" --state-file /var/lib/bastion/bastion.state --state-save-interval-sec 0
wait_up 18082 it-c || bad "it-c did not start"
feedback 18082 ops-bot true >/dev/null
docker stop -t 10 it-c >/dev/null; docker logs it-c 2>&1 | grep -q "saved state to /var/lib/bastion/bastion.state" && ok "state saved on shutdown" || bad "no save on shutdown"
docker rm it-c >/dev/null
run it-c 18082 -v "$VOL:/var/lib/bastion" "$IMG" --state-file /var/lib/bastion/bastion.state --state-save-interval-sec 0
wait_up 18082 it-c || bad "it-c did not restart"
docker logs it-c 2>&1 | grep -q "loaded state from /var/lib/bastion/bastion.state" && ok "state loaded at start" || bad "no load at start"
[ "$(tier 18082 ops-bot)" = allowlisted ] && ok "allowlist entry survived the restart" || bad "allowlist lost on restart"

echo "== softer responses"
run it-d 18083 "$IMG" --on-auto-block challenge --challenge-url https://verify.example.com/check
run it-e 18084 "$IMG" --on-auto-block throttle --throttle-per-min 2
wait_up 18083 it-d && wait_up 18084 it-e || bad "policy replicas did not start"
r=$(authz 18083); [ "${r%%|*}" = 302 ] && echo "$r" | grep -q "https://verify.example.com/check?return_to=" && ok "challenge: 302 to the challenge page ($r)" || bad "challenge: $r"
r1=$(authz 18084); r2=$(authz 18084); r3=$(authz 18084)
[ "${r1%%|*}" = 200 ] && [ "${r2%%|*}" = 200 ] && [ "${r3%%|*}" = 429 ] && ok "throttle: 2 allowed then 429 ($r3)" || bad "throttle: $r1 $r2 $r3"
docker run --rm --network "$NET" curlimages/curl:8.11.1 -s http://it-e:8080/metrics | grep -q 'bastion_ext_authz_stopped_total{action="throttle"} 1' && ok "throttle counted in metrics" || bad "throttle metric"

echo "== data-plane API token"
run it-f 18085 -e BASTION_API_TOKEN="$API" "$IMG"
wait_up 18085 it-f || bad "it-f did not start"
c=$(curl -s -o /dev/null -w '%{http_code}' http://127.0.0.1:18085/v1/score -H 'Content-Type: application/json' -d '{"raw":"GET / HTTP/1.1"}')
[ "$c" = 401 ] && ok "/v1/score without key -> 401" || bad "/v1/score without key -> $c"
[ "$(tier 18085 x "$API")" = auto_block ] && ok "/v1/score with key scores" || bad "/v1/score with key"
r=$(authz 18085); [ "${r%%|*}" = 401 ] && ok "ext_authz without key -> 401" || bad "ext_authz without key: $r"
r=$(authz 18085 -H "x-bastion-api-key: $API"); [ "${r%%|*}" = 403 ] && ok "ext_authz with key -> 403 for SQLi" || bad "ext_authz with key: $r"
docker logs it-f 2>&1 | grep -q "$API" && bad "API token appears in logs" || ok "API token never logged"
c=$(curl -s -o /dev/null -w '%{http_code}' http://127.0.0.1:18085/healthz); [ "$c" = 200 ] && ok "/healthz stays open" || bad "/healthz -> $c"

[ $fail = 0 ] && echo "INTEGRATION: ALL PASS" || { echo "INTEGRATION: FAILURES"; exit 1; }
