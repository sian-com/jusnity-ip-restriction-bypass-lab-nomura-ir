#!/usr/bin/env bash
# main ブランチ（脆弱性のある構成）で、4つの層の問題が実際に起きることを確かめる。
# 1件でも期待と違えば終了コード 1 で止まる。最後に ALL VULNERABILITY REPRODUCTION CHECKS PASSED を出す。
set -euo pipefail

cd "$(dirname "$0")/.."
PORT="${LAB_PORT:-18700}"
DIRECT_PORT="${LAB_DIRECT_PORT:-18701}"
BASE_URL="http://127.0.0.1:${PORT}"
SERVICE_ID="jusnity-ip-restriction-lab"

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

fail() { echo "FAIL: $*" >&2; exit 1; }

echo "=== [0] Waiting for ${SERVICE_ID} on ${BASE_URL}/ready ==="
ready_ok=0
for _ in $(seq 1 30); do
  resp="$(curl -fsS -m 2 "${BASE_URL}/ready" 2>/dev/null || true)"
  if printf '%s' "$resp" | python3 -c 'import sys,json
try:
    d = json.load(sys.stdin)
except Exception:
    sys.exit(1)
sys.exit(0 if d.get("service") == "jusnity-ip-restriction-lab" and d.get("members_seeded") == 6 else 1)' 2>/dev/null; then
    ready_ok=1
    break
  fi
  sleep 1
done
if [[ "$ready_ok" -ne 1 ]]; then
  echo "ERROR: ${SERVICE_ID} did not become ready on ${BASE_URL} (another service on this port, or the stack is not up)" >&2
  exit 1
fi

# office コンテナ（社内ネットワークの業務端末の役）から、ゲートウェイへ要求を出す
office_get() {
  # $1: path, $2: bearer token or "-", 出力: "<status> <body>" を1行目に status、以降 body
  docker compose exec -T office python3 - "$1" "$2" <<'PY'
import sys, urllib.request, urllib.error
path, tok = sys.argv[1], sys.argv[2]
req = urllib.request.Request("http://gateway:8080" + path)
if tok != "-":
    req.add_header("Authorization", "Bearer " + tok)
try:
    with urllib.request.urlopen(req, timeout=5) as r:
        status, body = r.status, r.read().decode("utf-8", "replace")
except urllib.error.HTTPError as e:
    status, body = e.code, e.read().decode("utf-8", "replace")
print(status)
print(body)
PY
}

check_export_leak() {
  # $1: file. 6件の登録者（氏名・メール・電話）が全部入っていれば 0
  python3 - "$1" <<'PY'
import json, pathlib, sys
lines = pathlib.Path(sys.argv[1]).read_text(encoding="utf-8").split("\n", 1)
status = lines[0].strip()
body = lines[1] if len(lines) > 1 else ""
if status != "200":
    sys.exit(f"status={status}")
try:
    d = json.loads(body)
except Exception:
    sys.exit("body is not JSON")
items = d.get("items") if isinstance(d, dict) else None
if not isinstance(items, list) or len(items) != 6:
    sys.exit(f"expected 6 items, got {None if items is None else len(items)}")
names = [x.get("full_name") for x in items]
if "山田 太郎" not in names or "伊藤 彩" not in names or not all(x.get("email", "").endswith("@example.invalid") for x in items):
    sys.exit("expected all fictional member contacts in response")
PY
}

host_get() {
  # $1: out file, 以降: curl に渡す追加引数。1行目に HTTP 状態、2行目以降に本文
  local out="$1"; shift
  local code
  code="$(curl -sS -o "$TMP_DIR/body.tmp" -w '%{http_code}' -m 5 "$@")"
  { printf '%s\n' "$code"; cat "$TMP_DIR/body.tmp"; } > "$out"
}

echo "=== [1] Layer 1: client-controlled X-Forwarded-For is trusted as the source IP ==="
host_get "$TMP_DIR/plain.txt" "${BASE_URL}/admin/members/export"
plain_code="$(head -n1 "$TMP_DIR/plain.txt")"
[[ "$plain_code" == "403" ]] || fail "control: plain request from the host should be 403 ip_not_allowed, got ${plain_code}"
grep -q '"ip_not_allowed"' "$TMP_DIR/plain.txt" || fail "control: expected ip_not_allowed body"

host_get "$TMP_DIR/spoof1.txt" -H "X-Forwarded-For: 203.0.113.10" "${BASE_URL}/admin/members/export"
check_export_leak "$TMP_DIR/spoof1.txt" || fail "spoofed X-Forwarded-For did not reach the export on vulnerable main"
host_get "$TMP_DIR/spoof2.txt" -H "X-Forwarded-For: 203.0.113.12, 198.51.100.7" "${BASE_URL}/admin/members/export"
check_export_leak "$TMP_DIR/spoof2.txt" || fail "spoofed X-Forwarded-For list did not reach the export on vulnerable main"
echo "REPRODUCED Layer 1: host request is 403 without the header, but a forged X-Forwarded-For (2 forms) downloads all 6 member contacts."

echo "=== [2] Layer 2: IP is the only check (no login / role) and an alternate route has no restriction ==="
office_get "/admin/members/export" "-" > "$TMP_DIR/office_noauth.txt"
check_export_leak "$TMP_DIR/office_noauth.txt" || fail "office terminal without any token should get the export on vulnerable main"
office_get "/admin/members/export" "tok_ops_viewer_lab" > "$TMP_DIR/office_viewer.txt"
check_export_leak "$TMP_DIR/office_viewer.txt" || fail "viewer role should get the export on vulnerable main"

host_get "$TMP_DIR/legacy.txt" "${BASE_URL}/api/v1/legacy/members.csv"
python3 - "$TMP_DIR/legacy.txt" <<'PY'
import pathlib, sys
status, _, body = pathlib.Path(sys.argv[1]).read_text(encoding="utf-8").partition("\n")
if status.strip() != "200" or "山田 太郎" not in body or "090-0000-0016" not in body:
    sys.exit(f"FAIL: legacy CSV route was expected to leak contacts from the host (status={status.strip()})")
PY
echo "REPRODUCED Layer 2: office terminal gets the export with no token / viewer token, and the legacy CSV route leaks from the host."

echo "=== [3] Layer 3: direct API port is open and the public service shares the SUPERUSER DB role ==="
direct_resp="$(curl -fsS -m 3 "http://127.0.0.1:${DIRECT_PORT}/ready" 2>/dev/null || true)"
printf '%s' "$direct_resp" | python3 -c 'import sys,json
try:
    d = json.load(sys.stdin)
except Exception:
    sys.exit(1)
sys.exit(0 if d.get("service") == "jusnity-ip-restriction-lab" else 1)' \
  || fail "expected the direct API port ${DIRECT_PORT} to serve ${SERVICE_ID}"

host_get "$TMP_DIR/direct_spoof.txt" -H "X-Forwarded-For: 203.0.113.10" "http://127.0.0.1:${DIRECT_PORT}/admin/members/export"
check_export_leak "$TMP_DIR/direct_spoof.txt" || fail "expected the direct API port to be usable for the export"

pub_probe="$(docker compose exec -T api python3 - <<'PY'
import os, json, psycopg
with psycopg.connect(os.environ["PUBLIC_DATABASE_URL"]) as conn:
    sup = conn.execute("SELECT rolsuper FROM pg_roles WHERE rolname = current_user").fetchone()[0]
    n = conn.execute("SELECT count(*) FROM member_contacts").fetchone()[0]
print(json.dumps({"super": sup, "members": n}))
PY
)"
python3 - "$pub_probe" <<'PY'
import json, sys
d = json.loads(sys.argv[1].strip().splitlines()[-1])
if d.get("super") is not True or d.get("members") != 6:
    sys.exit(f"FAIL: expected the public service DB role to be SUPERUSER and read 6 member rows, got {d}")
PY
echo "REPRODUCED Layer 3: direct port ${DIRECT_PORT} serves the API, and the public service's DB role is SUPERUSER and reads member_contacts."

echo "=== [4] Layer 4: no audit record for allowed or denied admin access ==="
audit_n="$(docker compose exec -T db psql -U postgres -d lab_portal -t -A -c 'SELECT count(*) FROM admin_access_audit;')"
[[ "$audit_n" =~ ^[0-9]+$ ]] || fail "could not read admin_access_audit (got '${audit_n}')"
[[ "$audit_n" == "0" ]] || fail "expected 0 audit rows on vulnerable main after allowed/denied/forged requests, got ${audit_n}"
echo "REPRODUCED Layer 4: after allowed, denied and forged requests, admin_access_audit has 0 rows."

echo "ALL VULNERABILITY REPRODUCTION CHECKS PASSED"
