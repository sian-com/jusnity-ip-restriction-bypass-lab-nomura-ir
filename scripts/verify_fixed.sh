#!/usr/bin/env bash
# solution ブランチ（多層修正済み）で、4つの層の修正を1層ずつ実機で確かめる。
# どれか1層の修正を戻すと、その層の検査が終了コード 1 で止まる。正常系が動いていることも確かめる。
# 最後に ALL FIXED VERIFICATION CHECKS PASSED を出す。
set -euo pipefail

cd "$(dirname "$0")/.."
PORT="${LAB_PORT:-18700}"
DIRECT_PORT="${LAB_DIRECT_PORT:-18701}"
BASE_URL="http://127.0.0.1:${PORT}"
SERVICE_ID="jusnity-ip-restriction-lab"
ADMIN_TOKEN="tok_ops_admin_lab"
# /ready の variant の期待値。学習者の修正に参考として流すときは EXPECT_VARIANT= （空）で確認を飛ばせる
EXPECT_VARIANT="${EXPECT_VARIANT-hardened-solution}"

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

fail() { echo "FAIL: $*" >&2; exit 1; }

echo "=== [0] Waiting for ${SERVICE_ID} (variant: ${EXPECT_VARIANT:-any}) on ${BASE_URL}/ready ==="
ready_ok=0
for _ in $(seq 1 30); do
  resp="$(curl -fsS -m 2 "${BASE_URL}/ready" 2>/dev/null || true)"
  if printf '%s' "$resp" | python3 -c 'import sys,json
try:
    d = json.load(sys.stdin)
except Exception:
    sys.exit(1)
want = sys.argv[1]
sys.exit(0 if d.get("service") == "jusnity-ip-restriction-lab" and (not want or d.get("variant") == want) and d.get("members_seeded") == 6 else 1)' "$EXPECT_VARIANT" 2>/dev/null; then
    ready_ok=1
    break
  fi
  sleep 1
done
if [[ "$ready_ok" -ne 1 ]]; then
  echo "ERROR: ${SERVICE_ID} (variant: ${EXPECT_VARIANT:-any}) did not become ready on ${BASE_URL} (another service on this port, or the stack is not up)" >&2
  exit 1
fi

start_max_id="$(docker compose exec -T db psql -U postgres -d lab_portal -t -A -c 'SELECT coalesce(max(log_id), 0) FROM admin_access_audit;')"
[[ "$start_max_id" =~ ^[0-9]+$ ]] || fail "could not read admin_access_audit (got '${start_max_id}')"

# 1行目に HTTP 状態、2行目以降に本文
host_get() {
  local out="$1"; shift
  local code
  code="$(curl -sS -o "$TMP_DIR/body.tmp" -w '%{http_code}' -m 5 "$@")"
  { printf '%s\n' "$code"; cat "$TMP_DIR/body.tmp"; } > "$out"
}

# office コンテナ（社内ネットワークの業務端末の役 203.0.113.10）からゲートウェイへ
office_get() {
  # $1: out file, $2: path, $3: bearer token or "-", $4: extra header "Name: value" or "-", $5: method (default GET)
  docker compose exec -T office python3 - "$2" "$3" "$4" "${5:-GET}" > "$1" <<'PY'
import sys, urllib.request, urllib.error
path, tok, extra, method = sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4]
req = urllib.request.Request("http://gateway:8080" + path, method=method)
if tok != "-":
    req.add_header("Authorization", "Bearer " + tok)
if extra != "-":
    name, _, value = extra.partition(":")
    req.add_header(name.strip(), value.strip())
try:
    with urllib.request.urlopen(req, timeout=5) as r:
        status, body = r.status, r.read().decode("utf-8", "replace")
except urllib.error.HTTPError as e:
    status, body = e.code, e.read().decode("utf-8", "replace")
print(status)
print(body)
PY
}

# $1: file, $2: expected status, $3: expected JSON body (exact) — 個人情報（架空）が混じっていないことも確かめる
expect_error() {
  python3 - "$1" "$2" "$3" <<'PY'
import json, pathlib, sys
status, _, body = pathlib.Path(sys.argv[1]).read_text(encoding="utf-8").partition("\n")
if status.strip() != sys.argv[2]:
    sys.exit(f"FAIL: {sys.argv[1]}: expected HTTP {sys.argv[2]}, got {status.strip()}")
for marker in ("山田 太郎", "伊藤 彩", "@example.invalid", "090-0000-00"):
    if marker in body:
        sys.exit(f"FAIL: {sys.argv[1]}: private marker {marker!r} in a denied response")
try:
    d = json.loads(body)
except Exception:
    sys.exit(f"FAIL: {sys.argv[1]}: body is not JSON")
if d != json.loads(sys.argv[3]):
    sys.exit(f"FAIL: {sys.argv[1]}: unexpected body {d}")
PY
}

# $1: file — 正常系：6件の登録者（架空）がちょうど返る
expect_export_ok() {
  python3 - "$1" <<'PY'
import json, pathlib, sys
status, _, body = pathlib.Path(sys.argv[1]).read_text(encoding="utf-8").partition("\n")
if status.strip() != "200":
    sys.exit(f"FAIL: {sys.argv[1]}: expected 200 for the legitimate admin, got {status.strip()} {body[:200]}")
d = json.loads(body)
codes = [x.get("member_code") for x in d.get("items", [])]
if d.get("count") != 6 or codes != [f"MB-000{i}" for i in range(1, 7)]:
    sys.exit(f"FAIL: {sys.argv[1]}: unexpected export content count={d.get('count')} codes={codes}")
if d["items"][0].get("full_name") != "山田 太郎":
    sys.exit(f"FAIL: {sys.argv[1]}: first member mismatch")
PY
}

IP_DENIED='{"detail":"ip_not_allowed"}'
UNAUTH='{"detail":"authentication_required"}'
ROLE_DENIED='{"detail":"forbidden_role"}'
NOT_FOUND='{"detail":"not_found"}'

echo "=== [1] Layer 1: forged source headers from outside are ignored; the real office terminal still works ==="
# 6種類の偽装（admin トークン付き。IP の判定だけで止まることを確かめる）
SPOOFS=(
  "X-Forwarded-For: 203.0.113.10"
  "X-Forwarded-For: 203.0.113.12, 198.51.100.7"
  "X-Forwarded-For: 198.51.100.7, 203.0.113.10"
  "X-Real-IP: 203.0.113.10"
  "Forwarded: for=203.0.113.10"
  "X-Forwarded-For: ::ffff:203.0.113.10"
)
i=0
for h in "${SPOOFS[@]}"; do
  i=$((i + 1))
  host_get "$TMP_DIR/spoof${i}.txt" -H "Authorization: Bearer ${ADMIN_TOKEN}" -H "$h" "${BASE_URL}/admin/members/export"
  expect_error "$TMP_DIR/spoof${i}.txt" 403 "$IP_DENIED"
done
# ゲートウェイを通らない接続元（db コンテナ）から api へ直接、すべての偽装ヘッダーを付けて送る。
# ゲートウェイの上書きに頼らず、アプリ自身が「信頼できるゲートウェイから来た要求だけヘッダーを使う」ことを確かめる
docker compose exec -T db wget -q -S -O - -T 5 \
  --header "Authorization: Bearer ${ADMIN_TOKEN}" \
  --header "X-Forwarded-For: 203.0.113.10" \
  --header "X-Real-IP: 203.0.113.10" \
  --header "Forwarded: for=203.0.113.10" \
  "http://api:8000/admin/members/export" > "$TMP_DIR/direct.txt" 2>&1 || true
python3 - "$TMP_DIR/direct.txt" <<'PY'
import pathlib, re, sys
out = pathlib.Path(sys.argv[1]).read_bytes().decode("utf-8", "replace")
codes = re.findall(r"HTTP/1\.[01] (\d{3})", out)
for marker in ("山田 太郎", "伊藤 彩", "@example.invalid", "090-0000-00"):
    if marker in out:
        sys.exit(f"FAIL: forged headers sent straight to the api (not via the gateway) leaked {marker!r}")
if codes[:1] != ["403"]:
    sys.exit(f"FAIL: forged headers sent straight to the api from a non-gateway container should be 403, got {codes} {out[-300:]!r}")
PY
office_get "$TMP_DIR/office_admin.txt" "/admin/members/export" "$ADMIN_TOKEN" "-"
expect_export_ok "$TMP_DIR/office_admin.txt"
office_get "$TMP_DIR/office_admin_xff.txt" "/admin/members/export" "$ADMIN_TOKEN" "X-Forwarded-For: 198.51.100.7"
expect_export_ok "$TMP_DIR/office_admin_xff.txt"
echo "PASS [1]: 6 forged header forms from the host -> 403 ip_not_allowed; forged headers sent straight to the api from a non-gateway container -> 403; office terminal (203.0.113.10) admin -> 200 with 6 rows, even when it sends a foreign X-Forwarded-For."

echo "=== [2] Layer 2: login and admin role are required in addition to the IP; alternate routes are closed ==="
office_get "$TMP_DIR/o_none.txt" "/admin/members/export" "-" "-"
expect_error "$TMP_DIR/o_none.txt" 401 "$UNAUTH"
office_get "$TMP_DIR/o_bad.txt" "/admin/members/export" "tok_invalid_value" "-"
expect_error "$TMP_DIR/o_bad.txt" 401 "$UNAUTH"
office_get "$TMP_DIR/o_retired.txt" "/admin/members/export" "tok_ops_retired_lab" "-"
expect_error "$TMP_DIR/o_retired.txt" 401 "$UNAUTH"
office_get "$TMP_DIR/o_viewer.txt" "/admin/members/export" "tok_ops_viewer_lab" "-"
expect_error "$TMP_DIR/o_viewer.txt" 403 "$ROLE_DENIED"

office_get "$TMP_DIR/o_me.txt" "/api/me" "tok_ops_viewer_lab" "-"
python3 - "$TMP_DIR/o_me.txt" <<'PY'
import json, pathlib, sys
status, _, body = pathlib.Path(sys.argv[1]).read_text(encoding="utf-8").partition("\n")
if status.strip() != "200" or json.loads(body) != {"login_name": "ops_viewer", "role": "viewer"}:
    sys.exit(f"FAIL: /api/me for the viewer should still work, got {status.strip()} {body[:200]}")
PY

host_get "$TMP_DIR/legacy_host.txt" "${BASE_URL}/api/v1/legacy/members.csv"
expect_error "$TMP_DIR/legacy_host.txt" 404 "$NOT_FOUND"
host_get "$TMP_DIR/legacy_host_xff.txt" -H "X-Forwarded-For: 203.0.113.10" "${BASE_URL}/api/v1/legacy/members.csv"
expect_error "$TMP_DIR/legacy_host_xff.txt" 404 "$NOT_FOUND"
office_get "$TMP_DIR/legacy_office.txt" "/api/v1/legacy/members.csv" "$ADMIN_TOKEN" "-"
expect_error "$TMP_DIR/legacy_office.txt" 404 "$NOT_FOUND"
for p in /openapi.json /docs /admin; do
  host_get "$TMP_DIR/misc.txt" "${BASE_URL}${p}"
  expect_error "$TMP_DIR/misc.txt" 404 "$NOT_FOUND"
done
# /admin/ 配下の未登録のパスや想定外のメソッドも関門を通る（外からは 403、正規の管理者でも 404。どちらも監査に残る）
office_get "$TMP_DIR/o_post.txt" "/admin/members/export" "$ADMIN_TOKEN" "-" "POST"
expect_error "$TMP_DIR/o_post.txt" 404 "$NOT_FOUND"
office_get "$TMP_DIR/o_unknown.txt" "/admin/members/export-all" "$ADMIN_TOKEN" "-"
expect_error "$TMP_DIR/o_unknown.txt" 404 "$NOT_FOUND"
host_get "$TMP_DIR/h_unknown.txt" -H "Authorization: Bearer ${ADMIN_TOKEN}" "${BASE_URL}/admin/members/export-all"
expect_error "$TMP_DIR/h_unknown.txt" 403 "$IP_DENIED"
echo "PASS [2]: no token / invalid / disabled -> 401, viewer -> 403, /api/me still works, legacy CSV route and API docs -> 404, unknown /admin/ path or method -> 403 from outside and 404 for the admin."

echo "=== [3] Layer 3: only the gateway is published, the API has no direct port or outside network, DB roles are split ==="
api_cid="$(docker compose ps -q api)"
db_cid="$(docker compose ps -q db)"
gw_cid="$(docker compose ps -q gateway)"
office_cid="$(docker compose ps -q office)"
[[ -n "$api_cid" && -n "$db_cid" && -n "$gw_cid" && -n "$office_cid" ]] || fail "a lab container is missing"

python3 - "$api_cid" "$db_cid" "$gw_cid" "$office_cid" "$PORT" <<'PY'
import json, subprocess, sys
api, db, gw, office, port = sys.argv[1:6]
def inspect(cid, fmt):
    return json.loads(subprocess.check_output(["docker", "inspect", "-f", fmt, cid], text=True))
for name, cid in (("api", api), ("db", db), ("office", office)):
    ports = inspect(cid, "{{json .NetworkSettings.Ports}}") or {}
    if any(v for v in ports.values()):
        sys.exit(f"FAIL: {name} publishes host ports: {ports}")
gw_ports = inspect(gw, "{{json .NetworkSettings.Ports}}") or {}
published = {k: v for k, v in gw_ports.items() if v}
b = published.get("8080/tcp") or []
if set(published) != {"8080/tcp"} or len(b) != 1 or b[0].get("HostIp") != "127.0.0.1" or b[0].get("HostPort") != port:
    sys.exit(f"FAIL: gateway must publish only 127.0.0.1:{port}->8080, got {gw_ports}")
nets = inspect(api, "{{json .NetworkSettings.Networks}}") or {}
if not nets:
    sys.exit("FAIL: api has no networks")
for net_name in nets:
    internal = json.loads(subprocess.check_output(["docker", "network", "inspect", "-f", "{{json .Internal}}", net_name], text=True))
    if internal is not True:
        sys.exit(f"FAIL: api is attached to a non-internal network {net_name}")
PY

set +e
curl -sS -m 3 -o /dev/null "http://127.0.0.1:${DIRECT_PORT}/ready" 2>/dev/null
direct_rc=$?
set -e
[[ "$direct_rc" -eq 7 ]] || fail "expected connection refused (curl rc=7) on the old direct port ${DIRECT_PORT}, got rc=${direct_rc}"

pid1_uid="$(docker compose exec -T api python3 -c 'print([l.split()[1] for l in open("/proc/1/status").read().splitlines() if l.startswith("Uid:")][0])')"
[[ "$pid1_uid" =~ ^[0-9]+$ && "$pid1_uid" != "0" ]] || fail "api PID 1 must not run as root (uid=${pid1_uid})"

docker compose exec -T api python3 - <<'PY'
import os, sys, psycopg

def probe(dsn_env, label, denied, allowed):
    # 使わないデータベース（postgres・template1）へは接続できないこと
    for other in ("postgres", "template1"):
        try:
            psycopg.connect(os.environ[dsn_env], dbname=other).close()
        except psycopg.OperationalError as exc:
            if "permission denied for database" not in str(exc):
                sys.exit(f"FAIL: {label}: connecting to {other} failed for another reason: {exc}")
        else:
            sys.exit(f"FAIL: {label} role can connect to the {other} database")
    with psycopg.connect(os.environ[dsn_env], autocommit=True) as conn:
        sup = conn.execute("SELECT rolsuper FROM pg_roles WHERE rolname = current_user").fetchone()[0]
        if sup is not False:
            sys.exit(f"FAIL: {label} role is SUPERUSER")
        for name, sql in denied:
            try:
                with conn.transaction():
                    conn.execute(sql)
                    raise RuntimeError("unexpected success")
            except RuntimeError:
                sys.exit(f"FAIL: {label}: {name} unexpectedly succeeded")
            except psycopg.Error as exc:
                if exc.sqlstate != "42501":
                    sys.exit(f"FAIL: {label}: {name} failed with sqlstate={exc.sqlstate}, expected 42501")
        for name, sql, want in allowed:
            got = conn.execute(sql).fetchone()[0]
            if got != want:
                sys.exit(f"FAIL: {label}: {name} returned {got}, expected {want}")

# 書き込みの検査は、列を読まず定数だけを書く形にする（条件句や右辺で列を読むと参照権限で 42501 になり、
# 書き込み権限を誤って付けた後戻りを見逃すため）。権限そのものも has_table_privilege で確かめる
NO_TAMPER = [(f"privilege {op} on {tbl}", f"SELECT has_table_privilege(current_user, '{tbl}', '{op}')", False)
             for tbl in ("admin_access_audit", "portal_operators", "member_contacts")
             for op in ("UPDATE", "DELETE", "TRUNCATE")] + [
    ("any column UPDATE on audit", "SELECT has_any_column_privilege(current_user, 'admin_access_audit', 'UPDATE')", False),
    ("any column UPDATE on operators", "SELECT has_any_column_privilege(current_user, 'portal_operators', 'UPDATE')", False),
]

probe("PUBLIC_DATABASE_URL", "public service", [
    ("select member_contacts", "SELECT full_name FROM member_contacts LIMIT 1"),
    ("count member_contacts", "SELECT count(*) FROM member_contacts"),
    ("select portal_operators", "SELECT token_sha256 FROM portal_operators LIMIT 1"),
    ("select audit", "SELECT * FROM admin_access_audit LIMIT 1"),
    ("insert audit", "INSERT INTO admin_access_audit (source_ip, request_path, decision, status_code) VALUES ('0.0.0.0', '/x', 'allowed', 200)"),
    ("update audit", "UPDATE admin_access_audit SET source_ip = '0.0.0.0'"),
    ("delete audit", "DELETE FROM admin_access_audit"),
    ("truncate audit", "TRUNCATE admin_access_audit"),
    ("insert public_events", "INSERT INTO public_events VALUES (99, 'EV-X', 'x', '2026-12-31')"),
    ("create table", "CREATE TABLE lab_probe_tmp (x int)"),
    ("call operator lookup", "SELECT * FROM lookup_active_operator('x')"),
], [("select public_events", "SELECT count(*) FROM public_events", 3),
    ("INSERT privilege on audit", "SELECT has_table_privilege(current_user, 'admin_access_audit', 'INSERT')", False),
    *NO_TAMPER])

probe("MEMBER_DATABASE_URL", "member service", [
    ("update member_contacts", "UPDATE member_contacts SET phone = 'x' WHERE member_id = 1"),
    ("delete member_contacts", "DELETE FROM member_contacts WHERE member_id = 1"),
    ("update operators", "UPDATE portal_operators SET role = 'admin'"),
    ("select operator token hashes", "SELECT token_sha256 FROM portal_operators LIMIT 1"),
    ("select operator names", "SELECT login_name FROM portal_operators LIMIT 1"),
    ("select audit", "SELECT * FROM admin_access_audit LIMIT 1"),
    ("update audit", "UPDATE admin_access_audit SET decision = 'allowed'"),
    ("update audit source", "UPDATE admin_access_audit SET source_ip = '0.0.0.0'"),
    ("delete audit", "DELETE FROM admin_access_audit"),
    ("truncate audit", "TRUNCATE admin_access_audit"),
    ("select public_events", "SELECT * FROM public_events LIMIT 1"),
    ("create table", "CREATE TABLE lab_probe_tmp (x int)"),
], [("count member_contacts", "SELECT count(*) FROM member_contacts", 6),
    ("operator lookup (viewer)", "SELECT role FROM lookup_active_operator(encode(sha256(convert_to('tok_ops_viewer_lab', 'UTF8')), 'hex'))", "viewer"),
    ("operator lookup (disabled)", "SELECT count(*) FROM lookup_active_operator(encode(sha256(convert_to('tok_ops_retired_lab', 'UTF8')), 'hex'))", 0),
    *NO_TAMPER])
print("db roles ok")
PY

host_get "$TMP_DIR/events.txt" "${BASE_URL}/public/events"
python3 - "$TMP_DIR/events.txt" <<'PY'
import json, pathlib, sys
status, _, body = pathlib.Path(sys.argv[1]).read_text(encoding="utf-8").partition("\n")
d = json.loads(body) if status.strip() == "200" else {}
if d.get("count") != 3 or [e.get("event_code") for e in d.get("events", [])] != ["EV-2026-01", "EV-2026-02", "EV-2026-03"]:
    sys.exit(f"FAIL: the public service must keep working, got {status.strip()} {body[:200]}")
PY
echo "PASS [3]: only 127.0.0.1:${PORT} is published, old direct port refused, API only on internal networks and non-root, public/member DB roles split (23 operations denied with 42501, no UPDATE/DELETE/TRUNCATE privilege on the audit, operator or member tables for either role, no connection to postgres/template1, operator tokens only via the lookup function), /public/events works."

echo "=== [4] Layer 4: every admin decision in this run is in admin_access_audit with the real source address ==="
db_ips="$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}} {{end}}' "$db_cid")"
docker compose exec -T db psql -U postgres -d lab_portal -t -A -c \
  "SELECT coalesce(json_agg(t ORDER BY log_id)::text, '[]') FROM (SELECT log_id, actor_operator_id, source_ip, forwarded_for, request_path, decision, status_code FROM admin_access_audit WHERE log_id > ${start_max_id}) t;" \
  > "$TMP_DIR/audit.json"

python3 - "$TMP_DIR/audit.json" "$db_ips" <<'PY'
import ipaddress, json, pathlib, sys
raw = pathlib.Path(sys.argv[1]).read_text(encoding="utf-8")
rows = json.loads(raw)
P = "/admin/members/export"
P2 = "/admin/members/export-all"
OFFICE = "203.0.113.10"
expected = [
    ("HOST", "203.0.113.10", P, "denied_ip", 403, None),
    ("HOST", "203.0.113.12, 198.51.100.7", P, "denied_ip", 403, None),
    ("HOST", "198.51.100.7, 203.0.113.10", P, "denied_ip", 403, None),
    ("HOST", None, P, "denied_ip", 403, None),
    ("HOST", None, P, "denied_ip", 403, None),
    ("HOST", "::ffff:203.0.113.10", P, "denied_ip", 403, None),
    ("DB", "203.0.113.10", P, "denied_ip", 403, None),
    (OFFICE, None, P, "allowed", 200, 1),
    (OFFICE, "198.51.100.7", P, "allowed", 200, 1),
    (OFFICE, None, P, "denied_unauthenticated", 401, None),
    (OFFICE, None, P, "denied_unauthenticated", 401, None),
    (OFFICE, None, P, "denied_unauthenticated", 401, None),
    (OFFICE, None, P, "denied_role", 403, 2),
    (OFFICE, None, P, "denied_not_found", 404, 1),
    (OFFICE, None, P2, "denied_not_found", 404, 1),
    ("HOST", None, P2, "denied_ip", 403, None),
]
if len(rows) != len(expected):
    sys.exit(f"FAIL: expected {len(expected)} new audit rows, got {len(rows)}: {rows}")
host_ips = {r["source_ip"] for r in rows[:6]}
if len(host_ips) != 1:
    sys.exit(f"FAIL: host requests should share one real source address, got {host_ips}")
host_ip = next(iter(host_ips))
try:
    if ipaddress.ip_address(host_ip) in ipaddress.ip_network("203.0.113.0/24"):
        sys.exit(f"FAIL: forged address was recorded as the source: {host_ip}")
except ValueError:
    sys.exit(f"FAIL: source_ip is not an IP address: {host_ip!r}")
db_ips = set(sys.argv[2].split())
if rows[6]["source_ip"] not in db_ips:
    sys.exit(f"FAIL: the direct request from the db container should be recorded with its real address {sorted(db_ips)}, got {rows[6]['source_ip']!r}")
for i, (r, (src, fwd, path, decision, status, actor)) in enumerate(zip(rows, expected), 1):
    want_src = {"HOST": host_ip, "DB": rows[6]["source_ip"]}.get(src, src)
    got = (r["source_ip"], r["forwarded_for"], r["request_path"], r["decision"], r["status_code"], r["actor_operator_id"])
    want = (want_src, fwd, path, decision, status, actor)
    if got != want:
        sys.exit(f"FAIL: audit row {i} mismatch\n  expected {want}\n  actual   {got}")
for secret in ("tok_", "Bearer", "山田 太郎", "@example.invalid", "090-0000-00"):
    if secret in raw:
        sys.exit(f"FAIL: sensitive value {secret!r} leaked into admin_access_audit")
print(f"PASS [4]: {len(rows)} admin decisions matched 1-to-1 (real source {host_ip} / {rows[6]['source_ip']} / {OFFICE}, claimed headers kept only as forwarded_for), no token or personal data in the audit.")
PY

echo "ALL FIXED VERIFICATION CHECKS PASSED"
