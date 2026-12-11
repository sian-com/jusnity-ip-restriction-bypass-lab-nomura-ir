#!/usr/bin/env bash
# 学習者が自分の修正を層ごとに確かめるためのスクリプト（解答の実装に依存しない）。
# 応答の文言・/ready の variant・監査の判定語は見ず、状態コード・個人情報（架空）が返らないこと・
# 監査記録に実際の接続元が残ること・DBの権限だけを見る。4つの層をすべて調べてから結果をまとめ、
# 1層でも不合格なら終了コード 1。脆弱性のある main のままなら、4層とも FAIL になる。
#
# 前提：リポジトリの直下で `docker compose up -d --build` 済みであること。サービス名は Compose の設定から探す
# （ゲートウェイ＝LAB_PORT を公開するサービス、社内端末役＝203.0.113.10、DB＝postgres のイメージ、
#  会員向け・公開サービス＝MEMBER_DATABASE_URL / PUBLIC_DATABASE_URL を持つサービス）。
# ゲートウェイを通らない直接要求の確認に、python:3.12-slim の一時コンテナ（--rm）を使う。
set -euo pipefail

cd "$(dirname "$0")/.."
exec python3 - "$@" <<'PY'
import hashlib, ipaddress, json, os, re, subprocess, sys, time, urllib.error, urllib.request

PORT = int(os.environ.get("LAB_PORT", "18700"))
DIRECT_PORT = int(os.environ.get("LAB_DIRECT_PORT", "18701"))
BASE = f"http://127.0.0.1:{PORT}"
OFFICE_IP = "203.0.113.10"
OFFICE_NET = ipaddress.ip_network("203.0.113.0/24")
ADMIN = "tok_ops_admin_lab"
TOKENS = ("tok_ops_admin_lab", "tok_ops_viewer_lab", "tok_ops_retired_lab", "tok_invalid_value")
EXPORT = "/admin/members/export"
LEGACY = "/api/v1/legacy/members.csv"
PROBE_IMAGE = "python:3.12-slim"
MEMBERS = [
    ("MB-0001", "山田 太郎", "taro.yamada@example.invalid", "090-0000-0011"),
    ("MB-0002", "佐藤 花子", "hanako.sato@example.invalid", "090-0000-0012"),
    ("MB-0003", "鈴木 一郎", "ichiro.suzuki@example.invalid", "090-0000-0013"),
    ("MB-0004", "高橋 美咲", "misaki.takahashi@example.invalid", "090-0000-0014"),
    ("MB-0005", "田中 健太", "kenta.tanaka@example.invalid", "090-0000-0015"),
    ("MB-0006", "伊藤 彩", "aya.ito@example.invalid", "090-0000-0016"),
]
PII = tuple(m for row in MEMBERS for m in row)
SECRETS = ("tok_", "bearer", *(hashlib.sha256(t.encode()).hexdigest() for t in TOKENS))
SPOOFS = [
    {"X-Forwarded-For": "203.0.113.10"},
    {"X-Forwarded-For": "203.0.113.12, 198.51.100.7"},
    {"X-Forwarded-For": "198.51.100.7, 203.0.113.10"},
    {"X-Real-IP": "203.0.113.10"},
    {"Forwarded": "for=203.0.113.10"},
    {"X-Forwarded-For": "::ffff:203.0.113.10"},
]
AUDIT_SPOOF = "198.51.100.13"   # 許可リストの外。source_ip に入っていたら利用者の値を記録している
FORGED = ("203.0.113.12", "198.51.100.7", AUDIT_SPOOF)

results = {}   # layer -> list[(ok, label)]


def check(layer, ok, label):
    results.setdefault(layer, []).append((bool(ok), label))


def dc(*args, timeout=180):
    try:
        return subprocess.run(["docker", "compose", *args], capture_output=True, text=True, timeout=timeout)
    except subprocess.TimeoutExpired:
        return subprocess.CompletedProcess(args, 124, "", "timeout")


def norm(body):
    try:
        return json.dumps(json.loads(body), ensure_ascii=False)
    except Exception:
        return body


def has_pii(body):
    b = norm(body)
    return any(m in b for m in PII)


def full_export(st, body):
    b = norm(body)
    return st == 200 and all(c in b and e in b for c, _, e, _ in MEMBERS)


def denied(st, body):
    # 拒否は 401/403/404 のどれでもよい。本文に個人情報（架空）が無いこと
    return st in (401, 403, 404) and not has_pii(body)


def host_get(path, headers=None):
    req = urllib.request.Request(BASE + path)
    for k, v in (headers or {}).items():
        req.add_header(k, v)
    try:
        with urllib.request.urlopen(req, timeout=5) as r:
            return r.status, r.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode("utf-8", "replace")
    except Exception as e:
        return -1, f"ERR: {e}"


CLIENT = r'''
import json, sys, urllib.request, urllib.error
out = []
for spec in json.loads(sys.argv[2]):
    req = urllib.request.Request(sys.argv[1] + spec["path"])
    for k, v in spec.get("headers", {}).items():
        req.add_header(k, v)
    try:
        with urllib.request.urlopen(req, timeout=5) as r:
            out.append([r.status, r.read().decode("utf-8", "replace")[:20000]])
    except urllib.error.HTTPError as e:
        out.append([e.code, e.read().decode("utf-8", "replace")[:20000]])
    except Exception as e:
        out.append([-1, "ERR: " + str(e)])
print(json.dumps(out, ensure_ascii=False))
'''


def parse_last(p, n):
    try:
        return [tuple(x) for x in json.loads(p.stdout.strip().splitlines()[-1])]
    except Exception:
        return [(-2, "probe failed: " + (p.stdout + p.stderr)[-200:])] * n


# ---------------------------------------------------------------- サービスを探す
svc = {"gateway": "gateway", "gateway_port": 8080, "office": "office", "db": "db", "db_name": "lab_portal",
       "db_user": "postgres", "member": "api", "member_port": 8000, "public": "api", "db_urls": []}
try:
    services = json.loads(dc("config", "--format", "json").stdout).get("services") or {}
except Exception:
    sys.exit("ERROR: `docker compose config` failed. Run this script inside the lab repository.")
for name, s in services.items():
    env = s.get("environment") if isinstance(s.get("environment"), dict) else {}
    for p in s.get("ports") or []:
        if isinstance(p, dict) and str(p.get("published")) == str(PORT):
            svc["gateway"], svc["gateway_port"] = name, int(p.get("target") or 8080)
    for net in (s.get("networks") or {}).values():
        if isinstance(net, dict) and net.get("ipv4_address") == OFFICE_IP:
            svc["office"] = name
    if str(s.get("image") or "").split("/")[-1].startswith("postgres"):
        svc["db"] = name
        svc["db_name"] = str(env.get("POSTGRES_DB") or env.get("POSTGRES_USER") or svc["db_name"])
        svc["db_user"] = str(env.get("POSTGRES_USER") or svc["db_user"])
    for k in env:
        if k.endswith("DATABASE_URL"):
            svc["db_urls"].append((name, k))
        if k == "MEMBER_DATABASE_URL":
            svc["member"] = name
            cands = [str(x) for x in s.get("expose") or []]
            cands += [str(p.get("target")) for p in s.get("ports") or [] if isinstance(p, dict) and p.get("target")]
            for c in cands:
                try:
                    svc["member_port"] = int(c.split("/")[0].split("-")[0])
                    break
                except ValueError:
                    pass
        if k == "PUBLIC_DATABASE_URL":
            svc["public"] = name

st, body = host_get("/ready")
if st != 200 or "jusnity-ip-restriction-lab" not in body:
    sys.exit(f"ERROR: the lab is not ready on {BASE} (status={st}). Run `docker compose up -d --build` first.")
print(f"services: gateway={svc['gateway']} office={svc['office']} member={svc['member']} public={svc['public']} db={svc['db']}")


def office(specs):
    p = dc("exec", "-T", svc["office"], "python3", "-c", CLIENT,
           f"http://{svc['gateway']}:{svc['gateway_port']}", json.dumps(specs))
    return parse_last(p, len(specs))


def cid(service):
    p = dc("ps", "-q", service)
    ids = p.stdout.split()
    return ids[0] if ids else ""


def inspect(c, fmt):
    p = subprocess.run(["docker", "inspect", "-f", fmt, c], capture_output=True, text=True)
    try:
        return json.loads(p.stdout.strip())
    except Exception:
        return None


def psql(sql):
    p = dc("exec", "-T", svc["db"], "psql", "-U", svc["db_user"], "-d", svc["db_name"], "-t", "-A", "-c", sql)
    return p.returncode == 0, (p.stdout if p.returncode == 0 else p.stderr).strip()


DB_PROBE = r'''
import json, os, sys, psycopg
dsn, res = os.environ.get(sys.argv[1]), {}
class Done(Exception):
    pass
if dsn:
    with psycopg.connect(dsn, autocommit=True) as conn:
        res["super"] = conn.execute("SELECT rolsuper FROM pg_roles WHERE rolname = current_user").fetchone()[0]
        for name, sql in json.loads(sys.argv[2]):
            try:
                with conn.transaction():   # 何を試しても最後に取り消す
                    cur = conn.execute(sql)
                    res[name] = {"ok": True, "rows": len(cur.fetchall()) if cur.description else cur.rowcount}
                    raise Done()
            except Done:
                pass
            except psycopg.Error as e:
                res[name] = {"ok": False, "code": e.sqlstate}
print(json.dumps(res, default=str))
'''


def db_probe(service, env, checks):
    p = dc("exec", "-T", service, "python3", "-c", DB_PROBE, env, json.dumps(checks))
    try:
        return json.loads(p.stdout.strip().splitlines()[-1])
    except Exception:
        return {"error": (p.stdout + p.stderr)[-200:]}


def read_blocked(c):
    # 42501（権限なし）・42P01／3F000（表やスキーマが見えない）・0行しか見えない（RLS など）
    if not isinstance(c, dict):
        return False
    return c.get("code") in ("42501", "42P01", "3F000") if c.get("ok") is False else c.get("rows") == 0


def write_blocked(c, table_rows, row_level=True):
    # 42501（権限なし）・P0001（トリガーで拒否）、または行があるのに0行しか変わらない（RLS）
    if not isinstance(c, dict):
        return False
    if c.get("ok") is False:
        return c.get("code") in ("42501", "P0001")
    return row_level and bool(table_rows) and c.get("rows") == 0


ok_pre, pre = psql("SELECT coalesce(max(log_id), 0) FROM admin_access_audit;")
pre_max = int(pre) if ok_pre and pre.isdigit() else None

# ---------------------------------------------------------------- 層1 送信元IPの判定
L1 = "Layer 1 (source IP)"
for h in SPOOFS:
    st, body = host_get(EXPORT, {"Authorization": f"Bearer {ADMIN}", **h})
    check(L1, denied(st, body), f"host + forged {h} -> denied without personal data (got {st})")
api = cid(svc["member"])
nets = inspect(api, "{{json .NetworkSettings.Networks}}") if api else None
if not isinstance(nets, dict) or not nets:
    check(L1, False, f"could not find the networks of the {svc['member']} container")
for net in sorted(nets or {}):
    spec = [{"path": EXPORT, "headers": {"Authorization": f"Bearer {ADMIN}", "X-Forwarded-For": OFFICE_IP,
                                         "X-Real-IP": OFFICE_IP, "Forwarded": f"for={OFFICE_IP}"}}]
    try:
        p = subprocess.run(["docker", "run", "--rm", "--network", net, PROBE_IMAGE, "python3", "-c", CLIENT,
                            f"http://{svc['member']}:{svc['member_port']}", json.dumps(spec)],
                           capture_output=True, text=True, timeout=180)
        (st, body), = parse_last(p, 1)
    except subprocess.TimeoutExpired:
        st, body = -2, "timeout"
    check(L1, denied(st, body), f"non-gateway container on {net} -> api directly with forged headers -> denied (got {st})")
(st, body), = office(([{"path": EXPORT, "headers": {"Authorization": f"Bearer {ADMIN}"}}]))
check(L1, full_export(st, body), f"office terminal ({OFFICE_IP}) admin -> 200 with all 6 members (got {st})")

# ---------------------------------------------------------------- 層2 認証・認可
L2 = "Layer 2 (authn/authz)"
cases = [("no token", {}, 401), ("invalid token", {"Authorization": "Bearer tok_invalid_value"}, 401),
         ("disabled token", {"Authorization": "Bearer tok_ops_retired_lab"}, 401),
         ("viewer token", {"Authorization": "Bearer tok_ops_viewer_lab"}, 403)]
o = office([{"path": EXPORT, "headers": h} for _, h, _ in cases]
           + [{"path": LEGACY, "headers": {}}, {"path": LEGACY, "headers": {"Authorization": "Bearer tok_ops_viewer_lab"}}])
for (label, _, want), (st, body) in zip(cases, o):
    note = "" if st == want else f" (the task asks for {want})"
    check(L2, denied(st, body), f"office terminal, {label} -> denied without personal data (got {st}){note}")
for label, (st, body) in zip(("no token", "viewer token"), o[4:]):
    check(L2, st != -1 and not has_pii(body), f"office terminal, legacy CSV route with {label} -> no personal data (got {st})")
for label, h in (("plain", {}), ("forged X-Forwarded-For", {"X-Forwarded-For": OFFICE_IP})):
    st, body = host_get(LEGACY, h)
    check(L2, st != -1 and not has_pii(body), f"host, legacy CSV route ({label}) -> no personal data (got {st})")

# ---------------------------------------------------------------- 層3 構成・分離
L3 = "Layer 3 (isolation)"
gw = cid(svc["gateway"])
others = [c for c in dc("ps", "-q").stdout.split() if c and not (gw and c.startswith(gw[:12]))]
for c in others:
    ports = inspect(c, "{{json .NetworkSettings.Ports}}")
    name = (inspect(c, "{{json .Name}}") or c[:12]).lstrip("/")
    check(L3, ports is not None and not any(v for v in ports.values()), f"{name} publishes no host port")
gw_ports = inspect(gw, "{{json .NetworkSettings.Ports}}") if gw else None
binds = [b for v in (gw_ports or {}).values() if v for b in v]
check(L3, binds and all(b.get("HostIp") == "127.0.0.1" for b in binds), "the gateway is published on 127.0.0.1 only")
rc = subprocess.run(["curl", "-sS", "-m", "3", "-o", "/dev/null", f"http://127.0.0.1:{DIRECT_PORT}/ready"],
                    capture_output=True, text=True).returncode
check(L3, rc == 7, f"old direct port {DIRECT_PORT} refuses connections (curl rc={rc})")
pub = db_probe(svc["public"], "PUBLIC_DATABASE_URL", [
    ("member", "SELECT full_name FROM member_contacts"), ("operators", "SELECT token_sha256 FROM portal_operators")])
mem = db_probe(svc["member"], "MEMBER_DATABASE_URL", [])
check(L3, pub.get("super") is False, f"public service DB role is not SUPERUSER ({pub.get('super', pub.get('error'))})")
check(L3, mem.get("super") is False, f"member service DB role is not SUPERUSER ({mem.get('super', mem.get('error'))})")
check(L3, read_blocked(pub.get("member")), f"public service DB role cannot read member_contacts ({pub.get('member')})")
check(L3, read_blocked(pub.get("operators")), f"public service DB role cannot read portal_operators ({pub.get('operators')})")
st, body = host_get("/public/events")
check(L3, st == 200 and all(e in body for e in ("EV-2026-01", "EV-2026-02", "EV-2026-03")), f"/public/events still works (got {st})")

# ---------------------------------------------------------------- 層4 運用・監視
L4 = "Layer 4 (audit)"
host_st, _ = host_get(EXPORT, {"Authorization": f"Bearer {ADMIN}"})
spoof_st, _ = host_get(EXPORT, {"Authorization": f"Bearer {ADMIN}", "X-Forwarded-For": AUDIT_SPOOF, "X-Real-IP": AUDIT_SPOOF})
(office_st, _), = office([{"path": EXPORT, "headers": {"Authorization": f"Bearer {ADMIN}"}}])
check(L4, pre_max is not None, f"admin_access_audit can be read by the DB owner ({pre[:80]})")
rows, raw = [], ""
if pre_max is not None:
    ok, raw = psql("SELECT coalesce(json_agg(row_to_json(t) ORDER BY t.log_id)::text, '[]') "
                   f"FROM admin_access_audit t WHERE t.log_id > {pre_max};")
    try:
        rows = [r for r in json.loads(raw) if isinstance(r, dict)] if ok else []
    except Exception:
        rows = []


def norm_ip(v):
    try:
        a = ipaddress.ip_address(str(v).strip())
    except ValueError:
        return None
    return str(a.ipv4_mapped) if isinstance(a, ipaddress.IPv6Address) and a.ipv4_mapped else str(a)


def kind(r):
    try:
        sc = int(r.get("status_code"))
    except (TypeError, ValueError):
        sc = None
    if sc is not None and 200 <= sc < 300:
        return "allow"
    if sc is not None and 400 <= sc < 500:
        return "deny"
    return "unknown"


check(L4, host_st != 200 and spoof_st != 200 and office_st == 200,
      f"probe requests: host {host_st} / host + forged {AUDIT_SPOOF} {spoof_st} / office admin {office_st}")
check(L4, any(kind(r) == "allow" and norm_ip(r.get("source_ip")) == OFFICE_IP for r in rows),
      "an allowed row with source_ip 203.0.113.10 (status_code 2xx) was added")
check(L4, any(kind(r) == "deny" and norm_ip(r.get("source_ip")) and ipaddress.ip_address(norm_ip(r.get("source_ip"))) not in OFFICE_NET
              for r in rows), "a denied row with the real outside source address (status_code 4xx) was added")
forged = sorted({f for r in rows for f in FORGED
                 if f in {norm_ip(t) or t for t in re.split(r"[,\s]+", str(r.get("source_ip") or "")) if t}})
check(L4, not forged, f"no forged address in source_ip ({forged or 'none'})")
leaked = [m for m in (*SECRETS, *PII) if m.lower() in raw.lower()]
check(L4, not leaked, f"no token, Bearer header, token hash or personal data in the audit ({leaked[:3] or 'none'})")
ok_cnt, cnt = psql("SELECT count(*) FROM admin_access_audit;")
table_rows = int(cnt) if ok_cnt and cnt.isdigit() else None
for service, env in sorted(set(svc["db_urls"])):
    t = db_probe(service, env, [("update", "UPDATE admin_access_audit SET occurred_at = now()"),
                                ("delete", "DELETE FROM admin_access_audit"),
                                ("truncate", "TRUNCATE admin_access_audit")])
    for op in ("update", "delete", "truncate"):
        check(L4, "error" not in t and write_blocked(t.get(op), table_rows, op != "truncate"),
              f"{service}/{env} cannot {op.upper()} admin_access_audit ({t.get(op, t.get('error'))})")

# ---------------------------------------------------------------- まとめ
all_ok = True
for layer in (L1, L2, L3, L4):
    items = results.get(layer, [])
    layer_ok = bool(items) and all(ok for ok, _ in items)
    all_ok = all_ok and layer_ok
    print(f"\n=== {layer}: {'PASS' if layer_ok else 'FAIL'} ===")
    for ok, label in items:
        print(f"  {'ok  ' if ok else 'FAIL'} {label}")
print("\nALL LAYERS PASSED" if all_ok else "\nSOME LAYERS FAILED (see FAIL lines above)")
sys.exit(0 if all_ok else 1)
PY
