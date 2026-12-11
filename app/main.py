"""教材用の小さな IR 説明会ポータル（solution ブランチ：多層修正済み）。

層1 送信元IPの判定：利用者が書けるヘッダーを信じない。信頼できるゲートウェイから来た要求だけ、
                    ゲートウェイが上書きした X-Real-IP を使う。それ以外は TCP の接続元を使う。
層2 認証・認可   ：管理機能は IP 制限に加えて運営担当トークン（SHA-256 照合）と admin 権限を求める。
                    特権のある経路は /admin ルーターの依存関係で一括して守り、旧CSV経路は廃止。
                    登録されていないパスは既定で 404（deny by default）。/admin/ 配下の未登録のパスや
                    想定外のメソッドも、関門を通したうえで 404 にする。
層3 構成・分離   ：（docker-compose.yml / db/init.sql）直通ポートを閉じ、DB ロールを分ける。
層4 運用・監視   ：/admin/ 配下への許可・拒否のすべてを admin_access_audit に追記する。書けなければ 500 で止める。

実在のシステムを再現したものではない（README の境界表を参照）。
"""
import hashlib
import ipaddress
import os
import socket
import threading
import time

import psycopg
from fastapi import APIRouter, Depends, FastAPI, Request
from fastapi.responses import JSONResponse
from psycopg.rows import dict_row

SERVICE_ID = "jusnity-ip-restriction-lab"
VARIANT = "hardened-solution"

MEMBER_DSN = os.environ["MEMBER_DATABASE_URL"]
PUBLIC_DSN = os.environ["PUBLIC_DATABASE_URL"]
ALLOWED_NETS = [
    ipaddress.ip_network(x.strip())
    for x in os.environ.get("ADMIN_ALLOWED_CIDRS", "203.0.113.8/29").split(",")
    if x.strip()
]
TRUSTED_PROXY_HOSTS = [h.strip() for h in os.environ.get("TRUSTED_PROXY_HOSTS", "gateway").split(",") if h.strip()]

MEMBER_COLUMNS = (
    "member_code", "category", "full_name", "email", "phone",
    "company_name", "company_address", "job_title", "department",
)
PUBLIC_PATHS = {"/ready", "/public/events", "/api/me"}


class AccessDenied(Exception):
    def __init__(self, status: int, detail: str):
        self.status = status
        self.detail = detail


app = FastAPI(title="Lab IR Event Portal", docs_url=None, redoc_url=None, openapi_url=None)


# ---------------------------------------------------------------- 層1 送信元IPの判定
_proxy_cache: dict = {"at": 0.0, "ips": frozenset()}
_proxy_lock = threading.Lock()


def trusted_proxy_ips() -> frozenset:
    """ゲートウェイのアドレスを Docker の名前解決で引く（30秒キャッシュ）。引けなければ空＝だれも信頼しない。"""
    now = time.monotonic()
    with _proxy_lock:
        if now - _proxy_cache["at"] < 30 and _proxy_cache["ips"]:
            return _proxy_cache["ips"]
        ips = set()
        for host in TRUSTED_PROXY_HOSTS:
            try:
                for info in socket.getaddrinfo(host, None):
                    ips.add(info[4][0])
            except OSError:
                continue
        _proxy_cache.update(at=now, ips=frozenset(ips))
        return _proxy_cache["ips"]


def _valid_ip(value: str | None) -> str | None:
    if not value:
        return None
    try:
        return str(ipaddress.ip_address(value.strip()))
    except ValueError:
        return None


def resolve_source_ip(request: Request) -> str:
    peer = request.client.host if request.client else ""
    if peer and peer in trusted_proxy_ips():
        # ゲートウェイは X-Real-IP を $remote_addr で上書きしてから転送する（利用者の値は残らない）
        real = _valid_ip(request.headers.get("x-real-ip"))
        return real or "invalid-proxy-header"
    # ゲートウェイ以外から直接届いた要求は、どのヘッダーも信じず TCP の接続元を使う
    return peer or "unknown"


def ip_allowed(ip: str) -> bool:
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped:
        addr = addr.ipv4_mapped
    return any(addr.version == net.version and addr in net for net in ALLOWED_NETS)


def claimed_forwarded_for(request: Request) -> str | None:
    """利用者が送ってきた X-Forwarded-For（参考として監査に残すだけ。判定には使わない）。"""
    peer = request.client.host if request.client else ""
    raw = request.headers.get("x-original-forwarded-for") if peer in trusted_proxy_ips() else request.headers.get("x-forwarded-for")
    if not raw:
        return None
    cleaned = "".join(ch for ch in raw if ch.isprintable())
    return cleaned[:256] or None


# ---------------------------------------------------------------- 層4 監査記録
def write_audit(actor_id: int | None, source_ip: str, forwarded_for: str | None,
                path: str, decision: str, status: int) -> None:
    with psycopg.connect(MEMBER_DSN, autocommit=True) as conn:
        conn.execute(
            "INSERT INTO admin_access_audit (actor_operator_id, source_ip, forwarded_for, request_path, decision, status_code)"
            " VALUES (%s, %s, %s, %s, %s, %s)",
            (actor_id, source_ip[:64], forwarded_for, path[:256], decision, status),
        )


# ---------------------------------------------------------------- 層2 認証・認可
def lookup_operator(request: Request) -> dict | None:
    auth = request.headers.get("authorization", "")
    if not auth.startswith("Bearer "):
        return None
    token = auth[7:].strip()
    if not token or len(token) > 200:
        return None
    digest = hashlib.sha256(token.encode("utf-8")).hexdigest()
    with psycopg.connect(MEMBER_DSN, row_factory=dict_row) as conn:
        # portal_operators は直接読めない。照合専用の関数（定義者の権限で動く）にハッシュを渡して、当たった1件だけを受け取る
        return conn.execute(
            "SELECT operator_id, login_name, role FROM lookup_active_operator(%s)",
            (digest,),
        ).fetchone()


def require_admin(request: Request) -> dict:
    """/admin 配下のすべての経路に掛かる関門。IP・トークン・権限を順に確かめ、結果を必ず監査に残す。"""
    source_ip = resolve_source_ip(request)
    claimed = claimed_forwarded_for(request)
    path = request.url.path
    request.state.audit = {"source_ip": source_ip, "forwarded_for": claimed, "path": path}

    def deny(actor, decision, status, detail):
        write_audit(actor, source_ip, claimed, path, decision, status)
        raise AccessDenied(status, detail)

    if not ip_allowed(source_ip):
        deny(None, "denied_ip", 403, "ip_not_allowed")
    op = lookup_operator(request)
    if op is None:
        deny(None, "denied_unauthenticated", 401, "authentication_required")
    if op["role"] != "admin":
        deny(op["operator_id"], "denied_role", 403, "forbidden_role")
    request.state.audit["actor"] = op["operator_id"]
    return op


@app.exception_handler(AccessDenied)
async def access_denied_handler(request: Request, exc: AccessDenied):
    return JSONResponse({"detail": exc.detail}, status_code=exc.status, headers={"Cache-Control": "no-store"})


@app.middleware("http")
async def deny_by_default(request: Request, call_next):
    # 登録していないパス（旧CSV経路など）は中身を見ずに 404。特権のある経路は /admin/ 配下だけ
    path = request.url.path
    if path not in PUBLIC_PATHS and not path.startswith("/admin/"):
        return JSONResponse({"detail": "not_found"}, status_code=404)
    try:
        return await call_next(request)
    except psycopg.Error:
        # 監査に書けないときは結果を返さない（fail-closed）。DB の詳細は返さない
        return JSONResponse({"detail": "internal_error"}, status_code=500)


# ---------------------------------------------------------------- 公開の経路
@app.get("/ready")
def ready():
    with psycopg.connect(MEMBER_DSN) as conn:
        n = conn.execute("SELECT count(*) FROM member_contacts").fetchone()[0]
    return {"service": SERVICE_ID, "variant": VARIANT, "members_seeded": n}


@app.get("/public/events")
def public_events():
    # 公開サービスは自分用のロール（説明会の案内だけ読める）で接続する
    with psycopg.connect(PUBLIC_DSN, row_factory=dict_row) as conn:
        rows = conn.execute(
            "SELECT event_code, title, held_on::text AS held_on FROM public_events ORDER BY event_id"
        ).fetchall()
    return {"count": len(rows), "events": rows}


@app.get("/api/me")
def me(request: Request):
    op = lookup_operator(request)
    if op is None:
        return JSONResponse({"detail": "authentication_required"}, status_code=401)
    return {"login_name": op["login_name"], "role": op["role"]}


# ---------------------------------------------------------------- 管理機能（関門を一括で掛ける）
admin = APIRouter(prefix="/admin", dependencies=[Depends(require_admin)])


@admin.get("/members/export")
def admin_members_export(request: Request):
    with psycopg.connect(MEMBER_DSN, row_factory=dict_row) as conn:
        cols = ", ".join(MEMBER_COLUMNS)
        rows = conn.execute(f"SELECT {cols} FROM member_contacts ORDER BY member_id").fetchall()
    a = request.state.audit
    # 結果を返す前に許可の記録を書く。書けなければ例外で 500 になり、一覧は返らない
    write_audit(a.get("actor"), a["source_ip"], a["forwarded_for"], a["path"], "allowed", 200)
    return JSONResponse({"count": len(rows), "items": rows}, headers={"Cache-Control": "no-store"})


@admin.api_route("/{rest:path}", methods=["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"],
                 include_in_schema=False)
def admin_not_found(request: Request):
    # /admin/ 配下の未登録のパスや想定外のメソッド（一覧への POST・HEAD など）も、関門（IP・トークン・権限）を通してから
    # 404 にし、結果を監査に残す。関門で拒否された場合は、関門の側で記録される
    a = request.state.audit
    write_audit(a.get("actor"), a["source_ip"], a["forwarded_for"], a["path"], "denied_not_found", 404)
    return JSONResponse({"detail": "not_found"}, status_code=404, headers={"Cache-Control": "no-store"})


app.include_router(admin)
