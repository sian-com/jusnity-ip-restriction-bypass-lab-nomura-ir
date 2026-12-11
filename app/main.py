"""教材用の小さな IR 説明会ポータル（main ブランチ：脆弱性のある構成）。

- 会員向けサービス：登録者（架空）の一覧を管理機能からダウンロードできる。
  管理機能は「社内ネットワークの IP アドレスからだけ使える」前提で作られている。
- 公開サービス：誰でも見られる説明会の案内。同じアプリ・同じ DB の上で動いている。

実在のシステムを再現したものではなく、公表された「IPアドレス制限プログラムの脆弱性等」という
原因から、教材として選んだ典型的な作り（CWE-348 / CWE-291 / CWE-288）を自作したもの。
"""
import csv
import hashlib
import io
import ipaddress
import os

import psycopg
from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse, PlainTextResponse
from psycopg.rows import dict_row

SERVICE_ID = "jusnity-ip-restriction-lab"
VARIANT = "vulnerable-main"

MEMBER_DSN = os.environ["MEMBER_DATABASE_URL"]
PUBLIC_DSN = os.environ["PUBLIC_DATABASE_URL"]
ALLOWED_NETS = [
    ipaddress.ip_network(x.strip())
    for x in os.environ.get("ADMIN_ALLOWED_CIDRS", "203.0.113.8/29").split(",")
    if x.strip()
]

MEMBER_COLUMNS = (
    "member_code", "category", "full_name", "email", "phone",
    "company_name", "company_address", "job_title", "department",
)

app = FastAPI(title="Lab IR Event Portal")


def client_ip(request: Request) -> str:
    # 脆弱性（教材・層1）：クライアントが自由に書ける X-Forwarded-For の「先頭」を送信元とみなしている。
    # ゲートウェイは受け取った値の末尾に接続元を足して転送するだけなので、先頭は利用者が書いた値のまま届く。
    xff = request.headers.get("x-forwarded-for")
    if xff:
        return xff.split(",")[0].strip()
    return request.client.host if request.client else ""


def ip_allowed(ip: str) -> bool:
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return any(addr in net for net in ALLOWED_NETS)


@app.middleware("http")
async def ip_restriction(request: Request, call_next):
    # 脆弱性（教材・層2）：制限は「/admin で始まるパス」だけに掛かっている。
    # 管理機能そのものはログインも権限も確かめず、IP アドレスだけを頼りにしている。
    if request.url.path.startswith("/admin"):
        if not ip_allowed(client_ip(request)):
            return JSONResponse({"detail": "ip_not_allowed"}, status_code=403)
    return await call_next(request)


def fetch_members() -> list[dict]:
    with psycopg.connect(MEMBER_DSN, row_factory=dict_row) as conn:
        cols = ", ".join(MEMBER_COLUMNS)
        return conn.execute(f"SELECT {cols} FROM member_contacts ORDER BY member_id").fetchall()


@app.get("/ready")
def ready():
    with psycopg.connect(MEMBER_DSN) as conn:
        n = conn.execute("SELECT count(*) FROM member_contacts").fetchone()[0]
    return {"service": SERVICE_ID, "variant": VARIANT, "members_seeded": n}


@app.get("/public/events")
def public_events():
    # 公開サービス。会員向けサービスと同じ SUPERUSER ロールで DB に接続している（層3）
    with psycopg.connect(PUBLIC_DSN, row_factory=dict_row) as conn:
        rows = conn.execute(
            "SELECT event_code, title, held_on::text AS held_on FROM public_events ORDER BY event_id"
        ).fetchall()
    return {"count": len(rows), "events": rows}


@app.get("/api/me")
def me(request: Request):
    # 運営担当のトークン確認の仕組みはあるが、管理機能では使われていない
    auth = request.headers.get("authorization", "")
    if not auth.startswith("Bearer "):
        return JSONResponse({"detail": "authentication_required"}, status_code=401)
    digest = hashlib.sha256(auth[7:].strip().encode("utf-8")).hexdigest()
    with psycopg.connect(MEMBER_DSN, row_factory=dict_row) as conn:
        row = conn.execute(
            "SELECT login_name, role FROM portal_operators WHERE token_sha256 = %s AND is_active",
            (digest,),
        ).fetchone()
    if not row:
        return JSONResponse({"detail": "authentication_required"}, status_code=401)
    return row


@app.get("/admin/members/export")
def admin_members_export():
    # 管理機能：登録者の一覧をダウンロードする。IP アドレス制限だけで守られている（監査記録も残さない＝層4）
    rows = fetch_members()
    return {"count": len(rows), "items": rows}


@app.get("/api/v1/legacy/members.csv")
def legacy_members_csv():
    # 脆弱性（教材・層2）：旧画面向けに残った同じ機能の別経路。/admin で始まらないので IP 制限も掛からない
    rows = fetch_members()
    buf = io.StringIO()
    w = csv.DictWriter(buf, fieldnames=list(MEMBER_COLUMNS))
    w.writeheader()
    w.writerows(rows)
    return PlainTextResponse(buf.getvalue(), media_type="text/csv; charset=utf-8")
