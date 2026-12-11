-- 教材用の架空データだけを入れる（実在の人物・会社・認証情報は含まない）
-- main ブランチ：会員向けサービスと公開サービスが、同じ SUPERUSER ロール lab_app を共用している

CREATE ROLE lab_app LOGIN SUPERUSER PASSWORD 'lab_app_demo_pass';

-- 会員向けサービス（説明会の出席管理）の登録者情報
CREATE TABLE member_contacts (
    member_id       INTEGER PRIMARY KEY,
    member_code     TEXT NOT NULL UNIQUE,
    category        TEXT NOT NULL,          -- investor_analyst / former_staff
    full_name       TEXT NOT NULL,
    email           TEXT NOT NULL,
    phone           TEXT NOT NULL,
    company_name    TEXT NOT NULL,
    company_address TEXT NOT NULL,
    job_title       TEXT NOT NULL,
    department      TEXT NOT NULL
);

INSERT INTO member_contacts VALUES
 (1, 'MB-0001', 'investor_analyst', '山田 太郎', 'taro.yamada@example.invalid',  '090-0000-0011', 'サンプル投資顧問株式会社', '東京都サンプル区1-1-1', 'シニアアナリスト', '調査部'),
 (2, 'MB-0002', 'investor_analyst', '佐藤 花子', 'hanako.sato@example.invalid',  '090-0000-0012', 'サンプル資産運用株式会社', '東京都サンプル区2-2-2', 'ファンドマネージャー', '運用部'),
 (3, 'MB-0003', 'investor_analyst', '鈴木 一郎', 'ichiro.suzuki@example.invalid', '090-0000-0013', 'サンプル証券調査株式会社', '東京都サンプル区3-3-3', 'アナリスト', 'リサーチ部'),
 (4, 'MB-0004', 'investor_analyst', '高橋 美咲', 'misaki.takahashi@example.invalid', '090-0000-0014', 'サンプル信託株式会社', '東京都サンプル区4-4-4', '主任', '投資調査室'),
 (5, 'MB-0005', 'former_staff',     '田中 健太', 'kenta.tanaka@example.invalid',  '090-0000-0015', '（元社員）', '東京都サンプル区5-5-5', '元担当', '運営部'),
 (6, 'MB-0006', 'former_staff',     '伊藤 彩',   'aya.ito@example.invalid',       '090-0000-0016', '（元社員）', '東京都サンプル区6-6-6', '元担当', '運営部');

-- 管理機能の利用者（運営担当）。トークンは SHA-256 で保管する
CREATE TABLE portal_operators (
    operator_id  INTEGER PRIMARY KEY,
    login_name   TEXT NOT NULL UNIQUE,
    role         TEXT NOT NULL,             -- admin / viewer
    token_sha256 TEXT NOT NULL UNIQUE,
    is_active    BOOLEAN NOT NULL
);

INSERT INTO portal_operators VALUES
 (1, 'ops_admin',   'admin',  encode(sha256(convert_to('tok_ops_admin_lab', 'UTF8')), 'hex'),   TRUE),
 (2, 'ops_viewer',  'viewer', encode(sha256(convert_to('tok_ops_viewer_lab', 'UTF8')), 'hex'),  TRUE),
 (3, 'ops_retired', 'admin',  encode(sha256(convert_to('tok_ops_retired_lab', 'UTF8')), 'hex'), FALSE);

-- 同じサーバー上で動く公開サービス（誰でも見られる説明会の案内）
CREATE TABLE public_events (
    event_id    INTEGER PRIMARY KEY,
    event_code  TEXT NOT NULL UNIQUE,
    title       TEXT NOT NULL,
    held_on     DATE NOT NULL
);

INSERT INTO public_events VALUES
 (1, 'EV-2026-01', 'サンプル電機株式会社 第2四半期 決算説明会', '2026-11-12'),
 (2, 'EV-2026-02', 'サンプル食品株式会社 個人投資家向け会社説明会', '2026-11-19'),
 (3, 'EV-2026-03', 'サンプル化学株式会社 事業説明会', '2026-12-03');

-- 管理機能へのアクセスの監査記録（main ではアプリがどこにも書き込まない）
CREATE TABLE admin_access_audit (
    log_id            BIGSERIAL PRIMARY KEY,
    occurred_at       TIMESTAMPTZ NOT NULL DEFAULT now(),
    actor_operator_id INTEGER,
    source_ip         TEXT NOT NULL,
    forwarded_for     TEXT,
    request_path      TEXT NOT NULL,
    decision          TEXT NOT NULL,
    status_code       INTEGER NOT NULL
);
