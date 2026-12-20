"""FFGLORY Render Web Server + SQLite Sync, Gmail OTP Auth & Apps Script Email Backend."""

from __future__ import annotations

import hmac
import json
import os
import re
import secrets
import smtplib
import sqlite3
import threading
import time
from datetime import datetime, timezone
from email.message import EmailMessage
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse
import urllib.error
import urllib.request

BASE_DIR = Path(__file__).resolve().parent
DATA_DIR = Path(os.environ.get("DATA_DIR", str(BASE_DIR / "data"))).resolve()
DATA_DIR.mkdir(parents=True, exist_ok=True)
DB_PATH = DATA_DIR / "ffglory.db"
MAX_BODY_BYTES = 2 * 1024 * 1024
DEFAULT_PIN_ALIASES = {"/9906", "slash9906", "slesh9906"}
ALLOWED_BOT_COUNTS = {4, 8, 12, 16, 20, 24}
DEFAULT_ADMIN_EMAIL = "snkgamingpl@gmail.com"
OTP_TTL_SECONDS = 600

DB_LOCK = threading.Lock()
CONN = sqlite3.connect(str(DB_PATH), check_same_thread=False, timeout=15)
CONN.row_factory = sqlite3.Row


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")


def normalize_email(raw: str) -> str:
    return (raw or "").strip().lower()[:120]


def is_valid_email(email: str) -> bool:
    return bool(re.fullmatch(r"[a-z0-9._%+-]+@[a-z0-9.-]+\.[a-z]{2,}", normalize_email(email)))


def is_valid_utr(utr: str) -> bool:
    clean = (utr or "").strip()
    if clean in {"123456789012", "012345678901", "987654321098"}:
        return False
    if not re.fullmatch(r"\d{12}", clean):
        return False
    return len(set(clean)) > 1


def is_admin_pin_valid(entered: str, stored_pin: str) -> bool:
    clean = (entered or "").strip()
    norm = re.sub(r"\s+", "", clean.lower())
    stored_clean = (stored_pin or "/9906").strip()
    stored_norm = re.sub(r"\s+", "", stored_clean.lower())
    if stored_norm in DEFAULT_PIN_ALIASES:
        return norm in DEFAULT_PIN_ALIASES
    return hmac.compare_digest(clean, stored_clean)


def _ensure_columns(cur: sqlite3.Cursor, table: str, cols: list[tuple[str, str]]) -> None:
    existing = {r[1] for r in cur.execute(f"PRAGMA table_info({table})").fetchall()}
    for col, ddl in cols:
        if col not in existing:
            cur.execute(f"ALTER TABLE {table} ADD COLUMN {col} {ddl};")


def init_db() -> None:
    with DB_LOCK:
        cur = CONN.cursor()
        cur.execute("PRAGMA journal_mode=WAL;")
        cur.execute("PRAGMA synchronous=NORMAL;")

        cur.execute(
            """
            CREATE TABLE IF NOT EXISTS settings (
                id INTEGER PRIMARY KEY CHECK (id = 1),
                rate_per_bot_inr INTEGER NOT NULL DEFAULT 15,
                access_fee_inr INTEGER NOT NULL DEFAULT 500,
                access_gate_enabled INTEGER NOT NULL DEFAULT 1,
                vip_mode INTEGER NOT NULL DEFAULT 0,
                support_email TEXT NOT NULL DEFAULT 'snkgamingpl@gmail.com',
                custom_qr_data_url TEXT NOT NULL DEFAULT '',
                admin_pin TEXT NOT NULL DEFAULT '/9906',
                ntfy_topic TEXT NOT NULL DEFAULT '',
                telegram_bot_token TEXT NOT NULL DEFAULT '',
                telegram_chat_id TEXT NOT NULL DEFAULT '',
                gmail_webhook_url TEXT NOT NULL DEFAULT '',
                brevo_api_key TEXT NOT NULL DEFAULT '',
                gmail_app_password TEXT NOT NULL DEFAULT '',
                admin_email TEXT NOT NULL DEFAULT 'snkgamingpl@gmail.com'
            );
            """
        )
        _ensure_columns(
            cur,
            "settings",
            [
                ("ntfy_topic", "TEXT NOT NULL DEFAULT ''"),
                ("telegram_bot_token", "TEXT NOT NULL DEFAULT ''"),
                ("telegram_chat_id", "TEXT NOT NULL DEFAULT ''"),
                ("gmail_webhook_url", "TEXT NOT NULL DEFAULT ''"),
                ("brevo_api_key", "TEXT NOT NULL DEFAULT ''"),
                ("gmail_app_password", "TEXT NOT NULL DEFAULT ''"),
                ("admin_email", "TEXT NOT NULL DEFAULT 'snkgamingpl@gmail.com'"),
            ],
        )
        cur.execute("INSERT OR IGNORE INTO settings (id) VALUES (1);")

        cur.execute(
            """
            CREATE TABLE IF NOT EXISTS users (
                email TEXT PRIMARY KEY,
                username TEXT NOT NULL DEFAULT 'Guild Leader',
                credits INTEGER NOT NULL DEFAULT 0,
                has_website_access INTEGER NOT NULL DEFAULT 0,
                is_verified INTEGER NOT NULL DEFAULT 0,
                is_admin INTEGER NOT NULL DEFAULT 0,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            );
            """
        )

        cur.execute(
            """
            CREATE TABLE IF NOT EXISTS otp_codes (
                email TEXT PRIMARY KEY,
                code TEXT NOT NULL,
                expires_at INTEGER NOT NULL,
                attempts INTEGER NOT NULL DEFAULT 0
            );
            """
        )

        cur.execute(
            """
            CREATE TABLE IF NOT EXISTS user_sessions (
                token TEXT PRIMARY KEY,
                email TEXT NOT NULL,
                created_at TEXT NOT NULL
            );
            """
        )

        cur.execute(
            """
            CREATE TABLE IF NOT EXISTS orders (
                id TEXT PRIMARY KEY,
                client_id TEXT NOT NULL DEFAULT '',
                user_email TEXT NOT NULL DEFAULT '',
                title TEXT NOT NULL,
                target_id TEXT NOT NULL DEFAULT '',
                server_label TEXT NOT NULL DEFAULT 'India',
                bots_count INTEGER NOT NULL DEFAULT 0,
                qty INTEGER NOT NULL DEFAULT 1,
                utr TEXT NOT NULL,
                amount_display TEXT NOT NULL,
                amount_inr INTEGER NOT NULL DEFAULT 0,
                credit_cost INTEGER NOT NULL DEFAULT 0,
                status TEXT NOT NULL DEFAULT 'pending',
                is_access_pass INTEGER NOT NULL DEFAULT 0,
                bot_credits INTEGER NOT NULL DEFAULT 0,
                credited INTEGER NOT NULL DEFAULT 0,
                created_at TEXT NOT NULL,
                verified_at TEXT NOT NULL DEFAULT ''
            );
            """
        )
        _ensure_columns(
            cur,
            "orders",
            [
                ("user_email", "TEXT NOT NULL DEFAULT ''"),
                ("credit_cost", "INTEGER NOT NULL DEFAULT 0"),
            ],
        )
        cur.execute("CREATE INDEX IF NOT EXISTS idx_orders_email ON orders(user_email);")
        cur.execute("CREATE INDEX IF NOT EXISTS idx_orders_utr ON orders(utr);")

        cur.execute(
            """
            CREATE TABLE IF NOT EXISTS admin_sessions (
                token TEXT PRIMARY KEY,
                created_at TEXT NOT NULL
            );
            """
        )
        CONN.commit()


def effective_alert_config(row: sqlite3.Row) -> tuple[str, str, str]:
    ntfy_topic = (row["ntfy_topic"] or os.environ.get("NTFY_TOPIC", "")).strip()
    tg_token = (row["telegram_bot_token"] or os.environ.get("TELEGRAM_BOT_TOKEN", "")).strip()
    tg_chat = (row["telegram_chat_id"] or os.environ.get("TELEGRAM_CHAT_ID", "")).strip()
    return ntfy_topic, tg_token, tg_chat


def normalize_gas_url(raw: str) -> str:
    val = (raw or "").strip()
    if not val:
        return ""
    if val.startswith("http://script.google.com/"):
        val = "https://" + val[len("http://"):]
    # Support bare Google Apps Script Deployment IDs (e.g. AKfyc...) pasted directly by the user
    if "://" not in val and "/" not in val and " " not in val and len(val) >= 20:
        return f"https://script.google.com/macros/s/{val}/exec"
    return val


def effective_email_config(row: sqlite3.Row) -> dict[str, str]:
    raw_gas = row["gmail_webhook_url"] or os.environ.get("GMAIL_WEBHOOK_URL", "")
    return {
        "fromEmail": normalize_email(row["support_email"] or os.environ.get("SUPPORT_EMAIL", DEFAULT_ADMIN_EMAIL)) or DEFAULT_ADMIN_EMAIL,
        "adminEmail": normalize_email(row["admin_email"] or os.environ.get("ADMIN_EMAIL", DEFAULT_ADMIN_EMAIL)) or DEFAULT_ADMIN_EMAIL,
        "gasUrl": normalize_gas_url(raw_gas),
        "brevoKey": (row["brevo_api_key"] or os.environ.get("BREVO_API_KEY", "")).strip(),
        "smtpPass": (row["gmail_app_password"] or os.environ.get("GMAIL_APP_PASSWORD", "")).strip(),
    }


def serialize_settings(row: sqlite3.Row) -> dict:
    return {
        "ratePerBotInr": int(row["rate_per_bot_inr"]),
        "accessFeeInr": int(row["access_fee_inr"]),
        "accessGateEnabled": bool(row["access_gate_enabled"]),
        "vipMode": bool(row["vip_mode"]),
        "supportEmail": row["support_email"],
        "customQrDataUrl": row["custom_qr_data_url"],
    }


def serialize_admin_settings(row: sqlite3.Row) -> dict:
    base = serialize_settings(row)
    ntfy_topic, tg_token, tg_chat = effective_alert_config(row)
    ec = effective_email_config(row)
    base["ntfyTopic"] = ntfy_topic
    base["telegramBotToken"] = row["telegram_bot_token"]
    base["telegramChatId"] = tg_chat
    base["telegramEnvConfigured"] = bool(os.environ.get("TELEGRAM_BOT_TOKEN", "").strip())
    base["hasTelegramToken"] = bool(tg_token)
    base["gmailWebhookUrl"] = row["gmail_webhook_url"]
    base["gmailWebhookConfigured"] = bool(ec["gasUrl"])
    base["brevoConfigured"] = bool(ec["brevoKey"])
    base["smtpConfigured"] = bool(ec["smtpPass"])
    base["emailConfigured"] = bool(ec["gasUrl"] or ec["brevoKey"] or ec["smtpPass"])
    base["adminEmail"] = ec["adminEmail"]
    return base


def serialize_user(row: sqlite3.Row) -> dict:
    return {
        "email": row["email"],
        "username": row["username"],
        "credits": int(row["credits"]),
        "hasWebsiteAccess": bool(row["has_website_access"]),
        "isVerified": bool(row["is_verified"]),
        "isAdmin": bool(row["is_admin"]),
        "createdAt": row["created_at"],
        "updatedAt": row["updated_at"],
    }


def serialize_order(row: sqlite3.Row) -> dict:
    return {
        "id": row["id"],
        "userEmail": row["user_email"] or row["client_id"],
        "title": row["title"],
        "targetId": row["target_id"],
        "serverLabel": row["server_label"],
        "botsCount": int(row["bots_count"]),
        "qty": int(row["qty"]),
        "utr": row["utr"],
        "amountDisplay": row["amount_display"],
        "amountInr": int(row["amount_inr"]),
        "creditCost": int(row["credit_cost"] or 0),
        "status": row["status"],
        "isAccessPass": bool(row["is_access_pass"]),
        "botCredits": int(row["bot_credits"]),
        "credited": bool(row["credited"]),
        "date": row["created_at"],
        "verifiedAt": row["verified_at"],
    }


def ensure_user(cur: sqlite3.Cursor, email: str, username: str = "", admin_email: str = DEFAULT_ADMIN_EMAIL) -> sqlite3.Row:
    norm = normalize_email(email)
    row = cur.execute("SELECT * FROM users WHERE email = ?", (norm,)).fetchone()
    if row is None:
        now = utc_now_iso()
        clean_name = (username or norm.split("@")[0] or "Guild Leader").strip()[:40]
        is_adm = 1 if norm in {normalize_email(admin_email), DEFAULT_ADMIN_EMAIL} else 0
        cur.execute(
            """
            INSERT INTO users (email, username, credits, has_website_access, is_verified, is_admin, created_at, updated_at)
            VALUES (?, ?, 0, ?, ?, ?, ?, ?)
            """,
            (norm, clean_name, is_adm, is_adm, is_adm, now, now),
        )
        row = cur.execute("SELECT * FROM users WHERE email = ?", (norm,)).fetchone()
    elif username and username.strip() and row["username"] != username.strip()[:40]:
        cur.execute(
            "UPDATE users SET username = ?, updated_at = ? WHERE email = ?",
            (username.strip()[:40], utc_now_iso(), norm),
        )
        row = cur.execute("SELECT * FROM users WHERE email = ?", (norm,)).fetchone()
    return row


def send_email_sync(s_row: sqlite3.Row, to_email: str, subject: str, text_body: str, html_body: str = "") -> tuple[bool, str]:
    """Send email over HTTPS (Google Apps Script / Brevo) for Render Free Tier, or Gmail SMTP fallback."""
    ec = effective_email_config(s_row)
    to_clean = normalize_email(to_email)
    if not is_valid_email(to_clean):
        return False, "Valid recipient Gmail required"

    gas_url = ec["gasUrl"]
    if gas_url.startswith("https://") or gas_url.startswith("http://127.0.0.1") or gas_url.startswith("http://localhost"):
        if gas_url.rstrip("/").endswith("/dev"):
            return False, "Use the Web App /exec URL (Deploy -> Manage Deployments), not the /dev test URL"
        payload = json.dumps({
            "to": to_clean,
            "recipient": to_clean,
            "email": to_clean,
            "subject": subject,
            "text": text_body,
            "html": html_body or text_body.replace("\n", "<br>"),
            "body": html_body or text_body,
            "fromName": "FFGLORY Command",
        }).encode("utf-8")
        req = urllib.request.Request(
            gas_url,
            data=payload,
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=12) as resp:
                final_url = (resp.geturl() or "").lower()
                raw = resp.read().decode("utf-8", errors="ignore")
                if "accounts.google.com" in final_url or raw.lstrip().lower().startswith(("<!doctype", "<html")):
                    return False, "Apps Script rejected by Google login: re-deploy with Who has access = Anyone"
                if 200 <= resp.status < 300:
                    try:
                        parsed = json.loads(raw)
                        if isinstance(parsed, dict) and parsed.get("ok") is False:
                            return False, str(parsed.get("error") or "Apps Script returned ok=false")
                    except Exception:
                        pass
                    return True, "Sent via Google Apps Script"
        except Exception as e:
            return False, f"Apps Script error: {e}"

    brevo_key = ec["brevoKey"]
    if brevo_key:
        payload = json.dumps({
            "sender": {"name": "FFGLORY Command", "email": ec["fromEmail"]},
            "to": [{"email": to_clean}],
            "subject": subject,
            "textContent": text_body,
            "htmlContent": html_body or text_body.replace("\n", "<br>"),
        }).encode("utf-8")
        req = urllib.request.Request(
            "https://api.brevo.com/v3/smtp/email",
            data=payload,
            headers={"api-key": brevo_key, "Content-Type": "application/json"},
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=10) as resp:
                if 200 <= resp.status < 300:
                    return True, "Sent via Brevo API"
        except urllib.error.HTTPError as e:
            return False, f"Brevo HTTP {e.code}"
        except Exception as e:
            return False, f"Brevo error: {e}"

    smtp_pass = ec["smtpPass"].replace(" ", "")
    if smtp_pass:
        msg = EmailMessage()
        msg["Subject"] = subject
        msg["From"] = f"FFGLORY Command <{ec['fromEmail']}>"
        msg["To"] = to_clean
        msg.set_content(text_body)
        if html_body:
            msg.add_alternative(html_body, subtype="html")
        try:
            with smtplib.SMTP_SSL("smtp.gmail.com", 465, timeout=10) as srv:
                srv.login(ec["fromEmail"], smtp_pass)
                srv.send_message(msg)
            return True, "Sent via Gmail SMTP"
        except Exception as e:
            return False, f"SMTP error (Render Free Tier blocks 465/587 — use Apps Script URL): {e}"

    return False, "Email sender not configured (Admin Settings mein Google Apps Script URL daalein)"


def send_email_async(s_row: sqlite3.Row, to_email: str, subject: str, text_body: str, html_body: str = "") -> None:
    snap = dict(s_row)
    threading.Thread(
        target=lambda: send_email_sync(snap, to_email, subject, text_body, html_body),  # type: ignore[arg-type]
        daemon=True,
    ).start()


def _parse_chat_ids(raw: str) -> list[str]:
    out = []
    for part in re.split(r"[\s,]+", (raw or "").strip()):
        if re.fullmatch(r"-?\d{4,20}", part):
            out.append(part)
    return out


def send_telegram_text(tg_token: str, raw_chats: str, text: str) -> tuple[bool, str]:
    if not re.fullmatch(r"\d{5,15}:[A-Za-z0-9_-]{20,64}", tg_token or ""):
        return False, "Invalid or missing Telegram Bot Token"
    chat_ids = _parse_chat_ids(raw_chats)
    if not chat_ids:
        return False, "Valid numeric Telegram Chat ID missing"
    last_err = ""
    sent_any = False
    for chat_id in chat_ids:
        payload = json.dumps({"chat_id": chat_id, "text": text}).encode("utf-8")
        req = urllib.request.Request(
            f"https://api.telegram.org/bot{tg_token}/sendMessage",
            data=payload,
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=8) as resp:
                if resp.status == 200:
                    sent_any = True
        except urllib.error.HTTPError as e:
            try:
                err_body = json.loads(e.read().decode("utf-8"))
                last_err = err_body.get("description") or f"HTTP {e.code}"
            except Exception:
                last_err = f"HTTP {e.code}"
        except Exception as e:
            last_err = str(e)
    return sent_any, ("OK" if sent_any else (last_err or "Telegram send failed"))


def compute_stats(cur: sqlite3.Cursor) -> dict:
    row = cur.execute(
        """
        SELECT
            COALESCE(SUM(CASE WHEN status = 'verified' THEN amount_inr ELSE 0 END), 0) AS total_inr,
            COALESCE(SUM(CASE WHEN bots_count > 0 AND status != 'rejected' THEN bots_count ELSE 0 END), 0) AS total_bots,
            COALESCE(SUM(CASE WHEN status = 'pending' AND target_id = '' THEN 1 ELSE 0 END), 0) AS pending_utrs,
            COALESCE(SUM(CASE WHEN status = 'pending' AND target_id != '' THEN 1 ELSE 0 END), 0) AS pending_bots
        FROM orders
        """
    ).fetchone()
    u_row = cur.execute("SELECT COUNT(*) AS cnt FROM users").fetchone()
    return {
        "totalVerifiedInr": int(row["total_inr"]),
        "totalBotsOrdered": int(row["total_bots"]),
        "pendingUtRs": int(row["pending_utrs"]),
        "pendingBotOrders": int(row["pending_bots"]),
        "totalUsers": int(u_row["cnt"]),
    }


def send_admin_background_alert(order_data: dict, s_row: sqlite3.Row, stats: dict) -> None:
    ntfy_topic, tg_token, tg_chat = effective_alert_config(s_row)
    if not ntfy_topic and not (tg_token and tg_chat):
        return

    bots = int(order_data.get("botsCount") or 0)
    is_bot_order = bool(order_data.get("targetId"))
    target_line = f"Guild ID: {order_data['targetId']}" if is_bot_order else (
        f"+{order_data.get('botCredits')} Credits" if int(order_data.get("botCredits") or 0) > 0 else "One-Time Website Access"
    )
    msg = (
        f"Type: {'Guild Bot Order' if is_bot_order else 'Payment / Credit UTR'}\n"
        f"User Gmail: {order_data.get('userEmail')}\n"
        f"Order: {order_data.get('title')}\n"
        f"{target_line}\n"
        f"Bots Count: {bots}\n"
        f"Paise / Amount: {order_data.get('amountDisplay')}\n"
        f"Ref / UTR: {order_data.get('utr')}\n"
        f"Status: {order_data.get('status')}\n"
        f"Total Bots All Orders: {stats.get('totalBotsOrdered', 0)} | Verified Revenue: ₹{stats.get('totalVerifiedInr', 0)}"
    )

    def _dispatch() -> None:
        if re.fullmatch(r"[A-Za-z0-9_-]{3,64}", ntfy_topic):
            try:
                req = urllib.request.Request(
                    f"https://ntfy.sh/{ntfy_topic}",
                    data=msg.encode("utf-8"),
                    headers={"Title": "FFGLORY New Order", "Priority": "high"},
                    method="POST",
                )
                urllib.request.urlopen(req, timeout=6).read()
            except Exception:
                pass
        if tg_token and tg_chat:
            send_telegram_text(tg_token, tg_chat, f"🔔 FFGLORY New Update\n\n{msg}")

    threading.Thread(target=_dispatch, daemon=True).start()


class DashboardHandler(BaseHTTPRequestHandler):
    server_version = "FFGloryHTTP/2.0"

    def log_message(self, format: str, *args) -> None:
        print(f"[{utc_now_iso()}] {self.address_string()} - {format % args}")

    def send_json(self, status: int, payload: dict) -> None:
        body = json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def send_bytes(self, status: int, content_type: str, data: bytes, cache_control: str = "no-cache") -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", cache_control)
        self.end_headers()
        self.wfile.write(data)

    def read_json(self) -> dict | None:
        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            self.send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": "Invalid Content-Length"})
            return None
        if length < 0 or length > MAX_BODY_BYTES:
            self.send_json(HTTPStatus.REQUEST_ENTITY_TOO_LARGE, {"ok": False, "error": "Request too large"})
            return None
        raw = self.rfile.read(length) if length else b"{}"
        try:
            data = json.loads(raw.decode("utf-8"))
        except Exception:
            self.send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": "Malformed JSON"})
            return None
        if not isinstance(data, dict):
            self.send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": "JSON object expected"})
            return None
        return data

    def get_user_token(self) -> str:
        tok = self.headers.get("X-User-Token", "").strip()
        if tok:
            return tok
        auth = self.headers.get("Authorization", "")
        if auth.startswith("UserBearer "):
            return auth[11:].strip()
        return ""

    def get_authenticated_user(self, cur: sqlite3.Cursor) -> sqlite3.Row | None:
        tok = self.get_user_token()
        if not tok:
            return None
        sess = cur.execute("SELECT email FROM user_sessions WHERE token = ?", (tok,)).fetchone()
        if sess is None:
            return None
        return cur.execute("SELECT * FROM users WHERE email = ?", (sess["email"],)).fetchone()

    def is_admin_authenticated(self) -> bool:
        auth = self.headers.get("Authorization", "")
        if not auth.startswith("Bearer "):
            return False
        token = auth[7:].strip()
        if not token:
            return False
        with DB_LOCK:
            row = CONN.execute("SELECT token FROM admin_sessions WHERE token = ?", (token,)).fetchone()
        return row is not None

    def do_GET(self) -> None:
        parsed = urlparse(self.path)
        path = parsed.path

        if path == "/healthz":
            self.send_json(HTTPStatus.OK, {"ok": True, "service": "ffglory-dashboard"})
            return

        if path in ("/", "/dashboard", "/index.html"):
            html_file = BASE_DIR / "index.html"
            if not html_file.exists():
                self.send_json(HTTPStatus.NOT_FOUND, {"ok": False, "error": "index.html missing"})
                return
            self.send_bytes(HTTPStatus.OK, "text/html; charset=utf-8", html_file.read_bytes())
            return

        if path == "/sw.js":
            sw_file = BASE_DIR / "sw.js"
            if not sw_file.is_file():
                self.send_json(HTTPStatus.NOT_FOUND, {"ok": False, "error": "sw.js missing"})
                return
            self.send_bytes(HTTPStatus.OK, "application/javascript; charset=utf-8", sw_file.read_bytes(), cache_control="no-cache")
            return

        if path == "/manifest.webmanifest":
            mf_file = BASE_DIR / "manifest.webmanifest"
            if not mf_file.is_file():
                self.send_json(HTTPStatus.NOT_FOUND, {"ok": False, "error": "manifest missing"})
                return
            self.send_bytes(HTTPStatus.OK, "application/manifest+json; charset=utf-8", mf_file.read_bytes(), cache_control="no-cache")
            return

        if path.startswith("/assets/"):
            rel = path.lstrip("/")
            try:
                target = (BASE_DIR / rel).resolve()
                target.relative_to(BASE_DIR.resolve())
            except Exception:
                self.send_json(HTTPStatus.FORBIDDEN, {"ok": False, "error": "Forbidden"})
                return
            if not target.is_file():
                self.send_json(HTTPStatus.NOT_FOUND, {"ok": False, "error": "Asset not found"})
                return
            ctype = "image/png" if target.suffix.lower() == ".png" else "application/octet-stream"
            self.send_bytes(HTTPStatus.OK, ctype, target.read_bytes(), cache_control="public, max-age=3600")
            return

        if path == "/api/bootstrap":
            with DB_LOCK:
                cur = CONN.cursor()
                s_row = cur.execute("SELECT * FROM settings WHERE id = 1").fetchone()
                u_row = self.get_authenticated_user(cur)
                if u_row is None:
                    self.send_json(
                        HTTPStatus.UNAUTHORIZED,
                        {"ok": False, "requiresAuth": True, "settings": serialize_settings(s_row), "error": "Login required"},
                    )
                    return
                adm_emails = {normalize_email(s_row["admin_email"]), DEFAULT_ADMIN_EMAIL}
                expected_adm = 1 if normalize_email(u_row["email"]) in adm_emails else 0
                if int(u_row["is_admin"]) != expected_adm:
                    cur.execute("UPDATE users SET is_admin = ? WHERE email = ?", (expected_adm, u_row["email"]))
                    CONN.commit()
                    u_row = cur.execute("SELECT * FROM users WHERE email = ?", (u_row["email"],)).fetchone()
                o_rows = cur.execute(
                    "SELECT * FROM orders WHERE user_email = ? ORDER BY rowid DESC LIMIT 120",
                    (u_row["email"],),
                ).fetchall()
            self.send_json(
                HTTPStatus.OK,
                {
                    "ok": True,
                    "settings": serialize_settings(s_row),
                    "user": serialize_user(u_row),
                    "orders": [serialize_order(r) for r in o_rows],
                },
            )
            return

        if path == "/api/admin/orders":
            if not self.is_admin_authenticated():
                self.send_json(HTTPStatus.UNAUTHORIZED, {"ok": False, "error": "Admin authentication required"})
                return
            with DB_LOCK:
                cur = CONN.cursor()
                s_row = cur.execute("SELECT * FROM settings WHERE id = 1").fetchone()
                o_rows = cur.execute("SELECT * FROM orders ORDER BY rowid DESC LIMIT 300").fetchall()
                u_rows = cur.execute("SELECT * FROM users ORDER BY updated_at DESC LIMIT 300").fetchall()
                stats = compute_stats(cur)
            self.send_json(
                HTTPStatus.OK,
                {
                    "ok": True,
                    "settings": serialize_admin_settings(s_row),
                    "orders": [serialize_order(r) for r in o_rows],
                    "users": [serialize_user(u) for u in u_rows],
                    "stats": stats,
                },
            )
            return

        self.send_json(HTTPStatus.NOT_FOUND, {"ok": False, "error": "Not found"})

    def do_POST(self) -> None:
        parsed = urlparse(self.path)
        path = parsed.path
        body = self.read_json()
        if body is None:
            return

        if path == "/api/auth/send-otp":
            self._handle_send_otp(body)
            return

        if path == "/api/auth/verify-otp":
            self._handle_verify_otp(body)
            return

        if path == "/api/auth/logout":
            tok = self.get_user_token()
            if tok:
                with DB_LOCK:
                    CONN.execute("DELETE FROM user_sessions WHERE token = ?", (tok,))
                    CONN.commit()
            self.send_json(HTTPStatus.OK, {"ok": True})
            return

        if path == "/api/client/profile":
            username = str(body.get("username", "Guild Leader")).strip()[:40] or "Guild Leader"
            with DB_LOCK:
                cur = CONN.cursor()
                u_row = self.get_authenticated_user(cur)
                if u_row is None:
                    self.send_json(HTTPStatus.UNAUTHORIZED, {"ok": False, "error": "Login required"})
                    return
                cur.execute(
                    "UPDATE users SET username = ?, updated_at = ? WHERE email = ?",
                    (username, utc_now_iso(), u_row["email"]),
                )
                CONN.commit()
            self.send_json(HTTPStatus.OK, {"ok": True, "username": username})
            return

        if path == "/api/orders":
            self._handle_create_order(body)
            return

        if path == "/api/orders/spend-credits":
            self._handle_spend_credits(body)
            return

        if path in ("/api/admin/login", "/api/auth/admin-login"):
            pin = str(body.get("pin", ""))
            with DB_LOCK:
                cur = CONN.cursor()
                s_row = cur.execute("SELECT * FROM settings WHERE id = 1").fetchone()
                u_row = self.get_authenticated_user(cur)
                adm_emails = {normalize_email(s_row["admin_email"]), DEFAULT_ADMIN_EMAIL}
                if u_row is None or not (bool(u_row["is_admin"]) or normalize_email(u_row["email"]) in adm_emails):
                    self.send_json(HTTPStatus.FORBIDDEN, {"ok": False, "error": "Admin Panel sirf authorized Admin Gmail par hi allowed hai."})
                    return
                if not is_admin_pin_valid(pin, s_row["admin_pin"]):
                    self.send_json(HTTPStatus.UNAUTHORIZED, {"ok": False, "error": "Incorrect Admin Password"})
                    return
                adm_token = secrets.token_urlsafe(32)
                cur.execute("INSERT INTO admin_sessions (token, created_at) VALUES (?, ?)", (adm_token, utc_now_iso()))
                cur.execute("UPDATE users SET is_verified = 1, has_website_access = 1, is_admin = 1 WHERE email = ?", (u_row["email"],))
                CONN.commit()
                u_row = cur.execute("SELECT * FROM users WHERE email = ?", (u_row["email"],)).fetchone()
            self.send_json(HTTPStatus.OK, {"ok": True, "token": adm_token, "user": serialize_user(u_row)})
            return

        if path == "/api/admin/logout":
            auth = self.headers.get("Authorization", "")
            if auth.startswith("Bearer "):
                token = auth[7:].strip()
                with DB_LOCK:
                    CONN.execute("DELETE FROM admin_sessions WHERE token = ?", (token,))
                    CONN.commit()
            self.send_json(HTTPStatus.OK, {"ok": True})
            return

        if not self.is_admin_authenticated():
            self.send_json(HTTPStatus.UNAUTHORIZED, {"ok": False, "error": "Admin authentication required"})
            return

        if path == "/api/admin/orders/verify":
            self._handle_admin_verify(body, approved=True)
            return

        if path == "/api/admin/orders/reject":
            self._handle_admin_verify(body, approved=False)
            return

        if path == "/api/admin/users/manage":
            self._handle_admin_manage_user(body)
            return

        if path == "/api/admin/settings":
            self._handle_admin_settings(body)
            return

        if path == "/api/admin/telegram/detect":
            self._handle_admin_telegram_detect(body)
            return

        if path == "/api/admin/telegram/test":
            self._handle_admin_test_alert(body)
            return

        if path == "/api/admin/email/test":
            self._handle_admin_test_email(body)
            return

        self.send_json(HTTPStatus.NOT_FOUND, {"ok": False, "error": "Not found"})

    def _handle_send_otp(self, body: dict) -> None:
        email = normalize_email(str(body.get("email", "")))
        if not is_valid_email(email):
            self.send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": "Kripya sahi Gmail address enter karein."})
            return

        code = f"{secrets.randbelow(900000) + 100000}"
        exp = int(time.time()) + OTP_TTL_SECONDS
        with DB_LOCK:
            cur = CONN.cursor()
            s_row = cur.execute("SELECT * FROM settings WHERE id = 1").fetchone()
            cur.execute(
                """
                INSERT INTO otp_codes (email, code, expires_at, attempts)
                VALUES (?, ?, ?, 0)
                ON CONFLICT(email) DO UPDATE SET code = excluded.code, expires_at = excluded.expires_at, attempts = 0
                """,
                (email, code, exp),
            )
            CONN.commit()
            ec = effective_email_config(s_row)

        dev_mode = os.environ.get("FFGLORY_DEV_OTP") == "1"
        has_sender = bool(ec["gasUrl"] or ec["brevoKey"] or ec["smtpPass"])
        if not has_sender and not dev_mode:
            self.send_json(
                HTTPStatus.SERVICE_UNAVAILABLE,
                {
                    "ok": False,
                    "error": "Email OTP abhi configure nahi hai. Render Settings -> Environment Variables mein BREVO_API_KEY ya GMAIL_WEBHOOK_URL add karein.",
                },
            )
            return

        if has_sender:
            subject = f"FFGLORY Login OTP: {code}"
            text = (
                f"Namaste,\n\nAapka FFGLORY Login 6-Digit OTP code hai: {code}\n"
                f"Yeh code 10 minutes tak valid hai. Kisi ke saath share na karein.\n\n"
                f"— Support: {ec['fromEmail']}"
            )
            html = (
                f"<div style='font-family:sans-serif;padding:16px;background:#0a0c12;color:#f3f4f6;border-radius:10px;'>"
                f"<h2 style='color:#ffd166;margin:0 0 8px;'>FFGLORY Login OTP</h2>"
                f"<p>Aapka 6-digit verification code:</p>"
                f"<div style='font-size:28px;font-weight:700;letter-spacing:6px;color:#34d399;margin:12px 0;'>{code}</div>"
                f"<p style='font-size:12px;color:#9ca3af;'>Yeh OTP 10 minutes tak valid hai.</p></div>"
            )
            ok, info = send_email_sync(s_row, email, subject, text, html)
            if not ok:
                self.send_json(HTTPStatus.BAD_GATEWAY, {"ok": False, "error": f"OTP email send failed: {info}"})
                return

        self.send_json(
            HTTPStatus.OK,
            {
                "ok": True,
                "email": email,
                "message": "6-digit OTP aapke Gmail par bhej diya gaya hai (Inbox ya Spam folder check karein).",
            },
        )

    def _handle_verify_otp(self, body: dict) -> None:
        email = normalize_email(str(body.get("email", "")))
        code = str(body.get("code", "")).strip()
        username = str(body.get("username", "")).strip()[:40]
        if not is_valid_email(email) or not re.fullmatch(r"\d{6}", code):
            self.send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": "Sahi Gmail aur 6-digit OTP enter karein."})
            return

        with DB_LOCK:
            cur = CONN.cursor()
            row = cur.execute("SELECT * FROM otp_codes WHERE email = ?", (email,)).fetchone()
            if row is None:
                self.send_json(HTTPStatus.UNAUTHORIZED, {"ok": False, "error": "Pehle OTP bhejein, koi active OTP nahi mila."})
                return
            if int(time.time()) > int(row["expires_at"]):
                cur.execute("DELETE FROM otp_codes WHERE email = ?", (email,))
                CONN.commit()
                self.send_json(HTTPStatus.UNAUTHORIZED, {"ok": False, "error": "OTP expire ho gaya hai. Naya OTP bhejein."})
                return
            if int(row["attempts"]) >= 5:
                self.send_json(HTTPStatus.TOO_MANY_REQUESTS, {"ok": False, "error": "Bahut galat attempts. Naya OTP request karein."})
                return
            if not hmac.compare_digest(code, str(row["code"])):
                cur.execute("UPDATE otp_codes SET attempts = attempts + 1 WHERE email = ?", (email,))
                CONN.commit()
                self.send_json(HTTPStatus.UNAUTHORIZED, {"ok": False, "error": "Galat 6-digit OTP. Kripya dobara check karein."})
                return

            cur.execute("DELETE FROM otp_codes WHERE email = ?", (email,))
            s_row = cur.execute("SELECT admin_email FROM settings WHERE id = 1").fetchone()
            u_row = ensure_user(cur, email, username, s_row["admin_email"])
            tok = secrets.token_urlsafe(32)
            cur.execute("INSERT INTO user_sessions (token, email, created_at) VALUES (?, ?, ?)", (tok, u_row["email"], utc_now_iso()))
            CONN.commit()
            u_row = cur.execute("SELECT * FROM users WHERE email = ?", (u_row["email"],)).fetchone()

        self.send_json(HTTPStatus.OK, {"ok": True, "token": tok, "user": serialize_user(u_row)})

    def _handle_create_order(self, body: dict) -> None:
        title = str(body.get("title", "")).strip()[:80]
        server_label = str(body.get("serverLabel", "India")).strip()[:30] or "India"
        qty = max(1, min(20, int(body.get("qty") or 1)))
        is_access_pass = bool(body.get("isAccessPass"))
        bot_credits = max(0, min(10000, int(body.get("botCredits") or 0)))
        utr = str(body.get("utr", "")).strip()
        amount_display = str(body.get("amountDisplay", "₹0")).strip()[:24]
        amount_inr = max(0, int(body.get("amountInr") or 0))

        if not title:
            self.send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": "Order title required"})
            return

        with DB_LOCK:
            cur = CONN.cursor()
            u_row = self.get_authenticated_user(cur)
            if u_row is None:
                self.send_json(HTTPStatus.UNAUTHORIZED, {"ok": False, "error": "Pehle Gmail OTP se login karein."})
                return
            s_row = cur.execute("SELECT * FROM settings WHERE id = 1").fetchone()
            server_vip = bool(s_row["vip_mode"])

            if not server_vip:
                if not is_valid_utr(utr):
                    self.send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "reason": "Kripya sahi 12-digit numeric UPI UTR number enter karein."})
                    return
                dup = cur.execute("SELECT id FROM orders WHERE utr = ? AND status IN ('pending', 'verified')", (utr,)).fetchone()
                if dup is not None:
                    self.send_json(HTTPStatus.CONFLICT, {"ok": False, "reason": "Yeh UTR pehle se submit ho chuka hai. Kripya apna naya transaction UTR check karein."})
                    return

            now = utc_now_iso()
            order_id = ("VIP-" if server_vip else "ORD-") + str(int(time.time() * 1000)) + "-" + secrets.token_hex(2)
            status = "verified" if server_vip else "pending"
            final_utr = "VIP-FREE-PASS" if server_vip else utr
            final_amount_display = "FREE" if server_vip else amount_display
            credited = 1 if (server_vip and bot_credits > 0) else 0

            cur.execute(
                """
                INSERT INTO orders (
                    id, client_id, user_email, title, target_id, server_label, bots_count, qty,
                    utr, amount_display, amount_inr, credit_cost, status, is_access_pass,
                    bot_credits, credited, created_at, verified_at
                ) VALUES (?, ?, ?, ?, '', ?, 0, ?, ?, ?, ?, 0, ?, ?, ?, ?, ?, ?)
                """,
                (
                    order_id,
                    u_row["email"],
                    u_row["email"],
                    title,
                    server_label,
                    qty,
                    final_utr,
                    final_amount_display,
                    0 if server_vip else amount_inr,
                    status,
                    1 if is_access_pass else 0,
                    bot_credits,
                    credited,
                    now,
                    now if server_vip else "",
                ),
            )
            if credited:
                cur.execute(
                    "UPDATE users SET credits = credits + ?, updated_at = ? WHERE email = ?",
                    (bot_credits, now, u_row["email"]),
                )
            CONN.commit()
            o_row = cur.execute("SELECT * FROM orders WHERE id = ?", (order_id,)).fetchone()
            u_row = cur.execute("SELECT * FROM users WHERE email = ?", (u_row["email"],)).fetchone()
            stats = compute_stats(cur)

        order_json = serialize_order(o_row)
        send_admin_background_alert(order_json, s_row, stats)

        self.send_json(
            HTTPStatus.OK,
            {
                "ok": True,
                "verified": server_vip,
                "order": order_json,
                "user": serialize_user(u_row),
                "reason": "" if server_vip else "Hamari team jaldi hi aapke guild mei bot add kr degi. Kripya apne guild ko default setting mei rakhe.",
            },
        )

    def _handle_spend_credits(self, body: dict) -> None:
        title = str(body.get("title", "")).strip()[:80]
        target_id = str(body.get("targetId", "")).strip()[:40]
        server_label = str(body.get("serverLabel", "India")).strip()[:30] or "India"
        bots_count = int(body.get("botsCount") or 0)

        if not title or not target_id:
            self.send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": "Kripya apna Target Guild ID enter karein."})
            return

        if bots_count not in ALLOWED_BOT_COUNTS:
            self.send_json(
                HTTPStatus.BAD_REQUEST,
                {"ok": False, "error": "Ek baar mein sirf 4, 8, 12, 16, 20, ya max 24 Bots add kar sakte hain. Zyada ke liye dubara add karein."},
            )
            return

        with DB_LOCK:
            cur = CONN.cursor()
            u_row = self.get_authenticated_user(cur)
            if u_row is None:
                self.send_json(HTTPStatus.UNAUTHORIZED, {"ok": False, "error": "Pehle Gmail OTP se login karein."})
                return
            s_row = cur.execute("SELECT * FROM settings WHERE id = 1").fetchone()
            server_vip = bool(s_row["vip_mode"])
            gate_on = bool(s_row["access_gate_enabled"])
            has_access = bool(u_row["has_website_access"])

            if not server_vip and gate_on and not has_access:
                self.send_json(HTTPStatus.FORBIDDEN, {"ok": False, "code": "ACCESS_REQUIRED", "error": "One-time website access unlock required first."})
                return

            cost = 0 if server_vip else bots_count * int(s_row["rate_per_bot_inr"])
            now = utc_now_iso()
            if cost > 0:
                cur.execute(
                    "UPDATE users SET credits = credits - ?, updated_at = ? WHERE email = ? AND credits >= ?",
                    (cost, now, u_row["email"], cost),
                )
                if cur.rowcount != 1:
                    self.send_json(
                        HTTPStatus.PAYMENT_REQUIRED,
                        {
                            "ok": False,
                            "code": "INSUFFICIENT_CREDITS",
                            "neededCredits": cost,
                            "currentCredits": int(u_row["credits"]),
                            "error": f"Credits kam hain ({int(u_row['credits'])}/{cost} Credits). Pehle aur Credits add karein.",
                        },
                    )
                    return

            order_id = ("VIP-" if server_vip else "BOT-") + str(int(time.time() * 1000)) + "-" + secrets.token_hex(2)
            status = "verified" if server_vip else "pending"
            amount_display = "FREE" if server_vip else f"{cost} Credits (₹{cost})"
            utr_ref = "VIP-FREE-PASS" if server_vip else f"CR-{cost}"

            cur.execute(
                """
                INSERT INTO orders (
                    id, client_id, user_email, title, target_id, server_label, bots_count, qty,
                    utr, amount_display, amount_inr, credit_cost, status, is_access_pass,
                    bot_credits, credited, created_at, verified_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, 1, ?, ?, 0, ?, ?, 0, 0, 1, ?, ?)
                """,
                (
                    order_id,
                    u_row["email"],
                    u_row["email"],
                    title,
                    target_id,
                    server_label,
                    bots_count,
                    utr_ref,
                    amount_display,
                    cost,
                    status,
                    now,
                    now if server_vip else "",
                ),
            )
            CONN.commit()
            o_row = cur.execute("SELECT * FROM orders WHERE id = ?", (order_id,)).fetchone()
            u_row = cur.execute("SELECT * FROM users WHERE email = ?", (u_row["email"],)).fetchone()
            stats = compute_stats(cur)

        order_json = serialize_order(o_row)
        send_admin_background_alert(order_json, s_row, stats)

        self.send_json(
            HTTPStatus.OK,
            {
                "ok": True,
                "order": order_json,
                "user": serialize_user(u_row),
                "message": "Hamari team jaldi hi aapke guild mei bot add kr degi. Kripya apne guild ko default setting mei rakhe.",
            },
        )

    def _handle_admin_verify(self, body: dict, approved: bool) -> None:
        order_id = str(body.get("orderId", "")).strip()
        if not order_id:
            self.send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": "orderId required"})
            return

        email_job: tuple[sqlite3.Row, str, str, str, str] | None = None
        with DB_LOCK:
            cur = CONN.cursor()
            s_row = cur.execute("SELECT * FROM settings WHERE id = 1").fetchone()
            ord_row = cur.execute("SELECT * FROM orders WHERE id = ?", (order_id,)).fetchone()
            if ord_row is None:
                self.send_json(HTTPStatus.NOT_FOUND, {"ok": False, "error": "Order not found"})
                return

            user_email = normalize_email(ord_row["user_email"] or ord_row["client_id"])
            now = utc_now_iso()
            is_bot_order = bool(ord_row["target_id"])

            if approved:
                cur.execute("UPDATE orders SET status = 'verified', verified_at = ? WHERE id = ?", (now, order_id))
                if is_valid_email(user_email):
                    u_row = ensure_user(cur, user_email, "", s_row["admin_email"])
                    if not is_bot_order:
                        cur.execute("UPDATE users SET is_verified = 1, updated_at = ? WHERE email = ?", (now, user_email))
                    if ord_row["is_access_pass"]:
                        cur.execute("UPDATE users SET has_website_access = 1, is_verified = 1, updated_at = ? WHERE email = ?", (now, user_email))
                    if not ord_row["credited"] and int(ord_row["bot_credits"]) > 0:
                        cur.execute(
                            "UPDATE users SET credits = credits + ?, is_verified = 1, updated_at = ? WHERE email = ?",
                            (int(ord_row["bot_credits"]), now, user_email),
                        )
                        cur.execute("UPDATE orders SET credited = 1 WHERE id = ?", (order_id,))
                    u_after = cur.execute("SELECT * FROM users WHERE email = ?", (user_email,)).fetchone()
                    if is_bot_order:
                        subj = f"FFGLORY — Aapka Order Confirm Ho Gaya Hai (#{ord_row['target_id']})"
                        txt = (
                            f"Namaste,\n\nAapka {ord_row['title']} order confirm & complete ho gaya hai!\n"
                            f"Guild ID: {ord_row['target_id']}\n"
                            f"Bots Count: {ord_row['bots_count']}\n"
                            f"Remaining Wallet Credits: {u_after['credits']} Credits\n\n"
                            f"Hamari team jaldi hi aapke guild mei bot add kr degi. Kripya apne guild ko default setting mei rakhe."
                        )
                        email_job = (s_row, user_email, subj, txt, "")
                    else:
                        subj = "FFGLORY — Aap Verify Ho Chuke Hain ✓"
                        txt = (
                            f"Namaste,\n\nAapka payment ({ord_row['title']} | UTR: {ord_row['utr']}) verify ho chuka hai aur aapka account ab Verified hai!\n"
                            f"Wallet Balance: {u_after['credits']} Credits\n"
                            f"Website Access: {'Unlocked' if u_after['has_website_access'] else 'Pending'}\n\n"
                            f"Ab aap dashboard par Guild ID daal kar bots add kar sakte hain."
                        )
                        email_job = (s_row, user_email, subj, txt, "")
            else:
                was_pending = ord_row["status"] == "pending"
                cur.execute("UPDATE orders SET status = 'rejected', verified_at = ? WHERE id = ?", (now, order_id))
                refund_cr = int(ord_row["credit_cost"] or 0)
                if was_pending and is_bot_order and refund_cr > 0 and is_valid_email(user_email):
                    cur.execute(
                        "UPDATE users SET credits = credits + ?, updated_at = ? WHERE email = ?",
                        (refund_cr, now, user_email),
                    )
            CONN.commit()
            updated = cur.execute("SELECT * FROM orders WHERE id = ?", (order_id,)).fetchone()

        if email_job is not None:
            send_email_async(*email_job)

        self.send_json(HTTPStatus.OK, {"ok": True, "order": serialize_order(updated)})

    def _handle_admin_manage_user(self, body: dict) -> None:
        email = normalize_email(str(body.get("email", "")))
        if not is_valid_email(email):
            self.send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": "Valid user Gmail enter karein."})
            return

        delta = int(body.get("deltaCredits") or 0)
        set_verified = body.get("setVerified")
        unlock_access = body.get("unlockAccess")
        send_verify_mail = False

        with DB_LOCK:
            cur = CONN.cursor()
            s_row = cur.execute("SELECT * FROM settings WHERE id = 1").fetchone()
            u_row = cur.execute("SELECT * FROM users WHERE email = ?", (email,)).fetchone()
            if u_row is None:
                if body.get("createIfMissing", True):
                    u_row = ensure_user(cur, email, "", s_row["admin_email"])
                else:
                    self.send_json(HTTPStatus.NOT_FOUND, {"ok": False, "error": "Yeh Gmail user list mein nahi mila."})
                    return

            now = utc_now_iso()
            next_credits = max(0, int(u_row["credits"]) + delta)
            next_verified = int(bool(set_verified)) if set_verified is not None else int(u_row["is_verified"])
            next_access = int(bool(unlock_access)) if unlock_access is not None else int(u_row["has_website_access"])
            if next_verified == 1 and int(u_row["is_verified"]) == 0:
                send_verify_mail = True

            cur.execute(
                "UPDATE users SET credits = ?, is_verified = ?, has_website_access = ?, updated_at = ? WHERE email = ?",
                (next_credits, next_verified, next_access, now, email),
            )
            CONN.commit()
            u_after = cur.execute("SELECT * FROM users WHERE email = ?", (email,)).fetchone()

        if send_verify_mail:
            send_email_async(
                s_row,
                email,
                "FFGLORY — Aap Verify Ho Chuke Hain ✓",
                f"Namaste,\n\nAdmin ne aapka FFGLORY account verify kar diya hai!\nWallet Balance: {u_after['credits']} Credits\nWebsite Access: {'Unlocked' if u_after['has_website_access'] else 'Ready'}",
            )

        self.send_json(HTTPStatus.OK, {"ok": True, "user": serialize_user(u_after)})

    def _handle_admin_settings(self, body: dict) -> None:
        with DB_LOCK:
            cur = CONN.cursor()
            s_row = cur.execute("SELECT * FROM settings WHERE id = 1").fetchone()
            rate = max(1, int(body.get("ratePerBotInr") or s_row["rate_per_bot_inr"]))
            access_fee = max(0, int(body.get("accessFeeInr") if body.get("accessFeeInr") is not None else s_row["access_fee_inr"]))
            gate_on = 1 if body.get("accessGateEnabled", bool(s_row["access_gate_enabled"])) else 0
            vip_mode = 1 if body.get("vipMode", bool(s_row["vip_mode"])) else 0
            support_email = normalize_email(str(body.get("supportEmail", s_row["support_email"]))) or DEFAULT_ADMIN_EMAIL
            admin_email = normalize_email(str(body.get("adminEmail", s_row["admin_email"]))) or support_email
            custom_qr = str(body.get("customQrDataUrl", s_row["custom_qr_data_url"]))
            new_pin = str(body.get("newAdminPin", "")).strip()
            admin_pin = new_pin if len(new_pin) >= 4 else s_row["admin_pin"]

            raw_ntfy = body.get("ntfyTopic")
            ntfy_topic = re.sub(r"[^A-Za-z0-9_-]", "", str(raw_ntfy).strip())[:64] if raw_ntfy is not None else s_row["ntfy_topic"]

            raw_tg_token = body.get("telegramBotToken")
            tg_token = str(raw_tg_token).strip()[:80] if raw_tg_token is not None else s_row["telegram_bot_token"]

            raw_tg_chat = body.get("telegramChatId")
            tg_chat = str(raw_tg_chat).strip()[:64] if raw_tg_chat is not None else s_row["telegram_chat_id"]

            raw_gas = body.get("gmailWebhookUrl")
            gas_url = normalize_gas_url(str(raw_gas)[:300]) if raw_gas is not None else s_row["gmail_webhook_url"]

            raw_brevo = body.get("brevoApiKey")
            brevo_key = str(raw_brevo).strip()[:160] if raw_brevo is not None and str(raw_brevo).strip() else s_row["brevo_api_key"]

            raw_smtp = body.get("gmailAppPassword")
            smtp_pass = str(raw_smtp).strip()[:64] if raw_smtp is not None and str(raw_smtp).strip() else s_row["gmail_app_password"]

            cur.execute(
                """
                UPDATE settings
                SET rate_per_bot_inr = ?, access_fee_inr = ?, access_gate_enabled = ?,
                    vip_mode = ?, support_email = ?, custom_qr_data_url = ?, admin_pin = ?,
                    ntfy_topic = ?, telegram_bot_token = ?, telegram_chat_id = ?,
                    gmail_webhook_url = ?, brevo_api_key = ?, gmail_app_password = ?, admin_email = ?
                WHERE id = 1
                """,
                (
                    rate,
                    access_fee,
                    gate_on,
                    vip_mode,
                    support_email,
                    custom_qr,
                    admin_pin,
                    ntfy_topic,
                    tg_token,
                    tg_chat,
                    gas_url,
                    brevo_key,
                    smtp_pass,
                    admin_email,
                ),
            )
            CONN.commit()
            new_s_row = cur.execute("SELECT * FROM settings WHERE id = 1").fetchone()

        self.send_json(HTTPStatus.OK, {"ok": True, "settings": serialize_admin_settings(new_s_row)})

    def _handle_admin_test_email(self, body: dict) -> None:
        with DB_LOCK:
            s_row = dict(CONN.execute("SELECT * FROM settings WHERE id = 1").fetchone())
        if body.get("gmailWebhookUrl"):
            s_row["gmail_webhook_url"] = normalize_gas_url(str(body.get("gmailWebhookUrl"))[:300])
        if body.get("brevoApiKey"):
            s_row["brevo_api_key"] = str(body.get("brevoApiKey")).strip()
        if body.get("gmailAppPassword"):
            s_row["gmail_app_password"] = str(body.get("gmailAppPassword")).strip()
        if body.get("supportEmail"):
            s_row["support_email"] = normalize_email(str(body.get("supportEmail")))

        to_email = normalize_email(str(body.get("toEmail") or s_row["support_email"] or DEFAULT_ADMIN_EMAIL))
        ok, info = send_email_sync(
            s_row,  # type: ignore[arg-type]
            to_email,
            "FFGLORY Test Email — Working ✓",
            f"Namaste,\n\nYeh FFGLORY dashboard ka test email hai (From: {s_row['support_email']}). OTP aur Order Confirmation emails ab ready hain!",
        )
        self.send_json(HTTPStatus.OK if ok else HTTPStatus.BAD_REQUEST, {"ok": ok, "detail": info, "error": "" if ok else info})

    def _handle_admin_telegram_detect(self, body: dict) -> None:
        with DB_LOCK:
            s_row = CONN.execute("SELECT * FROM settings WHERE id = 1").fetchone()
            _, eff_token, _ = effective_alert_config(s_row)
        tg_token = (str(body.get("telegramBotToken", "")).strip() or eff_token).strip()
        if not re.fullmatch(r"\d{5,15}:[A-Za-z0-9_-]{20,64}", tg_token):
            self.send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": "Pehle valid Telegram Bot Token enter karein ya Render Env mein set karein."})
            return

        bot_username = ""
        try:
            with urllib.request.urlopen(f"https://api.telegram.org/bot{tg_token}/getMe", timeout=6) as r:
                me = json.loads(r.read().decode("utf-8"))
                bot_username = (me.get("result") or {}).get("username", "")
        except Exception as e:
            self.send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": f"Telegram Bot Token verify nahi hua: {e}"})
            return

        try:
            with urllib.request.urlopen(f"https://api.telegram.org/bot{tg_token}/getUpdates?limit=20", timeout=6) as r:
                upd = json.loads(r.read().decode("utf-8"))
        except urllib.error.HTTPError as e:
            if e.code == 409:
                hook_url = ""
                try:
                    with urllib.request.urlopen(f"https://api.telegram.org/bot{tg_token}/getWebhookInfo", timeout=6) as wr:
                        wi = json.loads(wr.read().decode("utf-8"))
                        hook_url = (wi.get("result") or {}).get("url", "")
                except Exception:
                    pass
                self.send_json(
                    HTTPStatus.CONFLICT,
                    {
                        "ok": False,
                        "botUsername": bot_username,
                        "webhookUrl": hook_url,
                        "error": f"@{bot_username or 'Bot'} par webhook ({hook_url or 'active'}) laga hai. @userinfobot se Chat ID daalein.",
                    },
                )
                return
            self.send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": f"Telegram error HTTP {e.code}"})
            return
        except Exception as e:
            self.send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": str(e)})
            return

        found_chat = ""
        for item in reversed(upd.get("result") or []):
            msg = item.get("message") or item.get("edited_message") or item.get("my_chat_member") or {}
            chat = msg.get("chat") or {}
            if chat.get("id") is not None:
                found_chat = str(chat["id"])
                break
        if not found_chat:
            self.send_json(
                HTTPStatus.NOT_FOUND,
                {"ok": False, "botUsername": bot_username, "error": f"Pehle Telegram mein @{bot_username} khol kar /start bhejein, phir Detect dabayein."},
            )
            return

        body_tok = str(body.get("telegramBotToken", "")).strip()
        with DB_LOCK:
            if body_tok:
                CONN.execute("UPDATE settings SET telegram_bot_token = ?, telegram_chat_id = ? WHERE id = 1", (body_tok, found_chat))
            else:
                CONN.execute("UPDATE settings SET telegram_chat_id = ? WHERE id = 1", (found_chat,))
            CONN.commit()
        ok_send, send_msg = send_telegram_text(tg_token, found_chat, "✅ FFGLORY Alerts Connected! Naye orders ab seedhe yahan aayenge.")
        self.send_json(HTTPStatus.OK, {"ok": True, "chatId": found_chat, "botUsername": bot_username, "testSent": ok_send, "testDetail": send_msg})

    def _handle_admin_test_alert(self, body: dict) -> None:
        with DB_LOCK:
            s_row = CONN.execute("SELECT * FROM settings WHERE id = 1").fetchone()
            eff_ntfy, eff_token, eff_chat = effective_alert_config(s_row)
        tg_token = (str(body.get("telegramBotToken", "")).strip() or eff_token).strip()
        tg_chat = (str(body.get("telegramChatId", "")).strip() or eff_chat).strip()
        ntfy_topic = (str(body.get("ntfyTopic", "")).strip() or eff_ntfy).strip()

        results = []
        any_ok = False
        if tg_token or tg_chat:
            ok_tg, tg_info = send_telegram_text(tg_token, tg_chat, "🔔 FFGLORY Test Alert\nTelegram phone notification working!")
            if ok_tg:
                any_ok = True
                results.append("Telegram: Sent ✓")
            else:
                results.append(f"Telegram: {tg_info}")

        if re.fullmatch(r"[A-Za-z0-9_-]{3,64}", ntfy_topic):
            try:
                req = urllib.request.Request(
                    f"https://ntfy.sh/{ntfy_topic}",
                    data="FFGLORY Test Alert — Phone notifications active!".encode("utf-8"),
                    headers={"Title": "FFGLORY Test Alert", "Priority": "high"},
                    method="POST",
                )
                urllib.request.urlopen(req, timeout=6).read()
                any_ok = True
                results.append("ntfy.sh: Sent ✓")
            except Exception as e:
                results.append(f"ntfy.sh: {e}")

        if not results:
            self.send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": "Pehle Telegram Token + Chat ID ya ntfy Topic set karein."})
            return
        status = HTTPStatus.OK if any_ok else HTTPStatus.BAD_REQUEST
        self.send_json(status, {"ok": any_ok, "detail": " | ".join(results), "error": " | ".join(results) if not any_ok else ""})


def run() -> None:
    init_db()
    port = int(os.environ.get("PORT", "8000"))
    server = ThreadingHTTPServer(("0.0.0.0", port), DashboardHandler)
    print(f"FFGLORY server listening on 0.0.0.0:{port} (db: {DB_PATH})")
    server.serve_forever()


if __name__ == "__main__":
    run()
