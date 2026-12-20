"""FFGLORY Render Web Server + SQLite Sync Backend (Zero External Dependencies)."""

from __future__ import annotations

import hmac
import json
import os
import re
import secrets
import sqlite3
import threading
import time
from datetime import datetime, timezone
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse
import urllib.request

BASE_DIR = Path(__file__).resolve().parent
DATA_DIR = Path(os.environ.get("DATA_DIR", str(BASE_DIR / "data"))).resolve()
DATA_DIR.mkdir(parents=True, exist_ok=True)
DB_PATH = DATA_DIR / "ffglory.db"
MAX_BODY_BYTES = 2 * 1024 * 1024
DEFAULT_PIN_ALIASES = {"/9906", "slash9906", "slesh9906"}

DB_LOCK = threading.Lock()
CONN = sqlite3.connect(str(DB_PATH), check_same_thread=False, timeout=15)
CONN.row_factory = sqlite3.Row


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")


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
                telegram_chat_id TEXT NOT NULL DEFAULT ''
            );
            """
        )
        # Safe schema migration for existing DB files
        existing_cols = {r[1] for r in cur.execute("PRAGMA table_info(settings)").fetchall()}
        for col, ddl in [
            ("ntfy_topic", "TEXT NOT NULL DEFAULT ''"),
            ("telegram_bot_token", "TEXT NOT NULL DEFAULT ''"),
            ("telegram_chat_id", "TEXT NOT NULL DEFAULT ''"),
        ]:
            if col not in existing_cols:
                cur.execute(f"ALTER TABLE settings ADD COLUMN {col} {ddl};")
        cur.execute("INSERT OR IGNORE INTO settings (id) VALUES (1);")
        cur.execute(
            """
            CREATE TABLE IF NOT EXISTS clients (
                client_id TEXT PRIMARY KEY,
                username TEXT NOT NULL DEFAULT 'Guild Leader',
                credits INTEGER NOT NULL DEFAULT 0,
                has_website_access INTEGER NOT NULL DEFAULT 0,
                updated_at TEXT NOT NULL
            );
            """
        )
        cur.execute(
            """
            CREATE TABLE IF NOT EXISTS orders (
                id TEXT PRIMARY KEY,
                client_id TEXT NOT NULL,
                title TEXT NOT NULL,
                target_id TEXT NOT NULL DEFAULT '',
                server_label TEXT NOT NULL DEFAULT 'India',
                bots_count INTEGER NOT NULL DEFAULT 0,
                qty INTEGER NOT NULL DEFAULT 1,
                utr TEXT NOT NULL,
                amount_display TEXT NOT NULL,
                amount_inr INTEGER NOT NULL DEFAULT 0,
                status TEXT NOT NULL DEFAULT 'pending',
                is_access_pass INTEGER NOT NULL DEFAULT 0,
                bot_credits INTEGER NOT NULL DEFAULT 0,
                credited INTEGER NOT NULL DEFAULT 0,
                created_at TEXT NOT NULL,
                verified_at TEXT NOT NULL DEFAULT ''
            );
            """
        )
        cur.execute("CREATE INDEX IF NOT EXISTS idx_orders_client ON orders(client_id);")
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
    base["ntfyTopic"] = row["ntfy_topic"]
    base["telegramBotToken"] = row["telegram_bot_token"]
    base["telegramChatId"] = row["telegram_chat_id"]
    return base


def send_admin_background_alert(order_data: dict, s_row: sqlite3.Row) -> None:
    """Fire optional closed-browser push notifications (ntfy.sh / Telegram) asynchronously."""
    ntfy_topic = (s_row["ntfy_topic"] or "").strip()
    tg_token = (s_row["telegram_bot_token"] or "").strip()
    tg_chat = (s_row["telegram_chat_id"] or "").strip()
    if not ntfy_topic and not (tg_token and tg_chat):
        return

    bots = int(order_data.get("botsCount") or 0)
    target = order_data.get("targetId") or "Website Access"
    msg = (
        f"New Order: {order_data.get('title')}\n"
        f"ID/UID: {target}\n"
        f"Bots: {bots}\n"
        f"Amount: {order_data.get('amountDisplay')}\n"
        f"UTR: {order_data.get('utr')}\n"
        f"Status: {order_data.get('status')}"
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
        if re.fullmatch(r"\d{5,15}:[A-Za-z0-9_-]{20,64}", tg_token) and re.fullmatch(r"-?\d{4,20}", tg_chat):
            try:
                payload = json.dumps({"chat_id": tg_chat, "text": f"🔔 FFGLORY New Order\n\n{msg}"}).encode("utf-8")
                req = urllib.request.Request(
                    f"https://api.telegram.org/bot{tg_token}/sendMessage",
                    data=payload,
                    headers={"Content-Type": "application/json"},
                    method="POST",
                )
                urllib.request.urlopen(req, timeout=6).read()
            except Exception:
                pass

    threading.Thread(target=_dispatch, daemon=True).start()


def serialize_order(row: sqlite3.Row) -> dict:
    return {
        "id": row["id"],
        "clientId": row["client_id"],
        "title": row["title"],
        "targetId": row["target_id"],
        "serverLabel": row["server_label"],
        "botsCount": int(row["bots_count"]),
        "qty": int(row["qty"]),
        "utr": row["utr"],
        "amountDisplay": row["amount_display"],
        "amountInr": int(row["amount_inr"]),
        "status": row["status"],
        "isAccessPass": bool(row["is_access_pass"]),
        "botCredits": int(row["bot_credits"]),
        "credited": bool(row["credited"]),
        "date": row["created_at"],
        "verifiedAt": row["verified_at"],
    }


def ensure_client(cur: sqlite3.Cursor, client_id: str) -> sqlite3.Row:
    row = cur.execute("SELECT * FROM clients WHERE client_id = ?", (client_id,)).fetchone()
    if row is None:
        now = utc_now_iso()
        cur.execute(
            "INSERT INTO clients (client_id, username, credits, has_website_access, updated_at) VALUES (?, 'Guild Leader', 0, 0, ?)",
            (client_id, now),
        )
        row = cur.execute("SELECT * FROM clients WHERE client_id = ?", (client_id,)).fetchone()
    return row


def is_valid_client_id(cid: str) -> bool:
    return bool(re.fullmatch(r"[A-Za-z0-9_-]{6,64}", cid or ""))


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


class DashboardHandler(BaseHTTPRequestHandler):
    server_version = "FFGloryHTTP/1.0"

    def log_message(self, format: str, *args) -> None:
        # Keep Render logs clean and single-line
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
            qs = parse_qs(parsed.query)
            client_id = (qs.get("clientId") or [""])[0].strip()
            if not is_valid_client_id(client_id):
                self.send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": "Valid clientId required"})
                return
            with DB_LOCK:
                cur = CONN.cursor()
                s_row = cur.execute("SELECT * FROM settings WHERE id = 1").fetchone()
                c_row = ensure_client(cur, client_id)
                o_rows = cur.execute(
                    "SELECT * FROM orders WHERE client_id = ? ORDER BY rowid DESC LIMIT 100",
                    (client_id,),
                ).fetchall()
                CONN.commit()
            self.send_json(
                HTTPStatus.OK,
                {
                    "ok": True,
                    "settings": serialize_settings(s_row),
                    "client": {
                        "clientId": c_row["client_id"],
                        "username": c_row["username"],
                        "credits": int(c_row["credits"]),
                        "hasWebsiteAccess": bool(c_row["has_website_access"]),
                    },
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
                o_rows = cur.execute("SELECT * FROM orders ORDER BY rowid DESC LIMIT 250").fetchall()
            self.send_json(
                HTTPStatus.OK,
                {
                    "ok": True,
                    "settings": serialize_admin_settings(s_row),
                    "orders": [serialize_order(r) for r in o_rows],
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

        if path == "/api/client/profile":
            client_id = str(body.get("clientId", "")).strip()
            username = str(body.get("username", "Guild Leader")).strip()[:40] or "Guild Leader"
            if not is_valid_client_id(client_id):
                self.send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": "Valid clientId required"})
                return
            with DB_LOCK:
                cur = CONN.cursor()
                ensure_client(cur, client_id)
                cur.execute(
                    "UPDATE clients SET username = ?, updated_at = ? WHERE client_id = ?",
                    (username, utc_now_iso(), client_id),
                )
                CONN.commit()
            self.send_json(HTTPStatus.OK, {"ok": True, "username": username})
            return

        if path == "/api/orders":
            self._handle_create_order(body)
            return

        if path == "/api/admin/login":
            pin = str(body.get("pin", ""))
            with DB_LOCK:
                cur = CONN.cursor()
                s_row = cur.execute("SELECT admin_pin FROM settings WHERE id = 1").fetchone()
                valid = is_admin_pin_valid(pin, s_row["admin_pin"])
                if not valid:
                    self.send_json(HTTPStatus.UNAUTHORIZED, {"ok": False, "error": "Incorrect Admin Password"})
                    return
                token = secrets.token_urlsafe(32)
                cur.execute("INSERT INTO admin_sessions (token, created_at) VALUES (?, ?)", (token, utc_now_iso()))
                CONN.commit()
            self.send_json(HTTPStatus.OK, {"ok": True, "token": token})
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

        if path == "/api/admin/settings":
            self._handle_admin_settings(body)
            return

        self.send_json(HTTPStatus.NOT_FOUND, {"ok": False, "error": "Not found"})

    def _handle_create_order(self, body: dict) -> None:
        client_id = str(body.get("clientId", "")).strip()
        if not is_valid_client_id(client_id):
            self.send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": "Invalid clientId"})
            return

        title = str(body.get("title", "")).strip()[:80]
        target_id = str(body.get("targetId", "")).strip()[:40]
        server_label = str(body.get("serverLabel", "India")).strip()[:30] or "India"
        bots_count = max(0, min(5000, int(body.get("botsCount") or 0)))
        qty = max(1, min(50, int(body.get("qty") or 1)))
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
            s_row = cur.execute("SELECT * FROM settings WHERE id = 1").fetchone()
            c_row = ensure_client(cur, client_id)
            server_vip = bool(s_row["vip_mode"])

            if not server_vip:
                if not is_access_pass and not target_id:
                    self.send_json(
                        HTTPStatus.BAD_REQUEST,
                        {"ok": False, "reason": "Kripya apna Target Guild ID ya Player UID zaroor enter karein."},
                    )
                    return
                if not is_valid_utr(utr):
                    self.send_json(
                        HTTPStatus.BAD_REQUEST,
                        {
                            "ok": False,
                            "reason": "Submitted UTR invalid hai (12-digit valid UPI UTR zaroori hai). Payment verify nahi hua.",
                        },
                    )
                    return
                dup = cur.execute(
                    "SELECT id FROM orders WHERE utr = ? AND status IN ('pending', 'verified')",
                    (utr,),
                ).fetchone()
                if dup is not None:
                    self.send_json(
                        HTTPStatus.CONFLICT,
                        {
                            "ok": False,
                            "reason": "Yeh UTR pehle se submit ho chuka hai. Kripya apna naya transaction UTR check karein.",
                        },
                    )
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
                    id, client_id, title, target_id, server_label, bots_count, qty,
                    utr, amount_display, amount_inr, status, is_access_pass,
                    bot_credits, credited, created_at, verified_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    order_id,
                    client_id,
                    title,
                    target_id,
                    server_label,
                    bots_count,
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
                    "UPDATE clients SET credits = credits + ?, updated_at = ? WHERE client_id = ?",
                    (bot_credits, now, client_id),
                )
            CONN.commit()
            o_row = cur.execute("SELECT * FROM orders WHERE id = ?", (order_id,)).fetchone()
            c_row = cur.execute("SELECT * FROM clients WHERE client_id = ?", (client_id,)).fetchone()

        order_json = serialize_order(o_row)
        send_admin_background_alert(order_json, s_row)

        self.send_json(
            HTTPStatus.OK,
            {
                "ok": True,
                "verified": server_vip,
                "order": order_json,
                "client": {
                    "clientId": c_row["client_id"],
                    "credits": int(c_row["credits"]),
                    "hasWebsiteAccess": bool(c_row["has_website_access"]),
                },
                "reason": ""
                if server_vip
                else "Aapka order Guild ID / UTR ke sath Admin Panel mein bhej diya gaya hai (Pending Verification). Admin verify karte hi aapke phone par update ho jayega.",
            },
        )

    def _handle_admin_verify(self, body: dict, approved: bool) -> None:
        order_id = str(body.get("orderId", "")).strip()
        if not order_id:
            self.send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": "orderId required"})
            return
        with DB_LOCK:
            cur = CONN.cursor()
            ord_row = cur.execute("SELECT * FROM orders WHERE id = ?", (order_id,)).fetchone()
            if ord_row is None:
                self.send_json(HTTPStatus.NOT_FOUND, {"ok": False, "error": "Order not found"})
                return
            now = utc_now_iso()
            if approved:
                cur.execute("UPDATE orders SET status = 'verified', verified_at = ? WHERE id = ?", (now, order_id))
                cid = ord_row["client_id"]
                ensure_client(cur, cid)
                if ord_row["is_access_pass"]:
                    cur.execute(
                        "UPDATE clients SET has_website_access = 1, updated_at = ? WHERE client_id = ?",
                        (now, cid),
                    )
                if not ord_row["credited"] and int(ord_row["bot_credits"]) > 0:
                    cur.execute(
                        "UPDATE clients SET credits = credits + ?, updated_at = ? WHERE client_id = ?",
                        (int(ord_row["bot_credits"]), now, cid),
                    )
                    cur.execute("UPDATE orders SET credited = 1 WHERE id = ?", (order_id,))
            else:
                cur.execute("UPDATE orders SET status = 'rejected', verified_at = ? WHERE id = ?", (now, order_id))
            CONN.commit()
            updated = cur.execute("SELECT * FROM orders WHERE id = ?", (order_id,)).fetchone()

        self.send_json(HTTPStatus.OK, {"ok": True, "order": serialize_order(updated)})

    def _handle_admin_settings(self, body: dict) -> None:
        with DB_LOCK:
            cur = CONN.cursor()
            s_row = cur.execute("SELECT * FROM settings WHERE id = 1").fetchone()
            rate = max(1, int(body.get("ratePerBotInr") or s_row["rate_per_bot_inr"]))
            access_fee = max(0, int(body.get("accessFeeInr") if body.get("accessFeeInr") is not None else s_row["access_fee_inr"]))
            gate_on = 1 if body.get("accessGateEnabled", bool(s_row["access_gate_enabled"])) else 0
            vip_mode = 1 if body.get("vipMode", bool(s_row["vip_mode"])) else 0
            support_email = str(body.get("supportEmail", s_row["support_email"])).strip() or "snkgamingpl@gmail.com"
            custom_qr = str(body.get("customQrDataUrl", s_row["custom_qr_data_url"]))
            new_pin = str(body.get("newAdminPin", "")).strip()
            admin_pin = new_pin if len(new_pin) >= 4 else s_row["admin_pin"]

            raw_ntfy = body.get("ntfyTopic")
            ntfy_topic = (
                re.sub(r"[^A-Za-z0-9_-]", "", str(raw_ntfy).strip())[:64]
                if raw_ntfy is not None
                else s_row["ntfy_topic"]
            )
            raw_tg_token = body.get("telegramBotToken")
            tg_token = str(raw_tg_token).strip()[:80] if raw_tg_token is not None else s_row["telegram_bot_token"]
            raw_tg_chat = body.get("telegramChatId")
            tg_chat = str(raw_tg_chat).strip()[:24] if raw_tg_chat is not None else s_row["telegram_chat_id"]

            cur.execute(
                """
                UPDATE settings
                SET rate_per_bot_inr = ?, access_fee_inr = ?, access_gate_enabled = ?,
                    vip_mode = ?, support_email = ?, custom_qr_data_url = ?, admin_pin = ?,
                    ntfy_topic = ?, telegram_bot_token = ?, telegram_chat_id = ?
                WHERE id = 1
                """,
                (rate, access_fee, gate_on, vip_mode, support_email, custom_qr, admin_pin, ntfy_topic, tg_token, tg_chat),
            )

            # Optional direct client credit / unlock helper from Admin dock
            target_client = str(body.get("targetClientId", "")).strip()
            if is_valid_client_id(target_client):
                ensure_client(cur, target_client)
                now = utc_now_iso()
                if body.get("unlockClientAccess"):
                    cur.execute(
                        "UPDATE clients SET has_website_access = 1, updated_at = ? WHERE client_id = ?",
                        (now, target_client),
                    )
                add_credits = int(body.get("addClientCredits") or 0)
                if add_credits > 0:
                    cur.execute(
                        "UPDATE clients SET credits = credits + ?, updated_at = ? WHERE client_id = ?",
                        (add_credits, now, target_client),
                    )

            CONN.commit()
            new_s_row = cur.execute("SELECT * FROM settings WHERE id = 1").fetchone()

        self.send_json(HTTPStatus.OK, {"ok": True, "settings": serialize_admin_settings(new_s_row)})


def run() -> None:
    init_db()
    port = int(os.environ.get("PORT", "8000"))
    server = ThreadingHTTPServer(("0.0.0.0", port), DashboardHandler)
    print(f"FFGLORY server listening on 0.0.0.0:{port} (db: {DB_PATH})")
    server.serve_forever()


if __name__ == "__main__":
    run()
