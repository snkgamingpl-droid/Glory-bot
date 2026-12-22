"""FFGLORY Web Server + SQLite Sync, Auth & Email Notification Backend."""

from __future__ import annotations

import base64
import gzip
import hashlib
import hmac
import html as html_lib
import http.client
import json
import os
import re
import secrets
import smtplib
import sqlite3
import ssl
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


def normalize_turso_url(raw: str) -> str:
    val = (raw or "").strip().strip('"').strip("'")
    if not val:
        return ""
    if val.startswith("libsql://"):
        val = "https://" + val[len("libsql://"):]
    val = val.rstrip("/")
    if val.endswith("/v2/pipeline"):
        val = val[: -len("/v2/pipeline")]
    elif val.endswith("/v3/pipeline"):
        val = val[: -len("/v3/pipeline")]
    if val.startswith(("https://", "http://127.0.0.1", "http://localhost")):
        return val.rstrip("/")
    return ""


TURSO_DATABASE_URL = normalize_turso_url(os.environ.get("TURSO_DATABASE_URL", ""))
TURSO_AUTH_TOKEN = (os.environ.get("TURSO_AUTH_TOKEN", "") or "").strip().strip('"').strip("'")
DB_IS_TURSO = bool(TURSO_DATABASE_URL and TURSO_AUTH_TOKEN)


class _TursoRow:
    """sqlite3.Row-compatible mapping and sequence row wrapper for Turso HTTP results."""

    def __init__(self, cols: list[str], values: list) -> None:
        self._cols = tuple(cols)
        self._vals = tuple(values)
        self._map = {col: val for col, val in zip(self._cols, self._vals)}

    def keys(self) -> list[str]:
        return list(self._cols)

    def __getitem__(self, key):
        if isinstance(key, (int, slice)):
            return self._vals[key]
        return self._map[key]

    def __iter__(self):
        return iter(self._vals)

    def __len__(self) -> int:
        return len(self._vals)

    def __contains__(self, key: object) -> bool:
        return key in self._map


def _encode_turso_arg(val) -> dict:
    if val is None:
        return {"type": "null"}
    if isinstance(val, bool):
        return {"type": "integer", "value": "1" if val else "0"}
    if isinstance(val, int):
        return {"type": "integer", "value": str(val)}
    if isinstance(val, float):
        return {"type": "float", "value": val}
    if isinstance(val, (bytes, bytearray, memoryview)):
        return {"type": "blob", "base64": base64.b64encode(bytes(val)).decode("ascii")}
    return {"type": "text", "value": str(val)}


def _decode_turso_cell(cell: dict):
    ctype = (cell or {}).get("type", "null")
    if ctype == "null":
        return None
    if ctype == "integer":
        return int(cell["value"])
    if ctype == "float":
        return float(cell["value"])
    if ctype == "blob":
        return base64.b64decode(cell.get("base64") or "")
    return str(cell.get("value") if cell.get("value") is not None else "")


class _TursoCursor:
    def __init__(self, conn: "_TursoConnection") -> None:
        self._conn = conn
        self._rows: list[_TursoRow] = []
        self._idx = 0
        self.rowcount = -1

    def execute(self, sql: str, params=()) -> "_TursoCursor":
        self._rows, self.rowcount = self._conn._execute_sql(sql, params)
        self._idx = 0
        return self

    def fetchone(self) -> _TursoRow | None:
        if self._idx >= len(self._rows):
            return None
        row = self._rows[self._idx]
        self._idx += 1
        return row

    def fetchall(self) -> list[_TursoRow]:
        rest = self._rows[self._idx :]
        self._idx = len(self._rows)
        return rest


class _TursoConnection:
    """Persistent keep-alive Turso Hrana v2 HTTP client mirroring sqlite3.Connection."""

    def __init__(self, base_url: str, auth_token: str) -> None:
        parsed = urlparse(base_url)
        self._scheme = parsed.scheme
        self._host = parsed.hostname or ""
        self._port = parsed.port or (443 if self._scheme == "https" else 80)
        self._base_path = parsed.path.rstrip("/")
        self._pipeline_path = f"{self._base_path}/v2/pipeline"
        self._auth_header = f"Bearer {auth_token}"
        self._ssl_ctx = ssl.create_default_context() if self._scheme == "https" else None
        self._http_conn: http.client.HTTPConnection | None = None
        self._io_lock = threading.Lock()

    def cursor(self) -> _TursoCursor:
        return _TursoCursor(self)

    def execute(self, sql: str, params=()) -> _TursoCursor:
        return self.cursor().execute(sql, params)

    def commit(self) -> None:
        # Turso /v2/pipeline auto-commits each executed statement cleanly.
        return None

    def _get_http_conn(self) -> http.client.HTTPConnection:
        if self._http_conn is None:
            if self._scheme == "https":
                self._http_conn = http.client.HTTPSConnection(
                    self._host,
                    self._port,
                    timeout=12,
                    context=self._ssl_ctx,
                )
            else:
                self._http_conn = http.client.HTTPConnection(
                    self._host,
                    self._port,
                    timeout=12,
                )
        return self._http_conn

    def _drop_http_conn(self) -> None:
        if self._http_conn is not None:
            try:
                self._http_conn.close()
            except Exception:
                pass
            self._http_conn = None

    def _post_pipeline(self, payload_bytes: bytes) -> dict:
        headers = {
            "Authorization": self._auth_header,
            "Content-Type": "application/json",
            "Connection": "keep-alive",
        }
        with self._io_lock:
            last_exc: Exception | None = None
            for attempt in range(2):
                conn = self._get_http_conn()
                try:
                    conn.request("POST", self._pipeline_path, body=payload_bytes, headers=headers)
                    resp = conn.getresponse()
                    raw = resp.read()
                    if resp.status >= 400:
                        msg = raw.decode("utf-8", errors="ignore")[:300]
                        if resp.status >= 500 and attempt == 0:
                            self._drop_http_conn()
                            continue
                        raise RuntimeError(f"Turso HTTP {resp.status}: {msg}")
                    return json.loads(raw.decode("utf-8"))
                except (http.client.HTTPException, OSError, TimeoutError) as exc:
                    last_exc = exc
                    self._drop_http_conn()
                    if attempt == 0:
                        continue
                    raise RuntimeError(f"Turso connection error: {exc}") from exc
            raise RuntimeError(f"Turso request failed: {last_exc}")

    def _execute_sql(self, sql: str, params=()) -> tuple[list[_TursoRow], int]:
        args = [_encode_turso_arg(p) for p in (params or ())]
        payload = json.dumps({
            "baton": None,
            "requests": [
                {"type": "execute", "stmt": {"sql": sql, "args": args}},
                {"type": "close"},
            ],
        }).encode("utf-8")
        data = self._post_pipeline(payload)
        results = data.get("results") or []
        if not results:
            raise RuntimeError("Turso returned empty pipeline results")
        first = results[0]
        if first.get("type") == "error":
            err_msg = (first.get("error") or {}).get("message") or "Turso SQL error"
            raise RuntimeError(err_msg)
        result = ((first.get("response") or {}).get("result")) or {}
        cols = [str(c.get("name") or "") for c in (result.get("cols") or [])]
        rows = [
            _TursoRow(cols, [_decode_turso_cell(cell) for cell in row])
            for row in (result.get("rows") or [])
        ]
        affected = int(result.get("affected_row_count") or 0)
        return rows, affected

    def execute_batch(self, statements: list[tuple[str, tuple]]) -> list[tuple[list[_TursoRow], int]]:
        if not statements:
            return []
        reqs = [
            {
                "type": "execute",
                "stmt": {"sql": sql, "args": [_encode_turso_arg(p) for p in (params or ())]},
            }
            for sql, params in statements
        ]
        reqs.append({"type": "close"})
        payload = json.dumps({"baton": None, "requests": reqs}).encode("utf-8")
        data = self._post_pipeline(payload)
        results = data.get("results") or []
        if len(results) < len(statements):
            raise RuntimeError("Turso returned incomplete pipeline results")
        out: list[tuple[list[_TursoRow], int]] = []
        for idx in range(len(statements)):
            item = results[idx]
            if item.get("type") == "error":
                err_msg = (item.get("error") or {}).get("message") or "Turso SQL error"
                raise RuntimeError(err_msg)
            result = ((item.get("response") or {}).get("result")) or {}
            cols = [str(c.get("name") or "") for c in (result.get("cols") or [])]
            rows = [
                _TursoRow(cols, [_decode_turso_cell(cell) for cell in row])
                for row in (result.get("rows") or [])
            ]
            affected = int(result.get("affected_row_count") or 0)
            out.append((rows, affected))
        return out


def open_database_connection():
    if DB_IS_TURSO:
        return _TursoConnection(TURSO_DATABASE_URL, TURSO_AUTH_TOKEN)
    conn = sqlite3.connect(str(DB_PATH), check_same_thread=False, timeout=15)
    conn.row_factory = sqlite3.Row
    return conn


DB_LOCK = threading.Lock()
CONN = open_database_connection()


def batch_query(statements: list[tuple[str, tuple]]) -> list[list]:
    """Execute multiple read/DDL statements in 1 round-trip on Turso or sequentially on SQLite."""
    if not statements:
        return []
    if DB_IS_TURSO:
        return [rows for rows, _ in CONN.execute_batch(statements)]
    cur = CONN.cursor()
    out: list[list] = []
    for sql, params in statements:
        cur.execute(sql, params)
        out.append(cur.fetchall() if cur.description else [])
    return out


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")


def normalize_email(raw: str) -> str:
    return (raw or "").strip().lower()[:120]


def normalize_username(raw: str) -> str:
    return re.sub(r"\s+", " ", (raw or "").strip())[:24]


def normalize_username_key(raw: str) -> str:
    return normalize_username(raw).lower()


def is_valid_username(raw: str) -> bool:
    clean = normalize_username(raw)
    if len(clean) < 3 or len(clean) > 24 or "@" in clean:
        return False
    return bool(re.fullmatch(r"[A-Za-z0-9_.\- ]{3,24}", clean)) and sum(ch.isalnum() for ch in clean) >= 2


def hash_password(password: str) -> str:
    salt = secrets.token_bytes(16)
    dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, 120_000)
    return f"pbkdf2_sha256$120000${salt.hex()}${dk.hex()}"


def verify_password(password: str, stored: str) -> bool:
    try:
        algo, iters_s, salt_hex, hash_hex = (stored or "").split("$", 3)
        if algo != "pbkdf2_sha256":
            return False
        dk = hashlib.pbkdf2_hmac(
            "sha256",
            password.encode("utf-8"),
            bytes.fromhex(salt_hex),
            int(iters_s),
        )
        return hmac.compare_digest(dk.hex(), hash_hex)
    except Exception:
        return False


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


# ---------------------------------------------------------------------------
# Pure-Python Stdlib WebAuthn Helpers (CBOR + secp256r1 / ES256 verification)
# ---------------------------------------------------------------------------
_P256_P = 0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF
_P256_A = _P256_P - 3
_P256_B = 0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B
_P256_N = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
_P256_G = (
    0x6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296,
    0x4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5,
)


def _b64u_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def _b64u_decode(val: str) -> bytes:
    clean = (val or "").strip()
    if not clean:
        return b""
    pad = "=" * ((4 - len(clean) % 4) % 4)
    return base64.urlsafe_b64decode(clean + pad)


def _cbor_read_uint(buf: bytes, idx: int, ai: int) -> tuple[int, int]:
    if ai < 24:
        return ai, idx
    if ai == 24:
        return buf[idx], idx + 1
    if ai == 25:
        return int.from_bytes(buf[idx : idx + 2], "big"), idx + 2
    if ai == 26:
        return int.from_bytes(buf[idx : idx + 4], "big"), idx + 4
    if ai == 27:
        return int.from_bytes(buf[idx : idx + 8], "big"), idx + 8
    raise ValueError("Unsupported CBOR integer encoding")


def _cbor_decode_item(buf: bytes, idx: int = 0):
    if idx >= len(buf):
        raise ValueError("Unexpected end of CBOR data")
    head = buf[idx]
    idx += 1
    mt = head >> 5
    ai = head & 0x1F
    if mt == 0:
        return _cbor_read_uint(buf, idx, ai)
    if mt == 1:
        val, idx = _cbor_read_uint(buf, idx, ai)
        return -1 - val, idx
    if mt == 2:
        ln, idx = _cbor_read_uint(buf, idx, ai)
        end = idx + ln
        if end > len(buf):
            raise ValueError("Truncated CBOR bytes")
        return buf[idx:end], end
    if mt == 3:
        ln, idx = _cbor_read_uint(buf, idx, ai)
        end = idx + ln
        if end > len(buf):
            raise ValueError("Truncated CBOR string")
        return buf[idx:end].decode("utf-8", errors="replace"), end
    if mt == 4:
        ln, idx = _cbor_read_uint(buf, idx, ai)
        arr = []
        for _ in range(ln):
            item, idx = _cbor_decode_item(buf, idx)
            arr.append(item)
        return arr, idx
    if mt == 5:
        ln, idx = _cbor_read_uint(buf, idx, ai)
        mp = {}
        for _ in range(ln):
            k, idx = _cbor_decode_item(buf, idx)
            v, idx = _cbor_decode_item(buf, idx)
            mp[k] = v
        return mp, idx
    if mt == 6:
        _, idx = _cbor_read_uint(buf, idx, ai)
        return _cbor_decode_item(buf, idx)
    if mt == 7:
        if ai == 20:
            return False, idx
        if ai == 21:
            return True, idx
        if ai == 22:
            return None, idx
    raise ValueError(f"Unsupported CBOR major type {mt}")


def _p256_on_curve(x: int, y: int) -> bool:
    return (0 < x < _P256_P) and (0 < y < _P256_P) and (
        (y * y - (x * x * x + _P256_A * x + _P256_B)) % _P256_P == 0
    )


def _p256_add(p1: tuple[int, int] | None, p2: tuple[int, int] | None) -> tuple[int, int] | None:
    if p1 is None:
        return p2
    if p2 is None:
        return p1
    x1, y1 = p1
    x2, y2 = p2
    if x1 == x2:
        if (y1 + y2) % _P256_P == 0 or y1 == 0:
            return None
        lam = ((3 * x1 * x1 + _P256_A) * pow(2 * y1, -1, _P256_P)) % _P256_P
    else:
        lam = ((y2 - y1) * pow((x2 - x1) % _P256_P, -1, _P256_P)) % _P256_P
    x3 = (lam * lam - x1 - x2) % _P256_P
    y3 = (lam * (x1 - x3) - y1) % _P256_P
    return x3, y3


def _p256_mul(k: int, pt: tuple[int, int]) -> tuple[int, int] | None:
    res: tuple[int, int] | None = None
    addend: tuple[int, int] | None = pt
    while k > 0:
        if k & 1:
            res = _p256_add(res, addend)
        addend = _p256_add(addend, addend)
        k >>= 1
    return res


def _parse_der_ecdsa_sig(sig: bytes) -> tuple[int, int] | None:
    if not sig or len(sig) < 8 or sig[0] != 0x30:
        return None
    pos = 1
    seq_len = sig[pos]
    pos += 1
    if seq_len & 0x80:
        nbytes = seq_len & 0x7F
        if nbytes == 0 or pos + nbytes > len(sig):
            return None
        seq_len = int.from_bytes(sig[pos : pos + nbytes], "big")
        pos += nbytes
    if pos + seq_len != len(sig):
        return None
    vals = []
    for _ in range(2):
        if pos + 2 > len(sig) or sig[pos] != 0x02:
            return None
        ln = sig[pos + 1]
        pos += 2
        if ln == 0 or pos + ln > len(sig):
            return None
        vals.append(int.from_bytes(sig[pos : pos + ln], "big"))
        pos += ln
    if pos != len(sig):
        return None
    return vals[0], vals[1]


def _p256_verify(x: int, y: int, digest32: bytes, sig_der: bytes) -> bool:
    if len(digest32) != 32 or not _p256_on_curve(x, y):
        return False
    parsed = _parse_der_ecdsa_sig(sig_der)
    if parsed is None:
        return False
    r, s = parsed
    if not (1 <= r < _P256_N and 1 <= s < _P256_N):
        return False
    z = int.from_bytes(digest32, "big")
    w = pow(s, -1, _P256_N)
    u1 = (z * w) % _P256_N
    u2 = (r * w) % _P256_N
    p1 = _p256_mul(u1, _P256_G)
    p2 = _p256_mul(u2, (x, y))
    pt = _p256_add(p1, p2)
    if pt is None:
        return False
    return (pt[0] % _P256_N) == r


_SHA256_DER_PREFIX = bytes.fromhex("3031300d060960864801650304020105000420")


def _rs256_verify(n_int: int, mod_len: int, e_int: int, digest32: bytes, sig_bytes: bytes) -> bool:
    if len(digest32) != 32 or mod_len < 128 or e_int < 3 or len(sig_bytes) != mod_len:
        return False
    m_int = pow(int.from_bytes(sig_bytes, "big"), e_int, n_int)
    em = m_int.to_bytes(mod_len, "big")
    t = _SHA256_DER_PREFIX + digest32
    ps_len = mod_len - len(t) - 3
    if ps_len < 8:
        return False
    expected = b"\x00\x01" + (b"\xff" * ps_len) + b"\x00" + t
    return hmac.compare_digest(em, expected)


def _extract_rp_context(headers) -> tuple[str, str]:
    origin = (headers.get("Origin") or "").strip()
    host_hdr = (headers.get("X-Forwarded-Host") or headers.get("Host") or "").split(",")[0].strip()
    host_only = (urlparse("https://" + host_hdr).hostname or host_hdr.split(":")[0]).lower()
    rp_id = (urlparse(origin).hostname or host_only).lower() if origin else host_only
    return origin, rp_id


def _is_valid_webauthn_origin(origin_str: str, expected_rp_id: str) -> bool:
    if not origin_str or not expected_rp_id:
        return False
    parsed = urlparse(origin_str)
    host = (parsed.hostname or "").lower()
    if host != expected_rp_id:
        return False
    if parsed.scheme == "https":
        return True
    return parsed.scheme == "http" and host in ("localhost", "127.0.0.1")


def _build_webauthn_register_options(email: str, username: str, rp_id: str, challenge_b64: str, cred_ids: list[str], mode: str = "local") -> dict:
    user_handle = _b64u_encode(hashlib.sha256(email.encode("utf-8")).digest()[:16])
    if mode == "compat":
        auth_sel = {
            "residentKey": "preferred",
            "userVerification": "preferred",
        }
    else:
        auth_sel = {
            "authenticatorAttachment": "platform",
            "userVerification": "required",
            "residentKey": "discouraged",
            "requireResidentKey": False,
        }
    return {
        "challenge": challenge_b64,
        "rp": {"name": "FFGLORY Command", "id": rp_id},
        "user": {
            "id": user_handle,
            "name": email,
            "displayName": username or "Admin",
        },
        "pubKeyCredParams": [
            {"type": "public-key", "alg": -7},
            {"type": "public-key", "alg": -257},
        ],
        "authenticatorSelection": auth_sel,
        "excludeCredentials": [
            {"type": "public-key", "id": cid, "transports": ["internal"]}
            for cid in cred_ids
            if cid
        ],
        "timeout": 60000,
        "attestation": "none",
    }


def _build_webauthn_login_options(rp_id: str, challenge_b64: str, cred_ids: list[str]) -> dict:
    return {
        "challenge": challenge_b64,
        "rpId": rp_id,
        "allowCredentials": [
            {"type": "public-key", "id": cid, "transports": ["internal"]}
            for cid in cred_ids
            if cid
        ],
        "userVerification": "required",
        "timeout": 60000,
    }


def _ensure_columns(cur: sqlite3.Cursor, table: str, cols: list[tuple[str, str]]) -> None:
    existing = {r[1] for r in cur.execute(f"PRAGMA table_info({table})").fetchall()}
    for col, ddl in cols:
        if col not in existing:
            cur.execute(f"ALTER TABLE {table} ADD COLUMN {col} {ddl};")


def init_db() -> None:
    with DB_LOCK:
        ddl_statements: list[tuple[str, tuple]] = []
        if not DB_IS_TURSO:
            ddl_statements.append(("PRAGMA journal_mode=WAL;", ()))
            ddl_statements.append(("PRAGMA synchronous=NORMAL;", ()))

        ddl_statements.extend(
            [
                (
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
                    """,
                    (),
                ),
                ("INSERT OR IGNORE INTO settings (id) VALUES (1);", ()),
                (
                    """
                    CREATE TABLE IF NOT EXISTS users (
                        email TEXT PRIMARY KEY,
                        username TEXT NOT NULL DEFAULT 'Guild Leader',
                        username_lower TEXT NOT NULL DEFAULT '',
                        password_hash TEXT NOT NULL DEFAULT '',
                        credits INTEGER NOT NULL DEFAULT 0,
                        has_website_access INTEGER NOT NULL DEFAULT 0,
                        is_verified INTEGER NOT NULL DEFAULT 0,
                        is_admin INTEGER NOT NULL DEFAULT 0,
                        created_at TEXT NOT NULL,
                        updated_at TEXT NOT NULL
                    );
                    """,
                    (),
                ),
                (
                    """
                    CREATE TABLE IF NOT EXISTS otp_codes (
                        email TEXT PRIMARY KEY,
                        code TEXT NOT NULL,
                        expires_at INTEGER NOT NULL,
                        attempts INTEGER NOT NULL DEFAULT 0
                    );
                    """,
                    (),
                ),
                (
                    """
                    CREATE TABLE IF NOT EXISTS user_sessions (
                        token TEXT PRIMARY KEY,
                        email TEXT NOT NULL,
                        created_at TEXT NOT NULL
                    );
                    """,
                    (),
                ),
                (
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
                    """,
                    (),
                ),
                (
                    """
                    CREATE TABLE IF NOT EXISTS admin_sessions (
                        token TEXT PRIMARY KEY,
                        created_at TEXT NOT NULL
                    );
                    """,
                    (),
                ),
                (
                    """
                    CREATE TABLE IF NOT EXISTS admin_webauthn_credentials (
                        cred_id TEXT PRIMARY KEY,
                        email TEXT NOT NULL,
                        pub_x TEXT NOT NULL,
                        pub_y TEXT NOT NULL,
                        sign_count INTEGER NOT NULL DEFAULT 0,
                        created_at TEXT NOT NULL
                    );
                    """,
                    (),
                ),
                (
                    """
                    CREATE TABLE IF NOT EXISTS webauthn_challenges (
                        challenge TEXT PRIMARY KEY,
                        kind TEXT NOT NULL,
                        email TEXT NOT NULL,
                        rp_id TEXT NOT NULL,
                        expires_at INTEGER NOT NULL
                    );
                    """,
                    (),
                ),
            ]
        )
        batch_query(ddl_statements)

        pragma_rows = batch_query(
            [
                ("PRAGMA table_info(settings)", ()),
                ("PRAGMA table_info(users)", ()),
                ("PRAGMA table_info(orders)", ()),
            ]
        )
        mig_specs = [
            (
                "settings",
                {r[1] for r in pragma_rows[0]},
                [
                    ("ntfy_topic", "TEXT NOT NULL DEFAULT ''"),
                    ("telegram_bot_token", "TEXT NOT NULL DEFAULT ''"),
                    ("telegram_chat_id", "TEXT NOT NULL DEFAULT ''"),
                    ("gmail_webhook_url", "TEXT NOT NULL DEFAULT ''"),
                    ("brevo_api_key", "TEXT NOT NULL DEFAULT ''"),
                    ("gmail_app_password", "TEXT NOT NULL DEFAULT ''"),
                    ("admin_email", "TEXT NOT NULL DEFAULT 'snkgamingpl@gmail.com'"),
                ],
            ),
            (
                "users",
                {r[1] for r in pragma_rows[1]},
                [
                    ("username_lower", "TEXT NOT NULL DEFAULT ''"),
                    ("password_hash", "TEXT NOT NULL DEFAULT ''"),
                ],
            ),
            (
                "orders",
                {r[1] for r in pragma_rows[2]},
                [
                    ("user_email", "TEXT NOT NULL DEFAULT ''"),
                    ("credit_cost", "INTEGER NOT NULL DEFAULT 0"),
                ],
            ),
        ]
        post_statements: list[tuple[str, tuple]] = []
        for table, existing_cols, cols in mig_specs:
            for col, ddl in cols:
                if col not in existing_cols:
                    post_statements.append((f"ALTER TABLE {table} ADD COLUMN {col} {ddl};", ()))
        post_statements.extend(
            [
                ("CREATE INDEX IF NOT EXISTS idx_users_username_lower ON users(username_lower);", ()),
                ("CREATE INDEX IF NOT EXISTS idx_orders_email ON orders(user_email);", ()),
                ("CREATE INDEX IF NOT EXISTS idx_orders_utr ON orders(utr);", ()),
            ]
        )
        batch_query(post_statements)
        # Backfill username_lower & deduplicate any legacy empty/colliding usernames before enforcing UNIQUE index
        rows = CONN.execute(
            "SELECT email, username, username_lower, password_hash FROM users ORDER BY CASE WHEN password_hash != '' THEN 0 ELSE 1 END, rowid ASC"
        ).fetchall()
        seen_keys: set[str] = set()
        fix_stmts: list[tuple[str, tuple]] = []
        for r in rows:
            base_name = normalize_username(r["username"]) or normalize_username(str(r["email"]).split("@")[0]) or "user"
            if not is_valid_username(base_name):
                base_name = re.sub(r"[^A-Za-z0-9_.\-]", "", str(r["email"]).split("@")[0])[:24]
                if len(base_name) < 3:
                    base_name = f"user_{abs(hash(r['email'])) % 10000:04d}"
            cand_name = base_name
            cand_key = normalize_username_key(cand_name)
            suffix_num = 2
            while not cand_key or cand_key in seen_keys:
                suffix = f"_{suffix_num}"
                cand_name = f"{base_name[: 24 - len(suffix)]}{suffix}"
                cand_key = normalize_username_key(cand_name)
                suffix_num += 1
            seen_keys.add(cand_key)
            if cand_name != r["username"] or cand_key != (r["username_lower"] or ""):
                fix_stmts.append(
                    ("UPDATE users SET username = ?, username_lower = ? WHERE email = ?", (cand_name, cand_key, r["email"]))
                )
        if fix_stmts:
            batch_query(fix_stmts)
        batch_query(
            [
                ("CREATE UNIQUE INDEX IF NOT EXISTS idx_users_username_lower_unique ON users(username_lower) WHERE username_lower != '';", ()),
            ]
        )
        CONN.commit()


def _clean_env_or_db(val: str) -> str:
    return (val or "").strip().strip('"').strip("'")


def _clean_tg_token(val: str) -> str:
    tok = _clean_env_or_db(val)
    if tok.lower().startswith("bot") and ":" in tok:
        tok = tok[3:]
    return tok


def effective_alert_config(row: sqlite3.Row | dict | None) -> tuple[str, str, str]:
    keys = set(row.keys()) if row is not None and hasattr(row, "keys") else set()
    ntfy_db = row["ntfy_topic"] if "ntfy_topic" in keys else ""
    tok_db = row["telegram_bot_token"] if "telegram_bot_token" in keys else ""
    chat_db = row["telegram_chat_id"] if "telegram_chat_id" in keys else ""
    ntfy_topic = _clean_env_or_db(os.environ.get("NTFY_TOPIC", "") or ntfy_db)
    tg_token = _clean_tg_token(os.environ.get("TELEGRAM_BOT_TOKEN", "") or tok_db)
    tg_chat = _clean_env_or_db(os.environ.get("TELEGRAM_CHAT_ID", "") or chat_db)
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
    raw_gas = os.environ.get("GMAIL_WEBHOOK_URL", "") or row["gmail_webhook_url"]
    return {
        "fromEmail": normalize_email(row["support_email"] or os.environ.get("SUPPORT_EMAIL", DEFAULT_ADMIN_EMAIL)) or DEFAULT_ADMIN_EMAIL,
        "adminEmail": normalize_email(row["admin_email"] or os.environ.get("ADMIN_EMAIL", DEFAULT_ADMIN_EMAIL)) or DEFAULT_ADMIN_EMAIL,
        "gasUrl": normalize_gas_url(_clean_env_or_db(raw_gas)),
        "brevoKey": _clean_env_or_db(os.environ.get("BREVO_API_KEY", "") or row["brevo_api_key"]),
        "smtpPass": _clean_env_or_db(os.environ.get("GMAIL_APP_PASSWORD", "") or row["gmail_app_password"]),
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
    has_tg_chat = bool(_parse_chat_ids(tg_chat))
    base["telegramEnvConfigured"] = bool(
        _clean_env_or_db(os.environ.get("TELEGRAM_BOT_TOKEN", ""))
        and _parse_chat_ids(_clean_env_or_db(os.environ.get("TELEGRAM_CHAT_ID", "")))
    )
    base["hasTelegramToken"] = bool(tg_token)
    base["hasTelegramChatId"] = has_tg_chat
    base["telegramConfigured"] = bool(tg_token and has_tg_chat)
    base["gmailWebhookConfigured"] = bool(ec["gasUrl"])
    base["brevoConfigured"] = bool(ec["brevoKey"])
    base["smtpConfigured"] = bool(ec["smtpPass"])
    base["emailConfigured"] = bool(ec["gasUrl"] or ec["brevoKey"] or ec["smtpPass"])
    base["adminEmail"] = ec["adminEmail"]
    base["dbBackend"] = "turso" if DB_IS_TURSO else "local-sqlite"
    base["dbPersistent"] = DB_IS_TURSO
    return base


def serialize_user(row: sqlite3.Row) -> dict:
    return {
        "email": row["email"],
        "username": row["username"],
        "hasPassword": bool(row["password_hash"]) if "password_hash" in row.keys() else False,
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


def is_username_taken(cur: sqlite3.Cursor, raw_username: str, exclude_email: str = "") -> bool:
    key = normalize_username_key(raw_username)
    if not key:
        return False
    excl = normalize_email(exclude_email)
    row = cur.execute(
        "SELECT email FROM users WHERE (username_lower = ? OR LOWER(TRIM(username)) = ?) AND LOWER(TRIM(email)) != ? LIMIT 1",
        (key, key, excl),
    ).fetchone()
    return row is not None


def pick_unique_username(cur: sqlite3.Cursor, raw_candidate: str, fallback_email: str = "", exclude_email: str = "") -> tuple[str, str]:
    base = normalize_username(raw_candidate)
    if not is_valid_username(base):
        prefix = re.sub(r"[^A-Za-z0-9_.\-]", "", (fallback_email or "").split("@")[0])[:20]
        base = prefix if len(prefix) >= 3 else "user_ff"
    cand = base
    n = 2
    while is_username_taken(cur, cand, exclude_email=exclude_email):
        sfx = f"_{n}"
        cand = f"{base[: 24 - len(sfx)]}{sfx}"
        n += 1
    return cand, normalize_username_key(cand)


def ensure_user(cur: sqlite3.Cursor, email: str, username: str = "", admin_email: str = DEFAULT_ADMIN_EMAIL) -> sqlite3.Row:
    norm = normalize_email(email)
    row = cur.execute("SELECT * FROM users WHERE LOWER(TRIM(email)) = ?", (norm,)).fetchone()
    if row is None:
        now = utc_now_iso()
        clean_name, uname_key = pick_unique_username(cur, username, fallback_email=norm, exclude_email=norm)
        is_adm = 1 if norm in {normalize_email(admin_email), DEFAULT_ADMIN_EMAIL} else 0
        cur.execute(
            """
            INSERT INTO users (email, username, username_lower, password_hash, credits, has_website_access, is_verified, is_admin, created_at, updated_at)
            VALUES (?, ?, ?, '', 0, ?, ?, ?, ?, ?)
            """,
            (norm, clean_name, uname_key, is_adm, is_adm, is_adm, now, now),
        )
        row = cur.execute("SELECT * FROM users WHERE email = ?", (norm,)).fetchone()
    elif username and username.strip():
        cand = normalize_username(username)
        if is_valid_username(cand) and cand != row["username"] and not is_username_taken(cur, cand, exclude_email=norm):
            uname_key = normalize_username_key(cand)
            cur.execute(
                "UPDATE users SET username = ?, username_lower = ?, updated_at = ? WHERE email = ?",
                (cand, uname_key, utc_now_iso(), norm),
            )
            row = cur.execute("SELECT * FROM users WHERE email = ?", (norm,)).fetchone()
    return row


def find_user_by_identifier(cur: sqlite3.Cursor, identifier: str) -> sqlite3.Row | None:
    raw = (identifier or "").strip()
    if not raw:
        return None
    if "@" in raw:
        return cur.execute("SELECT * FROM users WHERE LOWER(TRIM(email)) = ? LIMIT 1", (normalize_email(raw),)).fetchone()
    key = normalize_username_key(raw)
    return cur.execute(
        """
        SELECT * FROM users
        WHERE username_lower = ? OR LOWER(TRIM(username)) = ?
        ORDER BY CASE WHEN password_hash != '' THEN 0 ELSE 1 END, rowid ASC
        LIMIT 1
        """,
        (key, key),
    ).fetchone()


def build_clean_email_html(title: str, intro: str, highlight_label: str, highlight_value: str, footer: str) -> str:
    return (
        "<div style='font-family:-apple-system,BlinkMacSystemFont,Segoe UI,Roboto,sans-serif;max-width:520px;margin:0 auto;"
        "padding:24px;background:#ffffff;color:#111827;border:1px solid #e5e7eb;border-radius:12px;'>"
        f"<h2 style='margin:0 0 10px;font-size:18px;color:#0f172a;'>{title}</h2>"
        f"<p style='margin:0 0 16px;font-size:14px;line-height:1.55;color:#334155;'>{intro}</p>"
        "<div style='padding:14px 16px;background:#f8fafc;border:1px solid #cbd5e1;border-radius:10px;margin:0 0 16px;'>"
        f"<div style='font-size:11px;text-transform:uppercase;letter-spacing:0.05em;color:#64748b;'>{highlight_label}</div>"
        f"<div style='font-size:22px;font-weight:700;color:#0f172a;margin-top:4px;'>{highlight_value}</div>"
        "</div>"
        f"<p style='margin:0;font-size:12px;line-height:1.5;color:#64748b;'>{footer}</p>"
        "</div>"
    )


def send_email_sync(s_row: sqlite3.Row, to_email: str, subject: str, text_body: str, html_body: str = "") -> tuple[bool, str]:
    """Send email over HTTPS (Google Apps Script / Brevo) or Gmail SMTP fallback."""
    ec = effective_email_config(s_row)
    to_clean = normalize_email(to_email)
    if not is_valid_email(to_clean):
        return False, "Valid recipient Gmail required"

    errors: list[str] = []
    gas_url = ec["gasUrl"]
    if gas_url.startswith("https://") or gas_url.startswith("http://127.0.0.1") or gas_url.startswith("http://localhost"):
        if gas_url.rstrip("/").endswith("/dev"):
            errors.append("Apps Script: Use the Web App /exec URL (Deploy -> Manage Deployments), not /dev")
        else:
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
                        errors.append("Apps Script rejected by Google login: re-deploy with Who has access = Anyone")
                    elif 200 <= resp.status < 300:
                        try:
                            parsed = json.loads(raw)
                            if isinstance(parsed, dict) and parsed.get("ok") is False:
                                errors.append(str(parsed.get("error") or "Apps Script returned ok=false"))
                            else:
                                return True, "Sent via Google Apps Script"
                        except Exception:
                            return True, "Sent via Google Apps Script"
            except Exception as e:
                errors.append(f"Apps Script error: {e}")

    brevo_key = ec["brevoKey"].strip().strip('"').strip("'")
    if brevo_key:
        if brevo_key.startswith("xsmtpsib-"):
            errors.append(
                "Brevo HTTP 401: You entered an SMTP key ('xsmtpsib-...'). Copy the REST API key ('xkeysib-...') from Brevo -> SMTP & API -> 'API Keys' tab and set it in Env 'BREVO_API_KEY'."
            )
        else:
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
                headers={
                    "api-key": brevo_key,
                    "accept": "application/json",
                    "Content-Type": "application/json",
                },
                method="POST",
            )
            try:
                with urllib.request.urlopen(req, timeout=10) as resp:
                    if 200 <= resp.status < 300:
                        return True, "Sent via Brevo API"
            except urllib.error.HTTPError as e:
                raw_err = e.read().decode("utf-8", errors="ignore")
                detail = ""
                try:
                    jerr = json.loads(raw_err)
                    detail = str(jerr.get("message") or jerr.get("code") or "").strip()
                except Exception:
                    detail = raw_err[:120].strip()
                if e.code == 401:
                    if "ip" in detail.lower():
                        errors.append(f"Brevo HTTP 401 ({detail}): Turn OFF Authorized IPs in Brevo -> Security -> Authorized IPs.")
                    else:
                        errors.append(
                            f"Brevo HTTP 401 ({detail or 'Unauthorized'}): Generate a REST API key ('xkeysib-...') in Brevo -> SMTP & API -> 'API Keys' tab for 'BREVO_API_KEY' and disable Security -> Authorized IPs."
                        )
                else:
                    errors.append(f"Brevo HTTP {e.code}" + (f": {detail}" if detail else ""))
            except Exception as e:
                errors.append(f"Brevo error: {e}")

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
            errors.append(f"SMTP error (cloud free tier blocks 465/587 — use Apps Script URL): {e}")

    if errors:
        return False, " | ".join(errors)
    return False, "Email sender not configured (set BREVO_API_KEY or GMAIL_WEBHOOK_URL in Server Env)"


def send_email_async(s_row: sqlite3.Row, to_email: str, subject: str, text_body: str, html_body: str = "") -> None:
    snap = dict(s_row)

    def _run() -> None:
        ok, info = send_email_sync(snap, to_email, subject, text_body, html_body)  # type: ignore[arg-type]
        if not ok:
            print(f"[EMAIL WARN] to={to_email} subj={subject!r}: {info}")

    threading.Thread(target=_run, daemon=True).start()


def _parse_chat_ids(raw: str) -> list[str]:
    out = []
    for part in re.split(r"[\s,]+", (raw or "").strip()):
        if re.fullmatch(r"-?\d{4,20}", part):
            out.append(part)
    return out


def send_telegram_text(tg_token: str, raw_chats: str, text: str) -> tuple[bool, str]:
    tg_token = _clean_tg_token(tg_token)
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
    res = batch_query(
        [
            (
                """
                SELECT
                    COALESCE(SUM(CASE WHEN status = 'verified' THEN amount_inr ELSE 0 END), 0) AS total_inr,
                    COALESCE(SUM(CASE WHEN bots_count > 0 AND status != 'rejected' THEN bots_count ELSE 0 END), 0) AS total_bots,
                    COALESCE(SUM(CASE WHEN status = 'pending' AND target_id = '' THEN 1 ELSE 0 END), 0) AS pending_utrs,
                    COALESCE(SUM(CASE WHEN status = 'pending' AND target_id != '' THEN 1 ELSE 0 END), 0) AS pending_bots
                FROM orders
                """,
                (),
            ),
            ("SELECT COUNT(*) AS cnt FROM users", ()),
        ]
    )
    row = res[0][0]
    u_row = res[1][0]
    return {
        "totalVerifiedInr": int(row["total_inr"]),
        "totalBotsOrdered": int(row["total_bots"]),
        "pendingUtRs": int(row["pending_utrs"]),
        "pendingBotOrders": int(row["pending_bots"]),
        "totalUsers": int(u_row["cnt"]),
    }


def send_admin_background_alert(order_data: dict, s_row: sqlite3.Row, stats: dict | None = None) -> None:
    ntfy_topic, tg_token, tg_chat = effective_alert_config(s_row)
    if not ntfy_topic and not (tg_token and tg_chat):
        return

    def _dispatch() -> None:
        st = stats
        if st is None:
            try:
                with DB_LOCK:
                    st = compute_stats(CONN.cursor())
            except Exception:
                st = {"totalBotsOrdered": 0, "totalVerifiedInr": 0}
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
            f"Amount: {order_data.get('amountDisplay')}\n"
            f"Ref / UTR: {order_data.get('utr')}\n"
            f"Status: {order_data.get('status')}\n"
            f"Total Bots All Orders: {st.get('totalBotsOrdered', 0)} | Verified Revenue: ₹{st.get('totalVerifiedInr', 0)}"
        )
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
            ok_tg, tg_info = send_telegram_text(tg_token, tg_chat, f"🔔 FFGLORY New Update\n\n{msg}")
            if not ok_tg:
                print(f"[TELEGRAM WARN] {tg_info}")

    threading.Thread(target=_dispatch, daemon=True).start()


def send_telegram_event_async(s_row: sqlite3.Row | dict | None, text: str) -> None:
    _, tg_token, tg_chat = effective_alert_config(s_row)
    if not (tg_token and tg_chat):
        print(f"[TELEGRAM SKIP] Event alert skipped (token_set={bool(tg_token)}, chat_set={bool(tg_chat)})")
        return

    def _run() -> None:
        ok_tg, tg_info = send_telegram_text(tg_token, tg_chat, text)
        if not ok_tg:
            print(f"[TELEGRAM WARN] {tg_info}")

    threading.Thread(target=_run, daemon=True).start()


class DashboardHandler(BaseHTTPRequestHandler):
    server_version = "FFGloryHTTP/2.0"

    def log_message(self, format: str, *args) -> None:
        print(f"[{utc_now_iso()}] {self.address_string()} - {format % args}")

    def _accepts_gzip(self) -> bool:
        return "gzip" in (self.headers.get("Accept-Encoding") or "").lower()

    def send_json(self, status: int, payload: dict) -> None:
        body = json.dumps(payload).encode("utf-8")
        use_gzip = len(body) >= 512 and self._accepts_gzip()
        if use_gzip:
            body = gzip.compress(body, compresslevel=5)
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        if use_gzip:
            self.send_header("Content-Encoding", "gzip")
            self.send_header("Vary", "Accept-Encoding")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def send_bytes(self, status: int, content_type: str, data: bytes, cache_control: str = "no-cache", use_etag: bool = False) -> None:
        etag = ""
        if use_etag and status == HTTPStatus.OK:
            etag = f'"{hashlib.sha256(data).hexdigest()[:16]}"'
            if self.headers.get("If-None-Match", "").strip() == etag:
                self.send_response(HTTPStatus.NOT_MODIFIED)
                self.send_header("ETag", etag)
                self.send_header("Cache-Control", cache_control)
                self.end_headers()
                return

        compressible = content_type.startswith(("text/", "application/javascript", "application/manifest+json"))
        use_gzip = compressible and len(data) >= 512 and self._accepts_gzip()
        out = gzip.compress(data, compresslevel=6) if use_gzip else data
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        if etag:
            self.send_header("ETag", etag)
        if use_gzip:
            self.send_header("Content-Encoding", "gzip")
            self.send_header("Vary", "Accept-Encoding")
        self.send_header("Content-Length", str(len(out)))
        self.send_header("Cache-Control", cache_control)
        self.end_headers()
        self.wfile.write(out)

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
        return cur.execute(
            "SELECT u.* FROM user_sessions s JOIN users u ON u.email = s.email WHERE s.token = ?",
            (tok,),
        ).fetchone()

    def get_admin_bearer_token(self) -> str:
        auth = self.headers.get("Authorization", "")
        if not auth.startswith("Bearer "):
            return ""
        return auth[7:].strip()

    def is_admin_authenticated(self) -> bool:
        token = self.get_admin_bearer_token()
        if not token:
            return False
        with DB_LOCK:
            row = CONN.execute("SELECT token FROM admin_sessions WHERE token = ?", (token,)).fetchone()
        return row is not None

    def do_GET(self) -> None:
        parsed = urlparse(self.path)
        path = parsed.path

        if path == "/healthz":
            self.send_json(
                HTTPStatus.OK,
                {
                    "ok": True,
                    "service": "ffglory-dashboard",
                    "db": "turso" if DB_IS_TURSO else "local-sqlite",
                },
            )
            return

        if path in ("/", "/dashboard", "/index.html"):
            html_file = BASE_DIR / "index.html"
            if not html_file.exists():
                self.send_json(HTTPStatus.NOT_FOUND, {"ok": False, "error": "index.html missing"})
                return
            self.send_bytes(HTTPStatus.OK, "text/html; charset=utf-8", html_file.read_bytes(), cache_control="no-cache", use_etag=True)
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
            self.send_bytes(HTTPStatus.OK, ctype, target.read_bytes(), cache_control="public, max-age=86400", use_etag=True)
            return

        if path == "/api/auth/check-username":
            qs = parse_qs(parsed.query)
            raw_u = (qs.get("username") or [""])[0]
            clean_u = normalize_username(raw_u)
            if not is_valid_username(clean_u):
                self.send_json(
                    HTTPStatus.OK,
                    {
                        "ok": True,
                        "valid": False,
                        "available": False,
                        "message": "Username must be 3–24 characters (letters/numbers/._-) without @.",
                    },
                )
                return
            with DB_LOCK:
                taken = is_username_taken(CONN.cursor(), clean_u)
            self.send_json(
                HTTPStatus.OK,
                {
                    "ok": True,
                    "valid": True,
                    "available": not taken,
                    "username": clean_u,
                    "message": "Username is already taken. Please choose another." if taken else "Username is available.",
                },
            )
            return

        if path == "/api/bootstrap":
            tok = self.get_user_token()
            with DB_LOCK:
                if not tok:
                    s_row = CONN.execute("SELECT * FROM settings WHERE id = 1").fetchone()
                    self.send_json(
                        HTTPStatus.UNAUTHORIZED,
                        {"ok": False, "requiresAuth": True, "settings": serialize_settings(s_row), "error": "Login required"},
                    )
                    return
                res = batch_query(
                    [
                        ("SELECT * FROM settings WHERE id = 1", ()),
                        ("SELECT u.* FROM user_sessions s JOIN users u ON u.email = s.email WHERE s.token = ?", (tok,)),
                        (
                            """
                            SELECT o.*
                            FROM orders o
                            JOIN user_sessions s ON s.email = o.user_email
                            WHERE s.token = ?
                            ORDER BY o.rowid DESC
                            LIMIT 120
                            """,
                            (tok,),
                        ),
                    ]
                )
                s_row = res[0][0]
                u_row = res[1][0] if res[1] else None
                if u_row is None:
                    self.send_json(
                        HTTPStatus.UNAUTHORIZED,
                        {"ok": False, "requiresAuth": True, "settings": serialize_settings(s_row), "error": "Login required"},
                    )
                    return
                o_rows = res[2]
                adm_emails = {normalize_email(s_row["admin_email"]), DEFAULT_ADMIN_EMAIL}
                expected_adm = 1 if normalize_email(u_row["email"]) in adm_emails else 0
                if int(u_row["is_admin"]) != expected_adm:
                    cur = CONN.cursor()
                    cur.execute("UPDATE users SET is_admin = ? WHERE email = ?", (expected_adm, u_row["email"]))
                    CONN.commit()
                    u_row = cur.execute("SELECT * FROM users WHERE email = ?", (u_row["email"],)).fetchone()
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
            adm_tok = self.get_admin_bearer_token()
            if not adm_tok:
                self.send_json(HTTPStatus.UNAUTHORIZED, {"ok": False, "error": "Admin authentication required"})
                return
            with DB_LOCK:
                res = batch_query(
                    [
                        ("SELECT token FROM admin_sessions WHERE token = ?", (adm_tok,)),
                        ("SELECT * FROM settings WHERE id = 1", ()),
                        ("SELECT * FROM orders ORDER BY rowid DESC LIMIT 300", ()),
                        ("SELECT * FROM users ORDER BY updated_at DESC LIMIT 300", ()),
                        (
                            """
                            SELECT
                                COALESCE(SUM(CASE WHEN status = 'verified' THEN amount_inr ELSE 0 END), 0) AS total_inr,
                                COALESCE(SUM(CASE WHEN bots_count > 0 AND status != 'rejected' THEN bots_count ELSE 0 END), 0) AS total_bots,
                                COALESCE(SUM(CASE WHEN status = 'pending' AND target_id = '' THEN 1 ELSE 0 END), 0) AS pending_utrs,
                                COALESCE(SUM(CASE WHEN status = 'pending' AND target_id != '' THEN 1 ELSE 0 END), 0) AS pending_bots
                            FROM orders
                            """,
                            (),
                        ),
                        ("SELECT COUNT(*) AS cnt FROM users", ()),
                    ]
                )
            if not res[0]:
                self.send_json(HTTPStatus.UNAUTHORIZED, {"ok": False, "error": "Admin authentication required"})
                return
            s_row = res[1][0]
            o_rows = res[2]
            u_rows = res[3]
            st_row = res[4][0]
            ucnt_row = res[5][0]
            stats = {
                "totalVerifiedInr": int(st_row["total_inr"]),
                "totalBotsOrdered": int(st_row["total_bots"]),
                "pendingUtRs": int(st_row["pending_utrs"]),
                "pendingBotOrders": int(st_row["pending_bots"]),
                "totalUsers": int(ucnt_row["cnt"]),
            }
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

        if path == "/api/auth/signup":
            self._handle_signup(body)
            return

        if path == "/api/auth/login":
            self._handle_login(body)
            return

        if path == "/api/auth/reset-password":
            self._handle_reset_password(body)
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
            self._handle_update_profile(body)
            return

        if path == "/api/orders":
            self._handle_create_order(body)
            return

        if path == "/api/orders/spend-credits":
            self._handle_spend_credits(body)
            return

        if path in ("/api/admin/login", "/api/auth/admin-login"):
            pin = str(body.get("pin", ""))
            offer_enroll = bool(body.get("offerEnroll"))
            tok = self.get_user_token()
            if not tok:
                self.send_json(HTTPStatus.FORBIDDEN, {"ok": False, "error": "Admin Panel is restricted to the authorized Admin email only."})
                return
            _, rp_id = _extract_rp_context(self.headers)
            with DB_LOCK:
                res = batch_query(
                    [
                        ("SELECT * FROM settings WHERE id = 1", ()),
                        ("SELECT u.* FROM user_sessions s JOIN users u ON u.email = s.email WHERE s.token = ?", (tok,)),
                    ]
                )
                s_row = res[0][0]
                u_row = res[1][0] if res[1] else None
                adm_emails = {normalize_email(s_row["admin_email"]), DEFAULT_ADMIN_EMAIL}
                if u_row is None or not (bool(u_row["is_admin"]) or normalize_email(u_row["email"]) in adm_emails):
                    self.send_json(HTTPStatus.FORBIDDEN, {"ok": False, "error": "Admin Panel is restricted to the authorized Admin email only."})
                    return
                if not is_admin_pin_valid(pin, s_row["admin_pin"]):
                    self.send_json(HTTPStatus.UNAUTHORIZED, {"ok": False, "error": "Incorrect Admin Password"})
                    return
                adm_token = secrets.token_urlsafe(32)
                now_iso = utc_now_iso()
                now_ts = int(time.time())
                reg_challenge = _b64u_encode(secrets.token_bytes(32)) if (offer_enroll and rp_id) else ""
                w_stmts: list[tuple[str, tuple]] = [
                    ("INSERT INTO admin_sessions (token, created_at) VALUES (?, ?)", (adm_token, now_iso)),
                    ("UPDATE users SET is_verified = 1, has_website_access = 1, is_admin = 1 WHERE email = ?", (u_row["email"],)),
                    ("SELECT * FROM users WHERE email = ?", (u_row["email"],)),
                    ("SELECT cred_id FROM admin_webauthn_credentials WHERE email = ?", (u_row["email"],)),
                ]
                if reg_challenge:
                    w_stmts.append(("DELETE FROM webauthn_challenges WHERE expires_at < ?", (now_ts,)))
                    w_stmts.append(
                        (
                            "INSERT INTO webauthn_challenges (challenge, kind, email, rp_id, expires_at) VALUES (?, 'register', ?, ?, ?)",
                            (reg_challenge, u_row["email"], rp_id, now_ts + 180),
                        )
                    )
                w_res = batch_query(w_stmts)
                CONN.commit()
                u_row = w_res[2][0]
                cred_ids = [r["cred_id"] for r in w_res[3]]

            resp_obj: dict = {"ok": True, "token": adm_token, "user": serialize_user(u_row), "hasCredential": bool(cred_ids)}
            if reg_challenge:
                resp_obj["registerOptions"] = _build_webauthn_register_options(u_row["email"], u_row["username"], rp_id, reg_challenge, cred_ids)
            self.send_json(HTTPStatus.OK, resp_obj)
            return

        if path == "/api/admin/webauthn/login/options":
            self._handle_admin_webauthn_login_options()
            return

        if path == "/api/admin/webauthn/login/verify":
            self._handle_admin_webauthn_login_verify(body)
            return

        if path == "/api/admin/webauthn/register/options":
            adm_tok = self.get_admin_bearer_token()
            if not adm_tok:
                self.send_json(HTTPStatus.UNAUTHORIZED, {"ok": False, "error": "Admin authentication required"})
                return
            self._handle_admin_webauthn_register_options(adm_tok=adm_tok, body=body)
            return

        if path == "/api/admin/webauthn/register/verify":
            adm_tok = self.get_admin_bearer_token()
            if not adm_tok:
                self.send_json(HTTPStatus.UNAUTHORIZED, {"ok": False, "error": "Admin authentication required"})
                return
            self._handle_admin_webauthn_register_verify(body, adm_tok=adm_tok)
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

        adm_tok = self.get_admin_bearer_token()
        if not adm_tok:
            self.send_json(HTTPStatus.UNAUTHORIZED, {"ok": False, "error": "Admin authentication required"})
            return

        if path == "/api/admin/orders/verify":
            self._handle_admin_verify(body, approved=True, adm_tok=adm_tok)
            return

        if path == "/api/admin/orders/reject":
            self._handle_admin_verify(body, approved=False, adm_tok=adm_tok)
            return

        if path == "/api/admin/users/manage":
            self._handle_admin_manage_user(body, adm_tok=adm_tok)
            return

        if path == "/api/admin/settings":
            self._handle_admin_settings(body, adm_tok=adm_tok)
            return

        if not self.is_admin_authenticated():
            self.send_json(HTTPStatus.UNAUTHORIZED, {"ok": False, "error": "Admin authentication required"})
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

    def _handle_update_profile(self, body: dict) -> None:
        raw_name = str(body.get("username", "")).strip()
        new_password = str(body.get("newPassword", ""))
        current_password = str(body.get("currentPassword", ""))

        with DB_LOCK:
            cur = CONN.cursor()
            u_row = self.get_authenticated_user(cur)
            if u_row is None:
                self.send_json(HTTPStatus.UNAUTHORIZED, {"ok": False, "error": "Login required"})
                return

            next_name = u_row["username"]
            next_key = u_row["username_lower"]
            if raw_name:
                if not is_valid_username(raw_name):
                    self.send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": "Username must be 3–24 letters/numbers (without @)."})
                    return
                cand_name = normalize_username(raw_name)
                cand_key = normalize_username_key(cand_name)
                taken = is_username_taken(cur, raw_name, exclude_email=u_row["email"])
                if taken:
                    self.send_json(HTTPStatus.CONFLICT, {"ok": False, "error": "This username is already taken. Please choose another."})
                    return
                next_name = cand_name
                next_key = cand_key

            next_pw_hash = u_row["password_hash"]
            if new_password:
                pw_clean = new_password.strip()
                if len(pw_clean) < 6 or len(pw_clean) > 128:
                    self.send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": "Password must be at least 6 characters."})
                    return
                if u_row["password_hash"] and not (
                    verify_password(current_password, u_row["password_hash"])
                    or (current_password.strip() and verify_password(current_password.strip(), u_row["password_hash"]))
                ):
                    self.send_json(HTTPStatus.UNAUTHORIZED, {"ok": False, "error": "Current password is incorrect."})
                    return
                next_pw_hash = hash_password(pw_clean)

            cur.execute(
                "UPDATE users SET username = ?, username_lower = ?, password_hash = ?, updated_at = ? WHERE email = ?",
                (next_name, next_key, next_pw_hash, utc_now_iso(), u_row["email"]),
            )
            CONN.commit()
            u_after = cur.execute("SELECT * FROM users WHERE email = ?", (u_row["email"],)).fetchone()
        self.send_json(HTTPStatus.OK, {"ok": True, "username": next_name, "user": serialize_user(u_after)})

    def _handle_send_otp(self, body: dict) -> None:
        mode = str(body.get("mode", "signup")).strip().lower()
        raw_identifier = str(body.get("identifier") or body.get("email") or "").strip()
        raw_username = str(body.get("username", "")).strip()

        with DB_LOCK:
            cur = CONN.cursor()
            s_row = cur.execute("SELECT * FROM settings WHERE id = 1").fetchone()
            target_email = ""

            if mode == "reset":
                u_row = find_user_by_identifier(cur, raw_identifier)
                if u_row is None:
                    self.send_json(HTTPStatus.NOT_FOUND, {"ok": False, "error": "No account found with this username or email. Please Sign Up first."})
                    return
                target_email = u_row["email"]
            else:
                target_email = normalize_email(raw_identifier)
                if not is_valid_email(target_email):
                    self.send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": "Please enter a valid email address."})
                    return
                existing = cur.execute("SELECT * FROM users WHERE email = ?", (target_email,)).fetchone()
                if mode == "signup" and existing is not None and existing["password_hash"]:
                    self.send_json(
                        HTTPStatus.CONFLICT,
                        {
                            "ok": False,
                            "code": "ACCOUNT_EXISTS",
                            "error": "An account already exists with this email. Please Sign In with your password.",
                        },
                    )
                    return
                if raw_username:
                    if not is_valid_username(raw_username):
                        self.send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": "Username must be 3–24 characters (letters/numbers/_) without @."})
                        return
                    if is_username_taken(cur, raw_username, exclude_email=target_email):
                        self.send_json(HTTPStatus.CONFLICT, {"ok": False, "code": "USERNAME_TAKEN", "error": "An account with this username already exists. Please choose a different username."})
                        return

            code = f"{secrets.randbelow(900000) + 100000}"
            exp = int(time.time()) + OTP_TTL_SECONDS
            cur.execute(
                """
                INSERT INTO otp_codes (email, code, expires_at, attempts)
                VALUES (?, ?, ?, 0)
                ON CONFLICT(email) DO UPDATE SET code = excluded.code, expires_at = excluded.expires_at, attempts = 0
                """,
                (target_email, code, exp),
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
                    "error": "Email OTP is not configured yet. Add BREVO_API_KEY or GMAIL_WEBHOOK_URL in Server Settings -> Environment Variables.",
                },
            )
            return

        if has_sender:
            purpose = "Password Reset" if mode == "reset" else "Account Verification"
            subject = f"FFGLORY {purpose} Code"
            text = (
                f"Hello,\n\nYour FFGLORY {purpose} 6-digit code is: {code}\n"
                f"This code is valid for 10 minutes. Do not share it with anyone.\n\n"
                f"— Support: {ec['fromEmail']}"
            )
            html = build_clean_email_html(
                f"FFGLORY {purpose}",
                "Enter the 6-digit verification code below to verify your FFGLORY account:",
                "Verification Code (valid 10 min)",
                code,
                f"If you did not request this, you can safely ignore this email. Support: {ec['fromEmail']}",
            )
            ok, info = send_email_sync(s_row, target_email, subject, text, html)
            if not ok:
                self.send_json(HTTPStatus.BAD_GATEWAY, {"ok": False, "error": f"OTP email send failed: {info}"})
                return

        self.send_json(
            HTTPStatus.OK,
            {
                "ok": True,
                "email": target_email,
                "message": "A 6-digit verification code has been sent to your email (check Inbox or Spam folder).",
            },
        )

    def _consume_otp_locked(self, cur: sqlite3.Cursor, email: str, code: str) -> tuple[bool, int, str]:
        row = cur.execute("SELECT * FROM otp_codes WHERE email = ?", (email,)).fetchone()
        if row is None:
            return False, HTTPStatus.UNAUTHORIZED, "Please request a verification OTP first — no active OTP found."
        if int(time.time()) > int(row["expires_at"]):
            cur.execute("DELETE FROM otp_codes WHERE email = ?", (email,))
            CONN.commit()
            return False, HTTPStatus.UNAUTHORIZED, "OTP has expired. Please request a new OTP."
        if int(row["attempts"]) >= 5:
            return False, HTTPStatus.TOO_MANY_REQUESTS, "Too many invalid attempts. Please request a new OTP."
        if not hmac.compare_digest(code, str(row["code"])):
            cur.execute("UPDATE otp_codes SET attempts = attempts + 1 WHERE email = ?", (email,))
            CONN.commit()
            return False, HTTPStatus.UNAUTHORIZED, "Invalid 6-digit OTP. Please check and try again."
        cur.execute("DELETE FROM otp_codes WHERE email = ?", (email,))
        return True, HTTPStatus.OK, ""

    def _handle_signup(self, body: dict) -> None:
        email = normalize_email(str(body.get("email", "")))
        raw_username = str(body.get("username", "")).strip()
        password = str(body.get("password", "")).strip()
        code = str(body.get("code", "")).strip()

        if not is_valid_email(email):
            self.send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": "Please enter a valid email address."})
            return
        if not is_valid_username(raw_username):
            self.send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": "Username must be 3–24 characters (letters/numbers/_) without @."})
            return
        if len(password) < 6 or len(password) > 128:
            self.send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": "Password must be at least 6 characters."})
            return
        if not re.fullmatch(r"\d{6}", code):
            self.send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": "Please enter a valid 6-digit OTP."})
            return

        clean_name = normalize_username(raw_username)
        uname_key = normalize_username_key(clean_name)
        pw_hash = hash_password(password)

        with DB_LOCK:
            res = batch_query(
                [
                    ("SELECT * FROM settings WHERE id = 1", ()),
                    ("SELECT * FROM users WHERE LOWER(TRIM(email)) = ?", (email,)),
                    ("SELECT email FROM users WHERE (username_lower = ? OR LOWER(TRIM(username)) = ?) AND LOWER(TRIM(email)) != ? LIMIT 1", (uname_key, uname_key, email)),
                    ("SELECT * FROM otp_codes WHERE email = ?", (email,)),
                ]
            )
            s_row = res[0][0]
            existing = res[1][0] if res[1] else None
            if existing is not None and existing["password_hash"]:
                self.send_json(HTTPStatus.CONFLICT, {"ok": False, "code": "ACCOUNT_EXISTS", "error": "An account already exists with this email. Please Sign In."})
                return
            if res[2]:
                self.send_json(HTTPStatus.CONFLICT, {"ok": False, "code": "USERNAME_TAKEN", "error": "An account with this username already exists. Please choose a different username."})
                return
            otp_row = res[3][0] if res[3] else None
            if otp_row is None:
                self.send_json(HTTPStatus.UNAUTHORIZED, {"ok": False, "error": "Please request a verification OTP first — no active OTP found."})
                return
            if int(time.time()) > int(otp_row["expires_at"]):
                CONN.execute("DELETE FROM otp_codes WHERE email = ?", (email,))
                CONN.commit()
                self.send_json(HTTPStatus.UNAUTHORIZED, {"ok": False, "error": "OTP has expired. Please request a new OTP."})
                return
            if int(otp_row["attempts"]) >= 5:
                self.send_json(HTTPStatus.TOO_MANY_REQUESTS, {"ok": False, "error": "Too many invalid attempts. Please request a new OTP."})
                return
            if not hmac.compare_digest(code, str(otp_row["code"])):
                CONN.execute("UPDATE otp_codes SET attempts = attempts + 1 WHERE email = ?", (email,))
                CONN.commit()
                self.send_json(HTTPStatus.UNAUTHORIZED, {"ok": False, "error": "Invalid 6-digit OTP. Please check and try again."})
                return

            now = utc_now_iso()
            is_adm = 1 if email in {normalize_email(s_row["admin_email"]), DEFAULT_ADMIN_EMAIL} else 0
            tok = secrets.token_urlsafe(32)
            write_stmts: list[tuple[str, tuple]] = [("DELETE FROM otp_codes WHERE email = ?", (email,))]
            if existing is None:
                write_stmts.append(
                    (
                        """
                        INSERT INTO users (email, username, username_lower, password_hash, credits, has_website_access, is_verified, is_admin, created_at, updated_at)
                        VALUES (?, ?, ?, ?, 0, ?, ?, ?, ?, ?)
                        """,
                        (email, clean_name, uname_key, pw_hash, is_adm, is_adm, is_adm, now, now),
                    )
                )
            else:
                write_stmts.append(
                    (
                        "UPDATE users SET username = ?, username_lower = ?, password_hash = ?, has_website_access = ?, is_verified = ?, is_admin = ?, updated_at = ? WHERE email = ?",
                        (
                            clean_name,
                            uname_key,
                            pw_hash,
                            is_adm or int(existing["has_website_access"]),
                            is_adm or int(existing["is_verified"]),
                            is_adm or int(existing["is_admin"]),
                            now,
                            email,
                        ),
                    )
                )
            write_stmts.extend(
                [
                    ("INSERT INTO user_sessions (token, email, created_at) VALUES (?, ?, ?)", (tok, email, now)),
                    ("SELECT * FROM users WHERE email = ?", (email,)),
                    ("SELECT COUNT(*) AS cnt FROM users", ()),
                ]
            )
            try:
                w_res = batch_query(write_stmts)
                CONN.commit()
            except Exception as db_exc:
                if "unique" in str(db_exc).lower():
                    self.send_json(HTTPStatus.CONFLICT, {"ok": False, "code": "USERNAME_TAKEN", "error": "An account with this username already exists. Please choose a different username."})
                    return
                raise
            u_row = w_res[-2][0]
            total_users = int(w_res[-1][0]["cnt"])

        send_telegram_event_async(
            s_row,
            (
                "👤 FFGLORY New Account Created\n\n"
                f"Username: {clean_name}\n"
                f"Email: {email}\n"
                f"Role: {'Admin' if is_adm else 'User'}\n"
                f"Total Users: {total_users}\n"
                f"Time: {now}"
            ),
        )
        self.send_json(HTTPStatus.OK, {"ok": True, "token": tok, "user": serialize_user(u_row)})

    def _handle_login(self, body: dict) -> None:
        identifier = str(body.get("identifier") or body.get("email") or body.get("username") or "").strip()
        password = str(body.get("password", ""))
        pw_trimmed = password.strip()
        if not identifier or not pw_trimmed:
            self.send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": "Please enter both username/email and password."})
            return

        if "@" in identifier:
            user_sql = ("SELECT * FROM users WHERE LOWER(TRIM(email)) = ? LIMIT 1", (normalize_email(identifier),))
        else:
            key = normalize_username_key(identifier)
            user_sql = (
                """
                SELECT * FROM users
                WHERE username_lower = ? OR LOWER(TRIM(username)) = ?
                ORDER BY CASE WHEN password_hash != '' THEN 0 ELSE 1 END, rowid ASC
                LIMIT 1
                """,
                (key, key),
            )

        with DB_LOCK:
            res = batch_query(
                [
                    user_sql,
                    ("SELECT * FROM settings WHERE id = 1", ()),
                    ("SELECT COUNT(*) AS cnt FROM users", ()),
                ]
            )
        u_row = res[0][0] if res[0] else None
        s_row = res[1][0]
        total_users = int(res[2][0]["cnt"]) if res[2] else 0

        if u_row is None:
            self.send_json(HTTPStatus.UNAUTHORIZED, {"ok": False, "error": "Account not found. Check your username/email or Sign Up first."})
            return
        if not u_row["password_hash"]:
            self.send_json(
                HTTPStatus.FORBIDDEN,
                {
                    "ok": False,
                    "code": "PASSWORD_NOT_SET",
                    "email": u_row["email"],
                    "error": "No password is set for this account yet. Use 'Forgot / Set Password' to set your password via OTP.",
                },
            )
            return
        if not (verify_password(password, u_row["password_hash"]) or verify_password(pw_trimmed, u_row["password_hash"])):
            self.send_json(
                HTTPStatus.UNAUTHORIZED,
                {
                    "ok": False,
                    "code": "INCORRECT_PASSWORD",
                    "error": "Incorrect password. Check spelling/spaces or tap Reset Password via Email OTP below.",
                },
            )
            return

        adm_emails = {normalize_email(s_row["admin_email"]), DEFAULT_ADMIN_EMAIL}
        expected_adm = 1 if normalize_email(u_row["email"]) in adm_emails else 0
        login_time = utc_now_iso()
        tok = secrets.token_urlsafe(32)
        with DB_LOCK:
            w_stmts: list[tuple[str, tuple]] = []
            if int(u_row["is_admin"]) != expected_adm:
                w_stmts.append(("UPDATE users SET is_admin = ? WHERE email = ?", (expected_adm, u_row["email"])))
            w_stmts.append(("INSERT INTO user_sessions (token, email, created_at) VALUES (?, ?, ?)", (tok, u_row["email"], login_time)))
            if int(u_row["is_admin"]) != expected_adm:
                w_stmts.append(("SELECT * FROM users WHERE email = ?", (u_row["email"],)))
            w_res = batch_query(w_stmts)
            CONN.commit()
            if int(u_row["is_admin"]) != expected_adm:
                u_row = w_res[-1][0]

        send_telegram_event_async(
            s_row,
            (
                "🔑 FFGLORY User Login\n\n"
                f"Username: {u_row['username'] or 'User'}\n"
                f"Email: {u_row['email']}\n"
                f"Credits: {int(u_row['credits'])} Cr\n"
                f"Access: {'Unlocked' if u_row['has_website_access'] else 'Locked'}\n"
                f"Role: {'Admin' if int(u_row['is_admin']) else 'User'}\n"
                f"Total Users: {total_users}\n"
                f"Time: {login_time}"
            ),
        )
        self.send_json(HTTPStatus.OK, {"ok": True, "token": tok, "user": serialize_user(u_row)})

    def _handle_reset_password(self, body: dict) -> None:
        identifier = str(body.get("identifier") or body.get("email") or "").strip()
        code = str(body.get("code", "")).strip()
        new_password = str(body.get("newPassword") or body.get("password") or "").strip()
        raw_username = str(body.get("username", "")).strip()

        if not identifier or not re.fullmatch(r"\d{6}", code):
            self.send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": "Please enter a valid username/email and 6-digit OTP."})
            return
        if len(new_password) < 6 or len(new_password) > 128:
            self.send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": "New password must be at least 6 characters."})
            return

        with DB_LOCK:
            cur = CONN.cursor()
            s_row = cur.execute("SELECT * FROM settings WHERE id = 1").fetchone()
            u_row = find_user_by_identifier(cur, identifier)
            if u_row is None:
                self.send_json(HTTPStatus.NOT_FOUND, {"ok": False, "error": "Account not found. Please Sign Up first."})
                return

            ok_otp, err_status, err_msg = self._consume_otp_locked(cur, u_row["email"], code)
            if not ok_otp:
                self.send_json(err_status, {"ok": False, "error": err_msg})
                return

            next_name = u_row["username"]
            next_key = normalize_username_key(next_name) if next_name and is_valid_username(next_name) else u_row["username_lower"]
            if raw_username and is_valid_username(raw_username):
                cand_name = normalize_username(raw_username)
                if not is_username_taken(cur, cand_name, exclude_email=u_row["email"]):
                    next_name = cand_name
                    next_key = normalize_username_key(cand_name)

            adm_emails = {normalize_email(s_row["admin_email"]), DEFAULT_ADMIN_EMAIL}
            expected_adm = 1 if normalize_email(u_row["email"]) in adm_emails else 0
            now = utc_now_iso()
            pw_hash = hash_password(new_password)
            cur.execute(
                """
                UPDATE users
                SET username = ?, username_lower = ?, password_hash = ?,
                    has_website_access = ?, is_verified = ?, is_admin = ?, updated_at = ?
                WHERE email = ?
                """,
                (
                    next_name,
                    next_key,
                    pw_hash,
                    expected_adm or int(u_row["has_website_access"]),
                    expected_adm or int(u_row["is_verified"]),
                    expected_adm,
                    now,
                    u_row["email"],
                ),
            )
            tok = secrets.token_urlsafe(32)
            cur.execute("INSERT INTO user_sessions (token, email, created_at) VALUES (?, ?, ?)", (tok, u_row["email"], now))
            CONN.commit()
            u_row = cur.execute("SELECT * FROM users WHERE email = ?", (u_row["email"],)).fetchone()
            total_users = int(cur.execute("SELECT COUNT(*) AS cnt FROM users").fetchone()["cnt"])

        send_telegram_event_async(
            s_row,
            (
                "🔐 FFGLORY Password Reset & Login\n\n"
                f"Username: {u_row['username'] or 'User'}\n"
                f"Email: {u_row['email']}\n"
                f"Total Users: {total_users}\n"
                f"Time: {now}"
            ),
        )
        self.send_json(HTTPStatus.OK, {"ok": True, "token": tok, "user": serialize_user(u_row)})

    def _handle_verify_otp(self, body: dict) -> None:
        email = normalize_email(str(body.get("email", "")))
        code = str(body.get("code", "")).strip()
        username = str(body.get("username", "")).strip()[:24]
        if not is_valid_email(email) or not re.fullmatch(r"\d{6}", code):
            self.send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": "Please enter a valid email and 6-digit OTP."})
            return

        with DB_LOCK:
            cur = CONN.cursor()
            ok_otp, err_status, err_msg = self._consume_otp_locked(cur, email, code)
            if not ok_otp:
                self.send_json(err_status, {"ok": False, "error": err_msg})
                return
            was_new = cur.execute("SELECT 1 FROM users WHERE LOWER(TRIM(email)) = ?", (email,)).fetchone() is None
            s_row = cur.execute("SELECT * FROM settings WHERE id = 1").fetchone()
            u_row = ensure_user(cur, email, username, s_row["admin_email"])
            tok = secrets.token_urlsafe(32)
            now = utc_now_iso()
            cur.execute("INSERT INTO user_sessions (token, email, created_at) VALUES (?, ?, ?)", (tok, u_row["email"], now))
            CONN.commit()
            u_row = cur.execute("SELECT * FROM users WHERE email = ?", (u_row["email"],)).fetchone()
            total_users = int(cur.execute("SELECT COUNT(*) AS cnt FROM users").fetchone()["cnt"])

        if was_new:
            tg_msg = (
                "👤 FFGLORY New Account Created\n\n"
                f"Username: {u_row['username'] or 'User'}\n"
                f"Email: {u_row['email']}\n"
                f"Role: {'Admin' if int(u_row['is_admin']) else 'User'}\n"
                f"Total Users: {total_users}\n"
                f"Time: {now}"
            )
        else:
            tg_msg = (
                "🔑 FFGLORY User Login (OTP)\n\n"
                f"Username: {u_row['username'] or 'User'}\n"
                f"Email: {u_row['email']}\n"
                f"Total Users: {total_users}\n"
                f"Time: {now}"
            )
        send_telegram_event_async(s_row, tg_msg)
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

        tok = self.get_user_token()
        if not tok:
            self.send_json(HTTPStatus.UNAUTHORIZED, {"ok": False, "error": "Please sign in to your account first."})
            return

        with DB_LOCK:
            pre = batch_query(
                [
                    ("SELECT u.* FROM user_sessions s JOIN users u ON u.email = s.email WHERE s.token = ?", (tok,)),
                    ("SELECT * FROM settings WHERE id = 1", ()),
                    (
                        "SELECT o.id, o.title, o.utr FROM orders o JOIN user_sessions s ON s.email = o.user_email WHERE s.token = ? AND o.target_id = '' AND o.status = 'pending' LIMIT 1",
                        (tok,),
                    ),
                    ("SELECT id FROM orders WHERE utr = ? AND status IN ('pending', 'verified') LIMIT 1", (utr,)),
                ]
            )
            u_row = pre[0][0] if pre[0] else None
            if u_row is None:
                self.send_json(HTTPStatus.UNAUTHORIZED, {"ok": False, "error": "Please sign in to your account first."})
                return
            s_row = pre[1][0]
            server_vip = bool(s_row["vip_mode"])

            if not server_vip:
                pending_utr = pre[2][0] if pre[2] else None
                if pending_utr is not None:
                    self.send_json(
                        HTTPStatus.CONFLICT,
                        {
                            "ok": False,
                            "code": "PENDING_PAYMENT_EXISTS",
                            "reason": f"Order already active: {pending_utr['title']} (UTR: {pending_utr['utr']}) is pending verification. Please wait for Admin verification before submitting another payment.",
                        },
                    )
                    return
                if not is_valid_utr(utr):
                    self.send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "reason": "Please enter a valid 12-digit numeric UPI UTR number."})
                    return
                if pre[3]:
                    self.send_json(HTTPStatus.CONFLICT, {"ok": False, "reason": "This UTR has already been submitted. Please check your latest transaction UTR."})
                    return

            now = utc_now_iso()
            order_id = ("VIP-" if server_vip else "ORD-") + str(int(time.time() * 1000)) + "-" + secrets.token_hex(2)
            status = "verified" if server_vip else "pending"
            final_utr = "VIP-FREE-PASS" if server_vip else utr
            final_amount_display = "FREE" if server_vip else amount_display
            credited = 1 if (server_vip and bot_credits > 0) else 0

            write_stmts: list[tuple[str, tuple]] = [
                (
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
            ]
            if credited:
                write_stmts.append(
                    ("UPDATE users SET credits = credits + ?, updated_at = ? WHERE email = ?", (bot_credits, now, u_row["email"]))
                )
            write_stmts.extend(
                [
                    ("SELECT * FROM orders WHERE id = ?", (order_id,)),
                    ("SELECT * FROM users WHERE email = ?", (u_row["email"],)),
                ]
            )
            w_res = batch_query(write_stmts)
            CONN.commit()
            o_row = w_res[-2][0]
            u_row = w_res[-1][0]

        order_json = serialize_order(o_row)
        send_admin_background_alert(order_json, s_row)

        self.send_json(
            HTTPStatus.OK,
            {
                "ok": True,
                "verified": server_vip,
                "order": order_json,
                "user": serialize_user(u_row),
                "reason": "" if server_vip else "Our team will add the bots to your guild shortly. Please keep your guild in default settings.",
            },
        )

    def _handle_spend_credits(self, body: dict) -> None:
        title = str(body.get("title", "")).strip()[:80]
        target_id = str(body.get("targetId", "")).strip()[:40]
        server_label = str(body.get("serverLabel", "India")).strip()[:30] or "India"
        bots_count = int(body.get("botsCount") or 0)

        if not title or not target_id:
            self.send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": "Please enter your Target Guild ID."})
            return

        if bots_count not in ALLOWED_BOT_COUNTS:
            self.send_json(
                HTTPStatus.BAD_REQUEST,
                {"ok": False, "error": "You can only order 4, 8, 12, 16, 20, or up to 24 Bots per order. Place another order for more."},
            )
            return

        tok = self.get_user_token()
        if not tok:
            self.send_json(HTTPStatus.UNAUTHORIZED, {"ok": False, "error": "Please sign in to your account first."})
            return

        with DB_LOCK:
            pre = batch_query(
                [
                    ("SELECT u.* FROM user_sessions s JOIN users u ON u.email = s.email WHERE s.token = ?", (tok,)),
                    ("SELECT * FROM settings WHERE id = 1", ()),
                    (
                        "SELECT o.id, o.title, o.target_id FROM orders o JOIN user_sessions s ON s.email = o.user_email WHERE s.token = ? AND o.target_id != '' AND o.status = 'pending' LIMIT 1",
                        (tok,),
                    ),
                ]
            )
            u_row = pre[0][0] if pre[0] else None
            if u_row is None:
                self.send_json(HTTPStatus.UNAUTHORIZED, {"ok": False, "error": "Please sign in to your account first."})
                return
            s_row = pre[1][0]
            server_vip = bool(s_row["vip_mode"])
            gate_on = bool(s_row["access_gate_enabled"])
            has_access = bool(u_row["has_website_access"])

            if not server_vip and gate_on and not has_access:
                self.send_json(HTTPStatus.FORBIDDEN, {"ok": False, "code": "ACCESS_REQUIRED", "error": "One-time website access unlock required first."})
                return

            if not server_vip:
                pending_bot = pre[2][0] if pre[2] else None
                if pending_bot is not None:
                    self.send_json(
                        HTTPStatus.CONFLICT,
                        {
                            "ok": False,
                            "code": "PENDING_ORDER_EXISTS",
                            "error": f"Order already active: {pending_bot['title']} for Guild {pending_bot['target_id']} is still pending. Only one bot order is allowed at a time — please wait for Admin confirmation.",
                        },
                    )
                    return

            cost = 0 if server_vip else bots_count * int(s_row["rate_per_bot_inr"])
            now = utc_now_iso()
            if cost > 0:
                cur = CONN.cursor()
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
                            "error": f"Insufficient credits ({int(u_row['credits'])}/{cost} Credits). Please add more Credits first.",
                        },
                    )
                    return

            order_id = ("VIP-" if server_vip else "BOT-") + str(int(time.time() * 1000)) + "-" + secrets.token_hex(2)
            status = "verified" if server_vip else "pending"
            amount_display = "FREE" if server_vip else f"{cost} Credits (₹{cost})"
            utr_ref = "VIP-FREE-PASS" if server_vip else f"CR-{cost}"

            w_res = batch_query(
                [
                    (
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
                    ),
                    ("SELECT * FROM orders WHERE id = ?", (order_id,)),
                    ("SELECT * FROM users WHERE email = ?", (u_row["email"],)),
                ]
            )
            CONN.commit()
            o_row = w_res[1][0]
            u_row = w_res[2][0]

        order_json = serialize_order(o_row)
        send_admin_background_alert(order_json, s_row)

        self.send_json(
            HTTPStatus.OK,
            {
                "ok": True,
                "order": order_json,
                "user": serialize_user(u_row),
                "message": "Our team will add the bots to your guild shortly. Please keep your guild in default settings.",
            },
        )

    def _handle_admin_verify(self, body: dict, approved: bool, adm_tok: str = "") -> None:
        order_id = str(body.get("orderId", "")).strip()
        if not order_id:
            self.send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": "orderId required"})
            return

        email_job: tuple[sqlite3.Row, str, str, str, str] | None = None
        with DB_LOCK:
            pre = batch_query(
                [
                    ("SELECT token FROM admin_sessions WHERE token = ?", (adm_tok,)),
                    ("SELECT * FROM settings WHERE id = 1", ()),
                    ("SELECT * FROM orders WHERE id = ?", (order_id,)),
                ]
            )
            if not pre[0]:
                self.send_json(HTTPStatus.UNAUTHORIZED, {"ok": False, "error": "Admin authentication required"})
                return
            s_row = pre[1][0]
            ord_row = pre[2][0] if pre[2] else None
            if ord_row is None:
                self.send_json(HTTPStatus.NOT_FOUND, {"ok": False, "error": "Order not found"})
                return

            user_email = normalize_email(ord_row["user_email"] or ord_row["client_id"])
            now = utc_now_iso()
            is_bot_order = bool(ord_row["target_id"])

            if approved:
                add_cr = int(ord_row["bot_credits"]) if (not ord_row["credited"] and int(ord_row["bot_credits"]) > 0) else 0
                unlock_acc = 1 if ord_row["is_access_pass"] else 0
                mark_verified = 1 if (not is_bot_order or unlock_acc or add_cr > 0) else 0
                w_stmts: list[tuple[str, tuple]] = [
                    (
                        "UPDATE orders SET status = 'verified', verified_at = ?, credited = CASE WHEN ? > 0 THEN 1 ELSE credited END WHERE id = ?",
                        (now, add_cr, order_id),
                    )
                ]
                has_user = is_valid_email(user_email)
                if has_user:
                    clean_name = user_email.split("@")[0][:24] or "Guild Leader"
                    is_adm_user = 1 if user_email in {normalize_email(s_row["admin_email"]), DEFAULT_ADMIN_EMAIL} else 0
                    w_stmts.extend(
                        [
                            (
                                """
                                INSERT OR IGNORE INTO users (email, username, username_lower, password_hash, credits, has_website_access, is_verified, is_admin, created_at, updated_at)
                                VALUES (?, ?, '', '', 0, ?, ?, ?, ?, ?)
                                """,
                                (user_email, clean_name, is_adm_user, is_adm_user, is_adm_user, now, now),
                            ),
                            (
                                """
                                UPDATE users
                                SET credits = credits + ?,
                                    has_website_access = CASE WHEN ? = 1 THEN 1 ELSE has_website_access END,
                                    is_verified = CASE WHEN ? = 1 THEN 1 ELSE is_verified END,
                                    updated_at = ?
                                WHERE email = ?
                                """,
                                (add_cr, unlock_acc, mark_verified, now, user_email),
                            ),
                            ("SELECT * FROM users WHERE email = ?", (user_email,)),
                        ]
                    )
                w_stmts.append(("SELECT * FROM orders WHERE id = ?", (order_id,)))
                w_res = batch_query(w_stmts)
                CONN.commit()
                updated = w_res[-1][0]
                if has_user:
                    u_after = w_res[-2][0]
                    if is_bot_order:
                        subj = f"FFGLORY — Order Confirmed (#{ord_row['target_id']})"
                        txt = (
                            f"Hello,\n\nYour {ord_row['title']} order has been confirmed and completed!\n"
                            f"Guild ID: {ord_row['target_id']}\n"
                            f"Bots Count: {ord_row['bots_count']}\n"
                            f"Remaining Wallet Credits: {u_after['credits']} Credits\n\n"
                            f"Our team will add the bots to your guild shortly. Please keep your guild in default settings."
                        )
                        htm = build_clean_email_html(
                            "Order Confirmed",
                            f"Your <strong>{html_lib.escape(str(ord_row['title']))}</strong> order (Guild ID: <strong>{html_lib.escape(str(ord_row['target_id']))}</strong>) has been confirmed.",
                            "Remaining Balance",
                            f"{u_after['credits']} Credits",
                            "Our team will add the bots to your guild shortly. Please keep your guild in default settings.",
                        )
                        email_job = (s_row, user_email, subj, txt, htm)
                    else:
                        subj = "FFGLORY — Account Verified"
                        txt = (
                            f"Hello,\n\nYour payment ({ord_row['title']} | UTR: {ord_row['utr']}) has been verified and your account is now Verified!\n"
                            f"Wallet Balance: {u_after['credits']} Credits\n"
                            f"Website Access: {'Unlocked' if u_after['has_website_access'] else 'Pending'}\n\n"
                            f"You can now enter your Guild ID on the dashboard to deploy bots."
                        )
                        htm = build_clean_email_html(
                            "Payment & Account Verified",
                            f"Your payment (<strong>{html_lib.escape(str(ord_row['title']))}</strong> | UTR: {html_lib.escape(str(ord_row['utr']))}) has been verified.",
                            "Wallet Balance",
                            f"{u_after['credits']} Credits",
                            f"Website Access: {'Unlocked' if u_after['has_website_access'] else 'Pending'}. You can now deploy bots from the dashboard.",
                        )
                        email_job = (s_row, user_email, subj, txt, htm)
            else:
                was_pending = ord_row["status"] == "pending"
                refund_cr = int(ord_row["credit_cost"] or 0)
                w_stmts = [("UPDATE orders SET status = 'rejected', verified_at = ? WHERE id = ?", (now, order_id))]
                if was_pending and is_bot_order and refund_cr > 0 and is_valid_email(user_email):
                    w_stmts.append(
                        ("UPDATE users SET credits = credits + ?, updated_at = ? WHERE email = ?", (refund_cr, now, user_email))
                    )
                w_stmts.append(("SELECT * FROM orders WHERE id = ?", (order_id,)))
                w_res = batch_query(w_stmts)
                CONN.commit()
                updated = w_res[-1][0]

        if email_job is not None:
            send_email_async(*email_job)

        self.send_json(HTTPStatus.OK, {"ok": True, "order": serialize_order(updated)})

    def _handle_admin_manage_user(self, body: dict, adm_tok: str = "") -> None:
        email = normalize_email(str(body.get("email", "")))
        if not is_valid_email(email):
            self.send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": "Please enter a valid user email."})
            return

        delta = int(body.get("deltaCredits") or 0)
        set_verified = body.get("setVerified")
        unlock_access = body.get("unlockAccess")
        send_verify_mail = False

        with DB_LOCK:
            pre = batch_query(
                [
                    ("SELECT token FROM admin_sessions WHERE token = ?", (adm_tok,)),
                    ("SELECT * FROM settings WHERE id = 1", ()),
                    ("SELECT * FROM users WHERE email = ?", (email,)),
                ]
            )
            if not pre[0]:
                self.send_json(HTTPStatus.UNAUTHORIZED, {"ok": False, "error": "Admin authentication required"})
                return
            s_row = pre[1][0]
            u_row = pre[2][0] if pre[2] else None
            now = utc_now_iso()
            if u_row is None:
                if not body.get("createIfMissing", True):
                    self.send_json(HTTPStatus.NOT_FOUND, {"ok": False, "error": "Email not found in user list."})
                    return
                clean_name, uname_key = pick_unique_username(CONN.cursor(), "", fallback_email=email, exclude_email=email)
                is_adm = 1 if email in {normalize_email(s_row["admin_email"]), DEFAULT_ADMIN_EMAIL} else 0
                next_credits = max(0, delta)
                next_verified = int(bool(set_verified)) if set_verified is not None else is_adm
                next_access = int(bool(unlock_access)) if unlock_access is not None else is_adm
                if next_verified == 1:
                    send_verify_mail = True
                w_res = batch_query(
                    [
                        (
                            """
                            INSERT INTO users (email, username, username_lower, password_hash, credits, has_website_access, is_verified, is_admin, created_at, updated_at)
                            VALUES (?, ?, ?, '', ?, ?, ?, ?, ?, ?)
                            """,
                            (email, clean_name, uname_key, next_credits, next_access, next_verified, is_adm, now, now),
                        ),
                        ("SELECT * FROM users WHERE email = ?", (email,)),
                    ]
                )
            else:
                next_credits = max(0, int(u_row["credits"]) + delta)
                next_verified = int(bool(set_verified)) if set_verified is not None else int(u_row["is_verified"])
                next_access = int(bool(unlock_access)) if unlock_access is not None else int(u_row["has_website_access"])
                if next_verified == 1 and int(u_row["is_verified"]) == 0:
                    send_verify_mail = True
                w_res = batch_query(
                    [
                        (
                            "UPDATE users SET credits = ?, is_verified = ?, has_website_access = ?, updated_at = ? WHERE email = ?",
                            (next_credits, next_verified, next_access, now, email),
                        ),
                        ("SELECT * FROM users WHERE email = ?", (email,)),
                    ]
                )
            CONN.commit()
            u_after = w_res[-1][0]
            ec = effective_email_config(s_row)

        has_sender = bool(ec["gasUrl"] or ec["brevoKey"] or ec["smtpPass"])
        email_sent = None
        email_detail = ""
        email_queued = False
        if delta > 0 or send_verify_mail:
            if has_sender:
                email_queued = True
                email_sent = True
                email_detail = "Email queued"
                if delta > 0:
                    subj = f"FFGLORY — +{delta} Bonus Credits Added"
                    txt = (
                        f"Hello {u_after['username']},\n\n"
                        f"Admin has added +{delta} Bonus Credits to your FFGLORY account!\n"
                        f"Updated Wallet Balance: {u_after['credits']} Credits\n\n"
                        f"You can now enter your Guild ID on the dashboard to deploy bots."
                    )
                    htm = build_clean_email_html(
                        "Bonus Credits Added",
                        f"Hello <strong>{html_lib.escape(str(u_after['username']))}</strong>, <strong>+{delta} Bonus Credits</strong> have been added to your FFGLORY wallet!",
                        "Updated Wallet Balance",
                        f"{u_after['credits']} Credits",
                        "You can now visit the dashboard and enter your Guild ID to deploy Glory Bots.",
                    )
                    send_email_async(s_row, email, subj, txt, htm)
                if send_verify_mail:
                    v_subj = "FFGLORY — Account Verified"
                    v_txt = (
                        f"Hello {u_after['username']},\n\n"
                        f"Admin has verified your FFGLORY account!\n"
                        f"Wallet Balance: {u_after['credits']} Credits\n"
                        f"Website Access: {'Unlocked' if u_after['has_website_access'] else 'Ready'}"
                    )
                    v_htm = build_clean_email_html(
                        "Account Verified",
                        f"Hello <strong>{html_lib.escape(str(u_after['username']))}</strong>, Admin has verified your FFGLORY account!",
                        "Wallet Balance",
                        f"{u_after['credits']} Credits",
                        f"Website Access: {'Unlocked' if u_after['has_website_access'] else 'Ready'}.",
                    )
                    send_email_async(s_row, email, v_subj, v_txt, v_htm)
            else:
                email_sent = False
                email_detail = "Email sender not configured"

        resp_payload: dict = {"ok": True, "user": serialize_user(u_after)}
        if email_sent is not None:
            resp_payload["emailSent"] = bool(email_sent)
            resp_payload["emailQueued"] = email_queued
            resp_payload["emailDetail"] = email_detail
        self.send_json(HTTPStatus.OK, resp_payload)

    def _handle_admin_settings(self, body: dict, adm_tok: str = "") -> None:
        with DB_LOCK:
            pre = batch_query(
                [
                    ("SELECT token FROM admin_sessions WHERE token = ?", (adm_tok,)),
                    ("SELECT * FROM settings WHERE id = 1", ()),
                ]
            )
            if not pre[0]:
                self.send_json(HTTPStatus.UNAUTHORIZED, {"ok": False, "error": "Admin authentication required"})
                return
            s_row = pre[1][0]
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
            tg_token = _clean_env_or_db(str(raw_tg_token))[:80] if raw_tg_token is not None else s_row["telegram_bot_token"]

            raw_tg_chat = body.get("telegramChatId")
            tg_chat = _clean_env_or_db(str(raw_tg_chat))[:64] if raw_tg_chat is not None else s_row["telegram_chat_id"]

            raw_gas = body.get("gmailWebhookUrl")
            gas_url = normalize_gas_url(str(raw_gas)[:300]) if raw_gas is not None else s_row["gmail_webhook_url"]

            raw_brevo = body.get("brevoApiKey")
            brevo_key = str(raw_brevo).strip()[:160] if raw_brevo is not None and str(raw_brevo).strip() else s_row["brevo_api_key"]

            raw_smtp = body.get("gmailAppPassword")
            smtp_pass = str(raw_smtp).strip()[:64] if raw_smtp is not None and str(raw_smtp).strip() else s_row["gmail_app_password"]

            w_res = batch_query(
                [
                    (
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
                    ),
                    ("SELECT * FROM settings WHERE id = 1", ()),
                ]
            )
            CONN.commit()
            new_s_row = w_res[1][0]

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
            f"Hello,\n\nThis is a test email from the FFGLORY dashboard (From: {s_row['support_email']}). OTP and order confirmation emails are ready!",
        )
        self.send_json(HTTPStatus.OK if ok else HTTPStatus.BAD_REQUEST, {"ok": ok, "detail": info, "error": "" if ok else info})

    def _handle_admin_telegram_detect(self, body: dict) -> None:
        with DB_LOCK:
            s_row = CONN.execute("SELECT * FROM settings WHERE id = 1").fetchone()
            _, eff_token, _ = effective_alert_config(s_row)
        tg_token = (str(body.get("telegramBotToken", "")).strip() or eff_token).strip()
        if not re.fullmatch(r"\d{5,15}:[A-Za-z0-9_-]{20,64}", tg_token):
            self.send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": "Please enter a valid Telegram Bot Token or set it in Server Env."})
            return

        bot_username = ""
        try:
            with urllib.request.urlopen(f"https://api.telegram.org/bot{tg_token}/getMe", timeout=6) as r:
                me = json.loads(r.read().decode("utf-8"))
                bot_username = (me.get("result") or {}).get("username", "")
        except Exception as e:
            self.send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": f"Failed to verify Telegram Bot Token: {e}"})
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
                        "error": f"A webhook ({hook_url or 'active'}) is set on @{bot_username or 'Bot'}. Enter your Chat ID via @userinfobot.",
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
                {"ok": False, "botUsername": bot_username, "error": f"Open @{bot_username} in Telegram and send /start first, then tap Detect."},
            )
            return

        body_tok = str(body.get("telegramBotToken", "")).strip()
        with DB_LOCK:
            if body_tok:
                CONN.execute("UPDATE settings SET telegram_bot_token = ?, telegram_chat_id = ? WHERE id = 1", (body_tok, found_chat))
            else:
                CONN.execute("UPDATE settings SET telegram_chat_id = ? WHERE id = 1", (found_chat,))
            CONN.commit()
        ok_send, send_msg = send_telegram_text(tg_token, found_chat, "✅ FFGLORY Alerts Connected! New orders will appear here automatically.")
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
            self.send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": "Please set Telegram Token + Chat ID or an ntfy Topic first."})
            return
        status = HTTPStatus.OK if any_ok else HTTPStatus.BAD_REQUEST
        self.send_json(status, {"ok": any_ok, "detail": " | ".join(results), "error": " | ".join(results) if not any_ok else ""})

    def _require_admin_user_row(self) -> tuple[sqlite3.Row | None, sqlite3.Row | None]:
        tok = self.get_user_token()
        if not tok:
            return None, None
        res = batch_query(
            [
                ("SELECT * FROM settings WHERE id = 1", ()),
                ("SELECT u.* FROM user_sessions s JOIN users u ON u.email = s.email WHERE s.token = ?", (tok,)),
            ]
        )
        s_row = res[0][0]
        u_row = res[1][0] if res[1] else None
        if u_row is None:
            return None, None
        adm_emails = {normalize_email(s_row["admin_email"]), DEFAULT_ADMIN_EMAIL}
        if not (bool(u_row["is_admin"]) or normalize_email(u_row["email"]) in adm_emails):
            return None, None
        return u_row, s_row

    def _handle_admin_webauthn_register_options(self, adm_tok: str, body: dict | None = None) -> None:
        _, rp_id = _extract_rp_context(self.headers)
        if not rp_id:
            self.send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": "Cannot determine host RP ID."})
            return
        mode = str((body or {}).get("mode") or "local").strip().lower()
        if mode not in ("local", "compat"):
            mode = "local"
        with DB_LOCK:
            adm_ok = CONN.execute("SELECT token FROM admin_sessions WHERE token = ?", (adm_tok,)).fetchone()
            u_row, _ = self._require_admin_user_row()
            if adm_ok is None or u_row is None:
                self.send_json(HTTPStatus.FORBIDDEN, {"ok": False, "error": "Admin session required."})
                return
            creds = CONN.execute("SELECT cred_id FROM admin_webauthn_credentials WHERE email = ?", (u_row["email"],)).fetchall()
            ch_b64 = _b64u_encode(secrets.token_bytes(32))
            now_ts = int(time.time())
            batch_query(
                [
                    ("DELETE FROM webauthn_challenges WHERE expires_at < ?", (now_ts,)),
                    ("INSERT INTO webauthn_challenges (challenge, kind, email, rp_id, expires_at) VALUES (?, 'register', ?, ?, ?)", (ch_b64, u_row["email"], rp_id, now_ts + 240)),
                ]
            )
            CONN.commit()
        opts = _build_webauthn_register_options(u_row["email"], u_row["username"], rp_id, ch_b64, [], mode=mode)
        self.send_json(
            HTTPStatus.OK,
            {"ok": True, "mode": mode, "registeredCount": len(creds), "hasCredential": bool(creds), "publicKey": opts},
        )

    def _handle_admin_webauthn_register_verify(self, body: dict, adm_tok: str) -> None:
        _, rp_id = _extract_rp_context(self.headers)
        cred_id = str(body.get("id") or "").strip()
        raw_cd = str(body.get("clientDataJSON") or "").strip()
        raw_att = str(body.get("attestationObject") or "").strip()
        if not cred_id or not raw_cd or not raw_att:
            self.send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": "Incomplete WebAuthn registration payload."})
            return
        try:
            cd_bytes = _b64u_decode(raw_cd)
            cd = json.loads(cd_bytes.decode("utf-8"))
            att_bytes = _b64u_decode(raw_att)
            att_obj, _ = _cbor_decode_item(att_bytes, 0)
            auth_data = att_obj.get("authData") if isinstance(att_obj, dict) else None
            if not isinstance(auth_data, (bytes, bytearray)) or len(auth_data) < 55:
                raise ValueError("Invalid authenticator data")
        except Exception:
            self.send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": "Invalid WebAuthn attestation format."})
            return

        if cd.get("type") != "webauthn.create":
            self.send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": "Invalid WebAuthn ceremony type."})
            return
        challenge_b64 = str(cd.get("challenge") or "")
        cd_origin = str(cd.get("origin") or "")

        with DB_LOCK:
            adm_ok = CONN.execute("SELECT token FROM admin_sessions WHERE token = ?", (adm_tok,)).fetchone()
            u_row, _ = self._require_admin_user_row()
            if adm_ok is None or u_row is None:
                self.send_json(HTTPStatus.FORBIDDEN, {"ok": False, "error": "Admin session required."})
                return
            ch_row = CONN.execute(
                "SELECT * FROM webauthn_challenges WHERE challenge = ? AND kind = 'register' AND email = ?",
                (challenge_b64, u_row["email"]),
            ).fetchone()
            if ch_row is None:
                self.send_json(HTTPStatus.UNAUTHORIZED, {"ok": False, "error": "Registration challenge expired."})
                return
            CONN.execute("DELETE FROM webauthn_challenges WHERE challenge = ?", (challenge_b64,))
            expected_rp = ch_row["rp_id"] or rp_id
            if int(time.time()) > int(ch_row["expires_at"]) or not _is_valid_webauthn_origin(cd_origin, expected_rp):
                CONN.commit()
                self.send_json(HTTPStatus.UNAUTHORIZED, {"ok": False, "error": "Origin or challenge mismatch."})
                return

            if auth_data[:32] != hashlib.sha256(expected_rp.encode("utf-8")).digest():
                CONN.commit()
                self.send_json(HTTPStatus.UNAUTHORIZED, {"ok": False, "error": "RP ID verification failed."})
                return
            flags = auth_data[32]
            if (flags & 0x45) != 0x45:
                CONN.commit()
                self.send_json(HTTPStatus.UNAUTHORIZED, {"ok": False, "error": "User verification & attested key required."})
                return
            sign_count = int.from_bytes(auth_data[33:37], "big")
            cid_len = int.from_bytes(auth_data[53:55], "big")
            if len(auth_data) < 55 + cid_len + 10:
                CONN.commit()
                self.send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": "Missing attested public key."})
                return
            att_cid_b64 = _b64u_encode(auth_data[55 : 55 + cid_len])
            try:
                cose_key, _ = _cbor_decode_item(auth_data, 55 + cid_len)
                if not isinstance(cose_key, dict):
                    raise ValueError("Invalid COSE key")
                kty = cose_key.get(1)
                alg = cose_key.get(3)
                if kty == 2 and alg == -7 and cose_key.get(-1) == 1:
                    xb = cose_key.get(-2)
                    yb = cose_key.get(-3)
                    if not isinstance(xb, (bytes, bytearray)) or not isinstance(yb, (bytes, bytearray)) or len(xb) != 32 or len(yb) != 32:
                        raise ValueError("Invalid P-256 coordinates")
                    x_int = int.from_bytes(xb, "big")
                    y_int = int.from_bytes(yb, "big")
                    if not _p256_on_curve(x_int, y_int):
                        raise ValueError("Public key point not on curve")
                    stored_x = f"{x_int:064x}"
                    stored_y = f"{y_int:064x}"
                elif kty == 3 and alg == -257:
                    nb = cose_key.get(-1)
                    eb = cose_key.get(-2)
                    if not isinstance(nb, (bytes, bytearray)) or not isinstance(eb, (bytes, bytearray)) or len(nb) < 128:
                        raise ValueError("Invalid RSA modulus/exponent")
                    stored_x = "rsa:" + bytes(nb).hex()
                    stored_y = bytes(eb).hex()
                else:
                    raise ValueError("Only ES256 (-7) or RS256 (-257) keys supported")
            except Exception as exc:
                CONN.commit()
                self.send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": f"Unsupported biometric key: {exc}"})
                return

            final_cid = att_cid_b64 or cred_id
            CONN.execute(
                """
                INSERT INTO admin_webauthn_credentials (cred_id, email, pub_x, pub_y, sign_count, created_at)
                VALUES (?, ?, ?, ?, ?, ?)
                ON CONFLICT(cred_id) DO UPDATE SET pub_x = excluded.pub_x, pub_y = excluded.pub_y, sign_count = excluded.sign_count
                """,
                (final_cid, u_row["email"], stored_x, stored_y, sign_count, utc_now_iso()),
            )
            CONN.commit()
        self.send_json(HTTPStatus.OK, {"ok": True, "credId": final_cid})

    def _handle_admin_webauthn_login_options(self) -> None:
        _, rp_id = _extract_rp_context(self.headers)
        if not rp_id:
            self.send_json(HTTPStatus.OK, {"ok": True, "available": False})
            return
        with DB_LOCK:
            u_row, _ = self._require_admin_user_row()
            if u_row is None:
                self.send_json(HTTPStatus.FORBIDDEN, {"ok": False, "error": "Admin Panel is restricted to the authorized Admin email only."})
                return
            creds = CONN.execute("SELECT cred_id FROM admin_webauthn_credentials WHERE email = ?", (u_row["email"],)).fetchall()
            if not creds:
                self.send_json(HTTPStatus.OK, {"ok": True, "available": False})
                return
            ch_b64 = _b64u_encode(secrets.token_bytes(32))
            now_ts = int(time.time())
            batch_query(
                [
                    ("DELETE FROM webauthn_challenges WHERE expires_at < ?", (now_ts,)),
                    ("INSERT INTO webauthn_challenges (challenge, kind, email, rp_id, expires_at) VALUES (?, 'login', ?, ?, ?)", (ch_b64, u_row["email"], rp_id, now_ts + 240)),
                ]
            )
            CONN.commit()
            cred_ids = [r["cred_id"] for r in creds]
        self.send_json(
            HTTPStatus.OK,
            {"ok": True, "available": True, "publicKey": _build_webauthn_login_options(rp_id, ch_b64, cred_ids)},
        )

    def _handle_admin_webauthn_login_verify(self, body: dict) -> None:
        _, rp_id = _extract_rp_context(self.headers)
        cred_id = str(body.get("id") or "").strip()
        raw_cd = str(body.get("clientDataJSON") or "").strip()
        raw_auth = str(body.get("authenticatorData") or "").strip()
        raw_sig = str(body.get("signature") or "").strip()
        if not cred_id or not raw_cd or not raw_auth or not raw_sig:
            self.send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": "Incomplete WebAuthn assertion payload."})
            return
        try:
            cd_bytes = _b64u_decode(raw_cd)
            cd = json.loads(cd_bytes.decode("utf-8"))
            auth_bytes = _b64u_decode(raw_auth)
            sig_bytes = _b64u_decode(raw_sig)
        except Exception:
            self.send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": "Invalid WebAuthn assertion encoding."})
            return

        if cd.get("type") != "webauthn.get" or len(auth_bytes) < 37:
            self.send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": "Invalid WebAuthn assertion."})
            return
        challenge_b64 = str(cd.get("challenge") or "")
        cd_origin = str(cd.get("origin") or "")

        with DB_LOCK:
            u_row, _ = self._require_admin_user_row()
            if u_row is None:
                self.send_json(HTTPStatus.FORBIDDEN, {"ok": False, "error": "Admin Panel is restricted to the authorized Admin email only."})
                return
            pre = batch_query(
                [
                    ("SELECT * FROM webauthn_challenges WHERE challenge = ? AND kind = 'login' AND email = ?", (challenge_b64, u_row["email"])),
                    ("SELECT * FROM admin_webauthn_credentials WHERE cred_id = ? AND email = ?", (cred_id, u_row["email"])),
                ]
            )
            ch_row = pre[0][0] if pre[0] else None
            cred_row = pre[1][0] if pre[1] else None
            if ch_row is None or cred_row is None:
                self.send_json(HTTPStatus.UNAUTHORIZED, {"ok": False, "error": "Unknown biometric credential or expired challenge."})
                return
            CONN.execute("DELETE FROM webauthn_challenges WHERE challenge = ?", (challenge_b64,))
            expected_rp = ch_row["rp_id"] or rp_id
            if int(time.time()) > int(ch_row["expires_at"]) or not _is_valid_webauthn_origin(cd_origin, expected_rp):
                CONN.commit()
                self.send_json(HTTPStatus.UNAUTHORIZED, {"ok": False, "error": "Origin verification failed."})
                return
            if auth_bytes[:32] != hashlib.sha256(expected_rp.encode("utf-8")).digest():
                CONN.commit()
                self.send_json(HTTPStatus.UNAUTHORIZED, {"ok": False, "error": "RP ID verification failed."})
                return
            if (auth_bytes[32] & 0x05) != 0x05:
                CONN.commit()
                self.send_json(HTTPStatus.UNAUTHORIZED, {"ok": False, "error": "Biometric verification required."})
                return
            new_cnt = int.from_bytes(auth_bytes[33:37], "big")
            old_cnt = int(cred_row["sign_count"])
            if old_cnt > 0 and new_cnt > 0 and new_cnt <= old_cnt:
                CONN.commit()
                self.send_json(HTTPStatus.UNAUTHORIZED, {"ok": False, "error": "Biometric counter check failed."})
                return

            digest = hashlib.sha256(auth_bytes + hashlib.sha256(cd_bytes).digest()).digest()
            raw_px = str(cred_row["pub_x"])
            raw_py = str(cred_row["pub_y"])
            if raw_px.startswith("rsa:"):
                n_hex = raw_px[4:]
                sig_ok = _rs256_verify(int(n_hex, 16), len(n_hex) // 2, int(raw_py, 16), digest, sig_bytes)
            else:
                sig_ok = _p256_verify(int(raw_px, 16), int(raw_py, 16), digest, sig_bytes)
            if not sig_ok:
                CONN.commit()
                self.send_json(HTTPStatus.UNAUTHORIZED, {"ok": False, "error": "Biometric signature verification failed."})
                return

            adm_token = secrets.token_urlsafe(32)
            w_res = batch_query(
                [
                    ("UPDATE admin_webauthn_credentials SET sign_count = ? WHERE cred_id = ?", (new_cnt, cred_id)),
                    ("INSERT INTO admin_sessions (token, created_at) VALUES (?, ?)", (adm_token, utc_now_iso())),
                    ("UPDATE users SET is_verified = 1, has_website_access = 1, is_admin = 1 WHERE email = ?", (u_row["email"],)),
                    ("SELECT * FROM users WHERE email = ?", (u_row["email"],)),
                ]
            )
            CONN.commit()
            u_row = w_res[3][0]
        self.send_json(HTTPStatus.OK, {"ok": True, "token": adm_token, "user": serialize_user(u_row)})


def run() -> None:
    init_db()
    port = int(os.environ.get("PORT", "8000"))
    server = ThreadingHTTPServer(("0.0.0.0", port), DashboardHandler)
    print(f"FFGLORY server listening on 0.0.0.0:{port} (db: {'turso' if DB_IS_TURSO else DB_PATH})")
    server.serve_forever()


if __name__ == "__main__":
    run()
