"""Shared backend core for Daily Discipline Tracker (local SQLite + Vercel Upstash Redis).

Zero third-party dependencies: uses only Python's standard library so both local
execution (`server.py`) and Vercel Serverless Python Functions (`api/index.py`)
start cleanly without external pip installs.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import mimetypes
import os
import re
import secrets
import sqlite3
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler
from pathlib import Path
from typing import Any

BASE_DIR = Path(__file__).resolve().parent
DEFAULT_HTML = "daily_discipline_habit_tracker.html"
SESSION_TTL_SECONDS = 30 * 24 * 60 * 60  # 30 days
MAX_BODY_BYTES = 4 * 1024 * 1024  # 4 MB cap (safely under Vercel 4.5 MB limit)
MAX_EMAIL_LEN = 254
RATE_LIMIT_MAX_ATTEMPTS = 15
RATE_LIMIT_WINDOW_SECONDS = 900  # 15 minutes

ALLOWED_STATIC_EXTS = {
    ".html", ".css", ".js", ".json", ".png", ".jpg", ".jpeg", ".webp", ".gif", ".svg", ".ico"
}
EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")


class BackendUnavailableError(RuntimeError):
    """Raised when the configured storage backend cannot be reached or is missing."""


def load_local_env(root: Path = BASE_DIR) -> None:
    """Populate os.environ from local .env.local/.env files without overriding existing vars."""
    for name in (".env.local", ".env"):
        env_path = root / name
        if not env_path.is_file():
            continue
        try:
            lines = env_path.read_text(encoding="utf-8").splitlines()
        except OSError:
            continue
        for raw in lines:
            line = raw.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            key, value = line.split("=", 1)
            key = key.strip()
            value = value.strip().strip('"').strip("'")
            if key:
                os.environ.setdefault(key, value)


def hash_password(password: str) -> str:
    """Hash a password with a per-user random salt using scrypt (or PBKDF2 fallback)."""
    salt = secrets.token_bytes(16)
    if hasattr(hashlib, "scrypt"):
        dk = hashlib.scrypt(password.encode("utf-8"), salt=salt, n=16384, r=8, p=1, dklen=32)
        return f"scrypt${salt.hex()}${dk.hex()}"
    dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, 200_000)
    return f"pbkdf2${salt.hex()}${dk.hex()}"


def verify_password(password: str, stored_hash: str) -> bool:
    """Verify password in constant time against stored salted hash."""
    try:
        algo, salt_hex, expected_hex = stored_hash.split("$", 2)
        salt = bytes.fromhex(salt_hex)
        if algo == "scrypt" and hasattr(hashlib, "scrypt"):
            actual = hashlib.scrypt(password.encode("utf-8"), salt=salt, n=16384, r=8, p=1, dklen=32)
        elif algo == "pbkdf2":
            actual = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, 200_000)
        else:
            return False
        return hmac.compare_digest(actual.hex(), expected_hex)
    except (ValueError, TypeError):
        return False


def hash_token(token: str) -> str:
    """Hash opaque session bearer tokens with SHA-256 before persistence."""
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def hash_rate_key(client_ip: str, email: str) -> str:
    """Return a non-PII fixed-length key for login rate limiting."""
    return hashlib.sha256(f"{client_ip}|{email}".encode("utf-8")).hexdigest()[:32]


class BaseStore:
    """Abstract storage interface implemented by SQLiteStore and UpstashRedisStore."""

    kind = "base"
    configured = True

    def register_user(self, email: str, password_hash: str, now_ms: int) -> tuple[str | None, int, str]:
        raise NotImplementedError

    def get_user_by_email(self, email: str) -> dict[str, Any] | None:
        raise NotImplementedError

    def create_session(self, user_id: str, email: str) -> tuple[str, int]:
        raise NotImplementedError

    def authenticate_token_hash(self, token_hash: str) -> dict[str, str] | None:
        raise NotImplementedError

    def delete_session(self, token_hash: str) -> None:
        raise NotImplementedError

    def get_user_data(self, user_id: str) -> dict[str, Any]:
        raise NotImplementedError

    def save_user_data(
        self,
        user_id: str,
        records: dict[str, Any],
        studio: dict[str, Any],
        now_ms: int,
        studio_updated_at: int,
    ) -> None:
        raise NotImplementedError

    def is_login_blocked(self, rate_key: str) -> bool:
        return False

    def record_login_failure(self, rate_key: str) -> None:
        return None

    def clear_login_failures(self, rate_key: str) -> None:
        return None

    def close(self) -> None:
        return None


class SQLiteStore(BaseStore):
    """Thread-safe local SQLite persistence store for development use."""

    kind = "sqlite"
    configured = True

    def __init__(self, db_path: Path) -> None:
        self.db_path = db_path
        self._lock = threading.Lock()
        self._conn: sqlite3.Connection | None = None

    def _get_conn(self) -> sqlite3.Connection:
        if self._conn is None:
            conn = sqlite3.connect(str(self.db_path), check_same_thread=False)
            conn.row_factory = sqlite3.Row
            conn.execute("PRAGMA journal_mode=WAL;")
            conn.execute("PRAGMA foreign_keys=ON;")
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS users (
                    id TEXT PRIMARY KEY,
                    email TEXT UNIQUE NOT NULL,
                    password_hash TEXT NOT NULL,
                    created_at INTEGER NOT NULL
                );
                CREATE TABLE IF NOT EXISTS sessions (
                    token_hash TEXT PRIMARY KEY,
                    user_id TEXT NOT NULL,
                    expires_at INTEGER NOT NULL,
                    created_at INTEGER NOT NULL,
                    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
                );
                CREATE TABLE IF NOT EXISTS user_data (
                    user_id TEXT PRIMARY KEY,
                    records_json TEXT NOT NULL,
                    studio_json TEXT NOT NULL,
                    updated_at INTEGER NOT NULL,
                    studio_updated_at INTEGER NOT NULL,
                    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
                );
                CREATE TABLE IF NOT EXISTS auth_failures (
                    rate_key TEXT PRIMARY KEY,
                    attempts INTEGER NOT NULL,
                    reset_at INTEGER NOT NULL
                );
                """
            )
            conn.commit()
            self._conn = conn
        return self._conn

    def ensure_ready(self) -> None:
        with self._lock:
            self._get_conn()

    def register_user(self, email: str, password_hash: str, now_ms: int) -> tuple[str | None, int, str]:
        uid = secrets.token_hex(16)
        with self._lock:
            conn = self._get_conn()
            existing = conn.execute("SELECT id FROM users WHERE email = ?", (email,)).fetchone()
            if existing:
                return None, HTTPStatus.CONFLICT, "An account with this email already exists. Try Sign In."
            conn.execute(
                "INSERT INTO users (id, email, password_hash, created_at) VALUES (?, ?, ?, ?)",
                (uid, email, password_hash, now_ms),
            )
            conn.commit()
        return uid, HTTPStatus.CREATED, ""

    def get_user_by_email(self, email: str) -> dict[str, Any] | None:
        with self._lock:
            conn = self._get_conn()
            row = conn.execute(
                "SELECT id, email, password_hash FROM users WHERE email = ?",
                (email,),
            ).fetchone()
        if not row:
            return None
        return {
            "id": str(row["id"]),
            "email": str(row["email"]),
            "password_hash": str(row["password_hash"]),
        }

    def create_session(self, user_id: str, email: str) -> tuple[str, int]:
        now_ms = int(time.time() * 1000)
        expires_ms = now_ms + SESSION_TTL_SECONDS * 1000
        token = secrets.token_urlsafe(32)
        with self._lock:
            conn = self._get_conn()
            conn.execute(
                "INSERT INTO sessions (token_hash, user_id, expires_at, created_at) VALUES (?, ?, ?, ?)",
                (hash_token(token), user_id, expires_ms, now_ms),
            )
            conn.commit()
        return token, expires_ms

    def authenticate_token_hash(self, token_hash: str) -> dict[str, str] | None:
        now_ms = int(time.time() * 1000)
        with self._lock:
            conn = self._get_conn()
            row = conn.execute(
                """
                SELECT u.id AS user_id, u.email AS email, s.expires_at AS expires_at
                FROM sessions s
                JOIN users u ON u.id = s.user_id
                WHERE s.token_hash = ?
                """,
                (token_hash,),
            ).fetchone()
            if not row:
                return None
            if int(row["expires_at"]) <= now_ms:
                conn.execute("DELETE FROM sessions WHERE token_hash = ?", (token_hash,))
                conn.commit()
                return None
            return {"id": str(row["user_id"]), "email": str(row["email"]), "tokenHash": token_hash}

    def delete_session(self, token_hash: str) -> None:
        with self._lock:
            conn = self._get_conn()
            conn.execute("DELETE FROM sessions WHERE token_hash = ?", (token_hash,))
            conn.commit()

    def get_user_data(self, user_id: str) -> dict[str, Any]:
        with self._lock:
            conn = self._get_conn()
            row = conn.execute(
                "SELECT records_json, studio_json, updated_at, studio_updated_at FROM user_data WHERE user_id = ?",
                (user_id,),
            ).fetchone()
        if not row:
            return {"records": {}, "studio": {}, "updatedAt": 0, "studioUpdatedAt": 0}
        try:
            recs = json.loads(row["records_json"])
        except json.JSONDecodeError:
            recs = {}
        try:
            stud = json.loads(row["studio_json"])
        except json.JSONDecodeError:
            stud = {}
        return {
            "records": recs if isinstance(recs, dict) else {},
            "studio": stud if isinstance(stud, dict) else {},
            "updatedAt": int(row["updated_at"]),
            "studioUpdatedAt": int(row["studio_updated_at"]),
        }

    def save_user_data(
        self,
        user_id: str,
        records: dict[str, Any],
        studio: dict[str, Any],
        now_ms: int,
        studio_updated_at: int,
    ) -> None:
        records_json = json.dumps(records)
        studio_json = json.dumps(studio)
        with self._lock:
            conn = self._get_conn()
            conn.execute(
                """
                INSERT INTO user_data (user_id, records_json, studio_json, updated_at, studio_updated_at)
                VALUES (?, ?, ?, ?, ?)
                ON CONFLICT(user_id) DO UPDATE SET
                    records_json = excluded.records_json,
                    studio_json = excluded.studio_json,
                    updated_at = excluded.updated_at,
                    studio_updated_at = excluded.studio_updated_at
                """,
                (user_id, records_json, studio_json, now_ms, studio_updated_at),
            )
            conn.commit()

    def is_login_blocked(self, rate_key: str) -> bool:
        now_ms = int(time.time() * 1000)
        with self._lock:
            conn = self._get_conn()
            row = conn.execute(
                "SELECT attempts, reset_at FROM auth_failures WHERE rate_key = ?",
                (rate_key,),
            ).fetchone()
            if not row:
                return False
            if int(row["reset_at"]) <= now_ms:
                conn.execute("DELETE FROM auth_failures WHERE rate_key = ?", (rate_key,))
                conn.commit()
                return False
            return int(row["attempts"]) >= RATE_LIMIT_MAX_ATTEMPTS

    def record_login_failure(self, rate_key: str) -> None:
        now_ms = int(time.time() * 1000)
        reset_ms = now_ms + RATE_LIMIT_WINDOW_SECONDS * 1000
        with self._lock:
            conn = self._get_conn()
            conn.execute(
                """
                INSERT INTO auth_failures (rate_key, attempts, reset_at)
                VALUES (?, 1, ?)
                ON CONFLICT(rate_key) DO UPDATE SET
                    attempts = CASE WHEN auth_failures.reset_at <= ? THEN 1 ELSE auth_failures.attempts + 1 END,
                    reset_at = CASE WHEN auth_failures.reset_at <= ? THEN ? ELSE auth_failures.reset_at END
                """,
                (rate_key, reset_ms, now_ms, now_ms, reset_ms),
            )
            conn.commit()

    def clear_login_failures(self, rate_key: str) -> None:
        with self._lock:
            conn = self._get_conn()
            conn.execute("DELETE FROM auth_failures WHERE rate_key = ?", (rate_key,))
            conn.commit()

    def close(self) -> None:
        with self._lock:
            if self._conn is not None:
                self._conn.close()
                self._conn = None


class UpstashRedisStore(BaseStore):
    """Persistent REST-based Upstash Redis store for serverless Vercel deployments."""

    kind = "upstash"
    configured = True
    _prefix = "ddt:v1:"

    def __init__(self, rest_url: str, rest_token: str) -> None:
        self.rest_url = rest_url.rstrip("/")
        self.rest_token = rest_token

    def _cmd(self, *parts: Any) -> Any:
        payload = json.dumps(list(parts)).encode("utf-8")
        req = urllib.request.Request(
            self.rest_url,
            data=payload,
            method="POST",
            headers={
                "Authorization": f"Bearer {self.rest_token}",
                "Content-Type": "application/json",
            },
        )
        try:
            with urllib.request.urlopen(req, timeout=10) as resp:
                body = json.loads(resp.read().decode("utf-8"))
        except (urllib.error.HTTPError, urllib.error.URLError, TimeoutError, json.JSONDecodeError) as exc:
            raise BackendUnavailableError(f"Cloud database request failed ({type(exc).__name__}).") from exc
        if isinstance(body, dict) and body.get("error"):
            raise BackendUnavailableError("Cloud database returned an error.")
        return body.get("result") if isinstance(body, dict) else None

    def register_user(self, email: str, password_hash: str, now_ms: int) -> tuple[str | None, int, str]:
        uid = secrets.token_hex(16)
        user_doc = json.dumps({"id": uid, "email": email, "password_hash": password_hash, "created_at": now_ms})
        # NX guarantees atomic duplicate-email prevention
        res = self._cmd("SET", f"{self._prefix}user:email:{email}", user_doc, "NX")
        if res != "OK":
            return None, HTTPStatus.CONFLICT, "An account with this email already exists. Try Sign In."
        return uid, HTTPStatus.CREATED, ""

    def get_user_by_email(self, email: str) -> dict[str, Any] | None:
        raw = self._cmd("GET", f"{self._prefix}user:email:{email}")
        if not raw:
            return None
        try:
            data = json.loads(raw)
        except json.JSONDecodeError:
            return None
        if not isinstance(data, dict):
            return None
        return data

    def create_session(self, user_id: str, email: str) -> tuple[str, int]:
        now_ms = int(time.time() * 1000)
        expires_ms = now_ms + SESSION_TTL_SECONDS * 1000
        token = secrets.token_urlsafe(32)
        t_hash = hash_token(token)
        session_doc = json.dumps({"user_id": user_id, "email": email, "expires_at": expires_ms})
        self._cmd("SET", f"{self._prefix}session:{t_hash}", session_doc, "EX", str(SESSION_TTL_SECONDS))
        return token, expires_ms

    def authenticate_token_hash(self, token_hash: str) -> dict[str, str] | None:
        raw = self._cmd("GET", f"{self._prefix}session:{token_hash}")
        if not raw:
            return None
        try:
            sess = json.loads(raw)
        except json.JSONDecodeError:
            return None
        if not isinstance(sess, dict):
            return None
        if int(sess.get("expires_at") or 0) <= int(time.time() * 1000):
            self.delete_session(token_hash)
            return None
        return {"id": str(sess["user_id"]), "email": str(sess["email"]), "tokenHash": token_hash}

    def delete_session(self, token_hash: str) -> None:
        self._cmd("DEL", f"{self._prefix}session:{token_hash}")

    def get_user_data(self, user_id: str) -> dict[str, Any]:
        raw = self._cmd("GET", f"{self._prefix}data:{user_id}")
        if not raw:
            return {"records": {}, "studio": {}, "updatedAt": 0, "studioUpdatedAt": 0}
        try:
            doc = json.loads(raw)
        except json.JSONDecodeError:
            return {"records": {}, "studio": {}, "updatedAt": 0, "studioUpdatedAt": 0}
        if not isinstance(doc, dict):
            return {"records": {}, "studio": {}, "updatedAt": 0, "studioUpdatedAt": 0}
        recs = doc.get("records")
        stud = doc.get("studio")
        return {
            "records": recs if isinstance(recs, dict) else {},
            "studio": stud if isinstance(stud, dict) else {},
            "updatedAt": int(doc.get("updatedAt") or 0),
            "studioUpdatedAt": int(doc.get("studioUpdatedAt") or 0),
        }

    def save_user_data(
        self,
        user_id: str,
        records: dict[str, Any],
        studio: dict[str, Any],
        now_ms: int,
        studio_updated_at: int,
    ) -> None:
        doc = json.dumps(
            {
                "records": records,
                "studio": studio,
                "updatedAt": now_ms,
                "studioUpdatedAt": studio_updated_at,
            }
        )
        self._cmd("SET", f"{self._prefix}data:{user_id}", doc)

    def is_login_blocked(self, rate_key: str) -> bool:
        try:
            raw = self._cmd("GET", f"{self._prefix}rl:{rate_key}")
            return int(raw or 0) >= RATE_LIMIT_MAX_ATTEMPTS
        except (BackendUnavailableError, ValueError, TypeError):
            return False

    def record_login_failure(self, rate_key: str) -> None:
        key = f"{self._prefix}rl:{rate_key}"
        try:
            count = self._cmd("INCR", key)
            if int(count or 0) == 1:
                self._cmd("EXPIRE", key, str(RATE_LIMIT_WINDOW_SECONDS))
        except (BackendUnavailableError, ValueError, TypeError):
            pass

    def clear_login_failures(self, rate_key: str) -> None:
        try:
            self._cmd("DEL", f"{self._prefix}rl:{rate_key}")
        except BackendUnavailableError:
            pass


class MisconfiguredVercelStore(BaseStore):
    """Fail-closed store used on Vercel when cloud Redis env vars have not been connected yet."""

    kind = "unconfigured"
    configured = False

    def _fail(self) -> Any:
        raise BackendUnavailableError(
            "Cloud database not configured. Connect Upstash Redis in Vercel Storage and redeploy."
        )

    def register_user(self, email: str, password_hash: str, now_ms: int) -> tuple[str | None, int, str]:
        return self._fail()

    def get_user_by_email(self, email: str) -> dict[str, Any] | None:
        return self._fail()

    def create_session(self, user_id: str, email: str) -> tuple[str, int]:
        return self._fail()

    def authenticate_token_hash(self, token_hash: str) -> dict[str, str] | None:
        return self._fail()

    def delete_session(self, token_hash: str) -> None:
        return None

    def get_user_data(self, user_id: str) -> dict[str, Any]:
        return self._fail()

    def save_user_data(
        self,
        user_id: str,
        records: dict[str, Any],
        studio: dict[str, Any],
        now_ms: int,
        studio_updated_at: int,
    ) -> None:
        return self._fail()


_STORE_LOCK = threading.Lock()
_STORE_INSTANCE: BaseStore | None = None


def get_store() -> BaseStore:
    """Return singleton configured backend store (Upstash on Vercel, SQLite locally)."""
    global _STORE_INSTANCE
    with _STORE_LOCK:
        if _STORE_INSTANCE is not None:
            return _STORE_INSTANCE
        rest_url = (os.environ.get("UPSTASH_REDIS_REST_URL") or os.environ.get("KV_REST_API_URL") or "").strip()
        rest_token = (os.environ.get("UPSTASH_REDIS_REST_TOKEN") or os.environ.get("KV_REST_API_TOKEN") or "").strip()
        if rest_url and rest_token:
            _STORE_INSTANCE = UpstashRedisStore(rest_url, rest_token)
        elif os.environ.get("VERCEL"):
            _STORE_INSTANCE = MisconfiguredVercelStore()
        else:
            db_path = Path(os.environ.get("DB_PATH") or (BASE_DIR / "discipline_tracker.db"))
            store = SQLiteStore(db_path)
            store.ensure_ready()
            _STORE_INSTANCE = store
        return _STORE_INSTANCE


class TrackerAPIHandler(BaseHTTPRequestHandler):
    """HTTP handler for auth/sync API routes and optional local static serving."""

    server_version = "DailyDisciplineBackend/1.1"
    serve_static = False
    base_dir = BASE_DIR

    def log_message(self, fmt: str, *args: Any) -> None:
        sys.stderr.write(f"[server] {self.address_string()} - {fmt % args}\n")

    def _resolve_path(self) -> str:
        parsed = urllib.parse.urlsplit(self.path)
        path_only = parsed.path.rstrip("/") or "/"
        if path_only in ("/api", "/api/index", "/api/index.py"):
            qs = urllib.parse.parse_qs(parsed.query)
            route_vals = qs.get("__route")
            if route_vals and route_vals[0]:
                route = route_vals[0]
                if not route.startswith("/"):
                    route = f"/{route}"
                path_only = route.rstrip("/") or "/"
        return path_only

    def _client_ip(self) -> str:
        fwd = self.headers.get("X-Forwarded-For", "")
        if fwd:
            return fwd.split(",")[0].strip()
        return str(self.client_address[0] if self.client_address else "unknown")

    def _get_allowed_origin(self) -> str | None:
        origin = (self.headers.get("Origin") or "").strip()
        if not origin or origin == "null":
            return None
        parsed_origin = urllib.parse.urlsplit(origin)
        if parsed_origin.scheme not in ("http", "https") or not parsed_origin.netloc:
            return None

        host = (self.headers.get("X-Forwarded-Host") or self.headers.get("Host") or "").strip()
        if host and parsed_origin.netloc.lower() == host.lower():
            return origin

        extra = os.environ.get("ALLOWED_ORIGINS", "")
        if extra:
            allowed_set = {item.strip().rstrip("/").lower() for item in extra.split(",") if item.strip()}
            if origin.rstrip("/").lower() in allowed_set:
                return origin

        if not os.environ.get("VERCEL"):
            hostname = (parsed_origin.hostname or "").lower()
            if hostname in ("127.0.0.1", "localhost"):
                return origin

        return None

    def _send_security_headers(self) -> None:
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "strict-origin-when-cross-origin")
        self.send_header("Permissions-Policy", "camera=(), microphone=(), geolocation=()")

    def _send_cors_headers(self) -> None:
        self.send_header("Vary", "Origin")
        allowed_origin = self._get_allowed_origin()
        if allowed_origin:
            self.send_header("Access-Control-Allow-Origin", allowed_origin)
            self.send_header("Access-Control-Allow-Headers", "Content-Type, Authorization")
            self.send_header("Access-Control-Allow-Methods", "GET, POST, PUT, OPTIONS")

    def _send_json(self, status: int, payload: dict[str, Any]) -> None:
        raw = json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self._send_cors_headers()
        self._send_security_headers()
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(raw)

    def _read_json_body(self) -> tuple[dict[str, Any] | None, str | None]:
        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            return None, "Invalid Content-Length."
        if length <= 0 or length > MAX_BODY_BYTES:
            return None, "Request body empty or too large."
        try:
            data = json.loads(self.rfile.read(length).decode("utf-8"))
            if not isinstance(data, dict):
                return None, "JSON body must be an object."
            return data, None
        except (UnicodeDecodeError, json.JSONDecodeError):
            return None, "Invalid JSON payload."

    def _authenticate(self, store: BaseStore) -> dict[str, str] | None:
        auth_header = self.headers.get("Authorization")
        if not auth_header or not auth_header.startswith("Bearer "):
            return None
        token = auth_header[7:].strip()
        if not token or len(token) > 256:
            return None
        return store.authenticate_token_hash(hash_token(token))

    def _handle_safe(self, method: str) -> None:
        try:
            self._dispatch(method)
        except BackendUnavailableError as exc:
            sys.stderr.write(f"[backend] {exc}\n")
            self._send_json(HTTPStatus.SERVICE_UNAVAILABLE, {"ok": False, "error": str(exc)})
        except Exception as exc:
            sys.stderr.write(f"[backend] Unexpected error ({type(exc).__name__})\n")
            self._send_json(HTTPStatus.INTERNAL_SERVER_ERROR, {"ok": False, "error": "Internal server error."})

    def do_OPTIONS(self) -> None:
        self.send_response(HTTPStatus.NO_CONTENT)
        self._send_cors_headers()
        self._send_security_headers()
        self.end_headers()

    def do_GET(self) -> None:
        self._handle_safe("GET")

    def do_POST(self) -> None:
        self._handle_safe("POST")

    def do_PUT(self) -> None:
        self._handle_safe("PUT")

    def _dispatch(self, method: str) -> None:
        path_only = self._resolve_path()
        store = get_store()

        if method == "GET" and path_only == "/api/health":
            self._send_json(
                HTTPStatus.OK,
                {"ok": store.configured, "backend": store.kind, "configured": store.configured},
            )
            return

        if method == "GET" and path_only == "/api/auth/me":
            user = self._authenticate(store)
            if not user:
                self._send_json(HTTPStatus.UNAUTHORIZED, {"ok": False, "error": "Unauthorized."})
                return
            self._send_json(HTTPStatus.OK, {"ok": True, "user": {"id": user["id"], "email": user["email"]}})
            return

        if method == "GET" and path_only == "/api/sync":
            user = self._authenticate(store)
            if not user:
                self._send_json(
                    HTTPStatus.UNAUTHORIZED,
                    {"ok": False, "error": "Session expired — please sign in again."},
                )
                return
            data = store.get_user_data(user["id"])
            self._send_json(HTTPStatus.OK, {"ok": True, **data})
            return

        if method == "POST" and path_only == "/api/auth/register":
            body, err = self._read_json_body()
            if err or body is None:
                self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": err or "Bad request."})
                return
            email = str(body.get("email") or "").strip().lower()
            password = str(body.get("password") or "")
            if len(email) > MAX_EMAIL_LEN or not EMAIL_RE.match(email):
                self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": "Please enter a valid email address."})
                return
            if len(password) < 6 or len(password) > 256:
                self._send_json(
                    HTTPStatus.BAD_REQUEST,
                    {"ok": False, "error": "Password must be between 6 and 256 characters."},
                )
                return

            now_ms = int(time.time() * 1000)
            pw_hash = hash_password(password)
            uid, status, reg_err = store.register_user(email, pw_hash, now_ms)
            if not uid:
                self._send_json(status, {"ok": False, "error": reg_err})
                return

            token, expires_ms = store.create_session(uid, email)
            self._send_json(
                HTTPStatus.CREATED,
                {"ok": True, "token": token, "expiresAt": expires_ms, "user": {"id": uid, "email": email}},
            )
            return

        if method == "POST" and path_only == "/api/auth/login":
            body, err = self._read_json_body()
            if err or body is None:
                self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": err or "Bad request."})
                return
            email = str(body.get("email") or "").strip().lower()
            password = str(body.get("password") or "")
            if not email or len(email) > MAX_EMAIL_LEN or not password or len(password) > 256:
                self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": "Enter your email and password."})
                return

            rkey = hash_rate_key(self._client_ip(), email)
            if store.is_login_blocked(rkey):
                self._send_json(
                    HTTPStatus.TOO_MANY_REQUESTS,
                    {"ok": False, "error": "Too many failed login attempts. Try again in 15 minutes."},
                )
                return

            row = store.get_user_by_email(email)
            if not row or not verify_password(password, str(row.get("password_hash") or "")):
                store.record_login_failure(rkey)
                self._send_json(HTTPStatus.UNAUTHORIZED, {"ok": False, "error": "Incorrect email or password."})
                return

            store.clear_login_failures(rkey)
            uid = str(row["id"])
            user_email = str(row["email"])
            token, expires_ms = store.create_session(uid, user_email)
            self._send_json(
                HTTPStatus.OK,
                {"ok": True, "token": token, "expiresAt": expires_ms, "user": {"id": uid, "email": user_email}},
            )
            return

        if method == "POST" and path_only == "/api/auth/logout":
            user = self._authenticate(store)
            if user:
                store.delete_session(user["tokenHash"])
            self._send_json(HTTPStatus.OK, {"ok": True})
            return

        if method in ("POST", "PUT") and path_only == "/api/sync":
            self._handle_sync_save(store)
            return

        if method == "GET" and self.serve_static:
            self._serve_static(path_only)
            return

        self._send_json(HTTPStatus.NOT_FOUND, {"ok": False, "error": "Unknown endpoint."})

    def _handle_sync_save(self, store: BaseStore) -> None:
        user = self._authenticate(store)
        if not user:
            self._send_json(
                HTTPStatus.UNAUTHORIZED,
                {"ok": False, "error": "Session expired — please sign in again."},
            )
            return

        body, err = self._read_json_body()
        if err or body is None:
            self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": err or "Bad request."})
            return

        records_obj = body.get("records") if isinstance(body.get("records"), dict) else {}
        studio_obj = body.get("studio") if isinstance(body.get("studio"), dict) else {}
        now_ms = int(time.time() * 1000)
        try:
            studio_updated_at = int(body.get("studioUpdatedAt") or now_ms)
        except (TypeError, ValueError):
            studio_updated_at = now_ms

        store.save_user_data(user["id"], records_obj, studio_obj, now_ms, studio_updated_at)
        self._send_json(HTTPStatus.OK, {"ok": True, "updatedAt": now_ms})

    def _serve_static(self, path_only: str) -> None:
        if path_only == "/favicon.ico":
            self.send_response(HTTPStatus.NO_CONTENT)
            self._send_security_headers()
            self.end_headers()
            return

        rel_path = DEFAULT_HTML if path_only == "/" else path_only.lstrip("/")
        root_resolved = self.base_dir.resolve()
        target = (root_resolved / rel_path).resolve()
        try:
            target.relative_to(root_resolved)
        except ValueError:
            self.send_error(HTTPStatus.FORBIDDEN, "Forbidden")
            return

        if (
            target.name.startswith(".")
            or target.suffix.lower() not in ALLOWED_STATIC_EXTS
            or not target.is_file()
        ):
            self.send_error(HTTPStatus.NOT_FOUND, "Not Found")
            return

        content = target.read_bytes()
        mime_type, _ = mimetypes.guess_type(str(target))
        content_type = mime_type or "application/octet-stream"
        if content_type.startswith("text/") or content_type in ("application/javascript", "application/json"):
            content_type = f"{content_type}; charset=utf-8"

        self.send_response(HTTPStatus.OK)
        self._send_security_headers()
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(content)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(content)
