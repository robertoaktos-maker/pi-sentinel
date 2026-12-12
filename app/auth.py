"""Lightweight session authentication & token helpers for Pi-Sentinel (zero extra deps)."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import secrets
import time
from pathlib import Path
from typing import Any

from .config import DATA_DIR, ensure_dirs, load_settings, save_settings

SECRET_FILE = DATA_DIR / ".session_secret"
SESSION_COOKIE = "pi_sentinel_session"
SESSION_TTL_SEC = 7 * 86400  # 7 days


def _get_secret() -> bytes:
    ensure_dirs()
    if SECRET_FILE.exists():
        raw = SECRET_FILE.read_bytes().strip()
        if len(raw) >= 32:
            return raw
    secret = secrets.token_hex(32).encode("ascii")
    SECRET_FILE.write_bytes(secret)
    try:
        os.chmod(SECRET_FILE, 0o600)
    except OSError:
        pass
    return secret


def hash_password(password: str, salt: str | None = None) -> str:
    s = salt or secrets.token_hex(16)
    dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), s.encode("ascii"), 120_000)
    return f"pbkdf2_sha256${s}${dk.hex()}"


def verify_password(password: str, stored_hash: str) -> bool:
    if not stored_hash or not stored_hash.startswith("pbkdf2_sha256$"):
        return False
    parts = stored_hash.split("$")
    if len(parts) != 3:
        return False
    _, salt, expected = parts
    candidate = hash_password(password, salt).split("$")[2]
    return hmac.compare_digest(candidate, expected)


def ensure_auth_tokens() -> dict[str, Any]:
    """Ensure desk read-only token, watchdog token, and initial password hash exist."""
    s = load_settings()
    updates: dict[str, Any] = {}
    if not s.get("desk_token"):
        updates["desk_token"] = secrets.token_urlsafe(18)
    if not s.get("watchdog_token"):
        updates["watchdog_token"] = secrets.token_urlsafe(24)
    if not s.get("auth_password_hash"):
        # Initialize from configured AdGuard/Pi password if available, else fallback
        init_pw = s.get("adguard_pass") or os.environ.get("PI_SENTINEL_INIT_PASS") or "vision123"
        updates["auth_password_hash"] = hash_password(init_pw)
    if updates:
        return save_settings(updates)
    return s


def create_session_token(username: str) -> str:
    payload = {
        "u": username,
        "exp": int(time.time()) + SESSION_TTL_SEC,
    }
    raw = base64.urlsafe_b64encode(json.dumps(payload).encode("utf-8")).decode("ascii")
    sig = hmac.new(_get_secret(), raw.encode("ascii"), hashlib.sha256).hexdigest()
    return f"{raw}.{sig}"


def verify_session_token(token: str | None) -> str | None:
    if not token or "." not in token:
        return None
    raw, sig = token.rsplit(".", 1)
    expected = hmac.new(_get_secret(), raw.encode("ascii"), hashlib.sha256).hexdigest()
    if not hmac.compare_digest(sig, expected):
        return None
    try:
        payload = json.loads(base64.urlsafe_b64decode(raw.encode("ascii")).decode("utf-8"))
        if int(payload.get("exp", 0)) < int(time.time()):
            return None
        return str(payload.get("u") or "")
    except Exception:
        return None


def is_valid_desk_token(token: str | None) -> bool:
    if not token:
        return False
    expected = (load_settings().get("desk_token") or "").strip()
    return bool(expected and hmac.compare_digest(token.strip(), expected))


def is_valid_watchdog_token(token: str | None) -> bool:
    if not token:
        return False
    expected = (load_settings().get("watchdog_token") or "").strip()
    return bool(expected and hmac.compare_digest(token.strip(), expected))


# ==================== LOGIN BRUTE-FORCE PROTECTION ====================

_LOGIN_FAILS: dict[str, list[float]] = {}
_LOGIN_LOCKED_UNTIL: dict[str, float] = {}
LOGIN_MAX_ATTEMPTS = 5
LOGIN_WINDOW_SEC = 600   # 10 min
LOGIN_LOCK_SEC = 900     # 15 min


def check_login_rate_limit(ip: str) -> tuple[bool, int]:
    """Return (allowed, retry_after_sec)."""
    now = time.time()
    until = _LOGIN_LOCKED_UNTIL.get(ip, 0.0)
    if until > now:
        return False, max(1, int(until - now))
    if ip in _LOGIN_LOCKED_UNTIL:
        _LOGIN_LOCKED_UNTIL.pop(ip, None)
    return True, 0


def record_login_failure(ip: str) -> tuple[bool, int]:
    """Record a failed login attempt. Returns (just_locked, attempt_count)."""
    now = time.time()
    recent = [t for t in _LOGIN_FAILS.get(ip, []) if now - t <= LOGIN_WINDOW_SEC]
    recent.append(now)
    _LOGIN_FAILS[ip] = recent
    if len(recent) >= LOGIN_MAX_ATTEMPTS:
        _LOGIN_LOCKED_UNTIL[ip] = now + LOGIN_LOCK_SEC
        _LOGIN_FAILS[ip] = []
        return True, len(recent)
    return False, len(recent)


def clear_login_failures(ip: str) -> None:
    _LOGIN_FAILS.pop(ip, None)
    _LOGIN_LOCKED_UNTIL.pop(ip, None)


def get_login_guard_status() -> dict[str, Any]:
    now = time.time()
    locked = [
        {"ip": ip, "remaining_sec": int(until - now)}
        for ip, until in list(_LOGIN_LOCKED_UNTIL.items())
        if until > now
    ]
    return {
        "max_attempts": LOGIN_MAX_ATTEMPTS,
        "lock_minutes": LOGIN_LOCK_SEC // 60,
        "locked_ips": locked,
        "locked_count": len(locked),
    }
