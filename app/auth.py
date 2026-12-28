"""SOC Authentication, RBAC, Revocable Sessions, Pure-Python TOTP (2FA) & CSRF helpers.

Zero external dependencies beyond Python standard library (ideal for Raspberry Pi 3B).
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import re
import secrets
import struct
import time
from typing import Any
from urllib.parse import quote, urlparse

from . import db
from .config import DATA_DIR, ensure_dirs, load_settings, save_settings

SECRET_FILE = DATA_DIR / ".session_secret"
SESSION_COOKIE = "pi_sentinel_session"
SESSION_TTL_SEC = 7 * 86400  # 7 days

VALID_ROLES = ("admin", "analyst", "viewer")
ROLE_LEVEL: dict[str, int] = {
    "viewer": 1,
    "analyst": 2,
    "admin": 3,
}

USERNAME_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{2,31}$")
WEAK_PASSWORDS = {
    "vision123",
    "admin123",
    "admin1234",
    "admin12345",
    "password123",
    "1234567890",
    "qwerty1234",
    "pisentinel",
    "pi-sentinel",
}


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


# ==================== PASSWORDS & USER VALIDATION ====================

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


def validate_username(username: str) -> tuple[bool, str]:
    uname = (username or "").strip().lower()
    if not USERNAME_RE.match(uname):
        return (
            False,
            "Usuário deve ter entre 3 e 32 caracteres (letras minúsculas, números, ponto, _ ou -).",
        )
    return True, uname


def validate_password_strength(password: str) -> tuple[bool, str]:
    pw = password or ""
    if len(pw) < 10:
        return False, "A senha deve ter pelo menos 10 caracteres."
    if pw.strip().lower() in WEAK_PASSWORDS:
        return False, "Senha muito comum/fraca. Escolha uma senha exclusiva."
    has_letter = any(ch.isalpha() for ch in pw)
    has_digit_or_sym = any(ch.isdigit() or not ch.isalnum() for ch in pw)
    if not (has_letter and has_digit_or_sym):
        return False, "A senha deve combinar letras com números ou símbolos."
    return True, ""


# ==================== BOOTSTRAP & LEGACY MIGRATION ====================

def _migrate_legacy_user_if_needed(settings: dict[str, Any]) -> None:
    """Seamlessly migrate legacy single-user settings.json hash to SQLite users table.

    Never creates a hardcoded fallback password (e.g. vision123). If no user and no
    legacy hash exist, the panel enters First-Run Setup mode unless PI_SENTINEL_INIT_PASS
    is explicitly provided via environment variable.
    """
    try:
        if db.count_users() > 0:
            return
    except Exception:
        db.init_db()
        if db.count_users() > 0:
            return

    legacy_user = (settings.get("auth_user") or "vision").strip().lower() or "admin"
    if not USERNAME_RE.match(legacy_user):
        legacy_user = "admin"
    legacy_hash = (settings.get("auth_password_hash") or "").strip()

    if legacy_hash and legacy_hash.startswith("pbkdf2_sha256$"):
        db.create_user(legacy_user, legacy_hash, role="admin")
        db.add_audit_log(
            "auth.legacy_migration",
            actor="system",
            role="system",
            target=legacy_user,
            status="ok",
            details={"role": "admin"},
        )
        return

    env_init_pw = (os.environ.get("PI_SENTINEL_INIT_PASS") or "").strip()
    if env_init_pw:
        db.create_user(legacy_user, hash_password(env_init_pw), role="admin")
        db.add_audit_log(
            "auth.env_bootstrap",
            actor="system",
            role="system",
            target=legacy_user,
            status="ok",
            details={"role": "admin"},
        )


def ensure_auth_tokens() -> dict[str, Any]:
    """Ensure desk token, watchdog token, and legacy user migration (never default passwords)."""
    s = load_settings()
    updates: dict[str, Any] = {}
    if not s.get("desk_token"):
        updates["desk_token"] = secrets.token_urlsafe(18)
    if not s.get("watchdog_token"):
        updates["watchdog_token"] = secrets.token_urlsafe(24)
    if updates:
        s = save_settings(updates)
    _migrate_legacy_user_if_needed(s)
    return s


def is_setup_required() -> bool:
    """True when no active admin user exists yet (First-Run Setup required)."""
    ensure_auth_tokens()
    return db.count_users() == 0


# ==================== REVOCABLE SESSIONS ====================

def _sign_payload(payload: dict[str, Any]) -> str:
    raw = base64.urlsafe_b64encode(json.dumps(payload, separators=(",", ":")).encode("utf-8")).decode("ascii")
    sig = hmac.new(_get_secret(), raw.encode("ascii"), hashlib.sha256).hexdigest()
    return f"{raw}.{sig}"


def _decode_signed_token(token: str | None) -> dict[str, Any] | None:
    if not token or "." not in token:
        return None
    raw, sig = token.rsplit(".", 1)
    expected = hmac.new(_get_secret(), raw.encode("ascii"), hashlib.sha256).hexdigest()
    if not hmac.compare_digest(sig, expected):
        return None
    try:
        payload = json.loads(base64.urlsafe_b64decode(raw.encode("ascii")).decode("utf-8"))
        if not isinstance(payload, dict):
            return None
        if int(payload.get("exp", 0)) < int(time.time()):
            return None
        return payload
    except Exception:
        return None


def create_session(
    username: str,
    role: str = "admin",
    *,
    ip: str = "",
    user_agent: str = "",
    ttl_sec: int = SESSION_TTL_SEC,
) -> tuple[str, dict[str, Any]]:
    """Create a revocable SQLite-backed session and return (cookie_token, session_record)."""
    uname = (username or "").strip().lower()
    r = (role or "viewer").strip().lower()
    if r not in VALID_ROLES:
        r = "viewer"
    jti = secrets.token_urlsafe(18)
    exp = int(time.time()) + int(ttl_sec)
    rec = db.create_session_record(jti, uname, r, ip, user_agent, exp)
    token = _sign_payload({"jti": jti, "u": uname, "r": r, "exp": exp})
    return token, rec


def create_session_token(username: str, role: str = "admin", ip: str = "", user_agent: str = "") -> str:
    """Compatibility helper returning only the signed cookie value."""
    token, _ = create_session(username, role, ip=ip, user_agent=user_agent)
    return token


def verify_session(token: str | None) -> dict[str, Any] | None:
    """Verify HMAC signature, expiration, non-revoked DB state, and active user status."""
    payload = _decode_signed_token(token)
    if not payload:
        return None
    jti = str(payload.get("jti") or "").strip()
    if not jti:
        return None
    sess = db.get_active_session(jti)
    if not sess:
        return None
    if sess.get("username") != str(payload.get("u") or "").strip().lower():
        return None
    return sess


def verify_session_token(token: str | None) -> str | None:
    """Return authenticated username or None."""
    sess = verify_session(token)
    return str(sess["username"]) if sess else None


def revoke_session_token(token: str | None) -> dict[str, Any] | None:
    """Revoke the session referenced by a signed cookie token and return its metadata."""
    payload = _decode_signed_token(token)
    if not payload:
        return None
    jti = str(payload.get("jti") or "").strip()
    if not jti:
        return None
    db.revoke_session(jti)
    return {"jti": jti, "username": str(payload.get("u") or ""), "role": str(payload.get("r") or "")}


# ==================== PURE-PYTHON TOTP (RFC 6238 / 2FA) ====================

def generate_totp_secret() -> str:
    """Generate a 160-bit Base32 secret (no padding) compatible with authenticator apps."""
    return base64.b32encode(secrets.token_bytes(20)).decode("ascii").rstrip("=")


def build_totp_uri(username: str, secret: str, issuer: str = "Pi-Sentinel SOC") -> str:
    label = quote(f"{issuer}:{username}")
    iss = quote(issuer)
    return f"otpauth://totp/{label}?secret={secret}&issuer={iss}&algorithm=SHA1&digits=6&period=30"


def compute_totp(secret: str, for_time: int | None = None, step: int = 30, digits: int = 6) -> str:
    clean = re.sub(r"[\s-]+", "", (secret or "").upper())
    if not clean:
        return ""
    pad = "=" * ((8 - (len(clean) % 8)) % 8)
    key = base64.b32decode(clean + pad, casefold=True)
    counter = int((for_time if for_time is not None else time.time()) // step)
    msg = struct.pack(">Q", counter)
    digest = hmac.new(key, msg, hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    code_int = (struct.unpack(">I", digest[offset : offset + 4])[0] & 0x7FFFFFFF) % (10**digits)
    return str(code_int).zfill(digits)


def verify_totp(secret: str, code: str, *, window: int = 1, for_time: int | None = None) -> bool:
    cleaned = re.sub(r"[\s-]+", "", (code or "").strip())
    if not cleaned.isdigit() or len(cleaned) != 6 or not secret:
        return False
    now = int(for_time if for_time is not None else time.time())
    for delta in range(-window, window + 1):
        expected = compute_totp(secret, for_time=now + delta * 30)
        if expected and hmac.compare_digest(cleaned, expected):
            return True
    return False


# ==================== RBAC & CSRF POLICY ====================

def has_role(user_role: str | None, required_role: str) -> bool:
    u_lvl = ROLE_LEVEL.get((user_role or "").strip().lower(), 0)
    req_lvl = ROLE_LEVEL.get((required_role or "admin").strip().lower(), 99)
    return u_lvl >= req_lvl


def required_role_for_request(method: str, path: str) -> str:
    """Return minimum RBAC role ('viewer' | 'analyst' | 'admin') for an authenticated request."""
    m = (method or "GET").upper()
    p = path or "/"

    # Self-service account routes available to any authenticated user
    if p in ("/api/auth/logout", "/api/auth/password", "/api/auth/me"):
        return "viewer"
    if p.startswith("/api/auth/totp/") or p.startswith("/api/auth/sessions"):
        return "viewer"

    # Admin-only endpoints (governance, system config, user management, backups)
    if p == "/api/settings" or p.startswith("/api/users") or p.startswith("/api/backups"):
        return "admin"
    if m != "GET":
        if p in (
            "/api/tailscale/login",
            "/api/auto-heal/config",
            "/api/quarantine/config",
            "/api/cameras",
            "/api/usb/rescan",
            "/api/lan/devices/purge-ghosts",
            "/api/telegram/test",
            "/api/system/outages/clear",
        ):
            return "admin"
        if m == "DELETE" and p.startswith("/api/cameras/"):
            return "admin"
        if p.startswith("/api/usb/mount/") or (p.startswith("/api/usb/") and p.endswith("/eject")):
            return "admin"

    # Audit trail & SIEM export: analysts and admins
    if p == "/api/audit" or p.startswith("/api/audit/") or p == "/api/siem/export":
        return "analyst"

    # Standard read-only pages & API GETs
    if m in ("GET", "HEAD", "OPTIONS"):
        return "viewer"

    # All other operational SOC actions (quarantine, triage, scans, AI, DNS, Wi-Fi)
    return "analyst"


def is_same_origin_request(headers: Any, expected_host: str) -> bool:
    """Lightweight CSRF defense for cookie-authenticated mutating requests."""
    sec_fetch_site = (headers.get("sec-fetch-site") or "").strip().lower()
    if sec_fetch_site == "cross-site":
        return False

    host = (expected_host or "").strip().lower()
    origin = (headers.get("origin") or "").strip()
    if origin:
        if origin.lower() == "null":
            return False
        parsed = urlparse(origin)
        origin_host = (parsed.netloc or "").strip().lower()
        return bool(origin_host and host and origin_host == host)

    referer = (headers.get("referer") or "").strip()
    if referer:
        parsed = urlparse(referer)
        ref_host = (parsed.netloc or "").strip().lower()
        return bool(ref_host and host and ref_host == host)

    # Non-browser API clients without Origin/Referer/Sec-Fetch-Site are allowed
    return True


def is_https_request(url_scheme: str, headers: Any, client_ip: str = "") -> bool:
    if (url_scheme or "").lower() == "https":
        return True
    # Only trust X-Forwarded-Proto when request comes from a local reverse proxy
    if (client_ip or "").strip() in ("127.0.0.1", "::1"):
        fwd = (headers.get("x-forwarded-proto") or "").split(",")[0].strip().lower()
        return fwd == "https"
    return False


# ==================== TOKENS (DESK & WATCHDOG) ====================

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
LOGIN_MAP_MAX_ENTRIES = 512


def _prune_login_maps(now: float) -> None:
    """Prevent unbounded memory growth on Pi 3B under spoofed-IP login floods."""
    for ip_k in list(_LOGIN_LOCKED_UNTIL.keys()):
        if _LOGIN_LOCKED_UNTIL[ip_k] <= now:
            _LOGIN_LOCKED_UNTIL.pop(ip_k, None)
    for ip_k in list(_LOGIN_FAILS.keys()):
        recent = [t for t in _LOGIN_FAILS[ip_k] if now - t <= LOGIN_WINDOW_SEC]
        if recent:
            _LOGIN_FAILS[ip_k] = recent
        else:
            _LOGIN_FAILS.pop(ip_k, None)
    while len(_LOGIN_FAILS) > LOGIN_MAP_MAX_ENTRIES:
        oldest = min(_LOGIN_FAILS, key=lambda k: max(_LOGIN_FAILS[k]) if _LOGIN_FAILS[k] else 0.0)
        _LOGIN_FAILS.pop(oldest, None)
    while len(_LOGIN_LOCKED_UNTIL) > LOGIN_MAP_MAX_ENTRIES:
        oldest = min(_LOGIN_LOCKED_UNTIL, key=lambda k: _LOGIN_LOCKED_UNTIL[k])
        _LOGIN_LOCKED_UNTIL.pop(oldest, None)


def check_login_rate_limit(ip: str) -> tuple[bool, int]:
    """Return (allowed, retry_after_sec)."""
    now = time.time()
    _prune_login_maps(now)
    until = _LOGIN_LOCKED_UNTIL.get(ip, 0.0)
    if until > now:
        return False, max(1, int(until - now))
    if ip in _LOGIN_LOCKED_UNTIL:
        _LOGIN_LOCKED_UNTIL.pop(ip, None)
    return True, 0


def record_login_failure(ip: str) -> tuple[bool, int]:
    """Record a failed login attempt. Returns (just_locked, attempt_count)."""
    now = time.time()
    _prune_login_maps(now)
    recent = [t for t in _LOGIN_FAILS.get(ip, []) if now - t <= LOGIN_WINDOW_SEC]
    recent.append(now)
    _LOGIN_FAILS[ip] = recent
    if len(recent) >= LOGIN_MAX_ATTEMPTS:
        _LOGIN_LOCKED_UNTIL[ip] = now + LOGIN_LOCK_SEC
        _LOGIN_FAILS.pop(ip, None)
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
