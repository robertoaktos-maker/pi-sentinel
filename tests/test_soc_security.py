"""Automated security test suite for Pi-Sentinel SOC (Phase 3.1 & 3.2).

Runs using Python's built-in unittest (zero external dependencies):
    python -m unittest discover -s tests -v
"""

from __future__ import annotations

import base64
import json
import os
import tempfile
import unittest
from pathlib import Path

from app import ai_analyst, auth, config, db, priv_helper


class SocSecurityTestCase(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        base = Path(self._tmp.name)
        self._orig_paths = (
            config.BASE_DIR,
            config.DATA_DIR,
            config.SETTINGS_FILE,
            config.DB_FILE,
            db.DB_FILE,
            auth.DATA_DIR,
            auth.SECRET_FILE,
        )
        config.BASE_DIR = base
        config.DATA_DIR = base / "data"
        config.SETTINGS_FILE = config.DATA_DIR / "settings.json"
        config.DB_FILE = config.DATA_DIR / "sentinel.db"
        db.DB_FILE = config.DB_FILE
        auth.DATA_DIR = config.DATA_DIR
        auth.SECRET_FILE = config.DATA_DIR / ".session_secret"
        os.environ.pop("PI_SENTINEL_INIT_PASS", None)
        db.init_db()

    def tearDown(self) -> None:
        (
            config.BASE_DIR,
            config.DATA_DIR,
            config.SETTINGS_FILE,
            config.DB_FILE,
            db.DB_FILE,
            auth.DATA_DIR,
            auth.SECRET_FILE,
        ) = self._orig_paths
        self._tmp.cleanup()

    def test_no_hardcoded_default_password_requires_setup(self) -> None:
        """Fresh install must never create 'vision123' and must require First-Run Setup."""
        self.assertTrue(auth.is_setup_required())
        self.assertEqual(db.count_users(), 0)
        self.assertIsNone(db.get_user("vision"))
        s = config.load_settings()
        self.assertEqual(s.get("auth_password_hash", ""), "")

    def test_legacy_user_migration_preserves_access(self) -> None:
        """Existing Pi installations with settings.json hash migrate seamlessly as admin."""
        legacy_hash = auth.hash_password("MinhaSenhaForte#2026")
        config.save_settings({"auth_user": "vision", "auth_password_hash": legacy_hash})
        self.assertFalse(auth.is_setup_required())
        u = db.get_user("vision")
        self.assertIsNotNone(u)
        self.assertEqual(u["role"], "admin")
        self.assertTrue(auth.verify_password("MinhaSenhaForte#2026", u["password_hash"]))
        logs = db.list_audit_logs(action="auth.legacy_migration")
        self.assertEqual(len(logs), 1)
        self.assertEqual(logs[0]["target"], "vision")

    def test_password_and_username_validation(self) -> None:
        self.assertFalse(auth.validate_password_strength("vision123")[0])
        self.assertFalse(auth.validate_password_strength("short1!")[0])
        self.assertFalse(auth.validate_password_strength("apenasletraslongas")[0])
        self.assertTrue(auth.validate_password_strength("SocSeguro#2026")[0])

        self.assertFalse(auth.validate_username("ab")[0])
        self.assertFalse(auth.validate_username("bad user!")[0])
        ok, norm = auth.validate_username("  Analista_01 ")
        self.assertTrue(ok)
        self.assertEqual(norm, "analista_01")

    def test_revocable_sessions_and_live_role_updates(self) -> None:
        db.create_user("operador", auth.hash_password("Operador#2026"), role="analyst")
        tok1, rec1 = auth.create_session("operador", "analyst", ip="192.168.0.55", user_agent="TestUA/1")
        tok2, rec2 = auth.create_session("operador", "analyst", ip="192.168.0.56", user_agent="TestUA/2")

        sess1 = auth.verify_session(tok1)
        self.assertIsNotNone(sess1)
        self.assertEqual(sess1["username"], "operador")
        self.assertEqual(sess1["role"], "analyst")

        # Live role downgrade takes effect immediately without re-login
        db.update_user("operador", role="viewer")
        sess1_after = auth.verify_session(tok1)
        self.assertIsNotNone(sess1_after)
        self.assertEqual(sess1_after["role"], "viewer")

        # Revoking other sessions keeps tok1 alive and invalidates tok2
        revoked = db.revoke_user_sessions("operador", except_jti=rec1["jti"])
        self.assertEqual(revoked, 1)
        self.assertIsNotNone(auth.verify_session(tok1))
        self.assertIsNone(auth.verify_session(tok2))

        # Logout revokes tok1
        auth.revoke_session_token(tok1)
        self.assertIsNone(auth.verify_session(tok1))

        # Disabled user cannot use any existing session
        tok3, _ = auth.create_session("operador", "viewer", ip="192.168.0.55")
        self.assertIsNotNone(auth.verify_session(tok3))
        db.update_user("operador", disabled=True)
        self.assertIsNone(auth.verify_session(tok3))

    def test_totp_rfc6238_and_verification(self) -> None:
        # RFC 6238 SHA-1 test vector: ASCII "12345678901234567890" at T=59 -> 287082 (6 digits)
        rfc_secret = base64.b32encode(b"12345678901234567890").decode("ascii")
        self.assertEqual(auth.compute_totp(rfc_secret, for_time=59), "287082")
        self.assertTrue(auth.verify_totp(rfc_secret, "287082", for_time=59))
        self.assertTrue(auth.verify_totp(rfc_secret, "287082", for_time=85))  # within +1 step window
        self.assertFalse(auth.verify_totp(rfc_secret, "000000", for_time=59))

        sec = auth.generate_totp_secret()
        uri = auth.build_totp_uri("admin", sec)
        self.assertTrue(uri.startswith("otpauth://totp/"))
        code = auth.compute_totp(sec, for_time=1_700_000_000)
        self.assertTrue(auth.verify_totp(sec, code, for_time=1_700_000_000))

    def test_rbac_matrix(self) -> None:
        self.assertEqual(auth.required_role_for_request("GET", "/api/overview"), "viewer")
        self.assertEqual(auth.required_role_for_request("GET", "/api/audit"), "analyst")
        self.assertEqual(auth.required_role_for_request("GET", "/api/settings"), "admin")
        self.assertEqual(auth.required_role_for_request("POST", "/api/settings"), "admin")
        self.assertEqual(auth.required_role_for_request("GET", "/api/users"), "admin")
        self.assertEqual(auth.required_role_for_request("POST", "/api/users"), "admin")
        self.assertEqual(auth.required_role_for_request("POST", "/api/lan/devices/aa:bb/quarantine"), "analyst")
        self.assertEqual(auth.required_role_for_request("POST", "/api/cameras"), "admin")
        self.assertEqual(auth.required_role_for_request("POST", "/api/cameras/1/analyze"), "analyst")
        self.assertEqual(auth.required_role_for_request("DELETE", "/api/cameras/1"), "admin")
        self.assertEqual(auth.required_role_for_request("POST", "/api/auth/logout"), "viewer")
        self.assertEqual(auth.required_role_for_request("POST", "/api/auth/password"), "viewer")

        self.assertFalse(auth.has_role("viewer", "analyst"))
        self.assertFalse(auth.has_role("analyst", "admin"))
        self.assertTrue(auth.has_role("analyst", "viewer"))
        self.assertTrue(auth.has_role("admin", "admin"))

    def test_csrf_same_origin_guard(self) -> None:
        self.assertTrue(auth.is_same_origin_request({"origin": "http://192.168.0.102:8000"}, "192.168.0.102:8000"))
        self.assertTrue(auth.is_same_origin_request({"origin": "https://192.168.0.102:8000"}, "192.168.0.102:8000"))
        self.assertFalse(auth.is_same_origin_request({"origin": "http://evil.example"}, "192.168.0.102:8000"))
        self.assertFalse(auth.is_same_origin_request({"origin": "null"}, "192.168.0.102:8000"))
        self.assertFalse(auth.is_same_origin_request({"sec-fetch-site": "cross-site"}, "192.168.0.102:8000"))
        self.assertFalse(
            auth.is_same_origin_request({"referer": "http://attacker.local/phish"}, "192.168.0.102:8000")
        )
        self.assertTrue(
            auth.is_same_origin_request({"referer": "http://192.168.0.102:8000/"}, "192.168.0.102:8000")
        )

    def test_audit_log_hash_chain_detects_tampering_and_deletion(self) -> None:
        e1 = db.add_audit_log("auth.setup_admin", actor="admin", role="admin", ip="192.168.0.55", target="admin")
        e2 = db.add_audit_log("users.create", actor="admin", role="admin", ip="192.168.0.55", target="soc1")
        e3 = db.add_audit_log("api.post", actor="soc1", role="analyst", ip="192.168.0.56", target="/api/lan/scan")

        self.assertEqual(e1["prev_hash"], db.AUDIT_GENESIS_HASH)
        self.assertEqual(e2["prev_hash"], e1["entry_hash"])
        self.assertEqual(e3["prev_hash"], e2["entry_hash"])

        res_ok = db.verify_audit_chain()
        self.assertTrue(res_ok["ok"])
        self.assertEqual(res_ok["total"], 3)
        self.assertIsNone(res_ok["first_broken_id"])

        # Tamper with entry #2 content directly in SQLite
        with db.get_conn() as conn:
            conn.execute("UPDATE audit_log SET target = 'fake_target' WHERE id = ?", (e2["id"],))
        res_tampered = db.verify_audit_chain()
        self.assertFalse(res_tampered["ok"])
        self.assertEqual(res_tampered["first_broken_id"], e2["id"])

        # Delete entry #2 directly in SQLite -> entry #3 prev_hash breaks immediately
        with db.get_conn() as conn:
            conn.execute("DELETE FROM audit_log WHERE id = ?", (e2["id"],))
        res_deleted = db.verify_audit_chain()
        self.assertFalse(res_deleted["ok"])
        self.assertEqual(res_deleted["first_broken_id"], e3["id"])

    def test_priv_helper_strict_allowlist(self) -> None:
        self.assertEqual(
            priv_helper.build_allowlisted_command("systemctl_restart", {"service": "AdGuardHome"}),
            ["systemctl", "restart", "AdGuardHome"],
        )
        self.assertEqual(
            priv_helper.build_allowlisted_command("ufw_deny_pi_services", {"ip": "192.168.0.77", "proto": "tcp"}),
            ["ufw", "insert", "1", "deny", "from", "192.168.0.77", "to", "any", "port", priv_helper.PROTECTED_TCP_PORTS, "proto", "tcp"],
        )
        # Reject non-allowlisted services, shell injection, public IPs, loopback, bad actions
        with self.assertRaises(ValueError):
            priv_helper.build_allowlisted_command("systemctl_restart", {"service": "ssh; id"})
        with self.assertRaises(ValueError):
            priv_helper.build_allowlisted_command("ufw_deny_pi_services", {"ip": "8.8.8.8", "proto": "tcp"})
        with self.assertRaises(ValueError):
            priv_helper.build_allowlisted_command("ufw_deny_pi_services", {"ip": "127.0.0.1", "proto": "tcp"})
        with self.assertRaises(ValueError):
            priv_helper.build_allowlisted_command("shell_exec", {"cmd": "whoami"})
        res_bad = priv_helper.execute_allowlisted_action("shell_exec", {"cmd": "whoami"})
        self.assertFalse(res_bad["ok"])

    def test_security_hardening_regressions(self) -> None:
        # 1. X-Forwarded-Proto spoofing rejected from non-loopback LAN clients
        self.assertFalse(auth.is_https_request("http", {"x-forwarded-proto": "https"}, client_ip="192.168.0.77"))
        self.assertTrue(auth.is_https_request("http", {"x-forwarded-proto": "https"}, client_ip="127.0.0.1"))
        self.assertTrue(auth.is_https_request("https", {}, client_ip="192.168.0.77"))

        # 2. URL scheme validation blocks non-HTTP schemes in AI client
        with self.assertRaises(ValueError):
            ai_analyst._post_json("file:///etc/passwd", {})

        # 3. Login failure tracker remains bounded under spoofed-IP floods
        for i in range(600):
            auth.record_login_failure(f"10.0.{i // 250}.{i % 250}")
        self.assertLessEqual(len(auth._LOGIN_FAILS), auth.LOGIN_MAP_MAX_ENTRIES + 1)

        # 4. Zero unsafe '${esc(...)}' inside onclick/onkeydown in app.js
        root = Path(__file__).resolve().parent.parent
        app_js = (root / "app" / "static" / "app.js").read_text(encoding="utf-8")
        unsafe = [
            ln for ln, line in enumerate(app_js.splitlines(), 1)
            if ("onclick=" in line or "onkeydown=" in line) and "'${esc(" in line
        ]
        self.assertEqual(unsafe, [])

        # 5. Zero stale hardcoded 192.168.0.100 remaining in app/
        stale_hits = []
        for p in (root / "app").rglob("*"):
            if p.is_file() and p.suffix in (".py", ".js", ".html"):
                if "192.168.0.100" in p.read_text(encoding="utf-8", errors="ignore"):
                    stale_hits.append(str(p.relative_to(root)))
        self.assertEqual(stale_hits, [])


if __name__ == "__main__":
    unittest.main()
