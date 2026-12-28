"""Lightweight SQLite storage for Pi-Sentinel (WAL mode, SD-card friendly)."""

from __future__ import annotations

import hashlib
import json
import re
import sqlite3
import threading
import time
from contextlib import contextmanager
from typing import Any, Iterator

from .config import DB_FILE, ensure_dirs

_DB_LOCK = threading.RLock()


@contextmanager
def get_conn() -> Iterator[sqlite3.Connection]:
    ensure_dirs()
    with _DB_LOCK:
        conn = sqlite3.connect(str(DB_FILE), timeout=15)
        conn.row_factory = sqlite3.Row
        try:
            yield conn
            conn.commit()
        finally:
            conn.close()


def init_db() -> None:
    with get_conn() as conn:
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("PRAGMA synchronous=NORMAL;")
        conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS lan_devices (
                mac TEXT PRIMARY KEY,
                ip TEXT,
                hostname TEXT,
                vendor TEXT,
                first_seen INTEGER,
                last_seen INTEGER,
                trusted INTEGER DEFAULT 0,
                notes TEXT DEFAULT ''
            );

            CREATE TABLE IF NOT EXISTS wifi_aps (
                bssid TEXT PRIMARY KEY,
                ssid TEXT,
                channel INTEGER,
                band TEXT,
                rssi INTEGER,
                encryption TEXT,
                first_seen INTEGER,
                last_seen INTEGER,
                trusted INTEGER DEFAULT 0,
                beacons INTEGER DEFAULT 1
            );

            CREATE TABLE IF NOT EXISTS alerts (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                ts INTEGER NOT NULL,
                category TEXT NOT NULL,
                severity TEXT NOT NULL,
                title TEXT NOT NULL,
                details TEXT DEFAULT '',
                source_id TEXT DEFAULT '',
                ai_analysis TEXT DEFAULT '',
                acknowledged INTEGER DEFAULT 0
            );

            CREATE INDEX IF NOT EXISTS idx_alerts_ts ON alerts(ts DESC);
            CREATE INDEX IF NOT EXISTS idx_alerts_source ON alerts(source_id, ts DESC);

            CREATE TABLE IF NOT EXISTS dns_events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                ts INTEGER NOT NULL,
                client TEXT,
                domain TEXT,
                reason TEXT,
                score REAL,
                blocked INTEGER DEFAULT 0
            );
            CREATE INDEX IF NOT EXISTS idx_dns_ts ON dns_events(ts DESC);

            CREATE TABLE IF NOT EXISTS timeline_events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                ts INTEGER NOT NULL,
                kind TEXT NOT NULL,
                severity TEXT NOT NULL,
                title TEXT NOT NULL,
                question TEXT DEFAULT '',
                evidence TEXT DEFAULT '{}',
                entity_type TEXT DEFAULT '',
                entity_id TEXT DEFAULT '',
                status TEXT DEFAULT 'open',
                source_id TEXT DEFAULT '',
                sensor TEXT DEFAULT '',
                category TEXT DEFAULT 'inventario',
                confidence TEXT DEFAULT 'observado',
                impact TEXT DEFAULT 'Sem evidência de impacto operacional',
                situation TEXT DEFAULT 'em_analise',
                last_check_result TEXT DEFAULT '{}'
            );
            CREATE INDEX IF NOT EXISTS idx_timeline_ts ON timeline_events(ts DESC);
            CREATE INDEX IF NOT EXISTS idx_timeline_source ON timeline_events(source_id, ts DESC);

            CREATE TABLE IF NOT EXISTS wifi_inventory (
                bssid TEXT PRIMARY KEY,
                ssid TEXT NOT NULL,
                ap_name TEXT DEFAULT '',
                ap_role TEXT DEFAULT 'roteador',
                band TEXT DEFAULT '',
                expected_security TEXT DEFAULT '',
                notes TEXT DEFAULT '',
                added_at INTEGER
            );

            CREATE TABLE IF NOT EXISTS action_history (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                ts INTEGER NOT NULL,
                event_id INTEGER,
                action_name TEXT NOT NULL,
                status TEXT NOT NULL,
                before_test TEXT DEFAULT '{}',
                after_test TEXT DEFAULT '{}',
                summary TEXT DEFAULT ''
            );
            CREATE INDEX IF NOT EXISTS idx_action_ts ON action_history(ts DESC);

            CREATE TABLE IF NOT EXISTS wan_metrics (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                ts INTEGER NOT NULL,
                gw_ok INTEGER,
                gw_ms REAL,
                wan_ok INTEGER,
                wan_ms REAL,
                dns_ok INTEGER,
                dns_ms REAL,
                code TEXT
            );
            CREATE INDEX IF NOT EXISTS idx_wan_ts ON wan_metrics(ts DESC);

            CREATE TABLE IF NOT EXISTS quarantined_devices (
                mac TEXT PRIMARY KEY,
                ip TEXT NOT NULL,
                reason TEXT DEFAULT '',
                source TEXT DEFAULT 'manual',
                created_at INTEGER NOT NULL,
                updated_at INTEGER NOT NULL,
                active INTEGER DEFAULT 1,
                portal_hits INTEGER DEFAULT 0,
                last_hit_ts INTEGER DEFAULT 0
            );

            CREATE TABLE IF NOT EXISTS honeypot_hits (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                ts INTEGER NOT NULL,
                src_ip TEXT,
                mac TEXT,
                vendor TEXT,
                port INTEGER,
                service TEXT,
                payload TEXT
            );
            CREATE INDEX IF NOT EXISTS idx_hp_ts ON honeypot_hits(ts DESC);

            CREATE TABLE IF NOT EXISTS speed_tests (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                ts INTEGER NOT NULL,
                download_mbps REAL,
                upload_mbps REAL,
                ping_ms REAL,
                server TEXT DEFAULT '',
                public_ip TEXT DEFAULT '',
                ok INTEGER DEFAULT 1,
                error TEXT DEFAULT ''
            );
            CREATE INDEX IF NOT EXISTS idx_speed_ts ON speed_tests(ts DESC);

            CREATE TABLE IF NOT EXISTS focus_timers (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                created_at INTEGER NOT NULL,
                expires_at INTEGER NOT NULL,
                label TEXT DEFAULT 'Modo Foco',
                service_ids TEXT NOT NULL,
                added_ids TEXT NOT NULL,
                active INTEGER DEFAULT 1
            );

            CREATE TABLE IF NOT EXISTS cameras (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT NOT NULL,
                ip TEXT NOT NULL,
                mac TEXT DEFAULT '',
                port INTEGER DEFAULT 554,
                rtsp_path TEXT DEFAULT '/onvif1',
                username TEXT DEFAULT 'admin',
                password TEXT DEFAULT '',
                enabled INTEGER DEFAULT 1,
                notes TEXT DEFAULT ''
            );

            CREATE TABLE IF NOT EXISTS pi_health_samples (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                ts INTEGER NOT NULL,
                temp_c REAL,
                ram_used_mb INTEGER,
                ram_total_mb INTEGER,
                load_1m REAL,
                throttled_hex TEXT NOT NULL DEFAULT '0x0',
                undervoltage_now INTEGER NOT NULL DEFAULT 0,
                throttled_now INTEGER NOT NULL DEFAULT 0
            );
            CREATE INDEX IF NOT EXISTS idx_pi_health_ts ON pi_health_samples(ts);

            CREATE TABLE IF NOT EXISTS users (
                username TEXT PRIMARY KEY,
                password_hash TEXT NOT NULL,
                role TEXT NOT NULL DEFAULT 'analyst',
                totp_secret TEXT DEFAULT '',
                totp_enabled INTEGER DEFAULT 0,
                disabled INTEGER DEFAULT 0,
                created_at INTEGER NOT NULL,
                updated_at INTEGER NOT NULL,
                last_login_at INTEGER DEFAULT 0,
                last_login_ip TEXT DEFAULT ''
            );

            CREATE TABLE IF NOT EXISTS sessions (
                jti TEXT PRIMARY KEY,
                username TEXT NOT NULL,
                role TEXT NOT NULL,
                ip TEXT DEFAULT '',
                user_agent TEXT DEFAULT '',
                created_at INTEGER NOT NULL,
                last_seen_at INTEGER NOT NULL,
                expires_at INTEGER NOT NULL,
                revoked INTEGER DEFAULT 0,
                revoked_at INTEGER DEFAULT 0
            );
            CREATE INDEX IF NOT EXISTS idx_sessions_user ON sessions(username, revoked, expires_at);

            CREATE TABLE IF NOT EXISTS audit_log (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                ts INTEGER NOT NULL,
                actor TEXT NOT NULL,
                role TEXT DEFAULT '',
                ip TEXT DEFAULT '',
                action TEXT NOT NULL,
                target TEXT DEFAULT '',
                status TEXT NOT NULL DEFAULT 'ok',
                details TEXT DEFAULT '{}',
                prev_hash TEXT NOT NULL,
                entry_hash TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_audit_ts ON audit_log(ts DESC);
            CREATE INDEX IF NOT EXISTS idx_audit_action ON audit_log(action, ts DESC);

            CREATE TABLE IF NOT EXISTS soc_cases (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                case_key TEXT NOT NULL,
                title TEXT NOT NULL,
                entity_id TEXT DEFAULT '',
                entity_type TEXT DEFAULT 'host',
                severity TEXT NOT NULL DEFAULT 'warn',
                risk_score INTEGER NOT NULL DEFAULT 30,
                status TEXT NOT NULL DEFAULT 'new',
                mitre_tactics TEXT DEFAULT '[]',
                mitre_techniques TEXT DEFAULT '[]',
                sensors TEXT DEFAULT '[]',
                event_count INTEGER NOT NULL DEFAULT 1,
                assignee TEXT DEFAULT '',
                notes TEXT DEFAULT '',
                created_at INTEGER NOT NULL,
                first_event_at INTEGER NOT NULL,
                triaged_at INTEGER DEFAULT 0,
                contained_at INTEGER DEFAULT 0,
                resolved_at INTEGER DEFAULT 0,
                updated_at INTEGER NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_soc_cases_status ON soc_cases(status, updated_at DESC);
            CREATE INDEX IF NOT EXISTS idx_soc_cases_entity ON soc_cases(entity_id, status, updated_at DESC);

            CREATE TABLE IF NOT EXISTS soc_case_events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                case_id INTEGER NOT NULL,
                ts INTEGER NOT NULL,
                sensor TEXT NOT NULL,
                kind TEXT NOT NULL,
                severity TEXT NOT NULL,
                title TEXT NOT NULL,
                mitre_id TEXT DEFAULT '',
                mitre_tactic TEXT DEFAULT '',
                details TEXT DEFAULT '{}'
            );
            CREATE INDEX IF NOT EXISTS idx_soc_case_events_case ON soc_case_events(case_id, ts DESC);

            CREATE TABLE IF NOT EXISTS siem_events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                ts INTEGER NOT NULL,
                source_type TEXT NOT NULL,
                source_host TEXT DEFAULT '',
                source_ip TEXT DEFAULT '',
                facility TEXT DEFAULT '',
                severity TEXT NOT NULL DEFAULT 'info',
                event_code TEXT DEFAULT '',
                mitre_id TEXT DEFAULT '',
                message TEXT NOT NULL,
                raw TEXT DEFAULT ''
            );
            CREATE INDEX IF NOT EXISTS idx_siem_ts ON siem_events(ts DESC);
            CREATE INDEX IF NOT EXISTS idx_siem_src ON siem_events(source_type, ts DESC);
            """
        )
        # Non-destructive migration for existing timeline_events tables
        existing_cols = {
            r["name"] for r in conn.execute("PRAGMA table_info(timeline_events)").fetchall()
        }
        cam_cols = {r["name"] for r in conn.execute("PRAGMA table_info(cameras)").fetchall()}
        if "mac" not in cam_cols:
            conn.execute("ALTER TABLE cameras ADD COLUMN mac TEXT DEFAULT ''")
        migrations = [
            ("sensor", "TEXT DEFAULT ''"),
            ("category", "TEXT DEFAULT 'inventario'"),
            ("confidence", "TEXT DEFAULT 'observado'"),
            ("impact", "TEXT DEFAULT 'Sem evidência de impacto operacional'"),
            ("situation", "TEXT DEFAULT 'em_analise'"),
            ("last_check_result", "TEXT DEFAULT '{}'"),
        ]
        for col, col_def in migrations:
            if col not in existing_cols:
                conn.execute(f"ALTER TABLE timeline_events ADD COLUMN {col} {col_def}")

        # Non-destructive migration for lan_devices (critical device watch + fingerprinting columns)
        lan_cols = {
            r["name"] for r in conn.execute("PRAGMA table_info(lan_devices)").fetchall()
        }
        lan_migrations = [
            ("watch_critical", "INTEGER DEFAULT 0"),
            ("device_type", "TEXT DEFAULT ''"),
            ("device_brand", "TEXT DEFAULT ''"),
            ("device_model", "TEXT DEFAULT ''"),
            ("fingerprint_evidence", "TEXT DEFAULT ''"),
            ("fingerprint_confidence", "TEXT DEFAULT ''"),
        ]
        for col, col_def in lan_migrations:
            if col not in lan_cols:
                conn.execute(f"ALTER TABLE lan_devices ADD COLUMN {col} {col_def}")


def add_alert(
    category: str,
    severity: str,
    title: str,
    details: str = "",
    source_id: str = "",
    dedupe_seconds: int = 300,
) -> dict[str, Any] | None:
    """Insert an alert unless an identical source_id was raised recently."""
    now = int(time.time())
    with get_conn() as conn:
        if source_id and dedupe_seconds > 0:
            row = conn.execute(
                "SELECT id FROM alerts WHERE source_id = ? AND ts >= ? LIMIT 1",
                (source_id, now - dedupe_seconds),
            ).fetchone()
            if row:
                return None
        cur = conn.execute(
            """
            INSERT INTO alerts (ts, category, severity, title, details, source_id)
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            (now, category, severity, title, details, source_id),
        )
        alert_id = cur.lastrowid
        # Keep DB lean on Raspberry Pi SD card
        conn.execute(
            "DELETE FROM alerts WHERE id NOT IN (SELECT id FROM alerts ORDER BY ts DESC LIMIT 500)"
        )
        return {
            "id": alert_id,
            "ts": now,
            "category": category,
            "severity": severity,
            "title": title,
            "details": details,
            "source_id": source_id,
            "ai_analysis": "",
            "acknowledged": 0,
        }


def update_alert_ai(alert_id: int, analysis: str) -> None:
    with get_conn() as conn:
        conn.execute("UPDATE alerts SET ai_analysis = ? WHERE id = ?", (analysis, alert_id))


def acknowledge_alert(alert_id: int) -> None:
    with get_conn() as conn:
        conn.execute("UPDATE alerts SET acknowledged = 1 WHERE id = ?", (alert_id,))


def acknowledge_alerts_by_source(source_id: str) -> None:
    with get_conn() as conn:
        conn.execute("UPDATE alerts SET acknowledged = 1 WHERE source_id = ?", (source_id,))


def list_alerts(limit: int = 100, category: str | None = None) -> list[dict[str, Any]]:
    with get_conn() as conn:
        if category:
            rows = conn.execute(
                "SELECT * FROM alerts WHERE category = ? ORDER BY ts DESC LIMIT ?",
                (category, limit),
            ).fetchall()
        else:
            rows = conn.execute(
                "SELECT * FROM alerts ORDER BY ts DESC LIMIT ?", (limit,)
            ).fetchall()
        return [dict(r) for r in rows]


def get_alert(alert_id: int) -> dict[str, Any] | None:
    with get_conn() as conn:
        row = conn.execute("SELECT * FROM alerts WHERE id = ?", (alert_id,)).fetchone()
        return dict(row) if row else None


IPV4_SIMPLE_RE = __import__("re").compile(r"^\d{1,3}(?:\.\d{1,3}){3}$")


def _is_ipv4(val: str) -> bool:
    return bool(val and IPV4_SIMPLE_RE.match(val.strip()))


def _clean_hostname(host: str, ip: str = "") -> str:
    h = (host or "").strip().rstrip(".")
    if not h or h == ip or _is_ipv4(h) or ":" in h:
        return ""
    return h


_DUP_VENDOR_RE = re.compile(r"\s*\(DUP:\s*\d+\)\s*$", re.I)


def _clean_vendor(vendor: str) -> str:
    v = _DUP_VENDOR_RE.sub("", (vendor or "").strip()).strip()
    if v.lower() in ("(unknown)", "unknown"):
        return ""
    return v


def clean_polluted_lan_records() -> dict[str, int]:
    """Sanitize legacy polluted IP-as-hostname values, fe80:: rows, (DUP: N) vendors & duplicate IPv4s."""
    cleaned_hosts = 0
    cleaned_v6 = 0
    cleaned_vendors = 0
    deduped_ips = 0
    with get_conn() as conn:
        rows = conn.execute("SELECT mac, ip, hostname, vendor, last_seen FROM lan_devices ORDER BY last_seen DESC").fetchall()
        seen_v4: set[str] = set()
        for r in rows:
            mac = r["mac"]
            ip = (r["ip"] or "").strip()
            host = (r["hostname"] or "").strip()
            vendor = (r["vendor"] or "").strip()
            new_ip = ip
            new_host = _clean_hostname(host, ip)
            new_vendor = _clean_vendor(vendor)
            if ":" in ip and _is_ipv4(host):
                new_ip = host
                new_host = ""
                cleaned_v6 += 1
            if _is_ipv4(new_ip):
                if new_ip in seen_v4:
                    new_ip = ""
                    deduped_ips += 1
                else:
                    seen_v4.add(new_ip)
            if new_ip != ip or new_host != host or new_vendor != vendor:
                if new_host != host:
                    cleaned_hosts += 1
                if new_vendor != vendor:
                    cleaned_vendors += 1
                conn.execute(
                    "UPDATE lan_devices SET ip = ?, hostname = ?, vendor = ? WHERE mac = ?",
                    (new_ip, new_host, new_vendor, mac),
                )
        cutoff_wifi = int(time.time()) - 30 * 86400
        pruned_wifi = conn.execute(
            "DELETE FROM wifi_aps WHERE trusted = 0 AND last_seen < ?",
            (cutoff_wifi,),
        ).rowcount or 0
    return {
        "cleaned_hosts": cleaned_hosts,
        "recovered_ipv4_from_fe80": cleaned_v6,
        "cleaned_vendors": cleaned_vendors,
        "deduped_ips": deduped_ips,
        "pruned_wifi_aps": pruned_wifi,
    }


def upsert_lan_device(
    mac: str, ip: str, hostname: str = "", vendor: str = "", default_trusted: int = 0
) -> tuple[dict[str, Any], bool]:
    now = int(time.time())
    mac = mac.lower().strip()
    ip_clean = (ip or "").strip()
    is_v4 = _is_ipv4(ip_clean)
    host_clean = _clean_hostname(hostname, ip_clean)
    vendor_clean = _clean_vendor(vendor)

    with get_conn() as conn:
        if is_v4:
            conn.execute(
                "UPDATE lan_devices SET ip = '' WHERE mac != ? AND ip = ?",
                (mac, ip_clean),
            )
        existing = conn.execute(
            "SELECT * FROM lan_devices WHERE mac = ?", (mac,)
        ).fetchone()
        if existing:
            prev_ip = (existing["ip"] or "").strip()
            if is_v4:
                final_ip = ip_clean
            elif _is_ipv4(prev_ip):
                final_ip = prev_ip
            else:
                final_ip = ip_clean or prev_ip

            prev_host = _clean_hostname(existing["hostname"] or "", final_ip)
            new_host = host_clean or prev_host
            prev_vendor = _clean_vendor(existing["vendor"] or "")
            new_vendor = vendor_clean or prev_vendor
            conn.execute(
                """
                UPDATE lan_devices
                SET ip = ?, hostname = ?, vendor = ?, last_seen = ?
                WHERE mac = ?
                """,
                (final_ip, new_host, new_vendor, now, mac),
            )
            row = dict(conn.execute("SELECT * FROM lan_devices WHERE mac = ?", (mac,)).fetchone())
            if is_v4 and _is_ipv4(prev_ip) and prev_ip != final_ip:
                row["_ip_changed"] = (prev_ip, final_ip)
            return row, False
        conn.execute(
            """
            INSERT INTO lan_devices (mac, ip, hostname, vendor, first_seen, last_seen, trusted)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (mac, ip_clean, host_clean, vendor_clean, now, now, default_trusted),
        )
        row = dict(conn.execute("SELECT * FROM lan_devices WHERE mac = ?", (mac,)).fetchone())
        return row, True


def list_lan_devices() -> list[dict[str, Any]]:
    with get_conn() as conn:
        rows = conn.execute(
            "SELECT * FROM lan_devices ORDER BY last_seen DESC"
        ).fetchall()
        return [dict(r) for r in rows]


def set_lan_device_trust(mac: str, trusted: int | bool, notes: str | None = None) -> None:
    """trusted: 1=Confiável, 0=Novo/Pendente, -1=Investigar."""
    mac = mac.lower().strip()
    trust_val = int(trusted) if isinstance(trusted, int) and not isinstance(trusted, bool) else (1 if trusted else 0)
    with get_conn() as conn:
        if notes is not None:
            conn.execute(
                "UPDATE lan_devices SET trusted = ?, notes = ? WHERE mac = ?",
                (trust_val, notes, mac),
            )
        else:
            conn.execute(
                "UPDATE lan_devices SET trusted = ? WHERE mac = ?",
                (trust_val, mac),
            )


def get_lan_device(mac: str) -> dict[str, Any] | None:
    mac = mac.lower().strip()
    with get_conn() as conn:
        row = conn.execute("SELECT * FROM lan_devices WHERE mac = ?", (mac,)).fetchone()
        return dict(row) if row else None


def set_lan_device_watch(mac: str, watch: bool) -> dict[str, Any] | None:
    mac = mac.lower().strip()
    with get_conn() as conn:
        conn.execute(
            "UPDATE lan_devices SET watch_critical = ? WHERE mac = ?",
            (1 if watch else 0, mac),
        )
        row = conn.execute("SELECT * FROM lan_devices WHERE mac = ?", (mac,)).fetchone()
        return dict(row) if row else None


def list_watched_lan_devices() -> list[dict[str, Any]]:
    with get_conn() as conn:
        rows = conn.execute(
            "SELECT * FROM lan_devices WHERE watch_critical = 1 ORDER BY last_seen DESC"
        ).fetchall()
        return [dict(r) for r in rows]


def update_lan_device_fingerprint(
    mac: str,
    device_type: str,
    device_brand: str,
    device_model: str,
    evidence: str,
    confidence: str,
    hostname_hint: str = "",
) -> None:
    mac = mac.lower().strip()
    with get_conn() as conn:
        if hostname_hint:
            conn.execute(
                """
                UPDATE lan_devices
                SET device_type = ?, device_brand = ?, device_model = ?,
                    fingerprint_evidence = ?, fingerprint_confidence = ?,
                    hostname = CASE WHEN hostname IS NULL OR hostname = '' OR hostname = ip THEN ? ELSE hostname END
                WHERE mac = ?
                """,
                (device_type, device_brand, device_model, evidence, confidence, hostname_hint, mac),
            )
        else:
            conn.execute(
                """
                UPDATE lan_devices
                SET device_type = ?, device_brand = ?, device_model = ?,
                    fingerprint_evidence = ?, fingerprint_confidence = ?
                WHERE mac = ?
                """,
                (device_type, device_brand, device_model, evidence, confidence, mac),
            )


def upsert_wifi_ap(
    bssid: str,
    ssid: str,
    channel: int,
    band: str,
    rssi: int | None,
    encryption: str,
) -> tuple[dict[str, Any], bool, str | None]:
    """Returns (ap_row, is_new, prev_encryption_if_changed)."""
    now = int(time.time())
    bssid = bssid.lower().strip()
    with get_conn() as conn:
        existing = conn.execute(
            "SELECT * FROM wifi_aps WHERE bssid = ?", (bssid,)
        ).fetchone()
        if existing:
            prev_enc = existing["encryption"]
            final_ssid = ssid if ssid else existing["ssid"]
            final_rssi = rssi if rssi is not None else existing["rssi"]
            final_ch = channel if channel else existing["channel"]
            final_enc = encryption if encryption and encryption != "Desconhecida" else prev_enc
            conn.execute(
                """
                UPDATE wifi_aps
                SET ssid = ?, channel = ?, band = ?, rssi = ?, encryption = ?,
                    last_seen = ?, beacons = beacons + 1
                WHERE bssid = ?
                """,
                (final_ssid, final_ch, band or existing["band"], final_rssi, final_enc, now, bssid),
            )
            row = conn.execute("SELECT * FROM wifi_aps WHERE bssid = ?", (bssid,)).fetchone()
            changed = prev_enc if (prev_enc and final_enc and prev_enc != final_enc) else None
            return dict(row), False, changed

        conn.execute(
            """
            INSERT INTO wifi_aps (bssid, ssid, channel, band, rssi, encryption, first_seen, last_seen, trusted, beacons)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, 0, 1)
            """,
            (bssid, ssid or "<Oculta>", channel, band, rssi if rssi is not None else -100, encryption, now, now),
        )
        # Keep wifi_aps bounded: prune untrusted neighboring APs unseen for >30 days
        conn.execute("DELETE FROM wifi_aps WHERE trusted = 0 AND last_seen < ?", (now - 30 * 86400,))
        row = conn.execute("SELECT * FROM wifi_aps WHERE bssid = ?", (bssid,)).fetchone()
        return dict(row), True, None


def list_wifi_aps(recent_seconds: int = 3600) -> list[dict[str, Any]]:
    cutoff = int(time.time()) - recent_seconds
    with get_conn() as conn:
        rows = conn.execute(
            "SELECT * FROM wifi_aps WHERE last_seen >= ? ORDER BY trusted DESC, rssi DESC",
            (cutoff,),
        ).fetchall()
        return [dict(r) for r in rows]


def set_wifi_ap_trust(bssid: str, trusted: bool) -> dict[str, Any] | None:
    bssid = bssid.lower().strip()
    with get_conn() as conn:
        conn.execute(
            "UPDATE wifi_aps SET trusted = ? WHERE bssid = ?",
            (1 if trusted else 0, bssid),
        )
        row = conn.execute("SELECT * FROM wifi_aps WHERE bssid = ?", (bssid,)).fetchone()
        return dict(row) if row else None


def list_trusted_wifi_aps() -> list[dict[str, Any]]:
    with get_conn() as conn:
        rows = conn.execute("SELECT * FROM wifi_aps WHERE trusted = 1").fetchall()
        return [dict(r) for r in rows]


def add_dns_event(client: str, domain: str, reason: str, score: float, blocked: bool = False) -> None:
    now = int(time.time())
    with get_conn() as conn:
        conn.execute(
            "INSERT INTO dns_events (ts, client, domain, reason, score, blocked) VALUES (?, ?, ?, ?, ?, ?)",
            (now, client, domain, reason, score, 1 if blocked else 0),
        )
        conn.execute(
            "DELETE FROM dns_events WHERE id NOT IN (SELECT id FROM dns_events ORDER BY ts DESC LIMIT 300)"
        )


def list_dns_events(limit: int = 80) -> list[dict[str, Any]]:
    with get_conn() as conn:
        rows = conn.execute(
            "SELECT * FROM dns_events ORDER BY ts DESC LIMIT ?", (limit,)
        ).fetchall()
        return [dict(r) for r in rows]


def _decode_timeline_row(row: sqlite3.Row) -> dict[str, Any]:
    import json as _json

    item = dict(row)
    for field in ("evidence", "last_check_result"):
        raw = item.get(field)
        try:
            item[field] = _json.loads(raw) if raw else {}
        except Exception:
            item[field] = {"raw": raw} if raw else {}
    # Normalize defaults for legacy rows
    if not item.get("category"):
        kind = item.get("kind", "")
        if kind in ("service_down", "service_up"):
            item["category"] = "disponibilidade"
        elif kind in ("wifi_alert", "dns_suspicious", "dns_block"):
            item["category"] = "seguranca"
        else:
            item["category"] = "inventario"
    if not item.get("confidence"):
        item["confidence"] = "observado"
    if not item.get("impact"):
        item["impact"] = "Sem evidência de impacto operacional"
    if not item.get("situation"):
        item["situation"] = "resolvido" if item.get("status") == "resolved" else "em_analise"
    return item


def add_timeline_event(
    kind: str,
    severity: str,
    title: str,
    question: str = "",
    evidence: dict[str, Any] | str = "",
    entity_type: str = "",
    entity_id: str = "",
    status: str = "open",
    source_id: str = "",
    dedupe_seconds: int = 120,
    sensor: str = "",
    category: str = "inventario",
    confidence: str = "observado",
    impact: str = "Sem evidência de impacto operacional",
    situation: str = "",
    last_check_result: dict[str, Any] | None = None,
) -> dict[str, Any] | None:
    import json as _json

    now = int(time.time())
    ev_str = _json.dumps(evidence, ensure_ascii=False) if isinstance(evidence, dict) else str(evidence or "{}")
    chk_str = _json.dumps(last_check_result or {}, ensure_ascii=False)
    final_sit = situation or ("resolvido" if status == "resolved" else "em_analise")
    with get_conn() as conn:
        if source_id and dedupe_seconds > 0:
            row = conn.execute(
                "SELECT id FROM timeline_events WHERE source_id = ? AND ts >= ? LIMIT 1",
                (source_id, now - dedupe_seconds),
            ).fetchone()
            if row:
                return None
        cur = conn.execute(
            """
            INSERT INTO timeline_events
              (ts, kind, severity, title, question, evidence, entity_type, entity_id,
               status, source_id, sensor, category, confidence, impact, situation, last_check_result)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                now, kind, severity, title, question, ev_str, entity_type, entity_id,
                status, source_id, sensor, category, confidence, impact, final_sit, chk_str,
            ),
        )
        ev_id = cur.lastrowid
        conn.execute(
            "DELETE FROM timeline_events WHERE id NOT IN (SELECT id FROM timeline_events ORDER BY ts DESC LIMIT 800)"
        )
        row = conn.execute("SELECT * FROM timeline_events WHERE id = ?", (ev_id,)).fetchone()
        return _decode_timeline_row(row) if row else None


def get_timeline_event(event_id: int) -> dict[str, Any] | None:
    with get_conn() as conn:
        row = conn.execute("SELECT * FROM timeline_events WHERE id = ?", (event_id,)).fetchone()
        return _decode_timeline_row(row) if row else None


def list_timeline_events(
    limit: int = 100,
    kind: str | None = None,
    since_ts: int | None = None,
) -> list[dict[str, Any]]:
    clauses: list[str] = []
    params: list[Any] = []
    if kind and kind != "all":
        clauses.append("kind = ?")
        params.append(kind)
    if since_ts is not None:
        clauses.append("ts >= ?")
        params.append(since_ts)
    where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
    params.append(limit)
    with get_conn() as conn:
        rows = conn.execute(
            f"SELECT * FROM timeline_events {where} ORDER BY ts DESC LIMIT ?",
            tuple(params),
        ).fetchall()
        return [_decode_timeline_row(r) for r in rows]


def update_timeline_event(
    event_id: int,
    *,
    title: str | None = None,
    question: str | None = None,
    severity: str | None = None,
    status: str | None = None,
    category: str | None = None,
    confidence: str | None = None,
    impact: str | None = None,
    situation: str | None = None,
    evidence: dict[str, Any] | None = None,
    last_check_result: dict[str, Any] | None = None,
    sensor: str | None = None,
) -> dict[str, Any] | None:
    import json as _json

    fields: list[str] = []
    params: list[Any] = []
    mapping: list[tuple[str, Any]] = [
        ("title", title),
        ("question", question),
        ("severity", severity),
        ("status", status),
        ("category", category),
        ("confidence", confidence),
        ("impact", impact),
        ("situation", situation),
        ("sensor", sensor),
    ]
    for col, val in mapping:
        if val is not None:
            fields.append(f"{col} = ?")
            params.append(val)
    if evidence is not None:
        fields.append("evidence = ?")
        params.append(_json.dumps(evidence, ensure_ascii=False))
    if last_check_result is not None:
        fields.append("last_check_result = ?")
        params.append(_json.dumps(last_check_result, ensure_ascii=False))
    if not fields:
        return get_timeline_event(event_id)
    params.append(event_id)
    with get_conn() as conn:
        conn.execute(f"UPDATE timeline_events SET {', '.join(fields)} WHERE id = ?", tuple(params))
        row = conn.execute("SELECT * FROM timeline_events WHERE id = ?", (event_id,)).fetchone()
        return _decode_timeline_row(row) if row else None


def update_timeline_status(event_id: int, status: str) -> dict[str, Any] | None:
    if status not in ("open", "investigating", "resolved"):
        return None
    sit_map = {"open": "em_analise", "investigating": "em_analise", "resolved": "resolvido"}
    with get_conn() as conn:
        conn.execute(
            "UPDATE timeline_events SET status = ?, situation = ? WHERE id = ?",
            (status, sit_map[status], event_id),
        )
        row = conn.execute("SELECT * FROM timeline_events WHERE id = ?", (event_id,)).fetchone()
        return _decode_timeline_row(row) if row else None


def resolve_timeline_by_entity(entity_type: str, entity_id: str, status: str = "resolved") -> None:
    sit = "resolvido" if status == "resolved" else "em_analise"
    with get_conn() as conn:
        conn.execute(
            "UPDATE timeline_events SET status = ?, situation = ? WHERE entity_type = ? AND entity_id = ?",
            (status, sit, entity_type, entity_id),
        )


# ---------- Wi-Fi Legitimate BSSID Inventory ----------

def upsert_wifi_inventory(
    bssid: str,
    ssid: str,
    ap_name: str = "",
    ap_role: str = "roteador",
    band: str = "",
    expected_security: str = "",
    notes: str = "",
) -> dict[str, Any]:
    now = int(time.time())
    bssid = bssid.lower().strip()
    if ap_role not in ("roteador", "repetidor", "mesh", "outro"):
        ap_role = "roteador"
    with get_conn() as conn:
        conn.execute(
            """
            INSERT INTO wifi_inventory (bssid, ssid, ap_name, ap_role, band, expected_security, notes, added_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(bssid) DO UPDATE SET
              ssid=excluded.ssid,
              ap_name=excluded.ap_name,
              ap_role=excluded.ap_role,
              band=excluded.band,
              expected_security=excluded.expected_security,
              notes=excluded.notes
            """,
            (bssid, ssid.strip(), ap_name.strip(), ap_role, band.strip(), expected_security.strip(), notes.strip(), now),
        )
        conn.execute("UPDATE wifi_aps SET trusted = 1 WHERE bssid = ?", (bssid,))
        row = conn.execute("SELECT * FROM wifi_inventory WHERE bssid = ?", (bssid,)).fetchone()
        return dict(row)


def remove_wifi_inventory(bssid: str) -> None:
    bssid = bssid.lower().strip()
    with get_conn() as conn:
        conn.execute("DELETE FROM wifi_inventory WHERE bssid = ?", (bssid,))
        conn.execute("UPDATE wifi_aps SET trusted = 0 WHERE bssid = ?", (bssid,))


def list_wifi_inventory(ssid: str | None = None) -> list[dict[str, Any]]:
    with get_conn() as conn:
        if ssid:
            rows = conn.execute(
                "SELECT * FROM wifi_inventory WHERE ssid = ? ORDER BY ap_role, band, bssid",
                (ssid,),
            ).fetchall()
        else:
            rows = conn.execute(
                "SELECT * FROM wifi_inventory ORDER BY ssid, ap_role, band, bssid"
            ).fetchall()
        return [dict(r) for r in rows]


def list_wifi_aps_by_ssid(ssid: str) -> list[dict[str, Any]]:
    with get_conn() as conn:
        rows = conn.execute(
            "SELECT * FROM wifi_aps WHERE ssid = ? ORDER BY last_seen DESC",
            (ssid,),
        ).fetchall()
        return [dict(r) for r in rows]


# ---------- Authorized Action Audit History ----------

def add_action_history(
    action_name: str,
    status: str,
    before_test: dict[str, Any],
    after_test: dict[str, Any],
    summary: str = "",
    event_id: int | None = None,
) -> dict[str, Any]:
    import json as _json

    now = int(time.time())
    with get_conn() as conn:
        cur = conn.execute(
            """
            INSERT INTO action_history (ts, event_id, action_name, status, before_test, after_test, summary)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (
                now,
                event_id,
                action_name,
                status,
                _json.dumps(before_test, ensure_ascii=False),
                _json.dumps(after_test, ensure_ascii=False),
                summary,
            ),
        )
        aid = cur.lastrowid
        conn.execute(
            "DELETE FROM action_history WHERE id NOT IN (SELECT id FROM action_history ORDER BY ts DESC LIMIT 200)"
        )
        return {
            "id": aid,
            "ts": now,
            "event_id": event_id,
            "action_name": action_name,
            "status": status,
            "before_test": before_test,
            "after_test": after_test,
            "summary": summary,
        }


def list_action_history(limit: int = 30, action_name: str | None = None) -> list[dict[str, Any]]:
    import json as _json

    with get_conn() as conn:
        if action_name:
            rows = conn.execute(
                "SELECT * FROM action_history WHERE action_name = ? ORDER BY ts DESC LIMIT ?",
                (action_name, limit),
            ).fetchall()
        else:
            rows = conn.execute(
                "SELECT * FROM action_history ORDER BY ts DESC LIMIT ?",
                (limit,),
            ).fetchall()
        out: list[dict[str, Any]] = []
        for r in rows:
            d = dict(r)
            for f in ("before_test", "after_test"):
                try:
                    d[f] = _json.loads(d[f]) if d.get(f) else {}
                except Exception:
                    d[f] = {}
            out.append(d)
        return out


# ---------- WAN vs DNS Metrics ----------

def add_wan_sample(
    ts: int,
    gw_ok: bool,
    gw_ms: float | None,
    wan_ok: bool,
    wan_ms: float | None,
    dns_ok: bool,
    dns_ms: float | None,
    code: str,
) -> None:
    with get_conn() as conn:
        conn.execute(
            """
            INSERT INTO wan_metrics (ts, gw_ok, gw_ms, wan_ok, wan_ms, dns_ok, dns_ms, code)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (ts, int(gw_ok), gw_ms, int(wan_ok), wan_ms, int(dns_ok), dns_ms, code),
        )
        conn.execute(
            "DELETE FROM wan_metrics WHERE id NOT IN (SELECT id FROM wan_metrics ORDER BY ts DESC LIMIT 10080)"
        )


def list_wan_samples(limit: int = 60) -> list[dict[str, Any]]:
    with get_conn() as conn:
        rows = conn.execute(
            "SELECT * FROM wan_metrics ORDER BY ts DESC LIMIT ?", (limit,)
        ).fetchall()
        return [dict(r) for r in reversed(rows)]


def list_wan_samples_since(since_ts: int) -> list[dict[str, Any]]:
    with get_conn() as conn:
        rows = conn.execute(
            "SELECT * FROM wan_metrics WHERE ts >= ? ORDER BY ts ASC", (since_ts,)
        ).fetchall()
        return [dict(r) for r in rows]


# ---------- Honeypot Hits ----------

def add_honeypot_hit(
    src_ip: str, mac: str, vendor: str, port: int, service: str, payload: str
) -> dict[str, Any]:
    now = int(time.time())
    with get_conn() as conn:
        cur = conn.execute(
            """
            INSERT INTO honeypot_hits (ts, src_ip, mac, vendor, port, service, payload)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (now, src_ip, mac, vendor, port, service, payload),
        )
        hid = cur.lastrowid
        conn.execute(
            "DELETE FROM honeypot_hits WHERE id NOT IN (SELECT id FROM honeypot_hits ORDER BY ts DESC LIMIT 300)"
        )
        return {
            "id": hid,
            "ts": now,
            "src_ip": src_ip,
            "mac": mac,
            "vendor": vendor,
            "port": port,
            "service": service,
            "payload": payload,
        }


def list_honeypot_hits(limit: int = 40) -> list[dict[str, Any]]:
    with get_conn() as conn:
        rows = conn.execute(
            "SELECT * FROM honeypot_hits ORDER BY ts DESC LIMIT ?", (limit,)
        ).fetchall()
        return [dict(r) for r in rows]


def count_honeypot_hits(since_ts: int) -> int:
    with get_conn() as conn:
        row = conn.execute(
            "SELECT COUNT(*) AS c FROM honeypot_hits WHERE ts >= ? AND src_ip NOT IN ('127.0.0.1', '::1')",
            (since_ts,),
        ).fetchone()
        return int(row["c"]) if row else 0


# ---------- Speed Tests ----------

def add_speed_test(
    download_mbps: float | None,
    upload_mbps: float | None,
    ping_ms: float | None,
    server: str = "Cloudflare",
    public_ip: str = "",
    ok: bool = True,
    error: str = "",
) -> dict[str, Any]:
    now = int(time.time())
    with get_conn() as conn:
        cur = conn.execute(
            """
            INSERT INTO speed_tests (ts, download_mbps, upload_mbps, ping_ms, server, public_ip, ok, error)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (now, download_mbps, upload_mbps, ping_ms, server, public_ip, 1 if ok else 0, error),
        )
        sid = cur.lastrowid
        conn.execute(
            "DELETE FROM speed_tests WHERE id NOT IN (SELECT id FROM speed_tests ORDER BY ts DESC LIMIT 90)"
        )
        return {
            "id": sid,
            "ts": now,
            "download_mbps": download_mbps,
            "upload_mbps": upload_mbps,
            "ping_ms": ping_ms,
            "server": server,
            "public_ip": public_ip,
            "ok": ok,
            "error": error,
        }


def list_speed_tests(limit: int = 20) -> list[dict[str, Any]]:
    with get_conn() as conn:
        rows = conn.execute(
            "SELECT * FROM speed_tests ORDER BY ts DESC LIMIT ?", (limit,)
        ).fetchall()
        return [dict(r) for r in rows]


# ---------- AdGuard Focus Timers ----------

def create_focus_timer(
    label: str,
    service_ids: list[str],
    added_ids: list[str],
    expires_at: int,
) -> dict[str, Any]:
    import json as _j
    now = int(time.time())
    with get_conn() as conn:
        cur = conn.execute(
            """
            INSERT INTO focus_timers (created_at, expires_at, label, service_ids, added_ids, active)
            VALUES (?, ?, ?, ?, ?, 1)
            """,
            (now, expires_at, label, _j.dumps(service_ids), _j.dumps(added_ids)),
        )
        row = conn.execute("SELECT * FROM focus_timers WHERE id = ?", (cur.lastrowid,)).fetchone()
        d = dict(row)
        d["service_ids"] = _j.loads(d["service_ids"])
        d["added_ids"] = _j.loads(d["added_ids"])
        return d


def list_active_focus_timers() -> list[dict[str, Any]]:
    import json as _j
    with get_conn() as conn:
        rows = conn.execute(
            "SELECT * FROM focus_timers WHERE active = 1 ORDER BY expires_at ASC"
        ).fetchall()
        out: list[dict[str, Any]] = []
        for r in rows:
            d = dict(r)
            d["service_ids"] = _j.loads(d["service_ids"]) if d.get("service_ids") else []
            d["added_ids"] = _j.loads(d["added_ids"]) if d.get("added_ids") else []
            out.append(d)
        return out


def deactivate_focus_timer(timer_id: int) -> None:
    with get_conn() as conn:
        conn.execute("UPDATE focus_timers SET active = 0 WHERE id = ?", (timer_id,))


# ---------- IP Cameras (RTSP) ----------

def list_cameras(include_password: bool = False) -> list[dict[str, Any]]:
    with get_conn() as conn:
        rows = conn.execute("SELECT * FROM cameras ORDER BY id ASC").fetchall()
        out: list[dict[str, Any]] = []
        for r in rows:
            d = dict(r)
            d["has_password"] = bool(d.get("password"))
            if not include_password:
                d["password"] = "••••••••" if d.get("password") else ""
            out.append(d)
        return out


def get_camera(cam_id: int, include_password: bool = True) -> dict[str, Any] | None:
    with get_conn() as conn:
        row = conn.execute("SELECT * FROM cameras WHERE id = ?", (cam_id,)).fetchone()
        if not row:
            return None
        d = dict(row)
        d["has_password"] = bool(d.get("password"))
        if not include_password:
            d["password"] = "••••••••" if d.get("password") else ""
        return d


def upsert_camera(
    cam_id: int | None,
    name: str,
    ip: str,
    port: int = 554,
    rtsp_path: str = "/onvif1",
    username: str = "admin",
    password: str = "",
    enabled: bool = True,
    notes: str = "",
) -> dict[str, Any]:
    path_clean = (rtsp_path or "/onvif1").strip()
    if path_clean and not path_clean.startswith("/") and not path_clean.startswith("rtsp://"):
        path_clean = "/" + path_clean
    with get_conn() as conn:
        if cam_id:
            existing = conn.execute("SELECT password FROM cameras WHERE id = ?", (cam_id,)).fetchone()
            final_pw = existing["password"] if (existing and password == "••••••••") else password
            conn.execute(
                """
                UPDATE cameras
                SET name = ?, ip = ?, port = ?, rtsp_path = ?, username = ?, password = ?, enabled = ?, notes = ?
                WHERE id = ?
                """,
                (name.strip(), ip.strip(), int(port), path_clean, username.strip(), final_pw, 1 if enabled else 0, notes.strip(), cam_id),
            )
            cid = cam_id
        else:
            final_pw = "" if password == "••••••••" else password
            cur = conn.execute(
                """
                INSERT INTO cameras (name, ip, port, rtsp_path, username, password, enabled, notes)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (name.strip(), ip.strip(), int(port), path_clean, username.strip(), final_pw, 1 if enabled else 0, notes.strip()),
            )
            cid = int(cur.lastrowid)
        # auto-link camera mac if missing
        row = conn.execute("SELECT * FROM cameras WHERE id = ?", (cid,)).fetchone()
        if row and not (row["mac"] or "").strip():
            lan_row = conn.execute(
                "SELECT mac FROM lan_devices WHERE ip = ? ORDER BY last_seen DESC LIMIT 1",
                (ip.strip(),),
            ).fetchone()
            if lan_row and lan_row["mac"]:
                conn.execute("UPDATE cameras SET mac = ? WHERE id = ?", (lan_row["mac"].strip().lower(), cid))
                row = conn.execute("SELECT * FROM cameras WHERE id = ?", (cid,)).fetchone()
        d = dict(row)
        d["has_password"] = bool(d.get("password"))
        d["password"] = "••••••••" if d.get("password") else ""
        return d


def update_camera_network_info(
    cam_id: int,
    ip: str | None = None,
    mac: str | None = None,
    update_name_ip: bool = True,
) -> dict[str, Any] | None:
    """Persist updated camera IP/MAC (e.g., after DHCP IP change detected by MAC)."""
    with get_conn() as conn:
        row = conn.execute("SELECT * FROM cameras WHERE id = ?", (cam_id,)).fetchone()
        if not row:
            return None
        old_ip = (row["ip"] or "").strip()
        new_ip = (ip or old_ip).strip()
        new_mac = (mac if mac is not None else (row["mac"] or "")).strip().lower()
        new_name = row["name"] or ""
        if update_name_ip and old_ip and new_ip and old_ip != new_ip and f"({old_ip})" in new_name:
            new_name = new_name.replace(f"({old_ip})", f"({new_ip})")
        conn.execute(
            "UPDATE cameras SET name = ?, ip = ?, mac = ? WHERE id = ?",
            (new_name, new_ip, new_mac, cam_id),
        )
        updated = conn.execute("SELECT * FROM cameras WHERE id = ?", (cam_id,)).fetchone()
        return dict(updated) if updated else None


def find_lan_mac_for_ip(ip: str) -> str:
    ip_clean = (ip or "").strip()
    if not ip_clean:
        return ""
    with get_conn() as conn:
        row = conn.execute(
            "SELECT mac FROM lan_devices WHERE ip = ? ORDER BY last_seen DESC LIMIT 1",
            (ip_clean,),
        ).fetchone()
        return (row["mac"] or "").strip().lower() if row else ""


def find_lan_ip_for_mac(mac: str) -> str:
    mac_clean = (mac or "").strip().lower()
    if not mac_clean:
        return ""
    with get_conn() as conn:
        row = conn.execute(
            "SELECT ip FROM lan_devices WHERE LOWER(mac) = ? ORDER BY last_seen DESC LIMIT 1",
            (mac_clean,),
        ).fetchone()
        return (row["ip"] or "").strip() if row else ""


def delete_camera(cam_id: int) -> None:
    with get_conn() as conn:
        conn.execute("DELETE FROM cameras WHERE id = ?", (cam_id,))


def seed_detected_cameras() -> None:
    """Auto-seed detected LAN RTSP cameras once if cameras table is empty."""
    with get_conn() as conn:
        cnt = conn.execute("SELECT COUNT(*) AS c FROM cameras").fetchone()["c"]
        if cnt > 0:
            return
        rows = conn.execute(
            "SELECT ip, vendor, notes, device_brand FROM lan_devices WHERE device_type = 'camera_ip' ORDER BY last_seen DESC"
        ).fetchall()
        seen_ips: set[str] = set()
        idx = 1
        for r in rows:
            ip = (r["ip"] or "").strip()
            if not ip or ip in seen_ips:
                continue
            seen_ips.add(ip)
            label = r["notes"] or f"Câmera {idx} ({ip})"
            note = r["device_brand"] or r["vendor"] or "Yoosee / RTSP"
            conn.execute(
                """
                INSERT INTO cameras (name, ip, port, rtsp_path, username, password, enabled, notes)
                VALUES (?, ?, 554, '/onvif1', 'admin', '', 1, ?)
                """,
                (label, ip, note),
            )
            idx += 1





# ==================== QUARANTINE & GHOST CLEANUP ====================

def set_quarantine_device(
    mac: str,
    ip: str,
    reason: str = "",
    source: str = "manual",
    active: bool = True,
) -> dict[str, Any]:
    now = int(time.time())
    mac_l = (mac or "").strip().lower()
    ip_s = (ip or "").strip()
    with get_conn() as conn:
        existing = conn.execute("SELECT * FROM quarantined_devices WHERE mac = ?", (mac_l,)).fetchone()
        if not active:
            if ip_s:
                conn.execute(
                    "UPDATE quarantined_devices SET active = 0, reason = ?, updated_at = ? WHERE mac = ? OR ip = ?",
                    (reason, now, mac_l, ip_s),
                )
            else:
                conn.execute(
                    "UPDATE quarantined_devices SET active = 0, reason = ?, updated_at = ? WHERE mac = ?",
                    (reason, now, mac_l),
                )
        elif existing:
            conn.execute(
                """UPDATE quarantined_devices
                   SET ip = ?, reason = ?, source = ?, updated_at = ?, active = ?,
                       created_at = CASE WHEN ? = 1 AND active = 0 THEN ? ELSE created_at END
                   WHERE mac = ?""",
                (ip_s or existing["ip"], reason, source, now, 1 if active else 0, 1 if active else 0, now, mac_l),
            )
        else:
            conn.execute(
                """INSERT INTO quarantined_devices
                   (mac, ip, reason, source, created_at, updated_at, active, portal_hits, last_hit_ts)
                   VALUES (?, ?, ?, ?, ?, ?, ?, 0, 0)""",
                (mac_l, ip_s, reason, source, now, now, 1 if active else 0),
            )
        row = conn.execute("SELECT * FROM quarantined_devices WHERE mac = ?", (mac_l,)).fetchone()
        return dict(row) if row else {}


def get_quarantined_device(mac: str) -> dict[str, Any] | None:
    mac_l = (mac or "").strip().lower()
    with get_conn() as conn:
        row = conn.execute("SELECT * FROM quarantined_devices WHERE mac = ?", (mac_l,)).fetchone()
        return dict(row) if row else None


def list_quarantined_devices(active_only: bool = True) -> list[dict[str, Any]]:
    with get_conn() as conn:
        if active_only:
            rows = conn.execute("SELECT * FROM quarantined_devices WHERE active = 1 ORDER BY updated_at DESC").fetchall()
        else:
            rows = conn.execute("SELECT * FROM quarantined_devices ORDER BY updated_at DESC").fetchall()
        return [dict(r) for r in rows]


def increment_quarantine_portal_hit(ip: str) -> None:
    now = int(time.time())
    with get_conn() as conn:
        conn.execute(
            "UPDATE quarantined_devices SET portal_hits = portal_hits + 1, last_hit_ts = ? WHERE ip = ? AND active = 1",
            (now, (ip or "").strip()),
        )


def purge_offline_ghost_devices(max_age_hours: int = 24) -> dict[str, Any]:
    cutoff = int(time.time()) - max(1, int(max_age_hours)) * 3600
    with get_conn() as conn:
        rows = conn.execute(
            """SELECT mac, ip, vendor, last_seen FROM lan_devices
               WHERE trusted != 1
                 AND COALESCE(last_seen, 0) < ?
                 AND mac NOT IN (SELECT mac FROM quarantined_devices WHERE active = 1)""",
            (cutoff,),
        ).fetchall()
        removed = [dict(r) for r in rows]
        if removed:
            macs = [r["mac"] for r in removed]
            ph = ",".join("?" for _ in macs)
            conn.execute(f"DELETE FROM lan_devices WHERE mac IN ({ph})", macs)
            conn.execute(
                f"UPDATE timeline_events SET status='resolved', situation='resolvido' WHERE entity_type='lan_device' AND entity_id IN ({ph})",
                macs,
            )
        return {"removed_count": len(removed), "removed": removed}


def add_pi_health_sample(
    temp_c: float | None,
    ram_used_mb: int,
    ram_total_mb: int,
    load_1m: float | None,
    throttled_hex: str,
    undervoltage_now: bool,
    throttled_now: bool,
    ts: int | None = None,
) -> dict[str, Any]:
    now = int(ts or time.time())
    cutoff = now - 7 * 86400
    with get_conn() as conn:
        conn.execute(
            """INSERT INTO pi_health_samples
               (ts, temp_c, ram_used_mb, ram_total_mb, load_1m, throttled_hex, undervoltage_now, throttled_now)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
            (
                now,
                temp_c,
                int(ram_used_mb or 0),
                int(ram_total_mb or 0),
                load_1m,
                (throttled_hex or "0x0").strip(),
                1 if undervoltage_now else 0,
                1 if throttled_now else 0,
            ),
        )
        conn.execute("DELETE FROM pi_health_samples WHERE ts < ?", (cutoff,))
    return {
        "ts": now,
        "temp_c": temp_c,
        "ram_used_mb": int(ram_used_mb or 0),
        "ram_total_mb": int(ram_total_mb or 0),
        "load_1m": load_1m,
        "throttled_hex": (throttled_hex or "0x0").strip(),
        "undervoltage_now": bool(undervoltage_now),
        "throttled_now": bool(throttled_now),
    }


def list_pi_health_samples(hours: int = 24, max_points: int = 240) -> list[dict[str, Any]]:
    hours = max(1, min(168, int(hours or 24)))
    since = int(time.time()) - hours * 3600
    with get_conn() as conn:
        rows = [
            dict(r)
            for r in conn.execute(
                "SELECT ts, temp_c, ram_used_mb, ram_total_mb, load_1m, throttled_hex, undervoltage_now, throttled_now "
                "FROM pi_health_samples WHERE ts >= ? ORDER BY ts ASC",
                (since,),
            ).fetchall()
        ]
    if len(rows) > max_points:
        step = len(rows) / max_points
        picked: list[dict[str, Any]] = []
        idx = 0.0
        while int(idx) < len(rows):
            s_i = int(idx)
            e_i = min(len(rows), max(s_i + 1, int(idx + step)))
            chunk = rows[s_i:e_i]
            uv = next((c for c in chunk if c.get("undervoltage_now")), None)
            picked.append(uv or chunk[-1])
            idx += step
        rows = picked
    return rows


# ==================== USERS, RBAC & SESSIONS ====================

VALID_ROLES = ("admin", "analyst", "viewer")


def _public_user_row(row: dict[str, Any]) -> dict[str, Any]:
    return {
        "username": row["username"],
        "role": row["role"],
        "totp_enabled": bool(row.get("totp_enabled")),
        "disabled": bool(row.get("disabled")),
        "created_at": int(row.get("created_at") or 0),
        "updated_at": int(row.get("updated_at") or 0),
        "last_login_at": int(row.get("last_login_at") or 0),
        "last_login_ip": row.get("last_login_ip") or "",
    }


def count_users(active_only: bool = False) -> int:
    sql = "SELECT COUNT(*) AS c FROM users WHERE disabled = 0" if active_only else "SELECT COUNT(*) AS c FROM users"
    with get_conn() as conn:
        row = conn.execute(sql).fetchone()
        return int(row["c"]) if row else 0


def count_admins(active_only: bool = True) -> int:
    sql = (
        "SELECT COUNT(*) AS c FROM users WHERE role = 'admin' AND disabled = 0"
        if active_only
        else "SELECT COUNT(*) AS c FROM users WHERE role = 'admin'"
    )
    with get_conn() as conn:
        row = conn.execute(sql).fetchone()
        return int(row["c"]) if row else 0


def get_user(username: str) -> dict[str, Any] | None:
    uname = (username or "").strip().lower()
    if not uname:
        return None
    with get_conn() as conn:
        row = conn.execute("SELECT * FROM users WHERE username = ?", (uname,)).fetchone()
        return dict(row) if row else None


def list_users() -> list[dict[str, Any]]:
    with get_conn() as conn:
        rows = conn.execute(
            "SELECT * FROM users ORDER BY CASE role WHEN 'admin' THEN 0 WHEN 'analyst' THEN 1 ELSE 2 END, username ASC"
        ).fetchall()
    return [_public_user_row(dict(r)) for r in rows]


def create_user(username: str, password_hash: str, role: str = "analyst") -> dict[str, Any]:
    uname = (username or "").strip().lower()
    if not uname:
        raise ValueError("Nome de usuário inválido.")
    r = (role or "analyst").strip().lower()
    if r not in VALID_ROLES:
        raise ValueError(f"Papel inválido: {role}")
    now = int(time.time())
    with get_conn() as conn:
        conn.execute(
            """INSERT INTO users (username, password_hash, role, totp_secret, totp_enabled, disabled, created_at, updated_at)
               VALUES (?, ?, ?, '', 0, 0, ?, ?)""",
            (uname, password_hash, r, now, now),
        )
        row = conn.execute("SELECT * FROM users WHERE username = ?", (uname,)).fetchone()
    return _public_user_row(dict(row))


def update_user(
    username: str,
    *,
    password_hash: str | None = None,
    role: str | None = None,
    totp_secret: str | None = None,
    totp_enabled: bool | None = None,
    disabled: bool | None = None,
) -> dict[str, Any] | None:
    uname = (username or "").strip().lower()
    sets: list[str] = []
    params: list[Any] = []
    if password_hash is not None:
        sets.append("password_hash = ?")
        params.append(password_hash)
    if role is not None:
        r = role.strip().lower()
        if r not in VALID_ROLES:
            raise ValueError(f"Papel inválido: {role}")
        sets.append("role = ?")
        params.append(r)
    if totp_secret is not None:
        sets.append("totp_secret = ?")
        params.append(totp_secret)
    if totp_enabled is not None:
        sets.append("totp_enabled = ?")
        params.append(1 if totp_enabled else 0)
    if disabled is not None:
        sets.append("disabled = ?")
        params.append(1 if disabled else 0)
    if not sets:
        u = get_user(uname)
        return _public_user_row(u) if u else None
    sets.append("updated_at = ?")
    params.append(int(time.time()))
    params.append(uname)
    with get_conn() as conn:
        cur = conn.execute(f"UPDATE users SET {', '.join(sets)} WHERE username = ?", params)
        if cur.rowcount == 0:
            return None
        row = conn.execute("SELECT * FROM users WHERE username = ?", (uname,)).fetchone()
    return _public_user_row(dict(row)) if row else None


def delete_user(username: str) -> bool:
    uname = (username or "").strip().lower()
    with get_conn() as conn:
        cur = conn.execute("DELETE FROM users WHERE username = ?", (uname,))
        conn.execute("UPDATE sessions SET revoked = 1, revoked_at = ? WHERE username = ? AND revoked = 0", (int(time.time()), uname))
        return cur.rowcount > 0


def record_user_login(username: str, ip: str) -> None:
    uname = (username or "").strip().lower()
    now = int(time.time())
    with get_conn() as conn:
        conn.execute(
            "UPDATE users SET last_login_at = ?, last_login_ip = ? WHERE username = ?",
            (now, (ip or "")[:64], uname),
        )


def create_session_record(
    jti: str,
    username: str,
    role: str,
    ip: str,
    user_agent: str,
    expires_at: int,
) -> dict[str, Any]:
    now = int(time.time())
    uname = (username or "").strip().lower()
    ua = (user_agent or "")[:180]
    ip_clean = (ip or "")[:64]
    with get_conn() as conn:
        conn.execute(
            """INSERT INTO sessions (jti, username, role, ip, user_agent, created_at, last_seen_at, expires_at, revoked, revoked_at)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, 0, 0)""",
            (jti, uname, role, ip_clean, ua, now, now, int(expires_at)),
        )
        # Keep sessions table compact (drop sessions expired > 7 days ago)
        conn.execute("DELETE FROM sessions WHERE expires_at < ?", (now - 7 * 86400,))
    return {
        "jti": jti,
        "username": uname,
        "role": role,
        "ip": ip_clean,
        "user_agent": ua,
        "created_at": now,
        "last_seen_at": now,
        "expires_at": int(expires_at),
    }


def get_active_session(jti: str) -> dict[str, Any] | None:
    if not jti:
        return None
    now = int(time.time())
    with get_conn() as conn:
        row = conn.execute(
            """SELECT s.jti, s.username, s.role AS session_role, s.ip, s.user_agent,
                      s.created_at, s.last_seen_at, s.expires_at,
                      u.role AS current_role, u.disabled AS user_disabled
               FROM sessions s
               JOIN users u ON u.username = s.username
               WHERE s.jti = ? AND s.revoked = 0 AND s.expires_at > ?""",
            (jti, now),
        ).fetchone()
        if not row:
            return None
        d = dict(row)
        if d.get("user_disabled"):
            return None
        # Throttle last_seen_at writes to once every 60s to protect Pi SD card
        if now - int(d.get("last_seen_at") or 0) >= 60:
            conn.execute("UPDATE sessions SET last_seen_at = ? WHERE jti = ?", (now, jti))
            d["last_seen_at"] = now
        d["role"] = d.get("current_role") or d.get("session_role") or "viewer"
        return d


def revoke_session(jti: str) -> bool:
    if not jti:
        return False
    now = int(time.time())
    with get_conn() as conn:
        cur = conn.execute(
            "UPDATE sessions SET revoked = 1, revoked_at = ? WHERE jti = ? AND revoked = 0",
            (now, jti),
        )
        return cur.rowcount > 0


def revoke_user_sessions(username: str, except_jti: str | None = None) -> int:
    uname = (username or "").strip().lower()
    now = int(time.time())
    with get_conn() as conn:
        if except_jti:
            cur = conn.execute(
                "UPDATE sessions SET revoked = 1, revoked_at = ? WHERE username = ? AND revoked = 0 AND jti != ?",
                (now, uname, except_jti),
            )
        else:
            cur = conn.execute(
                "UPDATE sessions SET revoked = 1, revoked_at = ? WHERE username = ? AND revoked = 0",
                (now, uname),
            )
        return int(cur.rowcount or 0)


def list_active_sessions(username: str | None = None) -> list[dict[str, Any]]:
    now = int(time.time())
    with get_conn() as conn:
        if username:
            rows = conn.execute(
                """SELECT jti, username, role, ip, user_agent, created_at, last_seen_at, expires_at
                   FROM sessions WHERE username = ? AND revoked = 0 AND expires_at > ?
                   ORDER BY last_seen_at DESC""",
                (username.strip().lower(), now),
            ).fetchall()
        else:
            rows = conn.execute(
                """SELECT jti, username, role, ip, user_agent, created_at, last_seen_at, expires_at
                   FROM sessions WHERE revoked = 0 AND expires_at > ?
                   ORDER BY last_seen_at DESC""",
                (now,),
            ).fetchall()
    return [dict(r) for r in rows]


# ==================== TAMPER-EVIDENT AUDIT LOG (SHA-256 CHAIN) ====================

AUDIT_GENESIS_HASH = "0" * 64


def _compute_audit_hash(
    prev_hash: str,
    ts: int,
    actor: str,
    role: str,
    ip: str,
    action: str,
    target: str,
    status: str,
    details_json: str,
) -> str:
    payload = f"{prev_hash}|{ts}|{actor}|{role}|{ip}|{action}|{target}|{status}|{details_json}"
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def add_audit_log(
    action: str,
    *,
    actor: str = "system",
    role: str = "",
    ip: str = "",
    target: str = "",
    status: str = "ok",
    details: dict[str, Any] | None = None,
    ts: int | None = None,
) -> dict[str, Any]:
    """Append an immutable hash-chained entry to the SOC audit log."""
    now = int(ts or time.time())
    actor_s = (actor or "system").strip()[:64]
    role_s = (role or "").strip()[:24]
    ip_s = (ip or "").strip()[:64]
    action_s = (action or "unknown").strip()[:80]
    target_s = (target or "").strip()[:160]
    status_s = (status or "ok").strip()[:32]
    details_json = json.dumps(details or {}, sort_keys=True, ensure_ascii=False)[:1200]

    with get_conn() as conn:
        prev_row = conn.execute(
            "SELECT entry_hash FROM audit_log ORDER BY id DESC LIMIT 1"
        ).fetchone()
        prev_hash = str(prev_row["entry_hash"]) if prev_row else AUDIT_GENESIS_HASH
        entry_hash = _compute_audit_hash(
            prev_hash, now, actor_s, role_s, ip_s, action_s, target_s, status_s, details_json
        )
        cur = conn.execute(
            """INSERT INTO audit_log
               (ts, actor, role, ip, action, target, status, details, prev_hash, entry_hash)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            (now, actor_s, role_s, ip_s, action_s, target_s, status_s, details_json, prev_hash, entry_hash),
        )
        row_id = int(cur.lastrowid)
    return {
        "id": row_id,
        "ts": now,
        "actor": actor_s,
        "role": role_s,
        "ip": ip_s,
        "action": action_s,
        "target": target_s,
        "status": status_s,
        "details": json.loads(details_json),
        "prev_hash": prev_hash,
        "entry_hash": entry_hash,
    }


def list_audit_logs(
    limit: int = 100,
    actor: str | None = None,
    action: str | None = None,
    status: str | None = None,
) -> list[dict[str, Any]]:
    limit = max(1, min(500, int(limit or 100)))
    clauses: list[str] = []
    params: list[Any] = []
    if actor:
        clauses.append("actor = ?")
        params.append(actor.strip().lower())
    if action:
        clauses.append("action LIKE ?")
        params.append(f"%{action.strip()}%")
    if status:
        clauses.append("status = ?")
        params.append(status.strip().lower())
    where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
    params.append(limit)
    with get_conn() as conn:
        rows = conn.execute(
            f"SELECT * FROM audit_log {where} ORDER BY id DESC LIMIT ?",
            params,
        ).fetchall()
    out: list[dict[str, Any]] = []
    for r in rows:
        d = dict(r)
        try:
            d["details"] = json.loads(d.get("details") or "{}")
        except Exception:
            d["details"] = {}
        out.append(d)
    return out


def verify_audit_chain() -> dict[str, Any]:
    """Verify full cryptographic SHA-256 chain integrity across audit_log."""
    with get_conn() as conn:
        rows = conn.execute("SELECT * FROM audit_log ORDER BY id ASC").fetchall()
    expected_prev = AUDIT_GENESIS_HASH
    checked = 0
    for r in rows:
        checked += 1
        row_id = int(r["id"])
        if r["prev_hash"] != expected_prev:
            return {
                "ok": False,
                "total": len(rows),
                "checked": checked,
                "first_broken_id": row_id,
                "reason": "prev_hash divergente (possível remoção ou reordenação de registro)",
                "last_hash": expected_prev,
            }
        recomputed = _compute_audit_hash(
            r["prev_hash"],
            int(r["ts"]),
            r["actor"],
            r["role"],
            r["ip"],
            r["action"],
            r["target"],
            r["status"],
            r["details"],
        )
        if not hashlib.sha256(recomputed.encode("ascii")).digest() == hashlib.sha256(str(r["entry_hash"]).encode("ascii")).digest():
            return {
                "ok": False,
                "total": len(rows),
                "checked": checked,
                "first_broken_id": row_id,
                "reason": "entry_hash inválido (possível adulteração do conteúdo do registro)",
                "last_hash": expected_prev,
            }
        expected_prev = str(r["entry_hash"])
    return {
        "ok": True,
        "total": len(rows),
        "checked": checked,
        "first_broken_id": None,
        "reason": "Cadeia íntegra" if rows else "Nenhum registro de auditoria ainda",
        "last_hash": expected_prev,
    }


# ==================== SOC CASES & SIEM EVENTS STORAGE ====================

VALID_CASE_STATUSES = ("new", "triaging", "contained", "resolved", "false_positive")
OPEN_CASE_STATUSES = ("new", "triaging", "contained")


def _decode_case_row(row: dict[str, Any]) -> dict[str, Any]:
    d = dict(row)
    for k in ("mitre_tactics", "mitre_techniques", "sensors"):
        try:
            val = json.loads(d.get(k) or "[]")
            d[k] = val if isinstance(val, list) else []
        except Exception:
            d[k] = []
    return d


def find_open_soc_case(entity_id: str, window_sec: int = 1800) -> dict[str, Any] | None:
    ent = (entity_id or "").strip().lower()
    if not ent:
        return None
    cutoff = int(time.time()) - max(60, int(window_sec))
    with get_conn() as conn:
        row = conn.execute(
            """SELECT * FROM soc_cases
               WHERE entity_id = ? AND status IN ('new', 'triaging', 'contained') AND updated_at >= ?
               ORDER BY updated_at DESC LIMIT 1""",
            (ent, cutoff),
        ).fetchone()
    return _decode_case_row(dict(row)) if row else None


def create_soc_case(
    *,
    case_key: str,
    title: str,
    entity_id: str,
    entity_type: str,
    severity: str,
    risk_score: int,
    mitre_tactics: list[str],
    mitre_techniques: list[dict[str, Any]],
    sensors: list[str],
    first_event_at: int | None = None,
    notes: str = "",
) -> dict[str, Any]:
    now = int(time.time())
    fe = int(first_event_at or now)
    with get_conn() as conn:
        cur = conn.execute(
            """INSERT INTO soc_cases
               (case_key, title, entity_id, entity_type, severity, risk_score, status,
                mitre_tactics, mitre_techniques, sensors, event_count, assignee, notes,
                created_at, first_event_at, updated_at)
               VALUES (?, ?, ?, ?, ?, ?, 'new', ?, ?, ?, 1, '', ?, ?, ?, ?)""",
            (
                case_key[:80],
                title[:220],
                (entity_id or "").strip().lower()[:96],
                (entity_type or "host").strip()[:40],
                severity,
                max(0, min(100, int(risk_score))),
                json.dumps(sorted(set(mitre_tactics)), ensure_ascii=False),
                json.dumps(mitre_techniques, ensure_ascii=False),
                json.dumps(sorted(set(sensors)), ensure_ascii=False),
                notes[:1000],
                now,
                fe,
                now,
            ),
        )
        row = conn.execute("SELECT * FROM soc_cases WHERE id = ?", (cur.lastrowid,)).fetchone()
    return _decode_case_row(dict(row))


def append_soc_case_event(
    case_id: int,
    *,
    sensor: str,
    kind: str,
    severity: str,
    title: str,
    mitre_id: str = "",
    mitre_tactic: str = "",
    details: dict[str, Any] | None = None,
    ts: int | None = None,
) -> dict[str, Any]:
    now = int(ts or time.time())
    det_json = json.dumps(details or {}, sort_keys=True, ensure_ascii=False)[:1200]
    with get_conn() as conn:
        cur = conn.execute(
            """INSERT INTO soc_case_events
               (case_id, ts, sensor, kind, severity, title, mitre_id, mitre_tactic, details)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            (case_id, now, sensor[:48], kind[:64], severity[:24], title[:220], mitre_id[:32], mitre_tactic[:64], det_json),
        )
        ev_id = int(cur.lastrowid)
    return {
        "id": ev_id,
        "case_id": case_id,
        "ts": now,
        "sensor": sensor,
        "kind": kind,
        "severity": severity,
        "title": title,
        "mitre_id": mitre_id,
        "mitre_tactic": mitre_tactic,
        "details": details or {},
    }


def update_soc_case_correlation(
    case_id: int,
    *,
    title: str,
    severity: str,
    risk_score: int,
    mitre_tactics: list[str],
    mitre_techniques: list[dict[str, Any]],
    sensors: list[str],
    event_count: int,
) -> dict[str, Any] | None:
    now = int(time.time())
    with get_conn() as conn:
        cur = conn.execute(
            """UPDATE soc_cases
               SET title = ?, severity = ?, risk_score = ?, mitre_tactics = ?,
                   mitre_techniques = ?, sensors = ?, event_count = ?, updated_at = ?
               WHERE id = ?""",
            (
                title[:220],
                severity,
                max(0, min(100, int(risk_score))),
                json.dumps(sorted(set(mitre_tactics)), ensure_ascii=False),
                json.dumps(mitre_techniques, ensure_ascii=False),
                json.dumps(sorted(set(sensors)), ensure_ascii=False),
                int(event_count),
                now,
                case_id,
            ),
        )
        if cur.rowcount == 0:
            return None
        row = conn.execute("SELECT * FROM soc_cases WHERE id = ?", (case_id,)).fetchone()
    return _decode_case_row(dict(row)) if row else None


def update_soc_case_status(
    case_id: int,
    *,
    status: str | None = None,
    assignee: str | None = None,
    notes: str | None = None,
) -> dict[str, Any] | None:
    now = int(time.time())
    with get_conn() as conn:
        cur_row = conn.execute("SELECT * FROM soc_cases WHERE id = ?", (case_id,)).fetchone()
        if not cur_row:
            return None
        cur_d = dict(cur_row)
        sets: list[str] = ["updated_at = ?"]
        params: list[Any] = [now]

        if status is not None:
            st = status.strip().lower()
            if st not in VALID_CASE_STATUSES:
                raise ValueError(f"Status de caso inválido: {status}")
            sets.append("status = ?")
            params.append(st)
            if st == "triaging" and not cur_d.get("triaged_at"):
                sets.append("triaged_at = ?")
                params.append(now)
            elif st == "contained":
                if not cur_d.get("triaged_at"):
                    sets.append("triaged_at = ?")
                    params.append(now)
                if not cur_d.get("contained_at"):
                    sets.append("contained_at = ?")
                    params.append(now)
            elif st in ("resolved", "false_positive"):
                if not cur_d.get("triaged_at"):
                    sets.append("triaged_at = ?")
                    params.append(now)
                if not cur_d.get("resolved_at"):
                    sets.append("resolved_at = ?")
                    params.append(now)

        if assignee is not None:
            sets.append("assignee = ?")
            params.append(assignee.strip()[:64])
        if notes is not None:
            sets.append("notes = ?")
            params.append(notes.strip()[:2000])

        params.append(case_id)
        conn.execute(f"UPDATE soc_cases SET {', '.join(sets)} WHERE id = ?", params)
        row = conn.execute("SELECT * FROM soc_cases WHERE id = ?", (case_id,)).fetchone()
    return _decode_case_row(dict(row)) if row else None


def get_soc_case(case_id: int) -> dict[str, Any] | None:
    with get_conn() as conn:
        row = conn.execute("SELECT * FROM soc_cases WHERE id = ?", (case_id,)).fetchone()
        if not row:
            return None
        case = _decode_case_row(dict(row))
        ev_rows = conn.execute(
            "SELECT * FROM soc_case_events WHERE case_id = ? ORDER BY ts DESC LIMIT 80",
            (case_id,),
        ).fetchall()
    events = []
    for er in ev_rows:
        ed = dict(er)
        try:
            ed["details"] = json.loads(ed.get("details") or "{}")
        except Exception:
            ed["details"] = {}
        events.append(ed)
    case["events"] = events
    return case


def list_soc_cases(status: str | None = None, limit: int = 80) -> list[dict[str, Any]]:
    limit = max(1, min(300, int(limit or 80)))
    with get_conn() as conn:
        if status and status.strip().lower() == "open":
            rows = conn.execute(
                "SELECT * FROM soc_cases WHERE status IN ('new', 'triaging', 'contained') ORDER BY risk_score DESC, updated_at DESC LIMIT ?",
                (limit,),
            ).fetchall()
        elif status and status.strip().lower() in VALID_CASE_STATUSES:
            rows = conn.execute(
                "SELECT * FROM soc_cases WHERE status = ? ORDER BY updated_at DESC LIMIT ?",
                (status.strip().lower(), limit),
            ).fetchall()
        else:
            rows = conn.execute(
                "SELECT * FROM soc_cases ORDER BY updated_at DESC LIMIT ?",
                (limit,),
            ).fetchall()
    return [_decode_case_row(dict(r)) for r in rows]


def add_siem_event(
    *,
    source_type: str,
    source_host: str = "",
    source_ip: str = "",
    facility: str = "",
    severity: str = "info",
    event_code: str = "",
    mitre_id: str = "",
    message: str = "",
    raw: str = "",
    ts: int | None = None,
) -> dict[str, Any]:
    now = int(ts or time.time())
    cutoff = now - 7 * 86400
    with get_conn() as conn:
        cur = conn.execute(
            """INSERT INTO siem_events
               (ts, source_type, source_host, source_ip, facility, severity, event_code, mitre_id, message, raw)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            (
                now,
                (source_type or "syslog")[:32],
                (source_host or "")[:96],
                (source_ip or "")[:64],
                (facility or "")[:40],
                (severity or "info")[:24],
                (event_code or "")[:40],
                (mitre_id or "")[:32],
                (message or "")[:600],
                (raw or "")[:900],
            ),
        )
        ev_id = int(cur.lastrowid)
        # Keep SD card footprint bounded (7 days / 5000 rows max), throttled every 50 inserts
        if ev_id % 50 == 0:
            conn.execute("DELETE FROM siem_events WHERE ts < ?", (cutoff,))
            conn.execute(
                "DELETE FROM siem_events WHERE id NOT IN (SELECT id FROM siem_events ORDER BY id DESC LIMIT 5000)"
            )
    return {
        "id": ev_id,
        "ts": now,
        "source_type": source_type,
        "source_host": source_host,
        "source_ip": source_ip,
        "facility": facility,
        "severity": severity,
        "event_code": event_code,
        "mitre_id": mitre_id,
        "message": message[:600],
    }


def list_siem_events(
    *,
    limit: int = 100,
    source_type: str | None = None,
    severity: str | None = None,
    since_ts: int | None = None,
) -> list[dict[str, Any]]:
    limit = max(1, min(1000, int(limit or 100)))
    clauses: list[str] = []
    params: list[Any] = []
    if source_type:
        clauses.append("source_type = ?")
        params.append(source_type.strip().lower())
    if severity:
        clauses.append("severity = ?")
        params.append(severity.strip().lower())
    if since_ts:
        clauses.append("ts >= ?")
        params.append(int(since_ts))
    where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
    params.append(limit)
    with get_conn() as conn:
        rows = conn.execute(
            f"SELECT * FROM siem_events {where} ORDER BY ts DESC, id DESC LIMIT ?",
            params,
        ).fetchall()
    return [dict(r) for r in rows]


def count_siem_events_since(since_ts: int) -> int:
    with get_conn() as conn:
        row = conn.execute("SELECT COUNT(*) AS c FROM siem_events WHERE ts >= ?", (int(since_ts),)).fetchone()
        return int(row["c"]) if row else 0


def clear_outage_errors() -> dict[str, int]:
    """Delete historical outage/power/reboot/WAN/service-down error records cleanly."""
    with get_conn() as conn:
        a_del = conn.execute(
            """DELETE FROM alerts
               WHERE lower(title) LIKE '%queda%'
                  OR lower(title) LIKE '%energ%'
                  OR lower(title) LIKE '%subtens%'
                  OR lower(title) LIKE '%reboot%'
                  OR lower(title) LIKE '%reinici%'
                  OR lower(title) LIKE '%offline%'
                  OR lower(title) LIKE '%indispon%'
                  OR lower(title) LIKE '%falha de dns%'"""
        ).rowcount or 0
        t_del = conn.execute(
            """DELETE FROM timeline_events
               WHERE kind IN ('system_reboot', 'service_down', 'wan_down', 'power_outage', 'undervoltage', 'critical_offline')
                  OR lower(title) LIKE '%queda%'
                  OR lower(title) LIKE '%subtens%'
                  OR lower(title) LIKE '%energ%'
                  OR lower(title) LIKE '%offline%'"""
        ).rowcount or 0
        w_del = conn.execute(
            "DELETE FROM wan_metrics WHERE wan_ok = 0 OR gw_ok = 0 OR dns_ok = 0"
        ).rowcount or 0
        h_del = conn.execute(
            "DELETE FROM pi_health_samples WHERE undervoltage_now = 1 OR throttled_now = 1"
        ).rowcount or 0
        # Remove false critical-watch flags from unknown locally-administered random MACs
        u_fix = conn.execute(
            """UPDATE lan_devices SET watch_critical = 0
               WHERE watch_critical = 1
                 AND trusted != 1
                 AND (notes = '' OR lower(vendor) LIKE '%locally administered%' OR lower(vendor) LIKE '%unknown%')"""
        ).rowcount or 0
    return {
        "alerts_deleted": int(a_del),
        "timeline_deleted": int(t_del),
        "wan_outages_deleted": int(w_del),
        "power_samples_deleted": int(h_del),
        "false_critical_watch_cleared": int(u_fix),
    }
