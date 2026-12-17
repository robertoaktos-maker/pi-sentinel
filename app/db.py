"""Lightweight SQLite storage for Pi-Sentinel (WAL mode, SD-card friendly)."""

from __future__ import annotations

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
