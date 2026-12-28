"""Lightweight SIEM Collector (Syslog UDP Receiver + Endpoint EDR Ingest + CEF/JSONL Export).

Pure Python stdlib (<3 MB RAM on Raspberry Pi 3B):
- Listens on UDP port 1514 (configurable) for RFC 3164 / RFC 5424 Syslog packets
  from routers (MikroTik, OpenWrt, Asus, TP-Link), switches, Linux hosts, and NAS.
- Classifies critical security syslog patterns (auth failures, port scans, privilege escalation)
  and feeds them straight into `soc_engine.ingest_security_signal`.
- Accepts authenticated Windows/Linux endpoint security events from `watchdog/pi_watchdog.py`
  (Event IDs 4625, 4720, 4732, 7045, 4698) and correlates them with MITRE ATT&CK.
- Exports normalized SIEM telemetry in standard CEF (Common Event Format) or JSONL.
"""

from __future__ import annotations

import json
import re
import socket
import threading
import time
from typing import Any

from . import db, soc_engine
from .config import load_settings

PRI_RE = re.compile(r"^<(\d{1,3})>(.*)$", re.DOTALL)
RFC5424_RE = re.compile(r"^1\s+\S+\s+(\S+)\s+(\S+)\s+\S+\s+\S+\s+(?:-|\[.*?\])\s*(.*)$")
RFC3164_RE = re.compile(r"^[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}\s+(\S+)\s+([^:\s]+)(?:\[\d+\])?:\s*(.*)$")

SYSLOG_SEV_MAP = {
    0: "critical",  # emerg
    1: "critical",  # alert
    2: "critical",  # crit
    3: "high",      # err
    4: "warn",      # warning
    5: "info",      # notice
    6: "info",      # info
    7: "info",      # debug
}

SYSLOG_FACILITY_NAMES = {
    0: "kern", 1: "user", 2: "mail", 3: "daemon", 4: "auth",
    5: "syslog", 10: "authpriv", 16: "local0", 17: "local1",
}

AUTH_FAIL_RE = re.compile(
    r"(failed password|authentication failure|invalid user|login failed|bad password|unauthorized access)",
    re.IGNORECASE,
)
PORTSCAN_RE = re.compile(
    r"(port\s*scan|syn\s*flood|firewall.*drop|ufw\s+block|input.*drop|dos\s+attack)",
    re.IGNORECASE,
)
PRIV_ESC_RE = re.compile(
    r"(not\s+in\s+sudoers|su:\s+failed|pam_unix.*root|privilege\s+escal|sudo:.*incorrect\s+password)",
    re.IGNORECASE,
)

WIN_EVENT_MAP: dict[str, tuple[str, str, str]] = {
    "4625": ("win_4625", "high", "Falha de logon no Windows (Event 4625)"),
    "4720": ("win_4720", "critical", "Nova conta de usuário criada no Windows (Event 4720)"),
    "4732": ("win_4732", "critical", "Usuário adicionado a grupo privilegiado no Windows (Event 4732)"),
    "7045": ("win_7045", "high", "Novo serviço instalado no Windows (Event 7045)"),
    "4698": ("win_4698", "high", "Nova tarefa agendada criada no Windows (Event 4698)"),
}


def parse_syslog_packet(raw_text: str, source_ip: str = "") -> dict[str, Any]:
    """Parse RFC 3164 or RFC 5424 syslog message into normalized fields."""
    text = (raw_text or "").strip().replace("\x00", "")
    facility = "syslog"
    severity = "info"
    body = text

    m_pri = PRI_RE.match(text)
    if m_pri:
        pri = int(m_pri.group(1))
        fac_num = pri >> 3
        sev_num = pri & 0x07
        facility = SYSLOG_FACILITY_NAMES.get(fac_num, f"fac{fac_num}")
        severity = SYSLOG_SEV_MAP.get(sev_num, "info")
        body = m_pri.group(2).strip()

    host = source_ip or "unknown"
    app_name = ""
    msg = body

    m5424 = RFC5424_RE.match(body)
    if m5424:
        host = m5424.group(1) if m5424.group(1) != "-" else host
        app_name = m5424.group(2) if m5424.group(2) != "-" else ""
        msg = m5424.group(3).strip()
    else:
        m3164 = RFC3164_RE.match(body)
        if m3164:
            host = m3164.group(1)
            app_name = m3164.group(2)
            msg = m3164.group(3).strip()

    # Classify security patterns
    soc_kind = ""
    mitre_id = ""
    if PRIV_ESC_RE.search(msg):
        soc_kind = "syslog_priv_esc"
        severity = "critical"
        mitre_id = "T1548"
    elif AUTH_FAIL_RE.search(msg):
        soc_kind = "syslog_auth_fail"
        severity = "high" if severity in ("info", "warn") else severity
        mitre_id = "T1110"
    elif PORTSCAN_RE.search(msg):
        soc_kind = "syslog_portscan"
        severity = "high" if severity == "info" else severity
        mitre_id = "T1046"

    return {
        "source_type": "syslog",
        "source_host": host[:96],
        "source_ip": (source_ip or "")[:64],
        "facility": (app_name or facility)[:40],
        "severity": severity,
        "event_code": soc_kind,
        "mitre_id": mitre_id,
        "message": msg[:600] or text[:600],
        "raw": text[:900],
        "soc_kind": soc_kind,
    }


def ingest_syslog_message(raw_text: str, source_ip: str = "") -> dict[str, Any]:
    """Store parsed syslog message and correlate high-signal patterns into SOC Cases."""
    parsed = parse_syslog_packet(raw_text, source_ip=source_ip)
    saved = db.add_siem_event(
        source_type="syslog",
        source_host=parsed["source_host"],
        source_ip=parsed["source_ip"],
        facility=parsed["facility"],
        severity=parsed["severity"],
        event_code=parsed["event_code"],
        mitre_id=parsed["mitre_id"],
        message=parsed["message"],
        raw=parsed["raw"],
    )
    case = None
    if parsed["soc_kind"]:
        entity = parsed["source_ip"] or parsed["source_host"]
        case = soc_engine.ingest_security_signal(
            kind=parsed["soc_kind"],
            sensor=f"syslog:{parsed['facility']}",
            title=f"Syslog ({parsed['source_host']}): {parsed['message'][:110]}",
            entity_id=entity,
            entity_type="syslog_host",
            severity=parsed["severity"],
            details={"siem_event_id": saved["id"], "facility": parsed["facility"], "source_host": parsed["source_host"]},
        )
    return {"event": saved, "case": case}


def ingest_endpoint_events(
    host_name: str,
    source_ip: str,
    events: list[dict[str, Any]],
) -> dict[str, Any]:
    """Ingest security telemetry events from Windows/Linux endpoint micro-agents."""
    host = (host_name or source_ip or "endpoint").strip()[:96]
    ip = (source_ip or "").strip()[:64]
    ingested = 0
    cases_touched: set[int] = set()

    for ev in (events or [])[:100]:
        if not isinstance(ev, dict):
            continue
        code = str(ev.get("event_id") or ev.get("code") or "").strip()
        msg = str(ev.get("message") or "").strip()
        channel = str(ev.get("channel") or "Security").strip()
        ts = int(ev.get("ts") or time.time())

        mapped = WIN_EVENT_MAP.get(code)
        if mapped:
            soc_kind, sev, default_title = mapped
            mitre = soc_engine.classify_mitre(soc_kind, sensor="endpoint_edr", title=msg)
            mitre_id = mitre["id"]
            title = f"{default_title} em {host}"
        else:
            soc_kind = ""
            sev = str(ev.get("severity") or "info").strip().lower()
            if sev not in ("info", "warn", "high", "critical"):
                sev = "info"
            mitre_id = ""
            title = f"Endpoint {host}: {msg[:110]}"

        saved = db.add_siem_event(
            source_type="endpoint",
            source_host=host,
            source_ip=ip,
            facility=channel,
            severity=sev,
            event_code=code,
            mitre_id=mitre_id,
            message=msg or title,
            raw=json.dumps(ev, ensure_ascii=False)[:900],
            ts=ts,
        )
        ingested += 1

        if soc_kind or sev in ("high", "critical"):
            case = soc_engine.ingest_security_signal(
                kind=soc_kind or f"endpoint_{code or 'alert'}",
                sensor="endpoint_edr",
                title=title,
                entity_id=ip or host,
                entity_type="endpoint",
                severity=sev,
                details={"host": host, "event_id": code, "siem_event_id": saved["id"], "message": msg[:240]},
                ts=ts,
            )
            if case and case.get("id"):
                cases_touched.add(int(case["id"]))

    return {"ok": True, "ingested": ingested, "cases_touched": sorted(cases_touched)}


def _cef_escape(val: str) -> str:
    return (val or "").replace("\\", "\\\\").replace("|", "\\|").replace("\n", " ").replace("\r", " ")


def format_siem_export(events: list[dict[str, Any]], fmt: str = "jsonl") -> tuple[str, str]:
    """Format SIEM events as CEF (Common Event Format) or JSONL."""
    f = (fmt or "jsonl").strip().lower()
    if f == "cef":
        sev_num_map = {"info": 2, "warn": 5, "high": 7, "critical": 9}
        lines: list[str] = []
        for e in events:
            sev_n = sev_num_map.get(str(e.get("severity") or "info").lower(), 3)
            sig_id = _cef_escape(str(e.get("event_code") or e.get("source_type") or "event"))
            name = _cef_escape(str(e.get("message") or "Pi-Sentinel Event")[:120])
            ext_parts = [
                f"rt={int(e.get('ts') or 0) * 1000}",
                f"src={e.get('source_ip') or '0.0.0.0'}",
                f"shost={_cef_escape(str(e.get('source_host') or ''))}",
                f"cat={_cef_escape(str(e.get('source_type') or 'syslog'))}",
            ]
            if e.get("mitre_id"):
                ext_parts.append(f"cs1={_cef_escape(str(e['mitre_id']))}")
                ext_parts.append("cs1Label=MITRE_ATTACK")
            lines.append(f"CEF:0|Pi-Sentinel|HomeLabSOC|10.0|{sig_id}|{name}|{sev_n}|{' '.join(ext_parts)}")
        return "\n".join(lines) + ("\n" if lines else ""), "text/plain; charset=utf-8"

    lines = [json.dumps(e, ensure_ascii=False) for e in events]
    return "\n".join(lines) + ("\n" if lines else ""), "application/x-ndjson; charset=utf-8"


class SyslogUdpReceiver:
    """Pure-Python non-blocking UDP Syslog listener (<3 MB RAM)."""

    def __init__(self) -> None:
        self._stop = threading.Event()
        self._sock: socket.socket | None = None
        self._thread: threading.Thread | None = None
        self.enabled: bool = False
        self.port: int = 1514
        self.received_count: int = 0
        self.dropped_rate_limit: int = 0
        self.last_rx_ts: int = 0
        self._ip_window: dict[str, tuple[int, int]] = {}  # ip -> (sec_bucket, count)
        self.max_pps_per_ip: int = 25

    def allow_packet(self, src_ip: str, now_sec: int | None = None) -> bool:
        """Per-IP UDP rate limiter protecting SQLite & Pi SD card from syslog floods."""
        sec = int(now_sec if now_sec is not None else time.time())
        if len(self._ip_window) > 256:
            self._ip_window = {k: v for k, v in self._ip_window.items() if sec - v[0] <= 2}
        prev_sec, cnt = self._ip_window.get(src_ip, (sec, 0))
        if prev_sec != sec:
            self._ip_window[src_ip] = (sec, 1)
            return True
        if cnt >= self.max_pps_per_ip:
            self.dropped_rate_limit += 1
            return False
        self._ip_window[src_ip] = (sec, cnt + 1)
        return True

    def start(self) -> None:
        s = load_settings()
        self.enabled = bool(s.get("syslog_enabled", True))
        self.port = int(s.get("syslog_port") or 1514)
        if not self.enabled or (self._thread and self._thread.is_alive()):
            return
        self._stop.clear()
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            sock.bind(("0.0.0.0", self.port))
            sock.settimeout(1.0)
            self._sock = sock
            self._thread = threading.Thread(target=self._loop, name="siem-syslog-udp", daemon=True)
            self._thread.start()
        except OSError:
            self.enabled = False
            self._sock = None

    def stop(self) -> None:
        self._stop.set()
        if self._sock:
            try:
                self._sock.close()
            except OSError:
                pass
            self._sock = None
        self._thread = None

    def status(self) -> dict[str, Any]:
        return {
            "enabled": self.enabled,
            "running": bool(self._thread and self._thread.is_alive()),
            "port": self.port,
            "protocol": "UDP (RFC 3164 / RFC 5424)",
            "received_count": self.received_count,
            "dropped_rate_limit": self.dropped_rate_limit,
            "max_pps_per_ip": self.max_pps_per_ip,
            "last_rx_ts": self.last_rx_ts,
        }

    def _loop(self) -> None:
        while not self._stop.is_set() and self._sock:
            try:
                data, addr = self._sock.recvfrom(4096)
            except socket.timeout:
                continue
            except OSError:
                break
            try:
                if not self.allow_packet(addr[0]):
                    continue
                text = data.decode("utf-8", errors="replace").strip()
                if text:
                    self.received_count += 1
                    self.last_rx_ts = int(time.time())
                    ingest_syslog_message(text, source_ip=addr[0])
            except Exception:
                continue
