"""Pi-Sentinel FastAPI backend — Full Network Defense, Diagnostics, NAS, Auth, WAN, Honeypot, Backup & Tailscale."""

from __future__ import annotations

import os
import shutil
import socket
import subprocess
import threading
import time
from contextlib import asynccontextmanager
from datetime import datetime
from pathlib import Path
from typing import Any

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse, RedirectResponse, Response
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel

from . import db, siem_collector, soc_engine
from .ai_analyst import (
    analyze_alert_with_ai,
    analyze_image_with_ai,
    analyze_soc_case_with_ai,
    ask_ai,
    build_network_snapshot,
    explain_investigation_with_ai,
    generate_stark_changes_briefing,
    send_telegram_alert,
    send_telegram_photo,
    send_telegram_text,
)
from .alexa_voice import alexa_status, speak_on_alexa
from .arp_guard import ArpSpoofGuard
from .auth import (
    SESSION_COOKIE,
    SESSION_TTL_SEC,
    VALID_ROLES,
    build_totp_uri,
    check_login_rate_limit,
    clear_login_failures,
    create_session,
    create_session_token,
    ensure_auth_tokens,
    generate_totp_secret,
    get_login_guard_status,
    has_role,
    hash_password,
    is_https_request,
    is_same_origin_request,
    is_setup_required,
    is_valid_desk_token,
    is_valid_watchdog_token,
    record_login_failure,
    required_role_for_request,
    revoke_session_token,
    validate_password_strength,
    validate_username,
    verify_password,
    verify_session,
    verify_session_token,
    verify_totp,
)
from .backup_manager import create_backup, list_backups, resolve_backup_file_for_download
from .cameras_manager import capture_snapshot, probe_camera_rtsp_port, sync_camera_ip_by_mac
from .config import load_settings, redacted_settings, save_settings
from .device_classifier import TYPE_LABELS, classify_all_lan_devices
from .diagnostics import (
    diagnose_adguard_live,
    diagnose_lan_device_event,
    diagnose_wifi_event,
    execute_restart_adguard,
    fmt_ts,
)
from .focus_timer import AdGuardFocusManager
from .health_guard import SystemHealthAndSecurityGuard
from .honeypot import LanHoneypot
from .quarantine import DEFAULT_QUARANTINE_MSG, QuarantineManager, deep_xray_device
from .vuln_auditor import VulnerabilityAuditor
from .ai_actions import execute_ai_command, run_auto_heal
from .auto_healer import AutoHealerDaemon
from .remediation_guide import (
    build_remediation_guide,
    dismiss_remediation_item,
    optimize_adguard_dns_fast,
    restore_dismissed_items,
    run_remediation_autofix,
)
from .lan_watcher import LanAndDnsWatcher
from .port_auditor import audit_lan_host
from .report_builder import build_printable_report_html
from .scheduler import DailyScheduler
from .service_monitor import ServiceHealthMonitor
from .speed_public_ip import InternetQualityManager
from .tailscale_manager import get_tailscale_status, start_tailscale_login
from .telegram_bot import TelegramInteractiveBot
from .usb_manager import (
    list_unmounted_usb_blocks,
    list_usb_bus_devices,
    list_usb_mounts,
    mount_usb_device,
    rescan_usb,
    safe_eject,
)
from .wan_monitor import WanDnsMonitor, compute_wan_sla
from .wifi_wids import PassiveWifiWIDS
from .wol_watcher import CriticalDeviceWatcher, send_wol_packet

STATIC_DIR = Path(__file__).parent / "static"

_STARK_CACHE: dict[str, Any] = {"text": "", "ts": 0, "provider": "", "model": ""}
_WATCHDOG_HEARTBEAT: dict[str, Any] = {"ts": 0, "host": "", "dns_ok": None, "dns_detail": "", "dns_ms": None}


def _get_lan_probe() -> dict[str, Any] | None:
    if not _WATCHDOG_HEARTBEAT.get("ts"):
        return None
    return dict(_WATCHDOG_HEARTBEAT)


def _should_notify_telegram(alert: dict[str, Any]) -> bool:
    """Action-required Telegram policy: only notify immediately when operator intervention is needed.

    Routine / auto-mitigated events (new MACs, already-blocked DNS threats, manual quarantines,
    cold boots, speedtests) stay in the dashboard and roll up into the single Daily Report.
    """
    s = load_settings()
    sev = str(alert.get("severity") or "info").lower()
    src = str(alert.get("source_id") or "").lower()
    sit = str(alert.get("situation") or "").lower()

    if not s.get("telegram_critical_only", True):
        return sev in ("high", "critical") or src.startswith("lan_new_")

    # Never spam Telegram for already-resolved or low/medium informational alerts
    if sit == "resolvido" or sev in ("info", "ok", "low", "medium"):
        return False

    # Never spam Telegram for manual quarantine triggered by the operator
    if src.startswith("alert_quar_"):
        return str(alert.get("quarantine_source") or "").lower() != "manual"

    # Explicitly silenced categories (tracked in UI + included in Daily Report)
    if src.startswith(("lan_new_", "dns_", "threat_", "pi_cold_boot", "speedtest_", "wan_", "public_ip_", "wifi_unrec_")):
        return False

    # Immediate intervention triggers ONLY:
    # - Honeypot hit (alert_hp_*)
    # - ARP Spoofing / MITM (arp_gw_*, arp_dup_*)
    # - Panel / SSH Brute-Force (auth_bf_*, ssh_bf_*)
    # - Hardware risk (pi_high_temp, disk_full_* with high/critical)
    # - Critical service down (alert_svc_down_* with critical)
    # - Critical Wi-Fi attack (wifi_deauth_*, wifi_eviltwin_* with critical)
    # - Critical vulnerability exposure (alert_vuln_* with critical)
    # - Watched critical device offline (crit_dev_* / wol_offline_*)
    if src.startswith(("alert_hp_", "arp_gw_", "arp_dup_", "auth_bf_", "ssh_bf_", "pi_high_temp", "disk_full_", "crit_dev_", "wol_offline_")):
        return True
    if src.startswith(("alert_svc_down_", "wifi_deauth_", "wifi_eviltwin_", "alert_vuln_")):
        return sev == "critical"

    return sev == "critical"


def _handle_new_alert(alert: dict[str, Any]) -> None:
    def worker() -> None:
        try:
            ev_cat = (alert.get("event_category") or "").lower()
            src_id = str(alert.get("source_id") or "")
            sev = str(alert.get("severity") or "info").lower()
            is_sec = ev_cat == "seguranca" or src_id.startswith(
                ("alert_hp_", "arp_", "auth_bf_", "ssh_bf_", "wifi_deauth_", "wifi_eviltwin_", "dns_threat_", "alert_vuln_")
            )
            if is_sec:
                entity = (
                    str(alert.get("entity_id") or "").strip()
                    or src_id.split("_")[-1]
                    or str(alert.get("category") or "lan")
                )
                soc_engine.ingest_security_signal(
                    kind=src_id.split("_")[0] if src_id else "security_alert",
                    sensor=str(alert.get("sensor") or alert.get("category") or "sentinel"),
                    title=str(alert.get("title") or "Alerta de segurança"),
                    entity_id=entity,
                    severity=sev,
                    source_id=src_id,
                    details={"details": str(alert.get("details") or "")[:300]},
                )
        except Exception:
            pass
        sev = alert.get("severity", "info")
        if _should_notify_telegram(alert):
            send_telegram_alert(alert)
        if sev == "critical":
            title = str(alert.get("title") or "Alerta crítico na rede").strip()
            speak_on_alexa(f"Atenção Pi-Sentinel. {title}.", is_auto_alert=True)

    threading.Thread(target=worker, daemon=True).start()


lan_watcher = LanAndDnsWatcher(on_alert=_handle_new_alert, on_quarantine_ip_drift=lambda m, ip: quarantine_manager.sync_quarantined_ip(m, ip))
wifi_wids = PassiveWifiWIDS(on_alert=_handle_new_alert)
service_monitor = ServiceHealthMonitor(
    get_wids_status=wifi_wids.status,
    get_lan_probe=_get_lan_probe,
    on_alert=_handle_new_alert,
)
wan_monitor = WanDnsMonitor(on_alert=_handle_new_alert)
quarantine_manager = QuarantineManager(
    get_adguard_client=lan_watcher.get_adguard_client,
    on_alert=_handle_new_alert,
)

def _handle_honeypot_hit(hit: dict[str, Any]) -> None:
    s = load_settings()
    if not s.get('quarantine_auto_honeypot', True):
        return
    src_ip = (hit.get('src_ip') or '').strip()
    mac = (hit.get('mac') or '').strip().lower()
    if not src_ip or src_ip in quarantine_manager.protected_ips():
        return
    if mac:
        dev = db.get_lan_device(mac)
        if dev and int(dev.get('trusted') or 0) == 1:
            return
    port = hit.get('port')
    svc = hit.get('service') or 'isca'
    quarantine_manager.quarantine_device(
        mac=mac,
        ip=src_ip,
        reason=f'Auto-Quarentena Honeypot: conexão suspeita na porta {port} ({svc})',
        source='honeypot_auto',
    )

honeypot = LanHoneypot(on_alert=_handle_new_alert, on_hit=_handle_honeypot_hit)
arp_guard = ArpSpoofGuard(on_alert=_handle_new_alert)
vuln_auditor = VulnerabilityAuditor(on_alert=_handle_new_alert)
critical_watcher = CriticalDeviceWatcher(on_alert=_handle_new_alert)
health_guard = SystemHealthAndSecurityGuard(on_alert=_handle_new_alert)
focus_manager = AdGuardFocusManager(get_adguard_client_fn=lan_watcher.get_adguard_client)
internet_quality = InternetQualityManager(on_alert=_handle_new_alert, get_watchdog_probe=_get_lan_probe)
syslog_receiver = siem_collector.SyslogUdpReceiver()


def _run_briefing_internal() -> dict[str, Any]:
    service_monitor.check_once()
    live_ag = diagnose_adguard_live(lan_probe=_get_lan_probe())
    changes = _build_stark_changes()
    res = generate_stark_changes_briefing(changes, live_adguard_diag=live_ag)
    if res.get("ok"):
        _STARK_CACHE.update(
            {
                "text": res["text"],
                "ts": int(time.time()),
                "provider": res.get("provider", ""),
                "model": res.get("model", ""),
            }
        )
    return {**res, "changes": changes, "live_adguard": live_ag}


scheduler = DailyScheduler(
    run_briefing_fn=_run_briefing_internal,
    run_vuln_audit_fn=lambda: vuln_auditor.run_audit(trigger='weekly_auto'),
)


def _bot_block_domain(domain: str) -> dict[str, Any]:
    return lan_watcher.get_adguard_client().block_domain(domain)


def _bot_allow_domain(domain: str) -> dict[str, Any]:
    return lan_watcher.get_adguard_client().allow_domain(domain)


def _bot_doh_guard(enabled: bool | None) -> dict[str, Any]:
    ag = lan_watcher.get_adguard_client()
    return ag.get_doh_bypass_status() if enabled is None else ag.set_doh_bypass(enabled)


def _bot_scan_lan() -> dict[str, Any]:
    devs = lan_watcher.scan_lan_once(deep=True)
    stats = lan_watcher.last_scan_stats or {}
    return {
        "count": len(devs),
        "online_count": int(stats.get("online_now") or len(lan_watcher.live_online_macs)),
        "ip_changes": stats.get("ip_changes") or [],
    }


def _bot_investigate_event(event_id: int) -> dict[str, Any]:
    return api_investigate_event(event_id, InvestigateReq(explain=False))


telegram_bot = TelegramInteractiveBot(
    get_overview_fn=lambda: _build_overview_payload(),
    run_briefing_fn=_run_briefing_internal,
    block_domain_fn=_bot_block_domain,
    get_lan_probe_fn=_get_lan_probe,
    investigate_event_fn=_bot_investigate_event,
    run_speedtest_fn=internet_quality.run_speedtest,
    start_focus_fn=focus_manager.start_focus,
    cancel_focus_fn=focus_manager.cancel_all,
    allow_domain_fn=_bot_allow_domain,
    run_repair_fn=lambda: auto_healer.run_repair(source="telegram", include_vuln_audit=False),
    doh_guard_fn=_bot_doh_guard,
    scan_lan_fn=_bot_scan_lan,
)


def reprocess_events() -> dict[str, Any]:
    updated = 0
    events = db.list_timeline_events(limit=100)
    for ev in events:
        kind = ev.get("kind", "")
        if kind == "device_new":
            diag = diagnose_lan_device_event(
                ev, adguard_client=lan_watcher.get_adguard_client() if lan_watcher.adguard_online else None
            )
            db.update_timeline_event(
                ev["id"],
                title=diag["title"],
                question=diag["next_action"],
                severity=diag["severity"],
                category=diag["category"],
                confidence=diag["confidence"],
                impact=diag["impact"],
                situation=diag["situation"],
                status="resolved" if diag["situation"] == "resolvido" else ev["status"],
                evidence=diag["device_evidence"],
                sensor=ev.get("sensor") or "lan_arp_watcher",
                last_check_result=diag,
            )
            updated += 1
        elif kind == "wifi_alert":
            diag = diagnose_wifi_event(ev, wifi_wids.status())
            ev_data = dict(ev.get("evidence") or {})
            ev_data["bssids_observados"] = "; ".join(
                f"{r['bssid']} (ch {r['canal']}, {r['banda']}, {r['seguranca']}, {r['no_inventario']})"
                for r in diag.get("observed_bssids", [])
            )
            db.update_timeline_event(
                ev["id"],
                title=diag["title"],
                question=diag["next_action"],
                severity=diag["severity"],
                category=diag["category"],
                confidence=diag["confidence"],
                impact=diag["impact"],
                situation=diag["situation"],
                status="resolved" if diag["situation"] == "resolvido" else "open",
                evidence=ev_data,
                sensor=ev.get("sensor") or "wifi_wids_wlan1",
                last_check_result=diag,
            )
            if diag["category"] == "inventario":
                bssid = (ev.get("entity_id") or "").lower().strip()
                ssid = ev_data.get("ssid", "")
                if ssid and bssid:
                    db.acknowledge_alerts_by_source(f"wifi_eviltwin_{ssid}_{bssid}")
            updated += 1
        elif kind in ("service_down", "service_up"):
            db.update_timeline_event(
                ev["id"],
                category="disponibilidade",
                confidence="confirmado",
                sensor=ev.get("sensor") or "service_health_monitor",
                situation="resolvido" if ev.get("status") == "resolved" else "em_analise",
            )
            updated += 1
    return {"reprocessed": updated}


@asynccontextmanager
async def lifespan(_app: FastAPI):
    db.init_db()
    db.clean_polluted_lan_records()
    db.seed_detected_cameras()
    ensure_auth_tokens()
    lan_watcher.start()
    wifi_wids.start()
    service_monitor.start()
    wan_monitor.start()
    quarantine_manager.start()
    honeypot.start()
    arp_guard.start()
    critical_watcher.start()
    health_guard.start()
    focus_manager.start()
    internet_quality.start()
    scheduler.start()
    auto_healer.start()
    telegram_bot.start()
    syslog_receiver.start()
    threading.Thread(target=reprocess_events, daemon=True).start()
    yield
    syslog_receiver.stop()
    telegram_bot.stop()
    auto_healer.stop()
    scheduler.stop()
    internet_quality.stop()
    focus_manager.stop()
    health_guard.stop()
    critical_watcher.stop()
    arp_guard.stop()
    honeypot.stop()
    quarantine_manager.stop()
    wan_monitor.stop()
    service_monitor.stop()
    lan_watcher.stop()
    wifi_wids.stop()


UI_BUILD = "2026.12.16-v4.0"


app = FastAPI(
    title="Pi-Sentinel",
    version="10.0.0",
    description="Sentinela de Rede Local, Radar Wi-Fi Passivo, DNS, NAS USB, Câmeras IP, Alexa e Analista IA — Desenvolvido por Roberto Felix Vieira .",
    contact={"name": "Roberto Felix Vieira"},
    lifespan=lifespan,
)
if STATIC_DIR.exists():
    app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")


# ==================== AUTHENTICATION, RBAC, CSRF & SECURITY HEADERS MIDDLEWARE ====================
PUBLIC_EXACT = {
    "/login",
    "/api/auth/setup",
    "/api/auth/login",
    "/api/auth/logout",
    "/api/auth/me",
    "/api/health",
    "/api/about",
    "/sw.js",
    "/manifest.json",
}

CSP_POLICY = (
    "default-src 'self'; "
    "img-src 'self' data: blob:; "
    "style-src 'self' 'unsafe-inline'; "
    "script-src 'self' 'unsafe-inline'; "
    "connect-src 'self'; "
    "font-src 'self' data:; "
    "frame-ancestors 'none'; "
    "base-uri 'self'; "
    "form-action 'self'"
)


def _client_ip(request: Request) -> str:
    return (request.client.host if request.client else "desconhecido") or "desconhecido"


def _apply_security_headers(resp: Any, request: Request) -> Any:
    resp.headers.setdefault("X-Content-Type-Options", "nosniff")
    resp.headers.setdefault("X-Frame-Options", "DENY")
    resp.headers.setdefault("Referrer-Policy", "no-referrer")
    resp.headers.setdefault("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
    resp.headers.setdefault("Content-Security-Policy", CSP_POLICY)
    if is_https_request(request.url.scheme, request.headers, _client_ip(request)) and load_settings().get("hsts_enabled", False):
        resp.headers.setdefault("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
    return resp


def _render_login_response(request: Request) -> Any:
    """Serve login.html directly with HTTP 200 instead of 302 (avoids blank-page abort in embedded webviews)."""
    html_file = STATIC_DIR / "login.html"
    if html_file.exists():
        resp = FileResponse(
            html_file,
            headers={
                "Cache-Control": "no-store, no-cache, must-revalidate, max-age=0",
                "Pragma": "no-cache",
                "Expires": "0",
            },
        )
    else:
        resp = HTMLResponse("<h1>Pi-Sentinel Login</h1>")
    return _apply_security_headers(resp, request)


def _should_auto_audit(method: str, path: str) -> bool:
    if method.upper() not in ("POST", "PUT", "PATCH", "DELETE"):
        return False
    if not path.startswith("/api/"):
        return False
    # Auth, users and settings write their own granular audit records
    if path.startswith(("/api/auth/", "/api/users", "/api/watchdog/", "/api/settings")):
        return False
    return True


@app.middleware("http")
async def auth_middleware(request: Request, call_next):
    path = request.url.path
    method = request.method.upper()
    ip = _client_ip(request)
    request.state.user = ""
    request.state.role = ""
    request.state.session_jti = ""

    if path.startswith("/static/") or path in PUBLIC_EXACT:
        resp = await call_next(request)
        if path in ("/", "/login", "/desk", "/sw.js") or path.endswith((".js", ".css", ".html")):
            resp.headers["Cache-Control"] = "no-store, no-cache, must-revalidate, max-age=0"
            resp.headers["Pragma"] = "no-cache"
            resp.headers["Expires"] = "0"
        return _apply_security_headers(resp, request)

    s = load_settings()
    if not s.get("auth_enabled", True):
        request.state.user = (s.get("auth_user") or "local-admin").strip()
        request.state.role = "admin"
        resp = await call_next(request)
        return _apply_security_headers(resp, request)

    # PC Watchdog heartbeat & endpoint telemetry use dedicated header token
    if path.startswith("/api/watchdog/") or path == "/api/siem/endpoint-events":
        if is_valid_watchdog_token(request.headers.get("X-Watchdog-Token")):
            request.state.user = "watchdog"
            request.state.role = "analyst"
            return _apply_security_headers(await call_next(request), request)
        sess = verify_session(request.cookies.get(SESSION_COOKIE))
        if sess:
            request.state.user = sess["username"]
            request.state.role = sess["role"]
            request.state.session_jti = sess["jti"]
            return _apply_security_headers(await call_next(request), request)
        return _apply_security_headers(JSONResponse({"detail": "Token de watchdog inválido"}, status_code=401), request)

    # Read-only Desk display (/desk & /api/desk/summary) accepts session OR desk token
    if path in ("/desk", "/api/desk/summary"):
        sess = verify_session(request.cookies.get(SESSION_COOKIE))
        if sess:
            request.state.user = sess["username"]
            request.state.role = sess["role"]
            request.state.session_jti = sess["jti"]
            return _apply_security_headers(await call_next(request), request)
        if is_valid_desk_token(request.query_params.get("token")):
            request.state.user = "desk-display"
            request.state.role = "viewer"
            return _apply_security_headers(await call_next(request), request)
        if path == "/desk":
            return _render_login_response(request)
        return _apply_security_headers(JSONResponse({"detail": "Token de exibição inválido"}, status_code=401), request)

    # First-Run Setup guard (no default password ever)
    if is_setup_required():
        if path.startswith("/api/"):
            return _apply_security_headers(
                JSONResponse({"detail": "Configuração inicial do administrador necessária.", "setup_required": True}, status_code=401),
                request,
            )
        return _render_login_response(request)

    # Standard revocable session authentication
    sess = verify_session(request.cookies.get(SESSION_COOKIE))
    if not sess:
        if path.startswith("/api/"):
            return _apply_security_headers(JSONResponse({"detail": "Autenticação necessária"}, status_code=401), request)
        return _render_login_response(request)

    request.state.user = sess["username"]
    request.state.role = sess["role"]
    request.state.session_jti = sess["jti"]

    # CSRF same-origin validation on cookie-authenticated mutating requests
    if method in ("POST", "PUT", "PATCH", "DELETE"):
        if not is_same_origin_request(request.headers, request.headers.get("host", "")):
            db.add_audit_log(
                "security.csrf_blocked",
                actor=sess["username"],
                role=sess["role"],
                ip=ip,
                target=f"{method} {path}",
                status="denied",
                details={
                    "origin": request.headers.get("origin", ""),
                    "sec_fetch_site": request.headers.get("sec-fetch-site", ""),
                },
            )
            return _apply_security_headers(
                JSONResponse({"detail": "Requisição bloqueada por proteção CSRF (origem inválida)."}, status_code=403),
                request,
            )

    # RBAC authorization check
    req_role = required_role_for_request(method, path)
    if not has_role(sess["role"], req_role):
        db.add_audit_log(
            "rbac.denied",
            actor=sess["username"],
            role=sess["role"],
            ip=ip,
            target=f"{method} {path}",
            status="denied",
            details={"required_role": req_role},
        )
        return _apply_security_headers(
            JSONResponse(
                {"detail": f"Permissão insuficiente para esta ação (requer papel '{req_role}')."},
                status_code=403,
            ),
            request,
        )

    resp = await call_next(request)

    if _should_auto_audit(method, path):
        try:
            db.add_audit_log(
                f"api.{method.lower()}",
                actor=sess["username"],
                role=sess["role"],
                ip=ip,
                target=path,
                status="ok" if resp.status_code < 400 else "error",
                details={"http_status": resp.status_code},
            )
        except Exception:
            pass

    return _apply_security_headers(resp, request)


def _get_host_ip() -> str:
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("8.8.8.8", 80))
        ip = s.getsockname()[0]
        s.close()
        return ip
    except Exception:
        return "192.168.0.102"


def _get_system_metrics() -> dict[str, Any]:
    mem_total = mem_avail = 0
    try:
        for line in Path("/proc/meminfo").read_text().splitlines():
            if line.startswith("MemTotal:"):
                mem_total = int(line.split()[1]) // 1024
            elif line.startswith("MemAvailable:"):
                mem_avail = int(line.split()[1]) // 1024
    except Exception:
        pass

    temp_c: float | None = None
    try:
        raw = Path("/sys/class/thermal/thermal_zone0/temp").read_text().strip()
        temp_c = round(int(raw) / 1000.0, 1)
    except Exception:
        pass

    uptime_sec = 0
    load_1m = 0.0
    try:
        uptime_sec = int(float(Path("/proc/uptime").read_text().split()[0]))
        load_1m = round(os.getloadavg()[0], 2)
    except Exception:
        pass

    disk = shutil.disk_usage("/")

    throttled_hex = ""
    undervoltage_now = False
    undervoltage_past = False
    throttled_now = False
    throttled_past = False
    try:
        out = subprocess.run(["vcgencmd", "get_throttled"], capture_output=True, text=True, timeout=2, check=False).stdout.strip()
        if "throttled=0x" in out:
            throttled_hex = out.split("throttled=")[1].strip()
            flags = int(throttled_hex, 16)
            undervoltage_now = bool(flags & 0x1)
            throttled_now = bool(flags & 0x4)
            undervoltage_past = bool(flags & 0x10000)
            throttled_past = bool(flags & 0x40000)
    except Exception:
        pass

    cpu_clock_mhz: int | None = None
    cpu_clock_max_mhz: int = 1200
    try:
        clk_out = subprocess.run(["vcgencmd", "measure_clock", "arm"], capture_output=True, text=True, timeout=2, check=False).stdout.strip()
        if "=" in clk_out:
            cpu_clock_mhz = round(int(clk_out.split("=", 1)[1].strip()) / 1_000_000)
    except Exception:
        pass
    if cpu_clock_mhz is None:
        try:
            cpu_clock_mhz = round(int(Path("/sys/devices/system/cpu/cpu0/cpufreq/scaling_cur_freq").read_text().strip()) / 1000)
        except Exception:
            pass
    try:
        cpu_clock_max_mhz = round(int(Path("/sys/devices/system/cpu/cpu0/cpufreq/scaling_max_freq").read_text().strip()) / 1000)
    except Exception:
        pass

    core_volts: float | None = None
    try:
        v_out = subprocess.run(["vcgencmd", "measure_volts", "core"], capture_output=True, text=True, timeout=2, check=False).stdout.strip()
        if "=" in v_out:
            v_str = v_out.split("=", 1)[1].strip().rstrip("Vv")
            core_volts = round(float(v_str), 4)
    except Exception:
        pass

    return {
        "hostname": socket.gethostname(),
        "ip": _get_host_ip(),
        "mem_total_mb": mem_total,
        "mem_used_mb": max(0, mem_total - mem_avail),
        "mem_avail_mb": mem_avail,
        "temp_c": temp_c,
        "uptime_sec": uptime_sec,
        "load_1m": load_1m,
        "disk_free_gb": round(disk.free / (1024**3), 1),
        "disk_total_gb": round(disk.total / (1024**3), 1),
        "throttled_hex": throttled_hex,
        "undervoltage_now": undervoltage_now,
        "throttled_now": throttled_now,
        "undervoltage_past": undervoltage_past,
        "throttled_past": throttled_past,
        "cpu_clock_mhz": cpu_clock_mhz,
        "cpu_clock_max_mhz": cpu_clock_max_mhz,
        "core_volts": core_volts,
    }


# ==================== PAGES & AUTH ENDPOINTS ====================

@app.get("/api/health")
def api_health():
    return {"ok": True, "ts": int(time.time()), "version": "10.0.0"}


@app.get("/api/about")
def api_about():
    return {
        "name": "Pi-Sentinel",
        "version": "10.0.0",
        "description": "Home-Lab SOC Profissional: Correlação MITRE ATT&CK, SIEM, Radar Wi-Fi WIDS, DNS, Quarentena L2 e Analista IA",
        "developer": "Roberto Felix Vieira",
        "contact": "GitHub / Pi-Sentinel",
        "phone_raw": "",
    }


@app.get("/sw.js")
def pwa_service_worker():
    sw_file = STATIC_DIR / "sw.js"
    return FileResponse(
        path=str(sw_file),
        media_type="application/javascript",
        headers={"Service-Worker-Allowed": "/", "Cache-Control": "no-store, no-cache, must-revalidate, max-age=0", "Pragma": "no-cache"},
    )


@app.get("/manifest.json")
def pwa_manifest():
    return FileResponse(path=str(STATIC_DIR / "manifest.json"), media_type="application/manifest+json")


@app.get("/report", response_class=HTMLResponse)
def printable_report():
    ov = _build_overview_payload()
    sla24 = compute_wan_sla(hours=24)
    sla7d = compute_wan_sla(hours=168)
    iq = internet_quality.status()
    return HTMLResponse(build_printable_report_html(ov, sla24, sla7d, iq))


@app.get("/login", response_class=HTMLResponse)
def login_page():
    html_file = STATIC_DIR / "login.html"
    if html_file.exists():
        return FileResponse(html_file)
    return HTMLResponse("<h1>Pi-Sentinel Login</h1>")


@app.get("/", response_class=HTMLResponse)
def index():
    html_file = STATIC_DIR / "index.html"
    if html_file.exists():
        return FileResponse(
            html_file,
            headers={
                "Cache-Control": "no-store, no-cache, must-revalidate, max-age=0",
                "Pragma": "no-cache",
                "Expires": "0",
            },
        )
    return HTMLResponse("<h1>Pi-Sentinel</h1><p>Interface não encontrada.</p>")


@app.get("/desk", response_class=HTMLResponse)
def desk_mode():
    html_file = STATIC_DIR / "desk.html"
    if html_file.exists():
        return FileResponse(html_file)
    return HTMLResponse("<h1>Pi-Sentinel Desk</h1>")


class SetupAdminReq(BaseModel):
    username: str
    password: str


class LoginReq(BaseModel):
    username: str
    password: str
    totp_code: str = ""


def _set_session_cookie(resp: JSONResponse, token: str, request: Request) -> None:
    resp.set_cookie(
        key=SESSION_COOKIE,
        value=token,
        max_age=SESSION_TTL_SEC,
        httponly=True,
        samesite="lax",
        secure=is_https_request(request.url.scheme, request.headers, _client_ip(request)),
    )


@app.post("/api/auth/setup")
def api_auth_setup(body: SetupAdminReq, request: Request):
    """First-run administrator creation (replaces insecure default password)."""
    if not is_setup_required():
        raise HTTPException(status_code=409, detail="Administrador inicial já configurado.")
    ok_u, uname_or_err = validate_username(body.username)
    if not ok_u:
        raise HTTPException(status_code=400, detail=uname_or_err)
    ok_p, pw_err = validate_password_strength(body.password)
    if not ok_p:
        raise HTTPException(status_code=400, detail=pw_err)

    client_ip = _client_ip(request)
    pw_hash = hash_password(body.password)
    user = db.create_user(uname_or_err, pw_hash, role="admin")
    save_settings({"auth_user": uname_or_err, "auth_password_hash": pw_hash})
    token, sess_rec = create_session(
        uname_or_err,
        "admin",
        ip=client_ip,
        user_agent=request.headers.get("user-agent", ""),
    )
    db.record_user_login(uname_or_err, client_ip)
    db.add_audit_log(
        "auth.setup_admin",
        actor=uname_or_err,
        role="admin",
        ip=client_ip,
        target=uname_or_err,
        status="ok",
        details={"session_jti": sess_rec["jti"]},
    )
    resp = JSONResponse({"ok": True, "username": user["username"], "role": user["role"]})
    _set_session_cookie(resp, token, request)
    return resp


@app.post("/api/auth/login")
def api_auth_login(body: LoginReq, request: Request):
    client_ip = _client_ip(request)
    if is_setup_required():
        raise HTTPException(
            status_code=409,
            detail="Nenhum administrador cadastrado. Conclua a configuração inicial primeiro.",
        )
    allowed, retry_sec = check_login_rate_limit(client_ip)
    if not allowed:
        db.add_audit_log(
            "auth.login_rate_limited",
            actor=(body.username or "").strip().lower() or "desconhecido",
            ip=client_ip,
            target="/api/auth/login",
            status="denied",
            details={"retry_after_sec": retry_sec},
        )
        raise HTTPException(
            status_code=429,
            detail=f"Muitas tentativas inválidas. Bloqueio temporário ativo ({retry_sec}s restantes).",
        )

    ensure_auth_tokens()
    uname = (body.username or "").strip().lower()
    user_row = db.get_user(uname)
    auth_ok = bool(
        user_row
        and not user_row.get("disabled")
        and verify_password(body.password, str(user_row.get("password_hash") or ""))
    )

    if not auth_ok:
        just_locked, fails = record_login_failure(client_ip)
        db.add_audit_log(
            "auth.login_failed",
            actor=uname or "desconhecido",
            role=str((user_row or {}).get("role") or ""),
            ip=client_ip,
            target=uname or "desconhecido",
            status="denied",
            details={"attempts": fails, "locked": just_locked, "reason": "bad_credentials_or_disabled"},
        )
        if just_locked:
            now = int(time.time())
            hhmm = datetime.now().strftime("%Hh%M")
            title = f"Bloqueio de força bruta no login do painel ({client_ip})"
            ev = db.add_timeline_event(
                kind="auth_bruteforce",
                severity="critical",
                title=title,
                question=f"{fails} senhas incorretas vindas de {client_ip} até {hhmm}. IP bloqueado por 15 min.",
                evidence={"ip_origem": client_ip, "tentativas": fails, "bloqueio_min": 15, "horario": fmt_ts(now)},
                entity_type="auth_bruteforce",
                entity_id=client_ip,
                status="open",
                source_id=f"auth_bf_{client_ip}",
                dedupe_seconds=900,
                sensor="auth_guard",
                category="seguranca",
                confidence="confirmado",
                impact=f"Acesso ao login bloqueado temporariamente para {client_ip}.",
                situation="em_analise",
            )
            alert = db.add_alert(
                category="SISTEMA",
                severity="critical",
                title=title,
                details=f"Origem: {client_ip} | {fails} tentativas inválidas em 10 min.",
                source_id=f"auth_bf_{client_ip}",
                dedupe_seconds=900,
            )
            if alert:
                alert.update({
                    "event_category": "seguranca",
                    "confidence": "confirmado",
                    "impact": f"Tentativa repetida de login no painel Pi-Sentinel a partir de {client_ip}.",
                    "situation": "em_analise",
                    "next_action": "Verifique qual dispositivo possui este IP na aba Rede LAN.",
                    "last_verification": f"Bloqueio automático aplicado às {fmt_ts(now)}.",
                    "timeline_event_id": ev["id"] if ev else None,
                })
                _handle_new_alert(alert)
            raise HTTPException(
                status_code=429,
                detail="Muitas tentativas inválidas. IP bloqueado por 15 minutos.",
            )
        raise HTTPException(status_code=401, detail="Usuário ou senha inválidos.")

    # Optional per-user 2FA TOTP verification
    if user_row and user_row.get("totp_enabled"):
        if not (body.totp_code or "").strip():
            return JSONResponse(
                {"detail": "Código 2FA (TOTP) obrigatório.", "totp_required": True},
                status_code=401,
            )
        if not verify_totp(str(user_row.get("totp_secret") or ""), body.totp_code):
            record_login_failure(client_ip)
            db.add_audit_log(
                "auth.totp_failed",
                actor=uname,
                role=str(user_row.get("role") or ""),
                ip=client_ip,
                target=uname,
                status="denied",
            )
            return JSONResponse(
                {"detail": "Código 2FA inválido ou expirado.", "totp_required": True},
                status_code=401,
            )

    clear_login_failures(client_ip)
    role = str(user_row.get("role") or "viewer")
    token, sess_rec = create_session(
        uname,
        role,
        ip=client_ip,
        user_agent=request.headers.get("user-agent", ""),
    )
    db.record_user_login(uname, client_ip)
    db.add_audit_log(
        "auth.login",
        actor=uname,
        role=role,
        ip=client_ip,
        target=uname,
        status="ok",
        details={"totp_used": bool(user_row.get("totp_enabled")), "session_jti": sess_rec["jti"]},
    )
    resp = JSONResponse({"ok": True, "username": uname, "role": role})
    _set_session_cookie(resp, token, request)
    return resp


@app.post("/api/auth/logout")
def api_auth_logout(request: Request):
    if not is_same_origin_request(request.headers, request.headers.get("host", "")):
        raise HTTPException(status_code=403, detail="Requisição bloqueada por proteção CSRF.")
    revoked = revoke_session_token(request.cookies.get(SESSION_COOKIE))
    if revoked:
        db.add_audit_log(
            "auth.logout",
            actor=revoked.get("username") or "desconhecido",
            role=revoked.get("role") or "",
            ip=_client_ip(request),
            target=revoked.get("jti") or "",
            status="ok",
        )
    resp = JSONResponse({"ok": True})
    resp.delete_cookie(SESSION_COOKIE)
    return resp


@app.get("/api/auth/me")
def api_auth_me(request: Request):
    s = load_settings()
    setup_req = is_setup_required()
    sess = verify_session(request.cookies.get(SESSION_COOKIE))
    if sess:
        u = db.get_user(sess["username"]) or {}
        return {
            "auth_enabled": bool(s.get("auth_enabled", True)),
            "setup_required": setup_req,
            "authenticated": True,
            "username": sess["username"],
            "role": sess["role"],
            "totp_enabled": bool(u.get("totp_enabled")),
            "session_jti": sess["jti"],
        }
    auth_enabled = bool(s.get("auth_enabled", True))
    return {
        "auth_enabled": auth_enabled,
        "setup_required": setup_req,
        "authenticated": not auth_enabled,
        "username": (s.get("auth_user") or "local-admin") if not auth_enabled else "",
        "role": "admin" if not auth_enabled else "",
        "totp_enabled": False,
        "session_jti": "",
    }


class ChangePasswordReq(BaseModel):
    current_password: str
    new_password: str


@app.post("/api/auth/password")
def api_auth_change_password(body: ChangePasswordReq, request: Request):
    ensure_auth_tokens()
    actor = getattr(request.state, "user", "") or (load_settings().get("auth_user") or "").strip().lower()
    role = getattr(request.state, "role", "") or "admin"
    cur_jti = getattr(request.state, "session_jti", "") or None
    user_row = db.get_user(actor)
    if not user_row or not verify_password(body.current_password, str(user_row.get("password_hash") or "")):
        raise HTTPException(status_code=400, detail="Senha atual incorreta.")
    ok_p, pw_err = validate_password_strength(body.new_password)
    if not ok_p:
        raise HTTPException(status_code=400, detail=pw_err)
    new_hash = hash_password(body.new_password)
    db.update_user(actor, password_hash=new_hash)
    if (load_settings().get("auth_user") or "").strip().lower() == actor:
        save_settings({"auth_password_hash": new_hash})
    revoked_count = db.revoke_user_sessions(actor, except_jti=cur_jti)
    db.add_audit_log(
        "auth.password_change",
        actor=actor,
        role=role,
        ip=_client_ip(request),
        target=actor,
        status="ok",
        details={"other_sessions_revoked": revoked_count},
    )
    return {"ok": True, "message": "Senha atualizada e outras sessões encerradas.", "other_sessions_revoked": revoked_count}


# ==================== SESSIONS, 2FA TOTP, RBAC USERS & AUDIT TRAIL ====================

@app.get("/api/auth/sessions")
def api_auth_list_sessions(request: Request, mine: int = 0):
    actor = getattr(request.state, "user", "")
    role = getattr(request.state, "role", "viewer")
    cur_jti = getattr(request.state, "session_jti", "")
    filter_user = actor if (mine or not has_role(role, "admin")) else None
    items = db.list_active_sessions(username=filter_user)
    for item in items:
        item["is_current"] = item.get("jti") == cur_jti
    return {"sessions": items, "count": len(items)}


@app.delete("/api/auth/sessions/{jti}")
def api_auth_revoke_session(jti: str, request: Request):
    actor = getattr(request.state, "user", "")
    role = getattr(request.state, "role", "viewer")
    sess = db.get_active_session(jti)
    if not sess:
        raise HTTPException(status_code=404, detail="Sessão não encontrada ou já revogada.")
    if sess["username"] != actor and not has_role(role, "admin"):
        raise HTTPException(status_code=403, detail="Sem permissão para revogar sessão de outro usuário.")
    db.revoke_session(jti)
    db.add_audit_log(
        "auth.session_revoke",
        actor=actor,
        role=role,
        ip=_client_ip(request),
        target=f"{sess['username']}:{jti[:8]}",
        status="ok",
    )
    return {"ok": True, "revoked_jti": jti}


@app.post("/api/auth/totp/setup")
def api_auth_totp_setup(request: Request):
    actor = getattr(request.state, "user", "")
    role = getattr(request.state, "role", "viewer")
    user_row = db.get_user(actor)
    if not user_row:
        raise HTTPException(status_code=404, detail="Usuário não encontrado.")
    secret = generate_totp_secret()
    db.update_user(actor, totp_secret=secret, totp_enabled=False)
    db.add_audit_log(
        "auth.totp_setup_started",
        actor=actor,
        role=role,
        ip=_client_ip(request),
        target=actor,
        status="ok",
    )
    return {
        "ok": True,
        "secret": secret,
        "otpauth_uri": build_totp_uri(actor, secret),
        "message": "Escaneie ou cadastre a chave no aplicativo autenticador e confirme com o código de 6 dígitos.",
    }


class TotpCodeReq(BaseModel):
    code: str


@app.post("/api/auth/totp/enable")
def api_auth_totp_enable(body: TotpCodeReq, request: Request):
    actor = getattr(request.state, "user", "")
    role = getattr(request.state, "role", "viewer")
    user_row = db.get_user(actor)
    if not user_row or not user_row.get("totp_secret"):
        raise HTTPException(status_code=400, detail="Inicie a configuração do 2FA primeiro.")
    if not verify_totp(str(user_row["totp_secret"]), body.code):
        raise HTTPException(status_code=400, detail="Código 2FA inválido.")
    db.update_user(actor, totp_enabled=True)
    db.add_audit_log(
        "auth.totp_enabled",
        actor=actor,
        role=role,
        ip=_client_ip(request),
        target=actor,
        status="ok",
    )
    return {"ok": True, "totp_enabled": True}


class TotpDisableReq(BaseModel):
    password: str
    code: str


@app.post("/api/auth/totp/disable")
def api_auth_totp_disable(body: TotpDisableReq, request: Request):
    actor = getattr(request.state, "user", "")
    role = getattr(request.state, "role", "viewer")
    user_row = db.get_user(actor)
    if not user_row or not verify_password(body.password, str(user_row.get("password_hash") or "")):
        raise HTTPException(status_code=400, detail="Senha atual incorreta.")
    if user_row.get("totp_enabled") and not verify_totp(str(user_row.get("totp_secret") or ""), body.code):
        raise HTTPException(status_code=400, detail="Código 2FA inválido.")
    db.update_user(actor, totp_secret="", totp_enabled=False)
    db.add_audit_log(
        "auth.totp_disabled",
        actor=actor,
        role=role,
        ip=_client_ip(request),
        target=actor,
        status="ok",
    )
    return {"ok": True, "totp_enabled": False}


class CreateUserReq(BaseModel):
    username: str
    password: str
    role: str = "analyst"


class UpdateUserReq(BaseModel):
    role: str | None = None
    disabled: bool | None = None
    password: str | None = None
    reset_totp: bool = False


@app.get("/api/users")
def api_list_users():
    return {"users": db.list_users(), "roles": list(VALID_ROLES)}


@app.post("/api/users")
def api_create_user(body: CreateUserReq, request: Request):
    ok_u, uname_or_err = validate_username(body.username)
    if not ok_u:
        raise HTTPException(status_code=400, detail=uname_or_err)
    ok_p, pw_err = validate_password_strength(body.password)
    if not ok_p:
        raise HTTPException(status_code=400, detail=pw_err)
    role = (body.role or "analyst").strip().lower()
    if role not in VALID_ROLES:
        raise HTTPException(status_code=400, detail=f"Papel inválido. Use: {', '.join(VALID_ROLES)}.")
    if db.get_user(uname_or_err):
        raise HTTPException(status_code=409, detail="Usuário já existe.")
    created = db.create_user(uname_or_err, hash_password(body.password), role=role)
    db.add_audit_log(
        "users.create",
        actor=getattr(request.state, "user", "admin"),
        role=getattr(request.state, "role", "admin"),
        ip=_client_ip(request),
        target=uname_or_err,
        status="ok",
        details={"role": role},
    )
    return {"ok": True, "user": created}


@app.patch("/api/users/{username}")
def api_update_user(username: str, body: UpdateUserReq, request: Request):
    target = (username or "").strip().lower()
    existing = db.get_user(target)
    if not existing:
        raise HTTPException(status_code=404, detail="Usuário não encontrado.")

    is_target_active_admin = existing["role"] == "admin" and not existing.get("disabled")
    demoting = body.role is not None and body.role.strip().lower() != "admin"
    disabling = body.disabled is True
    if is_target_active_admin and (demoting or disabling) and db.count_admins(active_only=True) <= 1:
        raise HTTPException(status_code=400, detail="Não é possível remover ou desativar o último administrador ativo.")

    pw_hash = None
    if body.password is not None:
        ok_p, pw_err = validate_password_strength(body.password)
        if not ok_p:
            raise HTTPException(status_code=400, detail=pw_err)
        pw_hash = hash_password(body.password)

    new_role = None
    if body.role is not None:
        r = body.role.strip().lower()
        if r not in VALID_ROLES:
            raise HTTPException(status_code=400, detail=f"Papel inválido. Use: {', '.join(VALID_ROLES)}.")
        new_role = r

    updated = db.update_user(
        target,
        password_hash=pw_hash,
        role=new_role,
        disabled=body.disabled,
        totp_secret="" if body.reset_totp else None,
        totp_enabled=False if body.reset_totp else None,
    )
    if body.disabled or pw_hash is not None:
        db.revoke_user_sessions(target)

    db.add_audit_log(
        "users.update",
        actor=getattr(request.state, "user", "admin"),
        role=getattr(request.state, "role", "admin"),
        ip=_client_ip(request),
        target=target,
        status="ok",
        details={
            "role": new_role,
            "disabled": body.disabled,
            "password_reset": pw_hash is not None,
            "reset_totp": body.reset_totp,
        },
    )
    return {"ok": True, "user": updated}


@app.delete("/api/users/{username}")
def api_delete_user(username: str, request: Request):
    target = (username or "").strip().lower()
    actor = getattr(request.state, "user", "")
    existing = db.get_user(target)
    if not existing:
        raise HTTPException(status_code=404, detail="Usuário não encontrado.")
    if target == actor:
        raise HTTPException(status_code=400, detail="Você não pode excluir a própria conta logada.")
    if existing["role"] == "admin" and not existing.get("disabled") and db.count_admins(active_only=True) <= 1:
        raise HTTPException(status_code=400, detail="Não é possível excluir o último administrador ativo.")
    db.delete_user(target)
    db.add_audit_log(
        "users.delete",
        actor=actor or "admin",
        role=getattr(request.state, "role", "admin"),
        ip=_client_ip(request),
        target=target,
        status="ok",
    )
    return {"ok": True, "deleted": target}


@app.get("/api/audit")
def api_list_audit(
    limit: int = 100,
    actor: str | None = None,
    action: str | None = None,
    status: str | None = None,
):
    return {
        "entries": db.list_audit_logs(limit=limit, actor=actor, action=action, status=status),
        "chain": db.verify_audit_chain(),
    }


@app.get("/api/audit/verify")
def api_verify_audit():
    return db.verify_audit_chain()


# ==================== SOC CASES, MITRE ATT&CK & SIEM COLLECTOR ====================

class UpdateCaseReq(BaseModel):
    status: str | None = None
    assignee: str | None = None
    notes: str | None = None


class EndpointEventsReq(BaseModel):
    host_name: str = ""
    events: list[dict[str, Any]] = []


class TestSyslogReq(BaseModel):
    message: str = "<38>Dec 26 13:00:00 router sshd[1024]: Failed password for invalid user admin from 192.168.0.199 port 52341 ssh2"
    source_ip: str = "192.168.0.1"


@app.get("/api/soc/overview")
def api_soc_overview():
    return {
        "metrics": soc_engine.compute_soc_metrics(),
        "cases": db.list_soc_cases(limit=60),
        "syslog": syslog_receiver.status(),
        "audit_chain": db.verify_audit_chain(),
    }


@app.get("/api/soc/cases")
def api_soc_list_cases(status: str | None = None, limit: int = 80):
    return {
        "cases": db.list_soc_cases(status=status, limit=limit),
        "metrics": soc_engine.compute_soc_metrics(),
    }


@app.get("/api/soc/cases/{case_id}")
def api_soc_get_case(case_id: int):
    case = db.get_soc_case(case_id)
    if not case:
        raise HTTPException(status_code=404, detail="Caso SOC não encontrado.")
    return case


@app.patch("/api/soc/cases/{case_id}")
def api_soc_update_case(case_id: int, body: UpdateCaseReq, request: Request):
    try:
        updated = db.update_soc_case_status(
            case_id,
            status=body.status,
            assignee=body.assignee if body.assignee is not None else getattr(request.state, "user", ""),
            notes=body.notes,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    if not updated:
        raise HTTPException(status_code=404, detail="Caso SOC não encontrado.")
    db.add_audit_log(
        "soc.case_update",
        actor=getattr(request.state, "user", "analyst"),
        role=getattr(request.state, "role", "analyst"),
        ip=_client_ip(request),
        target=f"case:{case_id}",
        status="ok",
        details={"status": updated["status"], "assignee": updated["assignee"]},
    )
    return {"ok": True, "case": updated, "metrics": soc_engine.compute_soc_metrics()}


@app.post("/api/soc/correlate")
def api_soc_correlate(hours: int = 24):
    return soc_engine.correlate_recent_timeline(hours=hours)


@app.post("/api/soc/cases/{case_id}/analyze")
def api_soc_analyze_case(case_id: int, request: Request):
    case = db.get_soc_case(case_id)
    if not case:
        raise HTTPException(status_code=404, detail="Caso SOC não encontrado.")
    res = analyze_soc_case_with_ai(case)
    if res.get("ok"):
        new_st = "triaging" if case.get("status") == "new" else None
        stamp = fmt_ts(int(time.time()))
        prev = (case.get("notes") or "").strip()
        block = f"[Análise IA {stamp}]\n{(res.get('text') or '')[:1500]}"
        merged = f"{block}\n\n{prev}"[:1950] if prev else block
        updated = db.update_soc_case_status(
            case_id,
            status=new_st,
            assignee=getattr(request.state, "user", "") or case.get("assignee") or "",
            notes=merged,
        )
        db.add_audit_log(
            "soc.case_ai_analyze",
            actor=getattr(request.state, "user", "analyst"),
            role=getattr(request.state, "role", "analyst"),
            ip=_client_ip(request),
            target=f"case:{case_id}",
            status="ok",
            details={"model": res.get("model") or res.get("provider") or ""},
        )
        res["case"] = updated
    return res


@app.get("/api/siem/events")
def api_siem_list_events(limit: int = 100, source_type: str | None = None, severity: str | None = None):
    return {
        "events": db.list_siem_events(limit=limit, source_type=source_type, severity=severity),
        "syslog": syslog_receiver.status(),
    }


@app.post("/api/siem/endpoint-events")
def api_siem_endpoint_events(body: EndpointEventsReq, request: Request):
    return siem_collector.ingest_endpoint_events(
        host_name=body.host_name,
        source_ip=_client_ip(request),
        events=body.events,
    )


@app.post("/api/siem/syslog/test")
def api_siem_syslog_test(body: TestSyslogReq):
    return siem_collector.ingest_syslog_message(body.message, source_ip=body.source_ip)


@app.get("/api/siem/export")
def api_siem_export(format: str = "jsonl", limit: int = 500):
    events = db.list_siem_events(limit=limit)
    content, media_type = siem_collector.format_siem_export(events, fmt=format)
    ext = "cef" if (format or "").strip().lower() == "cef" else "jsonl"
    return Response(
        content=content,
        media_type=media_type,
        headers={"Content-Disposition": f'attachment; filename="pi-sentinel-siem.{ext}"'},
    )


# ==================== OVERVIEW & DESK SUMMARY ====================

def _compute_posture(
    s: dict[str, Any],
    wids: dict[str, Any],
    devices: list[dict[str, Any]],
    aps: list[dict[str, Any]],
    events: list[dict[str, Any]],
    checks: dict[str, dict[str, Any]],
) -> dict[str, Any]:
    score = 100
    checklist: list[dict[str, Any]] = []

    ag_ok = (checks.get("adguard_dns") or {}).get("ok", False)
    if ag_ok:
        queries = int((lan_watcher.adguard_stats or {}).get("num_dns_queries", 0))
        checklist.append({"ok": True, "label": f"AdGuard DNS operacional ({queries} consultas)", "action": "dns"})
    else:
        score -= 20
        checklist.append({"ok": False, "label": "Disponibilidade: AdGuard DNS indisponível ou sem resposta na porta 53", "action": "dns"})

    wan = wan_monitor.latest or {}
    if wan.get("wan_ok", True):
        checklist.append({"ok": True, "label": f"Internet (WAN) operacional ({wan.get('wan_ms', '--')} ms)", "action": "overview"})
    else:
        score -= 15
        checklist.append({"ok": False, "label": "Disponibilidade: link de internet (WAN) sem resposta", "action": "overview"})

    if wids.get("mode") == "monitor":
        checklist.append({"ok": True, "label": "Radar Wi-Fi em modo monitor passivo ativo", "action": "wifi"})
    else:
        score -= 10
        checklist.append({"ok": False, "label": f"Radar Wi-Fi em modo {wids.get('mode')}", "action": "wifi"})

    inv_count = len(db.list_wifi_inventory())
    if inv_count > 0:
        checklist.append({"ok": True, "label": f"Inventário Wi-Fi cadastrado ({inv_count} BSSID(s))", "action": "wifi"})
    else:
        score -= 10
        checklist.append({"ok": False, "label": "Inventário: cadastre os BSSIDs legítimos do roteador/repetidor/mesh", "action": "wifi"})

    hp = honeypot.status()
    if hp.get("enabled") and hp.get("active_ports"):
        checklist.append({"ok": True, "label": f"Honeypot LAN ativo (portas {', '.join(map(str, hp['active_ports']))})", "action": "lan"})

    arp_st = arp_guard.status()
    if arp_st.get("enabled"):
        if arp_st.get("gateway_ok", True):
            checklist.append({"ok": True, "label": f"ARP Guard (MITM) íntegro — gateway {arp_st.get('gateway_ip')}", "action": "lan"})
        else:
            score -= 20
            checklist.append({"ok": False, "label": "Segurança: MAC do roteador (gateway) divergente do baseline ARP", "action": "lan"})

    if s.get("auth_enabled", True):
        checklist.append({"ok": True, "label": "Autenticação ativa no painel (:8000)", "action": "settings"})
    else:
        score -= 5
        checklist.append({"ok": False, "label": "Painel sem senha ativa", "action": "settings"})

    open_events = [e for e in events if e.get("situation") != "resolvido" and e.get("status") != "resolved"]
    open_sec_crit = [e for e in open_events if e.get("category") == "seguranca" and e.get("severity") == "critical"]
    open_avail_down = [
        e for e in open_events
        if e.get("category") == "disponibilidade"
        and e.get("kind") != "speedtest_low"
        and e.get("entity_type") != "wan_speed"
    ]
    open_inv = [e for e in open_events if e.get("category") == "inventario"]
    investigating_lan = sum(1 for d in devices if int(d.get("trusted", 0)) == -1)
    pending_lan = sum(1 for d in devices if int(d.get("trusted", 0)) == 0)

    score -= min(35, len(open_sec_crit) * 20 + len(open_avail_down) * 15 + min(3, len(open_inv)) * 4)
    score = max(10, min(100, score))

    if open_sec_crit:
        level = "critical"
        summary = f"Segurança: {len(open_sec_crit)} evento(s) crítico(s) de segurança em análise"
    elif not ag_ok or open_avail_down or (wan and not wan.get("wan_ok", True)):
        level = "critical"
        summary = "Disponibilidade: serviço ou link WAN indisponível (sem evidência automática de invasão)"
    elif open_events or investigating_lan > 0:
        level = "warning"
        parts_w: list[str] = []
        if open_events:
            parts_w.append(f"{len(open_events)} evento(s) em análise")
        if investigating_lan:
            parts_w.append(f"{investigating_lan} aparelho(s) em investigação")
        summary = "Monitoramento: " + " • ".join(parts_w)
    else:
        level = "healthy"
        summary = (
            f"Serviços operacionais • {pending_lan} aparelho(s) novo(s) aguardando classificação na LAN"
            if pending_lan > 0
            else "Serviços operacionais e nenhum evento aberto"
        )

    return {
        "score": score,
        "level": level,
        "summary": summary,
        "checklist": checklist,
        "intrusion_risk": "elevado" if open_sec_crit else "baixo",
        "availability_status": "degradado" if (not ag_ok or open_avail_down or (wan and not wan.get("wan_ok", True))) else "operacional",
    }


def _build_stark_changes() -> dict[str, Any]:
    since_24h = int(time.time()) - 86400
    events_24h = db.list_timeline_events(limit=60, since_ts=since_24h)
    checks = service_monitor.latest_checks or service_monitor.check_once()
    devices = db.list_lan_devices()

    new_devs_open = sum(1 for d in devices if int(d.get("trusted", 0)) == 0)
    investigating_devs = sum(1 for d in devices if int(d.get("trusted", 0)) == -1)
    open_24h = [e for e in events_24h if e.get("situation") != "resolvido" and e.get("status") != "resolved"]
    wifi_open = sum(1 for e in open_24h if e["kind"] == "wifi_alert")
    dns_events_24h = sum(1 for e in open_24h if e["kind"] in ("dns_block", "dns_suspicious"))
    outages_24h = sum(1 for e in open_24h if e["kind"] == "service_down")
    hp_hits_24h = db.count_honeypot_hits(since_ts=since_24h)
    services_online = sum(1 for s in checks.values() if s.get("ok"))
    services_total = len(checks)

    parts = [
        f"{new_devs_open} dispositivo(s) pendente(s)" if new_devs_open else "0 dispositivos pendentes",
        f"{services_online}/{services_total} serviços operacionais",
    ]
    if wifi_open:
        parts.append(f"{wifi_open} ponto(s) Wi-Fi para revisar")
    if hp_hits_24h:
        parts.append(f"{hp_hits_24h} disparo(s) no Honeypot")
    if outages_24h:
        parts.append(f"{outages_24h} queda(s) registrada(s) em 24h")
    if dns_events_24h:
        parts.append(f"{dns_events_24h} evento(s) DNS")
    if investigating_devs:
        parts.append(f"{investigating_devs} em investigação")

    now = int(time.time())
    wd_age = now - _WATCHDOG_HEARTBEAT["ts"] if _WATCHDOG_HEARTBEAT["ts"] else None
    watchdog_info = {
        "online": wd_age is not None and wd_age <= 180,
        "host": _WATCHDOG_HEARTBEAT.get("host", ""),
        "last_seen_sec": wd_age,
        "dns_ok": _WATCHDOG_HEARTBEAT.get("dns_ok"),
        "dns_detail": _WATCHDOG_HEARTBEAT.get("dns_detail", ""),
        "dns_ms": _WATCHDOG_HEARTBEAT.get("dns_ms"),
    }

    return {
        "ts": now,
        "headline": " • ".join(parts),
        "counts": {
            "new_devices": new_devs_open,
            "investigating": investigating_devs,
            "wifi_alerts": wifi_open,
            "honeypot_hits_24h": hp_hits_24h,
            "dns_events_24h": dns_events_24h,
            "service_outages_24h": outages_24h,
            "services_online": services_online,
            "services_total": services_total,
        },
        "services": checks,
        "watchdog": watchdog_info,
        "evidence": events_24h[:15],
        "ai_summary": _STARK_CACHE,
        "actions_history": db.list_action_history(limit=8),
    }


def _build_overview_payload() -> dict[str, Any]:
    s = load_settings()
    aps = db.list_wifi_aps(recent_seconds=3600)
    devices = db.list_lan_devices()
    events = db.list_timeline_events(limit=80)
    usb = list_usb_mounts()
    wids_st = wifi_wids.status()
    stark = _build_stark_changes()
    wan_st = wan_monitor.latest or wan_monitor.check_once()
    hp_st = honeypot.status()
    ts_st = get_tailscale_status()
    open_events = [e for e in events if e.get("situation") != "resolvido" and e.get("status") != "resolved"]
    return {
        "ts": int(time.time()),
        "ui_build": UI_BUILD,
        "system": _get_system_metrics(),
        "wids": wids_st,
        "wan": wan_st,
        "internet_quality": internet_quality.status(),
        "focus": focus_manager.status(),
        "honeypot": hp_st,
        "quarantine": quarantine_manager.status(),
        "arp_guard": arp_guard.status(),
        "vuln_audit": vuln_auditor.status(),
        "auto_healer": auto_healer.status(),
        "telegram_bot": telegram_bot.status(),
        "alexa": alexa_status(),
        "login_guard": get_login_guard_status(),
        "tailscale": ts_st,
        "adguard": {
            "online": lan_watcher.adguard_online,
            "stats": lan_watcher.adguard_stats,
            "port": s.get("adguard_port", 3000),
        },
        "filebrowser_port": s.get("filebrowser_port", 8080),
        "ai_provider": s.get("ai_provider", "none"),
        "ai_model": s.get("ai_model", ""),
        "ai_configured": bool(
            s.get("ai_provider", "none") != "none"
            and (s.get("ai_api_key") or s.get("ai_provider") == "ollama")
        ),
        "desk_url_token": s.get("desk_token", ""),
        "posture": _compute_posture(s, wids_st, devices, aps, events, stark["services"]),
        "stark": stark,
        "counts": {
            "lan_devices": len(devices),
            "lan_online": len(lan_watcher.live_online_macs),
            "lan_untrusted": sum(1 for d in devices if int(d["trusted"]) != 1),
            "lan_investigating": sum(1 for d in devices if int(d["trusted"]) == -1),
            "wifi_aps": len(aps),
            "wifi_trusted": sum(1 for a in aps if a["trusted"]),
            "wifi_inventory": len(db.list_wifi_inventory()),
            "alerts_unack": len(open_events),
            "usb_mounts": len(usb),
            "cameras": len(db.list_cameras()),
            "timeline_open": len(open_events),
        },
        "usb": usb,
    }


@app.get("/api/overview")
def api_overview():
    return _build_overview_payload()


@app.get("/api/desk/summary")
def api_desk_summary():
    """Read-only summary endpoint for the LG desk display (/desk?token=...)."""
    ov = _build_overview_payload()
    ov.pop("desk_url_token", None)
    return ov


# ==================== NEW MODULE ENDPOINTS (WAN, HONEYPOT, BACKUP, TAILSCALE, REPORT) ====================

@app.get("/api/wan")
def api_wan_status():
    return {
        "latest": wan_monitor.latest or wan_monitor.check_once(),
        "samples": db.list_wan_samples(limit=60),
    }


@app.post("/api/wan/check")
def api_wan_check_now():
    return {"ok": True, "latest": wan_monitor.check_once()}


@app.get("/api/wan/sla")
def api_wan_sla(hours: int = 24):
    return compute_wan_sla(hours=hours)


@app.get("/api/wan/speedtest")
def api_wan_speedtest_status():
    return internet_quality.status()


@app.post("/api/wan/speedtest")
def api_wan_speedtest_run():
    res = internet_quality.run_speedtest()
    if not res.get("ok"):
        raise HTTPException(status_code=502, detail=res.get("error", "Falha no teste de velocidade"))
    return res


@app.post("/api/wan/public-ip")
def api_wan_public_ip_refresh():
    return internet_quality.check_public_ip()


class PortAuditReq(BaseModel):
    explain: bool = False


@app.post("/api/lan/devices/{mac}/audit")
def api_lan_port_audit(mac: str, body: PortAuditReq | None = None):
    dev = db.get_lan_device(mac)
    if not dev or not dev.get("ip"):
        raise HTTPException(status_code=404, detail="Dispositivo ou IP não encontrado na rede LAN.")
    res = audit_lan_host(dev["ip"])
    if not res.get("ok"):
        raise HTTPException(status_code=400, detail=res.get("error", "Falha na auditoria"))
    ai_note = None
    if body and body.explain and res.get("open_ports"):
        ctx = {
            "dispositivo": dev.get("notes") or dev.get("hostname") or dev.get("vendor") or dev["ip"],
            "ip": dev["ip"],
            "mac": dev["mac"],
            "portas_abertas": res["open_ports"],
        }
        import json as _json
        ai_note = ask_ai(
            "Avalie de forma objetiva o risco das portas TCP abertas neste dispositivo da rede local e diga o que o operador deve verificar ou fechar.",
            context=_json.dumps(ctx, ensure_ascii=False, indent=2),
        )
    return {**res, "mac": dev["mac"], "device_name": dev.get("notes") or dev.get("hostname") or dev["ip"], "ai_explanation": ai_note}


class FocusStartReq(BaseModel):
    ids: list[str] | None = None
    services: list[str] | None = None
    minutes: int = 60
    label: str = "Modo Foco"


@app.get("/api/dns/focus")
def api_dns_focus_status():
    return focus_manager.status()


@app.post("/api/dns/focus")
def api_dns_focus_start(body: FocusStartReq):
    try:
        chosen = body.ids if body.ids is not None else body.services
        res = focus_manager.start_focus(service_ids=chosen, minutes=body.minutes, label=body.label)
        if not res.get("ok"):
            raise HTTPException(status_code=400, detail=res.get("error", "Falha ao iniciar Modo Foco"))
        return res
    except HTTPException:
        raise
    except Exception as exc:
        raise HTTPException(status_code=502, detail=f"Falha ao ativar Modo Foco no AdGuard: {exc}")


@app.post("/api/dns/focus/cancel")
def api_dns_focus_cancel():
    return focus_manager.cancel_all()


# ==================== IP CAMERAS (RTSP) & ALEXA VOICE ENDPOINTS ====================

class CameraUpsertReq(BaseModel):
    id: int | None = None
    name: str
    ip: str
    port: int = 554
    rtsp_path: str = "/onvif1"
    username: str = "admin"
    password: str = ""
    enabled: bool = True
    notes: str = ""


@app.get("/api/cameras")
def api_cameras_list():
    cams = db.list_cameras(include_password=False)
    synced: list[dict[str, Any]] = []
    for c in cams:
        c2, ok = sync_camera_ip_by_mac(c, timeout=1.0)
        c2["rtsp_reachable"] = ok
        synced.append(c2)
    return {"cameras": synced}


@app.post("/api/cameras")
def api_cameras_save(body: CameraUpsertReq):
    if not body.name.strip() or not body.ip.strip():
        raise HTTPException(status_code=400, detail="Informe nome e IP da câmera.")
    saved = db.upsert_camera(
        cam_id=body.id,
        name=body.name,
        ip=body.ip,
        port=body.port,
        rtsp_path=body.rtsp_path,
        username=body.username,
        password=body.password,
        enabled=body.enabled,
        notes=body.notes,
    )
    return {"ok": True, "camera": saved}


@app.delete("/api/cameras/{cam_id}")
def api_cameras_delete(cam_id: int):
    db.delete_camera(cam_id)
    return {"ok": True}


@app.get("/api/cameras/{cam_id}/snapshot")
def api_cameras_snapshot(cam_id: int, force: int = 0):
    res = capture_snapshot(cam_id, force=bool(force))
    if not res.get("ok") or not res.get("jpeg"):
        code = 401 if res.get("auth_required") else 502
        raise HTTPException(status_code=code, detail=res.get("error", "Falha ao capturar imagem"))
    return Response(
        content=res["jpeg"],
        media_type="image/jpeg",
        headers={"Cache-Control": "no-store"},
    )


@app.post("/api/cameras/{cam_id}/test")
def api_cameras_test(cam_id: int):
    res = capture_snapshot(cam_id, force=True)
    if not res.get("ok"):
        return {"ok": False, "auth_required": bool(res.get("auth_required")), "error": res.get("error")}
    return {
        "ok": True,
        "size_kb": round(res["size"] / 1024, 1),
        "transport": res.get("transport", "tcp"),
        "message": f"Imagem capturada com sucesso ({round(res['size'] / 1024, 1)} KB via {res.get('transport', 'tcp').upper()}).",
    }


class CameraAnalyzeReq(BaseModel):
    prompt: str = ""


@app.post("/api/cameras/{cam_id}/analyze")
def api_cameras_analyze(cam_id: int, body: CameraAnalyzeReq | None = None):
    snap = capture_snapshot(cam_id, force=True)
    if not snap.get("ok") or not snap.get("jpeg"):
        raise HTTPException(status_code=502, detail=snap.get("error", "Falha ao capturar quadro da câmera."))
    cam = snap.get("camera") or {}
    ai = analyze_image_with_ai(snap["jpeg"], cam.get("name", f"Câmera #{cam_id}"), custom_prompt=(body.prompt if body else ""))
    return {**ai, "camera": cam.get("name", ""), "size_kb": round(snap["size"] / 1024, 1)}


@app.post("/api/cameras/{cam_id}/telegram")
def api_cameras_send_telegram(cam_id: int):
    snap = capture_snapshot(cam_id, force=True)
    if not snap.get("ok") or not snap.get("jpeg"):
        raise HTTPException(status_code=502, detail=snap.get("error", "Falha ao capturar quadro da câmera."))
    cam = snap.get("camera") or {}
    res = send_telegram_photo(snap["jpeg"], caption=f"{cam.get('name', 'Câmera')} ({cam.get('ip', '')}) — {fmt_ts()}")
    if not res.get("ok"):
        raise HTTPException(status_code=400, detail=res.get("error", "Falha ao enviar no Telegram."))
    return res


@app.get("/api/alexa/status")
def api_alexa_status():
    return alexa_status()


class AlexaSpeakReq(BaseModel):
    text: str


@app.post("/api/alexa/speak")
def api_alexa_speak(body: AlexaSpeakReq):
    res = speak_on_alexa(body.text, is_auto_alert=False)
    if not res.get("ok"):
        raise HTTPException(status_code=400, detail=res.get("error", "Falha ao falar na Alexa."))
    return res


@app.get("/api/security/arp")
def api_security_arp():
    return arp_guard.status()


@app.post("/api/security/arp/approve-gateway")
def api_security_arp_approve():
    res = arp_guard.approve_current_gateway()
    if not res.get("ok"):
        raise HTTPException(status_code=400, detail=res.get("error", "Falha ao aprovar gateway"))
    return res


def _build_pi_health_history_payload(hours: int = 24) -> dict[str, Any]:
    hours = max(1, min(168, int(hours or 24)))
    samples = db.list_pi_health_samples(hours=hours, max_points=240)
    if not samples:
        health_guard.sample_pi_health_now()
        samples = db.list_pi_health_samples(hours=hours, max_points=240)
    cur = _get_system_metrics()
    temps = [float(s["temp_c"]) for s in samples if s.get("temp_c") is not None]
    ram_pcts = [
        round((int(s["ram_used_mb"]) / max(1, int(s["ram_total_mb"]))) * 100.0, 1)
        for s in samples
        if s.get("ram_total_mb")
    ]
    uv_cnt = sum(1 for s in samples if s.get("undervoltage_now"))
    th_cnt = sum(1 for s in samples if s.get("throttled_now"))
    total = len(samples)
    uv_pct = round((uv_cnt / max(1, total)) * 100.0, 1)
    th_hex = str(cur.get("throttled_hex") or "0x0")
    uv_now = bool(cur.get("undervoltage_now"))
    uv_past = bool(cur.get("undervoltage_past"))

    if uv_now:
        power_level = "crit"
        power_verdict = f"Subtensão ATIVA agora ({th_hex}) — abaixo de 4,63V"
    else:
        power_level = "ok"
        if uv_cnt > 0:
            power_verdict = f"5V normalizado agora — tensão estável (histórico: {uv_cnt} pico(s) na janela {hours}h)"
        else:
            power_verdict = "Fonte 5V normalizada e estável — sem subtensão"

    return {
        "ok": True,
        "hours": hours,
        "current": cur,
        "summary": {
            "total_samples": total,
            "min_temp": round(min(temps), 1) if temps else cur.get("temp_c"),
            "max_temp": round(max(temps), 1) if temps else cur.get("temp_c"),
            "avg_temp": round(sum(temps) / len(temps), 1) if temps else cur.get("temp_c"),
            "max_ram_pct": round(max(ram_pcts), 1) if ram_pcts else 0.0,
            "undervoltage_samples": uv_cnt,
            "throttled_samples": th_cnt,
            "undervoltage_pct": uv_pct,
            "throttled_hex": th_hex,
            "power_level": power_level,
            "power_verdict": power_verdict,
        },
        "samples": samples,
    }


@app.get("/api/system/health-history")
def api_system_health_history(hours: int = 24):
    return _build_pi_health_history_payload(hours=hours)


@app.post("/api/system/health-sample")
def api_system_health_sample(hours: int = 24):
    health_guard.sample_pi_health_now()
    return _build_pi_health_history_payload(hours=hours)


@app.post("/api/system/outages/clear")
def api_system_clear_outages(request: Request):
    res = db.clear_outage_errors()
    try:
        health_guard.sample_pi_health_now()
    except Exception:
        pass
    db.add_audit_log(
        "system.clear_outages",
        actor=getattr(request.state, "user", "admin"),
        role=getattr(request.state, "role", "admin"),
        ip=_client_ip(request),
        target="outage_history",
        status="ok",
        details=res,
    )
    return {"ok": True, "cleared": res}


@app.get("/api/system/security")
def api_system_security(refresh: int = 0):
    ag_ver = ""
    if lan_watcher.adguard_online:
        try:
            ag_ver = str((lan_watcher.get_adguard_client().status() or {}).get("version") or "")
        except Exception:
            pass
    return {
        "login_guard": get_login_guard_status(),
        "ssh_recent_fails": health_guard.ssh_recent_fails,
        "arp_guard": arp_guard.status(),
        "telegram_bot": telegram_bot.status(),
        "updates": health_guard.check_system_updates(force=bool(refresh), adguard_version=ag_ver),
        "audit_chain": db.verify_audit_chain(),
        "users_active": db.count_users(active_only=True),
        "sessions_active": len(db.list_active_sessions()),
    }


@app.get("/api/honeypot")
def api_honeypot_status():
    return {
        "status": honeypot.status(),
        "hits": db.list_honeypot_hits(limit=40),
    }


@app.post("/api/honeypot/test")
def api_honeypot_self_test():
    if not honeypot.active_ports:
        raise HTTPException(status_code=400, detail="Honeypot está desativado ou sem portas ativas.")
    port = honeypot.active_ports[0]
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=3) as s:
            s.settimeout(2)
            try:
                banner = s.recv(128).decode("utf-8", errors="replace").strip()
            except socket.timeout:
                banner = ""
            s.sendall(b"PI-SENTINEL-SELF-TEST\r\n")
        time.sleep(0.3)
        return {"ok": True, "port": port, "banner": banner, "message": f"Teste na porta isca {port} registrado."}
    except Exception as exc:
        raise HTTPException(status_code=500, detail=f"Falha ao testar porta {port}: {exc}")


@app.get("/api/backups")
def api_backups_list():
    return list_backups()


@app.get("/api/backups/{filename}/download")
def api_backups_download(filename: str):
    path = resolve_backup_file_for_download(filename)
    if not path:
        raise HTTPException(status_code=404, detail="Backup não encontrado ou nome inválido.")
    return FileResponse(path=str(path), filename=path.name, media_type="application/gzip")


@app.post("/api/backups/now")
def api_backups_now():
    res = create_backup()
    db.add_timeline_event(
        kind="usb_mount",
        severity="ok",
        title=f"Backup manual concluído ({res.get('location')})",
        question=f"Arquivo {res.get('filename')} ({res.get('size_kb')} KB) salvo.",
        evidence=res,
        entity_type="backup",
        entity_id=res.get("filename", ""),
        status="resolved",
        source_id=f"bak_manual_{res.get('ts')}",
        dedupe_seconds=10,
        sensor="operator_action",
        category="inventario",
        confidence="confirmado",
        impact="Cópia de segurança gravada com sucesso.",
        situation="resolvido",
    )
    return res


@app.get("/api/tailscale")
def api_tailscale_status():
    return get_tailscale_status()


@app.post("/api/tailscale/login")
def api_tailscale_login():
    res = start_tailscale_login()
    if not res.get("ok"):
        raise HTTPException(status_code=500, detail=res.get("error", "Falha no Tailscale"))
    return res


@app.post("/api/reports/daily-now")
def api_run_daily_report_now():
    return scheduler.run_daily_report_now()


# ==================== EXISTING MODULE ENDPOINTS ====================

@app.get("/api/lan/devices")
def api_lan_devices():
    from .diagnostics import is_private_mac
    q_list = db.list_quarantined_devices(active_only=True)
    q_by_mac = {r["mac"]: r for r in q_list if r.get("mac")}
    q_by_ip = {r["ip"]: r for r in q_list if r.get("ip")}
    live_macs = set(lan_watcher.live_online_macs)
    last_scan_ts = int(lan_watcher.last_lan_scan or 0)
    devs = []
    for d in db.list_lan_devices():
        row = dict(d)
        mac_l = (row.get("mac") or "").lower()
        q_info = q_by_mac.get(mac_l) or q_by_ip.get(row.get("ip") or "")
        row["quarantined"] = bool(q_info)
        row["quarantine_info"] = q_info
        row["is_private_mac"] = is_private_mac(mac_l)
        if live_macs:
            row["online"] = mac_l in live_macs
        else:
            row["online"] = bool(last_scan_ts and int(row.get("last_seen") or 0) >= last_scan_ts - 120)
        devs.append(row)
    devs.sort(key=lambda x: (0 if x.get("online") else 1, -int(x.get("last_seen") or 0)))
    return {
        "devices": devs,
        "online_count": sum(1 for x in devs if x.get("online")),
        "last_scan": lan_watcher.last_lan_scan,
        "scan_stats": lan_watcher.last_scan_stats,
        "critical_status": critical_watcher.last_status,
        "type_labels": TYPE_LABELS,
        "quarantine": quarantine_manager.status(),
    }


class QuarantineDeviceReq(BaseModel):
    quarantine: bool = True
    ip: str = ""
    reason: str = "Bloqueado pelo Pi-Sentinel (Quarentena manual)"


class QuarantineConfigReq(BaseModel):
    message: str | None = None
    auto_honeypot: bool | None = None


class PurgeGhostsReq(BaseModel):
    max_age_hours: int = 24


class XRayReq(BaseModel):
    explain: bool = False


class AiExecuteReq(BaseModel):
    command: str


def _ai_action_ctx() -> dict[str, Any]:
    return {
        "quarantine_manager": quarantine_manager,
        "lan_watcher": lan_watcher,
        "vuln_auditor": vuln_auditor,
        "internet_quality": internet_quality,
        "focus_manager": focus_manager,
        "service_monitor": service_monitor,
        "auto_healer": auto_healer,
        "arp_guard": arp_guard,
        "honeypot": honeypot,
        "syslog_receiver": syslog_receiver,
        "health_guard": health_guard,
    }


auto_healer = AutoHealerDaemon(_ai_action_ctx)


class AutoHealConfigReq(BaseModel):
    enabled: bool | None = None
    interval_sec: int | None = None


@app.get("/api/auto-heal/status")
def api_auto_heal_status():
    return auto_healer.status()


@app.post("/api/auto-heal/config")
def api_auto_heal_config(body: AutoHealConfigReq):
    st = auto_healer.set_config(enabled=body.enabled, interval_sec=body.interval_sec)
    return {"ok": True, "auto_healer": st}


@app.post("/api/auto-heal/run")
def api_auto_heal_run():
    res = auto_healer.run_repair(source="manual", include_vuln_audit=True)
    return {**res, "guide": build_remediation_guide(_ai_action_ctx())}


@app.post("/api/actions/auto-heal")
def api_actions_auto_heal():
    return auto_healer.run_repair(source="manual", include_vuln_audit=False)


@app.get("/api/remediation")
def api_remediation_guide():
    return {**build_remediation_guide(_ai_action_ctx()), "auto_healer": auto_healer.status()}


@app.post("/api/remediation/auto-fix")
def api_remediation_auto_fix():
    res = auto_healer.run_repair(source="manual", include_vuln_audit=True)
    return {**res, "guide": {**build_remediation_guide(_ai_action_ctx()), "auto_healer": auto_healer.status()}}


@app.post("/api/remediation/optimize-dns")
def api_remediation_optimize_dns():
    res = optimize_adguard_dns_fast()
    return {**res, "guide": build_remediation_guide(_ai_action_ctx())}


class RemediationDismissReq(BaseModel):
    item_id: str
    days: int = 7


@app.post("/api/remediation/dismiss")
def api_remediation_dismiss(body: RemediationDismissReq):
    res = dismiss_remediation_item(body.item_id, days=body.days)
    return {**res, "guide": build_remediation_guide(_ai_action_ctx())}


@app.post("/api/remediation/restore-dismissed")
def api_remediation_restore_dismissed():
    res = restore_dismissed_items()
    return {**res, "guide": build_remediation_guide(_ai_action_ctx())}


@app.post("/api/remediation/ack-alerts")
def api_remediation_ack_alerts():
    with db.get_conn() as conn:
        c_ack = conn.execute("UPDATE alerts SET acknowledged = 1 WHERE acknowledged = 0").rowcount
        c_tl = conn.execute(
            "UPDATE timeline_events SET status = 'resolved', situation = 'resolvido' "
            "WHERE status != 'resolved' OR situation != 'resolvido'"
        ).rowcount
    return {
        "ok": True,
        "acknowledged": c_ack,
        "resolved_timeline": c_tl,
        "summary": f"Zerados {c_ack} alerta(s) e {c_tl} evento(s) antigos.",
        "guide": build_remediation_guide(_ai_action_ctx()),
    }


@app.post("/api/ai/execute")
def api_ai_execute(body: AiExecuteReq, request: Request):
    requester_ip = request.client.host if request.client else ""
    res = execute_ai_command(body.command, _ai_action_ctx(), requester_ip=requester_ip)
    if not res.get("ok") and not res.get("results"):
        raise HTTPException(status_code=400, detail=res.get("error") or res.get("reply") or "Falha ao executar ação.")
    return res


@app.get("/api/security/vuln-audit")
def api_vuln_audit_status():
    return vuln_auditor.status()


@app.post("/api/security/vuln-audit")
def api_vuln_audit_run():
    res = vuln_auditor.run_audit(trigger="manual")
    if not res.get("ok"):
        raise HTTPException(status_code=409, detail=res.get("error", "Auditoria já em andamento."))
    return res


@app.get("/api/quarantine")
def api_quarantine_status():
    return quarantine_manager.status()


@app.post("/api/quarantine/config")
def api_quarantine_config(body: QuarantineConfigReq):
    updates: dict[str, Any] = {}
    if body.message is not None:
        updates["quarantine_message"] = body.message.strip() or DEFAULT_QUARANTINE_MSG
    if body.auto_honeypot is not None:
        updates["quarantine_auto_honeypot"] = bool(body.auto_honeypot)
    if updates:
        save_settings(updates)
    return {"ok": True, "quarantine": quarantine_manager.status()}


class QuarantineReleaseReq(BaseModel):
    ip: str = ""
    mac: str = ""


@app.post("/api/lan/quarantine/release")
def api_lan_quarantine_release(body: QuarantineReleaseReq):
    return quarantine_manager.release_device(mac=body.mac, ip=body.ip)


@app.post("/api/lan/devices/{mac}/quarantine")
def api_lan_quarantine(mac: str, body: QuarantineDeviceReq, request: Request):
    requester_ip = request.client.host if request.client else ""
    if body.quarantine:
        res = quarantine_manager.quarantine_device(
            mac=mac,
            ip=body.ip,
            reason=body.reason or "Quarentena manual pelo operador",
            source="manual",
            requester_ip=requester_ip,
        )
        if not res.get("ok"):
            raise HTTPException(status_code=400, detail=res.get("error", "Falha ao aplicar quarentena"))
        return res
    else:
        res = quarantine_manager.release_device(mac=mac, ip=body.ip)
        return res


@app.post("/api/lan/devices/{mac}/xray")
def api_lan_xray(mac: str, body: XRayReq | None = None):
    dev = db.get_lan_device(mac)
    if not dev or not dev.get("ip"):
        raise HTTPException(status_code=404, detail="Dispositivo ou IP não encontrado na rede LAN.")
    ag_cli = lan_watcher.get_adguard_client() if lan_watcher.adguard_online else None
    res = deep_xray_device(dev["ip"], dev["mac"], adguard_client=ag_cli)
    if not res.get("ok"):
        raise HTTPException(status_code=400, detail=res.get("error", "Falha no Raio-X"))
    ai_note = None
    if body and body.explain:
        import json as _json
        ctx = {
            "dispositivo": dev.get("notes") or dev.get("hostname") or dev.get("vendor") or dev["ip"],
            "ip": dev["ip"],
            "mac": dev["mac"],
            "fabricante_oui": dev.get("vendor") or "Desconhecido",
            "mac_privado_aleatorio": res.get("is_private_mac"),
            "online": res.get("reachable"),
            "sistema_estimado_ttl": res.get("os_guess"),
            "portas_assinatura": res.get("open_signatures"),
            "pistas_marca_dns": res.get("brand_clues"),
            "ultimos_dominios_dns": res.get("recent_domains", [])[:12],
            "hits_honeypot": res.get("honeypot_hits_count", 0),
        }
        ai_note = ask_ai(
            "Faça um dossiê forense curto e objetivo sobre este dispositivo suspeito na LAN. "
            "Diga: (1) o que provavelmente é (ex.: celular da casa com MAC aleatório, TV, IoT ou possível intruso), "
            "(2) nível de risco real e (3) se o operador deve manter em quarentena/bloquear no roteador ou liberar.",
            context=_json.dumps(ctx, ensure_ascii=False, indent=2),
        )
    return {
        **res,
        "device_name": dev.get("notes") or dev.get("hostname") or dev["ip"],
        "ai_explanation": ai_note,
    }


@app.post("/api/lan/devices/purge-ghosts")
def api_lan_purge_ghosts(body: PurgeGhostsReq | None = None):
    hrs = body.max_age_hours if body else 24
    res = db.purge_offline_ghost_devices(max_age_hours=hrs)
    return {"ok": True, **res}


@app.post("/api/lan/identify")
def api_lan_identify_all():
    """Run multi-layer SSDP + mDNS + NetBIOS + Signature Ports + DNS + OUI classification."""
    ag_cli = lan_watcher.get_adguard_client() if lan_watcher.adguard_online else None
    res = classify_all_lan_devices(adguard_client=ag_cli)
    return {**res, "type_labels": TYPE_LABELS}


class WatchDeviceReq(BaseModel):
    watch: bool


@app.post("/api/lan/devices/{mac}/watch")
def api_lan_watch(mac: str, body: WatchDeviceReq):
    dev = db.set_lan_device_watch(mac, body.watch)
    if not dev:
        raise HTTPException(status_code=404, detail="Dispositivo não encontrado.")
    return {"ok": True, "device": dev}


@app.post("/api/lan/wol")
def api_lan_wol_default():
    s = load_settings()
    mac = (s.get("wol_default_mac") or "").strip()
    if not mac:
        raise HTTPException(status_code=400, detail="Nenhum MAC padrão de PC configurado em Configurações.")
    return api_lan_wol_mac(mac)


@app.post("/api/lan/wol/{mac}")
def api_lan_wol_mac(mac: str):
    try:
        res = send_wol_packet(mac)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    if not res.get("ok"):
        raise HTTPException(status_code=500, detail=res.get("error", "Falha no Wake-on-LAN"))
    dev = db.get_lan_device(res["mac"]) or {}
    label = dev.get("notes") or dev.get("hostname") or load_settings().get("wol_default_name") or res["mac"]
    db.add_timeline_event(
        kind="device_online",
        severity="ok",
        title=f"Wake-on-LAN enviado para {label}",
        question=res["message"],
        evidence={"mac": res["mac"], "destino": ", ".join(res.get("targets") or [])},
        entity_type="lan_device",
        entity_id=res["mac"],
        status="resolved",
        source_id=f"wol_{res['mac']}_{res['ts']}",
        dedupe_seconds=5,
        sensor="operator_action",
        category="disponibilidade",
        confidence="confirmado",
        impact=f"Sinal de ativação remota enviado ao MAC {res['mac']}.",
        situation="resolvido",
    )
    return res


@app.post("/api/lan/scan")
def api_lan_scan_now():
    """Run a real deep active LAN scan (mDNS/SSDP wake + ARP sweep + arping + strict IPv4 neigh + classifier)."""
    devs = lan_watcher.scan_lan_once(deep=True)
    ag_cli = lan_watcher.get_adguard_client() if lan_watcher.adguard_online else None
    try:
        classify_all_lan_devices(adguard_client=ag_cli)
    except Exception:
        pass
    stats = lan_watcher.last_scan_stats or {}
    return {
        "ok": True,
        "count": len(devs),
        "online_count": int(stats.get("online_now") or len(lan_watcher.live_online_macs)),
        "ip_changes": stats.get("ip_changes") or [],
        "stats": stats,
        "devices": devs,
    }


class TrustDeviceReq(BaseModel):
    trusted: int | bool
    notes: str | None = None


@app.post("/api/lan/devices/{mac}/trust")
def api_lan_trust(mac: str, body: TrustDeviceReq):
    trust_val = (
        int(body.trusted)
        if isinstance(body.trusted, int) and not isinstance(body.trusted, bool)
        else (1 if body.trusted else 0)
    )
    mac_l = mac.lower().strip()
    db.set_lan_device_trust(mac_l, trust_val, body.notes)
    if trust_val == 1:
        db.resolve_timeline_by_entity("lan_device", mac_l, "resolved")
        db.acknowledge_alerts_by_source(f"lan_new_{mac_l}")
    elif trust_val == -1:
        db.resolve_timeline_by_entity("lan_device", mac_l, "investigating")
    return {"ok": True, "trusted": trust_val}


@app.get("/api/dns/events")
def api_dns_events():
    recent_queries: list[dict[str, Any]] = []
    if lan_watcher.adguard_online:
        try:
            raw_logs = lan_watcher.get_adguard_client().querylog(limit=30)
            for item in raw_logs:
                q = item.get("question") or {}
                recent_queries.append(
                    {
                        "time": item.get("time", ""),
                        "client": item.get("client", ""),
                        "domain": (q.get("name") or "").rstrip("."),
                        "type": q.get("type", "A"),
                        "reason": item.get("reason", ""),
                        "blocked": str(item.get("reason", "")).startswith("Filtered"),
                    }
                )
        except Exception:
            pass
    return {
        "online": lan_watcher.adguard_online,
        "stats": lan_watcher.adguard_stats,
        "events": db.list_dns_events(80),
        "recent_queries": recent_queries,
        "anomalies": lan_watcher.recent_dns_anomalies,
    }


CURATED_ADGUARD_SERVICES = [
    {"id": "youtube", "name": "YouTube"},
    {"id": "tiktok", "name": "TikTok"},
    {"id": "instagram", "name": "Instagram"},
    {"id": "facebook", "name": "Facebook"},
    {"id": "whatsapp", "name": "WhatsApp"},
    {"id": "twitter", "name": "X / Twitter"},
    {"id": "netflix", "name": "Netflix"},
    {"id": "twitch", "name": "Twitch"},
    {"id": "discord", "name": "Discord"},
    {"id": "roblox", "name": "Roblox"},
    {"id": "steam", "name": "Steam"},
    {"id": "spotify", "name": "Spotify"},
]


@app.get("/api/dns/services")
def api_dns_services_get():
    if not lan_watcher.adguard_online:
        return {"online": False, "blocked_ids": [], "services": CURATED_ADGUARD_SERVICES}
    try:
        cli = lan_watcher.get_adguard_client()
        cur = cli.get_blocked_services()
        avail = cli.list_available_services()
        avail_ids = {a["id"] for a in avail}
        catalog = [s for s in CURATED_ADGUARD_SERVICES if not avail_ids or s["id"] in avail_ids]
        return {
            "online": True,
            "blocked_ids": cur.get("ids") or [],
            "schedule": cur.get("schedule") or {"time_zone": "Local"},
            "services": catalog,
        }
    except Exception as exc:
        raise HTTPException(status_code=502, detail=f"Falha ao consultar serviços no AdGuard: {exc}")


class BlockedServicesReq(BaseModel):
    ids: list[str]


@app.post("/api/dns/services")
def api_dns_services_set(body: BlockedServicesReq):
    try:
        cli = lan_watcher.get_adguard_client()
        cur = cli.get_blocked_services()
        res = cli.set_blocked_services(body.ids, schedule=cur.get("schedule"))
        return {"ok": True, "blocked_ids": res.get("ids") or []}
    except Exception as exc:
        raise HTTPException(status_code=502, detail=f"Falha ao atualizar bloqueio de serviços no AdGuard: {exc}")


class BlockDomainReq(BaseModel):
    domain: str
    action: str = "block"


@app.post("/api/dns/block")
def api_dns_block(body: BlockDomainReq):
    try:
        act = (body.action or "block").strip().lower()
        cli = lan_watcher.get_adguard_client()
        if act in ("unblock", "remove", "allow"):
            res = cli.unblock_domain(body.domain)
            return {"ok": True, **res}
        res = cli.block_domain(body.domain)
        hhmm = datetime.now().strftime("%Hh%M")
        db.add_timeline_event(
            kind="dns_block",
            severity="info",
            title=f"Consulta DNS bloqueada: {body.domain}",
            question=f"Regra aplicada no AdGuard às {hhmm} para toda a rede.",
            evidence={"dominio": body.domain, "regra": res.get("rule", "")},
            entity_type="domain",
            entity_id=body.domain.strip().lower(),
            status="resolved",
            source_id=f"tl_manual_block_{body.domain.strip().lower()}",
            dedupe_seconds=30,
            sensor="operator_action",
            category="seguranca",
            confidence="confirmado",
            impact=f"Domínio {body.domain} bloqueado no DNS local.",
            situation="resolvido",
        )
        return {"ok": True, **res}
    except Exception as exc:
        raise HTTPException(status_code=502, detail=f"Falha ao comunicar com AdGuard: {exc}")


class AllowDomainReq(BaseModel):
    domain: str
    remove: bool = False


class DohGuardReq(BaseModel):
    enabled: bool


@app.get("/api/dns/doh-guard")
def api_dns_doh_guard_get():
    try:
        return lan_watcher.get_adguard_client().get_doh_bypass_status()
    except Exception:
        return {"online": False, "installed": False, "enabled": False, "rules_count": 0}


@app.post("/api/dns/doh-guard")
def api_dns_doh_guard_set(body: DohGuardReq):
    try:
        st = lan_watcher.get_adguard_client().set_doh_bypass(bool(body.enabled))
        hhmm = datetime.now().strftime("%Hh%M")
        db.add_timeline_event(
            kind="dns_block",
            severity="ok",
            title=f"Anti-Bypass DNS (DoH/DoT) {'ativado' if body.enabled else 'desativado'}",
            question=f"Proteção contra fuga de DNS criptografado alterada pelo operador às {hhmm}.",
            evidence={"ativo": bool(body.enabled), "regras": st.get("rules_count", 0)},
            entity_type="dns_guard",
            entity_id="doh_bypass",
            status="resolved",
            source_id=f"tl_doh_guard_{int(time.time())}",
            dedupe_seconds=10,
            sensor="operator_action",
            category="seguranca",
            confidence="confirmado",
            impact="Bloqueia servidores DNS criptografados externos (DoH/DoT) para forçar o uso do Pi-Sentinel." if body.enabled else "Proteção Anti-Bypass DNS pausada pelo operador.",
            situation="resolvido",
        )
        return {"ok": True, **st}
    except Exception as exc:
        raise HTTPException(status_code=502, detail=f"Falha ao configurar Anti-Bypass DNS no AdGuard: {exc}")


@app.get("/api/dns/rules")
def api_dns_rules():
    try:
        res = lan_watcher.get_adguard_client().list_custom_rules()
        return {"online": True, **res}
    except Exception:
        return {"online": False, "allowed": [], "blocked": [], "total": 0}


@app.post("/api/dns/allow")
def api_dns_allow(body: AllowDomainReq):
    try:
        cli = lan_watcher.get_adguard_client()
        if body.remove:
            res = cli.remove_user_rule(body.domain)
            return {"ok": True, **res, "rules": cli.list_custom_rules()}
        res = cli.allow_domain(body.domain)
        dom = res.get("domain") or body.domain.strip().lower()
        hhmm = datetime.now().strftime("%Hh%M")
        db.add_timeline_event(
            kind="dns_block",
            severity="ok",
            title=f"Site liberado (Whitelist): {dom}",
            question=f"Exceção aplicada no AdGuard às {hhmm} para não bloquear {dom}.",
            evidence={"dominio": dom, "regra": res.get("rule", "")},
            entity_type="domain",
            entity_id=dom,
            status="resolved",
            source_id=f"tl_manual_allow_{dom}",
            dedupe_seconds=30,
            sensor="operator_action",
            category="disponibilidade",
            confidence="confirmado",
            impact=f"Domínio {dom} liberado na lista de exceções do DNS local.",
            situation="resolvido",
        )
        return {"ok": True, **res, "rules": cli.list_custom_rules()}
    except Exception as exc:
        raise HTTPException(status_code=502, detail=f"Falha ao liberar domínio no AdGuard: {exc}")


@app.get("/api/wifi/aps")
def api_wifi_aps():
    aps = db.list_wifi_aps(recent_seconds=3600)
    inventory = db.list_wifi_inventory()
    inv_map = {i["bssid"].lower(): i for i in inventory}
    enriched: list[dict[str, Any]] = []
    ch_counts: dict[str, int] = {}
    for ap in aps:
        item = dict(ap)
        inv = inv_map.get(ap["bssid"].lower())
        item["in_inventory"] = inv is not None
        item["inventory_role"] = inv["ap_role"] if inv else ""
        item["inventory_name"] = inv["ap_name"] if inv else ""
        enriched.append(item)
        ch = ap.get("channel") or 0
        if ch > 0:
            key = f"Ch {ch} ({ap.get('band', '?')})"
            ch_counts[key] = ch_counts.get(key, 0) + 1
    return {
        "status": wifi_wids.status(),
        "aps": enriched,
        "inventory": inventory,
        "channel_congestion": ch_counts,
    }


class TrustWifiReq(BaseModel):
    trusted: bool
    ap_role: str = "roteador"
    ap_name: str = ""


@app.post("/api/wifi/aps/{bssid}/trust")
def api_wifi_trust(bssid: str, body: TrustWifiReq):
    row = db.set_wifi_ap_trust(bssid, body.trusted)
    if not row:
        raise HTTPException(status_code=404, detail="AP não encontrado")
    b = bssid.lower().strip()
    ssid = row.get("ssid", "")
    if body.trusted:
        db.upsert_wifi_inventory(
            bssid=b,
            ssid=ssid,
            ap_name=body.ap_name or f"{body.ap_role.title()} ({row.get('band', '')})",
            ap_role=body.ap_role,
            band=row.get("band", ""),
            expected_security=row.get("encryption", ""),
        )
        db.resolve_timeline_by_entity("wifi_ap", b, "resolved")
        if ssid:
            db.acknowledge_alerts_by_source(f"wifi_eviltwin_{ssid}_{b}")
            db.acknowledge_alerts_by_source(f"wifi_unrec_{ssid}_{b}")
    else:
        db.remove_wifi_inventory(b)
    return {"ok": True, "ap": row}


class WifiInventoryReq(BaseModel):
    bssid: str
    ssid: str
    ap_name: str = ""
    ap_role: str = "roteador"
    band: str = ""
    expected_security: str = "WPA2"
    notes: str = ""


@app.get("/api/wifi/inventory")
def api_wifi_inventory_list(ssid: str | None = None):
    return {"inventory": db.list_wifi_inventory(ssid)}


@app.post("/api/wifi/inventory")
def api_wifi_inventory_save(body: WifiInventoryReq):
    entry = db.upsert_wifi_inventory(
        bssid=body.bssid,
        ssid=body.ssid,
        ap_name=body.ap_name,
        ap_role=body.ap_role,
        band=body.band,
        expected_security=body.expected_security,
        notes=body.notes,
    )
    b = body.bssid.lower().strip()
    for ev in db.list_timeline_events(limit=50, kind="wifi_alert"):
        ev_ssid = (ev.get("evidence") or {}).get("ssid", "")
        if ev.get("entity_id", "").lower() == b or ev_ssid == body.ssid:
            diag = diagnose_wifi_event(ev, wifi_wids.status())
            db.update_timeline_event(
                ev["id"],
                title=diag["title"],
                question=diag["next_action"],
                severity=diag["severity"],
                category=diag["category"],
                confidence=diag["confidence"],
                impact=diag["impact"],
                situation=diag["situation"],
                status="resolved" if diag["situation"] == "resolvido" else "open",
                last_check_result=diag,
            )
    db.acknowledge_alerts_by_source(f"wifi_eviltwin_{body.ssid}_{b}")
    db.acknowledge_alerts_by_source(f"wifi_unrec_{body.ssid}_{b}")
    return {"ok": True, "entry": entry}


@app.delete("/api/wifi/inventory/{bssid}")
def api_wifi_inventory_delete(bssid: str):
    db.remove_wifi_inventory(bssid)
    return {"ok": True}


class ConfirmImpersonationReq(BaseModel):
    evidence_note: str


@app.post("/api/wifi/events/{event_id}/confirm-impersonation")
def api_confirm_wifi_impersonation(event_id: int, body: ConfirmImpersonationReq):
    ev = db.get_timeline_event(event_id)
    if not ev or ev.get("kind") != "wifi_alert":
        raise HTTPException(status_code=404, detail="Evento Wi-Fi não encontrado")
    note = body.evidence_note.strip()
    if len(note) < 6:
        raise HTTPException(status_code=400, detail="Informe a evidência adicional observada para confirmar imitação de rede.")
    evidence = dict(ev.get("evidence") or {})
    evidence["evidencia_adicional_operador"] = note
    evidence["confirmado_em"] = fmt_ts()
    updated = db.update_timeline_event(
        event_id,
        title=ev["title"].replace("Ponto de acesso não reconhecido", "Imitação de rede confirmada").replace("Suspeita de imitação de rede", "Imitação de rede confirmada"),
        category="seguranca",
        confidence="confirmado",
        severity="critical",
        situation="em_analise",
        evidence=evidence,
    )
    return {"ok": True, "event": updated}


@app.get("/api/alerts")
def api_alerts(limit: int = 80, category: str | None = None):
    return {"alerts": db.list_alerts(limit=limit, category=category)}


@app.post("/api/alerts/{alert_id}/ack")
def api_alert_ack(alert_id: int):
    db.acknowledge_alert(alert_id)
    return {"ok": True}


@app.post("/api/alerts/{alert_id}/analyze")
def api_alert_analyze(alert_id: int):
    return analyze_alert_with_ai(alert_id)


@app.get("/api/usb")
def api_usb_list():
    sys_m = _get_system_metrics()
    return {
        "mounts": list_usb_mounts(),
        "unmounted": list_unmounted_usb_blocks(),
        "bus_devices": list_usb_bus_devices(),
        "undervoltage_now": sys_m.get("undervoltage_now", False),
        "throttled_hex": sys_m.get("throttled_hex", ""),
        "ip": _get_host_ip(),
        "filebrowser_port": load_settings().get("filebrowser_port", 8080),
        "smb_path": f"\\\\{_get_host_ip()}\\usb",
    }


@app.post("/api/usb/rescan")
def api_usb_rescan():
    return rescan_usb()


@app.post("/api/usb/mount/{devname}")
def api_usb_mount(devname: str):
    res = mount_usb_device(devname)
    if not res.get("ok"):
        raise HTTPException(status_code=400, detail=res.get("error", "Falha ao montar"))
    return res


@app.post("/api/usb/{mount_name}/eject")
def api_usb_eject(mount_name: str):
    res = safe_eject(mount_name)
    if not res.get("ok"):
        raise HTTPException(status_code=400, detail=res.get("error", "Falha ao ejetar"))
    return res


class AiAskReq(BaseModel):
    prompt: str


@app.post("/api/ai/ask")
def api_ai_ask(body: AiAskReq):
    live_ag = diagnose_adguard_live(lan_probe=_get_lan_probe())
    snapshot = build_network_snapshot(wifi_wids.status(), lan_watcher.adguard_stats, live_adguard_diag=live_ag)
    return ask_ai(body.prompt, context=snapshot)


@app.post("/api/ai/briefing")
def api_ai_briefing():
    return _run_briefing_internal()


@app.get("/api/settings")
def api_get_settings():
    return redacted_settings()


@app.post("/api/settings")
def api_save_settings(updates: dict[str, Any], request: Request):
    prev_hp = load_settings().get("honeypot_enabled", True)
    saved = save_settings(updates)
    if saved.get("honeypot_enabled", True) != prev_hp:
        honeypot.restart_from_settings()
    db.add_audit_log(
        "settings.update",
        actor=getattr(request.state, "user", "admin"),
        role=getattr(request.state, "role", "admin"),
        ip=_client_ip(request),
        target="settings.json",
        status="ok",
        details={"changed_keys": sorted(str(k) for k in updates.keys())},
    )
    return {"ok": True, "settings": redacted_settings(saved)}


@app.post("/api/telegram/test")
def api_telegram_test():
    res = send_telegram_text("Pi-Sentinel — Teste de conectividade do Telegram concluído (Categoria: Disponibilidade | Confiança: Confirmado | Situação: Resolvido).")
    if not res.get("ok"):
        raise HTTPException(status_code=400, detail=res.get("error", "Falha no Telegram"))
    return res


@app.get("/api/timeline")
def api_timeline(limit: int = 80, kind: str | None = None):
    return {"events": db.list_timeline_events(limit=limit, kind=kind)}


class TimelineStatusReq(BaseModel):
    status: str


@app.post("/api/timeline/{event_id}/status")
def api_timeline_status(event_id: int, body: TimelineStatusReq):
    row = db.update_timeline_status(event_id, body.status)
    if not row:
        raise HTTPException(status_code=400, detail="Evento ou status inválido")
    if row.get("entity_type") == "lan_device" and row.get("entity_id"):
        mac_l = row["entity_id"].lower().strip()
        if body.status == "investigating":
            db.set_lan_device_trust(mac_l, -1)
        elif body.status == "resolved":
            db.set_lan_device_trust(mac_l, 1)
            db.acknowledge_alerts_by_source(f"lan_new_{mac_l}")
    elif row.get("entity_type") == "wifi_ap" and body.status == "resolved":
        src = row.get("source_id", "")
        if src.startswith("seed_alert_"):
            try:
                db.acknowledge_alert(int(src.replace("seed_alert_", "")))
            except Exception:
                pass
    return {"ok": True, "event": row}


class InvestigateReq(BaseModel):
    explain: bool = True


@app.post("/api/events/{event_id}/investigate")
def api_investigate_event(event_id: int, body: InvestigateReq | None = None):
    ev = db.get_timeline_event(event_id)
    if not ev:
        raise HTTPException(status_code=404, detail="Evento não encontrado")

    kind = ev.get("kind", "")
    ent_type = ev.get("entity_type", "")
    ent_id = ev.get("entity_id", "")

    if ent_type == "service" or kind in ("service_down", "service_up"):
        if ent_id == "adguard_dns" or "adguard" in (ev.get("title") or "").lower():
            diag = diagnose_adguard_live(event=ev, lan_probe=_get_lan_probe())
        elif ent_id == "wan_internet":
            w = wan_monitor.check_once()
            diag = {
                "category": "disponibilidade",
                "confidence": "confirmado",
                "impact": "Internet externa operacional." if w["wan_ok"] else "Acesso à internet externa indisponível.",
                "situation": "resolvido" if w["code"] == "all_ok" else "em_analise",
                "severity": w["severity"],
                "finding": w["label"],
                "next_action": "Nenhuma ação necessária." if w["code"] == "all_ok" else "Verifique modem da operadora ou cabo WAN do roteador.",
                "last_verification": f"Testado no Pi às {fmt_ts()}: Gateway {'OK' if w['gateway_ok'] else 'FALHA'} | WAN {'OK (' + str(w['wan_ms']) + ' ms)' if w['wan_ok'] else 'FALHA'} | DNS {w['dns_status']}.",
                "missing_sources": [],
                "checks": w,
            }
        else:
            checks = service_monitor.check_once()
            st = checks.get(ent_id, {})
            ok = bool(st.get("ok"))
            diag = {
                "category": "disponibilidade",
                "confidence": "confirmado",
                "impact": "Sem indisponibilidade ativa." if ok else f"Serviço {st.get('name', ent_id)} indisponível.",
                "situation": "resolvido" if ok else "em_analise",
                "severity": "ok" if ok else "high",
                "finding": f"{st.get('name', ent_id)}: {'operacional' if ok else 'indisponível'} ({st.get('detail', '')}).",
                "next_action": "Nenhuma ação necessária." if ok else "Verifique os logs do systemd no Raspberry Pi.",
                "last_verification": f"Testado no Pi às {fmt_ts()}: {st.get('detail', '')}.",
                "missing_sources": [],
                "checks": st,
            }
        updated = db.update_timeline_event(
            event_id,
            category=diag["category"],
            confidence=diag["confidence"],
            impact=diag["impact"],
            situation=diag["situation"],
            status="resolved" if diag["situation"] == "resolvido" else "open",
            last_check_result=diag,
        )
    elif kind == "wifi_alert" or ent_type == "wifi_ap":
        diag = diagnose_wifi_event(ev, wifi_wids.status())
        updated = db.update_timeline_event(
            event_id,
            title=diag["title"],
            question=diag["next_action"],
            severity=diag["severity"],
            category=diag["category"],
            confidence=diag["confidence"],
            impact=diag["impact"],
            situation=diag["situation"],
            status="resolved" if diag["situation"] == "resolvido" else "open",
            last_check_result=diag,
        )
    elif kind == "device_new" or ent_type == "lan_device":
        diag = diagnose_lan_device_event(
            ev,
            adguard_client=lan_watcher.get_adguard_client() if lan_watcher.adguard_online else None,
        )
        updated = db.update_timeline_event(
            event_id,
            title=diag["title"],
            question=diag["next_action"],
            severity=diag["severity"],
            category=diag["category"],
            confidence=diag["confidence"],
            impact=diag["impact"],
            situation=diag["situation"],
            evidence=diag["device_evidence"],
            last_check_result=diag,
        )
    else:
        diag = {
            "category": ev.get("category", "seguranca"),
            "confidence": ev.get("confidence", "confirmado"),
            "impact": ev.get("impact", "Sem evidência de impacto operacional"),
            "situation": ev.get("situation", "em_analise"),
            "finding": ev.get("title", ""),
            "next_action": ev.get("question") or "Revise as evidências registradas.",
            "last_verification": f"Evidência revisada às {fmt_ts()}.",
            "missing_sources": [],
        }
        updated = db.update_timeline_event(event_id, last_check_result=diag)

    ai_exp = None
    want_explain = True if body is None else body.explain
    if want_explain and updated:
        ai_exp = explain_investigation_with_ai(updated, diag)

    return {"ok": True, "event": updated, "diagnosis": diag, "ai_explanation": ai_exp}


class RestartAdGuardReq(BaseModel):
    event_id: int | None = None
    confirmed: bool = False


@app.post("/api/actions/restart-adguard")
def api_action_restart_adguard(body: RestartAdGuardReq):
    res = execute_restart_adguard(
        event_id=body.event_id,
        confirmed=body.confirmed,
        lan_probe=_get_lan_probe(),
    )
    if res.get("blocked"):
        raise HTTPException(status_code=409, detail=res["error"])
    if not res.get("ok") and res.get("error"):
        raise HTTPException(status_code=400, detail=res["error"])
    service_monitor.check_once()
    return res


@app.get("/api/actions/history")
def api_actions_history(limit: int = 25):
    return {"actions": db.list_action_history(limit=limit)}


@app.post("/api/events/reprocess")
def api_events_reprocess():
    return reprocess_events()


@app.get("/api/stark/changes")
def api_stark_changes():
    return _build_stark_changes()


@app.post("/api/stark/briefing")
def api_stark_briefing():
    return _run_briefing_internal()


class WatchdogHeartbeatReq(BaseModel):
    host: str = "PC-Windows"
    dns_ok: bool | None = None
    dns_detail: str = ""
    dns_ms: float | None = None


@app.post("/api/watchdog/heartbeat")
def api_watchdog_heartbeat(body: WatchdogHeartbeatReq):
    _WATCHDOG_HEARTBEAT["ts"] = int(time.time())
    _WATCHDOG_HEARTBEAT["host"] = body.host[:64]
    if body.dns_ok is not None:
        _WATCHDOG_HEARTBEAT["dns_ok"] = body.dns_ok
        _WATCHDOG_HEARTBEAT["dns_detail"] = body.dns_detail[:180]
        _WATCHDOG_HEARTBEAT["dns_ms"] = body.dns_ms
    return {"ok": True, "ts": _WATCHDOG_HEARTBEAT["ts"]}


class WatchdogSpeedtestResultReq(BaseModel):
    job_id: str
    ok: bool = True
    download_mbps: float | None = None
    upload_mbps: float | None = None
    ping_ms: float | None = None
    server: str = ""
    error: str = ""


@app.get("/api/watchdog/speedtest-job")
def api_watchdog_speedtest_job(host: str = ""):
    job_id = internet_quality.claim_remote_job(host=host[:64])
    return {"job_id": job_id}


@app.post("/api/watchdog/speedtest-result")
def api_watchdog_speedtest_result(body: WatchdogSpeedtestResultReq):
    accepted = internet_quality.submit_remote_result(body.model_dump())
    return {"ok": accepted}
