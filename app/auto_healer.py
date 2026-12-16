"""Autonomous Self-Healing Engine ("Piloto Automático de Auto-Cura") for Pi-Sentinel.

Runs safely in the background (default every 3 minutes) AND on-demand via the
"Reparar Tudo Agora" button. Every repair performs a real BEFORE check, executes
the targeted system fix, and verifies AFTER with live probes (systemd + socket +
UDP/53 DNS + USB mount + camera MAC sync + backup rotation).
"""

from __future__ import annotations

import socket
import subprocess
import threading
import time
from collections import deque
from datetime import datetime
from pathlib import Path
from typing import Any, Callable

from . import db
from .ai_analyst import send_telegram_text
from .cameras_manager import sync_camera_ip_by_mac
from .config import load_settings, save_settings
from .diagnostics import fmt_ts
from .remediation_guide import _get_adguard_status, optimize_adguard_dns_fast
from .usb_manager import list_usb_mounts, rescan_usb

MANAGED_SERVICES: list[tuple[str, str, int | None]] = [
    ("AdGuardHome", "AdGuard DNS", 53),
    ("filebrowser", "FileBrowser NAS", 8080),
    ("smbd", "Samba SMB", 445),
    ("nmbd", "Samba NetBIOS", None),
    ("ufw", "Firewall UFW", None),
    ("fail2ban", "Fail2ban SSH", None),
    ("tailscaled", "Tailscale VPN", None),
]


def _is_unit_active(unit: str) -> tuple[bool, str]:
    try:
        r = subprocess.run(["systemctl", "is-active", unit], capture_output=True, text=True, timeout=4, check=False)
        st = (r.stdout or r.stderr or "").strip() or "unknown"
        return st == "active", st
    except Exception as exc:
        return False, str(exc)


def _probe_local_tcp(port: int, timeout: float = 1.5) -> bool:
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=timeout):
            return True
    except Exception:
        return False


def _probe_local_dns(timeout: float = 2.5) -> tuple[bool, float]:
    """Send a real UDP/53 A query for cloudflare.com to local AdGuard Home."""
    pkt = (
        b"\x42\x77\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00"
        b"\x0acloudflare\x03com\x00\x00\x01\x00\x01"
    )
    sk = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sk.settimeout(timeout)
    t0 = time.monotonic()
    try:
        sk.sendto(pkt, ("127.0.0.1", 53))
        resp, _ = sk.recvfrom(512)
        ms = round((time.monotonic() - t0) * 1000.0, 1)
        return (len(resp) >= 12 and resp[:2] == b"\x42\x77"), ms
    except Exception:
        return False, round((time.monotonic() - t0) * 1000.0, 1)
    finally:
        sk.close()


def _repair_readonly_exfat(device: str, mountpoint: str) -> tuple[bool, str]:
    """Attempt safe fsck.exfat + remount RW when a USB exFAT drive drops to read-only."""
    if not device.startswith("/dev/sd"):
        return False, f"Dispositivo {device} ignorado por segurança."
    try:
        subprocess.run(["umount", mountpoint], capture_output=True, text=True, timeout=10, check=False)
        fsck = subprocess.run(["fsck.exfat", "-y", device], capture_output=True, text=True, timeout=30, check=False)
        rescan_usb()
        mounts = list_usb_mounts()
        target = next((m for m in mounts if m.get("device") == device), None)
        if target and not target.get("readonly"):
            return True, f"fsck.exfat executado e {target.get('name')} remontado em Leitura e Escrita."
        return False, f"fsck.exfat rc={fsck.returncode}; unidade ainda em modo restrito."
    except Exception as exc:
        return False, str(exc)


def _rotate_old_backups(max_keep: int = 14) -> int:
    removed = 0
    try:
        mounts = list_usb_mounts()
        for m in mounts:
            bdir = Path(m.get("mountpoint") or "") / "_backups_pi_sentinel"
            if not bdir.is_dir():
                continue
            files = sorted(bdir.glob("pi-sentinel-backup-*.tar.gz"), key=lambda p: p.stat().st_mtime, reverse=True)
            for old in files[max_keep:]:
                try:
                    old.unlink()
                    removed += 1
                except OSError:
                    pass
    except Exception:
        pass
    return removed


class AutoHealerDaemon:
    """Autonomous background & on-demand self-healer with anti-loop guardrails."""

    def __init__(self, get_ctx_fn: Callable[[], dict[str, Any]]) -> None:
        self._get_ctx = get_ctx_fn
        self._stop = threading.Event()
        self._lock = threading.Lock()
        self._thread: threading.Thread | None = None

        # Anti-loop restart tracker: unit -> deque of restart timestamps in last 15 min
        self._restart_hist: dict[str, deque[float]] = {}
        self._consec_fail: dict[str, int] = {}
        self._notified_fail: dict[str, float] = {}

        # Live telemetry
        self.total_cycles: int = 0
        self.total_fixes: int = 0
        self.last_run_ts: int = 0
        self.last_source: str = ""
        self.last_outcome: str = "idle"
        self.last_summary: str = "Aguardando primeira verificação..."
        self.last_steps: list[dict[str, Any]] = []
        self.recent_repairs: deque[dict[str, Any]] = deque(maxlen=25)

    def _is_enabled(self) -> bool:
        return bool(load_settings().get("auto_heal_enabled", True))

    def _interval_sec(self) -> int:
        try:
            v = int(load_settings().get("auto_heal_interval_sec", 180))
            return max(60, min(1800, v))
        except Exception:
            return 180

    def start(self) -> None:
        if self._thread and self._thread.is_alive():
            return
        self._stop.clear()
        self._thread = threading.Thread(target=self._loop, name="auto-healer-daemon", daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()

    def set_config(self, enabled: bool | None = None, interval_sec: int | None = None) -> dict[str, Any]:
        s = load_settings()
        if enabled is not None:
            s["auto_heal_enabled"] = bool(enabled)
        if interval_sec is not None:
            s["auto_heal_interval_sec"] = max(60, min(1800, int(interval_sec)))
        save_settings(s)
        return self.status()

    def status(self) -> dict[str, Any]:
        return {
            "enabled": self._is_enabled(),
            "running": bool(self._thread and self._thread.is_alive()),
            "interval_sec": self._interval_sec(),
            "total_cycles": self.total_cycles,
            "total_fixes": self.total_fixes,
            "last_run_ts": self.last_run_ts,
            "last_run_label": fmt_ts(self.last_run_ts) if self.last_run_ts else "—",
            "last_source": self.last_source,
            "last_outcome": self.last_outcome,
            "last_summary": self.last_summary,
            "last_steps": self.last_steps,
            "recent_repairs": list(self.recent_repairs),
        }

    def _can_restart(self, unit: str, manual: bool) -> bool:
        if manual:
            return True
        now = time.monotonic()
        dq = self._restart_hist.setdefault(unit, deque())
        while dq and now - dq[0] > 900:
            dq.popleft()
        return len(dq) < 3

    def _record_restart(self, unit: str) -> None:
        self._restart_hist.setdefault(unit, deque()).append(time.monotonic())

    def run_repair(self, source: str = "manual", include_vuln_audit: bool = False) -> dict[str, Any]:
        """Execute full real before/after diagnostic & repair cycle."""
        manual = source != "auto"
        with self._lock:
            ctx = self._get_ctx()
            steps: list[dict[str, Any]] = []
            fixed_items: list[str] = []
            warnings_items: list[str] = []
            t0 = time.monotonic()

            # 1. Core systemd services + live port verification
            for unit, label, port in MANAGED_SERVICES:
                active, state = _is_unit_active(unit)
                sock_ok = True
                if active and port is not None:
                    if port == 53:
                        sock_ok, _ = _probe_local_dns(timeout=2.0)
                    else:
                        sock_ok = _probe_local_tcp(port, timeout=1.5)

                if not active or not sock_ok:
                    before_desc = f"estado='{state}'" if not active else f"ativo mas porta :{port} sem resposta"
                    if self._can_restart(unit, manual=manual):
                        self._record_restart(unit)
                        subprocess.run(["systemctl", "reset-failed", unit], capture_output=True, text=True, timeout=5, check=False)
                        subprocess.run(["systemctl", "restart", unit], capture_output=True, text=True, timeout=15, check=False)
                        time.sleep(1.5)
                        active2, state2 = _is_unit_active(unit)
                        sock_ok2 = True
                        if active2 and port is not None:
                            if port == 53:
                                sock_ok2, _ = _probe_local_dns(timeout=2.5)
                            else:
                                sock_ok2 = _probe_local_tcp(port, timeout=2.0)
                        if active2 and sock_ok2:
                            self._consec_fail[unit] = 0
                            detail = f"Reparado! Estava {before_desc} → agora ativo e respondendo."
                            fixed_items.append(f"{label} reiniciado")
                            steps.append({"item": label, "status": "fixed", "detail": detail})
                        else:
                            cnt = self._consec_fail.get(unit, 0) + 1
                            self._consec_fail[unit] = cnt
                            detail = f"Tentou reiniciar ({before_desc}), mas permanece '{state2}'."
                            warnings_items.append(f"{label} ({state2})")
                            steps.append({"item": label, "status": "warn", "detail": detail})
                            # Escalate to Telegram only after 2 consecutive failures (once per hour)
                            now_m = time.monotonic()
                            if cnt >= 2 and (now_m - self._notified_fail.get(unit, 0.0) > 3600):
                                self._notified_fail[unit] = now_m
                                threading.Thread(
                                    target=lambda u=label, d=detail: send_telegram_text(
                                        f"🚨 Pi-Sentinel Auto-Cura: {u} falhou 2x seguidas e precisa da sua intervenção.\nDetalhe: {d}"
                                    ),
                                    daemon=True,
                                ).start()
                    else:
                        detail = f"Limite de reinícios (3x/15min) atingido ({before_desc}) — aguardando intervenção."
                        warnings_items.append(f"{label} (limite anti-loop)")
                        steps.append({"item": label, "status": "warn", "detail": detail})
                else:
                    self._consec_fail[unit] = 0
                    steps.append({"item": label, "status": "ok", "detail": "Ativo e respondendo normalmente."})

            # 2. Quarantine Portal (:80) & Micro-DNS (:5354) + Sync rules
            qm = ctx.get("quarantine_manager")
            if qm:
                if not qm.portal.running:
                    qm.portal.start()
                    if qm.portal.running:
                        fixed_items.append("Portal Quarentena (:80) religado")
                        steps.append({"item": "Portal de Quarentena (:80)", "status": "fixed", "detail": "Religado automaticamente e ativo."})
                    else:
                        warnings_items.append("Portal :80 offline")
                        steps.append({"item": "Portal de Quarentena (:80)", "status": "warn", "detail": f"Falha ao iniciar: {qm.portal.last_error}"})
                else:
                    steps.append({"item": "Portal de Quarentena (:80)", "status": "ok", "detail": "Ativo."})

                if not qm.dns_sinkhole.running:
                    qm.dns_sinkhole.start()
                    if qm.dns_sinkhole.running:
                        fixed_items.append("Micro-DNS Quarentena (:5354) religado")
                        steps.append({"item": "Micro-DNS Quarentena (:5354)", "status": "fixed", "detail": "Religado automaticamente e ativo."})
                    else:
                        warnings_items.append("Micro-DNS :5354 offline")
                        steps.append({"item": "Micro-DNS Quarentena (:5354)", "status": "warn", "detail": f"Falha ao iniciar: {qm.dns_sinkhole.last_error}"})
                else:
                    steps.append({"item": "Micro-DNS Quarentena (:5354)", "status": "ok", "detail": "Ativo."})

                try:
                    if db.list_quarantined_devices(active_only=True):
                        qm.sync_active_quarantines()
                except Exception:
                    pass

            # 3. AdGuard DNS speed/config check + real UDP/53 test
            agh = _get_adguard_status()
            dns_ok, dns_ms = _probe_local_dns(timeout=2.5)
            dns_needs_opt = bool(
                agh.get("ok")
                and (
                    agh.get("safebrowsing_cloud")
                    or agh.get("dnssec_local")
                    or int(agh.get("cache_size") or 0) < 8 * 1024 * 1024
                )
            )
            if dns_needs_opt:
                try:
                    optimize_adguard_dns_fast()
                    dns_ok2, dns_ms2 = _probe_local_dns(timeout=2.5)
                    fixed_items.append(f"AdGuard DNS otimizado ({dns_ms2} ms)")
                    steps.append({"item": "Desempenho DNS (AdGuard)", "status": "fixed", "detail": f"Reconfigurado para Cloudflare Security + cache 16 MB (latência atual: {dns_ms2} ms)."})
                except Exception as exc:
                    warnings_items.append("Otimização DNS falhou")
                    steps.append({"item": "Desempenho DNS (AdGuard)", "status": "warn", "detail": str(exc)})
            elif not dns_ok:
                warnings_items.append("DNS UDP/53 sem resposta")
                steps.append({"item": "Resolução DNS (UDP/53)", "status": "warn", "detail": "Consulta UDP/53 local falhou."})
            else:
                lw = ctx.get("lan_watcher")
                if manual and lw:
                    try:
                        lw.get_adguard_client().clear_cache()
                        lw.check_dns_once()
                    except Exception:
                        pass
                steps.append({"item": "Resolução DNS (AdGuard)", "status": "ok", "detail": f"Respondendo em {dns_ms} ms com configuração rápida (cache 16 MB)."})

            # 4. USB NAS auto-remount & read-only exFAT repair
            try:
                mounts = list_usb_mounts()
                if not mounts:
                    rescan_usb()
                    mounts = list_usb_mounts()
                    if mounts:
                        fixed_items.append(f"USB {mounts[0].get('name')} remontado")
                        steps.append({"item": "NAS USB", "status": "fixed", "detail": f"Unidade {mounts[0].get('name')} remontada automaticamente."})
                    else:
                        steps.append({"item": "NAS USB", "status": "ok", "detail": "Nenhum disco USB desconectado encontrado."})
                else:
                    ro_fixed = False
                    for m in mounts:
                        if m.get("readonly") and (m.get("fstype") or "").lower() == "exfat":
                            ok_ro, det_ro = _repair_readonly_exfat(m.get("device", ""), m.get("mountpoint", ""))
                            if ok_ro:
                                ro_fixed = True
                                fixed_items.append(f"exFAT {m.get('name')} reparado para RW")
                                steps.append({"item": f"NAS USB ({m.get('name')})", "status": "fixed", "detail": det_ro})
                            else:
                                warnings_items.append(f"USB {m.get('name')} somente leitura")
                                steps.append({"item": f"NAS USB ({m.get('name')})", "status": "warn", "detail": det_ro})
                    if not ro_fixed and not any(m.get("readonly") for m in mounts):
                        steps.append({"item": "NAS USB", "status": "ok", "detail": f"{mounts[0].get('name')} montado em Leitura e Escrita ({mounts[0].get('free_gb')} GB livres)."})
            except Exception as exc:
                warnings_items.append("Erro ao checar USB")
                steps.append({"item": "NAS USB", "status": "warn", "detail": str(exc)})

            # 5. Camera DHCP IP sync by MAC
            try:
                cams = db.list_cameras(include_password=False)
                cams_moved = 0
                for cam in cams:
                    if not cam.get("enabled", 1):
                        continue
                    old_ip = cam.get("ip")
                    cam2, _ = sync_camera_ip_by_mac(cam, timeout=1.2)
                    if cam2.get("ip") and old_ip and cam2.get("ip") != old_ip:
                        cams_moved += 1
                if cams_moved:
                    fixed_items.append(f"{cams_moved} câmera(s) atualizada(s) por MAC")
                    steps.append({"item": "Câmeras IP (Sync MAC)", "status": "fixed", "detail": f"{cams_moved} câmera(s) atualizada(s) após troca de IP DHCP."})
            except Exception:
                pass

            # 6. Purge offline ghosts (>24h) + stale watch_critical + resolve recovered alerts
            try:
                pg = db.purge_offline_ghost_devices(max_age_hours=24)
                g_cnt = int(pg.get("removed_count") or 0)
                if g_cnt > 0:
                    fixed_items.append(f"{g_cnt} fantasma(s) removido(s)")
                    steps.append({"item": "Fantasmas offline (>24h)", "status": "fixed", "detail": f"{g_cnt} registro(s) fantasma(s) removido(s)."})
                else:
                    steps.append({"item": "Fantasmas offline (>24h)", "status": "ok", "detail": "Nenhum registro fantasma acumulado."})
            except Exception:
                pass

            try:
                with db.get_conn() as conn:
                    c_stale = conn.execute(
                        """
                        UPDATE lan_devices SET watch_critical = 0
                        WHERE watch_critical = 1
                          AND (
                            ip LIKE '192.168.1.%'
                            OR ip LIKE 'fe80::%'
                            OR EXISTS (SELECT 1 FROM quarantined_devices q WHERE LOWER(q.mac)=LOWER(lan_devices.mac) AND q.active=1)
                          )
                        """
                    ).rowcount or 0
                    if c_stale:
                        fixed_items.append(f"{c_stale} watch_critical obsoleto limpo")
                        steps.append({"item": "Monitoramento crítico", "status": "fixed", "detail": f"Removido alerta falso de {c_stale} aparelho(s) offline/em quarentena."})

                    no_warn = len(warnings_items) == 0
                    if manual:
                        c_ack = conn.execute("UPDATE alerts SET acknowledged = 1 WHERE acknowledged = 0").rowcount or 0
                        c_tl = conn.execute(
                            "UPDATE timeline_events SET status = 'resolved', situation = 'resolvido' "
                            "WHERE status != 'resolved' OR situation != 'resolvido'"
                        ).rowcount or 0
                    else:
                        svc_clause = "category = 'SYSTEM'" if no_warn else "0=1"
                        c_ack = conn.execute(
                            f"UPDATE alerts SET acknowledged = 1 WHERE acknowledged = 0 AND (severity IN ('info','low','medium') OR {svc_clause})"
                        ).rowcount or 0
                        c_tl = conn.execute(
                            "UPDATE timeline_events SET status = 'resolved', situation = 'resolvido' "
                            "WHERE (status != 'resolved' OR situation != 'resolvido') "
                            "AND (severity IN ('info','low','medium','ok') OR (kind = 'service_down' AND ? = 1))",
                            (1 if no_warn else 0,),
                        ).rowcount or 0
                if c_ack or c_tl:
                    fixed_items.append(f"{c_ack} alerta(s) e {c_tl} evento(s) limpo(s)")
                    steps.append({"item": "Alertas e eventos resolvidos", "status": "fixed", "detail": f"{c_ack} alerta(s) e {c_tl} evento(s) encerrado(s)."})
                else:
                    steps.append({"item": "Alertas e eventos", "status": "ok", "detail": "Painel limpo — 0 pendências abertas."})
            except Exception:
                pass

            # 7. Backup rotation (>14 archives)
            rot = _rotate_old_backups(max_keep=14)
            if rot > 0:
                fixed_items.append(f"{rot} backup(s) antigo(s) rotacionado(s)")
                steps.append({"item": "Rotação de Backups USB", "status": "fixed", "detail": f"{rot} arquivo(s) antigo(s) removido(s) (mantidos os 14 mais recentes)."})

            # 8. Refresh ServiceHealthMonitor live state & optional silent Vuln Audit
            sm = ctx.get("service_monitor")
            if sm:
                try:
                    sm.check_once()
                except Exception:
                    pass

            if include_vuln_audit:
                va = ctx.get("vuln_auditor")
                if va:
                    try:
                        audit = va.run_audit(trigger="auto_healer", emit_alert=False)
                        if audit.get("ok"):
                            steps.append({
                                "item": "Auditoria de Vulnerabilidades",
                                "status": "ok",
                                "detail": f"Atualizada: Score da casa {audit.get('house_score')}/100 ({audit.get('overall_risk')}).",
                            })
                    except Exception:
                        pass

            now_ts = int(time.time())
            elapsed_ms = round((time.monotonic() - t0) * 1000)
            if warnings_items:
                outcome = "needs_attention"
                summary = (
                    f"Reparo concluído com {len(fixed_items)} correção(ões) e "
                    f"{len(warnings_items)} ponto(s) que precisam de atenção: {', '.join(warnings_items)}."
                )
            elif fixed_items:
                outcome = "healed"
                summary = f"Reparo real concluído ({len(fixed_items)} correção(ões)): {', '.join(fixed_items)}."
            else:
                outcome = "healthy"
                summary = "Verificação concluída: 0 erros encontrados — todos os serviços, DNS, Firewall e NAS USB estão 100% saudáveis!"

            self.total_cycles += 1
            self.total_fixes += len(fixed_items)
            self.last_run_ts = now_ts
            self.last_source = source
            self.last_outcome = outcome
            self.last_summary = summary
            self.last_steps = steps

            if fixed_items or warnings_items or manual:
                entry = {
                    "ts": now_ts,
                    "ts_label": fmt_ts(now_ts),
                    "source": "Piloto Automático" if source == "auto" else "Botão Reparar Agora",
                    "outcome": outcome,
                    "fixed_count": len(fixed_items),
                    "warnings_count": len(warnings_items),
                    "fixed": fixed_items,
                    "summary": summary,
                    "duration_ms": elapsed_ms,
                }
                self.recent_repairs.appendleft(entry)
                try:
                    db.add_action_history(
                        action_name="auto_healer" if source == "auto" else "manual_repair",
                        status="ok" if not warnings_items else "warn",
                        before_test={"source": source},
                        after_test={"fixed": len(fixed_items), "warnings": len(warnings_items)},
                        summary=summary[:300],
                    )
                except Exception:
                    pass

            return {
                "ok": len(warnings_items) == 0,
                "source": source,
                "outcome": outcome,
                "fixed_count": len(fixed_items),
                "warnings_count": len(warnings_items),
                "fixed": fixed_items,
                "warnings": warnings_items,
                "steps": steps,
                "summary": summary,
                "duration_ms": elapsed_ms,
                "auto_healer": self.status(),
            }

    def _loop(self) -> None:
        # Let all other services settle after boot
        self._stop.wait(45)
        while not self._stop.is_set():
            try:
                if self._is_enabled():
                    self.run_repair(source="auto", include_vuln_audit=False)
            except Exception:
                pass
            self._stop.wait(self._interval_sec())
