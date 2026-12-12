"""Internal service & USB hotplug health monitor writing structured availability events."""

from __future__ import annotations

import subprocess
import threading
import time
import urllib.error
import urllib.request
from datetime import datetime
from typing import Any, Callable

from . import db
from .diagnostics import fmt_ts, get_host_ip, probe_dns_detailed
from .usb_manager import list_usb_mounts


def _hhmm() -> str:
    return datetime.now().strftime("%Hh%M")


def _probe_http(url: str, timeout: float = 3.0) -> tuple[bool, str]:
    try:
        req = urllib.request.Request(url, method="GET")
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return True, f"HTTP {resp.status}"
    except urllib.error.HTTPError as exc:
        if exc.code in (401, 403):
            return True, f"HTTP {exc.code} (autenticado)"
        return False, f"HTTP {exc.code}"
    except Exception as exc:
        return False, str(exc)


def _probe_systemd(unit: str) -> tuple[bool, str]:
    try:
        proc = subprocess.run(
            ["systemctl", "is-active", unit],
            capture_output=True,
            text=True,
            timeout=4,
            check=False,
        )
        st = (proc.stdout or proc.stderr or "").strip()
        return st == "active", f"systemd={st or 'unknown'}"
    except Exception as exc:
        return False, str(exc)


class ServiceHealthMonitor:
    """Tracks core services and USB mount/unmount transitions into timeline_events."""

    def __init__(
        self,
        get_wids_status: Callable[[], dict[str, Any]],
        get_lan_probe: Callable[[], dict[str, Any] | None] | None = None,
        on_alert: Callable[[dict[str, Any]], None] | None = None,
    ) -> None:
        self.get_wids_status = get_wids_status
        self.get_lan_probe = get_lan_probe
        self.on_alert = on_alert
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self._prev_states: dict[str, bool] = {}
        self._down_since: dict[str, float] = {}
        self._prev_usb: set[str] | None = None
        self.latest_checks: dict[str, dict[str, Any]] = {}

    def start(self) -> None:
        if self._thread and self._thread.is_alive():
            return
        self._stop.clear()
        self._thread = threading.Thread(target=self._loop, name="service-health-mon", daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()

    def check_once(self) -> dict[str, dict[str, Any]]:
        now = int(time.time())
        pi_ip = get_host_ip()
        ag_svc_ok, ag_svc_detail = _probe_systemd("AdGuardHome.service")
        dns_probe = probe_dns_detailed(pi_ip, 53, "google.com", tested_from=f"Pi ({pi_ip})")
        dns_ok = bool(dns_probe.get("ok"))
        fb_ok, fb_detail = _probe_http("http://127.0.0.1:8080/")
        smb_ok, smb_detail = _probe_systemd("smbd.service")
        wids = self.get_wids_status() or {}
        wids_ok = wids.get("mode") in ("monitor", "scan_fallback")

        # AdGuard is healthy ONLY when BOTH systemd unit is active AND DNS query succeeds!
        adguard_ok = bool(ag_svc_ok and dns_ok)

        checks = {
            "adguard_dns": {
                "name": "AdGuard DNS",
                "ok": adguard_ok,
                "unit_active": ag_svc_ok,
                "dns_ok": dns_ok,
                "dns_rcode": dns_probe.get("rcode"),
                "detail": f"{ag_svc_detail} | {dns_probe.get('status_label')}",
                "tested_from": dns_probe.get("tested_from"),
                "checked_at": now,
            },
            "wifi_wids": {
                "name": "Radar Wi-Fi (wlan1)",
                "ok": wids_ok,
                "detail": f"modo={wids.get('mode', '?')} ch={wids.get('current_channel', 0)}",
                "checked_at": now,
            },
            "filebrowser": {
                "name": "FileBrowser NAS (:8080)",
                "ok": fb_ok,
                "detail": fb_detail,
                "checked_at": now,
            },
            "samba": {
                "name": "Samba Rede (:445)",
                "ok": smb_ok,
                "detail": smb_detail,
                "checked_at": now,
            },
        }
        self.latest_checks = checks

        lan_probe = self.get_lan_probe() if self.get_lan_probe else None
        lan_fresh_ok = bool(
            lan_probe
            and lan_probe.get("ts")
            and (now - int(lan_probe["ts"])) <= 180
            and lan_probe.get("dns_ok")
        )

        for key, info in checks.items():
            cur_ok = info["ok"]
            prev_ok = self._prev_states.get(key)
            if prev_ok is None:
                self._prev_states[key] = cur_ok
                if not cur_ok:
                    self._down_since[key] = time.time()
                continue

            if prev_ok and not cur_ok:
                self._down_since[key] = time.time()
                hhmm = _hhmm()
                sev = "critical" if key == "adguard_dns" else "high"
                if key == "adguard_dns" and info.get("unit_active") and not info.get("dns_ok"):
                    title = f"AdGuard ativo com falha de DNS às {hhmm}"
                    question = (
                        f"A unidade AdGuardHome está ativa, mas a consulta DNS no Pi ({pi_ip}) falhou "
                        f"({info['detail']}). Clique em Investigar para checar porta 53 e servidores a montante."
                    )
                else:
                    title = f"Queda de serviço: {info['name']} às {hhmm}"
                    question = (
                        f"O serviço {info['name']} parou de responder (prioridade de disponibilidade, sem indicação automática de invasão). "
                        "Clique em Investigar para coletar logs e diagnóstico."
                    )

                impact = (
                    "Resolução DNS indisponível para aparelhos que utilizam o Pi como DNS."
                    if key == "adguard_dns"
                    else f"Serviço {info['name']} indisponível."
                )
                db.add_timeline_event(
                    kind="service_down",
                    severity=sev,
                    title=title,
                    question=question,
                    evidence={
                        "servico": info["name"],
                        "chave": key,
                        "origem_teste": info.get("tested_from") or f"Pi ({pi_ip})",
                        "diagnostico": info["detail"],
                        "horario": fmt_ts(now),
                    },
                    entity_type="service",
                    entity_id=key,
                    status="open",
                    source_id=f"svc_down_{key}",
                    dedupe_seconds=30,
                    sensor="service_health_monitor",
                    category="disponibilidade",
                    confidence="confirmado",
                    impact=impact,
                    situation="em_analise",
                )
                alert = db.add_alert(
                    category="SYSTEM",
                    severity=sev,
                    title=title,
                    details=f"{question}\nEvidência: {info['detail']}",
                    source_id=f"alert_svc_down_{key}",
                    dedupe_seconds=60,
                )
                if alert:
                    alert.update({
                        "event_category": "disponibilidade",
                        "confidence": "confirmado",
                        "impact": impact,
                        "situation": "em_analise",
                        "next_action": question,
                        "last_verification": f"Testado em {info.get('tested_from') or pi_ip} às {fmt_ts(now)}: {info['detail']}",
                    })
                if alert and self.on_alert:
                    try:
                        self.on_alert(alert)
                    except Exception:
                        pass

            elif not prev_ok and cur_ok:
                downtime = int(time.time() - self._down_since.pop(key, time.time()))
                hhmm = _hhmm()
                if key == "adguard_dns":
                    if lan_fresh_ok:
                        rec_note = (
                            f"DNS voltou após ~{downtime}s. Testado no Pi ({pi_ip}) e pela LAN ({lan_probe.get('host')}) às {fmt_ts(now)}."
                        )
                    else:
                        rec_note = (
                            f"DNS responde no Pi. Acesso pela LAN ainda não verificado "
                            f"(voltou após ~{downtime}s; testado apenas em {pi_ip} às {fmt_ts(now)})."
                        )
                else:
                    rec_note = f"Voltou ao normal após ~{downtime}s (testado no Pi às {fmt_ts(now)})."

                db.add_timeline_event(
                    kind="service_up",
                    severity="ok",
                    title=f"Serviço recuperado: {info['name']} às {hhmm}",
                    question=rec_note,
                    evidence={
                        "servico": info["name"],
                        "tempo_fora_seg": downtime,
                        "origem_teste": (f"Pi ({pi_ip}) + LAN ({lan_probe.get('host')})" if (key == "adguard_dns" and lan_fresh_ok) else f"Pi ({pi_ip})"),
                        "diagnostico": info["detail"],
                        "horario": fmt_ts(now),
                    },
                    entity_type="service",
                    entity_id=key,
                    status="resolved",
                    source_id=f"svc_up_{key}",
                    dedupe_seconds=15,
                    sensor="service_health_monitor",
                    category="disponibilidade",
                    confidence="confirmado",
                    impact="Serviço restabelecido no Pi.",
                    situation="resolvido",
                )
                db.resolve_timeline_by_entity("service", key, "resolved")
                db.acknowledge_alerts_by_source(f"alert_svc_down_{key}")

            self._prev_states[key] = cur_ok

        # Track USB plug / unplug events in timeline
        try:
            mounts = list_usb_mounts()
            cur_usb = {m["name"]: m for m in mounts}
            cur_names = set(cur_usb.keys())
            if self._prev_usb is not None:
                for added in sorted(cur_names - self._prev_usb):
                    m = cur_usb[added]
                    db.add_timeline_event(
                        kind="usb_mount",
                        severity="info",
                        title=f"Unidade USB montada: {added} às {_hhmm()}",
                        question="Disponível via FileBrowser (:8080) e compartilhamento SMB.",
                        evidence={"volume": added, "dispositivo": m["device"], "sistema": m["fstype"], "total_gb": m["total_gb"]},
                        entity_type="usb",
                        entity_id=added,
                        status="resolved",
                        source_id=f"usb_add_{added}",
                        dedupe_seconds=15,
                        sensor="usb_automount",
                        category="inventario",
                        confidence="confirmado",
                        impact="Armazenamento USB disponível na rede local.",
                        situation="resolvido",
                    )
                for removed in sorted(self._prev_usb - cur_names):
                    db.add_timeline_event(
                        kind="usb_unmount",
                        severity="info",
                        title=f"Unidade USB removida: {removed} às {_hhmm()}",
                        question="Volume desmontado de /srv/usb.",
                        evidence={"volume": removed},
                        entity_type="usb",
                        entity_id=removed,
                        status="resolved",
                        source_id=f"usb_rem_{removed}",
                        dedupe_seconds=15,
                        sensor="usb_automount",
                        category="inventario",
                        confidence="confirmado",
                        impact="Armazenamento USB não está mais montado.",
                        situation="resolvido",
                    )
            self._prev_usb = cur_names
        except Exception:
            pass

        return checks

    def _loop(self) -> None:
        time.sleep(3)
        while not self._stop.is_set():
            try:
                self.check_once()
            except Exception:
                pass
            self._stop.wait(20)
