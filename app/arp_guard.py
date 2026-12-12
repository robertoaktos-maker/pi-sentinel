"""Active LAN MITM / ARP Spoofing & Gateway MAC Change Guard for Pi-Sentinel.

Reads kernel ARP table (/proc/net/arp) and default gateway route every 15 seconds
(~0.1% CPU, zero extra dependencies). Detects:
1) Unexpected change of the router/gateway MAC address (classic ARP MITM).
2) Rapid IP-to-MAC hijacking / gateway MAC impersonation across LAN hosts.
"""

from __future__ import annotations

import re
import subprocess
import threading
import time
from datetime import datetime
from pathlib import Path
from typing import Any, Callable

from . import db
from .config import load_settings, save_settings
from .diagnostics import fmt_ts

MAC_RE = re.compile(r"^([0-9a-f]{2}:){5}[0-9a-f]{2}$")
ZERO_MAC = "00:00:00:00:00:00"


def detect_default_gateway() -> str:
    try:
        out = subprocess.run(
            ["ip", "route", "show", "default"],
            capture_output=True,
            text=True,
            timeout=3,
            check=False,
        ).stdout
        toks = out.split()
        for idx, tok in enumerate(toks):
            if tok == "via" and idx + 1 < len(toks):
                return toks[idx + 1]
    except Exception:
        pass
    return "192.168.0.1"


def read_arp_table() -> dict[str, str]:
    """Return active IPv4 -> lowercase MAC mappings from /proc/net/arp + ip neigh."""
    table: dict[str, str] = {}
    proc_arp = Path("/proc/net/arp")
    if proc_arp.exists():
        try:
            for line in proc_arp.read_text(encoding="utf-8", errors="ignore").splitlines()[1:]:
                parts = line.split()
                if len(parts) >= 4:
                    ip = parts[0].strip()
                    flags = parts[2].strip()
                    mac = parts[3].strip().lower()
                    if flags != "0x0" and MAC_RE.match(mac) and mac != ZERO_MAC:
                        table[ip] = mac
        except Exception:
            pass
    try:
        out = subprocess.run(
            ["ip", "-4", "neigh", "show"],
            capture_output=True,
            text=True,
            timeout=3,
            check=False,
        ).stdout
        for line in out.splitlines():
            toks = line.split()
            if "lladdr" in toks and not any(st in toks for st in ("FAILED", "INCOMPLETE")):
                idx = toks.index("lladdr")
                if idx + 1 < len(toks):
                    ip = toks[0]
                    mac = toks[idx + 1].lower()
                    if MAC_RE.match(mac) and mac != ZERO_MAC:
                        table[ip] = mac
    except Exception:
        pass
    return table


class ArpSpoofGuard:
    """Monitors gateway MAC integrity and ARP table spoofing on the local Ethernet segment."""

    def __init__(self, on_alert: Callable[[dict[str, Any]], None] | None = None) -> None:
        self.on_alert = on_alert
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self.gateway_ip: str = "192.168.0.1"
        self.current_gateway_mac: str = ""
        self.last_check_ts: int = 0
        self.gateway_ok: bool = True
        self._ip_mac_history: dict[str, tuple[str, int]] = {}
        self.recent_anomalies: list[dict[str, Any]] = []

    def start(self) -> None:
        if self._thread and self._thread.is_alive():
            return
        self._stop.clear()
        self._thread = threading.Thread(target=self._loop, name="arp-spoof-guard", daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()

    def _emit(self, alert: dict[str, Any] | None) -> None:
        if alert and self.on_alert:
            try:
                self.on_alert(alert)
            except Exception:
                pass

    def approve_current_gateway(self) -> dict[str, Any]:
        """Accept the currently observed gateway MAC as the new legitimate baseline."""
        self.check_once()
        if not self.current_gateway_mac:
            return {"ok": False, "error": "MAC do roteador ainda não observado na tabela ARP."}
        save_settings({"arp_gateway_mac": self.current_gateway_mac})
        self.gateway_ok = True
        db.resolve_timeline_by_entity("arp_gateway", self.gateway_ip, "resolved")
        return {
            "ok": True,
            "gateway_ip": self.gateway_ip,
            "baseline_mac": self.current_gateway_mac,
            "message": f"MAC {self.current_gateway_mac} aprovado como roteador legítimo ({self.gateway_ip}).",
        }

    def status(self) -> dict[str, Any]:
        s = load_settings()
        baseline = (s.get("arp_gateway_mac") or "").strip().lower()
        enabled = bool(s.get("arp_guard_enabled", True))
        since_24h = int(time.time()) - 86400
        anoms_24h = [a for a in self.recent_anomalies if a.get("ts", 0) >= since_24h]
        if not enabled:
            lbl = "Desativado"
        elif not self.gateway_ok:
            lbl = "Alerta: MAC do gateway divergente"
        elif baseline:
            lbl = "Íntegro"
        else:
            lbl = "Aguardando baseline do roteador"
        return {
            "enabled": enabled,
            "gateway_ip": self.gateway_ip,
            "baseline_mac": baseline,
            "current_gateway_mac": self.current_gateway_mac,
            "gateway_ok": self.gateway_ok,
            "status_label": lbl,
            "anomalies_24h": len(anoms_24h),
            "recent_anomalies": anoms_24h[:10],
            "last_check_ts": self.last_check_ts,
        }

    def check_once(self) -> dict[str, Any]:
        s = load_settings()
        if not s.get("arp_guard_enabled", True):
            return self.status()

        now = int(time.time())
        hhmm = datetime.now().strftime("%Hh%M")
        self.gateway_ip = detect_default_gateway()
        arp = read_arp_table()
        self.last_check_ts = now

        gw_mac = arp.get(self.gateway_ip, "")
        if gw_mac:
            self.current_gateway_mac = gw_mac
            baseline = (s.get("arp_gateway_mac") or "").strip().lower()
            if not baseline:
                save_settings({"arp_gateway_mac": gw_mac})
                self.gateway_ok = True
            elif gw_mac != baseline:
                self.gateway_ok = False
                suspect_dev = db.get_lan_device(gw_mac) or {}
                suspect_label = (
                    suspect_dev.get("notes")
                    or suspect_dev.get("vendor")
                    or suspect_dev.get("hostname")
                    or "Desconhecido"
                )
                anom = {
                    "ts": now,
                    "type": "gateway_mac_changed",
                    "ip": self.gateway_ip,
                    "expected_mac": baseline,
                    "observed_mac": gw_mac,
                    "suspect": suspect_label,
                }
                self.recent_anomalies = ([anom] + self.recent_anomalies)[:30]
                title = f"Possível ARP Spoofing — MAC do roteador mudou ({self.gateway_ip})"
                ev = db.add_timeline_event(
                    kind="arp_spoof",
                    severity="critical",
                    title=title,
                    question=(
                        f"O gateway {self.gateway_ip} respondeu com o MAC {gw_mac} às {hhmm}, "
                        f"diferente do baseline {baseline}. Confirme se você trocou o roteador; caso contrário, há risco de MITM."
                    ),
                    evidence={
                        "gateway_ip": self.gateway_ip,
                        "mac_esperado": baseline,
                        "mac_observado": gw_mac,
                        "dispositivo_associado": suspect_label,
                        "horario": fmt_ts(now),
                    },
                    entity_type="arp_gateway",
                    entity_id=self.gateway_ip,
                    status="open",
                    source_id=f"arp_gw_{gw_mac}",
                    dedupe_seconds=600,
                    sensor="arp_spoof_guard",
                    category="seguranca",
                    confidence="confirmado",
                    impact="Tráfego da rede local pode estar sendo interceptado (MITM) ou o roteador foi substituído.",
                    situation="em_analise",
                )
                alert = db.add_alert(
                    category="LAN",
                    severity="critical",
                    title=title,
                    details=(
                        f"Gateway {self.gateway_ip} mudou de {baseline} para {gw_mac} ({suspect_label}) às {fmt_ts(now)}."
                    ),
                    source_id=f"arp_gw_{gw_mac}",
                    dedupe_seconds=600,
                )
                if alert:
                    alert.update({
                        "event_category": "seguranca",
                        "confidence": "confirmado",
                        "impact": "Possível interceptação de tráfego (MITM) na LAN.",
                        "situation": "em_analise",
                        "next_action": "Verifique se trocou o roteador. Se não trocou, desconecte o dispositivo com o MAC observado imediatamente.",
                        "last_verification": f"Tabela ARP do kernel verificada às {fmt_ts(now)}.",
                        "timeline_event_id": ev["id"] if ev else None,
                    })
                    self._emit(alert)
            else:
                self.gateway_ok = True

        # Check 2: Duplicate MAC claiming gateway IP + another host IP (strong MITM indicator)
        if gw_mac:
            co_claimed = [ip for ip, m in arp.items() if m == gw_mac and ip != self.gateway_ip]
            # Only flag if the MAC differs from the known legitimate baseline OR claims >=2 other active host IPs
            baseline = (load_settings().get("arp_gateway_mac") or "").strip().lower()
            if co_claimed and baseline and gw_mac != baseline:
                title = f"Conflito ARP crítico — MAC {gw_mac} assumiu o gateway e {co_claimed[0]}"
                ev = db.add_timeline_event(
                    kind="arp_spoof",
                    severity="critical",
                    title=title,
                    question=f"O mesmo MAC ({gw_mac}) respondeu pelo gateway ({self.gateway_ip}) e por {', '.join(co_claimed[:3])}.",
                    evidence={
                        "mac": gw_mac,
                        "ips_reivindicados": ", ".join([self.gateway_ip] + co_claimed[:4]),
                        "horario": fmt_ts(now),
                    },
                    entity_type="arp_conflict",
                    entity_id=gw_mac,
                    status="open",
                    source_id=f"arp_dup_{gw_mac}",
                    dedupe_seconds=900,
                    sensor="arp_spoof_guard",
                    category="seguranca",
                    confidence="confirmado",
                    impact="Risco direto de ataque Man-in-the-Middle na rede local.",
                    situation="em_analise",
                )
                alert = db.add_alert(
                    category="LAN",
                    severity="critical",
                    title=title,
                    details=f"MAC {gw_mac} associado simultaneamente a {self.gateway_ip} e {', '.join(co_claimed[:3])}.",
                    source_id=f"arp_dup_{gw_mac}",
                    dedupe_seconds=900,
                )
                if alert:
                    alert.update({
                        "event_category": "seguranca",
                        "confidence": "confirmado",
                        "impact": "Risco direto de ataque Man-in-the-Middle na rede local.",
                        "situation": "em_analise",
                        "next_action": "Identifique e isole o dispositivo dono desse MAC no roteador.",
                        "last_verification": f"Conflito confirmado na tabela ARP às {fmt_ts(now)}.",
                        "timeline_event_id": ev["id"] if ev else None,
                    })
                    self._emit(alert)

        # Check 3: Rapid IP->MAC flip on a LAN host within 3 minutes (IP spoofing / conflict)
        for ip, mac in arp.items():
            if ip == self.gateway_ip:
                continue
            prev = self._ip_mac_history.get(ip)
            if prev:
                prev_mac, prev_ts = prev
                if prev_mac != mac and (now - prev_ts) <= 180:
                    # Only raise if both MACs are real and different
                    anom = {
                        "ts": now,
                        "type": "ip_mac_flip",
                        "ip": ip,
                        "expected_mac": prev_mac,
                        "observed_mac": mac,
                    }
                    self.recent_anomalies = ([anom] + self.recent_anomalies)[:30]
                    title = f"Conflito de IP / troca súbita de MAC em {ip}"
                    db.add_timeline_event(
                        kind="arp_spoof",
                        severity="high",
                        title=title,
                        question=f"O endereço {ip} trocou de MAC ({prev_mac} → {mac}) em menos de 3 minutos às {hhmm}.",
                        evidence={
                            "ip": ip,
                            "mac_anterior": prev_mac,
                            "mac_atual": mac,
                            "intervalo_seg": now - prev_ts,
                            "horario": fmt_ts(now),
                        },
                        entity_type="arp_conflict",
                        entity_id=ip,
                        status="open",
                        source_id=f"arp_flip_{ip}_{mac}",
                        dedupe_seconds=1800,
                        sensor="arp_spoof_guard",
                        category="seguranca",
                        confidence="suspeito",
                        impact=f"Possível conflito de IP ou falsificação ARP afetando {ip}.",
                        situation="em_analise",
                    )
            self._ip_mac_history[ip] = (mac, now)

        return self.status()

    def _loop(self) -> None:
        time.sleep(5)
        while not self._stop.is_set():
            try:
                self.check_once()
            except Exception:
                pass
            self._stop.wait(15)
