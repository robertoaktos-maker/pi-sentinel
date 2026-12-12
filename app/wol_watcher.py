"""Wake-on-LAN sender & Critical Device always-online watchdog for Pi-Sentinel."""

from __future__ import annotations

import re
import socket
import subprocess
import threading
import time
from datetime import datetime
from typing import Any, Callable

from . import db
from .diagnostics import fmt_ts

MAC_RE = re.compile(r"^([0-9a-fA-F]{2}[:-]){5}[0-9a-fA-F]{2}$")


def normalize_mac(mac: str) -> str:
    raw = mac.strip().lower().replace("-", ":")
    if not MAC_RE.match(raw):
        raise ValueError(f"MAC inválido: {mac}")
    return raw


def send_wol_packet(mac: str, broadcast: str = "192.168.0.255", port: int = 9) -> dict[str, Any]:
    """Send a standard Wake-on-LAN UDP magic packet (6x 0xFF + 16x MAC)."""
    norm = normalize_mac(mac)
    mac_bytes = bytes.fromhex(norm.replace(":", ""))
    packet = b"\xff" * 6 + mac_bytes * 16

    targets = []
    for addr in (broadcast, "255.255.255.255"):
        if addr and addr not in targets:
            targets.append(addr)

    sent_to: list[str] = []
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
        for addr in targets:
            try:
                sock.sendto(packet, (addr, port))
                sent_to.append(f"{addr}:{port}")
            except OSError:
                continue

    if not sent_to:
        return {"ok": False, "mac": norm, "error": "Falha ao enviar broadcast UDP Wake-on-LAN."}

    return {
        "ok": True,
        "mac": norm,
        "targets": sent_to,
        "ts": int(time.time()),
        "message": f"Pacote Wake-on-LAN enviado para {norm} ({', '.join(sent_to)}).",
    }


def _probe_host_reachable(ip: str) -> bool:
    """Check host reachability via ICMP ping, falling back to ARP neighbor REACHABLE state."""
    if not ip:
        return False
    try:
        proc = subprocess.run(
            ["ping", "-c", "1", "-W", "2", ip],
            capture_output=True,
            text=True,
            timeout=4,
            check=False,
        )
        if proc.returncode == 0:
            return True
    except Exception:
        pass

    # Some Windows hosts drop ICMP ping; check kernel ARP table after arping/probe
    try:
        subprocess.run(
            ["arping", "-c", "1", "-w", "2", ip],
            capture_output=True,
            text=True,
            timeout=4,
            check=False,
        )
        neigh = subprocess.run(
            ["ip", "neigh", "show", ip],
            capture_output=True,
            text=True,
            timeout=3,
            check=False,
        ).stdout
        if any(st in neigh for st in ("REACHABLE", "DELAY")):
            return True
    except Exception:
        pass
    return False


class CriticalDeviceWatcher:
    """Monitors user-selected 'always-online' devices and alerts after 3 consecutive misses."""

    MISS_THRESHOLD = 3

    def __init__(self, on_alert: Callable[[dict[str, Any]], None] | None = None) -> None:
        self.on_alert = on_alert
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self._misses: dict[str, int] = {}
        self._offline: set[str] = set()
        self.last_status: dict[str, dict[str, Any]] = {}

    def start(self) -> None:
        if self._thread and self._thread.is_alive():
            return
        self._stop.clear()
        self._thread = threading.Thread(target=self._loop, name="critical-dev-watcher", daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()

    def _emit(self, alert: dict[str, Any] | None) -> None:
        if alert and self.on_alert:
            try:
                self.on_alert(alert)
            except Exception:
                pass

    def check_once(self) -> list[dict[str, Any]]:
        watched = db.list_watched_lan_devices()
        active_macs = {d["mac"] for d in watched}
        # Clean removed watches
        for stale in list(self._misses.keys()):
            if stale not in active_macs:
                self._misses.pop(stale, None)
                self._offline.discard(stale)
                self.last_status.pop(stale, None)

        now = int(time.time())
        hhmm = datetime.now().strftime("%Hh%M")
        results: list[dict[str, Any]] = []

        quarantined_macs = {
            (q.get("mac") or "").strip().lower()
            for q in db.list_quarantined_devices(active_only=True)
        }
        for dev in watched:
            mac = dev["mac"]
            if (mac or "").strip().lower() in quarantined_macs:
                continue
            ip = dev.get("ip") or ""
            label = dev.get("notes") or dev.get("hostname") or dev.get("vendor") or ip or mac
            ok = _probe_host_reachable(ip)

            if ok:
                was_offline = mac in self._offline
                self._misses[mac] = 0
                self._offline.discard(mac)
                if was_offline:
                    title = f"Aparelho crítico voltou online: {label}"
                    db.add_timeline_event(
                        kind="device_online",
                        severity="ok",
                        title=title,
                        question=f"{label} ({ip}) voltou a responder às {hhmm}.",
                        evidence={"nome": label, "ip": ip, "mac": mac, "horario": fmt_ts(now)},
                        entity_type="critical_device",
                        entity_id=mac,
                        status="resolved",
                        source_id=f"crit_up_{mac}",
                        dedupe_seconds=60,
                        sensor="critical_device_watcher",
                        category="disponibilidade",
                        confidence="confirmado",
                        impact=f"Conectividade de {label} normalizada.",
                        situation="resolvido",
                    )
                    db.resolve_timeline_by_entity("critical_device", mac, "resolved")
                    self._emit({
                        "severity": "high",
                        "title": title,
                        "details": f"IP: {ip} | MAC: {mac} | Horário: {fmt_ts(now)}",
                        "source_id": f"crit_up_{mac}",
                        "event_category": "disponibilidade",
                        "confidence": "confirmado",
                        "impact": f"Conectividade de {label} normalizada.",
                        "situation": "resolvido",
                        "next_action": "Nenhuma ação necessária.",
                        "last_verification": f"Respondendo na LAN às {fmt_ts(now)}.",
                    })
            else:
                self._misses[mac] = self._misses.get(mac, 0) + 1
                if self._misses[mac] >= self.MISS_THRESHOLD and mac not in self._offline:
                    self._offline.add(mac)
                    title = f"Aparelho crítico offline: {label}"
                    ev = db.add_timeline_event(
                        kind="device_offline",
                        severity="high",
                        title=title,
                        question=f"{label} ({ip}) não respondeu a {self.MISS_THRESHOLD} verificações seguidas até {hhmm}.",
                        evidence={
                            "nome": label,
                            "ip": ip,
                            "mac": mac,
                            "falhas_consecutivas": self._misses[mac],
                            "horario": fmt_ts(now),
                        },
                        entity_type="critical_device",
                        entity_id=mac,
                        status="open",
                        source_id=f"crit_down_{mac}",
                        dedupe_seconds=900,
                        sensor="critical_device_watcher",
                        category="disponibilidade",
                        confidence="confirmado",
                        impact=f"Dispositivo monitorado ({label}) indisponível na rede local.",
                        situation="em_analise",
                    )
                    alert = db.add_alert(
                        category="LAN",
                        severity="high",
                        title=title,
                        details=f"IP: {ip} | MAC: {mac} | Sem resposta há ~{self.MISS_THRESHOLD} min.",
                        source_id=f"crit_down_{mac}",
                        dedupe_seconds=900,
                    )
                    if alert:
                        alert.update({
                            "event_category": "disponibilidade",
                            "confidence": "confirmado",
                            "impact": f"Dispositivo monitorado ({label}) indisponível na rede local.",
                            "situation": "em_analise",
                            "next_action": "Verifique energia, cabo de rede ou Wi-Fi do dispositivo (ou envie Wake-on-LAN se for um PC).",
                            "last_verification": f"Sem resposta após {self.MISS_THRESHOLD} testes às {fmt_ts(now)}.",
                            "timeline_event_id": ev["id"] if ev else None,
                        })
                        self._emit(alert)

            entry = {
                "mac": mac,
                "ip": ip,
                "label": label,
                "online": ok,
                "misses": self._misses.get(mac, 0),
                "checked_at": now,
            }
            self.last_status[mac] = entry
            results.append(entry)
        return results

    def _loop(self) -> None:
        time.sleep(15)
        while not self._stop.is_set():
            try:
                self.check_once()
            except Exception:
                pass
            self._stop.wait(60)
