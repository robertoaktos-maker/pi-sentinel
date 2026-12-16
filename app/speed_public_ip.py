"""Lightweight Internet Speedtest (Cloudflare edge, pure Python) & Public IP/ISP Monitor."""

from __future__ import annotations

import json
import socket
import threading
import time
import urllib.request
import uuid
from datetime import datetime
from typing import Any, Callable

from . import db
from .config import load_settings, save_settings
from .diagnostics import fmt_ts

CF_DOWN_URL = "https://speed.cloudflare.com/__down?bytes=10000000"
CF_UP_URL = "https://speed.cloudflare.com/__up"
UA_HEADERS = {"User-Agent": "Pi-Sentinel/7.0"}


def fetch_public_ip_info() -> dict[str, Any]:
    """Retrieve external public IPv4 + ISP/location cleanly without external dependencies."""
    try:
        req = urllib.request.Request("https://ipinfo.io/json", headers=UA_HEADERS)
        with urllib.request.urlopen(req, timeout=5) as resp:
            data = json.loads(resp.read().decode("utf-8", errors="replace"))
            ip = str(data.get("ip") or "").strip()
            if ip:
                return {
                    "ok": True,
                    "ip": ip,
                    "isp": str(data.get("org") or "").strip(),
                    "city": str(data.get("city") or "").strip(),
                    "region": str(data.get("region") or "").strip(),
                    "country": str(data.get("country") or "").strip(),
                    "ts": int(time.time()),
                }
    except Exception:
        pass

    try:
        req = urllib.request.Request("https://api.ipify.org?format=json", headers=UA_HEADERS)
        with urllib.request.urlopen(req, timeout=5) as resp:
            data = json.loads(resp.read().decode("utf-8", errors="replace"))
            ip = str(data.get("ip") or "").strip()
            if ip:
                return {"ok": True, "ip": ip, "isp": "", "city": "", "region": "", "country": "", "ts": int(time.time())}
    except Exception as exc:
        return {"ok": False, "ip": "", "isp": "", "error": str(exc)[:120], "ts": int(time.time())}

    return {"ok": False, "ip": "", "isp": "", "error": "Sem resposta externa", "ts": int(time.time())}


def _measure_ping_ms() -> float | None:
    samples: list[float] = []
    for _ in range(3):
        t0 = time.monotonic()
        try:
            with socket.create_connection(("1.1.1.1", 443), timeout=2.5):
                samples.append((time.monotonic() - t0) * 1000.0)
        except Exception:
            pass
    if not samples:
        return None
    return round(sum(samples) / len(samples), 1)


def _measure_download_mbps() -> float:
    req = urllib.request.Request(CF_DOWN_URL, headers=UA_HEADERS)
    total = 0
    t0 = time.monotonic()
    with urllib.request.urlopen(req, timeout=14) as resp:
        while True:
            chunk = resp.read(65536)
            if not chunk:
                break
            total += len(chunk)
            if time.monotonic() - t0 >= 10.0:
                break
    elapsed = max(0.05, time.monotonic() - t0)
    return round((total * 8.0) / elapsed / 1_000_000.0, 1)


def _measure_upload_mbps() -> float:
    size = 3_000_000  # 3 MB payload — fast & safe on Pi 3 RAM
    payload = b"0" * size
    req = urllib.request.Request(
        CF_UP_URL,
        data=payload,
        headers={**UA_HEADERS, "Content-Type": "application/octet-stream"},
        method="POST",
    )
    t0 = time.monotonic()
    with urllib.request.urlopen(req, timeout=16) as resp:
        resp.read(128)
    elapsed = max(0.05, time.monotonic() - t0)
    return round((size * 8.0) / elapsed / 1_000_000.0, 1)


class InternetQualityManager:
    """Manages on-demand/scheduled speedtests and continuous public IP change monitoring."""

    SCHEDULE_SLOTS = ("08:30", "20:30")

    def __init__(
        self,
        on_alert: Callable[[dict[str, Any]], None] | None = None,
        get_watchdog_probe: Callable[[], dict[str, Any] | None] | None = None,
    ) -> None:
        self.on_alert = on_alert
        self.get_watchdog_probe = get_watchdog_probe
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self._speed_lock = threading.Lock()
        self.speedtest_running: bool = False
        self.public_ip_info: dict[str, Any] = {}
        self._last_ip_check: float = 0.0
        self._last_slot_done: str = ""
        # Remote Gigabit speedtest delegation (PC Watchdog)
        self._remote_lock = threading.Lock()
        self._remote_job_id: str | None = None
        self._remote_claimed: bool = False
        self._remote_claimed_ev = threading.Event()
        self._remote_done_ev = threading.Event()
        self._remote_result: dict[str, Any] | None = None

    def claim_remote_job(self, host: str = "") -> str | None:
        with self._remote_lock:
            if self._remote_job_id and not self._remote_claimed:
                self._remote_claimed = True
                self._remote_claimed_ev.set()
                return self._remote_job_id
            return None

    def submit_remote_result(self, payload: dict[str, Any]) -> bool:
        with self._remote_lock:
            if not self._remote_job_id or payload.get("job_id") != self._remote_job_id:
                return False
            self._remote_result = dict(payload)
            self._remote_done_ev.set()
            return True

    def _try_remote_gigabit_speedtest(self) -> dict[str, Any] | None:
        if not self.get_watchdog_probe:
            return None
        probe = self.get_watchdog_probe() or {}
        ts = int(probe.get("ts") or 0)
        if not ts or (time.time() - ts) > 65:
            return None
        job_id = uuid.uuid4().hex[:12]
        with self._remote_lock:
            self._remote_job_id = job_id
            self._remote_claimed = False
            self._remote_claimed_ev.clear()
            self._remote_done_ev.clear()
            self._remote_result = None
        try:
            if not self._remote_claimed_ev.wait(timeout=4.5):
                return None
            if not self._remote_done_ev.wait(timeout=28.0):
                return None
            with self._remote_lock:
                res = self._remote_result
            if res and res.get("ok") and res.get("download_mbps") is not None:
                return res
            return None
        finally:
            with self._remote_lock:
                self._remote_job_id = None
                self._remote_claimed = False

    def start(self) -> None:
        if self._thread and self._thread.is_alive():
            return
        self._stop.clear()
        self._thread = threading.Thread(target=self._loop, name="internet-quality-mgr", daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()

    def _emit(self, alert: dict[str, Any] | None) -> None:
        if alert and self.on_alert:
            try:
                self.on_alert(alert)
            except Exception:
                pass

    def check_public_ip(self) -> dict[str, Any]:
        info = fetch_public_ip_info()
        self._last_ip_check = time.time()
        if not info.get("ok"):
            return self.public_ip_info or info

        self.public_ip_info = info
        new_ip = info["ip"]
        new_isp = info.get("isp", "")
        s = load_settings()
        prev_ip = (s.get("last_public_ip") or "").strip()

        if not prev_ip:
            save_settings({"last_public_ip": new_ip, "last_public_isp": new_isp})
        elif prev_ip != new_ip:
            save_settings({"last_public_ip": new_ip, "last_public_isp": new_isp})
            now = int(time.time())
            hhmm = datetime.now().strftime("%Hh%M")
            title = f"IP público da operadora mudou às {hhmm}: {new_ip}"
            ev = db.add_timeline_event(
                kind="wan_ip_change",
                severity="medium",
                title=title,
                question=f"Endereço externo alterado de {prev_ip} para {new_ip} ({new_isp or 'operadora'}). Pode indicar reconexão do modem ou troca de rota.",
                evidence={
                    "ip_anterior": prev_ip,
                    "ip_novo": new_ip,
                    "provedor": new_isp or "Desconhecido",
                    "local": f"{info.get('city', '')} {info.get('region', '')}".strip(),
                    "horario": fmt_ts(now),
                },
                entity_type="wan_ip",
                entity_id=new_ip,
                status="resolved",
                source_id=f"wan_ip_{new_ip}",
                dedupe_seconds=300,
                sensor="public_ip_monitor",
                category="disponibilidade",
                confidence="confirmado",
                impact="Novo endereço público atribuído pela operadora (serviços via Tailscale continuam normais).",
                situation="resolvido",
            )
            alert = db.add_alert(
                category="WAN",
                severity="high",
                title=title,
                details=f"Anterior: {prev_ip} → Novo: {new_ip} | Provedor: {new_isp or '—'}",
                source_id=f"wan_ip_{new_ip}",
                dedupe_seconds=300,
            )
            if alert:
                alert.update({
                    "event_category": "disponibilidade",
                    "confidence": "confirmado",
                    "impact": "Troca de IP externo na conexão da operadora.",
                    "situation": "resolvido",
                    "next_action": "Apenas informativo — confira se o modem reiniciou recentemente.",
                    "last_verification": f"IP externo consultado às {fmt_ts(now)}.",
                    "timeline_event_id": ev["id"] if ev else None,
                })
                self._emit(alert)
        elif new_isp and new_isp != s.get("last_public_isp"):
            save_settings({"last_public_isp": new_isp})
        return info

    def run_speedtest(self) -> dict[str, Any]:
        if not self._speed_lock.acquire(blocking=False):
            return {"ok": False, "error": "Já existe um teste de velocidade em andamento."}
        self.speedtest_running = True
        try:
            pub = self.public_ip_info.get("ip") or self.check_public_ip().get("ip", "")
            remote = self._try_remote_gigabit_speedtest()
            is_gigabit = False
            if remote:
                ping_ms = remote.get("ping_ms")
                dl = round(float(remote["download_mbps"]), 1)
                ul = round(float(remote["upload_mbps"]), 1) if remote.get("upload_mbps") is not None else None
                srv_label = str(remote.get("server") or "Cloudflare Edge (PC 1 Gbps)")[:90]
                is_gigabit = True
            else:
                ping_ms = _measure_ping_ms()
                dl = _measure_download_mbps()
                ul = _measure_upload_mbps()
                srv_label = "Cloudflare Edge (Pi 3 Fallback 100M)"

            row = db.add_speed_test(
                download_mbps=dl,
                upload_mbps=ul,
                ping_ms=ping_ms,
                server=srv_label,
                public_ip=pub,
                ok=True,
            )

            # Smart low-speed alert: full threshold on Gigabit PC, capped at 40 Mbps on Pi 3 100M fallback
            min_dl_cfg = float(load_settings().get("speedtest_min_dl_mbps") or 0)
            min_dl = min_dl_cfg if is_gigabit else (min(min_dl_cfg, 40.0) if min_dl_cfg > 0 else 0.0)
            if min_dl > 0 and dl < min_dl:
                now = int(time.time())
                hhmm = datetime.now().strftime("%Hh%M")
                severe_drop = dl < min(min_dl, 80.0) if is_gigabit else dl < min(min_dl, 25.0)
                title = f"Velocidade da internet abaixo do esperado: {dl} Mbps"
                ev = db.add_timeline_event(
                    kind="speedtest_low",
                    severity="high" if severe_drop else "medium",
                    title=title,
                    question=f"Download medido às {hhmm} foi {dl} Mbps (Upload {ul} Mbps, Ping {ping_ms} ms) — referência configurada: {min_dl} Mbps.",
                    evidence={
                        "download_mbps": dl,
                        "upload_mbps": ul,
                        "ping_ms": ping_ms,
                        "minimo_mbps": min_dl,
                        "ip_publico": pub,
                    },
                    entity_type="wan_speed",
                    entity_id="speedtest",
                    status="open" if severe_drop else "resolved",
                    source_id=f"speed_low_{datetime.now().strftime('%Y%m%d%H')}",
                    dedupe_seconds=3600,
                    sensor="speedtest_monitor",
                    category="disponibilidade",
                    confidence="confirmado",
                    impact=f"Velocidade de download abaixo da meta ({dl} Mbps < {min_dl} Mbps).",
                    situation="em_analise" if severe_drop else "resolvido",
                )
                if severe_drop:
                    alert = db.add_alert(
                        category="WAN",
                        severity="high",
                        title=title,
                        details=f"Download: {dl} Mbps | Upload: {ul} Mbps | Ping: {ping_ms} ms (mínimo: {min_dl} Mbps).",
                        source_id=f"speed_low_{datetime.now().strftime('%Y%m%d%H')}",
                        dedupe_seconds=3600,
                    )
                    if alert:
                        alert.update({
                            "event_category": "disponibilidade",
                            "confidence": "confirmado",
                            "impact": "Lentidão severa detectada no link da operadora.",
                            "situation": "em_analise",
                            "next_action": "Repita o teste e verifique se há downloads pesados na rede ou instabilidade na operadora.",
                            "last_verification": f"Teste executado às {fmt_ts(now)}.",
                            "timeline_event_id": ev["id"] if ev else None,
                        })
                        self._emit(alert)

            return {"ok": True, "result": row}
        except Exception as exc:
            err = str(exc)[:180]
            db.add_speed_test(None, None, None, server="Cloudflare Edge", ok=False, error=err)
            return {"ok": False, "error": f"Falha no teste de velocidade: {err}"}
        finally:
            self.speedtest_running = False
            self._speed_lock.release()

    def status(self) -> dict[str, Any]:
        tests = db.list_speed_tests(limit=15)
        latest = tests[0] if tests else None
        s = load_settings()
        pub = self.public_ip_info or {
            "ip": s.get("last_public_ip", ""),
            "isp": s.get("last_public_isp", ""),
            "city": "",
            "region": "",
        }
        return {
            "running": self.speedtest_running,
            "latest": latest,
            "history": tests,
            "public_ip": pub,
            "note": "Usa PC Watchdog (1 Gbps) quando ligado; fallback automático para Pi 3 (100 Mbps).",
        }

    def _loop(self) -> None:
        time.sleep(10)
        while not self._stop.is_set():
            try:
                now = time.time()
                if now - self._last_ip_check >= 1800:
                    self.check_public_ip()

                s = load_settings()
                if s.get("speedtest_auto_enabled", True):
                    dt = datetime.now()
                    slot = dt.strftime("%H:%M")
                    day_slot = dt.strftime("%Y-%m-%d ") + slot
                    if slot in self.SCHEDULE_SLOTS and self._last_slot_done != day_slot:
                        self._last_slot_done = day_slot
                        self.run_speedtest()
            except Exception:
                pass
            self._stop.wait(30)
