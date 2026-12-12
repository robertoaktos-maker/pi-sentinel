"""3-layer WAN vs DNS connectivity & latency monitor for Pi-Sentinel.

Separates:
1) Local Gateway reachability (router 192.168.0.1)
2) External Internet / ISP WAN reachability by raw IP (1.1.1.1:443 & 8.8.8.8:53 — independent of local DNS!)
3) Local Pi DNS resolution (192.168.0.100:53)
"""

from __future__ import annotations

import socket
import subprocess
import threading
import time
from datetime import datetime
from typing import Any, Callable

from . import db
from .diagnostics import fmt_ts, get_host_ip, probe_dns_detailed


def _detect_gateway() -> str:
    try:
        out = subprocess.run(["ip", "route", "show", "default"], capture_output=True, text=True, timeout=3, check=False).stdout
        for tok_i, tok in enumerate(out.split()):
            if tok == "via" and tok_i + 1 < len(out.split()):
                return out.split()[tok_i + 1]
    except Exception:
        pass
    return "192.168.0.1"


def _tcp_probe(host: str, port: int, timeout: float = 2.5) -> tuple[bool, float | None, str]:
    t0 = time.monotonic()
    try:
        with socket.create_connection((host, port), timeout=timeout):
            ms = round((time.monotonic() - t0) * 1000, 1)
            return True, ms, f"TCP/{port} OK ({ms} ms)"
    except Exception as exc:
        return False, None, str(exc)


def _ping_probe(host: str, timeout: int = 2) -> tuple[bool, float | None]:
    t0 = time.monotonic()
    try:
        proc = subprocess.run(
            ["ping", "-c", "1", "-W", str(timeout), host],
            capture_output=True, text=True, timeout=timeout + 2, check=False,
        )
        if proc.returncode == 0:
            ms = round((time.monotonic() - t0) * 1000, 1)
            for part in proc.stdout.split():
                if part.startswith("time="):
                    try:
                        ms = round(float(part.split("=")[1]), 1)
                    except ValueError:
                        pass
            return True, ms
    except Exception:
        pass
    return False, None


class WanDnsMonitor:
    """Continuously distinguishes ISP/WAN outages from local AdGuard DNS failures."""

    def __init__(self, on_alert: Callable[[dict[str, Any]], None] | None = None) -> None:
        self.on_alert = on_alert
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self.latest: dict[str, Any] = {}
        self._prev_diagnosis_code: str | None = None
        self._outage_since: float | None = None

    def start(self) -> None:
        if self._thread and self._thread.is_alive():
            return
        self._stop.clear()
        self._thread = threading.Thread(target=self._loop, name="wan-dns-monitor", daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()

    def check_once(self) -> dict[str, Any]:
        now = int(time.time())
        gw = _detect_gateway()
        pi_ip = get_host_ip()

        gw_ok, gw_ms = _ping_probe(gw, timeout=2)
        wan_ok, wan_ms, wan_detail = _tcp_probe("1.1.1.1", 443, timeout=2.5)
        if not wan_ok:
            # Second independent external IP check before declaring WAN outage
            wan2_ok, wan2_ms, wan2_detail = _tcp_probe("8.8.8.8", 53, timeout=2.5)
            if wan2_ok:
                wan_ok, wan_ms, wan_detail = True, wan2_ms, f"8.8.8.8 {wan2_detail}"
            else:
                wan_detail = f"1.1.1.1: {wan_detail} | 8.8.8.8: {wan2_detail}"

        dns_probe = probe_dns_detailed(pi_ip, 53, "google.com", timeout=2.5, tested_from=f"Pi ({pi_ip})")
        dns_ok = bool(dns_probe.get("ok"))
        dns_ms = dns_probe.get("latency_ms")

        if not gw_ok:
            code = "lan_gateway_down"
            label = f"Roteador local ({gw}) inacessível"
            severity = "critical"
        elif not wan_ok:
            code = "wan_isp_down"
            label = "Queda da internet (operadora / link WAN sem resposta)"
            severity = "critical"
        elif not dns_ok:
            code = "dns_local_down"
            label = f"Internet (WAN) ativa ({wan_ms} ms), mas DNS local (AdGuard) falhando"
            severity = "critical"
        else:
            code = "all_ok"
            label = f"Internet (WAN) e DNS operacionais"
            severity = "ok"

        sample = {
            "ts": now,
            "gateway": gw,
            "gateway_ok": gw_ok,
            "gateway_ms": gw_ms,
            "wan_ok": wan_ok,
            "wan_ms": wan_ms,
            "wan_detail": wan_detail,
            "dns_ok": dns_ok,
            "dns_ms": dns_ms,
            "dns_status": dns_probe.get("status_label", ""),
            "code": code,
            "label": label,
            "severity": severity,
        }
        self.latest = sample
        db.add_wan_sample(
            ts=now,
            gw_ok=gw_ok,
            gw_ms=gw_ms,
            wan_ok=wan_ok,
            wan_ms=wan_ms,
            dns_ok=dns_ok,
            dns_ms=dns_ms,
            code=code,
        )

        # Record real WAN/Gateway outage transitions into timeline
        prev = self._prev_diagnosis_code
        if prev is not None and prev != code:
            hhmm = datetime.now().strftime("%Hh%M")
            if code in ("wan_isp_down", "lan_gateway_down"):
                self._outage_since = time.time()
                title = (
                    f"Queda da internet (operadora) às {hhmm}"
                    if code == "wan_isp_down"
                    else f"Roteador local inacessível às {hhmm}"
                )
                db.add_timeline_event(
                    kind="service_down",
                    severity="critical",
                    title=title,
                    question="Indisponibilidade externa de link (não indica falha do AdGuard nem invasão).",
                    evidence={
                        "gateway": f"{gw} ({'OK' if gw_ok else 'FALHA'})",
                        "wan_externo": wan_detail,
                        "dns_local": dns_probe.get("status_label", ""),
                        "horario": fmt_ts(now),
                    },
                    entity_type="service",
                    entity_id="wan_internet",
                    status="open",
                    source_id=f"wan_down_{code}",
                    dedupe_seconds=60,
                    sensor="wan_monitor",
                    category="disponibilidade",
                    confidence="confirmado",
                    impact="Acesso à internet externa indisponível para a rede.",
                    situation="em_analise",
                )
            elif prev in ("wan_isp_down", "lan_gateway_down") and code == "all_ok":
                downtime = int(time.time() - (self._outage_since or time.time()))
                self._outage_since = None
                db.add_timeline_event(
                    kind="service_up",
                    severity="ok",
                    title=f"Internet (WAN) restabelecida às {hhmm}",
                    question=f"Conectividade externa voltou após ~{downtime}s (WAN {wan_ms} ms, DNS {dns_ms} ms).",
                    evidence={
                        "tempo_fora_seg": downtime,
                        "wan_ms": wan_ms,
                        "dns_ms": dns_ms,
                        "horario": fmt_ts(now),
                    },
                    entity_type="service",
                    entity_id="wan_internet",
                    status="resolved",
                    source_id="wan_recovered",
                    dedupe_seconds=30,
                    sensor="wan_monitor",
                    category="disponibilidade",
                    confidence="confirmado",
                    impact="Conectividade WAN normalizada.",
                    situation="resolvido",
                )
                db.resolve_timeline_by_entity("service", "wan_internet", "resolved")

        self._prev_diagnosis_code = code
        return sample

    def _loop(self) -> None:
        time.sleep(4)
        while not self._stop.is_set():
            try:
                self.check_once()
            except Exception:
                pass
            self._stop.wait(60)


def compute_wan_sla(hours: int = 24) -> dict[str, Any]:
    """Aggregate WAN & DNS uptime SLA, latency stats, outages, and chart buckets for 24h or 7d."""
    hours = 168 if hours >= 72 else 24
    now = int(time.time())
    since = now - hours * 3600
    samples = db.list_wan_samples_since(since)

    total = len(samples)
    if total == 0:
        return {
            "hours": hours,
            "total_samples": 0,
            "wan_uptime_pct": None,
            "dns_uptime_pct": None,
            "avg_wan_ms": None,
            "p95_wan_ms": None,
            "avg_dns_ms": None,
            "outage_count": 0,
            "outages": [],
            "series": [],
        }

    wan_ok_cnt = sum(1 for r in samples if int(r.get("wan_ok") or 0) == 1)
    dns_ok_cnt = sum(1 for r in samples if int(r.get("dns_ok") or 0) == 1)
    wan_ms_vals = sorted(float(r["wan_ms"]) for r in samples if r.get("wan_ms") is not None)
    dns_ms_vals = sorted(float(r["dns_ms"]) for r in samples if r.get("dns_ms") is not None)

    avg_wan = round(sum(wan_ms_vals) / len(wan_ms_vals), 1) if wan_ms_vals else None
    p95_wan = round(wan_ms_vals[min(len(wan_ms_vals) - 1, int(len(wan_ms_vals) * 0.95))], 1) if wan_ms_vals else None
    avg_dns = round(sum(dns_ms_vals) / len(dns_ms_vals), 1) if dns_ms_vals else None

    # Extract outage intervals
    outages: list[dict[str, Any]] = []
    cur_start: int | None = None
    cur_code: str = ""
    for r in samples:
        is_down = int(r.get("wan_ok") or 0) == 0 or int(r.get("dns_ok") or 0) == 0
        if is_down and cur_start is None:
            cur_start = int(r["ts"])
            cur_code = str(r.get("code") or "outage")
        elif not is_down and cur_start is not None:
            outages.append({
                "start_ts": cur_start,
                "end_ts": int(r["ts"]),
                "duration_min": max(1, round((int(r["ts"]) - cur_start) / 60)),
                "code": cur_code,
            })
            cur_start = None
    if cur_start is not None:
        outages.append({
            "start_ts": cur_start,
            "end_ts": now,
            "duration_min": max(1, round((now - cur_start) / 60)),
            "code": cur_code,
            "ongoing": True,
        })

    # Bucket samples cleanly into at most 72 points for crisp SVG rendering
    max_pts = 72
    step = max(1, (total + max_pts - 1) // max_pts)
    series: list[dict[str, Any]] = []
    for i in range(0, total, step):
        chunk = samples[i : i + step]
        c_wan = [float(x["wan_ms"]) for x in chunk if x.get("wan_ms") is not None]
        c_dns = [float(x["dns_ms"]) for x in chunk if x.get("dns_ms") is not None]
        any_wan_down = any(int(x.get("wan_ok") or 0) == 0 for x in chunk)
        any_dns_down = any(int(x.get("dns_ok") or 0) == 0 for x in chunk)
        series.append({
            "ts": int(chunk[-1]["ts"]),
            "wan_ms": round(sum(c_wan) / len(c_wan), 1) if c_wan else None,
            "dns_ms": round(sum(c_dns) / len(c_dns), 1) if c_dns else None,
            "wan_ok": not any_wan_down,
            "dns_ok": not any_dns_down,
        })

    return {
        "hours": hours,
        "total_samples": total,
        "wan_uptime_pct": round((wan_ok_cnt / total) * 100, 2),
        "dns_uptime_pct": round((dns_ok_cnt / total) * 100, 2),
        "avg_wan_ms": avg_wan,
        "p95_wan_ms": p95_wan,
        "avg_dns_ms": avg_dns,
        "outage_count": len(outages),
        "outages": list(reversed(outages[-10:])),
        "series": series,
    }
