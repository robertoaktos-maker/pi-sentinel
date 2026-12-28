"""Lightweight internal LAN Honeypot for Pi-Sentinel (pure Python, <5 MB RAM).

Listens on decoy ports (2222 fake SSH, 2323 fake Telnet, 8088 fake HTTP admin).
Never executes any received payload; records sanitized connection evidence, resolves
source MAC from LAN inventory/ARP, and emits confirmed security alerts.
"""

from __future__ import annotations

import re
import socket
import subprocess
import threading
import time
from datetime import datetime
from typing import Any, Callable

from . import db
from .config import load_settings
from .diagnostics import fmt_ts

DECOY_PORTS: dict[int, dict[str, Any]] = {
    2222: {
        "service": "SSH (isca)",
        "banner": b"SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.1\r\n",
    },
    2323: {
        "service": "Telnet (isca)",
        "banner": b"\r\nRouterOS Login: ",
    },
    8088: {
        "service": "HTTP Admin (isca)",
        "banner": None,
        "http_response": (
            b"HTTP/1.1 401 Unauthorized\r\n"
            b"WWW-Authenticate: Basic realm=\"Admin\"\r\n"
            b"Content-Type: text/plain\r\n"
            b"Content-Length: 13\r\n"
            b"Connection: close\r\n\r\n"
            b"Unauthorized\n"
        ),
    },
}


def _sanitize_payload(raw: bytes) -> str:
    if not raw:
        return "(sem payload)"
    txt = raw[:160].decode("utf-8", errors="replace")
    txt = re.sub(r"[\x00-\x08\x0b-\x1f\x7f]+", " ", txt).strip()
    return txt[:140] or "(bytes binários)"


def _lookup_mac(ip: str) -> tuple[str, str]:
    for dev in db.list_lan_devices():
        if dev.get("ip") == ip:
            return dev.get("mac", ""), dev.get("vendor", "") or dev.get("notes", "")
    try:
        out = subprocess.run(["ip", "neigh", "show", ip], capture_output=True, text=True, timeout=2, check=False).stdout
        parts = out.split()
        if "lladdr" in parts:
            idx = parts.index("lladdr")
            if idx + 1 < len(parts):
                return parts[idx + 1].lower(), ""
    except Exception:
        pass
    return "", ""


class LanHoneypot:
    """Pure-Python multi-port decoy listener for detecting lateral movement / port scans."""

    def __init__(
        self,
        on_alert: Callable[[dict[str, Any]], None] | None = None,
        on_hit: Callable[[dict[str, Any]], None] | None = None,
    ) -> None:
        self.on_alert = on_alert
        self.on_hit = on_hit
        self._stop = threading.Event()
        self._sockets: list[socket.socket] = []
        self._threads: list[threading.Thread] = []
        self._rate_limit: dict[str, float] = {}
        self.active_ports: list[int] = []
        self.enabled: bool = True

    def start(self) -> None:
        s = load_settings()
        self.enabled = bool(s.get("honeypot_enabled", True))
        if not self.enabled:
            self.active_ports = []
            return
        if self._threads:
            return
        self._stop.clear()
        self.active_ports = []
        for port, spec in DECOY_PORTS.items():
            try:
                srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                srv.bind(("0.0.0.0", port))
                srv.listen(8)
                srv.settimeout(1.0)
                self._sockets.append(srv)
                self.active_ports.append(port)
                t = threading.Thread(
                    target=self._accept_loop,
                    args=(srv, port, spec),
                    name=f"honeypot-{port}",
                    daemon=True,
                )
                t.start()
                self._threads.append(t)
            except OSError:
                continue

    def stop(self) -> None:
        self._stop.set()
        for srv in self._sockets:
            try:
                srv.close()
            except OSError:
                pass
        self._sockets = []
        self._threads = []
        self.active_ports = []

    def restart_from_settings(self) -> None:
        self.stop()
        self.start()

    def status(self) -> dict[str, Any]:
        return {
            "enabled": self.enabled,
            "active_ports": sorted(self.active_ports),
            "services": {str(p): DECOY_PORTS[p]["service"] for p in sorted(self.active_ports)},
            "hits_24h": db.count_honeypot_hits(since_ts=int(time.time()) - 86400),
        }

    def _accept_loop(self, srv: socket.socket, port: int, spec: dict[str, Any]) -> None:
        while not self._stop.is_set():
            try:
                conn, addr = srv.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            threading.Thread(
                target=self._handle_client,
                args=(conn, addr[0], port, spec),
                daemon=True,
            ).start()

    def _handle_client(self, conn: socket.socket, src_ip: str, port: int, spec: dict[str, Any]) -> None:
        payload_txt = "(sem payload)"
        try:
            conn.settimeout(2.5)
            if spec.get("banner"):
                conn.sendall(spec["banner"])
            try:
                data = conn.recv(512)
                if data:
                    payload_txt = _sanitize_payload(data)
            except socket.timeout:
                pass
            if spec.get("http_response"):
                try:
                    conn.sendall(spec["http_response"])
                except OSError:
                    pass
        except OSError:
            pass
        finally:
            try:
                conn.close()
            except OSError:
                pass

        self.record_hit(src_ip, port, spec["service"], payload_txt)

    def record_hit(self, src_ip: str, port: int, service_name: str, payload_txt: str) -> dict[str, Any]:
        now = time.time()
        key = f"{src_ip}:{port}"
        mac, vendor = _lookup_mac(src_ip)
        hit = db.add_honeypot_hit(src_ip, mac, vendor, port, service_name, payload_txt)

        # Dedupe timeline/Telegram alert per (IP, port) every 5 min (bounded memory on Pi 3B)
        if len(self._rate_limit) > 256:
            self._rate_limit = {k: ts for k, ts in self._rate_limit.items() if now - ts < 300}
            if len(self._rate_limit) > 512:
                for old_k in sorted(self._rate_limit, key=self._rate_limit.get)[: len(self._rate_limit) - 512]:
                    self._rate_limit.pop(old_k, None)
        if now - self._rate_limit.get(key, 0.0) < 300:
            return hit
        self._rate_limit[key] = now

        is_local_test = src_ip in ("127.0.0.1", "::1")
        hhmm = datetime.now().strftime("%Hh%M")
        title = (
            f"Teste do Honeypot na porta {port} ({service_name})"
            if is_local_test
            else f"Conexão em porta isca ({service_name} :{port}) de {src_ip}"
        )
        sev = "info" if is_local_test else "critical"
        conf = "confirmado"
        impact = (
            "Teste controlado local do Honeypot."
            if is_local_test
            else f"O IP {src_ip} tentou conectar à porta isca {port} ({service_name}) no Pi, indicando varredura ou tentativa de acesso não autorizado na LAN."
        )
        question = (
            "Teste de validação concluído com sucesso."
            if is_local_test
            else f"Verifique o aparelho {src_ip} (MAC {mac or 'não mapeado'}) imediatamente. Nenhum serviço legítimo usa a porta {port}."
        )
        ev = {
            "ip_origem": src_ip,
            "mac": mac or "Não encontrado no ARP",
            "fabricante": vendor or "Desconhecido",
            "porta_isca": port,
            "servico_isca": service_name,
            "payload_sanitizado": payload_txt,
            "horario": fmt_ts(now),
        }
        db.add_timeline_event(
            kind="honeypot_hit",
            severity=sev,
            title=title,
            question=question,
            evidence=ev,
            entity_type="lan_device" if mac else "honeypot",
            entity_id=mac or src_ip,
            status="resolved" if is_local_test else "open",
            source_id=f"hp_{src_ip}_{port}",
            dedupe_seconds=300,
            sensor="lan_honeypot",
            category="seguranca",
            confidence=conf,
            impact=impact,
            situation="resolvido" if is_local_test else "em_analise",
        )
        if not is_local_test:
            alert = db.add_alert(
                category="SECURITY",
                severity="critical",
                title=title,
                details=f"Origem: {src_ip} (MAC: {mac or '?'})\nPorta: {port} ({service_name})\nPayload: {payload_txt}",
                source_id=f"alert_hp_{src_ip}_{port}",
                dedupe_seconds=300,
            )
            if alert:
                alert.update({
                    "event_category": "seguranca",
                    "confidence": "confirmado",
                    "impact": impact,
                    "situation": "em_analise",
                    "next_action": question,
                    "last_verification": f"Conexão TCP capturada pelo Honeypot às {fmt_ts(now)} na porta {port}.",
                })
                if self.on_alert:
                    try:
                        self.on_alert(alert)
                    except Exception:
                        pass
        if not is_local_test and self.on_hit:
            try:
                self.on_hit(hit)
            except Exception:
                pass
        return hit
