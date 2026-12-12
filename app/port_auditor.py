"""Safe on-demand LAN TCP port auditor for Pi-Sentinel (private RFC1918 IPs only).

Checks 17 common home/IoT/enterprise ports concurrently using pure Python stdlib
(zero extra dependencies, ~1.5-2.5s per device). Never scans public external IPs.
"""

from __future__ import annotations

import ipaddress
import re
import socket
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Any

COMMON_PORTS: list[tuple[int, str, str, str]] = [
    # (port, service, risk: critical|high|warn|info, note)
    (21, "FTP", "high", "Transfere credenciais e arquivos sem criptografia."),
    (22, "SSH", "info", "Acesso administrativo criptografado; use senha forte ou chave."),
    (23, "Telnet", "critical", "Protocolo legado sem criptografia — desative imediatamente se não for necessário."),
    (53, "DNS", "info", "Servidor DNS local."),
    (80, "HTTP", "warn", "Painel web sem HTTPS; verifique se exige senha forte."),
    (139, "NetBIOS/SMB", "warn", "Compartilhamento de rede Windows legado."),
    (443, "HTTPS", "info", "Serviço web criptografado."),
    (445, "SMB", "warn", "Compartilhamento de arquivos Windows — mantenha restrito à LAN."),
    (554, "RTSP", "warn", "Streaming de câmera IP — confirme que exige autenticação."),
    (1883, "MQTT", "warn", "Broker IoT sem TLS — confirme autenticação na LAN."),
    (3000, "Web / AdGuard", "info", "Painel web auxiliar."),
    (3389, "RDP", "high", "Área de trabalho remota Windows — evite expor fora da LAN e use senha forte."),
    (5000, "UPnP / Painel", "warn", "Serviço UPnP ou painel administrativo local."),
    (5900, "VNC", "high", "Acesso gráfico remoto — confirme criptografia e senha forte."),
    (8000, "HTTP Admin", "info", "Interface web local."),
    (8080, "HTTP Alt / NAS", "warn", "Painel web alternativo ou proxy local."),
    (8443, "HTTPS Alt", "info", "Painel administrativo HTTPS."),
]


def _sanitize_banner(raw: bytes) -> str:
    txt = raw[:96].decode("utf-8", errors="ignore")
    txt = re.sub(r"[\x00-\x1f\x7f]+", " ", txt).strip()
    return txt[:80]


def _probe_port(ip: str, spec: tuple[int, str, str, str], timeout: float = 0.7) -> dict[str, Any] | None:
    port, service, risk, note = spec
    t0 = time.monotonic()
    try:
        with socket.create_connection((ip, port), timeout=timeout) as sock:
            ms = round((time.monotonic() - t0) * 1000, 1)
            banner = ""
            try:
                sock.settimeout(0.35)
                if port in (21, 22, 23, 554, 5900):
                    banner = _sanitize_banner(sock.recv(96))
            except Exception:
                pass
            return {
                "port": port,
                "service": service,
                "risk": risk,
                "note": note,
                "latency_ms": ms,
                "banner": banner,
            }
    except Exception:
        return None


def audit_lan_host(ip: str) -> dict[str, Any]:
    """Audit common TCP ports on a single private LAN IP address."""
    try:
        addr = ipaddress.ip_address((ip or "").strip())
    except ValueError:
        return {"ok": False, "error": f"Endereço IP inválido: {ip}"}
    if not addr.is_private or addr.is_loopback or addr.is_multicast:
        return {"ok": False, "error": "Auditoria restrita apenas a dispositivos da rede local privada (LAN)."}

    t0 = time.monotonic()
    open_ports: list[dict[str, Any]] = []
    with ThreadPoolExecutor(max_workers=12) as pool:
        futs = [pool.submit(_probe_port, str(addr), spec) for spec in COMMON_PORTS]
        for fut in as_completed(futs):
            res = fut.result()
            if res:
                open_ports.append(res)

    open_ports.sort(key=lambda x: x["port"])
    elapsed_ms = round((time.monotonic() - t0) * 1000)

    risks = {p["risk"] for p in open_ports}
    if "critical" in risks:
        exposure = "critico"
        summary = "Porta crítica sem criptografia detectada (ex.: Telnet)."
    elif "high" in risks:
        exposure = "alto"
        summary = "Serviço administrativo sensível exposto na LAN (FTP/RDP/VNC)."
    elif "warn" in risks:
        exposure = "atencao"
        summary = f"{len(open_ports)} porta(s) aberta(s); revise serviços HTTP/SMB/IoT."
    elif open_ports:
        exposure = "baixo"
        summary = f"{len(open_ports)} porta(s) padrão/criptografada(s) aberta(s)."
    else:
        exposure = "baixo"
        summary = "Nenhuma porta TCP comum aberta detectada."

    return {
        "ok": True,
        "ip": str(addr),
        "checked_ports": len(COMMON_PORTS),
        "open_count": len(open_ports),
        "open_ports": open_ports,
        "exposure": exposure,
        "summary": summary,
        "duration_ms": elapsed_ms,
        "ts": int(time.time()),
    }
