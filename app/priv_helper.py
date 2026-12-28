"""Least-privilege local helper daemon for Pi-Sentinel SOC (pure Python stdlib, <8 MB RAM).

Allows running the FastAPI web server as an unprivileged user (`pisentinel`) while
delegating strictly allowlisted root operations (UFW, whitelisted systemd restarts,
iptables quarantine checks) over a root:pisentinel 0660 Unix domain socket.

Security guarantees:
- Strict action allowlist (no arbitrary commands ever accepted).
- Strict regex validation for IPs, MACs, ports, and systemd service names.
- All subprocess calls use argument arrays with `shell=False` and short timeouts.
"""

from __future__ import annotations

import ipaddress
import json
import os
import re
import socket
import subprocess
import sys
from pathlib import Path
from typing import Any

DEFAULT_SOCK_PATH = os.environ.get("PI_SENTINEL_PRIV_SOCK", "/run/pi-sentinel/priv.sock")

ALLOWED_SYSTEMD_SERVICES = frozenset({
    "AdGuardHome",
    "AdGuardHome.service",
    "smbd",
    "nmbd",
    "filebrowser",
    "fail2ban",
})

MAC_RE = re.compile(r"^([0-9a-f]{2}:){5}[0-9a-f]{2}$")
PROTECTED_TCP_PORTS = "22,139,445,3000,8000,8080"
PROTECTED_UDP_PORTS = "137,138"


def _validate_private_ipv4(ip: str) -> str:
    cleaned = (ip or "").strip()
    addr = ipaddress.IPv4Address(cleaned)
    if not addr.is_private or addr.is_loopback or addr.is_multicast:
        raise ValueError(f"IP fora da LAN privada RFC1918: {cleaned}")
    return str(addr)


def _validate_mac(mac: str) -> str:
    cleaned = (mac or "").strip().lower()
    if not MAC_RE.match(cleaned):
        raise ValueError(f"Endereço MAC inválido: {mac}")
    return cleaned


def _validate_service_name(service: str) -> str:
    cleaned = (service or "").strip()
    if cleaned not in ALLOWED_SYSTEMD_SERVICES:
        raise ValueError(f"Serviço não permitido na allowlist: {cleaned}")
    return cleaned


def build_allowlisted_command(action: str, params: dict[str, Any] | None = None) -> list[str]:
    """Validate action + params and return an exact argv list (never shell strings)."""
    act = (action or "").strip().lower()
    p = params if isinstance(params, dict) else {}

    if act == "systemctl_restart":
        svc = _validate_service_name(str(p.get("service") or ""))
        return ["systemctl", "restart", svc]

    if act == "systemctl_is_active":
        svc = _validate_service_name(str(p.get("service") or ""))
        return ["systemctl", "is-active", svc]

    if act == "ufw_deny_pi_services":
        ip = _validate_private_ipv4(str(p.get("ip") or ""))
        proto = str(p.get("proto") or "tcp").strip().lower()
        if proto not in ("tcp", "udp"):
            raise ValueError("Protocolo deve ser tcp ou udp.")
        ports = PROTECTED_TCP_PORTS if proto == "tcp" else PROTECTED_UDP_PORTS
        return ["ufw", "insert", "1", "deny", "from", ip, "to", "any", "port", ports, "proto", proto]

    if act == "ufw_delete_deny_pi_services":
        ip = _validate_private_ipv4(str(p.get("ip") or ""))
        proto = str(p.get("proto") or "tcp").strip().lower()
        if proto not in ("tcp", "udp"):
            raise ValueError("Protocolo deve ser tcp ou udp.")
        ports = PROTECTED_TCP_PORTS if proto == "tcp" else PROTECTED_UDP_PORTS
        return ["ufw", "delete", "deny", "from", ip, "to", "any", "port", ports, "proto", proto]

    if act == "ip_neigh_flush_ip":
        ip = _validate_private_ipv4(str(p.get("ip") or ""))
        return ["ip", "neigh", "del", ip]

    if act == "validate_quarantine_target":
        ip = _validate_private_ipv4(str(p.get("ip") or ""))
        mac = _validate_mac(str(p.get("mac") or ""))
        return ["ip", "-4", "neigh", "show", ip]  # read-only verification; mac validated above

    raise ValueError(f"Ação não permitida na allowlist: {act}")


def execute_allowlisted_action(action: str, params: dict[str, Any] | None = None, timeout: int = 12) -> dict[str, Any]:
    """Validate and execute an allowlisted privileged action without invoking a shell."""
    try:
        argv = build_allowlisted_command(action, params)
    except ValueError as exc:
        return {"ok": False, "error": str(exc), "returncode": -1}

    try:
        proc = subprocess.run(
            argv,
            capture_output=True,
            text=True,
            timeout=max(1, min(30, int(timeout))),
            check=False,
            shell=False,
        )
        return {
            "ok": proc.returncode == 0,
            "returncode": proc.returncode,
            "stdout": (proc.stdout or "")[:2000],
            "stderr": (proc.stderr or "")[:2000],
        }
    except Exception as exc:
        return {"ok": False, "error": str(exc), "returncode": -1}


def is_priv_helper_available(sock_path: str = DEFAULT_SOCK_PATH) -> bool:
    return hasattr(socket, "AF_UNIX") and Path(sock_path).exists()


def priv_call(
    action: str,
    params: dict[str, Any] | None = None,
    *,
    sock_path: str = DEFAULT_SOCK_PATH,
    timeout: float = 15.0,
) -> dict[str, Any]:
    """Client call from unprivileged web process to the local privileged helper."""
    if not hasattr(socket, "AF_UNIX"):
        return {"ok": False, "error": "AF_UNIX indisponível neste sistema operacional."}
    payload = json.dumps({"action": action, "params": params or {}}, ensure_ascii=False).encode("utf-8") + b"\n"
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as cli:
        cli.settimeout(timeout)
        cli.connect(sock_path)
        cli.sendall(payload)
        chunks: list[bytes] = []
        while True:
            data = cli.recv(4096)
            if not data:
                break
            chunks.append(data)
            if b"\n" in data:
                break
    raw = b"".join(chunks).decode("utf-8", errors="replace").strip()
    return json.loads(raw) if raw else {"ok": False, "error": "Resposta vazia do helper."}


def serve_forever(sock_path: str = DEFAULT_SOCK_PATH) -> None:
    if not hasattr(socket, "AF_UNIX"):
        raise RuntimeError("app.priv_helper requer Linux/Unix (AF_UNIX).")
    sp = Path(sock_path)
    sp.parent.mkdir(parents=True, exist_ok=True)
    if sp.exists():
        sp.unlink()

    srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    srv.bind(str(sp))
    os.chmod(str(sp), 0o660)
    srv.listen(16)
    try:
        while True:
            conn, _ = srv.accept()
            with conn:
                conn.settimeout(5.0)
                raw = conn.recv(8192).decode("utf-8", errors="replace").strip()
                try:
                    req = json.loads(raw)
                    res = execute_allowlisted_action(str(req.get("action") or ""), req.get("params"))
                except Exception as exc:
                    res = {"ok": False, "error": f"Payload inválido: {exc}", "returncode": -1}
                conn.sendall((json.dumps(res, ensure_ascii=False) + "\n").encode("utf-8"))
    finally:
        srv.close()
        if sp.exists():
            sp.unlink()


if __name__ == "__main__":
    if os.geteuid() != 0 if hasattr(os, "geteuid") else False:
        print("app.priv_helper deve ser iniciado via systemd como root.", file=sys.stderr)
        sys.exit(1)
    serve_forever()
