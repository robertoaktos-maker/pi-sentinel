"""Tailscale VPN status & login URL helper for secure remote 4G access."""

from __future__ import annotations

import json
import re
import shutil
import subprocess
from typing import Any


def get_tailscale_status() -> dict[str, Any]:
    """Inspect Tailscale installation, daemon state, Tailnet IP, and auth URL if pending."""
    if not shutil.which("tailscale"):
        return {
            "installed": False,
            "running": False,
            "connected": False,
            "backend_state": "NotInstalled",
            "ip": "",
            "dns_name": "",
            "auth_url": "",
        }

    try:
        proc = subprocess.run(
            ["tailscale", "status", "--json"],
            capture_output=True, text=True, timeout=5, check=False,
        )
        if proc.returncode != 0 and not proc.stdout.strip():
            return {
                "installed": True,
                "running": False,
                "connected": False,
                "backend_state": "Stopped",
                "ip": "",
                "dns_name": "",
                "auth_url": "",
                "error": proc.stderr.strip(),
            }
        data = json.loads(proc.stdout)
        backend = data.get("BackendState") or "Unknown"
        self_node = data.get("Self") or {}
        ips = self_node.get("TailscaleIPs") or []
        ipv4 = next((ip for ip in ips if "." in ip), ips[0] if ips else "")
        dns_name = (self_node.get("DNSName") or "").rstrip(".")
        auth_url = data.get("AuthURL") or ""
        return {
            "installed": True,
            "running": backend not in ("Stopped", "NoState"),
            "connected": backend == "Running" and bool(ipv4),
            "backend_state": backend,
            "ip": ipv4,
            "dns_name": dns_name,
            "auth_url": auth_url,
            "peers_count": len(data.get("Peer") or {}),
        }
    except Exception as exc:
        return {
            "installed": True,
            "running": False,
            "connected": False,
            "backend_state": "Error",
            "ip": "",
            "dns_name": "",
            "auth_url": "",
            "error": str(exc),
        }


def start_tailscale_login() -> dict[str, Any]:
    """Trigger `tailscale up` non-blocking to obtain the official Tailscale auth URL."""
    if not shutil.which("tailscale"):
        return {"ok": False, "error": "Tailscale não está instalado no Pi."}
    st = get_tailscale_status()
    if st.get("connected"):
        return {"ok": True, "already_connected": True, **st}
    if st.get("auth_url"):
        return {"ok": True, **st}

    # Spawn tailscale up briefly to let tailscaled generate AuthURL
    try:
        proc = subprocess.Popen(
            ["tailscale", "up", "--reset"],
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
        )
        try:
            out, _ = proc.communicate(timeout=6)
        except subprocess.TimeoutExpired:
            proc.kill()
            out, _ = proc.communicate()
        m = re.search(r"https://login\.tailscale\.com/\S+", out or "")
        st2 = get_tailscale_status()
        if m and not st2.get("auth_url"):
            st2["auth_url"] = m.group(0)
        return {"ok": True, **st2}
    except Exception as exc:
        return {"ok": False, "error": str(exc)}
