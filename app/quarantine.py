"""Device Quarantine Manager, Captive Warning Portal (port 80) & Deep X-Ray for Pi-Sentinel.

Clean, defensive LAN quarantine:
- Selective UFW rules: blocks sensitive Pi services (SSH, Samba, AdGuard UI, Pi-Sentinel UI, FileBrowser)
  while keeping port 53 (DNS) and port 80 (Quarantine Warning Portal) open for the quarantined IP.
- AdGuard Home per-client DNS rewrite: redirects A queries from the quarantined IP to this Pi
  and blocks AAAA/HTTPS/SVCB records so the browser/OS Captive Portal opens the warning page.
- Lightweight port 80 HTTP Captive Portal serving a custom Pi-Sentinel AI block notice
  (asking the user to contact the network administrator for release).
- Deep X-Ray fingerprinting (TTL/OS, MAC privacy, service banners, AdGuard DNS clues, Honeypot history).
"""

from __future__ import annotations

import html
import ipaddress
import re
import socket
import ssl
import struct
import subprocess
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Callable
from urllib.parse import parse_qs, urlparse

from . import db
from .config import BASE_DIR, load_settings
from .diagnostics import fmt_ts

DEFAULT_QUARANTINE_MSG = (
    "O Pi-Sentinel, meu agente de Inteligência Artificial, identificou este dispositivo "
    "como não autorizado e bloqueou seu acesso à rede. Entre em contato com o administrador da rede "
    "para solicitar a liberação."
)

CAPTIVE_PROBE_PATHS = {
    "/generate_204",
    "/gen_204",
    "/hotspot-detect.html",
    "/library/test/success.html",
    "/connecttest.txt",
    "/ncsi.txt",
    "/redirect",
    "/canonical.html",
    "/success.txt",
    "/check_network_status.txt",
    "/mobile/status.php",
}

CAPTIVE_PROBE_HOSTS = {
    "connectivitycheck.gstatic.com",
    "clients3.google.com",
    "captive.apple.com",
    "www.apple.com",
    "www.msftconnecttest.com",
    "www.msftncsi.com",
    "detectportal.firefox.com",
    "nmcheck.gnome.org",
    "networkcheck.kde.org",
}

PROTECTED_TCP_PORTS = "22,139,445,3000,8000,8080"
PROTECTED_UDP_PORTS = "137,138"

DNS_BRAND_CLUES: list[tuple[str, str]] = [
    ("icloud.com", "Apple (iPhone / iPad / Mac)"),
    ("apple.com", "Apple (iPhone / iPad / Mac)"),
    ("mzstatic.com", "Apple (iPhone / iPad)"),
    ("samsungcloud.com", "Samsung (Galaxy / Smart TV)"),
    ("samsungosp.com", "Samsung"),
    ("samsungapps.com", "Samsung"),
    ("miui.com", "Xiaomi / Redmi / Poco"),
    ("xiaomi.com", "Xiaomi / Redmi"),
    ("motorola.com", "Motorola"),
    ("tuyaus.com", "Tuya Smart (Tomada / Lâmpada / IoT)"),
    ("tuyaeu.com", "Tuya Smart (IoT)"),
    ("tuyacn.com", "Tuya Smart (IoT)"),
    ("amazon.com", "Amazon (Echo / Alexa / Fire TV)"),
    ("amazonalexa.com", "Amazon Alexa"),
    ("a2z.com", "Amazon (Echo / Fire TV)"),
    ("windowsupdate.com", "Microsoft Windows"),
    ("msftconnecttest.com", "Microsoft Windows"),
    ("xboxlive.com", "Xbox / Windows"),
    ("playstation.net", "PlayStation"),
    ("nintendo.net", "Nintendo"),
    ("roku.com", "Roku TV"),
    ("lgtvsdp.com", "LG Smart TV"),
    ("netflix.com", "Streaming / Smart TV / Celular"),
    ("whatsapp.net", "Celular (WhatsApp)"),
    ("gstatic.com", "Android / Google Chrome"),
    ("googleapis.com", "Android / Google"),
]


def _get_local_pi_ip() -> str:
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            s.connect(("8.8.8.8", 80))
            return s.getsockname()[0]
        finally:
            s.close()
    except Exception:
        return "192.168.0.102"


def _get_gateway_ip() -> str:
    try:
        out = subprocess.check_output(["ip", "route", "show", "default"], text=True, timeout=3)
        m = re.search(r"default via (\d+\.\d+\.\d+\.\d+)", out)
        if m:
            return m.group(1)
    except Exception:
        pass
    return "192.168.0.1"


def _is_valid_lan_ipv4(ip: str) -> bool:
    try:
        addr = ipaddress.ip_address((ip or "").strip())
        return (
            addr.version == 4
            and addr.is_private
            and not addr.is_loopback
            and not addr.is_multicast
            and not addr.is_link_local
        )
    except ValueError:
        return False


def _is_locally_administered_mac(mac: str) -> bool:
    try:
        first_octet = int((mac or "").split(":")[0], 16)
        return bool(first_octet & 0x02)
    except Exception:
        return False


def _lookup_ipv6_for_mac(mac: str, ip: str = "") -> list[str]:
    """Find all IPv6 neighbor addresses mapped to a LAN MAC or any active MAC owning that IPv4."""
    macs: set[str] = set()
    if mac:
        macs.add(mac.strip().lower())
    if ip:
        arp_mac = _lookup_mac_from_arp(ip)
        if arp_mac:
            macs.add(arp_mac)
        try:
            for d in db.list_lan_devices():
                if (d.get("ip") or "").strip() == ip.strip() and d.get("mac"):
                    macs.add(d["mac"].strip().lower())
        except Exception:
            pass
    if not macs:
        return []
    found: list[str] = []
    try:
        out = subprocess.check_output(["ip", "-6", "neigh", "show"], text=True, timeout=2)
        for line in out.splitlines():
            parts = line.split()
            if "lladdr" in parts:
                idx = parts.index("lladdr")
                if idx + 1 < len(parts) and parts[idx + 1].lower() in macs:
                    v6 = parts[0].strip()
                    if v6 and v6 not in found:
                        found.append(v6)
    except Exception:
        pass
    return found


def _lookup_mac_from_arp(ip: str) -> str:
    try:
        out = subprocess.check_output(["ip", "neigh", "show", ip], text=True, timeout=2)
        m = re.search(r"lladdr\s+([0-9a-fA-F:]{17})", out)
        if m:
            return m.group(1).lower()
    except Exception:
        pass
    return ""


def _render_authorized_html(client_ip: str, pi_ip: str) -> bytes:
    safe_ip = html.escape(client_ip or "Desconhecido")
    safe_pi = html.escape(pi_ip or _get_local_pi_ip())
    panel_scheme = "https" if (BASE_DIR / "data" / "tls" / "server.crt").exists() else "http"
    page = f"""<!doctype html>
<html lang="pt-BR">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width,initial-scale=1" />
  <title>Acesso Autorizado — Pi-Sentinel IA</title>
  <style>
    * {{ box-sizing: border-box; margin: 0; padding: 0; }}
    body {{
      min-height: 100vh; display: flex; align-items: center; justify-content: center;
      padding: 18px; background: #070b14; color: #f1f5f9;
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
    }}
    .card {{
      width: 100%; max-width: 440px; text-align: center; padding: 26px 22px;
      border-radius: 20px; background: linear-gradient(165deg, #0f1b2e, #0a1222);
      border: 1.5px solid rgba(52, 211, 153, 0.45);
      box-shadow: 0 20px 50px rgba(0,0,0,0.55);
    }}
    .badge {{
      display: inline-block; padding: 4px 12px; border-radius: 999px; font-size: 11px;
      font-weight: 700; letter-spacing: 0.08em; text-transform: uppercase;
      background: rgba(52,211,153,0.15); border: 1px solid rgba(52,211,153,0.5); color: #6ee7b7;
      margin-bottom: 12px;
    }}
    h1 {{ font-size: 21px; margin-bottom: 10px; }}
    p {{ color: #94a3b8; font-size: 14px; line-height: 1.5; margin-bottom: 18px; }}
    .btn {{
      display: inline-block; padding: 10px 18px; border-radius: 10px; text-decoration: none;
      background: #10b981; color: #041310; font-weight: 700; font-size: 14px;
    }}
  </style>
</head>
<body>
  <main class="card">
    <div class="badge">🛡️ Pi-Sentinel • Rede Protegida</div>
    <h1>✅ Dispositivo Autorizado</h1>
    <p>O IP <strong>{safe_ip}</strong> não está em quarentena e tem acesso normal liberado na rede.</p>
    <a class="btn" href="{panel_scheme}://{safe_pi}:8000/">Abrir Painel Pi-Sentinel (:8000)</a>
  </main>
</body>
</html>"""
    return page.encode("utf-8")


def _render_quarantine_html(
    *,
    client_ip: str,
    client_mac: str,
    reason: str,
    blocked_at: str,
    message: str,
    preview: bool = False,
) -> bytes:
    safe_msg = html.escape(message or DEFAULT_QUARANTINE_MSG)
    safe_ip = html.escape(client_ip or "Desconhecido")
    safe_mac = html.escape(client_mac or "Não identificado")
    safe_reason = html.escape(reason or "Dispositivo não autorizado na rede local")
    safe_ts = html.escape(blocked_at or fmt_ts(int(time.time())))
    preview_banner = (
        '<div class="preview-pill">👁️ Modo pré-visualização — seu dispositivo não está bloqueado</div>'
        if preview
        else ""
    )
    page = f"""<!doctype html>
<html lang="pt-BR">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width,initial-scale=1,maximum-scale=1" />
  <meta http-equiv="Cache-Control" content="no-store, no-cache, must-revalidate" />
  <title>Acesso Bloqueado — Pi-Sentinel IA</title>
  <style>
    :root {{
      --bg: #070b14;
      --border: rgba(255, 77, 109, 0.48);
      --accent: #ff4d6d;
      --amber: #ffb703;
      --cyan: #38bdf8;
      --text: #f1f5f9;
      --muted: #94a3b8;
    }}
    * {{ box-sizing: border-box; margin: 0; padding: 0; }}
    body {{
      min-height: 100vh;
      display: flex;
      align-items: center;
      justify-content: center;
      padding: 18px;
      background:
        radial-gradient(circle at 20% 15%, rgba(255,77,109,0.22), transparent 45%),
        radial-gradient(circle at 80% 85%, rgba(56,189,248,0.16), transparent 45%),
        var(--bg);
      color: var(--text);
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
      line-height: 1.5;
    }}
    .card {{
      width: 100%;
      max-width: 470px;
      background: linear-gradient(165deg, rgba(16,25,44,0.98), rgba(10,16,30,0.98));
      border: 1.5px solid var(--border);
      border-radius: 20px;
      padding: 26px 22px 22px;
      box-shadow: 0 24px 60px rgba(0,0,0,0.65), 0 0 36px rgba(255,77,109,0.18);
      text-align: center;
    }}
    .preview-pill {{
      background: rgba(56,189,248,0.16);
      border: 1px solid rgba(56,189,248,0.45);
      color: #7dd3fc;
      border-radius: 999px;
      padding: 6px 12px;
      font-size: 12px;
      font-weight: 600;
      margin-bottom: 14px;
      display: inline-block;
    }}
    .avatar-ring {{
      width: 112px;
      height: 112px;
      margin: 0 auto 14px;
      border-radius: 50%;
      padding: 4px;
      background: linear-gradient(135deg, var(--accent), var(--amber), var(--accent));
      box-shadow: 0 0 28px rgba(255,77,109,0.45);
      animation: pulse 2.2s ease-in-out infinite;
    }}
    @keyframes pulse {{
      0%, 100% {{ transform: scale(1); box-shadow: 0 0 22px rgba(255,77,109,0.4); }}
      50% {{ transform: scale(1.03); box-shadow: 0 0 36px rgba(255,77,109,0.7); }}
    }}
    .avatar-ring img {{
      width: 100%;
      height: 100%;
      border-radius: 50%;
      object-fit: cover;
      display: block;
      background: #0b1220;
    }}
    .badge {{
      display: inline-flex;
      align-items: center;
      gap: 6px;
      background: rgba(255,77,109,0.16);
      border: 1px solid rgba(255,77,109,0.5);
      color: #ff8fa3;
      padding: 4px 12px;
      border-radius: 999px;
      font-size: 11px;
      font-weight: 700;
      letter-spacing: 0.08em;
      text-transform: uppercase;
      margin-bottom: 10px;
    }}
    h1 {{
      font-size: 22px;
      font-weight: 800;
      color: #ffffff;
      margin-bottom: 12px;
    }}
    .msg-box {{
      background: rgba(255,255,255,0.04);
      border: 1px solid rgba(255,255,255,0.1);
      border-left: 4px solid var(--accent);
      border-radius: 12px;
      padding: 14px 15px;
      font-size: 15px;
      color: #e2e8f0;
      text-align: left;
      margin-bottom: 16px;
    }}
    .meta {{
      width: 100%;
      border-collapse: collapse;
      font-size: 12.5px;
      text-align: left;
      background: rgba(5,9,18,0.55);
      border-radius: 10px;
      overflow: hidden;
      margin-bottom: 14px;
    }}
    .meta tr {{ border-bottom: 1px solid rgba(255,255,255,0.06); }}
    .meta tr:last-child {{ border-bottom: none; }}
    .meta th {{
      color: var(--muted);
      font-weight: 600;
      padding: 8px 11px;
      width: 38%;
    }}
    .meta td {{
      color: #f8fafc;
      font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
      padding: 8px 11px;
      word-break: break-all;
    }}
    .footer {{
      font-size: 11.5px;
      color: var(--muted);
    }}
    .footer strong {{ color: var(--cyan); }}
  </style>
</head>
<body>
  <main class="card">
    {preview_banner}
    <div class="avatar-ring">
      <img src="/pi-sentinel-avatar.jpg" alt="Pi-Sentinel IA" />
    </div>
    <div class="badge">🛡️ Pi-Sentinel • Agente de IA</div>
    <h1>Acesso Bloqueado na Rede</h1>
    <div class="msg-box">{safe_msg}</div>
    <table class="meta">
      <tbody>
        <tr><th>Status</th><td style="color:#ff8fa3;font-weight:700;">EM QUARENTENA</td></tr>
        <tr><th>IP detectado</th><td>{safe_ip}</td></tr>
        <tr><th>MAC</th><td>{safe_mac}</td></tr>
        <tr><th>Motivo</th><td style="font-family:inherit;">{safe_reason}</td></tr>
        <tr><th>Registro</th><td>{safe_ts}</td></tr>
      </tbody>
    </table>
    <p class="footer">Protegido por <strong>Pi-Sentinel IA</strong> • Rede Privada Monitorada</p>
  </main>
</body>
</html>
"""
    return page.encode("utf-8")


class QuarantinePortalServer:
    """Lightweight port 80 HTTP Captive Portal for quarantined LAN devices."""

    def __init__(self, manager: "QuarantineManager", port: int = 80) -> None:
        self.manager = manager
        self.port = port
        self._server: ThreadingHTTPServer | None = None
        self._thread: threading.Thread | None = None
        self.running: bool = False
        self.last_error: str = ""
        self._avatar_bytes: bytes = b""
        self._load_avatar()

    def _load_avatar(self) -> None:
        for rel in ("app/static/avatars/avatar-anomaly.jpg", "app/static/agent-avatar.jpg"):
            p = BASE_DIR / rel
            if p.exists():
                try:
                    self._avatar_bytes = p.read_bytes()
                    return
                except Exception:
                    pass

    def start(self) -> None:
        if self._server is not None:
            return
        portal = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
                return

            def do_HEAD(self) -> None:  # noqa: N802
                self._handle(head_only=True)

            def do_GET(self) -> None:  # noqa: N802
                self._handle(head_only=False)

            def _handle(self, head_only: bool = False) -> None:
                parsed = urlparse(self.path or "/")
                path_l = (parsed.path or "/").lower()
                qs = parse_qs(parsed.query or "")
                preview = qs.get("preview", ["0"])[0] in ("1", "true", "yes")
                host_hdr = (self.headers.get("Host") or "").split(":")[0].lower().strip()
                client_ip = self.client_address[0] if self.client_address else ""

                if path_l == "/pi-sentinel-avatar.jpg":
                    data = portal._avatar_bytes
                    self.send_response(200 if data else 404)
                    self.send_header("Content-Type", "image/jpeg")
                    self.send_header("Content-Length", str(len(data)))
                    self.send_header("Cache-Control", "public, max-age=3600")
                    self.end_headers()
                    if not head_only and data:
                        self.wfile.write(data)
                    return

                if path_l == "/health":
                    body = b'{"ok":true,"portal":"pi-sentinel-quarantine"}'
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    if not head_only:
                        self.wfile.write(body)
                    return

                pi_ip = _get_local_pi_ip()
                q_rec_pre = portal.manager.get_active_by_ip(client_ip)
                if not preview and q_rec_pre and (
                    path_l in CAPTIVE_PROBE_PATHS
                    or (host_hdr and host_hdr in CAPTIVE_PROBE_HOSTS and path_l != "/quarentena")
                ):
                    portal.manager.record_portal_hit(client_ip)
                    loc = f"http://{pi_ip}/quarentena"
                    self.send_response(302)
                    self.send_header("Location", loc)
                    self.send_header("Cache-Control", "no-store, no-cache, must-revalidate")
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                    return

                q_rec = portal.manager.get_active_by_ip(client_ip)
                if not q_rec and not preview:
                    body = _render_authorized_html(client_ip=client_ip, pi_ip=pi_ip)
                else:
                    if q_rec and not preview:
                        portal.manager.record_portal_hit(client_ip)
                    s = load_settings()
                    msg = (s.get("quarantine_message") or DEFAULT_QUARANTINE_MSG).strip()
                    mac = (q_rec or {}).get("mac") or _lookup_mac_from_arp(client_ip)
                    reason = (q_rec or {}).get("reason") or "Dispositivo não autorizado na rede privada"
                    blocked_at = fmt_ts(int((q_rec or {}).get("created_at") or time.time()))
                    body = _render_quarantine_html(
                        client_ip=client_ip,
                        client_mac=mac,
                        reason=reason,
                        blocked_at=blocked_at,
                        message=msg,
                        preview=preview,
                    )
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(body)))
                self.send_header("Cache-Control", "no-store, no-cache, must-revalidate, max-age=0")
                self.send_header("Pragma", "no-cache")
                self.end_headers()
                if not head_only:
                    self.wfile.write(body)

        try:
            ThreadingHTTPServer.allow_reuse_address = True
            self._server = ThreadingHTTPServer(("0.0.0.0", self.port), Handler)
            self._thread = threading.Thread(
                target=self._server.serve_forever,
                name="quarantine-portal-80",
                daemon=True,
            )
            self._thread.start()
            self.running = True
            self.last_error = ""
        except Exception as exc:
            self.running = False
            self.last_error = str(exc)

    def stop(self) -> None:
        if self._server:
            try:
                self._server.shutdown()
                self._server.server_close()
            except Exception:
                pass
            self._server = None
        self.running = False



class QuarantineDnsSinkhole:
    """Ultra-lightweight dual-stack UDP DNS sinkhole (port 5354) for quarantined LAN devices.

    Intercepts DNS packets redirected via iptables/ip6tables NAT PREROUTING (matched by MAC + IP):
    - Returns NXDOMAIN for Apple iCloud Private Relay (mask.icloud.com / mask-h2.icloud.com)
    - Returns NOERROR A=<pi_ip> (TTL 5s) for all IPv4 A queries
    - Returns NOERROR empty (0 answers) for AAAA / HTTPS / SVCB queries so clients never fall back
      to router IPv6 DNS (fe80::1) and never receive IPv6/ECH bypass hints.
    """

    def __init__(self, port: int = 5354) -> None:
        self.port = port
        self._sock: socket.socket | None = None
        self._thread: threading.Thread | None = None
        self._stop = threading.Event()
        self.running: bool = False
        self.last_error: str = ""
        self.queries_handled: int = 0

    @staticmethod
    def _parse_qname(data: bytes, offset: int = 12) -> tuple[str, int]:
        labels: list[str] = []
        i = offset
        n = len(data)
        while i < n:
            length = data[i]
            if length == 0:
                return ".".join(labels).lower(), i + 1
            if (length & 0xC0) == 0xC0:
                return ".".join(labels).lower(), i + 2
            i += 1
            if i + length > n:
                break
            labels.append(data[i : i + length].decode("ascii", errors="ignore"))
            i += length
        return ".".join(labels).lower(), min(i, n)

    @classmethod
    def _build_reply(cls, req: bytes, redirect_ip: str) -> bytes | None:
        if len(req) < 12:
            return None
        tid, flags, qdcount = struct.unpack(">HHH", req[:6])
        if qdcount < 1:
            return None
        qname, end_qname = cls._parse_qname(req, 12)
        if end_qname + 4 > len(req):
            return None
        qtype, qclass = struct.unpack(">HH", req[end_qname : end_qname + 4])
        question_section = req[12 : end_qname + 4]
        rd = flags & 0x0100

        # Disable Apple iCloud Private Relay cleanly via NXDOMAIN
        if qname in ("mask.icloud.com", "mask-h2.icloud.com", "mask-api.icloud.com") or qname.endswith(".mask.icloud.com"):
            resp_flags = 0x8180 | rd | 3  # QR=1, AA=0, RD=rd, RA=1, RCODE=3 (NXDOMAIN)
            return struct.pack(">HHHHHH", tid, resp_flags, 1, 0, 0, 0) + question_section

        # IPv4 A query -> answer with Pi Quarantine Portal IP (TTL 5s)
        if qtype == 1 and qclass == 1:
            resp_flags = 0x8180 | rd  # QR=1, RA=1, NOERROR
            header = struct.pack(">HHHHHH", tid, resp_flags, 1, 1, 0, 0)
            ip_bytes = socket.inet_aton(redirect_ip)
            answer = struct.pack(">HHHLH", 0xC00C, 1, 1, 5, 4) + ip_bytes
            return header + question_section + answer

        # AAAA / HTTPS / SVCB / other -> NOERROR with 0 answers (prevents fallback to fe80::1!)
        resp_flags = 0x8180 | rd
        return struct.pack(">HHHHHH", tid, resp_flags, 1, 0, 0, 0) + question_section

    def start(self) -> None:
        if self._sock is not None:
            return
        try:
            sock = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
            sock.bind(("::", self.port))
            sock.settimeout(1.0)
            self._sock = sock
            self._stop.clear()
            self._thread = threading.Thread(target=self._loop, name="quarantine-dns-5354", daemon=True)
            self._thread.start()
            self.running = True
            self.last_error = ""
        except Exception as exc:
            self.running = False
            self.last_error = str(exc)

    def _loop(self) -> None:
        pi_ip = _get_local_pi_ip()
        last_ip_refresh = time.monotonic()
        while not self._stop.is_set() and self._sock is not None:
            try:
                data, addr = self._sock.recvfrom(1024)
            except socket.timeout:
                if time.monotonic() - last_ip_refresh > 120:
                    pi_ip = _get_local_pi_ip()
                    last_ip_refresh = time.monotonic()
                continue
            except OSError:
                break
            try:
                reply = self._build_reply(data, pi_ip)
                if reply:
                    self._sock.sendto(reply, addr)
                    self.queries_handled += 1
            except Exception:
                pass

    def stop(self) -> None:
        self._stop.set()
        if self._sock is not None:
            try:
                self._sock.close()
            except Exception:
                pass
            self._sock = None
        self.running = False


class QuarantineManager:
    """Coordinates selective UFW blocks, AdGuard DNS sinkhole redirects, and Captive Portal."""

    def __init__(
        self,
        get_adguard_client: Callable[[], Any],
        on_alert: Callable[[dict[str, Any]], None] | None = None,
    ) -> None:
        self.get_adguard_client = get_adguard_client
        self.on_alert = on_alert
        self._lock = threading.Lock()
        self.portal = QuarantinePortalServer(self, port=80)
        self.dns_sinkhole = QuarantineDnsSinkhole(port=5354)

    def start(self) -> None:
        self.dns_sinkhole.start()
        self.portal.start()
        threading.Thread(target=self.sync_active_quarantines, name="quarantine-sync", daemon=True).start()

    def stop(self) -> None:
        self.dns_sinkhole.stop()
        self.portal.stop()

    def protected_ips(self, requester_ip: str = "") -> set[str]:
        s = load_settings()
        # Protect infrastructure + operator dynamically (never hardcode stale DHCP IPs)
        ips = {"127.0.0.1", "::1", _get_local_pi_ip(), _get_gateway_ip()}
        if requester_ip:
            ips.add(requester_ip.strip())
        wol_mac = (s.get("wol_default_mac") or "").strip().lower()
        if wol_mac:
            dev = db.get_lan_device(wol_mac)
            if dev and dev.get("ip") and _is_valid_lan_ipv4(str(dev["ip"])):
                ips.add(str(dev["ip"]).strip())
        # Protect critical watched devices dynamically by their current MAC -> IPv4 mapping
        try:
            for wd in db.list_watched_lan_devices():
                wip = str(wd.get("ip") or "").strip()
                if _is_valid_lan_ipv4(wip):
                    ips.add(wip)
        except Exception:
            pass
        return {x for x in ips if x}

    def get_active_by_ip(self, ip: str) -> dict[str, Any] | None:
        if not ip:
            return None
        for row in db.list_quarantined_devices(active_only=True):
            if row.get("ip") == ip:
                return row
        return None

    def record_portal_hit(self, ip: str) -> None:
        if not ip:
            return
        try:
            db.increment_quarantine_portal_hit(ip)
        except Exception:
            pass

    def _collect_macs(self, ip: str, mac: str = "") -> list[str]:
        macs: set[str] = set()
        if mac and re.match(r"^[0-9a-fA-F:]{17}$", mac.strip()):
            macs.add(mac.strip().lower())
        if ip:
            am = _lookup_mac_from_arp(ip)
            if am:
                macs.add(am)
            try:
                for d in db.list_lan_devices():
                    if (d.get("ip") or "").strip() == ip.strip() and d.get("mac"):
                        m = d["mac"].strip().lower()
                        if re.match(r"^[0-9a-f:]{17}$", m):
                            macs.add(m)
            except Exception:
                pass
        return sorted(macs)

    def _dns_nat_apply(self, ip: str, block: bool, mac: str = "") -> dict[str, Any]:
        """Intercept UDP/53 from quarantined MAC(s) + IPv4 in IPv4 & IPv6 NAT -> QuarantineDnsSinkhole (:5354)."""
        macs = self._collect_macs(ip, mac)
        port_s = str(self.dns_sinkhole.port)
        rules: list[tuple[str, list[str]]] = []
        if _is_valid_lan_ipv4(ip):
            rules.append(("iptables", ["-t", "nat", "PREROUTING", "-s", ip, "-p", "udp", "--dport", "53", "-j", "REDIRECT", "--to-ports", port_s]))
        for m in macs:
            rules.append(("iptables", ["-t", "nat", "PREROUTING", "-m", "mac", "--mac-source", m, "-p", "udp", "--dport", "53", "-j", "REDIRECT", "--to-ports", port_s]))
            rules.append(("ip6tables", ["-t", "nat", "PREROUTING", "-m", "mac", "--mac-source", m, "-p", "udp", "--dport", "53", "-j", "REDIRECT", "--to-ports", port_s]))
        try:
            for bin_name, spec in rules:
                chk = subprocess.run([bin_name, "-t", "nat", "-C", *spec[2:]], capture_output=True, text=True, timeout=4, check=False)
                if block:
                    if chk.returncode != 0:
                        subprocess.run([bin_name, "-t", "nat", "-A", *spec[2:]], capture_output=True, text=True, timeout=4, check=False)
                else:
                    for _ in range(4):
                        rm = subprocess.run([bin_name, "-t", "nat", "-D", *spec[2:]], capture_output=True, text=True, timeout=4, check=False)
                        if rm.returncode != 0:
                            break
            return {"ok": True, "sinkhole_port": self.dns_sinkhole.port, "macs": macs, "enabled": block}
        except Exception as exc:
            return {"ok": False, "detail": str(exc)}

    def _ufw_apply(self, ip: str, block: bool, mac: str = "") -> dict[str, Any]:
        if not _is_valid_lan_ipv4(ip):
            return {"ok": False, "detail": "IP inválido para UFW"}
        try:
            if block:
                cur = subprocess.run(["ufw", "status"], capture_output=True, text=True, timeout=6)
                cur_out = cur.stdout or ""
                has_tcp = any(
                    PROTECTED_TCP_PORTS in line and ip in line and "DENY" in line
                    for line in cur_out.splitlines()
                )
                has_udp = any(
                    PROTECTED_UDP_PORTS in line and ip in line and "DENY" in line
                    for line in cur_out.splitlines()
                )
                if not has_tcp:
                    subprocess.run(
                        [
                            "ufw", "insert", "1", "deny", "from", ip, "to", "any",
                            "port", PROTECTED_TCP_PORTS, "proto", "tcp",
                            "comment", "pi-sentinel-quarantine",
                        ],
                        capture_output=True, text=True, timeout=8, check=False,
                    )
                if not has_udp:
                    subprocess.run(
                        [
                            "ufw", "insert", "1", "deny", "from", ip, "to", "any",
                            "port", PROTECTED_UDP_PORTS, "proto", "udp",
                            "comment", "pi-sentinel-quarantine",
                        ],
                        capture_output=True, text=True, timeout=8, check=False,
                    )
                nat_res = self._dns_nat_apply(ip, block=True, mac=mac)
                return {"ok": True, "action": "ufw_blocked_pi_services", "dns_nat": nat_res}
            else:
                for ports, proto in ((PROTECTED_TCP_PORTS, "tcp"), (PROTECTED_UDP_PORTS, "udp")):
                    subprocess.run(
                        ["ufw", "delete", "deny", "from", ip, "to", "any", "port", ports, "proto", proto],
                        capture_output=True, text=True, timeout=8, check=False,
                    )
                nat_res = self._dns_nat_apply(ip, block=False, mac=mac)
                return {"ok": True, "action": "ufw_released", "dns_nat": nat_res}
        except Exception as exc:
            return {"ok": False, "detail": str(exc)}

    def _adguard_apply(self, ip: str, block: bool, mac: str = "") -> dict[str, Any]:
        if not _is_valid_lan_ipv4(ip):
            return {"ok": False, "detail": "IP inválido para AdGuard"}
        try:
            cli = self.get_adguard_client()
            pi_ip = _get_local_pi_ip()
            v6_list = _lookup_ipv6_for_mac(mac, ip=ip)
            res = cli.set_client_quarantine_dns(client_ip=ip, redirect_ip=pi_ip, enable=block, extra_ips=v6_list)
            return {"ok": True, **res}
        except Exception as exc:
            return {"ok": False, "detail": str(exc)}

    def sync_active_quarantines(self) -> None:
        with self._lock:
            for row in db.list_quarantined_devices(active_only=True):
                ip = row.get("ip") or ""
                if _is_valid_lan_ipv4(ip) and ip not in self.protected_ips():
                    self._ufw_apply(ip, block=True, mac=row.get('mac', ''))
                    self._adguard_apply(ip, block=True, mac=row.get('mac', ''))

    def quarantine_device(
        self,
        *,
        mac: str,
        ip: str = "",
        reason: str = "Quarentena manual pelo operador",
        source: str = "manual",
        requester_ip: str = "",
    ) -> dict[str, Any]:
        mac_l = (mac or "").strip().lower()
        dev = db.get_lan_device(mac_l) if mac_l else None
        target_ip = (ip or (dev or {}).get("ip") or "").strip()
        if not _is_valid_lan_ipv4(target_ip):
            return {"ok": False, "error": f"IP LAN inválido para quarentena: {target_ip or 'ausente'}"}

        if target_ip in self.protected_ips(requester_ip=requester_ip):
            return {
                "ok": False,
                "error": (
                    f"Proteção ativa: o IP {target_ip} pertence a um dispositivo protegido "
                    "(Pi, roteador, PC Watchdog ou sua sessão atual) e não pode ser bloqueado."
                ),
            }

        with self._lock:
            ufw_res = self._ufw_apply(target_ip, block=True, mac=mac_l)
            ag_res = self._adguard_apply(target_ip, block=True, mac=mac_l)
            rec = db.set_quarantine_device(mac_l or target_ip, target_ip, reason=reason, source=source, active=True)
            if mac_l and dev:
                db.set_lan_device_trust(mac_l, -1, None)

        now = int(time.time())
        hhmm = datetime.now().strftime("%Hh%M")
        title = f"Quarentena ativada: {target_ip} ({mac_l or 'IP'})"
        ev = db.add_timeline_event(
            kind="quarantine_applied",
            severity="high",
            title=title,
            question=(
                f"Motivo: {reason}. Acesso aos serviços do Pi bloqueado (UFW) "
                "e DNS redirecionado para a página de bloqueio do Pi-Sentinel."
            ),
            evidence={
                "ip": target_ip,
                "mac": mac_l or "—",
                "motivo": reason,
                "origem": source,
                "ufw": ufw_res.get("ok"),
                "adguard_dns_redirect": ag_res.get("ok"),
                "horario": fmt_ts(now),
            },
            entity_type="lan_device" if mac_l else "quarantine",
            entity_id=mac_l or target_ip,
            status="investigating",
            source_id=f"quar_{mac_l or target_ip}",
            dedupe_seconds=30,
            sensor="quarantine_guard",
            category="seguranca",
            confidence="confirmado",
            impact="IP isolado do Raspberry Pi (UFW) e redirecionado para o aviso do Pi-Sentinel (DNS/Portal Cativo).",
            situation="em_analise",
        )
        alert = db.add_alert(
            category="SECURITY",
            severity="high",
            title=title,
            details=(
                f"IP: {target_ip} | MAC: {mac_l or '—'}\nMotivo: {reason}\n"
                f"UFW: {ufw_res.get('ok')} | AdGuard Portal: {ag_res.get('ok')}"
            ),
            source_id=f"alert_quar_{mac_l or target_ip}",
            dedupe_seconds=60,
        )
        if alert and self.on_alert:
            alert.update({
                "event_category": "seguranca",
                "quarantine_source": source,
                "confidence": "confirmado",
                "impact": f"Dispositivo {target_ip} colocado em quarentena às {hhmm}.",
                "situation": "em_analise",
                "next_action": "Verifique o Raio-X ou bloqueie o MAC no roteador 192.168.0.1 para expulsão definitiva do Wi-Fi.",
                "last_verification": f"Quarentena aplicada às {fmt_ts(now)}.",
                "timeline_event_id": ev["id"] if ev else None,
            })
            try:
                self.on_alert(alert)
            except Exception:
                pass

        return {
            "ok": True,
            "quarantined": True,
            "ip": target_ip,
            "mac": mac_l,
            "ufw": ufw_res,
            "adguard": ag_res,
            "record": rec,
            "portal_url": f"http://{_get_local_pi_ip()}/quarentena?preview=1",
        }

    def sync_quarantined_ip(self, mac: str, new_ip: str) -> dict[str, Any]:
        """Follow a quarantined MAC when DHCP assigns it a new IP after Wi-Fi reconnect."""
        mac_l = (mac or "").strip().lower()
        new_ip_s = (new_ip or "").strip()
        if not mac_l or not _is_valid_lan_ipv4(new_ip_s):
            return {"ok": False, "skipped": True}
        q_row = db.get_quarantined_device(mac_l)
        if not q_row or not q_row.get("active"):
            return {"ok": False, "skipped": True}
        old_ip = (q_row.get("ip") or "").strip()
        if old_ip == new_ip_s:
            return {"ok": True, "changed": False}
        pi_ip = _get_local_pi_ip()
        gw_ip = _get_gateway_ip()
        if new_ip_s in (pi_ip, gw_ip, "127.0.0.1"):
            return {"ok": False, "error": "Protected IP"}
        with self._lock:
            if _is_valid_lan_ipv4(old_ip):
                self._ufw_apply(old_ip, block=False, mac="")
                self._adguard_apply(old_ip, block=False, mac="")
            ufw_res = self._ufw_apply(new_ip_s, block=True, mac=mac_l)
            ag_res = self._adguard_apply(new_ip_s, block=True, mac=mac_l)
            db.set_quarantine_device(
                mac_l,
                new_ip_s,
                reason=q_row.get("reason") or "Quarentena ativa (IP atualizado via DHCP)",
                source=q_row.get("source") or "manual",
                active=True,
            )
        return {"ok": True, "changed": True, "mac": mac_l, "old_ip": old_ip, "new_ip": new_ip_s, "ufw": ufw_res, "adguard": ag_res}

    def release_device(self, *, mac: str, ip: str = "") -> dict[str, Any]:
        mac_l = (mac or "").strip().lower()
        q_row = db.get_quarantined_device(mac_l) if mac_l else None
        dev = db.get_lan_device(mac_l) if mac_l else None
        target_ip = (ip or (q_row or {}).get("ip") or (dev or {}).get("ip") or "").strip()
        if not q_row and target_ip:
            q_row = self.get_active_by_ip(target_ip)

        with self._lock:
            ufw_res = self._ufw_apply(target_ip, block=False, mac=mac_l) if _is_valid_lan_ipv4(target_ip) else {"ok": True}
            ag_res = self._adguard_apply(target_ip, block=False, mac=mac_l) if _is_valid_lan_ipv4(target_ip) else {"ok": True}
            db.set_quarantine_device(mac_l or target_ip, target_ip, reason="Liberado", source="manual", active=False)

        db.add_timeline_event(
            kind="quarantine_released",
            severity="info",
            title=f"Quarentena removida: {target_ip or mac_l}",
            question="Acesso normal restaurado no UFW e no AdGuard Home.",
            evidence={"ip": target_ip, "mac": mac_l},
            entity_type="lan_device" if mac_l else "quarantine",
            entity_id=mac_l or target_ip,
            status="resolved",
            source_id=f"quar_rel_{mac_l or target_ip}",
            dedupe_seconds=10,
            sensor="quarantine_guard",
            category="seguranca",
            confidence="confirmado",
            impact="Regras de bloqueio removidas com sucesso.",
            situation="resolvido",
        )
        return {
            "ok": True,
            "quarantined": False,
            "ip": target_ip,
            "mac": mac_l,
            "ufw": ufw_res,
            "adguard": ag_res,
        }

    def status(self) -> dict[str, Any]:
        s = load_settings()
        active = db.list_quarantined_devices(active_only=True)
        pi_ip = _get_local_pi_ip()
        return {
            "portal_running": self.portal.running,
            "portal_port": self.portal.port,
            "portal_error": self.portal.last_error,
            "dns_sinkhole_running": self.dns_sinkhole.running,
            "dns_sinkhole_queries": self.dns_sinkhole.queries_handled,
            "portal_preview_url": f"http://{pi_ip}/quarentena?preview=1",
            "router_url": f"http://{_get_gateway_ip()}",
            "auto_honeypot": bool(s.get("quarantine_auto_honeypot", True)),
            "message": s.get("quarantine_message") or DEFAULT_QUARANTINE_MSG,
            "active_count": len(active),
            "active_devices": active,
        }


def deep_xray_device(ip: str, mac: str, adguard_client: Any = None) -> dict[str, Any]:
    """Perform a fast, safe forensic X-Ray on a single private LAN IP."""
    t0 = time.monotonic()
    ip_s = (ip or "").strip()
    mac_l = (mac or "").strip().lower()
    if not _is_valid_lan_ipv4(ip_s):
        return {"ok": False, "error": f"IP inválido para Raio-X: {ip_s}"}

    dev = db.get_lan_device(mac_l) if mac_l else None
    is_private_mac = _is_locally_administered_mac(mac_l) if mac_l else False

    reachable = False
    ttl_val: int | None = None
    rtt_ms: float | None = None
    os_guess = "Indeterminado (offline ou ICMP bloqueado)"
    try:
        p = subprocess.run(["ping", "-c", "1", "-W", "1", ip_s], capture_output=True, text=True, timeout=3)
        if p.returncode == 0:
            reachable = True
            m_ttl = re.search(r"ttl=(\d+)", p.stdout, re.I)
            m_rtt = re.search(r"time=([\d.]+)", p.stdout, re.I)
            if m_ttl:
                ttl_val = int(m_ttl.group(1))
                if ttl_val <= 64:
                    os_guess = f"Linux / Android / iPhone (iOS) / macOS / IoT (TTL {ttl_val})"
                elif ttl_val <= 128:
                    os_guess = f"Windows / Xbox (TTL {ttl_val})"
                else:
                    os_guess = f"Roteador / Equipamento de rede (TTL {ttl_val})"
            if m_rtt:
                rtt_ms = round(float(m_rtt.group(1)), 1)
    except Exception:
        pass

    rdns = ""
    try:
        rdns = socket.gethostbyaddr(ip_s)[0]
    except Exception:
        pass

    netbios_name = ""
    try:
        nb = subprocess.run(["nmblookup", "-A", ip_s], capture_output=True, text=True, timeout=2)
        if nb.returncode == 0:
            for line in nb.stdout.splitlines():
                if "<00>" in line and "GROUP" not in line:
                    netbios_name = line.strip().split()[0]
                    break
    except Exception:
        pass

    sig_ports = [
        (22, "SSH"),
        (80, "HTTP"),
        (443, "HTTPS"),
        (445, "SMB / Windows"),
        (554, "RTSP / Câmera IP"),
        (5353, "mDNS / Bonjour"),
        (7000, "AirPlay (Apple)"),
        (8008, "Chromecast / Google TV"),
        (8009, "Google Cast"),
        (8080, "HTTP Alternativo"),
        (8443, "HTTPS Alternativo"),
        (62078, "Apple iPhone / iOS (lockdownd)"),
    ]

    def _probe(item: tuple[int, str]) -> dict[str, Any] | None:
        port, label = item
        try:
            with socket.create_connection((ip_s, port), timeout=0.45) as sock:
                info = ""
                if port in (80, 8080):
                    try:
                        sock.settimeout(0.6)
                        sock.sendall(f"GET / HTTP/1.0\r\nHost: {ip_s}\r\n\r\n".encode())
                        raw = sock.recv(1024).decode("utf-8", errors="ignore")
                        mt = re.search(r"<title[^>]*>([^<]{1,80})</title>", raw, re.I)
                        ms = re.search(r"^Server:\s*([^\r\n]{1,60})", raw, re.I | re.M)
                        if mt:
                            info = f"Título: {mt.group(1).strip()}"
                        elif ms:
                            info = f"Server: {ms.group(1).strip()}"
                    except Exception:
                        pass
                elif port in (443, 8443):
                    try:
                        ctx = ssl.create_default_context()
                        ctx.check_hostname = False
                        ctx.verify_mode = ssl.CERT_NONE
                        with ctx.wrap_socket(sock, server_hostname=ip_s) as ss:
                            cert = ss.getpeercert(binary_form=False)
                            if cert:
                                subj = dict(x[0] for x in cert.get("subject", []))
                                cn = subj.get("commonName", "")
                                if cn:
                                    info = f"Cert CN: {cn}"
                    except Exception:
                        pass
                return {"port": port, "service": label, "detail": info}
        except Exception:
            return None

    open_sigs: list[dict[str, Any]] = []
    with ThreadPoolExecutor(max_workers=8) as pool:
        for res in pool.map(_probe, sig_ports):
            if res:
                open_sigs.append(res)

    recent_domains: list[dict[str, Any]] = []
    brand_clues: list[str] = []
    dns_using_adguard = False
    if adguard_client is not None:
        try:
            target_clients = {ip_s} | set(_lookup_ipv6_for_mac(mac_l, ip=ip_s))
            logs: list[dict[str, Any]] = []
            for tc in target_clients:
                try:
                    logs.extend(adguard_client.querylog(limit=200, search=tc))
                except Exception:
                    pass
            seen: dict[str, int] = {}
            for entry in logs:
                if str(entry.get("client", "")).strip() not in target_clients:
                    continue
                dns_using_adguard = True
                dom = ((entry.get("question") or {}).get("name") or "").rstrip(".").lower()
                if not dom:
                    continue
                seen[dom] = seen.get(dom, 0) + 1
            top_doms = sorted(seen.items(), key=lambda x: x[1], reverse=True)[:18]
            recent_domains = [{"domain": d, "hits": n} for d, n in top_doms]
            found_clues: set[str] = set()
            for d, _ in top_doms:
                for suffix, clue in DNS_BRAND_CLUES:
                    if d == suffix or d.endswith("." + suffix):
                        found_clues.add(clue)
            brand_clues = sorted(found_clues)
        except Exception:
            pass

    hp_hits = [
        h for h in db.list_honeypot_hits(limit=60)
        if h.get("src_ip") == ip_s or (mac_l and (h.get("mac") or "").lower() == mac_l)
    ]

    clues: list[str] = []
    if is_private_mac:
        clues.append("Usa MAC Privado/Aleatório (padrão de iPhone, Android recente ou Windows 11).")
    elif dev and dev.get("vendor"):
        clues.append(f"Fabricante de fábrica (OUI): {dev.get('vendor')}.")
    if brand_clues:
        clues.append("Domínios DNS indicam: " + ", ".join(brand_clues) + ".")
    elif not dns_using_adguard:
        clues.append(
            f"Ainda não há consultas deste IP no AdGuard (aponte o DNS do DHCP do roteador para {_get_local_pi_ip()} para ver os domínios)."
        )
    if open_sigs:
        clues.append("Portas assinatura abertas: " + ", ".join(f"{x['port']} ({x['service']})" for x in open_sigs) + ".")
    elif reachable:
        clues.append("Online, sem portas abertas (comportamento típico de smartphone Android/iPhone).")
    if hp_hits:
        clues.append(f"⚠️ ALERTA: este dispositivo já encostou {len(hp_hits)}x no Honeypot!")

    return {
        "ok": True,
        "ip": ip_s,
        "mac": mac_l,
        "reachable": reachable,
        "rtt_ms": rtt_ms,
        "ttl": ttl_val,
        "os_guess": os_guess,
        "is_private_mac": is_private_mac,
        "rdns": rdns,
        "netbios_name": netbios_name,
        "open_signatures": open_sigs,
        "dns_using_adguard": dns_using_adguard,
        "recent_domains": recent_domains,
        "brand_clues": brand_clues,
        "honeypot_hits_count": len(hp_hits),
        "honeypot_hits": hp_hits[:5],
        "clues": clues,
        "duration_ms": round((time.monotonic() - t0) * 1000),
    }
