"""Home Network Vulnerability Auditor & Router UPnP/IGD Port-Mapping Detector for Pi-Sentinel.

Pure-Python stdlib implementation (<5 MB RAM):
- Discovers UPnP InternetGatewayDevice (IGD) on the local LAN/gateway via SSDP M-SEARCH
  and enumerates active port-forwarding mappings exposed to the internet.
- Audits active LAN hosts (PCs, IP cameras, Smart TVs, IoT, router) for dangerous ports
  (Telnet 23, FTP 21, RDP 3389, VNC 5900, ADB 5555, RTSP 554 unauth check, SMB 445, HTTP admin, etc.).
- Computes per-device & whole-home security score (0-100) with clear Portuguese remediation tips.
"""

from __future__ import annotations

import ipaddress
import json
import re
import socket
import threading
import time
import urllib.request
import xml.etree.ElementTree as ET
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime
from pathlib import Path
from typing import Any, Callable
from urllib.parse import urljoin, urlparse

from . import db
from .config import DATA_DIR, load_settings
from .diagnostics import fmt_ts
from .port_auditor import COMMON_PORTS, _probe_port
from .quarantine import _get_gateway_ip, _get_local_pi_ip

AUDIT_CACHE_FILE: Path = DATA_DIR / "vuln_audit_latest.json"

EXTRA_AUDIT_PORTS: list[tuple[int, str, str, str]] = [
    (5555, "ADB Android", "critical", "Depuração Android via rede aberta — desative imediatamente (permite controle total)."),
    (37777, "DVR / Câmera", "warn", "Porta proprietária de câmera/DVR (Intelbras/Dahua) — confirme senha forte e firmware atualizado."),
]

ALL_AUDIT_PORTS: list[tuple[int, str, str, str]] = sorted(
    COMMON_PORTS + EXTRA_AUDIT_PORTS, key=lambda x: x[0]
)

RISKY_UPNP_INTERNAL_PORTS = {21, 22, 23, 80, 139, 445, 554, 1883, 3000, 3389, 5555, 5900, 8000, 8080, 8443, 37777}


def _is_private_lan_url(url: str) -> bool:
    try:
        host = urlparse(url).hostname or ""
        addr = ipaddress.ip_address(host)
        return addr.is_private and not addr.is_loopback
    except Exception:
        return False


def _ssdp_discover_igd(gateway_ip: str, timeout: float = 2.2) -> list[str]:
    """Send SSDP M-SEARCH for InternetGatewayDevice on multicast and gateway unicast."""
    locations: list[str] = []
    seen: set[str] = set()
    targets = [
        ("239.255.255.250", 1900, "urn:schemas-upnp-org:device:InternetGatewayDevice:1"),
        ("239.255.255.250", 1900, "urn:schemas-upnp-org:device:InternetGatewayDevice:2"),
        (gateway_ip, 1900, "urn:schemas-upnp-org:device:InternetGatewayDevice:1"),
        (gateway_ip, 1900, "upnp:rootdevice"),
    ]
    sk = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        sk.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 2)
        sk.settimeout(0.5)
        for dst_ip, dst_port, st in targets:
            msg = (
                "M-SEARCH * HTTP/1.1\r\n"
                f"HOST: {dst_ip}:{dst_port}\r\n"
                'MAN: "ssdp:discover"\r\n'
                "MX: 2\r\n"
                f"ST: {st}\r\n\r\n"
            ).encode("ascii")
            try:
                sk.sendto(msg, (dst_ip, dst_port))
            except OSError:
                pass
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            try:
                data, _ = sk.recvfrom(2048)
            except socket.timeout:
                continue
            except OSError:
                break
            txt = data.decode("utf-8", errors="ignore")
            m = re.search(r"^LOCATION:\s*(\S+)", txt, re.I | re.M)
            if m:
                loc = m.group(1).strip()
                if loc not in seen and _is_private_lan_url(loc):
                    seen.add(loc)
                    locations.append(loc)
    finally:
        sk.close()
    return locations


def _xml_find_text(elem: ET.Element, suffix: str) -> str:
    for node in elem.iter():
        if node.tag.endswith(suffix) and node.text and node.text.strip():
            return node.text.strip()
    return ""


def _soap_get_port_mapping(control_url: str, service_type: str, index: int) -> dict[str, Any] | None:
    body = (
        '<?xml version="1.0"?>'
        '<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/" '
        's:encodingStyle="http://schemas.xmlsoap.org/soap/encoding/">'
        "<s:Body>"
        f'<u:GetGenericPortMappingEntry xmlns:u="{service_type}">'
        f"<NewPortMappingIndex>{index}</NewPortMappingIndex>"
        "</u:GetGenericPortMappingEntry>"
        "</s:Body></s:Envelope>"
    ).encode("utf-8")
    req = urllib.request.Request(
        control_url,
        data=body,
        headers={
            "Content-Type": 'text/xml; charset="utf-8"',
            "SOAPAction": f'"{service_type}#GetGenericPortMappingEntry"',
        },
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=2.5) as resp:
            raw = resp.read().decode("utf-8", errors="ignore")
        root = ET.fromstring(raw)
        ext_port = _xml_find_text(root, "NewExternalPort")
        int_port = _xml_find_text(root, "NewInternalPort")
        int_client = _xml_find_text(root, "NewInternalClient")
        proto = _xml_find_text(root, "NewProtocol") or "TCP"
        desc = _xml_find_text(root, "NewPortMappingDescription")
        enabled = _xml_find_text(root, "NewEnabled")
        lease = _xml_find_text(root, "NewLeaseDuration")
        if not ext_port and not int_client:
            return None
        try:
            int_p_num = int(int_port or 0)
        except ValueError:
            int_p_num = 0
        try:
            ext_p_num = int(ext_port or 0)
        except ValueError:
            ext_p_num = 0
        risky = (int_p_num in RISKY_UPNP_INTERNAL_PORTS) or (ext_p_num in RISKY_UPNP_INTERNAL_PORTS)
        return {
            "external_port": ext_p_num,
            "internal_port": int_p_num,
            "protocol": proto.upper(),
            "internal_client": int_client,
            "description": desc or "(sem descrição)",
            "enabled": enabled in ("1", "true", "True", ""),
            "lease_sec": int(lease) if lease.isdigit() else 0,
            "risky": risky,
        }
    except Exception:
        return None


def check_router_upnp(gateway_ip: str = "") -> dict[str, Any]:
    """Check if the router exposes UPnP IGD on the LAN and list active port-forwarding rules."""
    gw = gateway_ip or _get_gateway_ip()
    locations = _ssdp_discover_igd(gw, timeout=2.2)
    igd_devices: list[dict[str, Any]] = []
    mappings: list[dict[str, Any]] = []
    seen_map: set[tuple[Any, ...]] = set()

    for loc in locations:
        try:
            with urllib.request.urlopen(loc, timeout=2.5) as r:
                xml_txt = r.read().decode("utf-8", errors="ignore")
            root = ET.fromstring(xml_txt)
        except Exception:
            continue

        friendly = _xml_find_text(root, "friendlyName") or _xml_find_text(root, "modelName") or urlparse(loc).hostname
        host_ip = urlparse(loc).hostname or ""

        wan_services: list[tuple[str, str]] = []
        for svc in root.iter():
            if svc.tag.endswith("service"):
                st = _xml_find_text(svc, "serviceType")
                ctrl = _xml_find_text(svc, "controlURL")
                if ctrl and ("WANIPConnection" in st or "WANPPPConnection" in st):
                    wan_services.append((st, urljoin(loc, ctrl)))

        if wan_services:
            igd_devices.append({"ip": host_ip, "name": friendly, "location": loc})
            for st, ctrl_url in wan_services:
                for idx in range(32):
                    entry = _soap_get_port_mapping(ctrl_url, st, idx)
                    if not entry:
                        break
                    sig = (entry["protocol"], entry["external_port"], entry["internal_client"], entry["internal_port"])
                    if sig not in seen_map:
                        seen_map.add(sig)
                        mappings.append(entry)

    risky_mappings = [m for m in mappings if m.get("risky") and m.get("enabled")]
    upnp_active = bool(igd_devices)
    if risky_mappings:
        risk = "critico"
        summary = (
            f"UPnP ativo no roteador expondo {len(risky_mappings)} porta(s) sensível(is) "
            "(câmera, SMB, RDP ou painel) para a internet!"
        )
        recommendation = "Desative o UPnP no roteador (https://192.168.0.1) ou remova os mapeamentos suspeitos."
    elif mappings:
        risk = "atencao"
        summary = f"UPnP ativo no roteador com {len(mappings)} redirecionamento(s) de porta abertos."
        recommendation = "Revise se os redirecionamentos pertencem a jogos/apps legítimos; se não usar, desative UPnP no roteador."
    elif upnp_active:
        risk = "atencao"
        summary = "Serviço UPnP está ligado no roteador, mas sem portas abertas para a internet no momento."
        recommendation = "Boa prática: desative o UPnP no roteador Claro se nenhum console/jogo precisar dele."
    else:
        risk = "seguro"
        summary = "UPnP IGD não detectado ou desativado no roteador — nenhuma porta exposta via UPnP."
        recommendation = "Excelente! Mantenha o UPnP desativado para evitar que aparelhos IoT/câmeras abram portas sozinhos."

    return {
        "gateway_ip": gw,
        "upnp_igd_detected": upnp_active,
        "igd_devices": igd_devices,
        "mappings_count": len(mappings),
        "risky_mappings_count": len(risky_mappings),
        "mappings": mappings,
        "risk": risk,
        "summary": summary,
        "recommendation": recommendation,
    }


def _check_rtsp_unauth(ip: str) -> bool:
    """Safely send a single RTSP DESCRIBE to check if port 554 streams without 401 auth."""
    try:
        with socket.create_connection((ip, 554), timeout=1.0) as sk:
            sk.settimeout(1.0)
            req = f"DESCRIBE rtsp://{ip}:554/ RTSP/1.0\r\nCSeq: 1\r\nUser-Agent: PiSentinelAudit\r\n\r\n"
            sk.sendall(req.encode("ascii"))
            resp = sk.recv(256).decode("utf-8", errors="ignore")
            first = resp.splitlines()[0] if resp else ""
            # Only flag unauth if server responds 200 OK without asking 401
            return " 200 " in first
    except Exception:
        return False


def _audit_single_device(dev: dict[str, Any], gateway_ip: str) -> dict[str, Any]:
    ip = (dev.get("ip") or "").strip()
    mac = (dev.get("mac") or "").strip().lower()
    name = dev.get("notes") or dev.get("device_model") or dev.get("hostname") or dev.get("vendor") or ip
    dtype = dev.get("device_type") or "unknown"

    open_ports: list[dict[str, Any]] = []
    with ThreadPoolExecutor(max_workers=10) as pool:
        futs = [pool.submit(_probe_port, ip, spec, 0.45) for spec in ALL_AUDIT_PORTS]
        for fut in as_completed(futs):
            res = fut.result()
            if res:
                open_ports.append(res)
    open_ports.sort(key=lambda x: x["port"])

    # Check RTSP unauthenticated if port 554 is open, and downgrade empty inetd FTP stubs
    rtsp_unauth = False
    for p in open_ports:
        if p["port"] == 21:
            banner_l = (p.get("banner") or "").lower()
            if "can't execute" in banner_l or "no such file" in banner_l:
                p["risk"] = "info"
                p["note"] = "Porta 21 anunciada sem servidor FTP instalado (inetd vazio — inofensiva)."
        elif p["port"] == 554:
            rtsp_unauth = _check_rtsp_unauth(ip)
            if rtsp_unauth:
                p["risk"] = "critical"
                p["note"] = "RTSP respondeu 200 OK SEM exigir senha (401)! Ative senha na câmera imediatamente."
            elif dtype == "camera_ip":
                p["risk"] = "info"
                p["note"] = "RTSP de câmera IP protegido por autenticação (não liberou sem senha)."
        elif p["port"] == 5000 and dtype == "camera_ip":
            p["risk"] = "info"
            p["note"] = "Serviço ONVIF local padrão de câmera IP."

    # Context-aware risk scoring (router HTTP/DNS/HTTPS is expected on gateway)
    findings: list[str] = []
    penalty = 0
    is_router = (ip == gateway_ip) or (dtype == "router")

    for p in open_ports:
        port = p["port"]
        r = p["risk"]
        if is_router and port in (53, 80, 443, 5000):
            continue
        if r == "critical":
            penalty += 45
            findings.append(f"Porta {port} ({p['service']}): {p['note']}")
        elif r == "high":
            penalty += 25
            findings.append(f"Porta {port} ({p['service']}): {p['note']}")
        elif r == "warn":
            # Windows SMB 445/139 on a LAN PC is normal when firewalled from internet, mild warning
            if port in (139, 445) and dtype == "pc":
                penalty += 5
            else:
                penalty += 10
                findings.append(f"Porta {port} ({p['service']}): {p['note']}")

    score = max(0, 100 - penalty)
    if penalty >= 40:
        level = "critico"
    elif penalty >= 25:
        level = "alto"
    elif penalty >= 10:
        level = "atencao"
    else:
        level = "seguro"

    return {
        "ip": ip,
        "mac": mac,
        "name": name,
        "device_type": dtype,
        "trusted": int(dev.get("trusted") or 0),
        "risk_level": level,
        "score": score,
        "open_ports": open_ports,
        "rtsp_unauth": rtsp_unauth,
        "findings": findings,
    }


class VulnerabilityAuditor:
    """Runs on-demand and weekly whole-home security audits (UPnP + LAN devices)."""

    def __init__(self, on_alert: Callable[[dict[str, Any]], None] | None = None) -> None:
        self.on_alert = on_alert
        self._lock = threading.Lock()
        self.running: bool = False
        self.latest: dict[str, Any] | None = self._load_cached()

    def _load_cached(self) -> dict[str, Any] | None:
        try:
            if AUDIT_CACHE_FILE.exists():
                return json.loads(AUDIT_CACHE_FILE.read_text(encoding="utf-8"))
        except Exception:
            pass
        return None

    def _save_cached(self, data: dict[str, Any]) -> None:
        try:
            AUDIT_CACHE_FILE.write_text(json.dumps(data, indent=2, ensure_ascii=False), encoding="utf-8")
        except Exception:
            pass

    def status(self) -> dict[str, Any]:
        return {
            "running": self.running,
            "latest": self.latest,
        }

    def run_audit(self, trigger: str = "manual", emit_alert: bool = True) -> dict[str, Any]:
        if not self._lock.acquire(blocking=False):
            return {"ok": False, "error": "Uma auditoria de vulnerabilidades já está em andamento."}
        self.running = True
        t0 = time.monotonic()
        try:
            pi_ip = _get_local_pi_ip()
            gw_ip = _get_gateway_ip()
            now = int(time.time())
            cutoff = now - 48 * 3600

            # 1. Check Router UPnP / exposed port mappings
            upnp = check_router_upnp(gw_ip)

            # 2. Pick unique recently-seen private LAN IPs (skip Pi itself)
            seen_ips: set[str] = set()
            targets: list[dict[str, Any]] = []
            for d in db.list_lan_devices():
                ip = (d.get("ip") or "").strip()
                if not ip or ip == pi_ip or ip in seen_ips:
                    continue
                if int(d.get("last_seen") or 0) < cutoff and ip != gw_ip:
                    continue
                try:
                    addr = ipaddress.ip_address(ip)
                    if not (addr.version == 4 and addr.is_private):
                        continue
                except ValueError:
                    continue
                seen_ips.add(ip)
                targets.append(d)

            results: list[dict[str, Any]] = []
            with ThreadPoolExecutor(max_workers=6) as pool:
                futs = [pool.submit(_audit_single_device, dev, gw_ip) for dev in targets]
                for fut in as_completed(futs):
                    try:
                        results.append(fut.result())
                    except Exception:
                        pass

            order = {"critico": 0, "alto": 1, "atencao": 2, "seguro": 3}
            results.sort(key=lambda x: (order.get(x["risk_level"], 9), x["score"], x["ip"]))

            crit_devs = [r for r in results if r["risk_level"] == "critico"]
            high_devs = [r for r in results if r["risk_level"] == "alto"]
            warn_devs = [r for r in results if r["risk_level"] == "atencao"]
            safe_devs = [r for r in results if r["risk_level"] == "seguro"]

            # Overall home security score
            house_score = 100
            if upnp["risk"] == "critico":
                house_score -= 35
            elif upnp["risk"] == "atencao":
                house_score -= 10
            house_score -= len(crit_devs) * 25
            house_score -= len(high_devs) * 12
            house_score -= min(15, len(warn_devs) * 3)
            house_score = max(0, min(100, house_score))

            if upnp["risk"] == "critico" or crit_devs:
                overall = "critico"
            elif high_devs:
                overall = "alto"
            elif upnp["risk"] == "atencao" or warn_devs:
                overall = "atencao"
            else:
                overall = "seguro"

            report = {
                "ok": True,
                "ts": now,
                "ts_label": fmt_ts(now),
                "trigger": trigger,
                "duration_sec": round(time.monotonic() - t0, 1),
                "house_score": house_score,
                "overall_risk": overall,
                "upnp": upnp,
                "counts": {
                    "scanned": len(results),
                    "critico": len(crit_devs),
                    "alto": len(high_devs),
                    "atencao": len(warn_devs),
                    "seguro": len(safe_devs),
                },
                "devices": results,
            }
            self.latest = report
            self._save_cached(report)

            # Emit timeline event + alert if critical/high exposure detected (skipped when caller suppresses duplicates)
            hhmm = datetime.now().strftime("%Hh%M")
            if emit_alert and overall in ("critico", "alto"):
                title = f"Auditoria de vulnerabilidades ({hhmm}): risco {overall.upper()} — Score {house_score}/100"
                details_lines = [f"UPnP Roteador: {upnp['summary']}"]
                for r in (crit_devs + high_devs)[:5]:
                    details_lines.append(f"• {r['name']} ({r['ip']}): " + "; ".join(r["findings"][:2]))
                details_txt = "\n".join(details_lines)
                db.add_timeline_event(
                    kind="vuln_audit",
                    severity="critical" if overall == "critico" else "high",
                    title=title,
                    question=upnp["recommendation"],
                    evidence={
                        "score": house_score,
                        "upnp_risco": upnp["risk"],
                        "upnp_portas": upnp["mappings_count"],
                        "criticos": len(crit_devs),
                        "altos": len(high_devs),
                    },
                    entity_type="vuln_audit",
                    entity_id="home_lan",
                    status="open",
                    source_id=f"vuln_{now // 3600}",
                    dedupe_seconds=1800,
                    sensor="vuln_auditor",
                    category="seguranca",
                    confidence="confirmado",
                    impact=details_txt,
                    situation="em_analise",
                )
                alert = db.add_alert(
                    category="SECURITY",
                    severity="critical" if overall == "critico" else "high",
                    title=title,
                    details=details_txt,
                    source_id=f"alert_vuln_{now // 3600}",
                    dedupe_seconds=1800,
                )
                if alert and self.on_alert:
                    alert.update({
                        "event_category": "seguranca",
                        "confidence": "confirmado",
                        "impact": details_txt,
                        "situation": "em_analise",
                        "next_action": upnp["recommendation"],
                        "last_verification": f"Auditoria executada às {fmt_ts(now)}.",
                    })
                    try:
                        self.on_alert(alert)
                    except Exception:
                        pass

            return report
        finally:
            self.running = False
            self._lock.release()
