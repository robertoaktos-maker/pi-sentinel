"""Multi-layer passive & safe LAN Device Fingerprinting Engine for Pi-Sentinel.

Identifies home & office devices (Alexa, Fire TV, Smart Plugs/Tuya, IP Cameras,
Smart TVs, Game Consoles, Phones by brand, PCs, Printers, Routers/Mesh) by fusing
5 real local telemetry layers in pure Python stdlib (zero extra packages):
  1) SSDP / UPnP (UDP 1900) + XML device description (<friendlyName>, <manufacturer>, <modelName>)
  2) mDNS / Bonjour (UDP 5353) service discovery (_amzn-wplay, _airplay, _googlecast, _companion-link, etc.)
  3) NetBIOS Name Query (UDP 137) for Windows PCs / Xbox / NAS hostnames
  4) Fast signature TCP port probes (554 RTSP, 62078 Apple iOS, 6668 Tuya, 8008/8009 Cast/DIAL, 5555 ADB, 445 SMB, 4070 Spotify/Echo, 9100 Printer)
  5) AdGuard Home DNS domain signatures + OUI MAC vendor rules + Wi-Fi mesh inventory correlation
"""

from __future__ import annotations

import ipaddress
import re
import socket
import struct
import time
import urllib.request
import xml.etree.ElementTree as ET
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Any

from . import db
from .arp_guard import detect_default_gateway
from .diagnostics import is_private_mac

TYPE_LABELS: dict[str, str] = {
    "router": "Roteador / Mesh",
    "alexa": "Alexa (Echo)",
    "firetv": "Fire TV",
    "smart_plug": "Adaptador / IoT Smart",
    "camera_ip": "Câmera IP",
    "smart_tv": "Smart TV / Streaming",
    "console": "Videogame",
    "phone": "Celular / Tablet",
    "pc": "PC / Notebook",
    "printer": "Impressora",
    "nas_server": "Servidor / Raspberry Pi",
    "unknown": "Não classificado",
}

# Signature ports for rapid LAN classification (checked concurrently, 0.35s timeout)
SIG_PORTS: list[int] = [554, 62078, 6668, 8008, 8009, 5555, 445, 4070, 55442, 9100, 3389, 80]

# DNS domain fingerprints: (substring_in_domain, device_type, brand_label)
DNS_SIGNATURES: list[tuple[str, str, str]] = [
    # Alexa / Echo vs Fire TV
    ("atv-ext.amazon.", "firetv", "Amazon Fire TV"),
    ("atv-ps.amazon.", "firetv", "Amazon Fire TV"),
    ("firetvcaptiveportal", "firetv", "Amazon Fire TV"),
    ("ktpx.amazon.", "firetv", "Amazon Fire TV"),
    ("avs-alexa", "alexa", "Amazon Alexa (Echo)"),
    ("alexa.amazon.", "alexa", "Amazon Alexa (Echo)"),
    ("bob-dispatch", "alexa", "Amazon Alexa (Echo)"),
    ("pindorama", "alexa", "Amazon Alexa (Echo)"),
    ("api.amazonalexa.", "alexa", "Amazon Alexa (Echo)"),
    # Smart plugs / switches / bulbs
    ("tuyaus.com", "smart_plug", "Tuya / Smart Life"),
    ("tuyaeu.com", "smart_plug", "Tuya / Smart Life"),
    ("tuyacn.com", "smart_plug", "Tuya / Smart Life"),
    ("tuya.com", "smart_plug", "Tuya / Smart Life"),
    ("ewelink", "smart_plug", "Sonoff / eWeLink"),
    ("coolkit", "smart_plug", "Sonoff / eWeLink"),
    ("positivocasa", "smart_plug", "Positivo Casa Inteligente"),
    # IP Cameras
    ("yoosee", "camera_ip", "Câmera IP Yoosee"),
    ("cloudlinks", "camera_ip", "Câmera IP Yoosee / Gwell"),
    ("gwell", "camera_ip", "Câmera IP Gwelltimes"),
    ("ezviz", "camera_ip", "Câmera IP EZVIZ / Hikvision"),
    ("hik-connect", "camera_ip", "Câmera IP Hikvision"),
    ("mibo.intelbras", "camera_ip", "Câmera IP Intelbras Mibo"),
    ("tapo", "camera_ip", "Câmera / Smart TP-Link Tapo"),
    ("wyzecam", "camera_ip", "Câmera IP Wyze"),
    # Game Consoles
    ("playstation.net", "console", "Sony PlayStation"),
    ("playstation.com", "console", "Sony PlayStation"),
    ("sonyentertainmentnetwork", "console", "Sony PlayStation"),
    ("xboxlive.com", "console", "Microsoft Xbox"),
    ("nintendo.net", "console", "Nintendo Switch"),
    ("nintendo.com", "console", "Nintendo Switch"),
    # Smart TVs
    ("lgtvsdp.com", "smart_tv", "Smart TV LG (webOS)"),
    ("lgappstv.com", "smart_tv", "Smart TV LG (webOS)"),
    ("samsungacr.com", "smart_tv", "Smart TV Samsung"),
    ("samsungcloudsolution", "smart_tv", "Smart TV Samsung"),
    ("tclking.com", "smart_tv", "Smart TV TCL"),
    ("roku.com", "smart_tv", "Roku / Smart TV"),
    ("vidaahub", "smart_tv", "Smart TV Hisense"),
    # Phones by brand
    ("icloud.com", "phone", "Apple (iPhone / iPad)"),
    ("push.apple.com", "phone", "Apple (iPhone / iPad)"),
    ("gsp64-ssl.ls.apple.com", "phone", "Apple (iPhone / iPad)"),
    ("samsungcloud.com", "phone", "Samsung Galaxy"),
    ("samsungosp.com", "phone", "Samsung Galaxy"),
    ("miui.com", "phone", "Xiaomi / Redmi / Poco"),
    ("xiaomi.net", "phone", "Xiaomi / Redmi / Poco"),
    ("motorola.com", "phone", "Motorola"),
    ("heytapdl.com", "phone", "OPPO / Realme"),
    # PCs
    ("windowsupdate.com", "pc", "PC Windows"),
    ("msftconnecttest.com", "pc", "PC Windows"),
    ("telemetry.microsoft.com", "pc", "PC Windows"),
]

# OUI Vendor substring rules: (vendor_substr_lower, device_type, brand_label)
OUI_RULES: list[tuple[str, str, str]] = [
    # IP Cameras
    ("gwelltimes", "camera_ip", "Yoosee / Gwelltimes"),
    ("hikvision", "camera_ip", "Hikvision"),
    ("hangzhou ezviz", "camera_ip", "EZVIZ"),
    ("dahua", "camera_ip", "Dahua"),
    ("intelbras", "camera_ip", "Intelbras"),
    ("reolink", "camera_ip", "Reolink"),
    ("foscam", "camera_ip", "Foscam"),
    ("wyze", "camera_ip", "Wyze"),
    ("juanvision", "camera_ip", "Câmera IP"),
    # Smart Plugs / IoT
    ("tuya smart", "smart_plug", "Tuya / Smart Life"),
    ("espressif", "smart_plug", "IoT Smart (ESP / Sonoff / Tuya)"),
    ("itead", "smart_plug", "Sonoff / eWeLink"),
    ("shelly", "smart_plug", "Shelly Smart"),
    ("broadlink", "smart_plug", "BroadLink Smart"),
    ("beken", "smart_plug", "IoT Smart (Tuya/Beken)"),
    ("hangzhou broadlink", "smart_plug", "BroadLink Smart"),
    ("shanghai high-flying", "smart_plug", "Adaptador Smart IoT"),
    # Amazon (refined further by SSDP/mDNS/ports/DNS into Alexa vs Fire TV!)
    ("amazon technologies", "alexa", "Amazon (Alexa / Fire TV)"),
    # Consoles
    ("sony interactive", "console", "Sony PlayStation"),
    ("nintendo", "console", "Nintendo"),
    # Smart TVs / Streaming
    ("roku", "smart_tv", "Roku / Smart TV"),
    ("sichuan ai-link", "smart_tv", "Smart TV / Eletrodoméstico AI-Link"),
    ("hisense", "smart_tv", "Smart TV Hisense"),
    ("tcl", "smart_tv", "Smart TV TCL"),
    ("google", "smart_tv", "Google Nest / Chromecast"),
    # Phones / Mobile
    ("apple", "phone", "Apple (iPhone / iPad / Mac)"),
    ("samsung electronics", "phone", "Samsung"),
    ("lg electronics (mobile", "phone", "LG (Celular)"),
    ("lg electronics", "smart_tv", "LG"),
    ("motorola", "phone", "Motorola"),
    ("xiaomi", "phone", "Xiaomi / Redmi"),
    ("huawei", "phone", "Huawei"),
    ("realme", "phone", "Realme"),
    ("oppo", "phone", "OPPO"),
    ("oneplus", "phone", "OnePlus"),
    # PCs / Laptops
    ("dell", "pc", "Dell"),
    ("lenovo", "pc", "Lenovo"),
    ("hewlett packard", "pc", "HP"),
    ("hp inc", "pc", "HP"),
    ("asustek", "pc", "ASUS"),
    ("acer", "pc", "Acer"),
    ("intel corporate", "pc", "PC / Notebook (Wi-Fi Intel)"),
    ("micro-star", "pc", "MSI"),
    ("gigabyte", "pc", "Gigabyte"),
    # Printers
    ("epson", "printer", "Epson"),
    ("brother", "printer", "Brother"),
    ("canon", "printer", "Canon"),
    ("xerox", "printer", "Xerox"),
    # Servers / Pi
    ("raspberry pi", "nas_server", "Raspberry Pi"),
    ("synology", "nas_server", "Synology NAS"),
    # Routers / Mesh
    ("tp-link", "router", "TP-Link"),
    ("ubiquiti", "router", "Ubiquiti UniFi"),
    ("mikrotik", "router", "MikroTik"),
    ("d-link", "router", "D-Link"),
    ("netgear", "router", "Netgear"),
    ("mercusys", "router", "Mercusys"),
    ("tenda", "router", "Tenda"),
    ("bilian", "smart_plug", "Dispositivo Smart / TV Box (Bilian)"),
    ("azurewave", "pc", "Notebook / Console / TV (Wi-Fi AzureWave)"),
]


def _fetch_ssdp_xml(url: str) -> dict[str, str]:
    """Fetch local UPnP XML descriptor from a private LAN URL safely."""
    out: dict[str, str] = {}
    try:
        m = re.match(r"^https?://([0-9.]+)(?::\d+)?/", url)
        if not m or not ipaddress.ip_address(m.group(1)).is_private:
            return out
        req = urllib.request.Request(url, headers={"User-Agent": "Pi-Sentinel/8.0"})
        with urllib.request.urlopen(req, timeout=1.6) as resp:
            raw = resp.read(24576).decode("utf-8", errors="ignore")
        root = ET.fromstring(raw)
        for elem in root.iter():
            tag = elem.tag.split("}")[-1]
            txt = (elem.text or "").strip()
            if txt and tag in ("friendlyName", "manufacturer", "modelName", "modelDescription", "deviceType") and tag not in out:
                out[tag] = txt[:100]
    except Exception:
        pass
    return out


def discover_ssdp(timeout: float = 2.0) -> dict[str, dict[str, str]]:
    """Active SSDP M-SEARCH multicast discovery on the LAN (Fire TV, Smart TV, Consoles, Cameras, Routers)."""
    found: dict[str, dict[str, str]] = {}
    locations: dict[str, str] = {}
    targets = [
        "ssdp:all",
        "urn:dial-multiscreen-org:service:dial:1",
    ]
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 2)
    sock.settimeout(0.35)
    try:
        for st in targets:
            msg = (
                "M-SEARCH * HTTP/1.1\r\n"
                "HOST: 239.255.255.250:1900\r\n"
                'MAN: "ssdp:discover"\r\n'
                "MX: 1\r\n"
                f"ST: {st}\r\n\r\n"
            ).encode("ascii")
            try:
                sock.sendto(msg, ("239.255.255.250", 1900))
            except OSError:
                pass

        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            try:
                data, addr = sock.recvfrom(4096)
            except socket.timeout:
                continue
            except OSError:
                break
            ip = addr[0]
            txt = data.decode("utf-8", errors="ignore")
            entry = found.setdefault(ip, {})
            for line in txt.splitlines():
                if ":" not in line:
                    continue
                k, v = line.split(":", 1)
                kl = k.strip().lower()
                val = v.strip()
                if kl == "server" and val:
                    entry["server"] = val[:120]
                elif kl == "st" and val and "st" not in entry:
                    entry["st"] = val[:120]
                elif kl == "location" and val and ip not in locations:
                    locations[ip] = val
    finally:
        sock.close()

    # Fetch XML descriptions concurrently (bounded & fast)
    if locations:
        with ThreadPoolExecutor(max_workers=8) as pool:
            futs = {pool.submit(_fetch_ssdp_xml, url): ip for ip, url in locations.items()}
            for fut in as_completed(futs):
                ip = futs[fut]
                xml_info = fut.result()
                if xml_info:
                    found.setdefault(ip, {}).update(xml_info)
    return found


def _build_mdns_ptr_query(name: str) -> bytes:
    header = struct.pack(">HHHHHH", 0, 0, 1, 0, 0, 0)
    qname = b"".join(bytes([len(p)]) + p.encode("ascii") for p in name.strip(".").split(".")) + b"\x00"
    return header + qname + struct.pack(">HH", 12, 1)  # PTR, IN


def _extract_printable_labels(raw: bytes) -> list[str]:
    """Extract clean readable mDNS instance/service labels from a UDP/5353 packet."""
    tokens = re.findall(rb"[A-Za-z0-9_.\- ]{4,60}", raw)
    cleaned: list[str] = []
    for t in tokens:
        s = t.decode("ascii", errors="ignore").strip(" .-")
        if len(s) >= 4 and not s.isdigit() and s not in cleaned:
            cleaned.append(s)
    return cleaned[:16]


def discover_mdns(timeout: float = 1.6) -> dict[str, list[str]]:
    """Lightweight mDNS service browse for Apple, Google Cast, Amazon Whisperplay, Printers, SMB."""
    services = [
        "_airplay._tcp.local",
        "_companion-link._tcp.local",
        "_googlecast._tcp.local",
        "_amzn-wplay._tcp.local",
        "_spotify-connect._tcp.local",
        "_ipp._tcp.local",
        "_smb._tcp.local",
    ]
    found: dict[str, list[str]] = {}
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.settimeout(0.3)
    try:
        for svc in services:
            try:
                sock.sendto(_build_mdns_ptr_query(svc), ("224.0.0.251", 5353))
            except OSError:
                pass
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            try:
                data, addr = sock.recvfrom(4096)
            except socket.timeout:
                continue
            except OSError:
                break
            ip = addr[0]
            labels = _extract_printable_labels(data)
            if labels:
                cur = found.setdefault(ip, [])
                for lb in labels:
                    if lb not in cur and len(cur) < 20:
                        cur.append(lb)
    finally:
        sock.close()
    return found


def query_netbios_name(ip: str, timeout: float = 0.35) -> str:
    """Query UDP/137 NBSTAT to obtain exact Windows PC / Xbox / NAS NetBIOS name."""
    pkt = (
        b"\x80\x94\x00\x00\x00\x01\x00\x00\x00\x00\x00\x00"
        b"\x20CKAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\x00"
        b"\x00\x21\x00\x01"
    )
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(timeout)
    try:
        sock.sendto(pkt, (ip, 137))
        resp, _ = sock.recvfrom(1024)
        if len(resp) < 57:
            return ""
        num_names = resp[56]
        off = 57
        for _ in range(min(num_names, 12)):
            if off + 18 > len(resp):
                break
            name_raw = resp[off : off + 15].decode("ascii", errors="ignore").strip()
            suffix = resp[off + 15]
            flags = struct.unpack(">H", resp[off + 16 : off + 18])[0]
            is_group = bool(flags & 0x8000)
            off += 18
            if name_raw and not is_group and suffix in (0x00, 0x20):
                return name_raw
    except Exception:
        pass
    finally:
        sock.close()
    return ""


def _probe_sig_ports_for_ip(ip: str) -> list[int]:
    open_p: list[int] = []
    for port in SIG_PORTS:
        try:
            with socket.create_connection((ip, port), timeout=0.32):
                open_p.append(port)
        except Exception:
            continue
    return open_p


def _collect_dns_by_ip(adguard_client: Any | None) -> dict[str, set[str]]:
    per_ip: dict[str, set[str]] = {}
    if not adguard_client:
        return per_ip
    try:
        logs = adguard_client.querylog(limit=500)
        for item in logs:
            cli = (item.get("client") or "").strip()
            dom = ((item.get("question") or {}).get("name") or "").strip().lower().rstrip(".")
            if cli and dom:
                per_ip.setdefault(cli, set()).add(dom)
    except Exception:
        pass
    return per_ip


def _classify_from_ssdp_mdns(ssdp: dict[str, str], mdns_labels: list[str]) -> tuple[str, str, str, str] | None:
    """Return (type, brand, model, evidence) from SSDP XML or mDNS tokens when decisive."""
    friendly = ssdp.get("friendlyName", "")
    manuf = ssdp.get("manufacturer", "")
    model = ssdp.get("modelName", "") or ssdp.get("modelDescription", "")
    server = ssdp.get("server", "")
    st = ssdp.get("st", "")
    blob = " ".join([friendly, manuf, model, server, st] + mdns_labels).lower()
    if not blob.strip():
        return None

    display_model = friendly or model or ""

    if any(k in blob for k in ("fire tv", "firetv", "aftm", "aftt", "aftmm", "afts", "aftk", "aftn", "fireos")):
        return ("firetv", "Amazon Fire TV", display_model or "Fire TV", f"SSDP/mDNS: {display_model or server[:40]}")
    if any(k in blob for k in ("alexa", "echo dot", "echo show", "echo pop", "amazon echo")):
        return ("alexa", "Amazon Alexa (Echo)", display_model or "Amazon Echo", f"SSDP/mDNS: {display_model or server[:40]}")
    if any(k in blob for k in ("playstation", "ps4", "ps5")):
        return ("console", "Sony PlayStation", display_model or "PlayStation", f"SSDP/mDNS: {display_model or server[:40]}")
    if "xbox" in blob:
        return ("console", "Microsoft Xbox", display_model or "Xbox", f"SSDP/mDNS: {display_model or server[:40]}")
    if "nintendo" in blob:
        return ("console", "Nintendo", display_model or "Nintendo", f"SSDP/mDNS: {display_model or server[:40]}")
    if any(k in blob for k in ("onvif", "ipcam", "ip camera", "hikvision", "dahua", "yoosee", "netcam", "rtsp")):
        return ("camera_ip", manuf or "Câmera IP", display_model, f"SSDP/mDNS: {display_model or manuf or server[:40]}")
    if any(k in blob for k in ("smart tv", "webos", "tizen", "bravia", "chromecast", "googlecast", "android tv", "roku", "tcl", "vidaa", "dial-multiscreen")):
        brand = manuf or ("Google Cast / Android TV" if "googlecast" in blob or "chromecast" in blob else "Smart TV")
        return ("smart_tv", brand, display_model, f"SSDP/mDNS: {display_model or brand}")
    if any(k in blob for k in ("iphone", "ipad", "companion-link", "airplay")):
        brand = "Apple (iPhone / iPad)" if ("iphone" in blob or "ipad" in blob) else "Apple"
        return ("phone", brand, display_model, f"mDNS: {', '.join(mdns_labels[:2])}")
    if any(k in blob for k in ("_ipp", "printer", "epson", "brother", "laserjet", "deskjet", "ecotank")):
        return ("printer", manuf or "Impressora", display_model, f"mDNS/SSDP: {display_model or manuf}")
    if any(k in blob for k in ("internetgatewaydevice", "wanipconnection", "router", "archer", "deco", "mikrotik", "fritz")):
        return ("router", manuf or "Roteador", display_model, f"UPnP: {display_model or manuf or 'Gateway'}")
    if "_amzn-wplay" in blob:
        return ("firetv", "Amazon (Fire TV / Echo)", display_model or "Whisperplay", "mDNS: _amzn-wplay")
    return None


def classify_all_lan_devices(adguard_client: Any | None = None) -> dict[str, Any]:
    """Run all 5 discovery layers and classify every known device in the LAN database."""
    devices = db.list_lan_devices()
    if not devices:
        return {"ok": True, "classified": 0, "devices": []}

    gw_ip = detect_default_gateway()
    wifi_inv = db.list_wifi_inventory()
    # First 5 octets (or OUI+2) of legitimate Wi-Fi AP BSSIDs often match the mesh node's Ethernet MAC!
    mesh_prefixes = {i["bssid"].lower()[:14] for i in wifi_inv if len(i.get("bssid", "")) >= 14}

    # Layer 1 & 2: Multicast SSDP + mDNS concurrently with Layer 5 DNS fetch
    ssdp_map: dict[str, dict[str, str]] = {}
    mdns_map: dict[str, list[str]] = {}
    dns_map: dict[str, set[str]] = {}
    with ThreadPoolExecutor(max_workers=3) as pool:
        f_ssdp = pool.submit(discover_ssdp, 2.0)
        f_mdns = pool.submit(discover_mdns, 1.6)
        f_dns = pool.submit(_collect_dns_by_ip, adguard_client)
        ssdp_map = f_ssdp.result()
        mdns_map = f_mdns.result()
        dns_map = f_dns.result()

    # Only actively probe devices seen in the last 24h on private IPs
    now = int(time.time())
    active_ips = sorted({
        d["ip"]
        for d in devices
        if d.get("ip") and (now - int(d.get("last_seen") or 0)) <= 86400
    })

    # Layer 3 & 4: NetBIOS + Signature Ports concurrently across active LAN IPs
    nb_map: dict[str, str] = {}
    ports_map: dict[str, list[int]] = {}
    with ThreadPoolExecutor(max_workers=16) as pool:
        f_nb = {pool.submit(query_netbios_name, ip): ip for ip in active_ips}
        f_pt = {pool.submit(_probe_sig_ports_for_ip, ip): ip for ip in active_ips}
        for fut in as_completed(f_nb):
            name = fut.result()
            if name:
                nb_map[f_nb[fut]] = name
        for fut in as_completed(f_pt):
            pts = fut.result()
            if pts:
                ports_map[f_pt[fut]] = pts

    # Map each IP to its CURRENT owner (the most recently seen MAC for that IP),
    # so stale DHCP history entries never inherit live SSDP/mDNS/port probes of another device!
    current_owner_by_ip: dict[str, str] = {}
    for dev in devices:
        dip = (dev.get("ip") or "").strip()
        dmac = (dev.get("mac") or "").lower().strip()
        # devices is already ordered by last_seen DESC
        if dip and dmac and dip not in current_owner_by_ip:
            current_owner_by_ip[dip] = dmac

    classified_count = 0
    for dev in devices:
        mac = (dev.get("mac") or "").lower().strip()
        ip = (dev.get("ip") or "").strip()
        vendor = (dev.get("vendor") or "").strip()
        vendor_l = vendor.lower()
        hostname = (dev.get("hostname") or "").strip()
        notes_l = (dev.get("notes") or "").lower()

        owns_ip_now = bool(ip and current_owner_by_ip.get(ip) == mac)
        ssdp = (ssdp_map.get(ip) or {}) if owns_ip_now else {}
        mdns_lbls = (mdns_map.get(ip) or []) if owns_ip_now else []
        nb_name = nb_map.get(ip, "") if owns_ip_now else ""
        open_ports = (ports_map.get(ip) or []) if owns_ip_now else []
        domains = (dns_map.get(ip) or set()) if owns_ip_now else set()

        dtype = "unknown"
        brand = ""
        model = nb_name or ssdp.get("friendlyName") or ssdp.get("modelName") or ""
        ev_parts: list[str] = []
        conf = "baixo"

        # Rule A: Router / Mesh Node correlation
        if ip == gw_ip or "roteador" in notes_l or mac[:14] in mesh_prefixes:
            dtype = "router"
            brand = ssdp.get("manufacturer") or (vendor if vendor and "unknown" not in vendor_l else "Roteador / Nó Mesh")
            model = ssdp.get("modelName") or ("Gateway Principal" if ip == gw_ip else "Nó Mesh / AP Wi-Fi")
            ev_parts.append("Gateway padrão da LAN" if ip == gw_ip else "MAC vinculado ao inventário Wi-Fi Mesh")
            conf = "alto"

        # Rule B: SSDP / UPnP / mDNS exact identification
        if dtype == "unknown":
            sm = _classify_from_ssdp_mdns(ssdp, mdns_lbls)
            if sm:
                dtype, brand, sm_model, sm_ev = sm
                model = sm_model or model
                ev_parts.append(sm_ev)
                conf = "alto"

        # Rule C: DNS behavioral signatures (huge win for private-MAC phones, Alexa vs Fire TV, Consoles!)
        dns_hit = None
        for dom in domains:
            for sub, t_slug, b_lbl in DNS_SIGNATURES:
                if sub in dom:
                    dns_hit = (t_slug, b_lbl, dom)
                    break
            if dns_hit:
                break
        if dns_hit:
            t_slug, b_lbl, matched_dom = dns_hit
            ev_parts.append(f"DNS: {matched_dom}")
            if dtype in ("unknown", "alexa") or (dtype == "phone" and not brand):
                dtype = t_slug
                brand = b_lbl
                conf = "alto"

        # Rule D: Signature Ports
        if open_ports:
            ev_parts.append(f"Portas: {', '.join(map(str, open_ports))}")
        if 554 in open_ports and dtype in ("unknown", "smart_plug"):
            dtype = "camera_ip"
            brand = brand or (vendor if vendor and "unknown" not in vendor_l else "Câmera IP (RTSP)")
            conf = "alto"
        elif 62078 in open_ports and dtype == "unknown":
            dtype = "phone"
            brand = "Apple (iPhone / iPad)"
            conf = "alto"
        elif 6668 in open_ports and dtype == "unknown":
            dtype = "smart_plug"
            brand = brand or "Tuya / Smart Life"
            conf = "alto"
        elif (8008 in open_ports or 8009 in open_ports or 5555 in open_ports):
            if "amazon" in vendor_l:
                dtype = "firetv"
                brand = "Amazon Fire TV"
                conf = "alto"
            elif dtype == "unknown":
                dtype = "smart_tv"
                brand = brand or "Smart TV / Android TV / Cast"
                conf = "medio"
        elif (4070 in open_ports or 55442 in open_ports) and "amazon" in vendor_l and dtype != "firetv":
            dtype = "alexa"
            brand = "Amazon Alexa (Echo)"
            conf = "alto"
        elif 9100 in open_ports and dtype == "unknown":
            dtype = "printer"
            brand = brand or (vendor if vendor and "unknown" not in vendor_l else "Impressora de rede")
            conf = "alto"
        elif (445 in open_ports or 3389 in open_ports or nb_name) and dtype == "unknown":
            dtype = "pc"
            brand = brand or (vendor if vendor and "unknown" not in vendor_l else "PC Windows")
            conf = "alto" if nb_name else "medio"

        # Rule E: OUI Vendor Database
        if vendor and "unknown" not in vendor_l:
            ev_parts.append(f"OUI: {vendor}")
        if dtype == "unknown":
            for substr, t_slug, b_lbl in OUI_RULES:
                if substr in vendor_l:
                    dtype = t_slug
                    brand = b_lbl
                    conf = "alto" if t_slug in ("camera_ip", "smart_plug", "console", "printer", "nas_server") else "medio"
                    break

        # Refine Amazon vendor when neither Fire TV nor Alexa DNS/SSDP appeared yet
        if "amazon" in vendor_l and dtype == "alexa" and conf != "alto":
            # Keep honest label distinguishing Amazon Echo/FireTV when idle
            brand = "Amazon (Alexa / Fire TV)"
            if 8008 in open_ports or 8009 in open_ports or 5555 in open_ports:
                dtype = "firetv"
                brand = "Amazon Fire TV"
                conf = "alto"
            else:
                conf = "medio"

        # Rule F: Private / Locally Administered MAC (modern Android / iPhone)
        if dtype == "unknown" and is_private_mac(mac):
            dtype = "phone"
            brand = "Celular / Dispositivo móvel (MAC privado)"
            ev_parts.append("MAC aleatório (Android/iOS) — aponte o DNS da rede para o Pi para revelar a marca")
            conf = "baixo"

        if nb_name and f"NetBIOS: {nb_name}" not in ev_parts:
            ev_parts.insert(0, f"NetBIOS: {nb_name}")

        evidence_str = " • ".join(ev_parts[:4]) if ev_parts else "Sem resposta SSDP/mDNS/portas no momento"
        db.update_lan_device_fingerprint(
            mac=mac,
            device_type=dtype,
            device_brand=brand or TYPE_LABELS.get(dtype, "Desconhecido"),
            device_model=model,
            evidence=evidence_str,
            confidence=conf,
            hostname_hint=nb_name,
        )
        classified_count += 1

    updated = db.list_lan_devices()
    summary: dict[str, int] = {}
    for d in updated:
        t = d.get("device_type") or "unknown"
        summary[t] = summary.get(t, 0) + 1

    return {
        "ok": True,
        "classified": classified_count,
        "summary": summary,
        "devices": updated,
    }
