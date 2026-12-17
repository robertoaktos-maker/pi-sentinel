"""LAN device discovery and AdGuard Home DNS anomaly monitor."""

from __future__ import annotations

import base64
import json
import math
import re
import socket
import subprocess
import threading
import time
import urllib.error
import urllib.request
from collections import Counter
from datetime import datetime
from typing import Any, Callable

from . import db
from .config import load_settings
from .diagnostics import fmt_ts, is_private_mac

SUSPICIOUS_TLDS = {
    "top", "xyz", "click", "gq", "tk", "ml", "cf", "ga", "zip", "mov", "ru", "su", "pw", "cc",
}

MAC_RE = re.compile(r"^([0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}$")


def shannon_entropy(text: str) -> float:
    if not text:
        return 0.0
    counts = Counter(text)
    length = len(text)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())



BENIGN_HEURISTIC_SUFFIXES = (
    ".invalid", ".local", ".arpa", ".lan", ".home",
    "fbcdn.net", "facebook.com", "instagram.com", "whatsapp.net",
    "epicgames.com", "unrealengine.com",
    "akamaiedge.net", "akamaihd.net", "akadns.net", "edgesuite.net", "edgekey.net",
    "cloudfront.net", "amazonaws.com", "fastly.net", "cloudflare.net", "cloudflare-dns.com",
    "googleapis.com", "gstatic.com", "googleusercontent.com", "gvt1.com", "gvt2.com",
    "apple.com", "icloud.com", "aaplimg.com", "apple-dns.net", "mzstatic.com",
    "microsoft.com", "windows.com", "windowsupdate.com", "msedge.net", "office.com", "live.com",
    "netflix.com", "nflxvideo.net", "spotify.com", "scdn.co", "playstation.net", "xboxlive.com",
    "tuyaus.com", "tuyaeu.com", "tuyacn.com", "amazon.com", "a2z.com",
    "measurement-lab.org", "oaiusercontent.com", "openai.com", "chatgpt.com",
    "anthropic.com", "claude.ai", "on.aws", "railway.app", "vercel.app",
    "pages.dev", "workers.dev", "cloudflareinsights.com", "cloudflare.com",
    "github.com", "githubusercontent.com", "google.com", "youtube.com",
    "ytimg.com", "ggpht.com", "globo.com", "uol.com.br", "mercadolivre.com.br",
    "ifood.com.br", "amplitude.com", "sentry.io", "aws.dev", "capcutstatic.com", "mux.com", "tiktokcdn.com", "byteoversea.com",
    "run.app", "googlevideo.com", "azure.net", "azurefd.net", "azureedge.net", "datadoghq.com", "datadoghq.eu", "online-metrix.net", "pangle.io", "nu.international", "nubank.com.br", "mercadopago.com", "mercadolibre.com", "tiktokv.com", "tiktok.com", "doubleclick.net", "googlesyndication.com", "crashlytics.com", "app-measurement.com", "firebaseio.com", "cdn-apple.com", "whatsapp.com", "fb.com", "fbsbx.com", "office365.com", "bing.com", "live.net", "xbox.com", "akamai.net", "akamaized.net", "fastly.com", "jsdelivr.net", "unpkg.com", "docker.io", "npmjs.org", "pypi.org", "gvt3.com", "snapchat.com", "ibytedtos.com", "tiktokcdn-us.com", "scorecardresearch.com", "yamaexchange.com", "userpilot.io", "clarity.ms", "criteo.com", "taboola.com", "outbrain.com", "adsrvr.org", "pubmatic.com", "rubiconproject.com", "openx.net", "adnxs.com",
)

def score_domain(domain: str) -> tuple[float, list[str]]:
    d_chk = (domain or "").strip().lower().rstrip(".")
    if any(d_chk == suf or d_chk.endswith("." + suf) or (suf.startswith(".") and d_chk.endswith(suf)) for suf in BENIGN_HEURISTIC_SUFFIXES):
        return 0.0, []
    """Heuristic suspicion score (0..10) for DNS domain names (DGA / exfil)."""
    d = domain.lower().strip(".")
    if not d or "." not in d:
        return 0.0, []

    parts = d.split(".")
    tld = parts[-1]
    labels = parts[:-1]
    reasons: list[str] = []
    score = 0.0

    # Ignore well-known benign reverse/local domains
    if tld in ("local", "lan", "arpa", "home", "internal"):
        return 0.0, []

    longest = max(labels, key=len) if labels else ""
    ent = shannon_entropy(longest)

    if len(longest) >= 18 and ent >= 3.85:
        score += 4.5
        reasons.append(f"alta entropia ({ent:.2f}) em subdomínio longo ({len(longest)} chars)")
    elif len(longest) >= 14 and ent >= 4.05:
        score += 3.5
        reasons.append(f"entropia suspeita ({ent:.2f}) — possível DGA")

    if len(d) > 65:
        score += 2.5
        reasons.append(f"domínio muito longo ({len(d)} chars — possível tunneling DNS)")

    digit_ratio = sum(ch.isdigit() for ch in longest) / max(len(longest), 1)
    if len(longest) >= 12 and digit_ratio >= 0.45:
        score += 2.0
        reasons.append("alta proporção de dígitos aleatórios")

    if tld in SUSPICIOUS_TLDS and score > 0:
        score += 1.5
        reasons.append(f"TLD frequentemente abusado (.{tld})")

    return min(score, 10.0), reasons


def _resolve_hostname(ip: str) -> str:
    try:
        host, _, _ = socket.gethostbyaddr(ip)
        return host
    except Exception:
        return ""


class AdGuardClient:
    """Minimal AdGuard Home HTTP API client."""

    def __init__(self, url: str, user: str = "", password: str = "") -> None:
        self.base_url = url.rstrip("/")
        self.user = user
        self.password = password

    def _headers(self) -> dict[str, str]:
        headers = {"Accept": "application/json"}
        if self.user or self.password:
            token = base64.b64encode(f"{self.user}:{self.password}".encode()).decode()
            headers["Authorization"] = f"Basic {token}"
        return headers

    def _request(self, method: str, path: str, body: dict[str, Any] | None = None, timeout: float = 6) -> Any:
        data = json.dumps(body).encode("utf-8") if body is not None else None
        headers = self._headers()
        if data is not None:
            headers["Content-Type"] = "application/json"
        req = urllib.request.Request(
            f"{self.base_url}{path}", data=data, headers=headers, method=method
        )
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read().decode("utf-8", errors="replace").strip()
            if not raw:
                return {}
            if raw[0] in ("{", "["):
                return json.loads(raw)
            return {"raw": raw}

    def status(self) -> dict[str, Any]:
        return self._request("GET", "/control/status")

    def stats(self) -> dict[str, Any]:
        return self._request("GET", "/control/stats")

    def querylog(self, limit: int = 100, search: str = "") -> list[dict[str, Any]]:
        from urllib.parse import quote
        qs = f"limit={limit}"
        if search:
            qs += f"&search={quote(search)}"
        res = self._request("GET", f"/control/querylog?{qs}")
        return res.get("data", []) if isinstance(res, dict) else []

    def block_domain(self, domain: str) -> dict[str, Any]:
        domain = domain.strip().lower().lstrip(".")
        filt = self._request("GET", "/control/filtering/status")
        rules: list[str] = list(filt.get("user_rules") or [])
        rule = f"||{domain}^"
        if rule not in rules:
            rules.append(rule)
            self._request("POST", "/control/filtering/set_rules", {"rules": rules})
        return {"blocked": True, "rule": rule, "total_user_rules": len(rules)}

    def unblock_domain(self, domain: str) -> dict[str, Any]:
        domain = domain.strip().lower().lstrip(".")
        filt = self._request("GET", "/control/filtering/status")
        rules: list[str] = list(filt.get("user_rules") or [])
        rule = f"||{domain}^"
        cleaned = [r for r in rules if r.strip().lower() != rule]
        removed = len(rules) - len(cleaned)
        if removed > 0:
            self._request("POST", "/control/filtering/set_rules", {"rules": cleaned})
            self.clear_cache()
        return {"blocked": False, "removed": removed, "rule": rule, "total_user_rules": len(cleaned)}

    def allow_domain(self, domain: str) -> dict[str, Any]:
        """Whitelist a domain in AdGuard Home (@@||domain^$important) and clear any conflicting block."""
        domain = re.sub(r"^https?://", "", (domain or "").strip().lower()).split("/")[0].split(":")[0].lstrip(".")
        filt = self._request("GET", "/control/filtering/status")
        rules: list[str] = list(filt.get("user_rules") or [])
        block_rule = f"||{domain}^"
        allow_rule = f"@@||{domain}^$important"
        rules = [
            r for r in rules
            if r.strip().lower() not in (block_rule, f"@@||{domain}^")
        ]
        if allow_rule not in rules:
            rules.append(allow_rule)
        self._request("POST", "/control/filtering/set_rules", {"rules": rules})
        self.clear_cache()
        return {"allowed": True, "domain": domain, "rule": allow_rule, "total_user_rules": len(rules)}

    def remove_user_rule(self, rule_or_domain: str) -> dict[str, Any]:
        raw = (rule_or_domain or "").strip().lower()
        dom = re.sub(r"^https?://", "", raw).split("/")[0].split(":")[0].lstrip(".")
        filt = self._request("GET", "/control/filtering/status")
        rules: list[str] = list(filt.get("user_rules") or [])
        targets = {raw, f"||{dom}^", f"@@||{dom}^", f"@@||{dom}^$important"}
        cleaned = [r for r in rules if r.strip().lower() not in targets]
        removed = len(rules) - len(cleaned)
        if removed > 0:
            self._request("POST", "/control/filtering/set_rules", {"rules": cleaned})
            self.clear_cache()
        return {"removed": removed, "total_user_rules": len(cleaned)}

    def list_custom_rules(self) -> dict[str, Any]:
        filt = self._request("GET", "/control/filtering/status")
        rules: list[str] = list(filt.get("user_rules") or [])
        allowed: list[dict[str, str]] = []
        blocked: list[dict[str, str]] = []
        for r in rules:
            s = r.strip()
            if not s or s.startswith("!") or "$dnsrewrite=" in s or "$client=" in s:
                continue
            m_allow = re.match(r"^@@\|\|([^/^$]+)\^", s, re.I)
            m_block = re.match(r"^\|\|([^/^$]+)\^", s, re.I)
            if m_allow:
                allowed.append({"domain": m_allow.group(1).lower(), "rule": s})
            elif m_block:
                blocked.append({"domain": m_block.group(1).lower(), "rule": s})
        return {"allowed": allowed, "blocked": blocked, "total": len(allowed) + len(blocked)}

    DOH_BYPASS_URL = "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/adblock/doh.txt"
    DOH_BYPASS_NAME = "Pi-Sentinel Anti-Bypass DNS (DoH/DoT/DoQ)"

    def get_doh_bypass_status(self) -> dict[str, Any]:
        filt = self._request("GET", "/control/filtering/status")
        for f in filt.get("filters") or []:
            if (f.get("url") or "").strip() == self.DOH_BYPASS_URL:
                return {
                    "online": True,
                    "installed": True,
                    "enabled": bool(f.get("enabled")),
                    "rules_count": int(f.get("rules_count") or 0),
                    "name": f.get("name") or self.DOH_BYPASS_NAME,
                }
        return {
            "online": True,
            "installed": False,
            "enabled": False,
            "rules_count": 0,
            "name": self.DOH_BYPASS_NAME,
        }

    def set_doh_bypass(self, enable: bool) -> dict[str, Any]:
        st = self.get_doh_bypass_status()
        if enable:
            if not st["installed"]:
                self._request(
                    "POST",
                    "/control/filtering/add_url",
                    {"name": self.DOH_BYPASS_NAME, "url": self.DOH_BYPASS_URL, "whitelist": False},
                    timeout=35,
                )
            elif not st["enabled"]:
                self._request(
                    "POST",
                    "/control/filtering/set_url",
                    {
                        "url": self.DOH_BYPASS_URL,
                        "whitelist": False,
                        "data": {"name": st["name"], "url": self.DOH_BYPASS_URL, "enabled": True},
                    },
                    timeout=15,
                )
        else:
            if st["installed"] and st["enabled"]:
                self._request(
                    "POST",
                    "/control/filtering/set_url",
                    {
                        "url": self.DOH_BYPASS_URL,
                        "whitelist": False,
                        "data": {"name": st["name"], "url": self.DOH_BYPASS_URL, "enabled": False},
                    },
                    timeout=15,
                )
        self.clear_cache()
        return self.get_doh_bypass_status()

    def get_blocked_services(self) -> dict[str, Any]:
        """Get currently blocked service IDs from AdGuard Home (v0.107.30+ / v1.x)."""
        try:
            res = self._request("GET", "/control/blocked_services/get")
            if isinstance(res, dict):
                return {
                    "ids": list(res.get("ids") or []),
                    "schedule": res.get("schedule") or {"time_zone": "Local"},
                }
        except Exception:
            pass
        # Legacy fallback
        try:
            ids = self._request("GET", "/control/blocked_services/list")
            if isinstance(ids, list):
                return {"ids": ids, "schedule": {"time_zone": "Local"}}
        except Exception:
            pass
        return {"ids": [], "schedule": {"time_zone": "Local"}}

    def set_blocked_services(self, ids: list[str], schedule: dict[str, Any] | None = None) -> dict[str, Any]:
        """Update blocked services list in AdGuard Home."""
        clean_ids = sorted({str(x).strip().lower() for x in ids if str(x).strip()})
        sched = schedule or {"time_zone": "Local"}
        try:
            self._request("PUT", "/control/blocked_services/update", {"ids": clean_ids, "schedule": sched})
            return {"ok": True, "ids": clean_ids}
        except Exception:
            self._request("POST", "/control/blocked_services/set", clean_ids)
            return {"ok": True, "ids": clean_ids}

    def list_available_services(self) -> list[dict[str, str]]:
        """Return lightweight catalog of blockable services (id + name)."""
        try:
            res = self._request("GET", "/control/blocked_services/all")
            items = res.get("blocked_services", []) if isinstance(res, dict) else []
            return [{"id": str(i.get("id", "")), "name": str(i.get("name", ""))} for i in items if i.get("id")]
        except Exception:
            return []


    def clear_cache(self) -> bool:
        """Clear AdGuard Home DNS cache (handles empty/plain-text 200 OK)."""
        try:
            req = urllib.request.Request(
                f"{self.base_url}/control/cache_clear",
                data=b"{}",
                headers={**self._headers(), "Content-Type": "application/json"},
                method="POST",
            )
            with urllib.request.urlopen(req, timeout=5):
                return True
        except Exception:
            return False

    def set_client_quarantine_dns(
        self, client_ip: str, redirect_ip: str, enable: bool = True, extra_ips: list[str] | None = None
    ) -> dict[str, Any]:
        """Add or remove per-client DNS rewrite rules (IPv4 + IPv6 of same MAC) redirecting to Pi portal."""
        ip_s = client_ip.strip()
        red_s = redirect_ip.strip()
        all_ips = [ip_s] + [
            x.strip() for x in (extra_ips or [])
            if x and x.strip() and x.strip() != ip_s and not x.strip().lower().startswith("fe80:")
        ]
        filt = self._request("GET", "/control/filtering/status")
        rules: list[str] = list(filt.get("user_rules") or [])

        def _matches_any(rule: str) -> bool:
            if not ("$dnsrewrite=" in rule or "$dnstype=AAAA|HTTPS|SVCB" in rule):
                return False
            return any(f"'{a}'" in rule or f"|{a}" in rule or f"{a}|" in rule for a in all_ips)

        cleaned = [r for r in rules if not _matches_any(r)]
        if enable:
            for cid in all_ips:
                cleaned.append(f"||mask.icloud.com^$dnsrewrite=NXDOMAIN,client='{cid}'")
                cleaned.append(f"||mask-h2.icloud.com^$dnsrewrite=NXDOMAIN,client='{cid}'")
                cleaned.append(f"/.*/$dnsrewrite={red_s},client='{cid}'")
                cleaned.append(f"/.*/$dnstype=AAAA|HTTPS|SVCB,client='{cid}'")
        self._request("POST", "/control/filtering/set_rules", {"rules": cleaned})
        self.clear_cache()
        return {"enabled": enable, "client_ips": all_ips, "redirect_ip": red_s, "total_user_rules": len(cleaned)}


class LanAndDnsWatcher:
    """Background watcher for LAN ARP devices and AdGuard DNS anomalies."""

    def __init__(
        self,
        on_alert: Callable[[dict[str, Any]], None] | None = None,
        on_quarantine_ip_drift: Callable[[str, str], Any] | None = None,
    ) -> None:
        self.on_alert = on_alert
        self.on_quarantine_ip_drift = on_quarantine_ip_drift
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self._baseline_done = False
        self.last_lan_scan: int = 0
        self.last_dns_check: int = 0
        self.adguard_online: bool = False
        self.adguard_stats: dict[str, Any] = {}
        self._seen_dns_keys: set[str] = set()
        self._client_dns_baseline: dict[str, float] = {}
        self.recent_dns_anomalies: list[dict[str, Any]] = []
        self._last_classify_ts: float = 0.0
        self._threat_filter_map: dict[int, str] = {}
        self._threat_filter_ts: float = 0.0

    def start(self) -> None:
        if self._thread and self._thread.is_alive():
            return
        self._stop.clear()
        self._thread = threading.Thread(target=self._loop, name="lan-dns-watcher", daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()

    def _emit(self, alert: dict[str, Any] | None) -> None:
        if alert and self.on_alert:
            try:
                self.on_alert(alert)
            except Exception:
                pass

    def scan_lan_once(self) -> list[dict[str, Any]]:
        settings = load_settings()
        iface = settings.get("lan_interface", "eth0")
        found: dict[str, tuple[str, str]] = {}

        # 1) arp-scan (gives MAC + IP + OUI vendor cleanly)
        try:
            proc = subprocess.run(
                ["arp-scan", "--localnet", f"--interface={iface}", "--retry=2", "--timeout=400"],
                capture_output=True,
                text=True,
                timeout=25,
                check=False,
            )
            for line in proc.stdout.splitlines():
                parts = line.split("\t")
                if len(parts) >= 2 and MAC_RE.match(parts[1].strip()):
                    ip = parts[0].strip()
                    mac = parts[1].strip().lower()
                    vendor = parts[2].strip() if len(parts) >= 3 else ""
                    found[mac] = (ip, vendor)
        except Exception:
            pass

        # 2) Fallback / supplement from kernel neighbor table
        try:
            proc = subprocess.run(
                ["ip", "neigh", "show"], capture_output=True, text=True, timeout=5, check=False
            )
            for line in proc.stdout.splitlines():
                tokens = line.split()
                if "lladdr" in tokens:
                    idx = tokens.index("lladdr")
                    if idx + 1 < len(tokens):
                        ip = tokens[0]
                        mac = tokens[idx + 1].lower()
                        if MAC_RE.match(mac) and mac not in found:
                            found[mac] = (ip, "")
        except Exception:
            pass

        existing_count = len(db.list_lan_devices())
        is_initial = existing_count == 0 and not self._baseline_done

        active_quar_map = {
            (q.get("mac") or "").strip().lower(): (q.get("ip") or "").strip()
            for q in db.list_quarantined_devices(active_only=True)
            if q.get("mac")
        }
        for mac, (ip, vendor) in found.items():
            host = _resolve_hostname(ip)
            dev, is_new = db.upsert_lan_device(
                mac=mac,
                ip=ip,
                hostname=host,
                vendor=vendor,
                default_trusted=1 if is_initial else 0,
            )
            if mac in active_quar_map and ip and active_quar_map[mac] != ip and self.on_quarantine_ip_drift:
                try:
                    self.on_quarantine_ip_drift(mac, ip)
                except Exception:
                    pass
            if is_new and not is_initial:
                hhmm = datetime.now().strftime("%Hh%M")
                priv_mac = is_private_mac(mac)
                dhcp_name = host if (host and host != ip) else "Não informado pelo DHCP"
                is_tuya = "tuya" in (vendor or "").lower()
                if is_tuya:
                    hint = "Compare o registro Tuya com os aparelhos inteligentes cadastrados (Smart Life/Tuya)."
                elif priv_mac:
                    hint = "MAC localmente administrado (endereço Wi-Fi privado). Compare com o endereço privado nos aparelhos conhecidos."
                else:
                    hint = "Identifique o aparelho ou mantenha em investigação. Confirme o MAC no roteador antes de qualquer isolamento."

                title = f"Dispositivo novo — identificação pendente ({ip})"
                ev_dict = {
                    "ip": ip,
                    "mac": mac,
                    "mac_privado": "Sim (endereço Wi-Fi privado)" if priv_mac else "Não",
                    "fabricante_estimado": vendor or "Desconhecido",
                    "nome_dhcp": dhcp_name,
                    "primeira_observacao": fmt_ts(dev.get("first_seen")),
                    "ultima_observacao": fmt_ts(dev.get("last_seen")),
                }
                db.add_timeline_event(
                    kind="device_new",
                    severity="medium",
                    title=title,
                    question=f"Observado às {hhmm}. {hint}",
                    evidence=ev_dict,
                    entity_type="lan_device",
                    entity_id=mac,
                    status="open",
                    source_id=f"tl_lan_new_{mac}",
                    dedupe_seconds=1800,
                    sensor="lan_arp_watcher",
                    category="inventario",
                    confidence="observado",
                    impact="Sem evidência de impacto operacional",
                    situation="em_analise",
                )
                alert = db.add_alert(
                    category="LAN",
                    severity="medium",
                    title=title,
                    details=(
                        f"Observado às {hhmm}. {hint}\n"
                        f"IP: {ip} | MAC: {mac} | Fabricante: {vendor or 'Desconhecido'} | DHCP: {dhcp_name}"
                    ),
                    source_id=f"lan_new_{mac}",
                    dedupe_seconds=1800,
                )
                if alert:
                    alert.update({
                        "event_category": "inventario",
                        "confidence": "observado",
                        "impact": "Sem evidência de impacto operacional",
                        "situation": "em_analise",
                        "next_action": hint,
                    })
                self._emit(alert)

        self._baseline_done = True
        self.last_lan_scan = int(time.time())
        return db.list_lan_devices()

    def get_adguard_client(self) -> AdGuardClient:
        s = load_settings()
        return AdGuardClient(
            s.get("adguard_url", "http://127.0.0.1:3000"),
            s.get("adguard_user", "vision"),
            s.get("adguard_pass", ""),
        )

    def _refresh_threat_filters(self, client: AdGuardClient) -> dict[int, str]:
        now_t = time.time()
        if self._threat_filter_map and (now_t - self._threat_filter_ts) < 900:
            return self._threat_filter_map
        keywords = ("malware", "phishing", "threat", "hacked", "ransomware", "urlhaus", "scam", "botnet")
        try:
            fs = client._request("GET", "/control/filtering/status")
            fmap: dict[int, str] = {}
            for flt in (fs.get("filters") or []):
                if not flt.get("enabled"):
                    continue
                name = str(flt.get("name") or "")
                fid = flt.get("id")
                if fid is not None and any(k in name.lower() for k in keywords):
                    fmap[int(fid)] = name
            self._threat_filter_map = fmap
            self._threat_filter_ts = now_t
        except Exception:
            pass
        return self._threat_filter_map

    def _resolve_client_label(self, client_ip: str) -> str:
        ip_s = (client_ip or "").strip()
        if not ip_s:
            return "desconhecido"
        devs = db.list_lan_devices()
        for d in devs:
            if (d.get("ip") or "").strip() == ip_s:
                return d.get("notes") or d.get("device_model") or d.get("hostname") or d.get("vendor") or ip_s
        if ":" in ip_s:
            try:
                out = subprocess.check_output(["ip", "-6", "neigh", "show", ip_s], text=True, timeout=1.5)
                parts = out.split()
                if "lladdr" in parts:
                    idx = parts.index("lladdr")
                    if idx + 1 < len(parts):
                        mac = parts[idx + 1].lower()
                        for d in devs:
                            if (d.get("mac") or "").lower() == mac:
                                name = d.get("notes") or d.get("device_model") or d.get("hostname") or d.get("vendor") or mac
                                return f"{name} ({d.get('ip') or ip_s})"
            except Exception:
                pass
        return ip_s

    def check_dns_once(self) -> dict[str, Any]:
        client = self.get_adguard_client()
        try:
            stats = client.stats()
            self.adguard_online = True
            self.adguard_stats = {
                "num_dns_queries": stats.get("num_dns_queries", 0),
                "num_blocked_filtering": stats.get("num_blocked_filtering", 0),
                "num_replaced_safebrowsing": stats.get("num_replaced_safebrowsing", 0),
                "avg_processing_time": stats.get("avg_processing_time", 0),
                "series_24h": (stats.get("dns_queries") or [])[-24:],
                "blocked_24h": (stats.get("blocked_filtering") or [])[-24:],
            }
            threat_fmap = self._refresh_threat_filters(client)
            logs = client.querylog(limit=200)
            # Per-client behavioral anomaly scan over the last 5 minutes
            self._analyze_dns_behavior(logs)
            for item in logs:
                q = item.get("question") or {}
                domain = (q.get("name") or "").strip().lower().rstrip(".")
                cli = item.get("client") or "desconhecido"
                ts_str = item.get("time") or ""
                reason_ag = item.get("reason") or ""
                key = f"{ts_str}|{cli}|{domain}"
                if not domain or key in self._seen_dns_keys:
                    continue
                self._seen_dns_keys.add(key)
                if len(self._seen_dns_keys) > 2000:
                    self._seen_dns_keys.clear()

                # Real-time Threat Intelligence / Phishing / SafeBrowsing / Upstream Malware Sinkhole detector
                is_sb = reason_ag == "FilteredSafeBrowsing"
                matched_feeds: list[str] = []
                for rule_obj in (item.get("rules") or []):
                    fid = rule_obj.get("filter_list_id")
                    if fid is not None and int(fid) in threat_fmap:
                        fname = threat_fmap[int(fid)]
                        if fname not in matched_feeds:
                            matched_feeds.append(fname)

                ans_vals = [str(a.get("value") or "").strip() for a in (item.get("answer") or [])]
                is_upstream_malware = (
                    reason_ag in ("NotFilteredNotFound", "")
                    and bool(ans_vals)
                    and all(v in ("0.0.0.0", "::") for v in ans_vals)
                    and (q.get("type") or "").upper() in ("A", "AAAA")
                )

                if is_sb or matched_feeds or is_upstream_malware:
                    hhmm = datetime.now().strftime("%Hh%M")
                    dev_label = self._resolve_client_label(cli)
                    if is_sb:
                        feed_label = "AdGuard Safe Browsing"
                    elif matched_feeds:
                        feed_label = ", ".join(matched_feeds)
                    else:
                        feed_label = "Upstream Anti-Malware (Cloudflare Security / Quad9)"
                    db.add_dns_event(cli, domain, f"Ameaça bloqueada ({feed_label})", 9.0, blocked=True)
                    title = f"🛡️ Ameaça bloqueada ({dev_label}): {domain}"
                    details = (
                        f"Aparelho: {dev_label} ({cli})\n"
                        f"Domínio malicioso/phishing: {domain}\n"
                        f"Escudo: {feed_label}\n"
                        f"Ação: Conexão bloqueada automaticamente antes de abrir!"
                    )
                    ev = db.add_timeline_event(
                        kind="dns_threat",
                        severity="high",
                        title=title,
                        question=f"O aparelho {dev_label} tentou acessar {domain} às {hhmm}, mas foi bloqueado por {feed_label}.",
                        evidence={
                            "aparelho": dev_label,
                            "cliente_ip": cli,
                            "dominio": domain,
                            "escudo": feed_label,
                            "adguard": reason_ag,
                        },
                        entity_type="domain",
                        entity_id=domain,
                        status="resolved",
                        source_id=f"tl_threat_{cli}_{domain}",
                        dedupe_seconds=43200,
                        sensor="adguard_threat_shield",
                        category="seguranca",
                        confidence="confirmado",
                        impact=f"Possível golpe/phishing ou malware barrado automaticamente para {dev_label}.",
                        situation="resolvido",
                    )
                    alert = db.add_alert(
                        category="SECURITY",
                        severity="high",
                        title=title,
                        details=details,
                        source_id=f"threat_{cli}_{domain}",
                        dedupe_seconds=43200,
                    )
                    if alert:
                        try:
                            db.acknowledge_alert(int(alert["id"]))
                        except Exception:
                            pass
                        alert.update({
                            "event_category": "seguranca",
                            "confidence": "confirmado",
                            "impact": f"Acesso a domínio de malware/phishing barrado para {dev_label}.",
                            "situation": "resolvido",
                            "next_action": "Se ninguém clicou intencionalmente nesse link, verifique o aparelho quanto a extensões ou apps suspeitos.",
                            "timeline_event_id": ev["id"] if ev else None,
                        })
                        self._emit(alert)
                    continue

                score, reasons = score_domain(domain)
                blocked = reason_ag.startswith("Filtered")
                is_malware_block = reason_ag in (
                    "FilteredSafeBrowsing",
                    "FilteredBlackList",
                ) and score >= 4.5

                if score >= 6.5 or is_malware_block:
                    reason_txt = "; ".join(reasons) if reasons else reason_ag
                    hhmm = datetime.now().strftime("%Hh%M")
                    db.add_dns_event(cli, domain, reason_txt, score, blocked=blocked)
                    db.add_timeline_event(
                        kind="dns_block" if blocked else "dns_suspicious",
                        severity="high" if score >= 7.5 else "medium",
                        title=f"{'Consulta DNS bloqueada' if blocked else 'Domínio DNS suspeito'}: {domain}",
                        question=f"Consulta partiu de {cli} às {hhmm}. Sinal observado: {reason_txt}.",
                        evidence={
                            "cliente": cli,
                            "dominio": domain,
                            "score": round(score, 1),
                            "sinal": reason_txt,
                            "adguard": reason_ag or "Permitido",
                        },
                        entity_type="domain",
                        entity_id=domain,
                        status="resolved" if blocked else "open",
                        source_id=f"tl_dns_{domain}",
                        dedupe_seconds=43200 if blocked else 3600,
                        sensor="adguard_dns_watcher",
                        category="seguranca",
                        confidence="confirmado" if blocked else "suspeito",
                        impact=f"Consulta DNS originada do IP {cli}.",
                        situation="resolvido" if blocked else "em_analise",
                    )
                    if not blocked:
                        alert = db.add_alert(
                            category="DNS",
                            severity="high" if score >= 7.5 else "medium",
                            title=f"Domínio DNS suspeito às {hhmm}: {domain}",
                            details=(
                                f"Cliente: {cli}\nDomínio: {domain}\nScore heurístico: {score:.1f}/10\n"
                                f"Motivos: {reason_txt}\nStatus AdGuard: {reason_ag or 'Permitido'}"
                            ),
                            source_id=f"dns_{domain}",
                            dedupe_seconds=3600,
                        )
                        self._emit(alert)
        except (urllib.error.URLError, Exception):
            self.adguard_online = False
        self.last_dns_check = int(time.time())
        return {"online": self.adguard_online, "stats": self.adguard_stats}

    def _analyze_dns_behavior(self, logs: list[dict[str, Any]]) -> None:
        """Detect per-client DNS spikes and bursts of blocked queries (IoT/malware signal)."""
        now_ts = time.time()
        window_sec = 300
        per_client_total: Counter[str] = Counter()
        per_client_blocked: Counter[str] = Counter()
        per_client_domains: dict[str, Counter[str]] = {}

        for item in logs:
            cli = (item.get("client") or "").strip()
            if not cli or cli in ("127.0.0.1", "::1"):
                continue
            ts_raw = item.get("time") or ""
            try:
                # Parse ISO8601 timestamp (handles trailing Z or fractional nanoseconds)
                clean_ts = re.sub(r"\.\d+", "", ts_raw.replace("Z", "+00:00"))
                item_ts = datetime.fromisoformat(clean_ts).timestamp()
                if now_ts - item_ts > window_sec:
                    continue
            except Exception:
                pass
            dom = ((item.get("question") or {}).get("name") or "").strip().lower().rstrip(".")
            reason_ag = str(item.get("reason") or "")
            per_client_total[cli] += 1
            if reason_ag.startswith("Filtered"):
                per_client_blocked[cli] += 1
            if dom:
                per_client_domains.setdefault(cli, Counter())[dom] += 1

        # Map IPs to known LAN device labels
        ip_to_dev = {d.get("ip"): d for d in db.list_lan_devices() if d.get("ip")}
        hhmm = datetime.now().strftime("%Hh%M")

        for cli, total in per_client_total.items():
            prev_ema = self._client_dns_baseline.get(cli)
            if prev_ema is None:
                self._client_dns_baseline[cli] = float(total)
            else:
                self._client_dns_baseline[cli] = prev_ema * 0.8 + total * 0.2

            dev = ip_to_dev.get(cli) or {}
            dev_label = dev.get("notes") or dev.get("hostname") or dev.get("vendor") or cli
            top_doms = [f"{d} ({c}x)" for d, c in (per_client_domains.get(cli) or Counter()).most_common(5)]

            if cli in ("192.168.0.1", "fe80::1", "127.0.0.1", "::1"):
                continue
            is_spike = (prev_ema is not None and total >= 300 and total >= max(prev_ema * 5.0, 300)) or total >= 600
            blocked_cnt = per_client_blocked.get(cli, 0)
            is_block_burst = blocked_cnt >= 250

            if is_spike or is_block_burst:
                kind_tag = "block_burst" if is_block_burst else "spike"
                desc = (
                    f"{blocked_cnt} consultas bloqueadas em 5 min"
                    if is_block_burst
                    else f"{total} consultas DNS em 5 min (média usual ~{round(prev_ema or total)})"
                )
                anom = {
                    "ts": int(now_ts),
                    "client": cli,
                    "device": dev_label,
                    "mac": dev.get("mac", ""),
                    "type": kind_tag,
                    "total_5m": total,
                    "blocked_5m": blocked_cnt,
                    "top_domains": top_doms,
                    "summary": desc,
                }
                self.recent_dns_anomalies = ([anom] + [a for a in self.recent_dns_anomalies if not (a["client"] == cli and a["type"] == kind_tag)])[:20]

                title = f"Anomalia DNS em {dev_label} ({cli}): {desc}"
                ev = db.add_timeline_event(
                    kind="dns_suspicious",
                    severity="high" if is_block_burst else "medium",
                    title=title,
                    question=f"Comportamento incomum às {hhmm}. Principais domínios: {', '.join(top_doms[:3])}.",
                    evidence={
                        "cliente_ip": cli,
                        "dispositivo": dev_label,
                        "mac": dev.get("mac", "Desconhecido"),
                        "consultas_5min": total,
                        "bloqueadas_5min": blocked_cnt,
                        "top_dominios": ", ".join(top_doms),
                        "horario": fmt_ts(int(now_ts)),
                    },
                    entity_type="lan_device",
                    entity_id=dev.get("mac") or cli,
                    status="open",
                    source_id=f"dns_anom_{kind_tag}_{cli}",
                    dedupe_seconds=3600,
                    sensor="adguard_behavior_guard",
                    category="seguranca",
                    confidence="suspeito",
                    impact=f"Tráfego DNS fora do padrão originado por {dev_label} ({cli}).",
                    situation="em_analise",
                )
                alert = db.add_alert(
                    category="DNS",
                    severity="high" if is_block_burst else "medium",
                    title=title,
                    details=f"Dispositivo: {dev_label} ({cli}) | {desc}\nTop domínios: {', '.join(top_doms)}",
                    source_id=f"dns_anom_{kind_tag}_{cli}",
                    dedupe_seconds=3600,
                )
                if alert:
                    alert.update({
                        "event_category": "seguranca",
                        "confidence": "suspeito",
                        "impact": f"Tráfego DNS fora do padrão originado por {dev_label} ({cli}).",
                        "situation": "em_analise",
                        "next_action": "Verifique na aba DNS quais domínios esse aparelho está consultando e bloqueie se necessário.",
                        "last_verification": f"Janela de 5 min analisada no AdGuard às {fmt_ts(int(now_ts))}.",
                        "timeline_event_id": ev["id"] if ev else None,
                    })
                    self._emit(alert)

    def _loop(self) -> None:
        # Short initial delay so service starts cleanly
        time.sleep(2)
        while not self._stop.is_set():
            settings = load_settings()
            now_t = time.time()
            lan_iv = max(30, int(settings.get("lan_scan_interval", 60)))
            dns_iv = max(15, int(settings.get("dns_check_interval", 20)))
            if now_t - self.last_lan_scan >= lan_iv:
                try:
                    self.scan_lan_once()
                except Exception:
                    pass
            try:
                self.check_dns_once()
            except Exception:
                pass
            # Run multi-layer device classification automatically every 10 minutes
            if now_t - self._last_classify_ts >= 600:
                try:
                    from .device_classifier import classify_all_lan_devices
                    ag_cli = self.get_adguard_client() if self.adguard_online else None
                    classify_all_lan_devices(adguard_client=ag_cli)
                    self._last_classify_ts = time.time()
                except Exception:
                    pass
            self._stop.wait(min(lan_iv, dns_iv))
