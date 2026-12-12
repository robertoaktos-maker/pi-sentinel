"""Passive Wireless Intrusion Detection System (WIDS) for Pi-Sentinel.

Strictly defensive and passive: listens to 802.11 management frames in monitor mode
(or falls back to passive iw scanning) to detect Deauth/Disassoc floods, Evil Twin /
Rogue APs, encryption downgrades, and channel congestion. Never transmits attacks or
injects frames.
"""

from __future__ import annotations

import re
import socket
import struct
import subprocess
import threading
import time
from collections import defaultdict, deque
from datetime import datetime
from typing import Any, Callable

from . import db
from .config import load_settings
from .diagnostics import fmt_ts, has_security_divergence


def _mac_str(raw: bytes) -> str:
    return ":".join(f"{b:02x}" for b in raw)


def _freq_to_channel(freq: int) -> tuple[int, str]:
    if 2412 <= freq <= 2472:
        return (freq - 2407) // 5, "2.4 GHz"
    if freq == 2484:
        return 14, "2.4 GHz"
    if 5180 <= freq <= 5885:
        return (freq - 5000) // 5, "5 GHz"
    return 0, "?"


def _parse_radiotap(raw: bytes) -> tuple[int, int | None, int | None]:
    """Parse radiotap header length, channel frequency (MHz), and antenna signal (dBm)."""
    if len(raw) < 8 or raw[0] != 0:
        return 0, None, None
    rt_len = struct.unpack_from("<H", raw, 2)[0]
    if rt_len < 8 or rt_len > len(raw):
        return 0, None, None

    present = struct.unpack_from("<I", raw, 4)[0]
    offset = 8
    # Skip extended present words if bit 31 is set
    cur_present = present
    while (cur_present & 0x80000000) and offset + 4 <= rt_len:
        cur_present = struct.unpack_from("<I", raw, offset)[0]
        offset += 4

    freq: int | None = None
    rssi: int | None = None

    def align(pos: int, a: int) -> int:
        rem = pos % a
        return pos if rem == 0 else pos + (a - rem)

    # Bit 0: TSFT (8B, align 8)
    if present & (1 << 0):
        offset = align(offset, 8) + 8
    # Bit 1: Flags (1B, align 1)
    if present & (1 << 1):
        offset += 1
    # Bit 2: Rate (1B, align 1)
    if present & (1 << 2):
        offset += 1
    # Bit 3: Channel (4B: uint16 freq, uint16 flags, align 2)
    if present & (1 << 3):
        offset = align(offset, 2)
        if offset + 4 <= rt_len:
            freq = struct.unpack_from("<H", raw, offset)[0]
        offset += 4
    # Bit 4: FHSS (2B, align 2)
    if present & (1 << 4):
        offset = align(offset, 2) + 2
    # Bit 5: dBm Antenna Signal (int8, align 1)
    if present & (1 << 5):
        if offset + 1 <= rt_len:
            rssi = struct.unpack_from("<b", raw, offset)[0]
        offset += 1

    return rt_len, freq, rssi


def _parse_beacon_ies(frame: bytes) -> tuple[str, int, str]:
    """Extract (ssid, ds_channel, encryption) from Beacon/ProbeResp 802.11 frame."""
    if len(frame) < 36:
        return "", 0, "Desconhecida"
    cap = struct.unpack_from("<H", frame, 34)[0]
    privacy = bool(cap & 0x0010)

    ssid = ""
    ds_channel = 0
    has_wpa1 = False
    has_wpa2 = False
    has_wpa3 = False

    pos = 36
    flen = len(frame)
    while pos + 2 <= flen:
        tag = frame[pos]
        tlen = frame[pos + 1]
        val_start = pos + 2
        val_end = val_start + tlen
        if val_end > flen:
            break
        val = frame[val_start:val_end]
        if tag == 0:
            try:
                ssid = val.decode("utf-8", errors="replace").replace("\x00", "").strip()
            except Exception:
                ssid = ""
        elif tag == 3 and tlen >= 1:
            ds_channel = val[0]
        elif tag == 48:
            # RSN IE: check AKM suite OUI for SAE (WPA3)
            if b"\x00\x0f\xac\x08" in val or b"\x00\x0f\xac\x18" in val:
                has_wpa3 = True
            if b"\x00\x0f\xac\x02" in val or b"\x00\x0f\xac\x06" in val or not has_wpa3:
                has_wpa2 = True
        elif tag == 221 and val.startswith(b"\x00\x50\xf2\x01"):
            has_wpa1 = True
        pos = val_end

    if has_wpa3 and has_wpa2:
        enc = "WPA2/WPA3"
    elif has_wpa3:
        enc = "WPA3"
    elif has_wpa2:
        enc = "WPA2"
    elif has_wpa1:
        enc = "WPA"
    elif privacy:
        enc = "WEP"
    else:
        enc = "Aberta"

    return ssid, ds_channel, enc


class PassiveWifiWIDS:
    """Passive Wi-Fi monitor (WIDS) on dedicated USB Wi-Fi adapter (wlan1)."""

    def __init__(self, on_alert: Callable[[dict[str, Any]], None] | None = None) -> None:
        self.on_alert = on_alert
        self._stop = threading.Event()
        self._sniffer_thread: threading.Thread | None = None
        self._hopper_thread: threading.Thread | None = None

        self.mode: str = "initializing"  # monitor | scan_fallback | offline
        self.interface: str = load_settings().get("wifi_interface", "wlan1")
        self.current_channel: int = 0
        self.supported_channels: list[int] = [1, 6, 11]
        self.frames_seen: int = 0
        self.deauth_events_total: int = 0
        self.last_error: str = ""

        self._deauth_window: dict[str, deque[float]] = defaultdict(deque)
        self._ap_cache_last_db: dict[str, float] = {}

    def start(self) -> None:
        if self._sniffer_thread and self._sniffer_thread.is_alive():
            return
        self._stop.clear()
        self._sniffer_thread = threading.Thread(
            target=self._run, name="wifi-wids-sniffer", daemon=True
        )
        self._sniffer_thread.start()

    def stop(self) -> None:
        self._stop.set()

    def status(self) -> dict[str, Any]:
        return {
            "interface": self.interface,
            "mode": self.mode,
            "current_channel": self.current_channel,
            "supported_channels_count": len(self.supported_channels),
            "frames_seen": self.frames_seen,
            "deauth_events_total": self.deauth_events_total,
            "last_error": self.last_error,
        }

    def _emit(self, alert: dict[str, Any] | None) -> None:
        if alert and self.on_alert:
            try:
                self.on_alert(alert)
            except Exception:
                pass

    def _discover_channels(self, iface: str) -> list[int]:
        channels: list[int] = []
        try:
            info = subprocess.run(
                ["iw", "dev", iface, "info"], capture_output=True, text=True, timeout=5, check=False
            ).stdout
            m = re.search(r"wiphy\s+(\d+)", info)
            if not m:
                return [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11]
            phy = f"phy{m.group(1)}"
            out = subprocess.run(
                ["iw", phy, "channels"], capture_output=True, text=True, timeout=5, check=False
            ).stdout
            for line in out.splitlines():
                if "disabled" in line.lower() or "no ir" in line.lower():
                    continue
                cm = re.search(r"MHz\s+\[(\d+)\]", line)
                if cm:
                    ch = int(cm.group(1))
                    if ch not in channels:
                        channels.append(ch)
        except Exception:
            pass
        return channels or [1, 6, 11, 2, 3, 4, 5, 7, 8, 9, 10]

    def _enable_monitor_mode(self, iface: str) -> bool:
        try:
            subprocess.run(["ip", "link", "set", iface, "down"], check=True, timeout=5)
            r = subprocess.run(
                ["iw", "dev", iface, "set", "type", "monitor"],
                capture_output=True,
                text=True,
                timeout=5,
                check=False,
            )
            if r.returncode != 0:
                subprocess.run(["ip", "link", "set", iface, "up"], check=False, timeout=5)
                self.last_error = r.stderr.strip() or "Falha ao ativar modo monitor"
                return False
            subprocess.run(["ip", "link", "set", iface, "up"], check=True, timeout=5)
            self.last_error = ""
            return True
        except Exception as exc:
            self.last_error = str(exc)
            return False

    def _channel_hopper(self, iface: str) -> None:
        idx = 0
        while not self._stop.is_set() and self.mode == "monitor":
            ch = self.supported_channels[idx % len(self.supported_channels)]
            idx += 1
            try:
                r = subprocess.run(
                    ["iw", "dev", iface, "set", "channel", str(ch)],
                    capture_output=True,
                    timeout=3,
                    check=False,
                )
                if r.returncode == 0:
                    self.current_channel = ch
            except Exception:
                pass
            self._stop.wait(0.65)

    def _check_evil_twin(self, bssid: str, ssid: str, channel: int, enc: str, prev_enc: str | None) -> None:
        if not ssid or ssid == "<Oculta>":
            return
        inventory = db.list_wifi_inventory(ssid)
        trusted_aps = db.list_trusted_wifi_aps()
        trusted_by_ssid: dict[str, set[str]] = defaultdict(set)
        expected_sec_by_ssid: dict[str, list[str]] = defaultdict(list)
        trusted_bssids: set[str] = set()

        for inv in inventory:
            ib = inv["bssid"].lower()
            trusted_bssids.add(ib)
            trusted_by_ssid[ssid].add(ib)
            if inv.get("expected_security"):
                expected_sec_by_ssid[ssid].append(inv["expected_security"])

        for ap in trusted_aps:
            ab = ap["bssid"].lower()
            trusted_bssids.add(ab)
            if ap["ssid"] and ap["ssid"] != "<Oculta>":
                trusted_by_ssid[ap["ssid"]].add(ab)
                if ap.get("encryption"):
                    expected_sec_by_ssid[ap["ssid"]].append(ap["encryption"])

        for item in load_settings().get("trusted_ssids", []):
            t_ssid = (item.get("ssid") or "").strip()
            for tb in item.get("bssids") or []:
                tb_l = tb.lower().strip()
                trusted_bssids.add(tb_l)
                if t_ssid:
                    trusted_by_ssid[t_ssid].add(tb_l)

        # 1) Same SSID as a monitored network, but BSSID outside inventory
        if ssid in trusted_by_ssid and bssid not in trusted_by_ssid[ssid]:
            hhmm = datetime.now().strftime("%Hh%M")
            is_div, div_reason = has_security_divergence(enc, expected_sec_by_ssid.get(ssid, []))
            obs_aps = db.list_wifi_aps_by_ssid(ssid)
            obs_summary = "; ".join(
                f"{a['bssid']} (ch {a.get('channel')}, {a.get('band')}, {a.get('encryption')}, último {fmt_ts(a.get('last_seen'))})"
                for a in obs_aps
            )
            band = "5 GHz" if channel and channel > 14 else "2.4 GHz"

            if is_div:
                title = f"Suspeita de imitação de rede — {ssid}"
                category = "seguranca"
                confidence = "suspeito"
                severity = "critical"
                impact = f"Aparelhos buscando '{ssid}' podem tentar associação em ponto com segurança divergente ({enc})."
                question = (
                    f"BSSID não cadastrado ({bssid}) com divergência de segurança relevante ({div_reason}). "
                    "Confira a associação dos aparelhos afetados, evite este ponto durante a investigação e confirme apenas com evidência adicional."
                )
            else:
                title = f"Ponto de acesso não reconhecido — {ssid}"
                category = "inventario"
                confidence = "observado"
                severity = "medium"
                impact = "Sem evidência de divergência de segurança; pode ser repetidor, nó mesh ou segundo rádio do roteador."
                question = (
                    f"BSSID {bssid} fora do inventário em '{ssid}' às {hhmm}, com a mesma segurança ({enc}). "
                    "Compare os BSSIDs observados com o inventário do roteador, repetidor ou mesh. Evite o ponto caso não seja reconhecido."
                )

            ev_dict = {
                "ssid": ssid,
                "bssid_observado": bssid,
                "canal": channel,
                "banda": band,
                "seguranca_anunciada": enc,
                "divergencia_seguranca": div_reason or "Nenhuma divergência relevante observada",
                "bssids_no_inventario": ", ".join(sorted(trusted_by_ssid[ssid])) or "Nenhum cadastrado",
                "todos_bssids_observados": obs_summary or bssid,
                "ultima_observacao": fmt_ts(),
            }
            db.add_timeline_event(
                kind="wifi_alert",
                severity=severity,
                title=title,
                question=question,
                evidence=ev_dict,
                entity_type="wifi_ap",
                entity_id=bssid,
                status="open",
                source_id=f"tl_wifi_unrec_{ssid}_{bssid}",
                dedupe_seconds=900,
                sensor="wifi_wids_wlan1",
                category=category,
                confidence=confidence,
                impact=impact,
                situation="em_analise",
            )
            alert = db.add_alert(
                category="WIFI",
                severity=severity,
                title=title,
                details=f"{question}\nEvidências: {obs_summary}",
                source_id=f"wifi_unrec_{ssid}_{bssid}",
                dedupe_seconds=900,
            )
            if alert:
                alert.update({"event_category": category, "confidence": confidence, "impact": impact, "situation": "em_analise", "next_action": question})
            self._emit(alert)

        # 2) Trusted BSSID downgraded encryption (e.g., WPA2 -> Aberta)
        if bssid in trusted_bssids and prev_enc and prev_enc != enc:
            if enc in ("Aberta", "WEP"):
                hhmm = datetime.now().strftime("%Hh%M")
                title = f"Suspeita de imitação de rede (queda de segurança) — {ssid}"
                question = f"O BSSID {bssid} anunciou mudança de {prev_enc} para {enc} às {hhmm}. Evite associar aparelhos neste ponto até validar o roteador."
                db.add_timeline_event(
                    kind="wifi_alert",
                    severity="critical",
                    title=title,
                    question=question,
                    evidence={"ssid": ssid, "bssid": bssid, "seguranca_anterior": prev_enc, "seguranca_atual": enc, "ultima_observacao": fmt_ts()},
                    entity_type="wifi_ap",
                    entity_id=bssid,
                    status="open",
                    source_id=f"tl_downgrade_{bssid}_{enc}",
                    dedupe_seconds=900,
                    sensor="wifi_wids_wlan1",
                    category="seguranca",
                    confidence="suspeito",
                    impact=f"Segurança anunciada para '{ssid}' caiu de {prev_enc} para {enc}.",
                    situation="em_analise",
                )
                alert = db.add_alert(
                    category="WIFI",
                    severity="critical",
                    title=title,
                    details=question,
                    source_id=f"wifi_downgrade_{bssid}_{enc}",
                    dedupe_seconds=900,
                )
                if alert:
                    alert.update({"event_category": "seguranca", "confidence": "suspeito", "impact": f"Queda de {prev_enc} para {enc}", "situation": "em_analise", "next_action": question})
                self._emit(alert)

    def _handle_deauth(self, bssid: str, dst: str, src: str, subtype: int) -> None:
        now = time.time()
        settings = load_settings()
        window_sec = int(settings.get("deauth_window_sec", 10))
        threshold = int(settings.get("deauth_threshold", 15))

        self.deauth_events_total += 1
        dq = self._deauth_window[bssid]
        dq.append(now)
        while dq and (now - dq[0]) > window_sec:
            dq.popleft()

        if len(dq) >= threshold:
            kind = "Deauthentication" if subtype == 12 else "Disassociation"
            hhmm = datetime.now().strftime("%Hh%M")
            # Check if targeting a trusted AP
            trusted_bssids = {ap["bssid"].lower() for ap in db.list_trusted_wifi_aps()}
            is_ours = bssid in trusted_bssids
            sev = "critical" if is_ours else "high"
            title = (
                f"Ataque de Deauth na SUA rede às {hhmm} ({bssid})"
                if is_ours
                else f"Rajada de {kind} detectada às {hhmm} ({bssid})"
            )
            alert = db.add_alert(
                category="WIFI",
                severity=sev,
                title=title,
                details=(
                    f"Foram detectados {len(dq)} frames de {kind} em {window_sec}s.\n"
                    f"BSSID: {bssid}\nOrigem: {src}\nDestino: {dst}\nCanal: {self.current_channel}\n"
                    f"Alvo é rede marcada como confiável: {'SIM' if is_ours else 'Não'}"
                ),
                source_id=f"wifi_deauth_{bssid}",
                dedupe_seconds=120,
            )
            db.add_timeline_event(
                kind="wifi_alert",
                severity=sev,
                title=title,
                question="Rajada anormal de frames de desconexão no ar. Confira a associação dos aparelhos afetados.",
                evidence={
                    "tipo": kind,
                    "frames": len(dq),
                    "janela_seg": window_sec,
                    "bssid": bssid,
                    "origem": src,
                    "destino": dst,
                    "canal": self.current_channel,
                    "rede_no_inventario": "Sim" if is_ours else "Não",
                },
                entity_type="wifi_ap",
                entity_id=bssid,
                status="open",
                source_id=f"tl_deauth_{bssid}",
                dedupe_seconds=120,
                sensor="wifi_wids_wlan1",
                category="seguranca",
                confidence="suspeito",
                impact=f"Possível desconexão forçada de clientes no BSSID {bssid}.",
                situation="em_analise",
            )
            self._emit(alert)

    def _run_monitor_loop(self, iface: str) -> None:
        self.supported_channels = self._discover_channels(iface)
        self.mode = "monitor"
        self._hopper_thread = threading.Thread(
            target=self._channel_hopper, args=(iface,), name="wifi-hopper", daemon=True
        )
        self._hopper_thread.start()

        sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(0x0003))
        sock.bind((iface, 0))
        sock.settimeout(1.0)
        try:
            while not self._stop.is_set():
                try:
                    raw = sock.recv(4096)
                except socket.timeout:
                    continue
                except OSError as exc:
                    self.last_error = f"Socket monitor interrompido: {exc}"
                    break

                self.frames_seen += 1
                rt_len, freq, rssi = _parse_radiotap(raw)
                if rt_len <= 0 or len(raw) - rt_len < 24:
                    continue

                frame = raw[rt_len:]
                fc0 = frame[0]
                ftype = (fc0 >> 2) & 0x03
                if ftype != 0:  # Management frames only
                    continue
                subtype = (fc0 >> 4) & 0x0F

                if subtype in (12, 10):  # Deauth / Disassoc
                    dst = _mac_str(frame[4:10])
                    src = _mac_str(frame[10:16])
                    bssid = _mac_str(frame[16:22])
                    self._handle_deauth(bssid, dst, src, subtype)
                elif subtype in (8, 5):  # Beacon / Probe Response
                    bssid = _mac_str(frame[16:22])
                    now = time.time()
                    # Throttle SQLite writes per BSSID to protect SD card (max 1 write / 12s per AP)
                    if now - self._ap_cache_last_db.get(bssid, 0.0) < 12.0:
                        continue
                    ssid, ds_ch, enc = _parse_beacon_ies(frame)
                    ch, band = _freq_to_channel(freq) if freq else (0, "?")
                    final_ch = ds_ch or ch or self.current_channel
                    if band == "?" and final_ch:
                        band = "5 GHz" if final_ch > 14 else "2.4 GHz"
                    self._ap_cache_last_db[bssid] = now
                    ap, _, prev_enc = db.upsert_wifi_ap(
                        bssid=bssid,
                        ssid=ssid,
                        channel=final_ch,
                        band=band,
                        rssi=rssi,
                        encryption=enc,
                    )
                    self._check_evil_twin(bssid, ap["ssid"], final_ch, enc, prev_enc)
        finally:
            sock.close()

    def _run_scan_fallback_loop(self, iface: str) -> None:
        self.mode = "scan_fallback"
        subprocess.run(["ip", "link", "set", iface, "down"], check=False, timeout=5)
        subprocess.run(["iw", "dev", iface, "set", "type", "managed"], check=False, timeout=5)
        subprocess.run(["ip", "link", "set", iface, "up"], check=False, timeout=5)

        while not self._stop.is_set():
            try:
                out = subprocess.run(
                    ["iw", "dev", iface, "scan"],
                    capture_output=True,
                    text=True,
                    timeout=20,
                    check=False,
                ).stdout
                cur: dict[str, Any] = {}

                def flush() -> None:
                    if not cur.get("bssid"):
                        return
                    enc = "Aberta"
                    if cur.get("wpa3") and cur.get("wpa2"):
                        enc = "WPA2/WPA3"
                    elif cur.get("wpa3"):
                        enc = "WPA3"
                    elif cur.get("wpa2"):
                        enc = "WPA2"
                    elif cur.get("wpa1"):
                        enc = "WPA"
                    elif cur.get("privacy"):
                        enc = "WEP"
                    ch, band = _freq_to_channel(cur.get("freq", 0))
                    ap, _, prev_enc = db.upsert_wifi_ap(
                        bssid=cur["bssid"],
                        ssid=cur.get("ssid", ""),
                        channel=ch,
                        band=band,
                        rssi=cur.get("rssi"),
                        encryption=enc,
                    )
                    self._check_evil_twin(cur["bssid"], ap["ssid"], ch, enc, prev_enc)

                for line in out.splitlines():
                    if line.startswith("BSS "):
                        flush()
                        cur = {"bssid": line.split()[1].split("(")[0].lower()}
                    elif "freq:" in line:
                        m = re.search(r"freq:\s*(\d+)", line)
                        if m:
                            cur["freq"] = int(m.group(1))
                    elif "signal:" in line:
                        m = re.search(r"signal:\s*(-?\d+)", line)
                        if m:
                            cur["rssi"] = int(m.group(1))
                    elif "SSID:" in line:
                        cur["ssid"] = line.split("SSID:", 1)[1].strip()
                    elif "Privacy" in line:
                        cur["privacy"] = True
                    elif "RSN:" in line:
                        cur["wpa2"] = True
                    elif "SAE" in line:
                        cur["wpa3"] = True
                    elif "WPA:" in line:
                        cur["wpa1"] = True
                flush()
            except Exception as exc:
                self.last_error = str(exc)
            self._stop.wait(30)

    def _run(self) -> None:
        while not self._stop.is_set():
            self.interface = load_settings().get("wifi_interface", "wlan1")
            # Check if interface exists
            check = subprocess.run(
                ["ip", "link", "show", self.interface],
                capture_output=True,
                text=True,
                check=False,
            )
            if check.returncode != 0:
                self.mode = "offline"
                self.last_error = f"Interface {self.interface} não encontrada (plugue o adaptador Wi-Fi USB)."
                self._stop.wait(10)
                continue

            if self._enable_monitor_mode(self.interface):
                self._run_monitor_loop(self.interface)
            else:
                self._run_scan_fallback_loop(self.interface)

            if not self._stop.is_set():
                self._stop.wait(5)
