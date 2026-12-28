"""Hardware Health, Power-Outage/Reboot, Disk Space, SSH Brute-Force & Update Checker for Pi-Sentinel."""

from __future__ import annotations

import json
import re
import shutil
import subprocess
import threading
import time
import urllib.request
from collections import Counter
from datetime import datetime
from pathlib import Path
from typing import Any, Callable

from . import db
from .config import load_settings
from .diagnostics import fmt_ts
from .usb_manager import list_usb_mounts

SSH_FAIL_IP_RE = re.compile(
    r"(?:Failed password for (?:invalid user )?\S+|Invalid user \S+) from ([0-9a-fA-F:.]+)"
)


class SystemHealthAndSecurityGuard:
    """Background guard for Pi hardware/power/storage health, SSH brute-force, and OS/AdGuard updates."""

    def __init__(self, on_alert: Callable[[dict[str, Any]], None] | None = None) -> None:
        self.on_alert = on_alert
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self._temp_alert_active = False
        self._boot_checked = False
        self._updates_cache: dict[str, Any] = {}
        self._updates_ts: float = 0.0
        self.ssh_recent_fails: dict[str, int] = {}
        self.kernel_undervoltage_10m: int = 0

    def start(self) -> None:
        if self._thread and self._thread.is_alive():
            return
        self._stop.clear()
        self._thread = threading.Thread(target=self._loop, name="health-sec-guard", daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()

    def _emit(self, alert: dict[str, Any] | None) -> None:
        if alert and self.on_alert:
            try:
                self.on_alert(alert)
            except Exception:
                pass

    def _check_cold_boot(self) -> None:
        if self._boot_checked:
            return
        self._boot_checked = True
        try:
            uptime_sec = int(float(Path("/proc/uptime").read_text().split()[0]))
        except Exception:
            return
        if uptime_sec < 300:
            now = int(time.time())
            hhmm = datetime.now().strftime("%Hh%M")
            title = f"Raspberry Pi reiniciou às {hhmm} — possível queda de energia"
            ev = db.add_timeline_event(
                kind="system_reboot",
                severity="high",
                title=title,
                question=f"Uptime do sistema era de apenas {uptime_sec}s ao iniciar o Pi-Sentinel.",
                evidence={"uptime_seg": uptime_sec, "horario": fmt_ts(now)},
                entity_type="system",
                entity_id="pi_power",
                status="resolved",
                source_id="pi_cold_boot",
                dedupe_seconds=600,
                sensor="health_guard",
                category="disponibilidade",
                confidence="confirmado",
                impact="O Raspberry Pi passou por reinicialização completa (queda de luz ou reboot manual).",
                situation="resolvido",
            )
            alert = db.add_alert(
                category="SISTEMA",
                severity="high",
                title=title,
                details=f"Sistema voltou ao ar às {fmt_ts(now)} (uptime {uptime_sec}s). Todos os serviços sendo restaurados.",
                source_id="pi_cold_boot",
                dedupe_seconds=600,
            )
            if alert:
                alert.update({
                    "event_category": "disponibilidade",
                    "confidence": "confirmado",
                    "impact": "Reinicialização completa do Raspberry Pi (possível queda de energia).",
                    "situation": "resolvido",
                    "next_action": "Verifique se a energia estabilizou e se o pen drive pi_nas e o AdGuard estão operacionais.",
                    "last_verification": f"Boot detectado às {fmt_ts(now)}.",
                    "timeline_event_id": ev["id"] if ev else None,
                })
                self._emit(alert)

    def _check_hardware_and_disks(self) -> None:
        s = load_settings()
        temp_limit = float(s.get("temp_alert_c", 75.0))
        disk_limit = int(s.get("disk_alert_pct", 85))
        now = int(time.time())
        hhmm = datetime.now().strftime("%Hh%M")

        # 1. CPU Temperature
        try:
            temp_c = round(int(Path("/sys/class/thermal/thermal_zone0/temp").read_text().strip()) / 1000.0, 1)
            if temp_c >= temp_limit and not self._temp_alert_active:
                self._temp_alert_active = True
                title = f"Temperatura alta no Raspberry Pi: {temp_c} °C"
                ev = db.add_timeline_event(
                    kind="hardware_alert",
                    severity="high",
                    title=title,
                    question=f"CPU atingiu {temp_c} °C (limite {temp_limit} °C) às {hhmm}.",
                    evidence={"temperatura_c": temp_c, "limite_c": temp_limit, "horario": fmt_ts(now)},
                    entity_type="system",
                    entity_id="pi_temp",
                    status="open",
                    source_id="pi_high_temp",
                    dedupe_seconds=1800,
                    sensor="health_guard",
                    category="disponibilidade",
                    confidence="confirmado",
                    impact="Risco de thermal throttling e lentidão nos serviços.",
                    situation="em_analise",
                )
                alert = db.add_alert(
                    category="SISTEMA",
                    severity="high",
                    title=title,
                    details=f"Temperatura atual: {temp_c} °C (limite configurado: {temp_limit} °C).",
                    source_id="pi_high_temp",
                    dedupe_seconds=1800,
                )
                if alert:
                    alert.update({
                        "event_category": "disponibilidade",
                        "confidence": "confirmado",
                        "impact": "Risco de aquecimento excessivo no Raspberry Pi 3.",
                        "situation": "em_analise",
                        "next_action": "Verifique ventilação/dissipador do Raspberry Pi.",
                        "last_verification": f"Sensor térmico lido às {fmt_ts(now)}.",
                        "timeline_event_id": ev["id"] if ev else None,
                    })
                    self._emit(alert)
            elif self._temp_alert_active and temp_c <= temp_limit - 7.0:
                self._temp_alert_active = False
                db.resolve_timeline_by_entity("system", "pi_temp", "resolved")
        except Exception:
            pass

        # 2. Root SD Card + Mounted USB Drives capacity
        targets: list[tuple[str, str, int, float]] = []
        try:
            sd = shutil.disk_usage("/")
            sd_pct = round((sd.used / sd.total) * 100) if sd.total else 0
            targets.append(("sd_root", "Cartão SD (/)", sd_pct, round(sd.free / (1024**3), 2)))
        except Exception:
            pass

        for u in list_usb_mounts():
            mp = u.get("mountpoint")
            if not mp:
                continue
            try:
                du = shutil.disk_usage(mp)
                pct = round((du.used / du.total) * 100) if du.total else 0
                targets.append((f"usb_{u['name']}", f"USB {u['name']}", pct, round(du.free / (1024**3), 2)))
            except Exception:
                pass

        for tid, label, pct, free_gb in targets:
            if pct >= disk_limit:
                title = f"Espaço baixo em {label}: {pct}% usado"
                ev = db.add_timeline_event(
                    kind="hardware_alert",
                    severity="high" if pct >= 92 else "medium",
                    title=title,
                    question=f"{label} atingiu {pct}% de uso ({free_gb} GB livres) às {hhmm}.",
                    evidence={"unidade": label, "uso_pct": pct, "livre_gb": free_gb, "horario": fmt_ts(now)},
                    entity_type="storage",
                    entity_id=tid,
                    status="open",
                    source_id=f"disk_full_{tid}",
                    dedupe_seconds=21600,
                    sensor="health_guard",
                    category="disponibilidade",
                    confidence="confirmado",
                    impact="Falta de espaço pode impedir gravação de backups, logs ou arquivos no NAS.",
                    situation="em_analise",
                )
                alert = db.add_alert(
                    category="USB",
                    severity="high" if pct >= 92 else "medium",
                    title=title,
                    details=f"{label}: {pct}% utilizado ({free_gb} GB livres).",
                    source_id=f"disk_full_{tid}",
                    dedupe_seconds=21600,
                )
                if alert:
                    alert.update({
                        "event_category": "disponibilidade",
                        "confidence": "confirmado",
                        "impact": "Espaço em disco próximo do limite.",
                        "situation": "em_analise",
                        "next_action": "Libere arquivos antigos pelo FileBrowser (:8080) ou ajuste retenção.",
                        "last_verification": f"Uso de disco verificado às {fmt_ts(now)}.",
                        "timeline_event_id": ev["id"] if ev else None,
                    })
                    self._emit(alert)

    def _check_ssh_bruteforce(self) -> None:
        """Scan last 10 minutes of SSH systemd journal for repeated authentication failures."""
        try:
            proc = subprocess.run(
                ["journalctl", "-u", "ssh", "-u", "sshd", "--since", "10 min ago", "--no-pager", "-q"],
                capture_output=True,
                text=True,
                timeout=4,
                check=False,
            )
            counts: Counter[str] = Counter()
            for line in proc.stdout.splitlines():
                m = SSH_FAIL_IP_RE.search(line)
                if m:
                    counts[m.group(1)] += 1
            self.ssh_recent_fails = dict(counts)
            now = int(time.time())
            hhmm = datetime.now().strftime("%Hh%M")
            for ip, cnt in counts.items():
                if cnt >= 5:
                    title = f"Tentativas repetidas de login SSH bloqueadas/falhas ({ip})"
                    ev = db.add_timeline_event(
                        kind="auth_bruteforce",
                        severity="critical",
                        title=title,
                        question=f"{cnt} falhas de autenticação SSH originadas de {ip} nos últimos 10 min (até {hhmm}).",
                        evidence={"ip_origem": ip, "falhas_10min": cnt, "servico": "SSH (22)", "horario": fmt_ts(now)},
                        entity_type="ssh_bruteforce",
                        entity_id=ip,
                        status="open",
                        source_id=f"ssh_bf_{ip}",
                        dedupe_seconds=1800,
                        sensor="ssh_journal_guard",
                        category="seguranca",
                        confidence="confirmado",
                        impact=f"Origem {ip} tentou autenticar repetidamente por SSH no Raspberry Pi.",
                        situation="em_analise",
                    )
                    alert = db.add_alert(
                        category="SISTEMA",
                        severity="critical",
                        title=title,
                        details=f"Origem: {ip} | {cnt} falhas SSH em 10 min ({fmt_ts(now)}).",
                        source_id=f"ssh_bf_{ip}",
                        dedupe_seconds=1800,
                    )
                    if alert:
                        alert.update({
                            "event_category": "seguranca",
                            "confidence": "confirmado",
                            "impact": f"Tentativa de força bruta SSH contra o Raspberry Pi vinda de {ip}.",
                            "situation": "em_analise",
                            "next_action": "Verifique qual dispositivo usa esse IP na aba Rede LAN e confira a segurança do SSH.",
                            "last_verification": f"Logs do sshd auditados às {fmt_ts(now)}.",
                            "timeline_event_id": ev["id"] if ev else None,
                        })
                        self._emit(alert)
        except Exception:
            pass

    def check_system_updates(self, force: bool = False, adguard_version: str = "") -> dict[str, Any]:
        """Read-only check for pending Debian apt packages and AdGuard Home updates (12h cache)."""
        now = time.time()
        if not force and self._updates_cache and (now - self._updates_ts) < 43200:
            return self._updates_cache

        apt_total = 0
        apt_security = 0
        apt_sample: list[str] = []
        try:
            proc = subprocess.run(
                ["apt", "list", "--upgradable"],
                capture_output=True,
                text=True,
                timeout=12,
                check=False,
            )
            for line in proc.stdout.splitlines():
                if "/" in line and not line.startswith("Listing"):
                    apt_total += 1
                    pkg = line.split("/")[0].strip()
                    if "security" in line.lower():
                        apt_security += 1
                    if len(apt_sample) < 8:
                        apt_sample.append(pkg)
        except Exception:
            pass

        ag_installed = adguard_version
        if not ag_installed:
            try:
                p = subprocess.run(
                    ["/opt/AdGuardHome/AdGuardHome", "--version"],
                    capture_output=True,
                    text=True,
                    timeout=3,
                    check=False,
                )
                out = (p.stdout or p.stderr or "").strip()
                m = re.search(r"v\d+\.\d+\.\d+", out)
                if m:
                    ag_installed = m.group(0)
            except Exception:
                pass

        ag_latest = ""
        ag_update_avail = False
        try:
            req = urllib.request.Request(
                "https://api.github.com/repos/AdguardTeam/AdGuardHome/releases/latest",
                headers={"User-Agent": "Pi-Sentinel"},
            )
            with urllib.request.urlopen(req, timeout=5) as resp:
                data = json.loads(resp.read().decode("utf-8", errors="replace"))
                ag_latest = str(data.get("tag_name") or "")
                if ag_installed and ag_latest and ag_installed.lstrip("v") != ag_latest.lstrip("v"):
                    ag_update_avail = True
        except Exception:
            pass

        res = {
            "checked_at": int(now),
            "apt_upgradable": apt_total,
            "apt_security": apt_security,
            "apt_sample": apt_sample,
            "adguard_installed": ag_installed or "desconhecida",
            "adguard_latest": ag_latest or "indisponível",
            "adguard_update_available": ag_update_avail,
        }
        self._updates_cache = res
        self._updates_ts = now
        return res

    def sample_pi_health_now(self) -> dict[str, Any]:
        """Collect and persist live Raspberry Pi temperature, RAM, CPU load, and 5V throttled flags."""
        temp_c: float | None = None
        try:
            temp_c = round(int(Path("/sys/class/thermal/thermal_zone0/temp").read_text().strip()) / 1000.0, 1)
        except Exception:
            pass

        mem_total = 0
        mem_avail = 0
        try:
            for line in Path("/proc/meminfo").read_text().splitlines():
                if line.startswith("MemTotal:"):
                    mem_total = int(line.split()[1]) // 1024
                elif line.startswith("MemAvailable:"):
                    mem_avail = int(line.split()[1]) // 1024
        except Exception:
            pass
        mem_used = max(0, mem_total - mem_avail)

        load_1m: float | None = None
        try:
            load_1m = round(float(Path("/proc/loadavg").read_text().split()[0]), 2)
        except Exception:
            pass

        th_hex = "0x0"
        uv_now = False
        th_now = False
        try:
            p = subprocess.run(["vcgencmd", "get_throttled"], capture_output=True, text=True, timeout=2, check=False)
            out = (p.stdout or "").strip()
            if "=" in out:
                th_hex = out.split("=", 1)[1].strip()
                val = int(th_hex, 16)
                uv_now = bool(val & 0x1)
                th_now = bool(val & 0x4)
        except Exception:
            pass

        # Catch brief 5V undervoltage spikes logged by the Linux kernel between 2-min vcgencmd samples
        uv_kernel_cnt = 0
        try:
            kp = subprocess.run(
                ["journalctl", "-k", "--since", "10 min ago", "--no-pager", "-q"],
                capture_output=True,
                text=True,
                timeout=3,
                check=False,
            )
            uv_kernel_cnt = sum(1 for ln in kp.stdout.splitlines() if "Undervoltage detected" in ln)
        except Exception:
            pass
        self.kernel_undervoltage_10m = uv_kernel_cnt
        if uv_kernel_cnt > 0:
            uv_now = True

        if uv_kernel_cnt >= 3:
            now_ts = int(time.time())
            title = f"Subtensão 5V recorrente no Raspberry Pi ({uv_kernel_cnt}x em 10 min)"
            ev = db.add_timeline_event(
                kind="undervoltage",
                severity="high",
                title=title,
                question=f"O kernel detectou {uv_kernel_cnt} quedas de tensão 5V nos últimos 10 min (vcgencmd={th_hex}).",
                evidence={"ocorrencias_10min": uv_kernel_cnt, "throttled_hex": th_hex, "horario": fmt_ts(now_ts)},
                entity_type="system",
                entity_id="pi_power_5v",
                status="open",
                source_id="pi_undervoltage_burst",
                dedupe_seconds=3600,
                sensor="health_guard",
                category="disponibilidade",
                confidence="confirmado",
                impact="Fonte 5V fraca ou cabo micro-USB com queda de tensão pode causar reinícios e falha do disco USB.",
                situation="em_analise",
            )
            alert = db.add_alert(
                category="SISTEMA",
                severity="high",
                title=title,
                details=f"{uv_kernel_cnt} eventos 'Undervoltage detected' no kernel em 10 min ({th_hex}).",
                source_id="pi_undervoltage_burst",
                dedupe_seconds=3600,
            )
            if alert:
                alert.update({
                    "event_category": "disponibilidade",
                    "confidence": "confirmado",
                    "impact": "Risco de reinício inesperado e corrupção do SD por falta de corrente 5V.",
                    "situation": "em_analise",
                    "next_action": "Use fonte dedicada 5.1V 2.5A/3A e cabo curto ou hub USB alimentado.",
                    "last_verification": f"Kernel verificado às {fmt_ts(now_ts)}.",
                    "timeline_event_id": ev["id"] if ev else None,
                })
                self._emit(alert)

        return db.add_pi_health_sample(
            temp_c=temp_c,
            ram_used_mb=mem_used,
            ram_total_mb=mem_total,
            load_1m=load_1m,
            throttled_hex=th_hex,
            undervoltage_now=uv_now,
            throttled_now=th_now,
        )

    def _loop(self) -> None:
        time.sleep(5)
        self._check_cold_boot()
        last_sample = 0.0
        while not self._stop.is_set():
            try:
                now_m = time.monotonic()
                if now_m - last_sample >= 115.0:
                    self.sample_pi_health_now()
                    last_sample = now_m
                self._check_hardware_and_disks()
                self._check_ssh_bruteforce()
            except Exception:
                pass
            self._stop.wait(60)
