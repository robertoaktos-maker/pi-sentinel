"""Lightweight daily scheduler for automatic pi_nas backups (03:00) & Gemini/Telegram daily reports."""

from __future__ import annotations

import threading
import time
from datetime import datetime
from typing import Any, Callable

from . import db
from .ai_analyst import send_telegram_text
from .backup_manager import create_backup
from .config import load_settings


class DailyScheduler:
    """Runs daily automated backup and optional scheduled Gemini daily briefing."""

    def __init__(
        self,
        run_briefing_fn: Callable[[], dict[str, Any]],
        run_vuln_audit_fn: Callable[[], dict[str, Any]] | None = None,
    ) -> None:
        self.run_briefing_fn = run_briefing_fn
        self.run_vuln_audit_fn = run_vuln_audit_fn
        self._last_vuln_week: str = ''
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self._last_backup_day: str = ""
        self._last_report_day: str = ""
        self.last_report_result: dict[str, Any] = {}

    def start(self) -> None:
        if self._thread and self._thread.is_alive():
            return
        self._stop.clear()
        self._thread = threading.Thread(target=self._loop, name="daily-scheduler", daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()

    def run_daily_report_now(self) -> dict[str, Any]:
        res = self.run_briefing_fn()
        tg_sent = False
        tg_err = ""
        if res.get("ok") and res.get("text"):
            digest_lines: list[str] = []
            try:
                since_24h = int(time.time()) - 86400
                devs = db.list_lan_devices()
                pend = sum(1 for d in devs if int(d.get("trusted") or 0) != 1)
                quar = len(db.list_quarantined_devices(active_only=True))
                hp24 = db.count_honeypot_hits(since_ts=since_24h)
                dns_evs = [e for e in db.list_dns_events(100) if int(e.get("ts") or 0) >= since_24h]
                digest_lines.append(f"• LAN: {len(devs)} aparelhos ({pend} pendente(s), {quar} em quarentena)")
                digest_lines.append(f"• Honeypot (24h): {hp24} detecção(ões) | Eventos DNS (24h): {len(dns_evs)}")
            except Exception:
                pass
            extra = ("\n\n📊 Resumo Consolidado (24h):\n" + "\n".join(digest_lines)) if digest_lines else ""
            tg = send_telegram_text(f"🛡️ Pi-Sentinel — Relatório Diário\n\n{res['text']}{extra}")
            tg_sent = bool(tg.get("ok"))
            if not tg_sent:
                tg_err = tg.get("error", "")
        self.last_report_result = {
            "ts": int(time.time()),
            "ai_ok": bool(res.get("ok")),
            "telegram_sent": tg_sent,
            "telegram_error": tg_err,
            "text": res.get("text", ""),
            "model": res.get("model", ""),
        }
        return self.last_report_result

    def _loop(self) -> None:
        time.sleep(20)
        while not self._stop.is_set():
            try:
                now = datetime.now()
                day_key = now.strftime("%Y-%m-%d")
                hhmm = now.strftime("%H:%M")
                s = load_settings()

                # 1. Daily automatic backup (default 03:00)
                bak_time = (s.get("backup_daily_time") or "03:00").strip()
                if s.get("backup_auto_enabled", True) and hhmm == bak_time and self._last_backup_day != day_key:
                    self._last_backup_day = day_key
                    bak = create_backup()
                    db.add_timeline_event(
                        kind="usb_mount",
                        severity="ok",
                        title=f"Backup diário concluído ({bak.get('location')})",
                        question=f"Arquivo {bak.get('filename')} ({bak.get('size_kb')} KB) salvo com rotação de 7 dias.",
                        evidence=bak,
                        entity_type="backup",
                        entity_id=bak.get("filename", ""),
                        status="resolved",
                        source_id=f"bak_{day_key}",
                        dedupe_seconds=3600,
                        sensor="daily_scheduler",
                        category="inventario",
                        confidence="confirmado",
                        impact="Cópia de segurança atualizada.",
                        situation="resolvido",
                    )

                # 1b. Weekly automatic home vulnerability & UPnP audit (Sunday 04:00)
                week_key = now.strftime("%Y-W%W")
                if (
                    self.run_vuln_audit_fn is not None
                    and now.weekday() == 6
                    and hhmm == "04:00"
                    and self._last_vuln_week != week_key
                ):
                    self._last_vuln_week = week_key
                    self.run_vuln_audit_fn()

                # 2. Daily Gemini + Telegram report
                rep_time = (s.get("daily_report_time") or "09:00").strip()
                if s.get("daily_report_enabled", False) and hhmm == rep_time and self._last_report_day != day_key:
                    self._last_report_day = day_key
                    self.run_daily_report_now()
            except Exception:
                pass
            self._stop.wait(45)
