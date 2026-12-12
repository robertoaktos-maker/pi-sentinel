"""Alexa Voice Announcement integration for Pi-Sentinel (Voice Monkey API v2 & Custom Webhooks)."""

from __future__ import annotations

import json
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime
from typing import Any

from .config import load_settings

_LAST_AUTO_SPEAK_TS: float = 0.0
AUTO_SPEAK_COOLDOWN_SEC = 90.0


def _in_quiet_hours(start_hhmm: str, end_hhmm: str) -> bool:
    """Return True if current local time falls inside the configured night quiet window."""
    try:
        now_m = datetime.now().hour * 60 + datetime.now().minute
        sh, sm = map(int, (start_hhmm or "23:00").split(":")[:2])
        eh, em = map(int, (end_hhmm or "07:30").split(":")[:2])
        s_m = sh * 60 + sm
        e_m = eh * 60 + em
        if s_m == e_m:
            return False
        if s_m < e_m:
            return s_m <= now_m < e_m
        # Overnight window (e.g., 23:00 -> 07:30)
        return now_m >= s_m or now_m < e_m
    except Exception:
        return False


def speak_on_alexa(text: str, is_auto_alert: bool = False) -> dict[str, Any]:
    """Speak a Portuguese announcement on configured Amazon Echo / Alexa devices."""
    global _LAST_AUTO_SPEAK_TS
    msg = (text or "").strip()[:300]
    if not msg:
        return {"ok": False, "error": "Informe uma mensagem para falar na Alexa."}

    s = load_settings()
    if is_auto_alert:
        if not s.get("alexa_enabled") or not s.get("alexa_speak_alerts", True):
            return {"ok": False, "skipped": True, "reason": "alertas de voz desativados"}
        if _in_quiet_hours(s.get("alexa_quiet_start", "23:00"), s.get("alexa_quiet_end", "07:30")):
            return {"ok": False, "skipped": True, "reason": "horário de silêncio noturno"}
        if time.time() - _LAST_AUTO_SPEAK_TS < AUTO_SPEAK_COOLDOWN_SEC:
            return {"ok": False, "skipped": True, "reason": "cooldown ativo"}

    provider = (s.get("alexa_provider") or "voicemonkey").strip().lower()

    if provider == "webhook":
        url_tpl = (s.get("alexa_webhook_url") or "").strip()
        if not url_tpl.startswith(("http://", "https://")):
            return {"ok": False, "error": "Configure uma URL de webhook válida em Configurações → Voz nas Alexas."}
        try:
            if "{text}" in url_tpl:
                final_url = url_tpl.replace("{text}", urllib.parse.quote(msg))
                req = urllib.request.Request(final_url, headers={"User-Agent": "Pi-Sentinel/9.0"}, method="GET")
            else:
                body = json.dumps({"text": msg, "source": "Pi-Sentinel"}).encode("utf-8")
                req = urllib.request.Request(
                    url_tpl,
                    data=body,
                    headers={"Content-Type": "application/json", "User-Agent": "Pi-Sentinel/9.0"},
                    method="POST",
                )
            with urllib.request.urlopen(req, timeout=8) as resp:
                code = resp.status
            if is_auto_alert:
                _LAST_AUTO_SPEAK_TS = time.time()
            return {"ok": True, "provider": "webhook", "status": code, "message": "Aviso enviado ao webhook Alexa."}
        except Exception as exc:
            return {"ok": False, "error": f"Falha ao chamar webhook Alexa: {exc}"}

    # Default: Voice Monkey API v2 (official Alexa skill, zero cookie expiry)
    token = (s.get("alexa_token") or "").strip()
    devices_raw = (s.get("alexa_device") or "").strip()
    if not token or not devices_raw:
        return {
            "ok": False,
            "error": "Configure o Token e o Device ID do Voice Monkey em Configurações → Voz nas Alexas.",
        }

    devices = [d.strip() for d in devices_raw.split(",") if d.strip()]
    sent: list[str] = []
    errors: list[str] = []
    for dev in devices[:5]:
        try:
            payload = json.dumps({"device": dev, "text": msg}).encode("utf-8")
            req = urllib.request.Request(
                "https://api-v2.voicemonkey.io/announcement",
                data=payload,
                headers={
                    "Content-Type": "application/json",
                    "Authorization": token,
                    "User-Agent": "Pi-Sentinel/9.0",
                },
                method="POST",
            )
            with urllib.request.urlopen(req, timeout=10) as resp:
                _ = resp.read(256)
            sent.append(dev)
        except urllib.error.HTTPError as exc:
            err_body = exc.read().decode("utf-8", errors="ignore")[:160]
            errors.append(f"{dev}: HTTP {exc.code} {err_body}")
        except Exception as exc:
            errors.append(f"{dev}: {exc}")

    if sent:
        if is_auto_alert:
            _LAST_AUTO_SPEAK_TS = time.time()
        return {
            "ok": True,
            "provider": "voicemonkey",
            "devices": sent,
            "message": f"Mensagem enviada para a Alexa ({', '.join(sent)}).",
        }
    return {"ok": False, "error": " ; ".join(errors) or "Falha ao enviar anúncio para Voice Monkey."}


def alexa_status() -> dict[str, Any]:
    s = load_settings()
    provider = (s.get("alexa_provider") or "voicemonkey").strip().lower()
    configured = (
        bool((s.get("alexa_webhook_url") or "").strip())
        if provider == "webhook"
        else bool((s.get("alexa_token") or "").strip() and (s.get("alexa_device") or "").strip())
    )
    return {
        "enabled": bool(s.get("alexa_enabled", False)),
        "configured": configured,
        "provider": provider,
        "device": (s.get("alexa_device") or "").strip(),
        "speak_alerts": bool(s.get("alexa_speak_alerts", True)),
        "quiet_now": _in_quiet_hours(s.get("alexa_quiet_start", "23:00"), s.get("alexa_quiet_end", "07:30")),
        "quiet_window": f"{s.get('alexa_quiet_start', '23:00')}–{s.get('alexa_quiet_end', '07:30')}",
    }
