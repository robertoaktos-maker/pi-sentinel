"""Configuration and persistent settings management for Pi-Sentinel."""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any

BASE_DIR = Path(os.environ.get("PI_SENTINEL_DIR", "/opt/pi-sentinel"))
DATA_DIR = BASE_DIR / "data"
SETTINGS_FILE = DATA_DIR / "settings.json"
DB_FILE = DATA_DIR / "sentinel.db"
USB_MOUNT_ROOT = Path(os.environ.get("USB_MOUNT_ROOT", "/srv/usb"))

DEFAULT_SETTINGS: dict[str, Any] = {
    "ai_provider": "none",  # none | gemini | groq | openai | ollama
    "ai_api_key": "",
    "ai_model": "gemini-3.5-flash-lite",
    "ollama_url": "http://192.168.0.102:11434",
    "telegram_bot_token": "",
    "telegram_chat_id": "",
    "adguard_url": "http://127.0.0.1:3000",
    "adguard_user": "vision",
    "adguard_pass": "",
    "virustotal_api_key": "",
    "lan_interface": "eth0",
    "wifi_interface": "wlan1",
    "lan_scan_interval": 60,
    "dns_check_interval": 60,
    "deauth_threshold": 15,
    "deauth_window_sec": 10,
    "trusted_ssids": [],  # list of {"ssid": "...", "bssids": ["aa:bb:..."]}
    "filebrowser_port": 8080,
    "adguard_port": 3000,
    "auto_ai_triage": True,
    "auth_enabled": True,
    "auth_user": "vision",
    "auth_password_hash": "",
    "desk_token": "",
    "watchdog_token": "",
    "honeypot_enabled": True,
    "quarantine_auto_honeypot": True,
    "quarantine_message": "O Pi-Sentinel, meu agente de Inteligência Artificial, identificou este dispositivo como não autorizado e bloqueou seu acesso à rede. Entre em contato com o administrador da rede para solicitar a liberação.",
    "backup_auto_enabled": True,
    "backup_daily_time": "03:00",
    "auto_heal_enabled": True,
    "auto_heal_interval_sec": 180,
    "daily_report_enabled": False,
    "daily_report_time": "09:00",
    "telegram_bot_interactive": True,
    "telegram_critical_only": True,
    "wol_default_mac": "",
    "wol_default_name": "PC-Gigabit",
    "arp_guard_enabled": True,
    "arp_gateway_mac": "",
    "temp_alert_c": 75.0,
    "disk_alert_pct": 85,
    "speedtest_auto_enabled": True,
    "speedtest_min_dl_mbps": 0.0,
    "last_public_ip": "",
    "last_public_isp": "",
    "alexa_enabled": False,
    "alexa_provider": "voicemonkey",
    "alexa_token": "",
    "alexa_device": "",
    "alexa_webhook_url": "",
    "alexa_speak_alerts": True,
    "alexa_quiet_start": "23:00",
    "alexa_quiet_end": "07:30",
    "syslog_enabled": True,
    "syslog_port": 1514,
    "soc_correlation_window_sec": 1800,
}


def ensure_dirs() -> None:
    DATA_DIR.mkdir(parents=True, exist_ok=True)


def load_settings() -> dict[str, Any]:
    ensure_dirs()
    settings = dict(DEFAULT_SETTINGS)
    if SETTINGS_FILE.exists():
        try:
            saved = json.loads(SETTINGS_FILE.read_text(encoding="utf-8"))
            if isinstance(saved, dict):
                settings.update(saved)
        except Exception:
            pass

    # Allow environment overrides when settings file is blank
    env_map = {
        "PI_SENTINEL_AI_PROVIDER": "ai_provider",
        "PI_SENTINEL_AI_KEY": "ai_api_key",
        "PI_SENTINEL_AI_MODEL": "ai_model",
        "PI_SENTINEL_OLLAMA_URL": "ollama_url",
        "PI_SENTINEL_ADGUARD_PASS": "adguard_pass",
        "PI_SENTINEL_TG_TOKEN": "telegram_bot_token",
        "PI_SENTINEL_TG_CHAT": "telegram_chat_id",
    }
    for env_key, setting_key in env_map.items():
        val = os.environ.get(env_key)
        if val and not settings.get(setting_key):
            settings[setting_key] = val

    return settings


def save_settings(updates: dict[str, Any]) -> dict[str, Any]:
    ensure_dirs()
    current = load_settings()
    for k, v in updates.items():
        if k in DEFAULT_SETTINGS:
            # Never overwrite an existing secret with masked placeholder
            if k in ("ai_api_key", "telegram_bot_token", "adguard_pass", "virustotal_api_key", "auth_password_hash", "alexa_token"):
                if v == "••••••••":
                    continue
            current[k] = v
    SETTINGS_FILE.write_text(json.dumps(current, indent=2, ensure_ascii=False), encoding="utf-8")
    try:
        os.chmod(SETTINGS_FILE, 0o600)
    except OSError:
        pass
    return current


def redacted_settings(settings: dict[str, Any] | None = None) -> dict[str, Any]:
    s = dict(settings or load_settings())
    for secret_key in ("ai_api_key", "telegram_bot_token", "adguard_pass", "virustotal_api_key", "auth_password_hash", "alexa_token"):
        if s.get(secret_key):
            s[secret_key] = "••••••••"
    return s
