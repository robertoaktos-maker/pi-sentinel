"""Lightweight RTSP IP Camera Snapshot Manager for Pi-Sentinel (zero SD writes, RAM-cached)."""

from __future__ import annotations

import ipaddress
import socket
import subprocess
import threading
import time
import urllib.parse
from typing import Any

from . import db

_CAM_LOCKS: dict[int, threading.Lock] = {}
_SNAP_CACHE: dict[int, tuple[float, bytes]] = {}
_CACHE_TTL_SEC = 1.8


def _get_lock(cam_id: int) -> threading.Lock:
    if cam_id not in _CAM_LOCKS:
        _CAM_LOCKS[cam_id] = threading.Lock()
    return _CAM_LOCKS[cam_id]


def _validate_private_ip(ip: str) -> str:
    addr = ipaddress.ip_address((ip or "").strip())
    if not addr.is_private or addr.is_loopback or addr.is_multicast:
        raise ValueError("Apenas endereços IP privados da rede local (LAN) são permitidos.")
    return str(addr)


def build_rtsp_url(cam: dict[str, Any]) -> str:
    """Safely build an RTSP URL with URL-encoded credentials (only for private LAN IPs)."""
    path = (cam.get("rtsp_path") or "/onvif1").strip()
    if path.startswith("rtsp://"):
        parsed = urllib.parse.urlparse(path)
        _validate_private_ip(parsed.hostname or "")
        return path

    ip = _validate_private_ip(cam.get("ip", ""))
    port = int(cam.get("port") or 554)
    if not path.startswith("/"):
        path = "/" + path
    user = (cam.get("username") or "").strip()
    pw = cam.get("password") or ""
    if user and pw:
        cred = f"{urllib.parse.quote(user, safe='')}:{urllib.parse.quote(pw, safe='')}@"
    elif user:
        cred = f"{urllib.parse.quote(user, safe='')}@"
    else:
        cred = ""
    return f"rtsp://{cred}{ip}:{port}{path}"


def probe_camera_rtsp_port(ip: str, port: int = 554, timeout: float = 1.5) -> bool:
    try:
        ip_ok = _validate_private_ip(ip)
        with socket.create_connection((ip_ok, int(port)), timeout=timeout):
            return True
    except Exception:
        return False


def capture_snapshot(cam_id: int, force: bool = False) -> dict[str, Any]:
    """Capture a single JPEG frame directly into RAM using ffmpeg (zero SD disk writes)."""
    cam = db.get_camera(cam_id, include_password=True)
    if not cam:
        return {"ok": False, "error": "Câmera não encontrada."}
    if not cam.get("enabled", 1):
        return {"ok": False, "error": "Câmera está desativada."}

    now = time.monotonic()
    if not force and cam_id in _SNAP_CACHE:
        ts_c, data_c = _SNAP_CACHE[cam_id]
        if now - ts_c <= _CACHE_TTL_SEC and data_c:
            return {"ok": True, "jpeg": data_c, "size": len(data_c), "cached": True, "camera": cam}

    lock = _get_lock(cam_id)
    with lock:
        # Check cache again inside lock
        if not force and cam_id in _SNAP_CACHE:
            ts_c, data_c = _SNAP_CACHE[cam_id]
            if time.monotonic() - ts_c <= _CACHE_TTL_SEC and data_c:
                return {"ok": True, "jpeg": data_c, "size": len(data_c), "cached": True, "camera": cam}

        try:
            url = build_rtsp_url(cam)
        except ValueError as exc:
            return {"ok": False, "error": str(exc)}

        last_err = ""
        for transport in ("udp", "tcp"):
            cmd = [
                "ffmpeg",
                "-hide_banner",
                "-loglevel", "error",
                "-rtsp_transport", transport,
                "-allowed_media_types", "video",
                "-i", url,
                "-frames:v", "1",
                "-vf", "scale=960:-2",
                "-q:v", "5",
                "-f", "image2pipe",
                "-vcodec", "mjpeg",
                "pipe:1",
            ]
            try:
                proc = subprocess.run(cmd, capture_output=True, timeout=9, check=False)
                if proc.returncode == 0 and proc.stdout and proc.stdout[:2] == b"\xff\xd8":
                    _SNAP_CACHE[cam_id] = (time.monotonic(), proc.stdout)
                    return {
                        "ok": True,
                        "jpeg": proc.stdout,
                        "size": len(proc.stdout),
                        "cached": False,
                        "transport": transport,
                        "camera": cam,
                    }
                stderr_txt = (proc.stderr or b"").decode("utf-8", errors="ignore").strip()
                last_err = stderr_txt or f"ffmpeg exit {proc.returncode}"
                if "401" in stderr_txt or "Unauthorized" in stderr_txt:
                    return {
                        "ok": False,
                        "auth_required": True,
                        "error": "Autenticação RTSP recusada (401). Use usuário 'admin' + a senha RTSP configurada no app da câmera (Yoosee → Rede → RTSP).",
                    }
                if "400" in stderr_txt or "Bad Request" in stderr_txt:
                    return {
                        "ok": False,
                        "auth_required": True,
                        "error": "Câmera retornou 400 Bad Request (padrão Yoosee/HIipCamera quando o RTSP está desativado no app ou o usuário/senha não são os do RTSP). Ative o interruptor RTSP no app da câmera e use usuário 'admin' + a senha RTSP.",
                    }
                if "404" in stderr_txt or "Not Found" in stderr_txt:
                    return {
                        "ok": False,
                        "error": f"Caminho RTSP '{cam.get('rtsp_path')}' não encontrado (404). Tente /onvif1, /onvif2 ou /stream1.",
                    }
            except subprocess.TimeoutExpired:
                last_err = f"Tempo esgotado ({transport.upper()}) ao conectar em {cam.get('ip')}:{cam.get('port')}."
            except FileNotFoundError:
                return {"ok": False, "error": "ffmpeg não encontrado no Raspberry Pi."}
            except Exception as exc:
                last_err = str(exc)

        # Clean any credential leaks from error message just in case
        safe_err = last_err.split("@")[-1] if "@" in last_err else last_err
        return {
            "ok": False,
            "error": f"Não foi possível capturar imagem de {cam.get('name')} ({safe_err[:160]}).",
        }
