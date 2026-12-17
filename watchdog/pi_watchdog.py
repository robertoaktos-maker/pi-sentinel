"""External PC Watchdog for Pi-Sentinel & AdGuard DNS.

Runs independently on the Windows PC so if the Raspberry Pi 3 hangs, loses power,
or AdGuard DNS (UDP/53) stops resolving, you get alerted immediately via Windows
notification, log file, and optional Telegram message.

Pure Python standard library (zero extra dependencies).
"""

from __future__ import annotations

import argparse
import concurrent.futures
import json
import socket
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime
from pathlib import Path
from typing import Any

WATCHDOG_DIR = Path(__file__).resolve().parent
CONFIG_FILE = WATCHDOG_DIR / "watchdog_config.json"
LOG_FILE = WATCHDOG_DIR / "watchdog.log"

DEFAULT_CONFIG: dict[str, Any] = {
    "pi_ip": "192.168.0.100",
    "interval_sec": 20,
    "watchdog_token": "",
    "telegram_bot_token": "",
    "telegram_chat_id": "",
    "windows_notifications": True,
}


def load_config() -> dict[str, Any]:
    cfg = dict(DEFAULT_CONFIG)
    if CONFIG_FILE.exists():
        try:
            cfg.update(json.loads(CONFIG_FILE.read_text(encoding="utf-8-sig")))
        except Exception as exc:
            log_line(f"AVISO: falha ao ler watchdog_config.json ({exc})")
    else:
        CONFIG_FILE.write_text(json.dumps(cfg, indent=2, ensure_ascii=False), encoding="utf-8")
    return cfg


MAX_LOG_BYTES = 2 * 1024 * 1024  # Rotate watchdog.log automatically above 2 MB


def _rotate_log_if_needed() -> None:
    try:
        if LOG_FILE.exists() and LOG_FILE.stat().st_size >= MAX_LOG_BYTES:
            backup = LOG_FILE.with_suffix(".log.1")
            if backup.exists():
                backup.unlink()
            LOG_FILE.replace(backup)
    except OSError:
        pass


def log_line(msg: str) -> None:
    ts = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    line = f"[{ts}] {msg}"
    print(line, flush=True)
    try:
        _rotate_log_if_needed()
        with LOG_FILE.open("a", encoding="utf-8") as fh:
            fh.write(line + "\n")
    except OSError:
        pass


def notify_windows(title: str, message: str, is_error: bool = False) -> None:
    """Show a native Windows notification balloon without external packages."""
    icon = "Error" if is_error else "Info"
    safe_title = title.replace("'", "''")
    safe_msg = message.replace("'", "''")
    ps = (
        "Add-Type -AssemblyName System.Windows.Forms; "
        "$n = New-Object System.Windows.Forms.NotifyIcon; "
        "$n.Icon = [System.Drawing.SystemIcons]::Shield; "
        "$n.BalloonTipIcon = '" + icon + "'; "
        "$n.BalloonTipTitle = '" + safe_title + "'; "
        "$n.BalloonTipText = '" + safe_msg + "'; "
        "$n.Visible = $true; "
        "$n.ShowBalloonTip(7000); "
        "Start-Sleep -Seconds 8; "
        "$n.Dispose()"
    )
    try:
        subprocess.Popen(
            ["powershell", "-NoProfile", "-WindowStyle", "Hidden", "-Command", ps],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
    except Exception:
        pass


def notify_telegram(cfg: dict[str, Any], text: str) -> None:
    token = (cfg.get("telegram_bot_token") or "").strip()
    chat_id = (cfg.get("telegram_chat_id") or "").strip()
    if not token or not chat_id:
        return
    body = json.dumps({"chat_id": chat_id, "text": text, "parse_mode": "Markdown"}).encode("utf-8")
    req = urllib.request.Request(
        f"https://api.telegram.org/bot{token}/sendMessage",
        data=body,
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=8):
            pass
    except Exception:
        pass


def probe_http(url: str, timeout: float = 4.0) -> tuple[bool, str]:
    t0 = time.monotonic()
    try:
        req = urllib.request.Request(url, method="GET")
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            ms = round((time.monotonic() - t0) * 1000, 1)
            return True, f"HTTP {resp.status} ({ms} ms)"
    except urllib.error.HTTPError as exc:
        if exc.code in (401, 403):
            return True, f"HTTP {exc.code} (auth)"
        return False, f"HTTP {exc.code}"
    except Exception as exc:
        return False, str(exc)


def probe_tcp(host: str, port: int, timeout: float = 3.0) -> tuple[bool, str]:
    t0 = time.monotonic()
    try:
        with socket.create_connection((host, port), timeout=timeout):
            ms = round((time.monotonic() - t0) * 1000, 1)
            return True, f"TCP/{port} OK ({ms} ms)"
    except Exception as exc:
        return False, f"TCP/{port} falhou ({exc})"


def probe_dns_udp(host: str, port: int = 53, timeout: float = 3.0) -> tuple[bool, str, float | None]:
    """Real DNS query (google.com IN A) against the Pi's AdGuard DNS."""
    txid = b"\x51\x52"
    pkt = (
        txid
        + b"\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00"
        + b"\x06google\x03com\x00\x00\x01\x00\x01"
    )
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(timeout)
    try:
        t0 = time.monotonic()
        sock.sendto(pkt, (host, port))
        resp, _ = sock.recvfrom(512)
        ms = round((time.monotonic() - t0) * 1000, 1)
        if len(resp) >= 12 and resp[:2] == txid:
            rcode = resp[3] & 0x0F
            return True, f"DNS UDP/53 OK em {ms} ms (rcode={rcode})", ms
        return False, "Resposta DNS inválida", None
    except Exception as exc:
        return False, f"DNS UDP/53 SEM RESPOSTA ({exc})", None
    finally:
        sock.close()


def send_heartbeat(pi_ip: str, dns_ok: bool, dns_detail: str, token: str = "", dns_ms: float | None = None) -> None:
    body = json.dumps({
        "host": socket.gethostname(),
        "dns_ok": dns_ok,
        "dns_detail": dns_detail,
        "dns_ms": dns_ms,
    }).encode("utf-8")
    headers = {"Content-Type": "application/json"}
    if token:
        headers["X-Watchdog-Token"] = token
    req = urllib.request.Request(
        f"http://{pi_ip}:8000/api/watchdog/heartbeat",
        data=body,
        headers=headers,
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=3):
            pass
    except Exception as exc:
        log_line(f"AVISO: heartbeat para o Pi falhou ({exc})")


def _gigabit_ping_ms() -> float | None:
    samples: list[float] = []
    for _ in range(4):
        t0 = time.monotonic()
        try:
            with socket.create_connection(("1.1.1.1", 443), timeout=2.5):
                samples.append((time.monotonic() - t0) * 1000.0)
        except Exception:
            pass
    if not samples:
        return None
    return round(min(samples) if len(samples) >= 3 else sum(samples) / len(samples), 1)


def _gigabit_download_mbps() -> float:
    """Multi-stream Cloudflare download test capable of saturating 500-1000 Mbps links."""
    url = "https://speed.cloudflare.com/__down?bytes=40000000"
    headers = {"User-Agent": "Pi-Sentinel-Gigabit/1.0"}
    stop_at = time.monotonic() + 5.5

    def worker() -> int:
        got = 0
        req = urllib.request.Request(url, headers=headers)
        with urllib.request.urlopen(req, timeout=12) as resp:
            while time.monotonic() < stop_at:
                chunk = resp.read(262144)
                if not chunk:
                    break
                got += len(chunk)
        return got

    t0 = time.monotonic()
    with concurrent.futures.ThreadPoolExecutor(max_workers=4) as ex:
        futs = [ex.submit(worker) for _ in range(4)]
        total = sum(f.result() for f in futs)
    elapsed = max(0.1, time.monotonic() - t0)
    return round((total * 8.0) / elapsed / 1_000_000.0, 1)


def _gigabit_upload_mbps() -> float:
    """Multi-stream Cloudflare upload test for Gigabit connections."""
    url = "https://speed.cloudflare.com/__up"
    payload = b"0" * 10_000_000  # 10 MB per stream x 3 = 30 MB
    headers = {
        "User-Agent": "Pi-Sentinel-Gigabit/1.0",
        "Content-Type": "application/octet-stream",
    }

    def worker() -> int:
        req = urllib.request.Request(url, data=payload, headers=headers, method="POST")
        with urllib.request.urlopen(req, timeout=15) as resp:
            resp.read(128)
        return len(payload)

    t0 = time.monotonic()
    with concurrent.futures.ThreadPoolExecutor(max_workers=3) as ex:
        futs = [ex.submit(worker) for _ in range(3)]
        total = sum(f.result() for f in futs)
    elapsed = max(0.1, time.monotonic() - t0)
    return round((total * 8.0) / elapsed / 1_000_000.0, 1)


def speedtest_worker_loop(pi_ip: str, token: str) -> None:
    """Polls Pi-Sentinel for Gigabit speedtest jobs (zero inbound firewall ports needed)."""
    host_name = socket.gethostname()
    headers = {"X-Watchdog-Token": token} if token else {}
    while True:
        try:
            req = urllib.request.Request(
                f"http://{pi_ip}:8000/api/watchdog/speedtest-job?host={urllib.parse.quote(host_name)}",
                headers=headers,
                method="GET",
            )
            with urllib.request.urlopen(req, timeout=4) as resp:
                data = json.loads(resp.read().decode("utf-8", errors="replace"))
            job_id = data.get("job_id")
            if job_id:
                log_line(f"Executando Speedtest Gigabit (job {job_id}) via {host_name}...")
                try:
                    ping_ms = _gigabit_ping_ms()
                    dl = _gigabit_download_mbps()
                    ul = _gigabit_upload_mbps()
                    result_payload = {
                        "job_id": job_id,
                        "ok": True,
                        "download_mbps": dl,
                        "upload_mbps": ul,
                        "ping_ms": ping_ms,
                        "server": f"Cloudflare Edge ({host_name} 1 Gbps)",
                    }
                    log_line(f"Speedtest Gigabit concluído: ↓ {dl} Mbps | ↑ {ul} Mbps | Ping {ping_ms} ms")
                except Exception as exc:
                    result_payload = {
                        "job_id": job_id,
                        "ok": False,
                        "error": str(exc)[:180],
                    }
                    log_line(f"ERRO no Speedtest Gigabit: {exc}")

                post_headers = {"Content-Type": "application/json", **headers}
                post_req = urllib.request.Request(
                    f"http://{pi_ip}:8000/api/watchdog/speedtest-result",
                    data=json.dumps(result_payload).encode("utf-8"),
                    headers=post_headers,
                    method="POST",
                )
                with urllib.request.urlopen(post_req, timeout=8):
                    pass
        except Exception:
            pass
        time.sleep(1.5)


def run_checks(pi_ip: str, watchdog_token: str = "") -> dict[str, dict[str, Any]]:
    dns_ok, dns_detail, dns_ms = probe_dns_udp(pi_ip, 53)
    checks = {
        "pi_sentinel": ("Pi-Sentinel (:8000)", *probe_http(f"http://{pi_ip}:8000/api/health")),
        "adguard_dns": ("AdGuard DNS (UDP/53)", dns_ok, dns_detail),
        "adguard_ui": ("AdGuard Painel (:3000)", *probe_http(f"http://{pi_ip}:3000/")),
        "filebrowser": ("FileBrowser NAS (:8080)", *probe_http(f"http://{pi_ip}:8080/")),
        "samba": ("Samba SMB (:445)", *probe_tcp(pi_ip, 445)),
    }
    if checks["pi_sentinel"][1]:
        send_heartbeat(pi_ip, dns_ok, dns_detail, token=watchdog_token, dns_ms=dns_ms)
    return {
        k: {"name": name, "ok": ok, "detail": detail}
        for k, (name, ok, detail) in checks.items()
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Watchdog externo do PC para o Pi-Sentinel")
    parser.add_argument("--once", action="store_true", help="Executa uma checagem e sai")
    parser.add_argument("--ip", help="Sobrescreve o IP do Raspberry Pi")
    parser.add_argument("--interval", type=int, help="Intervalo em segundos")
    args = parser.parse_args()

    cfg = load_config()
    pi_ip = args.ip or cfg["pi_ip"]
    wd_token = (cfg.get("watchdog_token") or "").strip()
    interval = max(5, args.interval or int(cfg.get("interval_sec", 20)))

    if args.once:
        res = run_checks(pi_ip, watchdog_token=wd_token)
        all_ok = True
        for info in res.values():
            st = "OK   " if info["ok"] else "QUEDA"
            if not info["ok"]:
                all_ok = False
            log_line(f"[{st}] {info['name']}: {info['detail']}")
        return 0 if all_ok else 2

    log_line(f"Iniciando Vigia Externo do PC ({socket.gethostname()}) monitorando Pi em {pi_ip} a cada {interval}s...")
    threading.Thread(
        target=speedtest_worker_loop,
        args=(pi_ip, wd_token),
        name="gigabit-speedtest-worker",
        daemon=True,
    ).start()
    prev_state: dict[str, bool] = {}

    while True:
        res = run_checks(pi_ip, watchdog_token=wd_token)
        down_now: list[str] = []
        for key, info in res.items():
            cur = info["ok"]
            prev = prev_state.get(key)
            if prev is None:
                st = "OK" if cur else "QUEDA"
                log_line(f"Estado inicial | {info['name']}: {st} ({info['detail']})")
                if not cur:
                    down_now.append(f"{info['name']}: {info['detail']}")
            elif prev and not cur:
                msg = f"QUEDA DETECTADA: {info['name']} ({info['detail']})"
                log_line(f"!!! {msg}")
                if cfg.get("windows_notifications", True):
                    notify_windows("Pi-Sentinel Watchdog — ALERTA", msg, is_error=True)
                notify_telegram(cfg, f"🚨 *Vigia Externo ({socket.gethostname()})*\n{msg}\nPi: `{pi_ip}`")
            elif not prev and cur:
                msg = f"RECUPERADO: {info['name']} ({info['detail']})"
                log_line(f"+++ {msg}")
                if cfg.get("windows_notifications", True):
                    notify_windows("Pi-Sentinel Watchdog — OK", msg, is_error=False)
                notify_telegram(cfg, f"✅ *Vigia Externo ({socket.gethostname()})*\n{msg}")
            prev_state[key] = cur

        if down_now and len(prev_state) == len(res):
            # Initial down alert once on startup
            if cfg.get("windows_notifications", True):
                notify_windows("Pi-Sentinel Watchdog — Serviço Offline", "; ".join(down_now), is_error=True)

        time.sleep(interval)


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        log_line("Vigia Externo encerrado pelo usuário.")
        sys.exit(0)
