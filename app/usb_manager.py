"""USB Storage (HDD / Pen Drive) mount detector, diagnostic scanner, and safe-eject manager."""

from __future__ import annotations

import json
import re
import shutil
import subprocess
from pathlib import Path
from typing import Any

from .config import USB_MOUNT_ROOT

DEVNAME_RE = re.compile(r"^sd[a-z][0-9]*$")


def _unescape_mount_path(raw: str) -> str:
    """Decode octal escapes used in /proc/mounts (e.g., \\040 -> space)."""
    return re.sub(r"\\([0-7]{3})", lambda m: chr(int(m.group(1), 8)), raw)


def list_usb_mounts() -> list[dict[str, Any]]:
    """Read /proc/mounts directly to return every volume mounted under /srv/usb/."""
    mounts: list[dict[str, Any]] = []
    root_str = str(USB_MOUNT_ROOT.resolve())
    prefix = root_str.rstrip("/") + "/"

    try:
        raw_lines = Path("/proc/mounts").read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return mounts

    seen_targets: set[str] = set()
    for line in raw_lines:
        parts = line.split()
        if len(parts) < 4:
            continue
        source = _unescape_mount_path(parts[0])
        target = _unescape_mount_path(parts[1])
        fstype = parts[2]
        opts = parts[3].split(",")

        if not target.startswith(prefix) or target in seen_targets:
            continue
        seen_targets.add(target)

        name = Path(target).name
        readonly = "ro" in opts
        try:
            usage = shutil.disk_usage(target)
            total_gb = round(usage.total / (1024**3), 2)
            used_gb = round(usage.used / (1024**3), 2)
            free_gb = round(usage.free / (1024**3), 2)
            pct = round((usage.used / usage.total) * 100, 1) if usage.total else 0.0
        except OSError:
            total_gb = used_gb = free_gb = pct = 0.0

        mounts.append(
            {
                "name": name,
                "mountpoint": target,
                "device": source,
                "fstype": fstype,
                "readonly": readonly,
                "mode": "Somente leitura" if readonly else "Leitura e escrita",
                "total_gb": total_gb,
                "used_gb": used_gb,
                "free_gb": free_gb,
                "used_pct": pct,
            }
        )

    return mounts


def list_unmounted_usb_blocks() -> list[dict[str, Any]]:
    """List USB storage block devices/partitions detected by Linux that are not mounted."""
    unmounted: list[dict[str, Any]] = []
    try:
        out = subprocess.run(
            ["lsblk", "-J", "-o", "NAME,PATH,SIZE,FSTYPE,LABEL,MOUNTPOINT,TRAN,MODEL"],
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        ).stdout
        data = json.loads(out) if out.strip() else {}

        def walk(node: dict[str, Any], parent_usb: bool, parent_model: str) -> None:
            name = node.get("name") or ""
            is_usb = parent_usb or (node.get("tran") == "usb")
            model = (node.get("model") or parent_model or "").strip()
            children = node.get("children") or []
            if children:
                for ch in children:
                    walk(ch, is_usb, model)
                return
            if is_usb and DEVNAME_RE.match(name) and not node.get("mountpoint"):
                unmounted.append(
                    {
                        "name": name,
                        "path": node.get("path") or f"/dev/{name}",
                        "size": node.get("size") or "—",
                        "fstype": node.get("fstype") or "Sem sistema de arquivos",
                        "label": node.get("label") or "",
                        "model": model or "Unidade USB",
                    }
                )

        for dev in data.get("blockdevices") or []:
            walk(dev, False, "")
    except Exception:
        pass
    return unmounted


def list_usb_bus_devices() -> list[str]:
    """Return human-readable external USB peripherals currently seen by lsusb."""
    items: list[str] = []
    try:
        out = subprocess.run(["lsusb"], capture_output=True, text=True, timeout=4, check=False).stdout
        for line in out.splitlines():
            # Skip built-in Pi root hub and onboard SMSC Ethernet/hub controller
            if any(skip in line for skip in ("1d6b:0002", "0424:9514", "0424:ec00")):
                continue
            m = re.search(r"ID\s+[0-9a-fA-F:]{9}\s+(.*)$", line)
            items.append(m.group(1).strip() if m else line.strip())
    except Exception:
        pass
    return items


def rescan_usb() -> dict[str, Any]:
    """Invoke registered pi-usb-mount.sh scan to mount any attached unmounted USB drives."""
    script = Path("/usr/local/bin/pi-usb-mount.sh")
    if not script.exists():
        return {"ok": False, "error": "Script /usr/local/bin/pi-usb-mount.sh não encontrado."}
    proc = subprocess.run(
        [str(script), "scan"], capture_output=True, text=True, timeout=20, check=False
    )
    mounts = list_usb_mounts()
    unmounted = list_unmounted_usb_blocks()
    return {
        "ok": proc.returncode == 0,
        "mounts": mounts,
        "unmounted": unmounted,
        "message": (
            f"Varredura concluída: {len(mounts)} unidade(s) montada(s)."
            if mounts
            else (
                f"{len(unmounted)} partição(ões) USB detectada(s), mas não montada(s)."
                if unmounted
                else "Nenhuma unidade de armazenamento USB detectada no barramento."
            )
        ),
    }


def mount_usb_device(devname: str) -> dict[str, Any]:
    """Mount a specific whitelisted USB block device (/dev/sdX[N])."""
    clean = Path(devname).name
    if not DEVNAME_RE.match(clean):
        return {"ok": False, "error": f"Dispositivo inválido: {devname}"}
    script = Path("/usr/local/bin/pi-usb-mount.sh")
    if not script.exists():
        return {"ok": False, "error": "Script /usr/local/bin/pi-usb-mount.sh não encontrado."}
    proc = subprocess.run(
        [str(script), "add", clean], capture_output=True, text=True, timeout=20, check=False
    )
    mounts = list_usb_mounts()
    mounted_now = any(m["device"] == f"/dev/{clean}" for m in mounts)
    if proc.returncode == 0 and mounted_now:
        return {"ok": True, "message": f"/dev/{clean} montado com sucesso.", "mounts": mounts}
    return {
        "ok": False,
        "error": proc.stderr.strip() or f"Não foi possível montar /dev/{clean} (verifique sistema de arquivos ou energia USB).",
    }


def safe_eject(mount_name: str) -> dict[str, Any]:
    """Safely sync and unmount a volume under /srv/usb/<mount_name>."""
    safe_name = Path(mount_name).name
    target = (USB_MOUNT_ROOT / safe_name).resolve()
    root_resolved = USB_MOUNT_ROOT.resolve()
    if root_resolved not in target.parents or not target.exists():
        return {"ok": False, "error": "Volume USB inválido ou não encontrado."}

    subprocess.run(["sync"], check=False, timeout=15)
    proc = subprocess.run(
        ["umount", str(target)], capture_output=True, text=True, timeout=15, check=False
    )
    if proc.returncode != 0:
        return {
            "ok": False,
            "error": proc.stderr.strip() or "Não foi possível desmontar (arquivo em uso no FileBrowser ou Samba?).",
        }
    try:
        target.rmdir()
    except OSError:
        pass
    return {"ok": True, "message": f"'{safe_name}' desmontado com segurança. Pode remover o USB."}
