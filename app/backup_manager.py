"""Consistent SQLite + configuration backup manager targeting pi_nas USB storage (7-day rotation)."""

from __future__ import annotations

import os
import re
import sqlite3
import tarfile
import tempfile
import time
from datetime import datetime
from pathlib import Path
from typing import Any

from .config import BASE_DIR, DATA_DIR, DB_FILE, SETTINGS_FILE
from .usb_manager import list_usb_mounts

BACKUP_SUBDIR = "_backups_pi_sentinel"
ADGUARD_YAML = Path("/opt/AdGuardHome/AdGuardHome.yaml")
FILEBROWSER_DB = DATA_DIR / "filebrowser.db"
REMEDIATION_DISMISSED_FILE = DATA_DIR / "remediation_dismissed.json"
LOCAL_FALLBACK_DIR = BASE_DIR / "backups"
KEEP_BACKUPS = 7


def resolve_backup_target() -> tuple[Path, str]:
    """Choose a writable USB mount (preferring pi_nas*) or fall back to local SD directory."""
    mounts = [m for m in list_usb_mounts() if not m.get("readonly")]
    mounts.sort(key=lambda m: (0 if "pi_nas" in m["name"].lower() else 1, m["name"]))
    if mounts:
        dest = Path(mounts[0]["mountpoint"]) / BACKUP_SUBDIR
        return dest, f"USB ({mounts[0]['name']})"
    return LOCAL_FALLBACK_DIR, "Cartão SD (fallback — sem USB gravável)"


def create_backup() -> dict[str, Any]:
    """Create a compressed tar.gz snapshot using sqlite3.backup() and rotate to last 7 files."""
    dest_dir, location_label = resolve_backup_target()
    dest_dir.mkdir(parents=True, exist_ok=True)
    ts_str = datetime.now().strftime("%Y%m%d-%H%M%S")
    archive_name = f"pi-sentinel-backup-{ts_str}.tar.gz"
    archive_path = dest_dir / archive_name

    included: list[str] = []
    with tempfile.TemporaryDirectory(prefix="pisentinel_bak_") as tmp:
        tmp_dir = Path(tmp)

        # 1. Hot-safe SQLite snapshot via native backup API (never corrupts WAL DB!)
        if DB_FILE.exists():
            snap_db = tmp_dir / "sentinel.db"
            src_conn = sqlite3.connect(str(DB_FILE), timeout=15)
            dst_conn = sqlite3.connect(str(snap_db))
            try:
                src_conn.backup(dst_conn)
            finally:
                dst_conn.close()
                src_conn.close()
            included.append("sentinel.db")

        # 2. Config & auxiliary files
        extras: list[tuple[Path, str]] = [
            (SETTINGS_FILE, "settings.json"),
            (FILEBROWSER_DB, "filebrowser.db"),
            (ADGUARD_YAML, "AdGuardHome.yaml"),
            (REMEDIATION_DISMISSED_FILE, "remediation_dismissed.json"),
        ]

        with tarfile.open(archive_path, "w:gz") as tar:
            if (tmp_dir / "sentinel.db").exists():
                tar.add(tmp_dir / "sentinel.db", arcname="sentinel.db")
            for src_path, arc_name in extras:
                if src_path.exists():
                    try:
                        tar.add(src_path, arcname=arc_name)
                        included.append(arc_name)
                    except OSError:
                        pass

    try:
        os.chmod(archive_path, 0o600)
    except OSError:
        pass

    # Rotate: keep only newest KEEP_BACKUPS archives
    backups = sorted(
        dest_dir.glob("pi-sentinel-backup-*.tar.gz"),
        key=lambda p: p.stat().st_mtime,
        reverse=True,
    )
    removed: list[str] = []
    for old in backups[KEEP_BACKUPS:]:
        try:
            old.unlink()
            removed.append(old.name)
        except OSError:
            pass

    size_kb = round(archive_path.stat().st_size / 1024, 1) if archive_path.exists() else 0.0
    return {
        "ok": True,
        "filename": archive_name,
        "path": str(archive_path),
        "location": location_label,
        "size_kb": size_kb,
        "included": included,
        "rotated_removed": len(removed),
        "ts": int(time.time()),
    }


def list_backups() -> dict[str, Any]:
    """List available backups from both current USB target and local fallback."""
    dest_dir, location_label = resolve_backup_target()
    items: list[dict[str, Any]] = []
    seen_dirs: list[tuple[Path, str]] = [(dest_dir, location_label)]
    if dest_dir != LOCAL_FALLBACK_DIR and LOCAL_FALLBACK_DIR.exists():
        seen_dirs.append((LOCAL_FALLBACK_DIR, "Cartão SD"))

    for directory, loc in seen_dirs:
        if not directory.exists():
            continue
        for p in sorted(directory.glob("pi-sentinel-backup-*.tar.gz"), key=lambda x: x.stat().st_mtime, reverse=True):
            st = p.stat()
            items.append(
                {
                    "filename": p.name,
                    "location": loc,
                    "path": str(p),
                    "size_kb": round(st.st_size / 1024, 1),
                    "ts": int(st.st_mtime),
                }
            )

    return {
        "target_dir": str(dest_dir),
        "target_location": location_label,
        "retention": KEEP_BACKUPS,
        "backups": items[:14],
    }


BACKUP_NAME_RE = re.compile(r"^pi-sentinel-backup-\d{8}-\d{6}\.tar\.gz$")


def resolve_backup_file_for_download(filename: str) -> Path | None:
    """Safely locate an existing backup archive by exact filename (zero path traversal)."""
    if not BACKUP_NAME_RE.match(filename or ""):
        return None
    dest_dir, _ = resolve_backup_target()
    candidates = [dest_dir / filename, LOCAL_FALLBACK_DIR / filename]
    for p in candidates:
        if p.exists() and p.is_file():
            return p
    return None
