#!/usr/bin/env bash
# Pi-Sentinel USB Auto-Mounter (FAT32, exFAT, NTFS via ntfs3/ntfs-3g, ext4/xfs/btrfs)
set -euo pipefail

# Serialize concurrent udev/boot-scan invocations to avoid duplicate mounts
exec 9>/run/pi-usb-mount.lock
flock -x 9

ACTION="${1:-}"
DEVNAME="${2:-}"
MOUNT_ROOT="/srv/usb"
OWNER_UID="$(id -u vision 2>/dev/null || echo 1000)"
OWNER_GID="$(id -g vision 2>/dev/null || echo 1000)"

mkdir -p "$MOUNT_ROOT"
chown "${OWNER_UID}:${OWNER_GID}" "$MOUNT_ROOT"

sanitize() {
  echo "$1" | tr ' ' '_' | tr -cd '[:alnum:]._-' | cut -c1-40
}

is_usb_block() {
  local devbase="$1"
  local sys_path="/sys/class/block/${devbase}"
  [[ -e "$sys_path" ]] || return 1
  local resolved
  resolved="$(readlink -f "$sys_path" 2>/dev/null || true)"
  [[ "$resolved" == *"/usb"* ]]
}

do_mount() {
  local dname="$1"
  local dev="/dev/${dname}"
  [[ -b "$dev" ]] || return 0

  # Never touch SD card, loop, or zram
  if [[ "$dname" == mmcblk* || "$dname" == loop* || "$dname" == zram* ]]; then
    return 0
  fi

  # Skip whole disk (e.g., sda) if it actually contains partitions (sda1, ...)
  if [[ "$dname" =~ ^sd[a-z]$ ]]; then
    local child_cnt
    child_cnt="$(lsblk -n -o NAME "$dev" 2>/dev/null | wc -l || echo 1)"
    if [[ "$child_cnt" -gt 1 ]]; then
      return 0
    fi
  fi

  local fstype
  fstype="$(blkid -o value -s TYPE "$dev" 2>/dev/null || true)"
  [[ -n "$fstype" ]] || return 0
  [[ "$fstype" == "swap" ]] && return 0

  # Already mounted?
  if findmnt -rn -S "$dev" >/dev/null 2>&1 || grep -qs "^${dev} " /proc/mounts; then
    return 0
  fi

  local label mnt_name mnt_dir
  label="$(blkid -o value -s LABEL "$dev" 2>/dev/null || true)"
  label="$(sanitize "$label")"
  if [[ -n "$label" ]]; then
    mnt_name="${label}_${dname}"
  else
    mnt_name="usb_${dname}"
  fi

  mnt_dir="${MOUNT_ROOT}/${mnt_name}"
  mkdir -p "$mnt_dir"

  local ok=0
  case "$fstype" in
    vfat|fat|msdos)
      mount -t vfat -o "rw,nosuid,nodev,uid=${OWNER_UID},gid=${OWNER_GID},umask=0002,utf8=1" "$dev" "$mnt_dir" && ok=1 || ok=0
      ;;
    exfat)
      mount -t exfat -o "rw,nosuid,nodev,uid=${OWNER_UID},gid=${OWNER_GID},umask=0002" "$dev" "$mnt_dir" && ok=1 || ok=0
      ;;
    ntfs|ntfs3)
      # 1) Native kernel ntfs3 (fast on Pi 3, supports dirty flag with force)
      if mount -t ntfs3 -o "rw,nosuid,nodev,uid=${OWNER_UID},gid=${OWNER_GID},umask=0002,iocharset=utf8" "$dev" "$mnt_dir" 2>/dev/null; then
        ok=1
      # 2) ntfs-3g fallback (without deprecated big_writes)
      elif mount -t ntfs-3g -o "rw,nosuid,nodev,uid=${OWNER_UID},gid=${OWNER_GID},umask=0002" "$dev" "$mnt_dir" 2>/dev/null; then
        ok=1
      # 3) Dirty Windows NTFS fallback: mount read-only safely so files are still accessible
      elif mount -t ntfs3 -o "ro,nosuid,nodev,uid=${OWNER_UID},gid=${OWNER_GID},umask=0002,iocharset=utf8" "$dev" "$mnt_dir" 2>/dev/null \
        || mount -t ntfs-3g -o "ro,nosuid,nodev,uid=${OWNER_UID},gid=${OWNER_GID},umask=0002" "$dev" "$mnt_dir" 2>/dev/null; then
        ok=1
        logger -t pi-usb-mount "Mounted dirty NTFS ${dev} read-only at ${mnt_dir}"
      fi
      ;;
    ext2|ext3|ext4|btrfs|xfs)
      mount -o "rw,nosuid,nodev,noatime" "$dev" "$mnt_dir" && ok=1 || ok=0
      ;;
    *)
      mount -o "ro,nosuid,nodev" "$dev" "$mnt_dir" && ok=1 || ok=0
      ;;
  esac

  if [[ "$ok" -eq 1 ]]; then
    logger -t pi-usb-mount "Mounted ${dev} (${fstype}) at ${mnt_dir}"
  else
    rmdir "$mnt_dir" 2>/dev/null || true
    logger -t pi-usb-mount "FAILED to mount ${dev} (${fstype})"
    return 1
  fi
}

do_umount() {
  local dname="$1"
  local dev="/dev/${dname}"
  local target
  target="$(awk -v d="$dev" '$1==d {print $2; exit}' /proc/mounts 2>/dev/null || true)"
  if [[ -n "$target" && "$target" == "${MOUNT_ROOT}/"* ]]; then
    sync || true
    umount "$target" 2>/dev/null || umount -l "$target" 2>/dev/null || true
    rmdir "$target" 2>/dev/null || true
    logger -t pi-usb-mount "Unmounted ${dev} from ${target}"
  fi
  find "$MOUNT_ROOT" -mindepth 1 -maxdepth 1 -type d -empty -delete 2>/dev/null || true
}

do_scan() {
  local name
  for devpath in /dev/sd[a-z][0-9]* /dev/sd[a-z]; do
    [[ -b "$devpath" ]] || continue
    name="$(basename "$devpath")"
    if is_usb_block "$name"; then
      do_mount "$name" || true
    fi
  done
  find "$MOUNT_ROOT" -mindepth 1 -maxdepth 1 -type d -empty -delete 2>/dev/null || true
}

case "$ACTION" in
  add) [[ -n "$DEVNAME" ]] && do_mount "$DEVNAME" ;;
  remove) [[ -n "$DEVNAME" ]] && do_umount "$DEVNAME" ;;
  scan) do_scan ;;
  *) echo "Usage: $0 {add <dev>|remove <dev>|scan}"; exit 1 ;;
esac
