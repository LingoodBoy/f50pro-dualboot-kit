#!/system/bin/sh
export PATH=/system/bin:/vendor/bin:/system/xbin:"$PATH"
LOG=/cache/ufi-tools-key.log
DRY=0
[ "${1:-}" = "--dry-run" ] && DRY=1

log() {
  echo "[$(date)] $*" >> "$LOG"
  echo "$*"
}

ANDROID_SLOT_SUFFIX="__ANDROID_SLOT_SUFFIX__"
OPENWRT_SLOT_SUFFIX="__OPENWRT_SLOT_SUFFIX__"
case "$ANDROID_SLOT_SUFFIX/$OPENWRT_SLOT_SUFFIX" in
  _a/_b|_b/_a) ;;
  *) log "ABORT: invalid slot layout"; exit 1 ;;
esac

[ "$(getprop ro.boot.slot_suffix)" = "$ANDROID_SLOT_SUFFIX" ] || { log "ABORT: not on $ANDROID_SLOT_SUFFIX slot"; exit 1; }

MISC=/dev/block/by-name/misc
BOOT_ANDROID=/dev/block/by-name/boot${ANDROID_SLOT_SUFFIX}
BOOT_OPENWRT=/dev/block/by-name/boot${OPENWRT_SLOT_SUFFIX}
BC_BIN=/data/adb/known-good-b-bcab.bin

[ -b "$MISC" ] && [ -b "$BOOT_ANDROID" ] && [ -b "$BOOT_OPENWRT" ] || { log "ABORT: missing block device"; exit 1; }
[ -f "$BC_BIN" ] && [ ! -L "$BC_BIN" ] && [ "$(wc -c < "$BC_BIN")" -eq 32 ] || { log "ABORT: invalid control bin"; exit 1; }
# Pin the same bytes that were verified before installation. Never re-open
# the mutable file for the write or use it as the reference for readback.
saved=$(base64 < "$BC_BIN") || { log "ABORT: unreadable control bin"; exit 1; }
[ "$saved" = "__SWITCH_BASE64__" ] || { log "ABORT: control bin changed"; exit 1; }

block_hash() {
  digest=$(dd if="$MISC" bs=32 skip=64 count=1 2>/dev/null | sha256sum) || return 1
  echo "${digest%% *}"
}
before=$(block_hash) || { log "ABORT: unreadable misc"; exit 1; }
if [ "${1:-}" = "--reboot-only" ] && [ "$before" != "__SWITCH_SHA256__" ]; then
  log "ABORT: OpenWrt boot selection changed before retry"
  exit 1
fi
case "$before" in
  __SWITCH_SHA256__|__SWITCH_HASHES__) ;;
  *) log "ABORT: unexpected Android boot control"; exit 1 ;;
esac

header_hash() {
  [ "$(dd if="$1" bs=8 count=1 2>/dev/null)" = "ANDROID!" ] || return 1
  [ "$(dd if="$1" bs=4096 count=16 2>/dev/null | wc -c)" -eq 65536 ] || return 1
  digest=$(dd if="$1" bs=4096 count=16 2>/dev/null | sha256sum) || return 1
  echo "${digest%% *}"
}
HA=$(header_hash "$BOOT_ANDROID") || { log "ABORT: unreadable Android boot header"; exit 1; }
HB=$(header_hash "$BOOT_OPENWRT") || { log "ABORT: unreadable OpenWrt boot header"; exit 1; }
[ -n "$HA" ] && [ -n "$HB" ] && [ "$HA" != "$HB" ] || { log "ABORT: matching boot headers"; exit 1; }

if [ "$DRY" -eq 1 ]; then
  log "DRY_RUN_OK boot${ANDROID_SLOT_SUFFIX}=$HA boot${OPENWRT_SLOT_SUFFIX}=$HB"
  exit 0
fi

log "SWITCH_TO_OPENWRT(${OPENWRT_SLOT_SUFFIX}) triggered (5s long press)"
for l in wifi_red wifi_green wifi_blue net_red net_green net_blue; do
  [ -w "/sys/class/leds/$l/brightness" ] && echo 0 > "/sys/class/leds/$l/brightness" 2>/dev/null || true
done
[ -w /sys/class/leds/wifi_green/brightness ] && echo 255 > /sys/class/leds/wifi_green/brightness 2>/dev/null || true
[ -w /sys/class/leds/net_green/brightness ] && echo 255 > /sys/class/leds/net_green/brightness 2>/dev/null || true

abort_switch() {
  log "ABORT: $*"
  rm -f /cache/.f50pro-switch-linux
  exit 1
}
touch /cache/.f50pro-switch-linux || abort_switch "cannot record switch"
sync || abort_switch "sync failed"
[ "$(block_hash)" = "$before" ] || abort_switch "boot control changed during switch"
# A previous switch may have committed misc and lost power or failed to reboot.
if [ "$before" != "__SWITCH_SHA256__" ]; then
  printf '%s' "$saved" | base64 -d | dd of="$MISC" bs=32 seek=64 count=1 conv=notrunc 2>/dev/null || abort_switch "misc write failed"
fi
sync || abort_switch "misc sync failed"
[ "$(block_hash)" = "__SWITCH_SHA256__" ] || abort_switch "misc readback verify failed"

log "misc+2048 verified OK; rebooting to OpenWrt ${OPENWRT_SLOT_SUFFIX}"
exec /system/bin/reboot
