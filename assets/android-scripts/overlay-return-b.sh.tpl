#!/system/bin/sh
# 480s unpaused safety rollback to verified B bootloader_control block at misc+2048.
[ "__ENABLE_RETURN_B_TIMER__" = "1" ] || exit 0
[ -e /dev/.f50pro-return-timer-armed ] && exit 0
[ "$(getprop ro.boot.slot_suffix)" = "__ANDROID_SLOT_SUFFIX__" ] || exit 1
touch /dev/.f50pro-return-timer-armed
TASK_DIR=${0%/*}
KEEP=/data/local/tmp/f50pro-keep-android-test
DONE=/data/adb/f50pro-android-test-complete
TOKEN="__ROLLBACK_TOKEN__"
is_disarmed() {
    [ -f "$DONE" ] || return 1
    [ -z "$TOKEN" ] && return 0
    [ "$(cat "$DONE" 2>/dev/null)" = "$TOKEN" ]
}
is_disarmed && exit 0
[ -f "$TASK_DIR/f50pro-known-good-b-bcab.bin" ] || exit 0
# Provisioning also releases KEEP just before a planned cold reboot. Give
# that reboot a fresh window instead of racing it or losing the timer.
while :; do
    sleep 480 || exit 1
    is_disarmed && exit 0
    [ -e "$KEEP" ] || break
    # A dead host cannot remove KEEP. Only progress recorded by the root
    # provisioner on this boot may extend the pause beyond another 480s.
    STEP=/dev/.f50pro-provision-step
    last=
    idle=0
    while [ -e "$KEEP" ]; do
        is_disarmed && exit 0
        step=
        if [ -f "$STEP" ]; then read -r step < "$STEP"; fi
        if [ "$step" != "$last" ]; then
            last=$step
            idle=0
        fi
        [ "$idle" -lt 480 ] || break 2
        sleep 5 || exit 1
        idle=$((idle + 5))
    done
done
is_disarmed && exit 0
MISC=/dev/block/by-name/misc
[ -b "$MISC" ] || exit 1
# Read the complete file once. Only write the checked in-memory copy, even
# if the file is subsequently replaced. A 32-byte block encodes to 44 bytes.
GOOD="$TASK_DIR/f50pro-known-good-b-bcab.bin"
[ -f "$GOOD" ] && [ ! -L "$GOOD" ] || exit 1
[ "$(/system/bin/wc -c < "$GOOD")" -eq 32 ] || exit 1
saved=$(/system/bin/base64 < "$GOOD") || exit 1
[ "$saved" = "__RETURN_BASE64__" ] || exit 1
block_hash() {
    digest=$(/system/bin/dd if="$MISC" bs=32 skip=64 count=1 2>/dev/null | /system/bin/sha256sum) || return 1
    echo "${digest%% *}"
}
before=$(block_hash) || exit 1
case "$before" in
    __TRIAL_HASHES__) ;;
    *) exit 1 ;;
esac
is_disarmed && exit 0
[ "$(block_hash)" = "$before" ] || exit 1
printf '%s' "$saved" | /system/bin/base64 -d | \
    /system/bin/dd of="$MISC" bs=32 seek=64 count=1 conv=notrunc 2>/dev/null || exit 1
sync || exit 1
[ "$(block_hash)" = "__RETURN_SHA256__" ] || exit 1
/system/bin/reboot
