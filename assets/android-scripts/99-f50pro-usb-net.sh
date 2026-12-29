#!/system/bin/sh
# Installed on request only. Older boot images always restore their compiled USB mode.
PREF=/data/adb/f50pro-usb-net.conf
LOCK=/dev/.f50pro-usb-net-switch
umask 077

if [ "$#" = 0 ]; then
    [ -f "$PREF" ] || exit 0
    setsid /system/bin/sh "$0" boot </dev/null >/dev/null 2>&1 &
    exit 0
fi

case "$1" in
    boot)
        # Wait outside Magisk's service.d runner. The old UFI guard runs for 45s.
        i=0
        while [ "$(getprop sys.boot_completed)" != 1 ] || [ ! -e /dev/.f50pro-usb-root-ready ]; do
            [ "$i" -lt 120 ] || exit 1
            sleep 1
            i=$((i+1))
        done
        [ ! -e /dev/.f50pro-usb-net-aware ] || exit 0
        sleep 50
        ;;
    on|off) [ -e /dev/.f50pro-usb-root-ready ] && [ "$(getprop sys.boot_completed)" = 1 ] || exit 1 ;;
    *) exit 2 ;;
esac
mkdir "$LOCK" || exit 1
trap 'rmdir "$LOCK"' EXIT
[ ! -L "$PREF" ] || exit 1
old=
if [ -f "$PREF" ]; then old=$(cat "$PREF") || exit 1; fi
case "$old" in on|off|"") ;; *) exit 1 ;; esac
choice=$1
if [ "$1" = boot ]; then choice=$old; fi
case "$choice" in
    on) target=rndis,adb ;;
    off) target=charging,adb ;;
    *) exit 0 ;;
esac

save_pref() {
    printf '%s\n' "$1" >"$PREF.tmp.$$" && chmod 600 "$PREF.tmp.$$" && mv -f "$PREF.tmp.$$" "$PREF"
}
matches() {
    [ "$(getprop persist.sys.usb.config)" = "$1" ] &&
        [ "$(getprop sys.usb.config)" = "$1" ] &&
        [ "$(getprop sys.usb.state)" = "$1" ]
}
apply_usb() {
    matches "$1" && return 0
    setprop persist.sys.usb.config "$1" || return 1
    setprop sys.usb.config none || return 1
    i=0
    while [ "$(getprop sys.usb.state)" != none ] && [ "$i" -lt 5 ]; do
        sleep 1
        i=$((i+1))
    done
    setprop sys.usb.config "$1" || return 1
    start adbd
    i=0
    while [ "$i" -lt 12 ]; do
        matches "$1" && return 0
        sleep 1
        i=$((i+1))
    done
    return 1
}

before=$(getprop sys.usb.state)
case "$before" in
    charging,adb|rndis,adb|rndis,serial_smd,diag,adb|adb) ;;
    *) exit 1 ;;
esac
if [ "$1" != boot ]; then save_pref "$choice" || exit 1; fi
if apply_usb "$target"; then exit 0; fi
# A detached shell survives the USB re-enumeration. Restore ADB even if RNDIS failed.
if [ "$1" != boot ]; then
    if [ -n "$old" ]; then save_pref "$old"; else rm -f "$PREF"; fi
fi
apply_usb "$before"
exit 1
