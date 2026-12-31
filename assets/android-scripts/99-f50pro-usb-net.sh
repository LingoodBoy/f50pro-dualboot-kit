#!/system/bin/sh
# Installed on request only. Older boot images always restore their compiled USB mode.
PREF=/data/adb/f50pro-usb-net.conf
LOCK=/dev/.f50pro-usb-net-switch
umask 077

# BEGIN RNDIS LAN
# The factory NCM function can keep usb0 even when RNDIS is active on usb1.
# Read the live configuration each time, including after a USB re-enumeration.
rndis_port() {
    g=/config/usb_gadget/g1
    [ -d /sys/class/net/br0/bridge ] || return 1
    for fn in "$g"/configs/b.1/f*; do
        dst=$(readlink "$fn") || continue
        case "$dst" in */functions/rndis.gs4) ;; *) continue ;; esac
        port=$(cat "$g/functions/rndis.gs4/ifname" 2>/dev/null) || return 1
        case "$port" in usb[0-9]|rndis[0-9]) ;; *) return 1 ;; esac
        nic=/sys/class/net/$port
        member=/sys/class/net/br0/brif/$port
        [ -d "$nic" ] && return 0
    done
    return 1
}

rndis_up() {
    flags=$(cat "$nic/flags" 2>/dev/null) || return 1
    [ "$((flags & 1))" = 1 ]
}

rndis_ready() {
    rndis_port && [ -e "$member" ] && rndis_up
}

rndis_attach() {
    rndis_port || return 1
    if [ ! -e "$member" ]; then
        # Never take a port from another bridge or a routed USB interface.
        [ ! -e "$nic/master" ] || return 1
        addr=$(ip -o -4 addr show dev "$port") || return 1
        [ -z "$addr" ] || return 1
    fi
    raised=0
    if ! rndis_up; then
        ip link set dev "$port" up || return 1
        raised=1
    fi
    if [ ! -e "$member" ]; then
        if ! ip link set dev "$port" master br0; then
            if [ "$raised" = 1 ] && [ ! -e "$nic/master" ]; then
                ip link set dev "$port" down
            fi
            return 1
        fi
    fi
    rndis_ready
}

rndis_wait_lan() {
    tries=0
    while [ "$tries" -lt 10 ]; do
        [ "$(getprop sys.usb.state)" = "$1" ] || return 1
        rndis_attach && return 0
        tries=$((tries+1))
        sleep 1
    done
    return 1
}
# END RNDIS LAN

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
        if [ ! -e /dev/.f50pro-usb-net-aware ]; then
            sleep 50
        elif [ "$(getprop sys.usb.state)" != rndis,adb ]; then
            # Respect the boot image's ADB recovery mode.
            exit 0
        fi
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
if apply_usb "$target"; then
    if [ "$choice" = off ] || rndis_wait_lan "$target"; then exit 0; fi
fi
# A detached shell survives the USB re-enumeration. Restore ADB even if RNDIS failed.
if [ "$1" != boot ]; then
    if [ -n "$old" ]; then save_pref "$old"; else rm -f "$PREF"; fi
fi
apply_usb "$before"
exit 1
