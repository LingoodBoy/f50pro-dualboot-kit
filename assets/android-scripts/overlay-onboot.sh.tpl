#!/system/bin/sh
# Headless ADB + Magisk bootstrap with RSA public-key authentication.
[ -e /dev/.f50pro-usb-root-ready ] && exit 0
TASK_DIR=${0%/*}
if [ -x "$TASK_DIR/magisk" ]; then
    MAGISK="$TASK_DIR/magisk"
else
    MAGISK=/debug_ramdisk/magisk
fi

LOG=/dev/null
if [ -d /cache ]; then
    if : >> /cache/f50pro-usb-root.log 2>/dev/null; then
        LOG=/cache/f50pro-usb-root.log
        chmod 0644 "$LOG" 2>/dev/null || true
    fi
fi
exec >> "$LOG" 2>&1

SLOT=$(getprop ro.boot.slot_suffix)
echo "stage=start slot=${SLOT:-unset} magisk=$MAGISK"
[ "$SLOT" = "__ANDROID_SLOT_SUFFIX__" ] || exit 1
[ -d /data/misc ] || exit 1

mkdir -p /data/adb/magisk
chmod 0700 /data/adb
cp "$MAGISK" /data/adb/magisk/magisk
chmod 0755 /data/adb/magisk/magisk
ln -sf /data/adb/magisk/magisk /data/adb/magisk/resetprop

KEY_FILE=/data/misc/adb/adb_keys
mkdir -p /data/misc/adb
KEY_LINE=$(cat "$TASK_DIR/f50pro-adb-authorized-key.pub")
if [ -n "$KEY_LINE" ] && ! grep -qxF "$KEY_LINE" "$KEY_FILE" 2>/dev/null; then
    printf '%s\n' "$KEY_LINE" >> "$KEY_FILE"
fi
chown 1000:2000 "$KEY_FILE" 2>/dev/null || true
chmod 0640 "$KEY_FILE" 2>/dev/null || true
restorecon "$KEY_FILE" 2>/dev/null || true

if [ ! -f /data/adb/f50pro-usb-config-before-root.txt ]; then
    getprop persist.sys.usb.config > /data/adb/f50pro-usb-config-before-root.txt 2>/dev/null || true
fi

/data/adb/magisk/resetprop -n ro.debuggable 1
/data/adb/magisk/resetprop -n ro.adb.secure 1
setprop persist.adb.tcp.port -1
setprop service.adb.tcp.port -1
setprop service.adb.root 1

TARGET_USB="__USB_MODE__"
# Only accept the two network preferences, never arbitrary USB functions.
if [ -f /data/adb/f50pro-usb-net.conf ]; then
    case "$(cat /data/adb/f50pro-usb-net.conf)" in
        on) TARGET_USB=rndis,adb ;;
        off) TARGET_USB=charging,adb ;;
    esac
fi
setprop persist.sys.usb.config "$TARGET_USB"
setprop sys.usb.config none
i=0
while [ "$(getprop sys.usb.state)" != "none" ] && [ "$i" -lt 10 ]; do
    sleep 1
    i=$((i + 1))
done
setprop sys.usb.config "$TARGET_USB"
start adbd
# Keep a recovery transport if this Android build rejects the RNDIS composition.
if [ "$TARGET_USB" = rndis,adb ]; then
    i=0
    while [ "$(getprop sys.usb.state)" != "$TARGET_USB" ] && [ "$i" -lt 12 ]; do
        sleep 1
        i=$((i + 1))
    done
    if [ "$(getprop sys.usb.state)" != "$TARGET_USB" ]; then
        TARGET_USB=charging,adb
        setprop persist.sys.usb.config "$TARGET_USB"
        setprop sys.usb.config none
        sleep 1
        setprop sys.usb.config "$TARGET_USB"
        start adbd
    fi
fi
touch /dev/.f50pro-usb-root-ready
touch /dev/.f50pro-usb-net-aware
case "$TARGET_USB" in
    rndis,adb|rndis,serial_smd,diag,adb)
        # The vendor LAN starts later than adbd. Keep the recovery path responsive.
        (
            # __RNDIS_LAN_FUNCTIONS__
            n=0
            while [ "$(getprop sys.boot_completed)" != 1 ]; do
                [ "$n" -lt 120 ] || exit 1
                n=$((n+1))
                sleep 1
            done
            mkdir /dev/.f50pro-usb-net-switch || exit 0
            trap 'rmdir /dev/.f50pro-usb-net-switch' EXIT
            rndis_wait_lan "$TARGET_USB" || echo "rndis_lan_unavailable=1"
        ) &
        ;;
esac
echo "usb_adb_requested=1 mode=$TARGET_USB auth=1"

(
    j=0
    while [ "$j" -lt 15 ]; do
        if "$MAGISK" --sqlite "INSERT OR REPLACE INTO settings (key,value) VALUES ('root_access',3);" 2>/dev/null && \
           "$MAGISK" --sqlite "INSERT OR REPLACE INTO policies (uid,policy,until,logging,notification) VALUES (2000,2,0,1,1);" 2>/dev/null; then
            echo "magisk_policy_seeded=1 attempt=$j"
            break
        fi
        sleep 1
        j=$((j + 1))
    done
    settings put global adb_enabled 1 >/dev/null 2>&1 || true
) &
