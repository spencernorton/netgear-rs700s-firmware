#!/bin/sh
# /etc/init.d/norvi-omada-boot.sh — Norvi v1.0.12-omada Boot Hook (strictly additive, non-blocking).
# Invoked as:
#   S94norvi-boot-lockdown start -> early non-blocking primary BSS boot-lockdown before S95acos_init.sh
#   S99norvi-omada start         -> Dropbear SSH (-j -k -T 5 -l br0), LLDP, VLAN-AP watchdog, post-boot sync
PATH=/bin:/sbin:/usr/bin:/usr/sbin
export PATH

SCRIPT_NAME=$(basename "$0" 2>/dev/null || echo "S99norvi-omada")

case "${1:-start}" in
  start|"")
    # Disable L3 forwarding & enforce strict ARP at earliest boot
    sysctl -w net.ipv4.ip_forward=0 >/dev/null 2>&1 || true
    sysctl -w net.ipv6.conf.all.forwarding=0 >/dev/null 2>&1 || true
    sysctl -w net.ipv4.conf.all.arp_ignore=2 >/dev/null 2>&1 || true
    sysctl -w net.ipv4.conf.all.arp_announce=2 >/dev/null 2>&1 || true

    # S94 early hook: start boot-lockdown guard before S95acos_init.sh brings up Wi-Fi, then return immediately
    if [ "$SCRIPT_NAME" = "S94norvi-boot-lockdown" ]; then
        if [ -x /usr/sbin/norvi-vlan-ap ]; then
            /usr/sbin/norvi-vlan-ap boot-lockdown --once </dev/null >/dev/null 2>&1 || true
            /usr/sbin/norvi-vlan-ap boot-lockdown </dev/null >/dev/null 2>&1 &
        fi
        exit 0
    fi

    # Also ensure boot-lockdown is running if invoked directly via S99norvi-omada
    if [ -x /usr/sbin/norvi-vlan-ap ]; then
        /usr/sbin/norvi-vlan-ap boot-lockdown </dev/null >/dev/null 2>&1 &
    fi

    (
        DATA_DIR=/data/norvi
        CTL_DIR=/var/run/norvi-ctl
        AP_CONF="$DATA_DIR/ap.conf"
        umask 077
        if ! mkdir -p "$CTL_DIR" 2>/dev/null || ! chmod 700 "$CTL_DIR" 2>/dev/null; then
            exit 1
        fi
        LOG="$CTL_DIR/boot.log"
        : > "$LOG"

        # Wait for mounted /data filesystem AND br0 IPv4 readiness (up to 30s) before starting Dropbear -l br0
        data_mounted=0
        br0_ready=0
        w=0
        while [ "$w" -lt 30 ]; do
            if grep -q '[[:space:]]/data[[:space:]]' /proc/mounts 2>/dev/null; then
                data_mounted=1
            fi
            if [ -d /sys/class/net/br0 ] && ip -4 addr show dev br0 2>/dev/null | grep -q 'inet '; then
                br0_ready=1
            fi
            if [ "$data_mounted" -eq 1 ] && [ "$br0_ready" -eq 1 ]; then
                break
            fi
            sleep 1
            w=$((w + 1))
        done
        echo "boot: ready wait ${w}s (br0=${br0_ready} data_mounted=${data_mounted})" >>"$LOG"

        KEY="$CTL_DIR/dropbear_ed25519_host_key"
        if [ "$data_mounted" -eq 1 ] && mkdir -p "$DATA_DIR" "$DATA_DIR/keys" 2>/dev/null; then
            chmod 700 "$DATA_DIR" "$DATA_DIR/keys" 2>/dev/null || true
            KEY="$DATA_DIR/dropbear_ed25519_host_key"
        else
            echo "boot: WARN /data not mounted; using ephemeral recovery SSH host key in $CTL_DIR" >>"$LOG"
        fi

        if [ ! -f "$KEY" ]; then
            if /usr/sbin/dropbearkey -t ed25519 -f "$KEY" >>"$LOG" 2>&1; then
                chmod 600 "$KEY" 2>/dev/null || true
            else
                echo "boot: ERR dropbearkey failed for $KEY" >>"$LOG"
            fi
        fi

        # Merge baked-in recovery keys + optional persistent /data/norvi/authorized_keys
        # inside root-owned 0700 /var/run/norvi-ctl with explicit error checks.
        AK_DEST="$CTL_DIR/authorized_keys"
        ak_ok=0
        umask 077
        AK_TMP=$(mktemp "$CTL_DIR/ak.XXXXXX" 2>/dev/null || true)
        if [ -n "$AK_TMP" ]; then
            if {
                cat /etc/norvi/authorized_keys 2>/dev/null
                if [ -s "$DATA_DIR/authorized_keys" ]; then
                    printf '\n'
                    cat "$DATA_DIR/authorized_keys" 2>/dev/null || true
                fi
            } > "$AK_TMP" && [ -s "$AK_TMP" ] && chmod 600 "$AK_TMP" && mv -f "$AK_TMP" "$AK_DEST"; then
                ak_ok=1
            else
                rm -f "$AK_TMP"
                echo "boot: ERR failed to stage authorized_keys" >>"$LOG"
            fi
        else
            echo "boot: ERR mktemp failed in $CTL_DIR" >>"$LOG"
        fi

        # Start Dropbear key-only (compiled without password auth), no port forwarding (-j -k),
        # max 5 auth tries (-T 5), bound strictly to management bridge br0 (-l br0), with bounded retry.
        if [ "$ak_ok" -eq 1 ] && [ -s "$KEY" ]; then
            attempt=0
            while [ "$attempt" -lt 5 ]; do
                if [ -f /var/run/norvi_db.pid ] && kill -0 "$(cat /var/run/norvi_db.pid 2>/dev/null)" 2>/dev/null; then
                    break
                fi
                if [ -d /sys/class/net/br0 ]; then
                    /usr/sbin/dropbear -j -k -T 5 -l br0 -p 2222 -r "$KEY" -P /var/run/norvi_db.pid >>"$LOG" 2>&1
                    rc=$?
                    sleep 1
                    pid=$(cat /var/run/norvi_db.pid 2>/dev/null)
                    if [ "$rc" -eq 0 ] && [ -n "$pid" ] && kill -0 "$pid" 2>/dev/null; then
                        echo "boot: dropbear OK pid=$pid attempt=$((attempt + 1)) key=$KEY" >>"$LOG"
                        break
                    fi
                    echo "boot: WARN dropbear attempt $((attempt + 1)) failed (rc=$rc)" >>"$LOG"
                else
                    echo "boot: WARN br0 missing on dropbear attempt $((attempt + 1))" >>"$LOG"
                fi
                attempt=$((attempt + 1))
                sleep 2
            done
        else
            echo "boot: ERR skipping dropbear launch (ak_ok=$ak_ok key=$KEY)" >>"$LOG"
        fi

        # Safe key=value parser for optional /data/norvi/ap.conf
        LED_MODE=""
        LLDP_ENABLED="1"
        SYSLOG_REMOTE=""
        if [ -f "$AP_CONF" ]; then
            while IFS= read -r line || [ -n "$line" ]; do
                case "$line" in
                    ""|\#*) continue ;;
                    LED_MODE=*) LED_MODE="${line#LED_MODE=}" ;;
                    LLDP_ENABLED=*) LLDP_ENABLED="${line#LLDP_ENABLED=}" ;;
                    SYSLOG_REMOTE=*) SYSLOG_REMOTE="${line#SYSLOG_REMOTE=}" ;;
                esac
            done < "$AP_CONF"
        fi

        if [ -n "$SYSLOG_REMOTE" ]; then
            case "$SYSLOG_REMOTE" in
                *[!A-Za-z0-9.:-]*)
                    echo "boot: ignoring invalid SYSLOG_REMOTE" >>"$LOG"
                    ;;
                *)
                    for sp in $(pidof syslogd 2>/dev/null); do
                        kill "$sp" 2>/dev/null || true
                    done
                    sleep 1
                    syslogd -C3072 -L -R "$SYSLOG_REMOTE" >/dev/null 2>&1
                    echo "boot: syslogd remote=$SYSLOG_REMOTE rc=$?" >>"$LOG"
                    ;;
            esac
        fi

        if [ "$LLDP_ENABLED" != "0" ] && [ -x /usr/sbin/norvi-lldpd ]; then
            if [ ! -f /var/run/norvi-lldp/lldpd.pid ] || ! kill -0 "$(cat /var/run/norvi-lldp/lldpd.pid 2>/dev/null)" 2>/dev/null; then
                /usr/sbin/norvi-lldpd >/dev/null 2>&1 &
                echo "boot: launched norvi-lldpd" >>"$LOG"
            fi
        fi

        # Re-assert AP L3 forwarding off after stock S95acos_init.sh finishes
        sysctl -w net.ipv4.ip_forward=0 >/dev/null 2>&1 || true
        sysctl -w net.ipv6.conf.all.forwarding=0 >/dev/null 2>&1 || true
        sysctl -w net.ipv4.conf.all.arp_ignore=2 >/dev/null 2>&1 || true
        sysctl -w net.ipv4.conf.all.arp_announce=2 >/dev/null 2>&1 || true
        sysctl -w net.ipv4.conf.br0.arp_ignore=2 >/dev/null 2>&1 || true
        sysctl -w net.ipv4.conf.br0.arp_announce=2 >/dev/null 2>&1 || true

        # Sync persistent blocklist BEFORE launching norvi-vlan-ap watch
        if [ -x /usr/sbin/norvi-ap-ctl ] && [ -s "$DATA_DIR/blocklist.txt" ]; then
            /usr/sbin/norvi-ap-ctl block-sync >/dev/null 2>&1 || true
            echo "boot: synced persistent blocklist pre-watch" >>"$LOG"
        fi

        if [ -x /usr/sbin/norvi-vlan-ap ]; then
            /usr/sbin/norvi-vlan-ap watch >/dev/null 2>&1 &
            echo "boot: launched norvi-vlan-ap watch" >>"$LOG"
        fi

        sleep 15
        if [ -x /usr/sbin/norvi-ap-ctl ]; then
            # Reconcile ratelimits non-destructively (seeds from persistent only if rules.db absent; never clobbers runtime overrides)
            if [ -s "$DATA_DIR/ratelimits.conf" ]; then
                /usr/sbin/norvi-ap-ctl ratelimit-reconcile >/dev/null 2>&1 || true
                echo "boot: reconciled persistent ratelimits" >>"$LOG"
            fi
            if [ "$LED_MODE" = "off" ]; then
                /usr/sbin/norvi-ap-ctl led off >/dev/null 2>&1 || true
                echo "boot: applied LED_MODE=off" >>"$LOG"
            fi
        fi
    ) </dev/null >/dev/null 2>&1 &
    exit 0
    ;;
  stop)
    if [ -x /usr/sbin/norvi-vlan-ap ]; then
        /usr/sbin/norvi-vlan-ap stop-all >/dev/null 2>&1 || true
    fi
    if [ -f /var/run/norvi-lldp/lldpd.pid ]; then
        kill "$(cat /var/run/norvi-lldp/lldpd.pid 2>/dev/null)" 2>/dev/null || true
    fi
    if [ -f /var/run/norvi_db.pid ]; then
        kill "$(cat /var/run/norvi_db.pid 2>/dev/null)" 2>/dev/null || true
    fi
    exit 0
    ;;
esac
