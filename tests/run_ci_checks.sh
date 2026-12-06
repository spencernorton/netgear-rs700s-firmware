#!/usr/bin/env bash
set -euo pipefail

mode="${1:---all}"

run_shell() {
    for f in overlay/norvi-omada-boot.sh overlay/norvi-vlan-ap overlay/norvi-ap-ctl overlay/norvi-ap-ctl-ssh; do
        sh -n "$f"
    done
    bash -n tools/build_firmware.sh
    bash -n tests/run_ci_checks.sh
    shellcheck -S error overlay/norvi-omada-boot.sh overlay/norvi-vlan-ap overlay/norvi-ap-ctl overlay/norvi-ap-ctl-ssh
    if grep -rnE '(^|[|;&( ]|\$\()((sort|uniq|comm|base64|readlink|realpath|timeout)\b|command[[:space:]]+-v)' overlay/ \
        | grep -vE ':[0-9]+:[[:space:]]*#' \
        | grep -v 'sort_unique_file'; then
        echo "ERROR: unsupported RS700S BusyBox applet used in overlay/" >&2
        exit 1
    fi
    echo "BusyBox applet compliance OK"

    vt=$(mktemp -d)
    trap 'rm -rf "$vt"' RETURN
    export NORVI_KEYS_DIR="$vt"
    printf 'dummypsk12345\n' > "$vt/example.psk"
    printf 'ENABLED=1\nSTEER_POLICY=default-trusted\nVLAN|30\nSTEER_VAP|wl0|1|30|wpa23|0|0|ExampleWiFi|%s/example.psk\nSTEER_VAP|wl1|1|30|wpa23|0|0|ExampleWiFi|%s/example.psk\nSTEER_MAC|02:00:00:00:10:01|30\nLANPORT|eth4.0|30\n' "$vt" "$vt" > "$vt/valid.conf"
    sh overlay/norvi-vlan-ap validate "$vt/valid.conf" | grep -q '"ok":true'

    printf 'ENABLED=1\nSTEER_POLICY=default-trusted\nSTEER_MAC|02:00:00:00:10:01|30\nSTEER_MAC|02:00:00:00:10:01|40\n' > "$vt/bad.conf"
    if sh overlay/norvi-vlan-ap validate "$vt/bad.conf" >/dev/null 2>&1; then
        echo "ERROR: validate failed to reject conflicting STEER_MAC" >&2
        exit 1
    fi

    printf 'ENABLED=1\nSTEER_POLICY=default-guest\nVLAN|30\nVLAN|40\nSTEER_VAP|wl0|1|30|wpa23|0|0|ExampleWiFi|%s/example.psk\nGUEST_VAP|wl0|2|40|wpa23|1|0|ExampleWiFi|%s/example.psk\nTRUSTED_MAC|02:00:00:00:20:01\nSTEER_MAC|02:00:00:00:10:01|30\n' "$vt" "$vt" > "$vt/dg_ok.conf"
    sh overlay/norvi-vlan-ap validate "$vt/dg_ok.conf" | grep -q '"ok":true'

    printf 'ENABLED=1\nSTEER_POLICY=default-guest\nVLAN|40\nGUEST_VAP|wl0|1|40|wpa23|0|0|ExampleWiFi|%s/example.psk\nTRUSTED_MAC|02:00:00:00:20:01\n' "$vt" > "$vt/dg_bad.conf"
    if sh overlay/norvi-vlan-ap validate "$vt/dg_bad.conf" >/dev/null 2>&1; then
        echo "ERROR: validate failed to reject GUEST_VAP isolate=0" >&2
        exit 1
    fi

    printf 'ENABLED=1\nSTEER_POLICY=default-guest\nVLAN|40\nGUEST_VAP|wl0|1|40|wpa23|1|0|ExampleWiFi|/etc/passwd\nTRUSTED_MAC|02:00:00:00:20:01\n' "$vt" > "$vt/bad_psk.conf"
    if sh overlay/norvi-vlan-ap validate "$vt/bad_psk.conf" >/dev/null 2>&1; then
        echo "ERROR: validate failed to reject psk_file outside NORVI_KEYS_DIR" >&2
        exit 1
    fi

    for denied in "config-apply" "psk-set foo" "psk-del foo" "lldp-config-apply" "reboot" "config-validate"; do
        set +e
        out=$(SSH_ORIGINAL_COMMAND="$denied" sh overlay/norvi-ap-ctl-ssh --role=ops 2>&1)
        rc=$?
        set -e
        if [ "$rc" -ne 126 ] || ! printf '%s' "$out" | grep -q "subcommand not allowed for ops role"; then
            echo "ERROR: ops role unexpected rc=$rc out=$out for $denied" >&2
            exit 1
        fi
    done

    for denied_p in "led off --persist" "block 02:00:00:00:10:01 --persist" "ratelimit-vap wl1.2 50000 50000 --persist" "ratelimit-client 02:00:00:00:10:01 10000 10000 --persist"; do
        set +e
        out=$(SSH_ORIGINAL_COMMAND="$denied_p" sh overlay/norvi-ap-ctl-ssh --role=ops 2>&1)
        rc=$?
        set -e
        if [ "$rc" -ne 126 ] || ! printf '%s' "$out" | grep -q -- "--persist not allowed for ops role"; then
            echo "ERROR: ops role failed to reject --persist ($denied_p): rc=$rc out=$out" >&2
            exit 1
        fi
    done

    sh tests/test_steer_failclosed.sh overlay/norvi-vlan-ap
}

run_c() {
    ctmp=$(mktemp -d)
    trap 'rm -rf "$ctmp"' RETURN
    gcc -std=gnu11 -Wall -Wextra -Werror -O2 -o "$ctmp/norvi-lldpd" src/norvi-lldpd.c
    "$ctmp/norvi-lldpd" --version
    printf 'ENABLED=1\nTX_ENABLED=0\n' > "$ctmp/lldp_notx.conf"
    "$ctmp/norvi-lldpd" -1 -c "$ctmp/lldp_notx.conf" 2>&1 | grep -q "requires TX_ENABLED=1"
    gcc -std=gnu11 -Wall -Wextra -Werror -O2 -o "$ctmp/norvi-flock" src/norvi-flock.c
    "$ctmp/norvi-flock" --version
}

run_python() {
    python3 -m py_compile tools/repack_rs700s.py tools/flash_rs700s.py tests/test_repack_rs700s.py tests/test_flash_rs700s.py
    grep -Fq -- '--stock "$STAGED_STOCK"' tools/build_firmware.sh
    python3 tools/flash_rs700s.py --help >/dev/null
    python3 tools/repack_rs700s.py --help >/dev/null
    python3 -m unittest discover -s tests -p 'test_*.py' -v
    python3 -c "import json, pathlib; [json.loads(p.read_text()) for p in pathlib.Path('manifests').glob('*.json')]; print('Manifests JSON valid')"
}

case "$mode" in
    --shell) run_shell ;;
    --c) run_c ;;
    --python) run_python ;;
    --all)
        run_shell
        run_c
        run_python
        ;;
    *)
        echo "Usage: $0 [--shell|--c|--python|--all]" >&2
        exit 2
        ;;
esac
