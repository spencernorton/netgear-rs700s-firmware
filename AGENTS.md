# AGENTS.md

Repository guidance for contributors and tooling working on `netgear-rs700s-firmware`.

## Scope and strict exclusions

- **Never commit proprietary vendor artefacts or secrets:** `.chk`, `.squashfs`, private SSH keys, `authorized_keys`, `known_hosts`, Wi-Fi passphrases, admin passwords, real hardware MACs, or LAN IP addresses.
- Use RFC 5737 documentation IPs (`192.0.2.0/24`) and locally administered MAC addresses (`02:00:00:...`) in all tests, examples, and documentation.
- Keep commits signed off (`git commit -s`, Developer Certificate of Origin).

## RS700S BusyBox constraints

The RS700S stock rootfs ships BusyBox v1.36.1 **without** `sort`, `uniq`, `comm`, `base64`, `readlink`, `realpath`, `timeout`, or `command -v`. All scripts under `overlay/` must remain pure POSIX `sh` compatible with the AP's actual applet set. CI enforces this check automatically.

## Verification commands

Run these checks locally before opening a pull request:

```bash
for f in overlay/norvi-omada-boot.sh overlay/norvi-vlan-ap overlay/norvi-ap-ctl overlay/norvi-ap-ctl-ssh; do sh -n "$f"; done
bash -n tools/build_firmware.sh
shellcheck -S error overlay/norvi-omada-boot.sh overlay/norvi-vlan-ap overlay/norvi-ap-ctl overlay/norvi-ap-ctl-ssh
sh tests/test_steer_failclosed.sh overlay/norvi-vlan-ap
gcc -std=gnu11 -Wall -Wextra -Werror -O2 -o /tmp/norvi-lldpd src/norvi-lldpd.c
gcc -std=gnu11 -Wall -Wextra -Werror -O2 -o /tmp/norvi-flock src/norvi-flock.c
python3 -m py_compile tools/repack_rs700s.py tools/flash_rs700s.py
```

When building real `.chk` images for hardware testing, verify byte-for-byte stock `bootfs` and `STIF` SHA-256 preservation in the build inspect output before flashing, and flash one AP at a time.
