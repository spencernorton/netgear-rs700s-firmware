# Contributing to Netgear RS700S Custom Firmware

Thanks for your interest. This is a focused firmware overlay project with one
maintainer, so the process is lightweight with a few strict safety boundaries.

## How changes land

Development happens in this repository. Pull requests target `main`; once CI
passes, an accepted pull request is squash-merged. Releases are tagged as
`vX.Y.Z` on `main`, and [CHANGELOG.md](CHANGELOG.md) records every release.

- Keep each pull request focused on a single concern and rebase onto `main`.
- Sign off commits (`git commit -s`, Developer Certificate of Origin).

## Safety rules

- **Never commit vendor binaries or private data:** no `.chk`, `.squashfs`,
  keys, passphrases, real hardware MACs, or private LAN IP addresses. Use RFC
  5737 IPs (`192.0.2.0/24`) and locally administered MACs (`02:00:00:...`).
- **Stay strictly additive:** never patch or overwrite files belonging to
  NETGEAR's stock rootfs, `bootfs`, or `STIF` signature.
- **Respect RS700S BusyBox limits:** no `sort`, `uniq`, `comm`, `base64`,
  `readlink`, `realpath`, `timeout`, or `command -v` in `overlay/`.
- **Security issues:** report privately via
  [private vulnerability reporting](https://github.com/spencernorton/netgear-rs700s-firmware/security/advisories/new).

## Local checks

```bash
for f in overlay/norvi-omada-boot.sh overlay/norvi-vlan-ap overlay/norvi-ap-ctl overlay/norvi-ap-ctl-ssh; do sh -n "$f"; done
bash -n tools/build_firmware.sh
shellcheck -S error overlay/norvi-omada-boot.sh overlay/norvi-vlan-ap overlay/norvi-ap-ctl overlay/norvi-ap-ctl-ssh
sh tests/test_steer_failclosed.sh overlay/norvi-vlan-ap
gcc -std=gnu11 -Wall -Wextra -Werror -O2 -o /tmp/norvi-lldpd src/norvi-lldpd.c
gcc -std=gnu11 -Wall -Wextra -Werror -O2 -o /tmp/norvi-flock src/norvi-flock.c
python3 -m py_compile tools/repack_rs700s.py tools/flash_rs700s.py
```

## Licence

By contributing you agree that your contribution is licensed under the
[Apache License 2.0](LICENSE) that covers the project.
