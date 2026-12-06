# Architecture

Netgear RS700S Custom Firmware is designed around one overriding constraint:
the NETGEAR Nighthawk RS700S (Broadcom BCM6813, `U12H494T00_NETGEAR`) uses
signed Broadcom Gen3 FIT boot imagery and proprietary Wi-Fi 7 wireless drivers
that have no open-source replacements.

## Byte-for-byte signed boot chain preservation

A NETGEAR RS700S `.chk` firmware image contains:

1. Outer NETGEAR `.chk` header (board ID `U12H494T00_NETGEAR`, header and payload checksums).
2. Outer FDT metadata table describing `bootfs` and `rootfs` sizes and SHA-256 digests.
3. Signed FIT `bootfs` partition (`sha256:069025e9...`) and Broadcom Gen3 `STIF` signature (`sha256:e3fafd26...`).
4. XZ-compressed SquashFS 4.0 `rootfs` (128 KiB block size).

`tools/repack_rs700s.py` verifies the exact stock `.chk`, `bootfs`, and `STIF`
hashes, replaces **only** the SquashFS `rootfs`, updates the outer FDT rootfs
size/SHA-256 metadata, and recalculates the outer `.chk` header and payload
checksums.

## Strictly additive SquashFS overlay

`tools/build_firmware.sh` unpacks the stock SquashFS inside a pinned `linux/arm64`
Alpine container and aborts if **any** target path already exists in stock
rootfs:

- `/etc/norvi/release` — release version stamp.
- `/etc/norvi/authorized_keys` — read-only recovery SSH keys (merged at boot with optional `/data/norvi/authorized_keys`).
- `/usr/sbin/norvi_dropbearmulti` (symlinked as `dropbear` and `dropbearkey`) — static arm64 Dropbear compiled without password auth.
- `/usr/sbin/norvi-lldpd` — static arm64 IEEE 802.1AB LLDP tx/rx daemon.
- `/usr/sbin/norvi-flock` — static arm64 direct-exec kernel `flock(2)` wrapper using `CLOCK_MONOTONIC` and `O_NOFOLLOW`.
- `/usr/sbin/norvi-vlan-ap` — declarative 802.1Q VLAN bridge, MBSS8 VAP, MAC-steering, and L2/L3 firewall watchdog.
- `/usr/sbin/norvi-ap-ctl` — JSON telemetry and atomic control plane.
- `/usr/sbin/norvi-ap-ctl-ssh` — least-privilege forced-command SSH dispatcher (`--role=ops` and `--role=admin`).
- `/etc/init.d/norvi-omada-boot.sh` linked as `/etc/rc3.d/S94norvi-boot-lockdown` and `/etc/rc3.d/S99norvi-omada`.

## Boot sequence

1. `S94norvi-boot-lockdown` runs before stock `S95acos_init.sh`: disables kernel L3 forwarding (`ip_forward=0`, `ipv6.conf.all.forwarding=0`), enables strict ARP (`arp_ignore=2`, `arp_announce=2`), and launches the non-blocking primary BSS boot-lockdown guard when `STEER_POLICY=default-guest` is configured.
2. Stock `S95acos_init.sh` initializes Broadcom Wi-Fi 7 radios (`wl0`, `wl1`, `wl2`) and stock AP mode on `br0`.
3. `S99norvi-omada` waits for `br0`, merges recovery and persistent `authorized_keys` into root-owned `0700` `/var/run/norvi-ctl/`, starts key-only Dropbear on `br0:2222`, starts `norvi-lldpd`, re-asserts `ip_forward=0`, syncs any persistent client blocklist, launches `norvi-vlan-ap watch`, and reconciles persistent rate limits and LED state.

## Dual-slot UBI storage

Flashing through NETGEAR's native `upgrade.cgi` writes to the inactive UBI
rootfs slot (`rootfs1` ↔ `rootfs2`) and flips the active boot slot so the prior
rootfs remains on flash. Note that persistent data under `/data/norvi/`
survives reflashing unless you explicitly remove it first; see
[Security and rollback](security-and-rollback.md) for recovery procedures and
non-booting device disclaimers.
