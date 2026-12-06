# Changelog

All notable changes to Netgear RS700S Custom Firmware are documented in this file.

## 1.0.12 — 2026-12-05

Initial public open-source release of the containerized, strictly additive
NETGEAR Nighthawk RS700S (`U12H494T00_NETGEAR`, Broadcom BCM6813, stock
baseline `V1.0.11.8_2.0.112`) custom firmware overlay and build/flash toolkit.

### Added

- **Strictly additive SquashFS builder and `.chk` repacker:** `tools/build_firmware.sh`
  and `tools/repack_rs700s.py` preserve the stock FIT `bootfs` and Broadcom
  Gen3 `STIF` signature byte-for-byte, verify zero collisions against the stock
  rootfs, and compile static arm64 `norvi-lldpd`, `norvi-flock`, and key-only
  Dropbear `2024.86` inside a pinned Alpine arm64 container.
- **TLS-pinned, MAC- and SHA-256-guarded flasher:** `tools/flash_rs700s.py`
  verifies leaf TLS certificate pin, target MAC address, and single-read `.chk`
  SHA-256 before uploading via `upgrade.cgi`, and optionally confirms post-reboot
  version, `health.ok=true`, and UBI slot change or uptime reset over SSH.
- **Declarative 802.1Q multi-VLAN and single-SSID MAC steering (`overlay/norvi-vlan-ap`):**
  hardware-tagged `eth0.<vid>` bridges (`br<vid>`), multi-band MBSS8 VAPs,
  `LANPORT|` port assignment, `STEER_POLICY=default-guest` / `default-trusted`
  single-SSID multi-VLAN steering, `ebtables` 802.1Q/INPUT guards, `iptables`
  L3 isolation (`ip_forward=0`), early `S94` boot lockdown, and a 15-second
  self-healing watchdog.
- **JSON telemetry, atomic control plane, and forced-command SSH (`overlay/norvi-ap-ctl`,
  `overlay/norvi-ap-ctl-ssh`, `src/norvi-flock.c`):** CHANIM v4 / CCA airtime,
  per-band radio and directional client PHY telemetry, 64-bit `eth0` counters,
  kernel `flock(2)` concurrency locking, transactional `config-validate` /
  `config-apply` with rollback, and least-privilege `--role=ops` vs
  `--role=admin` SSH enforcement.
- **IEEE 802.1AB LLDP daemon (`src/norvi-lldpd.c`):** static C daemon
  transmitting configurable adoption MACs on `eth0` and exposing the upstream
  switch neighbour in JSON for Omada topology binding.
- **Offline CI verification:** BusyBox applet compliance check, `shellcheck`,
  declarative validator regression suite, fail-closed steering fault-injection
  tests (`tests/test_steer_failclosed.sh`), C `-Werror` builds, and Python
  syntax/manifest checks.
