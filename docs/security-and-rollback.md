# Security and rollback

## Isolation guarantees (Wave 1 verified on live RS700S hardware)

- **No AP L3 routing:** `net.ipv4.ip_forward=0`, `net.ipv6.conf.all.forwarding=0`, and strict ARP (`arp_ignore=2`, `arp_announce=2`) are applied at `S94` and re-asserted after `S95acos_init.sh`.
- **Distinct bridge MACs and INPUT-only L2/L3 guards:** every VLAN bridge (`br<vid>`) gets its own locally administered MAC address so it never aliases `br0`/`eth0`. Atomic ping-pong `ebtables` (`NORVI_VLAN_GUARD` + `NORVI_VLAN_INPUT_GUARD`) and `iptables`/`ip6tables` rules drop management-plane access from secondary VLANs while leaving L2 bridged forwarding untouched.
- **Fail-closed MAC steering:** under `STEER_POLICY=default-guest`, an empty or malformed `TRUSTED_MAC` list fails closed instead of exposing primary `br0` radios, and `S94norvi-boot-lockdown` applies MAC allowlists before stock Wi-Fi finishes starting.
- **Atomic configuration & locking:** `norvi-ap-ctl` serializes mutations with kernel `flock(2)` (`src/norvi-flock.c`, `O_NOFOLLOW`, `CLOCK_MONOTONIC`), validates candidate configs before apply, automatically attempts rollback after an apply failure, and reports whether recovery succeeded (`file_restored_apply_failed` / `restore_failed` are surfaced explicitly).
- **Hardened SSH:** Dropbear is compiled with password authentication disabled, bound strictly to management bridge `br0` (`-l br0`), with forwarding disabled (`-j -k`) and forced-command role separation (`--role=ops` vs `--role=admin`).

## Disclosed hardening backlog (Wave 2+)

This project is **alpha software**. While Wave 1 critical isolation, locking,
and SSH-role boundaries have been verified on live RS700S hardware, additional
hardening items remain open:

- Non-VLAN-1 wireless client IP resolution in `norvi-ap-ctl` currently inspects `/proc/net/arp` on `br0` only, leaving secondary-VLAN wireless clients without AP-reported IPv4 addresses (they still receive IPs normally from your upstream router/DHCP server).
- Cross-AP ARP suppression on secondary VLANs relies on upstream switch ACLs; AP-side uplink-to-`wl*` gateway-only `ebtables` filtering is planned.
- Steady-state `sync_steer_filters` reconciliation (unlike `S94` boot lockdown) does not yet verify post-eviction dissociation errors, and `default-trusted` primary denylist reloads briefly clear the Broadcom `wl` MAC list before repopulating it; closing both windows is queued for hardware-tested `v1.0.13`.
- Live topology removal/reassignment installs candidate `ebtables`/`iptables` guards before tearing down obsolete VAPs/LAN ports, and `ensure_lanport_vlan` does not yet re-read resulting bridge membership on failure; union-guard transitions and strict membership readback are queued for `v1.0.13`.
- Control-character JSON escaping for arbitrary SSIDs, per-radio noise placement in `norvi-ap-ctl telemetry`, and strict interface-name validation in `norvi-ap-ctl ratelimit-vap-clear` are queued for `v1.0.13`.

Always enforce primary inter-VLAN and WAN security policies on your upstream
router/firewall and managed switches; treat AP-side isolation as
defence-in-depth.

## Recovery, decommissioning, and limits

- **Disable VLAN/VAP management without reflashing:** set `ENABLED=0` in `/data/norvi/vlan-ap.conf` via `norvi-ap-ctl config-apply` to tear down managed VLAN bridges and secondary VAPs while keeping SSH access.
- **Return to stock NETGEAR firmware:** upload NETGEAR's unmodified official `RS700-V1.0.11.8_2.0.112.chk` via the router web UI (`https://<ap-ip>/UPG_upgrade.htm`) or `tools/flash_rs700s.py --skip-ssh-verify`.
- **Persistent `/data/norvi/` cleanup and key rotation:** flashing back to stock removes all overlay binaries from the active SquashFS rootfs, but files previously saved on the persistent NAND partition (`/data/norvi/vlan-ap.conf`, `/data/norvi/keys/`, `/data/norvi/authorized_keys`, `/data/norvi/dropbear_ed25519_host_key`) remain on `/data` unless deleted before flashing back to stock (or wiped via factory reset). Recovery public keys baked into `/etc/norvi/authorized_keys` inside a built image remain valid for that image until you rebuild and reflash with rotated keys.
- **Dual-slot storage vs. non-booting recovery (important disclaimer):** flashing via `upgrade.cgi` alternates between UBI `rootfs1` and `rootfs2`, preserving the previous rootfs on flash. However, **this repository does not provide an automated user-space slot-switcher or tested recovery from a non-booting or network-unreachable AP**. If a modified image fails to boot far enough to serve the NETGEAR web UI or SSH, recovery requires NETGEAR's hardware TFTP/bootloader recovery or physical UART/serial console access. Always verify `repack_rs700s.py inspect --strict` and chroot smoke checks before flashing, and flash one AP at a time.
