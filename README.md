<h1 align="center">Netgear RS700S Custom Firmware</h1>

<p align="center">
  <strong>Strictly additive custom firmware overlay for the NETGEAR Nighthawk RS700S Wi-Fi 7 router in AP mode.</strong><br>
  Adds key-only Dropbear SSH, 802.1Q multi-VLAN bridges, single-SSID MAC-steered VLAN isolation, IEEE 802.1AB LLDP, and a JSON control plane while keeping NETGEAR's signed stock boot chain untouched.
</p>

<p align="center">
  <a href="https://norvitech.com"><img alt="NorviTech Suite" src="https://img.shields.io/badge/NorviTech-Suite-FD8024.svg"></a>
  <a href="https://github.com/spencernorton/netgear-rs700s-firmware/actions/workflows/ci.yml"><img alt="CI" src="https://github.com/spencernorton/netgear-rs700s-firmware/actions/workflows/ci.yml/badge.svg"></a>
  <a href="https://github.com/spencernorton/netgear-rs700s-firmware/tags"><img alt="Latest tag" src="https://img.shields.io/github/v/tag/spencernorton/netgear-rs700s-firmware?label=release&sort=semver"></a>
  <a href="#install"><img alt="Build from source" src="https://img.shields.io/badge/install-from%20source-2D2D2D.svg"></a>
  <a href="LICENSE"><img alt="Licence" src="https://img.shields.io/badge/licence-Apache--2.0-blue.svg"></a>
  <a href="https://buy.stripe.com/8x26oH2U44f65TRe574wM04"><img alt="Donate" src="https://img.shields.io/badge/donate-Stripe-635bff.svg?logo=stripe&logoColor=white"></a>
</p>

Netgear RS700S Custom Firmware is a containerized, repeatable, strictly additive SquashFS
overlay and build toolkit for the **NETGEAR Nighthawk RS700S** (Broadcom
BCM6813, board ID `U12H494T00_NETGEAR`, BE19000 tri-band Wi-Fi 7) operating in
Access Point mode on stock firmware `V1.0.11.8_2.0.112`. Because no OpenWrt,
DD-WRT, FreshTomato, or Merlin support exists for the BCM6813 Wi-Fi 7 drivers,
this toolkit preserves NETGEAR's signed kernel, Broadcom wireless drivers, and
FIT `bootfs` / Gen3 `STIF` signature byte-for-byte while injecting clean
POSIX/C management daemons into the rootfs. Use it standalone for multi-VLAN
and SSH control, or pair it with
[Nighthawk Omada Shim](https://github.com/spencernorton/nighthawk-omada-shim)
(`OMADA_SOUTHBOUND=norvi-ssh`) to manage your RS700S natively inside a TP-Link
Omada 6.3 controller. Full overview and FAQ live at
[norvitech.com/netgear-rs700s-firmware](https://norvitech.com/netgear-rs700s-firmware/).

> [!WARNING]
> **Alpha firmware toolkit — read before flashing.** This project is not
> affiliated with, endorsed by, or sponsored by NETGEAR, Broadcom, or TP-Link /
> Omada. No proprietary NETGEAR firmware binaries are distributed here; you
> supply your own official stock `.chk` image and build locally. Wave 1 L2/L3
> VLAN isolation, fail-closed boot lockdown, and least-privilege SSH controls
> have been verified on live RS700S hardware, while additional Wave 2+
> hardening items remain in progress (see
> [Security and rollback](docs/security-and-rollback.md)).

## What it does

**Preserves the signed stock boot chain and Wi-Fi 7 drivers.** `tools/repack_rs700s.py`
verifies and preserves the stock FIT `bootfs` (`sha256:069025e9...`) and
Broadcom Gen3 `STIF` signature (`sha256:e3fafd26...`) byte-for-byte, updating
only the SquashFS rootfs and outer NETGEAR `.chk` header/payload checksums.
Zero stock files are modified or overwritten, and flashing through `upgrade.cgi`
alternates between `rootfs1` and `rootfs2` so the previous image remains on flash
in the inactive slot (see [Security and rollback](docs/security-and-rollback.md) for
exact recovery prerequisites and limits).

**Declarative 802.1Q multi-VLAN bridges and single-SSID MAC steering.**
`overlay/norvi-vlan-ap` creates hardware-tagged `eth0.<vid>` bridges
(`br<vid>`), multi-band MBSS8 virtual access points (`wl0.1`–`wl0.3`,
`wl1.1`–`wl1.3`), per-LAN-port VLAN assignment (`LANPORT|`), and optional
single-SSID per-device MAC-steered VLAN isolation (`STEER_POLICY=default-guest`
or `default-trusted`, `TRUSTED_MAC|`, `STEER_VAP|`, `GUEST_VAP|`, `STEER_MAC|`).
An early `S94` boot lockdown, `ebtables` 802.1Q/INPUT guards, `iptables` L3
isolation (`ip_forward=0`), and a 15-second self-healing watchdog enforce
isolation across reboots.

**Key-only Dropbear SSH with least-privilege forced commands.**
`overlay/norvi-omada-boot.sh` launches a static arm64 Dropbear binary compiled
with password authentication disabled (`-j -k -T 5 -l br0` on TCP 2222).
`overlay/norvi-ap-ctl-ssh` enforces an explicit subcommand allowlist with two
roles: `--role=ops` (read-only telemetry plus runtime-only client actions,
rejecting `--persist`, `config-apply`, `psk-set`, and `reboot` with `rc=126`)
and `--role=admin` (full declarative management).

**Native AP telemetry, IEEE 802.1AB LLDP, and atomic control plane.**
`overlay/norvi-ap-ctl` exposes structured JSON telemetry (CHANIM v4 / CCA
airtime, per-band radios, directional client PHY rates, 64-bit `eth0` counters,
and health/UBI slot state), atomic `config-validate`/`config-apply` with
automatic rollback, and kernel `flock(2)` serialization via `src/norvi-flock.c`.
`src/norvi-lldpd.c` transmits configurable IEEE 802.1AB LLDP frames on `eth0`
and captures the upstream switch neighbour so Omada's topology tree binds the AP
to its physical switch port.

## Install

### Build from source (Docker with `linux/arm64`, Python 3, optional host `cc`)

1. Download the official stock NETGEAR RS700S firmware archive for
   `V1.0.11.8_2.0.112` from NETGEAR Support and extract
   `RS700-V1.0.11.8_2.0.112.chk`.
2. Prepare a recovery SSH `authorized_keys` file containing your public Ed25519
   key(s) (keep this file outside the repository).
3. Run the containerized builder (compiles `norvi-lldpd`,
   `norvi-flock`, and key-only static Dropbear `2024.86` automatically inside
   the pinned Alpine arm64 image, verifies zero stock-file collisions, runs
   chroot syntax/smoke checks, and repacks the `.chk`):

```bash
git clone https://github.com/spencernorton/netgear-rs700s-firmware.git
cd netgear-rs700s-firmware

STOCK_CHK=/path/to/RS700-V1.0.11.8_2.0.112.chk \
AUTHORIZED_KEYS=/path/to/your_authorized_keys \
  ./tools/build_firmware.sh
```

Pre-built firmware `.chk` binaries are deliberately **not** published; every
user builds directly from their own verified stock NETGEAR image.

### Flash onto an RS700S in AP mode

Collect your AP's HTTPS leaf certificate SHA-256 fingerprint over a trusted
management link first (note: collecting from the wire is trust-on-first-use).
For an **initial flash from stock firmware**, pass `--skip-ssh-verify` because
the AP generates its new Dropbear Ed25519 host key on first boot; after reboot,
verify and enrol the new SSH host key on port 2222, then on subsequent upgrades omit `--skip-ssh-verify` and pass
`--expected-version 1.0.11.8-norvi-v1.0.12-omada` alongside `--ssh-identity`
and `--ssh-known-hosts` so the flasher verifies post-reboot version,
`health.ok=true`, and active UBI slot change or uptime reset:

```bash
TLS_SHA256="$(openssl s_client -connect 192.0.2.10:443 </dev/null 2>/dev/null \
  | openssl x509 -outform DER | sha256sum | awk '{print $1}')"
CHK_SHA256="$(sha256sum build/RS700-V1.0.11.8-norvi-v1.0.12-omada.chk | awk '{print $1}')"

RS700_ADMIN_PW='your-web-ui-password' \
python3 tools/flash_rs700s.py \
  --host 192.0.2.10 \
  --expected-mac 02:00:00:00:00:10 \
  --tls-sha256 "$TLS_SHA256" \
  --chk build/RS700-V1.0.11.8-norvi-v1.0.12-omada.chk \
  --sha256 "$CHK_SHA256" \
  --password-env RS700_ADMIN_PW \
  --skip-ssh-verify

# Subsequent upgrades after enrolling the AP SSH host key on port 2222:
RS700_ADMIN_PW='your-web-ui-password' \
python3 tools/flash_rs700s.py \
  --host 192.0.2.10 \
  --expected-mac 02:00:00:00:00:10 \
  --tls-sha256 "$TLS_SHA256" \
  --chk build/RS700-V1.0.11.8-norvi-v1.0.12-omada.chk \
  --sha256 "$CHK_SHA256" \
  --password-env RS700_ADMIN_PW \
  --expected-version 1.0.11.8-norvi-v1.0.12-omada \
  --ssh-identity ~/.ssh/rs700_admin_ed25519 \
  --ssh-known-hosts ~/.ssh/rs700_known_hosts
```

## Documentation

- [Architecture](docs/architecture.md) — FIT `bootfs`/`STIF` preservation, SquashFS layout, boot hooks, and UBI A/B slots
- [Configuration reference](docs/configuration.md) — `/data/norvi/vlan-ap.conf`, single-SSID MAC steering, `lldp.conf`, `ap.conf`, and SSH roles
- [Omada 6.3 integration](docs/omada-integration.md) — pairing with Nighthawk Omada Shim over `OMADA_SOUTHBOUND=norvi-ssh`
- [Security and rollback](docs/security-and-rollback.md) — isolation guards, dual-slot UBI recovery, and disclosed hardening backlog
- [Changelog](CHANGELOG.md) — release history
- [LLM and agent index](llms.txt) — concise machine-readable overview for AI assistants

## Where your data lives

| Path (on AP) | Purpose |
| --- | --- |
| `/etc/norvi/release` & `/etc/norvi/authorized_keys` | Read-only SquashFS release stamp and recovery SSH public keys. |
| `/data/norvi/vlan-ap.conf` & `/data/norvi/keys/` | Persistent declarative VLAN/VAP/steering configuration and mode-`0600` WPA passphrases. |
| `/data/norvi/lldp.conf`, `/data/norvi/ap.conf`, `/data/norvi/authorized_keys` | Optional persistent LLDP identity, LED/syslog preferences, and additional SSH keys. |
| `/data/norvi/dropbear_ed25519_host_key` | Persistent SSH host key generated on first boot. |
| `/var/run/norvi-ctl/` & `/var/run/norvi-lldp/` | Root-owned `0700` control/lock/merged-key runtime directory (`/var/run/norvi-ctl/`) and `0755` LLDP neighbour status directory (`/var/run/norvi-lldp/`). |

No telemetry or phone-home traffic is added by this overlay; daemons bind to
local bridge and Ethernet interfaces unless you explicitly configure
`SYSLOG_REMOTE` in `/data/norvi/ap.conf`.

## Contributing and support

- Bugs and feature requests: [open an issue](https://github.com/spencernorton/netgear-rs700s-firmware/issues/new/choose). Questions: [Discussions](https://github.com/spencernorton/netgear-rs700s-firmware/discussions).
- Security reports: [private vulnerability reporting](https://github.com/spencernorton/netgear-rs700s-firmware/security/advisories/new) — see [SECURITY.md](SECURITY.md). There is no e-mail address; that is deliberate.
- Pull requests are reviewed and squash-merged here; read [CONTRIBUTING.md](CONTRIBUTING.md) first.
- If Netgear RS700S Custom Firmware saves you time, you can [support its development](https://buy.stripe.com/8x26oH2U44f65TRe574wM04).

## Development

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

[Apache License 2.0](LICENSE) © Spencer Norton.

---

<p align="center">
  <a href="https://norvitech.com"><img alt="Part of the NorviTech Suite — open-source apps for the Linux desktop and the self-hosted stack" src="https://norvitech.com/assets/banner.svg" width="640"></a>
</p>

<p align="center">
  <a href="https://github.com/spencernorton/helios">Helios</a> ·
  <a href="https://github.com/spencernorton/apsis-messenger">Apsis Messenger</a> ·
  <a href="https://github.com/spencernorton/mailbox">Mailbox</a> ·
  <a href="https://github.com/spencernorton/DH-Waypoint">DH-Waypoint</a> ·
  <a href="https://github.com/spencernorton/armiger">Armiger</a> ·
  <a href="https://github.com/spencernorton/arrmes">Arrmes</a> ·
  <a href="https://github.com/spencernorton/endexis">Endexis</a> ·
  <a href="https://github.com/spencernorton/xnote">XNote</a> ·
  <a href="https://github.com/spencernorton/xnote-placement">XNote Placement</a> ·
  <a href="https://github.com/spencernorton/snipsnap">SnipSnap</a> ·
  <a href="https://github.com/spencernorton/conductor">Conductor</a> ·
  <a href="https://github.com/spencernorton/norvi-os">NorviOS</a> ·
  <a href="https://github.com/spencernorton/indigo">Indigo</a> ·
  <a href="https://github.com/spencernorton/roadtrack">Road Track</a> ·
  <a href="https://github.com/spencernorton/nighthawk-omada-shim">Nighthawk Omada Shim</a> ·
  <a href="https://github.com/spencernorton/netgear-rs700s-firmware">Netgear RS700S Firmware</a> ·
  <a href="https://norvitech.com">norvitech.com</a>
</p>
