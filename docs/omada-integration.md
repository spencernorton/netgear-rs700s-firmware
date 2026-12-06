# Omada 6.3 integration

This firmware pairs directly with
[Nighthawk Omada Shim](https://github.com/spencernorton/nighthawk-omada-shim)
(`v0.12.5+`) using `OMADA_SOUTHBOUND=norvi-ssh`.

## What the firmware adds over stock SOAP mode

- **Direct AP telemetry over pinned SSH:** real CPU utilization (from `/proc/stat` jiffies), memory utilization, per-band CHANIM v4 / CCA airtime split, directional client PHY TX/RX rates, per-VAP traffic counters, and 64-bit `eth0` uplink bytes — with no external beacon sniffer or switch poller required.
- **Multi-VLAN SSID and client reporting:** reports secondary VLAN VAPs (`wl0.1`–`wl1.3`) and per-client VLAN IDs directly to Omada 6.3.
- **Native topology binding:** `norvi-lldpd` advertises your shim's `OMADA_DEVICE_MAC` over IEEE 802.1AB LLDP on `eth0`, binding the AP to its exact Omada switch port.
- **Least-privilege separation:** the shim connects with an Ed25519 key pinned to `--role=ops` in `/data/norvi/authorized_keys`, so a compromised shim container cannot modify `/data/norvi/vlan-ap.conf`, touch `/data/norvi/keys/`, or reboot the AP.

## Quick setup

1. Build and flash this firmware onto your RS700S AP(s).
2. Generate a dedicated Ed25519 key pair for the shim container and add the public key to `/data/norvi/authorized_keys` with `command="/usr/sbin/norvi-ap-ctl-ssh --role=ops",no-port-forwarding,no-X11-forwarding,no-agent-forwarding,no-pty`.
3. Pin the AP's `/data/norvi/dropbear_ed25519_host_key` public key in a dedicated `known_hosts` file mounted read-only into the shim container.
4. Set `CHASSIS_MAC` in `/data/norvi/lldp.conf` to match `OMADA_DEVICE_MAC`.
5. Configure `nighthawk-omada-shim` with `OMADA_SOUTHBOUND=norvi-ssh`, `OMADA_NORVI_SSH_HOST`, `OMADA_NORVI_SSH_PORT=2222`, `OMADA_NORVI_SSH_KEY_FILE`, and `OMADA_NORVI_SSH_KNOWN_HOSTS_FILE`.
