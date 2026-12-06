# Configuration reference

All mutable runtime configuration persists under `/data/norvi/` on the AP's
persistent NAND volume and survives firmware upgrades across UBI slots.

## `/data/norvi/vlan-ap.conf`

Apply changes transactionally over SSH rather than editing in place:

```bash
ssh -p 2222 admin@192.0.2.10 '/usr/sbin/norvi-ap-ctl config-validate' < vlan-ap.conf
ssh -p 2222 admin@192.0.2.10 '/usr/sbin/norvi-ap-ctl config-apply' < vlan-ap.conf
```

### Global keys

- `ENABLED=1` — enables VLAN bridge and VAP management (`0` disables cleanly).
- `UPLINK_IF=eth0` — physical trunk interface carrying 802.1Q tagged frames to your managed switch.
- `GUARD_8021Q=1` — enforces `ebtables` 802.1Q VLAN leak protection on `br0` and cross-VAP isolation.
- `WATCH_INTERVAL=15` — self-healing watchdog interval in seconds.
- `STEER_POLICY=default-guest` or `default-trusted` — enables single-SSID per-device MAC-steered VLAN assignment.

### Directives

- `VLAN|<vid>` — creates `eth0.<vid>` and bridge `br<vid>` (with a distinct locally administered bridge MAC so it never aliases `br0`).
- `VAP|<radio>|<slot>|<vid>|<sec>|<isolate>|<hidden>|<ssid>|<psk_file>` — dedicated secondary VLAN SSID on `wl0` (2.4 GHz) or `wl1` (5 GHz), slots `1`–`3`. `sec` is `open`, `wpa2`, `wpa23`, or `wpa3`. `psk_file` must reside inside `/data/norvi/keys/`.
- `STEER_VAP|<radio>|<slot>|<vid>|<sec>|<isolate>|<hidden>|<ssid>|<psk_file>` — secondary VAP participating in single-SSID MAC steering for clients matched by `STEER_MAC|`.
- `GUEST_VAP|<radio>|<slot>|<vid>|<sec>|1|<hidden>|<ssid>|<psk_file>` — default quarantine VAP for unlisted MACs under `STEER_POLICY=default-guest` (`isolate=1` is mandatory).
- `TRUSTED_MAC|<mac>` — allowlists a trusted client MAC onto the primary untagged `br0` radios (`wl0`/`wl1`/`wl2`) under `STEER_POLICY=default-guest`.
- `STEER_MAC|<mac>|<vid>` — steers a client MAC onto the `STEER_VAP|` serving `<vid>`.
- `LANPORT|<ethX.0>|<vid>` — moves a physical RS700S LAN switch port (such as `eth4.0` or `eth5.0`) into `br<vid>` as an untagged access port.
- `HAPD_EXTRA|<ifname>|<key=value>` — strictly allowlisted `hostapd` overrides (security-sensitive keys like `ap_isolate=0`, `wpa_psk_file`, `ctrl_interface`, and `bridge` are rejected by `config-validate`).

### Example: four-zone single-SSID configuration

```text
ENABLED=1
UPLINK_IF=eth0
GUARD_8021Q=1
WATCH_INTERVAL=15
STEER_POLICY=default-guest
VLAN|30
VLAN|35
VLAN|40
STEER_VAP|wl0|1|30|wpa23|1|0|ExampleWiFi|/data/norvi/keys/iot
STEER_VAP|wl1|1|30|wpa23|1|0|ExampleWiFi|/data/norvi/keys/iot
GUEST_VAP|wl0|2|40|wpa23|1|0|ExampleWiFi|/data/norvi/keys/guest
GUEST_VAP|wl1|2|40|wpa23|1|0|ExampleWiFi|/data/norvi/keys/guest
STEER_VAP|wl0|3|35|wpa23|1|0|ExampleWiFi|/data/norvi/keys/iot
STEER_VAP|wl1|3|35|wpa23|1|0|ExampleWiFi|/data/norvi/keys/iot
TRUSTED_MAC|02:00:00:00:20:01
STEER_MAC|02:00:00:00:10:01|30
STEER_MAC|02:00:00:00:10:02|35
```

Stage passphrases safely over stdin (stored mode `0600` under `/data/norvi/keys/`):

```bash
printf '%s
' 'your-iot-passphrase' | ssh -p 2222 admin@192.0.2.10 '/usr/sbin/norvi-ap-ctl psk-set iot'
```

## `/data/norvi/lldp.conf`

Optional key-value file controlling `norvi-lldpd` advertisements on `eth0`:

```text
CHASSIS_MAC=02:00:00:00:00:01
PORT_ID=eth0
SYS_NAME=RS700S-AP-1
SYS_DESC=NETGEAR RS700S Custom Firmware
MGMT_IFACE=br0
INTERVAL=30
TTL=120
```

Setting `CHASSIS_MAC` to the same locally administered MAC used by
`nighthawk-omada-shim` (`OMADA_DEVICE_MAC`) lets Omada match the AP's LLDP
frames on your managed switch port and place the AP accurately in the topology
tree.

## `/data/norvi/ap.conf`

Optional boot preferences:

```text
LED_MODE=off
LLDP_ENABLED=1
```

## SSH forced-command roles (`/data/norvi/authorized_keys`)

Restrict every automated key with `command=`:

```text
# Least-privilege monitoring + runtime-only client actions (for nighthawk-omada-shim)
command="/usr/sbin/norvi-ap-ctl-ssh --role=ops",no-port-forwarding,no-X11-forwarding,no-agent-forwarding,no-pty ssh-ed25519 AAAA... shim@controller

# Operator administration (allows config-apply, psk-set, lldp-config-apply, reboot)
command="/usr/sbin/norvi-ap-ctl-ssh --role=admin",no-port-forwarding,no-X11-forwarding,no-agent-forwarding,no-pty ssh-ed25519 AAAA... ops@workstation
```
