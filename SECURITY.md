# Security policy

## Reporting a vulnerability

Please report vulnerabilities privately through GitHub:
**[Report a vulnerability](https://github.com/spencernorton/netgear-rs700s-firmware/security/advisories/new)**.
Do not open a public issue, and do not include private SSH keys, Wi-Fi
passphrases, router admin passwords, real hardware MACs/BSSIDs, or personal
paths in the report — a description and a minimal reproduction are enough.

There is no e-mail address for security reports; the advisory form is the only
channel, and it is the one that is monitored. You will get an acknowledgement
within a week. Fixes ship as a tagged release; the advisory is published once
the release is out, and credits you unless you ask otherwise.

## Supported versions

Only the latest tagged release is supported.

## Scope

In scope: this repository's overlay scripts, C daemons (`norvi-lldpd.c`,
`norvi-flock.c`), `.chk` repacker, flasher, and container build script.
Out of scope: NETGEAR stock firmware binaries, Broadcom proprietary wireless
drivers, and deployments the maintainer does not operate.

## Trust model and disclosed backlog

See [docs/security-and-rollback.md](docs/security-and-rollback.md) for the
full L2/L3 isolation boundaries, key-only SSH role split (`--role=ops` vs
`--role=admin`), dual-slot UBI behaviour and recovery limits, and open Wave 2+ hardening
items.
