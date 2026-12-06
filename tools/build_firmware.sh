#!/usr/bin/env bash
set -euo pipefail

# Containerized, strictly-additive NETGEAR RS700S custom firmware builder.
# Stages one verified copy of the stock .chk, preserves signed bootfs and Gen3
# STIF byte-for-byte, injects only the overlay into SquashFS rootfs, and
# verifies every output integrity flag fail-closed before exiting.
#
# Host prerequisites:
#   - Docker with linux/arm64 execution support
#   - Python 3 (optional host C compiler `cc` accelerates checksum calculation)
#
# Required environment variables:
#   STOCK_CHK         Path to official stock RS700-V1.0.11.8_2.0.112.chk
#   AUTHORIZED_KEYS   Path to recovery SSH authorized_keys file (never committed)
#
# Optional environment variables:
#   RELEASE_VERSION   Default: 1.0.11.8-norvi-v1.0.12-omada
#   OUT_DIR           Default: ./build
#   ALPINE_IMAGE      Default: pinned alpine@sha256 digest
#   DROPBEAR_BIN      Optional caller-trusted pre-built static arm64 dropbearmulti
#                     (if unset, compiled in-container from verified Dropbear 2024.86
#                     source with password authentication compiled out)
#   LLDPD_BIN         Optional caller-trusted pre-built static arm64 norvi-lldpd
#                     (if unset, compiled in-container from src/norvi-lldpd.c)
#   DROPBEAR_TARBALL  Optional local path to dropbear-2024.86.tar.bz2

abspath() {
  python3 -c 'import os, sys; print(os.path.realpath(sys.argv[1]))' "$1"
}

ROOT_DIR="$(abspath "$(dirname "$0")/..")"
RELEASE_VERSION="${RELEASE_VERSION:-1.0.11.8-norvi-v1.0.12-omada}"
OUT_DIR_RAW="${OUT_DIR:-$ROOT_DIR/build}"
mkdir -p "$OUT_DIR_RAW"
OUT_DIR="$(abspath "$OUT_DIR_RAW")"

ALPINE_IMAGE="${ALPINE_IMAGE:-alpine@sha256:bc21487101ae47172509130ee1092cc273a831968d64b617776d1f69c81e42ab}"
STOCK_CHK="$(abspath "${STOCK_CHK:?set STOCK_CHK to official stock RS700-V1.0.11.8_2.0.112.chk}")"
AUTHORIZED_KEYS="$(abspath "${AUTHORIZED_KEYS:?set AUTHORIZED_KEYS to your recovery SSH authorized_keys file}")"
DROPBEAR_BIN="${DROPBEAR_BIN:+$(abspath "$DROPBEAR_BIN")}"
LLDPD_BIN="${LLDPD_BIN:+$(abspath "$LLDPD_BIN")}"
DROPBEAR_TARBALL="${DROPBEAR_TARBALL:+$(abspath "$DROPBEAR_TARBALL")}"

DROPBEAR_VERSION="2024.86"
DROPBEAR_URL="https://matt.ucc.asn.au/dropbear/releases/dropbear-${DROPBEAR_VERSION}.tar.bz2"
DROPBEAR_SHA256="e78936dffc395f2e0db099321d6be659190966b99712b55c530dd0a1822e0a5e"

if [ ! -f "$STOCK_CHK" ]; then
  echo "ABORT: STOCK_CHK not found: $STOCK_CHK" >&2
  exit 1
fi
if [ ! -s "$AUTHORIZED_KEYS" ]; then
  echo "ABORT: AUTHORIZED_KEYS missing or empty: $AUTHORIZED_KEYS" >&2
  exit 1
fi

STAGED_STOCK="$OUT_DIR/.stock_verified_$$.chk"
STAGED_ROOTFS="$OUT_DIR/.stock_rootfs_$$.squashfs"
cleanup() {
  rm -f "$STAGED_STOCK" "$STAGED_ROOTFS"
}
trap cleanup EXIT

OUT_ROOTFS="$OUT_DIR/${RELEASE_VERSION}_rootfs.squashfs"
OUT_CHK="$OUT_DIR/RS700-V${RELEASE_VERSION}.chk"
OUT_INSPECT="$OUT_DIR/${RELEASE_VERSION}_inspect.json"

# Stage a single verified copy of STOCK_CHK and extract rootfs from that exact copy (no TOCTOU).
cp "$STOCK_CHK" "$STAGED_STOCK"
chmod 600 "$STAGED_STOCK"

python3 - "$ROOT_DIR/tools" "$STAGED_STOCK" "$STAGED_ROOTFS" <<'INNER_PY'
import hashlib, sys
sys.path.insert(0, sys.argv[1])
import repack_rs700s as r

stock_path, out_path = sys.argv[2], sys.argv[3]
with open(stock_path, "rb") as f:
    raw = f.read()

actual_chk_sha = hashlib.sha256(raw).hexdigest()
if actual_chk_sha != r.EXPECTED_STOCK_CHK_SHA256:
    raise SystemExit(
        f"ABORT: STOCK_CHK SHA-256 mismatch: got {actual_chk_sha}, expected {r.EXPECTED_STOCK_CHK_SHA256}"
    )

info = r.inspect_chk(stock_path)
r.verify_chk_invariants(info, label="staged stock .chk")

start = info["hdr_len"] + info["outer_fdt_aligned"] + info["bootfs_size"]
with open(out_path, "wb") as f:
    f.write(raw[start : start + info["rootfs_size"]])
print(f"Verified staged STOCK_CHK ({actual_chk_sha[:12]}...) and extracted stock rootfs: {info['rootfs_size']} B, inodes={info['squashfs_inodes']}")
INNER_PY

DOCKER_ARGS=(
  run --rm --platform linux/arm64
  -e "RELEASE_VERSION=$RELEASE_VERSION"
  -e "DROPBEAR_VERSION=$DROPBEAR_VERSION"
  -e "DROPBEAR_URL=$DROPBEAR_URL"
  -e "DROPBEAR_SHA256=$DROPBEAR_SHA256"
  -e "STAGED_ROOTFS_NAME=$(basename "$STAGED_ROOTFS")"
  -v "$OUT_DIR:/out"
  -v "$ROOT_DIR/overlay:/overlay:ro"
  -v "$ROOT_DIR/src:/src:ro"
  -v "$AUTHORIZED_KEYS:/inputs/authorized_keys:ro"
)

if [ -n "$DROPBEAR_BIN" ]; then
  DOCKER_ARGS+=(-v "$DROPBEAR_BIN:/inputs/norvi_dropbearmulti:ro")
fi
if [ -n "$LLDPD_BIN" ]; then
  DOCKER_ARGS+=(-v "$LLDPD_BIN:/inputs/norvi-lldpd:ro")
fi
if [ -n "$DROPBEAR_TARBALL" ]; then
  DOCKER_ARGS+=(-v "$DROPBEAR_TARBALL:/inputs/dropbear.tar.bz2:ro")
fi

docker "${DOCKER_ARGS[@]}" "$ALPINE_IMAGE" sh -eu -c '
    apk add --no-cache squashfs-tools gcc musl-dev linux-headers >/dev/null
    rm -rf /tmp/rootfs
    unsquashfs -d /tmp/rootfs "/out/${STAGED_ROOTFS_NAME}" >/dev/null

    for p in /etc/norvi /.ssh /usr/sbin/norvi_dropbearmulti /usr/sbin/dropbear              /usr/sbin/dropbearkey /usr/sbin/norvi-lldpd /usr/sbin/norvi-flock /usr/sbin/norvi-vlan-ap              /usr/sbin/norvi-ap-ctl /usr/sbin/norvi-ap-ctl-ssh              /etc/init.d/norvi-omada-boot.sh /etc/rc3.d/S94norvi-boot-lockdown /etc/rc3.d/S99norvi-omada; do
      if [ -e "/tmp/rootfs$p" ] || [ -L "/tmp/rootfs$p" ]; then
        echo "ABORT: stock rootfs collision at $p" >&2
        exit 1
      fi
    done

    mkdir -p /tmp/rootfs/etc/norvi /tmp/rootfs/.ssh
    chmod 755 /tmp/rootfs/etc/norvi
    chmod 700 /tmp/rootfs/.ssh

    printf "%s
" "$RELEASE_VERSION" > /tmp/rootfs/etc/norvi/release
    chmod 644 /tmp/rootfs/etc/norvi/release

    cp /inputs/authorized_keys /tmp/rootfs/etc/norvi/authorized_keys
    chmod 600 /tmp/rootfs/etc/norvi/authorized_keys
    ln -s /var/run/norvi-ctl/authorized_keys /tmp/rootfs/.ssh/authorized_keys

    if [ -f /inputs/norvi_dropbearmulti ]; then
      cp /inputs/norvi_dropbearmulti /tmp/rootfs/usr/sbin/norvi_dropbearmulti
    else
      apk add --no-cache make curl tar bzip2 binutils >/dev/null
      mkdir -p /tmp/db-build
      cd /tmp/db-build
      if [ -f /inputs/dropbear.tar.bz2 ]; then
        cp /inputs/dropbear.tar.bz2 dropbear.tar.bz2
      else
        curl -fsSL "$DROPBEAR_URL" -o dropbear.tar.bz2
      fi
      printf "%s  dropbear.tar.bz2
" "$DROPBEAR_SHA256" | sha256sum -c - >/dev/null
      tar -xjf dropbear.tar.bz2
      cd "dropbear-${DROPBEAR_VERSION}"
      cat > localoptions.h <<EOF
#define DROPBEAR_SVR_PASSWORD_AUTH 0
#define DROPBEAR_SVR_PAM_AUTH 0
#define DROPBEAR_CLI_PASSWORD_AUTH 0
#define DROPBEAR_SMALL_CODE 1
EOF
      ./configure --disable-zlib --disable-lastlog --disable-utmp --disable-utmpx --disable-wtmp --disable-wtmpx --disable-harden >/dev/null
      make -j"$(nproc)" PROGRAMS="dropbear dropbearkey" MULTI=1 STATIC=1 >/dev/null
      strip dropbearmulti
      cp dropbearmulti /tmp/rootfs/usr/sbin/norvi_dropbearmulti
      cd /
      rm -rf /tmp/db-build
    fi
    chmod 755 /tmp/rootfs/usr/sbin/norvi_dropbearmulti
    ln -s norvi_dropbearmulti /tmp/rootfs/usr/sbin/dropbear
    ln -s norvi_dropbearmulti /tmp/rootfs/usr/sbin/dropbearkey

    if [ -f /inputs/norvi-lldpd ]; then
      cp /inputs/norvi-lldpd /tmp/rootfs/usr/sbin/norvi-lldpd
    else
      gcc -static -std=gnu11 -Wall -Wextra -Werror -O2 -o /tmp/rootfs/usr/sbin/norvi-lldpd /src/norvi-lldpd.c
    fi
    chmod 755 /tmp/rootfs/usr/sbin/norvi-lldpd

    gcc -static -std=gnu11 -Wall -Wextra -Werror -O2 -o /tmp/rootfs/usr/sbin/norvi-flock /src/norvi-flock.c
    chmod 755 /tmp/rootfs/usr/sbin/norvi-flock

    cp /overlay/norvi-vlan-ap /tmp/rootfs/usr/sbin/norvi-vlan-ap
    cp /overlay/norvi-ap-ctl /tmp/rootfs/usr/sbin/norvi-ap-ctl
    cp /overlay/norvi-ap-ctl-ssh /tmp/rootfs/usr/sbin/norvi-ap-ctl-ssh
    chmod 755 /tmp/rootfs/usr/sbin/norvi-vlan-ap /tmp/rootfs/usr/sbin/norvi-ap-ctl /tmp/rootfs/usr/sbin/norvi-ap-ctl-ssh

    cp /overlay/norvi-omada-boot.sh /tmp/rootfs/etc/init.d/norvi-omada-boot.sh
    chmod 755 /tmp/rootfs/etc/init.d/norvi-omada-boot.sh
    ln -s ../init.d/norvi-omada-boot.sh /tmp/rootfs/etc/rc3.d/S94norvi-boot-lockdown
    ln -s ../init.d/norvi-omada-boot.sh /tmp/rootfs/etc/rc3.d/S99norvi-omada

    chroot /tmp/rootfs /bin/sh -n /etc/init.d/norvi-omada-boot.sh
    chroot /tmp/rootfs /bin/sh -n /usr/sbin/norvi-vlan-ap
    chroot /tmp/rootfs /bin/sh -n /usr/sbin/norvi-ap-ctl
    chroot /tmp/rootfs /bin/sh -n /usr/sbin/norvi-ap-ctl-ssh
    chroot /tmp/rootfs /usr/sbin/dropbear -V 2>&1
    chroot /tmp/rootfs /usr/sbin/norvi-lldpd --version
    chroot /tmp/rootfs /usr/sbin/norvi-flock --version
    chroot /tmp/rootfs /bin/sh -c "SSH_ORIGINAL_COMMAND=version /usr/sbin/norvi-ap-ctl-ssh" | grep -q "ok.:true"
    chroot /tmp/rootfs /bin/sh -c "SSH_ORIGINAL_COMMAND=config-show /usr/sbin/norvi-ap-ctl-ssh" | grep -q "ok.:true"

    rm -f "/out/${RELEASE_VERSION}_rootfs.squashfs"
    mksquashfs /tmp/rootfs "/out/${RELEASE_VERSION}_rootfs.squashfs" -comp xz -b 131072 -all-root -no-xattrs -noappend >/dev/null
    unsquashfs -s "/out/${RELEASE_VERSION}_rootfs.squashfs" >/dev/null
    unsquashfs -l "/out/${RELEASE_VERSION}_rootfs.squashfs" | grep -q "/usr/sbin/norvi-ap-ctl"
  '

python3 "$ROOT_DIR/tools/repack_rs700s.py" repack \
  --stock "$STAGED_STOCK" \
  --rootfs "$OUT_ROOTFS" \
  --out "$OUT_CHK" > "$OUT_INSPECT"
python3 "$ROOT_DIR/tools/repack_rs700s.py" inspect --strict "$OUT_CHK" >/dev/null
cat "$OUT_INSPECT"
if command -v sha256sum >/dev/null 2>&1; then
  sha256sum "$OUT_CHK"
else
  shasum -a 256 "$OUT_CHK"
fi
