#!/usr/bin/env python3
"""
Exact, bit-for-bit verified repacker & pre-flight structural validator for NETGEAR
RS700/RS700S Broadcom BCA PKGTB (.chk) firmware images (tested against
RS700-V1.0.11.8_2.0.112.chk).

Preserves bootfs_6813_a0+ (ATF + U-Boot + kernel + DTBs + Gen3 STIF RSA-2048 signature)
byte-for-byte untouched and updates only:
  1. nand_squashfs segment payload (4096-byte zero-padded SquashFS v4.0 xz, 128 KiB blocks)
  2. Outer PKGTB FIT data-size (4B) and hash-1 SHA-256 (32B) in-place (zero FDT size/layout drift)
  3. 58-byte NETGEAR .chk header lengths & exact libacos_shared calculate_checksum() values

Note: `inspect --strict` enforces structural header, FDT, segment-layout, STIF signature,
and complete 96-byte SquashFS v4.0 superblock invariants; full SquashFS decompression
verification is performed separately by `unsquashfs` during `tools/build_firmware.sh`.
"""
import argparse
import atexit
import hashlib
import os
import shutil
import struct
import sys
import tempfile

CHK_MAGIC = b"*#$^"
CHK_HDR_LEN = 58
FDT_MAGIC = 0xD00DFEED
STIF_MAGIC = b"STIF"
SQUASHFS_MAGIC = b"hsqs"
SQUASHFS_SB_SIZE = 96


def netgear_calculate_checksum(buf: bytes) -> int:
    """Pure-Python implementation matching libacos_shared.so::calculate_checksum."""
    c0 = 0
    c1 = 0
    mask = 0xFFFFFFFF
    for b in buf:
        c0 = (c0 + b) & mask
        c1 = (c1 + c0) & mask
    r2 = (c0 & 0xFFFF) + (c0 >> 16)
    r2 = (r2 & 0xFFFF) + (r2 >> 16)
    r3 = (c1 & 0xFFFF) + (c1 >> 16)
    r3 = (r3 & 0xFFFF) + (r3 >> 16)
    return ((r3 & 0xFFFF) << 16) | (r2 & 0xFFFF)


def _load_c_checksum():
    """Compile and load checksum helper inside a fresh private 0700 temp directory."""
    import ctypes
    import subprocess

    if not shutil.which("cc"):
        return None
    build_dir = tempfile.mkdtemp(prefix="norvi-repack-")
    os.chmod(build_dir, 0o700)
    atexit.register(shutil.rmtree, build_dir, True)
    c_path = os.path.join(build_dir, "ng_chksum.c")
    so_path = os.path.join(build_dir, "ng_chksum.so")
    c_src = r"""
#include <stdint.h>
#include <stddef.h>
uint32_t calculate_checksum_buf(const uint8_t *buf, size_t len) {
    uint32_t c0 = 0, c1 = 0;
    for (size_t i = 0; i < len; i++) {
        c0 += buf[i];
        c1 += c0;
    }
    uint32_t r2 = (c0 & 0xffffu) + (c0 >> 16);
    r2 = (r2 & 0xffffu) + (r2 >> 16);
    uint32_t r3 = (c1 & 0xffffu) + (c1 >> 16);
    r3 = (r3 & 0xffffu) + (r3 >> 16);
    return ((r3 & 0xffffu) << 16) | (r2 & 0xffffu);
}
"""
    try:
        with open(c_path, "w", encoding="utf-8") as f:
            f.write(c_src)
        subprocess.run(["cc", "-O3", "-shared", "-fPIC", c_path, "-o", so_path], check=True)
        os.chmod(so_path, 0o600)
        lib = ctypes.CDLL(so_path)
    except Exception:
        shutil.rmtree(build_dir, ignore_errors=True)
        return None
    lib.calculate_checksum_buf.argtypes = [ctypes.c_char_p, ctypes.c_size_t]
    lib.calculate_checksum_buf.restype = ctypes.c_uint32
    return lib.calculate_checksum_buf


_C_CHKSUM = None
_C_CHKSUM_TRIED = False


def netgear_checksum_fast(buf: bytes) -> int:
    global _C_CHKSUM, _C_CHKSUM_TRIED
    if not _C_CHKSUM_TRIED:
        _C_CHKSUM_TRIED = True
        _C_CHKSUM = _load_c_checksum()
    if _C_CHKSUM is None:
        return netgear_calculate_checksum(buf)
    return int(_C_CHKSUM(buf, len(buf)))


def parse_fdt_prop_offsets(fdt: bytes) -> tuple[int, dict]:
    """Return (totalsize, {node_path/prop_name: (val_offset, val_len, val_bytes)}) inside FDT blob."""
    if len(fdt) < 40:
        raise ValueError(f"Truncated FDT header: {len(fdt)} bytes")
    magic, totalsize, off_struct, off_strings, off_rsv, ver, last_comp, boot_cpu, sz_strings, sz_struct = struct.unpack(">10I", fdt[:40])
    if magic != FDT_MAGIC:
        raise ValueError(f"Bad FDT magic: {magic:#x}")
    if totalsize < 40 or totalsize > len(fdt):
        raise ValueError(f"Invalid FDT totalsize: {totalsize} (buf={len(fdt)})")
    if (off_struct & 3) != 0 or (sz_struct & 3) != 0:
        raise ValueError("Unaligned FDT structure block")
    if off_strings + sz_strings > totalsize or off_struct + sz_struct > totalsize:
        raise ValueError("FDT structure/strings block exceeds totalsize")
    strings = fdt[off_strings : off_strings + sz_strings]

    def get_str(off: int) -> str:
        if off >= len(strings):
            raise ValueError("FDT string offset out of bounds")
        end = strings.find(b"\x00", off)
        if end < 0:
            raise ValueError("Unterminated FDT string")
        return strings[off:end].decode("ascii")

    pos = off_struct
    end_struct = off_struct + sz_struct
    stack: list[str] = []
    props: dict[str, tuple[int, int, bytes]] = {}
    saw_end = False
    while pos + 4 <= end_struct:
        tok = struct.unpack(">I", fdt[pos : pos + 4])[0]
        pos += 4
        if tok == 1:  # FDT_BEGIN_NODE
            end = fdt.find(b"\x00", pos, end_struct)
            if end < 0:
                raise ValueError("Unterminated FDT node name")
            name = fdt[pos:end].decode("ascii")
            pos = (end + 4) & ~3
            stack.append(name)
        elif tok == 2:  # FDT_END_NODE
            if not stack:
                raise ValueError("Unbalanced FDT END_NODE token")
            stack.pop()
        elif tok == 3:  # FDT_PROP
            if not stack:
                raise ValueError("FDT property outside node")
            if pos + 8 > end_struct:
                raise ValueError("Truncated FDT property header")
            plen, nameoff = struct.unpack(">II", fdt[pos : pos + 8])
            pos += 8
            val_off = pos
            if pos + plen > end_struct:
                raise ValueError("Truncated FDT property value")
            val = fdt[pos : pos + plen]
            pos = (pos + plen + 3) & ~3
            path = "/" + "/".join(p for p in stack if p)
            key = f"{path}/{get_str(nameoff)}".replace("//", "/")
            if key in props:
                raise ValueError(f"Duplicate FDT property path: {key}")
            props[key] = (val_off, plen, val)
        elif tok == 4:  # FDT_NOP
            continue
        elif tok == 9:  # FDT_END
            saw_end = True
            break
        else:
            raise ValueError(f"Unknown FDT token: {tok:#x}")
    if not saw_end:
        raise ValueError("FDT missing FDT_END token")
    if stack:
        raise ValueError(f"Unclosed FDT node stack: {stack}")
    return totalsize, props


def _validate_squashfs_superblock(rootfs: bytes) -> dict:
    """Parse and validate a complete 96-byte SquashFS v4.0 superblock."""
    if len(rootfs) < SQUASHFS_SB_SIZE:
        return {
            "squashfs_magic_ok": False,
            "squashfs_bounds_ok": False,
            "squashfs_version": "0.0",
            "squashfs_comp": 0,
            "squashfs_block_size": 0,
            "squashfs_inodes": 0,
            "squashfs_ids": 0,
            "squashfs_bytes_used": 0,
            "rootfs_trailing_pad": len(rootfs),
            "rootfs_trailing_nonzero": -1,
        }
    sq_magic = rootfs[:4]
    sq_inodes, sq_mtime, sq_blksize, sq_frags, sq_comp, sq_blklog, sq_flags, sq_ids, sq_maj, sq_min = struct.unpack(
        "<IIIIHHHHHH", rootfs[4:32]
    )
    (
        _root_inode,
        sq_bytes_used,
        id_table_start,
        xattr_table_start,
        inode_table_start,
        dir_table_start,
        frag_table_start,
        export_table_start,
    ) = struct.unpack("<8Q", rootfs[32:96])

    NO_TABLE = 0xFFFFFFFFFFFFFFFF
    tables_ok = sq_inodes >= 1 and sq_ids >= 1 and SQUASHFS_SB_SIZE <= sq_bytes_used <= len(rootfs)
    if tables_ok:
        id_index_bytes = ((sq_ids * 4 + 8191) // 8192) * 8
        # Inode and directory tables are sequences of SquashFS metadata blocks (each >= 2-byte header)
        if inode_table_start == NO_TABLE or not (SQUASHFS_SB_SIZE <= inode_table_start and inode_table_start + 2 <= sq_bytes_used):
            tables_ok = False
        if dir_table_start == NO_TABLE or not (SQUASHFS_SB_SIZE <= dir_table_start and dir_table_start + 2 <= sq_bytes_used):
            tables_ok = False
        if id_table_start == NO_TABLE or not (SQUASHFS_SB_SIZE <= id_table_start and id_table_start + id_index_bytes <= sq_bytes_used):
            tables_ok = False
        if sq_frags > 0:
            frag_index_bytes = ((sq_frags * 16 + 8191) // 8192) * 8
            if frag_table_start == NO_TABLE or not (SQUASHFS_SB_SIZE <= frag_table_start and frag_table_start + frag_index_bytes <= sq_bytes_used):
                tables_ok = False
        elif frag_table_start != NO_TABLE and not (SQUASHFS_SB_SIZE <= frag_table_start and frag_table_start + 8 <= sq_bytes_used):
            tables_ok = False
        if export_table_start != NO_TABLE:
            export_index_bytes = ((sq_inodes * 8 + 8191) // 8192) * 8
            if not (SQUASHFS_SB_SIZE <= export_table_start and export_table_start + export_index_bytes <= sq_bytes_used):
                tables_ok = False
        if xattr_table_start != NO_TABLE:
            # SquashFS xattr_id_table header is 16 bytes (u64 table_start, u32 xattr_ids, u32 unused) followed by u64 index pointers
            if not (SQUASHFS_SB_SIZE <= xattr_table_start and xattr_table_start + 16 <= sq_bytes_used):
                tables_ok = False
            else:
                xattr_data_start, xattr_ids, _xunused = struct.unpack("<QII", rootfs[xattr_table_start : xattr_table_start + 16])
                xattr_index_bytes = ((xattr_ids * 16 + 8191) // 8192) * 8 if xattr_ids > 0 else 0
                if not (SQUASHFS_SB_SIZE <= xattr_data_start and xattr_data_start + 2 <= sq_bytes_used):
                    tables_ok = False
                if xattr_table_start + 16 + xattr_index_bytes > sq_bytes_used:
                    tables_ok = False

    blklog_ok = sq_blksize > 0 and (1 << sq_blklog) == sq_blksize
    bounds_ok = (
        SQUASHFS_SB_SIZE <= sq_bytes_used <= len(rootfs)
        and blklog_ok
        and tables_ok
    )
    trailing_pad = len(rootfs) - sq_bytes_used
    trailing_nonzero = sum(1 for b in rootfs[sq_bytes_used:] if b != 0) if bounds_ok else -1
    return {
        "squashfs_magic_ok": (sq_magic == SQUASHFS_MAGIC),
        "squashfs_bounds_ok": bounds_ok,
        "squashfs_version": f"{sq_maj}.{sq_min}",
        "squashfs_comp": sq_comp,
        "squashfs_block_size": sq_blksize,
        "squashfs_inodes": sq_inodes,
        "squashfs_ids": sq_ids,
        "squashfs_bytes_used": sq_bytes_used,
        "rootfs_trailing_pad": trailing_pad,
        "rootfs_trailing_nonzero": trailing_nonzero,
    }


def _unpack_u32_prop(props: dict, key: str) -> int:
    if key not in props:
        raise ValueError(f"Missing required FIT property: {key}")
    raw = props[key][2]
    if len(raw) != 4:
        raise ValueError(f"FIT property {key} must be 4 bytes, got {len(raw)}")
    return struct.unpack(">I", raw)[0]


def inspect_chk(chk_path: str) -> dict:
    with open(chk_path, "rb") as f:
        data = f.read()
    if len(data) < CHK_HDR_LEN:
        raise ValueError(f"Truncated .chk file: {len(data)} bytes < {CHK_HDR_LEN}")
    magic, hdr_len = struct.unpack(">4sI", data[:8])
    if magic != CHK_MAGIC:
        raise ValueError(f"Bad CHK magic: {magic!r}")
    if hdr_len < 40 or hdr_len > len(data):
        raise ValueError(f"Invalid CHK hdr_len: {hdr_len} (file_size={len(data)})")
    ver_bytes = data[8:16]
    k_chk, r_chk, k_len, r_len, img_chk, hdr_chk = struct.unpack(">6I", data[16:40])
    board_id = data[40:hdr_len].split(b"\x00", 1)[0].decode("ascii", "replace")

    hdr_zero = bytearray(data[:hdr_len])
    hdr_zero[36:40] = b"\x00\x00\x00\x00"
    calc_hdr_chk = netgear_checksum_fast(bytes(hdr_zero))
    payload = data[hdr_len:]
    calc_pay_chk = netgear_checksum_fast(payload)

    fdt_totalsize, props = parse_fdt_prop_offsets(payload)
    aligned_fdt = (fdt_totalsize + 3) & ~3
    if aligned_fdt > len(payload):
        raise ValueError(f"Outer FDT aligned size {aligned_fdt} exceeds payload {len(payload)}")

    bootfs_size = _unpack_u32_prop(props, "/images/bootfs_6813_a0+/data-size")
    bootfs_off_raw = props["/images/bootfs_6813_a0+/data-offset"][2]
    if len(bootfs_off_raw) == 0:
        bootfs_rel = 0
    elif len(bootfs_off_raw) == 4:
        bootfs_rel = struct.unpack(">I", bootfs_off_raw)[0]
    else:
        raise ValueError(f"Unexpected bootfs data-offset length: {len(bootfs_off_raw)}")
    bootfs_sha_decl = props["/images/bootfs_6813_a0+/hash-1/value"][2].hex()

    rootfs_size = _unpack_u32_prop(props, "/images/nand_squashfs/data-size")
    rootfs_rel = _unpack_u32_prop(props, "/images/nand_squashfs/data-offset")
    rootfs_sha_decl = props["/images/nand_squashfs/hash-1/value"][2].hex()

    data_base = aligned_fdt
    bootfs_start = data_base + bootfs_rel
    bootfs_end = bootfs_start + bootfs_size
    rootfs_start = data_base + rootfs_rel
    rootfs_end = rootfs_start + rootfs_size

    # Require exact contiguous layout matching Broadcom PKGTB and repack_chk()
    segments_bounds_ok = (
        bootfs_size >= 40
        and rootfs_size >= SQUASHFS_SB_SIZE
        and bootfs_rel == 0
        and bootfs_end <= len(payload)
        and rootfs_start == bootfs_end
        and rootfs_end <= len(payload)
    )

    bootfs = payload[bootfs_start:bootfs_end] if bootfs_end <= len(payload) else b""
    rootfs = payload[rootfs_start:rootfs_end] if rootfs_end <= len(payload) else b""

    bootfs_sha_calc = hashlib.sha256(bootfs).hexdigest()
    rootfs_sha_calc = hashlib.sha256(rootfs).hexdigest()

    stif_magic = b""
    stif_sig_sha = ""
    stif_bounds_ok = False
    if len(bootfs) >= 8:
        inner_totalsize = struct.unpack(">I", bootfs[4:8])[0]
        if 40 <= inner_totalsize and inner_totalsize + 260 <= len(bootfs):
            stif_bounds_ok = True
            stif_magic = bootfs[inner_totalsize : inner_totalsize + 4]
            stif_sig_sha = hashlib.sha256(bootfs[inner_totalsize : inner_totalsize + 260]).hexdigest()

    sq_info = _validate_squashfs_superblock(rootfs)

    return {
        "file_size": len(data),
        "file_sha256": hashlib.sha256(data).hexdigest(),
        "hdr_len": hdr_len,
        "ver_bytes_hex": ver_bytes.hex(),
        "board_id": board_id,
        "k_len": k_len,
        "r_len": r_len,
        "payload_len": len(payload),
        "hdr_chk_ok": (calc_hdr_chk == hdr_chk),
        "hdr_chk": hex(hdr_chk),
        "pay_chk_ok": (calc_pay_chk == img_chk == k_chk),
        "pay_chk": hex(img_chk),
        "outer_fdt_totalsize": fdt_totalsize,
        "outer_fdt_aligned": aligned_fdt,
        "outer_fdt_pad_bytes": payload[fdt_totalsize:aligned_fdt].hex(),
        "segments_bounds_ok": segments_bounds_ok,
        "bootfs_rel": bootfs_rel,
        "bootfs_size": bootfs_size,
        "bootfs_sha_ok": (len(bootfs) == bootfs_size and bootfs_sha_calc == bootfs_sha_decl),
        "bootfs_sha256": bootfs_sha_calc,
        "stif_bounds_ok": stif_bounds_ok,
        "stif_magic": stif_magic.decode("ascii", "replace"),
        "stif_sig_sha256": stif_sig_sha,
        "rootfs_rel": rootfs_rel,
        "rootfs_size": rootfs_size,
        "rootfs_sha_ok": (len(rootfs) == rootfs_size and rootfs_sha_calc == rootfs_sha_decl),
        "rootfs_sha256": rootfs_sha_calc,
        **sq_info,
        "extra_file_trailing_bytes": len(payload) - rootfs_end,
    }


EXPECTED_BOARD_ID = "U12H494T00_NETGEAR"
EXPECTED_STOCK_CHK_SHA256 = "e9851236d3d51c43c3f14f22723c543319d7a4521fcc454d4303fdebaebe7f17"
EXPECTED_BOOTFS_SHA256 = "069025e90f111f220de3128141c2d32b6def08329b36f8a0ea8286a06c5ec91c"
EXPECTED_STIF_SHA256 = "e3fafd260c5d5492e17fc8cc5f20c167724b3b7e88ad5318331e1949520097bf"


def verify_chk_invariants(
    info: dict,
    *,
    expected_board_id: str = EXPECTED_BOARD_ID,
    expected_bootfs_sha256: str | None = EXPECTED_BOOTFS_SHA256,
    expected_stif_sha256: str | None = EXPECTED_STIF_SHA256,
    label: str = "image",
) -> None:
    """Enforce all required .chk, FIT segment-layout, STIF, and SquashFS structural invariants fail-closed."""
    failures: list[str] = []
    if info.get("hdr_len") != CHK_HDR_LEN:
        failures.append(f"hdr_len={info.get('hdr_len')!r} != {CHK_HDR_LEN}")
    if info.get("r_len") != 0:
        failures.append(f"r_len={info.get('r_len')!r} != 0")
    if info.get("k_len") != info.get("payload_len"):
        failures.append(f"k_len={info.get('k_len')!r} != payload_len={info.get('payload_len')!r}")
    for key in (
        "hdr_chk_ok",
        "pay_chk_ok",
        "segments_bounds_ok",
        "bootfs_sha_ok",
        "stif_bounds_ok",
        "rootfs_sha_ok",
        "squashfs_magic_ok",
        "squashfs_bounds_ok",
    ):
        if info.get(key) is not True:
            failures.append(f"{key}={info.get(key)!r}")
    if info.get("board_id") != expected_board_id:
        failures.append(f"board_id={info.get('board_id')!r} != {expected_board_id!r}")
    if info.get("stif_magic") != "STIF":
        failures.append(f"stif_magic={info.get('stif_magic')!r} != 'STIF'")
    if expected_bootfs_sha256 and info.get("bootfs_sha256") != expected_bootfs_sha256:
        failures.append(f"bootfs_sha256={info.get('bootfs_sha256')} != {expected_bootfs_sha256}")
    if expected_stif_sha256 and info.get("stif_sig_sha256") != expected_stif_sha256:
        failures.append(f"stif_sig_sha256={info.get('stif_sig_sha256')} != {expected_stif_sha256}")
    if info.get("squashfs_version") != "4.0":
        failures.append(f"squashfs_version={info.get('squashfs_version')!r} != '4.0'")
    if info.get("squashfs_comp") != 4:
        failures.append(f"squashfs_comp={info.get('squashfs_comp')!r} != 4 (xz)")
    if info.get("squashfs_block_size") != 131072:
        failures.append(f"squashfs_block_size={info.get('squashfs_block_size')!r} != 131072")
    pad = info.get("rootfs_trailing_pad")
    if not isinstance(pad, int) or pad < 0:
        failures.append(f"rootfs_trailing_pad={pad!r} < 0")
    if info.get("rootfs_trailing_nonzero") != 0:
        failures.append(f"rootfs_trailing_nonzero={info.get('rootfs_trailing_nonzero')!r}")
    if info.get("extra_file_trailing_bytes") != 0:
        failures.append(f"extra_file_trailing_bytes={info.get('extra_file_trailing_bytes')!r}")
    if failures:
        raise ValueError(f"{label} failed integrity verification: " + "; ".join(failures))


def repack_chk(
    stock_chk_path: str,
    new_rootfs_path: str,
    out_chk_path: str,
    pad_to_4k: bool = True,
    *,
    expected_stock_sha256: str | None = EXPECTED_STOCK_CHK_SHA256,
    expected_bootfs_sha256: str | None = EXPECTED_BOOTFS_SHA256,
    expected_stif_sha256: str | None = EXPECTED_STIF_SHA256,
) -> dict:
    with open(stock_chk_path, "rb") as f:
        stock = f.read()
    stock_sha = hashlib.sha256(stock).hexdigest()
    if expected_stock_sha256 and stock_sha != expected_stock_sha256:
        raise ValueError(f"Stock .chk SHA-256 mismatch: got {stock_sha}, expected {expected_stock_sha256}")

    magic, hdr_len = struct.unpack(">4sI", stock[:8])
    if magic != CHK_MAGIC or hdr_len != CHK_HDR_LEN:
        raise ValueError(f"Unexpected .chk header: magic={magic!r}, hdr_len={hdr_len}")

    in_info = inspect_chk(stock_chk_path)
    verify_chk_invariants(
        in_info,
        expected_bootfs_sha256=expected_bootfs_sha256,
        expected_stif_sha256=expected_stif_sha256,
        label="stock input .chk",
    )

    payload = stock[hdr_len:]
    fdt_totalsize, props = parse_fdt_prop_offsets(payload)
    aligned_fdt = (fdt_totalsize + 3) & ~3

    bootfs_size = _unpack_u32_prop(props, "/images/bootfs_6813_a0+/data-size")
    bootfs_raw = payload[aligned_fdt : aligned_fdt + bootfs_size]

    with open(new_rootfs_path, "rb") as f:
        new_rootfs = f.read()
    sq_check = _validate_squashfs_superblock(new_rootfs)
    if not sq_check["squashfs_magic_ok"]:
        raise ValueError("New rootfs does not start with 'hsqs' SquashFS magic!")
    if (
        sq_check["squashfs_version"] != "4.0"
        or sq_check["squashfs_comp"] != 4
        or sq_check["squashfs_block_size"] != 131072
    ):
        raise ValueError(
            f"Unsupported SquashFS parameters: version={sq_check['squashfs_version']}, "
            f"comp={sq_check['squashfs_comp']}, block_size={sq_check['squashfs_block_size']} "
            "(required: v4.0, xz comp=4, block_size=131072)"
        )
    if not sq_check["squashfs_bounds_ok"]:
        raise ValueError("New rootfs failed 96-byte SquashFS v4.0 superblock/table bounds verification")
    if pad_to_4k and (len(new_rootfs) % 4096) != 0:
        new_rootfs += b"\x00" * (4096 - (len(new_rootfs) % 4096))

    outer_fdt_and_pad = bytearray(payload[:aligned_fdt])
    rs_off, rs_len, _ = props["/images/nand_squashfs/data-size"]
    rh_off, rh_len, _ = props["/images/nand_squashfs/hash-1/value"]
    if rs_len != 4 or rh_len != 32:
        raise ValueError(f"Unexpected FIT rootfs property sizes: data-size={rs_len}, hash={rh_len}")
    outer_fdt_and_pad[rs_off : rs_off + 4] = struct.pack(">I", len(new_rootfs))
    outer_fdt_and_pad[rh_off : rh_off + 32] = hashlib.sha256(new_rootfs).digest()

    new_payload = bytes(outer_fdt_and_pad) + bootfs_raw + new_rootfs
    pay_chk = netgear_checksum_fast(new_payload)

    new_hdr = bytearray(stock[:hdr_len])
    struct.pack_into(">I", new_hdr, 16, pay_chk)
    struct.pack_into(">I", new_hdr, 20, 0)
    struct.pack_into(">I", new_hdr, 24, len(new_payload))
    struct.pack_into(">I", new_hdr, 28, 0)
    struct.pack_into(">I", new_hdr, 32, pay_chk)
    struct.pack_into(">I", new_hdr, 36, 0)
    hdr_chk = netgear_checksum_fast(bytes(new_hdr))
    struct.pack_into(">I", new_hdr, 36, hdr_chk)

    out_bytes = bytes(new_hdr) + new_payload
    out_dir = os.path.dirname(os.path.abspath(out_chk_path)) or "."
    fd, tmp_out = tempfile.mkstemp(prefix=".repack_tmp_", suffix=".chk", dir=out_dir)
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(out_bytes)
        out_info = inspect_chk(tmp_out)
        verify_chk_invariants(
            out_info,
            expected_bootfs_sha256=in_info["bootfs_sha256"],
            expected_stif_sha256=in_info["stif_sig_sha256"],
            label="repacked output .chk",
        )
        os.replace(tmp_out, out_chk_path)
    except Exception:
        if os.path.exists(tmp_out):
            os.remove(tmp_out)
        raise
    return out_info


def main():
    import json

    ap = argparse.ArgumentParser(description="Inspect or repack NETGEAR RS700/RS700S .chk firmware")
    sub = ap.add_subparsers(dest="cmd", required=True)

    p_ins = sub.add_parser("inspect", help="Inspect and verify a .chk file")
    p_ins.add_argument("chk")
    p_ins.add_argument(
        "--strict",
        action="store_true",
        help="Exit non-zero if any .chk, FIT layout, STIF, or SquashFS invariant fails",
    )
    p_ins.add_argument("--allow-any-bootfs", action="store_true", help="Do not pin RS700 V1.0.11.8 bootfs/STIF hashes")

    p_rep = sub.add_parser("repack", help="Repack a stock .chk with a new SquashFS rootfs")
    p_rep.add_argument("--stock", required=True, help="Original stock .chk file")
    p_rep.add_argument("--rootfs", required=True, help="New SquashFS v4.0 xz rootfs file")
    p_rep.add_argument("--out", required=True, help="Output .chk file")
    p_rep.add_argument("--allow-any-stock", action="store_true", help="Allow a different stock .chk SHA-256 (still verifies all internal invariants)")

    args = ap.parse_args()
    if args.cmd == "inspect":
        info = inspect_chk(args.chk)
        print(json.dumps(info, indent=2))
        if args.strict:
            verify_chk_invariants(
                info,
                expected_bootfs_sha256=None if args.allow_any_bootfs else EXPECTED_BOOTFS_SHA256,
                expected_stif_sha256=None if args.allow_any_bootfs else EXPECTED_STIF_SHA256,
                label=args.chk,
            )
    elif args.cmd == "repack":
        info = repack_chk(
            args.stock,
            args.rootfs,
            args.out,
            expected_stock_sha256=None if args.allow_any_stock else EXPECTED_STOCK_CHK_SHA256,
            expected_bootfs_sha256=None if args.allow_any_stock else EXPECTED_BOOTFS_SHA256,
            expected_stif_sha256=None if args.allow_any_stock else EXPECTED_STIF_SHA256,
        )
        print(json.dumps(info, indent=2))


if __name__ == "__main__":
    main()
