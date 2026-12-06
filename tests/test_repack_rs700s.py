#!/usr/bin/env python3
"""Unit and negative-invariant regression tests for tools/repack_rs700s.py."""
import hashlib
import os
import shutil
import struct
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

TOOLS_DIR = Path(__file__).resolve().parent.parent / "tools"
sys.path.insert(0, str(TOOLS_DIR))
import repack_rs700s as rp


def _build_fdt(bootfs_size: int, bootfs_sha: bytes, rootfs_rel: int, rootfs_size: int, rootfs_sha: bytes) -> bytes:
    strings = bytearray()

    def add_str(s: str) -> int:
        b = s.encode("ascii") + b"\x00"
        idx = strings.find(b)
        if idx >= 0:
            return idx
        off = len(strings)
        strings.extend(b)
        return off

    struct_buf = bytearray()

    def begin_node(name: str):
        struct_buf.extend(struct.pack(">I", 1))
        nb = name.encode("ascii") + b"\x00"
        struct_buf.extend(nb)
        while len(struct_buf) % 4:
            struct_buf.append(0)

    def end_node():
        struct_buf.extend(struct.pack(">I", 2))

    def prop(name: str, val: bytes):
        noff = add_str(name)
        struct_buf.extend(struct.pack(">III", 3, len(val), noff))
        struct_buf.extend(val)
        while len(struct_buf) % 4:
            struct_buf.append(0)

    begin_node("")
    begin_node("images")
    begin_node("bootfs_6813_a0+")
    prop("data-size", struct.pack(">I", bootfs_size))
    prop("data-offset", struct.pack(">I", 0))
    begin_node("hash-1")
    prop("value", bootfs_sha)
    end_node()
    end_node()
    begin_node("nand_squashfs")
    prop("data-size", struct.pack(">I", rootfs_size))
    prop("data-offset", struct.pack(">I", rootfs_rel))
    begin_node("hash-1")
    prop("value", rootfs_sha)
    end_node()
    end_node()
    end_node()
    end_node()
    struct_buf.extend(struct.pack(">I", 9))

    off_rsv = 40
    rsv_block = b"\x00" * 16
    off_struct = off_rsv + len(rsv_block)
    off_strings = off_struct + len(struct_buf)
    totalsize = off_strings + len(strings)
    hdr = struct.pack(
        ">10I",
        rp.FDT_MAGIC,
        totalsize,
        off_struct,
        off_strings,
        off_rsv,
        17,
        16,
        0,
        len(strings),
        len(struct_buf),
    )
    return hdr + rsv_block + bytes(struct_buf) + bytes(strings)


def _make_synthetic_squashfs(
    *,
    total_size: int = 4096,
    sq_bytes_used: int = 1024,
    trailing_nonzero: bool = False,
    fill_byte: int = 0x5A,
) -> bytes:
    sq = bytearray(total_size)
    if total_size >= 4:
        sq[0:4] = rp.SQUASHFS_MAGIC
    if total_size >= 32:
        # version 4.0, xz comp=4, block_size=131072 (block_log=17)
        struct.pack_into("<IIIIHHHHHH", sq, 4, 10, 0, 131072, 0, 4, 17, 0, 1, 4, 0)
    if total_size >= 96:
        NO_TABLE = 0xFFFFFFFFFFFFFFFF
        struct.pack_into(
            "<8Q",
            sq,
            32,
            0,           # root_inode
            sq_bytes_used,
            512,         # id_table_start
            NO_TABLE,    # xattr_id_table_start
            256,         # inode_table_start
            384,         # directory_table_start
            NO_TABLE,    # fragment_table_start
            NO_TABLE,    # export_table_start
        )
        end_fill = min(sq_bytes_used, total_size)
        for i in range(96, end_fill):
            sq[i] = fill_byte
    if trailing_nonzero and total_size > 0:
        sq[-1] = 0xFF
    return bytes(sq)


def _make_synthetic_chk(
    *,
    hdr_len: int = 58,
    k_len_override: int | None = None,
    r_len: int = 0,
    sq_bytes_used_override: int | None = None,
    rootfs_rel_override: int | None = None,
    trailing_nonzero: bool = False,
    extra_tail: bytes = b"",
) -> tuple[bytes, str, str]:
    inner_hdr = struct.pack(">II", rp.FDT_MAGIC, 64) + b"\x00" * 56
    stif = b"STIF" + b"\xAB" * 256
    bootfs = inner_hdr + stif
    bootfs_sha = hashlib.sha256(bootfs).digest()
    stif_sha = hashlib.sha256(stif).hexdigest()

    sq_used = 1024 if sq_bytes_used_override is None else sq_bytes_used_override
    rootfs = _make_synthetic_squashfs(sq_bytes_used=sq_used, trailing_nonzero=trailing_nonzero)
    rootfs_sha = hashlib.sha256(rootfs).digest()

    rootfs_rel = len(bootfs) if rootfs_rel_override is None else rootfs_rel_override
    fdt = _build_fdt(len(bootfs), bootfs_sha, rootfs_rel, len(rootfs), rootfs_sha)
    aligned = (len(fdt) + 3) & ~3
    fdt_padded = fdt + b"\x00" * (aligned - len(fdt))

    if rootfs_rel < len(bootfs):
        payload = fdt_padded + bootfs[:rootfs_rel] + rootfs + extra_tail
    else:
        payload = fdt_padded + bootfs + (b"\x00" * (rootfs_rel - len(bootfs))) + rootfs + extra_tail

    pay_chk = rp.netgear_calculate_checksum(payload)
    k_len = len(payload) if k_len_override is None else k_len_override
    hdr = bytearray(hdr_len)
    struct.pack_into(">4sI", hdr, 0, rp.CHK_MAGIC, hdr_len)
    hdr[8:16] = bytes.fromhex("0101000b08020070")
    struct.pack_into(">6I", hdr, 16, pay_chk, 0, k_len, r_len, pay_chk, 0)
    board = rp.EXPECTED_BOARD_ID.encode("ascii")
    hdr[40 : 40 + len(board)] = board
    hdr_chk = rp.netgear_calculate_checksum(bytes(hdr))
    struct.pack_into(">I", hdr, 36, hdr_chk)
    return bytes(hdr) + payload, bootfs_sha.hex(), stif_sha


class TestRepackRS700S(unittest.TestCase):
    def test_checksum_fast_matches_pure_python_including_32bit_wraparound(self):
        # 200 KiB of 0xFF forces c1 (> 2^32) well past 32-bit unsigned overflow
        samples = [b"", b"a", b"netgear-rs700s-firmware" * 17, bytes([0xFF]) * 204800]
        for s in samples:
            self.assertEqual(rp.netgear_checksum_fast(s), rp.netgear_calculate_checksum(s))
        if shutil.which("cc"):
            self.assertIsNotNone(rp._C_CHKSUM, "C checksum accelerator failed to load despite cc on PATH")

    def test_valid_synthetic_chk_passes_strict(self):
        raw, bsha, ssha = _make_synthetic_chk()
        with tempfile.TemporaryDirectory() as td:
            p = os.path.join(td, "ok.chk")
            Path(p).write_bytes(raw)
            info = rp.inspect_chk(p)
            rp.verify_chk_invariants(info, expected_bootfs_sha256=bsha, expected_stif_sha256=ssha)

    def test_repack_round_trip_cli_contract_and_bootfs_preservation(self):
        raw, bsha, ssha = _make_synthetic_chk()
        new_sq = _make_synthetic_squashfs(total_size=5000, sq_bytes_used=4500, fill_byte=0x33)
        with tempfile.TemporaryDirectory() as td:
            stock_p = os.path.join(td, "stock.chk")
            sq_p = os.path.join(td, "new.squashfs")
            out_p = os.path.join(td, "out.chk")
            Path(stock_p).write_bytes(raw)
            Path(sq_p).write_bytes(new_sq)
            proc = subprocess.run(
                [sys.executable, str(TOOLS_DIR / "repack_rs700s.py"), "repack", "--allow-any-stock", "--stock", stock_p, "--rootfs", sq_p, "--out", out_p],
                capture_output=True,
                text=True,
                check=True,
            )
            self.assertIn('"bootfs_sha_ok": true', proc.stdout)
            out_info = rp.inspect_chk(out_p)
            rp.verify_chk_invariants(out_info, expected_bootfs_sha256=bsha, expected_stif_sha256=ssha)
            self.assertEqual(out_info["rootfs_size"], 8192)  # 5000 padded to 4096 boundary

    def test_repack_failure_does_not_overwrite_existing_output(self):
        raw, bsha, ssha = _make_synthetic_chk()
        bad_sq = b"hsqs" + b"\x00" * 60  # truncated < 96B superblock
        with tempfile.TemporaryDirectory() as td:
            stock_p = os.path.join(td, "stock.chk")
            sq_p = os.path.join(td, "bad.squashfs")
            out_p = os.path.join(td, "existing.chk")
            Path(stock_p).write_bytes(raw)
            Path(sq_p).write_bytes(bad_sq)
            Path(out_p).write_bytes(b"KEEP_ME")
            with self.assertRaises(ValueError):
                rp.repack_chk(stock_p, sq_p, out_p, expected_stock_sha256=None, expected_bootfs_sha256=bsha, expected_stif_sha256=ssha)
            self.assertEqual(Path(out_p).read_bytes(), b"KEEP_ME")

    def test_rejects_bad_hdr_len(self):
        raw, bsha, ssha = _make_synthetic_chk(hdr_len=64)
        with tempfile.TemporaryDirectory() as td:
            p = os.path.join(td, "bad_hdr.chk")
            Path(p).write_bytes(raw)
            with self.assertRaisesRegex(ValueError, "hdr_len"):
                rp.verify_chk_invariants(rp.inspect_chk(p), expected_bootfs_sha256=bsha, expected_stif_sha256=ssha)

    def test_rejects_mismatched_k_len(self):
        raw, bsha, ssha = _make_synthetic_chk(k_len_override=1234)
        with tempfile.TemporaryDirectory() as td:
            p = os.path.join(td, "bad_klen.chk")
            Path(p).write_bytes(raw)
            with self.assertRaisesRegex(ValueError, "k_len"):
                rp.verify_chk_invariants(rp.inspect_chk(p), expected_bootfs_sha256=bsha, expected_stif_sha256=ssha)

    def test_rejects_nonzero_r_len(self):
        raw, bsha, ssha = _make_synthetic_chk(r_len=4096)
        with tempfile.TemporaryDirectory() as td:
            p = os.path.join(td, "bad_rlen.chk")
            Path(p).write_bytes(raw)
            with self.assertRaisesRegex(ValueError, "r_len"):
                rp.verify_chk_invariants(rp.inspect_chk(p), expected_bootfs_sha256=bsha, expected_stif_sha256=ssha)

    def test_rejects_sq_bytes_used_exceeding_rootfs_or_under_96(self):
        for bad_used in (48, 80, 8192):
            raw, bsha, ssha = _make_synthetic_chk(sq_bytes_used_override=bad_used)
            with tempfile.TemporaryDirectory() as td:
                p = os.path.join(td, f"bad_sq_{bad_used}.chk")
                Path(p).write_bytes(raw)
                with self.assertRaisesRegex(ValueError, "squashfs_bounds_ok|rootfs_trailing_pad"):
                    rp.verify_chk_invariants(rp.inspect_chk(p), expected_bootfs_sha256=bsha, expected_stif_sha256=ssha)

    def test_rejects_overlapping_or_gapped_segments(self):
        for bad_rel in (16, 1024):
            raw, bsha, ssha = _make_synthetic_chk(rootfs_rel_override=bad_rel)
            with tempfile.TemporaryDirectory() as td:
                p = os.path.join(td, f"seg_{bad_rel}.chk")
                Path(p).write_bytes(raw)
                with self.assertRaisesRegex(ValueError, "segments_bounds_ok"):
                    rp.verify_chk_invariants(rp.inspect_chk(p), expected_bootfs_sha256=bsha, expected_stif_sha256=ssha)

    def test_rejects_trailing_nonzero_pad_and_extra_tail(self):
        raw1, bsha, ssha = _make_synthetic_chk(trailing_nonzero=True)
        raw2, bsha2, ssha2 = _make_synthetic_chk(extra_tail=b"\x00\x00\x00\x00")
        with tempfile.TemporaryDirectory() as td:
            p1 = os.path.join(td, "nz.chk")
            Path(p1).write_bytes(raw1)
            with self.assertRaisesRegex(ValueError, "rootfs_trailing_nonzero"):
                rp.verify_chk_invariants(rp.inspect_chk(p1), expected_bootfs_sha256=bsha, expected_stif_sha256=ssha)
            p2 = os.path.join(td, "tail.chk")
            Path(p2).write_bytes(raw2)
            with self.assertRaisesRegex(ValueError, "extra_file_trailing_bytes"):
                rp.verify_chk_invariants(rp.inspect_chk(p2), expected_bootfs_sha256=bsha2, expected_stif_sha256=ssha2)


    def test_rejects_eof_and_truncated_squashfs_table_offsets(self):
        # id_table_start at EOF (sq_bytes_used) must be rejected when sq_ids=1
        sq_eof_id = bytearray(_make_synthetic_squashfs(sq_bytes_used=1024))
        struct.pack_into("<Q", sq_eof_id, 48, 1024)  # id_table_start == sq_bytes_used
        self.assertFalse(rp._validate_squashfs_superblock(bytes(sq_eof_id))["squashfs_bounds_ok"])

        # id_table_start with only 4 bytes left before EOF (needs 8-byte u64 index pointer)
        sq_trunc_id = bytearray(_make_synthetic_squashfs(sq_bytes_used=1024))
        struct.pack_into("<Q", sq_trunc_id, 48, 1020)
        self.assertFalse(rp._validate_squashfs_superblock(bytes(sq_trunc_id))["squashfs_bounds_ok"])

        # inode_table_start at EOF
        sq_eof_inode = bytearray(_make_synthetic_squashfs(sq_bytes_used=1024))
        struct.pack_into("<Q", sq_eof_inode, 64, 1024)
        self.assertFalse(rp._validate_squashfs_superblock(bytes(sq_eof_inode))["squashfs_bounds_ok"])

        # nonzero fragments with NO_TABLE fragment table pointer
        sq_missing_frag = bytearray(_make_synthetic_squashfs(sq_bytes_used=1024))
        struct.pack_into("<I", sq_missing_frag, 16, 2)  # sq_frags = 2
        self.assertFalse(rp._validate_squashfs_superblock(bytes(sq_missing_frag))["squashfs_bounds_ok"])

        # inode_table_start / dir_table_start with only 1 byte before EOF (< 2-byte metadata header)
        for off_pos in (64, 72):
            sq_1b = bytearray(_make_synthetic_squashfs(sq_bytes_used=1024))
            struct.pack_into("<Q", sq_1b, off_pos, 1023)
            self.assertFalse(rp._validate_squashfs_superblock(bytes(sq_1b))["squashfs_bounds_ok"])
            struct.pack_into("<Q", sq_1b, off_pos, 1022)  # exact 2-byte fit
            self.assertTrue(rp._validate_squashfs_superblock(bytes(sq_1b))["squashfs_bounds_ok"])

        # export_table_start with truncated index (< 8B for 10 inodes, < 16B for 1025 inodes)
        sq_exp = bytearray(_make_synthetic_squashfs(sq_bytes_used=1024))
        struct.pack_into("<Q", sq_exp, 88, 1023)
        self.assertFalse(rp._validate_squashfs_superblock(bytes(sq_exp))["squashfs_bounds_ok"])
        struct.pack_into("<Q", sq_exp, 88, 1016)  # exact 8B fit for 10 inodes
        self.assertTrue(rp._validate_squashfs_superblock(bytes(sq_exp))["squashfs_bounds_ok"])
        struct.pack_into("<I", sq_exp, 4, 1025)   # 1025 inodes -> needs 16B export index
        self.assertFalse(rp._validate_squashfs_superblock(bytes(sq_exp))["squashfs_bounds_ok"])
        struct.pack_into("<Q", sq_exp, 88, 1008)  # exact 16B fit
        self.assertTrue(rp._validate_squashfs_superblock(bytes(sq_exp))["squashfs_bounds_ok"])

        # xattr_table_start with truncated 16B header or truncated xattr index
        sq_xa = bytearray(_make_synthetic_squashfs(sq_bytes_used=1024))
        struct.pack_into("<Q", sq_xa, 56, 1023)
        self.assertFalse(rp._validate_squashfs_superblock(bytes(sq_xa))["squashfs_bounds_ok"])
        struct.pack_into("<Q", sq_xa, 56, 1000)
        struct.pack_into("<QII", sq_xa, 1000, 600, 1, 0)  # 16B header + 8B index = 24B -> exact fit at 1000..1024
        self.assertTrue(rp._validate_squashfs_superblock(bytes(sq_xa))["squashfs_bounds_ok"])
        struct.pack_into("<QII", sq_xa, 1000, 600, 513, 0)  # 513 xattr_ids -> needs 16B index -> 1032 > 1024
        self.assertFalse(rp._validate_squashfs_superblock(bytes(sq_xa))["squashfs_bounds_ok"])

        # fragment index size transition (512 frags -> 8B index; 513 frags -> 16B index)
        sq_fr = bytearray(_make_synthetic_squashfs(sq_bytes_used=1024))
        struct.pack_into("<I", sq_fr, 16, 512)
        struct.pack_into("<Q", sq_fr, 80, 1016)  # exact 8B fit
        self.assertTrue(rp._validate_squashfs_superblock(bytes(sq_fr))["squashfs_bounds_ok"])
        struct.pack_into("<I", sq_fr, 16, 513)   # needs 16B
        self.assertFalse(rp._validate_squashfs_superblock(bytes(sq_fr))["squashfs_bounds_ok"])
        struct.pack_into("<Q", sq_fr, 80, 1008)  # exact 16B fit
        self.assertTrue(rp._validate_squashfs_superblock(bytes(sq_fr))["squashfs_bounds_ok"])

        # ID index size transition (2048 IDs -> 8B index; 2049 IDs -> 16B index)
        sq_id = bytearray(_make_synthetic_squashfs(sq_bytes_used=1024))
        struct.pack_into("<H", sq_id, 26, 2048)
        struct.pack_into("<Q", sq_id, 48, 1016)  # exact 8B fit
        self.assertTrue(rp._validate_squashfs_superblock(bytes(sq_id))["squashfs_bounds_ok"])
        struct.pack_into("<H", sq_id, 26, 2049)  # needs 16B
        self.assertFalse(rp._validate_squashfs_superblock(bytes(sq_id))["squashfs_bounds_ok"])
        struct.pack_into("<Q", sq_id, 48, 1008)  # exact 16B fit
        self.assertTrue(rp._validate_squashfs_superblock(bytes(sq_id))["squashfs_bounds_ok"])

        # Export index exact threshold (1024 -> 8B; 1025 -> 16B)
        sq_exp2 = bytearray(_make_synthetic_squashfs(sq_bytes_used=1024))
        struct.pack_into("<I", sq_exp2, 4, 1024)
        struct.pack_into("<Q", sq_exp2, 88, 1016)
        self.assertTrue(rp._validate_squashfs_superblock(bytes(sq_exp2))["squashfs_bounds_ok"])
        struct.pack_into("<I", sq_exp2, 4, 1025)
        self.assertFalse(rp._validate_squashfs_superblock(bytes(sq_exp2))["squashfs_bounds_ok"])
        struct.pack_into("<Q", sq_exp2, 88, 1008)
        self.assertTrue(rp._validate_squashfs_superblock(bytes(sq_exp2))["squashfs_bounds_ok"])

        # Xattr index threshold (512 -> 8B; 513 -> 16B) and xattr_data_start 2B metadata header boundary
        sq_xa2 = bytearray(_make_synthetic_squashfs(sq_bytes_used=1024))
        struct.pack_into("<Q", sq_xa2, 56, 1000)
        struct.pack_into("<QII", sq_xa2, 1000, 1023, 512, 0)  # xattr_data_start 1B short of EOF
        self.assertFalse(rp._validate_squashfs_superblock(bytes(sq_xa2))["squashfs_bounds_ok"])
        struct.pack_into("<QII", sq_xa2, 1000, 1022, 512, 0)  # exact 2B metadata header + 8B index
        self.assertTrue(rp._validate_squashfs_superblock(bytes(sq_xa2))["squashfs_bounds_ok"])
        struct.pack_into("<QII", sq_xa2, 1000, 1022, 513, 0)  # 513 needs 16B index (1000+32 > 1024)
        self.assertFalse(rp._validate_squashfs_superblock(bytes(sq_xa2))["squashfs_bounds_ok"])
        struct.pack_into("<Q", sq_xa2, 56, 992)
        struct.pack_into("<QII", sq_xa2, 992, 1022, 513, 0)   # exact 16B header + 16B index = 32B fit
        self.assertTrue(rp._validate_squashfs_superblock(bytes(sq_xa2))["squashfs_bounds_ok"])

    def test_late_repack_verification_failure_cleans_temp_and_keeps_existing_output(self):
        from unittest.mock import patch
        raw, bsha, ssha = _make_synthetic_chk()
        new_sq = _make_synthetic_squashfs(total_size=4096, sq_bytes_used=1024, fill_byte=0x44)
        with tempfile.TemporaryDirectory() as td:
            stock_p = os.path.join(td, "stock.chk")
            sq_p = os.path.join(td, "new.squashfs")
            out_p = os.path.join(td, "existing.chk")
            Path(stock_p).write_bytes(raw)
            Path(sq_p).write_bytes(new_sq)
            Path(out_p).write_bytes(b"PRIOR_GOOD_CHK")

            orig_verify = rp.verify_chk_invariants
            calls = []
            def fail_on_output(*args, **kwargs):
                calls.append(kwargs.get("label"))
                if kwargs.get("label") == "repacked output .chk":
                    raise ValueError("injected output failure")
                return orig_verify(*args, **kwargs)

            with patch.object(rp, "verify_chk_invariants", side_effect=fail_on_output):
                with self.assertRaisesRegex(ValueError, "injected output failure"):
                    rp.repack_chk(stock_p, sq_p, out_p, expected_stock_sha256=None, expected_bootfs_sha256=bsha, expected_stif_sha256=ssha)
            self.assertEqual(Path(out_p).read_bytes(), b"PRIOR_GOOD_CHK")
            self.assertEqual([p.name for p in Path(td).glob(".repack_tmp_*")], [])


if __name__ == "__main__":
    unittest.main()
