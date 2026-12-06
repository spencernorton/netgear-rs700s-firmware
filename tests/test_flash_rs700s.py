#!/usr/bin/env python3
"""Unit tests for tools/flash_rs700s.py guards and strict verification helpers."""
import sys
import unittest
from pathlib import Path

TOOLS_DIR = Path(__file__).resolve().parent.parent / "tools"
sys.path.insert(0, str(TOOLS_DIR))
import flash_rs700s as fl


class TestFlashRS700S(unittest.TestCase):
    def test_extract_labeled_macs_ignores_scripts_and_unrelated_rows(self):
        sample_html = """
        <html><head><script>var decoy = "02:00:00:00:99:99";</script></head>
        <body><table>
          <tr><td>Client Device</td><td>02:00:00:00:88:88</td></tr>
          <tr><td><b>MAC Address</b></td><td>02:00:00:00:00:10</td></tr>
          <tr><td>LAN MAC Address</td><td>02:00:00:00:00:11</td></tr>
        </table></body></html>
        """
        macs = fl.extract_labeled_macs(sample_html)
        self.assertEqual(macs, ["02:00:00:00:00:10", "02:00:00:00:00:11"])
        self.assertNotIn("02:00:00:00:99:99", macs)
        self.assertNotIn("02:00:00:00:88:88", macs)

    def test_build_ssh_argv_enforces_strict_host_key_checking_unconditionally(self):
        argv = fl.build_ssh_argv("192.0.2.10", "health")
        self.assertIn("StrictHostKeyChecking=yes", argv)
        self.assertIn("PasswordAuthentication=no", argv)
        self.assertIn("KbdInteractiveAuthentication=no", argv)
        argv_kh = fl.build_ssh_argv("192.0.2.10", "health", known_hosts="/tmp/kh", identity_file="/tmp/id")
        self.assertIn("UserKnownHostsFile=/tmp/kh", argv_kh)
        self.assertIn("IdentitiesOnly=yes", argv_kh)

    def test_is_valid_uptime_rejects_booleans_and_negatives(self):
        self.assertTrue(fl._is_valid_uptime(0))
        self.assertTrue(fl._is_valid_uptime(42))
        self.assertFalse(fl._is_valid_uptime(True))
        self.assertFalse(fl._is_valid_uptime(False))
        self.assertFalse(fl._is_valid_uptime(-1))
        self.assertFalse(fl._is_valid_uptime("42"))


if __name__ == "__main__":
    unittest.main()
