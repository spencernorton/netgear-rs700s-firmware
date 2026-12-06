#!/usr/bin/env python3
"""TLS-pinned, MAC- and SHA-256-guarded firmware flasher for NETGEAR RS700S custom images."""
from __future__ import annotations

import argparse
import base64
import getpass
import hashlib
from html.parser import HTMLParser
import hmac
import http.client
import json
import os
import re
import ssl
import subprocess
import time
import urllib.parse


def norm_sha256(val: str, label: str) -> str:
    cleaned = val.strip().lower().replace(":", "")
    if not re.fullmatch(r"[0-9a-f]{64}", cleaned):
        raise SystemExit(f"ERROR: invalid {label} SHA-256 hex digest")
    return cleaned


def norm_mac(val: str) -> str:
    cleaned = val.strip().upper().replace("-", ":")
    if not re.fullmatch(r"[0-9A-F]{2}(?::[0-9A-F]{2}){5}", cleaned):
        raise SystemExit(f"ERROR: invalid MAC address: {val!r}")
    return cleaned


class PinnedHTTPSConnection(http.client.HTTPSConnection):
    """Verify leaf TLS certificate SHA-256 fingerprint BEFORE sending any HTTP bytes."""

    def __init__(self, host: str, port: int = 443, *, pinned_sha256: str, **kwargs):
        super().__init__(host, port, **kwargs)
        self.pinned_sha256 = pinned_sha256.lower()

    def connect(self):
        super().connect()
        der = self.sock.getpeercert(binary_form=True)
        if not der:
            self.close()
            raise ssl.SSLError("Peer did not present a TLS certificate")
        actual = hashlib.sha256(der).hexdigest().lower()
        if not hmac.compare_digest(actual, self.pinned_sha256):
            self.close()
            raise ssl.SSLError(
                f"TLS leaf certificate pin mismatch for {self.host}: got {actual}, expected {self.pinned_sha256}"
            )


class NetgearHTTPS:
    def __init__(self, host: str, auth_b64: str, pinned_tls_sha256: str, port: int = 443):
        self.host = host
        self.port = port
        self.auth_b64 = auth_b64
        self.pinned_tls_sha256 = pinned_tls_sha256
        # Self-signed AP cert: disable CA chain verification and enforce exact leaf SHA-256 pin in PinnedHTTPSConnection.connect()
        self.ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        self.ctx.check_hostname = False
        self.ctx.verify_mode = ssl.CERT_NONE
        self.cookies: dict[str, str] = {}

    def _cookie_hdr(self) -> str:
        return "; ".join(f"{k}={v}" for k, v in self.cookies.items())

    def _store_cookies(self, resp) -> None:
        for k, v in resp.getheaders():
            if k.lower() == "set-cookie":
                part = v.split(";", 1)[0]
                if "=" in part:
                    ck, cv = part.split("=", 1)
                    self.cookies[ck.strip()] = cv.strip()

    def req(self, method: str, path: str, body=None, headers=None, auth=True, timeout=30, allow_post_disconnect=False):
        conn = PinnedHTTPSConnection(
            self.host,
            self.port,
            pinned_sha256=self.pinned_tls_sha256,
            context=self.ctx,
            timeout=timeout,
        )
        request_sent = False
        try:
            hdrs = {"User-Agent": "Mozilla/5.0"}
            if auth:
                hdrs["Authorization"] = f"Basic {self.auth_b64}"
            if self.cookies:
                hdrs["Cookie"] = self._cookie_hdr()
            if headers:
                hdrs.update(headers)
            conn.request(method, path, body=body, headers=hdrs)
            request_sent = True
            resp = conn.getresponse()
            self._store_cookies(resp)
            data = resp.read()
            return resp.status, data
        except (
            http.client.RemoteDisconnected,
            ConnectionResetError,
            BrokenPipeError,
            TimeoutError,
            ssl.SSLEOFError,
        ) as exc:
            if allow_post_disconnect and request_sent:
                return None, str(exc).encode("utf-8", "replace")
            raise
        finally:
            conn.close()

    def login_and_takeover(self) -> None:
        self.req("GET", "/", auth=False)
        st, b = self.req("GET", "/start.htm")
        if st != 200:
            raise SystemExit(f"ERROR: /start.htm login failed (HTTP {st})")
        txt = b.decode("utf-8", "replace")
        if "MNU_access_multiLogin2.htm" in txt:
            st2, b2 = self.req("GET", "/MNU_access_multiLogin2.htm")
            if st2 != 200:
                raise SystemExit(f"ERROR: /MNU_access_multiLogin2.htm failed (HTTP {st2})")
            m = re.search(r'action="(multi_login\.cgi[^"]*)"', b2.decode("utf-8", "replace"), re.I)
            act_url = "/" + m.group(1) if m else "/multi_login.cgi"
            st3, _ = self.req(
                "POST",
                act_url,
                body=b"act=yes",
                headers={
                    "Content-Type": "application/x-www-form-urlencoded",
                    "Referer": f"https://{self.host}/MNU_access_multiLogin2.htm",
                },
            )
            if st3 not in (200, 302):
                raise SystemExit(f"ERROR: multi_login takeover failed (HTTP {st3})")



class _MacTableParser(HTMLParser):
    """Extract MAC addresses strictly from labeled 'MAC Address' HTML table rows (ignoring script/style)."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self._skip = 0
        self._in_tr = False
        self._in_cell = False
        self._cells: list[str] = []
        self._buf: list[str] = []
        self.labeled_macs: list[str] = []

    def handle_starttag(self, tag: str, attrs) -> None:
        t = tag.lower()
        if t in ("script", "style"):
            self._skip += 1
        elif self._skip == 0:
            if t == "tr":
                self._in_tr = True
                self._cells = []
            elif self._in_tr and t in ("td", "th"):
                self._in_cell = True
                self._buf = []

    def handle_endtag(self, tag: str) -> None:
        t = tag.lower()
        if t in ("script", "style") and self._skip > 0:
            self._skip -= 1
        elif self._skip == 0:
            if t in ("td", "th") and self._in_cell:
                self._cells.append(" ".join("".join(self._buf).split()))
                self._in_cell = False
                self._buf = []
            elif t == "tr" and self._in_tr:
                self._in_tr = False
                if len(self._cells) >= 2 and "mac address" in self._cells[0].lower():
                    for cell in self._cells[1:]:
                        for m in re.findall(r"[0-9A-Fa-f]{2}(?::[0-9A-Fa-f]{2}){5}", cell):
                            self.labeled_macs.append(m.upper())

    def handle_data(self, data: str) -> None:
        if self._skip == 0 and self._in_cell:
            self._buf.append(data)


def extract_labeled_macs(html_text: str) -> list[str]:
    parser = _MacTableParser()
    parser.feed(html_text)
    parser.close()
    return sorted(set(parser.labeled_macs))


def _is_valid_uptime(val: object) -> bool:
    return type(val) is int and val >= 0


def build_ssh_argv(
    host: str,
    subcmd: str,
    *,
    ssh_port: int = 2222,
    ssh_user: str = "admin",
    identity_file: str | None = None,
    known_hosts: str | None = None,
) -> list[str]:
    argv = [
        "ssh",
        "-p",
        str(ssh_port),
        "-o",
        "BatchMode=yes",
        "-o",
        "ConnectTimeout=5",
        "-o",
        "StrictHostKeyChecking=yes",
        "-o",
        "PasswordAuthentication=no",
        "-o",
        "KbdInteractiveAuthentication=no",
    ]
    if identity_file:
        argv.extend(["-i", identity_file, "-o", "IdentitiesOnly=yes"])
    if known_hosts:
        argv.extend(["-o", f"UserKnownHostsFile={known_hosts}"])
    argv.extend([f"{ssh_user}@{host}", f"/usr/sbin/norvi-ap-ctl {subcmd}"])
    return argv


def ssh_ap_ctl_json(host: str, subcmd: str, *, ssh_port: int = 2222, ssh_user: str = "admin", identity_file: str | None = None, known_hosts: str | None = None, timeout_s: float = 15.0) -> dict:
    """Invoke a single allowlisted norvi-ap-ctl-ssh subcommand (compatible with forced-command SSH keys)."""
    argv = build_ssh_argv(
        host,
        subcmd,
        ssh_port=ssh_port,
        ssh_user=ssh_user,
        identity_file=identity_file,
        known_hosts=known_hosts,
    )
    proc = subprocess.run(argv, capture_output=True, text=True, timeout=max(1.0, float(timeout_s)))
    if proc.returncode != 0:
        raise RuntimeError(f"ssh {subcmd} failed (rc={proc.returncode}): {proc.stderr.strip()}")
    raw = proc.stdout.strip()
    if not raw:
        raise RuntimeError(f"ssh {subcmd} returned empty stdout")
    return json.loads(raw.splitlines()[-1])


def verify_post_reboot_ssh(
    host: str,
    expected_version: str,
    timeout_s: int,
    pre_slot: str | None,
    pre_uptime: int | None,
    pre_t: float | None,
    t_submit: float,
    bootstrap_from_stock: bool,
    *,
    ssh_port: int,
    ssh_user: str,
    identity_file: str | None,
    known_hosts: str | None,
) -> None:
    print(f"[{host}] Waiting for reboot and SSH post-flash verification on port {ssh_port} (timeout {timeout_s}s)...")
    deadline = time.monotonic() + timeout_s
    init_wait = min(20.0, max(0.0, deadline - time.monotonic()))
    if init_wait > 0:
        time.sleep(init_wait)
    last_err = "timed out waiting for SSH"
    valid_slots = ("rootfs1", "rootfs2")
    while time.monotonic() < deadline:
        rem = max(1.0, min(15.0, deadline - time.monotonic()))
        try:
            ver = ssh_ap_ctl_json(host, "version", ssh_port=ssh_port, ssh_user=ssh_user, identity_file=identity_file, known_hosts=known_hosts, timeout_s=rem)
            rem2 = max(1.0, min(15.0, deadline - time.monotonic()))
            hlth = ssh_ap_ctl_json(host, "health", ssh_port=ssh_port, ssh_user=ssh_user, identity_file=identity_file, known_hosts=known_hosts, timeout_s=rem2)
            fw = ver.get("firmware")
            uptime_s = hlth.get("uptime_s")
            slot = hlth.get("active_ubi_slot")
            now = time.monotonic()
            elapsed_since_submit = now - t_submit
            slot_changed = pre_slot in valid_slots and slot in valid_slots and slot != pre_slot
            if not isinstance(ver, dict) or not isinstance(hlth, dict):
                raise RuntimeError("SSH verification expected JSON objects")
            if _is_valid_uptime(pre_uptime) and pre_t is not None:
                expected_no_reboot_uptime = pre_uptime + (now - pre_t)
                uptime_reset = (
                    _is_valid_uptime(uptime_s)
                    and (uptime_s + 10 < expected_no_reboot_uptime)
                    and (uptime_s <= int(elapsed_since_submit) + 5)
                )
            elif bootstrap_from_stock:
                uptime_reset = _is_valid_uptime(uptime_s) and (uptime_s <= int(elapsed_since_submit) + 5)
            else:
                uptime_reset = False

            if not (slot_changed or uptime_reset):
                last_err = (
                    f"reboot/slot transition not yet observed (fw={fw!r} slot={slot!r} "
                    f"pre_slot={pre_slot!r} uptime={uptime_s}s pre_uptime={pre_uptime}s)"
                )
            elif fw != expected_version:
                last_err = f"firmware mismatch after reboot: got {fw!r}, expected {expected_version!r} (slot={slot!r} uptime={uptime_s}s)"
            elif hlth.get("ok") is not True:
                last_err = f"AP booted {fw} (slot={slot} uptime={uptime_s}s) but health.ok=false: {json.dumps(hlth)}"
            else:
                proof = "ubi_slot_transition" if slot_changed else "reboot_uptime_reset"
                print(
                    f"[{host}] POST-FLASH VERIFIED ({proof}): firmware={fw} slot={slot} (was {pre_slot}) "
                    f"uptime={uptime_s}s health_ok=true l3_isolation={hlth.get('l3_isolation_guard')}"
                )
                return
        except Exception as exc:
            last_err = str(exc)
        sleep_s = min(5.0, max(0.0, deadline - time.monotonic()))
        if sleep_s > 0:
            time.sleep(sleep_s)
    raise SystemExit(f"ERROR: [{host}] post-reboot SSH verification failed: {last_err}")


def read_admin_password(args: argparse.Namespace) -> str:
    if args.password_env:
        pw = os.environ.get(args.password_env, "")
        if not pw:
            raise SystemExit(f"ERROR: environment variable {args.password_env} is unset or empty")
        return pw
    if args.password_file:
        with open(args.password_file, encoding="utf-8") as fh:
            pw = fh.read().rstrip("\r\n")
        if not pw:
            raise SystemExit(f"ERROR: password file is empty: {args.password_file}")
        return pw
    if args.keychain_service:
        pw = subprocess.check_output(
            ["security", "find-generic-password", "-s", args.keychain_service, "-a", args.username, "-w"],
            text=True,
        ).rstrip("\r\n")
        if not pw:
            raise SystemExit(f"ERROR: empty password returned by macOS Keychain service {args.keychain_service}")
        return pw
    pw = getpass.getpass(f"RS700S web UI password for {args.username}@{args.host}: ")
    if not pw:
        raise SystemExit("ERROR: password cannot be empty")
    return pw


def parse_args() -> argparse.Namespace:
    p = argparse.ArgumentParser(description="TLS-pinned, MAC- and SHA-256-guarded RS700S firmware flasher.")
    p.add_argument("--host", required=True, help="Target RS700S IP address or hostname")
    p.add_argument("--expected-mac", required=True, help="Expected AP MAC address from /ADVANCED_home2.htm")
    p.add_argument("--tls-sha256", required=True, help="Pinned HTTPS leaf certificate SHA-256 hex digest")
    p.add_argument("--chk", required=True, help="Path to built RS700-V*.chk firmware image")
    p.add_argument("--sha256", required=True, help="Expected 64-hex SHA-256 of the .chk image")
    p.add_argument("--expected-version", default=None, help="Expected /etc/norvi/release version after reboot (required unless --skip-ssh-verify)")
    p.add_argument("--username", default="admin", help="Router web UI username (default: admin)")
    pw_group = p.add_mutually_exclusive_group()
    pw_group.add_argument("--password-env", default=None, help="Environment variable holding router web UI password")
    pw_group.add_argument("--password-file", default=None, help="Path to 0600 file holding router web UI password")
    pw_group.add_argument("--keychain-service", default=None, help="macOS Keychain generic-password service name")
    p.add_argument("--https-port", type=int, default=443, help="Router HTTPS port (default: 443)")
    p.add_argument("--ssh-port", type=int, default=2222, help="Post-flash SSH port (default: 2222)")
    p.add_argument("--ssh-user", default="admin", help="Post-flash SSH user (default: admin)")
    p.add_argument("--ssh-identity", default=None, help="Optional SSH identity file for post-flash verification")
    p.add_argument("--ssh-known-hosts", default=None, help="Optional pinned known_hosts file for strict SSH host-key verification")
    p.add_argument("--bootstrap-from-stock", action="store_true", help="Allow missing pre-flash SSH baseline (initial stock->custom flash only)")
    p.add_argument("--skip-ssh-verify", action="store_true", help="Skip post-reboot SSH version+health verification")
    p.add_argument("--ssh-timeout", type=int, default=240, help="Post-reboot SSH verification timeout in seconds")
    return p.parse_args()


def main() -> None:
    args = parse_args()
    if not (1 <= args.https_port <= 65535) or not (1 <= args.ssh_port <= 65535):
        raise SystemExit("ERROR: HTTPS and SSH ports must be between 1 and 65535")
    if args.ssh_timeout < 1:
        raise SystemExit("ERROR: --ssh-timeout must be >= 1")
    if not args.skip_ssh_verify and not args.expected_version:
        raise SystemExit("ERROR: --expected-version is required unless --skip-ssh-verify is passed")

    host = args.host.strip()
    expected_mac = norm_mac(args.expected_mac)
    pinned_tls = norm_sha256(args.tls_sha256, "TLS leaf certificate")
    expected_chk_sha = norm_sha256(args.sha256, "firmware .chk")

    if not os.path.isfile(args.chk):
        raise SystemExit(f"ERROR: firmware image not found: {args.chk}")

    # Read firmware image ONCE into memory, verify SHA-256 on that exact buffer, and upload that exact buffer (no TOCTOU)
    with open(args.chk, "rb") as f:
        chk_bytes = f.read()
    actual_sha = hashlib.sha256(chk_bytes).hexdigest()
    if not hmac.compare_digest(actual_sha, expected_chk_sha):
        raise SystemExit(f"ERROR: .chk SHA-256 mismatch: got {actual_sha}, expected {expected_chk_sha}")
    print(f"[{host}] .chk SHA-256 OK ({len(chk_bytes)} B): {actual_sha}")

    pre_slot = None
    pre_uptime = None
    pre_t = None
    if not args.skip_ssh_verify:
        try:
            pre_h = ssh_ap_ctl_json(host, "health", ssh_port=args.ssh_port, ssh_user=args.ssh_user, identity_file=args.ssh_identity, known_hosts=args.ssh_known_hosts)
            pre_t = time.monotonic()
            pre_slot = pre_h.get("active_ubi_slot")
            pre_uptime = pre_h.get("uptime_s")
            if pre_slot not in ("rootfs1", "rootfs2") and not _is_valid_uptime(pre_uptime):
                raise RuntimeError(f"incomplete pre-flash health payload: {pre_h}")
            print(f"[{host}] Pre-flash SSH state: firmware={pre_h.get('firmware')} slot={pre_slot} uptime={pre_uptime}s")
        except Exception as exc:
            if not args.bootstrap_from_stock:
                raise SystemExit(
                    f"ERROR: [{host}] pre-flash SSH baseline failed ({exc}); pass --bootstrap-from-stock only for initial stock->custom flash"
                )
            print(f"[{host}] --bootstrap-from-stock: pre-flash SSH absent ({exc})")

    pw = read_admin_password(args)
    auth_b64 = base64.b64encode(f"{args.username}:{pw}".encode()).decode()
    del pw

    ng = NetgearHTTPS(host, auth_b64, pinned_tls, port=args.https_port)
    ng.login_and_takeover()
    print(f"[{host}] TLS leaf cert pin OK: {pinned_tls[:16]}...")

    st, rst_b = ng.req("GET", "/ADVANCED_home2.htm")
    if st != 200:
        raise SystemExit(f"ERROR: /ADVANCED_home2.htm returned HTTP {st}")
    macs = extract_labeled_macs(rst_b.decode("utf-8", "replace"))
    if not macs:
        raise SystemExit(f"ERROR: no labeled MAC Address rows found in /ADVANCED_home2.htm on {host}")
    if expected_mac not in macs:
        raise SystemExit(f"ERROR: MAC guard failed on {host}: expected {expected_mac}, saw labeled MACs {macs}")
    print(f"[{host}] MAC guard OK: {expected_mac}")

    st, upg_b = ng.req("GET", "/UPG_upgrade.htm")
    if st != 200:
        raise SystemExit(f"ERROR: /UPG_upgrade.htm returned HTTP {st}")
    m = re.search(r'action="(upgrade_check\.cgi[^"]*)"', upg_b.decode("utf-8", "replace"), re.I)
    if not m:
        raise SystemExit(f"ERROR: upgrade_check.cgi form action not found (HTTP {st})")
    upload_path = "/" + m.group(1)

    boundary = "----NorviRS700SBoundary7a6b5c4d"
    parts = []
    for k, v in [("buttonHit", "Upload"), ("buttonValue", "Upload"), ("IS_check_upgrade", "0"), ("ver_check_enable", "1")]:
        parts.append(f'--{boundary}\r\nContent-Disposition: form-data; name="{k}"\r\n\r\n{v}\r\n'.encode())
    parts.append(
        f'--{boundary}\r\n'
        f'Content-Disposition: form-data; name="mtenFWUpload"; filename="RS700-V1.0.11.8_2.0.112.chk"\r\n'
        f'Content-Type: application/octet-stream\r\n\r\n'.encode()
    )
    parts.append(chk_bytes)
    parts.append(
        f'\r\n--{boundary}\r\nContent-Disposition: form-data; name="upfile"\r\n\r\nRS700-V1.0.11.8_2.0.112.chk\r\n'.encode()
    )
    parts.append(f'--{boundary}\r\nContent-Disposition: form-data; name="Upgrade"\r\n\r\nUpload\r\n'.encode())
    parts.append(f'--{boundary}--\r\n'.encode())
    body = b"".join(parts)
    del parts, chk_bytes

    t0 = time.time()
    st_up, resp_up_b = ng.req(
        "POST",
        upload_path,
        body=body,
        headers={
            "Content-Type": f"multipart/form-data; boundary={boundary}",
            "Referer": f"https://{host}/UPG_upgrade.htm",
        },
        timeout=180,
    )
    del body
    if st_up != 200:
        raise SystemExit(f"ERROR: upgrade_check.cgi returned HTTP {st_up}")
    resp_up = resp_up_b.decode("utf-8", "replace")
    m2 = re.search(r'action="(upgrade\.cgi[^"]*)"', resp_up, re.I)
    if not m2:
        raise SystemExit(f"ERROR: upgrade_check.cgi rejected image (HTTP {st_up})")
    confirm_path = "/" + m2.group(1)
    m_down = re.search(r'name="check_downgrade"\s+value="([^"]*)"', resp_up, re.I)
    check_down = m_down.group(1) if m_down else ""
    print(f"[{host}] upgrade_check.cgi ACCEPTED in {time.time() - t0:.1f}s -> confirming Yes")

    form_data = urllib.parse.urlencode(
        {
            "buttonHit": "Yes",
            "buttonValue": "Yes",
            "check_downgrade": check_down,
            "Yes": "Yes",
        }
    ).encode()
    t_submit = time.monotonic()
    st_cf, cf_msg = ng.req(
        "POST",
        confirm_path,
        body=form_data,
        headers={
            "Content-Type": "application/x-www-form-urlencoded",
            "Referer": f"https://{host}/UPG_fw_check.htm",
        },
        timeout=180,
        allow_post_disconnect=True,
    )
    if st_cf is None:
        print(f"[{host}] upgrade.cgi disconnected after POST ({cf_msg.decode('utf-8', 'replace')}) -> FLASH_SUBMITTED_OK")
    elif st_cf in (200, 302):
        print(f"[{host}] upgrade.cgi HTTP {st_cf} -> FLASH_SUBMITTED_OK")
    else:
        raise SystemExit(f"ERROR: upgrade.cgi rejected confirmation (HTTP {st_cf})")

    if not args.skip_ssh_verify:
        verify_post_reboot_ssh(
            host,
            args.expected_version,
            args.ssh_timeout,
            pre_slot,
            pre_uptime,
            pre_t,
            t_submit,
            args.bootstrap_from_stock,
            ssh_port=args.ssh_port,
            ssh_user=args.ssh_user,
            identity_file=args.ssh_identity,
            known_hosts=args.ssh_known_hosts,
        )


if __name__ == "__main__":
    main()
