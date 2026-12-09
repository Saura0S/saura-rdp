"""Automated test suite for BionicRemote Suite."""

from __future__ import annotations

import hashlib
import hmac
import os
import socket
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from bionic_remote.audit import AuditLogger
from bionic_remote.config import (
    validate_app_username,
    validate_port,
    validate_private_cidr,
    validate_private_target,
    validate_rdp_username,
)
from bionic_remote.rdp_manager import RDPManager, build_rdesktop_command
from bionic_remote.samba_bridge import build_remote_access_command
from bionic_remote.scanner import (
    DiscoveredDevice,
    NmapOutputParser,
    build_scan_command,
    parse_arp_scan_line,
    parse_fping_line,
)
from bionic_remote.security import (
    HAS_CRYPTOGRAPHY,
    CryptoDependencyError,
    OpenSSLEncryptThenMACBackend,
    SecurityError,
    VaultCrypto,
    hash_password,
    validate_password_strength,
    verify_password,
)
from bionic_remote.storage import AuthenticationError, AuthorizationError, VaultStorage


class _TestHMACAEADBackend:
    """Deterministic authenticated test cipher when cryptography/openssl are absent in CI."""

    backend_name = "Test-AEAD"

    def encrypt(self, key: bytes, plaintext: bytes, aad: bytes) -> tuple[bytes, bytes]:
        nonce = os.urandom(12)
        stream = self._keystream(key, nonce, len(plaintext))
        ct = bytes(a ^ b for a, b in zip(plaintext, stream))
        tag = hmac.new(key, nonce + aad + ct, hashlib.sha256).digest()
        return nonce, ct + tag

    def decrypt(self, key: bytes, nonce: bytes, ciphertext: bytes, aad: bytes) -> bytes:
        ct, tag = ciphertext[:-32], ciphertext[-32:]
        expected = hmac.new(key, nonce + aad + ct, hashlib.sha256).digest()
        if not hmac.compare_digest(tag, expected):
            raise SecurityError("Tag mismatch")
        stream = self._keystream(key, nonce, len(ct))
        return bytes(a ^ b for a, b in zip(ct, stream))

    @staticmethod
    def _keystream(key: bytes, nonce: bytes, length: int) -> bytes:
        out = bytearray()
        counter = 0
        while len(out) < length:
            block = hmac.new(key, nonce + counter.to_bytes(4, "big"), hashlib.sha256).digest()
            out.extend(block)
            counter += 1
        return bytes(out[:length])


class ConfigValidationTests(unittest.TestCase):
    def test_private_cidr_allows_rfc1918_and_blocks_public_or_huge(self) -> None:
        self.assertEqual(str(validate_private_cidr("192.168.1.42/24")), "192.168.1.0/24")
        self.assertEqual(str(validate_private_cidr("10.0.5.0/24")), "10.0.5.0/24")
        self.assertEqual(str(validate_private_cidr("172.16.10.0/24")), "172.16.10.0/24")

        for bad in ("8.8.8.0/24", "1.1.1.0/24", "0.0.0.0/0", "10.0.0.0/8", "224.0.0.0/24"):
            with self.assertRaises(ValueError, msg=f"Should reject {bad}"):
                validate_private_cidr(bad)

    def test_private_target_blocks_public_and_injection(self) -> None:
        self.assertEqual(validate_private_target("192.168.1.25"), "192.168.1.25")
        self.assertEqual(validate_private_target("kali-lab.local"), "kali-lab.local")
        for bad in ("8.8.8.8", "0.0.0.0", "192.168.1.1; rm -rf /", "$(whoami)", ""):
            with self.assertRaises(ValueError):
                validate_private_target(bad)

        # Public DNS resolution must be blocked when resolve_hostname=True
        with mock.patch(
            "socket.getaddrinfo",
            return_value=[(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 0))],
        ):
            with self.assertRaises(ValueError):
                validate_private_target("example.com", resolve_hostname=True)

        # Private DNS resolution succeeds and pins to resolved private IPv4
        with mock.patch(
            "socket.getaddrinfo",
            return_value=[(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("192.168.56.20", 0))],
        ):
            self.assertEqual(
                validate_private_target("winlab.local", resolve_hostname=True),
                "192.168.56.20",
            )

    def test_identifiers_and_ports(self) -> None:
        self.assertEqual(validate_app_username("student_01"), "student_01")
        self.assertEqual(validate_rdp_username(r"LAB\student"), r"LAB\student")
        self.assertEqual(validate_port(3389), 3389)
        with self.assertRaises(ValueError):
            validate_app_username("1bad")
        with self.assertRaises(ValueError):
            validate_rdp_username("admin;id")
        with self.assertRaises(ValueError):
            validate_port(70000)


class SecurityAndVaultTests(unittest.TestCase):
    def test_password_policy_and_scrypt_hashing(self) -> None:
        ok, _ = validate_password_strength("short", "alice")
        self.assertFalse(ok)
        ok, _ = validate_password_strength("AlicePass!2026", "alice")
        self.assertFalse(ok)  # contains username
        ok, _ = validate_password_strength("CyberLab!2026", "alice")
        self.assertTrue(ok)

        hashed = hash_password("CyberLab!2026")
        self.assertTrue(verify_password("CyberLab!2026", hashed))
        self.assertFalse(verify_password("WrongPass!2026", hashed))

    def test_envelope_encryption_roundtrip_and_tamper_detection(self) -> None:
        crypto = VaultCrypto(backend=_TestHMACAEADBackend())
        vmk = crypto.generate_master_key()
        wrapped = crypto.wrap_master_key(vmk, "Master!Pass2026", "admin")
        unwrapped = crypto.unwrap_master_key(wrapped, "Master!Pass2026", "admin")
        self.assertEqual(vmk, unwrapped)

        with self.assertRaises(SecurityError):
            crypto.unwrap_master_key(wrapped, "Wrong!Pass2026", "admin")

        blob = crypto.encrypt_secret(vmk, "RdpSecret!99", "rdp:192.168.1.50:3389:lab")
        self.assertEqual(
            crypto.decrypt_secret(vmk, blob, "rdp:192.168.1.50:3389:lab"),
            "RdpSecret!99",
        )
        with self.assertRaises(SecurityError):
            crypto.decrypt_secret(vmk, blob, "rdp:192.168.1.51:3389:lab")

    @unittest.skipUnless(HAS_CRYPTOGRAPHY, "python3-cryptography not installed on host")
    def test_real_aesgcm_backend_if_installed(self) -> None:
        crypto = VaultCrypto()
        vmk = crypto.generate_master_key()
        blob = crypto.encrypt_secret(vmk, "RealAESGCM!2026", "ctx")
        self.assertEqual(crypto.decrypt_secret(vmk, blob, "ctx"), "RealAESGCM!2026")

    def test_missing_crypto_raises_clear_error_when_absent(self) -> None:
        if HAS_CRYPTOGRAPHY:
            self.skipTest("cryptography is installed")
        with mock.patch("shutil.which", return_value=None):
            with self.assertRaises(CryptoDependencyError):
                VaultCrypto()

    def test_openssl_fallback_never_passes_key_in_cli_args(self) -> None:
        backend = OpenSSLEncryptThenMACBackend("/usr/bin/openssl")
        fake_proc = mock.MagicMock()
        fake_proc.returncode = 0
        fake_proc.stdout = b"Salted__ciphertext"
        with mock.patch("subprocess.run", return_value=fake_proc) as run_mock:
            if os.name == "posix":
                backend.encrypt(b"K" * 32, b"secret", b"aad")
                cmd = run_mock.call_args.args[0]
                self.assertNotIn("-K", cmd)
                self.assertTrue(any(str(arg).startswith("fd:") for arg in cmd))
            else:
                backend.encrypt(b"K" * 32, b"secret", b"aad")
                cmd = run_mock.call_args.args[0]
                self.assertNotIn("-K", cmd)
                self.assertIn("env:BIONIC_OSSL_PASS", cmd)


class StorageRBACAndACLTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp_dir = Path(self._tmp.name)
        self.audit = AuditLogger(self.tmp_dir / "audit.log")
        self.storage = VaultStorage(
            db_path=self.tmp_dir / "vault.db",
            audit=self.audit,
            crypto=VaultCrypto(backend=_TestHMACAEADBackend()),
        )

    def tearDown(self) -> None:
        self.storage.close()
        self._tmp.cleanup()

    def test_bootstrap_rbac_acl_and_lockout(self) -> None:
        admin, admin_vmk = self.storage.bootstrap_admin("admin", "Sup3rVault!2026")
        self.assertEqual(admin.role, "admin")

        # Duplicate bootstrap rejected
        with self.assertRaises(AuthorizationError):
            self.storage.bootstrap_admin("admin2", "Sup3rVault!2026")

        # Create operator and encrypted RDP profile
        op = self.storage.create_user(admin, admin_vmk, "student", "LabPass!9876", role="operator")
        self.assertEqual(op.role, "operator")

        profile = self.storage.save_rdp_profile(
            admin,
            admin_vmk,
            name="WinLabVM",
            host="192.168.56.101",
            port=3389,
            rdp_username="labuser",
            rdp_password="TargetRdp!2026",
        )

        # Operator login succeeds & unwraps VMK
        op_user, op_vmk = self.storage.authenticate("student", "LabPass!9876")
        self.assertFalse(self.storage.can_access_host(op_user, "192.168.56.101"))

        # Operator cannot create users or read ungranted profile secret
        with self.assertRaises(AuthorizationError):
            self.storage.create_user(op_user, op_vmk, "other", "OtherLab!2026", role="operator")
        with self.assertRaises(AuthorizationError):
            self.storage.get_profile_with_secret(op_user, op_vmk, profile.id)

        # Grant ACL -> Operator can now unlock profile secret
        self.storage.grant_device_access(admin, "student", "192.168.56.101")
        self.assertTrue(self.storage.can_access_host(op_user, "192.168.56.101"))
        loaded_prof, secret = self.storage.get_profile_with_secret(op_user, op_vmk, profile.id)
        self.assertEqual(loaded_prof.host, "192.168.56.101")
        self.assertEqual(secret, "TargetRdp!2026")

        # Admin resets operator password -> wrapped VMK stays valid
        self.storage.reset_user_password(admin, admin_vmk, "student", "FreshLab!4321")
        _, new_op_vmk = self.storage.authenticate("student", "FreshLab!4321")
        _, secret2 = self.storage.get_profile_with_secret(op_user, new_op_vmk, profile.id)
        self.assertEqual(secret2, "TargetRdp!2026")

        # Lockout after 5 failed attempts
        for _ in range(4):
            with self.assertRaises(AuthenticationError):
                self.storage.authenticate("student", "Wrong!Pass123")
        with self.assertRaises(AuthenticationError) as ctx:
            self.storage.authenticate("student", "Wrong!Pass123")
        self.assertIn("locked", str(ctx.exception).lower())

    def test_audit_redaction(self) -> None:
        self.audit.log(
            actor="admin",
            action="TEST_EVENT",
            target="192.168.1.10",
            outcome="OK",
            details={"rdp_password": "ShouldNeverAppear", "engine": "nmap"},
        )
        events = self.audit.read_recent(limit=10)
        self.assertEqual(events[0].details["rdp_password"], "[REDACTED]")
        self.assertEqual(events[0].details["engine"], "nmap")

    def test_recovers_from_orphaned_wal_and_empty_db(self) -> None:
        db_file = self.tmp_dir / "orphan_test.db"
        db_file.write_bytes(b"")
        Path(f"{db_file}-wal").write_bytes(b"stale-wal-garbage")
        Path(f"{db_file}-shm").write_bytes(b"stale-shm-garbage")
        recovered = VaultStorage(
            db_path=db_file,
            audit=self.audit,
            crypto=VaultCrypto(backend=_TestHMACAEADBackend()),
        )
        try:
            self.assertFalse(recovered.has_any_users())
            self.assertFalse(Path(f"{db_file}-wal").exists())
            self.assertFalse(Path(f"{db_file}-shm").exists())
        finally:
            recovered.close()


class ScannerAndRDPTests(unittest.TestCase):
    def test_nmap_parser_streaming(self) -> None:
        sample_lines = [
            "Starting Nmap 7.94 ( https://nmap.org ) at 2026-12-10 01:00 UTC",
            "Nmap scan report for router.local (192.168.1.1)",
            "Host is up (0.0021s latency).",
            "MAC Address: AA:BB:CC:DD:EE:FF (TestRouter Corp)",
            "Nmap scan report for 192.168.1.50",
            "Host is up (0.015s latency).",
            "Nmap done: 256 IP addresses (2 hosts up) scanned in 2.10 seconds",
        ]
        parser = NmapOutputParser()
        found = []
        for line in sample_lines:
            dev = parser.feed_line(line)
            if dev:
                found.append(dev)
        tail = parser.flush()
        if tail:
            found.append(tail)

        self.assertEqual(len(found), 2)
        self.assertEqual(found[0].ip, "192.168.1.1")
        self.assertEqual(found[0].hostname, "router.local")
        self.assertEqual(found[0].mac, "AA:BB:CC:DD:EE:FF")
        self.assertEqual(found[0].vendor, "TestRouter Corp")
        self.assertEqual(found[1].ip, "192.168.1.50")
        self.assertEqual(found[1].latency, "0.015s")

    def test_arp_scan_and_fping_parsers(self) -> None:
        arp_dev = parse_arp_scan_line("192.168.1.104\td4:ba:ba:af:ff:f1\tRaspberry Pi Trading Ltd")
        self.assertIsNotNone(arp_dev)
        assert arp_dev is not None
        self.assertEqual(arp_dev.ip, "192.168.1.104")
        self.assertEqual(arp_dev.mac, "D4:BA:BA:AF:FF:F1")
        self.assertIn("Raspberry", arp_dev.vendor)

        self.assertIsNone(parse_arp_scan_line("8.8.8.8\taa:bb:cc:dd:ee:ff\tPublic"))

        fp_dev = parse_fping_line("10.0.0.14")
        self.assertIsNotNone(fp_dev)
        assert fp_dev is not None
        self.assertEqual(fp_dev.ip, "10.0.0.14")
        self.assertIsNone(parse_fping_line("8.8.8.8"))

    def test_build_scan_command_and_rdesktop_safety(self) -> None:
        with mock.patch("shutil.which", side_effect=lambda name: None if name == "stdbuf" else f"/usr/bin/{name}"):
            cmd_nmap = build_scan_command("nmap", "192.168.1.0/24")
            self.assertEqual(cmd_nmap[0], "/usr/bin/nmap")
            self.assertIn("-sn", cmd_nmap)

            cmd_arp = build_scan_command("arp-scan", "192.168.1.0/24", interface="eth0")
            self.assertEqual(cmd_arp, ["/usr/bin/arp-scan", "--interface", "eth0", "192.168.1.0/24"])

            cmd_fping = build_scan_command("fping", "10.10.0.0/24")
            self.assertEqual(cmd_fping, ["/usr/bin/fping", "-a", "-q", "-g", "10.10.0.0/24"])

            with self.assertRaises(ValueError):
                build_scan_command("nmap", "8.8.8.0/24")

            rdp_cmd = build_rdesktop_command(
                host="192.168.1.50",
                port=3389,
                rdp_username="student",
                use_stdin_password=True,
                resolution="1280x800",
                color_depth=24,
            )
            self.assertIn("-p", rdp_cmd)
            self.assertEqual(rdp_cmd[rdp_cmd.index("-p") + 1], "-")
            self.assertNotIn("-e", rdp_cmd)
            self.assertNotIn("-E", rdp_cmd)

    def test_rdp_manager_enforces_acl_and_passes_secret_via_stdin(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            storage = VaultStorage(
                db_path=tmp_dir / "vault.db",
                audit=AuditLogger(tmp_dir / "audit.log"),
                crypto=VaultCrypto(backend=_TestHMACAEADBackend()),
            )
            try:
                admin, vmk = storage.bootstrap_admin("admin", "Sup3rVault!2026")
                op = storage.create_user(admin, vmk, "operator1", "OpsSec!54321", role="operator")
                mgr = RDPManager(storage)

                # Denied without ACL
                with self.assertRaises(AuthorizationError):
                    mgr.connect(actor=op, host="192.168.56.20", rdp_username="winuser", password="Secret!12345")

                storage.grant_device_access(admin, "operator1", "192.168.56.20")

                fake_stdin = mock.MagicMock()
                fake_proc = mock.MagicMock()
                fake_proc.pid = 4242
                fake_proc.stdin = fake_stdin
                fake_proc.stdout.read.return_value = ""
                fake_proc.wait.return_value = 0

                with (
                    mock.patch("shutil.which", return_value="/usr/bin/rdesktop"),
                    mock.patch("subprocess.Popen", return_value=fake_proc) as popen_mock,
                ):
                    sess = mgr.connect(
                        actor=op,
                        host="192.168.56.20",
                        rdp_username="winuser",
                        password="Secret!12345",
                    )
                    self.assertEqual(sess.pid, 4242)
                    called_cmd = popen_mock.call_args.args[0]
                    self.assertNotIn("Secret!12345", " ".join(called_cmd))
                    fake_stdin.write.assert_called_once_with("Secret!12345\n")
                    fake_stdin.close.assert_called_once()
            finally:
                storage.close()


class SambaBridgeAndScriptTests(unittest.TestCase):
    def test_build_remote_access_command_and_script_integrity(self) -> None:
        cmd = build_remote_access_command(
            share_dir="/srv/samba/BionicShare",
            samba_user="bionicuser",
            allow_cidr="192.168.1.0/24",
            dry_run=True,
        )
        self.assertIn("--dry-run", cmd)
        self.assertIn("192.168.1.0/24", cmd)

        with self.assertRaises(ValueError):
            build_remote_access_command(allow_cidr="8.8.8.0/24")

        script_path = Path(__file__).resolve().parent.parent / "remote_access.sh"
        raw = script_path.read_bytes()
        self.assertNotIn(b"\r\n", raw, "remote_access.sh must use LF line endings, not CRLF")
        text = raw.decode("utf-8")
        for expected in (
            'SHARE_NAME="BionicShare"',
            "smb encrypt = required",
            "server min protocol = SMB3",
            "map to guest = Never",
            "usershare allow guests = no",
            "ntlm auth = ntlmv2-only",
            "testparm -s",
            "smbpasswd -s -a",
        ):
            self.assertIn(expected, text)


class GuiSmokeTests(unittest.TestCase):
    def test_gui_initializes_all_tabs_and_updates_device_row(self) -> None:
        import tkinter as tk
        from bionic_remote.gui import BionicRemoteApp

        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            storage = VaultStorage(
                db_path=tmp_dir / "vault.db",
                audit=AuditLogger(tmp_dir / "audit.log"),
                crypto=VaultCrypto(backend=_TestHMACAEADBackend()),
            )
            admin, vmk = storage.bootstrap_admin("admin", "Sup3rVault!2026")

            try:
                root = tk.Tk()
            except tk.TclError as exc:
                storage.close()
                self.skipTest(f"Tk display unavailable: {exc}")

            root.withdraw()
            with (
                mock.patch("bionic_remote.gui.VaultStorage", return_value=storage),
                mock.patch.object(BionicRemoteApp, "_authenticate", autospec=True) as auth_mock,
            ):
                def _fake_auth(app_self: BionicRemoteApp, *, lock_mode: bool) -> bool:
                    app_self.current_user = admin
                    app_self._vmk = vmk
                    return True

                auth_mock.side_effect = _fake_auth
                app = BionicRemoteApp(root)
                root.withdraw()
                app._upsert_device_row(
                    DiscoveredDevice(
                        ip="192.168.1.44",
                        hostname="lab-win10.local",
                        mac="00:11:22:33:44:55",
                        vendor="TestLab",
                        latency="0.004s",
                        services="RDP:3389",
                        source="nmap",
                    )
                )
                root.update_idletasks()
                self.assertTrue(app.device_tree.exists("192.168.1.44"))
                app._cleanup_and_exit()


if __name__ == "__main__":
    unittest.main()
