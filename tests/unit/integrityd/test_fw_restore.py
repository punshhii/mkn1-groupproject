"""Юнит-тесты для утилиты восстановления ПС-6 integrityd/bin/fw-restore."""

import importlib.machinery
import importlib.util
import json
import os
import tempfile
import unittest

_FW_RESTORE_PATH = os.path.abspath(
    os.path.join(os.path.dirname(__file__), "..", "..", "..", "integrityd", "bin", "fw-restore")
)


def _load_fw_restore():
    loader = importlib.machinery.SourceFileLoader("fw_restore_bin", _FW_RESTORE_PATH)
    spec = importlib.util.spec_from_loader("fw_restore_bin", loader)
    mod = importlib.util.module_from_spec(spec)
    loader.exec_module(mod)
    return mod


fw_restore = _load_fw_restore()


class TestFwRestoreAllowedTargets(unittest.TestCase):
    def test_valid_targets_accepted(self):
        self.assertTrue(fw_restore.is_allowed_target("/etc/fw/config.json"))
        self.assertTrue(fw_restore.is_allowed_target("/etc/fw/policy.json"))
        self.assertTrue(fw_restore.is_allowed_target("/usr/lib/fw/bin/fw-filter"))
        self.assertTrue(fw_restore.is_allowed_target("/etc/systemd/system/fw-filter.service"))
        self.assertTrue(fw_restore.is_allowed_target("/etc/sudoers.d/fw"))
        self.assertTrue(fw_restore.is_allowed_target("/etc/ssh/sshd_config.d/fw-cli.conf"))
        self.assertTrue(fw_restore.is_allowed_target("/usr/share/fw/web/src/server.php"))
        self.assertTrue(fw_restore.is_allowed_target("/etc/nginx/sites-available/fw-web.conf"))

    def test_rejects_hmac_key_traversal_and_unrelated_paths(self):
        self.assertFalse(fw_restore.is_allowed_target("/etc/fw/hmac.key"))
        self.assertFalse(fw_restore.is_allowed_target("/etc/fw/../passwd"))
        self.assertFalse(fw_restore.is_allowed_target("etc/fw/config.json"))
        self.assertFalse(fw_restore.is_allowed_target("/etc/passwd"))
        self.assertFalse(fw_restore.is_allowed_target("/var/lib/fw/events.db"))
        self.assertFalse(fw_restore.is_allowed_target("/etc/fw/config.json\x00.bak"))


class TestFwRestoreExecution(unittest.TestCase):
    def test_restores_file_atomically_preserving_mode(self):
        with tempfile.TemporaryDirectory() as tmp:
            backup_dir = os.path.join(tmp, "backup")
            target = "/etc/fw/policy.json"
            src = os.path.join(backup_dir, "etc/fw/policy.json")
            dst = os.path.join(tmp, "root/etc/fw/policy.json")
            os.makedirs(os.path.dirname(src), exist_ok=True)
            os.makedirs(os.path.dirname(dst), exist_ok=True)
            with open(src, "w", encoding="utf-8") as f:
                f.write('{"version": 1, "rules": []}\n')
            with open(dst, "w", encoding="utf-8") as f:
                f.write("CORRUPTED\n")
            os.chmod(dst, 0o640)

            rc = fw_restore.main(["--backup-dir", backup_dir, "--root", os.path.join(tmp, "root"), target])
            self.assertEqual(rc, 0)
            with open(dst, encoding="utf-8") as f:
                self.assertEqual(f.read(), '{"version": 1, "rules": []}\n')
            self.assertEqual(os.stat(dst).st_mode & 0o777, 0o640)

    def test_reads_backup_dir_from_config(self):
        with tempfile.TemporaryDirectory() as tmp:
            backup_dir = os.path.join(tmp, "custom-backup")
            cfg_path = os.path.join(tmp, "config.json")
            with open(cfg_path, "w", encoding="utf-8") as f:
                json.dump({"integrityd": {"backup_dir": backup_dir}}, f)

            target = "/etc/fw/config.json"
            src = os.path.join(backup_dir, "etc/fw/config.json")
            dst = os.path.join(tmp, "root/etc/fw/config.json")
            os.makedirs(os.path.dirname(src), exist_ok=True)
            with open(src, "w", encoding="utf-8") as f:
                f.write('{"ok": true}\n')

            rc = fw_restore.main(["--config", cfg_path, "--root", os.path.join(tmp, "root"), target])
            self.assertEqual(rc, 0)
            with open(dst, encoding="utf-8") as f:
                self.assertEqual(f.read(), '{"ok": true}\n')

    def test_rejects_symlink_destination(self):
        with tempfile.TemporaryDirectory() as tmp:
            backup_dir = os.path.join(tmp, "backup")
            root = os.path.join(tmp, "root")
            target = "/etc/fw/policy.json"
            src = os.path.join(backup_dir, "etc/fw/policy.json")
            dst = os.path.join(root, "etc/fw/policy.json")
            outside = os.path.join(tmp, "outside.txt")
            os.makedirs(os.path.dirname(src), exist_ok=True)
            os.makedirs(os.path.dirname(dst), exist_ok=True)
            with open(src, "w", encoding="utf-8") as f:
                f.write("good")
            with open(outside, "w", encoding="utf-8") as f:
                f.write("victim")
            os.symlink(outside, dst)

            rc = fw_restore.main(["--backup-dir", backup_dir, "--root", root, target])
            self.assertEqual(rc, 1)
            with open(outside, encoding="utf-8") as f:
                self.assertEqual(f.read(), "victim")

    def test_fails_when_backup_missing(self):
        with tempfile.TemporaryDirectory() as tmp:
            rc = fw_restore.main(["--backup-dir", tmp, "--root", tmp, "/etc/fw/policy.json"])
            self.assertEqual(rc, 1)


if __name__ == "__main__":
    unittest.main()
