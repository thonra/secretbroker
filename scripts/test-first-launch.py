#!/usr/bin/env python3
"""Launch a release-shaped debug App with an isolated synthetic vault."""

import fcntl
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import threading
import time
import unittest


ROOT = Path(__file__).resolve().parents[1]
TOOLS = {
    "secretbroker": "com.secretbroker.cli",
    "secretbrokerd": "com.secretbroker.daemon",
    "secretbroker-mcp": "com.secretbroker.mcp",
}


class FirstLaunchTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        temp = tempfile.TemporaryDirectory(prefix="sb-package.", dir="/private/tmp")
        cls.addClassCleanup(temp.cleanup)
        root = Path(temp.name)
        products = root / "products"
        products.mkdir()
        subprocess.run(["swift", "build"], cwd=ROOT, check=True)
        build = Path(subprocess.check_output(["swift", "build", "--show-bin-path"], cwd=ROOT, text=True).strip())
        for binary in ["SecretBrokerApp", *TOOLS]:
            shutil.copy2(build / binary, products / binary)
        cls.old_tool_fixture = build / "secretbroker-check"
        cls.bundle = root / "SecretBroker.app"
        subprocess.run([ROOT / "package-app.sh", "-", "0.1.4", products, cls.bundle], check=True)

    def setUp(self):
        temp = tempfile.TemporaryDirectory(prefix="sb-install.", dir="/private/tmp")
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.support = self.root / "Library" / "Application Support" / "SecretBroker"
        self.bin = self.support / "bin"
        self.app = self.root / "Applications" / "SecretBroker.app"
        self.app.parent.mkdir()
        subprocess.run(["ditto", self.bundle, self.app], check=True)
        # Agent setup reads user-level agent configuration, so never use the real home.
        self.home = self.root / "home"
        self.home.mkdir()
        self.agent_config = self.home / ".claude.json"
        self.agent_config.write_text('{"mcpServers": {}}')
        self.env = {
            "HOME": str(self.home),
            "PATH": "/usr/bin:/bin",
            "SECRETBROKER_HOME": str(self.support),
            "SECRETBROKER_SOCK": str(self.root / "broker.sock"),
            "SECRETBROKER_DEV_ALLOW_UNSIGNED": "1",
            "SECRETBROKER_DEV_FILEKEY": "1",
        }

    def launch(self, cleanup=None):
        output = (self.root / "app.log").open("ab")
        self.addCleanup(output.close)
        app = subprocess.Popen([self.app / "Contents/MacOS/SecretBroker"], env=self.env, stderr=output)
        self.addCleanup(cleanup or self.stop, app)
        return app

    def app_log(self):
        return (self.root / "app.log").read_text()

    def wait_until(self, predicate, seconds=10):
        deadline = time.monotonic() + seconds
        while time.monotonic() < deadline:
            if predicate():
                return
            time.sleep(0.1)
        self.fail(self.app_log())

    def healthy(self):
        cli = self.bin / "secretbroker"
        if not cli.is_file():
            return False
        status = subprocess.run([cli, "status"], env=self.env, capture_output=True)
        return status.returncode == 0 and b"secretbrokerd/0.1" in status.stdout

    def stop(self, app):
        if app.poll() is None:
            app.terminate()
            try:
                app.wait(timeout=5)
            except subprocess.TimeoutExpired:
                app.kill()
                app.wait(timeout=5)
        self.wait_until(lambda: not Path(self.env["SECRETBROKER_SOCK"]).exists())

    def assert_matching_tools(self):
        self.assertEqual({path.name for path in self.bin.iterdir()}, set(TOOLS))
        for name in TOOLS:
            self.assertTrue(os.access(self.bin / name, os.X_OK))
            self.assertEqual((self.bin / name).read_bytes(), (self.app / "Contents/Helpers" / name).read_bytes())

    def test_first_launch_and_idempotent_restart(self):
        app = self.launch()
        self.wait_until(self.healthy)
        self.assert_matching_tools()
        inode = self.bin.stat().st_ino
        self.stop(app)
        self.launch()
        self.wait_until(self.healthy)
        self.assertEqual(self.bin.stat().st_ino, inode)
        self.assert_matching_tools()

    def test_agent_setup_is_offered_once_and_changes_nothing_by_itself(self):
        app = self.launch()
        marker = self.support / "agent-setup-shown"
        self.wait_until(marker.exists)
        self.assertEqual(marker.stat().st_mode & 0o777, 0o600)
        self.assertEqual(self.agent_config.read_text(), '{"mcpServers": {}}')
        self.stop(app)
        shown = marker.stat().st_mtime_ns
        self.launch()
        self.wait_until(self.healthy)
        self.assertEqual(marker.stat().st_mtime_ns, shown)
        self.assertEqual(self.agent_config.read_text(), '{"mcpServers": {}}')

    def fail_to_start(self, count):
        """Wait until the daemon has reported at least `count` startup failures."""
        log = self.support / "daemon.log"
        self.wait_until(lambda: log.is_file() and log.read_text().count("fatal") >= count, seconds=20)

    def test_a_damaged_vault_is_explained_and_kept(self):
        self.support.mkdir(mode=0o700, parents=True)
        vault = self.support / "vault.enc"
        vault.write_bytes(b"damaged synthetic vault")
        (self.support / "dev-master.key").write_bytes(bytes(32))
        self.launch()
        self.wait_until(lambda: "The credential vault can’t be opened" in self.app_log())
        self.assertIn("fatal (vault): VAULT_LOCKED", (self.support / "daemon.log").read_text())
        # The automatic restarts are bounded and never touch the vault.
        self.fail_to_start(6)
        time.sleep(1.5)
        self.assertEqual((self.support / "daemon.log").read_text().count("fatal"), 6)
        self.assertEqual(vault.read_bytes(), b"damaged synthetic vault")

    def saved_vault(self):
        """Run once with a synthetic credential, then return the closed vault and its key."""
        app = self.launch()
        self.wait_until(self.healthy)
        subprocess.run([
            self.bin / "secretbroker", "add", "--name", "kept", "--scope", "example.invalid",
        ], env=self.env, input=b"synthetic-token\n", capture_output=True, check=True)
        self.stop(app)
        return self.support / "vault.enc", self.support / "dev-master.key"

    def assert_reopens(self, app):
        self.stop(app)
        self.launch()
        self.wait_until(self.healthy)
        listed = subprocess.check_output([self.bin / "secretbroker", "list"], env=self.env)
        self.assertIn(b"kept", listed)

    def test_a_missing_key_is_never_replaced(self):
        vault, key = self.saved_vault()
        contents, saved_key = vault.read_bytes(), key.read_bytes()
        key.unlink()
        app = self.launch()
        self.wait_until(lambda: "The key for your credentials is missing" in self.app_log())
        self.assertFalse(key.exists())
        self.assertEqual(vault.read_bytes(), contents)
        key.write_bytes(saved_key)
        self.assert_reopens(app)

    def test_a_missing_key_is_not_replaced_for_external_secrets_alone(self):
        self.support.mkdir(mode=0o700, parents=True)
        registry = self.support / "external-secrets.enc"
        registry.write_bytes(b"synthetic registry")
        self.launch()
        self.wait_until(lambda: "The key for your credentials is missing" in self.app_log())
        self.assertFalse((self.support / "dev-master.key").exists())
        self.assertEqual(registry.read_bytes(), b"synthetic registry")

    def test_an_unreadable_vault_is_not_called_damaged(self):
        vault, _ = self.saved_vault()
        vault.chmod(0)
        app = self.launch()
        self.wait_until(lambda: "The credential vault can’t be read" in self.app_log())
        self.assertNotIn("can’t be opened", self.app_log())
        vault.chmod(0o600)
        self.assert_reopens(app)

    def test_a_blocked_lock_file_is_named(self):
        (self.support / "daemon.lock").mkdir(mode=0o700, parents=True)
        self.launch()
        self.wait_until(lambda: "daemon.lock is in the way" in self.app_log())

    def test_a_folder_in_place_of_the_log_is_named(self):
        (self.support / "daemon.log").mkdir(mode=0o700, parents=True)
        self.launch()
        self.wait_until(lambda: "daemon.log because it is a folder" in self.app_log())

    def test_a_second_app_names_the_running_one_and_leaves_it_alone(self):
        self.launch()
        self.wait_until(self.healthy)
        # It owns no socket whose removal `stop` could wait for.
        second = self.launch(cleanup=lambda app: app.poll() is None and app.kill())
        self.wait_until(lambda: "Another SecretBroker is already running" in self.app_log())
        self.assertTrue(self.healthy())
        self.assertEqual((self.support / "daemon.log").read_text().count("listening on /"), 1)
        # Quitting the App that never started a service must not disturb the first one.
        second.terminate()
        second.wait(timeout=5)
        self.assertTrue(self.healthy())

    def test_reopening_waits_for_a_slow_previous_service(self):
        # Holds the instance lock for a moment, like a service that is still cleaning up.
        self.support.mkdir(mode=0o700, parents=True)
        descriptor = os.open(self.support / "daemon.lock", os.O_RDWR | os.O_CREAT, 0o600)
        fcntl.flock(descriptor, fcntl.LOCK_EX)
        threading.Timer(2, os.close, [descriptor]).start()
        started = time.monotonic()
        self.launch()
        self.wait_until(self.healthy)
        self.assertGreater(time.monotonic() - started, 1.5)
        self.assertNotIn("Could not start", self.app_log())

    def test_existing_install_upgrades_at_the_same_paths(self):
        first_app = self.launch()
        self.wait_until(self.healthy)
        subprocess.run([
            self.bin / "secretbroker", "add", "--name", "upgrade fixture", "--scope", "example.invalid",
        ], env=self.env, input=b"synthetic-upgrade-token\n", capture_output=True, check=True)
        self.stop(first_app)
        vault = self.support / "vault.enc"
        vault_before = vault.read_bytes()
        old_bin = os.environ.get("SECRETBROKER_TEST_OLD_BIN")
        for name, identifier in TOOLS.items():
            target = self.bin / name
            target.unlink()
            if old_bin:
                shutil.copy2(Path(old_bin) / name, target)
            else:
                shutil.copy2(self.old_tool_fixture, target)
                subprocess.run(["codesign", "--force", "--sign", "-", "--identifier", identifier, target], check=True)
        config = self.support / "user-config"
        config.write_text("user configuration")
        old_inode = self.bin.stat().st_ino
        self.launch()
        # The stand-ins for old tools run every core check, so do not ask them for a status.
        self.wait_until(lambda: self.bin.stat().st_ino != old_inode)
        self.wait_until(self.healthy)
        self.assertEqual(config.read_text(), "user configuration")
        self.assertEqual(vault.read_bytes(), vault_before)
        credentials = subprocess.check_output([self.bin / "secretbroker", "list"], env=self.env)
        self.assertIn(b"upgrade fixture", credentials)
        self.assert_matching_tools()

    def test_policies_of_an_earlier_version_open_and_are_announced(self):
        self.support.mkdir(mode=0o700, parents=True)
        policies = self.support / "policies.json"
        policies.write_text(json.dumps([
            {"scope": f"{mode}.example.invalid", "clientLabel": "*", "mode": mode,
             "defaultTTL": 300, "defaultMaxUses": 1}
            for mode in ("session", "auto")]))
        saved = policies.read_bytes()
        app = self.launch()
        self.wait_until(self.healthy)
        self.wait_until(lambda: "2 policies ask every time" in self.app_log())
        self.assertNotIn("Could not start", self.app_log())
        listed = subprocess.check_output(
            [self.bin / "secretbroker", "policy", "list"], env=self.env, text=True)
        for mode in ("session", "auto"):
            self.assertIn(f"{mode}.example.invalid [*] = each-time (was {mode})\n", listed)
        self.assertEqual(policies.read_bytes(), saved)
        # The announcement appears once, near the icon or in the Policies window.
        marker = self.support / "policy-change-announced"
        self.wait_until(marker.exists)
        self.assertEqual(marker.stat().st_mode & 0o777, 0o600)
        # Reading the policies in that window would also end the announcement.
        (self.support / "policy-change-seen").unlink(missing_ok=True)
        self.stop(app)
        self.launch()
        self.wait_until(self.healthy)
        time.sleep(1)
        self.assertEqual(self.app_log().count("policies ask every time"), 1)

    def test_refuses_to_replace_an_unrelated_command(self):
        self.bin.mkdir(mode=0o700, parents=True)
        existing = self.bin / "secretbroker"
        existing.write_text("unrelated local command")
        existing.chmod(0o700)
        self.launch()
        self.wait_until(lambda: "Refusing to replace" in (self.root / "app.log").read_text())
        self.assertEqual(existing.read_text(), "unrelated local command")
        self.assertFalse((self.bin / "secretbrokerd").exists())

    def test_refuses_a_symlinked_tool_directory(self):
        self.support.mkdir(mode=0o700, parents=True)
        unrelated = self.root / "other-tools"
        unrelated.mkdir()
        self.bin.symlink_to(unrelated)
        self.launch()
        self.wait_until(lambda: "Unsafe tool installation directory" in (self.root / "app.log").read_text())
        self.assertTrue(self.bin.is_symlink())
        self.assertEqual(list(unrelated.iterdir()), [])

    def test_refuses_a_bundled_tool_signed_with_another_identifier(self):
        helper = self.app / "Contents/Helpers/secretbroker-mcp"
        subprocess.run([
            "codesign", "--force", "--sign", "-", "--identifier", "com.fixture.tool", helper,
        ], check=True)
        subprocess.run([
            "codesign", "--force", "--sign", "-", "--identifier", "com.secretbroker.app", self.app,
        ], check=True)
        subprocess.run(["codesign", "--verify", "--deep", "--strict", self.app], check=True)
        self.launch()
        self.wait_until(lambda: "Could not verify bundled secretbroker-mcp" in (self.root / "app.log").read_text())
        self.assertFalse(self.support.exists())

    def test_refuses_a_symlinked_daemon_log(self):
        self.support.mkdir(mode=0o700, parents=True)
        unrelated = self.root / "unrelated-log"
        unrelated.write_text("local file")
        unrelated.chmod(0o644)
        (self.support / "daemon.log").symlink_to(unrelated)
        self.launch()
        self.wait_until(lambda: "Could not open the daemon log" in (self.root / "app.log").read_text())
        self.assertEqual(unrelated.read_text(), "local file")
        self.assertEqual(unrelated.stat().st_mode & 0o777, 0o644)


if __name__ == "__main__":
    unittest.main()
