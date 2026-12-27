import json
import os
import tempfile
import time
import unittest

from webfilter import files, setup_cmd, totp
from webfilter.unlock import Unlocker


class SetupTests(unittest.TestCase):
    def test_saved_secret_works_and_recovery_code_is_only_hashed(self):
        secret, recovery = totp.new_secret(), totp.new_recovery_code()
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "secret")
            files.write_atomic(path, setup_cmd.secret_document(secret, recovery), 0o640)
            self.assertEqual(os.stat(path).st_mode & 0o777, 0o640)
            with open(path) as f:
                text = f.read()
            self.assertNotIn(recovery, text)
            self.assertNotIn(recovery.replace("-", ""), text)
            u = Unlocker(path, os.path.join(d, "state"), 240)
            u.unlock(totp.code_for_step(secret, int(time.time()) // 30), minutes=5)
            u.unlock(recovery, minutes=5)

    def test_needs_root(self):
        if os.geteuid() != 0:
            self.assertRaises(SystemExit, setup_cmd.setup)
            self.assertRaises(SystemExit, setup_cmd.configure, 502)

    def test_config_limits(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "c")
            for value, ok in ((240, True), (0, False), (1441, False), ("60", False), (True, False)):
                with open(path, "w") as f:
                    json.dump({"max_unlock_minutes": value}, f)
                if ok:
                    self.assertEqual(files.load_config(path)["max_unlock_minutes"], 240)
                else:
                    self.assertRaises(ValueError, files.load_config, path)
            with open(path, "w") as f:
                f.write("{}")
            self.assertEqual(files.load_config(path)["mode"], "blocklist")
            with open(path, "w") as f:
                f.write('{"mode": "off"}')
            self.assertRaises(ValueError, files.load_config, path)
