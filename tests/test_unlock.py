import base64
import datetime
import json
import os
import tempfile
import unittest

from webfilter import totp
from webfilter.unlock import Refused, Unlocker

SECRET = b"12345678901234567890"


class Rfc6238Tests(unittest.TestCase):
    def test_sha1_vectors(self):
        # RFC 6238 Appendix B, SHA-1 rows (8 digits).
        for when, code in ((59, "94287082"), (1111111109, "07081804"), (1111111111, "14050471"),
                           (1234567890, "89005924"), (2000000000, "69279037"),
                           (20000000000, "65353130")):
            self.assertEqual(totp.code_for_step(SECRET, when // 30, 8), code)
            # Six-digit codes are the last six digits of the same number.
            self.assertEqual(totp.code_for_step(SECRET, when // 30), code[-6:])

    def test_uri(self):
        self.assertEqual(totp.provisioning_uri(SECRET),
                         "otpauth://totp/Web%20Filter%3ALaptop?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
                         "&issuer=Web%20Filter&algorithm=SHA1&digits=6&period=30")


class UnlockTests(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.dir.cleanup)
        self.now = datetime.datetime(2026, 6, 10, 18, 0, 0).timestamp()
        self.mono = 1000.0
        self.recovery = totp.new_recovery_code()
        self.write_secret(self.recovery)
        self.u = self.make()

    def write_secret(self, recovery):
        salt = b"s" * 16
        with open(self.path("secret"), "w") as f:
            json.dump({"secret": base64.b32encode(SECRET).decode(), "recovery_salt": salt.hex(),
                       "recovery_hash": totp.hash_recovery_code(recovery, salt)}, f)

    def path(self, name):
        return os.path.join(self.dir.name, name)

    def make(self):
        return Unlocker(self.path("secret"), self.path("state"), 240,
                        clock=lambda: self.now, monotonic=lambda: self.mono)

    def code(self, offset=0):
        return totp.code_for_step(SECRET, int(self.now) // 30 + offset)

    def wrong(self):
        valid = {self.code(i) for i in (-1, 0, 1)}
        return next(c for c in ("000000", "111111", "222222", "333333") if c not in valid)

    def advance(self, seconds):
        self.now += seconds
        self.mono += seconds

    def test_for_minutes_then_relocks(self):
        self.assertFalse(self.u.is_unlocked())
        self.u.unlock(self.code(), minutes=60)
        self.advance(3599)
        self.assertTrue(self.u.is_unlocked())
        self.advance(1)
        self.assertFalse(self.u.is_unlocked())

    def test_until_time(self):
        self.u.unlock(self.code(), until="20:30")
        self.assertEqual(self.u.remaining(), 2.5 * 3600)

    def test_until_after_midnight(self):
        self.now = datetime.datetime(2026, 6, 10, 23, 0, 0).timestamp()
        self.u.unlock(self.code(), until="00:15")
        self.assertEqual(self.u.remaining(), 75 * 60)

    def test_bad_lengths_do_not_use_the_code(self):
        for args in ({}, {"minutes": 0}, {"minutes": 241}, {"minutes": True}, {"minutes": 1.5},
                     {"minutes": "60"}, {"until": "17:59"}, {"until": "22:01"}, {"until": "25:00"},
                     {"until": 5}, {"minutes": 5, "until": "20:00"}):
            with self.assertRaises(Refused):
                self.u.unlock(self.code(), **args)
        self.u.unlock(self.code(), minutes=240)

    def test_step_window(self):
        for offset, ok in ((-2, False), (-1, True), (0, True), (1, True), (2, False)):
            if os.path.exists(self.path("state")):
                os.unlink(self.path("state"))
            u = self.make()
            if ok:
                u.unlock(self.code(offset), minutes=1)
            else:
                self.assertRaises(Refused, u.unlock, self.code(offset), minutes=1)
            self.assertEqual(u.is_unlocked(), ok)

    def test_reuse_rejected_even_after_restart(self):
        code = self.code()
        self.u.unlock(code, minutes=1)
        restarted = self.make()
        self.assertFalse(restarted.is_unlocked())
        self.assertRaises(Refused, restarted.unlock, code, minutes=1)
        self.assertRaises(Refused, restarted.unlock, self.code(-1), minutes=1)
        self.advance(30)
        restarted.unlock(self.code(), minutes=1)

    def test_lockout_survives_restart_then_ends(self):
        for _ in range(5):
            self.assertRaises(Refused, self.u.unlock, self.wrong(), minutes=1)
        restarted = self.make()
        self.advance(299)
        self.assertRaises(Refused, restarted.unlock, self.code(), minutes=1)
        self.advance(1)
        restarted.unlock(self.code(), minutes=1)

    def test_four_wrong_then_right(self):
        for _ in range(4):
            self.assertRaises(Refused, self.u.unlock, self.wrong(), minutes=1)
        self.u.unlock(self.code(), minutes=1)

    def test_recovery_code_works_once(self):
        self.u.unlock(self.recovery.lower().replace("-", " "), minutes=60)
        self.assertTrue(self.u.is_unlocked())
        self.assertRaises(Refused, self.make().unlock, self.recovery, minutes=60)
        new = totp.new_recovery_code()
        self.write_secret(new)
        self.make().unlock(new, minutes=60)

    def test_sleep_counts_and_clock_rollback_does_not_extend(self):
        self.u.unlock(self.code(), minutes=60)
        self.now += 3600  # asleep: monotonic paused
        self.assertFalse(self.u.is_unlocked())
        self.u.unlock(self.code(), minutes=60)
        self.now -= 7200
        self.mono += 3600
        self.assertFalse(self.u.is_unlocked())

    def test_broken_files_refuse(self):
        with open(self.path("state"), "w") as f:
            f.write("{}")
        self.assertRaises(Refused, self.u.unlock, self.code(), minutes=1)
        os.unlink(self.path("state"))
        os.unlink(self.path("secret"))
        self.assertRaises(Refused, self.u.unlock, self.code(), minutes=1)
        self.assertFalse(self.u.is_unlocked())

    # --- only some sites ---
    def test_unblock_only_some_sites_then_expire(self):
        self.u.change_sites(self.code(), "unblock", ["YouTube", "https://www.lichess.org/tv"], minutes=10)
        self.assertFalse(self.u.is_unlocked())
        for host in ("www.youtube.com", "r1.googlevideo.com", "lichess.org"):
            self.assertIs(self.u.site_override(host), True, host)
        self.assertIsNone(self.u.site_override("roblox.com"))
        self.assertIsNone(self.u.site_override("notlichess.org"))
        self.advance(600)
        self.assertIsNone(self.u.site_override("www.youtube.com"))

    def test_lock_needs_no_code_and_keeps_blocks(self):
        self.u.unlock(self.code(-1), minutes=60)
        self.u.change_sites(self.code(), "unblock", ["reddit.com"], minutes=60)
        self.u.change_sites(self.code(1), "block", ["example.com"], minutes=60)
        self.u.lock()
        self.assertFalse(self.u.is_unlocked())
        self.assertIsNone(self.u.site_override("reddit.com"))
        self.assertIs(self.u.site_override("example.com"), False)

    def test_blocks_survive_restart_but_unblocks_do_not(self):
        self.u.change_sites(self.code(-1), "block", ["example.com"], minutes=60)
        self.u.change_sites(self.code(), "unblock", ["reddit.com"], minutes=60)
        restarted = self.make()
        self.assertIs(restarted.site_override("a.example.com"), False)
        self.assertIsNone(restarted.site_override("reddit.com"))
        self.advance(3600)
        self.assertIsNone(restarted.site_override("example.com"))

    def test_newest_and_most_specific_change_wins(self):
        self.u.change_sites(self.code(-1), "block", ["example.com"], minutes=60)
        self.u.change_sites(self.code(), "unblock", ["a.example.com"], minutes=60)
        self.assertIs(self.u.site_override("a.example.com"), True)
        self.assertIs(self.u.site_override("b.example.com"), False)
        self.u.change_sites(self.code(1), "block", ["example.com"], minutes=60)
        self.assertIs(self.u.site_override("a.example.com"), False)
        self.advance(60)
        self.u.unlock(self.code(), minutes=5)  # a full unlock lifts blocks
        self.assertIsNone(self.u.site_override("a.example.com"))
        self.assertIsNone(self.make().site_override("a.example.com"))

    def test_bad_site_requests_do_not_use_the_code(self):
        for action, sites in (("unblock", []), ("unblock", None), ("unblock", ["com"]),
                              ("unblock", ["*.com"]), ("unblock", ["a b"]), ("unblock", [5]),
                              ("other", ["a.org"]), ("unblock", ["s%d.org" % i for i in range(11)])):
            self.assertRaises(Refused, self.u.change_sites, self.code(), action, sites, minutes=5)
        self.assertRaises(Refused, self.u.change_sites, self.wrong(), "unblock", ["a.org"], minutes=5)
        self.assertIsNone(self.u.site_override("a.org"))
        self.u.change_sites(self.code(), "unblock", ["a.org"], minutes=5)

    def test_state_file_from_first_version(self):
        with open(self.path("state"), "w") as f:
            json.dump({"last_step": -1, "failures": 0, "locked_until": 0, "used_recovery": ""}, f)
        self.make().unlock(self.code(), minutes=5)
