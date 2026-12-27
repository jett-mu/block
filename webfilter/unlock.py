"""Code checking, lockout and the unlock timer.

The unlock itself lives only in memory, so a restart always locks. Used codes,
wrong tries and lockouts are saved, so a restart does not clear them.
"""
import base64
import datetime
import hmac
import json
import re
import time

from . import totp
from .files import write_atomic

MAX_TRIES = 5
LOCKOUT_SECONDS = 300
EMPTY_STATE = {"last_step": -1, "failures": 0, "locked_until": 0, "used_recovery": ""}


class Refused(Exception):
    """The message is safe to show on the page."""


def describe_minutes(minutes):
    hours, rest = divmod(minutes, 60)
    parts = []
    if hours:
        parts.append("%d hour%s" % (hours, "" if hours == 1 else "s"))
    if rest or not hours:
        parts.append("%d minute%s" % (rest, "" if rest == 1 else "s"))
    return " ".join(parts)


class Unlocker:
    def __init__(self, secret_path, state_path, max_minutes, log=lambda message: None,
                 clock=time.time, monotonic=time.monotonic):
        self.secret_path, self.state_path = secret_path, state_path
        self.max_minutes, self.log = max_minutes, log
        self.clock, self.monotonic = clock, monotonic
        self._end = None  # (wall-clock end, monotonic end)

    # --- timer ---
    def remaining(self):
        """Seconds left. Uses both clocks: monotonic pauses during sleep, and
        the wall clock can be changed, so whichever ends first wins."""
        if self._end is None:
            return 0
        left = min(self._end[0] - self.clock(), self._end[1] - self.monotonic())
        if left <= 0:
            self._end = None
            return 0
        return left

    def is_unlocked(self):
        return self.remaining() > 0

    def lockout_remaining(self):
        try:
            return self._lockout(self._load_state())
        except (OSError, ValueError):
            return 0

    def _lockout(self, state):
        return max(0, min(LOCKOUT_SECONDS, state["locked_until"] - self.clock()))

    # --- requested length ---
    def seconds_requested(self, minutes=None, until=None):
        if (minutes is None) == (until is None):
            raise Refused("Choose how long to unlock for.")
        if minutes is not None:
            if type(minutes) is not int or minutes < 1:
                raise Refused("Enter a whole number of minutes, 1 or more.")
            seconds = minutes * 60
        else:
            match = re.match(r"^([01][0-9]|2[0-3]):([0-5][0-9])$", until) if isinstance(until, str) else None
            if not match:
                raise Refused("Enter a time such as 20:30.")
            now = self.clock()
            today = datetime.datetime.fromtimestamp(now)
            end = today.replace(hour=int(match.group(1)), minute=int(match.group(2)),
                                second=0, microsecond=0)
            if end.timestamp() <= now:
                end += datetime.timedelta(days=1)
            seconds = end.timestamp() - now
        if seconds > self.max_minutes * 60:
            raise Refused("The longest unlock is %s." % describe_minutes(self.max_minutes))
        return seconds

    # --- codes ---
    def unlock(self, code, minutes=None, until=None):
        """Check code and start the unlock, or raise Refused."""
        # Check the length first, so a typo there doesn't use up a good code.
        seconds = self.seconds_requested(minutes, until)
        if not isinstance(code, str) or len(code) > 64:
            raise Refused("Enter the 6-digit code.")
        try:
            state = self._load_state()
            wait = self._lockout(state)
            if wait:
                raise Refused("Too many wrong tries. Try again in %s."
                              % describe_minutes(int(wait // 60) + 1))
            with open(self.secret_path, encoding="utf-8") as handle:
                stored = json.load(handle)
            problem = self._check(code, stored, state)
            # Save before unlocking: if this fails, the code could be reused.
            write_atomic(self.state_path, json.dumps(state))
        except (OSError, ValueError, KeyError, TypeError) as error:
            self.log("cannot check codes: " + type(error).__name__)
            raise Refused("The filter can't check codes right now. Ask an admin to look at it.")
        if problem:
            raise Refused(problem)
        self._end = (self.clock() + seconds, self.monotonic() + seconds)

    def _check(self, code, stored, state):
        """Update state for this try. Return an error message, or None if valid."""
        digits = re.sub(r"\s", "", code)
        problem = "That code isn't right."
        if re.match(r"^[0-9]{6}$", digits):
            step = totp.matching_step(base64.b32decode(stored["secret"]), digits, self.clock())
            if step is not None and step <= state["last_step"]:
                problem = "That code was already used. Wait for the next one."
            elif step is not None:
                state["last_step"] = step
                problem = None
        elif len(totp.clean_recovery_code(code)) == 20:
            expected = stored["recovery_hash"]
            actual = totp.hash_recovery_code(code, bytes.fromhex(stored["recovery_salt"]))
            if hmac.compare_digest(actual, expected):
                if state["used_recovery"] == expected:
                    problem = "That recovery code was already used."
                else:
                    state["used_recovery"] = expected
                    problem = None
                    self.log("recovery code used")
        if problem is None:
            state["failures"], state["locked_until"] = 0, 0
            return None
        state["failures"] += 1
        if state["failures"] >= MAX_TRIES:
            state["failures"] = 0
            state["locked_until"] = self.clock() + LOCKOUT_SECONDS
            self.log("locked out after %d wrong tries" % MAX_TRIES)
            return "Too many wrong tries. Try again in 5 minutes."
        return problem

    def _load_state(self):
        try:
            with open(self.state_path, encoding="utf-8") as handle:
                state = json.load(handle)
        except FileNotFoundError:
            return dict(EMPTY_STATE)
        if not isinstance(state, dict) or set(state) != set(EMPTY_STATE) or any(
                type(state[k]) not in (int, float) for k in ("last_step", "failures", "locked_until")):
            raise ValueError("bad state file")
        return state
