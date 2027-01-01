from __future__ import annotations

import hashlib
import hmac
import math
import os
import secrets
import threading
import time
from typing import Dict, Optional, Tuple

from database import MonitorDatabase

SESSION_COOKIE_NAME = "atlas_session"
SESSION_TTL_SECONDS = 12 * 3600

SCRYPT_N = 16384
SCRYPT_R = 8
SCRYPT_P = 1
SCRYPT_MAXMEM = 64 * 1024 * 1024
SCRYPT_DKLEN = 32


def hash_pin(pin: str, salt: Optional[bytes] = None) -> Tuple[str, str]:
    raw_salt = salt if salt is not None else os.urandom(16)
    derived = hashlib.scrypt(
        pin.encode("utf-8"),
        salt=raw_salt,
        n=SCRYPT_N,
        r=SCRYPT_R,
        p=SCRYPT_P,
        maxmem=SCRYPT_MAXMEM,
        dklen=SCRYPT_DKLEN,
    )
    return raw_salt.hex(), derived.hex()


def verify_pin_hash(pin: str, salt_hex: str, expected_hash_hex: str) -> bool:
    try:
        salt = bytes.fromhex(salt_hex)
        expected = bytes.fromhex(expected_hash_hex)
    except ValueError:
        return False

    derived = hashlib.scrypt(
        pin.encode("utf-8"),
        salt=salt,
        n=SCRYPT_N,
        r=SCRYPT_R,
        p=SCRYPT_P,
        maxmem=SCRYPT_MAXMEM,
        dklen=SCRYPT_DKLEN,
    )
    return hmac.compare_digest(derived, expected)


def lockout_delay_for_attempts(attempts: int) -> int:
    if attempts <= 1:
        return 0
    if attempts == 2:
        return 2
    if attempts == 3:
        return 5
    if attempts == 4:
        return 15
    if attempts == 5:
        return 30
    if attempts == 6:
        return 60
    return min(900, 60 * (2 ** (attempts - 6)))


class AuthManager:
    """
    Handles first-launch PIN setup, scrypt verification, persistent escalating
    lockouts in system_state (synchronous=FULL), and HttpOnly random session tokens.
    """

    def __init__(self, db: MonitorDatabase) -> None:
        self.db = db
        self._lock = threading.RLock()
        self._sessions: Dict[str, float] = {}

        self._failed_attempts = int(self.db.get_system_state("auth_failed_attempts", "0") or "0")
        self._lockout_until = float(self.db.get_system_state("auth_lockout_until", "0.0") or "0.0")

    def is_pin_configured(self) -> bool:
        salt = self.db.get_system_state("pin_salt")
        digest = self.db.get_system_state("pin_hash")
        return bool(salt and digest)

    def setup_pin(self, pin: str) -> None:
        cleaned = pin.strip()
        if len(cleaned) < 4 or len(cleaned) > 64:
            raise ValueError("PIN must be between 4 and 64 characters.")

        with self._lock:
            if self.is_pin_configured():
                raise PermissionError("PIN is already configured.")
            salt_hex, hash_hex = hash_pin(cleaned)
            self.db.set_system_state("pin_salt", salt_hex)
            self.db.set_system_state("pin_hash", hash_hex)
            self.db.set_system_state("auth_failed_attempts", "0")
            self.db.set_system_state("auth_lockout_until", "0.0")
            try:
                self.db.flush(timeout=2.0)
            except Exception:
                pass
            self._failed_attempts = 0
            self._lockout_until = 0.0

    def remaining_lockout_seconds(self) -> int:
        with self._lock:
            rem = self._lockout_until - time.time()
            return max(0, int(math.ceil(rem))) if rem > 0 else 0

    def attempt_login(self, pin: str) -> Tuple[bool, int, int, Optional[str]]:
        """
        Returns (ok, retry_after_seconds, failed_attempts, session_token).
        """
        with self._lock:
            now = time.time()
            if now < self._lockout_until:
                retry_after = max(1, int(math.ceil(self._lockout_until - now)))
                return False, retry_after, self._failed_attempts, None

            salt_hex = self.db.get_system_state("pin_salt")
            hash_hex = self.db.get_system_state("pin_hash")
            if not salt_hex or not hash_hex:
                raise RuntimeError("PIN is not configured yet.")

            if verify_pin_hash(pin.strip(), salt_hex, hash_hex):
                self._failed_attempts = 0
                self._lockout_until = 0.0
                self.db.set_system_state("auth_failed_attempts", "0")
                self.db.set_system_state("auth_lockout_until", "0.0")
                try:
                    self.db.flush(timeout=2.0)
                except Exception:
                    pass
                token = self.create_session()
                return True, 0, 0, token

            self._failed_attempts += 1
            delay = lockout_delay_for_attempts(self._failed_attempts)
            self._lockout_until = (now + delay) if delay > 0 else 0.0
            self.db.set_system_state("auth_failed_attempts", str(self._failed_attempts))
            self.db.set_system_state("auth_lockout_until", f"{self._lockout_until:.3f}")
            try:
                self.db.flush(timeout=2.0)
            except Exception:
                pass
            return False, delay, self._failed_attempts, None

    def verify_pin_with_lockout(self, pin: str) -> Tuple[bool, int, int]:
        """
        Verifies the PIN using the persistent lockout counter without issuing
        a new HTTP session token (used for disarming Away Mode).
        Returns (ok, retry_after_seconds, failed_attempts).
        """
        ok, retry_after, failed_attempts, _ = self.attempt_login(pin)
        return ok, retry_after, failed_attempts

    def change_pin(self, current_pin: str, new_pin: str) -> Tuple[bool, int, int]:
        """
        Verifies current_pin with lockout protection, then sets a new salted scrypt PIN.
        Returns (ok, retry_after_seconds, failed_attempts).
        """
        cleaned_new = new_pin.strip()
        if len(cleaned_new) < 4 or len(cleaned_new) > 64:
            raise ValueError("New PIN must be between 4 and 64 characters.")

        ok, retry_after, failed_attempts = self.verify_pin_with_lockout(current_pin)
        if not ok:
            return False, retry_after, failed_attempts

        with self._lock:
            salt_hex, hash_hex = hash_pin(cleaned_new)
            self.db.set_system_state("pin_salt", salt_hex)
            self.db.set_system_state("pin_hash", hash_hex)
            try:
                self.db.flush(timeout=2.0)
            except Exception:
                pass
        return True, 0, 0

    def create_session(self) -> str:
        token = secrets.token_urlsafe(32)
        with self._lock:
            self._prune_expired_sessions()
            self._sessions[token] = time.time() + SESSION_TTL_SECONDS
        return token

    def is_valid_session(self, token: Optional[str]) -> bool:
        if not token:
            return False
        with self._lock:
            self._prune_expired_sessions()
            expires = self._sessions.get(token)
            if expires is None or expires <= time.time():
                self._sessions.pop(token, None)
                return False
            return True

    def revoke_session(self, token: Optional[str]) -> None:
        if not token:
            return
        with self._lock:
            self._sessions.pop(token, None)

    def _prune_expired_sessions(self) -> None:
        now = time.time()
        expired = [tok for tok, exp in self._sessions.items() if exp <= now]
        for tok in expired:
            del self._sessions[tok]
