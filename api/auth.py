"""OAuth2 authentication, session tokens, and refresh token rotation/revocation."""

from dataclasses import dataclass
import hashlib
import secrets
import time
from typing import Dict, Optional, Set, Tuple


@dataclass(frozen=True)
class AccessToken:
    token: str
    subject: str
    expires_at: int


@dataclass
class RefreshTokenRecord:
    token_hash: str
    family_id: str
    subject: str
    expires_at: int
    rotated: bool = False
    revoked: bool = False


def issue_access_token(subject: str, ttl_seconds: int = 900) -> AccessToken:
    if not subject:
        raise ValueError("subject is required")
    raw = secrets.token_urlsafe(32)
    return AccessToken(
        token=raw,
        subject=subject,
        expires_at=int(time.time()) + ttl_seconds,
    )


def hash_token(raw_token: str) -> str:
    return hashlib.sha256(raw_token.encode("utf-8")).hexdigest()


class RefreshTokenStore:
    """Manages single-use OAuth2 refresh token rotation and token-family revocation."""

    def __init__(self, refresh_ttl_seconds: int = 60 * 60 * 24 * 14) -> None:
        self._refresh_ttl_seconds = refresh_ttl_seconds
        self._records: Dict[str, RefreshTokenRecord] = {}
        self._revoked_families: Set[str] = set()

    def issue(self, subject: str, family_id: Optional[str] = None) -> Tuple[str, RefreshTokenRecord]:
        if not subject:
            raise ValueError("subject is required")
        raw_token = secrets.token_urlsafe(48)
        token_hash = hash_token(raw_token)
        record = RefreshTokenRecord(
            token_hash=token_hash,
            family_id=family_id or secrets.token_hex(16),
            subject=subject,
            expires_at=int(time.time()) + self._refresh_ttl_seconds,
        )
        self._records[token_hash] = record
        return raw_token, record

    def rotate(self, raw_token: str, now: Optional[int] = None) -> Tuple[AccessToken, str]:
        current_time = int(time.time()) if now is None else now
        token_hash = hash_token(raw_token)
        record = self._records.get(token_hash)

        if record is None:
            raise PermissionError("Unknown refresh token")

        if record.family_id in self._revoked_families or record.revoked:
            raise PermissionError("Refresh token family has been revoked")

        if record.rotated:
            # Reuse of an already-rotated token indicates potential compromise: revoke entire family.
            self.revoke_family(record.family_id)
            raise PermissionError("Refresh token reuse detected; token family revoked")

        if record.expires_at <= current_time:
            record.revoked = True
            raise PermissionError("Refresh token has expired")

        record.rotated = True
        new_access = issue_access_token(record.subject)
        new_refresh, _ = self.issue(record.subject, family_id=record.family_id)
        return new_access, new_refresh

    def revoke_family(self, family_id: str) -> int:
        self._revoked_families.add(family_id)
        revoked_count = 0
        for rec in self._records.values():
            if rec.family_id == family_id and not rec.revoked:
                rec.revoked = True
                revoked_count += 1
        return revoked_count
