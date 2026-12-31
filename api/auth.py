"""OAuth2 authentication and session token utilities."""

from dataclasses import dataclass
import hashlib
import secrets
import time


@dataclass(frozen=True)
class AccessToken:
    token: str
    subject: str
    expires_at: int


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
