"""Unit tests for OAuth2 refresh token rotation and revocation."""

import pytest
from api.auth import RefreshTokenStore


def test_refresh_token_rotates_and_issues_new_pair() -> None:
    store = RefreshTokenStore()
    raw_refresh, _ = store.issue("user_42")

    access, next_refresh = store.rotate(raw_refresh)

    assert access.subject == "user_42"
    assert next_refresh != raw_refresh


def test_reusing_rotated_token_revokes_entire_family() -> None:
    store = RefreshTokenStore()
    raw_refresh, _ = store.issue("user_42")
    _, next_refresh = store.rotate(raw_refresh)

    with pytest.raises(PermissionError, match="reuse detected"):
        store.rotate(raw_refresh)

    with pytest.raises(PermissionError, match="revoked"):
        store.rotate(next_refresh)
