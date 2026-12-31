"""Unit tests for payment gateway helpers."""

import pytest
from api.payments import create_payment_intent, parse_webhook_payload


def test_create_payment_intent_normalizes_currency() -> None:
    result = create_payment_intent(2500, "USD")
    assert result.amount_cents == 2500
    assert result.currency == "usd"
    assert result.status == "requires_confirmation"


def test_create_payment_intent_rejects_non_positive_amount() -> None:
    with pytest.raises(ValueError):
        create_payment_intent(0, "usd")


def test_parse_webhook_payload_extracts_core_fields() -> None:
    parsed = parse_webhook_payload({"id": "evt_100", "type": "invoice.paid", "data": {"total": 4200}})
    assert parsed["event_id"] == "evt_100"
    assert parsed["event_type"] == "invoice.paid"
