"""Unit tests for payment gateway and idempotent Stripe webhook processing."""

import pytest
from api.payments import (
    StripeWebhookProcessor,
    create_payment_intent,
    parse_webhook_payload,
)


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


def test_webhook_processor_deduplicates_by_idempotency_key() -> None:
    calls = []
    processor = StripeWebhookProcessor(sleep_fn=lambda _: None)
    event = {"id": "evt_diw_101", "type": "payment_intent.succeeded", "data": {"amount": 5000}}

    first = processor.process(event, calls.append, idempotency_key="idem_101")
    second = processor.process(event, calls.append, idempotency_key="idem_101")

    assert first.status == "processed"
    assert first.deduplicated is False
    assert second.status == "already_processed"
    assert second.deduplicated is True
    assert len(calls) == 1


def test_webhook_processor_retries_with_exponential_backoff() -> None:
    delays = []
    attempts = {"count": 0}

    def flaky_handler(_event):
        attempts["count"] += 1
        if attempts["count"] < 3:
            raise ConnectionError("transient stripe downstream timeout")

    processor = StripeWebhookProcessor(max_retries=3, base_backoff_seconds=0.5, sleep_fn=delays.append)
    result = processor.process({"id": "evt_retry_1", "type": "charge.succeeded"}, flaky_handler)

    assert result.status == "processed"
    assert result.attempts == 3
    assert delays == [0.5, 1.0]
