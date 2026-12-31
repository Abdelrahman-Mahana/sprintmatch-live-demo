"""Payment gateway integration and billing endpoints."""

from dataclasses import dataclass
from typing import Any, Dict


@dataclass(frozen=True)
class PaymentIntentResult:
    intent_id: str
    amount_cents: int
    currency: str
    status: str


def create_payment_intent(amount_cents: int, currency: str = "usd") -> PaymentIntentResult:
    if amount_cents <= 0:
        raise ValueError("amount_cents must be positive")
    normalized_currency = currency.lower().strip()
    return PaymentIntentResult(
        intent_id=f"pi_{amount_cents}_{normalized_currency}",
        amount_cents=amount_cents,
        currency=normalized_currency,
        status="requires_confirmation",
    )


def parse_webhook_payload(payload: Dict[str, Any]) -> Dict[str, Any]:
    event_id = payload.get("id")
    event_type = payload.get("type")
    if not event_id or not event_type:
        raise ValueError("Invalid Stripe webhook payload: missing id or type")
    return {
        "event_id": str(event_id),
        "event_type": str(event_type),
        "data": payload.get("data", {}),
    }
