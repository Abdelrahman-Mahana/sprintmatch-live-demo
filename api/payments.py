"""Payment gateway integration, billing endpoints, and idempotent Stripe webhook processing."""

from dataclasses import dataclass
import hashlib
import hmac
import time
from typing import Any, Callable, Dict, Optional, Set


@dataclass(frozen=True)
class PaymentIntentResult:
    intent_id: str
    amount_cents: int
    currency: str
    status: str


@dataclass(frozen=True)
class WebhookProcessingResult:
    event_id: str
    status: str
    attempts: int
    deduplicated: bool = False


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


def verify_stripe_signature(raw_body: bytes, signature_header: str, secret: str) -> bool:
    expected = hmac.new(secret.encode("utf-8"), raw_body, hashlib.sha256).hexdigest()
    return hmac.compare_digest(expected, signature_header.strip())


class StripeWebhookProcessor:
    """Processes Stripe webhook events with idempotency deduplication and retry backoff."""

    def __init__(
        self,
        max_retries: int = 3,
        base_backoff_seconds: float = 0.25,
        sleep_fn: Callable[[float], None] = time.sleep,
    ) -> None:
        self._processed_keys: Set[str] = set()
        self._max_retries = max_retries
        self._base_backoff_seconds = base_backoff_seconds
        self._sleep_fn = sleep_fn

    def process(
        self,
        payload: Dict[str, Any],
        handler: Callable[[Dict[str, Any]], None],
        idempotency_key: Optional[str] = None,
    ) -> WebhookProcessingResult:
        parsed = parse_webhook_payload(payload)
        dedupe_key = idempotency_key or parsed["event_id"]

        if dedupe_key in self._processed_keys:
            return WebhookProcessingResult(
                event_id=parsed["event_id"],
                status="already_processed",
                attempts=0,
                deduplicated=True,
            )

        last_error: Optional[Exception] = None
        for attempt in range(1, self._max_retries + 1):
            try:
                handler(parsed)
                self._processed_keys.add(dedupe_key)
                return WebhookProcessingResult(
                    event_id=parsed["event_id"],
                    status="processed",
                    attempts=attempt,
                    deduplicated=False,
                )
            except Exception as exc:
                last_error = exc
                if attempt < self._max_retries:
                    self._sleep_fn(self._base_backoff_seconds * (2 ** (attempt - 1)))

        raise RuntimeError(f"Webhook {parsed['event_id']} failed after {self._max_retries} attempts") from last_error
