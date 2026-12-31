# SprintMatch Live Demo Service

Core billing and authentication microservice used as a live delivery tracking sandbox for SprintMatch AI's GitHub integration.

## Modules

- `api/payments.py` — Stripe checkout and webhook ingestion endpoints
- `api/auth.py` — OAuth2 session and token management service
- `tests/test_payments.py` — Unit tests for payment processing workflows
