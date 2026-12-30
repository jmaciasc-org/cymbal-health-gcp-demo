"""Google Cloud Identity-Aware Proxy (IAP) JWT verification and metadata exposure controls.

Controlled by environment variables:
- ``REQUIRE_IAP_JWT`` (``true|false``, default ``false`` for local dev/pytest;
  set to ``true`` by Terraform when ``exposure_mode == "external_alb_iap"``).
- ``IAP_EXPECTED_AUDIENCE``: Expected IAP JWT audience, e.g.
  ``/projects/<project_number>/global/backendServices/<backend_service_id>``
  (comma-separated audiences supported for multi-backend topologies).
- ``EXPOSE_INFRA_METADATA`` (``true|false``, default ``false``): Controls whether
  internal GCP infrastructure identifiers are returned on ``/api/config`` and
  ``/api/agent/card`` for unauthenticated requests. IAP-authenticated requests
  always receive full metadata.
"""

from __future__ import annotations

import json
import logging
import os
import sys
from typing import Any

from fastapi import Request

IAP_CERTS_URL = "https://www.gstatic.com/iap/verify/public_key-jwk"
IAP_ISSUER = "https://cloud.google.com/iap"
IAP_JWT_HEADER = "x-goog-iap-jwt-assertion"
IAP_EXEMPT_PATHS = frozenset({"/healthz", "/readyz"})
REDACTED_VALUE = "[REDACTED]"

logger = logging.getLogger("cymbal.security.iap")
if not logger.handlers:
    _handler = logging.StreamHandler(sys.stdout)
    _handler.setFormatter(logging.Formatter("%(message)s"))
    logger.addHandler(_handler)
    logger.setLevel(logging.INFO)
    logger.propagate = False


class IAPAuthenticationError(PermissionError):
    """Raised when an IAP JWT assertion is missing, malformed, or fails verification."""


def is_iap_jwt_required() -> bool:
    return os.getenv("REQUIRE_IAP_JWT", "false").strip().lower() == "true"


def is_infra_metadata_exposed() -> bool:
    return os.getenv("EXPOSE_INFRA_METADATA", "false").strip().lower() == "true"


def get_expected_iap_audiences() -> list[str]:
    raw = os.getenv("IAP_EXPECTED_AUDIENCE", "").strip()
    if not raw:
        return []
    return [part.strip() for part in raw.split(",") if part.strip()]


def should_expose_infra_metadata(request: Request | None = None) -> bool:
    if is_infra_metadata_exposed():
        return True
    if request is not None and bool(getattr(request.state, "iap_authenticated", False)):
        return True
    return False


def _build_auth_request() -> Any:
    from google.auth.transport.requests import Request as GoogleAuthRequest

    return GoogleAuthRequest()


def verify_iap_jwt(
    iap_jwt: str,
    expected_audience: str | list[str],
    *,
    auth_request: Any | None = None,
) -> dict[str, Any]:
    """Cryptographically verifies an IAP JWT assertion against Google's IAP JWK Set.

    Returns a dictionary containing ``email``, ``sub``, and ``claims`` on success.
    Raises ``IAPAuthenticationError`` on any missing/invalid input or verification error.
    """
    token = (iap_jwt or "").strip()
    if not token:
        raise IAPAuthenticationError("Missing IAP JWT assertion header.")

    if isinstance(expected_audience, str):
        audiences = [expected_audience.strip()] if expected_audience.strip() else []
    else:
        audiences = [a.strip() for a in expected_audience if a and a.strip()]

    if not audiences:
        raise IAPAuthenticationError("IAP expected audience is not configured.")

    audience_arg: str | list[str] = audiences[0] if len(audiences) == 1 else audiences

    try:
        from google.oauth2 import id_token

        transport_request = auth_request if auth_request is not None else _build_auth_request()
        claims = id_token.verify_token(
            token,
            transport_request,
            audience=audience_arg,
            certs_url=IAP_CERTS_URL,
        )
    except Exception as exc:  # noqa: BLE001 - fail closed on any cryptographic/transport error
        raise IAPAuthenticationError(f"IAP JWT verification failed: {type(exc).__name__}") from exc

    issuer = str(claims.get("iss", "")).strip()
    if issuer != IAP_ISSUER:
        raise IAPAuthenticationError("Invalid IAP JWT issuer.")

    raw_email = str(claims.get("email", "")).strip()
    email = raw_email.removeprefix("accounts.google.com:").strip()
    if not email:
        raise IAPAuthenticationError("Verified IAP JWT does not include an email claim.")

    return {
        "email": email,
        "sub": str(claims.get("sub", "")).strip(),
        "claims": dict(claims),
    }


def log_iap_rejection(path: str, reason: str) -> None:
    logger.warning(
        json.dumps(
            {
                "severity": "WARNING",
                "event": "iap_jwt_rejected",
                "path": path,
                "reason": reason,
            },
            ensure_ascii=True,
        )
    )
