"""Tests for IAP JWT verification, metadata redaction, region interpolation, and public-repo hygiene."""

from __future__ import annotations

import json
from pathlib import Path
import re
import sys
import time
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path[:] = [
    p
    for p in sys.path
    if not (p == "" and (Path.cwd() / "calendar" / "__init__.py").exists())
]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from cryptography.hazmat.primitives.asymmetric import ec
from fastapi.testclient import TestClient
import jwt as pyjwt
from jwt.algorithms import ECAlgorithm
import pytest

from backend import iap_auth
from backend.app import app
from backend.clinical_agent_adk import get_agent_registry_card
from backend.db import get_iam_db_auth_metadata, reset_database
from backend.model_armor_dlp import clear_security_telemetry, inspect_and_sanitize_prompt
from backend.seed_data import SEED_CLINICAL_ORDERS
from backend.storage_client import build_hospital_medical_pdf

TEST_AUDIENCE = "/projects/111111111111/global/backendServices/222222222222"
SECOND_AUDIENCE = "/projects/111111111111/global/backendServices/333333333333"

EMOJI_REGEX = re.compile(
    "["
    "\U0001F1E0-\U0001F1FF"
    "\U0001F300-\U0001F5FF"
    "\U0001F600-\U0001F64F"
    "\U0001F680-\U0001F6FF"
    "\U0001F700-\U0001F77F"
    "\U0001F780-\U0001F7FF"
    "\U0001F800-\U0001F8FF"
    "\U0001F900-\U0001F9FF"
    "\U0001FA00-\U0001FAFF"
    "\u2600-\u27BF"
    "\uFE0F"
    "]"
)


class _FakeJwkResponse:
    def __init__(self, jwks: dict[str, Any]) -> None:
        self.status = 200
        self.data = json.dumps(jwks).encode("utf-8")


class _FakeJwkRequest:
    def __init__(self, jwks: dict[str, Any]) -> None:
        self._jwks = jwks
        self.urls: list[str] = []

    def __call__(
        self,
        url: str,
        method: str = "GET",
        body: Any = None,
        headers: Any = None,
        timeout: Any = None,
        **kwargs: Any,
    ) -> _FakeJwkResponse:
        self.urls.append(url)
        return _FakeJwkResponse(self._jwks)


def _generate_es256_iap_fixture(
    monkeypatch: pytest.MonkeyPatch,
    *,
    kid: str = "iap-test-kid-1",
) -> tuple[ec.EllipticCurvePrivateKey, _FakeJwkRequest, str]:
    private_key = ec.generate_private_key(ec.SECP256R1())
    jwk_dict = json.loads(ECAlgorithm.to_jwk(private_key.public_key()))
    jwk_dict["kid"] = kid
    jwk_dict["alg"] = "ES256"
    jwk_dict["use"] = "sig"
    fake_req = _FakeJwkRequest({"keys": [jwk_dict]})
    monkeypatch.setattr(iap_auth, "_build_auth_request", lambda: fake_req)
    return private_key, fake_req, kid


def _mint_iap_jwt(
    private_key: ec.EllipticCurvePrivateKey,
    *,
    kid: str = "iap-test-kid-1",
    email: str = "clinician.verified@example.org",
    audience: str = TEST_AUDIENCE,
    issuer: str = iap_auth.IAP_ISSUER,
    exp_offset: int = 300,
    include_email: bool = True,
) -> str:
    now = int(time.time())
    payload: dict[str, Any] = {
        "iss": issuer,
        "aud": audience,
        "sub": "accounts.google.com:100000000000000000001",
        "iat": now - 5,
        "exp": now + exp_offset,
    }
    if include_email:
        payload["email"] = email
    return pyjwt.encode(payload, private_key, algorithm="ES256", headers={"kid": kid})


@pytest.fixture(autouse=True)
def _clean_iap_env(monkeypatch: pytest.MonkeyPatch) -> None:
    for var in (
        "REQUIRE_IAP_JWT",
        "IAP_EXPECTED_AUDIENCE",
        "EXPOSE_INFRA_METADATA",
        "GCP_PROJECT_ID",
        "GCP_PROJECT_NUMBER",
        "GCP_REGION",
        "SOPORTES_BUCKET",
        "DB_INSTANCE_CONNECTION_NAME",
        "MODEL_ARMOR_TEMPLATE_ID",
        "DLP_DEIDENTIFY_TEMPLATE_ID",
        "CLINICAL_AGENT_URL",
        "ENABLE_LIVE_TIER2_OIDC",
        "GEMINI_API_KEY",
        "GOOGLE_API_KEY",
    ):
        monkeypatch.delenv(var, raising=False)
    reset_database()
    clear_security_telemetry()


def test_iap_disabled_by_default_allows_local_requests() -> None:
    client = TestClient(app)
    assert client.get("/healthz").status_code == 200
    assert client.get("/readyz").status_code == 200
    assert client.get("/api/orders").status_code == 200
    cfg = client.get("/api/config")
    assert cfg.status_code == 200
    assert cfg.json()["iap_required"] is False


def test_iap_required_exempts_health_probes_and_rejects_missing_or_invalid_tokens(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    private_key, fake_req, kid = _generate_es256_iap_fixture(monkeypatch)
    monkeypatch.setenv("REQUIRE_IAP_JWT", "true")
    monkeypatch.setenv("IAP_EXPECTED_AUDIENCE", TEST_AUDIENCE)

    client = TestClient(app)

    # Health and readiness probes stay exempt so LB/Cloud Run probes never break.
    assert client.get("/healthz").status_code == 200
    assert client.get("/readyz").status_code == 200
    assert fake_req.urls == []

    # Missing header -> 401 across portal and API routes, still preserving security headers.
    for path in ("/", "/api/orders", "/api/config", "/api/agent/card"):
        resp = client.get(path)
        assert resp.status_code == 401, f"Expected 401 on {path}"
        assert resp.headers.get("x-content-type-options") == "nosniff"
        assert resp.headers.get("x-frame-options") == "SAMEORIGIN"

    assist_missing = client.post(
        "/api/agent/assist", json={"prompt": "Estado de la orden ORD-2026-1041?"}
    )
    assert assist_missing.status_code == 401

    # Malformed token -> 401
    bad_syntax = client.get(
        "/api/orders", headers={"x-goog-iap-jwt-assertion": "not-a-valid-jwt"}
    )
    assert bad_syntax.status_code == 401

    # Wrong signature key -> 401
    rogue_key = ec.generate_private_key(ec.SECP256R1())
    rogue_tok = _mint_iap_jwt(rogue_key, kid=kid)
    assert (
        client.get("/api/orders", headers={"x-goog-iap-jwt-assertion": rogue_tok}).status_code
        == 401
    )

    # Wrong audience -> 401
    wrong_aud = _mint_iap_jwt(
        private_key,
        kid=kid,
        audience="/projects/999999999999/global/backendServices/888888888888",
    )
    assert (
        client.get("/api/orders", headers={"x-goog-iap-jwt-assertion": wrong_aud}).status_code
        == 401
    )

    # Wrong issuer (standard OAuth token instead of IAP issuer) -> 401
    wrong_iss = _mint_iap_jwt(
        private_key, kid=kid, issuer="https://accounts.google.com"
    )
    assert (
        client.get("/api/orders", headers={"x-goog-iap-jwt-assertion": wrong_iss}).status_code
        == 401
    )

    # Expired token -> 401
    expired_tok = _mint_iap_jwt(private_key, kid=kid, exp_offset=-60)
    assert (
        client.get("/api/orders", headers={"x-goog-iap-jwt-assertion": expired_tok}).status_code
        == 401
    )

    # Missing email claim -> 401
    no_email_tok = _mint_iap_jwt(private_key, kid=kid, include_email=False)
    assert (
        client.get("/api/orders", headers={"x-goog-iap-jwt-assertion": no_email_tok}).status_code
        == 401
    )

    # Missing IAP_EXPECTED_AUDIENCE fails closed -> 401 even with an otherwise valid token
    monkeypatch.delenv("IAP_EXPECTED_AUDIENCE", raising=False)
    valid_tok = _mint_iap_jwt(private_key, kid=kid)
    assert (
        client.get("/api/orders", headers={"x-goog-iap-jwt-assertion": valid_tok}).status_code
        == 401
    )


def test_iap_valid_token_authenticates_and_prevents_principal_spoofing(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    private_key, fake_req, kid = _generate_es256_iap_fixture(monkeypatch)
    monkeypatch.setenv("REQUIRE_IAP_JWT", "true")
    monkeypatch.setenv("IAP_EXPECTED_AUDIENCE", f"{TEST_AUDIENCE},{SECOND_AUDIENCE}")

    verified_email = "dra.verificada@cymbal-health.example"
    token = _mint_iap_jwt(
        private_key, kid=kid, email=verified_email, audience=SECOND_AUDIENCE
    )

    client = TestClient(app)

    orders_resp = client.get(
        "/api/orders", headers={"x-goog-iap-jwt-assertion": token}
    )
    assert orders_resp.status_code == 200
    assert iap_auth.IAP_CERTS_URL in fake_req.urls

    # Spoofed payload.principal_email and raw x-goog-authenticated-user-email MUST be ignored!
    assist_resp = client.post(
        "/api/agent/assist",
        json={
            "prompt": "Cual es el estado de la orden ORD-2026-1041?",
            "principal_email": "attacker.spoofed@evil.example",
        },
        headers={
            "x-goog-iap-jwt-assertion": token,
            "x-goog-authenticated-user-email": "accounts.google.com:header.spoofed@evil.example",
        },
    )
    assert assist_resp.status_code == 200
    body = assist_resp.json()
    assert body["cloud_log_entry"]["principalEmail"] == verified_email
    assert verified_email in body["secops_udm_query"]
    assert "attacker.spoofed@evil.example" not in body["secops_udm_query"]
    assert "header.spoofed@evil.example" not in body["secops_udm_query"]


def test_config_and_agent_card_redact_infra_metadata_unless_authorized(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    secret_proj = "private-clinical-proj-42"
    secret_num = "987654321098"
    secret_bucket = f"cymbal-health-soportes-{secret_num}"
    secret_conn = f"{secret_proj}:europe-west1:cymbal-health-pg-main"

    monkeypatch.setenv("GCP_PROJECT_ID", secret_proj)
    monkeypatch.setenv("GCP_PROJECT_NUMBER", secret_num)
    monkeypatch.setenv("GCP_REGION", "europe-west1")
    monkeypatch.setenv("SOPORTES_BUCKET", secret_bucket)
    monkeypatch.setenv("DB_INSTANCE_CONNECTION_NAME", secret_conn)

    client = TestClient(app)

    # 1. Default unauthenticated (EXPOSE_INFRA_METADATA unset): all internal identifiers redacted
    cfg_raw = client.get("/api/config").text
    cfg = json.loads(cfg_raw)
    assert cfg["infra_metadata_redacted"] is True
    assert cfg["least_privilege"]["portal_sa"] == "[REDACTED]"
    assert cfg["least_privilege"]["supports_bucket"] == "[REDACTED]"
    assert cfg["least_privilege"]["db_auth"]["instance_connection_name"] == "[REDACTED]"
    assert cfg["least_privilege"]["vertex_search_datastore"]["projectId"] == "[REDACTED]"
    for sensitive in (secret_proj, secret_num, secret_bucket, secret_conn, ".iam.gserviceaccount.com"):
        assert sensitive not in cfg_raw

    for card_path in ("/api/agent/card", "/.well-known/agent.json"):
        card_raw = client.get(card_path).text
        card = json.loads(card_raw)
        assert card["infraMetadataRedacted"] is True
        assert card["hosting"]["serviceAccount"] == "[REDACTED]"
        assert card["guardrails"]["modelArmorTemplate"] == "[REDACTED]"
        assert card["datastores"]["supportsBucket"] == "[REDACTED]"
        for sensitive in (secret_proj, secret_num, secret_bucket, ".iam.gserviceaccount.com"):
            assert sensitive not in card_raw

    detail_resp = client.get("/api/orders/ORD-2026-1041").json()
    assert detail_resp["storage"]["bucket"] == "[REDACTED]"

    # 2. Explicit EXPOSE_INFRA_METADATA=true unlocks full metadata
    monkeypatch.setenv("EXPOSE_INFRA_METADATA", "true")
    cfg_open = client.get("/api/config").json()
    assert cfg_open["infra_metadata_redacted"] is False
    assert cfg_open["least_privilege"]["portal_sa"] == f"cymbal-health-portal-sa@{secret_proj}.iam.gserviceaccount.com"
    assert cfg_open["least_privilege"]["supports_bucket"] == secret_bucket
    assert cfg_open["least_privilege"]["db_auth"]["instance_connection_name"] == secret_conn

    card_open = client.get("/api/agent/card").json()
    assert card_open["infraMetadataRedacted"] is False
    assert secret_proj in card_open["hosting"]["serviceAccount"]
    assert secret_bucket == card_open["datastores"]["supportsBucket"]

    # 3. Verified IAP session unlocks full metadata even when EXPOSE_INFRA_METADATA=false
    monkeypatch.setenv("EXPOSE_INFRA_METADATA", "false")
    private_key, _, kid = _generate_es256_iap_fixture(monkeypatch)
    monkeypatch.setenv("REQUIRE_IAP_JWT", "true")
    monkeypatch.setenv("IAP_EXPECTED_AUDIENCE", TEST_AUDIENCE)
    token = _mint_iap_jwt(private_key, kid=kid)

    cfg_iap = client.get("/api/config", headers={"x-goog-iap-jwt-assertion": token}).json()
    assert cfg_iap["infra_metadata_redacted"] is False
    assert cfg_iap["least_privilege"]["supports_bucket"] == secret_bucket

    card_iap = client.get("/api/agent/card", headers={"x-goog-iap-jwt-assertion": token}).json()
    assert card_iap["infraMetadataRedacted"] is False
    assert card_iap["hosting"]["serviceAccount"] == f"cymbal-health-agent-sa@{secret_proj}.iam.gserviceaccount.com"


def test_gcp_region_fallbacks_are_interpolated_dynamically(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("GCP_PROJECT_ID", "eu-cymbal-demo")
    monkeypatch.setenv("GCP_REGION", "europe-west1")

    db_meta = get_iam_db_auth_metadata()
    assert db_meta["instance_connection_name"] == "eu-cymbal-demo:europe-west1:cymbal-health-pg-main"

    card = get_agent_registry_card(include_infra=True)
    assert card["hosting"]["region"] == "europe-west1"
    assert "/locations/europe-west1/templates/" in card["guardrails"]["modelArmorTemplate"]
    assert "/locations/europe-west1/deidentifyTemplates/" in card["guardrails"]["dlpDeidentifyTemplate"]

    inspection = inspect_and_sanitize_prompt("Cual es el estado de la orden ORD-2026-1041?")
    assert "/locations/europe-west1/templates/" in inspection.cloud_log_entry["modelArmorTemplate"]
    assert "/locations/europe-west1/deidentifyTemplates/" in inspection.cloud_log_entry["dlpDeidentifyTemplate"]


def test_exported_pdf_generator_builds_all_seed_orders() -> None:
    assert len(SEED_CLINICAL_ORDERS) == 7
    for order in SEED_CLINICAL_ORDERS:
        pdf_bytes = build_hospital_medical_pdf(order)
        assert pdf_bytes.startswith(b"%PDF-1.4")
        assert order["order_code"].encode("latin-1") in pdf_bytes


def test_public_repo_hygiene_zero_emojis_and_zero_internal_or_customer_leaks() -> None:
    binary_exts = {
        ".png",
        ".jpg",
        ".jpeg",
        ".pdf",
        ".zip",
        ".ico",
        ".woff",
        ".woff2",
        ".so",
        ".pyc",
        ".pyo",
        ".whl",
    }
    # Build forbidden tokens dynamically so this test module does not contain literals.
    forbidden_substrings = [
        "".join(("lin", "ktic")),
        "".join(("arg", "olis")),
        "".join(("alto", "strat")),
        "".join(("jmac", "iasc")),
        "".join(("5999", "79914124")),
        "".join(("136.68.", "248.10")),
        "".join(("wiz-", "adatest")),
    ]
    internal_go_link_re = re.compile(r"(?<![A-Za-z0-9_./-])go/[a-z0-9][a-z0-9_-]{2,}", re.IGNORECASE)
    base64_data_uri_re = re.compile(r"data:image/[^\"'\s)]+;base64,[A-Za-z0-9+/=]+")

    scanned = 0
    for file_path in REPO_ROOT.rglob("*"):
        if not file_path.is_file():
            continue
        if any(
            part in {".git", ".venv", "venv", ".terraform", "__pycache__", ".pytest_cache"}
            for part in file_path.parts
        ):
            continue
        if file_path.suffix.lower() in binary_exts:
            continue

        scanned += 1
        raw_text = file_path.read_text(encoding="utf-8")
        assert not EMOJI_REGEX.search(raw_text), f"Unicode emoji forbidden in {file_path}"

        text_for_leak_scan = (
            base64_data_uri_re.sub("data:image/redacted", raw_text)
            if file_path.suffix.lower() == ".svg"
            else raw_text
        )
        lowered = text_for_leak_scan.lower()
        for token in forbidden_substrings:
            assert token not in lowered, f"Forbidden public-repo token found in {file_path}"
        assert not internal_go_link_re.search(
            text_for_leak_scan
        ), f"Internal shortlink pattern found in {file_path}"

    assert scanned >= 25
