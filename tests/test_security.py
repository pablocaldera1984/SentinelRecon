# tests/test_security.py
import sys
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest
from fastapi.testclient import TestClient

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

import api
from core.security import validate_security_settings

client = TestClient(api.app)


def test_me_without_token_returns_401_or_403():
    response = client.get("/api/v1/me")
    assert response.status_code in (401, 403)


def test_me_with_invalid_or_expired_token_returns_401():
    with patch("core.firebase_client.init_firebase_app"), \
         patch("core.firebase_client.auth.verify_id_token", side_effect=ValueError("Token expired")) as mock_verify:
        response = client.get(
            "/api/v1/me",
            headers={"Authorization": "Bearer expired-or-invalid-token"},
        )

    mock_verify.assert_called_once_with("expired-or-invalid-token", check_revoked=True)
    assert response.status_code == 401


def test_me_without_second_factor_returns_403_mfa_required():
    decoded_no_mfa = {
        "uid": "user-123",
        "email": "admin@agencia.cl",
        "tenant_id": "agencia_piloto",
        "role": "admin",
        "firebase": {"sign_in_provider": "password"},
    }
    with patch("core.firebase_client.init_firebase_app"), \
         patch("core.firebase_client.auth.verify_id_token", return_value=decoded_no_mfa) as mock_verify:
        response = client.get(
            "/api/v1/me",
            headers={"Authorization": "Bearer valid-token-no-mfa"},
        )

    mock_verify.assert_called_once_with("valid-token-no-mfa", check_revoked=True)
    assert response.status_code == 403
    assert response.json()["detail"] == "MFA_REQUIRED"


def test_me_with_totp_without_tenant_returns_403_tenant_not_assigned():
    decoded_no_tenant = {
        "uid": "user-123",
        "email": "admin@agencia.cl",
        "role": "admin",
        "firebase": {"sign_in_second_factor": "totp"},
    }
    with patch("core.firebase_client.init_firebase_app"), \
         patch("core.firebase_client.auth.verify_id_token", return_value=decoded_no_tenant):
        response = client.get(
            "/api/v1/me",
            headers={"Authorization": "Bearer valid-token-no-tenant"},
        )

    assert response.status_code == 403
    assert response.json()["detail"] == "TENANT_NOT_ASSIGNED"


def test_me_with_valid_totp_and_tenant_returns_200():
    decoded_valid = {
        "uid": "user-123",
        "email": "admin@agencia.cl",
        "tenant_id": "agencia_piloto",
        "role": "admin",
        "firebase": {"sign_in_second_factor": "totp"},
    }
    mock_snapshot = MagicMock()
    mock_snapshot.exists = True
    mock_snapshot.to_dict.return_value = {
        "name": "Agencia Piloto",
        "ai_enabled": False,
        "status": "ACTIVE",
    }
    mock_db = MagicMock()
    mock_db.collection.return_value.document.return_value.get.return_value = mock_snapshot

    with patch("core.firebase_client.init_firebase_app"), \
         patch("core.firebase_client.auth.verify_id_token", return_value=decoded_valid), \
         patch("api.get_firestore_client", return_value=mock_db):
        response = client.get(
            "/api/v1/me",
            headers={"Authorization": "Bearer valid-totp-token"},
        )

    assert response.status_code == 200
    body = response.json()
    assert body["uid"] == "user-123"
    assert body["email"] == "admin@agencia.cl"
    assert body["tenant_id"] == "agencia_piloto"
    assert body["role"] == "admin"
    assert body["ai_enabled"] is False
    mock_db.collection.assert_called_once_with("tenants")
    mock_db.collection.return_value.document.assert_called_once_with("agencia_piloto")


def test_me_defaults_ai_enabled_false_when_tenant_doc_missing():
    decoded_valid = {
        "uid": "user-456",
        "email": "analyst@agencia.cl",
        "tenant_id": "agencia_piloto",
        "role": "analyst",
        "firebase": {"sign_in_second_factor": "totp"},
    }
    mock_snapshot = MagicMock()
    mock_snapshot.exists = False
    mock_db = MagicMock()
    mock_db.collection.return_value.document.return_value.get.return_value = mock_snapshot

    with patch("core.firebase_client.init_firebase_app"), \
         patch("core.firebase_client.auth.verify_id_token", return_value=decoded_valid), \
         patch("api.get_firestore_client", return_value=mock_db):
        response = client.get(
            "/api/v1/me",
            headers={"Authorization": "Bearer valid-totp-token"},
        )

    assert response.status_code == 200
    assert response.json()["ai_enabled"] is False


def test_security_headers_present_in_responses():
    resp_health = client.get("/")
    assert resp_health.status_code == 200
    assert resp_health.headers.get("X-Content-Type-Options") == "nosniff"
    assert resp_health.headers.get("X-Frame-Options") == "DENY"
    assert resp_health.headers.get("Referrer-Policy") == "strict-origin-when-cross-origin"

    resp_unauth = client.get("/api/v1/me")
    assert resp_unauth.headers.get("X-Content-Type-Options") == "nosniff"
    assert resp_unauth.headers.get("X-Frame-Options") == "DENY"
    assert resp_unauth.headers.get("Referrer-Policy") == "strict-origin-when-cross-origin"


def test_production_mfa_bypass_raises_runtime_error(monkeypatch):
    monkeypatch.setenv("ENVIRONMENT", "production")
    monkeypatch.setenv("ALLOW_DEV_MFA_BYPASS", "true")
    with pytest.raises(RuntimeError):
        validate_security_settings()


def test_production_cors_never_allows_wildcard(monkeypatch):
    monkeypatch.setenv("ENVIRONMENT", "production")
    monkeypatch.setenv("ALLOWED_ORIGINS", "*,https://app.global365.cl")
    origins = api._get_allowed_origins()
    assert "*" not in origins
    assert origins == ["https://app.global365.cl"]
