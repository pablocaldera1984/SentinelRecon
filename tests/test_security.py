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
from scripts.bootstrap_tenant import bootstrap_tenant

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
        "tenant_role": "admin",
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
    assert body["tenant_role"] == "admin"
    assert body["role"] == "admin"
    assert body["ai_enabled"] is False
    mock_db.collection.assert_called_once_with("tenants")
    mock_db.collection.return_value.document.assert_called_once_with("agencia_piloto")


def test_me_prioritizes_tenant_role_and_supports_legacy_role_fallback():
    decoded_both = {
        "uid": "user-789",
        "email": "secops@agencia.cl",
        "tenant_id": "agencia_piloto",
        "tenant_role": "analyst",
        "role": "legacy_admin",
        "firebase": {"sign_in_second_factor": "totp"},
    }
    decoded_legacy_only = {
        "uid": "user-790",
        "email": "old@agencia.cl",
        "tenant_id": "agencia_piloto",
        "role": "auditor",
        "firebase": {"sign_in_second_factor": "totp"},
    }
    mock_snapshot = MagicMock()
    mock_snapshot.exists = False
    mock_db = MagicMock()
    mock_db.collection.return_value.document.return_value.get.return_value = mock_snapshot

    with patch("core.firebase_client.init_firebase_app"), \
         patch("api.get_firestore_client", return_value=mock_db):
        with patch("core.firebase_client.auth.verify_id_token", return_value=decoded_both):
            resp_both = client.get("/api/v1/me", headers={"Authorization": "Bearer tok-1"})
        assert resp_both.status_code == 200
        assert resp_both.json()["tenant_role"] == "analyst"

        with patch("core.firebase_client.auth.verify_id_token", return_value=decoded_legacy_only):
            resp_legacy = client.get("/api/v1/me", headers={"Authorization": "Bearer tok-2"})
        assert resp_legacy.status_code == 200
        assert resp_legacy.json()["tenant_role"] == "auditor"


def test_bootstrap_tenant_assigns_tenant_role_and_never_rol_or_role():
    mock_db = MagicMock()
    mock_user = MagicMock()
    mock_user.uid = "uid-tenant-001"
    mock_user.email = "ciso@agencia.cl"

    with patch("scripts.bootstrap_tenant.get_firestore_client", return_value=mock_db), \
         patch("scripts.bootstrap_tenant.auth.get_user_by_email", return_value=mock_user), \
         patch("scripts.bootstrap_tenant.auth.set_custom_user_claims") as mock_set_claims:
        result = bootstrap_tenant(
            tenant_id="agencia_piloto",
            name="Agencia Piloto",
            email="ciso@agencia.cl",
            tenant_role="admin",
            ai_enabled=False,
        )

    mock_set_claims.assert_called_once_with(
        "uid-tenant-001",
        {"tenant_id": "agencia_piloto", "tenant_role": "admin"},
    )
    assigned_claims = mock_set_claims.call_args.args[1]
    assert assigned_claims["tenant_role"] == "admin"
    assert "role" not in assigned_claims
    assert "rol" not in assigned_claims
    assert result["claims"] == {"tenant_id": "agencia_piloto", "tenant_role": "admin"}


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


def test_firestore_rules_hardening_for_shared_firebase_project():
    import re

    rules_text = (ROOT_DIR / "firestore.rules").read_text(encoding="utf-8")

    # 1. esAdmin() debe exigir email_verified == true y no bloquear Command Center con sign_in_second_factor
    es_admin_match = re.search(r"function\s+esAdmin\(\)\s*\{([^}]*)\}", rules_text, re.DOTALL)
    assert es_admin_match is not None
    es_admin_body = es_admin_match.group(1)
    assert "request.auth.token.email_verified == true" in es_admin_body
    assert "sign_in_second_factor" not in es_admin_body

    # 2. Helper esUsuarioCommandCenter() debe verificar existencia en /usuarios/{uid}
    cc_helper_match = re.search(
        r"function\s+esUsuarioCommandCenter\(\)\s*\{([^}]*)\}",
        rules_text,
        re.DOTALL,
    )
    assert cc_helper_match is not None
    assert "exists(/databases/$(database)/documents/usuarios/$(request.auth.uid))" in cc_helper_match.group(1)

    # 3. Sección 5 ya no debe tener reglas abiertas con request.auth != null
    assert "allow read, write: if request.auth != null;" not in rules_text
    assert "allow read: if request.auth != null;" not in rules_text

    tickets_match = re.search(r"match\s+/tickets_soporte/\{document\}\s*\{([^}]*)\}", rules_text, re.DOTALL)
    assert tickets_match is not None
    tickets_body = tickets_match.group(1)
    assert "esUsuarioCommandCenter()" in tickets_body
    assert "obtenerEmpresaUsuario() != null" in tickets_body
    assert "empresa_id" in tickets_body

    mensajes_match = re.search(r"match\s+/mensajes_admin/\{document\}\s*\{([^}]*)\}", rules_text, re.DOTALL)
    assert mensajes_match is not None
    assert "allow read: if esAdmin() || esUsuarioCommandCenter();" in mensajes_match.group(1)

    # 4. Sección 7 mantiene aislamiento multi-tenant estricto + 2FA TOTP y escritura denegada
    tenants_match = re.search(
        r"match\s+/tenants/\{tenantId\}/\{document=\*\*\}\s*\{([^}]*)\}",
        rules_text,
        re.DOTALL,
    )
    assert tenants_match is not None
    tenants_body = tenants_match.group(1)
    assert "request.auth.token.tenant_id == tenantId" in tenants_body
    assert "request.auth.token.firebase.sign_in_second_factor != null" in tenants_body
    assert "allow write: if false;" in tenants_body

    # 5. Colecciones de Sentinel Command Center preservadas intactas
    for collection_match in (
        "match /usuarios/{userId}",
        "match /contactos/{docId}",
        "match /auditoria_sandbox/{document}",
        "match /auditoria_global/{document}",
        "match /inventario_global/{document}",
        "match /config_empresas/{empresaId}",
        "match /tickets_hitl/{ticketId}",
        "match /vouchers/{voucherId}",
    ):
        assert collection_match in rules_text

