# tests/test_phase4_portal.py
import json
import sys
from pathlib import Path

from fastapi.testclient import TestClient

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

import api

client = TestClient(api.app)


def test_portal_root_returns_200_and_sentinelrecon_html():
    resp = client.get("/portal")
    assert resp.status_code == 200
    assert "text/html" in resp.headers.get("content-type", "")
    assert "SentinelRecon" in resp.text
    assert "Configurar 2FA Obligatorio" in resp.text
    assert "/portal/static/js/app.js" in resp.text
    # Cabeceras de seguridad presentes en el portal
    assert resp.headers.get("X-Content-Type-Options") == "nosniff"
    assert resp.headers.get("X-Frame-Options") == "DENY"
    assert resp.headers.get("Referrer-Policy") == "strict-origin-when-cross-origin"


def test_public_firebase_config_exposes_only_public_keys_and_never_secrets(monkeypatch):
    monkeypatch.setenv("FIREBASE_WEB_API_KEY", "AIzaSyPublicWebKeyExample123")
    monkeypatch.setenv("FIREBASE_AUTH_DOMAIN", "sentinelrecon-prod.firebaseapp.com")
    monkeypatch.setenv("FIREBASE_PROJECT_ID", "sentinelrecon-prod")
    monkeypatch.setenv("GEMINI_API_KEY", "SECRET-GEMINI-KEY-MUST-NOT-LEAK")
    monkeypatch.setenv("GMAIL_APP_PASSWORD", "SECRET-GMAIL-PASS-MUST-NOT-LEAK")
    monkeypatch.setenv("GOOGLE_APPLICATION_CREDENTIALS", "/secret/serviceAccountKey.json")

    resp = client.get("/api/v1/public/firebase-config")
    assert resp.status_code == 200
    body = resp.json()

    assert set(body.keys()) == {"apiKey", "authDomain", "projectId"}
    assert body["apiKey"] == "AIzaSyPublicWebKeyExample123"
    assert body["authDomain"] == "sentinelrecon-prod.firebaseapp.com"
    assert body["projectId"] == "sentinelrecon-prod"

    raw_body = json.dumps(body)
    assert "GEMINI_API_KEY" not in raw_body
    assert "SECRET-GEMINI-KEY-MUST-NOT-LEAK" not in raw_body
    assert "SECRET-GMAIL-PASS-MUST-NOT-LEAK" not in raw_body
    assert "serviceAccountKey" not in raw_body


def test_portal_static_js_files_return_200_and_enforce_security_invariants():
    resp_auth = client.get("/portal/static/js/auth.js")
    assert resp_auth.status_code == 200
    assert "TotpMultiFactorGenerator" in resp_auth.text
    assert "multiFactor" in resp_auth.text
    assert "localStorage" not in resp_auth.text

    resp_app = client.get("/portal/static/js/app.js")
    assert resp_app.status_code == 200
    assert "escapeHtml" in resp_app.text
    assert "/api/v1/dashboard/summary" in resp_app.text
    assert "localStorage" not in resp_app.text
