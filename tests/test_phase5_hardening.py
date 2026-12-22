# tests/test_phase5_hardening.py
import os
import re
import sys
from pathlib import Path
from unittest.mock import AsyncMock, patch

from fastapi.routing import APIRoute
from fastapi.testclient import TestClient

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

import api
from core.security import get_current_user_context, require_internal_api_key

client = TestClient(api.app)


def test_legacy_scan_and_cti_endpoints_reject_unauthenticated_in_production(monkeypatch):
    monkeypatch.setenv("ENVIRONMENT", "production")
    monkeypatch.setenv("ALLOW_DEV_MFA_BYPASS", "false")
    monkeypatch.setenv("INTERNAL_API_KEY", "super-secret-scheduler-key")

    resp_scan = client.post("/api/scan", json={"domain": "ejemplo.cl"})
    assert resp_scan.status_code in (401, 403)

    resp_cti = client.post("/api/cti/zero-hour-scan", json={"client_name": "Test"})
    assert resp_cti.status_code in (401, 403)

    # Clave interna incorrecta -> 403
    resp_wrong_key = client.post(
        "/api/cti/zero-hour-scan",
        json={"client_name": "Test"},
        headers={"X-Internal-API-Key": "wrong-key"},
    )
    assert resp_wrong_key.status_code == 403
    assert resp_wrong_key.json()["detail"] == "INVALID_INTERNAL_API_KEY"


def test_legacy_cti_endpoint_accepts_valid_internal_api_key_in_production(monkeypatch):
    monkeypatch.setenv("ENVIRONMENT", "production")
    monkeypatch.setenv("ALLOW_DEV_MFA_BYPASS", "false")
    monkeypatch.setenv("INTERNAL_API_KEY", "scheduler-key-prod-123")

    fake_sweep = {
        "timestamp_utc": "2026-12-21T00:00:00+00:00",
        "total_evaluated": 0,
        "actionable_p0_p1_count": 0,
        "actionable_alerts": [],
        "all_ranked_signals": [],
        "client_perimeter_profile": {},
    }

    with patch("api.run_zero_hour_cti_sweep", new_callable=AsyncMock, return_value=fake_sweep):
        resp = client.post(
            "/api/cti/zero-hour-scan",
            json={"client_name": "Cloud Scheduler"},
            headers={"X-Internal-API-Key": "scheduler-key-prod-123"},
        )

    assert resp.status_code == 200
    assert resp.json()["status"] == "ok"


def test_only_explicit_public_get_endpoints_lack_auth_dependency():
    allowed_public_gets = {
        "/",
        "/portal",
        "/portal/",
        "/api/v1/public/firebase-config",
        "/openapi.json",
        "/docs",
        "/docs/oauth2-redirect",
        "/redoc",
    }

    for route in api.app.routes:
        if not isinstance(route, APIRoute):
            continue
        if "GET" not in (route.methods or set()):
            continue
        if route.path in allowed_public_gets:
            continue

        dep_calls = [dep.call for dep in route.dependant.dependencies]
        assert any(
            call in (get_current_user_context, require_internal_api_key)
            for call in dep_calls
        ), (
            f"El endpoint GET {route.path} no está protegido con get_current_user_context ni require_internal_api_key"
        )


def test_dockerfile_uses_python_311_plus_and_non_root_user():
    dockerfile_text = (ROOT_DIR / "Dockerfile").read_text(encoding="utf-8")

    # Verifica imagen base Python 3.11+
    from_match = re.search(r"^FROM\s+python:(\d+)\.(\d+)", dockerfile_text, re.MULTILINE)
    assert from_match is not None, "Dockerfile debe usar imagen oficial python:3.11+"
    major, minor = int(from_match.group(1)), int(from_match.group(2))
    assert (major, minor) >= (3, 11), f"Versión de Python en Dockerfile insuficiente: {major}.{minor}"

    # Verifica usuario no-root
    user_matches = re.findall(r"^USER\s+(\S+)", dockerfile_text, re.MULTILINE)
    assert user_matches, "Dockerfile debe declarar un usuario no-root (USER ...)"
    assert user_matches[-1].lower() not in ("root", "0"), "El usuario final del contenedor no puede ser root"

    # Verifica copia explícita de carpetas runtime y arranque con ${PORT:-8080}
    for required_copy in ("frontend/", "core/", "modules/", "routers/", "services/", "api.py", "config.py"):
        assert required_copy in dockerfile_text
    assert "${PORT:-8080}" in dockerfile_text


def test_dockerignore_and_deploy_scripts_are_hardened_and_executable():
    dockerignore_text = (ROOT_DIR / ".dockerignore").read_text(encoding="utf-8")
    for pattern in (".git", "venv/", ".venv/", ".env", "tests/", "passive_inventory_*.txt", "reporte_*.html"):
        assert pattern in dockerignore_text

    nat_script = ROOT_DIR / "deploy" / "setup_static_egress_nat.sh"
    deploy_script = ROOT_DIR / "deploy" / "deploy_cloud_run.sh"
    assert nat_script.is_file() and os.access(nat_script, os.X_OK)
    assert deploy_script.is_file() and os.access(deploy_script, os.X_OK)

    deploy_content = deploy_script.read_text(encoding="utf-8")
    assert "--network=" in deploy_content
    assert "--subnet=" in deploy_content
    assert "--vpc-egress=all-traffic" in deploy_content
    assert "ENVIRONMENT=production" in deploy_content
    assert "ALLOW_DEV_MFA_BYPASS=false" in deploy_content
