# tests/conftest.py
"""Aislamiento de variables de entorno de notificaciones para pruebas 100% offline y deterministas."""
import pytest


@pytest.fixture(autouse=True)
def _isolate_notification_env_from_local_dotenv(monkeypatch):
    """Evita que secretos del archivo .env local (cargado por load_dotenv()) alteren tests offline."""
    for var_name in (
        "RESEND_API_KEY",
        "ALERT_FROM_EMAIL",
        "PORTAL_BASE_URL",
        "SENTINEL_WHATSAPP_ENDPOINT",
    ):
        monkeypatch.delenv(var_name, raising=False)
