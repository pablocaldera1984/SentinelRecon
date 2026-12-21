# core/firebase_client.py
import os
from typing import Any, Dict

import firebase_admin
from firebase_admin import auth, credentials, firestore


def init_firebase_app() -> firebase_admin.App:
    """Inicializa Firebase Admin SDK de forma idempotente.

    - Si existe GOOGLE_APPLICATION_CREDENTIALS en el entorno, carga ese archivo JSON de cuenta de servicio.
    - De lo contrario, utiliza Application Default Credentials (estándar en Cloud Run / GCP).
    """
    if firebase_admin._apps:
        return firebase_admin.get_app()

    creds_path = os.getenv("GOOGLE_APPLICATION_CREDENTIALS", "").strip()
    if creds_path:
        cred = credentials.Certificate(creds_path)
    else:
        cred = credentials.ApplicationDefault()

    return firebase_admin.initialize_app(cred)


def get_firestore_client():
    """Retorna el cliente de Cloud Firestore garantizando inicialización idempotente."""
    init_firebase_app()
    return firestore.client()


def verify_firebase_token(id_token: str, check_revoked: bool = True) -> Dict[str, Any]:
    """Verifica un Firebase ID Token (con chequeo de revocación por defecto) y retorna sus claims."""
    init_firebase_app()
    return auth.verify_id_token(id_token, check_revoked=check_revoked)
