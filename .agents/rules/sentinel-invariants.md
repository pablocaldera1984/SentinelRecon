---
trigger: always_on
---

# SentinelRecon — Invariantes Arquitectónicos y de Seguridad (Obligatorios)

Todo cambio en `modules/`, `services/`, `routers/`, `core/`, `scripts/` y `tests/` debe respetar estos **6 invariantes innegociables**:

## 1. 100% Determinista (Cero IA)
- **Prohibido** importar o invocar LLMs, `google.genai`, `core/report_ai.py`, `core/cti_notifier.py` o APIs probabilísticas dentro de los escáneres (`modules/`), `services/active_checks.py`, `services/deterministic_engine.py` o `services/diff_engine.py`.
- Toda alerta o hallazgo debe ser 100% reproducible mediante reglas deterministas en Python y respaldado por evidencia técnica cruda verificable.

## 2. Solo Lectura Estricta
- **Prohibido** ejecutar fuerza bruta, *password spraying*, envío de credenciales, fuzzing masivo de rutas, payloads DAST (SQLi, XSS, RCE, LFI, SSRF), herramientas de fingerprinting activo invasivo (como `wafw00f` activo) o peticiones mutantes (`POST`, `PUT`, `PATCH`, `DELETE`) contra infraestructura de clientes.
- Los escáneres HTTP activos deben usar estrictamente `GET` (con cuerpo vacío), con únicamente dos excepciones estrictamente de solo lectura y no mutantes:
  - `HEAD` sobre `/actuator/heapdump` (0 bytes descargados).
  - `POST` sobre `/graphql` con `Content-Type: application/json` y cuerpo de solo lectura `{"query":"query{__typename}"}` (jamás `mutation`; introspección `__schema` deshabilitada por defecto).
- Límites duros por host:
  - **Rate limit:** `<= 5 RPS` por host.
  - **Timeout:** `<= 8s` por petición.
  - **Lectura máxima de cuerpo:** `256 KB` por respuesta (streaming acotado).
  - **Circuit breaker:** corte inmediato sobre el host ante respuestas HTTP `429` o `503`.

## 3. Compuerta de Autorización (DNS TXT / Contrato Superadmin) y Exclusión Wildcard
- Todo chequeo activo de solo lectura corre **únicamente** sobre dominios del tenant con `verification_status == "VERIFIED"` (y `status == "VERIFIED"`) y `active_scan_enabled == True`, autorizados mediante uno de dos métodos válidos:
  - `verification_method == "DNS_TXT"` (o dominios legacy verificados): sujeto a re-validación continua del registro DNS TXT de propiedad.
  - `verification_method == "CONTRACT_SIGNED"`: otorgado **exclusivamente** por Superadmin de plataforma (`platform_admin: true` + 2FA TOTP o CLI operativo con Firebase Admin SDK), con `contract_ref` obligatorio no vacío y evento inmutable `DOMAIN_VERIFIED_BY_CONTRACT` en `audit_logs`, sin exigir registro DNS TXT.
- Los chequeos **100% pasivos / registros públicos** (enumeración pasiva, detección Wildcard DNS, SPF/DMARC/CAA/DNSSEC, RDAP y CT Logs) pueden ejecutarse de inmediato en dominios `PENDING` sin enviar tráfico a la infraestructura del cliente.
- Todo activo marcado con `is_wildcard == True` debe omitirse de forma inmediata (**0 peticiones HTTP** a ramas Wildcard DNS).

## 4. Cero Retención de Secretos ni PII
- Jamás almacenar volcados completos, contraseñas, valores de cookies, tokens, claves API ni datos personales (PII) en Firestore.
- Toda evidencia técnica persistida debe cortarse a un máximo de **`4 KB`** y redactarse en memoria antes de persistir (`KEY=[REDACTED]`).

## 5. Alertas "Cero Exposición" y Aislamiento Multi-Tenant
- Ninguna notificación saliente (WhatsApp, email o webhook) puede contener dominios, subdominios, direcciones IP, puertos, CVEs ni códigos técnicos de hallazgos; solo severidad genérica, cantidad de eventos y enlace al portal 2FA.
- Toda lectura y escritura en Firestore debe estar estrictamente aislada bajo `tenants/{tenant_id}/...` derivado del token verificado con 2FA TOTP.

## 6. Licencias Permisivas y Cumplimiento Multi-País
- **Solo librerías bajo licencias permisivas:** MIT, Apache-2.0, BSD o ISC (estrictamente prohibido incorporar dependencias AGPL o GPL).
- **Prohibido hardcodear leyes de un solo país:** las referencias normativas dependen dinámicamente de `compliance_profile` del tenant (`GLOBAL` por defecto, `US_NIST_SOC2` o `CL_ANCI`). Las referencias a **Ley N° 21.663 / ANCI / Ley N° 21.719** se reservan exclusivamente cuando `compliance_profile == "CL_ANCI"`.
