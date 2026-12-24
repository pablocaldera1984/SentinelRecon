# services/deterministic_engine.py
"""Motor de clasificación y remediación 100% determinista (Garantía Cero IA por defecto)."""
from typing import Any, Dict, List, Optional

from modules.ctem_prioritizer import prioritize_finding
from modules.threat_intel_feeds import ThreatIntelIndex

VALID_SEVERITIES = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")
VALID_CATEGORIES = (
    "DANGLING_IP",
    "SSL_TLS",
    "DNS_EXPOSURE",
    "SHADOW_SUBDOMAIN",
    "PORT_EXPOSURE",
    "AUTH_SURFACE",
    "SHADOW_API",
    "SHADOW_AI",
    "SUPPLY_CHAIN",
)

VALID_COMPLIANCE_PROFILES = ("GLOBAL", "US_NIST_SOC2", "CL_ANCI")
DEFAULT_COMPLIANCE_PROFILE = "GLOBAL"

MEDIUM_AUTH_EXACT_RECOMMENDATION = (
    "Verificar 2FA obligatorio, habilitar rate limiting y restringir acceso por IP o WAF"
)


def normalize_compliance_profile(raw_profile: Any) -> str:
    """Normaliza compliance_profile a uno de (GLOBAL, US_NIST_SOC2, CL_ANCI); default GLOBAL."""
    val = str(raw_profile or "").strip().upper()
    if val in VALID_COMPLIANCE_PROFILES:
        return val
    return DEFAULT_COMPLIANCE_PROFILE


def get_tenant_compliance_profile(db: Any, tenant_id: str) -> str:
    """Lee tenants/{tenant_id}.compliance_profile en Firestore; default GLOBAL si falta."""
    clean_tenant_id = (tenant_id or "").strip()
    if not clean_tenant_id:
        return DEFAULT_COMPLIANCE_PROFILE

    try:
        snapshot = db.collection("tenants").document(clean_tenant_id).get()
        if not snapshot.exists:
            return DEFAULT_COMPLIANCE_PROFILE
        data = snapshot.to_dict() or {}
        return normalize_compliance_profile(data.get("compliance_profile"))
    except Exception:
        return DEFAULT_COMPLIANCE_PROFILE


def is_ai_allowed(db: Any, tenant_id: str) -> bool:
    """Lee tenants/{tenant_id} y retorna True únicamente si ai_enabled is True."""
    clean_tenant_id = (tenant_id or "").strip()
    if not clean_tenant_id:
        return False

    try:
        snapshot = db.collection("tenants").document(clean_tenant_id).get()
        if not snapshot.exists:
            return False
        data = snapshot.to_dict() or {}
        return data.get("ai_enabled") is True
    except Exception:
        return False


def _normalize_severity(raw_severity: Any, default: str = "MEDIUM") -> str:
    sev = str(raw_severity or "").strip().upper()
    if sev in VALID_SEVERITIES:
        return sev
    return default


def _infer_category(code: str, raw_category: Any) -> str:
    cat = str(raw_category or "").strip().upper()
    if cat in VALID_CATEGORIES:
        return cat

    c = code.upper()
    if any(k in c for k in ("SHADOW_AI_UNAUTH", "OLLAMA", "VLLM", "MLFLOW", "JUPYTER")):
        return "SHADOW_AI"
    if any(k in c for k in ("DEAD_SCRIPT", "MISSING_SRI", "SUPPLY_CHAIN")):
        return "SUPPLY_CHAIN"
    if "DATA_SERVICE_UNAUTH" in c:
        return "PORT_EXPOSURE"
    if any(k in c for k in ("ENV_FILE", "GIT_HEAD", "ACTUATOR", "OPENAPI", "GRAPHQL", "SWAGGER")):
        return "SHADOW_API"
    if any(k in c for k in ("AUTH", "BASIC_AUTH", "ORIGIN_IP_BYPASS", "LOGIN", "PANEL")):
        return "AUTH_SURFACE"
    if any(k in c for k in ("DANGLING", "TAKEOVER", "REDIRECT")):
        return "DANGLING_IP"
    if any(k in c for k in ("SSL", "TLS", "CERT", "HTTP_SECURITY", "HTTP_SERVER")):
        return "SSL_TLS"
    if any(k in c for k in ("DNS", "SPF", "DMARC", "DKIM", "RBL", "CAA", "DOMAIN_EXPIRING")):
        return "DNS_EXPOSURE"
    if any(k in c for k in ("PORT", "RDP", "SMB", "SSH", "SHADOW_AI")):
        return "PORT_EXPOSURE"
    return "SHADOW_SUBDOMAIN"


def _resolve_compliance_reference(
    category: str,
    code: str,
    compliance_profile: str,
) -> str:
    """Resuelve referencias normativas estrictamente según compliance_profile del tenant.

    - GLOBAL y US_NIST_SOC2: únicamente estándares internacionales (OWASP, NIST CSF, CISA KEV, SOC 2),
      sin ninguna mención a legislación chilena.
    - CL_ANCI: referencias a Ley N° 21.663 / ANCI / Ley N° 21.719.
    """
    profile = normalize_compliance_profile(compliance_profile)
    cat = category if category in VALID_CATEGORIES else "SHADOW_SUBDOMAIN"
    c = (code or "").upper()

    if profile == "CL_ANCI":
        cl_map = {
            "AUTH_SURFACE": (
                "Ley N° 21.663 (Art. 8 Gestión de Riesgos, 9 Básicos ANCI #5 Asegurar Redes y #8 Uso de MFA) "
                "y Ley N° 21.719."
            ),
            "DANGLING_IP": (
                "Ley N° 21.663 (Art. 8 Gestión de Riesgos y 9 Básicos ANCI #5 Asegurar Redes) "
                "y Ley N° 21.719 (Prevención de suplantación y fuga de datos)."
            ),
            "SSL_TLS": (
                "Ley N° 21.663 (9 Básicos ANCI #5 Asegurar Redes) "
                "y Ley N° 21.719 (Seguridad de datos en tránsito)."
            ),
            "DNS_EXPOSURE": (
                "Ley N° 21.663 (Art. 8 Gestión de Riesgos y 9 Básicos ANCI #5 Asegurar Redes) "
                "— Prevención de suplantación y disponibilidad."
            ),
            "PORT_EXPOSURE": (
                "Ley N° 21.663 (Art. 8 Gestión de Riesgos y 9 Básicos ANCI #5 Asegurar Redes) y Ley N° 21.719."
            ),
            "SHADOW_SUBDOMAIN": (
                "Ley N° 21.663 (Art. 8 Inventario de Activos y 9 Básicos ANCI #1 Actualizar Periódicamente)."
            ),
            "SHADOW_API": (
                "Ley N° 21.663 (Art. 8 Gestión de Riesgos y 9 Básicos ANCI #5 Asegurar Redes) "
                "y Ley N° 21.719 (Prevención de exposición de configuración y APIs)."
            ),
            "SHADOW_AI": (
                "Ley N° 21.663 (Art. 8 Gestión de Riesgos y 9 Básicos ANCI #5 Asegurar Redes) "
                "y Ley N° 21.719 (Gobernanza de modelos de IA y protección de datos)."
            ),
            "SUPPLY_CHAIN": (
                "Ley N° 21.663 (Art. 8 Gestión de Riesgos en Terceros / Cadena de Suministro) "
                "y Ley N° 21.719 (Integridad de aplicaciones web)."
            ),
        }
        return cl_map[cat]

    if profile == "US_NIST_SOC2":
        us_map = {
            "AUTH_SURFACE": (
                "NIST CSF 2.0 (PR.AA-01/03 Identity & Access Control), SOC 2 (CC6.1 / CC6.6), "
                "OWASP ASVS V2 & CISA KEV Hardening."
            ),
            "DANGLING_IP": (
                "NIST CSF 2.0 (ID.AM-01 / PR.IR-01), SOC 2 (CC6.6 / CC7.1), "
                "OWASP Subdomain Takeover Prevention."
            ),
            "SSL_TLS": (
                "NIST CSF 2.0 (PR.DS-02 Data in Transit), SOC 2 (CC6.7), "
                "OWASP TLS & Secure Headers (RFC 6797)."
            ),
            "DNS_EXPOSURE": (
                "NIST CSF 2.0 (PR.IR-01), SOC 2 (CC6.6 Boundary Protection), "
                "OWASP Email & DNS Authentication (SPF/DMARC/DNSSEC)."
            ),
            "PORT_EXPOSURE": (
                "NIST CSF 2.0 (PR.IR-01 Network Integrity), SOC 2 (CC6.6), "
                "CISA KEV & External Attack Surface Hardening."
            ),
            "SHADOW_SUBDOMAIN": (
                "NIST CSF 2.0 (ID.AM-01/02 Asset Inventory), SOC 2 (CC7.1 Continuous Monitoring), OWASP ASM."
            ),
            "SHADOW_API": (
                "OWASP API Security Top 10 (API8/API9), OWASP ASVS (V14 Configuration), "
                "NIST CSF 2.0 (ID.AM / PR.PS-01) & SOC 2 (CC6.6 / CC6.7)."
            ),
            "SHADOW_AI": (
                "OWASP Top 10 for LLM Applications, NIST AI RMF / NIST CSF 2.0 (PR.AA / PR.IR-01) "
                "& SOC 2 (CC6.1 / CC6.6)."
            ),
            "SUPPLY_CHAIN": (
                "W3C Subresource Integrity (SRI), OWASP ASVS (V14.2 Dependency & Integrity), "
                "NIST CSF 2.0 (GV.SC Supply Chain) & SOC 2 (CC6.6 / CC9.2)."
            ),
        }
        return us_map[cat]

    # Perfil GLOBAL (estándares internacionales, cero leyes locales)
    if c in ("HTTP_SECURITY_HEADERS_MISSING", "HTTP_SERVER_BANNER_EXPOSED"):
        return "OWASP Secure Headers Project, OWASP ASVS (V14) & NIST CSF 2.0 (PR.DS / PR.IR)."
    if c == "HTTP_BASIC_AUTH_EXPOSED":
        return "OWASP ASVS (V2 Authentication / MFA), RFC 7617, NIST CSF 2.0 (PR.AA) & SOC 2 (CC6.1)."
    if c == "ORIGIN_IP_BYPASS_CONFIRMED":
        return "OWASP Edge/WAF Bypass Prevention, NIST CSF 2.0 (PR.IR-01), SOC 2 (CC6.6) & CISA Edge Hardening."
    if c == "CLOUD_IP_TAKEOVER":
        return "RFC 9525 (TLS SAN dNSName Identity), OWASP WSTG (Subdomain Takeover), NIST CSF 2.0 (ID.AM / PR.IR) & SOC 2 (CC6.6)."
    if c in ("DANGLING_NS", "DANGLING_CNAME_TAKEOVER", "DANGLING_CNAME_MITIGATED", "DANGLING_MX"):
        return "OWASP WSTG (Subdomain & DNS Takeover), NIST CSF 2.0 (ID.AM-01 / PR.IR-01) & SOC 2 (CC6.6)."

    global_map = {
        "AUTH_SURFACE": (
            "OWASP ASVS (V2 Authentication & V4 Access Control), NIST CSF 2.0 (PR.AA), "
            "SOC 2 (CC6.1 / CC6.6) & RFC 6797."
        ),
        "DANGLING_IP": (
            "OWASP WSTG (Subdomain Takeover), NIST CSF 2.0 (ID.AM / PR.IR) & SOC 2 (CC6.6)."
        ),
        "SSL_TLS": (
            "OWASP Transport Layer Security Cheat Sheet, RFC 6797 (HSTS), "
            "NIST CSF 2.0 (PR.DS) & SOC 2 (CC6.7)."
        ),
        "DNS_EXPOSURE": (
            "OWASP Email & DNS Security Best Practices (RFC 7208/7489), NIST CSF 2.0 (PR.IR) & SOC 2 (CC6.6)."
        ),
        "PORT_EXPOSURE": (
            "CISA KEV & External Exposure Hardening, OWASP Attack Surface Reduction, "
            "NIST CSF 2.0 (PR.IR) & SOC 2 (CC6.6)."
        ),
        "SHADOW_SUBDOMAIN": (
            "OWASP Attack Surface Management, NIST CSF 2.0 (ID.AM Asset Management) & SOC 2 (CC7.1)."
        ),
        "SHADOW_API": (
            "OWASP API Security Top 10 (API8 Security Misconfiguration / API9 Improper Inventory), "
            "OWASP ASVS (V14), NIST CSF 2.0 (PR.PS / ID.AM) & SOC 2 (CC6.6)."
        ),
        "SHADOW_AI": (
            "OWASP Top 10 for LLM Applications, NIST AI RMF, NIST CSF 2.0 (ID.AM / PR.AA) & SOC 2 (CC6.6)."
        ),
        "SUPPLY_CHAIN": (
            "W3C Subresource Integrity (SRI), OWASP Client-Side Supply Chain Security, "
            "NIST CSF 2.0 (GV.SC) & SOC 2 (CC6.6)."
        ),
    }
    return global_map[cat]


def _build_rule_payload(
    code: str,
    target: str,
    evidence: Dict[str, Any],
    raw_finding: Dict[str, Any],
    compliance_profile: str,
) -> Dict[str, Any]:
    c = code.upper()

    # =====================================================================
    # Fase A: Superficie de Autenticación, WAF/Rate-Limit y Origin IP Bypass
    # =====================================================================

    if c == "AUTH_EXPOSED_OVER_HTTP":
        paths = ", ".join(evidence.get("http_paths") or ["/"])
        panels = ", ".join(evidence.get("detected_panels") or [])
        panel_note = f" (paneles: {panels})" if panels else ""
        return {
            "title": "Superficie de Autenticación Expuesta sobre HTTP sin Cifrado",
            "severity": "HIGH",
            "category": "AUTH_SURFACE",
            "deterministic_summary": (
                raw_finding.get("summary")
                or (
                    f"El activo '{target}' expone autenticación o acceso administrativo sobre HTTP en texto claro "
                    f"en rutas [{paths}]{panel_note}, permitiendo interceptación de credenciales en tránsito."
                )
            ),
            "remediation_steps": [
                f"Forzar redirección permanente HTTP 301/308 hacia HTTPS en '{target}' y deshabilitar login sobre puerto 80.",
                "Habilitar Strict-Transport-Security (HSTS) sobre HTTPS con max-age >= 31536000.",
                "Verificar 2FA obligatorio, habilitar rate limiting y restringir acceso por IP o WAF.",
            ],
            "compliance_reference": _resolve_compliance_reference("AUTH_SURFACE", c, compliance_profile),
        }

    if c == "HTTP_BASIC_AUTH_EXPOSED":
        paths = ", ".join(evidence.get("basic_auth_paths") or ["/"])
        return {
            "title": "HTTP Basic Auth Expuesto a Internet (Sin Soporte Nativo de 2FA)",
            "severity": "HIGH",
            "category": "AUTH_SURFACE",
            "deterministic_summary": (
                raw_finding.get("summary")
                or (
                    f"El activo '{target}' responde 401 con desafío WWW-Authenticate: Basic en [{paths}]. "
                    "HTTP Basic Auth sin soporte nativo de 2FA expone el acceso a relleno de credenciales y phishing."
                )
            ),
            "remediation_steps": [
                f"Reemplazar HTTP Basic Auth en '{target}' por autenticación federada SSO (OIDC/SAML) con 2FA/MFA obligatorio.",
                "Mientras se migra, restringir el acceso mediante VPN, Zero Trust Proxy o listas de IPs autorizadas en el WAF.",
                "Asegurar que el acceso solo opere sobre HTTPS con HSTS habilitado.",
            ],
            "compliance_reference": _resolve_compliance_reference("AUTH_SURFACE", c, compliance_profile),
        }

    if c == "ORIGIN_IP_BYPASS_CONFIRMED":
        origin_ip = evidence.get("origin_ip") or "IP de origen"
        cdn_provider = evidence.get("waf_cdn_provider") or "CDN/WAF"
        return {
            "title": f"Origin IP Bypass Confirmado (Evade {cdn_provider})",
            "severity": "HIGH",
            "category": "AUTH_SURFACE",
            "deterministic_summary": (
                raw_finding.get("summary")
                or (
                    f"El servidor de origen ({origin_ip}) respondió directamente a 'GET /' con Host '{target}' "
                    f"sin pasar por {cdn_provider}, permitiendo evadir reglas WAF y límites de tasa perimetrales."
                )
            ),
            "remediation_steps": [
                f"Restringir en el firewall / Security Group de '{origin_ip}' los puertos 80/443 exclusivamente a los rangos IP oficiales de {cdn_provider}.",
                "Habilitar Authenticated Origin Pulls (mTLS) o validar una cabecera secreta inyectada por el CDN en el origen.",
                "Rotar la IP pública del servidor de origen tras aplicar el bloqueo si estuvo expuesta históricamente en DNS/SPF.",
            ],
            "compliance_reference": _resolve_compliance_reference("AUTH_SURFACE", c, compliance_profile),
        }

    if c == "AUTH_LOCAL_NO_WAF_OR_RATELIMIT":
        auth_type = evidence.get("auth_type") or "local_only"
        paths = ", ".join(evidence.get("https_paths") or ["/"])
        return {
            "title": "Portal de Login Expuesto Directamente sin WAF/CDN ni Rate Limiting Visible",
            "severity": "MEDIUM",
            "category": "AUTH_SURFACE",
            "deterministic_summary": (
                raw_finding.get("summary")
                or (
                    f"El activo '{target}' expone autenticación '{auth_type}' sobre HTTPS en [{paths}] "
                    "sin WAF/CDN visible y sin cabeceras declarativas de rate limiting "
                    "(señal de postura; no prueba concluyente de ausencia en capa de red)."
                )
            ),
            "remediation_steps": [
                MEDIUM_AUTH_EXACT_RECOMMENDATION,
                f"Colocar '{target}' detrás de un WAF/CDN con protección anti-bot y reglas de bloqueo ante intentos repetidos.",
                "Evaluar migración hacia inicio de sesión exclusivamente SSO (OIDC/SAML) deshabilitando contraseñas locales.",
            ],
            "compliance_reference": _resolve_compliance_reference("AUTH_SURFACE", c, compliance_profile),
        }

    if c == "AUTH_SURFACE_INVENTORY":
        auth_type = evidence.get("auth_type") or "sso_only"
        waf_label = evidence.get("waf_cdn_provider") or "sin WAF/CDN visible"
        panels = ", ".join(evidence.get("detected_panels") or [])
        sev_default = "LOW" if (panels and auth_type in ("local_only", "hybrid")) else "INFO"
        return {
            "title": (
                f"Inventario de Panel Administrativo Protegido ({panels})"
                if panels
                else f"Inventario de Superficie de Autenticación ({auth_type})"
            ),
            "severity": _normalize_severity(raw_finding.get("severity"), default=sev_default),
            "category": "AUTH_SURFACE",
            "deterministic_summary": (
                raw_finding.get("summary")
                or (
                    f"Se inventarió superficie de autenticación '{auth_type}' sobre HTTPS en '{target}' "
                    f"(blindaje observado: {waf_label})."
                )
            ),
            "remediation_steps": [
                f"Mantener inventariada la superficie de autenticación en '{target}' y confirmar que 2FA/MFA siga siendo obligatorio.",
                "Revisar periódicamente que el panel solo sea accesible para los perfiles autorizados.",
            ],
            "compliance_reference": _resolve_compliance_reference("AUTH_SURFACE", c, compliance_profile),
        }

    # =====================================================================
    # Fase E: Shadow AI, Servicios de Datos Sin Auth y Cadena de Suministro SRI
    # =====================================================================

    if c == "SHADOW_AI_UNAUTH_EXPOSED":
        svc = evidence.get("service") or "Servicio de IA"
        port_num = evidence.get("port")
        port_txt = f":{port_num}" if port_num else ""
        return {
            "title": f"Servicio Shadow AI Expuesto Sin Autenticación ({svc}{port_txt})",
            "severity": "CRITICAL",
            "category": "SHADOW_AI",
            "deterministic_summary": (
                raw_finding.get("summary")
                or (
                    f"Se detectó una instancia de {svc} accesible públicamente sin autenticación en "
                    f"'{target}{port_txt}', exponiendo modelos, experimentos o ejecución interactiva."
                )
            ),
            "remediation_steps": [
                f"Restringir de inmediato el acceso a '{target}{port_txt}' mediante firewall/VPC privada o VPN (bloquear 0.0.0.0/0).",
                f"Habilitar autenticación robusta (reverse proxy con SSO/2FA o tokens obligatorios) frente a {svc}.",
                "Registrar el servicio en el inventario oficial de IA corporativa y monitorear uso no autorizado.",
            ],
            "compliance_reference": _resolve_compliance_reference("SHADOW_AI", c, compliance_profile),
        }

    if c == "DATA_SERVICE_UNAUTH_EXPOSED":
        svc = evidence.get("service") or "Servicio de Datos"
        port_num = evidence.get("port")
        bucket_url = evidence.get("bucket_url")
        target_label = bucket_url or (f"{target}:{port_num}" if port_num else target)
        return {
            "title": f"Servicio de Datos Expuesto Sin Autenticación ({svc})",
            "severity": "CRITICAL",
            "category": "PORT_EXPOSURE",
            "deterministic_summary": (
                raw_finding.get("summary")
                or (
                    f"El servicio de datos {svc} en '{target_label}' respondió positivamente a una sonda "
                    "de solo lectura sin exigir autenticación."
                )
            ),
            "remediation_steps": (
                [
                    f"Deshabilitar inmediatamente el acceso público y el listado anónimo (Block Public Access / IAM privado) en '{bucket_url}'.",
                    "Auditar logs de acceso del bucket para identificar descargas o listados no autorizados.",
                ]
                if bucket_url
                else [
                    f"Bloquear inmediatamente el puerto {port_num}/TCP de {svc} desde internet (0.0.0.0/0) y mover el servicio a red privada.",
                    f"Habilitar autenticación obligatoria y cifrado TLS en {svc} (ACL/contraseña fuerte en Redis, auth/RBAC en MongoDB y Elasticsearch).",
                    "Auditar accesos recientes y verificar el cierre mediante re-escaneo determinista.",
                ]
            ),
            "compliance_reference": _resolve_compliance_reference("PORT_EXPOSURE", c, compliance_profile),
        }

    if c == "DEAD_SCRIPT_INFRASTRUCTURE_HIJACKING":
        dead_dom = evidence.get("script_domain") or "dominio externo inexistente"
        return {
            "title": f"Secuestro Potencial de Script Externo sin SRI ({dead_dom} — NXDOMAIN)",
            "severity": "CRITICAL",
            "category": "SUPPLY_CHAIN",
            "deterministic_summary": (
                raw_finding.get("summary")
                or (
                    f"El activo '{target}' incluye etiquetas <script src> sin integridad SRI apuntando al dominio "
                    f"inexistente '{dead_dom}' (NXDOMAIN), permitiendo ejecución de código arbitrario en navegadores si el dominio es registrado por terceros."
                )
            ),
            "remediation_steps": [
                f"Eliminar de inmediato las referencias <script> hacia '{dead_dom}' en el HTML y plantillas de '{target}'.",
                "Alojar dependencias JavaScript críticas en infraestructura propia o aplicar Subresource Integrity (integrity='sha384-...' crossorigin='anonymous').",
                "Endurecer la cabecera Content-Security-Policy (script-src) removiendo dominios obsoletos.",
            ],
            "compliance_reference": _resolve_compliance_reference("SUPPLY_CHAIN", c, compliance_profile),
        }

    if c == "EXTERNAL_SCRIPT_MISSING_SRI":
        missing_count = evidence.get("missing_sri_count") or "múltiples"
        domains_str = ", ".join((evidence.get("script_domains") or [])[:5]) or "terceros"
        return {
            "title": "Scripts Externos de Terceros Sin Subresource Integrity (SRI)",
            "severity": _normalize_severity(raw_finding.get("severity"), default="LOW"),
            "category": "SUPPLY_CHAIN",
            "deterministic_summary": (
                raw_finding.get("summary")
                or (
                    f"El activo '{target}' carga {missing_count} script(s) de terceros ({domains_str}) "
                    "sin atributo integrity válido (sha256/sha384/sha512) y crossorigin."
                )
            ),
            "remediation_steps": [
                f"Agregar atributos integrity ('sha384-...') y crossorigin='anonymous' a los scripts estáticos cargados desde terceros en '{target}'.",
                "Fijar versiones inmutables (pinning) o auto-alojar librerías críticas y definir una política Content-Security-Policy (script-src) estricta.",
            ],
            "compliance_reference": _resolve_compliance_reference("SUPPLY_CHAIN", c, compliance_profile),
        }

    # =====================================================================
    # Fase D: Shadow APIs y Endpoints de Depuración (SimHash Anti-Soft-404)
    # =====================================================================

    if c == "ENV_FILE_EXPOSED":
        keys_count = evidence.get("detected_keys_count") or "múltiples"
        return {
            "title": "Archivo de Configuración /.env Expuesto Públicamente",
            "severity": "CRITICAL",
            "category": "SHADOW_API",
            "deterministic_summary": (
                raw_finding.get("summary")
                or (
                    f"El activo '{target}' sirve públicamente '/.env' con {keys_count} claves de entorno "
                    "detectadas (valores redactados en memoria como KEY=[REDACTED])."
                )
            ),
            "remediation_steps": [
                f"Bloquear de inmediato el acceso HTTP/HTTPS a archivos ocultos ('/.env', '/.*') en el servidor web o CDN de '{target}'.",
                "Rotar preventivamente todas las claves, credenciales y tokens referenciados en el archivo expuesto.",
                "Gestionar la configuración sensible mediante un gestor de secretos (ej. Secret Manager / KMS) fuera del document root.",
            ],
            "compliance_reference": _resolve_compliance_reference("SHADOW_API", c, compliance_profile),
        }

    if c == "GIT_HEAD_EXPOSED":
        return {
            "title": "Metadatos de Repositorio /.git/HEAD Expuestos Públicamente",
            "severity": "CRITICAL",
            "category": "SHADOW_API",
            "deterministic_summary": (
                raw_finding.get("summary")
                or (
                    f"El activo '{target}' expone públicamente '/.git/HEAD' con referencia activa "
                    "('ref: refs/heads/...'), evidenciando exposición del directorio de control de versiones."
                )
            ),
            "remediation_steps": [
                f"Denegar inmediatamente el acceso a '/.git' y subrutas en la configuración del servidor web / reverse proxy de '{target}'.",
                "Eliminar el directorio '.git' de los artefactos desplegados en producción.",
                "Auditar el historial del repositorio para verificar si se incluyeron configuraciones sensibles y rotarlas si aplica.",
            ],
            "compliance_reference": _resolve_compliance_reference("SHADOW_API", c, compliance_profile),
        }

    if c == "ACTUATOR_SENSITIVE_EXPOSED":
        act_path = evidence.get("path") or "/actuator"
        return {
            "title": f"Endpoint Sensible de Spring Boot Actuator Expuesto ({act_path})",
            "severity": "CRITICAL",
            "category": "SHADOW_API",
            "deterministic_summary": (
                raw_finding.get("summary")
                or (
                    f"El endpoint administrativo de Spring Boot Actuator '{act_path}' responde sin autenticación "
                    f"en '{target}', exponiendo configuración interna o diagnósticos de ejecución."
                )
            ),
            "remediation_steps": [
                f"Deshabilitar la exposición web de '{act_path}' ('management.endpoints.web.exposure.exclude=*') o restringir '/actuator/**' exclusivamente a red privada.",
                "Exigir autenticación robusta y control de acceso por IP para cualquier endpoint de diagnóstico interno.",
                "Validar mediante re-escaneo que el endpoint responda 403/404 desde internet.",
            ],
            "compliance_reference": _resolve_compliance_reference("SHADOW_API", c, compliance_profile),
        }

    if c == "OPENAPI_SPEC_EXPOSED":
        spec_path = evidence.get("path") or "/openapi.json"
        return {
            "title": f"Documentación OpenAPI / Swagger Expuesta Públicamente ({spec_path})",
            "severity": "MEDIUM",
            "category": "SHADOW_API",
            "deterministic_summary": (
                raw_finding.get("summary")
                or (
                    f"El activo '{target}' expone públicamente la especificación OpenAPI/Swagger en '{spec_path}', "
                    "revelando inventario de rutas y contratos de API."
                )
            ),
            "remediation_steps": [
                f"Restringir el acceso a '{spec_path}' únicamente a redes internas o usuarios autenticados si la API no es pública.",
                "Deshabilitar la publicación automática de Swagger/OpenAPI en entornos productivos cuando no sea requerida.",
                "Mantener un inventario formal de APIs (OWASP API9) y validar autorización en cada ruta expuesta.",
            ],
            "compliance_reference": _resolve_compliance_reference("SHADOW_API", c, compliance_profile),
        }

    if c == "GRAPHQL_ENDPOINT_EXPOSED":
        intro_on = bool(evidence.get("introspection_enabled"))
        default_sev = "HIGH" if intro_on else "MEDIUM"
        return {
            "title": (
                "Endpoint GraphQL con Introspección Habilitada"
                if intro_on
                else "Endpoint GraphQL Expuesto Públicamente (/graphql)"
            ),
            "severity": _normalize_severity(raw_finding.get("severity"), default=default_sev),
            "category": "SHADOW_API",
            "deterministic_summary": (
                raw_finding.get("summary")
                or (
                    f"El activo '{target}' expone un endpoint GraphQL en '/graphql'"
                    + (" con introspección de esquema habilitada." if intro_on else ".")
                )
            ),
            "remediation_steps": [
                f"Deshabilitar la introspección GraphQL en producción para '{target}' y aplicar límites de profundidad/complejidad de consultas.",
                "Verificar autenticación obligatoria, autorización por campo/objeto y rate limiting sobre '/graphql'.",
            ],
            "compliance_reference": _resolve_compliance_reference("SHADOW_API", c, compliance_profile),
        }

    if c == "ACTUATOR_HEALTH_EXPOSED":
        return {
            "title": "Endpoint Spring Boot Actuator Health Inventariado (/actuator/health)",
            "severity": "INFO",
            "category": "SHADOW_API",
            "deterministic_summary": (
                raw_finding.get("summary")
                or f"Se inventarió el endpoint de salud '/actuator/health' accesible públicamente en '{target}'."
            ),
            "remediation_steps": [
                f"Confirmar que '/actuator/health' en '{target}' esté configurado con 'show-details=never' para no exponer componentes internos.",
                "Restringir el resto de rutas '/actuator/**' exclusivamente a monitoreo interno.",
            ],
            "compliance_reference": _resolve_compliance_reference("SHADOW_API", c, compliance_profile),
        }

    # =====================================================================
    # Fase C: Dangling DNS (NS, CNAME, MX) y Cloud IP Takeover (RFC 9525)
    # =====================================================================

    if c == "DANGLING_NS":
        orphan_ns = ", ".join((evidence.get("orphan_nameservers") or evidence.get("nameservers") or [])[:5]) or "nameserver huérfano"
        return {
            "title": "Delegación NS Huérfana (Riesgo Crítico de Secuestro Total de Subzona)",
            "severity": "CRITICAL",
            "category": "DANGLING_IP",
            "deterministic_summary": (
                raw_finding.get("summary")
                or (
                    f"La subzona '{target}' posee registros NS delegados hacia servidores inexistentes o sin autoridad "
                    f"({orphan_ns}), permitiendo el secuestro completo de todos los registros bajo la subzona."
                )
            ),
            "remediation_steps": [
                f"Eliminar de inmediato los registros NS huérfanos de '{target}' en la zona DNS padre.",
                "Si la subzona sigue en uso, migrar la delegación a nameservers activos bajo control exclusivo del tenant.",
                "Verificar resolución SOA/NS limpia y confirmar la remediación mediante re-escaneo determinista.",
            ],
            "compliance_reference": _resolve_compliance_reference("DANGLING_IP", c, compliance_profile),
        }

    if c == "DANGLING_CNAME_TAKEOVER":
        terminal = evidence.get("terminal_target") or "destino huérfano"
        provider = evidence.get("cloud_provider") or "servicio cloud"
        return {
            "title": f"CNAME Huérfano Explotable en {provider} (Subdomain Takeover Crítico)",
            "severity": "CRITICAL",
            "category": "DANGLING_IP",
            "deterministic_summary": (
                raw_finding.get("summary")
                or (
                    f"El subdominio '{target}' resuelve vía CNAME hacia '{terminal}' ({provider}) en estado "
                    "no aprovisionado/NXDOMAIN sin salvaguarda de propiedad verificada."
                )
            ),
            "remediation_steps": [
                f"Eliminar de inmediato el registro CNAME huérfano de '{target}' en el proveedor DNS autoritativo.",
                f"Si el servicio en {provider} fue dado de baja, auditar otros CNAMEs y certificados asociados al mismo recurso.",
                "Para recursos Azure activos, mantener siempre el registro TXT 'asuid.<subdominio>' de verificación de propiedad.",
            ],
            "compliance_reference": _resolve_compliance_reference("DANGLING_IP", c, compliance_profile),
        }

    if c == "CLOUD_IP_TAKEOVER":
        provider = evidence.get("cloud_provider") or "Nube Pública"
        ip_addr = evidence.get("ip") or "IP cloud"
        sans = ", ".join((evidence.get("observed_san_dns_names") or [])[:4]) or "SAN ajeno"
        return {
            "title": f"Cloud IP Takeover Confirmado en {provider} (Descalce Estricto SAN RFC 9525)",
            "severity": "CRITICAL",
            "category": "DANGLING_IP",
            "deterministic_summary": (
                raw_finding.get("summary")
                or (
                    f"El activo '{target}' apunta a la IP {ip_addr} de {provider}, pero el certificado TLS servido "
                    f"presenta SAN dNSName de terceros ({sans}) sin coincidencia RFC 9525 para el tenant "
                    "(IP reciclada asignada a otro cliente cloud)."
                )
            ),
            "remediation_steps": [
                f"Eliminar o actualizar de inmediato el registro DNS A/AAAA de '{target}' que apunta a la IP reciclada {ip_addr} ({provider}).",
                "Liberar IPs elásticas/estáticas únicamente después de borrar los registros DNS que las referencian.",
                "Validar en el siguiente escaneo que el certificado TLS en puerto 443 presente un SAN dNSName perteneciente al tenant.",
            ],
            "compliance_reference": _resolve_compliance_reference("DANGLING_IP", c, compliance_profile),
        }

    if c == "DANGLING_MX":
        orphan_mx = ", ".join((evidence.get("orphan_mx_targets") or [])[:5]) or "destino MX inexistente"
        return {
            "title": "Registros MX Huérfanos Apuntando a Infraestructura Inexistente",
            "severity": "HIGH",
            "category": "DANGLING_IP",
            "deterministic_summary": (
                raw_finding.get("summary")
                or (
                    f"El dominio o subzona '{target}' mantiene registros MX apuntando a destinos NXDOMAIN "
                    f"({orphan_mx}), exponiendo la recepción de correo corporativo a secuestro o pérdida."
                )
            ),
            "remediation_steps": [
                f"Eliminar los registros MX obsoletos ({orphan_mx}) de la zona DNS de '{target}'.",
                "Si el dominio no recibe correo, publicar un registro Null MX conforme a RFC 7505 ('MX 0 .').",
                "Confirmar que SPF y DMARC estén alineados con los servidores de correo vigentes.",
            ],
            "compliance_reference": _resolve_compliance_reference("DANGLING_IP", c, compliance_profile),
        }

    if c == "DANGLING_CNAME_MITIGATED":
        terminal = evidence.get("terminal_target") or "destino huérfano"
        safeguard_rec = evidence.get("safeguard_record")
        safeguard_note = (
            f" (mitigado parcialmente por salvaguarda TXT '{safeguard_rec}')"
            if safeguard_rec
            else " (pendiente de validación de propiedad del destino)"
        )
        return {
            "title": "CNAME Huérfano Detectado (Mitigación Parcial / Pendiente de Limpieza)",
            "severity": "HIGH",
            "category": "DANGLING_IP",
            "deterministic_summary": (
                raw_finding.get("summary")
                or (
                    f"El subdominio '{target}' apunta mediante CNAME hacia '{terminal}' en estado NXDOMAIN"
                    f"{safeguard_note}."
                )
            ),
            "remediation_steps": [
                f"Eliminar el registro CNAME obsoleto de '{target}' hacia '{terminal}' en la zona DNS autoritativa.",
                "Conservar las salvaguardas TXT (como 'asuid.<subdominio>' en Azure) hasta completar la retirada del CNAME.",
                "Re-verificar en el siguiente escaneo que el registro huérfano haya sido removido.",
            ],
            "compliance_reference": _resolve_compliance_reference("DANGLING_IP", c, compliance_profile),
        }

    # =====================================================================
    # Reglas existentes (Fases 2-3 y Bloque 2) con compliance_profile dinámico
    # =====================================================================

    if c == "POSSIBLE_DANGLING_IP_TAKEOVER":
        cert_cn = ", ".join(evidence.get("cert_cn") or []) or "desconocido"
        cert_san = ", ".join((evidence.get("cert_san") or [])[:4]) or "sin SAN"
        return {
            "title": "Posible Subdomain Takeover por IP Huérfana (Descalce TLS/SNI)",
            "severity": "HIGH",
            "category": "DANGLING_IP",
            "deterministic_summary": (
                f"El activo '{target}' respondió en el puerto 443 con un certificado TLS perteneciente "
                f"a un tercero ajeno al tenant (CN: {cert_cn}; SAN: {cert_san}), lo que indica un registro "
                f"DNS apuntando a infraestructura reasignada o de terceros."
            ),
            "remediation_steps": [
                f"Verificar de inmediato si el registro DNS A/AAAA/CNAME de '{target}' sigue siendo necesario.",
                "Eliminar el registro DNS huérfano en el proveedor DNS o reasignarlo a una IP bajo control exclusivo del tenant.",
                "Re-ejecutar el escaneo activo de solo lectura para confirmar la eliminación del descalce TLS.",
            ],
            "compliance_reference": _resolve_compliance_reference("DANGLING_IP", c, compliance_profile),
        }

    if c == "EXTERNAL_REDIRECT_TAKEOVER_RISK":
        redir_host = evidence.get("redirect_host") or "dominio externo"
        status_code = evidence.get("status_code") or "3xx"
        return {
            "title": "Redirección HTTP Externa No Autorizada (Riesgo de Takeover / Phishing)",
            "severity": "HIGH",
            "category": "DANGLING_IP",
            "deterministic_summary": (
                f"El activo '{target}' respondió con redirección HTTP {status_code} hacia el dominio "
                f"externo '{redir_host}', el cual no pertenece a los dominios raíz registrados del tenant."
            ),
            "remediation_steps": [
                f"Auditar la configuración DNS y del servidor web/proxy asociado a '{target}'.",
                f"Confirmar si la redirección hacia '{redir_host}' está autorizada; de no estarlo, eliminar el registro DNS o corregir el virtual host.",
                "Habilitar monitoreo continuo del perímetro para detectar cambios no autorizados en cabeceras Location.",
            ],
            "compliance_reference": _resolve_compliance_reference("DANGLING_IP", c, compliance_profile),
        }

    if c in ("SSL_EXPIRED", "SSL_INVALID", "SSL_EXPIRING_CRITICAL"):
        is_expiring = c == "SSL_EXPIRING_CRITICAL"
        days_left = evidence.get("days_remaining")
        cert_type = evidence.get("cert_type") or "SSL/TLS"
        return {
            "title": (
                f"Certificado SSL/TLS Próximo a Vencer ({days_left} días)"
                if is_expiring and days_left is not None
                else "Certificado SSL/TLS Expirado o Inválido"
            ),
            "severity": "CRITICAL",
            "category": "SSL_TLS",
            "deterministic_summary": (
                raw_finding.get("summary")
                or f"El activo '{target}' presenta un certificado {cert_type} vencido o a menos de 15 días de expirar."
            ),
            "remediation_steps": [
                f"Renovar e instalar inmediatamente un certificado TLS válido para '{target}'.",
                "Configurar renovación automática (ACME / Let's Encrypt o gestor de certificados Cloud).",
                "Verificar la cadena completa de certificados en el puerto 443.",
            ],
            "compliance_reference": _resolve_compliance_reference("SSL_TLS", c, compliance_profile),
        }

    if c in ("SSL_DEPRECATED_TLS", "SSL_EXPIRING_SOON", "SSL_CHANGED"):
        sev_map = {
            "SSL_DEPRECATED_TLS": "HIGH",
            "SSL_EXPIRING_SOON": "HIGH",
            "SSL_CHANGED": "INFO",
        }
        title_map = {
            "SSL_DEPRECATED_TLS": "Protocolo TLS Obsoleto (< TLSv1.2)",
            "SSL_EXPIRING_SOON": "Certificado SSL/TLS Vence en <= 30 Días",
            "SSL_CHANGED": "Cambio Detectado en Certificado SSL/TLS",
        }
        return {
            "title": title_map[c],
            "severity": sev_map[c],
            "category": "SSL_TLS",
            "deterministic_summary": (
                raw_finding.get("summary")
                or f"Se detectó una condición criptográfica ({c}) sobre el certificado SSL/TLS de '{target}'."
            ),
            "remediation_steps": [
                f"Inspeccionar el certificado TLS y protocolos habilitados en '{target}' (exigir TLS 1.2+ / TLS 1.3).",
                "Planificar la renovación anticipada y validar que el emisor corresponda a una emisión autorizada.",
            ],
            "compliance_reference": _resolve_compliance_reference("SSL_TLS", c, compliance_profile),
        }

    if c in ("HTTP_SECURITY_HEADERS_MISSING", "HTTP_SERVER_BANNER_EXPOSED"):
        is_headers = c == "HTTP_SECURITY_HEADERS_MISSING"
        missing = ", ".join(evidence.get("missing_headers") or [])
        banners = ", ".join(f"{k}: {v}" for k, v in (evidence.get("exposed_banners") or {}).items())
        return {
            "title": (
                "Cabeceras de Seguridad HTTP Ausentes"
                if is_headers
                else "Fuga de Versión en Cabeceras HTTP (Server / X-Powered-By)"
            ),
            "severity": _normalize_severity(raw_finding.get("severity"), default="MEDIUM" if is_headers else "LOW"),
            "category": "SSL_TLS",
            "deterministic_summary": (
                raw_finding.get("summary")
                or (
                    f"El activo '{target}' no envía cabeceras críticas de endurecimiento web ({missing})."
                    if is_headers
                    else f"El activo '{target}' expone versiones de software en cabeceras HTTP ({banners})."
                )
            ),
            "remediation_steps": (
                [
                    f"Configurar en el servidor web o CDN de '{target}' las cabeceras ausentes ({missing or 'HSTS, CSP, X-Frame-Options'}).",
                    "Validar que no afecte recursos legítimos en staging antes de aplicar en producción.",
                ]
                if is_headers
                else [
                    f"Ocultar versiones exactas del servidor en '{target}' (ej. 'server_tokens off;' en Nginx o deshabilitar 'X-Powered-By').",
                    "Verificar la respuesta HTTP con curl -I para confirmar la supresión de banners.",
                ]
            ),
            "compliance_reference": _resolve_compliance_reference("SSL_TLS", c, compliance_profile),
        }

    if c in (
        "DMARC_MISSING",
        "DMARC_POLICY_NONE",
        "SPF_MISSING",
        "SPF_PERMISSIVE",
        "CAA_MISSING",
        "DNSSEC_DISABLED",
        "DNS_RBL_LISTED",
        "DOMAIN_EXPIRING_HIGH",
        "DOMAIN_EXPIRING_MEDIUM",
    ):
        dns_meta = {
            "SPF_MISSING": ("Registro SPF Ausente (Riesgo de Spoofing)", "HIGH"),
            "SPF_PERMISSIVE": ("Registro SPF Permisivo (+all)", "HIGH"),
            "DMARC_MISSING": ("Registro DMARC Ausente (Riesgo de Phishing/BEC)", "HIGH"),
            "DMARC_POLICY_NONE": ("Política DMARC en Modo Monitoreo (p=none)", "MEDIUM"),
            "CAA_MISSING": ("Registros CAA No Configurados", "LOW"),
            "DNSSEC_DISABLED": ("DNSSEC Deshabilitado en la Zona DNS", "LOW"),
            "DNS_RBL_LISTED": ("IP de Correo Listada en RBL de Spam", "HIGH"),
            "DOMAIN_EXPIRING_HIGH": ("Vencimiento Inminente de Dominio (<= 30 días)", "HIGH"),
            "DOMAIN_EXPIRING_MEDIUM": ("Renovación Próxima de Dominio (<= 60 días)", "MEDIUM"),
        }
        title_dns, default_sev = dns_meta[c]
        remediation_dns = (
            [
                f"Renovar inmediatamente el registro del dominio '{target}' en su registrador oficial y activar auto-renovación.",
                "Habilitar bloqueo contra transferencia (Registrar Lock) para prevenir secuestro del dominio.",
            ]
            if c.startswith("DOMAIN_EXPIRING_")
            else [
                f"Revisar y endurecer la zona DNS autoritativa de '{target}' (SPF '-all', DMARC 'p=quarantine'/'p=reject', CAA y DNSSEC).",
                "Validar la propagación DNS y monitorear reportes agregados DMARC (rua) antes de endurecer políticas.",
            ]
        )
        return {
            "title": title_dns,
            "severity": _normalize_severity(raw_finding.get("severity"), default=default_sev),
            "category": "DNS_EXPOSURE",
            "deterministic_summary": (
                raw_finding.get("summary")
                or f"El dominio '{target}' presenta una debilidad de higiene DNS/correo ({c}) que incrementa el riesgo de suplantación."
            ),
            "remediation_steps": remediation_dns,
            "compliance_reference": _resolve_compliance_reference("DNS_EXPOSURE", c, compliance_profile),
        }

    if c in ("CRITICAL_DB_PORT_EXPOSED", "SSH_PORT_EXPOSED") or any(k in c for k in ("PORT", "RDP", "SMB", "SSH", "SHADOW_AI")):
        port_num = evidence.get("port")
        service_name = evidence.get("service") or "Servicio Crítico"
        ip_addr = evidence.get("ip") or target
        is_db = c == "CRITICAL_DB_PORT_EXPOSED"
        return {
            "title": (
                f"Base de Datos Expuesta a Internet ({service_name} — Puerto {port_num}/TCP)"
                if is_db
                else (
                    f"Servicio SSH Expuesto Públicamente (Puerto 22/TCP en {ip_addr})"
                    if c == "SSH_PORT_EXPOSED"
                    else (raw_finding.get("title") or f"Exposición de Servicio o Puerto Crítico ({c})")
                )
            ),
            "severity": _normalize_severity(
                raw_finding.get("severity"),
                default="CRITICAL" if is_db else "HIGH",
            ),
            "category": "PORT_EXPOSURE",
            "deterministic_summary": (
                raw_finding.get("summary")
                or f"Se detectó exposición pública del servicio {service_name} en '{target}'."
            ),
            "remediation_steps": (
                [
                    f"Bloquear inmediatamente el puerto {port_num}/TCP en el firewall / Security Group de '{ip_addr}' para orígenes 0.0.0.0/0.",
                    "Restringir el acceso a la base de datos exclusivamente a red privada/VPC o túnel VPN.",
                    "Rotar credenciales expuestas y auditar logs de acceso recientes.",
                ]
                if is_db
                else [
                    f"Restringir el acceso al puerto {port_num or 22}/TCP en '{ip_addr}' mediante listas de IPs autorizadas (bastion/VPN).",
                    "Exigir autenticación por llave criptográfica y deshabilitar login con contraseña/root.",
                ]
            ),
            "compliance_reference": _resolve_compliance_reference("PORT_EXPOSURE", c, compliance_profile),
        }

    if any(k in c for k in ("SUBDOMAIN", "SHADOW", "ADMIN_PORTAL")):
        return {
            "title": raw_finding.get("title") or f"Subdominio o Superficie Anexa Detectada ({c})",
            "severity": _normalize_severity(raw_finding.get("severity"), default="MEDIUM"),
            "category": "SHADOW_SUBDOMAIN",
            "deterministic_summary": (
                raw_finding.get("summary")
                or f"Se identificó el subdominio o activo anexo '{target}' expuesto en el perímetro externo."
            ),
            "remediation_steps": [
                f"Confirmar el responsable interno del activo '{target}' e incorporarlo al inventario oficial.",
                "Dar de baja o restringir acceso público si corresponde a un entorno temporal o en desuso.",
            ],
            "compliance_reference": _resolve_compliance_reference("SHADOW_SUBDOMAIN", c, compliance_profile),
        }

    # Regla determinista genérica
    inferred_category = _infer_category(c, raw_finding.get("category"))
    inferred_severity = _normalize_severity(raw_finding.get("severity"), default="MEDIUM")
    return {
        "title": raw_finding.get("title") or f"Hallazgo de Seguridad Perimetral ({c or 'GENERAL'})",
        "severity": inferred_severity,
        "category": inferred_category,
        "deterministic_summary": (
            raw_finding.get("summary")
            or f"Se detectó un evento de seguridad ({c or 'GENERAL'}) en el activo '{target}'."
        ),
        "remediation_steps": [
            f"Revisar la evidencia técnica registrada para '{target}' en el portal protegido.",
            "Aplicar controles de endurecimiento y validar la corrección en un nuevo escaneo.",
        ],
        "compliance_reference": _resolve_compliance_reference(inferred_category, c, compliance_profile),
    }


def build_deterministic_finding(
    raw_finding: Dict[str, Any],
    tenant_ai_enabled: bool = False,
    compliance_profile: str = DEFAULT_COMPLIANCE_PROFILE,
    asset_context: Optional[Dict[str, Any]] = None,
    threat_intel_index: Optional[ThreatIntelIndex] = None,
) -> Dict[str, Any]:
    """Construye un hallazgo estructurado mediante reglas puras de Python y priorización CTEM/SSVC.

    Garantía Cero IA: cuando tenant_ai_enabled es False, jamás importa ni invoca
    google.genai, core/report_ai.py ni core/cti_notifier.py.
    """
    profile = normalize_compliance_profile(compliance_profile)
    code = str(raw_finding.get("code") or "PERIMETER_FINDING").strip().upper()
    target = str(raw_finding.get("subdomain") or raw_finding.get("target") or "activo-desconocido").strip()
    evidence = raw_finding.get("evidence") if isinstance(raw_finding.get("evidence"), dict) else {}

    rule_output = _build_rule_payload(
        code=code,
        target=target,
        evidence=evidence,
        raw_finding=raw_finding,
        compliance_profile=profile,
    )

    final_severity = _normalize_severity(
        raw_finding.get("severity") or rule_output["severity"],
        default=rule_output["severity"],
    )

    prioritization_input = dict(raw_finding)
    prioritization_input["code"] = code
    prioritization_input["severity"] = final_severity
    prioritization_input["evidence"] = evidence
    ctem = prioritize_finding(
        finding=prioritization_input,
        asset_context=asset_context,
        threat_intel_index=threat_intel_index,
    )

    result: Dict[str, Any] = {
        "code": code,
        "subdomain": target,
        "title": rule_output["title"],
        "severity": final_severity,
        "category": rule_output["category"],
        "ctem_priority": ctem["ctem_priority"],
        "ssvc_decision": ctem["ssvc_decision"],
        "priority_layer": ctem["priority_layer"],
        "ssvc_vector": ctem["ssvc_vector"],
        "priority_reason": ctem["priority_reason"],
        "threat_intel_context": ctem["threat_intel_context"],
        "deterministic_summary": rule_output["deterministic_summary"],
        "summary": rule_output["deterministic_summary"],
        "remediation_steps": list(rule_output["remediation_steps"]),
        "compliance_reference": rule_output["compliance_reference"],
        "compliance_profile": profile,
        "evidence": evidence,
        "ai_generated": False,
        "engine_mode": "DETERMINISTIC_ZERO_AI" if not tenant_ai_enabled else "DETERMINISTIC_BASE",
    }
    return result


def evaluate_auth_surface_findings(
    auth_scan_result: Dict[str, Any],
    compliance_profile: str = DEFAULT_COMPLIANCE_PROFILE,
    tenant_ai_enabled: bool = False,
    asset_context: Optional[Dict[str, Any]] = None,
    threat_intel_index: Optional[ThreatIntelIndex] = None,
) -> List[Dict[str, Any]]:
    """Convierte el resultado estructurado de auth_surface_scanner.py en hallazgos deterministas."""
    if not isinstance(auth_scan_result, dict):
        return []
    if auth_scan_result.get("status") == "SKIPPED_WILDCARD":
        return []

    subdomain = str(auth_scan_result.get("subdomain") or "").strip().lower()
    if not subdomain:
        return []

    profile = normalize_compliance_profile(compliance_profile)
    raw_findings: List[Dict[str, Any]] = []

    has_auth_surface = bool(auth_scan_result.get("auth_surface_detected"))
    auth_type = str(auth_scan_result.get("auth_type") or "none").lower()
    exposed_over_http = bool(auth_scan_result.get("exposed_over_http"))
    basic_auth_detected = bool(auth_scan_result.get("basic_auth_detected"))
    waf_detected = bool(auth_scan_result.get("waf_cdn_detected"))
    waf_provider = auth_scan_result.get("waf_cdn_provider")
    rate_limit_present = bool(auth_scan_result.get("rate_limit_headers_present"))
    origin_bypass = auth_scan_result.get("origin_ip_bypass") or {}
    origin_bypass_confirmed = bool(origin_bypass.get("confirmed"))
    detected_panels = list(auth_scan_result.get("detected_panels") or [])
    http_paths = list(auth_scan_result.get("http_auth_paths") or [])
    https_paths = list(auth_scan_result.get("https_auth_paths") or [])
    basic_auth_paths = list(auth_scan_result.get("basic_auth_paths") or [])

    # 1. HIGH: Login o Basic Auth expuesto sobre HTTP en claro
    if exposed_over_http and (has_auth_surface or basic_auth_detected):
        raw_findings.append(
            {
                "code": "AUTH_EXPOSED_OVER_HTTP",
                "severity": "HIGH",
                "subdomain": subdomain,
                "evidence": {
                    "subdomain": subdomain,
                    "http_paths": http_paths,
                    "detected_panels": detected_panels,
                    "auth_type": auth_type,
                    "enforces_https": bool(auth_scan_result.get("enforces_https")),
                    "hsts_enabled": bool(auth_scan_result.get("hsts_enabled")),
                },
            }
        )

    # 2. HIGH: HTTP Basic Auth expuesto a internet (incluso sobre HTTPS)
    if basic_auth_detected:
        raw_findings.append(
            {
                "code": "HTTP_BASIC_AUTH_EXPOSED",
                "severity": "HIGH",
                "subdomain": subdomain,
                "evidence": {
                    "subdomain": subdomain,
                    "basic_auth_paths": basic_auth_paths,
                    "note": "HTTP Basic Auth sin soporte nativo de 2FA",
                    "exposed_over_http": exposed_over_http,
                },
            }
        )

    # 3. HIGH: Origin IP Bypass confirmado
    if origin_bypass_confirmed:
        raw_findings.append(
            {
                "code": "ORIGIN_IP_BYPASS_CONFIRMED",
                "severity": "HIGH",
                "subdomain": subdomain,
                "evidence": {
                    "subdomain": subdomain,
                    "origin_ip": origin_bypass.get("origin_ip"),
                    "waf_cdn_provider": waf_provider,
                    "status_code": origin_bypass.get("status_code"),
                    "match_reason": origin_bypass.get("match_reason"),
                },
            }
        )

    # 4. MEDIUM: Login local_only o hybrid sobre HTTPS sin WAF/CDN visible ni rate limiting
    if (
        has_auth_surface
        and not exposed_over_http
        and not basic_auth_detected
        and auth_type in ("local_only", "hybrid")
        and not waf_detected
        and not rate_limit_present
    ):
        raw_findings.append(
            {
                "code": "AUTH_LOCAL_NO_WAF_OR_RATELIMIT",
                "severity": "MEDIUM",
                "subdomain": subdomain,
                "evidence": {
                    "subdomain": subdomain,
                    "auth_type": auth_type,
                    "https_paths": https_paths,
                    "detected_panels": detected_panels,
                    "waf_cdn_status": auth_scan_result.get("waf_cdn_status", "sin WAF/CDN visible"),
                    "rate_limit_headers_present": False,
                    "rate_limit_posture_note": auth_scan_result.get("rate_limit_posture_note", ""),
                },
            }
        )

    # 5. INFO / LOW: Inventario de paneles sobre HTTPS con WAF/rate-limit o sso_only
    elif (
        has_auth_surface
        and not exposed_over_http
        and not basic_auth_detected
        and (waf_detected or rate_limit_present or auth_type == "sso_only")
    ):
        inv_severity = "LOW" if (detected_panels and auth_type in ("local_only", "hybrid")) else "INFO"
        raw_findings.append(
            {
                "code": "AUTH_SURFACE_INVENTORY",
                "severity": inv_severity,
                "subdomain": subdomain,
                "evidence": {
                    "subdomain": subdomain,
                    "auth_type": auth_type,
                    "https_paths": https_paths,
                    "detected_panels": detected_panels,
                    "waf_cdn_provider": waf_provider,
                    "rate_limit_headers_present": rate_limit_present,
                    "hsts_enabled": bool(auth_scan_result.get("hsts_enabled")),
                    "sso_providers": list(auth_scan_result.get("sso_providers") or []),
                },
            }
        )

    merged_asset_ctx = dict(asset_context or {})
    merged_asset_ctx.setdefault("waf_cdn_detected", waf_detected)
    if waf_provider:
        merged_asset_ctx.setdefault("waf_cdn_provider", waf_provider)
    merged_asset_ctx.setdefault("rate_limit_headers_present", rate_limit_present)

    return [
        build_deterministic_finding(
            rf,
            tenant_ai_enabled=tenant_ai_enabled,
            compliance_profile=profile,
            asset_context=merged_asset_ctx,
            threat_intel_index=threat_intel_index,
        )
        for rf in raw_findings
    ]
