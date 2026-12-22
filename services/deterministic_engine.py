# services/deterministic_engine.py
"""Motor de clasificación y remediación 100% determinista (Garantía Cero IA por defecto)."""
from typing import Any, Dict, List

VALID_SEVERITIES = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")
VALID_CATEGORIES = (
    "DANGLING_IP",
    "SSL_TLS",
    "DNS_EXPOSURE",
    "SHADOW_SUBDOMAIN",
    "PORT_EXPOSURE",
)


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
    if any(k in c for k in ("DANGLING", "TAKEOVER", "REDIRECT")):
        return "DANGLING_IP"
    if any(k in c for k in ("SSL", "TLS", "CERT")):
        return "SSL_TLS"
    if any(k in c for k in ("DNS", "SPF", "DMARC", "DKIM", "RBL", "CAA")):
        return "DNS_EXPOSURE"
    if any(k in c for k in ("PORT", "RDP", "SMB", "SSH", "SHADOW_AI")):
        return "PORT_EXPOSURE"
    return "SHADOW_SUBDOMAIN"


def _build_rule_payload(code: str, target: str, evidence: Dict[str, Any], raw_finding: Dict[str, Any]) -> Dict[str, Any]:
    c = code.upper()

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
            "compliance_reference": (
                "Ley N° 21.663 (Art. 8 Gestión de Riesgos y 9 Básicos ANCI #5 Asegurar Redes) "
                "y Ley N° 21.719 (Prevención de suplantación y fuga de datos)."
            ),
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
            "compliance_reference": (
                "Ley N° 21.663 (9 Básicos ANCI #5 Asegurar Redes y #7 Monitorear en Tiempo Real) "
                "y Ley N° 21.719 (Resguardo de canales digitales)."
            ),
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
            "compliance_reference": (
                "Ley N° 21.663 (9 Básicos ANCI #5 Asegurar Redes) "
                "y Ley N° 21.719 (Seguridad de datos en tránsito)."
            ),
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
            "compliance_reference": (
                "Ley N° 21.663 (9 Básicos ANCI #5 Asegurar Redes) "
                "y Ley N° 21.719 (Cifrado adecuado)."
            ),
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
            "compliance_reference": (
                "Ley N° 21.663 (9 Básicos ANCI #5 Asegurar Redes) y OWASP Secure Headers Best Practices."
            ),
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
            "compliance_reference": (
                "Ley N° 21.663 (Art. 8 Gestión de Riesgos y 9 Básicos ANCI #5 Asegurar Redes) — Prevención de suplantación y disponibilidad."
            ),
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
            "compliance_reference": (
                "Ley N° 21.663 (Art. 8 Gestión de Riesgos y 9 Básicos ANCI #5 Asegurar Redes) y Ley N° 21.719."
            ),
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
            "compliance_reference": (
                "Ley N° 21.663 (Art. 8 Inventario de Activos y 9 Básicos ANCI #1 Actualizar Periódicamente)."
            ),
        }

    # Regla determinista genérica
    inferred_category = _infer_category(c, raw_finding.get("category"))
    inferred_severity = _normalize_severity(raw_finding.get("severity"), default="MEDIUM")
    compliance_map = {
        "DANGLING_IP": "Ley N° 21.663 (Art. 8 y 9 Básicos ANCI #5) / Ley N° 21.719.",
        "SSL_TLS": "Ley N° 21.663 (9 Básicos ANCI #5 Asegurar Redes) / Ley N° 21.719.",
        "DNS_EXPOSURE": "Ley N° 21.663 (9 Básicos ANCI #5 Asegurar Redes).",
        "SHADOW_SUBDOMAIN": "Ley N° 21.663 (Art. 8 Inventario y 9 Básicos ANCI #1).",
        "PORT_EXPOSURE": "Ley N° 21.663 (Art. 8 y 9 Básicos ANCI #5 Asegurar Redes).",
    }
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
        "compliance_reference": compliance_map[inferred_category],
    }


def build_deterministic_finding(
    raw_finding: Dict[str, Any],
    tenant_ai_enabled: bool = False,
) -> Dict[str, Any]:
    """Construye un hallazgo estructurado mediante reglas puras de Python.

    Garantía Cero IA: cuando tenant_ai_enabled es False, jamás importa ni invoca
    google.genai, core/report_ai.py ni core/cti_notifier.py.
    """
    code = str(raw_finding.get("code") or "PERIMETER_FINDING").strip().upper()
    target = str(raw_finding.get("subdomain") or raw_finding.get("target") or "activo-desconocido").strip()
    evidence = raw_finding.get("evidence") if isinstance(raw_finding.get("evidence"), dict) else {}

    rule_output = _build_rule_payload(code=code, target=target, evidence=evidence, raw_finding=raw_finding)

    # Preservamos severidad explícita si viene válida y más específica que el default, o la de la regla
    final_severity = _normalize_severity(
        raw_finding.get("severity") or rule_output["severity"],
        default=rule_output["severity"],
    )

    result: Dict[str, Any] = {
        "code": code,
        "subdomain": target,
        "title": rule_output["title"],
        "severity": final_severity,
        "category": rule_output["category"],
        "deterministic_summary": rule_output["deterministic_summary"],
        "summary": rule_output["deterministic_summary"],
        "remediation_steps": list(rule_output["remediation_steps"]),
        "compliance_reference": rule_output["compliance_reference"],
        "evidence": evidence,
        "ai_generated": False,
        "engine_mode": "DETERMINISTIC_ZERO_AI" if not tenant_ai_enabled else "DETERMINISTIC_BASE",
    }
    return result
