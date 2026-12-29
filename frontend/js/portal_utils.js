// frontend/js/portal_utils.js
// Utilidades puras y 100% deterministas para el portal SentinelRecon (sin DOM, Firebase ni almacenamiento local).

export const CTEM_PRIORITY_RANK = Object.freeze({
  P0: 0,
  P1: 1,
  P2: 2,
  P3: 3,
});

export const SEVERITY_RANK = Object.freeze({
  CRITICAL: 0,
  HIGH: 1,
  MEDIUM: 2,
  LOW: 3,
  INFO: 4,
});

const SEVERITY_TO_PRIORITY = Object.freeze({
  CRITICAL: "P0",
  HIGH: "P1",
  MEDIUM: "P2",
  LOW: "P3",
  INFO: "P3",
});

const LIFECYCLE_RANK = Object.freeze({
  CONFIRMED: 0,
  PENDING_CONFIRMATION: 1,
  AUTO_RESOLVED: 2,
  DISCARDED_TRANSIENT: 3,
});

/**
 * Pluralización natural en español: pluralize(1, "hallazgo", "hallazgos") -> "1 hallazgo".
 */
export function pluralize(count, singular, plural) {
  const n = Number(count);
  const safeCount = Number.isFinite(n) ? n : 0;
  return `${safeCount} ${Math.abs(safeCount) === 1 ? singular : plural}`;
}

/**
 * Índice determinista de postura de seguridad (0–100 pts) con curva de decaimiento exponencial suavizada.
 * Evita colapsar a 0 / 100 con 1 crítico + 4 altos y recompensa visiblemente cada remediación.
 */
export function calculatePostureScore(crit, high, med, low) {
  const c = Math.max(0, Number(crit) || 0);
  const h = Math.max(0, Number(high) || 0);
  const m = Math.max(0, Number(med) || 0);
  const l = Math.max(0, Number(low) || 0);

  const weightedRisk = c * 32 + h * 11 + m * 3.5 + l * 1.2;
  if (weightedRisk <= 0) {
    return 100;
  }
  const rawScore = 100 * Math.exp(-weightedRisk / 105);
  return Math.max(0, Math.min(100, Math.round(rawScore)));
}

/**
 * Clasificación visual determinista del puntaje de postura.
 */
export function getPostureGrade(score, totalOpen) {
  if (score < 55) {
    return {
      strokeColor: "#F43F5E",
      gradeLabel: "Riesgo Alto",
      pillClass: "bg-rose-500/10 border-rose-500/25 text-rose-300",
      caption: "Existen hallazgos críticos o altos que requieren remediación prioritaria.",
    };
  }
  if (score < 75) {
    return {
      strokeColor: "#F59E0B",
      gradeLabel: "Atención",
      pillClass: "bg-amber-500/10 border-amber-500/25 text-amber-300",
      caption: "Postura intermedia: prioriza los hallazgos abiertos y endurece controles perimetrales.",
    };
  }
  if (score < 90) {
    return {
      strokeColor: "#38BDF8",
      gradeLabel: "Saludable",
      pillClass: "bg-sky-500/10 border-sky-500/25 text-sky-300",
      caption: "Exposición acotada con oportunidades menores de endurecimiento.",
    };
  }
  return {
    strokeColor: "#10B981",
    gradeLabel: "Óptima",
    pillClass: "bg-emerald-500/10 border-emerald-500/25 text-emerald-300",
    caption:
      Number(totalOpen) > 0
        ? "Postura sólida con únicamente observaciones menores abiertas."
        : "Sin hallazgos abiertos detectados en el perímetro.",
  };
}

/**
 * Resuelve la prioridad CTEM (P0–P3) con fallback determinista desde severidad para hallazgos legacy.
 */
export function resolveCtemPriority(finding) {
  const raw = String((finding && finding.ctem_priority) || "")
    .trim()
    .toUpperCase();
  if (Object.prototype.hasOwnProperty.call(CTEM_PRIORITY_RANK, raw)) {
    return raw;
  }
  const sev = String((finding && finding.severity) || "INFO")
    .trim()
    .toUpperCase();
  return SEVERITY_TO_PRIORITY[sev] || "P3";
}

/**
 * Resuelve el estado de histéresis 2-de-2 de un hallazgo.
 */
export function resolveLifecycleStatus(finding) {
  const raw = String((finding && finding.lifecycle_status) || "")
    .trim()
    .toUpperCase();
  if (Object.prototype.hasOwnProperty.call(LIFECYCLE_RANK, raw)) {
    return raw;
  }
  const status = String((finding && finding.status) || "OPEN")
    .trim()
    .toUpperCase();
  if (status === "RESOLVED") return "AUTO_RESOLVED";
  if (status === "DISCARDED") return "DISCARDED_TRANSIENT";
  return "CONFIRMED";
}

/**
 * Ordena hallazgos de mayor a menor riesgo:
 * 1. ctem_priority (P0 -> P1 -> P2 -> P3)
 * 2. severity (CRITICAL -> HIGH -> MEDIUM -> LOW -> INFO)
 * 3. lifecycle_status (CONFIRMED -> PENDING_CONFIRMATION -> AUTO_RESOLVED)
 * 4. subdominio y título (desempate determinista)
 */
export function sortFindingsByRisk(findings) {
  if (!Array.isArray(findings)) return [];
  return [...findings].sort((a, b) => {
    const prioA = CTEM_PRIORITY_RANK[resolveCtemPriority(a)] ?? 4;
    const prioB = CTEM_PRIORITY_RANK[resolveCtemPriority(b)] ?? 4;
    if (prioA !== prioB) return prioA - prioB;

    const sevA = SEVERITY_RANK[String((a && a.severity) || "INFO").trim().toUpperCase()] ?? 5;
    const sevB = SEVERITY_RANK[String((b && b.severity) || "INFO").trim().toUpperCase()] ?? 5;
    if (sevA !== sevB) return sevA - sevB;

    const lifeA = LIFECYCLE_RANK[resolveLifecycleStatus(a)] ?? 4;
    const lifeB = LIFECYCLE_RANK[resolveLifecycleStatus(b)] ?? 4;
    if (lifeA !== lifeB) return lifeA - lifeB;

    const subA = String((a && (a.subdomain || a.root_domain)) || "").toLowerCase();
    const subB = String((b && (b.subdomain || b.root_domain)) || "").toLowerCase();
    if (subA !== subB) return subA.localeCompare(subB);

    const titleA = String((a && (a.title || a.code)) || "").toLowerCase();
    const titleB = String((b && (b.title || b.code)) || "").toLowerCase();
    return titleA.localeCompare(titleB);
  });
}

/**
 * Normaliza un candidato de dominio, subdominio o URL para comparación estricta por dominio raíz.
 */
function normalizeDomainCandidate(rawValue) {
  let s = String(rawValue == null ? "" : rawValue).trim().toLowerCase();
  if (!s) return "";
  if (s.includes("://")) {
    s = s.split("://", 2)[1];
  }
  s = s.split("/", 1)[0].split("?", 1)[0].split("#", 1)[0];
  if (s.includes(":")) {
    const parts = s.split(":");
    if (parts.length === 2 && /^\d+$/.test(parts[1])) {
      s = parts[0];
    }
  }
  return s.replace(/\.$/, "");
}

/**
 * Evalúa si un valor (FQDN, subdominio, URL o domain_id slug) pertenece al dominio raíz seleccionado.
 * Incluye coincidencia exacta y subdominios (*.<dominio>), evitando falsos positivos por sufijo parcial.
 */
export function matchesDomainFilter(rawValue, domainFilter) {
  const needle = normalizeDomainCandidate(domainFilter);
  if (!needle) return true;
  const candidate = normalizeDomainCandidate(rawValue);
  if (!candidate) return false;
  const slug = needle.replace(/\./g, "_");
  return (
    candidate === needle ||
    candidate === slug ||
    candidate.endsWith(`.${needle}`)
  );
}

/**
 * Filtra hallazgos por severidad, dominio (raíz y subdominios) y prioridad CTEM.
 */
export function filterFindings(findings, filters = {}) {
  if (!Array.isArray(findings)) return [];
  const sevFilter = String(filters.severity || "").trim().toUpperCase();
  const prioFilter = String(filters.priority || "").trim().toUpperCase();
  const domainFilter = normalizeDomainCandidate(filters.domain || "");

  return findings.filter((f) => {
    if (!f || typeof f !== "object") return false;

    if (sevFilter) {
      const fSev = String(f.severity || "").trim().toUpperCase();
      if (fSev !== sevFilter) return false;
    }

    if (prioFilter) {
      if (resolveCtemPriority(f) !== prioFilter) return false;
    }

    if (domainFilter) {
      const candidates = [
        f.domain_id,
        f.root_domain,
        f.domain,
        f.fqdn,
        f.subdomain,
        f.asset,
        f.canonical_asset,
        f.target,
      ];
      if (!candidates.some((c) => matchesDomainFilter(c, domainFilter))) {
        return false;
      }
    }

    return true;
  });
}

/**
 * Filtra el inventario de activos/subdominios por dominio raíz (incluyendo todos sus subdominios).
 */
export function filterAssets(assets, filters = {}) {
  if (!Array.isArray(assets)) return [];
  const domainFilter = normalizeDomainCandidate(filters.domain || "");
  if (!domainFilter) return [...assets];

  return assets.filter((a) => {
    if (!a || typeof a !== "object") return false;
    const candidates = [
      a.domain_id,
      a.root_domain,
      a.domain,
      a.fqdn,
      a.subdomain,
      a.asset_id,
      a.asset,
      a.target,
    ];
    return candidates.some((c) => matchesDomainFilter(c, domainFilter));
  });
}

/**
 * Filtra eventos del Audit Log combinando tipo (PERIMETER_DIFF / PORTAL_ACTION) y dominio.
 * Cuando domain está vacío ("Todos los dominios"), mantiene eventos globales del portal.
 * Cuando se elige un dominio, filtra únicamente los eventos asociados a ese dominio o sus subdominios.
 */
export function filterAuditLogs(logs, filters = {}) {
  if (!Array.isArray(logs)) return [];
  const typeFilter = String(filters.type || "").trim();
  const domainFilter = normalizeDomainCandidate(filters.domain || "");

  return logs.filter((item) => {
    if (!item || typeof item !== "object") return false;
    if (typeFilter && item.type !== typeFilter) return false;

    if (domainFilter) {
      const details = item.details && typeof item.details === "object" ? item.details : {};
      const candidates = [
        item.domain_id,
        item.domain,
        item.fqdn,
        item.root_domain,
        item.subdomain,
        item.asset,
        item.target,
        details.domain_id,
        details.domain,
        details.fqdn,
        details.root_domain,
        details.subdomain,
        details.asset,
        details.canonical_asset,
        details.target,
      ];
      if (!candidates.some((c) => matchesDomainFilter(c, domainFilter))) {
        return false;
      }
    }

    return true;
  });
}

/**
 * Formatea una marca temporal de último escaneo en formato relativo legible en español.
 */
export function formatRelativeScanTime(value, nowMs = Date.now()) {
  if (!value) return "Sin escaneos";
  const parsed = new Date(value);
  if (Number.isNaN(parsed.getTime())) return "Sin escaneos";

  const diffSec = Math.floor((nowMs - parsed.getTime()) / 1000);
  if (diffSec < 60) return "ahora";
  if (diffSec < 3600) return `hace ${Math.floor(diffSec / 60)}m`;
  if (diffSec < 86400) return `hace ${Math.floor(diffSec / 3600)}h`;
  const days = Math.floor(diffSec / 86400);
  if (days < 30) return `hace ${days}d`;
  return parsed.toLocaleDateString("es-CL", {
    year: "numeric",
    month: "2-digit",
    day: "2-digit",
  });
}

/**
 * Traduce severidad a adjetivo natural en español para resúmenes de eventos.
 */
export function humanizeSeverityAdjective(severity) {
  const s = String(severity || "").trim().toUpperCase();
  if (s === "CRITICAL") return "crítico";
  if (s === "HIGH") return "alto";
  if (s === "MEDIUM") return "medio";
  if (s === "LOW") return "bajo";
  return "informativo";
}

/**
 * Traduce el origen técnico (PERIMETER_DIFF / PORTAL_ACTION) a etiqueta limpia para la UI.
 */
export function humanizeAuditOrigin(isDiff) {
  return isDiff ? "Perímetro" : "Portal";
}

/**
 * Traduce la categoría interna del Audit Log a etiqueta legible en español.
 */
export function humanizeAuditCategory(category) {
  const c = String(category || "").trim().toUpperCase();
  if (c === "DOMAIN") return "Dominio";
  if (c === "SCAN") return "Escaneo";
  if (c === "DIFF") return "Perímetro";
  return "Portal";
}

/**
 * Normaliza mensajes históricos ya almacenados en Firestore al renderizarlos:
 * - Reemplaza "Evento FINDING_CONFIRMED registrado en <dom>" por "Hallazgo confirmado en <dom>".
 * - Limpia pluralizaciones robóticas con "(s)" respetando singular/plural según el número precedente.
 */
export function normalizeHistoricalAuditText(rawText) {
  let text = String(rawText == null ? "" : rawText);
  if (!text) return "";

  text = text
    .replace(/Evento\s+FINDING_CONFIRMED\s+registrado\s+en\s+/gi, "Hallazgo confirmado en ")
    .replace(/Evento\s+FINDING_CONFIRMED\s+registrado/gi, "Hallazgo confirmado")
    .replace(
      /Evento\s+FINDING_AUTO_RESOLVED\s+registrado\s+en\s+/gi,
      "Hallazgo resuelto automáticamente en "
    )
    .replace(
      /Evento\s+FINDING_DISCARDED_TRANSIENT\s+registrado\s+en\s+/gi,
      "Señal transitoria descartada en "
    );

  // Frases encadenadas con número y sufijo "(s)" (ej. 14 items detectados)
  text = text.replace(
    /(\d+)\s+([a-zA-ZáéíóúñÁÉÍÓÚÑ]+)\(s\)\s+([a-zA-ZáéíóúñÁÉÍÓÚÑ]+)\(s\)/g,
    (_m, numStr, word1, word2) => {
      const n = Number(numStr);
      return Math.abs(n) === 1
        ? `${numStr} ${word1} ${word2}`
        : `${numStr} ${word1}s ${word2}s`;
    }
  );

  // Sustantivo simple con número y sufijo "(s)"
  text = text.replace(
    /(\d+)\s+([a-zA-ZáéíóúñÁÉÍÓÚÑ]+)\(s\)/g,
    (_m, numStr, word) => {
      const n = Number(numStr);
      return Math.abs(n) === 1 ? `${numStr} ${word}` : `${numStr} ${word}s`;
    }
  );

  // Cualquier sustantivo remanente con "(s)" sin número precedente
  text = text.replace(/([a-zA-ZáéíóúñÁÉÍÓÚÑ]+)\(s\)/g, "$1s");

  return text;
}
