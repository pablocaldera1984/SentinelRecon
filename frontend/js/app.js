// frontend/js/app.js
// Orquestación de vistas del portal multi-tenant SentinelRecon (XSS-safe, tokens solo en memoria).

import {
  confirmTotpEnrollment,
  formatAuthError,
  generateTotpEnrollmentSecret,
  getFreshIdToken,
  initFirebaseAuth,
  loginWithEmailAndPassword,
  logoutCurrentUser,
  resolveTotpSignInChallenge,
  subscribeAuthState,
} from "/portal/static/js/auth.js?v=20261229b";
import {
  calculatePostureScore,
  filterAssets,
  filterAuditLogs,
  filterFindings,
  formatRelativeScanTime,
  getPostureGrade,
  humanizeAuditCategory,
  humanizeAuditOrigin,
  humanizeSeverityAdjective,
  normalizeHistoricalAuditText,
  pluralize,
  resolveCtemPriority,
  resolveLifecycleStatus,
  sortFindingsByRisk,
} from "/portal/static/js/portal_utils.js?v=20261229b";

const STATIC_EGRESS_IP = "136.113.160.136";
const GAUGE_CIRCUMFERENCE = 2 * Math.PI * 56; // r=56 -> ~351.86

const TAB_HEADER_META = {
  summary: {
    title: "Resumen",
    subtitle: "Postura determinista, distribución de severidad y actividad reciente del perímetro",
  },
  domains: {
    title: "Dominios",
    subtitle: "Autoservicio de verificación DNS TXT y control de escaneos pasivos / activos",
  },
  findings: {
    title: "Hallazgos y Activos",
    subtitle: "Alertas deterministas priorizadas e inventario de subdominios descubiertos",
  },
  audit: {
    title: "Audit Log",
    subtitle: "Historial cronológico inmutable de cambios del perímetro y acciones del portal",
  },
};

const state = {
  me: null,
  activeTab: "summary",
  pendingResolver: null,
  pendingTotpSecret: null,
  lastScanAt: null,
  domains: [],
  findings: [],
  assets: [],
  auditLogs: [],
};

// =====================================================================
// Utilidades de Seguridad XSS y UI
// =====================================================================

export function escapeHtml(value) {
  return String(value == null ? "" : value)
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;")
    .replace(/`/g, "&#96;");
}

function showView(viewId) {
  const views = [
    "view-loading",
    "view-login",
    "view-mfa-challenge",
    "view-mfa-enroll",
    "view-no-tenant",
    "view-portal",
  ];
  for (const id of views) {
    const el = document.getElementById(id);
    if (el) {
      el.classList.toggle("hidden", id !== viewId);
    }
  }
}

function showInlineError(elementId, message) {
  const el = document.getElementById(elementId);
  if (!el) return;
  if (!message) {
    el.textContent = "";
    el.classList.add("hidden");
    return;
  }
  el.textContent = message;
  el.classList.remove("hidden");
}

function showToast(message, variant = "info") {
  const container = document.getElementById("toast-container");
  if (!container) return;

  const palette = {
    success: "bg-obsidian-800 border-emerald-500/35 text-emerald-200",
    error: "bg-obsidian-800 border-rose-500/35 text-rose-200",
    warning: "bg-obsidian-800 border-amber-500/35 text-amber-200",
    info: "bg-obsidian-800 border-white/[0.14] text-slate-100",
  };

  const toast = document.createElement("div");
  toast.className = `rounded-xl border px-3.5 py-2.5 text-xs font-medium shadow-2xl ${palette[variant] || palette.info}`;
  toast.textContent = message;
  container.appendChild(toast);

  window.setTimeout(() => {
    toast.remove();
  }, 3800);
}

function flashCopyFeedback(button, originalLabel, copiedLabel = "Copiado ✓") {
  if (!button) return;
  button.textContent = copiedLabel;
  button.classList.add("text-emerald-300", "border-emerald-500/40");
  window.setTimeout(() => {
    button.textContent = originalLabel;
    button.classList.remove("text-emerald-300", "border-emerald-500/40");
  }, 2000);
}

function formatIsoDate(value) {
  if (!value) return "—";
  const parsed = new Date(value);
  if (Number.isNaN(parsed.getTime())) return String(value);
  return parsed.toLocaleString("es-CL", {
    year: "numeric",
    month: "2-digit",
    day: "2-digit",
    hour: "2-digit",
    minute: "2-digit",
  });
}

function formatRelativeOrShortDate(value) {
  if (!value) return "—";
  const parsed = new Date(value);
  if (Number.isNaN(parsed.getTime())) return String(value);

  const diffSec = Math.floor((Date.now() - parsed.getTime()) / 1000);
  if (diffSec >= 0 && diffSec < 60) return "ahora";
  if (diffSec >= 60 && diffSec < 3600) return `hace ${Math.floor(diffSec / 60)}m`;
  if (diffSec >= 3600 && diffSec < 86400) return `hace ${Math.floor(diffSec / 3600)}h`;
  return formatIsoDate(value);
}

function clearMemoryState() {
  state.me = null;
  state.pendingResolver = null;
  state.pendingTotpSecret = null;
  state.lastScanAt = null;
  state.domains = [];
  state.findings = [];
  state.assets = [];
  state.auditLogs = [];

  const clearIds = [
    "domains-list-container",
    "findings-container",
    "assets-table-body",
    "audit-timeline-container",
    "summary-recent-activity",
  ];
  for (const id of clearIds) {
    const el = document.getElementById(id);
    if (el) el.textContent = "";
  }
}

function setMobileSidebarOpen(isOpen) {
  const sidebar = document.getElementById("portal-sidebar");
  const backdrop = document.getElementById("sidebar-backdrop");
  if (!sidebar || !backdrop) return;
  sidebar.classList.toggle("-translate-x-full", !isOpen);
  backdrop.classList.toggle("hidden", !isOpen);
}

// =====================================================================
// Cliente HTTP autenticado con Bearer al vuelo (solo en memoria)
// =====================================================================

async function apiFetch(path, options = {}) {
  const token = await getFreshIdToken(Boolean(options.forceRefreshToken));
  if (!token) {
    throw new Error("Sesión no autenticada.");
  }

  const headers = {
    Accept: "application/json",
    Authorization: `Bearer ${token}`,
    ...(options.body ? { "Content-Type": "application/json" } : {}),
  };

  const resp = await fetch(path, {
    method: options.method || "GET",
    headers,
    body: options.body ? JSON.stringify(options.body) : undefined,
  });

  let data = null;
  try {
    data = await resp.json();
  } catch {
    data = null;
  }

  return { ok: resp.ok, status: resp.status, data };
}

// =====================================================================
// Flujo de Sesión, Enrolamiento 2FA y Arranque del Portal
// =====================================================================

async function startMandatoryTotpEnrollmentFlow() {
  showView("view-mfa-enroll");
  showInlineError("enroll-error", "");

  const qrContainer = document.getElementById("totp-qr-container");
  const secretEl = document.getElementById("totp-secret-key");
  if (qrContainer) qrContainer.textContent = "Generando QR...";
  if (secretEl) secretEl.textContent = "Cargando...";

  try {
    const { totpSecret, secretKey, qrUri } = await generateTotpEnrollmentSecret();
    state.pendingTotpSecret = totpSecret;

    if (secretEl) secretEl.textContent = secretKey;
    if (qrContainer) {
      qrContainer.textContent = "";
      if (typeof window.QRCode === "function") {
        new window.QRCode(qrContainer, {
          text: qrUri,
          width: 180,
          height: 180,
          colorDark: "#080A0F",
          colorLight: "#ffffff",
        });
      } else {
        const fallback = document.createElement("p");
        fallback.className = "text-xs text-slate-700 p-2 text-center";
        fallback.textContent = "Usa la clave manual en Google Authenticator.";
        qrContainer.appendChild(fallback);
      }
    }
  } catch (error) {
    showInlineError("enroll-error", formatAuthError(error));
  }
}

async function verifySessionAndBootPortal(forceRefresh = false) {
  showView("view-loading");

  try {
    const res = await apiFetch("/api/v1/me", { forceRefreshToken: forceRefresh });
    if (res.status === 403 && res.data && res.data.detail === "MFA_REQUIRED") {
      await startMandatoryTotpEnrollmentFlow();
      return;
    }
    if (res.status === 403 && res.data && res.data.detail === "TENANT_NOT_ASSIGNED") {
      showView("view-no-tenant");
      return;
    }
    if (!res.ok) {
      await logoutCurrentUser();
      clearMemoryState();
      showView("view-login");
      showInlineError("login-error", "Tu sesión expiró o no es válida. Inicia sesión nuevamente.");
      return;
    }

    state.me = res.data;
    renderPortalHeader();
    showView("view-portal");
    switchTab(state.activeTab || "summary");
    await Promise.all([
      loadSummary(),
      loadDomains(),
      loadFindingsAndAssets(),
      loadAuditLogs(),
    ]);
  } catch (error) {
    showView("view-login");
    showInlineError("login-error", formatAuthError(error));
  }
}

function renderPortalHeader() {
  const me = state.me;
  if (!me) return;

  const emailEl = document.getElementById("nav-user-email");
  const roleEl = document.getElementById("nav-user-role");
  const avatarEl = document.getElementById("nav-user-avatar");
  const zeroAiBanner = document.getElementById("summary-zero-ai-banner");

  const displayEmail = me.email || me.uid || "usuario";
  if (emailEl) emailEl.textContent = displayEmail;
  if (roleEl) roleEl.textContent = me.tenant_role || me.role || "viewer";
  if (avatarEl) avatarEl.textContent = displayEmail.charAt(0).toUpperCase();

  if (zeroAiBanner) {
    zeroAiBanner.classList.toggle("hidden", me.ai_enabled !== false);
  }
}

// =====================================================================
// Vista 1: Resumen (KPIs + SVG Gauge Determinista + Actividad Reciente)
// =====================================================================

function renderPostureGauge(crit, high, med, low, explicitScore = null) {
  const totalOpen = crit + high + med + low;
  const score =
    typeof explicitScore === "number" && Number.isFinite(explicitScore)
      ? Math.max(0, Math.min(100, Math.round(explicitScore)))
      : calculatePostureScore(crit, high, med, low);
  const { strokeColor, gradeLabel, pillClass, caption } = getPostureGrade(score, totalOpen);

  const arcEl = document.getElementById("posture-gauge-arc");
  if (arcEl) {
    const offset = GAUGE_CIRCUMFERENCE * (1 - score / 100);
    arcEl.setAttribute("stroke-dasharray", GAUGE_CIRCUMFERENCE.toFixed(2));
    arcEl.setAttribute("stroke-dashoffset", offset.toFixed(2));
    arcEl.setAttribute("stroke", strokeColor);
  }

  const scoreEl = document.getElementById("posture-score-value");
  if (scoreEl) scoreEl.textContent = String(score);

  const pillEl = document.getElementById("gauge-grade-pill");
  if (pillEl) {
    pillEl.textContent = gradeLabel;
    pillEl.className = `px-2 py-0.5 rounded-md border text-[11px] font-mono font-semibold ${pillClass}`;
  }

  const capEl = document.getElementById("posture-score-caption");
  if (capEl) capEl.textContent = caption;

  const totalLabel = document.getElementById("severity-total-label");
  if (totalLabel) {
    totalLabel.textContent = pluralize(totalOpen, "hallazgo abierto", "hallazgos abiertos");
  }

  const setDist = (id, val) => {
    const el = document.getElementById(id);
    if (el) el.textContent = String(val);
  };
  setDist("dist-count-critical", crit);
  setDist("dist-count-high", high);
  setDist("dist-count-medium", med);
  setDist("dist-count-low", low);

  const barEl = document.getElementById("severity-distribution-bar");
  if (barEl) {
    if (totalOpen === 0) {
      barEl.innerHTML = `<div class="h-full w-full bg-emerald-500/40 rounded-full"></div>`;
    } else {
      const segments = [
        { count: crit, color: "bg-rose-500" },
        { count: high, color: "bg-amber-500" },
        { count: med, color: "bg-sky-400" },
        { count: low, color: "bg-slate-500" },
      ].filter((s) => s.count > 0);

      barEl.innerHTML = segments
        .map((s) => {
          const pct = Math.max(4, Math.round((s.count / totalOpen) * 100));
          return `<div class="h-full ${s.color} first:rounded-l-full last:rounded-r-full" style="width:${pct}%"></div>`;
        })
        .join("");
    }
  }
}

function renderSummaryRecentActivity() {
  const container = document.getElementById("summary-recent-activity");
  if (!container) return;

  const recent = (state.auditLogs || []).slice(0, 5);
  if (!recent.length) {
    container.innerHTML = `
      <div class="p-8 text-center">
        <svg class="w-7 h-7 mx-auto text-slate-600 mb-2" fill="none" stroke="currentColor" stroke-width="1.5" viewBox="0 0 24 24">
          <path stroke-linecap="round" stroke-linejoin="round" d="M3 12a9 9 0 109-9 9.75 9.75 0 00-6.74 2.74L3 8M12 7v5l3 2" />
        </svg>
        <p class="text-xs font-medium text-slate-300">Sin eventos recientes</p>
        <p class="text-[11px] text-slate-500 mt-1">Registra un dominio o ejecuta un escaneo para visualizar la actividad del perímetro.</p>
      </div>`;
    return;
  }

  const badgePalette = {
    CRITICAL: "bg-rose-500/10 border-rose-500/25 text-rose-300",
    HIGH: "bg-amber-500/10 border-amber-500/25 text-amber-300",
    MEDIUM: "bg-sky-500/10 border-sky-500/25 text-sky-300",
    LOW: "bg-slate-400/10 border-white/[0.1] text-slate-300",
    INFO: "bg-white/[0.04] border-white/[0.08] text-slate-300",
  };

  container.innerHTML = recent
    .map((log) => {
      const meta = classifyAuditLogMeta(log);
      const summaryText = formatAuditLogSummary(log, meta);
      const timeText = formatRelativeOrShortDate(log.timestamp);
      const badgeCls = badgePalette[meta.severity] || badgePalette.INFO;

      return `
        <div class="px-5 py-3 hover:bg-white/[0.02] transition flex items-center justify-between gap-3">
          <div class="flex items-center gap-3 min-w-0">
            <span class="px-1.5 py-0.5 rounded border text-[10px] font-mono font-semibold shrink-0 ${badgeCls}">${escapeHtml(meta.severity)}</span>
            <p class="text-xs text-slate-200 truncate">${escapeHtml(summaryText)}</p>
          </div>
          <span class="text-[11px] font-mono tabular-nums text-slate-500 shrink-0">${escapeHtml(timeText)}</span>
        </div>`;
    })
    .join("");
}

function resolveLatestScanTimestamp(preferredTimestamp = null) {
  const candidates = [];
  if (preferredTimestamp) candidates.push(preferredTimestamp);
  for (const dom of state.domains || []) {
    if (dom.last_scan_at) candidates.push(dom.last_scan_at);
    if (dom.last_active_scan_at) candidates.push(dom.last_active_scan_at);
    if (dom.last_passive_scan_at) candidates.push(dom.last_passive_scan_at);
  }
  const diffFallback = [];
  for (const log of state.auditLogs || []) {
    const act = String(log.action || "").toUpperCase();
    const ts = log.timestamp || log.detected_at || log.created_at;
    if (!ts) continue;
    if (act.includes("SCAN")) {
      candidates.push(ts);
    } else if (log.type === "PERIMETER_DIFF") {
      diffFallback.push(ts);
    }
  }
  const pool = candidates.length ? candidates : diffFallback;
  let latestTs = null;
  let latestMs = -Infinity;
  for (const raw of pool) {
    const ms = new Date(raw).getTime();
    if (!Number.isNaN(ms) && ms > latestMs) {
      latestMs = ms;
      latestTs = raw;
    }
  }
  return latestTs;
}

function updateSummaryLastScanLabel() {
  const lastScanEl = document.getElementById("summary-last-scan");
  if (!lastScanEl) return;
  const latestTs = resolveLatestScanTimestamp(state.lastScanAt);
  lastScanEl.textContent = `Último escaneo: ${formatRelativeScanTime(latestTs)}`;
  if (latestTs) {
    lastScanEl.setAttribute("title", formatIsoDate(latestTs));
  }
}

async function loadSummary() {
  const res = await apiFetch("/api/v1/dashboard/summary");
  if (!res.ok || !res.data) return;

  const data = res.data;
  const dom = data.domains || {};
  const assets = data.assets || {};
  const sev = data.open_findings_by_severity || {};
  const openLife = data.open_findings_by_lifecycle || data.findings_by_lifecycle || {};

  state.lastScanAt = data.last_scan_at || state.lastScanAt;

  const setText = (id, val) => {
    const el = document.getElementById(id);
    if (el) el.textContent = String(val);
  };

  const assetsTotal = Number(assets.total || 0);
  const assetsWildcards = Number(assets.wildcards || 0);
  const crit = Number(sev.CRITICAL || 0);
  const high = Number(sev.HIGH || 0);
  const med = Number(sev.MEDIUM || 0);
  const low = Number(sev.LOW || 0);
  const totalOpen = crit + high + med + low;
  let confirmedCount = Number(openLife.CONFIRMED || 0);
  const pendingCount = Number(openLife.PENDING_CONFIRMATION || 0);
  if (confirmedCount === 0 && pendingCount === 0 && totalOpen > 0) {
    confirmedCount = totalOpen;
  }

  setText("kpi-domains-total", dom.total || 0);
  setText("kpi-domains-verified", dom.verified || 0);
  setText("kpi-domains-pending", dom.pending || 0);

  setText("kpi-assets-total", assetsTotal);
  setText("kpi-assets-regular", Math.max(0, assetsTotal - assetsWildcards));
  setText("kpi-assets-wildcards", assetsWildcards);

  setText("kpi-findings-crit-high", crit + high);
  setText("kpi-sev-critical", crit);
  setText("kpi-sev-high", high);
  setText("kpi-lifecycle-confirmed", pluralize(confirmedCount, "confirmado", "confirmados"));
  setText("kpi-lifecycle-pending", `${pendingCount} en verificación (2-de-2)`);

  const postureLifeEl = document.getElementById("posture-lifecycle-summary");
  if (postureLifeEl) {
    postureLifeEl.textContent =
      `${pluralize(confirmedCount, "confirmado", "confirmados")} · ` +
      `${pendingCount} en verificación (2-de-2)`;
  }

  setText("kpi-findings-med-low", med + low);
  setText("kpi-sev-medium", med);
  setText("kpi-sev-low", low);

  const navBadge = document.getElementById("nav-findings-badge");
  if (navBadge) {
    const urgent = crit + high;
    navBadge.textContent = String(urgent);
    navBadge.classList.toggle("hidden", urgent === 0);
  }

  updateSummaryLastScanLabel();
  renderPostureGauge(crit, high, med, low, data.posture_score);
}

// =====================================================================
// Vista 2: Dominios (Autoservicio DNS TXT + Escaneos)
// =====================================================================

function resolveDomainLastScan(dom) {
  const candidates = [dom.last_scan_at, dom.last_active_scan_at, dom.last_passive_scan_at].filter(Boolean);
  const fqdn = String(dom.fqdn || "").trim().toLowerCase();
  const domId = String(dom.domain_id || "").trim();
  const diffFallback = [];
  for (const log of state.auditLogs || []) {
    const act = String(log.action || "").toUpperCase();
    const isScan = act.includes("SCAN");
    const isDiff = log.type === "PERIMETER_DIFF";
    if (!isScan && !isDiff) continue;
    const d = log && typeof log.details === "object" && log.details ? log.details : {};
    if ((d.domain_id && d.domain_id === domId) || (d.fqdn && String(d.fqdn).toLowerCase() === fqdn)) {
      const ts = log.timestamp || log.detected_at || log.created_at;
      if (ts) {
        if (isScan) candidates.push(ts);
        else diffFallback.push(ts);
      }
    }
  }
  const pool = candidates.length ? candidates : diffFallback;
  let latestTs = null;
  let latestMs = -Infinity;
  for (const raw of pool) {
    const ms = new Date(raw).getTime();
    if (!Number.isNaN(ms) && ms > latestMs) {
      latestMs = ms;
      latestTs = raw;
    }
  }
  return latestTs;
}

function resolveDomainOpenFindingsCount(dom) {
  if (typeof dom.open_findings_count === "number") {
    return dom.open_findings_count;
  }
  const fqdn = String(dom.fqdn || "").trim().toLowerCase().replace(/\.$/, "");
  const domId = String(dom.domain_id || "").trim().toLowerCase();
  return (state.findings || []).filter((f) => {
    const st = String(f.status || "OPEN").trim().toUpperCase();
    if (st !== "OPEN" && st !== "CONFIRMED") return false;
    const fDomId = String(f.domain_id || "").trim().toLowerCase();
    const fRoot = String(f.root_domain || "").trim().toLowerCase().replace(/\.$/, "");
    const fSub = String(f.subdomain || "").trim().toLowerCase().replace(/\.$/, "");
    return (
      (fDomId && fDomId === domId) ||
      (fRoot && fRoot === fqdn) ||
      (fqdn && (fSub === fqdn || fSub.endsWith(`.${fqdn}`)))
    );
  }).length;
}

async function loadDomains() {
  const container = document.getElementById("domains-list-container");
  const res = await apiFetch("/api/v1/domains");
  if (!res.ok || !res.data) {
    if (container) container.innerHTML = `<div class="p-6 text-xs text-rose-300">Error cargando dominios.</div>`;
    return;
  }

  state.domains = res.data.domains || [];
  populateDomainFilters();
  renderDomains();
  updateSummaryLastScanLabel();
}

export function buildItVerificationInstructions(fqdn, token) {
  const cleanFqdn = String(fqdn || "").trim();
  const cleanToken = String(token || "").trim();
  return [
    `Hola equipo TI, necesitamos agregar un registro DNS TXT en ${cleanFqdn} para validación de propiedad de solo lectura de nuestro monitoreo de ciberseguridad (SentinelRecon). Este registro no afecta la web ni el correo electrónico.`,
    "",
    "Parámetros exactos:",
    "Tipo: TXT",
    `Host / Nombre: @ (o _sentinel-verify.${cleanFqdn})`,
    `Valor: ${cleanToken}`,
  ].join("\n");
}

function renderDomains() {
  const container = document.getElementById("domains-list-container");
  if (!container) return;

  if (!state.domains.length) {
    container.innerHTML = `
      <div class="p-10 text-center">
        <svg class="w-8 h-8 mx-auto text-slate-600 mb-3" fill="none" stroke="currentColor" stroke-width="1.5" viewBox="0 0 24 24">
          <circle cx="12" cy="12" r="9" />
          <path stroke-linecap="round" stroke-linejoin="round" d="M3.6 9h16.8M3.6 15h16.8M12 3a13.5 13.5 0 010 18" />
        </svg>
        <p class="text-sm font-medium text-slate-200">Sin dominios registrados</p>
        <p class="text-xs text-slate-500 mt-1">Registra tu primer dominio arriba para iniciar el descubrimiento pasivo y habilitar la verificación DNS TXT.</p>
      </div>`;
    return;
  }

  container.innerHTML = state.domains
    .map((dom) => {
      const isVerified = dom.verification_status === "VERIFIED" || dom.status === "VERIFIED";
      const verificationMethod = String(
        dom.verification_method || (isVerified ? "DNS_TXT" : "")
      ).toUpperCase();
      const isContractVerified = isVerified && verificationMethod === "CONTRACT_SIGNED";
      const canRunActive = isVerified && dom.active_scan_enabled !== false;
      const safeId = escapeHtml(dom.domain_id);
      const safeFqdn = escapeHtml(dom.fqdn);
      const safeToken = escapeHtml(dom.verification_token);
      const safeContractRef = escapeHtml(dom.contract_ref || "");

      let statusBadge;
      if (isContractVerified) {
        const contractTitle = safeContractRef
          ? `Autorización contractual: ${safeContractRef}`
          : "Verificado por contrato firmado";
        statusBadge = `<span title="${contractTitle}" class="inline-flex items-center gap-1.5 px-2 py-0.5 rounded-md bg-emerald-500/10 border border-emerald-500/25 text-emerald-300 text-[11px] font-mono font-medium"><span class="w-1.5 h-1.5 rounded-full bg-emerald-400"></span>Verificado · Contrato</span>`;
      } else if (isVerified) {
        statusBadge = `<span class="inline-flex items-center gap-1.5 px-2 py-0.5 rounded-md bg-emerald-500/10 border border-emerald-500/25 text-emerald-300 text-[11px] font-mono font-medium"><span class="w-1.5 h-1.5 rounded-full bg-emerald-400"></span>Verificado · DNS TXT</span>`;
      } else {
        statusBadge = `<span class="inline-flex items-center gap-1.5 px-2 py-0.5 rounded-md bg-amber-500/10 border border-amber-500/25 text-amber-300 text-[11px] font-mono font-medium"><span class="w-1.5 h-1.5 rounded-full bg-amber-400"></span>PENDING</span>`;
      }

      const txtBlock = !isVerified
        ? `
          <div class="mt-4 terminal-box rounded-xl overflow-hidden">
            <div class="px-3.5 py-2 border-b border-white/[0.06] flex items-center justify-between text-[11px] text-slate-400">
              <span class="font-mono">DNS TXT • Verificación de propiedad</span>
              <span class="text-amber-300/90">Host: <span class="font-mono">@</span> (<span class="font-mono">${safeFqdn}</span>) o <span class="font-mono">_sentinel-verify.${safeFqdn}</span></span>
            </div>
            <div class="p-3.5 flex flex-wrap items-center gap-2.5">
              <code class="flex-1 text-xs font-mono text-cyan-300 break-all select-all">${safeToken}</code>
              <button type="button" data-action="copy-token" data-token="${safeToken}"
                class="px-3 py-1.5 rounded-lg bg-white/[0.05] hover:bg-white/[0.1] text-xs font-medium text-slate-200 border border-white/[0.09] transition whitespace-nowrap">
                Copiar TXT
              </button>
              <button type="button" data-action="copy-it-instructions" data-fqdn="${safeFqdn}" data-token="${safeToken}"
                class="px-3 py-1.5 rounded-lg bg-cyan-500/10 hover:bg-cyan-500/20 text-xs font-medium text-cyan-200 border border-cyan-500/30 transition whitespace-nowrap">
                Enviar instrucciones a TI
              </button>
              <button type="button" data-action="verify-domain" data-domain-id="${safeId}"
                class="px-3 py-1.5 rounded-lg bg-amber-500 hover:bg-amber-400 text-obsidian-950 font-semibold text-xs transition whitespace-nowrap">
                Verificar DNS TXT
              </button>
            </div>
          </div>`
        : "";

      const activeBtn = canRunActive
        ? `<button type="button" data-action="scan-active" data-domain-id="${safeId}"
            class="px-3 py-1.5 rounded-lg bg-emerald-500/10 hover:bg-emerald-500/20 border border-emerald-500/30 text-emerald-300 text-xs font-medium transition">
            Escaneo Activo (Solo Lectura)
          </button>`
        : `<button type="button" disabled
            title="Verifica la propiedad del dominio (DNS TXT o contrato) para habilitar el escaneo activo de solo lectura."
            class="px-3 py-1.5 rounded-lg bg-white/[0.02] border border-white/[0.06] text-slate-500 text-xs font-medium cursor-not-allowed">
            Escaneo Activo (Solo Lectura)
          </button>`;

      const lastScanTs = resolveDomainLastScan(dom);
      const lastScanLabel = formatRelativeScanTime(lastScanTs);
      const openFindingsCount = resolveDomainOpenFindingsCount(dom);
      const findingsCountText = pluralize(openFindingsCount, "hallazgo", "hallazgos");
      const findingsPillClass =
        openFindingsCount > 0
          ? "bg-amber-500/10 border-amber-500/25 text-amber-300"
          : "bg-white/[0.03] border-white/[0.08] text-slate-400";

      return `
        <div class="p-5 hover:bg-white/[0.015] transition">
          <div class="flex flex-wrap items-center justify-between gap-3">
            <div class="space-y-1.5 min-w-0">
              <div class="flex flex-wrap items-center gap-2.5">
                <span class="text-sm font-semibold font-mono text-white">${safeFqdn}</span>
                ${statusBadge}
              </div>
              <div class="flex flex-wrap items-center gap-2 text-[11px] tabular-nums text-slate-400">
                <span class="inline-flex items-center gap-1" title="${lastScanTs ? escapeHtml(formatIsoDate(lastScanTs)) : "Sin escaneos registrados"}">
                  <span class="text-slate-500">Último escaneo:</span>
                  <span class="font-mono text-slate-300">${escapeHtml(lastScanLabel)}</span>
                </span>
                <span class="text-slate-600">·</span>
                <span class="inline-flex items-center px-2 py-0.5 rounded-md border font-mono text-[10px] font-medium ${findingsPillClass}">
                  ${escapeHtml(findingsCountText)}
                </span>
              </div>
            </div>
            <div class="flex flex-wrap items-center gap-2">
              <button type="button" data-action="scan-passive" data-domain-id="${safeId}"
                class="px-3 py-1.5 rounded-lg bg-white/[0.04] hover:bg-white/[0.08] border border-white/[0.09] text-slate-200 text-xs font-medium transition">
                Escaneo Pasivo
              </button>
              ${activeBtn}
              <button type="button" data-action="delete-domain" data-domain-id="${safeId}" data-fqdn="${safeFqdn}"
                class="px-3 py-1.5 rounded-lg bg-transparent hover:bg-rose-500/10 hover:border-rose-500/30 hover:text-rose-200 border border-white/[0.07] text-slate-400 text-xs font-medium transition">
                Eliminar
              </button>
            </div>
          </div>
          ${txtBlock}
        </div>`;
    })
    .join("");
}

// =====================================================================
// Vista 3: Hallazgos y Activos
// =====================================================================

function populateDomainFilters() {
  const selectIds = ["filter-finding-domain", "filter-audit-domain"];
  const domainMap = new Map();

  for (const dom of state.domains || []) {
    const fqdn = String(dom.fqdn || "").trim().toLowerCase().replace(/\.$/, "");
    if (fqdn) domainMap.set(fqdn, fqdn);
  }
  for (const finding of state.findings || []) {
    const rootDom = String(finding.root_domain || "").trim().toLowerCase().replace(/\.$/, "");
    if (rootDom) domainMap.set(rootDom, rootDom);
  }
  for (const asset of state.assets || []) {
    const rootDom = String(asset.root_domain || "").trim().toLowerCase().replace(/\.$/, "");
    if (rootDom) domainMap.set(rootDom, rootDom);
  }

  const sortedDomains = Array.from(domainMap.keys()).sort();

  for (const selectId of selectIds) {
    const select = document.getElementById(selectId);
    if (!select) continue;

    const previousValue = select.value;
    select.textContent = "";

    const allOption = document.createElement("option");
    allOption.value = "";
    allOption.textContent = "Todos los dominios";
    select.appendChild(allOption);

    for (const fqdn of sortedDomains) {
      const opt = document.createElement("option");
      opt.value = fqdn;
      opt.textContent = fqdn;
      select.appendChild(opt);
    }

    if (previousValue && domainMap.has(previousValue)) {
      select.value = previousValue;
    }
  }
}

async function loadFindingsAndAssets() {
  const [findingsRes, assetsRes] = await Promise.all([
    apiFetch("/api/v1/dashboard/findings"),
    apiFetch("/api/v1/dashboard/assets"),
  ]);

  if (findingsRes.ok && findingsRes.data) {
    state.findings = findingsRes.data.findings || [];
  }
  if (assetsRes.ok && assetsRes.data) {
    state.assets = assetsRes.data.assets || [];
  }

  populateDomainFilters();
  if (findingsRes.ok && findingsRes.data) {
    renderFindings();
    if (state.domains.length) {
      renderDomains();
    }
  }
  if (assetsRes.ok && assetsRes.data) {
    renderAssets();
  }
}

function renderFindings() {
  const container = document.getElementById("findings-container");
  if (!container) return;

  const sevEl = document.getElementById("filter-finding-severity");
  const domEl = document.getElementById("filter-finding-domain");
  const prioEl = document.getElementById("filter-finding-priority");

  const selectedDomain = domEl ? domEl.value : "";
  const filtered = filterFindings(state.findings, {
    severity: sevEl ? sevEl.value : "",
    domain: selectedDomain,
    priority: prioEl ? prioEl.value : "",
  });
  const orderedFindings = sortFindingsByRisk(filtered);

  if (!orderedFindings.length) {
    const emptyTitle = selectedDomain
      ? `No hay hallazgos para ${escapeHtml(selectedDomain)} con los filtros seleccionados`
      : "Sin hallazgos abiertos para los filtros seleccionados";
    container.innerHTML = `
      <div class="p-10 text-center">
        <svg class="w-8 h-8 mx-auto text-emerald-400/70 mb-3" fill="none" stroke="currentColor" stroke-width="1.5" viewBox="0 0 24 24">
          <path stroke-linecap="round" stroke-linejoin="round" d="M12 3l8 4v5c0 5.25-3.5 9.74-8 11-4.5-1.26-8-5.75-8-11V7l8-4z" />
          <path stroke-linecap="round" stroke-linejoin="round" d="M9 12l2 2 4-4" />
        </svg>
        <p class="text-sm font-medium text-slate-200">${emptyTitle}</p>
        <p class="text-xs text-slate-500 mt-1">Ajusta los filtros o ejecuta un Escaneo Activo (Solo Lectura) sobre un dominio verificado.</p>
      </div>`;
    return;
  }

  const sevStyles = {
    CRITICAL: "bg-rose-500/10 border-rose-500/25 text-rose-300",
    HIGH: "bg-amber-500/10 border-amber-500/25 text-amber-300",
    MEDIUM: "bg-sky-500/10 border-sky-500/25 text-sky-300",
    LOW: "bg-white/[0.04] border-white/[0.1] text-slate-300",
    INFO: "bg-white/[0.04] border-white/[0.08] text-slate-400",
  };

  const priorityStyles = {
    P0: "bg-rose-500/20 border-rose-500/40 text-rose-200",
    P1: "bg-amber-500/15 border-amber-500/35 text-amber-200",
    P2: "bg-sky-500/15 border-sky-500/30 text-sky-200",
    P3: "bg-white/[0.05] border-white/[0.12] text-slate-300",
  };

  container.innerHTML = orderedFindings
    .map((f) => {
      const sevRaw = String(f.severity || "MEDIUM").toUpperCase();
      const sev = escapeHtml(sevRaw);
      const priorityRaw = resolveCtemPriority(f);
      const priority = escapeHtml(priorityRaw);
      const lifecycleRaw = resolveLifecycleStatus(f);
      const code = escapeHtml(f.code || "FINDING");
      const title = escapeHtml(f.title || f.code || "Hallazgo de Seguridad");
      const sub = escapeHtml(f.subdomain || f.root_domain || "—");
      const summary = escapeHtml(f.deterministic_summary || f.summary || "");
      const compliance = escapeHtml(f.compliance_reference || "");
      const isDangling =
        f.category === "DANGLING_IP" ||
        String(f.code || "").includes("DANGLING_IP") ||
        String(f.code || "").includes("TAKEOVER");

      let lifecycleBadge = `<span class="px-2 py-0.5 rounded-md bg-emerald-500/10 border border-emerald-500/25 text-emerald-300 text-[10px] font-medium">Confirmado</span>`;
      if (lifecycleRaw === "PENDING_CONFIRMATION") {
        lifecycleBadge = `<span title="Histéresis 2-de-2: pendiente de segunda confirmación para evitar falsos positivos" class="px-2 py-0.5 rounded-md bg-amber-500/10 border border-amber-500/25 text-amber-300 text-[10px] font-medium">En verificación (1/2)</span>`;
      } else if (lifecycleRaw === "AUTO_RESOLVED") {
        lifecycleBadge = `<span class="px-2 py-0.5 rounded-md bg-white/[0.04] border border-white/[0.1] text-slate-400 text-[10px] font-medium">Auto-resuelto</span>`;
      }

      const stepsHtml =
        Array.isArray(f.remediation_steps) && f.remediation_steps.length
          ? `<ul class="mt-3 space-y-1.5 text-xs text-slate-300 pl-4 list-disc marker:text-slate-600">
              ${f.remediation_steps.map((s) => `<li>${escapeHtml(s)}</li>`).join("")}
            </ul>`
          : "";

      const highlightClass = isDangling
        ? "border-l-2 border-l-rose-500 bg-rose-500/[0.03]"
        : "";

      const takeoverBadge = isDangling
        ? `<span class="px-2 py-0.5 rounded bg-rose-500/15 border border-rose-500/30 text-rose-200 text-[10px] font-mono uppercase">Dangling IP / Takeover</span>`
        : "";

      return `
        <div class="p-5 hover:bg-white/[0.015] transition ${highlightClass}">
          <div class="flex flex-wrap items-center justify-between gap-2">
            <div class="flex flex-wrap items-center gap-2">
              <span title="Prioridad CTEM" class="px-2 py-0.5 rounded-md border text-[10px] font-mono font-bold ${priorityStyles[priorityRaw] || priorityStyles.P3}">${priority}</span>
              <span class="px-2 py-0.5 rounded-md border text-[10px] font-mono font-semibold ${sevStyles[sevRaw] || sevStyles.LOW}">${sev}</span>
              ${lifecycleBadge}
              ${takeoverBadge}
              <h4 class="text-sm font-semibold text-white">${title}</h4>
            </div>
            <span class="font-mono text-xs text-cyan-300">${sub}</span>
          </div>
          <p class="text-xs text-slate-400 mt-2 leading-relaxed">${summary}</p>
          ${stepsHtml}
          <div class="mt-3.5 pt-3 border-t border-white/[0.05] flex flex-wrap items-center justify-between gap-2 text-[11px]">
            <span class="font-mono text-slate-500">${code}</span>
            ${compliance ? `<span class="text-emerald-300/80">${compliance}</span>` : ""}
          </div>
        </div>`;
    })
    .join("");
}

function renderAssets() {
  const tbody = document.getElementById("assets-table-body");
  if (!tbody) return;

  const domEl = document.getElementById("filter-finding-domain");
  const selectedDomain = domEl ? domEl.value : "";
  const visibleAssets = filterAssets(state.assets, { domain: selectedDomain });

  if (!visibleAssets.length) {
    const emptyTitle = selectedDomain
      ? `No hay activos para ${escapeHtml(selectedDomain)} con los filtros seleccionados`
      : "Sin activos descubiertos";
    const emptySub = selectedDomain
      ? "Ejecuta un Escaneo Pasivo sobre este dominio o selecciona Todos los dominios."
      : "Ejecuta un Escaneo Pasivo desde la sección Dominios para poblar tu inventario.";
    tbody.innerHTML = `
      <tr>
        <td colspan="6" class="px-5 py-10 text-center">
          <svg class="w-7 h-7 mx-auto text-slate-600 mb-2" fill="none" stroke="currentColor" stroke-width="1.5" viewBox="0 0 24 24">
            <path stroke-linecap="round" stroke-linejoin="round" d="M12 2L2 7l10 5 10-5-10-5zM2 17l10 5 10-5M2 12l10 5 10-5" />
          </svg>
          <p class="text-xs font-medium text-slate-300">${emptyTitle}</p>
          <p class="text-[11px] text-slate-500 mt-1">${emptySub}</p>
        </td>
      </tr>`;
    return;
  }

  tbody.innerHTML = visibleAssets
    .map((a) => {
      const sub = escapeHtml(a.subdomain || a.asset_id || "—");
      const dnsBadge = a.dns_active
        ? `<span class="inline-flex items-center gap-1.5 px-2 py-0.5 rounded-md bg-emerald-500/10 text-emerald-300 border border-emerald-500/25 font-mono text-[10px]">Activo</span>`
        : `<span class="inline-flex items-center gap-1.5 px-2 py-0.5 rounded-md bg-white/[0.04] text-slate-400 border border-white/[0.08] font-mono text-[10px]">Histórico</span>`;
      const typeBadge = a.is_wildcard
        ? `<span class="px-2 py-0.5 rounded-md bg-amber-500/10 text-amber-300 border border-amber-500/25 font-mono text-[10px]">Wildcard DNS</span>`
        : `<span class="px-2 py-0.5 rounded-md bg-sky-500/10 text-sky-300 border border-sky-500/20 font-mono text-[10px]">Estándar</span>`;

      let sslCell = `<span class="text-slate-600">—</span>`;
      const certType = a.ssl_cert_type || (a.ssl_certificate && a.ssl_certificate.cert_type);
      const daysLeft =
        a.ssl_days_remaining !== undefined
          ? a.ssl_days_remaining
          : a.ssl_certificate && a.ssl_certificate.days_remaining;
      if (certType || daysLeft !== undefined) {
        const daysNum = Number(daysLeft);
        const sslTone =
          !Number.isNaN(daysNum) && daysNum <= 15
            ? "text-rose-300"
            : !Number.isNaN(daysNum) && daysNum <= 30
            ? "text-amber-300"
            : "text-emerald-300";
        const label = [certType ? String(certType) : null, !Number.isNaN(daysNum) ? `${daysNum}d` : null]
          .filter(Boolean)
          .join(" · ");
        sslCell = `<span class="font-mono tabular-nums text-[11px] ${sslTone}">${escapeHtml(label)}</span>`;
      }

      const ips =
        Array.isArray(a.ips) && a.ips.length
          ? a.ips.join(", ")
          : a.cname
          ? `CNAME → ${a.cname}`
          : "—";
      const sources = Array.isArray(a.sources) && a.sources.length ? a.sources.join(", ") : "—";

      return `
        <tr class="hover:bg-white/[0.02] transition">
          <td class="px-5 py-3 font-mono text-white font-medium">${sub}</td>
          <td class="px-5 py-3">${dnsBadge}</td>
          <td class="px-5 py-3">${typeBadge}</td>
          <td class="px-5 py-3">${sslCell}</td>
          <td class="px-5 py-3 font-mono tabular-nums text-slate-300">${escapeHtml(ips)}</td>
          <td class="px-5 py-3 text-slate-400">${escapeHtml(sources)}</td>
        </tr>`;
    })
    .join("");
}

// =====================================================================
// Vista 4: Audit Log (Historial Cronológico Legible + JSON Colapsable)
// =====================================================================

async function loadAuditLogs() {
  const res = await apiFetch("/api/v1/dashboard/audit-logs?limit=50");
  if (!res.ok || !res.data) return;

  state.auditLogs = res.data.audit_logs || [];
  populateDomainFilters();
  renderAuditLogs();
  renderSummaryRecentActivity();
  updateSummaryLastScanLabel();
  if (state.domains.length) {
    renderDomains();
  }
}

function classifyAuditLogMeta(log) {
  const action = String(log.action || "EVENT").toUpperCase();
  const details = log && typeof log.details === "object" && log.details ? log.details : {};
  const isDiff = log.type === "PERIMETER_DIFF";

  let category = isDiff ? "DIFF" : "PORTAL";
  if (action.startsWith("DOMAIN_")) {
    category = "DOMAIN";
  } else if (action.includes("SCAN")) {
    category = "SCAN";
  } else if (
    action === "NEW_SUBDOMAIN" ||
    action === "REMOVED_SUBDOMAIN" ||
    action === "SSL_CHANGED" ||
    action === "NEW_HIGH_RISK_FINDING" ||
    action === "FINDING_CONFIRMED" ||
    action === "FINDING_AUTO_RESOLVED" ||
    action === "FINDING_DISCARDED_TRANSIENT" ||
    action === "NEW_AUTH_SURFACE_EXPOSED" ||
    action === "AUTH_SHIELDING_DEGRADED"
  ) {
    category = "DIFF";
  }

  let severity = String(details.severity || details.max_severity || "").toUpperCase();
  if (!["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"].includes(severity)) {
    if (action === "NEW_HIGH_RISK_FINDING" || action === "FINDING_CONFIRMED" || action === "AUTH_SHIELDING_DEGRADED") {
      severity = "HIGH";
    } else if (
      action === "SSL_CHANGED" ||
      action === "NEW_SUBDOMAIN" ||
      action === "NEW_AUTH_SURFACE_EXPOSED" ||
      action === "DOMAIN_DELETED" ||
      action === "DOMAIN_VERIFICATION_FAILED"
    ) {
      severity = "MEDIUM";
    } else if (action === "REMOVED_SUBDOMAIN") {
      severity = "LOW";
    } else {
      severity = "INFO";
    }
  }

  return { action, details, isDiff, category, severity };
}

function formatAuditLogSummary(log, meta) {
  const { action, details, severity } = meta;
  const fqdn = details.fqdn || details.domain_id || "dominio";
  const subdomain = details.subdomain || details.fqdn || details.domain_id || "activo";
  const sevAdj = humanizeSeverityAdjective(severity);
  const readableTitle =
    details.title && details.title !== details.code ? `: ${details.title}` : "";

  let rawSummary;
  switch (action) {
    case "DOMAIN_CREATED":
      rawSummary = `Dominio ${fqdn} registrado en estado PENDING`;
      break;
    case "DOMAIN_VERIFIED":
      rawSummary = `Propiedad verificada vía DNS TXT para ${fqdn} (escaneo activo habilitado)`;
      break;
    case "DOMAIN_VERIFIED_BY_CONTRACT": {
      const refSuffix = details.contract_ref ? ` (${details.contract_ref})` : "";
      rawSummary = `Dominio ${fqdn} verificado por contrato${refSuffix} (escaneo activo habilitado)`;
      break;
    }
    case "DOMAIN_VERIFICATION_FAILED":
      rawSummary = `Verificación DNS TXT fallida para ${fqdn} (registro pendiente de propagación)`;
      break;
    case "DOMAIN_DELETED": {
      const delAssets = Number(details.deleted_assets_count || 0);
      const delFindings = Number(details.deleted_findings_count || 0);
      rawSummary =
        delAssets > 0 || delFindings > 0
          ? `Dominio ${fqdn} eliminado del inventario del tenant (${pluralize(delAssets, "activo", "activos")} y ${pluralize(delFindings, "hallazgo depurado", "hallazgos depurados")})`
          : `Dominio ${fqdn} eliminado del inventario del tenant`;
      break;
    }
    case "PASSIVE_SCAN_COMPLETED": {
      const assets = Number(details.assets_discovered || 0);
      const findings = Number(details.findings_count || 0);
      const diffs = Number(details.diff_events_count || 0);
      rawSummary =
        findings > 0
          ? `Escaneo pasivo completado en ${fqdn}: ${pluralize(assets, "activo", "activos")}, ${pluralize(findings, "hallazgo", "hallazgos")} y ${pluralize(diffs, "cambio", "cambios")}`
          : `Escaneo pasivo completado en ${fqdn}: ${pluralize(assets, "activo descubierto", "activos descubiertos")} y ${pluralize(diffs, "cambio", "cambios")}`;
      break;
    }
    case "ACTIVE_READONLY_SCAN_COMPLETED": {
      const findings = Number(details.findings_count || 0);
      const targets = Number(details.checked_targets_count || 0);
      rawSummary = `Escaneo activo completado en ${fqdn}: ${pluralize(findings, "hallazgo detectado", "hallazgos detectados")} en ${pluralize(targets, "activo", "activos")}`;
      break;
    }
    case "NEW_SUBDOMAIN":
      rawSummary = `Nuevo subdominio detectado: ${subdomain}`;
      break;
    case "REMOVED_SUBDOMAIN":
      rawSummary = `Subdominio retirado o sin resolución DNS: ${subdomain}`;
      break;
    case "SSL_CHANGED":
      rawSummary = `Cambio detectado en certificado SSL/TLS de ${subdomain}`;
      break;
    case "NEW_AUTH_SURFACE_EXPOSED":
      rawSummary = `Nueva superficie de autenticación detectada en ${subdomain}`;
      break;
    case "AUTH_SHIELDING_DEGRADED":
      rawSummary = `Degradación de blindaje perimetral detectada en ${subdomain}`;
      break;
    case "FINDING_CONFIRMED":
      rawSummary = `Hallazgo ${sevAdj} confirmado en ${subdomain}${readableTitle}`;
      break;
    case "FINDING_AUTO_RESOLVED":
      rawSummary = `Hallazgo resuelto automáticamente en ${subdomain}${readableTitle}`;
      break;
    case "FINDING_DISCARDED_TRANSIENT":
      rawSummary = `Señal transitoria descartada tras re-verificación en ${subdomain}`;
      break;
    case "NEW_HIGH_RISK_FINDING": {
      const label = details.title || details.code || "Hallazgo de riesgo";
      rawSummary = `Nuevo hallazgo ${sevAdj} en ${subdomain}: ${label}`;
      break;
    }
    case "ALERT_EMAIL_SENT": {
      const alertStatus = String(details.status || "SKIPPED").toUpperCase();
      const confirmedCount = Number(details.confirmed_findings_count || 0);
      const changesCount = Number(details.perimeter_changes_count || 0);
      const maxSev = String(details.max_severity || severity || "MEDIUM").toUpperCase();
      const statusLabel =
        alertStatus === "SENT"
          ? "enviada"
          : alertStatus === "FAILED"
          ? "con fallo de entrega"
          : "omitida";
      const countText =
        confirmedCount > 0
          ? pluralize(confirmedCount, "hallazgo confirmado", "hallazgos confirmados")
          : pluralize(changesCount, "cambio en el perímetro", "cambios en el perímetro");
      rawSummary = `Alerta diaria Cero Exposición ${statusLabel} (${countText}, severidad máxima ${maxSev})`;
      break;
    }
    default: {
      const persistedMsg = log.summary || log.message || details.summary;
      if (persistedMsg) {
        rawSummary = String(persistedMsg);
      } else {
        const target = details.subdomain || details.fqdn;
        const humanized = action.toLowerCase().replace(/_/g, " ");
        const capitalized = humanized.charAt(0).toUpperCase() + humanized.slice(1);
        rawSummary = target ? `${capitalized} en ${target}` : capitalized;
      }
      break;
    }
  }

  return normalizeHistoricalAuditText(rawSummary);
}

function renderAuditKeyDetails(log, meta) {
  const { details } = meta;
  const chips = [];

  chips.push({ label: "Actor", value: log.actor || "system" });
  if (details.fqdn) chips.push({ label: "Dominio", value: details.fqdn });
  if (details.subdomain && details.subdomain !== details.fqdn) {
    chips.push({ label: "Activo", value: details.subdomain });
  }
  if (details.code) chips.push({ label: "Código", value: details.code });
  if (details.verification_method) {
    chips.push({ label: "Método", value: String(details.verification_method) });
  }
  if (details.contract_ref) {
    chips.push({ label: "Contrato", value: String(details.contract_ref) });
  }
  if (details.assets_discovered !== undefined) {
    chips.push({ label: "Activos", value: String(details.assets_discovered) });
  }
  if (details.checked_targets_count !== undefined) {
    chips.push({ label: "Objetivos", value: String(details.checked_targets_count) });
  }
  if (details.findings_count !== undefined) {
    chips.push({ label: "Hallazgos", value: String(details.findings_count) });
  }
  if (details.skipped_wildcard_count !== undefined && Number(details.skipped_wildcard_count) > 0) {
    chips.push({ label: "Wildcards omitidos", value: String(details.skipped_wildcard_count) });
  }
  if (details.diff_events_count !== undefined) {
    chips.push({ label: "Cambios", value: String(details.diff_events_count) });
  }
  if (meta.action === "ALERT_EMAIL_SENT") {
    if (details.status) chips.push({ label: "Estado", value: String(details.status) });
    if (details.channel) chips.push({ label: "Canal", value: String(details.channel) });
    if (details.confirmed_findings_count !== undefined) {
      chips.push({ label: "Hallazgos confirmados", value: String(details.confirmed_findings_count) });
    }
    if (details.perimeter_changes_count !== undefined) {
      chips.push({ label: "Cambios de perímetro", value: String(details.perimeter_changes_count) });
    }
  }

  return chips
    .map(
      (chip) =>
        `<span class="inline-flex items-center gap-1.5 px-2 py-0.5 rounded-md bg-obsidian-950 border border-white/[0.06] text-[11px] text-slate-300">` +
        `<span class="text-slate-500">${escapeHtml(chip.label)}</span>` +
        `<span class="font-mono text-slate-200">${escapeHtml(chip.value)}</span>` +
        `</span>`
    )
    .join("");
}

function renderAuditLogs() {
  const container = document.getElementById("audit-timeline-container");
  if (!container) return;

  const filterEl = document.getElementById("filter-audit-type");
  const domainEl = document.getElementById("filter-audit-domain");
  const filterType = filterEl ? filterEl.value : "";
  const filterDomain = domainEl ? domainEl.value : "";

  const rows = filterAuditLogs(state.auditLogs, {
    type: filterType,
    domain: filterDomain,
  });

  if (!rows.length) {
    const emptyTitle = filterDomain
      ? `No hay eventos para ${escapeHtml(filterDomain)} con los filtros seleccionados`
      : "Sin registros en el historial";
    const emptySub = filterDomain
      ? "Cambia el tipo de evento o selecciona Todos los dominios para ver la actividad global del portal."
      : "Las acciones del portal y diferencias del perímetro quedarán auditadas aquí automáticamente.";
    container.innerHTML = `
      <div class="py-10 text-center">
        <svg class="w-8 h-8 mx-auto text-slate-600 mb-3" fill="none" stroke="currentColor" stroke-width="1.5" viewBox="0 0 24 24">
          <path stroke-linecap="round" stroke-linejoin="round" d="M3 12a9 9 0 109-9 9.75 9.75 0 00-6.74 2.74L3 8M12 7v5l3 2" />
        </svg>
        <p class="text-sm font-medium text-slate-200">${emptyTitle}</p>
        <p class="text-xs text-slate-500 mt-1">${emptySub}</p>
      </div>`;
    return;
  }

  const severityBadgeMap = {
    CRITICAL: "bg-rose-500/10 border-rose-500/25 text-rose-300",
    HIGH: "bg-amber-500/10 border-amber-500/25 text-amber-300",
    MEDIUM: "bg-sky-500/10 border-sky-500/25 text-sky-300",
    LOW: "bg-white/[0.04] border-white/[0.1] text-slate-300",
    INFO: "bg-white/[0.04] border-white/[0.09] text-slate-300",
  };

  const categoryBadgeMap = {
    DOMAIN: "bg-emerald-500/10 border-emerald-500/25 text-emerald-300",
    SCAN: "bg-cyan-500/10 border-cyan-500/25 text-cyan-300",
    DIFF: "bg-amber-500/10 border-amber-500/25 text-amber-300",
    PORTAL: "bg-emerald-500/10 border-emerald-500/25 text-emerald-300",
  };

  container.innerHTML = rows
    .map((log) => {
      const meta = classifyAuditLogMeta(log);
      const summaryText = formatAuditLogSummary(log, meta);
      const keyDetailsHtml = renderAuditKeyDetails(log, meta);
      const safePrettyJson = escapeHtml(JSON.stringify(meta.details, null, 2));
      const dotColor =
        meta.severity === "CRITICAL"
          ? "bg-rose-400"
          : meta.severity === "HIGH"
          ? "bg-amber-400"
          : meta.isDiff
          ? "bg-cyan-400"
          : "bg-emerald-400";

      const originLabel = humanizeAuditOrigin(meta.isDiff);
      const categoryLabel = humanizeAuditCategory(meta.category);
      const originBadge = meta.isDiff
        ? `<span class="px-2 py-0.5 rounded-md bg-cyan-500/10 border border-cyan-500/25 text-cyan-300 text-[10px] font-medium">${escapeHtml(originLabel)}</span>`
        : `<span class="px-2 py-0.5 rounded-md bg-emerald-500/10 border border-emerald-500/25 text-emerald-300 text-[10px] font-medium">${escapeHtml(originLabel)}</span>`;

      const sevBadge = `<span class="px-2 py-0.5 rounded-md border text-[10px] font-mono font-semibold ${severityBadgeMap[meta.severity] || severityBadgeMap.INFO}">${escapeHtml(meta.severity)}</span>`;
      const catBadge =
        categoryLabel !== originLabel
          ? `<span class="px-2 py-0.5 rounded-md border text-[10px] font-medium ${categoryBadgeMap[meta.category] || categoryBadgeMap.PORTAL}">${escapeHtml(categoryLabel)}</span>`
          : "";
      const technicalMeta = escapeHtml(`${log.type || "EVENT"} · ${meta.action}`);

      return `
        <div class="relative pl-6 pb-3 border-l border-white/[0.08] last:pb-0">
          <span class="absolute -left-[5px] top-2.5 w-2.5 h-2.5 rounded-full ${dotColor} ring-4 ring-obsidian-800"></span>
          <div class="rounded-xl bg-obsidian-950/70 border border-white/[0.07] p-4 hover:border-white/[0.12] transition">
            <div class="flex flex-wrap items-center justify-between gap-2">
              <div class="flex flex-wrap items-center gap-1.5">
                ${sevBadge}
                ${originBadge}
                ${catBadge}
              </div>
              <span class="text-[11px] font-mono tabular-nums text-slate-500">${escapeHtml(formatIsoDate(log.timestamp))}</span>
            </div>
            <p class="text-[13px] font-medium text-white mt-2.5 leading-snug">${escapeHtml(summaryText)}</p>
            <div class="mt-2.5 flex flex-wrap items-center gap-1.5">
              ${keyDetailsHtml}
            </div>
            <details class="audit-json-details mt-3">
              <summary class="cursor-pointer select-none text-[11px] font-medium text-slate-500 hover:text-cyan-300 inline-flex items-center gap-1.5 transition">
                <span class="json-chevron inline-block transition-transform">▸</span>
                <span>Ver JSON técnico</span>
              </summary>
              <div class="mt-2 text-[10px] font-mono text-slate-500">${technicalMeta}</div>
              <pre class="mt-1.5 p-3.5 rounded-lg terminal-box text-[11px] font-mono text-slate-300 overflow-x-auto whitespace-pre-wrap break-words leading-relaxed">${safePrettyJson}</pre>
            </details>
          </div>
        </div>`;
    })
    .join("");
}

// =====================================================================
// Navegación y Event Listeners
// =====================================================================

function switchTab(tabName) {
  state.activeTab = tabName;

  document.querySelectorAll(".nav-tab").forEach((btn) => {
    const isActive = btn.dataset.tab === tabName;
    btn.classList.toggle("bg-white/[0.06]", isActive);
    btn.classList.toggle("border-white/[0.08]", isActive);
    btn.classList.toggle("text-white", isActive);
    btn.classList.toggle("border-transparent", !isActive);
    btn.classList.toggle("text-slate-400", !isActive);
  });

  document.querySelectorAll(".tab-panel").forEach((panel) => {
    panel.classList.toggle("hidden", panel.id !== `tab-${tabName}`);
  });

  const meta = TAB_HEADER_META[tabName] || TAB_HEADER_META.summary;
  const titleEl = document.getElementById("header-view-title");
  const subtitleEl = document.getElementById("header-view-subtitle");
  if (titleEl) titleEl.textContent = meta.title;
  if (subtitleEl) subtitleEl.textContent = meta.subtitle;

  setMobileSidebarOpen(false);
}

async function refreshActiveTab() {
  if (state.activeTab === "summary") {
    await Promise.all([loadSummary(), loadDomains(), loadAuditLogs()]);
  } else if (state.activeTab === "domains") {
    await Promise.all([loadDomains(), loadFindingsAndAssets(), loadSummary()]);
  } else if (state.activeTab === "findings") {
    await Promise.all([loadFindingsAndAssets(), loadDomains()]);
  } else if (state.activeTab === "audit") {
    await Promise.all([loadAuditLogs(), loadDomains()]);
  }
  showToast("Datos actualizados.", "info");
}

async function handleDomainActionClick(event) {
  const button = event.target.closest("button[data-action]");
  if (!button) return;

  const action = button.dataset.action;
  const domainId = button.dataset.domainId;

  if (action === "copy-token") {
    const token = button.dataset.token || "";
    try {
      await navigator.clipboard.writeText(token);
      flashCopyFeedback(button, "Copiar TXT");
      showToast("Token TXT copiado al portapapeles.", "success");
    } catch {
      showToast("No se pudo copiar automáticamente. Cópialo manualmente.", "warning");
    }
    return;
  }

  if (action === "copy-it-instructions") {
    const fqdn = button.dataset.fqdn || "";
    const token = button.dataset.token || "";
    const instructions = buildItVerificationInstructions(fqdn, token);
    try {
      await navigator.clipboard.writeText(instructions);
      flashCopyFeedback(button, "Enviar instrucciones a TI", "Instrucciones copiadas");
      showToast("Instrucciones copiadas para enviar a TI.", "success");
    } catch {
      showToast("No se pudo copiar automáticamente. Copia el registro TXT manualmente.", "warning");
    }
    return;
  }

  if (action === "verify-domain" && domainId) {
    button.disabled = true;
    try {
      const res = await apiFetch(`/api/v1/domains/${encodeURIComponent(domainId)}/verify`, {
        method: "POST",
      });
      if (res.ok && res.data && res.data.verified) {
        showToast("Dominio verificado vía DNS TXT. Escaneo activo habilitado.", "success");
      } else {
        showToast("Registro TXT aún no detectado en DNS público. Verifica propagación e intenta nuevamente.", "warning");
      }
      await Promise.all([loadDomains(), loadSummary(), loadAuditLogs()]);
    } finally {
      button.disabled = false;
    }
    return;
  }

  if (action === "scan-passive" && domainId) {
    button.disabled = true;
    showToast("Ejecutando escaneo pasivo OSINT...", "info");
    try {
      const res = await apiFetch(`/api/v1/scans/${encodeURIComponent(domainId)}/passive`, {
        method: "POST",
      });
      if (res.ok && res.data) {
        const assetsCount = res.data.assets_saved || 0;
        const findingsCount = res.data.findings_count || 0;
        showToast(
          `Escaneo pasivo completado: ${pluralize(assetsCount, "activo", "activos")} y ${pluralize(findingsCount, "hallazgo detectado", "hallazgos detectados")}.`,
          "success"
        );
        await Promise.all([loadDomains(), loadSummary(), loadFindingsAndAssets(), loadAuditLogs()]);
      } else {
        showToast((res.data && res.data.detail) || "Error ejecutando escaneo pasivo.", "error");
      }
    } finally {
      button.disabled = false;
    }
    return;
  }

  if (action === "scan-active" && domainId) {
    button.disabled = true;
    showToast("Ejecutando escaneo activo de solo lectura...", "info");
    try {
      const res = await apiFetch(`/api/v1/scans/${encodeURIComponent(domainId)}/active`, {
        method: "POST",
      });
      if (res.ok && res.data) {
        showToast(
          `Escaneo activo completado: ${pluralize(res.data.findings_count || 0, "hallazgo detectado", "hallazgos detectados")}.`,
          "success"
        );
        await Promise.all([loadDomains(), loadSummary(), loadFindingsAndAssets(), loadAuditLogs()]);
      } else {
        showToast((res.data && res.data.detail) || "No autorizado para escaneo activo.", "error");
      }
    } finally {
      button.disabled = false;
    }
    return;
  }

  if (action === "delete-domain" && domainId) {
    const fqdn = button.dataset.fqdn || domainId;
    if (!window.confirm(`¿Eliminar el dominio ${fqdn} de tu tenant?`)) {
      return;
    }
    button.disabled = true;
    try {
      const res = await apiFetch(`/api/v1/domains/${encodeURIComponent(domainId)}`, {
        method: "DELETE",
      });
      if (res.ok) {
        showToast(`Dominio ${fqdn} eliminado.`, "success");
        await Promise.all([loadDomains(), loadSummary(), loadFindingsAndAssets(), loadAuditLogs()]);
      } else {
        showToast("Error al eliminar el dominio.", "error");
      }
    } finally {
      button.disabled = false;
    }
  }
}

function bindEvents() {
  // Mobile Sidebar Controls
  const mobileBtn = document.getElementById("btn-mobile-menu");
  if (mobileBtn) mobileBtn.addEventListener("click", () => setMobileSidebarOpen(true));

  const closeSidebarBtn = document.getElementById("btn-close-sidebar");
  if (closeSidebarBtn) closeSidebarBtn.addEventListener("click", () => setMobileSidebarOpen(false));

  const backdrop = document.getElementById("sidebar-backdrop");
  if (backdrop) backdrop.addEventListener("click", () => setMobileSidebarOpen(false));

  // Header contextual refresh + shortcut to Audit Log
  const headerRefresh = document.getElementById("btn-header-refresh");
  if (headerRefresh) headerRefresh.addEventListener("click", refreshActiveTab);

  const viewAllAudit = document.getElementById("btn-view-all-audit");
  if (viewAllAudit) viewAllAudit.addEventListener("click", () => switchTab("audit"));

  // Copy Static Egress IP (136.113.160.136)
  const copyEgressBtn = document.getElementById("btn-copy-egress-ip");
  if (copyEgressBtn) {
    copyEgressBtn.addEventListener("click", async () => {
      const ipEl = document.getElementById("static-egress-ip");
      const ipText = (ipEl ? ipEl.textContent : STATIC_EGRESS_IP).trim();
      try {
        await navigator.clipboard.writeText(ipText);
        flashCopyFeedback(copyEgressBtn, "Copiar");
        showToast("IP fija de escaneo copiada al portapapeles.", "success");
      } catch {
        showToast("No se pudo copiar automáticamente.", "warning");
      }
    });
  }

  // Login Form
  const loginForm = document.getElementById("login-form");
  if (loginForm) {
    loginForm.addEventListener("submit", async (e) => {
      e.preventDefault();
      showInlineError("login-error", "");
      const email = document.getElementById("login-email").value;
      const password = document.getElementById("login-password").value;
      const btn = document.getElementById("login-submit");
      btn.disabled = true;

      try {
        const result = await loginWithEmailAndPassword(email, password);
        if (result.status === "MFA_CHALLENGE") {
          state.pendingResolver = result.resolver;
          showView("view-mfa-challenge");
          document.getElementById("challenge-totp-code").focus();
        } else {
          await verifySessionAndBootPortal(false);
        }
      } catch (error) {
        showInlineError("login-error", formatAuthError(error));
      } finally {
        btn.disabled = false;
      }
    });
  }

  // 2FA Challenge Form
  const challengeForm = document.getElementById("mfa-challenge-form");
  if (challengeForm) {
    challengeForm.addEventListener("submit", async (e) => {
      e.preventDefault();
      showInlineError("challenge-error", "");
      const code = document.getElementById("challenge-totp-code").value;
      const btn = document.getElementById("challenge-submit");
      btn.disabled = true;

      try {
        await resolveTotpSignInChallenge(state.pendingResolver, code);
        state.pendingResolver = null;
        document.getElementById("challenge-totp-code").value = "";
        await verifySessionAndBootPortal(true);
      } catch (error) {
        showInlineError("challenge-error", formatAuthError(error));
      } finally {
        btn.disabled = false;
      }
    });
  }

  const challengeCancel = document.getElementById("challenge-cancel");
  if (challengeCancel) {
    challengeCancel.addEventListener("click", () => {
      state.pendingResolver = null;
      showView("view-login");
    });
  }

  // Mandatory 2FA Enrollment Form
  const enrollForm = document.getElementById("mfa-enroll-form");
  if (enrollForm) {
    enrollForm.addEventListener("submit", async (e) => {
      e.preventDefault();
      showInlineError("enroll-error", "");
      const code = document.getElementById("enroll-totp-code").value;
      const btn = document.getElementById("enroll-submit");
      btn.disabled = true;

      try {
        await confirmTotpEnrollment(state.pendingTotpSecret, code);
        state.pendingTotpSecret = null;
        document.getElementById("enroll-totp-code").value = "";
        showToast("2FA TOTP activado correctamente.", "success");
        await verifySessionAndBootPortal(true);
      } catch (error) {
        showInlineError("enroll-error", formatAuthError(error));
      } finally {
        btn.disabled = false;
      }
    });
  }

  const btnCopySecret = document.getElementById("btn-copy-secret");
  if (btnCopySecret) {
    btnCopySecret.addEventListener("click", async () => {
      const secret = document.getElementById("totp-secret-key").textContent || "";
      try {
        await navigator.clipboard.writeText(secret.trim());
        flashCopyFeedback(btnCopySecret, "Copiar");
        showToast("Clave secreta TOTP copiada.", "success");
      } catch {
        showToast("No se pudo copiar la clave automáticamente.", "warning");
      }
    });
  }

  // Logout buttons (Sidebar, Enroll, No-Tenant)
  const doLogout = async () => {
    await logoutCurrentUser();
    clearMemoryState();
    showView("view-login");
    showToast("Sesión cerrada correctamente.", "info");
  };
  for (const id of ["btn-logout", "enroll-logout-btn", "no-tenant-logout-btn"]) {
    const el = document.getElementById(id);
    if (el) el.addEventListener("click", doLogout);
  }

  // Sidebar Tabs
  document.querySelectorAll(".nav-tab").forEach((btn) => {
    btn.addEventListener("click", () => switchTab(btn.dataset.tab));
  });

  // Add Domain Form
  const addDomainForm = document.getElementById("add-domain-form");
  if (addDomainForm) {
    addDomainForm.addEventListener("submit", async (e) => {
      e.preventDefault();
      const input = document.getElementById("input-domain-fqdn");
      const btn = document.getElementById("btn-add-domain");
      const fqdn = input.value.trim();
      if (!fqdn) return;

      btn.disabled = true;
      try {
        const res = await apiFetch("/api/v1/domains", {
          method: "POST",
          body: { fqdn },
        });
        if (res.ok) {
          input.value = "";
          showToast(`Dominio ${res.data.fqdn} registrado en estado PENDING.`, "success");
          await Promise.all([loadDomains(), loadSummary(), loadAuditLogs()]);
        } else {
          const detail = res.data && res.data.detail ? res.data.detail : "Error registrando dominio.";
          showToast(detail, "error");
        }
      } finally {
        btn.disabled = false;
      }
    });
  }

  // Delegated Domain Actions
  const domainsList = document.getElementById("domains-list-container");
  if (domainsList) {
    domainsList.addEventListener("click", handleDomainActionClick);
  }

  // Filters (Findings, Assets & Audit Log)
  const findingDomainFilter = document.getElementById("filter-finding-domain");
  if (findingDomainFilter) {
    findingDomainFilter.addEventListener("change", () => {
      renderFindings();
      renderAssets();
    });
  }

  for (const id of ["filter-finding-severity", "filter-finding-priority"]) {
    const el = document.getElementById(id);
    if (el) el.addEventListener("change", renderFindings);
  }

  for (const id of ["filter-audit-type", "filter-audit-domain"]) {
    const el = document.getElementById(id);
    if (el) el.addEventListener("change", renderAuditLogs);
  }
}

// =====================================================================
// Bootstrap de la Aplicación
// =====================================================================

async function boot() {
  bindEvents();
  try {
    const { configured } = await initFirebaseAuth();
    if (!configured) {
      showView("view-login");
      const warn = document.getElementById("login-config-warning");
      if (warn) warn.classList.remove("hidden");
      return;
    }

    subscribeAuthState(async (user) => {
      if (state.pendingResolver) {
        return;
      }
      if (!user) {
        clearMemoryState();
        showView("view-login");
        return;
      }
      await verifySessionAndBootPortal(false);
    });
  } catch (error) {
    showView("view-login");
    showInlineError("login-error", formatAuthError(error));
  }
}

document.addEventListener("DOMContentLoaded", boot);
