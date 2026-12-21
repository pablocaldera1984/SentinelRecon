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
} from "/portal/static/js/auth.js";

const state = {
  me: null,
  activeTab: "summary",
  pendingResolver: null,
  pendingTotpSecret: null,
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
    success: "bg-emerald-950/95 border-emerald-500/50 text-emerald-200",
    error: "bg-red-950/95 border-red-500/50 text-red-200",
    warning: "bg-amber-950/95 border-amber-500/50 text-amber-200",
    info: "bg-slate-900/95 border-cyan-500/50 text-cyan-100",
  };

  const toast = document.createElement("div");
  toast.className = `rounded-xl border px-4 py-3 text-xs font-medium shadow-2xl backdrop-blur ${palette[variant] || palette.info}`;
  toast.textContent = message;
  container.appendChild(toast);

  window.setTimeout(() => {
    toast.remove();
  }, 4200);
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

function clearMemoryState() {
  state.me = null;
  state.pendingResolver = null;
  state.pendingTotpSecret = null;
  state.domains = [];
  state.findings = [];
  state.assets = [];
  state.auditLogs = [];

  const clearIds = [
    "domains-list-container",
    "findings-container",
    "assets-table-body",
    "audit-timeline-container",
  ];
  for (const id of clearIds) {
    const el = document.getElementById(id);
    if (el) el.textContent = "";
  }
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
          colorDark: "#041329",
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

  const tenantEl = document.getElementById("nav-tenant-id");
  const emailEl = document.getElementById("nav-user-email");
  const roleEl = document.getElementById("nav-user-role");
  const aiBadge = document.getElementById("nav-ai-badge");
  const zeroAiBanner = document.getElementById("summary-zero-ai-banner");

  if (tenantEl) tenantEl.textContent = me.tenant_id;
  if (emailEl) emailEl.textContent = me.email || me.uid;
  if (roleEl) roleEl.textContent = me.role || "viewer";

  if (me.ai_enabled === false) {
    if (aiBadge) {
      aiBadge.textContent = "Modo 100% Determinista / Cero IA";
      aiBadge.className =
        "inline-flex items-center gap-1.5 px-2.5 py-1 rounded-full bg-cyan-500/15 border border-cyan-500/30 text-cyan-300 text-xs font-medium";
    }
    if (zeroAiBanner) zeroAiBanner.classList.remove("hidden");
  } else {
    if (aiBadge) {
      aiBadge.textContent = "IA Cognitiva Habilitada";
      aiBadge.className =
        "inline-flex items-center gap-1.5 px-2.5 py-1 rounded-full bg-amber-500/15 border border-amber-500/30 text-amber-300 text-xs font-medium";
    }
    if (zeroAiBanner) zeroAiBanner.classList.add("hidden");
  }
}

// =====================================================================
// Vista 1: Resumen (GET /api/v1/dashboard/summary)
// =====================================================================

async function loadSummary() {
  const res = await apiFetch("/api/v1/dashboard/summary");
  if (!res.ok || !res.data) return;

  const data = res.data;
  const dom = data.domains || {};
  const assets = data.assets || {};
  const sev = data.open_findings_by_severity || {};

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

  setText("kpi-domains-total", dom.total || 0);
  setText("kpi-domains-verified", dom.verified || 0);
  setText("kpi-domains-pending", dom.pending || 0);

  setText("kpi-assets-total", assetsTotal);
  setText("kpi-assets-regular", Math.max(0, assetsTotal - assetsWildcards));
  setText("kpi-assets-wildcards", assetsWildcards);

  setText("kpi-findings-crit-high", crit + high);
  setText("kpi-sev-critical", crit);
  setText("kpi-sev-high", high);

  setText("kpi-findings-med-low", med + low);
  setText("kpi-sev-medium", med);
  setText("kpi-sev-low", low);
}

// =====================================================================
// Vista 2: Dominios (Autoservicio DNS TXT + Escaneos)
// =====================================================================

async function loadDomains() {
  const container = document.getElementById("domains-list-container");
  const res = await apiFetch("/api/v1/domains");
  if (!res.ok || !res.data) {
    if (container) container.innerHTML = `<div class="p-6 text-sm text-red-300">Error cargando dominios.</div>`;
    return;
  }

  state.domains = res.data.domains || [];
  renderDomains();
}

function renderDomains() {
  const container = document.getElementById("domains-list-container");
  if (!container) return;

  if (!state.domains.length) {
    container.innerHTML = `
      <div class="p-8 text-center text-sm text-slate-400">
        No hay dominios registrados aún. Agrega tu primer dominio arriba para iniciar el inventario pasivo.
      </div>`;
    return;
  }

  container.innerHTML = state.domains
    .map((dom) => {
      const isVerified = dom.verification_status === "VERIFIED";
      const safeId = escapeHtml(dom.domain_id);
      const safeFqdn = escapeHtml(dom.fqdn);
      const safeToken = escapeHtml(dom.verification_token);

      const statusBadge = isVerified
        ? `<span class="px-2.5 py-0.5 rounded-full bg-emerald-500/15 border border-emerald-500/40 text-emerald-300 text-[11px] font-semibold">VERIFIED</span>`
        : `<span class="px-2.5 py-0.5 rounded-full bg-amber-500/15 border border-amber-500/40 text-amber-300 text-[11px] font-semibold">PENDING</span>`;

      const txtBlock = !isVerified
        ? `
          <div class="mt-3 rounded-lg bg-slate-950/80 border border-amber-500/30 p-3 space-y-2">
            <p class="text-[11px] text-amber-200 font-medium">
              Agrega este registro TXT en el DNS de <span class="font-mono text-white">${safeFqdn}</span> (o en <span class="font-mono text-white">_sentinel-verify.${safeFqdn}</span>):
            </p>
            <div class="flex flex-wrap items-center gap-2">
              <code class="flex-1 bg-slate-900 border border-slate-700 rounded px-2.5 py-1.5 text-xs font-mono text-cyan-300 break-all">${safeToken}</code>
              <button type="button" data-action="copy-token" data-token="${safeToken}"
                class="px-3 py-1.5 rounded-md bg-slate-800 hover:bg-slate-700 text-xs text-slate-200 border border-slate-700">
                Copiar TXT
              </button>
              <button type="button" data-action="verify-domain" data-domain-id="${safeId}"
                class="px-3 py-1.5 rounded-md bg-amber-500 hover:bg-amber-400 text-slate-950 font-semibold text-xs transition">
                Verificar DNS TXT
              </button>
            </div>
          </div>`
        : "";

      const activeBtn = isVerified
        ? `<button type="button" data-action="scan-active" data-domain-id="${safeId}"
            class="px-3 py-1.5 rounded-lg bg-emerald-500/20 hover:bg-emerald-500/30 border border-emerald-500/40 text-emerald-200 text-xs font-medium transition">
            Escaneo Activo (Solo Lectura)
          </button>`
        : `<button type="button" disabled
            title="Verifica la propiedad DNS TXT del dominio para habilitar el escaneo activo de solo lectura."
            class="px-3 py-1.5 rounded-lg bg-slate-800/60 border border-slate-700/60 text-slate-500 text-xs font-medium cursor-not-allowed">
            Escaneo Activo (Solo Lectura)
          </button>`;

      return `
        <div class="p-5 hover:bg-slate-900/40 transition">
          <div class="flex flex-wrap items-center justify-between gap-3">
            <div class="flex items-center gap-3">
              <span class="text-base font-bold font-mono text-white">${safeFqdn}</span>
              ${statusBadge}
            </div>
            <div class="flex flex-wrap items-center gap-2">
              <button type="button" data-action="scan-passive" data-domain-id="${safeId}"
                class="px-3 py-1.5 rounded-lg bg-cyan-500/15 hover:bg-cyan-500/25 border border-cyan-500/40 text-cyan-200 text-xs font-medium transition">
                Escaneo Pasivo
              </button>
              ${activeBtn}
              <button type="button" data-action="delete-domain" data-domain-id="${safeId}" data-fqdn="${safeFqdn}"
                class="px-3 py-1.5 rounded-lg bg-slate-800 hover:bg-red-500/20 hover:border-red-500/40 hover:text-red-200 border border-slate-700 text-slate-400 text-xs font-medium transition">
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

async function loadFindingsAndAssets() {
  const sevSelect = document.getElementById("filter-finding-severity");
  const sevQuery = sevSelect && sevSelect.value ? `?severity=${encodeURIComponent(sevSelect.value)}` : "";

  const [findingsRes, assetsRes] = await Promise.all([
    apiFetch(`/api/v1/dashboard/findings${sevQuery}`),
    apiFetch("/api/v1/dashboard/assets"),
  ]);

  if (findingsRes.ok && findingsRes.data) {
    state.findings = findingsRes.data.findings || [];
    renderFindings();
  }
  if (assetsRes.ok && assetsRes.data) {
    state.assets = assetsRes.data.assets || [];
    renderAssets();
  }
}

function renderFindings() {
  const container = document.getElementById("findings-container");
  if (!container) return;

  if (!state.findings.length) {
    container.innerHTML = `
      <div class="p-8 text-center text-sm text-slate-400">
        No hay hallazgos registrados para el filtro actual.
      </div>`;
    return;
  }

  const sevStyles = {
    CRITICAL: "bg-red-500/20 border-red-500/50 text-red-200",
    HIGH: "bg-amber-500/20 border-amber-500/50 text-amber-200",
    MEDIUM: "bg-cyan-500/15 border-cyan-500/40 text-cyan-200",
    LOW: "bg-slate-800 border-slate-700 text-slate-300",
  };

  container.innerHTML = state.findings
    .map((f) => {
      const sev = escapeHtml(String(f.severity || "MEDIUM").toUpperCase());
      const code = escapeHtml(f.code || "FINDING");
      const title = escapeHtml(f.title || f.code || "Hallazgo de Seguridad");
      const sub = escapeHtml(f.subdomain || f.root_domain || "—");
      const summary = escapeHtml(f.deterministic_summary || f.summary || "");
      const compliance = escapeHtml(f.compliance_reference || "");
      const isDangling =
        f.category === "DANGLING_IP" ||
        String(f.code || "").includes("DANGLING_IP") ||
        String(f.code || "").includes("TAKEOVER");

      const stepsHtml = Array.isArray(f.remediation_steps) && f.remediation_steps.length
        ? `<ul class="mt-2 space-y-1 list-disc list-inside text-xs text-slate-300">
            ${f.remediation_steps.map((s) => `<li>${escapeHtml(s)}</li>`).join("")}
          </ul>`
        : "";

      const highlightClass = isDangling
        ? "border-l-4 border-l-red-500 bg-red-950/15"
        : "";

      const takeoverBadge = isDangling
        ? `<span class="px-2 py-0.5 rounded bg-red-500/20 border border-red-500/40 text-red-200 text-[10px] font-bold uppercase">Dangling IP / Takeover</span>`
        : "";

      return `
        <div class="p-5 ${highlightClass}">
          <div class="flex flex-wrap items-center justify-between gap-2">
            <div class="flex flex-wrap items-center gap-2">
              <span class="px-2.5 py-0.5 rounded-full border text-[11px] font-bold ${sevStyles[sev] || sevStyles.LOW}">${sev}</span>
              ${takeoverBadge}
              <h4 class="text-sm font-bold text-white">${title}</h4>
            </div>
            <span class="font-mono text-xs text-cyan-300">${sub}</span>
          </div>
          <p class="text-xs text-slate-300 mt-2 leading-relaxed">${summary}</p>
          ${stepsHtml}
          <div class="mt-3 flex flex-wrap items-center justify-between gap-2 text-[11px] text-slate-400">
            <span class="font-mono text-slate-500">${code}</span>
            ${compliance ? `<span class="text-emerald-300/90">${compliance}</span>` : ""}
          </div>
        </div>`;
    })
    .join("");
}

function renderAssets() {
  const tbody = document.getElementById("assets-table-body");
  if (!tbody) return;

  if (!state.assets.length) {
    tbody.innerHTML = `<tr><td colspan="5" class="px-5 py-6 text-center text-slate-400">Aún no hay activos descubiertos. Ejecuta un Escaneo Pasivo en la pestaña Dominios.</td></tr>`;
    return;
  }

  tbody.innerHTML = state.assets
    .map((a) => {
      const sub = escapeHtml(a.subdomain || a.asset_id || "—");
      const dnsBadge = a.dns_active
        ? `<span class="px-2 py-0.5 rounded-full bg-emerald-500/15 text-emerald-300 border border-emerald-500/30">Activo</span>`
        : `<span class="px-2 py-0.5 rounded-full bg-slate-800 text-slate-400 border border-slate-700">Histórico</span>`;
      const typeBadge = a.is_wildcard
        ? `<span class="px-2 py-0.5 rounded-full bg-amber-500/15 text-amber-300 border border-amber-500/40 font-semibold">Wildcard DNS</span>`
        : `<span class="px-2 py-0.5 rounded-full bg-cyan-500/10 text-cyan-300 border border-cyan-500/30">Estándar</span>`;

      const ips = Array.isArray(a.ips) && a.ips.length ? a.ips.join(", ") : a.cname ? `CNAME → ${a.cname}` : "—";
      const sources = Array.isArray(a.sources) && a.sources.length ? a.sources.join(", ") : "—";

      return `
        <tr class="hover:bg-slate-900/40">
          <td class="px-5 py-3 font-mono text-white font-medium">${sub}</td>
          <td class="px-5 py-3">${dnsBadge}</td>
          <td class="px-5 py-3">${typeBadge}</td>
          <td class="px-5 py-3 font-mono text-slate-300">${escapeHtml(ips)}</td>
          <td class="px-5 py-3 text-slate-400">${escapeHtml(sources)}</td>
        </tr>`;
    })
    .join("");
}

// =====================================================================
// Vista 4: Audit Log (Historial Cronológico)
// =====================================================================

async function loadAuditLogs() {
  const res = await apiFetch("/api/v1/dashboard/audit-logs?limit=50");
  if (!res.ok || !res.data) return;

  state.auditLogs = res.data.audit_logs || [];
  renderAuditLogs();
}

function renderAuditLogs() {
  const container = document.getElementById("audit-timeline-container");
  if (!container) return;

  const filterEl = document.getElementById("filter-audit-type");
  const filterType = filterEl ? filterEl.value : "";

  const rows = state.auditLogs.filter((item) => !filterType || item.type === filterType);

  if (!rows.length) {
    container.innerHTML = `<div class="py-6 text-center text-sm text-slate-400">No hay eventos registrados en el historial.</div>`;
    return;
  }

  container.innerHTML = rows
    .map((log) => {
      const isDiff = log.type === "PERIMETER_DIFF";
      const typeBadge = isDiff
        ? `<span class="px-2 py-0.5 rounded-md bg-cyan-500/15 border border-cyan-500/40 text-cyan-300 text-[10px] font-bold">PERIMETER_DIFF</span>`
        : `<span class="px-2 py-0.5 rounded-md bg-emerald-500/15 border border-emerald-500/40 text-emerald-300 text-[10px] font-bold">PORTAL_ACTION</span>`;
      const dotColor = isDiff ? "bg-cyan-400" : "bg-emerald-400";
      const detailsPreview = log.details ? escapeHtml(JSON.stringify(log.details)) : "";

      return `
        <div class="relative pl-6 pb-3 border-l border-slate-800 last:pb-0">
          <span class="absolute -left-1.5 top-1.5 w-3 h-3 rounded-full ${dotColor} ring-4 ring-slate-950"></span>
          <div class="rounded-lg bg-slate-950/60 border border-slate-800 p-3.5">
            <div class="flex flex-wrap items-center justify-between gap-2">
              <div class="flex items-center gap-2">
                ${typeBadge}
                <span class="text-xs font-bold font-mono text-white">${escapeHtml(log.action || "EVENT")}</span>
              </div>
              <span class="text-[11px] text-slate-400">${escapeHtml(formatIsoDate(log.timestamp))}</span>
            </div>
            <p class="text-xs text-slate-400 mt-1">Actor: <span class="text-slate-200">${escapeHtml(log.actor || "system")}</span></p>
            ${detailsPreview ? `<p class="text-[11px] font-mono text-slate-400 mt-1.5 break-all">${detailsPreview}</p>` : ""}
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
    btn.classList.toggle("border-cyan-400", isActive);
    btn.classList.toggle("text-cyan-300", isActive);
    btn.classList.toggle("border-transparent", !isActive);
    btn.classList.toggle("text-slate-400", !isActive);
  });

  document.querySelectorAll(".tab-panel").forEach((panel) => {
    panel.classList.toggle("hidden", panel.id !== `tab-${tabName}`);
  });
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
      showToast("Token TXT copiado al portapapeles.", "success");
    } catch {
      showToast("No se pudo copiar automáticamente. Cópialo manualmente.", "warning");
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
        showToast(`Escaneo pasivo completado: ${res.data.assets_saved || 0} activos registrados.`, "success");
        await Promise.all([loadSummary(), loadFindingsAndAssets(), loadAuditLogs()]);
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
          `Escaneo activo completado: ${res.data.findings_count || 0} hallazgo(s) detectado(s).`,
          "success"
        );
        await Promise.all([loadSummary(), loadFindingsAndAssets(), loadAuditLogs()]);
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
        await Promise.all([loadDomains(), loadSummary(), loadAuditLogs()]);
      } else {
        showToast("Error al eliminar el dominio.", "error");
      }
    } finally {
      button.disabled = false;
    }
  }
}

function bindEvents() {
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
        showToast("Clave secreta TOTP copiada.", "success");
      } catch {
        showToast("No se pudo copiar la clave automáticamente.", "warning");
      }
    });
  }

  // Logout buttons (Header, Enroll, No-Tenant)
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

  // Tabs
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

  // Filters & Refresh Controls
  const bindClick = (id, fn) => {
    const el = document.getElementById(id);
    if (el) el.addEventListener("click", fn);
  };
  bindClick("btn-refresh-summary", loadSummary);
  bindClick("btn-refresh-domains", loadDomains);
  bindClick("btn-refresh-findings", loadFindingsAndAssets);
  bindClick("btn-refresh-audit", loadAuditLogs);

  const sevFilter = document.getElementById("filter-finding-severity");
  if (sevFilter) sevFilter.addEventListener("change", loadFindingsAndAssets);

  const auditFilter = document.getElementById("filter-audit-type");
  if (auditFilter) auditFilter.addEventListener("change", renderAuditLogs);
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
