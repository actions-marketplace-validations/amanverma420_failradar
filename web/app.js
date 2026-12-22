/* FailRadar Open-Core SaaS Web Application */

const state = {
  token: localStorage.getItem("failradar_token") || null,
  me: null,
  plans: [],
  providers: { github_oauth_enabled: false, oidc_sso_enabled: false, oidc_provider_name: "SSO", llm_fallback_enabled: false, llm_provider: null, stripe_live: false },
  authMode: "login",
  activeTab: "overview",
  compareIds: [],
  liveTimer: null,
};

const CAT_BADGE = {
  infrastructure: "badge-sky",
  flaky_test: "badge-amber",
  dependency: "badge-violet",
  configuration: "badge-indigo",
  code_defect: "badge-rose",
  security: "badge-rose",
  unknown: "badge-slate",
};

function esc(str) {
  return String(str ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

function toast(msg, type = "info") {
  const c = document.getElementById("toast-container");
  const el = document.createElement("div");
  el.className = `toast ${type}`;
  el.textContent = msg;
  c.appendChild(el);
  setTimeout(() => el.remove(), 3800);
}

async function api(path, options = {}) {
  const headers = { "Content-Type": "application/json", ...(options.headers || {}) };
  if (state.token) {
    headers["Authorization"] = `Bearer ${state.token}`;
  }
  const resp = await fetch(path, { ...options, headers });
  const data = await resp.json().catch(() => ({}));
  if (!resp.ok) {
    let message = `Request failed (${resp.status})`;
    if (typeof data.detail === "string") {
      message = data.detail;
    } else if (Array.isArray(data.detail) && data.detail.length) {
      message = data.detail
        .map((err) => {
          const field = Array.isArray(err.loc) ? err.loc[err.loc.length - 1] : "";
          return field ? `${field}: ${err.msg}` : err.msg;
        })
        .join(" · ");
    }
    throw new Error(message);
  }
  return data;
}

function fmtDate(iso) {
  if (!iso) return "—";
  const d = new Date(iso);
  return d.toLocaleString(undefined, { month: "short", day: "numeric", hour: "2-digit", minute: "2-digit" });
}

/* ==================== THEME TOGGLE ==================== */
function getTheme() {
  return document.documentElement.getAttribute("data-theme") === "dark" ? "dark" : "light";
}

function syncThemeButtons() {
  const isDark = getTheme() === "dark";
  document.querySelectorAll(".theme-label").forEach((el) => {
    el.textContent = isDark ? "☀ Light" : "☾ Dark";
  });
}

function toggleTheme() {
  const next = getTheme() === "dark" ? "light" : "dark";
  if (next === "dark") {
    document.documentElement.setAttribute("data-theme", "dark");
  } else {
    document.documentElement.removeAttribute("data-theme");
  }
  localStorage.setItem("failradar_theme", next);
  syncThemeButtons();
  if (state.me && state.activeTab === "overview") {
    loadOverview();
  }
}

/* ==================== BOOTSTRAP ==================== */
async function init() {
  syncThemeButtons();
  // Handle hardened one-time GitHub OAuth code exchange (?oauth_code=...)
  const urlParams = new URLSearchParams(window.location.search);
  const oauthCode = urlParams.get("oauth_code");
  const inviteToken = urlParams.get("invite_token");
  if (inviteToken) {
    window.__pendingInviteToken = inviteToken;
    window.history.replaceState({}, document.title, window.location.pathname);
    openAcceptInviteModal(inviteToken);
  }
  if (oauthCode) {
    window.history.replaceState({}, document.title, window.location.pathname);
    try {
      const exchanged = await api("/api/v1/auth/oauth/exchange", {
        method: "POST",
        body: JSON.stringify({ code: oauthCode }),
      });
      state.token = exchanged.access_token;
      localStorage.setItem("failradar_token", state.token);
      toast("Signed in with GitHub!", "success");
    } catch (err) {
      toast(err.message || "GitHub OAuth session expired. Please try again.", "error");
    }
  }

  await Promise.all([loadPublicPlans(), loadAuthProviders()]);
  if (state.token) {
    try {
      await loadMeAndEnterApp();
    } catch {
      state.token = null;
      localStorage.removeItem("failradar_token");
      showLanding();
    }
  } else {
    showLanding();
  }
}

async function loadAuthProviders() {
  try {
    state.providers = await api("/api/v1/auth/providers");
    const oidcBtn = document.getElementById("oidc-sso-btn");
    if (oidcBtn) {
      oidcBtn.classList.toggle("hidden", !state.providers.oidc_sso_enabled);
      oidcBtn.textContent = `Continue with ${state.providers.oidc_provider_name || "Enterprise SSO"}`;
    }
  } catch {
    // defaults remain
  }
}

function startGithubOAuth() {
  if (!state.providers.github_oauth_enabled) {
    toast(
      "GitHub OAuth ready! Set FAILRADAR_GITHUB_CLIENT_ID & FAILRADAR_GITHUB_CLIENT_SECRET in .env to activate.",
      "info"
    );
    return;
  }
  window.location.href = "/api/v1/auth/github";
}

async function openRoiDigestModal() {
  try {
    const rep = await api("/api/v1/analytics/roi-report?days=30");
    document.getElementById("detail-title").textContent = "CI/CD Reliability Summary (30 Days)";
    const mdEsc = esc(rep.markdown);
    document.getElementById("detail-body").innerHTML = `
      <div class="stack">
        <div class="diag-kv"><span>Report Subject</span><strong>${esc(rep.subject)}</strong></div>
        <pre id="roi-digest-md" class="code-block">${mdEsc}</pre>
        <div style="display:flex;gap:10px;justify-content:flex-end;flex-wrap:wrap">
          <button class="btn btn-secondary" onclick="sendRoiDigestNow()">Dispatch to Slack / Webhooks</button>
          <button class="btn btn-primary" onclick="copyRoiDigest()">Copy Markdown Report</button>
        </div>
      </div>
    `;
    window.__lastRoiReportText = `Subject: ${rep.subject}\n\n${rep.markdown}`;
    document.getElementById("detail-modal").classList.remove("hidden");
  } catch (e) {
    toast(e.message, "error");
  }
}

async function copyRoiDigest() {
  try {
    await navigator.clipboard.writeText(window.__lastRoiReportText || "");
    toast("Executive ROI Digest copied to clipboard!", "success");
  } catch {
    toast("Select and copy the report text above.", "info");
  }
}

function showLanding() {
  document.getElementById("landing-view").classList.remove("hidden");
  document.getElementById("app-view").classList.add("hidden");
}

function showApp() {
  document.getElementById("landing-view").classList.add("hidden");
  document.getElementById("app-view").classList.remove("hidden");
}

/* ==================== PUBLIC LOG PARSER ==================== */
function clearPublicSandbox() {
  document.getElementById("sandbox-log-input").value = "";
  document.getElementById("sandbox-job-name").value = "";
  document.getElementById("sandbox-fp-badge").textContent = "Waiting for input";
  document.getElementById("sandbox-result-body").innerHTML =
    '<div class="empty-state">Paste your CI build log on the left and click <strong>Run triage</strong>.</div>';
}

async function runPublicSandbox() {
  const raw_log = document.getElementById("sandbox-log-input").value.trim();
  const job_name = document.getElementById("sandbox-job-name").value.trim() || "ci-build";
  if (!raw_log) return toast("Paste a CI log first", "error");
  try {
    const res = await api("/api/v1/public/analyze", {
      method: "POST",
      body: JSON.stringify({ raw_log, job_name, provider: "github_actions" }),
    });
    document.getElementById("sandbox-fp-badge").textContent = res.analysis.fingerprint;
    document.getElementById("sandbox-result-body").innerHTML = renderAnalysisHTML(res.analysis, res.pr_markdown);
  } catch (e) {
    toast(e.message, "error");
  }
}

function renderAnalysisHTML(a, prMarkdown = "") {
  const catCls = CAT_BADGE[a.category] || "badge-slate";
  const retryCls = a.retry_safe ? "badge-emerald" : "badge-rose";
  const retryTxt = a.retry_safe ? "SAFE TO RETRY" : "FIX REQUIRED";
  const conf = Math.round((a.confidence || 0) * 100);

  const evidenceHtml = (a.evidence || [])
    .map(
      (ev) =>
        `<div class="evidence-line ${ev.highlight ? "hl" : ""}">L${ev.line_number}: ${esc(ev.content)}</div>`
    )
    .join("");

  const actionsHtml = (a.suggested_actions || []).map((act) => `<li>${esc(act)}</li>`).join("");

  const aiPrompt = a.ai_fix_prompt || "";
  if (aiPrompt) {
    window.__lastAiFixPrompt = aiPrompt;
  }

  return `
    <div class="diag-box">
      <div class="diag-top">
        <span class="badge ${catCls}">${esc(a.category.replace("_", " "))}</span>
        <span class="badge ${retryCls}">${retryTxt}</span>
        ${a.is_flaky ? `<span class="badge badge-amber">Flaky ${a.flakiness_score}%</span>` : ""}
        <span class="badge badge-slate">${conf}% confidence</span>
      </div>
      <div class="diag-root">${esc(a.root_cause)}</div>
      <p class="small muted">${esc(a.summary)}</p>
      <div class="diag-grid">
        <div class="diag-kv"><span>Owner Team</span><strong>${esc(a.owner_team)}</strong></div>
        <div class="diag-kv"><span>Retry Guidance</span><strong>${esc(a.retry_reason)}</strong></div>
      </div>
      ${
        a.failing_tests && a.failing_tests.length
          ? `<div class="diag-kv"><span>Failing Tests Detected</span><strong class="mono small">${esc(a.failing_tests.join(", "))}</strong></div>`
          : ""
      }
      <div>
        <div class="small strong mb-12">Recommended Actions</div>
        <ol class="action-list">${actionsHtml}</ol>
      </div>
      ${evidenceHtml ? `<div><div class="small strong mb-12">Extracted Log Evidence</div><div class="evidence-box">${evidenceHtml}</div></div>` : ""}
      ${
        aiPrompt
          ? `<div style="display:flex;gap:8px;align-items:center;flex-wrap:wrap;margin-top:4px">
              <button class="btn btn-pine btn-sm" type="button" onclick="navigator.clipboard.writeText(window.__lastAiFixPrompt||'');toast('AI Fix Prompt copied — paste into Cursor / Claude / Copilot!','success')">Copy AI Fix Prompt</button>
              <span class="tiny muted">Ready to paste into Cursor, Claude, or GitHub Copilot</span>
            </div>`
          : ""
      }
      ${
        prMarkdown
          ? `<details><summary class="small muted" style="cursor:pointer">Preview Automated GitHub PR Comment</summary><pre class="code-block mt-12">${esc(prMarkdown)}</pre></details>`
          : ""
      }
    </div>
  `;
}

async function loadPublicPlans() {
  try {
    const data = await api("/api/v1/plans");
    state.plans = data.plans || [];
    renderPricingGrid("landing-pricing-grid", false);
  } catch (e) {
    console.error(e);
  }
}

function renderPricingGrid(containerId, isBillingView) {
  const el = document.getElementById(containerId);
  if (!el) return;
  const activeTier = state.me?.organization?.plan_tier;
  el.innerHTML = state.plans
    .map((p) => {
      const isCurrent = isBillingView && activeTier === p.tier;
      const wide = p.tier === "enterprise" ? " enterprise-wide" : "";
      const priceLabel = p.monthly_price_usd === 0 ? "$0" : `$${p.monthly_price_usd}`;
      const btnStyle = p.tier === "pro" || p.tier === "team" ? "btn-primary" : "btn-secondary";
      const btn = isBillingView
        ? isCurrent
          ? `<button class="btn btn-secondary ${wide ? "" : "btn-full"}" disabled>Current Plan</button>`
          : `<button class="btn ${btnStyle} ${wide ? "" : "btn-full"}" onclick="upgradePlan('${p.tier}')">Switch to ${esc(p.name)}</button>`
        : `<button class="btn ${btnStyle} ${wide ? "" : "btn-full"}" onclick="openAuthModal('register')">${p.monthly_price_usd === 0 ? "Start free" : `Choose ${esc(p.name)}`}</button>`;

      return `
        <div class="plan-card${wide}">
          <div>
            <div style="display:flex;justify-content:space-between;align-items:center;gap:10px">
              <strong>${esc(p.name)}</strong>
            </div>
            <div class="plan-price">${priceLabel} <span>/ month</span></div>
            <ul class="plan-features">
              ${p.highlights.map((h) => `<li>${esc(h)}</li>`).join("")}
            </ul>
          </div>
          <div style="${wide ? "min-width:190px" : ""}">${btn}</div>
        </div>
      `;
    })
    .join("");
}

/* ==================== AUTH ==================== */
function openAuthModal(mode = "login") {
  setAuthMode(mode);
  document.getElementById("auth-modal").classList.remove("hidden");
}
function closeAuthModal() {
  document.getElementById("auth-modal").classList.add("hidden");
}
function setAuthMode(mode) {
  state.authMode = mode;
  document.getElementById("auth-tab-login").classList.toggle("active", mode === "login");
  document.getElementById("auth-tab-register").classList.toggle("active", mode === "register");
  document.getElementById("auth-register-fields").classList.toggle("hidden", mode === "login");
  document.getElementById("auth-password-hint")?.classList.toggle("hidden", mode === "login");
  const pwInput = document.getElementById("auth-password");
  if (pwInput) pwInput.minLength = mode === "register" ? 8 : 1;
  const errBox = document.getElementById("auth-error");
  if (errBox) {
    errBox.textContent = "";
    errBox.classList.add("hidden");
  }
  document.getElementById("auth-modal-title").textContent =
    mode === "login" ? "Sign in to FailRadar" : "Create your free workspace";
  document.getElementById("auth-submit-btn").textContent =
    mode === "login" ? "Sign In" : "Create Workspace";
}

async function submitAuth(e) {
  e.preventDefault();
  const errBox = document.getElementById("auth-error");
  if (errBox) {
    errBox.textContent = "";
    errBox.classList.add("hidden");
  }
  const email = document.getElementById("auth-email").value.trim();
  const password = document.getElementById("auth-password").value;
  try {
    let data;
    if (state.authMode === "register") {
      const full_name = document.getElementById("auth-name").value.trim();
      const org_name = document.getElementById("auth-org").value.trim();
      if (!full_name || full_name.length < 2) throw new Error("Enter your full name (at least 2 characters).");
      if (!org_name || org_name.length < 2) throw new Error("Enter an organization name (at least 2 characters).");
      if (password.length < 8 || !/[A-Za-z]/.test(password) || !/\d/.test(password)) {
        throw new Error("Password must be at least 8 characters and include at least 1 letter and 1 number.");
      }
      data = await api("/api/v1/auth/register", {
        method: "POST",
        body: JSON.stringify({ email, password, full_name, org_name }),
      });
      toast(`Workspace created! Initial API key: ${data.initial_api_key.slice(0, 20)}...`, "success");
    } else {
      data = await api("/api/v1/auth/login", {
        method: "POST",
        body: JSON.stringify({ email, password }),
      });
      toast("Signed in successfully", "success");
    }
    state.token = data.access_token;
    localStorage.setItem("failradar_token", state.token);
    closeAuthModal();
    await loadMeAndEnterApp();
  } catch (err) {
    if (errBox) {
      errBox.textContent = err.message;
      errBox.classList.remove("hidden");
    }
    toast(err.message, "error");
  }
}

async function logout() {
  if (state.token) {
    try {
      await api("/api/v1/auth/logout", { method: "POST" });
    } catch {
      // ignore if token already expired
    }
  }
  state.token = null;
  state.me = null;
  localStorage.removeItem("failradar_token");
  showLanding();
  toast("Signed out and session revoked");
}

/* ==================== DASHBOARD CORE ==================== */
async function loadMeAndEnterApp() {
  state.me = await api("/api/v1/auth/me");
  renderSidebar();
  showApp();
  await refreshAllDashboard();
}

function renderSidebar() {
  const org = state.me.organization;
  const user = state.me.user;
  const usage = state.me.usage;

  document.getElementById("sidebar-org-name").textContent = org.name;
  document.getElementById("sidebar-org-slug").textContent = org.slug;
  document.getElementById("sidebar-plan-badge").textContent = org.plan_tier.toUpperCase();
  document.getElementById("sidebar-user-name").textContent = user ? user.full_name : "API Key";
  document.getElementById("sidebar-user-email").textContent = user ? user.email : org.slug;

  const limitTxt = usage.monthly_analyses_limit < 0 ? "Unlimited" : usage.monthly_analyses_limit.toLocaleString();
  document.getElementById("sidebar-quota-text").textContent = `${usage.monthly_analyses_used} / ${limitTxt}`;
  document.getElementById("sidebar-quota-bar").style.width = `${Math.min(100, Math.max(0, usage.usage_percent || 0))}%`;
}

function switchTab(tabName) {
  state.activeTab = tabName;
  document.querySelectorAll(".nav-item").forEach((b) => b.classList.toggle("active", b.dataset.tab === tabName));
  document.querySelectorAll(".tab-panel").forEach((p) => p.classList.toggle("hidden", p.id !== `tab-${tabName}`));

  if (tabName === "overview") loadOverview();
  if (tabName === "failures") loadFailures();
  if (tabName === "clusters") {
    loadClusters();
    loadFlakyIntelligence();
  }
  if (tabName === "rules") loadCustomRules();
  if (tabName === "team") loadTeam();
  if (tabName === "integrations") loadIntegrations();
  if (tabName === "apikeys") loadApiKeys();
  if (tabName === "billing") loadBilling();
  if (tabName === "audit") loadAuditLogs();
}

async function refreshAllDashboard() {
  state.me = await api("/api/v1/auth/me");
  renderSidebar();
  await Promise.all([loadOverview(), loadFailures(), loadClusters()]);
}

/* ==================== OVERVIEW & CHARTS ==================== */
async function loadOverview() {
  try {
    const data = await api("/api/v1/analytics?days=30");
    const s = data.summary;
    document.getElementById("kpi-total").textContent = s.total_failures.toLocaleString();
    document.getElementById("kpi-confidence").textContent = s.total_failures
      ? `Avg rule confidence ${s.avg_confidence_pct}%`
      : "No builds ingested yet";
    document.getElementById("kpi-retry-pct").textContent = `${s.retry_safe_pct}%`;
    document.getElementById("kpi-retry-count").textContent = `${s.retry_safe_count} of ${s.total_failures} builds safe to retry`;
    document.getElementById("kpi-noncode").textContent = `${s.non_code_count ?? 0}`;
    document.getElementById("kpi-flaky-sub").textContent = `${s.flaky_count} flaky · ${s.infra_count} infra (${s.non_code_pct}%)`;
    document.getElementById("kpi-clusters").textContent = `${s.distinct_clusters ?? 0}`;
    document.getElementById("kpi-clusters-sub").textContent = "Unique root-cause fingerprints";

    renderTrendChart(data.daily_trend || []);
    renderCategoryBars(data.by_category || {}, s.total_failures || 1);
    renderOverviewClusters(data.top_clusters || []);
    renderOverviewFlaky(data.top_flaky_tests || [], data.by_repo || []);
    await Promise.all([loadPredictionsAndCalibration(), loadOnboardingChecklist()]);
  } catch (e) {
    toast(e.message, "error");
  }
}

async function loadOnboardingChecklist() {
  const card = document.getElementById("onboarding-card");
  if (!card || !state.me) return;
  const dismissKey = `failradar_onboarding_dismissed_${state.me.organization.slug}`;
  if (localStorage.getItem(dismissKey) === "1") {
    card.classList.add("hidden");
    return;
  }
  try {
    const ob = await api("/api/v1/onboarding/status");
    if (ob.percent_complete >= 100) {
      card.classList.add("hidden");
      return;
    }
    const actionMap = {
      connect_repo: ob.github_app_configured
        ? `<a class="btn btn-pine btn-sm" href="${esc(ob.github_app_install_url)}" target="_blank" rel="noopener">Install GitHub App →</a>`
        : `<button class="btn btn-secondary btn-sm" onclick="switchTab('integrations')">Connect Repo →</button>`,
      create_api_key: `<button class="btn btn-secondary btn-sm" onclick="switchTab('apikeys')">Create Key →</button>`,
      first_failure: `<button class="btn btn-secondary btn-sm" onclick="switchTab('analyzer')">Analyze Log →</button>`,
      connect_alerts: `<button class="btn btn-secondary btn-sm" onclick="switchTab('integrations')">Add Slack →</button>`,
    };
    const stepsHtml = (ob.steps || [])
      .map(
        (st) => `
        <div class="onboarding-step ${st.done ? "is-done" : ""}">
          <div style="display:flex;align-items:center;gap:10px">
            <span class="onboarding-check">${st.done ? "✓" : ""}</span>
            <span class="small ${st.done ? "muted" : "strong"}">${esc(st.title)}</span>
          </div>
          ${st.done ? '<span class="badge badge-emerald">Done</span>' : actionMap[st.id] || ""}
        </div>`
      )
      .join("");
    card.innerHTML = `
      <div class="card-header">
        <div>
          <h3>Workspace Quickstart — ${ob.completed_steps}/${ob.total_steps} completed (${ob.percent_complete}%)</h3>
          <p class="tiny muted">Go from zero to automated PR triage, flaky test tracking, and weekly Slack digests in 60 seconds. Or run <code>failradar watch</code> locally.</p>
        </div>
        <button class="btn btn-ghost btn-sm" onclick="dismissOnboarding()">Dismiss</button>
      </div>
      <div class="progress-track mb-12"><div class="progress-fill" style="width:${ob.percent_complete}%"></div></div>
      <div class="onboarding-steps">${stepsHtml}</div>
    `;
    card.classList.remove("hidden");
  } catch {
    card.classList.add("hidden");
  }
}

function dismissOnboarding() {
  if (state.me?.organization?.slug) {
    localStorage.setItem(`failradar_onboarding_dismissed_${state.me.organization.slug}`, "1");
  }
  document.getElementById("onboarding-card")?.classList.add("hidden");
}

function renderTrendChart(days) {
  const el = document.getElementById("trend-chart");
  if (!days.length) {
    el.innerHTML = '<div class="empty-state">No build data yet.</div>';
    return;
  }
  const maxVal = Math.max(1, ...days.map((d) => d.total));
  const isDark = getTheme() === "dark";
  const barTotal = isDark ? "#e4e3dc" : "#161614";
  const barRetry = isDark ? "#34b38b" : "#115e4b";
  const labelInk = isDark ? "#939187" : "#69675f";
  const bars = days
    .map((d, i) => {
      const hTotal = Math.max(4, Math.round((d.total / maxVal) * 130));
      const hRetry = Math.round((d.retry_safe / maxVal) * 130);
      const x = i * 38 + 10;
      const label = d.date.slice(5);
      return `
        <g transform="translate(${x},0)">
          <rect x="0" y="${145 - hTotal}" width="16" height="${hTotal}" rx="2" fill="${barTotal}" opacity="0.86">
            <title>${d.date}: ${d.total} total failures</title>
          </rect>
          <rect x="18" y="${145 - hRetry}" width="10" height="${hRetry}" rx="2" fill="${barRetry}" opacity="0.92">
            <title>${d.date}: ${d.retry_safe} retry-safe</title>
          </rect>
          <text x="12" y="164" text-anchor="middle" fill="${labelInk}" font-size="9">${label}</text>
        </g>
      `;
    })
    .join("");

  const width = days.length * 38 + 16;
  el.innerHTML = `<svg viewBox="0 0 ${width} 175" style="width:100%;height:180px">${bars}</svg>`;
}

function renderCategoryBars(byCat, total) {
  const el = document.getElementById("category-bars");
  const entries = Object.entries(byCat).sort((a, b) => b[1] - a[1]);
  if (!entries.length) {
    el.innerHTML = '<div class="empty-state">No failures recorded yet.</div>';
    return;
  }
  const colors = {
    infrastructure: "#1d4ed8",
    flaky_test: "#9a5b00",
    code_defect: "#b42318",
    dependency: "#6d28d9",
    configuration: "#115e4b",
    security: "#991b1b",
    unknown: "#69675f",
  };
  el.innerHTML = entries
    .map(([cat, count]) => {
      const pct = Math.round((count / total) * 100);
      return `
        <div class="bar-row">
          <div class="bar-label">
            <span class="strong">${esc(cat.replace("_", " ").toUpperCase())}</span>
            <span class="mono small muted">${count} (${pct}%)</span>
          </div>
          <div class="progress-track">
            <div class="progress-fill" style="width:${Math.max(3, pct)}%;background:${colors[cat] || "#6366f1"}"></div>
          </div>
        </div>
      `;
    })
    .join("");
}

function renderOverviewClusters(clusters) {
  const el = document.getElementById("overview-clusters");
  if (!clusters.length) {
    el.innerHTML = '<div class="empty-state">No failure clusters yet.</div>';
    return;
  }
  el.innerHTML = `<div class="stack">${clusters
    .slice(0, 5)
    .map(
      (c) => `
      <div class="item-row">
        <div>
          <div class="strong small">${esc(c.root_cause)}</div>
          <div class="tiny muted mono">${esc(c.fingerprint)} · ${esc(c.affected_repos.join(", "))}</div>
        </div>
        <div style="display:flex;gap:6px;align-items:center;flex-shrink:0">
          <span class="badge ${CAT_BADGE[c.category] || "badge-slate"}">${c.occurrence_count}x</span>
        </div>
      </div>`
    )
    .join("")}</div>`;
}

function renderOverviewFlaky(flakyTests, byRepo) {
  const el = document.getElementById("overview-flaky");
  let html = '<div class="stack">';
  if (flakyTests.length) {
    flakyTests.forEach((t) => {
      html += `<div class="item-row"><span class="mono tiny">${esc(t.test)}</span><span class="badge badge-amber">${t.failures} flaky</span></div>`;
    });
  } else {
    html += '<div class="small muted">No flaky test identifiers detected yet.</div>';
  }
  if (byRepo.length) {
    html += '<div class="small strong mt-12">Most Active Repositories</div>';
    byRepo.slice(0, 4).forEach((r) => {
      html += `<div class="item-row"><span class="mono small">${esc(r.repo)}</span><span class="badge badge-slate">${r.count} builds</span></div>`;
    });
  }
  html += "</div>";
  el.innerHTML = html;
}

/* ==================== FAILURES TABLE & DETAIL ==================== */
async function loadFailures() {
  renderSavedFilters();
  const params = new URLSearchParams();
  const s = document.getElementById("filter-search")?.value?.trim();
  const c = document.getElementById("filter-category")?.value;
  const r = document.getElementById("filter-retry")?.value;
  if (s) params.set("search", s);
  if (c) params.set("category", c);
  if (r) params.set("retry_safe", r);

  const data = await api(`/api/v1/failures?${params.toString()}`);
  const tbody = document.getElementById("failures-tbody");
  if (!data.failures.length) {
    tbody.innerHTML = `<tr><td colspan="8" class="empty-state">No CI failures match these filters.</td></tr>`;
    return;
  }
  tbody.innerHTML = data.failures
    .map(
      (f) => `
      <tr onclick="openFailureDetail('${f.id}')">
        <td onclick="event.stopPropagation()">
          <input type="checkbox" ${state.compareIds.includes(f.id) ? "checked" : ""} onchange="toggleCompareSelection('${f.id}', this.checked)" aria-label="Select for comparison" />
        </td>
        <td>
          <div class="strong">${esc(f.repo_name)}</div>
          <div class="tiny muted mono">${esc(f.job_name)} · ${esc(f.branch)} ${f.pr_number ? `· PR #${f.pr_number}` : ""}</div>
        </td>
        <td><span class="badge ${CAT_BADGE[f.category] || "badge-slate"}">${esc(f.category.replace("_", " "))}</span></td>
        <td>
          <div>${esc(f.root_cause)}</div>
          <div class="tiny muted mono">${esc(f.fingerprint)}</div>
        </td>
        <td class="mono">${Math.round(f.confidence * 100)}%</td>
        <td><span class="badge ${f.retry_safe ? "badge-emerald" : "badge-rose"}">${f.retry_safe ? "Safe" : "Fix"}</span></td>
        <td class="small">${esc(f.owner_team)}</td>
        <td class="tiny muted">${fmtDate(f.created_at)}</td>
      </tr>`
    )
    .join("");
}

async function openFailureDetail(failureId) {
  try {
    const [f, sem] = await Promise.all([
      api(`/api/v1/failures/${failureId}`),
      api(`/api/v1/failures/${failureId}/similar-semantic`).catch(() => ({ similar: [] })),
    ]);
    document.getElementById("detail-title").textContent = `${f.repo_name} — ${f.job_name}`;
    const timelineHtml = (f.timeline || []).length
      ? `<div class="mt-16"><div class="small strong mb-12">Root-Cause Event Timeline</div><div class="timeline-list">${f.timeline
          .map(
            (ev) =>
              `<div class="timeline-item ${ev.kind === "error" ? "is-err" : ""}"><span class="mono tiny muted">L${ev.line_number}${ev.timestamp ? " · " + esc(ev.timestamp) : ""}</span> <span>${esc(ev.message)}</span></div>`
          )
          .join("")}</div></div>`
      : "";
    const simHtml = (f.similar_failures || []).length
      ? `<div class="mt-16"><div class="small strong mb-12">Exact Fingerprint Matches (${f.similar_failures.length})</div><div class="stack">${f.similar_failures
          .map(
            (s) =>
              `<div class="item-row"><span class="mono small">${esc(s.run_id || s.id)} · ${esc(s.repo_name)} (${esc(s.branch)})</span><span class="tiny muted">${fmtDate(s.created_at)}</span></div>`
          )
          .join("")}</div></div>`
      : "";
    const semHtml = (sem.similar || []).length
      ? `<div class="mt-16"><div class="small strong mb-12">Semantically Similar Incidents (${sem.similar.length})</div><div class="stack">${sem.similar
          .slice(0, 5)
          .map(
            (s) =>
              `<div class="item-row"><div><div class="small strong">${esc(s.root_cause)}</div><div class="tiny muted mono">${esc(s.repo_name)} · ${esc(s.job_name)}</div></div><span class="badge badge-slate">${s.similarity_pct}% match</span></div>`
          )
          .join("")}</div></div>`
      : "";
    const feedbackHtml = `
      <div class="item-row mt-16">
        <span class="small strong">Was this root-cause diagnosis accurate?</span>
        <div style="display:flex;gap:8px">
          <button class="btn btn-secondary btn-sm" onclick="submitFailureFeedback('${f.id}','correct')">Accurate ✓</button>
          <button class="btn btn-danger btn-sm" onclick="submitFailureFeedback('${f.id}','incorrect')">Inaccurate ✕</button>
        </div>
      </div>`;
    document.getElementById("detail-body").innerHTML =
      renderAnalysisHTML(f) +
      timelineHtml +
      feedbackHtml +
      simHtml +
      semHtml +
      (f.raw_log_excerpt
        ? `<details class="mt-16"><summary class="small muted" style="cursor:pointer">Raw Console Log Excerpt (secrets scrubbed)</summary><pre class="code-block mt-12">${esc(f.raw_log_excerpt)}</pre></details>`
        : "");
    document.getElementById("detail-modal").classList.remove("hidden");
  } catch (e) {
    toast(e.message, "error");
  }
}
function closeDetailModal() {
  document.getElementById("detail-modal").classList.add("hidden");
}

/* ==================== CLUSTERS ==================== */
async function loadClusters() {
  const [data, sugData] = await Promise.all([
    api("/api/v1/clusters"),
    api("/api/v1/clusters/rule-suggestions").catch(() => ({ suggestions: [] })),
  ]);
  const sugBox = document.getElementById("rule-suggestions-box");
  if (sugBox) {
    const sugs = sugData.suggestions || [];
    sugBox.innerHTML = sugs.length
      ? sugs
          .map(
            (s) => `
          <div class="item-row">
            <div>
              <div class="strong small">${esc(s.suggested_name)} (${s.occurrence_count}x)</div>
              <div class="tiny mono muted">/${esc(s.suggested_pattern)}/</div>
            </div>
            <button class="btn btn-secondary btn-sm" onclick="promoteRuleSuggestion('${esc(s.suggested_name)}','${esc(s.suggested_pattern)}')">Use in Custom Rules →</button>
          </div>`
          )
          .join("")
      : '<div class="small muted">No recurring unclassified clusters need custom rules right now.</div>';
  }
  const el = document.getElementById("clusters-list");
  if (!data.clusters.length) {
    el.innerHTML = '<div class="empty-state">No clusters detected yet.</div>';
    return;
  }
  el.innerHTML = data.clusters
    .map(
      (c) => `
      <div class="card cluster-card">
        <div style="display:flex;justify-content:space-between;align-items:center;gap:8px">
          <span class="badge ${CAT_BADGE[c.category] || "badge-slate"}">${esc(c.category.replace("_", " "))}</span>
          <span class="badge ${c.status === "resolved" ? "badge-emerald" : c.status === "muted" ? "badge-slate" : "badge-indigo"}">${esc(c.status)}</span>
        </div>
        <div class="strong">${esc(c.root_cause)}</div>
        <div class="tiny mono muted">${esc(c.fingerprint)} · ${c.occurrence_count} occurrences</div>
        <div class="small muted">Owner: <strong>${esc(c.owner_team)}</strong> · Repos: ${esc(c.affected_repos.join(", "))}</div>
        ${c.is_flaky ? `<span class="badge badge-amber" style="width:fit-content">Flakiness Score: ${c.flakiness_score}%</span>` : ""}
        <div style="display:flex;gap:8px;margin-top:6px;flex-wrap:wrap">
          <button class="btn btn-secondary btn-sm" onclick="openClusterDrilldown('${c.id}')">Inspect Runs</button>
          <button class="btn btn-primary btn-sm" onclick="openQuarantineTicket('${c.id}')">Quarantine Ticket</button>
          <button class="btn btn-secondary btn-sm" onclick="setClusterStatus('${c.id}','resolved')">Mark Resolved</button>
          <button class="btn btn-ghost btn-sm" onclick="setClusterStatus('${c.id}','muted')">Mute</button>
          <button class="btn btn-ghost btn-sm" onclick="setClusterStatus('${c.id}','open')">Reopen</button>
        </div>
      </div>`
    )
    .join("");
}

async function setClusterStatus(id, status) {
  try {
    await api(`/api/v1/clusters/${id}`, { method: "PATCH", body: JSON.stringify({ status }) });
    toast(`Cluster marked ${status}`, "success");
    loadClusters();
  } catch (e) {
    toast(e.message, "error");
  }
}

async function openQuarantineTicket(clusterId, publishToGithub = false) {
  try {
    const issue = await api(`/api/v1/clusters/${clusterId}/quarantine-issue`, {
      method: "POST",
      body: JSON.stringify({ publish_to_github: publishToGithub }),
    });
    document.getElementById("detail-title").textContent = `Quarantine Issue — ${issue.target_repo}`;
    window.__lastQuarantineText = `${issue.title}\n\n${issue.body}`;
    const ghStatus = issue.published_to_github
      ? `<div class="alert-banner">${issue.updated_existing_issue ? "Updated existing" : "Opened new"} GitHub Issue: <a href="${esc(issue.github_issue_url)}" target="_blank" rel="noopener" class="strong">${esc(issue.github_issue_url)}</a></div>`
      : publishToGithub
      ? `<div class="tiny muted">GitHub publish skipped (link a GitHub App installation or set <code>FAILRADAR_GITHUB_TOKEN</code> on your server). Copy the issue markdown below instead.</div>`
      : "";
    document.getElementById("detail-body").innerHTML = `
      <div class="stack">
        ${ghStatus}
        <div class="diag-kv"><span>Issue Title</span><strong>${esc(issue.title)}</strong></div>
        <pre class="code-block">${esc(issue.body)}</pre>
        <div style="display:flex;gap:10px;justify-content:flex-end;flex-wrap:wrap">
          <button class="btn btn-secondary" onclick="openQuarantineTicket('${esc(clusterId)}', true)">Open / Update on GitHub</button>
          <button class="btn btn-primary" onclick="navigator.clipboard.writeText(window.__lastQuarantineText||'');toast('Quarantine issue copied!','success')">Copy Issue Markdown</button>
        </div>
      </div>
    `;
    document.getElementById("detail-modal").classList.remove("hidden");
    if (issue.published_to_github) {
      toast(issue.updated_existing_issue ? "Updated existing GitHub Issue!" : "Opened GitHub Quarantine Issue!", "success");
    }
  } catch (e) {
    toast(e.message, "error");
  }
}

async function openFlakyTestIssueModal(flakyIndex, publishToGithub = false) {
  const item = (window.__lastFlakyTests || [])[flakyIndex];
  if (!item) return;
  try {
    const issue = await api("/api/v1/tests/flaky/create-issue", {
      method: "POST",
      body: JSON.stringify({
        test_id: item.test_id,
        repo_name: item.repo_name,
        flakiness_rate_pct: item.flakiness_rate_pct || 0,
        total_runs: item.total_runs || 0,
        failed_runs: item.failed_runs || 0,
        same_sha_flips: item.same_sha_flips || 0,
        publish_to_github: publishToGithub,
      }),
    });
    document.getElementById("detail-title").textContent = `Flaky Test Issue — ${issue.target_repo}`;
    window.__lastQuarantineText = `${issue.title}\n\n${issue.body}`;
    const ghStatus = issue.published_to_github
      ? `<div class="alert-banner">${issue.updated_existing_issue ? "Updated existing" : "Opened new"} GitHub Issue: <a href="${esc(issue.github_issue_url)}" target="_blank" rel="noopener" class="strong">${esc(issue.github_issue_url)}</a></div>`
      : publishToGithub
      ? `<div class="tiny muted">GitHub publish skipped (link a GitHub App installation or set <code>FAILRADAR_GITHUB_TOKEN</code>). You can copy the markdown below.</div>`
      : "";
    document.getElementById("detail-body").innerHTML = `
      <div class="stack">
        ${ghStatus}
        <div class="diag-kv"><span>Issue Title</span><strong>${esc(issue.title)}</strong></div>
        <pre class="code-block">${esc(issue.body)}</pre>
        <div style="display:flex;gap:10px;justify-content:flex-end;flex-wrap:wrap">
          <button class="btn btn-secondary" onclick="openFlakyTestIssueModal(${flakyIndex}, true)">Open / Update on GitHub</button>
          <button class="btn btn-primary" onclick="navigator.clipboard.writeText(window.__lastQuarantineText||'');toast('Flaky test issue copied!','success')">Copy Issue Markdown</button>
        </div>
      </div>
    `;
    document.getElementById("detail-modal").classList.remove("hidden");
    if (issue.published_to_github) {
      toast(issue.updated_existing_issue ? "Updated existing GitHub Issue!" : "Opened Flaky Test GitHub Issue!", "success");
    }
  } catch (e) {
    toast(e.message, "error");
  }
}

async function sendRoiDigestNow(days = 7) {
  try {
    const res = await api("/api/v1/analytics/roi-report/send", {
      method: "POST",
      body: JSON.stringify({ days }),
    });
    if (res.targets_attempted === 0) {
      toast("Digest generated! Add an enabled Slack/Webhook alert rule under Integrations to deliver automatically.", "info");
    } else {
      toast(`Weekly CI Digest sent (${res.flaky_tests_included || 0} flaky tests): ${res.delivered}/${res.targets_attempted} channel(s) delivered!`, "success");
    }
  } catch (e) {
    toast(e.message, "error");
  }
}

async function loadCustomRules() {
  try {
    const data = await api("/api/v1/custom-rules");
    const badge = document.getElementById("rules-plan-badge");
    badge.textContent = data.enabled_for_plan ? "Active on Your Plan" : "Upgrade to Team ($199/mo) to Create";
    badge.className = "badge " + (data.enabled_for_plan ? "badge-emerald" : "badge-amber");

    const el = document.getElementById("custom-rules-list");
    if (!data.custom_rules.length) {
      el.innerHTML = `<div class="empty-state">${
        data.enabled_for_plan
          ? "No custom rules yet. Add a regex rule on the left to match internal errors."
          : "Switch to the Team or Enterprise plan under Billing to create custom organization rules."
      }</div>`;
      return;
    }
    el.innerHTML = data.custom_rules
      .map(
        (r) => `
        <div class="item-row">
          <div>
            <div class="strong small">${esc(r.name)} <span class="badge ${CAT_BADGE[r.category] || "badge-slate"}">${esc(r.category)}</span></div>
            <div class="tiny muted mono">/${esc(r.pattern)}/ · ${r.retry_safe ? "Retry Safe" : "Fix Required"}</div>
            <div class="tiny muted">${esc(r.root_cause)}</div>
          </div>
          <button class="btn btn-danger btn-sm" onclick="deleteCustomRule('${r.id}')">Delete</button>
        </div>`
      )
      .join("");
  } catch (e) {
    toast(e.message, "error");
  }
}

async function createCustomRule() {
  const payload = {
    name: document.getElementById("rule-name").value.trim(),
    pattern: document.getElementById("rule-pattern").value.trim(),
    category: document.getElementById("rule-category").value,
    owner_team: document.getElementById("rule-owner").value.trim() || "Platform / SRE",
    root_cause: document.getElementById("rule-root-cause").value.trim(),
    suggested_action: document.getElementById("rule-action").value.trim() || "Follow internal runbook.",
    retry_safe: document.getElementById("rule-retry-safe").checked,
  };
  if (!payload.name || !payload.pattern || !payload.root_cause) {
    return toast("Fill in rule name, regex pattern, and root cause", "error");
  }
  try {
    await api("/api/v1/custom-rules", { method: "POST", body: JSON.stringify(payload) });
    document.getElementById("rule-name").value = "";
    document.getElementById("rule-pattern").value = "";
    document.getElementById("rule-root-cause").value = "";
    toast("Custom classifier rule saved!", "success");
    loadCustomRules();
  } catch (e) {
    toast(e.message, "error");
  }
}

async function deleteCustomRule(id) {
  try {
    await api(`/api/v1/custom-rules/${id}`, { method: "DELETE" });
    toast("Custom rule deleted");
    loadCustomRules();
  } catch (e) {
    toast(e.message, "error");
  }
}

async function launchGithubAppManifest() {
  try {
    const data = await api("/api/v1/integrations/github-app/manifest");
    const form = document.createElement("form");
    form.method = "POST";
    form.action = data.github_create_url;
    form.target = "_blank";
    const input = document.createElement("input");
    input.type = "hidden";
    input.name = "manifest";
    input.value = JSON.stringify(data.manifest);
    form.appendChild(input);
    document.body.appendChild(form);
    form.submit();
    form.remove();
    toast("Opened GitHub App 1-Click Installer in new tab!", "success");
  } catch (e) {
    toast(e.message, "error");
  }
}

/* ==================== WORKSPACE INGEST ==================== */
async function submitOrgIngest() {
  const repo_name = document.getElementById("ingest-repo").value.trim();
  const raw_log = document.getElementById("ingest-log").value.trim();
  if (!repo_name) return toast("Enter a repository name (e.g. owner/repo)", "error");
  if (!raw_log) return toast("Paste a log to analyze", "error");
  const payload = {
    repo_name,
    provider: document.getElementById("ingest-provider").value,
    job_name: document.getElementById("ingest-job").value.trim() || "ci-build",
    branch: document.getElementById("ingest-branch").value.trim() || "main",
    raw_log,
    persist: true,
  };
  try {
    const res = await api("/api/v1/failures/ingest", { method: "POST", body: JSON.stringify(payload) });
    document.getElementById("ingest-result").innerHTML = renderAnalysisHTML(res.analysis, res.pr_markdown);
    toast("Failure analyzed & persisted to workspace!", "success");
    await refreshAllDashboard();
  } catch (e) {
    toast(e.message, "error");
  }
}

/* ==================== INTEGRATIONS & ALERTS ==================== */
async function loadIntegrations() {
  const org = state.me.organization;
  const origin = window.location.origin;

  document.getElementById("webhook-instructions").innerHTML = `
    <div class="diag-kv"><span>GitHub Actions Webhook URL (workflow_job / workflow_run)</span><strong class="mono small">${origin}/api/v1/webhooks/github/${esc(org.slug)}</strong></div>
    <div class="diag-kv"><span>GitLab CI Webhook URL (Job events)</span><strong class="mono small">${origin}/api/v1/webhooks/gitlab/${esc(org.slug)}</strong></div>
    <div class="diag-kv"><span>Jenkins Webhook URL</span><strong class="mono small">${origin}/api/v1/webhooks/jenkins/${esc(org.slug)}</strong></div>
    <div class="diag-kv"><span>CircleCI Webhook URL</span><strong class="mono small">${origin}/api/v1/webhooks/circleci/${esc(org.slug)}</strong></div>
    <div class="diag-kv"><span>Azure DevOps Webhook URL</span><strong class="mono small">${origin}/api/v1/webhooks/azure/${esc(org.slug)}</strong></div>
    <div class="diag-kv"><span>Bitbucket Pipelines Webhook URL</span><strong class="mono small">${origin}/api/v1/webhooks/bitbucket/${esc(org.slug)}</strong></div>
    <div class="diag-kv"><span>Buildkite Webhook URL</span><strong class="mono small">${origin}/api/v1/webhooks/buildkite/${esc(org.slug)}</strong></div>
    <div class="diag-kv"><span>AWS CodeBuild Webhook URL</span><strong class="mono small">${origin}/api/v1/webhooks/codebuild/${esc(org.slug)}</strong></div>
    <div class="diag-kv" style="display:flex;justify-content:space-between;align-items:center;gap:10px">
      <div><span>Organization Webhook Secret</span><strong class="mono small">${esc(org.webhook_secret || "Admin only")}</strong></div>
      <button class="btn btn-secondary btn-sm" onclick="rotateWebhookSecret()">Rotate</button>
    </div>
  `;

  document.getElementById("gha-snippet").textContent = `# Add to .github/workflows/ci.yml (Zero-config: auto-fetches failed job logs!)
failradar-triage:
  needs: [test]
  if: failure()
  runs-on: ubuntu-latest
  permissions:
    contents: read
    actions: read
    pull-requests: write
  steps:
    - name: Diagnose CI Failure with FailRadar
      uses: amanverma420/failradar@main
      with:
        api-url: ${origin}
        api-key: \${{ secrets.FAILRADAR_API_KEY }}
        post-pr-comment: "true"`;

  const [repoData, alertData, ghAppData] = await Promise.all([
    api("/api/v1/repositories"),
    api("/api/v1/alerts"),
    api("/api/v1/integrations/github-app/installations").catch(() => ({ hosted_app_configured: false, installations: [] })),
  ]);

  const ghActions = document.getElementById("github-app-actions");
  if (ghActions) {
    ghActions.innerHTML = ghAppData.hosted_app_configured
      ? `<a class="btn btn-pine btn-sm" href="${esc(ghAppData.install_url)}" target="_blank" rel="noopener">Install FailRadar GitHub App →</a>
         <button class="btn btn-secondary btn-sm" onclick="launchGithubAppManifest()">Self-Host App Manifest</button>`
      : `<button class="btn btn-pine btn-sm" onclick="launchGithubAppManifest()">1-Click Create GitHub App →</button>`;
  }
  const ghList = document.getElementById("github-app-installations-list");
  if (ghList) {
    const insts = ghAppData.installations || [];
    ghList.innerHTML = insts.length
      ? insts
          .map(
            (i) => `
          <div class="item-row">
            <div>
              <div class="strong small">${esc(i.account_login || "GitHub Account")} <span class="badge badge-emerald">Connected</span></div>
              <div class="tiny muted mono">Installation #${esc(i.installation_id)} · ${esc(i.account_type || "Organization")}</div>
            </div>
            <span class="tiny muted">Connected ${fmtDate(i.created_at)}</span>
          </div>`
          )
          .join("")
      : `<div class="small muted">${
          ghAppData.hosted_app_configured
            ? "No GitHub App installations linked yet. Click <strong>Install FailRadar GitHub App</strong> above for zero-YAML CI triage."
            : "Hosted GitHub App credentials not configured on this server yet. Click <strong>1-Click Create GitHub App</strong> to register yours, or use the zero-config GitHub Action below."
        }</div>`;
  }
  const rEl = document.getElementById("repos-list");
  rEl.innerHTML = (repoData.repositories || []).length
    ? repoData.repositories
        .map(
          (r) => `
          <div class="item-row">
            <div>
              <div class="strong small">${esc(r.full_name)}</div>
              <div class="tiny muted">${esc(r.provider)} · PR Bot: ${r.auto_comment_pr ? "ON" : "OFF"} · Auto-Retry: ${r.auto_retry_safe_failures ? "ON" : "OFF"}</div>
            </div>
            <button class="btn btn-danger btn-sm" onclick="deleteRepo('${r.id}')">Remove</button>
          </div>`
        )
        .join("")
    : '<div class="small muted">No repositories connected yet.</div>';

  const aEl = document.getElementById("alerts-list");
  aEl.innerHTML = (alertData.alerts || []).length
    ? alertData.alerts
        .map(
          (a) => `
          <div class="item-row">
            <div>
              <div class="strong small">${esc(a.name)} <span class="badge badge-indigo">${esc(a.channel_type)}</span></div>
              <div class="tiny muted mono">${esc(a.webhook_url.slice(0, 48))}...</div>
            </div>
            <button class="btn btn-danger btn-sm" onclick="deleteAlert('${a.id}')">Delete</button>
          </div>`
        )
        .join("")
    : '<div class="small muted">No alert rules configured.</div>';
}

async function addRepository() {
  const provider = document.getElementById("new-repo-provider").value;
  const full_name = document.getElementById("new-repo-name").value.trim();
  if (!full_name) return toast("Enter org/repository name", "error");
  try {
    await api("/api/v1/repositories", { method: "POST", body: JSON.stringify({ provider, full_name }) });
    document.getElementById("new-repo-name").value = "";
    toast("Repository connected!", "success");
    loadIntegrations();
  } catch (e) {
    toast(e.message, "error");
  }
}

async function deleteRepo(id) {
  try {
    await api(`/api/v1/repositories/${id}`, { method: "DELETE" });
    toast("Repository removed");
    loadIntegrations();
  } catch (e) {
    toast(e.message, "error");
  }
}

async function addAlertRule() {
  const name = document.getElementById("alert-name").value.trim();
  const channel_type = document.getElementById("alert-channel").value;
  const webhook_url = document.getElementById("alert-url").value.trim();
  if (!name || !webhook_url) return toast("Provide alert name and webhook URL", "error");
  try {
    await api("/api/v1/alerts", { method: "POST", body: JSON.stringify({ name, channel_type, webhook_url }) });
    document.getElementById("alert-name").value = "";
    document.getElementById("alert-url").value = "";
    toast("Alert rule added!", "success");
    loadIntegrations();
  } catch (e) {
    toast(e.message, "error");
  }
}

async function deleteAlert(id) {
  try {
    await api(`/api/v1/alerts/${id}`, { method: "DELETE" });
    toast("Alert rule deleted");
    loadIntegrations();
  } catch (e) {
    toast(e.message, "error");
  }
}

async function rotateWebhookSecret() {
  try {
    const res = await api("/api/v1/org/rotate-webhook-secret", { method: "POST" });
    if (state.me?.organization) {
      state.me.organization.webhook_secret = res.webhook_secret;
    }
    toast("Webhook signing secret rotated", "success");
    loadIntegrations();
  } catch (e) {
    toast(e.message, "error");
  }
}

/* ==================== API KEYS ==================== */
async function loadApiKeys() {
  const data = await api("/api/v1/api-keys");
  const el = document.getElementById("apikeys-list");
  el.innerHTML = (data.api_keys || [])
    .map(
      (k) => `
      <div class="item-row">
        <div>
          <div class="strong small">${esc(k.name)} ${k.revoked ? '<span class="badge badge-rose">Revoked</span>' : '<span class="badge badge-emerald">Active</span>'}</div>
          <div class="tiny muted mono">${esc(k.key_prefix)}•••••••• · Scopes: ${esc(k.scopes)} · Created ${fmtDate(k.created_at)}</div>
        </div>
        ${!k.revoked ? `<button class="btn btn-danger btn-sm" onclick="revokeApiKey('${k.id}')">Revoke</button>` : ""}
      </div>`
    )
    .join("");
}

async function createApiKey() {
  const name = document.getElementById("new-key-name").value.trim();
  if (!name) return toast("Enter a label for the API key", "error");
  try {
    const res = await api("/api/v1/api-keys", { method: "POST", body: JSON.stringify({ name }) });
    document.getElementById("new-key-name").value = "";
    const banner = document.getElementById("new-key-banner");
    banner.innerHTML = `<strong>Copy your new API key now (shown once):</strong><br/><code style="user-select:all">${esc(res.plaintext_key)}</code>`;
    banner.classList.remove("hidden");
    toast("API key generated", "success");
    loadApiKeys();
  } catch (e) {
    toast(e.message, "error");
  }
}

async function revokeApiKey(id) {
  try {
    await api(`/api/v1/api-keys/${id}`, { method: "DELETE" });
    toast("API key revoked");
    loadApiKeys();
  } catch (e) {
    toast(e.message, "error");
  }
}

/* ==================== BILLING & SETTINGS ==================== */
async function loadBilling() {
  const usage = await api("/api/v1/billing/usage");
  state.plans = usage.plans || state.plans;

  const providerLabels = {
    dodo: "Dodo Payments Live",
    lemonsqueezy: "Lemon Squeezy Live",
    razorpay: "Razorpay Live",
    stripe: "Stripe Live",
    sandbox: "Local Sandbox Mode",
  };
  const bp = usage.billing_provider || (usage.stripe_connected ? "stripe" : "sandbox");
  document.getElementById("billing-stripe-mode").textContent = providerLabels[bp] || bp;

  const lim = usage.monthly_analyses_limit < 0 ? "Unlimited" : usage.monthly_analyses_limit.toLocaleString();
  const repoLim = usage.repositories_limit < 0 ? "Unlimited" : usage.repositories_limit;
  const llmBadge = state.providers.llm_fallback_enabled
    ? `LLM Fallback: ON (${state.providers.llm_provider})`
    : "LLM Fallback: Optional (Deterministic Mode)";

  document.getElementById("billing-usage-box").innerHTML = `
    <div class="diag-kv"><span>Active Plan</span><strong>${esc(usage.plan.name)} ($${usage.plan.monthly_price_usd}/mo)</strong></div>
    <div class="diag-kv"><span>Monthly Analyses Used</span><strong>${usage.monthly_analyses_used} / ${lim} (${usage.usage_percent}%)</strong></div>
    <div class="diag-kv"><span>Connected Repositories</span><strong>${usage.repositories_used} / ${repoLim}</strong></div>
    <div class="diag-kv"><span>History Retention</span><strong>${usage.plan.retention_days} days</strong></div>
    <div class="diag-kv"><span>Classifier Engine</span><strong>30+ Deterministic Rules · ${esc(llmBadge)}</strong></div>
  `;

  document.getElementById("settings-org-name").value = state.me.organization.name;
  renderPricingGrid("billing-plans-grid", true);
}

async function upgradePlan(targetTier) {
  try {
    const res = await api("/api/v1/billing/checkout", {
      method: "POST",
      body: JSON.stringify({ target_tier: targetTier }),
    });
    if (res.mode !== "sandbox_instant" && res.checkout_url) {
      window.location.href = res.checkout_url;
      return;
    }
    toast(`Switched workspace plan to ${targetTier.toUpperCase()}!`, "success");
    state.me = await api("/api/v1/auth/me");
    renderSidebar();
    loadBilling();
  } catch (e) {
    toast(e.message, "error");
  }
}

async function saveOrgSettings() {
  const name = document.getElementById("settings-org-name").value.trim();
  if (!name) return toast("Enter an organization name", "error");
  try {
    await api("/api/v1/org/settings", { method: "PATCH", body: JSON.stringify({ name }) });
    toast("Workspace settings saved", "success");
    state.me = await api("/api/v1/auth/me");
    renderSidebar();
    loadOverview();
  } catch (e) {
    toast(e.message, "error");
  }
}

/* ==================== AUDIT LOGS ==================== */
async function loadAuditLogs() {
  const data = await api("/api/v1/audit-logs");
  const tbody = document.getElementById("audit-tbody");
  if (!data.audit_logs.length) {
    tbody.innerHTML = '<tr><td colspan="5" class="empty-state">No audit events recorded.</td></tr>';
    return;
  }
  tbody.innerHTML = data.audit_logs
    .map(
      (a) => `
      <tr>
        <td class="tiny muted">${fmtDate(a.created_at)}</td>
        <td class="small">${esc(a.actor_email)}</td>
        <td><span class="badge badge-indigo">${esc(a.action)}</span></td>
        <td class="mono tiny">${esc(a.resource_type)} ${esc(a.resource_id)}</td>
        <td class="mono tiny muted">${esc(JSON.stringify(a.detail))}</td>
      </tr>`
    )
    .join("");
}

/* ==================== V2: JUNIT FLAKY INTELLIGENCE ==================== */
async function loadFlakyIntelligence() {
  try {
    const data = await api("/api/v1/tests/flaky?days=30");
    const badge = document.getElementById("junit-stats-badge");
    if (badge) badge.textContent = `${data.total_executions_recorded} test runs · ${data.unique_tests_tracked} tests`;
    const box = document.getElementById("flaky-junit-box");
    if (!box) return;

    const flaky = data.flaky_tests || [];
    const regs = data.suspected_regressions || [];
    if (!flaky.length && !regs.length) {
      box.innerHTML =
        '<div class="small muted">No JUnit XML pass/fail history yet. Upload a JUnit XML report above or run <code>failradar junit report.xml</code> in CI to measure exact flaky rates and pinpoint regression commits.</div>';
      return;
    }

    let html = "";
    window.__lastFlakyTests = flaky;
    if (flaky.length) {
      html += '<div class="small strong">Statistically Flaky Tests</div>';
      flaky.slice(0, 8).forEach((t, idx) => {
        html += `<div class="item-row">
          <div>
            <div class="mono small strong">${esc(t.test_id)}</div>
            <div class="tiny muted">${esc(t.repo_name)} · ${t.passed_runs}/${t.total_runs} passed (${t.pass_rate_pct}%) · ${t.same_sha_flips} same-commit flip(s)</div>
          </div>
          <div style="display:flex;gap:8px;align-items:center;flex-shrink:0">
            <span class="badge badge-amber">${t.flakiness_rate_pct}% flaky</span>
            <button class="btn btn-secondary btn-sm" onclick="openFlakyTestIssueModal(${idx}, false)">GitHub Issue</button>
          </div>
        </div>`;
      });
    }
    if (regs.length) {
      html += '<div class="small strong mt-12">Pinpointed Regressions</div>';
      regs.slice(0, 6).forEach((r) => {
        html += `<div class="item-row">
          <div>
            <div class="mono small strong">${esc(r.test_id)}</div>
            <div class="tiny muted">${esc(r.repo_name)} · First failed on <code>${esc(r.first_failing_commit)}</code> (last passed: <code>${esc(r.last_passing_commit)}</code>)</div>
          </div>
          <span class="badge badge-rose">regression</span>
        </div>`;
      });
    }
    box.innerHTML = html;
  } catch (e) {
    toast(e.message, "error");
  }
}

function openJunitModal() {
  document.getElementById("detail-title").textContent = "Ingest JUnit XML Test Report";
  document.getElementById("detail-body").innerHTML = `
    <div class="stack">
      <div class="form-row">
        <div class="field"><label>Repository</label><input id="junit-repo" class="input" placeholder="owner/repository" /></div>
        <div class="field"><label>Commit SHA</label><input id="junit-sha" class="input mono" placeholder="Commit SHA (optional)" /></div>
      </div>
      <div class="field"><label>JUnit XML Content</label><textarea id="junit-xml" class="code-textarea" rows="10" placeholder="Paste JUnit XML report content..."></textarea></div>
      <button class="btn btn-primary" onclick="submitJunitXml()">Ingest JUnit Report</button>
    </div>
  `;
  document.getElementById("detail-modal").classList.remove("hidden");
}

async function submitJunitXml() {
  const repo_name = document.getElementById("junit-repo").value.trim();
  const commit_sha = document.getElementById("junit-sha").value.trim();
  const xml_content = document.getElementById("junit-xml").value.trim();
  if (!repo_name || !xml_content) return toast("Provide repository name and JUnit XML content", "error");
  try {
    const res = await api("/api/v1/reports/junit", {
      method: "POST",
      body: JSON.stringify({ repo_name, commit_sha, xml_content }),
    });
    closeDetailModal();
    toast(`Recorded ${res.total_tests} tests (${res.passed} passed, ${res.failed} failed)`, "success");
    loadFlakyIntelligence();
    loadClusters();
  } catch (e) {
    toast(e.message, "error");
  }
}

/* ==================== V2: TEAM RBAC & INVITES ==================== */
async function loadTeam() {
  try {
    const data = await api("/api/v1/team/members");
    const mEl = document.getElementById("team-members-list");
    mEl.innerHTML = (data.members || [])
      .map(
        (m) => `
        <div class="item-row">
          <div>
            <div class="strong small">${esc(m.full_name)} <span class="badge badge-indigo">${esc(m.role)}</span></div>
            <div class="tiny muted">${esc(m.email)} · Joined ${fmtDate(m.joined_at)}</div>
          </div>
          <div style="display:flex;gap:6px;align-items:center">
            <select class="input" style="width:auto;padding:4px 8px;font-size:0.78rem" onchange="changeMemberRole('${m.membership_id}', this.value)">
              <option value="member" ${m.role === "member" ? "selected" : ""}>member</option>
              <option value="admin" ${m.role === "admin" ? "selected" : ""}>admin</option>
              <option value="owner" ${m.role === "owner" ? "selected" : ""}>owner</option>
            </select>
            <button class="btn btn-danger btn-sm" onclick="removeTeamMember('${m.membership_id}')">Remove</button>
          </div>
        </div>`
      )
      .join("");

    const iEl = document.getElementById("pending-invites-list");
    iEl.innerHTML = (data.pending_invites || []).length
      ? data.pending_invites
          .map(
            (inv) => `
          <div class="item-row">
            <div>
              <div class="small strong">${esc(inv.email)} <span class="badge badge-slate">${esc(inv.role)}</span></div>
              <div class="tiny muted">Expires ${fmtDate(inv.expires_at)}</div>
            </div>
            <button class="btn btn-danger btn-sm" onclick="revokeInvite('${inv.id}')">Revoke</button>
          </div>`
          )
          .join("")
      : '<div class="small muted">No pending invitations.</div>';
  } catch (e) {
    toast(e.message, "error");
  }
}

async function createTeamInvite() {
  const email = document.getElementById("invite-email").value.trim();
  const role = document.getElementById("invite-role").value;
  if (!email) return toast("Enter teammate email", "error");
  try {
    const res = await api("/api/v1/team/invites", { method: "POST", body: JSON.stringify({ email, role }) });
    document.getElementById("invite-email").value = "";
    const banner = document.getElementById("invite-link-banner");
    banner.innerHTML = `<strong>Share this 7-day invite link (shown once):</strong><br/><code style="user-select:all">${esc(res.invite_url)}</code>`;
    banner.classList.remove("hidden");
    toast("Invitation link created", "success");
    loadTeam();
  } catch (e) {
    toast(e.message, "error");
  }
}

async function revokeInvite(id) {
  try {
    await api(`/api/v1/team/invites/${id}`, { method: "DELETE" });
    toast("Invite revoked");
    loadTeam();
  } catch (e) {
    toast(e.message, "error");
  }
}

async function changeMemberRole(membershipId, role) {
  try {
    await api(`/api/v1/team/members/${membershipId}`, { method: "PATCH", body: JSON.stringify({ role }) });
    toast(`Role updated to ${role}`, "success");
    loadTeam();
  } catch (e) {
    toast(e.message, "error");
    loadTeam();
  }
}

async function removeTeamMember(membershipId) {
  try {
    await api(`/api/v1/team/members/${membershipId}`, { method: "DELETE" });
    toast("Member removed");
    loadTeam();
  } catch (e) {
    toast(e.message, "error");
  }
}

function openAcceptInviteModal(token) {
  document.getElementById("detail-title").textContent = "Accept FailRadar Workspace Invitation";
  document.getElementById("detail-body").innerHTML = `
    <div class="stack">
      <p class="small muted">Complete your name and password (8+ chars, letter + number) to join the invited workspace.</p>
      <div class="field"><label>Full Name</label><input id="acc-name" class="input" placeholder="Your name" /></div>
      <div class="field"><label>Password (required if new account)</label><input id="acc-pass" class="input" type="password" placeholder="At least 8 chars, letter + number" /></div>
      <button class="btn btn-primary" onclick="submitAcceptInvite('${esc(token)}')">Join Workspace</button>
    </div>
  `;
  document.getElementById("detail-modal").classList.remove("hidden");
}

async function submitAcceptInvite(token) {
  const full_name = document.getElementById("acc-name").value.trim();
  const password = document.getElementById("acc-pass").value;
  try {
    const res = await api("/api/v1/auth/accept-invite", {
      method: "POST",
      body: JSON.stringify({ token, full_name, password }),
    });
    state.token = res.access_token;
    localStorage.setItem("failradar_token", state.token);
    closeDetailModal();
    toast(`Joined ${res.organization.name}!`, "success");
    await loadMeAndEnterApp();
  } catch (e) {
    toast(e.message, "error");
  }
}

/* ==================== V2: GDPR EXPORT, RETENTION PURGE, DELETE ORG ==================== */
async function exportWorkspaceJson() {
  try {
    const data = await api("/api/v1/org/export");
    const blob = new Blob([JSON.stringify(data, null, 2)], { type: "application/json" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `failradar-export-${state.me.organization.slug}.json`;
    a.click();
    URL.revokeObjectURL(url);
    toast("Workspace JSON exported", "success");
  } catch (e) {
    toast(e.message, "error");
  }
}

async function runRetentionPurge() {
  try {
    const res = await api("/api/v1/org/purge-retention", { method: "POST" });
    toast(
      `Purged ${res.failures_deleted} expired failure(s) & ${res.test_executions_deleted} test run(s) (>${res.retention_days}d)`,
      "success"
    );
    refreshAllDashboard();
  } catch (e) {
    toast(e.message, "error");
  }
}

async function deleteWorkspacePrompt() {
  const slug = state.me?.organization?.slug || "";
  const typed = window.prompt(`Type "${slug}" to permanently delete this workspace and all its data:`);
  if (!typed) return;
  try {
    await api("/api/v1/org", { method: "DELETE", body: JSON.stringify({ confirm_slug: typed }) });
    toast("Workspace deleted permanently");
    state.token = null;
    state.me = null;
    localStorage.removeItem("failradar_token");
    showLanding();
  } catch (e) {
    toast(e.message, "error");
  }
}

async function submitFailureFeedback(failureId, verdict) {
  try {
    await api(`/api/v1/failures/${failureId}/feedback`, {
      method: "POST",
      body: JSON.stringify({ verdict }),
    });
    toast(`Feedback recorded (${verdict}). Thank you!`, "success");
  } catch (e) {
    toast(e.message, "error");
  }
}

async function downloadFailuresCsv() {
  try {
    const resp = await fetch("/api/v1/failures/export.csv", {
      headers: state.token ? { Authorization: `Bearer ${state.token}` } : {},
    });
    if (!resp.ok) throw new Error("Failed to export CSV");
    const csvText = await resp.text();
    const blob = new Blob([csvText], { type: "text/csv;charset=utf-8;" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `failradar-failures-${state.me?.organization?.slug || "export"}.csv`;
    a.click();
    URL.revokeObjectURL(url);
    toast("CSV exported", "success");
  } catch (e) {
    toast(e.message, "error");
  }
}

async function downloadAuditCsv() {
  try {
    const resp = await fetch("/api/v1/audit-logs/export.csv", {
      headers: state.token ? { Authorization: `Bearer ${state.token}` } : {},
    });
    if (!resp.ok) throw new Error("Admin access required to export audit logs");
    const csvText = await resp.text();
    const blob = new Blob([csvText], { type: "text/csv;charset=utf-8;" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `failradar-audit-${state.me?.organization?.slug || "export"}.csv`;
    a.click();
    URL.revokeObjectURL(url);
    toast("Audit CSV exported", "success");
  } catch (e) {
    toast(e.message, "error");
  }
}

/* ==================== V2.2: PREDICTIONS, HEATMAP, COMPARE, SAVED FILTERS, DRILLDOWN ==================== */
async function loadPredictionsAndCalibration() {
  try {
    const [pred, cal] = await Promise.all([
      api("/api/v1/analytics/predictions?days=30"),
      api("/api/v1/analytics/calibration"),
    ]);

    const pBox = document.getElementById("overview-predictions");
    if (pBox) {
      const repos = pred.repo_reliability || [];
      const jobs = pred.job_predictions || [];
      if (!repos.length && !jobs.length) {
        pBox.innerHTML = '<div class="small muted">Ingest CI failures or JUnit reports to compute reliability and job risk scores.</div>';
      } else {
        let html = "";
        if (repos.length) {
          html += '<div class="tiny muted strong">Repository Reliability</div>';
          repos.slice(0, 4).forEach((r) => {
            html += `<div class="item-row"><span class="mono small">${esc(r.repo_name)}</span><span class="badge ${r.reliability_score >= 80 ? "badge-emerald" : r.reliability_score >= 55 ? "badge-amber" : "badge-rose"}">${r.reliability_score}/100</span></div>`;
          });
        }
        if (jobs.length) {
          html += '<div class="tiny muted strong mt-12">Highest-Risk CI Jobs</div>';
          jobs.slice(0, 4).forEach((j) => {
            html += `<div class="item-row"><div><div class="mono small">${esc(j.repo_name)} / ${esc(j.job_name)}</div><div class="tiny muted">${j.failures_last_7d} in 7d · ${esc(j.dominant_category)}</div></div><span class="badge ${j.risk_level === "high" ? "badge-rose" : j.risk_level === "medium" ? "badge-amber" : "badge-slate"}">risk ${j.risk_score}</span></div>`;
          });
        }
        pBox.innerHTML = html;
      }
    }

    const calBadge = document.getElementById("calibration-badge");
    if (calBadge) {
      calBadge.textContent = cal.total_feedback
        ? `${cal.verified_accuracy_pct}% verified (${cal.total_feedback} ratings)`
        : "No feedback yet";
    }
    const oBox = document.getElementById("overview-ownership");
    if (oBox) {
      const owners = pred.team_ownership || [];
      if (!owners.length) {
        oBox.innerHTML = '<div class="small muted">No team ownership data recorded yet.</div>';
      } else {
        oBox.innerHTML = owners
          .slice(0, 6)
          .map(
            (o) =>
              `<div class="item-row"><div><div class="strong small">${esc(o.owner_team)}</div><div class="tiny muted">${o.non_code} non-code · ${o.retry_safe} retry-safe</div></div><span class="badge badge-indigo">${o.total} builds</span></div>`
          )
          .join("");
      }
    }

    const hmBox = document.getElementById("overview-heatmap");
    if (hmBox) {
      const matrix = pred.heatmap?.matrix || [];
      const dayLabels = pred.heatmap?.days || ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"];
      const maxCell = Math.max(0, ...matrix.flat());
      if (maxCell === 0) {
        hmBox.innerHTML = '<div class="empty-state">No failure timestamps recorded yet.</div>';
      } else {
        let html = '<div class="heatmap-grid"><span></span>';
        for (let h = 0; h < 24; h++) {
          html += `<span class="hm-label">${h % 6 === 0 ? h : ""}</span>`;
        }
        matrix.forEach((row, dIdx) => {
          html += `<span class="hm-label">${dayLabels[dIdx]}</span>`;
          row.forEach((val, hIdx) => {
            const ratio = val / maxCell;
            const lv = val === 0 ? "" : ratio >= 0.75 ? "lv4" : ratio >= 0.5 ? "lv3" : ratio >= 0.25 ? "lv2" : "lv1";
            html += `<span class="hm-cell ${lv}" title="${dayLabels[dIdx]} ${String(hIdx).padStart(2, "0")}:00 UTC — ${val} failure(s)"></span>`;
          });
        });
        html += "</div>";
        hmBox.innerHTML = html;
      }
    }
  } catch {
    // non-fatal
  }
}

function toggleCompareSelection(failureId, checked) {
  if (checked) {
    if (!state.compareIds.includes(failureId)) {
      if (state.compareIds.length >= 2) state.compareIds.shift();
      state.compareIds.push(failureId);
    }
  } else {
    state.compareIds = state.compareIds.filter((id) => id !== failureId);
  }
  const btn = document.getElementById("compare-selected-btn");
  if (btn) {
    btn.textContent = `Compare (${state.compareIds.length}/2)`;
    btn.disabled = state.compareIds.length !== 2;
  }
}

async function openCompareSelectedModal() {
  if (state.compareIds.length !== 2) return toast("Select exactly 2 failures to compare", "error");
  try {
    const [leftId, rightId] = state.compareIds;
    const cmp = await api(`/api/v1/failures/compare?left_id=${encodeURIComponent(leftId)}&right_id=${encodeURIComponent(rightId)}`);
    document.getElementById("detail-title").textContent = "Side-by-Side Failure Comparison";
    const renderSide = (s, label) => `
      <div class="card">
        <div class="tiny muted strong">${label}</div>
        <div class="strong small">${esc(s.repo_name)} / ${esc(s.job_name)}</div>
        <div class="tiny mono muted">${esc(s.branch)} · ${esc(s.fingerprint)}</div>
        <div class="mt-12"><span class="badge ${CAT_BADGE[s.category] || "badge-slate"}">${esc(s.category)}</span> <span class="badge ${s.retry_safe ? "badge-emerald" : "badge-rose"}">${s.retry_safe ? "Safe" : "Fix"}</span></div>
        <div class="small mt-12"><strong>${esc(s.root_cause)}</strong></div>
        <pre class="code-block mt-12">${esc((s.evidence || []).join("\n") || "No evidence lines")}</pre>
      </div>`;
    document.getElementById("detail-body").innerHTML = `
      <div class="stack">
        <div class="item-row">
          <span class="small">Fingerprint match: <strong>${cmp.same_fingerprint ? "Identical" : "Different"}</strong></span>
          <span class="small">Category match: <strong>${cmp.same_category ? "Same" : "Different"}</strong></span>
          <span class="small">Shared evidence lines: <strong>${(cmp.shared_evidence_lines || []).length}</strong></span>
        </div>
        <div class="compare-grid">
          ${renderSide(cmp.left, "Left Build")}
          ${renderSide(cmp.right, "Right Build")}
        </div>
      </div>`;
    document.getElementById("detail-modal").classList.remove("hidden");
  } catch (e) {
    toast(e.message, "error");
  }
}

function _savedFiltersKey() {
  return `failradar_filters_${state.me?.organization?.slug || "default"}`;
}

function getSavedFilters() {
  try {
    return JSON.parse(localStorage.getItem(_savedFiltersKey()) || "[]");
  } catch {
    return [];
  }
}

function saveCurrentFilter() {
  const search = document.getElementById("filter-search")?.value?.trim() || "";
  const category = document.getElementById("filter-category")?.value || "";
  const retry = document.getElementById("filter-retry")?.value || "";
  if (!search && !category && !retry) return toast("Set at least one filter before saving", "info");
  const name = window.prompt("Name this saved filter:");
  if (!name || !name.trim()) return;
  const list = getSavedFilters().filter((f) => f.name !== name.trim());
  list.push({ name: name.trim().slice(0, 40), search, category, retry });
  localStorage.setItem(_savedFiltersKey(), JSON.stringify(list.slice(-8)));
  renderSavedFilters();
  toast("Filter saved", "success");
}

function applySavedFilter(idx) {
  const item = getSavedFilters()[idx];
  if (!item) return;
  document.getElementById("filter-search").value = item.search || "";
  document.getElementById("filter-category").value = item.category || "";
  document.getElementById("filter-retry").value = item.retry || "";
  loadFailures();
}

function deleteSavedFilter(idx) {
  const list = getSavedFilters();
  list.splice(idx, 1);
  localStorage.setItem(_savedFiltersKey(), JSON.stringify(list));
  renderSavedFilters();
}

function renderSavedFilters() {
  const bar = document.getElementById("saved-filters-bar");
  if (!bar) return;
  const list = getSavedFilters();
  if (!list.length) {
    bar.innerHTML = "";
    return;
  }
  bar.innerHTML =
    '<span class="tiny muted">Saved filters:</span>' +
    list
      .map(
        (f, i) =>
          `<span class="badge badge-slate" style="cursor:pointer;display:inline-flex;gap:6px;align-items:center"><span onclick="applySavedFilter(${i})">${esc(f.name)}</span><span onclick="deleteSavedFilter(${i})" title="Remove">×</span></span>`
      )
      .join("");
}

async function openClusterDrilldown(clusterId) {
  try {
    const data = await api(`/api/v1/clusters/${clusterId}`);
    const c = data.cluster;
    document.getElementById("detail-title").textContent = `Cluster Drill-Down — ${c.fingerprint}`;
    const rowsHtml = (data.failures || [])
      .map(
        (f) =>
          `<div class="item-row" style="cursor:pointer" onclick="openFailureDetail('${f.id}')"><div><div class="small strong">${esc(f.repo_name)} / ${esc(f.job_name)}</div><div class="tiny muted mono">${esc(f.branch)} · ${esc(f.commit_sha ? f.commit_sha.slice(0, 8) : f.id)}</div></div><span class="tiny muted">${fmtDate(f.created_at)}</span></div>`
      )
      .join("");
    document.getElementById("detail-body").innerHTML = `
      <div class="stack">
        <div class="diag-kv"><span>Root Cause</span><strong>${esc(c.root_cause)}</strong></div>
        <div class="diag-kv"><span>Signature</span><strong class="mono tiny">${esc(c.signature)}</strong></div>
        <div class="small strong mt-12">Matching Build Failures (${(data.failures || []).length})</div>
        <div class="stack">${rowsHtml || '<div class="small muted">No failures found.</div>'}</div>
      </div>`;
    document.getElementById("detail-modal").classList.remove("hidden");
  } catch (e) {
    toast(e.message, "error");
  }
}

function promoteRuleSuggestion(name, pattern) {
  switchTab("rules");
  document.getElementById("rule-name").value = name;
  document.getElementById("rule-pattern").value = pattern;
  toast("Pre-filled Custom Rule form — add a root cause and save.", "info");
}

function toggleLiveRefresh() {
  const btn = document.getElementById("live-refresh-btn");
  if (state.liveTimer) {
    clearInterval(state.liveTimer);
    state.liveTimer = null;
    if (btn) btn.textContent = "Live: OFF";
    toast("Live auto-refresh paused");
  } else {
    state.liveTimer = setInterval(() => {
      if (state.me && !document.hidden) {
        if (state.activeTab === "overview") loadOverview();
        if (state.activeTab === "failures") loadFailures();
      }
    }, 15000);
    if (btn) btn.textContent = "Live: ON (15s)";
    toast("Live auto-refresh enabled (15s)", "success");
  }
}

function toggleMobileSidebar() {
  document.querySelector(".sidebar-nav")?.classList.toggle("collapsed");
}

document.addEventListener("DOMContentLoaded", init);
