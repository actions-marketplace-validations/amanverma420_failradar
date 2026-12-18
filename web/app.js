/* FailRadar Open-Core SaaS Web Application */

const state = {
  token: localStorage.getItem("failradar_token") || null,
  me: null,
  samples: [],
  plans: [],
  providers: { github_oauth_enabled: false, llm_fallback_enabled: false, llm_provider: null, stripe_live: false },
  authMode: "login",
  activeTab: "overview",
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
    throw new Error(data.detail || `Request failed (${resp.status})`);
  }
  return data;
}

function fmtDate(iso) {
  if (!iso) return "—";
  const d = new Date(iso);
  return d.toLocaleString(undefined, { month: "short", day: "numeric", hour: "2-digit", minute: "2-digit" });
}

/* ==================== BOOTSTRAP ==================== */
async function init() {
  // Handle GitHub OAuth redirect callback (?oauth_token=...)
  const urlParams = new URLSearchParams(window.location.search);
  const oauthToken = urlParams.get("oauth_token");
  if (oauthToken) {
    state.token = oauthToken;
    localStorage.setItem("failradar_token", oauthToken);
    window.history.replaceState({}, document.title, window.location.pathname);
    toast("Signed in with GitHub!", "success");
  }

  updateRoiCalc();
  await Promise.all([loadPublicSamples(), loadPublicPlans(), loadAuthProviders()]);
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
    document.getElementById("detail-title").textContent = "Executive CI/CD ROI Digest (30 Days)";
    const mdEsc = esc(rep.markdown);
    document.getElementById("detail-body").innerHTML = `
      <div class="stack">
        <div class="diag-kv"><span>Email Subject</span><strong>${esc(rep.subject)}</strong></div>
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

/* ==================== PUBLIC SANDBOX & ROI ==================== */
async function loadPublicSamples() {
  try {
    const data = await api("/api/v1/public/samples");
    state.samples = data.samples || [];
    renderPresetButtons("sandbox-presets", (s) => {
      document.getElementById("sandbox-log-input").value = s.log;
      document.getElementById("sandbox-job-name").value = s.job;
      runPublicSandbox();
    });
    renderPresetButtons("dash-presets", (s) => {
      document.getElementById("ingest-repo").value = s.repo;
      document.getElementById("ingest-provider").value = s.provider;
      document.getElementById("ingest-job").value = s.job;
      document.getElementById("ingest-log").value = s.log;
    });
    if (state.samples.length > 0) {
      document.getElementById("sandbox-log-input").value = state.samples[0].log;
      document.getElementById("sandbox-job-name").value = state.samples[0].job;
      runPublicSandbox();
    }
  } catch (e) {
    console.error(e);
  }
}

function renderPresetButtons(containerId, onPick) {
  const el = document.getElementById(containerId);
  if (!el) return;
  el.innerHTML = "";
  state.samples.slice(0, 6).forEach((s, idx) => {
    const btn = document.createElement("button");
    btn.type = "button";
    btn.className = "preset-pill" + (idx === 0 ? " active" : "");
    btn.textContent = s.title;
    btn.onclick = () => {
      el.querySelectorAll(".preset-pill").forEach((b) => b.classList.remove("active"));
      btn.classList.add("active");
      onPick(s);
    };
    el.appendChild(btn);
  });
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
        prMarkdown
          ? `<details><summary class="small muted" style="cursor:pointer">Preview Automated GitHub PR Comment</summary><pre class="code-block mt-12">${esc(prMarkdown)}</pre></details>`
          : ""
      }
    </div>
  `;
}

function updateRoiCalc() {
  const devs = Number(document.getElementById("roi-devs").value);
  const fails = Number(document.getElementById("roi-fails").value);
  const rate = Number(document.getElementById("roi-rate").value);
  document.getElementById("roi-devs-val").textContent = devs;
  document.getElementById("roi-fails-val").textContent = fails;
  document.getElementById("roi-rate-val").textContent = `$${rate}`;

  // Assume 20 mins saved per triaged failure, 4.3 weeks/month, 70% adoption
  const monthlyFailures = Math.round(devs * fails * 4.3);
  const hoursSaved = Math.round((monthlyFailures * 20 * 0.7) / 60);
  const usdSaved = Math.round(hoursSaved * rate);
  let rec = "Pro ($49/mo)";
  let cost = 49;
  if (monthlyFailures > 2500) {
    rec = "Team ($199/mo)";
    cost = 199;
  }
  if (monthlyFailures > 15000) {
    rec = "Enterprise ($999/mo)";
    cost = 999;
  }
  const mult = Math.max(1, Math.round(usdSaved / cost));
  document.getElementById("roi-hours-saved").textContent = `${hoursSaved.toLocaleString()} hrs`;
  document.getElementById("roi-usd-saved").textContent = `$${usdSaved.toLocaleString()} / mo`;
  document.getElementById("roi-plan-rec").textContent = `${rec} · ${mult}x ROI`;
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
      const featured = p.tier === "pro" ? " featured" : "";
      const wide = p.tier === "enterprise" ? " enterprise-wide" : "";
      const priceLabel = p.monthly_price_usd === 0 ? "$0" : `$${p.monthly_price_usd}`;
      const btnStyle = p.tier === "pro" ? "btn-pine" : p.tier === "team" ? "btn-primary" : "btn-secondary";
      const btn = isBillingView
        ? isCurrent
          ? `<button class="btn btn-secondary ${wide ? "" : "btn-full"}" disabled>Current Plan</button>`
          : `<button class="btn ${btnStyle} ${wide ? "" : "btn-full"}" onclick="upgradePlan('${p.tier}')">Switch to ${esc(p.name)}</button>`
        : `<button class="btn ${btnStyle} ${wide ? "" : "btn-full"}" onclick="openAuthModal('register')">${p.monthly_price_usd === 0 ? "Start free" : `Choose ${esc(p.name)}`}</button>`;

      return `
        <div class="plan-card${featured}${wide}">
          <div>
            <div style="display:flex;justify-content:space-between;align-items:center;gap:10px">
              <strong>${esc(p.name)}</strong>
              ${p.tier === "pro" ? '<span class="badge badge-indigo">Recommended</span>' : ""}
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
  document.getElementById("auth-modal-title").textContent =
    mode === "login" ? "Sign In to FailRadar" : "Create Your Free FailRadar Workspace";
  document.getElementById("auth-submit-btn").textContent =
    mode === "login" ? "Sign In" : "Create Free Workspace";
}

async function submitAuth(e) {
  e.preventDefault();
  const email = document.getElementById("auth-email").value.trim();
  const password = document.getElementById("auth-password").value;
  try {
    let data;
    if (state.authMode === "register") {
      const full_name = document.getElementById("auth-name").value.trim() || "Engineering Lead";
      const org_name = document.getElementById("auth-org").value.trim() || "My Engineering Org";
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
    toast(err.message, "error");
  }
}

async function loginDemo() {
  try {
    const data = await api("/api/v1/auth/login", {
      method: "POST",
      body: JSON.stringify({ email: "demo@failradar.dev", password: "demo123456" }),
    });
    state.token = data.access_token;
    localStorage.setItem("failradar_token", state.token);
    closeAuthModal();
    toast("Entered Acme Cloud Corp demo workspace", "success");
    await loadMeAndEnterApp();
  } catch (err) {
    toast(err.message, "error");
  }
}

function logout() {
  state.token = null;
  state.me = null;
  localStorage.removeItem("failradar_token");
  showLanding();
  toast("Signed out");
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
  document.getElementById("sidebar-quota-bar").style.width = `${Math.max(4, usage.usage_percent)}%`;
}

function switchTab(tabName) {
  state.activeTab = tabName;
  document.querySelectorAll(".nav-item").forEach((b) => b.classList.toggle("active", b.dataset.tab === tabName));
  document.querySelectorAll(".tab-panel").forEach((p) => p.classList.toggle("hidden", p.id !== `tab-${tabName}`));

  if (tabName === "overview") loadOverview();
  if (tabName === "failures") loadFailures();
  if (tabName === "clusters") loadClusters();
  if (tabName === "rules") loadCustomRules();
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
    document.getElementById("kpi-confidence").textContent = `Avg confidence ${s.avg_confidence_pct}%`;
    document.getElementById("kpi-retry-pct").textContent = `${s.retry_safe_pct}%`;
    document.getElementById("kpi-retry-count").textContent = `${s.retry_safe_count} of ${s.total_failures} builds safe to retry`;
    document.getElementById("kpi-hours").textContent = `${s.hours_saved} hrs`;
    document.getElementById("kpi-flaky-sub").textContent = `${s.flaky_count} flaky · ${s.infra_count} infra`;
    document.getElementById("kpi-usd").textContent = `$${Math.round(s.estimated_usd_saved).toLocaleString()}`;
    document.getElementById("kpi-rate-sub").textContent = `At $${s.engineer_hourly_rate_usd}/hr eng rate`;

    renderTrendChart(data.daily_trend || []);
    renderCategoryBars(data.by_category || {}, s.total_failures || 1);
    renderOverviewClusters(data.top_clusters || []);
    renderOverviewFlaky(data.top_flaky_tests || [], data.by_repo || []);
  } catch (e) {
    toast(e.message, "error");
  }
}

function renderTrendChart(days) {
  const el = document.getElementById("trend-chart");
  if (!days.length) {
    el.innerHTML = '<div class="empty-state">No build data yet.</div>';
    return;
  }
  const maxVal = Math.max(1, ...days.map((d) => d.total));
  const bars = days
    .map((d, i) => {
      const hTotal = Math.max(4, Math.round((d.total / maxVal) * 130));
      const hRetry = Math.round((d.retry_safe / maxVal) * 130);
      const x = i * 38 + 10;
      const label = d.date.slice(5);
      return `
        <g transform="translate(${x},0)">
          <rect x="0" y="${145 - hTotal}" width="16" height="${hTotal}" rx="2" fill="#161614" opacity="0.86">
            <title>${d.date}: ${d.total} total failures</title>
          </rect>
          <rect x="18" y="${145 - hRetry}" width="10" height="${hRetry}" rx="2" fill="#115e4b" opacity="0.92">
            <title>${d.date}: ${d.retry_safe} retry-safe</title>
          </rect>
          <text x="12" y="164" text-anchor="middle" fill="#69675f" font-size="9">${label}</text>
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
    tbody.innerHTML = `<tr><td colspan="7" class="empty-state">No CI failures match these filters.</td></tr>`;
    return;
  }
  tbody.innerHTML = data.failures
    .map(
      (f) => `
      <tr onclick="openFailureDetail('${f.id}')">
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
    const f = await api(`/api/v1/failures/${failureId}`);
    document.getElementById("detail-title").textContent = `${f.repo_name} — ${f.job_name}`;
    const simHtml = (f.similar_failures || []).length
      ? `<div class="mt-16"><div class="small strong mb-12">Similar Historical Failures (${f.similar_failures.length})</div><div class="stack">${f.similar_failures
          .map(
            (s) =>
              `<div class="item-row"><span class="mono small">${esc(s.run_id)} · ${esc(s.repo_name)} (${esc(s.branch)})</span><span class="tiny muted">${fmtDate(s.created_at)}</span></div>`
          )
          .join("")}</div></div>`
      : "";
    document.getElementById("detail-body").innerHTML =
      renderAnalysisHTML(f) +
      simHtml +
      (f.raw_log_excerpt
        ? `<details class="mt-16"><summary class="small muted" style="cursor:pointer">Raw Console Log Excerpt</summary><pre class="code-block mt-12">${esc(f.raw_log_excerpt)}</pre></details>`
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
  const data = await api("/api/v1/clusters");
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

async function openQuarantineTicket(clusterId) {
  try {
    const issue = await api(`/api/v1/clusters/${clusterId}/quarantine-issue`, {
      method: "POST",
      body: JSON.stringify({ publish_to_github: false }),
    });
    document.getElementById("detail-title").textContent = `Quarantine Issue — ${issue.target_repo}`;
    window.__lastQuarantineText = `${issue.title}\n\n${issue.body}`;
    document.getElementById("detail-body").innerHTML = `
      <div class="stack">
        <div class="diag-kv"><span>Issue Title</span><strong>${esc(issue.title)}</strong></div>
        <pre class="code-block">${esc(issue.body)}</pre>
        <div style="display:flex;gap:10px;justify-content:flex-end">
          <button class="btn btn-primary" onclick="navigator.clipboard.writeText(window.__lastQuarantineText||'');toast('Quarantine issue copied!','success')">Copy Issue Markdown</button>
        </div>
      </div>
    `;
    document.getElementById("detail-modal").classList.remove("hidden");
  } catch (e) {
    toast(e.message, "error");
  }
}

async function sendRoiDigestNow() {
  try {
    const res = await api("/api/v1/analytics/roi-report/send", {
      method: "POST",
      body: JSON.stringify({ days: 30 }),
    });
    if (res.targets_attempted === 0) {
      toast("Digest generated! Add an enabled Slack/Webhook alert rule under Integrations to deliver automatically.", "info");
    } else {
      toast(`ROI Digest sent: ${res.delivered}/${res.targets_attempted} channel(s) delivered!`, "success");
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
  const payload = {
    repo_name: document.getElementById("ingest-repo").value.trim() || "acme/app",
    provider: document.getElementById("ingest-provider").value,
    job_name: document.getElementById("ingest-job").value.trim() || "ci-build",
    branch: document.getElementById("ingest-branch").value.trim() || "main",
    raw_log: document.getElementById("ingest-log").value.trim(),
    persist: true,
  };
  if (!payload.raw_log) return toast("Paste a log to analyze", "error");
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
    <div class="diag-kv"><span>Organization Webhook Secret</span><strong class="mono small">${esc(org.webhook_secret)}</strong></div>
  `;

  document.getElementById("gha-snippet").textContent = `# Add to .github/workflows/ci.yml
- name: Triage CI Failure with FailRadar
  if: failure()
  uses: ./action
  with:
    api-url: ${origin}
    api-key: \${{ secrets.FAILRADAR_API_KEY }}
    log-file: build.log
    post-pr-comment: "true"`;

  const [repoData, alertData] = await Promise.all([api("/api/v1/repositories"), api("/api/v1/alerts")]);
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
  document.getElementById("settings-hourly-rate").value = state.me.organization.engineer_hourly_rate || 95;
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
  const engineer_hourly_rate = Number(document.getElementById("settings-hourly-rate").value);
  try {
    await api("/api/v1/org/settings", { method: "PATCH", body: JSON.stringify({ name, engineer_hourly_rate }) });
    toast("Organization settings saved", "success");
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

document.addEventListener("DOMContentLoaded", init);
