// -----------------------------
// State
// -----------------------------
let lastData = { findings: [], edges: [] };
/* __VM_FOCUS_HELPER_V1__ */
// Global helper: given (projectId, resourceName) try to resolve to an existing vm:* node in edges.
// Returns "" if no match, which means "do not link to Attack Paths".
window.findVmFocusKey = function findVmFocusKey(projectId, resourceName) {
  const proj = String(projectId || "").trim();
  const res  = String(resourceName || "").trim();
  const edges = (typeof lastData !== "undefined" && lastData && lastData.edges)
    ? lastData.edges
    : (window.lastData && window.lastData.edges ? window.lastData.edges : []);

  const vmCandidates = new Set();

  (edges || []).forEach(e => {
    const from = String(e.from || e.FromID || "");
    const to   = String(e.to   || e.ToID   || "");
    if (from.startsWith("vm:")) vmCandidates.add(from);
    if (to.startsWith("vm:")) vmCandidates.add(to);
  });

  // Exact match vm:proj/res
  if (proj && res) {
    const want = "vm:" + proj + "/" + res;
    if (vmCandidates.has(want)) return want;
  }

  // Fallback: substring match (resourceName often unique)
  if (res) {
    for (const vm of vmCandidates) {
      if (vm.includes(res)) return vm;
    }
  }

  return "";
};

let activeTab = "all";
let activeTop = "findings";
let activeInvKind = "all";
let activeInv = "all";
let currentJob = null;
let progressTimer = null;

// Discovery cache for scope pickers
let discoveryCache = { projects: [], folders: [], orgs: [] };

// -----------------------------
// Help text
// -----------------------------
const moduleHelp = {
  network:
    "Lists Compute Engine VMs and flags firewall rules allowing public SSH (tcp:22 from 0.0.0.0/0 or ::/0).",
  toxic:
    "Finds risky combinations: public VM + high-priv service account roles and/or broad OAuth scopes. Emits attack-path edges.",
  storage:
    "Checks GCS buckets for public IAM, Public Access Prevention enforcement, and Uniform Bucket-Level Access.",
  sql:
    "Checks Cloud SQL for public IPv4 enabled and authorizedNetworks containing 0.0.0.0/0.",
  disks:
    "Checks Compute Engine disks for missing CMEK (customer-managed keys).",
  iam:
    "Flags high-privilege IAM bindings at project scope (owner/editor/projectIamAdmin/securityAdmin etc.).",
  owners:
    "Lists roles/owner members at project scope (high blast radius).",
  sa_keys:
    "Lists user-managed service account keys and flags old active keys (slow).",
};

function escapeHtml(s) {
  return String(s)
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;");
}

/* __VM_FOCUS_HELPER_V2__ */
function findVmFocusKey(projectId, resourceName) {
  const proj = String(projectId || "").trim();
  const res  = String(resourceName || "").trim();

  const edges =
    (typeof lastData !== "undefined" && lastData && lastData.edges) ? lastData.edges :
    (window.lastData && window.lastData.edges ? window.lastData.edges : []);

  const vmCandidates = new Set();

  (edges || []).forEach(e => {
    const from = String(e.from || e.FromID || "");
    const to   = String(e.to   || e.ToID   || "");
    if (from.startsWith("vm:")) vmCandidates.add(from);
    if (to.startsWith("vm:")) vmCandidates.add(to);
  });

  // Exact canonical match
  if (proj && res) {
    const want = "vm:" + proj + "/" + res;
    if (vmCandidates.has(want)) return want;
  }

  // Fuzzy match (resource name is often unique)
  if (res) {
    for (const vm of vmCandidates) {
      if (vm.includes(res)) return vm;
    }
  }

  return "";
}


function $(id) {
  return document.getElementById(id);
}

// -----------------------------
// Modules list
// -----------------------------

async function loadStateOnBoot() {
  try {
    const r = await fetch("/api/state");
    if (!r.ok) return;
    const j = await r.json();
    if (j && j.result) {
      // Do NOT wipe existing client view; this is the baseline dataset.
      renderAll(j.result);
      // Ensure attack focus list is populated if toxic findings exist
      if (activeTop === "attack") renderAttack(j.result);
    }
  } catch (_) {}
}

async function loadModules() {
  const res = await fetch("/api/modules");
  const mods = await res.json();

  const root = $("modules");
  root.innerHTML = "";

  mods.forEach((m) => {
    const id = `mod_${m.id}`;
    const help = moduleHelp[m.id] || "Module description not set yet.";
    const slowTag = m.slow ? "Slow module" : "Fast module";

    const card = document.createElement("div");
    card.className = "moduleCard";
    card.innerHTML = `
      <div class="moduleLeft">
        <input type="checkbox" id="${id}" checked />
        <div>
          <div class="moduleTitle">${escapeHtml(m.name)}</div>
          <div class="moduleMeta">${escapeHtml(slowTag)}</div>
        </div>
      </div>
      <span class="help" data-tip="${escapeHtml(help)}">?</span>
    `;
    root.appendChild(card);
  });
}

function selectedModuleIDs() {
  const root = $("modules");
  const checks = root.querySelectorAll("input[type=checkbox]");
  const ids = [];
  checks.forEach((c) => {
    if (c.checked) ids.push(c.id.replace("mod_", ""));
  });
  return ids;
}

// -----------------------------
// UI state helpers
// -----------------------------
function setLoading(isLoading, text) {
  const loading = $("loading");
  const runBtn = $("run");
  const cancelBtn = $("cancel");
  const loadingText = $("loadingText");

  if (isLoading) {
    if (text) loadingText.textContent = text;
    loading.classList.remove("hidden");
    runBtn.disabled = true;
    cancelBtn.disabled = false;
  } else {
    loading.classList.add("hidden");
    runBtn.disabled = false;
    cancelBtn.disabled = true;
  }
}

function showProgressBox(show) {
  $("progressBox").classList.toggle("hidden", !show);
}

function setProgress(last, lines) {
  $("progressLast").textContent = last || "";
  $("progressLines").textContent = (lines || []).join("\n");
}

function showError(msg) {
  const el = $("err");
  if (!msg) {
    el.classList.add("hidden");
    el.textContent = "";
    return;
  }
  el.classList.remove("hidden");
  el.textContent = msg;
}

function setTopView(which) {
  activeTop = which;
  document
    .querySelectorAll(".tabTop")
    .forEach((b) => b.classList.toggle("active", b.dataset.top === which));

  $("view_findings").classList.toggle("hidden", which !== "findings");
  $("view_attack").classList.toggle("hidden", which !== "attack");
  $("view_faq").classList.toggle("hidden", which !== "faq");

  if (which === "attack") renderAttack(lastData);
  if (which === "inventory") renderInventory(lastData);
}

function applyFindingsTab(tab) {
  activeTab = tab;
  document.querySelectorAll(".tab").forEach((b) => {
    b.classList.toggle("active", b.dataset.tab === tab);
  });

  const title = $("findingsTitle");
  const nameMap = {
    all: "Findings",
    compute: "Compute findings",
    iam: "IAM findings",
    buckets: "Bucket findings",
    sql: "SQL findings",
    encryption: "Encryption findings",
    toxic: "Toxic findings",
  };
  title.textContent = nameMap[tab] || "Findings";
  renderFindings(lastData);
}

// -----------------------------
// Findings table
// -----------------------------
function tabFilter(findings) {
  if (activeTab === "all") return findings;

  const categoryMap = {
    compute: new Set(["Network", "Compute", "Toxic"]),
    iam: new Set(["IAM"]),
    buckets: new Set(["Storage"]),
    sql: new Set(["SQL"]),
    encryption: new Set(["Encryption"]),
    toxic: new Set(["Toxic"]),
  };

  const allowed = categoryMap[activeTab];
  if (!allowed) return findings;
  return findings.filter((f) => allowed.has(f.category));
}

function riskKey(risk) {
  const base = String(risk || "").split("+")[0];
  const order = { CRITICAL: 0, HIGH: 1, MEDIUM: 2, LOW: 3, INFO: 4 };
  return order[base] ?? 99;
}

function setCounts(findings) {
  const counts = { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0, INFO: 0, OTHER: 0 };
  for (const f of findings) {
    const base = String(f.risk_level || "").split("+")[0] || "OTHER";
    if (counts[base] === undefined) counts.OTHER++;
    else counts[base]++;
  }
  $("counts").textContent =
    `Total: ${findings.length} | CRITICAL: ${counts.CRITICAL} | HIGH: ${counts.HIGH} | MEDIUM: ${counts.MEDIUM} | LOW: ${counts.LOW} | INFO: ${counts.INFO}`;
}

function issueText(f) {
  if (f.why_finding && String(f.why_finding).trim() !== "")
    return String(f.why_finding).trim();

  const rule = String(f.rule || "");
  const map = {
    TOXIC_COMBO:
      "Public VM combined with high privilege (roles/scopes) increases blast radius and escalations.",
    FW_SSH_OPEN: "Firewall allows SSH (tcp:22) from the public internet.",
    BUCKET_PUBLIC_IAM:
      "Bucket is publicly accessible via IAM (allUsers/allAuthenticatedUsers).",
    BUCKET_PAP_NOT_ENFORCED:
      "Public Access Prevention is not enforced on the bucket.",
    BUCKET_UBLA_DISABLED:
      "Uniform bucket-level access is disabled, increasing ACL drift risk.",
    SQL_AUTH_NET_OPEN:
      "Cloud SQL is reachable from anywhere (authorizedNetworks includes 0.0.0.0/0).",
    SQL_PUBLIC_IP_ENABLED: "Cloud SQL has public IPv4 enabled.",
    IAM_HIGH_PRIV_BINDING:
      "High-privilege IAM binding increases blast radius and privilege escalation risk.",
    OWNER_MEMBER:
      "roles/owner grants broad admin access and should be minimized.",
    DISK_NO_CMEK:
      "Disk is not using a customer-managed encryption key (CMEK).",
    SA_KEY_STALE_ACTIVE:
      "Old active user-managed service account key increases theft/persistence risk.",
  };
  return map[rule] || "Review finding for risk and remediation context.";
}

function evidenceText(f) {
  const d = String(f.detail || "");
  if (d.length <= 140) return d;
  return d.slice(0, 140) + "…";
}

function setTable(findings) {
  const tbody = document.querySelector("#tbl tbody");
  tbody.innerHTML = "";

  const sorted = [...findings].sort((a, b) => {
    const rk = riskKey(a.risk_level) - riskKey(b.risk_level);
    if (rk !== 0) return rk;
    const ca = String(a.category || "").localeCompare(String(b.category || ""));
    if (ca !== 0) return ca;
    return String(a.rule || "").localeCompare(String(b.rule || ""));
  });

  sorted.forEach((f) => {
    const tr = document.createElement("tr");
    const riskClass = `risk-${(f.risk_level || "").split("+")[0]}`;

    const proj = String(f.project_id || "");
    const rtype = String(f.resource_type || "");
    const rname = String(f.resource_name || "");
    const resLabel = (rtype ? (rtype + ":") : "") + rname;

    // Only link if we can actually focus an attack path node.
    // Toxic VM findings use canonical vm:proj/name.
    // Everything else must resolve to a vm:* node present in edges.
    const focusKey =
      (f.category === "Toxic" && f.rule === "TOXIC_COMBO")
        ? ("vm:" + proj + "/" + rname)
        : findVmFocusKey(proj, rname);

    const canLink = !!focusKey;

    const resourceHtml = canLink
      ? `<a href="#" class="resLink"
            data-proj="${escapeHtml(proj)}"
            data-rtype="${escapeHtml(rtype)}"
            data-res="${escapeHtml(rname)}"
            data-cat="${escapeHtml(f.category || "")}"
            data-rule="${escapeHtml(f.rule || "")}"
         >${escapeHtml(resLabel)}</a>`
      : `<span class="resText">${escapeHtml(resLabel)}</span>`;

    tr.innerHTML = `
      <td>${escapeHtml(f.project_id || "")}</td>
      <td>${escapeHtml(f.category || "")}</td>
      <td title="${escapeHtml(f.why_finding || "")}">${escapeHtml(issueText(f))}</td>
      <td>${resourceHtml}</td>
      <td>${escapeHtml(f.status || "")}</td>
      <td class="${riskClass}">${escapeHtml(f.risk_level || "")}</td>
      <td title="${escapeHtml(String(f.detail || ""))}">${escapeHtml(evidenceText(f))}</td>
    `;
    tbody.appendChild(tr);
  });
}


function renderFindings(data) {
  lastData = data || { findings: [], edges: [] };
  const filtered = tabFilter(lastData.findings || []);
  setCounts(filtered);
  setTable(filtered);
}

// -----------------------------
// Cache flags
// -----------------------------
function getCacheFlags() {
  const mode =
    document.querySelector('input[name="cacheMode"]:checked')?.value || "use";
  if (mode === "overwrite") return { use_cache: true, overwrite_cache: true };
  if (mode === "off") return { use_cache: false, overwrite_cache: false };
  return { use_cache: true, overwrite_cache: false };
}

// -----------------------------
// Jobs: cancel + polling + resume
// -----------------------------
async function cancelRun() {
  if (!currentJob) return;
  try {
    await fetch(`/api/cancel?job_id=${encodeURIComponent(currentJob)}`, {
      method: "POST",
    });
  } catch (_) {}
}

async function fetchPartialResults() {
  if (!currentJob) return null;
  const rr = await fetch(`/api/job_results?job_id=${encodeURIComponent(currentJob)}`);
  if (!rr.ok) return null;
  return await rr.json();
}

const LS_JOB = "gcp_auditor_active_job_v1";

function saveActiveJob(jobId) {
  try { localStorage.setItem(LS_JOB, jobId); } catch (_) {}
}
function loadActiveJob() {
  try { return localStorage.getItem(LS_JOB) || ""; } catch (_) { return ""; }
}
function clearActiveJob() {
  try { localStorage.removeItem(LS_JOB); } catch (_) {}
}

async function resumeIfRunning() {
  const jobId = loadActiveJob();
  if (!jobId) return;

  currentJob = jobId;
  showProgressBox(true);
  setLoading(true, "Running (resumed)");

  const pr = await fetch(`/api/progress?job_id=${encodeURIComponent(currentJob)}`);
  if (!pr.ok) {
    setLoading(false);

  await loadSnapshotOnBoot();
    clearActiveJob();
    return;
  }

  const pj = await pr.json();
  setProgress(pj.last || "", pj.lines_tail || []);

  const partial = await fetchPartialResults();
  if (partial && partial.result) renderAll(partial.result);

  if (pj.done) {
    setLoading(false);

  await loadSnapshotOnBoot();
    clearActiveJob();
    return;
  }

  if (progressTimer) clearInterval(progressTimer);

  let tick = 0;
  progressTimer = setInterval(async () => {
    tick++;

    const pr2 = await fetch(`/api/progress?job_id=${encodeURIComponent(currentJob)}`);
    if (!pr2.ok) {
      clearInterval(progressTimer);
      progressTimer = null;
      setLoading(false);

  await loadSnapshotOnBoot();
      clearActiveJob();
      showError("Active run state was lost (server restarted or job expired).");
      return;
    }

    const pj2 = await pr2.json();
    setProgress(pj2.last || "", pj2.lines_tail || []);

    if (!pj2.done && tick % 2 === 0) {
      const partial2 = await fetchPartialResults();
      if (partial2 && partial2.result) renderAll(partial2.result);
    }

    if (pj2.done) {
      clearInterval(progressTimer);
      progressTimer = null;
      setLoading(false);

  await loadSnapshotOnBoot();

      const final = await fetchPartialResults();
      if (final && final.result) renderAll(final.result);

      if (pj2.error === "canceled") showError("Canceled.");
      else if (pj2.error) showError(pj2.error);
      else showError("");

      clearActiveJob();
    }
  }, 650);
}

async function run() {
  showError("");
  showProgressBox(true);
  setProgress("Starting…", []);
  setLoading(true, "Running");
  if (document.getElementById("resetResults")?.checked) {
    renderAll({ findings: [], edges: [], inventory: [] });
  } else {
    renderAll(lastData);
  }

  try {
    const cacheFlags = getCacheFlags();

    const body = {
      reset_results: document.getElementById("resetResults")?.checked || false,
      module_ids: selectedModuleIDs(),
      // Scope values set by pickers into hidden inputs
      project_ids: $("projects").value,
      folder_id: $("folder").value,
      org_id: $("org").value,
      include_slow: $("slow").checked,
      include_inherited: $("inherited").checked,
      timeout_seconds: parseInt($("timeout").value || "60", 10),
      retries: parseInt($("retries").value || "2", 10),
      stale_key_days: 90,
      max_projects: 0,
      replace_results: document.getElementById("replaceResults")?.checked ?? false,
      cache_ttl_minutes: parseInt($("cacheTTL").value || "60", 10),
      ...cacheFlags,
    };

    const startRes = await fetch("/api/start", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body),
    });

    if (!startRes.ok) {
      const text = await startRes.text();
      throw new Error(`Start failed: HTTP ${startRes.status}\n${text}`);
    }

    const started = await startRes.json();
    currentJob = started.job_id;
    saveActiveJob(currentJob);

    if (progressTimer) clearInterval(progressTimer);

    let tick = 0;
    progressTimer = setInterval(async () => {
      tick++;

      const pr = await fetch(`/api/progress?job_id=${encodeURIComponent(currentJob)}`);
      if (!pr.ok) return;

      const pj = await pr.json();
      setProgress(pj.last || "", pj.lines_tail || []);

      if (!pj.done && tick % 2 === 0) {
        const partial = await fetchPartialResults();
        if (partial && partial.result) renderAll(partial.result);
      }

      if (pj.done) {
        clearInterval(progressTimer);
        progressTimer = null;

        const canceled = pj.error === "canceled";
        setLoading(false);

  await loadSnapshotOnBoot();

        const final = await fetchPartialResults();
        if (final && final.result) renderAll(final.result);

        if (canceled) {
          showError("Canceled.");
          clearActiveJob();
          return;
        }
        if (pj.error) {
          showError(pj.error);
          clearActiveJob();
          return;
        }

        clearActiveJob();
      }
    }, 650);
  } catch (e) {
    if (progressTimer) {
      clearInterval(progressTimer);
      progressTimer = null;
    }
    setLoading(false);

  await loadSnapshotOnBoot();
    showError(String(e && e.message ? e.message : e));
  }
}

// -----------------------------
// Attack focus dropdown
// -----------------------------
function ensureAttackFocusOptions() {
  const focusEl = $("attackFocus");
  if (!focusEl) return;

  const tox = (lastData.findings || []).filter(
    (f) => f.category === "Toxic" && f.rule === "TOXIC_COMBO"
  );
  const existing = new Set([...focusEl.options].map((o) => o.value));

  if (tox.length === 0) {
    if (focusEl.options.length === 0) {
      const opt = document.createElement("option");
      opt.value = "";
      opt.textContent = "No toxic findings yet";
      focusEl.appendChild(opt);
    }
    return;
  }

  tox.forEach((f) => {
    const vmName = f.resource_name || "unknown";
    const proj = f.project_id || "";
    const key = `vm:${proj}/${vmName}`;
    if (existing.has(key)) return;

    const opt = document.createElement("option");
    opt.value = key;
    opt.textContent = `${proj} :: ${vmName}`;
    focusEl.appendChild(opt);
  });

  if (!focusEl.value) focusEl.value = focusEl.options[0].value;
}

// Safe fallback (real renderer overridden below)
function renderAttack(data) {
  lastData = data || { findings: [], edges: [] };
}

function renderAll(data) {
  renderFindings(data);
  if (activeTop === "attack") renderAttack(data);
  if (activeTop === "inventory") renderInventory(data);
}

// -----------------------------
// Attack Paths renderer (v2)
// - pointer events
// - SVG viewBox coordinate conversion
// - handlers attached to canvas, not replaced SVG
// -----------------------------
(function () {
  let rafPending = false;
  let drag = null; // { node, startX, startY, origX, origY, focus }
  let boundOnce = false;

  function attackPosKeyV2(focus) {
    return `gcp_auditor_attack_pos_v2:${focus}`;
  }

  function loadAttackPosV2(focus) {
    try {
      const raw = localStorage.getItem(attackPosKeyV2(focus));
      if (!raw) return new Map();
      const obj = JSON.parse(raw);
      const m = new Map();
      for (const k of Object.keys(obj || {})) m.set(k, obj[k]);
      return m;
    } catch (_) {
      return new Map();
    }
  }

  function saveAttackPosV2(focus, posMap) {
    try {
      const obj = {};
      for (const [k, v] of posMap.entries()) obj[k] = v;
      localStorage.setItem(attackPosKeyV2(focus), JSON.stringify(obj));
    } catch (_) {}
  }

  function shortLabel(n) {
    if (n.startsWith("vm:")) return n.replace(/^vm:/, "");
    if (n.startsWith("sa:")) return n.replace(/^sa:/, "");
    if (n.startsWith("priv:")) return "Privileges";
    if (n.startsWith("cap:")) return n.replace(/^cap:/, "");
    return n;
  }

  function measureTextPx() {
    let c = document.getElementById("__measureCanvas");
    if (!c) {
      c = document.createElement("canvas");
      c.id = "__measureCanvas";
      c.width = 10;
      c.height = 10;
      c.style.display = "none";
      document.body.appendChild(c);
    }
    const ctx = c.getContext("2d");
    ctx.font = "12px system-ui, -apple-system, Segoe UI, Roboto, Arial";
    return (txt) => Math.ceil(ctx.measureText(txt).width);
  }

  function currentSvgEl() {
    return document.getElementById("attackSvg");
  }

  function pointerToSvg(ev, svgEl) {
    const pt = svgEl.createSVGPoint();
    pt.x = ev.clientX;
    pt.y = ev.clientY;
    const ctm = svgEl.getScreenCTM();
    if (!ctm) return null;
    return pt.matrixTransform(ctm.inverse());
  }

  function renderAttackV2(data) {
    lastData = data || { findings: [], edges: [] };

    ensureAttackFocusOptions();

    const focusEl = $("attackFocus");
    const focus = focusEl ? focusEl.value : "";

    const narrativeEl = $("attackNarrativeBody");
    const canvas = $("attackCanvas");

    if (!focus) {
      if (canvas) canvas.innerHTML = "";
      if (narrativeEl) narrativeEl.textContent = "No toxic findings to visualize yet.";
      return;
    }

    const collapseRoles = $("collapseRoles")?.checked ?? true;
    const filterMode = $("attackFilter")?.value ?? "only_caps";

    const edgesAll = (lastData.edges || [])
      .map((e) => ({
        from: String(e.from || ""),
        to: String(e.to || ""),
        label: String(e.label || ""),
      }))
      .filter((e) => e.from && e.to);

    // Reachable from focus
    const fwd = new Map();
    for (const e of edgesAll) {
      if (!fwd.has(e.from)) fwd.set(e.from, []);
      fwd.get(e.from).push(e);
    }

    const seen = new Set([focus]);
    const q = [focus];
    const keptEdges = [];
    while (q.length) {
      const cur = q.shift();
      const outs = fwd.get(cur) || [];
      for (const e of outs) {
        keptEdges.push(e);
        if (!seen.has(e.to)) {
          seen.add(e.to);
          q.push(e.to);
        }
      }
    }

    let keepNodes = new Set([...seen]);

    // Filter: only nodes that can reach cap:*
    if (filterMode === "only_caps") {
      const caps = [...keepNodes].filter((n) => n.startsWith("cap:"));
      const rev = new Map();
      keptEdges.forEach((e) => {
        if (!rev.has(e.to)) rev.set(e.to, []);
        rev.get(e.to).push(e.from);
      });

      const reach = new Set(caps);
      const stack = [...caps];
      while (stack.length) {
        const cur = stack.pop();
        const preds = rev.get(cur) || [];
        for (const p of preds) {
          if (!reach.has(p)) {
            reach.add(p);
            stack.push(p);
          }
        }
      }
      keepNodes = reach;
    }

    let finalEdges = keptEdges.filter((e) => keepNodes.has(e.from) && keepNodes.has(e.to));

    // Collapse roles into priv box
    const privNode = "priv:Privileges";
    let roleNames = [];

    if (collapseRoles) {
      const roleNodes = new Set([...keepNodes].filter((n) => n.startsWith("role:")));
      roleNames = [...roleNodes].map((r) => r.replace(/^role:/, "")).sort();

      const newEdges = [];
      const privFrom = new Set();
      const privTo = new Set();

      for (const e of finalEdges) {
        const fromIsRole = roleNodes.has(e.from);
        const toIsRole = roleNodes.has(e.to);

        if (toIsRole && e.from.startsWith("sa:")) { privFrom.add(e.from); continue; }
        if (fromIsRole && e.to.startsWith("cap:")) { privTo.add(e.to); continue; }
        if (fromIsRole || toIsRole) continue;

        newEdges.push(e);
      }

      if (roleNodes.size > 0) {
        keepNodes.add(privNode);
        for (const sa of privFrom) newEdges.push({ from: sa, to: privNode, label: "has privileges" });
        for (const cap of privTo) newEdges.push({ from: privNode, to: cap, label: "enables" });
      }

      finalEdges = newEdges;
      for (const r of roleNodes) keepNodes.delete(r);
    }

    const nodes = [...keepNodes].filter((n) => typeof n === "string");

    // Narrative
    const vmLabel = focus.replace(/^vm:/, "");
    const saNodes = nodes.filter((n) => n.startsWith("sa:")).map((n) => n.replace(/^sa:/, ""));
    const caps = nodes.filter((n) => n.startsWith("cap:")).map((n) => n.replace(/^cap:/, "")).sort();

    let text = `Focus VM: ${vmLabel}\n\n`;
    if (saNodes.length) {
      text += "1) This VM runs as:\n";
      saNodes.slice(0, 6).forEach((sa) => (text += `   - ${sa}\n`));
      if (saNodes.length > 6) text += `   - (and ${saNodes.length - 6} more)\n`;
      text += "\n";
    } else {
      text += "1) No service-account linkage edges were found for this VM.\n\n";
    }

    if (collapseRoles && roleNames.length) {
      text += "2) Privileges driving this toxic condition:\n";
      roleNames.slice(0, 12).forEach((r) => (text += `   - ${r}\n`));
      if (roleNames.length > 12) text += `   - (and ${roleNames.length - 12} more)\n`;
      text += "\n";
    }

    if (caps.length) {
      text += "3) Capabilities (what this can enable next):\n";
      caps.forEach((c) => (text += `   - ${c}\n`));
    } else {
      text += "3) No capability nodes were emitted yet.\n";
    }

    if (narrativeEl) narrativeEl.textContent = text;

    // Dynamic sizing
    const measure = measureTextPx();
    const paddingX = 18;
    const boxH = 40;
    const minW = 180;
    const maxW = 560;

    const nodeGeom = new Map();
    for (const n of nodes) {
      const label = shortLabel(n);
      const w = Math.max(minW, Math.min(maxW, measure(label) + paddingX * 2));
      nodeGeom.set(n, { w, h: boxH });
    }

    // Positions per focus
    const saved = loadAttackPosV2(focus);

    // Default layout for missing positions
    const columns = ["vm", "sa", "priv", "cap", "other"];
    const byCol = { vm: [], sa: [], priv: [], cap: [], other: [] };

    for (const n of nodes) {
      const pfx = n.includes(":") ? n.split(":")[0] : "other";
      const col = columns.includes(pfx) ? pfx : "other";
      byCol[col].push(n);
    }

    columns.forEach((c) => byCol[c].sort());
    byCol.vm = byCol.vm.filter((n) => n !== focus);
    byCol.vm.unshift(focus);

    const colX = { vm: 60, sa: 420, priv: 780, cap: 1140, other: 1500 };
    const rowH = 64;

    columns.forEach((c) => {
      byCol[c].forEach((n, i) => {
        if (!saved.has(n)) saved.set(n, { x: colX[c], y: 60 + i * rowH });
      });
    });

    // Bounds
    let maxX = 0;
    let maxY = 0;
    for (const n of nodes) {
      const p = saved.get(n);
      const g = nodeGeom.get(n);
      maxX = Math.max(maxX, p.x + g.w + 80);
      maxY = Math.max(maxY, p.y + g.h + 80);
    }

    const width = Math.max(1200, maxX);
    const height = Math.max(520, maxY);

    function buildSvg() {
      let svg = `<svg id="attackSvg" viewBox="0 0 ${width} ${height}" xmlns="http://www.w3.org/2000/svg">`;

      for (const e of finalEdges) {
        const a = saved.get(e.from);
        const b = saved.get(e.to);
        const ga = nodeGeom.get(e.from);
        const gb = nodeGeom.get(e.to);
        if (!a || !b || !ga || !gb) continue;

        const x1 = a.x + ga.w;
        const y1 = a.y + ga.h / 2;
        const x2 = b.x;
        const y2 = b.y + gb.h / 2;
        const mx = (x1 + x2) / 2;

        svg += `<path class="edgeLine" d="M ${x1} ${y1} C ${mx} ${y1}, ${mx} ${y2}, ${x2} ${y2}" fill="none" />`;

        const label = escapeHtml(String(e.label || ""));
        if (label) {
          svg += `<text class="edgeLabel" x="${mx - 18}" y="${(y1 + y2) / 2 - 8}">${label}</text>`;
        }
      }

      for (const n of nodes) {
        const p = saved.get(n);
        const g = nodeGeom.get(n);
        const label = escapeHtml(shortLabel(n));
        svg += `<g class="node" data-node="${escapeHtml(n)}">`;
        svg += `<rect class="nodeBox" x="${p.x}" y="${p.y}" width="${g.w}" height="${g.h}" rx="10" ry="10" />`;
        svg += `<text class="nodeText" x="${p.x + 10}" y="${p.y + 25}">${label}</text>`;
        svg += `</g>`;
      }

      svg += `</svg>`;
      return svg;
    }

    function scheduleRedraw() {
      if (rafPending) return;
      rafPending = true;
      requestAnimationFrame(() => {
        rafPending = false;
        if (!canvas) return;
        canvas.innerHTML = buildSvg();
      });
    }

    // Initial draw
    if (canvas) canvas.innerHTML = buildSvg();

    // Bind pointer handlers ONCE to the canvas (SVG is replaced each redraw)
    if (canvas && !boundOnce) {
      boundOnce = true;

      canvas.onpointerdown = (ev) => {
        const svgEl = currentSvgEl();
        if (!svgEl) return;

        const gEl = ev.target.closest(".node");
        if (!gEl) return;

        const node = gEl.getAttribute("data-node");
        const p = saved.get(node);
        if (!p) return;

        const sp = pointerToSvg(ev, svgEl);
        if (!sp) return;

        drag = { node, startX: sp.x, startY: sp.y, origX: p.x, origY: p.y, focus };
        canvas.setPointerCapture?.(ev.pointerId);
        ev.preventDefault();
      };

      canvas.onpointermove = (ev) => {
        if (!drag) return;

        // focus changed since drag start
        if (drag.focus !== focus) return;

        const svgEl = currentSvgEl();
        if (!svgEl) return;

        const sp = pointerToSvg(ev, svgEl);
        if (!sp) return;

        const dx = sp.x - drag.startX;
        const dy = sp.y - drag.startY;

        const p = saved.get(drag.node);
        if (!p) return;

        p.x = Math.max(20, drag.origX + dx);
        p.y = Math.max(20, drag.origY + dy);

        saved.set(drag.node, p);
        scheduleRedraw();
      };

      canvas.onpointerup = (ev) => {
        if (!drag) return;
        if (drag.focus === focus) saveAttackPosV2(focus, saved);
        drag = null;
        canvas.releasePointerCapture?.(ev.pointerId);
      };

      canvas.onpointercancel = (ev) => {
        drag = null;
        canvas.releasePointerCapture?.(ev.pointerId);
      };
    } else if (canvas) {
      // handlers already bound, but need to ensure we save positions for this focus
      // nothing to do here: saveAttackPosV2 writes per-focus key
    }
  }

  // Replace global renderAttack
  window.renderAttack = renderAttackV2;
})();

// -----------------------------
// Scope discovery + pickers
// Requires HTML that includes:
// - hidden inputs: #projects, #folder, #org
// - project picker: #projectList, #projectSearch, #projSelectAll, #projSelectNone, #projHideSys
// - folder/org selects: #folderSelect, #orgSelect
// - scope mode radios: input[name="scopeMode"] values: projects|folder|org
// - wrappers: #scope_projects, #scope_folder, #scope_org
// -----------------------------
async function loadDiscovery() {
  const res = await fetch("/api/discovery");
  if (!res.ok) return;
  const d = await res.json();
  discoveryCache.projects = d.projects || [];
  discoveryCache.folders = d.folders || [];
  discoveryCache.orgs = d.orgs || [];
}

function setScopeMode(mode) {
  $("scope_projects")?.classList.toggle("hidden", mode !== "projects");
  $("scope_folder")?.classList.toggle("hidden", mode !== "folder");
  $("scope_org")?.classList.toggle("hidden", mode !== "org");

  if (mode === "projects") {
    $("folder").value = "";
    $("org").value = "";
  }
  if (mode === "folder") {
    $("projects").value = "";
    $("org").value = "";
  }
  if (mode === "org") {
    $("projects").value = "";
    $("folder").value = "";
  }
}

function wireScopeMode() {
  document.querySelectorAll('input[name="scopeMode"]').forEach((r) => {
    r.addEventListener("change", () => setScopeMode(r.value));
  });
}

function renderProjectPicker() {
  const list = $("projectList");
  const search = $("projectSearch");
  const hidden = $("projects");
  if (!list || !search || !hidden) return;

  const selected = new Set(
    (hidden.value || "")
      .split(",")
      .map((s) => s.trim())
      .filter(Boolean)
  );

  // Default: if nothing selected yet, preselect non sys-* projects
  if (selected.size === 0 && (discoveryCache.projects || []).length > 0) {
    (discoveryCache.projects || []).forEach((p) => {
      if (!p.startsWith("sys-")) selected.add(p);
    });
    hidden.value = [...selected].sort().join(",");
  }

  function commitSelected() {
    hidden.value = [...selected].sort().join(",");
  }

  let hideSys = true; // default on

  function draw() {
    const q = (search.value || "").toLowerCase().trim();

    const items = (discoveryCache.projects || [])
      .filter((p) => !hideSys || !p.startsWith("sys-"))
      .filter((p) => !q || p.toLowerCase().includes(q));

    list.innerHTML = "";

    items.forEach((p) => {
      const row = document.createElement("div");
      row.className = "pickerItem";
      const safeId = `proj_${p.replaceAll(/[^a-zA-Z0-9_-]/g, "_")}`;

      row.innerHTML = `
        <input type="checkbox" id="${safeId}" ${selected.has(p) ? "checked" : ""} />
        <label for="${safeId}" title="${escapeHtml(p)}">${escapeHtml(p)}</label>
      `;

      const cb = row.querySelector("input");
      cb.addEventListener("change", () => {
        if (cb.checked) selected.add(p);
        else selected.delete(p);
        commitSelected();
      });

      list.appendChild(row);
    });
  }

  search.addEventListener("input", draw);

  $("projSelectAll")?.addEventListener("click", () => {
    (discoveryCache.projects || []).forEach((p) => {
      if (hideSys && p.startsWith("sys-")) return;
      selected.add(p);
    });
    commitSelected();
    draw();
  });

  $("projSelectNone")?.addEventListener("click", () => {
    selected.clear();
    commitSelected();
    draw();
  });

  const hideBtn = $("projHideSys");
  if (hideBtn) {
    const syncLabel = () => (hideBtn.textContent = hideSys ? "Show sys-*" : "Hide sys-*");
    syncLabel();

    hideBtn.addEventListener("click", () => {
      hideSys = !hideSys;
      syncLabel();
      draw();
    });
  }

  draw();

  // Prevent outer page from scrolling when wheel is over the list
  list.addEventListener(
    "wheel",
    (ev) => {
      const atTop = list.scrollTop === 0;
      const atBottom = list.scrollTop + list.clientHeight >= list.scrollHeight - 1;
      if ((ev.deltaY < 0 && atTop) || (ev.deltaY > 0 && atBottom)) {
        ev.preventDefault();
      }
    },
    { passive: false }
  );
}

function renderFolderOrgSelects() {
  const folderSel = $("folderSelect");
  const orgSel = $("orgSelect");

  if (folderSel) {
    folderSel.innerHTML = `<option value="">(none)</option>`;
    (discoveryCache.folders || []).forEach((f) => {
      const opt = document.createElement("option");
      opt.value = f.startsWith("folders/") ? f.replace("folders/", "") : f;
      opt.textContent = f;
      folderSel.appendChild(opt);
    });
    folderSel.addEventListener("change", () => {
      $("folder").value = folderSel.value;
    });
  }

  if (orgSel) {
    orgSel.innerHTML = `<option value="">(none)</option>`;
    (discoveryCache.orgs || []).forEach((o) => {
      const opt = document.createElement("option");
      opt.value = o.startsWith("organizations/")
        ? o.replace("organizations/", "")
        : o;
      opt.textContent = o;
      orgSel.appendChild(opt);
    });
    orgSel.addEventListener("change", () => {
      $("org").value = orgSel.value;
    });
  }
}

async function initScopePickers() {
  await loadDiscovery();
  renderProjectPicker();
  renderFolderOrgSelects();
  wireScopeMode();
  setScopeMode("projects"); // default
}

// -----------------------------
// Wiring
// -----------------------------
function wireTabs() {
  document.querySelectorAll(".tab").forEach((b) => {
    b.addEventListener("click", () => applyFindingsTab(b.dataset.tab));
  });

  document.querySelectorAll(".tabTop").forEach((b) => {
    b.addEventListener("click", () => setTopView(b.dataset.top));
  });

  $("attackFilter")?.addEventListener("change", () => renderAttack(lastData));
  $("attackFocus")?.addEventListener("change", () => renderAttack(lastData));
  $("collapseRoles")?.addEventListener("change", () => renderAttack(lastData));
}

window.addEventListener("DOMContentLoaded", async () => {
  $("run").addEventListener("click", run);
  $("cancel").addEventListener("click", cancelRun);

  wireTabs();
  wireInventoryTabs();
  await loadModules();
  await loadStateOnBoot();
  applyFindingsTab("all");
  setTopView("findings");
  setLoading(false);

  await loadSnapshotOnBoot();

  // scope pickers
  setTimeout(() => { initScopePickers(); }, 0);

  // resume active job if page refreshed
  wireInventoryTabs();

  // Load whatever the server already has (including previous runs/cache-load)
  await refreshInventoryFromServer();

  await resumeIfRunning();
});


/* ----------------------
   Inventory tab
-----------------------*/
function invFilter(items) {
  if (activeInv === "all") return items || [];
  return (items || []).filter(i => String(i.category || "") === activeInv);
}

function setInvTable(items) {
  const tbody = document.querySelector("#invTbl tbody");
  if (!tbody) return;
  tbody.innerHTML = "";

  const sorted = [...(items || [])].sort((a,b) => {
    const pa = String(a.project_id || "").localeCompare(String(b.project_id || ""));
    if (pa !== 0) return pa;
    const ca = String(a.category || "").localeCompare(String(b.category || ""));
    if (ca !== 0) return ca;
    const ka = String(a.kind || "").localeCompare(String(b.kind || ""));
    if (ka !== 0) return ka;
    return String(a.name || "").localeCompare(String(b.name || ""));
  });

  sorted.forEach(i => {
    const tr = document.createElement("tr");
    const fields = i.fields ? JSON.stringify(i.fields) : (i.raw ? String(i.raw) : "");
    const fieldsShort = fields.length > 180 ? fields.slice(0,180) + "…" : fields;

    tr.innerHTML = `
      <td>${escapeHtml(i.project_id || "")}</td>
      <td>${escapeHtml(i.category || "")}</td>
      <td>${escapeHtml(i.kind || "")}</td>
      <td title="${escapeHtml(i.name || "")}">${escapeHtml(i.name || "")}</td>
      <td>${escapeHtml(i.location || "")}</td>
      <td title="${escapeHtml(fields)}">${escapeHtml(fieldsShort)}</td>
    `;
    tbody.appendChild(tr);
  });
}

function renderInventory(data) {
  lastData = data || { findings: [], edges: [], inventory: [] };
  const inv = invFilter(lastData.inventory || []);
  setInvTable(inv);
}



function wireInventoryTabs() {
  document.querySelectorAll(".tabInv").forEach(b => {
    b.addEventListener("click", () => {
      activeInv = b.dataset.inv || "all";
      document.querySelectorAll(".tabInv").forEach(x => x.classList.toggle("active", x.dataset.inv === activeInv));
      renderInventory(lastData);
    });
  });
}



async function loadSnapshotOnBoot() {
  try {
    const res = await fetch("/api/snapshot");
    if (!res.ok) return;
    const data = await res.json();
    if (data && data.result) {
      lastData = {
        findings: (data.result.findings || []),
        edges: (data.result.edges || []),
        inventory: (data.result.inventory || []),
      };
      renderAll(lastData);
    }
  } catch (_) {}
}



/* __INVENTORY_RENDERING_V1__ */

function invKindFilter(items) {
  if (activeInvKind === "all") return items;
  return (items || []).filter(it => String(it.kind || "") === activeInvKind);
}

function invSearchFilter(items) {
  const q = (document.getElementById("invSearch")?.value || "").toLowerCase().trim();
  if (!q) return items;
  return (items || []).filter(it => {
    const hay = [
      it.kind, it.project_id, it.resource_type, it.resource_name, it.location, it.plain_english
    ].map(x => String(x || "").toLowerCase()).join(" ");
    return hay.includes(q);
  });
}

function setInvTable(items) {
  const tbody = document.querySelector("#invTbl tbody");
  if (!tbody) return;
  tbody.innerHTML = "";

  const modal = document.getElementById("invModal");
  const pre = document.getElementById("invJson");

  function openModal(txt) {
    if (!modal || !pre) return;
    pre.textContent = txt || "";
    modal.classList.remove("hidden");
  }

  (items || []).forEach(it => {
    const tr = document.createElement("tr");
    const res = `${String(it.resource_type||"")}:${String(it.resource_name||"")}`;
    const fetched = it.fetched_at ? String(it.fetched_at).replace("T"," ").replace("Z","") : "";
    const summary = String(it.plain_english || "").slice(0, 120);

    tr.innerHTML = `
      <td>${escapeHtml(it.kind || "")}</td>
      <td>${escapeHtml(it.project_id || "")}</td>
      <td>${escapeHtml(res)}</td>
      <td>${escapeHtml(it.location || "")}</td>
      <td title="${escapeHtml(it.plain_english || "")}">${escapeHtml(summary)}</td>
      <td>${escapeHtml(fetched)}</td>
      <td><button class="btnSecondary invViewBtn">View</button></td>
    `;

    tr.querySelector(".invViewBtn")?.addEventListener("click", () => {
      openModal(String(it.raw_json || ""));
    });

    tbody.appendChild(tr);
  });

  document.getElementById("invClose")?.addEventListener("click", () => {
    modal?.classList.add("hidden");
  });

  modal?.addEventListener("click", (ev) => {
    if (ev.target === modal) modal.classList.add("hidden");
  });
}

function renderInventory(bundle) {
  const inv = (bundle && bundle.inventory) ? bundle.inventory : [];
  let items = invKindFilter(inv);
  items = invSearchFilter(items);
  setInvTable(items);
}

async function refreshInventoryFromServer() {
  try {
    const res = await fetch("/api/bundle");
    if (!res.ok) return;
    const d = await res.json();
    if (d && d.result) {
      lastData = d.result;
      renderAll(lastData);
      renderInventory(lastData);
    }
  } catch (_) {}
}

function wireInventoryTabs() {
  document.querySelectorAll(".tabInv").forEach(b => {
    b.addEventListener("click", () => {
      activeInvKind = b.dataset.kind || "all";
      document.querySelectorAll(".tabInv").forEach(x => x.classList.toggle("active", x === b));
      renderInventory(lastData);
    });
  });

  document.getElementById("invSearch")?.addEventListener("input", () => renderInventory(lastData));
  document.getElementById("invRefresh")?.addEventListener("click", refreshInventoryFromServer);
}

/* =========================================================
   Modules UI override (stable order + unchecked by default
   + Select all/none). Safe append; no regex patching.
========================================================= */

(function () {
  const LS_MODSEL = "gcp_auditor_module_selection_v1";

  function loadModuleSelection() {
    try {
      const raw = localStorage.getItem(LS_MODSEL);
      if (!raw) return {};
      const obj = JSON.parse(raw);
      if (!obj || typeof obj !== "object") return {};
      return obj;
    } catch (_) {
      return {};
    }
  }

  function saveModuleSelection(sel) {
    try { localStorage.setItem(LS_MODSEL, JSON.stringify(sel || {})); } catch (_) {}
  }

  function escapeHtmlLocal(s) {
    return String(s)
      .replaceAll("&", "&amp;")
      .replaceAll("<", "&lt;")
      .replaceAll(">", "&gt;")
      .replaceAll('"', "&quot;");
  }

  function moduleGroupKey(m) {
    const id = String(m.id || "");
    const name = String(m.name || "");
    const s = (id + " " + name).toLowerCase();

    if (s.includes("iam") || s.includes("owner") || s.includes("service account") || s.includes("binding") || id.includes("iam") || id.includes("owners") || id.includes("sa")) return "IAM";
    if (s.includes("network") || s.includes("firewall") || id.includes("network")) return "Network";
    if (s.includes("storage") || s.includes("bucket") || id.includes("storage")) return "Storage";
    if (s.includes("sql") || id.includes("sql")) return "SQL";
    if (s.includes("disk") || s.includes("cmek") || s.includes("encryption") || id.includes("disks")) return "Encryption";
    if (s.includes("toxic") || id.includes("toxic")) return "Toxic";
    return "Other";
  }

  function cmpModules(a, b) {
    const groupOrder = { IAM: 0, Network: 1, Storage: 2, SQL: 3, Encryption: 4, Toxic: 5, Other: 9 };
    const ga = moduleGroupKey(a);
    const gb = moduleGroupKey(b);
    const oa = groupOrder[ga] ?? 9;
    const ob = groupOrder[gb] ?? 9;
    if (oa !== ob) return oa - ob;

    const na = String(a.name || "").toLowerCase();
    const nb = String(b.name || "").toLowerCase();
    if (na !== nb) return na < nb ? -1 : 1;

    const ia = String(a.id || "").toLowerCase();
    const ib = String(b.id || "").toLowerCase();
    if (ia !== ib) return ia < ib ? -1 : 1;

    return 0;
  }

  // Replace loadModules with a deterministic renderer
  async function loadModulesStable() {
    const res = await fetch("/api/modules");
    const mods = await res.json();
    mods.sort(cmpModules);

    const root = document.getElementById("modules");
    if (!root) return;

    // Remove any prior injected controls (avoid duplicates on hot reload)
    const existingControls = document.getElementById("modulesControls");
    if (existingControls) existingControls.remove();

    // Controls row
    const controls = document.createElement("div");
    controls.id = "modulesControls";
    controls.className = "modulesControls";
    controls.innerHTML = `
      <div class="modulesControlsLeft">
        <button id="modSelectAll" type="button" class="btnSecondary">Select all</button>
        <button id="modSelectNone" type="button" class="btnSecondary">Select none</button>
        <label class="check modRemember">
          <input id="modRemember" type="checkbox" checked />
          Remember selections
        </label>
      </div>
    `;

    root.parentElement.insertBefore(controls, root);

    root.innerHTML = "";

    const saved = loadModuleSelection();

    // Default: unchecked unless saved says true
    mods.forEach((m) => {
      const id = `mod_${m.id}`;
      const help = (typeof moduleHelp === "object" && moduleHelp[m.id]) ? moduleHelp[m.id] : "Module description not set yet.";
      const slowTag = m.slow ? "Slow module" : "Fast module";
      const checked = saved[String(m.id)] === true;

      const card = document.createElement("div");
      card.className = "moduleCard";
      card.innerHTML = `
        <div class="moduleLeft">
          <input type="checkbox" id="${escapeHtmlLocal(id)}" ${checked ? "checked" : ""} />
          <div>
            <div class="moduleTitle">${escapeHtmlLocal(m.name)}</div>
            <div class="moduleMeta">${escapeHtmlLocal(slowTag)}</div>
          </div>
        </div>
        <span class="help" data-tip="${escapeHtmlLocal(help)}">?</span>
      `;
      root.appendChild(card);
    });

    function snapshot() {
      const sel = {};
      root.querySelectorAll('input[type="checkbox"]').forEach((c) => {
        sel[c.id.replace("mod_", "")] = !!c.checked;
      });
      return sel;
    }

    function applyAll(v) {
      root.querySelectorAll('input[type="checkbox"]').forEach((c) => (c.checked = v));
      if (document.getElementById("modRemember")?.checked) saveModuleSelection(snapshot());
    }

    document.getElementById("modSelectAll")?.addEventListener("click", () => applyAll(true));
    document.getElementById("modSelectNone")?.addEventListener("click", () => applyAll(false));

    root.addEventListener("change", (ev) => {
      if (!document.getElementById("modRemember")?.checked) return;
      if (ev.target && ev.target.matches('input[type="checkbox"]')) {
        saveModuleSelection(snapshot());
      }
    });

    document.getElementById("modRemember")?.addEventListener("change", (ev) => {
      if (!ev.target.checked) saveModuleSelection({});
      else saveModuleSelection(snapshot());
    });
  }

  // Override selectedModuleIDs to read from the current DOM (works with new UI)
  function selectedModuleIDsStable() {
    const root = document.getElementById("modules");
    if (!root) return [];
    const ids = [];
    root.querySelectorAll('input[type="checkbox"]').forEach((c) => {
      if (c.checked) ids.push(c.id.replace("mod_", ""));
    });
    return ids;
  }

  // Install overrides
  window.loadModules = loadModulesStable;
  window.selectedModuleIDs = selectedModuleIDsStable;

  // If your boot already called loadModules() before this append runs, call again once DOM is ready.
  window.addEventListener("DOMContentLoaded", () => {
    // Don’t fight with your existing boot; just re-render modules deterministically.
    // This is safe because loadModulesStable removes its own controls before reinjecting.
    loadModulesStable().catch(() => {});
  });
})();

/* -------------------------------------------------
   Attack Paths UX patch:
   - Keep toxic finding selection stable (no snap-back)
   - Persist selected focus in localStorage
   - Show which roles make up "Privileges"
   - Tooltip on Privileges node with role list
--------------------------------------------------*/
(function () {
  const LS_ATTACK_FOCUS = "gcp_auditor_attack_focus_v1";

  function saveAttackFocus(v) {
    try { localStorage.setItem(LS_ATTACK_FOCUS, v || ""); } catch (_) {}
  }
  function loadAttackFocus() {
    try { return localStorage.getItem(LS_ATTACK_FOCUS) || ""; } catch (_) { return ""; }
  }

  // Override ensureAttackFocusOptions to NEVER stomp user selection.
  // Only append new options. Only set value if current is empty/invalid.
  window.ensureAttackFocusOptions = function ensureAttackFocusOptions_stable() {
    const focusEl = document.getElementById("attackFocus");
    if (!focusEl) return;

    const tox = (lastData.findings || []).filter(
      (f) => f.category === "Toxic" && f.rule === "TOXIC_COMBO"
    );

    const current = focusEl.value || "";
    const saved = loadAttackFocus();
    const existing = new Set([...focusEl.options].map((o) => o.value));

    // If nothing exists, seed a placeholder
    if (tox.length === 0) {
      if (focusEl.options.length === 0) {
        const opt = document.createElement("option");
        opt.value = "";
        opt.textContent = "No toxic findings yet";
        focusEl.appendChild(opt);
      }
      return;
    }

    // Append new options only
    tox.forEach((f) => {
      const vmName = f.resource_name || "unknown";
      const proj = f.project_id || "";
      const key = `vm:${proj}/${vmName}`;
      if (existing.has(key)) return;

      const opt = document.createElement("option");
      opt.value = key;
      opt.textContent = `${proj} :: ${vmName}`;
      focusEl.appendChild(opt);
      existing.add(key);
    });

    // Decide what the value should be (only if needed)
    const hasCurrent = current && existing.has(current);
    const hasSaved = saved && existing.has(saved);

    if (!hasCurrent) {
      if (hasSaved) focusEl.value = saved;
      else {
        // Pick first non-empty option
        const first = [...focusEl.options].map(o => o.value).find(v => v);
        focusEl.value = first || "";
      }
    }

    // Persist user changes
    if (!focusEl._attackFocusBound) {
      focusEl._attackFocusBound = true;
      focusEl.addEventListener("change", () => {
        saveAttackFocus(focusEl.value || "");
      });
    }
  };

  // Wrap the existing renderAttackV2 (or whatever is currently installed as window.renderAttack)
  // and enhance the Privileges node label + tooltip.
  const prevRender = window.renderAttack;

  window.renderAttack = function renderAttack_privs(data) {
    // Let your current renderer do its thing first
    prevRender(data);

    // Now post-process the SVG to upgrade the Privileges node text + tooltip
    const svg = document.getElementById("attackSvg");
    if (!svg) return;

    // Find the Privileges node group
    const priv = svg.querySelector('.node[data-node="priv:Privileges"]');
    if (!priv) return;

    // Recompute role list from current lastData (same logic: role:* nodes in the reachable graph are the "privileges")
    const focusEl = document.getElementById("attackFocus");
    const focus = focusEl ? (focusEl.value || "") : "";
    if (!focus) return;

    const edgesAll = (lastData.edges || [])
      .map((e) => ({ from: String(e.from || ""), to: String(e.to || ""), label: String(e.label || "") }))
      .filter((e) => e.from && e.to);

    // Build reachable subgraph from focus
    const fwd = new Map();
    for (const e of edgesAll) {
      if (!fwd.has(e.from)) fwd.set(e.from, []);
      fwd.get(e.from).push(e);
    }
    const seen = new Set([focus]);
    const q = [focus];
    while (q.length) {
      const cur = q.shift();
      const outs = fwd.get(cur) || [];
      for (const e of outs) {
        if (!seen.has(e.to)) { seen.add(e.to); q.push(e.to); }
      }
    }

    const roleNames = [...seen]
      .filter(n => String(n).startsWith("role:"))
      .map(n => String(n).replace(/^role:/, ""))
      .sort();

    // Update label: Privileges (N roles)
    const textEl = priv.querySelector("text");
    if (textEl) {
      const label = roleNames.length ? `Privileges (${roleNames.length} roles)` : "Privileges";
      textEl.textContent = label;
    }

    // Tooltip: list roles (or explain missing)
    // Use <title> so hover works without extra UI.
    let title = priv.querySelector("title");
    if (!title) {
      title = document.createElementNS("http://www.w3.org/2000/svg", "title");
      priv.prepend(title);
    }
    if (roleNames.length) {
      // Keep it readable: show up to 50 roles
      const head = roleNames.slice(0, 50);
      const more = roleNames.length > 50 ? `\n(and ${roleNames.length - 50} more)` : "";
      title.textContent = "Roles contributing to Privileges:\n" + head.join("\n") + more;
    } else {
      title.textContent =
        "No role:* nodes were found in the current attack-path data.\n" +
        "To show exact privileges, the toxic module must emit role nodes (sa -> role edges) or embed role names in the finding.";
    }
  };

})();

/* -------------------------------------------------
   Attack Paths: SIMPLE MODE
   - Never collapse roles
   - Always show all reachable nodes (no "only caps" filter)
   - Fix dropdown snap-back by never auto-setting focus if user already picked one
--------------------------------------------------*/
(function () {
  const LS_ATTACK_FOCUS = "gcp_auditor_attack_focus_simple_v1";

  function saveAttackFocus(v) {
    try { localStorage.setItem(LS_ATTACK_FOCUS, v || ""); } catch (_) {}
  }
  function loadAttackFocus() {
    try { return localStorage.getItem(LS_ATTACK_FOCUS) || ""; } catch (_) { return ""; }
  }

  // Hard rule:
  // If the user has ANY non-empty selection, we NEVER override it programmatically.
  window.ensureAttackFocusOptions = function ensureAttackFocusOptions_noSnap() {
    const focusEl = document.getElementById("attackFocus");
    if (!focusEl) return;

    const tox = (lastData.findings || []).filter(
      (f) => f.category === "Toxic" && f.rule === "TOXIC_COMBO"
    );

    // Append options only (never clear)
    const existing = new Set([...focusEl.options].map((o) => o.value));

    if (tox.length === 0) {
      if (focusEl.options.length === 0) {
        const opt = document.createElement("option");
        opt.value = "";
        opt.textContent = "No toxic findings yet";
        focusEl.appendChild(opt);
      }
      return;
    }

    // Remove placeholder if present
    if (existing.has("") && focusEl.options.length === 1) {
      focusEl.innerHTML = "";
      existing.clear();
    }

    for (const f of tox) {
      const vmName = f.resource_name || "unknown";
      const proj = f.project_id || "";
      const key = `vm:${proj}/${vmName}`;
      if (existing.has(key)) continue;

      const opt = document.createElement("option");
      opt.value = key;
      opt.textContent = `${proj} :: ${vmName}`;
      focusEl.appendChild(opt);
      existing.add(key);
    }

    // If user already picked something non-empty, never override it.
    if (focusEl.value && focusEl.value.trim() !== "") return;

    // If empty, try restore last focus
    const saved = loadAttackFocus();
    if (saved && existing.has(saved)) {
      focusEl.value = saved;
      return;
    }

    // Otherwise set first option (only because it's empty right now)
    const first = [...focusEl.options].map(o => o.value).find(v => v);
    focusEl.value = first || "";
  };

  // Persist selection when user changes it
  function bindFocusPersistence() {
    const focusEl = document.getElementById("attackFocus");
    if (!focusEl || focusEl._boundSimpleFocus) return;
    focusEl._boundSimpleFocus = true;
    focusEl.addEventListener("change", () => saveAttackFocus(focusEl.value || ""));
  }

  function escapeHtml(s) {
    return String(s)
      .replaceAll("&","&amp;")
      .replaceAll("<","&lt;")
      .replaceAll(">","&gt;")
      .replaceAll('"',"&quot;");
  }

  function shortLabel(n) {
    if (n.startsWith("vm:")) return n.replace(/^vm:/, "");
    if (n.startsWith("sa:")) return n.replace(/^sa:/, "");
    if (n.startsWith("role:")) return n.replace(/^role:/, "");
    if (n.startsWith("scope:")) return n.replace(/^scope:/, "");
    if (n.startsWith("cap:")) return n.replace(/^cap:/, "");
    return n;
  }

  function measureTextPx() {
    let c = document.getElementById("__measureCanvas");
    if (!c) {
      c = document.createElement("canvas");
      c.id = "__measureCanvas";
      c.width = 10;
      c.height = 10;
      c.style.display = "none";
      document.body.appendChild(c);
    }
    const ctx = c.getContext("2d");
    ctx.font = "12px system-ui, -apple-system, Segoe UI, Roboto, Arial";
    return (txt) => Math.ceil(ctx.measureText(txt).width);
  }

  function pointerToSvg(ev, svgEl) {
    const pt = svgEl.createSVGPoint();
    pt.x = ev.clientX;
    pt.y = ev.clientY;
    const ctm = svgEl.getScreenCTM();
    if (!ctm) return null;
    return pt.matrixTransform(ctm.inverse());
  }

  // Positions per focus (keep your drag positions)
  function posKey(focus) { return `gcp_auditor_attack_pos_simple_v1:${focus}`; }
  function loadPos(focus) {
    try {
      const raw = localStorage.getItem(posKey(focus));
      if (!raw) return new Map();
      const obj = JSON.parse(raw);
      const m = new Map();
      for (const k of Object.keys(obj || {})) m.set(k, obj[k]);
      return m;
    } catch (_) { return new Map(); }
  }
  function savePos(focus, posMap) {
    try {
      const obj = {};
      for (const [k, v] of posMap.entries()) obj[k] = v;
      localStorage.setItem(posKey(focus), JSON.stringify(obj));
    } catch (_) {}
  }

  // SIMPLE renderAttack: show all reachable nodes from focus; no collapse; no filters.
  window.renderAttack = function renderAttackSimple(data) {
    lastData = data || { findings: [], edges: [] };

    bindFocusPersistence();
    window.ensureAttackFocusOptions();

    const focusEl = document.getElementById("attackFocus");
    const focus = focusEl ? (focusEl.value || "") : "";

    const canvas = document.getElementById("attackCanvas");
    const narrativeEl = document.getElementById("attackNarrativeBody");

    if (!focus) {
      if (canvas) canvas.innerHTML = "";
      if (narrativeEl) narrativeEl.textContent = "No toxic findings to visualize yet.";
      return;
    }

    const edgesAll = (lastData.edges || [])
      .map((e) => ({ from: String(e.from || ""), to: String(e.to || ""), label: String(e.label || "") }))
      .filter((e) => e.from && e.to);

    // Forward adjacency
    const fwd = new Map();
    for (const e of edgesAll) {
      if (!fwd.has(e.from)) fwd.set(e.from, []);
      fwd.get(e.from).push(e);
    }

    // Reachable from focus
    const seen = new Set([focus]);
    const q = [focus];
    const keptEdges = [];
    while (q.length) {
      const cur = q.shift();
      const outs = fwd.get(cur) || [];
      for (const e of outs) {
        keptEdges.push(e);
        if (!seen.has(e.to)) {
          seen.add(e.to);
          q.push(e.to);
        }
      }
    }

    const nodes = [...seen];

    // Narrative: list roles/scopes/caps plainly
    const roles = nodes.filter(n => n.startsWith("role:")).map(n => n.replace(/^role:/,"")).sort();
    const scopes = nodes.filter(n => n.startsWith("scope:")).map(n => n.replace(/^scope:/,"")).sort();
    const caps = nodes.filter(n => n.startsWith("cap:")).map(n => n.replace(/^cap:/,"")).sort();
    const sas = nodes.filter(n => n.startsWith("sa:")).map(n => n.replace(/^sa:/,"")).sort();

    let text = `Focus: ${focus.replace(/^vm:/,"")}\n\n`;
    if (sas.length) text += `Service account(s):\n${sas.map(s=>`  - ${s}`).join("\n")}\n\n`;
    if (roles.length) text += `Roles:\n${roles.map(r=>`  - ${r}`).join("\n")}\n\n`;
    if (scopes.length) text += `OAuth scopes:\n${scopes.map(s=>`  - ${s}`).join("\n")}\n\n`;
    if (caps.length) text += `Capabilities:\n${caps.map(c=>`  - ${c}`).join("\n")}\n\n`;
    if (!roles.length && !scopes.length && !caps.length) {
      text += "No role/scope/capability nodes were found in the graph. That means the toxic module needs to emit them.\n";
    }
    if (narrativeEl) narrativeEl.textContent = text;

    // Dynamic sizing
    const measure = measureTextPx();
    const paddingX = 18;
    const boxH = 40;
    const minW = 180;
    const maxW = 640;

    const geom = new Map();
    for (const n of nodes) {
      const label = shortLabel(n);
      const w = Math.max(minW, Math.min(maxW, measure(label) + paddingX * 2));
      geom.set(n, { w, h: boxH });
    }

    // Initial layout, persisted
    const saved = loadPos(focus);

    // Simple columns by prefix (no collapsing)
    const cols = ["vm","sa","role","scope","cap","other"];
    const byCol = { vm:[], sa:[], role:[], scope:[], cap:[], other:[] };

    for (const n of nodes) {
      const pfx = n.includes(":") ? n.split(":")[0] : "other";
      const col = cols.includes(pfx) ? pfx : "other";
      byCol[col].push(n);
    }
    cols.forEach(c => byCol[c].sort());

    // Force focus first in VM column
    byCol.vm = byCol.vm.filter(n => n !== focus);
    byCol.vm.unshift(focus);

    const colX = { vm:60, sa:420, role:820, scope:1220, cap:1620, other:2020 };
    const rowH = 64;

    for (const c of cols) {
      byCol[c].forEach((n, i) => {
        if (!saved.has(n)) saved.set(n, { x: colX[c], y: 60 + i * rowH });
      });
    }

    // Bounds
    let maxX = 1200, maxY = 520;
    for (const n of nodes) {
      const p = saved.get(n);
      const g = geom.get(n);
      if (!p || !g) continue;
      maxX = Math.max(maxX, p.x + g.w + 100);
      maxY = Math.max(maxY, p.y + g.h + 100);
    }

    const width = maxX;
    const height = maxY;

    // Build SVG
    function buildSvg() {
      let svg = `<svg id="attackSvg" viewBox="0 0 ${width} ${height}" xmlns="http://www.w3.org/2000/svg">`;

      for (const e of keptEdges) {
        const a = saved.get(e.from);
        const b = saved.get(e.to);
        const ga = geom.get(e.from);
        const gb = geom.get(e.to);
        if (!a || !b || !ga || !gb) continue;

        const x1 = a.x + ga.w;
        const y1 = a.y + ga.h/2;
        const x2 = b.x;
        const y2 = b.y + gb.h/2;
        const mx = (x1 + x2)/2;

        svg += `<path class="edgeLine" d="M ${x1} ${y1} C ${mx} ${y1}, ${mx} ${y2}, ${x2} ${y2}" fill="none" />`;

        const lbl = escapeHtml(e.label || "");
        if (lbl) svg += `<text class="edgeLabel" x="${mx - 18}" y="${(y1+y2)/2 - 8}">${lbl}</text>`;
      }

      for (const n of nodes) {
        const p = saved.get(n);
        const g = geom.get(n);
        if (!p || !g) continue;
        const label = escapeHtml(shortLabel(n));

        // Tooltip shows raw node id (so you can see prefixes)
        svg += `<g class="node" data-node="${escapeHtml(n)}">`;
        svg += `<title>${escapeHtml(n)}</title>`;
        svg += `<rect class="nodeBox" x="${p.x}" y="${p.y}" width="${g.w}" height="${g.h}" rx="10" ry="10" />`;
        svg += `<text class="nodeText" x="${p.x + 10}" y="${p.y + 25}">${label}</text>`;
        svg += `</g>`;
      }

      svg += `</svg>`;
      return svg;
    }

    if (canvas) canvas.innerHTML = buildSvg();

    // Dragging (pointer capture so it doesn't "drop" mid-drag)
    const svgEl = document.getElementById("attackSvg");
    if (!svgEl || !canvas) return;

    let drag = null; // { node, startX, startY, origX, origY }
    let raf = false;

    function redraw() {
      if (raf) return;
      raf = true;
      requestAnimationFrame(() => {
        raf = false;
        if (canvas) canvas.innerHTML = buildSvg();
      });
    }

    if (!canvas._boundSimpleDrag) {
      canvas._boundSimpleDrag = true;

      canvas.onpointerdown = (ev) => {
        const svgEl2 = document.getElementById("attackSvg");
        if (!svgEl2) return;

        const gEl = ev.target.closest(".node");
        if (!gEl) return;

        const node = gEl.getAttribute("data-node");
        const p = saved.get(node);
        if (!p) return;

        const sp = pointerToSvg(ev, svgEl2);
        if (!sp) return;

        drag = { node, startX: sp.x, startY: sp.y, origX: p.x, origY: p.y };
        canvas.setPointerCapture?.(ev.pointerId);
        ev.preventDefault();
      };

      canvas.onpointermove = (ev) => {
        if (!drag) return;
        const svgEl2 = document.getElementById("attackSvg");
        if (!svgEl2) return;

        const sp = pointerToSvg(ev, svgEl2);
        if (!sp) return;

        const dx = sp.x - drag.startX;
        const dy = sp.y - drag.startY;

        const p = saved.get(drag.node);
        if (!p) return;

        p.x = Math.max(20, drag.origX + dx);
        p.y = Math.max(20, drag.origY + dy);
        saved.set(drag.node, p);

        redraw();
      };

      canvas.onpointerup = (ev) => {
        if (!drag) return;
        drag = null;
        savePos(loadAttackFocus() || (document.getElementById("attackFocus")?.value || ""), saved);
        canvas.releasePointerCapture?.(ev.pointerId);
      };

      canvas.onpointercancel = (ev) => {
        drag = null;
        canvas.releasePointerCapture?.(ev.pointerId);
      };
    }
  };

})();

/* =========================================================
   Attack Paths v3 (simple + stable)
   - No collapse, no "only caps" filter: always show all nodes reachable from focus
   - Fix dropdown snapping: only rebuild options when dataset changes, preserve selection
   - Clickable nodes w/ help modal (roles/scopes/caps)
   - Hide useless controls (collapseRoles + attackFilter rows) without HTML edits
========================================================= */

(function () {
  // ---------- Hide legacy controls (they do nothing now) ----------
  function hideLegacyAttackControls() {
    const collapse = document.getElementById("collapseRoles");
    if (collapse) {
      const row = collapse.closest(".row");
      if (row) row.style.display = "none";
    }
    const filt = document.getElementById("attackFilter");
    if (filt) {
      const row = filt.closest(".row");
      if (row) row.style.display = "none";
    }
  }

  // ---------- Help modal ----------
  function ensureHelpModal() {
    if (document.getElementById("nodeHelpModal")) return;

    const modal = document.createElement("div");
    modal.id = "nodeHelpModal";
    modal.className = "modal hidden";
    modal.innerHTML = `
      <div class="modalBackdrop" data-close="1"></div>
      <div class="modalCard" role="dialog" aria-modal="true" aria-labelledby="nodeHelpTitle">
        <div class="modalHead">
          <div id="nodeHelpTitle" class="modalTitle">Details</div>
          <button id="nodeHelpClose" class="modalClose" aria-label="Close">×</button>
        </div>
        <div id="nodeHelpBody" class="modalBody"></div>
      </div>
    `;
    document.body.appendChild(modal);

    function close() {
      modal.classList.add("hidden");
      document.getElementById("nodeHelpBody").innerHTML = "";
    }

    modal.addEventListener("click", (ev) => {
      const t = ev.target;
      if (t && t.getAttribute && t.getAttribute("data-close") === "1") close();
    });
    const btn = document.getElementById("nodeHelpClose");
    if (btn) btn.addEventListener("click", close);

    window.addEventListener("keydown", (ev) => {
      if (ev.key === "Escape") close();
    });
  }

  function showHelp(title, html) {
    ensureHelpModal();
    const modal = document.getElementById("nodeHelpModal");
    const t = document.getElementById("nodeHelpTitle");
    const b = document.getElementById("nodeHelpBody");
    if (t) t.textContent = title || "Details";
    if (b) b.innerHTML = html || "";
    modal.classList.remove("hidden");
  }

  // ---------- Role help (extend as you like) ----------
  function roleHelp(roleName) {
    const r = String(roleName || "");
    const base = r.replace(/^roles\//, "");

    const common = {
      owner: {
        why: "Owner is full admin across the project. It can grant itself more access, disable logging, create keys, and effectively do anything.",
        what: ["Full project administration", "Can change IAM, networking, data, logging"],
        fix: ["Remove Owner where possible", "Replace with least-privileged roles", "Use break-glass with strong controls"]
      },
      editor: {
        why: "Editor is broad write access to most services. It is a classic “blast radius” role and often enables privilege escalation paths.",
        what: ["Write to many services", "Can create/modify resources in most APIs"],
        fix: ["Replace with service-specific roles", "Grant only what’s needed"]
      },
      "iam.serviceAccountTokenCreator": {
        why: "This can mint OAuth access tokens for service accounts. If you can mint a token for a powerful SA, you effectively become that SA.",
        what: ["Create short-lived access tokens for a service account"],
        fix: ["Restrict TokenCreator to tightly scoped identities", "Prefer workload identity, minimize SA token minting"]
      },
      "iam.serviceAccountUser": {
        why: "This often allows 'actAs' (impersonation) on a service account. If the SA is privileged, this is a stepping stone to escalation.",
        what: ["Use (actAs) a service account to access APIs as it"],
        fix: ["Grant actAs only to the workload that needs it", "Avoid granting on high-priv SAs"]
      },
      "storage.admin": {
        why: "Storage Admin can read/write buckets and objects, change IAM on buckets, and potentially expose or destroy data.",
        what: ["Admin over GCS buckets/objects", "Can change bucket IAM and settings"],
        fix: ["Use bucket-level roles where possible", "Grant viewer/objectAdmin instead of admin when feasible"]
      },
      "resourcemanager.projectIamAdmin": {
        why: "Project IAM Admin can change IAM policy. That often means it can grant itself Owner or other powerful roles.",
        what: ["Set/modify project IAM bindings"],
        fix: ["Restrict to very few admins", "Use approvals/break-glass controls"]
      },
      "iam.securityAdmin": {
        why: "Security Admin can manage many security-relevant settings and IAM-related aspects, often enabling escalation or weakening defenses.",
        what: ["Manage IAM/security settings depending on scope"],
        fix: ["Restrict access", "Prefer narrow roles for specific admin tasks"]
      },
      "compute.admin": {
        why: "Compute Admin can create/modify VMs, attach service accounts, and access instance metadata paths. It’s frequently used in lateral movement.",
        what: ["Create/modify Compute resources", "Potential to attach privileged service accounts to VMs"],
        fix: ["Use narrower roles (instanceAdmin, networkAdmin, etc.)", "Protect privileged SAs from attachment"]
      }
    };

    // Exact match first
    if (common[base]) return common[base];

    // Fuzzy buckets
    if (base.includes("owner")) return common.owner;
    if (base.includes("editor")) return common.editor;
    if (base.includes("TokenCreator")) return common["iam.serviceAccountTokenCreator"];
    if (base.includes("serviceAccountUser")) return common["iam.serviceAccountUser"];
    if (base.includes("storage.admin")) return common["storage.admin"];

    return {
      why: "This role may be risky depending on scope and what it can do. Broad admin roles are usually high blast radius.",
      what: ["Role grants a set of permissions (capabilities)"],
      fix: ["Review permissions", "Reduce scope", "Replace with least-privileged alternatives"]
    };
  }

  function scopeHelp(scopeName) {
    const s = String(scopeName || "");
    if (s.includes("cloud-platform")) {
      return {
        why: "cloud-platform is essentially “all Google Cloud APIs”. On a VM it means any token minted can call most services.",
        fix: ["Avoid broad scopes; use minimal scopes", "Prefer Workload Identity / fine-grained IAM over scopes"]
      };
    }
    return {
      why: "OAuth scopes widen what tokens can call, even if IAM is tight. Broad scopes + privileged IAM is a bad combo.",
      fix: ["Use minimal scopes", "Prefer IAM and workload identity over broad scopes"]
    };
  }

  function capHelp(capName) {
    const c = String(capName || "");
    if (c === "token_minting") {
      return {
        why: "Token minting means an attacker can obtain access tokens for identities, enabling impersonation and escalation.",
        fix: ["Remove TokenCreator/actAs paths", "Lock down service accounts, avoid broad principals"]
      };
    }
    return {
      why: "This capability represents “what an attacker can do next” if they gain this position in the chain.",
      fix: ["Break the chain earlier (network exposure / IAM / scopes / SA bindings)"]
    };
  }

  // ---------- Stable focus dropdown (no snapping) ----------
  let lastToxKey = "";

  function toxKeyFromFindings(findings) {
    const tox = (findings || [])
      .filter(f => f && f.category === "Toxic" && f.rule === "TOXIC_COMBO")
      .map(f => `${String(f.project_id || "")}:${String(f.resource_name || "")}`)
      .sort();
    return tox.join("|");
  }

  function ensureAttackFocusOptionsStable() {
    const focusEl = document.getElementById("attackFocus");
    if (!focusEl) return;

    const findings = (window.lastData && window.lastData.findings) ? window.lastData.findings : (typeof lastData !== "undefined" ? lastData.findings : []);
    const tox = (findings || []).filter(f => f && f.category === "Toxic" && f.rule === "TOXIC_COMBO");

    const key = toxKeyFromFindings(findings);
    if (key === lastToxKey) return; // nothing changed, don't touch the select

    lastToxKey = key;

    const prev = focusEl.value || "";
    focusEl.innerHTML = "";

    if (tox.length === 0) {
      const opt = document.createElement("option");
      opt.value = "";
      opt.textContent = "No toxic findings yet";
      focusEl.appendChild(opt);
      return;
    }

    tox
      .map(f => {
        const proj = String(f.project_id || "");
        const vm = String(f.resource_name || "unknown");
        return { value: `vm:${proj}/${vm}`, label: `${proj} :: ${vm}` };
      })
      .sort((a, b) => a.label.localeCompare(b.label))
      .forEach(item => {
        const opt = document.createElement("option");
        opt.value = item.value;
        opt.textContent = item.label;
        focusEl.appendChild(opt);
      });

    // Restore previous selection if still present, otherwise keep first
    const hasPrev = [...focusEl.options].some(o => o.value === prev);
    focusEl.value = hasPrev ? prev : focusEl.options[0].value;
  }

  // ---------- Renderer (simple) ----------
  let rafPending = false;
  let drag = null; // { node, startX, startY, origX, origY, focus }
  let bound = false;

  function svgEl() { return document.getElementById("attackSvg"); }

  function pointerToSvg(ev, svg) {
    const pt = svg.createSVGPoint();
    pt.x = ev.clientX;
    pt.y = ev.clientY;
    const ctm = svg.getScreenCTM();
    if (!ctm) return null;
    return pt.matrixTransform(ctm.inverse());
  }

  function escapeHtml3(s) {
    return String(s)
      .replaceAll("&", "&amp;")
      .replaceAll("<", "&lt;")
      .replaceAll(">", "&gt;")
      .replaceAll('"', "&quot;");
  }

  function shortLabel(n) {
    if (n.startsWith("vm:")) return n.replace(/^vm:/, "");
    if (n.startsWith("sa:")) return n.replace(/^sa:/, "");
    if (n.startsWith("role:")) return n.replace(/^role:/, "");
    if (n.startsWith("scope:")) return n.replace(/^scope:/, "");
    if (n.startsWith("cap:")) return n.replace(/^cap:/, "");
    return n;
  }

  function nodeKind(n) {
    if (n.startsWith("role:")) return "role";
    if (n.startsWith("scope:")) return "scope";
    if (n.startsWith("cap:")) return "cap";
    if (n.startsWith("sa:")) return "sa";
    if (n.startsWith("vm:")) return "vm";
    return "other";
  }

  function posKey(focus) { return `gcp_auditor_attack_pos_v3:${focus}`; }

  function loadPos(focus) {
    try {
      const raw = localStorage.getItem(posKey(focus));
      if (!raw) return new Map();
      const obj = JSON.parse(raw);
      const m = new Map();
      for (const k of Object.keys(obj || {})) m.set(k, obj[k]);
      return m;
    } catch (_) { return new Map(); }
  }

  function savePos(focus, m) {
    try {
      const obj = {};
      for (const [k, v] of m.entries()) obj[k] = v;
      localStorage.setItem(posKey(focus), JSON.stringify(obj));
    } catch (_) {}
  }

  // Measure text for dynamic node sizing
  function measureTextPx() {
    let c = document.getElementById("__measureCanvas");
    if (!c) {
      c = document.createElement("canvas");
      c.id = "__measureCanvas";
      c.width = 10;
      c.height = 10;
      c.style.display = "none";
      document.body.appendChild(c);
    }
    const ctx = c.getContext("2d");
    ctx.font = "12px system-ui, -apple-system, Segoe UI, Roboto, Arial";
    return (txt) => Math.ceil(ctx.measureText(txt).width);
  }

  const measure = measureTextPx();

  function scheduleRedraw(build, canvas) {
    if (rafPending) return;
    rafPending = true;
    requestAnimationFrame(() => {
      rafPending = false;
      if (canvas) canvas.innerHTML = build();
    });
  }

  function buildHelpHtml(kind, raw) {
    const safe = escapeHtml3(raw);
    if (kind === "role") {
      const info = roleHelp(raw);
      return `
        <div class="helpBlock">
          <div class="helpK">Role</div>
          <div class="helpV"><code>${safe}</code></div>
        </div>
        <div class="helpBlock">
          <div class="helpK">Why it matters</div>
          <div class="helpV">${escapeHtml3(info.why)}</div>
        </div>
        <div class="helpBlock">
          <div class="helpK">What it enables</div>
          <div class="helpV"><ul>${(info.what||[]).map(x=>`<li>${escapeHtml3(x)}</li>`).join("")}</ul></div>
        </div>
        <div class="helpBlock">
          <div class="helpK">How to fix</div>
          <div class="helpV"><ul>${(info.fix||[]).map(x=>`<li>${escapeHtml3(x)}</li>`).join("")}</ul></div>
        </div>
      `;
    }
    if (kind === "scope") {
      const info = scopeHelp(raw);
      return `
        <div class="helpBlock">
          <div class="helpK">OAuth scope</div>
          <div class="helpV"><code>${safe}</code></div>
        </div>
        <div class="helpBlock">
          <div class="helpK">Why it matters</div>
          <div class="helpV">${escapeHtml3(info.why)}</div>
        </div>
        <div class="helpBlock">
          <div class="helpK">How to fix</div>
          <div class="helpV"><ul>${(info.fix||[]).map(x=>`<li>${escapeHtml3(x)}</li>`).join("")}</ul></div>
        </div>
      `;
    }
    if (kind === "cap") {
      const info = capHelp(raw);
      return `
        <div class="helpBlock">
          <div class="helpK">Capability</div>
          <div class="helpV"><code>${safe}</code></div>
        </div>
        <div class="helpBlock">
          <div class="helpK">Why it matters</div>
          <div class="helpV">${escapeHtml3(info.why)}</div>
        </div>
        <div class="helpBlock">
          <div class="helpK">How to fix</div>
          <div class="helpV"><ul>${(info.fix||[]).map(x=>`<li>${escapeHtml3(x)}</li>`).join("")}</ul></div>
        </div>
      `;
    }

    return `
      <div class="helpBlock">
        <div class="helpK">Node</div>
        <div class="helpV"><code>${safe}</code></div>
      </div>
    `;
  }

  function renderAttackSimple(data) {
    // keep global lastData behavior intact
    if (typeof lastData !== "undefined") lastData = data || { findings: [], edges: [] };
    window.lastData = (data || { findings: [], edges: [] });

    hideLegacyAttackControls();
    ensureAttackFocusOptionsStable();

    const focusEl = document.getElementById("attackFocus");
    const focus = focusEl ? focusEl.value : "";

    const canvas = document.getElementById("attackCanvas");
    const narrativeEl = document.getElementById("attackNarrativeBody");

    if (!focus) {
      if (canvas) canvas.innerHTML = "";
      if (narrativeEl) narrativeEl.textContent = "No toxic findings to visualize yet.";
      return;
    }

    const edgesAll = (window.lastData.edges || [])
      .map(e => ({ from: String(e.from || ""), to: String(e.to || ""), label: String(e.label || "") }))
      .filter(e => e.from && e.to);

    // Reachable subgraph from focus (forward)
    const fwd = new Map();
    for (const e of edgesAll) {
      if (!fwd.has(e.from)) fwd.set(e.from, []);
      fwd.get(e.from).push(e);
    }

    const seen = new Set([focus]);
    const q = [focus];
    const keptEdges = [];

    while (q.length) {
      const cur = q.shift();
      const outs = fwd.get(cur) || [];
      for (const e of outs) {
        keptEdges.push(e);
        if (!seen.has(e.to)) {
          seen.add(e.to);
          q.push(e.to);
        }
      }
    }

    const nodes = [...seen];

    // Narrative: list roles/scopes/caps explicitly
    const vmLabel = shortLabel(focus);
    const roles = nodes.filter(n => n.startsWith("role:")).map(shortLabel).sort();
    const scopes = nodes.filter(n => n.startsWith("scope:")).map(shortLabel).sort();
    const caps = nodes.filter(n => n.startsWith("cap:")).map(shortLabel).sort();
    const sas = nodes.filter(n => n.startsWith("sa:")).map(shortLabel).sort();

    let text = `Focus VM: ${vmLabel}\n\n`;
    if (sas.length) text += `Service account(s):\n${sas.map(x => `  - ${x}`).join("\n")}\n\n`;
    if (roles.length) text += `Roles (click a role in the diagram for “why this is risky”):\n${roles.map(x => `  - ${x}`).join("\n")}\n\n`;
    if (scopes.length) text += `OAuth scopes:\n${scopes.map(x => `  - ${x}`).join("\n")}\n\n`;
    if (caps.length) text += `Capabilities:\n${caps.map(x => `  - ${x}`).join("\n")}\n`;
    if (!roles.length && !scopes.length && !caps.length) text += `No role/scope/capability nodes were emitted for this focus.\n`;

    if (narrativeEl) narrativeEl.textContent = text;

    // Dynamic node sizing
    const paddingX = 18;
    const boxH = 40;
    const minW = 180;
    const maxW = 720;

    const geom = new Map();
    for (const n of nodes) {
      const label = shortLabel(n);
      const w = Math.max(minW, Math.min(maxW, measure(label) + paddingX * 2));
      geom.set(n, { w, h: boxH });
    }

    // Positions (persisted per focus)
    const pos = loadPos(focus);

    // Default layout: columns by kind
    const cols = ["vm", "sa", "role", "scope", "cap", "other"];
    const by = { vm: [], sa: [], role: [], scope: [], cap: [], other: [] };

    for (const n of nodes) by[nodeKind(n)].push(n);
    cols.forEach(c => by[c].sort());
    by.vm = by.vm.filter(n => n !== focus);
    by.vm.unshift(focus);

    const colX = { vm: 60, sa: 420, role: 780, scope: 1140, cap: 1500, other: 1860 };
    const rowH = 64;

    cols.forEach(c => {
      by[c].forEach((n, i) => {
        if (!pos.has(n)) pos.set(n, { x: colX[c], y: 60 + i * rowH });
      });
    });

    // Bounds
    let maxX = 0, maxY = 0;
    for (const n of nodes) {
      const p = pos.get(n);
      const g = geom.get(n);
      maxX = Math.max(maxX, p.x + g.w + 120);
      maxY = Math.max(maxY, p.y + g.h + 120);
    }
    const width = Math.max(1200, maxX);
    const height = Math.max(520, maxY);

    function buildSvg() {
      let svg = `<svg id="attackSvg" viewBox="0 0 ${width} ${height}" xmlns="http://www.w3.org/2000/svg">`;

      // edges
      for (const e of keptEdges) {
        const a = pos.get(e.from);
        const b = pos.get(e.to);
        const ga = geom.get(e.from);
        const gb = geom.get(e.to);
        if (!a || !b || !ga || !gb) continue;

        const x1 = a.x + ga.w;
        const y1 = a.y + ga.h / 2;
        const x2 = b.x;
        const y2 = b.y + gb.h / 2;
        const mx = (x1 + x2) / 2;

        svg += `<path class="edgeLine" d="M ${x1} ${y1} C ${mx} ${y1}, ${mx} ${y2}, ${x2} ${y2}" fill="none" />`;

        const label = escapeHtml3(e.label || "");
        if (label) svg += `<text class="edgeLabel" x="${mx - 18}" y="${(y1 + y2) / 2 - 8}">${label}</text>`;
      }

      // nodes
      for (const n of nodes) {
        const p = pos.get(n);
        const g = geom.get(n);
        const label = escapeHtml3(shortLabel(n));
        const kind = nodeKind(n);

        svg += `<g class="node node-${kind}" data-node="${escapeHtml3(n)}" data-kind="${kind}">`;
        svg += `<rect class="nodeBox" x="${p.x}" y="${p.y}" width="${g.w}" height="${g.h}" rx="10" ry="10" />`;
        svg += `<text class="nodeText" x="${p.x + 10}" y="${p.y + 25}">${label}</text>`;
        svg += `</g>`;
      }

      svg += `</svg>`;
      return svg;
    }

    if (canvas) canvas.innerHTML = buildSvg();

    // Bind once (handlers attached to canvas, not SVG, so re-rendering doesn't break them)
    if (!bound && canvas) {
      bound = true;

      canvas.onpointerdown = (ev) => {
        const svg = svgEl();
        if (!svg) return;

        const gEl = ev.target.closest(".node");
        if (!gEl) return;

        const node = gEl.getAttribute("data-node");
        const p = pos.get(node);
        if (!p) return;

        const sp = pointerToSvg(ev, svg);
        if (!sp) return;

        drag = { node, startX: sp.x, startY: sp.y, origX: p.x, origY: p.y, focus };
        canvas.setPointerCapture?.(ev.pointerId);
        ev.preventDefault();
      };

      canvas.onpointermove = (ev) => {
        if (!drag) return;
        const svg = svgEl();
        if (!svg) return;

        const sp = pointerToSvg(ev, svg);
        if (!sp) return;

        const dx = sp.x - drag.startX;
        const dy = sp.y - drag.startY;

        const p = pos.get(drag.node);
        if (!p) return;

        p.x = Math.max(20, drag.origX + dx);
        p.y = Math.max(20, drag.origY + dy);
        pos.set(drag.node, p);

        scheduleRedraw(buildSvg, canvas);
      };

      canvas.onpointerup = (ev) => {
        if (!drag) return;

        // If it was essentially a click (no real movement), open help if applicable
        const moved = Math.abs((pos.get(drag.node).x - drag.origX)) + Math.abs((pos.get(drag.node).y - drag.origY));
        const node = drag.node;
        const kind = nodeKind(node);
        const label = shortLabel(node);

        savePos(focus, pos);

        drag = null;
        canvas.releasePointerCapture?.(ev.pointerId);

        if (moved < 2) {
          if (kind === "role" || kind === "scope" || kind === "cap") {
            const title = kind === "role" ? "Role help" : (kind === "scope" ? "OAuth scope help" : "Capability help");
            showHelp(title, buildHelpHtml(kind, label));
          }
        }
      };

      canvas.onpointercancel = (ev) => {
        drag = null;
        canvas.releasePointerCapture?.(ev.pointerId);
      };
    }

    // If focus changes, we need handlers to use the new pos map.
    // Re-render will replace 'pos' variable closure only if we re-enter renderAttackSimple.
    // So we bind a focus change listener that calls renderAttackSimple again.
    if (focusEl && !focusEl._attackV3Bound) {
      focusEl._attackV3Bound = true;
      focusEl.addEventListener("change", () => {
        // force a full re-render with the new focus; stable dropdown means no snapping
        renderAttackSimple(window.lastData);
      });
    }
  }

  // Override the app's renderer
  window.renderAttack = renderAttackSimple;

  // Ensure controls hidden and focus select stable on load too
  window.addEventListener("DOMContentLoaded", () => {
    hideLegacyAttackControls();
    ensureHelpModal();
  });
})();

/* =========================================================
   Findings v2 (filter + sort)
   - Filter everything except Evidence (evidence remains display-only)
   - Sort by clicking table headers (except Evidence)
   - Persist UI state in localStorage
========================================================= */

(function () {
  const LS_FIND_UI = "gcp_auditor_findings_ui_v1";

  const state = {
    q: "",
    risk: "ALL",
    category: "ALL",
    status: "ALL",
    sortKey: "risk",     // default sort keeps high stuff on top
    sortDir: "asc",      // risk asc => CRITICAL first (matches your riskKey)
  };

  function loadState() {
    try {
      const raw = localStorage.getItem(LS_FIND_UI);
      if (!raw) return;
      const obj = JSON.parse(raw);
      if (!obj || typeof obj !== "object") return;
      Object.assign(state, obj);
    } catch (_) {}
  }

  function saveState() {
    try { localStorage.setItem(LS_FIND_UI, JSON.stringify(state)); } catch (_) {}
  }

  function norm(s) { return String(s || "").toLowerCase().trim(); }

  function getColVal(f, key) {
    // Evidence intentionally excluded everywhere except display.
    if (!f) return "";
    if (key === "project") return f.project_id || "";
    if (key === "category") return f.category || "";
    if (key === "issue") return (typeof issueText === "function") ? issueText(f) : (f.why_finding || f.rule || "");
    if (key === "resource") return (f.resource_type || "") + ":" + (f.resource_name || "");
    if (key === "status") return f.status || "";
    if (key === "risk") return f.risk_level || "";
    return "";
  }

  function baseRisk(r) { return String(r || "").split("+")[0]; }

  function matchesFilters(f) {
    if (!f) return false;

    if (state.risk !== "ALL" && baseRisk(f.risk_level) !== state.risk) return false;
    if (state.category !== "ALL" && String(f.category || "") !== state.category) return false;
    if (state.status !== "ALL" && String(f.status || "") !== state.status) return false;

    const q = norm(state.q);
    if (!q) return true;

    // Search only non-evidence fields
    const hay = [
      getColVal(f, "project"),
      getColVal(f, "category"),
      getColVal(f, "issue"),
      getColVal(f, "resource"),
      getColVal(f, "status"),
      getColVal(f, "risk"),
      String(f.rule || ""),
      String(f.resource_type || ""),
      String(f.resource_name || "")
    ].map(norm).join(" | ");

    return hay.includes(q);
  }

  function cmp(a, b, key) {
    if (key === "risk") {
      // use existing riskKey() if present
      const ra = (typeof riskKey === "function") ? riskKey(a.risk_level) : 99;
      const rb = (typeof riskKey === "function") ? riskKey(b.risk_level) : 99;
      if (ra !== rb) return ra - rb;
      // tie-breakers
      return String(a.category || "").localeCompare(String(b.category || "")) ||
             String(a.rule || "").localeCompare(String(b.rule || ""));
    }

    const va = String(getColVal(a, key) || "");
    const vb = String(getColVal(b, key) || "");
    return va.localeCompare(vb);
  }

  function applySortAndFilter(findings) {
    const filtered = (findings || []).filter(matchesFilters);

    const k = state.sortKey;
    const dir = state.sortDir;

    const sorted = [...filtered].sort((a, b) => {
      const c = cmp(a, b, k);
      return dir === "desc" ? -c : c;
    });

    return sorted;
  }

  function uniqueVals(findings, getter) {
    const s = new Set();
    (findings || []).forEach(f => {
      const v = String(getter(f) || "");
      if (v) s.add(v);
    });
    return [...s].sort((a, b) => a.localeCompare(b));
  }

  function ensureFindingsControls() {
    const table = document.getElementById("tbl");
    if (!table) return;

    // Add filter bar once
    if (!document.getElementById("findingsFilters")) {
      const wrap = table.parentElement; // inside the card
      const bar = document.createElement("div");
      bar.id = "findingsFilters";
      bar.className = "findingsFilters";

      bar.innerHTML = `
        <div class="ffRow">
          <div class="ffField">
            <div class="ffLabel">Search</div>
            <input id="ffQ" placeholder="project, category, issue, resource, status, risk…" />
          </div>

          <div class="ffField">
            <div class="ffLabel">Risk</div>
            <select id="ffRisk">
              <option value="ALL">All</option>
              <option value="CRITICAL">CRITICAL</option>
              <option value="HIGH">HIGH</option>
              <option value="MEDIUM">MEDIUM</option>
              <option value="LOW">LOW</option>
              <option value="INFO">INFO</option>
            </select>
          </div>

          <div class="ffField">
            <div class="ffLabel">Category</div>
            <select id="ffCategory"><option value="ALL">All</option></select>
          </div>

          <div class="ffField">
            <div class="ffLabel">Status</div>
            <select id="ffStatus"><option value="ALL">All</option></select>
          </div>

          <div class="ffField ffBtns">
            <button id="ffClear" class="btnSecondary" type="button">Clear</button>
          </div>
        </div>
        <div class="ffRow ffMeta">
          <div id="ffMetaText" class="ffMetaText"></div>
        </div>
      `;

      // Insert above the table
      wrap.insertBefore(bar, table);

      // Wire inputs
      const q = document.getElementById("ffQ");
      const r = document.getElementById("ffRisk");
      const c = document.getElementById("ffCategory");
      const s = document.getElementById("ffStatus");
      const clr = document.getElementById("ffClear");

      q.value = state.q || "";
      r.value = state.risk || "ALL";

      q.addEventListener("input", () => {
        state.q = q.value || "";
        saveState();
        if (typeof renderFindings === "function") renderFindings(lastData);
      });
      r.addEventListener("change", () => {
        state.risk = r.value || "ALL";
        saveState();
        if (typeof renderFindings === "function") renderFindings(lastData);
      });
      c.addEventListener("change", () => {
        state.category = c.value || "ALL";
        saveState();
        if (typeof renderFindings === "function") renderFindings(lastData);
      });
      s.addEventListener("change", () => {
        state.status = s.value || "ALL";
        saveState();
        if (typeof renderFindings === "function") renderFindings(lastData);
      });
      clr.addEventListener("click", () => {
        state.q = "";
        state.risk = "ALL";
        state.category = "ALL";
        state.status = "ALL";
        state.sortKey = "risk";
        state.sortDir = "asc";
        saveState();
        q.value = "";
        r.value = "ALL";
        // category/status will be refreshed on next render
        if (typeof renderFindings === "function") renderFindings(lastData);
      });
    }

    // Make headers clickable once
    const ths = table.querySelectorAll("thead th");
    if (!ths || ths.length < 6) return;

    // Map column index -> sort key; evidence excluded
    const colMap = {
      0: "project",
      1: "category",
      2: "issue",
      3: "resource",
      4: "status",
      5: "risk",
      // 6 is evidence, ignore
    };

    ths.forEach((th, idx) => {
      if (!colMap[idx]) return;
      if (th.dataset.sortable === "1") return;
      th.dataset.sortable = "1";
      th.classList.add("sortableTh");

      th.addEventListener("click", () => {
        const key = colMap[idx];
        if (state.sortKey === key) {
          state.sortDir = state.sortDir === "asc" ? "desc" : "asc";
        } else {
          state.sortKey = key;
          // default direction: risk asc (critical first), others asc
          state.sortDir = (key === "risk") ? "asc" : "asc";
        }
        saveState();
        if (typeof renderFindings === "function") renderFindings(lastData);
      });
    });
  }

  function refreshDropdownOptions(findings) {
    const catSel = document.getElementById("ffCategory");
    const stSel = document.getElementById("ffStatus");
    if (!catSel || !stSel) return;

    const cats = uniqueVals(findings, f => f.category);
    const sts = uniqueVals(findings, f => f.status);

    const prevC = state.category || "ALL";
    const prevS = state.status || "ALL";

    catSel.innerHTML = `<option value="ALL">All</option>` + cats.map(x => `<option value="${escapeHtml(x)}">${escapeHtml(x)}</option>`).join("");
    stSel.innerHTML = `<option value="ALL">All</option>` + sts.map(x => `<option value="${escapeHtml(x)}">${escapeHtml(x)}</option>`).join("");

    catSel.value = cats.includes(prevC) ? prevC : "ALL";
    stSel.value = sts.includes(prevS) ? prevS : "ALL";

    state.category = catSel.value;
    state.status = stSel.value;
    saveState();
  }

  function updateMeta(total, shown) {
    const el = document.getElementById("ffMetaText");
    if (!el) return;
    const parts = [];
    parts.push(`Showing ${shown} of ${total}`);
    parts.push(`Sort: ${state.sortKey.toUpperCase()} (${state.sortDir})`);
    if (state.q) parts.push(`Search: "${state.q}"`);
    if (state.risk !== "ALL") parts.push(`Risk: ${state.risk}`);
    if (state.category !== "ALL") parts.push(`Category: ${state.category}`);
    if (state.status !== "ALL") parts.push(`Status: ${state.status}`);
    el.textContent = parts.join(" | ");
  }

  // -------- Override setTable to apply sort/filter (evidence untouched) --------
  const origSetTable = (typeof setTable === "function") ? setTable : null;

  
/* __DISABLED_FINDINGS_V2_SETTABLE__ (it forced every Resource to be a link)
window.setTable = function (findings) {
  const table = document.getElementById("tbl");
  if (!table) return;

  const tbody = table.querySelector("tbody");
  if (!tbody) return;

  tbody.innerHTML = "";

  const out = applySortAndFilter(findings || []);

  out.forEach((f) => {
    const tr = document.createElement("tr");
    const riskClass = `risk-${(f.risk_level || "").split("+")[0]}`;

    tr.innerHTML = `
      <td>${escapeHtml(f.project_id || "")}</td>
      <td>${escapeHtml(f.category || "")}</td>
      <td title="${escapeHtml(f.why_finding || "")}">
        ${escapeHtml(issueText(f))}
      </td>
      <td>
        <a href="#" class="resLink"
           data-proj="${escapeHtml(f.project_id || "")}"
           data-rtype="${escapeHtml(f.resource_type || "")}"
           data-res="${escapeHtml(f.resource_name || "")}"
           data-cat="${escapeHtml(f.category || "")}"
           data-rule="${escapeHtml(f.rule || "")}"
        >
          ${escapeHtml((f.resource_type || "") + ":" + (f.resource_name || ""))}
        </a>
      </td>
      <td>${escapeHtml(f.status || "")}</td>
      <td class="${riskClass}">
        ${escapeHtml(f.risk_level || "")}
      </td>
      <td title="${escapeHtml(String(f.detail || ""))}">
        ${escapeHtml(evidenceText(f))}
      </td>
    `;

    tbody.appendChild(tr);
  });
};
*/



  // Load state early on boot
  window.addEventListener("DOMContentLoaded", () => {
    loadState();
  });
})();

/* ---------- TOOLTIP FIX (viewport aware positioning) ---------- */

function attachTooltipFix() {
    document.querySelectorAll("[data-tooltip]").forEach(el => {
        let tip;

        el.addEventListener("mouseenter", e => {
            tip = document.createElement("div");
            tip.className = "tooltip";
            tip.textContent = el.getAttribute("data-tooltip");
            document.body.appendChild(tip);

            positionTooltip(e, tip);
        });

        el.addEventListener("mousemove", e => {
            if (tip) positionTooltip(e, tip);
        });

        el.addEventListener("mouseleave", () => {
            if (tip) tip.remove();
            tip = null;
        });
    });
}

function positionTooltip(e, tip) {
    const pad = 12;
    const rect = tip.getBoundingClientRect();
    let x = e.clientX + pad;
    let y = e.clientY + pad;

    if (x + rect.width > window.innerWidth) {
        x = window.innerWidth - rect.width - pad;
    }
    if (y + rect.height > window.innerHeight) {
        y = window.innerHeight - rect.height - pad;
    }

    tip.style.left = x + "px";
    tip.style.top = y + "px";
}

document.addEventListener("DOMContentLoaded", attachTooltipFix);


/* -------- Tooltip v2: uses data-tip, renders in <body>, viewport clamped -------- */
(function tooltipV2() {
  let tip = null;

  function ensureTip() {
    if (tip) return tip;
    tip = document.createElement("div");
    tip.className = "gcpTipV2";
    tip.style.left = "-9999px";
    tip.style.top = "-9999px";
    document.body.appendChild(tip);
    return tip;
  }

  function hideTip() {
    if (!tip) return;
    tip.style.left = "-9999px";
    tip.style.top = "-9999px";
  }

  function positionTip(ev, tipEl) {
    const pad = 12;
    const r = tipEl.getBoundingClientRect();

    let x = ev.clientX + pad;
    let y = ev.clientY + pad;

    if (x + r.width > window.innerWidth - pad) x = window.innerWidth - r.width - pad;
    if (y + r.height > window.innerHeight - pad) y = window.innerHeight - r.height - pad;

    tipEl.style.left = x + "px";
    tipEl.style.top = y + "px";
  }

  // Event delegation so it works for dynamically-rendered elements too.
  document.addEventListener("mousemove", (ev) => {
    const el = ev.target && ev.target.closest ? ev.target.closest("[data-tip]") : null;
    if (!el) {
      hideTip();
      return;
    }

    const text = el.getAttribute("data-tip") || "";
    if (!text.trim()) {
      hideTip();
      return;
    }

    const tipEl = ensureTip();
    if (tipEl.textContent !== text) tipEl.textContent = text;

    // First move off-screen so we can measure, then position.
    tipEl.style.left = "-9999px";
    tipEl.style.top = "-9999px";
    positionTip(ev, tipEl);
  });

  document.addEventListener("scroll", hideTip, true);
  window.addEventListener("blur", hideTip);
})();


/* Resource->AttackPath click wiring */
(function bindResourceClickOnce(){
  if (window.__gcpAuditorResClickBound) return;
  window.__gcpAuditorResClickBound = true;

  function normalizeVmKey(k){ return String(k||"").trim(); }

  function findVmFocusKey(projectId, resourceName){
    const proj = String(projectId||"");
    const res = String(resourceName||"");
    const edges = (typeof lastData !== "undefined" && lastData && lastData.edges) ? lastData.edges : (window.lastData ? window.lastData.edges : []);
    const vmCandidates = new Set();

    (edges || []).forEach(e => {
      const from = String(e.from || e.FromID || "");
      const to   = String(e.to   || e.ToID   || "");
      if (from.startsWith("vm:")) vmCandidates.add(from);
      if (to.startsWith("vm:")) vmCandidates.add(to);
    });

    // First pass: exact-ish match of suffix "proj/res"
    const wantSuffix = proj && res ? (proj + "/" + res) : "";
    if (wantSuffix) {
      for (const vm of vmCandidates) {
        if (vm === ("vm:" + wantSuffix)) return vm;
      }
    }

    // Second pass: substring match (resourceName often unique)
    if (res) {
      for (const vm of vmCandidates) {
        if (vm.includes(res)) return vm;
      }
    }

    return "";
  }

  function ensureAttackOption(focusKey, label){
    const sel = document.getElementById("attackFocus");
    if (!sel) return;
    const exists = [...sel.options].some(o => o.value === focusKey);
    if (!exists) {
      const opt = document.createElement("option");
      opt.value = focusKey;
      opt.textContent = label || focusKey.replace(/^vm:/,"");
      sel.appendChild(opt);
    }
  }

  function switchToAttack(){
    // Use existing top view switching
    if (typeof setTopView === "function") setTopView("attack");
    else {
      // fallback if setTopView not in scope
      document.getElementById("view_findings")?.classList.add("hidden");
      document.getElementById("view_attack")?.classList.remove("hidden");
    }
  }

  function renderAttackNow(){
    if (typeof renderAttack === "function") renderAttack(lastData);
    else if (window.renderAttack) window.renderAttack(lastData);
  }

  document.addEventListener("click", (ev) => {
    const a = ev.target.closest && ev.target.closest("a.resLink");
    if (!a) return;

    ev.preventDefault();

    const proj = a.getAttribute("data-proj") || "";
    const rname = a.getAttribute("data-res") || "";
    const cat = a.getAttribute("data-cat") || "";
    const rule = a.getAttribute("data-rule") || "";

    let focus = findVmFocusKey(proj, rname);

    // If this is a toxic finding, we know the canonical focus key format
    if (!focus && cat === "Toxic" && rule === "TOXIC_COMBO") {
      focus = normalizeVmKey("vm:" + proj + "/" + rname);
    }

    if (!focus) {
      // Nothing to focus; still switch to attack for consistency
      switchToAttack();
      const nar = document.getElementById("attackNarrativeBody");
      if (nar) nar.textContent = "No VM-focused attack path was found for that resource. (No matching vm:* node in edges.)";
      return;
    }

    const label = (proj && rname) ? (proj + " :: " + rname) : focus.replace(/^vm:/,"");
    ensureAttackOption(focus, label);

    const sel = document.getElementById("attackFocus");
    if (sel) sel.value = focus;

    switchToAttack();
    renderAttackNow();
  }, true);
})();



/* __FINAL_FINDINGS_SET_TABLE_GUARDED_LINKS__ */
(function () {
  function safeFindVmFocusKey(projectId, resourceName) {
    // Prefer the non-window function if available
    try {
      if (typeof findVmFocusKey === "function") return findVmFocusKey(projectId, resourceName) || "";
    } catch (_) {}
    // Otherwise try window.findVmFocusKey
    try {
      if (window.findVmFocusKey && typeof window.findVmFocusKey === "function")
        return window.findVmFocusKey(projectId, resourceName) || "";
    } catch (_) {}
    return "";
  }

  // Force this to win by defining it last.
  window.setTable = function setTable_GuardedLinks(findings) {
    const tbody = document.querySelector("#tbl tbody");
    if (!tbody) return;
    tbody.innerHTML = "";

    const sorted = [...(findings || [])].sort((a, b) => {
      const rk = (typeof riskKey === "function" ? riskKey(a.risk_level) : 99) -
                 (typeof riskKey === "function" ? riskKey(b.risk_level) : 99);
      if (rk !== 0) return rk;
      const ca = String(a.category || "").localeCompare(String(b.category || ""));
      if (ca !== 0) return ca;
      return String(a.rule || "").localeCompare(String(b.rule || ""));
    });

    sorted.forEach((f) => {
      const tr = document.createElement("tr");
      const riskClass = `risk-${(f.risk_level || "").split("+")[0]}`;

      const proj = String(f.project_id || "");
      const rtype = String(f.resource_type || "");
      const rname = String(f.resource_name || "");
      const resLabel = (rtype ? (rtype + ":") : "") + rname;

      const focusKey =
        (f.category === "Toxic" && f.rule === "TOXIC_COMBO")
          ? ("vm:" + proj + "/" + rname)
          : safeFindVmFocusKey(proj, rname);

      const canLink = !!focusKey;

      const resourceHtml = canLink
        ? `<a href="#" class="resLink"
              data-proj="${escapeHtml(proj)}"
              data-rtype="${escapeHtml(rtype)}"
              data-res="${escapeHtml(rname)}"
              data-cat="${escapeHtml(f.category || "")}"
              data-rule="${escapeHtml(f.rule || "")}"
           >${escapeHtml(resLabel)}</a>`
        : `<span class="resText">${escapeHtml(resLabel)}</span>`;

      tr.innerHTML = `
        <td>${escapeHtml(f.project_id || "")}</td>
        <td>${escapeHtml(f.category || "")}</td>
        <td title="${escapeHtml(f.why_finding || "")}">${escapeHtml(issueText(f))}</td>
        <td>${resourceHtml}</td>
        <td>${escapeHtml(f.status || "")}</td>
        <td class="${riskClass}">${escapeHtml(f.risk_level || "")}</td>
        <td title="${escapeHtml(String(f.detail || ""))}">${escapeHtml(evidenceText(f))}</td>
      `;
      tbody.appendChild(tr);
    });
  };
})();




/* __EVIDENCE_DROPDOWN_V3__ */
/*
  Evidence column popover (viewport-clamped, no preview text, click-to-open):
  - Evidence cell shows ONLY a caret + "Evidence"
  - Popover is rendered in <body> (fixed), so it cannot be clipped by table/card
  - Popover position is clamped to viewport (won't run off-screen)
  - Click outside / ESC / scroll closes it
  - Uses td@title as source of truth (full evidence), then removes title tooltip
*/
(function evidenceDropdownV3() {
  if (window.__evidenceDropdownV3Installed) return;
  window.__evidenceDropdownV3Installed = true;

  let pop = null;          // body-level popover element
  let popPre = null;       // <pre> inside it
  let popOpen = false;
  let currentAnchor = null;

  function injectStyleOnce() {
    if (document.getElementById("__evidenceDropdownV3Style")) return;
    const style = document.createElement("style");
    style.id = "__evidenceDropdownV3Style";
    style.textContent = `
      /* Evidence column should not enforce scroll clipping */
      #tbl td:nth-child(7),
      #tbl th:nth-child(7) {
        overflow: visible !important;
        max-height: none !important;
        height: auto !important;
      }

      /* Button look */
      .eviBtnV3 {
        width: 100%;
        display: inline-flex;
        align-items: center;
        gap: 8px;
        padding: 6px 8px;
        border-radius: 10px;
        background: rgba(255,255,255,0.03);
        border: 1px solid rgba(255,255,255,0.07);
        cursor: pointer;
        color: inherit;
        user-select: none;
      }
      .eviCaretV3 {
        width: 0;
        height: 0;
        border-left: 7px solid rgba(255,255,255,0.78);
        border-top: 6px solid transparent;
        border-bottom: 6px solid transparent;
        transform: rotate(0deg);
        transition: transform 120ms ease;
        flex: 0 0 auto;
      }
      .eviBtnV3[aria-expanded="true"] .eviCaretV3 { transform: rotate(90deg); }

      .eviLabelV3 {
        opacity: 0.92;
        white-space: nowrap;
      }

      /* Body-level popover */
      .eviPopV3 {
        position: fixed;
        z-index: 2147483647;
        display: none;
        max-width: min(920px, calc(100vw - 24px));
        width: 720px; /* will clamp down on small viewports */
        padding: 10px 12px;
        border-radius: 12px;
        background: rgba(0,0,0,0.92);
        border: 1px solid rgba(255,255,255,0.14);
        box-shadow: 0 12px 40px rgba(0,0,0,0.35);
      }
      .eviPopV3[data-open="1"] { display: block; }

      .eviPopV3 pre {
        margin: 0;
        white-space: pre-wrap;
        word-break: break-word;
        font: 12px ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, "Liberation Mono", "Courier New", monospace;
        line-height: 1.35;
        color: rgba(255,255,255,0.92);
      }
    `;
    document.head.appendChild(style);
  }

  function ensurePopover() {
    if (pop) return;
    pop = document.createElement("div");
    pop.className = "eviPopV3";
    pop.setAttribute("data-open", "0");
    pop.innerHTML = `<pre></pre>`;
    popPre = pop.querySelector("pre");
    document.body.appendChild(pop);
  }

  function decodeHtmlEntities(s) {
    const t = document.createElement("textarea");
    t.innerHTML = String(s || "");
    return t.value;
  }

  function looksJson(s) {
    const t = String(s || "").trim();
    return (t.startsWith("{") && t.endsWith("}")) || (t.startsWith("[") && t.endsWith("]"));
  }

  function tryPrettyJson(s) {
    try {
      const obj = JSON.parse(String(s));
      return JSON.stringify(obj, null, 2);
    } catch (_) {
      return "";
    }
  }

  function formatKeyValueText(s) {
    let t = String(s || "").trim();
    if (!t) return "";

    if (t.includes("\n")) return t;

    if (t.includes(";")) {
      return t.split(";").map(x => x.trim()).filter(Boolean).join("\n");
    }

    if (t.includes(",") && (t.includes("=") || t.includes("roles/") || t.includes("source="))) {
      return t.split(",").map(x => x.trim()).filter(Boolean).join("\n");
    }

    if (t.includes("=") && t.includes(" ")) {
      const parts = t.split(/\s+/).map(x => x.trim()).filter(Boolean);
      if (parts.length >= 3 && parts.every(p => p.includes("=") || p.includes("roles/"))) {
        return parts.join("\n");
      }
    }

    return t;
  }

  function formatEvidence(full) {
    const raw = String(full || "").trim();
    if (!raw) return "(no evidence)";

    if (looksJson(raw)) {
      const pretty = tryPrettyJson(raw);
      if (pretty) return pretty;
    }

    if (raw.startsWith("{") || raw.startsWith("[")) {
      const pretty = tryPrettyJson(raw);
      if (pretty) return pretty;
    }

    return formatKeyValueText(raw);
  }

  function closePopover() {
    if (!pop) return;
    pop.setAttribute("data-open", "0");
    popOpen = false;
    if (currentAnchor && currentAnchor.setAttribute) {
      currentAnchor.setAttribute("aria-expanded", "false");
    }
    currentAnchor = null;
  }

  function clamp(v, lo, hi) {
    return Math.max(lo, Math.min(hi, v));
  }

  function openPopover(anchorBtn, text) {
    ensurePopover();

    popPre.textContent = String(text || "");

    // Mark state
    pop.setAttribute("data-open", "1");
    popOpen = true;

    if (currentAnchor && currentAnchor !== anchorBtn) {
      currentAnchor.setAttribute("aria-expanded", "false");
    }
    currentAnchor = anchorBtn;
    anchorBtn.setAttribute("aria-expanded", "true");

    // Position: below anchor, clamp to viewport
    // We need dimensions, so briefly show then measure
    pop.style.left = "-9999px";
    pop.style.top = "-9999px";

    // Force layout
    const a = anchorBtn.getBoundingClientRect();
    const p = pop.getBoundingClientRect();

    const pad = 12;
    const gap = 8;

    // Default below-left aligned
    let x = a.left;
    let y = a.bottom + gap;

    // If off right, shift left
    x = clamp(x, pad, window.innerWidth - p.width - pad);

    // If off bottom, try above
    if (y + p.height > window.innerHeight - pad) {
      const yAbove = a.top - gap - p.height;
      if (yAbove >= pad) y = yAbove;
      else y = clamp(y, pad, window.innerHeight - p.height - pad);
    }

    pop.style.left = `${Math.round(x)}px`;
    pop.style.top = `${Math.round(y)}px`;
  }

  function upgradeEvidenceCells() {
    const table = document.getElementById("tbl");
    if (!table) return;

    const rows = table.querySelectorAll("tbody tr");
    rows.forEach((tr) => {
      const tds = tr.querySelectorAll("td");
      if (!tds || tds.length < 7) return;

      const td = tds[6]; // Evidence col
      if (!td) return;

      // If already v3, skip
      if (td.querySelector(".eviBtnV3")) return;

      const fullRaw = td.getAttribute("title") || "";
      const full = decodeHtmlEntities(fullRaw);
      td.removeAttribute("title"); // kill hover tooltip

      td.innerHTML = "";

      const btn = document.createElement("button");
      btn.type = "button";
      btn.className = "eviBtnV3";
      btn.setAttribute("aria-expanded", "false");

      const caret = document.createElement("span");
      caret.className = "eviCaretV3";

      const label = document.createElement("span");
      label.className = "eviLabelV3";
      label.textContent = "Evidence";

      btn.appendChild(caret);
      btn.appendChild(label);

      btn.addEventListener("click", (ev) => {
        ev.stopPropagation();
        const isOpen = popOpen && currentAnchor === btn;
        if (isOpen) {
          closePopover();
          return;
        }
        openPopover(btn, formatEvidence(full));
      });

      td.appendChild(btn);
    });
  }

  // Close on outside click, ESC, scroll, resize
  function bindGlobalClosers() {
    if (window.__evidenceDropdownV3ClosersBound) return;
    window.__evidenceDropdownV3ClosersBound = true;

    document.addEventListener("click", (ev) => {
      if (!popOpen) return;
      const t = ev.target;
      if (pop && (pop === t || pop.contains(t))) return;
      if (currentAnchor && (currentAnchor === t || currentAnchor.contains(t))) return;
      closePopover();
    }, true);

    window.addEventListener("keydown", (ev) => {
      if (ev.key === "Escape") closePopover();
    });

    document.addEventListener("scroll", () => {
      if (popOpen) closePopover();
    }, true);

    window.addEventListener("resize", () => {
      if (popOpen) closePopover();
    });
  }

  // Wrap setTable so every render upgrades evidence cells after rebuild
  const prevSetTable = window.setTable;
  window.setTable = function wrappedSetTableV3(findings) {
    if (typeof prevSetTable === "function") prevSetTable(findings);
    injectStyleOnce();
    ensurePopover();
    upgradeEvidenceCells();
    bindGlobalClosers();
  };

  window.addEventListener("DOMContentLoaded", () => {
    injectStyleOnce();
    ensurePopover();
    upgradeEvidenceCells();
    bindGlobalClosers();
  });
})();


/* =========================================================
   __FINDINGS_SORT_FILTER_V1__
   Adds search, filters, sortable headers.
   Safe wrapper around existing window.setTable.
========================================================= */
(function findingsSortFilterV1() {
  if (window.__findingsSortFilterV1Installed) return;
  window.__findingsSortFilterV1Installed = true;

  const LS_KEY = "gcp_auditor_findings_sort_filter_v1";

  const state = {
    q: "",
    risk: "ALL",
    category: "ALL",
    status: "ALL",
    sortKey: "risk",
    sortDir: "asc"
  };

  function loadState() {
    try {
      const raw = localStorage.getItem(LS_KEY);
      if (!raw) return;
      const obj = JSON.parse(raw);
      if (obj && typeof obj === "object") Object.assign(state, obj);
    } catch (_) {}
  }

  function saveState() {
    try { localStorage.setItem(LS_KEY, JSON.stringify(state)); } catch (_) {}
  }

  function norm(s){ return String(s||"").toLowerCase().trim(); }
  function baseRisk(r){ return String(r||"").split("+")[0] || ""; }

  function getVal(f,k){
    if(!f) return "";
    if(k==="project") return f.project_id||"";
    if(k==="category") return f.category||"";
    if(k==="issue") return f.why_finding||f.rule||"";
    if(k==="resource") return (f.resource_type||"")+":"+(f.resource_name||"");
    if(k==="status") return f.status||"";
    if(k==="risk") return f.risk_level||"";
    return "";
  }

  function matches(f){
    if(state.risk!=="ALL" && baseRisk(f.risk_level)!==state.risk) return false;
    if(state.category!=="ALL" && f.category!==state.category) return false;
    if(state.status!=="ALL" && f.status!==state.status) return false;

    const q = norm(state.q);
    if(!q) return true;

    const hay = [
      getVal(f,"project"),
      getVal(f,"category"),
      getVal(f,"issue"),
      getVal(f,"resource"),
      getVal(f,"status"),
      getVal(f,"risk"),
      f.rule||"",
      f.resource_type||"",
      f.resource_name||""
    ].map(norm).join(" | ");

    return hay.includes(q);
  }

  function cmp(a,b,key){
    if(key==="risk"){
      const ra = typeof riskKey==="function" ? riskKey(a.risk_level) : 99;
      const rb = typeof riskKey==="function" ? riskKey(b.risk_level) : 99;
      return ra-rb;
    }
    return String(getVal(a,key)).localeCompare(String(getVal(b,key)));
  }

  function apply(findings){
    const filtered = (findings||[]).filter(matches);
    const sorted = [...filtered].sort((a,b)=>{
      const c = cmp(a,b,state.sortKey);
      return state.sortDir==="desc" ? -c : c;
    });
    return {filteredCount:filtered.length,out:sorted};
  }

  function injectStyle(){
    if(document.getElementById("__ffStyle")) return;
    const s=document.createElement("style");
    s.id="__ffStyle";
    s.textContent=`
      .ffBar{margin:10px 0;display:flex;flex-wrap:wrap;gap:10px}
      .ffBar input,.ffBar select{
        padding:6px 8px;border-radius:8px;
        border:1px solid rgba(255,255,255,0.1);
        background:rgba(255,255,255,0.03);
        color:inherit
      }
      #tbl thead th.sortable{cursor:pointer}
      #tbl thead th .arrow{margin-left:6px;font-size:11px;opacity:0.7}
    `;
    document.head.appendChild(s);
  }

  function ensureControls(findings){
    const table=document.getElementById("tbl");
    if(!table) return;

    if(!document.getElementById("ffBar")){
      const bar=document.createElement("div");
      bar.id="ffBar";
      bar.className="ffBar";
      bar.innerHTML=`
        <input id="ffQ" placeholder="Search...">
        <select id="ffRisk">
          <option value="ALL">Risk: All</option>
          <option>CRITICAL</option>
          <option>HIGH</option>
          <option>MEDIUM</option>
          <option>LOW</option>
          <option>INFO</option>
        </select>
        <select id="ffCategory"><option value="ALL">Category: All</option></select>
        <select id="ffStatus"><option value="ALL">Status: All</option></select>
        <button id="ffClear">Clear</button>
      `;
      table.parentElement.insertBefore(bar,table);

      const q=document.getElementById("ffQ");
      const r=document.getElementById("ffRisk");
      const c=document.getElementById("ffCategory");
      const s=document.getElementById("ffStatus");
      const clr=document.getElementById("ffClear");

      q.value=state.q||"";
      r.value=state.risk||"ALL";

      q.oninput=()=>{state.q=q.value;saveState();renderFindings(lastData);}
      r.onchange=()=>{state.risk=r.value;saveState();renderFindings(lastData);}
      c.onchange=()=>{state.category=c.value;saveState();renderFindings(lastData);}
      s.onchange=()=>{state.status=s.value;saveState();renderFindings(lastData);}
      clr.onclick=()=>{
        state.q="";state.risk="ALL";state.category="ALL";state.status="ALL";
        state.sortKey="risk";state.sortDir="asc";
        saveState();renderFindings(lastData);
      };
    }

    const cats=[...new Set(findings.map(f=>f.category).filter(Boolean))].sort();
    const sts=[...new Set(findings.map(f=>f.status).filter(Boolean))].sort();

    const catSel=document.getElementById("ffCategory");
    const stSel=document.getElementById("ffStatus");

    catSel.innerHTML=`<option value="ALL">Category: All</option>`+
      cats.map(x=>`<option>${x}</option>`).join("");

    stSel.innerHTML=`<option value="ALL">Status: All</option>`+
      sts.map(x=>`<option>${x}</option>`).join("");

    catSel.value=state.category||"ALL";
    stSel.value=state.status||"ALL";

    const colMap={0:"project",1:"category",2:"issue",3:"resource",4:"status",5:"risk"};

    table.querySelectorAll("thead th").forEach((th,i)=>{
      const key=colMap[i];
      if(!key) return;
      if(th.dataset.bound) return;
      th.dataset.bound="1";
      th.classList.add("sortable");
      const label=th.textContent;
      th.innerHTML=`${label}<span class="arrow"></span>`;
      th.onclick=()=>{
        if(state.sortKey===key){
          state.sortDir=state.sortDir==="asc"?"desc":"asc";
        }else{
          state.sortKey=key;state.sortDir="asc";
        }
        saveState();
        renderFindings(lastData);
      };
    });
  }

  const prev=window.setTable;

  window.setTable=function(findings){
    injectStyle();
    loadState();
    ensureControls(findings||[]);
    const {filteredCount,out}=apply(findings||[]);
    if(typeof prev==="function") prev(out);

    document.querySelectorAll("#tbl thead th").forEach((th,i)=>{
      const colMap={0:"project",1:"category",2:"issue",3:"resource",4:"status",5:"risk"};
      const key=colMap[i];
      const arrow=th.querySelector(".arrow");
      if(!arrow) return;
      arrow.textContent=(key===state.sortKey)?(state.sortDir==="asc"?"▲":"▼"):"";
    });
  };

})();

/* =========================================================
   Findings Filter Custom Dropdown
   - Styles the dropdown menu (native select menus ignore CSS)
   - Keeps existing logic by syncing to hidden <select> + dispatch change
========================================================= */
(function findingsCustomDropdown() {
  if (window.__ffCustomDropdownInstalled) return;
  window.__ffCustomDropdownInstalled = true;

  function closeAll(except) {
    document.querySelectorAll(".ffSelect[data-open='1']").forEach(w => {
      if (except && w === except) return;
      w.setAttribute("data-open", "0");
    });
  }

  function buildDropdownForSelect(sel) {
    if (!sel || sel.dataset.ffBuilt === "1") return;
    sel.dataset.ffBuilt = "1";

    // mark native select as hidden
    sel.classList.add("ffNativeHidden");

    const wrap = document.createElement("div");
    wrap.className = "ffSelect";
    wrap.setAttribute("data-open", "0");

    const btn = document.createElement("button");
    btn.type = "button";
    btn.className = "ffSelectBtn";

    const label = document.createElement("span");
    label.className = "ffSelectLabel";

    const caret = document.createElement("span");
    caret.className = "ffCaret";

    btn.appendChild(label);
    btn.appendChild(caret);

    const menu = document.createElement("div");
    menu.className = "ffMenu";

    function renderMenu() {
      menu.innerHTML = "";
      const cur = sel.value;

      [...sel.options].forEach(opt => {
        const div = document.createElement("div");
        div.className = "ffOpt";
        div.textContent = opt.textContent;
        div.setAttribute("data-value", opt.value);
        div.setAttribute("aria-selected", opt.value === cur ? "true" : "false");

        div.addEventListener("click", () => {
          sel.value = opt.value;
          sel.dispatchEvent(new Event("change", { bubbles: true }));
          syncFromSelect();
          wrap.setAttribute("data-open", "0");
        });

        menu.appendChild(div);
      });
    }

    function syncFromSelect() {
      const curOpt = sel.options[sel.selectedIndex];
      label.textContent = curOpt ? curOpt.textContent : "";
      renderMenu();
    }

    btn.addEventListener("click", (ev) => {
      ev.preventDefault();
      const open = wrap.getAttribute("data-open") === "1";
      if (open) {
        wrap.setAttribute("data-open", "0");
      } else {
        closeAll(wrap);
        wrap.setAttribute("data-open", "1");
      }
    });

    // Close on outside click / escape
    document.addEventListener("click", (ev) => {
      if (!wrap.contains(ev.target)) wrap.setAttribute("data-open", "0");
    });
    document.addEventListener("keydown", (ev) => {
      if (ev.key === "Escape") wrap.setAttribute("data-open", "0");
    });

    // Insert custom dropdown right after the select
    sel.parentElement.insertBefore(wrap, sel.nextSibling);
    wrap.appendChild(btn);
    wrap.appendChild(menu);

    // Keep label/menu updated if options change later (category/status repop)
    const mo = new MutationObserver(() => syncFromSelect());
    mo.observe(sel, { childList: true, subtree: true, attributes: true });

    sel.addEventListener("change", syncFromSelect);

    // Initial paint
    syncFromSelect();
  }

  function initWhenReady() {
    const bar = document.getElementById("ffBar");
    if (!bar) return;

    // Build for the 3 filter selects if present
    buildDropdownForSelect(document.getElementById("ffRisk"));
    buildDropdownForSelect(document.getElementById("ffCategory"));
    buildDropdownForSelect(document.getElementById("ffStatus"));
  }

  window.addEventListener("DOMContentLoaded", () => {
    initWhenReady();
    // in case filter bar is injected after DOMContentLoaded
    setTimeout(initWhenReady, 50);
    setTimeout(initWhenReady, 250);
  });
})();

