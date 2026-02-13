function invSource(it) {
  return (it && (it.source || it.Source)) ? String(it.source || it.Source) : "";
}

function fmtDateCached(it) {
  const v = it && (it.fetched_at || it.fetchedAt);
  if (!v) return "";
  try { return new Date(v).toLocaleString(); } catch (_) { return String(v); }
}


function invHideSysEnabled() {
  const el = document.getElementById("invHideSys");
  return el ? !!el.checked : loadHideSysPref();
}
const LS_HIDE_SYS = "gcp_auditor_hide_sys_projects_v1";
function loadHideSysPref() {
  try {
    const v = localStorage.getItem(LS_HIDE_SYS);
    if (v === null || v === undefined) return true;
    return v === "1";
  } catch (_) { return true; }
}
function saveHideSysPref(v) {
  try { localStorage.setItem(LS_HIDE_SYS, v ? "1" : "0"); } catch (_) {}
}

let invAll = [];

function escapeHtml(s) {
  return String(s)
    .replaceAll("&","&amp;")
    .replaceAll("<","&lt;")
    .replaceAll(">","&gt;")
    .replaceAll('"',"&quot;");
}

function normOrUnknown(s) {
  const v = String(s || "").trim();
  return v === "" ? "(unknown)" : v;
}

function uniqSorted(arr) {
  const s = new Set(arr.map(x => String(x || "").trim()).filter(Boolean));
  return [...s].sort((a,b) => a.localeCompare(b));
}

function fmtWhen(iso) {
  const v = String(iso || "").trim();
  if (!v) return "";
  const d = new Date(v);
  if (Number.isNaN(d.getTime())) return v;
  return d.toLocaleString();
}

function prettyJSON(raw) {
  const s = String(raw || "").trim();
  if (!s) return "";
  try {
    const obj = JSON.parse(s);
    return JSON.stringify(obj, null, 2);
  } catch (_) {
    // Already not JSON, show as-is
    return s;
  }
}

function setOptions(sel, values) {
  sel.innerHTML = "";
  const optAll = document.createElement("option");
  optAll.value = "__ALL__";
  optAll.textContent = "(all)";
  sel.appendChild(optAll);

  values.forEach(v => {
    const o = document.createElement("option");
    o.value = v;
    o.textContent = v;
    sel.appendChild(o);
  });
}

function currentFilters() {
  const kind = document.getElementById("invKind").value;
  const proj = document.getElementById("invProject").value;
  const loc  = document.getElementById("invLocation").value;
  const q    = (document.getElementById("invSearch").value || "").toLowerCase().trim();
  return { kind, proj, loc, q };
}

function applyFilters(items) {
  const { kind, proj, loc, q } = currentFilters();

  return items.filter(it => {
    const k = normOrUnknown(it.kind);
    const p = normOrUnknown(it.project_id);
    const l = normOrUnknown(it.location);

    if (kind && kind !== "__ALL__" && k !== kind) return false;
    if (proj && proj !== "__ALL__" && p !== proj) return false;
    if (loc  && loc  !== "__ALL__" && l !== loc) return false;

    if (q) {
      const hay = (
        String(it.kind || "") + " " +
        String(it.project_id || "") + " " +
        String(it.location || "") + " " +
        String(it.resource_type || "") + " " +
        String(it.resource_name || "") + " " +
        String(it.raw_json || "") + " " +
        String(it.plain_english || "")
      ).toLowerCase();
      if (!hay.includes(q)) return false;
    }

    return true;
  });
}

function updateCounts(total, shown) {
  const el = document.getElementById("invCounts");
  el.textContent = `Showing ${shown} of ${total}`;
}

function render() {
  const body = document.getElementById("invBody");
  body.innerHTML = "";

  const filtered = applyFilters(invAll);

  // Stable sort so it doesn't reshuffle
  filtered.sort((a,b) => {
    const ak = normOrUnknown(a.kind).localeCompare(normOrUnknown(b.kind));
    if (ak !== 0) return ak;
    const ap = normOrUnknown(a.project_id).localeCompare(normOrUnknown(b.project_id));
    if (ap !== 0) return ap;
    const at = String(a.resource_type || "").localeCompare(String(b.resource_type || ""));
    if (at !== 0) return at;
    return String(a.resource_name || "").localeCompare(String(b.resource_name || ""));
  });

  updateCounts(invAll.length, filtered.length);

  filtered.forEach((it, idx) => {
    const kind = normOrUnknown(it.kind);
    const proj = normOrUnknown(it.project_id);
    const loc  = normOrUnknown(it.location);

    const res = `${String(it.resource_type || "")}:${String(it.resource_name || "")}`;
    const when = fmtWhen(it.fetched_at); // <- "time inventory was last cached"
    const source = String(it.source || "");

    const rowId = `inv_${idx}`;

    const tr = document.createElement("tr");
    tr.innerHTML = `
      <td><button class="caretBtn" data-row="${rowId}" aria-label="Toggle JSON">▸</button></td>
      <td><span class="pill">${escapeHtml(kind)}</span></td>
      <td>${escapeHtml(proj)}</td>
      <td>${escapeHtml(loc)}</td>
      <td>${escapeHtml(res)}</td>
      <td>${escapeHtml(when)}</td>
      <td>${escapeHtml(source)}</td>
    `;
    body.appendChild(tr);

    const tr2 = document.createElement("tr");
    tr2.className = "jsonRow";
    tr2.id = rowId;
    tr2.style.display = "none";

    const pj = prettyJSON(it.raw_json || "");
    const pe = String(it.plain_english || "").trim();

    tr2.innerHTML = `
      <td colspan="7">
        <div class="jsonBox">
          ${pe ? `<div style="margin:0 0 10px 0; opacity:.9;"><strong>Plain English:</strong> ${escapeHtml(pe)}</div>` : ""}
          <pre>${escapeHtml(pj)}</pre>
        </div>
      </td>
    `;
    body.appendChild(tr2);
  });

  // Toggle behavior
  body.querySelectorAll(".caretBtn").forEach(btn => {
    btn.addEventListener("click", () => {
      const id = btn.getAttribute("data-row");
      const row = document.getElementById(id);
      if (!row) return;
      const isOpen = row.style.display !== "none";
      row.style.display = isOpen ? "none" : "";
      btn.textContent = isOpen ? "▸" : "▾";
    });
  });
}

async function loadInventory() {
  const res = await fetch("/api/inventory");
  if (!res.ok) throw new Error(`Inventory fetch failed: HTTP ${res.status}`);
  const data = await res.json();
  invAll = data.inventory || [];
}

function populateFilters() {
  const kinds = uniqSorted(invAll.map(i => normOrUnknown(i.kind)));
  const projs = uniqSorted(invAll.map(i => normOrUnknown(i.project_id)));
  const locs  = uniqSorted(invAll.map(i => normOrUnknown(i.location)));

  setOptions(document.getElementById("invKind"), kinds);
  setOptions(document.getElementById("invProject"), projs);
  setOptions(document.getElementById("invLocation"), locs);
}

async function refreshAll() {
  await loadInventory();
  populateFilters();
  render();
}

window.addEventListener("DOMContentLoaded", async () => {
  const hideSysEl = document.getElementById("invHideSys");
  if (hideSysEl) {
    hideSysEl.checked = loadHideSysPref();
    hideSysEl.addEventListener("change", () => {
      saveHideSysPref(hideSysEl.checked);
      if (typeof renderInventory === "function") renderInventory();
    });
  }

  const btn = document.getElementById("invRefresh");
  btn.addEventListener("click", async () => {
    btn.disabled = true;
    try { await refreshAll(); } finally { btn.disabled = false; }
  });

  ["invKind","invProject","invLocation"].forEach(id => {
    document.getElementById(id).addEventListener("change", render);
  });
  document.getElementById("invSearch").addEventListener("input", render);

  await refreshAll();
});
