/* FeedVault front-end */

const $ = (sel) => document.querySelector(sel);

const esc = (s) =>
  String(s ?? "").replace(/[&<>"']/g, (c) => ({
    "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;",
  })[c]);

async function json(url, opts) {
  const res = await fetch(url, opts);
  let data = {};
  try { data = await res.json(); } catch (_) { /* empty body */ }
  return { status: res.status, data };
}

async function refresh() {
  await Promise.all([renderStats(), renderFeeds(), renderEvents()]);
}

async function renderStats() {
  const { data } = await json("/api/stats");
  $("#stats").innerHTML = `
    <span><strong>${data.feeds}</strong> subscriptions</span>
    <span><strong>${data.categories}</strong> categories</span>
    <span><strong>${data.events}</strong> events</span>`;
}

async function renderFeeds() {
  const { data } = await json("/api/feeds");
  const tbody = $("#feed-rows");
  if (!data.length) {
    tbody.innerHTML = `<tr><td colspan="5" class="empty">No subscriptions yet — add one below or import an OPML file.</td></tr>`;
    return;
  }
  tbody.innerHTML = data.map((f) => `
    <tr>
      <td>${esc(f.title)}</td>
      <td><a href="${esc(f.url)}" target="_blank" rel="noopener noreferrer">${esc(f.url)}</a></td>
      <td><span class="cat">${esc(f.category)}</span></td>
      <td class="muted">${esc(f.created_at)}</td>
      <td class="actions">
        <button class="small" data-check="${f.id}">Check</button>
        <button class="small danger" data-del="${f.id}">Delete</button>
      </td>
    </tr>`).join("");
}

async function renderEvents() {
  const { data } = await json("/api/events");
  $("#events").innerHTML = data.map((e) => `
    <li><span class="kind">${esc(e.kind)}</span>
        ${esc(e.detail)}
        <span class="muted">${esc(e.created_at)}</span></li>`).join("")
    || `<li class="empty">Nothing logged yet.</li>`;
}

/* add form */

$("#add-form").addEventListener("submit", async (ev) => {
  ev.preventDefault();
  const form = ev.target;
  const { status, data } = await json("/api/feeds", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(Object.fromEntries(new FormData(form))),
  });
  if (status !== 201) { alert(data.error || "failed"); return; }
  form.reset();
  refresh();
});

/* table actions (event delegation) */

$("#feed-rows").addEventListener("click", async (ev) => {
  const btn = ev.target.closest("button");
  if (!btn) return;
  if (btn.dataset.del) {
    await json(`/api/feeds/${btn.dataset.del}`, { method: "DELETE" });
    refresh();
  } else if (btn.dataset.check) {
    btn.disabled = true;
    const { data } = await json(`/api/feeds/${btn.dataset.check}/check`, { method: "POST" });
    btn.disabled = false;
    refresh();
    if (data.status) alert(data.status);
  }
});

/* OPML import */

$("#opml-file").addEventListener("change", async (ev) => {
  const file = ev.target.files[0];
  if (file) $("#opml").value = await file.text();
});

$("#import-btn").addEventListener("click", async () => {
  const text = $("#opml").value.trim();n  const out = $("#import-result");
  if (!text) { out.textContent = "Paste an OPML document first."; return; }
  out.textContent = "Importing…";
  const { status, data } = await json("/api/import", {
    method: "POST",
    headers: { "Content-Type": "application/xml" },
    body: text,
  });
  out.textContent = JSON.stringify(data, null, 2);
  refresh();
});

refresh();
