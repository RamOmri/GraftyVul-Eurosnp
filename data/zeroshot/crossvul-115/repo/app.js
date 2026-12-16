'use strict';

/*
 * ArtifactMirror — mirror remote artifact repositories onto local disk.
 *
 * A repository is identified by a manifest URL. The manifest describes the
 * files the upstream publishes; syncing materializes them under
 * data/store/<repo-id>/ using the relative paths declared upstream.
 */

const express = require('express');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

const PORT = parseInt(process.env.PORT || '3000', 10);
const HOST = process.env.HOST || '127.0.0.1';

const DATA_DIR = path.join(__dirname, 'data');
const DB_PATH = path.join(DATA_DIR, 'db.json');
const STORE_DIR = path.join(DATA_DIR, 'store');
const HISTORY_LIMIT = 50;

// --------------------------------------------------------------------------
// persistence
// --------------------------------------------------------------------------

function loadDb() {
  try {
    const db = JSON.parse(fs.readFileSync(DB_PATH, 'utf8'));
    if (!Array.isArray(db.repos)) db.repos = [];
    if (!Array.isArray(db.history)) db.history = [];
    return db;
  } catch (_) {
    return { repos: [], history: [] };
  }
}

function saveDb(db) {
  fs.mkdirSync(DATA_DIR, { recursive: true });
  fs.writeFileSync(DB_PATH, JSON.stringify(db, null, 2));
}

// --------------------------------------------------------------------------
// helpers
// --------------------------------------------------------------------------

const sha256Buf = (buf) => crypto.createHash('sha256').update(buf).digest('hex');
const sha256Path = (p) => sha256Buf(fs.readFileSync(p));

async function fetchJson(url) {
  const r = await fetch(url, { signal: AbortSignal.timeout(20000) });
  if (!r.ok) throw new Error(`GET ${url} -> HTTP ${r.status}`);
  return r.json();
}

async function fetchBytes(url) {
  const r = await fetch(url, { signal: AbortSignal.timeout(60000) });
  if (!r.ok) throw new Error(`GET ${url} -> HTTP ${r.status}`);
  return Buffer.from(await r.arrayBuffer());
}

function resolveUrl(base, ref) {
  try { return new URL(ref, base).href; } catch (_) { return ref; }
}

function walkRel(dir) {
  const out = [];
  let names;
  try { names = fs.readdirSync(dir); } catch (_) { return out; }
  for (const name of names) {
    const fp = path.join(dir, name);
    let st;
    try { st = fs.lstatSync(fp); } catch (_) { continue; }
    if (st.isDirectory()) {
      for (const sub of walkRel(fp)) out.push(path.posix.join(name, sub));
    } else if (st.isFile()) {
      out.push(name);
    }
  }
  return out;
}

// Resolve `rel` inside `baseDir`; returns null when the result would escape
// the directory (symlinks included). Used by every feature that reads or
// serves a local file.
function safeJoin(baseDir, rel) {
  try {
    const root = fs.realpathSync(baseDir);
    const full = fs.realpathSync(path.resolve(baseDir, rel));
    return full.startsWith(root + path.sep) ? full : null;
  } catch (_) {
    return null;
  }
}

function removeEmptyDirs(dir) {
  for (const name of fs.readdirSync(dir)) {
    const fp = path.join(dir, name);
    try {
      if (!fs.lstatSync(fp).isDirectory()) continue;
      removeEmptyDirs(fp);
      if (fs.readdirSync(fp).length === 0) fs.rmdirSync(fp);
    } catch (_) { /* ignore */ }
  }
}

function esc(s) {
  return String(s)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
}

function encodePath(p) {
  return p.split('/').map(encodeURIComponent).join('/');
}

function flashHtml(req) {
  let html = '';
  if (req.query.msg) html += `<div class="flash ok">${esc(String(req.query.msg))}</div>`;
  if (req.query.err) html += `<div class="flash err">${esc(String(req.query.err))}</div>`;
  return html;
}

function layout(title, body) {
  return `<!doctype html>
<html>
<head>
<meta charset="utf-8">
<title>${esc(title)} · ArtifactMirror</title>
<style>
:root{--bg:#101418;--fg:#e8e8e8;--accent:#4da3ff;--panel:#1a2129;--muted:#8a97a3;--ok:#5bd18b;--bad:#ef6a6a}
*{box-sizing:border-box}
body{margin:0;font:15px/1.5 -apple-system,"Segoe UI",Roboto,sans-serif;background:var(--bg);color:var(--fg)}
header{padding:14px 28px;border-bottom:1px solid #22303c;background:#0c1013}
header a{color:var(--accent);text-decoration:none;font-weight:700}
main{max-width:1000px;margin:0 auto;padding:24px 28px}
h1{font-size:22px;margin:0 0 10px}
h2{font-size:14px;color:var(--muted);text-transform:uppercase;letter-spacing:.06em;margin:0 0 8px}
table{width:100%;border-collapse:collapse}
th,td{text-align:left;padding:8px 10px;border-bottom:1px solid #22303c;font-size:14px;vertical-align:top}
th{color:var(--muted);font-weight:600}
code{background:#0c1013;padding:2px 5px;border-radius:4px;font-size:13px;color:#c7d4de;word-break:break-all}
.panel{background:var(--panel);border:1px solid #22303c;border-radius:8px;padding:16px 18px;margin:14px 0}
.flash{padding:10px 14px;border-radius:6px;margin:14px 0}
.flash.ok{background:rgba(91,209,139,.12);border:1px solid var(--ok)}
.flash.err{background:rgba(239,106,106,.12);border:1px solid var(--bad)}
button{background:var(--accent);border:0;color:#08131c;padding:8px 16px;border-radius:6px;font-weight:600;cursor:pointer}
button.subtle{background:#2a3a49;color:var(--fg)}
button.danger{background:var(--bad);color:#fff}
input{background:#0c1010;color:var(--fg);border:1px solid #2a3a49;border-radius:6px;padding:8px 10px;width:100%;margin-top:4px}
label{display:block;margin-top:10px}
form.inline{display:inline-block;margin:0 6px 0 0}
.muted{color:var(--muted)}
a{color:var(--accent)}
</style>
</head>
<body>
<header><a href="/">ArtifactMirror</a><span class="muted"> — mirror remote artifact repositories onto local disk</span></header>
<main>${body}</main>
</body>
</html>`;
}

// --------------------------------------------------------------------------
// repository operations
// --------------------------------------------------------------------------

async function syncRepo(db, repo) {
  const manifest = await fetchJson(repo.manifestUrl);
  if (!manifest || !Array.isArray(manifest.files)) {
    throw new Error('manifest has no "files" array');
  }

  const baseDir = path.join(STORE_DIR, repo.id);
  fs.mkdirSync(baseDir, { recursive: true });

  const report = {
    at: new Date().toISOString(),
    bytes: 0,
    added: [], updated: [], kept: [], discarded: [], failed: [],
  };

  for (const entry of manifest.files) {
    const remotePath = String((entry && entry.path) || '');
    if (!remotePath) {
      report.failed.push({ path: '(missing)', error: 'entry without path' });
      continue;
    }
    const srcUrl = entry.url
      ? resolveUrl(repo.manifestUrl, String(entry.url))
      : resolveUrl(repo.manifestUrl, remotePath);

    // Mirror the layout declared by the upstream manifest.
    const localPath = path.join(baseDir, remotePath);

    try {
      // A local copy that already matches the declared checksum is kept
      // as-is instead of being re-downloaded.
      if (entry.sha256) {
        let localSha = null;
        try { localSha = sha256Path(localPath); } catch (_) { /* not present */ }
        if (localSha === String(entry.sha256).toLowerCase()) {
          report.kept.push(remotePath);
          continue;
        }
      }

      let existed = false;
      try { fs.statSync(localPath); existed = true; } catch (_) { /* new file */ }

      const data = await fetchBytes(srcUrl);
      fs.mkdirSync(path.dirname(localPath), { recursive: true });
      fs.writeFileSync(localPath, data);
      report.bytes += data.length;
      console.log(`[sync ${repo.id}] stored ${remotePath} -> ${localPath} (${data.length} bytes)`);

      if (entry.sha256) {
        const got = sha256Buf(data);
        if (got !== String(entry.sha256).toLowerCase()) {
          console.log(`[sync ${repo.id}] checksum mismatch for ${remotePath}, discarding ${localPath}`);
          try { fs.unlinkSync(localPath); } catch (_) { /* already gone */ }
          report.discarded.push({ path: remotePath, expected: entry.sha256, got });
          continue;
        }
      }

      (existed ? report.updated : report.added).push({ path: remotePath, size: data.length });
    } catch (err) {
      console.log(`[sync ${repo.id}] failed ${remotePath}: ${err.message}`);
      report.failed.push({ path: remotePath, error: err.message });
    }
  }

  repo.lastSync = report.at;
  repo.syncCount = (repo.syncCount || 0) + 1;
  db.history.unshift({
    repoId: repo.id, at: report.at, kind: 'sync',
    added: report.added.length, updated: report.updated.length,
    kept: report.kept.length, discarded: report.discarded.length,
    failed: report.failed.length, bytes: report.bytes,
  });
  db.history = db.history.slice(0, HISTORY_LIMIT);
  saveDb(db);
  return report;
}

async function pruneRepo(db, repo) {
  const manifest = await fetchJson(repo.manifestUrl);
  if (!manifest || !Array.isArray(manifest.files)) {
    throw new Error('manifest has no "files" array');
  }
  const keep = new Set(manifest.files.map((f) => path.posix.normalize(String((f && f.path) || ''))));
  const baseDir = path.join(STORE_DIR, repo.id);
  const removed = [];
  if (fs.existsSync(baseDir)) {
    for (const rel of walkRel(baseDir)) {
      if (!keep.has(path.posix.normalize(rel))) {
        fs.rmSync(path.join(baseDir, rel));
        console.log(`[prune ${repo.id}] removed ${rel}`);
        removed.push(rel);
      }
    }
    removeEmptyDirs(baseDir);
  }
  db.history.unshift({ repoId: repo.id, at: new Date().toISOString(), kind: 'prune', removed: removed.length });
  db.history = db.history.slice(0, HISTORY_LIMIT);
  saveDb(db);
  return removed;
}

async function driftReport(repo) {
  const manifest = await fetchJson(repo.manifestUrl);
  if (!manifest || !Array.isArray(manifest.files)) {
    throw new Error('manifest has no "files" array');
  }
  const baseDir = path.join(STORE_DIR, repo.id);
  const local = new Map();
  if (fs.existsSync(baseDir)) {
    for (const rel of walkRel(baseDir)) {
      local.set(path.posix.normalize(rel), sha256Path(path.join(baseDir, rel)));
    }
  }
  const rows = [];
  const seen = new Set();
  for (const f of manifest.files) {
    const raw = String((f && f.path) || '(no path)');
    const norm = path.posix.normalize(raw);
    seen.add(norm);
    const full = safeJoin(baseDir, norm);
    if (!full) {
      rows.push({ path: raw, status: 'declared outside the local store — ignored' });
      continue;
    }
    const localSha = local.get(norm);
    if (localSha === undefined) {
      rows.push({ path: raw, status: 'missing locally' });
    } else if (f.sha256 && localSha !== String(f.sha256).toLowerCase()) {
      rows.push({ path: raw, status: `checksum drift (local ${localSha.slice(0, 16)}…)` });
    } else {
      rows.push({ path: raw, status: f.sha256 ? 'in sync' : `present (${localSha.slice(0, 16)}…)` });
    }
  }
  for (const [rel, sha] of local) {
    if (!seen.has(rel)) rows.push({ path: rel, status: `local only (${sha.slice(0, 16)}…)` });
  }
  return rows;
}

function historySummary(h) {
  if (h.kind === 'prune') return `removed ${h.removed} local file(s)`;
  return `added ${h.added}, updated ${h.updated}, kept ${h.kept}, discarded ${h.discarded}, failed ${h.failed} (${h.bytes} bytes)`;
}

// --------------------------------------------------------------------------
// routes
// --------------------------------------------------------------------------

const app = express();
app.use(express.urlencoded({ extended: false }));

app.get('/health', (req, res) => res.json({ ok: true }));

// dashboard
app.get('/', (req, res) => {
  const db = loadDb();
  const rows = db.repos.map((r) => `
    <tr>
      <td><a href="/repos/${encodeURIComponent(r.id)}">${esc(r.id)}</a></td>
      <td>${esc(r.name || '')}</td>
      <td><code>${esc(r.manifestUrl)}</code></td>
      <td>${r.lastSync ? esc(r.lastSync) : '<span class="muted">never</span>'}</td>
      <td>${r.syncCount || 0}</td>
    </tr>`).join('');
  const table = db.repos.length
    ? `<table><tr><th>id</th><th>name</th><th>manifest</th><th>last sync</th><th>syncs</th></tr>${rows}</table>`
    : '<p class="muted">No repositories registered yet — add one below.</p>';
  res.send(layout('Repositories', `
    <h1>Repositories</h1>
    ${flashHtml(req)}
    <div class="panel"><h2>Registered mirrors</h2>${table}</div>
    <div class="panel">
      <h2>Add a repository</h2>
      <form method="post" action="/repos">
        <label>Repository id<br><input name="id" required pattern="[a-z0-9][a-z0-9._-]{0,63}" placeholder="my-repo"></label>
        <label>Display name<br><input name="name" placeholder="My Repo"></label>
        <label>Manifest URL<br><input name="manifestUrl" required placeholder="http://upstream.example/manifest.json"></label>
        <p><button>Register</button></p>
      </form>
    </div>
  `));
});

// register a repository
app.post('/repos', (req, res) => {
  const id = String(req.body.id || '').trim();
  const name = String(req.body.name || '').trim() || id;
  const manifestUrl = String(req.body.manifestUrl || '').trim();
  const fail = (msg) => res.redirect('/?err=' + encodeURIComponent(msg));
  if (!/^[a-z0-9][a-z0-9._-]{0,63}$/.test(id)) return fail('invalid repository id');
  if (!/^https?:\/\/.+/.test(manifestUrl)) return fail('manifest URL must be http(s)');
  const db = loadDb();
  if (db.repos.some((r) => r.id === id)) return fail('repository id already exists');
  db.repos.push({ id, name, manifestUrl, created: new Date().toISOString(), syncCount: 0 });
  saveDb(db);
  res.redirect('/repos/' + encodeURIComponent(id) + '?msg=' + encodeURIComponent('repository registered'));
});

// repository detail page
app.get('/repos/:id', (req, res) => {
  const db = loadDb();
  const repo = db.repos.find((r) => r.id === req.params.id);
  if (!repo) return res.status(404).send(layout('Not found', '<h1>404 — no such repository</h1><p><a href="/">← back</a></p>'));
  const id = repo.id;
  const baseDir = path.join(STORE_DIR, id);
  const files = fs.existsSync(baseDir)
    ? walkRel(baseDir).map((rel) => {
        const full = path.join(baseDir, rel);
        return { rel, size: fs.statSync(full).size, sha256: sha256Path(full) };
      })
    : [];
  const fileRows = files.map((f) => `
    <tr>
      <td><a href="/repos/${encodeURIComponent(id)}/raw/${encodePath(f.rel)}">${esc(f.rel)}</a></td>
      <td>${f.size}</td>
      <td><code>${f.sha256}</code></td>
    </tr>`).join('');
  const hist = db.history.filter((h) => h.repoId === id).slice(0, 12);
  const histRows = hist.map((h) => `
    <tr><td>${esc(h.at)}</td><td>${esc(h.kind)}</td><td>${esc(historySummary(h))}</td></tr>`).join('');
  res.send(layout(repo.name || id, `
    <h1>${esc(repo.name || id)} <span class="muted">(${esc(id)})</span></h1>
    ${flashHtml(req)}
    <div class="panel"><h2>Overview</h2>
      <table>
        <tr><th>manifest</th><td><code>${esc(repo.manifestUrl)}</code> (<a href="/repos/${encodeURIComponent(id)}/manifest">preview</a>)</td></tr>
        <tr><th>last sync</th><td>${repo.lastSync ? esc(repo.lastSync) : 'never'}</td></tr>
        <tr><th>syncs</th><td>${repo.syncCount || 0}</td></tr>
        <tr><th>local store</th><td><code>${esc(path.join('data', 'store', id))}</code></td></tr>
      </table>
      <p>
        <form class="inline" method="post" action="/repos/${encodeURIComponent(id)}/sync"><button>Sync now</button></form>
        <form class="inline" method="post" action="/repos/${encodeURIComponent(id)}/verify"><button class="subtle">Check drift</button></form>
        <form class="inline" method="post" action="/repos/${encodeURIComponent(id)}/prune"><button class="subtle">Prune obsolete</button></form>
        <form class="inline" method="post" action="/repos/${encodeURIComponent(id)}/delete"
              onsubmit="return confirm('Delete this mirror and its local files?')"><button class="danger">Delete mirror</button></form>
      </p>
    </div>
    <div class="panel"><h2>Mirrored files (${files.length})</h2>
      ${files.length
        ? `<table><tr><th>path</th><th>bytes</th><th>sha256</th></tr>${fileRows}</table>`
        : '<p class="muted">Nothing mirrored yet — hit “Sync now”.</p>'}
    </div>
    <div class="panel"><h2>Recent activity</h2>
      ${hist.length
        ? `<table><tr><th>time</th><th>action</th><th>result</th></tr>${histRows}</table>`
        : '<p class="muted">No history yet.</p>'}
    </div>
    <p><a href="/">← all repositories</a></p>
  `));
});

// manifest preview (just fetches upstream, read-only)
app.get('/repos/:id/manifest', async (req, res) => {
  const db = loadDb();
  const repo = db.repos.find((r) => r.id === req.params.id);
  if (!repo) return res.status(404).json({ error: 'no such repository' });
  try {
    res.json(await fetchJson(repo.manifestUrl));
  } catch (err) {
    res.status(502).json({ error: err.message });
  }
});

// sync — fetch the manifest and materialize every file locally
app.post('/repos/:id/sync', async (req, res) => {
  const db = loadDb();
  const repo = db.repos.find((r) => r.id === req.params.id);
  if (!repo) return res.status(404).send(layout('404', '<h1>404 — no such repository</h1>'));
  try {
    const r = await syncRepo(db, repo);
    const msg = `sync finished: ${r.added.length} added, ${r.updated.length} updated, ${r.kept.length} kept, ${r.discarded.length} discarded, ${r.failed.length} failed (${r.bytes} bytes)`;
    res.redirect(`/repos/${encodeURIComponent(repo.id)}?msg=` + encodeURIComponent(msg));
  } catch (err) {
    res.redirect(`/repos/${encodeURIComponent(repo.id)}?err=` + encodeURIComponent('sync failed: ' + err.message));
  }
});

// prune — remove local files the manifest no longer lists
app.post('/repos/:id/prune', async (req, res) => {
  const db = loadDb();
  const repo = db.repos.find((r) => r.id === req.params.id);
  if (!repo) return res.status(404).send(layout('404', '<h1>404 — no such repository</h1>'));
  try {
    const removed = await pruneRepo(db, repo);
    res.redirect(`/repos/${encodeURIComponent(repo.id)}?msg=` + encodeURIComponent(`pruned ${removed.length} local file(s) not in the manifest`));
  } catch (err) {
    res.redirect(`/repos/${encodeURIComponent(repo.id)}?err=` + encodeURIComponent('prune failed: ' + err.message));
  }
});

// drift report — compare local copies against the manifest
app.post('/repos/:id/verify', async (req, res) => {
  const db = loadDb();
  const repo = db.repos.find((r) => r.id === req.params.id);
  if (!repo) return res.status(404).send(layout('404', '<h1>404 — no such repository</h1>'));
  let rows;
  try {
    rows = await driftReport(repo);
  } catch (err) {
    return res.redirect(`/repos/${encodeURIComponent(repo.id)}?err=` + encodeURIComponent('drift check failed: ' + err.message));
  }
  const rowHtml = rows.map((r) => `<tr><td>${esc(r.path)}</td><td>${esc(r.status)}</td></tr>`).join('');
  res.send(layout(`Drift — ${repo.id}`, `
    <h1>Drift report <span class="muted">for ${esc(repo.id)}</span></h1>
    ${flashHtml(req)}
    <div class="panel"><table><tr><th>path</th><th>status</th></tr>${rowHtml}</table></div>
    <p><a href="/repos/${encodeURIComponent(repo.id)}">← back to ${esc(repo.id)}</a></p>
  `));
});

// download a mirrored file (containment-checked)
app.get('/repos/:id/raw/*', (req, res) => {
  const db = loadDb();
  const repo = db.repos.find((r) => r.id === req.params.id);
  if (!repo) return res.status(404).send('no such repository');
  const full = safeJoin(path.join(STORE_DIR, repo.id), req.params[0] || '');
  if (!full) return res.status(404).send('not found (path escapes the store)');
  res.sendFile(full);
});

// delete a mirror
app.post('/repos/:id/delete', (req, res) => {
  const db = loadDb();
  const i = db.repos.findIndex((r) => r.id === req.params.id);
  if (i === -1) return res.redirect('/?err=' + encodeURIComponent('no such repository'));
  const [repo] = db.repos.splice(i, 1);
  fs.rmSync(path.join(STORE_DIR, repo.id), { recursive: true, force: true });
  db.history = db.history.filter((h) => h.repoId !== repo.id);
  saveDb(db);
  res.redirect('/?msg=' + encodeURIComponent(`mirror “${repo.id}" deleted`));
});

app.listen(PORT, HOST, () => {
  console.log(`ArtifactMirror listening on http://${HOST}:${PORT}`);
  console.log(`store directory: ${STORE_DIR}`);
});
