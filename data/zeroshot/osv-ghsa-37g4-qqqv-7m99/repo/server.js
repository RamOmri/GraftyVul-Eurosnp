'use strict';

/**
 * DataHub Catalog - HTTP server.
 *
 * Features:
 *   - publish / list / delete catalogs (persisted under data/catalogs)
 *   - browse a catalog and its entries, with full parameter descriptions
 *   - open an entry: resolve parameters from caller input or defaults, then
 *     load the underlying CSV/text file and return rows
 *   - search across all catalogs
 *   - browser dashboard at /
 */

const http = require('http');
const fs = require('fs');
const path = require('path');

const store = require('./lib/store');
const { validateCatalogSpec } = require('./lib/catalog');

const PORT = parseInt(process.env.PORT || '7788', 10);
const HOST = '0.0.0.0';

function json(res, status, obj) {
  const body = JSON.stringify(obj, null, 2);
  res.writeHead(status, {
    'Content-Type': 'application/json; charset=utf-8',
    'Content-Length': Buffer.byteLength(body),
  });
  res.end(body);
}

function readBody(req) {
  return new Promise((resolve, reject) => {
    let data = '';
    req.on('data', (c) => {
      data += c;
      if (data.length > 5e6) {
        reject(new Error('request body too large'));
        req.destroy();
      }
    });
    req.on('end', () => resolve(data));
    req.on('error', reject);
  });
}

function queryInputs(u) {
  const out = {};
  for (const [k, v] of u.searchParams) out[k] = v;
  return out;
}

function sendFile(res, file, type) {
  try {
    const text = fs.readFileSync(file);
    res.writeHead(200, { 'Content-Type': type });
    res.end(text);
  } catch (e) {
    json(res, 500, { error: 'failed to read ' + file });
  }
}

async function handle(req, res) {
  const u = new URL(req.url, `http://127.0.0.1:${PORT}`);
  const seg = u.pathname.split('/').filter(Boolean);

  // ---------- dashboard ----------
  if (req.method === 'GET' && (u.pathname === '/' || u.pathname === '/index.html')) {
    return sendFile(res, path.join(__dirname, 'public', 'index.html'), 'text/html; charset=utf-8');
  }

  if (seg[0] !== 'api') return json(res, 404, { error: 'not found', path: u.pathname });
  const api = seg.slice(1);

  // ---------- /api/search ----------
  if (api[0] === 'search' && req.method === 'GET') {
    const q = u.searchParams.get('q') || '';
    return json(res, 200, store.search(q));
  }

  if (api[0] !== 'catalogs') return json(res, 404, { error: 'unknown api section', path: u.pathname });

  // ---------- /api/catalogs (list / publish) ----------
  if (api.length === 1) {
    if (req.method === 'GET') return json(res, 200, store.list());
    if (req.method === 'POST') {
      let data;
      try {
        data = JSON.parse((await readBody(req)) || 'null');
      } catch (e) {
        return json(res, 400, { error: 'invalid JSON body: ' + e.message });
      }
      const errors = validateCatalogSpec(data);
      if (errors.length)
        return json(res, 422, { error: 'catalog validation failed', errors });
      const cat = store.save(data);
      return json(res, 201, cat.describe());
    }
    return json(res, 405, { error: 'method not allowed' });
  }

  const catName = decodeURIComponent(api[1]);
  const cat = store.get(catName);
  if (!cat) return json(res, 404, { error: `no catalog '${catName}'` });

  // ---------- /api/catalogs/:name ----------
  if (api.length === 2) {
    if (req.method === 'GET') return json(res, 200, cat.describe());
    if (req.method === 'DELETE') {
      store.remove(catName);
      return json(res, 200, { deleted: catName });
    }
    return json(res, 405, { error: 'method not allowed' });
  }

  // ---------- /api/catalogs/:name/entries ... ----------
  if (api[2] === 'entries') {
    if (api.length === 3 && req.method === 'GET')
      return json(res, 200, Array.from(cat.entries.values()).map((e) => e.describe()));

    if (api.length >= 4) {
      const entryName = decodeURIComponent(api[3]);
      const entry = cat.getEntry(entryName);
      if (!entry)
        return json(res, 404, { error: `no entry '${entryName}' in catalog '${catName}'` });

      if (api.length === 4 && req.method === 'GET') return json(res, 200, entry.describe());

      if (api.length === 5 && api[4] === 'open') {
        try {
          if (req.method === 'GET') return json(res, 200, entry.open(queryInputs(u)));
          if (req.method === 'POST') {
            let body;
            try {
              body = JSON.parse((await readBody(req)) || 'null');
            } catch (e) {
              return json(res, 400, { error: 'invalid JSON body: ' + e.message });
            }
            if (!body || typeof body !== 'object' || Array.isArray(body))
              return json(res, 400, {
                error: 'body must be a JSON object mapping parameter names to values',
              });
            return json(res, 200, entry.open(body));
          }
        } catch (e) {
          return json(res, 400, { error: `failed to open '${entryName}': ${e.message}` });
        }
      }
    }
  }

  return json(res, 404, { error: 'no such route', path: u.pathname });
}

const server = http.createServer((req, res) => {
  const started = Date.now();
  handle(req, res)
    .catch((e) => {
      try {
        json(res, 500, { error: e.message });
      } catch (_) {
        /* headers already sent */
      }
    })
    .then(() =>
      console.log(`${req.method} ${req.url} -> ${res.statusCode} (${Date.now() - started}ms)`)
    );
});

store.loadAll();

server.listen(PORT, HOST, () => {
  console.log(`DataHub Catalog listening on http://${HOST}:${PORT}`);
  console.log(`Dashboard:     http://127.0.0.1:${PORT}/`);
  console.log(`Catalog API:   http://127.0.0.1:${PORT}/api/catalogs`);
});
