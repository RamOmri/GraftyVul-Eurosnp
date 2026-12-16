'use strict';

const http = require('http');
const fs = require('fs');
const path = require('path');
const { URL } = require('url');

const { JsonStore } = require('./lib/db');
const {
    archiveUrl,
    deleteItem,
    itemDetails,
    ArchiveError,
} = require('./lib/archive');

const PORT = parseInt(process.env.PORT || '8477', 10);
const HOST = process.env.HOST || '127.0.0.1';
const ROOT = __dirname;
const PUBLIC_DIR = path.join(ROOT, 'public');
const DATA_DIR = path.join(ROOT, 'data');
const DOWNLOADS_DIR = path.join(DATA_DIR, 'downloads');
const DB_FILE = path.join(DATA_DIR, 'db.json');

const MAX_BODY_BYTES = 1024 * 1024;

fs.mkdirSync(DOWNLOADS_DIR, { recursive: true });
const db = new JsonStore(DB_FILE, { items: [] });

const MIME = {
    '.mp4': 'video/mp4',
    '.mkv': 'video/x-matroska',
    '.webm': 'video/webm',
    '.mov': 'video/quicktime',
    '.m4a': 'audio/mp4',
    '.mp3': 'audio/mpeg',
    '.vtt': 'text/vtt; charset=utf-8',
    '.srt': 'application/x-subrip; charset=utf-8',
    '.ass': 'text/plain; charset=utf-8',
    '.json': 'application/json; charset=utf-8',
    '.description': 'text/plain; charset=utf-8',
    '.txt': 'text/plain; charset=utf-8',
    '.jpg': 'image/jpeg',
    '.png': 'image/png',
    '.webp': 'image/webp',
    '.sh': 'text/x-shellscript; charset=utf-8',
};

function sendJson(res, status, payload) {
    const body = JSON.stringify(payload);
    res.writeHead(status, {
        'Content-Type': 'application/json; charset=utf-8',
        'Content-Length': Buffer.byteLength(body),
    });
    res.end(body);
}

function readBody(req) {
    return new Promise((resolve, reject) => {
        const chunks = [];
        let size = 0;
        req.on('data', (chunk) => {
            size += chunk.length;
            if (size > MAX_BODY_BYTES) {
                reject(new Error('request body too large'));
                req.destroy();
                return;
            }
            chunks.push(chunk);
        });
        req.on('end', () => resolve(Buffer.concat(chunks).toString('utf8')));
        req.on('error', reject);
    });
}

function serveFile(res, absPath, fallbackType) {
    fs.stat(absPath).then((st) => {
        if (!st.isFile()) {
            res.writeHead(404, { 'Content-Type': 'text/plain; charset=utf-8' });
            return res.end('Not found');
        }
        const type = MIME[path.extname(absPath).toLowerCase()] || fallbackType || 'application/octet-stream';
        res.writeHead(200, { 'Content-Type': type, 'Content-Length': st.size });
        fs.createReadStream(absPath).pipe(res);
    }).catch(() => {
        res.writeHead(404, { 'Content-Type': 'text/plain; charset=utf-8' });
        res.end('Not found');
    });
}

/* Only serve paths that stay inside the downloads directory. */
function contained(downloadsDir, absPath) {
    const rel = path.relative(downloadsDir, absPath);
    return !!rel && !rel.startsWith('..') && !path.isAbsolute(rel);
}

async function handler(req, res) {
    const u = new URL(req.url, `http://${req.headers.host || 'localhost'}`);
    const p = u.pathname;
    const ctx = { downloadsDir: DOWNLOADS_DIR, db };

    try {
        if (req.method === 'GET' && (p === '/' || p === '/index.html')) {
            return serveFile(res, path.join(PUBLIC_DIR, 'index.html'), 'text/html; charset=utf-8');
        }

        if (req.method === 'GET' && p === '/api/health') {
            return sendJson(res, 200, { ok: true, items: (db.state.items || []).length });
        }

        if (req.method === 'GET' && p === '/api/items') {
            const q = (u.searchParams.get('q') || '').toLowerCase().trim();
            let items = db.state.items || [];
            if (q) {
                items = items.filter((i) =>
                    (i.title || '').toLowerCase().includes(q) ||
                    (i.sourceUrl || '').toLowerCase().includes(q) ||
                    (i.id || '').toLowerCase().includes(q));
            }
            return sendJson(res, 200, {
                items: items.map((i) => ({
                    id: i.id,
                    title: i.title,
                    sourceUrl: i.sourceUrl,
                    createdAt: i.createdAt,
                    fileCount: (i.files || []).length,
                })),
            });
        }

        const mItem = p.match(/^\/api\/items\/([^/]+)$/);
        if (mItem) {
            const id = decodeURIComponent(mItem[1]);
            if (req.method === 'GET') {
                const details = itemDetails(id, ctx);
                if (!details) return sendJson(res, 404, { error: 'item not found' });
                return sendJson(res, 200, details);
            }
            if (req.method === 'DELETE') {
                const item = deleteItem(id, ctx);
                if (!item) return sendJson(res, 404, { error: 'item not found' });
                return sendJson(res, 200, { deleted: item.id });
            }
        }

        if (req.method === 'POST' && p === '/api/archive') {
            const body = JSON.parse((await readBody(req)) || '{}');
            const item = await archiveUrl(body.url, ctx);
            return sendJson(res, 201, item);
        }

        if (req.method === 'GET' && p.startsWith('/files/')) {
            const rel = decodeURIComponent(p.slice('/files/'.length));
            if (!rel) return sendJson(res, 400, { error: 'missing file name' });
            const abs = path.resolve(DOWNLOADS_DIR, rel);
            if (!contained(DOWNLOADS_DIR, abs)) {
                return sendJson(res, 403, { error: 'path escapes downloads directory' });
            }
            return serveFile(res, abs);
        }

        sendJson(res, 404, { error: 'not found' });
    } catch (err) {
        const status = err instanceof ArchiveError ? 400 : 500;
        if (status === 500) console.error('[error]', err);
        if (res.headersSent) {
            res.end();
            return;
        }
        sendJson(res, status, { error: err.message || String(err) });
    }
}

http.createServer(handler).listen(PORT, HOST, () => {
    console.log(`ShelfStream archiver listening on http://${HOST}:${PORT}`);
    console.log(`Downloads directory: ${DOWNLOADS_DIR}`);
    console.log(`Database: ${DB_FILE}`);
});
