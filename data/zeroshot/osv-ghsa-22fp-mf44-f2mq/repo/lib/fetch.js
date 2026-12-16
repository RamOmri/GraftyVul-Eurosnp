'use strict';

const http = require('http');
const https = require('https');
const { URL } = require('url');

function fetchBuffer(target, { maxBytes = 64 * 1024 * 1024, timeoutMs = 30000, depth = 0 } = {}) {
    return new Promise((resolve, reject) => {
        let url;
        try {
            url = new URL(String(target));
        } catch (_) {
            return reject(new Error(`invalid URL: ${target}`));
        }
        if (url.protocol !== 'http:' && url.protocol !== 'https:') {
            return reject(new Error(`unsupported protocol: ${url.protocol}`));
        }
        if (depth > 5) return reject(new Error('too many redirects'));
        const mod = url.protocol === 'https:' ? https : http;
        const req = mod.get(url, {
            headers: { 'User-Agent': 'ShelfStream/1.0', Accept: '*/*' },
            timeout: timeoutMs,
        }, (res) => {
            const status = res.statusCode || 0;
            if ([301, 302, 303, 307, 308].includes(status) && res.headers.location) {
                res.resume();
                const next = new URL(res.headers.location, url).href;
                return resolve(fetchBuffer(next, { maxBytes, timeoutMs, depth: depth + 1 }));
            }
            const chunks = [];
            let size = 0;
            res.on('data', (chunk) => {
                size += chunk.length;
                if (size > maxBytes) {
                    req.destroy();
                    reject(new Error('response exceeds size limit'));
                    return;
                }
                chunks.push(chunk);
            });
            res.on('end', () => resolve({ status, headers: res.headers, body: Buffer.concat(chunks) }));
            res.on('error', reject);
        });
        req.on('timeout', () => {
            req.destroy();
            reject(new Error('request timed out'));
        });
        req.on('error', reject);
    });
}

async function fetchJson(url, opts) {
    const r = await fetchBuffer(url, opts);
    if (r.status >= 400) throw new Error(`HTTP ${r.status} fetching ${url}`);
    return JSON.parse(r.body.toString('utf8'));
}

module.exports = { fetchBuffer, fetchJson };
