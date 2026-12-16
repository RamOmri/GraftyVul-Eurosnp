'use strict';

const fs = require('fs');
const path = require('path');

const { fetchBuffer, fetchJson } = require('./fetch');
const {
    sanitizeFilename,
    replaceExtension,
    prependExtension,
    subtitlesFilename,
} = require('./naming');

const MAX_DESCRIPTOR_BYTES = 4 * 1024 * 1024;
const MAX_MEDIA_BYTES = 512 * 1024 * 1024;
const MAX_SUBTITLE_BYTES = 16 * 1024 * 1024;

class ArchiveError extends Error {}

function insideDir(baseDir, absPath) {
    const rel = path.relative(baseDir, absPath);
    return !!rel && !rel.startsWith('..') && !path.isAbsolute(rel);
}

async function writeSidecar(downloadsDir, name, data) {
    const abs = path.resolve(downloadsDir, name);
    await fs.promises.mkdir(path.dirname(abs), { recursive: true });
    await fs.promises.writeFile(abs, data == null ? '' : data);
    return abs;
}

/*
 * Archive a media item described by a remote descriptor JSON:
 *
 *   {
 *     "id": "...", "title": "...", "ext": "mp4",
 *     "media_url": "https://.../file.mp4",       (optional)
 *     "description": "...",                        (optional)
 *     "subtitles": [ {"lang": "en", "ext": "vtt",
 *                     "data": "..." | "url": "https://..."} ]
 *   }
 *
 * Writes, next to the media file inside DOWNLOADS_DIR:
 *   <title>.<ext>                       the media (name built from sanitized fields)
 *   <title>.description                 description sidecar (fixed extension)
 *   <title>.info.json                   metadata sidecar (fixed extension)
 *   <title>.<lang>.<format>             one subtitle sidecar per track
 */
async function archiveUrl(remoteUrl, { downloadsDir, db }) {
    if (typeof remoteUrl !== 'string' || !/^https?:\/\//i.test(remoteUrl)) {
        throw new ArchiveError('url must be an http(s) URL');
    }

    let descriptor;
    try {
        descriptor = await fetchJson(remoteUrl, { maxBytes: MAX_DESCRIPTOR_BYTES });
    } catch (err) {
        throw new ArchiveError(`could not fetch descriptor: ${err.message}`);
    }
    if (!descriptor || typeof descriptor !== 'object' || Array.isArray(descriptor)) {
        throw new ArchiveError('descriptor must be a JSON object');
    }

    const title = sanitizeFilename(descriptor.title ?? descriptor.id ?? 'untitled');
    const mediaExt = sanitizeFilename(String(descriptor.ext ?? 'mp4'))
        .toLowerCase().replace(/[^a-z0-9]/g, '') || 'mp4';
    const id = `${sanitizeFilename(String(descriptor.id ?? title))
        .replace(/[^A-Za-z0-9_-]/g, '_').slice(0, 48)}-${Date.now().toString(36)}`;

    // --- media file: every path component comes from sanitized fields ---
    const filename = `${title}.${mediaExt}`;
    let mediaBytes = Buffer.alloc(0);
    if (typeof descriptor.media_url === 'string' && descriptor.media_url) {
        try {
            const r = await fetchBuffer(descriptor.media_url, { maxBytes: MAX_MEDIA_BYTES });
            mediaBytes = r.body;
        } catch (err) {
            throw new ArchiveError(`could not fetch media: ${err.message}`);
        }
    }
    const files = [];
    await writeSidecar(downloadsDir, filename, mediaBytes);
    files.push({ name: filename, role: 'media' });

    // --- description sidecar (fixed extension, not remote-controlled) ---
    if (typeof descriptor.description === 'string' && descriptor.description.trim()) {
        const descName = replaceExtension(filename, 'description', mediaExt);
        await writeSidecar(downloadsDir, descName, descriptor.description);
        files.push({ name: descName, role: 'description' });
    }

    // --- metadata sidecar (fixed extension) ---
    const infoName = replaceExtension(filename, 'info.json', mediaExt);
    await writeSidecar(downloadsDir, infoName, JSON.stringify({
        id,
        title,
        source: remoteUrl,
        ext: mediaExt,
        descriptor,
        archivedAt: new Date().toISOString(),
    }, null, 2));
    files.push({ name: infoName, role: 'metadata' });

    // --- subtitle sidecars ---
    // The language code and the subtitle format are taken verbatim from the
    // remote descriptor and combined into the extension handed to
    // subtitlesFilename(), which forwards them to replaceExtension() without
    // validating them. (CWE-434, mirrors youtube_dl.utils.subtitles_filename)
    const tracks = Array.isArray(descriptor.subtitles) ? descriptor.subtitles : [];
    for (const track of tracks) {
        if (!track || typeof track !== 'object') continue;
        const subLang = String(track.lang ?? 'und');
        const subFormat = String(track.ext ?? track.format ?? 'vtt');
        let data = track.data;
        if (data == null && typeof track.url === 'string' && track.url) {
            try {
                const r = await fetchBuffer(track.url, { maxBytes: MAX_SUBTITLE_BYTES });
                data = r.body;
            } catch (err) {
                data = '';
                console.warn(`[warn] subtitle fetch failed (${subLang}.${subFormat}): ${err.message}`);
            }
        }
        const subName = subtitlesFilename(filename, subLang, subFormat, mediaExt);
        await writeSidecar(downloadsDir, subName, data == null ? '' : data);
        files.push({ name: subName, role: 'subtitle', lang: subLang, format: subFormat });
        console.log(`[archive] subtitle ${id}: ${subName}`);
    }

    const item = {
        id,
        title,
        sourceUrl: remoteUrl,
        filename,
        ext: mediaExt,
        createdAt: new Date().toISOString(),
        files,
    };
    db.state.items = [item, ...(db.state.items || [])];
    db.save();
    return item;
}

function deleteItem(id, { downloadsDir, db }) {
    const items = db.state.items || [];
    const idx = items.findIndex((i) => i.id === id);
    if (idx < 0) return null;
    const [item] = items.splice(idx, 1);
    for (const f of item.files || []) {
        const abs = path.resolve(downloadsDir, f.name);
        if (!insideDir(downloadsDir, abs)) continue; // never touch paths outside the archive
        fs.rmSync(abs, { force: true });
    }
    db.save();
    return item;
}

function itemDetails(id, { downloadsDir, db }) {
    const item = (db.state.items || []).find((i) => i.id === id);
    if (!item) return null;
    const files = (item.files || []).map((f) => {
        const abs = path.resolve(downloadsDir, f.name);
        const contained = insideDir(downloadsDir, abs);
        let size = null;
        let exists = null;
        if (contained) {
            try {
                size = fs.statSync(abs).size;
                exists = true;
            } catch (_) {
                exists = false;
            }
        }
        return { ...f, contained, size, exists };
    });
    return { ...item, files };
}

module.exports = {
    ArchiveError,
    archiveUrl,
    deleteItem,
    itemDetails,
};
