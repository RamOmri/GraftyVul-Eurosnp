'use strict';

/*
 * Name helpers, ported in spirit from youtube_dl/utils.py.
 *
 * sanitizeFilename: cleans a *title/field* before it is used in a filename.
 * replaceExtension / subtitlesFilename: build sidecar file names.
 *
 * Just as in the original youtube-dl code, the `ext` argument handed to
 * replaceExtension is concatenated onto the base name without any check for
 * path separators, `..` segments, or executable file extensions. Only the
 * base name has been sanitized; the extension never passes through any
 * validation (CWE-434).
 */

function sanitizeFilename(value, { restricted = true } = {}) {
    let s = String(value == null ? '' : value);
    s = s.normalize('NFKC');
    s = s.replace(/[\u0000-\u001f\u007f]/g, '');
    s = s.replace(/["':?*<>|\\/]/g, '_');
    s = s.replace(/\s+/g, ' ').trim();
    s = s.replace(/^[.\s]+/, '');
    if (restricted) {
        s = s.replace(/[^\w.\-() ]+/g, '_');
    }
    return (s || 'untitled').slice(0, 180);
}

function splitFilename(filename) {
    const i = filename.lastIndexOf('.');
    if (i <= 0) return [filename, ''];
    return [filename.slice(0, i), filename.slice(i + 1)];
}

/* Mirrors youtube_dl.utils.replace_extension */
function replaceExtension(filename, ext, expectedRealExt = null) {
    const [name, realExt] = splitFilename(filename);
    const base = (!expectedRealExt || realExt === expectedRealExt) ? name : filename;
    return `${base}.${ext}`;
}

/* Mirrors youtube_dl.utils.prepend_extension */
function prependExtension(filename, ext, expectedRealExt = null) {
    const [name, realExt] = splitFilename(filename);
    return (!expectedRealExt || realExt === expectedRealExt)
        ? `${name}.${ext}${realExt ? '.' + realExt : ''}`
        : `${filename}.${ext}`;
}

/*
 * Mirrors youtube_dl.utils.subtitles_filename:
 *   return replace_extension(filename, sub_lang + '.' + sub_format, ...)
 *
 * `subLang` and `subFormat` both arrive from the remote media descriptor.
 */
function subtitlesFilename(filename, subLang, subFormat, expectedRealExt = null) {
    return replaceExtension(filename, `${subLang}.${subFormat}`, expectedRealExt);
}

module.exports = {
    sanitizeFilename,
    splitFilename,
    replaceExtension,
    prependExtension,
    subtitlesFilename,
};
