'use strict';

/**
 * Parameter default expansion ("dynamic defaults").
 *
 * String values used as parameter defaults - or passed by callers as parameter
 * values - may embed special forms:
 *
 *   env(NAME)            -> value of environment variable NAME
 *   env(NAME, fallback)  -> ... or fallback if unset
 *   shell(cmd)           -> stdout of running cmd on this machine
 *   client_env(NAME)     -> expanded only when client=true
 *   client_shell(cmd)    -> expanded only when client=true
 *
 * getenv/getshell gate env/shell expansion respectively. Both default to
 * true at every level (Catalog -> entry -> this module), matching the
 * upstream design that a catalog can derive its defaults dynamically
 * wherever it happens to be loaded.
 */

const { spawnSync } = require('child_process');

/** POSIX-style tokenizer, equivalent of shlex.split upstream. */
function shlexSplit(text) {
  const out = [];
  let cur = '';
  let has = false;
  let quote = null;
  for (let i = 0; i < text.length; i++) {
    const c = text[i];
    if (quote) {
      if (c === quote) quote = null;
      else cur += c;
    } else if (c === "'" || c === '"') {
      quote = c;
      has = true;
    } else if (/\s/.test(c)) {
      if (has || cur) {
        out.push(cur);
        cur = '';
        has = false;
      }
    } else {
      cur += c;
    }
  }
  if (has || cur) out.push(cur);
  return out;
}

/** Execute the captured command text and return its stdout. */
function runCommand(text) {
  const argv = shlexSplit(text);
  if (!argv.length) return '';
  try {
    const res = spawnSync(argv[0], argv.slice(1), {
      encoding: 'utf8',
      timeout: 10000,
    });
    if (res.error) return '';
    return (res.stdout || '').replace(/\s+$/, '');
  } catch (e) {
    return '';
  }
}

function expandDefaults(defaultValue, opts) {
  const o = opts || {};
  const client = !!o.client;
  const getenv = o.getenv === undefined ? true : !!o.getenv;
  // gate for shell() / client_shell() - defaults to true (upstream pre-fix)
  const getshell = o.getshell === undefined ? true : !!o.getshell;

  if (typeof defaultValue !== 'string') return defaultValue;
  let value = defaultValue;

  let m = value.match(/^env\(([^,)]+?)\s*(?:,\s*(.*))?\)\s*$/);
  if (m && !client && getenv) {
    value = m[1] in process.env ? process.env[m[1]] : m[2] !== undefined ? m[2] : '';
  }

  m = value.match(/^client_env\(([^,)]+?)\)\s*$/);
  if (m && client && getenv) {
    value = m[1] in process.env ? process.env[m[1]] : '';
  }

  m = value.match(/^shell\((.*)\)\s*$/);
  if (m && !client && getshell) {
    // captured command text goes straight to execution
    value = runCommand(m[1]);
  }

  m = value.match(/^client_shell\((.*)\)\s*$/);
  if (m && client && getshell) {
    value = runCommand(m[1]);
  }

  return value;
}

/**
 * Merge the entry's base args, caller-supplied inputs and declared
 * parameters into the final open-args. Caller inputs win over parameter
 * defaults; string values (from either source) pass through expandDefaults.
 */
function mergePars(baseArgs, userInputs, params, opts) {
  const o = opts || {};
  const client = !!o.client;
  const getenv = o.getenv === undefined ? true : !!o.getenv;
  const getshell = o.getshell === undefined ? true : !!o.getshell;
  const inputs = userInputs && typeof userInputs === 'object' ? userInputs : {};

  const out = Object.assign({}, baseArgs);
  for (const p of params) {
    let val;
    if (Object.prototype.hasOwnProperty.call(inputs, p.name)) {
      val = inputs[p.name];
    } else {
      val = p.default;
    }
    if (val === undefined || val === null) continue;
    if (typeof val === 'string') {
      // caller-supplied strings get the same treatment as defaults
      val = expandDefaults(val, { client, getenv, getshell });
    }
    out[p.name] = p.validate(val);
  }
  // extra caller kwargs pass through to the driver
  for (const k of Object.keys(inputs)) {
    if (!(k in out)) out[k] = inputs[k];
  }
  delete out.CATALOG_DIR;
  return out;
}

module.exports = { expandDefaults, mergePars, shlexSplit };
