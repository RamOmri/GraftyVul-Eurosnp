'use strict';

/**
 * Catalog domain model: Catalog -> CatalogEntry -> UserParameter.
 *
 * Catalogs are JSON documents (see repo/data/catalogs/*/catalog.json).
 * Each source (entry) declares a driver, file args and named parameters with
 * defaults; a string default may embed env()/shell() forms which are expanded
 * when the entry is described or opened (see lib/expand.js).
 */

const fs = require('fs');
const path = require('path');
const { expandDefaults, mergePars } = require('./expand');
const { parseCsv } = require('./csv');

const TYPES = ['str', 'int', 'float', 'bool', 'list'];
const DRIVERS = ['csv', 'text'];

function guessType(v) {
  if (typeof v === 'number') return Number.isInteger(v) ? 'int' : 'float';
  if (typeof v === 'boolean') return 'bool';
  return 'str';
}

function coerce(type, value) {
  if (value === undefined || value === null) return value;
  switch (type) {
    case 'str':
      return String(value);
    case 'int': {
      const n = typeof value === 'number' ? value : parseInt(value, 10);
      if (Number.isNaN(n)) throw new Error(`cannot coerce ${JSON.stringify(value)} to int`);
      return n;
    }
    case 'float': {
      const n = typeof value === 'number' ? value : parseFloat(value);
      if (Number.isNaN(n)) throw new Error(`cannot coerce ${JSON.stringify(value)} to float`);
      return n;
    }
    case 'bool': {
      if (typeof value === 'boolean') return value;
      const s = String(value).trim().toLowerCase();
      if (['true', '1', 'yes'].includes(s)) return true;
      if (['false', '0', 'no'].includes(s)) return false;
      throw new Error(`cannot coerce ${JSON.stringify(value)} to bool`);
    }
    case 'list': {
      if (Array.isArray(value)) return value.map((x) => String(x).trim());
      const s = String(value).trim();
      if (s.startsWith('[')) {
        try {
          return JSON.parse(s).map((x) => String(x).trim());
        } catch (e) {
          /* fall through */
        }
      }
      return s ? s.split(',').map((x) => x.trim()) : [];
    }
    default:
      return value;
  }
}

class UserParameter {
  constructor(name, spec) {
    spec = spec || {};
    this.name = name;
    this.description = spec.description || '';
    this.type = TYPES.includes(spec.type) ? spec.type : guessType(spec.default);
    this._default = spec.default;
    try {
      this.default = coerce(this.type, spec.default);
    } catch (e) {
      this.default = null;
    }
    this.min = spec.min === undefined ? undefined : coerce(this.type, spec.min);
    this.max = spec.max === undefined ? undefined : coerce(this.type, spec.max);
    this.allowed =
      Array.isArray(spec.allowed) ? spec.allowed.map((a) => coerce(this.type, a)) : undefined;
    this.expandedDefault = this.default;
  }

  describe(getenv, getshell) {
    const d = {
      name: this.name,
      description: this.description,
      type: this.type,
      default: this._default,
    };
    if (typeof this._default === 'string') {
      d.expanded_default = expandDefaults(this._default, { getenv, getshell, client: false });
    }
    if (this.min !== undefined) d.min = this.min;
    if (this.max !== undefined) d.max = this.max;
    if (this.allowed) d.allowed = this.allowed;
    return d;
  }

  validate(value) {
    const v = coerce(this.type, value);
    if (this.min !== undefined && v < this.min)
      throw new Error(`${this.name}=${v} is less than min ${this.min}`);
    if (this.max !== undefined && v > this.max)
      throw new Error(`${this.name}=${v} is greater than max ${this.max}`);
    if (this.allowed && !this.allowed.some((a) => String(a) === String(v)))
      throw new Error(
        `${this.name}=${v} not one of allowed values: ${this.allowed.join(',')}`
      );
    return v;
  }
}

class CatalogEntry {
  constructor(catalog, name, spec) {
    this.catalog = catalog;
    this.name = name;
    this.description = spec.description || '';
    this.driver = spec.driver;
    this.args = spec.args || {};
    this.metadata = spec.metadata || {};
    this.catalogDir = catalog.catalogDir;
    this.getenv = catalog.getenv;
    this.getshell = catalog.getshell;
    this.parameters = Object.entries(spec.parameters || {}).map(
      ([n, s]) => new UserParameter(n, s)
    );
  }

  describe() {
    return {
      name: this.name,
      driver: this.driver,
      description: this.description,
      args: this.args,
      parameters: this.parameters.map((p) => p.describe(this.getenv, this.getshell)),
    };
  }

  /** Resolve final open-args and load the underlying file. */
  open(userInputs) {
    const base = Object.assign({ CATALOG_DIR: this.catalogDir }, this.args);
    const openArgs = mergePars(base, userInputs, this.parameters, {
      client: false,
      getenv: this.getenv,
      getshell: this.getshell,
    });
    const data = this.load(openArgs);
    const params = {};
    for (const p of this.parameters) params[p.name] = openArgs[p.name];
    const extras = Object.keys(userInputs || {}).filter(
      (k) => !this.parameters.some((p) => p.name === k)
    );
    return {
      catalog: this.catalog.name,
      entry: this.name,
      driver: this.driver,
      getenv: this.getenv,
      getshell: this.getshell,
      parameters: params,
      extra_inputs: extras,
      data,
    };
  }

  load(openArgs) {
    const rel = this.args && this.args.url;
    if (!rel) throw new Error("entry spec has no args.url");
    const file = path.resolve(this.catalogDir, rel);
    const text = fs.readFileSync(file, 'utf8');
    if (this.driver === 'text') return { format: 'text', content: text };
    const { header, rows } = parseCsv(text);
    let out = rows;
    for (const p of this.parameters) {
      if (p.type === 'str' && header.includes(p.name)) {
        const v = openArgs[p.name];
        if (v && v !== 'ALL') out = out.filter((r) => String(r[p.name]) === String(v));
      }
    }
    const limit = Math.max(1, Number(openArgs.limit || 20) || 20);
    return { format: 'csv', url: rel, header, matched: out.length, rows: out.slice(0, limit) };
  }
}

class Catalog {
  constructor(data, catalogDir) {
    if (!data || typeof data !== 'object' || Array.isArray(data))
      throw new Error('catalog spec must be an object');
    this.name = data.name;
    this.description = data.description || '';
    this.metadata = data.metadata || {};
    this.catalogDir = catalogDir;
    // Feature: parameter defaults may be derived dynamically from the
    // environment and from shell commands on the machine where the catalog
    // is loaded. Both are enabled by default.
    this.getenv = data.getenv === undefined ? true : !!data.getenv;
    this.getshell = data.getshell === undefined ? true : !!data.getshell;
    this.entries = new Map();
    const sources = data.sources || {};
    for (const name of Object.keys(sources)) {
      this.entries.set(name, new CatalogEntry(this, name, sources[name]));
    }
  }

  getEntry(name) {
    return this.entries.get(name);
  }

  describe() {
    return {
      name: this.name,
      description: this.description,
      metadata: this.metadata,
      catalog_dir: this.catalogDir,
      getenv: this.getenv,
      getshell: this.getshell,
      entry_count: this.entries.size,
      entries: Array.from(this.entries.values()).map((e) => e.describe()),
    };
  }
}

/** Schema validation for uploaded catalog specs. Returns list of errors. */
function validateCatalogSpec(data) {
  const errors = [];
  if (!data || typeof data !== 'object' || Array.isArray(data))
    return ['catalog must be a JSON object'];
  if (typeof data.name !== 'string' || !/^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$/.test(data.name))
    errors.push("'name' must be a short identifier string");
  const sources = data.sources;
  if (!sources || typeof sources !== 'object' || Array.isArray(sources)) {
    errors.push("'sources' must be an object mapping entry names to specs");
    return errors;
  }
  for (const [name, spec] of Object.entries(sources)) {
    if (!spec || typeof spec !== 'object' || Array.isArray(spec)) {
      errors.push(`source '${name}' must be an object`);
      continue;
    }
    if (!DRIVERS.includes(spec.driver))
      errors.push(`source '${name}': 'driver' must be one of ${DRIVERS.join(', ')}`);
    if (spec.args !== undefined && (typeof spec.args !== 'object' || spec.args === null))
      errors.push(`source '${name}': 'args' must be an object`);
    if (spec.args && spec.args.url !== undefined && typeof spec.args.url !== 'string')
      errors.push(`source '${name}': 'args.url' must be a string`);
    const pars = spec.parameters;
    if (pars !== undefined) {
      if (typeof pars !== 'object' || pars === null || Array.isArray(pars)) {
        errors.push(`source '${name}': 'parameters' must be an object`);
      } else {
        for (const [pn, ps] of Object.entries(pars)) {
          if (!ps || typeof ps !== 'object') {
            errors.push(`source '${name}': parameter '${pn}' must be an object`);
            continue;
          }
          if (ps.type !== undefined && !TYPES.includes(ps.type))
            errors.push(
              `source '${name}': parameter '${pn}' has unknown type '${ps.type}' (choose from ${TYPES.join(', ')})`
            );
          if (ps.allowed !== undefined && !Array.isArray(ps.allowed))
            errors.push(`source '${name}': parameter '${pn}' 'allowed' must be a list`);
        }
      }
    }
  }
  return errors;
}

module.exports = { Catalog, CatalogEntry, UserParameter, coerce, validateCatalogSpec, TYPES, DRIVERS };
