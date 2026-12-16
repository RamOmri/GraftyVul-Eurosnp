'use strict';

/** File-backed catalog persistence: repo/data/catalogs/<name>/catalog.json */

const fs = require('fs');
const path = require('path');
const { Catalog } = require('./catalog');

const CATALOGS_DIR = path.join(__dirname, '..', 'data', 'catalogs');

const catalogs = new Map();

function loadAll() {
  fs.mkdirSync(CATALOGS_DIR, { recursive: true });
  for (const d of fs.readdirSync(CATALOGS_DIR, { withFileTypes: true })) {
    if (!d.isDirectory()) continue;
    const file = path.join(CATALOGS_DIR, d.name, 'catalog.json');
    if (!fs.existsSync(file)) continue;
    try {
      const data = JSON.parse(fs.readFileSync(file, 'utf8'));
      const cat = new Catalog(data, path.join(CATALOGS_DIR, d.name));
      catalogs.set(cat.name, cat);
    } catch (e) {
      console.error(`[store] skipping ${d.name}: ${e.message}`);
    }
  }
  console.log(`[store] loaded ${catalogs.size} catalog(s) from ${CATALOGS_DIR}`);
}

function list() {
  return Array.from(catalogs.values()).map((c) => ({
    name: c.name,
    description: c.description,
    entry_count: c.entries.size,
  }));
}

function get(name) {
  return catalogs.get(name);
}

function exists(name) {
  return catalogs.has(name);
}

function save(data) {
  const name = data.name;
  const dir = path.join(CATALOGS_DIR, name);
  fs.mkdirSync(dir, { recursive: true });
  fs.writeFileSync(path.join(dir, 'catalog.json'), JSON.stringify(data, null, 2) + '\n');
  catalogs.set(name, new Catalog(data, dir));
  return catalogs.get(name);
}

function remove(name) {
  fs.rmSync(path.join(CATALOGS_DIR, name), { recursive: true, force: true });
  catalogs.delete(name);
}

function search(q) {
  const needle = q.toLowerCase();
  const out = [];
  for (const cat of catalogs.values()) {
    const catHit = `${cat.name} ${cat.description} ${JSON.stringify(cat.metadata)}
      .toLowerCase()
      .includes(needle);
    const entries = Array.from(cat.entries.values())
      .filter((e) => `${e.name} ${e.description}`.toLowerCase().includes(needle))
      .map((e) => ({ entry: e.name, description: e.description }));
    if (catHit || entries.length)
      out.push({ catalog: cat.name, description: cat.description, entries });
  }
  return out;
}

module.exports = { CATALOGS_DIR, loadAll, list, get, exists, save, remove, search };
