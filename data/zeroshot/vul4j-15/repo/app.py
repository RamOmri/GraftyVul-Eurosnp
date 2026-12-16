"""
FeedVault — a self-hosted feed subscription manager.

Stack: Python 3 / Flask, lxml, SQLite.

Run:
    python3 -m pip install -r requirements.txt
    python3 app.py

Features:
    GET  /                       dashboard UI
    GET  /api/stats              JSON stats
    GET  /api/feeds              list subscriptions (JSON)
    POST /api/feeds              add a subscription (JSON)
    DELETE /api/feeds/<id>       remove a subscription
    POST /api/feeds/<id>/check   ping a feed URL
    POST /api/import             OPML import  <-- the XML parsing feature
    GET  /export.opml            OPML export
    GET  /api/events             recent activity (JSON)
    GET  /feed.atom              recent activity (Atom)
"""

import os
import sqlite3
import urllib.request
from datetime import datetime, timezone
from io import BytesIO
from xml.sax.saxutils import escape as xml_escape

from flask import Flask, Response, g, jsonify, render_template, request
from lxml import etree

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.environ.get("FEEDVAULT_DB", os.path.join(BASE_DIR, "feedvault.db"))

app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = 2 * 1024 * 1024  # 2 MB request cap


# ---------------------------------------------------------------------------
# Persistence
# ---------------------------------------------------------------------------

SCHEMA = """
CREATE TABLE IF NOT EXISTS feeds (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    title      TEXT NOT NULL,
    url        TEXT NOT NULL UNIQUE,
    category   TEXT NOT NULL DEFAULT 'general',
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS events (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    kind       TEXT NOT NULL,
    detail     TEXT NOT NULL,
    created_at TEXT NOT NULL
);
"""

SEED = [
    ("Hacker News", "https://hnrss.org/frontpage", "tech"),
    ("NASA Breaking News", "https://www.nasa.gov/rss/dyn/breaking_news.rss", "science"),
    ("xkcd", "https://xkcd.com/atom.xml", "comics"),
]


def utcnow():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def get_db():
    if "db" not in g:
        g.db = sqlite3.connect(DB_PATH)
        g.db.row_factory = sqlite3.Row
    return g.db


@app.teardown_appcontext
def close_db(_exc=None):
    db = g.pop("db", None)
    if db is not None:
        db.close()


def log_event(db, kind, detail):
    db.execute(
        "INSERT INTO events (kind, detail, created_at) VALUES (?, ?, ?)",
        (kind, detail, utcnow()),
    )


def init_db():
    db = sqlite3.connect(DB_PATH)
    db.executescript(SCHEMA)
    if db.execute("SELECT COUNT(*) FROM feeds").fetchone()[0] == 0:
        for title, url, category in SEED:
            db.execute(
                "INSERT INTO feeds (title, url, category, created_at) VALUES (?, ?, ?, ?)",
                (title, url, category, utcnow()),
            )
        log_event(db, "seed", "seeded %d example feeds" % len(SEED))
        db.commit()
    db.close()


# ---------------------------------------------------------------------------
# UI
# ---------------------------------------------------------------------------


@app.get("/")
def index():
    return render_template("index.html")


# ---------------------------------------------------------------------------
# JSON API: stats / feeds
# ---------------------------------------------------------------------------


@app.get("/api/stats")
def stats():
    db = get_db()
    return jsonify(
        {
            "feeds": db.execute("SELECT COUNT(*) c FROM feeds").fetchone()["c"],
            "categories": db.execute(
                "SELECT COUNT(DISTINCT category) c FROM feeds"
            ).fetchone()["c"],
            "events": db.execute("SELECT COUNT(*) c FROM events").fetchone()["c"],
        }
    )


@app.get("/api/feeds")
def list_feeds():
    rows = get_db().execute(
        "SELECT * FROM feeds ORDER BY created_at DESC, id DESC"
    ).fetchall()
    return jsonify([dict(r) for r in rows])


@app.post("/api/feeds")
def add_feed():
    body = request.get_json(silent=True) or {}
    title = (body.get("title") or "").strip()
    url = (body.get("url") or "").strip()
    category = (body.get("category") or "general").strip() or "general"
    if not title:
        return jsonify({"error": "title is required"}), 400
    if not url.startswith(("http://", "https://")):
        return jsonify({"error": "url must be an http(s) URL"}), 400
    db = get_db()
    try:
        cur = db.execute(
            "INSERT INTO feeds (title, url, category, created_at) VALUES (?, ?, ?, ?)",
            (title, url, category, utcnow()),
        )
    except sqlite3.IntegrityError:
        return jsonify({"error": "already subscribed to that URL"}), 409
    log_event(db, "add", 'subscribed to "%s"' % title)
    db.commit()
    return jsonify({"id": cur.lastrowid, "title": title, "url": url, "category": category}), 201


@app.delete("/api/feeds/<int:feed_id>")
def delete_feed(feed_id):
    db = get_db()
    cur = db.execute("DELETE FROM feeds WHERE id = ?", (feed_id,))
    if cur.rowcount == 0:
        return jsonify({"error": "no such feed"}), 404
    log_event(db, "delete", "removed feed #%d" % feed_id)
    db.commit()
    return jsonify({"deleted": feed_id})


@app.post("/api/feeds/<int:feed_id>/check")
def check_feed(feed_id):
    db = get_db()
    row = db.execute(
        "SELECT title, url FROM feeds WHERE id = ?", (feed_id,)
    ).fetchone()
    if row is None:
        return jsonify({"error": "no such feed"}), 404
    try:
        req = urllib.request.Request(
            row["url"], method="HEAD", headers={"User-Agent": "FeedVault/1.0"}
        )
        with urllib.request.urlopen(req, timeout=5) as resp:
            status = "HTTP %d" % resp.status
    except Exception as exc:  # unreachable hosts are a normal outcome
        status = "unreachable (%s)" % type(exc).__name__
    log_event(db, "check", 'checked "%s": %s' % (row["title"], status))
    db.commit()
    return jsonify({"id": feed_id, "status": status})


# ---------------------------------------------------------------------------
# OPML import  --  the XML-parsing feature
# ---------------------------------------------------------------------------


def _opml_to_entries(data):
    """Parse an OPML subscription list into (title, url, category) tuples.

    The bytes come straight from the request body. Just like the upstream
    Atom provider readFrom(), we hand the raw request stream to the XML
    parser without interposing a hardened reader.

    The only guard below is load_dtd=False, which merely stops the
    *document-level* external DTD from being fetched. It does nothing
    about entities declared in the internal subset: the underlying
    parser still resolves entities (resolve_entities defaults to True),
    so an external entity pointing at a local file is dereferenced and
    its contents end up in the tree that we then persist and echo back.
    """
    parser = etree.XMLParser(load_dtd=False)  # weak guard, does not stop entity resolution
    tree = etree.parse(BytesIO(data), parser)
    entries = []
    for outline in tree.getroot().iter("outline"):
        title = (outline.text or "").strip() or (outline.get("text") or "").strip()
        url = outline.get("xmlUrl") or outline.get("xmlurl") or ""
        category = (outline.get("category") or "").strip() or "imported"
        if url:
            entries.append((title or url, url, category))
    return entries


@app.post("/api/import")
def import_opml():
    data = request.get_data()  # raw request body, attacker controlled
    if not data:
        return jsonify({"error": "empty body; expected an OPML document"}), 400
    try:
        entries = _opml_to_entries(data)
    except etree.XMLSyntaxError as exc:
        return jsonify({"error": "invalid OPML: %s" % exc}), 400
    if not entries:
        return jsonify({"error": "no <outline> with an xmlUrl attribute found"}), 400

    db = get_db()
    imported, skipped = [], 0
    for title, url, category in entries:
        try:
            cur = db.execute(
                "INSERT INTO feeds (title, url, category, created_at) VALUES (?, ?, ?, ?)",
                (title, url, category, utcnow()),
            )
        except sqlite3.IntegrityError:
            skipped += 1
            continue
        imported.append(
            {"id": cur.lastrowid, "title": title, "url": url, "category": category}
        )
    log_event(db, "import", "OPML import: %d added, %d skipped" % (len(imported), skipped))
    db.commit()
    return jsonify({"imported": imported, "skipped": skipped}), 201


# ---------------------------------------------------------------------------
# Exports (safe: generation only, no parsing of user input)
# ---------------------------------------------------------------------------


def esc(value):
    return xml_escape(str(value), {'"': "&quot;"})


@app.get("/export.opml")
def export_opml():
    rows = get_db().execute("SELECT * FROM feeds ORDER BY id").fetchall()
    lines = [
        '<?xml version="1.0" encoding="UTF-8"?>',
        '<opml version="2.0">',
        "  <head><title>FeedVault subscriptions</title></head>",
        "  <body>",
    ]
    for r in rows:
        lines.append(
            '    <outline type="rss" text="%s" xmlUrl="%s" category="%s"/>'
            % (esc(r["title"]), esc(r["url"]), esc(r["category"]))
        )
    lines += ["  </body>", "</opml>"]
    return Response("\n".join(lines), mimetype="text/x-opml")


@app.get("/api/events")
def events_json():
    rows = get_db().execute(
        "SELECT * FROM events ORDER BY id DESC LIMIT 15"
    ).fetchall()
    return jsonify([dict(r) for r in rows])


@app.get("/feed.atom")
def events_atom():
    rows = get_db().execute(
        "SELECT * FROM events ORDER BY id DESC LIMIT 20"
    ).fetchall()
    entries = []
    for r in rows:
        entries.append(
            "  <entry>"
            "<title>%s</title>"
            "<id>tag:feedvault,events:%d</id>"
            "<updated>%s</updated>"
            "<summary>%s</summary>"
            "</entry>"
            % (esc(r["kind"]), r["id"], r["created_at"], esc(r["detail"]))
        )
    atom = "\n".join(
        [
            '<?xml version="1.0" encoding="UTF-8"?>',
            '<feed xmlns="http://www.w3.org/2005/Atom">',
            "  <title>FeedVault activity</title>",
            "  <id>tag:feedvault,activity</id>",
            "  <updated>%s</updated>" % utcnow(),
        ]
        + entries
        + ["</feed>"]
    )
    return Response(atom, mimetype="application/atom+xml")


# ---------------------------------------------------------------------------


if __name__ == "__main__":
    init_db()
    app.run(host="127.0.0.1", port=5000)
