"""SQLite schema and seed data for the CardShare Manager console."""
import os
import sqlite3
from datetime import date, timedelta

BASE = os.path.dirname(os.path.abspath(__file__))
DATA_DIR = os.path.join(BASE, "data")
DB_PATH = os.path.join(DATA_DIR, "cardsrv.db")

SCHEMA = """
CREATE TABLE IF NOT EXISTS admins (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT NOT NULL UNIQUE,
    password TEXT NOT NULL,
    level INTEGER NOT NULL DEFAULT 2,
    enabled INTEGER NOT NULL DEFAULT 1
);

CREATE TABLE IF NOT EXISTS groups (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL UNIQUE,
    notes TEXT NOT NULL DEFAULT '',
    enabled INTEGER NOT NULL DEFAULT 1
);

CREATE TABLE IF NOT EXISTS profiles (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL UNIQUE,
    cspvalue TEXT NOT NULL UNIQUE
);

CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT NOT NULL UNIQUE,
    password TEXT NOT NULL,
    enabled INTEGER NOT NULL DEFAULT 1,
    group_id INTEGER NOT NULL,
    profile_id INTEGER NOT NULL,
    startdate TEXT NOT NULL,
    expiredate TEXT NOT NULL
);
"""


def get_db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    os.makedirs(DATA_DIR, exist_ok=True)
    conn = get_db()
    conn.executescript(SCHEMA)

    if conn.execute("SELECT COUNT(*) FROM admins").fetchone()[0] == 0:
        today = date.today()
        conn.executemany(
            "INSERT INTO admins (username, password, level, enabled) VALUES (?,?,?,?)",
            [
                # the documented demo account
                ("admin", "admin123", 1, 1),
                # a second super admin; credentials intentionally undocumented
                ("sysop", "Sup3rS3cretPa55", 1, 1),
                ("helpdesk", "helperpass01", 2, 1),
            ],
        )

    if conn.execute("SELECT COUNT(*) FROM groups").fetchone()[0] == 0:
        conn.executemany(
            "INSERT INTO groups (name, notes, enabled) VALUES (?,?,?)",
            [
                ("Default", "Standard customer group", 1),
                ("Premium", "Paying subscribers, full package list", 1),
                ("Trial", "14 day evaluation accounts", 1),
            ],
        )

    if conn.execute("SELECT COUNT(*) FROM profiles").fetchone()[0] == 0:
        conn.executemany(
            "INSERT INTO profiles (name, cspvalue) VALUES (?,?)",
            [
                ("Standard", "std-01"),
                ("PremiumHD", "hd-02"),
                ("Trial", "trial-03"),
            ],
        )

    if conn.execute("SELECT COUNT(*) FROM users").fetchone()[0] == 0:
        today = date.today()
        rows = []
        for i, (name, group, profile, enabled, days) in enumerate([
            ("alice", 1, 1, 1, 180),
            ("bob", 2, 2, 1, 365),
            ("charlie", 3, 3, 1, 14),
            ("dave", 1, 1, 0, -3),
            ("eve", 2, 2, 1, 90),
            ("frank", 3, 3, 0, -30),
        ], start=1):
            rows.append((
                name, name + "pass" + str(100 + i), enabled, group, profile,
                today.isoformat(), (today + timedelta(days=days)).isoformat(),
            ))
        conn.executemany(
            "INSERT INTO users (username, password, enabled, group_id, "
            "profile_id, startdate, expiredate) VALUES (?,?,?,?,?,?,?)",
            rows,
        )

    conn.commit()
    conn.close()
