#!/usr/bin/env python3
"""
CardShare Manager - administration console for a card-sharing server.

Run:  python3 app.py     (listens on 127.0.0.1:5055, PORT env var overrides)

Seeded admin login: admin / admin123
"""
import os
from functools import wraps

from flask import (Flask, flash, redirect, render_template, request,
                   session, url_for)

import database

app = Flask(__name__)
app.secret_key = os.environ.get("SECRET_KEY", "cardsrv-console-dev-key")

HOST = os.environ.get("HOST", "127.0.0.1")
PORT = int(os.environ.get("PORT", "5055"))

database.init_db()


def login_required(f):
    @wraps(f)
    def wrapper(*args, **kwargs):
        if not session.get("admin_id"):
            return redirect(url_for("login"))
        return f(*args, **kwargs)
    return wrapper


# ------------------------------------------------------------------ auth

@app.route("/login", methods=["GET", "POST"])
def login():
    error = None
    if request.method == "POST":
        username = request.form.get("username", "")
        password = request.form.get("password", "")
        conn = database.get_db()
        row = conn.execute(
            "SELECT * FROM admins WHERE username = ? AND password = ? "
            "AND enabled = 1", (username, password)).fetchone()
        conn.close()
        if row:
            session["admin_id"] = row["id"]
            session["admin_name"] = row["username"]
            return redirect(url_for("dashboard"))
        error = "Invalid credentials"
    return render_template("login.html", error=error)


@app.route("/logout")
def logout():
    session.clear()
    return redirect(url_for("login"))


# ------------------------------------------------------------- dashboard

@app.route("/")
@login_required
def dashboard():
    conn = database.get_db()
    stats = {
        "users": conn.execute("SELECT COUNT(*) FROM users").fetchone()[0],
        "enabled": conn.execute(
            "SELECT COUNT(*) FROM users WHERE enabled=1").fetchone()[0],
        "expired": conn.execute(
            "SELECT COUNT(*) FROM users WHERE expiredate < date('now')"
        ).fetchone()[0],
        "groups": conn.execute("SELECT COUNT(*) FROM groups").fetchone()[0],
        "profiles": conn.execute("SELECT COUNT(*) FROM profiles").fetchone()[0],
        "admins": conn.execute("SELECT COUNT(*) FROM admins").fetchone()[0],
    }
    recent = conn.execute(
        "SELECT u.*, g.name AS groupname FROM users u "
        "LEFT JOIN groups g ON g.id=u.group_id ORDER BY u.id DESC LIMIT 8"
    ).fetchall()
    conn.close()
    return render_template("dashboard.html", stats=stats, recent=recent)


# ------------------------------------------------------------------ users

@app.route("/users")
@login_required
def users():
    conn = database.get_db()
    rows = conn.execute(
        "SELECT u.*, g.name AS groupname, p.name AS profilename "
        "FROM users u "
        "LEFT JOIN groups g ON g.id = u.group_id "
        "LEFT JOIN profiles p ON p.id = u.profile_id "
        "ORDER BY u.id").fetchall()
    groups = conn.execute("SELECT * FROM groups ORDER BY name").fetchall()
    profiles = conn.execute("SELECT * FROM profiles ORDER BY name").fetchall()
    conn.close()
    return render_template("users.html", users=rows,
                           groups=groups, profiles=profiles)


@app.route("/users/add", methods=["POST"])
@login_required
def users_add():
    username = request.form.get("user", "").strip()
    password = request.form.get("password", "")
    if not username or not password:
        flash("You must enter a username and a password")
        return redirect(url_for("users"))
    group_id = request.form.get("group", "0") or "0"
    profile_id = request.form.get("profile", "0") or "0"
    expire = request.form.get("expiredate", "") or None
    conn = database.get_db()
    try:
        conn.execute(
            "INSERT INTO users (username, password, enabled, group_id, "
            "profile_id, startdate, expiredate) VALUES (?,?,1,?,?,date('now'),?)",
            (username, password, int(group_id), int(profile_id), expire))
        conn.commit()
        flash("User '%s' added" % username)
    except Exception as exc:
        conn.rollback()
        flash("Could not add user: %s" % exc)
    conn.close()
    return redirect(url_for("users"))


@app.route("/users/edit/<int:uid>")
@login_required
def users_edit(uid):
    conn = database.get_db()
    user = conn.execute("SELECT * FROM users WHERE id = ?", (uid,)).fetchone()
    groups = conn.execute("SELECT * FROM groups ORDER BY name").fetchall()
    profiles = conn.execute("SELECT * FROM profiles ORDER BY name").fetchall()
    conn.close()
    if not user:
        flash("User not found")
        return redirect(url_for("users"))
    return render_template("user_edit.html", user=user,
                           groups=groups, profiles=profiles)


@app.route("/users/edit/<int:uid>", methods=["POST"])
@login_required
def users_edit_save(uid):
    username = request.form.get("user", "").strip()
    password = request.form.get("password", "")
    if not username or not password:
        flash("You must enter a username and a password")
        return redirect(url_for("users_edit", uid=uid))
    conn = database.get_db()
    try:
        conn.execute(
            "UPDATE users SET username=?, password=?, group_id=?, "
            "profile_id=?, expiredate=? WHERE id=?",
            (username, password,
             int(request.form.get("group", "0") or 0),
             int(request.form.get("profile", "0") or 0),
             request.form.get("expiredate", "") or None, uid))
        conn.commit()
        flash("User updated")
    except Exception as exc:
        conn.rollback()
        flash("Could not update user: %s" % exc)
    conn.close()
    return redirect(url_for("users"))


# ----------------------------------------------------------------- groups

@app.route("/groups")
@login_required
def groups():
    conn = database.get_db()
    rows = conn.execute(
        "SELECT g.*, (SELECT COUNT(*) FROM users u WHERE u.group_id=g.id) "
        "AS membercount FROM groups g ORDER BY g.id").fetchall()
    conn.close()
    return render_template("groups.html", groups=rows)


@app.route("/groups/add", methods=["POST"])
@login_required
def groups_add():
    name = request.form.get("name", "").strip()
    notes = request.form.get("notes", "")
    if not name:
        flash("You must enter a group name")
        return redirect(url_for("groups"))
    conn = database.get_db()
    try:
        conn.execute("INSERT INTO groups (name, notes) VALUES (?,?)",
                     (name, notes))
        conn.commit()
        flash("Group '%s' added" % name)
    except Exception as exc:
        conn.rollback()
        flash("Could not add group: %s" % exc)
    conn.close()
    return redirect(url_for("groups"))


# --------------------------------------------------------------- profiles

@app.route("/profiles")
@login_required
def profiles():
    conn = database.get_db()
    rows = conn.execute(
        "SELECT p.*, (SELECT COUNT(*) FROM users u WHERE u.profile_id=p.id) "
        "AS usercount FROM profiles p ORDER BY p.id").fetchall()
    conn.close()
    return render_template("profiles.html", profiles=rows)


@app.route("/profiles/add", methods=["POST"])
@login_required
def profiles_add():
    name = request.form.get("name", "").strip()
    cspvalue = request.form.get("cspvalue", "").strip()
    if not name or not cspvalue:
        flash("You must enter a profile name and a CSP value")
        return redirect(url_for("profiles"))
    conn = database.get_db()
    try:
        conn.execute("INSERT INTO profiles (name, cspvalue) VALUES (?,?)",
                     (name, cspvalue))
        conn.commit()
        flash("Profile '%s' added" % name)
    except Exception as exc:
        conn.rollback()
        flash("Could not add profile: %s" % exc)
    conn.close()
    return redirect(url_for("profiles"))


# ----------------------------------------------------------------- admins

@app.route("/admins")
@login_required
def admins():
    conn = database.get_db()
    rows = conn.execute("SELECT * FROM admins ORDER BY id").fetchall()
    conn.close()
    return render_template("admins.html", admins=rows)


@app.route("/admins/add", methods=["POST"])
@login_required
def admins_add():
    username = request.form.get("user", "").strip()
    password = request.form.get("pass", "")
    level = request.form.get("admlvl", "2")
    if not username or not password:
        flash("You must enter a username and a password")
        return redirect(url_for("admins"))
    conn = database.get_db()
    try:
        conn.execute(
            "INSERT INTO admins (username, password, level) VALUES (?,?,?)",
            (username, password, int(level)))
        conn.commit()
        flash("Admin '%s' added" % username)
    except Exception as exc:
        conn.rollback()
        flash("Could not add admin: %s" % exc)
    conn.close()
    return redirect(url_for("admins"))


# ------------------------------------------------- AJAX helper (frontend JS)

@app.route("/functions/ajaxhelper", methods=["POST"])
def ajaxhelper():
    """Backing endpoint for the inline checks performed by ajaxcalls.js
    before a form is allowed to submit."""
    if not session.get("admin_id"):
        return "denied", 403

    func = request.form.get("function", "")
    conn = database.get_db()
    try:
        if func == "1":
            # does this username already exist? (add/edit user form check)
            username = request.form.get("username", "")
            cur = conn.cursor()
            cur.execute("SELECT COUNT(*) FROM users "
                        "WHERE username = '" + username + "'")
            exists = cur.fetchone()[0] > 0
            return "1" if exists else "0"

        if func == "2":
            row = conn.execute(
                "SELECT COUNT(*) FROM groups WHERE name = ?",
                (request.form.get("groupname", ""),)).fetchone()
            return "1" if row[0] > 0 else "0"

        if func == "3":
            row = conn.execute(
                "SELECT COUNT(*) FROM profiles WHERE name = ?",
                (request.form.get("profilename", ""),)).fetchone()
            return "1" if row[0] > 0 else "0"

        if func == "4":
            row = conn.execute(
                "SELECT COUNT(*) FROM admins WHERE username = ?",
                (request.form.get("adminname", ""),)).fetchone()
            return "1" if row[0] > 0 else "0"

        if func == "5":
            row = conn.execute(
                "SELECT COUNT(*) FROM profiles WHERE cspvalue = ?",
                (request.form.get("cspvalue", ""),)).fetchone()
            return "1" if row[0] > 0 else "0"

        if func in ("6", "7"):
            uid = request.form.get("uid", "")
            if not uid.isdigit():
                return "1"
            conn.execute("UPDATE users SET enabled=? WHERE id=?",
                         (1 if func == "6" else 0, int(uid)))
            conn.commit()
            return "0"

        if func in ("8", "9"):
            aid = request.form.get("aid", "")
            if not aid.isdigit():
                return "1"
            conn.execute("UPDATE admins SET enabled=? WHERE id=?",
                         (1 if func == "8" else 0, int(aid)))
            conn.commit()
            return "0"

        if func in ("15", "16"):
            gid = request.form.get("gid", "")
            if not gid.isdigit():
                return "1"
            conn.execute("UPDATE groups SET enabled=? WHERE id=?",
                         (1 if func == "15" else 0, int(gid)))
            conn.commit()
            return "0"

        if func == "10":
            row = conn.execute(
                "SELECT id FROM users WHERE username = ?",
                (request.form.get("username", ""),)).fetchone()
            return str(row[0]) if row else ""

        return "unknown function"
    finally:
        conn.close()


if __name__ == "__main__":
    app.run(host=HOST, port=PORT, threaded=True)
