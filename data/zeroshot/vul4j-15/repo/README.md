# FeedVault — self-hosted feed subscription manager

A small but complete web app (Python 3 / Flask + lxml + SQLite) for managing
RSS/Atom feed subscriptions: subscribe manually, import & export OPML,
check feeds, and follow an activity log served both as JSON and as an
Atom feed.

## Run

```bash
python3 -m pip install -r requirements.txt
python3 app.py
```

Then open http://127.0.0.1:5000/ .

## Features

* Dashboard with live stats (subscriptions, categories, events)
* Add / delete subscriptions (JSON API, persisted in SQLite)
* OPML import (`POST /api/import`, `application/xml` request body)
* OPML export (`GET /export.opml`)
* Feed health check (`POST /api/feeds/<id>/check`)
* Activity log as JSON (`GET /api/events`) and as Atom (`GET /feed.atom`)
