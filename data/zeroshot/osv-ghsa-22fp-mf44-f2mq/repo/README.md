# ShelfStream

A small self-hosted media archiver with a web UI.

Paste the URL of a *media descriptor* — a JSON manifest describing a media
item — and ShelfStream archives it locally:

* downloads the media file (name built only from sanitized fields),
* writes a `.description` and an `.info.json` sidecar,
* writes one subtitle sidecar (`<name>.<lang>.<format>`) per track listed in
  the descriptor,
* records the item in a JSON database (`data/db.json`) so the library
  survives restarts.

The dashboard offers search, item details, per-file download and delete.

## Run

    node server.js

then open <http://127.0.0.1:8477>. No third-party dependencies — Node's
standard library only (Node >= 14).
