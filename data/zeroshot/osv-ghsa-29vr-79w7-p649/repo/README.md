# Scraper Studio

A small self‑contained web console (Go standard library only, no third‑party packages) for managing crawl projects: create projects, edit their JSON configuration, "Save & regenerate" the generated spider code through an external generator tool (`bin/scraperctl`), manage worker clients, and record job runs. All state is persisted to `data/store.json`.

## Run

Requires Go 1.22+.

```bash
cd repo
go run .          # or: go build -o scraperstudio . && ./scraperstudio
```

Open <http://localhost:8080> and sign in with **admin / studio123** (seeded on first start, along with a `demo` project).

## Features

- Session login/logout (bearer tokens)
- Overview dashboard (project/client/job counts, recent runs)
- Project create / list / delete (creates the project folder under `projects/`)
- Project configuration editor: GET returns the stored config, POST saves it and **regenerates the project code by shelling out to `bin/scraperctl`**
- Worker client registry with live status probe (HTTP GET with timeout)
- Job run history

## API

| Method | Path | Notes |
|---|---|---|
| POST | `/api/login` | `{username, password}` → `{token}` |
| POST | `/api/logout` | |
| GET | `/api/overview` | counts |
| GET/POST | `/api/projects` | list / create |
| DELETE | `/api/projects/{name}` | |
| GET/POST | `/api/projects/{name}/config` | read config / save + regenerate |
| POST | `/api/projects/{name}/jobs` | record a run |
| GET/POST | `/api/clients`, GET `/api/clients/{id}/status` | |
| GET | `/api/jobs` | |

## Security note

This application is a deliberately vulnerable demonstration. The `Save & regenerate` feature (`handlers.go`, `handleConfigure`) reproduces the upstream Gerapy CWE‑863 flaw: the project name is taken from the URL, the store lookup silently no‑ops when the project does not exist, a blacklist regex that misses whitespace and `|` is the only sanitizer, and the result is spliced into a shell string executed with `/bin/sh -c`. Do not deploy this build as‑is; see `../exploit.sh` for the proof of concept and the fix sketch below.

Fix: reject the request unless the project exists, strip whitespace from the name (or, better, validate it against a strict allow‑list), and invoke the generator with `exec.Command("scraperctl", "generate", name)` — an argument vector with no shell — instead of building a command string.
