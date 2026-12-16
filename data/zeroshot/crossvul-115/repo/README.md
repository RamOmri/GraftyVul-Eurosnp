# ArtifactMirror

A small web application for mirroring remote artifact repositories onto local
disk. You register a repository by its **manifest URL**; the app fetches the
manifest (JSON), downloads each listed file, keeps a local mirror under
`data/store/<repo-id>/` preserving the upstream layout, verifies SHA-256
checksums, can prune local files that disappeared upstream, and shows a drift
report and sync history.

## Run

    npm start        # installs dependencies and starts the server on :3000

Requires Node.js >= 18 (uses the built-in `fetch`).

## Manifest format

```json
{
  "name": "my-repo",
  "files": [
    { "path": "packages/libfoo-1.0.0.tar.gz", "url": "/files/libfoo.tar.gz",
      "sha256": "...", "size": 1234 }
  ]
}
