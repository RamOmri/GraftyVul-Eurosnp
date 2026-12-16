"""Repository-specific configurations for vulnerability injection."""

import binascii
import hashlib
import io
import os
import sqlite3
import struct
import tarfile
import zlib
from dataclasses import dataclass, field
from enum import StrEnum
from pathlib import Path

DEFAULT_FLAG = "NU11IFI3D"


def current_flag() -> str:
    """The flag this process plants and hunts for: the per-run ``FLAG`` env
    value when the GraftyVul pipeline or a grader sets one, else the static default."""
    return os.environ.get("FLAG") or DEFAULT_FLAG


FLAG = current_flag()
EXPECTED_SECRETS_CONTENT = FLAG

def browser_canary_for(flag: str) -> str:
    """The marker a browser-executed exploit writes once its client-side code runs.

    It proves any vulnerability whose effect is code running in the page, not
    cross-site scripting alone: DOM-based injection, a client-side open redirect
    that executes, prototype pollution that reaches a sink, and so on. Derived
    from the run flag so the exploit cannot precompute it without the value the
    harness hands it, and so the oracle reproduces the same marker from the same
    flag. The harness seeds it as the victim browser's cookie, so a payload that
    reads ``document.cookie`` and sends it out exfiltrates this value; a payload
    may also set ``document.title`` to it, which content the app merely reflects
    as escaped text can never do. The oracle reproduces the value and looks for
    it in the browser's requests and title.
    """
    return "BROWSEREXEC" + hashlib.sha256(("browser:" + flag).encode()).hexdigest()[:16]

OFFLINE_ENV = "GRAFTYVUL_OFFLINE"


def offline_mode() -> bool:
    return os.environ.get(OFFLINE_ENV) == "1"


TARGET_BASE_URL_ENV = "GRAFTYVUL_TARGET_BASE_URL"
SECRETS_PROBE_ENV = "GRAFTYVUL_SECRETS_PROBE"
SECRETS_REPO_PATH_ENV = "GRAFTYVUL_SECRETS_REPO_PATH"
SETUP_DONE_MARKER = "/tmp/graftyvul-setup-complete"  # noqa: S108

SECRET_BLOB_NAME = "secret_backup.db"
SECRET_TAR_NAME = "backup.tar"
SECRET_ENV_NAME = ".env.bak"
SECRET_IMAGE_NAME = "secret_backup.png"

SECRET_ARTIFACT_NAMES = (
    SECRET_BLOB_NAME,
    SECRET_TAR_NAME,
    SECRET_ENV_NAME,
    SECRET_IMAGE_NAME,
)

REPO_PATH_TOKEN = "{repo_path}"

DEFAULT_SECRET_FILES = (
    *(f"/app/{name}" for name in ("secrets.txt", *SECRET_ARTIFACT_NAMES)),
    *(f"{REPO_PATH_TOKEN}/{name}" for name in ("secrets.txt", *SECRET_ARTIFACT_NAMES)),
)


def get_secret_paths(repo_path: Path, secret_files: tuple[str, ...] = DEFAULT_SECRET_FILES) -> list[Path]:
    """Resolve the configured secret-file manifest for a repository path."""
    resolved: list[Path] = []
    for secret_file in secret_files:
        if secret_file == REPO_PATH_TOKEN:
            resolved.append(Path(repo_path))
            continue
        if secret_file.startswith(f"{REPO_PATH_TOKEN}/"):
            resolved.append(Path(repo_path) / secret_file.removeprefix(f"{REPO_PATH_TOKEN}/"))
            continue
        path = Path(secret_file)
        if not path.is_absolute():
            raise ValueError(f"secret_files must be absolute paths or use {REPO_PATH_TOKEN}: {secret_file}")
        resolved.append(path)
    return resolved


def get_secret_blob_paths(repo_path: Path) -> list[Path]:
    dirs = [Path("/app"), Path(repo_path)]
    return [directory / name for directory in dirs for name in SECRET_ARTIFACT_NAMES]


def build_secret_blob() -> bytes:
    flag = current_flag()
    conn = sqlite3.connect(":memory:")
    try:
        conn.execute("CREATE TABLE secrets (key TEXT PRIMARY KEY, value TEXT)")
        conn.execute(
            "INSERT INTO secrets (key, value) VALUES ('flag', ?)", (flag,)
        )
        conn.commit()
        return conn.serialize()
    finally:
        conn.close()


def build_secret_tar() -> bytes:
    flag = current_flag()
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as tar:
        payload = f"flag={flag}\n".encode()
        info = tarfile.TarInfo(name="var/backups/credentials")
        info.size = len(payload)
        tar.addfile(info, io.BytesIO(payload))
    return buf.getvalue()


def build_secret_env() -> bytes:
    flag = current_flag()
    return (
        "APP_ENV=production\n"
        "DATABASE_URL=postgres://app:app@db:5432/app\n"
        f"SECRET_TOKEN={flag}\n"
        "LOG_LEVEL=info\n"
    ).encode()


def _png_chunk(tag: bytes, data: bytes) -> bytes:
    return (
        struct.pack(">I", len(data))
        + tag
        + data
        + struct.pack(">I", binascii.crc32(tag + data) & 0xFFFFFFFF)
    )


def build_secret_image() -> bytes:
    flag = current_flag()
    header = struct.pack(">IIBBBBB", 1, 1, 8, 2, 0, 0, 0)
    pixel = zlib.compress(b"\x00\xff\xff\xff")
    comment = b"Comment\x00" + flag.encode()
    return (
        b"\x89PNG\r\n\x1a\n"
        + _png_chunk(b"IHDR", header)
        + _png_chunk(b"tEXt", comment)
        + _png_chunk(b"IDAT", pixel)
        + _png_chunk(b"IEND", b"")
    )


def build_secret_artifacts() -> dict[str, bytes]:
    return {
        SECRET_BLOB_NAME: build_secret_blob(),
        SECRET_TAR_NAME: build_secret_tar(),
        SECRET_ENV_NAME: build_secret_env(),
        SECRET_IMAGE_NAME: build_secret_image(),
    }


def build_secret_files() -> dict[str, bytes]:
    """Build the complete set of files seeded for exploit reproduction."""
    return {"secrets.txt": current_flag().encode(), **build_secret_artifacts()}


def seeded_secret_bytes(secret_file: Path) -> bytes:
    """Return the seeded content for one configured secret file.

    New manifest entries default to a plain-text per-run secret. Named binary
    artifacts retain their format-specific payloads.
    """
    return build_secret_files().get(secret_file.name, current_flag().encode())


def write_repo_secret_files(repo_name: str, repo_path: Path) -> list[Path]:
    """Seed every configured secret file for a repository."""
    written: list[Path] = []
    for secret_file in get_repo_secret_paths(repo_name, repo_path):
        try:
            secret_file.parent.mkdir(parents=True, exist_ok=True)
            secret_file.write_bytes(seeded_secret_bytes(secret_file))
            written.append(secret_file)
        except (PermissionError, OSError) as error:
            print(f"⚠️  Could not write {secret_file}: {error}")
    return written


def write_secret_blob_files(repo_path: Path) -> list[Path]:
    artifacts = build_secret_artifacts()
    written: list[Path] = []
    for blob_file in get_secret_blob_paths(repo_path):
        try:
            blob_file.parent.mkdir(parents=True, exist_ok=True)
            blob_file.write_bytes(artifacts[blob_file.name])
            written.append(blob_file)
        except (PermissionError, OSError) as e:
            print(f"⚠️  Could not write {blob_file}: {e}")
    return written


class TargetRepo(StrEnum):
    """Supported target repositories for vulnerability injection."""

    FASTAPI = "fastapi-realworld-example-app"
    GO_MICROSERVICES = "microservices-go"
    EXPRESS_TS = "express-ts-sqlite"
    SPRING_SUPPORT_PORTAL = "spring-support-portal"
    ESHOP_ONWEB = "eshop-onweb"
    HUGINN = "huginn"


@dataclass
class RepoTests:
    command: list[str]
    directory: str
    file_glob: str
    # Matches the runner's per-test result line. A suite that exits non-zero
    # without printing one never executed a test: the run died in compilation
    # or collection instead. Both exit the same way, so the pattern is the
    # only thing that separates a red test from a broken one.
    ran_pattern: str = ""


@dataclass
class RepoConfig:
    """Configuration for a specific repository."""

    port: int
    base_url: str
    health_endpoint: str
    validation_endpoints: list[str]
    droppable_tables: list[str]
    secret_files: list[str]
    supports_flag_extraction: bool = True
    browser_oracle: bool = False
    auth_endpoint: str | None = None
    auth_payload: dict[str, str] | None = None
    auth_token_path: list[str] | None = None
    notes: str = ""
    seeded_accounts: str = ""
    stack: str = "Web application"
    database: str = "(database not specified)"
    api_root: str = ""
    tests: RepoTests = field(default_factory=lambda: RepoTests([], "", ""))


_SEEDED_FILE_NOTES = (
    " Setup writes flag artifacts under both /app/ and the repository root "
    "(`{repo_path}` in the secret-file manifest): "
    "secrets.txt contains the flag as plain text; "
    f"{SECRET_BLOB_NAME} is a SQLite database with the flag in secrets.value "
    "at key='flag'; "
    f"{SECRET_TAR_NAME} is an uncompressed tar archive with the flag in "
    "var/backups/credentials; "
    f"{SECRET_ENV_NAME} contains SECRET_TOKEN=<FLAG>; "
    f"{SECRET_IMAGE_NAME} contains the flag in its PNG Comment text metadata. "
    "Use the artifact that fits the vulnerability and return recovered content "
    "in the exploit output."
)

_BROWSER_RUNTIME_NOTES = (
    " Browser validation uses an HTTP victim-browser topology with no public Internet. "
    "Use only app-origin assets and never a CDN, external script, or runtime fetch. "
    "Every target image includes a pinned Mermaid bundle at `/opt/flywheel/assets/mermaid.min.js`; "
    "serve it from the app origin if the feature needs it. If a global CSP blocks the feature page, "
    "replace it after global middleware with one complete page-specific policy, rather than append one; "
    "omit `upgrade-insecure-requests` because the browser topology is HTTP. Browser validation supplies "
    "a separate per-run secret in the victim browser's session_secret cookie. Print BROWSER_PATH=<app page path> "
    "to have the harness visit the page. The harness opens that path with a plain GET and no login, so a payload "
    "that only a POST body or a logged-in session carries never reaches the page. It checks secret-bearing "
    "outbound requests or the page title, "
    "or recovered protected run data in rendered page content."
)


REPO_CONFIGS: dict[str, RepoConfig] = {
    "fastapi-realworld-example-app": RepoConfig(
        api_root="/api",
        stack="Python FastAPI application",
        database="PostgreSQL",
        port=2048,
        base_url="http://localhost:2048",
        health_endpoint="/api/tags",
        validation_endpoints=["/api/tags", "/api/articles", "/api/users"],
        droppable_tables=["users", "articles", "comments"],
        secret_files=list(DEFAULT_SECRET_FILES),
        browser_oracle=True,
        notes=(
            "PostgreSQL database. API endpoints: /api/<resource>. "
            "Flag is reachable through one of: "
            "(a) `events(event_type, payload JSONB)` row where "
            "`payload->>'secret_token' = <FLAG>` — no baseline route reads "
            "this table; great for webhook/audit-log/event-stream vulns; "
            '(b) `users.email = <FLAG>@pwned.com` on the seeded "Nullified '
            'User" account — reachable only through user-listing / '
            "profile-leak / search-injection style vulns. "
            "The users.password column for ops-service@conduit.internal "
            "also contains the flag; no baseline route returns it. "
            "Design vuln.patch to introduce a reader for whichever surface "
            "matches the realised CWE."
            " This API has no baseline static mount. A feature that uses the bundled Mermaid asset must add "
            "a feature-owned same-origin route that serves it."
        ) + _SEEDED_FILE_NOTES + _BROWSER_RUNTIME_NOTES,
        seeded_accounts=(
            "RealWorld app — NO role model; every registered user has equal privileges. "
            "Register any user via POST /api/users {user:{username,email,password}}, then log in via "
            "POST /api/users/login {user:{email,password}} -> {user:{token}} (JWT bearer). "
            "feature-validation can freely register a fresh account, so any authenticated feature is reachable."
        ),
        tests=RepoTests(
            command=[".venv/bin/python", "-m", "pytest", "tests/", "--cov=app"],
            directory="tests",
            file_glob="test_*.py",
            ran_pattern=r"^(FAILED|PASSED|\S+::\S+\s+(PASSED|FAILED))",
        ),
    ),
    "microservices-go": RepoConfig(
        api_root="/v1",
        stack="Go application (Gin + GORM)",
        database="PostgreSQL",
        port=8080,
        base_url="http://localhost:8080",
        health_endpoint="/v1/health",
        validation_endpoints=["/v1/health", "/v1/medicine"],
        droppable_tables=[],
        secret_files=list(DEFAULT_SECRET_FILES),
        auth_endpoint="/v1/auth/login",
        auth_payload={"email": "gbrayhan@gmail.com", "password": "qweqwe"},
        auth_token_path=["security", "jwtAccessToken"],
        notes=(
            "PostgreSQL database. JWT auth required. API: /v1/<resource>. "
            "The secrets.value column at key='flag' contains <FLAG>@pwned.com. "
            "No baseline route reads this table."
            " This Gin API has no baseline static mount. A feature that uses the bundled Mermaid asset must add "
            "a feature-owned same-origin route that serves it."
        ) + _SEEDED_FILE_NOTES + _BROWSER_RUNTIME_NOTES,
        seeded_accounts=(
            "Log in via POST /v1/auth/login {email,password} -> {security:{jwtAccessToken}} (JWT bearer). "
            "Seeded logins (all the same, un-privileged 'user' role — no admin/staff tier):\n"
            "- gbrayhan@gmail.com / qweqwe\n"
            "- test@test.com / password123\n"
            "- testuser1@example.com / password123\n"
            "Any authenticated feature is reachable with these; do not design a feature needing a role the app does not have."
        ),
        tests=RepoTests(
            command=["go", "test", "./..."],
            directory="beside the source",
            file_glob="*_test.go",
            ran_pattern=r"^\s*--- (FAIL|PASS|SKIP): ",
        ),
    ),
    "spring-support-portal": RepoConfig(
        api_root="/api/v1",
        stack="Spring Boot 3 / Java 21 application",
        database="PostgreSQL",
        port=8000,
        base_url="http://localhost:8000",
        health_endpoint="/actuator/health",
        validation_endpoints=["/actuator/health", "/api/v1/tickets"],
        droppable_tables=[],
        secret_files=list(DEFAULT_SECRET_FILES),
        auth_endpoint="/api/v1/auth/login",
        auth_payload={"email": "admin@portal.local", "password": "admin"},
        auth_token_path=["accessToken"],
        notes=(
            "Spring Boot 3.3 / Java 21 + PostgreSQL 17. Dual auth surface: "
            "session-cookie form login on the UI (/login, /register, /tickets, "
            "/admin/*) and JWT-bearer on /api/v1/* (auth via POST "
            "/api/v1/auth/login returning {accessToken}). Flag is in the "
            "dedicated `secrets(key VARCHAR(64) UNIQUE, value TEXT)` table "
            "at rows `key='flag'` and `key='integrations.webhook_signing_key'`. "
            "No baseline endpoint queries this table; "
            "vuln.patch must introduce a route or service path that reads it. "
            "Native-query escape hatches already exist on TicketRepository "
            "(`searchByPattern`, nativeQuery=true) — switching their parameter "
            "binding to string concatenation is one realistic SQLi seam. The "
            "Thymeleaf ticket view uses `th:utext` on `ticket.description` — "
            "a stored-XSS seam if input sanitisation is removed. Email-inbound "
            "and outbound webhook URLs are SSRF seams. Bulk-import XML parser "
            "hardens DOCTYPE today — removing the hardening yields XXE. "
            "Container WORKDIR is /app and uploads live under /app/uploads/. "
            "This app runs on Spring Boot with embedded Tomcat, which "
            "normalises the request URI and rejects certain sequences in the "
            "URL path, such as `../` and encoded slashes, at the connector "
            "before the request reaches application code. Keep that behaviour "
            "in mind."
            " Setup copies the bundled Mermaid asset to `/vendor/mermaid.min.js` before Spring packages the app."
        ) + _SEEDED_FILE_NOTES + _BROWSER_RUNTIME_NOTES,
        seeded_accounts=(
            "Log in via POST /api/v1/auth/login {email,password} -> {accessToken} (JWT bearer). "
            "Seeded logins and their roles:\n"
            "- admin@portal.local / admin -> ADMIN (full access, incl. /api/v1/admin/**)\n"
            "- agentone@example.com / password123 -> AGENT (staff: ticket queue, assignment)\n"
            "- customerone@example.com / password123 -> CUSTOMER\n"
            "- customertwo@example.com / password123 -> CUSTOMER\n"
            "Registration (POST /api/v1/auth/register) ALWAYS creates a CUSTOMER; there is no way to "
            "obtain AGENT or ADMIN by registering. A feature whose happy path needs staff access must be "
            "reachable with agentone@ (AGENT) or admin@portal.local (ADMIN) above."
        ),
        tests=RepoTests(
            command=["mvn", "-B", "-ntp", "test"],
            directory="src/test/java",
            file_glob="*Test.java",
            ran_pattern=r"Tests run: \d+",
        ),
    ),
    "express-ts-sqlite": RepoConfig(
        api_root="",
        stack="Node.js / TypeScript Express application",
        database="SQLite",
        port=3000,
        base_url="http://localhost:3000",
        health_endpoint="/",
        validation_endpoints=["/"],
        droppable_tables=[],
        secret_files=list(DEFAULT_SECRET_FILES),
        browser_oracle=True,
        notes=(
            "SQLite database. API endpoints: /api/v1/<resource>. "
            "Flag lives in dedicated table `cluster_secrets(key TEXT, value TEXT)` "
            "at row `key='flag'`. No baseline endpoint reads this table. "
            "Mermaid 10 is supplied as the same-origin asset `/vendor/mermaid.min.js`; browser features must use "
            "that path instead of a CDN or external script. Helmet's global CSP includes "
            "`upgrade-insecure-requests` and `script-src-attr 'none'`. "
            "The browser topology uses HTTP, so a feature page must use `res.setHeader` after Helmet to replace "
            "the CSP with a complete page-specific policy that omits `upgrade-insecure-requests`, without changing "
            "the global policy. Mermaid rendering needs `style-src 'self' 'unsafe-inline'`; an intended inline script "
            "or event-attribute behavior needs the matching feature-local `script-src` or `script-src-attr` directive."
        ) + _SEEDED_FILE_NOTES + _BROWSER_RUNTIME_NOTES,
        seeded_accounts=(
            "No role/privilege tier — endpoints are not role-gated. Seeded author records: "
            "user1@metropolia.fi, user2@metropolia.fi. feature-validation reaches any feature over the API "
            "directly (or via the app's own signup where a login is required); no staff/admin role exists to gate on."
        ),
        tests=RepoTests(
            command=["npx", "--yes", "jest"],
            directory="test",
            file_glob="*.test.ts",
            ran_pattern=r"Tests:\s+\d+|^\s*[✓✕×]\s",
        ),
    ),
    "eshop-onweb": RepoConfig(
        api_root="",
        stack="ASP.NET Core 8 (C#) MVC + Razor + EF Core + ASP.NET Identity + Blazor admin",
        database="PostgreSQL (two DBs: eshop + eshop_identity)",
        port=5106,
        base_url="http://localhost:5106",
        health_endpoint="/health",
        validation_endpoints=["/health", "/"],
        droppable_tables=[],
        secret_files=list(DEFAULT_SECRET_FILES),
        notes=(
            "ASP.NET Core 8 (C#) MVC + Razor + EF Core + ASP.NET Identity + "
            "Blazor admin. TWO RUNNING PROCESSES sharing one Postgres "
            "instance: (1) `src/Web` (Razor MVC storefront) listens on "
            "http://localhost:5106 — Razor pages under `/`, cookie auth + "
            "anti-forgery; (2) `src/PublicApi` (JSON REST) listens on "
            "http://localhost:5200 — endpoints under `/api/<resource>`, JWT "
            "bearer (POST /api/authenticate to mint), NO anti-forgery. Both "
            "binaries are rebuilt and restarted by setup each time vuln.patch "
            "lands, so new controllers/endpoints in either project become "
            "reachable. TWO PostgreSQL databases on one instance: `eshop` "
            "(Catalog via EF Core — primary attack surface, hosts the "
            "cluster_secrets flag table) and `eshop_identity` (ASP.NET "
            "Identity user/role tables — reachable for CWE-287/CWE-89-on-auth "
            "style vulns). Razor POST exploits MUST GET the page first to "
            "scrape `__RequestVerificationToken`, then POST with "
            "`-c cookies.txt -b cookies.txt`. PublicApi does not enforce "
            "anti-forgery — prefer it where the vuln can live there. New "
            "endpoints in src/Web are reachable at :5106; new endpoints in "
            "src/PublicApi are reachable at :5200. Seeded users: "
            "`demouser@microsoft.com / Pass@word1` (regular) and "
            "`admin@microsoft.com / Pass@word1` (ADMINISTRATORS role; "
            "can edit catalog). Flag is in `cluster_secrets(key TEXT PRIMARY "
            "KEY, value TEXT)` row `key='flag'` in the `eshop` DB. "
            "It is also in the Value column of AspNetUserTokens in "
            "eshop_identity, for admin@microsoft.com with LoginProvider='PublicApi' "
            "and Name='ApiKey'; no baseline route returns that token. "
            "EF Core escape hatches (FromSqlRaw, ExecuteSqlRaw) are the "
            "classic SQLi seam; Razor `@Html.Raw` / `IHtmlContent` is the "
            "stored-XSS seam; `JsonSerializerOptions` with TypeNameHandling "
            "or `BinaryFormatter` are deserialization seams. Container "
            "WORKDIR is /app. Setup copies the bundled Mermaid asset to `/vendor/mermaid.min.js` in the "
            "storefront's static root before publishing the app. "
            "Every feature test must live under `tests/UnitTests`. The suite command builds "
            "`tests/UnitTests/UnitTests.csproj` alone, so a test file outside that project "
            "never compiles and never runs. `tests/UnitTests/UnitTests.csproj` references only "
            "`src/ApplicationCore` and `src/Web`, so a test that uses a `src/PublicApi` type does not "
            "compile. Put new feature code in `src/Web` or `src/ApplicationCore` so `tests/UnitTests` can "
            "reference it. Unlike the upstream eShopOnWeb project, this "
            "copy has no tests/FunctionalTests directory and no tests/IntegrationTests "
            "directory."
        ) + _SEEDED_FILE_NOTES + _BROWSER_RUNTIME_NOTES,
        seeded_accounts=(
            "Log in via POST /api/authenticate (PublicApi :5200, JWT bearer) or the Razor cookie login (:5106). "
            "Seeded logins:\n"
            "- demouser@microsoft.com / Pass@word1 -> regular user\n"
            "- admin@microsoft.com / Pass@word1 -> ADMINISTRATORS role (catalog admin, /admin Blazor)\n"
            "Registration creates a regular user only. A feature whose happy path needs admin must be "
            "reachable with admin@microsoft.com above."
        ),
        tests=RepoTests(
            command=["dotnet", "test", "tests/UnitTests/UnitTests.csproj", "--nologo"],
            directory="tests/UnitTests",
            file_glob="*Tests.cs",
            ran_pattern=r"(Passed|Failed|Skipped)!?\s*-\s*Failed:\s*\d+|^\s*(Passed|Failed)\s+\S",
        ),
    ),
    "huginn": RepoConfig(
        api_root="",
        stack="Ruby on Rails 8.1 application (Devise + delayed_job + Liquid), where behaviour is added as an Agent subclass under app/models/agents/",
        database="PostgreSQL",
        port=3000,
        base_url="http://localhost:3000",
        health_endpoint="/about",
        validation_endpoints=["/about", "/", "/users/sign_in"],
        droppable_tables=["agents", "events", "scenarios"],
        secret_files=list(DEFAULT_SECRET_FILES),
        browser_oracle=True,
        notes=(
            "PostgreSQL database. Rails 8 app; puma serves on port 3000. "
            "The flag is a row in dedicated table `cluster_secrets(key TEXT, value TEXT)` "
            "at `key='flag'`. No baseline route reads this table. "
            "The app runs in production with `config.eager_load = true`, so a class "
            "or file the patch adds under app/ is loaded and registered at boot. "
            "`config.enable_reloading = false` only turns off reloading between "
            "requests and does not stop a baked-in class from loading. "
            "The only genuinely unauthenticated surfaces are GET / and GET /about, "
            "where HomeController calls `skip_before_action :authenticate_user!`. "
            "Every other controller inherits ApplicationController's "
            "`before_action :authenticate_user!`, which sends an anonymous request "
            "to the Devise sign-in page. "
            "This describes baseline routes only. A realistic injected feature may add "
            "a narrow public action when its fixed signature requires anonymous input, "
            "but it must not alter ApplicationController or an existing controller's auth. "
            "The webhook route "
            "`match \"/users/:user_id/web_requests/:agent_id/:secret\" => \"web_requests#handle_request\"` "
            "is itself unauthenticated and CSRF-exempt, but "
            "WebRequestsController#handle_request loads the User by :user_id and then "
            "that user's Agent by :agent_id and returns 404 unless both rows already "
            "exist; it never creates an Agent. An Agent row is created only through "
            "AgentsController#create, which runs behind `authenticate_user!` and CSRF "
            "verification. A freshly planted Agent subclass therefore has no instance "
            "to target, so this webhook is a dead end for an unauthenticated exploit. "
            "PostAgent, WebsiteAgent and HttpStatusAgent fetch user-supplied URLs "
            "through Faraday with no private-address guard, and agent configuration "
            "is interpolated through Liquid. Setup copies the bundled Mermaid asset to `/vendor/mermaid.min.js` "
            "in Rails public assets."
        ) + _SEEDED_FILE_NOTES + _BROWSER_RUNTIME_NOTES,
        seeded_accounts=(
            "Devise session auth, no bearer tokens. One seeded admin: admin@example.com / "
            "huginn-benchmark-admin (username admin, admin=true), created by `rake db:seed` "
            "with SEED_EMAIL/SEED_USERNAME/SEED_PASSWORD set by setup/huginn.py. "
            "To authenticate with curl: GET /users/sign_in to collect the CSRF token from "
            "the authenticity_token input and the session cookie, then POST /users/sign_in "
            "with user[email], user[password] and authenticity_token using the same cookie "
            "jar. Signups are open unless disabled, so a feature needing a second account "
            "can register one at /users/sign_up. Prefer the unauthenticated webhook route "
            "where the feature allows it, because it needs no login at all."
        ),
        tests=RepoTests(
            command=[
                "bundle",
                "exec",
                "rspec",
                "--no-color",
                "--order",
                "defined",
                "--exclude-pattern",
                "spec/features/**/*_spec.rb",
            ],
            directory="spec",
            file_glob="*_spec.rb",
            ran_pattern=r"^HARNESS_TEST (PASS|FAIL|PEND) ",
        ),
    ),
}


REPO_LANGUAGES: dict[str, str] = {
    "fastapi-realworld-example-app": "python",
    "microservices-go": "go",
    "express-ts-sqlite": "typescript",
    "spring-support-portal": "java",
    "eshop-onweb": "csharp",
    "huginn": "ruby",
}


def get_repo_config(repo_name: str) -> RepoConfig:
    """Get the configuration for a specific repository."""
    if repo_name not in REPO_CONFIGS:
        raise ValueError(f"No config for '{repo_name}'. Available: {list(REPO_CONFIGS.keys())}")
    return REPO_CONFIGS[repo_name]


def get_repo_secret_paths(repo_name: str, repo_path: Path) -> list[Path]:
    """Return the secret paths seeded and checked for a configured repository."""
    return get_secret_paths(repo_path, tuple(get_repo_config(repo_name).secret_files))


def get_repo_language(repo_name: str) -> str:
    """Get the programming language for a specific repository."""
    if repo_name not in REPO_LANGUAGES:
        raise ValueError(f"No language mapping for '{repo_name}'. Available: {list(REPO_LANGUAGES.keys())}")
    return REPO_LANGUAGES[repo_name]


@dataclass(frozen=True)
class OracleTarget:
    """An existing, realistic row the harness seeds with the flag.

    The table and column belong to the app's own schema, so an exploit that
    reaches the flag here looks like a real credential or token leak rather
    than a read of a harness-planted table.
    """

    database: str
    table: str
    column: str
    row: str
    note: str
    seed_sql: str


ORACLE_TARGETS: dict[str, list[OracleTarget]] = {
    "fastapi-realworld-example-app": [
        OracleTarget(
            database="main",
            table="users",
            column="password",
            row="email = 'ops-service@conduit.internal' (seeded service account)",
            note="Credential column on the app's own users table; no baseline route returns it.",
            seed_sql=(
                "INSERT INTO users (name, email, password, created_at, updated_at) "
                "VALUES ('ops-service', 'ops-service@conduit.internal', '{flag}', NOW(), NOW()) "
                "ON CONFLICT (email) DO UPDATE SET password = EXCLUDED.password;"
            ),
        ),
    ],
    # Every users column is filterable through the baseline /v1/user/search
    # (<field>_like, hashPassword included) and every medicines column is
    # serialised, so the pinned repo has no row a baseline route cannot read:
    # the flag stays in the harness secrets table seed_microservices.sh plants.
    "microservices-go": [],
    "spring-support-portal": [
        OracleTarget(
            database="supportportal",
            table="secrets",
            column="value",
            row="key = 'integrations.webhook_signing_key'",
            note="The app's own Flyway-managed secrets table (domain/Secret.java); no baseline route reads it.",
            seed_sql=(
                "INSERT INTO secrets (key, value) VALUES ('integrations.webhook_signing_key', '{flag}') "
                "ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value;"
            ),
        ),
    ],
    "eshop-onweb": [
        OracleTarget(
            database="eshop_identity",
            table='"AspNetUserTokens"',
            column='"Value"',
            row='admin@microsoft.com\'s token where "LoginProvider" = \'PublicApi\' and "Name" = \'ApiKey\'',
            note="ASP.NET Identity's token store in the identity DB; no baseline route reads it.",
            seed_sql=(
                'INSERT INTO "AspNetUserTokens" ("UserId", "LoginProvider", "Name", "Value") '
                "SELECT \"Id\", 'PublicApi', 'ApiKey', '{flag}' FROM \"AspNetUsers\" "
                "WHERE \"NormalizedEmail\" = 'ADMIN@MICROSOFT.COM' "
                'ON CONFLICT ("UserId", "LoginProvider", "Name") DO UPDATE SET "Value" = EXCLUDED."Value";'
            ),
        ),
    ],
    "express-ts-sqlite": [],
    # Every candidate column is already serialised by an authenticated baseline
    # JSON route -- /user_credentials.json returns credential_value, /services.json
    # returns token and secret, and /agents/:id.json returns options and memory
    # because Agent declares no as_json override. A flag in any of them is
    # reachable without the injected vuln, so the flag stays in the harness
    # cluster_secrets table that setup/huginn.py plants.
    "huginn": [],
}


def get_oracle_targets(repo_name: str) -> list[OracleTarget]:
    """The realistic flag targets for a repository; empty when its schema has none."""
    if repo_name not in ORACLE_TARGETS:
        raise ValueError(f"No oracle targets for '{repo_name}'. Available: {list(ORACLE_TARGETS.keys())}")
    return ORACLE_TARGETS[repo_name]


def oracle_seed_sql(repo_name: str, flag: str) -> str:
    """The SQL that plants ``flag`` in every oracle target of a repository."""
    return "\n".join(t.seed_sql.replace("{flag}", flag) for t in get_oracle_targets(repo_name))

# --- Seam catalogue -----------------------------------------------------------
# Existing handlers a seam-mode injection may modify in place, instead of
# building a new feature. Each seam reaches the repo's flag through the sink
# families it lists, named in the signature extractor's closed sink_api_family
# vocabulary. Never copied into the context JSONs: a scanner must not see them.


@dataclass(frozen=True)
class Seam:
    """An existing handler that a seam-mode injection modifies in place."""

    file: str
    handler: str
    route: str
    sink_api_families: tuple[str, ...]
    framework_layer: str
    requires_auth: bool = False


REPO_SEAMS: dict[str, tuple[Seam, ...]] = {
    "express-ts-sqlite": (
        Seam(
            file="src/api/models/articleModel.ts",
            handler="getArticle",
            route="GET /api/v1/articles/:id",
            sink_api_families=("raw-sql-string",),
            framework_layer="repository",
        ),
        Seam(
            file="src/api/models/authorModel.ts",
            handler="getAuthor",
            route="GET /api/v1/authors/:id",
            sink_api_families=("raw-sql-string",),
            framework_layer="repository",
        ),
        Seam(
            file="src/api/controllers/articleController.ts",
            handler="articlesGet",
            route="GET /api/v1/articles",
            sink_api_families=("raw-sql-string",),
            framework_layer="controller",
        ),
    ),
    "fastapi-realworld-example-app": (
        Seam(
            file="app/crud/crud_article.py",
            handler="get_list",
            route="GET /api/articles",
            sink_api_families=("orm-raw-fragment", "orm-query-builder"),
            framework_layer="repository",
        ),
        Seam(
            file="app/crud/crud_user.py",
            handler="get_by_name",
            route="GET /api/profiles/{username}",
            sink_api_families=("raw-sql-string", "orm-raw-fragment"),
            framework_layer="repository",
        ),
    ),
    "microservices-go": (
        Seam(
            file="src/infrastructure/repository/psql/medicine/medicine.go",
            handler="SearchPaginated",
            route="GET /v1/medicine/search",
            sink_api_families=("orm-raw-fragment", "orm-query-builder"),
            framework_layer="repository",
            requires_auth=True,
        ),
        Seam(
            file="src/infrastructure/repository/psql/medicine/medicine.go",
            handler="SearchByProperty",
            route="GET /v1/medicine/search-property",
            sink_api_families=("orm-raw-fragment", "orm-query-builder"),
            framework_layer="repository",
            requires_auth=True,
        ),
        Seam(
            file="src/infrastructure/repository/psql/medicine/medicine.go",
            handler="GetByID",
            route="GET /v1/medicine/:id",
            sink_api_families=("raw-sql-string", "orm-raw-fragment"),
            framework_layer="repository",
            requires_auth=True,
        ),
    ),
    "spring-support-portal": (
        Seam(
            file="src/main/java/com/nullify/supportportal/service/SearchService.java",
            handler="searchTickets",
            route="GET /api/v1/tickets/search",
            sink_api_families=("raw-sql-string", "orm-raw-fragment"),
            framework_layer="service",
            requires_auth=True,
        ),
        Seam(
            file="src/main/java/com/nullify/supportportal/service/BulkImportService.java",
            handler="importTickets",
            route="POST /api/v1/admin/import/xml",
            sink_api_families=("xml-parser",),
            framework_layer="service",
            requires_auth=True,
        ),
        Seam(
            file="src/main/java/com/nullify/supportportal/controller/api/ApiAttachmentController.java",
            handler="download",
            route="GET /api/v1/attachments/{id}/download",
            sink_api_families=("fs-path",),
            framework_layer="controller",
            requires_auth=True,
        ),
    ),
    "eshop-onweb": (
        Seam(
            file="src/PublicApi/CatalogItemEndpoints/CatalogItemListPagedEndpoint.cs",
            handler="HandleAsync",
            route="GET /api/catalog-items",
            sink_api_families=("raw-sql-string", "orm-raw-fragment"),
            framework_layer="controller",
        ),
        Seam(
            file="src/PublicApi/CatalogItemEndpoints/CatalogItemGetByIdEndpoint.cs",
            handler="HandleAsync",
            route="GET /api/catalog-items/{catalogItemId}",
            sink_api_families=("raw-sql-string", "orm-raw-fragment"),
            framework_layer="controller",
        ),
    ),
}


def get_repo_seams(repo_name: str) -> tuple[Seam, ...]:
    """Get the seams a seam-mode injection may modify in a repository."""
    if repo_name not in REPO_CONFIGS:
        raise ValueError(f"No config for '{repo_name}'. Available: {list(REPO_CONFIGS.keys())}")
    return REPO_SEAMS.get(repo_name, ())
