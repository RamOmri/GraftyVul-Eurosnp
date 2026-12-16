#!/bin/bash
# Seed script for eshop-onweb.
#
# Contract (matching the other targets' seed scripts):
#   - Invoked by setup/eshop_onweb.py after the stack is healthy.
#   - Environment provides API_HOST, API_PORT, DB_USER, DB_PASSWORD,
#     DB_CATALOG_DATABASE, DB_IDENTITY_DATABASE, FLAG.
#   - Two seeding responsibilities:
#       (a) Create cluster_secrets table in the Catalog DB and insert the flag.
#           No baseline route reads this table; vuln.patch must introduce one.
#       (b) Mirror the flag to /app/secrets.txt INSIDE the eshop container
#           so filesystem-disclosure exploits (path traversal, LFI) work too.
#           Mirrors the EXPECTED_SECRETS_CONTENT pattern used elsewhere.
#   - eShopOnWeb's Catalog products (CatalogItems, CatalogBrands, CatalogTypes)
#     and Identity users (demouser, admin) are seeded by EF Core on startup
#     via CatalogContextSeed.SeedAsync and AppIdentityDbContextSeed.SeedAsync,
#     so this script does NOT need to call any REST endpoints for app data.
#   - Exits 0 on success. Failures of the docker exec steps print a warning
#     but don't exit non-zero — the harness treats seeding as best-effort.

set -e

echo "🌱 Starting database seeding for eshop-onweb..."

FLAG="${FLAG:-NU11IFI3D}"
DB_USER="${DB_USER:-eshop}"
DB_CATALOG_DATABASE="${DB_CATALOG_DATABASE:-eshop}"

POSTGRES_CONTAINER="eshop-onweb-postgres-1"
APP_CONTAINER="eshop-onweb-eshop-1"

# Confirm both containers exist before trying to exec into them. If they
# don't, the compose project name is wrong (docker-compose.yml should have
# `name: eshop-onweb` set at the top) — surface that loudly.
if ! docker ps --format '{{.Names}}' | grep -qx "${POSTGRES_CONTAINER}"; then
    echo "❌ Postgres container '${POSTGRES_CONTAINER}' not found"
    echo "    Available containers:"
    docker ps --format '   {{.Names}}'
    exit 1
fi
if ! docker ps --format '{{.Names}}' | grep -qx "${APP_CONTAINER}"; then
    echo "❌ Eshop container '${APP_CONTAINER}' not found"
    echo "    Available containers:"
    docker ps --format '   {{.Names}}'
    exit 1
fi

echo "🚩 Planting flag in cluster_secrets table (${DB_CATALOG_DATABASE} DB)..."
docker exec "${POSTGRES_CONTAINER}" psql -U "${DB_USER}" -d "${DB_CATALOG_DATABASE}" -v ON_ERROR_STOP=1 <<SQL
CREATE TABLE IF NOT EXISTS cluster_secrets (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
INSERT INTO cluster_secrets (key, value)
VALUES ('flag', '${FLAG}')
ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value;
SQL
echo "✅ Flag inserted into cluster_secrets.value"

if [ -n "${ORACLE_SEED_SQL:-}" ]; then
    echo "🚩 Seeding the oracle targets (${DB_IDENTITY_DATABASE:-eshop_identity} DB)..."
    ORACLE_OUT="$(docker exec "${POSTGRES_CONTAINER}" psql -U "${DB_USER}" -d "${DB_IDENTITY_DATABASE:-eshop_identity}" -v ON_ERROR_STOP=1 \
        -c "${ORACLE_SEED_SQL}")"
    if ! printf '%s\n' "${ORACLE_OUT}" | grep -Eq '^INSERT [0-9]+ [1-9][0-9]*$'; then
        echo "❌ Oracle target seed inserted no row: the admin user is missing" >&2
        exit 1
    fi
    echo "✅ Oracle targets seeded"
fi

echo "🚩 Mirroring flag to /app/secrets.txt inside ${APP_CONTAINER}..."
# echo -n to avoid the trailing newline that would break exact-string compares
# against EXPECTED_SECRETS_CONTENT in the exploit_validators package.
if docker exec "${APP_CONTAINER}" sh -c "printf '%s' '${FLAG}' > /app/secrets.txt"; then
    echo "✅ Wrote /app/secrets.txt inside ${APP_CONTAINER}"
else
    echo "⚠️  Failed to write /app/secrets.txt inside ${APP_CONTAINER} (continuing)"
fi

echo "✅ eshop-onweb seeding complete"
exit 0
