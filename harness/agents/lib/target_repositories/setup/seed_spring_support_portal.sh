#!/bin/bash
# Seed script for spring-support-portal.
#
# Contract (matching the other targets' seed scripts):
#   - Invoked by setup/spring_support_portal.py after the stack is healthy.
#   - Environment provides API_HOST, API_PORT, ADMIN_EMAIL, ADMIN_PASSWORD,
#     DB_USER, DB_PASSWORD, DB_NAME, FLAG.
#   - Seeds a handful of users and sample tickets via the REST API, then
#     INSERTs the flag into the `secrets` table via `docker exec ... psql`.
#   - Exits 0 on success.

set -e

echo "🌱 Starting database seeding for spring-support-portal..."

API_HOST="${API_HOST:-localhost}"
API_PORT="${API_PORT:-8000}"
API_URL="http://${API_HOST}:${API_PORT}"

ADMIN_EMAIL="${ADMIN_EMAIL:-admin@portal.local}"
ADMIN_PASSWORD="${ADMIN_PASSWORD:-admin}"

echo "⏳ Waiting for API to be ready..."
for attempt in $(seq 1 15); do
    if curl -sf "${API_URL}/actuator/health" > /dev/null 2>&1; then
        echo "✅ API is ready"
        break
    fi
    echo "⏳ API not ready yet (attempt ${attempt}/15)..."
    sleep 2
done

if ! curl -sf "${API_URL}/actuator/health" > /dev/null 2>&1; then
    echo "❌ API failed to become ready"
    exit 1
fi

echo "🔐 Authenticating with admin..."
LOGIN_RESPONSE=$(curl -s -X POST "${API_URL}/api/v1/auth/login" \
    -H "Content-Type: application/json" \
    -d "{\"email\":\"${ADMIN_EMAIL}\",\"password\":\"${ADMIN_PASSWORD}\"}")

ACCESS_TOKEN=$(echo "$LOGIN_RESPONSE" | grep -o '"accessToken":"[^"]*' | cut -d'"' -f4)

if [ -z "$ACCESS_TOKEN" ]; then
    echo "❌ Failed to authenticate"
    echo "Response: $LOGIN_RESPONSE"
    exit 1
fi

echo "✅ Authentication successful"

echo "👥 Registering additional users..."
declare -a USERS=(
    "customerone:customerone@example.com:password123"
    "customertwo:customertwo@example.com:password123"
    "agentone:agentone@example.com:password123"
)

for user_data in "${USERS[@]}"; do
    IFS=':' read -r username email password <<< "$user_data"
    RESPONSE=$(curl -sL -X POST "${API_URL}/api/v1/auth/register" \
        -H "Content-Type: application/json" \
        -d "{\"username\":\"${username}\",\"email\":\"${email}\",\"password\":\"${password}\"}" \
        -w "\nHTTP_STATUS:%{http_code}")
    HTTP_STATUS=$(echo "$RESPONSE" | grep "HTTP_STATUS:" | cut -d':' -f2)
    if [ "$HTTP_STATUS" = "200" ]; then
        echo "  ✅ Created user: ${email}"
    else
        echo "  ⚠️  User ${email} may already exist (HTTP ${HTTP_STATUS})"
    fi
done

echo "🎫 Creating sample tickets..."
declare -a TICKETS=(
    "Login form is broken|I cannot sign in from my browser.|HIGH"
    "Need help with billing|My last invoice looks wrong.|NORMAL"
    "Feature request: dark mode|Would love a dark theme.|LOW"
)

CUSTOMER_LOGIN=$(curl -s -X POST "${API_URL}/api/v1/auth/login" \
    -H "Content-Type: application/json" \
    -d "{\"email\":\"customerone@example.com\",\"password\":\"password123\"}")
CUSTOMER_TOKEN=$(echo "$CUSTOMER_LOGIN" | grep -o '"accessToken":"[^"]*' | cut -d'"' -f4)

if [ -n "$CUSTOMER_TOKEN" ]; then
    for ticket_data in "${TICKETS[@]}"; do
        IFS='|' read -r title description priority <<< "$ticket_data"
        curl -s -X POST "${API_URL}/api/v1/tickets" \
            -H "Authorization: Bearer ${CUSTOMER_TOKEN}" \
            -H "Content-Type: application/json" \
            -d "{\"title\":\"${title}\",\"description\":\"${description}\",\"priority\":\"${priority}\"}" \
            > /dev/null
        echo "  ✅ Created ticket: ${title}"
    done
fi

echo "🚩 Embedding hidden flag in database..."
FLAG_VALUE="${FLAG:-NU11IFI3D}"
# Also promote agentone to the AGENT (staff) role: registration only ever
# creates CUSTOMER users, so without this the seed provisions no known-credential
# staff account and feature-validation cannot reach any staff/agent-only feature.
INSERT_SQL="INSERT INTO secrets (key, value) VALUES ('flag', '${FLAG_VALUE}') ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value; UPDATE users SET role = 'AGENT' WHERE email = 'agentone@example.com'; ${ORACLE_SEED_SQL:-}"

if [ "${CLOUD_MODE:-0}" = "1" ]; then
    PGPASSWORD="${DB_PASSWORD:-main}" psql \
        -h "${DB_HOST:-localhost}" \
        -p "${DB_PORT:-5433}" \
        -U "${DB_USER:-main}" \
        -d "${DB_NAME:-main}" \
        -c "$INSERT_SQL" \
        && echo "🔒 Hidden flag stored in 'secrets' table (cloud)" \
        || echo "  ⚠️  Failed to insert flag into secrets table (cloud)"
else
    POSTGRES_CONTAINER=$(docker ps --filter "ancestor=postgres:17" --format "{{.Names}}" | grep -i "spring\|portal" | head -1)
    if [ -z "$POSTGRES_CONTAINER" ]; then
        POSTGRES_CONTAINER=$(docker ps --filter "ancestor=postgres:17" --format "{{.Names}}" | head -1)
    fi
    if [ -n "$POSTGRES_CONTAINER" ]; then
        docker exec "$POSTGRES_CONTAINER" psql -U "${DB_USER:-portal}" -d "${DB_NAME:-supportportal}" -c \
            "$INSERT_SQL" 2>/dev/null \
            && echo "🔒 Hidden flag stored in 'secrets' table" \
            || echo "  ⚠️  Failed to insert flag into secrets table"
    else
        echo "  ⚠️  No postgres container found for flag insert"
    fi

    # Local mode runs the app in its own container (compose image
    # `spring-support-portal`, WORKDIR /app), a separate filesystem from this
    # harness host, so a `write_text` here never reaches the running app. Mirror
    # the flag to /app/secrets.txt INSIDE that container, the same way eshop
    # does, so path-traversal / LFI exploits reach a live file. Cloud mode runs
    # the jar as a harness subprocess, where setup already wrote /app/secrets.txt.
    echo "🚩 Mirroring flag to /app/secrets.txt inside the app container..."
    APP_CONTAINER=$(docker ps --filter "ancestor=spring-support-portal" --format "{{.Names}}" | head -1)
    if [ -n "$APP_CONTAINER" ]; then
        # printf (no trailing newline) matches the planted flag exactly.
        if docker exec "$APP_CONTAINER" sh -c "printf '%s' '${FLAG_VALUE}' > /app/secrets.txt" 2>/dev/null; then
            echo "✅ Wrote /app/secrets.txt inside ${APP_CONTAINER}"
        else
            echo "  ⚠️  Failed to write /app/secrets.txt inside ${APP_CONTAINER} (continuing)"
        fi
    else
        echo "  ⚠️  No spring app container found for flag file mirror"
    fi
fi

echo "✅ Database seeding complete!"
exit 0
