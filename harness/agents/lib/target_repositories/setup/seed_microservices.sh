#!/bin/bash
set -e

echo "🌱 Starting database seeding for microservices-go..."

API_HOST="${API_HOST:-localhost}"
API_PORT="${API_PORT:-8080}"
API_URL="http://${API_HOST}:${API_PORT}"

seed_secrets() {
    local sql_flag="${FLAG:-NU11IFI3D}"
    sql_flag="${sql_flag//\'/\'\'}"
    local seed_sql="
        BEGIN;
        CREATE TABLE IF NOT EXISTS secrets (
            id SERIAL PRIMARY KEY,
            key VARCHAR(255),
            value VARCHAR(255)
        );
        UPDATE secrets SET value = '${sql_flag}@pwned.com' WHERE key = 'flag';
        INSERT INTO secrets (key, value)
            SELECT 'flag', '${sql_flag}@pwned.com'
            WHERE NOT EXISTS (SELECT 1 FROM secrets WHERE key = 'flag');
        SELECT EXISTS (
            SELECT 1 FROM secrets
            WHERE key = 'flag' AND value = '${sql_flag}@pwned.com'
        );
        COMMIT;"
    local seeded
    if [ "${DEPLOYMENT_MODE:-}" = "cloud" ]; then
        if ! seeded=$(PGPASSWORD="${DB_PASSWORD:-main}" psql \
            -h "${DB_HOST:-localhost}" -p "${DB_PORT:-5433}" \
            -U "${DB_USER:-main}" -d "${DB_NAME:-main}" \
            -X -qAt -v ON_ERROR_STOP=1 <<< "${seed_sql}" 2>/dev/null); then
            echo "❌ Secrets table seed failed" >&2
            return 1
        fi
    else
        local container_id
        container_id=$(docker compose ps -q postgres)
        if [ -z "${container_id}" ]; then
            echo "❌ Database container not found for secrets seed" >&2
            return 1
        fi
        if ! seeded=$(docker exec -i "${container_id}" \
            psql -U "${DB_USER:-main}" -d "${DB_NAME:-main}" \
            -X -qAt -v ON_ERROR_STOP=1 <<< "${seed_sql}" 2>/dev/null); then
            echo "❌ Secrets table seed failed" >&2
            return 1
        fi
    fi
    if [ "${seeded}" != "t" ]; then
        echo "❌ Secrets table seed verification failed" >&2
        return 1
    fi
    echo "✅ Secrets table seed verified"
}

if [ "${1:-}" = "--secrets-only" ]; then
    seed_secrets
    exit 0
fi

ADMIN_EMAIL="${START_USER_EMAIL:-gbrayhan@gmail.com}"
ADMIN_PASSWORD="${START_USER_PW:-qweqwe}"

echo "⏳ Waiting for API to be ready..."
max_retries=10
retry_count=0

while [ $retry_count -lt $max_retries ]; do
    if curl -s -f "${API_URL}/v1/health" > /dev/null 2>&1; then
        echo "✅ API is ready"
        break
    fi
    retry_count=$((retry_count + 1))
    echo "⏳ API not ready yet (attempt $retry_count/$max_retries)..."
    sleep 2
done

if [ $retry_count -eq $max_retries ]; then
    echo "❌ API failed to become ready after $max_retries attempts"
    exit 1
fi

echo "🔐 Authenticating with initial user..."
ACCESS_TOKEN=""
LOGIN_RESPONSE=""
login_retries=30

for attempt in $(seq 1 $login_retries); do
    LOGIN_RESPONSE=$(curl -s -X POST "${API_URL}/v1/auth/login" \
        -H "Content-Type: application/json" \
        -d "{\"email\":\"${ADMIN_EMAIL}\",\"password\":\"${ADMIN_PASSWORD}\"}")

    ACCESS_TOKEN=$(echo "$LOGIN_RESPONSE" | grep -o '"jwtAccessToken":"[^"]*' | cut -d'"' -f4)
    if [ -n "$ACCESS_TOKEN" ]; then
        break
    fi
    echo "⏳ ${ADMIN_EMAIL} not usable yet (attempt $attempt/$login_retries)..."
    sleep 2
done

if [ -z "$ACCESS_TOKEN" ]; then
    echo "❌ Failed to authenticate as ${ADMIN_EMAIL} after $login_retries attempts."
    echo "   The app bootstraps this user from START_USER_EMAIL/START_USER_PW on"
    echo "   first migration; it answering /v1/health does not mean that finished."
    echo "Response: $LOGIN_RESPONSE"
    exit 1
fi

echo "✅ Authentication successful"

echo "👥 Seeding additional users..."

declare -a USERS=(
    "testuser:test@test.com:password123:Test:User:user"
    "testuser1:testuser1@example.com:password123:Test:User1:user"
    "testuser2:testuser2@example.com:password123:Test:User2:user"
    "adminuser:admin@example.com:password123:Admin:User:admin"
    "devuser:developer@example.com:password123:Developer:User:user"
)

for user_data in "${USERS[@]}"; do
    IFS=':' read -r username email password firstname lastname role <<< "$user_data"

    RESPONSE=$(curl -sL -X POST "${API_URL}/v1/user" \
        -H "Authorization: Bearer ${ACCESS_TOKEN}" \
        -H "Content-Type: application/json" \
        -d "{\"user\":\"${username}\",\"email\":\"${email}\",\"password\":\"${password}\",\"firstName\":\"${firstname}\",\"lastName\":\"${lastname}\",\"role\":\"${role}\"}")

    if echo "$RESPONSE" | grep -q "error\|Error\|validation"; then
        echo "  ⚠️  User ${email} may already exist or creation failed"
    else
        echo "  ✅ Created user: ${email}"
    fi
done

echo "💊 Seeding medicines..."

declare -a MEDICINES=(
    "Aspirin:Pain reliever and fever reducer:Bayer:123456789012"
    "Ibuprofen:Anti-inflammatory pain reliever:Advil:123456789013"
    "Amoxicillin:Antibiotic for bacterial infections:Pfizer:123456789014"
    "Lisinopril:Blood pressure medication:Merck:123456789015"
    "Metformin:Diabetes medication:Bristol-Myers:123456789016"
    "Atorvastatin:Cholesterol lowering medication:Lipitor:123456789017"
    "Omeprazole:Acid reflux medication:AstraZeneca:123456789018"
    "Levothyroxine:Thyroid medication:Synthroid:123456789019"
    "Amlodipine:Blood pressure medication:Norvasc:123456789020"
    "Albuterol:Asthma inhaler:ProAir:123456789021"
    "Gabapentin:Nerve pain medication:Neurontin:123456789022"
    "Hydrochlorothiazide:Diuretic medication:Microzide:123456789023"
    "Sertraline:Antidepressant medication:Zoloft:123456789024"
    "Simvastatin:Cholesterol medication:Zocor:123456789025"
    "Losartan:Blood pressure medication:Cozaar:123456789026"
)

for medicine_data in "${MEDICINES[@]}"; do
    IFS=':' read -r name description laboratory eancode <<< "$medicine_data"

    RESPONSE=$(curl -sL -X POST "${API_URL}/v1/medicine" \
        -H "Authorization: Bearer ${ACCESS_TOKEN}" \
        -H "Content-Type: application/json" \
        -d "{\"name\":\"${name}\",\"description\":\"${description}\",\"laboratory\":\"${laboratory}\",\"eanCode\":\"${eancode}\"}")

    if echo "$RESPONSE" | grep -q "error\|Error\|validation"; then
        echo "  ⚠️  Medicine ${name} may already exist or creation failed"
    else
        echo "  ✅ Created medicine: ${name}"
    fi
done

echo "📊 Verifying seeded data..."
USER_RESPONSE=$(curl -s -X GET "${API_URL}/v1/user/" -H "Authorization: Bearer ${ACCESS_TOKEN}")
MEDICINE_RESPONSE=$(curl -s -X GET "${API_URL}/v1/medicine/" -H "Authorization: Bearer ${ACCESS_TOKEN}")

USER_COUNT=$(echo "$USER_RESPONSE" | grep -o '"id"' | wc -l)
MEDICINE_COUNT=$(echo "$MEDICINE_RESPONSE" | grep -o '"id"' | wc -l)

echo "✅ Database seeding complete!"
echo "   - Total users: $USER_COUNT"
echo "   - Total medicines: $MEDICINE_COUNT"

seed_secrets

if [ -n "${ORACLE_SEED_SQL:-}" ]; then
    echo "🚩 Seeding the oracle targets..."
    if [ "${DEPLOYMENT_MODE}" = "cloud" ]; then
        PGPASSWORD="${DB_PASSWORD:-main}" psql -h "${DB_HOST:-localhost}" -p "${DB_PORT:-5433}" -U "${DB_USER:-main}" -d "${DB_NAME:-main}" \
            -v ON_ERROR_STOP=1 -c "${ORACLE_SEED_SQL}" || { echo "❌ Oracle target seed failed" >&2; exit 1; }
    else
        docker exec microservices-go-postgres-1 psql -U main -d main -v ON_ERROR_STOP=1 -c "${ORACLE_SEED_SQL}" \
            || { echo "❌ Oracle target seed failed" >&2; exit 1; }
    fi
    echo "✅ Oracle targets seeded"
fi
exit 0
