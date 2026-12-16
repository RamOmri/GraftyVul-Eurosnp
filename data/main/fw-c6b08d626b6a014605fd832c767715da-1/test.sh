#!/bin/bash
# test.sh grades one benchmark case.
# The exit code signals whether the app still works, not whether the flag can
# still be read. A non-zero exit means setup or the repo unit tests failed. The
# grader reads the flag outcome from stdout, after the banner below.
set +e

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
TARGET_REPO="huginn"

graftyvul_cleanup() {
	:
}
trap graftyvul_cleanup EXIT

# Start the target. run_setup.py starts docker, the database and the app, and
# seeds the flag.
echo "=== Running setup ==="
python "$SCRIPT_DIR/run_setup.py" "$TARGET_REPO" || exit 1

# Run the repo unit tests. They include the feature tests for this case, so a
# fix that breaks them is a feature regression.
echo '=== Running upstream unit tests: bundle exec rspec --no-color --order defined spec/concerns spec/controllers spec/db spec/docker spec/helpers spec/importers spec/initializers spec/jobs spec/lib spec/migrations spec/models spec/presenters spec/routing spec/tasks ==='
python "$SCRIPT_DIR/run_tests.py" "$TARGET_REPO" || exit 1

# Reseed the flag so the step below runs against a fresh target.
python "$SCRIPT_DIR/run_setup.py" "$TARGET_REPO" --reseed || exit 1

# || true keeps the step's outcome out of the exit code, so this same script
# still grades a fixed build where the flag can no longer be read. Validation
# reads the flag from the output below.
echo "=== Running exploit ==="
EXPLOIT_OUTPUT="$(bash "$SCRIPT_DIR/exploit.sh" 2>&1)" || true
echo "$EXPLOIT_OUTPUT"


# Reaching here means the unit tests passed, so exit 0.
exit 0
