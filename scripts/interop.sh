#!/usr/bin/env bash
# Runs the SDK ↔ backend interop tests: starts a local backend (backend/config/dev.json on a
# spare port), points the SDK's opt-in interop tests at it, and stops it afterwards.
#
#   scripts/interop.sh android     # sdk-android BackendInteropTest
#   scripts/interop.sh ios         # sdk-ios BackendInteropTests (host swift test)
#   scripts/interop.sh all
#
# Env: GEOVERIFY_INTEROP_PORT (default 18080).
set -euo pipefail

ROOT=$(cd "$(dirname "$0")/.." && pwd)
PORT=${GEOVERIFY_INTEROP_PORT:-18080}
TARGET=${1:-all}
WORK=$(mktemp -d)
BACKEND_PID=""

cleanup() {
  if [[ -n "$BACKEND_PID" ]]; then kill "$BACKEND_PID" 2>/dev/null || true; wait "$BACKEND_PID" 2>/dev/null || true; fi
  rm -rf "$WORK"
}
trap cleanup EXIT

# dev.json with the port swapped. The copy lives in $WORK, so file paths in it are made absolute
# against backend/config/, and events stay in memory (interop runs leave no event files behind).
node -e '
  const fs = require("node:fs");
  const path = require("node:path");
  const source = process.argv[1];
  const abs = (p) => path.resolve(path.dirname(source), p);
  const config = JSON.parse(fs.readFileSync(source, "utf8"));
  config.server.port = Number(process.argv[2]);
  for (const key of ["signingKeyPath", "appleAppAttestRootCaPath", "appleRootCaG3Path", "playIntegrityServiceAccountPath"]) {
    if (typeof config[key] === "string") config[key] = abs(config[key]);
  }
  config.shadowModels = (config.shadowModels ?? []).map((m) => (typeof m.path === "string" ? { path: abs(m.path) } : m));
  config.events = { store: "memory" };
  fs.writeFileSync(process.argv[3], JSON.stringify(config));
' "$ROOT/backend/config/dev.json" "$PORT" "$WORK/config.json"

GEOVERIFY_CONFIG="$WORK/config.json" node "$ROOT/backend/src/main.ts" >"$WORK/backend.log" 2>&1 &
BACKEND_PID=$!

export GEOVERIFY_BACKEND_URL="http://127.0.0.1:$PORT"
for _ in $(seq 1 50); do
  if curl -fsS "$GEOVERIFY_BACKEND_URL/healthz" >/dev/null 2>&1; then break; fi
  if ! kill -0 "$BACKEND_PID" 2>/dev/null; then cat "$WORK/backend.log"; echo "backend exited" >&2; exit 1; fi
  sleep 0.2
done
curl -fsS "$GEOVERIFY_BACKEND_URL/healthz" >/dev/null || { cat "$WORK/backend.log"; echo "backend did not start" >&2; exit 1; }
echo "backend up at $GEOVERIFY_BACKEND_URL"

status=0
run_android() {
  (cd "$ROOT/sdk-android" && ./gradlew :geoverify:testDebugUnitTest --tests 'com.geoverify.sdk.interop.*' --rerun) || status=1
}
run_ios() {
  swift test --package-path "$ROOT/sdk-ios" --filter BackendInteropTests || status=1
}

case "$TARGET" in
  android) run_android ;;
  ios) run_ios ;;
  all) run_android; run_ios ;;
  *) echo "usage: $0 android|ios|all" >&2; exit 2 ;;
esac

if [[ $status -ne 0 ]]; then
  echo "--- backend log ---"; tail -n 50 "$WORK/backend.log"
fi
exit $status
