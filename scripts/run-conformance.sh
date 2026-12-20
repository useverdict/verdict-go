#!/usr/bin/env bash
set -euo pipefail

MODE="${1:-smoke}"
case "$MODE" in
  smoke)
    LEVEL_SEEDS=25
    AOT_SEEDS=3
    NEGATIVE_SEEDS=150
    ;;
  full)
    LEVEL_SEEDS=250
    AOT_SEEDS=25
    NEGATIVE_SEEDS=500
    ;;
  *)
    echo "Usage: $0 [smoke|full]" >&2
    exit 2
    ;;
esac

ORACLE_VERSION="0.1.0"
CONFORMANCE_VERSION="0.1.0"

ORACLE_URL="https://registry.npmjs.org/@useverdict/oracle/-/oracle-${ORACLE_VERSION}.tgz"
ORACLE_SHA512="dd9e33c8fedfbe757578bcc3b3a0f5c10c6459a9f77ba636fe31d2403f113bef6491a5cd9692e33eee0f0ea421ac52d25e952528148309b9296ab2b47cc56f76"

CONFORMANCE_URL="https://registry.npmjs.org/@useverdict/conformance/-/conformance-${CONFORMANCE_VERSION}.tgz"
CONFORMANCE_SHA512="3d6e57b79793173fdce4c871c10ad5d6b3ad7cb7302e42bd66ac2918299b9b1d1a9b40d14add79bedc0648ff94d566aa747924e6a5788ad5e8d4e7412b7ae03e"

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
CACHE_DIR="${RUNNER_TEMP:-${TMPDIR:-/tmp}}/verdict-conformance-${CONFORMANCE_VERSION}"
ORACLE_TGZ="${CACHE_DIR}/oracle-${ORACLE_VERSION}.tgz"
CONFORMANCE_TGZ="${CACHE_DIR}/conformance-${CONFORMANCE_VERSION}.tgz"
INSTALL_STAMP="${CACHE_DIR}/.installed-${ORACLE_SHA512:0:12}-${CONFORMANCE_SHA512:0:12}"
CLI_BIN="${CACHE_DIR}/node_modules/.bin/verdict-conformance"

verify_sha512() {
  local expected="$1"
  local file="$2"
  if command -v sha512sum >/dev/null 2>&1; then
    printf '%s  %s\n' "$expected" "$file" | sha512sum -c -
  elif command -v shasum >/dev/null 2>&1; then
    printf '%s  %s\n' "$expected" "$file" | shasum -a 512 -c -
  else
    echo "Neither sha512sum nor shasum is available to verify tarball digests" >&2
    exit 1
  fi
}

mkdir -p "$CACHE_DIR"

if [[ ! -f "$ORACLE_TGZ" ]]; then
  curl -fsSL "$ORACLE_URL" -o "${ORACLE_TGZ}.tmp"
  mv "${ORACLE_TGZ}.tmp" "$ORACLE_TGZ"
fi
if [[ ! -f "$CONFORMANCE_TGZ" ]]; then
  curl -fsSL "$CONFORMANCE_URL" -o "${CONFORMANCE_TGZ}.tmp"
  mv "${CONFORMANCE_TGZ}.tmp" "$CONFORMANCE_TGZ"
fi

verify_sha512 "$ORACLE_SHA512" "$ORACLE_TGZ"
verify_sha512 "$CONFORMANCE_SHA512" "$CONFORMANCE_TGZ"

if [[ ! -x "$CLI_BIN" || ! -f "$INSTALL_STAMP" ]]; then
  printf '{"private":true}\n' > "${CACHE_DIR}/package.json"
  rm -rf "${CACHE_DIR}/node_modules" "${CACHE_DIR}/package-lock.json" "$INSTALL_STAMP"
  (
    cd "$CACHE_DIR"
    npm install --ignore-scripts --no-audit --no-fund --offline "./oracle-${ORACLE_VERSION}.tgz" "./conformance-${CONFORMANCE_VERSION}.tgz"
  )
  touch "$INSTALL_STAMP"
fi

RUN_DIR="$(mktemp -d "${TMPDIR:-/tmp}/verdict-go-conformance.XXXXXX")"
trap 'rm -rf "$RUN_DIR"' EXIT

WORK_BIN="${RUN_DIR}/drtworker"
OUT_DIR="${RUN_DIR}/reproducers"

(
  cd "$REPO_ROOT"
  CGO_ENABLED=0 go build -o "$WORK_BIN" ./internal/drtworker
)

export VERDICT_GO_MODULE_DIR="$REPO_ROOT"
export CONFORMANCE_WORKER_BIN="$WORK_BIN"
export VERDICT_TEST_POSTGRES_URL="${VERDICT_TEST_POSTGRES_URL:-${VERDICT_PG_TEST_URL:-postgres://postgres@127.0.0.1:5432/postgres?sslmode=disable}}"

echo "==> Running conformance reproducers (suite=go)"
"$CLI_BIN" reproducers \
  --suite go \
  --worker 'go-sqlgen-inline="$CONFORMANCE_WORKER_BIN" --stdio --adapter pgx --sqlgen-inline' \
  --negative-worker 'go-negative="$CONFORMANCE_WORKER_BIN" --negative-stdio'

echo "==> Running conformance level1 (${MODE}: seeds=${LEVEL_SEEDS}, aot-seeds=${AOT_SEEDS})"
"$CLI_BIN" level1 \
  --strict \
  --worker 'go-dynamic="$CONFORMANCE_WORKER_BIN" --stdio' \
  --aot-worker 'go-aot="$CONFORMANCE_WORKER_BIN" --aot-batch --aot-mode both --aot-driver pgx' \
  --seeds "$LEVEL_SEEDS" \
  --aot-seeds "$AOT_SEEDS" \
  --out-dir "$OUT_DIR"

echo "==> Running conformance level2 (${MODE}: dialect=pg, seeds=${LEVEL_SEEDS}, aot-seeds=${AOT_SEEDS})"
"$CLI_BIN" level2 \
  --dialect pg \
  --strict \
  --worker 'go-pgx="$CONFORMANCE_WORKER_BIN" --stdio --adapter pgx' \
  --worker 'go-stdsql="$CONFORMANCE_WORKER_BIN" --stdio --adapter stdsql' \
  --worker 'go-sqlgen-inline="$CONFORMANCE_WORKER_BIN" --stdio --adapter pgx --sqlgen-inline' \
  --aot-worker 'go-aot="$CONFORMANCE_WORKER_BIN" --aot-batch --aot-mode both --aot-driver pgx' \
  --seeds "$LEVEL_SEEDS" \
  --aot-seeds "$AOT_SEEDS" \
  --out-dir "$OUT_DIR"

echo "==> Running conformance negative (${MODE}: seeds=${NEGATIVE_SEEDS})"
"$CLI_BIN" negative \
  --strict \
  --worker 'go-negative="$CONFORMANCE_WORKER_BIN" --negative-stdio' \
  --seeds "$NEGATIVE_SEEDS" \
  --out-dir "$OUT_DIR"
