#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Tecno Consultores
# Read-only Proxmox VE / PBS / PDM REST API fixture capture helper (Rule Zero non-root Docker).
# Performs strictly GET requests against an explicit endpoint allowlist, reads credentials only
# from a 0600 file (never CLI argv), writes raw JSON to gitignored tests/fixtures/captures/_raw/,
# and optionally invokes scripts/sanear-capturas.mjs offline (--network none).

LC_ALL=C
set -euo pipefail

if [[ "${EUID}" -eq 0 ]] && [ ! -f /.dockerenv ]; then
  echo "ERROR: Do not run this script as root on the host." >&2
  exit 1
fi

usage() {
  cat <<'EOF'
Usage:
  ./scripts/capturar-fixtures-proxmox.sh --kind <pve|pbs|pdm> --url <https://host:port> --token-file <0600-file> [options]
  ./scripts/capturar-fixtures-proxmox.sh --sanitize [--raw-dir <dir>] [--out-dir <dir>]

Options:
  --kind <pve|pbs|pdm>     Target Proxmox product to capture (GET-only).
  --url <https://...>      Target base URL (must use https://).
  --token-file <path>      0600 file containing a single line: "<token_id>=<token_secret>" (never pass secrets on argv).
  --fingerprint <sha256>   Optional SHA-256 certificate fingerprint (AA:BB:...) for TLS pinning.
  --insecure-lab           Allow self-signed homelab TLS certificate when --fingerprint is not provided.
  --raw-dir <dir>          Raw output root (default: tests/fixtures/captures/_raw).
  --out-dir <dir>          Sanitized output root for --sanitize (default: tests/fixtures/captures).
  --sanitize               Run offline deterministic sanitizer (scripts/sanear-capturas.mjs) in --network none Docker.
  -h, --help               Show this help.
EOF
}

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="${MCP_PROXMOX_REPO_ROOT:-$(cd "${SCRIPT_DIR}/.." && pwd)}"
NODE_IMAGE="sinfallas/base-node-ionic:26@sha256:6f47c02a88b79e8123ee461b2098fedc553ab253df81e13f9bb9a21e5a6b2a77"
QA_UID="$(id -u)"
QA_GID="$(id -g)"

KIND=""
BASE_URL=""
TOKEN_FILE=""
FINGERPRINT=""
INSECURE_LAB="false"
SANITIZE_ONLY="false"
RAW_DIR="${REPO_ROOT}/tests/fixtures/captures/_raw"
OUT_DIR="${REPO_ROOT}/tests/fixtures/captures"

while [[ $# -gt 0 ]]; do
  case "$1" in
    --kind)
      [ "$#" -ge 2 ] || { echo "ERROR: --kind requires a value." >&2; exit 1; }
      KIND="$2"
      shift 2
      ;;
    --url)
      [ "$#" -ge 2 ] || { echo "ERROR: --url requires a value." >&2; exit 1; }
      BASE_URL="$2"
      shift 2
      ;;
    --token-file)
      [ "$#" -ge 2 ] || { echo "ERROR: --token-file requires a value." >&2; exit 1; }
      TOKEN_FILE="$2"
      shift 2
      ;;
    --token | --secret | --password | --api-token)
      echo "ERROR: Passing credentials via CLI flag '$1' is forbidden (SEC-06). Use --token-file <0600-path>." >&2
      exit 1
      ;;
    --fingerprint)
      [ "$#" -ge 2 ] || { echo "ERROR: --fingerprint requires a value." >&2; exit 1; }
      FINGERPRINT="$2"
      shift 2
      ;;
    --insecure-lab)
      INSECURE_LAB="true"
      shift
      ;;
    --raw-dir)
      [ "$#" -ge 2 ] || { echo "ERROR: --raw-dir requires a value." >&2; exit 1; }
      RAW_DIR="$2"
      shift 2
      ;;
    --out-dir)
      [ "$#" -ge 2 ] || { echo "ERROR: --out-dir requires a value." >&2; exit 1; }
      OUT_DIR="$2"
      shift 2
      ;;
    --sanitize)
      SANITIZE_ONLY="true"
      shift
      ;;
    -h | --help)
      usage
      exit 0
      ;;
    *)
      echo "ERROR: Unknown option '$1'. Run with --help." >&2
      exit 1
      ;;
  esac
done

run_sanitizer() {
  mkdir -p "${OUT_DIR}"
  echo "▶ [QA-11X] Sanitizing raw captures offline (--network none)..."
  docker run --rm --restart=no --network none \
    --security-opt=no-new-privileges:true --cap-drop=ALL \
    -u "${QA_UID}:${QA_GID}" \
    -e HOME=/tmp \
    -v "${REPO_ROOT}:/app" \
    -v "${RAW_DIR}:/raw:ro" \
    -v "${OUT_DIR}:/out" \
    -w /app \
    "${NODE_IMAGE}" \
    node /app/scripts/sanear-capturas.mjs /raw /out
  echo "✅ [QA-11X] Sanitized captures written to ${OUT_DIR}."
}

if [[ "${SANITIZE_ONLY}" == "true" ]]; then
  if [[ ! -d "${RAW_DIR}" ]]; then
    echo "ERROR: Raw captures directory '${RAW_DIR}' does not exist." >&2
    exit 1
  fi
  run_sanitizer
  exit 0
fi

case "${KIND}" in
  pve | pbs | pdm) ;;
  *)
    echo "ERROR: --kind must be one of: pve, pbs, pdm." >&2
    exit 1
    ;;
esac

if [[ ! "${BASE_URL}" =~ ^https://[^[:space:]]+$ ]]; then
  echo "ERROR: --url must be a valid https:// URL." >&2
  exit 1
fi

if [[ -z "${TOKEN_FILE}" || ! -f "${TOKEN_FILE}" ]]; then
  echo "ERROR: --token-file must point to an existing 0600 credential file." >&2
  exit 1
fi

if [[ -L "${TOKEN_FILE}" ]]; then
  echo "ERROR: --token-file must not be a symlink." >&2
  exit 1
fi

TOKEN_MODE="$(stat -c '%a' "${TOKEN_FILE}" 2>/dev/null || stat -f '%Lp' "${TOKEN_FILE}" 2>/dev/null || echo "")"
if [[ -n "${TOKEN_MODE}" && $((8#${TOKEN_MODE} & 8#077)) -ne 0 ]]; then
  echo "ERROR: Token file '${TOKEN_FILE}' has unsafe permissions ${TOKEN_MODE}; chmod 0600 required (SEG-01)." >&2
  exit 1
fi

TOKEN_ABS="$(cd "$(dirname "${TOKEN_FILE}")" && pwd)/$(basename "${TOKEN_FILE}")"
TARGET_RAW_DIR="${RAW_DIR}/${KIND}"
mkdir -p "${TARGET_RAW_DIR}"
chmod 700 "${RAW_DIR}" "${TARGET_RAW_DIR}"

echo "▶ [QA-11X] Capturing read-only (${KIND}) fixtures from ${BASE_URL} into gitignored ${TARGET_RAW_DIR}..."
docker run --rm --restart=no \
  --security-opt=no-new-privileges:true --cap-drop=ALL \
  -u "${QA_UID}:${QA_GID}" \
  -e HOME=/tmp \
  -e CAPTURE_KIND="${KIND}" \
  -e CAPTURE_BASE_URL="${BASE_URL}" \
  -e CAPTURE_FINGERPRINT="${FINGERPRINT}" \
  -e CAPTURE_INSECURE_LAB="${INSECURE_LAB}" \
  -v "${REPO_ROOT}:/app:ro" \
  -v "${TOKEN_ABS}:/run/proxmox-token:ro" \
  -v "${TARGET_RAW_DIR}:/out" \
  -w /app \
  "${NODE_IMAGE}" \
  node /app/scripts/capturar-fixtures-worker.mjs

echo "✅ [QA-11X] Raw capture complete in ${TARGET_RAW_DIR}. Next: run './scripts/capturar-fixtures-proxmox.sh --sanitize'."
