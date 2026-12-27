#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Tecno Consultores
# Rule-Zero non-root Docker publisher for @sinfallas/mcp-proxmox-rest
# Publishes to npmjs.org and Official MCP Registry (registry.modelcontextprotocol.io).

LC_ALL=C
set -euo pipefail

if [[ "${EUID}" -eq 0 ]] && [ ! -f /.dockerenv ]; then
  echo "ERROR: Do not run this script as root on the host." >&2
  exit 1
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="${MCP_PROXMOX_REPO_ROOT:-$(cd "${SCRIPT_DIR}/.." && pwd)}"
NODE_IMAGE="sinfallas/base-node-ionic:26@sha256:6f47c02a88b79e8123ee461b2098fedc553ab253df81e13f9bb9a21e5a6b2a77"
MCP_PUBLISHER_VERSION="v1.8.16"
MCP_PUBLISHER_SHA256_AMD64="6e2f799550cf843c6fd3350498d56cc49be3dc0af1e6237eb0e6435c7a9d5c05"
MCP_PUBLISHER_SHA256_ARM64="5a967e51a24389b496f65e02fc9ce6bb187763c1de59e37a8f3018323e295a6a"
QA_UID="$(id -u)"
QA_GID="$(id -g)"

DRY_RUN=false
PUBLISH_REGISTRY=false
REGISTRY_ONLY=false
TMP_SECRET_DIRS=()

cleanup_secret_dirs() {
  local dir
  for dir in "${TMP_SECRET_DIRS[@]+"${TMP_SECRET_DIRS[@]}"}"; do
    if [[ -n "${dir}" && -d "${dir}" ]]; then
      rm -rf "${dir}"
    fi
  done
}
trap cleanup_secret_dirs EXIT

while [[ $# -gt 0 ]]; do
  case "$1" in
    --dry-run) DRY_RUN=true; shift ;;
    --registry) PUBLISH_REGISTRY=true; shift ;;
    --registry-only) PUBLISH_REGISTRY=true; REGISTRY_ONLY=true; shift ;;
    -h | --help)
      echo "Usage: ./scripts/publicar-mcp.sh [--dry-run] [--registry] [--registry-only]"
      exit 0
      ;;
    *)
      echo "ERROR: Unknown option '$1'." >&2
      exit 2
      ;;
  esac
done

read_env_key_safely() {
  local env_file="$1"
  local key="$2"
  local perms line val
  if [[ ! -f "${env_file}" ]]; then
    return 0
  fi
  if [[ -L "${env_file}" ]]; then
    echo "ERROR: .env must not be a symlink." >&2
    exit 6
  fi
  perms="$(stat -c '%a' "${env_file}" 2>/dev/null || stat -f '%Lp' "${env_file}")"
  if [[ "${perms}" != "600" && "${perms}" != "400" ]]; then
    echo "ERROR: ${env_file} has insecure permissions ${perms}; chmod 0600 required." >&2
    exit 6
  fi
  line="$(grep -E "^[[:space:]]*${key}=" "${env_file}" | tail -n 1 || true)"
  if [[ -z "${line}" ]]; then
    return 0
  fi
  val="${line#*=}"
  val="${val%$'\r'}"
  val="${val%\"}"
  val="${val#\"}"
  val="${val%\'}"
  val="${val#\'}"
  printf '%s' "${val}"
}

load_publish_tokens() {
  local env_file="${REPO_ROOT}/.env"
  if [[ -z "${NPM_TOKEN:-}" ]]; then
    NPM_TOKEN="$(read_env_key_safely "${env_file}" "NPM_TOKEN")"
  fi
  if [[ -z "${MCP_GITHUB_TOKEN:-}" ]]; then
    MCP_GITHUB_TOKEN="$(read_env_key_safely "${env_file}" "MCP_GITHUB_TOKEN")"
  fi
}

verify_manifest_parity() {
  docker run --rm --restart=no --network none \
    --security-opt=no-new-privileges:true --cap-drop=ALL \
    -u "${QA_UID}:${QA_GID}" -e HOME=/tmp \
    -v "${REPO_ROOT}:/app:ro" -w /app "${NODE_IMAGE}" \
    node -e '
      const fs = require("node:fs");
      const { execFileSync } = require("node:child_process");
      const pkg = JSON.parse(fs.readFileSync("package.json", "utf8"));
      const srv = JSON.parse(fs.readFileSync("server.json", "utf8"));
      const calm = JSON.parse(fs.readFileSync("architecture/mcp-proxmox-rest.calm.json", "utf8"));
      const cliVer = execFileSync(process.execPath, ["dist/cli.js", "--version"], { encoding: "utf8" }).trim();
      const checks = [
        ["server.json version", srv.version],
        ["server.json packages[0].version", srv.packages?.[0]?.version],
        ["calm version", calm.metadata?.[0]?.["qa-11x"]?.version],
        ["dist/cli.js --version", cliVer],
      ];
      for (const [label, actual] of checks) {
        if (actual !== pkg.version) {
          console.error(`Version mismatch in ${label}: expected ${pkg.version}, got ${actual}`);
          process.exit(1);
        }
      }
      console.log(`Manifest parity OK for ${pkg.name}@${pkg.version}`);
    '
}

publish_npm() {
  if [[ "${DRY_RUN}" == "true" ]]; then
    "${REPO_ROOT}/scripts/qa.sh" pack
    return 0
  fi
  if [[ -z "${NPM_TOKEN:-}" ]]; then
    echo "ERROR: NPM_TOKEN is required in .env (0600) or environment for 100% local Docker npm publish." >&2
    exit 4
  fi
  local auth_dir
  auth_dir="$(mktemp -d /tmp/mcp-proxmox-npm.XXXXXX)"
  chmod 700 "${auth_dir}"
  TMP_SECRET_DIRS+=("${auth_dir}")
  (
    umask 077
    printf '//registry.npmjs.org/:_authToken=%s\nregistry=https://registry.npmjs.org/\n' "${NPM_TOKEN}" > "${auth_dir}/.npmrc"
    chmod 600 "${auth_dir}/.npmrc"
  )
  docker run --rm --restart=no \
    --security-opt=no-new-privileges:true --cap-drop=ALL \
    -u "${QA_UID}:${QA_GID}" \
    -e HOME=/tmp -e NPM_CONFIG_CACHE=/tmp/.npm -e PNPM_HOME=/tmp/.pnpm \
    -e pnpm_config_store_dir=/tmp/.pnpm-store -e pnpm_config_manage_package_manager_versions=false \
    -e NPM_CONFIG_USERCONFIG=/run/secrets/.npmrc -e npm_config_userconfig=/run/secrets/.npmrc \
    -v "${auth_dir}/.npmrc:/run/secrets/.npmrc:ro" \
    -v "${REPO_ROOT}:/app:ro" -w /app "${NODE_IMAGE}" \
    pnpm publish --access public --no-git-checks --ignore-scripts
}

publish_mcp_registry() {
  local arch url sha mode auth_dir
  arch="$(uname -m)"
  case "${arch}" in
    x86_64 | amd64)
      url="https://github.com/modelcontextprotocol/registry/releases/download/${MCP_PUBLISHER_VERSION}/mcp-publisher_linux_amd64.tar.gz"
      sha="${MCP_PUBLISHER_SHA256_AMD64}"
      ;;
    aarch64 | arm64)
      url="https://github.com/modelcontextprotocol/registry/releases/download/${MCP_PUBLISHER_VERSION}/mcp-publisher_linux_arm64.tar.gz"
      sha="${MCP_PUBLISHER_SHA256_ARM64}"
      ;;
    *)
      echo "ERROR: Unsupported architecture '${arch}'." >&2
      exit 1
      ;;
  esac
  mode="publish"
  if [[ "${DRY_RUN}" == "true" ]]; then
    mode="validate"
  fi
  if [[ "${mode}" == "publish" && -z "${MCP_GITHUB_TOKEN:-}" ]]; then
    echo "ERROR: MCP_GITHUB_TOKEN (GitHub Classic PAT with read:org) is required for local MCP Registry publish." >&2
    exit 4
  fi
  auth_dir="$(mktemp -d /tmp/mcp-proxmox-reg.XXXXXX)"
  chmod 700 "${auth_dir}"
  TMP_SECRET_DIRS+=("${auth_dir}")
  (
    umask 077
    printf '%s' "${MCP_GITHUB_TOKEN:-}" > "${auth_dir}/gh.token"
    chmod 600 "${auth_dir}/gh.token"
  )
  docker run --rm --restart=no \
    --security-opt=no-new-privileges:true --cap-drop=ALL \
    -u "${QA_UID}:${QA_GID}" \
    -e HOME=/tmp -e MCP_PUB_URL="${url}" -e MCP_PUB_SHA="${sha}" \
    -e MCP_MODE="${mode}" \
    -v "${auth_dir}/gh.token:/run/secrets/gh.token:ro" \
    -v "${REPO_ROOT}:/app:ro" -w /app "${NODE_IMAGE}" \
    sh -c 'set -eu; set +x; umask 077; curl -fsSL "$MCP_PUB_URL" -o /tmp/m.tgz; printf "%s  /tmp/m.tgz\n" "$MCP_PUB_SHA" | sha256sum -c - >/dev/null; tar -xzf /tmp/m.tgz -C /tmp mcp-publisher; /tmp/mcp-publisher validate /app/server.json; if [ "$MCP_MODE" = publish ]; then /tmp/mcp-publisher login github --token "$(cat /run/secrets/gh.token)" && /tmp/mcp-publisher publish /app/server.json; fi'
}

load_publish_tokens
if [[ "${REGISTRY_ONLY}" != "true" || ! -f "${REPO_ROOT}/dist/cli.js" ]]; then
  "${REPO_ROOT}/scripts/qa.sh" build
fi
verify_manifest_parity

if [[ "${REGISTRY_ONLY}" != "true" ]]; then
  publish_npm
fi
if [[ "${PUBLISH_REGISTRY}" == "true" ]]; then
  publish_mcp_registry
fi
