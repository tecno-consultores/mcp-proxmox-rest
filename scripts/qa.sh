#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Tecno Consultores
# Zero-make QA-11X Enterprise Docker orchestrator (Rule Zero non-root ephemeral containers).

LC_ALL=C
set -euo pipefail

if [[ "${EUID}" -eq 0 ]] && [ ! -f /.dockerenv ]; then
  echo "ERROR: Do not run this script as root on the host." >&2
  exit 1
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
NODE_IMAGE="sinfallas/base-node-ionic:26@sha256:6f47c02a88b79e8123ee461b2098fedc553ab253df81e13f9bb9a21e5a6b2a77"
BASH_QA_IMAGE="sinfallas/base-bash-qa@sha256:9aa9aff39303b33268917378585f1706cfec079a02aaabc6bf29c8df2cd5059d"
QA_UID="$(id -u)"
QA_GID="$(id -g)"

compose_run() {
  (
    cd "${REPO_ROOT}"
    QA_UID="${QA_UID}" QA_GID="${QA_GID}" docker compose -f docker-compose.qa.yml run --rm -T qa-runner "$@"
  )
}

docker_net_run() {
  docker run --rm --restart=no \
    --security-opt=no-new-privileges:true --cap-drop=ALL \
    -u "${QA_UID}:${QA_GID}" \
    -e HOME=/tmp -e NPM_CONFIG_CACHE=/tmp/.npm -e PNPM_HOME=/tmp/.pnpm \
    -e pnpm_config_store_dir=/tmp/.pnpm-store -e pnpm_config_manage_package_manager_versions=false \
    -e NODE_OPTIONS="--max-old-space-size=4096" \
    -v "${REPO_ROOT}:/app" -w /app \
    "${NODE_IMAGE}" "$@"
}

run_mutation() {
  compose_run sh -c 'if ! command -v ps >/dev/null 2>&1; then mkdir -p /tmp/bin && printf "%s\n" "#!/bin/sh" "ppid=\"\"; while [ \$# -gt 0 ]; do if [ \"\$1\" = \"--ppid\" ] && [ -n \"\$2\" ]; then ppid=\"\$2\"; shift 2; continue; fi; shift; done" "[ -z \"\$ppid\" ] && exit 1; found=0" "for f in /proc/[0-9]*/stat; do [ -r \"\$f\" ] || continue; line=\$(cat \"\$f\" 2>/dev/null) || continue; rest=\${line##*) }; set -- \$rest; if [ \"\$2\" = \"\$ppid\" ]; then pid=\${f#/proc/}; echo \"\${pid%/stat}\"; found=1; fi; done" "[ \"\$found\" -eq 1 ] && exit 0 || exit 1" > /tmp/bin/ps && chmod +x /tmp/bin/ps && export PATH="/tmp/bin:$PATH"; fi && pnpm run test:mutation'
}

run_bats() {
  docker run --rm --restart=no --network none --read-only \
    --security-opt=no-new-privileges:true --cap-drop=ALL \
    --memory=512m --pids-limit=128 --tmpfs /tmp:size=64M,nosuid,nodev \
    -u "${QA_UID}:${QA_GID}" -e HOME=/tmp -e QA11X_INSIDE_DOCKER=1 \
    -v "${REPO_ROOT}:/app:ro" -w /app \
    "${BASH_QA_IMAGE}" sh -euo pipefail -c 'shellcheck -S warning scripts/*.sh && bats tests/bats'
}

cmd="${1:-help}"
case "${cmd}" in
  install) docker_net_run pnpm install --frozen-lockfile --ignore-scripts ;;
  lock) docker_net_run pnpm install --ignore-scripts ;;
  build) compose_run pnpm run build ;;
  typecheck) compose_run pnpm run typecheck ;;
  format) compose_run pnpm run format:check ;;
  lint)
    compose_run sh -c "pnpm run typecheck && pnpm run lint"
    bash "${REPO_ROOT}/scripts/verificar-secretos.sh"
    ;;
  unit) compose_run pnpm run test:unit ;;
  bats) run_bats ;;
  dast) compose_run sh -c "pnpm run build && node test/dast-audit.mjs" ;;
  mutation) run_mutation ;;
  chaos)
    (
      cd "${REPO_ROOT}"
      QA_UID="${QA_UID}" QA_GID="${QA_GID}" docker compose -f docker-compose.chaos.yml run --rm -T qa-chaos
    )
    ;;
  pack)
    compose_run sh -c 'pnpm run build && pnpm pack --dry-run && TMP_DIR=$(mktemp -d /tmp/mcp-proxmox-prod.XXXXXX) && trap "rm -rf $TMP_DIR" EXIT && TGZ=$(pnpm pack --pack-destination "$TMP_DIR" | tail -n 1) && mkdir -p "$TMP_DIR/extract" && tar -xzf "$TGZ" -C "$TMP_DIR/extract" && node -e "const fs=require(\"node:fs\"),path=require(\"node:path\"),pkg=JSON.parse(fs.readFileSync(\"/app/package.json\",\"utf8\")),out=\"$TMP_DIR/extract/package/node_modules\";fs.mkdirSync(out,{recursive:true});for(const dep of Object.keys(pkg.dependencies||{})){const src=fs.realpathSync(path.join(\"/app/node_modules\",dep)),dst=path.join(out,dep);fs.mkdirSync(path.dirname(dst),{recursive:true});fs.symlinkSync(src,dst);}if(fs.existsSync(path.join(out,\"vitest\")))process.exit(1);" && "$TMP_DIR/extract/package/dist/cli.js" --version && "$TMP_DIR/extract/package/dist/cli.js" --help >/dev/null'
    ;;
  security)
    docker_net_run pnpm audit --prod --audit-level=high
    bash "${REPO_ROOT}/scripts/verificar-secretos.sh"
    bash "${REPO_ROOT}/scripts/auditar-infra.sh"
    ;;
  all)
    "${BASH_SOURCE[0]}" lint
    "${BASH_SOURCE[0]}" format
    "${BASH_SOURCE[0]}" unit
    "${BASH_SOURCE[0]}" bats
    "${BASH_SOURCE[0]}" dast
    "${BASH_SOURCE[0]}" chaos
    "${BASH_SOURCE[0]}" pack
    ;;
  clean) bash "${REPO_ROOT}/scripts/limpieza.sh" ;;
  -h | --help | help)
    echo "Usage: ./scripts/qa.sh <install|lock|build|typecheck|format|lint|unit|bats|dast|mutation|chaos|pack|security|all|clean>"
    ;;
  *)
    echo "ERROR: Unknown stage '${cmd}'. Run './scripts/qa.sh --help'." >&2
    exit 2
    ;;
esac
