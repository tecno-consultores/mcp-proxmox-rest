#!/usr/bin/env bats
# SPDX-License-Identifier: MIT
# REQ-048, REQ-076 & REQ-121: Executable functional BATS coverage for all 7 operational scripts in scripts/*.sh.

setup() {
  REPO_ROOT="$(cd "${BATS_TEST_DIRNAME}/../.." && pwd)"
  TMP_WORK="$(mktemp -d /tmp/mcp-proxmox-bats.XXXXXX)"
}

teardown() {
  rm -rf "${TMP_WORK}"
}

@test "all 7 scripts pass bash -n syntax check and are executable" {
  for s in qa.sh auditar-infra.sh limpieza.sh verificar-secretos.sh publicar-mcp.sh actualizar-grafos-graphify.sh capturar-fixtures-proxmox.sh; do
    [ -x "${REPO_ROOT}/scripts/${s}" ]
    run bash -n "${REPO_ROOT}/scripts/${s}"
    [ "$status" -eq 0 ]
  done
}

@test "qa.sh --help lists arch/e2e/mutation shards, rejects unknown commands, and dispatches unit/arch/dast/chaos/mutation via docker stub" {
  run bash "${REPO_ROOT}/scripts/qa.sh" --help
  [ "$status" -eq 0 ]
  [[ "$output" == *"e2e"* ]]
  [[ "$output" == *"arch"* ]]
  [[ "$output" == *"security|proxmox|mcp-runtime|all"* ]]

  run bash "${REPO_ROOT}/scripts/qa.sh" nonexistent-target
  [ "$status" -ne 0 ]

  run bash -c 'docker() { echo "DOCKER_STUB: $*"; }; export -f docker; bash "$1" unit' _ "${REPO_ROOT}/scripts/qa.sh"
  [ "$status" -eq 0 ]
  [[ "$output" == *"docker-compose.qa.yml"* ]]
  [[ "$output" == *"test:unit"* ]]

  run bash -c 'docker() { echo "DOCKER_STUB: $*"; }; export -f docker; bash "$1" arch' _ "${REPO_ROOT}/scripts/qa.sh"
  [ "$status" -eq 0 ]
  [[ "$output" == *"verificar-arquitectura.mjs"* ]]

  run bash -c 'docker() { echo "DOCKER_STUB: $*"; }; export -f docker; bash "$1" dast' _ "${REPO_ROOT}/scripts/qa.sh"
  [ "$status" -eq 0 ]
  [[ "$output" == *"dast-audit.mjs"* ]]
  [[ "$output" == *"run-promptfoo-evals.mjs"* ]]

  run bash -c 'docker() { echo "DOCKER_STUB: $*"; }; export -f docker; bash "$1" chaos' _ "${REPO_ROOT}/scripts/qa.sh"
  [ "$status" -eq 0 ]
  [[ "$output" == *"docker-compose.chaos.yml"* ]]

  run bash -c 'docker() { echo "DOCKER_STUB: $*"; }; export -f docker; STRYKER_CONCURRENCY=3 bash "$1" mutation security' _ "${REPO_ROOT}/scripts/qa.sh"
  [ "$status" -eq 0 ]
  [[ "$output" == *"stryker.security.config.json"* ]]
  [[ "$output" == *"--concurrency 3"* ]]
  [[ "$output" == *"verificar-stryker-por-archivo.mjs"* ]]

  run bash -c 'docker() { echo "DOCKER_STUB: $*"; }; export -f docker; bash "$1" mutation bogus-shard' _ "${REPO_ROOT}/scripts/qa.sh"
  [ "$status" -ne 0 ]
  [[ "$output" == *"Unknown mutation shard"* ]]

  run bash -c 'docker() { echo "DOCKER_STUB: $*"; }; export -f docker; STRYKER_CONCURRENCY=abc bash "$1" mutation security' _ "${REPO_ROOT}/scripts/qa.sh"
  [ "$status" -ne 0 ]
  [[ "$output" == *"positive integer"* ]]
}

@test "auditar-infra.sh --help exits 0, rejects unknown flags, and runs offline misconfig/secret or online vuln scans" {
  run bash "${REPO_ROOT}/scripts/auditar-infra.sh" --help
  [ "$status" -eq 0 ]

  run bash "${REPO_ROOT}/scripts/auditar-infra.sh" --bogus-flag
  [ "$status" -ne 0 ]

  run bash -c 'docker() { echo "DOCKER_STUB: $*"; }; export -f docker; bash "$1" --offline' _ "${REPO_ROOT}/scripts/auditar-infra.sh"
  [ "$status" -eq 0 ]
  [[ "$output" == *"--scanners misconfig,secret"* ]]
  [[ "$output" != *"--scanners vuln"* ]]

  run bash -c 'docker() { echo "DOCKER_STUB: $*"; }; export -f docker; bash "$1"' _ "${REPO_ROOT}/scripts/auditar-infra.sh"
  [ "$status" -eq 0 ]
  [[ "$output" == *"--scanners misconfig,secret"* ]]
  [[ "$output" == *"--scanners vuln"* ]]
}

@test "limpieza.sh preserves dist/ & coverage/ by default, removes dist/ with --deep, and removes reports with --include-reports" {
  run bash "${REPO_ROOT}/scripts/limpieza.sh" --help
  [ "$status" -eq 0 ]

  mkdir -p "${TMP_WORK}/repo/dist" "${TMP_WORK}/repo/coverage" "${TMP_WORK}/repo/reports" "${TMP_WORK}/repo/.stryker-tmp"
  touch "${TMP_WORK}/repo/sample.tgz"

  run env MCP_PROXMOX_REPO_ROOT="${TMP_WORK}/repo" bash "${REPO_ROOT}/scripts/limpieza.sh"
  [ "$status" -eq 0 ]
  [ ! -d "${TMP_WORK}/repo/.stryker-tmp" ]
  [ ! -f "${TMP_WORK}/repo/sample.tgz" ]
  [ -d "${TMP_WORK}/repo/dist" ]
  [ -d "${TMP_WORK}/repo/coverage" ]
  [ -d "${TMP_WORK}/repo/reports" ]

  run env MCP_PROXMOX_REPO_ROOT="${TMP_WORK}/repo" bash "${REPO_ROOT}/scripts/limpieza.sh" --deep
  [ "$status" -eq 0 ]
  [ ! -d "${TMP_WORK}/repo/dist" ]
  [ -d "${TMP_WORK}/repo/coverage" ]

  run env MCP_PROXMOX_REPO_ROOT="${TMP_WORK}/repo" bash "${REPO_ROOT}/scripts/limpieza.sh" --include-reports
  [ "$status" -eq 0 ]
  [ ! -d "${TMP_WORK}/repo/coverage" ]
  [ ! -d "${TMP_WORK}/repo/reports" ]
}

@test "verificar-secretos.sh --help exits 0, rejects world-readable .env (0664 SEG-01), and runs Trivy on clean 0600 repo" {
  run bash "${REPO_ROOT}/scripts/verificar-secretos.sh" --help
  [ "$status" -eq 0 ]

  run bash "${REPO_ROOT}/scripts/verificar-secretos.sh" --bad-flag
  [ "$status" -ne 0 ]

  mkdir -p "${TMP_WORK}/repo"
  printf 'FAKE_TEST_ONLY_TOKEN=abc\n' > "${TMP_WORK}/repo/.env"
  chmod 0664 "${TMP_WORK}/repo/.env"
  run env MCP_PROXMOX_REPO_ROOT="${TMP_WORK}/repo" bash "${REPO_ROOT}/scripts/verificar-secretos.sh"
  [ "$status" -ne 0 ]
  [[ "$output" == *"chmod 0600 required"* ]]

  chmod 0600 "${TMP_WORK}/repo/.env"
  run bash -c 'docker() { echo "DOCKER_STUB: $*"; }; export -f docker; MCP_PROXMOX_REPO_ROOT="$1" bash "$2"' _ "${TMP_WORK}/repo" "${REPO_ROOT}/scripts/verificar-secretos.sh"
  [ "$status" -eq 0 ]
  [[ "$output" == *"--scanners secret"* ]]
}

@test "publicar-mcp.sh --help exits 0, rejects unknown flags, rejects 0664 .env, and cleans tmp secret dir on failure" {
  run bash "${REPO_ROOT}/scripts/publicar-mcp.sh" --help
  [ "$status" -eq 0 ]

  run bash "${REPO_ROOT}/scripts/publicar-mcp.sh" --unknown-flag
  [ "$status" -ne 0 ]

  mkdir -p "${TMP_WORK}/pub-repo"
  printf 'NPM_TOKEN=fake_test_only_token\n' > "${TMP_WORK}/pub-repo/.env"
  chmod 0664 "${TMP_WORK}/pub-repo/.env"
  run env MCP_PROXMOX_REPO_ROOT="${TMP_WORK}/pub-repo" NPM_TOKEN="" bash "${REPO_ROOT}/scripts/publicar-mcp.sh" --dry-run
  [ "$status" -ne 0 ]
  [[ "$output" == *"chmod 0600 required"* ]]

  run bash -c 'docker() { echo "Version mismatch in server.json" >&2; return 1; }; export -f docker; bash "$1" --dry-run' _ "${REPO_ROOT}/scripts/publicar-mcp.sh"
  [ "$status" -ne 0 ]
  [[ "$output" == *"Version mismatch"* ]]

  run bash -c '
    docker() {
      if [[ "$*" == *"pnpm publish"* ]]; then return 1; fi
      return 0
    }
    export -f docker
    before="$(ls -d /tmp/mcp-proxmox-npm.* 2>/dev/null | wc -l)"
    NPM_TOKEN="fake_test_only_npm_token" bash "$1" && rc=0 || rc=$?
    after="$(ls -d /tmp/mcp-proxmox-npm.* 2>/dev/null | wc -l)"
    echo "rc=${rc} before=${before} after=${after}"
    [ "${rc}" -ne 0 ] && [ "${before}" -eq "${after}" ]
  ' _ "${REPO_ROOT}/scripts/publicar-mcp.sh"
  [ "$status" -eq 0 ]
}

@test "actualizar-grafos-graphify.sh --help exits 0, rejects unknown flags, and invokes both graphify & architecture verifier" {
  run bash "${REPO_ROOT}/scripts/actualizar-grafos-graphify.sh" --help
  [ "$status" -eq 0 ]

  run bash "${REPO_ROOT}/scripts/actualizar-grafos-graphify.sh" --unknown-flag
  [ "$status" -ne 0 ]

  mkdir -p "${TMP_WORK}/graph-repo"
  run bash -c 'docker() { echo "DOCKER_STUB: $*"; }; export -f docker; MCP_PROXMOX_REPO_ROOT="$1" bash "$2"' _ "${TMP_WORK}/graph-repo" "${REPO_ROOT}/scripts/actualizar-grafos-graphify.sh"
  [ "$status" -eq 0 ]
  [[ "$output" == *"graphify update"* ]]
  [[ "$output" == *"verificar-arquitectura.mjs"* ]]
}

@test "capturar-fixtures-proxmox.sh --help exits 0, forbids argv secrets, rejects 0664/symlinks/http, and dispatches --sanitize offline" {
  run bash "${REPO_ROOT}/scripts/capturar-fixtures-proxmox.sh" --help
  [ "$status" -eq 0 ]
  [[ "$output" == *"--token-file"* ]]

  run bash "${REPO_ROOT}/scripts/capturar-fixtures-proxmox.sh" --token secret-on-argv
  [ "$status" -ne 0 ]
  [[ "$output" == *"forbidden"* ]]

  printf 'auditor@pve!ro=fake-only\n' > "${TMP_WORK}/token.txt"
  chmod 0664 "${TMP_WORK}/token.txt"
  run bash "${REPO_ROOT}/scripts/capturar-fixtures-proxmox.sh" --kind pve --url https://10.0.0.1:8006 --token-file "${TMP_WORK}/token.txt"
  [ "$status" -ne 0 ]
  [[ "$output" == *"chmod 0600 required"* ]]

  chmod 0600 "${TMP_WORK}/token.txt"
  ln -s "${TMP_WORK}/token.txt" "${TMP_WORK}/token-link.txt"
  run bash "${REPO_ROOT}/scripts/capturar-fixtures-proxmox.sh" --kind pve --url https://10.0.0.1:8006 --token-file "${TMP_WORK}/token-link.txt"
  [ "$status" -ne 0 ]
  [[ "$output" == *"symlink"* ]]

  run bash "${REPO_ROOT}/scripts/capturar-fixtures-proxmox.sh" --kind pve --url http://10.0.0.1:8006 --token-file "${TMP_WORK}/token.txt"
  [ "$status" -ne 0 ]
  [[ "$output" == *"https://"* ]]

  mkdir -p "${TMP_WORK}/raw" "${TMP_WORK}/sanitized"
  run bash -c 'docker() { echo "DOCKER_STUB: $*"; }; export -f docker; bash "$1" --sanitize --raw-dir "$2" --out-dir "$3"' _ "${REPO_ROOT}/scripts/capturar-fixtures-proxmox.sh" "${TMP_WORK}/raw" "${TMP_WORK}/sanitized"
  [ "$status" -eq 0 ]
  [[ "$output" == *"--network none"* ]]
  [[ "$output" == *"sanear-capturas.mjs"* ]]
}
