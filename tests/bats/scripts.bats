#!/usr/bin/env bats
# SPDX-License-Identifier: MIT
# REQ-048 & REQ-076: Executable functional BATS coverage for all 7 operational scripts in scripts/*.sh.

setup() {
  REPO_ROOT="$(cd "${BATS_TEST_DIRNAME}/../.." && pwd)"
  TMP_WORK="$(mktemp -d /tmp/mcp-proxmox-bats.XXXXXX)"
  STUB_BIN="${TMP_WORK}/stub-bin"
  mkdir -p "${STUB_BIN}"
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

@test "qa.sh --help lists e2e stage, rejects unknown commands, and dispatches unit/chaos/lint via docker stub" {
  run bash "${REPO_ROOT}/scripts/qa.sh" --help
  [ "$status" -eq 0 ]
  [[ "$output" == *"e2e"* ]]

  run bash "${REPO_ROOT}/scripts/qa.sh" nonexistent-target
  [ "$status" -ne 0 ]

  run bash -c 'docker() { echo "DOCKER_STUB: $*"; }; export -f docker; bash "$1" unit' _ "${REPO_ROOT}/scripts/qa.sh"
  [ "$status" -eq 0 ]
  [[ "$output" == *"docker-compose.qa.yml"* ]]
  [[ "$output" == *"test:unit"* ]]

  run bash -c 'docker() { echo "DOCKER_STUB: $*"; }; export -f docker; bash "$1" chaos' _ "${REPO_ROOT}/scripts/qa.sh"
  [ "$status" -eq 0 ]
  [[ "$output" == *"docker-compose.chaos.yml"* ]]

  run bash -c 'docker() { echo "DOCKER_STUB: $*"; }; export -f docker; STRYKER_CONCURRENCY=4 bash "$1" mutation' _ "${REPO_ROOT}/scripts/qa.sh"
  [ "$status" -eq 0 ]
  [[ "$output" == *"--concurrency 4"* ]]

  run bash -c 'docker() { echo "DOCKER_STUB: $*"; }; export -f docker; STRYKER_CONCURRENCY=abc bash "$1" mutation' _ "${REPO_ROOT}/scripts/qa.sh"
  [ "$status" -ne 0 ]
  [[ "$output" == *"positive integer"* ]]
}

@test "auditar-infra.sh --help exits 0, rejects unknown flags, and --offline invokes Trivy misconfig,secret" {
  run bash "${REPO_ROOT}/scripts/auditar-infra.sh" --help
  [ "$status" -eq 0 ]

  run bash "${REPO_ROOT}/scripts/auditar-infra.sh" --bogus-flag
  [ "$status" -ne 0 ]

  run bash -c 'docker() { echo "DOCKER_STUB: $*"; }; export -f docker; bash "$1" --offline' _ "${REPO_ROOT}/scripts/auditar-infra.sh"
  [ "$status" -eq 0 ]
  [[ "$output" == *"--scanners misconfig,secret"* ]]
  [[ "$output" != *"--scanners vuln"* ]]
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

@test "verificar-secretos.sh --help exits 0 and rejects world-readable .env (0664 SEG-01)" {
  run bash "${REPO_ROOT}/scripts/verificar-secretos.sh" --help
  [ "$status" -eq 0 ]

  mkdir -p "${TMP_WORK}/repo"
  printf 'FAKE_TEST_ONLY_TOKEN=abc\n' > "${TMP_WORK}/repo/.env"
  chmod 0664 "${TMP_WORK}/repo/.env"
  run env MCP_PROXMOX_REPO_ROOT="${TMP_WORK}/repo" bash "${REPO_ROOT}/scripts/verificar-secretos.sh"
  [ "$status" -ne 0 ]
  [[ "$output" == *"chmod 0600 required"* ]]
}

@test "publicar-mcp.sh --help exits 0, rejects unknown flags, rejects 0664 .env, and propagates version-parity failure" {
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

  # REQ-105: temp /tmp/mcp-proxmox-npm.* secret dir MUST be removed even when docker publish fails under set -e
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

@test "actualizar-grafos-graphify.sh --help exits 0 and rejects unknown flags" {
  run bash "${REPO_ROOT}/scripts/actualizar-grafos-graphify.sh" --help
  [ "$status" -eq 0 ]

  run bash "${REPO_ROOT}/scripts/actualizar-grafos-graphify.sh" --unknown-flag
  [ "$status" -ne 0 ]
}

@test "capturar-fixtures-proxmox.sh --help exits 0, forbids argv secrets, rejects 0664 token files & missing flags" {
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

  run bash "${REPO_ROOT}/scripts/capturar-fixtures-proxmox.sh" --kind pve
  [ "$status" -ne 0 ]
}
