#!/usr/bin/env bats
# SPDX-License-Identifier: MIT
# REQ-048 Executable BATS coverage for all 6 operational scripts in scripts/*.sh (QA-12 / SEG-01).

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

@test "qa.sh --help prints usage and rejects unknown commands" {
  run bash "${REPO_ROOT}/scripts/qa.sh" --help
  [ "$status" -eq 0 ]
  [[ "$output" == *"Usage:"* ]]

  run bash "${REPO_ROOT}/scripts/qa.sh" nonexistent-target
  [ "$status" -ne 0 ]
}

@test "auditar-infra.sh --help exits 0 and rejects unknown flags" {
  run bash "${REPO_ROOT}/scripts/auditar-infra.sh" --help
  [ "$status" -eq 0 ]

  run bash "${REPO_ROOT}/scripts/auditar-infra.sh" --bogus-flag
  [ "$status" -ne 0 ]
}

@test "limpieza.sh --help exits 0 and safely cleans isolated temp copy" {
  run bash "${REPO_ROOT}/scripts/limpieza.sh" --help
  [ "$status" -eq 0 ]

  mkdir -p "${TMP_WORK}/coverage" "${TMP_WORK}/.stryker-tmp" "${TMP_WORK}/scripts"
  cp "${REPO_ROOT}/scripts/limpieza.sh" "${TMP_WORK}/scripts/limpieza.sh"
  run bash "${TMP_WORK}/scripts/limpieza.sh"
  [ "$status" -eq 0 ]
  [ ! -d "${TMP_WORK}/.stryker-tmp" ]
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

@test "publicar-mcp.sh --help exits 0 and rejects unknown flags" {
  run bash "${REPO_ROOT}/scripts/publicar-mcp.sh" --help
  [ "$status" -eq 0 ]

  run bash "${REPO_ROOT}/scripts/publicar-mcp.sh" --unknown-flag
  [ "$status" -ne 0 ]
}

@test "actualizar-grafos-graphify.sh --help exits 0 and rejects unknown flags" {
  run bash "${REPO_ROOT}/scripts/actualizar-grafos-graphify.sh" --help
  [ "$status" -eq 0 ]

  run bash "${REPO_ROOT}/scripts/actualizar-grafos-graphify.sh" --unknown-flag
  [ "$status" -ne 0 ]
}

@test "capturar-fixtures-proxmox.sh --help exits 0, forbids argv secrets and rejects 0664 token files" {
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
}
