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
REPO_ROOT="${MCP_PROXMOX_REPO_ROOT:-$(cd "${SCRIPT_DIR}/.." && pwd)}"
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
    -e NODE_OPTIONS="--max-old-space-size=3072" \
    -v "${REPO_ROOT}:/app" -w /app \
    "${NODE_IMAGE}" "$@"
}

run_mutation_shard() {
  local shard="$1"
  local cfg_file=""
  local report_file=""
  case "${shard}" in
    security)
      cfg_file="stryker.security.config.json"
      report_file=".agents/.cache/stryker/mutation-security.json"
      ;;
    proxmox)
      cfg_file="stryker.proxmox.config.json"
      report_file=".agents/.cache/stryker/mutation-proxmox.json"
      ;;
    mcp-runtime)
      cfg_file="stryker.mcp-runtime.config.json"
      report_file=".agents/.cache/stryker/mutation-mcp-runtime.json"
      ;;
    default)
      cfg_file="stryker.config.json"
      report_file=".agents/.cache/stryker/mutation.json"
      ;;
    *)
      echo "ERROR: Unknown mutation shard '${shard}'. Expected: security | proxmox | mcp-runtime | all" >&2
      exit 2
      ;;
  esac
  local stryker_args=()
  if [[ -n "${STRYKER_CONCURRENCY:-}" ]]; then
    if [[ ! "${STRYKER_CONCURRENCY}" =~ ^[1-9][0-9]*$ ]]; then
      echo "ERROR: STRYKER_CONCURRENCY must be a positive integer." >&2
      exit 2
    fi
    stryker_args=(--concurrency "${STRYKER_CONCURRENCY}")
  fi
  echo "▶ [Stryker] Running mutation shard '${shard}' (${cfg_file})..."
  compose_run sh -c 'if ! command -v ps >/dev/null 2>&1; then mkdir -p /tmp/bin && printf "%s\n" "#!/bin/sh" "ppid=\"\"; while [ \$# -gt 0 ]; do if [ \"\$1\" = \"--ppid\" ] && [ -n \"\$2\" ]; then ppid=\"\$2\"; shift 2; continue; fi; shift; done" "[ -z \"\$ppid\" ] && exit 1; found=0" "for f in /proc/[0-9]*/stat; do [ -r \"\$f\" ] || continue; line=\$(cat \"\$f\" 2>/dev/null) || continue; rest=\${line##*) }; set -- \$rest; if [ \"\$2\" = \"\$ppid\" ]; then pid=\${f#/proc/}; echo \"\${pid%/stat}\"; found=1; fi; done" "[ \"\$found\" -eq 1 ] && exit 0 || exit 1" > /tmp/bin/ps && chmod +x /tmp/bin/ps && export PATH="/tmp/bin:$PATH"; fi && cfg="$1"; report="$2"; shift 2 && pnpm run build && pnpm exec stryker run "$cfg" "$@" && node scripts/verificar-stryker-por-archivo.mjs "$report" 80' _ "${cfg_file}" "${report_file}" "${stryker_args[@]}"
}

run_mutation() {
  local target="${1:-all}"
  if [[ "${target}" == "all" ]]; then
    run_mutation_shard security
    run_mutation_shard proxmox
    run_mutation_shard mcp-runtime
    return 0
  fi
  run_mutation_shard "${target}"
}

run_bats() {
  docker run --rm --restart=no --network none --read-only \
    --security-opt=no-new-privileges:true --cap-drop=ALL \
    --memory=512m --pids-limit=128 --tmpfs /tmp:size=64M,nosuid,nodev \
    -u "${QA_UID}:${QA_GID}" -e HOME=/tmp -e QA11X_INSIDE_DOCKER=1 \
    -v "${REPO_ROOT}:/app:ro" -w /app \
    "${BASH_QA_IMAGE}" sh -euo pipefail -c 'shellcheck -S warning scripts/*.sh && bats tests/bats'
}

E2E_TMP=""
E2E_PORT="18787"
E2E_ADMIN_TOK="FAKE_TEST_ONLY_E2E_ADMIN_TOKEN_0123456789ABCDEF"
E2E_VIEWER_TOK="FAKE_TEST_ONLY_E2E_VIEWER_TOKEN_0123456789ABCDEF"
E2E_PVE_SEC="FAKE_TEST_ONLY_E2E_PVE_SECRET"
E2E_PBS_SEC="FAKE_TEST_ONLY_E2E_PBS_SECRET"
E2E_PDM_SEC="FAKE_TEST_ONLY_E2E_PDM_SECRET"
E2E_SEM_TOK="FAKE_TEST_ONLY_E2E_SEMAPHORE_TOKEN_0123456789"
E2E_PROJ=""
E2E_PROD_PROJ=""

cleanup_e2e() {
  if [[ -n "${E2E_PROJ}" ]] && [[ -n "${E2E_TMP}" ]]; then
    (
      cd "${REPO_ROOT}"
      PROXMOX_UID="${QA_UID}" PROXMOX_GID="${QA_GID}" \
        E2E_CERTS_DIR="${E2E_TMP}/certs" \
        E2E_CONFIG_DIR="${E2E_TMP}/config" \
        E2E_ADMIN_TOKEN="${E2E_ADMIN_TOK}" \
        E2E_VIEWER_TOKEN="${E2E_VIEWER_TOK}" \
        E2E_PVE_SECRET="${E2E_PVE_SEC}" \
        E2E_PBS_SECRET="${E2E_PBS_SEC}" \
        E2E_PDM_SECRET="${E2E_PDM_SEC}" \
        E2E_SEMAPHORE_TOKEN="${E2E_SEM_TOK}" \
        E2E_HTTP_PORT="${E2E_PORT}" \
        docker compose -p "${E2E_PROJ}" -f docker-compose.yml -f docker-compose.e2e.yml down -v --remove-orphans >/dev/null 2>&1 || true
    )
  fi
  if [[ -n "${E2E_PROD_PROJ}" ]] && [[ -n "${E2E_TMP}" ]]; then
    (
      cd "${REPO_ROOT}"
      PROXMOX_CONFIG_HOST_DIR="${E2E_TMP}/prod-config" \
        docker compose -p "${E2E_PROD_PROJ}" -f docker-compose.yml --env-file "${E2E_TMP}/prod.env" down -v --remove-orphans >/dev/null 2>&1 || true
    )
  fi
  if [[ -n "${E2E_TMP}" ]]; then
    rm -rf "${E2E_TMP}"
  fi
  E2E_PROJ=""
  E2E_PROD_PROJ=""
  E2E_TMP=""
}

run_e2e_prod_compose_stage() {
  echo "▶ [E2E Layer 1] Testing UNMODIFIED production docker-compose.yml (UID 10001:10001, JWT, /tmp/exports, read_only)..."
  mkdir -p "${E2E_TMP}/prod-config/baselines"
  chmod 0777 "${E2E_TMP}/prod-config" "${E2E_TMP}/prod-config/baselines"
  local jwt_tok
  jwt_tok="$(docker run --rm --restart=no --network none \
    --security-opt=no-new-privileges:true --cap-drop=ALL \
    -u 10001:10001 -e HOME=/tmp \
    -v "${E2E_TMP}/prod-config:/config" \
    "${NODE_IMAGE}" node -e '
      const fs = require("node:fs");
      const crypto = require("node:crypto");
      const { privateKey, publicKey } = crypto.generateKeyPairSync("ec", { namedCurve: "P-256" });
      fs.writeFileSync("/config/jwt-pub.pem", publicKey.export({ type: "spki", format: "pem" }));
      fs.writeFileSync("/config/proxmox.yaml", [
        "targets:",
        "  - id: pve-prod-smoke",
        "    kind: pve",
        "    host: https://10.255.255.1",
        "    port: 8006",
        "    token_id: auditor@pve!ro",
        "    token_secret_env: PROD_PVE_SECRET",
        "    allow_writes: false",
        ""
      ].join("\n"));
      fs.writeFileSync("/config/baselines/golden.json", "{\"quorate\":true}\n");
      const sha = crypto.createHash("sha256").update("{\"quorate\":true}\n").digest("hex");
      fs.writeFileSync("/config/baselines/golden.json.sha256", `${sha}\n`);
      for (const f of ["/config/jwt-pub.pem", "/config/proxmox.yaml", "/config/baselines/golden.json", "/config/baselines/golden.json.sha256"]) {
        fs.chmodSync(f, 0o600);
      }
      const now = Math.floor(Date.now() / 1000);
      const h = Buffer.from(JSON.stringify({ alg: "ES256", typ: "JWT" })).toString("base64url");
      const p = Buffer.from(JSON.stringify({ iss: "https://idp.prod.internal", aud: "mcp-proxmox-rest", sub: "prod-auditor", mcp_role: "admin", scope: "proxmox:read proxmox:audit", iat: now - 5, exp: now + 300 })).toString("base64url");
      const sig = crypto.sign("sha256", Buffer.from(`${h}.${p}`), { key: privateKey, dsaEncoding: "ieee-p1363" }).toString("base64url");
      process.stdout.write(`${h}.${p}.${sig}`);
    ')"
  chmod 0755 "${E2E_TMP}/prod-config" "${E2E_TMP}/prod-config/baselines"

  cat > "${E2E_TMP}/prod.env" <<EOF
PROXMOX_ENV_FILE=${E2E_TMP}/prod.env
PROXMOX_CONFIG_HOST_DIR=${E2E_TMP}/prod-config
PROXMOX_TOOLSET_PROFILE=full
PROXMOX_ALLOW_WRITES=false
PROXMOX_APPROVAL_MODE=code-only
PROXMOX_OFFLINE=true
PROXMOX_HTTP_ALLOWED_HOSTS=mcp.prod.internal
PROXMOX_HTTP_ALLOWED_CIDRS=127.0.0.1/32,172.16.0.0/12
PROXMOX_JWT_PUBLIC_KEY_FILE=/config/jwt-pub.pem
PROXMOX_JWT_ALG=ES256
PROXMOX_JWT_ISSUER=https://idp.prod.internal
PROXMOX_JWT_AUDIENCE=mcp-proxmox-rest
PROXMOX_BASELINE_DIR=/config/baselines
PROXMOX_EXPORT_DIR=/tmp/exports
PROXMOX_HTTP_AUDIT_LOG_FILE=/tmp/audit.ndjson
PROD_PVE_SECRET=FAKE_PROD_E2E_PVE_TOKEN_SECRET_0123456789
EOF
  chmod 600 "${E2E_TMP}/prod.env"
  E2E_PROD_PROJ="mcp-proxmox-prod-$$"

  (
    cd "${REPO_ROOT}"
    docker rm -f mcp-proxmox-rest >/dev/null 2>&1 || true
    if ! docker compose -p "${E2E_PROD_PROJ}" -f docker-compose.yml --env-file "${E2E_TMP}/prod.env" up -d --wait; then
      docker logs mcp-proxmox-rest >&2 || true
      exit 1
    fi
  )

  local prod_inspect
  prod_inspect="$(docker inspect --format '{{.State.Health.Status}}|{{.Config.User}}|{{.HostConfig.ReadonlyRootfs}}|{{join .HostConfig.CapDrop ","}}' mcp-proxmox-rest)"
  if [[ "${prod_inspect}" != "healthy|10001:10001|true|ALL" ]]; then
    echo "ERROR: Unmodified docker-compose.yml hardening mismatch: got '${prod_inspect}'" >&2
    docker logs mcp-proxmox-rest >&2 || true
    exit 1
  fi

  # Verify container-local loopback /healthz returns 200 even when ALLOWED_HOSTS omits 127.0.0.1 (REQ-112)
  docker exec mcp-proxmox-rest node -e 'fetch("http://127.0.0.1:8787/healthz").then(r=>{if(r.status!==200)process.exit(1)}).catch(()=>process.exit(1))'

  docker run --rm --restart=no --network host \
    --add-host=mcp.prod.internal:127.0.0.1 \
    --security-opt=no-new-privileges:true --cap-drop=ALL \
    -u "${QA_UID}:${QA_GID}" -e HOME=/tmp \
    -e PROD_E2E_HOST=mcp.prod.internal -e PROD_E2E_PORT=8787 \
    -e PROD_E2E_JWT="${jwt_tok}" \
    -v "${REPO_ROOT}:/app:ro" -w /app \
    "${NODE_IMAGE}" node tests/e2e/prod-compose-probe.mjs

  # Verify NDJSON audit file was actually written inside read_only: true container /tmp
  docker exec mcp-proxmox-rest node -e 'const fs=require("node:fs"); const s=fs.readFileSync("/tmp/audit.ndjson","utf8"); if(!s.includes("/mcp")) process.exit(1);'

  (
    cd "${REPO_ROOT}"
    docker compose -p "${E2E_PROD_PROJ}" -f docker-compose.yml --env-file "${E2E_TMP}/prod.env" down -v --remove-orphans >/dev/null 2>&1 || true
  )
  E2E_PROD_PROJ=""
}

run_e2e_writes_stage() {
  echo "▶ [E2E Layer 2 Writes] Starting PROXMOX_ALLOW_WRITES=true stack for live Safe Mode apply, rollback, LXC provision & Semaphore apply..."
  local e2e_plan_secret
  e2e_plan_secret="$(od -An -tx1 -N32 /dev/urandom | tr -d ' \n')"
  (
    cd "${REPO_ROOT}"
    if ! E2E_ALLOW_WRITES=true \
      E2E_PLAN_SECRET="${e2e_plan_secret}" \
      PROXMOX_UID="${QA_UID}" PROXMOX_GID="${QA_GID}" \
      E2E_CERTS_DIR="${E2E_TMP}/certs" \
      E2E_CONFIG_DIR="${E2E_TMP}/config" \
      E2E_ADMIN_TOKEN="${E2E_ADMIN_TOK}" \
      E2E_VIEWER_TOKEN="${E2E_VIEWER_TOK}" \
      E2E_PVE_SECRET="${E2E_PVE_SEC}" \
      E2E_PBS_SECRET="${E2E_PBS_SEC}" \
      E2E_PDM_SECRET="${E2E_PDM_SEC}" \
      E2E_SEMAPHORE_TOKEN="${E2E_SEM_TOK}" \
      E2E_HTTP_PORT="${E2E_PORT}" \
      docker compose -p "${E2E_PROJ}" -f docker-compose.yml -f docker-compose.e2e.yml up -d --force-recreate --wait mcp-proxmox-rest; then
      docker logs mcp-proxmox-rest-e2e >&2 || true
      exit 1
    fi
  )

  local plan_json fw_id fwrb_id prov_id logs fw_code fwrb_code prov_code
  plan_json="$(docker run --rm --restart=no --network host \
    --security-opt=no-new-privileges:true --cap-drop=ALL \
    -u "${QA_UID}:${QA_GID}" -e HOME=/tmp \
    -e E2E_MODE=writes -e E2E_WRITE_STEP=plan \
    -e E2E_TARGET_HOST=127.0.0.1 -e E2E_TARGET_PORT="${E2E_PORT}" \
    -e E2E_ADMIN_TOKEN="${E2E_ADMIN_TOK}" \
    -v "${REPO_ROOT}:/app:ro" -w /app \
    "${NODE_IMAGE}" node tests/e2e/e2e-probe.mjs)"

  fw_id="$(printf '%s' "${plan_json}" | sed -n 's/.*"fwPlanId":"\([^"]*\)".*/\1/p')"
  fwrb_id="$(printf '%s' "${plan_json}" | sed -n 's/.*"fwRbPlanId":"\([^"]*\)".*/\1/p')"
  prov_id="$(printf '%s' "${plan_json}" | sed -n 's/.*"provPlanId":"\([^"]*\)".*/\1/p')"
  logs="$(docker logs mcp-proxmox-rest-e2e 2>&1)"
  fw_code="$(printf '%s\n' "${logs}" | grep "${fw_id}" | sed -n 's/.*approval code: \([A-Z2-7-]*\).*/\1/p' | tail -n 1)"
  fwrb_code="$(printf '%s\n' "${logs}" | grep "${fwrb_id}" | sed -n 's/.*approval code: \([A-Z2-7-]*\).*/\1/p' | tail -n 1)"
  prov_code="$(printf '%s\n' "${logs}" | grep "${prov_id}" | sed -n 's/.*approval code: \([A-Z2-7-]*\).*/\1/p' | tail -n 1)"

  if [[ -z "${fw_code}" || -z "${fwrb_code}" || -z "${prov_code}" ]]; then
    echo "ERROR: Failed to extract out-of-band stderr approval codes from container logs." >&2
    printf '%s\n' "${logs}" >&2
    exit 1
  fi

  docker run --rm --restart=no --network host \
    --security-opt=no-new-privileges:true --cap-drop=ALL \
    -u "${QA_UID}:${QA_GID}" -e HOME=/tmp \
    -e E2E_MODE=writes -e E2E_WRITE_STEP=apply \
    -e E2E_TARGET_HOST=127.0.0.1 -e E2E_TARGET_PORT="${E2E_PORT}" \
    -e E2E_ADMIN_TOKEN="${E2E_ADMIN_TOK}" \
    -e E2E_FW_PLAN_ID="${fw_id}" -e E2E_FW_CODE="${fw_code}" \
    -e E2E_FWRB_PLAN_ID="${fwrb_id}" -e E2E_FWRB_CODE="${fwrb_code}" \
    -e E2E_PROV_PLAN_ID="${prov_id}" -e E2E_PROV_CODE="${prov_code}" \
    -v "${REPO_ROOT}:/app:ro" -w /app \
    "${NODE_IMAGE}" node tests/e2e/e2e-probe.mjs
}

run_e2e() {
  local pkg_ver image_user
  E2E_TMP="$(mktemp -d /tmp/mcp-proxmox-e2e.XXXXXX)"
  E2E_PROJ="mcp-proxmox-e2e-$$"
  trap cleanup_e2e EXIT
  docker rm -f mcp-proxmox-rest-e2e mcp-proxmox-rest >/dev/null 2>&1 || true

  mkdir -p "${E2E_TMP}/certs" "${E2E_TMP}/config/baselines"
  chmod 700 "${E2E_TMP}" "${E2E_TMP}/certs" "${E2E_TMP}/config" "${E2E_TMP}/config/baselines"

  echo "▶ [E2E] Generating 0600 TLS 1.3 cert + 0600 multi-protocol inventory/RBAC/baseline (non-root UID ${QA_UID})..."
  docker run --rm --restart=no --network none \
    --security-opt=no-new-privileges:true --cap-drop=ALL \
    -u "${QA_UID}:${QA_GID}" -e HOME=/tmp \
    -v "${E2E_TMP}/certs:/certs" \
    -v "${E2E_TMP}/config:/config" \
    "${NODE_IMAGE}" sh -euo pipefail -c '
      umask 077
      openssl req -x509 -newkey rsa:2048 -keyout /certs/key.pem -out /certs/cert.pem \
        -days 1 -nodes -subj "/CN=proxmox-replay" \
        -addext "subjectAltName=DNS:proxmox-replay" >/dev/null 2>&1
      chmod 600 /certs/key.pem /certs/cert.pem
      cp /certs/cert.pem /config/ca.pem
      chmod 600 /config/ca.pem
      PIN="$(openssl x509 -in /certs/cert.pem -noout -fingerprint -sha256 | sed "s/^.*=//" | tr -d "[:space:]")"
      cat > /config/proxmox.yaml <<YAML
targets:
  - id: pve-e2e
    name: PVE E2E Replay
    kind: pve
    host: https://proxmox-replay
    port: 8006
    token_id: auditor@pve!ro
    token_secret_env: E2E_PVE_SECRET
    allow_writes: true
    tls_fingerprint_sha256: "${PIN}"
    tags:
      - e2e
  - id: pbs-e2e
    name: PBS E2E Replay
    kind: pbs
    host: https://proxmox-replay
    port: 8007
    token_id: auditor@pbs!ro
    token_secret_env: E2E_PBS_SECRET
    allow_writes: false
    tls_fingerprint_sha256: "${PIN}"
    tags:
      - e2e
  - id: pdm-e2e
    name: PDM E2E Replay
    kind: pdm
    host: https://proxmox-replay
    port: 8443
    token_id: auditor@pdm!ro
    token_secret_env: E2E_PDM_SECRET
    allow_writes: false
    tls_ca_file: /config/ca.pem
    tags:
      - e2e
YAML
      cat > /config/rbac.yaml <<YAML
tokens:
  - principal_id: e2e-admin
    token_env: E2E_ADMIN_TOKEN
    role: admin
    toolset_profile: full
  - principal_id: e2e-viewer
    token_env: E2E_VIEWER_TOKEN
    role: viewer
    toolset_profile: sre-ro
YAML
      printf "%s\n" "{\"quorate\":true}" > /config/baselines/golden.json
      sha256sum /config/baselines/golden.json | awk "{print \$1}" > /config/baselines/golden.json.sha256
      chmod 600 /config/proxmox.yaml /config/rbac.yaml /config/baselines/golden.json /config/baselines/golden.json.sha256
    '

  echo "▶ [E2E] Validating Compose manifests and building production Dockerfile..."
  (
    cd "${REPO_ROOT}"
    PROXMOX_UID="${QA_UID}" PROXMOX_GID="${QA_GID}" \
      E2E_CERTS_DIR="${E2E_TMP}/certs" \
      E2E_CONFIG_DIR="${E2E_TMP}/config" \
      E2E_ADMIN_TOKEN="${E2E_ADMIN_TOK}" \
      E2E_VIEWER_TOKEN="${E2E_VIEWER_TOK}" \
      E2E_PVE_SECRET="${E2E_PVE_SEC}" \
      E2E_PBS_SECRET="${E2E_PBS_SEC}" \
      E2E_PDM_SECRET="${E2E_PDM_SEC}" \
      E2E_SEMAPHORE_TOKEN="${E2E_SEM_TOK}" \
      E2E_HTTP_PORT="${E2E_PORT}" \
      docker compose -p "${E2E_PROJ}" -f docker-compose.yml -f docker-compose.e2e.yml config -q

    pkg_ver="$(sed -n 's/^[[:space:]]*"version":[[:space:]]*"\([^"]*\)".*/\1/p' package.json | head -n 1)"
    docker build --build-arg VERSION="${pkg_ver:-3.0.2}" \
      -t mcp-proxmox-rest:local -f Dockerfile .

    image_user="$(docker inspect --format '{{.Config.User}}' mcp-proxmox-rest:local)"
    if [[ "${image_user}" != "10001:10001" ]]; then
      echo "ERROR: Expected Dockerfile default USER 10001:10001, got '${image_user}'" >&2
      exit 1
    fi
  )

  # Layer 1: Unmodified production docker-compose.yml smoke!
  run_e2e_prod_compose_stage

  echo "▶ [E2E Layer 2 RO] Starting multi-protocol TLS 1.3 PVE+PBS+PDM+Semaphore replay stack..."
  (
    cd "${REPO_ROOT}"
    PROXMOX_UID="${QA_UID}" PROXMOX_GID="${QA_GID}" \
      E2E_CERTS_DIR="${E2E_TMP}/certs" \
      E2E_CONFIG_DIR="${E2E_TMP}/config" \
      E2E_ADMIN_TOKEN="${E2E_ADMIN_TOK}" \
      E2E_VIEWER_TOKEN="${E2E_VIEWER_TOK}" \
      E2E_PVE_SECRET="${E2E_PVE_SEC}" \
      E2E_PBS_SECRET="${E2E_PBS_SEC}" \
      E2E_PDM_SECRET="${E2E_PDM_SEC}" \
      E2E_SEMAPHORE_TOKEN="${E2E_SEM_TOK}" \
      E2E_HTTP_PORT="${E2E_PORT}" \
      docker compose -p "${E2E_PROJ}" -f docker-compose.yml -f docker-compose.e2e.yml up -d --wait
  )

  echo "▶ [E2E] Asserting container hardening via docker inspect..."
  local inspect_out expected_inspect
  inspect_out="$(docker inspect --format '{{.State.Health.Status}}|{{.Config.User}}|{{.HostConfig.ReadonlyRootfs}}|{{join .HostConfig.CapDrop ","}}' mcp-proxmox-rest-e2e)"
  expected_inspect="healthy|${QA_UID}:${QA_GID}|true|ALL"
  if [[ "${inspect_out}" != "${expected_inspect}" ]]; then
    echo "ERROR: Container hardening mismatch: got '${inspect_out}', expected '${expected_inspect}'" >&2
    docker logs mcp-proxmox-rest-e2e >&2 || true
    exit 1
  fi

  echo "▶ [E2E] Running real Streamable HTTP + MCP SDK Client probe (29/29 tools)..."
  docker run --rm --restart=no --network host \
    --security-opt=no-new-privileges:true --cap-drop=ALL \
    -u "${QA_UID}:${QA_GID}" -e HOME=/tmp \
    -e E2E_TARGET_HOST=127.0.0.1 -e E2E_TARGET_PORT="${E2E_PORT}" \
    -e E2E_ADMIN_TOKEN="${E2E_ADMIN_TOK}" -e E2E_VIEWER_TOKEN="${E2E_VIEWER_TOK}" \
    -v "${REPO_ROOT}:/app:ro" -w /app \
    "${NODE_IMAGE}" node tests/e2e/e2e-probe.mjs

  echo "▶ [E2E] Executing test/api_test.feature BDD HTTP contract scenarios against live stack..."
  docker run --rm --restart=no --network host \
    --security-opt=no-new-privileges:true --cap-drop=ALL \
    -u "${QA_UID}:${QA_GID}" -e HOME=/tmp \
    -e BDD_BASE_URL="http://127.0.0.1:${E2E_PORT}" \
    -e BDD_BEARER_TOKEN="${E2E_ADMIN_TOK}" \
    -v "${REPO_ROOT}:/app:ro" -w /app \
    "${NODE_IMAGE}" node test/run-bdd-feature.mjs test/api_test.feature

  # Layer 2 Writes: Live Safe Mode apply + rollback + LXC provision + Semaphore apply
  run_e2e_writes_stage

  echo "▶ [E2E] Negative check: container with missing inventory MUST fail closed..."
  if docker run --rm --restart=no --network none \
    --security-opt=no-new-privileges:true --cap-drop=ALL \
    -u 10001:10001 --read-only --tmpfs /tmp:rw,noexec,nosuid,size=16m \
    -e PROXMOX_INVENTORY_FILE=/config/missing.yaml \
    -e PROXMOX_HTTP_TOKEN="${E2E_ADMIN_TOK}" \
    mcp-proxmox-rest:local serve --http --host 127.0.0.1 --port 8787 --check >/dev/null 2>&1; then
    echo "ERROR: Expected missing inventory to fail closed, but it exited 0!" >&2
    exit 1
  fi
  cleanup_e2e
  echo "✅ [E2E] All real Docker Compose E2E (unmodified prod + 29/29 tools + live Safe Mode writes + BDD + negative) PASSED."
}

cmd="${1:-help}"
case "${cmd}" in
  install) docker_net_run pnpm install --frozen-lockfile --ignore-scripts ;;
  lock) docker_net_run pnpm install --ignore-scripts ;;
  build) compose_run pnpm run build ;;
  typecheck) compose_run pnpm run typecheck ;;
  format) compose_run pnpm run format:check ;;
  arch) compose_run node scripts/verificar-arquitectura.mjs ;;
  lint)
    compose_run sh -c "pnpm run typecheck && pnpm run lint"
    bash "${REPO_ROOT}/scripts/verificar-secretos.sh"
    ;;
  unit) compose_run pnpm run test:unit ;;
  bats) run_bats ;;
  dast) compose_run sh -c "pnpm run build && node test/dast-audit.mjs && node test/run-promptfoo-evals.mjs" ;;
  e2e) run_e2e ;;
  mutation) run_mutation "${2:-all}" ;;
  chaos)
    (
      cd "${REPO_ROOT}"
      QA_UID="${QA_UID}" QA_GID="${QA_GID}" docker compose -f docker-compose.chaos.yml run --rm -T qa-chaos
    )
    ;;
  pack)
    compose_run sh -c 'pnpm run build && pnpm pack --dry-run && TMP_DIR=$(mktemp -d /tmp/mcp-proxmox-prod.XXXXXX) && trap "rm -rf $TMP_DIR" EXIT && TGZ=$(pnpm pack --pack-destination "$TMP_DIR" | tail -n 1) && mkdir -p "$TMP_DIR/extract" && tar -xzf "$TGZ" -C "$TMP_DIR/extract" && node -e "const fs=require(\"node:fs\"),path=require(\"node:path\"),pkg=JSON.parse(fs.readFileSync(\"/app/package.json\",\"utf8\")),out=\"$TMP_DIR/extract/package/node_modules\";fs.mkdirSync(out,{recursive:true});for(const dep of Object.keys(pkg.dependencies||{})){const src=fs.realpathSync(path.join(\"/app/node_modules\",dep)),dst=path.join(out,dep);fs.mkdirSync(path.dirname(dst),{recursive:true});fs.symlinkSync(src,dst);}if(fs.existsSync(path.join(out,\"vitest\")))process.exit(1);fs.mkdirSync(path.join(out,\".bin\"),{recursive:true});fs.symlinkSync(\"../../dist/cli.js\",path.join(out,\".bin/mcp-proxmox-rest\"));" && "$TMP_DIR/extract/package/node_modules/.bin/mcp-proxmox-rest" --version && "$TMP_DIR/extract/package/node_modules/.bin/mcp-proxmox-rest" --help >/dev/null && printf "%s\n" "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\",\"params\":{\"protocolVersion\":\"2025-03-26\",\"capabilities\":{},\"clientInfo\":{\"name\":\"pack-probe\",\"version\":\"1.0\"}}}" | timeout 5 "$TMP_DIR/extract/package/node_modules/.bin/mcp-proxmox-rest" | grep -q "\"@sinfallas/mcp-proxmox-rest\""'
    ;;
  security)
    docker_net_run pnpm audit --prod --audit-level=high
    bash "${REPO_ROOT}/scripts/verificar-secretos.sh"
    bash "${REPO_ROOT}/scripts/auditar-infra.sh"
    ;;
  all)
    "${BASH_SOURCE[0]}" lint
    "${BASH_SOURCE[0]}" format
    "${BASH_SOURCE[0]}" arch
    "${BASH_SOURCE[0]}" unit
    "${BASH_SOURCE[0]}" bats
    "${BASH_SOURCE[0]}" dast
    "${BASH_SOURCE[0]}" chaos
    "${BASH_SOURCE[0]}" e2e
    "${BASH_SOURCE[0]}" pack
    ;;
  clean) bash "${REPO_ROOT}/scripts/limpieza.sh" ;;
  -h | --help | help)
    echo "Usage: ./scripts/qa.sh <install|lock|build|typecheck|format|arch|lint|unit|bats|dast|e2e|mutation [security|proxmox|mcp-runtime|all]|chaos|pack|security|all|clean>"
    ;;
  *)
    echo "ERROR: Unknown stage '${cmd}'. Run './scripts/qa.sh --help'." >&2
    exit 2
    ;;
esac
