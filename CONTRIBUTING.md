<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (C) 2026 Tecno Consultores -->

# Contributing to `@sinfallas/mcp-proxmox-rest`

Thank you for contributing to **`@sinfallas/mcp-proxmox-rest`**. This project follows **Enterprise QA-11X** and **Rule Zero** (all installs, builds, linters, tests, mutation runs, and container checks execute strictly inside serialized non-root ephemeral Docker containers — zero host `npm`/`pnpm`/`node` execution required).

## 1. Prerequisites

- Docker Engine + Docker Compose v2 (non-root user in `docker` group)
- Git (optional: `mygit` CLI for inspection)

## 2. Spec-Driven Workflow (SDD / EARS)

1. Any non-trivial feature or behavioral change starts with an approved EARS specification under [`docs/specs/features/`](docs/specs/features/). See [`docs/specs/README.md`](docs/specs/README.md).
2. Keep architectural boundaries acyclic (see [`.agents/boundaries.json`](.agents/boundaries.json)) and respect ESLint complexity ceilings (`CC <= 5`, cognitive `<= 5`, `max-params <= 4`, `max-depth <= 3`, `--max-warnings 0`).
3. Maintain `>= 95%` per-file coverage across lines, statements, branches, and functions (`vitest.config.ts`) and `>= 80%` Stryker MSI overall and per file across `30` critical modules (`stryker.security.config.json`, `stryker.proxmox.config.json`, `stryker.mcp-runtime.config.json`).

## 3. Running Verification in Docker (`./scripts/qa.sh`)

```bash
./scripts/qa.sh install     # pnpm install --frozen-lockfile --ignore-scripts
./scripts/qa.sh format      # Prettier check (TS, .mjs, YAML, JSON)
./scripts/qa.sh lint        # tsc --noEmit + eslint --max-warnings 0 + offline Trivy secret scan
./scripts/qa.sh arch        # Architecture boundary & cycle check (scripts/verificar-arquitectura.mjs)
./scripts/qa.sh unit        # Vitest suite with >= 95% per-file coverage
./scripts/qa.sh bats        # ShellCheck + functional BATS tests for all scripts/*.sh
./scripts/qa.sh dast        # Active HTTP transport security / DAST + real Promptfoo red-team evals
./scripts/qa.sh chaos       # Real TCP fault-injection proxy + Prometheus RED telemetry
./scripts/qa.sh e2e         # Real Docker Compose + TLS 1.3 replay + MCP SDK + BDD E2E
./scripts/qa.sh pack        # Isolated --prod .tgz tarball & symlinked stdio smoke test
./scripts/qa.sh mutation <security|proxmox|mcp-runtime>  # 3-shard Stryker mutation testing (MSI >= 80% per file)
./scripts/qa.sh security    # pnpm audit --prod + offline secret scan + Trivy IaC/CVE
./scripts/actualizar-grafos-graphify.sh  # Refresh AST graph & verify 0 cycles / 0 boundary errors
```

`Makefile` is a thin wrapper delegating every `make qa-*` target to `./scripts/qa.sh`.

## 4. Refreshing Sanitized Real-Cluster Fixtures

If you have access to a lab Proxmox VE / PBS instance and want to validate or refresh real-schema captures:

```bash
# Strictly GET-only inside non-root Docker, reading credentials from a chmod 0600 file:
./scripts/capturar-fixtures-proxmox.sh --kind pve --url https://10.0.0.10:8006 --token-file /path/to/token.0600 --raw-dir /tmp/raw-pve
# Deterministically anonymize IPs, FQDNs, MACs, UUIDs, emails & serials offline (fails closed if any secret remains):
./scripts/capturar-fixtures-proxmox.sh --sanitize --raw-dir /tmp/raw-pve --out-dir tests/fixtures/captures
```

## 5. Documentation & Pull Requests

- Keep primary human documentation synchronized in both English and Spanish (`.es.md` mirrors) and update `CHANGELOG.md` / `CHANGELOG.es.md` under `## [Unreleased]`.
- `tests/docsDrift.unit.ts` automatically verifies version parity, tool counts, and environment variable documentation.
- Never commit secrets, `.env` files, or unsanitized cluster outputs.
- Releases are published strictly locally via `./scripts/publicar-mcp.sh` (see [ADR-0006](docs/adr/0006-local-docker-publishing-only.md)); CI (`.github/workflows/qa-11x-pr.yml`) is strictly read-only validation.
