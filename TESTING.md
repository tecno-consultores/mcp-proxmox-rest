<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (C) 2026 Tecno Consultores -->

# 🛡️ Testing Strategy & Scoreboard (`TESTING.md`) — `@sinfallas/mcp-proxmox-rest`

> 🌐 **Language:** **English (Canonical)** · [🇪🇸 Leer en Español](TESTING.es.md)

- **QA-11X Tier:** `enterprise`
- **Target Stack:** `node-backend` (TypeScript 5.9+, Node.js `>= 20.19.0`, `pnpm`, Vitest, Stryker, ESLint security/sonarjs, ShellCheck, BATS, Trivy)
- **Rule Zero:** All tests, linters, mutation runs, container E2E stacks, and static scanners execute inside serialized non-root ephemeral Docker containers (`--rm --restart=no --cap-drop=ALL`).

## Verification Matrix (Release `v2.3.2` — QA-11X Enterprise)

| Layer / Invariant | Tooling / Gate | Minimum Threshold | Current Status |
| :--- | :--- | :--- | :--- |
| L01 Static, Format & SAST | Prettier (`TS`+`.mjs`+`YAML`+`JSON`), `tsc --noEmit`, ESLint (`security`, `sonarjs`, `--max-warnings 0`), Trivy offline/IaC/CVE, STIG/OWASP | `0` warnings, `0` CRITICAL/HIGH/MEDIUM | ✅ PASS (`0` ESLint, `0` Trivy HIGH/CRITICAL, `0` STIG/OWASP) |
| L02 Complexity & Boundaries | `tsc --noEmit` (`strict: true`), ESLint `CC <= 5` & cognitive `<= 5`, Graphify AST + `.agents/boundaries.json` | `CC <= 5`, `0` cycles, `0` boundary errors | ✅ PASS (verified by `./scripts/actualizar-grafos-graphify.sh`) |
| L03 Unit, Parity & Branch Coverage | Vitest + `@vitest/coverage-v8` (`perFile: true`, strict 404 replay of 43 real-schema captures, `apidoc.js` contract, `docsDrift`) | `>= 95%` lines, stmts, branches & funcs per file | ✅ PASS (`39/39` suites, `194/194` tests, `99.70%` lines, `>= 95%` per file) |
| L05 MCP SDK Contract (`QA-CONTRACT-SDK-01`) | Real `InMemoryTransport` + `StreamableHTTPClientTransport` + Safe Mode v2 (`PlanStore`, `elicitInput`, `stderr` code) + OIDC JWKS | `29/29` wired tools + `5` profiles + strict Zod + HTTP `401/403/413/415/429/200` | ✅ PASS (`tests/serverContract.test.ts`, `tests/guestProvisioning.unit.ts`, `tests/httpTransport.test.ts`, `tests/waveBSecurityAndSafeMode.test.ts`, `tests/integration/realHttpsTlsAndOidc.int.test.ts`, `tests/integration/v232RealProcessAndTls.int.test.ts`) |
| L06 Real Docker Compose E2E & BDD | `./scripts/qa.sh e2e` (`docker compose config`, `Dockerfile` `USER 10001:10001`, live TLS 1.3 replay container, `docker inspect` hardening, `e2e-probe.mjs`, `test/run-bdd-feature.mjs test/api_test.feature`, missing-inventory negative check) | `100%` pass + container `healthy` / `ReadonlyRootfs` / `CapDrop=ALL` | ✅ PASS (16 live BDD assertions + MCP SDK E2E + negative check) |
| L07 Operational Scripts & CLI | `./scripts/qa.sh bats` (ShellCheck + `tests/bats/scripts.bats`), `./scripts/qa.sh pack` (isolated `--prod` `.tgz` + symlinked `.bin` stdio) | `0` ShellCheck warnings, `100%` BATS & pack pass | ✅ PASS (`8/8` BATS covering `7/7` `scripts/*.sh`; isolated `--prod` symlink stdio smoke) |
| L08 Mutation Testing | Stryker (`@stryker-mutator/vitest-runner`, `singleThread`, CI `actions/cache`) across 14 critical security/SSRF/Safe Mode v2/circuit-breaker/envelope files | `MSI >= 80%` | ✅ PASS (`88.75%` MSI >= `80%`, `1,342` scored mutants) |
| L09 Active HTTP DAST & Prompt Injection | `./scripts/qa.sh dast` (`test/dast-audit.mjs`), `tests/e2e/promptInjection.e2e.test.ts`, `ai-evals/promptfooconfig.yaml` + `test/promptfoo-mcp-provider.mjs` | `0` DAST findings, `100%` prompt-injection & tool-poisoning blocks | ✅ PASS (`403` forged Host, `415`, `413`, `29/29` tool-poisoning + real MCP prompt-injection E2E) |
| L12 Real TCP Proxy Chaos & RED Telemetry | `./scripts/qa.sh chaos` (`docker-compose.chaos.yml`, `tests/chaos/faultProxy.int.test.ts`, Prometheus `GET /metrics`) | Latency/stall/RST/mid-body drop resilience + 4xx non-trip + UPID timeout no-rollback + RED metrics | ✅ PASS (`2/2` chaos suites, real TCP proxy fault injection) |
| AST Graph, Spec & CALM | `./scripts/actualizar-grafos-graphify.sh`, `validate_calm_architecture`, `certify_11x_gate` | `100%` active `MUST` REQs `PASS`, CALM `12/11/3` valid | ✅ PASS (`REQ-001..REQ-105`, CALM `12/11/3` `v2.3.2`) |

## Measured `v2.3.2` Certification Snapshot

> Populated from the fresh Docker execution prior to committing `v2.3.2` (see `CHANGELOG.md`).

- **Unit & Coverage (`./scripts/qa.sh unit`):** `39/39` suites, `194/194` tests PASS — `99.70%` lines (every file `>= 95%` lines/stmts/branches/funcs; `firewallRuleRollback.ts`, `provisionValidator.ts`, `planStore.ts`, `diagnostics.ts`, `liveRoHandlers.ts` `100%`, `liveSafeMode.ts` `99.82%`, `guestProvisioner.ts` `99.68%`).
- **Mutation Testing (`./scripts/qa.sh mutation`):** **`88.75%` MSI** (`>= 80%` threshold PASS across 14 critical security/Safe Mode v2/SSRF/circuit-breaker/envelope files, `1,342` scored mutants).
- **BATS (`./scripts/qa.sh bats`):** `8/8` tests PASS, `0` ShellCheck warnings (`7/7` `scripts/*.sh`).
- **Docker Compose E2E (`./scripts/qa.sh e2e`):** PASS (Compose config, `Dockerfile` `USER 10001:10001`, TLS 1.3 replay, `docker inspect`, MCP SDK probe `29` tools, `16` live BDD assertions, negative missing-inventory check).
- **Chaos (`./scripts/qa.sh chaos`):** PASS (`2/2` suites, real TCP fault-injection proxy + Prometheus RED).
- **DAST & Pack (`./scripts/qa.sh dast && ./scripts/qa.sh pack`):** PASS.
- **Ground-Truth Lab (`../mcp-proxmox-lab`):** PASS (`7/7` scenarios including `07-curated-guest-provisioning`).
- **Security (`./scripts/qa.sh security`):** PASS (`pnpm audit --prod` 0 high/critical, offline Trivy secret scan 0 findings, Trivy IaC/CVE 0 HIGH/CRITICAL).

## Verification Commands (Single Source of Truth — Docker Only)

- `./scripts/qa.sh all` (`lint`, `format`, `unit`, `bats`, `dast`, `chaos`, `e2e`, `pack`)
- `./scripts/qa.sh mutation`
- `./scripts/qa.sh security`
- `./scripts/actualizar-grafos-graphify.sh`
- `./scripts/publicar-mcp.sh --dry-run --registry`
- `validate_calm_architecture(architecturePath="architecture/mcp-proxmox-rest.calm.json")`
- `certify_11x_gate(project_path=".")`
