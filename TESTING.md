<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (C) 2026 Tecno Consultores -->

# 🛡️ Testing Strategy & Scoreboard (`TESTING.md`) — `@sinfallas/mcp-proxmox-rest`

> 🌐 **Language:** **English (Canonical)** · [🇪🇸 Leer en Español](TESTING.es.md)

- **QA-11X Tier:** `enterprise`
- **Target Stack:** `node-backend` (TypeScript 5.9+, Node.js `>= 20.19.0`, `pnpm`, Vitest, Stryker, ESLint security/sonarjs, ShellCheck, BATS, Trivy)
- **Rule Zero:** All tests, linters, mutation runs, container E2E stacks, and static scanners execute inside serialized non-root ephemeral Docker containers (`--rm --restart=no --cap-drop=ALL`).

## Verification Matrix (Release `v3.0.0` — QA-11X Enterprise)

| Layer / Invariant | Tooling / Gate | Minimum Threshold | Current Status |
| :--- | :--- | :--- | :--- |
| L01 Static, Format & SAST | Prettier (`TS`+`.mjs`+`YAML`+`JSON`), `tsc --noEmit`, ESLint (`security`, `sonarjs`, `--max-warnings 0`), Trivy offline/IaC/CVE, STIG/OWASP | `0` warnings, `0` CRITICAL/HIGH/MEDIUM | ✅ PASS (`0` ESLint, `0` Trivy HIGH/CRITICAL, `0` pnpm audit vulns, `0` STIG/OWASP) |
| L02 Complexity & Boundaries | `tsc --noEmit` (`strict: true`), ESLint `CC <= 5` & cognitive `<= 5`, `scripts/verificar-arquitectura.mjs` (`./scripts/qa.sh arch`) + Graphify AST + `.agents/boundaries.json` | `CC <= 5`, `100%` classified, `0` cycles, `0` boundary errors | ✅ PASS (`55/55` `src/` modules classified, `0` cycles, `0` boundary violations) |
| L03 Unit, Parity & Branch Coverage | Vitest + `@vitest/coverage-v8` (`perFile: true`, `0` `/* v8 ignore */`, strict 404 replay of real-schema PVE/PBS/PDM captures, `92`-endpoint nested `apidoc.js` contract, 8-vector `docsDrift`) | `>= 95%` lines, stmts, branches & funcs per file | ✅ PASS (`47/47` suites, `240/240` tests, `98.98%` lines, `>= 95%` per file across all `54` measured `src/` files; `src/index.ts` barrel excluded by `vitest.config.ts`) |
| L05 MCP SDK & Real Transport Contract (`QA-CONTRACT-SDK-01`) | Real `InMemoryTransport` + `StreamableHTTPClientTransport` + Safe Mode v2/v3 (`PlanStore` principal/domain binding, 3-attempt lockout, `stderr` 128-bit Base32 code) + real private CA + DNS pinning + spawned `dist/cli.js` + OIDC JWKS | `29/29` wired tools + `5` profiles + strict Zod + HTTP `401/403/413/415/429/200` + side-effect-free `dist/index.js` | ✅ PASS (`tests/serverContract.test.ts`, `tests/guestProvisioning.unit.ts`, `tests/httpTransport.test.ts`, `tests/v300BreakingSecurity.unit.ts`, `tests/v300DomainAndCoverage.unit.ts`, `tests/integration/v300RealWorldTransport.int.test.ts`) |
| L06 Real Docker Compose E2E (Prod + Multi-Protocol TLS) & BDD | `./scripts/qa.sh e2e` (Layer 1 unmodified `docker-compose.yml` `node:24-slim` `USER 10001:10001` `/config:ro` loopback `/healthz`; Layer 2 multi-protocol TLS 1.3 PVE/PBS/PDM/Semaphore `29/29` RO + live `PROXMOX_ALLOW_WRITES=true` Safe Mode apply/rollback/LXC provision/Semaphore + fail-closed BDD + negative check) | `100%` pass + container `healthy` / `ReadonlyRootfs` / `CapDrop=ALL` | ✅ PASS (Layer 1 prod Compose + `29/29` RO + `20` live BDD assertions + live Safe Mode/firewall rollback/LXC provision/Semaphore writes + negative check) |
| L07 Operational Scripts & CLI | `./scripts/qa.sh bats` (ShellCheck + `tests/bats/scripts.bats` covering all `7` `scripts/*.sh`), `./scripts/qa.sh pack` (isolated `--prod` `.tgz` + symlinked `.bin` stdio) | `0` ShellCheck warnings, `100%` BATS & pack pass | ✅ PASS (`8/8` BATS covering `7/7` `scripts/*.sh`; isolated `--prod` `3.0.0` symlink stdio smoke) |
| L08 3-Shard Mutation Testing | Stryker (`@stryker-mutator/vitest-runner`, `singleThread`) across `30` critical modules (`security`, `proxmox`, `mcp-runtime`) + `scripts/verificar-stryker-por-archivo.mjs` | `MSI >= 80%` overall AND per file | ✅ PASS (**`84.14%`** combined across `30/30` modules, `6,181` scored mutants: `security` `84.09%` [`12/12`], `proxmox` `84.18%` [`9/9`], `mcp-runtime` `84.16%` [`9/9`]; every single file `>= 80%`) |
| L09 Active HTTP DAST & Real Promptfoo Red-Team | `./scripts/qa.sh dast` (`test/dast-audit.mjs` covering `401`/OSHP/Host/Origin/XFF/`415`/`413`/`429` + `test/run-promptfoo-evals.mjs` invoking real MCP guardrails), `tests/e2e/promptInjection.e2e.test.ts` | `0` DAST findings, `100%` prompt-injection & tool-poisoning blocks | ✅ PASS (`0` DAST findings + `3` real Promptfoo red-team scenarios / `11` assertions + `29/29` tool-poisoning E2E) |
| L12 Real TCP Proxy Chaos & RED Telemetry | `./scripts/qa.sh chaos` (`docker-compose.chaos.yml`, `tests/chaos/faultProxy.int.test.ts`, Prometheus `GET /metrics`) | Latency/stall/RST/mid-body drop resilience + 4xx non-trip + UPID timeout no-rollback + RED metrics | ✅ PASS (`2/2` chaos suites, `5/5` tests, real TCP proxy fault injection) |
| AST Graph, Spec & CALM | `./scripts/actualizar-grafos-graphify.sh`, `validate_calm_architecture`, `certify_11x_gate` | `100%` active `MUST` REQs `PASS`, CALM `13/12/3` valid | ✅ PASS (`REQ-001..REQ-123`, CALM `13/12/3` `v3.0.0`, Graphify `2,902` nodes / `8,122` edges) |

## Measured `v3.0.0` Certification Snapshot

> Populated from the fresh Docker execution prior to committing `v3.0.0` / convergence rounds (see `CHANGELOG.md`).

- **Unit & Coverage (`run_ephemeral_qa(stage="unit")`):** `47/47` suites, `240/240` tests PASS — **`98.98%` lines**, **`97.24%` branches**, **`99.53%` functions** (every single one of `54/54` measured `src/` files `>= 95%` lines/stmts/branches/funcs, `0` `/* v8 ignore */`; `src/index.ts` re-export barrel excluded by `vitest.config.ts`).
- **3-Shard Mutation Testing (`./scripts/qa.sh mutation <shard>`):** **`84.14%` combined MSI** across **`30/30` critical modules** (`5,201 / 6,181` killed+timeout), **`30/30` files `>= 80%` MSI**:
  - `security` (`12/12` files): **`84.09%`** (`1,808 / 2,150` — `errors` `100%`, `pagination` `93.75%`, `ipv6Canonical` `90.77%`, `policy` `88.89%`, `oidcJwks` `86.15%`, `rbac` `85.58%`, `fileGuard` `84.82%`, `redactor` `84.76%`, `ssrfGuard` `83.73%`, `httpSecurity` `82.79%`, `externalFetch` `82.52%`, `jwtVerifier` `80.77%`).
  - `proxmox` (`9/9` files): **`84.18%`** (`2,139 / 2,541` — `readonlyGuard` `92.11%`, `upidPoller` `90.12%`, `circuitBreaker` `86.36%`, `restClient` `85.82%`, `semaphore/client` `84.25%`, `provisionValidator` `83.48%`, `firewallRuleRollback` `83.12%`, `safeMode` `82.80%`, `planStore` `80.00%`).
  - `mcp-runtime` (`9/9` files): **`84.16%`** (`1,254 / 1,490` — `outputEnvelope` `100%`, `securityState` `100%`, `blastRadius` `93.14%`, `inventory` `90.40%`, `toolCatalog` `90.00%`, `configDiff` `83.45%`, `httpTransport` `82.65%`, `cveMatcher` `82.03%`, `cisAudit` `81.18%`).
- **Architecture & Graphify (`./scripts/qa.sh arch && ./scripts/actualizar-grafos-graphify.sh`):** PASS (`55/55` classified, `0` boundary violations, `0` circular imports; `2,902` AST nodes / `8,122` edges).
- **BATS & ShellCheck (`./scripts/qa.sh bats`):** `8/8` tests PASS, `0` ShellCheck warnings (`7/7` `scripts/*.sh`).
- **Docker Compose E2E (`./scripts/qa.sh e2e`):** PASS (Layer 1 unmodified `docker-compose.yml` `node:24-slim` `USER 10001:10001` `read_only` ES256 JWT `/config:ro` loopback `/healthz` `/tmp/exports` `/tmp/audit.ndjson`; Layer 2 multi-protocol TLS 1.3 PVE/PBS/PDM/Semaphore `29/29` RO + `20` live BDD assertions + live `PROXMOX_ALLOW_WRITES=true` Safe Mode apply/firewall POST rollback/LXC provision/Semaphore apply consuming real `stderr` codes + negative check).
- **DAST, Promptfoo, Chaos & Pack (`./scripts/qa.sh dast && ./scripts/qa.sh chaos && ./scripts/qa.sh pack`):** PASS (`0` DAST findings, `3` Promptfoo red-team tests / `11` assertions, `2/2` chaos suites / `5/5` tests, isolated `--prod` `3.0.0` `.tgz` symlink stdio smoke).
- **Security (`./scripts/qa.sh security`):** PASS (`pnpm audit --prod` `0` vulns, offline Trivy secret scan `0` findings, Trivy IaC/CVE `0` HIGH/CRITICAL).

## Verification Commands (Single Source of Truth — Docker Only)

- `./scripts/qa.sh all` (`lint`, `format`, `arch`, `unit`, `bats`, `dast`, `chaos`, `e2e`, `pack`)
- `./scripts/qa.sh mutation security && ./scripts/qa.sh mutation proxmox && ./scripts/qa.sh mutation mcp-runtime`
- `./scripts/qa.sh security`
- `./scripts/actualizar-grafos-graphify.sh`
- `./scripts/publicar-mcp.sh --dry-run --registry`
- `validate_calm_architecture(architecturePath="architecture/mcp-proxmox-rest.calm.json")`
- `certify_11x_gate(project_path=".")`
