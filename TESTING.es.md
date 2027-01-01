<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (C) 2026 Tecno Consultores -->

# 🛡️ Estrategia de Pruebas y Tablero (`TESTING.es.md`) — `@sinfallas/mcp-proxmox-rest`

> 🌐 **Idioma:** [🇬🇧 Read in English](TESTING.md) · **Español**

- **Nivel QA-11X:** `enterprise`
- **Stack Objetivo:** `node-backend` (TypeScript 5.9+, Node.js `>= 20.19.0`, `pnpm`, Vitest, Stryker, ESLint security/sonarjs, ShellCheck, BATS, Trivy)
- **Regla Cero:** Todas las pruebas, linters, corridas de mutación, pilas E2E Compose y escáneres estáticos se ejecutan en contenedores Docker efímeros no-root serializados (`--rm --restart=no --cap-drop=ALL`).

## Matriz de Verificación (Lanzamiento `v3.2.0` — QA-11X Enterprise)

| Capa / Invariante | Herramientas / Compuerta | Umbral Mínimo | Estado Actual |
| :--- | :--- | :--- | :--- |
| L01 Estático, Formato y SAST | Prettier (`TS`+`.mjs`+`YAML`+`JSON`), `tsc --noEmit`, ESLint (`security`, `sonarjs`, `--max-warnings 0`), Trivy offline/IaC/CVE, STIG/OWASP | `0` warnings, `0` CRITICAL/HIGH/MEDIUM | ✅ PASS (`0` ESLint, `0` Trivy HIGH/CRITICAL, `0` vulnerabilidades `pnpm audit`, `0` STIG/OWASP) |
| L02 Complejidad y Fronteras | `tsc --noEmit` (`strict: true`), ESLint `CC <= 5` y cognitiva `<= 5`, `scripts/verificar-arquitectura.mjs` (`./scripts/qa.sh arch`) + Graphify AST + `.agents/boundaries.json` | `CC <= 5`, `100%` clasificado, `0` ciclos, `0` violaciones de frontera | ✅ PASS (`60/60` módulos `src/` clasificados, `0` ciclos, `0` violaciones de frontera) |
| L03 Unitarias, Paridad y Cobertura | Vitest + `@vitest/coverage-v8` (`perFile: true`, `0` `/* v8 ignore */`, replay estricto 404 de capturas reales PVE/PBS/PDM 1.0 GA, contrato `apidoc.js` anidado de `100` endpoints, `docsDrift` 8 vectores) | `>= 95%` líneas, sentencias, ramas y funciones por archivo | ✅ PASS (`50/50` suites, `256/256` pruebas, `99.09%` líneas, `>= 95%` por archivo en los `59` archivos `src/` medidos; `src/index.ts` excluido en `vitest.config.ts`) |
| L05 Contrato SDK MCP y Transporte Real (`QA-CONTRACT-SDK-01`) | `InMemoryTransport` + `StreamableHTTPClientTransport` reales + Safe Mode v2/v3 (`PlanStore` por principal/dominio, bloqueo tras 3 fallos, código Base32 128-bit en `stderr`) + Federación PDM 1.0 GA + Guest Blueprints y Tombstones `pre_delete` (`ADR-0010`) + CA privada real + pinning DNS + proceso `dist/cli.js` + OIDC JWKS | `30/30` herramientas + `5` perfiles + Zod estricto + HTTP `401/403/413/415/429/200` + `dist/index.js` sin efectos secundarios | ✅ PASS (`tests/serverContract.test.ts`, `tests/guestProvisioning.unit.ts`, `tests/v310PdmGaFederation.unit.ts`, `tests/v320GuestBlueprints.unit.ts`, `tests/v320MutationKill.unit.ts`, `tests/httpTransport.test.ts`, `tests/v300BreakingSecurity.unit.ts`, `tests/v300DomainAndCoverage.unit.ts`, `tests/integration/v300RealWorldTransport.int.test.ts`) |
| L06 E2E Real en Docker Compose (Prod + Multi-Protocolo TLS) y BDD | `./scripts/qa.sh e2e` (Capa 1 `docker-compose.yml` sin modificar `node:24-slim` `USER 10001:10001` `/config:ro` loopback `/healthz`; Capa 2 replay TLS 1.3 PVE/PBS/PDM/Semaphore `30/30` RO + `PROXMOX_ALLOW_WRITES=true` Safe Mode apply/rollback/aprovisionamiento LXC/Semaphore + BDD fail-closed + prueba negativa) | `100%` PASS + contenedor `healthy` / `ReadonlyRootfs` / `CapDrop=ALL` | ✅ PASS (Capa 1 Compose prod + `30/30` RO + `20` aserciones BDD + mutaciones en vivo Safe Mode/rollback firewall/aprovisionamiento LXC/Semaphore + prueba negativa) |
| L07 Scripts Operativos y CLI | `./scripts/qa.sh bats` (ShellCheck + `tests/bats/scripts.bats` cubriendo todos `7` `scripts/*.sh`), `./scripts/qa.sh pack` (`.tgz` `--prod` aislado + stdio por symlink `.bin`) | `0` warnings ShellCheck, `100%` BATS y pack PASS | ✅ PASS (`8/8` BATS cubriendo `7/7` `scripts/*.sh`; smoke stdio `--prod` `3.2.0` por symlink) |
| L08 Pruebas de Mutación (3 Shards) | Stryker (`@stryker-mutator/vitest-runner`, `perTest` + `--incremental`) en `33` módulos críticos (`security`, `proxmox`, `mcp-runtime`) + `scripts/verificar-stryker-por-archivo.mjs` | `MSI >= 80%` global Y por archivo | ✅ PASS (`33/33` módulos `>= 80%` MSI: `security` `84.09%` [`12/12`], `proxmox` `>= 80%` [`10/10` incl. `pdmCollector` `80.68%`], `mcp-runtime` `87.36%` [`11/11` incl. `guestBlueprint` `89.55%` y `guestBlueprintSanitizer` `90.86%`]) |
| L09 DAST HTTP Activo y Red-Team Promptfoo Real | `./scripts/qa.sh dast` (`test/dast-audit.mjs` cubriendo `401`/OSHP/Host/Origin/XFF/`415`/`413`/`429` + `test/run-promptfoo-evals.mjs` ejecutando guardrails reales MCP), `tests/e2e/promptInjection.e2e.test.ts` | `0` hallazgos DAST, `100%` bloqueos de prompt-injection y tool-poisoning | ✅ PASS (`0` hallazgos DAST + `3` pruebas red-team Promptfoo reales / `11` aserciones + E2E `30/30` tool-poisoning) |
| L12 Caos con Proxy TCP Real y Telemetría RED | `./scripts/qa.sh chaos` (`docker-compose.chaos.yml`, `tests/chaos/faultProxy.int.test.ts`, Prometheus `GET /metrics`) | Resiliencia ante latencia/stall/RST/corte + 4xx no abre breaker + sin rollback en UPID timeout + RED | ✅ PASS (`2/2` suites de caos, `5/5` pruebas, inyección real vía proxy TCP) |
| Grafo AST, Specs y CALM | `./scripts/actualizar-grafos-graphify.sh`, `validate_calm_architecture`, `certify_11x_gate` | `100%` REQs `MUST` en `PASS`, CALM `13/12/3` válido | ✅ PASS (`REQ-001..REQ-135`, CALM `13/12/3` `v3.2.0`, Graphify `3,211` nodos / `9,100` aristas) |

## Evidencia Medida de Certificación `v3.2.0`

> Completado a partir de la ejecución limpia en Docker previa al commit de `v3.2.0` (ver `CHANGELOG.es.md`).

- **Unitarias y Cobertura (`run_ephemeral_qa(stage="unit")`):** `50/50` suites, `256/256` pruebas PASS — **`99.09%` líneas**, **`97.38%` ramas**, **`99.60%` funciones** (los `59/59` archivos `src/` medidos `>= 95%` en líneas/sentencias/ramas/funciones, `0` `/* v8 ignore */`; barrel `src/index.ts` excluido en `vitest.config.ts`).
- **Mutación en 3 Shards (`./scripts/qa.sh mutation <shard>`):** **`33/33` módulos críticos `>= 80%` MSI**:
  - `security` (`12/12` archivos): **`84.09%`** (`1,808 / 2,150` — `errors` `100%`, `pagination` `93.75%`, `ipv6Canonical` `90.77%`, `policy` `88.89%`, `oidcJwks` `86.15%`, `rbac` `85.58%`, `fileGuard` `84.82%`, `redactor` `84.76%`, `ssrfGuard` `83.73%`, `httpSecurity` `82.79%`, `externalFetch` `82.52%`, `jwtVerifier` `80.77%`).
  - `proxmox` (`10/10` archivos): todos `>= 80%` (`readonlyGuard` `92.11%`, `upidPoller` `90.12%`, `circuitBreaker` `86.36%`, `restClient` `85.82%`, `semaphore/client` `84.25%`, `provisionValidator` `83.48%`, `firewallRuleRollback` `83.12%`, `safeMode` `82.80%`, `pdmCollector` `80.68%`, `planStore` `80.00%`).
  - `mcp-runtime` (`11/11` archivos): **`87.36%`** (`2,392 / 2,738` — `outputEnvelope` `100%`, `securityState` `100%`, `blastRadius` `92.52%`, `guestBlueprintSanitizer` `90.86%`, `inventory` `90.40%`, `toolCatalog` `90.00%`, `guestBlueprint` `89.55%`, `cveMatcher` `88.21%`, `configDiff` `83.33%`, `httpTransport` `82.65%`, `cisAudit` `81.18%`).
- **Arquitectura y Graphify (`./scripts/qa.sh arch && ./scripts/actualizar-grafos-graphify.sh`):** PASS (`60/60` clasificados, `0` violaciones de frontera, `0` importaciones circulares; `3,211` nodos AST / `9,100` aristas / `148` comunidades).
- **BATS y ShellCheck (`./scripts/qa.sh bats`):** `8/8` pruebas PASS, `0` warnings ShellCheck (`7/7` `scripts/*.sh`).
- **E2E Docker Compose (`./scripts/qa.sh e2e`):** PASS (Capa 1 `docker-compose.yml` sin modificar `node:24-slim` `USER 10001:10001` `read_only` JWT ES256 `/config:ro` loopback `/healthz` `/tmp/exports` `/tmp/audit.ndjson`; Capa 2 replay TLS 1.3 multi-protocolo PVE/PBS/PDM/Semaphore `30/30` RO + `20` aserciones BDD + `PROXMOX_ALLOW_WRITES=true` en vivo con apply Safe Mode/rollback firewall POST/aprovisionamiento LXC/Semaphore leyendo códigos `stderr` reales + prueba negativa).
- **DAST, Promptfoo, Caos y Pack (`./scripts/qa.sh dast && ./scripts/qa.sh chaos && ./scripts/qa.sh pack`):** PASS (`0` hallazgos DAST, `3` pruebas red-team Promptfoo / `11` aserciones, `2/2` suites caos / `5/5` pruebas, smoke `.tgz` `--prod` `3.2.0` por symlink stdio).
- **Laboratorio Ground-Truth (`../mcp-proxmox-lab` `v1.5.0`):** PASS (`9/9` escenarios offline incluyendo `08-pdm-1-ga-federation` y `09-guest-blueprints-and-predelete`, `3/3` selftests del lab, `4/4` selftests live E2E).
- **Seguridad (`./scripts/qa.sh security`):** PASS (`pnpm audit --prod` `0` vulns, Trivy secretos offline `0` hallazgos, Trivy IaC/CVE `0` HIGH/CRITICAL).

## Comandos de Verificación (Fuente Única de Verdad — Solo Docker)

- `./scripts/qa.sh all` (`lint`, `format`, `arch`, `unit`, `bats`, `dast`, `chaos`, `e2e`, `pack`)
- `./scripts/qa.sh mutation security && ./scripts/qa.sh mutation proxmox && ./scripts/qa.sh mutation mcp-runtime`
- `./scripts/qa.sh security`
- `./scripts/actualizar-grafos-graphify.sh`
- `./scripts/publicar-mcp.sh --dry-run --registry`
- `validate_calm_architecture(architecturePath="architecture/mcp-proxmox-rest.calm.json")`
- `certify_11x_gate(project_path=".")`
