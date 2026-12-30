<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (C) 2026 Tecno Consultores -->

# 🛡️ Estrategia de Pruebas y Tablero (`TESTING.es.md`) — `@sinfallas/mcp-proxmox-rest`

> 🌐 **Idioma:** [🇬🇧 Read in English](TESTING.md) · **Español**

- **Nivel QA-11X:** `enterprise`
- **Stack Objetivo:** `node-backend` (TypeScript 5.9+, Node.js `>= 20.19.0`, `pnpm`, Vitest, Stryker, ESLint security/sonarjs, ShellCheck, BATS, Trivy)
- **Regla Cero:** Todas las pruebas, linters, corridas de mutación, pilas E2E Compose y escáneres estáticos se ejecutan en contenedores Docker efímeros no-root serializados (`--rm --restart=no --cap-drop=ALL`).

## Matriz de Verificación (Lanzamiento `v3.0.0` — QA-11X Enterprise)

| Capa / Invariante | Herramientas / Compuerta | Umbral Mínimo | Estado Actual |
| :--- | :--- | :--- | :--- |
| L01 Estático, Formato y SAST | Prettier (`TS`+`.mjs`+`YAML`+`JSON`), `tsc --noEmit`, ESLint (`security`, `sonarjs`, `--max-warnings 0`), Trivy offline/IaC/CVE, STIG/OWASP | `0` warnings, `0` CRITICAL/HIGH/MEDIUM | ✅ PASS (`0` ESLint, `0` Trivy HIGH/CRITICAL, `0` vulnerabilidades `pnpm audit`, `0` STIG/OWASP) |
| L02 Complejidad y Fronteras | `tsc --noEmit` (`strict: true`), ESLint `CC <= 5` y cognitiva `<= 5`, `scripts/verificar-arquitectura.mjs` (`./scripts/qa.sh arch`) + Graphify AST + `.agents/boundaries.json` | `CC <= 5`, `100%` clasificado, `0` ciclos, `0` violaciones de frontera | ✅ PASS (`55/55` módulos `src/` clasificados, `0` ciclos, `0` violaciones de frontera) |
| L03 Unitarias, Paridad y Cobertura | Vitest + `@vitest/coverage-v8` (`perFile: true`, `0` `/* v8 ignore */`, replay estricto 404 de capturas reales PVE/PBS/PDM, contrato `apidoc.js` anidado de `92` endpoints, `docsDrift` 8 vectores) | `>= 95%` líneas, sentencias, ramas y funciones por archivo | ✅ PASS (`47/47` suites, `240/240` pruebas, `98.98%` líneas, `>= 95%` por archivo en los `54` archivos `src/` medidos; `src/index.ts` excluido en `vitest.config.ts`) |
| L05 Contrato SDK MCP y Transporte Real (`QA-CONTRACT-SDK-01`) | `InMemoryTransport` + `StreamableHTTPClientTransport` reales + Safe Mode v2/v3 (`PlanStore` por principal/dominio, bloqueo tras 3 fallos, código Base32 128-bit en `stderr`) + CA privada real + pinning DNS + proceso `dist/cli.js` + OIDC JWKS | `29/29` herramientas + `5` perfiles + Zod estricto + HTTP `401/403/413/415/429/200` + `dist/index.js` sin efectos secundarios | ✅ PASS (`tests/serverContract.test.ts`, `tests/guestProvisioning.unit.ts`, `tests/httpTransport.test.ts`, `tests/v300BreakingSecurity.unit.ts`, `tests/v300DomainAndCoverage.unit.ts`, `tests/integration/v300RealWorldTransport.int.test.ts`) |
| L06 E2E Real en Docker Compose (Prod + Multi-Protocolo TLS) y BDD | `./scripts/qa.sh e2e` (Capa 1 `docker-compose.yml` sin modificar `node:24-slim` `USER 10001:10001` `/config:ro` loopback `/healthz`; Capa 2 replay TLS 1.3 PVE/PBS/PDM/Semaphore `29/29` RO + `PROXMOX_ALLOW_WRITES=true` Safe Mode apply/rollback/aprovisionamiento LXC/Semaphore + BDD fail-closed + prueba negativa) | `100%` PASS + contenedor `healthy` / `ReadonlyRootfs` / `CapDrop=ALL` | ✅ PASS (Capa 1 Compose prod + `29/29` RO + `20` aserciones BDD + mutaciones en vivo Safe Mode/rollback firewall/aprovisionamiento LXC/Semaphore + prueba negativa) |
| L07 Scripts Operativos y CLI | `./scripts/qa.sh bats` (ShellCheck + `tests/bats/scripts.bats` cubriendo todos `7` `scripts/*.sh`), `./scripts/qa.sh pack` (`.tgz` `--prod` aislado + stdio por symlink `.bin`) | `0` warnings ShellCheck, `100%` BATS y pack PASS | ✅ PASS (`8/8` BATS cubriendo `7/7` `scripts/*.sh`; smoke stdio `--prod` `3.0.0` por symlink) |
| L08 Pruebas de Mutación (3 Shards) | Stryker (`@stryker-mutator/vitest-runner`, `singleThread`) en `30` módulos críticos (`security`, `proxmox`, `mcp-runtime`) + `scripts/verificar-stryker-por-archivo.mjs` | `MSI >= 80%` global Y por archivo | ✅ PASS (**`84.14%`** combinado en `30/30` módulos, `6,181` mutantes evaluados: `security` `84.09%` [`12/12`], `proxmox` `84.18%` [`9/9`], `mcp-runtime` `84.16%` [`9/9`]; cada archivo `>= 80%`) |
| L09 DAST HTTP Activo y Red-Team Promptfoo Real | `./scripts/qa.sh dast` (`test/dast-audit.mjs` cubriendo `401`/OSHP/Host/Origin/XFF/`415`/`413`/`429` + `test/run-promptfoo-evals.mjs` ejecutando guardrails reales MCP), `tests/e2e/promptInjection.e2e.test.ts` | `0` hallazgos DAST, `100%` bloqueos de prompt-injection y tool-poisoning | ✅ PASS (`0` hallazgos DAST + `3` pruebas red-team Promptfoo reales / `11` aserciones + E2E `29/29` tool-poisoning) |
| L12 Caos con Proxy TCP Real y Telemetría RED | `./scripts/qa.sh chaos` (`docker-compose.chaos.yml`, `tests/chaos/faultProxy.int.test.ts`, Prometheus `GET /metrics`) | Resiliencia ante latencia/stall/RST/corte + 4xx no abre breaker + sin rollback en UPID timeout + RED | ✅ PASS (`2/2` suites de caos, `5/5` pruebas, inyección real vía proxy TCP) |
| Grafo AST, Specs y CALM | `./scripts/actualizar-grafos-graphify.sh`, `validate_calm_architecture`, `certify_11x_gate` | `100%` REQs `MUST` en `PASS`, CALM `13/12/3` válido | ✅ PASS (`REQ-001..REQ-123`, CALM `13/12/3` `v3.0.0`, Graphify `2,902` nodos / `8,122` aristas) |

## Evidencia Medida de Certificación `v3.0.0`

> Completado a partir de la ejecución limpia en Docker previa al commit de `v3.0.0` / rondas de convergencia (ver `CHANGELOG.es.md`).

- **Unitarias y Cobertura (`run_ephemeral_qa(stage="unit")`):** `47/47` suites, `240/240` pruebas PASS — **`98.98%` líneas**, **`97.24%` ramas**, **`99.53%` funciones** (los `54/54` archivos `src/` medidos `>= 95%` en líneas/sentencias/ramas/funciones, `0` `/* v8 ignore */`; barrel `src/index.ts` excluido en `vitest.config.ts`).
- **Mutación en 3 Shards (`./scripts/qa.sh mutation <shard>`):** **`84.14%` MSI combinado** en **`30/30` módulos críticos** (`5,201 / 6,181` eliminados+timeout), **`30/30` archivos `>= 80%` MSI**:
  - `security` (`12/12` archivos): **`84.09%`** (`1,808 / 2,150` — `errors` `100%`, `pagination` `93.75%`, `ipv6Canonical` `90.77%`, `policy` `88.89%`, `oidcJwks` `86.15%`, `rbac` `85.58%`, `fileGuard` `84.82%`, `redactor` `84.76%`, `ssrfGuard` `83.73%`, `httpSecurity` `82.79%`, `externalFetch` `82.52%`, `jwtVerifier` `80.77%`).
  - `proxmox` (`9/9` archivos): **`84.18%`** (`2,139 / 2,541` — `readonlyGuard` `92.11%`, `upidPoller` `90.12%`, `circuitBreaker` `86.36%`, `restClient` `85.82%`, `semaphore/client` `84.25%`, `provisionValidator` `83.48%`, `firewallRuleRollback` `83.12%`, `safeMode` `82.80%`, `planStore` `80.00%`).
  - `mcp-runtime` (`9/9` archivos): **`84.16%`** (`1,254 / 1,490` — `outputEnvelope` `100%`, `securityState` `100%`, `blastRadius` `93.14%`, `inventory` `90.40%`, `toolCatalog` `90.00%`, `configDiff` `83.45%`, `httpTransport` `82.65%`, `cveMatcher` `82.03%`, `cisAudit` `81.18%`).
- **Arquitectura y Graphify (`./scripts/qa.sh arch && ./scripts/actualizar-grafos-graphify.sh`):** PASS (`55/55` clasificados, `0` violaciones de frontera, `0` importaciones circulares; `2,902` nodos AST / `8,122` aristas).
- **BATS y ShellCheck (`./scripts/qa.sh bats`):** `8/8` pruebas PASS, `0` warnings ShellCheck (`7/7` `scripts/*.sh`).
- **E2E Docker Compose (`./scripts/qa.sh e2e`):** PASS (Capa 1 `docker-compose.yml` sin modificar `node:24-slim` `USER 10001:10001` `read_only` JWT ES256 `/config:ro` loopback `/healthz` `/tmp/exports` `/tmp/audit.ndjson`; Capa 2 replay TLS 1.3 multi-protocolo PVE/PBS/PDM/Semaphore `29/29` RO + `20` aserciones BDD + `PROXMOX_ALLOW_WRITES=true` en vivo con apply Safe Mode/rollback firewall POST/aprovisionamiento LXC/Semaphore leyendo códigos `stderr` reales + prueba negativa).
- **DAST, Promptfoo, Caos y Pack (`./scripts/qa.sh dast && ./scripts/qa.sh chaos && ./scripts/qa.sh pack`):** PASS (`0` hallazgos DAST, `3` pruebas red-team Promptfoo / `11` aserciones, `2/2` suites caos / `5/5` pruebas, smoke `.tgz` `--prod` `3.0.0` por symlink stdio).
- **Seguridad (`./scripts/qa.sh security`):** PASS (`pnpm audit --prod` `0` vulns, Trivy secretos offline `0` hallazgos, Trivy IaC/CVE `0` HIGH/CRITICAL).

## Comandos de Verificación (Fuente Única de Verdad — Solo Docker)

- `./scripts/qa.sh all` (`lint`, `format`, `arch`, `unit`, `bats`, `dast`, `chaos`, `e2e`, `pack`)
- `./scripts/qa.sh mutation security && ./scripts/qa.sh mutation proxmox && ./scripts/qa.sh mutation mcp-runtime`
- `./scripts/qa.sh security`
- `./scripts/actualizar-grafos-graphify.sh`
- `./scripts/publicar-mcp.sh --dry-run --registry`
- `validate_calm_architecture(architecturePath="architecture/mcp-proxmox-rest.calm.json")`
- `certify_11x_gate(project_path=".")`
