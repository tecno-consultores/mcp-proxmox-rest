<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (C) 2026 Tecno Consultores -->

# 🛡️ Estrategia de Pruebas y Tablero (`TESTING.es.md`) — `@sinfallas/mcp-proxmox-rest`

> 🌐 **Idioma:** [🇬🇧 Read in English](TESTING.md) · **Español**

- **Nivel QA-11X:** `enterprise`
- **Stack Objetivo:** `node-backend` (TypeScript 5.9+, Node.js `>= 20.19.0`, `pnpm`, Vitest, Stryker, ESLint security/sonarjs, ShellCheck, BATS, Trivy)
- **Regla Cero:** Todas las pruebas, linters, corridas de mutación, pilas E2E Compose y escáneres estáticos se ejecutan en contenedores Docker efímeros no-root serializados (`--rm --restart=no --cap-drop=ALL`).

## Matriz de Verificación (Lanzamiento `v2.3.2` — QA-11X Enterprise)

| Capa / Invariante | Herramientas / Compuerta | Umbral Mínimo | Estado Actual |
| :--- | :--- | :--- | :--- |
| L01 Estático, Formato y SAST | Prettier (`TS`+`.mjs`+`YAML`+`JSON`), `tsc --noEmit`, ESLint (`security`, `sonarjs`, `--max-warnings 0`), Trivy offline/IaC/CVE, STIG/OWASP | `0` warnings, `0` CRITICAL/HIGH/MEDIUM | ✅ PASS (`0` ESLint, `0` Trivy HIGH/CRITICAL, `0` STIG/OWASP) |
| L02 Complejidad y Fronteras | `tsc --noEmit` (`strict: true`), ESLint `CC <= 5` y cognitiva `<= 5`, Graphify AST + `.agents/boundaries.json` | `CC <= 5`, `0` ciclos, `0` violaciones de frontera | ✅ PASS (verificado por `./scripts/actualizar-grafos-graphify.sh`) |
| L03 Unitarias, Paridad y Cobertura | Vitest + `@vitest/coverage-v8` (`perFile: true`, replay estricto 404 de 43 capturas reales, contrato `apidoc.js`, `docsDrift`) | `>= 95%` líneas, sentencias, ramas y funciones por archivo | ✅ PASS (`39/39` suites, `194/194` pruebas, `99.70%` líneas, `>= 95%` por archivo) |
| L05 Contrato SDK MCP (`QA-CONTRACT-SDK-01`) | `InMemoryTransport` + `StreamableHTTPClientTransport` reales + Safe Mode v2 (`PlanStore`, `elicitInput`, código `stderr`) + OIDC JWKS | `29/29` herramientas + `5` perfiles + Zod estricto + HTTP `401/403/413/415/429/200` | ✅ PASS (`tests/serverContract.test.ts`, `tests/guestProvisioning.unit.ts`, `tests/httpTransport.test.ts`, `tests/waveBSecurityAndSafeMode.test.ts`, `tests/integration/realHttpsTlsAndOidc.int.test.ts`, `tests/integration/v232RealProcessAndTls.int.test.ts`) |
| L06 E2E Real en Docker Compose y BDD | `./scripts/qa.sh e2e` (`docker compose config`, `Dockerfile` `USER 10001:10001`, contenedor replay TLS 1.3 real, `docker inspect`, `e2e-probe.mjs`, `test/run-bdd-feature.mjs test/api_test.feature`, prueba negativa sin inventario) | `100%` PASS + contenedor `healthy` / `ReadonlyRootfs` / `CapDrop=ALL` | ✅ PASS (16 aserciones BDD en vivo + SDK MCP E2E + prueba negativa) |
| L07 Scripts Operativos y CLI | `./scripts/qa.sh bats` (ShellCheck + `tests/bats/scripts.bats`), `./scripts/qa.sh pack` (`.tgz` `--prod` aislado + stdio por symlink `.bin`) | `0` warnings ShellCheck, `100%` BATS y pack PASS | ✅ PASS (`8/8` BATS cubriendo `7/7` `scripts/*.sh`; smoke stdio `--prod` por symlink) |
| L08 Pruebas de Mutación | Stryker (`@stryker-mutator/vitest-runner`, `singleThread`, `actions/cache` en CI) en 14 módulos críticos de seguridad/SSRF/Safe Mode v2/circuit breaker/envoltura | `MSI >= 80%` | ✅ PASS (`88.75%` MSI >= `80%`, `1,342` mutantes evaluados) |
| L09 DAST HTTP Activo e Inyección de Prompt | `./scripts/qa.sh dast` (`test/dast-audit.mjs`), `tests/e2e/promptInjection.e2e.test.ts`, `ai-evals/promptfooconfig.yaml` + `test/promptfoo-mcp-provider.mjs` | `0` hallazgos DAST, `100%` bloqueos de prompt-injection y tool-poisoning | ✅ PASS (`403` Host forjado, `415`, `413`, `29/29` tool-poisoning + E2E real de prompt-injection) |
| L12 Caos con Proxy TCP Real y Telemetría RED | `./scripts/qa.sh chaos` (`docker-compose.chaos.yml`, `tests/chaos/faultProxy.int.test.ts`, Prometheus `GET /metrics`) | Resiliencia ante latencia/stall/RST/corte + 4xx no abre breaker + sin rollback en UPID timeout + RED | ✅ PASS (`2/2` suites de caos, inyección real vía proxy TCP) |
| Grafo AST, Specs y CALM | `./scripts/actualizar-grafos-graphify.sh`, `validate_calm_architecture`, `certify_11x_gate` | `100%` REQs `MUST` en `PASS`, CALM `12/11/3` válido | ✅ PASS (`REQ-001..REQ-105`, CALM `12/11/3` `v2.3.2`) |

## Evidencia Medida de Certificación `v2.3.2`

> Completado a partir de la ejecución limpia en Docker previa al commit de `v2.3.2` (ver `CHANGELOG.es.md`).

- **Unitarias y Cobertura (`./scripts/qa.sh unit`):** `39/39` suites, `194/194` pruebas PASS — `99.70%` líneas (todos los archivos `>= 95%` en líneas/sentencias/ramas/funciones; `firewallRuleRollback.ts`, `provisionValidator.ts`, `planStore.ts`, `diagnostics.ts`, `liveRoHandlers.ts` `100%`, `liveSafeMode.ts` `99.82%`, `guestProvisioner.ts` `99.68%`).
- **Mutación (`./scripts/qa.sh mutation`):** **`88.75%` MSI** (`>= 80%` PASS en 14 módulos críticos de seguridad/Safe Mode v2/SSRF/circuit breaker/envoltura, `1,342` mutantes evaluados).
- **BATS (`./scripts/qa.sh bats`):** `8/8` pruebas PASS, `0` warnings ShellCheck (`7/7` `scripts/*.sh`).
- **E2E Docker Compose (`./scripts/qa.sh e2e`):** PASS (config Compose, `Dockerfile` `USER 10001:10001`, replay TLS 1.3, `docker inspect`, sonda SDK MCP `29` herramientas, `16` aserciones BDD en vivo, prueba negativa sin inventario).
- **Caos (`./scripts/qa.sh chaos`):** PASS (`2/2` suites, proxy TCP de inyección de fallos + Prometheus RED).
- **DAST y Pack (`./scripts/qa.sh dast && ./scripts/qa.sh pack`):** PASS.
- **Laboratorio Ground-Truth (`../mcp-proxmox-lab`):** PASS (`7/7` escenarios incluyendo `07-curated-guest-provisioning`).
- **Seguridad (`./scripts/qa.sh security`):** PASS (`pnpm audit --prod` 0 high/critical, Trivy secretos offline 0 hallazgos, Trivy IaC/CVE 0 HIGH/CRITICAL).

## Comandos de Verificación (Fuente Única de Verdad — Solo Docker)

- `./scripts/qa.sh all` (`lint`, `format`, `unit`, `bats`, `dast`, `chaos`, `e2e`, `pack`)
- `./scripts/qa.sh mutation`
- `./scripts/qa.sh security`
- `./scripts/actualizar-grafos-graphify.sh`
- `./scripts/publicar-mcp.sh --dry-run --registry`
- `validate_calm_architecture(architecturePath="architecture/mcp-proxmox-rest.calm.json")`
- `certify_11x_gate(project_path=".")`
