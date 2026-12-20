<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (C) 2026 Tecno Consultores -->

# 🛡️ Estrategia de Pruebas y Tablero (`TESTING.es.md`) — `@sinfallas/mcp-proxmox-rest`

> 🌐 **Idioma:** [🇺🇸 English (Canónico)](TESTING.md) · **Español (Espejo)**

- **Tier QA-11X:** `enterprise`
- **Stack Objetivo:** `node-backend` (TypeScript 5.9+, Node.js `>= 20.19.0`, `pnpm`, Vitest, Stryker, ESLint security/sonarjs)
- **Rule Zero:** Todas las pruebas, linters, análisis de mutación y escáneres estáticos se ejecutan en contenedores Docker efímeros non-root serializados (`--rm --restart=no --cap-drop=ALL --network none`).

## Matriz de Verificación (Release `v1.1.0` GA Certificado)

| Capa / Invariante | Herramienta / Gate | Umbral Mínimo | Estado Actual |
| :--- | :--- | :--- | :--- |
| Análisis Estático y SAST | ESLint (`security`, `sonarjs`), `tsc --noEmit`, Trivy offline | `0` warnings, `0` CRITICAL/HIGH | ✅ PASS (`0` errores, `0` warnings, `0` Trivy) |
| Complejidad | ESLint `complexity` + `sonarjs/cognitive-complexity` | `CC <= 5`, Cognitiva `<= 5` | ✅ PASS (todos los `38` `src/*.ts`) |
| Cobertura Unitaria | Vitest + `@vitest/coverage-v8` (`perFile: true`) | `>= 95%` líneas y ramas | ✅ PASS (`63/63` en `17` suites, `99.93%` líneas, `97.94%`+ ramas, `99.77%` funciones) |
| Mutation Testing | Stryker (`@stryker-mutator/vitest-runner`) | `MSI >= 80%` | ✅ PASS (`80.63%` MSI en los `37` archivos mutados; `liveSafeMode` `83.63%`, `liveCisCollector` `82.56%`, `oidcJwks` `83.18%`) |
| Anti-Bloqueo CLI (`QA-CLI-TTY-01`) | `tests/cli.test.ts` + `tests/v110Features.test.ts` + smoke `dist/cli.js` | Ayuda + `exit(0)` en `<= 5s` | ✅ PASS (`< 50ms`, `doctor --live`, `export-compliance` vivo, `SKILL.md` completo) |
| Contrato SDK MCP (`QA-CONTRACT-SDK-01`) | `InMemoryTransport` real + `Client` + `serve --http` (PEM y OIDC JWKS) | `26/26` tools cableadas + `5` perfiles + HTTP `401/403/200` | ✅ PASS (`tests/serverContract.test.ts`, `tests/httpTransport.test.ts`, `tests/liveRuntime.test.ts`, `tests/v110Features.test.ts`) |
| Conformidad Spec y CALM | `validate_calm_architecture`, `certify_11x_gate` | `100%` `REQ` `MUST` activos `PASS` | ✅ PASS (`32/32` REQs `v1.1.0` `PASS`, CALM `7/6/3` `v1.1.0`) |
| Paridad de Mocks (`QA-MOCK-PARITY-01`) | Fixtures sanitizados PVE 8.3 + PBS 3.2 + PDM + UPID + Semaphore REST | Cero deriva de esquemas | ✅ PASS (`tests/fixtures/proxmoxFleetFixtures.ts`, `tests/v110Features.test.ts`, `tests/liveCollector.test.ts`) |

## Comandos de Verificación (Sin GNU `make` en Host — Solo Docker)

- `./scripts/qa.sh all` (`lint`, `format`, `unit`, `pack`)
- `./scripts/qa.sh mutation`
- `./scripts/qa.sh security`
- `./scripts/publicar-mcp.sh --dry-run --registry`
