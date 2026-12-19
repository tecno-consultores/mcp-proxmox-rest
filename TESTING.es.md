<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (C) 2026 Tecno Consultores -->

# 🛡️ Estrategia de Pruebas y Tablero (`TESTING.es.md`) — `@sinfallas/mcp-proxmox-rest`

> 🌐 **Idioma:** [🇺🇸 English (Canónico)](TESTING.md) · **Español (Espejo)**

- **Tier QA-11X:** `enterprise`
- **Stack Objetivo:** `node-backend` (TypeScript 5.9+, Node.js `>= 20.19.0`, `pnpm`, Vitest, Stryker, ESLint security/sonarjs)
- **Rule Zero:** Todas las pruebas, linters, análisis de mutación y escáneres estáticos se ejecutan en contenedores Docker efímeros non-root serializados (`--rm --restart=no --cap-drop=ALL --network none`).

## Matriz de Verificación (Oleada 2A Certificada — `v0.2.0`)

| Capa / Invariante | Herramienta / Gate | Umbral Mínimo | Estado Actual |
| :--- | :--- | :--- | :--- |
| Análisis Estático y SAST | ESLint (`security`, `sonarjs`), `tsc --noEmit`, Trivy offline | `0` warnings, `0` CRITICAL/HIGH | ✅ PASS (`0` errores, `0` warnings, `0` Trivy) |
| Complejidad | ESLint `complexity` + `sonarjs/cognitive-complexity` | `CC <= 5`, Cognitiva `<= 5` | ✅ PASS (todos los `src/*.ts`) |
| Cobertura Unitaria | Vitest + `@vitest/coverage-v8` (`perFile: true`) | `>= 95%` líneas y ramas | ✅ PASS (`35/35`, `99.88%` líneas, `98.06%` ramas) |
| Mutation Testing | Stryker (`@stryker-mutator/vitest-runner`) | `MSI >= 80%` | ✅ PASS (Oleada 1 `93.56%`; corrida completa en Oleada 3) |
| Anti-Bloqueo CLI (`QA-CLI-TTY-01`) | `tests/cli.test.ts` + smoke `dist/cli.js` | Ayuda + `exit(0)` en `<= 5s` | ✅ PASS (`< 50ms`) |
| Contrato SDK MCP (`QA-CONTRACT-SDK-01`) | `InMemoryTransport` real + `Client` + HTTP en vivo | `100%` de `26` tools + `5` perfiles + HTTP `401/403/200` | ✅ PASS (`tests/serverContract.test.ts`, `tests/httpTransport.test.ts`) |
| Conformidad Spec y CALM | `validate_calm_architecture`, `certify_11x_gate` | `100%` `REQ` `MUST` activos `PASS` | ✅ PASS (`10/10` REQs Oleada 1+2A `PASS`, CALM `7/6/3`) |
| Paridad de Mocks (`QA-MOCK-PARITY-01`) | Fixtures sanitizados de PVE 8/9 + PBS 3/4 + Semaphore | Cero deriva de esquemas | 📋 Oleada 2B |

## Comandos de Verificación (Sin GNU `make` en Host — Solo Docker)

- `./scripts/qa.sh all` (`lint`, `format`, `unit`, `pack`)
- `./scripts/qa.sh mutation`
- `./scripts/qa.sh security`
