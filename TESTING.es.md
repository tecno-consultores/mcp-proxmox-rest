<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (C) 2026 Tecno Consultores -->

# 🛡️ Estrategia de Pruebas y Tablero (`TESTING.es.md`) — `@sinfallas/mcp-proxmox-rest`

> 🌐 **Idioma:** [🇺🇸 English (Canónico)](TESTING.md) · **Español (Espejo)**

- **Tier QA-11X:** `enterprise`
- **Stack Objetivo:** `node-backend` (TypeScript 5.9+, Node.js `>= 20.19.0`, `pnpm`, Vitest, Stryker, ESLint security/sonarjs)
- **Rule Zero:** Todas las pruebas, linters, análisis de mutación y escáneres estáticos se ejecutan en contenedores Docker efímeros non-root serializados (`--rm --restart=no --cap-drop=ALL --network none`).

## Matriz de Verificación (Release `v1.2.0` GA Certificado)

| Capa / Invariante | Herramienta / Gate | Umbral Mínimo | Estado Actual |
| :--- | :--- | :--- | :--- |
| L01 Estático y SAST | ESLint (`security`, `sonarjs`), `tsc --noEmit`, Trivy offline, STIG/OWASP | `0` warnings, `0` CRITICAL/HIGH/MEDIUM | ✅ PASS (`0` ESLint, `0` Trivy, `0` STIG/OWASP incl. `SEC-08` OSHP) |
| L02 Complejidad y Tipos | `tsc --noEmit` (`strict: true`), ESLint `CC <= 5` y cognitiva `<= 5` | `CC <= 5`, Cognitiva `<= 5` | ✅ PASS (todos los `40` `src/*.ts`) |
| L03 Cobertura Unitaria | Vitest + `@vitest/coverage-v8` (`perFile: true`, `*.test.ts` + `*.unit.ts`) | `>= 95%` líneas y ramas | ✅ PASS (`84/84` en `21` suites, `99.89%` líneas, `97.87%` ramas, `99.65%` funciones) |
| L05 Contrato SDK MCP (`QA-CONTRACT-SDK-01`) | `InMemoryTransport` real + `Client` + `serve --http` (PEM y OIDC JWKS) | `28/28` tools cableadas + `5` perfiles + HTTP `401/403/200` | ✅ PASS (`tests/serverContract.test.ts`, `tests/httpTransport.test.ts`, `tests/liveRuntime.test.ts`, `tests/docsGrounding.unit.ts`) |
| L08 Mutation Testing | Stryker (`@stryker-mutator/vitest-runner`) | `MSI >= 80%` | ✅ PASS (`81.14%` MSI en `39` archivos mutados; `docsGrounding` `83.63%`, `httpTransport` `81.48%`, `externalFetch` `79.62%`/`80.49%` cov) |
| L12 Caos y Telemetría RED | `docker-compose.chaos.yml` (`make qa-chaos`), Prometheus `GET /metrics` | Métricas RED + resiliencia ante fallos | ✅ PASS (`tests/trimodalAndChaos.unit.ts`, `/metrics` `0.0.4` + recuperación de breaker tras tormenta 503) |
| L13 Trimodal, Adversarial y Smoke `--prod` | `tests/fixtures/trimodalFixtures.ts`, `tests/adversarialSecurity.unit.ts`, `make qa-pack` | Virgen/Nominal/Degradado + cero fuga `devDependencies` | ✅ PASS (`tests/trimodalAndChaos.unit.ts`, `tests/adversarialSecurity.unit.ts`, smoke `.tgz` aislado `--prod`) |
| Anti-Bloqueo CLI (`QA-CLI-TTY-01`) | `tests/cli.test.ts` + `tests/v110Features.test.ts` + smoke `dist/cli.js` | Ayuda + `exit(0)` en `<= 5s` | ✅ PASS (`< 50ms`, `doctor --live` + `docs_reachable`, `export-compliance` vivo, `SKILL.md`) |
| Grafo AST, Spec y CALM | `./scripts/actualizar-grafos-graphify.sh`, `.agents/boundaries.json`, `validate_calm_architecture`, `certify_11x_gate` | `100%` `REQ` `MUST` activos `PASS` | ✅ PASS (`41/41` REQs `v1.2.0` `PASS`, CALM `8/7/3` `v1.2.0`, Grafo AST sincronizado) |

## Comandos de Verificación (Sin GNU `make` en Host — Solo Docker)

- `./scripts/qa.sh all` (`lint`, `format`, `unit`, `chaos`, `pack`)
- `./scripts/qa.sh mutation`
- `./scripts/qa.sh security`
- `./scripts/actualizar-grafos-graphify.sh`
- `./scripts/publicar-mcp.sh --dry-run --registry`
