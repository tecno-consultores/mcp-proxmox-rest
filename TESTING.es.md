<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (C) 2026 Tecno Consultores -->

# 🛡️ Estrategia de Pruebas y Tablero (`TESTING.es.md`) — `@sinfallas/mcp-proxmox-rest`

> 🌐 **Idioma:** [🇺🇸 English (Canónico)](TESTING.md) · **Español (Espejo)**

- **Tier QA-11X:** `enterprise`
- **Stack Objetivo:** `node-backend` (TypeScript 5.9+, Node.js `>= 20.19.0`, `pnpm`, Vitest, Stryker, ESLint security/sonarjs)
- **Rule Zero:** Todas las pruebas, linters, análisis de mutación y escáneres estáticos se ejecutan en contenedores Docker efímeros non-root serializados (`--rm --restart=no --cap-drop=ALL --network none`).

## Matriz de Verificación (Objetivo v1.0.0)

| Capa / Invariante | Herramienta / Gate | Umbral Mínimo | Estado Actual |
| :--- | :--- | :--- | :--- |
| Análisis Estático y SAST | ESLint (`security`, `sonarjs`), `tsc --noEmit`, `audit_security_stig_owasp` | `0` warnings, `0` CRITICAL/HIGH | 📋 Fase Spec |
| Complejidad | `sonarjs` | `CC <= 5`, Cognitiva `<= 15` | 📋 Fase Spec |
| Cobertura Unitaria | Vitest + `@vitest/coverage-v8` | `>= 95%` líneas y ramas | 📋 Fase Spec |
| Mutation Testing | Stryker (`@stryker-mutator/vitest-runner`) | `MSI >= 80%` | 📋 Fase Spec |
| Contrato SDK MCP (`QA-CONTRACT-SDK-01`) | `InMemoryTransport` real + `Client` MCP | `100%` de las `26` tools y `5` perfiles | 📋 Fase Spec |
| Anti-Bloqueo CLI (`QA-CLI-TTY-01`) | Prueba de ejecución TTY sin flags | Ayuda + `exit(0)` en `<= 5s` | 📋 Fase Spec |
| Paridad de Mocks (`QA-MOCK-PARITY-01`) | Fixtures sanitizados de PVE 8/9 + PBS 3/4 + Semaphore | Cero deriva de esquemas | 📋 Fase Spec |
| Conformidad Spec y Arquitectura | `verify_spec_conformance.py`, `validate_calm_architecture`, `certify_11x_gate` | `100%` de `REQ` `MUST` en `PASS` antes de release | ✅ CALM Validado (Spec `DRAFT`) |
