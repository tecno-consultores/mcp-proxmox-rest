<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (C) 2026 Tecno Consultores -->

# Registro de Cambios (Changelog)

> 🌐 **Idioma:** [🇺🇸 English (Canónico)](CHANGELOG.md) · **Español (Espejo)**

Todos los cambios relevantes de **`@sinfallas/mcp-proxmox-rest`** se documentan en este archivo (Keep a Changelog / SemVer).

## [Unreleased]

### Agregado
- **Milestone 1 (Graduado):** Base de gobernanza QA-11X v3.23 **Enterprise**, modelo FINOS CALM ([architecture/mcp-proxmox-rest.calm.json](architecture/mcp-proxmox-rest.calm.json)), ADRs ([0001](docs/adr/0001-record-architecture-decisions.md), [0002](docs/adr/0002-rest-only-core-and-optin-semaphore-connector.md)), blueprint arquitectónico bilingüe v1.0.0, especificación EARS aprobada ([v010-foundation-security-and-clients.spec.md](docs/specs/features/v010-foundation-security-and-clients.spec.md)) y andamiaje Docker QA Rule Zero (`package.json`, `pnpm-lock.yaml`, `docker-compose.qa.yml`, `Makefile`, `lefthook.yml`, `.github/workflows/qa-11x-pr.yml` y scripts Trivy/limpieza offline).
- **Oleada 1 Base (`REQ-001..005`, `REQ-008`, `REQ-010`):**
  - Redactor recursivo de secretos (`src/security/redactor.ts`, `34` patrones de claves + PVE/PBS/Bearer/PEM/cookies).
  - Guardia de archivos POSIX `0600` y anti-symlink (`src/security/fileGuard.ts`, *fail-closed* con exit code `6`).
  - Guardia solo HTTPS, lista blanca SSRF CIDR/host, TLS TOFU SHA-256 y modo `PROXMOX_OFFLINE` (`src/security/ssrfGuard.ts`).
  - Parser de inventario multi-clúster `0600` YAML/JSON con secretos exclusivamente por variable de entorno (`src/config/inventory.ts`).
  - Circuit breaker por destino en 3 fases (`src/proxmox/circuitBreaker.ts`, `CLOSED -> OPEN -> HALF_OPEN`).
  - Cliente HTTPS REST PVE/PBS/Semaphore cero-SSH (`src/proxmox/restClient.ts`) con `undici` TLS `>= 1.2`.
  - Entrada CLI (`src/cli.ts`) con anti-bloqueo TTY (`QA-CLI-TTY-01`) y bloqueo de flags con secretos en texto plano.
  - Suite QA certificada en Docker offline: `26/26` pruebas unitarias (`100%` líneas, `99.06%` ramas), `93.56%` Stryker MSI, `0` warnings ESLint (`CC <= 5`) y `0` hallazgos Trivy HIGH/CRITICAL.
- **Oleada 2A Superficie MCP, RBAC/JWT y Streamable HTTP (`REQ-006`, `REQ-007`, `REQ-009`):**
  - Orquestador Docker Rule Zero sin dependencia de GNU `make` (`scripts/qa.sh`) integrado en `.github/workflows/qa-11x-pr.yml`.
  - Catálogo canónico de `26` tools (`21` RO/plan/export + `5` mutaciones opt-in *fail-closed*), `5` perfiles (`PROXMOX_TOOLSET_PROFILE`) y validador Zod `outputSchema` con salidas duales `content` + `structuredContent`.
  - Verificador local de JWT PEM (`ES256`/`RS256`, skew `<= 30s`), tokens RBAC `0600` y bearer estático (`>= 32` caracteres).
  - Servidor Streamable HTTP stateless (`POST /mcp`, `/healthz`, RFC 9728 `/.well-known/oauth-protected-resource`, lista blanca Host/CIDR) verificado con pruebas reales de contrato SDK `InMemoryTransport` (`35/35` pruebas, `99.88%` líneas / `98.06%` ramas).
- **Milestone 2 (Graduado — Oleada 2B Diagnóstico RO, CIS, CVEs, Drift, Blast Radius y Migración VMware, `REQ-011..REQ-016`):**
  - Guardia API RO de 5 barreras y paginación acotada `<= 100` (`src/proxmox/readonlyGuard.ts`).
  - Motor correlacionado 360 multi-clúster + PBS/snapshots/firewall/cargas (`src/services/diagnostics.ts`).
  - Benchmark canónico de `30` directivas PVE + PBS con `FAIL_CLOSED` estricto ante HTTP `403` (`src/services/cisAudit.ts`).
  - Matcher CVE offline + NIST NVD v2.0 opt-in bloqueado en `PROXMOX_OFFLINE=true` (`src/services/cveMatcher.ts`).
  - Detector de *drift* con normalización sin contadores volátiles, captura `0600`, SHA-256 y firma Ed25519 (`src/services/configDiff.ts`).
  - Clasificador de *blast-radius* N+1/quorum/Ceph (`LOW..DESTRUCTIVE`) y auditor de migración VMware → Proxmox (`src/services/blastRadius.ts`, `src/services/vmwareMigration.ts`, `src/mcp/roHandlers.ts`; `43/43` pruebas, `99.92%` líneas / `98.25%` ramas).
