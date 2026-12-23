<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (C) 2026 Tecno Consultores -->

# 🔒 Política de Seguridad — `@sinfallas/mcp-proxmox-rest`

> 🌐 **Idioma:** [🇬🇧 Read in English](SECURITY.md) · **Español**

## Versiones Soportadas

| Versión | Soportada |
| :--- | :--- |
| `v2.x` (GA Actual) | ✅ Soporte activo |
| `v1.x` | ❌ Fin de soporte — actualiza a `v2.0.0` (Safe Mode v2 + triple candado stdio) |

## Arquitectura de Seguridad Zero-Trust (QA-11X / DISA STIG V6R5 / OWASP ASVS 5.0)

- **Cero SSH y Cero Secretos en Texto Plano (`SEC-10`, `PVE-ZERO-SSH-01`):** Opera estrictamente sobre APIs HTTPS REST nativas (PVE `:8006`, PBS `:8007`, PDM experimental solo lectura `:8443` y API REST opt-in de Semaphore). El inventario (`chmod 0600`, lectura atómica `O_RDONLY | O_NOFOLLOW` + `fstatSync`) guarda solo nombres de variables de entorno (`token_secret_env`). Las claves SSH permanecen exclusivamente en Semaphore Vault (`OPS-ZERO-CLEARTEXT-SECRETS-01`).
- **Solo Lectura por Defecto y Safe Mode v2 con Triple Candado (`PVE-READONLY-DEFAULT-01`):**
  - Las `23` herramientas RO/plan/export funcionan en modo solo lectura por defecto (`PROXMOX_ALLOW_WRITES=false`).
  - Las `5` herramientas de mutación requieren los TRES candados tanto en stdio como en HTTP: `PROXMOX_ALLOW_WRITES=true`, `allow_writes: true` en el objetivo y scope RBAC del principal (`proxmox:mutate` o `proxmox:semaphore`).
  - En stdio, un principal sintético aplica `PROXMOX_STDIO_SCOPES` (por defecto `proxmox:read,proxmox:audit`). En HTTP, los scopes concedidos siempre se intersectan con `ROLE_MAX_SCOPES[role]`.
  - `proxmox_plan_remediation` almacena los planes firmados con HMAC-SHA256 (`method`, `endpoint`, `bodySha256`, `guest` y `nonce`) en memoria del servidor dentro de un `PlanStore` acotado de un solo uso (`<= 256` entradas, `TTL <= 300s`). Nunca se expone `approvalCode` ni `signatureHex` al LLM.
  - En `code-only` (por defecto), se genera un código aleatorio independiente Base32 de 128 bits emitido exclusivamente a `stderr`. En `elicitation-required`, exige confirmación humana real vía `elicitInput` MCP (`APPROVAL_UNAVAILABLE` si no está soportado). `auto` se rechaza en HTTP.
  - Las etiquetas protegidas (`prod`, `protected`, `quorum`, `pinned`) bloquean mutaciones por defecto (incluyendo creación, rollback y purga de snapshots y migración en vivo). Los snapshots previos se conservan y reportan; `UPID_TIMEOUT` devuelve `applied: 'unknown'` sin rollback destructivo automático.
- **Frontera de Transporte, Pinning y SSRF (`SEC-09`):** Solo HTTPS (`TLS >= 1.2`) con pinning TOFU SHA-256 de 64 hex (`maxCachedSessions: 0` evitando omisión por reanudación TLS 1.3), topes de streaming (`readStreamBounded`), listas blancas CIDR/DNS IPv4 e IPv6 canónico de 128 bits (bloqueando redes privadas, loopback, link-local, 6to4, Teredo, NAT64 y TEST-NET-1/2/3), NVD opt-in (`PROXMOX_NVD_ENABLED=false` por defecto) y modo air-gap estricto (`PROXMOX_OFFLINE=true`).
- **Streamable HTTP, OIDC JWKS y Sumidero de Auditoría (`SEC-08`):** Listas blancas fail-closed de Host/CIDR/proxies confiables, validación de autenticación al arranque (`PROXMOX_HTTP_TOKEN >= 32` chars, YAML RBAC `0600`, PEM `ES256`/`RS256 >= 2048` bits u OIDC JWKS con DNS fijado, tope de 256 KiB, cooldown de 30s y `stale-if-error` de 15m), cabeceras OWASP OSHP (HSTS solo sobre origen `https:`), limitador de tasa acotado (`/healthz` exento), `/metrics` autenticado (`proxmox:audit`), timeouts Slowloris reales y auditoría NDJSON `0600` asíncrona con `O_APPEND | O_NOFOLLOW`.
- **Redacción Recursiva (`SEC-06`):** `41` subcadenas de claves sensibles + clave exacta `token` + `11` patrones regex eliminan `PVEAPIToken`, `PBSAPIToken`, `PDMAPIToken`, `PVEAuthCookie`, `CSRFPreventionToken`, Bearer/Basic, JWTs (`eyJ...`), parámetros URL `token=`/`ticket=`, claves privadas PEM y secretos en salidas, errores, logs de tareas y reportes SARIF 2.1.0.
- **Integridad de Exportaciones y Líneas Base:** `proxmox_export_compliance_sarif` calcula el informe CIS en servidor, confina las escrituras mediante `realpath` dentro de `PROXMOX_EXPORT_DIR` y crea archivos atómicamente con `O_CREAT | O_EXCL | O_NOFOLLOW` modo `0600`. `proxmox_diff_config` falla en modo fail-closed si falta o se manipula `.sha256`.
- **Rotación de Secretos y Claves:** Rota `PROXMOX_PLAN_SIGNING_SECRET` al reiniciar el proceso; usa OIDC JWKS (`PROXMOX_OIDC_JWKS_URL`) para rotación automática de claves por `kid` (`TTL <= 3600s`); mantén `.env`, inventario, RBAC YAML y PEM en `chmod 0600` sin symlinks.
- **Regla Cero:** Todas las pruebas, linters, escaneos y publicaciones se ejecutan dentro de contenedores Docker efímeros no-root (`QA-GIT-GATE-01`, [ADR-0006](docs/adr/0006-local-docker-publishing-only.md)).

## Reportar una Vulnerabilidad

Por favor reporta vulnerabilidades de seguridad de forma privada a **Tecno Consultores (`@tecno-consultores` / `soporte@tecnoconsultores.net`)** antes de abrir issues públicos.
