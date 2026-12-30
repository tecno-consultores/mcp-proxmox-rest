<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (C) 2026 Tecno Consultores -->

# 🔒 Política de Seguridad — `@sinfallas/mcp-proxmox-rest`

> 🌐 **Idioma:** [🇬🇧 Read in English](SECURITY.md) · **Español**

## Versiones Soportadas

| Versión | Soportada |
| :--- | :--- |
| `v3.x` (GA Actual) | ✅ Soporte activo |
| `v2.x` | ⚠️ Solo parches de seguridad — actualiza a `v3.0.0` (ver Guía de Migración en `README.es.md` / `CHANGELOG.es.md`) |
| `v1.x` | ❌ Fin de soporte — actualiza a `v3.0.0` |

## Arquitectura de Seguridad Zero-Trust (QA-11X / DISA STIG V6R5 / OWASP ASVS 5.0)

- **Cero SSH y Cero Secretos en Texto Plano (`SEC-10`, `PVE-ZERO-SSH-01`):** Opera estrictamente sobre APIs HTTPS REST nativas (PVE `:8006`, PBS `:8007`, PDM experimental solo lectura `:8443` y API REST opt-in de Semaphore). El inventario (`chmod 0600`, lectura atómica `O_RDONLY | O_NOFOLLOW` + `fstatSync`) guarda solo nombres de variables de entorno (`token_secret_env`). Las claves SSH permanecen exclusivamente en Semaphore Vault (`OPS-ZERO-CLEARTEXT-SECRETS-01`).
- **Solo Lectura por Defecto y Safe Mode v2 con Triple Candado (`PVE-READONLY-DEFAULT-01`):**
  - `22` herramientas RO/export funcionan por defecto (`PROXMOX_ALLOW_WRITES=false`, scopes por defecto `proxmox:read,proxmox:audit`); la herramienta 23 sin mutación (`proxmox_plan_remediation`) requiere scope `proxmox:mutate` (`REQ-107`).
  - Las `6` herramientas de mutación requieren los TRES candados tanto en stdio como en HTTP: `PROXMOX_ALLOW_WRITES=true`, `allow_writes: true` en el objetivo y scope RBAC del principal (`proxmox:mutate` o `proxmox:semaphore`).
  - En stdio, un principal sintético aplica `PROXMOX_STDIO_SCOPES` (por defecto `proxmox:read,proxmox:audit`). En HTTP, los scopes concedidos siempre se intersectan con `ROLE_MAX_SCOPES[role]` (`viewer` <= `read`, `secops` <= `read+audit`, `operator` <= `read+audit+mutate`, `admin` <= todos).
  - `proxmox_plan_remediation` (requiere scope `proxmox:mutate`) almacena planes firmados con HMAC-SHA256 (`method`, `endpoint`, `bodySha256`, `guest`, `verify_*` opcional y `nonce`) en servidor dentro de `PlanStore` v3 (`<= 256` entradas, `TTL <= 300s`, vinculado a `domain` + `principalId`, invalidado tras 3 intentos fallidos). Nunca expone `approvalCode` ni `signatureHex` al LLM.
  - En `code-only` (por defecto; **único modo permitido en Streamable HTTP stateless en `v3.0.0`**), se genera un código aleatorio independiente Base32 de 128 bits (26 caracteres) emitido exclusivamente a `stderr`. En `elicitation-required` (**solo stdio**), exige confirmación humana real vía `elicitInput` MCP (`APPROVAL_UNAVAILABLE` si no está soportado). Tanto `auto` como `elicitation-required` se rechazan en HTTP con `EXIT_CONFIG`.
  - Las etiquetas protegidas (`prod`, `protected`, `quorum`, `pinned`) bloquean mutaciones por defecto (incluyendo creación, rollback, purga de snapshots, `configure_existing_vm` y migración en vivo). Los snapshots previos se conservan y reportan; `UPID_TIMEOUT`/`UPID_POLL_ERROR` devuelven `applied: 'unknown'` sin rollback destructivo automático.
- **Frontera de Transporte, Pinning, CA Privada y SSRF (`SEC-09`):** Solo HTTPS (`TLS >= 1.2`) con verificación nativa CN/SAN, CA corporativa privada opcional (`tls_ca_file` / `SEMAPHORE_TLS_CA_FILE`) o pinning TOFU SHA-256 de 64 hex (`maxCachedSessions: 0`), pinning de IP DNS sin TOCTOU, topes de streaming (`readStreamBounded`), listas blancas CIDR/DNS IPv4 e IPv6 canónico de 128 bits (bloqueando redes privadas, loopback, link-local, site-local `fec0::/10`, 6to4, Teredo, NAT64 y TEST-NET-1/2/3), NVD v2.0 opt-in (`PROXMOX_NVD_ENABLED=false` por defecto, restringido a `/rest/json/cves/2.0`) y modo air-gap estricto (`PROXMOX_OFFLINE=true`).
- **Streamable HTTP, Origin, OIDC JWKS y Auditoría (`SEC-08`):** Listas blancas fail-closed de Host/Origin/CIDR/proxies confiables (`GET /healthz` local loopback exento solo sin `X-Forwarded-For`/`Forwarded` y con `Host` loopback), validación al arranque (`PROXMOX_HTTP_TOKEN >= 32` chars, YAML RBAC `0600`, PEM `ES256`/`RS256 >= 2048` bits priorizando `sub` y allowlist estricta de `typ`, u OIDC JWKS con DNS fijado, validación `use`/`alg`, deduplicación de stampede, cooldown negativo por `kid`, tope 256 KiB, cooldown 30s y `stale-if-error` 15m), cabeceras OWASP OSHP, limitador LRU acotado, `/metrics` autenticado (`proxmox:audit`), timeouts Slowloris reales y auditoría NDJSON `0600` asíncrona con drenaje en `close()`.
- **Redacción Recursiva (`SEC-06`):** `41` subcadenas de claves sensibles + clave exacta `token` + `13` patrones regex (más escáner lineal de claves privadas PEM) eliminan `PVEAPIToken`, `PBSAPIToken`, `PDMAPIToken`, `PVEAuthCookie`, `PBSAuthCookie`, `PDMAuthCookie`, `CSRFPreventionToken`, Bearer/Basic, JWTs (`eyJ...`), credenciales en URL/`token=`/`ticket=`, pares KV secretos entrecomillados, claves privadas PEM y secretos en salidas, errores, logs y reportes SARIF 2.1.0.
- **Integridad de Exportaciones y Líneas Base (`fileGuard`):** `readSecureFileUtf8Sync` exige `0600`, propietario igual al UID actual, `O_NOFOLLOW`, chequeo TOCTOU `dev`/`ino` y límite `10 MiB`. `proxmox_export_compliance_sarif` calcula CIS en servidor, confina escritura segmento a segmento sin symlinks en `PROXMOX_EXPORT_DIR` (por defecto `$XDG_STATE_HOME/mcp-proxmox-rest/exports`) y escribe atómicamente (`O_CREAT | O_EXCL | O_NOFOLLOW` `0600`). `proxmox_diff_config` requiere confinamiento `PROXMOX_BASELINE_DIR` y falla cerrado sin `.sha256` o con parámetros Ed25519 incompletos.
- **Rotación de Secretos y Claves:**
  - Rota `PROXMOX_PLAN_SIGNING_SECRET` al reiniciar el proceso (el `PlanStore` en servidor es efímero y los planes expiran en `<= 300s`).
  - Rota `PROXMOX_HTTP_TOKEN` o `PROXMOX_RBAC_TOKENS_FILE` mediante reinicio escalonado (rolling restart) del contenedor; prefiere OIDC JWKS (`PROXMOX_OIDC_JWKS_URL`) para rotación automática de claves por `kid` (`TTL <= 3600s`).
  - Mantén `.env`, inventario, RBAC YAML y claves PEM en `chmod 0600` sin symlinks; nunca pases secretos por argumentos CLI (`argv`).
- **Regla Cero:** Todas las pruebas, linters, escaneos y publicaciones se ejecutan dentro de contenedores Docker efímeros no-root (`QA-GIT-GATE-01`, [ADR-0006](docs/adr/0006-local-docker-publishing-only.md)).

## Reportar una Vulnerabilidad

Por favor reporta vulnerabilidades de seguridad de forma privada a **Tecno Consultores (`@tecno-consultores` / `soporte@tecnoconsultores.net`)** antes de abrir issues públicos.
