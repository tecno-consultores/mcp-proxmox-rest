<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (C) 2026 Tecno Consultores -->

# Registro de Cambios (Changelog)

> 🌐 **Idioma:** [🇺🇸 English (Canónico)](CHANGELOG.md) · **Español (Espejo)**

Todos los cambios relevantes de **`@sinfallas/mcp-proxmox-rest`** se documentan en este archivo (Keep a Changelog / SemVer).

## [Unreleased]

## [2.3.2] - 2026-12-27

### Seguridad
- **Verificación de Hostname TLS sin Pinning (`CWE-297`, `REQ-098`):** Se eliminó el override no-op de `checkServerIdentity` cuando `tls_fingerprint_sha256` está ausente en `src/proxmox/restClient.ts`, restaurando la validación nativa CN/SAN de Node.js para destinos HTTPS sin pinning (verificado contra un servidor HTTPS real con SAN distinto).
- **Cierre de Bypasses de Guardrails (`REQ-099`, `REQ-100`):**
  - Se bloquearon bypasses de cuádruple percent-encoding rechazando cualquier `%` residual tras la decodificación iterativa en `src/proxmox/readonlyGuard.ts` y `src/proxmox/safeMode.ts` (validando endpoints también al crear el plan).
  - Se bloqueó el bypass por barra final en `/nodes/{node}/status/?$`, se amplió `FORBIDDEN_MUTATION_SEGMENTS` (`/qemu/{vmid}/monitor`, `/execute`, `/services/*/{stop|restart}`, `/certificates/custom`, `/cluster/config/(join|nodes)`, `/agent/file-read`, PBS `/config/access/(ldap|ad|tfa)`), y se firmaron opcionalmente `verifyEndpoint`/`verifyField`/`verifyExpected` en el HMAC del plan rechazando redirecciones no firmadas de `verify_endpoint` en tiempo de `apply`.
  - Se corrigió `X-Forwarded-For` en `src/mcp/httpTransport.ts` recorriendo de derecha a izquierda saltando `trustedProxies` (normalizando `::ffff:` insensible a mayúsculas), impidiendo spoofing por la izquierda contra `PROXMOX_HTTP_ALLOWED_CIDRS`, rate limits y logs de auditoría.
  - Se conectó `assertNoSecretCliFlags()` en `dispatchDirectCommand` (`src/cli.ts`) para que `doctor --live` y `export-compliance` fallen cerrados (`EXIT_GUARDRAIL = 6`) ante flags de secretos en texto claro.
- **Endurecimiento del Redactor y Exportación IaC (`REQ-104`):** Se amplió `src/security/redactor.ts` para redactar secretos JSON/KV entrecomillados, credenciales en URL, `PBSAuthCookie`/`PDMAuthCookie`, parámetros de query ampliados y bloques PEM truncados (escáner lineal O(N) sin backtracking cuadrático); se movió `redactString` antes de `.slice(0, 200)` en `restClient.ts` y `semaphore/client.ts`; se corrigió el etiquetado falso `"[CIRCULAR]"` en referencias DAG compartidas; y se añadió validación estricta en `src/services/remediationExport.ts` bloqueando inyección YAML/HCL.

### Corregido
- **Safe Mode v2 Rollback Config-Only de Firewall y Manejo Resiliente de Fallos (`REQ-101`):** Las mutaciones de firewall de guests (`/firewall/`) capturan siempre configuración/reglas (`snapshot_mode: "config_only_firewall"`) sin invocar snapshots de disco VM/LXC (que nunca respaldan `/etc/pve/firewall/<vmid>.fw`), fallan cerradas ante `moveto`/acciones no elegibles, eliminan `digest` obsoleto en rollback de clúster/nodo, evitan emitir `delete` si falló el `GET` previo, capturan excepciones en `performRollback` devolviendo recibos redactados, y tratan fallos transitorios de polling UPID (`UPID_POLL_ERROR`) como indeterminados (`applied: 'unknown'`, `rolledBack: false`).
- **Fail-Closed en LXC `unprivileged`, Etiquetas Protegidas en VM Existente y QEMU `template=1` (`REQ-102`):** Se clasifican contenedores/plantillas LXC como no privilegiados únicamente cuando `unprivileged === 1 || '1'` (`undefined` = privilegiado según `PVE::LXC::Config`) en `guestProvisioner.ts`, `liveCisCollector.ts` y `liveCollector.ts`; se añadieron verificaciones de etiquetas protegidas en `proxmox_provision_guest` con `configure_existing_vm: true`; y se exigió `template === 1 || '1'` en el pre-vuelo de clonado QEMU.
- **Semaphore `dry_run` Dual, Anti-Replay y Frescura (`REQ-103`):** Se envían tanto `params: { dry_run }` como `dry_run` en raíz en `src/semaphore/client.ts` (verificando ambos en recibos para compatibilidad v2.9/v2.10+), se eliminó la condición de carrera TOCTOU en `dryRunTaskId` mediante reserva en vuelo, se hizo fail-closed `isTaskTooOld` ante timestamps vacíos/inválidos y se validó `dryRunTaskId` como entero positivo seguro.
- **Scripts Operativos e Higiene Docker/Env (`REQ-105`):** Se corrigió el pinning TLS post-connect (`socket.getPeerCertificate()`), el separador `:` para PBS/PDM y `/cluster/notifications/targets` en `scripts/capturar-fixtures-worker.mjs`; se reemplazó `trap ... RETURN` por un trap `EXIT` a nivel script en `scripts/publicar-mcp.sh` para no filtrar secretos en `/tmp` ante `set -e`/señales (actualizando `ADR-0006`); se corrigió la rama muerta `SERIAL_KEYS` (PII y `!token`) y `fileURLToPath` en `scripts/sanear-capturas.mjs`; se añadieron `config/`, `test/`, `docs/`, `scripts/` a `.dockerignore`, `env_file: !override []` a `docker-compose.e2e.yml` y se comentó el placeholder `PROXMOX_HTTP_TOKEN` en `.env.example`.

## [2.3.1] - 2026-12-26

### Corregido
- **Fallback de Safe Mode v2 para Reglas de Firewall y Chequeo Proactivo `/feature?feature=snapshot` en Storage sin Snapshots (`REQ-095..REQ-097`):**
  - Se amplió el fallback de Safe Mode v2 en `src/proxmox/liveSafeMode.ts` y `src/proxmox/firewallRuleRollback.ts` para soportar `POST /api2/json/nodes/{node}/{qemu|lxc}/{vmid}/firewall/rules` y `PUT /api2/json/nodes/{node}/{qemu|lxc}/{vmid}/firewall/rules/{pos}` (excluyendo `moveto`, que permanece fail-closed), además de `PUT .../config` y `PUT .../firewall/options`, emitiendo `snapshot_fallback: "config_only_storage_unsupported"` en `SafeModeExecutionReceipt.warnings`.
  - Se agregó detección proactiva vía `GET /api2/json/nodes/{node}/{qemu|lxc}/{vmid}/feature?feature=snapshot` (`VM.Audit`) para endpoints elegibles, evitando generar tareas `vzsnapshot`/`qmsnap` fallidas en el Task Log de Proxmox sobre storage `ext4`/`dir`/`.raw` o LVM thick, manteniendo el fallback reactivo `SNAPSHOT_UNSUPPORTED_RE` como defensa en profundidad y preservando `FAIL_CLOSED` ante HTTP `401`/`403`, `PERMISSION_DENIED`, `UPID_TIMEOUT`, etiquetas protegidas (`prod`/`protected`/`quorum`/`pinned`), `assertMatchesSignedPlan` y endpoints no elegibles.
  - Se implementó rollback determinista para `POST .../firewall/rules` (capturando la lista previa, validando coincidencia exacta de posición, campos y reglas restantes antes de ejecutar `DELETE .../firewall/rules/{pos}` con `?digest=<sha1>` opcional y abortando sin borrar ante cualquier discrepancia o edición concurrente), rollback determinista para `PUT .../firewall/rules/{pos}` (excluyendo metadatos volátiles `pos`/`digest`/`ipversion` para no reenviar digests obsoletos) y soporte de arreglos JSON en `verifyActionPostFix`.

## [2.3.0] - 2026-12-25

### Agregado
- **Clonado Curado de Plantillas LXC y Parámetros Opcionales (`REQ-092..REQ-093`, Enmienda [ADR-0009](docs/adr/0009-curated-guest-provisioning-over-rest-api.md)):**
  - `proxmox_provision_guest` acepta ahora `ostemplate` o `template_vmid` (mutuamente excluyentes) en `kind: "lxc"` vía `POST /api2/json/nodes/{node}/lxc/{template_vmid}/clone` (`full: 1`, `allowtoken: true`). El pre-vuelo exige `template === 1` y bloquea plantillas privilegiadas (`unprivileged === 0`) salvo `approve_privileged_lxc: true`.
  - Cuando `require_docker_features: true` y la plantilla LXC ya declara `nesting=1` y `keyctl=1`, se omite `manual_next_step` y `start: true` arranca directamente sin enviar nunca `features`. `ssh_public_keys` es opcional exclusivamente al clonar LXC y se rechaza fail-closed (`INVALID_CONFIG`) si se envía. El redimensionamiento `PUT /resize` en `rootfs` (solo crecimiento) se ejecuta únicamente cuando `disk_gb` se pasa de forma explícita (heredando el tamaño de la plantilla si se omite).
  - Se añadieron `swap_mb` y `nameserver` (exclusivos de LXC, fail-closed en QEMU) y `onboot` y `description` (LXC y QEMU), todos firmados en `bodySha256`, y se documentó el default `network.firewall = true` (`firewall=1`) en el esquema Zod.
- **Resúmenes de Descubrimiento Read-Only y Allowlist de Consultas (`REQ-094`):**
  - Se enriquecieron `proxmox_get_cluster_health` con `nodes[]` (`cpuCores`, `ramAvailGb`), `proxmox_inspect_storage_and_ceph` con `storages[]` (`totalGb`, `usedGb`, `availGb`, `content`) y `proxmox_inspect_network_and_firewall` / `proxmox_run_360_diagnostics` con `bridges[]` recolectados en paralelo.
  - Se añadieron `'content'`, `'timeframe'`, `'cf'` y `'target'` a `READONLY_ALLOWED_QUERY_KEYS` y se aclaró el prefijo obligatorio `/api2/json/` en el esquema/catálogo de `proxmox_query_readonly` preservando el guardrail fail-closed.

### Corregido
- **Cálculo de RAM Disponible en Nodo (`REQ-089`):** `checkNodeHeadroom` en `proxmox_provision_guest` usa ahora precedencia `memory.available` -> `Math.max(0, total - used)` -> `memory.free`, eliminando falsos rechazos de RAM por page cache recuperable de Linux.
- **Resiliencia de Safe Mode v2 en Storage `dir`/`raw` sin Snapshots (`REQ-090`):** Cuando `PUT .../nodes/{node}/{qemu|lxc}/{vmid}/(config|firewall/options)` recibe `snapshot feature is not available` tras validar tags protegidos, `liveSafeMode` degrada reactivamente a respaldo `cfg_*` capturando solo las claves mutadas, emite `snapshot_fallback: "config_only_storage_unsupported"` en `warnings` y revierte limpiamente vía `executeConfigRollback` sin reenviar campos solo-root como `features`/`unprivileged` (manteniendo `FAIL_CLOSED` en `POST`, disco, HTTP `401`/`403` y `UPID_TIMEOUT`).
- **Hidratación de `plan_id` en Safe Mode v2 (`REQ-091`):** Se almacena `plannedBody` inmutable en servidor dentro de `PlanStore` para que `proxmox_apply_planned_change` hidrate `endpoint`, `method` y `body` omitidos desde el plan firmado, manteniendo `verify_*` y la protección anti-tampering.
- **Timeout de Stryker Mutation Testing en CI ([ADR-0008](docs/adr/0008-stryker-scope-and-compose-e2e.md)):** Se acotó `stryker.config.json` a los 14 módulos críticos de seguridad, SSRF, redactado, Safe Mode v2 (`PlanStore`, `safeMode`, `readonlyGuard`), circuit breaker y envoltura de salida, se habilitó `pool: 'threads'` (`singleThread: true`, `isolate: false`) en `vitest.stryker.config.ts`, se aislaron las aserciones de timeout de sockets Slowloris/keep-alive, se añadió `STRYKER_CONCURRENCY` en `scripts/qa.sh` y se agregó `actions/cache@v5.1.0` (SHA-40) + alineación dinámica `nproc` en `.github/workflows/qa-11x-pr.yml`.

## [2.2.0] - 2026-12-24

### Agregado
- **Aprovisionamiento Curado de Invitados con Safe Mode v2 (`REQ-083..REQ-088`, [ADR-0009](docs/adr/0009-curated-guest-provisioning-over-rest-api.md)):** Se agregó `proxmox_provision_guest` (`MAX_MCP_TOOLS: 28 -> 29`, perfil `full`, scope `proxmox:mutate`, esquema Zod `.strict()`, `dry_run: true` por defecto, triple candado + aprobación HMAC-SHA256 en `PlanStore` mediante `code-only` o `elicitInput`, rechazo fail-closed `PERMISSION_DENIED` en `pbs`/`pdm`).
  - Pre-vuelo de capacidad RAM/CPU, almacenamiento activo, bridge/VLAN, `cluster/nextid` / colisiones e inspección de plantillas oficiales con listado `aplinfo` y descarga opt-in firmada en el plan.
  - Creación LXC Ubuntu oficial sobre `PVEAPIToken` (`unprivileged: 1` por defecto, validación OpenSSH rechazando claves privadas, `RSA < 2048` y metacaracteres de shell, y prohibiendo `password`/`cipassword` en texto plano por `SEC-06`). Con `require_docker_features: true`, nunca envía `features`, fuerza `start: 0` y devuelve `manual_next_step` (`Nesting + keyctl`).
  - Clonación/configuración QEMU Cloud-Init (`ciuser`, `sshkeys` estrictamente URL-encoded, `ipconfig0`, `resize` solo crecimiento, `start: true`), post-verificación `status/current` + `config` redactado, reporte de cobertura PBS (`/api2/json/cluster/backup` -> `pbs_backup_coverage`) y manejo no destructivo de `UPID_TIMEOUT` (`applied: 'unknown'`).

## [2.1.0] - 2026-12-23

### Agregado
- **Verificación de actualizaciones npm con guardia SSRF en `doctor --live` (`REQ-081..REQ-082`):** Se agregó `assertAllowedNpmRegistryUrl` (`https://registry.npmjs.org/@sinfallas/mcp-proxmox-rest/latest`, HTTPS `:443`, verificación DNS de IP pública, tope de streaming `<= 64 KiB`, timeout `<= 5000ms`, `maxRedirects <= 1`) y el campo `update_check` (`up_to_date | update_available | error | skipped_offline`) en `doctor --live` (funciona también sin inventario configurado, respeta `--offline` y `PROXMOX_OFFLINE=true` con cero egreso y degrada de forma segura sin alterar el código de salida de las sondas Proxmox). También incluye `version` en los reportes de `doctor`.

## [2.0.0] - 2026-12-23

### Cambios Incompatibles (BREAKING)
- **Safe Mode v2 (`REQ-057..REQ-059`, [ADR-0007](docs/adr/0007-safe-mode-v2-plan-store-and-elicitation.md)):**
  - `proxmox_plan_remediation` almacena planes firmados en memoria del servidor dentro de `PlanStore` (`<= 256` entradas, `TTL <= 300s`, un solo uso) y devuelve solo `plan_id` (no expone `approvalCode` ni `signatureHex` al LLM).
  - `proxmox_apply_planned_change` acepta únicamente `plan_id` (eliminados `signed_plan` y `explicit_approved`).
  - Bajo `PROXMOX_APPROVAL_MODE=code-only` (por defecto), se emite un código aleatorio independiente Base32 de 128 bits exclusivamente a `stderr`. Bajo `elicitation-required`, invoca `elicitInput` MCP real (`APPROVAL_UNAVAILABLE` si el cliente no lo soporta). `auto` está prohibido en Streamable HTTP (`EXIT_CONFIG`).
- **Triple Candado RBAC en Stdio (`REQ-060`):** Stdio construye un `ScopedPrincipal` sintético desde `PROXMOX_STDIO_SCOPES` (por defecto `proxmox:read,proxmox:audit`). `assertTripleLockWriteGate` exige `principal` en todos los transportes.
- **SARIF en Servidor y Sidecar `.sha256` Obligatorio (`REQ-063`):** Se eliminó `cis_report` de entrada en `proxmox_export_compliance_sarif` (calculado en servidor y confinado en `PROXMOX_EXPORT_DIR`). `proxmox_diff_config` falla en modo fail-closed si falta `.sha256`.
- **NVD CVE Opt-In (`REQ-055`):** Las consultas en vivo a NIST NVD v2.0 están desactivadas por defecto (`PROXMOX_NVD_ENABLED=false`) para garantizar cero egreso no solicitado.
- **Esquemas Zod Estrictos por Herramienta y `snake_case` en Semaphore (`REQ-062`, `REQ-067`):** Las 28 herramientas aplican esquemas Zod estrictos individuales; `proxmox_semaphore_run_template` usa `template_id` y `dry_run_task_id`.
- **Eliminación de Exports Huérfanos (`REQ-079`):** Eliminados `src/mcp/roHandlers.ts` (`createWave2BRoHandlers`) y `EXIT_RUNTIME`; usar `createLiveRoHandlers` / `createFullRuntimeHandlers`.

### Agregado
- **Pipeline de Capturas Reales PVE/PBS y Replay Estricto (`REQ-069..REQ-070`, [ADR-0004](docs/adr/0004-live-collectors-and-capture-parity.md)):** Script Docker no-root solo lectura (`scripts/capturar-fixtures-proxmox.sh` + `scripts/capturar-fixtures-worker.mjs`), sanitizador determinista fail-closed (`scripts/sanear-capturas.mjs`), 46 endpoints centralizados (`src/proxmox/collectorEndpoints.ts`) validados contra `apidoc.js` (`tests/contract/apidocPaths.unit.ts`) y 43 capturas sanitizadas con replay estricto `404` (`tests/fixtures/replayFetch.ts`).
- **E2E Real en Docker Compose y Proxy de Caos TCP (`REQ-073..REQ-076`, [ADR-0008](docs/adr/0008-stryker-scope-and-compose-e2e.md)):** Etapa `./scripts/qa.sh e2e` (`docker-compose.e2e.yml`, replay TLS 1.3 real, validación `docker inspect`, `tests/e2e/e2e-probe.mjs` con `StreamableHTTPClientTransport`, 16 aserciones BDD vivas de `test/api_test.feature`, prueba negativa sin inventario), caos con proxy TCP real (`tests/chaos/faultProxy.int.test.ts`), E2E real de prompt-injection MCP (`tests/e2e/promptInjection.e2e.test.ts` + `test/promptfoo-mcp-provider.mjs`) y prueba automatizada de deriva documental (`tests/docsDrift.unit.ts`).
- **Gobernanza y Arquitectura Ampliada (`REQ-077..REQ-079`):** ADRs `0003..0008`, `docs/specs/README.md`, `CONTRIBUTING.md`, FINOS CALM ampliado (`12/11/3` con PDM, OIDC IdP, scraper Prometheus y sumidero NDJSON), `src/util/coerce.ts`, `Makefile` delgado delegando 100% a `./scripts/qa.sh`, cobertura ESLint/Prettier sobre `.mjs` y CI dividido en jobs `qa` / `e2e` / `mutation` 100% Docker.

### Corregido
- **Correcciones Funcionales Críticas (`REQ-049..REQ-056`):** Respeto al `port` normalizado del inventario (`8006`/`8007`/`8443`/personalizado) y rechazo de IDs duplicados o puertos conflictivos; `isDirectEntrypoint` seguro ante symlinks (`fs.realpathSync`), stdio automático sin TTY, `packageArguments` en `server.json` y flags CLI (`--stdio`, `--port`, `init-inventory --force`, `print-config`, mapeo de códigos de salida); extracción del nodo desde UPID, éxito en `WARNINGS: n`, backoff exponencial + `PROXMOX_TASK_TIMEOUT_MS` y cero rollback en `UPID_TIMEOUT` (`applied: 'unknown'`); circuit breaker solo en errores de red/5xx + sonda única `HALF_OPEN` + `CIRCUIT_OPEN` -> `FAIL_CLOSED`; tope incremental `readStreamBounded`; seguridad en `normalizePagination(NaN)`.
- **Paridad Real API Proxmox (`REQ-071..REQ-072`):** Alineación de recolectores y CIS con respuestas reales PVE 8.3 y PBS 3.2 (`access/users?full=1`, `/config` por invitado, `/nodes/{n}/certificates/info`, PBS `gc-status`/`crypt-mode`/`admin/verify`/`admin/prune`, `/cluster/backup-info/not-backed-up`, `/cluster/config/nodes`, `policy_in=DROP`, parser completo de firewall con rangos/macros/`::/0`/`out`, puntuación cruzada `NOT_APPLICABLE`, respaldos más recientes conscientes de namespace); comparación CVE con epoch Debian, separación `qemu-server` vs `pve-qemu-kvm`, eliminación de `CVE-2024-50602` no-PBS; eliminación de `cpu` de `VOLATILE_KEYS`; limpieza de corchetes IPv6 en inventario Ansible.
- **Fallos Reales de Socket, TLS 1.3 y Contenedor Detectados en Ola C:** Paso directo de `headersTimeout`/`requestTimeout`/`keepAliveTimeout`/`connectionsCheckingInterval` a `http.createServer(opts, fn)`; `maxCachedSessions: 0` en `buildConnector` TLS pinning (reanudación TLS 1.3); parametrización `user: '${PROXMOX_UID:-10001}:${PROXMOX_GID:-10001}'` en `docker-compose.yml`.

### Seguridad
- **Endurecimiento RBAC, OIDC, SSRF, Auditoría y Publicador (`REQ-061..REQ-068`, `REQ-079`):** Intersección `ROLE_MAX_SCOPES` en JWT/YAML; conector `undici` con DNS fijado, `readStreamBounded`, prevalidación JWT, cooldown de 30s y `stale-if-error` de 15m en `OidcJwksVerifier`; bloqueo SSRF IPv6 CIDR/6to4/Teredo/NAT64/TEST-NET-2/3; redactor ampliado (`41` subcadenas + `token` exacto + `11` regex); sumidero NDJSON asíncrono `O_APPEND|O_NOFOLLOW` + `mcp_proxmox_audit_errors_total`; validación al arranque de auth/CIDR/PEM/YAML, limitador de tasa acotado (`/healthz` exento), `PROXMOX_HTTP_TRUSTED_PROXIES`, `PROXMOX_HTTP_PUBLIC_ORIGIN`, `proxmox:audit` en `/metrics`, HSTS solo HTTPS y `closeAllConnections()`; endurecimiento de `scripts/publicar-mcp.sh` (eliminados `source .env` y exposición de tokens por CLI/env).

### Migración
- Consulta la **Guía de Migración `v1.x -> v2.0.0`** en `README.es.md`.

## [1.2.1] - 2026-12-22

### Seguridad y Endurecimiento (Ola 0 + Ola 1)
- **Arquitectura Acíclica (`ARQ-02`):** Se extrajeron `src/security/policy.ts`, `src/security/pagination.ts`, `src/security/ipv6Canonical.ts`, `src/security/httpSecurity.ts` y `src/runtime/securityState.ts`; se dividió `src/services/docsGrounding.ts` en `docsCatalog.ts`, `docsSchemaParser.ts` y `docsGrounding.ts`; `verify_topological_health.py --metrics` certificado en `EXIT=0` (`0` ciclos, `0` violaciones de frontera).
- **Safe Mode y Políticas Autoritativas (`SEG-02`, `SEG-03`, `SEG-04`):** Se firmaron `method`, `endpoint`, `bodySha256` y `nonce` atómico de un solo uso en planes HMAC (`>= 32` caracteres, `approvalCode` en tiempo constante, booleano real `rolledBack`), se consultan tags y blast radius autoritativamente desde `/config` de PVE y se endureció `readonlyGuard.ts` con decodificación 3x + `NFKC`.
- **TLS 1.3 Pinning, OIDC JWKS, JWT, HTTP y FileGuard (`SEG-05..SEG-09`):** Se corrigió el pinning real SHA-256 TLS con `undici` `buildConnector` (`src/proxmox/restClient.ts`, validado en integración HTTPS TLS 1.3 real sin mocks), se añadió estado singleton `OidcJwksVerifier` con cooldown de 30s/límite 256 KiB/SSRF DNS, RSA `>= 2048`/EC `prime256v1`/rechazo `crit`/`nbf` numérico, `fileGuard.ts` atómico con `O_RDONLY | O_NOFOLLOW` + `fstatSync`, IPv6 canónico 128-bit + CIDR IPv6, rate-limit HTTP (`429`), `Content-Type` (`415`), `413` limpio, timeouts anti-Slowloris, sink NDJSON `0600`, verificación `GET` de `dryRunTaskId` en Semaphore y healthchecks `/healthz` reales.
- **Cobertura Total y Seguridad LLM/MCP (`SEG-18`):** Se añadieron `tests/bats/scripts.bats` (`7/7` sobre `6/6` `scripts/*.sh` + gate `.env <= 0600`), `test/dast-audit.mjs`, `test/api_test.feature`, `test/load-test.mjs`, `tests/integration/realHttpsTlsAndOidc.int.test.ts`, gate Mode 1 `$0` Tool-Poisoning sobre `28/28` tools y `ai-evals/promptfooconfig.yaml` (`run_llm_red_team(mode="offline")` `5/5`). Certificado: `93/93` pruebas (`>= 95%` por archivo, `99.7%` líneas / `97.9%` ramas), `80.54%` Stryker MSI, `0` warnings ESLint, `0` hallazgos STIG/OWASP y FINOS CALM `8/7/3`.

## [1.2.0] - 2026-12-21

### Agregado
- **Grounding de Documentación Oficial Proxmox y Esquema REST (`REQ-033..REQ-037`):**
  - Se creó el extractor lineal sin `eval` para `apiSchema` (`src/services/docsGrounding.ts`, `83.63%` Stryker MSI) que indexa los esquemas oficiales REST de PVE (`pve.proxmox.com/pve-docs/api-viewer/apidoc.js`) y PBS (`pbs.proxmox.com/docs/api-viewer/apidoc.js`) con caché en memoria `24h`, cooldown negativo `5m`, coalescing en vuelo, deep-links canónicos, índice offline curado y lector HTML lineal.
  - Se añadió la guardia externa anti-SSRF (`src/security/externalFetch.ts`, `79.62%` / `80.49%` cov MSI) con HTTPS `:443`, allowlist estricto `pve.proxmox.com`/`pbs.proxmox.com`, `Accept-Encoding: gzip`, validación DNS anti-IP privada (IPv4/IPv6/mapeo hex), bloqueo de traversal (`NFKC`/3x-decode), límites de streaming (`<= 8 MiB` `apidoc.js`, `<= 2 MiB` HTML), redirecciones acotadas y bloqueo *fail-closed* bajo `PROXMOX_OFFLINE=true`.
  - Se amplió la superficie MCP (`26 -> 28` tools: `23` RO/plan/export + `5` mutaciones opt-in) añadiendo `proxmox_search_docs` y `proxmox_get_doc_topic` (`RO_OPEN_WORLD`, scope `proxmox:read`, los `5` perfiles) junto con `ProxmoxRestClient.getText()` para grounding *air-gap* contra el nodo PVE local `:8006/pve-docs/api-viewer/apidoc.js` (`source: 'local_node'`).
  - Se agregó la sonda `docs_reachable` (`true`/`false`/`skipped_offline`) a `mcp-proxmox-rest doctor --live` y se actualizó `assets/SKILL.md`.
- **Cierre Completo de Pirámide y Seguridad QA-11X Enterprise (`REQ-038..REQ-041`):**
  - Se inyectaron cabeceras OWASP OSHP (`SEC-08`: `Strict-Transport-Security`, `Content-Security-Policy`, `X-Content-Type-Options: nosniff`, `Referrer-Policy`, `X-Frame-Options`) en todas las respuestas Streamable HTTP y se expuso telemetría Prometheus RED `GET /metrics` autenticada en `src/mcp/httpTransport.ts` (`81.48%` MSI, bajando los hallazgos STIG/OWASP a `0`).
  - Se añadió el actualizador offline non-root Graphify AST (`scripts/actualizar-grafos-graphify.sh`, `100755`) y las fronteras arquitectónicas declarativas (`.agents/boundaries.json`).
  - Se incorporó el perfil de caos L12 (`docker-compose.chaos.yml`, `make qa-chaos`, `./scripts/qa.sh chaos`), fixtures trimodales L13 (`tests/fixtures/trimodalFixtures.ts`: `virgin`, `nominal`, `degraded`), suite de seguridad adversarial (`tests/adversarialSecurity.unit.ts`) y verificación smoke de tarball `.tgz` solo producción (`--prod`, cero `devDependencies`) en `Makefile` y `scripts/qa.sh`.
  - Se alineó la paridad `1.2.0` en `package.json`, `src/version.ts`, `server.json` (`28 tools`) y `architecture/mcp-proxmox-rest.calm.json` (`8/7/3` con `proxmox-docs-portal`).
- **Certificación QA-11X Enterprise (`v1.2.0`):** `41/41` requisitos EARS `PASS`, `84/84` pruebas en `21` suites (`99.89%` líneas / `97.87%` ramas / `99.65%` funciones), **`81.14%` Stryker MSI**, `0` warnings ESLint (`CC <= 5`), `0` hallazgos STIG/OWASP, `0` hallazgos Trivy HIGH/CRITICAL y FINOS CALM `8/7/3` verificado.

### Cambiado
- Se reemplazó la referencia obsoleta `ghcr.io/tecno-consultores/mcp-proxmox-rest:1.0.0` en `docker-compose.yml` por `mcp-proxmox-rest:local` acorde con la política 100% local Docker Regla Cero.
- Se actualizaron `SECURITY.md` y `SECURITY.es.md` para reflejar `v1.1.x (GA)`, PDM solo lectura (`:8443`), tag protegido `pinned`, `34` patrones de redacción y descubrimiento OIDC JWKS.

## [1.1.0] - 2026-12-20

### Agregado
- **Callbacks Safe Mode en Vivo por Defecto (`REQ-027`):** Se incorporó `src/proxmox/liveSafeMode.ts` y `ProxmoxRestClient.putJson`, cableados por defecto en `src/runtime/bootstrap.ts` (`safeModeCallbacksFactory`) para que `proxmox_apply_planned_change` ejecute snapshot previo de VM/LXC (o respaldo de configuración), mutaciones `POST`/`PUT` con polling UPID, verificación post-fix por `GET` y rollback automático, bloqueando *fail-closed* rutas en lista negra y destinos `pdm` de solo lectura.
- **Auditoría CIS Completa de 30 Directivas y Telemetría Profunda PVE/PBS (`REQ-028`):** Se creó `src/proxmox/liveCisCollector.ts` evaluando en vivo las `30` directivas canónicas PVE + PBS (HTTP `403` -> `FAIL_CLOSED` exacto), y se amplió `src/proxmox/liveCollector.ts` para recolectar discos/SMART, salud Ceph, snapshots de VMs/LXC, respaldos PBS, correlación automática PVE↔PBS en inventario y detección multi-componente de CVEs (`pve-manager`, `qemu`, `ceph`) desde `/nodes/{node}/apt/versions`.
- **Descubrimiento Remoto OIDC JWKS Multi-Tenant (`REQ-029`):** Se añadió `src/security/oidcJwks.ts`, `verifyJwtWithKey` / `extractJwtHeaderKid` en `src/security/jwtVerifier.ts` y `authenticateHttpRequestAsync` en `src/security/rbac.ts` + `src/mcp/httpTransport.ts` con verificación remota `ES256`/`RS256` por `kid`, caché acotada (`<= 3600s`), guardia HTTPS/SSRF, bloqueo *fail-closed* bajo `PROXMOX_OFFLINE=true` y metadatos RFC 9728 `authorization_servers`.
- **Proxmox Datacenter Manager (PDM) Solo Lectura y Playbooks Curados de Semaphore (`REQ-030`):** Soporte `kind: 'pdm'` en `src/config/inventory.ts` (puerto `8443`, rechazo *fail-closed* de `allow_writes: true`), esquema `PDMAPIToken` en `src/proxmox/restClient.ts`, descubrimiento RO en `src/proxmox/liveCollector.ts` y `4` playbooks curados de Semaphore por dominio CIS (`CURATED_SEMAPHORE_PLAYBOOKS`) en `src/services/remediationExport.ts`.
- **Subcomandos CLI de Producción (`REQ-031`):** `doctor` valida inventario `0600`, variables de secretos faltantes y sondeo HTTPS `--live`; `export-compliance` ejecuta auditoría CIS viva con respaldo `--offline-baseline`; `install-skill` copia `assets/SKILL.md` completo; y `completion` genera scripts ejecutables para `bash`, `zsh` y `fish`.
- **Official MCP Registry, Publicación 100% Docker Local y Fixtures de Paridad (`REQ-032`):** Manifiesto `server.json` (`io.github.tecno-consultores/mcp-proxmox-rest` `v1.1.0`), publicador 100% local en Docker Rule Zero `scripts/publicar-mcp.sh` (`pnpm publish` + `mcp-publisher v1.8.16` verificado por SHA-256, eliminando `.github/workflows/release.yml` para que todo despliegue sea estrictamente local sin workflows de despliegue en GitHub Actions ni GitLab CI), fixtures sanitizados PVE 8.3 / PBS 3.2 (`tests/fixtures/proxmoxFleetFixtures.ts`) y restauración de permisos `+x` (`100755`) en `scripts/*.sh`.
- **Certificación QA-11X Enterprise (`v1.1.0`):** `32/32` requisitos EARS `PASS`, `63/63` pruebas en `17` suites (`99.93%` líneas / `97.94%`+ ramas / `99.77%` funciones), **`80.63%` Stryker MSI** en `37` archivos mutados, `0` warnings ESLint (`CC <= 5`), `0` hallazgos Trivy HIGH/CRITICAL y CALM `v1.1.0` verificado.

## [1.0.0] - 2026-12-19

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
- **Oleada 2A Superficie MCP, RBAC/JWT y Streamable HTTP (`REQ-006`, `REQ-007`, `REQ-009`):**
  - Orquestador Docker Rule Zero sin dependencia de GNU `make` (`scripts/qa.sh`) integrado en `.github/workflows/qa-11x-pr.yml`.
  - Catálogo canónico de `26` tools (`21` RO/plan/export + `5` mutaciones opt-in *fail-closed*), `5` perfiles (`PROXMOX_TOOLSET_PROFILE`) y validador Zod `outputSchema` con salidas duales `content` + `structuredContent`.
  - Verificador local de JWT PEM (`ES256`/`RS256`, skew `<= 30s`), tokens RBAC `0600` y bearer estático (`>= 32` caracteres).
  - Servidor Streamable HTTP stateless (`POST /mcp`, `/healthz`, RFC 9728 `/.well-known/oauth-protected-resource`, lista blanca Host/CIDR).
- **Milestone 2 (Graduado — Oleada 2B Diagnóstico RO, CIS, CVEs, Drift, Blast Radius y Migración VMware, `REQ-011..REQ-016`):**
  - Guardia API RO de 5 barreras y paginación acotada `<= 100` (`src/proxmox/readonlyGuard.ts`).
  - Motor correlacionado 360 multi-clúster + PBS/snapshots/firewall/cargas (`src/services/diagnostics.ts`).
  - Benchmark canónico de `30` directivas PVE + PBS con `FAIL_CLOSED` estricto ante HTTP `403` (`src/services/cisAudit.ts`).
  - Matcher CVE offline + NIST NVD v2.0 opt-in bloqueado en `PROXMOX_OFFLINE=true` (`src/services/cveMatcher.ts`).
  - Detector de *drift* con normalización sin contadores volátiles, captura `0600`, SHA-256 y firma Ed25519 (`src/services/configDiff.ts`).
  - Clasificador de *blast-radius* N+1/quorum/Ceph (`LOW..DESTRUCTIVE`) y auditor de migración VMware → Proxmox (`src/services/blastRadius.ts`, `src/services/vmwareMigration.ts`, `src/mcp/roHandlers.ts`).
- **Milestones 3 y 4 (Graduados — Oleada 3 Safe Mode, Semaphore REST, SARIF 2.1.0, 9 Subcomandos CLI y Certificación `v1.0.0`, `REQ-017..REQ-020`):**
  - Motor de remediación *fail-closed* con triple bloqueo Safe Mode (`src/proxmox/safeMode.ts`, `src/mcp/wave3Handlers.ts`), planes firmados HMAC-SHA256 `<= 300s`, modos `auto|elicitation-required|code-only`, protección por tags (`prod`/`protected`/`quorum`/`pinned`), aviso IaC OpenTofu `bpg/proxmox`, snapshot previo, verificación post-fix y rollback automático.
  - Exportación de inventario dinámico Ansible, playbook curado y HCL `bpg/proxmox` (`src/services/remediationExport.ts`).
  - Conector HTTPS REST opt-in hacia `ansible-semaphore-compose` (`src/semaphore/client.ts`) exigiendo `SEMAPHORE_ALLOWED_TEMPLATE_IDS` y recibo `--check` (`dry_run_task_id`) previo a `apply`.
  - Exportación local `0600` **SARIF 2.1.0** (`SEC-06` redactado, compatible con `ops-11x`/`qa-11x-hub`) + Bundle de Federación Ops/HostGrid v1 con `.sha256` (`src/services/complianceExport.ts`).
  - CLI completa de `9` subcomandos (`serve`, `doctor`, `init-inventory`, `install-skill`, `mcp-config`/`print-config`, `export-compliance`, `completion`, `upgrade`, `uninstall`), skill empaquetado `<20KB` `assets/SKILL.md` y `Dockerfile` multi-etapa non-root UID `10001`.
- **Runtime en Vivo GA (`SPEC-V101-LIVE-RUNTIME`, `REQ-021..REQ-026`):**
  - Soporte `POST`/`PUT`/`DELETE` JSON en `ProxmoxRestClient` y poller acotado de tareas UPID con logs redactados (`src/proxmox/restClient.ts`, `src/proxmox/upidPoller.ts`).
  - Colector HTTPS REST vivo para Proxmox VE 8/9 y PBS 3/4 con pool de clientes `TargetClientPool`, detección HTTP `403` -> `FAIL_CLOSED` en CIS y consulta de tareas (`src/proxmox/liveCollector.ts`).
  - Cableado completo **`26/26`** tools MCP sin stubs `NOT_CONFIGURED` (`src/mcp/liveRoHandlers.ts`, `src/mcp/liveMutationHandlers.ts`, `src/runtime/bootstrap.ts`), arranque real `serve --stdio` (`StdioServerTransport`) y `serve --http` (`createStreamableHttpServer` *fail-closed* sin autenticación) en `src/cli.ts`, hoja única `src/version.ts`, despliegue hardened `docker-compose.yml` + `.env.example` y workflow `.github/workflows/release.yml` (GHCR + npm provenance).
  - Certificación completa `v1.0.0` GA QA-11X Enterprise en Docker offline: `26/26` requisitos EARS `PASS`, `54/54` pruebas en `15` suites (`99.95%` líneas / `98.42%` ramas / `100%` funciones), **`81.26%` Stryker MSI** (`2862` eliminados / `43` timeout en `34` archivos mutados), `0` warnings ESLint (`CC <= 5`), `0` hallazgos Trivy HIGH/CRITICAL y CALM `7/6/3` verificado.

[Unreleased]: https://github.com/tecno-consultores/mcp-proxmox-rest/compare/v2.3.2...HEAD
[2.3.2]: https://github.com/tecno-consultores/mcp-proxmox-rest/compare/v2.3.1...v2.3.2
[2.3.1]: https://github.com/tecno-consultores/mcp-proxmox-rest/compare/v2.3.0...v2.3.1
[2.3.0]: https://github.com/tecno-consultores/mcp-proxmox-rest/compare/v2.2.0...v2.3.0
[2.2.0]: https://github.com/tecno-consultores/mcp-proxmox-rest/compare/v2.1.0...v2.2.0
[2.1.0]: https://github.com/tecno-consultores/mcp-proxmox-rest/compare/v2.0.0...v2.1.0
[2.0.0]: https://github.com/tecno-consultores/mcp-proxmox-rest/compare/v1.2.1...v2.0.0
[1.2.1]: https://github.com/tecno-consultores/mcp-proxmox-rest/compare/v1.2.0...v1.2.1
[1.2.0]: https://github.com/tecno-consultores/mcp-proxmox-rest/compare/v1.1.0...v1.2.0
[1.1.0]: https://github.com/tecno-consultores/mcp-proxmox-rest/compare/v1.0.0...v1.1.0
[1.0.0]: https://github.com/tecno-consultores/mcp-proxmox-rest/releases/tag/v1.0.0
