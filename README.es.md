<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (C) 2026 Tecno Consultores -->

# `@sinfallas/mcp-proxmox-rest`

> 🌐 **Idioma:** [🇬🇧 Read in English](README.md) · **Español**

Servidor standalone zero-trust de Model Context Protocol (MCP) y gestor de ciclo de vida CLI para flotas **Proxmox VE 8.x/9.x**, **Proxmox Backup Server (PBS) 3.x/4.x** y **Proxmox Datacenter Manager (PDM 1.0 GA, federación solo lectura)** sobre APIs HTTPS REST nativas (`/api2/json`) — **cero SSH**, **cero bases de datos externas**, **cero Ansible embebido**.

Hermano arquitectónico de [`@sinfallas/mcp-mikrotik-rest`](https://github.com/tecno-consultores/mcp-mikrotik-rest), diseñado para interoperar limpiamente con [`qa-11x`](https://github.com/tecno-consultores/qa-11x), [`ops-11x`](https://github.com/tecno-consultores/ops-11x), [`HostGrid`](https://github.com/tecno-consultores/HostGrid) y [`ansible-semaphore-compose`](https://github.com/tecno-consultores/ansible-semaphore-compose).

---

## Estado (`v3.2.0` — Certificado QA-11X Enterprise)

Los `135` requisitos EARS (`REQ-001..REQ-135`, con el deploy CI de `REQ-025` reemplazado por [ADR-0006](docs/adr/0006-local-docker-publishing-only.md) / `REQ-032`) y las **`30/30` herramientas MCP activas** (`24` RO/planificación/exportación/documentación incl. `proxmox_export_guest_blueprint` según [ADR-0010](docs/adr/0010-guest-blueprints-and-predelete-tombstones.md) + `6` mutaciones Safe Mode v2 opt-in incluyendo aprovisionamiento curado LXC/QEMU con `export_manifest` bajo demanda) están implementadas, conectadas a recolectores HTTPS REST PVE/PBS/PDM 1.0 GA verificados contra esquemas reales, **Safe Mode v2 / `PlanStore` v3** (`plan_id` vinculado a dominio y principal, código de aprobación `stderr` Base32 de 128 bits / 26 caracteres con bloqueo tras 3 intentos, HTTP estrictamente `code-only`, lista blanca `Origin`, rollback config-only de firewall en 3 niveles con `digest` refrescado y aborto ante ediciones concurrentes, soporte de CA privada corporativa `tls_ca_file` + pinning IP DNS, parseo estricto fail-closed de variables de entorno, `PROXMOX_BASELINE_DIR` / `PROXMOX_MANIFEST_DIR` + verificación Ed25519 de deriva por guest, comparador `dpkg` completo + NVD v2.0 real, federación multi-clúster PDM 1.0 GA en solo lectura, colectores segmentados multi-nodo fail-loud), runtime Docker de producción `node:24-slim` fijado por digest, pirámide real de pruebas de 4 capas y Stryker en 3 shards (`33` módulos críticos, `MSI >= 80%` global y por archivo).

- **Documentación Técnica en Vivo (`docs-11x`):** [docs-11x.tecnoconsultores.net/es/proxmox-mcp/](https://docs-11x.tecnoconsultores.net/es/proxmox-mcp/) ([EN](https://docs-11x.tecnoconsultores.net/proxmox-mcp/))
- **Plano de Arquitectura:** [docs/architecture/mcp-proxmox-rest-architecture.es.md](docs/architecture/mcp-proxmox-rest-architecture.es.md) ([EN](docs/architecture/mcp-proxmox-rest-architecture.md))
- **Índice de Especificaciones EARS (`REQ-001..REQ-135`):** [docs/specs/README.md](docs/specs/README.md) · Última: [v320-guest-blueprints-and-predelete-tombstones.spec.md](docs/specs/features/v320-guest-blueprints-and-predelete-tombstones.spec.md)
- **Modelo de Fronteras de Confianza FINOS CALM (`13` nodos / `12` relaciones / `3` controles):** [architecture/mcp-proxmox-rest.calm.json](architecture/mcp-proxmox-rest.calm.json)
- **Registros de Decisión de Arquitectura (`0001..0010`):** [ADR-0001](docs/adr/0001-record-architecture-decisions.md) · [ADR-0002](docs/adr/0002-rest-only-core-and-optin-semaphore-connector.md) · [ADR-0003](docs/adr/0003-oidc-jwks-authentication.md) · [ADR-0004](docs/adr/0004-live-collectors-and-capture-parity.md) · [ADR-0005](docs/adr/0005-docs-grounding-egress-allowlist.md) · [ADR-0006](docs/adr/0006-local-docker-publishing-only.md) · [ADR-0007](docs/adr/0007-safe-mode-v2-plan-store-and-elicitation.md) · [ADR-0008](docs/adr/0008-stryker-scope-and-compose-e2e.md) · [ADR-0009](docs/adr/0009-curated-guest-provisioning-over-rest-api.md) · [ADR-0010](docs/adr/0010-guest-blueprints-and-predelete-tombstones.md)
- **Despliegue en Producción y Registro MCP (100% Docker Local):** [server.json](server.json) · [docker-compose.yml](docker-compose.yml) · [.env.example](.env.example) · [Dockerfile](Dockerfile) · [Publicador Docker Local](scripts/publicar-mcp.sh)
- **Gobernanza y Contribución:** [TESTING.es.md](TESTING.es.md) · [SECURITY.es.md](SECURITY.es.md) · [ROADMAP.es.md](ROADMAP.es.md) · [CHANGELOG.es.md](CHANGELOG.es.md) · [CONTRIBUTING.md](CONTRIBUTING.md)

---

## Inicio Rápido

### 1. Cliente MCP Local `stdio` (`npx`)

```bash
# 1. Generar un inventario inicial chmod 0600 (nunca guarda secretos en texto plano)
mkdir -p ~/.config/mcp-proxmox-rest
npx -y @sinfallas/mcp-proxmox-rest init-inventory --output ~/.config/mcp-proxmox-rest/proxmox.yaml

# 2. Validar permisos, variables de entorno, conectividad real y disponibilidad de actualización en npm
export PROXMOX_INVENTORY_FILE="$HOME/.config/mcp-proxmox-rest/proxmox.yaml"
export PVE_PROD_01_SECRET="tu-secreto-api-token-pve"
npx -y @sinfallas/mcp-proxmox-rest doctor --live

# 3. Imprimir configuración lista para pegar en tu cliente MCP (Claude Code, Cursor, Antigravity, Gemini CLI, Codex)
npx -y @sinfallas/mcp-proxmox-rest mcp-config
```

La ejecución sin argumentos y sin TTY (`npx -y @sinfallas/mcp-proxmox-rest`) o con `serve --stdio` inicia automáticamente el transporte stdio MCP. La invocación interactiva en TTY imprime la ayuda y termina con código `0` (`QA-CLI-TTY-01`).

### 2. Streamable HTTP Endurecido con Docker Compose

```bash
cp .env.example .env && chmod 0600 .env
mkdir -p config && touch config/proxmox.yaml && chmod 0600 config/proxmox.yaml

# Configura la autenticación HTTP en .env (ej. PROXMOX_HTTP_TOKEN >= 32 caracteres, YAML RBAC, JWT PEM u OIDC JWKS)
# y la propiedad estricta 0600 de fileGuard (/config se monta en solo lectura):
# Genera la plantilla en el host vía stdout y luego ejecuta chown 10001:10001 config/proxmox.yaml
# O define PROXMOX_UID=$(id -u) y PROXMOX_GID=$(id -g) en .env.
docker compose run --rm mcp-proxmox-rest init-inventory > config/proxmox.yaml && chmod 0600 config/proxmox.yaml
docker compose up -d
curl -fsS http://127.0.0.1:8787/healthz
```

---

## Referencia de Variables de Entorno

| Variable | Por Defecto | Descripción |
| :--- | :--- | :--- |
| `PROXMOX_INVENTORY_FILE` | *(vacío)* | Ruta al inventario YAML/JSON `chmod 0600` (no symlink) referenciando secretos por `token_secret_env` (opcional `tls_ca_file`). |
| `PROXMOX_CONFIG_HOST_DIR` | `./config` | Directorio del host montado en solo lectura en `/config` en `docker-compose.yml` (archivos `chmod 0600`). |
| `PROXMOX_TOOLSET_PROFILE` | `sre-ro` | Perfil acotado de herramientas: `sre-ro` (15), `secops-audit` (12), `pbs-backup` (10), `vmware-migration` (13), `full` (29). |
| `PROXMOX_ALLOW_WRITES` | `false` | Candado global de mutaciones (Candado 1/3). Parseo booleano estricto (`EXIT_CONFIG` ante valores inválidos). |
| `PROXMOX_APPROVAL_MODE` | `code-only` | Compuerta Safe Mode v2: `code-only` (Base32 128 bits / 26 caracteres a `stderr`; **único modo en HTTP stateless**), `elicitation-required` (**solo stdio**) o `auto` (**solo stdio**). |
| `PROXMOX_STDIO_SCOPES` | `proxmox:read,proxmox:audit` | Scopes RBAC del principal sintético local stdio (añade `proxmox:mutate` / `proxmox:semaphore` explícitamente si mutas). |
| `PROXMOX_PLAN_SIGNING_SECRET` | *(efímero en RO)* | Secreto HMAC-SHA256 obligatorio (`>= 32` caracteres) cuando `PROXMOX_ALLOW_WRITES=true`. |
| `PROXMOX_BASELINE_DIR` | *(ninguno)* | Directorio de confinamiento para `proxmox_diff_config` (líneas base, `.sha256` y claves Ed25519; se exige al menos `PROXMOX_BASELINE_DIR` o `PROXMOX_MANIFEST_DIR`). |
| `PROXMOX_MANIFEST_DIR` | `${PROXMOX_EXPORT_DIR}/manifests` | Directorio dedicado confinado por `realpath` para blueprints de guests, manifiestos de aprovisionamiento y tombstones `pre_delete` en `0600` + `.sha256` (`O_EXCL`, `v3.1.0`). |
| `PROXMOX_EXPORT_DIR` | `$XDG_STATE_HOME/mcp-proxmox-rest/exports` | Directorio base confinado por `realpath` para exportaciones locales `0600` SARIF 2.1.0 y Federation Bundle. |
| `PROXMOX_OFFLINE` | `false` | Modo air-gap: bloquea todo egreso HTTPS externo (NVD, OIDC JWKS remoto, docs públicos Proxmox, registro npm). |
| `PROXMOX_NVD_ENABLED` | `false` | Activa opcionalmente consultas NIST NVD v2.0 vía `safeExternalFetch` (`services.nvd.nist.gov/rest/json/cves/2.0`). |
| `PROXMOX_NVD_API_KEY` | *(ninguno)* | Clave opcional de NIST NVD API v2.0 enviada como cabecera `apiKey` cuando `PROXMOX_NVD_ENABLED=true`. |
| `PROXMOX_TASK_TIMEOUT_MS` | `600000` | Tiempo de espera estricto fail-closed para UPID en ms (mínimo `180000`; `EXIT_CONFIG` si no es entero; cero rollback en timeout). |
| `PROXMOX_ALLOWED_CIDRS` | *(ninguno)* | Lista separada por comas de CIDRs/hosts IPv4/IPv6 permitidos para PVE/PBS/PDM/Semaphore/OIDC (guardia SSRF con pinning DNS). |
| `PROXMOX_HTTP_HOST` | `127.0.0.1` | Dirección de escucha Streamable HTTP (`0.0.0.0` dentro del contenedor Compose). |
| `PROXMOX_HTTP_PORT` | `8787` | Puerto de escucha Streamable HTTP (`0..65535`). |
| `PROXMOX_HTTP_TOKEN` | *(ninguno)* | Token Bearer estático (`>= 32` caracteres) para Streamable HTTP. |
| `PROXMOX_RBAC_TOKENS_FILE` | *(ninguno)* | Archivo YAML `chmod 0600` con tokens RBAC multiprincipal (techo `ROLE_MAX_SCOPES` aplicado). |
| `PROXMOX_JWT_PUBLIC_KEY_FILE` | *(ninguno)* | Clave pública PEM SPKI `chmod 0600` (`ES256` P-256 o `RS256` `>= 2048` bits) para JWT local. |
| `PROXMOX_OIDC_JWKS_URL` | *(ninguno)* | Endpoint HTTPS remoto OIDC JWKS (DNS fijado, tope 256 KiB, cooldown 30s, `stale-if-error` 15m). |
| `PROXMOX_JWT_ISSUER` | *(ninguno)* | Claim `iss` esperado (obligatorio con PEM o OIDC JWKS). |
| `PROXMOX_JWT_AUDIENCE` | *(ninguno)* | Claim `aud` esperado (obligatorio con PEM o OIDC JWKS). |
| `PROXMOX_JWT_ALG` | *(auto)* | Algoritmo JWT fijado opcional (`ES256` o `RS256`). |
| `PROXMOX_HTTP_ALLOWED_HOSTS` | `127.0.0.1,localhost,[::1]` | Lista blanca fail-closed de cabeceras HTTP `Host` y `Origin` (nombres de host sin puerto, normalizados). |
| `PROXMOX_HTTP_ALLOWED_CIDRS` | *(ninguno)* | Lista blanca opcional de CIDRs IPv4/IPv6 de clientes HTTP. |
| `PROXMOX_HTTP_TRUSTED_PROXIES` | *(ninguno)* | Lista blanca opcional de CIDRs de proxies confiables para leer `X-Forwarded-For`. |
| `PROXMOX_HTTP_PUBLIC_ORIGIN` | *(derivado)* | Origen público explícito (ej. `https://mcp-proxmox.internal`) para metadatos RFC 9728 y HSTS solo HTTPS. |
| `PROXMOX_HTTP_AUDIT_LOG_FILE` | *(ninguno)* | Log de auditoría NDJSON `chmod 0600` asíncrono vía `O_APPEND\|O_NOFOLLOW`. |
| `PROXMOX_UID` / `PROXMOX_GID` | `10001` / `10001` | Override UID/GID no-root en `docker-compose.yml` (`Dockerfile` usa `USER 10001:10001` por defecto). |
| `SEMAPHORE_URL` | *(ninguno)* | URL base HTTPS opcional de `ansible-semaphore-compose`. |
| `SEMAPHORE_API_TOKEN` | *(ninguno)* | Token API REST de Semaphore (estrictamente en memoria). |
| `SEMAPHORE_PROJECT_ID` | `1` | ID de proyecto en Semaphore para plantillas curadas. |
| `SEMAPHORE_ALLOWED_TEMPLATE_IDS` | *(vacío)* | Lista blanca de IDs enteros positivos de plantilla permitidos en Semaphore. |
| `SEMAPHORE_TLS_CA_FILE` | *(ninguno)* | Archivo PEM `chmod 0600` de CA corporativa privada confiada al conectar con `SEMAPHORE_URL`. |

---

## Referencia CLI y Códigos de Salida

```text
mcp-proxmox-rest [--help | --version]
mcp-proxmox-rest serve [--stdio | --http --host <ip> --port <n>] [--check]
mcp-proxmox-rest doctor [--live] [--offline]
mcp-proxmox-rest init-inventory [--output <path>] [--force]
mcp-proxmox-rest install-skill [--dir <path>]
mcp-proxmox-rest mcp-config | print-config
mcp-proxmox-rest export-compliance --output-dir <dir> [--target <id>] [--offline-baseline]
mcp-proxmox-rest completion <bash|zsh|fish>
mcp-proxmox-rest upgrade | uninstall
```

> `doctor --live` verifica la conectividad de objetivos Proxmox, el portal de documentación oficial y la disponibilidad de nuevas versiones en npm (`update_check` vía `https://registry.npmjs.org/@sinfallas/mcp-proxmox-rest/latest` con guardia SSRF, incluso sin `PROXMOX_INVENTORY_FILE`). Usa `--offline` o `PROXMOX_OFFLINE=true` para cero egreso externo (`skipped_offline`).

| Código | Constante | Significado |
| :-: | :--- | :--- |
| `0` | `EXIT_SUCCESS` | Ejecución correcta (incluyendo `--help`, `--version` y ayuda en TTY interactivo). |
| `2` | `EXIT_CONFIG` | Flag/puerto inválido, inventario/YAML/CIDR/JWT malformado o secreto de firma ausente. |
| `4` | `EXIT_TRANSPORT` | Error de red, TLS, espera de UPID o transporte REST remoto. |
| `6` | `EXIT_GUARDRAIL` | Violación de guardia de seguridad (permiso distinto de `0600`, escape symlink, bloqueo SSRF/offline, denegación RBAC/Safe Mode, flag de secreto en texto plano). |

---

## Catálogo de 30 Herramientas (`24` RO/Plan/Export + `6` Mutaciones Opt-In)

Consulta la tabla detallada de perfiles, scopes y contratos en [README.md](README.md#30-tool-catalog-24-roplanexport--6-opt-in-mutations) y [docs/architecture/mcp-proxmox-rest-architecture.es.md](docs/architecture/mcp-proxmox-rest-architecture.es.md):

- **24 herramientas RO / Planificación / Exportación / Documentación:** (`23` activas por defecto bajo `proxmox:read,proxmox:audit` + `proxmox_plan_remediation` que exige scope `proxmox:mutate`): descubrimiento multi-clúster (`proxmox_list_targets`), salud y diagnóstico 360 (`proxmox_get_cluster_health`, `proxmox_inspect_storage_and_ceph`, `proxmox_inspect_workloads`, `proxmox_inspect_network_and_firewall`, `proxmox_inspect_ha_and_replication`, `proxmox_run_360_diagnostics`, `proxmox_query_readonly`, `proxmox_get_task_logs`), respaldo PBS (`proxmox_inspect_pbs_datastores`, `proxmox_audit_backup_coverage`, `proxmox_inspect_snapshots_and_orphans`), seguridad y cumplimiento (`proxmox_run_cis_audit`, `proxmox_check_fleet_cves`, `proxmox_diff_config`, `proxmox_export_compliance_sarif`, `proxmox_export_guest_blueprint` [`proxmox:read`; `write_file=true` exige `proxmox:audit` o `proxmox:mutate`]), gobernanza y migración (`proxmox_evaluate_change_blast_radius`, `proxmox_audit_vmware_migration`, `proxmox_plan_remediation` [`proxmox:mutate`], `proxmox_export_remediation_bundle`, `proxmox_semaphore_list_templates`) y documentación oficial (`proxmox_search_docs`, `proxmox_get_doc_topic`).
- **6 herramientas de acción fail-closed (triple candado):** `proxmox_apply_planned_change`, `proxmox_manage_snapshot`, `proxmox_trigger_backup_or_verify`, `proxmox_live_migrate_workload`, `proxmox_provision_guest` (`proxmox:mutate`) y `proxmox_semaphore_run_template` (`proxmox:semaphore`).

> **Nota sobre PDM (`kind: 'pdm'`):** La federación multi-clúster en solo lectura de Proxmox Datacenter Manager 1.0 GA (`:8443`, `PDMAPIToken`) cubre remotos, nodos, cargas, storages, datastores PBS, Ceph y SDN manteniendo un rechazo permanentemente fail-closed ante cualquier intento de escritura (`allow_writes: false`).

---

## Guía de Migración (`v2.x -> v3.0.0`)

1. **Modo de Aprobación HTTP Stateless y Lista Blanca `Origin` (`REQ-106`):**
   - En Streamable HTTP **solo se acepta `PROXMOX_APPROVAL_MODE=code-only`**; tanto `auto` como `elicitation-required` fallan cerrados al arrancar con `EXIT_CONFIG (2)`.
   - Cualquier cabecera `Origin` fuera de `PROXMOX_HTTP_ALLOWED_HOSTS` / `PROXMOX_HTTP_PUBLIC_ORIGIN` recibe HTTP `403 FORBIDDEN_ORIGIN`.
2. **`PlanStore` v3: Scope `proxmox:mutate`, Códigos de 128 bits y Bloqueo (`REQ-107`):**
   - `proxmox_plan_remediation` requiere ahora scope **`proxmox:mutate`** (no accesible a `viewer`/`secops`).
   - Los códigos fuera de banda en `stderr` son ahora Base32 de 128 bits (26 caracteres `XXXX-XXXX-XXXX-XXXX-XXXX-XXXX-XX`); los planes quedan vinculados a `(domain, principalId)` y se invalidan tras 3 intentos fallidos.
3. **`target_id` Obligatorio en Semaphore `apply` (`REQ-108`):**
   - `proxmox_semaphore_run_template` con `mode="apply"` (`dry_run=false`) exige `target_id` explícito apuntando a un objetivo del inventario con `allow_writes: true`.
4. **`PROXMOX_BASELINE_DIR` Obligatorio y Ruta XDG de Exportación (`REQ-109`):**
   - `proxmox_diff_config` falla cerrado si no se define `PROXMOX_BASELINE_DIR`; la verificación Ed25519 exige ambos archivos (`signature_file_path` y `ed25519_public_key_path`).
   - `PROXMOX_EXPORT_DIR` usa ahora `$XDG_STATE_HOME/mcp-proxmox-rest/exports` (`~/.local/state/mcp-proxmox-rest/exports`) por defecto.
5. **Parseo Estricto Fail-Closed de Variables de Entorno (`REQ-110`):**
   - Booleanos inválidos (`PROXMOX_ALLOW_WRITES=yes`), puertos (`PROXMOX_HTTP_PORT=abc`), `PROXMOX_APPROVAL_MODE`, `PROXMOX_TASK_TIMEOUT_MS`, `SEMAPHORE_PROJECT_ID` y `SEMAPHORE_ALLOWED_TEMPLATE_IDS` fallan cerrados con `EXIT_CONFIG (2)`.
6. **Prioridad de `sub` en JWT, Lista Blanca `typ` y Montaje `/config` en Docker Compose (`REQ-111`, `REQ-112`):**
   - `principalId` en JWT prioriza `sub` inmutable sobre `preferred_username`; se rechazan tokens con `typ` no permitido (`secevent+jwt`).
   - `docker-compose.yml` monta ahora `${PROXMOX_CONFIG_HOST_DIR:-./config}:/config:ro` (reemplazando `PROXMOX_INVENTORY_HOST_PATH`). `GET /healthz` local loopback (con `Host` loopback y sin `X-Forwarded-For`/`Forwarded`) sigue respondiendo `200` bajo `ALLOWED_HOSTS`/`CIDRS` restringidos.
7. **Entrypoint de Librería Limpio y Precisión de Dominio (`REQ-113..REQ-119`):**
   - `src/index.ts` no ejecuta efectos secundarios al importarse y exporta `PlanStore`, `SingleUseNonceStore`, `HttpSlidingWindowRateLimiter`, `createNdjsonAuditSink` y `RuntimeSecurityState`; la CLI reside en `dist/cli.js`.
   - `proxmox_get_doc_topic` rechaza `product: "all"`; `proxmox_audit_vmware_migration` valida campos base en Zod; `proxmox_provision_guest` rechaza `ip: "auto"` en IPv4 y valida discos grow-only en pre-vuelo; `proxmox_check_fleet_cves` interpreta rangos `cpeMatch` reales de NVD v2.0 con comparador `dpkg` completo.

---

## Guía de Migración (`v1.x -> v2.0.0`)

1. **Safe Mode v2 (solo `plan_id`, sin `signed_plan` ni `explicit_approved`):**
   - `proxmox_plan_remediation` ya no devuelve `approvalCode` ni `signatureHex` al LLM; envía únicamente `plan_id` a `proxmox_apply_planned_change`.
   - En `PROXMOX_APPROVAL_MODE=code-only` (por defecto), lee el código Base32 de 128 bits desde `stderr` del servidor y pásalo en `approval_code`.
   - En `PROXMOX_APPROVAL_MODE=elicitation-required`, se eliminó `explicit_approved`; el cliente debe soportar `elicitInput` MCP (de lo contrario devuelve `APPROVAL_UNAVAILABLE`).
   - `PROXMOX_APPROVAL_MODE=auto` está prohibido en Streamable HTTP (`EXIT_CONFIG`).
2. **Scopes de Mínimo Privilegio en Stdio (`PROXMOX_STDIO_SCOPES`):**
   - Stdio ahora usa un principal sintético con `proxmox:read,proxmox:audit` por defecto. Si deseas ejecutar mutaciones intencionalmente por stdio, añade explícitamente `proxmox:mutate` (y `proxmox:semaphore` para Semaphore).
3. **SARIF en Servidor y Confinamiento (`PROXMOX_EXPORT_DIR`):**
   - `proxmox_export_compliance_sarif` calcula el reporte CIS en servidor (parámetro `cis_report` eliminado) y confina las escrituras dentro de `PROXMOX_EXPORT_DIR`.
4. **NVD Opt-In (`PROXMOX_NVD_ENABLED`):**
   - El enriquecimiento en vivo con NVD v2.0 viene **desactivado por defecto** (`PROXMOX_NVD_ENABLED=false`). Activa `PROXMOX_NVD_ENABLED=true` si deseas consultas externas además del catálogo offline.
5. **Sidecar `.sha256` Obligatorio en `proxmox_diff_config`:**
   - Si falta el archivo `.sha256` adyacente a una línea base, la comparación falla en modo fail-closed.
6. **Esquemas Zod Estrictos por Herramienta y Parámetros `snake_case` en Semaphore:**
   - Se rechaza cualquier campo desconocido. `proxmox_semaphore_run_template` usa `template_id` y `dry_run_task_id`.
7. **Eliminación de Exports Obsoletos:**
   - Se eliminaron `createWave2BRoHandlers` (`src/mcp/roHandlers.ts`) y `EXIT_RUNTIME`; usa `createLiveRoHandlers` / `createFullRuntimeHandlers`.

## Licencia

MIT — Copyright (C) 2026 Tecno Consultores. Consulta [LICENSE](LICENSE).
