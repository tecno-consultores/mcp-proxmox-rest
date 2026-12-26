<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (C) 2026 Tecno Consultores -->

# Plano de Arquitectura — `@sinfallas/mcp-proxmox-rest` (`v2.3.1`)

> 🌐 **Idioma:** [🇬🇧 Read in English](mcp-proxmox-rest-architecture.md) · **Español**

**Estado:** `IMPLEMENTED_V2_3_1` (Certificado QA-11X Enterprise — ver [ADRs 0001–0009](../adr/0001-record-architecture-decisions.md), [FINOS CALM](../../architecture/mcp-proxmox-rest.calm.json) e [Índice de Specs EARS](../specs/README.md))  
**Paquete y Distribución:** `@sinfallas/mcp-proxmox-rest` (`npx -y @sinfallas/mcp-proxmox-rest`, licencia MIT)  
**Runtime Objetivo:** TypeScript 5.9+ · Node.js `>= 20.19.0` · `pnpm` · Cero BD externa · Cero SSH  
**Hermano Arquitectónico:** [`@sinfallas/mcp-mikrotik-rest`](https://github.com/tecno-consultores/mcp-mikrotik-rest)

---

## 1. Propósito y Posicionamiento en el Ecosistema

`@sinfallas/mcp-proxmox-rest` es un servidor Model Context Protocol (MCP) standalone zero-trust y gestor CLI para flotas **Proxmox VE 8.x/9.x**, **Proxmox Backup Server (PBS) 3.x/4.x** y **Proxmox Datacenter Manager (PDM, solo lectura experimental)** sobre sus APIs HTTPS REST nativas (`/api2/json`).

En lugar de wrappers CRUD masivos de 200+ herramientas, ofrece **29 herramientas SRE orientadas a intención** (`23` de solo lectura/planificación/exportación/documentación + `6` de acción fail-closed bajo Safe Mode v2 incluyendo aprovisionamiento curado LXC/QEMU) agrupadas en **5 perfiles acotados**.

### Matriz del Ecosistema Tecno Consultores (Cero Solapamiento)

| Dominio | MCP Zero-Trust Standalone | Plano de Control / Ejecutor |
| :--- | :--- | :--- |
| **Código y SDLC** | `@sinfallas/mcp-qa-11x` (`qa-11x`) | `qa-11x-hub` |
| **IaC y Compuertas de Entrega** | `@sinfallas/mcp-ops-11x` (`ops-11x`, `8/8` RO congelado) | `opentofu-all-in-one` + `ansible-semaphore-compose` |
| **Flota de Red (MikroTik)** | `@sinfallas/mcp-mikrotik-rest` (`29` herramientas, 0 SSH) | `RoSGrid` |
| **Flota SO Linux** | *(federación SARIF 2.1.0)* | `HostGrid` (agente pull estático Go, CVEs offline, parches) |
| **Flota de Virtualización (Proxmox)** | **`@sinfallas/mcp-proxmox-rest` (`29` herramientas, 0 SSH)** | **API REST oficial PVE/PBS + `HostGrid`** |

---

## 2. Seis Leyes Constitucionales

| Ley | Invariante No Negociable |
| :--- | :--- |
| **`PVE-ZERO-SSH-01`** | Comunicación estrictamente por APIs HTTPS REST (PVE `:8006`, PBS `:8007`, PDM experimental RO `:8443`, API REST opt-in Semaphore). Cero clientes SSH, cero `ansible-core` embebido, cero BD externa. |
| **`PVE-READONLY-DEFAULT-01`** | Arranque en solo lectura (`PROXMOX_ALLOW_WRITES=false`). Las `6` herramientas de mutación requieren los TRES candados en stdio (`PROXMOX_STDIO_SCOPES`) y HTTP (intersección `ROLE_MAX_SCOPES`): opt-in global + `allow_writes: true` por objetivo + scope `proxmox:mutate` / `proxmox:semaphore`. |
| **`PVE-SAFEMODE-MUTATE-01`** | Safe Mode v2 guarda planes firmados HMAC (`method`, `endpoint`, `bodySha256`, `guest`, `nonce`) en servidor dentro de `PlanStore` (`<= 256`, `TTL <= 300s`, un solo uso). Aprobación por código Base32 de 128 bits fuera de banda en `stderr` (`code-only`) o `elicitInput` MCP real (`elicitation-required`); `auto` está prohibido en HTTP. Etiquetas protegidas bloquean por defecto; `UPID_TIMEOUT` devuelve `applied: 'unknown'` sin rollback destructivo automático. |
| **`PVE-ZERO-CLEARTEXT-SECRETS-01`** | El inventario (`chmod 0600`, `O_RDONLY \| O_NOFOLLOW`) guarda solo nombres de variable (`token_secret_env`). Las claves SSH permanecen en Semaphore Vault. `41` subcadenas de claves sensibles + clave exacta `token` + `11` regex limpian todas las salidas, errores, logs y exportaciones. |
| **`PVE-IAC-DRIFT-AWARE-01`** | Las cargas con etiquetas OpenTofu/Terraform (`managed-by:opentofu`, `terraform`, `iac`) generan advertencias de deriva y snippets HCL `bpg/proxmox` antes de mutar vía API. |
| **`PVE-TOKEN-ECONOMY-01`** | Superficie compacta (`29` herramientas), `5` perfiles acotados, esquemas Zod estrictos por herramienta, paginación `limit <= 100`, topes de streaming (`readStreamBounded`) y documentación oficial PVE/PBS `apidoc.js`. |

---

## 3. Arquitectura de Fronteras de Confianza (`FINOS CALM 12/11/3`)

Consulta el modelo validado por máquina en [`architecture/mcp-proxmox-rest.calm.json`](../../architecture/mcp-proxmox-rest.calm.json).

```mermaid
flowchart LR
    Client["Agente IA / Cliente MCP (stdio o Streamable HTTP)"]
    Scraper["Scraper Prometheus (GET /metrics, proxmox:audit)"]
    subgraph Runtime["@sinfallas/mcp-proxmox-rest v2.3.1 (Node >=20.19 Stateless, 0 BD, 0 SSH)"]
        Auth["RBAC / ROLE_MAX_SCOPES / JWT PEM / OIDC JWKS con DNS Fijado"]
        Profiles["5 Perfiles + 29 Esquemas Zod Estrictos + PlanStore"]
        Guard["Guardia RO 5 Barreras + Safe Mode v2 + Chequeo IaC"]
        Net["Guardia SSRF IPv4/IPv6 + Pinning TLS 1.2+ TOFU + Circuit Breaker 5xx"]
        Redact["Redactor Recursivo (41+1+11) + SARIF 0600 Confinado / Auditoría NDJSON"]
    end
    Files["Archivos Locales 0600 (Inventario, Líneas Base Ed25519, Exportaciones)"]
    Audit["Sumidero Auditoría NDJSON 0600 (O_APPEND|O_NOFOLLOW)"]
    PVE["Flota Proxmox VE (HTTPS :8006)"]
    PBS["Proxmox Backup Server (HTTPS :8007)"]
    PDM["Proxmox Datacenter Manager (Experimental RO :8443)"]
    Sem["API REST Semaphore Opt-In (Custodia SSH Vault)"]
    IdP["IdP OIDC Externo (HTTPS JWKS)"]
    Docs["Portal Oficial Docs PVE/PBS (Bypass Air-Gap)"]
    NVD["NIST NVD v2.0 Opt-In (Desactivado por Defecto)"]

    Client -->|"JSON-RPC"| Auth --> Profiles --> Guard --> Net
    Scraper -->|"GET /metrics"| Auth
    Guard --> Redact --> Files
    Redact --> Audit
    Net -->|"PVEAPIToken"| PVE
    Net -->|"PBSAPIToken"| PBS
    Net -.->|"PDMAPIToken (RO)"| PDM
    Net -.->|"HTTPS Opt-In (--check primero)"| Sem
    Auth -.->|"JWKS DNS Fijado"| IdP
    Net -.->|"Docs Opt-In"| Docs
    Net -.->|"PROXMOX_NVD_ENABLED=true"| NVD
```

---

## 4. Capas de Módulos y Estructura Acíclica (`src/`)

Verificada por [`.agents/boundaries.json`](../../.agents/boundaries.json) y `./scripts/actualizar-grafos-graphify.sh` (`0` ciclos, `0` violaciones de frontera):

```text
src/
├── util/          # Coerción hoja (coerce.ts)
├── security/      # errors, redactor, fileGuard, ipv6Canonical, ssrfGuard, externalFetch,
│                  # jwtVerifier, oidcJwks, rbac, policy, pagination, httpSecurity
├── config/        # Parser inventario 0600 y resolución de secretos por env (inventory.ts)
├── semaphore/     # Cliente HTTPS REST Semaphore opt-in con verificación dry-run 15m un solo uso
├── services/      # Motores de dominio puros: diagnostics, cisAudit, cveMatcher, configDiff,
│                  # blastRadius, vmwareMigration, remediationExport, complianceExport,
│                  # docsCatalog, docsSchemaParser, docsGrounding
├── proxmox/       # collectorEndpoints (46), circuitBreaker, readonlyGuard, restClient,
│                  # upidPoller, planStore, safeMode, firewallRuleRollback, liveSafeMode,
│                  # liveCisCollector, liveCollector, provisionValidator, guestProvisioner
├── mcp/           # toolSchemas (29), toolCatalog, outputEnvelope, liveRoHandlers,
│                  # liveMutationHandlers, provisionHandler, wave3Handlers, httpTransport
├── runtime/       # securityState, bootstrap (validación arranque, principal stdio, ciclo HTTP)
├── cli/           # commands (doctor, init-inventory, install-skill, mcp-config, export-compliance, completion)
├── server.ts      # Fábrica MCP SDK y envoltura de errores redactada invokeToolSafely
├── cli.ts         # Entrypoint CLI seguro ante symlinks y QA-CLI-TTY-01
├── version.ts     # Fuente única hoja PACKAGE_VERSION ('2.3.1')
└── index.ts       # Exports públicos ESM del paquete
```

---

## 5. Perfiles Acotados (`PROXMOX_TOOLSET_PROFILE`) y RBAC

| Perfil | Herramientas | Mutaciones Incluidas | Persona Operadora |
| :--- | :-: | :-: | :--- |
| `sre-ro` *(por defecto)* | `15` | `0` | Diagnóstico SRE de solo lectura, PBS RPO, blast radius y docs oficiales |
| `secops-audit` | `12` | `0` | Auditoría de seguridad (30 CIS, CVEs, deriva Ed25519, SARIF 2.1.0, planes/HCL) |
| `pbs-backup` | `10` | `2` (`manage_snapshot`, `trigger_backup_or_verify`) | Operación de respaldos/DR (mutaciones bloqueadas por triple candado) |
| `vmware-migration` | `13` | `0` | Ingeniería de migración VMware→Proxmox + exportación HCL |
| `full` | `29` | `6` (todas bajo triple candado) | Ingeniería de plataforma completa (requiere opt-in y scopes explícitos) |

### Techos de Rol RBAC (`ROLE_MAX_SCOPES`)

| Rol | Scopes Máximos Permitidos |
| :--- | :--- |
| `viewer` | `proxmox:read` |
| `secops` | `proxmox:read`, `proxmox:audit` |
| `operator` | `proxmox:read`, `proxmox:audit`, `proxmox:mutate` |
| `admin` | `proxmox:read`, `proxmox:audit`, `proxmox:mutate`, `proxmox:semaphore` |
