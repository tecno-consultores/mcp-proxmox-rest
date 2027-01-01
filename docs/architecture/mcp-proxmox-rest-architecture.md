<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (C) 2026 Tecno Consultores -->

# Architectural Blueprint — `@sinfallas/mcp-proxmox-rest` (`v3.2.0`)

> 🌐 **Language:** **English (Canonical)** · [🇪🇸 Leer en Español](mcp-proxmox-rest-architecture.es.md)

**Status:** `IMPLEMENTED_V3_2_0` (Certified under QA-11X Enterprise — see [ADRs 0001–0010](../adr/0001-record-architecture-decisions.md), [FINOS CALM](../../architecture/mcp-proxmox-rest.calm.json), and [EARS Specs Index](../specs/README.md))  
**Package & Distribution:** `@sinfallas/mcp-proxmox-rest` (`npx -y @sinfallas/mcp-proxmox-rest`, MIT Open Source)  
**Target Runtime:** TypeScript 5.9+ · Node.js `>= 20.19.0` (Docker runtime: `node:24-slim@sha256:...` non-root `USER 10001:10001`) · `pnpm` · Zero external DB · Zero SSH  
**Architectural Sibling:** [`@sinfallas/mcp-mikrotik-rest`](https://github.com/tecno-consultores/mcp-mikrotik-rest)

---

## 1. Purpose & Ecosystem Positioning

`@sinfallas/mcp-proxmox-rest` is a standalone, zero-trust Model Context Protocol (MCP) server and CLI lifecycle manager for **Proxmox VE 8.x/9.x**, **Proxmox Backup Server (PBS) 3.x/4.x**, and **Proxmox Datacenter Manager (PDM 1.0 GA, read-only federation)** fleets over their native HTTPS REST APIs (`/api2/json`).

Instead of raw 200+ tool CRUD wrappers, it provides **30 intention-oriented SRE tools** (`24` read-only/plan/export/docs tools incl. `proxmox_export_guest_blueprint` + `6` opt-in fail-closed Safe Mode v2 action tools including curated LXC/QEMU guest provisioning) across **5 scoped toolset profiles**.

### Tecno Consultores Ecosystem Matrix (Zero Overlap)

| Domain | Standalone Zero-Trust MCP | Control Plane / Heavy Executor |
| :--- | :--- | :--- |
| **Code & SDLC** | `@sinfallas/mcp-qa-11x` (`qa-11x`) | `qa-11x-hub` |
| **IaC & Delivery Gates** | `@sinfallas/mcp-ops-11x` (`ops-11x`, frozen `8/8` RO) | `opentofu-all-in-one` + `ansible-semaphore-compose` |
| **Network Fleet (MikroTik)** | `@sinfallas/mcp-mikrotik-rest` (`29` tools, 0 SSH) | `RoSGrid` |
| **Linux OS Fleet** | *(SARIF 2.1.0 federation)* | `HostGrid` (Go static pull agent, offline CVEs, patching) |
| **Virtualization Fleet (Proxmox)** | **`@sinfallas/mcp-proxmox-rest` (`30` tools, 0 SSH)** | **Official PVE/PBS REST API + `HostGrid`** |

---

## 2. Six Constitutional Laws

| Law | Non-Negotiable Invariant |
| :--- | :--- |
| **`PVE-ZERO-SSH-01`** | Communicates strictly over HTTPS REST APIs (PVE `:8006`, PBS `:8007`, read-only PDM 1.0 GA `:8443`, opt-in Semaphore REST API). Zero SSH clients, zero embedded `ansible-core`, zero external databases. |
| **`PVE-READONLY-DEFAULT-01`** | Boots read-only (`PROXMOX_ALLOW_WRITES=false`). All `6` mutation tools require ALL THREE locks across stdio (`PROXMOX_STDIO_SCOPES`) and HTTP (`ROLE_MAX_SCOPES` intersection): global opt-in + per-target `allow_writes: true` + `proxmox:mutate` / `proxmox:semaphore` scope. |
| **`PVE-SAFEMODE-MUTATE-01`** | Safe Mode v2 stores HMAC-signed plans (covering `method`, `endpoint`, `bodySha256`, `guest`, `approvePrivilegedLxc`, `principalId`, `domain`, `nonce`) server-side in a bounded single-use `PlanStore` (`<= 256`, `TTL <= 300s`, 3-attempt lockout, post-gate consume). Approval uses out-of-band `stderr` 128-bit Base32 code (`code-only`, sole allowed mode on HTTP) or real MCP `elicitInput` (`elicitation-required`, stdio-only). Protected tags (`prod`/`protected`/`quorum`/`pinned`) block by default; `UPID_TIMEOUT` returns `applied: 'unknown'` without destructive auto-rollback. |
| **`PVE-ZERO-CLEARTEXT-SECRETS-01`** | Fleet inventory (`chmod 0600`, `O_RDONLY \| O_NOFOLLOW`, `<= 10 MiB`, `dev`/`ino`/`uid` anti-TOCTOU) stores only env var names (`token_secret_env`) plus optional `0600` private CA bundle paths (`tls_ca_file` / `SEMAPHORE_TLS_CA_FILE`). SSH keys remain strictly in Semaphore Vault. `41` sensitive key substrings + exact `token` + `13` string regexes (+ PEM scanner) scrub all outputs, errors, task logs, and exports. |
| **`PVE-IAC-DRIFT-AWARE-01`** | Workloads carrying OpenTofu/Terraform tags (`managed-by:opentofu`, `terraform`, `iac`) emit drift warnings and `bpg/proxmox` HCL snippets before direct API mutations. |
| **`PVE-TOKEN-ECONOMY-01`** | Compact tool surface (`30` tools), `5` scoped profiles, strict per-tool Zod input/output schemas, bounded pagination (`limit <= 100`), streaming byte caps (`readStreamBounded`), and official PVE/PBS `apidoc.js` grounding. |

---

## 3. Trust-Boundary Architecture (`FINOS CALM 13/12/3`)

See the machine-validated model in [`architecture/mcp-proxmox-rest.calm.json`](../../architecture/mcp-proxmox-rest.calm.json).

```mermaid
flowchart LR
    Client["AI Agent / MCP Client (stdio or Streamable HTTP)"]
    Scraper["Prometheus Scraper (GET /metrics, proxmox:audit)"]
    subgraph Runtime["@sinfallas/mcp-proxmox-rest v3.2.0 (Stateless Node >=20.19 / node:24-slim, 0 DB, 0 SSH)"]
        Auth["RBAC / ROLE_MAX_SCOPES / PEM JWT (sub) / DNS-Pinned OIDC JWKS / Origin Guard"]
        Profiles["5 Toolset Profiles + 30 Strict Zod Schemas + PlanStore v3 (Principal/Domain)"]
        Guard["5-Barrier RO Guard + Safe Mode v2 + 3-Level Firewall Rollback + IaC Drift Check"]
        Net["IPv4/IPv6 SSRF + DNS Pinning + TLS 1.2+ TOFU/Private CA + 5xx Circuit Breaker"]
        Redact["Recursive Redactor (41+1+13+PEM) + Confined 0600 SARIF / Baselines / Async NDJSON Audit"]
    end
    Files["Local 0600 Files (Inventory, PROXMOX_BASELINE_DIR Ed25519, XDG Exports)"]
    Audit["Local 0600 NDJSON Audit Sink (O_APPEND|O_NOFOLLOW)"]
    PVE["Proxmox VE Fleet (HTTPS :8006)"]
    PBS["Proxmox Backup Server (HTTPS :8007)"]
    PDM["Proxmox Datacenter Manager (PDM 1.0 GA RO :8443)"]
    Sem["Opt-In Semaphore REST API (SSH Vault Custodian)"]
    IdP["External OIDC IdP (HTTPS JWKS)"]
    Docs["Official PVE/PBS Docs Portal (Air-Gap Bypassable)"]
    NVD["Opt-In NIST NVD v2.0 (Default Disabled)"]
    NPM["npm Registry (Opt-In doctor --live)"]

    Client -->|"JSON-RPC"| Auth --> Profiles --> Guard --> Net
    Scraper -->|"GET /metrics"| Auth
    Guard --> Redact --> Files
    Redact --> Audit
    Net -->|"PVEAPIToken"| PVE
    Net -->|"PBSAPIToken"| PBS
    Net -.->|"PDMAPIToken (RO)"| PDM
    Net -.->|"Opt-In HTTPS (--check first)"| Sem
    Auth -.->|"DNS-Pinned JWKS"| IdP
    Net -.->|"Opt-In Docs"| Docs
    Net -.->|"PROXMOX_NVD_ENABLED=true"| NVD
    Net -.->|"CLI doctor --live"| NPM
```

---

## 4. Module Layering & Acyclic `src/` Layout

Enforced by [`.agents/boundaries.json`](../../.agents/boundaries.json), `scripts/verificar-arquitectura.mjs` (`./scripts/qa.sh arch`), and `./scripts/actualizar-grafos-graphify.sh` (`100%` classified, `0` cycles, `0` boundary violations):

```text
src/ (bottom-up dependency order per .agents/boundaries.json)
├── version.ts     # Single leaf PACKAGE_VERSION source ('3.2.0')
├── util/          # Leaf coercion helpers (coerce.ts)
├── security/      # errors, redactor, fileGuard, ipv6Canonical, ssrfGuard, externalFetch,
│                  # jwtVerifier, oidcJwks, rbac, policy, pagination, httpSecurity
├── config/        # 0600 fleet inventory parser, tls_ca_file & secret env resolution (inventory.ts)
├── services/      # Pure domain engines: diagnostics, cisAudit, cveMatcher (dpkg + NVD v2.0), configDiff (Ed25519),
│                  # guestBlueprint, guestBlueprintSanitizer, blastRadius, vmwareMigration, remediationExport,
│                  # complianceExport, docsCatalog, docsSchemaParser, docsGrounding
├── proxmox/       # collectorEndpoints, circuitBreaker, readonlyGuard, restClient, upidPoller, planStore,
│                  # safeMode, firewallRuleRollback, liveSafeMode, liveCisCollector, liveCollector,
│                  # pdmCollector, guestBlueprintCollector, provisionValidator, guestProvisioner
├── semaphore/     # Opt-in Semaphore HTTPS REST client with subpath preservation, CIDR/offline & 15m dry-run verification
├── server.ts      # MCP SDK Server factory & invokeToolSafely redacted error boundary
├── mcp/           # toolSchemas (30), toolCatalog (shared), outputEnvelope (shared), liveRoHandlers,
│                  # liveMutationHandlers, provisionHandler, blueprintHandler, wave3Handlers, httpTransport
├── runtime/       # securityState, bootstrap (fail-closed env validation, stdio synthetic principal, HTTP code-only lifecycle)
├── cli/           # commands (doctor, init-inventory, install-skill, mcp-config, export-compliance, completion), runner
├── index.ts       # Side-effect-free public ESM package exports
└── cli.ts         # Thin symlink-safe binary entrypoint & idempotent shutdown wrapper
```

---

## 5. Scoped Toolset Profiles (`PROXMOX_TOOLSET_PROFILE`) & RBAC

| Profile | Tool Count | Mutations Included | Target Operator Persona |
| :--- | :-: | :-: | :--- |
| `sre-ro` *(default)* | `16` | `0` | Read-only SRE fleet diagnostics, guest blueprints, PBS RPO, blast radius & official docs grounding |
| `secops-audit` | `13` | `0` | Security auditor (30-directive CIS, CVEs, Ed25519 drift, guest blueprints, SARIF 2.1.0, HCL; `12` effective under `secops` role since `proxmox_plan_remediation` requires `proxmox:mutate`) |
| `pbs-backup` | `10` | `2` (`manage_snapshot`, `trigger_backup_or_verify`) | Backup/DR operator (mutations gated by triple lock) |
| `vmware-migration` | `14` | `0` | Migration engineer (cluster/storage/HA/workload/network + guest blueprints + VMware readiness + HCL export) |
| `full` | `30` | `6` (all gated by triple lock) | Full platform engineer (explicit write & scope opt-in required) |

### RBAC Role Ceilings (`ROLE_MAX_SCOPES`)

| Role | Maximum Permitted Scopes |
| :--- | :--- |
| `viewer` | `proxmox:read` |
| `secops` | `proxmox:read`, `proxmox:audit` |
| `operator` | `proxmox:read`, `proxmox:audit`, `proxmox:mutate` |
| `admin` | `proxmox:read`, `proxmox:audit`, `proxmox:mutate`, `proxmox:semaphore` |
