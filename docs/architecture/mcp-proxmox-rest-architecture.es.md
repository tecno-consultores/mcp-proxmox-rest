<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (C) 2026 Tecno Consultores -->

# Blueprint Arquitectónico — `@sinfallas/mcp-proxmox-rest` (Diseño `v1.0.0`)

> 🌐 **Idioma:** [🇺🇸 English (Canónico)](mcp-proxmox-rest-architecture.md) · **Español (Espejo)**

**Estado:** `SPEC_DRAFT_FOR_REVIEW` (Ver [ADR-0001](../adr/0001-record-architecture-decisions.md), [ADR-0002](../adr/0002-rest-only-core-and-optin-semaphore-connector.md) y [v100-mcp-proxmox-rest-core.spec.md](../specs/features/v100-mcp-proxmox-rest-core.spec.md))  
**Paquete y Distribución:** `@sinfallas/mcp-proxmox-rest` (`npx -y @sinfallas/mcp-proxmox-rest`, MIT Open Source)  
**Runtime Objetivo:** TypeScript 5.9+ · Node.js `>= 20.19.0` · `pnpm` · Cero BD externa · Cero SSH en v1  
**Gemelo Arquitectónico:** [`@sinfallas/mcp-mikrotik-rest`](https://github.com/tecno-consultores/mcp-mikrotik-rest)  

---

## 1. Propósito y Encaje en el Ecosistema

`@sinfallas/mcp-proxmox-rest` es un servidor Model Context Protocol (MCP) standalone *zero-trust* y gestor CLI de ciclo de vida para flotas **Proxmox VE 8.x/9.x** y **Proxmox Backup Server (PBS) 3.x/4.x** sobre sus APIs HTTPS REST nativas (`/api2/json`).

En lugar de exponer más de 200 wrappers CRUD crudos, ofrece **26 tools SRE orientadas a intención** (21 de solo lectura/planificación/exportación por defecto + 5 tools de remediación *opt-in fail-closed*) enfocadas en **diagnóstico multi-clúster, auditoría CIS/hardening, inteligencia de CVEs NVD, detección de *drift* firmada con Ed25519, preparación de migración VMware → Proxmox, remediación en Safe Mode y conector REST opcional a Semaphore**.

### Matriz del Ecosistema Tecno Consultores (Cero Solapamiento)

| Dominio | MCP Standalone Zero-Trust | Plano de Control / Ejecutor Pesado |
| :--- | :--- | :--- |
| **Código y SDLC** | `@sinfallas/mcp-qa-11x` (`qa-11x`) | `qa-11x-hub` |
| **IaC y Gates de Despliegue** | `@sinfallas/mcp-ops-11x` (`ops-11x`, `8/8` RO congelado) | `opentofu-all-in-one` + `ansible-semaphore-compose` |
| **Flota de Red (MikroTik)** | `@sinfallas/mcp-mikrotik-rest` (`29` tools, 0 SSH) | `RoSGrid` |
| **Flota SO Linux** | *(federación SARIF 2.1.0)* | `HostGrid` (agente Go pull estático, CVEs offline, parcheo) |
| **Flota Virtualización (Proxmox)** | **`@sinfallas/mcp-proxmox-rest` (`26` tools, 0 SSH)** | **`ansible-semaphore-compose` (API REST) + `HostGrid`** |

---

## 2. Seis Leyes Constitucionales

| Ley | Invariante No Negociable |
| :--- | :--- |
| **`PVE-ZERO-SSH-01`** | v1 opera estrictamente por APIs HTTPS REST (PVE `:8006`, PBS `:8007`, API REST opt-in de Semaphore). Cero clientes SSH, cero `ansible-core` embebido, cero BD externa. |
| **`PVE-READONLY-DEFAULT-01`** | Arranca en modo solo lectura (`PROXMOX_ALLOW_WRITES=false`). Las 5 tools mutantes permanecen bloqueadas salvo activación global + `allow_writes: true` por destino + scope RBAC `proxmox:mutate` (o `proxmox:semaphore`). |
| **`PVE-SAFEMODE-MUTATE-01`** | Toda mutación viva exige `plan_id` firmado, evaluación de *blast-radius*, verificación de tags protegidos (`prod`/`protected`/`quorum`), snapshot o respaldo previo obligatorio, verificación post-fix y recibo de rollback. |
| **`PVE-ZERO-CLEARTEXT-SECRETS-01`** | El inventario (`chmod 0600`) guarda únicamente nombres de variables de entorno (`token_secret_env`), nunca secretos en texto plano. Las llaves SSH permanecen exclusivamente en Semaphore Vault (`OPS-ZERO-CLEARTEXT-SECRETS-01`). Todas las salidas pasan por redacción recursiva (`>= 28` reglas). |
| **`PVE-IAC-DRIFT-AWARE-01`** | Las VMs/LXCs con tags de OpenTofu/Terraform (`managed-by:opentofu`, `terraform`, `iac`) disparan advertencia explícita de *drift* y emiten snippets HCL de `bpg/proxmox` antes de permitir mutación directa por API. |
| **`PVE-TOKEN-ECONOMY-01`** | Superficie compacta (`<= 26` tools), 5 perfiles de toolsets (`PROXMOX_TOOLSET_PROFILE`), paginación estricta (`limit <= 100`), salidas duales `content` + `structuredContent` validadas por Zod `outputSchema`. |

---

## 3. Arquitectura de Fronteras de Confianza

Ver el modelo FINOS CALM validado en [architecture/mcp-proxmox-rest.calm.json](../../architecture/mcp-proxmox-rest.calm.json).

```mermaid
flowchart LR
    Client["Agente IA / Cliente MCP (stdio o Streamable HTTP)"]
    subgraph Runtime["@sinfallas/mcp-proxmox-rest (Node >=20.19 Stateless, 0 BD, 0 SSH)"]
        Auth["RBAC / Scoped Tokens / JWT (ES256/RS256)"]
        Profiles["Perfiles de Tools (5) + Validador Zod"]
        Guard["Guardia RO 5-Barreras + Safe Mode + Detector IaC"]
        Net["Guardia SSRF/CIDR + TLS 1.2+ TOFU Pinning + Circuit Breaker"]
        Redact["Redactor Recursivo (>=28 reglas) + Exportador SARIF 2.1.0"]
    end
    Files["Archivos Locales 0600 (Inventario YAML, Baselines Ed25519, SARIF/Playbooks)"]
    PVE["Flota Proxmox VE (HTTPS :8006 /api2/json)"]
    PBS["Proxmox Backup Server (HTTPS :8007 /api2/json)"]
    Sem["API REST Semaphore Opt-In (Custodia Vault SSH)"]
    NVD["Feed NIST NVD v2.0 Opt-In (Desactivado con PROXMOX_OFFLINE=true)"]

    Client -->|"JSON-RPC"| Auth --> Profiles --> Guard --> Net
    Guard --> Redact --> Files
    Net -->|"PVEAPIToken"| PVE
    Net -->|"PBSAPIToken"| PBS
    Net -.->|"HTTPS REST Opt-In (--check primero)"| Sem
    Net -.->|"Solo Lectura Opt-In"| NVD
```

---

## 4. Catálogo Compacto v1 (`26` Tools: `21` RO/Plan/Export + `5` Mutaciones Opt-In)

### 4.1 Solo Lectura, Diagnóstico, Cumplimiento y Planificación (`21` Tools)

1. `proxmox_list_targets` — Lista clústeres/nodos PVE e instancias PBS del inventario `0600` y estado de *circuit breakers*.
2. `proxmox_get_cluster_health` — Correlación de quorum Corosync, presión de nodos, UPIDs fallidos y vencimiento TLS (`<=30d`/`<=7d`).
3. `proxmox_inspect_storage_and_ceph` — Pools ZFS, salud Ceph (`HEALTH_*`/OSDs/PGs/nearfull), LVM/NFS, SMART y discos huérfanos.
4. `proxmox_inspect_workloads` — Inventario paginado QEMU/LXC (estado, tags, HA, guest-agent, ballooning, LXC privilegiado, detección IaC).
5. `proxmox_inspect_network_and_firewall` — Bridges, VLANs, SDN zones/vnets, firewall datacenter/nodo/guest y puertos admin expuestos.
6. `proxmox_inspect_ha_and_replication` — Gestor HA, grupos, fencing, simulación de margen N+1 por nodo y retardo de replicación ZFS.
7. `proxmox_run_360_diagnostics` — Triaje SRE correlacionado en una sola llamada (clúster, storage, cargas, HA, PBS y tareas fallidas).
8. `proxmox_query_readonly` — Escape hatch GET de solo lectura con 5 barreras de bloqueo sobre `/api2/json` (PVE/PBS), paginación y redacción.
9. `proxmox_inspect_pbs_datastores` — Capacidad PBS, ratio de deduplicación, GC, trabajos verify/prune/sync y estado SMART.
10. `proxmox_audit_backup_coverage` — Cruza VMs/LXCs de PVE contra jobs de backup y snapshots verificados en PBS para detectar huecos de RPO.
11. `proxmox_inspect_snapshots_and_orphans` — Detecta snapshots antiguos (`> umbral`), guests bloqueados, discos no adjuntos y cloud-init rotos.
12. `proxmox_run_cis_audit` — **Benchmark canónico de 30 directivas PVE + PBS** (`PVE-SEC-*`, `PVE-HA-*`, `PVE-STOR-*`, `PBS-BAK-*`), *fail-closed* ante HTTP `403`.
13. `proxmox_check_fleet_cves` — Cruce NIST NVD v2.0 + catálogo offline verificado de CVEs PVE/PBS/QEMU/Ceph (compatible con `PROXMOX_OFFLINE`).
14. `proxmox_diff_config` — Detección de *drift* normalizado contra `.sha256` + firma **Ed25519** `<baseline>.sig` (guardado local `0600` opt-in).
15. `proxmox_evaluate_change_blast_radius` — Simula impacto previo a evacuar nodos, actualizar PVE o desplegar cargas (`LOW`..`DESTRUCTIVE`).
16. `proxmox_audit_vmware_migration` — Checklist pre/post migración VMware → Proxmox (VirtIO/SCSI/EFI, VLAN/SDN, storage, guest-agent, primer backup PBS).
17. `proxmox_get_task_logs` — Historial paginado de tareas UPID PVE/PBS y colas de logs redactadas.
18. `proxmox_export_compliance_sarif` — Genera reporte local `0600` **SARIF 2.1.0** (`SEC-06`) y/o **Bundle de Federación Ops/HostGrid v1** + SHA-256.
19. `proxmox_plan_remediation` — Genera plan determinista de remediación a partir de hallazgos (`PVE-*`/`PBS-*`) con `plan_id` firmado y plan de rollback.
20. `proxmox_export_remediation_bundle` — Exporta sin dependencias inventario Ansible dinámico, playbooks curados y snippets HCL `bpg/proxmox`.
21. `proxmox_semaphore_list_templates` — Descubrimiento RO opt-in de templates curados y en *allowlist* en `ansible-semaphore-compose` vía HTTPS REST.

### 4.2 Remediación y Acciones Opt-In Fail-Closed (`5` Tools)

22. `proxmox_apply_planned_change` — Ejecuta un `plan_id` firmado (`TTL <= 300s`) bajo Safe Mode: tags protegidos, aviso IaC, snapshot/respaldo previo, verificación post-fix y rollback automático en fallo.
23. `proxmox_manage_snapshot` — Crear, revertir o purgar snapshots (`dry_run: true` por defecto), bloqueando tags `prod`/`protected`.
24. `proxmox_trigger_backup_or_verify` — Dispara backup `vzdump` hacia PBS o trabajo `verify` en PBS con consulta acotada de UPID.
25. `proxmox_live_migrate_workload` — Migración en vivo protegida por gate N+1 de *blast-radius* y bloqueo de guests `pinned`/`protected`.
26. `proxmox_semaphore_run_template` — Dispara **únicamente** IDs de templates curados en *allowlist* vía API REST de Semaphore; exige recibo de dry-run `--check` previo antes de aplicar en vivo.

---

## 5. Perfiles (`PROXMOX_TOOLSET_PROFILE`), RBAC y CLI (`9` Subcomandos)

- **5 Perfiles:** `full`, `sre-ro`, `secops-audit`, `pbs-backup`, `vmware-migration`.
- **Roles y Scopes RBAC:** `viewer` (`proxmox:read`), `secops` (`+proxmox:audit`), `operator` (`+proxmox:mutate`), `admin` (`+proxmox:semaphore`).
- **Gestor CLI (`9` subcomandos, `QA-CLI-TTY-01`):** `serve`, `doctor`, `init-inventory`, `install-skill`, `mcp-config`, `export-compliance`, `completion`, `upgrade`, `uninstall`.

---

## 6. Interoperabilidad con `ops-11x`, `qa-11x-hub`, `HostGrid` y `ansible-semaphore-compose`

- **SARIF 2.1.0:** compatible con `ops-11x` y `qa-11x-hub` (`SEC-06`, 4 severidades, `partialFingerprints`, `0600` + `.sha256`).
- **Bundle de Federación v1:** correlaciona hosts PVE y guests Linux con el inventario de `HostGrid` y topologías OpenTofu de `ops-11x` sin acoplamiento de código.
- **Conector Semaphore REST:** integración desacoplada por HTTPS REST con `tecno-consultores/ansible-semaphore-compose` (`SEMAPHORE_URL`, `SEMAPHORE_API_TOKEN`, `SEMAPHORE_PROJECT_ID`, `SEMAPHORE_ALLOWED_TEMPLATE_IDS`).
