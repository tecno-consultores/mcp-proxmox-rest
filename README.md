<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (C) 2026 Tecno Consultores -->

# `@sinfallas/mcp-proxmox-rest`

> 🌐 **Language:** **English (Canonical)** · [🇪🇸 Leer en Español](README.es.md)

Zero-trust standalone Model Context Protocol (MCP) server and CLI lifecycle manager for **Proxmox VE 8.x/9.x**, **Proxmox Backup Server (PBS) 3.x/4.x**, and **Proxmox Datacenter Manager (PDM 1.0 GA, read-only federation)** fleets over native HTTPS REST APIs (`/api2/json`) — **zero SSH**, **zero external databases**, **zero embedded Ansible**.

Architectural sibling of [`@sinfallas/mcp-mikrotik-rest`](https://github.com/tecno-consultores/mcp-mikrotik-rest), designed to interoperate cleanly with [`qa-11x`](https://github.com/tecno-consultores/qa-11x), [`ops-11x`](https://github.com/tecno-consultores/ops-11x), [`HostGrid`](https://github.com/tecno-consultores/HostGrid), and [`ansible-semaphore-compose`](https://github.com/tecno-consultores/ansible-semaphore-compose).

---

## Status (`v3.2.0` — QA-11X Enterprise Certified)

All `135` EARS requirements (`REQ-001..REQ-135`, with `REQ-025` CI deploy superseded by [ADR-0006](docs/adr/0006-local-docker-publishing-only.md) / `REQ-032`) and all **`30/30` live MCP tools** (`24` RO/plan/export/docs incl. `proxmox_export_guest_blueprint` per [ADR-0010](docs/adr/0010-guest-blueprints-and-predelete-tombstones.md) + `6` opt-in Safe Mode v2 mutations including curated LXC/QEMU provisioning & on-demand `export_manifest`) are implemented, wired to real-schema-verified PVE/PBS/PDM 1.0 GA HTTPS REST collectors, **Safe Mode v2 / `PlanStore` v3** (domain- & principal-bound single-use `plan_id`, 26-char 128-bit Base32 `stderr` approval code with 3-attempt lockout, HTTP `code-only`-only enforcement, `Origin` allowlist, 3-level cluster/node/guest firewall config-only rollback with refreshed post-mutation digest & concurrent-edit abort, corporate private CA `tls_ca_file` + DNS IP pinning, strict fail-closed env parsing, `PROXMOX_BASELINE_DIR` / `PROXMOX_MANIFEST_DIR` + Ed25519 guest-level drift verification, full Debian `dpkg` + live NVD v2.0 CVE matching, PDM 1.0 GA multi-cluster read-only federation, segmented fail-loud multi-node collectors), pinned `node:24-slim` production Docker runtime, 4-layer real-world testing pyramid (unmodified `docker-compose.yml`, multi-protocol TLS 1.3 E2E across `30/30` tools + live writes, real transport/process integration, BATS + architecture boundary enforcement), and 3-shard Stryker mutation testing (`33` critical modules, `MSI >= 80%` overall and per file).

- **Live Technical Documentation (`docs-11x`):** [docs-11x.tecnoconsultores.net/proxmox-mcp/](https://docs-11x.tecnoconsultores.net/proxmox-mcp/) ([ES](https://docs-11x.tecnoconsultores.net/es/proxmox-mcp/))
- **Architecture Blueprint:** [docs/architecture/mcp-proxmox-rest-architecture.md](docs/architecture/mcp-proxmox-rest-architecture.md) ([ES](docs/architecture/mcp-proxmox-rest-architecture.es.md))
- **EARS Specifications Index (`REQ-001..REQ-135`):** [docs/specs/README.md](docs/specs/README.md) · Latest: [v320-guest-blueprints-and-predelete-tombstones.spec.md](docs/specs/features/v320-guest-blueprints-and-predelete-tombstones.spec.md)
- **FINOS CALM Trust-Boundary Model (`13` nodes / `12` relationships / `3` controls):** [architecture/mcp-proxmox-rest.calm.json](architecture/mcp-proxmox-rest.calm.json)
- **Architecture Decision Records (`0001..0010`):** [ADR-0001](docs/adr/0001-record-architecture-decisions.md) · [ADR-0002](docs/adr/0002-rest-only-core-and-optin-semaphore-connector.md) · [ADR-0003](docs/adr/0003-oidc-jwks-authentication.md) · [ADR-0004](docs/adr/0004-live-collectors-and-capture-parity.md) · [ADR-0005](docs/adr/0005-docs-grounding-egress-allowlist.md) · [ADR-0006](docs/adr/0006-local-docker-publishing-only.md) · [ADR-0007](docs/adr/0007-safe-mode-v2-plan-store-and-elicitation.md) · [ADR-0008](docs/adr/0008-stryker-scope-and-compose-e2e.md) · [ADR-0009](docs/adr/0009-curated-guest-provisioning-over-rest-api.md) · [ADR-0010](docs/adr/0010-guest-blueprints-and-predelete-tombstones.md)
- **Production Deployment & MCP Registry (100% Local Docker):** [server.json](server.json) · [docker-compose.yml](docker-compose.yml) · [.env.example](.env.example) · [Dockerfile](Dockerfile) · [Local Docker Publisher](scripts/publicar-mcp.sh)
- **Governance & Contributing:** [TESTING.md](TESTING.md) ([ES](TESTING.es.md)) · [SECURITY.md](SECURITY.md) ([ES](SECURITY.es.md)) · [ROADMAP.md](ROADMAP.md) ([ES](ROADMAP.es.md)) · [CHANGELOG.md](CHANGELOG.md) ([ES](CHANGELOG.es.md)) · [CONTRIBUTING.md](CONTRIBUTING.md)

---

## Quick Start

### 1. Local `stdio` MCP Client (`npx`)

```bash
# 1. Generate a starter chmod 0600 fleet inventory (never stores cleartext secrets)
mkdir -p ~/.config/mcp-proxmox-rest
npx -y @sinfallas/mcp-proxmox-rest init-inventory --output ~/.config/mcp-proxmox-rest/proxmox.yaml

# 2. Validate permissions, env vars, live target reachability, and npm update availability
export PROXMOX_INVENTORY_FILE="$HOME/.config/mcp-proxmox-rest/proxmox.yaml"
export PVE_PROD_01_SECRET="your-pve-api-token-secret"
npx -y @sinfallas/mcp-proxmox-rest doctor --live

# 3. Print ready-to-paste MCP client configuration (Claude Code, Cursor, Antigravity, Gemini CLI, Codex)
npx -y @sinfallas/mcp-proxmox-rest mcp-config
```

Bare non-TTY invocation (`npx -y @sinfallas/mcp-proxmox-rest`) and explicit `serve --stdio` both start the MCP stdio transport automatically. Interactive TTY invocation without flags prints CLI usage help and exits `0` (`QA-CLI-TTY-01`).

### 2. Hardened Streamable HTTP via Docker Compose

```bash
cp .env.example .env && chmod 0600 .env
mkdir -p config && touch config/proxmox.yaml && chmod 0600 config/proxmox.yaml

# Configure HTTP auth in .env (e.g. PROXMOX_HTTP_TOKEN >= 32 chars, RBAC YAML, PEM JWT, or OIDC JWKS)
# and fileGuard 0600 ownership (/config is mounted read-only):
# Generate template on host via stdout, then either chown 10001:10001 config/proxmox.yaml
# OR set PROXMOX_UID=$(id -u) and PROXMOX_GID=$(id -g) in .env.
docker compose run --rm mcp-proxmox-rest init-inventory > config/proxmox.yaml && chmod 0600 config/proxmox.yaml
docker compose up -d
curl -fsS http://127.0.0.1:8787/healthz
```

---

## Environment Variables Reference

| Variable | Default | Description |
| :--- | :--- | :--- |
| `PROXMOX_INVENTORY_FILE` | *(empty)* | Path to `chmod 0600` non-symlink YAML/JSON fleet inventory referencing secrets by `token_secret_env` (optional `tls_ca_file`). |
| `PROXMOX_CONFIG_HOST_DIR` | `./config` | Host directory bind-mounted read-only at `/config` in `docker-compose.yml` (files inside must be `chmod 0600`). |
| `PROXMOX_TOOLSET_PROFILE` | `sre-ro` | Scoped MCP toolset profile: `sre-ro` (15), `secops-audit` (12), `pbs-backup` (10), `vmware-migration` (13), `full` (29). |
| `PROXMOX_ALLOW_WRITES` | `false` | Global mutation lock (Lock 1/3). Strict `'true'`/`'false'` parsing (`EXIT_CONFIG` on invalid values). |
| `PROXMOX_APPROVAL_MODE` | `code-only` | Safe Mode v2 gate: `code-only` (26-char 128-bit Base32 code to `stderr`; **sole mode allowed on Stateless HTTP**), `elicitation-required` (**stdio-only**), or `auto` (**stdio-only**). |
| `PROXMOX_STDIO_SCOPES` | `proxmox:read,proxmox:audit` | Comma-separated RBAC scopes for the synthetic local stdio principal (add `proxmox:mutate` / `proxmox:semaphore` explicitly if needed). |
| `PROXMOX_PLAN_SIGNING_SECRET` | *(ephemeral in RO)* | Required (`>= 32` chars) HMAC-SHA256 signing secret when `PROXMOX_ALLOW_WRITES=true`. |
| `PROXMOX_BASELINE_DIR` | *(none)* | Confinement directory for `proxmox_diff_config` golden baselines, `.sha256` sidecars, and Ed25519 keys (`v3.0.0`; at least one of `PROXMOX_BASELINE_DIR` or `PROXMOX_MANIFEST_DIR` required). |
| `PROXMOX_MANIFEST_DIR` | `${PROXMOX_EXPORT_DIR}/manifests` | Dedicated realpath-confined directory for on-demand `0600` + `.sha256` (`O_EXCL`) guest blueprints, provisioning manifests, and `pre_delete` tombstones (`v3.1.0`). |
| `PROXMOX_EXPORT_DIR` | `$XDG_STATE_HOME/mcp-proxmox-rest/exports` | Realpath-confined base directory for local `0600` SARIF 2.1.0 & Federation Bundle exports. |
| `PROXMOX_OFFLINE` | `false` | Air-gap mode: blocks all external HTTPS egress (NVD, remote OIDC JWKS, public Proxmox docs, npm registry). Strict boolean. |
| `PROXMOX_NVD_ENABLED` | `false` | Opt-in live NIST NVD v2.0 CVE enrichment via `safeExternalFetch` (`services.nvd.nist.gov/rest/json/cves/2.0`). |
| `PROXMOX_NVD_API_KEY` | *(none)* | Optional NIST NVD API v2.0 key sent as `apiKey` header when `PROXMOX_NVD_ENABLED=true`. |
| `PROXMOX_TASK_TIMEOUT_MS` | `600000` | Strict fail-closed UPID poll timeout in ms (minimum `180000`; `EXIT_CONFIG` on non-integer; zero rollback on timeout). |
| `PROXMOX_ALLOWED_CIDRS` | *(none)* | Optional comma-separated IPv4/IPv6 CIDRs or hosts allowed for Proxmox/PBS/PDM/Semaphore/OIDC targets (DNS-pinned SSRF guard). |
| `PROXMOX_HTTP_HOST` | `127.0.0.1` | Streamable HTTP listen address (`0.0.0.0` inside Docker Compose container). |
| `PROXMOX_HTTP_PORT` | `8787` | Streamable HTTP listen port (`0..65535`). |
| `PROXMOX_HTTP_TOKEN` | *(none)* | Static bearer token (`>= 32` chars) for Streamable HTTP authentication. |
| `PROXMOX_RBAC_TOKENS_FILE` | *(none)* | `chmod 0600` YAML file defining multi-principal RBAC tokens (`role` ceiling enforced via `ROLE_MAX_SCOPES`). |
| `PROXMOX_JWT_PUBLIC_KEY_FILE` | *(none)* | `chmod 0600` SPKI PEM public key (`ES256` P-256 or `RS256` `>= 2048`-bit) for local JWT auth. |
| `PROXMOX_OIDC_JWKS_URL` | *(none)* | Remote HTTPS OIDC JWKS discovery endpoint (DNS-pinned, 256 KiB cap, 30s cooldown, 15m stale-if-error). |
| `PROXMOX_JWT_ISSUER` | *(none)* | Expected JWT `iss` claim (required with PEM or OIDC JWKS auth). |
| `PROXMOX_JWT_AUDIENCE` | *(none)* | Expected JWT `aud` claim (required with PEM or OIDC JWKS auth). |
| `PROXMOX_JWT_ALG` | *(auto)* | Optional pinned JWT algorithm (`ES256` or `RS256`). |
| `PROXMOX_HTTP_ALLOWED_HOSTS` | `127.0.0.1,localhost,[::1]` | Fail-closed HTTP `Host` and `Origin` allowlist (bare portless hostnames, port-normalized). |
| `PROXMOX_HTTP_ALLOWED_CIDRS` | *(none)* | Optional IPv4/IPv6 client source CIDR allowlist. |
| `PROXMOX_HTTP_TRUSTED_PROXIES` | *(none)* | Optional IPv4/IPv6 reverse-proxy CIDR allowlist authorizing `X-Forwarded-For` parsing. |
| `PROXMOX_HTTP_PUBLIC_ORIGIN` | *(derived)* | Explicit public origin (e.g. `https://mcp-proxmox.internal`) for RFC 9728 metadata & HTTPS-only HSTS. |
| `PROXMOX_HTTP_AUDIT_LOG_FILE` | *(none)* | Optional `chmod 0600` NDJSON audit log written asynchronously via `O_APPEND\|O_NOFOLLOW`. |
| `PROXMOX_UID` / `PROXMOX_GID` | `10001` / `10001` | Non-root runtime UID/GID override in `docker-compose.yml` (`Dockerfile` defaults to `USER 10001:10001`). |
| `SEMAPHORE_URL` | *(none)* | Optional HTTPS base URL of `ansible-semaphore-compose` REST API. |
| `SEMAPHORE_API_TOKEN` | *(none)* | Optional Semaphore REST API token (strictly in process memory). |
| `SEMAPHORE_PROJECT_ID` | `1` | Semaphore project ID for curated template listing & dispatch. |
| `SEMAPHORE_ALLOWED_TEMPLATE_IDS` | *(empty)* | Comma-separated allowlisted positive-integer Semaphore template IDs permitted for discovery & dispatch. |
| `SEMAPHORE_TLS_CA_FILE` | *(none)* | Optional `chmod 0600` corporate private CA PEM trusted when connecting to `SEMAPHORE_URL`. |

---

## CLI Reference & Exit Codes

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

> `doctor --live` checks Proxmox target reachability, official Proxmox docs reachability, and npm update availability (`update_check` via SSRF-guarded `https://registry.npmjs.org/@sinfallas/mcp-proxmox-rest/latest`, even without `PROXMOX_INVENTORY_FILE`). Pass `--offline` or set `PROXMOX_OFFLINE=true` for zero external egress (`skipped_offline`).

| Exit Code | Constant | Meaning |
| :-: | :--- | :--- |
| `0` | `EXIT_SUCCESS` | Command completed normally (including `--help`, `--version`, and interactive TTY help). |
| `2` | `EXIT_CONFIG` | Invalid CLI flag/port, malformed inventory/YAML/CIDR/JWT config, or missing signing secret. |
| `4` | `EXIT_TRANSPORT` | Network, TLS, UPID poll, or remote REST transport failure. |
| `6` | `EXIT_GUARDRAIL` | Security guardrail violation (non-`0600` file, symlink escape, SSRF/offline block, RBAC/Safe Mode denial, cleartext secret flag). |

---

## 30-Tool Catalog (`24` RO/Plan/Export + `6` Opt-In Mutations)

### Read-Only, Diagnostics, Compliance, Docs & Planning (`24` Tools)

| Tool | Scope | Profiles | Purpose |
| :--- | :--- | :--- | :--- |
| `proxmox_list_targets` | `proxmox:read` | All 5 | List configured PVE, PBS, and PDM 1.0 GA read-only targets + circuit-breaker state. |
| `proxmox_get_cluster_health` | `proxmox:read` | `full`, `sre-ro`, `secops-audit`, `vmware-migration` | Corosync quorum, node pressure, 24h failed tasks (excluding `WARNINGS`), TLS cert expiry. |
| `proxmox_inspect_storage_and_ceph` | `proxmox:read` | `full`, `sre-ro`, `vmware-migration` | ZFS pools, Ceph health/OSDs, LVM/NFS utilization, SMART wearout, orphan disks. |
| `proxmox_inspect_workloads` | `proxmox:read` | `full`, `sre-ro`, `secops-audit`, `vmware-migration` | Paginated QEMU/LXC inventory with HA, guest-agent, privileged LXC, and IaC tags. |
| `proxmox_inspect_network_and_firewall` | `proxmox:read` | `full`, `sre-ro`, `secops-audit`, `vmware-migration` | Bridges, VLANs, SDN zones/vnets, firewall posture, and exposed admin ports (IPv4 + `::/0`). |
| `proxmox_inspect_ha_and_replication` | `proxmox:read` | `full`, `sre-ro`, `vmware-migration` | HA manager, fencing, N+1 failover headroom, and replication lag. |
| `proxmox_run_360_diagnostics` | `proxmox:read` | `full`, `sre-ro` | One-shot correlated SRE triage across cluster, storage, HA, workloads, and PBS. |
| `proxmox_query_readonly` | `proxmox:read` | `full`, `sre-ro` | 5-barrier denylisted RO GET against `/api2/json` with allowlisted `query` params & pagination. |
| `proxmox_inspect_pbs_datastores` | `proxmox:read` | `full`, `sre-ro`, `pbs-backup` | PBS datastore capacity, dedup ratio, GC (`gc-status`), verify/prune/sync schedules, SMART. |
| `proxmox_audit_backup_coverage` | `proxmox:read` | `full`, `sre-ro`, `pbs-backup`, `vmware-migration` | Cross-correlate PVE guests with backup jobs & namespace-aware newest verified PBS snapshots. |
| `proxmox_inspect_snapshots_and_orphans` | `proxmox:read` | `full`, `sre-ro`, `pbs-backup` | Stale snapshots (`> threshold`), locked guests, and unattached disks. |
| `proxmox_run_cis_audit` | `proxmox:audit` | `full`, `secops-audit` | 30-directive PVE+PBS CIS audit (`NOT_APPLICABLE` cross-product scoring; `FAIL_CLOSED` on `403`/`CIRCUIT_OPEN`). |
| `proxmox_check_fleet_cves` | `proxmox:audit` | `full`, `secops-audit` | Offline PVE/PBS/QEMU/`qemu-server`/Ceph CVE matcher (Debian epoch-aware) + opt-in NVD v2.0. |
| `proxmox_diff_config` | `proxmox:audit` | `full`, `secops-audit` | Normalized config drift vs mandatory `.sha256` sidecar + optional Ed25519 `<baseline>.sig`. |
| `proxmox_evaluate_change_blast_radius` | `proxmox:read` | `full`, `sre-ro`, `vmware-migration` | Pre-change quorum, N+1 RAM/CPU, Ceph, and IaC drift classifier (`LOW..DESTRUCTIVE`). |
| `proxmox_audit_vmware_migration` | `proxmox:read` | `full`, `vmware-migration` | Pre/post VMware→Proxmox checklist (VirtIO/SCSI/EFI, VLAN/SDN, guest-agent, PBS backup). |
| `proxmox_get_task_logs` | `proxmox:read` | `full`, `sre-ro`, `pbs-backup` | Paginated UPID task history and redacted log tails for failed jobs. |
| `proxmox_export_compliance_sarif` | `proxmox:audit` | `full`, `secops-audit` | Server-computed local `0600` SARIF 2.1.0 + Ops/HostGrid Federation Bundle confined to `PROXMOX_EXPORT_DIR`. |
| `proxmox_export_guest_blueprint` | `proxmox:read` (`proxmox:audit` or `proxmox:mutate` for `write_file=true`) | `full`, `sre-ro`, `secops-audit`, `vmware-migration` | Capture PVE guest config, firewall, HA, replication, pools, ACLs, and PBS/`vzdump` recovery into a reproducible `0600`+`.sha256` manifest or `pre_delete` tombstone (`ADR-0010`, zero `DELETE`). |
| `proxmox_plan_remediation` | `proxmox:mutate` | `full`, `secops-audit`, `pbs-backup`, `vmware-migration` | Build domain- & principal-bound signed remediation plan in server-side `PlanStore` v3 (`TTL <= 300s`, 3-attempt lockout, returns `plan_id` only). |
| `proxmox_export_remediation_bundle` | `proxmox:audit` | `full`, `secops-audit`, `vmware-migration` | Export dynamic Ansible inventory (IPv6-clean), curated playbooks, and `bpg/proxmox` HCL. |
| `proxmox_semaphore_list_templates` | `proxmox:read` | `full` | Opt-in RO discovery of allowlisted curated Semaphore templates over HTTPS REST. |
| `proxmox_search_docs` | `proxmox:read` | All 5 | Search official PVE/PBS `apidoc.js` schemas (24h cache, local-node air-gap fallback) & Admin Guides. |
| `proxmox_get_doc_topic` | `proxmox:read` | All 5 | Fetch structured REST endpoint contracts or readable official HTML Admin Guide excerpts. |

### Opt-In Fail-Closed Action & Mutation Tools (`6` Tools)

| Tool | Required Scope | Profiles | Safe Mode v2 Guardrail |
| :--- | :--- | :--- | :--- |
| `proxmox_apply_planned_change` | `proxmox:mutate` | `full` | Consumes single-use server-side `plan_id`, enforces out-of-band `stderr` code or MCP `elicitInput`, signed `guest`, protected-tag lock, pre-snapshot, post-fix GET verify, rollback on verify failure (no rollback on `UPID_TIMEOUT`). |
| `proxmox_manage_snapshot` | `proxmox:mutate` | `full`, `pbs-backup` | Create/rollback/prune snapshots (`dry_run: true` default); protected tags enforced on create, rollback, and prune. |
| `proxmox_trigger_backup_or_verify` | `proxmox:mutate` | `full`, `pbs-backup` | Trigger on-demand `vzdump` to PBS or PBS verify job (`dry_run: true` default) with bounded UPID polling. |
| `proxmox_live_migrate_workload` | `proxmox:mutate` | `full` | Pre-flight N+1 blast-radius & authoritative protected-tag gate (`dry_run: true` default). |
| `proxmox_semaphore_run_template` | `proxmox:semaphore` | `full` | Triple-lock + allowlisted template ID + single-use 15m TTL `--check` `dry_run_task_id` verification. |
| `proxmox_provision_guest` | `proxmox:mutate` | `full` | Curated Ubuntu LXC & Cloud-Init QEMU provisioning (`dry_run: true` default) over `PVEAPIToken`, Safe Mode v2 `PlanStore` approval, Docker-LXC stopped handoff (`manual_next_step`, zero `features` over API token), PBS coverage check, zero rollback on `UPID_TIMEOUT`. |

> **Note on PDM (`kind: 'pdm'`):** Proxmox Datacenter Manager 1.0 GA multi-cluster read-only federation (`:8443`, `PDMAPIToken`) is supported across remotes, nodes, workloads, storages, PBS datastores, Ceph, and SDN while remaining permanently fail-closed on any write/mutation attempt (`allow_writes: false`).

---

## Migration Guide (`v2.x -> v3.0.0`)

1. **Stateless HTTP Approval Mode & `Origin` Allowlist (`REQ-106`):**
   - On Streamable HTTP, **only `PROXMOX_APPROVAL_MODE=code-only` is accepted**; both `auto` and `elicitation-required` now fail closed at startup with `EXIT_CONFIG (2)`.
   - Requests carrying a browser `Origin` header outside `PROXMOX_HTTP_ALLOWED_HOSTS` / `PROXMOX_HTTP_PUBLIC_ORIGIN` are rejected with HTTP `403 FORBIDDEN_ORIGIN`.
2. **`PlanStore` v3 Scope, 128-bit Approval Codes & Lockout (`REQ-107`):**
   - `proxmox_plan_remediation` now requires **`proxmox:mutate`** scope (no longer accessible to `viewer`/`secops` principals).
   - Out-of-band `stderr` approval codes are now 26-character 128-bit Base32 (`XXXX-XXXX-XXXX-XXXX-XXXX-XXXX-XX`); plans are bound to `(domain, principalId)` and invalidated after 3 failed approval attempts.
3. **Mandatory `target_id` on Semaphore `apply` (`REQ-108`):**
   - `proxmox_semaphore_run_template` with `mode="apply"` (`dry_run=false`) now requires an explicit `target_id` referencing an inventory target with `allow_writes: true`.
4. **Mandatory `PROXMOX_BASELINE_DIR` & XDG Default Export Dir (`REQ-109`):**
   - `proxmox_diff_config` now fails closed unless `PROXMOX_BASELINE_DIR` is configured; Ed25519 verification fails closed symmetrically if only one of `signature_file_path` / `ed25519_public_key_path` is supplied.
   - `PROXMOX_EXPORT_DIR` now defaults to `$XDG_STATE_HOME/mcp-proxmox-rest/exports` (`~/.local/state/mcp-proxmox-rest/exports`).
5. **Strict Fail-Closed Environment Variable Parsing (`REQ-110`):**
   - Invalid booleans (`PROXMOX_ALLOW_WRITES=yes`), ports (`PROXMOX_HTTP_PORT=abc`), `PROXMOX_APPROVAL_MODE`, `PROXMOX_TASK_TIMEOUT_MS`, `SEMAPHORE_PROJECT_ID`, and `SEMAPHORE_ALLOWED_TEMPLATE_IDS` now fail closed with `EXIT_CONFIG (2)` instead of falling back silently.
6. **JWT `sub` Priority, `typ` Allowlist & Docker Compose `/config` Directory Mount (`REQ-111`, `REQ-112`):**
   - JWT `principalId` prioritizes immutable `sub` over `preferred_username`; non-JWT `typ` headers (`secevent+jwt`) are rejected.
   - `docker-compose.yml` now mounts `${PROXMOX_CONFIG_HOST_DIR:-./config}:/config:ro` (replacing single-file `PROXMOX_INVENTORY_HOST_PATH`). Direct loopback `GET /healthz` (with loopback `Host` and no `X-Forwarded-For`/`Forwarded`) stays reachable under restricted `PROXMOX_HTTP_ALLOWED_HOSTS` / `CIDRS`.
7. **Clean Library Entrypoint & Domain Accuracy (`REQ-113..REQ-119`):**
   - `src/index.ts` is strictly side-effect-free on import and exports `PlanStore`, `SingleUseNonceStore`, `HttpSlidingWindowRateLimiter`, `createNdjsonAuditSink`, and `RuntimeSecurityState`; CLI entrypoint lives in `dist/cli.js`.
   - `proxmox_get_doc_topic` rejects `product: "all"`; `proxmox_audit_vmware_migration` requires core fields in Zod; `proxmox_provision_guest` rejects IPv4 `ip: "auto"` and enforces preflight grow-only disk validation; `proxmox_check_fleet_cves` parses real NVD v2.0 `cpeMatch` ranges with full Debian `dpkg` version comparison.

---

## Migration Guide (`v1.x -> v2.0.0`)

1. **Safe Mode v2 (`plan_id` only, no `signed_plan` / `explicit_approved`):**
   - `proxmox_plan_remediation` no longer returns `approvalCode` or `signatureHex` to the LLM; pass only `plan_id` to `proxmox_apply_planned_change`.
   - Under `PROXMOX_APPROVAL_MODE=code-only` (default), read the 128-bit Base32 code from server `stderr` and supply it as `approval_code`.
   - Under `PROXMOX_APPROVAL_MODE=elicitation-required`, `explicit_approved` was removed; the client must support MCP `elicitInput` (otherwise `APPROVAL_UNAVAILABLE`).
   - `PROXMOX_APPROVAL_MODE=auto` is rejected on Streamable HTTP (`EXIT_CONFIG`).
2. **Stdio Least-Privilege Scopes (`PROXMOX_STDIO_SCOPES`):**
   - Stdio now runs under a synthetic principal defaulting to `proxmox:read,proxmox:audit`. If you intentionally run mutations over stdio, explicitly set `PROXMOX_STDIO_SCOPES=proxmox:read,proxmox:audit,proxmox:mutate` (and `proxmox:semaphore` if using Semaphore).
3. **Server-Side SARIF & Export Confinement (`PROXMOX_EXPORT_DIR`):**
   - `proxmox_export_compliance_sarif` computes CIS reports server-side (`cis_report` input parameter removed) and confines writes inside `PROXMOX_EXPORT_DIR`.
4. **Opt-In NVD CVE Feed (`PROXMOX_NVD_ENABLED`):**
   - Live NVD v2.0 queries are now **disabled by default** (`PROXMOX_NVD_ENABLED=false`). Set `PROXMOX_NVD_ENABLED=true` if you want live NVD enrichment alongside the bundled offline catalog.
5. **Mandatory `.sha256` Sidecar for `proxmox_diff_config`:**
   - Baselines without an adjacent `.sha256` file now fail closed instead of silently skipping digest verification.
6. **Strict Per-Tool Zod Input Schemas & `snake_case` Semaphore Inputs:**
   - Unknown parameters on any tool call are rejected strictly. `proxmox_semaphore_run_template` uses `template_id` and `dry_run_task_id` (`snake_case`).
7. **Removed Deprecated Export:**
   - `createWave2BRoHandlers` (`src/mcp/roHandlers.ts`) and unused `EXIT_RUNTIME` were removed; use `createLiveRoHandlers` / `createFullRuntimeHandlers`.

## License

MIT — Copyright (C) 2026 Tecno Consultores. See [LICENSE](LICENSE).
