# SPDX-License-Identifier: MIT
<!-- QA-11X Enterprise Governance -->

# 🤖 AI Agent Directives & Technical Governance — mcp-proxmox-rest

<!-- QA_11X_MCP_CONNECTOR_START -->
## 🤖 QA 11X Thin-Repo Connector (`@sinfallas/mcp-qa-11x`)

Project `mcp-proxmox-rest` enforces **Enterprise QA-11X** (`node-backend`). Do NOT duplicate global skills/rules in `.agents/`.

- **Language:** Reply in user's prompt language; commits/human docs match `README.md`/`CHANGELOG.md` (EN canonical + `.es.md` mirrors; single-language EN for `docs/specs/features/*.spec.md`; concise EN for `AGENTS.md` & `.agents/**`).
- **Tier & Routing (`qa-11x-architect` + MCP `qa-11x`):** Announce `[QA-11X | Tier: <tier> | Path: <DOCS_ONLY|MICRO_CHANGE|FULL_11X>]` (`.qa-11x.json` v3, `enterprise`, `requireFeatureSpecs: true`; `/plan` reads `<=80L`; sync `CHANGELOG`/`TESTING`/`ROADMAP` pre-commit). Paths: `DOCS_ONLY` (`0` Docker), `MICRO_CHANGE` (`<=3` files), `FULL_11X` (`/plan` + approved spec + `session_flight_recorder`).
- **Gates:** (1) **Rule Zero** — serialized non-root ephemeral Docker (`run_ephemeral_qa`/`make`, 1 container at a time, `--rm --restart=no --network none`); (2) **AST-First & Critique** — `inspect_ast_blast_radius` pre-edit, verify premises; (3) **`QA-TEST-SYNC-01`** — co-evolve unit (`>=95%`), mutation (`MSI>=80%`), BATS & SDK suites; (4) **`QA-GIT-GATE-01`** — `certify_11x_gate`, `clean_workspace_11x`, local `git commit` only (NEVER auto-`git push`).
<!-- QA_11X_MCP_CONNECTOR_END -->

## Domain Constitutional Boundaries (`@sinfallas/mcp-proxmox-rest` v3.2.0)

- **Zero SSH & Zero External DB:** Operate strictly over native HTTPS REST APIs (Proxmox VE `:8006`, Proxmox Backup Server `:8007`, read-only PDM 1.0 GA `:8443`, and opt-in Semaphore REST API) with optional private CA (`tls_ca_file` / `SEMAPHORE_TLS_CA_FILE`) or SHA-256 TOFU pinning. Never embed `ansible-core`, SSH keys, or external databases.
- **Read-Only Default & Fail-Closed Safe Mode v2 (`v3.2.0`):** `23` read-only/export tools work out of the box under default `PROXMOX_STDIO_SCOPES=proxmox:read,proxmox:audit` (`24` non-mutation tools incl. `proxmox_export_guest_blueprint` per ADR-0010 + `6` mutation tools = `30` tools across `5` profiles; `proxmox_plan_remediation` requires `proxmox:mutate` scope; `write_file=true` on `proxmox_export_guest_blueprint` requires `proxmox:audit` or `proxmox:mutate`); all `6` mutation tools (including curated `proxmox_provision_guest` per ADR-0009; zero guest `DELETE` endpoints) remain locked unless `PROXMOX_ALLOW_WRITES=true`, per-target `allow_writes: true`, and mandatory principal `proxmox:mutate` / `proxmox:semaphore` scope (`PROXMOX_STDIO_SCOPES` on stdio, RBAC/JWT intersected with `ROLE_MAX_SCOPES` on HTTP) are all explicitly granted. Remediation apply and live guest provisioning consume domain- and principal-bound single-use `plan_id`s (`PlanStore` v3: 128-bit Base32 codes, 3-attempt lockout) with out-of-band `stderr` approval code (`code-only`, the sole mode allowed on Stateless HTTP) or real MCP `elicitInput` (stdio-only).
- **Ecosystem Non-Overlap:** Defer Linux host OS CVE/patching to `HostGrid`, cloud IaC & CD/deploy-gate verification to `ops-11x`, and host package installation (`myapt`/`midocker`/`ops-11x-target-host`) outside the MCP server.
