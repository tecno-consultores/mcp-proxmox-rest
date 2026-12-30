<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (C) 2026 Tecno Consultores -->

# 0009. Curated Safe Mode v2 Guest Provisioning over Official Proxmox VE REST API

- **Date:** 2026-12-24
- **Status:** Accepted (Controlled Amendment to [ADR-0002](0002-rest-only-core-and-optin-semaphore-connector.md) in `v2.2.0`)

## Context

In [ADR-0002](0002-rest-only-core-and-optin-semaphore-connector.md), `@sinfallas/mcp-proxmox-rest` intentionally refrained from exposing guest creation endpoints because Proxmox provisioning was previously delegated to OpenTofu with the third-party `bpg/proxmox` community provider. However, neither HashiCorp nor Proxmox Server Solutions GmbH maintains an official Terraform/OpenTofu provider for Proxmox VE, leading to provider schema drift, missing LXC feature parity, and custom Golden Template maintenance overhead.

Meanwhile, Wave 3 of the Ops-11X ecosystem standardizes on a simplified hybrid delivery stack:
- **Public Cloud (AWS, Azure):** OpenTofu with official cloud providers + DEB822 `cloud-init`.
- **On-Premise Proxmox VE:** direct curated provisioning over the official Proxmox VE HTTPS REST API (`/api2/json`) using official Ubuntu 26.04 templates/cloud images and strictly preserving `PVEAPIToken` zero-trust authentication (zero `root@pam` password tickets, zero SSH execution inside the MCP server).

## Decision

1. **Single Curated Provisioning Tool (`proxmox_provision_guest`):** Amend ADR-0002 by adding exactly **1** curated mutation tool (`MAX_MCP_TOOLS: 28 -> 29`: `23` read-only/plan/export/docs + `6` opt-in mutations), exposed strictly in profile `full` and requiring scope `proxmox:mutate`. Do **not** expose raw CRUD endpoints (`delete_vm`, `destroy_lxc`, `wipedisk`) or `root@pam` ticket authentication.
2. **Safe Mode v2 Triple-Lock & Server-Side `PlanStore`:** Default `dry_run: true` executes read-only pre-flight checks (node RAM/CPU headroom, active storage capacity, bridge/VLAN presence, `cluster/nextid` or collision check, official template/image presence) and stores an HMAC-SHA256 signed plan in server-side `PlanStore` (`TTL <= 300s`). Live apply (`dry_run: false`) requires `PROXMOX_ALLOW_WRITES=true`, per-target `allow_writes: true`, `proxmox:mutate` scope, matching `plan_id` (tamper-verified against canonical `bodySha256`), and human confirmation (`code-only` out-of-band code or real MCP `elicitInput`; `auto` remains forbidden on HTTP). Targets of kind `pbs` and `pdm` fail closed with `PERMISSION_DENIED`.
3. **100% `PVEAPIToken` Compatibility with Docker-LXC Manual Handoff:** Because Proxmox VE (`PVE::LXC`) rejects setting LXC `features` (`nesting=1,keyctl=1`) over API tokens (`HTTP 500 only root can set 'features'`), when `kind: "lxc"` specifies `require_docker_features: true`, `proxmox_provision_guest` **never** sends the `features` field, forces `start: 0` (leaving the container stopped with validated OpenSSH keys already injected), and returns a deterministic `manual_next_step` for the human operator to toggle `Nesting + keyctl` and start the CT.
4. **QEMU Cloud-Init & Post-Provision PBS Coverage Check:** For `kind: "qemu"`, clone from an official Ubuntu Cloud-Init template (or configure an existing VM), apply `PUT /config` with strictly URL-encoded `sshkeys`, `ciuser`, `ipconfig0`, optional grow-only `PUT /resize`, and `POST /status/start`. After every provision, inspect `status/current`, redacted `config`, and `/api2/json/cluster/backup` to emit `pbs_backup_coverage`. On `UPID_TIMEOUT`, return `applied: "unknown"` with zero destructive deletion/rollback.
5. **Zero Cleartext Passwords (`SEC-06`) & Zero SSH (`PVE-ZERO-SSH-01`):** Reject cleartext `password`/`cipassword` inputs fail-closed in favor of validated OpenSSH public keys (`ssh-ed25519`, `ecdsa-sha2-*`, `ssh-rsa >= 2048`; rejecting private keys and shell metacharacters). Keep SSH host bootstrap strictly outside `mcp-proxmox-rest`.

## Consequences

- **Positive:** Eliminates unofficial `bpg/proxmox` OpenTofu drift and custom Golden Template maintenance while preserving zero-trust `PVEAPIToken`, Safe Mode v2 human approval, zero runtime dependencies, and strict layer boundaries.
- **Trade-off:** LXC containers requiring nested Docker (`require_docker_features: true`) require one deterministic manual step in Proxmox VE UI/shell to toggle `Nesting + keyctl` and start the container, trading full zero-touch privilege escalation for strict `PVEAPIToken` zero-trust security.

## Amendment (`v2.3.0` — 2026-12-25)

- **Curated LXC Template Cloning (`template_vmid`):** `proxmox_provision_guest` now accepts mutually exclusive `ostemplate` or `template_vmid` for `kind: "lxc"` over `POST /api2/json/nodes/{node}/lxc/{template_vmid}/clone` (`full: 1`, `allowtoken: true`). Preflight requires `template === 1` and enforces the privileged-LXC guardrail (`unprivileged === 0` blocked unless `approve_privileged_lxc: true`). Because Proxmox VE does not accept `ssh-public-keys` on `/clone` or `PUT /config`, `ssh_public_keys` is optional exclusively on LXC clone and rejected fail-closed (`INVALID_CONFIG`) if supplied. When `require_docker_features: true` and the source LXC template already declares both `nesting=1` and `keyctl=1`, `manual_next_step` is omitted and `start: true` runs directly without ever sending `features` over `PVEAPIToken`. Disk resize (`PUT /resize` on `rootfs`) is strictly grow-only and invoked only when `disk_gb` is explicitly provided.
- **Additional Curated Guest Parameters:** Adds optional `swap_mb` and `nameserver` (LXC-only, fail-closed on QEMU) plus `onboot` and `description` (LXC and QEMU), all bound into the HMAC-SHA256 `bodySha256` signed plan.

## Amendment (`v2.3.2` / `v3.0.0` — 2026-12-28)

- **Fail-Closed LXC `unprivileged` (`REQ-102`):** LXC templates and guests are treated as unprivileged strictly when `unprivileged === 1 || '1'` (`undefined` is treated as privileged per `PVE::LXC::Config`, requiring `approve_privileged_lxc: true` signed into the plan).
- **Stateless HTTP Approval & PlanStore v3 (`REQ-106`, `REQ-107`, `REQ-118`):** On Streamable HTTP, only `PROXMOX_APPROVAL_MODE=code-only` is permitted (`elicitation-required` and `auto` are stdio-only). Provisioning plans use domain- and principal-bound `PlanStore` v3 (`domain: 'provision'`) with 128-bit Base32 codes and 3-attempt lockout, reject IPv4 `ip: "auto"`, enforce `storage.content` (`rootdir`/`images`), and fail safe on partial creation (`applied: false, created: true`).
