<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (C) 2026 Tecno Consultores -->

# 0007. Safe Mode v2: Server-Side `PlanStore`, Out-of-Band Approval & Real MCP Elicitation

- **Date:** 2026-12-23
- **Status:** Accepted (Breaking Change in `v2.0.0`)

## Context
In `v1.x`, `proxmox_plan_remediation` returned `approvalCode` (derived from `signatureHex`) and the full `signedPlan` payload directly to the LLM caller, while `elicitation-required` accepted a caller-controlled `explicit_approved: true` boolean. An LLM (or prompt injection) could therefore self-approve mutations without genuine human confirmation. Additionally, `guest` target details were outside the HMAC signature, stdio bypassed the 3rd RBAC lock, and `UPID_TIMEOUT` triggered blind rollbacks while a long Proxmox task might still be running.

## Decision
1. **Server-Side `PlanStore` (`src/proxmox/planStore.ts`):** Store signed remediation plans strictly in server memory (`<= 256` entries with expired-first eviction, TTL `<= 300s`, atomic single-use consumption). `proxmox_plan_remediation` returns only `plan_id`, `expires_at`, `requires_approval`, and human summary — never `approvalCode` or `signatureHex`.
2. **Out-of-Band Approval & Real MCP Elicitation:**
   - Generate an independent 128-bit cryptographically random Base32 `approvalCode` (never derived from HMAC).
   - Under `PROXMOX_APPROVAL_MODE=code-only` (default), emit the approval code exclusively to server `stderr` (never in MCP tool JSON or NDJSON audit logs).
   - Under `PROXMOX_APPROVAL_MODE=elicitation-required`, invoke real MCP SDK `server.elicitInput(...)` when the connected client advertises elicitation capability; fail closed with `APPROVAL_UNAVAILABLE` otherwise. Remove the self-approvable `explicit_approved` parameter completely.
   - Forbid `PROXMOX_APPROVAL_MODE=auto` on Streamable HTTP transport (`EXIT_CONFIG`).
3. **Signed Guest Identity & Mandatory Triple-Lock:** Include `guest` (`node`, `kind`, `vmid` or `null`) in the canonical HMAC payload; read guest identity exclusively from the verified plan in `liveSafeMode.ts`. Construct a synthetic `ScopedPrincipal` on stdio from `PROXMOX_STDIO_SCOPES` (default `proxmox:read,proxmox:audit`) so all 3 write locks (`PROXMOX_ALLOW_WRITES=true`, target `allow_writes=true`, and principal scope) apply uniformly across stdio and HTTP.
4. **Safe UPID Timeout Handling:** Never auto-rollback on `UPID_TIMEOUT` (an in-flight backup/migration may still complete); return `applied: 'unknown'` with UPID and node for operator inspection. Preserve pre-mutation snapshots by default and report `preSnapshotId`.

## Consequences
- **Positive:** Eliminates LLM self-approval bypasses, prevents guest-redirection tampering, enforces true least privilege on stdio, and eliminates destructive timeout rollbacks.
- **Trade-off:** SemVer breaking change (`v2.0.0`): callers must pass `plan_id` (not `signed_plan` or `explicit_approved`) and explicitly add `proxmox:mutate` / `proxmox:semaphore` to `PROXMOX_STDIO_SCOPES` when intentionally running stdio mutations.
