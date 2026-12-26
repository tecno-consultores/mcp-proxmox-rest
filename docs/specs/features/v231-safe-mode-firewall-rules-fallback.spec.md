<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (C) 2026 Tecno Consultores -->

# Feature Spec: Safe Mode v2 Firewall Rules Fallback & Deterministic Rollback on Snapshot-Unsupported Storage

- **Spec-ID:** SPEC-V231-SAFEMODE-FIREWALL-RULES-FALLBACK
- **Status:** APPROVED
- **Lifecycle:** IMPLEMENTED (`v2.3.1`)
- **Origin:** FORWARD
- **Scope:** `src/proxmox/liveSafeMode.ts`, `src/proxmox/firewallRuleRollback.ts`, `src/version.ts`, `tests/`
- **Updated:** 2026-12-26
- **Approved-From:** Operator explicit approval in chat (`2026-12-26`, `SPEC-V231-SAFEMODE-FIREWALL-RULES-FALLBACK`, `v2.3.1`)

## 1. Requirements (EARS)

- **REQ-095** `[MUST]` (`Event-Driven`): WHEN `proxmox_apply_planned_change` executes a Safe Mode v2 mutation against a guest (`guest !== null`), THE SYSTEM SHALL unconditionally enforce `assertMatchesSignedPlan` and `assertAuthoritativeGuestProtection` (blocking protected tags `prod`, `protected`, `quorum`, `pinned` unless `override_protected_tags: true`) before any snapshot or fallback logic; WHERE the mutation targets an eligible config or firewall endpoint — strictly `PUT /api2/json/nodes/{node}/{qemu|lxc}/{vmid}/config`, `PUT /api2/json/nodes/{node}/{qemu|lxc}/{vmid}/firewall/options`, `POST /api2/json/nodes/{node}/{qemu|lxc}/{vmid}/firewall/rules`, or `PUT /api2/json/nodes/{node}/{qemu|lxc}/{vmid}/firewall/rules/{pos}` without `moveto` — THE SYSTEM SHALL proactively query `GET /api2/json/nodes/{node}/{qemu|lxc}/{vmid}/feature?feature=snapshot` and, IF `hasFeature` is `false` or `0`, THE SYSTEM SHALL skip `POST .../snapshot` (avoiding failed `vzsnapshot`/`qmsnap` tasks in Proxmox Task Log), capture pre-mutation config/rules state (`cfg_<snapName>`), and emit `snapshot_fallback: "config_only_storage_unsupported"` in `SafeModeExecutionReceipt.warnings`; IF `/feature` is truthy or unavailable with a non-auth response, THE SYSTEM SHALL execute `POST .../snapshot` and degrade reactively on `SNAPSHOT_UNSUPPORTED_RE` with the same warning; IF `/feature` or `POST .../snapshot` fails with HTTP `401`/`403`, `PERMISSION_DENIED`, `UPID_TIMEOUT`, or a transport error, OR IF the mutation targets any non-eligible endpoint/method (including disk/storage operations, migrations, or `PUT .../firewall/rules/{pos}` containing `moveto`), THEN THE SYSTEM SHALL fail closed without degrading.
- **REQ-096** `[MUST]` (`Event-Driven`): WHEN Safe Mode v2 captures pre-mutation state for `POST /api2/json/nodes/{node}/{qemu|lxc}/{vmid}/firewall/rules`, THE SYSTEM SHALL fetch `GET .../firewall/rules` and preserve an immutable copy of the ordered pre-mutation rules array; WHEN post-fix verification queries an endpoint returning a JSON array with `verify_field` set, THE SYSTEM SHALL return `true` if any array entry satisfies `entry[verify_field] === verify_expected`; WHEN rolling back a `cfg_*` snapshot for `POST .../firewall/rules`, THE SYSTEM SHALL fetch live `GET .../firewall/rules`, locate the expected inserted index (`body.pos` when a non-negative integer, otherwise `0`), and execute `DELETE .../firewall/rules/{pos}` (passing `?digest=<encoded>` when the live target rule exposes a safe `digest`) ONLY IF `afterRules.length === previousRules.length + 1`, the live rule at `{pos}` matches all rule fields supplied in `action.body`, and removing `{pos}` reproduces `previousRules` 1-to-1 (ignoring `pos`, `digest`, `ipversion`), followed by post-delete `GET .../firewall/rules` verification; IF any exact-match invariant fails THEN THE SYSTEM SHALL NOT issue `DELETE` and SHALL return `false`; WHEN capturing and rolling back `PUT /api2/json/nodes/{node}/{qemu|lxc}/{vmid}/firewall/rules/{pos}` (without `moveto`), THE SYSTEM SHALL capture only mutated rule fields (excluding volatile metadata `pos`, `digest`, `ipversion`) and restore them via `PUT .../firewall/rules/{pos}` (with `delete` for newly added keys and without replaying stale `digest`), verified via `GET .../firewall/rules/{pos}`.
- **REQ-097** `[MUST]` (`Ubiquitous`): THE SYSTEM SHALL maintain `CC <= 5`, `sonarjs/cognitive-complexity <= 5`, `max-params <= 4`, `0` ESLint/Prettier/`tsc` errors, `>= 95%` per-file coverage across lines/statements/branches/functions, Stryker `MSI >= 80%`, updated Graphify AST, and a freshly compiled `dist/` artifact (`make qa-build`) with unit/regression tests covering proactive `/feature` skip, reactive `SNAPSHOT_UNSUPPORTED_RE` fallback on `POST .../firewall/rules` and `PUT .../firewall/rules/{pos}`, deterministic `DELETE` and `PUT` rollbacks (including safe abort on mismatch), and preserved `FAIL_CLOSED` guards (`prod` tags, `403`, `UPID_TIMEOUT`, `moveto`, and non-eligible endpoints).

## 2. Out of Scope (Anti-YAGNI)

- Degrading Safe Mode snapshots for destructive/disk/migration endpoints (`POST .../migrate`, `PUT .../resize`, disk ops, `POST .../config`), HTTP `401`/`403`, `PERMISSION_DENIED`, or `UPID_TIMEOUT`.
- Supporting `moveto` rule reordering under config-only fallback (remains fail-closed requiring native snapshot).
- Expanding fallback to `/firewall/aliases`, `/firewall/ipset`, cluster-level firewall rules (already guest-less config-only), or host package/OS operations.
- Auto-pushing commits to remote Git repositories (`QA-GIT-GATE-01`).

## 3. Contracts & Behavioral Invariants

- **Pre-Check Endpoint:** `GET /api2/json/nodes/{node}/{qemu|lxc}/{vmid}/feature?feature=snapshot` (Proxmox VE native `VM.Audit` endpoint; returns `{ data: { hasFeature: boolean | 0 | 1 } }`).
- **Rollback Endpoints:**
  - `POST .../firewall/rules` -> `DELETE .../firewall/rules/{pos}` (with optional `?digest=<sha1>` query parameter).
  - `PUT .../firewall/rules/{pos}` -> `PUT .../firewall/rules/{pos}` (mutated fields + `delete` for added keys; excludes `pos`, `digest`, `ipversion`).
- **Security & Isolation:** `assertMatchesSignedPlan`, Triple-Lock (`PROXMOX_ALLOW_WRITES=true`, `allow_writes: true`, `proxmox:mutate`), single-use `PlanStore` + out-of-band `approval_code`/`elicitInput`, and `assertAuthoritativeGuestProtection` remain unconditional and fail-closed.

## 4. Conformance Matrix

| REQ-ID | Priority | Status | Implementation | Verification Test | Notes |
| :--- | :---: | :---: | :--- | :--- | :--- |
| REQ-095 | MUST | PASS | `src/proxmox/liveSafeMode.ts:L416`, `src/proxmox/firewallRuleRollback.ts:L54` | `tests/v231SafeModeFirewallFallback.unit.ts:L83` | Proactive `/feature?feature=snapshot` (HTTP `400/404/405/501` fall-through only) + reactive `SNAPSHOT_UNSUPPORTED_RE` fallback on `POST`/`PUT` firewall rules, preserving `FAIL_CLOSED` guards |
| REQ-096 | MUST | PASS | `src/proxmox/firewallRuleRollback.ts:L203`, `src/proxmox/liveSafeMode.ts:L333` | `tests/v231SafeModeFirewallFallback.unit.ts:L271` | Deterministic `DELETE .../firewall/rules/{pos}` (`?digest=`) rollback with exact-match guard, `PUT` rule rollback excluding volatile keys, and array post-fix verification |
| REQ-097 | MUST | PASS | `src/proxmox/liveSafeMode.ts:L569`, `src/version.ts:L4` | `tests/v231SafeModeFirewallFallback.unit.ts:L893` | `CC <= 5`, `>= 95%` per-file coverage, `MSI >= 80%`, `v2.3.1` parity, updated AST & compiled `dist/` |
