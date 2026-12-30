<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (C) 2026 Tecno Consultores -->

# 0005. Official Proxmox Docs & NVD External Egress Allowlist

- **Date:** 2026-12-23
- **Status:** Accepted

## Context
Two capabilities optionally contact external HTTPS endpoints: official Proxmox documentation grounding (`pve.proxmox.com/pve-docs/`, `pbs.proxmox.com/docs/`) and live NIST NVD v2.0 CVE enrichment (`services.nvd.nist.gov`). Allowing unconstrained `fetch()` calls or unsolicited network egress breaks air-gapped compliance and exposes SSRF/memory-DoS surfaces.

## Decision
1. **Strict Origin & Path Allowlist (`src/security/externalFetch.ts`):** Permit external HTTPS `:443` fetches strictly to explicitly allowlisted origins/prefixes (`pve.proxmox.com/pve-docs/`, `pbs.proxmox.com/docs/`, `services.nvd.nist.gov/rest/json/cves/2.0`, and `registry.npmjs.org/@sinfallas/mcp-proxmox-rest/latest` for `doctor --live`), rejecting raw IPs, userinfo, control chars, `NFKC`/3x-encoded traversal (plus residual `%`), non-public DNS results (IPv4 + canonical 128-bit IPv6 incl. 6to4, Teredo, NAT64, TEST-NET-1/2/3), and excessive redirects (`<= 1` with re-validation and header stripping).
2. **Zero-`eval` Schema Parsing & Streaming Caps:** Extract `apiSchema` from `apidoc.js` using a linear bracket-balanced parser (`src/services/docsSchemaParser.ts`) without `eval`/`vm`, bounded by `readStreamBounded` (`<= 8 MiB` `apidoc.js`, `<= 2 MiB` HTML, `<= 4 MiB` NVD JSON, `<= 64 KiB` npm registry JSON).
3. **Opt-In NVD (`PROXMOX_NVD_ENABLED=false` Default):** Keep live NVD CVE enrichment disabled by default so `proxmox_check_fleet_cves` performs zero unsolicited Internet egress unless `PROXMOX_NVD_ENABLED=true` and `PROXMOX_OFFLINE!=true`.
4. **Local-Node & Offline Fallback:** Support fetching `/pve-docs/api-viewer/apidoc.js` directly from an authorized inventory PVE node (`source: 'local_node'`) and degrade gracefully to bundled offline catalogs (`OFFLINE_PROXMOX_API_INDEX`, `OFFLINE_CVE_CATALOG`).

## Consequences
- **Positive:** Zero unsolicited external traffic out of the box, deterministic air-gap execution, and hardened anti-SSRF defense for all external lookups.
- **Trade-off:** Operators wanting real-time NVD enrichment beyond the curated offline CVE catalog must explicitly set `PROXMOX_NVD_ENABLED=true`.
