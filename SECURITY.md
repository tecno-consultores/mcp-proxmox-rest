<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (C) 2026 Tecno Consultores -->

# 🔒 Security Policy — `@sinfallas/mcp-proxmox-rest`

> 🌐 **Language:** **English (Canonical)** · [🇪🇸 Leer en Español](SECURITY.es.md)

## Supported Versions

| Version | Supported |
| :--- | :--- |
| `v1.1.x` (GA) | ✅ Active support |

## Zero-Trust Security Architecture (QA-11X / DISA STIG V6R5 / OWASP ASVS 5.0)

- **Zero SSH & Zero Cleartext Secrets (`SEC-10`, `PVE-ZERO-SSH-01`):** v1 uses HTTPS REST APIs exclusively (PVE `:8006`, PBS `:8007`, read-only PDM `:8443`, and opt-in Semaphore REST API). Fleet inventory (`chmod 0600`) stores only environment variable names (`token_secret_env`), never cleartext secrets. SSH keys remain strictly inside Semaphore Vault (`OPS-ZERO-CLEARTEXT-SECRETS-01`).
- **Read-Only by Default & Triple-Lock Safe Mode (`PVE-READONLY-DEFAULT-01`):** All 5 mutation tools remain fail-closed unless `PROXMOX_ALLOW_WRITES=true`, per-target `allow_writes: true`, and `proxmox:mutate` / `proxmox:semaphore` RBAC scope are granted. Protected tags (`prod`, `protected`, `quorum`, `pinned`) block mutations by default, and `pdm` targets are strictly read-only fail-closed.
- **Transport & SSRF Boundary (`SEC-09`):** HTTPS-only (`TLS >= 1.2`) with optional 64-hex SHA-256 TOFU certificate pinning, DNS/CIDR SSRF allowlist, and strict air-gap mode (`PROXMOX_OFFLINE=true`).
- **Recursive Redaction (`SEC-06`):** `34` sensitive key patterns + regex rules strip `PVEAPIToken`, `PBSAPIToken`, `PVEAuthCookie`, `CSRFPreventionToken`, Bearer tokens, PEM blocks, and secret keys from all tool outputs, logs, and SARIF 2.1.0 exports.
- **Streamable HTTP Auth:** Fail-closed Host/proxy allowlists, `0600` RBAC config, local `ES256`/`RS256` PEM JWT validation, and remote HTTPS OIDC JWKS discovery (`PROXMOX_OIDC_JWKS_URL`, blocked under `PROXMOX_OFFLINE=true`) enforcing `iss`, `aud`, `exp`, `mcp_role`, and `proxmox:*` scopes.
- **Rule Zero:** All tests, linters, and security audits run inside non-root ephemeral Docker containers (`QA-GIT-GATE-01`).

## Reporting a Vulnerability

Please report security vulnerabilities privately to **Tecno Consultores (`@tecno-consultores` / `soporte@tecnoconsultores.net`)** before opening public issues.
