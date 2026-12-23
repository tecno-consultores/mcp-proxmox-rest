<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (C) 2026 Tecno Consultores -->

# 0003. Multi-Tenant OIDC JWKS Authentication with DNS Pinning & Fail-Closed Offline Boundary

- **Date:** 2026-12-23
- **Status:** Accepted

## Context
Enterprise Proxmox fleets serving multiple SRE and SecOps teams over Streamable HTTP require centralized identity lifecycle (key rotation, short-lived tokens, tenant roles) without manually rotating static PEM public keys or static bearer secrets across every container restart. At the same time, fetching remote JWKS documents introduces SSRF, DNS-rebinding TOCTOU, memory exhaustion, and DoS amplification (unknown-`kid` cache-busting) risks.

## Decision
1. **OIDC JWKS Discovery (`PROXMOX_OIDC_JWKS_URL`):** Support `ES256` (strict `prime256v1`) and `RS256` (`>= 2048`-bit RSA) JWT verification against remote HTTPS JWKS endpoints via a persistent singleton `OidcJwksVerifier` (`src/security/oidcJwks.ts`, wired through `src/runtime/securityState.ts`).
2. **Pre-Validation Before Network Fetch:** Parse and structurally validate JWT syntax, header `alg`/`kid`, and rejection of unsupported `crit` headers BEFORE triggering any JWKS HTTP fetch, blocking unauthenticated traffic from probing the IdP.
3. **DNS-Pinned Fetch & Streaming Cap:** Resolve and validate target IPs against public-IP/SSRF rules, pin the validated IP inside an `undici` `Agent` connector (preventing DNS-rebinding TOCTOU), and stream responses through `readStreamBounded` capped at `256 KiB`.
4. **Resilience Without Amplification:** Enforce bounded positive cache TTL (`<= 3600s`), `30s` cooldown on unknown-`kid` and transport failures, and up to `15m` `stale-if-error` fallback on already-validated keys during transient IdP outages.
5. **Strict RBAC Role Ceiling & Offline Fail-Closed:** Intersect token-claimed scopes with `ROLE_MAX_SCOPES[role]` (`viewer` <= `read`, `secops` <= `read+audit`, `operator` <= `read+audit+mutate`, `admin` <= all) and block remote JWKS completely when `PROXMOX_OFFLINE=true`.

## Consequences
- **Positive:** Seamless enterprise IdP integration (Keycloak, Authentik, Okta, Entra ID) with automatic key rotation, zero DNS-rebinding window, and zero privilege escalation via forged scope claims.
- **Trade-off:** Air-gapped deployments (`PROXMOX_OFFLINE=true`) must use local `0600` PEM public keys (`PROXMOX_JWT_PUBLIC_KEY_FILE`), `PROXMOX_RBAC_TOKENS_FILE`, or static bearer auth (`PROXMOX_HTTP_TOKEN`).
