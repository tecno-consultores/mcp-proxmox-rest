// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

export {
  EXIT_CONFIG,
  EXIT_GUARDRAIL,
  EXIT_RUNTIME,
  EXIT_SUCCESS,
  EXIT_TRANSPORT,
  ProxmoxSecurityError,
  type SecurityErrorCode,
} from './security/errors.js';
export {
  REDACTED_MARKER,
  REDACTION_KEY_SUBSTRINGS,
  hasControlCharacters,
  isSensitiveKey,
  redactString,
  redactUnknown,
} from './security/redactor.js';
export { readSecureFileUtf8Sync, type SecureFileReadOptions } from './security/fileGuard.js';
export {
  isIpv4InCidr,
  normalizeTlsFingerprint,
  validateTargetUrl,
  verifyTlsFingerprint,
  type TargetUrlPolicy,
} from './security/ssrfGuard.js';
export {
  createPublicKeyObject,
  verifyPemJwt,
  type JwtSupportedAlg,
  type JwtVerifierConfig,
  type VerifiedJwtClaims,
} from './security/jwtVerifier.js';
export {
  MCP_SCOPES,
  OPERATOR_ROLES,
  ROLE_DEFAULT_SCOPES,
  TOOLSET_PROFILE_NAMES,
  authenticateHttpRequest,
  parseToolsetProfile,
  principalHasScope,
  type AuthMethod,
  type HttpAuthConfig,
  type McpScope,
  type OperatorRole,
  type ScopedPrincipal,
  type ToolsetProfileName,
} from './security/rbac.js';
export {
  loadFleetInventoryFile,
  parseFleetInventoryContent,
  resolveTargetSecret,
  type FleetInventory,
  type FleetTarget,
  type ProxmoxTargetKind,
} from './config/inventory.js';
export {
  TargetCircuitBreaker,
  type CircuitBreakerOptions,
  type CircuitSnapshot,
  type CircuitState,
} from './proxmox/circuitBreaker.js';
export {
  ProxmoxRestClient,
  buildAuthHeader,
  buildPinnedTlsConnectOptions,
  createPinnedTlsDispatcher,
  verifyPeerCertificateFingerprint,
  type PinnedTlsConnectOptions,
  type ProxmoxRestClientOptions,
  type RestAuthScheme,
  type RestFetchFn,
  type RestFetchResponse,
} from './proxmox/restClient.js';
export {
  ALL_TOOL_DESCRIPTORS,
  MAX_MCP_TOOLS,
  MUTATION_TOOL_NAMES,
  selectAuthorizedTools,
  type ToolDescriptor,
  type ToolSelectionContext,
} from './mcp/toolCatalog.js';
export {
  ToolOutputEnvelopeSchema,
  ToolStatusSchema,
  buildValidatedToolResult,
  type McpDualToolResult,
  type ToolOutputEnvelope,
  type ToolStatus,
} from './mcp/outputEnvelope.js';
export {
  createStreamableHttpServer,
  type StreamableHttpServerOptions,
} from './mcp/httpTransport.js';
export {
  createProxmoxMcpServer,
  type ProxmoxServerContext,
  type ProxmoxServerOptions,
  type ToolHandlerFn,
} from './server.js';
export { CLI_VERSION, formatHelpText, runCli, type CliRuntimeIo } from './cli.js';
