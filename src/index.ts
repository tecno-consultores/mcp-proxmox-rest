// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

export {
  EXIT_CONFIG,
  EXIT_GUARDRAIL,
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
export {
  MAX_SECURE_FILE_BYTES,
  isPathEscapingBase,
  readSecureFileUtf8Sync,
  type SecureFileReadOptions,
} from './security/fileGuard.js';
export {
  HttpSlidingWindowRateLimiter,
  SingleUseNonceStore,
  createNdjsonAuditSink,
  formatRedactedErrorLog,
  type AuditSinkFn,
  type HttpAuditRecord,
  type RateLimitOptions,
} from './security/httpSecurity.js';
export {
  isIpInCidr,
  isIpv4InCidr,
  isIpv6InCidr,
  normalizeTlsFingerprint,
  validateTargetUrl,
  verifyTlsFingerprint,
  type TargetUrlPolicy,
} from './security/ssrfGuard.js';
export {
  createPublicKeyObject,
  extractJwtHeaderKid,
  verifyJwtWithKey,
  verifyPemJwt,
  type JwtClaimValidationConfig,
  type JwtSupportedAlg,
  type JwtVerifierConfig,
  type VerifiedJwtClaims,
} from './security/jwtVerifier.js';
export {
  OidcJwksVerifier,
  type JwksFetchFn,
  type JwksFetchResponse,
  type OidcJwksConfig,
} from './security/oidcJwks.js';
export {
  MCP_SCOPES,
  OPERATOR_ROLES,
  ROLE_DEFAULT_SCOPES,
  TOOLSET_PROFILE_NAMES,
  authenticateHttpRequest,
  authenticateHttpRequestAsync,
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
  DEFAULT_EXTERNAL_TIMEOUT_MS,
  MAX_APIDOC_BYTES,
  MAX_DOC_HTML_BYTES,
  MAX_NPM_REGISTRY_BYTES,
  NPM_PACKAGE_LATEST_PATH,
  NPM_PACKAGE_LATEST_URL,
  NPM_REGISTRY_ORIGIN,
  PBS_APIDOC_URL,
  PBS_DOCS_ORIGIN,
  PVE_APIDOC_URL,
  PVE_DOCS_ORIGIN,
  assertAllowedApiDocUrl,
  assertAllowedNpmRegistryUrl,
  assertAllowedProxmoxDocUrl,
  isBlockedNonPublicIp,
  safeExternalFetch,
  type DnsLookupAllFn,
  type SafeExternalFetchOptions,
  type SafeExternalFetchResult,
} from './security/externalFetch.js';
export {
  DOCS_INDEX_TTL_MS,
  DOCS_NEGATIVE_TTL_MS,
  OFFICIAL_GUIDE_CATALOG,
  OFFLINE_PROXMOX_API_INDEX,
  ProxmoxDocsCache,
  extractApiSchemaJson,
  extractReadableDocText,
  getProxmoxDocTopic,
  parseProxmoxApiDocJs,
  searchProxmoxDocs,
  type DocsGroundingDeps,
  type GetProxmoxDocTopicParams,
  type LoadedApiIndex,
  type ProxmoxApiMethodDoc,
  type ProxmoxDocEntry,
  type ProxmoxDocKind,
  type ProxmoxDocKindFilter,
  type ProxmoxDocProduct,
  type ProxmoxDocProductFilter,
  type ProxmoxDocSource,
  type SearchProxmoxDocsParams,
} from './services/docsGrounding.js';
export {
  OSHP_SECURITY_HEADERS,
  createStreamableHttpServer,
  type StreamableHttpServerOptions,
} from './mcp/httpTransport.js';
export {
  createProxmoxMcpServer,
  type ProxmoxServerContext,
  type ProxmoxServerOptions,
  type ToolHandlerFn,
} from './server.js';
export {
  CLI_VERSION,
  formatHelpText,
  parseServeFlags,
  runCli,
  runServeAsync,
  type CliRuntimeIo,
  type ServeFlags,
} from './cli/runner.js';
export {
  MAX_PAGINATION_LIMIT,
  assertReadonlyApiQuery,
  normalizePagination,
  paginateList,
  type ReadonlyQueryPlan,
} from './proxmox/readonlyGuard.js';
export {
  analyzeClusterHealth,
  analyzeNetworkAndFirewall,
  analyzePbsAndBackupCoverage,
  analyzeSnapshots,
  analyzeStorageAndCeph,
  analyzeWorkloads,
  isIacManagedTags,
  run360Diagnostics,
  type BackupRecord,
  type DiskStatus,
  type FirewallRuleSummary,
  type FleetDiagnosticInput,
  type NodeTelemetry,
  type PbsDatastoreSummary,
  type SnapshotRecord,
  type StoragePoolStatus,
  type WorkloadSummary,
} from './services/diagnostics.js';
export {
  CIS_30_DIRECTIVES,
  evaluateCisAudit,
  type CisAuditReport,
  type CisDirective,
  type CisDirectiveResult,
  type CisEvaluationInput,
  type CisOutcome,
  type CisSeverity,
} from './services/cisAudit.js';
export {
  OFFLINE_CVE_CATALOG,
  checkFleetCves,
  isVersionLessThan,
  type CveAdvisory,
  type CveCheckOptions,
  type CveCheckReport,
  type DetectedComponent,
  type FleetComponentName,
} from './services/cveMatcher.js';
export {
  canonicalizeConfig,
  computeSha256Hex,
  diffConfigAgainstBaseline,
  saveGoldenSnapshot0600,
  type ConfigDiffOptions,
  type ConfigDiffResult,
  type ConfigDriftEntry,
} from './services/configDiff.js';
export {
  evaluateChangeBlastRadius,
  type BlastRadiusInput,
  type BlastRadiusReport,
  type BlastRiskLevel,
} from './services/blastRadius.js';
export {
  auditVmwareMigration,
  type VmwareMigrationInput,
  type VmwareMigrationReport,
} from './services/vmwareMigration.js';
export {
  PlanStore,
  generateIndependentApprovalCode,
  type ConsumePlanInput,
  type PlanDomain,
  type PlanLookupFilter,
  type PutPlanOptions,
  type StoredPlanReceipt,
} from './proxmox/planStore.js';
export {
  assertTripleLockWriteGate,
  createSignedRemediationPlan,
  executeSafeModePlan,
  type ApprovalMode,
  type SafeModeCallbacks,
  type SafeModeExecutionReceipt,
  type SafeModeExecutionRequest,
  type SafeModePlanInput,
  type SignedRemediationPlan,
  type TripleLockGateInput,
} from './proxmox/safeMode.js';
export {
  CURATED_SEMAPHORE_PLAYBOOKS,
  generateRemediationBundle,
  selectCuratedPlaybooks,
  type CuratedSemaphorePlaybook,
  type RemediationBundle,
} from './services/remediationExport.js';
export {
  SemaphoreRestClient,
  type SemaphoreClientConfig,
  type SemaphoreDispatchRequest,
  type SemaphoreFetchFn,
  type SemaphoreFetchResponse,
  type SemaphoreTaskReceipt,
  type SemaphoreTemplate,
} from './semaphore/client.js';
export {
  DEFAULT_EXPORT_DIR,
  assertConfinedExportDir,
  buildFederationBundleV1,
  buildSarif210Report,
  resolveDefaultExportDir,
  writeComplianceArtifacts0600,
  type ComplianceExportResult,
} from './services/complianceExport.js';
export { createWave3Handlers, type Wave3HandlersDeps } from './mcp/wave3Handlers.js';
export {
  CLI_SUBCOMMANDS,
  isNewerSemver,
  parseSemverTuple,
  runDoctorAsync,
  runExportComplianceAsync,
  type DoctorAsyncOptions,
  type DoctorUpdateCheck,
} from './cli/commands.js';
export { PACKAGE_VERSION } from './version.js';
export { createLiveSafeModeCallbacks, type LiveSafeModeContext } from './proxmox/liveSafeMode.js';
export { collectPbsCisFull, collectPveCisFull } from './proxmox/liveCisCollector.js';
export {
  MAX_UPID_POLLS,
  pollUpidTask,
  type UpidPollOptions,
  type UpidPollResult,
} from './proxmox/upidPoller.js';
export {
  TargetClientPool,
  collectLiveCisInput,
  collectLiveComponents,
  collectLiveFleetSnapshot,
  collectLiveTaskLogs,
  correlateInventoryPbsSnapshots,
  type TargetClientPoolOptions,
  type TaskLogsCollection,
  type TaskLogsQueryOptions,
} from './proxmox/liveCollector.js';
export {
  createLiveRoHandlers,
  resolveContextTarget,
  type LiveRoHandlersDeps,
} from './mcp/liveRoHandlers.js';
export {
  createLiveMutationHandlers,
  type LiveMutationHandlersDeps,
} from './mcp/liveMutationHandlers.js';
export { createProvisionGuestHandler, type ProvisionHandlerDeps } from './mcp/provisionHandler.js';
export {
  createExportGuestBlueprintHandler,
  type BlueprintHandlerDeps,
} from './mcp/blueprintHandler.js';
export {
  collectLiveGuestBlueprintData,
  collectLiveGuestDriftBaseline,
  type CollectLiveGuestBlueprintInput,
} from './proxmox/guestBlueprintCollector.js';
export {
  boundManifestForInlineResponse,
  buildCompactManifestSummary,
  buildDefaultManifestFilename,
  buildGuestDriftBaseline,
  buildManifestFromLiveCapture,
  buildManifestFromProvision,
  evaluateDecommissionGate,
  isGuestManifestObject,
  resolveDefaultManifestDir,
  validateManifestFilename,
  validateManifestWriteTarget,
  writeFileExclusive0600NoFollow,
  writeGuestManifest0600,
  type BuildLiveManifestOptions,
  type BuildProvisionManifestInput,
  type DataBackupStatus,
  type DataRecoveryMode,
  type DecommissionGateReport,
  type FreedCapacityEstimate,
  type GuestBackupRecovery,
  type GuestBlueprintKind,
  type GuestBlueprintSection,
  type GuestDependenciesSection,
  type GuestDriftBaseline,
  type GuestFirewallDependencies,
  type GuestManifestIdentity,
  type GuestManifestReceipt,
  type GuestManifestV1,
  type LatestPbsSnapshotRef,
  type LiveGuestCaptureBundle,
  type ManifestCollectionStatus,
  type ManifestLifecycleStage,
  type ManifestPurpose,
  type ManifestWriteResult,
  type PveVzdumpBackupRef,
  type RecreationAssessment,
  type WorkloadMetadata,
} from './services/guestBlueprint.js';
export {
  assertNoCleartextPasswordParams,
  buildLxcCreatePayload,
  buildLxcNet0,
  buildManualDockerNextStep,
  buildProvisionPlanBody,
  buildQemuCloudInitConfigPayload,
  buildQemuIpConfig0,
  normalizeProvisionTags,
  parseOstemplateVolid,
  validateOpenSshPublicKeys,
  validateProvisionNetwork,
  validateProvisionSpec,
  type GuestProvisionSpec,
  type ManualNextStep,
  type ProvisionGuestKind,
  type ProvisionNetworkSpec,
} from './proxmox/provisionValidator.js';
export {
  checkPbsBackupCoverage,
  executeGuestProvision,
  runProvisionPreflight,
  type PbsBackupCoverageReport,
  type ProvisionExecutionOutcome,
  type ProvisionPreflightResult,
} from './proxmox/guestProvisioner.js';
export {
  createRuntimeSecurityState,
  type RuntimeSecurityState,
  type SecurityStateBuildOptions,
} from './runtime/securityState.js';
export {
  createFullRuntimeHandlers,
  loadRuntimeConfigFromEnv,
  startMcpRuntime,
  type EnvMap,
  type FullRuntimeHandlersDeps,
  type RunningMcpRuntime,
  type RuntimeConfig,
  type RuntimeTransportMode,
  type StartRuntimeOptions,
} from './runtime/bootstrap.js';
