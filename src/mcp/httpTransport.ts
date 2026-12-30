// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import * as http from 'node:http';
import { StreamableHTTPServerTransport } from '@modelcontextprotocol/sdk/server/streamableHttp.js';
import { PACKAGE_VERSION } from '../version.js';
import {
  HttpSlidingWindowRateLimiter,
  formatRedactedErrorLog,
  type AuditSinkFn,
} from '../security/httpSecurity.js';
import {
  MCP_SCOPES,
  authenticateCompiledHttpRequestAsync,
  principalHasScope,
  validateAndCompileHttpAuth,
  type CompiledHttpAuth,
  type HttpAuthConfig,
  type ScopedPrincipal,
} from '../security/rbac.js';
import { isIpInCidr, validateCidrEntry } from '../security/ssrfGuard.js';
import { createProxmoxMcpServer, type ProxmoxServerOptions } from '../server.js';

export interface StreamableHttpServerOptions {
  readonly auth: HttpAuthConfig;
  readonly serverOptions?: Omit<ProxmoxServerOptions, 'principal'>;
  readonly allowedHosts?: readonly string[];
  readonly allowedClientCidrs?: readonly string[];
  readonly trustedProxies?: readonly string[];
  readonly publicOrigin?: string;
  readonly resourceOrigin?: string;
  readonly authorizationServers?: readonly string[];
  readonly rateLimiter?: HttpSlidingWindowRateLimiter;
  readonly auditSink?: AuditSinkFn;
  readonly errorLogger?: (message: string) => void;
  readonly headersTimeoutMs?: number;
  readonly keepAliveTimeoutMs?: number;
}

const DEFAULT_ALLOWED_HOSTS: readonly string[] = Object.freeze(['127.0.0.1', 'localhost', '[::1]']);
const MAX_BODY_BYTES = 1_048_576;
const HTTP_HEADERS_TIMEOUT_MS = 10_000;
const HTTP_REQUEST_TIMEOUT_MS = 30_000;
const HTTP_KEEP_ALIVE_TIMEOUT_MS = 5_000;

const OSHP_BASE_SECURITY_HEADERS: Readonly<Record<string, string>> = Object.freeze({
  'Content-Security-Policy': "default-src 'none'; frame-ancestors 'none'",
  'X-Content-Type-Options': 'nosniff',
  'Referrer-Policy': 'no-referrer',
  'X-Frame-Options': 'DENY',
});

export const OSHP_SECURITY_HEADERS: Readonly<Record<string, string>> = Object.freeze({
  'Strict-Transport-Security': 'max-age=63072000; includeSubDomains',
  ...OSHP_BASE_SECURITY_HEADERS,
});

function stripTrailingSlashes(value: string): string {
  let end = value.length;
  while (end > 0 && value.charCodeAt(end - 1) === 47) {
    end -= 1;
  }
  return value.slice(0, end);
}

function resolveNormalizedOrigin(options: StreamableHttpServerOptions): string {
  const raw = (options.publicOrigin ?? options.resourceOrigin ?? 'http://127.0.0.1').trim();
  const withoutTrailing = stripTrailingSlashes(raw);
  return withoutTrailing.endsWith('/mcp') ? withoutTrailing.slice(0, -4) : withoutTrailing;
}

function buildSecurityHeaders(origin: string): Readonly<Record<string, string>> {
  return origin.startsWith('https://') ? OSHP_SECURITY_HEADERS : OSHP_BASE_SECURITY_HEADERS;
}

class HttpRedMetrics {
  private requestsTotal = 0;
  private errorsTotal = 0;
  private auditErrorsTotal = 0;
  private durationMsSum = 0;
  private durationMsCount = 0;

  public record(statusCode: number, durationMs: number): void {
    this.requestsTotal += 1;
    if (statusCode >= 400) {
      this.errorsTotal += 1;
    }
    this.durationMsSum += Math.max(0, durationMs);
    this.durationMsCount += 1;
  }

  public recordAuditError(): void {
    this.auditErrorsTotal += 1;
  }

  public renderPrometheus(): string {
    return [
      '# HELP mcp_proxmox_http_requests_total Total HTTP requests handled.',
      '# TYPE mcp_proxmox_http_requests_total counter',
      `mcp_proxmox_http_requests_total ${this.requestsTotal}`,
      '# HELP mcp_proxmox_http_errors_total Total HTTP 4xx/5xx error responses.',
      '# TYPE mcp_proxmox_http_errors_total counter',
      `mcp_proxmox_http_errors_total ${this.errorsTotal}`,
      '# HELP mcp_proxmox_audit_errors_total Total non-fatal HTTP audit sink write failures.',
      '# TYPE mcp_proxmox_audit_errors_total counter',
      `mcp_proxmox_audit_errors_total ${this.auditErrorsTotal}`,
      '# HELP mcp_proxmox_http_request_duration_ms_sum Cumulative HTTP request duration in ms.',
      '# TYPE mcp_proxmox_http_request_duration_ms_sum counter',
      `mcp_proxmox_http_request_duration_ms_sum ${this.durationMsSum.toFixed(3)}`,
      '# HELP mcp_proxmox_http_request_duration_ms_count Observed HTTP request count.',
      '# TYPE mcp_proxmox_http_request_duration_ms_count counter',
      `mcp_proxmox_http_request_duration_ms_count ${this.durationMsCount}`,
      '',
    ].join('\n');
  }
}

interface RequestAuditState {
  principalId: string;
  error?: string;
}

function applyOshpHeaders(
  res: http.ServerResponse,
  securityHeaders: Readonly<Record<string, string>>
): void {
  for (const [header, value] of Object.entries(securityHeaders)) {
    res.setHeader(header, value);
  }
}

function sendJson(
  res: http.ServerResponse,
  status: number,
  body: Record<string, unknown>,
  extraHeaders: Readonly<Record<string, string>> = {}
): void {
  res.writeHead(status, {
    'content-type': 'application/json; charset=utf-8',
    'cache-control': 'no-store',
    ...extraHeaders,
  });
  res.end(JSON.stringify(body));
}

function sendUnauthorized(res: http.ServerResponse, origin: string): void {
  sendJson(
    res,
    401,
    { error: 'UNAUTHORIZED' },
    {
      'www-authenticate': `Bearer resource_metadata="${origin}/.well-known/oauth-protected-resource"`,
    }
  );
}

export function normalizeHostHeader(rawHost: string | undefined): string {
  if (rawHost === undefined) {
    return '';
  }
  const trimmed = rawHost.trim().toLowerCase();
  if (trimmed.startsWith('[')) {
    const endBracket = trimmed.indexOf(']');
    return endBracket > 0 ? trimmed.slice(0, endBracket + 1) : '';
  }
  return trimmed.split(':')[0] ?? '';
}

function isHostAllowed(hostHeader: string | undefined, allowedHosts: readonly string[]): boolean {
  const normalized = normalizeHostHeader(hostHeader);
  return normalized !== '' && allowedHosts.some((entry) => entry.toLowerCase() === normalized);
}

export function normalizeRemoteIp(rawIp: string | undefined): string {
  if (rawIp === undefined) {
    return '';
  }
  return rawIp.replace(/^::ffff:/i, '');
}

function splitForwardedHops(xff: string | string[] | undefined): readonly string[] {
  const raw = Array.isArray(xff) ? xff.join(',') : (xff ?? '');
  return raw
    .split(',')
    .map((entry) => normalizeRemoteIp(entry.trim()))
    .filter((entry) => entry.length > 0);
}

function isFromTrustedProxy(socketIp: string, trustedProxies?: readonly string[]): boolean {
  return (trustedProxies ?? []).some((cidr) => isIpInCidr(socketIp, cidr));
}

function extractRightmostUntrustedIp(
  xff: string | string[] | undefined,
  trustedProxies?: readonly string[]
): string | null {
  const hops = splitForwardedHops(xff);
  for (let i = hops.length - 1; i >= 0; i -= 1) {
    const hop = hops[i]!;
    if (!isFromTrustedProxy(hop, trustedProxies)) {
      return hop;
    }
  }
  return hops[0] ?? null;
}

function resolveEffectiveClientIp(
  req: http.IncomingMessage,
  trustedProxies?: readonly string[]
): string {
  const socketIp = normalizeRemoteIp(req.socket.remoteAddress);
  if (!isFromTrustedProxy(socketIp, trustedProxies)) {
    return socketIp;
  }
  return extractRightmostUntrustedIp(req.headers['x-forwarded-for'], trustedProxies) ?? socketIp;
}

function isClientIpAllowed(clientIp: string, allowedCidrs?: readonly string[]): boolean {
  if (allowedCidrs === undefined || allowedCidrs.length === 0) {
    return true;
  }
  return allowedCidrs.some((cidr) => isIpInCidr(clientIp, cidr));
}

function isJsonContentType(contentType: string | undefined): boolean {
  if (contentType === undefined) {
    return false;
  }
  return contentType.split(';', 1)[0]!.trim().toLowerCase() === 'application/json';
}

function parseBufferedJson(chunks: readonly Buffer[]): unknown {
  const text = Buffer.concat(chunks).toString('utf8').trim();
  return text === '' ? {} : (JSON.parse(text) as unknown);
}

function formatOriginHost(hostname: string): string {
  const lower = hostname.toLowerCase();
  return lower.includes(':') && !lower.startsWith('[') ? `[${lower}]` : lower;
}

function isAllowedPublicOrigin(parsedOrigin: string, publicOrigin?: string): boolean {
  if (publicOrigin === undefined || publicOrigin.trim() === '') {
    return false;
  }
  try {
    return new URL(publicOrigin).origin.toLowerCase() === parsedOrigin.toLowerCase();
  } catch {
    return false;
  }
}

function parseHttpOriginUrl(raw: string): URL | null {
  try {
    const parsed = new URL(raw);
    return parsed.protocol === 'http:' || parsed.protocol === 'https:' ? parsed : null;
  } catch {
    return null;
  }
}

function isOriginAllowedByConfig(parsed: URL, options: StreamableHttpServerOptions): boolean {
  if (isAllowedPublicOrigin(parsed.origin, options.publicOrigin)) {
    return true;
  }
  const allowedHosts = options.allowedHosts ?? DEFAULT_ALLOWED_HOSTS;
  return isHostAllowed(formatOriginHost(parsed.hostname), allowedHosts);
}

function isOriginHeaderAllowed(
  originHeader: string | undefined,
  options: StreamableHttpServerOptions
): boolean {
  const trimmed = originHeader?.trim() ?? '';
  if (trimmed === '') {
    return true;
  }
  const parsed = parseHttpOriginUrl(trimmed);
  return parsed !== null && isOriginAllowedByConfig(parsed, options);
}

function hasForwardingHeaders(req: http.IncomingMessage): boolean {
  return req.headers['x-forwarded-for'] !== undefined || req.headers.forwarded !== undefined;
}

function isLoopbackHostHeader(hostHeader: string | undefined): boolean {
  if (hostHeader === undefined || hostHeader.trim() === '') {
    return false;
  }
  const normalized = normalizeHostHeader(hostHeader);
  return normalized === '127.0.0.1' || normalized === 'localhost' || normalized === '[::1]';
}

function isUnforwardedHealthzGet(req: http.IncomingMessage, pathname: string): boolean {
  return pathname === '/healthz' && req.method === 'GET' && !hasForwardingHeaders(req);
}

function isDirectLoopbackHealthz(req: http.IncomingMessage, pathname: string): boolean {
  if (!isUnforwardedHealthzGet(req, pathname) || !isLoopbackHostHeader(req.headers.host)) {
    return false;
  }
  const socketIp = normalizeRemoteIp(req.socket.remoteAddress);
  return socketIp === '127.0.0.1' || socketIp === '::1';
}

function readJsonBody(req: http.IncomingMessage): Promise<unknown> {
  return new Promise((resolve, reject) => {
    const chunks: Buffer[] = [];
    let total = 0;
    let settled = false;
    const finish = (err?: Error, value?: unknown): void => {
      if (settled) {
        return;
      }
      settled = true;
      req.off('data', onData);
      if (err) {
        reject(err);
      } else {
        resolve(value);
      }
    };
    const onData = (chunk: Buffer): void => {
      total += chunk.length;
      if (total > MAX_BODY_BYTES) {
        req.pause();
        finish(new Error('PAYLOAD_TOO_LARGE'));
        return;
      }
      chunks.push(chunk);
    };
    req.on('data', onData);
    req.once('end', () => {
      try {
        finish(undefined, parseBufferedJson(chunks));
      } catch {
        finish(new Error('INVALID_JSON'));
      }
    });
    req.once('aborted', () => finish(new Error('REQUEST_ABORTED')));
    req.once('close', () => finish(new Error('REQUEST_ABORTED')));
    req.once('error', (err) => finish(err instanceof Error ? err : new Error(String(err))));
  });
}

function buildResourceMetadata(
  origin: string,
  options: StreamableHttpServerOptions
): Record<string, unknown> {
  return {
    resource: `${origin}/mcp`,
    authorization_servers: [...(options.authorizationServers ?? [])],
    scopes_supported: [...MCP_SCOPES],
    bearer_methods_supported: ['header'],
  };
}

const UNSET_BODY = Symbol('UNSET_BODY');

function sendBodyParseError(res: http.ServerResponse, err: unknown): void {
  const msg = (err as Error).message;
  const isTooLarge = msg === 'PAYLOAD_TOO_LARGE';
  sendJson(res, isTooLarge ? 413 : 400, { error: msg }, isTooLarge ? { connection: 'close' } : {});
}

async function parseMcpRequestBodyOrRespond(
  req: http.IncomingMessage,
  res: http.ServerResponse
): Promise<unknown> {
  if (!isJsonContentType(req.headers['content-type'])) {
    sendJson(res, 415, { error: 'UNSUPPORTED_MEDIA_TYPE' });
    return UNSET_BODY;
  }
  try {
    return await readJsonBody(req);
  } catch (err) {
    sendBodyParseError(res, err);
    return UNSET_BODY;
  }
}

async function handleAuthorizedMcpPost(
  req: http.IncomingMessage,
  res: http.ServerResponse,
  principal: ScopedPrincipal,
  options: StreamableHttpServerOptions
): Promise<void> {
  const body = await parseMcpRequestBodyOrRespond(req, res);
  if (body === UNSET_BODY) {
    return;
  }
  const mcpServer = createProxmoxMcpServer({
    ...(options.serverOptions ?? {}),
    principal,
  });
  const transport = new StreamableHTTPServerTransport({});
  await mcpServer.connect(transport);
  try {
    await transport.handleRequest(req, res, body);
  } finally {
    await transport.close();
    await mcpServer.close();
  }
}

function handlePublicGetRoute(
  pathname: string,
  res: http.ServerResponse,
  origin: string,
  options: StreamableHttpServerOptions
): boolean {
  if (pathname === '/healthz') {
    sendJson(res, 200, {
      status: 'ok',
      service: '@sinfallas/mcp-proxmox-rest',
      version: PACKAGE_VERSION,
    });
    return true;
  }
  if (pathname === '/.well-known/oauth-protected-resource') {
    sendJson(res, 200, buildResourceMetadata(origin, options));
    return true;
  }
  return false;
}

interface HttpDispatchContext {
  readonly options: StreamableHttpServerOptions;
  readonly compiledAuth: CompiledHttpAuth;
  readonly origin: string;
  readonly securityHeaders: Readonly<Record<string, string>>;
  readonly metrics: HttpRedMetrics;
  readonly rateLimiter: HttpSlidingWindowRateLimiter;
  readonly auditState: RequestAuditState;
  readonly clientIp: string;
}

async function handleMetricsEndpoint(
  req: http.IncomingMessage,
  res: http.ServerResponse,
  ctx: HttpDispatchContext
): Promise<void> {
  if (req.method !== 'GET') {
    sendJson(res, 405, { error: 'METHOD_NOT_ALLOWED' });
    return;
  }
  const principal = await authenticateCompiledHttpRequestAsync(
    req.headers.authorization,
    ctx.compiledAuth
  );
  if (principal === null) {
    sendUnauthorized(res, ctx.origin);
    return;
  }
  ctx.auditState.principalId = principal.principalId;
  if (!principalHasScope(principal, 'proxmox:audit')) {
    sendJson(res, 403, { error: 'FORBIDDEN_SCOPE_REQUIRED' });
    return;
  }
  res.writeHead(200, {
    'content-type': 'text/plain; version=0.0.4; charset=utf-8',
    'cache-control': 'no-store',
  });
  res.end(ctx.metrics.renderPrometheus());
}

async function handleMcpEndpoint(
  req: http.IncomingMessage,
  res: http.ServerResponse,
  ctx: HttpDispatchContext
): Promise<void> {
  if (req.method !== 'POST') {
    sendJson(res, 405, { error: 'METHOD_NOT_ALLOWED' });
    return;
  }
  const principal = await authenticateCompiledHttpRequestAsync(
    req.headers.authorization,
    ctx.compiledAuth
  );
  if (principal === null) {
    sendUnauthorized(res, ctx.origin);
    return;
  }
  ctx.auditState.principalId = principal.principalId;
  await handleAuthorizedMcpPost(req, res, principal, ctx.options);
}

function isRequestSourceAllowed(req: http.IncomingMessage, ctx: HttpDispatchContext): boolean {
  const allowedHosts = ctx.options.allowedHosts ?? DEFAULT_ALLOWED_HOSTS;
  return (
    isHostAllowed(req.headers.host, allowedHosts) &&
    isClientIpAllowed(ctx.clientIp, ctx.options.allowedClientCidrs)
  );
}

function extractPathname(rawUrl: string | undefined): string {
  const value = rawUrl ?? '/';
  const qIdx = value.indexOf('?');
  return qIdx === -1 ? value : value.slice(0, qIdx);
}

async function dispatchAuthorizedPath(
  req: http.IncomingMessage,
  res: http.ServerResponse,
  ctx: HttpDispatchContext,
  pathname: string
): Promise<void> {
  if (req.method === 'GET' && handlePublicGetRoute(pathname, res, ctx.origin, ctx.options)) {
    return;
  }
  if (pathname === '/metrics') {
    await handleMetricsEndpoint(req, res, ctx);
    return;
  }
  if (pathname === '/mcp') {
    await handleMcpEndpoint(req, res, ctx);
    return;
  }
  sendJson(res, 404, { error: 'NOT_FOUND' });
}

function getOriginHeader(req: http.IncomingMessage): string | undefined {
  return typeof req.headers.origin === 'string' ? req.headers.origin : undefined;
}

function isSourcePermitted(
  req: http.IncomingMessage,
  pathname: string,
  ctx: HttpDispatchContext
): boolean {
  return isDirectLoopbackHealthz(req, pathname) || isRequestSourceAllowed(req, ctx);
}

function isRateLimitExceeded(pathname: string, ctx: HttpDispatchContext): boolean {
  return pathname !== '/healthz' && !ctx.rateLimiter.allow(ctx.clientIp);
}

function checkHttpAccessGate(
  req: http.IncomingMessage,
  pathname: string,
  ctx: HttpDispatchContext
): {
  readonly status: number;
  readonly error: string;
  readonly headers?: Record<string, string>;
} | null {
  if (!isSourcePermitted(req, pathname, ctx)) {
    return { status: 403, error: 'FORBIDDEN_HOST_OR_CLIENT' };
  }
  if (!isOriginHeaderAllowed(getOriginHeader(req), ctx.options)) {
    return { status: 403, error: 'FORBIDDEN_ORIGIN' };
  }
  if (isRateLimitExceeded(pathname, ctx)) {
    return { status: 429, error: 'TOO_MANY_REQUESTS', headers: { 'retry-after': '60' } };
  }
  return null;
}

async function routeHttpRequest(
  req: http.IncomingMessage,
  res: http.ServerResponse,
  ctx: HttpDispatchContext
): Promise<void> {
  applyOshpHeaders(res, ctx.securityHeaders);
  const pathname = extractPathname(req.url);
  const rejection = checkHttpAccessGate(req, pathname, ctx);
  if (rejection !== null) {
    sendJson(res, rejection.status, { error: rejection.error }, rejection.headers);
    return;
  }
  await dispatchAuthorizedPath(req, res, ctx, pathname);
}

function emitAuditSafely(
  req: http.IncomingMessage,
  res: http.ServerResponse,
  startedAt: number,
  ctx: HttpDispatchContext
): void {
  const durationMs = performance.now() - startedAt;
  ctx.metrics.record(res.statusCode, durationMs);
  if (ctx.options.auditSink === undefined) {
    return;
  }
  try {
    ctx.options.auditSink({
      ts: new Date().toISOString(),
      method: req.method!,
      path: extractPathname(req.url),
      status: res.statusCode,
      clientIp: ctx.clientIp,
      principalId: ctx.auditState.principalId,
      durationMs: Number(durationMs.toFixed(3)),
      ...(ctx.auditState.error ? { error: ctx.auditState.error } : {}),
    });
  } catch {
    ctx.metrics.recordAuditError();
  }
}

function handleRequestError(
  err: unknown,
  res: http.ServerResponse,
  ctx: HttpDispatchContext
): void {
  const safeMsg = formatRedactedErrorLog(err);
  ctx.auditState.error = safeMsg;
  const logFn = ctx.options.errorLogger ?? ((msg: string) => process.stderr.write(`${msg}\n`));
  logFn(`[mcp-proxmox-http] unhandled error: ${safeMsg}`);
  if (!res.headersSent) {
    sendJson(res, 500, { error: 'INTERNAL_SERVER_ERROR' });
  }
}

function validateStartupCidrLists(options: StreamableHttpServerOptions): void {
  for (const cidr of options.allowedClientCidrs ?? []) {
    validateCidrEntry(cidr);
  }
  for (const cidr of options.trustedProxies ?? []) {
    validateCidrEntry(cidr);
  }
}

function buildHttpServerTimeouts(options: StreamableHttpServerOptions): http.ServerOptions {
  const headersTimeout = options.headersTimeoutMs ?? HTTP_HEADERS_TIMEOUT_MS;
  const keepAliveTimeout = options.keepAliveTimeoutMs ?? HTTP_KEEP_ALIVE_TIMEOUT_MS;
  return {
    headersTimeout,
    requestTimeout: HTTP_REQUEST_TIMEOUT_MS,
    keepAliveTimeout,
    connectionsCheckingInterval: Math.min(headersTimeout, 1_000),
  };
}

export function createStreamableHttpServer(options: StreamableHttpServerOptions): http.Server {
  const compiledAuth = validateAndCompileHttpAuth(options.auth);
  validateStartupCidrLists(options);
  const origin = resolveNormalizedOrigin(options);
  const securityHeaders = buildSecurityHeaders(origin);
  const metrics = new HttpRedMetrics();
  options.auditSink?.registerErrorHook?.(() => metrics.recordAuditError());
  const rateLimiter = options.rateLimiter ?? new HttpSlidingWindowRateLimiter();
  const server = http.createServer(buildHttpServerTimeouts(options), (req, res) => {
    const startedAt = performance.now();
    const clientIp = resolveEffectiveClientIp(req, options.trustedProxies);
    const ctx: HttpDispatchContext = {
      options,
      compiledAuth,
      origin,
      securityHeaders,
      metrics,
      rateLimiter,
      auditState: { principalId: 'anonymous' },
      clientIp,
    };
    res.once('close', () => emitAuditSafely(req, res, startedAt, ctx));
    void routeHttpRequest(req, res, ctx).catch((err: unknown) => handleRequestError(err, res, ctx));
  });
  server.once('close', () => {
    void options.auditSink?.close?.();
  });
  return server;
}
