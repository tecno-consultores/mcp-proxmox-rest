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
  authenticateHttpRequestAsync,
  type HttpAuthConfig,
  type ScopedPrincipal,
} from '../security/rbac.js';
import { isIpInCidr } from '../security/ssrfGuard.js';
import { createProxmoxMcpServer, type ProxmoxServerOptions } from '../server.js';

export interface StreamableHttpServerOptions {
  readonly auth: HttpAuthConfig;
  readonly serverOptions?: Omit<ProxmoxServerOptions, 'principal'>;
  readonly allowedHosts?: readonly string[];
  readonly allowedClientCidrs?: readonly string[];
  readonly resourceOrigin?: string;
  readonly authorizationServers?: readonly string[];
  readonly rateLimiter?: HttpSlidingWindowRateLimiter;
  readonly auditSink?: AuditSinkFn;
  readonly errorLogger?: (message: string) => void;
}

const DEFAULT_ALLOWED_HOSTS: readonly string[] = Object.freeze(['127.0.0.1', 'localhost', '[::1]']);
const MAX_BODY_BYTES = 1_048_576;
const HTTP_HEADERS_TIMEOUT_MS = 10_000;
const HTTP_REQUEST_TIMEOUT_MS = 30_000;
const HTTP_KEEP_ALIVE_TIMEOUT_MS = 5_000;

export const OSHP_SECURITY_HEADERS: Readonly<Record<string, string>> = Object.freeze({
  'Strict-Transport-Security': 'max-age=63072000; includeSubDomains',
  'Content-Security-Policy': "default-src 'none'; frame-ancestors 'none'",
  'X-Content-Type-Options': 'nosniff',
  'Referrer-Policy': 'no-referrer',
  'X-Frame-Options': 'DENY',
});

class HttpRedMetrics {
  private requestsTotal = 0;
  private errorsTotal = 0;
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

  public renderPrometheus(): string {
    return [
      '# HELP mcp_proxmox_http_requests_total Total HTTP requests handled.',
      '# TYPE mcp_proxmox_http_requests_total counter',
      `mcp_proxmox_http_requests_total ${this.requestsTotal}`,
      '# HELP mcp_proxmox_http_errors_total Total HTTP 4xx/5xx error responses.',
      '# TYPE mcp_proxmox_http_errors_total counter',
      `mcp_proxmox_http_errors_total ${this.errorsTotal}`,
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

function applyOshpHeaders(res: http.ServerResponse): void {
  for (const [header, value] of Object.entries(OSHP_SECURITY_HEADERS)) {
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
    ...OSHP_SECURITY_HEADERS,
    'content-type': 'application/json; charset=utf-8',
    'cache-control': 'no-store',
    ...extraHeaders,
  });
  res.end(JSON.stringify(body));
}

function sendUnauthorized(res: http.ServerResponse, options: StreamableHttpServerOptions): void {
  const origin = options.resourceOrigin ?? 'http://127.0.0.1';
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
  return rawIp.startsWith('::ffff:') ? rawIp.slice(7) : rawIp;
}

function isClientAllowed(
  remoteAddress: string | undefined,
  allowedCidrs?: readonly string[]
): boolean {
  if (allowedCidrs === undefined || allowedCidrs.length === 0) {
    return true;
  }
  const ip = normalizeRemoteIp(remoteAddress);
  return allowedCidrs.some((cidr) => isIpInCidr(ip, cidr));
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

function readJsonBody(req: http.IncomingMessage): Promise<unknown> {
  return new Promise((resolve, reject) => {
    const chunks: Buffer[] = [];
    let total = 0;
    const onData = (chunk: Buffer): void => {
      total += chunk.length;
      if (total > MAX_BODY_BYTES) {
        req.off('data', onData);
        req.pause();
        reject(new Error('PAYLOAD_TOO_LARGE'));
        return;
      }
      chunks.push(chunk);
    };
    req.on('data', onData);
    req.on('end', () => {
      try {
        resolve(parseBufferedJson(chunks));
      } catch {
        reject(new Error('INVALID_JSON'));
      }
    });
    req.on('error', reject);
  });
}

function buildResourceMetadata(options: StreamableHttpServerOptions): Record<string, unknown> {
  const resource = options.resourceOrigin ?? 'http://127.0.0.1/mcp';
  return {
    resource,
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
    sendJson(res, 200, buildResourceMetadata(options));
    return true;
  }
  return false;
}

interface HttpDispatchContext {
  readonly options: StreamableHttpServerOptions;
  readonly metrics: HttpRedMetrics;
  readonly rateLimiter: HttpSlidingWindowRateLimiter;
  readonly auditState: RequestAuditState;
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
  const principal = await authenticateHttpRequestAsync(req.headers.authorization, ctx.options.auth);
  if (principal === null) {
    sendUnauthorized(res, ctx.options);
    return;
  }
  ctx.auditState.principalId = principal.principalId;
  res.writeHead(200, {
    ...OSHP_SECURITY_HEADERS,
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
  const principal = await authenticateHttpRequestAsync(req.headers.authorization, ctx.options.auth);
  if (principal === null) {
    sendUnauthorized(res, ctx.options);
    return;
  }
  ctx.auditState.principalId = principal.principalId;
  await handleAuthorizedMcpPost(req, res, principal, ctx.options);
}

function isRequestSourceAllowed(
  req: http.IncomingMessage,
  options: StreamableHttpServerOptions
): boolean {
  const allowedHosts = options.allowedHosts ?? DEFAULT_ALLOWED_HOSTS;
  return (
    isHostAllowed(req.headers.host, allowedHosts) &&
    isClientAllowed(req.socket.remoteAddress, options.allowedClientCidrs)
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
  ctx: HttpDispatchContext
): Promise<void> {
  const pathname = extractPathname(req.url);
  if (req.method === 'GET' && handlePublicGetRoute(pathname, res, ctx.options)) {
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

async function routeHttpRequest(
  req: http.IncomingMessage,
  res: http.ServerResponse,
  ctx: HttpDispatchContext
): Promise<void> {
  applyOshpHeaders(res);
  if (!isRequestSourceAllowed(req, ctx.options)) {
    sendJson(res, 403, { error: 'FORBIDDEN_HOST_OR_CLIENT' });
    return;
  }
  const clientIp = normalizeRemoteIp(req.socket.remoteAddress);
  if (!ctx.rateLimiter.allow(clientIp)) {
    sendJson(res, 429, { error: 'TOO_MANY_REQUESTS' }, { 'retry-after': '60' });
    return;
  }
  await dispatchAuthorizedPath(req, res, ctx);
}

function emitAuditOnFinish(
  req: http.IncomingMessage,
  res: http.ServerResponse,
  startedAt: number,
  ctx: HttpDispatchContext
): void {
  const durationMs = performance.now() - startedAt;
  ctx.metrics.record(res.statusCode, durationMs);
  ctx.options.auditSink?.({
    ts: new Date().toISOString(),
    method: req.method!,
    path: extractPathname(req.url),
    status: res.statusCode,
    clientIp: normalizeRemoteIp(req.socket.remoteAddress),
    principalId: ctx.auditState.principalId,
    durationMs: Number(durationMs.toFixed(3)),
    ...(ctx.auditState.error ? { error: ctx.auditState.error } : {}),
  });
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
  /* v8 ignore next 3 */
  if (!res.headersSent) {
    sendJson(res, 500, { error: 'INTERNAL_SERVER_ERROR' });
  }
}

export function createStreamableHttpServer(options: StreamableHttpServerOptions): http.Server {
  const metrics = new HttpRedMetrics();
  const rateLimiter = options.rateLimiter ?? new HttpSlidingWindowRateLimiter();
  const server = http.createServer((req, res) => {
    const startedAt = performance.now();
    const ctx: HttpDispatchContext = {
      options,
      metrics,
      rateLimiter,
      auditState: { principalId: 'anonymous' },
    };
    res.once('finish', () => emitAuditOnFinish(req, res, startedAt, ctx));
    void routeHttpRequest(req, res, ctx).catch((err: unknown) => handleRequestError(err, res, ctx));
  });
  server.headersTimeout = HTTP_HEADERS_TIMEOUT_MS;
  server.requestTimeout = HTTP_REQUEST_TIMEOUT_MS;
  server.keepAliveTimeout = HTTP_KEEP_ALIVE_TIMEOUT_MS;
  return server;
}
