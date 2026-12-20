// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import * as http from 'node:http';
import { StreamableHTTPServerTransport } from '@modelcontextprotocol/sdk/server/streamableHttp.js';
import { PACKAGE_VERSION } from '../version.js';
import {
  MCP_SCOPES,
  authenticateHttpRequestAsync,
  type HttpAuthConfig,
  type ScopedPrincipal,
} from '../security/rbac.js';
import { isIpv4InCidr } from '../security/ssrfGuard.js';
import { createProxmoxMcpServer, type ProxmoxServerOptions } from '../server.js';

export interface StreamableHttpServerOptions {
  readonly auth: HttpAuthConfig;
  readonly serverOptions?: Omit<ProxmoxServerOptions, 'principal'>;
  readonly allowedHosts?: readonly string[];
  readonly allowedClientCidrs?: readonly string[];
  readonly resourceOrigin?: string;
  readonly authorizationServers?: readonly string[];
}

const DEFAULT_ALLOWED_HOSTS: readonly string[] = Object.freeze(['127.0.0.1', 'localhost', '[::1]']);
const MAX_BODY_BYTES = 1_048_576;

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
  return allowedCidrs.some((cidr) => isIpv4InCidr(ip, cidr));
}

function parseBufferedJson(chunks: readonly Buffer[]): unknown {
  const text = Buffer.concat(chunks).toString('utf8').trim();
  return text === '' ? {} : (JSON.parse(text) as unknown);
}

function readJsonBody(req: http.IncomingMessage): Promise<unknown> {
  return new Promise((resolve, reject) => {
    const chunks: Buffer[] = [];
    let total = 0;
    req.on('data', (chunk: Buffer) => {
      total += chunk.length;
      if (total > MAX_BODY_BYTES) {
        reject(new Error('PAYLOAD_TOO_LARGE'));
        req.destroy();
        return;
      }
      chunks.push(chunk);
    });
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

async function handleAuthorizedMcpPost(
  req: http.IncomingMessage,
  res: http.ServerResponse,
  principal: ScopedPrincipal,
  options: StreamableHttpServerOptions
): Promise<void> {
  let body: unknown;
  try {
    body = await readJsonBody(req);
  } catch (err) {
    const msg = err instanceof Error ? err.message : 'INVALID_JSON';
    sendJson(res, msg === 'PAYLOAD_TOO_LARGE' ? 413 : 400, { error: msg });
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

async function handleMcpEndpoint(
  req: http.IncomingMessage,
  res: http.ServerResponse,
  options: StreamableHttpServerOptions
): Promise<void> {
  if (req.method !== 'POST') {
    sendJson(res, 405, { error: 'METHOD_NOT_ALLOWED' });
    return;
  }
  const principal = await authenticateHttpRequestAsync(req.headers.authorization, options.auth);
  if (principal === null) {
    const origin = options.resourceOrigin ?? 'http://127.0.0.1';
    sendJson(
      res,
      401,
      { error: 'UNAUTHORIZED' },
      {
        'www-authenticate': `Bearer resource_metadata="${origin}/.well-known/oauth-protected-resource"`,
      }
    );
    return;
  }
  await handleAuthorizedMcpPost(req, res, principal, options);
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

async function routeHttpRequest(
  req: http.IncomingMessage,
  res: http.ServerResponse,
  options: StreamableHttpServerOptions
): Promise<void> {
  if (!isRequestSourceAllowed(req, options)) {
    sendJson(res, 403, { error: 'FORBIDDEN_HOST_OR_CLIENT' });
    return;
  }
  const pathname = extractPathname(req.url);
  if (req.method === 'GET' && handlePublicGetRoute(pathname, res, options)) {
    return;
  }
  if (pathname === '/mcp') {
    await handleMcpEndpoint(req, res, options);
    return;
  }
  sendJson(res, 404, { error: 'NOT_FOUND' });
}

export function createStreamableHttpServer(options: StreamableHttpServerOptions): http.Server {
  return http.createServer((req, res) => {
    void routeHttpRequest(req, res, options).catch(() => {
      /* v8 ignore next 3 */
      if (!res.headersSent) {
        sendJson(res, 500, { error: 'INTERNAL_SERVER_ERROR' });
      }
    });
  });
}
