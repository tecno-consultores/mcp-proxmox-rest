// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import * as net from 'node:net';
import type * as tls from 'node:tls';
import { Agent, buildConnector, fetch as undiciFetch, type Dispatcher } from 'undici';
import type { FleetTarget } from '../config/inventory.js';
import { EXIT_GUARDRAIL, EXIT_TRANSPORT, ProxmoxSecurityError } from '../security/errors.js';
import { readStreamBounded } from '../security/externalFetch.js';
import { readSecureFileUtf8Sync } from '../security/fileGuard.js';
import { redactString } from '../security/redactor.js';
import {
  assertTargetDnsAllowed,
  validateTargetUrl,
  verifyTlsFingerprint,
  type TargetDnsLookupFn,
  type TargetUrlPolicy,
} from '../security/ssrfGuard.js';
import { TargetCircuitBreaker, type CircuitSnapshot } from './circuitBreaker.js';

export type RestAuthScheme = 'pve' | 'pbs' | 'pdm' | 'semaphore';
type RestHttpMethod = 'GET' | 'POST' | 'PUT' | 'DELETE';

export interface RestFetchResponse {
  readonly status: number;
  readonly ok: boolean;
  readonly body?: ReadableStream<Uint8Array> | null;
  readonly text: () => Promise<string>;
}

export type RestFetchFn = (
  url: string,
  init: {
    readonly method: string;
    readonly headers: Readonly<Record<string, string>>;
    readonly redirect?: 'error';
    readonly body?: string;
    readonly signal: AbortSignal;
    readonly dispatcher?: Dispatcher;
  }
) => Promise<RestFetchResponse>;

export interface ProxmoxRestClientOptions {
  readonly timeoutMs?: number;
  readonly urlPolicy?: TargetUrlPolicy;
  readonly circuitBreaker?: TargetCircuitBreaker;
  readonly fetchFn?: RestFetchFn;
  readonly dnsLookupFn?: TargetDnsLookupFn;
}

const DEFAULT_TIMEOUT_MS = 15_000;
const MAX_JSON_RESPONSE_BYTES = 10 * 1024 * 1024;

export function buildAuthHeader(scheme: RestAuthScheme, tokenId: string, secret: string): string {
  if (scheme === 'pve') {
    return `PVEAPIToken=${tokenId}=${secret}`;
  }
  if (scheme === 'pbs') {
    return `PBSAPIToken=${tokenId}:${secret}`;
  }
  if (scheme === 'pdm') {
    return `PDMAPIToken=${tokenId}:${secret}`;
  }
  return `Bearer ${secret}`;
}

export function verifyPeerCertificateFingerprint(
  expectedFingerprint: string | undefined,
  cert: Pick<tls.PeerCertificate, 'fingerprint256'>
): Error | undefined {
  if (expectedFingerprint === undefined) {
    return undefined;
  }
  try {
    verifyTlsFingerprint(expectedFingerprint, cert.fingerprint256 ?? '');
    return undefined;
  } catch (err) {
    return err as Error;
  }
}

export interface PinnedTlsConnectOptions {
  readonly minVersion: 'TLSv1.2';
  readonly rejectUnauthorized: boolean;
  readonly ca?: string;
  readonly checkServerIdentity?: (hostname: string, cert: tls.PeerCertificate) => Error | undefined;
}

export function buildPinnedTlsConnectOptions(
  expectedFingerprint?: string,
  caPem?: string
): PinnedTlsConnectOptions {
  if (expectedFingerprint === undefined) {
    return {
      minVersion: 'TLSv1.2',
      rejectUnauthorized: true,
      ...(caPem !== undefined ? { ca: caPem } : {}),
    };
  }
  return {
    minVersion: 'TLSv1.2',
    rejectUnauthorized: false,
    checkServerIdentity: (_hostname: string, cert: tls.PeerCertificate): Error | undefined =>
      verifyPeerCertificateFingerprint(expectedFingerprint, cert),
  };
}

function buildPinnedLookup(pinnedIp: string): net.LookupFunction {
  const family = net.isIPv6(pinnedIp) ? 6 : 4;
  return (_hostname, opts, cb) => {
    const callback = cb as (...args: unknown[]) => void;
    if (opts.all === true) {
      callback(null, [{ address: pinnedIp, family }]);
      return;
    }
    callback(null, pinnedIp, family);
  };
}

function verifySocketOrDestroy(expectedFingerprint: string, socket: tls.TLSSocket): Error | null {
  const pinErr = verifyPeerCertificateFingerprint(expectedFingerprint, socket.getPeerCertificate());
  if (pinErr !== undefined) {
    socket.destroy(pinErr);
    return pinErr;
  }
  return null;
}

function handlePinnedConnect(
  expectedFingerprint: string,
  cb: buildConnector.Callback
): buildConnector.Callback {
  return (err, socket) => {
    if (err !== null) {
      cb(err, null);
      return;
    }
    const pinErr = verifySocketOrDestroy(expectedFingerprint, socket as tls.TLSSocket);
    if (pinErr !== null) {
      cb(pinErr, null);
      return;
    }
    cb(null, socket);
  };
}

export function createPinnedTlsDispatcher(
  expectedFingerprint?: string,
  caPem?: string,
  pinnedIp?: string
): Dispatcher {
  const lookupOpt = pinnedIp !== undefined ? { lookup: buildPinnedLookup(pinnedIp) } : {};
  if (expectedFingerprint === undefined) {
    return new Agent({
      connect: { ...buildPinnedTlsConnectOptions(undefined, caPem), ...lookupOpt },
    });
  }
  // Disable TLS session ticket resumption (maxCachedSessions: 0) so every pinned TLS 1.3
  // connection presents its peer certificate and socket.getPeerCertificate() is never empty.
  const connector = buildConnector({
    minVersion: 'TLSv1.2',
    rejectUnauthorized: false,
    maxCachedSessions: 0,
    ...lookupOpt,
  });
  return new Agent({
    connect: (opts, cb) => {
      connector(opts, handlePinnedConnect(expectedFingerprint, cb));
    },
  });
}

export function resolveTargetOrigin(target: Pick<FleetTarget, 'host' | 'port'>): string {
  const url = new URL(target.host);
  url.port = String(target.port);
  return url.origin;
}

function buildApiUrl(baseOrigin: string, apiPath: string): string {
  const normalized = apiPath.startsWith('/') ? apiPath : `/${apiPath}`;
  return `${baseOrigin}${normalized}`;
}

async function readResponseBounded(
  response: RestFetchResponse,
  maxBytes: number,
  controller: AbortController
): Promise<string> {
  if (response.body !== undefined && response.body !== null) {
    return readStreamBounded(response.body, maxBytes, controller);
  }
  const text = await response.text();
  if (Buffer.byteLength(text, 'utf8') > maxBytes) {
    throw new ProxmoxSecurityError(
      'RESPONSE_TOO_LARGE',
      `Target response exceeded ${maxBytes} bytes.`,
      EXIT_GUARDRAIL
    );
  }
  return text;
}

function parseJsonPayload(bodyText: string, status: number): unknown {
  if (bodyText.trim() === '') {
    return { status, data: null };
  }
  try {
    return JSON.parse(bodyText) as unknown;
  } catch {
    throw new ProxmoxSecurityError(
      'TRANSPORT_ERROR',
      `Non-JSON response (HTTP ${status}): ${redactString(bodyText).slice(0, 200)}`,
      EXIT_TRANSPORT
    );
  }
}

function toRedactedTransportError(error: unknown): ProxmoxSecurityError {
  if (error instanceof ProxmoxSecurityError) {
    return error;
  }
  const rawMessage = error instanceof Error ? error.message : String(error);
  return new ProxmoxSecurityError('TRANSPORT_ERROR', redactString(rawMessage), EXIT_TRANSPORT);
}

function defaultRestFetch(
  url: string,
  init: Parameters<RestFetchFn>[1]
): Promise<RestFetchResponse> {
  return undiciFetch(url, init);
}

interface ResolvedClientConfig {
  readonly timeoutMs: number;
  readonly urlPolicy: TargetUrlPolicy;
  readonly breaker: TargetCircuitBreaker;
  readonly fetchFn: RestFetchFn;
  readonly usesDefaultFetch: boolean;
  readonly dnsLookupFn?: TargetDnsLookupFn;
}

function resolveBaseClientConfig(
  targetId: string,
  options: ProxmoxRestClientOptions
): Omit<ResolvedClientConfig, 'dnsLookupFn'> {
  return {
    timeoutMs: options.timeoutMs ?? DEFAULT_TIMEOUT_MS,
    urlPolicy: options.urlPolicy ?? {},
    breaker: options.circuitBreaker ?? new TargetCircuitBreaker(targetId),
    fetchFn: options.fetchFn ?? defaultRestFetch,
    usesDefaultFetch: options.fetchFn === undefined,
  };
}

function resolveClientConfig(
  targetId: string,
  options: ProxmoxRestClientOptions
): ResolvedClientConfig {
  const base = resolveBaseClientConfig(targetId, options);
  return options.dnsLookupFn ? { ...base, dnsLookupFn: options.dnsLookupFn } : base;
}

function loadOptionalTargetCaPem(tlsCaFile?: string): string | undefined {
  if (tlsCaFile === undefined || tlsCaFile.trim() === '') {
    return undefined;
  }
  return readSecureFileUtf8Sync(tlsCaFile);
}

export class ProxmoxRestClient {
  private readonly target: FleetTarget;
  private readonly authHeader: string;
  private readonly config: ResolvedClientConfig;
  private readonly caPem?: string;
  private readonly dispatcher: Dispatcher;

  public constructor(
    target: FleetTarget,
    tokenSecret: string,
    options: ProxmoxRestClientOptions = {}
  ) {
    this.target = target;
    this.authHeader = buildAuthHeader(target.kind, target.tokenId, tokenSecret);
    this.config = resolveClientConfig(target.id, options);
    const caPem = loadOptionalTargetCaPem(target.tlsCaFile);
    if (caPem !== undefined) {
      this.caPem = caPem;
    }
    this.dispatcher = createPinnedTlsDispatcher(target.tlsFingerprintSha256, caPem);
  }

  public async close(): Promise<void> {
    await this.dispatcher.close();
  }

  public getTarget(): FleetTarget {
    return this.target;
  }

  public getCircuitSnapshot(): CircuitSnapshot {
    return this.config.breaker.getSnapshot();
  }

  public async getJson(apiPath: string): Promise<unknown> {
    return this.requestJson('GET', apiPath);
  }

  private hasAllowedCidrs(): boolean {
    const cidrs = this.config.urlPolicy.allowedCidrs;
    return cidrs !== undefined && cidrs.length > 0;
  }

  private hasAllowedHosts(): boolean {
    const hosts = this.config.urlPolicy.allowedHosts;
    return hosts !== undefined && hosts.length > 0;
  }

  private async validateTargetDestination(targetUrl: string): Promise<string | undefined> {
    if (!this.hasAllowedCidrs()) {
      validateTargetUrl(targetUrl, this.config.urlPolicy);
      return undefined;
    }
    const hostPolicy: TargetUrlPolicy = {
      offlineMode: Boolean(this.config.urlPolicy.offlineMode),
      isExternalFeed: Boolean(this.config.urlPolicy.isExternalFeed),
      ...(this.hasAllowedHosts() ? { allowedHosts: this.config.urlPolicy.allowedHosts! } : {}),
    };
    const parsed = validateTargetUrl(targetUrl, hostPolicy);
    return assertTargetDnsAllowed(parsed, this.config.urlPolicy, this.config.dnsLookupFn);
  }

  public async getText(apiPath: string, maxBytes = 8 * 1024 * 1024): Promise<string> {
    const targetUrl = buildApiUrl(resolveTargetOrigin(this.target), apiPath);
    const pinnedIp = await this.validateTargetDestination(targetUrl);
    this.config.breaker.assertCanExecute();
    return this.executeTextRequest(targetUrl, maxBytes, pinnedIp);
  }

  public async postJson(
    apiPath: string,
    body?: Readonly<Record<string, unknown>>
  ): Promise<unknown> {
    return this.requestJson('POST', apiPath, body);
  }

  public async putJson(
    apiPath: string,
    body?: Readonly<Record<string, unknown>>
  ): Promise<unknown> {
    return this.requestJson('PUT', apiPath, body);
  }

  public async deleteJson(apiPath: string): Promise<unknown> {
    return this.requestJson('DELETE', apiPath);
  }

  public async requestJson(
    method: RestHttpMethod,
    apiPath: string,
    body?: Readonly<Record<string, unknown>>
  ): Promise<unknown> {
    const targetUrl = buildApiUrl(resolveTargetOrigin(this.target), apiPath);
    const pinnedIp = await this.validateTargetDestination(targetUrl);
    const serializedBody = body !== undefined ? JSON.stringify(body) : undefined;
    this.config.breaker.assertCanExecute();
    return this.executeRequest(method, targetUrl, serializedBody, pinnedIp);
  }

  private createRequestDispatcher(pinnedIp?: string): {
    readonly dispatcher: Dispatcher;
    readonly ephemeral: boolean;
  } {
    if (pinnedIp !== undefined && this.config.usesDefaultFetch) {
      return {
        dispatcher: createPinnedTlsDispatcher(
          this.target.tlsFingerprintSha256,
          this.caPem,
          pinnedIp
        ),
        ephemeral: true,
      };
    }
    return { dispatcher: this.dispatcher, ephemeral: false };
  }

  private async fetchWithTimeout(
    targetUrl: string,
    init: Omit<Parameters<RestFetchFn>[1], 'signal' | 'dispatcher'>,
    maxBytes: number,
    pinnedIp?: string
  ): Promise<{ status: number; ok: boolean; bodyText: string }> {
    const controller = new AbortController();
    const timer = setTimeout(
      () => controller.abort(new Error('Request timed out')),
      this.config.timeoutMs
    );
    const { dispatcher, ephemeral } = this.createRequestDispatcher(pinnedIp);
    try {
      const response = await this.config.fetchFn(targetUrl, {
        ...init,
        signal: controller.signal,
        dispatcher,
      });
      const bodyText = await readResponseBounded(response, maxBytes, controller);
      return { status: response.status, ok: response.ok, bodyText };
    } catch (error) {
      if (error instanceof ProxmoxSecurityError && error.code === 'RESPONSE_TOO_LARGE') {
        this.config.breaker.releaseProbe();
        throw error;
      }
      this.config.breaker.recordFailure();
      throw toRedactedTransportError(error);
    } finally {
      clearTimeout(timer);
      if (ephemeral) {
        void dispatcher.close();
      }
    }
  }

  private handleHttpFailure(status: number, bodyText: string): never {
    if (status >= 500) {
      this.config.breaker.recordFailure();
    } else {
      this.config.breaker.recordSuccess();
    }
    const safeSnippet = redactString(bodyText).slice(0, 200);
    throw new ProxmoxSecurityError(
      'TRANSPORT_ERROR',
      `HTTP ${status} from target '${this.target.id}': ${safeSnippet}`,
      EXIT_TRANSPORT
    );
  }

  private async executeRequest(
    method: RestHttpMethod,
    targetUrl: string,
    serializedBody?: string,
    pinnedIp?: string
  ): Promise<unknown> {
    const headers: Record<string, string> = {
      Authorization: this.authHeader,
      Accept: 'application/json',
      ...(serializedBody !== undefined ? { 'Content-Type': 'application/json' } : {}),
    };
    const { status, ok, bodyText } = await this.fetchWithTimeout(
      targetUrl,
      {
        method,
        headers,
        redirect: 'error',
        ...(serializedBody !== undefined ? { body: serializedBody } : {}),
      },
      MAX_JSON_RESPONSE_BYTES,
      pinnedIp
    );
    return this.handleHttpResponse(status, ok, bodyText);
  }

  private handleHttpResponse(status: number, ok: boolean, bodyText: string): unknown {
    if (!ok) {
      this.handleHttpFailure(status, bodyText);
    }
    try {
      const payload = parseJsonPayload(bodyText, status);
      this.config.breaker.recordSuccess();
      return payload;
    } catch (error) {
      this.config.breaker.recordFailure();
      throw error;
    }
  }

  private async executeTextRequest(
    targetUrl: string,
    maxBytes: number,
    pinnedIp?: string
  ): Promise<string> {
    const { status, ok, bodyText } = await this.fetchWithTimeout(
      targetUrl,
      {
        method: 'GET',
        redirect: 'error',
        headers: {
          Authorization: this.authHeader,
          Accept: 'text/javascript, text/plain, */*',
          'Accept-Encoding': 'gzip',
        },
      },
      maxBytes,
      pinnedIp
    );
    if (!ok) {
      this.handleHttpFailure(status, bodyText);
    }
    this.config.breaker.recordSuccess();
    return bodyText;
  }
}
