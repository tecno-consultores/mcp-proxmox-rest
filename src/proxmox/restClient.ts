// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import type * as tls from 'node:tls';
import { Agent, buildConnector, fetch as undiciFetch, type Dispatcher } from 'undici';
import type { FleetTarget } from '../config/inventory.js';
import { EXIT_GUARDRAIL, EXIT_TRANSPORT, ProxmoxSecurityError } from '../security/errors.js';
import { redactString } from '../security/redactor.js';
import {
  validateTargetUrl,
  verifyTlsFingerprint,
  type TargetUrlPolicy,
} from '../security/ssrfGuard.js';
import { TargetCircuitBreaker, type CircuitSnapshot } from './circuitBreaker.js';

export type RestAuthScheme = 'pve' | 'pbs' | 'pdm' | 'semaphore';
export type RestHttpMethod = 'GET' | 'POST' | 'PUT' | 'DELETE';

export interface RestFetchResponse {
  readonly status: number;
  readonly ok: boolean;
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
  readonly checkServerIdentity: (hostname: string, cert: tls.PeerCertificate) => Error | undefined;
}

export function buildPinnedTlsConnectOptions(
  expectedFingerprint?: string
): PinnedTlsConnectOptions {
  return {
    minVersion: 'TLSv1.2',
    rejectUnauthorized: expectedFingerprint === undefined,
    checkServerIdentity: (_hostname: string, cert: tls.PeerCertificate): Error | undefined =>
      verifyPeerCertificateFingerprint(expectedFingerprint, cert),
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

export function createPinnedTlsDispatcher(expectedFingerprint?: string): Dispatcher {
  if (expectedFingerprint === undefined) {
    return new Agent({ connect: buildPinnedTlsConnectOptions() });
  }
  const connector = buildConnector({ minVersion: 'TLSv1.2', rejectUnauthorized: false });
  return new Agent({
    connect: (opts, cb) => {
      connector(opts, handlePinnedConnect(expectedFingerprint, cb));
    },
  });
}

function buildApiUrl(baseOrigin: string, apiPath: string): string {
  const normalized = apiPath.startsWith('/') ? apiPath : `/${apiPath}`;
  return `${baseOrigin}${normalized}`;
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
      `Non-JSON response (HTTP ${status}): ${redactString(bodyText.slice(0, 200))}`,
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

/* v8 ignore next */
const DEFAULT_FETCH_FN: RestFetchFn = (url, init) => undiciFetch(url, init);

interface ResolvedClientConfig {
  readonly timeoutMs: number;
  readonly urlPolicy: TargetUrlPolicy;
  readonly breaker: TargetCircuitBreaker;
  readonly fetchFn: RestFetchFn;
}

function resolveClientConfig(
  targetId: string,
  options: ProxmoxRestClientOptions
): ResolvedClientConfig {
  return {
    timeoutMs: options.timeoutMs ?? DEFAULT_TIMEOUT_MS,
    urlPolicy: options.urlPolicy ?? {},
    breaker: options.circuitBreaker ?? new TargetCircuitBreaker(targetId),
    fetchFn: options.fetchFn ?? DEFAULT_FETCH_FN,
  };
}

export class ProxmoxRestClient {
  private readonly target: FleetTarget;
  private readonly authHeader: string;
  private readonly config: ResolvedClientConfig;
  private readonly dispatcher: Dispatcher;

  public constructor(
    target: FleetTarget,
    tokenSecret: string,
    options: ProxmoxRestClientOptions = {}
  ) {
    this.target = target;
    this.authHeader = buildAuthHeader(target.kind, target.tokenId, tokenSecret);
    this.config = resolveClientConfig(target.id, options);
    this.dispatcher = createPinnedTlsDispatcher(target.tlsFingerprintSha256);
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

  public async getText(apiPath: string, maxBytes = 8 * 1024 * 1024): Promise<string> {
    const targetUrl = buildApiUrl(this.target.host, apiPath);
    validateTargetUrl(targetUrl, this.config.urlPolicy);
    this.config.breaker.assertCanExecute();
    return this.executeTextRequest(targetUrl, maxBytes);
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
    const targetUrl = buildApiUrl(this.target.host, apiPath);
    validateTargetUrl(targetUrl, this.config.urlPolicy);
    this.config.breaker.assertCanExecute();
    const serializedBody = body !== undefined ? JSON.stringify(body) : undefined;
    return this.executeRequest(method, targetUrl, serializedBody);
  }

  private async executeRequest(
    method: RestHttpMethod,
    targetUrl: string,
    serializedBody?: string
  ): Promise<unknown> {
    const headers: Record<string, string> = {
      Authorization: this.authHeader,
      Accept: 'application/json',
      ...(serializedBody !== undefined ? { 'Content-Type': 'application/json' } : {}),
    };
    try {
      const response = await this.config.fetchFn(targetUrl, {
        method,
        headers,
        redirect: 'error',
        ...(serializedBody !== undefined ? { body: serializedBody } : {}),
        signal: AbortSignal.timeout(this.config.timeoutMs),
        dispatcher: this.dispatcher,
      });
      const bodyText = await response.text();
      return this.handleHttpResponse(response.status, response.ok, bodyText);
    } catch (error) {
      this.config.breaker.recordFailure();
      throw toRedactedTransportError(error);
    }
  }

  private handleHttpResponse(status: number, ok: boolean, bodyText: string): unknown {
    if (!ok) {
      const safeSnippet = redactString(bodyText.slice(0, 200));
      throw new ProxmoxSecurityError(
        'TRANSPORT_ERROR',
        `HTTP ${status} from target '${this.target.id}': ${safeSnippet}`,
        EXIT_TRANSPORT
      );
    }
    if (Buffer.byteLength(bodyText, 'utf8') > MAX_JSON_RESPONSE_BYTES) {
      throw new ProxmoxSecurityError(
        'TRANSPORT_ERROR',
        `JSON response from target '${this.target.id}' exceeded ${MAX_JSON_RESPONSE_BYTES} bytes.`,
        EXIT_TRANSPORT
      );
    }
    const payload = parseJsonPayload(bodyText, status);
    this.config.breaker.recordSuccess();
    return payload;
  }

  private async executeTextRequest(targetUrl: string, maxBytes: number): Promise<string> {
    try {
      const response = await this.config.fetchFn(targetUrl, {
        method: 'GET',
        redirect: 'error',
        headers: {
          Authorization: this.authHeader,
          Accept: 'text/javascript, text/plain, */*',
          'Accept-Encoding': 'gzip',
        },
        signal: AbortSignal.timeout(this.config.timeoutMs),
        dispatcher: this.dispatcher,
      });
      const bodyText = await response.text();
      return this.handleTextResponse(response.status, response.ok, bodyText, maxBytes);
    } catch (error) {
      this.config.breaker.recordFailure();
      throw toRedactedTransportError(error);
    }
  }

  private handleTextResponse(
    status: number,
    ok: boolean,
    bodyText: string,
    maxBytes: number
  ): string {
    if (!ok) {
      const safeSnippet = redactString(bodyText.slice(0, 200));
      throw new ProxmoxSecurityError(
        'TRANSPORT_ERROR',
        `HTTP ${status} from target '${this.target.id}': ${safeSnippet}`,
        EXIT_TRANSPORT
      );
    }
    if (Buffer.byteLength(bodyText, 'utf8') > maxBytes) {
      throw new ProxmoxSecurityError(
        'RESPONSE_TOO_LARGE',
        `Target response exceeded ${maxBytes} bytes.`,
        EXIT_GUARDRAIL
      );
    }
    this.config.breaker.recordSuccess();
    return bodyText;
  }
}
