// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import * as crypto from 'node:crypto';
import * as net from 'node:net';
import { EXIT_CONFIG, EXIT_GUARDRAIL, ProxmoxSecurityError } from '../security/errors.js';
import { hasControlCharacters } from '../security/redactor.js';
import { asRecord } from '../util/coerce.js';

export type ProvisionGuestKind = 'lxc' | 'qemu';

export interface ProvisionNetworkSpec {
  readonly bridge: string;
  readonly ip: string;
  readonly gw?: string;
  readonly ip6?: string;
  readonly gw6?: string;
  readonly vlanTag?: number;
  readonly firewall: boolean;
  readonly name: string;
}

export interface GuestProvisionSpec {
  readonly kind: ProvisionGuestKind;
  readonly node: string;
  readonly vmid?: number;
  readonly hostname: string;
  readonly cores: number;
  readonly memoryMb: number;
  readonly diskGb: number;
  readonly diskGbExplicit: boolean;
  readonly storage: string;
  readonly network: ProvisionNetworkSpec;
  readonly sshPublicKeys: readonly string[];
  readonly tags: readonly string[];
  readonly start: boolean;
  readonly ostemplate?: string;
  readonly unprivileged: boolean;
  readonly approvePrivilegedLxc: boolean;
  readonly requireDockerFeatures: boolean;
  readonly downloadTemplateIfMissing: boolean;
  readonly templateVmid?: number;
  readonly configureExistingVm: boolean;
  readonly ciuser: string;
  readonly resizeDisk: string;
  readonly swapMb?: number;
  readonly onboot?: boolean;
  readonly nameserver?: string;
  readonly description?: string;
}

export interface ManualNextStep {
  readonly required: true;
  readonly reason: string;
  readonly node: string;
  readonly vmid: number;
  readonly ui_steps: readonly string[];
  readonly cli_command: string;
}

const SAFE_IDENT_RE = /^[a-zA-Z0-9._-]{1,64}$/;
const BRIDGE_RE = /^[a-zA-Z0-9._-]{1,32}$/;
const IFACE_NAME_RE = /^[a-zA-Z0-9._-]{1,15}$/;
const HOSTNAME_LABEL_RE = /^[a-zA-Z0-9-]{1,63}$/;
const TAG_RE = /^[a-zA-Z0-9._:-]{1,64}$/;
const OSTEMPLATE_RE = /^([a-zA-Z0-9._-]{1,64}):vztmpl\/([a-zA-Z0-9._+-]{1,200})$/;
const CIUSER_RE = /^[a-z_][a-z0-9_-]{0,31}$/;
const RESIZE_DISK_RE = /^(?:scsi|virtio|sata|ide)\d{1,2}$/;
const SHELL_META_RE = /[;|&$`<>\\]/;
const ALLOWED_SSH_KEY_TYPES: ReadonlySet<string> = new Set([
  'ssh-ed25519',
  'ecdsa-sha2-nistp256',
  'ecdsa-sha2-nistp384',
  'ecdsa-sha2-nistp521',
  'ssh-rsa',
]);
const MIN_RSA_MODULUS_BITS = 2048;
const FORBIDDEN_SECRET_KEYS: ReadonlySet<string> = new Set(['password', 'cipassword', 'passwd']);

function configError(message: string): ProxmoxSecurityError {
  return new ProxmoxSecurityError('INVALID_CONFIG', message, EXIT_CONFIG);
}

function guardrailError(
  message: string,
  code: 'PERMISSION_DENIED' | 'CLEARTEXT_SECRET_FORBIDDEN' = 'PERMISSION_DENIED'
): ProxmoxSecurityError {
  return new ProxmoxSecurityError(code, message, EXIT_GUARDRAIL);
}

function isPlainRecord(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === 'object' && !Array.isArray(value);
}

export function assertNoCleartextPasswordParams(raw: Readonly<Record<string, unknown>>): void {
  for (const [key, value] of Object.entries(raw)) {
    if (FORBIDDEN_SECRET_KEYS.has(key.toLowerCase())) {
      throw guardrailError(
        `Cleartext '${key}' parameter is forbidden (SEC-06); use OpenSSH public keys instead.`,
        'CLEARTEXT_SECRET_FORBIDDEN'
      );
    }
    if (isPlainRecord(value)) {
      assertNoCleartextPasswordParams(value);
    }
  }
}

function readWireChunk(
  buf: Buffer,
  offset: number
): { readonly data: Buffer; readonly next: number } {
  if (offset + 4 > buf.length) {
    throw guardrailError('Malformed SSH RSA public key blob (truncated length).');
  }
  const len = buf.readUInt32BE(offset);
  const start = offset + 4;
  const end = start + len;
  if (len === 0 || end > buf.length) {
    throw guardrailError('Malformed SSH RSA public key blob (invalid chunk bounds).');
  }
  return { data: buf.subarray(start, end), next: end };
}

function computeMpintBits(bytes: Buffer): number {
  let idx = 0;
  while (idx < bytes.length && bytes[idx] === 0) {
    idx += 1;
  }
  if (idx >= bytes.length) {
    return 0;
  }
  const leading = bytes[idx]!;
  return (bytes.length - idx - 1) * 8 + (32 - Math.clz32(leading));
}

function assertRsaKeyMinBits(blobBase64: string): void {
  const buf = Buffer.from(blobBase64, 'base64');
  const algo = readWireChunk(buf, 0);
  if (algo.data.toString('utf8') !== 'ssh-rsa') {
    throw guardrailError('SSH RSA key wire type mismatch.');
  }
  const exp = readWireChunk(buf, algo.next);
  const mod = readWireChunk(buf, exp.next);
  const bits = computeMpintBits(mod.data);
  if (bits < MIN_RSA_MODULUS_BITS) {
    throw guardrailError(
      `SSH RSA key modulus is ${bits} bits; minimum allowed is ${MIN_RSA_MODULUS_BITS} bits.`
    );
  }
}

function assertKeySafeChars(trimmed: string): void {
  if (/PRIVATE\s+KEY|-----BEGIN/i.test(trimmed)) {
    throw guardrailError('Private key material is strictly forbidden in ssh_public_keys.');
  }
  if (hasControlCharacters(trimmed) || SHELL_META_RE.test(trimmed)) {
    throw guardrailError('ssh_public_keys contains forbidden control or shell metacharacters.');
  }
}

function assertKeyTypeAndBlob(keyType: string, keyBlob: string): void {
  const validType = ALLOWED_SSH_KEY_TYPES.has(keyType);
  const validBlob = /^[A-Za-z0-9+/=]{32,}$/.test(keyBlob);
  if (!validType || !validBlob) {
    throw guardrailError(`Unsupported or malformed OpenSSH public key '${keyType || 'empty'}'.`);
  }
}

function assertSingleOpenSshKey(line: string): string {
  assertKeySafeChars(line);
  const trimmed = line.trim();
  const [keyType = '', keyBlob = ''] = trimmed.split(/\s+/);
  assertKeyTypeAndBlob(keyType, keyBlob);
  if (keyType === 'ssh-rsa') {
    assertRsaKeyMinBits(keyBlob);
  }
  return trimmed;
}

function splitRawKeyLines(raw: unknown): readonly string[] {
  if (typeof raw === 'string') {
    return raw.split('\n').filter((line) => line.trim() !== '');
  }
  if (Array.isArray(raw)) {
    return raw
      .filter((entry): entry is string => typeof entry === 'string')
      .flatMap((entry) => entry.split('\n'))
      .filter((line) => line.trim() !== '');
  }
  throw configError("Parameter 'ssh_public_keys' must be a non-empty string or string array.");
}

export function validateOpenSshPublicKeys(raw: unknown): readonly string[] {
  const lines = splitRawKeyLines(raw);
  if (lines.length === 0) {
    throw configError("Parameter 'ssh_public_keys' must contain at least one valid OpenSSH key.");
  }
  return Object.freeze(lines.map(assertSingleOpenSshKey));
}

function isValidPrefix(rawPrefix: string, maxPrefix: number): boolean {
  if (!/^\d+$/.test(rawPrefix)) {
    return false;
  }
  const prefix = Number(rawPrefix);
  return Number.isInteger(prefix) && prefix >= 0 && prefix <= maxPrefix;
}

function assertIpCidr(raw: string, family: 4 | 6, field: string): string {
  const slash = raw.indexOf('/');
  if (slash === -1) {
    throw configError(`Network '${field}' must be 'dhcp' or CIDR notation (received '${raw}').`);
  }
  const addr = raw.slice(0, slash);
  const rawPrefix = raw.slice(slash + 1);
  const maxPrefix = family === 4 ? 32 : 128;
  if (net.isIP(addr) !== family || !isValidPrefix(rawPrefix, maxPrefix)) {
    throw configError(`Invalid IPv${family} CIDR in network '${field}': '${raw}'.`);
  }
  return raw;
}

function assertIpv4OrDhcp(raw: string): string {
  const trimmed = raw.trim();
  if (trimmed === 'dhcp') {
    return trimmed;
  }
  return assertIpCidr(trimmed, 4, 'ip');
}

function assertIpv6OrDhcpAuto(raw: string): string {
  const trimmed = raw.trim();
  if (trimmed === 'dhcp' || trimmed === 'auto') {
    return trimmed;
  }
  return assertIpCidr(trimmed, 6, 'ip6');
}

function assertOptionalGateway(raw: unknown, family: 4 | 6, field: string): string | undefined {
  if (raw === undefined || raw === '') {
    return undefined;
  }
  if (typeof raw !== 'string' || net.isIP(raw.trim()) !== family) {
    throw configError(`Invalid IPv${family} gateway in network '${field}'.`);
  }
  return raw.trim();
}

function parseOptionalVlanTag(raw: unknown): number | undefined {
  if (raw === undefined) {
    return undefined;
  }
  return parseBoundedInt(raw, 'network.vlan_tag', 1, 4094);
}

function assertPatternString(raw: unknown, pattern: RegExp, field: string): string {
  if (typeof raw !== 'string' || !pattern.test(raw.trim())) {
    throw configError(`Invalid parameter '${field}'.`);
  }
  return raw.trim();
}

function isValidHostnameLabel(label: string): boolean {
  return HOSTNAME_LABEL_RE.test(label) && !label.startsWith('-') && !label.endsWith('-');
}

function assertValidHostname(raw: unknown): string {
  const trimmed = nonEmptyString(raw);
  if (trimmed === undefined || trimmed.length > 253) {
    throw configError("Invalid parameter 'hostname'.");
  }
  if (!trimmed.split('.').every(isValidHostnameLabel)) {
    throw configError("Invalid parameter 'hostname'.");
  }
  return trimmed;
}

function nonEmptyString(raw: unknown): string | undefined {
  return typeof raw === 'string' && raw.trim() !== '' ? raw.trim() : undefined;
}

function parseOptionalIp6Field(raw: unknown): { readonly ip6?: string } {
  const rawIp6 = nonEmptyString(raw);
  return rawIp6 !== undefined ? { ip6: assertIpv6OrDhcpAuto(rawIp6) } : {};
}

function assertGatewayMatchesIpMode(ip: string, gw: string | undefined, field: string): void {
  if (gw !== undefined && (ip === 'dhcp' || ip === 'auto')) {
    throw configError(`Network '${field}' cannot be combined with dynamic addressing ('${ip}').`);
  }
}

function parseOptionalIp6WithGw(rec: Record<string, unknown>) {
  const ip6Obj = parseOptionalIp6Field(rec.ip6);
  const gw6 = assertOptionalGateway(rec.gw6, 6, 'gw6');
  assertGatewayMatchesIpMode(ip6Obj.ip6 ?? 'dhcp', gw6, 'gw6');
  return {
    ...ip6Obj,
    ...(gw6 ? { gw6 } : {}),
  };
}

function parseOptionalNetworkExtras(rec: Record<string, unknown>, ip: string) {
  const gw = assertOptionalGateway(rec.gw, 4, 'gw');
  assertGatewayMatchesIpMode(ip, gw, 'gw');
  const vlanTag = parseOptionalVlanTag(rec.vlan_tag);
  return {
    ...(gw ? { gw } : {}),
    ...parseOptionalIp6WithGw(rec),
    ...(vlanTag !== undefined ? { vlanTag } : {}),
  };
}

export function validateProvisionNetwork(raw: unknown): ProvisionNetworkSpec {
  const rec = asRecord(raw);
  const bridge = assertPatternString(rec.bridge, BRIDGE_RE, 'network.bridge');
  const ip = assertIpv4OrDhcp(nonEmptyString(rec.ip) ?? 'dhcp');
  const rawName = nonEmptyString(rec.name);
  const name =
    rawName !== undefined ? assertPatternString(rawName, IFACE_NAME_RE, 'network.name') : 'eth0';
  return {
    bridge,
    ip,
    ...parseOptionalNetworkExtras(rec, ip),
    firewall: rec.firewall !== false,
    name,
  };
}

function appendOptionalParts(
  parts: string[],
  pairs: readonly (readonly [string, string | number | undefined])[]
): void {
  for (const [key, val] of pairs) {
    if (val !== undefined) {
      parts.push(`${key}=${val}`);
    }
  }
}

export function buildLxcNet0(netSpec: ProvisionNetworkSpec): string {
  const parts = [`name=${netSpec.name}`, `bridge=${netSpec.bridge}`, `ip=${netSpec.ip}`];
  appendOptionalParts(parts, [
    ['gw', netSpec.gw],
    ['ip6', netSpec.ip6],
    ['gw6', netSpec.gw6],
    ['tag', netSpec.vlanTag],
    ['firewall', netSpec.firewall ? 1 : undefined],
  ]);
  return parts.join(',');
}

export function buildQemuIpConfig0(netSpec: ProvisionNetworkSpec): string {
  const parts = [`ip=${netSpec.ip}`];
  appendOptionalParts(parts, [
    ['gw', netSpec.gw],
    ['ip6', netSpec.ip6],
    ['gw6', netSpec.gw6],
  ]);
  return parts.join(',');
}

function addFormattedTag(set: Set<string>, rawTag: string): void {
  const trimmed = rawTag.trim();
  if (!TAG_RE.test(trimmed)) {
    throw configError(`Invalid Proxmox tag '${trimmed}'.`);
  }
  set.add(trimmed);
}

function appendTagArray(set: Set<string>, rawTags: unknown): void {
  if (!Array.isArray(rawTags)) {
    return;
  }
  for (const item of rawTags) {
    const val = nonEmptyString(item);
    if (val !== undefined) {
      addFormattedTag(set, val);
    }
  }
}

export function normalizeProvisionTags(
  rawTags: unknown,
  clientSlug?: string,
  env?: string
): readonly string[] {
  const out = new Set<string>();
  const slug = nonEmptyString(clientSlug);
  const envVal = nonEmptyString(env);
  if (slug !== undefined) {
    addFormattedTag(out, `client:${slug}`);
  }
  if (envVal !== undefined) {
    addFormattedTag(out, `env:${envVal}`);
  }
  appendTagArray(out, rawTags);
  return Object.freeze([...out]);
}

function parseBoundedInt(raw: unknown, field: string, min: number, max: number): number {
  const outOfRange = typeof raw !== 'number' || !Number.isInteger(raw) || raw < min || raw > max;
  if (outOfRange) {
    throw configError(`Parameter '${field}' must be an integer between ${min} and ${max}.`);
  }
  return raw;
}

function parseOptionalVmid(raw: unknown): number | undefined {
  return raw === undefined ? undefined : parseBoundedInt(raw, 'vmid', 100, 999_999_999);
}

export function parseOstemplateVolid(volid: string): {
  readonly storage: string;
  readonly filename: string;
} {
  const match = OSTEMPLATE_RE.exec(volid.trim());
  if (match === null) {
    throw configError(
      `Invalid LXC ostemplate '${volid}'; expected '<storage>:vztmpl/<template-file>'.`
    );
  }
  return { storage: match[1]!, filename: match[2]! };
}

function assertLxcTemplateSource(rec: Record<string, unknown>): {
  readonly ostemplate?: string;
  readonly templateVmid?: number;
} {
  const hasOstemplate = rec.ostemplate !== undefined;
  const hasTemplateVmid = rec.template_vmid !== undefined;
  if (hasOstemplate && hasTemplateVmid) {
    throw configError("LXC provisioning accepts either 'ostemplate' or 'template_vmid', not both.");
  }
  if (hasTemplateVmid) {
    return { templateVmid: parseBoundedInt(rec.template_vmid, 'template_vmid', 100, 999_999_999) };
  }
  if (typeof rec.ostemplate !== 'string') {
    throw configError("LXC provisioning requires 'ostemplate' or 'template_vmid'.");
  }
  parseOstemplateVolid(rec.ostemplate);
  return { ostemplate: rec.ostemplate.trim() };
}

function parseLxcSpecificFields(rec: Record<string, unknown>) {
  const source = assertLxcTemplateSource(rec);
  const unprivileged = rec.unprivileged !== false;
  const approvePrivilegedLxc = rec.approve_privileged_lxc === true;
  if (!unprivileged && !approvePrivilegedLxc) {
    throw guardrailError(
      'Privileged LXC (unprivileged=false) is blocked unless approve_privileged_lxc=true is explicitly set.'
    );
  }
  return {
    ...source,
    unprivileged,
    approvePrivilegedLxc,
    requireDockerFeatures: rec.require_docker_features === true,
    downloadTemplateIfMissing:
      source.templateVmid === undefined && rec.download_template_if_missing === true,
  };
}

function assertQemuTemplateOrExisting(
  configureExistingVm: boolean,
  templateVmid: number | undefined,
  vmid: number | undefined
): void {
  if (!configureExistingVm && templateVmid === undefined) {
    throw configError(
      "QEMU provisioning requires 'template_vmid' or 'configure_existing_vm: true'."
    );
  }
  if (configureExistingVm && vmid === undefined) {
    throw configError("QEMU 'configure_existing_vm: true' requires an explicit 'vmid'.");
  }
}

function parseQemuSpecificFields(rec: Record<string, unknown>, vmid: number | undefined) {
  const configureExistingVm = rec.configure_existing_vm === true;
  const templateVmid = parseOptionalVmid(rec.template_vmid);
  assertQemuTemplateOrExisting(configureExistingVm, templateVmid, vmid);
  const rawCiuser = nonEmptyString(rec.ciuser);
  const ciuser =
    rawCiuser !== undefined ? assertPatternString(rawCiuser, CIUSER_RE, 'ciuser') : 'ubuntu';
  const rawDisk = nonEmptyString(rec.resize_disk);
  const resizeDisk =
    rawDisk !== undefined ? assertPatternString(rawDisk, RESIZE_DISK_RE, 'resize_disk') : 'scsi0';
  return {
    ...(templateVmid !== undefined ? { templateVmid } : {}),
    configureExistingVm,
    ciuser,
    resizeDisk,
  };
}

function parseProvisionKind(raw: unknown): ProvisionGuestKind {
  if (raw === 'lxc' || raw === 'qemu') {
    return raw;
  }
  throw configError("Parameter 'kind' must be 'lxc' or 'qemu'.");
}

function validateOptionalSwapMb(raw: unknown, kind: ProvisionGuestKind): number | undefined {
  if (raw === undefined) {
    return undefined;
  }
  if (kind === 'qemu') {
    throw configError("Parameter 'swap_mb' is only supported for kind 'lxc'.");
  }
  return parseBoundedInt(raw, 'swap_mb', 0, 1_048_576);
}

function assertSafeNameserverChars(trimmed: string): void {
  if (trimmed === '' || hasControlCharacters(trimmed) || SHELL_META_RE.test(trimmed)) {
    throw configError("Invalid parameter 'nameserver'.");
  }
}

function validateNameserverTokens(raw: string): string {
  const trimmed = raw.trim();
  assertSafeNameserverChars(trimmed);
  const tokens = trimmed.split(/[\s,]+/).filter((t) => t.length > 0);
  const validList = tokens.length > 0 && tokens.length <= 8;
  if (!validList || !tokens.every((ip) => net.isIP(ip) !== 0)) {
    throw configError("Parameter 'nameserver' must contain valid IPv4/IPv6 addresses.");
  }
  return tokens.join(' ');
}

function validateOptionalNameserver(raw: unknown, kind: ProvisionGuestKind): string | undefined {
  if (raw === undefined) {
    return undefined;
  }
  if (kind === 'qemu') {
    throw configError("Parameter 'nameserver' is only supported for kind 'lxc'.");
  }
  if (typeof raw !== 'string') {
    throw configError("Parameter 'nameserver' must be a string.");
  }
  return validateNameserverTokens(raw);
}

function validateOptionalOnboot(raw: unknown): boolean | undefined {
  if (raw === undefined) {
    return undefined;
  }
  if (typeof raw !== 'boolean') {
    throw configError("Parameter 'onboot' must be a boolean.");
  }
  return raw;
}

function assertPrintableDescription(trimmed: string): void {
  if (trimmed === '' || trimmed.length > 512 || hasControlCharacters(trimmed)) {
    throw configError("Invalid parameter 'description' (1-512 printable chars).");
  }
  if (/PRIVATE\s+KEY|-----BEGIN/i.test(trimmed)) {
    throw guardrailError('Private key material is strictly forbidden in description.');
  }
}

function validateOptionalDescription(raw: unknown): string | undefined {
  if (raw === undefined) {
    return undefined;
  }
  if (typeof raw !== 'string') {
    throw configError("Parameter 'description' must be a string.");
  }
  const trimmed = raw.trim();
  assertPrintableDescription(trimmed);
  return trimmed;
}

function parseOptionalGuestExtras(rec: Record<string, unknown>, kind: ProvisionGuestKind) {
  const swapMb = validateOptionalSwapMb(rec.swap_mb, kind);
  const nameserver = validateOptionalNameserver(rec.nameserver, kind);
  const onboot = validateOptionalOnboot(rec.onboot);
  const description = validateOptionalDescription(rec.description);
  return {
    ...(swapMb !== undefined ? { swapMb } : {}),
    ...(nameserver !== undefined ? { nameserver } : {}),
    ...(onboot !== undefined ? { onboot } : {}),
    ...(description !== undefined ? { description } : {}),
  };
}

function resolveProvisionSshKeys(
  rec: Record<string, unknown>,
  kind: ProvisionGuestKind
): readonly string[] {
  const isLxcClone = kind === 'lxc' && rec.template_vmid !== undefined;
  if (isLxcClone) {
    if (rec.ssh_public_keys !== undefined) {
      throw configError(
        "Parameter 'ssh_public_keys' is not supported when cloning an LXC template ('template_vmid'); Proxmox REST API inherits SSH keys baked into the template."
      );
    }
    return [];
  }
  return validateOpenSshPublicKeys(rec.ssh_public_keys);
}

function parseBaseProvisionFields(rec: Record<string, unknown>) {
  const kind = parseProvisionKind(rec.kind);
  const node = assertPatternString(rec.node, SAFE_IDENT_RE, 'node');
  const hostname = assertValidHostname(rec.hostname);
  const storage = assertPatternString(rec.storage, SAFE_IDENT_RE, 'storage');
  const cores = parseBoundedInt(rec.cores ?? 2, 'cores', 1, 128);
  const memoryMb = parseBoundedInt(rec.memory_mb ?? 2048, 'memory_mb', 128, 1_048_576);
  const diskGbExplicit = rec.disk_gb !== undefined;
  const diskGb = parseBoundedInt(rec.disk_gb ?? 20, 'disk_gb', 1, 65_536);
  const vmid = parseOptionalVmid(rec.vmid);
  const network = validateProvisionNetwork(rec.network);
  const sshPublicKeys = resolveProvisionSshKeys(rec, kind);
  const tags = normalizeProvisionTags(
    rec.tags,
    nonEmptyString(rec.client_slug),
    nonEmptyString(rec.env)
  );
  return {
    kind,
    node,
    ...(vmid !== undefined ? { vmid } : {}),
    hostname,
    cores,
    memoryMb,
    diskGb,
    diskGbExplicit,
    storage,
    network,
    sshPublicKeys,
    tags,
    start: rec.start !== false,
    ...parseOptionalGuestExtras(rec, kind),
  };
}

export function validateProvisionSpec(
  rawParams: Readonly<Record<string, unknown>>
): GuestProvisionSpec {
  assertNoCleartextPasswordParams(rawParams);
  const rec = asRecord(rawParams);
  const base = parseBaseProvisionFields(rec);
  if (base.kind === 'lxc') {
    return {
      ...base,
      ...parseLxcSpecificFields(rec),
      configureExistingVm: false,
      ciuser: 'ubuntu',
      resizeDisk: 'scsi0',
    };
  }
  return {
    ...base,
    ...parseQemuSpecificFields(rec, base.vmid),
    unprivileged: true,
    approvePrivilegedLxc: false,
    requireDockerFeatures: false,
    downloadTemplateIfMissing: false,
  };
}

export function buildManualDockerNextStep(node: string, vmid: number): ManualNextStep {
  return {
    required: true,
    reason:
      "Proxmox VE restricts LXC 'features' over PVEAPIToken (HTTP 500 only root can set 'features'). Container was created stopped with SSH keys injected.",
    node,
    vmid,
    ui_steps: [
      `Open Proxmox VE Web UI -> Node '${node}' -> CT ${vmid} -> Options -> Features`,
      'Enable Nesting (nesting=1) and keyctl (keyctl=1)',
      `Start CT ${vmid} and confirm SSH readiness before continuing host bootstrap`,
    ],
    cli_command: `pct set ${vmid} --features nesting=1,keyctl=1 && pct start ${vmid}`,
  };
}

function appendCommonOptionalFields(
  payload: Record<string, unknown>,
  spec: GuestProvisionSpec
): void {
  if (spec.tags.length > 0) {
    payload.tags = spec.tags.join(';');
  }
  if (spec.onboot !== undefined) {
    payload.onboot = spec.onboot ? 1 : 0;
  }
  if (spec.description !== undefined) {
    payload.description = spec.description;
  }
}

function appendLxcOptionalFields(payload: Record<string, unknown>, spec: GuestProvisionSpec): void {
  appendCommonOptionalFields(payload, spec);
  if (spec.swapMb !== undefined) {
    payload.swap = spec.swapMb;
  }
  if (spec.nameserver !== undefined) {
    payload.nameserver = spec.nameserver;
  }
}

export function buildLxcCreatePayload(
  spec: GuestProvisionSpec,
  vmid: number
): Record<string, unknown> {
  // REQ-085: NEVER send 'features' over PVEAPIToken; force start=0 when requireDockerFeatures=true.
  const startFlag = !spec.requireDockerFeatures && spec.start ? 1 : 0;
  const payload: Record<string, unknown> = {
    vmid,
    hostname: spec.hostname,
    ostemplate: spec.ostemplate,
    storage: spec.storage,
    rootfs: `${spec.storage}:${spec.diskGb}`,
    cores: spec.cores,
    memory: spec.memoryMb,
    unprivileged: spec.unprivileged ? 1 : 0,
    net0: buildLxcNet0(spec.network),
    'ssh-public-keys': spec.sshPublicKeys.join('\n'),
    start: startFlag,
  };
  appendLxcOptionalFields(payload, spec);
  return payload;
}

export function buildLxcClonePayload(
  spec: GuestProvisionSpec,
  vmid: number
): Record<string, unknown> {
  return {
    newid: vmid,
    hostname: spec.hostname,
    full: 1,
    storage: spec.storage,
    ...(spec.description !== undefined ? { description: spec.description } : {}),
  };
}

export function buildLxcCloneConfigPayload(spec: GuestProvisionSpec): Record<string, unknown> {
  // REQ-092: NEVER send 'features', 'unprivileged', or 'ssh-public-keys' on PUT /lxc/{vmid}/config.
  const payload: Record<string, unknown> = {
    cores: spec.cores,
    memory: spec.memoryMb,
    net0: buildLxcNet0(spec.network),
  };
  appendLxcOptionalFields(payload, spec);
  return payload;
}

export function buildQemuNet0(netSpec: ProvisionNetworkSpec): string {
  const parts = [`virtio,bridge=${netSpec.bridge}`];
  appendOptionalParts(parts, [
    ['tag', netSpec.vlanTag],
    ['firewall', netSpec.firewall ? 1 : undefined],
  ]);
  return parts.join(',');
}

export function buildQemuCloudInitConfigPayload(spec: GuestProvisionSpec): Record<string, unknown> {
  // REQ-086: Proxmox Cloud-Init requires strictly URL-encoded sshkeys.
  const payload: Record<string, unknown> = {
    ciuser: spec.ciuser,
    sshkeys: encodeURIComponent(spec.sshPublicKeys.join('\n')),
    net0: buildQemuNet0(spec.network),
    ipconfig0: buildQemuIpConfig0(spec.network),
    cores: spec.cores,
    memory: spec.memoryMb,
  };
  appendCommonOptionalFields(payload, spec);
  return payload;
}

function buildOptionalPlanBodyFields(spec: GuestProvisionSpec): Record<string, unknown> {
  return {
    swap_mb: spec.swapMb ?? null,
    onboot: spec.onboot ?? null,
    nameserver: spec.nameserver ?? null,
    description: spec.description ?? null,
    approve_privileged_lxc: spec.approvePrivilegedLxc,
  };
}

export function buildProvisionPlanBody(
  spec: GuestProvisionSpec,
  vmid: number
): Record<string, unknown> {
  const sshKeysSha256 = crypto
    .createHash('sha256')
    .update(spec.sshPublicKeys.join('\n'), 'utf8')
    .digest('hex');
  return {
    kind: spec.kind,
    node: spec.node,
    vmid,
    hostname: spec.hostname,
    cores: spec.cores,
    memory_mb: spec.memoryMb,
    disk_gb: spec.diskGb,
    disk_gb_explicit: spec.diskGbExplicit,
    storage: spec.storage,
    network: spec.network,
    ssh_keys_sha256: sshKeysSha256,
    tags: [...spec.tags],
    start: spec.start,
    ostemplate: spec.ostemplate ?? null,
    unprivileged: spec.unprivileged,
    require_docker_features: spec.requireDockerFeatures,
    download_template_if_missing: spec.downloadTemplateIfMissing,
    template_vmid: spec.templateVmid ?? null,
    configure_existing_vm: spec.configureExistingVm,
    ciuser: spec.ciuser,
    resize_disk: spec.resizeDisk,
    ...buildOptionalPlanBodyFields(spec),
  };
}
