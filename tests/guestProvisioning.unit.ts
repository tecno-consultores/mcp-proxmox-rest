// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import * as crypto from 'node:crypto';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { InMemoryTransport } from '@modelcontextprotocol/sdk/inMemory.js';
import { describe, expect, it } from 'vitest';
import {
  ALL_TOOL_DESCRIPTORS,
  MAX_MCP_TOOLS,
  MUTATION_TOOL_NAMES,
  ProxmoxRestClient,
  ProxmoxSecurityError,
  TargetClientPool,
  assertNoCleartextPasswordParams,
  buildLxcCreatePayload,
  buildLxcNet0,
  buildManualDockerNextStep,
  buildProvisionPlanBody,
  buildQemuCloudInitConfigPayload,
  buildQemuIpConfig0,
  checkPbsBackupCoverage,
  createFullRuntimeHandlers,
  createProxmoxMcpServer,
  createProvisionGuestHandler,
  executeGuestProvision,
  loadRuntimeConfigFromEnv,
  normalizeProvisionTags,
  parseOstemplateVolid,
  runProvisionPreflight,
  selectAuthorizedTools,
  validateOpenSshPublicKeys,
  validateProvisionNetwork,
  validateProvisionSpec,
  type FleetTarget,
  type RestFetchFn,
} from '../src/index.js';
import { PlanStore } from '../src/proxmox/planStore.js';
import { SingleUseNonceStore } from '../src/security/httpSecurity.js';
import { ROLE_DEFAULT_SCOPES, type ScopedPrincipal } from '../src/security/rbac.js';

const SIGNING_SECRET = 'fake-provision-signing-secret-0123456789abcdef';
const VALID_ED25519_KEY =
  'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl ops-agent@test';
const VALID_ECDSA_KEY =
  'ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBBFakeTestPublicKeyBlob0123456789ABCDEF ops@test';

function buildWireChunk(buf: Buffer): Buffer {
  const len = Buffer.alloc(4);
  len.writeUInt32BE(buf.length, 0);
  return Buffer.concat([len, buf]);
}

function buildSshRsaPublicKey(modulusBits: number): string {
  const { publicKey } = crypto.generateKeyPairSync('rsa', { modulusLength: modulusBits });
  const jwk = publicKey.export({ format: 'jwk' });
  const eBuf = Buffer.from(jwk.e!, 'base64url');
  const nRaw = Buffer.from(jwk.n!, 'base64url');
  const nBuf = (nRaw[0]! & 0x80) !== 0 ? Buffer.concat([Buffer.from([0]), nRaw]) : nRaw;
  const wire = Buffer.concat([
    buildWireChunk(Buffer.from('ssh-rsa', 'utf8')),
    buildWireChunk(eBuf),
    buildWireChunk(nBuf),
  ]);
  return `ssh-rsa ${wire.toString('base64')} rsa-${modulusBits}@test`;
}

const RSA_2048_KEY = buildSshRsaPublicKey(2048);
const RSA_1024_KEY = buildSshRsaPublicKey(1024);

const PVE_TARGET: FleetTarget = {
  id: 'pve-01',
  name: 'PVE Node 01',
  kind: 'pve',
  host: 'https://10.10.0.10:8006',
  port: 8006,
  tokenId: 'ops@pve!prov',
  tokenSecretEnv: 'PVE_PROV_SECRET',
  allowWrites: true,
  tags: ['lab'],
};

const PBS_TARGET: FleetTarget = {
  ...PVE_TARGET,
  id: 'pbs-01',
  kind: 'pbs',
  port: 8007,
};

const PDM_TARGET: FleetTarget = {
  ...PVE_TARGET,
  id: 'pdm-01',
  kind: 'pdm',
  port: 8443,
  allowWrites: false,
};

const ADMIN_PRINCIPAL: ScopedPrincipal = {
  principalId: 'operator-1',
  authMethod: 'jwt_pem',
  role: 'admin',
  scopes: new Set(ROLE_DEFAULT_SCOPES.admin),
  toolsetProfile: 'full',
};

const VIEWER_PRINCIPAL: ScopedPrincipal = {
  principalId: 'viewer-1',
  authMethod: 'jwt_pem',
  role: 'viewer',
  scopes: new Set(ROLE_DEFAULT_SCOPES.viewer),
  toolsetProfile: 'sre-ro',
};

interface RecordedCall {
  readonly method: string;
  readonly path: string;
  readonly body: Record<string, unknown> | undefined;
}

function createMockProxmoxFetch(
  overrides: Partial<
    Record<string, (call: RecordedCall) => { status?: number; body: unknown }>
  > = {}
) {
  const calls: RecordedCall[] = [];
  const fetchFn: RestFetchFn = async (url, init) => {
    const parsed = new URL(url);
    const key = `${init.method} ${parsed.pathname}${parsed.search}`;
    const pathOnlyKey = `${init.method} ${parsed.pathname}`;
    const body =
      typeof init.body === 'string' && init.body.length > 0
        ? (JSON.parse(init.body) as Record<string, unknown>)
        : undefined;
    const call: RecordedCall = {
      method: init.method,
      path: `${parsed.pathname}${parsed.search}`,
      body,
    };
    calls.push(call);

    const handler = overrides[key] ?? overrides[pathOnlyKey];
    if (handler !== undefined) {
      const res = handler(call);
      const status = res.status ?? 200;
      return {
        status,
        ok: status >= 200 && status < 300,
        text: async () => JSON.stringify(res.body),
      };
    }

    const defaults: Record<string, unknown> = {
      'GET /api2/json/nodes/pve1/status': {
        data: {
          memory: { total: 32 * 1024 ** 3, used: 8 * 1024 ** 3, free: 24 * 1024 ** 3 },
          cpuinfo: { cpus: 16 },
        },
      },
      'GET /api2/json/nodes/pve1/storage': {
        data: [
          { storage: 'local-lvm', active: 1, enabled: 1, avail: 200 * 1024 ** 3 },
          { storage: 'local', active: 1, enabled: 1, avail: 80 * 1024 ** 3 },
        ],
      },
      'GET /api2/json/nodes/pve1/network': {
        data: [
          { iface: 'vmbr0', bridge_vlan_aware: 1 },
          { iface: 'vmbr1', bridge_vlan_aware: 0 },
        ],
      },
      'GET /api2/json/cluster/nextid': { data: '205' },
      'GET /api2/json/cluster/resources?type=vm': {
        data: [
          { vmid: 100, node: 'pve1', type: 'qemu' },
          { vmid: 9000, node: 'pve1', type: 'qemu' },
        ],
      },
      'GET /api2/json/nodes/pve1/storage/local/content?content=vztmpl': {
        data: [{ volid: 'local:vztmpl/ubuntu-26.04-standard_26.04-1_amd64.tar.zst' }],
      },
      'GET /api2/json/nodes/pve1/aplinfo': {
        data: [
          { template: 'ubuntu-26.04-standard_26.04-1_amd64.tar.zst' },
          { template: 'ubuntu-24.04-standard_24.04-2_amd64.tar.zst' },
        ],
      },
      'GET /api2/json/nodes/pve1/qemu/100/config': {
        data: {
          name: 'existing-vm-100',
          scsi0: 'local-lvm:vm-100-disk-0,size=10G',
        },
      },
      'GET /api2/json/nodes/pve1/qemu/9000/config': {
        data: {
          name: 'ubuntu-2604-cloudinit',
          template: 1,
          scsi0: 'local-lvm:base-9000-disk-0,size=10G',
        },
      },
      'POST /api2/json/nodes/pve1/lxc': {
        data: 'UPID:pve1:00001111:00000001:676A0001:vzcreate:205:ops@pve!prov:',
      },
      'POST /api2/json/nodes/pve1/aplinfo': {
        data: 'UPID:pve1:00001110:00000001:676A0000:download:0:ops@pve!prov:',
      },
      'POST /api2/json/nodes/pve1/lxc/205/status/start': {
        data: 'UPID:pve1:00001112:00000002:676A0002:vzstart:205:ops@pve!prov:',
      },
      'POST /api2/json/nodes/pve1/qemu/9000/clone': {
        data: 'UPID:pve1:00002221:00000001:676A0010:qmclone:9000:ops@pve!prov:',
      },
      'PUT /api2/json/nodes/pve1/qemu/205/config': { data: null },
      'PUT /api2/json/nodes/pve1/qemu/205/resize': { data: null },
      'POST /api2/json/nodes/pve1/qemu/205/status/start': {
        data: 'UPID:pve1:00002222:00000002:676A0011:qmstart:205:ops@pve!prov:',
      },
      'GET /api2/json/nodes/pve1/lxc/205/status/current': {
        data: { vmid: 205, status: 'stopped' },
      },
      'GET /api2/json/nodes/pve1/lxc/205/config': {
        data: {
          hostname: 'app-prod',
          unprivileged: 1,
          net0: 'name=eth0,bridge=vmbr0,ip=10.10.0.50/24,gw=10.10.0.1,firewall=1',
        },
      },
      'GET /api2/json/nodes/pve1/qemu/205/status/current': {
        data: { vmid: 205, status: 'running' },
      },
      'GET /api2/json/nodes/pve1/qemu/205/config': {
        data: { name: 'vm-prod', ciuser: 'ubuntu', scsi0: 'local-lvm:vm-205-disk-0,size=10G' },
      },
      'GET /api2/json/cluster/backup': {
        data: [{ id: 'backup-nightly-pbs', enabled: 1, all: 1, storage: 'pbs-01', exclude: '' }],
      },
    };

    if (parsed.pathname.includes('/tasks/') && parsed.pathname.endsWith('/status')) {
      return {
        status: 200,
        ok: true,
        text: async () => JSON.stringify({ data: { status: 'stopped', exitstatus: 'OK' } }),
      };
    }
    if (parsed.pathname.includes('/tasks/') && parsed.pathname.endsWith('/log')) {
      return {
        status: 200,
        ok: true,
        text: async () => JSON.stringify({ data: [{ t: 'TASK OK' }] }),
      };
    }

    const found = defaults[key] ?? defaults[pathOnlyKey];
    if (found !== undefined) {
      return { status: 200, ok: true, text: async () => JSON.stringify(found) };
    }
    return {
      status: 404,
      ok: false,
      text: async () => JSON.stringify({ message: `Not mocked: ${key}` }),
    };
  };
  return { fetchFn, calls };
}

function createMockClient(
  overrides: Parameters<typeof createMockProxmoxFetch>[0] = {}
): ProxmoxRestClient {
  return new ProxmoxRestClient(PVE_TARGET, 'tok', {
    fetchFn: createMockProxmoxFetch(overrides).fetchFn,
  });
}

function baseLxcParams(extra: Record<string, unknown> = {}): Record<string, unknown> {
  return {
    kind: 'lxc',
    node: 'pve1',
    hostname: 'app-prod',
    storage: 'local-lvm',
    cores: 2,
    memory_mb: 2048,
    disk_gb: 20,
    ostemplate: 'local:vztmpl/ubuntu-26.04-standard_26.04-1_amd64.tar.zst',
    network: {
      bridge: 'vmbr0',
      ip: '10.10.0.50/24',
      gw: '10.10.0.1',
      vlan_tag: 20,
      firewall: true,
    },
    ssh_public_keys: VALID_ED25519_KEY,
    client_slug: 'acme',
    env: 'prod',
    tags: ['ops-11x'],
    ...extra,
  };
}

function baseQemuParams(extra: Record<string, unknown> = {}): Record<string, unknown> {
  return {
    kind: 'qemu',
    node: 'pve1',
    hostname: 'vm-prod',
    storage: 'local-lvm',
    cores: 4,
    memory_mb: 4096,
    disk_gb: 40,
    template_vmid: 9000,
    ciuser: 'ubuntu',
    network: { bridge: 'vmbr0', ip: '10.10.0.60/24', gw: '10.10.0.1' },
    ssh_public_keys: [VALID_ED25519_KEY, RSA_2048_KEY],
    client_slug: 'acme',
    env: 'staging',
    ...extra,
  };
}

describe('REQ-083..REQ-088: Curated Safe Mode v2 Guest Provisioning (v2.2.0)', () => {
  it('REQ-083 & REQ-124: registers proxmox_provision_guest in full profile only (30 tools: 24 RO + 6 mutations) with strict Zod and dry_run default', async () => {
    expect(MAX_MCP_TOOLS).toBe(30);
    expect(ALL_TOOL_DESCRIPTORS).toHaveLength(30);
    expect(MUTATION_TOOL_NAMES.size).toBe(6);
    expect(MUTATION_TOOL_NAMES.has('proxmox_provision_guest')).toBe(true);

    const desc = ALL_TOOL_DESCRIPTORS.find((t) => t.name === 'proxmox_provision_guest')!;
    expect(desc.requiredScope).toBe('proxmox:mutate');
    expect(desc.profiles).toEqual(['full']);
    expect(desc.isMutation).toBe(true);
    expect(
      selectAuthorizedTools({ serverProfile: 'sre-ro' }).some(
        (t) => t.name === 'proxmox_provision_guest'
      )
    ).toBe(false);
    expect(
      selectAuthorizedTools({ serverProfile: 'full', principal: VIEWER_PRINCIPAL }).some(
        (t) => t.name === 'proxmox_provision_guest'
      )
    ).toBe(false);

    // Dry-run default (omitting dry_run) is permitted even when allowWrites=false, while dry_run=false is blocked fail-closed
    const { fetchFn } = createMockProxmoxFetch();
    const cfg = loadRuntimeConfigFromEnv({
      PROXMOX_ALLOW_WRITES: 'false',
      PROXMOX_TOOLSET_PROFILE: 'full',
      PROXMOX_STDIO_SCOPES: 'proxmox:read,proxmox:audit,proxmox:mutate',
    });
    const handlers = createFullRuntimeHandlers(cfg, {
      env: { PVE_PROV_SECRET: 'tok-prov' },
      clientOptions: { fetchFn },
      pollOptions: { maxPolls: 3, pollIntervalMs: 0, sleepFn: async () => undefined },
    });
    const server = createProxmoxMcpServer({
      inventory: { targets: [PVE_TARGET, PBS_TARGET, PDM_TARGET] },
      toolsetProfile: 'full',
      allowWrites: false,
      principal: ADMIN_PRINCIPAL,
      handlers,
    });
    const [ct, st] = InMemoryTransport.createLinkedPair();
    const client = new Client({ name: 'prov-contract', version: '2.2.0' });
    await server.connect(st);
    await client.connect(ct);
    try {
      const preview = await client.callTool({
        name: 'proxmox_provision_guest',
        arguments: { target_id: 'pve-01', params: baseLxcParams() },
      });
      expect(preview.isError).toBeFalsy();
      const previewData = (preview.structuredContent as Record<string, unknown>).data as Record<
        string,
        unknown
      >;
      expect(previewData.dry_run).toBe(true);
      expect(typeof previewData.plan_id).toBe('string');

      const blockedLive = await client.callTool({
        name: 'proxmox_provision_guest',
        arguments: {
          target_id: 'pve-01',
          dry_run: false,
          params: baseLxcParams({ plan_id: previewData.plan_id }),
        },
      });
      expect(blockedLive.isError).toBe(true);
      expect((blockedLive.structuredContent as Record<string, unknown>).status).toBe(
        'WRITES_DISABLED'
      );

      // PBS and PDM targets MUST fail closed with PERMISSION_DENIED
      for (const badId of ['pbs-01', 'pdm-01']) {
        const res = await client.callTool({
          name: 'proxmox_provision_guest',
          arguments: { target_id: badId, params: baseLxcParams() },
        });
        expect(res.isError).toBe(true);
        const env = res.structuredContent as Record<string, unknown>;
        expect((env.data as Record<string, unknown>).code).toBe('PERMISSION_DENIED');
      }
    } finally {
      await client.close();
      await server.close();
    }
  });

  it('REQ-085 & REQ-088: validates OpenSSH keys, rejects private keys, RSA < 2048, metacharacters, cleartext passwords & unapproved privileged LXC', () => {
    expect(validateOpenSshPublicKeys(VALID_ED25519_KEY)).toEqual([VALID_ED25519_KEY]);
    expect(validateOpenSshPublicKeys([VALID_ECDSA_KEY, RSA_2048_KEY])).toHaveLength(2);
    expect(() => validateOpenSshPublicKeys(RSA_1024_KEY)).toThrow(/minimum allowed is 2048/i);
    expect(() =>
      validateOpenSshPublicKeys(
        '-----BEGIN OPENSSH PRIVATE KEY-----\nabc\n-----END OPENSSH PRIVATE KEY-----'
      )
    ).toThrow(/Private key material/i);
    expect(() => validateOpenSshPublicKeys(`${VALID_ED25519_KEY}; rm -rf /`)).toThrow(
      /metacharacters/i
    );
    expect(() => validateOpenSshPublicKeys(`${VALID_ED25519_KEY}\r`)).toThrow(/control/i);
    expect(() =>
      validateOpenSshPublicKeys('ssh-dss AAAAB3NzaC1kc3MAAACBAFakeKeyBlob12345678901234567890')
    ).toThrow(/Unsupported/i);
    expect(() => validateOpenSshPublicKeys('ssh-rsa AAAA')).toThrow(/Unsupported|Malformed/i);
    expect(() =>
      validateOpenSshPublicKeys('ssh-rsa ' + Buffer.from([0, 0]).toString('base64').padEnd(40, 'A'))
    ).toThrow(/Malformed/i);
    expect(() =>
      validateOpenSshPublicKeys(
        `ssh-rsa ${Buffer.concat([buildWireChunk(Buffer.from('ssh-ed25519')), buildWireChunk(Buffer.alloc(32, 1))]).toString('base64')}`
      )
    ).toThrow(/wire type mismatch/i);
    expect(() => validateOpenSshPublicKeys('   ')).toThrow(/at least one valid/i);
    expect(() => validateOpenSshPublicKeys(123)).toThrow(/must be a non-empty string/i);

    // Cleartext password / cipassword forbidden (REQ-088 SEC-06)
    expect(() => assertNoCleartextPasswordParams({ password: 'fake-password-123456' })).toThrow(
      /Cleartext 'password'/i
    );
    expect(() =>
      assertNoCleartextPasswordParams({ nested: { cipassword: 'fake-password-123456' } })
    ).toThrow(/Cleartext 'cipassword'/i);

    // Unprivileged default & privileged LXC guardrail
    const lxcDefault = validateProvisionSpec(baseLxcParams());
    expect(lxcDefault.unprivileged).toBe(true);
    expect(() => validateProvisionSpec(baseLxcParams({ unprivileged: false }))).toThrow(
      /approve_privileged_lxc=true/i
    );
    const lxcApproved = validateProvisionSpec(
      baseLxcParams({ unprivileged: false, approve_privileged_lxc: true })
    );
    expect(lxcApproved.unprivileged).toBe(false);

    // Network validation, IPv4/IPv6 CIDR, VLAN, tags, ostemplate
    const netV6 = validateProvisionNetwork({
      bridge: 'vmbr0',
      ip: 'dhcp',
      ip6: '2001:db8::10/64',
      gw6: '2001:db8::1',
      vlan_tag: 100,
      firewall: false,
      name: 'eth1',
    });
    expect(buildLxcNet0(netV6)).toBe(
      'name=eth1,bridge=vmbr0,ip=dhcp,ip6=2001:db8::10/64,gw6=2001:db8::1,tag=100'
    );
    expect(buildQemuIpConfig0(netV6)).toBe('ip=dhcp,ip6=2001:db8::10/64,gw6=2001:db8::1');
    expect(() => validateProvisionNetwork({ bridge: 'vmbr0', ip: '10.0.0.1' })).toThrow(/CIDR/i);
    expect(() => validateProvisionNetwork({ bridge: 'vmbr0', ip: '999.0.0.1/24' })).toThrow(
      /Invalid IPv4/i
    );
    expect(() =>
      validateProvisionNetwork({ bridge: 'vmbr0', ip: '10.0.0.1/24', gw: 'not-an-ip' })
    ).toThrow(/gateway/i);
    expect(() => validateProvisionNetwork({ bridge: 'vmbr0', vlan_tag: 5000 })).toThrow(
      /vlan_tag/i
    );
    expect(() => parseOstemplateVolid('bad-template')).toThrow(/Invalid LXC ostemplate/i);
    expect(() => normalizeProvisionTags(['bad tag with spaces'])).toThrow(/Invalid Proxmox tag/i);
    expect(() => validateProvisionSpec({ kind: 'bad' })).toThrow(/must be 'lxc' or 'qemu'/i);
    expect(() => validateProvisionSpec({ ...baseLxcParams(), ostemplate: undefined })).toThrow(
      /requires 'ostemplate'/i
    );
    expect(() => validateProvisionSpec({ ...baseQemuParams(), template_vmid: undefined })).toThrow(
      /requires 'template_vmid'/i
    );
    expect(() =>
      validateProvisionSpec({
        ...baseQemuParams(),
        template_vmid: undefined,
        configure_existing_vm: true,
      })
    ).toThrow(/requires an explicit 'vmid'/i);

    // REQ-085 Docker LXC payload NEVER contains 'features' and forces start=0
    const dockerSpec = validateProvisionSpec(
      baseLxcParams({ require_docker_features: true, start: true })
    );
    const dockerPayload = buildLxcCreatePayload(dockerSpec, 205);
    expect(Object.prototype.hasOwnProperty.call(dockerPayload, 'features')).toBe(false);
    expect(dockerPayload.start).toBe(0);
    expect(dockerPayload.unprivileged).toBe(1);
    expect(dockerPayload.tags).toBe('client:acme;env:prod;ops-11x');
    const nextStep = buildManualDockerNextStep('pve1', 205);
    expect(nextStep.required).toBe(true);
    expect(nextStep.cli_command).toBe('pct set 205 --features nesting=1,keyctl=1 && pct start 205');

    // REQ-086 QEMU Cloud-Init payload strictly URL-encodes sshkeys
    const qemuSpec = validateProvisionSpec(baseQemuParams());
    const qemuPayload = buildQemuCloudInitConfigPayload(qemuSpec);
    expect(qemuPayload.sshkeys).toBe(encodeURIComponent(`${VALID_ED25519_KEY}\n${RSA_2048_KEY}`));
    expect(qemuPayload.ciuser).toBe('ubuntu');
    expect(buildProvisionPlanBody(qemuSpec, 205).ssh_keys_sha256).toMatch(/^[a-f0-9]{64}$/);
  });

  it('REQ-084: enforces pre-flight RAM/CPU/storage/bridge/VMID/template checks and reports official aplinfo templates on miss', async () => {
    const mkClient = createMockClient;

    // 1. RAM headroom shortage
    await expect(
      runProvisionPreflight(
        mkClient({
          'GET /api2/json/nodes/pve1/status': () => ({
            body: {
              data: {
                memory: { total: 4 * 1024 ** 3, used: 3.5 * 1024 ** 3, free: 512 * 1024 ** 2 },
                cpuinfo: { cpus: 8 },
              },
            },
          }),
        }),
        validateProvisionSpec(baseLxcParams({ memory_mb: 2048 }))
      )
    ).rejects.toThrow(/lacks RAM headroom/i);

    // 2. CPU core shortage
    await expect(
      runProvisionPreflight(
        mkClient({
          'GET /api2/json/nodes/pve1/status': () => ({
            body: {
              data: {
                memory: { total: 32 * 1024 ** 3, free: 24 * 1024 ** 3 },
                cpuinfo: { cpus: 2 },
              },
            },
          }),
        }),
        validateProvisionSpec(baseLxcParams({ cores: 4 }))
      )
    ).rejects.toThrow(/CPU core/i);

    // 3. Inactive or small storage
    await expect(
      runProvisionPreflight(
        mkClient({
          'GET /api2/json/nodes/pve1/storage': () => ({
            body: {
              data: [{ storage: 'local-lvm', active: 0, enabled: 1, avail: 100 * 1024 ** 3 }],
            },
          }),
        }),
        validateProvisionSpec(baseLxcParams())
      )
    ).rejects.toThrow(/missing or inactive/i);

    await expect(
      runProvisionPreflight(
        mkClient({
          'GET /api2/json/nodes/pve1/storage': () => ({
            body: { data: [{ storage: 'local-lvm', active: 1, enabled: 1, avail: 5 * 1024 ** 3 }] },
          }),
        }),
        validateProvisionSpec(baseLxcParams({ disk_gb: 20 }))
      )
    ).rejects.toThrow(/GB available/i);

    // 4. Missing bridge + VLAN-unaware warning
    await expect(
      runProvisionPreflight(
        mkClient({ 'GET /api2/json/nodes/pve1/network': () => ({ body: { data: [] } }) }),
        validateProvisionSpec(baseLxcParams())
      )
    ).rejects.toThrow(/Network bridge 'vmbr0' was not found/i);

    const vlanWarn = await runProvisionPreflight(
      mkClient({}),
      validateProvisionSpec(
        baseLxcParams({ network: { bridge: 'vmbr1', ip: 'dhcp', vlan_tag: 30 } })
      )
    );
    expect(vlanWarn.warnings.some((w) => w.includes('bridge_vlan_aware=0'))).toBe(true);

    // 5. Explicit VMID collision + bad nextid
    await expect(
      runProvisionPreflight(mkClient({}), validateProvisionSpec(baseLxcParams({ vmid: 100 })))
    ).rejects.toThrow(/VMID 100 already exists/i);
    await expect(
      runProvisionPreflight(
        mkClient({ 'GET /api2/json/cluster/nextid': () => ({ body: { data: '50' } }) }),
        validateProvisionSpec(baseLxcParams())
      )
    ).rejects.toThrow(/invalid VMID/i);

    // 6. Missing LXC ostemplate -> fails closed and lists official aplinfo templates; opt-in download succeeds
    const missingTplClient = mkClient({
      'GET /api2/json/nodes/pve1/storage/local/content?content=vztmpl': () => ({
        body: { data: [] },
      }),
    });
    await expect(
      runProvisionPreflight(missingTplClient, validateProvisionSpec(baseLxcParams()))
    ).rejects.toThrow(/ubuntu-26\.04-standard_26\.04-1_amd64\.tar\.zst/);
    const withDownload = await runProvisionPreflight(
      missingTplClient,
      validateProvisionSpec(baseLxcParams({ download_template_if_missing: true }))
    );
    expect(withDownload.templatePresent).toBe(false);
    expect(withDownload.templateToDownload).toBe('ubuntu-26.04-standard_26.04-1_amd64.tar.zst');

    // 7. Missing QEMU source template
    await expect(
      runProvisionPreflight(
        mkClient({ 'GET /api2/json/nodes/pve1/qemu/9000/config': () => ({ body: { data: {} } }) }),
        validateProvisionSpec(baseQemuParams())
      )
    ).rejects.toThrow(/QEMU Cloud-Init template VMID 9000 not found/i);
  });

  it('REQ-083, REQ-085, REQ-087: executes LXC Docker paused flow (no features, start=0, manual_next_step) and non-Docker start flow with Safe Mode v2 PlanStore', async () => {
    let emittedCode = '';
    const { fetchFn, calls } = createMockProxmoxFetch({
      'GET /api2/json/nodes/pve1/storage/local/content?content=vztmpl': () => ({
        body: { data: [] },
      }),
    });
    const pool = new TargetClientPool({
      env: { PVE_PROV_SECRET: 'tok' },
      clientOptions: { fetchFn },
    });
    const planStore = new PlanStore();
    const nonceStore = new SingleUseNonceStore();
    const handler = createProvisionGuestHandler({
      clientPool: pool,
      planSigningSecret: SIGNING_SECRET,
      approvalMode: 'code-only',
      planStore,
      nonceStore,
      approvalCodeNotifier: (info) => {
        emittedCode = info.approvalCode;
      },
      pollOptions: { maxPolls: 3, pollIntervalMs: 0, sleepFn: async () => undefined },
      nowMs: () => 1_766_000_000_000,
    });
    const ctx = {
      inventory: { targets: [PVE_TARGET] },
      toolsetProfile: 'full' as const,
      allowWrites: true,
      principal: ADMIN_PRINCIPAL,
    };

    // 1. Docker LXC dry_run preview + opt-in template download
    const dockerParams = baseLxcParams({
      require_docker_features: true,
      download_template_if_missing: true,
      start: true,
    });
    const dryRes = await handler({ target_id: 'pve-01', params: dockerParams }, ctx);
    expect(dryRes.ok).toBe(true);
    expect(emittedCode).toMatch(
      /^[A-Z2-7]{4}-[A-Z2-7]{4}-[A-Z2-7]{4}-[A-Z2-7]{4}-[A-Z2-7]{4}-[A-Z2-7]{4}-[A-Z2-7]{2}$/
    );
    const planId = String(dryRes.data.plan_id);

    // Tampered params on apply MUST be rejected
    await expect(
      handler(
        {
          target_id: 'pve-01',
          dry_run: false,
          params: { ...dockerParams, memory_mb: 8192, plan_id: planId, approval_code: emittedCode },
        },
        ctx
      )
    ).rejects.toThrow(/tampering blocked/i);

    // Wrong approval code MUST fail closed
    await expect(
      handler(
        {
          target_id: 'pve-01',
          dry_run: false,
          params: { ...dockerParams, plan_id: planId, approval_code: 'AAAA-BBBB' },
        },
        ctx
      )
    ).rejects.toThrow(/Approval code mismatch/i);

    // Re-preview (previous failed consume did not delete? Actually peek kept it before consume; consume checks code before deleting)
    const liveDocker = await handler(
      {
        target_id: 'pve-01',
        dry_run: false,
        params: { ...dockerParams, plan_id: planId, approval_code: emittedCode },
      },
      ctx
    );
    expect(liveDocker.ok).toBe(true);
    expect(liveDocker.data.applied).toBe(true);
    expect((liveDocker.data.manual_next_step as Record<string, unknown>).vmid).toBe(205);
    expect((liveDocker.data.pbs_backup_coverage as Record<string, unknown>).covered).toBe(true);

    // Verify POST /lxc payload NEVER sent 'features', forced start=0, downloaded template, and NEVER called /status/start
    const lxcPost = calls.find(
      (c) => c.method === 'POST' && c.path === '/api2/json/nodes/pve1/lxc'
    );
    expect(lxcPost).toBeDefined();
    expect(Object.prototype.hasOwnProperty.call(lxcPost!.body!, 'features')).toBe(false);
    expect(lxcPost!.body!.start).toBe(0);
    expect(
      calls.some((c) => c.method === 'POST' && c.path === '/api2/json/nodes/pve1/aplinfo')
    ).toBe(true);
    expect(calls.some((c) => c.path.endsWith('/status/start'))).toBe(false);

    // Replay of consumed plan_id MUST fail closed
    await expect(
      handler(
        {
          target_id: 'pve-01',
          dry_run: false,
          params: { ...dockerParams, plan_id: planId, approval_code: emittedCode },
        },
        ctx
      )
    ).rejects.toThrow(/not found, expired, or not authorized/i);

    // 2. Non-Docker LXC with require_docker_features=false and start=true starts container via /status/start
    const { fetchFn: f2, calls: calls2 } = createMockProxmoxFetch({
      'GET /api2/json/cluster/backup': () => ({ body: { data: [] } }),
    });
    const pool2 = new TargetClientPool({
      env: { PVE_PROV_SECRET: 'tok' },
      clientOptions: { fetchFn: f2 },
    });
    const elicHandler = createProvisionGuestHandler({
      clientPool: pool2,
      planSigningSecret: SIGNING_SECRET,
      approvalMode: 'elicitation-required',
      pollOptions: { maxPolls: 3, pollIntervalMs: 0, sleepFn: async () => undefined },
    });
    const nonDockerParams = baseLxcParams({ require_docker_features: false, start: true });
    const preview2 = await elicHandler({ target_id: 'pve-01', params: nonDockerParams }, ctx);
    const planId2 = String(preview2.data.plan_id);

    // Missing elicitApproval -> APPROVAL_UNAVAILABLE
    await expect(
      elicHandler(
        { target_id: 'pve-01', dry_run: false, params: { ...nonDockerParams, plan_id: planId2 } },
        ctx
      )
    ).rejects.toThrow(/lacks elicitation capability/i);

    // Declined elicitApproval -> PERMISSION_DENIED
    await expect(
      elicHandler(
        { target_id: 'pve-01', dry_run: false, params: { ...nonDockerParams, plan_id: planId2 } },
        { ...ctx, elicitApproval: async () => false }
      )
    ).rejects.toThrow(/Operator declined/i);

    // Accepted elicitApproval -> starts CT and reports uncovered PBS warning
    const live2 = await elicHandler(
      { target_id: 'pve-01', dry_run: false, params: { ...nonDockerParams, plan_id: planId2 } },
      { ...ctx, elicitApproval: async () => true }
    );
    expect(live2.ok).toBe(true);
    expect(live2.data.manual_next_step).toBeUndefined();
    expect((live2.data.pbs_backup_coverage as Record<string, unknown>).covered).toBe(false);
    expect(
      live2.warnings.some((w) => w.includes('not covered by any enabled cluster/PBS backup job'))
    ).toBe(true);
    expect(
      calls2.some(
        (c) => c.method === 'POST' && c.path === '/api2/json/nodes/pve1/lxc/205/status/start'
      )
    ).toBe(true);
  });

  it('REQ-086 & REQ-087: executes QEMU Cloud-Init clone, URL-encoded sshkeys, grow-only resize, start, and non-destructive UPID_TIMEOUT', async () => {
    const { fetchFn, calls } = createMockProxmoxFetch();
    const pool = new TargetClientPool({
      env: { PVE_PROV_SECRET: 'tok' },
      clientOptions: { fetchFn },
    });
    const handler = createProvisionGuestHandler({
      clientPool: pool,
      planSigningSecret: SIGNING_SECRET,
      approvalMode: 'auto',
      pollOptions: { maxPolls: 3, pollIntervalMs: 0, sleepFn: async () => undefined },
    });
    const ctx = {
      inventory: { targets: [PVE_TARGET] },
      toolsetProfile: 'full' as const,
      allowWrites: true,
      principal: ADMIN_PRINCIPAL,
    };

    const qemuParams = baseQemuParams({ disk_gb: 40 });
    const preview = await handler({ target_id: 'pve-01', params: qemuParams }, ctx);
    expect(preview.ok).toBe(true);
    const live = await handler(
      {
        target_id: 'pve-01',
        dry_run: false,
        params: { ...qemuParams, plan_id: preview.data.plan_id },
      },
      ctx
    );
    expect(live.ok).toBe(true);
    expect(live.data.applied).toBe(true);

    const cloneCall = calls.find(
      (c) => c.method === 'POST' && c.path === '/api2/json/nodes/pve1/qemu/9000/clone'
    );
    const cfgCall = calls.find(
      (c) => c.method === 'PUT' && c.path === '/api2/json/nodes/pve1/qemu/205/config'
    );
    const resizeCall = calls.find(
      (c) => c.method === 'PUT' && c.path === '/api2/json/nodes/pve1/qemu/205/resize'
    );
    const startCall = calls.find(
      (c) => c.method === 'POST' && c.path === '/api2/json/nodes/pve1/qemu/205/status/start'
    );
    expect(cloneCall?.body).toEqual({ newid: 205, name: 'vm-prod', full: 1, storage: 'local-lvm' });
    expect(cfgCall?.body?.sshkeys).toBe(
      encodeURIComponent(`${VALID_ED25519_KEY}\n${RSA_2048_KEY}`)
    );
    expect(resizeCall?.body).toEqual({ disk: 'scsi0', size: '40G' });
    expect(startCall).toBeDefined();

    // Shrink attempt (disk_gb: 5 < current 10G) MUST fail closed immediately in preflight (REQ-118)
    const shrinkParams = baseQemuParams({ disk_gb: 5 });
    await expect(handler({ target_id: 'pve-01', params: shrinkParams }, ctx)).rejects.toThrow(
      /strictly grow-only/i
    );

    // Configure existing VM path + missing principal + missing plan_id
    const existingParams = baseQemuParams({
      template_vmid: undefined,
      configure_existing_vm: true,
      vmid: 100,
      disk_gb: 10,
      start: false,
    });
    const { fetchFn: existFetch } = createMockProxmoxFetch({
      'GET /api2/json/nodes/pve1/qemu/100/config': () => ({
        body: { data: { scsi0: 'local-lvm:vm-100-disk-0,size=10G' } },
      }),
      'PUT /api2/json/nodes/pve1/qemu/100/config': () => ({ body: { data: null } }),
      'GET /api2/json/nodes/pve1/qemu/100/status/current': () => ({
        body: { data: { status: 'stopped' } },
      }),
    });
    const existHandler = createProvisionGuestHandler({
      clientPool: new TargetClientPool({
        env: { PVE_PROV_SECRET: 'tok' },
        clientOptions: { fetchFn: existFetch },
      }),
      planSigningSecret: SIGNING_SECRET,
      approvalMode: 'auto',
    });
    const exPreview = await existHandler({ target_id: 'pve-01', params: existingParams }, ctx);
    const exLive = await existHandler(
      {
        target_id: 'pve-01',
        dry_run: false,
        params: { ...existingParams, plan_id: exPreview.data.plan_id },
      },
      ctx
    );
    expect(exLive.ok).toBe(true);

    await expect(
      existHandler(
        { target_id: 'pve-01', dry_run: false, params: existingParams },
        {
          inventory: ctx.inventory,
          toolsetProfile: ctx.toolsetProfile,
          allowWrites: ctx.allowWrites,
        }
      )
    ).rejects.toThrow(/authenticated principal/i);
    await expect(
      existHandler({ target_id: 'pve-01', dry_run: false, params: existingParams }, ctx)
    ).rejects.toThrow(/requires 'plan_id'/i);

    // REQ-087: UPID_TIMEOUT returns applied='unknown' with upid & node and ZERO DELETE calls
    const { fetchFn: timeoutFetch, calls: timeoutCalls } = createMockProxmoxFetch({
      'GET /api2/json/nodes/pve1/tasks/UPID%3Apve1%3A00001111%3A00000001%3A676A0001%3Avzcreate%3A205%3Aops%40pve!prov%3A/status':
        () => ({ body: { data: { status: 'running' } } }),
    });
    const timeoutPool = new TargetClientPool({
      env: { PVE_PROV_SECRET: 'tok' },
      clientOptions: { fetchFn: timeoutFetch },
    });
    const timeoutHandler = createProvisionGuestHandler({
      clientPool: timeoutPool,
      planSigningSecret: SIGNING_SECRET,
      approvalMode: 'auto',
      pollOptions: { maxPolls: 1, pollIntervalMs: 0, sleepFn: async () => undefined },
    });
    const toPreview = await timeoutHandler({ target_id: 'pve-01', params: baseLxcParams() }, ctx);
    const toRes = await timeoutHandler(
      {
        target_id: 'pve-01',
        dry_run: false,
        params: { ...baseLxcParams(), plan_id: toPreview.data.plan_id },
      },
      ctx
    );
    expect(toRes.ok).toBe(false);
    expect(toRes.data.applied).toBe('unknown');
    expect(toRes.data.rolled_back).toBe(false);
    expect(toRes.data.node).toBe('pve1');
    expect(String(toRes.data.timeout_upid)).toContain('UPID:pve1:');
    expect(timeoutCalls.some((c) => c.method === 'DELETE')).toBe(false);

    // PBS backup coverage helper edge cases: excluded from all=1, explicit vmid match, disabled job, node mismatch
    const pbsClient = new ProxmoxRestClient(PVE_TARGET, 'tok', {
      fetchFn: createMockProxmoxFetch({
        'GET /api2/json/cluster/backup': () => ({
          body: {
            data: [
              { id: 'job-disabled', enabled: 0, all: 1 },
              { id: 'job-other-node', enabled: 1, node: 'pve2', all: 1 },
              { id: 'job-excluded', enabled: 1, all: 1, exclude: '205,206' },
              { id: 'job-explicit', enabled: 1, vmid: '205,209' },
            ],
          },
        }),
      }).fetchFn,
    });
    const cov = await checkPbsBackupCoverage(pbsClient, 'pve1', 205);
    expect(cov).toEqual({ covered: true, matching_jobs: ['job-explicit'] });
    const covMiss = await checkPbsBackupCoverage(pbsClient, 'pve1', 206);
    expect(covMiss.covered).toBe(false);
    expect(covMiss.warning).toContain('206');

    // Direct executeGuestProvision propagates non-timeout transport errors
    const errClient = new ProxmoxRestClient(PVE_TARGET, 'tok', {
      fetchFn: createMockProxmoxFetch({
        'POST /api2/json/nodes/pve1/lxc': () => ({ status: 500, body: { message: 'boom' } }),
      }).fetchFn,
    });
    const pref = await runProvisionPreflight(errClient, validateProvisionSpec(baseLxcParams()));
    await expect(
      executeGuestProvision(errClient, validateProvisionSpec(baseLxcParams()), pref)
    ).rejects.toThrow(ProxmoxSecurityError);
  });

  it('REQ-083..REQ-088: covers validator, preflight, disk unit (T/M/missing), backup label & handler edge branches', async () => {
    // 1. RSA wire chunk bounds & zero modulus edge cases
    const badChunkLen = Buffer.alloc(36);
    badChunkLen.writeUInt32BE(9999, 0);
    expect(() => validateOpenSshPublicKeys(`ssh-rsa ${badChunkLen.toString('base64')}`)).toThrow(
      /invalid chunk bounds/i
    );
    const zeroModWire = Buffer.concat([
      buildWireChunk(Buffer.from('ssh-rsa')),
      buildWireChunk(Buffer.from([1, 0, 1])),
      buildWireChunk(Buffer.alloc(32, 0)),
    ]);
    expect(() => validateOpenSshPublicKeys(`ssh-rsa ${zeroModWire.toString('base64')}`)).toThrow(
      /modulus is 0 bits/i
    );
    const truncatedWire = Buffer.from([0, 0]);
    expect(() => validateOpenSshPublicKeys(`ssh-rsa ${'A'.repeat(32)}`)).toThrow(
      /invalid chunk bounds|truncated/i
    );
    expect(truncatedWire.length).toBe(2);

    // 2. Hostname, pattern string, defaults & empty tags branches
    expect(() => validateProvisionSpec(baseLxcParams({ hostname: '' }))).toThrow(/hostname/i);
    expect(() =>
      validateProvisionSpec(baseLxcParams({ hostname: `${'a'.repeat(250)}.com` }))
    ).toThrow(/hostname/i);
    expect(() => validateProvisionSpec(baseLxcParams({ hostname: '-bad-host' }))).toThrow(
      /hostname/i
    );
    expect(() => validateProvisionSpec(baseLxcParams({ node: 'bad node!' }))).toThrow(/node/i);
    expect(() => validateProvisionSpec(baseQemuParams({ resize_disk: 'nvme0' }))).toThrow(
      /resize_disk/i
    );
    expect(() => validateProvisionSpec(baseQemuParams({ ciuser: 'UPPER_BAD' }))).toThrow(/ciuser/i);

    const minimalLxc = validateProvisionSpec({
      kind: 'lxc',
      node: 'pve1',
      hostname: 'min-ct',
      storage: 'local-lvm',
      ostemplate: 'local:vztmpl/ubuntu-26.04-standard_26.04-1_amd64.tar.zst',
      network: { bridge: 'vmbr0' },
      ssh_public_keys: VALID_ED25519_KEY,
    });
    expect(minimalLxc.cores).toBe(2);
    expect(minimalLxc.memoryMb).toBe(2048);
    expect(minimalLxc.diskGb).toBe(20);
    expect(buildLxcCreatePayload(minimalLxc, 210).tags).toBeUndefined();

    expect(() =>
      validateProvisionSpec({
        kind: 'qemu',
        node: 'pve1',
        hostname: 'bad-ip4-auto',
        storage: 'local-lvm',
        template_vmid: 9000,
        network: { bridge: 'vmbr0', ip: 'auto' },
        ssh_public_keys: VALID_ED25519_KEY,
      })
    ).toThrow(/dhcp.*CIDR/i);

    const minimalQemu = validateProvisionSpec({
      kind: 'qemu',
      node: 'pve1',
      hostname: 'min-vm',
      storage: 'local-lvm',
      template_vmid: 9000,
      resize_disk: 'virtio0',
      ciuser: 'opsadmin',
      network: { bridge: 'vmbr0', ip: 'dhcp', ip6: 'auto' },
      ssh_public_keys: VALID_ED25519_KEY,
    });
    expect(minimalQemu.resizeDisk).toBe('virtio0');
    expect(minimalQemu.ciuser).toBe('opsadmin');
    expect(buildQemuCloudInitConfigPayload(minimalQemu).tags).toBeUndefined();

    // 3. Preflight edge cases: total=0 RAM, non-numeric storage avail, configure_existing_vm missing VM, empty/non-ubuntu aplinfo
    const mkClient = createMockClient;

    const nullAvailPref = await runProvisionPreflight(
      mkClient({
        'GET /api2/json/nodes/pve1/status': () => ({ body: { data: { memory: {}, cpuinfo: {} } } }),
        'GET /api2/json/nodes/pve1/storage': () => ({
          body: { data: [{ storage: 'local-lvm', active: 1, enabled: 1 }] },
        }),
      }),
      minimalLxc
    );
    expect(nullAvailPref.storageAvailGb).toBeNull();
    expect(nullAvailPref.nodeRamFreeMb).toBe(0);

    await expect(
      runProvisionPreflight(
        mkClient({}),
        validateProvisionSpec(
          baseQemuParams({ template_vmid: undefined, configure_existing_vm: true, vmid: 777 })
        )
      )
    ).rejects.toThrow(/VM 777 does not exist/i);

    await expect(
      runProvisionPreflight(
        mkClient({
          'GET /api2/json/nodes/pve1/storage/local/content?content=vztmpl': () => ({
            body: { data: 'not-an-array' },
          }),
          'GET /api2/json/nodes/pve1/aplinfo': () => ({ body: { data: [] } }),
        }),
        validateProvisionSpec(baseLxcParams({ download_template_if_missing: true }))
      )
    ).rejects.toThrow(/not found on storage 'local'\.$/);

    const nonUbuntuApl = await runProvisionPreflight(
      mkClient({
        'GET /api2/json/nodes/pve1/storage/local/content?content=vztmpl': () => ({
          body: { data: [] },
        }),
        'GET /api2/json/nodes/pve1/aplinfo': () => ({
          body: {
            data: [{ template: 'debian-12-standard_12.7-1_amd64.tar.zst' }, { template: 42 }],
          },
        }),
      }),
      validateProvisionSpec(baseLxcParams({ download_template_if_missing: true }))
    );
    expect(nonUbuntuApl.templateToDownload).toBe('debian-12-standard_12.7-1_amd64.tar.zst');

    // 4. QEMU resize with T unit, M unit, and non-string/unparseable disk entry + non-UPID fallback node
    for (const [diskSpec, reqGb, expectShrinkErr] of [
      ['local-lvm:vm-205-disk-0,size=1T', 20, true],
      ['local-lvm:vm-205-disk-0,size=2048M', 10, false],
      ['local-lvm:vm-205-disk-0', 10, false],
      [null, 10, false],
    ] as const) {
      const qClient = mkClient({
        'GET /api2/json/nodes/pve1/qemu/205/config': () => ({
          body: { data: { scsi0: diskSpec } },
        }),
        'POST /api2/json/nodes/pve1/qemu/9000/clone': () => ({
          body: { data: 'NONSTANDARD_TASK_ID' },
        }),
        'GET /api2/json/nodes/pve1/tasks/NONSTANDARD_TASK_ID/status': () => ({
          body: { data: { status: 'stopped', exitstatus: 'OK' } },
        }),
        'GET /api2/json/nodes/pve1/tasks/NONSTANDARD_TASK_ID/log': () => ({ body: { data: [] } }),
      });
      const qSpec = validateProvisionSpec(baseQemuParams({ disk_gb: reqGb, start: false }));
      const qPref = await runProvisionPreflight(qClient, qSpec);
      if (expectShrinkErr) {
        const partial = await executeGuestProvision(qClient, qSpec, qPref, {
          maxPolls: 2,
          pollIntervalMs: 0,
          sleepFn: async () => undefined,
        });
        expect(partial.applied).toBe(false);
        expect(partial.created).toBe(true);
        expect(partial.rolled_back).toBe(false);
        expect(partial.error).toMatch(/strictly grow-only/i);
      } else {
        const res = await executeGuestProvision(qClient, qSpec, qPref, {
          maxPolls: 2,
          pollIntervalMs: 0,
          sleepFn: async () => undefined,
        });
        expect(res.applied).toBe(true);
      }
    }

    // 5. PBS backup job fallback labels (storage fallback and generic backup-job fallback) + catch on cluster/backup error
    const lblClient = mkClient({
      'GET /api2/json/cluster/backup': () => ({
        body: {
          data: [
            { enabled: 1, all: 1, storage: 'pbs-store-1' },
            { enabled: 1, all: 1 },
          ],
        },
      }),
    });
    expect(await checkPbsBackupCoverage(lblClient, 'pve1', 205)).toEqual({
      covered: true,
      matching_jobs: ['pbs-store-1', 'backup-job'],
    });
    const errBackupClient = mkClient({
      'GET /api2/json/cluster/backup': () => ({ status: 500, body: { message: 'err' } }),
    });
    expect((await checkPbsBackupCoverage(errBackupClient, 'pve1', 205)).covered).toBe(false);
  });

  it('REQ-083..REQ-088: kills boundary, preview payload, plan method, CIDR & headroom mutants across all 3 provisioning modules', async () => {
    // 1. Validator CIDR bounds (/0, /32, /33, /-1, ::/0, ::/128, ::/129), trimmed key lines & PRIVATE  KEY spacing
    expect(validateProvisionNetwork({ bridge: 'vmbr0', ip: '10.0.0.0/0' }).ip).toBe('10.0.0.0/0');
    expect(
      validateProvisionNetwork({ bridge: 'vmbr0', ip: '10.0.0.1/32', gw: ' 10.0.0.254 ' })
    ).toMatchObject({
      ip: '10.0.0.1/32',
      gw: '10.0.0.254',
    });
    expect(() => validateProvisionNetwork({ bridge: 'vmbr0', ip: '10.0.0.1/33' })).toThrow(
      /Invalid IPv4/i
    );
    expect(() => validateProvisionNetwork({ bridge: 'vmbr0', ip: '10.0.0.1/-1' })).toThrow(
      /Invalid IPv4/i
    );
    expect(validateProvisionNetwork({ bridge: 'vmbr0', ip6: '::/0' }).ip6).toBe('::/0');
    expect(validateProvisionNetwork({ bridge: 'vmbr0', ip6: '2001:db8::1/128' }).ip6).toBe(
      '2001:db8::1/128'
    );
    expect(() => validateProvisionNetwork({ bridge: 'vmbr0', ip6: '2001:db8::1/129' })).toThrow(
      /Invalid IPv6/i
    );
    expect(validateOpenSshPublicKeys(`  ${VALID_ED25519_KEY}  \n\n  `)).toEqual([
      VALID_ED25519_KEY,
    ]);
    expect(validateOpenSshPublicKeys([`  ${VALID_ED25519_KEY}  `, '   '])).toEqual([
      VALID_ED25519_KEY,
    ]);
    expect(() => validateOpenSshPublicKeys('PRIVATE   KEY material')).toThrow(/Private key/i);
    expect(() =>
      validateOpenSshPublicKeys('ssh-ed25519 !!!invalid-base64-blob-with-more-than-32-chars!!!')
    ).toThrow(/Unsupported or malformed/i);
    expect(() => validateOpenSshPublicKeys(`ssh-ed25519 ${'A'.repeat(32)}!`)).toThrow(
      /Unsupported or malformed/i
    );

    // 2. GuestProvisioner exact boundary values: ramFree == memoryMb, cores == cpuCores, availGb == diskGb, nextid 100 & 999_999_999, computed total-used RAM
    const exactBoundaryClient = createMockClient({
      'GET /api2/json/nodes/pve1/status': () => ({
        body: {
          data: {
            memory: { total: 4 * 1024 ** 3, used: 2 * 1024 ** 3 },
            cpuinfo: { cpus: 2 },
          },
        },
      }),
      'GET /api2/json/nodes/pve1/storage': () => ({
        body: { data: [{ storage: 'local-lvm', active: 1, enabled: 1, avail: 20 * 1024 ** 3 }] },
      }),
      'GET /api2/json/nodes/pve1/network': () => ({
        body: { data: [{ iface: 'vmbr1', bridge_vlan_aware: 0 }] },
      }),
      'GET /api2/json/cluster/nextid': () => ({ body: { data: '100' } }),
    });
    const exactPref = await runProvisionPreflight(
      exactBoundaryClient,
      validateProvisionSpec(
        baseLxcParams({
          cores: 2,
          memory_mb: 2048,
          disk_gb: 20,
          network: { bridge: 'vmbr1', ip: 'dhcp' },
        })
      )
    );
    expect(exactPref.vmid).toBe(100);
    expect(exactPref.nodeRamFreeMb).toBe(2048);
    expect(exactPref.storageAvailGb).toBe(20);
    expect(exactPref.bridgeFound).toBe(true);
    expect(exactPref.warnings).toEqual([]);

    const maxIdPref = await runProvisionPreflight(
      createMockClient({
        'GET /api2/json/cluster/nextid': () => ({ body: { data: '999999999' } }),
      }),
      validateProvisionSpec(baseLxcParams())
    );
    expect(maxIdPref.vmid).toBe(999_999_999);
    await expect(
      runProvisionPreflight(
        createMockClient({
          'GET /api2/json/cluster/nextid': () => ({ body: { data: '1000000000' } }),
        }),
        validateProvisionSpec(baseLxcParams())
      )
    ).rejects.toThrow(/invalid VMID/i);

    // 3. ProvisionHandler preview contract assertions (LXC Docker, LXC non-Docker, QEMU clone, QEMU existing VM PUT method & default approvalMode)
    const { fetchFn } = createMockProxmoxFetch();
    const pool = new TargetClientPool({
      env: { PVE_PROV_SECRET: 'tok' },
      clientOptions: { fetchFn },
    });
    const planStore = new PlanStore();
    const notified: Array<{ planId: string; targetId: string; action: string }> = [];
    const handler = createProvisionGuestHandler({
      clientPool: pool,
      planSigningSecret: SIGNING_SECRET,
      planStore,
      approvalCodeNotifier: (info) =>
        notified.push({ planId: info.planId, targetId: info.targetId, action: info.action }),
      nowMs: () => 1_766_000_000_000,
    });
    const ctx = {
      inventory: { targets: [PVE_TARGET] },
      toolsetProfile: 'full' as const,
      allowWrites: true,
      principal: ADMIN_PRINCIPAL,
    };

    const lxcDockerPrev = await handler(
      {
        target_id: 'pve-01',
        params: baseLxcParams({
          require_docker_features: true,
          network: { bridge: 'vmbr1', ip: 'dhcp', vlan_tag: 50 },
        }),
      },
      ctx
    );
    expect(lxcDockerPrev.data.approval_mode).toBe('code-only');
    expect(lxcDockerPrev.data.requires_approval).toBe(true);
    expect(lxcDockerPrev.warnings.some((w) => w.includes('bridge_vlan_aware=0'))).toBe(true);
    expect((lxcDockerPrev.data.manual_next_step as Record<string, unknown>).required).toBe(true);
    const lxcExecPreview = lxcDockerPrev.data.execution_preview as Record<string, unknown>;
    expect(lxcExecPreview.endpoint).toBe('/api2/json/nodes/pve1/lxc');
    expect((lxcExecPreview.payload as Record<string, unknown>).start).toBe(0);
    expect(
      planStore.peek(String(lxcDockerPrev.data.plan_id), 1_766_000_000_000, {
        domain: 'provision',
        principalId: ADMIN_PRINCIPAL.principalId,
      })?.method
    ).toBe('POST');
    expect(notified[0]?.action).toBe('provision_lxc');

    const qemuClonePrev = await handler({ target_id: 'pve-01', params: baseQemuParams() }, ctx);
    expect(qemuClonePrev.data.manual_next_step).toBeUndefined();
    const qemuPreview = qemuClonePrev.data.execution_preview as Record<string, unknown>;
    expect(qemuPreview.endpoint).toBe('/api2/json/nodes/pve1/qemu/9000/clone');
    const qemuPayload = qemuPreview.payload as Record<string, unknown>;
    expect((qemuPayload.clone as Record<string, unknown>).template_vmid).toBe(9000);
    expect((qemuPayload.clone as Record<string, unknown>).newid).toBe(205);
    expect(qemuPayload.resize_disk).toBe('scsi0');
    expect(qemuPayload.target_disk_gb).toBe(40);
    expect(qemuPayload.start).toBe(true);
    expect(
      planStore.peek(String(qemuClonePrev.data.plan_id), 1_766_000_000_000, {
        domain: 'provision',
        principalId: ADMIN_PRINCIPAL.principalId,
      })?.method
    ).toBe('POST');

    const qemuExistPrev = await handler(
      {
        target_id: 'pve-01',
        params: baseQemuParams({
          template_vmid: undefined,
          configure_existing_vm: true,
          vmid: 100,
        }),
      },
      ctx
    );
    const existPreview = qemuExistPrev.data.execution_preview as Record<string, unknown>;
    expect(existPreview.endpoint).toBe('/api2/json/nodes/pve1/qemu/100/config');
    expect((existPreview.payload as Record<string, unknown>).clone).toBeNull();
    expect(
      planStore.peek(String(qemuExistPrev.data.plan_id), 1_766_000_000_000, {
        domain: 'provision',
        principalId: ADMIN_PRINCIPAL.principalId,
      })?.method
    ).toBe('PUT');
  });
});
