// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import {
  PBS_DOCS_ORIGIN,
  PVE_DOCS_ORIGIN,
  type DnsLookupAllFn,
} from '../security/externalFetch.js';

export type ProxmoxDocProduct = 'pve' | 'pbs';
export type ProxmoxDocProductFilter = 'all' | ProxmoxDocProduct;
export type ProxmoxDocKind = 'api' | 'guide';
export type ProxmoxDocKindFilter = 'all' | ProxmoxDocKind;
export type ProxmoxDocSource = 'live' | 'cache' | 'local_node' | 'offline_fallback';

export interface ProxmoxApiMethodDoc {
  readonly method: string;
  readonly name: string;
  readonly description: string;
  readonly allowtoken?: boolean;
  readonly permissions?: unknown;
  readonly parameters?: unknown;
  readonly returns?: unknown;
}

export interface ProxmoxDocEntry {
  readonly product: ProxmoxDocProduct;
  readonly kind: ProxmoxDocKind;
  readonly id: string;
  readonly title: string;
  readonly path: string;
  readonly url: string;
  readonly summary: string;
  readonly methods: readonly string[];
  readonly methodDetails?: Readonly<Record<string, ProxmoxApiMethodDoc>>;
}

export interface DocsGroundingDeps {
  readonly fetchFn?: typeof fetch;
  readonly dnsLookupFn?: DnsLookupAllFn;
  readonly localSchemaFetcher?: () => Promise<string>;
  readonly nowMs?: () => number;
}

export interface SearchProxmoxDocsParams {
  readonly query: string;
  readonly product?: ProxmoxDocProductFilter;
  readonly kind?: ProxmoxDocKindFilter;
  readonly method?: string;
  readonly targetId?: string;
  readonly maxResults?: number;
  readonly offline?: boolean;
}

export interface GetProxmoxDocTopicParams {
  readonly docPathOrUrl: string;
  readonly product?: ProxmoxDocProduct;
  readonly method?: string;
  readonly maxCharacters?: number;
  readonly targetId?: string;
  readonly offline?: boolean;
}

export const DOCS_INDEX_TTL_MS = 24 * 60 * 60 * 1000;
export const DOCS_NEGATIVE_TTL_MS = 5 * 60 * 1000;

export function apiDeepLink(product: ProxmoxDocProduct, apiPath: string): string {
  const base =
    product === 'pbs'
      ? `${PBS_DOCS_ORIGIN}/docs/api-viewer/index.html`
      : `${PVE_DOCS_ORIGIN}/pve-docs/api-viewer/index.html`;
  return `${base}#${apiPath}`;
}

export const OFFICIAL_GUIDE_CATALOG: readonly ProxmoxDocEntry[] = Object.freeze([
  {
    product: 'pve',
    kind: 'guide',
    id: 'pve:guide:chapter-pvecm',
    title: 'Cluster Manager (Corosync & Quorum)',
    path: '/pve-docs/chapter-pvecm.html',
    url: `${PVE_DOCS_ORIGIN}/pve-docs/chapter-pvecm.html`,
    summary: 'Proxmox VE Corosync cluster creation, quorum, rings, QDevice, and node removal.',
    methods: [],
  },
  {
    product: 'pve',
    kind: 'guide',
    id: 'pve:guide:chapter-pveceph',
    title: 'Deploy Hyper-Converged Ceph Cluster',
    path: '/pve-docs/chapter-pveceph.html',
    url: `${PVE_DOCS_ORIGIN}/pve-docs/chapter-pveceph.html`,
    summary: 'Proxmox VE Ceph MON, MGR, OSD, pools, PG autoscaler, and CephFS management.',
    methods: [],
  },
  {
    product: 'pve',
    kind: 'guide',
    id: 'pve:guide:chapter-pvesm',
    title: 'Proxmox VE Storage (ZFS, LVM-Thin, Ceph, NFS)',
    path: '/pve-docs/chapter-pvesm.html',
    url: `${PVE_DOCS_ORIGIN}/pve-docs/chapter-pvesm.html`,
    summary: 'Storage backends, ZFS pools, LVM-thin, directory, NFS/iSCSI, and PBS integration.',
    methods: [],
  },
  {
    product: 'pve',
    kind: 'guide',
    id: 'pve:guide:chapter-ha-manager',
    title: 'High Availability (HA Manager & Fencing)',
    path: '/pve-docs/chapter-ha-manager.html',
    url: `${PVE_DOCS_ORIGIN}/pve-docs/chapter-ha-manager.html`,
    summary: 'HA groups, watchdog fencing, failover recovery, and N+1 capacity planning.',
    methods: [],
  },
  {
    product: 'pve',
    kind: 'guide',
    id: 'pve:guide:chapter-pvesdn',
    title: 'Software-Defined Network (SDN, VXLAN, EVPN, VLAN)',
    path: '/pve-docs/chapter-pvesdn.html',
    url: `${PVE_DOCS_ORIGIN}/pve-docs/chapter-pvesdn.html`,
    summary: 'SDN zones, VNets, subnets, BGP/EVPN controllers, and VLAN isolation.',
    methods: [],
  },
  {
    product: 'pve',
    kind: 'guide',
    id: 'pve:guide:chapter-pve-firewall',
    title: 'Proxmox VE Firewall',
    path: '/pve-docs/chapter-pve-firewall.html',
    url: `${PVE_DOCS_ORIGIN}/pve-docs/chapter-pve-firewall.html`,
    summary: 'Datacenter, node, and guest firewall rules, security groups, and nftables.',
    methods: [],
  },
  {
    product: 'pve',
    kind: 'guide',
    id: 'pve:guide:chapter-qm',
    title: 'QEMU/KVM Virtual Machines (VirtIO, EFI, Live Migration)',
    path: '/pve-docs/chapter-qm.html',
    url: `${PVE_DOCS_ORIGIN}/pve-docs/chapter-qm.html`,
    summary: 'QEMU VM hardware, VirtIO SCSI, OVMF/TPM, cloud-init, snapshots, and migration.',
    methods: [],
  },
  {
    product: 'pve',
    kind: 'guide',
    id: 'pve:guide:chapter-pct',
    title: 'Proxmox Container Toolkit (LXC)',
    path: '/pve-docs/chapter-pct.html',
    url: `${PVE_DOCS_ORIGIN}/pve-docs/chapter-pct.html`,
    summary: 'Unprivileged LXC containers, mount points, nesting, backups, and templates.',
    methods: [],
  },
  {
    product: 'pve',
    kind: 'guide',
    id: 'pve:guide:chapter-vzdump',
    title: 'Backup and Restore (vzdump & PBS)',
    path: '/pve-docs/chapter-vzdump.html',
    url: `${PVE_DOCS_ORIGIN}/pve-docs/chapter-vzdump.html`,
    summary: 'Scheduled VM/LXC backups, snapshot mode, retention pruning, and PBS client.',
    methods: [],
  },
  {
    product: 'pve',
    kind: 'guide',
    id: 'pve:guide:chapter-pveum',
    title: 'User Management, RBAC & API Tokens',
    path: '/pve-docs/chapter-pveum.html',
    url: `${PVE_DOCS_ORIGIN}/pve-docs/chapter-pveum.html`,
    summary: 'Realms, OIDC/LDAP, TFA, privilege separation, and PVEAPIToken ACLs.',
    methods: [],
  },
  {
    product: 'pbs',
    kind: 'guide',
    id: 'pbs:guide:maintenance',
    title: 'PBS Datastore Maintenance (Verify, Prune & GC)',
    path: '/docs/maintenance.html',
    url: `${PBS_DOCS_ORIGIN}/docs/maintenance.html`,
    summary: 'Proxmox Backup Server verification jobs, prune schedules, and garbage collection.',
    methods: [],
  },
  {
    product: 'pbs',
    kind: 'guide',
    id: 'pbs:guide:pve-integration',
    title: 'Proxmox VE to PBS Integration',
    path: '/docs/pve-integration.html',
    url: `${PBS_DOCS_ORIGIN}/docs/pve-integration.html`,
    summary: 'Adding PBS datastores to PVE, client encryption keys, and TLS fingerprints.',
    methods: [],
  },
  {
    product: 'pbs',
    kind: 'guide',
    id: 'pbs:guide:managing-remotes',
    title: 'PBS Remotes & Sync Jobs',
    path: '/docs/managing-remotes.html',
    url: `${PBS_DOCS_ORIGIN}/docs/managing-remotes.html`,
    summary: 'Off-site PBS remote synchronization, namespaces, and immutable backup copies.',
    methods: [],
  },
]);

function offlineApiEntry(
  product: ProxmoxDocProduct,
  apiPath: string,
  methods: readonly string[],
  summary: string
): ProxmoxDocEntry {
  const details: Record<string, ProxmoxApiMethodDoc> = {};
  for (const verb of methods) {
    details[verb] = { method: verb, name: verb.toLowerCase(), description: summary };
  }
  return {
    product,
    kind: 'api',
    id: `${product}:${apiPath}`,
    title: apiPath,
    path: apiPath,
    url: apiDeepLink(product, apiPath),
    summary,
    methods,
    methodDetails: details,
  };
}

export const OFFLINE_PROXMOX_API_INDEX: readonly ProxmoxDocEntry[] = Object.freeze([
  offlineApiEntry('pve', '/cluster/status', ['GET'], 'Get cluster status and Corosync quorum.'),
  offlineApiEntry(
    'pve',
    '/cluster/resources',
    ['GET'],
    'List cluster VMs, LXC, storage, and nodes.'
  ),
  offlineApiEntry(
    'pve',
    '/nodes/{node}/status',
    ['GET'],
    'Read node CPU, RAM, kernel, and uptime.'
  ),
  offlineApiEntry(
    'pve',
    '/nodes/{node}/qemu/{vmid}/config',
    ['GET', 'POST', 'PUT'],
    'Get or update QEMU virtual machine hardware and cloud-init configuration.'
  ),
  offlineApiEntry(
    'pve',
    '/nodes/{node}/qemu/{vmid}/snapshot',
    ['GET', 'POST'],
    'List or create QEMU VM snapshots.'
  ),
  offlineApiEntry(
    'pve',
    '/nodes/{node}/qemu/{vmid}/migrate',
    ['GET', 'POST'],
    'Check preconditions or live-migrate a QEMU virtual machine to another cluster node.'
  ),
  offlineApiEntry(
    'pve',
    '/nodes/{node}/lxc/{vmid}/config',
    ['GET', 'PUT'],
    'Get or update LXC container configuration.'
  ),
  offlineApiEntry('pve', '/nodes/{node}/ceph/status', ['GET'], 'Read Ceph cluster health and PGs.'),
  offlineApiEntry('pve', '/nodes/{node}/disks/zfs', ['GET', 'POST'], 'List or create ZFS pools.'),
  offlineApiEntry('pve', '/nodes/{node}/vzdump', ['POST'], 'Create backup job (vzdump / PBS).'),
  offlineApiEntry(
    'pve',
    '/nodes/{node}/apt/versions',
    ['GET'],
    'Get installed package versions for PVE, QEMU, Ceph, and kernel.'
  ),
  offlineApiEntry('pbs', '/admin/datastore', ['GET'], 'List Proxmox Backup Server datastores.'),
  offlineApiEntry(
    'pbs',
    '/admin/datastore/{store}/status',
    ['GET'],
    'Read PBS datastore disk usage, deduplication ratio, and backup counts.'
  ),
  offlineApiEntry(
    'pbs',
    '/admin/verify',
    ['GET', 'POST'],
    'List or trigger PBS datastore verification jobs.'
  ),
]);

interface CacheBucket {
  readonly fetchedAtMs: number;
  readonly source: 'live' | 'local_node';
  readonly items: readonly ProxmoxDocEntry[];
}

export interface LoadedApiIndex {
  readonly source: ProxmoxDocSource;
  readonly items: readonly ProxmoxDocEntry[];
}

export class ProxmoxDocsCache {
  private readonly entries = new Map<string, CacheBucket>();
  private readonly failures = new Map<string, number>();
  private readonly inFlight = new Map<string, Promise<LoadedApiIndex>>();

  public get(key: string, nowMs: number = Date.now()): CacheBucket | null {
    const bucket = this.entries.get(key);
    if (bucket === undefined) {
      return null;
    }
    return nowMs - bucket.fetchedAtMs < DOCS_INDEX_TTL_MS ? bucket : null;
  }

  public set(
    key: string,
    items: readonly ProxmoxDocEntry[],
    source: 'live' | 'local_node',
    nowMs: number = Date.now()
  ): void {
    this.entries.set(key, { fetchedAtMs: nowMs, source, items });
    this.failures.delete(key);
  }

  public isInNegativeCooldown(key: string, nowMs: number = Date.now()): boolean {
    const failedAt = this.failures.get(key);
    return failedAt !== undefined && nowMs - failedAt < DOCS_NEGATIVE_TTL_MS;
  }

  public recordFailure(key: string, nowMs: number = Date.now()): void {
    this.failures.set(key, nowMs);
  }

  public runInFlight(key: string, loader: () => Promise<LoadedApiIndex>): Promise<LoadedApiIndex> {
    const existing = this.inFlight.get(key);
    if (existing !== undefined) {
      return existing;
    }
    const task = loader().finally(() => {
      this.inFlight.delete(key);
    });
    this.inFlight.set(key, task);
    return task;
  }
}

export function offlineApiForProduct(product: ProxmoxDocProduct): readonly ProxmoxDocEntry[] {
  return OFFLINE_PROXMOX_API_INDEX.filter((e) => e.product === product);
}
