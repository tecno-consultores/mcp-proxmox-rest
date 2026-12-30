// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

export type CisSeverity = 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW';
export type CisOutcome = 'PASS' | 'FAIL' | 'FAIL_CLOSED' | 'NOT_APPLICABLE';

export interface CisDirective {
  readonly id: string;
  readonly domain: 'PVE-SEC' | 'PVE-HA' | 'PVE-STOR' | 'PBS-BAK';
  readonly title: string;
  readonly severity: CisSeverity;
  readonly endpointKey: string;
}

export interface CisEvaluationInput {
  readonly checks: Readonly<Record<string, boolean>>;
  readonly forbiddenEndpoints?: readonly string[];
  readonly circuitOpenEndpoints?: readonly string[];
  readonly notApplicableDirectives?: readonly string[];
  readonly metadata?: Readonly<Record<string, unknown>>;
}

export interface CisDirectiveResult {
  readonly id: string;
  readonly domain: CisDirective['domain'];
  readonly title: string;
  readonly severity: CisSeverity;
  readonly status: CisOutcome;
  readonly reason: string;
}

export interface CisAuditReport {
  readonly totalDirectives: number;
  readonly passed: number;
  readonly failed: number;
  readonly failClosed: number;
  readonly notApplicable?: number;
  readonly scorePercent: number;
  readonly metadata?: Readonly<Record<string, unknown>>;
  readonly results: readonly CisDirectiveResult[];
}

export const CIS_30_DIRECTIVES: readonly CisDirective[] = Object.freeze([
  {
    id: 'PVE-SEC-01',
    domain: 'PVE-SEC',
    title: 'Disable root@pam API token usage for automation',
    severity: 'CRITICAL',
    endpointKey: 'access_tokens',
  },
  {
    id: 'PVE-SEC-02',
    domain: 'PVE-SEC',
    title: 'Enforce token privilege separation (privsep=1)',
    severity: 'HIGH',
    endpointKey: 'access_tokens',
  },
  {
    id: 'PVE-SEC-03',
    domain: 'PVE-SEC',
    title: 'Require 2FA/TFA for interactive administrators',
    severity: 'CRITICAL',
    endpointKey: 'access_tfa',
  },
  {
    id: 'PVE-SEC-04',
    domain: 'PVE-SEC',
    title: 'Enable datacenter firewall default-deny ingress',
    severity: 'CRITICAL',
    endpointKey: 'firewall_options',
  },
  {
    id: 'PVE-SEC-05',
    domain: 'PVE-SEC',
    title: 'Restrict PVE API :8006 from 0.0.0.0/0',
    severity: 'CRITICAL',
    endpointKey: 'firewall_rules',
  },
  {
    id: 'PVE-SEC-06',
    domain: 'PVE-SEC',
    title: 'Restrict SSH :22 management CIDR on PVE nodes',
    severity: 'HIGH',
    endpointKey: 'firewall_rules',
  },
  {
    id: 'PVE-SEC-07',
    domain: 'PVE-SEC',
    title: 'Enforce valid non-expiring TLS certificates (>30d)',
    severity: 'HIGH',
    endpointKey: 'node_certs',
  },
  {
    id: 'PVE-SEC-08',
    domain: 'PVE-SEC',
    title: 'Avoid privileged LXC containers in production',
    severity: 'HIGH',
    endpointKey: 'workloads_lxc',
  },
  {
    id: 'PVE-SEC-09',
    domain: 'PVE-SEC',
    title: 'Disable LXC nesting unless explicitly justified',
    severity: 'MEDIUM',
    endpointKey: 'workloads_lxc',
  },
  {
    id: 'PVE-SEC-10',
    domain: 'PVE-SEC',
    title: 'Enforce least-privilege ACLs (no Administrator wildcard)',
    severity: 'HIGH',
    endpointKey: 'access_acl',
  },
  {
    id: 'PVE-SEC-11',
    domain: 'PVE-SEC',
    title: 'Rotate expiring API tokens (<30d remaining)',
    severity: 'MEDIUM',
    endpointKey: 'access_tokens',
  },
  {
    id: 'PVE-SEC-12',
    domain: 'PVE-SEC',
    title: 'Disable unused PAM/PVE local accounts',
    severity: 'MEDIUM',
    endpointKey: 'access_users',
  },
  {
    id: 'PVE-SEC-13',
    domain: 'PVE-SEC',
    title: 'Enable guest-level firewall on internet-facing VMs',
    severity: 'HIGH',
    endpointKey: 'firewall_rules',
  },
  {
    id: 'PVE-SEC-14',
    domain: 'PVE-SEC',
    title: 'Keep APT security updates current across nodes',
    severity: 'HIGH',
    endpointKey: 'node_apt',
  },
  {
    id: 'PVE-SEC-15',
    domain: 'PVE-SEC',
    title: 'Enable remote audit/syslog forwarding',
    severity: 'MEDIUM',
    endpointKey: 'cluster_options',
  },
  {
    id: 'PVE-HA-01',
    domain: 'PVE-HA',
    title: 'Cluster quorum healthy across all voting nodes',
    severity: 'CRITICAL',
    endpointKey: 'cluster_status',
  },
  {
    id: 'PVE-HA-02',
    domain: 'PVE-HA',
    title: 'Maintain odd quorum vote count or QDevice',
    severity: 'HIGH',
    endpointKey: 'cluster_status',
  },
  {
    id: 'PVE-HA-03',
    domain: 'PVE-HA',
    title: 'Preserve N+1 RAM/CPU failover capacity',
    severity: 'HIGH',
    endpointKey: 'cluster_nodes',
  },
  {
    id: 'PVE-HA-04',
    domain: 'PVE-HA',
    title: 'Isolate redundant Corosync rings from guest traffic',
    severity: 'HIGH',
    endpointKey: 'cluster_network',
  },
  {
    id: 'PVE-HA-05',
    domain: 'PVE-HA',
    title: 'No HA resources stuck in error or fence state',
    severity: 'CRITICAL',
    endpointKey: 'ha_status',
  },
  {
    id: 'PVE-STOR-01',
    domain: 'PVE-STOR',
    title: 'Ceph cluster in HEALTH_OK with no nearfull OSDs',
    severity: 'CRITICAL',
    endpointKey: 'storage_ceph',
  },
  {
    id: 'PVE-STOR-02',
    domain: 'PVE-STOR',
    title: 'All ZFS pools ONLINE with zero checksum errors',
    severity: 'HIGH',
    endpointKey: 'storage_zfs',
  },
  {
    id: 'PVE-STOR-03',
    domain: 'PVE-STOR',
    title: 'SMART health passing on all physical disks',
    severity: 'HIGH',
    endpointKey: 'storage_smart',
  },
  {
    id: 'PVE-STOR-04',
    domain: 'PVE-STOR',
    title: 'All storage pools below 85% utilization threshold',
    severity: 'MEDIUM',
    endpointKey: 'storage_usage',
  },
  {
    id: 'PVE-STOR-05',
    domain: 'PVE-STOR',
    title: 'Zero stale snapshots (>7d) or orphan unattached disks',
    severity: 'LOW',
    endpointKey: 'storage_snapshots',
  },
  {
    id: 'PBS-BAK-01',
    domain: 'PBS-BAK',
    title: '100% of production VMs/LXCs covered by backup jobs',
    severity: 'CRITICAL',
    endpointKey: 'pbs_coverage',
  },
  {
    id: 'PBS-BAK-02',
    domain: 'PBS-BAK',
    title: 'PBS verify jobs enabled and passed within 7 days',
    severity: 'HIGH',
    endpointKey: 'pbs_verify',
  },
  {
    id: 'PBS-BAK-03',
    domain: 'PBS-BAK',
    title: 'PBS prune and garbage collection schedules active',
    severity: 'MEDIUM',
    endpointKey: 'pbs_prune',
  },
  {
    id: 'PBS-BAK-04',
    domain: 'PBS-BAK',
    title: 'Client-side backup encryption enabled for sensitive guests',
    severity: 'HIGH',
    endpointKey: 'pbs_encryption',
  },
  {
    id: 'PBS-BAK-05',
    domain: 'PBS-BAK',
    title: 'Off-site PBS sync job or immutable retention configured',
    severity: 'HIGH',
    endpointKey: 'pbs_sync',
  },
]);

function buildDirectiveResult(
  directive: CisDirective,
  status: CisOutcome,
  reason: string
): CisDirectiveResult {
  return {
    id: directive.id,
    domain: directive.domain,
    title: directive.title,
    severity: directive.severity,
    status,
    reason,
  };
}

interface CisLookupSets {
  readonly forbidden: ReadonlySet<string>;
  readonly circuitOpen: ReadonlySet<string>;
  readonly notApplicable: ReadonlySet<string>;
}

function evaluateDirectiveValue(
  directive: CisDirective,
  value: boolean | undefined
): CisDirectiveResult {
  if (value === true) {
    return buildDirectiveResult(directive, 'PASS', 'Directive satisfied.');
  }
  return value === undefined
    ? buildDirectiveResult(
        directive,
        'FAIL_CLOSED',
        'Missing telemetry for directive; fail-closed.'
      )
    : buildDirectiveResult(directive, 'FAIL', 'Hardening gap detected.');
}

function evaluateSingleDirective(
  directive: CisDirective,
  input: CisEvaluationInput,
  sets: CisLookupSets
): CisDirectiveResult {
  if (sets.notApplicable.has(directive.id)) {
    return buildDirectiveResult(
      directive,
      'NOT_APPLICABLE',
      'Directive does not apply to this Proxmox product kind.'
    );
  }
  if (sets.circuitOpen.has(directive.endpointKey)) {
    return buildDirectiveResult(
      directive,
      'FAIL_CLOSED',
      `Circuit breaker OPEN for endpoint '${directive.endpointKey}'; marked FAIL_CLOSED.`
    );
  }
  if (sets.forbidden.has(directive.endpointKey)) {
    return buildDirectiveResult(
      directive,
      'FAIL_CLOSED',
      `HTTP 403 on endpoint '${directive.endpointKey}'; marked FAIL_CLOSED per REQ-013.`
    );
  }
  return evaluateDirectiveValue(directive, input.checks[directive.id]);
}

function summarizeCisCounts(results: readonly CisDirectiveResult[]) {
  const passed = results.filter((r) => r.status === 'PASS').length;
  const failed = results.filter((r) => r.status === 'FAIL').length;
  const failClosed = results.filter((r) => r.status === 'FAIL_CLOSED').length;
  const notApplicable = results.filter((r) => r.status === 'NOT_APPLICABLE').length;
  const applicable = results.length - notApplicable;
  const scorePercent = applicable === 0 ? 100 : Math.round((passed / applicable) * 100);
  return { passed, failed, failClosed, notApplicable, scorePercent };
}

function buildCisLookupSets(input: CisEvaluationInput): CisLookupSets {
  return {
    forbidden: new Set(input.forbiddenEndpoints ?? []),
    circuitOpen: new Set(input.circuitOpenEndpoints ?? []),
    notApplicable: new Set(input.notApplicableDirectives ?? []),
  };
}

export function evaluateCisAudit(input: CisEvaluationInput): CisAuditReport {
  const sets = buildCisLookupSets(input);
  const results = CIS_30_DIRECTIVES.map((dir) => evaluateSingleDirective(dir, input, sets));
  const counts = summarizeCisCounts(results);
  return {
    totalDirectives: results.length,
    passed: counts.passed,
    failed: counts.failed,
    failClosed: counts.failClosed,
    ...(counts.notApplicable > 0 ? { notApplicable: counts.notApplicable } : {}),
    scorePercent: counts.scorePercent,
    ...(input.metadata !== undefined ? { metadata: input.metadata } : {}),
    results,
  };
}
