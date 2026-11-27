export type Severity = 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW' | 'INFORMATIONAL';

export type FindingStatus = 'open' | 'acknowledged' | 'accepted' | 'resolved' | 'false_positive';

export interface Finding {
  id: string;
  scanId: string;
  module: string;
  title: string;
  description: string;
  severity: Severity;
  evidence: Record<string, unknown>;
  affectedResource: string | null;
  risk: string;
  remediation: string;
  reference: string | null;
  detectedAt: string;
  status: FindingStatus;
}

export interface ModuleResult {
  status: string;
  limitations: string[];
  observations: Array<{ check: string; result: string; evidence?: Record<string, unknown> }>;
  findingCount: number;
}

export interface AuditModule {
  id: string;
  name: string;
  description: string;
  lastResult: ModuleResult | null;
}

export interface ScanSummary {
  id: string;
  startedAt: string;
  completedAt: string | null;
  status: string;
  score: number | null;
}

export interface SystemInfo {
  distribution: string;
  kernel: string;
  hostname: string;
  architecture: string;
}

export interface SshDashboard {
  system: SystemInfo;
  module: AuditModule;
  scan: ScanSummary | null;
  findings: Finding[];
}
