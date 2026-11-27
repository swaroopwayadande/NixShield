import type { Finding, FindingStatus, SshDashboard } from '../types/audit';

async function readError(response: Response) {
  try {
    const body = (await response.json()) as { error?: { message?: string } };
    return body.error?.message || `Request failed (${response.status})`;
  } catch {
    return `Request failed (${response.status})`;
  }
}

async function request<T>(path: string, init?: RequestInit): Promise<T> {
  const response = await fetch(path, init);
  if (!response.ok) throw new Error(await readError(response));
  return (await response.json()) as T;
}

export async function loadSshDashboard(): Promise<SshDashboard> {
  const [systemBody, moduleBody, scanBody] = await Promise.all([
    request<{ system: SshDashboard['system'] }>('/api/system'),
    request<{ modules: SshDashboard['module'][] }>('/api/modules'),
    request<{ scans: SshDashboard['scan'][] }>('/api/scans?limit=1&offset=0'),
  ]);
  const module = moduleBody.modules.find((item) => item.id === 'ssh');
  if (!module) throw new Error('The SSH module is not registered on the API.');
  const scan = scanBody.scans[0] ?? null;
  let findings: Finding[] = [];
  if (scan) {
    const params = new URLSearchParams({ module: 'ssh', scanId: scan.id, limit: '100', offset: '0' });
    const findingBody = await request<{ findings: Finding[] }>(`/api/findings?${params.toString()}`);
    findings = findingBody.findings;
  }
  return { system: systemBody.system, module, scan, findings };
}

export function runScan() {
  return request<{ scan: { id: string } }>('/api/scans', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: '{}',
  });
}

export function updateFindingStatus(id: string, status: FindingStatus) {
  return request<{ finding: Finding }>(`/api/findings/${id}/status`, {
    method: 'PATCH',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ status }),
  });
}
