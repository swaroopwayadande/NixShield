import axios from 'axios';

const client = axios.create({
  baseURL: '/api',
  timeout: 60000,
  headers: { Accept: 'application/json' },
});

client.interceptors.response.use(
  (response) => response,
  (error) => {
    const message =
      error.response?.data?.error?.message || error.message || 'The request could not be completed.';
    return Promise.reject(new Error(message));
  },
);

async function getData(path, config) {
  const response = await client.get(path, config);
  return response.data.data;
}

export async function getSystemInfo() {
  const data = await getData('/system/info');
  return data.system;
}

export async function getOverview() {
  return getData('/audit/overview');
}

export async function getModules() {
  const data = await getData('/modules');
  return data.modules;
}

export async function listScans(limit = 10, offset = 0) {
  return getData('/scans', { params: { limit, offset } });
}

export async function listFindings(params = {}) {
  return getData('/findings', { params });
}

export async function getHistory(limit = 50, offset = 0) {
  return getData('/history', { params: { limit, offset } });
}

export async function compareHistory(left, right) {
  return getData('/history/compare', { params: { left, right } });
}

export async function deleteHistory(id) {
  const response = await client.delete(`/history/${id}`);
  return response.data.data;
}

export async function getSettings() {
  const data = await getData('/settings');
  return data.settings;
}

export async function runScan() {
  const response = await client.post('/scans', {});
  return response.data.data.scan;
}

export async function getSshAudit() {
  return getData('/audit/ssh');
}

export async function runSshAudit() {
  const response = await client.post('/audit/run/ssh', {});
  return response.data.data;
}

export async function getFirewallAudit() {
  return getData('/audit/firewall');
}

export async function runFirewallAudit() {
  const response = await client.post('/audit/run/firewall', {});
  return response.data.data;
}

export async function updateFindingStatus(id, status) {
  const response = await client.patch(`/findings/${id}/status`, { status });
  return response.data.data;
}

export async function loadSshDashboard() {
  const [system, modules, scanBody] = await Promise.all([
    getSystemInfo(),
    getModules(),
    listScans(1, 0),
  ]);
  const module = modules.find((item) => item.id === 'ssh');
  if (!module) throw new Error('The SSH module is not registered on the API.');
  const scan = scanBody.scans[0] ?? null;
  let findings = [];
  if (scan) {
    const body = await listFindings({ module: 'ssh', scanId: scan.id, limit: 100, offset: 0 });
    findings = body.findings;
  }
  return { system, module, scan, findings };
}
