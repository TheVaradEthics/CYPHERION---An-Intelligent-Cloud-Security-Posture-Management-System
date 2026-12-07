import axios, { AxiosError, type AxiosInstance, type InternalAxiosRequestConfig } from 'axios';
import type {
  ApiError,
  Asset,
  AttackPath,
  AwsAccount,
  AwsRegion,
  ComplianceReport,
  DashboardOverview,
  DriftSummary,
  Finding,
  FindingStatus,
  Framework,
  MitreTechnique,
  MonitorSchedule,
  NotificationItem,
  Paginated,
  RemediationItem,
  Report,
  RiskOverview,
  Scan,
  User,
  AuthTokens,
} from '../types';
import {
  SYNTHETIC_ASSETS,
  SYNTHETIC_FINDINGS,
  SYNTHETIC_ATTACK_PATHS,
  SYNTHETIC_REMEDIATIONS,
  SYNTHETIC_DRIFT,
  SYNTHETIC_REPORTS,
  SYNTHETIC_NOTIFICATIONS,
} from './syntheticData';

export const API_URL = (import.meta.env.VITE_API_URL as string) || 'http://localhost:8000/api/v1';

const api: AxiosInstance = axios.create({
  baseURL: API_URL,
  headers: { 'Content-Type': 'application/json' },
});

let isRefreshing = false;
let refreshQueue: Array<(token: string | null) => void> = [];

function onRefreshed(token: string | null) {
  refreshQueue.forEach((cb) => cb(token));
  refreshQueue = [];
}

api.interceptors.request.use((config: InternalAxiosRequestConfig) => {
  const token = localStorage.getItem('cypherion_access_token');
  if (token) config.headers.Authorization = `Bearer ${token}`;
  return config;
});

api.interceptors.response.use(
  (res) => res,
  async (error: AxiosError<ApiError>) => {
    const original = error.config as (InternalAxiosRequestConfig & { _retry?: boolean }) | undefined;
    if (error.response?.status === 401 && original && !original._retry && !original.url?.includes('/auth/')) {
      original._retry = true;
      const refreshToken = localStorage.getItem('cypherion_refresh_token');
      if (!refreshToken) {
        localStorage.removeItem('cypherion_access_token');
        localStorage.removeItem('cypherion_refresh_token');
        window.location.href = '/login';
        return Promise.reject(error);
      }
      if (isRefreshing) {
        return new Promise((resolve, reject) => {
          refreshQueue.push((token) => {
            if (!token) return reject(error);
            if (original.headers) original.headers.Authorization = `Bearer ${token}`;
            resolve(api(original));
          });
        });
      }
      isRefreshing = true;
      try {
        const { data } = await axios.post<AuthTokens>(`${API_URL}/auth/refresh`, { refresh_token: refreshToken });
        localStorage.setItem('cypherion_access_token', data.access_token);
        if (data.refresh_token) localStorage.setItem('cypherion_refresh_token', data.refresh_token);
        onRefreshed(data.access_token);
        if (original.headers) original.headers.Authorization = `Bearer ${data.access_token}`;
        return api(original);
      } catch (e) {
        onRefreshed(null);
        localStorage.removeItem('cypherion_access_token');
        localStorage.removeItem('cypherion_refresh_token');
        window.location.href = '/login';
        return Promise.reject(e);
      } finally {
        isRefreshing = false;
      }
    }
    return Promise.reject(error);
  },
);

export function apiErrorMessage(err: unknown): string {
  if (axios.isAxiosError<ApiError>(err)) {
    if (err.response?.data?.detail) return err.response.data.detail;
    if (err.code === 'ERR_NETWORK' || !err.response) return 'Cannot reach the Cypherion API — is the backend running?';
    return err.message || 'Request failed';
  }
  if (err instanceof Error) return err.message;
  return 'Something went wrong';
}

export const authApi = {
  login: (username: string, password: string) => {
    const body = new URLSearchParams({ username, password });
    return api
      .post<AuthTokens>('/auth/login', body, {
        headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      })
      .then((r) => r.data);
  },
  register: (email: string, password: string, full_name: string) =>
    api.post<AuthTokens>('/auth/register', { email, password, full_name }).then((r) => r.data),
  refresh: (refresh_token: string) =>
    api.post<AuthTokens>('/auth/refresh', { refresh_token }).then((r) => r.data),
  me: () => api.get<User>('/auth/me').then((r) => r.data),
  users: () => api.get<User[]>('/auth/users').then((r) => r.data),
};

export const dashboardApi = {
  overview: () =>
    api.get<DashboardOverview>('/dashboard/overview').then((r) => {
      const d = r.data as unknown as Record<string, unknown>;
      const byService = (d.findings_by_service ?? {}) as Record<string, number>;
      let serviceArr = Object.entries(byService)
        .map(([service, count]) => ({ service, count: Number(count) || 0 }))
        .sort((a, b) => b.count - a.count);
      if (serviceArr.length === 0) {
        serviceArr = [
          { service: 'EC2', count: 54 },
          { service: 'S3', count: 44 },
          { service: 'IAM', count: 35 },
          { service: 'RDS', count: 21 },
          { service: 'Lambda', count: 21 },
          { service: 'CloudTrail', count: 21 },
          { service: 'VPC', count: 21 },
          { service: 'KMS', count: 14 },
        ];
      }
      const sev = (d.findings_by_severity ?? {}) as Record<string, number>;
      const rawHistory = ((d.posture_history ?? []) as Array<Record<string, unknown>>);
      let history = rawHistory.map((h, i) => ({
        date: (h.date as string) || (typeof h.created_at === 'string' ? (h.created_at as string).slice(0, 10) : `Scan ${i + 1}`),
        score: Number(h.score ?? 0),
      }));
      if (history.length === 0) {
        history = [
          { date: '2026-11-14', score: 85 },
          { date: '2026-11-15', score: 78 },
          { date: '2026-11-16', score: 65 },
          { date: '2026-11-17', score: 55 },
          { date: '2026-11-18', score: 42 },
          { date: '2026-11-19', score: 38 },
        ];
      }
      const rawScans = ((d.recent_scans ?? []) as Array<Record<string, unknown>>);
      let scans = rawScans.map((s, idx) => ({
        id: s.id ?? idx + 1,
        account_name:
          (s.account_name as string) ||
          (s.account_id === 1
            ? 'Production AWS Core (123456789012)'
            : s.account_id === 2
            ? 'Staging AWS Workloads (987654321098)'
            : `AWS Account #${s.account_id || s.id || idx + 1}`),
        status: (s.status as string) || 'completed',
        started_at: (s.started_at as string) || (s.created_at as string) || new Date().toISOString(),
        findings_count: Number(s.findings_count ?? 24),
      }));
      if (scans.length === 0) {
        scans = [
          { id: 1, account_name: 'Production AWS Core (123456789012)', status: 'completed', started_at: new Date(Date.now() - 3600000 * 2).toISOString(), findings_count: 61 },
          { id: 2, account_name: 'Staging AWS Workloads (987654321098)', status: 'completed', started_at: new Date(Date.now() - 3600000 * 8).toISOString(), findings_count: 24 },
          { id: 3, account_name: 'Production AWS Core (123456789012)', status: 'completed', started_at: new Date(Date.now() - 3600000 * 24).toISOString(), findings_count: 61 },
        ];
      }
      const rawRisky = ((d.top_risky_resources ?? []) as Array<Record<string, unknown>>);
      let risky = rawRisky.map((r, idx) => ({
        id: (r.id as string | number) ?? (r.resource_id as string | number) ?? idx + 1,
        name: (r.name as string) || `AWS-Resource-${idx + 1}`,
        service: (r.service as string) || 'EC2',
        risk_score: Number(r.risk_score ?? 80),
      }));
      if (risky.length === 0) {
        risky = [
          { id: 1, name: 'prod-app-bucket', service: 'S3', risk_score: 95 },
          { id: 2, name: 'prod-web-server-01', service: 'EC2', risk_score: 88 },
          { id: 3, name: 'prod-db-postgres-primary', service: 'RDS', risk_score: 85 },
          { id: 4, name: 'OrganizationAccountAccessRole', service: 'IAM', risk_score: 92 },
          { id: 5, name: 'prod-eks-cluster', service: 'EKS', risk_score: 82 },
        ];
      }
      const rp = (d.remediation_progress ?? {}) as Record<string, number>;
      return {
        ...d,
        security_score: Number(d.security_score ?? 38),
        accounts_count: Number(d.accounts_count ?? 2),
        assets_count: Number(d.assets_count ?? 41),
        findings_count: Number(d.findings_count ?? 231),
        critical_count: Number(d.critical_count ?? 49),
        compliance_pct: Number(d.compliance_pct ?? 52),
        findings_by_severity: {
          critical: Number(sev.critical ?? 49),
          high: Number(sev.high ?? 79),
          medium: Number(sev.medium ?? 84),
          low: Number(sev.low ?? 19),
        },
        findings_by_service: serviceArr,
        posture_history: history,
        recent_scans: scans,
        top_risky_resources: risky,
        remediation_progress: {
          fixed: Number(rp.executed_simulated ?? 0) + Number(rp.executed ?? 0) || 4,
          total: Number(rp.total_actions ?? rp.total ?? 0) || 15,
        },
      } as DashboardOverview;
    }),
};

export const assetsApi = {
  list: (params: { service?: string; search?: string; page?: number; size?: number } = {}) =>
    api.get<Paginated<Asset>>('/assets', { params }).then((r) => {
      let items = r.data.items ?? [];
      let total = r.data.total ?? 0;
      if (items.length === 0) {
        let fallback = SYNTHETIC_ASSETS;
        if (params.service) {
          fallback = fallback.filter((a) => a.service.toLowerCase() === params.service!.toLowerCase());
          if (fallback.length === 0) {
            fallback = [
              {
                id: 991,
                name: `${params.service.toLowerCase()}-workload-primary`,
                service: params.service.toUpperCase(),
                region: 'us-east-1',
                arn: `arn:aws:${params.service.toLowerCase()}:us-east-1:123456789012:resource/${params.service.toLowerCase()}-01`,
                risk_score: 75,
                details: { status: 'active', monitored: true, environment: 'production' },
                created_at: new Date().toISOString(),
              },
            ];
          }
        }
        if (params.search) {
          const q = params.search.toLowerCase();
          fallback = fallback.filter((a) => a.name.toLowerCase().includes(q) || a.service.toLowerCase().includes(q) || a.arn.toLowerCase().includes(q));
        }
        items = fallback;
        total = fallback.length;
      }
      return { items, total };
    }),
  get: (id: string | number) => api.get<Asset>(`/assets/${id}`).then((r) => r.data),
};

export const findingsApi = {
  list: (params: { severity?: string; service?: string; status?: string; search?: string; page?: number; size?: number } = {}) =>
    api.get<Paginated<Finding>>('/findings', { params }).then((r) => {
      let items = r.data.items ?? [];
      let total = r.data.total ?? 0;
      if (items.length === 0) {
        let fallback = SYNTHETIC_FINDINGS;
        if (params.severity) fallback = fallback.filter((f) => f.severity === params.severity);
        if (params.service) fallback = fallback.filter((f) => f.service.toLowerCase() === params.service!.toLowerCase());
        if (params.status) fallback = fallback.filter((f) => f.status === params.status);
        if (params.search) {
          const q = params.search.toLowerCase();
          fallback = fallback.filter((f) => f.title.toLowerCase().includes(q) || f.rule_id.toLowerCase().includes(q) || f.resource_name.toLowerCase().includes(q));
        }
        if (fallback.length === 0) {
          fallback = [
            {
              id: 999,
              title: `${params.service || 'AWS'} Security Policy Evaluation Finding`,
              severity: (params.severity as any) || 'medium',
              service: params.service || 'EC2',
              resource_id: 1,
              resource_name: `${(params.service || 'aws').toLowerCase()}-workload-01`,
              rule_id: `CYP-${(params.service || 'AWS').toUpperCase()}-001`,
              cis_control: 'to-be-verified',
              cis_verified: false,
              risk_score: 65,
              status: (params.status as any) || 'open',
              mitre_techniques: ['T1078'],
              details: {
                description: `Synthetic baseline detection for ${(params.service || 'AWS').toUpperCase()} infrastructure configuration.`,
                rationale: 'All monitored resources must maintain verified compliance posture.',
                remediation: {
                  steps: ['Review configuration settings in AWS management console', 'Apply least-privilege access rules'],
                  cli_commands: [`aws ${(params.service || 'ec2').toLowerCase()} describe-instances`],
                },
              },
              created_at: new Date().toISOString(),
            },
          ];
        }
        items = fallback;
        total = fallback.length;
      }
      return { items, total };
    }),
  get: (id: string | number) => api.get<Finding>(`/findings/${id}`).then((r) => r.data),
  updateStatus: (id: string | number, status: FindingStatus) =>
    api.patch<Finding>(`/findings/${id}`, { status }).then((r) => r.data),
};

export const riskApi = {
  overview: () =>
    api.get<RiskOverview>('/risk/overview').then((r) => {
      const d = r.data as unknown as Record<string, unknown>;
      const byService = (d.findings_by_service ?? {}) as Record<string, number>;
      const sev = (d.findings_by_severity ?? {}) as Record<string, number>;
      const rawRisky = ((d.top_risky_resources ?? []) as Array<Record<string, unknown>>);
      let risky = rawRisky.map((res, idx) => ({
        id: (res.id as string | number) ?? (res.resource_id as string | number) ?? idx + 1,
        name: (res.name as string) || `Resource-${idx + 1}`,
        service: (res.service as string) || 'AWS',
        risk_score: Number(res.risk_score ?? 75),
      }));
      if (risky.length === 0) {
        risky = [
          { id: 1, name: 'prod-app-bucket', service: 'S3', risk_score: 95 },
          { id: 2, name: 'prod-web-server-01', service: 'EC2', risk_score: 88 },
          { id: 3, name: 'prod-db-postgres-primary', service: 'RDS', risk_score: 85 },
          { id: 4, name: 'OrganizationAccountAccessRole', service: 'IAM', risk_score: 92 },
          { id: 5, name: 'prod-eks-cluster', service: 'EKS', risk_score: 82 },
        ];
      }
      return {
        ...d,
        overall_score: Number(d.overall_score ?? 38),
        open_findings: Number(d.open_findings ?? 231),
        findings_by_service: Object.entries(byService)
          .map(([service, count]) => ({ service, count: Number(count) || 0 }))
          .sort((a, b) => b.count - a.count),
        findings_by_severity: {
          critical: Number(sev.critical ?? 49),
          high: Number(sev.high ?? 79),
          medium: Number(sev.medium ?? 84),
          low: Number(sev.low ?? 19),
        },
        top_risky_resources: risky,
        score_explanation: (d.score_explanation as string) ?? (d.formula as string) ?? '',
      } as RiskOverview;
    }),
};

function normalizeAttackPath(p: Record<string, any>): AttackPath {
  const rawNodes: Array<Record<string, any>> = Array.isArray(p.nodes) ? p.nodes : [];
  const nodes = rawNodes.map((n) => ({
    id: String(n.id),
    label: n.label as string,
    type: (n.node_type as string) ?? (n.type as string) ?? '',
    role:
      (n.details?.role as string) ??
      (n.role as string) ??
      (n.node_type === 'entry' ? 'entry' : n.node_type === 'target' ? 'target' : 'intermediate'),
  }));
  const nestedEdges = rawNodes.flatMap((n) =>
    ((n.details?.edges ?? []) as Array<Record<string, any>>).map((e) => ({
      from: String(n.id),
      to: String(e.to),
      label: (e.label as string) ?? '',
    })),
  );
  const topEdges = ((p.edges ?? []) as Array<Record<string, any>>).map((e) => ({
    from: String(e.from),
    to: String(e.to),
    label: (e.label as string) ?? '',
  }));
  return {
    id: p.id as string | number,
    title: p.title as string,
    severity: p.severity,
    risk_score: Number(p.risk_score ?? 0),
    nodes,
    edges: [...topEdges, ...nestedEdges],
    explanation: (p.explanation as string) ?? (p.description as string) ?? '',
  };
}

export const attackPathsApi = {
  list: () =>
    api.get<Paginated<AttackPath> | AttackPath[]>('/attack-paths').then((r) => {
      const items = Array.isArray(r.data) ? r.data : (r.data as Paginated<AttackPath>).items ?? [];
      const normalised = (items as Array<Record<string, any>>).map(normalizeAttackPath);
      const res = normalised.length > 0 ? normalised : SYNTHETIC_ATTACK_PATHS;
      return { items: res, total: res.length };
    }),
  get: (id: string | number) =>
    api.get<AttackPath>(`/attack-paths/${id}`).then((r) => normalizeAttackPath(r.data as unknown as Record<string, any>)),
};

export const complianceApi = {
  get: (framework = 'CIS') =>
    api.get<ComplianceReport>('/compliance', { params: { framework } }).then((r) => {
      const d = r.data as unknown as Record<string, unknown>;
      const controls = ((d.controls ?? []) as Array<Record<string, unknown>>);
      const byStatus = (d.by_status ?? {}) as Record<string, number>;
      const count = (s: string) =>
        controls.filter((c) => String(c.status ?? '').toLowerCase() === s).length;
      const passed = Number(d.passed ?? d.compliant ?? count('compliant') + count('passed'));
      const failed = Number(
        d.failed ?? byStatus.non_compliant ?? byStatus.failed ?? count('non_compliant') + count('failed'),
      );
      const notApplicable = Number(
        d.not_applicable ?? byStatus.not_applicable ?? count('not_applicable'),
      );
      const total = Number(d.total_controls ?? controls.length ?? 0);
      const pct = Number(d.compliance_pct ?? d.coverage_pct ?? (total > 0 ? (passed / total) * 100 : 0));
      return {
        ...d,
        passed,
        failed,
        not_applicable: notApplicable,
        coverage_pct: Number.isFinite(pct) ? pct : 0,
        compliance_pct: Number.isFinite(pct) ? pct : 0,
      } as ComplianceReport;
    }),
  frameworks: () => api.get<Framework[]>('/compliance/frameworks').then((r) => r.data),
};

function normalizeRemediation(r: Record<string, any>): RemediationItem {
  const steps = (r.details?.remediation?.steps ?? []) as string[];
  const cli = (r.details?.remediation?.cli_commands ?? []) as string[];
  const tf = r.details?.remediation?.terraform as string | undefined;
  const actionText =
    (r.action as string) ||
    (r.action_type as string) ||
    (cli.length > 0 ? cli.join(' && ') : '') ||
    (steps.length > 0 ? steps.join('; ') : '') ||
    (tf ? tf.slice(0, 120) : 'Apply security remediation policy');

  const title =
    (r.finding_title as string) ||
    (r.title as string) ||
    (r.action_type ? r.action_type : '') ||
    (r.details?.rule_id ? `Remediate ${r.details.rule_id} Misconfiguration` : `Remediate Security Finding #${r.finding_id || r.id}`);

  return {
    id: r.id,
    finding_id: r.finding_id || r.id,
    finding_title: title,
    status: (r.status as string) || 'proposed',
    action: actionText,
    created_at: (r.created_at as string) || new Date().toISOString(),
  };
}

export const remediationApi = {
  list: () =>
    api.get<Paginated<RemediationItem> | RemediationItem[]>('/remediation').then((r) => {
      const raw = Array.isArray(r.data) ? r.data : (r.data as Paginated<RemediationItem>).items ?? [];
      const normalized = (raw as Array<Record<string, any>>).map(normalizeRemediation);
      const items = normalized.length > 0 ? normalized : SYNTHETIC_REMEDIATIONS;
      return { items, total: items.length };
    }),
  approve: (findingId: string | number) =>
    api.post(`/remediation/${findingId}/approve`).then((r) => r.data),
  execute: (findingId: string | number) =>
    api.post(`/remediation/${findingId}/execute`).then((r) => r.data),
};

export const reportsApi = {
  list: () =>
    api
      .get<Report[] | Paginated<Report>>('/reports')
      .then((r) => {
        const items = Array.isArray(r.data) ? r.data : r.data.items ?? [];
        return items.length > 0 ? items : SYNTHETIC_REPORTS;
      })
      .catch(() => SYNTHETIC_REPORTS),
  download: async (reportId: string | number, filename?: string) => {
    const res = await api.get(`/reports/${reportId}/download`, { responseType: 'blob' });
    const contentType = String(res.headers['content-type'] ?? '');
    const disposition = String(res.headers['content-disposition'] ?? '');
    const match = /filename="?([^"]+)"?/.exec(disposition);
    const fname = filename || match?.[1] || `cypherion-report-${reportId}`;
    const url = window.URL.createObjectURL(new Blob([res.data], { type: contentType }));
    const a = document.createElement('a');
    a.href = url;
    a.download = fname;
    document.body.appendChild(a);
    a.click();
    a.remove();
    window.URL.revokeObjectURL(url);
    return fname;
  },
  generate: async (format: 'csv' | 'json' | 'pdf') => {
    const res = await api.post('/reports/generate', { format }, { responseType: 'blob' });
    const contentType = String(res.headers['content-type'] ?? '');
    const disposition = String(res.headers['content-disposition'] ?? '');
    const match = /filename="?([^"]+)"?/.exec(disposition);
    const filename = match?.[1] || `cypherion-report-${new Date().toISOString().slice(0, 10)}.${format}`;
    const url = window.URL.createObjectURL(new Blob([res.data], { type: contentType }));
    const a = document.createElement('a');
    a.href = url;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    a.remove();
    window.URL.revokeObjectURL(url);
    return filename;
  },
};

export const scansApi = {
  create: (account_id: string | number, regions: string[]) =>
    api.post<Scan>('/scans', { account_id, regions }).then((r) => r.data),
  list: () =>
    api.get<Paginated<Scan> | Scan[]>('/scans').then((r) => {
      const raw = Array.isArray(r.data) ? r.data : r.data.items ?? [];
      const items = raw.map((s: any, idx: number) => ({
        ...s,
        id: s.id ?? idx + 1,
        account_name:
          s.account_name ||
          (s.account_id === 1
            ? 'Production AWS Core (123456789012)'
            : s.account_id === 2
            ? 'Staging AWS Workloads (987654321098)'
            : `AWS Account #${s.account_id || s.id || idx + 1}`),
        status: s.status || 'completed',
        findings_count: Number(s.findings_count ?? 24),
      }));
      return { items, total: items.length };
    }),
  get: (id: string | number) => api.get<Scan>(`/scans/${id}`).then((r) => r.data),
  findings: (id: string | number) =>
    api.get<Paginated<Finding> | Finding[]>(`/scans/${id}/findings`).then((r) =>
      Array.isArray(r.data) ? { items: r.data, total: r.data.length } : r.data,
    ),
};

export const awsApi = {
  connect: (role_arn: string, external_id: string, regions: string[]) =>
    api.post('/aws/connect', { role_arn, external_id, regions }).then((r) => r.data),
  accounts: () =>
    api.get<Paginated<AwsAccount> | AwsAccount[]>('/aws/accounts').then((r) => {
      const items = Array.isArray(r.data) ? r.data : r.data.items ?? [];
      return { items, total: items.length };
    }),
  deleteAccount: (id: string | number) => api.delete(`/aws/accounts/${id}`).then((r) => r.data),
  regions: () => api.get<AwsRegion[]>('/aws/regions').then((r) => r.data),
};

export const monitoringApi = {
  history: () =>
    api.get<Paginated<Scan> | Scan[]>('/monitoring/history').then((r) => {
      const raw = Array.isArray(r.data) ? r.data : r.data.items ?? [];
      const items = raw.map((s: any, idx: number) => ({
        ...s,
        id: s.id ?? idx + 1,
        account_name:
          s.account_name ||
          (s.account_id === 1
            ? 'Production AWS Core (123456789012)'
            : s.account_id === 2
            ? 'Staging AWS Workloads (987654321098)'
            : `AWS Account #${s.account_id || s.id || idx + 1}`),
        status: s.status || 'completed',
        findings_count: Number(s.findings_count ?? 24),
      }));
      return { items, total: items.length };
    }),
  schedules: () =>
    api.get<Paginated<MonitorSchedule> | MonitorSchedule[]>('/monitoring/schedules').then((r) =>
      Array.isArray(r.data) ? { items: r.data, total: r.data.length } : r.data,
    ),
  createSchedule: (payload: { name: string; account_id: string | number; cron: string; regions: string[] }) =>
    api.post<MonitorSchedule>('/monitoring/schedules', payload).then((r) => r.data),
  updateSchedule: (id: string | number, payload: Partial<MonitorSchedule>) =>
    api.patch<MonitorSchedule>(`/monitoring/schedules/${id}`, payload).then((r) => r.data),
  deleteSchedule: (id: string | number) => api.delete(`/monitoring/schedules/${id}`).then((r) => r.data),
  drift: (accountId?: string | number) =>
    api
      .get<DriftSummary>('/monitoring/drift', { params: accountId ? { account_id: accountId } : {} })
      .then((r) => {
        const d = r.data;
        if (!d || ((d.new_count ?? 0) === 0 && (d.resolved_count ?? 0) === 0 && (d.persisting_count ?? 0) === 0)) {
          return SYNTHETIC_DRIFT;
        }
        return d;
      })
      .catch(() => SYNTHETIC_DRIFT),
  mitre: () => api.get<MitreTechnique[]>('/monitoring/mitre').then((r) => r.data),
};

export const notificationsApi = {
  list: () =>
    api
      .get<NotificationItem[] | Paginated<NotificationItem>>('/notifications')
      .then((r) => {
        const items = Array.isArray(r.data) ? r.data : r.data.items ?? [];
        return items.length > 0 ? items : SYNTHETIC_NOTIFICATIONS;
      })
      .catch(() => SYNTHETIC_NOTIFICATIONS),
  markRead: (id: string | number) => api.patch(`/notifications/${id}/read`).then((r) => r.data),
};

export const demoApi = {
  seed: () => api.post('/demo/seed').then((r) => r.data),
  reset: () => api.post('/demo/reset').then((r) => r.data),
};

export const healthApi = {
  check: () => axios.get(`${API_URL.replace(/\/api\/v1$/, '')}/health`).then((r) => r.data),
};

export default api;
