export type Severity = 'critical' | 'high' | 'medium' | 'low';
export type FindingStatus = 'open' | 'acknowledged' | 'resolved' | 'suppressed';
export type Mode = 'demo' | 'live';

export interface User {
  id: string | number;
  email: string;
  full_name: string;
  role: string;
  is_active?: boolean;
  created_at?: string;
}

export interface AuthTokens {
  access_token: string;
  refresh_token: string;
  token_type: string;
}

export interface SeverityCounts {
  critical: number;
  high: number;
  medium: number;
  low: number;
}

export interface ServiceCount {
  service: string;
  count: number;
}

export interface PosturePoint {
  date: string;
  score: number;
}

export interface RecentScan {
  id: string | number;
  account_name: string;
  status: string;
  started_at: string;
  findings_count: number;
}

export interface RiskyResource {
  id: string | number;
  name: string;
  service: string;
  risk_score: number;
}

export interface DashboardOverview {
  security_score: number;
  accounts_count: number;
  assets_count: number;
  findings_count: number;
  critical_count: number;
  compliance_pct: number;
  findings_by_severity: SeverityCounts;
  findings_by_service: ServiceCount[];
  posture_history: PosturePoint[];
  recent_scans: RecentScan[];
  top_risky_resources: RiskyResource[];
  remediation_progress: { fixed: number; total: number };
  mode: Mode;
}

export interface Asset {
  id: string | number;
  account_id?: string | number;
  service: string;
  resource_type?: string;
  name: string;
  arn: string;
  region: string;
  risk_score: number;
  created_at: string;
  details?: Record<string, unknown>;
}

export interface RemediationInfo {
  steps: string[];
  cli_commands: string[];
  terraform: string;
}

export interface Finding {
  id: string | number;
  rule_id: string;
  title: string;
  service: string;
  severity: Severity;
  risk_score: number;
  status: FindingStatus;
  resource_id: string | number;
  resource_name: string;
  evidence?: Record<string, unknown> | string;
  description?: string;
  cis_control: string;
  cis_verified?: boolean;
  remediation?: RemediationInfo;
  source?: string;
  created_at: string;
  mitre_techniques?: string[];
  details?: Record<string, unknown>;
}

export interface RiskOverview {
  overall_score: number;
  findings_by_severity: SeverityCounts;
  findings_by_service: ServiceCount[];
  top_risky_resources: RiskyResource[];
  score_explanation: string;
}

export interface AttackPathNode {
  id: string;
  label: string;
  type: string;
  role: 'entry' | 'intermediate' | 'target' | string;
}

export interface AttackPathEdge {
  from: string;
  to: string;
  label: string;
}

export interface AttackPath {
  id: string | number;
  title: string;
  severity: Severity;
  risk_score: number;
  nodes: AttackPathNode[];
  edges: AttackPathEdge[];
  explanation: string;
}

export interface ComplianceControl {
  id: string | number;
  control_id: string;
  title: string;
  framework: string;
  status: 'passed' | 'failed' | 'not_applicable' | string;
  description: string;
  recommendation: string;
  verified?: boolean;
}

export interface ComplianceReport {
  framework: string;
  total_controls: number;
  passed: number;
  failed: number;
  not_applicable: number;
  coverage_pct: number;
  compliance_pct: number;
  controls: ComplianceControl[];
}

export interface Framework {
  id: string;
  name: string;
  version: string;
}

export interface RemediationItem {
  id: string | number;
  finding_id: string | number;
  finding_title: string;
  status: string;
  action: string;
  created_at: string;
}

export interface Report {
  id: string | number;
  name?: string;
  format: string;
  created_at: string;
  findings_count: number;
}

export interface Scan {
  id: string | number;
  account_id?: string | number;
  account_name?: string;
  status: string;
  regions?: string[];
  started_at?: string;
  finished_at?: string;
  findings_count?: number;
}

export interface AwsAccount {
  id: string | number;
  account_id?: string;
  name?: string;
  role_arn?: string;
  regions?: string[];
  created_at?: string;
}

export interface AwsRegion {
  code: string;
  name: string;
}

export interface MonitorSchedule {
  id: string | number;
  name: string;
  account_id: string | number;
  cron: string;
  regions: string[];
  enabled?: boolean;
  created_at?: string;
}

export interface DriftFindingItem {
  id?: string | number;
  finding_id?: string | number;
  title?: string;
  resource_name?: string;
  service?: string;
  severity?: Severity | string;
  rule_id?: string;
}

export interface DriftSummary {
  latest_scan_id?: string | number;
  previous_scan_id?: string | number;
  new_count?: number;
  resolved_count?: number;
  persisting_count?: number;
  new?: DriftFindingItem[];
  resolved?: DriftFindingItem[];
  persisting?: DriftFindingItem[];
  new_findings?: DriftFindingItem[];
  resolved_findings?: DriftFindingItem[];
  persisting_findings?: DriftFindingItem[];
  detail?: string;
}

export interface MitreTechnique {
  id: string;
  name: string;
  tactic: string;
  description: string;
  mapped_rules?: string[];
}

export interface NotificationItem {
  id: string | number;
  title: string;
  message: string;
  severity?: Severity | string;
  type?: string;
  is_read: boolean;
  created_at: string;
}

export interface Paginated<T> {
  items: T[];
  total: number;
}

export interface ApiError {
  detail: string;
}
