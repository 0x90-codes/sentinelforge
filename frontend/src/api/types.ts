export type Severity = "critical" | "high" | "medium" | "low" | "info";
export type Confidence = "high" | "medium" | "low";
export type Verification = "confirmed" | "potential" | "informational";
export type FindingStatus =
  | "open"
  | "confirmed"
  | "accepted_risk"
  | "false_positive"
  | "resolved";
export type AssessmentStatus =
  | "queued"
  | "running"
  | "completed"
  | "failed"
  | "cancelled";

export interface Page<T> {
  items: T[];
  total: number;
  limit: number;
  offset: number;
}

export interface Target {
  id: string;
  name: string;
  base_url: string;
  host: string;
  kind: "local" | "private" | "external";
  allowed_hosts: string[];
  authorization_reference: string | null;
  authorized_by: string | null;
  authorization_note: string | null;
  authorized_at: string | null;
  authorization_confirmed: boolean;
  allow_insecure_tls: boolean;
  is_active: boolean;
  created_at: string;
  updated_at: string;
  assessment_count: number;
  open_findings: number;
  scope_status: "authorized" | "needs_authorization" | "lab";
}

export interface Assessment {
  id: string;
  target_id: string;
  target_name: string;
  target_kind: string;
  name: string;
  status: AssessmentStatus;
  profile: string;
  plugin_ids: string[];
  baseline_id: string | null;
  summary: {
    stage?: string;
    total?: number;
    risk_score?: number;
    by_severity?: Record<Severity, number>;
    pages?: number;
    endpoints?: number;
    requests?: number;
    duration_ms?: number;
    technologies?: string[];
    [key: string]: unknown;
  };
  request_count: number;
  finding_count: number;
  error: string | null;
  created_at: string;
  started_at: string | null;
  finished_at: string | null;
}

export interface DiffItem {
  kind: "new" | "resolved" | "recurring" | "persisting" | "changed";
  finding_id: string;
  fingerprint: string;
  title: string;
  severity: Severity;
  confidence: Confidence;
  verification: Verification;
  endpoint: string;
  status: FindingStatus;
  first_seen: string;
  last_seen: string;
  previous_severity?: Severity | null;
  previous_confidence?: Confidence | null;
}

export interface Diff {
  mode: "initial" | "comparison";
  baseline_id: string | null;
  baseline_name: string | null;
  baseline_finished_at: string | null;
  counts: Record<"new" | "resolved" | "recurring" | "persisting" | "changed", number>;
  new: DiffItem[];
  resolved: DiffItem[];
  recurring: DiffItem[];
  persisting: DiffItem[];
  changed: DiffItem[];
  severity_delta: Record<Severity, number>;
  note?: string | null;
}

export interface PluginRun {
  id: string;
  plugin_id: string;
  plugin_version: string;
  status: "success" | "failed" | "timed_out" | "skipped" | "pending";
  error: string | null;
  notes: string[];
  findings_count: number;
  requests_count: number;
  duration_ms: number | null;
  started_at: string | null;
  finished_at: string | null;
}

export interface Endpoint {
  url: string;
  path: string;
  method: string;
  status_code: number | null;
  content_type: string | null;
  content_length: number | null;
  server: string | null;
  title: string | null;
  technologies: string[];
  depth: number;
  discovered_from: string | null;
}

export interface AssessmentDetail extends Assessment {
  diff: Diff | null;
  plugin_runs: PluginRun[];
  endpoint_count: number;
  settings_snapshot: Record<string, unknown>;
}

export interface FindingSummary {
  id: string;
  target_id: string;
  title: string;
  category: string;
  severity: Severity;
  confidence: Confidence;
  verification: Verification;
  status: FindingStatus;
  endpoint: string;
  plugin_id: string;
  first_seen: string;
  last_seen: string;
  seen_count: number;
}

export interface EvidenceValue {
  [key: string]: unknown;
}

export interface Finding extends FindingSummary {
  fingerprint: string;
  plugin_id: string;
  asset: string;
  description: string;
  evidence: EvidenceValue;
  reproduction: string;
  remediation: string;
  references: string[];
  status_note: string | null;
  resolved_at: string | null;
  last_assessment_id: string | null;
}

export interface Occurrence {
  assessment_id: string;
  assessment_name: string | null;
  observed_at: string;
  severity: Severity;
  confidence: Confidence;
  verification: Verification;
}

export interface FindingEvent {
  id: string;
  assessment_id: string | null;
  event_type: string;
  detail: Record<string, unknown>;
  created_at: string;
}

export interface FindingDetail extends Finding {
  occurrences: Occurrence[];
  events: FindingEvent[];
  target_name: string | null;
}

export interface Report {
  id: string;
  assessment_id: string;
  assessment_name: string | null;
  format: "json" | "markdown" | "html";
  filename: string;
  size_bytes: number;
  created_at: string;
  download_url: string | null;
}

export interface DashboardTotals {
  targets: number;
  assessments: number;
  completed_assessments: number;
  active_assessments: number;
  open_findings: number;
  total_findings: number;
  open_by_severity: Record<Severity, number>;
  risk_score: number;
}

export interface TrendPoint {
  assessment_id: string;
  name: string;
  finished_at: string | null;
  total: number;
  by_severity: Record<Severity, number>;
  risk_score: number;
}

export interface RecentChange {
  assessment_id: string;
  assessment_name: string;
  target_name: string;
  finished_at: string | null;
  new: number;
  resolved: number;
  recurring: number;
  changed: number;
  baseline_name: string | null;
}

export interface DashboardTarget {
  id: string;
  name: string;
  base_url: string;
  kind: string;
  is_active: boolean;
  assessment_count: number;
  open_findings: number;
  last_assessment_at: string | null;
}

export interface DashboardRecentAssessment {
  id: string;
  name: string;
  target_id: string;
  target_name: string;
  status: AssessmentStatus;
  created_at: string;
  finished_at: string | null;
  finding_count: number;
  risk_score: number;
  by_severity: Record<Severity, number>;
}

export interface DashboardRecentFinding {
  id: string;
  title: string;
  severity: Severity;
  confidence: Confidence;
  verification: Verification;
  status: FindingStatus;
  target_id: string;
  endpoint: string;
  last_seen: string;
}

export interface DashboardSummary {
  totals: DashboardTotals;
  severity_distribution: Record<Severity, number>;
  verification_distribution: Record<Verification, number>;
  recent_assessments: DashboardRecentAssessment[];
  recent_findings: DashboardRecentFinding[];
  trend: TrendPoint[];
  recent_changes: RecentChange[];
  targets: DashboardTarget[];
}

export interface PluginInfo {
  id: string;
  name: string;
  version: string;
  description: string;
  category: string;
  author: string;
  documentation: string;
  requires: string[];
  safe_methods: string[];
}

export interface LimitsInfo {
  max_requests_per_assessment: number;
  requests_per_second: number;
  request_timeout_seconds: number;
  max_response_bytes: number;
  max_pages: number;
  max_discovery_depth: number;
  max_redirects: number;
  plugin_timeout_seconds: number;
  assessment_timeout_seconds: number;
  allow_private_targets: boolean;
  osv_enabled: boolean;
}

export interface SystemInfo {
  name: string;
  version: string;
  auth_enabled: boolean;
  data_dir: string;
  database_backend: string;
  limits: LimitsInfo;
  plugins: PluginInfo[];
}

export interface AuditEvent {
  id: string;
  created_at: string;
  actor: string;
  action: string;
  object_type: string;
  object_id: string | null;
  detail: Record<string, unknown>;
  source_ip: string | null;
}

export interface Health {
  status: string;
  version: string;
  database: string;
}
