export type Severity = "critical" | "high" | "medium" | "low" | "informational";

export interface User {
  id: string;
  name: string;
  email: string;
  email_notifications: boolean;
  high_severity_alerts: boolean;
  medium_severity_alerts: boolean;
  certificate_alerts: boolean;
  in_app_notifications: boolean;
  scan_complete_emails?: boolean;
  digest_emails?: boolean;
  digest_frequency?: "daily" | "weekly" | "off";
  nudge_emails?: boolean;
  created_at: string;
}

export interface Website {
  id: string;
  user_id: string;
  url: string;
  domain: string;
  name: string;
  monitoring_enabled: boolean;
  monitoring_interval: number;
  notify_on_critical?: boolean;
  last_scan_at: string | null;
  next_scan_at: string | null;
  current_score: number | null;
  status: string;
  demo_key: string | null;
  tls_expires_at?: string | null;
  tls_days_remaining?: number | null;
  last_uptime_ok?: boolean | null;
  stack_hints?: string | null;
  created_at: string;
  updated_at: string;
  open_issues: number;
  resolved_issues: number;
}

export interface BulkImportResult {
  added: Array<{
    row: number;
    website_id: string;
    url: string;
    name: string;
    monitoring_interval: number;
    notify_on_critical: boolean;
    scan_queued: boolean;
  }>;
  skipped: Array<{ row: number; url: string; reason: string }>;
  failed: Array<{ row: number; url: string; reason: string }>;
  total_rows: number;
  limit: number;
  current_count: number;
}

export interface Vulnerability {
  id: string;
  scan_id: string;
  title: string;
  category: string;
  severity: Severity;
  description: string;
  evidence: string;
  recommendation: string;
  impact: string;
  affected_component: string;
  fingerprint: string;
  status: string;
  created_at: string;
  ai_analysis?: AiAnalysis | null;
}

export interface Scan {
  id: string;
  website_id: string | null;
  user_id: string | null;
  url: string;
  score: number | null;
  grade: string | null;
  scan_type: string;
  started_at: string;
  completed_at: string | null;
  status: string;
  scanner_version: string;
  progress_step: number;
  progress_message: string;
  error_message: string | null;
  vulnerability_count: number;
  severity_counts: Record<string, number>;
  vulnerabilities: Vulnerability[];
}

export interface AlertItem {
  id: string;
  user_id: string;
  website_id: string | null;
  vulnerability_id: string | null;
  title: string;
  message: string;
  severity: Severity;
  alert_type: string;
  is_read: boolean;
  email_sent: boolean;
  action_status?: "open" | "acknowledged" | "snoozed" | "fixing";
  snoozed_until?: string | null;
  actioned_at?: string | null;
  created_at: string;
  website_name?: string | null;
}

export interface AiAnalysis {
  id: string;
  explanation: string;
  impact: string;
  remediation: string;
  code_example: string;
  summary: string;
  root_cause: string;
  verification_steps: string;
  source: string;
  generated_at: string;
  fallback_notice?: string | null;
}

export interface Comparison {
  id: string;
  website_id: string;
  previous_scan_id: string;
  current_scan_id: string;
  new_findings: Array<Record<string, string>>;
  resolved_findings: Array<Record<string, string>>;
  changed_findings: Array<Record<string, string>>;
  score_change: number;
  created_at: string;
  previous_score: number | null;
  current_score: number | null;
}

export interface Dashboard {
  websites: number;
  active_monitoring: number;
  open_vulnerabilities: number;
  unread_alerts: number;
  average_score: number | null;
  severity_counts: Record<string, number>;
  recent_scans: Array<Record<string, unknown>>;
  recent_vulnerabilities: Array<Record<string, unknown>>;
  recent_alerts: AlertItem[];
  monitored_websites: Website[];
  score_history: Array<{ date: string; score: number; url: string }>;
  worker_available: boolean;
  tls_expiry: Array<{
    website_id: string;
    name: string;
    domain: string;
    tls_expires_at: string | null;
    tls_days_remaining: number | null;
  }>;
  uptime: Array<{
    website_id: string;
    name: string;
    domain: string;
    last_uptime_ok: boolean | null;
    status: string;
    last_scan_at: string | null;
    next_scan_at: string | null;
  }>;
}

export interface SubdomainHit {
  hostname: string;
  scannable: boolean;
  block_reason?: string | null;
}

export interface SubdomainDiscovery {
  domain: string;
  count: number;
  subdomains: SubdomainHit[];
}

export interface ThirdPartyIssue {
  title: string;
  severity: string;
  description: string;
  evidence: string;
  impact: string;
  recommendation: string;
}

export interface ThirdPartyDomainRisk {
  domain: string;
  category: string;
  observed_host: string;
  occurrence_count: number;
  risk_level: string;
  https_enforced: boolean | null;
  tls_valid: boolean | null;
  hsts_present: boolean | null;
  breach_flag: boolean | null;
  last_checked_at: string | null;
  issues: ThirdPartyIssue[];
}

export interface ThirdPartyRisk {
  website_id: string;
  scan_id: string | null;
  primary_score: number | null;
  status: string;
  detected_count: number;
  assessed_count: number;
  vendor_risk_score: number | null;
  risk_level: string;
  combined_exposure: string;
  breakdown: {
    assessed_count: number;
    unknown_count: number;
    contributions: Array<{ domain: string; category: string; contribution: number }>;
  };
  ai_summary: string | null;
  domains: ThirdPartyDomainRisk[];
}

export interface CoachSession {
  scan_id: string;
  score: number | null;
  grade: string | null;
  open_count: number;
  priority_vulnerability_id: string | null;
  priority_title: string | null;
  priority_severity: string | null;
  plain_intro: string;
  steps: Array<{ index: number; title: string; body: string; cta?: string | null }>;
  source: string;
  fallback_notice?: string | null;
}

export interface ExplainSimple {
  plain_summary: string;
  why_it_matters: string;
  what_to_do: string;
  source: string;
  fallback_notice?: string | null;
}
