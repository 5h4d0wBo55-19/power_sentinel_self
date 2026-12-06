export interface AuthUser {
  id: number;
  email: string;
  name: string;
}

export interface PerformanceData {
  efficiency_score: number;
  lcp_ms: number;
  lcp_rating: "good" | "needs-improvement" | "poor";
  lcp_breakdown: {
    ttfb_ms: number;
    resource_load_ms: number;
    render_delay_ms: number;
  };
  tbt_ms: number;
  tbt_rating: "good" | "needs-improvement" | "poor";
  tbt_breakdown: {
    blocking_scripts: number;
    async_scripts: number;
    inline_script_kb: number;
    third_party_hosts: number;
  };
  si_ms: number;
  si_rating: "good" | "needs-improvement" | "poor";
  si_breakdown: {
    payload_kb: number;
    stylesheets: number;
    images: number;
    lazy_images: number;
    preload_hints: number;
  };
}

export interface SecurityFinding {
  category: string;
  title: string;
  severity: "critical" | "high" | "medium" | "low";
  recommendation: string;
}

export interface AIDiagnosis {
  engine: string;
  summary: string;
  root_cause: string;
  confidence: number;
  recommended_action: string;
  action_label: string;
  performance_diagnosis: string;
  lcp_fix: string;
  tbt_fix: string;
  si_fix: string;
  traffic_advisory: string;
  aiError?: string;
}

export interface TopologyNode {
  id: string;
  label: string;
  tier: string;
  x: number;
  y: number;
  status: string;
}

export interface TopologyData {
  root_node: string;
  blast_radius: string[];
  zscore: number;
  nodes: TopologyNode[];
  edges: [string, string][];
}

export interface IncidentRecord {
  id: number;
  code: string;
  target_url: string;
  fault_type: string | null;
  severity: string;
  phase: string;
  root_node: string;
  blast_radius: string[];
  ai_engine: string;
  diagnosis: AIDiagnosis;
  recommended_action: string;
  action_taken: string | null;
  verification_result: string | null;
  mttr_seconds: number | null;
  lcp_ms?: number;
  tbt_ms?: number;
  si_ms?: number;
  efficiency_score?: number;
  created_at: string;
  resolved_at?: string | null;
}

export interface LedgerEvent {
  id: number;
  event_time: string;
  tag: string;
  source_lang: string;
  target_url: string;
  message: string;
  severity: string;
}

export interface TrafficScanRecord {
  id: number;
  scanned_at: string;
  target_url: string;
  method: string;
  path: string;
  source_ip: string;
  verdict: "CLEAN" | "ADVISORY" | "SUSPICIOUS" | "BLOCKED";
  entropy: number;
  payload_bytes: number;
  findings: Array<{ rule?: string; title?: string; severity: string; detail?: string; recommendation?: string }>;
}

export interface SentinelStateResponse {
  target_url: string;
  target_mode: "edgecommerce" | "external";
  autonomous_mode: boolean;
  host: {
    engine: string;
    cpu_percent: number;
    memory_percent: number;
    memory_used_gb: number;
    memory_total_gb: number;
    load1: number;
  } | null;
  analysis: {
    ok: boolean;
    http_status: number;
    timings: {
      dns_ms: number;
      tcp_ms: number;
      tls_ms: number;
      ttfb_ms: number;
      download_ms: number;
      total_ms: number;
    };
    performance: PerformanceData;
    tls: {
      enabled: boolean;
      protocol: string;
      cipher: string | null;
    };
    headers: Record<string, string>;
    security_findings: SecurityFinding[];
    internal_service?: {
      status: string;
      active_fault: string | null;
      db_connections: string;
      circuit_breaker: boolean;
      memory_ballast_mb: number;
      request_count: number;
      error_count: number;
      components: Record<string, string>;
      logs: Array<{ timestamp: string; level: string; service: string; message: string }>;
    } | null;
  } | null;
  ai_diagnosis: AIDiagnosis | null;
  ai_error: string | null;
  topology: TopologyData | null;
  active_incident: IncidentRecord | null;
  series: {
    timestamps: string[];
    latency_ms: number[];
    lcp_ms: number[];
    tbt_ms: number[];
    si_ms: number[];
    efficiency_score: number[];
    cpu_percent: number[];
  };
  stats: {
    total_incidents: number;
    resolved_incidents: number;
    avg_mttr_seconds: number;
  };
  incidents: IncidentRecord[];
  events: LedgerEvent[];
  traffic_scans: TrafficScanRecord[];
  backends: Record<string, string>;
}
