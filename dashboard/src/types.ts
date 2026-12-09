export interface SessionItem {
  session_id: string;
  source: string;
  first_seen_ts_ns: number;
  last_seen_ts_ns: number;
  service_set: string[];
  event_count: number;
  status: string;
  campaign_id: string | null;
}

export interface EventItem {
  event_id: string;
  schema_version: number;
  ts_ns: number;
  session_id: string;
  source: string;
  service: string;
  action: string;
  target: string;
  payload_hash: string;
  payload_preview: string;
  features: Record<string, unknown>;
  labels: Record<string, unknown>;
  ingest_latency_ms: number;
}

export interface RiskContributor {
  name: string;
  value: number;
  detail?: string;
}

export interface RiskScoreItem {
  risk_score_id: string;
  session_id: string;
  score: number;
  severity: "low" | "medium" | "high" | "critical" | string;
  contributing_factors: {
    top_contributors?: RiskContributor[];
    [key: string]: unknown;
  };
  created_ts_ns: number;
}

export interface NoveltyInfo {
  anomaly_score?: number;
  is_novel?: boolean;
  previously_unseen?: boolean;
  top_contributing_features?: string[];
  scored_ts_ns?: number;
}

export interface ClassificationItem {
  classification_id: string;
  session_id: string;
  attack_type: string;
  confidence: number;
  rule_hits: {
    matched_rule_ids?: string[];
    [key: string]: unknown;
  };
  model_version: string;
  created_ts_ns: number;
  novelty: NoveltyInfo;
}

export interface EnrichedSession {
  session: SessionItem;
  classification: ClassificationItem | null;
  risk_score: RiskScoreItem | null;
}

export interface CampaignItem {
  campaign_id: string;
  name: string;
  session_ids: string[];
  first_seen_ts_ns: number;
  last_seen_ts_ns: number;
  pattern_summary: Record<string, unknown>;
  novelty_flag: boolean;
}

export interface Ps03Metrics {
  window_start_ts_ns: number;
  window_end_ts_ns: number;
  total_sessions: number;
  classified_sessions: number;
  total_events: number;
  total_campaigns: number;
  novel_sessions: number;
  honeytoken_events: number;
  average_ingest_latency_ms: number;
  processing_throughput_eps: number;
  risk_band_counts: Record<string, number>;
  attack_category_counts: Record<string, number>;
  service_event_counts: Record<string, number>;
}


export interface DeviceItem {
  device_id: string;
  device_name: string;
  android_version: string;
  privilege_tier: number;
  response_mode: string;
  registered_ts_ns: number;
}

export interface DecoyServiceStatus {
  service: string;
  description: string;
  host: string;
  port: number;
  status: string;
  reachable: boolean;
  events_processed: number;
  last_event_ts_ns: number;
  detail: string;
}

export interface DecoysStatusResponse {
  checked_at_ns: number;
  services: DecoyServiceStatus[];
}
