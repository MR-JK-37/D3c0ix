import { useEffect, useState } from "react";
import { useQuery } from "@tanstack/react-query";
import {
  Activity,
  AlertTriangle,
  BarChart3,
  GitBranch,
  Layers,
  Radio,
  ShieldAlert,
} from "lucide-react";
import {
  API_BASE_URL,
  fetchCampaigns,
  fetchDecoysStatus,
  fetchDevices,
  fetchEnrichedSessions,
  fetchPs03Metrics,
  fetchRecentEvents,
  fetchSessionEvents,
  formatNs,
} from "./api";
import type { EventItem } from "./types";

type TabId = "overview" | "honeypot" | "sessions" | "campaigns" | "devices" | "metrics";

function severityBadgeClass(severity?: string): string {
  switch (severity) {
    case "critical":
      return "badge badge-critical";
    case "high":
      return "badge badge-high";
    case "medium":
      return "badge badge-medium";
    case "low":
      return "badge badge-low";
    default:
      return "badge badge-neutral";
  }
}

function DistributionBars({
  title,
  counts,
}: {
  title: string;
  counts: Record<string, number>;
}) {
  const entries = Object.entries(counts).sort((a, b) => b[1] - a[1]);
  const maxVal = Math.max(1, ...entries.map(([, v]) => v));

  return (
    <div className="panel">
      <div className="panel-header">
        <h3 className="panel-title">{title}</h3>
      </div>
      {entries.length === 0 ? (
        <p className="muted">No data recorded yet.</p>
      ) : (
        entries.map(([label, count]) => (
          <div className="bar-row" key={label}>
            <div className="bar-meta">
              <span>{label}</span>
              <span className="mono">{count}</span>
            </div>
            <div className="bar-track">
              <div
                className="bar-fill"
                style={{ width: `${Math.round((count / maxVal) * 100)}%` }}
              />
            </div>
          </div>
        ))
      )}
    </div>
  );
}

export default function App() {
  const [tab, setTab] = useState<TabId>("overview");
  const [selectedSessionId, setSelectedSessionId] = useState<string | null>(
    null
  );
  const [liveEvents, setLiveEvents] = useState<EventItem[]>([]);
  const [sseConnected, setSseConnected] = useState(false);

  const metricsQuery = useQuery({
    queryKey: ["ps03-metrics"],
    queryFn: fetchPs03Metrics,
  });

  const sessionsQuery = useQuery({
    queryKey: ["enriched-sessions"],
    queryFn: () => fetchEnrichedSessions(100),
  });

  const recentEventsQuery = useQuery({
    queryKey: ["recent-events"],
    queryFn: () => fetchRecentEvents(40),
  });

  const campaignsQuery = useQuery({
    queryKey: ["campaigns"],
    queryFn: () => fetchCampaigns(50),
  });

  const devicesQuery = useQuery({
    queryKey: ["devices"],
    queryFn: fetchDevices,
  });

  const decoysStatusQuery = useQuery({
    queryKey: ["decoys-status"],
    queryFn: fetchDecoysStatus,
  });

  const sessionEventsQuery = useQuery({
    queryKey: ["session-events", selectedSessionId],
    queryFn: () => fetchSessionEvents(selectedSessionId!),
    enabled: Boolean(selectedSessionId),
  });

  useEffect(() => {
    const source = new EventSource(`${API_BASE_URL}/events/stream`);
    source.onopen = () => setSseConnected(true);
    source.onerror = () => setSseConnected(false);
    source.addEventListener("decoy_event", (msg) => {
      try {
        const parsed = JSON.parse((msg as MessageEvent).data) as EventItem;
        setLiveEvents((prev) => {
          if (prev.some((e) => e.event_id === parsed.event_id)) return prev;
          return [parsed, ...prev].slice(0, 50);
        });
      } catch {
        // Ignore malformed SSE frames.
      }
    });
    return () => {
      source.close();
      setSseConnected(false);
    };
  }, []);

  const sessions = sessionsQuery.data ?? [];
  const metrics = metricsQuery.data;
  const campaigns = campaignsQuery.data?.items ?? [];
  const feedEvents =
    liveEvents.length > 0 ? liveEvents : (recentEventsQuery.data?.items ?? []);

  const novelSessions = sessions.filter(
    (s) => s.classification?.novelty?.previously_unseen
  );

  const selectedSession =
    sessions.find((s) => s.session.session_id === selectedSessionId) ??
    sessions[0] ??
    null;

  return (
    <div className="layout">
      <header className="topbar">
        <div className="brand">
          <ShieldAlert size={26} color="#38bdf8" />
          <div>
            <h1>D3c0ix Threat &amp; Behaviour Console</h1>
            <div className="brand-sub">
              <span
                className={`status-dot ${
                  sseConnected ? "status-live" : "status-wait"
                }`}
              />
              {sseConnected
                ? "Live SSE telemetry connected"
                : "Polling API telemetry"}
            </div>
          </div>
        </div>

        <nav className="tabs">
          <button
            className={`tab ${tab === "overview" ? "active" : ""}`}
            onClick={() => setTab("overview")}
          >
            <Activity size={15} /> Overview &amp; Feed
          </button>
          <button
            className={`tab ${tab === "honeypot" ? "active" : ""}`}
            onClick={() => setTab("honeypot")}
          >
            <ShieldAlert size={15} /> Honeypot Operations
          </button>
          <button
            className={`tab ${tab === "sessions" ? "active" : ""}`}
            onClick={() => setTab("sessions")}
          >
            <Layers size={15} /> Sessions &amp; Replay
          </button>
          <button
            className={`tab ${tab === "campaigns" ? "active" : ""}`}
            onClick={() => setTab("campaigns")}
          >
            <GitBranch size={15} /> Campaigns
          </button>
          <button
            className={`tab ${tab === "devices" ? "active" : ""}`}
            onClick={() => setTab("devices")}
          >
            <Layers size={15} /> Devices
          </button>
          <button
            className={`tab ${tab === "metrics" ? "active" : ""}`}
            onClick={() => setTab("metrics")}
          >
            <BarChart3 size={15} /> PS03 Metrics
          </button>
        </nav>
      </header>

      <section className="kpi-grid">
        <div className="kpi-card">
          <div className="kpi-label">Total Sessions</div>
          <div className="kpi-value">{metrics?.total_sessions ?? 0}</div>
        </div>
        <div className="kpi-card">
          <div className="kpi-label">Total Events</div>
          <div className="kpi-value">{metrics?.total_events ?? 0}</div>
        </div>
        <div className="kpi-card">
          <div className="kpi-label">Honeytoken Alarms</div>
          <div className="kpi-value" style={{ color: "var(--critical)" }}>
            {metrics?.honeytoken_events ?? 0}
          </div>
        </div>
        <div className="kpi-card">
          <div className="kpi-label">Novelty Alerts</div>
          <div className="kpi-value" style={{ color: "var(--novel)" }}>
            {metrics?.novel_sessions ?? 0}
          </div>
        </div>
        <div className="kpi-card">
          <div className="kpi-label">Campaign Clusters</div>
          <div className="kpi-value">{metrics?.total_campaigns ?? 0}</div>
        </div>
        <div className="kpi-card">
          <div className="kpi-label">Avg Ingest Latency</div>
          <div className="kpi-value">
            {(metrics?.average_ingest_latency_ms ?? 0).toFixed(1)} ms
          </div>
        </div>
      </section>

      {tab === "overview" && (
        <div className="grid-2">
          <div className="panel">
            <div className="panel-header">
              <h3 className="panel-title">
                <Radio size={16} color="#38bdf8" /> Live Attack &amp; Interaction
                Feed
              </h3>
              <span className="muted mono">{feedEvents.length} shown</span>
            </div>
            <div className="feed-list">
              {feedEvents.length === 0 ? (
                <p className="muted">
                  Waiting for decoy interactions. Run simulators or hit a decoy
                  service.
                </p>
              ) : (
                feedEvents.map((ev) => {
                  const isHoney = ev.labels?.honeytoken_used === "true";
                  return (
                    <div className="feed-item" key={ev.event_id}>
                      <div className="feed-top">
                        <span>
                          <span className="badge badge-neutral">
                            {ev.service}
                          </span>{" "}
                          <strong>{ev.action}</strong>{" "}
                          <span className="mono muted">{ev.target}</span>
                        </span>
                        <span className="mono muted">{formatNs(ev.ts_ns)}</span>
                      </div>
                      <div className="muted mono">
                        src={ev.source} | session={ev.session_id.slice(0, 18)}…
                        {isHoney && (
                          <span
                            className="badge badge-critical"
                            style={{ marginLeft: 8 }}
                          >
                            HONEYTOKEN
                          </span>
                        )}
                      </div>
                      {ev.payload_preview && (
                        <div className="mono" style={{ marginTop: 4 }}>
                          {ev.payload_preview}
                        </div>
                      )}
                    </div>
                  );
                })
              )}
            </div>
          </div>

          <div>
            <DistributionBars
              title="Attack Category Distribution"
              counts={metrics?.attack_category_counts ?? {}}
            />
            <DistributionBars
              title="Risk Band Distribution"
              counts={metrics?.risk_band_counts ?? {}}
            />
            <div className="panel">
              <div className="panel-header">
                <h3 className="panel-title">
                  <AlertTriangle size={16} color="#c084fc" /> Novelty Alerts
                  (Previously Unseen)
                </h3>
              </div>
              {novelSessions.length === 0 ? (
                <p className="muted">No previously-unseen sessions flagged.</p>
              ) : (
                novelSessions.slice(0, 6).map((item) => (
                  <div className="feed-item" key={item.session.session_id}>
                    <div className="feed-top">
                      <span className="mono">
                        {item.session.session_id.slice(0, 22)}…
                      </span>
                      <span className="badge badge-novel">Novel</span>
                    </div>
                    <div className="muted mono">
                      features:{" "}
                      {(
                        item.classification?.novelty
                          ?.top_contributing_features ?? []
                      ).join(", ") || "—"}
                    </div>
                  </div>
                ))
              )}
            </div>
          </div>
        </div>
      )}

      {tab === "honeypot" && (
        <div className="panel">
          <div className="panel-header">
            <h3 className="panel-title">
              Cloud Decoy Twin — Honeypot Operations
            </h3>
            <span className="muted mono">
              {(decoysStatusQuery.data?.services ?? []).length} services
            </span>
          </div>
          <table>
            <thead>
              <tr>
                <th>Service</th>
                <th>Description</th>
                <th>Listener</th>
                <th>Status</th>
                <th>Events Processed</th>
                <th>Last Event</th>
              </tr>
            </thead>
            <tbody>
              {(decoysStatusQuery.data?.services ?? []).map((svc) => (
                <tr key={svc.service}>
                  <td>
                    <strong>{svc.service}</strong>
                  </td>
                  <td>{svc.description}</td>
                  <td className="mono">
                    {svc.host}:{svc.port}
                  </td>
                  <td>
                    <span
                      className={
                        svc.reachable
                          ? "badge badge-low"
                          : "badge badge-medium"
                      }
                    >
                      {svc.status}
                    </span>
                  </td>
                  <td className="mono">{svc.events_processed}</td>
                  <td className="mono">{formatNs(svc.last_event_ts_ns)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}

      {tab === "sessions" && (
        <div className="grid-2">
          <div className="panel">
            <div className="panel-header">
              <h3 className="panel-title">Captured Sessions</h3>
              <span className="muted mono">{sessions.length} loaded</span>
            </div>
            <table>
              <thead>
                <tr>
                  <th>Session</th>
                  <th>Services</th>
                  <th>Category</th>
                  <th>Risk</th>
                  <th>Events</th>
                </tr>
              </thead>
              <tbody>
                {sessions.map((item) => {
                  const sid = item.session.session_id;
                  const isSel = selectedSession?.session.session_id === sid;
                  return (
                    <tr
                      key={sid}
                      className={`clickable ${isSel ? "selected" : ""}`}
                      onClick={() => setSelectedSessionId(sid)}
                    >
                      <td className="mono">{sid.slice(0, 18)}…</td>
                      <td className="mono">
                        {item.session.service_set.join(", ")}
                      </td>
                      <td>{item.classification?.attack_type ?? "pending"}</td>
                      <td>
                        <span
                          className={severityBadgeClass(
                            item.risk_score?.severity
                          )}
                        >
                          {item.risk_score
                            ? `${item.risk_score.score.toFixed(0)} (${item.risk_score.severity})`
                            : "—"}
                        </span>
                      </td>
                      <td className="mono">{item.session.event_count}</td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>

          <div className="panel">
            <div className="panel-header">
              <h3 className="panel-title">Session Timeline Replay</h3>
            </div>
            {!selectedSession ? (
              <p className="muted">Select a session to inspect its timeline.</p>
            ) : (
              <>
                <div className="feed-item" style={{ marginBottom: 12 }}>
                  <div className="mono">
                    <strong>ID:</strong> {selectedSession.session.session_id}
                  </div>
                  <div className="mono muted">
                    source={selectedSession.session.source} | campaign=
                    {selectedSession.session.campaign_id ?? "noise/none"}
                  </div>
                  <div style={{ marginTop: 6 }}>
                    Rules:{" "}
                    <span className="mono">
                      {(
                        selectedSession.classification?.rule_hits
                          ?.matched_rule_ids ?? []
                      ).join(", ") || "none"}
                    </span>
                  </div>
                  {selectedSession.risk_score?.contributing_factors
                    ?.top_contributors && (
                    <div className="muted mono" style={{ marginTop: 4 }}>
                      Top risk factors:{" "}
                      {selectedSession.risk_score.contributing_factors.top_contributors
                        .map((c) => `${c.name}=${c.value.toFixed(1)}`)
                        .join(", ")}
                    </div>
                  )}
                </div>

                <div className="feed-list">
                  {(sessionEventsQuery.data?.items ?? []).map((ev) => (
                    <div className="feed-item" key={ev.event_id}>
                      <div className="feed-top">
                        <span>
                          <span className="badge badge-neutral">
                            {ev.service}
                          </span>{" "}
                          <strong>{ev.action}</strong>{" "}
                          <span className="mono">{ev.target}</span>
                        </span>
                        <span className="mono muted">{formatNs(ev.ts_ns)}</span>
                      </div>
                      {ev.payload_preview && (
                        <div className="mono muted">{ev.payload_preview}</div>
                      )}
                    </div>
                  ))}
                </div>
              </>
            )}
          </div>
        </div>
      )}

      {tab === "campaigns" && (
        <div className="panel">
          <div className="panel-header">
            <h3 className="panel-title">
              Cross-Session Campaign Clusters (HDBSCAN)
            </h3>
            <span className="muted mono">{campaigns.length} campaigns</span>
          </div>
          {campaigns.length === 0 ? (
            <p className="muted">No campaign clusters formed yet.</p>
          ) : (
            <table>
              <thead>
                <tr>
                  <th>Name</th>
                  <th>Sessions</th>
                  <th>First Seen</th>
                  <th>Last Seen</th>
                  <th>Novelty</th>
                </tr>
              </thead>
              <tbody>
                {campaigns.map((c) => (
                  <tr key={c.campaign_id}>
                    <td>
                      <strong>{c.name}</strong>
                    </td>
                    <td className="mono">{c.session_ids.length}</td>
                    <td className="mono">{formatNs(c.first_seen_ts_ns)}</td>
                    <td className="mono">{formatNs(c.last_seen_ts_ns)}</td>
                    <td>
                      {c.novelty_flag ? (
                        <span className="badge badge-novel">Novel</span>
                      ) : (
                        <span className="badge badge-neutral">Known</span>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </div>
      )}

      {tab === "devices" && (
        <div className="panel">
          <div className="panel-header">
            <h3 className="panel-title">Registered Android Guard Devices</h3>
            <span className="muted mono">
              {(devicesQuery.data ?? []).length} devices
            </span>
          </div>
          {(devicesQuery.data ?? []).length === 0 ? (
            <p className="muted">
              No Android Guard devices registered yet.
            </p>
          ) : (
            <table>
              <thead>
                <tr>
                  <th>Device Name</th>
                  <th>Android</th>
                  <th>Privilege Tier</th>
                  <th>Response Mode</th>
                  <th>Registered</th>
                </tr>
              </thead>
              <tbody>
                {(devicesQuery.data ?? []).map((d) => (
                  <tr key={d.device_id}>
                    <td>
                      <strong>{d.device_name}</strong>
                    </td>
                    <td className="mono">{d.android_version || "—"}</td>
                    <td className="mono">Tier {d.privilege_tier}</td>
                    <td>{d.response_mode}</td>
                    <td className="mono">{formatNs(d.registered_ts_ns)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </div>
      )}

      {tab === "metrics" && (
        <div className="grid-2">
          <div className="panel">
            <div className="panel-header">
              <h3 className="panel-title">Live PS03 Platform Telemetry</h3>
            </div>
            <table>
              <tbody>
                <tr>
                  <td>Total Events Captured</td>
                  <td className="mono">{metrics?.total_events ?? 0}</td>
                </tr>
                <tr>
                  <td>Total Sessions</td>
                  <td className="mono">{metrics?.total_sessions ?? 0}</td>
                </tr>
                <tr>
                  <td>Classified Sessions</td>
                  <td className="mono">{metrics?.classified_sessions ?? 0}</td>
                </tr>
                <tr>
                  <td>Average Ingest Latency</td>
                  <td className="mono">
                    {(metrics?.average_ingest_latency_ms ?? 0).toFixed(2)} ms
                  </td>
                </tr>
                <tr>
                  <td>Observed Throughput</td>
                  <td className="mono">
                    {(metrics?.processing_throughput_eps ?? 0).toFixed(2)}{" "}
                    events/sec
                  </td>
                </tr>
                <tr>
                  <td>Honeytoken Events</td>
                  <td className="mono">{metrics?.honeytoken_events ?? 0}</td>
                </tr>
                <tr>
                  <td>Novel / Previously Unseen Sessions</td>
                  <td className="mono">{metrics?.novel_sessions ?? 0}</td>
                </tr>
              </tbody>
            </table>
          </div>
          <DistributionBars
            title="Events by Decoy Service"
            counts={metrics?.service_event_counts ?? {}}
          />
        </div>
      )}
    </div>
  );
}

