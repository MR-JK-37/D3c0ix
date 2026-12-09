import { useEffect, useState } from "react";
import { apiGet, apiPost, uploadSample } from "./api";

type PageId =
  | "overview" | "live" | "decoys" | "sessions" | "replay" | "behaviour"
  | "classification" | "risk" | "correlation" | "payloads" | "malware"
  | "android-rat" | "re" | "devices" | "containment" | "quarantine"
  | "remediation" | "threat-intel" | "notifications" | "audit" | "health" | "config";

const NAV_GROUPS: { group: string; items: { id: PageId; label: string }[] }[] = [
  {
    group: "Deception & Honeypot",
    items: [
      { id: "overview", label: "1. Overview" },
      { id: "live", label: "2. Honeypot Live Activity" },
      { id: "decoys", label: "3. Decoy Services" },
      { id: "sessions", label: "4. Active Sessions" },
      { id: "replay", label: "5. Session Replay" },
    ],
  },
  {
    group: "Behavioural Intelligence",
    items: [
      { id: "behaviour", label: "6. Attacker Behaviour" },
      { id: "classification", label: "7. Attack Classification" },
      { id: "risk", label: "8. Risk Intelligence" },
      { id: "correlation", label: "9. Cross-Session Correlation" },
      { id: "payloads", label: "10. Suspicious Payloads" },
    ],
  },
  {
    group: "Cloud Malware Lab",
    items: [
      { id: "malware", label: "11. Malware Analysis" },
      { id: "android-rat", label: "12. Android RAT Analysis" },
      { id: "re", label: "13. Reverse Engineering" },
    ],
  },
  {
    group: "Endpoint Defence",
    items: [
      { id: "devices", label: "14. Endpoint Devices" },
      { id: "containment", label: "15. Local Containment" },
      { id: "quarantine", label: "16. Quarantine" },
      { id: "remediation", label: "17. Remediation" },
    ],
  },
  {
    group: "Operations & Governance",
    items: [
      { id: "threat-intel", label: "18. Threat Intelligence" },
      { id: "notifications", label: "19. Notifications" },
      { id: "audit", label: "20. Audit Logs" },
      { id: "health", label: "21. System Health" },
      { id: "config", label: "22. Configuration" },
    ],
  },
];

export default function App() {
  const [page, setPage] = useState<PageId>("overview");
  const [wsConnected, setWsConnected] = useState(false);
  const [overview, setOverview] = useState<any>(null);
  const [sessions, setSessions] = useState<any[]>([]);
  const [interactions, setInteractions] = useState<any[]>([]);
  const [decoys, setDecoys] = useState<any[]>([]);
  const [correlations, setCorrelations] = useState<any[]>([]);
  const [payloads, setPayloads] = useState<any[]>([]);
  const [jobs, setJobs] = useState<any[]>([]);
  const [devices, setDevices] = useState<any[]>([]);
  const [incidents, setIncidents] = useState<any[]>([]);
  const [intel, setIntel] = useState<any[]>([]);
  const [notifications, setNotifications] = useState<any[]>([]);
  const [auditLogs, setAuditLogs] = useState<any[]>([]);
  const [health, setHealth] = useState<any>(null);
  const [selectedReplay, setSelectedReplay] = useState<any>(null);
  const [uploadFile, setUploadFile] = useState<File | null>(null);
  const [consent, setConsent] = useState(false);
  const [uploadMsg, setUploadMsg] = useState("");
  const [error, setError] = useState("");

  async function refreshAll() {
    try {
      setError("");
      const [ov, sess, inter, dec, corr, pay, jb, dev, inc, ti, notif, aud, hlth] = await Promise.all([
        apiGet("/api/overview"),
        apiGet<any[]>("/api/honeypot/sessions"),
        apiGet<any[]>("/api/honeypot/interactions"),
        apiGet<any[]>("/api/honeypot/services"),
        apiGet<any[]>("/api/honeypot/correlations"),
        apiGet<any[]>("/api/honeypot/payloads"),
        apiGet<any[]>("/api/malware/jobs"),
        apiGet<any[]>("/api/devices"),
        apiGet<any[]>("/api/endpoints/incidents"),
        apiGet<any[]>("/api/threat-intel"),
        apiGet<any[]>("/api/notifications"),
        apiGet<any[]>("/api/audit-logs"),
        apiGet("/api/health"),
      ]);
      setOverview(ov); setSessions(sess); setInteractions(inter); setDecoys(dec);
      setCorrelations(corr); setPayloads(pay); setJobs(jb); setDevices(dev);
      setIncidents(inc); setIntel(ti); setNotifications(notif); setAuditLogs(aud); setHealth(hlth);
    } catch (e: any) {
      setError(e.message || "Failed to load telemetry from control plane");
    }
  }

  useEffect(() => {
    refreshAll();
    const proto = window.location.protocol === "https:" ? "wss:" : "ws:";
    const ws = new WebSocket(`${proto}//${window.location.host}/api/ws/live`);
    ws.onopen = () => setWsConnected(true);
    ws.onclose = () => setWsConnected(false);
    ws.onmessage = () => refreshAll();
    return () => ws.close();
  }, []);

  async function loadReplay(sid: string) {
    const rep = await apiGet(`/api/honeypot/sessions/${sid}/replay`);
    setSelectedReplay(rep);
    setPage("replay");
  }

  async function handleUpload() {
    if (!uploadFile) return;
    try {
      setUploadMsg("Uploading to isolated Zone C intake...");
      const res: any = await uploadSample(uploadFile, consent);
      setUploadMsg(`Analyzed: job=${res.job_id}, verdict=${res.verdict}`);
      await refreshAll();
    } catch (e: any) {
      setUploadMsg(`Error: ${e.message}`);
    }
  }

  return (
    <div className="layout">
      <aside className="sidebar">
        <div className="brand">PAVE — MR!JK!</div>
        <div className="brand-sub">Adaptive Cyber Defense</div>
        {NAV_GROUPS.map((g) => (
          <div key={g.group}>
            <div className="nav-group">{g.group}</div>
            {g.items.map((it) => (
              <button key={it.id} className={`nav-btn ${page === it.id ? "active" : ""}`} onClick={() => setPage(it.id)}>
                {it.label}
              </button>
            ))}
          </div>
        ))}
      </aside>

      <main className="main">
        <div className="topbar">
          <div>
            <strong>{NAV_GROUPS.flatMap((g) => g.items).find((i) => i.id === page)?.label}</strong>
            {error && <span style={{ color: "var(--danger)", marginLeft: 12, fontSize: "0.8rem" }}>{error}</span>}
          </div>
          <div style={{ display: "flex", gap: 10, alignItems: "center" }}>
            <span className={`badge ${wsConnected ? "badge-ok" : "badge-medium"}`}>
              {wsConnected ? "LIVE STREAM CONNECTED" : "POLLING"}
            </span>
            <button className="btn btn-secondary" onClick={refreshAll}>Refresh</button>
          </div>
        </div>

        {page === "overview" && (
          <>
            <div className="grid">
              <div className="card"><div className="metric-lbl">Honeypot Sessions</div><div className="metric-val">{overview?.metrics?.total_sessions ?? 0}</div></div>
              <div className="card"><div className="metric-lbl">Captured Interactions</div><div className="metric-val">{overview?.metrics?.total_events ?? 0}</div></div>
              <div className="card"><div className="metric-lbl">High-Risk Sessions</div><div className="metric-val">{overview?.metrics?.high_risk_sessions ?? 0}</div></div>
              <div className="card"><div className="metric-lbl">Novelty Flagged</div><div className="metric-val">{overview?.metrics?.novel_sessions ?? 0}</div></div>
              <div className="card"><div className="metric-lbl">Endpoint Incidents</div><div className="metric-val">{overview?.metrics?.endpoint_incidents ?? 0}</div></div>
              <div className="card"><div className="metric-lbl">Malware Lab Jobs</div><div className="metric-val">{overview?.metrics?.malware_jobs ?? 0}</div></div>
            </div>
            <div className="card">
              <h3>Recent Attacker Sessions (Real Collected Telemetry)</h3>
              {sessions.length === 0 ? <div className="empty">No honeypot sessions recorded yet. Interact with decoy services on ports 8081/8082.</div> : (
                <table>
                  <thead><tr><th>Session</th><th>Source IP</th><th>Service</th><th>Category</th><th>Risk</th><th>Confidence</th><th>Action</th></tr></thead>
                  <tbody>
                    {sessions.slice(0, 10).map((s) => (
                      <tr key={s.session_id}>
                        <td><code>{s.session_id}</code></td>
                        <td>{s.source_ip}</td>
                        <td>{s.dest_service}</td>
                        <td>{s.attack_category}</td>
                        <td><span className={`badge badge-${s.severity}`}>{s.risk_score} ({s.severity})</span></td>
                        <td>{(s.confidence * 100).toFixed(0)}%</td>
                        <td><button className="btn btn-secondary" onClick={() => loadReplay(s.session_id)}>Replay</button></td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              )}
            </div>
          </>
        )}

        {page === "live" && (
          <div className="card">
            <h3>Live Honeypot Interaction Feed</h3>
            {interactions.length === 0 ? <div className="empty">No interactions recorded yet.</div> : (
              <table>
                <thead><tr><th>Time</th><th>Session</th><th>Source</th><th>Service</th><th>Method / Path / Command</th><th>Status</th></tr></thead>
                <tbody>
                  {interactions.map((r) => (
                    <tr key={r.event_id}>
                      <td>{new Date(r.timestamp).toLocaleTimeString()}</td>
                      <td><code>{r.session_id}</code></td>
                      <td>{r.source_ip}</td>
                      <td>{r.dest_service}:{r.dest_port}</td>
                      <td><code>{r.command || `${r.method || r.protocol} ${r.path || ""}`}</code></td>
                      <td>{r.response_status ?? "-"}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
          </div>
        )}

        {page === "decoys" && (
          <div className="card">
            <h3>Managed Decoy Services & Adapters</h3>
            <table>
              <thead><tr><th>ID</th><th>Name</th><th>Type</th><th>Personality</th><th>Endpoint</th><th>Status</th><th>Control</th></tr></thead>
              <tbody>
                {decoys.map((d) => (
                  <tr key={d.id}>
                    <td><code>{d.id}</code></td><td>{d.name}</td><td>{d.service_type}</td><td>{d.personality}</td>
                    <td>{d.host}:{d.port}</td><td><span className="badge badge-ok">{d.status}</span></td>
                    <td>
                      <button className="btn btn-secondary" onClick={() => apiPost(`/api/honeypot/services/${d.id}/${d.status === "running" ? "stop" : "start"}`).then(refreshAll)}>
                        {d.status === "running" ? "Stop" : "Start"}
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}

        {(page === "sessions" || page === "behaviour" || page === "classification" || page === "risk") && (
          <div className="card">
            <h3>Session Intelligence, Classification & Explainable Risk</h3>
            {sessions.length === 0 ? <div className="empty">No sessions collected yet.</div> : (
              <table>
                <thead><tr><th>Session</th><th>Category & MITRE</th><th>Risk / Severity / Conf / Novelty</th><th>Explanation & Summary</th><th>Replay</th></tr></thead>
                <tbody>
                  {sessions.map((s) => (
                    <tr key={s.session_id}>
                      <td><code>{s.session_id}</code><br /><small>{s.source_ip} → {s.dest_service}</small></td>
                      <td><strong>{s.attack_category}</strong><br /><small>{(s.mitre_techniques || []).join(", ") || "No forced MITRE"}</small></td>
                      <td>Risk: <strong>{s.risk_score}</strong> ({s.severity})<br /><small>Conf: {s.confidence} | Novelty: {s.novelty_score}</small></td>
                      <td><small>{s.risk_explanation}</small><br /><small style={{ color: "var(--muted)" }}>{s.behavioural_summary}</small></td>
                      <td><button className="btn btn-secondary" onClick={() => loadReplay(s.session_id)}>Replay</button></td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
          </div>
        )}

        {page === "replay" && (
          <div className="card">
            <h3>Safe Session Replay (Read-Only Reconstruction)</h3>
            {!selectedReplay ? <div className="empty">Select a session from Overview or Active Sessions to inspect its replay timeline.</div> : (
              <>
                <p style={{ color: "var(--accent)" }}>{selectedReplay.safe_replay_notice}</p>
                <pre>{JSON.stringify(selectedReplay, null, 2)}</pre>
              </>
            )}
          </div>
        )}

        {page === "correlation" && (
          <div className="card">
            <h3>Cross-Session Behavioural Correlation</h3>
            {correlations.length === 0 ? <div className="empty">No multi-session behavioural clusters detected yet (IP-only matches are excluded).</div> : (
              correlations.map((c) => (
                <div key={c.cluster_id} className="card">
                  <strong>Cluster {c.cluster_id}</strong> ({c.sessions.length} sessions)
                  <pre>{JSON.stringify(c.sessions, null, 2)}</pre>
                </div>
              ))
            )}
          </div>
        )}

        {page === "payloads" && (
          <div className="card">
            <h3>Captured Suspicious Payloads (Encrypted at Rest)</h3>
            {payloads.length === 0 ? <div className="empty">No payloads captured yet.</div> : (
              <table>
                <thead><tr><th>SHA-256</th><th>Filename</th><th>Size</th><th>Source</th><th>Verdict</th></tr></thead>
                <tbody>
                  {payloads.map((p) => (
                    <tr key={p.sha256}><td><code>{p.sha256.slice(0, 16)}...</code></td><td>{p.filename}</td><td>{p.size_bytes} B</td><td>{p.source_session_id || p.source_device_id}</td><td>{p.threat_verdict}</td></tr>
                  ))}
                </tbody>
              </table>
            )}
          </div>
        )}

        {(page === "malware" || page === "android-rat" || page === "re" || page === "remediation") && (
          <>
            <div className="card">
              <h3>Zone C Malware Lab — Consent-Gated Sample Upload</h3>
              <input type="file" onChange={(e) => setUploadFile(e.target.files?.[0] || null)} />
              <label style={{ marginLeft: 12, fontSize: "0.82rem" }}>
                <input type="checkbox" checked={consent} onChange={(e) => setConsent(e.target.checked)} /> User/Org Consent Granted
              </label>
              <button className="btn" style={{ marginLeft: 12 }} onClick={handleUpload}>Analyze Sample</button>
              {uploadMsg && <div style={{ marginTop: 8, fontSize: "0.82rem" }}>{uploadMsg}</div>}
            </div>
            <div className="card">
              <h3>Analysis Jobs, Android RAT Inspection & Reverse Engineering</h3>
              {jobs.length === 0 ? <div className="empty">No malware analysis jobs run yet.</div> : (
                jobs.map((j) => (
                  <div key={j.job_id} className="card">
                    <strong>{j.filename}</strong> (<code>{j.sha256.slice(0, 16)}...</code>) — Verdict: <span className="badge badge-high">{j.verdict}</span>
                    <pre>{JSON.stringify({ static: j.static_report, dynamic: j.dynamic_report, re: j.re_report, remediation: j.remediation_steps }, null, 2)}</pre>
                  </div>
                ))
              )}
            </div>
          </>
        )}

        {page === "devices" && (
          <div className="card">
            <h3>Registered Endpoint Devices</h3>
            {devices.length === 0 ? <div className="empty">No endpoint agents registered yet.</div> : (
              <table>
                <thead><tr><th>Device ID</th><th>Hostname</th><th>Platform</th><th>Agent Version</th><th>Status</th><th>Last Seen</th></tr></thead>
                <tbody>
                  {devices.map((d) => (
                    <tr key={d.device_id}><td><code>{d.device_id}</code></td><td>{d.hostname}</td><td>{d.platform}</td><td>{d.agent_version}</td><td>{d.status}</td><td>{d.last_seen}</td></tr>
                  ))}
                </tbody>
              </table>
            )}
          </div>
        )}

        {(page === "containment" || page === "quarantine") && (
          <div className="card">
            <h3>Endpoint Containment & Quarantine Chain of Custody</h3>
            {incidents.length === 0 ? <div className="empty">No endpoint containment events reported yet.</div> : (
              <table>
                <thead><tr><th>ID</th><th>Device</th><th>Rule</th><th>Target</th><th>Action</th><th>Status</th><th>Detail</th></tr></thead>
                <tbody>
                  {incidents.map((i) => (
                    <tr key={i.id}>
                      <td><code>{i.id}</code></td><td>{i.hostname} ({i.platform})</td><td>{i.rule_id}</td>
                      <td><code>{i.file_path || i.process_name || i.network_dest}</code></td>
                      <td>{i.containment_action || "-"}</td>
                      <td><span className={`badge ${i.containment_status === "verified" ? "badge-ok" : "badge-high"}`}>{i.containment_status}</span></td>
                      <td>{i.containment_detail}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
          </div>
        )}

        {page === "threat-intel" && (
          <div className="card">
            <h3>Threat Intelligence Indicators</h3>
            {intel.length === 0 ? <div className="empty">No threat indicators stored yet.</div> : (
              <table>
                <thead><tr><th>Type</th><th>Value</th><th>Source</th><th>Confidence</th><th>Family</th></tr></thead>
                <tbody>
                  {intel.map((t) => (
                    <tr key={t.id}><td>{t.ioc_type}</td><td><code>{t.value}</code></td><td>{t.source}</td><td>{t.confidence}</td><td>{t.malware_family || "-"}</td></tr>
                  ))}
                </tbody>
              </table>
            )}
          </div>
        )}

        {page === "notifications" && (
          <div className="card">
            <h3>Notifications</h3>
            {notifications.length === 0 ? <div className="empty">No notifications yet.</div> : (
              <table>
                <thead><tr><th>Time</th><th>Severity</th><th>Category</th><th>Title</th><th>Message</th></tr></thead>
                <tbody>
                  {notifications.map((n) => (
                    <tr key={n.id}><td>{new Date(n.created_at).toLocaleString()}</td><td>{n.severity}</td><td>{n.category}</td><td>{n.title}</td><td>{n.message}</td></tr>
                  ))}
                </tbody>
              </table>
            )}
          </div>
        )}

        {page === "audit" && (
          <div className="card">
            <h3>Audit Logs</h3>
            {auditLogs.length === 0 ? <div className="empty">No audit records yet.</div> : <pre>{JSON.stringify(auditLogs, null, 2)}</pre>}
          </div>
        )}

        {(page === "health" || page === "config") && (
          <div className="card">
            <h3>System Health & External Honeypot Adapters</h3>
            <pre>{JSON.stringify(health, null, 2)}</pre>
          </div>
        )}
      </main>
    </div>
  );
}

