import React from "react";
import { SeverityBadge } from "./SeverityBadge";
import { TimelineChart } from "./TimelineChart";
import { TopologyConstellation } from "./TopologyConstellation";

const PORT_HINTS = {
  ssh: "PORT 2222",
  http_login: "PORT 8080",
  api: "PORT 8081",
};

function MicroRing({ ratio, tone = "cyan" }) {
  const clamped = Math.max(0.06, Math.min(1, ratio));
  const r = 18;
  const circ = 2 * Math.PI * r;
  const dash = clamped * circ;
  const stroke =
    tone === "alert" ? "#fb923c" : tone === "gold" ? "#e5cf93" : "#2dd4bf";

  return (
    <svg className="kpi-ring-svg" viewBox="0 0 46 46" aria-hidden="true">
      <circle
        cx="23"
        cy="23"
        r={r}
        fill="none"
        stroke="rgba(78, 168, 178, 0.2)"
        strokeWidth="3.5"
      />
      <circle
        cx="23"
        cy="23"
        r={r}
        fill="none"
        stroke={stroke}
        strokeWidth="3.5"
        strokeLinecap="round"
        strokeDasharray={`${dash} ${circ}`}
        transform="rotate(-90 23 23)"
      />
      <circle cx="23" cy="23" r="4" fill={stroke} opacity="0.85" />
    </svg>
  );
}

function SeverityDonut({ totalDetections, breakdown }) {
  const colors = {
    critical: "#fb7185",
    high: "#fb923c",
    medium: "#facc15",
    low: "#38bdf8",
  };
  const order = ["critical", "high", "medium", "low"];
  const r = 42;
  const circ = 2 * Math.PI * r;
  const safeTotal = Math.max(1, totalDetections || 0);
  let offsetAcc = 0;

  return (
    <div className="sev-donut-box">
      <svg className="sev-donut-svg" viewBox="0 0 112 112" aria-hidden="true">
        <circle
          cx="56"
          cy="56"
          r={r}
          fill="none"
          stroke="rgba(78, 168, 178, 0.16)"
          strokeWidth="10"
        />
        <circle
          cx="56"
          cy="56"
          r="31"
          fill="none"
          stroke="rgba(229, 207, 147, 0.25)"
          strokeWidth="1"
          strokeDasharray="3 5"
        />
        {totalDetections > 0 &&
          order.map((key) => {
            const count = breakdown?.[key] || 0;
            if (count <= 0) return null;
            const segLen = (count / safeTotal) * circ;
            const dashOffset = -offsetAcc;
            offsetAcc += segLen;
            return (
              <circle
                key={key}
                cx="56"
                cy="56"
                r={r}
                fill="none"
                stroke={colors[key]}
                strokeWidth="10"
                strokeDasharray={`${Math.max(2, segLen - 2)} ${circ}`}
                strokeDashoffset={dashOffset}
                transform="rotate(-90 56 56)"
              />
            );
          })}
      </svg>
      <div className="sev-donut-center">
        <span className="sev-donut-num mono">{totalDetections || 0}</span>
        <span className="sev-donut-lbl mono">TOTAL</span>
      </div>
    </div>
  );
}

export function OverviewPanel({
  summary,
  timeline,
  topIps,
  services,
  attackTypes,
  detections,
  alerts,
  onSelectIp,
  onInspectDetection,
  onOpenTab,
}) {
  if (!summary) {
    return (
      <div className="panel">
        <div className="state-box">No overview telemetry loaded yet.</div>
      </div>
    );
  }

  const sevEntries = [
    { key: "critical", label: "CRITICAL" },
    { key: "high", label: "HIGH" },
    { key: "medium", label: "MEDIUM" },
    { key: "low", label: "LOW" },
  ];
  const sevTotal = Math.max(1, summary.total_detections || 0);
  const maxAttackCount = Math.max(
    1,
    ...(attackTypes || []).map((a) => a.detection_count || 0)
  );
  const recentPulses = (detections || []).slice(0, 5);
  const totalEv = Math.max(1, summary.total_events || 0);

  return (
    <div className="datav-overview">
      <TopologyConstellation
        summary={summary}
        timeline={timeline}
        topIps={topIps}
        services={services}
        attackTypes={attackTypes}
        detections={detections}
        alerts={alerts}
        onSelectIp={onSelectIp}
        onInspectDetection={onInspectDetection}
        onOpenTab={onOpenTab}
      />

      {/* Chinese Cyber Situation Title Plinth */}
      <div className="datav-plinth" aria-hidden="true">
        <span className="plinth-wing plinth-wing-l" />
        <span className="plinth-title mono">
          THREAT SITUATION MATRIX &bull; 127.0.0.1 SENSOR GRID
        </span>
        <span className="plinth-wing plinth-wing-r" />
      </div>

      {/* 5-Column Chamfered Cyber Stat Deck */}
      <section className="grid-kpis" aria-label="Overview metrics">
        <div className="kpi-card kpi-hud">
          <span className="hud-corner hud-c-tl" aria-hidden="true" />
          <span className="hud-corner hud-c-br" aria-hidden="true" />
          <div className="kpi-body">
            <div className="kpi-index mono">01 // CAPTURED</div>
            <div className="kpi-label">Total Events</div>
            <div className="kpi-value kpi-val-cyan mono">{summary.total_events}</div>
          </div>
          <MicroRing ratio={summary.total_events > 0 ? 0.86 : 0.12} tone="cyan" />
        </div>

        <div className="kpi-card kpi-hud">
          <span className="hud-corner hud-c-tl" aria-hidden="true" />
          <span className="hud-corner hud-c-br" aria-hidden="true" />
          <div className="kpi-body">
            <div className="kpi-index mono">02 // RULES HIT</div>
            <div className="kpi-label">Total Detections</div>
            <div className="kpi-value kpi-val-gold mono">{summary.total_detections}</div>
          </div>
          <MicroRing
            ratio={(summary.total_detections || 0) / totalEv}
            tone="gold"
          />
        </div>

        <div className="kpi-card kpi-hud kpi-card-alert">
          <span className="hud-corner hud-c-tl" aria-hidden="true" />
          <span className="hud-corner hud-c-br" aria-hidden="true" />
          <div className="kpi-body">
            <div className="kpi-index mono">03 // PRIORITY</div>
            <div className="kpi-label">High / Critical Alerts</div>
            <div className="kpi-value kpi-val-alert mono">
              {summary.high_critical_alerts}
            </div>
          </div>
          <MicroRing
            ratio={(summary.high_critical_alerts || 0) / Math.max(1, summary.total_detections || 1)}
            tone="alert"
          />
        </div>

        <div className="kpi-card kpi-hud">
          <span className="hud-corner hud-c-tl" aria-hidden="true" />
          <span className="hud-corner hud-c-br" aria-hidden="true" />
          <div className="kpi-body">
            <div className="kpi-index mono">04 // ORIGINS</div>
            <div className="kpi-label">Unique Source IPs</div>
            <div className="kpi-value kpi-val-cyan mono">
              {summary.unique_source_ips}
            </div>
          </div>
          <MicroRing ratio={summary.unique_source_ips > 0 ? 0.65 : 0.1} tone="cyan" />
        </div>

        <div className="kpi-card kpi-hud">
          <span className="hud-corner hud-c-tl" aria-hidden="true" />
          <span className="hud-corner hud-c-br" aria-hidden="true" />
          <div className="kpi-body">
            <div className="kpi-index mono">05 // SILENCED</div>
            <div className="kpi-label">Active Suppressions</div>
            <div className="kpi-value mono">{summary.active_suppressions}</div>
          </div>
          <MicroRing
            ratio={summary.active_suppressions > 0 ? 0.5 : 0.08}
            tone="gold"
          />
        </div>
      </section>

      {/* Chinese Three-Column Big-Screen Wing Grid */}
      <div className="datav-tri-grid">
        {/* LEFT WING: Severity Donut + Targeted Services */}
        <div className="datav-wing">
          <section className="panel panel-hud">
            <span className="hud-corner hud-c-tl" aria-hidden="true" />
            <span className="hud-corner hud-c-tr" aria-hidden="true" />
            <span className="hud-corner hud-c-bl" aria-hidden="true" />
            <span className="hud-corner hud-c-br" aria-hidden="true" />
            <div className="panel-header hud-panel-hdr">
              <h2 className="panel-title">Severity Breakdown</h2>
              <span className="hud-tag mono">RISK</span>
            </div>
            {summary.total_detections === 0 ? (
              <div className="state-box">No detections recorded yet.</div>
            ) : (
              <div className="sev-hud-layout">
                <SeverityDonut
                  totalDetections={summary.total_detections}
                  breakdown={summary.severity_breakdown}
                />
                <div className="bar-list sev-hud-bars">
                  {sevEntries.map(({ key }) => {
                    const count = summary.severity_breakdown?.[key] || 0;
                    const pct = Math.round((count / sevTotal) * 100);
                    return (
                      <div key={key}>
                        <div className="bar-row-head">
                          <SeverityBadge severity={key} />
                          <span className="mono">
                            {count} ({pct}%)
                          </span>
                        </div>
                        <div className="bar-track bar-track-hud">
                          <div
                            className={`bar-fill bar-fill-${key}`}
                            style={{ width: `${pct}%` }}
                          />
                        </div>
                      </div>
                    );
                  })}
                </div>
              </div>
            )}
          </section>

          <section className="panel panel-hud">
            <span className="hud-corner hud-c-tl" aria-hidden="true" />
            <span className="hud-corner hud-c-tr" aria-hidden="true" />
            <span className="hud-corner hud-c-bl" aria-hidden="true" />
            <span className="hud-corner hud-c-br" aria-hidden="true" />
            <div className="panel-header hud-panel-hdr">
              <h2 className="panel-title">Targeted Services</h2>
              <span className="hud-tag mono">DECOYS</span>
            </div>
            {!services || services.length === 0 ? (
              <div className="state-box">No service traffic recorded yet.</div>
            ) : (
              <div className="svc-tile-grid">
                {services.map((svc) => (
                  <div key={svc.service} className="svc-tile">
                    <div className="svc-tile-top">
                      <span className="svc-name mono">{svc.service}</span>
                      <span className="svc-port mono">
                        {PORT_HINTS[svc.service] || "TRAP"}
                      </span>
                    </div>
                    <div className="svc-metrics mono">
                      <span>
                        <strong className="svc-num">{svc.event_count}</strong> EV
                      </span>
                      <span>
                        <strong className="svc-num-gold">{svc.unique_ips}</strong> IP
                      </span>
                    </div>
                  </div>
                ))}
              </div>
            )}
          </section>
        </div>

        {/* CENTER STAGE: Timeline Pulse + Attack Types & MITRE */}
        <div className="datav-center">
          <section className="panel panel-hud panel-hud-featured">
            <span className="hud-corner hud-c-tl" aria-hidden="true" />
            <span className="hud-corner hud-c-tr" aria-hidden="true" />
            <span className="hud-corner hud-c-bl" aria-hidden="true" />
            <span className="hud-corner hud-c-br" aria-hidden="true" />
            <div className="panel-header hud-panel-hdr">
              <h2 className="panel-title">Activity Timeline (15m Buckets)</h2>
              <span className="hud-tag mono">LIVE PULSE</span>
            </div>
            <TimelineChart buckets={timeline} />
          </section>

          <section className="panel panel-hud">
            <span className="hud-corner hud-c-tl" aria-hidden="true" />
            <span className="hud-corner hud-c-tr" aria-hidden="true" />
            <span className="hud-corner hud-c-bl" aria-hidden="true" />
            <span className="hud-corner hud-c-br" aria-hidden="true" />
            <div className="panel-header hud-panel-hdr">
              <h2 className="panel-title">Attack Types &amp; MITRE Mapping</h2>
              <span className="hud-tag mono">ATT&amp;CK / ATLAS</span>
            </div>
            {!attackTypes || attackTypes.length === 0 ? (
              <div className="state-box">No attack types detected yet.</div>
            ) : (
              <div className="bar-list">
                {attackTypes.map((item, idx) => {
                  const pct = Math.round(
                    ((item.detection_count || 0) / maxAttackCount) * 100
                  );
                  return (
                    <div
                      key={`${item.detection_type}-${item.mitre_id}`}
                      className="mitre-row-hud"
                    >
                      <div className="bar-row-head">
                        <span className="mitre-name-wrap">
                          <span className="rank-chip mono">
                            {String(idx + 1).padStart(2, "0")}
                          </span>
                          <strong>{item.detection_type}</strong>
                          <span className="mitre-chip mono">{item.mitre_id}</span>
                        </span>
                        <span className="mono mitre-counts">
                          {item.detection_count} det / {item.total_events} ev
                        </span>
                      </div>
                      <div className="bar-track bar-track-hud">
                        <div className="bar-fill" style={{ width: `${pct}%` }} />
                      </div>
                    </div>
                  );
                })}
              </div>
            )}
          </section>
        </div>

        {/* RIGHT WING: Top Source IPs + Live Detection Feed */}
        <div className="datav-wing">
          <section className="panel panel-hud">
            <span className="hud-corner hud-c-tl" aria-hidden="true" />
            <span className="hud-corner hud-c-tr" aria-hidden="true" />
            <span className="hud-corner hud-c-bl" aria-hidden="true" />
            <span className="hud-corner hud-c-br" aria-hidden="true" />
            <div className="panel-header hud-panel-hdr">
              <h2 className="panel-title">Top Source IPs</h2>
              <span className="hud-tag mono">ORIGINS</span>
            </div>
            {!topIps || topIps.length === 0 ? (
              <div className="state-box">No source IPs recorded yet.</div>
            ) : (
              <div className="table-wrap">
                <table>
                  <thead>
                    <tr>
                      <th>Source IP</th>
                      <th>Ev</th>
                      <th>Det</th>
                      <th>Action</th>
                    </tr>
                  </thead>
                  <tbody>
                    {topIps.map((row) => (
                      <tr key={row.source_ip}>
                        <td className="mono">{row.source_ip}</td>
                        <td className="mono">{row.event_count}</td>
                        <td className="mono">{row.detection_count}</td>
                        <td>
                          <button
                            type="button"
                            className="btn btn-sm"
                            onClick={() => onSelectIp(row.source_ip)}
                          >
                            Filter IP
                          </button>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </section>

          <section className="panel panel-hud">
            <span className="hud-corner hud-c-tl" aria-hidden="true" />
            <span className="hud-corner hud-c-tr" aria-hidden="true" />
            <span className="hud-corner hud-c-bl" aria-hidden="true" />
            <span className="hud-corner hud-c-br" aria-hidden="true" />
            <div className="panel-header hud-panel-hdr">
              <h2 className="panel-title">Recent Incident Pulse</h2>
              <span className="hud-tag mono">FEED</span>
            </div>
            {recentPulses.length === 0 ? (
              <div className="state-box">
                Awaiting analyzed detections — click <strong>Run Analysis</strong>.
              </div>
            ) : (
              <div className="pulse-list">
                {recentPulses.map((det) => (
                  <button
                    key={det.detection_id}
                    type="button"
                    className="pulse-item"
                    onClick={() => {
                      if (onInspectDetection) onInspectDetection(det);
                      if (onOpenTab) onOpenTab("detections");
                    }}
                  >
                    <div className="pulse-top">
                      <SeverityBadge severity={det.severity} />
                      <span className="mono pulse-mitre">{det.mitre_id}</span>
                    </div>
                    <div className="pulse-mid">
                      <strong>{det.detection_type}</strong>
                      <span className="mono pulse-ev">{det.event_count} ev</span>
                    </div>
                  </button>
                ))}
              </div>
            )}
          </section>
        </div>
      </div>
    </div>
  );
}
