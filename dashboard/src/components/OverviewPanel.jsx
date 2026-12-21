import React from "react";
import { SeverityBadge } from "./SeverityBadge";
import { TimelineChart } from "./TimelineChart";
import { TopologyConstellation } from "./TopologyConstellation";

const PORT_HINTS = {
  ssh: "2222",
  http_login: "8080",
  api: "8081",
};

function MicroRing({ ratio, tone = "cyan" }) {
  const clamped = Math.max(0.08, Math.min(1, ratio));
  const r = 17;
  const circ = 2 * Math.PI * r;
  const dash = clamped * circ;
  const stroke =
    tone === "alert" ? "#fb923c" : tone === "gold" ? "#e5cf93" : "#2dd4bf";

  return (
    <svg className="kpi-ring-svg" viewBox="0 0 44 44" aria-hidden="true">
      <circle
        cx="22"
        cy="22"
        r={r}
        fill="none"
        stroke="rgba(78, 168, 178, 0.16)"
        strokeWidth="3"
      />
      <circle
        className="ring-arc-anim"
        cx="22"
        cy="22"
        r={r}
        fill="none"
        stroke={stroke}
        strokeWidth="3"
        strokeLinecap="round"
        strokeDasharray={`${dash} ${circ}`}
        transform="rotate(-90 22 22)"
      />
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
          stroke="rgba(78, 168, 178, 0.14)"
          strokeWidth="9"
        />
        <circle
          className="donut-orbit-ring"
          cx="56"
          cy="56"
          r="31"
          fill="none"
          stroke="rgba(229, 207, 147, 0.25)"
          strokeWidth="1"
          strokeDasharray="4 6"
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
                className="donut-seg-anim"
                cx="56"
                cy="56"
                r={r}
                fill="none"
                stroke={colors[key]}
                strokeWidth="9"
                strokeLinecap="round"
                strokeDasharray={`${Math.max(2, segLen - 3)} ${circ}`}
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
  const recentPulses = (detections || []).slice(0, 4);
  const totalEv = Math.max(1, summary.total_events || 0);

  return (
    <div className="bento-overview">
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

      {/* Clean 5-Card Animated Glass Stat Strip */}
      <section className="grid-kpis" aria-label="Overview metrics">
        <div className="kpi-card kpi-glass kpi-anim-1">
          <div className="kpi-body">
            <div className="kpi-label">Total Events</div>
            <div className="kpi-value kpi-num-cyan mono">{summary.total_events}</div>
          </div>
          <MicroRing ratio={summary.total_events > 0 ? 0.84 : 0.14} tone="cyan" />
        </div>

        <div className="kpi-card kpi-glass kpi-anim-2">
          <div className="kpi-body">
            <div className="kpi-label">Total Detections</div>
            <div className="kpi-value kpi-num-gold mono">
              {summary.total_detections}
            </div>
          </div>
          <MicroRing
            ratio={(summary.total_detections || 0) / totalEv}
            tone="gold"
          />
        </div>

        <div className="kpi-card kpi-glass kpi-card-alert kpi-anim-3">
          <div className="kpi-body">
            <div className="kpi-label">High / Critical Alerts</div>
            <div className="kpi-value kpi-num-alert mono">
              {summary.high_critical_alerts}
            </div>
          </div>
          <MicroRing
            ratio={
              (summary.high_critical_alerts || 0) /
              Math.max(1, summary.total_detections || 1)
            }
            tone="alert"
          />
        </div>

        <div className="kpi-card kpi-glass kpi-anim-4">
          <div className="kpi-body">
            <div className="kpi-label">Unique Source IPs</div>
            <div className="kpi-value kpi-num-cyan mono">
              {summary.unique_source_ips}
            </div>
          </div>
          <MicroRing
            ratio={summary.unique_source_ips > 0 ? 0.65 : 0.12}
            tone="cyan"
          />
        </div>

        <div className="kpi-card kpi-glass kpi-anim-5">
          <div className="kpi-body">
            <div className="kpi-label">Active Suppressions</div>
            <div className="kpi-value mono">{summary.active_suppressions}</div>
          </div>
          <MicroRing
            ratio={summary.active_suppressions > 0 ? 0.5 : 0.1}
            tone="gold"
          />
        </div>
      </section>

      {/* Balanced Row 1: Activity Timeline (Left) + Side-by-Side Severity Radar (Right) */}
      <div className="bento-row-top">
        <section className="panel glass-card">
          <div className="panel-header glass-hdr">
            <h2 className="panel-title">Activity Timeline (15m Buckets)</h2>
            <span className="live-pill mono">
              <span className="live-dot" aria-hidden="true" />
              LIVE STREAM
            </span>
          </div>
          <TimelineChart buckets={timeline} />
        </section>

        <section className="panel glass-card">
          <div className="panel-header glass-hdr">
            <h2 className="panel-title">Severity Breakdown</h2>
          </div>
          {summary.total_detections === 0 ? (
            <div className="state-box">No detections recorded yet.</div>
          ) : (
            <div className="sev-bento-row">
              <SeverityDonut
                totalDetections={summary.total_detections}
                breakdown={summary.severity_breakdown}
              />
              <div className="bar-list sev-bento-bars">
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
                      <div className="bar-track bar-track-clean">
                        <div
                          className={`bar-fill bar-anim-fill bar-fill-${key}`}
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
      </div>

      {/* Balanced Row 2: Three Symmetric Equal-Height Bento Modules */}
      <div className="bento-row-bottom">
        <section className="panel glass-card">
          <div className="panel-header glass-hdr">
            <h2 className="panel-title">Attack Types &amp; MITRE Mapping</h2>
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
                    className="mitre-clean-row"
                  >
                    <div className="bar-row-head">
                      <span className="mitre-label-grp">
                        <span className="rank-dot mono">
                          {String(idx + 1).padStart(2, "0")}
                        </span>
                        <strong>{item.detection_type}</strong>
                        <span className="mitre-id-tag mono">{item.mitre_id}</span>
                      </span>
                      <span className="mono meta-counts">
                        {item.detection_count} det / {item.total_events} ev
                      </span>
                    </div>
                    <div className="bar-track bar-track-clean">
                      <div
                        className="bar-fill bar-anim-fill"
                        style={{ width: `${pct}%` }}
                      />
                    </div>
                  </div>
                );
              })}
            </div>
          )}
        </section>

        <section className="panel glass-card">
          <div className="panel-header glass-hdr">
            <h2 className="panel-title">Top Source IPs &amp; Targeted Services</h2>
          </div>

          <div className="sub-label">Top Source IPs</div>
          {!topIps || topIps.length === 0 ? (
            <div className="state-box">No source IPs recorded yet.</div>
          ) : (
            <div className="table-wrap">
              <table>
                <thead>
                  <tr>
                    <th>Source IP</th>
                    <th>Events</th>
                    <th>Detections</th>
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

          <div className="sub-label" style={{ marginTop: "16px" }}>
            Targeted Services
          </div>
          {!services || services.length === 0 ? (
            <div className="state-box">No service traffic recorded yet.</div>
          ) : (
            <div className="svc-pill-row">
              {services.map((svc) => (
                <div key={svc.service} className="svc-clean-chip">
                  <div>
                    <div className="svc-clean-name mono">
                      <span className="svc-live-dot" aria-hidden="true" />
                      {svc.service}
                    </div>
                    <div className="meta-time mono">
                      {PORT_HINTS[svc.service]
                        ? `Port ${PORT_HINTS[svc.service]}`
                        : "Sensor"}
                    </div>
                  </div>
                  <div className="svc-clean-vals mono">
                    <span>{svc.event_count} ev</span>
                    <span>{svc.unique_ips} IP</span>
                  </div>
                </div>
              ))}
            </div>
          )}
        </section>

        <section className="panel glass-card">
          <div className="panel-header glass-hdr">
            <h2 className="panel-title">Recent Incident Pulse</h2>
            <span className="meta-time mono">QUICK INSPECT</span>
          </div>
          {recentPulses.length === 0 ? (
            <div className="state-box">
              Awaiting analyzed detections — click <strong>Run Analysis</strong>.
            </div>
          ) : (
            <div className="pulse-clean-list">
              {recentPulses.map((det) => (
                <button
                  key={det.detection_id}
                  type="button"
                  className="pulse-clean-card"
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
                    <span className="mono pulse-ev">{det.event_count} ev &rarr;</span>
                  </div>
                </button>
              ))}
            </div>
          )}
        </section>
      </div>
    </div>
  );
}
