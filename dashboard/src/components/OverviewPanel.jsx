import React from "react";
import { SeverityBadge } from "./SeverityBadge";
import { TimelineChart } from "./TimelineChart";
import { TopologyConstellation } from "./TopologyConstellation";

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

  return (
    <div>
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

      <section className="grid-kpis" aria-label="Overview metrics">
        <div className="kpi-card">
          <div className="kpi-label">Total Events</div>
          <div className="kpi-value">{summary.total_events}</div>
        </div>
        <div className="kpi-card">
          <div className="kpi-label">Total Detections</div>
          <div className="kpi-value">{summary.total_detections}</div>
        </div>
        <div className="kpi-card kpi-card-alert">
          <div className="kpi-label">High / Critical Alerts</div>
          <div className="kpi-value">{summary.high_critical_alerts}</div>
        </div>
        <div className="kpi-card">
          <div className="kpi-label">Unique Source IPs</div>
          <div className="kpi-value">{summary.unique_source_ips}</div>
        </div>
        <div className="kpi-card">
          <div className="kpi-label">Active Suppressions</div>
          <div className="kpi-value">{summary.active_suppressions}</div>
        </div>
      </section>

      <div className="grid-2">
        <section className="panel">
          <div className="panel-header">
            <h2 className="panel-title">Activity Timeline (15m Buckets)</h2>
          </div>
          <TimelineChart buckets={timeline} />
        </section>

        <section className="panel">
          <div className="panel-header">
            <h2 className="panel-title">Severity Breakdown</h2>
          </div>
          {summary.total_detections === 0 ? (
            <div className="state-box">No detections recorded yet.</div>
          ) : (
            <div className="bar-list">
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
                    <div className="bar-track">
                      <div
                        className={`bar-fill bar-fill-${key}`}
                        style={{ width: `${pct}%` }}
                      />
                    </div>
                  </div>
                );
              })}
            </div>
          )}
        </section>
      </div>

      <div className="grid-2" style={{ marginTop: "16px" }}>
        <section className="panel">
          <div className="panel-header">
            <h2 className="panel-title">Attack Types &amp; MITRE Mapping</h2>
          </div>
          {!attackTypes || attackTypes.length === 0 ? (
            <div className="state-box">No attack types detected yet.</div>
          ) : (
            <div className="bar-list">
              {attackTypes.map((item) => {
                const pct = Math.round(
                  ((item.detection_count || 0) / maxAttackCount) * 100
                );
                return (
                  <div key={`${item.detection_type}-${item.mitre_id}`}>
                    <div className="bar-row-head">
                      <span>
                        <strong>{item.detection_type}</strong>{" "}
                        <span className="mono">({item.mitre_id})</span>
                      </span>
                      <span className="mono">
                        {item.detection_count} det / {item.total_events} ev
                      </span>
                    </div>
                    <div className="bar-track">
                      <div className="bar-fill" style={{ width: `${pct}%` }} />
                    </div>
                  </div>
                );
              })}
            </div>
          )}
        </section>

        <section className="panel">
          <div className="panel-header">
            <h2 className="panel-title">Top Source IPs &amp; Targeted Services</h2>
          </div>

          <h3 style={{ fontSize: "0.9rem", color: "#9fb2ce", marginTop: 0 }}>
            Top Source IPs
          </h3>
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

          <h3 style={{ fontSize: "0.9rem", color: "#9fb2ce", marginTop: "18px" }}>
            Targeted Services
          </h3>
          {!services || services.length === 0 ? (
            <div className="state-box">No service traffic recorded yet.</div>
          ) : (
            <div className="table-wrap">
              <table>
                <thead>
                  <tr>
                    <th>Service</th>
                    <th>Events</th>
                    <th>Unique IPs</th>
                  </tr>
                </thead>
                <tbody>
                  {services.map((svc) => (
                    <tr key={svc.service}>
                      <td className="mono">{svc.service}</td>
                      <td className="mono">{svc.event_count}</td>
                      <td className="mono">{svc.unique_ips}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </section>
      </div>
    </div>
  );
}
