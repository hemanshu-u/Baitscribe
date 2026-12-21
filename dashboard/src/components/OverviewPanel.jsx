import React, { useState } from "react";
import { SeverityBadge } from "./SeverityBadge";
import { TimelineChart } from "./TimelineChart";
import { TopologyConstellation } from "./TopologyConstellation";

const PORT_HINTS = {
  ssh: "2222",
  http_login: "8080",
  api: "8081",
};

const TITLE_ACRONYMS = {
  sql: "SQL",
  ssh: "SSH",
  http: "HTTP",
  api: "API",
  ai: "AI",
  llm: "LLM",
};

function formatDetectionTitle(rawType) {
  return String(rawType || "unknown")
    .split("_")
    .filter(Boolean)
    .map((word) => {
      const lower = word.toLowerCase();
      if (TITLE_ACRONYMS[lower]) return TITLE_ACRONYMS[lower];
      return lower.charAt(0).toUpperCase() + lower.slice(1);
    })
    .join(" ");
}

function formatShortTime(ts) {
  const s = String(ts || "");
  if (s.length >= 16) {
    return `${s.slice(0, 10)} ${s.slice(11, 16)} UTC`;
  }
  return s || "Recent";
}

function SeverityDonut({ totalDetections, breakdown }) {
  const colors = {
    critical: "#C43232",
    high: "var(--accent)",
    medium: "#D29B34",
    low: "#567B9C",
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
          stroke="var(--ring-track)"
          strokeWidth="9"
        />
        <circle
          className="donut-orbit-ring"
          cx="56"
          cy="56"
          r="31"
          fill="none"
          stroke="var(--ring-orbit)"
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
        <span className="sev-donut-num">{totalDetections || 0}</span>
        <span className="sev-donut-lbl mono">Total</span>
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
  const [caseFilter, setCaseFilter] = useState("all");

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

  const filteredCases = (detections || []).filter((det) => {
    if (caseFilter === "high") {
      return det.severity === "critical" || det.severity === "high";
    }
    if (caseFilter === "other") {
      return det.severity === "medium" || det.severity === "low";
    }
    return true;
  });

  const visibleCases = filteredCases.slice(0, 6);

  return (
    <div className="editorial-overview">
      {/* Section 1 (Top Anchor): Interactive Neural Telemetry Topology & Inspector */}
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

      {/* Section 2: AutoClip-inspired Giant Display Serif KPI Band */}
      <section className="ed-numbers-band" aria-label="Overview metrics">
        <div className="ed-band-head">
          <span className="ed-tag mono">Sensor overview · 127.0.0.1</span>
          <h2 className="ed-serif-title">
            One collector. Five <em className="ed-em">signals.</em>
          </h2>
        </div>

        <div className="grid-kpis">
          <div className="kpi-ed kpi-anim-1">
            <div className="kpi-value">{summary.total_events}</div>
            <div className="kpi-label">Total Events</div>
          </div>

          <div className="kpi-ed kpi-anim-2">
            <div className="kpi-value">{summary.total_detections}</div>
            <div className="kpi-label">Total Detections</div>
          </div>

          <div className="kpi-ed kpi-ed-alert kpi-anim-3">
            <div className="kpi-value">{summary.high_critical_alerts}</div>
            <div className="kpi-label">High / Critical Alerts</div>
          </div>

          <div className="kpi-ed kpi-anim-4">
            <div className="kpi-value">{summary.unique_source_ips}</div>
            <div className="kpi-label">Unique Source IPs</div>
          </div>

          <div className="kpi-ed kpi-anim-5">
            <div className="kpi-value">{summary.active_suppressions}</div>
            <div className="kpi-label">Active Suppressions</div>
          </div>
        </div>
      </section>

      {/* Section 3: Adaptive Horizontal Incident Dossier Layout */}
      <section className="cases-section" aria-label="Incident collection">
        <div className="cases-header cases-header-split">
          <div className="cases-header-copy">
            <span className="ed-tag mono">Selected detections</span>
            <h2 className="cases-title">
              The incident <em className="ed-em">collection.</em>
            </h2>
            <p className="cases-lede">
              Open any dossier card to inspect redacted evidence, rule logic, and your
              5-part AI security learning brief.
            </p>
          </div>

          <div className="cases-filters" role="group" aria-label="Filter incidents">
            <button
              type="button"
              className={caseFilter === "all" ? "filter-active" : ""}
              onClick={() => setCaseFilter("all")}
            >
              All ({(detections || []).length})
            </button>
            <button
              type="button"
              className={caseFilter === "high" ? "filter-active" : ""}
              onClick={() => setCaseFilter("high")}
            >
              High &amp; Critical
            </button>
            <button
              type="button"
              className={caseFilter === "other" ? "filter-active" : ""}
              onClick={() => setCaseFilter("other")}
            >
              Medium &amp; Low
            </button>
          </div>
        </div>

        {visibleCases.length === 0 ? (
          <div className="state-box">
            No detections match this filter yet — run honeypot probes and click{" "}
            <strong>Run Analysis</strong>.
          </div>
        ) : (
          <div
            className={
              visibleCases.length === 1
                ? "incidents-grid incidents-grid-single"
                : "incidents-grid"
            }
          >
            {visibleCases.map((det, idx) => (
              <button
                key={det.detection_id}
                type="button"
                style={{ animationDelay: `${idx * 55}ms` }}
                className={`incident-card incident-sev-${det.severity || "low"}`}
                onClick={() => {
                  if (onInspectDetection) onInspectDetection(det);
                  if (onOpenTab) onOpenTab("detections");
                }}
              >
                <div className="incident-card-top">
                  <div className="incident-badges">
                    <SeverityBadge severity={det.severity} />
                    <span className="mitre-id-tag mono">{det.mitre_id}</span>
                  </div>
                  <span className="incident-count-chip mono">
                    <span className="incident-pulse-dot" aria-hidden="true" />
                    {det.event_count} ev &middot; {det.source_ip}
                  </span>
                </div>

                <div className="incident-card-body">
                  <h3 className="incident-title">
                    {formatDetectionTitle(det.detection_type)}
                  </h3>
                  <p className="incident-reason">
                    {det.reason || det.mitre_name || det.summary}
                  </p>
                </div>

                <div className="incident-card-foot mono">
                  <span className="incident-foot-meta">
                    score {Number(det.confidence).toFixed(2)} (not prob.) &middot;{" "}
                    {formatShortTime(det.last_seen_utc || det.created_at_utc)}
                  </span>
                  <span className="incident-cta">
                    Inspect dossier <span aria-hidden="true">&rarr;</span>
                  </span>
                </div>
              </button>
            ))}
          </div>
        )}

        <div className="cases-footer-link">
          <button
            type="button"
            className="text-link-terracotta"
            onClick={() => onOpenTab && onOpenTab("detections")}
          >
            Explore all detections &rarr;
          </button>
        </div>
      </section>

      {/* Section 4: Analytics Companion Cards */}
      <div className="ed-analytics-top">
        <section className="panel paper-card">
          <div className="panel-header paper-hdr">
            <h2 className="panel-title">Activity Timeline (15m Buckets)</h2>
            <span className="ed-tag mono">24h window</span>
          </div>
          <TimelineChart buckets={timeline} />
        </section>

        <section className="panel paper-card">
          <div className="panel-header paper-hdr">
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

      <div className="grid-2">
        <section className="panel paper-card">
          <div className="panel-header paper-hdr">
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

        <section className="panel paper-card">
          <div className="panel-header paper-hdr">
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

          <div className="sub-label" style={{ marginTop: "18px" }}>
            Targeted Services
          </div>
          {!services || services.length === 0 ? (
            <div className="state-box">No service traffic recorded yet.</div>
          ) : (
            <div className="svc-pill-row">
              {services.map((svc) => (
                <div key={svc.service} className="svc-clean-chip">
                  <div>
                    <div className="svc-clean-name mono">{svc.service}</div>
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
      </div>
    </div>
  );
}
