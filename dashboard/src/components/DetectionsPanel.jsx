import React from "react";
import { SeverityBadge } from "./SeverityBadge";

export function DetectionsPanel({
  detections,
  total,
  filters,
  limit,
  offset,
  loading,
  onFilterChange,
  onClearFilters,
  onPageChange,
  onInspectDetection,
}) {
  const totalPages = Math.max(1, Math.ceil((total || 0) / limit));
  const currentPage = Math.floor(offset / limit) + 1;

  return (
    <section className="panel" aria-label="Detections list">
      <div className="panel-header">
        <h2 className="panel-title">Detections ({total})</h2>
        <button
          type="button"
          className="btn btn-sm"
          onClick={onClearFilters}
        >
          Clear Filters
        </button>
      </div>

      <div className="filter-grid">
        <div className="field">
          <label htmlFor="flt-search">Search</label>
          <input
            id="flt-search"
            className="input"
            type="text"
            placeholder="Keyword, MITRE ID, IP..."
            value={filters.q}
            onChange={(e) => onFilterChange("q", e.target.value)}
          />
        </div>
        <div className="field">
          <label htmlFor="flt-severity">Severity</label>
          <select
            id="flt-severity"
            className="select"
            value={filters.severity}
            onChange={(e) => onFilterChange("severity", e.target.value)}
          >
            <option value="">All severities</option>
            <option value="critical">CRITICAL</option>
            <option value="high">HIGH</option>
            <option value="medium">MEDIUM</option>
            <option value="low">LOW</option>
          </select>
        </div>
        <div className="field">
          <label htmlFor="flt-type">Detection Type</label>
          <input
            id="flt-type"
            className="input"
            type="text"
            placeholder="e.g. brute_force"
            value={filters.detection_type}
            onChange={(e) => onFilterChange("detection_type", e.target.value)}
          />
        </div>
        <div className="field">
          <label htmlFor="flt-service">Service</label>
          <select
            id="flt-service"
            className="select"
            value={filters.service}
            onChange={(e) => onFilterChange("service", e.target.value)}
          >
            <option value="">All services</option>
            <option value="ssh">ssh</option>
            <option value="http_login">http_login</option>
            <option value="api">api</option>
          </select>
        </div>
        <div className="field">
          <label htmlFor="flt-ip">Source IP</label>
          <input
            id="flt-ip"
            className="input mono"
            type="text"
            placeholder="127.0.0.1"
            value={filters.source_ip}
            onChange={(e) => onFilterChange("source_ip", e.target.value)}
          />
        </div>
        <div className="field">
          <label htmlFor="flt-start">Start Time (UTC ISO)</label>
          <input
            id="flt-start"
            className="input mono"
            type="text"
            placeholder="2026-12-21T00:00:00Z"
            value={filters.start_time}
            onChange={(e) => onFilterChange("start_time", e.target.value)}
          />
        </div>
        <div className="field">
          <label htmlFor="flt-end">End Time (UTC ISO)</label>
          <input
            id="flt-end"
            className="input mono"
            type="text"
            placeholder="2026-12-21T23:59:59Z"
            value={filters.end_time}
            onChange={(e) => onFilterChange("end_time", e.target.value)}
          />
        </div>
      </div>

      {loading && detections.length === 0 ? (
        <div className="state-box">Loading detections...</div>
      ) : detections.length === 0 ? (
        <div className="state-box">
          No detections match the current filters. Run honeypot probes and click{" "}
          <strong>Run Analysis</strong>.
        </div>
      ) : (
        <div className="table-wrap">
          <table>
            <thead>
              <tr>
                <th>Severity</th>
                <th>Type</th>
                <th>MITRE</th>
                <th>Source IP</th>
                <th>Events</th>
                <th>Heuristic Score</th>
                <th>Status</th>
                <th>Last Seen (UTC)</th>
                <th>Action</th>
              </tr>
            </thead>
            <tbody>
              {detections.map((det) => (
                <tr key={det.detection_id}>
                  <td>
                    <SeverityBadge severity={det.severity} />
                  </td>
                  <td>
                    <strong>{det.detection_type}</strong>
                  </td>
                  <td className="mono">
                    {det.mitre_id} — {det.mitre_name}
                  </td>
                  <td className="mono">{det.source_ip}</td>
                  <td className="mono">{det.event_count}</td>
                  <td className="mono">{Number(det.confidence).toFixed(2)}</td>
                  <td>
                    {det.suppressed ? (
                      <span className="pill pill-stale">SUPPRESSED</span>
                    ) : (
                      <span className="pill pill-online">ACTIVE</span>
                    )}
                  </td>
                  <td className="mono">{det.created_at}</td>
                  <td>
                    <button
                      type="button"
                      className="btn btn-sm btn-primary"
                      onClick={() => onInspectDetection(det)}
                    >
                      Inspect
                    </button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}

      <div className="pagination">
        <span className="meta-time">
          Page {currentPage} of {totalPages} ({total} total)
        </span>
        <div className="row-wrap">
          <button
            type="button"
            className="btn btn-sm"
            disabled={offset <= 0}
            onClick={() => onPageChange(Math.max(0, offset - limit))}
          >
            Previous
          </button>
          <button
            type="button"
            className="btn btn-sm"
            disabled={offset + limit >= total}
            onClick={() => onPageChange(offset + limit)}
          >
            Next
          </button>
        </div>
      </div>
    </section>
  );
}
