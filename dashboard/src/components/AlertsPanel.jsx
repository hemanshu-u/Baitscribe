import React, { useEffect, useState } from "react";
import { SeverityBadge } from "./SeverityBadge";

export function AlertsPanel({
  alerts,
  total,
  rateLimitedAlerts = [],
  loading,
  onInspectDetectionId,
}) {
  const [selectedAlert, setSelectedAlert] = useState(null);

  useEffect(() => {
    if (!selectedAlert) {
      return undefined;
    }
    function onKeyDown(ev) {
      if (ev.key === "Escape") {
        setSelectedAlert(null);
      }
    }
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [selectedAlert]);

  return (
    <section className="panel" aria-label="Local alerts">
      <div className="panel-header">
        <h2 className="panel-title">High / Critical Alerts ({total})</h2>
      </div>

      {loading && alerts.length === 0 ? (
        <div className="state-box">Loading local alerts...</div>
      ) : alerts.length === 0 ? (
        <div className="state-box">
          No high or critical alerts generated yet.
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
                <th>Reason</th>
                <th>Webhook</th>
                <th>Created (UTC)</th>
                <th>Details</th>
              </tr>
            </thead>
            <tbody>
              {alerts.map((alert) => (
                <tr key={alert.alert_id}>
                  <td>
                    <SeverityBadge severity={alert.severity} />
                  </td>
                  <td>
                    <span>{alert.detection_type}</span>{" "}
                    {alert.detection_type === "prompt_injection" && (
                      <span className="pill pill-atlas">AI GUARDRAIL</span>
                    )}
                  </td>
                  <td className="mono">{alert.mitre_id}</td>
                  <td className="mono">{alert.source_ip}</td>
                  <td className="mono">{alert.event_count}</td>
                  <td>{alert.alert_reason}</td>
                  <td className="mono">{alert.webhook_status}</td>
                  <td className="mono">{alert.created_at}</td>
                  <td>
                    <button
                      type="button"
                      className="btn btn-sm"
                      onClick={() => setSelectedAlert(alert)}
                    >
                      Open Drawer
                    </button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}

      {rateLimitedAlerts && rateLimitedAlerts.length > 0 && (
        <div style={{ marginTop: "22px" }}>
          <div className="panel-header">
            <h3 className="panel-title">
              Rate-Limited High/Critical Detections ({rateLimitedAlerts.length})
            </h3>
            <span className="pill pill-stale">SHOWN (NOT DROPPED SILENTLY)</span>
          </div>
          <p style={{ color: "#9fb2ce", fontSize: "0.86rem", marginTop: 0 }}>
            These detections exceeded the normal per-IP alert budget (5 alerts /
            15m) and were held back from alerting while remaining visible here
            and in Detections.
          </p>
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>Severity</th>
                  <th>Type</th>
                  <th>MITRE</th>
                  <th>Source IP</th>
                  <th>Events</th>
                  <th>Rate-Limit Reason</th>
                  <th>Recorded (UTC)</th>
                  <th>Action</th>
                </tr>
              </thead>
              <tbody>
                {rateLimitedAlerts.map((rl) => (
                  <tr key={rl.detection_id}>
                    <td>
                      <SeverityBadge severity={rl.severity} />
                    </td>
                    <td>{rl.detection_type}</td>
                    <td className="mono">{rl.mitre_id}</td>
                    <td className="mono">{rl.source_ip}</td>
                    <td className="mono">{rl.event_count}</td>
                    <td className="mono">{rl.rate_limit_reason}</td>
                    <td className="mono">{rl.recorded_at}</td>
                    <td>
                      <button
                        type="button"
                        className="btn btn-sm"
                        onClick={() => onInspectDetectionId(rl.detection_id)}
                      >
                        Inspect Detection
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {selectedAlert && (
        <div
          className="drawer-backdrop"
          role="presentation"
          onClick={(e) => {
            if (e.target === e.currentTarget) {
              setSelectedAlert(null);
            }
          }}
        >
          <aside
            className="drawer-panel"
            role="dialog"
            aria-modal="true"
            aria-label="Alert detail drawer"
          >
            <div className="panel-header">
              <div className="row-wrap">
                <SeverityBadge severity={selectedAlert.severity} />
                <h3 className="panel-title">Alert Drawer</h3>
              </div>
              <button
                type="button"
                className="btn btn-sm"
                onClick={() => setSelectedAlert(null)}
              >
                Close
              </button>
            </div>

            <div className="stack-sm">
              <div>
                <strong>Alert ID:</strong>{" "}
                <span className="mono">{selectedAlert.alert_id}</span>
              </div>
              <div>
                <strong>Detection ID:</strong>{" "}
                <span className="mono">{selectedAlert.detection_id}</span>
              </div>
              <div>
                <strong>Source IP:</strong>{" "}
                <span className="mono">{selectedAlert.source_ip}</span>
              </div>
              <div>
                <strong>Detection Type:</strong> {selectedAlert.detection_type} (
                <span className="mono">{selectedAlert.mitre_id}</span>){" "}
                {selectedAlert.detection_type === "prompt_injection" && (
                  <span className="pill pill-atlas">STANDOUT AI GUARDRAIL</span>
                )}
              </div>
              <div>
                <strong>Event Count:</strong>{" "}
                <span className="mono">{selectedAlert.event_count}</span>
              </div>
              <div>
                <strong>Alert Trigger:</strong> {selectedAlert.alert_reason}
              </div>
              <div>
                <strong>Status / Webhook:</strong>{" "}
                <span className="mono">
                  {selectedAlert.status} / {selectedAlert.webhook_status}
                </span>
              </div>
              <div>
                <strong>Summary:</strong>
                <div className="raw-snippet" style={{ marginTop: "6px" }}>
                  {selectedAlert.summary}
                </div>
              </div>
              <div className="row-wrap" style={{ marginTop: "10px" }}>
                <button
                  type="button"
                  className="btn btn-primary"
                  onClick={() => {
                    const id = selectedAlert.detection_id;
                    setSelectedAlert(null);
                    onInspectDetectionId(id);
                  }}
                >
                  Inspect Linked Detection &amp; Reports
                </button>
              </div>
            </div>
          </aside>
        </div>
      )}
    </section>
  );
}
