import React, { useState } from "react";
import { postJson } from "../api";
import { SeverityBadge } from "./SeverityBadge";

export function FeedbackPanel({
  detections,
  selectedDetection,
  feedbackHistory,
  suppressions,
  onSelectDetection,
  onFeedbackSubmitted,
  onRevokeSuppression,
}) {
  const [verdict, setVerdict] = useState("true_positive");
  const [reclassifiedType, setReclassifiedType] = useState("");
  const [note, setNote] = useState("");
  const [createSuppression, setCreateSuppression] = useState(false);
  const [submitting, setSubmitting] = useState(false);
  const [statusMsg, setStatusMsg] = useState("");
  const [errorMsg, setErrorMsg] = useState("");

  const activeDet =
    selectedDetection || (detections && detections.length > 0 ? detections[0] : null);

  async function handleSubmit(e) {
    e.preventDefault();
    if (!activeDet) {
      return;
    }
    setSubmitting(true);
    setErrorMsg("");
    setStatusMsg("");
    try {
      const payload = {
        verdict,
        reclassified_type:
          verdict === "reclassified" ? reclassifiedType.trim() : null,
        note: note.trim(),
        create_suppression:
          verdict === "false_positive" ? createSuppression : false,
      };
      await postJson(
        `/detections/${encodeURIComponent(activeDet.detection_id)}/feedback`,
        payload
      );
      setNote("");
      setCreateSuppression(false);
      setStatusMsg("Feedback saved without modifying original detection.");
      await onFeedbackSubmitted(activeDet.detection_id);
    } catch (err) {
      setErrorMsg(err.message || "Failed to save feedback.");
    } finally {
      setSubmitting(false);
    }
  }

  return (
    <div className="grid-2" style={{ marginTop: "18px" }}>
      <section className="panel" aria-label="Analyst feedback">
        <div className="panel-header">
          <h2 className="panel-title">Analyst Feedback</h2>
        </div>

        {!activeDet ? (
          <div className="state-box">
            No detections available yet to review.
          </div>
        ) : (
          <form onSubmit={handleSubmit} className="stack-sm">
            <div className="field">
              <label htmlFor="fb-det-select">Target Detection (Original Immutable)</label>
              <select
                id="fb-det-select"
                className="select"
                value={activeDet.detection_id}
                onChange={(e) => {
                  const found = detections.find(
                    (d) => d.detection_id === e.target.value
                  );
                  if (found) {
                    onSelectDetection(found);
                  }
                }}
              >
                {(detections || [activeDet]).map((det) => (
                  <option key={det.detection_id} value={det.detection_id}>
                    {det.detection_type} ({det.mitre_id}) — {det.source_ip} [
                    {det.severity}]
                  </option>
                ))}
              </select>
            </div>

            <div className="row-wrap">
              <SeverityBadge severity={activeDet.severity} />
              <span className="mono">{activeDet.mitre_id}</span>
              <span>{activeDet.detection_type}</span>
              {activeDet.suppressed && (
                <span className="pill pill-stale">SUPPRESSED</span>
              )}
            </div>

            <div className="field">
              <label htmlFor="fb-verdict">Verdict</label>
              <select
                id="fb-verdict"
                className="select"
                value={verdict}
                onChange={(e) => {
                  const val = e.target.value;
                  setVerdict(val);
                  if (val !== "false_positive") {
                    setCreateSuppression(false);
                  }
                }}
              >
                <option value="true_positive">True Positive</option>
                <option value="false_positive">False Positive</option>
                <option value="reclassified">Reclassified</option>
              </select>
            </div>

            {verdict === "reclassified" && (
              <div className="field">
                <label htmlFor="fb-reclass">Reclassified Type (slug)</label>
                <input
                  id="fb-reclass"
                  className="input mono"
                  type="text"
                  required
                  placeholder="e.g. authorized_scanner"
                  value={reclassifiedType}
                  onChange={(e) => setReclassifiedType(e.target.value)}
                />
              </div>
            )}

            <div className="field">
              <label htmlFor="fb-note">Analyst Note</label>
              <textarea
                id="fb-note"
                className="textarea"
                placeholder="Explain why this detection was confirmed, false positive, or reclassified..."
                value={note}
                onChange={(e) => setNote(e.target.value)}
              />
            </div>

            {verdict === "false_positive" && (
              <label className="checkbox-row">
                <input
                  type="checkbox"
                  checked={createSuppression}
                  onChange={(e) => setCreateSuppression(e.target.checked)}
                />
                <span>
                  Create narrow suppression for ({activeDet.source_ip} +{" "}
                  {activeDet.detection_type})
                </span>
              </label>
            )}

            {verdict === "false_positive" && createSuppression && (
              <div className="banner banner-warn" role="alert">
                Warning: Creating a narrow suppression hides future high-severity
                alerts for exact IP {activeDet.source_ip} and rule{" "}
                {activeDet.detection_type} only until revoked. Global detection
                thresholds are never changed.
              </div>
            )}

            {errorMsg && <div className="banner banner-offline">{errorMsg}</div>}
            {statusMsg && (
              <div className="banner banner-info" role="status">
                {statusMsg}
              </div>
            )}

            <button
              type="submit"
              className="btn btn-primary"
              disabled={submitting}
            >
              {submitting ? "Submitting..." : "Save Feedback"}
            </button>

            <div style={{ marginTop: "12px" }}>
              <h3 style={{ fontSize: "0.9rem", margin: "0 0 8px" }}>
                Feedback History ({feedbackHistory.length})
              </h3>
              {feedbackHistory.length === 0 ? (
                <div className="state-box">No analyst feedback recorded yet.</div>
              ) : (
                <ul>
                  {feedbackHistory.map((item) => (
                    <li key={item.feedback_id}>
                      <span className="mono">{item.created_at}</span> —{" "}
                      <strong>{item.verdict}</strong>
                      {item.reclassified_type
                        ? ` (${item.reclassified_type})`
                        : ""}
                      : {item.note || "(no note)"}
                    </li>
                  ))}
                </ul>
              )}
            </div>
          </form>
        )}
      </section>

      <section className="panel" aria-label="Visible suppressions">
        <div className="panel-header">
          <h2 className="panel-title">
            Suppression Rules ({suppressions.length})
          </h2>
        </div>

        {suppressions.length === 0 ? (
          <div className="state-box">
            No suppression rules configured. All high-severity detections alert
            normally.
          </div>
        ) : (
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>Status</th>
                  <th>Scope (IP + Rule)</th>
                  <th>Reason</th>
                  <th>Action</th>
                </tr>
              </thead>
              <tbody>
                {suppressions.map((rule) => (
                  <tr key={rule.suppression_id}>
                    <td>
                      {rule.active ? (
                        <span className="pill pill-stale">ACTIVE</span>
                      ) : (
                        <span className="pill">REVOKED</span>
                      )}
                    </td>
                    <td className="mono">
                      {rule.source_ip} / {rule.detection_type}
                      {rule.service ? ` (${rule.service})` : ""}
                    </td>
                    <td>{rule.reason}</td>
                    <td>
                      {rule.active ? (
                        <button
                          type="button"
                          className="btn btn-sm btn-danger"
                          onClick={() => onRevokeSuppression(rule.suppression_id)}
                        >
                          Revoke
                        </button>
                      ) : (
                        <span className="meta-time mono">
                          Revoked {rule.revoked_at || ""}
                        </span>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>
    </div>
  );
}
