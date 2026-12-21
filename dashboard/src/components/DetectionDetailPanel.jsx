import React, { useState } from "react";
import { fetchReportContent, postJson, triggerTextDownload } from "../api";
import { SeverityBadge } from "./SeverityBadge";

export function DetectionDetailPanel({
  detection,
  reportData,
  feedbackHistory,
  loading,
  error,
  aiConfig,
  onSummaryUpdated,
  onClose,
  onOpenFeedback,
}) {
  const [downloadStatus, setDownloadStatus] = useState("");
  const [summarizing, setSummarizing] = useState(false);
  const [summaryStatus, setSummaryStatus] = useState("");

  if (!detection) {
    return null;
  }

  async function handleGenerateSummary() {
    setSummarizing(true);
    setSummaryStatus("");
    try {
      const res = await postJson(
        `/detections/${encodeURIComponent(detection.detection_id)}/summarize`
      );
      setSummaryStatus(res.message || "Summary updated.");
      if (onSummaryUpdated && res.detection) {
        await onSummaryUpdated(res.detection);
      }
    } catch (err) {
      setSummaryStatus(err.message || "Summary request failed; keeping template.");
    } finally {
      setSummarizing(false);
    }
  }

  async function handleDownload(format) {
    setDownloadStatus(`Preparing ${format.toUpperCase()} download...`);
    try {
      const content = await fetchReportContent(detection.detection_id, format);
      const ext = format === "markdown" ? "md" : format;
      const mime =
        format === "html"
          ? "text/html;charset=utf-8"
          : format === "markdown"
            ? "text/markdown;charset=utf-8"
            : "application/json;charset=utf-8";
      const serialized =
        typeof content === "string" ? content : JSON.stringify(content, null, 2);
      triggerTextDownload(
        `incident_${detection.detection_id.slice(0, 12)}.${ext}`,
        serialized,
        mime
      );
      setDownloadStatus(`Downloaded ${ext.toUpperCase()} report.`);
    } catch (err) {
      setDownloadStatus(`Download failed: ${err.message}`);
    }
  }

  return (
    <section className="panel" aria-label="Detection detail inspector">
      <div className="panel-header">
        <div className="row-wrap">
          <SeverityBadge severity={detection.severity} />
          <h2 className="panel-title">
            Detection Detail: {detection.detection_type}
          </h2>
          {detection.suppressed && (
            <span className="pill pill-stale">SUPPRESSED</span>
          )}
        </div>
        <div className="row-wrap">
          <button
            type="button"
            className="btn btn-sm"
            onClick={() => onOpenFeedback(detection)}
          >
            Submit Feedback
          </button>
          <button type="button" className="btn btn-sm" onClick={onClose}>
            Close Detail
          </button>
        </div>
      </div>

      {error && <div className="banner banner-warn">{error}</div>}
      {loading && <div className="state-box">Loading detection evidence...</div>}

      <div className="grid-2" style={{ marginTop: "10px" }}>
        <div className="stack-sm">
          <div>
            <strong>Detection ID:</strong>{" "}
            <span className="mono">{detection.detection_id}</span>
          </div>
          <div>
            <strong>Source IP:</strong>{" "}
            <span className="mono">{detection.source_ip}</span>
          </div>
          <div>
            <strong>MITRE Mapping:</strong>{" "}
            <span className="mono">{detection.mitre_id}</span> —{" "}
            {detection.mitre_name} ({detection.mitre_tactic},{" "}
            {detection.mitre_framework})
          </div>
          <div>
            <strong>Rule Reason:</strong> {detection.reason}
          </div>
        </div>

        <div className="stack-sm">
          <div>
            <strong>Heuristic Confidence Score:</strong>{" "}
            <span className="mono">{Number(detection.confidence).toFixed(2)}</span>{" "}
            <span className="pill pill-loopback">
              Heuristic score (not a probability)
            </span>
          </div>
          <div>
            <strong>Summary Source:</strong>{" "}
            <span className="mono">{detection.summary_source}</span>
          </div>
          <div>
            <strong>Summary:</strong> {detection.summary}
          </div>
          <div className="row-wrap">
            <button
              type="button"
              className="btn btn-sm btn-primary"
              disabled={summarizing}
              onClick={handleGenerateSummary}
            >
              {summarizing ? "Generating AI Summary..." : "Generate AI Summary"}
            </button>
            {(!aiConfig?.enabled || !aiConfig?.key_present) && (
              <span className="meta-time">
                BYOK off — configure a key under AI Settings to use an external model.
              </span>
            )}
          </div>
          {summaryStatus && (
            <div className="banner banner-info" role="status">
              <span>{summaryStatus}</span>
            </div>
          )}
          <div className="row-wrap">
            <button
              type="button"
              className="btn btn-sm"
              onClick={() => handleDownload("json")}
            >
              Download JSON
            </button>
            <button
              type="button"
              className="btn btn-sm"
              onClick={() => handleDownload("markdown")}
            >
              Download Markdown
            </button>
            <button
              type="button"
              className="btn btn-sm btn-primary"
              onClick={() => handleDownload("html")}
            >
              Download HTML (Sandboxed)
            </button>
          </div>
          {downloadStatus && (
            <div className="meta-time" role="status">
              {downloadStatus}
            </div>
          )}
        </div>
      </div>

      {detection.summary_brief && (
        <section className="ai-brief-card" aria-label="AI security learning brief">
          <div className="ai-brief-header">
            <div className="row-wrap">
              <h3 className="ai-brief-title">AI Security Brief &amp; Learning Breakdown</h3>
              <span className="pill pill-online">{detection.summary_source}</span>
              <span className="pill pill-loopback mono">{detection.mitre_id}</span>
            </div>
            <span className="meta-time">
              Plain-English educational guide — severity, type, and MITRE ID remain rule-locked.
            </span>
          </div>

          <div className="ai-brief-grid">
            <div className="ai-brief-item">
              <div className="ai-brief-label">1. What Happened (Plain Overview)</div>
              <p className="ai-brief-text">{detection.summary_brief.what_happened}</p>
            </div>

            <div className="ai-brief-item">
              <div className="ai-brief-label">2. Why It Triggered (Detection Logic &amp; MITRE)</div>
              <p className="ai-brief-text">{detection.summary_brief.why_triggered}</p>
            </div>

            <div className="ai-brief-item">
              <div className="ai-brief-label">3. Root Cause &amp; Real-World Risk</div>
              <p className="ai-brief-text">{detection.summary_brief.root_cause_and_risk}</p>
            </div>

            <div className="ai-brief-item">
              <div className="ai-brief-label">4. How To Prevent It (Practical Defense)</div>
              <ul className="ai-brief-list">
                {(detection.summary_brief.how_to_prevent || []).map((step, idx) => (
                  <li key={idx}>{step}</li>
                ))}
              </ul>
            </div>
          </div>

          <div className="ai-brief-takeaway">
            <div className="ai-brief-label">5. Key Security Learning Note</div>
            <p className="ai-brief-text">{detection.summary_brief.learning_takeaway}</p>
          </div>
        </section>
      )}

      <h3 style={{ marginTop: "18px", fontSize: "0.95rem" }}>
        Evidence Events ({detection.evidence_event_ids.length} IDs)
      </h3>
      {reportData?.what_was_tried && reportData.what_was_tried.length > 0 ? (
        <div className="table-wrap">
          <table>
            <thead>
              <tr>
                <th>Timestamp</th>
                <th>Service</th>
                <th>Event Type</th>
                <th>Event ID</th>
                <th>Untrusted Input (Inert Text Only)</th>
              </tr>
            </thead>
            <tbody>
              {reportData.what_was_tried.map((item) => (
                <tr key={item.event_id}>
                  <td className="mono">{item.timestamp}</td>
                  <td className="mono">{item.service}</td>
                  <td className="mono">{item.event_type}</td>
                  <td className="mono">{item.event_id}</td>
                  <td>
                    <code className="raw-snippet mono">
                      {item.raw_input_redacted}
                    </code>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      ) : (
        <div className="state-box">
          Evidence IDs: {detection.evidence_event_ids.join(", ")}
        </div>
      )}

      {reportData?.recommended_next_steps && (
        <div style={{ marginTop: "16px" }}>
          <h3 style={{ fontSize: "0.95rem" }}>Recommended Next Steps</h3>
          <ol>
            {reportData.recommended_next_steps.map((step, i) => (
              <li key={i}>{step}</li>
            ))}
          </ol>
        </div>
      )}

      {feedbackHistory && feedbackHistory.length > 0 && (
        <div style={{ marginTop: "16px" }}>
          <h3 style={{ fontSize: "0.95rem" }}>
            Analyst Feedback History ({feedbackHistory.length})
          </h3>
          <ul>
            {feedbackHistory.map((fb) => (
              <li key={fb.feedback_id}>
                <span className="mono">{fb.created_at}</span> —{" "}
                <strong>{fb.verdict}</strong>
                {fb.reclassified_type ? ` (${fb.reclassified_type})` : ""}:{" "}
                {fb.note || "(no note)"}
              </li>
            ))}
          </ul>
        </div>
      )}
    </section>
  );
}
