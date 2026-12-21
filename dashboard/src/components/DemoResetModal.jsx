import React, { useState } from "react";
import { postJson } from "../api";

export function DemoResetModal({ open, onClose, onResetDone }) {
  const [confirmText, setConfirmText] = useState("");
  const [clearLogs, setClearLogs] = useState(false);
  const [submitting, setSubmitting] = useState(false);
  const [errorMsg, setErrorMsg] = useState("");

  if (!open) {
    return null;
  }

  async function handleConfirmReset(e) {
    e.preventDefault();
    setSubmitting(true);
    setErrorMsg("");
    try {
      await postJson("/demo/reset", {
        confirm: confirmText.trim(),
        clear_logs: clearLogs,
      });
      setConfirmText("");
      setClearLogs(false);
      await onResetDone();
      onClose();
    } catch (err) {
      setErrorMsg(err.message || "Reset failed.");
    } finally {
      setSubmitting(false);
    }
  }

  return (
    <div className="modal-backdrop" role="presentation">
      <div
        className="modal-card"
        role="dialog"
        aria-modal="true"
        aria-label="Confirm demo reset"
      >
        <h2 className="panel-title" style={{ color: "#B13419" }}>
          Confirm Safe Demo Reset
        </h2>
        <p className="meta-time" style={{ fontSize: "0.9rem" }}>
          This permanently clears demo events, detections, alerts, feedback, and
          suppressions from local SQLite storage. Type{" "}
          <code className="mono">RESET_DEMO_DATA</code> to confirm.
        </p>

        <form onSubmit={handleConfirmReset} className="stack-sm">
          <div className="field">
            <label htmlFor="reset-confirm-input">Confirmation Token</label>
            <input
              id="reset-confirm-input"
              className="input mono"
              type="text"
              placeholder="RESET_DEMO_DATA"
              value={confirmText}
              onChange={(e) => setConfirmText(e.target.value)}
              required
            />
          </div>

          <label className="checkbox-row">
            <input
              type="checkbox"
              checked={clearLogs}
              onChange={(e) => setClearLogs(e.target.checked)}
            />
            <span>Also delete local logs/events.jsonl* files</span>
          </label>

          {errorMsg && <div className="banner banner-offline">{errorMsg}</div>}

          <div className="row-wrap" style={{ justifyContent: "flex-end" }}>
            <button type="button" className="btn" onClick={onClose}>
              Cancel
            </button>
            <button
              type="submit"
              className="btn btn-danger"
              disabled={submitting || confirmText.trim() !== "RESET_DEMO_DATA"}
            >
              {submitting ? "Resetting..." : "Confirm Demo Reset"}
            </button>
          </div>
        </form>
      </div>
    </div>
  );
}
