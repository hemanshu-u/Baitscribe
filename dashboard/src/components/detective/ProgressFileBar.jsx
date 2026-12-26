import React, { useRef, useState } from "react";

const MAX_IMPORT_BYTES = 16 * 1024;

export function ProgressFileBar({
  downloading = false,
  importing = false,
  erasing = false,
  hasUnverified = false,
  disabled = false,
  onDownload,
  onUploadText,
  onEraseData,
}) {
  const [expanded, setExpanded] = useState(false);
  const [dragActive, setDragActive] = useState(false);
  const [fileError, setFileError] = useState("");
  const [confirmEraseOpen, setConfirmEraseOpen] = useState(false);
  const inputRef = useRef(null);

  async function handleFile(file) {
    setFileError("");
    if (!file) return;
    const isJsonName = file.name.toLowerCase().endsWith(".json");
    const isJsonMime =
      !file.type || file.type === "application/json" || file.type === "text/plain";
    if (!isJsonName && !isJsonMime) {
      setFileError("Only .json progress files are accepted.");
      return;
    }
    if (file.size > MAX_IMPORT_BYTES) {
      setFileError("File exceeds the 16 KB progress-file limit.");
      return;
    }
    try {
      const rawText = await file.text();
      await onUploadText(rawText, file.name);
    } catch {
      setFileError("Could not read the chosen file.");
    }
  }

  return (
    <section
      className={`panel det-progress-bar ${expanded ? "" : "det-progress-bar-compact"}`}
      aria-label="Progress file controls"
    >
      <button
        type="button"
        className="det-act-toggle"
        aria-expanded={expanded}
        onClick={() => setExpanded((prev) => !prev)}
      >
        <div className="det-act-title-block">
          <span className="det-chevron mono" aria-hidden="true">
            {expanded ? "▾" : "▸"}
          </span>
          <span className="det-eyebrow mono">PROGRESS FILE</span>
          {hasUnverified && (
            <span className="det-badge det-badge-unverified">UNVERIFIED</span>
          )}
        </div>
        <span className="det-muted det-small">
          {expanded ? "Hide controls" : "Save, load, or erase"}
        </span>
      </button>

      {expanded && (
        <>
          <div className="det-progress-row det-progress-body">
            <div className="det-progress-info">
              <p className="det-muted det-small">
                Guest sessions expire in 24h. Imported files are always labeled{" "}
                <strong>UNVERIFIED</strong> (casual play only, never verified XP)
                because anyone can edit a JSON file.
              </p>
            </div>

            <div className="det-progress-actions">
              <button
                type="button"
                className="btn btn-sm"
                disabled={disabled || downloading}
                onClick={onDownload}
              >
                {downloading ? "Downloading..." : "Download progress"}
              </button>

              <button
                type="button"
                className={`btn btn-sm ${dragActive ? "det-btn-drag" : ""}`}
                disabled={disabled || importing}
                onClick={() => inputRef.current?.click()}
                onDragOver={(e) => {
                  e.preventDefault();
                  setDragActive(true);
                }}
                onDragLeave={() => setDragActive(false)}
                onDrop={(e) => {
                  e.preventDefault();
                  setDragActive(false);
                  handleFile(e.dataTransfer?.files?.[0]);
                }}
              >
                {importing ? "Validating..." : "Load progress"}
              </button>

              <input
                ref={inputRef}
                type="file"
                accept=".json,application/json"
                className="sr-only"
                aria-label="Upload progress JSON file"
                onChange={(e) => {
                  const f = e.target.files?.[0];
                  e.target.value = "";
                  handleFile(f);
                }}
              />

              <button
                type="button"
                className="btn btn-sm btn-danger"
                disabled={disabled || erasing}
                onClick={() => setConfirmEraseOpen(true)}
              >
                Erase my data
              </button>
            </div>
          </div>

          <div
            className={`det-inline-drop ${dragActive ? "det-dropzone-active" : ""}`}
            onDragOver={(e) => {
              e.preventDefault();
              setDragActive(true);
            }}
            onDragLeave={() => setDragActive(false)}
            onDrop={(e) => {
              e.preventDefault();
              setDragActive(false);
              handleFile(e.dataTransfer?.files?.[0]);
            }}
          >
            Drag and drop a progress <code className="mono">.json</code> file here (max 16 KB)
          </div>

          {fileError && (
            <div className="banner banner-offline det-compact-banner" role="alert">
              <span>{fileError}</span>
            </div>
          )}
        </>
      )}

      {confirmEraseOpen && (
        <div className="modal-backdrop" role="presentation">
          <div
            className="modal-card"
            role="dialog"
            aria-modal="true"
            aria-label="Confirm erase guest game data"
          >
            <h3 className="panel-title">Erase Guest Game Data?</h3>
            <p className="det-muted">
              This immediately deletes your guest session, verified XP,
              unverified imports, hints, stars, and command counts from local
              SQLite storage (<code className="mono">DELETE /game/session</code>).
              Download your progress first if you want to keep a backup.
            </p>
            <div className="row-wrap" style={{ justifyContent: "flex-end" }}>
              <button
                type="button"
                className="btn"
                onClick={() => setConfirmEraseOpen(false)}
              >
                Cancel
              </button>
              <button
                type="button"
                className="btn btn-danger"
                disabled={erasing}
                onClick={async () => {
                  await onEraseData();
                  setConfirmEraseOpen(false);
                }}
              >
                {erasing ? "Erasing..." : "Confirm Erase"}
              </button>
            </div>
          </div>
        </div>
      )}
    </section>
  );
}
