import React, { useRef, useState } from "react";
import { IconKey, IconPlay, IconTerminal, IconZap } from "./GameIcons";

const MAX_IMPORT_BYTES = 16 * 1024;

export function DetectiveStartScreen({
  starting = false,
  importing = false,
  sessionExpired = false,
  errorMsg = "",
  onStartGuest,
  onLoadFileText,
}) {
  const [dragActive, setDragActive] = useState(false);
  const [localError, setLocalError] = useState("");
  const fileInputRef = useRef(null);

  async function processFile(file) {
    setLocalError("");
    if (!file) return;
    const isJsonName = file.name.toLowerCase().endsWith(".json");
    const isJsonType = !file.type || file.type === "application/json" || file.type === "text/plain";
    if (!isJsonName && !isJsonType) {
      setLocalError("Please choose a .json progress file.");
      return;
    }
    if (file.size > MAX_IMPORT_BYTES) {
      setLocalError("Progress file is larger than 16 KB.");
      return;
    }
    try {
      const text = await file.text();
      await onLoadFileText(text, file.name);
    } catch {
      setLocalError("Unable to read the selected file.");
    }
  }

  function handleDrop(e) {
    e.preventDefault();
    setDragActive(false);
    const file = e.dataTransfer?.files?.[0];
    processFile(file);
  }

  const shownError = localError || errorMsg;

  return (
    <section
      className={`gm-launch-wrap ${dragActive ? "gm-launch-drag" : ""}`}
      aria-label="Start SOC Detective"
      onDragOver={(e) => {
        e.preventDefault();
        setDragActive(true);
      }}
      onDragLeave={(e) => {
        if (e.currentTarget === e.target) setDragActive(false);
      }}
      onDrop={handleDrop}
    >
      {/* Unified Launch Hero */}
      <div className="gm-hud-hero gm-launch-hero">
        <div className="gm-launch-copy">
          <span className="gm-kicker mono">
            <IconZap size={12} /> BAITSCRIBE // INTERACTIVE CYBER LAB
          </span>
          <h2 className="gm-launch-title">
            Two Labs. <em>Zero Risk.</em> Pure Skill.
          </h2>
          <p className="det-hero-lead gm-launch-lead">
            Play 100 hands-on security cases inside a safe, in-memory sandbox — no
            real shell, no account, and instant progress inside your browser.
          </p>

          {sessionExpired && (
            <div className="banner banner-stale" role="alert">
              <span>
                Your guest session expired or was cleared. Start a new guest
                session or reload a saved progress file to continue.
              </span>
            </div>
          )}

          {shownError && (
            <div className="banner banner-offline" role="alert">
              <span>{shownError}</span>
            </div>
          )}

          <div className="det-start-actions">
            <button
              type="button"
              className="gm-cta-beacon"
              disabled={starting || importing}
              onClick={onStartGuest}
            >
              <span className="gm-cta-icon">
                <IconPlay size={14} />
              </span>
              <span className="gm-cta-copy">
                <span className="gm-cta-sub mono">NO SIGN-UP NEEDED</span>
                <strong>{starting ? "Starting..." : "Start as guest"}</strong>
              </span>
            </button>

            <button
              type="button"
              className="btn gm-restore-btn"
              disabled={starting || importing}
              onClick={() => fileInputRef.current?.click()}
            >
              {importing ? "Validating..." : "Load progress file"}
            </button>

            <input
              ref={fileInputRef}
              type="file"
              accept=".json,application/json"
              className="sr-only"
              aria-label="Choose progress JSON file"
              onChange={(e) => {
                const f = e.target.files?.[0];
                e.target.value = "";
                processFile(f);
              }}
            />
          </div>

          <p className="gm-launch-footnote">
            Uses a random <strong>HttpOnly</strong> cookie lasting{" "}
            <strong>24 hours</strong> (zero accounts, emails, localStorage, or
            sessionStorage). Drag &amp; drop a <code className="mono">.json</code>{" "}
            progress file (max 16 KB) anywhere here — imported files unlock
            levels as <strong>UNVERIFIED</strong> (casual play only, never
            verified XP).
          </p>
        </div>
      </div>

      {/* Balanced Dual-Game Preview Row */}
      <div className="gm-launch-cards">
        <article className="gm-preview-card">
          <div className="gm-preview-top">
            <span className="gm-orb gm-node-active">
              <IconKey size={15} />
            </span>
            <span className="gm-kicker mono">GAME 1 · 50 LEVELS</span>
          </div>
          <h3 className="gm-preview-title">SOC Detective</h3>
          <p className="det-muted det-small">
            Investigate synthetic SSH, web, and cloud API logs across 5 Kill-Chain
            acts: brute force, SQLi, IMDS probes, prompt injection &amp; MITRE verdicts.
          </p>
          <div className="gm-preview-tags mono">
            <span>Act I–V</span>
            <span>RFC 5737 Logs</span>
            <span>MITRE ATT&amp;CK</span>
          </div>
        </article>

        <article className="gm-preview-card">
          <div className="gm-preview-top">
            <span className="gm-orb gm-node-done">
              <IconTerminal size={15} />
            </span>
            <span className="gm-kicker mono" style={{ color: "var(--gm-done-glow)" }}>
              GAME 2 · 50 LEVELS
            </span>
          </div>
          <h3 className="gm-preview-title">Kali Linux Lab</h3>
          <p className="det-muted det-small">
            Master simulated Kali CLI from beginner to expert: hidden files, pipe
            puzzles, Base64/ROT13/hex decoding, SHA-256 audits, <code>strings</code> &amp;{" "}
            <code>sudo</code> root vaults.
          </p>
          <div className="gm-preview-tags mono">
            <span>Password Gates</span>
            <span>Output Puzzles</span>
            <span>Root Vaults</span>
          </div>
        </article>
      </div>
    </section>
  );
}
