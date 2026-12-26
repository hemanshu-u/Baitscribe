import React, { useEffect, useMemo, useRef, useState } from "react";
import {
  IconCheck,
  IconKey,
  IconLock,
  IconPipe,
  IconPlay,
  IconTerminal,
  IconZap,
  ProgressRing,
  StarRow,
} from "./GameIcons";

const KALI_TIERS = ["Beginner", "Intermediate", "Advanced", "Expert", "Master"];
const TIER_SUBTITLES = {
  Beginner: "Hidden files, navigation, filters & first decoders",
  Intermediate: "Hex, root vaults, SHA-256, strings & triage",
  Advanced: "rev, tr, uniq -d, nl, MD5 & double encoding",
  Expert: "Numeric sorting, SSH hunts, /opt & rogue sockets",
  Master: "Triple decoding, split vaults & Kali Master Finale",
};
const KALI_COMMANDS_HINT = [
  "ls", "cd", "pwd", "find", "cat", "nl", "head", "tail", "grep", "wc",
  "sort", "uniq", "cut", "rev", "tr", "base64", "rot13", "xxd", "sha256sum",
  "md5sum", "strings", "whoami", "id", "env", "sudo", "su", "exit", "ps",
  "ss", "systemctl", "ip", "uname", "neofetch", "lsb_release",
  "file", "stat", "echo", "help", "clear",
];

function challengeBadge(type) {
  if (type === "password_gate") return { label: "PASSWORD GATE", cls: "det-badge-open", Icon: IconKey };
  if (type === "output_match") return { label: "OUTPUT MATCH", cls: "det-badge-verified", Icon: IconTerminal };
  return { label: "PIPE PUZZLE", cls: "det-badge-unverified", Icon: IconPipe };
}

function formatKaliPrompt(isRoot, cwd) {
  if (isRoot) {
    if (cwd === "/root") return "root@kali:~#";
    return `root@kali:${cwd}#`;
  }
  if (cwd === "/home/kali") return "kali@kali:~$";
  if (cwd.startsWith("/home/kali/")) return `kali@kali:~${cwd.slice("/home/kali".length)}$`;
  return `kali@kali:${cwd}$`;
}

function formatStars(count) {
  const safe = Math.max(0, Math.min(3, Number(count || 0)));
  return `${"★".repeat(safe)}${"☆".repeat(3 - safe)} (${safe}/3)`;
}

export function KaliLabView({
  kaliData = null,
  rateLimitSeconds = 0,
  errorMsg = "",
  onRunKaliCommand,
  onRequestKaliHint,
  onSubmitKaliAnswer,
}) {
  const levels = kaliData?.levels || [];
  const currentUnlocked = kaliData?.current_unlocked_level || 1;
  const activeTier =
    KALI_TIERS[Math.min(4, Math.max(0, Math.ceil(currentUnlocked / 10) - 1))];

  const [expandedTiers, setExpandedTiers] = useState(() => ({ [activeTier]: true }));
  const [selectedId, setSelectedId] = useState(null);
  const [cmdInput, setCmdInput] = useState("");
  const [entries, setEntries] = useState([]);
  const [history, setHistory] = useState([]);
  const [historyIdx, setHistoryIdx] = useState(-1);
  const [cwd, setCwd] = useState("/home/kali");
  const [isRoot, setIsRoot] = useState(false);
  const [running, setRunning] = useState(false);
  const [hintLoading, setHintLoading] = useState(false);
  const [submitting, setSubmitting] = useState(false);
  const [answerText, setAnswerText] = useState("");
  const [feedback, setFeedback] = useState(null);
  const inputRef = useRef(null);
  const scrollEndRef = useRef(null);
  const prevRunningRef = useRef(false);

  useEffect(() => {
    setExpandedTiers((prev) => ({ ...prev, [activeTier]: true }));
  }, [activeTier]);

  useEffect(() => {
    setEntries([]);
    setCmdInput("");
    setHistory([]);
    setHistoryIdx(-1);
    setCwd("/home/kali");
    setIsRoot(false);
    setAnswerText("");
    setFeedback(null);
  }, [selectedId]);

  useEffect(() => {
    if (prevRunningRef.current && !running) {
      inputRef.current?.focus();
    }
    prevRunningRef.current = running;
  }, [running]);

  useEffect(() => {
    if (scrollEndRef.current && typeof scrollEndRef.current.scrollIntoView === "function") {
      scrollEndRef.current.scrollIntoView({ behavior: "smooth", block: "nearest" });
    }
  }, [entries.length, running]);

  const activeLevel = useMemo(
    () => levels.find((l) => l.id === selectedId) || null,
    [levels, selectedId]
  );

  async function runCmd(raw) {
    const trimmed = String(raw || "").trim();
    if (!trimmed || running || !activeLevel || rateLimitSeconds > 0) return;
    setHistory((prev) => (prev[prev.length - 1] === trimmed ? prev : [...prev, trimmed]).slice(-50));
    setHistoryIdx(-1);
    setCmdInput("");
    if (trimmed === "clear") {
      setEntries([]);
      return;
    }
    const promptShown = formatKaliPrompt(isRoot, cwd);
    setRunning(true);
    try {
      const res = await onRunKaliCommand({
        levelId: activeLevel.id,
        command: trimmed,
        cwd,
        isRoot,
      });
      if (!res) return;
      setCwd(res.cwd || cwd);
      setIsRoot(Boolean(res.is_root));
      setEntries((prev) =>
        [
          ...prev,
          {
            id: `${Date.now()}-${prev.length}`,
            prompt: promptShown,
            isRoot,
            command: trimmed,
            output: String(res.output ?? ""),
            ok: Boolean(res.ok),
            truncated: Boolean(res.truncated),
          },
        ].slice(-60)
      );
    } finally {
      setRunning(false);
    }
  }

  function handleKeyDown(e) {
    if (e.key === "ArrowUp") {
      if (history.length === 0) return;
      e.preventDefault();
      const next = historyIdx === -1 ? history.length - 1 : Math.max(0, historyIdx - 1);
      setHistoryIdx(next);
      setCmdInput(history[next]);
    } else if (e.key === "ArrowDown") {
      if (historyIdx === -1) return;
      e.preventDefault();
      if (historyIdx < history.length - 1) {
        const next = historyIdx + 1;
        setHistoryIdx(next);
        setCmdInput(history[next]);
      } else {
        setHistoryIdx(-1);
        setCmdInput("");
      }
    } else if (e.key === "Tab") {
      e.preventDefault();
      const parts = cmdInput.split(" ");
      const cur = parts[parts.length - 1] || "";
      const hits = KALI_COMMANDS_HINT.filter((c) => c.startsWith(cur) && c !== cur);
      if (hits.length === 1) {
        parts[parts.length - 1] = hits[0];
        setCmdInput(parts.join(" ") + " ");
      }
    } else if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "l") {
      e.preventDefault();
      setEntries([]);
    }
  }

  if (activeLevel) {
    const badge = challengeBadge(activeLevel.challenge_type);
    const submitLabel =
      activeLevel.challenge_type === "password_gate"
        ? "Paste Password to Unlock Next Level"
        : activeLevel.challenge_type === "output_match"
          ? "Submit Command Output"
          : "Submit Solved Output";
    const submitBtnText =
      activeLevel.challenge_type === "password_gate" ? "Unlock Next Level" : "Submit Output";
    const revealedHints = activeLevel.revealed_hints || [];
    const learnedNote =
      feedback?.what_you_learned ||
      (activeLevel.completed ? activeLevel.what_you_learned : null);

    return (
      <div className="det-mission-wrap">
        <div className="det-mission-bar">
          <button type="button" className="btn btn-sm" onClick={() => setSelectedId(null)}>
            ← Back to Kali Levels
          </button>
          <div className="det-mission-badges">
            <span className="det-badge det-badge-open mono">KALI L{activeLevel.level}</span>
            <span className="det-badge det-badge-neutral">{activeLevel.tier}</span>
            <span className={`det-badge ${badge.cls}`}>{badge.label}</span>
            <span className="det-badge det-badge-neutral mono">{activeLevel.xp_reward} XP</span>
            {activeLevel.completed && (
              <span className="det-badge det-badge-verified">
                COMPLETED ({activeLevel.best_stars}/3 ★)
              </span>
            )}
          </div>
        </div>

        {rateLimitSeconds > 0 && (
          <div className="banner banner-stale" role="alert">
            <span>
              Rate limited — wait <strong className="mono">{rateLimitSeconds}s</strong> before retrying.
            </span>
          </div>
        )}
        {errorMsg && (
          <div className="banner banner-offline" role="alert">
            <span>{errorMsg}</span>
          </div>
        )}

        <div className="det-workbench-grid">
          <div className="det-brief-col">
            <section className="panel det-story-panel">
              <span className="det-eyebrow mono">KALI LAB BRIEFING</span>
              <h2 className="panel-title">{activeLevel.title}</h2>
              <p className="det-prose">{activeLevel.story}</p>
              <div className="det-task-box">
                <span className="det-eyebrow mono">OBJECTIVE</span>
                <p className="det-task-text">{activeLevel.task}</p>
              </div>
              <div className="det-meta-chips">
                <div>
                  <span className="det-chip-heading">Suggested commands:</span>{" "}
                  {(activeLevel.recommended_commands || []).map((c) => (
                    <span key={c} className="det-static-pill mono">
                      {c}
                    </span>
                  ))}
                </div>
              </div>
            </section>

            <section
              className={`panel det-hints-panel ${
                revealedHints.length === 0 ? "det-hints-panel-compact" : ""
              }`}
              aria-label="Kali level hints"
            >
              <div
                className={`det-hints-head ${
                  revealedHints.length === 0 ? "det-hints-head-compact" : ""
                }`}
              >
                <div>
                  <h3 className="det-card-title" style={{ margin: 0 }}>
                    Hints ({activeLevel.hints_revealed}/{activeLevel.total_hints})
                  </h3>
                  <span className="det-muted det-small">Lowers stars, never XP</span>
                </div>
                <button
                  type="button"
                  className="btn btn-sm"
                  disabled={
                    hintLoading ||
                    activeLevel.hints_revealed >= activeLevel.total_hints ||
                    rateLimitSeconds > 0
                  }
                  onClick={async () => {
                    setHintLoading(true);
                    try {
                      await onRequestKaliHint(activeLevel.id);
                    } finally {
                      setHintLoading(false);
                    }
                  }}
                >
                  {hintLoading
                    ? "Loading..."
                    : activeLevel.hints_revealed >= activeLevel.total_hints
                      ? "All hints revealed"
                      : `Reveal Hint (Tier ${activeLevel.hints_revealed + 1})`}
                </button>
              </div>
              {revealedHints.length > 0 && (
                <ol className="det-hints-list">
                  {revealedHints.map((h) => (
                    <li key={h.tier} className="det-hint-item">
                      <span className="det-badge det-badge-neutral mono">Tier {h.tier}</span>
                      <span>{h.text}</span>
                    </li>
                  ))}
                </ol>
              )}
            </section>

            <section className="panel det-answer-panel" aria-label="Unlock or submit answer">
              <div className="det-hints-head" style={{ alignItems: "baseline", marginBottom: "8px" }}>
                <h3 className="det-card-title" style={{ margin: 0 }}>{submitLabel}</h3>
                <span className="det-muted det-small mono">
                  Wrong: {activeLevel.wrong_attempts}
                </span>
              </div>
              <form
                className="det-answer-form"
                onSubmit={async (e) => {
                  e.preventDefault();
                  if (!answerText.trim() || submitting || rateLimitSeconds > 0) return;
                  setSubmitting(true);
                  try {
                    const res = await onSubmitKaliAnswer(activeLevel.id, answerText.trim());
                    if (res) setFeedback(res);
                  } finally {
                    setSubmitting(false);
                  }
                }}
              >
                <input
                  id="kali-submit-input"
                  aria-label={submitLabel}
                  type="text"
                  className="input mono"
                  value={answerText}
                  onChange={(e) => setAnswerText(e.target.value)}
                  maxLength={256}
                  placeholder={
                    activeLevel.challenge_type === "password_gate"
                      ? "Paste discovered password or FLAG{...}"
                      : "Paste solved command output"
                  }
                  disabled={submitting || rateLimitSeconds > 0}
                />
                <div className="det-submit-row">
                  <button
                    type="submit"
                    className="btn btn-primary"
                    disabled={!answerText.trim() || submitting || rateLimitSeconds > 0}
                  >
                    {submitting ? "Checking..." : submitBtnText}
                  </button>
                </div>
              </form>

              {feedback?.result === "incorrect" && (
                <div className="banner banner-stale det-feedback-box" role="alert">
                  <span>Incorrect — inspect the terminal output again or reveal a hint.</span>
                </div>
              )}

              {(feedback?.result === "correct" || activeLevel.completed) && learnedNote && (
                <div className="det-success-box" role="status">
                  <div className="det-success-head">
                    <strong>
                      {feedback?.result === "correct"
                        ? `Unlocked! +${feedback.xp_earned} XP · ${feedback.stars_earned}/3 ★`
                        : `Level Completed (${activeLevel.best_stars}/3 ★)`}
                    </strong>
                    {feedback?.next_unlocked_level && (
                      <button
                        type="button"
                        className="btn btn-sm btn-primary"
                        onClick={() => {
                          const nxt = levels.find((l) => l.level === feedback.next_unlocked_level);
                          setSelectedId(nxt ? nxt.id : null);
                        }}
                      >
                        Next Level (L{feedback.next_unlocked_level}) →
                      </button>
                    )}
                  </div>
                  <p className="det-learned-text">
                    <strong>What you learned:</strong> {learnedNote}
                  </p>
                </div>
              )}
            </section>
          </div>

          <section className="det-term-shell" aria-label="Simulated Kali Linux terminal">
            <div className="det-term-topbar">
              <div className="det-term-title-group">
                <span className="det-term-dot det-dot-red" aria-hidden="true" />
                <span className="det-term-dot det-dot-amber" aria-hidden="true" />
                <span className="det-term-dot det-dot-green" aria-hidden="true" />
                <span className="det-term-label mono">KALI SANDBOX // IN-MEMORY</span>
              </div>
              <button
                type="button"
                className="btn btn-sm"
                onClick={() => setEntries([])}
                disabled={entries.length === 0}
              >
                Clear
              </button>
            </div>

            <div
              className="det-term-output mono"
              role="log"
              aria-live="polite"
              onClick={(e) => {
                if (e.target.closest("button")) return;
                if (typeof window !== "undefined" && window.getSelection?.()?.toString()) return;
                inputRef.current?.focus();
              }}
            >
              {entries.length === 0 && !running && (
                <div className="det-term-empty">
                  Kali virtual lab — type <span className="det-term-em">help</span> to list commands.
                </div>
              )}
              {entries.map((entry) => (
                <div key={entry.id} className="det-term-block">
                  <div className="det-term-cmd-row">
                    <span
                      className={
                        entry.isRoot ? "det-term-prompt det-term-prompt-root" : "det-term-prompt"
                      }
                    >
                      {entry.prompt}
                    </span>{" "}
                    <span className="det-term-cmd-text">{entry.command}</span>
                  </div>
                  <pre className={entry.ok ? "det-term-stdout" : "det-term-stderr"}>
                    {entry.output || "(no output)"}
                  </pre>
                  {entry.truncated && (
                    <div className="det-trunc-pill" role="status">
                      OUTPUT TRUNCATED
                    </div>
                  )}
                </div>
              ))}
              {running ? (
                <div className="det-term-running">Running...</div>
              ) : (
                <form
                  className="det-term-inline-form"
                  onSubmit={(e) => {
                    e.preventDefault();
                    runCmd(cmdInput);
                  }}
                >
                  <label
                    htmlFor="kali-term-input"
                    className={
                      isRoot
                        ? "det-term-prompt det-term-prompt-root mono"
                        : "det-term-prompt mono"
                    }
                  >
                    {formatKaliPrompt(isRoot, cwd)}
                  </label>
                  <input
                    id="kali-term-input"
                    ref={inputRef}
                    type="text"
                    className="det-term-inline-input mono"
                    value={cmdInput}
                    onChange={(e) => {
                      setCmdInput(e.target.value);
                      if (historyIdx !== -1) setHistoryIdx(-1);
                    }}
                    onKeyDown={handleKeyDown}
                    placeholder="type a command and press Enter..."
                    autoComplete="off"
                    spellCheck={false}
                    maxLength={256}
                    disabled={rateLimitSeconds > 0}
                  />
                </form>
              )}
              <div ref={scrollEndRef} />
            </div>
          </section>
        </div>
      </div>
    );
  }

  const totalDone = kaliData?.completed_count ?? 0;
  const totalCount = kaliData?.total_levels ?? (levels.length || 50);
  const totalXp = kaliData?.total_xp ?? 0;
  const maxXp = kaliData?.max_possible_xp ?? 8690;
  const totalStars = kaliData?.total_stars ?? 0;
  const maxStars = kaliData?.max_stars ?? totalCount * 3;
  const xpPct = maxXp > 0 ? Math.min(100, Math.round((totalXp / maxXp) * 100)) : 0;
  const nextMission = levels.find((l) => l.level === currentUnlocked && l.unlocked) || null;

  return (
    <div className="gm-stage">
      {/* Unified Game HUD Hero */}
      <section className="gm-hud-hero" aria-label="Kali Linux Lab map">
        <div className="gm-hud-left">
          <ProgressRing value={totalDone} max={totalCount} label="Kali levels solved" size={82} />
          <div className="gm-hud-meta">
            <span className="gm-kicker mono">
              <IconTerminal size={12} /> KALI WARGAME · CAMPAIGN MAP
            </span>
            <h2 className="gm-hero-title">Kali Linux Lab</h2>
            <div className="gm-hud-stats mono">
              <span className="gm-stat-pill">
                <IconZap size={12} /> {totalXp} / {maxXp} XP
              </span>
              <span className="gm-stat-pill">
                <StarRow count={totalStars > 0 ? 1 : 0} total={1} size={12} /> {totalStars}/{maxStars} Stars
              </span>
              <span className="gm-stat-pill gm-stat-tier">{activeTier} Tier</span>
            </div>
            <div className="gm-xp-track" aria-hidden="true">
              <div className="gm-xp-fill" style={{ width: `${xpPct}%` }} />
            </div>
          </div>
        </div>

        {nextMission && (
          <button
            type="button"
            className="gm-cta-beacon"
            onClick={() => setSelectedId(nextMission.id)}
          >
            <span className="gm-cta-icon">
              <IconPlay size={14} />
            </span>
            <span className="gm-cta-copy">
              <span className="gm-cta-sub mono">ACTIVE MISSION</span>
              <strong>Continue Level {nextMission.level} →</strong>
            </span>
          </button>
        )}
      </section>

      {/* Connected Node Circuit Map */}
      <div className="gm-sector-stack">
        {KALI_TIERS.map((tier, tierIdx) => {
          const tierLevels = levels.filter((l) => l.tier === tier);
          const done = tierLevels.filter((l) => l.completed).length;
          const open = Boolean(expandedTiers[tier]);
          const pct = tierLevels.length ? Math.round((done / tierLevels.length) * 100) : 0;
          const tierDone = tierLevels.length > 0 && done === tierLevels.length;

          return (
            <section
              key={tier}
              className={`gm-sector ${open ? "gm-sector-open" : ""} ${tierDone ? "gm-sector-done" : ""}`}
            >
              <button
                type="button"
                className="gm-sector-head"
                aria-expanded={open}
                onClick={() => setExpandedTiers((prev) => ({ ...prev, [tier]: !prev[tier] }))}
              >
                <div className="gm-sector-title-wrap">
                  <span className="gm-sector-num mono">0{tierIdx + 1}</span>
                  <div>
                    <div className="gm-sector-title">{tier}</div>
                    <div className="gm-sector-sub">{TIER_SUBTITLES[tier]}</div>
                  </div>
                </div>
                <div className="gm-sector-right mono">
                  <span className="gm-sector-progress-pill">
                    {done}/{tierLevels.length} solved
                  </span>
                  <span className="gm-chevron">{open ? "▾" : "▸"}</span>
                </div>
              </button>

              <div className="gm-sector-bar" aria-hidden="true">
                <div className="gm-sector-bar-fill" style={{ width: `${pct}%` }} />
              </div>

              {open && (
                <div className="gm-node-grid-5" aria-label={`${tier} mission nodes`}>
                  {tierLevels.map((lvl) => {
                    const locked = !lvl.unlocked;
                    const isCurrent = lvl.unlocked && !lvl.completed;
                    const mode = challengeBadge(lvl.challenge_type);
                    const ModeIcon = mode.Icon;
                    const stateCls = locked
                      ? "gm-node-locked"
                      : lvl.completed
                        ? "gm-node-done"
                        : "gm-node-active";

                    return (
                      <button
                        key={lvl.id}
                        type="button"
                        disabled={locked}
                        className={`gm-node-card ${stateCls}`}
                        onClick={() => setSelectedId(lvl.id)}
                      >
                        <div className="gm-node-orb-row">
                          <span className={`gm-orb ${stateCls}`}>
                            {locked ? (
                              <IconLock size={14} />
                            ) : lvl.completed ? (
                              <IconCheck size={14} />
                            ) : (
                              <ModeIcon size={14} />
                            )}
                          </span>
                          <span className="gm-node-lvl mono">Level {lvl.level}</span>
                          {isCurrent && (
                            <span className="gm-live-tag mono">PLAY</span>
                          )}
                        </div>

                        <div className="gm-node-title">
                          {locked ? "Locked" : lvl.title}
                        </div>

                        <div className="gm-node-meta">
                          <span className="gm-mode-tag mono">
                            {locked ? "LOCKED" : lvl.completed ? "CLEARED" : mode.label}
                          </span>
                        </div>

                        <div className="gm-node-foot mono">
                          <span className="gm-xp-chip">
                            <IconZap size={10} /> {lvl.xp_reward} XP
                          </span>
                          {locked ? (
                            <span className="gm-node-dash">—</span>
                          ) : (
                            <StarRow count={lvl.best_stars} total={3} size={11} />
                          )}
                        </div>
                      </button>
                    );
                  })}
                </div>
              )}
            </section>
          );
        })}
      </div>
    </div>
  );
}
