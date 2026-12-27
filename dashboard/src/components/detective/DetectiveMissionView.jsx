import React, { useEffect, useMemo, useState } from "react";
import { DetectiveTerminal } from "./DetectiveTerminal";

const AI_STARTER_QUESTIONS = [
  "Which command flags help here?",
  "How do I filter out benign noise?",
  "What log field should I focus on?",
];

function previewStars(hintsUsed, wrongAttempts) {
  const h = Math.max(0, Number(hintsUsed || 0));
  const w = Math.max(0, Number(wrongAttempts || 0));
  if (h === 0 && w === 0) return 3;
  if (h >= 3 || h + w >= 3) return 1;
  return 2;
}

function extractTaskCandidateLabels(taskText) {
  // Purely reads labels already visibly printed inside this unlocked mission's task text.
  if (!taskText) return [];
  const match = String(taskText).match(/labels?:\s*([^.]+)\./i);
  if (!match) return [];
  return match[1]
    .split(",")
    .map((part) => part.trim())
    .filter((tok) => tok.length > 0 && tok.length <= 64);
}

export function DetectiveMissionView({
  mission,
  progressEntry = null,
  rateLimitSeconds = 0,
  terminalRunning = false,
  hintLoading = false,
  aiHintStatus = null,
  aiConsentLoading = false,
  aiHintLoading = false,
  aiHintReply = null,
  aiHintError = "",
  liveExamples = null,
  liveExamplesLoading = false,
  submitting = false,
  answerFeedback = null,
  errorMsg = "",
  onBackToMap,
  onRunCommand,
  onRequestHint,
  onAcceptAiConsent = null,
  onRequestAiHint = null,
  onInspectLiveDetection = null,
  onSubmitAnswer,
  onNextLevel,
}) {
  const [textAnswer, setTextAnswer] = useState("");
  const [numAnswer, setNumAnswer] = useState("");
  const [singleChoice, setSingleChoice] = useState("");
  const [multiChoices, setMultiChoices] = useState([]);
  const [listItems, setListItems] = useState([]);
  const [newItemInput, setNewItemInput] = useState("");
  const [aiQuestion, setAiQuestion] = useState("");

  useEffect(() => {
    setTextAnswer("");
    setNumAnswer("");
    setSingleChoice("");
    setListItems([]);
    setNewItemInput("");
    setAiQuestion("");
    if (mission?.choice_questions) {
      setMultiChoices(mission.choice_questions.map(() => ""));
    } else {
      setMultiChoices([]);
    }
  }, [mission?.id]);

  const taskLabels = useMemo(
    () => extractTaskCandidateLabels(mission?.task || ""),
    [mission?.task]
  );

  if (!mission) {
    return null;
  }

  const hintsRevealedList = progressEntry?.revealed_hints || [];
  const hintsUsed = progressEntry?.hints_revealed ?? mission.hints_revealed ?? 0;
  const totalHints = mission.total_hints ?? 3;
  const wrongAttempts = progressEntry?.wrong_attempts ?? 0;
  const commandsUsed =
    progressEntry?.terminal_commands_used ?? mission.terminal_commands_used ?? 0;
  const commandLimit =
    progressEntry?.terminal_command_limit ?? mission.terminal_command_limit ?? 150;
  const isVerifiedDone = Boolean(progressEntry?.completed ?? mission.completed);
  const isUnverifiedDone = Boolean(
    (progressEntry?.unverified_completed ?? mission.is_unverified) && !isVerifiedDone
  );
  const starsPreview = previewStars(hintsUsed, wrongAttempts);
  const hasMultiChoice = Array.isArray(mission.choice_questions) && mission.choice_questions.length > 0;
  const learnedNote =
    answerFeedback?.what_you_learned ||
    (isVerifiedDone ? progressEntry?.what_you_learned : null);

  function addListItem(rawVal) {
    const cleaned = String(rawVal || "").trim();
    if (!cleaned || listItems.length >= 20) return;
    setListItems((prev) => [...prev, cleaned]);
    setNewItemInput("");
  }

  function moveListItem(idx, delta) {
    setListItems((prev) => {
      const target = idx + delta;
      if (target < 0 || target >= prev.length) return prev;
      const copy = [...prev];
      const tmp = copy[idx];
      copy[idx] = copy[target];
      copy[target] = tmp;
      return copy;
    });
  }

  function removeListItem(idx) {
    setListItems((prev) => prev.filter((_, i) => i !== idx));
  }

  function canSubmit() {
    if (submitting || rateLimitSeconds > 0) return false;
    if (mission.question_type === "number") {
      return numAnswer.trim() !== "" && Number.isFinite(Number(numAnswer));
    }
    if (mission.question_type === "text") {
      return textAnswer.trim().length > 0;
    }
    if (mission.question_type === "choice" && hasMultiChoice) {
      return (
        multiChoices.length === mission.choice_questions.length &&
        multiChoices.every((v) => v.length > 0)
      );
    }
    if (mission.question_type === "choice") {
      return singleChoice.length > 0;
    }
    if (mission.question_type === "ordered_list") {
      return listItems.length > 0;
    }
    return false;
  }

  function handleFormSubmit(e) {
    e.preventDefault();
    if (!canSubmit()) return;
    let payload;
    if (mission.question_type === "number") {
      payload = Number(numAnswer);
    } else if (mission.question_type === "text") {
      payload = textAnswer.trim();
    } else if (mission.question_type === "choice" && hasMultiChoice) {
      payload = multiChoices;
    } else if (mission.question_type === "choice") {
      payload = singleChoice;
    } else {
      payload = listItems;
    }
    onSubmitAnswer(payload);
  }

  return (
    <div className="det-mission-wrap">
      <div className="det-mission-bar">
        <button type="button" className="btn btn-sm" onClick={onBackToMap}>
          ← Back to Level Map
        </button>

        <div className="det-mission-badges">
          <span className="det-badge det-badge-open mono">LEVEL {mission.level}</span>
          <span className="det-badge det-badge-neutral mono">{mission.xp_reward} XP</span>
          {isVerifiedDone && (
            <span className="det-badge det-badge-verified">
              COMPLETED ({progressEntry?.best_stars ?? mission.best_stars}/3 ★)
            </span>
          )}
          {isUnverifiedDone && (
            <span className="det-badge det-badge-unverified">UNVERIFIED</span>
          )}
          <span className="det-badge det-badge-neutral mono">
            Stars Preview: {starsPreview}/3 ★
          </span>
        </div>
      </div>

      {rateLimitSeconds > 0 && (
        <div className="banner banner-stale" role="alert">
          <span>
            Rate limited — please wait <strong className="mono">{rateLimitSeconds}s</strong>{" "}
            before retrying.
          </span>
        </div>
      )}

      {errorMsg && (
        <div className="banner banner-offline" role="alert">
          <span>{errorMsg}</span>
        </div>
      )}

      <div className="det-workbench-grid">
        {/* Left column: Briefing, Hints, Answer */}
        <div className="det-brief-col">
          <section className="panel det-story-panel">
            <span className="det-eyebrow mono">CASE BRIEFING</span>
            <h2 className="panel-title">{mission.title}</h2>
            <p className="det-prose">{mission.story}</p>

            <div className="det-task-box">
              <span className="det-eyebrow mono">INVESTIGATION TASK</span>
              <p className="det-task-text">{mission.task}</p>
            </div>

            <div className="det-meta-chips">
              <div>
                <span className="det-chip-heading">Allowed files:</span>{" "}
                {(mission.allowed_files || []).map((f) => (
                  <span key={f} className="det-static-pill mono">
                    {f}
                  </span>
                ))}
              </div>
              <div>
                <span className="det-chip-heading">Recommended commands:</span>{" "}
                {(mission.allowed_commands || []).map((c) => (
                  <span key={c} className="det-static-pill mono">
                    {c}
                  </span>
                ))}
                <span className="det-muted det-small">
                  {" "}
                  (all safe simulated lab commands work on every level)
                </span>
              </div>
            </div>
          </section>

          {/* Compact Progressive 3-Tier Hints */}
          <section
            className={`panel det-hints-panel ${
              hintsRevealedList.length === 0 ? "det-hints-panel-compact" : ""
            }`}
            aria-label="Mission hints"
          >
            <div
              className={`det-hints-head ${
                hintsRevealedList.length === 0 ? "det-hints-head-compact" : ""
              }`}
            >
              <div>
                <h3 className="det-card-title" style={{ margin: 0 }}>
                  Hints ({hintsUsed}/{totalHints})
                </h3>
                <span className="det-muted det-small">Lowers stars, never XP</span>
              </div>
              <button
                type="button"
                className="btn btn-sm"
                disabled={hintLoading || hintsUsed >= totalHints || rateLimitSeconds > 0}
                onClick={onRequestHint}
              >
                {hintLoading
                  ? "Loading hint..."
                  : hintsUsed >= totalHints
                    ? "All hints revealed"
                    : `Reveal Hint (Tier ${hintsUsed + 1})`}
              </button>
            </div>

            {hintsRevealedList.length > 0 && (
              <ol className="det-hints-list">
                {hintsRevealedList.map((h) => (
                  <li key={h.tier} className="det-hint-item">
                    <span className="det-badge det-badge-neutral mono">Tier {h.tier}</span>
                    <span>{h.text}</span>
                  </li>
                ))}
              </ol>
            )}
          </section>

          {/* Optional BYOK AI Coach (off by default, consent-gated, never sees answer key or logs) */}
          <section className="panel det-ai-panel" aria-label="Optional AI coach">
            <div className="det-ai-head">
              <div>
                <h3 className="det-card-title" style={{ margin: 0 }}>
                  Optional AI Coach
                </h3>
                <span className="det-muted det-small">
                  Uses owner AI Settings · Never changes XP or stars
                </span>
              </div>
              {aiHintStatus?.available ? (
                <span className="det-badge det-badge-open mono">
                  ON · {aiHintStatus.provider_label}
                </span>
              ) : (
                <span className="det-badge det-badge-neutral mono">AI HINTS: OFF</span>
              )}
            </div>

            {!aiHintStatus?.available ? (
              <p className="det-muted det-small" style={{ margin: "8px 0 0" }}>
                Optional AI hints are off because no BYOK API key is configured in{" "}
                <strong>AI Settings</strong>. Static 3-tier hints above still work offline,
                and nothing is sent anywhere. Guests never enter or view API keys.
              </p>
            ) : !aiHintStatus.guest_consent_accepted ? (
              <div className="det-ai-consent-box" role="region" aria-label="AI hint privacy notice">
                <div className="det-ai-consent-title">
                  Before your first AI hint ({aiHintStatus.provider_label} ·{" "}
                  <span className="mono">{aiHintStatus.model}</span>)
                </div>
                <ul className="det-ai-consent-list">
                  <li>
                    <strong>Sent to provider:</strong> this mission&apos;s story, task, allowed
                    command names, static hints already revealed, and your question (max 300 chars).
                  </li>
                  <li>
                    <strong>Never sent:</strong> log files, terminal commands/output, choice
                    options, answer key, progress, session ID, or real IPs.
                  </li>
                  <li>
                    <strong>Notice:</strong> requests may cost the app owner money, and AI hints
                    can be wrong. Stored for this guest session only (never in browser storage).
                  </li>
                </ul>
                {aiHintError && (
                  <div className="banner banner-offline" role="alert">
                    <span>{aiHintError}</span>
                  </div>
                )}
                <button
                  type="button"
                  className="btn btn-sm btn-primary"
                  disabled={aiConsentLoading || !onAcceptAiConsent}
                  onClick={() => onAcceptAiConsent?.()}
                >
                  {aiConsentLoading
                    ? "Recording consent..."
                    : "I Understand — Enable AI Hints"}
                </button>
              </div>
            ) : (
              <div className="det-ai-body">
                {(() => {
                  const usedM = Number(aiHintStatus.mission_usage?.[mission.id] || 0);
                  const maxM = Number(aiHintStatus.per_mission_limit || 10);
                  const usedS = Number(aiHintStatus.used_in_session || 0);
                  const maxS = Number(aiHintStatus.per_session_limit || 40);
                  const quotaExhausted = usedM >= maxM || usedS >= maxS;
                  return (
                    <>
                      <div className="det-chip-group">
                        {AI_STARTER_QUESTIONS.map((sample) => (
                          <button
                            key={sample}
                            type="button"
                            className="det-chip"
                            disabled={aiHintLoading || rateLimitSeconds > 0 || quotaExhausted}
                            onClick={() => setAiQuestion(sample)}
                          >
                            {sample}
                          </button>
                        ))}
                      </div>

                      <form
                        className="det-ai-form"
                        onSubmit={(e) => {
                          e.preventDefault();
                          const trimmed = aiQuestion.trim();
                          if (!trimmed || aiHintLoading || rateLimitSeconds > 0 || quotaExhausted) {
                            return;
                          }
                          onRequestAiHint?.(trimmed);
                        }}
                      >
                        <label htmlFor="det-ai-question" className="det-small">
                          Ask a concise investigation question (max 300 chars)
                        </label>
                        <textarea
                          id="det-ai-question"
                          className="input det-ai-textarea"
                          rows={2}
                          maxLength={300}
                          placeholder="e.g. Which command flags help separate real failures from typos?"
                          value={aiQuestion}
                          onChange={(e) => setAiQuestion(e.target.value)}
                          disabled={aiHintLoading || rateLimitSeconds > 0 || quotaExhausted}
                        />
                        <div className="det-ai-foot">
                          <span className="det-muted det-small mono">
                            {aiQuestion.length}/300 · Level {Math.max(0, maxM - usedM)}/{maxM} · Session{" "}
                            {Math.max(0, maxS - usedS)}/{maxS} left
                          </span>
                          <button
                            type="submit"
                            className="btn btn-sm btn-primary"
                            disabled={
                              aiHintLoading ||
                              rateLimitSeconds > 0 ||
                              quotaExhausted ||
                              aiQuestion.trim().length === 0
                            }
                          >
                            {aiHintLoading ? "Asking AI..." : "Ask AI Coach"}
                          </button>
                        </div>
                      </form>
                    </>
                  );
                })()}

                {aiHintError && (
                  <div className="banner banner-offline" role="alert">
                    <span>{aiHintError}</span>
                  </div>
                )}

                {aiHintReply && (
                  <div className="det-ai-reply" role="status">
                    <div className="det-ai-reply-head">
                      <span
                        className={`det-badge ${
                          aiHintReply.fallback_used ? "det-badge-unverified" : "det-badge-open"
                        }`}
                      >
                        {aiHintReply.label || "AI hint (may be wrong)"}
                      </span>
                      {aiHintReply.provider_label && (
                        <span className="det-muted det-small mono">
                          {aiHintReply.provider_label}
                          {aiHintReply.model ? ` · ${aiHintReply.model}` : ""}
                        </span>
                      )}
                    </div>
                    <p className="det-ai-reply-text">{aiHintReply.hint}</p>
                    <p className="det-muted det-small" style={{ margin: 0 }}>
                      {aiHintReply.notice}
                    </p>
                  </div>
                )}
              </div>
            )}
          </section>

          {/* Adaptive Answer Form */}
          <section className="panel det-answer-panel" aria-label="Submit answer">
            <h3 className="det-card-title">Submit Finding</h3>
            <p className="det-muted det-small">
              Wrong attempts so far: <strong className="mono">{wrongAttempts}</strong>
              {" · "}Current stars preview:{" "}
              <strong className="mono">{starsPreview}/3 ★</strong>
            </p>

            <form onSubmit={handleFormSubmit} className="det-answer-form">
              {mission.question_type === "number" && (
                <div className="field">
                  <label htmlFor="det-ans-number">Numeric Answer</label>
                  <input
                    id="det-ans-number"
                    type="number"
                    step="any"
                    className="input mono"
                    value={numAnswer}
                    onChange={(e) => setNumAnswer(e.target.value)}
                    placeholder="Enter a number"
                    disabled={submitting || rateLimitSeconds > 0}
                  />
                </div>
              )}

              {mission.question_type === "text" && (
                <div className="field">
                  <label htmlFor="det-ans-text">Text Answer</label>
                  <input
                    id="det-ans-text"
                    type="text"
                    className="input mono"
                    value={textAnswer}
                    onChange={(e) => setTextAnswer(e.target.value)}
                    placeholder="Enter exact IP, username, path, or timestamp"
                    maxLength={256}
                    disabled={submitting || rateLimitSeconds > 0}
                  />
                </div>
              )}

              {mission.question_type === "choice" && !hasMultiChoice && (
                <fieldset className="det-choice-group">
                  <legend className="det-field-legend">Select one option</legend>
                  {(mission.choices || []).map((opt, idx) => (
                    <label
                      key={idx}
                      className={`det-choice-card ${
                        singleChoice === opt ? "det-choice-selected" : ""
                      }`}
                    >
                      <input
                        type="radio"
                        name={`choice-${mission.id}`}
                        value={opt}
                        checked={singleChoice === opt}
                        onChange={() => setSingleChoice(opt)}
                      />
                      <span>{opt}</span>
                    </label>
                  ))}
                </fieldset>
              )}

              {mission.question_type === "choice" && hasMultiChoice && (
                <div className="det-multi-wrap">
                  {mission.choice_questions.map((q, qIdx) => (
                    <fieldset key={qIdx} className="det-choice-group">
                      <legend className="det-field-legend">{q.prompt}</legend>
                      {q.options.map((opt, oIdx) => (
                        <label
                          key={oIdx}
                          className={`det-choice-card ${
                            multiChoices[qIdx] === opt ? "det-choice-selected" : ""
                          }`}
                        >
                          <input
                            type="radio"
                            name={`mc-${mission.id}-${qIdx}`}
                            value={opt}
                            checked={multiChoices[qIdx] === opt}
                            onChange={() =>
                              setMultiChoices((prev) => {
                                const next = [...prev];
                                next[qIdx] = opt;
                                return next;
                              })
                            }
                          />
                          <span>{opt}</span>
                        </label>
                      ))}
                    </fieldset>
                  ))}
                </div>
              )}

              {mission.question_type === "ordered_list" && (
                <div className="det-ordered-wrap">
                  <div className="field">
                    <label htmlFor="det-list-add">Add item in chronological/ranked order</label>
                    <div className="det-inline-add">
                      <input
                        id="det-list-add"
                        type="text"
                        className="input mono"
                        value={newItemInput}
                        onChange={(e) => setNewItemInput(e.target.value)}
                        onKeyDown={(e) => {
                          if (e.key === "Enter") {
                            e.preventDefault();
                            addListItem(newItemInput);
                          }
                        }}
                        placeholder="Type label and press Add"
                      />
                      <button
                        type="button"
                        className="btn btn-sm"
                        onClick={() => addListItem(newItemInput)}
                      >
                        Add
                      </button>
                    </div>
                  </div>

                  {taskLabels.length > 0 && (
                    <div className="det-chip-group">
                      <span className="det-chip-heading">Labels from task:</span>
                      {taskLabels.map((lbl) => (
                        <button
                          key={lbl}
                          type="button"
                          className="det-chip mono"
                          disabled={listItems.includes(lbl)}
                          onClick={() => addListItem(lbl)}
                        >
                          + {lbl}
                        </button>
                      ))}
                    </div>
                  )}

                  {listItems.length === 0 ? (
                    <p className="det-muted det-small">
                      No items queued yet. Add items above and reorder with Up / Down.
                    </p>
                  ) : (
                    <ol className="det-ordered-list">
                      {listItems.map((item, idx) => (
                        <li key={`${item}-${idx}`} className="det-ordered-item">
                          <span className="mono det-ordered-idx">{idx + 1}.</span>
                          <span className="mono det-ordered-val">{item}</span>
                          <div className="det-ordered-btns">
                            <button
                              type="button"
                              className="btn btn-sm"
                              aria-label={`Move ${item} up`}
                              disabled={idx === 0}
                              onClick={() => moveListItem(idx, -1)}
                            >
                              ↑ Up
                            </button>
                            <button
                              type="button"
                              className="btn btn-sm"
                              aria-label={`Move ${item} down`}
                              disabled={idx === listItems.length - 1}
                              onClick={() => moveListItem(idx, 1)}
                            >
                              ↓ Down
                            </button>
                            <button
                              type="button"
                              className="btn btn-sm"
                              aria-label={`Remove ${item}`}
                              onClick={() => removeListItem(idx)}
                            >
                              Remove
                            </button>
                          </div>
                        </li>
                      ))}
                    </ol>
                  )}
                </div>
              )}

              <div className="det-submit-row">
                <button
                  type="submit"
                  className="btn btn-primary"
                  disabled={!canSubmit()}
                >
                  {submitting ? "Checking..." : "Submit Answer"}
                </button>
              </div>
            </form>

            {answerFeedback?.result === "incorrect" && (
              <div className="banner banner-offline det-feedback-box" role="status">
                <span>Incorrect. Inspect the logs carefully and try again.</span>
              </div>
            )}

            {(answerFeedback?.result === "correct" || learnedNote) && (
              <div className="det-success-box" role="status">
                <div className="det-success-head">
                  <strong>
                    {answerFeedback?.result === "correct"
                      ? answerFeedback.xp_earned > 0
                        ? `Correct! +${answerFeedback.xp_earned} Verified XP · ${answerFeedback.stars_earned}/3 Stars`
                        : `Correct! Already verified (${answerFeedback.stars_earned}/3 Stars best)`
                      : "Verified Completion — What You Learned"}
                  </strong>
                  {answerFeedback?.next_unlocked_level && (
                    <button
                      type="button"
                      className="btn btn-primary btn-sm"
                      onClick={() => onNextLevel(answerFeedback.next_unlocked_level)}
                    >
                      Next Level ({answerFeedback.next_unlocked_level}) →
                    </button>
                  )}
                </div>
                {learnedNote && (
                  <p className="det-learned-text">
                    <strong>What you learned:</strong> {learnedNote}
                  </p>
                )}
              </div>
            )}
          </section>

          {/* See It Live in BaitScribe SOC Learning Links */}
          {(liveExamples || liveExamplesLoading) && (
            <section className="panel det-live-panel" aria-label="See it live in SOC">
              <div className="det-ai-head">
                <div>
                  <span className="det-eyebrow mono">SEE IT LIVE // SANITIZED HONEYPOT BRIDGE</span>
                  <h3 className="det-card-title" style={{ margin: "2px 0 0" }}>
                    {liveExamples?.topic_label || "Matching Live SOC Detections"}
                  </h3>
                </div>
                {liveExamples?.mitre_id ? (
                  <span className="det-badge det-badge-verified mono">
                    {liveExamples.mitre_id}
                  </span>
                ) : liveExamples?.spoiler_protected ? (
                  <span className="det-badge det-badge-neutral mono">SOLVE TO UNLOCK</span>
                ) : null}
              </div>

              {liveExamplesLoading && !liveExamples ? (
                <p className="det-muted det-small" style={{ margin: "8px 0 0" }}>
                  Checking sanitized live honeypot detections...
                </p>
              ) : liveExamples && !liveExamples.unlocked_for_live ? (
                <p className="det-muted det-small" style={{ margin: "8px 0 0" }}>
                  {liveExamples.notice}
                </p>
              ) : liveExamples ? (
                <div className="det-live-body">
                  <p className="det-muted det-small" style={{ margin: 0 }}>
                    {liveExamples.bridge_note}
                  </p>
                  {liveExamples.examples && liveExamples.examples.length > 0 ? (
                    <div className="det-live-list">
                      {liveExamples.examples.map((ex) => (
                        <div key={ex.detection_id} className="det-live-card">
                          <div className="det-live-card-top">
                            <span className="det-badge det-badge-neutral mono">
                              {ex.severity.toUpperCase()} · {ex.detection_type}
                            </span>
                            <span className="det-muted det-small mono">
                              {ex.mitre_id} · score {Number(ex.heuristic_score).toFixed(2)} ·{" "}
                              {ex.event_count} ev
                            </span>
                          </div>
                          <p className="det-live-summary">{ex.summary}</p>
                          <div className="det-live-snippet mono">
                            {ex.sanitized_evidence_preview}
                          </div>
                          {onInspectLiveDetection && (
                            <div className="det-live-actions">
                              <button
                                type="button"
                                className="btn btn-sm"
                                onClick={() =>
                                  onInspectLiveDetection(ex.detection_id, liveExamples)
                                }
                              >
                                Inspect Live Detection →
                              </button>
                            </div>
                          )}
                        </div>
                      ))}
                    </div>
                  ) : (
                    <div className="det-live-empty">
                      <p className="det-muted det-small" style={{ margin: 0 }}>
                        No captured detections for this rule in SQLite yet.{" "}
                        {liveExamples.how_to_try_locally}
                      </p>
                      {onInspectLiveDetection && (
                        <button
                          type="button"
                          className="btn btn-sm"
                          onClick={() => onInspectLiveDetection(null, liveExamples)}
                        >
                          Open Detections View →
                        </button>
                      )}
                    </div>
                  )}
                </div>
              ) : null}
            </section>
          )}
        </div>

        {/* Right column: Projector-friendly Terminal */}
        <div className="det-term-col">
          <DetectiveTerminal
            missionId={mission.id}
            allowedFiles={mission.allowed_files || []}
            allowedCommands={mission.allowed_commands || []}
            commandsUsed={commandsUsed}
            commandLimit={commandLimit}
            rateLimitSeconds={rateLimitSeconds}
            running={terminalRunning}
            onRunCommand={onRunCommand}
          />
        </div>
      </div>
    </div>
  );
}
