import React, { useCallback, useEffect, useMemo, useRef, useState } from "react";
import {
  ApiHttpError,
  ApiOfflineError,
  deleteJson,
  fetchJson,
  postJson,
  postRawText,
  triggerTextDownload,
} from "../../api";
import { DetectiveLevelMap } from "./DetectiveLevelMap";
import { DetectiveMissionView } from "./DetectiveMissionView";
import { DetectivePlayerDashboard } from "./DetectivePlayerDashboard";
import { DetectiveStartScreen } from "./DetectiveStartScreen";
import { IconKey, IconTerminal, IconTrophy } from "./GameIcons";
import { KaliLabView } from "./KaliLabView";
import { ProgressFileBar } from "./ProgressFileBar";

export function DetectiveTab({
  aiConfigVersion = "",
  onOpenLiveDetection = null,
}) {
  const [phase, setPhase] = useState("checking"); // checking | start | ready | offline
  const [gameView, setGameView] = useState("dashboard"); // dashboard | detective | kali
  const [sessionExpired, setSessionExpired] = useState(false);
  const [starting, setStarting] = useState(false);
  const [loadingMap, setLoadingMap] = useState(false);
  const [missions, setMissions] = useState([]);
  const [progress, setProgress] = useState(null);
  const [demoSaves, setDemoSaves] = useState([]);
  const [kaliData, setKaliData] = useState(null);

  const [activeMissionId, setActiveMissionId] = useState(null);
  const [activeMission, setActiveMission] = useState(null);
  const [terminalRunning, setTerminalRunning] = useState(false);
  const [hintLoading, setHintLoading] = useState(false);
  const [aiHintStatus, setAiHintStatus] = useState(null);
  const [aiConsentLoading, setAiConsentLoading] = useState(false);
  const [aiHintLoading, setAiHintLoading] = useState(false);
  const [aiHintReply, setAiHintReply] = useState(null);
  const [aiHintError, setAiHintError] = useState("");
  const [liveExamples, setLiveExamples] = useState(null);
  const [liveExamplesLoading, setLiveExamplesLoading] = useState(false);
  const [submitting, setSubmitting] = useState(false);
  const [downloading, setDownloading] = useState(false);
  const [importing, setImporting] = useState(false);
  const [erasing, setErasing] = useState(false);

  const [answerFeedback, setAnswerFeedback] = useState(null);
  const [statusNotice, setStatusNotice] = useState("");
  const [errorMsg, setErrorMsg] = useState("");
  const [rateLimitSeconds, setRateLimitSeconds] = useState(0);
  const [saveReminderOpen, setSaveReminderOpen] = useState(false);
  const unsavedSolvesRef = useRef(0);

  const inFlightRef = useRef(false);

  function markNewLevelSolved() {
    unsavedSolvesRef.current += 1;
    const count = unsavedSolvesRef.current;
    if (count === 1 || count % 3 === 0) {
      setSaveReminderOpen(true);
    }
  }

  useEffect(() => {
    if (!statusNotice) {
      return undefined;
    }
    const timer = setTimeout(() => {
      setStatusNotice("");
    }, 10000);
    return () => clearTimeout(timer);
  }, [statusNotice]);

  useEffect(() => {
    if (rateLimitSeconds <= 0) {
      return undefined;
    }
    const timer = setInterval(() => {
      setRateLimitSeconds((prev) => (prev > 1 ? prev - 1 : 0));
    }, 1000);
    return () => clearInterval(timer);
  }, [rateLimitSeconds]);

  const progressById = useMemo(() => {
    const map = {};
    for (const lvl of progress?.levels || []) {
      map[lvl.mission_id] = lvl;
    }
    return map;
  }, [progress]);

  const handleApiError = useCallback((err, fallbackMessage) => {
    if (err instanceof ApiOfflineError) {
      setErrorMsg("Server offline — could not reach the SOC Detective API on 127.0.0.1:8000.");
      setPhase((prev) => (prev === "checking" ? "offline" : prev));
      return;
    }
    if (err instanceof ApiHttpError) {
      if (err.status === 401) {
        setSessionExpired(true);
        setActiveMissionId(null);
        setActiveMission(null);
        setMissions([]);
        setProgress(null);
        setKaliData(null);
        setAiHintStatus(null);
        setAiHintReply(null);
        setAiHintError("");
        setLiveExamples(null);
        setSaveReminderOpen(false);
        unsavedSolvesRef.current = 0;
        setPhase("start");
        setErrorMsg("");
        return;
      }
      if (err.status === 429) {
        const waitSec = err.retryAfter || 10;
        setRateLimitSeconds(waitSec);
        setErrorMsg("");
        return;
      }
      if (err.status === 403) {
        setErrorMsg(err.detail || "This mission is locked. Complete previous levels first.");
        return;
      }
      setErrorMsg(err.detail || fallbackMessage);
      return;
    }
    setErrorMsg(err?.message || fallbackMessage);
  }, []);

  const loadAiHintStatus = useCallback(async () => {
    try {
      const resp = await fetchJson("/game/ai-hint/status");
      if (resp && typeof resp === "object" && "available" in resp) {
        setAiHintStatus(resp);
      }
    } catch (err) {
      if (err instanceof ApiHttpError && err.status === 401) {
        handleApiError(err, "Guest session expired.");
      }
    }
  }, [handleApiError]);

  const loadMissionLiveExamples = useCallback(
    async (missionId) => {
      if (!missionId) {
        setLiveExamples(null);
        return;
      }
      setLiveExamplesLoading(true);
      try {
        const resp = await fetchJson(
          `/game/missions/${encodeURIComponent(missionId)}/live-examples`
        );
        if (resp && typeof resp === "object" && "unlocked_for_live" in resp) {
          setLiveExamples(resp);
        } else {
          setLiveExamples(null);
        }
      } catch (err) {
        if (err instanceof ApiHttpError && err.status === 401) {
          handleApiError(err, "Guest session expired.");
        } else {
          setLiveExamples(null);
        }
      } finally {
        setLiveExamplesLoading(false);
      }
    },
    [handleApiError]
  );

  const refreshGameState = useCallback(
    async ({ skipIfBusy = true } = {}) => {
      if (skipIfBusy && inFlightRef.current) {
        return false;
      }
      inFlightRef.current = true;
      setLoadingMap(true);
      try {
        const [mResp, pResp, dResp, kResp] = await Promise.all([
          fetchJson("/game/missions"),
          fetchJson("/game/progress"),
          fetchJson("/game/demo-saves"),
          fetchJson("/game/kali/levels"),
        ]);
        setMissions(mResp.missions || []);
        setProgress(pResp);
        setDemoSaves(dResp.saves || []);
        setKaliData(kResp);
        setPhase("ready");
        setSessionExpired(false);
        loadAiHintStatus();
        return mResp.missions || [];
      } catch (err) {
        handleApiError(err, "Failed to load SOC Detective data.");
        return null;
      } finally {
        setLoadingMap(false);
        inFlightRef.current = false;
      }
    },
    [handleApiError, loadAiHintStatus]
  );

  useEffect(() => {
    if (phase === "ready" && aiConfigVersion) {
      loadAiHintStatus();
    }
  }, [phase, aiConfigVersion, loadAiHintStatus]);

  const checkExistingSession = useCallback(async () => {
    setPhase("checking");
    setErrorMsg("");
    try {
      await fetchJson("/game/session");
      await refreshGameState({ skipIfBusy: false });
    } catch (err) {
      if (err instanceof ApiOfflineError) {
        setPhase("offline");
        setErrorMsg("Server offline — start BaitScribe on 127.0.0.1:8000 and retry.");
      } else {
        setPhase("start");
        setSessionExpired(false);
      }
    }
  }, [refreshGameState]);

  useEffect(() => {
    checkExistingSession();
  }, [checkExistingSession]);

  async function ensureSessionAndRefresh() {
    await postJson("/game/session");
    setSessionExpired(false);
    setErrorMsg("");
    setStatusNotice("");
    await refreshGameState({ skipIfBusy: false });
  }

  async function handleStartGuest() {
    setStarting(true);
    setErrorMsg("");
    setStatusNotice("");
    try {
      await ensureSessionAndRefresh();
      setStatusNotice("Guest session started (24-hour HttpOnly cookie, zero account data).");
    } catch (err) {
      handleApiError(err, "Could not start guest session.");
    } finally {
      setStarting(false);
    }
  }

  async function handleOpenMission(missionId) {
    setErrorMsg("");
    setStatusNotice("");
    setAnswerFeedback(null);
    setAiHintReply(null);
    setAiHintError("");
    setLiveExamples(null);
    try {
      const m = await fetchJson(`/game/missions/${encodeURIComponent(missionId)}`);
      setActiveMissionId(m.id);
      setActiveMission(m);
      loadAiHintStatus();
      loadMissionLiveExamples(m.id);
    } catch (err) {
      handleApiError(err, "Unable to open mission.");
    }
  }

  async function handleRunCommand(command) {
    if (!activeMissionId) return null;
    setTerminalRunning(true);
    setErrorMsg("");
    try {
      const res = await postJson("/game/terminal", {
        mission_id: activeMissionId,
        command,
      });
      // Increment displayed command count cleanly right after a successful run.
      setProgress((prev) => {
        if (!prev) return prev;
        return {
          ...prev,
          levels: prev.levels.map((lvl) =>
            lvl.mission_id === activeMissionId
              ? { ...lvl, terminal_commands_used: (lvl.terminal_commands_used || 0) + 1 }
              : lvl
          ),
        };
      });
      return res;
    } catch (err) {
      handleApiError(err, "Terminal request failed.");
      return null;
    } finally {
      setTerminalRunning(false);
    }
  }

  async function handleRequestHint() {
    if (!activeMissionId) return;
    setHintLoading(true);
    setErrorMsg("");
    try {
      const res = await postJson("/game/hint", { mission_id: activeMissionId });
      await refreshGameState({ skipIfBusy: false });
      if (res.all_hints_revealed && !res.hint) {
        setStatusNotice("All 3 hint tiers are already revealed for this level.");
      } else if (res.tier) {
        setStatusNotice(`Revealed Hint Tier ${res.tier} (${res.remaining_hints} remaining).`);
      }
    } catch (err) {
      handleApiError(err, "Unable to load hint.");
    } finally {
      setHintLoading(false);
    }
  }

  async function handleSubmitAnswer(answerValue) {
    if (!activeMissionId) return;
    setSubmitting(true);
    setErrorMsg("");
    setStatusNotice("");
    try {
      const res = await postJson("/game/answer", {
        mission_id: activeMissionId,
        answer: answerValue,
      });
      setAnswerFeedback(res);
      if (res?.result === "correct" && Number(res.xp_earned || 0) > 0) {
        markNewLevelSolved();
      }
      await refreshGameState({ skipIfBusy: false });
      const refreshedMission = await fetchJson(
        `/game/missions/${encodeURIComponent(activeMissionId)}`
      );
      setActiveMission(refreshedMission);
      if (res?.result === "correct") {
        loadMissionLiveExamples(activeMissionId);
      }
    } catch (err) {
      handleApiError(err, "Could not submit answer.");
    } finally {
      setSubmitting(false);
    }
  }

  async function handleAcceptAiConsent() {
    setAiConsentLoading(true);
    setAiHintError("");
    try {
      await postJson("/game/ai-hint/consent", { accepted: true });
      await loadAiHintStatus();
    } catch (err) {
      if (err instanceof ApiHttpError && err.status === 401) {
        handleApiError(err, "Guest session expired.");
      } else {
        setAiHintError(err?.detail || err?.message || "Could not record AI consent.");
      }
    } finally {
      setAiConsentLoading(false);
    }
  }

  async function handleRequestAiHint(question) {
    if (!activeMissionId) return;
    setAiHintLoading(true);
    setAiHintError("");
    try {
      const res = await postJson("/game/ai-hint", {
        mission_id: activeMissionId,
        question,
      });
      setAiHintReply(res);
      await loadAiHintStatus();
    } catch (err) {
      if (err instanceof ApiHttpError && err.status === 429) {
        setRateLimitSeconds(err.retryAfter || 15);
        setAiHintError(
          `AI hint rate limit reached — please wait ${err.retryAfter || 15}s before asking again.`
        );
      } else if (err instanceof ApiHttpError && err.status === 401) {
        handleApiError(err, "Guest session expired.");
      } else {
        setAiHintError(err?.detail || err?.message || "Unable to fetch AI hint.");
      }
    } finally {
      setAiHintLoading(false);
    }
  }

  async function handleNextLevel(nextLevelNum) {
    const target = missions.find((m) => m.level === nextLevelNum);
    if (target) {
      await handleOpenMission(target.id);
    } else {
      setActiveMissionId(null);
      setActiveMission(null);
    }
  }

  async function handleDownloadProgress() {
    setDownloading(true);
    setErrorMsg("");
    setStatusNotice("");
    try {
      const payload = await fetchJson("/game/export");
      triggerTextDownload(
        "baitscribe-detective-progress.json",
        JSON.stringify(payload, null, 2),
        "application/json"
      );
      unsavedSolvesRef.current = 0;
      setSaveReminderOpen(false);
      setStatusNotice(
        "Downloaded baitscribe-detective-progress.json (no cookie, session ID, answers, or commands)."
      );
    } catch (err) {
      handleApiError(err, "Could not download progress file.");
    } finally {
      setDownloading(false);
    }
  }

  async function handleUploadProgressText(rawText, fileName = "progress.json", { createIfMissing = false } = {}) {
    setImporting(true);
    setErrorMsg("");
    setStatusNotice("");
    try {
      if (createIfMissing) {
        await postJson("/game/session");
        setSessionExpired(false);
      }
      const res = await postRawText("/game/import", rawText);
      await refreshGameState({ skipIfBusy: false });
      setStatusNotice(
        `Loaded ${res.imported_levels_count} UNVERIFIED level(s) from ${fileName} (effective unlock: Level ${res.effective_unlocked_level}). ${res.notice}`
      );
    } catch (err) {
      handleApiError(err, "Progress file rejected by server.");
    } finally {
      setImporting(false);
    }
  }

  async function handleLoadDemoSave(save) {
    setImporting(true);
    setErrorMsg("");
    setStatusNotice("");
    try {
      const rawJson = JSON.stringify(save.progress_file);
      const res = await postRawText("/game/import", rawJson);
      const freshMissions = await refreshGameState({ skipIfBusy: false });
      setStatusNotice(
        `Loaded ${save.label} as UNVERIFIED demo progress (${res.imported_levels_count} level(s) unlocked for casual play). Never grants verified XP.`
      );
      const lookup = Array.isArray(freshMissions) ? freshMissions : missions;
      const target = lookup.find((m) => m.level === save.opens_level);
      if (target) {
        await handleOpenMission(target.id);
      }
    } catch (err) {
      handleApiError(err, "Could not load demo save.");
    } finally {
      setImporting(false);
    }
  }

  async function handleEraseData() {
    setErasing(true);
    setErrorMsg("");
    setStatusNotice("");
    try {
      await deleteJson("/game/session");
      setActiveMissionId(null);
      setActiveMission(null);
      setAnswerFeedback(null);
      setMissions([]);
      setProgress(null);
      setKaliData(null);
      setAiHintStatus(null);
      setAiHintReply(null);
      setAiHintError("");
      setLiveExamples(null);
      setGameView("dashboard");
      setRateLimitSeconds(0);
      setSaveReminderOpen(false);
      unsavedSolvesRef.current = 0;
      setPhase("start");
      setSessionExpired(false);
      setStatusNotice("Your guest session and all progress data were erased cleanly.");
    } catch (err) {
      handleApiError(err, "Could not erase guest data.");
    } finally {
      setErasing(false);
    }
  }

  if (phase === "checking") {
    return (
      <div className="panel">
        <div className="state-box">Checking SOC Detective guest session...</div>
      </div>
    );
  }

  if (phase === "offline") {
    return (
      <div className="panel">
        <div className="state-box">
          <strong>Server Offline.</strong>{" "}
          {errorMsg || "Unable to reach the SOC Detective API on 127.0.0.1:8000."}
          <div style={{ marginTop: "12px" }}>
            <button type="button" className="btn btn-primary btn-sm" onClick={checkExistingSession}>
              Retry Connection
            </button>
          </div>
        </div>
      </div>
    );
  }

  if (phase === "start") {
    return (
      <div>
        {statusNotice && (
          <div className="banner banner-info" role="status">
            <span>{statusNotice}</span>
            <button
              type="button"
              className="gm-toast-close"
              aria-label="Close status notice"
              onClick={() => setStatusNotice("")}
            >
              ×
            </button>
          </div>
        )}
        <DetectiveStartScreen
          starting={starting}
          importing={importing}
          sessionExpired={sessionExpired}
          errorMsg={errorMsg}
          onStartGuest={handleStartGuest}
          onLoadFileText={(raw, fname) =>
            handleUploadProgressText(raw, fname, { createIfMissing: true })
          }
        />
      </div>
    );
  }

  async function handleRunKaliCommand({ levelId, command, cwd, isRoot }) {
    setErrorMsg("");
    try {
      const res = await postJson("/game/kali/terminal", {
        level_id: levelId,
        command,
        cwd,
        is_root: Boolean(isRoot),
      });
      await refreshGameState({ skipIfBusy: false });
      return res;
    } catch (err) {
      handleApiError(err, "Kali terminal command failed.");
      return null;
    }
  }

  async function handleRequestKaliHint(levelId) {
    setErrorMsg("");
    try {
      const res = await postJson("/game/kali/hint", { level_id: levelId });
      await refreshGameState({ skipIfBusy: false });
      if (res.tier) {
        setStatusNotice(`Revealed Kali Hint Tier ${res.tier} (${res.remaining_hints} remaining).`);
      }
      return res;
    } catch (err) {
      handleApiError(err, "Unable to load Kali hint.");
      return null;
    }
  }

  async function handleSubmitKaliAnswer(levelId, answer) {
    setErrorMsg("");
    setStatusNotice("");
    try {
      const res = await postJson("/game/kali/submit", { level_id: levelId, answer });
      if (res?.result === "correct" && Number(res.xp_earned || 0) > 0) {
        markNewLevelSolved();
      }
      await refreshGameState({ skipIfBusy: false });
      return res;
    } catch (err) {
      handleApiError(err, "Could not verify submission.");
      return null;
    }
  }

  return (
    <div className="det-root">
      {/* Sub-navigation across Personal Dashboard, SOC Detective (Game 1), and Kali Linux Lab (Game 2) */}
      <nav className="det-subnav" aria-label="Training center sections">
        <button
          type="button"
          className={`det-subnav-btn ${gameView === "dashboard" ? "det-subnav-active" : ""}`}
          onClick={() => {
            setGameView("dashboard");
            setActiveMissionId(null);
            setActiveMission(null);
            setErrorMsg("");
          }}
        >
          <IconTrophy size={14} /> <span>My Stats</span>
        </button>
        <button
          type="button"
          className={`det-subnav-btn ${gameView === "detective" ? "det-subnav-active" : ""}`}
          onClick={() => {
            setGameView("detective");
            setErrorMsg("");
          }}
        >
          <IconKey size={14} /> <span>SOC Detective</span>
        </button>
        <button
          type="button"
          className={`det-subnav-btn ${gameView === "kali" ? "det-subnav-active" : ""}`}
          onClick={() => {
            setGameView("kali");
            setActiveMissionId(null);
            setActiveMission(null);
            setErrorMsg("");
          }}
        >
          <IconTerminal size={14} /> <span>Kali Linux Lab</span>
        </button>
      </nav>

      {gameView === "dashboard" && !activeMission && (
        <ProgressFileBar
          downloading={downloading}
          importing={importing}
          erasing={erasing}
          hasUnverified={Boolean(progress?.has_unverified_progress)}
          disabled={loadingMap && missions.length === 0}
          onDownload={handleDownloadProgress}
          onUploadText={(raw, fname) => handleUploadProgressText(raw, fname)}
          onEraseData={handleEraseData}
        />
      )}

      {statusNotice && (
        <div className="banner banner-info" role="status">
          <span>{statusNotice}</span>
          <button
            type="button"
            className="gm-toast-close"
            aria-label="Close status notice"
            onClick={() => setStatusNotice("")}
          >
            ×
          </button>
        </div>
      )}

      {!activeMission && gameView !== "kali" && rateLimitSeconds > 0 && (
        <div className="banner banner-stale" role="alert">
          <span>
            Rate limited — please wait <strong className="mono">{rateLimitSeconds}s</strong>{" "}
            before retrying.
          </span>
        </div>
      )}

      {!activeMission && gameView !== "kali" && errorMsg && (
        <div className="banner banner-offline" role="alert">
          <span>{errorMsg}</span>
        </div>
      )}

      {gameView === "dashboard" ? (
        <DetectivePlayerDashboard
          missions={missions}
          progress={progress}
          kaliData={kaliData}
          onOpenDetective={() => setGameView("detective")}
          onOpenKali={() => setGameView("kali")}
        />
      ) : gameView === "kali" ? (
        <KaliLabView
          kaliData={kaliData}
          rateLimitSeconds={rateLimitSeconds}
          errorMsg={errorMsg}
          onRunKaliCommand={handleRunKaliCommand}
          onRequestKaliHint={handleRequestKaliHint}
          onSubmitKaliAnswer={handleSubmitKaliAnswer}
        />
      ) : activeMission ? (
        <DetectiveMissionView
          mission={activeMission}
          progressEntry={progressById[activeMission.id] || null}
          rateLimitSeconds={rateLimitSeconds}
          terminalRunning={terminalRunning}
          hintLoading={hintLoading}
          aiHintStatus={aiHintStatus}
          aiConsentLoading={aiConsentLoading}
          aiHintLoading={aiHintLoading}
          aiHintReply={aiHintReply}
          aiHintError={aiHintError}
          liveExamples={liveExamples}
          liveExamplesLoading={liveExamplesLoading}
          submitting={submitting}
          answerFeedback={answerFeedback}
          errorMsg={errorMsg}
          onBackToMap={() => {
            setActiveMissionId(null);
            setActiveMission(null);
            setAnswerFeedback(null);
            setAiHintReply(null);
            setAiHintError("");
            setLiveExamples(null);
            setErrorMsg("");
          }}
          onRunCommand={handleRunCommand}
          onRequestHint={handleRequestHint}
          onAcceptAiConsent={handleAcceptAiConsent}
          onRequestAiHint={handleRequestAiHint}
          onInspectLiveDetection={onOpenLiveDetection}
          onSubmitAnswer={handleSubmitAnswer}
          onNextLevel={handleNextLevel}
        />
      ) : (
        <DetectiveLevelMap
          missions={missions}
          progress={progress}
          demoSaves={demoSaves}
          importing={importing}
          onSelectMission={handleOpenMission}
          onLoadDemoSave={handleLoadDemoSave}
        />
      )}

      {saveReminderOpen && (
        <div
          className="gm-save-toast"
          role="dialog"
          aria-modal="false"
          aria-label="Save progress reminder"
        >
          <div className="gm-save-toast-head">
            <strong className="gm-save-toast-title">Save Your Progress</strong>
            <button
              type="button"
              className="gm-toast-close"
              aria-label="Close save reminder"
              onClick={() => setSaveReminderOpen(false)}
            >
              ×
            </button>
          </div>
          <p className="det-muted det-small">
            Guest sessions expire in 24 hours. Download your SOC Detective JSON backup from{" "}
            <strong>My Stats</strong> so you don&apos;t lose your progress.
          </p>
          <div className="gm-save-toast-actions">
            <button
              type="button"
              className="btn btn-sm btn-primary"
              disabled={downloading}
              onClick={handleDownloadProgress}
            >
              {downloading ? "Downloading..." : "Download now"}
            </button>
            <button
              type="button"
              className="btn btn-sm"
              onClick={() => setSaveReminderOpen(false)}
            >
              Remind me later
            </button>
          </div>
        </div>
      )}
    </div>
  );
}
