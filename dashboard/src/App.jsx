import React, { useCallback, useEffect, useRef, useState } from "react";
import baitscribeLogo from "./assets/baitscribe-logo.png";
import { ApiOfflineError, fetchJson, postJson } from "./api";
import { AiSettingsPanel } from "./components/AiSettingsPanel";
import { AlertsPanel } from "./components/AlertsPanel";
import { DemoResetModal } from "./components/DemoResetModal";
import { DetectionDetailPanel } from "./components/DetectionDetailPanel";
import { DetectionsPanel } from "./components/DetectionsPanel";
import { DetectiveTab } from "./components/detective/DetectiveTab";
import { FeedbackPanel } from "./components/FeedbackPanel";
import { OverviewPanel } from "./components/OverviewPanel";

const DEFAULT_FILTERS = {
  q: "",
  severity: "",
  detection_type: "",
  service: "",
  source_ip: "",
  start_time: "",
  end_time: "",
};

const PAGE_LIMIT = 10;
const POLL_INTERVAL_MS = 5000;
const THEME_CYCLE = ["dark", "light", "cyber"];
const THEME_META = {
  dark: {
    label: "Black",
    ariaLabel: "Black theme active, switch to White theme",
  },
  light: {
    label: "White",
    ariaLabel: "White theme active, switch to Cyber Grid theme",
  },
  cyber: {
    label: "Cyber",
    ariaLabel: "Cyber Grid theme active, switch to Black theme",
  },
};

function nextThemeMode(current) {
  const idx = THEME_CYCLE.indexOf(current);
  return THEME_CYCLE[(idx + 1) % THEME_CYCLE.length];
}

function buildDetectionQuery(filters, limit, offset) {
  const params = new URLSearchParams();
  params.set("limit", String(limit));
  params.set("offset", String(offset));
  if (filters.q.trim()) params.set("q", filters.q.trim());
  if (filters.severity) params.set("severity", filters.severity);
  if (filters.detection_type.trim())
    params.set("detection_type", filters.detection_type.trim());
  if (filters.service) params.set("service", filters.service);
  if (filters.source_ip.trim()) params.set("source_ip", filters.source_ip.trim());
  if (filters.start_time.trim()) params.set("start_time", filters.start_time.trim());
  if (filters.end_time.trim()) params.set("end_time", filters.end_time.trim());
  return params.toString();
}

const VALID_THEMES = new Set(THEME_CYCLE);

function readThemeCookie() {
  if (typeof document === "undefined" || !document.cookie) return "dark";
  const match = document.cookie.match(/(?:^|;\s*)baitscribe_theme=(dark|light|cyber)(?:;|$)/);
  return match && VALID_THEMES.has(match[1]) ? match[1] : "dark";
}

function writeThemeCookie(nextTheme) {
  if (typeof document === "undefined" || !VALID_THEMES.has(nextTheme)) return;
  document.cookie = `baitscribe_theme=${nextTheme}; Path=/; Max-Age=31536000; SameSite=Strict`;
}

export function App() {
  const [activeTab, setActiveTab] = useState("overview");
  const [theme, setTheme] = useState(() => readThemeCookie());
  const [summary, setSummary] = useState(null);
  const [timeline, setTimeline] = useState([]);
  const [topIps, setTopIps] = useState([]);
  const [services, setServices] = useState([]);
  const [attackTypes, setAttackTypes] = useState([]);

  const [detections, setDetections] = useState([]);
  const [detectionsTotal, setDetectionsTotal] = useState(0);
  const [filters, setFilters] = useState(DEFAULT_FILTERS);
  const [offset, setOffset] = useState(0);

  const [alerts, setAlerts] = useState([]);
  const [alertsTotal, setAlertsTotal] = useState(0);
  const [rateLimitedAlerts, setRateLimitedAlerts] = useState([]);
  const [suppressions, setSuppressions] = useState([]);
  const [aiConfig, setAiConfig] = useState(null);

  const [selectedDetection, setSelectedDetection] = useState(null);
  const [detailReport, setDetailReport] = useState(null);
  const [detailFeedback, setDetailFeedback] = useState([]);
  const [detailLoading, setDetailLoading] = useState(false);
  const [detailError, setDetailError] = useState("");

  const [loading, setLoading] = useState(true);
  const [analyzing, setAnalyzing] = useState(false);
  const [analysisStatus, setAnalysisStatus] = useState("");
  const [apiOffline, setApiOffline] = useState(false);
  const [isStale, setIsStale] = useState(false);
  const [errorMessage, setErrorMessage] = useState("");
  const [lastUpdated, setLastUpdated] = useState("");
  const [autoPoll, setAutoPoll] = useState(true);
  const [tabHidden, setTabHidden] = useState(
    typeof document !== "undefined" && document.visibilityState === "hidden"
  );
  const [resetModalOpen, setResetModalOpen] = useState(false);
  const [isFullscreen, setIsFullscreen] = useState(
    typeof document !== "undefined" && Boolean(document.fullscreenElement)
  );

  const inFlightRef = useRef(false);
  const hasDataRef = useRef(false);

  useEffect(() => {
    if (typeof document === "undefined") {
      return undefined;
    }
    function handleFullscreenChange() {
      setIsFullscreen(Boolean(document.fullscreenElement));
    }
    document.addEventListener("fullscreenchange", handleFullscreenChange);
    return () => document.removeEventListener("fullscreenchange", handleFullscreenChange);
  }, []);

  async function handleToggleFullscreen() {
    if (typeof document === "undefined") {
      return;
    }
    try {
      if (document.fullscreenElement) {
        if (typeof document.exitFullscreen === "function") {
          await document.exitFullscreen();
        }
      } else if (typeof document.documentElement?.requestFullscreen === "function") {
        await document.documentElement.requestFullscreen();
      }
    } catch {
      // Fullscreen may be blocked by browser policy or embedded view.
    }
  }

  useEffect(() => {
    if (typeof document !== "undefined") {
      document.documentElement.setAttribute("data-theme", theme);
    }
  }, [theme]);

  const loadDetailForDetection = useCallback(async (detOrId) => {
    const detId = typeof detOrId === "string" ? detOrId : detOrId.detection_id;
    setDetailLoading(true);
    setDetailError("");
    try {
      const [detResp, repResp, fbResp] = await Promise.all([
        fetchJson(`/detections/${encodeURIComponent(detId)}`),
        fetchJson(`/reports/${encodeURIComponent(detId)}?format=json`),
        fetchJson(`/detections/${encodeURIComponent(detId)}/feedback`),
      ]);
      setSelectedDetection(detResp);
      setDetailReport(repResp);
      setDetailFeedback(fbResp.feedback_history || []);
    } catch (err) {
      setDetailError(err.message || "Unable to load detection details.");
    } finally {
      setDetailLoading(false);
    }
  }, []);

  const refreshAll = useCallback(
    async ({ skipIfBusy = true } = {}) => {
      if (skipIfBusy && inFlightRef.current) {
        return;
      }
      inFlightRef.current = true;
      if (!hasDataRef.current) {
        setLoading(true);
      }

      try {
        const detQuery = buildDetectionQuery(filters, PAGE_LIMIT, offset);
        const [
          sumResp,
          tlResp,
          ipResp,
          svcResp,
          atkResp,
          detResp,
          altResp,
          supResp,
          aiResp,
        ] = await Promise.all([
          fetchJson("/dashboard/summary"),
          fetchJson("/dashboard/timeline?bucket_minutes=15&hours=24&limit=96"),
          fetchJson("/dashboard/top-ips?limit=10&offset=0"),
          fetchJson("/dashboard/services?limit=20&offset=0"),
          fetchJson("/dashboard/attack-types?limit=20&offset=0"),
          fetchJson(`/detections?${detQuery}`),
          fetchJson("/alerts?limit=50&offset=0"),
          fetchJson("/suppressions?limit=100&offset=0"),
          fetchJson("/ai/config").catch(() => null),
        ]);

        setSummary(sumResp);
        setTimeline(tlResp.buckets || []);
        setTopIps(ipResp.items || []);
        setServices(svcResp.items || []);
        setAttackTypes(atkResp.items || []);
        setDetections(detResp.detections || []);
        setDetectionsTotal(detResp.total || 0);
        setAlerts(altResp.alerts || []);
        setAlertsTotal(altResp.total || 0);
        setRateLimitedAlerts(altResp.rate_limited_detections || []);
        setSuppressions(supResp.suppressions || []);
        if (aiResp) {
          setAiConfig(aiResp);
        }

        hasDataRef.current = true;
        setApiOffline(false);
        setIsStale(false);
        setErrorMessage("");
        setLastUpdated(new Date().toISOString().replace("T", " ").slice(0, 19) + " UTC");
      } catch (err) {
        if (err && err.name === "AbortError") {
          return;
        }
        const offline = err instanceof ApiOfflineError;
        setApiOffline(offline);
        setErrorMessage(
          offline
            ? "API offline on 127.0.0.1:8000."
            : err.message || "Failed to load dashboard telemetry."
        );
        if (hasDataRef.current) {
          setIsStale(true);
        }
      } finally {
        setLoading(false);
        inFlightRef.current = false;
      }
    },
    [filters, offset]
  );

  useEffect(() => {
    refreshAll({ skipIfBusy: false });
  }, [refreshAll]);

  useEffect(() => {
    function handleVisibility() {
      const hidden = document.visibilityState === "hidden";
      setTabHidden(hidden);
      if (!hidden && autoPoll) {
        refreshAll({ skipIfBusy: true });
      }
    }
    document.addEventListener("visibilitychange", handleVisibility);
    return () => document.removeEventListener("visibilitychange", handleVisibility);
  }, [autoPoll, refreshAll]);

  useEffect(() => {
    if (!autoPoll || tabHidden) {
      return undefined;
    }
    const timer = setInterval(() => {
      refreshAll({ skipIfBusy: true });
    }, POLL_INTERVAL_MS);
    return () => clearInterval(timer);
  }, [autoPoll, tabHidden, refreshAll]);

  useEffect(() => {
    if (!analysisStatus) {
      return undefined;
    }
    const timer = setTimeout(() => {
      setAnalysisStatus("");
    }, 10000);
    return () => clearTimeout(timer);
  }, [analysisStatus]);

  async function handleRunAnalysis() {
    setAnalyzing(true);
    setAnalysisStatus("");
    setErrorMessage("");
    try {
      const res = await postJson("/analyze?collect_logs=true");
      const rlSuffix =
        res.alerts_rate_limited > 0
          ? `, ${res.alerts_rate_limited} rate-limited (visible in Alerts tab)`
          : "";
      setAnalysisStatus(
        `Analyzed ${res.events_analyzed} event(s): ${res.detections_inserted} new, ${res.detections_updated} updated, ${res.alerts_created} alert(s)${rlSuffix}.`
      );
      await refreshAll({ skipIfBusy: false });
      if (selectedDetection) {
        await loadDetailForDetection(selectedDetection.detection_id);
      }
    } catch (err) {
      const offline = err instanceof ApiOfflineError;
      setApiOffline(offline);
      setErrorMessage(err.message || "Analysis request failed.");
      if (hasDataRef.current) {
        setIsStale(true);
      }
    } finally {
      setAnalyzing(false);
    }
  }

  async function handleRevokeSuppression(suppressionId) {
    try {
      await postJson(`/suppressions/${encodeURIComponent(suppressionId)}/revoke`);
      await refreshAll({ skipIfBusy: false });
      if (selectedDetection) {
        await loadDetailForDetection(selectedDetection.detection_id);
      }
    } catch (err) {
      setErrorMessage(err.message || "Failed to revoke suppression.");
    }
  }

  function handleFilterChange(key, value) {
    setOffset(0);
    setFilters((prev) => ({ ...prev, [key]: value }));
  }

  function handleClearFilters() {
    setOffset(0);
    setFilters(DEFAULT_FILTERS);
  }

  const activeThemeMeta = THEME_META[theme] || THEME_META.dark;
  const connectionBadge = apiOffline
    ? { cls: "status-offline", dot: "dot-offline", text: "API OFFLINE" }
    : isStale
      ? { cls: "status-stale", dot: "dot-stale", text: "STALE" }
      : tabHidden
        ? { cls: "status-stale", dot: "dot-stale", text: "PAUSED (HIDDEN)" }
        : { cls: "status-online", dot: "dot-online", text: "ONLINE" };

  const navTabs = [
    { id: "overview", label: "Overview" },
    { id: "detections", label: "Detections", count: detectionsTotal },
    { id: "alerts", label: "Alerts", count: alertsTotal },
    { id: "feedback", label: "Feedback & Suppressions", count: suppressions.length },
    {
      id: "ai_settings",
      label:
        aiConfig?.enabled && aiConfig?.key_present
          ? "AI Settings (BYOK On)"
          : "AI Settings",
    },
    { id: "detective", label: "Detective" },
  ];

  return (
    <div className="app-shell" data-theme={theme}>
      <header className="command-deck">
        <div className="command-inner">
          {/* Strip 1: Quiet Micro-Status Utility Bar */}
          <div className="telemetry-ribbon">
            <div className="telemetry-left mono">
              <span className={`hud-status ${connectionBadge.cls}`}>
                <span className={`hud-dot ${connectionBadge.dot}`} aria-hidden="true" />
                {connectionBadge.text}
              </span>
              <span className="hud-sep" aria-hidden="true" />
              <span className="hud-inline-meta">127.0.0.1 LAB ONLY</span>
              <span className="hud-sep" aria-hidden="true" />
              <span className="hud-inline-meta">
                {aiConfig?.enabled && aiConfig?.key_present
                  ? `AI: ${aiConfig.provider_label}`
                  : "AI: TEMPLATE ONLY"}
              </span>
              <span className="hud-sep" aria-hidden="true" />
              <span className="telemetry-sync">
                <span className="hud-sync-dot" aria-hidden="true" />
                <span>
                  {lastUpdated ? `Last updated: ${lastUpdated}` : "Synchronizing node..."}
                </span>
              </span>
            </div>

            <div className="masthead-util-actions">
              <button
                type="button"
                className="cmd-util-btn cmd-theme-btn"
                aria-label={activeThemeMeta.ariaLabel}
                title="Cycle theme: Black -> White -> Cyber Grid"
                onClick={() =>
                  setTheme((prev) => {
                    const next = nextThemeMode(prev);
                    writeThemeCookie(next);
                    return next;
                  })
                }
              >
                {theme === "dark" && (
                  <svg width="13" height="13" viewBox="0 0 16 16" fill="none" aria-hidden="true">
                    <path
                      d="M13.2 9.9A5.4 5.4 0 0 1 6.1 2.8a5.5 5.5 0 1 0 7.1 7.1Z"
                      stroke="currentColor"
                      strokeWidth="1.4"
                      strokeLinecap="round"
                      strokeLinejoin="round"
                    />
                  </svg>
                )}
                {theme === "light" && (
                  <svg width="13" height="13" viewBox="0 0 16 16" fill="none" aria-hidden="true">
                    <circle cx="8" cy="8" r="3.2" stroke="currentColor" strokeWidth="1.4" />
                    <path
                      d="M8 1.5V3M8 13V14.5M1.5 8H3M13 8H14.5M3.4 3.4L4.5 4.5M11.5 11.5L12.6 12.6M12.6 3.4L11.5 4.5M4.5 11.5L3.4 12.6"
                      stroke="currentColor"
                      strokeWidth="1.3"
                      strokeLinecap="round"
                    />
                  </svg>
                )}
                {theme === "cyber" && (
                  <svg width="13" height="13" viewBox="0 0 16 16" fill="none" aria-hidden="true">
                    <rect x="2" y="2" width="5" height="5" rx="1" stroke="currentColor" strokeWidth="1.35" />
                    <rect x="9" y="2" width="5" height="5" rx="1" stroke="currentColor" strokeWidth="1.35" />
                    <rect x="2" y="9" width="5" height="5" rx="1" stroke="currentColor" strokeWidth="1.35" />
                    <rect x="9" y="9" width="5" height="5" rx="1" stroke="currentColor" strokeWidth="1.35" />
                  </svg>
                )}
                <span>Theme: {activeThemeMeta.label}</span>
              </button>

              <span className="hud-sep" aria-hidden="true" />

              <button
                type="button"
                className="cmd-util-btn"
                aria-label={isFullscreen ? "Exit fullscreen" : "Enter fullscreen"}
                aria-pressed={isFullscreen}
                title={isFullscreen ? "Exit fullscreen" : "Enter fullscreen"}
                style={{ padding: "4px 7px" }}
                onClick={handleToggleFullscreen}
              >
                <svg
                  width="13"
                  height="13"
                  viewBox="0 0 16 16"
                  fill="none"
                  stroke="currentColor"
                  strokeWidth="1.5"
                  strokeLinecap="round"
                  strokeLinejoin="round"
                  aria-hidden="true"
                >
                  {isFullscreen ? (
                    <path d="M6 2.5V6H2.5M10 2.5V6H13.5M13.5 10H10V13.5M2.5 10H6V13.5" />
                  ) : (
                    <path d="M2.5 6V2.5H6M10 2.5H13.5V6M13.5 10V13.5H10M6 13.5H2.5V10" />
                  )}
                </svg>
              </button>

              <span className="hud-sep" aria-hidden="true" />

              <button
                type="button"
                className="cmd-util-danger"
                onClick={() => setResetModalOpen(true)}
              >
                Reset Demo
              </button>
            </div>
          </div>

          {/* Row 2: Single-Line Masthead Brand + Underline Nav Rail + Primary Actions */}
          <div className="masthead-main">
            <div className="brand">
              <div className="brand-emblem">
                <img
                  src={baitscribeLogo}
                  alt="BaitScribe logo"
                  className="brand-logo-img"
                  width={36}
                  height={36}
                />
              </div>
              <div className="brand-copy">
                <h1 className="brand-title">
                  BaitScribe <em className="brand-em">soc.</em>
                </h1>
              </div>
            </div>

            <nav className="nav-rail" role="tablist" aria-label="SOC console views">
              {navTabs.map((tab) => (
                <button
                  key={tab.id}
                  type="button"
                  role="tab"
                  aria-selected={activeTab === tab.id}
                  className={`rail-tab ${activeTab === tab.id ? "rail-tab-active" : ""}`}
                  onClick={() => setActiveTab(tab.id)}
                >
                  <span>{tab.label}</span>
                  {tab.count !== undefined && (
                    <>
                      {" "}
                      <span className="rail-count mono">({tab.count})</span>
                    </>
                  )}
                </button>
              ))}
            </nav>

            <div className="command-actions">
              <button
                type="button"
                className={`cmd-btn ${autoPoll ? "cmd-btn-poll-on" : ""}`}
                aria-pressed={autoPoll}
                onClick={() => setAutoPoll((v) => !v)}
              >
                <span
                  className={`hud-dot ${autoPoll ? "dot-online" : "dot-stale"}`}
                  aria-hidden="true"
                />
                <span>{autoPoll ? "Auto-Poll: 5s" : "Auto-Poll: Paused"}</span>
              </button>

              <button
                type="button"
                className="cmd-btn"
                aria-label="Refresh"
                title="Refresh"
                style={{ padding: "7px 9px" }}
                onClick={() => refreshAll({ skipIfBusy: false })}
              >
                <svg width="14" height="14" viewBox="0 0 16 16" fill="none" aria-hidden="true">
                  <path
                    d="M13.5 8A5.5 5.5 0 1 1 12 4.2M13.5 2.5V5.5H10.5"
                    stroke="currentColor"
                    strokeWidth="1.5"
                    strokeLinecap="round"
                    strokeLinejoin="round"
                  />
                </svg>
              </button>

              <button
                type="button"
                className="cmd-btn cmd-btn-analyze"
                disabled={analyzing}
                onClick={handleRunAnalysis}
              >
                <svg width="13" height="13" viewBox="0 0 16 16" fill="none" aria-hidden="true">
                  <path
                    d="M8 1.5L9.8 6.2L14.5 8L9.8 9.8L8 14.5L6.2 9.8L1.5 8L6.2 6.2L8 1.5Z"
                    stroke="currentColor"
                    strokeWidth="1.4"
                  />
                </svg>
                <span>{analyzing ? "Running Analysis..." : "Run Analysis"}</span>
              </button>
            </div>
          </div>
        </div>
      </header>

      <div className="page-container">
      {apiOffline && (
        <div className="banner banner-offline" role="alert">
          <span>
            <strong>API Offline:</strong>{" "}
            {isStale
              ? "Refresh failed — showing last known data marked as STALE."
              : errorMessage}
          </span>
          <button
            type="button"
            className="btn btn-sm"
            onClick={() => refreshAll({ skipIfBusy: false })}
          >
            Retry
          </button>
        </div>
      )}

      {!apiOffline && errorMessage && (
        <div className="banner banner-stale" role="alert">
          <span>
            {isStale
              ? `STALE DATA — Refresh failed: ${errorMessage}`
              : errorMessage}
          </span>
        </div>
      )}

      {activeTab !== "detective" && analysisStatus && (
        <div className="banner banner-info" role="status">
          <span>{analysisStatus}</span>
          <button
            type="button"
            className="gm-toast-close"
            aria-label="Close status notice"
            onClick={() => setAnalysisStatus("")}
          >
            ×
          </button>
        </div>
      )}

      <main>
        {activeTab === "detective" ? (
          <DetectiveTab
            aiConfigVersion={`${Boolean(aiConfig?.enabled && aiConfig?.key_present)}:${aiConfig?.provider || ""}:${aiConfig?.model || ""}`}
            onOpenLiveDetection={async (detId, filterMeta) => {
              if (detId) {
                setFilters(DEFAULT_FILTERS);
                setOffset(0);
                setActiveTab("detections");
                await loadDetailForDetection(detId);
              } else {
                const dtype = filterMeta?.detection_types?.[0] || "";
                const mitreId = filterMeta?.mitre_id || "";
                setFilters({
                  ...DEFAULT_FILTERS,
                  ...(dtype ? { detection_type: dtype } : {}),
                  ...(mitreId ? { mitre_id: mitreId } : {}),
                });
                setOffset(0);
                setActiveTab("detections");
              }
            }}
          />
        ) : loading && !hasDataRef.current ? (
          <div className="panel">
            <div className="state-box">Loading BaitScribe SOC telemetry...</div>
          </div>
        ) : !summary && apiOffline ? (
          <div className="panel">
            <div className="state-box">
              API Offline. Start the FastAPI server on{" "}
              <code className="mono">127.0.0.1:8000</code> and click Retry.
            </div>
          </div>
        ) : (
          <>
            {activeTab === "overview" && (
              <OverviewPanel
                summary={summary}
                timeline={timeline}
                topIps={topIps}
                services={services}
                attackTypes={attackTypes}
                detections={detections}
                alerts={alerts}
                onSelectIp={(ip) => {
                  handleFilterChange("source_ip", ip);
                  setActiveTab("detections");
                }}
                onInspectDetection={(detOrId) => loadDetailForDetection(detOrId)}
                onOpenTab={(tabId) => setActiveTab(tabId)}
              />
            )}

            {activeTab === "detections" && (
              <>
                <DetectionsPanel
                  detections={detections}
                  total={detectionsTotal}
                  filters={filters}
                  limit={PAGE_LIMIT}
                  offset={offset}
                  loading={loading}
                  onFilterChange={handleFilterChange}
                  onClearFilters={handleClearFilters}
                  onPageChange={setOffset}
                  onInspectDetection={(det) => loadDetailForDetection(det)}
                />
                {selectedDetection && (
                  <DetectionDetailPanel
                    detection={selectedDetection}
                    reportData={detailReport}
                    feedbackHistory={detailFeedback}
                    loading={detailLoading}
                    error={detailError}
                    aiConfig={aiConfig}
                    onSummaryUpdated={async (updatedDet) => {
                      setSelectedDetection(updatedDet);
                      await refreshAll({ skipIfBusy: false });
                      await loadDetailForDetection(updatedDet.detection_id);
                    }}
                    onClose={() => {
                      setSelectedDetection(null);
                      setDetailReport(null);
                      setDetailFeedback([]);
                    }}
                    onOpenFeedback={(det) => {
                      setSelectedDetection(det);
                      setActiveTab("feedback");
                    }}
                  />
                )}
              </>
            )}

            {activeTab === "alerts" && (
              <AlertsPanel
                alerts={alerts}
                total={alertsTotal}
                rateLimitedAlerts={rateLimitedAlerts}
                loading={loading}
                onInspectDetectionId={async (detId) => {
                  setActiveTab("detections");
                  await loadDetailForDetection(detId);
                }}
              />
            )}

            {activeTab === "feedback" && (
              <FeedbackPanel
                detections={detections}
                selectedDetection={selectedDetection}
                feedbackHistory={detailFeedback}
                suppressions={suppressions}
                onSelectDetection={(det) => loadDetailForDetection(det)}
                onFeedbackSubmitted={async (detId) => {
                  await refreshAll({ skipIfBusy: false });
                  await loadDetailForDetection(detId);
                }}
                onRevokeSuppression={handleRevokeSuppression}
              />
            )}

            {activeTab === "ai_settings" && (
              <AiSettingsPanel
                aiConfig={aiConfig}
                onConfigChanged={async (updated) => {
                  setAiConfig(updated);
                }}
              />
            )}
          </>
        )}
      </main>
      </div>

      <DemoResetModal
        open={resetModalOpen}
        onClose={() => setResetModalOpen(false)}
        onResetDone={async () => {
          setSelectedDetection(null);
          setDetailReport(null);
          setDetailFeedback([]);
          setAnalysisStatus("Demo data reset cleanly.");
          await refreshAll({ skipIfBusy: false });
        }}
      />
    </div>
  );
}

export default App;
