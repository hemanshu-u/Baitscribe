import React, { useEffect, useMemo, useState } from "react";
import {
  IconCheck,
  IconKey,
  IconLock,
  IconPlay,
  IconZap,
  ProgressRing,
  StarRow,
} from "./GameIcons";

const ACTS = [
  { num: 1, label: "Act I — Foundations & Log Literacy", sub: "Core reading, counting & noise filtering", min: 1, max: 10 },
  { num: 2, label: "Act II — Recon, Brute Force & Access", sub: "IP hunts, credential stuffing & compromises", min: 11, max: 20 },
  { num: 3, label: "Act III — Web, API & Cloud Exploits", sub: "SQLi, traversal, uploads & IMDS probes", min: 21, max: 30 },
  { num: 4, label: "Act IV — Timelines & AI Security", sub: "Cross-log UTC correlation & prompt injection", min: 31, max: 40 },
  { num: 5, label: "Act V — Forensics & Final Verdicts", sub: "MITRE mapping & containment decisions", min: 41, max: 50 },
];

function formatStars(count) {
  const safe = Math.max(0, Math.min(3, Number(count || 0)));
  return `${"★".repeat(safe)}${"☆".repeat(3 - safe)} (${safe}/3 stars)`;
}

export function DetectiveLevelMap({
  missions = [],
  progress = null,
  demoSaves = [],
  importing = false,
  onSelectMission,
  onLoadDemoSave,
}) {
  const currentUnlocked = progress?.current_unlocked_level || 1;
  const activeAct = Math.min(5, Math.max(1, Math.ceil(currentUnlocked / 10)));

  const [demoJumpOpen, setDemoJumpOpen] = useState(false);
  const [expandedActs, setExpandedActs] = useState(() => ({
    [activeAct]: true,
  }));

  useEffect(() => {
    setExpandedActs((prev) => ({ ...prev, [activeAct]: true }));
  }, [activeAct]);

  const missionByLevel = useMemo(() => {
    const map = {};
    for (const m of missions) {
      map[m.level] = m;
    }
    return map;
  }, [missions]);

  function toggleAct(actNum) {
    setExpandedActs((prev) => ({ ...prev, [actNum]: !prev[actNum] }));
  }

  const verifiedXp = progress?.verified_total_xp ?? progress?.total_xp ?? 0;
  const unverifiedXp = progress?.unverified_total_xp ?? 0;
  const maxXp = progress?.max_possible_xp ?? 0;
  const verifiedDone = progress?.completed_count ?? 0;
  const unverifiedDone = progress?.unverified_completed_count ?? 0;
  const totalLevels = progress?.total_levels ?? missions.length;
  const verifiedStars = progress?.total_stars ?? 0;
  const unverifiedStars = progress?.unverified_total_stars ?? 0;
  const maxStars = progress?.max_stars ?? totalLevels * 3;
  const continueMission = missionByLevel[currentUnlocked];

  const overallVerifiedPct =
    totalLevels > 0 ? Math.min(100, Math.round((verifiedDone / totalLevels) * 100)) : 0;

  return (
    <div className="gm-stage">
      {/* Unified Game HUD Hero */}
      <section className="gm-hud-hero" aria-label="SOC Detective progress summary">
        <div className="gm-hud-left">
          <ProgressRing
            value={verifiedDone}
            max={totalLevels || 50}
            label="SOC Detective verified completions"
            size={82}
          />
          <div className="gm-hud-meta">
            <span className="gm-kicker mono">
              <IconKey size={12} /> KILL-CHAIN CAMPAIGN
            </span>
            <h2 className="gm-hero-title">50-Level Kill-Chain Map</h2>
            <div className="gm-hud-stats mono">
              <span className="gm-stat-pill">
                <IconZap size={12} /> {verifiedXp} / {maxXp} Verified XP
              </span>
              {unverifiedXp > 0 && (
                <span className="det-badge det-badge-unverified">
                  +{unverifiedXp} Unverified XP
                </span>
              )}
              <span className="gm-stat-pill">
                <StarRow count={verifiedStars > 0 ? 1 : 0} total={1} size={12} />{" "}
                {verifiedStars}/{maxStars} Stars
              </span>
              {unverifiedDone > 0 && (
                <span className="det-badge det-badge-unverified">
                  {unverifiedDone} unverified unlock(s)
                </span>
              )}
            </div>
            <div className="gm-xp-track" aria-hidden="true">
              <div className="gm-xp-fill" style={{ width: `${overallVerifiedPct}%` }} />
            </div>
          </div>
        </div>

        {continueMission && continueMission.unlocked && (
          <button
            type="button"
            className="gm-cta-beacon"
            onClick={() => onSelectMission(continueMission.id)}
          >
            <span className="gm-cta-icon">
              <IconPlay size={14} />
            </span>
            <span className="gm-cta-copy">
              <span className="gm-cta-sub mono">ACTIVE CASE</span>
              <strong>Continue Level {continueMission.level} →</strong>
            </span>
          </button>
        )}
      </section>

      {/* Compact Collapsible Presenter Demo Jump (deduplicated single row) */}
      {demoSaves.length > 0 && (
        <section className="gm-sector" aria-label="Quick Demo Jump">
          <button
            type="button"
            className="gm-sector-head gm-sector-head-slim"
            aria-expanded={demoJumpOpen}
            onClick={() => setDemoJumpOpen((prev) => !prev)}
          >
            <div className="gm-sector-title-wrap">
              <span className="gm-chevron mono" aria-hidden="true">
                {demoJumpOpen ? "▾" : "▸"}
              </span>
              <span className="gm-sector-title" style={{ fontSize: "0.95rem" }}>
                Quick Demo Jump
              </span>
              <span className="det-badge det-badge-unverified">UNVERIFIED</span>
            </div>
            <span className="gm-sector-sub">
              Skip to any Act start for demos (never grants verified XP)
            </span>
          </button>

          {demoJumpOpen && (
            <div className="det-demo-saves-row" style={{ padding: "0 16px 14px", borderTop: "none" }} aria-label="Built-in Act demo saves">
              {demoSaves.map((save) => (
                <button
                  key={save.id}
                  type="button"
                  className="btn btn-sm"
                  disabled={importing}
                  onClick={() => onLoadDemoSave(save)}
                >
                  Act {save.act_number} → L{save.opens_level} (Unverified)
                </button>
              ))}
            </div>
          )}
        </section>
      )}

      {/* Collapsible 5-Act Connected Mission Map */}
      <div className="gm-sector-stack">
        {ACTS.map((act) => {
          const actMissions = missions.filter(
            (m) => m.level >= act.min && m.level <= act.max
          );
          const actVerifiedCount = actMissions.filter((m) => m.completed).length;
          const actUnverifiedCount = actMissions.filter((m) => m.is_unverified).length;
          const actVerifiedXp = actMissions
            .filter((m) => m.completed)
            .reduce((sum, m) => sum + (m.xp_reward || 0), 0);
          const actTotalXp = actMissions.reduce((sum, m) => sum + (m.xp_reward || 0), 0);
          const actStars = actMissions.reduce((sum, m) => sum + (m.best_stars || 0), 0);
          const actMaxStars = actMissions.length * 3;
          const isOpen = Boolean(expandedActs[act.num]);
          const actPct =
            actMissions.length > 0
              ? Math.round((actVerifiedCount / actMissions.length) * 100)
              : 0;
          const actDone = actMissions.length > 0 && actVerifiedCount === actMissions.length;

          return (
            <section
              key={act.num}
              className={`gm-sector ${isOpen ? "gm-sector-open" : ""} ${actDone ? "gm-sector-done" : ""}`}
            >
              <button
                type="button"
                className="gm-sector-head"
                aria-expanded={isOpen}
                onClick={() => toggleAct(act.num)}
              >
                <div className="gm-sector-title-wrap">
                  <span className="gm-sector-num mono">0{act.num}</span>
                  <div>
                    <div className="gm-sector-title">{act.label}</div>
                    <div className="gm-sector-sub">{act.sub}</div>
                  </div>
                </div>
                <div className="gm-sector-right mono">
                  {actUnverifiedCount > 0 && (
                    <span className="det-badge det-badge-unverified">
                      +{actUnverifiedCount} unverified
                    </span>
                  )}
                  <span className="gm-sector-progress-pill">
                    {actVerifiedCount}/{actMissions.length} · {actVerifiedXp}/{actTotalXp} XP · {actStars}/{actMaxStars} ★
                  </span>
                  <span className="gm-chevron">{isOpen ? "▾" : "▸"}</span>
                </div>
              </button>

              <div className="gm-sector-bar" aria-hidden="true">
                <div className="gm-sector-bar-fill" style={{ width: `${actPct}%` }} />
              </div>

              {isOpen && (
                <div className="gm-node-grid-5">
                  {actMissions.map((m) => {
                    const isLocked = !m.unlocked;
                    const isActive = m.unlocked && !m.completed && !m.is_unverified;
                    const stateCls = isLocked
                      ? "gm-node-locked"
                      : m.completed
                        ? "gm-node-done"
                        : m.is_unverified
                          ? "gm-node-unv"
                          : "gm-node-active";
                    const statusLabel = isLocked
                      ? "LOCKED"
                      : m.completed
                        ? "CLEARED"
                        : m.is_unverified
                          ? "UNVERIFIED"
                          : "ACTIVE";
                    const displayStars = m.completed
                      ? m.best_stars
                      : m.is_unverified
                        ? m.unverified_best_stars
                        : 0;

                    return (
                      <button
                        key={m.id}
                        type="button"
                        disabled={isLocked}
                        className={`gm-node-card ${stateCls}`}
                        onClick={() => onSelectMission(m.id)}
                      >
                        <div className="gm-node-orb-row">
                          <span className={`gm-orb ${stateCls}`}>
                            {isLocked ? (
                              <IconLock size={14} />
                            ) : m.completed ? (
                              <IconCheck size={14} />
                            ) : (
                              <IconPlay size={12} />
                            )}
                          </span>
                          <span className="gm-node-lvl mono">Level {m.level}</span>
                          {isActive && <span className="gm-live-tag mono">PLAY</span>}
                        </div>

                        <div className="gm-node-title">
                          {isLocked ? "Locked" : m.title}
                        </div>

                        <div className="gm-node-meta">
                          <span className="gm-mode-tag mono">{statusLabel}</span>
                        </div>

                        <div className="gm-node-foot mono">
                          <span className="gm-xp-chip">
                            <IconZap size={10} /> {m.xp_reward} XP
                          </span>
                          {isLocked ? (
                            <span className="gm-node-dash">—</span>
                          ) : (
                            <StarRow count={displayStars} total={3} size={11} />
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
