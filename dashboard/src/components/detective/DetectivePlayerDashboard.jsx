import React from "react";

const SOC_ACTS = [
  { num: 1, label: "Act I · Log Literacy", min: 1, max: 10 },
  { num: 2, label: "Act II · Recon & Brute Force", min: 11, max: 20 },
  { num: 3, label: "Act III · Web, API & Cloud", min: 21, max: 30 },
  { num: 4, label: "Act IV · Timelines & AI", min: 31, max: 40 },
  { num: 5, label: "Act V · Final Verdicts", min: 41, max: 50 },
];

const KALI_TIERS = ["Beginner", "Intermediate", "Advanced", "Expert", "Master"];

function computeRank(verifiedXp) {
  if (verifiedXp >= 8000) return "Lab Master";
  if (verifiedXp >= 5000) return "Incident Lead";
  if (verifiedXp >= 2500) return "Threat Hunter";
  if (verifiedXp >= 1000) return "Shell Operator";
  if (verifiedXp >= 300) return "Log Analyst";
  return "Recruit";
}

export function DetectivePlayerDashboard({
  missions = [],
  progress = null,
  kaliData = null,
  onOpenDetective,
  onOpenKali,
}) {
  const socVerifiedXp = progress?.verified_total_xp ?? progress?.total_xp ?? 0;
  const socUnverifiedXp = progress?.unverified_total_xp ?? 0;
  const socMaxXp = progress?.max_possible_xp ?? 0;
  const socCompleted = progress?.completed_count ?? 0;
  const socTotal = progress?.total_levels ?? missions.length;
  const socStars = progress?.total_stars ?? 0;
  const socMaxStars = progress?.max_stars ?? socTotal * 3;
  const socLevels = progress?.levels || [];
  const socWrong = socLevels.reduce((s, l) => s + Number(l.wrong_attempts || 0), 0);
  const socHints = socLevels.reduce((s, l) => s + Number(l.hints_revealed || 0), 0);
  const socCmds = socLevels.reduce((s, l) => s + Number(l.terminal_commands_used || 0), 0);

  const kaliXp = kaliData?.total_xp ?? 0;
  const kaliMaxXp = kaliData?.max_possible_xp ?? 0;
  const kaliCompleted = kaliData?.completed_count ?? 0;
  const kaliTotal = kaliData?.total_levels ?? 50;
  const kaliStars = kaliData?.total_stars ?? 0;
  const kaliMaxStars = kaliData?.max_stars ?? kaliTotal * 3;
  const kaliWrong = kaliData?.total_wrong_attempts ?? 0;
  const kaliHints = kaliData?.total_hints_used ?? 0;
  const kaliCmds = kaliData?.total_commands_run ?? 0;
  const kaliLevels = kaliData?.levels || [];

  const totalVerifiedXp = socVerifiedXp + kaliXp;
  const totalMaxXp = socMaxXp + kaliMaxXp;
  const totalStars = socStars + kaliStars;
  const totalMaxStars = socMaxStars + kaliMaxStars;
  const totalDone = socCompleted + kaliCompleted;
  const totalWrong = socWrong + kaliWrong;
  const totalHints = socHints + kaliHints;
  const totalCmds = socCmds + kaliCmds;
  const accuracy =
    totalDone + totalWrong > 0
      ? Math.round((totalDone / (totalDone + totalWrong)) * 100)
      : null;
  const rank = computeRank(totalVerifiedXp);

  const socPct = socTotal > 0 ? Math.min(100, Math.round((socCompleted / socTotal) * 100)) : 0;
  const kaliPct = kaliTotal > 0 ? Math.min(100, Math.round((kaliCompleted / kaliTotal) * 100)) : 0;
  const overallXpPct =
    totalMaxXp > 0 ? Math.min(100, Math.round((totalVerifiedXp / totalMaxXp) * 100)) : 0;

  return (
    <div className="det-map-stack">
      {/* Personal Player Header */}
      <section className="panel det-summary-card" aria-label="Personal player dashboard">
        <div className="det-summary-header">
          <div>
            <span className="det-eyebrow mono">GUEST PLAYER DASHBOARD</span>
            <h2 className="panel-title">Rank: {rank}</h2>
            <p className="det-muted det-small">
              Private guest stats scoped to your current 24h HttpOnly cookie — zero accounts,
              zero email, zero browser storage.
            </p>
          </div>
          <div className="det-badge-row">
            <span className="det-badge det-badge-verified mono">
              {totalVerifiedXp} VERIFIED XP
            </span>
            {socUnverifiedXp > 0 && (
              <span className="det-badge det-badge-unverified mono">
                +{socUnverifiedXp} UNVERIFIED XP
              </span>
            )}
          </div>
        </div>

        <div className="det-kpi-grid det-kpi-grid-6">
          <div className="det-kpi-tile">
            <span className="det-kpi-label">Combined XP</span>
            <span className="det-kpi-val mono">
              {totalVerifiedXp} <span className="det-kpi-sub">/ {totalMaxXp}</span>
            </span>
            <span className="det-muted det-small">Verified across both games</span>
          </div>

          <div className="det-kpi-tile">
            <span className="det-kpi-label">SOC Detective</span>
            <span className="det-kpi-val mono">
              {socCompleted} <span className="det-kpi-sub">/ {socTotal}</span>
            </span>
            <span className="det-muted det-small">{socVerifiedXp} XP · {socStars} ★</span>
          </div>

          <div className="det-kpi-tile">
            <span className="det-kpi-label">Kali Linux Lab</span>
            <span className="det-kpi-val mono">
              {kaliCompleted} <span className="det-kpi-sub">/ {kaliTotal}</span>
            </span>
            <span className="det-muted det-small">{kaliXp} XP · {kaliStars} ★</span>
          </div>

          <div className="det-kpi-tile">
            <span className="det-kpi-label">Stars Earned</span>
            <span className="det-kpi-val mono">
              {totalStars} <span className="det-kpi-sub">/ {totalMaxStars}</span>
            </span>
            <span className="det-muted det-small">Hints: {totalHints} used</span>
          </div>

          <div className="det-kpi-tile">
            <span className="det-kpi-label">Submit Accuracy</span>
            <span className="det-kpi-val mono">
              {accuracy === null ? "—" : `${accuracy}%`}
            </span>
            <span className="det-muted det-small">Wrong tries: {totalWrong}</span>
          </div>

          <div className="det-kpi-tile">
            <span className="det-kpi-label">Commands Run</span>
            <span className="det-kpi-val mono">{totalCmds}</span>
            <span className="det-muted det-small">
              SOC {socCmds} · Kali {kaliCmds}
            </span>
          </div>
        </div>

        <div className="det-overall-bar-wrap">
          <div className="det-overall-bar-label">
            <span>Combined Verified XP Progress</span>
            <span className="mono">{overallXpPct}%</span>
          </div>
          <div className="det-meter-track det-meter-lg">
            <div
              className="det-meter-fill det-meter-ok"
              style={{ width: `${overallXpPct}%` }}
            />
          </div>
        </div>
      </section>

      {/* Two-Game Selector Cards */}
      <section className="det-games-grid" aria-label="Choose a training game">
        <article className="panel det-game-card">
          <div className="det-badge-row">
            <span className="det-eyebrow mono">GAME 1</span>
            <span className="det-badge det-badge-open">50 LEVELS</span>
          </div>
          <h3 className="panel-title">SOC Detective</h3>
          <p className="det-muted det-small">
            Investigate synthetic auth, web, and cloud API logs across 5 Kill-Chain acts —
            spot brute force, SQLi, metadata probes, prompt injection, and map MITRE IDs.
          </p>
          <div className="det-overall-bar-wrap">
            <div className="det-overall-bar-label">
              <span>{socCompleted}/{socTotal} completed</span>
              <span className="mono">{socPct}%</span>
            </div>
            <div className="det-meter-track">
              <div className="det-meter-fill det-meter-ok" style={{ width: `${socPct}%` }} />
            </div>
          </div>
          <div className="det-game-foot">
            <span className="det-muted det-small mono">
              Next unlock: Level {progress?.current_unlocked_level ?? 1}
            </span>
            <button type="button" className="btn btn-primary" onClick={onOpenDetective}>
              Play SOC Detective →
            </button>
          </div>
        </article>

        <article className="panel det-game-card">
          <div className="det-badge-row">
            <span className="det-eyebrow mono">GAME 2</span>
            <span className="det-badge det-badge-verified">50 LEVELS</span>
          </div>
          <h3 className="panel-title">Kali Linux Lab</h3>
          <p className="det-muted det-small">
            Master simulated Kali CLI skills from beginner to expert: hidden files, pipes,
            Base64, ROT13, hex reversal, SHA-256 checks, <code>strings</code>, service triage,
            and <code>sudo</code> root password gates.
          </p>
          <div className="det-overall-bar-wrap">
            <div className="det-overall-bar-label">
              <span>{kaliCompleted}/{kaliTotal} completed</span>
              <span className="mono">{kaliPct}%</span>
            </div>
            <div className="det-meter-track">
              <div className="det-meter-fill det-meter-ok" style={{ width: `${kaliPct}%` }} />
            </div>
          </div>
          <div className="det-game-foot">
            <span className="det-muted det-small mono">
              Next unlock: Level {kaliData?.current_unlocked_level ?? 1}
            </span>
            <button type="button" className="btn btn-primary" onClick={onOpenKali}>
              Play Kali Linux Lab →
            </button>
          </div>
        </article>
      </section>

      {/* Breakdown by Act & Tier */}
      <section className="det-games-grid" aria-label="Stage progress breakdown">
        <div className="panel det-breakdown-card">
          <span className="det-eyebrow mono">SOC DETECTIVE BREAKDOWN</span>
          <div className="det-bar-list">
            {SOC_ACTS.map((act) => {
              const items = missions.filter((m) => m.level >= act.min && m.level <= act.max);
              const done = items.filter((m) => m.completed).length;
              const pct = items.length ? Math.round((done / items.length) * 100) : 0;
              return (
                <div key={act.num} className="det-bar-row">
                  <div className="det-overall-bar-label">
                    <span>{act.label}</span>
                    <span className="mono">{done}/{items.length || 10}</span>
                  </div>
                  <div className="det-meter-track">
                    <div className="det-meter-fill det-meter-ok" style={{ width: `${pct}%` }} />
                  </div>
                </div>
              );
            })}
          </div>
        </div>

        <div className="panel det-breakdown-card">
          <span className="det-eyebrow mono">KALI LINUX LAB BREAKDOWN</span>
          <div className="det-bar-list">
            {KALI_TIERS.map((tier) => {
              const items = kaliLevels.filter((l) => l.tier === tier);
              const done = items.filter((l) => l.completed).length;
              const pct = items.length ? Math.round((done / items.length) * 100) : 0;
              return (
                <div key={tier} className="det-bar-row">
                  <div className="det-overall-bar-label">
                    <span>{tier}</span>
                    <span className="mono">{done}/{items.length || 10}</span>
                  </div>
                  <div className="det-meter-track">
                    <div className="det-meter-fill det-meter-ok" style={{ width: `${pct}%` }} />
                  </div>
                </div>
              );
            })}
          </div>
        </div>
      </section>
    </div>
  );
}
