import React, { useCallback, useLayoutEffect, useMemo, useRef, useState } from "react";
import baitscribeLogo from "../assets/baitscribe-logo.png";
import { SeverityBadge } from "./SeverityBadge";

function buildCubicFilament(x1, y1, x2, y2) {
  const span = Math.max(20, x2 - x1);
  const cp = span * 0.56;
  return `M ${x1.toFixed(1)} ${y1.toFixed(1)} C ${(x1 + cp).toFixed(1)} ${y1.toFixed(1)}, ${(x2 - cp).toFixed(1)} ${y2.toFixed(1)}, ${x2.toFixed(1)} ${y2.toFixed(1)}`;
}

/**
 * Neural/telemetry hub-and-spoke topology visualizer with DOM-measured
 * smooth Bezier connectors anchored strictly to outer node borders.
 */
export function TopologyConstellation({
  summary,
  timeline,
  topIps,
  services,
  attackTypes,
  detections,
  alerts,
  onSelectIp,
  onInspectDetection,
  onOpenTab,
}) {
  const [activePillar, setActivePillar] = useState("attacks");
  const [selectedLeafIndex, setSelectedLeafIndex] = useState(0);

  const stageRef = useRef(null);
  const coreOrbRef = useRef(null);
  const pillarRefs = useRef({});
  const leafRefs = useRef({});
  const emptyLeafRef = useRef(null);

  const [connectors, setConnectors] = useState({
    width: 0,
    height: 0,
    coreLinks: [],
    leafLinks: [],
    coreOrigin: null,
    activeOrigin: null,
  });

  const pillars = useMemo(
    () => [
      {
        id: "services",
        label: "Services",
        count: (services || []).length,
        sub: "Active Honeypot Layers",
      },
      {
        id: "ips",
        label: "Source IPs",
        count: summary?.unique_source_ips || 0,
        sub: "Observed Origin Hosts",
      },
      {
        id: "attacks",
        label: "Attack Types",
        count: (attackTypes || []).length,
        sub: "MITRE Rules Triggered",
      },
      {
        id: "alerts",
        label: "High / Crit Alerts",
        count: summary?.high_critical_alerts || 0,
        sub: "Escalated Incidents",
      },
    ],
    [services, summary, attackTypes]
  );

  const leaves = useMemo(() => {
    if (activePillar === "services") {
      return (services || []).slice(0, 7).map((s) => ({
        key: s.service,
        title: s.service.toUpperCase(),
        badge: `${s.event_count} EV`,
        sub: `${s.unique_ips} IP`,
        severity: "low",
        meta: s,
        kind: "service",
      }));
    }
    if (activePillar === "ips") {
      return (topIps || []).slice(0, 7).map((ip) => ({
        key: ip.source_ip,
        title: ip.source_ip,
        badge: `${ip.detection_count} DET`,
        sub: `${ip.event_count} EV`,
        severity: ip.detection_count > 0 ? "high" : "low",
        meta: ip,
        kind: "ip",
      }));
    }
    if (activePillar === "alerts") {
      return (alerts || []).slice(0, 7).map((a) => ({
        key: a.alert_id,
        title: a.detection_type,
        badge: a.mitre_id,
        sub: `${a.event_count} EV`,
        severity: a.severity,
        meta: a,
        kind: "alert",
      }));
    }
    if ((detections || []).length > 0) {
      return (detections || []).slice(0, 7).map((d) => ({
        key: d.detection_id,
        title: `${d.detection_type}`,
        badge: d.mitre_id,
        sub: `${d.event_count} EV`,
        severity: d.severity,
        meta: d,
        kind: "detection",
      }));
    }
    return (attackTypes || []).slice(0, 7).map((a) => ({
      key: `${a.detection_type}-${a.mitre_id}`,
      title: a.detection_type,
      badge: a.mitre_id,
      sub: `${a.total_events} EV`,
      severity: "medium",
      meta: a,
      kind: "attack_type",
    }));
  }, [activePillar, services, topIps, alerts, detections, attackTypes]);

  const safeLeafIdx =
    leaves.length > 0 ? Math.min(selectedLeafIndex, leaves.length - 1) : 0;
  const focusedLeaf = leaves[safeLeafIdx] || null;

  const measureConnectors = useCallback(() => {
    const stageEl = stageRef.current;
    const orbEl = coreOrbRef.current;
    if (!stageEl || !orbEl) {
      return;
    }

    const stageRect = stageEl.getBoundingClientRect();
    if (stageRect.width < 40 || stageRect.height < 40) {
      return;
    }

    const orbRect = orbEl.getBoundingClientRect();
    const coreOrigin = {
      x: orbRect.right - stageRect.left,
      y: orbRect.top - stageRect.top + orbRect.height / 2,
    };

    const coreLinks = [];
    let activeOrigin = null;

    for (const p of pillars) {
      const pEl = pillarRefs.current[p.id];
      if (!pEl) continue;
      const pRect = pEl.getBoundingClientRect();
      if (pRect.width <= 0 || pRect.height <= 0) continue;

      const x2 = pRect.left - stageRect.left;
      const y2 = pRect.top - stageRect.top + pRect.height / 2;
      const isSelected = p.id === activePillar;

      coreLinks.push({
        id: p.id,
        x1: coreOrigin.x,
        y1: coreOrigin.y,
        x2,
        y2,
        d: buildCubicFilament(coreOrigin.x, coreOrigin.y, x2, y2),
        active: isSelected,
      });

      if (isSelected) {
        activeOrigin = {
          x: pRect.right - stageRect.left,
          y: pRect.top - stageRect.top + pRect.height / 2,
        };
      }
    }

    const leafLinks = [];
    if (activeOrigin) {
      if (leaves.length === 0) {
        const emptyEl = emptyLeafRef.current;
        if (emptyEl) {
          const eRect = emptyEl.getBoundingClientRect();
          if (eRect.width > 0 && eRect.height > 0) {
            const x2 = eRect.left - stageRect.left;
            const y2 = eRect.top - stageRect.top + eRect.height / 2;
            leafLinks.push({
              key: "__empty__",
              x1: activeOrigin.x,
              y1: activeOrigin.y,
              x2,
              y2,
              d: buildCubicFilament(activeOrigin.x, activeOrigin.y, x2, y2),
              active: false,
            });
          }
        }
      } else {
        leaves.forEach((leaf, idx) => {
          const lEl = leafRefs.current[leaf.key];
          if (!lEl) return;
          const lRect = lEl.getBoundingClientRect();
          if (lRect.width <= 0 || lRect.height <= 0) return;

          const x2 = lRect.left - stageRect.left;
          const y2 = lRect.top - stageRect.top + lRect.height / 2;
          leafLinks.push({
            key: leaf.key,
            x1: activeOrigin.x,
            y1: activeOrigin.y,
            x2,
            y2,
            d: buildCubicFilament(activeOrigin.x, activeOrigin.y, x2, y2),
            active: idx === safeLeafIdx,
          });
        });
      }
    }

    setConnectors({
      width: Number(stageRect.width.toFixed(2)),
      height: Number(stageRect.height.toFixed(2)),
      coreLinks,
      leafLinks,
      coreOrigin,
      activeOrigin,
    });
  }, [pillars, activePillar, leaves, safeLeafIdx]);

  useLayoutEffect(() => {
    let rafId = 0;
    const scheduleMeasure = () => {
      if (typeof requestAnimationFrame === "function") {
        cancelAnimationFrame(rafId);
        rafId = requestAnimationFrame(measureConnectors);
      } else {
        measureConnectors();
      }
    };

    scheduleMeasure();

    let ro = null;
    if (typeof ResizeObserver !== "undefined" && stageRef.current) {
      ro = new ResizeObserver(scheduleMeasure);
      ro.observe(stageRef.current);
    }
    window.addEventListener("resize", scheduleMeasure);
    if (document?.fonts?.ready) {
      document.fonts.ready.then(scheduleMeasure).catch(() => {});
    }

    return () => {
      if (typeof cancelAnimationFrame === "function") {
        cancelAnimationFrame(rafId);
      }
      if (ro) {
        ro.disconnect();
      }
      window.removeEventListener("resize", scheduleMeasure);
    };
  }, [measureConnectors]);

  // Dot-matrix sparkline columns built strictly from real timeline buckets
  const matrixColumns = useMemo(() => {
    const recent = (timeline || []).slice(-16);
    if (recent.length === 0) {
      return [];
    }
    const maxVal = Math.max(
      1,
      ...recent.map((b) => Math.max(b.events || 0, b.detections || 0))
    );
    return recent.map((b, idx) => {
      const val = Math.max(b.events || 0, (b.detections || 0) * 2);
      const dots = Math.max(1, Math.min(8, Math.round((val / maxVal) * 8)));
      return { idx, dots, events: b.events || 0, detections: b.detections || 0 };
    });
  }, [timeline]);

  const alertRatePct =
    summary && summary.total_detections > 0
      ? Math.round(
          (((summary.severity_breakdown?.high || 0) +
            (summary.severity_breakdown?.critical || 0)) /
            summary.total_detections) *
            100
        )
      : 0;

  function handleInspectFocused() {
    if (!focusedLeaf) {
      onOpenTab("detections");
      return;
    }
    if (focusedLeaf.kind === "detection" && onInspectDetection) {
      onInspectDetection(focusedLeaf.meta);
      onOpenTab("detections");
      return;
    }
    if (focusedLeaf.kind === "alert" && onInspectDetection) {
      onInspectDetection(focusedLeaf.meta.detection_id);
      onOpenTab("detections");
      return;
    }
    if (focusedLeaf.kind === "ip" && onSelectIp) {
      onSelectIp(focusedLeaf.meta.source_ip);
      return;
    }
    onOpenTab("detections");
  }

  return (
    <section
      className="constellation-shell"
      aria-label="BaitScribe cyber node topology"
    >
      {/* Left + Center Interactive Node Graph */}
      <div className="constellation-graph">
        <div className="graph-caption">
          <span className="pill pill-loopback">NEURAL TELEMETRY TOPOLOGY</span>
          <span className="meta-time mono">
            Select a pillar node to trace live 127.0.0.1 indicators
          </span>
        </div>

        <div ref={stageRef} className="graph-stage">
          {/* Exact 1:1 DOM-anchored Animated SVG Bezier Filaments (GPU-friendly vector layers, no Gaussian filter blur) */}
          {connectors.width > 0 && connectors.height > 0 && (
            <svg
              className="constellation-svg"
              width={connectors.width}
              height={connectors.height}
              viewBox={`0 0 ${connectors.width} ${connectors.height}`}
              aria-hidden="true"
            >
              {/* Layer 1: Inactive Teal Connectors + Gentle Optical Flow */}
              {connectors.coreLinks
                .filter((l) => !l.active)
                .map((l) => (
                  <g key={`ci-${l.id}`}>
                    <path
                      className="filament-base"
                      d={l.d}
                      fill="none"
                      stroke="rgba(94, 234, 212, 0.24)"
                      strokeWidth="1.25"
                      strokeLinecap="round"
                    />
                    <path
                      className="filament-flow-teal"
                      d={l.d}
                      fill="none"
                      stroke="rgba(45, 212, 191, 0.65)"
                      strokeWidth="1.4"
                      strokeLinecap="round"
                    />
                    <circle
                      cx={l.x2}
                      cy={l.y2}
                      r="2.2"
                      fill="rgba(94, 234, 212, 0.58)"
                    />
                  </g>
                ))}

              {connectors.leafLinks
                .filter((l) => !l.active)
                .map((l) => (
                  <g key={`li-${l.key}`}>
                    <path
                      className="filament-base"
                      d={l.d}
                      fill="none"
                      stroke="rgba(94, 234, 212, 0.28)"
                      strokeWidth="1.2"
                      strokeLinecap="round"
                    />
                    <path
                      className="filament-flow-teal"
                      d={l.d}
                      fill="none"
                      stroke="rgba(45, 212, 191, 0.62)"
                      strokeWidth="1.35"
                      strokeLinecap="round"
                    />
                    <circle
                      cx={l.x2}
                      cy={l.y2}
                      r="2.1"
                      fill="rgba(94, 234, 212, 0.58)"
                    />
                  </g>
                ))}

              {/* Layer 2: Active Gold Filaments + Fast Energy Pulse + Port Beacon */}
              {connectors.coreOrigin && (
                <g>
                  <circle
                    className="port-beacon port-beacon-teal"
                    cx={connectors.coreOrigin.x}
                    cy={connectors.coreOrigin.y}
                    r="5"
                    fill="none"
                    stroke="rgba(45, 212, 191, 0.75)"
                    strokeWidth="1.2"
                  />
                  <circle
                    cx={connectors.coreOrigin.x}
                    cy={connectors.coreOrigin.y}
                    r="3.2"
                    fill="#2dd4bf"
                  />
                </g>
              )}

              {connectors.coreLinks
                .filter((l) => l.active)
                .map((l) => (
                  <g key={`ca-${l.id}`}>
                    <path
                      className="filament-aura"
                      d={l.d}
                      fill="none"
                      stroke="rgba(229, 207, 147, 0.18)"
                      strokeWidth="5.5"
                      strokeLinecap="round"
                    />
                    <path
                      className="filament-base"
                      d={l.d}
                      fill="none"
                      stroke="#e5cf93"
                      strokeWidth="1.95"
                      strokeLinecap="round"
                    />
                    <path
                      className="filament-flow-gold"
                      d={l.d}
                      fill="none"
                      stroke="#fff7db"
                      strokeWidth="2.2"
                      strokeLinecap="round"
                    />
                    <circle
                      cx={l.x2}
                      cy={l.y2}
                      r="3"
                      fill="#e5cf93"
                    />
                  </g>
                ))}

              {connectors.activeOrigin && (
                <g>
                  <circle
                    className="port-beacon port-beacon-gold"
                    cx={connectors.activeOrigin.x}
                    cy={connectors.activeOrigin.y}
                    r="5.5"
                    fill="none"
                    stroke="rgba(229, 207, 147, 0.8)"
                    strokeWidth="1.3"
                  />
                  <circle
                    cx={connectors.activeOrigin.x}
                    cy={connectors.activeOrigin.y}
                    r="3.4"
                    fill="#e5cf93"
                  />
                </g>
              )}

              {connectors.leafLinks
                .filter((l) => l.active)
                .map((l) => (
                  <g key={`la-${l.key}`}>
                    <path
                      className="filament-aura"
                      d={l.d}
                      fill="none"
                      stroke="rgba(229, 207, 147, 0.18)"
                      strokeWidth="5.5"
                      strokeLinecap="round"
                    />
                    <path
                      className="filament-base"
                      d={l.d}
                      fill="none"
                      stroke="#e5cf93"
                      strokeWidth="1.95"
                      strokeLinecap="round"
                    />
                    <path
                      className="filament-flow-gold"
                      d={l.d}
                      fill="none"
                      stroke="#fff7db"
                      strokeWidth="2.2"
                      strokeLinecap="round"
                    />
                    <circle
                      className="port-beacon port-beacon-gold"
                      cx={l.x2}
                      cy={l.y2}
                      r="5"
                      fill="none"
                      stroke="rgba(229, 207, 147, 0.75)"
                      strokeWidth="1.2"
                    />
                    <circle
                      cx={l.x2}
                      cy={l.y2}
                      r="3"
                      fill="#e5cf93"
                    />
                  </g>
                ))}
            </svg>
          )}

          {/* Column 1: Animated Neural Core Orb */}
          <div className="node-col-core">
            <div ref={coreOrbRef} className="core-orb-ring">
              <svg
                className="core-orbit-svg"
                viewBox="0 0 118 118"
                aria-hidden="true"
              >
                <circle
                  className="core-orbit-ccw"
                  cx="59"
                  cy="59"
                  r="53"
                  fill="none"
                  stroke="rgba(45, 212, 191, 0.5)"
                  strokeWidth="1.2"
                  strokeDasharray="18 10 4 10"
                />
                <circle
                  className="core-orbit-cw"
                  cx="59"
                  cy="59"
                  r="44"
                  fill="none"
                  stroke="rgba(196, 181, 253, 0.72)"
                  strokeWidth="1.7"
                  strokeLinecap="round"
                  strokeDasharray="1.5 6.5"
                />
                <circle
                  className="core-orbit-ccw-slow"
                  cx="59"
                  cy="59"
                  r="35"
                  fill="none"
                  stroke="rgba(229, 207, 147, 0.48)"
                  strokeWidth="1.1"
                  strokeDasharray="8 14 2 14"
                />
              </svg>
              <div className="core-orb-radar" aria-hidden="true" />
              <div className="core-orb-inner">
                <img
                  src={baitscribeLogo}
                  alt=""
                  aria-hidden="true"
                  className="brand-logo-img core-orb-logo"
                />
                <div className="core-orb-glow" />
              </div>
            </div>
            <div className="core-label">BaitScribe Core</div>
            <div className="core-sub mono">
              {summary?.total_events || 0} EV / {summary?.total_detections || 0} DET
            </div>
          </div>

          {/* Column 2: 4 Telemetry Pillar Nodes */}
          <div className="node-col-pillars">
            {pillars.map((p) => {
              const active = p.id === activePillar;
              return (
                <button
                  key={p.id}
                  ref={(el) => {
                    if (el) {
                      pillarRefs.current[p.id] = el;
                    } else {
                      delete pillarRefs.current[p.id];
                    }
                  }}
                  type="button"
                  className={`pillar-node ${active ? "pillar-node-active" : ""}`}
                  onClick={() => {
                    setActivePillar(p.id);
                    setSelectedLeafIndex(0);
                  }}
                >
                  <div className="pillar-num mono">{p.count}</div>
                  <div className="pillar-meta">
                    <div className="pillar-title">{p.label}</div>
                    <div className="pillar-sub">{p.sub}</div>
                  </div>
                </button>
              );
            })}
          </div>

          {/* Column 3: Dynamic Live Fan-Out Leaves */}
          <div className="node-col-leaves">
            {leaves.length === 0 ? (
              <div ref={emptyLeafRef} className="leaf-empty">
                Awaiting live traffic probes on 127.0.0.1
              </div>
            ) : (
              leaves.map((leaf, idx) => (
                <button
                  key={leaf.key}
                  ref={(el) => {
                    if (el) {
                      leafRefs.current[leaf.key] = el;
                    } else {
                      delete leafRefs.current[leaf.key];
                    }
                  }}
                  type="button"
                  className={`leaf-node ${
                    idx === safeLeafIdx ? "leaf-node-active" : ""
                  }`}
                  onClick={() => setSelectedLeafIndex(idx)}
                >
                  <span className="leaf-title">{leaf.title}</span>
                  <span className="leaf-right mono">
                    <span className="leaf-badge">{leaf.badge}</span>
                    <span className="leaf-sub">{leaf.sub}</span>
                  </span>
                </button>
              ))
            )}
          </div>
        </div>
      </div>

      {/* Right Floating Glass Inspector Panel */}
      <aside className="constellation-inspector" aria-label="Focused node telemetry">
        <div className="inspector-head">
          <span className="pill pill-loopback">
            {focusedLeaf ? focusedLeaf.kind.toUpperCase() : "SOC TELEMETRY"}
          </span>
          {focusedLeaf ? (
            <SeverityBadge severity={focusedLeaf.severity || "low"} />
          ) : (
            <span className="pill pill-online">STANDBY</span>
          )}
        </div>

        <h2 className="inspector-title">
          {focusedLeaf ? focusedLeaf.title : "BaitScribe Defense Grid"}
        </h2>

        <div className="inspector-actions">
          <span className="meta-time mono">
            {focusedLeaf
              ? `${focusedLeaf.badge} · ${focusedLeaf.sub}`
              : "127.0.0.1 Loopback Sensors Active"}
          </span>
          <button
            type="button"
            className="btn btn-sm"
            onClick={handleInspectFocused}
          >
            Explore Details &gt;
          </button>
        </div>

        {/* Dot-Matrix Activity Visualizer Card */}
        <div className="matrix-card">
          <div className="matrix-meta">
            <div className="matrix-label">High / Crit Ratio</div>
            <div className="matrix-big mono">{alertRatePct}%</div>
            <div className="matrix-sub mono">
              {(summary?.severity_breakdown?.high || 0) +
                (summary?.severity_breakdown?.critical || 0)}{" "}
              of {summary?.total_detections || 0} detections
            </div>
          </div>

          <div
            className="dot-matrix"
            aria-label="Recent 15-minute event activity dot matrix"
          >
            {matrixColumns.length === 0 ? (
              <span className="meta-time mono">No timeline buckets yet</span>
            ) : (
              matrixColumns.map((col) => (
                <div
                  key={col.idx}
                  className="dot-col"
                  title={`${col.events} events, ${col.detections} detections`}
                >
                  {Array.from({ length: 8 }).map((_, rowIdx) => {
                    const lit = 8 - rowIdx <= col.dots;
                    return (
                      <span
                        key={rowIdx}
                        className={`dot-pip ${lit ? "dot-pip-lit" : ""}`}
                      />
                    );
                  })}
                </div>
              ))
            )}
          </div>
        </div>

        {/* Compact 2x2 Glass Telemetry Tiles */}
        <div className="mini-tile-grid">
          <div className="mini-tile">
            <div className="mini-val mono">{summary?.total_events || 0}</div>
            <div className="mini-lbl">Events Captured</div>
          </div>
          <div className="mini-tile">
            <div className="mini-val mono">{summary?.total_detections || 0}</div>
            <div className="mini-lbl">Rule Detections</div>
          </div>
          <div className="mini-tile">
            <div className="mini-val mono">{summary?.high_critical_alerts || 0}</div>
            <div className="mini-lbl">Open Alerts</div>
          </div>
          <div className="mini-tile">
            <div className="mini-val mono">{summary?.unique_source_ips || 0}</div>
            <div className="mini-lbl">Unique IPs</div>
          </div>
        </div>

        {/* AI / Heuristic Summary Readout */}
        <div className="inspector-ai-box">
          <div className="inspector-ai-hdr">
            <span>Heuristic Analysis Feed</span>
            {focusedLeaf?.kind === "detection" && (
              <span className="mono">
                Score {Number(focusedLeaf.meta.confidence).toFixed(2)} (not prob.)
              </span>
            )}
          </div>
          <p className="inspector-ai-text">
            {focusedLeaf?.kind === "detection"
              ? focusedLeaf.meta.summary
              : focusedLeaf?.kind === "alert"
                ? focusedLeaf.meta.summary
                : detections && detections.length > 0
                  ? detections[0].summary
                  : "Send probes to 127.0.0.1 honeypots and click Run Analysis to populate live threat telemetry."}
          </p>
        </div>
      </aside>
    </section>
  );
}
