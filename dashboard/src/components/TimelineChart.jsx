import React from "react";

export function TimelineChart({ buckets }) {
  if (!buckets || buckets.length === 0) {
    return (
      <div className="state-box">
        No timeline buckets captured in the last 24 hours yet.
      </div>
    );
  }

  const width = 640;
  const height = 216;
  const padLeft = 36;
  const padRight = 18;
  const padTop = 20;
  const padBottom = 34;
  const plotW = width - padLeft - padRight;
  const plotH = height - padTop - padBottom;

  const maxVal = Math.max(
    1,
    ...buckets.map((b) => Math.max(b.events || 0, b.detections || 0))
  );
  const slotW = plotW / buckets.length;
  const barW = Math.max(5, Math.min(22, slotW * 0.34));

  return (
    <div>
      <svg
        className="timeline-svg"
        viewBox={`0 0 ${width} ${height}`}
        role="img"
        aria-label="Events and detections timeline chart"
      >
        <defs>
          <linearGradient id="tlEventsGrad" x1="0" y1="0" x2="0" y2="1">
            <stop offset="0%" stopColor="#2dd4bf" stopOpacity="0.98" />
            <stop offset="100%" stopColor="#0f766e" stopOpacity="0.35" />
          </linearGradient>
          <linearGradient id="tlDetsGrad" x1="0" y1="0" x2="0" y2="1">
            <stop offset="0%" stopColor="#fb923c" stopOpacity="0.98" />
            <stop offset="100%" stopColor="#b45309" stopOpacity="0.4" />
          </linearGradient>
        </defs>

        {[0, 0.25, 0.5, 0.75, 1].map((frac) => {
          const y = padTop + plotH * (1 - frac);
          const labelVal = Math.round(maxVal * frac);
          const showNum = frac === 0 || frac === 0.5 || frac === 1;
          return (
            <g key={frac}>
              <line
                x1={padLeft}
                y1={y}
                x2={width - padRight}
                y2={y}
                stroke={frac === 0 ? "rgba(45, 212, 191, 0.34)" : "rgba(78, 168, 178, 0.16)"}
                strokeDasharray={frac === 0 ? undefined : "3 4"}
              />
              {showNum && (
                <text
                  x={padLeft - 8}
                  y={y + 4}
                  textAnchor="end"
                  fill="#8fb3be"
                  fontSize="11"
                  fontFamily="ui-monospace, Consolas, monospace"
                >
                  {labelVal}
                </text>
              )}
            </g>
          );
        })}

        {buckets.map((bucket, idx) => {
          const cx = padLeft + idx * slotW + slotW / 2;
          const evH = ((bucket.events || 0) / maxVal) * plotH;
          const detH = ((bucket.detections || 0) / maxVal) * plotH;
          const timeLabel = String(bucket.bucket_start || "").slice(11, 16);
          const showLabel =
            buckets.length <= 8 ||
            idx === 0 ||
            idx === buckets.length - 1 ||
            idx % Math.ceil(buckets.length / 6) === 0;

          return (
            <g key={bucket.bucket_start || idx}>
              <rect
                x={cx - barW - 2}
                y={padTop + plotH - evH}
                width={barW}
                height={evH}
                rx="2"
                fill="url(#tlEventsGrad)"
              >
                <title>{`${timeLabel} UTC — Events: ${bucket.events}`}</title>
              </rect>
              {evH > 2 && (
                <rect
                  x={cx - barW - 2}
                  y={padTop + plotH - evH}
                  width={barW}
                  height="2"
                  fill="#99f6e4"
                />
              )}
              <rect
                x={cx + 2}
                y={padTop + plotH - detH}
                width={barW}
                height={detH}
                rx="2"
                fill="url(#tlDetsGrad)"
              >
                <title>{`${timeLabel} UTC — Detections: ${bucket.detections}`}</title>
              </rect>
              {detH > 2 && (
                <rect
                  x={cx + 2}
                  y={padTop + plotH - detH}
                  width={barW}
                  height="2"
                  fill="#fed7aa"
                />
              )}
              {showLabel && (
                <text
                  x={cx}
                  y={height - 10}
                  textAnchor="middle"
                  fill="#98bcc4"
                  fontSize="10.5"
                  fontFamily="ui-monospace, Consolas, monospace"
                >
                  {timeLabel}
                </text>
              )}
            </g>
          );
        })}
      </svg>
      <div className="tl-legend mono">
        <span className="tl-leg-item">
          <span className="tl-swatch tl-swatch-ev" />
          EVENTS
        </span>
        <span className="tl-leg-item tl-leg-det">
          <span className="tl-swatch tl-swatch-det" />
          DETECTIONS
        </span>
      </div>
    </div>
  );
}
