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
  const height = 210;
  const padLeft = 36;
  const padRight = 16;
  const padTop = 18;
  const padBottom = 32;
  const plotW = width - padLeft - padRight;
  const plotH = height - padTop - padBottom;

  const maxVal = Math.max(
    1,
    ...buckets.map((b) => Math.max(b.events || 0, b.detections || 0))
  );
  const slotW = plotW / buckets.length;
  const barW = Math.max(4, Math.min(20, slotW * 0.36));

  return (
    <div>
      <svg
        className="timeline-svg"
        viewBox={`0 0 ${width} ${height}`}
        role="img"
        aria-label="Events and detections timeline chart"
      >
        {[0, 0.5, 1].map((frac) => {
          const y = padTop + plotH * (1 - frac);
          const labelVal = Math.round(maxVal * frac);
          return (
            <g key={frac}>
              <line
                x1={padLeft}
                y1={y}
                x2={width - padRight}
                y2={y}
                stroke="#1d2d4e"
                strokeDasharray="3 3"
              />
              <text
                x={padLeft - 6}
                y={y + 4}
                textAnchor="end"
                fill="#7086a6"
                fontSize="11"
              >
                {labelVal}
              </text>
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
                x={cx - barW - 1}
                y={padTop + plotH - evH}
                width={barW}
                height={evH}
                rx="2"
                fill="#22d3ee"
                opacity="0.88"
              >
                <title>{`${timeLabel} UTC — Events: ${bucket.events}`}</title>
              </rect>
              <rect
                x={cx + 1}
                y={padTop + plotH - detH}
                width={barW}
                height={detH}
                rx="2"
                fill="#fb923c"
                opacity="0.95"
              >
                <title>{`${timeLabel} UTC — Detections: ${bucket.detections}`}</title>
              </rect>
              {showLabel && (
                <text
                  x={cx}
                  y={height - 10}
                  textAnchor="middle"
                  fill="#9fb2ce"
                  fontSize="10"
                >
                  {timeLabel}
                </text>
              )}
            </g>
          );
        })}
      </svg>
      <div className="row-wrap" style={{ fontSize: "0.82rem", color: "#9fb2ce" }}>
        <span>■ Cyan: Events</span>
        <span style={{ color: "#fb923c" }}>■ Amber: Detections</span>
      </div>
    </div>
  );
}
