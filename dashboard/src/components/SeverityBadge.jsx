import React from "react";

const LABELS = {
  critical: "CRITICAL",
  high: "HIGH",
  medium: "MEDIUM",
  low: "LOW",
};

export function SeverityBadge({ severity }) {
  const normalized = LABELS[severity] ? severity : "low";
  return (
    <span className={`sev-badge sev-${normalized}`}>
      {LABELS[normalized]}
    </span>
  );
}
