import React from "react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { act, cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import App from "./App";

const XSS_SCRIPT = "<script>alert(1)</script>";
const XSS_IMG = '<img src="x" onerror="alert(1)">';

function makeOkJsonResponse(payload) {
  return {
    ok: true,
    status: 200,
    headers: new Headers({ "content-type": "application/json" }),
    json: async () => payload,
  };
}

function buildHappyApiMock({
  detections = [],
  report = null,
  feedbackHistory = [],
  suppressions = [],
  alerts = [],
  rateLimitedAlerts = [],
  aiConfig = null,
  summarizeResponse = null,
} = {}) {
  const aiState = aiConfig || {
    enabled: false,
    byok_default_off: true,
    memory_only: true,
    provider: null,
    provider_label: null,
    kimi_tier: "global",
    model: "",
    endpoint_display: null,
    key_present: false,
    tested_ok: false,
    consented_providers: {},
  };

  return vi.fn(async (url, init = {}) => {
    const path = String(url);

    if (path.startsWith("/dashboard/summary")) {
      return makeOkJsonResponse({
        total_events: detections.length,
        total_detections: detections.length,
        unique_source_ips: detections.length > 0 ? 1 : 0,
        total_alerts: alerts.length,
        high_critical_alerts: alerts.length,
        active_suppressions: suppressions.filter((s) => s.active).length,
        severity_breakdown: {
          critical: 0,
          high: detections.length,
          medium: 0,
          low: 0,
        },
      });
    }
    if (path.startsWith("/dashboard/timeline")) {
      return makeOkJsonResponse({ buckets: [] });
    }
    if (path.startsWith("/dashboard/top-ips")) {
      return makeOkJsonResponse({
        total: detections.length > 0 ? 1 : 0,
        items:
          detections.length > 0
            ? [
                {
                  source_ip: detections[0].source_ip,
                  event_count: 3,
                  detection_count: detections.length,
                },
              ]
            : [],
      });
    }
    if (path.startsWith("/dashboard/services")) {
      return makeOkJsonResponse({ total: 1, items: [{ service: "http_login", event_count: 3, unique_ips: 1 }] });
    }
    if (path.startsWith("/dashboard/attack-types")) {
      return makeOkJsonResponse({ total: 0, items: [] });
    }
    if (path.startsWith("/detections/") && path.endsWith("/feedback")) {
      if ((init.method || "GET") === "POST") {
        const body = JSON.parse(init.body || "{}");
        const newRule = body.create_suppression
          ? {
              suppression_id: "sup-1",
              active: true,
              source_ip: detections[0]?.source_ip || "127.0.0.1",
              detection_type: detections[0]?.detection_type || "sql_injection",
              service: null,
              reason: body.note || "False positive",
              revoked_at: null,
            }
          : null;
        if (newRule) {
          suppressions.push(newRule);
        }
        return makeOkJsonResponse({
          feedback: {
            feedback_id: "fb-1",
            detection_id: detections[0]?.detection_id || "det-1",
            created_at: "2026-12-21T12:00:00Z",
            verdict: body.verdict,
            note: body.note,
          },
          suppression: newRule,
        });
      }
      return makeOkJsonResponse({
        detection: detections[0],
        feedback_history: feedbackHistory,
      });
    }
    if (path.startsWith("/detections/") && path.endsWith("/summarize")) {
      if (summarizeResponse) {
        return makeOkJsonResponse(summarizeResponse);
      }
      const updated = {
        ...detections[0],
        summary: "BYOK guarded summary of SQL injection probe.",
        summary_source: "byok_anthropic",
        summary_brief: {
          what_happened: "BYOK guarded summary of SQL injection probe.",
          why_triggered: "Matched boolean SQL syntax on the users endpoint (T1190).",
          root_cause_and_risk: "Concatenating user text into SQL allows attackers to dump data.",
          how_to_prevent: [
            "Use parameterized queries only.",
            "Validate query parameters strictly.",
          ],
          learning_takeaway: "Keep user data strictly separate from SQL commands.",
        },
      };
      detections[0] = updated;
      return makeOkJsonResponse({
        detection: updated,
        fallback_used: false,
        summary_source: "byok_anthropic",
        message: "Summary generated cleanly using Anthropic (claude-sonnet-4-test).",
      });
    }
    if (path.startsWith("/detections/")) {
      return makeOkJsonResponse(detections[0]);
    }
    if (path.startsWith("/detections")) {
      return makeOkJsonResponse({
        total: detections.length,
        limit: 10,
        offset: 0,
        detections,
      });
    }
    if (path.startsWith("/reports/")) {
      return makeOkJsonResponse(
        report || {
          report_id: "rep-1",
          detection_id: "det-1",
          what_was_tried: [],
          recommended_next_steps: ["Review source IP."],
        }
      );
    }
    if (path.startsWith("/alerts")) {
      return makeOkJsonResponse({
        total: alerts.length,
        alerts,
        rate_limited_total: rateLimitedAlerts.length,
        rate_limited_detections: rateLimitedAlerts,
      });
    }
    if (path.startsWith("/suppressions/") && path.endsWith("/revoke")) {
      if (suppressions[0]) {
        suppressions[0].active = false;
        suppressions[0].revoked_at = "2026-12-21T12:05:00Z";
      }
      return makeOkJsonResponse({ suppression: suppressions[0] || { active: false } });
    }
    if (path.startsWith("/ai/detect-provider")) {
      const body = JSON.parse(init.body || "{}");
      const key = String(body.api_key || "");
      if (key.startsWith("sk-ant-")) {
        return makeOkJsonResponse({
          status: "detected",
          detected_provider: "anthropic",
          candidates: ["anthropic"],
          recommended_kimi_tier: null,
          message: "Detected Anthropic from prefix sk-ant-.",
        });
      }
      if (key.startsWith("sk-")) {
        return makeOkJsonResponse({
          status: "ambiguous",
          detected_provider: null,
          candidates: ["openai", "deepseek", "kimi"],
          recommended_kimi_tier: "global",
          message: "Ambiguous sk- prefix: please choose OpenAI, DeepSeek, or KIMI.",
        });
      }
      return makeOkJsonResponse({
        status: "unknown",
        detected_provider: null,
        candidates: ["anthropic", "openai", "deepseek", "nvidia", "kimi", "gemini"],
        recommended_kimi_tier: null,
        message: "Unknown key prefix.",
      });
    }
    if (path.startsWith("/ai/models")) {
      const body = JSON.parse(init.body || "{}");
      return makeOkJsonResponse({
        provider: body.provider,
        provider_label: body.provider === "anthropic" ? "Anthropic" : "OpenAI",
        endpoint_used: "https://api.anthropic.com/v1/models",
        models: ["claude-sonnet-4-test"],
      });
    }
    if (path.startsWith("/ai/test")) {
      const body = JSON.parse(init.body || "{}");
      return makeOkJsonResponse({
        ok: true,
        provider: body.provider,
        provider_label: "Anthropic",
        model: body.model,
        message: "Connection succeeded (no incident data was sent).",
      });
    }
    if (path.startsWith("/ai/config/key") || path.startsWith("/ai/config/remove-key")) {
      aiState.enabled = false;
      aiState.key_present = false;
      aiState.model = "";
      aiState.tested_ok = false;
      return makeOkJsonResponse({ ...aiState });
    }
    if (path.startsWith("/ai/config")) {
      if ((init.method || "GET") === "POST") {
        const body = JSON.parse(init.body || "{}");
        aiState.enabled = true;
        aiState.provider = body.provider;
        aiState.provider_label = body.provider === "anthropic" ? "Anthropic" : "OpenAI";
        aiState.model = body.model;
        aiState.key_present = true;
        aiState.tested_ok = Boolean(body.tested_ok);
        aiState.consented_providers = {
          ...aiState.consented_providers,
          [body.provider]: Boolean(body.consent_granted),
        };
      }
      return makeOkJsonResponse({ ...aiState });
    }
    if (path.startsWith("/analyze")) {
      return makeOkJsonResponse({
        events_analyzed: 5,
        detections_inserted: 0,
        detections_updated: 0,
        alerts_created: 0,
        alerts_rate_limited: 0,
      });
    }
    if (path.startsWith("/suppressions")) {
      return makeOkJsonResponse({ total: suppressions.length, suppressions });
    }
    throw new Error(`Unexpected URL in test mock: ${path}`);
  });
}

afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
});

describe("BaitScribe SOC Dashboard", () => {
  it("shows loading state while initial telemetry is pending", () => {
    vi.stubGlobal(
      "fetch",
      vi.fn(() => new Promise(() => {}))
    );
    render(<App />);
    expect(screen.getByText(/Loading BaitScribe SOC telemetry/i)).toBeInTheDocument();
  });

  it("renders empty detections state cleanly when zero detections exist", async () => {
    vi.stubGlobal("fetch", buildHappyApiMock({ detections: [] }));
    render(<App />);

    await waitFor(() => {
      expect(screen.getByText("Total Events")).toBeInTheDocument();
    });

    fireEvent.click(screen.getByRole("tab", { name: /Detections \(0\)/i }));
    expect(screen.getByText(/No detections match the current filters/i)).toBeInTheDocument();
  });

  it("renders <script> username and <img> onerror payload strictly as inert text", async () => {
    const xssDetection = {
      detection_id: "det-xss-test",
      dedupe_key: "xss|1",
      created_at: "2026-12-21T12:00:00Z",
      source_ip: `127.0.0.1 (${XSS_SCRIPT})`,
      detection_type: "prompt_injection",
      severity: "high",
      confidence: 0.85,
      confidence_type: "heuristic_score",
      event_count: 2,
      evidence_event_ids: ["ev-xss-1"],
      reason: `Suspicious username ${XSS_SCRIPT}`,
      mitre_id: "T1190",
      mitre_name: "Exploit Public-Facing Application",
      mitre_tactic: "Initial Access",
      mitre_framework: "MITRE ATT&CK",
      summary: `Payload contained ${XSS_IMG}`,
      summary_source: "deterministic_template",
      suppressed: false,
    };

    const report = {
      report_id: "rep-xss-1",
      detection_id: "det-xss-test",
      what_was_tried: [
        {
          event_id: "ev-xss-1",
          timestamp: "2026-12-21T12:00:00Z",
          service: "http_login",
          event_type: "http_login_attempt",
          raw_input_redacted: `POST /login username=${XSS_SCRIPT} img=${XSS_IMG}`,
        },
      ],
      recommended_next_steps: ["Confirm payload was not executed."],
    };

    vi.stubGlobal(
      "fetch",
      buildHappyApiMock({ detections: [xssDetection], report })
    );

    const { container } = render(<App />);

    await waitFor(() => {
      expect(screen.getByText("Total Detections")).toBeInTheDocument();
    });

    fireEvent.click(screen.getByRole("tab", { name: /Detections \(1\)/i }));
    fireEvent.click(screen.getByRole("button", { name: "Inspect" }));

    await waitFor(() => {
      expect(
        screen.getByText(/Heuristic score \(not a probability\)/i)
      ).toBeInTheDocument();
    });

    // Visible inert text exists in DOM
    expect(container.textContent).toContain(XSS_SCRIPT);
    expect(container.textContent).toContain(XSS_IMG);

    // Crucial security assertion: ZERO <script> or attacker-injected <img> elements created
    expect(container.querySelectorAll("script").length).toBe(0);
    expect(container.querySelectorAll("img:not(.brand-logo-img)").length).toBe(0);
    expect(container.querySelector("img[onerror]")).toBeNull();
  });

  it("handles API offline error and preserves last known data marked as STALE on refresh failure", async () => {
    const det = {
      detection_id: "det-stale-1",
      created_at: "2026-12-21T12:00:00Z",
      source_ip: "127.0.0.1",
      detection_type: "brute_force",
      severity: "high",
      confidence: 0.8,
      event_count: 5,
      evidence_event_ids: ["ev-1"],
      reason: "5 failed logins",
      mitre_id: "T1110",
      mitre_name: "Brute Force",
      mitre_tactic: "Credential Access",
      mitre_framework: "MITRE ATT&CK",
      summary: "Brute force event.",
      summary_source: "deterministic_template",
      suppressed: false,
    };

    const baseMock = buildHappyApiMock({ detections: [det] });
    let shouldFail = false;
    const mockFetch = vi.fn(async (url, init) => {
      if (shouldFail) {
        throw new TypeError("Failed to fetch");
      }
      return baseMock(url, init);
    });
    vi.stubGlobal("fetch", mockFetch);

    render(<App />);
    await waitFor(() => {
      expect(screen.getByText("Total Detections")).toBeInTheDocument();
    });

    // Now simulate API going offline while user clicks Refresh
    shouldFail = true;
    fireEvent.click(screen.getByRole("button", { name: "Refresh" }));

    await waitFor(() => {
      expect(screen.getByText(/API Offline:/i)).toBeInTheDocument();
      expect(screen.getByText(/marked as STALE/i)).toBeInTheDocument();
    });
    // Last known KPI data remains visible instead of wiping the screen
    expect(screen.getByText("Total Detections")).toBeInTheDocument();
  });

  it("submits feedback with warning before suppression, custom CSRF header, and revokes", async () => {
    const det = {
      detection_id: "det-fb-1",
      created_at: "2026-12-21T12:00:00Z",
      source_ip: "127.0.0.1",
      detection_type: "sql_injection",
      severity: "high",
      confidence: 0.85,
      event_count: 1,
      evidence_event_ids: ["ev-sql-1"],
      reason: "SQL injection keyword detected",
      mitre_id: "T1190",
      mitre_name: "Exploit Public-Facing Application",
      mitre_tactic: "Initial Access",
      mitre_framework: "MITRE ATT&CK",
      summary: "SQLi signature matched.",
      summary_source: "deterministic_template",
      suppressed: false,
    };

    const fetchSpy = buildHappyApiMock({ detections: [det], suppressions: [] });
    vi.stubGlobal("fetch", fetchSpy);

    render(<App />);
    await waitFor(() => {
      expect(screen.getByText("Total Detections")).toBeInTheDocument();
    });

    fireEvent.click(screen.getByRole("tab", { name: /Feedback & Suppressions/i }));

    fireEvent.change(screen.getByLabelText("Verdict"), {
      target: { value: "false_positive" },
    });
    fireEvent.change(screen.getByLabelText("Analyst Note"), {
      target: { value: "Authorized test probe" },
    });
    fireEvent.click(
      screen.getByLabelText(/Create narrow suppression for/i)
    );

    // Warning must be shown before submitting suppression
    expect(
      screen.getByText(/Warning: Creating a narrow suppression hides future high-severity alerts/i)
    ).toBeInTheDocument();

    fireEvent.click(screen.getByRole("button", { name: "Save Feedback" }));

    await waitFor(() => {
      expect(
        screen.getByText(/Feedback saved without modifying original detection/i)
      ).toBeInTheDocument();
      expect(screen.getByRole("button", { name: "Revoke" })).toBeInTheDocument();
    });

    // Verify custom X-Sentinel-Request header was sent on POST
    const feedbackPost = fetchSpy.mock.calls.find(
      ([u, opts]) =>
        String(u).includes("/feedback") && (opts?.method || "GET") === "POST"
    );
    expect(feedbackPost).toBeTruthy();
    expect(feedbackPost[1].headers["X-Sentinel-Request"]).toBe("1");

    // Revoke suppression
    fireEvent.click(screen.getByRole("button", { name: "Revoke" }));
    await waitFor(() => {
      expect(screen.getByText("REVOKED")).toBeInTheDocument();
    });
  });

  it("highlights standout prompt_injection alerts and shows rate-limited detections", async () => {
    const piAlert = {
      alert_id: "alt-pi-1",
      detection_id: "det-pi-1",
      created_at: "2026-12-21T12:00:00Z",
      source_ip: "127.0.0.1",
      detection_type: "prompt_injection",
      severity: "high",
      mitre_id: "AML.T0051.001",
      event_count: 1,
      alert_reason: "new_high_severity_detection",
      summary: "Prompt injection flagged cleanly.",
      status: "open",
      webhook_status: "disabled",
    };
    const rateLimitedDet = {
      detection_id: "det-rl-up-1",
      recorded_at: "2026-12-21T12:00:01Z",
      source_ip: "127.0.0.1",
      detection_type: "suspicious_upload",
      severity: "high",
      mitre_id: "T1105",
      event_count: 1,
      rate_limit_reason: "per_ip_limit_5_in_15m",
    };

    vi.stubGlobal(
      "fetch",
      buildHappyApiMock({ alerts: [piAlert], rateLimitedAlerts: [rateLimitedDet] })
    );
    render(<App />);

    await waitFor(() => {
      expect(screen.getByRole("tab", { name: /Alerts \(1\)/i })).toBeInTheDocument();
    });
    fireEvent.click(screen.getByRole("tab", { name: /Alerts \(1\)/i }));

    expect(screen.getByText("AI GUARDRAIL")).toBeInTheDocument();
    expect(screen.getByText("AML.T0051.001")).toBeInTheDocument();
    expect(screen.getByText(/Rate-Limited High\/Critical Detections \(1\)/i)).toBeInTheDocument();
    expect(screen.getByText(/SHOWN \(NOT DROPPED SILENTLY\)/i)).toBeInTheDocument();
    expect(screen.getByText("per_ip_limit_5_in_15m")).toBeInTheDocument();
  });

  it("renders organized Bezier connectors anchored strictly to outer node boundaries", async () => {
    const det = {
      detection_id: "det-topo-1",
      created_at: "2026-12-21T12:00:00Z",
      source_ip: "127.0.0.1",
      detection_type: "sql_injection",
      severity: "high",
      confidence: 0.85,
      event_count: 2,
      evidence_event_ids: ["ev-1"],
      reason: "SQLi",
      mitre_id: "T1190",
      mitre_name: "Exploit Public-Facing Application",
      mitre_tactic: "Initial Access",
      mitre_framework: "MITRE ATT&CK",
      summary: "SQLi detected.",
      summary_source: "deterministic_template",
      suppressed: false,
    };

    const rectSpy = vi
      .spyOn(HTMLElement.prototype, "getBoundingClientRect")
      .mockImplementation(function mockRect() {
        const cls = this.className || "";
        if (cls.includes("graph-stage")) {
          return { left: 100, top: 200, right: 900, bottom: 548, width: 800, height: 348 };
        }
        if (cls.includes("core-orb-ring")) {
          return { left: 114, top: 315, right: 232, bottom: 433, width: 118, height: 118 };
        }
        if (cls.includes("pillar-node")) {
          const idx = Array.from(this.parentElement?.children || []).indexOf(this);
          const top = 220 + Math.max(0, idx) * 76;
          return { left: 296, top, right: 514, bottom: top + 64, width: 218, height: 64 };
        }
        if (cls.includes("leaf-node") || cls.includes("leaf-empty")) {
          const idx = Array.from(this.parentElement?.children || []).indexOf(this);
          const top = 340 + Math.max(0, idx) * 44;
          return { left: 564, top, right: 860, bottom: top + 38, width: 296, height: 38 };
        }
        return { left: 0, top: 0, right: 0, bottom: 0, width: 0, height: 0 };
      });

    vi.stubGlobal("fetch", buildHappyApiMock({ detections: [det] }));
    const { container } = render(<App />);

    await waitFor(() => {
      expect(screen.getByText("Total Detections")).toBeInTheDocument();
    });

    await waitFor(() => {
      const svg = container.querySelector("svg.constellation-svg");
      expect(svg).toBeTruthy();
      expect(svg.getAttribute("viewBox")).toBe("0 0 800 348");
      const basePaths = Array.from(svg.querySelectorAll("path.filament-base"));
      // 4 core->pillar base paths + 1 active-pillar->leaf base path
      expect(basePaths.length).toBe(5);
      // Verify active pillar->leaf filament terminates cleanly at x=464 (564 - 100), not inside card
      const leafPath = basePaths[4].getAttribute("d");
      expect(leafPath).toContain("M 414.0 ");
      expect(leafPath).toMatch(/464\.0\s+159\.0$/);
      // Verify animated optical-pulse overlays exist
      expect(svg.querySelectorAll("path.filament-flow-gold").length).toBe(2);
      expect(container.querySelector(".core-orbit-cw")).toBeTruthy();
    });

    rectSpy.mockRestore();
  });

  it("supports BYOK AI Settings flow (masked paste, per-provider consent, models, Test, Save, Summarize, Remove) with zero browser storage", async () => {
    const det = {
      detection_id: "det-byok-1",
      created_at: "2026-12-21T16:00:00Z",
      source_ip: "127.0.0.1",
      detection_type: "sql_injection",
      severity: "high",
      confidence: 0.85,
      event_count: 1,
      evidence_event_ids: ["ev-byok-1"],
      reason: "SQL injection detected",
      mitre_id: "T1190",
      mitre_name: "Exploit Public-Facing Application",
      mitre_tactic: "Initial Access",
      mitre_framework: "MITRE ATT&CK",
      summary: "Heuristic detection template.",
      summary_source: "deterministic_template",
      suppressed: false,
    };

    const setItemSpy = vi.spyOn(Storage.prototype, "setItem");
    const fetchSpy = buildHappyApiMock({ detections: [det] });
    vi.stubGlobal("fetch", fetchSpy);

    render(<App />);
    await waitFor(() => {
      expect(screen.getByRole("tab", { name: "AI Settings" })).toBeInTheDocument();
    });

    // Open AI Settings tab (off by default)
    fireEvent.click(screen.getByRole("tab", { name: "AI Settings" }));
    expect(screen.getByText(/OFF \(TEMPLATE MODE ONLY\)/i)).toBeInTheDocument();
    expect(screen.getByText(/paste your key again after restarting BaitScribe/i)).toBeInTheDocument();

    // Masked key input -> paste Anthropic key -> auto-detects locally
    const keyInput = screen.getByLabelText(/1\. Paste API Key/i);
    expect(keyInput).toHaveAttribute("type", "password");
    fireEvent.change(keyInput, { target: { value: ["sk", "-", "ant", "-", "api03-TESTKEY00001"].join("") } });

    await waitFor(() => {
      expect(screen.getByText(/Detected Anthropic from prefix sk-ant-/i)).toBeInTheDocument();
    });
    expect(screen.getByLabelText(/2\. Confirm or Correct Provider/i).value).toBe("anthropic");

    // Fetch Models and Test remain disabled until per-provider consent is granted
    expect(screen.getByRole("button", { name: "Fetch Models" })).toBeDisabled();
    expect(screen.getByRole("button", { name: /Test Connection/i })).toBeDisabled();

    // Check consent for Anthropic
    fireEvent.click(screen.getByLabelText(/I understand the cost and privacy terms/i));
    expect(screen.getByRole("button", { name: "Fetch Models" })).not.toBeDisabled();

    // Switching provider requires consent separately for OpenAI, then switch back
    fireEvent.change(screen.getByLabelText(/2\. Confirm or Correct Provider/i), {
      target: { value: "openai" },
    });
    expect(screen.getByRole("button", { name: "Fetch Models" })).toBeDisabled();
    fireEvent.change(screen.getByLabelText(/2\. Confirm or Correct Provider/i), {
      target: { value: "anthropic" },
    });
    expect(screen.getByRole("button", { name: "Fetch Models" })).not.toBeDisabled();

    // Fetch models -> populates dropdown -> Test -> Save
    fireEvent.click(screen.getByRole("button", { name: "Fetch Models" }));
    await waitFor(() => {
      expect(screen.getByText(/Loaded 1 model\(s\) from Anthropic/i)).toBeInTheDocument();
    });

    fireEvent.click(screen.getByRole("button", { name: /Test Connection/i }));
    await waitFor(() => {
      expect(screen.getByText(/Connection succeeded \(no incident data was sent\)/i)).toBeInTheDocument();
    });

    fireEvent.click(screen.getByRole("button", { name: "Save AI Settings" }));
    await waitFor(() => {
      expect(screen.getByText(/ACTIVE: Anthropic \(claude-sonnet-4-test\)/i)).toBeInTheDocument();
    });
    // Local key input cleared & zero browser storage writes
    expect(screen.getByLabelText(/1\. Paste API Key/i).value).toBe("");
    expect(setItemSpy).not.toHaveBeenCalled();

    // Inspect detection -> explicitly click Generate AI Summary
    fireEvent.click(screen.getByRole("tab", { name: /Detections \(1\)/i }));
    fireEvent.click(screen.getByRole("button", { name: "Inspect" }));
    await waitFor(() => {
      expect(screen.getByRole("button", { name: "Generate AI Summary" })).toBeInTheDocument();
    });
    fireEvent.click(screen.getByRole("button", { name: "Generate AI Summary" }));

    await waitFor(() => {
      expect(screen.getAllByText("byok_anthropic").length).toBeGreaterThanOrEqual(1);
      expect(screen.getAllByText(/BYOK guarded summary of SQL injection probe/i).length).toBeGreaterThanOrEqual(1);
      expect(screen.getByText(/AI Security Brief & Learning Breakdown/i)).toBeInTheDocument();
      expect(screen.getByText(/Use parameterized queries only\./i)).toBeInTheDocument();
      expect(screen.getByText(/Keep user data strictly separate from SQL commands\./i)).toBeInTheDocument();
    });

    // Return to AI Settings and click Remove Key
    fireEvent.click(screen.getByRole("tab", { name: /AI Settings/i }));
    fireEvent.click(screen.getByRole("button", { name: "Remove Key" }));
    await waitFor(() => {
      expect(screen.getByText(/OFF \(TEMPLATE MODE ONLY\)/i)).toBeInTheDocument();
    });

    // Ambiguous bare sk- prefix prompts user to choose provider manually without auto-guessing
    fireEvent.change(screen.getByLabelText(/1\. Paste API Key/i), {
      target: { value: "sk-shared-deepseek-or-kimi-123" },
    });
    await waitFor(() => {
      expect(screen.getByText(/Ambiguous sk- prefix/i)).toBeInTheDocument();
    });
    expect(screen.getByLabelText(/2\. Confirm or Correct Provider/i).value).toBe("");
  });

  it("shows clear restart guidance on HTTP 404 Not Found and disables autofill on BYOK inputs", async () => {
    const baseFetch = buildHappyApiMock();
    vi.stubGlobal(
      "fetch",
      vi.fn(async (url, init = {}) => {
        const path = String(url);
        if (path.startsWith("/ai/detect-provider")) {
          return {
            ok: false,
            status: 404,
            headers: new Headers({ "content-type": "application/json" }),
            json: async () => ({ detail: "Not Found" }),
            text: async () => '{"detail":"Not Found"}',
          };
        }
        return baseFetch(url, init);
      })
    );

    render(<App />);
    await waitFor(() => {
      expect(screen.getByRole("tab", { name: "AI Settings" })).toBeInTheDocument();
    });
    fireEvent.click(screen.getByRole("tab", { name: "AI Settings" }));

    const keyInput = screen.getByLabelText(/1\. Paste API Key/i);
    const manualModelInput = screen.getByLabelText(/Manual Model ID Entry/i);
    expect(keyInput).toHaveAttribute("autocomplete", "new-password");
    expect(manualModelInput).toHaveAttribute("autocomplete", "off");

    fireEvent.change(keyInput, { target: { value: ["AQ", ".", "Ab8RN0000000000"].join("") } });
    await waitFor(() => {
      expect(
        screen.getByText(/AI endpoints are not loaded on the running backend \(HTTP 404\)/i)
      ).toBeInTheDocument();
    });
  });

  it("cycles Black -> White -> Cyber Grid theme without localStorage and places topology at top above incident dossiers", async () => {
    const det = {
      detection_id: "det-theme-1",
      created_at_utc: "2026-12-21T16:10:00Z",
      last_seen_utc: "2026-12-21T16:12:00Z",
      source_ip: "127.0.0.1",
      detection_type: "brute_force",
      severity: "medium",
      confidence: 0.75,
      event_count: 3,
      evidence_event_ids: ["ev-t1"],
      reason: "3 failed logins in 15m window.",
      mitre_id: "T1110",
      mitre_name: "Brute Force",
      mitre_tactic: "Credential Access",
      mitre_framework: "MITRE ATT&CK",
      summary: "Heuristic template summary.",
      summary_source: "deterministic_template",
      suppressed: false,
    };

    const setItemSpy = vi.spyOn(Storage.prototype, "setItem");
    vi.stubGlobal("fetch", buildHappyApiMock({ detections: [det] }));
    const { container } = render(<App />);

    await waitFor(() => {
      expect(screen.getByText("The incident")).toBeInTheDocument();
    });

    // Topology is rendered before the KPI band and incident collection inside .editorial-overview
    const overview = container.querySelector(".editorial-overview");
    expect(overview.firstElementChild).toHaveClass("constellation-shell");
    expect(container.querySelector(".incidents-grid-single")).toBeTruthy();
    expect(screen.getByRole("heading", { name: "Brute Force" })).toBeInTheDocument();

    // 1st: Black (dark, default) -> 2nd: White (light) -> 3rd: Cyber Grid (cyber) -> back to Black
    const appShell = container.querySelector(".app-shell");
    expect(appShell).toHaveAttribute("data-theme", "dark");
    expect(document.documentElement.getAttribute("data-theme")).toBe("dark");
    expect(screen.getByText("Theme: Black")).toBeInTheDocument();

    fireEvent.click(screen.getByRole("button", { name: /Black theme active/i }));
    expect(appShell).toHaveAttribute("data-theme", "light");
    expect(document.documentElement.getAttribute("data-theme")).toBe("light");
    expect(screen.getByText("Theme: White")).toBeInTheDocument();

    fireEvent.click(screen.getByRole("button", { name: /White theme active/i }));
    expect(appShell).toHaveAttribute("data-theme", "cyber");
    expect(document.documentElement.getAttribute("data-theme")).toBe("cyber");
    expect(screen.getByText("Theme: Cyber")).toBeInTheDocument();

    fireEvent.click(screen.getByRole("button", { name: /Cyber Grid theme active/i }));
    expect(appShell).toHaveAttribute("data-theme", "dark");
    expect(screen.getByText("Theme: Black")).toBeInTheDocument();
    expect(setItemSpy).not.toHaveBeenCalled();

    // Full-page fullscreen button calls documentElement.requestFullscreen()
    const reqFs = vi.fn().mockResolvedValue(undefined);
    Object.defineProperty(document.documentElement, "requestFullscreen", {
      configurable: true,
      value: reqFs,
    });
    fireEvent.click(screen.getByRole("button", { name: /Enter fullscreen/i }));
    expect(reqFs).toHaveBeenCalledTimes(1);

    // Switching to White persists across a fresh remount (simulated refresh) without localStorage
    fireEvent.click(screen.getByRole("button", { name: /Black theme active/i }));
    expect(document.cookie).toContain("baitscribe_theme=light");
    cleanup();
    const { container: reloadedContainer } = render(<App />);
    await waitFor(() => {
      expect(reloadedContainer.querySelector(".app-shell")).toHaveAttribute("data-theme", "light");
    });
    expect(setItemSpy).not.toHaveBeenCalled();
    document.cookie = "baitscribe_theme=dark; Path=/; Max-Age=0; SameSite=Strict";
  });

  it("closes status notice on '×' click and auto-vanishes after 10 seconds", async () => {
    vi.stubGlobal("fetch", buildHappyApiMock({ detections: [] }));
    render(<App />);
    await waitFor(() => {
      expect(screen.getByText("Total Events")).toBeInTheDocument();
    });

    // Pause background polling so timer advance checks the 10s notice timeout cleanly
    fireEvent.click(screen.getByRole("button", { name: /Auto-Poll: 5s/i }));

    // 1. Manual dismiss with '×' button
    fireEvent.click(screen.getByRole("button", { name: /Run Analysis/i }));
    await waitFor(() => {
      expect(screen.getByText(/Analyzed 5 event\(s\)/i)).toBeInTheDocument();
    });
    fireEvent.click(screen.getByRole("button", { name: /Close status notice/i }));
    expect(screen.queryByText(/Analyzed 5 event\(s\)/i)).not.toBeInTheDocument();

    // 2. Auto-vanishes after 10 seconds
    vi.useFakeTimers();
    try {
      await act(async () => {
        fireEvent.click(screen.getByRole("button", { name: /Run Analysis/i }));
        await Promise.resolve();
        await Promise.resolve();
        await Promise.resolve();
      });
      expect(screen.getByText(/Analyzed 5 event\(s\)/i)).toBeInTheDocument();
      await act(async () => {
        await vi.advanceTimersByTimeAsync(9900);
      });
      expect(screen.getByText(/Analyzed 5 event\(s\)/i)).toBeInTheDocument();
      await act(async () => {
        await vi.advanceTimersByTimeAsync(200);
      });
      expect(screen.queryByText(/Analyzed 5 event\(s\)/i)).not.toBeInTheDocument();
    } finally {
      vi.useRealTimers();
    }
  });
});
