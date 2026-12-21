import React, { useEffect, useRef, useState } from "react";
import { deleteJson, postJson } from "../api";

function formatAiRequestError(err, fallback) {
  const detailText = String(err?.detail || err?.message || "").trim().toLowerCase();
  if (err?.status === 404 && detailText === "not found") {
    return "AI endpoints are not loaded on the running backend (HTTP 404). Press Ctrl+C in your BaitScribe terminal and restart start_sentinelcloud.py.";
  }
  return err?.message || fallback;
}

const FALLBACK_PROVIDER_META = [
  {
    provider_id: "anthropic",
    display_name: "Anthropic",
    models_url: "https://api.anthropic.com/v1/models",
    chat_url: "https://api.anthropic.com/v1/messages",
    prefix_notes: "Keys start with sk-ant-.",
  },
  {
    provider_id: "openai",
    display_name: "OpenAI",
    models_url: "https://api.openai.com/v1/models",
    chat_url: "https://api.openai.com/v1/chat/completions",
    prefix_notes: "Project keys start with sk-proj- (legacy sk- is ambiguous).",
  },
  {
    provider_id: "deepseek",
    display_name: "DeepSeek",
    models_url: "https://api.deepseek.com/models",
    chat_url: "https://api.deepseek.com/chat/completions",
    prefix_notes: "Keys start with sk- (select DeepSeek manually).",
  },
  {
    provider_id: "nvidia",
    display_name: "NVIDIA (NIM)",
    models_url: "https://integrate.api.nvidia.com/v1/models",
    chat_url: "https://integrate.api.nvidia.com/v1/chat/completions",
    prefix_notes: "Free & developer keys from build.nvidia.com start with nvapi-.",
  },
  {
    provider_id: "kimi",
    display_name: "KIMI (Moonshot AI)",
    models_url: "https://api.moonshot.ai/v1/models",
    chat_url: "https://api.moonshot.ai/v1/chat/completions",
    prefix_notes: "Platform keys start with sk-; Kimi Code keys start with sk-kimi-.",
  },
  {
    provider_id: "gemini",
    display_name: "Google Gemini",
    models_url: "https://generativelanguage.googleapis.com/v1beta/models",
    chat_url: "https://generativelanguage.googleapis.com/v1beta/models/{model}:generateContent",
    prefix_notes: "Free & paid Google AI Studio keys start with AIza or AQ..",
  },
];

const FALLBACK_KIMI_TIERS = [
  {
    tier_id: "global",
    label: "Global Open Platform (platform.moonshot.ai)",
    chat_url: "https://api.moonshot.ai/v1/chat/completions",
  },
  {
    tier_id: "china",
    label: "China Console (platform.moonshot.cn)",
    chat_url: "https://api.moonshot.cn/v1/chat/completions",
  },
  {
    tier_id: "coding",
    label: "Kimi Code (kimi.com/code — sk-kimi- keys)",
    chat_url: "https://api.kimi.com/coding/v1/chat/completions",
  },
];

export function AiSettingsPanel({ aiConfig, onConfigChanged }) {
  const providers = aiConfig?.providers || FALLBACK_PROVIDER_META;
  const kimiTiers = aiConfig?.kimi_tiers || FALLBACK_KIMI_TIERS;

  const [apiKey, setApiKey] = useState("");
  const [provider, setProvider] = useState(aiConfig?.provider || "");
  const [providerOverridden, setProviderOverridden] = useState(false);
  const [kimiTier, setKimiTier] = useState(aiConfig?.kimi_tier || "global");
  const [detectionInfo, setDetectionInfo] = useState(null);

  const [consents, setConsents] = useState(aiConfig?.consented_providers || {});
  const [models, setModels] = useState([]);
  const [modelId, setModelId] = useState(aiConfig?.model || "");

  const [busyAction, setBusyAction] = useState("");
  const [testedOk, setTestedOk] = useState(Boolean(aiConfig?.tested_ok));
  const [statusMessage, setStatusMessage] = useState("");
  const [errorMessage, setErrorMessage] = useState("");

  const detectSeqRef = useRef(0);

  useEffect(() => {
    if (!aiConfig) {
      return;
    }
    if (aiConfig.consented_providers) {
      setConsents((prev) => ({ ...prev, ...aiConfig.consented_providers }));
    }
    if (aiConfig.key_present && aiConfig.provider && !providerOverridden) {
      setProvider((curr) => curr || aiConfig.provider);
    }
    if (aiConfig.key_present && aiConfig.model) {
      setModelId((curr) => curr || aiConfig.model);
    }
  }, [aiConfig, providerOverridden]);

  const activeProviderMeta = providers.find((p) => p.provider_id === provider) || null;
  const activeKimiMeta = kimiTiers.find((t) => t.tier_id === kimiTier) || kimiTiers[0];
  const fixedEndpointDisplay =
    provider === "kimi"
      ? activeKimiMeta?.chat_url
      : activeProviderMeta?.chat_url || "";

  const consentGranted = Boolean(provider && consents[provider]);
  const hasUsableKey = Boolean(
    apiKey.trim() || (aiConfig?.key_present && aiConfig?.provider === provider)
  );

  async function runLocalPrefixDetect(rawValue, forceApply = false) {
    const trimmed = rawValue.trim();
    if (trimmed.length < 4) {
      setDetectionInfo(null);
      return;
    }
    const seq = ++detectSeqRef.current;
    try {
      const info = await postJson("/ai/detect-provider", { api_key: trimmed });
      if (seq !== detectSeqRef.current) {
        return;
      }
      setDetectionInfo(info);
      setErrorMessage("");
      if (!providerOverridden || forceApply) {
        if (info.detected_provider) {
          setProvider(info.detected_provider);
        } else if (info.status === "ambiguous" || info.status === "unknown") {
          setProvider("");
        }
        if (info.recommended_kimi_tier) {
          setKimiTier(info.recommended_kimi_tier);
        }
      }
    } catch (err) {
      if (seq === detectSeqRef.current) {
        setDetectionInfo(null);
        setErrorMessage(formatAiRequestError(err, "Key format check failed."));
      }
    }
  }

  function handleKeyChange(val) {
    if (!apiKey && val.trim()) {
      setProviderOverridden(false);
    }
    setApiKey(val);
    setTestedOk(false);
    setStatusMessage("");
    setErrorMessage("");
    if (val.trim().length >= 10) {
      runLocalPrefixDetect(val, false);
    } else {
      setDetectionInfo(null);
    }
  }

  function handleProviderChange(nextProvider) {
    setProvider(nextProvider);
    setProviderOverridden(true);
    setModels([]);
    setTestedOk(false);
    setStatusMessage("");
    setErrorMessage("");
  }

  function handleConsentToggle(checked) {
    if (!provider) {
      return;
    }
    setConsents((prev) => ({ ...prev, [provider]: checked }));
    setErrorMessage("");
  }

  async function handleFetchModels() {
    if (!provider || !consentGranted || !hasUsableKey) {
      return;
    }
    setBusyAction("models");
    setErrorMessage("");
    setStatusMessage("");
    try {
      const payload = {
        provider,
        api_key: apiKey.trim() || null,
        consent_granted: true,
        kimi_tier: provider === "kimi" ? kimiTier : "global",
      };
      const res = await postJson("/ai/models", payload);
      const list = Array.isArray(res.models) ? res.models : [];
      setModels(list);
      if (list.length > 0 && (!modelId.trim() || !list.includes(modelId.trim()))) {
        setModelId(list[0]);
      }
      setStatusMessage(
        list.length > 0
          ? `Loaded ${list.length} model(s) from ${res.provider_label}. Choose one or type a model ID manually.`
          : `Provider returned no listed models. Enter your exact model ID manually below.`
      );
    } catch (err) {
      setErrorMessage(formatAiRequestError(err, "Could not load models from provider."));
    } finally {
      setBusyAction("");
    }
  }

  async function handleTestConnection() {
    if (!provider || !modelId.trim() || !consentGranted || !hasUsableKey) {
      return;
    }
    setBusyAction("test");
    setErrorMessage("");
    setStatusMessage("");
    try {
      const res = await postJson("/ai/test", {
        provider,
        model: modelId.trim(),
        api_key: apiKey.trim() || null,
        consent_granted: true,
        kimi_tier: provider === "kimi" ? kimiTier : "global",
      });
      setTestedOk(Boolean(res.ok));
      setStatusMessage(
        `${res.message} Provider: ${res.provider_label}, Model: ${res.model}.`
      );
    } catch (err) {
      setTestedOk(false);
      setErrorMessage(formatAiRequestError(err, "Provider test failed."));
    } finally {
      setBusyAction("");
    }
  }

  async function handleSaveConfig(e) {
    e.preventDefault();
    if (!provider || !modelId.trim() || !consentGranted || !hasUsableKey) {
      return;
    }
    setBusyAction("save");
    setErrorMessage("");
    setStatusMessage("");
    try {
      const saved = await postJson("/ai/config", {
        provider,
        model: modelId.trim(),
        api_key: apiKey.trim() || null,
        consent_granted: true,
        kimi_tier: provider === "kimi" ? kimiTier : "global",
        tested_ok: testedOk,
      });
      // Wipe local masked input after saving in backend RAM.
      setApiKey("");
      setStatusMessage(
        `Saved ${saved.provider_label} (${saved.model}) in backend memory only. Key will clear on server restart.`
      );
      await onConfigChanged(saved);
    } catch (err) {
      setErrorMessage(formatAiRequestError(err, "Failed to save AI settings."));
    } finally {
      setBusyAction("");
    }
  }

  async function handleRemoveKey() {
    setBusyAction("remove");
    setErrorMessage("");
    setStatusMessage("");
    try {
      const updated = await deleteJson("/ai/config/key");
      setApiKey("");
      setProvider("");
      setModelId("");
      setModels([]);
      setTestedOk(false);
      setProviderOverridden(false);
      setStatusMessage(
        "Key removed from backend memory. Summaries now use the free local template."
      );
      await onConfigChanged(updated);
    } catch (err) {
      setErrorMessage(formatAiRequestError(err, "Failed to remove key."));
    } finally {
      setBusyAction("");
    }
  }

  return (
    <div className="stack-md" style={{ marginTop: "18px" }}>
      <section className="panel" aria-label="AI settings setup">
        <div className="panel-header">
          <div>
            <h2 className="panel-title">AI Settings (Optional Bring-Your-Own-Key)</h2>
            <p className="meta-time" style={{ margin: "4px 0 0" }}>
              Off by default. Summaries use free local templates unless you configure a key below.
            </p>
          </div>
          <div className="row-wrap">
            {aiConfig?.enabled && aiConfig?.key_present ? (
              <span className="pill pill-online">
                ACTIVE: {aiConfig.provider_label} ({aiConfig.model})
              </span>
            ) : (
              <span className="pill pill-loopback">OFF (TEMPLATE MODE ONLY)</span>
            )}
            {aiConfig?.key_present && (
              <button
                type="button"
                className="btn btn-sm btn-danger"
                disabled={busyAction !== ""}
                onClick={handleRemoveKey}
              >
                Remove Key
              </button>
            )}
          </div>
        </div>

        <div className="banner banner-info" style={{ marginBottom: "14px" }}>
          <span>
            <strong>Memory-Only Key Safety:</strong> Your key lives strictly in backend memory (RAM) — never saved in SQLite, logs, reports, URLs, Git, or browser storage. You must paste your key again after restarting BaitScribe.
          </span>
        </div>

        <form onSubmit={handleSaveConfig} className="stack-md" autoComplete="off">
          {/* Step 1: Paste API Key */}
          <div className="field">
            <label htmlFor="byok-key-input">
              1. Paste API Key (Masked — Anthropic, OpenAI, DeepSeek, NVIDIA, KIMI, or Gemini)
            </label>
            <div className="row-wrap">
              <input
                id="byok-key-input"
                name="sentinel_byok_api_key"
                className="input mono"
                style={{ flex: "1 1 320px" }}
                type="password"
                autoComplete="new-password"
                data-lpignore="true"
                data-1p-ignore="true"
                placeholder={
                  aiConfig?.key_present
                    ? "Key already loaded in backend memory (paste a new key to replace)"
                    : "Paste your API key here..."
                }
                value={apiKey}
                onChange={(e) => handleKeyChange(e.target.value)}
              />
              <button
                type="button"
                className="btn btn-sm"
                disabled={!apiKey.trim() || busyAction !== ""}
                onClick={() => runLocalPrefixDetect(apiKey, true)}
              >
                Detect Provider
              </button>
            </div>
            {detectionInfo && (
              <div
                className={`banner ${
                  detectionInfo.status === "detected" ? "banner-info" : "banner-warn"
                }`}
                role="status"
                style={{ marginTop: "8px" }}
              >
                <span>{detectionInfo.message}</span>
              </div>
            )}
          </div>

          {/* Step 2: Provider Confirmation (with fixed endpoint display) */}
          <div className="grid-2">
            <div className="field">
              <label htmlFor="byok-provider">
                2. Confirm or Correct Provider (6 Official Providers Only)
              </label>
              <select
                id="byok-provider"
                className="select"
                value={provider}
                onChange={(e) => handleProviderChange(e.target.value)}
              >
                <option value="">-- Select provider --</option>
                {providers.map((p) => (
                  <option key={p.provider_id} value={p.provider_id}>
                    {p.display_name}
                  </option>
                ))}
              </select>
              {activeProviderMeta && (
                <span className="meta-time">{activeProviderMeta.prefix_notes}</span>
              )}
            </div>

            <div className="field">
              <label>Official Fixed HTTPS Endpoint (Read-Only — Cannot Enter URLs)</label>
              <div className="raw-snippet mono" style={{ padding: "9px 12px" }}>
                {fixedEndpointDisplay || "Select a provider to view locked official HTTPS endpoint."}
              </div>
              {provider === "kimi" && (
                <div style={{ marginTop: "6px" }}>
                  <label htmlFor="byok-kimi-tier">KIMI Console Region / Plan</label>
                  <select
                    id="byok-kimi-tier"
                    className="select"
                    value={kimiTier}
                    onChange={(e) => {
                      setKimiTier(e.target.value);
                      setModels([]);
                      setTestedOk(false);
                    }}
                  >
                    {kimiTiers.map((t) => (
                      <option key={t.tier_id} value={t.tier_id}>
                        {t.label}
                      </option>
                    ))}
                  </select>
                </div>
              )}
            </div>
          </div>

          {/* Step 3: Per-Provider Cost & Data Consent */}
          {provider && (
            <div className="banner banner-warn" role="alert">
              <div className="stack-sm" style={{ width: "100%" }}>
                <div>
                  <strong>
                    3. Consent Required Before Contacting {activeProviderMeta?.display_name}:
                  </strong>{" "}
                  API requests can cost money depending on your plan or free quota, and clicking{" "}
                  <strong>Generate AI Summary</strong> sends secret-redacted, IP-masked evidence snippets wrapped inside delimiters. Fetching models and clicking <strong>Test</strong> send zero incident data.
                </div>
                <label className="checkbox-row">
                  <input
                    id="byok-consent"
                    type="checkbox"
                    checked={consentGranted}
                    onChange={(e) => handleConsentToggle(e.target.checked)}
                  />
                  <span>
                    I understand the cost and privacy terms and consent to contact{" "}
                    {activeProviderMeta?.display_name}.
                  </span>
                </label>
              </div>
            </div>
          )}

          {/* Step 4: Model Dropdown + Manual Entry Fallback */}
          <div className="grid-2">
            <div className="field">
              <label htmlFor="byok-model-select">
                4. Choose Model (Fetched Live From {activeProviderMeta?.display_name || "Provider"})
              </label>
              <div className="row-wrap">
                <select
                  id="byok-model-select"
                  className="select"
                  style={{ flex: "1 1 220px" }}
                  value={models.includes(modelId) ? modelId : ""}
                  disabled={models.length === 0}
                  onChange={(e) => {
                    if (e.target.value) {
                      setModelId(e.target.value);
                      setTestedOk(false);
                    }
                  }}
                >
                  <option value="">
                    {models.length === 0
                      ? "-- Click Fetch Models or enter manually --"
                      : "-- Pick fetched model --"}
                  </option>
                  {models.map((m) => (
                    <option key={m} value={m}>
                      {m}
                    </option>
                  ))}
                </select>
                <button
                  type="button"
                  className="btn btn-sm"
                  disabled={!provider || !consentGranted || !hasUsableKey || busyAction !== ""}
                  onClick={handleFetchModels}
                >
                  {busyAction === "models" ? "Fetching..." : "Fetch Models"}
                </button>
              </div>
            </div>

            <div className="field">
              <label htmlFor="byok-model-manual">
                Manual Model ID Entry (Fallback)
              </label>
              <input
                id="byok-model-manual"
                name="sentinel_byok_manual_model"
                className="input mono"
                type="text"
                autoComplete="off"
                data-lpignore="true"
                data-1p-ignore="true"
                placeholder="Type exact model ID if not listed..."
                value={modelId}
                onChange={(e) => {
                  setModelId(e.target.value);
                  setTestedOk(false);
                }}
              />
            </div>
          </div>

          {errorMessage && (
            <div className="banner banner-offline" role="alert">
              <span>{errorMessage}</span>
            </div>
          )}
          {statusMessage && (
            <div className="banner banner-info" role="status">
              <span>{statusMessage}</span>
            </div>
          )}

          {/* Step 5: Test + Save */}
          <div className="row-wrap">
            <button
              type="button"
              className="btn"
              disabled={
                !provider || !modelId.trim() || !consentGranted || !hasUsableKey || busyAction !== ""
              }
              onClick={handleTestConnection}
            >
              {busyAction === "test" ? "Testing..." : "Test Connection (No Incident Data)"}
            </button>

            <button
              type="submit"
              className="btn btn-primary"
              disabled={
                !provider || !modelId.trim() || !consentGranted || !hasUsableKey || busyAction !== ""
              }
            >
              {busyAction === "save" ? "Saving..." : "Save AI Settings"}
            </button>

            {testedOk && <span className="pill pill-online">TEST PASSED</span>}
          </div>
        </form>
      </section>
    </div>
  );
}
