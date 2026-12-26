/**
 * Centralized same-origin API client for BaitScribe dashboard.
 * Uses relative paths (proxied by Vite in dev, served by FastAPI in demo),
 * sends same-origin HttpOnly cookies, preserves Retry-After on 429,
 * and always attaches the custom CSRF guard header on state-changing requests.
 */

export class ApiOfflineError extends Error {
  constructor(message = "API offline or unreachable on 127.0.0.1") {
    super(message);
    this.name = "ApiOfflineError";
  }
}

export class ApiHttpError extends Error {
  constructor(status, detail, retryAfter = null) {
    super(detail || `Request failed with HTTP ${status}`);
    this.name = "ApiHttpError";
    this.status = status;
    this.detail = detail;
    this.retryAfter = retryAfter;
  }
}

const CSRF_HEADER = { "X-Sentinel-Request": "1" };

function parseRetryAfter(resp) {
  const raw = resp.headers?.get?.("retry-after");
  if (!raw) return null;
  const num = Number(raw);
  return Number.isFinite(num) && num > 0 ? Math.ceil(num) : null;
}

async function handleResponse(resp) {
  const contentType = resp.headers.get("content-type") || "";
  if (!resp.ok) {
    let detail = `HTTP ${resp.status}`;
    if (contentType.includes("application/json")) {
      try {
        const body = await resp.json();
        detail = typeof body.detail === "string" ? body.detail : detail;
      } catch {
        // ignore JSON parse failure
      }
    }
    throw new ApiHttpError(resp.status, detail, parseRetryAfter(resp));
  }
  if (contentType.includes("application/json")) {
    return resp.json();
  }
  return resp.text();
}

export async function fetchJson(path, { signal } = {}) {
  let resp;
  try {
    resp = await fetch(path, {
      method: "GET",
      credentials: "same-origin",
      headers: { Accept: "application/json" },
      signal,
    });
  } catch (err) {
    if (err && err.name === "AbortError") {
      throw err;
    }
    throw new ApiOfflineError();
  }
  return handleResponse(resp);
}

export async function postJson(path, body = null, { signal } = {}) {
  let resp;
  try {
    resp = await fetch(path, {
      method: "POST",
      credentials: "same-origin",
      headers: {
        ...CSRF_HEADER,
        Accept: "application/json",
        ...(body !== null ? { "Content-Type": "application/json" } : {}),
      },
      body: body !== null ? JSON.stringify(body) : undefined,
      signal,
    });
  } catch (err) {
    if (err && err.name === "AbortError") {
      throw err;
    }
    throw new ApiOfflineError();
  }
  return handleResponse(resp);
}

export async function postRawText(path, rawText, { signal } = {}) {
  let resp;
  try {
    resp = await fetch(path, {
      method: "POST",
      credentials: "same-origin",
      headers: {
        ...CSRF_HEADER,
        Accept: "application/json",
        "Content-Type": "application/json",
      },
      body: rawText,
      signal,
    });
  } catch (err) {
    if (err && err.name === "AbortError") {
      throw err;
    }
    throw new ApiOfflineError();
  }
  return handleResponse(resp);
}

export async function deleteJson(path, { signal } = {}) {
  let resp;
  try {
    resp = await fetch(path, {
      method: "DELETE",
      credentials: "same-origin",
      headers: {
        ...CSRF_HEADER,
        Accept: "application/json",
      },
      signal,
    });
  } catch (err) {
    if (err && err.name === "AbortError") {
      throw err;
    }
    throw new ApiOfflineError();
  }
  return handleResponse(resp);
}

export async function fetchReportContent(detectionId, format) {
  let resp;
  try {
    resp = await fetch(
      `/reports/${encodeURIComponent(detectionId)}?format=${encodeURIComponent(format)}`,
      { method: "GET", credentials: "same-origin" }
    );
  } catch {
    throw new ApiOfflineError();
  }
  return handleResponse(resp);
}

export function triggerTextDownload(filename, content, mimeType) {
  const safeName = filename.replace(/[^a-zA-Z0-9._-]/g, "_");
  const blob = new Blob([content], { type: mimeType });
  const url = URL.createObjectURL(blob);
  const link = document.createElement("a");
  link.href = url;
  link.download = safeName;
  document.body.appendChild(link);
  link.click();
  document.body.removeChild(link);
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}
