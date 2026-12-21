/**
 * Centralized same-origin API client for BaitScribe dashboard.
 * Uses relative paths (proxied by Vite in dev, served by FastAPI in demo)
 * and always attaches the custom CSRF guard header on state-changing requests.
 */

export class ApiOfflineError extends Error {
  constructor(message = "API offline or unreachable on 127.0.0.1") {
    super(message);
    this.name = "ApiOfflineError";
  }
}

export class ApiHttpError extends Error {
  constructor(status, detail) {
    super(detail || `Request failed with HTTP ${status}`);
    this.name = "ApiHttpError";
    this.status = status;
    this.detail = detail;
  }
}

const CSRF_HEADER = { "X-Sentinel-Request": "1" };

async function handleResponse(resp) {
  const contentType = resp.headers.get("content-type") || "";
  if (!resp.ok) {
    let detail = `HTTP ${resp.status}`;
    if (contentType.includes("application/json")) {
      try {
        const body = await resp.json();
        detail = body.detail || detail;
      } catch {
        // ignore JSON parse failure
      }
    }
    throw new ApiHttpError(resp.status, detail);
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

export async function deleteJson(path, { signal } = {}) {
  let resp;
  try {
    resp = await fetch(path, {
      method: "DELETE",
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
      { method: "GET" }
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
