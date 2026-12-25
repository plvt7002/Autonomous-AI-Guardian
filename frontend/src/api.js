const API_BASE = (import.meta.env.VITE_API_BASE_URL || "").replace(/\/+$/, "");

async function request(path, options = {}) {
  const { timeoutMs, ...fetchOptions } = options;
  const controller = timeoutMs ? new AbortController() : null;
  const timer = controller ? setTimeout(() => controller.abort(), timeoutMs) : null;
  try {
    const res = await fetch(`${API_BASE}${path}`, {
      headers: { "Content-Type": "application/json", ...(fetchOptions.headers || {}) },
      signal: controller ? controller.signal : undefined,
      ...fetchOptions,
    });
    if (!res.ok) {
      let detail = `HTTP ${res.status}`;
      try {
        const body = await res.json();
        if (body?.detail) detail = body.detail;
      } catch {
        // ignore json parse failure
      }
      throw new Error(detail);
    }
    return res.json();
  } finally {
    if (timer) clearTimeout(timer);
  }
}

export async function checkHealth({ timeoutMs = 3500 } = {}) {
  return request("/health", { timeoutMs });
}

export async function loadDemoSnapshot() {
  const mod = await import("./data/demoSnapshot.json");
  return mod.default || mod;
}

export async function ingestPreset(preset, { timeoutMs = 15000 } = {}) {
  return request("/api/ingest", {
    timeoutMs,
    method: "POST",
    body: JSON.stringify({
      preset,
      replay: preset === "mordor_apt",
      clear_existing: true,
      trigger_soar: true,
    }),
  });
}

export async function ingestUpload({ filename, content, parser = "auto" }) {
  return request("/api/ingest/upload", {
    method: "POST",
    body: JSON.stringify({
      filename,
      content,
      parser,
      clear_existing: true,
      trigger_soar: true,
    }),
  });
}

export async function fetchAttackGraph({ autoLoadReplay = false } = {}) {
  const qs = autoLoadReplay ? "?auto_load_replay=true" : "";
  return request(`/api/attack-graph${qs}`);
}

export async function fetchMetrics() {
  return request("/api/metrics");
}

export async function fetchBenchmarks({ refresh = false } = {}) {
  const qs = refresh ? "?refresh=true" : "";
  return request(`/api/benchmarks${qs}`);
}

export async function decidePlaybookAction({ actionId, decision = "approve", approvedBy = "soc_analyst", reason }) {
  return request("/api/playbook/approve", {
    method: "POST",
    body: JSON.stringify({
      action_id: actionId,
      decision,
      approved_by: approvedBy,
      reason,
    }),
  });
}
