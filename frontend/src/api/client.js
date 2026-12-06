const API_BASE = "/api";

async function request(path, options = {}) {
  const res = await fetch(`${API_BASE}${path}`, {
    headers: {
      "Content-Type": "application/json",
      ...(options.headers || {}),
    },
    ...options,
  });

  if (!res.ok) {
    let message = `Request failed (${res.status})`;
    try {
      const data = await res.json();
      if (typeof data.detail === "string") {
        message = data.detail;
      } else if (Array.isArray(data.detail) && data.detail[0]?.msg) {
        message = data.detail[0].msg;
      }
    } catch {
      // keep default message
    }
    throw new Error(message);
  }

  return res.json();
}

export const api = {
  health: () => request("/health"),

  scanUrl: (url, isDemo = false) =>
    request("/scan/url", {
      method: "POST",
      body: JSON.stringify({ url, is_demo: isDemo }),
    }),

  scanEmail: (text, isDemo = false) =>
    request("/scan/email", {
      method: "POST",
      body: JSON.stringify({ text, is_demo: isDemo }),
    }),

  scanMessage: (text, isDemo = false) =>
    request("/scan/message", {
      method: "POST",
      body: JSON.stringify({ text, is_demo: isDemo }),
    }),

  getHistory: (params = {}) => {
    const qs = new URLSearchParams();
    Object.entries(params).forEach(([k, v]) => {
      if (v !== undefined && v !== null && v !== "" && v !== "all") {
        qs.set(k, String(v));
      }
    });
    const query = qs.toString();
    return request(`/history${query ? `?${query}` : ""}`);
  },

  getScan: (id) => request(`/history/${id}`),

  updateStatus: (id, status) =>
    request(`/history/${id}`, {
      method: "PATCH",
      body: JSON.stringify({ status }),
    }),

  deleteScan: (id) =>
    request(`/history/${id}`, {
      method: "DELETE",
    }),

  clearHistory: () =>
    request("/history", {
      method: "DELETE",
    }),

  getStats: (range = "7d") => request(`/stats?range=${encodeURIComponent(range)}`),

  getActivity: (range = "24h") => request(`/activity?range=${encodeURIComponent(range)}`),

  getInsights: () => request("/insights"),

  reportUrl: (id) => `${API_BASE}/report/${id}`,
};
