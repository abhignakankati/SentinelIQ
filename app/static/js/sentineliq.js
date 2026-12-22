// Shared SentinelIQ frontend helpers (theme toggle, risk badges, chart colors, formatting)
window.SentinelIQ = (function () {
  function initTheme() {
    const saved = localStorage.getItem("sentineliq-theme") || "dark";
    document.documentElement.setAttribute("data-theme", saved);
    updateThemeIcon(saved);
  }

  function updateThemeIcon(theme) {
    const label = document.getElementById("themeToggleLabel");
    if (label) {
      label.textContent = theme === "light" ? "Dark" : "Light";
    }
  }

  function toggleTheme() {
    const current = document.documentElement.getAttribute("data-theme") || "dark";
    const next = current === "light" ? "dark" : "light";
    document.documentElement.setAttribute("data-theme", next);
    localStorage.setItem("sentineliq-theme", next);
    updateThemeIcon(next);
    window.dispatchEvent(new CustomEvent("sentineliq:theme-change", { detail: { theme: next } }));
  }

  function chartColors() {
    const light = document.documentElement.getAttribute("data-theme") === "light";
    return {
      text: light ? "#334155" : "#94A3B8",
      grid: light ? "rgba(148,163,184,0.28)" : "rgba(51,65,85,0.45)",
      accent: light ? "#0891B2" : "#22D3EE",
      critical: "#EF4444",
      high: "#F97316",
      medium: "#EAB308",
      low: "#22C55E",
      purple: "#818CF8",
    };
  }

  function riskBadge(level) {
    const safe = String(level || "Medium");
    return '<span class="badge ' + escapeHtml(safe.toLowerCase()) + '">' + escapeHtml(safe) + '</span>';
  }

  function statusBadge(status) {
    const name = escapeHtml(status);
    return '<span class="status ' + name.toLowerCase().replaceAll(" ", "-") +
      '"><span class="dot"></span>' + name + '</span>';
  }

  function escapeHtml(str) {
    return String(str ?? "")
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");
  }

  function formatTime(isoStr) {
    if (!isoStr) return "-";
    const d = new Date(/(Z|[+-]\d\d:\d\d)$/.test(isoStr) ? isoStr : isoStr + "Z");
    if (Number.isNaN(d.getTime())) return isoStr;
    return d.toLocaleString();
  }

  function formatPct(val, digits = 1) {
    if (val === null || val === undefined || Number.isNaN(Number(val))) return "-";
    return (Number(val) * 100).toFixed(digits) + "%";
  }

  async function apiFetch(url, options = {}) {
    const method = (options.method || "GET").toUpperCase();
    if (!["GET", "HEAD", "OPTIONS"].includes(method)) {
      const headers = new Headers(options.headers);
      headers.set("X-CSRFToken", document.querySelector('meta[name="csrf-token"]').content);
      options = { ...options, headers, mode: "same-origin" };
    }
    const resp = await fetch(url, options);
    if (resp.status === 401) {
      location.assign("/login?next=" + encodeURIComponent(location.pathname + location.search));
      throw new Error("Sign in again to continue.");
    }
    const isJson = (resp.headers.get("content-type") || "").includes("application/json");
    const body = isJson ? await resp.json() : await resp.text();
    if (!resp.ok) {
      const msg = isJson && body && body.error ? body.error : `Request failed (HTTP ${resp.status})`;
      throw new Error(msg);
    }
    return body;
  }

  function refreshIcons() {
    if (window.lucide && typeof window.lucide.createIcons === "function") {
      window.lucide.createIcons();
    }
  }

  initTheme();
  return { toggleTheme, chartColors, riskBadge, statusBadge, escapeHtml, formatTime, formatPct, apiFetch, refreshIcons };
})();
