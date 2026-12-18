/* FileGuard SOC Dashboard & Interactive UI Helpers */

window.FileGuard = (function () {
  const charts = {};

  function showToast(message, variant = "info") {
    const container = document.getElementById("fg-toast-area");
    if (!container) return;
    const alert = document.createElement("div");
    alert.className = `alert alert-${variant} alert-dismissible fade show py-2 px-3 small shadow`;
    alert.role = "alert";
    alert.innerHTML = `
      <span>${escapeHtml(message)}</span>
      <button type="button" class="btn-close btn-close-white" data-bs-dismiss="alert" aria-label="Close"></button>
    `;
    container.appendChild(alert);
    setTimeout(() => {
      alert.classList.remove("show");
      setTimeout(() => alert.remove(), 250);
    }, 4500);
  }

  function escapeHtml(str) {
    return String(str ?? "")
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#039;");
  }

  async function apiFetch(url, options = {}) {
    const opts = Object.assign(
      {
        headers: {
          "Content-Type": "application/json",
          Accept: "application/json",
        },
        credentials: "same-origin",
      },
      options
    );
    const resp = await fetch(url, opts);
    let data = {};
    try {
      data = await resp.json();
    } catch (_) {
      data = {};
    }
    if (!resp.ok) {
      throw new Error(data.error || `Request failed (${resp.status})`);
    }
    return data;
  }

  function renderOrUpdateChart(canvasId, config) {
    const el = document.getElementById(canvasId);
    if (!el || typeof Chart === "undefined") return;
    if (charts[canvasId]) {
      charts[canvasId].destroy();
    }
    charts[canvasId] = new Chart(el.getContext("2d"), config);
  }

  function initDashboardCharts(stats) {
    if (!stats || !stats.charts) return;
    const c = stats.charts;
    const gridColor = "rgba(148, 163, 184, 0.12)";
    const tickColor = "#94a3b8";

    // 1. File Activity Chart (Bar)
    renderOrUpdateChart("chartFileActivity", {
      type: "bar",
      data: {
        labels: c.file_activity.labels,
        datasets: [
          {
            label: "Events",
            data: c.file_activity.values,
            backgroundColor: [
              "#38bdf8",
              "#ef4444",
              "#f97316",
              "#a855f7",
              "#eab308",
              "#64748b",
            ],
            borderRadius: 6,
          },
        ],
      },
      options: {
        responsive: true,
        maintainAspectRatio: false,
        plugins: { legend: { display: false } },
        scales: {
          x: { ticks: { color: tickColor }, grid: { display: false } },
          y: { beginAtZero: true, ticks: { color: tickColor, precision: 0 }, grid: { color: gridColor } },
        },
      },
    });

    // 2. Alert Severity Distribution (Doughnut)
    renderOrUpdateChart("chartAlertSeverity", {
      type: "doughnut",
      data: {
        labels: c.alert_severity.labels,
        datasets: [
          {
            data: c.alert_severity.values,
            backgroundColor: ["#ef4444", "#f97316", "#f59e0b", "#38bdf8"],
            borderColor: "#0e172a",
            borderWidth: 2,
          },
        ],
      },
      options: {
        responsive: true,
        maintainAspectRatio: false,
        plugins: {
          legend: { position: "bottom", labels: { color: "#cbd5e1", boxWidth: 12 } },
        },
      },
    });

    // 3. Daily File Modification Trends (Line)
    renderOrUpdateChart("chartDailyTrends", {
      type: "line",
      data: {
        labels: c.daily_trends.labels,
        datasets: [
          {
            label: "Modifications",
            data: c.daily_trends.modifications,
            borderColor: "#ef4444",
            backgroundColor: "rgba(239, 68, 68, 0.14)",
            tension: 0.35,
            fill: true,
          },
          {
            label: "Creations",
            data: c.daily_trends.creations,
            borderColor: "#38bdf8",
            backgroundColor: "rgba(56, 189, 248, 0.10)",
            tension: 0.35,
            fill: true,
          },
          {
            label: "Deletions",
            data: c.daily_trends.deletions,
            borderColor: "#f59e0b",
            backgroundColor: "rgba(245, 158, 11, 0.08)",
            tension: 0.35,
            fill: false,
          },
        ],
      },
      options: {
        responsive: true,
        maintainAspectRatio: false,
        plugins: { legend: { labels: { color: "#cbd5e1" } } },
        scales: {
          x: { ticks: { color: tickColor, maxRotation: 45 }, grid: { display: false } },
          y: { beginAtZero: true, ticks: { color: tickColor, precision: 0 }, grid: { color: gridColor } },
        },
      },
    });

    // 4. Integrity Verification Statistics (Polar/Doughnut)
    renderOrUpdateChart("chartIntegrityStats", {
      type: "doughnut",
      data: {
        labels: c.integrity_status.labels,
        datasets: [
          {
            data: c.integrity_status.values,
            backgroundColor: ["#10b981", "#ef4444", "#f97316", "#38bdf8", "#64748b"],
            borderColor: "#0e172a",
            borderWidth: 2,
          },
        ],
      },
      options: {
        responsive: true,
        maintainAspectRatio: false,
        plugins: {
          legend: { position: "bottom", labels: { color: "#cbd5e1", boxWidth: 12 } },
        },
      },
    });

    // 5. Monitored Directory Activity (Horizontal Bar)
    renderOrUpdateChart("chartDirectoryActivity", {
      type: "bar",
      data: {
        labels: c.directory_activity.labels.length ? c.directory_activity.labels : ["No Directories"],
        datasets: [
          {
            label: "Tracked Files",
            data: c.directory_activity.file_counts.length ? c.directory_activity.file_counts : [0],
            backgroundColor: "#38bdf8",
            borderRadius: 4,
          },
          {
            label: "Security Events",
            data: c.directory_activity.event_counts.length ? c.directory_activity.event_counts : [0],
            backgroundColor: "#f59e0b",
            borderRadius: 4,
          },
        ],
      },
      options: {
        indexAxis: "y",
        responsive: true,
        maintainAspectRatio: false,
        plugins: { legend: { labels: { color: "#cbd5e1" } } },
        scales: {
          x: { beginAtZero: true, ticks: { color: tickColor, precision: 0 }, grid: { color: gridColor } },
          y: { ticks: { color: tickColor }, grid: { display: false } },
        },
      },
    });
  }

  async function refreshDashboard() {
    try {
      const stats = await apiFetch("/api/dashboard/stats");
      const k = stats.kpis || {};
      const map = {
        "kpi-total-files": k.total_monitored_files,
        "kpi-total-folders": k.total_monitored_folders,
        "kpi-modified-files": k.modified_files,
        "kpi-created-files": k.newly_created_files,
        "kpi-deleted-files": k.deleted_files,
        "kpi-integrity-status": String(k.integrity_verification_status || "").replace("_", " ").toUpperCase(),
        "kpi-total-alerts": k.total_security_alerts,
        "kpi-critical-alerts": k.critical_alerts,
        "kpi-high-alerts": k.high_alerts,
        "kpi-monitor-status": k.monitoring_service_status === "running" ? "ACTIVE" : "STOPPED",
      };
      for (const [id, val] of Object.entries(map)) {
        const node = document.getElementById(id);
        if (node && val !== undefined) node.textContent = val;
      }
      initDashboardCharts(stats);
    } catch (err) {
      showToast(err.message, "danger");
    }
  }

  document.addEventListener("DOMContentLoaded", () => {
    const toggleBtn = document.getElementById("fgSidebarToggle");
    const sidebar = document.getElementById("fgSidebar");
    if (toggleBtn && sidebar) {
      toggleBtn.addEventListener("click", () => sidebar.classList.toggle("open"));
    }
  });

  return {
    apiFetch,
    escapeHtml,
    initDashboardCharts,
    refreshDashboard,
    showToast,
  };
})();
