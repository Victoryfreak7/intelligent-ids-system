const state = {
  trafficChart: null,
  anomalyChart: null,
  clusterChart: null,
  trustChart: null,
  severity: "",
};

function formatNumber(value) {
  return new Intl.NumberFormat("en-US", { maximumFractionDigits: 1 }).format(value || 0);
}

function severityClass(severity) {
  return String(severity || "").toLowerCase();
}

function setBusy(buttonId, busy, labelWhenBusy) {
  const button = document.getElementById(buttonId);
  if (!button) {
    return;
  }
  if (!button.dataset.originalLabel) {
    button.dataset.originalLabel = button.textContent;
  }
  button.disabled = busy;
  button.textContent = busy ? labelWhenBusy : button.dataset.originalLabel;
}

function describeRisk(summary, metrics) {
  const critical = Number(summary?.critical_alerts || 0);
  const total = Number(summary?.total_alerts || 0);
  const packets = Number(metrics?.[0]?.packets_per_sec || 0);

  if (critical >= 50) {
    return {
      headline: "Urgent attention needed: the system sees many high-risk events.",
      explanation: "There are a large number of critical alerts in memory. This usually means aggressive scanning, repeated login abuse, or a traffic spike.",
    };
  }
  if (total >= 150) {
    return {
      headline: "The system sees a busy period with many suspicious events.",
      explanation: "Alert volume is high. That does not always mean a breach, but it does mean analysts should review recent patterns carefully.",
    };
  }
  if (packets >= 80) {
    return {
      headline: "Traffic is active, but not necessarily dangerous.",
      explanation: "Packet volume is higher than usual. Watch whether anomaly score and alert severity rise at the same time.",
    };
  }
  return {
    headline: "System is monitoring traffic normally.",
    explanation: "Traffic and alerts are at manageable levels. The dashboard is live and ready to highlight stronger deviations.",
  };
}

function setMetricNotes(payload) {
  const latest = payload.metrics?.[0] || {};
  const packets = Number(latest.packets_per_sec || 0);
  const bytes = Number(latest.bytes_per_sec || 0);
  const totalAlerts = Number(payload.summary?.total_alerts || 0);
  const criticalAlerts = Number(payload.summary?.critical_alerts || 0);

  document.getElementById("packetsNote").textContent =
    packets > 80 ? "Traffic is moving fast right now, so unusual spikes matter more." : "This is the current packet speed of the network feed.";
  document.getElementById("bytesNote").textContent =
    bytes > 100000 ? "The network is carrying a large amount of data right now." : "This is the amount of data volume flowing through the system.";
  document.getElementById("alertsNote").textContent =
    totalAlerts >= 400 ? "The alert buffer is almost full, so the system is retaining only the latest events." : "These are the suspicious events currently stored for review.";
  document.getElementById("criticalNote").textContent =
    criticalAlerts > 0 ? "These are the alerts that need the fastest response from an analyst." : "No urgent events are being flagged right now.";

  const risk = describeRisk(payload.summary, payload.metrics);
  document.getElementById("riskHeadline").textContent = risk.headline;
  document.getElementById("riskExplanation").textContent = risk.explanation;
}

function createChart(ctx, config) {
  if (typeof Chart === "undefined" || !ctx) {
    return null;
  }
  return new Chart(ctx, config);
}

function initializeCharts() {
  const trafficCtx = document.getElementById("trafficChart");
  const anomalyCtx = document.getElementById("anomalyChart");
  const clusterCtx = document.getElementById("clusterChart");

  state.trafficChart = createChart(trafficCtx, {
    type: "line",
    data: {
      labels: [],
      datasets: [
        {
          label: "Packets/sec",
          data: [],
          borderColor: "#6ee7ff",
          backgroundColor: "rgba(110, 231, 255, 0.12)",
          tension: 0.35,
          fill: true,
        },
        {
          label: "Bytes/sec",
          data: [],
          borderColor: "#7c9cff",
          backgroundColor: "rgba(124, 156, 255, 0.12)",
          tension: 0.35,
          fill: true,
        },
      ],
    },
    options: {
      responsive: true,
      plugins: { legend: { labels: { color: "#edf4ff" } } },
      scales: {
        x: { ticks: { color: "#93a4bd" }, grid: { color: "rgba(255,255,255,0.05)" } },
        y: { ticks: { color: "#93a4bd" }, grid: { color: "rgba(255,255,255,0.05)" } },
      },
    },
  });

  state.anomalyChart = createChart(anomalyCtx, {
    type: "line",
    data: {
      labels: [],
      datasets: [
        {
          label: "Anomaly score",
          data: [],
          borderColor: "#ffbf69",
          backgroundColor: "rgba(255, 191, 105, 0.14)",
          tension: 0.35,
          fill: true,
        },
      ],
    },
    options: {
      responsive: true,
      plugins: { legend: { labels: { color: "#edf4ff" } } },
      scales: {
        x: { ticks: { color: "#93a4bd" }, grid: { color: "rgba(255,255,255,0.05)" } },
        y: { min: 0, max: 1, ticks: { color: "#93a4bd" }, grid: { color: "rgba(255,255,255,0.05)" } },
      },
    },
  });

  state.clusterChart = createChart(clusterCtx, {
    type: "doughnut",
    data: {
      labels: [],
      datasets: [
        {
          data: [],
          backgroundColor: ["#6ee7ff", "#7c9cff", "#49d49d", "#ffbf69", "#ff5f6d", "#a78bfa"],
          borderWidth: 0,
        },
      ],
    },
    options: {
      plugins: { legend: { labels: { color: "#edf4ff" } } },
    },
  });

  const trustCtx = document.getElementById("trustChart");
  state.trustChart = createChart(trustCtx, {
    type: "bar",
    data: {
      labels: ["Trusted", "Restricted"],
      datasets: [
        {
          label: "Access Decisions",
          data: [0, 0],
          backgroundColor: ["#49d49d", "#ff5f6d"],
          borderWidth: 0,
        },
      ],
    },
    options: {
      responsive: true,
      plugins: { legend: { labels: { color: "#edf4ff" } } },
      scales: {
        x: { ticks: { color: "#93a4bd" }, grid: { color: "rgba(255,255,255,0.05)" } },
        y: { ticks: { color: "#93a4bd" }, grid: { color: "rgba(255,255,255,0.05)" } },
      },
    },
  });
}

function renderAlerts(alerts) {
  const tbody = document.getElementById("alertsTable");
  tbody.innerHTML = "";
  alerts.slice(0, 50).forEach((alert) => {
    const row = document.createElement("tr");
    row.className = severityClass(alert.severity_level);
    row.innerHTML = `
      <td>${new Date(alert.timestamp).toLocaleString()}</td>
      <td>${alert.source_ip}</td>
      <td>${alert.destination_ip}</td>
      <td>${alert.protocol}</td>
      <td>${Number(alert.anomaly_score).toFixed(3)}</td>
      <td><span class="severity ${severityClass(alert.severity_level)}">${alert.severity_level}</span></td>
      <td>${alert.reason}</td>
    `;
    tbody.appendChild(row);
  });
}

function updateCharts(metrics, anomalies, clusters) {
  const labels = metrics.slice(0, 12).reverse().map((point) => new Date(point.timestamp).toLocaleTimeString());
  const packets = metrics.slice(0, 12).reverse().map((point) => point.packets_per_sec);
  const bytes = metrics.slice(0, 12).reverse().map((point) => point.bytes_per_sec);
  const anomalyScores = anomalies.slice(0, 12).reverse().map((point) => point.score);

  if (state.trafficChart) {
    state.trafficChart.data.labels = labels;
    state.trafficChart.data.datasets[0].data = packets;
    state.trafficChart.data.datasets[1].data = bytes;
    state.trafficChart.update();
  }

  if (state.anomalyChart) {
    state.anomalyChart.data.labels = labels;
    state.anomalyChart.data.datasets[0].data = anomalyScores;
    state.anomalyChart.update();
  }

  if (state.clusterChart) {
    state.clusterChart.data.labels = Object.keys(clusters).map((label) => `Cluster ${label}`);
    state.clusterChart.data.datasets[0].data = Object.values(clusters);
    state.clusterChart.update();
  }
}

async function refresh() {
  const response = await fetch(`/api/state?severity=${encodeURIComponent(state.severity)}`);
  const payload = await response.json();

  document.getElementById("packetsValue").textContent = formatNumber(payload.metrics?.[0]?.packets_per_sec || 0);
  document.getElementById("bytesValue").textContent = formatNumber(payload.metrics?.[0]?.bytes_per_sec || 0);
  document.getElementById("alertsValue").textContent = formatNumber(payload.summary?.total_alerts || 0);
  document.getElementById("criticalValue").textContent = formatNumber(payload.summary?.critical_alerts || 0);

  setMetricNotes(payload);
  renderAlerts(payload.alerts || []);
  updateCharts(payload.metrics || [], payload.anomalies || [], payload.cluster_counts || {});
}

function getTrustThreshold() {
  return Number(document.getElementById("trustThresholdInput").value || 0.6);
}

function getManualTrustRow() {
  return {
    failed_logins: Number(document.getElementById("failed_logins").value || 0),
    session_duration: Number(document.getElementById("session_duration").value || 0),
    requests_per_min: Number(document.getElementById("requests_per_min").value || 0),
    sensitive_actions: Number(document.getElementById("sensitive_actions").value || 0),
    device_risk: Number(document.getElementById("device_risk").value || 0),
    location_risk: Number(document.getElementById("location_risk").value || 0),
  };
}

function updateTrustView(summary, results) {
  document.getElementById("trustedCount").textContent = formatNumber(summary?.trusted || 0);
  document.getElementById("restrictedCount").textContent = formatNumber(summary?.restricted || 0);
  if (summary && typeof summary.accuracy === "number") {
    document.getElementById("trustAccuracy").textContent = `${(summary.accuracy * 100).toFixed(1)}%`;
  }

  if (results && results.length) {
    const trusted = results.filter((item) => item.decision === "trusted").length;
    const restricted = results.length - trusted;
    if (state.trustChart) {
      state.trustChart.data.datasets[0].data = [trusted, restricted];
      state.trustChart.update();
    }
  }
}

async function submitInjection(event) {
  event.preventDefault();
  const profile = document.getElementById("profileInput").value;
  const count = Number(document.getElementById("countInput").value || 32);
  const statusEl = document.getElementById("injectStatus");

  statusEl.textContent = "Processing request...";
  setBusy("injectRunBtn", true, "Running...");

  try {
    const response = await fetch("/api/inject", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ profile, count }),
    });

    const payload = await response.json();
    if (!response.ok) {
      statusEl.textContent = payload.error || "Injection failed.";
      return;
    }

    statusEl.textContent = `Processed ${payload.count} packets for ${payload.profile}. Alerts generated: ${payload.alerts.length}.`;
    await refresh();
  } catch (error) {
    statusEl.textContent = "Could not contact the server. Try refreshing the page.";
  } finally {
    setBusy("injectRunBtn", false, "Running...");
  }
}

async function uploadTrustCsv(event) {
  const input = event.target;
  const statusEl = document.getElementById("trustStatus");
  const file = input.files?.[0];
  if (!file) {
    statusEl.textContent = "Choose a CSV file first.";
    return;
  }

  const formData = new FormData();
  formData.append("file", file);
  statusEl.textContent = "Uploading CSV...";
  try {
    const response = await fetch("/api/trust/upload", { method: "POST", body: formData });
    const payload = await response.json();
    if (!response.ok) {
      statusEl.textContent = payload.error || "Upload failed.";
      return;
    }

    statusEl.textContent = `Uploaded ${payload.rows} rows. Ready for training.`;
  } catch (error) {
    statusEl.textContent = "Upload failed because the server could not be reached.";
  }
}

async function trainTrustModel() {
  const statusEl = document.getElementById("trustStatus");
  const threshold = getTrustThreshold();
  statusEl.textContent = "Training trust model...";
  setBusy("trainTrustBtn", true, "Training...");

  try {
    const response = await fetch("/api/trust/train", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ threshold }),
    });
    const payload = await response.json();
    if (!response.ok) {
      statusEl.textContent = payload.error || "Training failed.";
      return;
    }

    document.getElementById("trustAccuracy").textContent = `${(payload.accuracy * 100).toFixed(1)}%`;
    statusEl.textContent = `Trust model trained on ${payload.features.length} features.`;
  } catch (error) {
    statusEl.textContent = "Training could not complete because the server was unreachable.";
  } finally {
    setBusy("trainTrustBtn", false, "Training...");
  }
}

async function predictUploadedTrust() {
  const statusEl = document.getElementById("trustStatus");
  const threshold = getTrustThreshold();
  statusEl.textContent = "Predicting trust for uploaded data...";
  setBusy("predictTrustBtn", true, "Predicting...");

  try {
    const response = await fetch("/api/trust/predict", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ threshold }),
    });
    const payload = await response.json();
    if (!response.ok) {
      statusEl.textContent = payload.error || "Prediction failed.";
      return;
    }

    updateTrustView(payload.summary, payload.results);
    statusEl.textContent = `Predicted ${payload.results.length} rows. Trusted: ${payload.summary.trusted}, Restricted: ${payload.summary.restricted}.`;
  } catch (error) {
    statusEl.textContent = "Prediction failed because the server could not be reached.";
  } finally {
    setBusy("predictTrustBtn", false, "Predicting...");
  }
}

async function predictManualTrust(event) {
  event.preventDefault();
  const statusEl = document.getElementById("singleTrustStatus");
  const threshold = getTrustThreshold();
  const row = getManualTrustRow();

  statusEl.textContent = "Predicting...";
  setBusy("manualTrustBtn", true, "Predicting...");
  try {
    const response = await fetch("/api/trust/predict", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ rows: [row], threshold }),
    });
    const payload = await response.json();
    if (!response.ok) {
      statusEl.textContent = payload.error || "Prediction failed.";
      return;
    }

    const first = payload.results?.[0];
    if (first) {
      statusEl.textContent = `Decision: ${first.decision}. Combined trust ${(first.combined_trust * 100).toFixed(1)}%.`;
      updateTrustView(payload.summary, payload.results);
    }
  } catch (error) {
    statusEl.textContent = "Manual prediction failed because the server could not be reached.";
  } finally {
    setBusy("manualTrustBtn", false, "Predicting...");
  }
}

async function updateTrustPolicy() {
  const statusEl = document.getElementById("trustStatus");
  const threshold = getTrustThreshold();
  statusEl.textContent = "Updating policy threshold...";
  setBusy("policyTrustBtn", true, "Saving...");

  try {
    const response = await fetch("/api/trust/policy", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ threshold }),
    });
    const payload = await response.json();
    if (!response.ok) {
      statusEl.textContent = payload.error || "Policy update failed.";
      return;
    }

    statusEl.textContent = `Policy threshold updated to ${payload.threshold.toFixed(2)}.`;
  } catch (error) {
    statusEl.textContent = "Policy update failed because the server could not be reached.";
  } finally {
    setBusy("policyTrustBtn", false, "Saving...");
  }
}

document.addEventListener("DOMContentLoaded", () => {
  initializeCharts();
  document.getElementById("severityFilter").addEventListener("change", (event) => {
    state.severity = event.target.value;
    refresh();
  });
  document.getElementById("injectForm").addEventListener("submit", submitInjection);
  document.getElementById("trustCsvInput").addEventListener("change", uploadTrustCsv);
  document.getElementById("trainTrustBtn").addEventListener("click", trainTrustModel);
  document.getElementById("predictTrustBtn").addEventListener("click", predictUploadedTrust);
  document.getElementById("policyTrustBtn").addEventListener("click", updateTrustPolicy);
  document.getElementById("manualTrustForm").addEventListener("submit", predictManualTrust);
  refresh();
  setInterval(refresh, 2500);
});
