const fetchJson = async (url, options = {}) => {
  const response = await fetch(url, options);
  return response.json();
};

const createLineChart = (ctx, label, borderColor) =>
  new Chart(ctx, {
    type: "line",
    data: { labels: [], datasets: [{ label, data: [], borderColor, borderWidth: 2, fill: false, tension: 0.3 }] },
    options: {
      responsive: true,
      maintainAspectRatio: false,
      animation: false,
      resizeDelay: 200,
      scales: {
        x: { ticks: { color: "#92abc6", maxTicksLimit: 6 }, grid: { color: "rgba(255,255,255,0.05)" } },
        y: { ticks: { color: "#92abc6" }, grid: { color: "rgba(255,255,255,0.05)" } }
      },
      plugins: { legend: { labels: { color: "#edf6ff" } } }
    }
  });

const trafficChart = createLineChart(document.getElementById("trafficChart"), "Packets/sec", "#2fd3a6");
const anomalyChart = createLineChart(document.getElementById("anomalyChart"), "Avg Anomaly Score", "#ff5b61");
const clusterChart = new Chart(document.getElementById("clusterChart"), {
  type: "bar",
  data: { labels: [], datasets: [{ label: "Cluster Label", data: [], backgroundColor: "#2ca4ff" }] },
  options: {
    responsive: true,
    maintainAspectRatio: false,
    animation: false,
    resizeDelay: 200,
    scales: {
      x: { ticks: { color: "#92abc6", maxTicksLimit: 8 }, grid: { color: "rgba(255,255,255,0.05)" } },
      y: { ticks: { color: "#92abc6", precision: 0 }, grid: { color: "rgba(255,255,255,0.05)" } }
    },
    plugins: { legend: { labels: { color: "#edf6ff" } } }
  }
});

const ppsValue = document.getElementById("ppsValue");
const bpsValue = document.getElementById("bpsValue");
const alertValue = document.getElementById("alertValue");
const criticalValue = document.getElementById("criticalValue");
const alertTableBody = document.getElementById("alertTableBody");
const severityFilter = document.getElementById("severityFilter");
const startBtn = document.getElementById("startBtn");
const stopBtn = document.getElementById("stopBtn");
const pipelineStatus = document.getElementById("pipelineStatus");

const setPipelineState = (running) => {
  pipelineStatus.textContent = running ? "Running" : "Stopped";
  pipelineStatus.classList.toggle("running", running);
  pipelineStatus.classList.toggle("stopped", !running);
  startBtn.disabled = running;
  stopBtn.disabled = !running;
};

const updateCharts = (metrics, anomalies, clusters) => {
  const labels = metrics.slice(-20).map((row) => new Date(row.timestamp).toLocaleTimeString());
  trafficChart.data.labels = labels;
  trafficChart.data.datasets[0].data = metrics.slice(-20).map((row) => row.packets_per_sec);
  trafficChart.update("none");

  anomalyChart.data.labels = labels;
  anomalyChart.data.datasets[0].data = metrics.slice(-20).map((row) => row.avg_anomaly_score);
  anomalyChart.update("none");

  clusterChart.data.labels = clusters.slice(-20).map((row) => new Date(row.timestamp).toLocaleTimeString());
  clusterChart.data.datasets[0].data = clusters.slice(-20).map((row) => row.cluster_label);
  clusterChart.update("none");
};

const updateTable = (alerts) => {
  alertTableBody.innerHTML = "";
  alerts.forEach((alert) => {
    const row = document.createElement("tr");
    row.innerHTML = `
      <td>${new Date(alert.timestamp).toLocaleString()}</td>
      <td>${alert.source_ip}</td>
      <td>${alert.destination_ip}</td>
      <td>${alert.protocol}</td>
      <td>${alert.anomaly_score.toFixed(4)}</td>
      <td><span class="severity-pill severity-${alert.severity}">${alert.severity}</span></td>
      <td>${alert.rationale}</td>
    `;
    alertTableBody.appendChild(row);
  });
};

const refresh = async () => {
  const severity = severityFilter.value;
  const query = severity ? `?severity=${severity}` : "";
  const snapshot = await fetchJson(`/api/metrics${query}`);
  const latest = snapshot.metrics[snapshot.metrics.length - 1] || {};

  ppsValue.textContent = latest.packets_per_sec || 0;
  bpsValue.textContent = latest.bytes_per_sec || 0;
  alertValue.textContent = latest.alerts || 0;
  criticalValue.textContent = latest.critical_alerts || 0;
  setPipelineState(Boolean(snapshot.pipeline_running));

  updateCharts(snapshot.metrics, snapshot.anomalies, snapshot.clusters);
  updateTable(snapshot.alerts);
};

startBtn.addEventListener("click", async () => {
  const result = await fetchJson("/api/control/start", { method: "POST" });
  setPipelineState(Boolean(result.pipeline_running));
  await refresh();
});

stopBtn.addEventListener("click", async () => {
  const result = await fetchJson("/api/control/stop", { method: "POST" });
  setPipelineState(Boolean(result.pipeline_running));
  await refresh();
});

severityFilter.addEventListener("change", refresh);
setInterval(refresh, 2000);
setPipelineState(false);
refresh();
