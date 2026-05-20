const form = document.querySelector("#scanForm");
const pathInput = document.querySelector("#pathInput");
const maxFilesInput = document.querySelector("#maxFiles");
const statusEl = document.querySelector("#status");
const filterInput = document.querySelector("#filterInput");
const exportButton = document.querySelector("#exportReport");
const filesTable = document.querySelector("#filesTable");
const timelineEl = document.querySelector("#timeline");

let latestResult = null;

form.addEventListener("submit", async (event) => {
  event.preventDefault();
  statusEl.textContent = "Scanning folder...";
  exportButton.disabled = true;

  try {
    const response = await fetch("/api/scan", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        path: pathInput.value,
        max_files: Number(maxFilesInput.value || 5000),
      }),
    });

    if (!response.ok) {
      const error = await response.json();
      throw new Error(error.detail || "Scan failed");
    }

    latestResult = await response.json();
    render(latestResult);
    statusEl.textContent = `Scan complete: ${latestResult.summary.root}`;
    exportButton.disabled = false;
  } catch (error) {
    statusEl.textContent = error.message;
    latestResult = null;
    render(null);
  }
});

filterInput.addEventListener("input", () => {
  if (latestResult) {
    renderFiles(latestResult.files);
  }
});

exportButton.addEventListener("click", () => {
  if (!latestResult) return;
  const blob = new Blob([JSON.stringify(latestResult, null, 2)], { type: "application/json" });
  const url = URL.createObjectURL(blob);
  const anchor = document.createElement("a");
  anchor.href = url;
  anchor.download = `tracelens-report-${new Date().toISOString().slice(0, 10)}.json`;
  anchor.click();
  URL.revokeObjectURL(url);
});

function render(result) {
  document.querySelector("#metricFiles").textContent = result?.summary.scanned_files ?? 0;
  document.querySelector("#metricSuspicious").textContent = result?.summary.suspicious_files ?? 0;
  document.querySelector("#metricDuplicates").textContent = result?.summary.duplicate_groups ?? 0;
  document.querySelector("#metricRisk").textContent = result?.summary.highest_risk ?? 0;
  renderFiles(result?.files ?? []);
  renderTimeline(result?.timeline ?? []);
}

function renderFiles(files) {
  const query = filterInput.value.trim().toLowerCase();
  const visible = files.filter((file) => {
    const haystack = `${file.path} ${file.findings.join(" ")} ${file.signature_type}`.toLowerCase();
    return haystack.includes(query);
  });

  if (!visible.length) {
    filesTable.innerHTML = `<tr><td colspan="5" class="empty">No matching files.</td></tr>`;
    return;
  }

  filesTable.innerHTML = visible
    .map((file) => {
      const riskClass = file.risk_score >= 60 ? "high" : file.risk_score >= 25 ? "medium" : "";
      const findings = file.findings.length
        ? file.findings.map((finding) => `<span class="tag">${formatFinding(finding)}</span>`).join("")
        : `<span class="tag">clean</span>`;

      return `
        <tr>
          <td><span class="risk ${riskClass}">${file.risk_score}</span></td>
          <td>${escapeHtml(file.path)}</td>
          <td><div class="findings">${findings}</div></td>
          <td>${escapeHtml(file.signature_type)}</td>
          <td>${formatBytes(file.size_bytes)}</td>
        </tr>
      `;
    })
    .join("");
}

function renderTimeline(events) {
  if (!events.length) {
    timelineEl.innerHTML = `<li class="empty">No timeline events yet.</li>`;
    return;
  }

  timelineEl.innerHTML = events
    .slice(0, 80)
    .map((event) => {
      const date = new Date(event.timestamp);
      return `
        <li>
          <time>${date.toLocaleString()}</time>
          <strong>${escapeHtml(event.path)}</strong>
          <span>${escapeHtml(event.event_type)} · risk ${event.risk_score}</span>
        </li>
      `;
    })
    .join("");
}

function formatFinding(value) {
  return value.replaceAll("_", " ");
}

function formatBytes(bytes) {
  if (bytes === 0) return "0 B";
  const units = ["B", "KB", "MB", "GB"];
  const index = Math.min(Math.floor(Math.log(bytes) / Math.log(1024)), units.length - 1);
  return `${(bytes / 1024 ** index).toFixed(index ? 1 : 0)} ${units[index]}`;
}

function escapeHtml(value) {
  return String(value)
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&#039;");
}

