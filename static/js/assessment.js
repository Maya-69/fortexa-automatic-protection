const state = {
  jobId: null,
  pollTimer: null,
  riskChart: null,
};

const elements = {
  targetInput: document.getElementById('assessmentTarget'),
  startButton: document.getElementById('startAssessmentButton'),
  hint: document.getElementById('assessmentHint'),
  loadingDot: document.getElementById('loadingDot'),
  currentStep: document.getElementById('currentStep'),
  status: document.getElementById('assessmentStatus'),
  log: document.getElementById('assessmentLog'),
  reportJson: document.getElementById('reportJson'),
  reportMeta: document.getElementById('reportMeta'),
  reportDocLink: document.getElementById('reportDocLink'),
  metricOpenPorts: document.getElementById('metricOpenPorts'),
  metricVulns: document.getElementById('metricVulns'),
  metricRisks: document.getElementById('metricRisks'),
  metricMitigations: document.getElementById('metricMitigations'),
  riskChart: document.getElementById('assessmentRiskChart'),
};

function setBusy(isBusy) {
  elements.startButton.disabled = isBusy;
  elements.startButton.classList.toggle('opacity-60', isBusy);
  elements.loadingDot.classList.toggle('hidden', !isBusy);
}

function appendLogItem(item) {
  const li = document.createElement('li');
  li.textContent = `${new Date(item.time).toLocaleTimeString()} - ${item.message}`;
  elements.log.appendChild(li);
}

function refreshLog(logs) {
  elements.log.innerHTML = '';
  logs.forEach(appendLogItem);
}

function renderRiskChart(riskCounts) {
  if (!elements.riskChart || typeof Chart === 'undefined') {
    return;
  }

  const data = {
    labels: ['LOW', 'MEDIUM', 'HIGH'],
    datasets: [
      {
        data: [
          Number(riskCounts?.LOW || 0),
          Number(riskCounts?.MEDIUM || 0),
          Number(riskCounts?.HIGH || 0),
        ],
        backgroundColor: ['#93c5fd', '#fcd34d', '#fca5a5'],
        borderColor: ['#60a5fa', '#f59e0b', '#ef4444'],
        borderWidth: 1,
      },
    ],
  };

  const options = {
    responsive: true,
    maintainAspectRatio: false,
    plugins: { legend: { display: false } },
    scales: { y: { beginAtZero: true } },
  };

  if (state.riskChart) {
    state.riskChart.data = data;
    state.riskChart.update();
    return;
  }

  state.riskChart = new Chart(elements.riskChart, {
    type: 'bar',
    data,
    options,
  });
}

function renderSummary(report) {
  const summary = report?.summary || {};
  elements.metricOpenPorts.textContent = String(summary.open_ports || 0);
  elements.metricVulns.textContent = String(summary.vulnerabilities || 0);
  elements.metricRisks.textContent = String(summary.active_risks || 0);
  elements.metricMitigations.textContent = String(summary.mitigations_applied || 0);

  renderRiskChart(summary.risk_counts || {});
}

function renderReport(report) {
  if (!report) {
    elements.reportMeta.textContent = 'No report yet.';
    elements.reportJson.textContent = '';
    elements.reportDocLink.hidden = true;
    return;
  }

  elements.reportMeta.textContent = `Run: ${report.run_id} | Folder: ${report.run_dir}`;
  elements.reportJson.textContent = JSON.stringify(report, null, 2);
  elements.reportDocLink.href = `/assessment/report/${report.run_id}/docx`;
  elements.reportDocLink.hidden = false;
  renderSummary(report);
}

async function callApi(url, options = {}) {
  const response = await fetch(url, options);
  const text = await response.text();
  let body = {};

  if (text) {
    try {
      body = JSON.parse(text);
    } catch {
      body = { error: text };
    }
  }

  if (!response.ok) {
    throw new Error(body.error || `Request failed with ${response.status}`);
  }

  return body;
}

async function pollStatus() {
  if (!state.jobId) {
    return;
  }

  try {
    const job = await callApi(`/assessment/status/${state.jobId}`);

    elements.currentStep.textContent = job.current_step || 'Running';
    elements.status.textContent = `Status: ${job.status}`;
    refreshLog(job.logs || []);

    if (job.report) {
      renderReport(job.report);
    }

    if (job.status === 'completed' || job.status === 'failed') {
      clearInterval(state.pollTimer);
      state.pollTimer = null;
      setBusy(false);
      if (job.status === 'failed') {
        elements.hint.textContent = `Assessment failed: ${job.error || 'Unknown error'}`;
      } else {
        elements.hint.textContent = 'Assessment completed successfully.';
      }
    }
  } catch (error) {
    clearInterval(state.pollTimer);
    state.pollTimer = null;
    setBusy(false);
    elements.hint.textContent = `Polling failed: ${String(error.message || error)}`;
  }
}

async function startAssessment() {
  const target = (elements.targetInput.value || '').trim();
  if (!target) {
    elements.hint.textContent = 'Please enter a target before starting.';
    return;
  }

  try {
    setBusy(true);
    elements.hint.textContent = 'Starting assessment job...';
    elements.currentStep.textContent = 'Queuing';
    elements.status.textContent = 'Status: queued';
    elements.log.innerHTML = '';
    elements.reportJson.textContent = '';
    elements.reportMeta.textContent = 'No report yet.';
    elements.reportDocLink.hidden = true;

    const result = await callApi('/assessment/start', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ target }),
    });

    state.jobId = result.job_id;
    if (state.pollTimer) {
      clearInterval(state.pollTimer);
    }

    state.pollTimer = setInterval(pollStatus, 1500);
    pollStatus();
  } catch (error) {
    setBusy(false);
    elements.hint.textContent = `Could not start assessment: ${String(error.message || error)}`;
  }
}

elements.startButton.addEventListener('click', startAssessment);
renderRiskChart({ LOW: 0, MEDIUM: 0, HIGH: 0 });
