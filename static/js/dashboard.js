const state = {
  totalScans: 0,
  vulnerabilities: 0,
  activeRisks: 0,
  lastScanAt: null,
  riskChart: null,
  scanInProgress: false,
};

const elements = {
  openScanModalBtn: document.getElementById('openScanModal'),
  scanModal: document.getElementById('scanModal'),
  closeScanModalBtn: document.getElementById('closeScanModal'),
  targetInput: document.getElementById('targetInput'),
  modalTargetInput: document.getElementById('modalTargetInput'),
  runScanButton: document.getElementById('runScanButton'),
  stopScanButton: document.getElementById('stopScanButton'),
  runAnalyzeButton: document.getElementById('runAnalyzeButton'),
  runSimulateButton: document.getElementById('runSimulateButton'),
  runDefendButton: document.getElementById('runDefendButton'),
  modalRunScanButton: document.getElementById('modalRunScanButton'),
  scanMessage: document.getElementById('scanMessage'),
  statScans: document.getElementById('statScans'),
  statVulns: document.getElementById('statVulns'),
  statRisks: document.getElementById('statRisks'),
  systemStatus: document.getElementById('systemStatus'),
  lastScanAt: document.getElementById('lastScanAt'),
  cards: document.querySelectorAll('[data-action]'),
  scanResultsText: document.getElementById('scanResultsText'),
  runInfoText: document.getElementById('runInfoText'),
  riskScoreText: document.getElementById('riskScoreText'),
  aiText: document.getElementById('aiText'),
  simulationText: document.getElementById('simulationText'),
  riskChartCanvas: document.getElementById('riskChart'),
};

function updateStatsUI() {
  elements.statScans.textContent = String(state.totalScans);
  elements.statVulns.textContent = String(state.vulnerabilities);
  elements.statRisks.textContent = String(state.activeRisks);
  elements.lastScanAt.textContent = state.lastScanAt || '-';
  elements.riskScoreText.textContent = String(state.activeRisks);
}

function setStatus(text, isError = false) {
  elements.systemStatus.textContent = text;
  elements.systemStatus.classList.toggle('text-red-400', isError);
  elements.systemStatus.classList.toggle('text-accent', !isError);
}

function setScanInProgress(isRunning) {
  state.scanInProgress = isRunning;

  elements.runScanButton.disabled = isRunning;
  elements.modalRunScanButton.disabled = isRunning;
  elements.stopScanButton.disabled = !isRunning;

  elements.runScanButton.classList.toggle('opacity-60', isRunning);
  elements.modalRunScanButton.classList.toggle('opacity-60', isRunning);
  elements.stopScanButton.classList.toggle('opacity-40', !isRunning);
}

function openModal() {
  elements.scanModal.classList.remove('hidden');
  elements.scanModal.classList.add('flex');
  elements.modalTargetInput.value = elements.targetInput.value.trim();
  elements.modalTargetInput.focus();
}

function closeModal() {
  elements.scanModal.classList.remove('flex');
  elements.scanModal.classList.add('hidden');
}

function sanitizeTarget(raw) {
  return (raw || '').trim();
}

function prettyErrorText(error) {
  const text = String(error?.message || error || 'Unknown error');
  return text.length > 220 ? `${text.slice(0, 220)}...` : text;
}

function updateRiskChart(riskCounts) {
  if (!elements.riskChartCanvas || typeof Chart === 'undefined') {
    return;
  }

  const data = {
    labels: ['LOW', 'MEDIUM', 'HIGH'],
    datasets: [
      {
        label: 'Risk Count',
        data: [
          Number(riskCounts?.LOW || 0),
          Number(riskCounts?.MEDIUM || 0),
          Number(riskCounts?.HIGH || 0),
        ],
        backgroundColor: ['#b9d4ff', '#ffd28f', '#ff9f9f'],
        borderColor: ['#8db6ff', '#ffba5f', '#ff7676'],
        borderWidth: 1,
      },
    ],
  };

  const options = {
    responsive: true,
    maintainAspectRatio: false,
    scales: {
      y: {
        beginAtZero: true,
      },
    },
    plugins: {
      legend: {
        display: false,
      },
    },
  };

  if (state.riskChart) {
    state.riskChart.data = data;
    state.riskChart.update();
    return;
  }

  state.riskChart = new Chart(elements.riskChartCanvas, {
    type: 'bar',
    data,
    options,
  });
}

function renderScanResult(scanPayload) {
  const summary = scanPayload?.summary || {};
  const openPorts = Number(summary.open_ports || 0);
  const vulns = Number(summary.vulnerabilities || 0);
  elements.scanResultsText.textContent = `Open ports: ${openPorts} | Vulnerabilities: ${vulns}`;
  elements.runInfoText.textContent = `Run folder: ${scanPayload?.run_dir || '-'}`;
}

function renderAnalyzeResult(analyzePayload) {
  const riskCounts = analyzePayload?.analysis?.analysis?.summary?.risk_counts || { LOW: 0, MEDIUM: 0, HIGH: 0 };
  updateRiskChart(riskCounts);

  const aiFindings = analyzePayload?.ai_output?.ai_output?.findings || [];
  elements.runInfoText.textContent = `Run folder: ${analyzePayload?.run_dir || elements.runInfoText.textContent.replace('Run folder: ', '')}`;
  if (aiFindings.length > 0) {
    const first = aiFindings[0];
    elements.aiText.textContent = `${first.explanation} Fix: ${first.fix_recommendation}`;
  } else {
    elements.aiText.textContent = 'No AI findings yet. Run scan on a target with detected vulnerabilities.';
  }
}

function renderSimulationResult(simPayload) {
  const summary = simPayload?.simulation?.simulation?.summary || {};
  elements.runInfoText.textContent = `Run folder: ${simPayload?.run_dir || '-'}`;
  elements.simulationText.textContent = (
    `Scenarios: ${summary.total_scenarios || 0} | `
    + `Peak RPM: ${summary.highest_simulated_requests_per_min || 0} | `
    + `Avg delay: ${summary.average_estimated_response_delay_ms || 0} ms`
  );
}

function renderDefenseResult(defensePayload) {
  const summary = defensePayload?.defense?.defense?.summary || {};
  elements.runInfoText.textContent = `Run folder: ${defensePayload?.run_dir || '-'}`;
  elements.simulationText.textContent = (
    `Mitigations applied (logical): rate-limit=${summary.rate_limiting_enabled_count || 0}, `
    + `ip-block=${summary.ip_blocking_enabled_count || 0}, `
    + `RPM before=${summary.average_requests_per_min_before || 0}, `
    + `after=${summary.average_requests_per_min_after || 0}`
  );
}

async function callApi(endpoint, payload = {}) {
  const response = await fetch(endpoint, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
    },
    body: JSON.stringify(payload),
  });

  const bodyText = await response.text();
  let body = {};
  if (bodyText) {
    try {
      body = JSON.parse(bodyText);
    } catch {
      body = { error: bodyText };
    }
  }

  if (!response.ok) {
    throw new Error(body.error || bodyText || `Request failed with status ${response.status}`);
  }

  return body;
}

async function runScanFlow(target) {
  const safeTarget = sanitizeTarget(target);
  if (!safeTarget) {
    elements.scanMessage.textContent = 'Please enter a target URL/IP.';
    return;
  }

  if (state.scanInProgress) {
    elements.scanMessage.textContent = 'A scan is already running.';
    return;
  }

  try {
    setScanInProgress(true);
    setStatus('Scanning');
    elements.scanMessage.textContent = `Running scan + parse for ${safeTarget}...`;

    const scanPayload = await callApi('/scan', { target: safeTarget });

    if (scanPayload?.stopped) {
      elements.scanMessage.textContent = 'Scan stopped successfully.';
      setStatus('Ready');
      return;
    }

    const vulnerabilities = Number(scanPayload?.summary?.vulnerabilities || 0);

    state.totalScans += 1;
    state.vulnerabilities += vulnerabilities;
    state.lastScanAt = new Date().toLocaleString();
    updateStatsUI();
    renderScanResult(scanPayload);

    elements.scanMessage.textContent = `Scan completed: ${vulnerabilities} vulnerabilities detected.`;
    setStatus('Ready');
  } catch (error) {
    elements.scanMessage.textContent = `Scan failed: ${prettyErrorText(error)}`;
    setStatus('API Error', true);
  } finally {
    setScanInProgress(false);
  }
}

async function stopScan() {
  if (!state.scanInProgress) {
    elements.scanMessage.textContent = 'No scan is currently running.';
    return;
  }

  try {
    const result = await callApi('/scan/stop', {});
    elements.scanMessage.textContent = result?.message || 'Stop signal sent.';
    setStatus('Stopping');
  } catch (error) {
    elements.scanMessage.textContent = `Stop request failed: ${prettyErrorText(error)}`;
    setStatus('API Error', true);
  }
}

async function runAnalyze() {
  try {
    setStatus('Analyzing');
    elements.scanMessage.textContent = 'Running analyze + compliance + AI...';
    const result = await callApi('/analyze', {});
    state.activeRisks = Number(result?.active_risks || result?.risk_count || state.activeRisks);
    updateStatsUI();
    renderAnalyzeResult(result);
    elements.scanMessage.textContent = 'Analyze completed successfully.';
    setStatus('Ready');
  } catch (error) {
    elements.scanMessage.textContent = `Analyze failed: ${prettyErrorText(error)}`;
    setStatus('API Error', true);
  }
}

async function runSimulate() {
  try {
    setStatus('Simulating');
    elements.scanMessage.textContent = 'Running safe simulation...';
    const result = await callApi('/simulate', {});
    renderSimulationResult(result);
    elements.scanMessage.textContent = 'Simulation completed safely.';
    setStatus('Ready');
  } catch (error) {
    elements.scanMessage.textContent = `Simulate failed: ${prettyErrorText(error)}`;
    setStatus('API Error', true);
  }
}

async function runDefend() {
  try {
    setStatus('Mitigating');
    elements.scanMessage.textContent = 'Applying logical mitigation...';
    const result = await callApi('/defend', {});
    renderDefenseResult(result);
    elements.scanMessage.textContent = 'Mitigation simulation completed.';
    setStatus('Ready');
  } catch (error) {
    elements.scanMessage.textContent = `Mitigate failed: ${prettyErrorText(error)}`;
    setStatus('API Error', true);
  }
}

function handleCardAction(action) {
  if (action === 'scan' || action === 'nuclei') {
    runScanFlow(elements.targetInput.value);
    return;
  }
  if (action === 'analyze') {
    runAnalyze();
  }
}

function wireEvents() {
  elements.openScanModalBtn.addEventListener('click', openModal);
  elements.closeScanModalBtn.addEventListener('click', closeModal);

  elements.scanModal.addEventListener('click', (event) => {
    if (event.target === elements.scanModal) {
      closeModal();
    }
  });

  elements.runScanButton.addEventListener('click', () => {
    runScanFlow(elements.targetInput.value);
  });
  elements.stopScanButton.addEventListener('click', stopScan);

  elements.runAnalyzeButton.addEventListener('click', runAnalyze);
  elements.runSimulateButton.addEventListener('click', runSimulate);
  elements.runDefendButton.addEventListener('click', runDefend);

  elements.modalRunScanButton.addEventListener('click', () => {
    const value = elements.modalTargetInput.value;
    elements.targetInput.value = value;
    closeModal();
    runScanFlow(value);
  });

  elements.cards.forEach((card) => {
    card.addEventListener('click', () => {
      handleCardAction(card.dataset.action);
    });
  });

  document.addEventListener('keydown', (event) => {
    if (event.key === 'Escape') {
      closeModal();
    }
  });
}

updateStatsUI();
updateRiskChart({ LOW: 0, MEDIUM: 0, HIGH: 0 });
setScanInProgress(false);
wireEvents();
