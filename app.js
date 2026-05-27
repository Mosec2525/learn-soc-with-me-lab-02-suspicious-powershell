const paths = {
  alert: "data/alerts/alert-002-suspicious-powershell.json",
  process: "data/logs/process-events.json",
  powershell: "data/logs/powershell-scriptblock-events.json",
  network: "data/logs/network-events.json",
  file: "data/logs/file-events.json",
  edr: "data/logs/edr-events.json",
  users: "data/entities/users.json",
  hosts: "data/entities/hosts.json",
  ipIntel: "data/entities/ip-intel.json",
  processTree: "data/entities/process-tree.json",
  expected: "data/answers/expected-findings.json"
};

let lab = {
  alert: null,
  logs: [],
  users: [],
  hosts: [],
  ipIntel: [],
  processTree: [],
  expected: null
};

function byId(id) {
  return document.getElementById(id);
}

async function loadJson(path) {
  const response = await fetch(path);
  if (!response.ok) {
    throw new Error(`Could not load ${path}`);
  }
  return response.json();
}

async function loadLab() {
  const [alert, process, powershell, network, file, edr, users, hosts, ipIntel, processTree, expected] = await Promise.all([
    loadJson(paths.alert),
    loadJson(paths.process),
    loadJson(paths.powershell),
    loadJson(paths.network),
    loadJson(paths.file),
    loadJson(paths.edr),
    loadJson(paths.users),
    loadJson(paths.hosts),
    loadJson(paths.ipIntel),
    loadJson(paths.processTree),
    loadJson(paths.expected)
  ]);

  lab = {
    alert,
    logs: [
      ...process.events,
      ...powershell.events,
      ...network.events,
      ...file.events,
      ...edr.events
    ].sort((a, b) => a.timestamp.localeCompare(b.timestamp)),
    users: users.users,
    hosts: hosts.hosts,
    ipIntel: ipIntel.indicators,
    processTree: processTree.nodes,
    expected
  };
}

function renderAlertQueue() {
  const alert = lab.alert;
  byId("alertQueue").innerHTML = `
    <button class="queue-item active" type="button">
      <strong>${alert.alert_id}</strong>
      <span>${alert.title}</span>
      <span>${alert.created_at}</span>
      <span>Initial severity: ${alert.initial_severity.toUpperCase()}</span>
    </button>
  `;
}

function renderCaseHeader() {
  const alert = lab.alert;
  byId("caseHeader").innerHTML = `
    <h2>${alert.title}</h2>
    <p>${alert.summary}</p>
    <div class="case-meta">
      <span class="tag high">Initial ${alert.initial_severity}</span>
      <span class="tag">${alert.environment}</span>
      <span class="tag">${alert.alert_source}</span>
      <span class="tag">${alert.status}</span>
    </div>
  `;

  byId("affectedHost").textContent = lab.expected.affected_host;
  byId("affectedUser").textContent = lab.expected.affected_user;
  byId("parentProcess").textContent = lab.expected.parent_process;
  byId("mitreSummary").textContent = lab.expected.mitre_techniques.join(", ");
}

function summarizeEvent(event) {
  if (event.event_type === "process_create") {
    return `${event.parent_image || "parent"} spawned ${event.image}: ${event.command_line || ""}`;
  }
  if (event.event_type === "script_block") {
    return event.script_block_text;
  }
  if (event.event_type === "network_connection") {
    return `${event.image} connected to ${event.destination_host}:${event.destination_port}`;
  }
  if (event.event_type === "file_create") {
    return `${event.image} created ${event.target_filename}`;
  }
  if (event.event_type === "edr_detection") {
    return `${event.rule_name}: ${event.description}`;
  }
  return event.description || event.event_type;
}

function renderTimeline() {
  const keyEvents = lab.logs.filter((event) => event.timeline === true);
  byId("timeline").innerHTML = keyEvents.map((event) => `
    <article class="timeline-item">
      <time>${event.timestamp.replace("T", " ").replace("Z", " UTC")}</time>
      <div>
        <strong>${event.event_type.replaceAll("_", " ")}</strong>
        <p>${summarizeEvent(event)}</p>
      </div>
    </article>
  `).join("");
}

function renderProcessTree() {
  byId("processTree").innerHTML = lab.processTree.map((node) => `
    <article class="process-node ${node.parent_process_id ? "child" : ""} ${node.suspicious ? "suspicious" : ""}">
      <h3>${node.image}</h3>
      <p>PID ${node.process_id}${node.parent_process_id ? `, parent PID ${node.parent_process_id}` : ""} | User ${node.user} | Host ${node.host}</p>
      <code>${node.command_line}</code>
    </article>
  `).join("");
}

function renderLogs(filter = "all") {
  const filtered = lab.logs.filter((event) => filter === "all" || event.category === filter);
  byId("logTable").innerHTML = filtered.map((event) => `
    <tr>
      <td>${event.timestamp.replace("T", " ").replace("Z", "")}</td>
      <td>${event.source}</td>
      <td>${event.host || "-"}</td>
      <td>${event.user || "-"}</td>
      <td>${event.event_type.replaceAll("_", " ")}</td>
      <td><code>${summarizeEvent(event)}</code></td>
    </tr>
  `).join("");
}

function renderEntities() {
  const users = lab.users.map((user) => `
    <article class="entity-card">
      <h3>${user.username}</h3>
      <dl>
        <dt>Name</dt><dd>${user.display_name}</dd>
        <dt>Department</dt><dd>${user.department}</dd>
        <dt>Role</dt><dd>${user.role}</dd>
        <dt>Risk Note</dt><dd>${user.risk_note}</dd>
      </dl>
    </article>
  `).join("");

  const hosts = lab.hosts.map((host) => `
    <article class="entity-card">
      <h3>${host.hostname}</h3>
      <dl>
        <dt>Type</dt><dd>${host.type}</dd>
        <dt>Owner</dt><dd>${host.owner}</dd>
        <dt>OS</dt><dd>${host.os}</dd>
        <dt>EDR</dt><dd>${host.edr_status}</dd>
      </dl>
    </article>
  `).join("");

  const ips = lab.ipIntel.map((ip) => `
    <article class="entity-card">
      <h3>${ip.indicator}</h3>
      <dl>
        <dt>Type</dt><dd>${ip.type}</dd>
        <dt>Reputation</dt><dd>${ip.reputation}</dd>
        <dt>Purpose</dt><dd>${ip.purpose}</dd>
        <dt>Note</dt><dd>${ip.note}</dd>
      </dl>
    </article>
  `).join("");

  byId("entities").innerHTML = users + hosts + ips;
}

function renderDetections() {
  const expected = lab.expected;
  byId("detectionDetails").innerHTML = `
    <article class="detection-card">
      <h3>Detection Summary</h3>
      <dl>
        <dt>Logic</dt><dd>${lab.alert.detection_logic}</dd>
        <dt>Threshold</dt><dd>${lab.alert.threshold}</dd>
        <dt>Time Window</dt><dd>${lab.alert.time_window}</dd>
        <dt>False Positives</dt><dd>${lab.alert.false_positive_notes.join("; ")}</dd>
      </dl>
    </article>
    <article class="detection-card">
      <h3>Expected Mapping</h3>
      <dl>
        <dt>Verdict</dt><dd>${expected.verdict.replaceAll("_", " ")}</dd>
        <dt>Severity</dt><dd>${expected.severity}</dd>
        <dt>Primary Technique</dt><dd>${expected.primary_mitre}</dd>
        <dt>Related Techniques</dt><dd>${expected.mitre_techniques.filter((id) => id !== expected.primary_mitre).join(", ")}</dd>
      </dl>
    </article>
  `;
}

function setupTabs() {
  document.querySelectorAll(".tab").forEach((button) => {
    button.addEventListener("click", () => {
      document.querySelectorAll(".tab").forEach((tab) => tab.classList.remove("active"));
      document.querySelectorAll(".tab-panel").forEach((panel) => panel.classList.remove("active"));
      button.classList.add("active");
      byId(`${button.dataset.tab}Panel`).classList.add("active");
    });
  });
}

function setupFilters() {
  document.querySelectorAll(".filter").forEach((button) => {
    button.addEventListener("click", () => {
      document.querySelectorAll(".filter").forEach((filter) => filter.classList.remove("active"));
      button.classList.add("active");
      renderLogs(button.dataset.filter);
    });
  });
}

function normalize(value) {
  return value.trim().toLowerCase();
}

function addFeedback(message, pass) {
  const item = document.createElement("div");
  item.className = `feedback-item ${pass ? "pass" : "fail"}`;
  item.textContent = message;
  byId("feedback").appendChild(item);
}

function setupForm() {
  byId("triageForm").addEventListener("submit", (event) => {
    event.preventDefault();
    byId("feedback").innerHTML = "";

    const expected = lab.expected;
    const checks = [
      {
        pass: byId("verdict").value === expected.verdict,
        passText: "Verdict is correct.",
        failText: "Verdict needs another look. The full chain shows malicious execution, not just suspicious activity."
      },
      {
        pass: byId("severity").value === expected.severity,
        passText: "Severity matches the expected triage.",
        failText: "Severity is not quite right. Office-spawned hidden encoded PowerShell with download behavior should be high severity."
      },
      {
        pass: normalize(byId("answerHost").value) === expected.affected_host.toLowerCase(),
        passText: "Affected host is correct.",
        failText: `Affected host should be ${expected.affected_host}.`
      },
      {
        pass: normalize(byId("answerUser").value) === expected.affected_user.toLowerCase(),
        passText: "Affected user is correct.",
        failText: `Affected user should be ${expected.affected_user}.`
      },
      {
        pass: normalize(byId("answerParent").value) === expected.parent_process.toLowerCase(),
        passText: "Parent process is correct.",
        failText: `Suspicious parent process should be ${expected.parent_process}.`
      },
      {
        pass: normalize(byId("answerChild").value) === expected.child_process.toLowerCase(),
        passText: "Child process is correct.",
        failText: `Suspicious child process should be ${expected.child_process}.`
      },
      {
        pass: byId("mitreTechnique").value === expected.primary_mitre,
        passText: "Primary MITRE technique is correct.",
        failText: `Primary MITRE technique should be ${expected.primary_mitre}.`
      },
      {
        pass: byId("notes").value.trim().length >= 100,
        passText: "Evidence notes are detailed enough for a first report.",
        failText: "Add more evidence notes. Mention Office parent process, hidden encoded PowerShell, external connection, temp file creation, and EDR detection."
      }
    ];

    checks.forEach((check) => addFeedback(check.pass ? check.passText : check.failText, check.pass));
  });
}

function renderAll() {
  renderAlertQueue();
  renderCaseHeader();
  renderTimeline();
  renderProcessTree();
  renderLogs();
  renderEntities();
  renderDetections();
}

async function init() {
  try {
    await loadLab();
    renderAll();
    setupTabs();
    setupFilters();
    setupForm();
  } catch (error) {
    document.body.innerHTML = `
      <main class="load-error">
        <h1>Lab data could not be loaded</h1>
        <p>${error.message}</p>
        <p>Run a local server from this folder with <code>python -m http.server 8000</code>, then open <code>http://localhost:8000</code>.</p>
      </main>
    `;
  }
}

init();
