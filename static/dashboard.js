const MAX_POINTS = 20;

const sysCtx = document.getElementById("sysChart").getContext("2d");
const sysChart = new Chart(sysCtx, {
    type: "line",
    data: {
        labels: [],
        datasets: [
            {
                label: "CPU %",
                data: [],
                borderColor: "#4f8cff",
                backgroundColor: "rgba(79, 140, 255, 0.12)",
                tension: 0.3,
                fill: true
            },
            {
                label: "RAM %",
                data: [],
                borderColor: "#22c55e",
                backgroundColor: "rgba(34, 197, 94, 0.08)",
                tension: 0.3,
                fill: true
            }
        ]
    },
    options: {
        responsive: true,
        maintainAspectRatio: false,
        scales: {
            y: { min: 0, max: 100, grid: { color: "#262a36" } },
            x: { grid: { display: false } }
        },
        plugins: { legend: { labels: { color: "#e6e8ef" } } }
    }
});

const ioCtx = document.getElementById("ioChart").getContext("2d");
const ioChart = new Chart(ioCtx, {
    type: "line",
    data: {
        labels: [],
        datasets: [
            {
                label: "Disk I/O (KB/s)",
                data: [],
                borderColor: "#f59e0b",
                backgroundColor: "rgba(245, 158, 11, 0.12)",
                tension: 0.3,
                fill: true
            }
        ]
    },
    options: {
        responsive: true,
        maintainAspectRatio: false,
        scales: {
            y: { beginAtZero: true, grid: { color: "#262a36" } },
            x: { grid: { display: false } }
        },
        plugins: { legend: { labels: { color: "#e6e8ef" } } }
    }
});

function showToast(message) {
    const toast = document.getElementById("toast");
    toast.textContent = message;
    toast.classList.remove("hidden");
    setTimeout(() => toast.classList.add("hidden"), 3500);
}

async function fetchMode() {
    try {
        const res = await fetch("/api/mode");
        const data = await res.json();
        document.getElementById("mode-select").value = data.mode;
        document.getElementById("auto-action-select").value = data.auto_action;
        document.getElementById("current-mode-badge").textContent = data.mode.toUpperCase();
        document.getElementById("current-auto-action").textContent = `(Auto Action: ${data.auto_action.toUpperCase()})`;
    } catch (err) {
        console.error("Mode fetch error:", err);
    }
}

async function updateResponseMode() {
    const mode = document.getElementById("mode-select").value;
    const autoAction = document.getElementById("auto-action-select").value;
    try {
        const res = await fetch("/api/mode", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ mode, auto_action: autoAction })
        });
        const data = await res.json();
        showToast(`Response mode set to ${data.mode.toUpperCase()} (${data.auto_action.toUpperCase()})`);
        fetchMode();
    } catch (err) {
        showToast("Failed to update response mode");
    }
}

async function fetchMetrics() {
    try {
        const res = await fetch("/api/metrics");
        const data = await res.json();

        document.getElementById("cpu-val").textContent = `${data.cpu}%`;
        document.getElementById("ram-val").textContent = `${data.ram}%`;
        document.getElementById("io-val").textContent = `${data.io_total_kb} KB/s`;

        sysChart.data.labels.push(data.timestamp);
        sysChart.data.datasets[0].data.push(data.cpu);
        sysChart.data.datasets[1].data.push(data.ram);

        ioChart.data.labels.push(data.timestamp);
        ioChart.data.datasets[0].data.push(data.io_total_kb);

        if (sysChart.data.labels.length > MAX_POINTS) {
            sysChart.data.labels.shift();
            sysChart.data.datasets[0].data.shift();
            sysChart.data.datasets[1].data.shift();
            ioChart.data.labels.shift();
            ioChart.data.datasets[0].data.shift();
        }

        sysChart.update();
        ioChart.update();
    } catch (err) {
        console.error("Metrics error:", err);
    }
}

async function fetchAlerts() {
    try {
        const res = await fetch("/api/alerts");
        const alerts = await res.json();

        const openCount = alerts.filter(a => a.status === "OPEN").length;
        document.getElementById("alert-count").textContent = openCount;

        const tbody = document.getElementById("alerts-body");
        tbody.innerHTML = alerts.map(alert => `
            <tr>
                <td>${alert.timestamp}</td>
                <td><strong>${alert.rule}</strong></td>
                <td><span class="badge badge-${alert.severity.toLowerCase()}">${alert.severity}</span></td>
                <td>${alert.pid ?? "—"}</td>
                <td>${alert.message}</td>
                <td><span class="badge badge-${alert.status.toLowerCase()}">${alert.status}</span></td>
                <td>
                    ${alert.pid ? `
                        <div class="btn-group">
                            <button class="btn btn-suspend" onclick="controlProcess(${alert.pid}, 'suspend')">Suspend</button>
                            <button class="btn btn-resume" onclick="controlProcess(${alert.pid}, 'resume')">Resume</button>
                            <button class="btn btn-kill" onclick="controlProcess(${alert.pid}, 'kill')">Kill</button>
                        </div>
                    ` : `<span class="subtext">No PID</span>`}
                </td>
            </tr>
        `).join("");
    } catch (err) {
        console.error("Alerts error:", err);
    }
}

async function fetchProcesses() {
    try {
        const res = await fetch("/api/processes");
        const procs = await res.json();

        const tbody = document.getElementById("processes-body");
        tbody.innerHTML = procs.map(p => `
            <tr>
                <td>${p.pid}</td>
                <td>${p.name}</td>
                <td>${p.cpu}%</td>
                <td>${p.memory}%</td>
                <td>${p.status}</td>
                <td>
                    <div class="btn-group">
                        <button class="btn btn-suspend" onclick="controlProcess(${p.pid}, 'suspend')">Suspend</button>
                        <button class="btn btn-kill" onclick="controlProcess(${p.pid}, 'kill')">Kill</button>
                    </div>
                </td>
            </tr>
        `).join("");
    } catch (err) {
        console.error("Processes error:", err);
    }
}

async function fetchActions() {
    try {
        const res = await fetch("/api/actions");
        const logs = await res.json();

        const ul = document.getElementById("action-log");
        if (logs.length === 0) return;

        ul.innerHTML = logs.map(l => `
            <li>
                <strong>[${l.timestamp}]</strong> ${l.action} on PID <strong>${l.pid}</strong> (${l.mode})
            </li>
        `).join("");
    } catch (err) {
        console.error("Action log error:", err);
    }
}

async function controlProcess(pid, action) {
    if (action === "kill" && !confirm(`Terminate process PID ${pid}?`)) return;

    try {
        const res = await fetch(`/api/process/${pid}/${action}`, { method: "POST" });
        const result = await res.json();
        showToast(result.message);
        fetchAlerts();
        fetchProcesses();
        fetchActions();
    } catch (err) {
        showToast(`Error executing ${action} on PID ${pid}`);
    }
}

fetchMode();
fetchMetrics();
fetchAlerts();
fetchProcesses();
setInterval(fetchMetrics, 2000);
setInterval(fetchAlerts, 3000);
setInterval(fetchProcesses, 4000);
