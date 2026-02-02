const runBtn = document.getElementById('runAnalysisBtn');
const btnLoader = document.getElementById('btnLoader');
const btnText = document.querySelector('.btn-text');
const systemStatus = document.getElementById('systemStatus');
const processTimeEl = document.getElementById('processTime');
const totalAlertsEl = document.getElementById('totalAlerts');
const topIPsList = document.getElementById('topIPsList');
const alertsFeed = document.getElementById('alertsFeed');

runBtn.addEventListener('click', async () => {
    // 1. UI State: Loading
    setLoading(true);

    const startTime = performance.now();

    try {
        const response = await fetch('/api/run-analysis');
        const data = await response.json();

        const endTime = performance.now();
        const duration = (endTime - startTime).toFixed(0);
        processTimeEl.textContent = `${duration}ms`;

        if (data.error) throw new Error(data.error);

        renderDashboard(data);
    } catch (err) {
        alert("Error running analysis: " + err.message);
    } finally {
        setLoading(false);
    }
});

function setLoading(isLoading) {
    if (isLoading) {
        runBtn.disabled = true;
        btnLoader.style.display = 'block';
        btnText.textContent = 'Processing...';
        systemStatus.innerHTML = '<span class="dot"></span> Running Analysis...';
        systemStatus.classList.add('active');
    } else {
        runBtn.disabled = false;
        btnLoader.style.display = 'none';
        btnText.textContent = 'Run Security Scan';
        systemStatus.innerHTML = '<span class="dot"></span> Monitoring Active';
        systemStatus.classList.add('active'); // active green state
    }
}

function renderDashboard(data) {
    // 1. Render Stats
    totalAlertsEl.textContent = data.alerts.length;

    // 2. Render Top IPs
    renderTopIPs(data.topIPs);

    // 3. Render Alerts
    renderAlerts(data.alerts);
}

function renderTopIPs(ips) {
    if (!ips || ips.length === 0) {
        topIPsList.innerHTML = '<div class="empty-state">No data found</div>';
        return;
    }

    const maxCount = Math.max(...ips.map(ip => ip.count));

    topIPsList.innerHTML = ips.map(ip => {
        const percentage = (ip.count / maxCount) * 100;
        return `
            <div class="ip-row" title="${ip.count} Requests">
                <span class="ip-addr">${ip.ip}</span>
                <div class="ip-bar-container">
                    <div class="ip-bar" style="width: ${percentage}%"></div>
                </div>
                <span class="ip-count">${ip.count}</span>
            </div>
        `;
    }).join('');
}

function renderAlerts(alerts) {
    if (!alerts || alerts.length === 0) {
        alertsFeed.innerHTML = '<div class="empty-state">No threats detected. System Safe.</div>';
        return;
    }

    // Limit to last 50 alerts only to prevent DOM lag
    const recentAlerts = alerts.slice(-50).reverse(); // Show newest first

    alertsFeed.innerHTML = recentAlerts.map(alert => `
        <div class="alert-item">
            <div class="alert-header">
                <span class="alert-ip">${alert.ip}</span>
                <span class="alert-time">${alert.timestamp}</span>
            </div>
            <div class="alert-msg">
                Brute-force pattern detected: Excessive login attempts exceeded threshold.
            </div>
        </div>
    `).join('');
}
