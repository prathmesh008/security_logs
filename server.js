const express = require('express');
const { exec } = require('child_process');
const path = require('path');
const app = express();
const PORT = 3000;

// Serve static files (HTML, CSS, JS)
app.use(express.static('public'));

app.get('/api/run-analysis', (req, res) => {
    // 1. Generate fresh logs (Optional, confirms new data)
    // 2. Run the C++ Tool

    console.log("Generating logs...");
    exec('python3 generate_logs.py', (err, stdout, stderr) => {
        if (err) {
            return res.status(500).json({ error: "Failed to generate logs" });
        }

        console.log("Running C++ Monitor...");
        exec('./log_monitor', (err, stdout, stderr) => {
            if (err) {
                return res.status(500).json({ error: "Failed to run C++ monitor. Make sure it's compiled!" });
            }

            // Parse the Raw Text Output from C++ into JSON
            const parsedData = parseCppOutput(stdout);
            res.json(parsedData);
        });
    });
});

/**
 * Parses the raw text output from the C++ program into structured JSON
 */
function parseCppOutput(rawOutput) {
    const lines = rawOutput.split('\n');
    const alerts = [];
    const topIPs = [];

    let parsintTopIPs = false;

    lines.forEach(line => {
        // Parse Alerts
        // Format: [ALERT] Potential Security Threat detected from IP: 192.168.1.100 at ...
        if (line.includes('[ALERT]')) {
            const parts = line.split(' ');
            // Simple extraction logic
            const ipIndex = parts.indexOf('IP:') + 1;
            const timeIndex = parts.indexOf('at') + 1;

            if (ipIndex > 0 && timeIndex > 0) {
                alerts.push({
                    ip: parts[ipIndex],
                    timestamp: parts[timeIndex],
                    message: line
                });
            }
        }

        // Parse Top IPs Section
        if (line.includes('--- Analysis Results ---')) {
            parsintTopIPs = true;
        }

        if (parsintTopIPs && line.includes('IP:')) {
            // Format: IP: 192.168.1.100   | Requests: 850
            const parts = line.split('|');
            if (parts.length === 2) {
                const ipPart = parts[0].replace('IP:', '').trim();
                const reqPart = parts[1].replace('Requests:', '').trim();
                topIPs.push({
                    ip: ipPart,
                    count: parseInt(reqPart)
                });
            }
        }
    });

    return { alerts, topIPs };
}

app.listen(PORT, () => {
    console.log(`Security Monitor Dashboard running at http://localhost:${PORT}`);
});
