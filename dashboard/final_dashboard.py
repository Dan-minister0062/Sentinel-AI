#!/usr/bin/env python3
"""
SENTINEL AI - COMPLETE SECURITY DASHBOARD
"""
from flask import Flask, jsonify, render_template_string, request, send_file
from flask_cors import CORS
from flask_socketio import SocketIO
from datetime import datetime, timedelta
import psycopg2
import psycopg2.extras
import json
import csv
import threading
import time
from io import StringIO, BytesIO

app = Flask(__name__)
app.config['SECRET_KEY'] = 'sentinel-secret-key-2024'
CORS(app)
socketio = SocketIO(app, cors_allowed_origins="*", ping_timeout=60, ping_interval=25)

DB_CONFIG = {
    'host': 'localhost',
    'database': 'sentinel_main',
    'user': 'postgres',
    'password': 'sentinel_admin_2024'
}

def get_db_connection():
    try:
        return psycopg2.connect(**DB_CONFIG)
    except Exception as e:
        print(f"Database error: {e}")
        return None

def init_database():
    conn = get_db_connection()
    if not conn: return
    cur = conn.cursor()
    cur.execute("""
        CREATE TABLE IF NOT EXISTS alerts (
            id SERIAL PRIMARY KEY,
            timestamp TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP,
            rule_name VARCHAR(255), rule_level INTEGER, severity VARCHAR(20),
            src_ip VARCHAR(45), dst_ip VARCHAR(45), src_port INTEGER, dst_port INTEGER,
            protocol VARCHAR(10), full_log TEXT, status VARCHAR(20) DEFAULT 'pending',
            ai_analysis JSONB, created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP,
            updated_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP
        )
    """)
    cur.execute("""
        CREATE TABLE IF NOT EXISTS audit_log (
            id SERIAL PRIMARY KEY, action VARCHAR(50), entity_type VARCHAR(50),
            entity_id VARCHAR(100), details JSONB,
            created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP
        )
    """)
    conn.commit(); cur.close(); conn.close()
    print("✅ Database initialized successfully")

init_database()
last_alert_id = 0

def check_for_new_alerts():
    global last_alert_id
    conn = get_db_connection()
    if conn:
        cur = conn.cursor()
        cur.execute("SELECT COALESCE(MAX(id), 0) FROM alerts")
        last_alert_id = cur.fetchone()[0]
        cur.close(); conn.close()
    
    while True:
        try:
            conn = get_db_connection()
            if conn:
                cur = conn.cursor()
                cur.execute("SELECT id, rule_name, severity, src_ip, timestamp, full_log, status FROM alerts ORDER BY id DESC LIMIT 1")
                row = cur.fetchone()
                cur.close(); conn.close()
                
                if row and row[0] > last_alert_id:
                    last_alert_id = row[0]
                    alert_data = {
                        'id': row[0], 'rule_name': row[1], 'severity': row[2],
                        'src_ip': row[3], 'timestamp': row[4].isoformat() if row[4] else None,
                        'full_log': (row[5] or '')[:200], 'status': row[6] or 'pending',
                        'message': f"🚨 NEW {row[2]} ALERT: {row[1]} from {row[3]}"
                    }
                    socketio.emit('new_alert', alert_data)
                    print(f"[!] New alert: {row[1]} ({row[2]})")
        except Exception as e:
            pass
        time.sleep(2)

threading.Thread(target=check_for_new_alerts, daemon=True).start()
print("[✓] Real-time monitoring started")

DASHBOARD_HTML = '''
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>SENTINEL AI - Security Dashboard</title>
    <script src="https://cdn.socket.io/4.5.0/socket.io.min.js"></script>
    <script src="https://cdn.jsdelivr.net/npm/chart.js"></script>
    <link href="https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700&display=swap" rel="stylesheet">
    <style>
        * { margin: 0; padding: 0; box-sizing: border-box; }
        body { font-family: 'Inter', sans-serif; background: linear-gradient(135deg, #0f0c29 0%, #302b63 50%, #24243e 100%); min-height: 100vh; color: #ffffff; padding: 20px; }
        .container { max-width: 1400px; margin: 0 auto; }
        .header { background: rgba(15, 20, 45, 0.7); backdrop-filter: blur(10px); border-radius: 20px; padding: 20px 30px; margin-bottom: 25px; border: 1px solid rgba(79, 70, 229, 0.3); display: flex; justify-content: space-between; align-items: center; flex-wrap: wrap; gap: 15px; }
        .logo h1 { font-size: 1.8rem; background: linear-gradient(135deg, #ffffff, #818cf8); -webkit-background-clip: text; background-clip: text; color: transparent; }
        .logo p { color: #a0aec0; font-size: 0.85rem; }
        .controls { display: flex; gap: 10px; flex-wrap: wrap; align-items: center; }
        .btn { background: rgba(79, 70, 229, 0.8); border: none; padding: 10px 20px; border-radius: 10px; color: white; cursor: pointer; font-size: 14px; transition: all 0.3s; }
        .btn:hover { background: #4f46e5; transform: translateY(-2px); }
        .btn-success { background: rgba(16, 185, 129, 0.8); } .btn-success:hover { background: #059669; }
        .btn-warning { background: rgba(245, 158, 11, 0.8); } .btn-warning:hover { background: #d97706; }
        .btn-danger { background: rgba(239, 68, 68, 0.8); } .btn-danger:hover { background: #dc2626; }
        .btn-info { background: rgba(14, 165, 233, 0.8); } .btn-info:hover { background: #0284c7; }
        .live-badge { display: flex; align-items: center; gap: 10px; background: rgba(0,0,0,0.3); padding: 8px 15px; border-radius: 20px; }
        .live-dot { width: 10px; height: 10px; background: #10b981; border-radius: 50%; animation: pulse 2s infinite; }
        @keyframes pulse { 0%, 100% { opacity: 1; transform: scale(1); } 50% { opacity: 0.5; transform: scale(1.2); } }
        .notification { position: fixed; top: 20px; right: 20px; min-width: 350px; background: linear-gradient(135deg, #ef4444, #dc2626); color: white; padding: 15px 20px; border-radius: 12px; z-index: 1000; display: none; animation: slideIn 0.5s ease; box-shadow: 0 10px 40px rgba(0,0,0,0.3); border-left: 5px solid #ffffff; }
        @keyframes slideIn { from { transform: translateX(100%); opacity: 0; } to { transform: translateX(0); opacity: 1; } }
        @keyframes slideOut { from { transform: translateX(0); opacity: 1; } to { transform: translateX(100%); opacity: 0; } }
        .stats-grid { display: grid; grid-template-columns: repeat(6, 1fr); gap: 20px; margin-bottom: 25px; }
        .stat-card { background: rgba(15, 20, 45, 0.7); backdrop-filter: blur(10px); border-radius: 16px; padding: 20px; border: 1px solid rgba(79, 70, 229, 0.3); transition: all 0.3s; cursor: pointer; text-align: center; }
        .stat-card:hover { transform: translateY(-5px); border-color: #4f46e5; background: rgba(79, 70, 229, 0.2); }
        .stat-card h4 { color: #a0aec0; font-size: 0.75rem; margin-bottom: 10px; text-transform: uppercase; letter-spacing: 1px; }
        .stat-value { font-size: 2rem; font-weight: bold; }
        .stat-critical { color: #ef4444; } .stat-high { color: #f59e0b; } .stat-medium { color: #eab308; } .stat-low { color: #10b981; }
        .charts-section { display: grid; grid-template-columns: repeat(2, 1fr); gap: 20px; margin-bottom: 25px; }
        .chart-card { background: rgba(15, 20, 45, 0.7); backdrop-filter: blur(10px); border-radius: 16px; padding: 20px; border: 1px solid rgba(79, 70, 229, 0.3); }
        .chart-card h3 { margin-bottom: 15px; font-size: 1rem; }
        canvas { max-height: 250px; width: 100% !important; }
        .filter-bar { background: rgba(15, 20, 45, 0.7); backdrop-filter: blur(10px); border-radius: 16px; padding: 15px 20px; margin-bottom: 20px; display: flex; gap: 15px; flex-wrap: wrap; align-items: center; }
        .filter-group { display: flex; align-items: center; gap: 8px; }
        .filter-group label { color: #a0aec0; font-size: 0.85rem; }
        select, input { background: rgba(0,0,0,0.3); border: 1px solid rgba(79, 70, 229, 0.3); padding: 8px 12px; border-radius: 8px; color: white; font-size: 0.85rem; }
        .alerts-section { background: rgba(15, 20, 45, 0.7); backdrop-filter: blur(10px); border-radius: 16px; padding: 20px; border: 1px solid rgba(79, 70, 229, 0.3); }
        .alerts-header { display: flex; justify-content: space-between; align-items: center; margin-bottom: 20px; flex-wrap: wrap; gap: 15px; }
        .alert-table { width: 100%; border-collapse: collapse; }
        .alert-table th { text-align: left; padding: 12px; color: #a0aec0; border-bottom: 1px solid rgba(79, 70, 229, 0.3); font-weight: 500; }
        .alert-table td { padding: 12px; border-bottom: 1px solid rgba(79, 70, 229, 0.15); }
        .alert-row { cursor: pointer; transition: background 0.3s; }
        .alert-row:hover { background: rgba(79, 70, 229, 0.2); }
        .severity-badge { display: inline-block; padding: 4px 12px; border-radius: 20px; font-size: 0.7rem; font-weight: bold; }
        .severity-critical { background: #ef4444; } .severity-high { background: #f59e0b; } .severity-medium { background: #eab308; color: #000; } .severity-low { background: #10b981; }
        .status-badge { display: inline-block; padding: 4px 12px; border-radius: 20px; font-size: 0.7rem; font-weight: bold; }
        .status-pending { background: #ef4444; } .status-detected { background: #f59e0b; } .status-resolved { background: #10b981; }
        .modal { display: none; position: fixed; top: 0; left: 0; width: 100%; height: 100%; background: rgba(0,0,0,0.95); z-index: 1000; justify-content: center; align-items: center; }
        .modal-content { background: linear-gradient(135deg, #1a1f3a, #0a0e27); border-radius: 20px; padding: 30px; max-width: 800px; width: 90%; max-height: 85%; overflow-y: auto; border: 1px solid #4f46e5; }
        .modal-header { display: flex; justify-content: space-between; align-items: center; margin-bottom: 20px; border-bottom: 1px solid rgba(79,70,229,0.3); padding-bottom: 15px; }
        .close-modal { background: none; border: none; color: white; font-size: 28px; cursor: pointer; }
        .detail-section { background: rgba(0,0,0,0.3); border-radius: 12px; padding: 15px; margin-bottom: 15px; }
        .detail-label { font-size: 11px; text-transform: uppercase; letter-spacing: 1px; color: #4f46e5; margin-bottom: 5px; }
        .detail-value { font-size: 14px; color: #ffffff; word-break: break-all; }
        .full-log { background: #0a0e27; padding: 15px; border-radius: 8px; font-family: monospace; font-size: 11px; overflow-x: auto; white-space: pre-wrap; max-height: 200px; }
        .loading { text-align: center; padding: 40px; color: #a0aec0; }
        @keyframes highlight { 0%, 100% { background: rgba(15, 20, 45, 0.7); } 50% { background: rgba(239, 68, 68, 0.3); } }
        .highlight { animation: highlight 1s ease; }
        @media (max-width: 1200px) { .stats-grid { grid-template-columns: repeat(3, 1fr); } }
        @media (max-width: 768px) { .charts-section { grid-template-columns: 1fr; } .stats-grid { grid-template-columns: repeat(2, 1fr); } .notification { min-width: 280px; font-size: 12px; } }
    </style>
</head>
<body>
    <div class="container">
        <div class="header">
            <div class="logo">
                <h1>🛡️ SENTINEL AI</h1>
                <p>AI-Powered Security Orchestration Platform | Real-Time Monitoring</p>
            </div>
            <div class="controls">
                <div class="live-badge">
                    <div class="live-dot"></div>
                    <span id="liveTime">LIVE</span>
                </div>
                <button class="btn" onclick="refreshAll()">🔄 Refresh</button>
                <button class="btn btn-info" onclick="showAllAttacksDetails()">🌐 Network Map</button>
                <button class="btn btn-success" onclick="exportCSV()">📊 Export CSV</button>
                <button class="btn btn-danger" onclick="clearAllAlerts()">🗑️ Clear Data</button>
            </div>
        </div>
        
        <div class="stats-grid">
            <div class="stat-card" onclick="filterBySeverity('all')"><h4>📊 TOTAL ALERTS</h4><div class="stat-value" id="totalAlerts">-</div></div>
            <div class="stat-card" onclick="filterBySeverity('Critical')"><h4>🔴 CRITICAL</h4><div class="stat-value stat-critical" id="critical">-</div></div>
            <div class="stat-card" onclick="filterBySeverity('High')"><h4>🟠 HIGH</h4><div class="stat-value stat-high" id="high">-</div></div>
            <div class="stat-card" onclick="filterBySeverity('Medium')"><h4>🟡 MEDIUM</h4><div class="stat-value stat-medium" id="medium">-</div></div>
            <div class="stat-card" onclick="filterBySeverity('Low')"><h4>🟢 LOW</h4><div class="stat-value stat-low" id="low">-</div></div>
            <div class="stat-card"><h4>⚡ AUTO RESPONSES</h4><div class="stat-value" id="autoResponses">-</div></div>
        </div>
        
        <div class="charts-section">
            <div class="chart-card"><h3>📈 Alerts Timeline (Last 7 Days)</h3><canvas id="timelineChart"></canvas></div>
            <div class="chart-card"><h3>🎯 Top Attack Sources</h3><canvas id="attackersChart"></canvas></div>
        </div>
        
        <div class="filter-bar">
            <div class="filter-group"><label>Severity:</label><select id="severityFilter" onchange="loadAlerts()"><option value="all">All</option><option value="Critical">Critical</option><option value="High">High</option><option value="Medium">Medium</option><option value="Low">Low</option></select></div>
            <div class="filter-group"><label>Status:</label><select id="statusFilter" onchange="loadAlerts()"><option value="all">All</option><option value="pending">Pending</option><option value="detected">Detected</option><option value="resolved">Resolved</option></select></div>
            <div class="filter-group"><label>Date From:</label><input type="date" id="dateFrom" onchange="loadAlerts()"></div>
            <div class="filter-group"><label>Date To:</label><input type="date" id="dateTo" onchange="loadAlerts()"></div>
            <div class="filter-group"><label>Source IP:</label><input type="text" id="ipFilter" placeholder="IP address" onkeyup="loadAlerts()"></div>
            <button class="btn" onclick="clearFilters()">Clear Filters</button>
        </div>
        
        <div class="alerts-section">
            <div class="alerts-header"><h2>📋 Recent Security Alerts</h2><span id="alertCount" style="color: #a0aec0;">Loading...</span></div>
            <div style="overflow-x: auto;">
                <table class="alert-table">
                    <thead><tr><th>Time</th><th>Severity</th><th>Rule Name</th><th>Source IP</th><th>Status</th><th>Action</th></tr></thead>
                    <tbody id="alertsTableBody"><tr><td colspan="6" class="loading">Loading alerts...</td></tr></tbody>
                </table>
            </div>
        </div>
    </div>
    
    <div id="notification" class="notification"><div style="display: flex; align-items: center; gap: 10px;"><span style="font-size: 20px;">🚨</span><span id="notificationMsg"></span></div></div>
    
    <!-- Modal for Single Alert -->
    <div id="alertModal" class="modal">
        <div class="modal-content">
            <div class="modal-header"><h2>🔍 Alert Details</h2><button class="close-modal" onclick="closeModal()">&times;</button></div>
            <div id="modalBody">Loading...</div>
            <div style="margin-top: 20px; text-align: right; display: flex; gap: 10px; justify-content: flex-end;">
                <button class="btn btn-warning" id="modalDetectBtn" onclick="modalDetect()" style="display:none">🔍 Mark as Detected</button>
                <button class="btn btn-success" id="modalResolveBtn" onclick="modalResolve()" style="display:none">✅ Mark as Resolved</button>
            </div>
        </div>
    </div>

    <!-- Modal for Network Map (All Attacks) -->
    <div id="networkModal" class="modal">
        <div class="modal-content" style="max-width: 1000px;">
            <div class="modal-header"><h2>🌐 All Network Attacks</h2><button class="close-modal" onclick="closeNetworkModal()">&times;</button></div>
            <div id="networkModalBody" style="max-height: 60vh; overflow-y: auto;">
                <table class="alert-table" style="width: 100%; font-size: 13px;">
                    <thead>
                        <tr>
                            <th>Time</th>
                            <th>Rule</th>
                            <th>Source IP</th>
                            <th>Dest IP</th>
                            <th>Ports (Src→Dst)</th>
                            <th>Protocol</th>
                        </tr>
                    </thead>
                    <tbody id="networkTableBody">
                        <tr><td colspan="6" class="loading">Loading...</td></tr>
                    </tbody>
                </table>
            </div>
        </div>
    </div>
    
    <script>
        let timelineChart, attackersChart;
        let socket = io();
        let currentAlertId = null;
        
        socket.on('connect', function() { console.log('✅ WebSocket connected'); });
        
        socket.on('new_alert', function(data) {
            const notification = document.getElementById('notification');
            document.getElementById('notificationMsg').innerHTML = data.message;
            notification.style.display = 'block';
            notification.style.animation = 'slideIn 0.5s ease';
            setTimeout(() => { notification.style.animation = 'slideOut 0.5s ease'; setTimeout(() => { notification.style.display = 'none'; }, 500); }, 5000);
            document.querySelector('.alerts-section').classList.add('highlight');
            setTimeout(() => { document.querySelector('.alerts-section').classList.remove('highlight'); }, 1000);
            refreshAll();
        });
        
        // FIXED: Syncs with Server Time instead of just local time
        
	        function updateLiveTime() {
            const now = new Date();
            // Using undefined forces the browser to use your Windows system's locale settings (like 24-hour time)
            document.getElementById('liveTime').innerHTML = `LIVE | ${now.toLocaleTimeString(undefined, { hour12: false })}`;
        }
	async function refreshAll() { await Promise.all([loadStats(), loadAlerts(), loadCharts()]); }
        
        async function loadStats() {
            try {
                const res = await fetch('/api/stats');
                const stats = await res.json();
                document.getElementById('totalAlerts').textContent = stats.total_alerts || 0;
                document.getElementById('critical').textContent = stats.critical || 0;
                document.getElementById('high').textContent = stats.high || 0;
                document.getElementById('medium').textContent = stats.medium || 0;
                document.getElementById('low').textContent = stats.low || 0;
                document.getElementById('autoResponses').textContent = stats.auto_responses || 0;
            } catch(e) { console.error(e); }
        }
        
        async function loadAlerts() {
            try {
                const severity = document.getElementById('severityFilter').value;
                const status = document.getElementById('statusFilter').value;
                const dateFrom = document.getElementById('dateFrom').value;
                const dateTo = document.getElementById('dateTo').value;
                const ipFilter = document.getElementById('ipFilter').value;
                let url = `/api/alerts?severity=${severity}&status=${status}`;
                if(dateFrom) url += `&date_from=${dateFrom}`;
                if(dateTo) url += `&date_to=${dateTo}`;
                if(ipFilter) url += `&ip=${ipFilter}`;
                
                const res = await fetch(url);
                const data = await res.json();
                const alerts = data.alerts || [];
                document.getElementById('alertCount').textContent = `${alerts.length} alerts found`;
                
                if(alerts.length === 0) {
                    document.getElementById('alertsTableBody').innerHTML = '<tr><td colspan="6" class="loading">No alerts found</td></tr>';
                    return;
                }
                
                let html = '';
                for(const alert of alerts) {
                    const statusText = alert.status === 'resolved' ? '✅ Resolved' : (alert.status === 'detected' ? '🟡 Detected' : '🔴 Pending');
                    const actionHtml = alert.status === 'resolved' ? '<span style="color:#10b981">✓ Resolved</span>' : (alert.status === 'detected' ? `<button class="btn btn-success" style="padding:5px 12px; font-size:11px;" onclick="event.stopPropagation(); updateStatus(${alert.id}, 'resolved')">✅ Resolve</button>` : `<button class="btn btn-warning" style="padding:5px 12px; font-size:11px;" onclick="event.stopPropagation(); updateStatus(${alert.id}, 'detected')">🔍 Detect</button>`);
                    html += `<tr class="alert-row" onclick="showAlertDetails(${alert.id}, '${alert.status}')">
                        <td style="white-space:nowrap">${new Date(alert.timestamp).toLocaleString()}</td>
                        <td><span class="severity-badge severity-${alert.severity?.toLowerCase()}">${alert.severity || 'Low'}</span></td>
                        <td>${alert.rule_name || 'Unknown'}</td>
                        <td><code>${alert.src_ip || 'Unknown'}</code></td>
                        <td><span class="status-badge status-${alert.status || 'pending'}">${statusText}</span></td>
                        <td>${actionHtml}</td>
                    </tr>`;
                }
                document.getElementById('alertsTableBody').innerHTML = html;
            } catch(e) { console.error(e); }
        }
        
        async function showAlertDetails(alertId, status) {
            currentAlertId = alertId;
            try {
                const res = await fetch(`/api/alert/${alertId}`);
                const alert = await res.json();
                const statusText = alert.status === 'resolved' ? 'Resolved' : (alert.status === 'detected' ? 'Detected' : 'Pending');
                document.getElementById('modalBody').innerHTML = `
                    <div class="detail-section"><div class="detail-label">📌 ALERT TITLE</div><div class="detail-value">${alert.rule_name || 'Unknown'}</div></div>
                    <div class="detail-section"><div class="detail-label">⚠️ SEVERITY</div><div class="detail-value"><span class="severity-badge severity-${alert.severity?.toLowerCase()}">${alert.severity || 'Low'}</span></div></div>
                    <div class="detail-section"><div class="detail-label">🕐 TIME DETECTED</div><div class="detail-value">${new Date(alert.timestamp).toLocaleString()}</div></div>
                    <div class="detail-section"><div class="detail-label">🌐 SOURCE IP ADDRESS</div><div class="detail-value"><code style="background:#000; padding:5px 10px; border-radius:5px;">${alert.src_ip || 'Unknown'}</code></div></div>
                    <div class="detail-section"><div class="detail-label">🎯 DESTINATION IP</div><div class="detail-value">${alert.dst_ip || 'Unknown'}</div></div>
                    <div class="detail-section"><div class="detail-label">🔌 PORT INFORMATION</div><div class="detail-value">Source Port: ${alert.src_port || 'N/A'} → Destination Port: ${alert.dst_port || 'N/A'}</div></div>
                    <div class="detail-section"><div class="detail-label">📡 PROTOCOL</div><div class="detail-value">${alert.protocol || 'TCP'}</div></div>
                    <div class="detail-section"><div class="detail-label">📊 CURRENT STATUS</div><div class="detail-value"><span class="status-badge status-${alert.status || 'pending'}">${statusText}</span></div></div>
                    <div class="detail-section"><div class="detail-label">📝 FULL LOG / ATTACK DETAILS</div><div class="full-log">${alert.full_log || 'No detailed log available'}</div></div>
                `;
                const detectBtn = document.getElementById('modalDetectBtn');
                const resolveBtn = document.getElementById('modalResolveBtn');
                if (alert.status === 'pending') { detectBtn.style.display = 'inline-block'; resolveBtn.style.display = 'none'; }
                else if (alert.status === 'detected') { detectBtn.style.display = 'none'; resolveBtn.style.display = 'inline-block'; }
                else { detectBtn.style.display = 'none'; resolveBtn.style.display = 'none'; }
                document.getElementById('alertModal').style.display = 'flex';
            } catch(e) { console.error('Detail error:', e); }
        }

        // NEW: Network Map Feature
        async function showAllAttacksDetails() {
            document.getElementById('networkModal').style.display = 'flex';
            const tbody = document.getElementById('networkTableBody');
            tbody.innerHTML = '<tr><td colspan="6" class="loading">Fetching attack data...</td></tr>';
            
            try {
                const res = await fetch('/api/alerts?limit=50'); // Get recent 50
                const data = await res.json();
                const alerts = data.alerts || [];
                
                if(alerts.length === 0) {
                    tbody.innerHTML = '<tr><td colspan="6" class="loading">No attacks found</td></tr>';
                    return;
                }

                let html = '';
                for(const alert of alerts) {
                    html += `<tr>
                        <td style="white-space:nowrap">${new Date(alert.timestamp).toLocaleTimeString()}</td>
                        <td>${alert.rule_name || 'Unknown'}</td>
                        <td style="color:#ef4444"><code>${alert.src_ip || 'N/A'}</code></td>
                        <td style="color:#10b981"><code>${alert.dst_ip || 'N/A'}</code></td>
                        <td>${alert.src_port || '0'} → ${alert.dst_port || '0'}</td>
                        <td>${alert.protocol || 'TCP'}</td>
                    </tr>`;
                }
                tbody.innerHTML = html;
            } catch(e) { 
                tbody.innerHTML = '<tr><td colspan="6" class="loading">Error loading data</td></tr>'; 
            }
        }

        function closeNetworkModal() { document.getElementById('networkModal').style.display = 'none'; }
        
        async function modalDetect() { await updateStatus(currentAlertId, 'detected'); closeModal(); }
        async function modalResolve() { await updateStatus(currentAlertId, 'resolved'); closeModal(); }
        
        async function updateStatus(alertId, newStatus) {
            try {
                await fetch(`/api/alert/${alertId}/update`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ status: newStatus }) });
                refreshAll();
            } catch(e) { console.error(e); }
        }
        
        async function loadCharts() {
            try {
                const timelineRes = await fetch('/api/timeline');
                const timelineData = await timelineRes.json();
                const ctx1 = document.getElementById('timelineChart').getContext('2d');
                if(timelineChart) timelineChart.destroy();
                timelineChart = new Chart(ctx1, {
                    type: 'line', data: { labels: timelineData.map(d => d.date), datasets: [{ label: 'Critical', data: timelineData.map(d => d.critical), borderColor: '#ef4444', backgroundColor: 'rgba(239,68,68,0.1)', tension: 0.4, fill: true }, { label: 'High', data: timelineData.map(d => d.high), borderColor: '#f59e0b', backgroundColor: 'rgba(245,158,11,0.1)', tension: 0.4, fill: true }, { label: 'Total', data: timelineData.map(d => d.total), borderColor: '#4f46e5', backgroundColor: 'rgba(79,70,229,0.1)', tension: 0.4, fill: true }] }, options: { responsive: true }
                });
                const attackersRes = await fetch('/api/top-attackers?limit=5');
                const attackersData = await attackersRes.json();
                const ctx2 = document.getElementById('attackersChart').getContext('2d');
                if(attackersChart) attackersChart.destroy();
                attackersChart = new Chart(ctx2, { type: 'bar', data: { labels: attackersData.map(a => a.src_ip), datasets: [{ label: 'Attack Count', data: attackersData.map(a => a.attack_count), backgroundColor: '#4f46e5', borderRadius: 8 }] }, options: { responsive: true } });
            } catch(e) { console.error(e); }
        }
        
        function filterBySeverity(severity) { document.getElementById('severityFilter').value = severity; loadAlerts(); }
        function clearFilters() { document.getElementById('severityFilter').value = 'all'; document.getElementById('statusFilter').value = 'all'; document.getElementById('dateFrom').value = ''; document.getElementById('dateTo').value = ''; document.getElementById('ipFilter').value = ''; loadAlerts(); }
        function exportCSV() { const params = new URLSearchParams({ severity: document.getElementById('severityFilter').value, status: document.getElementById('statusFilter').value, date_from: document.getElementById('dateFrom').value, date_to: document.getElementById('dateTo').value }); window.location.href = '/export/csv?' + params.toString(); }
        
        async function clearAllAlerts() {
            if(!confirm("Are you sure you want to delete ALL previous records? This cannot be undone.")) return;
            try { await fetch('/api/alerts/clear', { method: 'POST' }); refreshAll(); alert("✅ All records deleted successfully!"); } catch(e) { console.error(e); }
        }
        
        function closeModal() { document.getElementById('alertModal').style.display = 'none'; currentAlertId = null; }
        
        refreshAll();
        setInterval(refreshAll, 5000);
        setInterval(updateLiveTime, 1000);
        document.addEventListener('keydown', (e) => { if(e.key === 'Escape') { closeModal(); closeNetworkModal(); } });
    </script>
</body>
</html>
'''

# ============================================
# API ROUTES
# ============================================

@app.route('/')
def dashboard(): return render_template_string(DASHBOARD_HTML)

@app.route('/api/stats')
def get_stats():
    conn = get_db_connection()
    if not conn: return jsonify({'total_alerts': 0})
    cur = conn.cursor()
    cur.execute("SELECT COUNT(*) FROM alerts"); total = cur.fetchone()[0]
    cur.execute("SELECT COUNT(*) FROM alerts WHERE severity = 'Critical'"); critical = cur.fetchone()[0]
    cur.execute("SELECT COUNT(*) FROM alerts WHERE severity = 'High'"); high = cur.fetchone()[0]
    cur.execute("SELECT COUNT(*) FROM alerts WHERE severity = 'Medium'"); medium = cur.fetchone()[0]
    cur.execute("SELECT COUNT(*) FROM alerts WHERE severity = 'Low'"); low = cur.fetchone()[0]
    cur.execute("SELECT COUNT(*) FROM audit_log WHERE action = 'status_update'"); auto_responses = cur.fetchone()[0]
    cur.close(); conn.close()
    return jsonify({'total_alerts': total, 'critical': critical, 'high': high, 'medium': medium, 'low': low, 'auto_responses': auto_responses})

@app.route('/api/alerts')
def get_alerts():
    severity = request.args.get('severity', 'all')
    status = request.args.get('status', 'all')
    date_from = request.args.get('date_from')
    date_to = request.args.get('date_to')
    ip_filter = request.args.get('ip')
    limit = request.args.get('limit', 100, type=int)
    
    conn = get_db_connection()
    if not conn: return jsonify({'alerts': []})
    cur = conn.cursor(cursor_factory=psycopg2.extras.DictCursor)
    query = "SELECT id, rule_name, severity, src_ip, dst_ip, src_port, dst_port, protocol, timestamp, status, full_log FROM alerts WHERE 1=1"
    params = []
    if severity != 'all': query += " AND severity = %s"; params.append(severity)
    if status != 'all': query += " AND status = %s"; params.append(status)
    if date_from: query += " AND timestamp >= %s"; params.append(date_from)
    if date_to: query += " AND timestamp <= %s::date + INTERVAL '1 day'"; params.append(date_to)
    if ip_filter: query += " AND src_ip LIKE %s"; params.append(f'%{ip_filter}%')
    query += f" ORDER BY timestamp DESC LIMIT {limit}"
    
    cur.execute(query, params)
    alerts = [dict(row) for row in cur.fetchall()]
    cur.close(); conn.close()
    for alert in alerts:
        if alert.get('timestamp'): alert['timestamp'] = alert['timestamp'].isoformat()
    return jsonify({'alerts': alerts})

@app.route('/api/alert/<int:alert_id>')
def get_alert(alert_id):
    conn = get_db_connection()
    if not conn: return jsonify({'error': 'Database error'}), 500
    cur = conn.cursor(cursor_factory=psycopg2.extras.DictCursor)
    cur.execute("SELECT * FROM alerts WHERE id = %s", (alert_id,))
    alert = cur.fetchone()
    cur.close(); conn.close()
    if alert:
        if alert.get('timestamp'): alert['timestamp'] = alert['timestamp'].isoformat()
        return jsonify(dict(alert))
    return jsonify({'error': 'Not found'}), 404

@app.route('/api/alert/<int:alert_id>/update', methods=['POST'])
def update_alert_status(alert_id):
    data = request.json; new_status = data.get('status')
    conn = get_db_connection()
    if not conn: return jsonify({'error': 'Database error'}), 500
    cur = conn.cursor()
    cur.execute("UPDATE alerts SET status = %s, updated_at = CURRENT_TIMESTAMP WHERE id = %s", (new_status, alert_id))
    conn.commit()
    cur.execute("INSERT INTO audit_log (action, entity_type, entity_id, details) VALUES (%s, %s, %s, %s)", ('status_update', 'alert', str(alert_id), json.dumps({'new_status': new_status})))
    conn.commit(); cur.close(); conn.close()
    return jsonify({'success': True, 'status': new_status})

@app.route('/api/alerts/clear', methods=['POST'])
def clear_alerts():
    conn = get_db_connection()
    if not conn: return jsonify({'error': 'Database error'}), 500
    try:
        cur = conn.cursor()
        cur.execute("TRUNCATE alerts, audit_log RESTART IDENTITY;")
        conn.commit(); cur.close(); conn.close()
        return jsonify({'success': True})
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@app.route('/api/timeline')
def get_timeline():
    days = request.args.get('days', 7, type=int)
    conn = get_db_connection()
    if not conn: return jsonify([])
    cur = conn.cursor(cursor_factory=psycopg2.extras.DictCursor)
    cur.execute("SELECT DATE(timestamp) as date, COUNT(*) as total, COUNT(CASE WHEN severity = 'Critical' THEN 1 END) as critical, COUNT(CASE WHEN severity = 'High' THEN 1 END) as high FROM alerts WHERE timestamp > NOW() - INTERVAL '%s days' GROUP BY DATE(timestamp) ORDER BY date ASC", (days,))
    timeline = [{'date': str(row['date']), 'total': row['total'], 'critical': row['critical'] or 0, 'high': row['high'] or 0} for row in cur.fetchall()]
    cur.close(); conn.close()
    return jsonify(timeline)

@app.route('/api/top-attackers')
def get_top_attackers():
    limit = request.args.get('limit', 10, type=int)
    conn = get_db_connection()
    if not conn: return jsonify([])
    cur = conn.cursor(cursor_factory=psycopg2.extras.DictCursor)
    cur.execute("SELECT src_ip, COUNT(*) as attack_count FROM alerts WHERE src_ip IS NOT NULL AND src_ip != '' GROUP BY src_ip ORDER BY attack_count DESC LIMIT %s", (limit,))
    attackers = [{'src_ip': row['src_ip'], 'attack_count': row['attack_count']} for row in cur.fetchall()]
    cur.close(); conn.close()
    return jsonify(attackers)

@app.route('/export/csv')
def export_csv():
    severity = request.args.get('severity', 'all'); status = request.args.get('status', 'all')
    date_from = request.args.get('date_from'); date_to = request.args.get('date_to')
    conn = get_db_connection()
    if not conn: return "Database error", 500
    cur = conn.cursor()
    query = "SELECT timestamp, rule_name, severity, src_ip, status, full_log FROM alerts WHERE 1=1"
    params = []
    if severity != 'all': query += " AND severity = %s"; params.append(severity)
    if status != 'all': query += " AND status = %s"; params.append(status)
    if date_from: query += " AND timestamp >= %s"; params.append(date_from)
    if date_to: query += " AND timestamp <= %s::date + INTERVAL '1 day'"; params.append(date_to)
    query += " ORDER BY timestamp DESC"
    cur.execute(query, params)
    rows = cur.fetchall()
    output = StringIO(); writer = csv.writer(output)
    writer.writerow(['Timestamp', 'Rule Name', 'Severity', 'Source IP', 'Status', 'Full Log'])
    for row in rows:
        writer.writerow([row[0].strftime('%Y-%m-%d %H:%M:%S') if row[0] else '', row[1] or '', row[2] or '', row[3] or '', row[4] or '', (row[5] or '')[:500]])
    cur.close(); conn.close()
    output.seek(0)
    return send_file(BytesIO(output.getvalue().encode()), mimetype='text/csv', as_attachment=True, download_name=f'sentinel_alerts_{datetime.now().strftime("%Y%m%d_%H%M%S")}.csv')

@app.route('/api/health')
def health(): return jsonify({'status': 'healthy', 'timestamp': datetime.now().isoformat()})

if __name__ == '__main__':
    print("\n" + "="*70)
    print("🔷 SENTINEL AI - COMPLETE SECURITY DASHBOARD")
    print("="*70)
    print("📍 http://localhost:8080")
    print("\n⚠️  Press Ctrl+C to stop\n")
    socketio.run(app, host='0.0.0.0', port=8080, debug=False, use_reloader=False)
