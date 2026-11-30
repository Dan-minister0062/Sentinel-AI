
#!/usr/bin/env python3
"""
SENTINEL AI - Web Dashboard
Simple working version
"""

from flask import Flask, jsonify, render_template_string
from flask_cors import CORS
from datetime import datetime
import psycopg2
import os
import json

app = Flask(__name__)
CORS(app)

# Simple HTML template
HTML_TEMPLATE = '''
<!DOCTYPE html>
<html>
<head>
    <title>SENTINEL AI Dashboard</title>
    <style>
        body {
            font-family: 'Segoe UI', Tahoma, Geneva, Verdana, sans-serif;
            background: linear-gradient(135deg, #1a1f3a 0%, #0a0e27 100%);
            color: white;
            margin: 0;
            padding: 20px;
        }
        .container {
            max-width: 1200px;
            margin: 0 auto;
        }
        .header {
            background: rgba(79, 70, 229, 0.3);
            padding: 20px;
            border-radius: 10px;
            margin-bottom: 20px;
            text-align: center;
        }
        .stats {
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(200px, 1fr));
            gap: 20px;
            margin-bottom: 20px;
        }
        .stat-card {
            background: rgba(255,255,255,0.1);
            padding: 20px;
            border-radius: 10px;
            text-align: center;
        }
        .stat-value {
            font-size: 2em;
            font-weight: bold;
            color: #4f46e5;
        }
        .alerts {
            background: rgba(255,255,255,0.1);
            padding: 20px;
            border-radius: 10px;
        }
        .alert {
            background: rgba(0,0,0,0.3);
            padding: 10px;
            margin: 10px 0;
            border-radius: 5px;
            border-left: 4px solid;
        }
        .critical { border-left-color: #ef4444; }
        .high { border-left-color: #f59e0b; }
        .medium { border-left-color: #eab308; }
        .low { border-left-color: #10b981; }
        .refresh-btn {
            background: #4f46e5;
            color: white;
            border: none;
            padding: 10px 20px;
            border-radius: 5px;
            cursor: pointer;
            margin-bottom: 20px;
        }
        .status {
            display: inline-block;
            padding: 3px 8px;
            border-radius: 3px;
            font-size: 12px;
        }
        .status-up { background: #10b981; }
        .status-down { background: #ef4444; }
    </style>
</head>
<body>
    <div class="container">
        <div class="header">
            <h1>🛡️ SENTINEL AI Dashboard</h1>
            <p>AI-Powered Security Orchestration Platform</p>
            <p>Status: <span class="status status-up" id="status">Loading...</span></p>
        </div>
        
        <button class="refresh-btn" onclick="loadData()">🔄 Refresh Data</button>
        
        <div class="stats" id="stats">
            <div class="stat-card">
                <h3>Total Alerts</h3>
                <div class="stat-value" id="totalAlerts">-</div>
            </div>
            <div class="stat-card">
                <h3>Critical</h3>
                <div class="stat-value" id="critical">-</div>
            </div>
            <div class="stat-card">
                <h3>High</h3>
                <div class="stat-value" id="high">-</div>
            </div>
            <div class="stat-card">
                <h3>AI Analyzed</h3>
                <div class="stat-value" id="aiAnalyzed">-</div>
            </div>
        </div>
        
        <div class="alerts">
            <h2>📋 Recent Alerts</h2>
            <div id="alertsList">Loading alerts...</div>
        </div>
    </div>
    
    <script>
        async function loadData() {
            try {
                // Load stats
                const statsRes = await fetch('/api/stats');
                const stats = await statsRes.json();
                document.getElementById('totalAlerts').textContent = stats.total_alerts || 0;
                document.getElementById('critical').textContent = stats.critical || 0;
                document.getElementById('high').textContent = stats.high || 0;
                document.getElementById('aiAnalyzed').textContent = stats.ai_analyzed || 0;
                document.getElementById('status').textContent = 'Online';
                document.getElementById('status').className = 'status status-up';
                
                // Load alerts
                const alertsRes = await fetch('/api/alerts');
                const data = await alertsRes.json();
                const alerts = data.alerts || [];
                
                if (alerts.length === 0) {
                    document.getElementById('alertsList').innerHTML = '<p>No alerts found. Generate some test alerts!</p>';
                } else {
                    let html = '';
                    for (const alert of alerts) {
                        html += `
                            <div class="alert ${alert.severity?.toLowerCase() || 'low'}">
                                <strong>${alert.rule_name || 'Unknown Rule'}</strong>
                                <span style="float:right">${new Date(alert.timestamp).toLocaleString()}</span>
                                <br>
                                <small>Source: ${alert.src_ip || 'Unknown'} | Severity: ${alert.severity || 'Low'}</small>
                                <br>
                                <small>${(alert.full_log || '').substring(0, 100)}...</small>
                            </div>
                        `;
                    }
                    document.getElementById('alertsList').innerHTML = html;
                }
            } catch (error) {
                console.error('Error loading data:', error);
                document.getElementById('alertsList').innerHTML = '<p>Error loading alerts. Make sure the backend is running.</p>';
                document.getElementById('status').textContent = 'Error';
                document.getElementById('status').className = 'status status-down';
            }
        }
        
        // Load data every 10 seconds
        loadData();
        setInterval(loadData, 10000);
    </script>
</body>
</html>
'''

def get_db_connection():
    """Get database connection"""
    try:
        conn = psycopg2.connect(
            host=os.getenv('DB_HOST', 'localhost'),
            database=os.getenv('DB_NAME', 'sentinel_main'),
            user=os.getenv('DB_USER', 'postgres'),
            password=os.getenv('DB_PASSWORD', 'sentinel_admin_2024')
        )
        return conn
    except Exception as e:
        print(f"Database connection error: {e}")
        return None

@app.route('/')
def index():
    """Main dashboard page"""
    return render_template_string(HTML_TEMPLATE)

@app.route('/api/stats')
def get_stats():
    """Get dashboard statistics"""
    stats = {
        'total_alerts': 0,
        'critical': 0,
        'high': 0,
        'medium': 0,
        'low': 0,
        'ai_analyzed': 0,
        'timestamp': datetime.now().isoformat()
    }
    
    conn = get_db_connection()
    if conn:
        cur = conn.cursor()
        try:
            # Total alerts
            cur.execute("SELECT COUNT(*) FROM alerts")
            stats['total_alerts'] = cur.fetchone()[0]
            
            # Alerts by severity
            cur.execute("""
                SELECT severity, COUNT(*) FROM alerts 
                WHERE severity IS NOT NULL 
                GROUP BY severity
            """)
            for row in cur.fetchall():
                severity = row[0].lower() if row[0] else 'low'
                if severity in stats:
                    stats[severity] = row[1]
            
            # AI analyzed count
            cur.execute("SELECT COUNT(*) FROM alerts WHERE ai_analysis IS NOT NULL")
            stats['ai_analyzed'] = cur.fetchone()[0]
            
        except Exception as e:
            print(f"Query error: {e}")
        finally:
            cur.close()
            conn.close()
    
    return jsonify(stats)

@app.route('/api/alerts')
def get_alerts():
    """Get recent alerts"""
    alerts = []
    
    conn = get_db_connection()
    if conn:
        cur = conn.cursor()
        try:
            cur.execute("""
                SELECT id, rule_name, severity, src_ip, full_log, timestamp
                FROM alerts 
                ORDER BY timestamp DESC 
                LIMIT 20
            """)
            for row in cur.fetchall():
                alerts.append({
                    'id': row[0],
                    'rule_name': row[1],
                    'severity': row[2] or 'Low',
                    'src_ip': row[3] or 'Unknown',
                    'full_log': row[4] or '',
                    'timestamp': row[5].isoformat() if row[5] else None
                })
        except Exception as e:
            print(f"Alert query error: {e}")
        finally:
            cur.close()
            conn.close()
    
    return jsonify({'alerts': alerts, 'count': len(alerts)})

@app.route('/api/health')
def health():
    """Health check"""
    return jsonify({
        'status': 'healthy',
        'timestamp': datetime.now().isoformat(),
        'database': 'connected' if get_db_connection() else 'disconnected'
    })

if __name__ == '__main__':
    print("\n" + "="*60)
    print("🚀 SENTINEL AI Dashboard Starting...")
    print("="*60)
    print(f"📊 Dashboard URL: http://localhost:8080")
    print(f"🔧 API Endpoints:")
    print(f"   GET  /           - Dashboard UI")
    print(f"   GET  /api/stats  - Statistics")
    print(f"   GET  /api/alerts - Recent alerts")
    print(f"   GET  /api/health - Health check")
    print("="*60)
    print("\n⚠️  Press Ctrl+C to stop the server\n")
    
    app.run(host='0.0.0.0', port=8080, debug=False)


# Now run the dashboard
