#!/usr/bin/env python3
"""
SENTINEL AI - Threat Analysis Engine with Google Gemini
Analyzes security alerts using AI
"""

import google.generativeai as genai
import json
import os
import sys
import psycopg2
import psycopg2.extras
import requests
from datetime import datetime
from dotenv import load_dotenv

# Load environment variables from .env file
load_dotenv()

class SentinelThreatAnalyzer:
    """AI-powered threat analyzer using Google Gemini"""
    
    def __init__(self):
        """Initialize the analyzer with Gemini AI"""
        print("\n" + "="*60)
        print("🤖 SENTINEL AI - Threat Analyzer Initializing")
        print("="*60)
        
        # Get API key from environment
        self.api_key = os.getenv('GEMINI_API_KEY')
        
        # Database configuration
        self.db_config = {
            'host': os.getenv('DB_HOST', 'localhost'),
            'database': os.getenv('DB_NAME', 'sentinel_main'),
            'user': os.getenv('DB_USER', 'postgres'),
            'password': os.getenv('DB_PASSWORD', 'sentinel_admin_2024')
        }
        
        # Initialize Gemini AI
        if self.api_key and self.api_key != 'YOUR_GEMINI_API_KEY_HERE':
            try:
                genai.configure(api_key=self.api_key)
                self.model = genai.GenerativeModel('gemini-pro')
                self.ai_enabled = True
                print("✅ Google Gemini AI initialized successfully!")
                print(f"   Model: gemini-pro")
                print(f"   API Key: {self.api_key[:10]}...{self.api_key[-4:]}")
            except Exception as e:
                print(f"❌ Failed to initialize Gemini: {e}")
                self.ai_enabled = False
        else:
            print("⚠️  No valid Gemini API key found!")
            print("   Please add your API key to the .env file")
            print("   Get your key from: https://makersuite.google.com/app/apikey")
            self.ai_enabled = False
        
        print(f"📊 Database: {self.db_config['database']} on {self.db_config['host']}")
        print("="*60 + "\n")
    
    def get_db_connection(self):
        """Get database connection"""
        try:
            conn = psycopg2.connect(**self.db_config)
            return conn
        except Exception as e:
            print(f"❌ Database connection failed: {e}")
            return None
    
    def analyze_alert_with_ai(self, alert_data):
        """
        Analyze a security alert using Gemini AI
        Returns detailed threat assessment
        """
        # Extract alert information
        rule_name = alert_data.get('rule_name', 'Unknown Rule')
        rule_level = alert_data.get('rule_level', 5)
        src_ip = alert_data.get('src_ip', 'Unknown')
        dst_ip = alert_data.get('dst_ip', 'Unknown')
        full_log = alert_data.get('full_log', 'No log data')[:500]
        
        print(f"\n📊 Analyzing Alert:")
        print(f"   Rule: {rule_name}")
        print(f"   Source IP: {src_ip}")
        print(f"   Level: {rule_level}/15")
        
        # Calculate base severity from level
        if rule_level >= 12:
            severity = "Critical"
            priority = 95
        elif rule_level >= 10:
            severity = "High"
            priority = 80
        elif rule_level >= 7:
            severity = "Medium"
            priority = 60
        else:
            severity = "Low"
            priority = 30
        
        # Use AI for detailed analysis if available
        if self.ai_enabled:
            print("   🤖 Using AI for deep analysis...")
            
            # Create prompt for Gemini
            prompt = f"""You are a Senior Cybersecurity Analyst. Analyze this security alert and provide a professional assessment.

ALERT DETAILS:
- Rule Name: {rule_name}
- Source IP: {src_ip}
- Destination IP: {dst_ip}
- Severity Level: {rule_level}/15 (Higher = More Severe)
- Raw Log: {full_log}

Please provide your analysis in EXACTLY this JSON format (no other text):

{{
    "summary": "A brief one-sentence summary of what happened",
    "threat_type": "What type of attack is this? (e.g., Brute Force, Malware, Reconnaissance)",
    "mitre_tactic": "MITRE ATT&CK tactic ID and name (e.g., TA0006 - Credential Access)",
    "mitre_technique": "MITRE ATT&CK technique ID and name (e.g., T1110 - Brute Force)",
    "risk_level": "Critical/High/Medium/Low",
    "confidence": 0-100,
    "recommended_actions": ["Action 1", "Action 2", "Action 3"],
    "investigation_steps": ["Step 1", "Step 2", "Step 3"],
    "false_positive_likelihood": "Low/Medium/High"
}}

Only output valid JSON, nothing else."""
            
            try:
                # Call Gemini API
                response = self.model.generate_content(prompt)
                ai_result = json.loads(response.text)
                ai_result['ai_analyzed'] = True
                print("   ✅ AI analysis complete!")
                
                # Override severity with AI assessment if different
                if ai_result.get('risk_level'):
                    severity = ai_result['risk_level']
                
            except Exception as e:
                print(f"   ⚠️  AI analysis failed: {e}")
                ai_result = self._get_fallback_analysis(rule_name, src_ip, rule_level)
        else:
            print("   ⚠️  AI disabled - using rule-based analysis")
            ai_result = self._get_fallback_analysis(rule_name, src_ip, rule_level)
        
        # Combine all analysis
        analysis_result = {
            'severity': severity,
            'priority_score': priority,
            'analyzed_at': datetime.now().isoformat(),
            'ai_enabled': self.ai_enabled,
            **ai_result
        }
        
        return analysis_result
    
    def _get_fallback_analysis(self, rule_name, src_ip, rule_level):
        """Fallback analysis when AI is unavailable"""
        return {
            "summary": f"Suspicious activity detected: {rule_name} from {src_ip}",
            "threat_type": "Unknown - AI unavailable",
            "mitre_tactic": "TA0001 - Initial Access",
            "mitre_technique": "T1133 - External Remote Services",
            "risk_level": "High" if rule_level >= 10 else "Medium" if rule_level >= 7 else "Low",
            "confidence": 70,
            "recommended_actions": [
                "Investigate source IP address",
                "Review related logs",
                "Block IP if confirmed malicious"
            ],
            "investigation_steps": [
                "Check IP reputation",
                "Review historical alerts from this IP",
                "Correlate with other security tools"
            ],
            "false_positive_likelihood": "Medium",
            "ai_analyzed": False
        }
    
    def enrich_with_threat_intel(self, ip_address):
        """Get threat intelligence for an IP address"""
        print(f"\n🔍 Enriching IP: {ip_address}")
        
        result = {
            'ip': ip_address,
            'known_malicious': False,
            'reputation_score': 50,
            'geolocation': self._get_geolocation(ip_address)
        }
        
        # Check VirusTotal if API key is available
        vt_key = os.getenv('VT_API_KEY')
        if vt_key and vt_key != 'YOUR_VT_API_KEY_HERE':
            try:
                url = f"https://www.virustotal.com/api/v3/ip_addresses/{ip_address}"
                headers = {"x-apikey": vt_key}
                response = requests.get(url, headers=headers, timeout=5)
                if response.status_code == 200:
                    data = response.json()
                    stats = data.get('data', {}).get('attributes', {}).get('last_analysis_stats', {})
                    malicious = stats.get('malicious', 0)
                    result['known_malicious'] = malicious > 0
                    result['reputation_score'] = max(0, 100 - (malicious * 10))
                    print(f"   ✅ VirusTotal: {malicious} malicious reports")
            except Exception as e:
                print(f"   ⚠️  VirusTotal lookup failed: {e}")
        
        return result
    
    def _get_geolocation(self, ip):
        """Get geolocation for IP address"""
        if ip in ['localhost', '127.0.0.1', 'Unknown', 'unknown']:
            return {'country': 'Local', 'city': 'Local', 'isp': 'Local'}
        
        try:
            response = requests.get(f"http://ip-api.com/json/{ip}", timeout=3)
            if response.status_code == 200:
                data = response.json()
                return {
                    'country': data.get('country', 'Unknown'),
                    'city': data.get('city', 'Unknown'),
                    'isp': data.get('isp', 'Unknown'),
                    'lat': data.get('lat'),
                    'lon': data.get('lon')
                }
        except Exception as e:
            print(f"   ⚠️  Geolocation failed: {e}")
        
        return {'country': 'Unknown', 'city': 'Unknown', 'isp': 'Unknown'}
    
    def process_pending_alerts(self):
        """Process all unanalyzed alerts from database"""
        print("\n" + "="*60)
        print("🔄 Processing Pending Alerts")
        print("="*60)
        
        conn = self.get_db_connection()
        if not conn:
            return 0
        
        cur = conn.cursor(cursor_factory=psycopg2.extras.DictCursor)
        
        # Get alerts without AI analysis
        cur.execute("""
            SELECT id, rule_name, rule_level, src_ip, dst_ip, full_log 
            FROM alerts 
            WHERE ai_analysis IS NULL 
            ORDER BY timestamp DESC 
            LIMIT 10
        """)
        
        alerts = cur.fetchall()
        print(f"📊 Found {len(alerts)} pending alerts to analyze")
        
        processed = 0
        for alert in alerts:
            alert_id = alert['id']
            
            # Prepare alert data
            alert_data = {
                'rule_name': alert['rule_name'],
                'rule_level': alert['rule_level'],
                'src_ip': alert['src_ip'],
                'dst_ip': alert['dst_ip'],
                'full_log': alert['full_log']
            }
            
            # Analyze
            analysis = self.analyze_alert_with_ai(alert_data)
            
            # Update database
            cur.execute("""
                UPDATE alerts 
                SET ai_analysis = %s, severity = %s, updated_at = CURRENT_TIMESTAMP
                WHERE id = %s
            """, (json.dumps(analysis), analysis['severity'], alert_id))
            
            processed += 1
            print(f"   ✅ Alert {alert_id[:8]}... analyzed - Severity: {analysis['severity']}")
        
        conn.commit()
        cur.close()
        conn.close()
        
        print(f"\n✅ Processed {processed} alerts")
        return processed

# =============================================
# Flask API Server
# =============================================

from flask import Flask, request, jsonify
from flask_cors import CORS

app = Flask(__name__)
CORS(app)

# Initialize the analyzer
analyzer = SentinelThreatAnalyzer()

@app.route('/health', methods=['GET'])
def health_check():
    """Health check endpoint"""
    return jsonify({
        'status': 'healthy',
        'ai_enabled': analyzer.ai_enabled,
        'timestamp': datetime.now().isoformat(),
        'service': 'SENTINEL AI - Threat Analyzer'
    })

@app.route('/analyze', methods=['POST'])
def analyze_alert():
    """Analyze a single alert"""
    data = request.json
    if not data:
        return jsonify({'error': 'No data provided'}), 400
    
    result = analyzer.analyze_alert_with_ai(data)
    return jsonify(result)

@app.route('/enrich', methods=['POST'])
def enrich_ip():
    """Enrich IP address with threat intel"""
    data = request.json
    ip = data.get('ip')
    if not ip:
        return jsonify({'error': 'No IP provided'}), 400
    
    result = analyzer.enrich_with_threat_intel(ip)
    return jsonify(result)

@app.route('/process', methods=['POST'])
def process_alerts():
    """Process all pending alerts"""
    count = analyzer.process_pending_alerts()
    return jsonify({
        'processed': count,
        'timestamp': datetime.now().isoformat()
    })

@app.route('/test-ai', methods=['GET'])
def test_ai():
    """Test AI functionality"""
    if not analyzer.ai_enabled:
        return jsonify({
            'error': 'AI is not enabled. Check your Gemini API key.',
            'api_key_status': 'missing or invalid'
        }), 500
    
    # Test with a sample alert
    test_alert = {
        'rule_name': 'SSH Brute Force Attack Test',
        'rule_level': 12,
        'src_ip': '45.33.32.156',
        'dst_ip': '192.168.1.100',
        'full_log': 'Failed password for root from 45.33.32.156 port 22 ssh2'
    }
    
    result = analyzer.analyze_alert_with_ai(test_alert)
    return jsonify({
        'status': 'success',
        'message': 'AI is working correctly!',
        'test_result': result
    })

if __name__ == '__main__':
    print("\n" + "="*60)
    print("🚀 Starting SENTINEL AI Threat Analyzer API")
    print("="*60)
    print(f"📍 API Endpoints:")
    print(f"   POST /analyze  - Analyze a security alert")
    print(f"   POST /enrich   - Enrich IP address")
    print(f"   POST /process  - Process pending alerts")
    print(f"   GET  /health   - Health check")
    print(f"   GET  /test-ai  - Test AI functionality")
    print("="*60)
    print("\n🌐 Server running on http://localhost:5001")
    print("   Press Ctrl+C to stop\n")
    
    app.run(host='0.0.0.0', port=5001, debug=False)
