import time
import random
import psycopg2
from datetime import datetime

DB_CONFIG = {
    'host': 'localhost', 'database': 'sentinel_main',
    'user': 'postgres', 'password': 'sentinel_admin_2024'
}

# Real-world attack signatures
ATTACKS = [
    {"name": "SSH Brute Force Attack", "sev": "Critical", "port": 22, "proto": "TCP", "log": "Failed password for root from {src} port {sport} ssh2"},
    {"name": "SQL Injection Attempt", "sev": "High", "port": 80, "proto": "HTTP", "log": "GET /login.php?id=1%27%20OR%20%271%27%3D%271 HTTP/1.1"},
    {"name": "Port Scan Detected", "sev": "Medium", "port": 0, "proto": "TCP", "log": "Nmap SYN scan detected from {src}"},
    {"name": "Malware Detection", "sev": "Critical", "port": 445, "proto": "SMB", "log": "EternalBlue exploit attempt detected from {src}"},
    {"name": "RDP Brute Force", "sev": "High", "port": 3389, "proto": "TCP", "log": "Multiple failed RDP logins from {src}"},
    {"name": "XSS Attempt", "sev": "Medium", "port": 80, "proto": "HTTP", "log": "GET /search?q=<script>alert(1)</script>"}
]

IPS = ["185.220.101.4", "203.0.113.77", "45.33.32.156", "94.102.61.78", "198.51.100.42", "192.0.2.55"]

def get_db():
    return psycopg2.connect(**DB_CONFIG)

print("🚀 Starting Attack Simulator (Press Ctrl+C to stop)...")
try:
    while True:
        attack = random.choice(ATTACKS)
        src_ip = random.choice(IPS)
        src_port = random.randint(1024, 65535)
        
        # Replace variables in the log
        log = attack["log"].format(src=src_ip, sport=src_port)
        
        conn = get_db()
        cur = conn.cursor()
        cur.execute("""
            INSERT INTO alerts (rule_name, severity, src_ip, dst_ip, src_port, dst_port, protocol, full_log)
            VALUES (%s, %s, %s, %s, %s, %s, %s, %s)
        """, (attack["name"], attack["sev"], src_ip, "10.0.0.5", src_port, attack["port"], attack["proto"], log))
        conn.commit()
        cur.close()
        conn.close()
        
        print(f"[{datetime.now().strftime('%H:%M:%S')}] 🚨 Simulated: {attack['sev']} - {attack['name']} from {src_ip}")
        
        # Wait 3 to 7 seconds before next attack
        time.sleep(random.randint(3, 7))
        
except KeyboardInterrupt:
    print("\nSimulator stopped.")
