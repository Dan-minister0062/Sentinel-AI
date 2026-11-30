#!/usr/bin/env python3
"""
SURICATA INGEST SCRIPT
"""
import json
import time
import os
import psycopg2
from datetime import datetime

DB_CONFIG = {
    'host': 'localhost',
    'database': 'sentinel_main',
    'user': 'postgres',
    'password': 'sentinel_admin_2024'
}

EVE_LOG = "/var/log/suricata/eve.json"

def get_db():
    return psycopg2.connect(**DB_CONFIG)

def severity_from_suricata(sev):
    mapping = {1: "Critical", 2: "High", 3: "Medium"}
    return mapping.get(sev, "Low")

def main():
    if not os.path.exists(EVE_LOG):
        print(f"❌ Log file not found: {EVE_LOG}")
        return

    with open(EVE_LOG, 'r') as f:
        f.seek(0, 2)
        print(f"✅ Monitoring {EVE_LOG} for real attacks... (Ctrl+C to stop)")

        while True:
            line = f.readline()
            if not line:
                time.sleep(0.5)
                continue

            try:
                event = json.loads(line)
            except json.JSONDecodeError:
                continue

            if event.get("event_type") != "alert":
                continue

            alert = event.get("alert", {})
            signature = alert.get("signature", "Unknown")
            src_ip = str(event.get("src_ip", ""))

            # --- IGNORE SURICATA NOISE ---
            sig_lower = signature.lower()
            if ("ethertype unknown" in sig_lower or 
                signature == "Unknown" or 
                "et info" in sig_lower or 
                "et user_agents" in sig_lower or
                "stream" in sig_lower or
                "fe80" in src_ip):
                continue
            # -----------------------------

            dest_ip = event.get("dest_ip")
            src_port = event.get("src_port")
            dest_port = event.get("dest_port")
            proto = event.get("proto")
            
            severity = severity_from_suricata(alert.get("severity", 3))
            timestamp = event.get("timestamp")
            full_log = json.dumps(event, ensure_ascii=False)[:2000]

            try:
                conn = get_db()
                cur = conn.cursor()
                cur.execute("""
                    INSERT INTO alerts
                    (timestamp, rule_name, severity, src_ip, dst_ip, src_port, dst_port, protocol, full_log, status)
                    VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, 'pending')
                """, (timestamp, signature, severity, src_ip, dest_ip,
                      src_port, dest_port, proto, full_log))
                conn.commit()
                cur.close()
                conn.close()
                print(f"[{datetime.now().strftime('%H:%M:%S')}] 🚨 REAL ALERT: {signature} ({severity}) {src_ip} -> {dest_ip}")
            except Exception as e:
                print(f"DB error: {e}")

if __name__ == "__main__":
    main()
