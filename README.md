# 🛡️ Sentinel AI - Real-Time SIEM & Security Orchestration

![Sentinel AI Dashboard](screenshots/dashboard-main.png)

## 📖 Overview
**Sentinel AI** is a custom-built, lightweight Security Information and Event Management (SIEM) platform designed to ingest, analyze, and visualize real-time network attacks. 

It combines **Suricata** (Intrusion Detection System) with a **Python/PostgreSQL** backend and a **Flask/Socket.IO** frontend to provide a live, interactive dashboard for Security Operations Centers (SOC). 

## 🚀 Key Features
- **Real-Time Threat Detection:** Suricata sniffs network traffic and logs malicious payloads (SQLi, malware downloads, port scans).
- **Live WebSocket Updates:** Alerts appear on the dashboard instantly without refreshing the page.
- **Deep Threat Investigation:** Click any alert to view the Source IP, Destination IP, Ports, and the raw Suricata JSON packet log.
- **Incident Response (SOAR):** Track the lifecycle of an attack by marking alerts as `Pending`, `Detected`, or `Resolved`.
- **Network Mapping:** A dedicated view to trace the source and destination of active attacks.
- **Data Management:** Export alerts to CSV or wipe the database directly from the UI.

## 🏗️ Architecture Pipeline
1. **Suricata (IDS):** Sniffs network traffic on `eth0` and writes alerts to `/var/log/suricata/eve.json`.
2. **Ingestion Script (Python):** Tails the log file, filters out background noise (IPv6/Stream anomalies), and inserts real alerts into PostgreSQL.
3. **Database (PostgreSQL):** Stores alert history and audit logs.
4. **Backend (Flask & Socket.IO):** Serves the web UI and pushes real-time updates via WebSockets.
5. **Frontend (HTML/JS/Chart.js):** Renders the data, charts, and interactive modals.

## 🛠️ Installation & Setup (Kali Linux)

### 1. Prerequisites
```bash
sudo apt update
sudo apt install postgresql suricata python3-venv -y
