-- Drop and recreate tables with proper structure
DROP TABLE IF EXISTS alerts CASCADE;
DROP TABLE IF EXISTS cases CASCADE;
DROP TABLE IF EXISTS analytics CASCADE;
DROP TABLE IF EXISTS audit_log CASCADE;

-- Create alerts table with proper columns
CREATE TABLE alerts (
    id SERIAL PRIMARY KEY,
    timestamp TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP,
    rule_name VARCHAR(255),
    rule_level INTEGER,
    severity VARCHAR(20),
    src_ip VARCHAR(45),
    dst_ip VARCHAR(45),
    src_port INTEGER,
    dst_port INTEGER,
    protocol VARCHAR(10),
    full_log TEXT,
    status VARCHAR(20) DEFAULT 'new',
    ai_analysis JSONB,
    created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP
);

-- Create index for faster queries
CREATE INDEX idx_alerts_timestamp ON alerts(timestamp DESC);
CREATE INDEX idx_alerts_severity ON alerts(severity);
CREATE INDEX idx_alerts_src_ip ON alerts(src_ip);

-- Insert sample data with different dates
INSERT INTO alerts (timestamp, rule_name, rule_level, severity, src_ip, dst_ip, full_log, status) VALUES
    (NOW() - INTERVAL '5 minutes', 'SSH Brute Force Attack', 12, 'Critical', '45.33.32.156', '192.168.1.100', 'Failed password for root from 45.33.32.156 port 22 ssh2', 'new'),
    (NOW() - INTERVAL '15 minutes', 'Port Scan Detected', 8, 'High', '192.168.1.50', '192.168.1.100', 'Nmap port scan detected: ports 22,80,443,3306 scanned', 'investigating'),
    (NOW() - INTERVAL '30 minutes', 'Malware Detection', 15, 'Critical', '10.0.0.45', 'internal', 'Trojan detected: C:\\Windows\\Temp\\malware.exe', 'new'),
    (NOW() - INTERVAL '1 hour', 'SQL Injection Attempt', 10, 'High', '203.0.113.5', 'web-server', 'SQL injection attempt on login form: admin'' OR ''1''=''1', 'investigating'),
    (NOW() - INTERVAL '2 hours', 'Failed Login Attempts', 7, 'Medium', '8.8.8.8', 'mail-server', 'Multiple failed login attempts for user admin', 'resolved'),
    (NOW() - INTERVAL '3 hours', 'Suspicious PowerShell', 11, 'High', '192.168.1.200', 'workstation-01', 'Encoded PowerShell command detected', 'new'),
    (NOW() - INTERVAL '5 hours', 'Directory Traversal', 8, 'Medium', '1.1.1.1', 'web-server', 'Attempt to access ../../etc/passwd', 'investigating'),
    (NOW() - INTERVAL '8 hours', 'XSS Attack', 6, 'Low', '185.130.5.253', 'web-server', 'Cross-site scripting attempt: <script>alert(1)</script>', 'resolved'),
    (NOW() - INTERVAL '12 hours', 'RDP Brute Force', 12, 'Critical', '94.102.61.78', '192.168.1.50', 'Multiple RDP login attempts from external IP', 'new'),
    (NOW() - INTERVAL '1 day', 'DNS Tunneling', 9, 'High', '8.8.4.4', 'dns-server', 'Suspicious DNS queries detected', 'investigating'),
    (NOW() - INTERVAL '2 days', 'SMB Enumeration', 7, 'Medium', '192.168.1.100', 'file-server', 'SMB share enumeration detected', 'resolved'),
    (NOW() - INTERVAL '3 days', 'ICMP Flood', 13, 'Critical', '45.33.32.156', 'gateway', 'ICMP flood attack detected', 'new');

-- Create analytics table
CREATE TABLE analytics (
    id SERIAL PRIMARY KEY,
    date DATE NOT NULL UNIQUE,
    total_alerts INTEGER DEFAULT 0,
    critical_alerts INTEGER DEFAULT 0,
    high_alerts INTEGER DEFAULT 0,
    medium_alerts INTEGER DEFAULT 0,
    low_alerts INTEGER DEFAULT 0,
    auto_responses INTEGER DEFAULT 0,
    created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP
);

-- Insert analytics data
INSERT INTO analytics (date, total_alerts, critical_alerts, high_alerts, medium_alerts, low_alerts, auto_responses)
SELECT 
    DATE(timestamp) as date,
    COUNT(*) as total,
    COUNT(CASE WHEN severity = 'Critical' THEN 1 END) as critical,
    COUNT(CASE WHEN severity = 'High' THEN 1 END) as high,
    COUNT(CASE WHEN severity = 'Medium' THEN 1 END) as medium,
    COUNT(CASE WHEN severity = 'Low' THEN 1 END) as low,
    FLOOR(RANDOM() * 10)::int as auto_responses
FROM alerts
GROUP BY DATE(timestamp)
ON CONFLICT (date) DO UPDATE SET
    total_alerts = EXCLUDED.total_alerts,
    critical_alerts = EXCLUDED.critical_alerts,
    high_alerts = EXCLUDED.high_alerts,
    medium_alerts = EXCLUDED.medium_alerts,
    low_alerts = EXCLUDED.low_alerts;

-- Create audit_log table
CREATE TABLE audit_log (
    id SERIAL PRIMARY KEY,
    action VARCHAR(50),
    entity_type VARCHAR(50),
    entity_id VARCHAR(100),
    details JSONB,
    created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP
);

-- Insert audit log for auto responses
INSERT INTO audit_log (action, entity_type, entity_id, details) VALUES
    ('auto_response', 'alert', '1', '{"action": "block_ip", "ip": "45.33.32.156"}'),
    ('auto_response', 'alert', '3', '{"action": "isolate_host", "host": "10.0.0.45"}'),
    ('auto_response', 'alert', '9', '{"action": "block_ip", "ip": "94.102.61.78"}');

SELECT 'Database setup complete!' as status;
SELECT COUNT(*) as total_alerts FROM alerts;
