\-- =============================================
-- SENTINEL AI - Database Schema
-- PostgreSQL Database for Security Platform
-- =============================================

-- Enable UUID extension for unique IDs
CREATE EXTENSION IF NOT EXISTS "uuid-ossp";

-- =============================================
-- 1. ALERTS TABLE - Stores all security alerts
-- =============================================
CREATE TABLE IF NOT EXISTS alerts (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    alert_id VARCHAR(100),
    timestamp TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP,
    rule_id VARCHAR(50),
    rule_name VARCHAR(255),
    rule_level INTEGER,
    severity VARCHAR(20),
    src_ip VARCHAR(45),
    dst_ip VARCHAR(45),
    src_port INTEGER,
    dst_port INTEGER,
    protocol VARCHAR(10),
    full_log TEXT,
    agent_name VARCHAR(100),
    agent_ip VARCHAR(45),
    location VARCHAR(255),
    status VARCHAR(20) DEFAULT 'new',
    ai_analysis JSONB,
    created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP
);

-- Create indexes for faster searching
CREATE INDEX idx_alerts_timestamp ON alerts(timestamp DESC);
CREATE INDEX idx_alerts_severity ON alerts(severity);
CREATE INDEX idx_alerts_src_ip ON alerts(src_ip);
CREATE INDEX idx_alerts_status ON alerts(status);

-- =============================================
-- 2. CASES TABLE - Incident management
-- =============================================
CREATE TABLE IF NOT EXISTS cases (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    case_number VARCHAR(20) UNIQUE,
    title VARCHAR(255) NOT NULL,
    description TEXT,
    severity VARCHAR(20),
    status VARCHAR(20) DEFAULT 'open',
    assignee VARCHAR(100),
    alert_ids UUID[],
    created_by VARCHAR(100),
    created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP,
    resolved_at TIMESTAMP WITH TIME ZONE,
    resolution_notes TEXT,
    updated_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP
);

CREATE INDEX idx_cases_status ON cases(status);
CREATE INDEX idx_cases_severity ON cases(severity);

-- =============================================
-- 3. ANALYTICS TABLE - Daily statistics
-- =============================================
CREATE TABLE IF NOT EXISTS analytics (
    id SERIAL PRIMARY KEY,
    date DATE NOT NULL,
    total_alerts INTEGER DEFAULT 0,
    critical_alerts INTEGER DEFAULT 0,
    high_alerts INTEGER DEFAULT 0,
    medium_alerts INTEGER DEFAULT 0,
    low_alerts INTEGER DEFAULT 0,
    auto_responses INTEGER DEFAULT 0,
    avg_response_time NUMERIC(10,2),
    created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP,
    UNIQUE(date)
);

-- =============================================
-- 4. CONFIGURATION TABLE - System settings
-- =============================================
CREATE TABLE IF NOT EXISTS config (
    key VARCHAR(100) PRIMARY KEY,
    value TEXT,
    description TEXT,
    updated_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP
);

-- Insert default configuration
INSERT INTO config (key, value, description) VALUES
    ('auto_block_threshold', '10', 'Failed attempts before auto-block'),
    ('slack_webhook', '', 'Slack webhook URL'),
    ('email_alerts_enabled', 'true', 'Enable email notifications'),
    ('ai_analysis_enabled', 'true', 'Enable AI threat analysis'),
    ('response_playbooks_enabled', 'true', 'Enable automated responses')
ON CONFLICT (key) DO NOTHING;

-- =============================================
-- 5. AUDIT LOG - Track all actions
-- =============================================
CREATE TABLE IF NOT EXISTS audit_log (
    id SERIAL PRIMARY KEY,
    user_id VARCHAR(100),
    action VARCHAR(50),
    entity_type VARCHAR(50),
    entity_id VARCHAR(100),
    details JSONB,
    ip_address VARCHAR(45),
    created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP
);

CREATE INDEX idx_audit_created_at ON audit_log(created_at DESC);

-- =============================================
-- 6. AUTO-UPDATE TIMESTAMP FUNCTION
-- =============================================
CREATE OR REPLACE FUNCTION update_updated_at_column()
RETURNS TRIGGER AS $$
BEGIN
    NEW.updated_at = CURRENT_TIMESTAMP;
    RETURN NEW;
END;
$$ language 'plpgsql';

-- Create triggers for auto-update
CREATE TRIGGER update_alerts_updated_at BEFORE UPDATE ON alerts
    FOR EACH ROW EXECUTE FUNCTION update_updated_at_column();

CREATE TRIGGER update_cases_updated_at BEFORE UPDATE ON cases
    FOR EACH ROW EXECUTE FUNCTION update_updated_at_column();

-- =============================================
-- 7. HELPER VIEWS FOR DASHBOARD
-- =============================================

-- Alert summary by date
CREATE OR REPLACE VIEW alert_summary AS
SELECT 
    DATE(timestamp) as date,
    COUNT(*) as total,
    COUNT(CASE WHEN severity = 'Critical' THEN 1 END) as critical,
    COUNT(CASE WHEN severity = 'High' THEN 1 END) as high,
    COUNT(CASE WHEN severity = 'Medium' THEN 1 END) as medium,
    COUNT(CASE WHEN severity = 'Low' THEN 1 END) as low
FROM alerts
GROUP BY DATE(timestamp)
ORDER BY date DESC;

-- Top attackers
CREATE OR REPLACE VIEW top_attackers AS
SELECT 
    src_ip,
    COUNT(*) as attack_count,
    MAX(timestamp) as last_seen
FROM alerts
WHERE src_ip IS NOT NULL AND src_ip != 'unknown'
GROUP BY src_ip
ORDER BY attack_count DESC
LIMIT 50;

-- =============================================
-- 8. SAMPLE TEST DATA
-- =============================================
INSERT INTO alerts (rule_name, rule_level, severity, src_ip, full_log)
SELECT 
    'SSH Brute Force Attack',
    12,
    'High',
    '192.168.1.' || (generate_series % 254 + 1),
    'Failed password for root from 192.168.1.' || (generate_series % 254 + 1)
FROM generate_series(1, 10)
ON CONFLICT DO NOTHING;

-- Show completion message
DO $$
BEGIN
    RAISE NOTICE '✅ Database schema created successfully!';
    RAISE NOTICE '📊 Tables created: alerts, cases, analytics, config, audit_log';
    RAISE NOTICE '🔍 Sample data inserted: 10 test alerts';
END $$;
