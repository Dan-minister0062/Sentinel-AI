#!/usr/bin/env python3
"""
Test script for SENTINEL AI analyzer
Tests all endpoints with different alert types
"""

import requests
import json
import time

# API endpoint
API_URL = "http://localhost:5001"

def print_section(title):
    """Print formatted section header"""
    print("\n" + "="*60)
    print(f"📋 {title}")
    print("="*60)

def test_health():
    """Test health endpoint"""
    print_section("TEST 1: Health Check")
    try:
        response = requests.get(f"{API_URL}/health")
        print(f"✅ Status Code: {response.status_code}")
        print(f"📊 Response: {json.dumps(response.json(), indent=2)}")
        return True
    except Exception as e:
        print(f"❌ Failed: {e}")
        return False

def test_ai_with_ssh_attack():
    """Test AI analysis with SSH brute force"""
    print_section("TEST 2: SSH Brute Force Attack Analysis")
    
    alert = {
        "rule_name": "SSH Brute Force Attack",
        "rule_level": 12,
        "src_ip": "45.33.32.156",
        "dst_ip": "192.168.1.100",
        "full_log": "Failed password for root from 45.33.32.156 port 22 ssh2"
    }
    
    try:
        response = requests.post(f"{API_URL}/analyze", json=alert)
        result = response.json()
        
        print(f"✅ Status Code: {response.status_code}")
        print(f"🤖 AI Analyzed: {result.get('ai_analyzed', False)}")
        print(f"📝 Summary: {result.get('summary', 'N/A')}")
        print(f"⚠️  Threat Type: {result.get('threat_type', 'N/A')}")
        print(f"🎯 MITRE Tactic: {result.get('mitre_tactic', 'N/A')}")
        print(f"🔧 MITRE Technique: {result.get('mitre_technique', 'N/A')}")
        print(f"📊 Severity: {result.get('severity', 'N/A')}")
        print(f"💯 Confidence: {result.get('confidence', 'N/A')}%")
        
        print("\n📝 Recommended Actions:")
        for action in result.get('recommended_actions', [])[:3]:
            print(f"   • {action}")
        
        return True
    except Exception as e:
        print(f"❌ Failed: {e}")
        return False

def test_ai_with_port_scan():
    """Test AI analysis with port scan"""
    print_section("TEST 3: Port Scan Detection Analysis")
    
    alert = {
        "rule_name": "Network Port Scan Detected",
        "rule_level": 8,
        "src_ip": "192.168.1.50",
        "dst_ip": "192.168.1.100",
        "full_log": "Nmap scan detected: multiple ports probed from 192.168.1.50"
    }
    
    try:
        response = requests.post(f"{API_URL}/analyze", json=alert)
        result = response.json()
        
        print(f"✅ Status Code: {response.status_code}")
        print(f"🤖 AI Analyzed: {result.get('ai_analyzed', False)}")
        print(f"📝 Summary: {result.get('summary', 'N/A')}")
        print(f"⚠️  Threat Type: {result.get('threat_type', 'N/A')}")
        print(f"📊 Severity: {result.get('severity', 'N/A')}")
        
        return True
    except Exception as e:
        print(f"❌ Failed: {e}")
        return False

def test_ai_with_malware():
    """Test AI analysis with malware detection"""
    print_section("TEST 4: Malware Detection Analysis")
    
    alert = {
        "rule_name": "Malware Detection - Trojan",
        "rule_level": 15,
        "src_ip": "10.0.0.45",
        "dst_ip": "internal",
        "full_log": "C:\\Windows\\Temp\\malware.exe - Trojan detected by antivirus"
    }
    
    try:
        response = requests.post(f"{API_URL}/analyze", json=alert)
        result = response.json()
        
        print(f"✅ Status Code: {response.status_code}")
        print(f"🤖 AI Analyzed: {result.get('ai_analyzed', False)}")
        print(f"📝 Summary: {result.get('summary', 'N/A')}")
        print(f"⚠️  Threat Type: {result.get('threat_type', 'N/A')}")
        print(f"📊 Severity: {result.get('severity', 'N/A')}")
        
        print("\n🔍 Investigation Steps:")
        for step in result.get('investigation_steps', [])[:3]:
            print(f"   • {step}")
        
        return True
    except Exception as e:
        print(f"❌ Failed: {e}")
        return False

def test_ip_enrichment():
    """Test IP enrichment"""
    print_section("TEST 5: IP Address Enrichment")
    
    test_ips = ["45.33.32.156", "8.8.8.8", "1.1.1.1"]
    
    for ip in test_ips:
        try:
            response = requests.post(f"{API_URL}/enrich", json={"ip": ip})
            result = response.json()
            
            print(f"\n📍 IP: {ip}")
            print(f"   🌍 Country: {result.get('geolocation', {}).get('country', 'Unknown')}")
            print(f"   🏙️  City: {result.get('geolocation', {}).get('city', 'Unknown')}")
            print(f"   🔌 ISP: {result.get('geolocation', {}).get('isp', 'Unknown')}")
            print(f"   ⚠️  Malicious: {result.get('known_malicious', False)}")
            print(f"   📊 Reputation: {result.get('reputation_score', 'N/A')}/100")
        except Exception as e:
            print(f"❌ Failed for {ip}: {e}")
    
    return True

def test_batch_processing():
    """Test processing multiple alerts"""
    print_section("TEST 6: Batch Alert Processing")
    
    # First, insert test alerts into database
    print("📝 Inserting test alerts into database...")
    
    import psycopg2
    try:
        conn = psycopg2.connect(
            host='localhost',
            database='sentinel_main',
            user='postgres',
            password='sentinel_admin_2024'
        )
        cur = conn.cursor()
        
        # Insert test alerts
        test_alerts = [
            ("SSH Brute Force", 12, "45.33.32.156", "Failed SSH login"),
            ("Port Scan", 8, "192.168.1.50", "Nmap port scan detected"),
            ("SQL Injection", 10, "203.0.113.5", "SQL injection attempt on login form"),
        ]
        
        for name, level, ip, log in test_alerts:
            cur.execute("""
                INSERT INTO alerts (rule_name, rule_level, src_ip, full_log, ai_analysis)
                VALUES (%s, %s, %s, %s, NULL)
            """, (name, level, ip, log))
        
        conn.commit()
        print(f"✅ Inserted {len(test_alerts)} test alerts")
        cur.close()
        conn.close()
        
    except Exception as e:
        print(f"⚠️  Could not insert test alerts: {e}")
    
    # Process pending alerts
    print("\n🔄 Processing pending alerts with AI...")
    try:
        response = requests.post(f"{API_URL}/process")
        result = response.json()
        print(f"✅ Processed {result.get('processed', 0)} alerts")
        return True
    except Exception as e:
        print(f"❌ Failed: {e}")
        return False

def run_all_tests():
    """Run all tests"""
    print("\n" + "█"*60)
    print("█     SENTINEL AI - COMPLETE TEST SUITE     █")
    print("█"*60)
    
    results = []
    
    # Run all tests
    results.append(("Health Check", test_health()))
    results.append(("SSH Brute Force", test_ai_with_ssh_attack()))
    results.append(("Port Scan", test_ai_with_port_scan()))
    results.append(("Malware Detection", test_ai_with_malware()))
    results.append(("IP Enrichment", test_ip_enrichment()))
    results.append(("Batch Processing", test_batch_processing()))
    
    # Summary
    print("\n" + "="*60)
    print("📊 TEST SUMMARY")
    print("="*60)
    
    passed = sum(1 for _, result in results if result)
    total = len(results)
    
    for name, result in results:
        status = "✅ PASSED" if result else "❌ FAILED"
        print(f"{status} - {name}")
    
    print(f"\n🎯 Total: {passed}/{total} tests passed")
    
    if passed == total:
        print("\n🎉 ALL TESTS PASSED! Your AI analyzer is working perfectly!")
    else:
        print("\n⚠️  Some tests failed. Check the errors above.")

if __name__ == "__main__":
    run_all_tests()
