import psycopg2

DB_CONFIG = {
    'host': 'localhost',
    'database': 'sentinel_main',
    'user': 'postgres',
    'password': 'sentinel_admin_2024'
}

def test_connection():
    print("⏳ Testing database connection...")
    try:
        conn = psycopg2.connect(**DB_CONFIG)
        cur = conn.cursor()
        cur.execute("SELECT version();")
        db_version = cur.fetchone()
        print(f"✅ Connection successful! PostgreSQL version: {db_version[0]}")
        cur.close()
        conn.close()
    except Exception as e:
        print(f"❌ Connection failed! Error: {e}")

if __name__ == "__main__":
    test_connection()
