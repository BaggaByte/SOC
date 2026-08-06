import sqlite3
from datetime import datetime

class DBManager:
    def __init__(self, db_name="soc_data.db"):
        self.conn = sqlite3.connect(db_name, check_same_thread=False)
        self.cursor = self.conn.cursor()
        self.create_tables()

    def create_tables(self):
        # Upgraded System Metrics Table
        self.cursor.execute('''CREATE TABLE IF NOT EXISTS system_metrics
                               (timestamp TEXT, cpu_percent REAL, ram_percent REAL, 
                                disk_percent REAL, network_in REAL, network_out REAL, 
                                active_connections INTEGER)''')
        
        # Upgraded Alerts Table (IDS)
        self.cursor.execute('''CREATE TABLE IF NOT EXISTS alerts
                               (timestamp TEXT, severity TEXT, event_type TEXT, 
                                source_ip TEXT, dest_ip TEXT, description TEXT, 
                                mitre_attack_id TEXT, confidence_score INTEGER)''')
        self.conn.commit()

    def insert_sys_metrics(self, cpu, ram, disk, net_in=0.0, net_out=0.0, connections=0):
        """Inserts system health and network throughput data."""
        now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        self.cursor.execute("""
            INSERT INTO system_metrics 
            VALUES (?, ?, ?, ?, ?, ?, ?)
        """, (now, cpu, ram, disk, net_in, net_out, connections))
        self.conn.commit()
        
    def get_latest_sys_metrics(self, limit=50):
        self.cursor.execute("SELECT * FROM system_metrics ORDER BY timestamp DESC LIMIT ?", (limit,))
        return self.cursor.fetchall()

    def insert_alert(self, severity, event_type, source_ip, dest_ip, description, mitre_id, confidence):
        """Inserts a new threat alert with MITRE mapping and confidence scoring."""
        now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        self.cursor.execute("""
            INSERT INTO alerts 
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        """, (now, severity, event_type, source_ip, dest_ip, description, mitre_id, confidence))
        self.conn.commit()