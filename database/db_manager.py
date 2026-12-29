import sqlite3
from pathlib import Path
from threading import RLock
from datetime import datetime, timedelta

REQUIRED_COLUMNS = {
    "system_metrics": "timestamp cpu_percent ram_percent disk_percent network_in network_out active_connections",
    "alerts": "timestamp severity event_type source_ip dest_ip description mitre_attack_id confidence_score",
}


def validate_schema(connection):
    tables = {r[0] for r in connection.execute("SELECT name FROM sqlite_master WHERE type='table'")}
    for table, columns in REQUIRED_COLUMNS.items():
        if table not in tables:
            raise ValueError("Missing SOC table")
        available = {r[1] for r in connection.execute(f"PRAGMA table_info({table})")}
        if not set(columns.split()).issubset(available):
            raise ValueError("Unsupported SOC schema")


class DBManager:
    def __init__(self, db_name="soc_data.db", *, read_only=False):
        self.lock = RLock()
        if read_only:
            uri = Path(db_name).resolve(strict=True).as_uri() + "?mode=ro"
            self.conn = sqlite3.connect(uri, uri=True, check_same_thread=False)
            try:
                self.conn.execute("PRAGMA trusted_schema=OFF")
                self.conn.execute("PRAGMA query_only=ON")
                validate_schema(self.conn)
            except Exception:
                self.conn.close()
                raise
        else:
            self.conn = sqlite3.connect(db_name, check_same_thread=False)
            self.create_tables()

    def create_tables(self):
        # Upgraded System Metrics Table
        self.conn.execute('''CREATE TABLE IF NOT EXISTS system_metrics
                               (timestamp TEXT, cpu_percent REAL, ram_percent REAL,
                                disk_percent REAL, network_in REAL, network_out REAL,
                                active_connections INTEGER)''')

        # Upgraded Alerts Table (IDS)
        self.conn.execute('''CREATE TABLE IF NOT EXISTS alerts
                               (timestamp TEXT, severity TEXT, event_type TEXT,
                                source_ip TEXT, dest_ip TEXT, description TEXT,
                                mitre_attack_id TEXT, confidence_score INTEGER)''')
        self.conn.execute("CREATE INDEX IF NOT EXISTS metrics_timestamp ON system_metrics(timestamp)")
        self.conn.execute("CREATE INDEX IF NOT EXISTS alerts_timestamp ON alerts(timestamp)")
        self.conn.commit()

    def insert_sys_metrics(self, cpu, ram, disk, net_in=0.0, net_out=0.0, connections=0):
        """Inserts system health and network throughput data."""
        now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        with self.lock, self.conn:
            self.conn.execute("""
                INSERT INTO system_metrics
                VALUES (?, ?, ?, ?, ?, ?, ?)
            """, (now, cpu, ram, disk, net_in, net_out, connections))

    def get_latest_sys_metrics(self, limit=50):
        if type(limit) is not int or limit < 0:
            raise ValueError("limit must be a non-negative integer")
        return self.query("SELECT * FROM system_metrics ORDER BY timestamp DESC, rowid DESC LIMIT ?", (limit,))

    def query(self, sql, params=()):
        with self.lock:
            return self.conn.execute(sql, params).fetchall()

    def insert_alert(self, severity, event_type, source_ip, dest_ip, description, mitre_id, confidence):
        """Inserts a new threat alert with MITRE mapping and confidence scoring."""
        now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        with self.lock, self.conn:
            self.conn.execute("""
                INSERT INTO alerts
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """, (now, severity, event_type, source_ip, dest_ip, description, mitre_id, confidence))

    def recent_alerts(self, severities, minutes=1440, search="", limit=30):
        """Filter local timestamps and literal address fragments before truncation."""
        if not severities:
            return []
        if type(minutes) is not int or minutes < 1 or type(limit) is not int or not 1 <= limit <= 10000:
            raise ValueError("invalid alert window or limit")
        now = datetime.now()
        params = [*severities, (now - timedelta(minutes=minutes)).strftime("%Y-%m-%d %H:%M:%S"),
                  now.strftime("%Y-%m-%d %H:%M:%S"), search, search, limit]
        placeholders = ",".join("?" for _ in severities)
        return self.query(f"""
            SELECT timestamp, severity, event_type, source_ip, dest_ip, description,
                   mitre_attack_id, confidence_score FROM alerts
            WHERE severity IN ({placeholders}) AND timestamp BETWEEN ? AND ?
              AND (instr(lower(coalesce(source_ip,'')), lower(?)) > 0
                   OR instr(lower(coalesce(dest_ip,'')), lower(?)) > 0)
            ORDER BY timestamp DESC, rowid DESC LIMIT ?
        """, params)
