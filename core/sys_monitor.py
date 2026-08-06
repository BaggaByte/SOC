import psutil
import time

class SystemMonitor:
    def __init__(self, db_manager):
        self.db = db_manager
        # Store initial network counters to calculate the difference later
        self.last_net_io = psutil.net_io_counters()

    def get_network_throughput(self):
        """Calculates MB sent and received since the last check."""
        current_net_io = psutil.net_io_counters()
        
        # Calculate difference in bytes
        bytes_sent = current_net_io.bytes_sent - self.last_net_io.bytes_sent
        bytes_recv = current_net_io.bytes_recv - self.last_net_io.bytes_recv
        
        # Update the baseline for the next interval
        self.last_net_io = current_net_io
        
        # Convert bytes to Megabytes (MB)
        mb_sent = bytes_sent / (1024 * 1024)
        mb_recv = bytes_recv / (1024 * 1024)
        
        return round(mb_recv, 2), round(mb_sent, 2)

    def get_active_connections(self):
        """Counts the number of active TCP/UDP connections."""
        try:
            # We filter for 'inet' to get IPv4 and IPv6 connections
            connections = psutil.net_connections(kind='inet')
            return len(connections)
        except psutil.AccessDenied:
            # Without admin rights, psutil might not see ALL connections
            return 0

    def collect_metrics(self):
        """Gathers system health and network data, then pushes to DB."""
        # 1. Core Resources
        cpu = psutil.cpu_percent(interval=1)
        ram = psutil.virtual_memory().percent
        disk = psutil.disk_usage('/').percent
        
        # 2. Network Telemetry
        net_in, net_out = self.get_network_throughput()
        active_conns = self.get_active_connections()
        
        # Push to the new upgraded database schema
        self.db.insert_sys_metrics(cpu, ram, disk, net_in, net_out, active_conns)
        
        return cpu, ram, disk, net_in, net_out, active_conns

    def start(self, interval=5):
        print(f"[*] Starting Advanced Telemetry Monitor (logging every {interval}s)...")
        while True:
            try:
                self.collect_metrics()
                # cpu_percent(interval=1) takes 1 second, so we sleep for interval - 1
                time.sleep(max(0, interval - 1)) 
            except Exception as e:
                print(f"[!] System Monitor Error: {e}")
                time.sleep(interval)