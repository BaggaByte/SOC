import threading
import time
from database import DBManager
from core import NetworkSniffer, SystemMonitor

# Initialize the shared database connection
db = DBManager()

def start_sys_monitor():
    """Runs the system resource monitor"""
    monitor = SystemMonitor(db)
    monitor.start(interval=5)

def start_sniffer():
    """Runs the scapy network sniffer"""
    sniffer = NetworkSniffer(db)
    sniffer.start()

if __name__ == "__main__":
    print("[*] Starting Advanced SOC Daemon...")
    
    # 1. Start System Monitor Thread
    sys_thread = threading.Thread(target=start_sys_monitor, daemon=True)
    sys_thread.start()
    
    # 2. Start Network Sniffer Thread
    sniff_thread = threading.Thread(target=start_sniffer, daemon=True)
    sniff_thread.start()
    
    # Keep the main program running to hold the threads open
    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        print("\n[*] Shutting down SOC Daemon safely.")