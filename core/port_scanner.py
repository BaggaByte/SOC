import socket
import concurrent.futures

class FastPortScanner:
    def __init__(self, target_ip="127.0.0.1"):
        self.target_ip = target_ip
        self.open_ports = []
        
        # Different profiles based on UI selection
        self.profiles = {
            "quick_tcp": [21, 22, 23, 25, 53, 80, 110, 135, 139, 143, 443, 445, 3389, 8080],
            "full_syn": list(range(1, 1025)), # Scans first 1024 ports
            "service_detection": [22, 80, 443, 3306, 5432, 27017], # Common DB/Web ports
            "vulnerability_scan": [21, 22, 23, 445, 3389] # Ports commonly exploited
        }

    def scan_port(self, port):
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(0.5) # Faster timeout
            result = sock.connect_ex((self.target_ip, port))
            if result == 0:
                self.open_ports.append(port)
            sock.close()
        except:
            pass

    def run_scan(self, profile="quick_tcp"):
        """Runs the scan based on the selected UI profile."""
        print(f"[*] Executing {profile} scan on {self.target_ip}...")
        self.open_ports = []
        
        # Get the list of ports based on the profile, default to quick_tcp if not found
        ports_to_scan = self.profiles.get(profile, self.profiles["quick_tcp"])
        
        with concurrent.futures.ThreadPoolExecutor(max_workers=20) as executor:
            executor.map(self.scan_port, ports_to_scan)
            
        # Your new UI expects a dictionary returned with the key 'open_ports'
        return {"open_ports": sorted(self.open_ports)}