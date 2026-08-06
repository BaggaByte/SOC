import requests
from functools import lru_cache

class ThreatIntel:
    def __init__(self):
        # We use ip-api.com for frictionless, keyless IP geolocation
        self.base_url = "http://ip-api.com/json/"

    @lru_cache(maxsize=100)
    def get_geo_location(self, ip_address):
        """
        Fetches the geographical location of an IP address.
        Uses lru_cache to remember recent IPs and avoid spamming the API.
        """
        # Immediately return placeholder data for internal/local IPs
        if ip_address.startswith(("192.168.", "10.", "127.", "172.")):
            return {
                "status": "success", 
                "country": "Local Network", 
                "city": "Internal", 
                "isp": "Private Router"
            }

        try:
            # Requesting specific fields to keep the response lightweight
            response = requests.get(
                f"{self.base_url}{ip_address}?fields=status,message,country,city,isp", 
                timeout=3
            )
            
            if response.status_code == 200:
                data = response.json()
                if data.get("status") == "success":
                    return data
            return None
            
        except requests.exceptions.RequestException as e:
            print(f"[!] ThreatIntel API Connection Error: {e}")
            return None

    def format_alert_info(self, ip_address):
        """
        Formats the raw API dictionary into a clean string for our database.
        """
        geo_data = self.get_geo_location(ip_address)
        
        if geo_data and geo_data.get("status") == "success":
            city = geo_data.get('city', 'Unknown')
            country = geo_data.get('country', 'Unknown')
            isp = geo_data.get('isp', 'Unknown')
            return f"Location: {city}, {country} | ISP: {isp}"
            
        return "Location: Unknown | ISP: Unknown"

# Quick test block: This only runs if you execute this file directly
if __name__ == "__main__":
    intel = ThreatIntel()
    print("[*] Testing Threat Intel API...")
    
    # Testing a known public IP (Google's public DNS)
    test_ip = "8.8.8.8"
    result = intel.format_alert_info(test_ip)
    
    print(f"IP: {test_ip} -> {result}")