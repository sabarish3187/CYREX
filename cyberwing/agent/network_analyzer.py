import re
from collections import Counter, defaultdict

class NetworkAnalyzer:
    """Analyzes network logs / PCAP descriptions / firewall exports"""

    SUSPICIOUS_PORTS = {
        22: "SSH", 23: "Telnet", 3389: "RDP", 4444: "Metasploit",
        1337: "Leet/Backdoor", 6667: "IRC/Botnet", 8888: "Alt HTTP",
        9001: "Tor", 5900: "VNC", 2222: "Alt SSH"
    }

    def analyze_connections(self, text: str) -> dict:
        port_matches = re.findall(r':(\d{2,5})', text)
        port_counts = Counter(int(p) for p in port_matches if p.isdigit())

        flagged_ports = {
            port: {"service": self.SUSPICIOUS_PORTS.get(port, "Unknown"), "count": count}
            for port, count in port_counts.items()
            if port in self.SUSPICIOUS_PORTS
        }

        # Detect port scanning (many unique ports from one IP)
        ip_ports = defaultdict(set)
        for match in re.finditer(r'(\d+\.\d+\.\d+\.\d+):(\d+)', text):
            ip_ports[match.group(1)].add(int(match.group(2)))

        port_scanners = {ip: len(ports) for ip, ports in ip_ports.items() if len(ports) > 20}

        return {
            "flagged_ports": flagged_ports,
            "port_scanners": port_scanners,
            "total_unique_ips": len(ip_ports),
        }
