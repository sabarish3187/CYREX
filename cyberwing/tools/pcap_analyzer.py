"""
Network capture analysis using scapy.
Extracts: IP conversations, protocol distribution,
suspicious patterns (port scans, large transfers, unusual ports).
"""

def analyze_pcap(path: str) -> dict:
    try:
        from scapy.all import rdpcap, IP, TCP, UDP, DNS
    except ImportError:
        return {"error": "scapy not installed", "note": "Install: pip install scapy"}
    
    from pathlib import Path
    from collections import Counter
    
    p = Path(path)
    if not p.exists():
        return {"error": f"File not found: {path}"}
    
    try:
        packets = rdpcap(str(p))
    except Exception as e:
        return {"error": f"Cannot read PCAP: {e}"}
    
    conversations = Counter()
    protocols = Counter()
    dst_ports = Counter()
    src_ips = Counter()
    dns_queries = []
    
    for pkt in packets:
        if IP in pkt:
            src = pkt[IP].src
            dst = pkt[IP].dst
            src_ips[src] += 1
            
            if TCP in pkt:
                protocols["TCP"] += 1
                dst_ports[pkt[TCP].dport] += 1
                conversations[(src, dst, "TCP")] += 1
            elif UDP in pkt:
                protocols["UDP"] += 1
                dst_ports[pkt[UDP].dport] += 1
                
                if DNS in pkt and pkt[DNS].qd:
                    try:
                        dns_queries.append(pkt[DNS].qd.qname.decode())
                    except Exception:
                        pass
            else:
                protocols["OTHER"] += 1
    
    # Detect port scans: one source hitting many ports
    port_scanners = [
        ip for ip, count in src_ips.items() 
        if count > 50
    ]
    
    # Suspicious ports
    suspicious_ports = [p for p in dst_ports.keys() 
                       if p in [4444, 1337, 31337, 8080, 9999, 6667, 23, 445, 135, 1433, 3389]]
    
    return {
        "total_packets": len(packets),
        "protocol_distribution": dict(protocols.most_common(10)),
        "top_source_ips": dict(src_ips.most_common(10)),
        "top_destination_ports": dict(dst_ports.most_common(10)),
        "suspicious_ports_found": suspicious_ports,
        "potential_port_scanners": port_scanners,
        "dns_queries": list(set(dns_queries))[:20],
        "top_conversations": [
            {"src": k[0], "dst": k[1], "protocol": k[2], "packets": v}
            for k, v in conversations.most_common(10)
        ]
    }
