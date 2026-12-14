import ipaddress
import re
import socket
from typing import Dict, Any, Optional, Tuple

# Expanded offline intelligence map covering major global ranges
# Format: (cidr, country, isp/org, risk_level, notes)
_INTEL_MAP = [
    # ── Tor / Anonymization ──────────────────────────────────────
    ("185.220.0.0/16",  "TOR EXIT / EU",        "Tor Network Exit Relay",              "CRITICAL", "Known Tor exit relay block"),
    ("185.107.0.0/16",  "TOR EXIT / EU",        "Tor Network Exit Relay",              "CRITICAL", "Known Tor exit relay block"),
    ("199.87.154.0/24", "TOR EXIT / US",        "Tor Network Exit Node",               "CRITICAL", "Known Tor node"),
    ("104.244.72.0/24", "TOR EXIT / US",        "Tor Network Exit Node",               "CRITICAL", "Known Tor node"),
    ("91.108.0.0/16",   "TOR / EU",             "Tor / Proxy Infrastructure",          "CRITICAL", "Tor-associated block"),
    ("91.240.118.0/24", "RU (Russian Fed.)",    "Tor Exit / Bulletproof Host",         "CRITICAL", "Known Tor exit / abuse source"),
    ("94.102.49.0/24",  "NL / Hosting",         "Tor Exit / VPN Provider",             "CRITICAL", "Known Tor exit / privacy host"),
    ("89.234.157.0/24", "FR (France)",          "Tor Exit Node",                       "CRITICAL", "Tor exit"),
    ("163.172.0.0/16",  "FR (France)",          "Online SAS / VPS Host",               "HIGH",     "Cloud VPS, frequent Tor use"),
    ("51.15.0.0/16",    "EU (Multi)",           "Scaleway / VPS Host",                 "MEDIUM",   "Cloud VPS"),

    # ── Russia / CIS ─────────────────────────────────────────────
    ("45.0.0.0/8",      "RU (Russian Fed.)",    "Known Hosting / Multi-hop",           "HIGH",     "RU hosting / bulletproof"),
    ("5.8.0.0/16",      "RU (Russian Fed.)",    "Petersburg Internet Network",          "HIGH",     "RU ISP"),
    ("5.44.0.0/16",     "RU (Russian Fed.)",    "ROSTELECOM / State Telecom",          "HIGH",     "State-linked ISP"),
    ("31.13.0.0/16",    "RU (Russian Fed.)",    "Yandex / Mail.ru",                    "MEDIUM",   "RU tech corp"),
    ("77.88.0.0/16",    "RU (Russian Fed.)",    "Yandex LLC",                          "MEDIUM",   "Search / mail infra"),
    ("46.8.0.0/16",     "RU (Russian Fed.)",    "RU Hosting / VPS",                    "HIGH",     "Bulletproof VPS"),
    ("62.182.0.0/16",   "RU (Russian Fed.)",    "SELECTEL / Hosting",                  "HIGH",     "RU cloud host"),
    ("195.19.0.0/16",   "RU (Russian Fed.)",    "RU ISP",                              "MEDIUM",   ""),

    # ── Ukraine / Eastern EU ──────────────────────────────────────
    ("185.0.0.0/8",     "UA/EU (Multi)",        "Infrastructure Provider",             "MEDIUM",   "Mixed EU hosting"),
    ("188.165.0.0/16",  "UA (Ukraine)",         "OVH UA / Hosting",                   "MEDIUM",   "Cloud hosting"),
    ("91.219.0.0/16",   "UA (Ukraine)",         "UAIX / Hosting",                     "HIGH",     "UA hosting"),

    # ── China ────────────────────────────────────────────────────
    ("1.0.0.0/8",       "CN (China)",           "APNIC / China Telecom",               "HIGH",     "CN telco"),
    ("27.0.0.0/8",      "CN (China)",           "China Unicom / Telecom",              "HIGH",     "CN telco"),
    ("36.0.0.0/8",      "CN (China)",           "China Telecom",                       "HIGH",     "CN telco"),
    ("58.0.0.0/8",      "CN (China)",           "China Telecom",                       "HIGH",     ""),
    ("59.0.0.0/8",      "CN (China)",           "China Unicom",                        "HIGH",     ""),
    ("60.0.0.0/8",      "CN (China)",           "China Telecom",                       "HIGH",     ""),
    ("61.0.0.0/8",      "CN (China)",           "China Telecom/Unicom",                "HIGH",     ""),
    ("114.0.0.0/8",     "CN (China)",           "China Telecom",                       "HIGH",     ""),
    ("116.0.0.0/8",     "CN (China)",           "China Unicom",                        "HIGH",     ""),
    ("121.0.0.0/8",     "CN (China)",           "China Telecom",                       "HIGH",     ""),
    ("122.0.0.0/8",     "CN (China)",           "China Telecom",                       "HIGH",     ""),
    ("125.0.0.0/8",     "CN (China)",           "China Telecom",                       "HIGH",     ""),
    ("175.0.0.0/8",     "CN (China)",           "China Telecom",                       "HIGH",     ""),
    ("182.0.0.0/8",     "CN (China)",           "China Mobile / Telecom",              "HIGH",     ""),
    ("218.0.0.0/8",     "CN (China)",           "China Telecom",                       "HIGH",     ""),
    ("221.0.0.0/8",     "CN (China)",           "China Telecom / Unicom",              "HIGH",     ""),
    ("47.0.0.0/8",      "CN (China)",           "Alibaba Cloud",                       "MEDIUM",   "Cloud infra"),

    # ── North Korea ───────────────────────────────────────────────
    ("175.45.176.0/22", "KP (North Korea)",     "Star JV / State Telecom",             "CRITICAL", "DPRK state-linked IP"),

    # ── Iran ─────────────────────────────────────────────────────
    ("5.160.0.0/16",    "IR (Iran)",            "Shatel Internet",                     "HIGH",     "IR ISP"),
    ("78.157.0.0/16",   "IR (Iran)",            "IR State Telecom",                    "HIGH",     ""),
    ("82.99.0.0/16",    "IR (Iran)",            "IR Hosting",                          "HIGH",     ""),

    # ── USA (Cloud / CDN) ─────────────────────────────────────────
    ("3.0.0.0/8",       "US (USA)",             "Amazon AWS",                          "LOW",      "AWS cloud"),
    ("13.0.0.0/8",      "US (USA)",             "Microsoft Azure",                     "LOW",      "Azure cloud"),
    ("20.0.0.0/8",      "US (USA)",             "Microsoft Azure",                     "LOW",      "Azure cloud"),
    ("23.0.0.0/8",      "US (USA)",             "Akamai CDN",                          "LOW",      "CDN"),
    ("34.0.0.0/8",      "US (USA)",             "Google Cloud",                        "LOW",      "GCP"),
    ("35.0.0.0/8",      "US (USA)",             "Google Cloud",                        "LOW",      "GCP"),
    ("52.0.0.0/8",      "US (USA)",             "Amazon AWS",                          "LOW",      "AWS"),
    ("54.0.0.0/8",      "US (USA)",             "Amazon AWS",                          "LOW",      "AWS"),
    ("142.250.0.0/15",  "US (USA)",             "Google LLC",                          "LOW",      "Google services"),
    ("172.217.0.0/16",  "US (USA)",             "Google LLC",                          "LOW",      "Google services"),
    ("104.16.0.0/13",   "US (USA)",             "Cloudflare CDN",                      "LOW",      "CDN/WAF"),
    ("198.41.128.0/17", "US (USA)",             "Cloudflare CDN",                      "LOW",      "CDN/WAF"),
    ("157.240.0.0/16",  "US (USA)",             "Meta / Facebook",                     "LOW",      "Social infra"),

    # ── Europe (Hosting / VPS) ────────────────────────────────────
    ("31.0.0.0/8",      "EU (Europe)",          "Distributed Proxy / Hosting",         "MEDIUM",   "Mixed EU"),
    ("37.0.0.0/8",      "EU (Europe)",          "EU ISP / Hosting",                    "MEDIUM",   ""),
    ("79.0.0.0/8",      "EU (Europe)",          "EU Telecom",                          "LOW",      ""),
    ("80.0.0.0/8",      "EU (Europe)",          "EU Telecom",                          "LOW",      ""),
    ("81.0.0.0/8",      "EU (Europe)",          "EU Telecom / ISP",                    "LOW",      ""),
    ("82.0.0.0/8",      "EU (Europe)",          "EU ISP",                              "LOW",      ""),
    ("83.0.0.0/8",      "DE/EU",                "EU Hosting / Hetzner",                "LOW",      ""),
    ("88.0.0.0/8",      "EU (Europe)",          "EU Telecom",                          "LOW",      ""),
    ("89.0.0.0/8",      "EU (Europe)",          "EU ISP",                              "LOW",      ""),
    ("91.0.0.0/8",      "EU / RU (Mixed)",      "EU / RU Hosting",                     "MEDIUM",   "Mixed hosting"),
    ("93.0.0.0/8",      "EU (Europe)",          "EU Telecom",                          "LOW",      ""),
    ("94.0.0.0/8",      "EU (Europe)",          "EU ISP / Hosting",                    "MEDIUM",   "Mixed hosting/VPS"),
    ("95.0.0.0/8",      "EU (Europe)",          "EU ISP",                              "LOW",      ""),
    ("176.0.0.0/8",     "EU (Europe)",          "EU Telecom / Hosting",                "MEDIUM",   ""),
    ("178.0.0.0/8",     "EU (Europe)",          "EU ISP",                              "LOW",      ""),
    ("193.0.0.0/8",     "EU (Europe)",          "RIPE NCC / EU ISP",                   "LOW",      ""),
    ("194.0.0.0/8",     "EU (Europe)",          "EU ISP",                              "LOW",      ""),
    ("195.0.0.0/8",     "EU (Europe)",          "EU Hosting",                          "LOW",      ""),
    ("212.0.0.0/8",     "EU (Europe)",          "EU Telecom",                          "LOW",      ""),
    ("213.0.0.0/8",     "EU (Europe)",          "EU Telecom",                          "LOW",      ""),

    # ── Germany (Hetzner / cloud) ─────────────────────────────────
    ("116.202.0.0/15",  "DE (Germany)",         "Hetzner Online",                      "LOW",      "Cloud VPS"),
    ("135.181.0.0/16",  "DE (Germany)",         "Hetzner Online",                      "LOW",      "Cloud VPS"),

    # ── Netherlands (bulletproof) ─────────────────────────────────
    ("185.220.101.0/24","NL (Netherlands)",     "Tor Exit / Privacy Host",             "CRITICAL", "Known Tor exit block"),
    ("185.220.100.0/24","NL (Netherlands)",     "Tor Exit / Privacy Host",             "CRITICAL", "Known Tor exit block"),
    ("195.54.0.0/16",   "NL (Netherlands)",     "NL Hosting / Bulletproof",            "HIGH",     ""),

    # ── India ─────────────────────────────────────────────────────
    ("103.0.0.0/8",     "IN (India)",           "Reliance / Airtel / Local ISP",       "LOW",      "IN ISP"),
    ("49.0.0.0/8",      "IN (India)",           "BSNL / MTNL",                         "LOW",      "IN government telecom"),
    ("106.0.0.0/8",     "IN (India)",           "Bharti Airtel",                       "LOW",      "IN ISP"),
    ("117.0.0.0/8",     "IN (India)",           "BSNL / TATA Teleservices",            "LOW",      "IN ISP"),
    ("122.160.0.0/11",  "IN (India)",           "Bharti Airtel",                       "LOW",      "IN ISP"),
    ("157.32.0.0/11",   "IN (India)",           "Reliance Jio",                        "LOW",      "IN ISP"),
    ("171.48.0.0/12",   "IN (India)",           "Bharti Airtel",                       "LOW",      "IN ISP"),
    ("182.64.0.0/10",   "IN (India)",           "Bharti Airtel",                       "LOW",      "IN ISP"),
    ("203.0.0.0/8",     "APAC (Mixed)",         "APNIC / Asia-Pacific",                "LOW",      "APAC allocation"),

    # ── Brazil / LATAM ────────────────────────────────────────────
    ("177.0.0.0/8",     "BR (Brazil)",          "ANATEL / Brazilian ISP",              "MEDIUM",   "BR ISP"),
    ("179.0.0.0/8",     "BR (Brazil)",          "ANATEL / Brazilian ISP",              "MEDIUM",   "BR ISP"),
    ("189.0.0.0/8",     "LATAM (Mixed)",        "LACNIC / LATAM Telecom",              "MEDIUM",   "LATAM"),
    ("200.0.0.0/8",     "LATAM (Mixed)",        "LACNIC / LATAM",                      "MEDIUM",   ""),
    ("201.0.0.0/8",     "LATAM (Mixed)",        "LACNIC / LATAM",                      "MEDIUM",   ""),

    # ── Africa / Middle East ──────────────────────────────────────
    ("41.0.0.0/8",      "AF (Africa)",          "AFRINIC / African ISP",               "MEDIUM",   "AF allocation"),
    ("105.0.0.0/8",     "AF (Africa)",          "AFRINIC / African ISP",               "MEDIUM",   ""),
    ("197.0.0.0/8",     "AF (Africa)",          "AFRINIC / African ISP",               "MEDIUM",   ""),
    ("78.0.0.0/8",      "ME (Middle East)",     "RIPE / ME ISP",                       "MEDIUM",   ""),
    ("46.0.0.0/8",      "ME/EU (Mixed)",        "EU/ME Hosting",                       "MEDIUM",   ""),
]

# Threat intelligence flags for known malicious infrastructure
_THREAT_INTEL = {
    "91.240.118":  ("THREAT", "Known C2 / Bulletproof host — Tor exit relay block"),
    "94.102.49":   ("THREAT", "Known Tor exit node — frequently used in attacks"),
    "185.220.101": ("THREAT", "Confirmed Tor exit relay — see Tor Project relay list"),
    "185.220.100": ("THREAT", "Confirmed Tor exit relay"),
    "91.108":      ("THREAT", "Tor-associated infrastructure"),
    "45.142.212":  ("HIGH",   "RU bulletproof hosting — known attack source"),
    "45.153.160":  ("THREAT", "Mass-scanning bot infrastructure"),
    "23.129.64":   ("THREAT", "Tor Exit / EFF / Riseup"),
    "199.195.250": ("THREAT", "Tor exit relay"),
    "104.244.72":  ("THREAT", "Tor relay"),
}


def _threat_check(ip: str) -> Optional[Tuple[str, str]]:
    """Check IP against threat intel prefixes (24-bit and 16-bit)."""
    octets = ip.rsplit(".", 1)[0]          # first 3 octets
    octets16 = ip.split(".")[:2]
    key16 = ".".join(octets16)
    return _THREAT_INTEL.get(octets) or _THREAT_INTEL.get(key16)


def _reverse_dns(ip: str) -> str:
    """Best-effort reverse DNS lookup (offline: may fail)."""
    try:
        hostname = socket.gethostbyaddr(ip)[0]
        return hostname[:80]
    except Exception:
        return ""


def get_geo_info(ip: str) -> Dict[str, Any]:
    """
    Returns enriched location leads for a given IP address.
    Uses a large offline intelligence map plus threat intel flags.
    Falls back to best-effort reverse DNS for unknown IPs.
    """
    try:
        ip_obj = ipaddress.ip_address(ip.strip())
    except ValueError:
        return {"error": "Invalid IP address format", "ip": ip}

    # Private / loopback ranges
    if ip_obj.is_private:
        return {
            "ip": ip, "type": "INTERNAL/PRIVATE",
            "country": "OFFLINE_NETWORK",
            "location_lead": "Internal Asset / Private Network",
            "isp_info": "LAN / Intranet",
            "threat_scope": "Potential Insider Threat or Lateral Movement",
            "risk": "MEDIUM",
            "is_malicious_range": False,
        }
    if ip_obj.is_loopback:
        return {
            "ip": ip, "type": "LOOPBACK",
            "country": "LOCALHOST",
            "location_lead": "System Loopback Address",
            "isp_info": "Local Process",
            "threat_scope": "Local Process Activity",
            "risk": "LOW",
            "is_malicious_range": False,
        }

    # Threat intelligence check first
    threat = _threat_check(ip)
    threat_flag = threat[1] if threat else None
    threat_level = threat[0] if threat else None

    # Match against intel map (most specific match wins — try /24 first then /16 then /8)
    matched = None
    for cidr, country, isp, risk, notes in _INTEL_MAP:
        try:
            if ip_obj in ipaddress.ip_network(cidr, strict=False):
                if matched is None:
                    matched = (cidr, country, isp, risk, notes)
                else:
                    # Prefer more specific prefix
                    existing_prefix = int(matched[0].split("/")[1])
                    new_prefix = int(cidr.split("/")[1])
                    if new_prefix > existing_prefix:
                        matched = (cidr, country, isp, risk, notes)
        except Exception:
            continue

    # Build result
    if matched:
        cidr, country, isp, risk, notes = matched
        # Escalate risk if threat intel flagged it
        if threat_level == "THREAT":
            risk = "CRITICAL"
        elif threat_level == "HIGH" and risk not in ("CRITICAL",):
            risk = "HIGH"

        result: Dict[str, Any] = {
            "ip": ip,
            "type": "PUBLIC",
            "country": country,
            "location_lead": f"Geographically attributed to {country}",
            "isp_info": isp,
            "network_range": cidr,
            "threat_scope": f"External Source — {risk} risk profile",
            "risk": risk,
            "is_malicious_range": risk in ("CRITICAL", "HIGH"),
        }
        if threat_flag:
            result["threat_intel"] = threat_flag
        if notes:
            result["notes"] = notes

        # Best-effort reverse DNS
        rdns = _reverse_dns(ip)
        if rdns:
            result["reverse_dns"] = rdns

        return result

    # Unknown range — try reverse DNS for partial enrichment
    rdns = _reverse_dns(ip)
    result = {
        "ip": ip,
        "type": "PUBLIC",
        "country": "UNKNOWN (not in offline database)",
        "location_lead": "Public IP — no offline geo-data available",
        "isp_info": "Unknown Provider",
        "threat_scope": "External Host — manual WHOIS lookup recommended",
        "risk": "MEDIUM",
        "is_malicious_range": False,
    }
    if threat_flag:
        result["threat_intel"] = threat_flag
        result["risk"] = "CRITICAL" if threat_level == "THREAT" else "HIGH"
        result["is_malicious_range"] = True
    if rdns:
        result["reverse_dns"] = rdns
        # Try to infer country from rDNS TLD
        tld_map = {
            ".ru": "RU (Russia)", ".cn": "CN (China)", ".br": "BR (Brazil)",
            ".de": "DE (Germany)", ".fr": "FR (France)", ".nl": "NL (Netherlands)",
            ".uk": "GB (United Kingdom)", ".in": "IN (India)", ".jp": "JP (Japan)",
            ".kr": "KR (South Korea)", ".ua": "UA (Ukraine)", ".ir": "IR (Iran)",
        }
        for tld, country in tld_map.items():
            if rdns.endswith(tld):
                result["country"] = country
                result["location_lead"] = f"Inferred from rDNS: {country}"
                break
    return result
