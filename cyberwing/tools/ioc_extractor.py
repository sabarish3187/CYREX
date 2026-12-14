"""
Extract Indicators of Compromise from text.
Uses regex patterns for: IPs, IPv6, domains, URLs, MD5/SHA1/SHA256 hashes, emails, CVEs, etc.
Covers all major TLDs including country-code TLDs.
"""
import re
import json
from pathlib import Path
from tools.geo_ip import get_geo_info

PATTERNS = {
    "ipv4": r'\b(?:(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\b',
    "ipv6": r'\b(?:[0-9a-fA-F]{1,4}:){7}[0-9a-fA-F]{1,4}\b',
    "domain": (
        r'\b(?:[a-zA-Z0-9](?:[a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?\.)+(?:'
        # Generic TLDs
        r'com|net|org|edu|gov|mil|int|info|biz|name|pro|aero|coop|museum|'
        # Common TLDs
        r'io|co|me|tv|cc|ws|mobi|tel|asia|cat|jobs|travel|xxx|'
        # New gTLDs
        r'xyz|top|site|online|club|shop|app|dev|tech|cloud|ai|ml|'
        r'live|store|world|space|fun|host|buzz|link|click|website|'
        # Country-code TLDs
        r'ac|ad|ae|af|ag|al|am|ao|aq|ar|as|at|au|aw|ax|az|'
        r'ba|bb|bd|be|bf|bg|bh|bi|bj|bm|bn|bo|br|bs|bt|bw|by|bz|'
        r'ca|cd|cf|cg|ch|ci|ck|cl|cm|cn|co\.in|cr|cu|cv|cw|cx|cy|cz|'
        r'de|dj|dk|dm|do|dz|ec|ee|eg|er|es|et|eu|fi|fj|fk|fm|fo|fr|'
        r'ga|gb|gd|ge|gf|gg|gh|gi|gl|gm|gn|gp|gq|gr|gs|gt|gu|gw|gy|'
        r'hk|hm|hn|hr|ht|hu|id|ie|il|im|in|iq|ir|is|it|je|jm|jo|jp|'
        r'ke|kg|kh|ki|km|kn|kp|kr|kw|ky|kz|la|lb|lc|li|lk|lr|ls|lt|lu|lv|ly|'
        r'ma|mc|md|mg|mh|mk|mm|mn|mo|mp|mq|mr|ms|mt|mu|mv|mw|mx|my|mz|'
        r'na|nc|ne|nf|ng|ni|nl|no|np|nr|nu|nz|om|pa|pe|pf|pg|ph|pk|pl|pm|pn|pr|ps|pt|pw|py|'
        r'qa|re|ro|rs|ru|rw|sa|sb|sc|sd|se|sg|sh|si|sj|sk|sl|sm|sn|so|sr|ss|st|su|sv|sx|sy|sz|'
        r'tc|td|tf|tg|th|tj|tk|tl|tm|tn|to|tr|tt|tw|tz|'
        r'ua|ug|uk|us|uy|uz|va|vc|ve|vg|vi|vn|vu|wf|ws|ye|yt|za|zm|zw|'
        # Dark web
        r'onion'
        r')\b'
    ),
    "url": r'https?://[^\s<>"{}|\\^`\[\]]+',
    "md5": r'\b[0-9a-fA-F]{32}\b',
    "sha1": r'\b[0-9a-fA-F]{40}\b',
    "sha256": r'\b[0-9a-fA-F]{64}\b',
    "email": r'\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b',
    "cve": r'CVE-\d{4}-\d{4,7}',
    "bitcoin_address": r'\b[13][a-km-zA-HJ-NP-Z1-9]{25,34}\b',
    "mac_address": r'\b(?:[0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}\b',
    "registry_key": r'HKEY_[A-Z_]+\\[^\s]+',
    "file_path_windows": r'[A-Za-z]:\\(?:[^<>:"/\\|?*\n]+\\)*[^<>:"/\\|?*\n]+',
    # Indian-specific IOCs
    "phone_india": r'\b(?:\+91[\s\-]?)?[6-9]\d{9}\b',
    "upi_id": r'\b[\w.\-]{2,256}@(?:okaxis|okhdfcbank|okicici|oksbi|paytm|ybl|ibl|axl|apl|upi|gpay|phonepe|bhim|axis|sbi|hdfc|icici|kotak|indus|yesbank|rbl|federal|idfc|aubank|paytmbank|freecharge|mobikwik|airtel|jio|barodampay|allbank|union|pnb|bob|canarabank|vijb|obc|centralbank|indianbank)\b',
    "ifsc_code": r'\b[A-Z]{4}0[A-Z0-9]{6}\b',
    "aadhaar": r'\b\d{4}[\s\-]\d{4}[\s\-]\d{4}\b',
    "imei": r'\bIMEI[:\s]+([0-9]{15})\b',
}

# IPs to exclude (private ranges, localhost)
PRIVATE_IP_RANGES = [
    r'^10\.',
    r'^192\.168\.',
    r'^172\.(1[6-9]|2[0-9]|3[0-1])\.',
    r'^127\.',
    r'^0\.0\.0\.0$',
    r'^255\.255\.255\.255$',
]


def extract_iocs(text: str) -> dict:
    """
    Extract all IOCs from text.
    Returns categorized, deduplicated IOCs.
    """
    iocs = {}

    for ioc_type, pattern in PATTERNS.items():
        matches = list(set(re.findall(pattern, text)))

        # We no longer filter out private IPs here, so internal attack patterns
        # (lateral movement) are preserved as IOCs. Severity handles the risk weight.

        # Filter common false positives for domains
        if ioc_type == "domain":
            false_positives = {"example.com", "localhost.com", "google.com", "microsoft.com",
                               "w3.org", "schema.org", "xmlns.com", "apache.org"}
            matches = [d for d in matches if d.lower() not in false_positives]

        if matches:
            iocs[ioc_type] = matches

    # Flatten for simple list
    all_iocs = []
    for ioc_type, values in iocs.items():
        for v in values:
            all_iocs.append({
                "type": ioc_type,
                "value": v,
                "severity": _ioc_severity(ioc_type, v),
                "confidence": _ioc_confidence(ioc_type)
            })

    return {
        "iocs": all_iocs,
        "summary": {k: len(v) for k, v in iocs.items()},
        "total": len(all_iocs),
        "high_severity_count": len([i for i in all_iocs if i["severity"] in ("HIGH", "CRITICAL")])
    }


def _ioc_severity(ioc_type: str, value: str = "") -> str:
    if ioc_type == "ipv4":
        geo = get_geo_info(value)
        if geo.get("type") == "INTERNAL/PRIVATE":
            return "LOW"
        if geo.get("is_malicious_range"):
            return "CRITICAL"
        return "HIGH"
    if ioc_type in ["ipv6", "sha256", "cve", "bitcoin_address"]:
        return "HIGH"
    if ioc_type in ["domain", "url", "md5", "sha1"]:
        # Dark web domains are CRITICAL
        if ioc_type == "domain" and value.endswith(".onion"):
            return "CRITICAL"
        return "MEDIUM"
    if ioc_type == "upi_id":
        return "HIGH"
    if ioc_type in ("phone_india", "aadhaar", "imei"):
        return "MEDIUM"
    if ioc_type == "ifsc_code":
        return "LOW"
    return "LOW"


def _ioc_confidence(ioc_type: str) -> str:
    if ioc_type in ("sha256", "sha1", "md5", "cve", "ifsc_code", "imei"):
        return "CONFIRMED"
    if ioc_type in ("ipv4", "ipv6", "email", "upi_id", "bitcoin_address", "mac_address"):
        return "HIGH"
    if ioc_type in ("domain", "url", "phone_india", "aadhaar"):
        return "MEDIUM"
    return "LOW"


_geoip_cache = {}

def enrich_ips(ips: list[str]) -> dict[str, str]:
    """
    Offline-only IP enrichment.
    Returns network classification and location attribution.
    """
    enriched = {}

    for ip in ips[:200]:  # M5 Pro: 200 IPs (was 50)
        if ip in _geoip_cache:
            enriched[ip] = _geoip_cache[ip]
            continue

        geo = get_geo_info(ip)
        label = geo.get("location_lead", "Unknown")
        if geo.get("isp_info"):
            label += f" ({geo['isp_info']})"

        _geoip_cache[ip] = label
        enriched[ip] = label

    return enriched
