import sys
import os
sys.path.append(r"d:\offline cyber agent\cyberwing")

from tools.report_generator import generate_report

test_data = {
    "case_id": "TEST-WOW-99",
    "files_analyzed": ["auth (2).log", "malware_iocs.txt"],
    "summary": "1. Brute force detected from 185.220.101.45.\n2. Successful login for webadmin.\n3. Extracted /etc/shadow.",
    "risk_score": {"score": 95, "severity": "CRITICAL"},
    "iocs": [
        {"type": "IP", "value": "185.220.101.45", "severity": "HIGH"},
        {"type": "URL", "value": "http://94.102.49.190/c2/beacon.sh", "severity": "CRITICAL"}
    ]
}

print("Running enterprise report generation test...")
result = generate_report(test_data)
print("Result:")
print(result)

if result.get("pdf_path") and os.path.exists(result["pdf_path"]):
    print("PDF Generated successfully.")
if result.get("docx_path") and os.path.exists(result["docx_path"]):
    print("DOCX Generated successfully.")
