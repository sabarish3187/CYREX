import sys
import os
sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import json
from agent.cipher_agent import CIPHERAgent

def test_engine():
    print("Initializing CIPHERAgent...")
    # Assume 'auth.log' exists in the uploads/ directory for this test
    agent = CIPHERAgent(case_id="TEST-001")
    
    print("\nIngesting auth.log...")
    try:
        log_findings, ip_rep = agent.ingest_file("../auth.log")
        print("--- Log Findings ---")
        print(json.dumps(log_findings, indent=2))
        
        print("\n--- IP Reputation ---")
        print(json.dumps(ip_rep, indent=2))
        
        print("\n--- Case Brief ---")
        print(agent.case.build_brief())
        
        print("\n✅ Python Extraction Engine passed.")
    except Exception as e:
        print(f"❌ Error during extraction: {e}")

if __name__ == "__main__":
    test_engine()
