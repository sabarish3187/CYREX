import asyncio
import json
from agent.professional_agent import run_agent

async def test_generation():
    session_context = {
        "session_id": "test-123",
        "chat_history": []
    }
    
    # We will pass a prompt that strongly encourages styling output
    # based on our prompt instructions.
    q = "Please generate a summary report of the findings. Also change the title color to red and the date to 2025-01-01."
    
    # Mock some basic files so reportgen triggers
    files = [{"filename": "auth.log", "id": "f1", "status": "processed", "content_preview": "failed password for root"}]
    
    print("Testing agent run...")
    async for event in run_agent(
        user_message=q,
        session_context=session_context,
        uploaded_files=files,
        model_name="qwen2.5"
    ):
        if event["type"] in ["stream_chunk", "act", "observe", "think", "report", "final", "error"]:
            print(f"[{event['type'].upper()}]: {str(event.get('content', ''))[:100]}")
    
    print("\n--- Final Session Context ---")
    print(json.dumps(session_context.get("styling", {}), indent=2))
    print(session_context.get("report_paths", "No reports generated"))

asyncio.run(test_generation())
