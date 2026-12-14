from agent.cipher_agent import CIPHERAgent
import sys

print("Starting test...")
agent = CIPHERAgent('test')
try:
    print("Initiating ask_stream...")
    stream = agent.ask_stream('What is the risk?', 'summary')
    print("Stream generator retrieved.")
    count = 0
    full_text = ""
    for chunk in stream:
        content = chunk['message']['content']
        full_text += content
        count += 1
        if count % 10 == 0:
            print(f"Read {count} chunks, length: {len(full_text)}")
    print(f"\nStream done. Final len: {len(full_text)}")
    print("LLM Output:", full_text[-100:])
except Exception as e:
    print(f"\nError: {e}")
