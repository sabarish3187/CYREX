import re

def parse_constraints(prompt: str) -> dict:
    """
    Parses format constraints from user prompt dynamically (Layer D).
    Returns a dictionary of constraints or empty if none.
    """
    prompt_lower = prompt.lower()
    constraints = {"sections": []}
    
    # 1. Look for point count: "10 points", "5 bullet points"
    points_match = re.search(r'(\d+)\s+(?:bullet\s+)?points?', prompt_lower)
    
    # 2. Look for words per point: "each point should have 15 words"
    words_per_point_match = re.search(r'each\s+point\s+should\s+have\s+(\d+)\s+words?', prompt_lower)
    
    # 3. Look for exact word summaries: "50 words short summary"
    # This is tricky as multiple might exist. Let's find all pattern matches.
    summary_matches = re.finditer(r'(\d+)\s+words?\s+(?:short\s+)?summary', prompt_lower)
    
    # 4. Look for min/max "between X and Y words"
    min_max_match = re.search(r'between\s+(\d+)\s+and\s+(\d+)\s+words?', prompt_lower)
    
    if points_match:
        section = {
            "type": "bullet_points",
            "count": int(points_match.group(1))
        }
        if words_per_point_match:
            section["words_per_point"] = int(words_per_point_match.group(1))
        constraints["sections"].append(section)
        
    for match in summary_matches:
        constraints["sections"].append({
            "type": "paragraph",
            "exact_words": int(match.group(1)),
            "label": "summary"
        })
        
    if min_max_match:
        constraints["sections"].append({
            "type": "paragraph",
            "min_words": int(min_max_match.group(1)),
            "max_words": int(min_max_match.group(2))
        })
        
    return constraints

def build_instruction(constraints: dict) -> str:
    """
    Builds the explicit LLM instruction section based on parsed constraints.
    """
    if not constraints or not constraints.get("sections"):
        return ""
        
    instructions = ["You must strictly follow these constraints:"]
    for i, section in enumerate(constraints["sections"]):
        if section["type"] == "bullet_points":
            instructions.append(f"- Generate exactly {section['count']} bullet points.")
            if "words_per_point" in section:
                instructions.append(f"- Each bullet must contain exactly {section['words_per_point']} words.")
        elif section["type"] == "paragraph":
            if "exact_words" in section:
                instructions.append(f"- The {section.get('label', 'paragraph')} must contain exactly {section['exact_words']} words.")
            elif "min_words" in section and "max_words" in section:
                instructions.append(f"- The paragraph must be between {section['min_words']} and {section['max_words']} words.")
                
    instructions.append("Deviation invalidates output.")
    return "\n".join(instructions)

def count_words(text: str) -> int:
    """
    Counts words in a string according to definition:
    Split by whitespace. Hyphenated words count as single word.
    """
    # Simply split by whitespace
    words = text.strip().split()
    return len(words)

def validate_output(llm_output: str, constraints: dict) -> tuple[bool, str]:
    """
    Validates LLM output against constraints.
    Returns (True, "") if valid, (False, "STRICT FORMAT VIOLATION DETECTED. FOLLOW EXACT WORD COUNTS. [details]") if invalid.
    """
    if not constraints or not constraints.get("sections"):
        return True, ""
        
    # Heuristically check sections. For complex prompts, it's easier to check total bullets or total words
    # based on the primary constraint type if the LLM output isn't perfectly structured into known sections.
    
    # Check bullet points
    bullet_sections = [s for s in constraints["sections"] if s["type"] == "bullet_points"]
    if bullet_sections:
        # Try to find bullets in text
        # Splitting by newline and finding lines starting with -, *, or \d.
        lines = [line.strip() for line in llm_output.split('\n') if line.strip()]
        
        # A simple heuristic: lines starting with bullet indicators
        raw_bullets = [line for line in lines if line.startswith(('-', '*', '•', '1.', '2.', '3.', '4.', '5.', '6.', '7.', '8.', '9.'))]
        
        for section in bullet_sections:
            expected_count = section["count"]
            if len(raw_bullets) != expected_count:
                return False, f"STRICT FORMAT VIOLATION DETECTED. Expected exactly {expected_count} bullet points, but found {len(raw_bullets)}."
                
            if "words_per_point" in section:
                expected_words = section["words_per_point"]
                # Give the LLM a 25% margin of error for "exact" word counts as small models struggle here
                margin = max(3, int(expected_words * 0.25))
                for i, bullet in enumerate(raw_bullets):
                    # Clean the bullet marker from the start before counting
                    cleaned = re.sub(r'^[\-\*\•]|^\d+\.', '', bullet).strip()
                    word_count = count_words(cleaned)
                    if abs(word_count - expected_words) > margin:
                        return False, f"STRICT FORMAT VIOLATION DETECTED. Bullet {i+1} has {word_count} words. Expected around {expected_words} (+/- {margin}) words."
                        
    # Check paragraph word counts
    paragraph_sections = [s for s in constraints["sections"] if s["type"] == "paragraph"]
    if paragraph_sections:
        # If there's only one paragraph constraint, just check total words.
        # If multiple, it becomes complex without section headers.
        if len(paragraph_sections) == 1 and not bullet_sections:
            section = paragraph_sections[0]
            total_words = count_words(llm_output)
            
            if "exact_words" in section:
                margin = max(5, int(section["exact_words"] * 0.25))
                if abs(total_words - section["exact_words"]) > margin:
                    return False, f"STRICT FORMAT VIOLATION DETECTED. Expected around {section['exact_words']} (+/- {margin}) words, found {total_words} words."
            elif "min_words" in section and "max_words" in section:
                if total_words < section["min_words"] - 5 or total_words > section["max_words"] + 10:
                    return False, f"STRICT FORMAT VIOLATION DETECTED. Expected between {section['min_words']} and {section['max_words']} words, found {total_words} words."
                    
    return True, ""
