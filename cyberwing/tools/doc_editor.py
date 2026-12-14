"""
tools/doc_editor.py — AI-powered document modification engine.

Allows users to ask the AI to edit a previously generated DOCX/PDF
report from the chatbox. Supports:
  - Replacing the executive summary / specific section text
  - Adding new sections
  - Removing sections
  - Changing the report title or metadata fields
  - Rewriting bullet points or conclusions
"""
from __future__ import annotations

import json
import re
import traceback
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from docx import Document  # type: ignore
from docx.shared import Pt, RGBColor  # type: ignore

REPORTS_DIR = Path("./reports")


# ── Intent detection helpers ─────────────────────────────────────────

_EDIT_KEYWORDS = [
    "change the", "update the", "modify the", "edit the", "rename the",
    "replace the", "rewrite the", "remove the", "delete the", "add a",
    "add section", "insert a", "insert section", "fix the", "correct the",
    "set the title", "set title", "update title", "make the", "adjust the",
    "revise the", "shorten", "expand", "summarize", "regenerate the",
]

_DOC_TARGETS = [
    "report", "doc", "document", "docx", "pdf", "summary", "title",
    "section", "conclusion", "recommendation", "timeline", "findings",
    "introduction", "executive summary", "header", "footer",
]


def is_doc_edit_intent(message: str, session_context: dict) -> bool:
    """
    Returns True if the message looks like a doc-editing request
    AND the current session has at least one generated report.
    """
    if not _get_session_reports(session_context):
        return False
    msg = message.lower()
    has_edit_kw = any(k in msg for k in _EDIT_KEYWORDS)
    has_doc_target = any(t in msg for t in _DOC_TARGETS)
    return has_edit_kw and has_doc_target


def _get_session_reports(session_context: dict) -> Dict[str, str]:
    """Return {docx_path, pdf_path} for the latest report in the session, or {}."""
    report_paths = session_context.get("report_paths", {})
    if report_paths:
        return report_paths
    # Fallback: scan reports dir for files matching session_id prefix
    return {}


# ── LLM-based edit plan generation ───────────────────────────────────

def _parse_edit_intent_with_llm(user_message: str, current_summary: str, model_name: str = "qwen2.5") -> List[Dict]:
    """
    Calls the LLM to translate the user's natural language edit request
    into a list of structured edit operations.

    Returns a list like:
    [
      {"op": "replace_section", "section": "Executive Summary", "value": "...new text..."},
      {"op": "add_section", "section": "Recommendations", "value": "..."},
      {"op": "remove_section", "section": "Timeline"},
      {"op": "set_title", "value": "Operation Phantom"},
    ]
    """
    from llm.ollama_client import achat
    import asyncio

    system_prompt = (
        "You are a document editing assistant for a forensic investigation report tool. "
        "The user will describe changes they want made to a document. "
        "You must output ONLY a valid JSON array of edit operations.\n\n"
        "Available operations:\n"
        '  {"op": "replace_section", "section": "<name>", "value": "<new text>"}\n'
        '  {"op": "add_section", "section": "<name>", "value": "<content>"}\n'
        '  {"op": "remove_section", "section": "<name>"}\n'
        '  {"op": "set_title", "value": "<new title>"}\n'
        '  {"op": "append_to_section", "section": "<name>", "value": "<extra text>"}\n\n'
        "Common section names: Executive Summary, Findings, Timeline, Risk Assessment, "
        "Recommendations, Legal References, IOC Summary, Conclusion.\n\n"
        "Output ONLY the JSON array. No explanation, no markdown."
    )

    user_prompt = (
        f"Current report summary (excerpt):\n{current_summary[:800]}\n\n"
        f"User edit request: {user_message}\n\n"
        "Output the edit operations JSON array:"
    )

    try:
        result = asyncio.run(achat(
            system_prompt=system_prompt,
            user_message=user_prompt,
            model_name=model_name,
            options_override={"num_predict": 512, "temperature": 0.05}
        ))
        # Extract JSON from LLM output (handle possible preamble)
        # Try finding code block
        json_match = re.search(r'```json\s*(.*?)\s*```', result, re.DOTALL)
        if json_match:
            return json.loads(json_match.group(1).strip())
        
        # Try finding bare array
        json_match = re.search(r'\[[\s\S]*\]', result)
        if json_match:
            return json.loads(json_match.group(0))
            
        return json.loads(result.strip())
    except Exception as e:
        print(f"[doc_editor] LLM parse failed: {e}")

    return []


# ── DOCX editing ─────────────────────────────────────────────────────

def _find_and_replace_paragraph(doc: Document, old_text: str, new_text: str) -> bool:
    """Replace matching full-paragraph text in a DOCX document."""
    replaced = False
    for para in doc.paragraphs:
        if old_text.lower() in para.text.lower():
            # Preserve the run style of the first run
            if para.runs:
                run = para.runs[0]
                para.clear()
                new_run = para.add_run(new_text)
                new_run.bold = run.bold
                new_run.italic = run.italic
                new_run.font.size = run.font.size
            else:
                para.text = new_text
            replaced = True
    return replaced


def _add_section_to_docx(doc: Document, section_title: str, content: str):
    """Append a new heading + body section to the DOCX."""
    from docx.oxml.ns import qn
    heading = doc.add_heading(section_title, level=2)
    heading.runs[0].font.color.rgb = RGBColor(0x0F, 0x17, 0x2A)
    for line in content.strip().splitlines():
        line = line.strip()
        if not line:
            continue
        para = doc.add_paragraph(style="Normal")
        para.add_run(line)


def _remove_section_from_docx(doc: Document, section_name: str) -> bool:
    """Remove all paragraphs under a heading matching section_name."""
    from docx.oxml import OxmlElement
    section_lower = section_name.lower()
    paragraphs = doc.paragraphs
    found = False
    indices_to_remove = []

    i = 0
    while i < len(paragraphs):
        para = paragraphs[i]
        if para.style.name.startswith("Heading") and section_lower in para.text.lower():
            found = True
            indices_to_remove.append(i)
            # Remove all body paragraphs until next heading
            j = i + 1
            while j < len(paragraphs):
                next_para = paragraphs[j]
                if next_para.style.name.startswith("Heading"):
                    break
                indices_to_remove.append(j)
                j += 1
            i = j
        else:
            i += 1

    # Remove in reverse order so indices stay valid
    for idx in reversed(indices_to_remove):
        p = paragraphs[idx]._element
        p.getparent().remove(p)

    return found


def apply_edits_to_docx(docx_path: str, ops: List[Dict]) -> bool:
    """Apply structured edit operations to a DOCX file and save in place."""
    try:
        doc = Document(docx_path)

        for op_data in ops:
            op = op_data.get("op", "")
            section = op_data.get("section", "")
            value = op_data.get("value", "")

            if op == "set_title":
                # Replace the first Heading 1 paragraph
                for para in doc.paragraphs:
                    if para.style.name == "Heading 1" or (para.runs and para.runs[0].font.size and para.runs[0].font.size.pt and para.runs[0].font.size.pt >= 18):
                        for run in para.runs:
                            run.text = ""
                        if para.runs:
                            para.runs[0].text = value
                        break

            elif op in ("replace_section", "append_to_section"):
                # Find any paragraph under the named section heading
                paras = doc.paragraphs
                in_section = False
                section_lower = section.lower()
                replaced = False

                for i, para in enumerate(paras):
                    if para.style.name.startswith("Heading") and section_lower in para.text.lower():
                        in_section = True
                        continue
                    if in_section:
                        if para.style.name.startswith("Heading"):
                            break
                        # Found a body paragraph in the section
                        if op == "replace_section" and not replaced:
                            para.clear()
                            if value:
                                para.add_run(value)
                            replaced = True
                        elif op == "append_to_section" and i == len(paras) - 1:
                            doc.add_paragraph(value)

                if in_section and op == "append_to_section":
                    # Safe fallback: just add at end
                    doc.add_paragraph(value)

            elif op == "add_section":
                _add_section_to_docx(doc, section, value)

            elif op == "remove_section":
                _remove_section_from_docx(doc, section)

        doc.save(docx_path)
        return True
    except Exception as e:
        print(f"[doc_editor] DOCX edit failed: {e}")
        traceback.print_exc()
        return False


# ── Main entry point ─────────────────────────────────────────────────

async def apply_doc_edits(
    user_message: str,
    session_context: dict,
    model_name: str = "qwen2.5",
) -> Dict[str, Any]:
    """
    Main orchestration function for chat-driven document modification.

    1. Get existing report paths from session
    2. Ask the LLM to parse the edit intent
    3. Apply edits to the DOCX
    4. Regenerate a fresh PDF from the edited DOCX
    5. Return updated file names for SSE broadcast
    """
    from tools.report_generator import generate_report

    report_paths = _get_session_reports(session_context)
    if not report_paths:
        return {
            "success": False,
            "error": "No report found in this session. Generate a report first, then ask me to modify it."
        }

    docx_path = report_paths.get("docx_path") or report_paths.get("docx_filename")
    pdf_path = report_paths.get("pdf_path") or report_paths.get("pdf_filename")

    # If we only have filenames, reconstruct full paths
    if docx_path and not Path(docx_path).is_absolute():
        docx_path = str(REPORTS_DIR / docx_path)
    if pdf_path and not Path(pdf_path).is_absolute():
        pdf_path = str(REPORTS_DIR / pdf_path)

    if not docx_path or not Path(docx_path).exists():
        return {
            "success": False,
            "error": f"Report file not found at {docx_path}. It may have been deleted."
        }

    # Get current summary for LLM context
    current_summary = session_context.get("last_summary", "") or session_context.get("summary", "")

    # Parse edit operations from natural language
    ops = _parse_edit_intent_with_llm(user_message, current_summary, model_name)
    if not ops:
        return {
            "success": False,
            "error": "Could not understand the edit request. Please be more specific, e.g., 'Change the executive summary to focus on SQL injection' or 'Add a new Recommendations section'."
        }

    # Apply edits to DOCX
    ok = apply_edits_to_docx(docx_path, ops)
    if not ok:
        return {"success": False, "error": "Failed to apply edits to the document."}

    # Regenerate PDF from updated DOCX if possible
    new_pdf_filename = None
    try:
        import subprocess, sys
        from tools.report_generator import _compile, _pdf_report, _risk_chart, REPORTS_DIR as RPT_DIR
        import datetime, uuid

        ctx_copy = dict(session_context)
        data = _compile(ctx_copy)
        import datetime as dt
        ts = dt.datetime.now().strftime("%Y%m%d_%H%M%S")
        base = f"Cyrex_Edited_{data['report_id']}_{ts}"
        chart_path = RPT_DIR / f"{base}_risk.png"
        new_pdf_path = RPT_DIR / f"{base}.pdf"
        _risk_chart(data.get("risk", {}), chart_path)
        _pdf_report(data, new_pdf_path, chart_path)
        new_pdf_filename = new_pdf_path.name
    except Exception as e:
        print(f"[doc_editor] PDF regen failed: {e}")

    # Update session context with new report paths
    docx_name = Path(docx_path).name
    result = {
        "success": True,
        "ops_applied": len(ops),
        "docx_filename": docx_name,
        "pdf_filename": new_pdf_filename,
        "ops": ops,
    }

    session_context["report_paths"] = {
        **report_paths,
        "pdf_filename": new_pdf_filename or report_paths.get("pdf_filename"),
        "docx_filename": docx_name,
    }

    return result
