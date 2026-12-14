"""
CyberWing Forensic Report Generator — Professional Edition.
Generates publication-quality PDF and DOCX reports from investigation session data.
All markdown in the AI output is properly parsed: headings, bold, italic, bullets,
numbered lists, code blocks, and §section§ tags.
"""

from __future__ import annotations

import datetime
import json
import re
import traceback
import uuid
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple, cast

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt

from reportlab.lib import colors
from reportlab.lib.enums import TA_CENTER, TA_LEFT, TA_RIGHT, TA_JUSTIFY
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import cm, mm
from reportlab.platypus import (
    BaseDocTemplate, Frame, Image, PageTemplate,
    Paragraph, Spacer, Table, TableStyle, HRFlowable,
    ListFlowable, ListItem, PageBreak, KeepTogether
)
from reportlab.platypus.tableofcontents import TableOfContents

from docx import Document
from docx.enum.text import WD_ALIGN_PARAGRAPH
from docx.oxml import OxmlElement
from docx.oxml.ns import qn
from docx.shared import Cm, Inches, Pt, RGBColor

REPORTS_DIR = Path("./reports")
REPORTS_DIR.mkdir(exist_ok=True)

# ─── Color palette ────────────────────────────────────────────────────────────
C_NAVY       = colors.HexColor("#0f172a")
C_SLATE      = colors.HexColor("#1e293b")
C_STEEL      = colors.HexColor("#334155")
C_BODY       = colors.HexColor("#1e293b")
C_MUTED      = colors.HexColor("#64748b")
C_BORDER     = colors.HexColor("#cbd5e1")
C_BG_LIGHT   = colors.HexColor("#f8fafc")
C_BG_HEADER  = colors.HexColor("#0f172a")
C_ACCENT     = colors.HexColor("#334155")
C_WHITE      = colors.white

RISK_COLORS = {
    "CRITICAL": ("#b91c1c", (185, 28, 28)),
    "HIGH":     ("#ea580c", (234, 88, 12)),
    "MEDIUM":   ("#d97706", (217, 119, 6)),
    "LOW":      ("#16a34a", (22, 163, 74)),
}


# ─── Text helpers ─────────────────────────────────────────────────────────────

def _clean(s: Any) -> str:
    text = str(s if s is not None else "")
    # Fix double-encoded UTF-8 (mojibake): try to re-decode as utf-8 from latin-1
    try:
        text = text.encode("latin-1").decode("utf-8")
    except (UnicodeDecodeError, UnicodeEncodeError):
        pass
    return text


def _preprocess_markdown(text: str) -> str:
    """
    Normalize LLM markdown output that may have heading/bullet markers inline
    without proper newlines (e.g., "## Intro Text ## Next Section body text").

    Steps:
    1. Normalize line endings and expand literal \\n escape sequences.
    2. Insert real newlines before ATX heading markers (## / ### / etc.)
       that appear mid-line after non-whitespace text.
    3. Separate a heading from any body text that runs on the same line:
       "## Heading The body text" → "## Heading\nThe body text"
       (heuristic: if the rest of the line is long prose, break after first
       sentence-starting capital word boundary).
    4. Insert newlines before bullet markers that appear after sentence endings.
    5. Collapse excessive blank lines.
    """
    if not text:
        return text

    # 1. Normalize line endings
    text = text.replace('\r\n', '\n').replace('\r', '\n')
    # Expand literal backslash-n sequences that LLMs sometimes emit
    if '\\n' in text:
        text = text.replace('\\n', '\n')

    # 2. Insert newlines before ATX heading markers that appear mid-line.
    #    Match: non-newline char, optional spaces, then 1-4 # chars + space.
    text = re.sub(r'(?<=[^\n]) {1,4}(#{1,4} )', r'\n\1', text)
    # Also handle zero-space concatenation like "text##Section"
    text = re.sub(r'(?<=[a-zA-Z0-9.!?,;:)])( *)(#{1,4} )', r'\n\2', text)

    # 3. For each heading line "## Heading word1 word2 …", if the text after the
    #    heading marker looks like "heading title + body prose", break them apart.
    #
    #    Heuristic: heading title = first N words that look like a section name
    #    (Title Case, no function words starting the run). Body = everything else.
    # Strong sentence-starters that virtually never appear in a section heading title.
    # Intentionally EXCLUDES prepositions (of/in/for/by) since those appear in titles
    # like "Report of Network Traffic Incident" or "Overview of Attack Phases".
    _BODY_STARTERS = {
        # Articles / demonstratives
        'the', 'a', 'an',
        'this', 'these', 'that', 'those',
        # Pronouns
        'it', 'its', 'they', 'their', 'we', 'our',
        # Common verbs opening a sentence
        'is', 'are', 'was', 'were', 'has', 'have', 'had',
        'will', 'can', 'may', 'should', 'would', 'could',
        # Action verbs unlikely to head a section title
        'provides', 'aims', 'shows', 'includes', 'contains', 'describes',
        'presents', 'indicates', 'suggests', 'reveals', 'demonstrates',
        'outlines', 'discusses', 'examines', 'identifies', 'highlights',
        'reports', 'details', 'summarizes', 'covers', 'analyzes',
        # Conjunctive adverbs / transition words
        'however', 'therefore', 'thus', 'hence', 'nevertheless',
        'furthermore', 'additionally', 'moreover', 'consequently',
        # Temporal/causal
        'during', 'while', 'although', 'since', 'because', 'when',
        # Quantity/enumerative (sentence openers, not heading titles)
        'multiple', 'several', 'various', 'numerous', 'many', 'some',
        'following', 'based', 'according', 'note', 'notably',
    }

    def _split_heading_body(m: re.Match) -> str:
        hashes = m.group(1)
        rest   = m.group(2).strip()
        words  = rest.split()
        # Lines that are clearly a short heading — never touch
        if len(words) <= 4 or len(rest) < 40:
            return m.group(0)

        heading_words: list = []
        body_start = -1   # -1 means no split found

        for idx, w in enumerate(words):
            w_alpha = re.sub(r'[^a-zA-Z]', '', w).lower()

            if idx > 0 and w_alpha in _BODY_STARTERS:
                # Strong sentence-starter word found → split here
                body_start = idx
                break

            heading_words.append(w)
            # Safety cap at 3 words — section headings are typically 1-3 words.
            # Only commit the split if remaining text is clearly long body prose
            # (≥ 60 chars), not just the continuation of a title.
            if idx >= 2:
                remaining = ' '.join(words[idx + 1:])
                if remaining and len(remaining) > 60:
                    first_remaining = re.sub(r'[^a-zA-Z]', '', words[idx + 1]).lower()
                    # Don't split if remaining is just more title words (short)
                    # OR starts with a preposition (continuing the noun phrase)
                    _TITLE_CONTINUERS = {'of','in','on','for','by','with','from',
                                         'and','or','the','a','an','to','at'}
                    if first_remaining not in _TITLE_CONTINUERS:
                        body_start = idx + 1
                break

        if body_start > 0:
            heading = ' '.join(heading_words)
            body    = ' '.join(words[body_start:])
            # Only split when the body text is a real sentence (> 15 chars)
            if body and len(body) > 15:
                return f"{hashes}{heading}\n{body}"
        return f"{hashes}{rest}"

    text = re.sub(r'(#{1,4} )([^\n]+)', _split_heading_body, text)

    # 4. Insert newlines before bullet list items that appear mid-sentence.
    #    Only split after sentence-ending punctuation to avoid false positives.
    text = re.sub(r'(?<=[.!?:])\s+([-*•] )', r'\n\1', text)
    # Handle "- item - item" chains only after sentence-ending punctuation
    text = re.sub(r'(?<=[.!?]) +(- (?=[A-Z\*`]))', r'\n\1', text)

    # 5. Collapse 3+ blank lines to 2
    text = re.sub(r'\n{3,}', '\n\n', text)

    return text


def _escape_xml(text: str) -> str:
    """Escape characters that break ReportLab's XML parser."""
    return (text
            .replace("&", "&amp;")
            .replace("<", "&lt;")
            .replace(">", "&gt;")
            .replace('"', "&quot;"))


def _inline_markup(text: str) -> str:
    """Convert markdown inline syntax to ReportLab XML tags."""
    # Escape XML first so we don't break tags
    text = _escape_xml(text)
    # Bold: **text** or __text__
    text = re.sub(r'\*\*(.+?)\*\*', r'<b>\1</b>', text)
    text = re.sub(r'__(.+?)__', r'<b>\1</b>', text)
    # Italic: *text* or _text_  (avoid single * used for bullets)
    text = re.sub(r'(?<!\*)\*(?!\*)(.+?)(?<!\*)\*(?!\*)', r'<i>\1</i>', text)
    text = re.sub(r'(?<!_)_(?!_)(.+?)(?<!_)_(?!_)', r'<i>\1</i>', text)
    # Inline code: `code`
    text = re.sub(r'`(.+?)`', r'<font name="Courier" size="9" color="#334155">\1</font>', text)
    return text


def _severity_color_hex(sev: str) -> str:
    return RISK_COLORS.get(sev.upper(), RISK_COLORS["LOW"])[0]


def _severity_color_rgb(sev: str) -> Tuple[int, int, int]:
    return RISK_COLORS.get(sev.upper(), RISK_COLORS["LOW"])[1]


# ─── Compile session data ─────────────────────────────────────────────────────

def _compile(ctx: Dict[str, Any]) -> Dict[str, Any]:
    files = list(ctx.get("files_analyzed") or [])
    if not files and ctx.get("uploaded_files"):
        files = [f.get("name", "Unknown") for f in ctx.get("uploaded_files", []) if isinstance(f, dict)]

    risk = ctx.get("risk_score") or {"score": 0, "severity": "LOW", "breakdown": []}
    iocs = ctx.get("iocs") or ctx.get("all_iocs") or []
    timeline = ctx.get("timeline") or {}
    summary = _clean(ctx.get("summary") or ctx.get("findings") or "No findings captured.")

    # Resolve laws from multiple possible paths
    laws_raw = ctx.get("legal_refs") or ctx.get("laws") or {}
    if isinstance(laws_raw, dict) and not laws_raw.get("applicable_laws"):
        # Try nested session_context
        sc = ctx.get("session_context") or {}
        laws_raw = sc.get("legal_refs") or sc.get("laws") or laws_raw

    uid = str(uuid.uuid4()).upper().replace("-", "")[:8]
    return {
        "report_id": str(ctx.get("case_id") or f"CW-{uid}"),
        "generated_at": datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "classification": "CONFIDENTIAL — LAW ENFORCEMENT EYES ONLY",
        "org": "CYREX",
        "unit": "Digital Forensics & Incident Response (DFIR)",
        "files": files,
        "summary": summary,
        "risk": risk if isinstance(risk, dict) else {"score": 0, "severity": "LOW"},
        "iocs": iocs if isinstance(iocs, list) else [],
        "laws": laws_raw,
        "timeline": timeline if isinstance(timeline, dict) else {},
        "parsed_files": ctx.get("parsed_files") or [],
        "styling": ctx.get("styling") or {},
    }


# ─── Risk chart ───────────────────────────────────────────────────────────────

def _risk_chart(risk: Dict[str, Any], out_path: Path):
    score = max(0, min(100, int(risk.get("score", 0) or 0)))
    sev   = str(risk.get("severity", "LOW")).upper()
    color = _severity_color_hex(sev)

    fig, ax = plt.subplots(figsize=(4.8, 4.8), dpi=220, facecolor="white")
    ax.pie(
        [score, 100 - score],
        colors=[color, "#e2e8f0"],
        startangle=90,
        counterclock=False,
        wedgeprops={"width": 0.30, "edgecolor": "white", "linewidth": 1.5},
    )
    ax.text(0,  0.06, str(score), ha="center", va="center",
            fontsize=38, fontweight="bold", color="#0f172a")
    ax.text(0, -0.20, sev, ha="center", va="center",
            fontsize=11, color=color, fontweight="bold")
    ax.text(0, -0.36, "/ 100", ha="center", va="center",
            fontsize=9, color="#94a3b8")
    ax.set_title("Risk Score", fontsize=11, pad=6, color="#334155", fontweight="bold")
    ax.axis("equal")
    plt.tight_layout(pad=0.5)
    plt.savefig(out_path, dpi=220, facecolor="white", transparent=False)
    plt.close(fig)


# ─── PDF report ───────────────────────────────────────────────────────────────

def _make_pdf_styles():
    """Return a dict of all ParagraphStyles used in the PDF."""
    base = getSampleStyleSheet()

    def S(name, **kw):
        parent = kw.pop("parent", base["Normal"])
        return ParagraphStyle(name, parent=parent, **kw)

    return {
        "report_title": S("report_title",
            fontName="Helvetica-Bold", fontSize=22, leading=28,
            textColor=C_NAVY, alignment=TA_CENTER, spaceAfter=4),

        "classification": S("classification",
            fontName="Helvetica-Bold", fontSize=8, leading=10,
            textColor=colors.HexColor("#991b1b"), alignment=TA_CENTER,
            spaceAfter=12),

        "h1": S("h1",
            fontName="Helvetica-Bold", fontSize=15, leading=19,
            textColor=C_NAVY, spaceBefore=16, spaceAfter=6,
            borderPad=0, leftIndent=0),

        "h2": S("h2",
            fontName="Helvetica-Bold", fontSize=12, leading=16,
            textColor=C_SLATE, spaceBefore=12, spaceAfter=4,
            leftIndent=0),

        "h3": S("h3",
            fontName="Helvetica-Bold", fontSize=10.5, leading=14,
            textColor=C_STEEL, spaceBefore=8, spaceAfter=3,
            leftIndent=0),

        "h4": S("h4",
            fontName="Helvetica-BoldOblique", fontSize=10, leading=14,
            textColor=C_MUTED, spaceBefore=6, spaceAfter=2,
            leftIndent=0),

        "body": S("body",
            fontName="Helvetica", fontSize=10, leading=15,
            textColor=C_BODY, alignment=TA_JUSTIFY, spaceAfter=4),

        "bullet": S("bullet",
            fontName="Helvetica", fontSize=10, leading=15,
            textColor=C_BODY, leftIndent=16, firstLineIndent=0,
            spaceAfter=3, bulletIndent=6),

        "numbered": S("numbered",
            fontName="Helvetica", fontSize=10, leading=15,
            textColor=C_BODY, leftIndent=20, firstLineIndent=0,
            spaceAfter=3),

        "bullet_l2": S("bullet_l2",
            fontName="Helvetica", fontSize=9.5, leading=14,
            textColor=C_BODY, leftIndent=32, firstLineIndent=0,
            spaceAfter=2, bulletIndent=22),

        "code_block": S("code_block",
            fontName="Courier", fontSize=8.5, leading=13,
            textColor=colors.HexColor("#1e293b"),
            backColor=colors.HexColor("#f1f5f9"),
            leftIndent=12, rightIndent=12,
            spaceBefore=4, spaceAfter=4,
            borderPad=6),

        "meta_key": S("meta_key",
            fontName="Helvetica-Bold", fontSize=9, leading=13,
            textColor=C_NAVY),

        "meta_val": S("meta_val",
            fontName="Helvetica", fontSize=9, leading=13,
            textColor=C_BODY),

        "table_header": S("table_header",
            fontName="Helvetica-Bold", fontSize=9, leading=12,
            textColor=C_WHITE, alignment=TA_CENTER),

        "table_cell": S("table_cell",
            fontName="Helvetica", fontSize=9, leading=13,
            textColor=C_BODY, alignment=TA_LEFT),

        "table_cell_mono": S("table_cell_mono",
            fontName="Courier", fontSize=8.5, leading=13,
            textColor=C_BODY),

        "caption": S("caption",
            fontName="Helvetica-Oblique", fontSize=8, leading=11,
            textColor=C_MUTED, alignment=TA_CENTER, spaceAfter=8),

        "footer": S("footer",
            fontName="Helvetica", fontSize=7.5, leading=10,
            textColor=C_MUTED, alignment=TA_CENTER),

        "section_label": S("section_label",
            fontName="Helvetica-Bold", fontSize=7.5, leading=10,
            textColor=C_MUTED, spaceAfter=6,
            letterSpacing=1.2),
    }


def _hr(story: list, color=C_BORDER, thickness=0.5, space_before=6, space_after=8):
    story.append(Spacer(1, space_before * mm))
    story.append(HRFlowable(
        width="100%", thickness=thickness,
        color=color, spaceAfter=space_after * mm,
        lineCap="round"
    ))


def _parse_markdown_to_pdf(text: str, story: list, styles: Dict[str, ParagraphStyle]):
    """
    Full markdown → ReportLab story parser.
    Handles: # H1, ## H2, ### H3, #### H4, §Section§,
             **bold**, *italic*, `code`, - bullets, 1. numbered,
             blank lines as spacers, ```code blocks```.
    Also handles LLM output where heading markers appear inline without newlines.
    """
    lines = _preprocess_markdown(_clean(text)).split("\n")
    i = 0
    pending_list: List[Tuple[str, int, str]] = []  # (type, depth, text)

    def _flush_list():
        if not pending_list:
            return
        items = []
        for ltype, depth, ltxt in pending_list:
            s = styles["bullet_l2"] if depth > 1 else styles["bullet"]
            li_para = Paragraph(ltxt, s)
            if ltype == "bullet":
                items.append(ListItem(li_para, bulletColor=C_STEEL,
                                      bulletFontName="Helvetica",
                                      bulletFontSize=10, value="•",
                                      leftIndent=s.leftIndent))
            else:
                items.append(ListItem(li_para, bulletColor=C_STEEL,
                                      bulletFontName="Helvetica",
                                      bulletFontSize=10,
                                      leftIndent=s.leftIndent))
        btype = "bullet" if pending_list[0][0] == "bullet" else "1"
        story.append(ListFlowable(items,
                                  bulletType=btype,
                                  bulletFontName="Helvetica",
                                  bulletFontSize=10,
                                  start="•" if btype == "bullet" else "1",
                                  leftIndent=4))
        pending_list.clear()

    in_code_block = False
    code_lines: List[str] = []

    while i < len(lines):
        raw = lines[i]
        stripped = raw.strip()
        i += 1

        # ── Code block fence ──────────────────────────────────────────
        if stripped.startswith("```"):
            if not in_code_block:
                _flush_list()
                in_code_block = True
                code_lines = []
            else:
                in_code_block = False
                code_text = "\n".join(code_lines)
                story.append(Paragraph(
                    _escape_xml(code_text).replace("\n", "<br/>"),
                    styles["code_block"]
                ))
                story.append(Spacer(1, 2 * mm))
            continue

        if in_code_block:
            code_lines.append(raw)
            continue

        # ── Blank line ────────────────────────────────────────────────
        if not stripped:
            _flush_list()
            story.append(Spacer(1, 2 * mm))
            continue

        # ── §Section§ tags ────────────────────────────────────────────
        m = re.match(r"^§(.+?)§$", stripped)
        if m:
            _flush_list()
            _hr(story, C_BORDER, 0.75, 4, 4)
            story.append(Paragraph(_inline_markup(m.group(1)), styles["h1"]))
            continue

        # ── ATX headings ──────────────────────────────────────────────
        if stripped.startswith("#### "):
            _flush_list()
            story.append(Paragraph(_inline_markup(stripped[5:].strip()), styles["h4"]))
            continue
        if stripped.startswith("### "):
            _flush_list()
            story.append(Paragraph(_inline_markup(stripped[4:].strip()), styles["h3"]))
            continue
        if stripped.startswith("## "):
            _flush_list()
            story.append(Paragraph(_inline_markup(stripped[3:].strip()), styles["h2"]))
            continue
        if stripped.startswith("# "):
            _flush_list()
            _hr(story, C_BORDER, 0.5, 2, 2)
            story.append(Paragraph(_inline_markup(stripped[2:].strip()), styles["h1"]))
            continue

        # ── Setext-style headings (=== or ---) ───────────────────────
        if i < len(lines):
            next_stripped = lines[i].strip()
            if re.match(r"^={3,}$", next_stripped):
                _flush_list()
                _hr(story, C_BORDER, 0.5, 2, 2)
                story.append(Paragraph(_inline_markup(stripped), styles["h1"]))
                i += 1
                continue
            if re.match(r"^-{3,}$", next_stripped):
                _flush_list()
                story.append(Paragraph(_inline_markup(stripped), styles["h2"]))
                i += 1
                continue

        # ── Bullet lists ──────────────────────────────────────────────
        m_bull = re.match(r"^(\s*)([-*•])\s+(.+)$", raw)
        if m_bull:
            depth = len(m_bull.group(1)) // 2 + 1
            content = _inline_markup(m_bull.group(3).strip())
            pending_list.append(("bullet", depth, content))
            continue

        # ── Numbered lists ────────────────────────────────────────────
        m_num = re.match(r"^(\s*)\d+[.)]\s+(.+)$", raw)
        if m_num:
            depth = len(m_num.group(1)) // 2 + 1
            content = _inline_markup(m_num.group(2).strip())
            pending_list.append(("numbered", depth, content))
            continue

        # ── Horizontal rule ───────────────────────────────────────────
        if re.match(r"^[-*_]{3,}$", stripped):
            _flush_list()
            _hr(story, C_BORDER, 0.5, 2, 2)
            continue

        # ── Normal paragraph ──────────────────────────────────────────
        _flush_list()
        story.append(Paragraph(_inline_markup(stripped), styles["body"]))

    _flush_list()


def _section_heading_elems(text: str, styles: Dict) -> list:
    """Returns heading flowables without appending — use with KeepTogether."""
    return [
        Spacer(1, 4 * mm),
        Paragraph(text.upper(), styles["section_label"]),
        HRFlowable(width="100%", thickness=1.5, color=C_NAVY,
                   spaceAfter=3 * mm, lineCap="square"),
    ]


def _section_heading(story: list, text: str, styles: Dict):
    """Adds a visually distinct section heading with an underline rule."""
    story.extend(_section_heading_elems(text, styles))


def _table_style_base():
    return [
        ("GRID",         (0, 0), (-1, -1), 0.5, colors.HexColor("#e2e8f0")),
        ("BACKGROUND",   (0, 0), (-1, 0),  C_NAVY),
        ("TEXTCOLOR",    (0, 0), (-1, 0),  C_WHITE),
        ("FONTNAME",     (0, 0), (-1, 0),  "Helvetica-Bold"),
        ("FONTSIZE",     (0, 0), (-1, 0),  9),
        ("ALIGN",        (0, 0), (-1, 0),  "CENTER"),
        ("VALIGN",       (0, 0), (-1, -1), "MIDDLE"),
        ("ROWBACKGROUNDS", (0, 1), (-1, -1), [C_WHITE, colors.HexColor("#f8fafc")]),
        ("LEFTPADDING",  (0, 0), (-1, -1), 8),
        ("RIGHTPADDING", (0, 0), (-1, -1), 8),
        ("TOPPADDING",   (0, 0), (-1, -1), 5),
        ("BOTTOMPADDING",(0, 0), (-1, -1), 5),
        ("FONTNAME",     (0, 1), (-1, -1), "Helvetica"),
        ("FONTSIZE",     (0, 1), (-1, -1), 9),
    ]


class _ReportTemplate(BaseDocTemplate):
    """Custom doc template with header and footer on every page."""

    def __init__(self, path, data, **kw):
        self._report_data = data
        super().__init__(str(path), **kw)
        self._build_page_templates()

    def _build_page_templates(self):
        W, H = A4
        m = 1.8 * cm
        body_frame = Frame(m, 1.5 * cm, W - 2 * m, H - 3.2 * cm, id="body")
        self.addPageTemplates([
            PageTemplate(id="main", frames=[body_frame],
                         onPage=self._draw_page)
        ])

    def _draw_page(self, canvas, doc):
        W, H = A4
        canvas.saveState()
        data = self._report_data

        # Header bar
        canvas.setFillColor(C_NAVY)
        canvas.rect(0, H - 1.2 * cm, W, 1.2 * cm, fill=1, stroke=0)
        canvas.setFillColor(C_WHITE)
        canvas.setFont("Helvetica-Bold", 8)
        canvas.drawString(1.8 * cm, H - 0.75 * cm,
                          f"Cyrex Forensic Report  ·  {data.get('report_id', '')}")
        canvas.setFont("Helvetica", 7.5)
        canvas.drawRightString(W - 1.8 * cm, H - 0.75 * cm,
                               data.get("classification", "CONFIDENTIAL"))

        # Footer bar
        canvas.setFillColor(colors.HexColor("#f1f5f9"))
        canvas.rect(0, 0, W, 1.2 * cm, fill=1, stroke=0)
        canvas.setFillColor(C_MUTED)
        canvas.setFont("Helvetica", 7.5)
        canvas.drawString(1.8 * cm, 0.42 * cm,
                          f"Generated: {data.get('generated_at', '')}  ·  {data.get('org', '')}")
        canvas.drawRightString(W - 1.8 * cm, 0.42 * cm,
                               f"Page {doc.page}")
        canvas.restoreState()


def _pdf_report(data: Dict[str, Any], path: Path, chart_path: Path) -> bool:
    try:
        doc = _ReportTemplate(
            path, data,
            pagesize=A4,
            leftMargin=1.8 * cm, rightMargin=1.8 * cm,
            topMargin=1.8 * cm, bottomMargin=1.8 * cm,
            title=f"Cyrex Forensic Report {data['report_id']}",
        )
        S = _make_pdf_styles()
        story: List[Any] = []

        # ── Cover: title block ────────────────────────────────────────
        story.append(Spacer(1, 4 * mm))
        story.append(Paragraph("Cyrex Forensic Investigation Report", S["report_title"]))
        story.append(Paragraph(data["classification"], S["classification"]))
        _hr(story, C_NAVY, 1.5, 0, 6)

        # ── Metadata table ────────────────────────────────────────────
        filenames = []
        for f in (data.get("files") or []):
            if isinstance(f, str): filenames.append(f)
            elif isinstance(f, dict): filenames.append(f.get("name") or f.get("filename") or "Unnamed")

        risk = data.get("risk", {})
        risk_score = risk.get("score", 0)
        risk_sev = str(risk.get("severity", "LOW")).upper()
        risk_hex = _severity_color_hex(risk_sev)

        meta_rows = [
            [Paragraph("Case ID", S["meta_key"]),      Paragraph(_escape_xml(data.get("report_id", "N/A")), S["meta_val"])],
            [Paragraph("Generated", S["meta_key"]),    Paragraph(_escape_xml(data.get("generated_at", "")), S["meta_val"])],
            [Paragraph("Organization", S["meta_key"]), Paragraph(_escape_xml(f"{data.get('org','')} — {data.get('unit','')}"), S["meta_val"])],
            [Paragraph("Evidence Files", S["meta_key"]),Paragraph(_escape_xml(", ".join(filenames) if filenames else "No files"), S["meta_val"])],
            [Paragraph("Risk Assessment", S["meta_key"]),
             Paragraph(f'<font color="{risk_hex}"><b>{risk_score}/100 — {risk_sev}</b></font>', S["meta_val"])],
        ]
        meta_tbl = Table(meta_rows, colWidths=[4.2 * cm, 12.6 * cm])
        meta_tbl.setStyle(TableStyle([
            ("GRID",         (0, 0), (-1, -1), 0.5, C_BORDER),
            ("BACKGROUND",   (0, 0), (0, -1),  C_BG_LIGHT),
            ("VALIGN",       (0, 0), (-1, -1), "TOP"),
            ("LEFTPADDING",  (0, 0), (-1, -1), 8),
            ("RIGHTPADDING", (0, 0), (-1, -1), 8),
            ("TOPPADDING",   (0, 0), (-1, -1), 6),
            ("BOTTOMPADDING",(0, 0), (-1, -1), 6),
        ]))
        story.append(meta_tbl)
        story.append(Spacer(1, 4 * mm))

        # ── Risk chart inline with a caption ─────────────────────────
        if chart_path.exists():
            chart_img = Image(str(chart_path), width=6.5 * cm, height=6.5 * cm, hAlign="CENTER")
            story.append(KeepTogether([
                chart_img,
                Paragraph("Figure 1 — Risk Score Gauge", S["caption"]),
            ]))

        # ── Executive Summary ─────────────────────────────────────────
        temp_summary: List[Any] = []
        _parse_markdown_to_pdf(data.get("summary", ""), temp_summary, S)
        heading_elems = _section_heading_elems("Executive Summary", S)
        if temp_summary:
            story.append(KeepTogether(heading_elems + [temp_summary[0]]))
            story.extend(temp_summary[1:])
        else:
            story.extend(heading_elems)
        story.append(Spacer(1, 4 * mm))

        # ── Per-File Analysis Breakdown ───────────────────────────────
        parsed_files = data.get("parsed_files") or []
        INDIAN_IOC_TYPES = {"phone_india", "upi_id", "ifsc_code", "aadhaar", "imei"}
        if parsed_files and len(parsed_files) > 1:
            pf_heading = _section_heading_elems("Per-File Analysis", S)
            pf_rows_all: List[Any] = [[
                Paragraph("FILE", S["table_header"]),
                Paragraph("TYPE", S["table_header"]),
                Paragraph("EVENTS", S["table_header"]),
                Paragraph("TOP IOC TYPES", S["table_header"]),
                Paragraph("RISK", S["table_header"]),
            ]]
            for pf in parsed_files:
                if not isinstance(pf, dict):
                    continue
                fname = str(pf.get("name") or pf.get("path", "Unknown"))
                fname = fname.split("/")[-1][:30]
                ftype = str(pf.get("type", "?")).upper()[:12]
                fevents = str(pf.get("event_count", len(pf.get("events", []))))
                # collect top IOC types from file-level iocs if available
                file_iocs = pf.get("iocs", {})
                if isinstance(file_iocs, dict):
                    file_ioc_list = file_iocs.get("iocs", [])
                elif isinstance(file_iocs, list):
                    file_ioc_list = file_iocs
                else:
                    file_ioc_list = []
                type_counts: Dict[str, int] = {}
                for fi in file_ioc_list:
                    t = str(fi.get("type", "ioc")) if isinstance(fi, dict) else "ioc"
                    type_counts[t] = type_counts.get(t, 0) + 1
                top_types = ", ".join(
                    f"{t}({c})" for t, c in sorted(type_counts.items(), key=lambda x: -x[1])[:4]
                ) or "—"
                file_risk = pf.get("risk", {})
                frisk_str = f"{file_risk.get('score', 0)}/{file_risk.get('severity', '—')}" if isinstance(file_risk, dict) else "—"
                pf_rows_all.append([
                    Paragraph(_escape_xml(fname), S["table_cell"]),
                    Paragraph(_escape_xml(ftype), S["table_cell"]),
                    Paragraph(_escape_xml(fevents), S["table_cell"]),
                    Paragraph(_escape_xml(top_types), S["table_cell"]),
                    Paragraph(_escape_xml(frisk_str), S["table_cell"]),
                ])
            if len(pf_rows_all) > 1:
                pf_tbl = Table(pf_rows_all, colWidths=[4.5*cm, 1.8*cm, 1.8*cm, 5.8*cm, 2.5*cm], repeatRows=1)
                pf_tbl.setStyle(TableStyle(_table_style_base()))
                story.append(KeepTogether(pf_heading + [pf_tbl]))
                story.append(Spacer(1, 4 * mm))

        # ── Indicators of Compromise ──────────────────────────────────
        iocs = data.get("iocs", [])
        if iocs:
            # Separate Indian-specific IOCs for prominent display
            indian_iocs = [i for i in iocs if isinstance(i, dict) and i.get("type") in INDIAN_IOC_TYPES]
            other_iocs = [i for i in iocs if not (isinstance(i, dict) and i.get("type") in INDIAN_IOC_TYPES)]

            def _ioc_row(ioc):
                if isinstance(ioc, dict):
                    conf = str(ioc.get("confidence", "")).upper()
                    conf_color = "#166534" if conf == "CONFIRMED" else "#92400e" if conf == "HIGH" else "#1e293b"
                    return [
                        Paragraph(_escape_xml(str(ioc.get("type", "—")).upper()[:20]), S["table_cell"]),
                        Paragraph(_escape_xml(str(ioc.get("value", ""))[:140]), S["table_cell_mono"]),
                        Paragraph(_escape_xml(str(ioc.get("severity", "MED")).upper()[:10]), S["table_cell"]),
                        Paragraph(f'<font color="{conf_color}"><b>{_escape_xml(conf or "—")}</b></font>', S["table_cell"]),
                        Paragraph(_escape_xml(str(ioc.get("context", ""))[:60]), S["table_cell"]),
                    ]
                elif isinstance(ioc, str) and ioc.strip():
                    return [
                        Paragraph("IOC", S["table_cell"]),
                        Paragraph(_escape_xml(ioc[:140]), S["table_cell_mono"]),
                        Paragraph("—", S["table_cell"]),
                        Paragraph("—", S["table_cell"]),
                        Paragraph("", S["table_cell"]),
                    ]
                return None

            ioc_header = [
                Paragraph("TYPE",       S["table_header"]),
                Paragraph("VALUE",      S["table_header"]),
                Paragraph("SEVERITY",   S["table_header"]),
                Paragraph("CONFIDENCE", S["table_header"]),
                Paragraph("CONTEXT",    S["table_header"]),
            ]
            ioc_col_widths = [2.4*cm, 6.5*cm, 2.0*cm, 2.4*cm, 3.1*cm]

            # Indian IOCs first (prominent block)
            if indian_iocs:
                ind_heading = _section_heading_elems("Indian Cybercrime Indicators (UPI / Phone / Aadhaar / IMEI)", S)
                ind_rows = [ioc_header[:]]
                for ioc in indian_iocs[:30]:
                    r = _ioc_row(ioc)
                    if r:
                        ind_rows.append(r)
                if len(ind_rows) > 1:
                    ind_tbl = Table(ind_rows, colWidths=ioc_col_widths, repeatRows=1)
                    ts_ind = _table_style_base()
                    ts_ind.append(("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#7c3aed")))
                    ind_tbl.setStyle(TableStyle(ts_ind))
                    story.append(KeepTogether(ind_heading + [ind_tbl]))
                    story.append(Spacer(1, 4 * mm))

            # All other IOCs
            if other_iocs:
                ioc_heading = _section_heading_elems("Indicators of Compromise (IOCs)", S)
                ioc_rows = [ioc_header[:]]
                for ioc in other_iocs[:50]:
                    r = _ioc_row(ioc)
                    if r:
                        ioc_rows.append(r)
                if len(ioc_rows) > 1:
                    ioc_tbl = Table(ioc_rows, colWidths=ioc_col_widths, repeatRows=1)
                    ioc_tbl.setStyle(TableStyle(_table_style_base()))
                    story.append(KeepTogether(ioc_heading + [ioc_tbl]))
                    story.append(Spacer(1, 4 * mm))

        # ── Legal References ──────────────────────────────────────────
        laws_raw = data.get("laws", {})
        laws_list = []
        if isinstance(laws_raw, dict):
            laws_list = laws_raw.get("applicable_laws", [])
        elif isinstance(laws_raw, list):
            laws_list = laws_raw

        if laws_list:
            law_heading = _section_heading_elems("Applicable Indian Legal Provisions", S)
            law_rows = [[
                Paragraph("PROVISION",  S["table_header"]),
                Paragraph("RELEVANCE",  S["table_header"]),
                Paragraph("DESCRIPTION", S["table_header"]),
            ]]
            for law in laws_list[:20]:
                if isinstance(law, dict):
                    relevance = str(law.get("relevance", "")).upper()
                    rel_color = "#991b1b" if relevance in ("CRITICAL", "HIGH") else "#92400e" if relevance == "MEDIUM" else "#1e293b"
                    law_rows.append([
                        Paragraph(_escape_xml(str(law.get("title", law.get("section", "")))[:80]), S["table_cell"]),
                        Paragraph(f'<font color="{rel_color}"><b>{_escape_xml(relevance or "—")}</b></font>', S["table_cell"]),
                        Paragraph(_escape_xml(str(law.get("description", ""))[:250]), S["table_cell"]),
                    ])
                elif isinstance(law, str) and law.strip():
                    law_rows.append([
                        Paragraph(_escape_xml(law[:120]), S["table_cell"]),
                        Paragraph("—", S["table_cell"]),
                        Paragraph("", S["table_cell"]),
                    ])
            if len(law_rows) > 1:
                law_tbl = Table(law_rows, colWidths=[4.4*cm, 2.0*cm, 10.0*cm], repeatRows=1)
                law_tbl.setStyle(TableStyle(_table_style_base()))
                story.append(KeepTogether(law_heading + [law_tbl]))
                story.append(Spacer(1, 4 * mm))

        # ── Timeline ──────────────────────────────────────────────────
        tl_raw = data.get("timeline", {})
        tl_events = []
        if isinstance(tl_raw, dict):
            tl_events = tl_raw.get("timeline", tl_raw.get("events", []))
        elif isinstance(tl_raw, list):
            tl_events = tl_raw

        if tl_events:
            tl_heading = _section_heading_elems("Incident Timeline", S)
            tl_rows = [[
                Paragraph("TIMESTAMP",  S["table_header"]),
                Paragraph("PHASE",      S["table_header"]),
                Paragraph("SEVERITY",   S["table_header"]),
                Paragraph("EVENT",      S["table_header"]),
            ]]
            for ev in tl_events[:40]:
                if isinstance(ev, dict):
                    tl_rows.append([
                        Paragraph(_escape_xml(str(ev.get("timestamp", ""))[:28]),  S["table_cell_mono"]),
                        Paragraph(_escape_xml(str(ev.get("phase", ev.get("activity", "—")))[:30]), S["table_cell"]),
                        Paragraph(_escape_xml(str(ev.get("severity", "INFO"))[:10]), S["table_cell"]),
                        Paragraph(_escape_xml(str(ev.get("message", ev.get("event", "")))[:200]), S["table_cell"]),
                    ])
            if len(tl_rows) > 1:
                tl_tbl = Table(tl_rows, colWidths=[3.4*cm, 3.0*cm, 2.2*cm, 7.8*cm], repeatRows=1)
                tl_tbl.setStyle(TableStyle(_table_style_base()))
                story.append(KeepTogether(tl_heading + [tl_tbl]))
                story.append(Spacer(1, 4 * mm))

        # ── Closing ───────────────────────────────────────────────────
        _hr(story, C_NAVY, 1, 4, 4)
        story.append(Paragraph(
            f"This report was automatically generated by the Cyrex AI Forensics Platform "
            f"on {data.get('generated_at', '')}. Classification: {data.get('classification', '')}.",
            S["footer"]
        ))

        doc.build(story)
        return True
    except Exception as e:
        print(f"[ERROR] PDF generation failed: {e}")
        traceback.print_exc()
        return False


# ─── DOCX report ──────────────────────────────────────────────────────────────

def _set_cell_shading(cell, fill: str):
    tc_pr = cell._tc.get_or_add_tcPr()
    shd = OxmlElement("w:shd")
    shd.set(qn("w:val"), "clear")
    shd.set(qn("w:color"), "auto")
    shd.set(qn("w:fill"), fill.lstrip("#"))
    tc_pr.append(shd)


def _add_run_inline(para, text: str, bold=False, italic=False, mono=False, color=None):
    run = para.add_run(text)
    run.bold = bold
    run.italic = italic
    if mono:
        run.font.name = "Courier New"
        run.font.size = Pt(9)
    if color:
        run.font.color.rgb = RGBColor(*color)
    return run


def _parse_inline_docx(para, text: str):
    """Parse **bold**, *italic*, `code` inline and add runs to paragraph."""
    # We tokenise the inline markdown
    pattern = re.compile(r'(\*\*.*?\*\*|__.*?__|`.*?`|\*.*?\*|_.*?_)')
    parts = pattern.split(text)
    for part in parts:
        if not part:
            continue
        if (part.startswith("**") and part.endswith("**")) or \
           (part.startswith("__") and part.endswith("__")):
            _add_run_inline(para, part[2:-2], bold=True)
        elif part.startswith("`") and part.endswith("`"):
            _add_run_inline(para, part[1:-1], mono=True)
        elif (part.startswith("*") and part.endswith("*")) or \
             (part.startswith("_") and part.endswith("_")):
            _add_run_inline(para, part[1:-1], italic=True)
        else:
            para.add_run(part)


def _parse_markdown_to_docx(text: str, doc_obj):
    """
    Parse full markdown into DOCX with proper headings, bullets, numbered lists,
    bold/italic inline, code blocks, and blank line spacing.
    Also handles LLM output where heading markers appear inline without newlines.
    """
    lines = _preprocess_markdown(_clean(text)).split("\n")
    i = 0
    in_code = False
    code_buf: List[str] = []

    while i < len(lines):
        raw = lines[i]
        stripped = raw.strip()
        i += 1

        # Code block fence
        if stripped.startswith("```"):
            if not in_code:
                in_code = True
                code_buf = []
            else:
                in_code = False
                p = doc_obj.add_paragraph("\n".join(code_buf))
                p.style = "No Spacing"
                for run in p.runs:
                    run.font.name = "Courier New"
                    run.font.size = Pt(9)
                    run.font.color.rgb = RGBColor(30, 41, 59)
            continue

        if in_code:
            code_buf.append(raw)
            continue

        # Blank line → small spacer paragraph
        if not stripped:
            doc_obj.add_paragraph("")
            continue

        # §Section§ tags
        m = re.match(r"^§(.+?)§$", stripped)
        if m:
            doc_obj.add_heading(m.group(1), level=1)
            continue

        # ATX headings
        if stripped.startswith("#### "):
            p = doc_obj.add_heading(stripped[5:].strip(), level=4)
            continue
        if stripped.startswith("### "):
            p = doc_obj.add_heading(stripped[4:].strip(), level=3)
            continue
        if stripped.startswith("## "):
            p = doc_obj.add_heading(stripped[3:].strip(), level=2)
            continue
        if stripped.startswith("# "):
            p = doc_obj.add_heading(stripped[2:].strip(), level=1)
            continue

        # Setext headings
        if i < len(lines):
            nxt = lines[i].strip()
            if re.match(r"^={3,}$", nxt):
                doc_obj.add_heading(stripped, level=1)
                i += 1
                continue
            if re.match(r"^-{3,}$", nxt):
                doc_obj.add_heading(stripped, level=2)
                i += 1
                continue

        # Horizontal rule
        if re.match(r"^[-*_]{3,}$", stripped):
            # Add a separator paragraph
            p = doc_obj.add_paragraph()
            p.paragraph_format.space_after = Pt(4)
            continue

        # Bullet list
        m_bull = re.match(r"^(\s*)([-*•])\s+(.+)$", raw)
        if m_bull:
            depth = len(m_bull.group(1)) // 2
            style = "List Bullet 2" if depth > 0 else "List Bullet"
            p = doc_obj.add_paragraph(style=style)
            _parse_inline_docx(p, m_bull.group(3).strip())
            continue

        # Numbered list
        m_num = re.match(r"^(\s*)\d+[.)]\s+(.+)$", raw)
        if m_num:
            depth = len(m_num.group(1)) // 2
            style = "List Number 2" if depth > 0 else "List Number"
            p = doc_obj.add_paragraph(style=style)
            _parse_inline_docx(p, m_num.group(2).strip())
            continue

        # Normal paragraph
        p = doc_obj.add_paragraph()
        _parse_inline_docx(p, stripped)


def _docx_table_header_row(cells, labels, bg="0F172A"):
    for cell, label in zip(cells, labels):
        _set_cell_shading(cell, bg)
        cell.text = label
        if cell.paragraphs and cell.paragraphs[0].runs:
            r = cell.paragraphs[0].runs[0]
            r.font.bold = True
            r.font.color.rgb = RGBColor(255, 255, 255)
            r.font.size = Pt(9)


def _docx_report(data: Dict[str, Any], path: Path, chart_path: Path) -> bool:
    try:
        doc = Document()

        # Page margins
        for sec in doc.sections:
            sec.left_margin   = Cm(2.2)
            sec.right_margin  = Cm(2.2)
            sec.top_margin    = Cm(2.2)
            sec.bottom_margin = Cm(2.2)

        # Base font
        doc.styles["Normal"].font.name = "Calibri"
        doc.styles["Normal"].font.size = Pt(10.5)

        # ── Title page ────────────────────────────────────────────────
        title_p = doc.add_paragraph()
        title_p.alignment = WD_ALIGN_PARAGRAPH.CENTER
        title_run = title_p.add_run("Cyrex Forensic Investigation Report")
        title_run.bold = True
        title_run.font.size = Pt(24)
        title_run.font.color.rgb = RGBColor(15, 23, 42)

        cl_p = doc.add_paragraph()
        cl_p.alignment = WD_ALIGN_PARAGRAPH.CENTER
        cl_run = cl_p.add_run(data.get("classification", "CONFIDENTIAL"))
        cl_run.bold = True
        cl_run.font.size = Pt(9)
        cl_run.font.color.rgb = RGBColor(153, 27, 27)

        doc.add_paragraph()

        # ── Metadata table ─────────────────────────────────────────────
        risk = data.get("risk", {})
        risk_score = risk.get("score", 0)
        risk_sev = str(risk.get("severity", "LOW")).upper()
        risk_rgb = _severity_color_rgb(risk_sev)

        filenames = []
        for f in (data.get("files") or []):
            if isinstance(f, str): filenames.append(f)
            elif isinstance(f, dict): filenames.append(f.get("name") or f.get("filename") or "?")

        meta_rows = [
            ("Case ID",        data.get("report_id", "N/A")),
            ("Generated",      data.get("generated_at", "")),
            ("Organization",   f"{data.get('org','')} — {data.get('unit','')}"),
            ("Evidence Files", ", ".join(filenames) if filenames else "No files"),
            ("Risk Score",     f"{risk_score}/100 — {risk_sev}"),
        ]
        mt = doc.add_table(rows=len(meta_rows), cols=2)
        mt.style = "Table Grid"
        mt.autofit = False
        mt.columns[0].width = Inches(1.7)
        mt.columns[1].width = Inches(4.9)

        for ri, (k, v) in enumerate(meta_rows):
            c0, c1 = mt.rows[ri].cells
            _set_cell_shading(c0, "F1F5F9")
            c0.text = k
            c1.text = str(v)
            if c0.paragraphs and c0.paragraphs[0].runs:
                c0.paragraphs[0].runs[0].bold = True
            # Color risk row
            if k == "Risk Score" and c1.paragraphs and c1.paragraphs[0].runs:
                c1.paragraphs[0].runs[0].font.color.rgb = RGBColor(*risk_rgb)
                c1.paragraphs[0].runs[0].bold = True

        doc.add_paragraph()

        # ── Risk chart ─────────────────────────────────────────────────
        if chart_path.exists():
            p = doc.add_paragraph()
            p.alignment = WD_ALIGN_PARAGRAPH.CENTER
            p.add_run().add_picture(str(chart_path), width=Inches(3.8))
            cap = doc.add_paragraph("Figure 1 — Risk Score Gauge")
            cap.alignment = WD_ALIGN_PARAGRAPH.CENTER
            if cap.runs:
                cap.runs[0].italic = True
                cap.runs[0].font.size = Pt(8.5)
                cap.runs[0].font.color.rgb = RGBColor(100, 116, 139)

        # ── Executive Summary ──────────────────────────────────────────
        doc.add_heading("Executive Summary", level=1)
        _parse_markdown_to_docx(data.get("summary", "No findings."), doc)

        # ── Per-File Analysis Breakdown ────────────────────────────────
        INDIAN_IOC_TYPES_D = {"phone_india", "upi_id", "ifsc_code", "aadhaar", "imei"}
        parsed_files_d = data.get("parsed_files") or []
        if parsed_files_d and len(parsed_files_d) > 1:
            doc.add_heading("Per-File Analysis", level=1)
            pft = doc.add_table(rows=1, cols=4)
            pft.style = "Table Grid"
            pft.autofit = False
            pft.columns[0].width = Inches(2.0)
            pft.columns[1].width = Inches(0.8)
            pft.columns[2].width = Inches(0.8)
            pft.columns[3].width = Inches(2.7)
            _docx_table_header_row(pft.rows[0].cells, ["FILE", "TYPE", "EVENTS", "TOP IOC TYPES"])
            for pf in parsed_files_d:
                if not isinstance(pf, dict):
                    continue
                fname = str(pf.get("name") or pf.get("path", "Unknown")).split("/")[-1][:30]
                ftype = str(pf.get("type", "?")).upper()[:10]
                fevents = str(pf.get("event_count", len(pf.get("events", []))))
                fi_list = pf.get("iocs", {})
                if isinstance(fi_list, dict):
                    fi_list = fi_list.get("iocs", [])
                elif not isinstance(fi_list, list):
                    fi_list = []
                tc: Dict[str, int] = {}
                for fi in fi_list:
                    t = str(fi.get("type", "ioc")) if isinstance(fi, dict) else "ioc"
                    tc[t] = tc.get(t, 0) + 1
                top_t = ", ".join(f"{t}({c})" for t, c in sorted(tc.items(), key=lambda x: -x[1])[:4]) or "—"
                row_c = pft.add_row().cells
                row_c[0].text = fname
                row_c[1].text = ftype
                row_c[2].text = fevents
                row_c[3].text = top_t

        # ── IOCs ───────────────────────────────────────────────────────
        iocs = data.get("iocs", [])
        if iocs:
            indian_iocs_d = [i for i in iocs if isinstance(i, dict) and i.get("type") in INDIAN_IOC_TYPES_D]
            other_iocs_d = [i for i in iocs if not (isinstance(i, dict) and i.get("type") in INDIAN_IOC_TYPES_D)]

            def _add_ioc_table_docx(doc_obj, ioc_list, title):
                if not ioc_list:
                    return
                doc_obj.add_heading(title, level=1)
                has_dict = any(isinstance(x, dict) for x in ioc_list)
                if has_dict:
                    it = doc_obj.add_table(rows=1, cols=5)
                    it.style = "Table Grid"
                    it.autofit = False
                    it.columns[0].width = Inches(1.0)
                    it.columns[1].width = Inches(2.2)
                    it.columns[2].width = Inches(0.8)
                    it.columns[3].width = Inches(1.0)
                    it.columns[4].width = Inches(1.3)
                    _docx_table_header_row(it.rows[0].cells, ["TYPE", "VALUE", "SEVERITY", "CONFIDENCE", "CONTEXT"])
                    for ioc in ioc_list[:50]:
                        if isinstance(ioc, dict):
                            row = it.add_row().cells
                            row[0].text = str(ioc.get("type", "IOC")).upper()[:20]
                            row[1].text = str(ioc.get("value", ""))[:140]
                            row[2].text = str(ioc.get("severity", "MED")).upper()[:10]
                            row[3].text = str(ioc.get("confidence", "—")).upper()[:12]
                            row[4].text = str(ioc.get("context", ""))[:80]
                            if row[1].paragraphs and row[1].paragraphs[0].runs:
                                row[1].paragraphs[0].runs[0].font.name = "Courier New"
                                row[1].paragraphs[0].runs[0].font.size = Pt(9)
                else:
                    for ioc in ioc_list[:50]:
                        p = doc_obj.add_paragraph(style="List Bullet")
                        r = p.add_run(str(ioc)[:180])
                        r.font.name = "Courier New"
                        r.font.size = Pt(9)

            if indian_iocs_d:
                _add_ioc_table_docx(doc, indian_iocs_d, "Indian Cybercrime Indicators (UPI / Phone / Aadhaar / IMEI)")
            if other_iocs_d:
                _add_ioc_table_docx(doc, other_iocs_d, "Indicators of Compromise (IOCs)")

        # ── Legal References ───────────────────────────────────────────
        laws_raw = data.get("laws", {})
        laws_list = []
        if isinstance(laws_raw, dict):
            laws_list = laws_raw.get("applicable_laws", [])
        elif isinstance(laws_raw, list):
            laws_list = laws_raw

        if laws_list:
            doc.add_heading("Applicable Indian Legal Provisions", level=1)
            has_dict_laws = any(isinstance(x, dict) for x in laws_list)
            if has_dict_laws:
                lt = doc.add_table(rows=1, cols=3)
                lt.style = "Table Grid"
                lt.autofit = False
                lt.columns[0].width = Inches(1.8)
                lt.columns[1].width = Inches(0.9)
                lt.columns[2].width = Inches(3.6)
                _docx_table_header_row(lt.rows[0].cells, ["PROVISION", "RELEVANCE", "DESCRIPTION"])
                for law in laws_list[:20]:
                    if isinstance(law, dict):
                        row = lt.add_row().cells
                        row[0].text = str(law.get("title", law.get("section", "")))[:100]
                        row[1].text = str(law.get("relevance", "—")).upper()[:12]
                        row[2].text = str(law.get("description", ""))[:300]
                        if row[0].paragraphs and row[0].paragraphs[0].runs:
                            row[0].paragraphs[0].runs[0].bold = True
                        rel = str(law.get("relevance", "")).upper()
                        if rel in ("CRITICAL", "HIGH") and row[1].paragraphs and row[1].paragraphs[0].runs:
                            row[1].paragraphs[0].runs[0].font.color.rgb = RGBColor(153, 27, 27)
                            row[1].paragraphs[0].runs[0].bold = True
            else:
                for law in laws_list[:20]:
                    p = doc.add_paragraph(style="List Bullet")
                    p.add_run(str(law)[:200])

        # ── Timeline ───────────────────────────────────────────────────
        tl_raw = data.get("timeline", {})
        tl_events = []
        if isinstance(tl_raw, dict):
            tl_events = tl_raw.get("timeline", tl_raw.get("events", []))
        elif isinstance(tl_raw, list):
            tl_events = tl_raw

        if tl_events:
            doc.add_heading("Incident Timeline", level=1)
            tt = doc.add_table(rows=1, cols=4)
            tt.style = "Table Grid"
            tt.autofit = False
            tt.columns[0].width = Inches(1.4)
            tt.columns[1].width = Inches(1.2)
            tt.columns[2].width = Inches(0.9)
            tt.columns[3].width = Inches(2.9)
            _docx_table_header_row(tt.rows[0].cells, ["TIMESTAMP", "PHASE", "SEVERITY", "EVENT"])
            for ev in tl_events[:40]:
                if isinstance(ev, dict):
                    row = tt.add_row().cells
                    row[0].text = str(ev.get("timestamp", ""))[:28]
                    row[1].text = str(ev.get("phase", ev.get("activity", "—")))[:30]
                    row[2].text = str(ev.get("severity", "INFO"))[:10]
                    row[3].text = str(ev.get("message", ev.get("event", "")))[:200]
                    if row[0].paragraphs and row[0].paragraphs[0].runs:
                        row[0].paragraphs[0].runs[0].font.name = "Courier New"
                        row[0].paragraphs[0].runs[0].font.size = Pt(9)

        # ── Footer note ────────────────────────────────────────────────
        doc.add_paragraph()
        foot_p = doc.add_paragraph(
            f"Generated by Cyrex AI Forensics Platform on {data.get('generated_at', '')}. "
            f"{data.get('classification', 'CONFIDENTIAL')}."
        )
        foot_p.alignment = WD_ALIGN_PARAGRAPH.CENTER
        if foot_p.runs:
            foot_p.runs[0].italic = True
            foot_p.runs[0].font.size = Pt(8)
            foot_p.runs[0].font.color.rgb = RGBColor(100, 116, 139)

        doc.save(str(path))
        return True
    except Exception as e:
        print(f"[ERROR] DOCX generation failed: {e}")
        traceback.print_exc()
        return False


# ─── Excel report ─────────────────────────────────────────────────────────────

def _excel_report(data: Dict[str, Any], path: Path) -> bool:
    try:
        import pandas as pd
        with pd.ExcelWriter(path, engine="xlsxwriter") as writer:
            wb = writer.book

            # Formats
            hdr_fmt = wb.add_format({"bold": True, "bg_color": "#0f172a", "font_color": "#ffffff",
                                      "border": 1, "align": "center"})
            cell_fmt = wb.add_format({"border": 1, "text_wrap": True, "valign": "top"})
            mono_fmt = wb.add_format({"font_name": "Courier New", "font_size": 9,
                                       "border": 1, "text_wrap": True})

            # Summary sheet
            summary_df = pd.DataFrame([
                ["Case ID",        data.get("report_id", "")],
                ["Generated",      data.get("generated_at", "")],
                ["Organization",   f"{data.get('org','')} — {data.get('unit','')}"],
                ["Risk Score",     data.get("risk", {}).get("score", 0)],
                ["Risk Severity",  data.get("risk", {}).get("severity", "LOW")],
                ["Classification", data.get("classification", "")],
            ], columns=["Field", "Value"])
            summary_df.to_excel(writer, sheet_name="Summary", index=False)

            # IOCs
            iocs = [x for x in (data.get("iocs") or []) if isinstance(x, dict)]
            if iocs:
                pd.DataFrame(iocs).to_excel(writer, sheet_name="IOCs", index=False)

            # Timeline
            tl_raw = data.get("timeline", {})
            tl = []
            if isinstance(tl_raw, dict):
                tl = tl_raw.get("timeline", tl_raw.get("events", []))
            tl = [x for x in tl if isinstance(x, dict)]
            if tl:
                pd.DataFrame(tl).to_excel(writer, sheet_name="Timeline", index=False)

            # Risk breakdown
            rb = [x for x in (data.get("risk", {}).get("breakdown") or []) if isinstance(x, dict)]
            if rb:
                pd.DataFrame(rb).to_excel(writer, sheet_name="Risk Breakdown", index=False)

        return True
    except Exception as e:
        print(f"[ERROR] Excel generation failed: {e}")
        traceback.print_exc()
        return False


# ─── Main entry point ─────────────────────────────────────────────────────────

def generate_report(session_context: Dict[str, Any], **kwargs) -> Dict[str, Any]:
    data = _compile(session_context)
    ts = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
    base = f"Cyrex_Forensic_{data['report_id']}_{ts}"

    chart_path = REPORTS_DIR / f"{base}_risk.png"
    try:
        _risk_chart(data.get("risk", {}), chart_path)
    except Exception:
        chart_path = None

    pdf_path  = REPORTS_DIR / f"{base}.pdf"
    docx_path = REPORTS_DIR / f"{base}.docx"
    xlsx_path = REPORTS_DIR / f"{base}.xlsx"

    ok_pdf  = _pdf_report(data, pdf_path, chart_path)
    ok_docx = _docx_report(data, docx_path, chart_path)
    ok_xlsx = _excel_report(data, xlsx_path)

    return {
        "report_id":      data["report_id"],
        "timestamp":      ts,
        "pdf_path":       str(pdf_path)  if ok_pdf  else None,
        "docx_path":      str(docx_path) if ok_docx else None,
        "excel_path":     str(xlsx_path) if ok_xlsx else None,
        "pdf_filename":   pdf_path.name  if ok_pdf  else None,
        "docx_filename":  docx_path.name if ok_docx else None,
        "excel_filename": xlsx_path.name if ok_xlsx else None,
        "summary": "Report generated." if (ok_pdf or ok_docx) else "Report generation failed.",
    }
