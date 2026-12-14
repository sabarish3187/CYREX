import re
from pathlib import Path

class DocumentAnalyzer:
    """
    Extracts entities and key facts from PDFs, TXTs, DOCXs
    Uses pdfplumber, python-docx — no AI
    """

    def extract_text(self, filepath: str) -> str:
        ext = Path(filepath).suffix.lower()
        if ext == ".pdf":
            try:
                import pdfplumber
                with pdfplumber.open(filepath) as pdf:
                    return "\n".join(page.extract_text() or "" for page in pdf.pages)
            except ImportError:
                return "pdfplumber not installed. Cannot parse PDF."
        elif ext == ".docx":
            try:
                from docx import Document
                doc = Document(filepath)
                return "\n".join(p.text for p in doc.paragraphs)
            except ImportError:
                return "python-docx not installed. Cannot parse DOCX."
        elif ext in [".txt", ".log", ".csv", ".pcap"]:
            return Path(filepath).read_text(errors="ignore")
        return ""

    def extract_entities(self, text: str) -> dict:
        """Rule-based NER — no AI needed"""
        return {
            "dates": re.findall(r'\b\d{1,2}[/-]\d{1,2}[/-]\d{2,4}\b|\b\d{4}-\d{2}-\d{2}\b', text),
            "money": re.findall(r'(?:Rs\.?|INR|USD|\$|€)\s*[\d,]+(?:\.\d{2})?', text),
            "phone": re.findall(r'\b(?:\+91|0)?[6-9]\d{9}\b|\b\+?1?\s?\(?\d{3}\)?[\s.-]?\d{3}[\s.-]?\d{4}\b', text),
            "case_numbers": re.findall(r'(?:FIR|CASE|COMPLAINT|REF|TICKET)[:\s#]+([A-Z0-9\-/]+)', text, re.IGNORECASE),
            "government_ids": re.findall(r'\b[A-Z]{5}\d{4}[A-Z]\b|\b\d{12}\b', text),  # PAN, Aadhaar
        }
