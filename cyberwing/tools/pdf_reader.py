"""Extract text from PDF files using pdfplumber."""
from pathlib import Path


def read_pdf(path: str) -> dict:
    try:
        import pdfplumber
    except ImportError:
        return {"error": "pdfplumber not installed"}
    
    p = Path(path)
    if not p.exists():
        return {"error": f"File not found: {path}"}
    
    try:
        with pdfplumber.open(str(p)) as pdf:
            text_pages = []
            for i, page in enumerate(pdf.pages):
                text = page.extract_text() or ""
                text_pages.append({"page": i + 1, "text": text[:2000]})
            
            full_text = " ".join([p["text"] for p in text_pages])
            
            return {
                "filename": p.name,
                "pages": len(pdf.pages),
                "full_text": full_text[:8000],  # First 8000 chars for context
                "page_texts": text_pages[:5],   # First 5 pages in detail
                "word_count": len(full_text.split())
            }
    except Exception as e:
        return {"error": f"PDF extraction failed: {e}"}
