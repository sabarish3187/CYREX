"""
OCR extraction from images for forensic evidence analysis.
Supports screenshots, WhatsApp chat screenshots, scam evidence photos.
Gracefully falls back if OCR libraries are not installed.
Fully offline.
"""
from __future__ import annotations
import re
from pathlib import Path
from typing import Any, Dict


def extract_text_from_image(image_path: str) -> Dict[str, Any]:
    """
    Extract text from an image file using OCR.
    Tries pytesseract first, then easyocr, then returns empty with note.
    Returns: { text, method, language, word_count, error }
    """
    path = Path(image_path)
    result: Dict[str, Any] = {
        "text": "",
        "method": "none",
        "word_count": 0,
        "error": None,
        "ioc_hints": [],
    }

    if not path.exists():
        result["error"] = f"File not found: {image_path}"
        return result

    # --- Try PIL preprocessing first for better OCR ---
    pil_image = None
    try:
        from PIL import Image, ImageFilter, ImageEnhance
        img = Image.open(path)
        # Convert to RGB if needed
        if img.mode not in ("RGB", "L"):
            img = img.convert("RGB")
        # Enhance contrast for better OCR on screenshots
        enhancer = ImageEnhance.Contrast(img)
        img = enhancer.enhance(1.5)
        pil_image = img
    except Exception:
        pass

    # --- Attempt 1: pytesseract ---
    try:
        import pytesseract
        from PIL import Image as PILImage
        img_to_use = pil_image if pil_image else PILImage.open(path)
        # Try with English + Hindi for Indian evidence
        try:
            text = pytesseract.image_to_string(img_to_use, lang="eng+hin", timeout=30)
        except Exception:
            text = pytesseract.image_to_string(img_to_use, lang="eng", timeout=30)
        if text and text.strip():
            result["text"] = text.strip()
            result["method"] = "pytesseract"
            result["word_count"] = len(text.split())
            result["ioc_hints"] = _extract_ioc_hints(text)
            return result
    except ImportError:
        pass
    except Exception as e:
        result["error"] = str(e)

    # --- Attempt 2: easyocr ---
    try:
        import easyocr
        reader = easyocr.Reader(["en"], gpu=False, verbose=False)
        raw = reader.readtext(str(path), detail=0, paragraph=True)
        text = "\n".join(raw)
        if text.strip():
            result["text"] = text.strip()
            result["method"] = "easyocr"
            result["word_count"] = len(text.split())
            result["ioc_hints"] = _extract_ioc_hints(text)
            return result
    except ImportError:
        pass
    except Exception as e:
        result["error"] = f"easyocr failed: {e}"

    if not result["error"]:
        result["error"] = "No OCR engine available. Install pytesseract (+ tesseract binary) or easyocr."
    return result


def _extract_ioc_hints(text: str) -> list:
    """Quick regex pass to flag potential IOCs in OCR output."""
    hints = []
    # Indian phone numbers
    phones = re.findall(r'\b[6-9]\d{9}\b', text)
    for p in phones[:5]:
        hints.append({"type": "phone_india", "value": p})
    # UPI IDs
    upis = re.findall(r'\b[\w.\-]{2,}@(?:okaxis|okhdfcbank|okicici|oksbi|paytm|ybl|ibl|gpay|phonepe|bhim|upi)\b', text)
    for u in upis[:5]:
        hints.append({"type": "upi_id", "value": u})
    # Email addresses
    emails = re.findall(r'\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b', text)
    for e in emails[:5]:
        hints.append({"type": "email", "value": e})
    # URLs
    urls = re.findall(r'https?://[^\s<>"{}|\\^`\[\]]+', text)
    for u in urls[:5]:
        hints.append({"type": "url", "value": u})
    # Amounts (fraud evidence often has Rs. amounts)
    amounts = re.findall(r'(?:Rs\.?|INR|₹)\s*[\d,]+(?:\.\d{2})?', text)
    for a in amounts[:5]:
        hints.append({"type": "amount_inr", "value": a})
    return hints
