"""Local document extraction and chunk-based evidence retrieval.

The chat path must never treat a document as a single prompt.  Resumes and
reports commonly place relevant details near the end, so every supported file
is extracted in full, chunked, indexed per session, and retrieved by question.
"""
from __future__ import annotations

import csv
import json
import zipfile
from pathlib import Path
from typing import Any
from xml.etree import ElementTree

from agent.vector_store import EnterpriseRAG


def extract_document_text(path: str) -> str:
    """Extract supported evidence locally; return an empty string on failure."""
    file_path = Path(path)
    suffix = file_path.suffix.lower()
    try:
        if suffix == ".pdf":
            import pdfplumber
            with pdfplumber.open(str(file_path)) as pdf:
                return "\n\n".join(
                    page.extract_text(x_tolerance=1, y_tolerance=3) or ""
                    for page in pdf.pages
                )
        if suffix == ".docx":
            try:
                from docx import Document
                document = Document(str(file_path))
                blocks = [paragraph.text.strip() for paragraph in document.paragraphs if paragraph.text.strip()]
                for table in document.tables:
                    for row in table.rows:
                        cells = [cell.text.strip().replace("\n", " ") for cell in row.cells]
                        if any(cells):
                            blocks.append(" | ".join(cells))
                return "\n".join(blocks)
            except ImportError:
                # A DOCX is an OpenXML ZIP. Keep resume extraction working even
                # when python-docx was not installed in an offline deployment.
                with zipfile.ZipFile(file_path) as archive:
                    root = ElementTree.fromstring(archive.read("word/document.xml"))
                namespace = "{http://schemas.openxmlformats.org/wordprocessingml/2006/main}"
                paragraphs = []
                for paragraph in root.iter(f"{namespace}p"):
                    text = "".join(node.text or "" for node in paragraph.iter(f"{namespace}t")).strip()
                    if text:
                        paragraphs.append(text)
                return "\n".join(paragraphs)
        if suffix in {".xlsx", ".xls"}:
            import pandas as pd
            sheets = pd.read_excel(str(file_path), sheet_name=None, dtype=str)
            blocks = []
            for name, frame in sheets.items():
                blocks.append(f"[Sheet: {name}]\n{frame.fillna('').to_csv(index=False)}")
            return "\n\n".join(blocks)
        if suffix == ".csv":
            with file_path.open("r", encoding="utf-8", errors="replace", newline="") as handle:
                return "\n".join(", ".join(row) for row in csv.reader(handle))
        if suffix == ".json":
            data: Any = json.loads(file_path.read_text(encoding="utf-8", errors="replace"))
            return json.dumps(data, ensure_ascii=False, indent=2)
        if suffix == ".eml":
            from tools.eml_reader import read_eml
            result = read_eml(str(file_path))
            return json.dumps(result, ensure_ascii=False, indent=2, default=str)
        return file_path.read_text(encoding="utf-8", errors="replace")
    except Exception as exc:
        print(f"[DOCUMENT_INGEST] Could not extract {file_path.name}: {exc}")
        return ""


def retrieve_evidence_context(
    session_id: str,
    files: list[dict[str, Any]],
    query: str,
    max_chunks: int = 10,
) -> tuple[str, list[str], int]:
    """Index whole files, then retrieve the chunks most relevant to *query*."""
    rag = EnterpriseRAG(session_id)
    extracted_files: list[str] = []
    total_chars = 0

    for file_info in files:
        path = str(file_info.get("path", ""))
        name = str(file_info.get("name") or Path(path).name)
        content = extract_document_text(path)
        if not content.strip():
            continue
        extracted_files.append(name)
        total_chars += len(content)
        rag.index_evidence(content, name, str(file_info.get("type", "document")))

    if not extracted_files:
        return "", [], 0

    # Query terms first, then a broad profile query.  The latter prevents a
    # resume overview from being restricted to its first page or one keyword.
    documents = rag.search(query, k=max_chunks)
    if len(documents) < max_chunks:
        broad = rag.search("projects skills experience education achievements responsibilities", k=max_chunks)
        seen = {str(getattr(doc, "page_content", "")) for doc in documents}
        documents.extend(doc for doc in broad if str(getattr(doc, "page_content", "")) not in seen)

    context_blocks = []
    for index, doc in enumerate(documents[:max_chunks], 1):
        content = str(getattr(doc, "page_content", "")).strip()
        if not content:
            continue
        metadata = getattr(doc, "metadata", {}) or {}
        source = metadata.get("file", "uploaded evidence")
        chunk_number = int(metadata.get("chunk", index - 1)) + 1
        context_blocks.append(f"[S{index} | {source} | chunk {chunk_number}]\n{content}")

    return "\n\n".join(context_blocks), extracted_files, total_chars
