import hashlib
import json
import os
import re
from typing import List, Optional

# ── ENTERPRISE RAG (COMPATIBILITY MODE) ──────────────────────────────
# Resilient to missing qdrant-client/numpy on bleeding-edge Python versions.

_client_instance = None
_embeddings_instance = None
QDRANT_AVAILABLE = False

try:
    from langchain_core.documents import Document
    from langchain_ollama import OllamaEmbeddings
    from langchain_qdrant import QdrantVectorStore
    from langchain_text_splitters import CharacterTextSplitter, RecursiveCharacterTextSplitter
    from qdrant_client import QdrantClient
    from qdrant_client.http import models
    QDRANT_AVAILABLE = True
except ImportError:
    # Use fallback types if full stack is missing
    class Document:
        def __init__(self, page_content: str, metadata: dict = None):
            self.page_content = page_content
            self.metadata = metadata or {}
    QDRANT_AVAILABLE = False

STORAGE_PATH = "./qdrant_data"
# `nomic-embed-text` is an embedding model, unlike a chat model such as
# qwen2.5. It remains entirely local after `ollama pull nomic-embed-text`.
EMBEDDING_MODEL = os.environ.get("CYREX_EMBEDDING_MODEL", "nomic-embed-text")
EMBEDDING_DIM = int(os.environ.get("CYREX_EMBEDDING_DIM", "768"))
_qdrant_client_singleton = None

def _get_qdrant_client():
    """Return a module-level singleton QdrantClient.
    Local Qdrant only allows one open instance per process.
    """
    global _qdrant_client_singleton
    if not QDRANT_AVAILABLE:
        return None
    if _qdrant_client_singleton is None:
        try:
            os.makedirs(STORAGE_PATH, exist_ok=True)
            _qdrant_client_singleton = QdrantClient(path=STORAGE_PATH)
        except Exception as e:
            print(f"[QDRANT] Failed to create client: {e}")
            return None
    return _qdrant_client_singleton

def calculate_hash(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()

class EnterpriseRAG:
    """
    Universal RAG Controller.
    Switches between Full Vector mode and Lite Keyword mode based on environment capabilities.
    """
    _active_instance: "EnterpriseRAG | None" = None

    def __init__(self, session_id: str):
        EnterpriseRAG._active_instance = self
        self.session_id = session_id
        self.collection_name = f"session_{session_id.replace('-', '_')}"
        self.local_file = os.path.join(STORAGE_PATH, f"{self.collection_name}_lite.json")
        
        self.use_lite = not QDRANT_AVAILABLE
        self.client = None
        self.vector_store = None

        if QDRANT_AVAILABLE:
            try:
                self.client = _get_qdrant_client()  # shared singleton — no concurrent lock
                if self.client is None:
                    raise RuntimeError("Qdrant client unavailable")
                self.embeddings = OllamaEmbeddings(model=EMBEDDING_MODEL, base_url="http://localhost:11434")

                if not self.client.collection_exists(self.collection_name):
                    self.client.create_collection(
                        collection_name=self.collection_name,
                        vectors_config=models.VectorParams(size=EMBEDDING_DIM, distance=models.Distance.COSINE)
                    )
                else:
                    # Recreate if dimension mismatch (e.g. model changed)
                    col_info = self.client.get_collection(self.collection_name)
                    existing_dim = col_info.config.params.vectors.size
                    if existing_dim != EMBEDDING_DIM:
                        print(f"[RAG] Dimension mismatch ({existing_dim} → {EMBEDDING_DIM}), recreating collection.")
                        self.client.delete_collection(self.collection_name)
                        self.client.create_collection(
                            collection_name=self.collection_name,
                            vectors_config=models.VectorParams(size=EMBEDDING_DIM, distance=models.Distance.COSINE)
                        )
                self.vector_store = QdrantVectorStore(
                    client=self.client,
                    collection_name=self.collection_name,
                    embedding=self.embeddings,
                )
            except Exception as e:
                print(f"[RAG_INIT_WARN] Vector store failed, falling back to LITE: {e}")
                self.use_lite = True

    def index_evidence(self, text: str, file_name: str, file_type: str = "log"):
        """Indexes evidence using either Vector or Lite mode."""
        if not text or len(text.strip()) < 50: return
        
        file_hash = calculate_hash(text)
        
        if not self.use_lite:
            try:
                # Actual vector indexing
                from langchain_text_splitters import CharacterTextSplitter, RecursiveCharacterTextSplitter
                splitter = CharacterTextSplitter(separator="\n", chunk_size=2000, chunk_overlap=400) if file_type == "log" else RecursiveCharacterTextSplitter(chunk_size=1500, chunk_overlap=300)
                chunks = splitter.split_text(text)
                docs = [Document(page_content=c, metadata={"file": file_name, "type": file_type, "file_hash": file_hash, "chunk": i}) for i, c in enumerate(chunks)]
                self.vector_store.add_documents(docs)
                return
            except Exception as e:
                print(f"[RAG_INDEX_ERR] Vector indexing failed: {e}")
        
        # Perfection: Lite Mode Indexing (High Performance Keyword Index)
        idx_data = []
        if os.path.exists(self.local_file):
            try:
                with open(self.local_file, "r") as f: idx_data = json.load(f)
            except: pass
            
        if any(d.get("metadata", {}).get("file_hash") == file_hash for d in idx_data):
            return # Already indexed

        # Simple line-based chunking for Lite mode
        lines = [l.strip() for l in text.splitlines() if l.strip()]
        for i in range(0, len(lines), 15): # 15 lines per chunk
            chunk = "\n".join(lines[i:i+15])
            idx_data.append({
                "content": chunk,
                "metadata": {"file": file_name, "type": file_type, "file_hash": file_hash}
            })
        
        os.makedirs(STORAGE_PATH, exist_ok=True)
        with open(self.local_file, "w") as f: json.dump(idx_data[:50000], f)  # M5 Pro: 50K chunks (was 5K)

    def search(self, query: str, k: int = 5) -> List[Document]:
        """Perform semantic or keyword-based search."""
        if not self.use_lite:
            try:
                return self.vector_store.similarity_search(query, k=k)
            except Exception: pass
            
        # Lite Keyword-Density Search
        stop_words = {
            "about", "also", "and", "are", "can", "does", "for", "from", "have",
            "how", "into", "its", "please", "tell", "that", "the", "this", "what",
            "with", "would", "you", "your",
        }
        tokens = {
            t.lower() for t in re.findall(r'\w{3,}', query)
            if t.lower() not in stop_words
        }
        if not tokens: return []
        
        if not os.path.exists(self.local_file): return []
        
        try:
            with open(self.local_file, "r") as f: idx_data = json.load(f)
            # Weight rare query terms higher. A resume question such as
            # "Expenza project" should rank that exact project over generic
            # headings that happen to contain words like "project" or "the".
            corpus = [d.get("content", "").lower() for d in idx_data]
            doc_frequency = {
                token: max(1, sum(1 for content in corpus if token in content))
                for token in tokens
            }
            scored = []
            for d in idx_data:
                content = d.get("content", "").lower()
                score = sum(
                    (1 + len(corpus) / doc_frequency[token])
                    for token in tokens if token in content
                )
                # Keep exact multi-word phrases together where possible.
                normalized_query = " ".join(re.findall(r'\w+', query.lower()))
                if len(normalized_query.split()) >= 2 and normalized_query in content:
                    score += 20
                if score > 0:
                    scored.append((score, d))
            
            scored.sort(key=lambda x: x[0], reverse=True)
            return [Document(page_content=d["content"], metadata=d["metadata"]) for _, d in scored[:k]]
        except Exception:
            return []
