"""SQLite-backed semantic search for SOPs and runbooks.

Embeddings via all-MiniLM-L6-v2 (local, no API key).
Config: RAG_STORE_PATH, RAG_COLLECTION, RAG_TOP_K env vars.
"""

import hashlib
import heapq
import json
import logging
import os
import re
import sqlite3
import struct
from contextlib import closing, contextmanager
from itertools import chain, groupby, islice
from pathlib import Path
from threading import Lock
from typing import Any, Dict, List, Optional

log = logging.getLogger(__name__)

_RAG_STORE_PATH = os.environ.get(
    "RAG_STORE_PATH",
    os.path.join(os.path.expanduser("~"), ".k8s_sre_rag"),
)
_RAG_COLLECTION = os.environ.get("RAG_COLLECTION", "sre_sops")
_RAG_TOP_K = int(os.environ.get("RAG_TOP_K", "4"))
_RAG_DEFAULT_PROFILE = os.environ.get("RAG_DEFAULT_PROFILE", "runbooks")

_embedder = None
_embedder_lock = Lock()
_BATCH_SIZE = 64

_DOCUMENTS_SQL = """
CREATE TABLE IF NOT EXISTS documents (
    collection TEXT NOT NULL,
    id TEXT NOT NULL,
    text TEXT NOT NULL,
    metadata TEXT NOT NULL,
    vector BLOB NOT NULL,
    PRIMARY KEY (collection, id)
) WITHOUT ROWID
"""
_IMPORTS_SQL = "CREATE TABLE IF NOT EXISTS legacy_imports (collection TEXT PRIMARY KEY)"
_INSERT_SQL = "INSERT INTO documents(collection, id, text, metadata, vector) VALUES (?, ?, ?, ?, ?)"
_LEGACY_DOCUMENTS_SQL = """
SELECT e.id, e.embedding_id, m.key, m.string_value
FROM embeddings AS e
JOIN segments AS s ON s.id = e.segment_id
JOIN collections AS c ON c.id = s.collection
JOIN databases AS d ON d.id = c.database_id
JOIN embedding_metadata AS m ON m.id = e.id
WHERE c.name = ? AND s.scope = 'METADATA'
  AND d.name = 'default_database' AND d.tenant_id = 'default_tenant'
ORDER BY e.id, m.key
"""


def _json_env(name: str, default: Any) -> Any:
    raw = os.environ.get(name, "").strip()
    if not raw:
        return default
    try:
        return json.loads(raw)
    except json.JSONDecodeError:
        return default


def _env_int(name: str, default: int) -> int:
    try:
        return int(os.environ.get(name, str(default)))
    except (TypeError, ValueError):
        return default


def get_profiles() -> Dict[str, Dict[str, Any]]:
    """Return configured RAG profiles.

    Profiles are lightweight names for local vector collections. They allow a
    single app pod to expose separate knowledge spaces such as runbooks,
    incidents, architecture, and policy without requiring separate services.
    """
    profiles: Dict[str, Dict[str, Any]] = {
        "runbooks": {
            "enabled": True,
            "store_path": _RAG_STORE_PATH,
            "collection": _RAG_COLLECTION,
            "top_k": _RAG_TOP_K,
            "embedding_model": "all-MiniLM-L6-v2",
            "description": "SRE runbooks, Kubernetes references, and SOPs.",
        },
        "incidents": {
            "enabled": True,
            "store_path": _RAG_STORE_PATH,
            "collection": f"{_RAG_COLLECTION}_incidents",
            "top_k": _RAG_TOP_K,
            "embedding_model": "all-MiniLM-L6-v2",
            "description": "Historical incidents and post-incident learning.",
        },
        "architecture": {
            "enabled": True,
            "store_path": _RAG_STORE_PATH,
            "collection": f"{_RAG_COLLECTION}_architecture",
            "top_k": _RAG_TOP_K,
            "embedding_model": "all-MiniLM-L6-v2",
            "description": "Service ownership, architecture notes, and Backstage context.",
        },
    }
    raw_profiles = _json_env("RAG_PROFILES_JSON", {})
    if isinstance(raw_profiles, dict):
        for name, raw in raw_profiles.items():
            if not isinstance(raw, dict):
                continue
            profile_name = str(name)
            profiles[profile_name] = {
                "enabled": bool(raw.get("enabled", True)),
                "store_path": str(raw.get("storePath", raw.get("store_path", _RAG_STORE_PATH))),
                "collection": str(raw.get("collection", _RAG_COLLECTION)),
                "top_k": int(raw.get("topK", raw.get("top_k", _RAG_TOP_K))),
                "embedding_model": str(raw.get("embeddingModel", raw.get("embedding_model", "all-MiniLM-L6-v2"))),
                "description": str(raw.get("description", "")),
            }
    return profiles


def _resolve_profile(profile: Optional[str] = None) -> Dict[str, Any]:
    profiles = get_profiles()
    profile_name = profile or _RAG_DEFAULT_PROFILE
    selected = profiles.get(profile_name)
    if not selected or not selected.get("enabled", True):
        profile_name = "runbooks"
    return {**profiles[profile_name], "name": profile_name}


def _get_embedder():
    global _embedder
    with _embedder_lock:
        if _embedder is None:
            from sentence_transformers import SentenceTransformer

            _embedder = SentenceTransformer("all-MiniLM-L6-v2", trust_remote_code=False)
            log.info("Loaded sentence-transformers model: all-MiniLM-L6-v2")
    return _embedder


def _embedded_rows(collection: str, documents):
    vectors = _embed([text for _, text, _ in documents])
    return [
        (collection, doc_id, text, json.dumps(metadata), struct.pack(f"<{len(vector)}f", *vector))
        for (doc_id, text, metadata), vector in zip(documents, vectors, strict=True)
    ]


def _legacy_documents(rows):
    for _, records in groupby(rows, key=lambda row: row[0]):
        _, doc_id, key, value = next(records)
        metadata = {key: value, **{key: value for _, _, key, value in records if value is not None}}
        text = metadata.pop("chroma:document", None)
        if text is not None:
            yield doc_id, text, metadata


def _import_legacy(conn: sqlite3.Connection, path: Path, collection: str) -> None:
    imported_sql = "SELECT 1 FROM legacy_imports WHERE collection = ?"
    if not path.is_file() or conn.execute(imported_sql, (collection,)).fetchone():
        return
    with conn:
        conn.execute("BEGIN IMMEDIATE")
        if conn.execute(imported_sql, (collection,)).fetchone():
            return
        with closing(sqlite3.connect(f"{path.resolve().as_uri()}?mode=ro", uri=True)) as legacy:
            legacy.execute("PRAGMA trusted_schema = OFF")
            rows = legacy.execute(_LEGACY_DOCUMENTS_SQL, (collection,))
            documents = _legacy_documents(rows)
            while batch := list(islice(documents, _BATCH_SIZE)):
                conn.executemany(
                    _INSERT_SQL + " ON CONFLICT(collection, id) DO NOTHING",
                    _embedded_rows(collection, batch),
                )
        conn.execute("INSERT INTO legacy_imports(collection) VALUES (?)", (collection,))


@contextmanager
def _open_store(resolved):
    directory = Path(resolved["store_path"] or _RAG_STORE_PATH)
    directory.mkdir(parents=True, exist_ok=True)
    collection = resolved["collection"] or _RAG_COLLECTION
    with closing(sqlite3.connect(directory / "knowledge.sqlite3", timeout=120)) as conn:
        conn.execute(_DOCUMENTS_SQL)
        conn.execute(_IMPORTS_SQL)
        _import_legacy(conn, directory / "chroma.sqlite3", collection)
        yield conn, collection


# ---------------------------------------------------------------------------
# Internal helpers
# ---------------------------------------------------------------------------


def _embed(texts: List[str]) -> List[List[float]]:
    """Embed a list of strings and return float32 vectors."""
    embedder = _get_embedder()
    vecs = embedder.encode(texts, normalize_embeddings=True, show_progress_bar=False)
    return [v.tolist() for v in vecs]


def _doc_id(raw_id: str) -> str:
    """Keep existing generated IDs stable when a source is indexed again."""
    safe = re.sub(r"[^a-zA-Z0-9_\-]", "_", raw_id)
    if len(safe) > 63:
        digest = hashlib.md5(raw_id.encode()).hexdigest()[:8]
        safe = safe[:54] + "_" + digest
    return safe


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------


def index_documents(docs: List[Dict], profile: Optional[str] = None) -> int:
    """
    Embed and upsert a list of document chunks into the knowledge store.

    Each doc must have at minimum: id, text
    Optional metadata keys: title, url, space, labels, source_type, last_modified, chunk_index

    Returns the number of documents successfully indexed.
    """
    if not docs:
        return 0

    indexed = 0
    with _open_store(_resolve_profile(profile)) as (conn, collection):
        for offset in range(0, len(docs), _BATCH_SIZE):
            batch = []
            for doc in docs[offset : offset + _BATCH_SIZE]:
                metadata = {
                    key: doc.get(key, "")
                    for key in ("title", "url", "space", "source_type", "last_modified", "page_id")
                }
                metadata["chunk_index"] = str(doc.get("chunk_index", 0))
                metadata["labels"] = ",".join(doc.get("labels", []))
                batch.append((_doc_id(doc["id"]), doc["text"], metadata))
            try:
                rows = _embedded_rows(collection, batch)
                with conn:
                    conn.executemany(
                        _INSERT_SQL
                        + """ ON CONFLICT(collection, id) DO UPDATE SET
                        text = excluded.text, metadata = excluded.metadata, vector = excluded.vector""",
                        rows,
                    )
                indexed += len(batch)
            except Exception as exc:
                log.error("Failed to index batch starting at %d: %s", offset, exc)

    log.info("Total indexed: %d documents", indexed)
    return indexed


def retrieve(query: str, k: int = _RAG_TOP_K, profile: Optional[str] = None) -> List[Dict]:
    """
    Semantic search: returns up to k most relevant SOP chunks for the query.

    Returns a list of dicts:
      { text, title, url, space, score }
    """
    resolved = _resolve_profile(profile)
    with _open_store(resolved) as (conn, collection):
        rows = conn.execute(
            "SELECT text, metadata, vector FROM documents WHERE collection = ? ORDER BY id",
            (collection,),
        )
        first = rows.fetchone()
        if first is None:
            return []
        embedding = _embed([query])[0]
        vector_format = struct.Struct(f"<{len(embedding)}f")

        def score(row):
            vector = vector_format.unpack(row[2])
            return sum(left * right for left, right in zip(embedding, vector, strict=True))

        selected = heapq.nlargest(k or resolved["top_k"], chain((first,), rows), key=score)

    hits = []
    for row in selected:
        similarity = round(score(row), 4)
        if similarity < 0.20:
            continue  # skip irrelevant results
        text, metadata, _ = row
        meta = json.loads(metadata)
        hits.append(
            {
                "text": text,
                "title": meta.get("title", ""),
                "url": meta.get("url", ""),
                "space": meta.get("space", ""),
                "source_type": meta.get("source_type", ""),
                "score": similarity,
            }
        )

    return hits


def list_documents(limit: int = 100, profile: Optional[str] = None) -> List[Dict]:
    with _open_store(_resolve_profile(profile)) as (conn, collection):
        rows = conn.execute(
            "SELECT id, text, metadata FROM documents WHERE collection = ? ORDER BY id LIMIT ?",
            (collection, limit),
        ).fetchall()
    documents = []
    for doc_id, text, metadata in rows:
        meta = json.loads(metadata)
        documents.append(
            {
                "id": doc_id,
                "title": meta.get("title") or doc_id,
                "url": meta.get("url", ""),
                "space": meta.get("space", ""),
                "source_type": meta.get("source_type", ""),
                "labels": [label for label in meta.get("labels", "").split(",") if label],
                "text": text,
            }
        )
    return sorted(documents, key=lambda item: item["title"].lower())


def format_rag_context(hits: List[Dict]) -> str:
    """
    Format retrieved SOP chunks into an LLM-ready context block.
    Returns empty string when no relevant hits exist.
    """
    if not hits:
        return ""

    lines = ["=== RELEVANT RUNBOOKS / KNOWLEDGE ===\n"]
    for i, h in enumerate(hits, 1):
        lines.append(f"[SOP {i}] {h['title']}\nSource: {h['url']}\nRelevance: {h['score']:.2f}\n---\n{h['text']}\n")
    lines.append("=== END RUNBOOKS / KNOWLEDGE ===")
    return "\n".join(lines)


def get_stats(profile: Optional[str] = None) -> Dict:
    """Return collection statistics."""
    try:
        resolved = _resolve_profile(profile)
        with _open_store(resolved) as (conn, collection):
            count = conn.execute("SELECT COUNT(*) FROM documents WHERE collection = ?", (collection,)).fetchone()[0]
        return {
            "profile": resolved.get("name"),
            "collection": resolved.get("collection"),
            "store_path": resolved.get("store_path"),
            "total_chunks": count,
            "model": resolved.get("embedding_model", "all-MiniLM-L6-v2"),
        }
    except Exception as exc:
        return {"error": str(exc)}


def delete_all(profile: Optional[str] = None) -> bool:
    """Wipe the collection (used before full re-index)."""
    try:
        with _open_store(_resolve_profile(profile)) as (conn, collection), conn:
            conn.execute("DELETE FROM documents WHERE collection = ?", (collection,))
        return True
    except Exception as exc:
        log.error("Failed to delete collection: %s", exc)
        return False


def is_available() -> bool:
    """Return True when the optional local embedding runtime is installed."""
    try:
        from sentence_transformers import SentenceTransformer  # noqa: F401

        return True
    except ImportError:
        return False
