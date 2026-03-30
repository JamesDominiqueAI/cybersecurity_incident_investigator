from __future__ import annotations

import hashlib
import json
import os
import sqlite3
from collections import OrderedDict
from dataclasses import dataclass
from typing import Dict, Iterable, List, Optional, Sequence

import numpy as np

from guardrails import assess_prompt_injection_risk, clamp_text
from security_db import (
    InvestigationResult,
    QuarantinedRAGDocument,
    ResponseAction,
    SecurityDatabase,
    SecurityEvent,
)


@dataclass
class IndexedDocument:
    doc_id: str
    doc_type: str
    content: str
    metadata: Dict


class LocalHashEmbedder:
    """Deterministic local embedder for offline/tests."""

    def __init__(self, dimension: int = 256, cache_size: int = 2048):
        self.dimension = dimension
        self.cache_size = cache_size
        self._cache: "OrderedDict[str, List[float]]" = OrderedDict()

    def embed_texts(self, texts: Sequence[str]) -> List[List[float]]:
        vectors = []
        for text in texts:
            cached = self._get_cached_vector(text)
            if cached is not None:
                vectors.append(cached)
                continue
            vector = np.zeros(self.dimension, dtype=float)
            for token in self._tokenize(text):
                digest = hashlib.sha256(token.encode("utf-8")).digest()
                slot = int.from_bytes(digest[:4], "big") % self.dimension
                sign = 1.0 if digest[4] % 2 == 0 else -1.0
                weight = 1.0 + ((digest[5] / 255.0) * 0.5)
                vector[slot] += sign * weight
            norm = np.linalg.norm(vector)
            if norm > 0:
                vector = vector / norm
            serialized = vector.tolist()
            self._store_cached_vector(text, serialized)
            vectors.append(serialized)
        return vectors

    def _tokenize(self, text: str) -> List[str]:
        return [
            token.lower()
            for token in "".join(ch if ch.isalnum() or ch in "._-/: " else " " for ch in (text or "")).split()
            if len(token) > 1
        ]

    def _get_cached_vector(self, text: str) -> Optional[List[float]]:
        cached = self._cache.get(text)
        if cached is None:
            return None
        self._cache.move_to_end(text)
        return cached

    def _store_cached_vector(self, text: str, vector: List[float]) -> None:
        self._cache[text] = vector
        self._cache.move_to_end(text)
        while len(self._cache) > self.cache_size:
            self._cache.popitem(last=False)


class OpenAIEmbedder:
    def __init__(self, model: str = "text-embedding-3-small", cache_size: int = 4096):
        from openai import OpenAI

        self.model = model
        self.client = OpenAI(api_key=os.getenv("OPENAI_API_KEY"))
        self.cache_size = cache_size
        self._cache: "OrderedDict[str, List[float]]" = OrderedDict()

    def embed_texts(self, texts: Sequence[str]) -> List[List[float]]:
        results: List[Optional[List[float]]] = [None] * len(texts)
        missing_texts: List[str] = []
        missing_indices: List[int] = []

        for index, text in enumerate(texts):
            cached = self._get_cached_vector(text)
            if cached is not None:
                results[index] = cached
            else:
                missing_texts.append(text)
                missing_indices.append(index)

        if missing_texts:
            response = self.client.embeddings.create(model=self.model, input=list(missing_texts))
            for index, item in zip(missing_indices, response.data):
                vector = item.embedding
                self._store_cached_vector(texts[index], vector)
                results[index] = vector

        return [item or [] for item in results]

    def _get_cached_vector(self, text: str) -> Optional[List[float]]:
        cached = self._cache.get(text)
        if cached is None:
            return None
        self._cache.move_to_end(text)
        return cached

    def _store_cached_vector(self, text: str, vector: List[float]) -> None:
        self._cache[text] = vector
        self._cache.move_to_end(text)
        while len(self._cache) > self.cache_size:
            self._cache.popitem(last=False)


class SecurityRAGRetriever:
    """Embedding-backed local RAG index over project history."""

    def __init__(self, db: SecurityDatabase):
        self.db = db
        self.embedder = self._build_embedder()
        self.chroma_dir = os.path.join(os.path.dirname(os.path.abspath(self.db.db_path)), ".chroma")
        self.collection_name = f"security_rag_{hashlib.sha1(self.db.db_path.encode('utf-8')).hexdigest()[:12]}"
        self._chroma_collection = self._build_chroma_collection()
        self._ensure_embedding_table()

    def _build_embedder(self):
        api_key = os.getenv("OPENAI_API_KEY", "").strip()
        if api_key and api_key != "your_openai_api_key_here":
            try:
                return OpenAIEmbedder()
            except Exception:
                pass
        return LocalHashEmbedder()

    def _ensure_embedding_table(self):
        with sqlite3.connect(self.db.db_path) as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS rag_embeddings (
                    doc_id TEXT PRIMARY KEY,
                    doc_type TEXT NOT NULL,
                    content TEXT NOT NULL,
                    metadata TEXT NOT NULL,
                    vector TEXT NOT NULL,
                    updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
                )
                """
            )
            conn.commit()

    def _build_chroma_collection(self):
        if os.getenv("DISABLE_CHROMA", "").strip() == "1":
            return None
        try:
            import chromadb

            client = chromadb.PersistentClient(path=self.chroma_dir)
            return client.get_or_create_collection(name=self.collection_name, metadata={"hnsw:space": "cosine"})
        except Exception:
            return None

    def build_detection_context(
        self,
        source_ip: str,
        target_ip: Optional[str],
        event_type: str,
        related_event_ids: Optional[Sequence[int]] = None,
    ) -> Dict:
        query = " ".join(filter(None, [source_ip, target_ip, event_type]))
        results = self.search(
            query,
            limit=8,
            allowed_types=("event", "investigation"),
            exclude_event_ids=related_event_ids,
        )
        return self._bundle_results(results)

    def build_investigation_context(
        self,
        source_ip: str,
        target_ip: Optional[str],
        event_type: str,
        related_event_ids: Optional[Sequence[int]] = None,
    ) -> Dict:
        query = " ".join(filter(None, [source_ip, target_ip, event_type]))
        results = self.search(
            query,
            limit=10,
            allowed_types=("event", "investigation", "response_action"),
            exclude_event_ids=related_event_ids,
        )
        return self._bundle_results(results)

    def build_response_context(
        self,
        attack_vector: str,
        threat_assessment: str,
        affected_assets: Sequence[str],
    ) -> Dict:
        query = " ".join([attack_vector, threat_assessment, *affected_assets[:3]])
        results = self.search(
            query,
            limit=10,
            allowed_types=("investigation", "response_action", "event"),
        )
        return self._bundle_results(results)

    def search(
        self,
        query: str,
        limit: int = 8,
        allowed_types: Optional[Sequence[str]] = None,
        exclude_event_ids: Optional[Sequence[int]] = None,
        include_quarantined: bool = False,
    ) -> List[Dict]:
        self.index_documents()
        query_vector = np.array(self.embedder.embed_texts([query])[0], dtype=float)
        if np.linalg.norm(query_vector) == 0:
            return []

        if self._chroma_collection is not None:
            chroma_results = self._search_chroma(query_vector.tolist(), limit, allowed_types, exclude_event_ids, include_quarantined)
            if chroma_results:
                return chroma_results

        allowed = set(allowed_types or [])
        excluded = set(exclude_event_ids or [])
        docs = self._load_index_rows()
        scored = []
        for item in docs:
            metadata = item["metadata"]
            if allowed and item["doc_type"] not in allowed:
                continue
            if item["doc_type"] == "event" and (
                metadata.get("event_id") in excluded or metadata.get("id") in excluded
            ):
                continue
            if not include_quarantined and self.db.is_rag_document_quarantined(item["doc_id"]):
                continue

            vector = np.array(item["vector"], dtype=float)
            if np.linalg.norm(vector) == 0:
                continue
            score = float(np.dot(query_vector, vector) / (np.linalg.norm(query_vector) * np.linalg.norm(vector)))
            if score <= 0:
                continue
            scored.append(
                {
                    "doc_id": item["doc_id"],
                    "doc_type": item["doc_type"],
                    "score": round(score, 4),
                    **metadata,
                }
            )

        scored.sort(key=lambda item: item["score"], reverse=True)
        return scored[:limit]

    def _search_chroma(
        self,
        query_vector: List[float],
        limit: int,
        allowed_types: Optional[Sequence[str]],
        exclude_event_ids: Optional[Sequence[int]],
        include_quarantined: bool,
    ) -> List[Dict]:
        try:
            raw = self._chroma_collection.query(
                query_embeddings=[query_vector],
                n_results=max(limit * 2, limit),
                include=["metadatas", "distances"],
            )
        except Exception:
            return []

        allowed = set(allowed_types or [])
        excluded = set(exclude_event_ids or [])
        results: List[Dict] = []
        metadatas = raw.get("metadatas", [[]])[0]
        distances = raw.get("distances", [[]])[0]
        for metadata, distance in zip(metadatas, distances):
            if not metadata:
                continue
            doc_type = metadata.get("doc_type")
            if allowed and doc_type not in allowed:
                continue
            if doc_type == "event":
                event_id = metadata.get("event_id")
                if event_id in excluded:
                    continue
            if not include_quarantined and self.db.is_rag_document_quarantined(metadata.get("doc_id", "")):
                continue
            result = {
                "doc_id": metadata.get("doc_id"),
                "doc_type": doc_type,
                "score": round(1 - float(distance), 4),
                **metadata,
            }
            results.append(result)
            if len(results) >= limit:
                break
        return results

    def index_documents(self, force: bool = False):
        documents = self._build_documents()
        rows = {row["doc_id"]: row for row in self._load_index_rows()}
        pending: List[IndexedDocument] = []

        for document in documents:
            existing = rows.get(document.doc_id)
            if force or not existing or existing["content"] != document.content:
                pending.append(document)

        if not pending:
            return

        vectors = self.embedder.embed_texts([doc.content for doc in pending])
        with sqlite3.connect(self.db.db_path) as conn:
            chroma_ids: List[str] = []
            chroma_docs: List[str] = []
            chroma_embeddings: List[List[float]] = []
            chroma_metadatas: List[Dict] = []
            quarantined_documents: List[QuarantinedRAGDocument] = []
            for document, vector in zip(pending, vectors):
                trust_score, risk_assessment = self._calculate_trust(document)
                document.metadata["trust_score"] = trust_score
                document.metadata["prompt_injection_risk"] = risk_assessment["highest_risk"]
                conn.execute(
                    """
                    INSERT INTO rag_embeddings (doc_id, doc_type, content, metadata, vector, updated_at)
                    VALUES (?, ?, ?, ?, ?, CURRENT_TIMESTAMP)
                    ON CONFLICT(doc_id) DO UPDATE SET
                        doc_type=excluded.doc_type,
                        content=excluded.content,
                        metadata=excluded.metadata,
                        vector=excluded.vector,
                        updated_at=CURRENT_TIMESTAMP
                    """,
                    (
                        document.doc_id,
                        document.doc_type,
                        document.content,
                        json.dumps(document.metadata),
                        json.dumps(vector),
                    ),
                )
                quarantined = self._build_quarantined_document(document, risk_assessment)
                if quarantined is not None:
                    quarantined_documents.append(quarantined)
                if self._chroma_collection is not None:
                    chroma_ids.append(document.doc_id)
                    chroma_docs.append(document.content)
                    chroma_embeddings.append(vector)
                    chroma_metadatas.append(self._chroma_metadata(document))
            for quarantined in quarantined_documents:
                conn.execute(
                    """
                    INSERT INTO rag_quarantine (
                        doc_id, doc_type, source, risk_score, quarantine_reason,
                        quarantined_paths, content_excerpt, metadata, updated_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, CURRENT_TIMESTAMP)
                    ON CONFLICT(doc_id) DO UPDATE SET
                        doc_type=excluded.doc_type,
                        source=excluded.source,
                        risk_score=excluded.risk_score,
                        quarantine_reason=excluded.quarantine_reason,
                        quarantined_paths=excluded.quarantined_paths,
                        content_excerpt=excluded.content_excerpt,
                        metadata=excluded.metadata,
                        updated_at=CURRENT_TIMESTAMP
                    """,
                    (
                        quarantined.doc_id,
                        quarantined.doc_type,
                        quarantined.source,
                        quarantined.risk_score,
                        quarantined.quarantine_reason,
                        json.dumps(quarantined.quarantined_paths),
                        quarantined.content_excerpt,
                        json.dumps(quarantined.metadata),
                    ),
                )
            conn.commit()
        if self._chroma_collection is not None and chroma_ids:
            try:
                self._chroma_collection.upsert(
                    ids=chroma_ids,
                    documents=chroma_docs,
                    embeddings=chroma_embeddings,
                    metadatas=chroma_metadatas,
                )
            except Exception:
                pass

    def _chroma_metadata(self, document: IndexedDocument) -> Dict:
        metadata = {"doc_id": document.doc_id, "doc_type": document.doc_type}
        for key, value in document.metadata.items():
            if value is None:
                continue
            if isinstance(value, (str, int, float, bool)):
                metadata[key] = value
            else:
                metadata[key] = json.dumps(value, sort_keys=True)
        return metadata

    def _build_documents(self) -> List[IndexedDocument]:
        documents: List[IndexedDocument] = []
        for event in self.db.get_events(limit=10000):
            documents.append(
                IndexedDocument(
                    doc_id=f"event:{event.id}",
                    doc_type="event",
                    content=self._event_document(event),
                    metadata=self._event_summary(event),
                )
            )
        for investigation in self.db.get_investigations():
            documents.append(
                IndexedDocument(
                    doc_id=f"investigation:{investigation.id}",
                    doc_type="investigation",
                    content=self._investigation_document(investigation),
                    metadata=self._investigation_summary(investigation),
                )
            )
        for action in self.db.get_response_actions():
            documents.append(
                IndexedDocument(
                    doc_id=f"response_action:{action.id}",
                    doc_type="response_action",
                    content=self._action_document(action),
                    metadata=self._action_summary(action),
                )
            )
        return documents

    def _load_index_rows(self) -> List[Dict]:
        with sqlite3.connect(self.db.db_path) as conn:
            cursor = conn.cursor()
            cursor.execute("SELECT doc_id, doc_type, content, metadata, vector FROM rag_embeddings")
            rows = []
            for doc_id, doc_type, content, metadata, vector in cursor.fetchall():
                rows.append(
                    {
                        "doc_id": doc_id,
                        "doc_type": doc_type,
                        "content": content,
                        "metadata": json.loads(metadata),
                        "vector": json.loads(vector),
                    }
                )
            return rows

    def _bundle_results(self, results: Iterable[Dict]) -> Dict:
        bundle = {
            "historical_events": [],
            "historical_investigations": [],
            "historical_response_actions": [],
        }
        for item in results:
            target = {
                "event": "historical_events",
                "investigation": "historical_investigations",
                "response_action": "historical_response_actions",
            }.get(item["doc_type"])
            if target:
                bundle[target].append(item)
        return bundle

    def _calculate_trust(self, document: IndexedDocument) -> tuple[float, Dict]:
        risk_assessment = assess_prompt_injection_risk(
            {
                "content": document.content,
                "metadata": document.metadata,
            },
            path=document.doc_id,
        )
        trust_score = round(max(0.0, 1.0 - risk_assessment["highest_risk"]), 2)
        return trust_score, risk_assessment

    def _build_quarantined_document(self, document: IndexedDocument, risk_assessment: Dict) -> Optional[QuarantinedRAGDocument]:
        if not risk_assessment.get("blocked"):
            return None
        return QuarantinedRAGDocument(
            doc_id=document.doc_id,
            doc_type=document.doc_type,
            source="rag_index",
            risk_score=float(risk_assessment.get("highest_risk", 0.0)),
            quarantine_reason="Prompt-injection risk exceeded quarantine threshold during indexing.",
            quarantined_paths=[item.get("path", "") for item in risk_assessment.get("findings", []) if item.get("path")],
            content_excerpt=clamp_text(document.content, 220),
            metadata=document.metadata,
        )

    def _event_document(self, event: SecurityEvent) -> str:
        return " ".join(
            filter(
                None,
                [
                    event.timestamp,
                    event.source_ip,
                    event.target_ip,
                    event.username,
                    event.event_type.value,
                    event.severity.value,
                    event.description,
                    event.raw_log,
                    json.dumps(event.metadata, sort_keys=True),
                ],
            )
        )

    def _investigation_document(self, investigation: InvestigationResult) -> str:
        return " ".join(
            filter(
                None,
                [
                    investigation.timestamp,
                    investigation.attack_vector,
                    investigation.threat_assessment,
                    investigation.analysis_summary,
                    " ".join(investigation.affected_assets),
                    json.dumps(investigation.investigation_details, sort_keys=True),
                ],
            )
        )

    def _action_document(self, action: ResponseAction) -> str:
        return " ".join(
            filter(
                None,
                [
                    action.timestamp,
                    action.action_type,
                    action.action_description,
                    action.priority,
                    action.status,
                    action.assigned_to,
                    action.execution_result,
                ],
            )
        )

    def _event_summary(self, event: SecurityEvent) -> Dict:
        return {
            "id": event.id,
            "event_id": event.id,
            "timestamp": event.timestamp,
            "event_type": event.event_type.value,
            "severity": event.severity.value,
            "source_ip": event.source_ip,
            "target_ip": event.target_ip,
            "description": event.description,
        }

    def _investigation_summary(self, investigation: InvestigationResult) -> Dict:
        return {
            "id": investigation.id,
            "event_id": investigation.event_id,
            "timestamp": investigation.timestamp,
            "attack_vector": investigation.attack_vector,
            "threat_assessment": investigation.threat_assessment,
            "analysis_summary": investigation.analysis_summary,
        }

    def _action_summary(self, action: ResponseAction) -> Dict:
        return {
            "id": action.id,
            "investigation_id": action.investigation_id,
            "timestamp": action.timestamp,
            "action_type": action.action_type,
            "priority": action.priority,
            "status": action.status,
            "action_description": action.action_description,
        }
