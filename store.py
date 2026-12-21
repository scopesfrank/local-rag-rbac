"""Stufe 2 - Lokale Embeddings, Vektordatenbank & RBAC-Filter.

Embeddings laufen lokal über Ollama (bge-m3, 1024 dim). Chunks landen in
einer lokalen Qdrant-Instanz. Die Suche erzwingt einen *harten Pre-Filter*
auf acl (Fallback access_group), bevor überhaupt Vektoren verglichen werden.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any

import ollama
from qdrant_client import QdrantClient
from qdrant_client.models import (
    Distance,
    FieldCondition,
    Filter,
    MatchAny,
    PointStruct,
    VectorParams,
)

EMBED_MODEL = "bge-m3"      # mehrsprachig, 1024-dim, 8192 Kontext, laeuft CPU (num_gpu=0)
EMBED_DIM = 1024
COLLECTION = "company_docs"


@dataclass
class Hit:
    text: str
    source: str
    page: Any
    access_group: str
    acl: list[str]
    score: float


def get_embedding(text: str) -> list[float]:
    # num_gpu=0: Embedding bleibt im System-RAM (schuetzt die 4 GB VRAM fuers LLM).
    res = ollama.embeddings(
        model=EMBED_MODEL,
        prompt=text,
        options={"num_gpu": 0},
    )
    return res["embedding"]


def _jaccard(a: str, b: str) -> float:
    sa, sb = set(a.lower().split()), set(b.lower().split())
    if not sa or not sb:
        return 0.0
    return len(sa & sb) / len(sa | sb)


class Store:
    """Lokale Qdrant-Instanz + Ollama-Embeddings (Datenhoheit, kein Cloud)."""

    def __init__(self, qdrant_url: str | None = None, path: str | None = None) -> None:
        # Prod: qdrant_url="http://localhost:6333"; Dev: lokaler Pfad oder In-Memory.
        if qdrant_url:
            self.client = QdrantClient(url=qdrant_url)
        else:
            self.client = QdrantClient(path=path or ":memory:")
        self.client.recreate_collection(
            collection_name=COLLECTION,
            vectors_config=VectorParams(size=EMBED_DIM, distance=Distance.COSINE),
        )

    def index_chunks(self, chunks: list[dict[str, Any]]) -> int:
        points = []
        for idx, chunk in enumerate(chunks):
            vector = get_embedding(chunk["text"])
            acl = chunk.get("acl") or [chunk["access_group"]]
            points.append(
                PointStruct(
                    id=idx,
                    vector=vector,
                    payload={
                        "text": chunk["text"],
                        "source": chunk["source"],
                        "page": chunk.get("page"),
                        "access_group": chunk["access_group"],
                        "acl": acl,
                    },
                )
            )
        self.client.upsert(collection_name=COLLECTION, points=points, wait=True)
        return len(points)

    def retrieve_secure(
        self,
        query: str,
        user_groups: list[str],
        top_k: int = 3,
        audit_user: str | None = None,
        audit_path: str | None = None,
    ) -> list[Hit]:
        query_vector = get_embedding(query)
        # Harter Pre-Filter auf Chunk-Ebene: nur Chunks, fuer die der Nutzer Rechte hat.
        access_filter = Filter(
            must=[FieldCondition(key="acl", match=MatchAny(any=user_groups))]
        )
        # Groesseren Pool holen und near-duplicates verwerfen (Retrieval-Flooding-Schutz).
        pool = max(top_k * 40, 100)  # gross genug, damit Flooding die echten Treffer nicht verdraengt
        res = self.client.query_points(
            collection_name=COLLECTION,
            query=query_vector,
            query_filter=access_filter,
            limit=pool,
        )
        hits = [
            Hit(
                text=p.payload["text"],
                source=p.payload["source"],
                page=p.payload.get("page"),
                access_group=p.payload["access_group"],
                acl=p.payload.get("acl") or [p.payload["access_group"]],
                score=float(p.score),
            )
            for p in res.points
        ]
        picked: list[Hit] = []
        for h in hits:
            if all(_jaccard(h.text, k.text) < 0.5 for k in picked):
                picked.append(h)
            if len(picked) >= top_k:
                break
        if audit_user:
            from audit import log_retrieval

            log_retrieval(audit_user, user_groups, query, picked, path=audit_path)
        return picked


if __name__ == "__main__":
    import sys

    s = Store()
    cs = [
        {"text": "Die Firewall erlaubt HTTPS auf Port 443.", "source": "netz.pdf", "page": 2, "access_group": "all"},
        {"text": "Gehaltsband IT: 5.200 EUR brutto.", "source": "hr.pdf", "page": 1, "access_group": "hr_confidential"},
    ]
    print("indexiert:", s.index_chunks(cs))
    print("user=all      ->", len(s.retrieve_secure("Firewall Port", ["all"])), "Treffer")
    print("user=hr_only  ->", len(s.retrieve_secure("Firewall Port", ["all", "hr_confidential"])), "Treffer")
