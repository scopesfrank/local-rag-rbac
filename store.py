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
    MatchValue,
    PointStruct,
    VectorParams,
)

from hardening import detect_injection, retrieval_anomaly, sanitize_query
from rag_config import ModelConfig, load_config

EMBED_MODEL = "bge-m3"      # mehrsprachig, 1024-dim, 8192 Kontext; Kompatibilitaetswert (Profil 4gb: CPU)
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
    tenant: str = "default"


def get_embedding(text: str, cfg: ModelConfig | None = None) -> list[float]:
    cfg = cfg or load_config()
    # Profil 4gb: num_gpu=0 -> Embedding bleibt im System-RAM (schuetzt die 4 GB VRAM fuers LLM).
    # embed_num_gpu None (ab 12 GB): kein num_gpu-Override -> Ollama-Standard (GPU).
    options: dict[str, Any] = {} if cfg.embed_num_gpu is None else {"num_gpu": cfg.embed_num_gpu}
    res = ollama.embeddings(
        model=cfg.embed_model,
        prompt=text,
        options=options,
    )
    return res["embedding"]


def _check_embedding_dim(vector: list[float], model: str) -> None:
    """Fail-closed: Vektor muss zur Collection-Dimension EMBED_DIM passen.

    RAG_EMBED_MODEL ist frei ueberschreibbar; ein Modell mit anderer Dimension
    wuerde sonst erst beim Qdrant-Upsert mit kryptischem Fehler scheitern.
    """
    if len(vector) != EMBED_DIM:
        raise ValueError(
            f"Embedding-Modell {model!r} liefert {len(vector)} Dimensionen, "
            f"erwartet werden {EMBED_DIM} (Collection {COLLECTION!r}, EMBED_DIM={EMBED_DIM}). "
            f"RAG_EMBED_MODEL auf ein Modell mit {EMBED_DIM} Dimensionen setzen "
            f"oder die Collection mit recreate=True neu aufbauen."
        )


def _jaccard(a: str, b: str) -> float:
    sa, sb = set(a.lower().split()), set(b.lower().split())
    if not sa or not sb:
        return 0.0
    return len(sa & sb) / len(sa | sb)


class Store:
    """Lokale Qdrant-Instanz + Ollama-Embeddings (Datenhoheit, kein Cloud)."""

    def __init__(
        self,
        qdrant_url: str | None = None,
        path: str | None = None,
        recreate: bool = False,
    ) -> None:
        # Prod: qdrant_url="http://localhost:6333"; Dev: lokaler Pfad oder In-Memory.
        if qdrant_url:
            self.client = QdrantClient(url=qdrant_url)
        else:
            self.client = QdrantClient(path=path or ":memory:")
        vectors_config = VectorParams(size=EMBED_DIM, distance=Distance.COSINE)
        if recreate:
            # Altes Verhalten: Collection bei jeder Instanziierung verwerfen und neu anlegen.
            self.client.recreate_collection(
                collection_name=COLLECTION,
                vectors_config=vectors_config,
            )
        elif not self.client.collection_exists(COLLECTION):
            # Standard: bestehende Collection samt indexierter Chunks erhalten.
            self.client.create_collection(
                collection_name=COLLECTION,
                vectors_config=vectors_config,
            )

    def index_chunks(self, chunks: list[dict[str, Any]]) -> int:
        cfg = load_config()
        points = []
        for idx, chunk in enumerate(chunks):
            vector = get_embedding(chunk["text"], cfg=cfg)
            _check_embedding_dim(vector, cfg.embed_model)
            acl = chunk.get("acl") or [chunk["access_group"]]
            tenant = chunk.get("tenant") or "default"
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
                        "tenant": tenant,
                    },
                )
            )
        self.client.upsert(collection_name=COLLECTION, points=points, wait=True)
        return len(points)

    def retrieve_secure(
        self,
        query: str,
        user_groups: list[str],
        top_k: int | None = None,
        audit_user: str | None = None,
        audit_path: str | None = None,
        cfg: ModelConfig | None = None,
        tenant: str = "default",
    ) -> list[Hit]:
        cfg = cfg or load_config()
        if top_k is None:
            top_k = cfg.top_k
        # Query vor dem Embedding bereinigen (Steuer-/Formatzeichen, Zero-Width,
        # Whitespace, Laenge); leere Query bleibt leer und wird wie bisher gereicht.
        clean_query = sanitize_query(query)
        injection_flags = detect_injection(clean_query)
        raw_query_len = len(query) if isinstance(query, str) else len(str(query or ""))
        query_vector = get_embedding(clean_query, cfg=cfg)
        _check_embedding_dim(query_vector, cfg.embed_model)
        # Harter Pre-Filter auf Chunk-Ebene: nur Chunks, fuer die der Nutzer Rechte hat.
        # Zusaetzlich immer Mandanten-Isolation: nur Chunks des angefragten Tenants.
        access_filter = Filter(
            must=[
                FieldCondition(key="acl", match=MatchAny(any=user_groups)),
                FieldCondition(key="tenant", match=MatchValue(value=tenant)),
            ]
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
                tenant=p.payload.get("tenant", "default"),
            )
            for p in res.points
        ]
        picked: list[Hit] = []
        # Dedup ueber den gesamten Pool zaehlen (nicht nur bis top_k), damit die
        # Anomalie-Kennzahl das Flooding-Verhaeltnis korrekt abbildet.
        representatives: list[Hit] = []
        duplicates = 0
        for h in hits:
            if any(_jaccard(h.text, r.text) >= 0.5 for r in representatives):
                duplicates += 1
                continue
            representatives.append(h)
            if len(picked) < top_k:
                picked.append(h)
        pool_size = len(hits)
        duplicate_ratio = (duplicates / pool_size) if pool_size else 0.0
        anomaly = retrieval_anomaly(pool_size, duplicate_ratio)
        if audit_user:
            from audit import log_retrieval

            log_retrieval(
                audit_user, user_groups, clean_query, picked,
                path=audit_path, tenant=tenant, anomaly=anomaly,
                query_raw_len=raw_query_len, injection_flags=injection_flags,
            )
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
