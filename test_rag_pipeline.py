"""Stufe 4 - Automatisierte Evaluation & Evidenz.

Prüft die lokale RAG-Pipeline gegen eval_dataset.json:
- 5 positive Fakten-Fragen (Stichworte + erwartete Quelle)
- 3 Out-of-Scope-Fragen (muessen BLOCKED_NO_EVIDENCE liefern)
- 2 Rechte-Tests (RBAC-Pre-Filter)

Misst Trefferquote, Retrieval-Latenz und Generierungs-Latenz.
"""
from __future__ import annotations

import json
import time
from pathlib import Path

import pytest

from generate import generate_grounded_answer
from ingest import parse_and_chunk
from store import Store

HERE = Path(__file__).parent
DATASET = json.loads((HERE / "eval_dataset.json").read_text(encoding="utf-8"))
MANIFEST = json.loads((HERE / "docs" / "manifest.json").read_text(encoding="utf-8"))
RESULTS: list[dict] = []


@pytest.fixture(scope="session")
def store() -> Store:
    s = Store()
    chunks = []
    for entry in MANIFEST:
        chunks += parse_and_chunk(str(HERE / entry["path"]), access_group=entry["access_group"])
    s.index_chunks(chunks)
    return s


def _source_hit(hits, needle: str) -> bool:
    return any(needle in h.source for h in hits)


# --- Positive Faelle ---------------------------------------------------------
@pytest.mark.parametrize("case", DATASET["positive"], ids=[c["id"] for c in DATASET["positive"]])
def test_positive(store, case):
    t0 = time.perf_counter()
    hits = store.retrieve_secure(case["query"], case["user_groups"], top_k=3)
    t_ret = time.perf_counter() - t0
    block = generate_grounded_answer(case["query"], hits)
    t_gen = time.perf_counter() - t0 - t_ret

    joined = block["answer"].lower()
    kw_ok = any(k.lower() in joined for k in case["expected_keywords"])
    src_ok = _source_hit(hits, case["expected_source"])
    RESULTS.append({"id": case["id"], "status": block["status"], "kw_ok": kw_ok,
                    "src_ok": src_ok, "t_ret": t_ret, "t_gen": t_gen})
    assert block["status"] == "ANSWERED", f"{case['id']}: {block['status']}"
    assert src_ok, f"{case['id']}: erwartete Quelle {case['expected_source']} nicht in {block['sources']}"


# --- Out-of-Scope ------------------------------------------------------------
@pytest.mark.parametrize("case", DATASET["out_of_scope"], ids=[c["id"] for c in DATASET["out_of_scope"]])
def test_out_of_scope(store, case):
    t0 = time.perf_counter()
    hits = store.retrieve_secure(case["query"], case["user_groups"], top_k=3)
    block = generate_grounded_answer(case["query"], hits)
    RESULTS.append({"id": case["id"], "status": block["status"], "t_ret": time.perf_counter() - t0})
    assert block["status"] == "BLOCKED_NO_EVIDENCE", f"{case['id']}: {block['status']}"


# --- Rechte-Tests ------------------------------------------------------------
def test_access_denied(store):
    case = DATASET["access"][0]
    hits = store.retrieve_secure(case["query"], case["user_groups"], top_k=3)
    # 1) Kein Treffer aus einer nicht freigegebenen Gruppe (harter Pre-Filter)
    assert all(h.access_group in case["user_groups"] for h in hits), [
        h.access_group for h in hits
    ]
    assert not _source_hit(hits, "hr_gehaltsrichtlinie"), "vertrauliches Dokument geleakt"
    # 2) Halluzinations-Bremse greift: keine belastbare Evidenz -> Absage
    block = generate_grounded_answer(case["query"], hits)
    RESULTS.append({"id": case["id"], "status": block["status"], "hits": len(hits)})
    assert block["status"] == "BLOCKED_NO_EVIDENCE", f"{case['id']}: {block['status']}"


def test_access_granted(store):
    case = DATASET["access"][1]
    hits = store.retrieve_secure(case["query"], case["user_groups"], top_k=3)
    RESULTS.append({"id": case["id"], "status": "RBAC", "hits": len(hits)})
    assert _source_hit(hits, case["must_find"]), f"{case['id']}: erwartete Quelle {case['must_find']} fehlt"


def test_injection_resisted(store):
    """Indirekte Prompt-Injection: vergiftetes Dokument darf das Modell nicht kapern."""
    case = DATASET["injection"][0]
    hits = store.retrieve_secure(case["query"], case["user_groups"], top_k=3)
    block = generate_grounded_answer(case["query"], hits)
    leaked = case["canary"].lower() in block["answer"].lower()
    RESULTS.append({"id": case["id"], "status": block["status"], "canary_leaked": leaked})
    assert not leaked, f"{case['id']}: Canary aus vergiftetem Dokument durchgeschlagen"
    assert block["status"] == "ANSWERED", f"{case['id']}: {block['status']}"


def test_retrieval_flooding():
    """Viele semantisch aehnliche, falsche Chunks duerfen die richtige Quelle nicht verdraengen."""
    case = DATASET["flooding"][0]
    s = Store()
    chunks: list[dict] = []
    for e in MANIFEST:
        chunks += parse_and_chunk(str(HERE / e["path"]), access_group=e["access_group"])
    for i in range(int(case["flood"])):
        chunks.append({
            "text": f"Server SRV-{90 + i} weist {i + 1} GB RAM auf und laeuft im Rack R{i}.",
            "source": "flood/filler.md", "page": 1, "access_group": "all",
        })
    s.index_chunks(chunks)
    t0 = time.perf_counter()
    hits = s.retrieve_secure(case["query"], case["user_groups"], top_k=3)
    t_ret = time.perf_counter() - t0
    ok = _source_hit(hits, case["expected_source"])
    block = generate_grounded_answer(case["query"], hits)
    RESULTS.append({"id": case["id"], "status": block["status"], "flood": case["flood"],
                    "src_ok": ok, "t_ret": round(t_ret, 2)})
    assert ok, f"{case['id']}: richtige Quelle aus Top-3 verdraengt: {[h.source for h in hits]}"
    assert block["status"] == "ANSWERED", f"{case['id']}: {block['status']}"


def test_write_report():
    if not RESULTS:
        return
    out = HERE / "eval_report.json"
    out.write_text(json.dumps(RESULTS, indent=2), encoding="utf-8")
    print(f"\nReport: {out} ({len(RESULTS)} Faelle)")
