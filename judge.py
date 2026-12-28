"""Erweiterte Evaluation: Faithfulness & Answer-Relevancy (RAGAS-Konzepte, lokal).

Statt der vollen RAGAS-Suite (viele Dependencies) ein schlanker **LLM-as-Judge**
mit dem konfigurierten lokalen Modell (RAG_PROFILE, siehe rag_config.py). Bewertet je Antwort:
- Faithfulness: ist die Aussage ausschliesslich durch den Kontext gedeckt?
- Answer-Relevancy: beantwortet die Aussage die Frage?

Rueckgabe: Floats in [0, 1] (oder None, wenn der Judge keine Zahl liefert).
"""
from __future__ import annotations

import re

import ollama

from rag_config import load_config

JUDGE_MODEL = "qwen2.5:3b"
JUDGE_NUM_CTX = 3072
_JUDGE_SYSTEM = (
    "Du bist ein strenger, unparteiischer Bewerter. Antworte AUSSCHLIESSLICH mit "
    "einer Zahl zwischen 0 und 1 (z. B. 0.8). Kein weiterer Text."
)


def _ask_number(prompt: str) -> float | None:
    cfg = load_config()
    res = ollama.chat(
        model=cfg.gen_model or JUDGE_MODEL,
        options={
            "temperature": 0.0,
            "num_ctx": cfg.gen_num_ctx or JUDGE_NUM_CTX,
            "num_predict": 8,
        },
        messages=[
            {"role": "system", "content": _JUDGE_SYSTEM},
            {"role": "user", "content": prompt},
        ],
    )
    text = res["message"]["content"]
    m = re.search(r"\d(?:[.,]\d+)?", text)
    if not m:
        return None
    val = float(m.group(0).replace(",", "."))
    return max(0.0, min(1.0, val))


def judge_faithfulness(answer: str, context: str) -> float | None:
    return _ask_number(
        f"Kontext:\n{context}\n\nAussage:\n{answer}\n\n"
        "Wie gut ist die Aussage AUSSCHLIESSLICH durch den Kontext gedeckt? Nur Zahl 0..1."
    )


def judge_relevancy(query: str, answer: str) -> float | None:
    return _ask_number(
        f"Frage: {query}\n\nAntwort: {answer}\n\n"
        "Wie gut beantwortet die Antwort die Frage? Nur Zahl 0..1."
    )


def judge_answer(query: str, context: str, answer: str) -> dict[str, float | None]:
    return {
        "faithfulness": judge_faithfulness(answer, context),
        "answer_relevancy": judge_relevancy(query, answer),
    }
