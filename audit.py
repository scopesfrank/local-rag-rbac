"""Audit-Logging (Enterprise-Evidence).

Protokolliert je Retrieval-Anfrage, WER (user), mit welchen Rechten (groups),
WAS gefragt wurde (query) und WELCHE Dokumente geliefert wurden (retrieved).
Format: JSON-Lines (eine Zeile je Zugriff) - append-only, leicht auswertbar.

In regulierten Domaenen gefordert (Nachvollziehbarkeit von Zugriffen). Das Log
enthaelt nur Metadaten (Quelle/Seite/ACL), NICHT die abgerufenen Chunk-Texte.
"""
from __future__ import annotations

import json
import os
import time
from pathlib import Path
from typing import Any

DEFAULT_PATH = Path(__file__).parent / "audit" / "retrieval.jsonl"


def log_retrieval(
    user: str,
    groups: list[str],
    query: str,
    hits: list[Any],
    path: str | Path | None = None,
) -> dict[str, Any]:
    """Schreibt einen Audit-Eintrag (JSON-Line) und gibt ihn zurueck."""
    target = Path(path) if path else DEFAULT_PATH
    target.parent.mkdir(parents=True, exist_ok=True)
    record: dict[str, Any] = {
        "ts": time.strftime("%Y-%m-%dT%H:%M:%S"),
        "user": user,
        "groups": sorted(groups),
        "query": query,
        "retrieved": [
            {"source": os.path.basename(h.source), "page": h.page, "acl": sorted(h.acl)}
            for h in hits
        ],
        "n": len(hits),
    }
    with target.open("a", encoding="utf-8") as fh:
        fh.write(json.dumps(record, ensure_ascii=False) + "\n")
    return record


def read_log(path: str | Path | None = None) -> list[dict[str, Any]]:
    target = Path(path) if path else DEFAULT_PATH
    if not target.exists():
        return []
    return [json.loads(line) for line in target.read_text(encoding="utf-8").splitlines() if line.strip()]
