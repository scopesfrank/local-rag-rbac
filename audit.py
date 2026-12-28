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
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

DEFAULT_PATH = Path(__file__).parent / "audit" / "retrieval.jsonl"
DEFAULT_AUTH_PATH = Path(__file__).parent / "audit" / "auth.jsonl"

# Schuetzt Oeffnen und Schreiben in _append: gate_bridge.py laeuft im
# ThreadingHTTPServer, parallele Request-Threads wuerden sonst gleichzeitig in
# dieselbe Datei schreiben (verschraenkte / ungueltige JSON-Zeilen).
_APPEND_LOCK = threading.Lock()


def _now_iso() -> str:
    """Zeitstempel in ISO-8601 mit Zeitzonen-Offset (immer UTC, +00:00)."""
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _append(record: dict[str, Any], target: Path) -> dict[str, Any]:
    target.parent.mkdir(parents=True, exist_ok=True)
    line = json.dumps(record, ensure_ascii=False) + "\n"
    with _APPEND_LOCK:
        with target.open("a", encoding="utf-8") as fh:
            fh.write(line)
    return record


def log_retrieval(
    user: str,
    groups: list[str],
    query: str,
    hits: list[Any],
    path: str | Path | None = None,
    tenant: str = "default",
    *,
    anomaly: dict[str, Any] | None = None,
    query_raw_len: int | None = None,
    injection_flags: list[str] | None = None,
) -> dict[str, Any]:
    """Schreibt einen Audit-Eintrag (JSON-Line) und gibt ihn zurueck.

    Optionale keyword-only Felder, die nur bei Uebergabe im Record landen:
    `anomaly` (Retrieval-Kennzahlen aus store.py), `query_raw_len` (Laenge der
    Roh-Query vor sanitize_query) und `injection_flags` (Liste der
    detect_injection-Flags zur sanitisierten Query; leer, wenn keine).
    """
    target = Path(path) if path else DEFAULT_PATH
    record: dict[str, Any] = {
        "ts": _now_iso(),
        "user": user,
        "groups": sorted(groups),
        "tenant": tenant,
        "query": query,
        "retrieved": [
            {"source": os.path.basename(h.source), "page": h.page, "acl": sorted(h.acl)}
            for h in hits
        ],
        "n": len(hits),
    }
    if anomaly is not None:
        record["anomaly"] = anomaly
    if query_raw_len is not None:
        record["query_raw_len"] = int(query_raw_len)
    if injection_flags is not None:
        record["injection_flags"] = list(injection_flags)
    return _append(record, target)


def log_auth(
    user: str,
    source: str,
    raw_groups: list[str],
    access_groups: list[str],
    tenant: str,
    path: str | Path | None = None,
) -> dict[str, Any]:
    """Protokolliert einen Auth-/IAM-Vorgang ohne Passwoerter oder Tokens."""
    target = Path(path) if path else DEFAULT_AUTH_PATH
    record: dict[str, Any] = {
        "ts": _now_iso(),
        "event": "auth",
        "user": user,
        "source": source,
        "raw_groups": sorted(raw_groups),
        "access_groups": sorted(access_groups),
        "tenant": tenant,
    }
    return _append(record, target)


def read_log(path: str | Path | None = None) -> list[dict[str, Any]]:
    target = Path(path) if path else DEFAULT_PATH
    if not target.exists():
        return []
    return [json.loads(line) for line in target.read_text(encoding="utf-8").splitlines() if line.strip()]
