"""Stufe 1 - Dokumenten-Ingestion & Chunking (leichtes Dev-Setup).

Statt Docling (eigene ML-Vision-Modelle, viel RAM/Zeit) nutzen wir pymupdf4llm:
reines C/Python, exportiert Tabellen sauber als Markdown, praktisch kein VRAM.

Chunks: chunk_size=1000 Zeichen (~250-300 Tokens), Overlap 150 Zeichen (~15%).
Jeder Chunk traegt source / page / access_group.
"""
from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

import pymupdf4llm
from langchain_text_splitters import RecursiveCharacterTextSplitter

SPLITTER = RecursiveCharacterTextSplitter(
    chunk_size=1000,
    chunk_overlap=150,
    separators=["\n## ", "\n### ", "\n\n", "\n", " "],
)

_MD_SUFFIXES = {".md", ".markdown", ".txt"}
# Trennt Markdown an Abschnittsueberschriften (## ), damit Chunk-ACL granular bleibt:
# ein vertraulicher Absatz in einem sonst oeffentlichen Dokument wird isoliert.
_SECTION_RE = re.compile(r"(?=^## )", re.MULTILINE)


def _pages(file_path: str) -> list[tuple[int, str]]:
    """Liefert [(page_no, markdown)] - eine Einheit pro Seite (bzw. pro Datei)."""
    p = Path(file_path)
    if p.suffix.lower() in _MD_SUFFIXES:
        return [(1, p.read_text(encoding="utf-8"))]

    # PDF -> Liste von Seiten-Dicts mit metadata["page"] (1-basiert)
    pages: list[tuple[int, str]] = []
    for i, chunk in enumerate(pymupdf4llm.to_markdown(file_path, page_chunks=True)):
        if isinstance(chunk, dict):
            meta = chunk.get("metadata", {}) or {}
            page_no = int(meta.get("page", i + 1))
            pages.append((page_no, chunk.get("text", "")))
        else:
            pages.append((i + 1, str(chunk)))
    return pages


def _load_acl_rules(file_path: str) -> list[dict[str, str]]:
    """Liest optionale Chunk-ACL-Regeln aus dem Sidecar ``<datei>.acl.json``.

    Format: ``{"sections": [{"match": "<Substring/Ueberschrift>", "group": "<gruppe>"}]}``.
    Feingranulare Zuweisung pro Chunk ohne Marker im Dokumenttext.
    """
    sidecar = Path(str(file_path) + ".acl.json")
    if sidecar.exists():
        data = json.loads(sidecar.read_text(encoding="utf-8"))
        return list(data.get("sections", []))
    return []


def parse_and_chunk(
    file_path: str,
    access_group: str = "all",
    restricted: dict[str, Any] | None = None,
    acl_rules: list[dict[str, str]] | None = None,
) -> list[dict[str, Any]]:
    """Laedt ein Dokument, zerlegt es in Chunks und vergibt Metadaten inkl. Chunk-ACL.

    Zwei Wege zur feingranularen Chunk-ACL (``acl`` = Liste erlaubter Gruppen):
    - ``restricted`` = {"group": "<gruppe>", "markers": ["[VERTRAULICH]", ...]}:
      Chunk enthaelt einen Marker -> Gruppe ``restricted["group"]`` (Fallback).
    - ``acl_rules`` (oder Sidecar ``<datei>.acl.json``) = [{"match": ..., "group": ...}]:
      Chunk dessen Text ``match`` enthaelt -> Gruppe ``group`` (explizites Mapping).
    Ohne Treffer gilt ``access_group`` (Dokument-Level).
    """
    markers = (restricted or {}).get("markers", [])
    restricted_group = (restricted or {}).get("group", access_group)
    rules = acl_rules if acl_rules is not None else _load_acl_rules(file_path)
    chunks: list[dict[str, Any]] = []
    for page_no, md in _pages(file_path):
        if not md or not md.strip():
            continue
        # Erst nach Abschnitten trennen, dann feiner chunkern -> granulare Chunk-ACL.
        for section in filter(None, _SECTION_RE.split(md)):
            for text in SPLITTER.split_text(section):
                groups: set[str] = set()
                if any(m in text for m in markers):
                    groups.add(restricted_group)
                for rule in rules:
                    if rule["match"].lower() in text.lower():
                        groups.add(rule["group"])
                acl = sorted(groups) if groups else [access_group]
                chunks.append(
                    {
                        "text": text,
                        "source": file_path,
                        "page": page_no,
                        "access_group": access_group,
                        "acl": acl,
                    }
                )
    return chunks


if __name__ == "__main__":
    import sys

    for path in sys.argv[1:]:
        cs = parse_and_chunk(path, access_group="all")
        print(f"{path}: {len(cs)} Chunks | Meta: {cs[0] if cs else '-'}")
        table_chunks = [c for c in cs if "|" in c["text"]]
        print(f"  Chunks mit Tabellenstruktur: {len(table_chunks)}")
