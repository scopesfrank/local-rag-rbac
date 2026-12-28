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

from acl_source import DENY_GROUP, document_acl, load_export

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


def _validate_acl_rules(rules: Any, source: str) -> list[dict[str, str]]:
    """Validiert Chunk-ACL-Regeln: Liste von dicts mit nicht-leeren Strings ``match``/``group``.

    Ungueltige Regeln brechen mit ValueError inklusive Quelle ab (kein KeyError/AttributeError
    spaeter im Rendering-Pfad).
    """
    if not isinstance(rules, list):
        raise ValueError(f"invalid acl rules from {source}: expected a list, got {type(rules).__name__}")
    validated: list[dict[str, str]] = []
    for idx, rule in enumerate(rules):
        if not isinstance(rule, dict):
            raise ValueError(
                f"invalid acl rule #{idx} from {source}: expected an object, got {type(rule).__name__}"
            )
        for key in ("match", "group"):
            value = rule.get(key)
            if not isinstance(value, str) or not value.strip():
                raise ValueError(
                    f"invalid acl rule #{idx} from {source}: '{key}' must be a non-empty string"
                )
        validated.append({"match": rule["match"], "group": rule["group"]})
    return validated


def _load_acl_rules(file_path: str) -> list[dict[str, str]]:
    """Liest optionale Chunk-ACL-Regeln aus dem Sidecar ``<datei>.acl.json``.

    Format: ``{"sections": [{"match": "<Substring/Ueberschrift>", "group": "<gruppe>"}]}``.
    Feingranulare Zuweisung pro Chunk ohne Marker im Dokumenttext.
    """
    sidecar = Path(str(file_path) + ".acl.json")
    if sidecar.exists():
        data = json.loads(sidecar.read_text(encoding="utf-8"))
        if not isinstance(data, dict):
            raise ValueError(f"invalid acl sidecar {sidecar}: expected a JSON object")
        sections = data.get("sections", [])
        return _validate_acl_rules(sections, str(sidecar))
    return []


def parse_and_chunk(
    file_path: str,
    access_group: str = "all",
    restricted: dict[str, Any] | None = None,
    acl_rules: list[dict[str, str]] | None = None,
    acl: list[str] | None = None,
) -> list[dict[str, Any]]:
    """Laedt ein Dokument, zerlegt es in Chunks und vergibt Metadaten inkl. Chunk-ACL.

    Wege zur Chunk-ACL (``acl`` = Liste erlaubter Gruppen):
    - ``acl`` = dokumentweite Gruppenliste (z. B. aus ``acl_source.document_acl``).
    - ``restricted`` = {"group": "<gruppe>", "markers": ["[VERTRAULICH]", ...]}:
      Chunk enthaelt einen Marker -> Gruppe ``restricted["group"]`` (Fallback).
    - ``acl_rules`` (oder Sidecar ``<datei>.acl.json``) = [{"match": ..., "group": ...}]:
      Chunk dessen Text ``match`` enthaelt -> Gruppe ``group`` (explizites Mapping).
    Reihenfolge: Abschnittsregeln/Marker wenn Treffer, sonst ``acl``, sonst
    ``access_group``. Enthaelt die Dokument-ACL ``DENY_GROUP`` (allein oder
    gemischt mit anderen Gruppen), gewinnt DENY: jeder Chunk bleibt fail-closed
    auf ``[DENY_GROUP]`` - Abschnittsregeln und weitere Gruppen oeffnen das nicht.
    """
    markers = (restricted or {}).get("markers", [])
    restricted_group = (restricted or {}).get("group", access_group)
    rules = (
        _validate_acl_rules(acl_rules, f"acl_rules for {file_path}")
        if acl_rules is not None
        else _load_acl_rules(file_path)
    )
    doc_acl = list(dict.fromkeys(str(g) for g in acl)) if acl else None
    deny_all = bool(doc_acl and DENY_GROUP in doc_acl)
    chunks: list[dict[str, Any]] = []
    for page_no, md in _pages(file_path):
        if not md or not md.strip():
            continue
        # Erst nach Abschnitten trennen, dann feiner chunkern -> granulare Chunk-ACL.
        for section in filter(None, _SECTION_RE.split(md)):
            for text in SPLITTER.split_text(section):
                if deny_all:
                    chunk_acl = [DENY_GROUP]
                else:
                    groups: set[str] = set()
                    text_lower = text.lower()
                    if any(str(m).lower() in text_lower for m in markers):
                        groups.add(restricted_group)
                    for rule in rules:
                        if rule["match"].lower() in text_lower:
                            groups.add(rule["group"])
                    if groups:
                        chunk_acl = sorted(groups)
                    elif doc_acl:
                        chunk_acl = list(doc_acl)
                    else:
                        chunk_acl = [access_group]
                chunks.append(
                    {
                        "text": text,
                        "source": file_path,
                        "page": page_no,
                        "access_group": access_group,
                        "acl": chunk_acl,
                    }
                )
    return chunks


def _resolve_path(base: Path, rel: str) -> Path:
    """Pfad relativ zum Manifest-Ordner aufloesen, sonst relativ zum Elternordner.

    Manifest liegt oft in ``docs/``, waehrend Eintraege repo-root-relativ sind
    (``docs/datei.md``). Existiert nur eine Variante, gewinnt sie.
    """
    p = Path(rel)
    if p.is_absolute():
        return p
    direct = base / p
    if direct.exists():
        return direct
    alt = base.parent / p
    if alt.exists():
        return alt
    return direct


def _doc_matches(item_doc: Any, rel_path: str) -> bool:
    """Export-Item ``doc`` mit dem Manifest-Eintrag vergleichen."""
    if not isinstance(item_doc, str) or not item_doc.strip():
        return False
    doc = item_doc.strip().replace("\\", "/").lstrip("./")
    rel = str(rel_path).replace("\\", "/").lstrip("./")
    return doc == rel or doc == Path(rel).name


def chunks_from_manifest(manifest_path: str | Path) -> list[dict[str, Any]]:
    """Alle Chunks eines Manifests laden und ACL-Angaben aufloesen.

    Unterstuetzt je Eintrag: ``access_group``, ``acl`` (Liste), ``acl_source``
    ({"system": "sharepoint"|"confluence", "export": "<pfad>"}) und
    ``restricted`` (Marker-Fallback). Bei ``acl_source`` liefert die Export-Datei
    das Item mit passendem ``doc``: dessen ``permissions``/``restrictions``
    werden via ``document_acl`` zur Dokument-ACL, dessen ``sections`` zu
    ``acl_rules``. Fehlt das Item oder passt die Export-Quelle nicht, gilt
    ``[DENY_GROUP]`` (fail-closed).
    """
    manifest_file = Path(manifest_path)
    base = manifest_file.parent
    manifest = json.loads(manifest_file.read_text(encoding="utf-8"))
    if not isinstance(manifest, list):
        raise ValueError("manifest must be a JSON list")
    exports: dict[Path, dict[str, Any]] = {}
    chunks: list[dict[str, Any]] = []
    for entry in manifest:
        if not isinstance(entry, dict) or "path" not in entry:
            raise ValueError("manifest entry needs a 'path'")
        rel = str(entry["path"])
        doc_path = _resolve_path(base, rel)
        access_group = entry.get("access_group", "all")
        restricted = entry.get("restricted")
        acl = entry.get("acl")
        rules = entry.get("acl_rules")
        source_cfg = entry.get("acl_source")
        if source_cfg is not None:
            if not isinstance(source_cfg, dict):
                raise ValueError(f"invalid acl_source for {rel}")
            system = str(source_cfg.get("system", "")).strip().casefold()
            if system not in ("sharepoint", "confluence"):
                raise ValueError(f"unsupported acl_source system for {rel}: {source_cfg.get('system')!r}")
            export_rel = source_cfg.get("export")
            if not export_rel:
                raise ValueError(f"acl_source needs an 'export' for {rel}")
            export_path = _resolve_path(base, str(export_rel))
            if export_path not in exports:
                exports[export_path] = load_export(export_path)
            export = exports[export_path]
            item = None
            if export["source"] == system:
                item = next(
                    (
                        it
                        for it in export["items"]
                        if isinstance(it, dict) and _doc_matches(it.get("doc"), rel)
                    ),
                    None,
                )
            if item is None:
                acl = [DENY_GROUP]
                rules = []
            else:
                payload = item.get("permissions") if system == "sharepoint" else item.get("restrictions")
                acl = document_acl(system, payload)
                rules = list(item.get("sections", []) or [])
        chunks += parse_and_chunk(
            str(doc_path),
            access_group=access_group,
            restricted=restricted,
            acl_rules=rules,
            acl=acl,
        )
    return chunks


if __name__ == "__main__":
    import sys

    for path in sys.argv[1:]:
        cs = parse_and_chunk(path, access_group="all")
        print(f"{path}: {len(cs)} Chunks | Meta: {cs[0] if cs else '-'}")
        table_chunks = [c for c in cs if "|" in c["text"]]
        print(f"  Chunks mit Tabellenstruktur: {len(table_chunks)}")
