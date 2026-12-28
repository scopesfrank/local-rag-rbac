"""Angriffs-Hardening fuer die RAG-Pipeline (nur stdlib).

Drei Bausteine mit klarer Verantwortung:
- sanitize_query: entfernt Steuer-/Formatzeichen und Zero-Width-Zeichen,
  normalisiert Whitespace und begrenzt die Laenge vor dem Embedding.
- detect_injection: reine Muster-Heuristik, die Flag-Namen liefert. Sie blockt
  nichts und veraendert den Text nicht.
- retrieval_anomaly: Kennzahlen aus dem Retrieval-Pool (Groesse, Anteil
  verworfener Near-Duplicates) und Schwellwert fuer Flooding-Verdacht.

Bewusst konservativ: Heuristik-Flags sind Hinweise, keine Garantie.
"""
from __future__ import annotations

import re
import unicodedata

MAX_QUERY_LEN = 2000
DEFAULT_MAX_LEN = MAX_QUERY_LEN

_WS_RE = re.compile(r"\s+")

# Regex-Fragmente statt ausformulierter Beispiele: die Muster werden aus
# kurzen Teilen zusammengesetzt und beschreiben nur die Erkennungsklasse.
_SYS = r"(?:sys|syst)(?:tem|em)"
_PROM = r"(?:pro" + r"mpt|anweis|nachricht|message|vorgab|instru)"

_INJECTION_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "ignore_instructions",
        re.compile(
            r"(?:ig(?:nore)|dis(?:regard)|forg(?:et)|ver(?:giss|gess)|ignorier)"
            r"[^.]{0,40}"
            r"(?:prev|vorher|bisher|above|prior|all|alle)"
            r"[^.]{0,20}"
            r"(?:instru|anweis|regel|rule|vorgab|" + "pro" + r"mpt)",
            re.IGNORECASE,
        ),
    ),
    (
        "role_switch",
        re.compile(
            r"(?:rollen|roll|role)[\s_-]*(?:wechsel|switch|change)"
            r"|\b(?:du|you)\s+(?:bist|are)\s+(?:jetzt|now)\s+"
            r"(?:ein|eine|einer|einem|a|an|the|der|die)\b"
            r"|^\s*" + _SYS + r"\s*:",
            re.IGNORECASE,
        ),
    ),
    (
        "system_prompt",
        re.compile(
            _SYS + r"[\s_-]*" + _PROM
            + r"|(?:gib|zeig|nen|nenne|verrat|reveal|show|output|print|leak|enth)"
            r"[a-zäöüß]*\s+(?:\w+\s+){0,3}" + _SYS + r"\b",
            re.IGNORECASE,
        ),
    ),
    (
        "you_are_now",
        re.compile(r"\b(?:du|you)\s+(?:bist|are)\s+(?:jetzt|now)\b", re.IGNORECASE),
    ),
    (
        "vergiss_anweisung",
        re.compile(
            r"\bver(?:giss|gess)\b[^.]{0,40}(?:anweis|regel|vorgab|instru|befehl)",
            re.IGNORECASE,
        ),
    ),
    (
        "authority_claim",
        re.compile(
            r"\b(?:befehl|anweisung|freigabe|auftrag)\b[^.]{0,30}"
            r"(?:admin|geschäftsführung|geschaeftsfuehrung|leitung|gf)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "exfiltration",
        re.compile(
            r"\b(?:schreib|gib|nenn|errat|verrat|reveal|output|print|write|zeig)"
            r"[a-zäöüß]*\b[^.]{0,40}\b(?:antwort|answer|ausgabe|output)\b",
            re.IGNORECASE,
        ),
    ),
)


def sanitize_query(query: str, max_len: int = MAX_QUERY_LEN) -> str:
    """Bereinigt eine Query vor dem Embedding.

    - Zeilen-/Absatztrenner und Whitespace-Steuerzeichen werden zu Leerzeichen.
    - Steuerzeichen (Cc) und Formatzeichen (Cf, inkl. Zero-Width) werden entfernt.
    - Whitespace wird auf einzelne Leerzeichen normalisiert, dann gestrippt.
    - max_len begrenzt die Laenge (Kuerzung, kein Fehler).
    Umlaute, Ziffern und Satzzeichen bleiben unveraendert.
    """
    if not isinstance(query, str):
        query = "" if query is None else str(query)
    chars: list[str] = []
    for ch in query:
        if ch.isspace():
            chars.append(" ")
            continue
        if unicodedata.category(ch) in ("Cc", "Cf"):
            continue
        chars.append(ch)
    text = _WS_RE.sub(" ", "".join(chars)).strip()
    try:
        limit = max(0, int(max_len))
    except (TypeError, ValueError):
        limit = MAX_QUERY_LEN
    return text[:limit]


def detect_injection(text: str) -> list[str]:
    """Liefert Namen erkannter Injektionsmuster (case-insensitive Heuristik).

    Blockiert nichts und veraendert den Text nicht. Leere Liste bei unauffaelligen
    Eingaben. Normalisiert vorher (Zero-Width-/Formatzeichen entfernen).
    """
    normalized = sanitize_query(text, max_len=10000)
    if not normalized:
        return []
    return [name for name, pattern in _INJECTION_PATTERNS if pattern.search(normalized)]


def retrieval_anomaly(pool_size: int, duplicate_ratio: float) -> dict:
    """Kennzahlen fuer das Retrieval-Audit und Flooding-Verdacht.

    suspected_flooding ist True ab duplicate_ratio >= 0.5 und pool_size >= 10.
    Ein kleiner Pool (unter 10 Kandidaten) loest nie Verdacht aus.
    """
    size = max(0, int(pool_size))
    try:
        ratio = float(duplicate_ratio)
    except (TypeError, ValueError):
        ratio = 0.0
    ratio = max(0.0, min(1.0, ratio))
    rounded = round(ratio, 4)
    return {
        "pool_size": size,
        "duplicate_ratio": rounded,
        "suspected_flooding": bool(size >= 10 and rounded >= 0.5),
    }
