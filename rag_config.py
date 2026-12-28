"""Zentrale Modell-/Kontext-/GPU-Konfiguration (nur stdlib).

Hardware-Skalierung ist reine Konfiguration: Profile fuer 4/12/24/48 GB VRAM,
optional ueberschreibbar per Umgebungsvariablen. Kein Netz, kein Ollama-Aufruf,
keine Modelldownloads - die Datei liefert nur Werte.
"""
from __future__ import annotations

import math
import os
from collections.abc import Mapping
from dataclasses import dataclass, replace

DEFAULT_PROFILE = "4gb"


@dataclass(frozen=True)
class ModelConfig:
    profile: str
    gen_model: str
    embed_model: str
    gen_num_ctx: int
    gen_num_predict: int
    embed_num_gpu: int | None  # None = Ollama-Standard (GPU erlaubt), int = erzwungen
    top_k: int
    min_score: float


PROFILES: dict[str, ModelConfig] = {
    "4gb": ModelConfig(
        profile="4gb",
        gen_model="qwen2.5:3b",
        embed_model="bge-m3",
        gen_num_ctx=3072,
        gen_num_predict=400,
        embed_num_gpu=0,
        top_k=3,
        min_score=0.45,
    ),
    "12gb": ModelConfig(
        profile="12gb",
        gen_model="qwen2.5:7b",
        embed_model="bge-m3",
        gen_num_ctx=4096,
        gen_num_predict=400,
        embed_num_gpu=None,
        top_k=3,
        min_score=0.45,
    ),
    "24gb": ModelConfig(
        profile="24gb",
        gen_model="qwen2.5:14b",
        embed_model="bge-m3",
        gen_num_ctx=8192,
        gen_num_predict=400,
        embed_num_gpu=None,
        top_k=3,
        min_score=0.45,
    ),
    "48gb": ModelConfig(
        profile="48gb",
        gen_model="qwen2.5:32b",
        embed_model="bge-m3",
        gen_num_ctx=8192,
        gen_num_predict=400,
        embed_num_gpu=None,
        top_k=3,
        min_score=0.45,
    ),
}


def _env_value(env: Mapping[str, str], name: str) -> str | None:
    """Liest eine Variable; leere/Whitespace-Werte gelten als nicht gesetzt."""
    raw = env.get(name)
    if raw is None:
        return None
    val = raw.strip()
    return val or None


def _parse_int(name: str, raw: str, minimum: int) -> int:
    try:
        value = int(raw)
    except ValueError:
        raise ValueError(f"{name}: ungueltiger Integer-Wert {raw!r}") from None
    if value < minimum:
        raise ValueError(f"{name}: Wert {value} muss >= {minimum} sein")
    return value


def _parse_score(name: str, raw: str) -> float:
    try:
        value = float(raw)
    except ValueError:
        raise ValueError(f"{name}: ungueltiger Float-Wert {raw!r}") from None
    if not math.isfinite(value) or not 0.0 <= value <= 1.0:
        raise ValueError(f"{name}: Wert {value} muss zwischen 0.0 und 1.0 liegen")
    return value


def load_config(env: Mapping[str, str] | None = None) -> ModelConfig:
    """Baut die effektive Konfiguration: Profil als Basis, Env-Overrides darauf.

    Fail-closed: unbekanntes Profil oder ungueltiger Override wirft ValueError.
    """
    source: Mapping[str, str] = os.environ if env is None else env

    profile = (_env_value(source, "RAG_PROFILE") or DEFAULT_PROFILE).lower()
    if profile not in PROFILES:
        allowed = ", ".join(sorted(PROFILES))
        raise ValueError(f"RAG_PROFILE: unbekanntes Profil {profile!r} (erlaubt: {allowed})")
    cfg = PROFILES[profile]

    gen_model = _env_value(source, "RAG_GEN_MODEL")
    if gen_model is not None:
        cfg = replace(cfg, gen_model=gen_model)

    embed_model = _env_value(source, "RAG_EMBED_MODEL")
    if embed_model is not None:
        cfg = replace(cfg, embed_model=embed_model)

    raw = _env_value(source, "RAG_GEN_NUM_CTX")
    if raw is not None:
        cfg = replace(cfg, gen_num_ctx=_parse_int("RAG_GEN_NUM_CTX", raw, 1))

    raw = _env_value(source, "RAG_GEN_NUM_PREDICT")
    if raw is not None:
        cfg = replace(cfg, gen_num_predict=_parse_int("RAG_GEN_NUM_PREDICT", raw, 1))

    raw = _env_value(source, "RAG_EMBED_NUM_GPU")
    if raw is not None:
        cfg = replace(cfg, embed_num_gpu=_parse_int("RAG_EMBED_NUM_GPU", raw, 0))

    raw = _env_value(source, "RAG_TOP_K")
    if raw is not None:
        cfg = replace(cfg, top_k=_parse_int("RAG_TOP_K", raw, 1))

    raw = _env_value(source, "RAG_MIN_SCORE")
    if raw is not None:
        cfg = replace(cfg, min_score=_parse_score("RAG_MIN_SCORE", raw))

    return cfg
