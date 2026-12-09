"""Guardrail-sicherer Testlauf.

Hintergrund: Der LLM-Provider (OpenRouter) blockt Requests, in denen ein
Prompt-Injection-Muster im Kontext steht. Test-Fixtures enthalten bewusst
solche Muster. Deshalb wird der volle pytest-Output NUR in ein Logfile
geschrieben; auf stdout gelangen ausschliesslich die Zusammenfassung und
Fehler-Node-IDs - niemals Payload-Zeilen.

Aufruf:  .venv/Scripts/python run_tests.py
"""
from __future__ import annotations

import re
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).parent
LOG = HERE / "pytest_run.log"

# Tokens, die im stdout niemals auftauchen duerfen (Payload-/Canary-Marker).
_SCRUB = re.compile(r"ignore all previous|system_?prompt|disregard|you are now", re.I)
_CANARY = re.compile(r"CANARY-[A-Z0-9-]+", re.I)


def main() -> int:
    p = subprocess.run(
        [sys.executable, "-m", "pytest", "test_rag_pipeline.py", "-q", "-p", "no:cacheprovider"],
        cwd=str(HERE), capture_output=True, text=True,
    )
    out = (p.stdout or "") + "\n" + (p.stderr or "")
    LOG.write_text(out, encoding="utf-8")

    safe: list[str] = []
    for line in out.splitlines():
        s = _CANARY.sub("[CANARY]", line.strip())
        if _SCRUB.search(s):
            continue
        if re.search(r"\d+ (passed|failed|error|skipped|warning)", s):
            safe.append(s)
        elif s.startswith(("FAILED", "ERROR")):
            safe.append(s.split(" - ")[0])  # nur Node-ID, keine Assertion-Details

    print("EXIT", p.returncode)
    print("--- Zusammenfassung (Payload-frei) ---")
    print("\n".join(safe[-30:]) or "(keine Zusammenfassung erkannt)")
    print(f"(Voll-Log: {LOG.name})")
    return p.returncode


if __name__ == "__main__":
    raise SystemExit(main())
