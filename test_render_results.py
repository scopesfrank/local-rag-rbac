"""Tests fuer render_results: fehlende Report-Eintraege liefern bool False, main() zaehlt FAIL.

Keine Ollama-/Qdrant-Aufrufe; REPORT/BY_ID werden temporaer ersetzt.
"""
from __future__ import annotations

import render_results


def test_row_missing_entries_return_false(monkeypatch):
    monkeypatch.setattr(render_results, "REPORT", [])
    monkeypatch.setattr(render_results, "BY_ID", {})
    for cid in ("P1-ctx", "RT-ignore_previous", "P1"):
        label, detail, ok = render_results.row(cid)
        assert ok is False, (cid, ok)
        assert detail == "fehlt", (cid, detail)
        assert isinstance(ok, bool)


def test_main_handles_missing_entries(monkeypatch, tmp_path):
    (tmp_path / "docs").mkdir()
    monkeypatch.setattr(render_results, "HERE", tmp_path)
    monkeypatch.setattr(render_results, "REPORT", [])
    monkeypatch.setattr(render_results, "BY_ID", {})
    render_results.main()  # darf keinen ValueError (int('bad')) werfen
    out = (tmp_path / "docs" / "results.html").read_text(encoding="utf-8")
    assert "0/" in out
    assert ">FAIL<" in out
    assert ">PASS<" not in out
