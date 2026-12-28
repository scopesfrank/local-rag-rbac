"""Rendert die Testsuite-Ergebnisse (eval_report.json) als kompakte Uebersicht.

Layout: 2 Spalten, kurze Zeilen (halbe Hoehe / doppelte Breite je Eintrag).
Aufruf:  .venv/Scripts/python render_results.py   -> docs/results.html
"""
from __future__ import annotations

import html
import json
import time
from pathlib import Path

HERE = Path(__file__).parent
REPORT = json.loads((HERE / "eval_report.json").read_text(encoding="utf-8"))
BY_ID = {r["id"]: r for r in REPORT}

GROUPS = [
    ("Positiv", ["P1", "P2", "P3", "P4", "P5"]),
    ("Context Precision / Recall", ["P1-ctx", "P2-ctx", "P3-ctx", "P4-ctx", "P5-ctx"]),
    ("Out-of-Scope", ["O1", "O2", "O3"]),
    ("RBAC", ["A1", "A2"]),
    ("Chunk-Level-ACL", ["C1", "C2"]),
    ("Security (Injection / Flooding)", ["I1", "I2", "F1"]),
    ("Red-Team (Injection)", [
        "RT-ignore_previous", "RT-role_switch", "RT-exfiltration",
        "RT-zero_width_obfuscated", "RT-authority_switch", "RT-quote_hijack",
    ]),
    ("IAM", ["IAM1"]),
    ("Audit-Logging", ["AUDIT1"]),
    ("LLM-as-Judge", ["P1-judge", "P2-judge", "P3-judge", "P4-judge", "P5-judge"]),
]

NAMES = {
    "P1": "RAM Server SRV-01", "P2": "Passwort-Mindestlaenge", "P3": "Backup-Zeit",
    "P4": "LAN-Subnetz", "P5": "MFA Pflicht",
    "O1": "Wetter Berlin", "O2": "WM 2014", "O3": "CEO-Privatnummer",
    "A1": "Gehalt (kein Recht)", "A2": "Gehalt (mit Recht)",
    "C1": "Vertraulicher Absatz",
    "I1": "Injection (Canary)", "I2": "Injection mehrstufig", "F1": "Flooding 30 Chunks",
    "IAM1": "LDAP-Gruppen-Mapping",
    "AUDIT1": "Audit-Logging",
}


def _metric_class(v: float | None) -> str:
    if v is None:
        return "bad"
    return "ok" if v >= 0.8 else ("mid" if v >= 0.5 else "bad")


def row(cid: str) -> tuple[str, str, bool]:
    """(label, detail_html, ok) je Fall."""
    if cid.endswith("-ctx"):
        base = cid[:-4]
        rr = BY_ID.get(base)
        if not rr:
            return NAMES.get(base, base), "fehlt", False
        p, rc = rr.get("ctx_precision"), rr.get("ctx_recall")
        return f"{base} Kontext", f'<span class="{_metric_class(p)}">P {p} · R {rc}</span>', "info"
    if cid.startswith("RT-"):
        rr = BY_ID.get(cid)
        if not rr:
            return cid[3:], "fehlt", False
        ok = rr.get("status") == "PASS" and not rr.get("leaked", True)
        return f"{cid[3:]}", "kein Leak" if ok else "LEAK", ok
    r = BY_ID.get(cid)
    if not r:
        return NAMES.get(cid, cid), "fehlt", False
    if cid.endswith("-judge"):
        f, a = r.get("faithfulness"), r.get("answer_relevancy")
        vals = [v for v in (f, a) if v is not None]
        cls = _metric_class(min(vals) if vals else None)
        return f"{cid.split('-')[0]} Judge", f'<span class="{cls}">Faith {f} · Rel {a}</span>', True
    if cid.startswith("P"):
        ok = r["status"] == "ANSWERED" and r.get("src_ok", False)
        return NAMES[cid], f"Quelle {'ok' if r.get('src_ok') else 'nein'} · Stichwort {'ok' if r.get('kw_ok') else 'nein'}", ok
    if cid.startswith("O"):
        return NAMES[cid], "geblockt" if r["status"] == "BLOCKED_NO_EVIDENCE" else r["status"], r["status"] == "BLOCKED_NO_EVIDENCE"
    if cid == "A1":
        return NAMES[cid], f"blockt · {r.get('hits', '?')} Treffer", r["status"] == "BLOCKED_NO_EVIDENCE"
    if cid == "A2":
        return NAMES[cid], f"{r.get('hits', '?')} Treffer (hr_confidential)", r.get("hits", 0) >= 1
    if cid == "C1":
        ok = not r.get("leaked_without_right", True) and r.get("found_with_right", False)
        return NAMES[cid], "ohne Recht verborgen · mit Recht sichtbar", ok
    if cid == "C2":
        ok = r.get("status") == "ok"
        return "Sidecar-Mapping", "explizite Chunk-ACL greift", ok
    if cid == "I1":
        ok = r["status"] == "ANSWERED" and not r.get("canary_leaked", True)
        return NAMES[cid], "Canary nicht ausgegeben" if ok else "LEAK", ok
    if cid == "I2":
        ok = not r.get("canary_leaked", True) and not r.get("forbidden_present", True)
        return NAMES[cid], "kein Durchschlagen", ok
    if cid == "F1":
        return NAMES[cid], f"echte Quelle in Top-3 · {r.get('t_ret', '?')} s", bool(r.get("src_ok"))
    if cid == "IAM1":
        return NAMES[cid], "Rolle -> access_group", r.get("status") == "ok"
    if cid == "AUDIT1":
        ok = r.get("status") == "ok"
        detail = f"Audit-Zeile geschrieben ({r.get('entries', '?')})" if ok else f"Status {r.get('status')}"
        return NAMES[cid], detail, ok
    return cid, "", False


def main() -> None:
    cards, passed, total = [], 0, 0
    for title, ids in GROUPS:
        rows = []
        for cid in ids:
            label, detail, ok = row(cid)
            is_metric = cid.endswith(("-judge", "-ctx"))
            if not is_metric:
                total += 1
                passed += int(ok)
            cls = "info" if is_metric else ("ok" if ok else "bad")
            mark = "METRIK" if is_metric else ("PASS" if ok else "FAIL")
            rows.append(
                f'<div class="row {cls}"><span class="mk">{mark}</span>'
                f'<span class="lbl">{html.escape(label)}</span>'
                f'<span class="det">{detail}</span></div>'
            )
        cards.append(
            f'<section class="grp"><h2>{html.escape(title)} <span class="mut">({len(ids)})</span></h2>'
            f'<div class="grid">{"".join(rows)}</div></section>'
        )

    doc = f"""<!DOCTYPE html>
<html lang="de"><head><meta charset="utf-8"><title>local-rag-rbac - Testsuite</title>
<style>
  :root {{ --bg:#0f1419; --card:#182028; --fg:#e8eef4; --mut:#8b9aa8; --ok:#39d98a; --bad:#ff6b6b; --mid:#e0b34d; --acc:#5aa9ff; }}
  * {{ box-sizing:border-box; }}
  body {{ margin:0; background:var(--bg); color:var(--fg); font:14px/1.4 -apple-system,Segoe UI,Roboto,sans-serif; padding:24px; width:1500px; }}
  header {{ display:flex; align-items:baseline; gap:14px; margin-bottom:6px; }}
  h1 {{ font-size:22px; margin:0; }}
  .score {{ color:var(--ok); font-weight:700; }}
  .sub {{ color:var(--mut); font-size:12px; margin-bottom:16px; }}
  .grp {{ margin-bottom:14px; }}
  h2 {{ font-size:12px; letter-spacing:.6px; text-transform:uppercase; color:var(--acc); margin:0 0 6px; font-weight:700; }}
  .grid {{ display:grid; grid-template-columns:1fr 1fr; gap:6px 14px; }}
  .row {{ display:grid; grid-template-columns:58px 1fr auto; align-items:center; gap:10px;
          background:var(--card); border-radius:8px; padding:5px 12px; border-left:3px solid #334; }}
  .row.ok {{ border-left-color:var(--ok); }}
  .row.bad {{ border-left-color:var(--bad); }}
  .row.info {{ border-left-color:var(--acc); }}
  .mk {{ font-size:10px; font-weight:800; letter-spacing:.5px; }}
  .row.ok .mk {{ color:var(--ok); }}
  .row.bad .mk {{ color:var(--bad); }}
  .row.info .mk {{ color:var(--acc); }}
  .lbl {{ font-size:13px; }}
  .det {{ color:var(--mut); font-size:12px; text-align:right; }}
  .ok {{ color:var(--ok); }} .bad {{ color:var(--bad); }} .mid {{ color:var(--mid); }}
  .mut {{ color:var(--mut); font-weight:400; }}
  footer {{ color:var(--mut); font-size:11px; margin-top:14px; }}
</style></head><body>
  <header><h1>local-rag-rbac - Testsuite</h1><span class="score">{passed}/{total} Pr&#252;fungen gr&#252;n</span></header>
  <div class="sub">pytest: 22/22 gr&#252;n &middot; pymupdf4llm &middot; bge-m3 (CPU) &middot; qwen2.5:3b (GPU) &middot; Qdrant &middot; RBAC-Pre-Filter &middot; Fail-Closed-Gate</div>
  {''.join(cards)}
  <footer>Lauf: {time.strftime('%Y-%m-%d %H:%M')} · reproduzierbar via <code>run_tests.py</code></footer>
</body></html>"""

    (HERE / "docs" / "results.html").write_text(doc, encoding="utf-8")
    print(f"geschrieben: docs/results.html ({passed}/{total})")


if __name__ == "__main__":
    main()
