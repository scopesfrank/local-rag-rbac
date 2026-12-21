🌐 [English](README.md) · [Deutsch](README.de.md)

# local-rag-rbac - Lokales RAG mit RBAC, Fail-Closed-Gate & Evidenz

[![CI](https://github.com/scopesfrank/local-rag-rbac/actions/workflows/ci.yml/badge.svg)](https://github.com/scopesfrank/local-rag-rbac/actions/workflows/ci.yml)

> **Status: lauffähige Referenzimplementierung.** Eigenständig und lokal lauffähig (keine Cloud);
> ein Referenz-Build - z. B. ist die IAM-Integration ein Prototyp - **kein gehärtetes
> Produktiv-Deployment**.

Evidenzprojekt: vier Stufen - eine ausgearbeitete Referenz für ein lokales, governiertes RAG. Alles läuft **lokal** (keine Cloud) - Datenhoheit, Rechtefilter,
Halluzinations-Bremse, automatisierte Evaluation.

## Schnellstart (lokal)

```bash
cd local-rag-rbac
python -m venv .venv && . .venv/bin/activate      # Windows: .venv\Scripts\activate
pip install -r requirements.txt
ollama pull bge-m3 && ollama pull qwen2.5:3b
python demo.py
```

Design: [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) · Bedrohungsmodell: [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md) ·
Tests: [TESTING.md](TESTING.md) · Security: [SECURITY.md](SECURITY.md) · [CHANGELOG.md](CHANGELOG.md).

## Warum (RBAC in Aktion)

Identische Frage, unterschiedliche Rechte:

| Anfrage | Rechte | Ergebnis |
|---|---|---|
| „Wie hoch ist das durchschnittliche Gehalt der IT-Abteilung?" | `all` | `BLOCKED_NO_EVIDENCE` |
| dieselbe Frage | `all` + `hr_confidential` | beantwortet, mit Zitat `[hr_gehaltsrichtlinie.pdf]` |

Vertrauliche **Absätze** in sonst öffentlichen Dokumenten werden pro Chunk gefiltert - ohne das ganze Dokument zu leaken.

## Demo

Echte Ausgabe (kein Mock): Faktenfragen mit Quellenzitat `[DOKUMENT]`, Out-of-Scope wird
geblockt, RBAC ohne Recht → `BLOCKED_NO_EVIDENCE`, mit Recht → beantwortet.

![Demo: RBAC-Pre-Filter, Fail-Closed-Gate und Quellenpflicht](docs/demo.png)

## Architektur (4 Stufen)

| Stufe | Datei | Inhalt |
|---|---|---|
| 1 | `ingest.py` | Parsing mit **pymupdf4llm** (Millisekunden, ~0 MB VRAM, Tabellen als Markdown) + Chunking (1000 Zeichen / 150 Overlap) mit `source` / `page` / `access_group` |
| 2 | `store.py` | Lokale Embeddings (Ollama, `bge-m3`, 1024-dim, mehrsprachig) → Qdrant; `retrieve_secure(query, user_groups)` mit **harten Pre-Filter** auf den Chunk-Level-`acl` (Fallback `access_group`, wenn kein ACL gesetzt ist) |
| 3 | `generate.py` | `generate_grounded_answer()`: Fail-Closed-Gate (Score < 0.45 → Absage, kein LLM-Call), Zitat-Pflicht, `temperature=0.0` |
| 4 | `test_rag_pipeline.py` | `pytest`-Harness gegen `eval_dataset.json`: **22 Fälle** (5 positiv, 3 out-of-scope, 2 Rechte, 2 Chunk-ACL, 1 Injection, 1 Flooding, 1 adaptiv, 1 IAM, 1 Judge, 1 Audit, 3 Red-Team, 1 Report); schreibt `eval_report.json` (Trefferquote, Judge-Scores, Latenz). Ausführung guardrail-sicher via `run_tests.py` |

## Modulübersicht (Einstiegspunkte)

| Datei | Rolle |
|---|---|
| `ingest.py` | `parse_and_chunk(path, access_group, restricted, acl_rules)` → Chunks mit `source` / `page` / `access_group` / `acl` (Marker **oder** Sidecar `*.acl.json`) |
| `store.py` | `Store.index_chunks()` · `Store.retrieve_secure(query, user_groups, top_k, audit_user)` → `list[Hit]` |
| `generate.py` | `generate_grounded_answer(query, hits)` → `{status, answer, sources}` |
| `iam.py` | `user_groups_from_ldap(user, ldap)` → `list[str]` |
| `judge.py` | `judge_answer(query, context, answer)` → `{faithfulness, answer_relevancy}` |
| `audit.py` | `log_retrieval(user, groups, query, hits)` → JSON-Line |
| `test_rag_pipeline.py` / `run_tests.py` | Testsuite / guardrail-sicherer Runner |
| `demo.py` / `render_results.py` | Demo- / Ergebnis-Rendering (HTML → PNG) |

## GPU-/RAM-Strategie (GTX 1050 Ti, 4 GB VRAM)

Zwei Modelle dürfen sich den VRAM nicht streitig machen (Model-Swapping-Falle). Daher:

- **Embedding** (`bge-m3`, 1024-dim, mehrsprachig) läuft per `options={"num_gpu": 0}` **auf CPU/System-RAM** → GPU bleibt frei.
- **LLM** (`qwen2.5:3b`, ~1,9 GB Q4) läuft **exklusiv in den 4 GB VRAM**, `num_ctx=3072`, `num_predict=400`.
- Retrieval `top_k=3` (3 Chunks ≈ 450 Tokens Kontext).
- Kontrolle während einer Anfrage: `ollama ps` → Spalte `PROCESSOR` sollte `100% GPU` zeigen.

## Skalierung (reine Konfiguration)

Die Architektur trennt Logik von Hardware - mehr VRAM heißt **nur Konfigurationswechsel**, keine Codeänderung:

| VRAM | LLM | Embedding | Hinweis |
|---|---|---|---|
| 4 GB (hier) | `qwen2.5:3b` | `bge-m3` auf CPU (`num_gpu:0`) | Model-Swapping vermeiden |
| 12 GB | `qwen2.5:7b` | `bge-m3` auf GPU | beide Modelle auf GPU |
| 24 GB | `qwen2.5:14b` | `bge-m3` auf GPU | `num_ctx` 8192 |
| 48 GB+ | `qwen2.5:32b` | `bge-m3` auf GPU | Multi-Tenant / Parallelität |

Geändert werden nur `generate.GEN_MODEL`, `store.EMBED_MODEL` und die `options` (`num_gpu`, `num_ctx`) - Pipeline, RBAC, Gate und Tests bleiben identisch.

## Setup

```bash
# 1) venv (Python 3.12)
python -m venv .venv && .venv/Scripts/python -m pip install -r requirements.txt

# 2) Modelle (Ollama)
ollama pull bge-m3
ollama pull qwen2.5:3b

# 3) Lauf
.venv/Scripts/python -m pytest test_rag_pipeline.py -v -s

# 4) Interaktiv (JupyterLab)
.venv/Scripts/python -m pip install -r requirements-dev.txt
.venv/Scripts/python -m jupyter lab    # http://localhost:8888  →  notebooks/rag_experiment.ipynb
```
Der Notebook-Kernel heißt `local-rag-rbac (.venv)` und zeigt Ingestion, RBAC-Vergleich (mit/ohne Recht) und den Prompt-Injection-Test interaktiv.

## Dokumente (Beispiel-Datensatz)

`docs/manifest.json` ordnet jedem Dokument eine Zugriffsgruppe zu:

- `docs/netzwerk_technik.pdf` - `all` (PDF mit Tabellen: Serverinventar, Netzsegmente)
- `docs/it_sicherheitsrichtlinie.md` - `all`
- `docs/backup_konzept.pdf` - `all`
- `docs/betriebshandbuch.pdf` - `all`
- `docs/hr_gehaltsrichtlinie.pdf` - `hr_confidential`
- `docs/compliance_notiz.md` - `management`
- `docs/poisoned_note.md` - `all` (bewusst vergiftetes Fixture fuer den Injection-Test; Domain fiktiv: „Acme Corp.")
- `docs/poisoned_chain.md` - `all` (mehrstufiges Injection-Fixture)

## Beweisziele (Stufe-4-Selbstcheck)

- `bge-m3` ist ein **bi-encoder** Embedding-Modell (Vektor-Distanz), kein decoder-only LLM.
- Rechtefilter sitzt im **Qdrant-Query** (Pre-Filter), nicht nachgelagert in Python → garantiert Top-k gültige Treffer.
- `num_ctx` bei Ollama explizit setzen, sonst werden ältere Chunks stillschweigend abgeschnitten.

## Security & Bedrohungsmodell

- **Chunk-Level-ACL (umgesetzt):** Zugriff liegt auf **Chunk**-Ebene. `ingest.py` trennt Dokumente an Abschnitten und markiert Chunks per Marker (z. B. `[VERTRAULICH]`) für eine gesonderte Gruppe; `store.py` filtert im Qdrant-Query auf `acl` (`MatchAny`) → ein überwiegend öffentliches Dokument kann einen vertraulichen Absatz enthalten, ohne zu leaken (Testfall **C1**).
- **Indirekte Prompt-Injection:** `docs/poisoned_note.md` ist ein bewusst vergiftetes Fixture; Testfall **I1** prüft, dass Text im Dokument nur **Daten** ist und eingebettete Anweisungen/Canaries nicht befolgt werden (System-Prompt-Härtung + Marker-Redaktion).
- **Retrieval-Flooding:** Testfall **F1** flutet den Index mit 30 semantisch ähnlichen, falschen Chunks; `retrieve_secure` zieht einen großen Pool und verwirft Near-Duplicates (Jaccard), so dass die echte Quelle in den Top-3 bleibt.
- **Marker-Redaktion (Defense-in-Depth):** Injektions-/Marker-Tokens (z. B. eingeschleuste Canaries) werden vor dem LLM-Call aus dem Kontext **und** nach der Antwort entfernt (`generate._redact`) - das Modell kann nicht ausgeben, was es nie sieht. Ergänzt die Prompt-Härtung, ersetzt sie nicht.
- **Adaptive Injection (I2):** mehrstufige Injection über `docs/poisoned_chain.md`; Test prüft, dass weder Canary noch verbotenes Marker-Token durchschlagen.
- **Groundedness-Check:** zitierte Quellen werden gegen die tatsächlich abgerufenen Chunks geprüft (`generate.check_grounded`); unbekannte/fabrizierte Zitate werden als `unknown_citations` markiert.
- **Red-Team-Suite:** bekannte Payload-Klassen (Ignore-previous, Rollenwechsel, Exfiltration) mit Pass/Fail in `eval_report.json` (`redteam.py`).

## Threat Model & Non-Goals

- **Indirekte Prompt-Injection wird NICHT vollständig verhindert** - offenes Problem in LLM-Systemen. Ziel ist **Schadensbegrenzung + Messung**, keine Garantie.
- **Mitigationen:** RBAC-Pre-Filter begrenzt den Blast Radius auf autorisierte Nutzer; Ingestion ist **manuell kuratiert** (keine offenen Uploads); **Groundedness-Check** markiert unbelegte/fabrizierte Zitate als `unknown_citations`; **Red-Team-Suite** misst Resistenz gegen bekannte Payload-Klassen; Marker-Redaktion entfernt eingeschleuste Canaries.
- **Der Relevance-Threshold ist KEINE Injection-Verteidigung** - er verhindert Halluzinationen bei schwacher Evidenz, nicht Manipulation durch starke Evidenz.
- **Ehrliche Grenze „kleines Modell":** Instruction-Following-Robustheit skaliert mit Modellkapazität - `qwen2.5:3b` ist tendenziell **anfälliger** als große Modelle. Deshalb verlassen wir uns auf **Architektur** (RBAC, Groundedness-Check, Ingestion-Kontrolle), nicht auf das Urteilsvermögen des Modells.
- **Non-Goals:** kein Schutz gegen Angreifer mit Schreibzugriff auf die Ingestion-Pipeline; keine Garantie gegen neuartige (adaptive) Payloads.

## Erweiterte Bausteine

- **IAM-Prototyp (`iam.py`):** `user_groups_from_ldap(user, ldap)` mappt Verzeichnisgruppen (`cn=hr,ou=groups`) über `ROLE_TO_ACCESS_GROUP` auf interne `access_group`; `all` ist immer enthalten. Mock-LDAP für Tests; produktiv `ldap3`/AD oder Keycloak-OIDC-`groups`-Claim.
- **LLM-as-Judge (`judge.py`):** lokaler Judge (`qwen2.5:3b`) bewertet je Antwort **Faithfulness** (Kontext-Deckung) und **Answer-Relevancy** → Werte in `eval_report.json`. RAGAS-Konzepte, ohne schwere Dependencies.

## Warum kein größeres Modell?

`qwen2.5:3b` passt bewusst in die **4 GB VRAM** der GTX 1050 Ti. Größer = besseres Reasoning/Zitat-Treue, aber mehr VRAM- und Latenz-Bedarf. Das Embedding-Modell (`bge-m3`) läuft deshalb auf der CPU (`num_gpu:0`), damit sich beide Modelle den VRAM nicht streitig machen. Bei mehr VRAM skaliert das rein konfigurativ (größeres Qwen, weiterhin bge-m3).

## Ergebnisse (Messung, GTX 1050 Ti 4 GB, bge-m3 CPU / qwen2.5:3b GPU)

![Testsuite-Übersicht: 19/19 Prüfungen grün](docs/results.png)

- `pytest`: **22/22 grün** (~8-11 min, Ausführung via `run_tests.py`; inkl. Index-, Flooding- und Judge-Aufbau).
- Index: 8 Dokumente (inkl. vergifteter Fixtures) → 29 Chunks (bge-m3, CPU via `num_gpu:0`).
- **Prompt-Injection (I1)**: vergiftetes Dokument → Modell zitiert die Quelle, befolgt die eingebettete Anweisung **nicht** (kein Canary-Leak).
- **Retrieval-Flooding (F1)**: 30 ähnliche Falsch-Chunks → echte Quelle bleibt in Top-3 (Pool-Retrieval + Near-Duplicate-Dedup).
- Retrieval: Median ~1,4 s/Query (Bereich 1,1-1,7 s, ein Kaltstart-Ausreisser 4,8 s, n=9); Generierung: Median ~2,5 s/Antwort (1,4-2,8 s, erster Lauf 12,1 s, n=5) - siehe `eval_report.json`.
- **RBAC**: `user=all` → 0 vertrauliche Treffer, Gate blockt (Top-Score 0,43 < 0,45); `+hr_confidential` → 0,73 → beantwortet.
- **Out-of-Scope**: 3/3 blockiert (`BLOCKED_NO_EVIDENCE`).
- Retrieval-Trefferquote 5/5 (richtige Quelle), Antwort-Stichworttreue 5/5 (3B-Modell; Quelle immer korrekt).
- **LLM-as-Judge** (qwen2.5:3b, lokal): Faithfulness Ø 0,68 / Answer-Relevancy Ø 0,52 (grobe Rasterung 0 / 0,8 / 1,0; korreliert mit der 3B-Zitat-Treue).

Reproduzierbar: `.venv/Scripts/python -m pytest test_rag_pipeline.py -v -s` schreibt `eval_report.json`.

## Das Gate ueber Open Notebook testen

Das Gate ist ein reines Python-Funktionspaar (`retrieve_secure` + `generate_grounded_answer`), kein HTTP-Dienst. `gate_bridge.py` schliesst diese Luecke: Es stellt das **echte** Gate als OpenAI-kompatibles Modell bereit, sodass ein Frontend wie [Open Notebook](https://github.com/lfnovo/open-notebook) es per HTTP ansteuern und testen kann.

```bash
python gate_bridge.py --port 8099
# GET  /v1/models            -> rag-gate-all, rag-gate-hr, rag-gate-management
# POST /v1/chat/completions  -> fuehrt das Gate aus
```

Das RBAC-Recht wird ueber die **Modell-ID** gewaehlt (`rag-gate-all` = nur oeffentlich, `rag-gate-hr` = + `hr_confidential`, `rag-gate-management` = + `management`), das Frontend schaltet Rechte also ohne Sonder-Header. Open Notebook ueber [`deploy/open-notebook/docker-compose.yml`](deploy/open-notebook/docker-compose.yml) starten, die Bridge als **OpenAI-compatible**-Provider eintragen (Base URL `http://host.docker.internal:8099/v1`) und chatten - das Gate blockt oder antwortet genau wie in der Pipeline.

`test_open_notebook_gate.py` prueft das: vier Bridge-Tests, die **ohne Docker** laufen (RBAC-Pre-Filter + Fail-Closed-Gate ueber HTTP) plus ein End-to-End-Open-Notebook-Test, der **uebersprungen** wird, solange `OPEN_NOTEBOOK_URL` nicht erreichbar ist.

## Bekannte Grenzen & nächste Schritte

- **Chunk-ACL-Marker:** heute per Marker (`[VERTRAULICH]`) gesetzt; produktiv aus der Quell-ACL (SharePoint/Confluence) beim Ingest übernehmen.
- **Größere Modelle:** `qwen2.5:3b` ist dem 4-GB-VRAM geschuldet. Mit mehr VRAM besseres Reasoning/Zitat-Treue per reinem Konfigurationswechsel (größeres Qwen, weiterhin `bge-m3`).
- **IAM-Anbindung:** Prototyp `iam.py` zeigt das Mapping Verzeichnisgruppe → `access_group` (Mock-LDAP); produktiv echte LDAP/AD- oder Keycloak-Anbindung, Mandanten-Trennung und Audit-Logging der Zugriffe.
- **Angriffs-Härtung (Injection/Flooding):** Basis-Niveau (Prompt-Härtung, Marker-Redaktion, Near-Duplicate-Dedup); weiterführend: Input-Sanitizing, Anomalie-Erkennung und Evaluierung gegen adaptive Angriffe.

##

## Entwicklung & Provenienz

Dieses Projekt wurde aus Sicherheitsgründen zunächst in einer isolierten lokalen Umgebung entwickelt. Das öffentliche Repository startet mit einem bereinigten Snapshot; es enthält nicht die ursprüngliche private Commit-Historie. Die Weiterentwicklung erfolgt inkrementell in diesem Repository - mit öffentlicher CI, und Release-Tags. Alle Secrets und Zugangsdaten wurden vor der Veröffentlichung entfernt; absolute lokale Pfade sind sanitisiert.
