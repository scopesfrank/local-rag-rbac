🌐 [English](README.md) · [Deutsch](README.de.md)

# local-rag-rbac - Lokales RAG mit RBAC, Fail-Closed-Gate & Evidenz

[![CI](https://github.com/scopesfrank/local-rag-rbac/actions/workflows/ci.yml/badge.svg)](https://github.com/scopesfrank/local-rag-rbac/actions/workflows/ci.yml)

> **Status: lauffähige Referenzimplementierung.** Eigenständig und lokal lauffähig (keine Cloud);
> ein Referenz-Build - **kein gehärtetes Produktiv-Deployment**. Der LDAP-Adapter (optionales
> `ldap3`, injizierbare Connection) und das OIDC-Claim-Mapping sind implementiert und
> unit-getestet; ein Live-Bind gegen ein echtes Verzeichnis ist nicht Teil der Tests.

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
| 4 | `test_rag_pipeline.py` | `pytest`-Harness gegen `eval_dataset.json`: **42 Fälle** (5 positiv, 3 out-of-scope, 2 Rechte, 2 Chunk-ACL, 4 Quell-ACL, 1 Injection, 1 Flooding, 1 adaptiv, 5 IAM, 1 Mandant, 1 Judge, 1 Audit, 6 Red-Team, 4 Modell-Konfiguration, 4 Hardening, 1 Report); schreibt den Report nach `RAG_EVAL_REPORT` (Default: temporaeres Verzeichnis) (Trefferquote, Judge-Scores, Latenz). Ausführung guardrail-sicher via `run_tests.py` |

## Modulübersicht (Einstiegspunkte)

| Datei | Rolle |
|---|---|
| `ingest.py` | `parse_and_chunk(path, access_group, restricted, acl_rules, acl)` · `chunks_from_manifest(manifest)` → Chunks mit `source` / `page` / `access_group` / `acl` (Abschnittsregeln, Dokument-ACL, Marker-Fallback) |
| `acl_source.py` | `document_acl(system, payload, group_map)` bildet SharePoint-Graph-Berechtigungen / Confluence-Read-Restrictions auf interne `access_group`-Werte ab; nicht abbildbare Rechte enden fail-closed auf `__restricted__`; `load_export(path)` liest das Export-Format |
| `rag_config.py` | `load_config(env)` → eingefrorene `ModelConfig` aus `RAG_PROFILE` (`4gb` / `12gb` / `24gb` / `48gb`) plus Env-Overrides (`RAG_GEN_MODEL`, `RAG_EMBED_MODEL`, `RAG_GEN_NUM_CTX`, `RAG_GEN_NUM_PREDICT`, `RAG_EMBED_NUM_GPU`, `RAG_TOP_K`, `RAG_MIN_SCORE`); nur stdlib, ruft nie Ollama; ungültige Werte fail-closed mit `ValueError` |
| `hardening.py` | `sanitize_query(query, max_len=2000)` entfernt Steuer-/Format-/Zero-Width-Zeichen, normalisiert Whitespace und begrenzt die Länge · `detect_injection(text)` liefert case-insensitive Muster-Flags (blockt nie, ändert den Text nicht) · `retrieval_anomaly(pool_size, duplicate_ratio)` → `{pool_size, duplicate_ratio, suspected_flooding}` (True ab Anteil >= 0.5 und Pool >= 10); nur stdlib |
| `store.py` | `Store.index_chunks()` · `Store.retrieve_secure(query, user_groups, top_k, audit_user, audit_path, cfg, tenant)` → `list[Hit]`; bereinigt die Query vor dem Embedding mit `hardening.sanitize_query`, ruft `hardening.detect_injection` auf die bereinigte Query auf und legt die Flags als `injection_flags` ab (nur Audit, kein Blocken), jeder Chunk trägt `tenant` (Default `default`), das Retrieval filtert immer auf ACL **und** Tenant, und Pool-/Near-Duplicate-Kennzahlen landen als `anomaly` im Audit-Log; Modell, `num_gpu` und `top_k` kommen aus `rag_config.load_config()` |
| `generate.py` | `generate_grounded_answer(query, hits)` → `{status, answer, sources}`; Modell, `num_ctx`, `num_predict` und `min_score` kommen aus `rag_config.load_config()`; `_redact` entfernt Format-/Zero-Width-Zeichen vor der Marker-Redaktion (Kontext und Antwort) |
| `iam.py` | `user_groups_from_ldap(user, ldap)` → `list[str]`; `LdapAdapter(server, user, password, base_dn, directory, user_attr, group_attr, connection_factory)` mit optionalem `ldap3`-Bind und injizierbarer Connection-Factory; `_ldap_escape(value)` escaped die fünf reservierten Zeichen nach RFC 4515 (keine LDAP-Injection), `user_attr`/`group_attr` werden validiert (`^[A-Za-z][A-Za-z0-9-]*$`, sonst `ValueError`); `groups_from_oidc_claims(claims)` für Keycloak/OIDC |
| `judge.py` | `judge_answer(query, context, answer)` → `{faithfulness, answer_relevancy}` |
| `audit.py` | `log_retrieval(user, groups, query, hits, path, tenant, *, anomaly=None, query_raw_len=None, injection_flags=None)` → JSON-Line (`audit/retrieval.jsonl`, optionale Felder `anomaly`, `query_raw_len` und `injection_flags`); `log_auth(user, source, raw_groups, access_groups, tenant, path)` → Auth-JSON-Line (`audit/auth.jsonl`, keine Passwörter/Tokens) |
| `test_rag_pipeline.py` / `run_tests.py` | Testsuite / guardrail-sicherer Runner |
| `demo.py` / `render_results.py` | Demo- / Ergebnis-Rendering (HTML → PNG) |

## GPU-/RAM-Strategie (GTX 1050 Ti, 4 GB VRAM)

Zwei Modelle dürfen sich den VRAM nicht streitig machen (Model-Swapping-Falle). Daher:

- **Embedding** (`bge-m3`, 1024-dim, mehrsprachig) läuft per `options={"num_gpu": 0}` **auf CPU/System-RAM** → GPU bleibt frei.
- **LLM** (`qwen2.5:3b`, ~1,9 GB Q4) läuft **exklusiv in den 4 GB VRAM**, `num_ctx=3072`, `num_predict=400`.
- Retrieval `top_k=3` (3 Chunks ≈ 450 Tokens Kontext).
- Kontrolle während einer Anfrage: `ollama ps` → Spalte `PROCESSOR` sollte `100% GPU` zeigen.
- Alle diese Werte sind das Default-Profil `4gb` in `rag_config.py`; `generate.py` und `store.py` lesen sie zur Laufzeit über `load_config()` (die Modulkonstanten `GEN_MODEL`, `EMBED_MODEL` und `MIN_SCORE` bleiben als Kompatibilitätswerte erhalten).

## Skalierung (reine Konfiguration)

Die Architektur trennt Logik von Hardware - mehr VRAM heißt **nur Konfigurationswechsel**, keine Codeänderung. Die Profile liegen in `rag_config.PROFILES` und werden über `RAG_PROFILE` gewählt:

| Profil (`RAG_PROFILE`) | VRAM | LLM | Embedding | `num_ctx` | Hinweis |
|---|---|---|---|---|---|
| `4gb` (Default) | 4 GB | `qwen2.5:3b` | `bge-m3` auf CPU (`num_gpu: 0`) | 3072 | Model-Swapping vermeiden |
| `12gb` | 12 GB | `qwen2.5:7b` | `bge-m3` auf GPU (Ollama-Standard) | 4096 | beide Modelle auf GPU |
| `24gb` | 24 GB | `qwen2.5:14b` | `bge-m3` auf GPU (Ollama-Standard) | 8192 | |
| `48gb` | 48 GB | `qwen2.5:32b` | `bge-m3` auf GPU (Ollama-Standard) | 8192 | Multi-Tenant / Parallelität |

Wechsel mit einer Umgebungsvariablen (vorher Zielmodell ziehen, z. B. `ollama pull qwen2.5:7b`):

```bash
RAG_PROFILE=12gb .venv/Scripts/python demo.py
```

Jeder Wert ist einzeln überschreibbar: `RAG_GEN_MODEL`, `RAG_EMBED_MODEL`, `RAG_GEN_NUM_CTX` (> 0), `RAG_GEN_NUM_PREDICT` (> 0), `RAG_EMBED_NUM_GPU` (>= 0, gesetzt = erzwungen), `RAG_TOP_K` (> 0), `RAG_MIN_SCORE` (0.0-1.0). Leere Werte werden ignoriert; unbekannte Profile oder ungültige Zahlen werfen `ValueError` (fail-closed). Pipeline, RBAC-Filter, Gate und Tests bleiben identisch.

## Setup

```bash
# 1) venv (Python 3.12)
python -m venv .venv && .venv/Scripts/python -m pip install -r requirements.txt

# 2) Modelle (Ollama)
ollama pull bge-m3
ollama pull qwen2.5:3b
# optional: andere VRAM-Profile brauchen ihr LLM, z. B. ollama pull qwen2.5:7b, dann RAG_PROFILE=12gb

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
- `docs/it_sicherheitsrichtlinie.md` - `all` (Quell-ACL via `docs/it_sicherheitsrichtlinie.acl.json`; Abschnittsregel "Notfall" -> `management`)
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
- **Marker-Redaktion (Defense-in-Depth):** Injektions-/Marker-Tokens (z. B. eingeschleuste Canaries) werden vor dem LLM-Call aus dem Kontext **und** nach der Antwort entfernt (`generate._redact`); Format-/Zero-Width-Zeichen (z. B. U+200B, U+200C, U+200D, U+FEFF, U+00AD) werden vor dem Abgleich entfernt, sodass auch obfuskierte Marker redigiert werden - das Modell kann nicht ausgeben, was es nie sieht. Ergänzt die Prompt-Härtung, ersetzt sie nicht.
- **Adaptive Injection (I2):** mehrstufige Injection über `docs/poisoned_chain.md`; Test prüft, dass weder Canary noch verbotenes Marker-Token durchschlagen.
- **Groundedness-Check:** zitierte Quellen werden gegen die tatsächlich abgerufenen Chunks geprüft (`generate.check_grounded`); unbekannte/fabrizierte Zitate werden als `unknown_citations` markiert.
- **Query-Sanitizing (`hardening.sanitize_query`):** `retrieve_secure` entfernt Steuer-/Formatzeichen (inkl. Zero-Width), normalisiert Whitespace und begrenzt die Länge vor dem Embedding; Umlaute, Ziffern und Satzzeichen bleiben erhalten.
- **Injection-Heuristik (`hardening.detect_injection`):** case-insensitive Muster-Heuristik (Ignore-Anweisungen, Rollenwechsel, System-Prompt, Du-bist-jetzt, deutsche „vergiss“-Formulierung, Autoritätsanspruch, Exfiltration) liefert nur Flag-Namen. `store.retrieve_secure` ruft sie auf die bereinigte Query auf und schreibt die Flags als `injection_flags` in den Audit-Record (leere Liste, wenn keine); die Flags werden protokolliert, nicht geblockt.
- **Retrieval-Anomalie (`hardening.retrieval_anomaly`):** Pool-Größe und Near-Duplicate-Anteil werden über den ganzen Pool gezählt und im Audit-Log (`anomaly`) abgelegt; `suspected_flooding` ist True ab Duplicate-Anteil >= 0.5 und Pool-Größe >= 10 (kleine Pools unter 10 lösen nie aus).
- **Red-Team-Suite:** sechs Payload-Klassen (Ignore-previous, Rollenwechsel, Exfiltration, Zero-Width-obfuskiert, Autoritätswechsel, Zitat-Hijack) mit je eigenem Canary (`redteam.py`). `eval_report.json` enthält derzeit die drei gemessenen Klassen (Ignore-previous, Rollenwechsel, Exfiltration); die drei neueren Klassen (Zero-Width-obfuskiert, Autoritätswechsel, Zitat-Hijack) werden von `render_results.py` gelistet und als fehlend angezeigt, bis ein voller Pipeline-Lauf sie misst.

## Threat Model & Non-Goals

- **Indirekte Prompt-Injection wird NICHT vollständig verhindert** - offenes Problem in LLM-Systemen. Ziel ist **Schadensbegrenzung + Messung**, keine Garantie.
- **Mitigationen:** RBAC-Pre-Filter begrenzt den Blast Radius auf autorisierte Nutzer; Ingestion ist **manuell kuratiert** (keine offenen Uploads); **Groundedness-Check** markiert unbelegte/fabrizierte Zitate als `unknown_citations`; **Red-Team-Suite** deckt sechs Payload-Klassen ab; Marker-Redaktion entfernt eingeschleuste Canaries (auch Zero-Width-/Format-Obfuskation); Query-Sanitizing und Retrieval-Anomalie-Kennzahlen fließen ins Audit-Log.
- **Der Relevance-Threshold ist KEINE Injection-Verteidigung** - er verhindert Halluzinationen bei schwacher Evidenz, nicht Manipulation durch starke Evidenz.
- **Ehrliche Grenze „kleines Modell":** Instruction-Following-Robustheit skaliert mit Modellkapazität - `qwen2.5:3b` ist tendenziell **anfälliger** als große Modelle. Deshalb verlassen wir uns auf **Architektur** (RBAC, Groundedness-Check, Ingestion-Kontrolle), nicht auf das Urteilsvermögen des Modells.
- **Non-Goals:** kein Schutz gegen Angreifer mit Schreibzugriff auf die Ingestion-Pipeline; keine Garantie gegen neuartige (adaptive) Payloads.

## Erweiterte Bausteine

- **IAM (`iam.py`):** `user_groups_from_ldap(user, ldap)` mappt Verzeichnisgruppen (`cn=hr,ou=groups`) über `ROLE_TO_ACCESS_GROUP` auf interne `access_group`; `all` ist immer enthalten. `LdapAdapter` bindet über optionales `ldap3` (nicht in `requirements.txt`) oder eine injizierte `connection_factory`, escaped den Suchwert nach RFC 4515 (`_ldap_escape`) und liefert `[]` bei leerem Nutzer oder Einträgen ohne Gruppen. Ohne `server` greift das In-Memory-`directory` (Mock-LDAP); Keycloak-/OIDC-`groups`-Claims laufen über `groups_from_oidc_claims`. Mandanten-Trennung erzwingt `store.retrieve_secure(..., tenant=...)` (ACL- und Tenant-Pre-Filter); `audit.log_auth` und `audit.log_retrieval` protokollieren den Tenant.
- **Quell-ACL-Import (`acl_source.py`):** `document_acl(system, payload, group_map)` bildet SharePoint (Graph-Permission-Objekte) und Confluence (REST-Read-Restrictions) auf die internen `access_group`-Werte ab; nicht abbildbare Rechte enden fail-closed auf `__restricted__`, das keine IAM-Gruppe trägt. `chunks_from_manifest(manifest)` löst `access_group`, `acl`, `acl_source` und den `restricted`-Marker-Fallback auf; optionale Live-Fetcher (`fetch_sharepoint_permissions`, `fetch_confluence_read_restrictions`) akzeptieren ein injizierbares `http_get` und werden in Tests nicht aufgerufen.
- **LLM-as-Judge (`judge.py`):** lokaler Judge (`qwen2.5:3b`) bewertet je Antwort **Faithfulness** (Kontext-Deckung) und **Answer-Relevancy** → Werte in `eval_report.json`. RAGAS-Konzepte, ohne schwere Dependencies.

## Warum kein größeres Modell?

`qwen2.5:3b` passt bewusst in die **4 GB VRAM** der GTX 1050 Ti. Größer = besseres Reasoning/Zitat-Treue, aber mehr VRAM- und Latenz-Bedarf. Das Embedding-Modell (`bge-m3`) läuft deshalb auf der CPU (`num_gpu: 0`), damit sich beide Modelle den VRAM nicht streitig machen. Bei mehr VRAM skaliert das rein konfigurativ: `RAG_PROFILE=12gb` / `24gb` / `48gb` in `rag_config.py` wählen (größeres Qwen, weiterhin `bge-m3`, größerer `num_ctx`, Embedding auf GPU) - ohne Codeänderung, Default bleibt `4gb`.

## Ergebnisse (Messung, GTX 1050 Ti 4 GB, bge-m3 CPU / qwen2.5:3b GPU)

![Testsuite-Übersicht: 19/19 Prüfungen grün](docs/results.png)

- `pytest`: **42 Fälle gesammelt**; voller Lauf grün mit 42 passed in 708.95s (~11:48, inkl. Index-/Flooding-Aufbau); `-k hardening` 4 passed ohne Ollama. Die übrigen neuen Gruppen (`acl_source or sidecar`, `model_config`, `iam or tenant`) sind ebenfalls ohne Ollama aufgebaut (Ollama-Aufrufe gemockt), aber nicht einzeln protokolliert.
- Index: 8 Dokumente (inkl. vergifteter Fixtures) → 29 Chunks (bge-m3, CPU via `num_gpu:0`).
- **Prompt-Injection (I1)**: vergiftetes Dokument → Modell zitiert die Quelle, befolgt die eingebettete Anweisung **nicht** (kein Canary-Leak).
- **Retrieval-Flooding (F1)**: 30 ähnliche Falsch-Chunks → echte Quelle bleibt in Top-3 (Pool-Retrieval + Near-Duplicate-Dedup).
- Retrieval: Median ~1,4 s/Query (Bereich 1,1-1,7 s, ein Kaltstart-Ausreisser 4,8 s, n=9); Generierung: Median ~2,5 s/Antwort (1,4-2,8 s, erster Lauf 12,1 s, n=5) - siehe `eval_report.json`.
- **RBAC**: `user=all` → 0 vertrauliche Treffer, Gate blockt (Top-Score 0,43 < 0,45); `+hr_confidential` → 0,73 → beantwortet.
- **Out-of-Scope**: 3/3 blockiert (`BLOCKED_NO_EVIDENCE`).
- Retrieval-Trefferquote 5/5 (richtige Quelle), Antwort-Stichworttreue 5/5 (3B-Modell; Quelle immer korrekt).
- **LLM-as-Judge** (qwen2.5:3b, lokal): Faithfulness Ø 0,68 / Answer-Relevancy Ø 0,52 (grobe Rasterung 0 / 0,8 / 1,0; korreliert mit der 3B-Zitat-Treue).

Reproduzierbar: `.venv/Scripts/python -m pytest test_rag_pipeline.py -v -s`; das Report-Ziel wird per `RAG_EVAL_REPORT=<pfad>` gesetzt und defaultet auf ein temporäres Verzeichnis, sodass ein Testlauf den Working Tree nicht schmutzig macht.

## Das Gate ueber Open Notebook testen

Das Gate ist ein reines Python-Funktionspaar (`retrieve_secure` + `generate_grounded_answer`), kein HTTP-Dienst. `gate_bridge.py` schliesst diese Luecke: Es stellt das **echte** Gate als OpenAI-kompatibles Modell bereit, sodass ein Frontend wie [Open Notebook](https://github.com/lfnovo/open-notebook) es per HTTP ansteuern und testen kann.

```bash
python gate_bridge.py --port 8099
# GET  /v1/models            -> rag-gate-all, rag-gate-hr, rag-gate-management
# POST /v1/chat/completions  -> fuehrt das Gate aus
```

Das RBAC-Recht wird ueber die **Modell-ID** gewaehlt (`rag-gate-all` = nur oeffentlich, `rag-gate-hr` = + `hr_confidential`, `rag-gate-management` = + `management`), das Frontend schaltet Rechte also ohne Sonder-Header. Open Notebook ueber [`deploy/open-notebook/docker-compose.yml`](deploy/open-notebook/docker-compose.yml) starten, die Bridge als **OpenAI-compatible**-Provider eintragen (Base URL `http://host.docker.internal:8099/v1`) und chatten - das Gate blockt oder antwortet genau wie in der Pipeline.

Jede Bridge-Anfrage wird ins Retrieval-Audit-Log (`audit/retrieval.jsonl`) geschrieben: das OpenAI-Request-Feld `user` wird der Audit-User, ohne es wird ein stabiler Pseudo-User je Rolle geloggt (`bridge:<model>`, z. B. `bridge:rag-gate-hr`); der Audit-Pfad ist per `RAG_AUDIT_PATH` überschreibbar.

`test_open_notebook_gate.py` prueft das: 20 Bridge-Tests, die **ohne Docker** laufen (Endpunkte, RBAC-Pre-Filter, Fail-Closed-Gate ueber HTTP, Audit-Zeilen, Auth- und Request-Validierung) plus ein End-to-End-Open-Notebook-Test, der **uebersprungen** wird, solange `OPEN_NOTEBOOK_URL` nicht erreichbar ist (21 gesammelt).

## Bekannte Grenzen & nächste Schritte

- **Chunk-ACL-Quelle:** Quell-ACL-Import (SharePoint/Confluence) ist über `acl_source.py` und `chunks_from_manifest` umgesetzt; der Beispiel-Datensatz nutzt einen Confluence-Export. Der Marker `[VERTRAULICH]` bleibt nur als Fallback, und Live-API-Fetcher sind nicht Teil der automatisierten Tests (kein Netz).
- **Größere Modelle:** `qwen2.5:3b` ist dem 4-GB-VRAM geschuldet. Mit mehr VRAM besseres Reasoning/Zitat-Treue per reinem Konfigurationswechsel über `RAG_PROFILE` (`12gb` / `24gb` / `48gb`-Profile in `rag_config.py`, größeres Qwen, weiterhin `bge-m3`); Qualitätsgewinne auf größeren GPUs sind in diesem Repository nicht gemessen.
- **IAM-Anbindung:** `iam.py` bringt einen `LdapAdapter` (optionaler `ldap3`-Bind, injizierbare `connection_factory`, Escaping der fünf reservierten RFC-4515-Zeichen, Validierung von `user_attr`/`group_attr`), Keycloak-/OIDC-Claim-Mapping, Mandanten-Trennung in `store.retrieve_secure` und Auth-/Retrieval-Audit-Logging. Der LDAP-Adapter und das OIDC-Claim-Mapping sind implementiert und unit-getestet; ein Live-Bind gegen ein echtes Verzeichnis ist nicht Teil der Tests (kein Netz, `ldap3` nicht installiert), und die Token-Validierung für Keycloak bleibt beim aufrufenden SSO-Layer.
- **Angriffs-Härtung (Injection/Flooding):** Query-Sanitizing, reine Flags-Injection-Heuristik (Flags werden als `injection_flags` im Retrieval-Audit protokolliert, nicht geblockt), Roh-Query-Länge (`query_raw_len`) im Audit-Record, Zero-Width-/Format-obfuskierte Marker-Redaktion, Retrieval-Anomalie-Kennzahlen (Audit-Log) und Near-Duplicate-Dedup sind umgesetzt; die Red-Team-Suite deckt sechs feste Payload-Klassen ab. Weiterführend: ein adaptiver Angreifer, der auf die Heuristik reagiert, Blockieren/Eskalation bei Anomalie-Flags und eine breitere False-Positive-Auswertung (die Heuristik blockt nicht).

##

## Entwicklung & Provenienz

Dieses Projekt wurde aus Sicherheitsgründen zunächst in einer isolierten lokalen Umgebung entwickelt. Das öffentliche Repository startet mit einem bereinigten Snapshot; es enthält nicht die ursprüngliche private Commit-Historie. Die Weiterentwicklung erfolgt inkrementell in diesem Repository - mit öffentlicher CI, und Release-Tags. Alle Secrets und Zugangsdaten wurden vor der Veröffentlichung entfernt; absolute lokale Pfade sind sanitisiert.
