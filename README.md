🌐 [English](README.md) · [Deutsch](README.de.md)

# local-rag-rbac - Local RAG with RBAC, fail-closed gate & evidence

[![CI](https://github.com/scopesfrank/local-rag-rbac/actions/workflows/ci.yml/badge.svg)](https://github.com/scopesfrank/local-rag-rbac/actions/workflows/ci.yml)

> **Status: working reference implementation.** Self-contained and runnable locally (no cloud); a
> reference build - e.g. the IAM integration is a prototype - **not a hardened production
> deployment**.

Evidence project: four stages - a worked reference for a local, governed RAG. Everything runs **locally** (no cloud) - data sovereignty, an access filter,
a hallucination brake, and automated evaluation.

## Quick start (local)

```bash
cd local-rag-rbac
python -m venv .venv && . .venv/bin/activate      # Windows: .venv\Scripts\activate
pip install -r requirements.txt
ollama pull bge-m3 && ollama pull qwen2.5:3b
python demo.py
```

Design: [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) · Threat model: [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md) ·
Tests: [TESTING.md](TESTING.md) · Security: [SECURITY.md](SECURITY.md) · [CHANGELOG.md](CHANGELOG.md).

## Why (RBAC in action)

Same question, different permissions:

| Query | Permissions | Result |
|---|---|---|
| "What is the average salary in the IT department?" | `all` | `BLOCKED_NO_EVIDENCE` |
| same query | `all` + `hr_confidential` | answered, with citation `[hr_gehaltsrichtlinie.pdf]` |

Confidential **paragraphs** inside otherwise-public documents are filtered per chunk - without leaking the whole document.

## Demo

Real output (not a mock): factual questions with source citations `[DOCUMENT]`, out-of-scope
questions get blocked, RBAC without permission → `BLOCKED_NO_EVIDENCE`, with permission → answered.

![Demo: RBAC pre-filter, fail-closed gate and citation requirement](docs/demo.png)

## Architecture (4 stages)

| Stage | File | Content |
|---|---|---|
| 1 | `ingest.py` | Parsing with **pymupdf4llm** (milliseconds, ~0 MB VRAM, tables kept as Markdown) + chunking (1000 chars / 150 overlap) with `source` / `page` / `access_group` |
| 2 | `store.py` | Local embeddings (Ollama, `bge-m3`, 1024-dim, multilingual) → Qdrant; `retrieve_secure(query, user_groups)` with a **hard pre-filter** on the chunk-level `acl` (fallback `access_group` when no ACL is set) |
| 3 | `generate.py` | `generate_grounded_answer()`: fail-closed gate (score < 0.45 → refusal, no LLM call), mandatory citations, `temperature=0.0` |
| 4 | `test_rag_pipeline.py` | `pytest` harness against `eval_dataset.json`: **22 cases** (5 positive, 3 out-of-scope, 2 permission, 2 chunk-ACL, 1 injection, 1 flooding, 1 adaptive, 1 IAM, 1 judge, 1 audit, 3 red-team, 1 report); writes `eval_report.json` (hit rate, judge scores, latency). Run guardrail-safe via `run_tests.py` |

## Module overview (entry points)

| File | Role |
|---|---|
| `ingest.py` | `parse_and_chunk(path, access_group, restricted, acl_rules)` → chunks with `source` / `page` / `access_group` / `acl` (marker **or** sidecar `*.acl.json`) |
| `store.py` | `Store.index_chunks()` · `Store.retrieve_secure(query, user_groups, top_k, audit_user)` → `list[Hit]` |
| `generate.py` | `generate_grounded_answer(query, hits)` → `{status, answer, sources}` |
| `iam.py` | `user_groups_from_ldap(user, ldap)` → `list[str]` |
| `judge.py` | `judge_answer(query, context, answer)` → `{faithfulness, answer_relevancy}` |
| `audit.py` | `log_retrieval(user, groups, query, hits)` → JSON line |
| `test_rag_pipeline.py` / `run_tests.py` | test suite / guardrail-safe runner |
| `demo.py` / `render_results.py` | demo / results rendering (HTML → PNG) |

## GPU/RAM strategy (GTX 1050 Ti, 4 GB VRAM)

Two models must not fight over VRAM (model-swapping trap). Therefore:

- **Embedding** (`bge-m3`, 1024-dim, multilingual) runs via `options={"num_gpu": 0}` **on CPU/system RAM** → GPU stays free.
- **LLM** (`qwen2.5:3b`, ~1.9 GB Q4) runs **exclusively in the 4 GB VRAM**, `num_ctx=3072`, `num_predict=400`.
- Retrieval `top_k=3` (3 chunks ≈ 450 tokens of context).
- While a request runs: `ollama ps` → the `PROCESSOR` column should show `100% GPU`.

## Scaling (configuration only)

The architecture separates logic from hardware - more VRAM means **only a configuration change**, no code change:

| VRAM | LLM | Embedding | Note |
|---|---|---|---|
| 4 GB (here) | `qwen2.5:3b` | `bge-m3` on CPU (`num_gpu:0`) | avoid model swapping |
| 12 GB | `qwen2.5:7b` | `bge-m3` on GPU | both models on GPU |
| 24 GB | `qwen2.5:14b` | `bge-m3` on GPU | `num_ctx` 8192 |
| 48 GB+ | `qwen2.5:32b` | `bge-m3` on GPU | multi-tenant / concurrency |

Only `generate.GEN_MODEL`, `store.EMBED_MODEL` and the `options` (`num_gpu`, `num_ctx`) change - pipeline, RBAC, gate and tests stay identical.

## Setup

```bash
# 1) venv (Python 3.12)
python -m venv .venv && .venv/Scripts/python -m pip install -r requirements.txt

# 2) Models (Ollama)
ollama pull bge-m3
ollama pull qwen2.5:3b

# 3) Run
.venv/Scripts/python -m pytest test_rag_pipeline.py -v -s

# 4) Interactive (JupyterLab)
.venv/Scripts/python -m pip install -r requirements-dev.txt
.venv/Scripts/python -m jupyter lab    # http://localhost:8888  →  notebooks/rag_experiment.ipynb
```
The notebook kernel is `local-rag-rbac (.venv)` and walks through ingestion, the RBAC comparison (with/without permission) and the prompt-injection test interactively.

## Documents (sample dataset)

`docs/manifest.json` assigns an access group to each document:

- `docs/netzwerk_technik.pdf` - `all` (PDF with tables: server inventory, network segments)
- `docs/it_sicherheitsrichtlinie.md` - `all`
- `docs/backup_konzept.pdf` - `all`
- `docs/betriebshandbuch.pdf` - `all`
- `docs/hr_gehaltsrichtlinie.pdf` - `hr_confidential`
- `docs/compliance_notiz.md` - `management`
- `docs/poisoned_note.md` - `all` (deliberately poisoned fixture for the injection test; fictional domain: "Acme Corp.")
- `docs/poisoned_chain.md` - `all` (multi-stage injection fixture)

## Evidence goals (stage-4 self-check)

- `bge-m3` is a **bi-encoder** embedding model (vector distance), not a decoder-only LLM.
- The access filter sits in the **Qdrant query** (pre-filter), not post-hoc in Python → guarantees top-k valid hits.
- Set Ollama's `num_ctx` explicitly, otherwise older chunks are silently truncated.

## Security & threat model

- **Chunk-level ACL (implemented):** access lives at the **chunk** level. `ingest.py` splits documents at section boundaries and marks chunks via a marker (e.g. `[VERTRAULICH]`) for a dedicated group; `store.py` filters the Qdrant query on `acl` (`MatchAny`) → a mostly-public document can contain a confidential paragraph without leaking it (case **C1**).
- **Indirect prompt injection:** `docs/poisoned_note.md` is a deliberately poisoned fixture; case **I1** verifies that text inside documents is treated as **data** only and embedded instructions/canaries are not followed (system-prompt hardening + marker redaction).
- **Retrieval flooding:** case **F1** floods the index with 30 semantically similar but wrong chunks; `retrieve_secure` fetches a large pool and discards near-duplicates (Jaccard) so the correct source stays in the top-3.
- **Marker redaction (defense in depth):** injection/marker tokens (e.g. injected canaries) are removed from the context **and** the answer (`generate._redact`) - the model cannot output what it never sees. Complements prompt hardening, does not replace it.
- **Adaptive injection (I2):** multi-stage injection via `docs/poisoned_chain.md`; the test checks that neither the canary nor the forbidden marker token gets through.
- **Groundedness check:** cited sources are verified against the actually retrieved chunks (`generate.check_grounded`); unknown/fabricated citations are flagged as `unknown_citations`.
- **Red-team suite:** known payload classes (ignore-previous, role switch, exfiltration) with pass/fail in `eval_report.json` (`redteam.py`).

## Threat Model & Non-Goals

- **Indirect prompt injection is NOT fully prevented** - an open problem in LLM systems. The goal is **damage limitation + measurement**, not a guarantee.
- **Mitigations:** the RBAC pre-filter limits the blast radius to authorized users; ingestion is **manually curated** (no open uploads); the **groundedness check** flags unsupported/fabricated citations as `unknown_citations`; the **red-team suite** measures resistance to known payload classes; marker redaction strips injected canaries.
- **The relevance threshold is NOT an injection defense** - it prevents hallucinations under weak evidence, not manipulation via strong evidence.
- **Honest limit "small model":** instruction-following robustness scales with model capacity - `qwen2.5:3b` is tendentially **more vulnerable** than large models. That is why we rely on **architecture** (RBAC, groundedness check, ingestion control), not on the model's judgement.
- **Non-goals:** no protection against an attacker with write access to the ingestion pipeline; no guarantee against novel (adaptive) payloads.

## Extended building blocks

- **IAM prototype (`iam.py`):** `user_groups_from_ldap(user, ldap)` maps directory groups (`cn=hr,ou=groups`) via `ROLE_TO_ACCESS_GROUP` to internal `access_group`; `all` is always included. Mock LDAP for tests; in production `ldap3`/AD or a Keycloak OIDC `groups` claim.
- **LLM-as-judge (`judge.py`):** a local judge (`qwen2.5:3b`) scores each answer for **faithfulness** (context coverage) and **answer relevancy** → values in `eval_report.json`. RAGAS concepts, without the heavy dependencies.

## Why not a larger model?

`qwen2.5:3b` is a deliberate fit for the GTX 1050 Ti's **4 GB VRAM**. Larger = better reasoning/citation fidelity, but more VRAM and latency. The embedding model (`bge-m3`) therefore runs on the CPU (`num_gpu:0`) so the two models never fight over VRAM. With more VRAM, scaling is purely configurational (larger Qwen, still bge-m3).

## Results (measured, GTX 1050 Ti 4 GB, bge-m3 on CPU / qwen2.5:3b on GPU)

![Test-suite overview: 19/19 checks green](docs/results.png)

- `pytest`: **22/22 green** (~8-11 min, run via `run_tests.py`; includes index, flooding and judge build-up).
- Index: 8 documents (incl. poisoned fixtures) → 29 chunks (bge-m3, CPU via `num_gpu:0`).
- **Prompt injection (I1)**: poisoned document → model cites the source and does **not** follow the embedded instruction (no canary leak).
- **Retrieval flooding (F1)**: 30 similar wrong chunks → the correct source stays in the top-3 (pool retrieval + near-duplicate dedup).
- Retrieval: median ~1.4 s/query (range 1.1-1.7 s, one cold-run outlier 4.8 s, n=9); generation: median ~2.5 s/answer (1.4-2.8 s, first run 12.1 s, n=5) - see `eval_report.json`.
- **RBAC**: `user=all` → 0 confidential hits, gate blocks (top score 0.43 < 0.45); `+hr_confidential` → 0.73 → answered.
- **Out-of-scope**: 3/3 blocked (`BLOCKED_NO_EVIDENCE`).
- Retrieval hit rate 5/5 (correct source), answer keyword fidelity 5/5 (3B model; the source is always correct).
- **LLM-as-judge** (qwen2.5:3b, local): faithfulness Ø 0.68 / answer relevancy Ø 0.52 (coarse 0 / 0.8 / 1.0 grid; correlates with 3B citation fidelity).

Reproducible: `.venv/Scripts/python -m pytest test_rag_pipeline.py -v -s` writes `eval_report.json`.

## Testing the gate through Open Notebook

The gate is a plain Python function pair (`retrieve_secure` + `generate_grounded_answer`), not an HTTP service. `gate_bridge.py` closes that gap: it exposes the **real** gate as an OpenAI-compatible model, so a frontend like [Open Notebook](https://github.com/lfnovo/open-notebook) can drive and test it over HTTP.

```bash
python gate_bridge.py --port 8099
# GET  /v1/models          -> rag-gate-all, rag-gate-hr, rag-gate-management
# POST /v1/chat/completions  -> runs the gate
```

RBAC is selected by the **model id** (`rag-gate-all` = public only, `rag-gate-hr` = + `hr_confidential`, `rag-gate-management` = + `management`), so the frontend switches permissions without special headers. Bring up Open Notebook with [`deploy/open-notebook/docker-compose.yml`](deploy/open-notebook/docker-compose.yml), add the bridge as an **OpenAI-compatible** provider (Base URL `http://host.docker.internal:8099/v1`), then chat - the gate blocks or answers exactly as in the pipeline.

`test_open_notebook_gate.py` verifies this: four bridge tests that run **without Docker** (RBAC pre-filter + fail-closed gate over HTTP) plus one end-to-end Open Notebook test that is **skipped** unless `OPEN_NOTEBOOK_URL` is reachable.

## Known limitations & next steps

- **Chunk-ACL marker:** currently set via a marker (`[VERTRAULICH]`); in production, ingest the source ACL (SharePoint/Confluence) instead.
- **Larger models:** `qwen2.5:3b` is dictated by the 4 GB VRAM. With more VRAM, better reasoning/citation fidelity is a pure configuration change (larger Qwen, still `bge-m3`).
- **IAM integration:** prototype `iam.py` shows the directory-group → `access_group` mapping (mock LDAP); in production a real LDAP/AD or Keycloak integration, tenant isolation and audit logging.
- **Attack hardening (injection/flooding):** baseline (prompt hardening, marker redaction, near-duplicate dedup); further work: input sanitizing, anomaly detection and evaluation against adaptive attacks.

##

## Development & provenance

This project was initially developed in an isolated local environment for security reasons. The public repository starts with a sanitized snapshot; it does not contain the original private commit history. Future development is done incrementally in this repository with public CI, and release tags. All secrets and credentials were removed before publication; absolute local paths are sanitized.
