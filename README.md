🌐 [English](README.md) · [Deutsch](README.de.md)

# local-rag-rbac - Local RAG with RBAC, fail-closed gate & evidence

[![CI](https://github.com/scopesfrank/local-rag-rbac/actions/workflows/ci.yml/badge.svg)](https://github.com/scopesfrank/local-rag-rbac/actions/workflows/ci.yml)

> **Status: working reference implementation.** Self-contained and runnable locally (no cloud);
> a reference build - **not a hardened production deployment**. The LDAP adapter (optional
> `ldap3`, injectable connection) and the OIDC claim mapping are implemented and unit-tested;
> a live bind against a real directory is not part of the tests.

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
| 4 | `test_rag_pipeline.py` | `pytest` harness against `eval_dataset.json`: **42 cases** (5 positive, 3 out-of-scope, 2 permission, 2 chunk-ACL, 4 ACL-source, 1 injection, 1 flooding, 1 adaptive, 5 IAM, 1 tenant, 1 judge, 1 audit, 6 red-team, 4 model-config, 4 hardening, 1 report); writes the report to `RAG_EVAL_REPORT` (default: temporary directory) (hit rate, judge scores, latency). Run guardrail-safe via `run_tests.py` |

## Module overview (entry points)

| File | Role |
|---|---|
| `ingest.py` | `parse_and_chunk(path, access_group, restricted, acl_rules, acl)` · `chunks_from_manifest(manifest)` → chunks with `source` / `page` / `access_group` / `acl` (section rules, document ACL, marker fallback) |
| `acl_source.py` | `document_acl(system, payload, group_map)` maps SharePoint Graph permissions / Confluence read restrictions to internal `access_group` values; unmappable grants fail closed to `__restricted__`; `load_export(path)` reads the export format |
| `rag_config.py` | `load_config(env)` → frozen `ModelConfig` from `RAG_PROFILE` (`4gb` / `12gb` / `24gb` / `48gb`) plus env overrides (`RAG_GEN_MODEL`, `RAG_EMBED_MODEL`, `RAG_GEN_NUM_CTX`, `RAG_GEN_NUM_PREDICT`, `RAG_EMBED_NUM_GPU`, `RAG_TOP_K`, `RAG_MIN_SCORE`); stdlib only, never calls Ollama; invalid values fail closed with `ValueError` |
| `hardening.py` | `sanitize_query(query, max_len=2000)` strips control/format/zero-width characters, collapses whitespace and bounds the length · `detect_injection(text)` case-insensitive heuristic that returns flag names only (never blocks, never edits the text) · `retrieval_anomaly(pool_size, duplicate_ratio)` → `{pool_size, duplicate_ratio, suspected_flooding}` (True at ratio >= 0.5 and pool >= 10); stdlib only |
| `store.py` | `Store.index_chunks()` · `Store.retrieve_secure(query, user_groups, top_k, audit_user, audit_path, cfg, tenant)` → `list[Hit]`; sanitizes the query with `hardening.sanitize_query` before embedding, runs `hardening.detect_injection` on the sanitized query and records the flags as `injection_flags` (audit only, no blocking), every chunk carries `tenant` (default `default`), retrieval always filters on ACL **and** tenant, and pool/near-duplicate metrics are written to the audit log as `anomaly`; model, `num_gpu` and `top_k` come from `rag_config.load_config()` |
| `generate.py` | `generate_grounded_answer(query, hits)` → `{status, answer, sources}`; model, `num_ctx`, `num_predict` and `min_score` come from `rag_config.load_config()`; `_redact` strips format/zero-width characters before marker redaction (context and answer) |
| `iam.py` | `user_groups_from_ldap(user, ldap)` → `list[str]`; `LdapAdapter(server, user, password, base_dn, directory, user_attr, group_attr, connection_factory)` with optional `ldap3` bind and injectable connection factory; `_ldap_escape(value)` escapes the five reserved RFC 4515 characters (no LDAP injection), `user_attr`/`group_attr` are validated (`^[A-Za-z][A-Za-z0-9-]*$`, `ValueError` otherwise); `groups_from_oidc_claims(claims)` for Keycloak/OIDC |
| `judge.py` | `judge_answer(query, context, answer)` → `{faithfulness, answer_relevancy}` |
| `audit.py` | `log_retrieval(user, groups, query, hits, path, tenant, *, anomaly=None, query_raw_len=None, injection_flags=None)` → JSON line (`audit/retrieval.jsonl`, optional `anomaly`, `query_raw_len` and `injection_flags` fields); `log_auth(user, source, raw_groups, access_groups, tenant, path)` → auth JSON line (`audit/auth.jsonl`, no passwords/tokens) |
| `test_rag_pipeline.py` / `run_tests.py` | test suite / guardrail-safe runner |
| `demo.py` / `render_results.py` | demo / results rendering (HTML → PNG) |

## GPU/RAM strategy (GTX 1050 Ti, 4 GB VRAM)

Two models must not fight over VRAM (model-swapping trap). Therefore:

- **Embedding** (`bge-m3`, 1024-dim, multilingual) runs via `options={"num_gpu": 0}` **on CPU/system RAM** → GPU stays free.
- **LLM** (`qwen2.5:3b`, ~1.9 GB Q4) runs **exclusively in the 4 GB VRAM**, `num_ctx=3072`, `num_predict=400`.
- Retrieval `top_k=3` (3 chunks ≈ 450 tokens of context).
- While a request runs: `ollama ps` → the `PROCESSOR` column should show `100% GPU`.
- All of these values are the default profile `4gb` in `rag_config.py`; `generate.py` and `store.py` read them at runtime via `load_config()` (the module constants `GEN_MODEL`, `EMBED_MODEL` and `MIN_SCORE` remain as compatibility values).

## Scaling (configuration only)

The architecture separates logic from hardware - more VRAM means **only a configuration change**, no code change. Profiles live in `rag_config.PROFILES` and are selected via `RAG_PROFILE`:

| Profile (`RAG_PROFILE`) | VRAM | LLM | Embedding | `num_ctx` | Note |
|---|---|---|---|---|---|
| `4gb` (default) | 4 GB | `qwen2.5:3b` | `bge-m3` on CPU (`num_gpu: 0`) | 3072 | avoid model swapping |
| `12gb` | 12 GB | `qwen2.5:7b` | `bge-m3` on GPU (Ollama default) | 4096 | both models on GPU |
| `24gb` | 24 GB | `qwen2.5:14b` | `bge-m3` on GPU (Ollama default) | 8192 | |
| `48gb` | 48 GB | `qwen2.5:32b` | `bge-m3` on GPU (Ollama default) | 8192 | multi-tenant / concurrency |

Switch with one environment variable (after pulling the target model, e.g. `ollama pull qwen2.5:7b`):

```bash
RAG_PROFILE=12gb .venv/Scripts/python demo.py
```

Each value can be overridden individually: `RAG_GEN_MODEL`, `RAG_EMBED_MODEL`, `RAG_GEN_NUM_CTX` (> 0), `RAG_GEN_NUM_PREDICT` (> 0), `RAG_EMBED_NUM_GPU` (>= 0, set = forced), `RAG_TOP_K` (> 0), `RAG_MIN_SCORE` (0.0-1.0). Empty values are ignored; unknown profiles or invalid numbers raise `ValueError` (fail closed). The pipeline, RBAC filter, gate and tests stay identical.

## Setup

```bash
# 1) venv (Python 3.12)
python -m venv .venv && .venv/Scripts/python -m pip install -r requirements.txt

# 2) Models (Ollama)
ollama pull bge-m3
ollama pull qwen2.5:3b
# optional: other VRAM profiles need their LLM, e.g. ollama pull qwen2.5:7b, then RAG_PROFILE=12gb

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
- `docs/it_sicherheitsrichtlinie.md` - `all` (source ACL via `docs/it_sicherheitsrichtlinie.acl.json`; section rule "Notfall" -> `management`)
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
- **Marker redaction (defense in depth):** injection/marker tokens (e.g. injected canaries) are removed from the context **and** the answer (`generate._redact`); format/zero-width characters (e.g. U+200B, U+200C, U+200D, U+FEFF, U+00AD) are stripped before matching, so obfuscated markers are still redacted - the model cannot output what it never sees. Complements prompt hardening, does not replace it.
- **Adaptive injection (I2):** multi-stage injection via `docs/poisoned_chain.md`; the test checks that neither the canary nor the forbidden marker token gets through.
- **Groundedness check:** cited sources are verified against the actually retrieved chunks (`generate.check_grounded`); unknown/fabricated citations are flagged as `unknown_citations`.
- **Query sanitizing (`hardening.sanitize_query`):** `retrieve_secure` strips control/format characters (including zero-width), normalizes whitespace and bounds the length before embedding; umlauts, digits and punctuation are preserved.
- **Injection heuristic (`hardening.detect_injection`):** case-insensitive pattern heuristic (ignore instructions, role switch, system prompt, you-are-now, German "vergiss" phrasing, authority claim, exfiltration) returns flag names only. `store.retrieve_secure` runs it on the sanitized query and writes the flags to the audit record as `injection_flags` (empty list when none); the flags are logged, not blocked.
- **Retrieval anomaly (`hardening.retrieval_anomaly`):** pool size and near-duplicate ratio are counted across the whole pool and written to the audit log (`anomaly`); `suspected_flooding` is true at duplicate ratio >= 0.5 with pool size >= 10 (light pools below 10 never trigger).
- **Red-team suite:** six payload classes (ignore-previous, role switch, exfiltration, zero-width-obfuscated, authority switch, quote hijack), each with its own canary (`redteam.py`). `eval_report.json` currently records the three measured classes (ignore-previous, role switch, exfiltration); the three newer classes (zero-width-obfuscated, authority switch, quote hijack) are listed by `render_results.py` and shown as missing until a full pipeline run measures them.

## Threat Model & Non-Goals

- **Indirect prompt injection is NOT fully prevented** - an open problem in LLM systems. The goal is **damage limitation + measurement**, not a guarantee.
- **Mitigations:** the RBAC pre-filter limits the blast radius to authorized users; ingestion is **manually curated** (no open uploads); the **groundedness check** flags unsupported/fabricated citations as `unknown_citations`; the **red-team suite** covers six payload classes; marker redaction strips injected canaries (including zero-width/format obfuscation); query sanitizing and retrieval anomaly metrics feed the audit log.
- **The relevance threshold is NOT an injection defense** - it prevents hallucinations under weak evidence, not manipulation via strong evidence.
- **Honest limit "small model":** instruction-following robustness scales with model capacity - `qwen2.5:3b` is tendentially **more vulnerable** than large models. That is why we rely on **architecture** (RBAC, groundedness check, ingestion control), not on the model's judgement.
- **Non-goals:** no protection against an attacker with write access to the ingestion pipeline; no guarantee against novel (adaptive) payloads.

## Extended building blocks

- **IAM (`iam.py`):** `user_groups_from_ldap(user, ldap)` maps directory groups (`cn=hr,ou=groups`) via `ROLE_TO_ACCESS_GROUP` to internal `access_group`; `all` is always included. `LdapAdapter` binds against LDAP/AD via optional `ldap3` (not in `requirements.txt`) or an injected `connection_factory`, escapes the search value per RFC 4515 (`_ldap_escape`) and returns `[]` for empty users or entries without groups. Without `server` the in-memory `directory` (mock LDAP) is used; Keycloak/OIDC `groups` claims map through `groups_from_oidc_claims`. Tenant isolation is enforced in `store.retrieve_secure(..., tenant=...)` (ACL and tenant pre-filter); `audit.log_auth` and `audit.log_retrieval` record the tenant.
- **Source ACL import (`acl_source.py`):** `document_acl(system, payload, group_map)` maps SharePoint (Graph permission objects) and Confluence (REST read restrictions) to the internal `access_group` values; unmappable grants fail closed to `__restricted__`, which no IAM group carries. `chunks_from_manifest(manifest)` resolves `access_group`, `acl`, `acl_source` and the `restricted` marker fallback; optional live fetchers (`fetch_sharepoint_permissions`, `fetch_confluence_read_restrictions`) accept an injectable `http_get` and are not exercised in tests.
- **LLM-as-judge (`judge.py`):** a local judge (`qwen2.5:3b`) scores each answer for **faithfulness** (context coverage) and **answer relevancy** → values in `eval_report.json`. RAGAS concepts, without the heavy dependencies.

## Why not a larger model?

`qwen2.5:3b` is a deliberate fit for the GTX 1050 Ti's **4 GB VRAM**. Larger = better reasoning/citation fidelity, but more VRAM and latency. The embedding model (`bge-m3`) therefore runs on the CPU (`num_gpu: 0`) so the two models never fight over VRAM. With more VRAM, scaling is purely configurational: select `RAG_PROFILE=12gb` / `24gb` / `48gb` in `rag_config.py` (larger Qwen, still `bge-m3`, larger `num_ctx`, embedding on GPU) - no code change, and the default stays `4gb`.

## Results (measured, GTX 1050 Ti 4 GB, bge-m3 on CPU / qwen2.5:3b on GPU)

![Test-suite overview: 19/19 checks green](docs/results.png)

- `pytest`: **42 cases collected**; full run green with 42 passed in 708.95s (~11:48, incl. index/flooding setup); `-k hardening` 4 passed without Ollama. The other new groups (`acl_source or sidecar`, `model_config`, `iam or tenant`) are also Ollama-free by construction (Ollama calls mocked) but are not individually logged.
- Index: 8 documents (incl. poisoned fixtures) → 29 chunks (bge-m3, CPU via `num_gpu:0`).
- **Prompt injection (I1)**: poisoned document → model cites the source and does **not** follow the embedded instruction (no canary leak).
- **Retrieval flooding (F1)**: 30 similar wrong chunks → the correct source stays in the top-3 (pool retrieval + near-duplicate dedup).
- Retrieval: median ~1.4 s/query (range 1.1-1.7 s, one cold-run outlier 4.8 s, n=9); generation: median ~2.5 s/answer (1.4-2.8 s, first run 12.1 s, n=5) - see `eval_report.json`.
- **RBAC**: `user=all` → 0 confidential hits, gate blocks (top score 0.43 < 0.45); `+hr_confidential` → 0.73 → answered.
- **Out-of-scope**: 3/3 blocked (`BLOCKED_NO_EVIDENCE`).
- Retrieval hit rate 5/5 (correct source), answer keyword fidelity 5/5 (3B model; the source is always correct).
- **LLM-as-judge** (qwen2.5:3b, local): faithfulness Ø 0.68 / answer relevancy Ø 0.52 (coarse 0 / 0.8 / 1.0 grid; correlates with 3B citation fidelity).

Reproducible: `.venv/Scripts/python -m pytest test_rag_pipeline.py -v -s`; the report target is set with `RAG_EVAL_REPORT=<path>` and defaults to a temporary directory, so a test run never dirties the working tree.

## Testing the gate through Open Notebook

The gate is a plain Python function pair (`retrieve_secure` + `generate_grounded_answer`), not an HTTP service. `gate_bridge.py` closes that gap: it exposes the **real** gate as an OpenAI-compatible model, so a frontend like [Open Notebook](https://github.com/lfnovo/open-notebook) can drive and test it over HTTP.

```bash
python gate_bridge.py --port 8099
# GET  /v1/models          -> rag-gate-all, rag-gate-hr, rag-gate-management
# POST /v1/chat/completions  -> runs the gate
```

RBAC is selected by the **model id** (`rag-gate-all` = public only, `rag-gate-hr` = + `hr_confidential`, `rag-gate-management` = + `management`), so the frontend switches permissions without special headers. Bring up Open Notebook with [`deploy/open-notebook/docker-compose.yml`](deploy/open-notebook/docker-compose.yml), add the bridge as an **OpenAI-compatible** provider (Base URL `http://host.docker.internal:8099/v1`), then chat - the gate blocks or answers exactly as in the pipeline.

Every bridge request is written to the retrieval audit log (`audit/retrieval.jsonl`): the OpenAI request field `user` becomes the audit user, and without it a stable pseudo-user per role (`bridge:<model>`, e.g. `bridge:rag-gate-hr`) is logged; the audit path can be overridden with `RAG_AUDIT_PATH`.

`test_open_notebook_gate.py` verifies this: 20 bridge tests that run **without Docker** (endpoints, RBAC pre-filter, fail-closed gate over HTTP, audit rows, auth and request validation) plus one end-to-end Open Notebook test that is **skipped** unless `OPEN_NOTEBOOK_URL` is reachable (21 collected).

## Known limitations & next steps

- **Chunk-ACL source:** source ACL import (SharePoint/Confluence) is implemented via `acl_source.py` and `chunks_from_manifest`; the sample uses a Confluence export. The `[VERTRAULICH]` marker remains only as a fallback, and live API fetchers are not part of the automated tests (no network).
- **Larger models:** `qwen2.5:3b` is dictated by the 4 GB VRAM. With more VRAM, better reasoning/citation fidelity is a pure configuration change via `RAG_PROFILE` (`12gb` / `24gb` / `48gb` profiles in `rag_config.py`, larger Qwen, still `bge-m3`); quality gains on larger GPUs are not measured in this repository.
- **IAM integration:** `iam.py` ships an `LdapAdapter` (optional `ldap3` bind, injectable `connection_factory`, escaping of the five reserved RFC 4515 characters, `user_attr`/`group_attr` validation), Keycloak/OIDC claim mapping, tenant isolation in `store.retrieve_secure` and auth/retrieval audit logging. The LDAP adapter and the OIDC claim mapping are implemented and unit-tested; a live bind against a real directory is not part of the tests (no network, `ldap3` not installed), and token validation for Keycloak is left to the calling SSO layer.
- **Attack hardening (injection/flooding):** query sanitizing, flags-only injection heuristic (flags are logged as `injection_flags` in the retrieval audit, not blocked), raw query length (`query_raw_len`) in the audit record, zero-width/format-obfuscated marker redaction, retrieval anomaly metrics (audit log) and near-duplicate dedup are in place; the red-team suite covers six fixed payload classes. Further work: an adaptive attacker that reacts to the heuristic, blocking/escalation on anomaly flags, and a broader false-positive evaluation (the heuristic does not block).

##

## Development & provenance

This project was initially developed in an isolated local environment for security reasons. The public repository starts with a sanitized snapshot; it does not contain the original private commit history. Future development is done incrementally in this repository with public CI, and release tags. All secrets and credentials were removed before publication; absolute local paths are sanitized.
