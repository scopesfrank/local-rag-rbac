# Architecture

A local Retrieval-Augmented-Generation pipeline with role-based access control applied
**before** retrieval, and a fail-closed grounding gate.

## Pipeline stages

1. **Ingest** (`ingest.py`): read source documents (PDF via `pymupdf4llm`), split into chunks,
   attach an ACL marker to each chunk.
2. **Store** (`store.py`): embed chunks with a local model (`bge-m3` via Ollama) and keep them
   in a local vector store. Retrieval is the security-critical step.
3. **Retrieve** (`store.retrieve_secure`): filter by the caller's access group **first**, then
   rank by similarity - the RBAC pre-filter. Unauthorized chunks are never returned.
4. **Generate** (`generate.generate_grounded_answer`): answer strictly from the retrieved
   chunks, with citations. If evidence is missing, the gate blocks the answer.
5. **Gate / bridge** (`gate_bridge.py`): expose the pipeline over an OpenAI-compatible HTTP API
   (used to plug into Open Notebook). Decisions are `ANSWERED` or `BLOCKED_NO_EVIDENCE`.
6. **Evaluation** (`eval_dataset.json`, `judge.py`, `redteam.py`, `audit.py`): measure grounding
   and probe injections/flooding.

## Why "pre-filter" matters

Checking permissions *after* retrieval and then asking the model to ignore data is unreliable -
the model has already seen the content. Filtering at retrieval time means a caller without
clearance never receives the chunk at all.

## Components

- `store.py`, `retrieve` path - vector store + RBAC pre-filter.
- `generate.py` - grounded generation with citations.
- `gate_bridge.py` - HTTP bridge (OpenAI-compatible).
- `iam.py` - directory-group -> access-group mapping (mock LDAP prototype).
- `demo.py` / `render_results.py` - reproducible demo output.
