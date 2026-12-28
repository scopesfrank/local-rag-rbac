# Architecture

A local Retrieval-Augmented-Generation pipeline with role-based access control applied
**before** retrieval, and a fail-closed grounding gate.

## Pipeline stages

1. **Ingest** (`ingest.py`): read source documents (PDF via `pymupdf4llm`), split into chunks,
   attach a per-chunk ACL (`chunks_from_manifest` resolves `access_group`, a document `acl`
   from `acl_source.py`, section rules and the marker fallback).
2. **Store** (`store.py`): embed chunks with a local model (`bge-m3` via Ollama) and keep them
   in a local vector store. Retrieval is the security-critical step.
3. **Retrieve** (`store.retrieve_secure`): filter by the caller's access group and the
   requested `tenant` **first**, then rank by similarity - the RBAC and tenant pre-filter.
   Unauthorized or cross-tenant chunks are never returned.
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

- `store.py`, `retrieve` path - vector store + RBAC pre-filter; every chunk carries a
  `tenant` (default `default`) and `retrieve_secure(..., tenant="default")` always filters on
  both `acl` and `tenant`. `Hit` carries the `tenant`.
- `generate.py` - grounded generation with citations.
- `acl_source.py` - source ACL import (SharePoint Graph permissions / Confluence read
  restrictions) mapped to internal `access_group` values; unmappable grants fail closed to
  `__restricted__`. Optional live fetchers accept an injectable `http_get`.
- `ingest.py` - `parse_and_chunk(..., acl=...)` and `chunks_from_manifest(manifest)`.
- `gate_bridge.py` - HTTP bridge (OpenAI-compatible).
- `iam.py` - directory-group -> access-group mapping. `LdapAdapter` supports an optional
  `ldap3` bind (not in `requirements.txt`) or an injectable `connection_factory`, escapes the
  search value per RFC 4515 (`_ldap_escape`), and falls back to an in-memory directory without
  `server`. `groups_from_oidc_claims` handles Keycloak/OIDC `groups` claims.
- `audit.py` - JSON-line audit log: `log_retrieval` (ACL-filtered hits, includes `tenant`,
  default `audit/retrieval.jsonl`) and `log_auth` (auth events with raw/access groups and
  `tenant`, default `audit/auth.jsonl`, no passwords or tokens).
- `demo.py` / `render_results.py` - reproducible demo output.
