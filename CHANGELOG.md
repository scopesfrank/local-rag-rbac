# Changelog

All notable changes to this project are documented in this file. The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added
- `gate_bridge.py`: requests through the OpenAI-compatible bridge are written to the retrieval
  audit log. `audit_user` is the OpenAI request field `user`, or a stable per-role pseudo-user
  (`bridge:<model>`, e.g. `bridge:rag-gate-hr`) when the field is absent; the audit path stays
  `audit.DEFAULT_PATH` unless the environment variable `RAG_AUDIT_PATH` overrides it. Unit tests
  `test_gate_bridge_writes_retrieval_audit` and `test_gate_bridge_audit_falls_back_to_role_user`
  prove the audit row (user, groups, query, retrieved) via a temporary audit path.
- `hardening.py` (stdlib only): `sanitize_query(query, max_len=2000)` removes control/format
  and zero-width characters, collapses whitespace and bounds the length; `detect_injection(text)`
  is a case-insensitive pattern heuristic that returns flag names only (never blocks);
  `retrieval_anomaly(pool_size, duplicate_ratio)` returns `{pool_size, duplicate_ratio,
  suspected_flooding}` (suspected at ratio >= 0.5 and pool >= 10).
- `store.retrieve_secure` sanitizes the query before embedding, runs `detect_injection` on the
  sanitized query and writes the flags to the retrieval audit (`injection_flags`, an empty list
  when none), counts pool/near-duplicate metrics across the whole pool and passes them to the
  retrieval audit log. `audit.log_retrieval` accepts the optional keyword-only `anomaly`,
  `injection_flags` and `query_raw_len` (raw query length next to the sanitized query) fields;
  existing calls stay compatible.
- `generate._redact` strips format/zero-width characters (e.g. U+200B, U+200C, U+200D,
  U+FEFF, U+00AD) before marker redaction, for context and answer.
- `redteam.py`: three more adaptive payload classes (`zero_width_obfuscated`,
  `authority_switch`, `quote_hijack`) with canaries `CANARY-RT-0004` to `CANARY-RT-0006`;
  `PAYLOADS` grows automatically and `test_redteam` covers them.
- Unit tests (no Ollama, no network): `test_hardening_sanitize_query`,
  `test_hardening_detect_injection`, `test_hardening_anomaly_audit`,
  `test_hardening_obfuscated_canary`.
- `rag_config.py`: stdlib-only configuration module with frozen `ModelConfig`, `PROFILES`
  (`4gb`, `12gb`, `24gb`, `48gb`) and `load_config(env)` for profile selection (`RAG_PROFILE`)
  plus env overrides (`RAG_GEN_MODEL`, `RAG_EMBED_MODEL`, `RAG_GEN_NUM_CTX`,
  `RAG_GEN_NUM_PREDICT`, `RAG_EMBED_NUM_GPU`, `RAG_TOP_K`, `RAG_MIN_SCORE`). Invalid values
  fail closed with `ValueError`; no Ollama call, no network. Default stays `4gb`
  (`qwen2.5:3b`, `bge-m3`, `num_ctx` 3072, `num_predict` 400, embedding `num_gpu` 0,
  `top_k` 3, `min_score` 0.45).
- Unit tests: `test_model_config_defaults`, `test_model_config_profiles`,
  `test_model_config_env_override`, `test_model_config_wired` (monkeypatched
  `ollama.chat` / `ollama.embeddings`, no network).
- `acl_source.py`: source ACL import for SharePoint (Graph permission objects) and Confluence
  (REST read restrictions), mapped to the internal `access_group` values. Unmappable
  permissions fail closed to `__restricted__` (no IAM group carries it), and so do Confluence
  restriction payloads with unrestricted-but-unparseable shape (e.g. only a non-zero `size`
  without a `results` list). Includes
  `document_acl`, `rules_from_sharepoint`, `rules_from_confluence`, `load_export` and optional
  live fetchers with an injectable `http_get` (stdlib only, no network in tests).
- `ingest.chunks_from_manifest(manifest)` resolves `access_group`, `acl`, `acl_source` and the
  `restricted` marker fallback; `parse_and_chunk` accepts a document-wide `acl` list. If that
  list contains `__restricted__` (alone or mixed with other groups), DENY wins and every chunk
  stays `[__restricted__]`.
- Sample dataset: `docs/it_sicherheitsrichtlinie.md` now uses a Confluence export
  (`docs/it_sicherheitsrichtlinie.acl.json`, section rule "Notfall" -> `management`).
- Unit tests: `test_acl_source_sharepoint`, `test_acl_source_confluence`,
  `test_acl_source_fail_closed`, `test_acl_source_manifest_loader`.
- `iam.py`: `LdapAdapter` with optional `ldap3` bind (not added to
  `requirements.txt`), injectable `connection_factory` (testable without ldap3/network),
  configurable `user_attr`/`group_attr` (validated against `^[A-Za-z][A-Za-z0-9-]*$`,
  `ValueError` otherwise), escaping of the five reserved RFC 4515 characters via `_ldap_escape`
  (no LDAP injection), `[]` for empty users or entries without groups, and a clear
  `RuntimeError` when `server` is set without `ldap3` or a factory. The LDAP adapter and the
  Keycloak/OIDC claim mapping are implemented and unit-tested; a live bind against a real
  directory is not part of the tests (no network, `ldap3` not installed). Mock directory
  fallback remains unchanged.
- `store.py`: tenant isolation - chunks carry `tenant` (default `default`), payload stores it,
  `retrieve_secure(..., tenant="default")` always filters on ACL **and** tenant, `Hit` carries
  `tenant`.
- `audit.py`: `log_auth(user, source, raw_groups, access_groups, tenant, path=None)` writes
  auth JSON lines to `audit/auth.jsonl` (no passwords/tokens); `log_retrieval` records
  `tenant` (default `default`).
- Unit tests: `test_iam_ldap_escape`, `test_iam_ldap_adapter_fake_connection`,
  `test_iam_ldap3_missing`, `test_iam_auth_audit`, `test_tenant_isolation`.

### Changed
- README (EN/DE) and `SECURITY.md` no longer list the gate-bridge audit as a known limitation;
  both READMEs document the bridge audit record (`user` field / `bridge:<model>` fallback) and
  the `RAG_AUDIT_PATH` override, and count six bridge tests.
- `generate.py` and `store.py` read model, context, GPU, `top_k` and `min_score` at runtime via
  `load_config()`; the module constants `GEN_MODEL`, `EMBED_MODEL` and `MIN_SCORE` remain as
  compatibility values, and existing two-argument calls behave identically under the default `4gb`
  profile.
- README (EN/DE), `docs/THREAT_MODEL.md`, `SECURITY.md` and `TESTING.md` document the attack
  hardening changes (sanitizing, injection heuristic, retrieval anomaly, obfuscated marker
  redaction, six red-team classes); test count updated to 42.
- README (EN/DE), `docs/ARCHITECTURE.md`, `docs/THREAT_MODEL.md`, `SECURITY.md` and `TESTING.md`
  document the IAM/tenant/audit changes.
- `gate_bridge.py` no longer hard-codes `top_k=3`; it uses the configured default, so `RAG_TOP_K`
  applies to the bridge path as well.
- `demo.py`, `gate_bridge.py` and `test_rag_pipeline.py` use the shared manifest loader
  instead of duplicated manifest loops.
- The `[VERTRAULICH]` marker remains available as a fallback, but is no longer the manifest
  path for the sample document.

## [0.1.0] - 2026-12-10
Initial public snapshot (sanitized). The repository does not contain the original private
commit history - see "Development & provenance" in the README.

### Added
- A **fully local** RAG pipeline (no cloud): ingestion, embeddings and generation run on-device.
- **RBAC pre-filter**: retrieval is filtered by the caller's access group *before* the model
  sees any chunk (chunks carry an ACL marker).
- **Fail-closed gate**: if required evidence is missing, the answer is blocked
  (`BLOCKED_NO_EVIDENCE`) instead of guessed; answers must carry citations.
- `gate_bridge.py` - an OpenAI-compatible HTTP bridge exposing the gate to tools like Open Notebook.
- An evaluation harness and an Open-Notebook integration test (`test_open_notebook_gate.py`).
