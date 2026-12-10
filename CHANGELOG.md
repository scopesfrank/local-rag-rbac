# Changelog

All notable changes to this project are documented in this file. The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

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
