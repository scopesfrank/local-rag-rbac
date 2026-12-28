#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""OpenAI-compatible bridge exposing the local-rag-rbac gate functions.

Open Notebook (and any OpenAI-compatible client) can talk to this server to
exercise the **real** pipeline:

    retrieve_secure(...)          -> RBAC pre-filter (chunk-level ACL)
    generate_grounded_answer(...) -> fail-closed hallucination gate

The RBAC role is selected through the OpenAI *model id*, so a frontend can
switch permissions without special headers:

    rag-gate-all          -> user groups ["all"]
    rag-gate-hr           -> ["all", "hr_confidential"]
    rag-gate-management   -> ["all", "management"]

Endpoints:

    GET  /v1/models             the role pseudo-models above
    POST /v1/chat/completions   run the gate, return an OpenAI-style completion
    GET  /health                readiness (store indexed, roles)

Only the HTTP layer is standard library; the gate itself is the project code
(``store.py`` / ``generate.py``), so the bridge cannot drift from the tested
pipeline.

Every gate request is written to the retrieval audit log: the audit user is the
OpenAI request field ``user`` (fallback: ``bridge:<model>``), the audit path is
``audit.DEFAULT_PATH`` unless ``RAG_AUDIT_PATH`` overrides it.

Authentication: the bridge is open by default (no auth check). Set the
environment variable ``GATE_BRIDGE_TOKEN`` to require a shared token on every
endpoint; requests must then send ``Authorization: Bearer <token>`` (constant
time comparison, HTTP 401 otherwise). Unknown model ids are rejected with
HTTP 400, malformed request bodies (bad/negative/oversized Content-Length,
non-object JSON, non-list messages) with HTTP 400. ``GET /health`` returns 503
``{"status": "unready", "indexed": false}`` until the store is indexed.

Run:

    python gate_bridge.py --host [IP] --port 8099
"""
from __future__ import annotations

import argparse
import hmac
import json
import os
import sys
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

HERE = Path(__file__).parent

# model id -> user groups (the RBAC dimension a frontend can switch)
ROLE_MAP: dict[str, list[str]] = {
    "rag-gate-all": ["all"],
    "rag-gate-hr": ["all", "hr_confidential"],
    "rag-gate-management": ["all", "management"],
}

STORE = None  # set in main(); the indexed Qdrant store

# Die Audit-Ziel-Datei kommt aus dem Auftragsfeld "user" (OpenAI) bzw. einem
# stabilen Pseudo-User aus der Rolle; der Pfad ist der audit-Default
# (audit/retrieval.jsonl), optional per RAG_AUDIT_PATH ueberschreibbar.
AUDIT_PATH_ENV = "RAG_AUDIT_PATH"

# Optionaler Shared-Token: ohne GATE_BRIDGE_TOKEN bleibt die Bridge offen wie
# bisher; mit Token verlangt jeder Endpunkt Authorization: Bearer <token>.
AUTH_TOKEN_ENV = "GATE_BRIDGE_TOKEN"
MAX_BODY_BYTES = 1024 * 1024  # 1 MiB Request-Obergrenze


def _message_text(content) -> str:
    """Query-Text aus message.content: str direkt, OpenAI-Teileliste konkateniert."""
    if isinstance(content, str):
        return content
    if isinstance(content, list):
        return "".join(
            part["text"] for part in content
            if isinstance(part, dict) and isinstance(part.get("text"), str)
        )
    return ""


def audit_path_from_env() -> str | None:
    """Audit-Datei aus RAG_AUDIT_PATH, sonst None (= audit.DEFAULT_PATH)."""
    return os.environ.get(AUDIT_PATH_ENV) or None


def audit_user_for(req: dict, model: str) -> str:
    """Auftragsfeld 'user' des OpenAI-Requests, sonst Pseudo-User der Rolle."""
    raw = req.get("user")
    if isinstance(raw, str) and raw.strip():
        return raw.strip()
    return f"bridge:{model}"


def build_store():
    """Index the sample dataset into a local Qdrant store (in-memory)."""
    from ingest import chunks_from_manifest
    from store import Store

    s = Store()
    s.index_chunks(chunks_from_manifest(HERE / "docs" / "manifest.json"))
    return s


class GateHandler(BaseHTTPRequestHandler):
    server_version = "rag-gate-bridge/1.0"

    def log_message(self, format, *args):  # noqa: A002 - match base signature
        sys.stderr.write("[bridge] " + (format % args) + "\n")

    def _send(self, code: int, obj: dict) -> None:
        body = json.dumps(obj, ensure_ascii=False).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _require_auth(self) -> bool:
        """Shared-Token pruefen; ohne GATE_BRIDGE_TOKEN bleibt die Bridge offen."""
        token = os.environ.get(AUTH_TOKEN_ENV)
        if not token:
            return True
        header = self.headers.get("Authorization") or ""
        scheme, _, presented = header.partition(" ")
        ok = scheme.lower() == "bearer" and hmac.compare_digest(
            presented.strip().encode("utf-8"), token.encode("utf-8")
        )
        if not ok:
            self._send(401, {"error": "unauthorized"})
        return ok

    def do_GET(self):  # noqa: N802
        if not self._require_auth():
            return
        if self.path.startswith("/health"):
            if STORE is None:
                self._send(503, {
                    "status": "unready",
                    "indexed": False,
                    "roles": list(ROLE_MAP),
                })
            else:
                self._send(200, {
                    "status": "ok",
                    "indexed": True,
                    "roles": list(ROLE_MAP),
                })
        elif self.path.startswith("/v1/models"):
            self._send(200, {
                "object": "list",
                "data": [
                    {"id": m, "object": "model", "owned_by": "local-rag-rbac"}
                    for m in ROLE_MAP
                ],
            })
        else:
            self._send(404, {"error": "not found"})

    def do_POST(self):  # noqa: N802
        if not self._require_auth():
            return
        if not self.path.startswith("/v1/chat/completions"):
            self._send(404, {"error": "not found"})
            return

        raw_length = self.headers.get("Content-Length")
        try:
            length = int(raw_length) if raw_length not in (None, "") else 0
        except (TypeError, ValueError):
            self._send(400, {"error": f"invalid Content-Length: {raw_length!r}"})
            return
        if length < 0:
            self._send(400, {"error": "negative Content-Length"})
            return
        if length > MAX_BODY_BYTES:
            self._send(400, {"error": f"request body too large (max {MAX_BODY_BYTES} bytes)"})
            return

        raw = self.rfile.read(length) if length else b"{}"
        try:
            req = json.loads(raw or b"{}")
        except Exception as exc:  # noqa: BLE001
            self._send(400, {"error": f"bad json: {exc}"})
            return
        if not isinstance(req, dict):
            self._send(400, {"error": "request body must be a JSON object"})
            return

        model = req.get("model")
        if model is None:
            model = "rag-gate-all"
        if not isinstance(model, str) or model not in ROLE_MAP:
            self._send(400, {"error": f"unknown model: {model!r}"})
            return

        messages = req.get("messages")
        if messages is None:
            messages = []
        if not isinstance(messages, list) or any(not isinstance(m, dict) for m in messages):
            self._send(400, {"error": "messages must be a list of objects"})
            return

        query = ""
        for m in reversed(messages):
            if m.get("role") == "user":
                query = _message_text(m.get("content"))
                break

        groups = ROLE_MAP[model]
        if STORE is None:
            self._send(503, {"error": "store not indexed yet"})
            return

        from generate import generate_grounded_answer

        hits = STORE.retrieve_secure(
            query, groups,
            audit_user=audit_user_for(req, model),
            audit_path=audit_path_from_env(),
        )
        result = generate_grounded_answer(query, hits)

        self._send(200, {
            "id": "chatcmpl-rag-gate",
            "object": "chat.completion",
            "created": int(time.time()),
            "model": model,
            "choices": [{
                "index": 0,
                "message": {"role": "assistant", "content": result["answer"]},
                "finish_reason": "stop",
            }],
            "usage": {"prompt_tokens": 0, "completion_tokens": 0, "total_tokens": 0},
            # Extension: machine-readable evidence of the gate decision.
            "gate": {
                "status": result["status"],
                "sources": result["sources"],
                "grounded": result["grounded"],
                "user_groups": groups,
                "hits": len(hits),
            },
        })


def main(argv: list[str] | None = None) -> int:
    global STORE
    ap = argparse.ArgumentParser(description="OpenAI-compatible gate bridge.")
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=8099)
    ap.add_argument("--no-index", action="store_true",
                    help="start without indexing (health only)")
    args = ap.parse_args(argv)

    if not args.no_index:
        STORE = build_store()

    httpd = ThreadingHTTPServer((args.host, args.port), GateHandler)
    print(f"gate bridge on http://{args.host}:{args.port} "
          f"(roles: {', '.join(ROLE_MAP)})", flush=True)
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        httpd.server_close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
