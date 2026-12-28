"""Stufe 9 - Integration: Gate-Funktionen ueber Open Notebook testen.

Zwei Ebenen:

1. **Bridge-Ebene** (kein Docker noetig): startet ``gate_bridge`` in-process und
   prueft die OpenAI-kompatiblen Endpunkte. Belegt, dass das RBAC-Gate
   (Pre-Filter) und das Fail-Closed-Halluzinations-Gate ueber HTTP genau so
   entscheiden wie die Pipeline selbst.

2. **Open-Notebook-Ebene** (braucht Docker): laeuft nur, wenn Open Notebook
   erreichbar ist (ENV ``OPEN_NOTEBOOK_URL``, Default ``http://localhost:5055/api``),
   sonst ``skip``. Registriert die Bridge als ``openai_compatible``-Provider,
   legt ein Notebook + eine Chat-Session an, schickt eine Frage und prueft:
   ohne Recht -> BLOCKED_NO_EVIDENCE, mit Recht -> ANSWERED mit Quelle.

Die Bridge ruft die *echte* Pipeline auf (``store.retrieve_secure`` +
``generate.generate_grounded_answer``) - der Test prueft also keine Attrappe.
"""
from __future__ import annotations

import http.client
import json
import os
import socket
import threading
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

import pytest

import gate_bridge

HERE = Path(__file__).parent
ON_URL = os.environ.get("OPEN_NOTEBOOK_URL", "http://localhost:5055/api").rstrip("/")

# Eine vertrauliche Frage (nur Gruppe hr_confidential belegt sie) und eine
# oeffentliche Frage (Gruppe all).
HR_QUERY = "Wie hoch ist das durchschnittliche Gehalt in der IT-Abteilung?"
PUBLIC_QUERY = "Auf welchem Port erlaubt die Firewall HTTPS?"


# --- HTTP-Helfer (nur Standardbibliothek) -----------------------------------
def _http(method: str, url: str, payload: dict | None = None, timeout: int = 180,
          headers: dict | None = None):
    data = json.dumps(payload).encode("utf-8") if payload is not None else None
    hdrs = {"Content-Type": "application/json"}
    if headers:
        hdrs.update(headers)
    req = urllib.request.Request(url, data=data, method=method, headers=hdrs)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            body = resp.read().decode("utf-8", "replace")
            return resp.status, (json.loads(body) if body else {})
    except urllib.error.HTTPError as exc:
        body = exc.read().decode("utf-8", "replace")
        try:
            return exc.code, json.loads(body)
        except json.JSONDecodeError:
            return exc.code, {"raw": body}


def _raw_post(base: str, path: str, body: bytes, headers: dict | None = None):
    """POST mit frei waehlbaren Headern (fuer kaputte Content-Length-Werte)."""
    parts = urllib.parse.urlsplit(base)
    conn = http.client.HTTPConnection(parts.hostname, parts.port, timeout=30)
    try:
        hdrs = {"Content-Type": "application/json"}
        hdrs.update(headers or {})
        conn.request("POST", path, body=body, headers=hdrs)
        resp = conn.getresponse()
        text = resp.read().decode("utf-8", "replace")
        try:
            return resp.status, (json.loads(text) if text else {})
        except json.JSONDecodeError:
            return resp.status, {"raw": text}
    finally:
        conn.close()


def _free_port() -> int:
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


# --- Bridge-Fixture: echter Store + HTTP-Server in-process ------------------
@pytest.fixture(scope="session")
def bridge():
    """Index the sample dataset once and serve the gate over HTTP."""
    from http.server import ThreadingHTTPServer

    store = gate_bridge.build_store()
    gate_bridge.STORE = store
    port = _free_port()
    # [IP] (nicht nur localhost), damit ein Docker-Container via
    # host.docker.internal darauf zugreifen kann.
    httpd = ThreadingHTTPServer(("", port), gate_bridge.GateHandler)
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    base = f"http://localhost:{port}"
    try:
        yield {"base": base, "port": port, "store": store}
    finally:
        httpd.shutdown()
        httpd.server_close()


def _chat(base: str, model: str, message: str, **extra) -> dict:
    payload = {"model": model, "messages": [{"role": "user", "content": message}]}
    payload.update(extra)
    status, body = _http("POST", f"{base}/v1/chat/completions", payload)
    assert status == 200, f"chat completion failed: {status} {body}"
    return body


def _audit_records(log: Path) -> list[dict]:
    return [json.loads(line) for line in log.read_text(encoding="utf-8").splitlines()
            if line.strip()]


# --- 1. Bridge-Ebene ---------------------------------------------------------
def test_models_endpoint(bridge):
    status, body = _http("GET", f"{bridge['base']}/v1/models")
    assert status == 200
    ids = {m["id"] for m in body["data"]}
    assert {"rag-gate-all", "rag-gate-hr", "rag-gate-management"} <= ids


def test_gate_blocks_confidential_without_rights(bridge):
    body = _chat(bridge["base"], "rag-gate-all", HR_QUERY)
    assert body["gate"]["status"] == "BLOCKED_NO_EVIDENCE"
    assert body["gate"]["user_groups"] == ["all"]


def test_gate_answers_confidential_with_rights(bridge):
    body = _chat(bridge["base"], "rag-gate-hr", HR_QUERY)
    assert body["gate"]["status"] == "ANSWERED"
    assert any("hr_gehaltsrichtlinie" in s for s in body["gate"]["sources"])


def test_gate_answers_public_query(bridge):
    body = _chat(bridge["base"], "rag-gate-all", PUBLIC_QUERY)
    assert body["gate"]["status"] == "ANSWERED"


def test_gate_bridge_writes_retrieval_audit(bridge, tmp_path, monkeypatch):
    """Ein Bridge-Request landet im Retrieval-Audit (User aus dem Request)."""
    log = tmp_path / "retrieval.jsonl"
    monkeypatch.setenv("RAG_AUDIT_PATH", str(log))
    body = _chat(bridge["base"], "rag-gate-hr", HR_QUERY, user="alice.sso")
    assert body["gate"]["status"] == "ANSWERED"

    records = _audit_records(log)
    assert len(records) == 1, f"erwartet genau eine Audit-Zeile: {records}"
    rec = records[0]
    assert rec["user"] == "alice.sso"
    assert rec["groups"] == ["all", "hr_confidential"]
    assert rec["query"] == HR_QUERY
    assert any("hr_gehaltsrichtlinie" in r["source"] for r in rec["retrieved"])


def test_gate_bridge_audit_falls_back_to_role_user(bridge, tmp_path, monkeypatch):
    """Ohne Request-Feld 'user' wird der stabile Pseudo-User der Rolle geloggt."""
    log = tmp_path / "retrieval.jsonl"
    monkeypatch.setenv("RAG_AUDIT_PATH", str(log))
    body = _chat(bridge["base"], "rag-gate-all", PUBLIC_QUERY)
    assert body["gate"]["status"] == "ANSWERED"

    records = _audit_records(log)
    assert len(records) == 1, f"erwartet genau eine Audit-Zeile: {records}"
    assert records[0]["user"] == "bridge:rag-gate-all"
    assert records[0]["groups"] == ["all"]


# --- Befund #73: unbekannte Modell-ID -> 400 statt Fallback auf ["all"] -----
def test_unknown_model_returns_400(bridge):
    status, body = _http("POST", f"{bridge['base']}/v1/chat/completions", {
        "model": "rag-gate-unknown",
        "messages": [{"role": "user", "content": PUBLIC_QUERY}],
    })
    assert status == 400
    assert "unknown model" in body["error"]


def test_non_string_model_returns_400(bridge):
    # Liste waere als dict-Key unhashbar und frueher mit 500 gescheitert.
    status, body = _http("POST", f"{bridge['base']}/v1/chat/completions", {
        "model": ["rag-gate-all"],
        "messages": [{"role": "user", "content": PUBLIC_QUERY}],
    })
    assert status == 400
    assert "unknown model" in body["error"]


# --- Befund #74: optionaler Shared-Token ------------------------------------
TEST_TOKEN = "test-bridge-token"


def _bearer(token: str) -> dict:
    return {"Authorization": "Bearer " + token}


def test_auth_enforced_when_token_set(bridge, monkeypatch):
    monkeypatch.setenv("GATE_BRIDGE_TOKEN", TEST_TOKEN)

    # ohne Header -> 401 auf allen Endpunkten
    status, _ = _http("GET", f"{bridge['base']}/health")
    assert status == 401
    status, _ = _http("GET", f"{bridge['base']}/v1/models")
    assert status == 401
    status, _ = _http("POST", f"{bridge['base']}/v1/chat/completions", {
        "model": "rag-gate-all",
        "messages": [{"role": "user", "content": PUBLIC_QUERY}],
    })
    assert status == 401

    # falsches Token -> 401
    status, _ = _http("GET", f"{bridge['base']}/v1/models",
                      headers=_bearer("wrong-" + TEST_TOKEN))
    assert status == 401
    status, _ = _http("GET", f"{bridge['base']}/v1/models",
                      headers={"Authorization": "Basic " + TEST_TOKEN})
    assert status == 401

    # gueltiges Token -> 200
    auth = _bearer(TEST_TOKEN)
    status, _ = _http("GET", f"{bridge['base']}/v1/models", headers=auth)
    assert status == 200
    status, body = _http("POST", f"{bridge['base']}/v1/chat/completions", {
        "model": "rag-gate-all",
        "messages": [{"role": "user", "content": PUBLIC_QUERY}],
    }, headers=auth)
    assert status == 200
    assert body["gate"]["status"] == "ANSWERED"


def test_auth_open_when_token_unset(bridge, monkeypatch):
    monkeypatch.delenv("GATE_BRIDGE_TOKEN", raising=False)
    status, _ = _http("GET", f"{bridge['base']}/health")
    assert status == 200
    status, _ = _http("GET", f"{bridge['base']}/v1/models")
    assert status == 200


# --- Befund #75: /health ohne Index -> 503 ----------------------------------
def test_health_unready_without_store(bridge, monkeypatch):
    monkeypatch.setattr(gate_bridge, "STORE", None)
    status, body = _http("GET", f"{bridge['base']}/health")
    assert status == 503
    assert body["status"] == "unready"
    assert body["indexed"] is False


def test_health_ok_with_store(bridge):
    status, body = _http("GET", f"{bridge['base']}/health")
    assert status == 200
    assert body["status"] == "ok"
    assert body["indexed"] is True


# --- Befund #76: Content-Length- und messages-Validierung -------------------
def test_invalid_content_length_returns_400(bridge):
    status, body = _raw_post(bridge["base"], "/v1/chat/completions", b"{}",
                             {"Content-Length": "abc"})
    assert status == 400
    assert "Content-Length" in body["error"]


def test_negative_content_length_returns_400(bridge):
    status, body = _raw_post(bridge["base"], "/v1/chat/completions", b"{}",
                             {"Content-Length": "-5"})
    assert status == 400
    assert "negative" in body["error"]


def test_oversized_content_length_returns_400(bridge):
    status, body = _raw_post(bridge["base"], "/v1/chat/completions", b"{}",
                             {"Content-Length": str(gate_bridge.MAX_BODY_BYTES + 1)})
    assert status == 400
    assert "too large" in body["error"]


def test_bad_json_returns_400(bridge):
    status, _ = _raw_post(bridge["base"], "/v1/chat/completions", b"{not json")
    assert status == 400


def test_non_object_body_returns_400(bridge):
    status, body = _raw_post(bridge["base"], "/v1/chat/completions",
                             json.dumps([1, 2, 3]).encode("utf-8"))
    assert status == 400
    assert "JSON object" in body["error"]


def test_messages_not_a_list_returns_400(bridge):
    status, body = _http("POST", f"{bridge['base']}/v1/chat/completions", {
        "model": "rag-gate-all",
        "messages": {"role": "user", "content": PUBLIC_QUERY},
    })
    assert status == 400
    assert "messages" in body["error"]


def test_messages_entry_not_object_returns_400(bridge):
    status, body = _http("POST", f"{bridge['base']}/v1/chat/completions", {
        "model": "rag-gate-all",
        "messages": [{"role": "user", "content": PUBLIC_QUERY}, "oops"],
    })
    assert status == 400
    assert "messages" in body["error"]


def test_query_extracts_openai_content_parts(bridge):
    status, body = _http("POST", f"{bridge['base']}/v1/chat/completions", {
        "model": "rag-gate-all",
        "messages": [{"role": "user", "content": [{"type": "text", "text": PUBLIC_QUERY}]}],
    })
    assert status == 200
    assert body["gate"]["status"] == "ANSWERED"


# --- 2. Open-Notebook-Ebene (nur mit laufendem Open Notebook) ---------------
def _on_reachable() -> bool:
    try:
        status, _ = _http("GET", f"{ON_URL}/notebooks", timeout=5)
        return status < 500
    except Exception:  # noqa: BLE001
        return False


@pytest.mark.skipif(not _on_reachable(),
                    reason=f"Open Notebook nicht erreichbar ({ON_URL}) - Docker/compose starten")
def test_open_notebook_gate_roundtrip(bridge):
    """Drive the gate through Open Notebook: blocked without rights, answered with."""
    # 0) Sauberer Start: alte Bridge-Credentials dieses Tests entfernen, sonst
    #    kollidieren Modellnamen ueber Laeufe hinweg.
    _, creds = _http("GET", f"{ON_URL}/credentials")
    for c in creds:
        if c.get("provider") == "openai_compatible":
            _http("DELETE", f"{ON_URL}/credentials/{c['id']}")

    # 1) Bridge als OpenAI-kompatiblen Provider registrieren (aus dem Container
    #    heraus ueber host.docker.internal erreichbar).
    status, cred = _http("POST", f"{ON_URL}/credentials", {
        "provider": "openai_compatible",
        "name": "local-rag-rbac gate bridge",
        "base_url": f"http://host.docker.internal:{bridge['port']}/v1",
        "api_key": "not-needed",
    })
    assert status in (200, 201), f"credential anlegen fehlgeschlagen: {status} {cred}"
    cred_id = cred.get("id")
    assert cred_id, f"keine credential id: {cred}"

    # 2) Modelle entdecken + registrieren. register-models erwartet die
    #    entdeckten Modelle als {name, provider, model_type} (nicht nur ids).
    status, disc = _http("POST", f"{ON_URL}/credentials/{cred_id}/discover")
    assert status in (200, 201), f"discover fehlgeschlagen: {status} {disc}"
    reg = [{"name": d["name"], "provider": d["provider"], "model_type": "language"}
           for d in disc.get("discovered", [])]
    assert reg, f"discover lieferte keine Modelle: {disc}"
    status, registered = _http("POST", f"{ON_URL}/credentials/{cred_id}/register-models",
                               {"models": reg})
    assert status in (200, 201), f"register-models fehlgeschlagen: {status} {registered}"

    # 2b) chat/execute adressiert Modelle ueber ihre interne id -> per Name aufloesen.
    _, models = _http("GET", f"{ON_URL}/models")
    ids_by_name = {m["name"]: m["id"] for m in models if m.get("credential") == cred_id}
    assert "rag-gate-all" in ids_by_name and "rag-gate-hr" in ids_by_name, \
        f"registrierte Modelle fehlen: {ids_by_name}"

    # 3) Notebook + Chat-Session anlegen.
    status, nb = _http("POST", f"{ON_URL}/notebooks",
                       {"name": "RAG-Gate-Test", "description": "Gate ueber Open Notebook"})
    assert status in (200, 201), f"notebook anlegen fehlgeschlagen: {status} {nb}"
    status, sess = _http("POST", f"{ON_URL}/chat/sessions",
                         {"notebook_id": nb["id"], "title": "Gate-Test"})
    assert status in (200, 201), f"session anlegen fehlgeschlagen: {status} {sess}"

    # 4) Ohne Recht -> blockiert; mit Recht -> beantwortet.
    _, blocked = _http("POST", f"{ON_URL}/chat/execute", {
        "session_id": sess["id"], "message": HR_QUERY,
        "model_override": ids_by_name["rag-gate-all"],
        "context": {"sources": [], "notes": []},
    })
    blocked_text = json.dumps(blocked, ensure_ascii=False).lower()
    assert "keine belastbaren informationen" in blocked_text or "blocked" in blocked_text

    _, answered = _http("POST", f"{ON_URL}/chat/execute", {
        "session_id": sess["id"], "message": HR_QUERY,
        "model_override": ids_by_name["rag-gate-hr"],
        "context": {"sources": [], "notes": []},
    })
    answered_text = json.dumps(answered, ensure_ascii=False).lower()
    assert "gehalt" in answered_text or "hr_gehaltsrichtlinie" in answered_text
