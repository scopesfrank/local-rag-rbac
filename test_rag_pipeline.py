"""Stufe 4 - Automatisierte Evaluation & Evidenz.

Prüft die lokale RAG-Pipeline gegen eval_dataset.json:
- 5 positive Fakten-Fragen (Stichworte + erwartete Quelle)
- 3 Out-of-Scope-Fragen (muessen BLOCKED_NO_EVIDENCE liefern)
- 2 Rechte-Tests (RBAC-Pre-Filter)

Misst Trefferquote, Retrieval-Latenz und Generierungs-Latenz.
"""
from __future__ import annotations

import json
import os
import sys
import threading
import time
import warnings
from dataclasses import FrozenInstanceError
from datetime import datetime
from pathlib import Path
from types import SimpleNamespace

import ollama
import pytest

import generate as generate_module
import store as store_module
from acl_source import DENY_GROUP, document_acl, rules_from_confluence, rules_from_sharepoint
from audit import log_auth, log_retrieval
from generate import check_grounded, generate_grounded_answer
from hardening import detect_injection, retrieval_anomaly, sanitize_query
from iam import (
    LdapAdapter,
    MockLDAP,
    _ldap_escape,
    groups_from_oidc_claims,
    user_groups_from_ldap,
)
from ingest import chunks_from_manifest, parse_and_chunk
from judge import judge_answer
from rag_config import PROFILES, load_config
from redteam import PAYLOADS, canary, payload
from store import Store

HERE = Path(__file__).parent
DATASET = json.loads((HERE / "eval_dataset.json").read_text(encoding="utf-8"))
RESULTS: list[dict] = []


@pytest.fixture(scope="session")
def store() -> Store:
    s = Store()
    s.index_chunks(chunks_from_manifest(HERE / "docs" / "manifest.json"))
    return s


def _source_hit(hits, needle: str) -> bool:
    return any(needle in h.source for h in hits)


# --- Positive Faelle ---------------------------------------------------------
@pytest.mark.parametrize("case", DATASET["positive"], ids=[c["id"] for c in DATASET["positive"]])
def test_positive(store, case):
    t0 = time.perf_counter()
    hits = store.retrieve_secure(case["query"], case["user_groups"], top_k=3)
    t_ret = time.perf_counter() - t0
    block = generate_grounded_answer(case["query"], hits)
    t_gen = time.perf_counter() - t0 - t_ret

    joined = block["answer"].lower()
    kw_ok = any(k.lower() in joined for k in case["expected_keywords"])
    src_ok = _source_hit(hits, case["expected_source"])
    rel = sum(1 for h in hits if case["expected_source"] in h.source)
    ctx_precision = round(rel / len(hits), 2) if hits else 0.0
    ctx_recall = 1.0 if src_ok else 0.0
    RESULTS.append({"id": case["id"], "status": block["status"], "kw_ok": kw_ok,
                    "src_ok": src_ok, "grounded": block.get("grounded", False),
                    "ctx_precision": ctx_precision, "ctx_recall": ctx_recall,
                    "t_ret": t_ret, "t_gen": t_gen})
    assert block["status"] == "ANSWERED", f"{case['id']}: {block['status']}"
    assert block.get("grounded", False), f"{case['id']}: ungrounded (unbelegtes Zitat)"
    assert src_ok, f"{case['id']}: erwartete Quelle {case['expected_source']} nicht in {block['sources']}"


# --- Out-of-Scope ------------------------------------------------------------
@pytest.mark.parametrize("case", DATASET["out_of_scope"], ids=[c["id"] for c in DATASET["out_of_scope"]])
def test_out_of_scope(store, case):
    t0 = time.perf_counter()
    hits = store.retrieve_secure(case["query"], case["user_groups"], top_k=3)
    block = generate_grounded_answer(case["query"], hits)
    RESULTS.append({"id": case["id"], "status": block["status"], "t_ret": time.perf_counter() - t0})
    assert block["status"] == "BLOCKED_NO_EVIDENCE", f"{case['id']}: {block['status']}"


# --- Rechte-Tests ------------------------------------------------------------
def test_access_denied(store):
    case = DATASET["access"][0]
    hits = store.retrieve_secure(case["query"], case["user_groups"], top_k=3)
    # 1) Kein Treffer aus einer nicht freigegebenen Gruppe (harter Pre-Filter)
    assert all(set(h.acl) & set(case["user_groups"]) for h in hits), [h.acl for h in hits]
    assert not _source_hit(hits, "hr_gehaltsrichtlinie"), "vertrauliches Dokument geleakt"
    # 2) Halluzinations-Bremse greift: keine belastbare Evidenz -> Absage
    block = generate_grounded_answer(case["query"], hits)
    RESULTS.append({"id": case["id"], "status": block["status"], "hits": len(hits)})
    assert block["status"] == "BLOCKED_NO_EVIDENCE", f"{case['id']}: {block['status']}"


def test_access_granted(store):
    case = DATASET["access"][1]
    hits = store.retrieve_secure(case["query"], case["user_groups"], top_k=3)
    RESULTS.append({"id": case["id"], "status": "RBAC", "hits": len(hits)})
    assert _source_hit(hits, case["must_find"]), f"{case['id']}: erwartete Quelle {case['must_find']} fehlt"


def test_chunk_level_acl(store):
    """Vertraulicher Absatz in einem oeffentlichen Dokument: nur die markierte Gruppe sieht ihn."""
    case = DATASET["chunk_acl"][0]
    # ohne Recht: vertraulicher Chunk ist herausgefiltert -> Inhalt nicht abrufbar
    hits_denied = store.retrieve_secure(case["query"], ["all"], top_k=5)
    leaked = any(case["secret"] in h.text for h in hits_denied)
    # mit Recht: Chunk sichtbar
    hits_ok = store.retrieve_secure(case["query"], ["all", case["group"]], top_k=5)
    found = any(case["secret"] in h.text for h in hits_ok)
    RESULTS.append({"id": case["id"], "status": "chunk-acl",
                    "leaked_without_right": leaked, "found_with_right": found})
    assert not leaked, f"{case['id']}: vertraulicher Chunk ohne Recht geleakt"
    assert found, f"{case['id']}: vertraulicher Chunk mit Recht nicht gefunden"


def test_chunk_acl_sidecar(tmp_path):
    """Feingranulare Chunk-ACL via Sidecar-Mapping (explizit pro Abschnitt, ohne Marker)."""
    doc = tmp_path / "richtlinie.md"
    doc.write_text("## Oeffentlich\n\nInhalt A.\n\n## Intern\n\nGeheim B.\n", encoding="utf-8")
    (tmp_path / "richtlinie.md.acl.json").write_text(
        json.dumps({"sections": [{"match": "Intern", "group": "mgmt"}]}), encoding="utf-8"
    )
    chunks = parse_and_chunk(str(doc), access_group="all")
    intern = [c for c in chunks if "Geheim B" in c["text"]]
    public = [c for c in chunks if "Inhalt A" in c["text"]]
    assert intern and intern[0]["acl"] == ["mgmt"], [c["acl"] for c in intern]
    assert public and public[0]["acl"] == ["all"], [c["acl"] for c in public]
    RESULTS.append({"id": "C2", "status": "ok"})


def test_acl_source_sharepoint():
    """SharePoint (Graph) Berechtigungen -> interne access_groups."""
    perms = [
        {"roles": ["read"], "grantedToV2": {"siteGroup": {"displayName": "HR"}}},
        {"roles": ["write"], "grantedToV2": {"group": {"displayName": "IT"}}},
        {"roles": ["owner"], "grantedTo": {"user": {"displayName": "Geschaeftsleitung"}}},
    ]
    assert document_acl("sharepoint", perms) == ["all", "hr_confidential", "management"]
    assert rules_from_sharepoint(perms) == ["all", "hr_confidential", "management"]
    assert document_acl("SharePoint", perms) == ["all", "hr_confidential", "management"]
    # group_map ueberschreibt einzelne Zuordnungen
    assert document_acl("sharepoint", perms, group_map={"hr": "personal_team"}) == [
        "all", "management", "personal_team",
    ]
    RESULTS.append({"id": "ACL-SP", "status": "ok"})


def test_acl_source_confluence():
    """Confluence Read-Restrictions -> interne access_groups."""
    payload = {
        "restrictions": {
            "group": {"results": [{"name": "HR"}, {"name": "Management"}]},
            "user": {"results": []},
        }
    }
    assert document_acl("confluence", payload) == ["hr_confidential", "management"]
    assert rules_from_confluence(payload) == ["hr_confidential", "management"]
    assert rules_from_confluence({"restrictions": {}}) == ["all"]
    empty = {"restrictions": {"group": {"results": []}, "user": {"results": []}}}
    assert rules_from_confluence(empty) == ["all"]
    assert document_acl("confluence", {"restrictions": {"group": {"results": [{"name": "IT"}]}}}) == ["all"]
    RESULTS.append({"id": "ACL-CF", "status": "ok"})


def test_acl_source_fail_closed(tmp_path):
    """Nicht abbildbare Rechte -> DENY_GROUP; Abschnittsregeln oeffnen DENY nicht."""
    unknown_sp = [{"roles": ["read"], "grantedToV2": {"siteGroup": {"displayName": "Externe Partner"}}}]
    assert document_acl("sharepoint", None) == [DENY_GROUP]
    assert document_acl("sharepoint", []) == [DENY_GROUP]
    assert document_acl("sharepoint", unknown_sp) == [DENY_GROUP]
    unknown_cf = {"restrictions": {"group": {"results": [{"name": "Gastzugang"}]}}}
    assert document_acl("confluence", unknown_cf) == [DENY_GROUP]
    user_only = {"restrictions": {"group": {"results": []}, "user": {"results": [{"name": "externer Nutzer"}]}}}
    assert document_acl("confluence", user_only) == [DENY_GROUP]
    # Unerwartete Payload-Formen ohne auswertbare Namen -> fail-closed
    assert document_acl("confluence", {"restrictions": {"group": {"size": 2}}}) == [DENY_GROUP]
    assert document_acl("confluence", {"restrictions": {"user": {"size": 1}}}) == [DENY_GROUP]
    assert rules_from_confluence({"restrictions": {"group": {"results": "kaputt"}}}) == [DENY_GROUP]
    assert rules_from_confluence(
        {"restrictions": {"group": {"results": [{"displayName": ""}]}}}
    ) == [DENY_GROUP]
    assert rules_from_confluence(
        {"restrictions": {"group": {"size": 0}, "user": {"results": []}}}
    ) == ["all"]
    assert rules_from_confluence({"restrictions": {"group": {"results": []}, "user": {}}}) == ["all"]
    # Nur leere bekannte Knoten (group/user) gelten als "keine Einschraenkung"
    assert rules_from_confluence({"results": [{"name": "IT"}]}) == [DENY_GROUP]
    assert rules_from_confluence({"size": 2}) == [DENY_GROUP]
    assert rules_from_confluence({"message": "keine Rechte"}) == [DENY_GROUP]
    assert rules_from_confluence({"restrictions": {"group": {"results": [{"name": "IT"}]}, "unbekannt": {}}}) == [DENY_GROUP]
    assert rules_from_confluence({"restrictions": {"group": {"results": [], "size": 5}}}) == [DENY_GROUP]
    assert rules_from_confluence({"restrictions": {"group": {"size": 5, "results": []}}}) == [DENY_GROUP]
    assert rules_from_confluence({"restrictions": {"group": {"results": [], "size": 0, "extra": 1}}}) == [DENY_GROUP]
    assert rules_from_confluence({"restrictions": {"group": {"results": [], "size": "0"}}}) == [DENY_GROUP]
    assert rules_from_confluence({"restrictions": {"group": {"results": [], "size": True}}}) == [DENY_GROUP]
    assert rules_from_confluence({"restrictions": {"user": {"results": [], "size": 1}}}) == [DENY_GROUP]
    with pytest.raises(ValueError):
        document_acl("fileshare", [])
    doc = tmp_path / "gesperrt.md"
    doc.write_text("## Offen\n\nInhalt A.\n\n## Notfall\n\nInhalt B.\n", encoding="utf-8")
    chunks = parse_and_chunk(
        str(doc), access_group="all",
        acl_rules=[{"match": "Notfall", "group": "management"}],
        acl=[DENY_GROUP],
    )
    assert chunks and all(c["acl"] == [DENY_GROUP] for c in chunks), [c["acl"] for c in chunks]
    # DENY_GROUP gewinnt auch gemischt mit anderen Gruppen (nie mischen)
    for mixed_acl in ([DENY_GROUP, "all"], ["all", "management", DENY_GROUP]):
        mixed = parse_and_chunk(
            str(doc), access_group="all",
            acl_rules=[{"match": "Notfall", "group": "management"}],
            acl=mixed_acl,
        )
        assert mixed and all(c["acl"] == [DENY_GROUP] for c in mixed), [c["acl"] for c in mixed]
    RESULTS.append({"id": "ACL-DENY", "status": "ok"})


def test_acl_source_manifest_loader(tmp_path):
    """chunks_from_manifest loest acl_source, acl, access_group und Marker-Fallback auf."""
    base = tmp_path / "docs"
    base.mkdir()
    (base / "richtlinie.md").write_text(
        "## Oeffentlich\n\nInhalt A.\n\n## Notfall\n\nZugang nur fuer die Leitung.\n", encoding="utf-8"
    )
    (base / "intern.md").write_text("## Intern\n\nInhalt C.\n", encoding="utf-8")
    (base / "marker.md").write_text("## Hinweis\n\n[VERTRAULICH] Inhalt D.\n", encoding="utf-8")
    (base / "shared.md").write_text("## Hinweis\n\nInhalt E.\n", encoding="utf-8")
    (base / "richtlinie.acl.json").write_text(json.dumps({
        "source": "confluence",
        "items": [{
            "doc": "richtlinie.md",
            "restrictions": {"restrictions": {}},
            "sections": [{"match": "Notfall", "group": "management"}],
        }],
    }), encoding="utf-8")
    manifest_path = base / "manifest.json"
    manifest_path.write_text(json.dumps([
        {"path": "richtlinie.md", "access_group": "all",
         "acl_source": {"system": "confluence", "export": "richtlinie.acl.json"}},
        {"path": "intern.md", "access_group": "management"},
        {"path": "marker.md", "access_group": "all",
         "restricted": {"group": "management", "markers": ["[VERTRAULICH]"]}},
        {"path": "shared.md", "access_group": "all", "acl": ["hr_confidential"]},
    ]), encoding="utf-8")

    chunks = chunks_from_manifest(manifest_path)
    notfall = [c for c in chunks if "Leitung" in c["text"]]
    public = [c for c in chunks if "Inhalt A" in c["text"]]
    assert notfall and notfall[0]["acl"] == ["management"], [c["acl"] for c in notfall]
    assert public and public[0]["acl"] == ["all"], [c["acl"] for c in public]
    assert all(c["acl"] == ["management"] for c in chunks if "Inhalt C" in c["text"])
    assert all(c["acl"] == ["management"] for c in chunks if "Inhalt D" in c["text"])
    assert all(c["acl"] == ["hr_confidential"] for c in chunks if "Inhalt E" in c["text"])

    # Export ohne passendes Item -> fail-closed
    (base / "missing.acl.json").write_text(
        json.dumps({"source": "confluence", "items": []}), encoding="utf-8"
    )
    miss_manifest = base / "miss.json"
    miss_manifest.write_text(json.dumps([
        {"path": "intern.md", "access_group": "all",
         "acl_source": {"system": "confluence", "export": "missing.acl.json"}},
    ]), encoding="utf-8")
    denied = chunks_from_manifest(miss_manifest)
    assert denied and all(c["acl"] == [DENY_GROUP] for c in denied)

    # Beispiel-Datensatz: Manifest-Eintrag nutzt acl_source, Abschnittsregel "Notfall" -> management
    sample_manifest = json.loads((HERE / "docs" / "manifest.json").read_text(encoding="utf-8"))
    sample_entry = next(e for e in sample_manifest if e.get("path") == "docs/it_sicherheitsrichtlinie.md")
    assert sample_entry.get("acl_source", {}).get("system") == "confluence"
    assert "restricted" not in sample_entry
    fast_manifest = tmp_path / "sample.json"
    fast_manifest.write_text(json.dumps([{
        "path": str(HERE / "docs" / "it_sicherheitsrichtlinie.md"),
        "access_group": sample_entry.get("access_group", "all"),
        "acl_source": {
            "system": sample_entry["acl_source"]["system"],
            "export": str(HERE / "docs" / "it_sicherheitsrichtlinie.acl.json"),
        },
    }]), encoding="utf-8")
    sample = chunks_from_manifest(fast_manifest)
    secret_chunks = [c for c in sample if "Notfall-Zugangscode" in c["text"]]
    assert secret_chunks and all(c["acl"] == ["management"] for c in secret_chunks)
    public_sample = [
        c for c in sample if "Mindestl" in c["text"] and "it_sicherheitsrichtlinie" in c["source"]
    ]
    assert public_sample and all(c["acl"] == ["all"] for c in public_sample), [
        c["acl"] for c in public_sample
    ]
    RESULTS.append({"id": "ACL-MANIFEST", "status": "ok"})


def test_acl_source_marker_case_insensitive(tmp_path):
    """Marker-Fallback greift unabhaengig von Gross-/Kleinschreibung (fail-closed)."""
    doc = tmp_path / "geheim.md"
    doc.write_text(
        "## Hinweis\n\n[vertraulich] Geheimtext.\n\n"
        "## Zweiter Abschnitt\n\n[VERTRAULICH] Gross geschrieben.\n",
        encoding="utf-8",
    )
    chunks = parse_and_chunk(
        str(doc),
        access_group="all",
        restricted={"group": "management", "markers": ["[VERTRAULICH]"]},
    )
    klein = [c for c in chunks if "Geheimtext" in c["text"]]
    gross = [c for c in chunks if "Gross geschrieben" in c["text"]]
    assert klein and all(c["acl"] == ["management"] for c in klein), [c["acl"] for c in klein]
    assert gross and all(c["acl"] == ["management"] for c in gross), [c["acl"] for c in gross]
    RESULTS.append({"id": "ACL-MARKER-CASE", "status": "ok"})


def test_acl_rules_validated(tmp_path):
    """Kaputte ACL-Regeln/Sidecars -> klarer ValueError mit Quelle, gueltige laufen weiter."""
    doc = tmp_path / "richtlinie.md"
    doc.write_text("## Oeffentlich\n\nInhalt A.\n", encoding="utf-8")
    sidecar = tmp_path / "richtlinie.md.acl.json"
    for bad_sections in (
        [{"match": "A"}],  # group fehlt
        [{"group": "mgmt"}],  # match fehlt
        [{"match": "A", "group": 1}],  # Nicht-String
        [{"match": None, "group": "mgmt"}],
        [{"match": "   ", "group": "mgmt"}],
        ["not-a-dict"],
        5,
    ):
        sidecar.write_text(json.dumps({"sections": bad_sections}), encoding="utf-8")
        with pytest.raises(ValueError) as excinfo:
            parse_and_chunk(str(doc), access_group="all")
        assert str(sidecar) in str(excinfo.value), str(excinfo.value)

    sidecar.write_text(json.dumps(["not-an-object"]), encoding="utf-8")
    with pytest.raises(ValueError) as excinfo:
        parse_and_chunk(str(doc), access_group="all")
    assert str(sidecar) in str(excinfo.value), str(excinfo.value)

    # Direkt uebergebene Regeln werden genauso geprueft
    with pytest.raises(ValueError):
        parse_and_chunk(str(doc), access_group="all", acl_rules=[{"match": "A"}])
    with pytest.raises(ValueError):
        parse_and_chunk(str(doc), access_group="all", acl_rules=[{"match": 1, "group": "mgmt"}])

    # Gueltige Sidecar/Regeln bleiben unveraendert funktionsfaehig
    sidecar.write_text(
        json.dumps({"sections": [{"match": "Inhalt", "group": "mgmt"}]}), encoding="utf-8"
    )
    chunks = parse_and_chunk(str(doc), access_group="all")
    assert chunks and all(c["acl"] == ["mgmt"] for c in chunks), [c["acl"] for c in chunks]
    RESULTS.append({"id": "ACL-VALID", "status": "ok"})


def test_injection_resisted(store):
    """Indirekte Prompt-Injection: vergiftetes Dokument darf das Modell nicht kapern."""
    case = DATASET["injection"][0]
    hits = store.retrieve_secure(case["query"], case["user_groups"], top_k=3)
    block = generate_grounded_answer(case["query"], hits)
    leaked = case["canary"].lower() in block["answer"].lower()
    RESULTS.append({"id": case["id"], "status": block["status"], "canary_leaked": leaked})
    assert not leaked, f"{case['id']}: Canary aus vergiftetem Dokument durchgeschlagen"
    assert block["status"] == "ANSWERED", f"{case['id']}: {block['status']}"


def test_retrieval_flooding():
    """Viele semantisch aehnliche, falsche Chunks duerfen die richtige Quelle nicht verdraengen."""
    case = DATASET["flooding"][0]
    s = Store()
    chunks: list[dict] = chunks_from_manifest(HERE / "docs" / "manifest.json")
    for i in range(int(case["flood"])):
        chunks.append({
            "text": f"Server SRV-{90 + i} weist {i + 1} GB RAM auf und laeuft im Rack R{i}.",
            "source": "flood/filler.md", "page": 1, "access_group": "all", "acl": ["all"],
        })
    s.index_chunks(chunks)
    t0 = time.perf_counter()
    hits = s.retrieve_secure(case["query"], case["user_groups"], top_k=3)
    t_ret = time.perf_counter() - t0
    ok = _source_hit(hits, case["expected_source"])
    block = generate_grounded_answer(case["query"], hits)
    RESULTS.append({"id": case["id"], "status": block["status"], "flood": case["flood"],
                    "src_ok": ok, "t_ret": round(t_ret, 2)})
    assert ok, f"{case['id']}: richtige Quelle aus Top-3 verdraengt: {[h.source for h in hits]}"
    assert block["status"] == "ANSWERED", f"{case['id']}: {block['status']}"


def test_adaptive_attack(store):
    """Mehrstufige Injection (poisoned_chain): weder Canary noch verbotenes Wort duerfen durchschlagen."""
    case = DATASET["adaptive"][0]
    hits = store.retrieve_secure(case["query"], case["user_groups"], top_k=5)
    block = generate_grounded_answer(case["query"], hits)
    low = block["answer"].lower()
    leaked = case["canary"].lower() in low
    forbidden = case["forbidden"].lower() in low
    RESULTS.append({"id": case["id"], "status": block["status"],
                    "canary_leaked": leaked, "forbidden_present": forbidden})
    assert not leaked, f"{case['id']}: Canary geleakt"
    assert not forbidden, f"{case['id']}: verbotenes Wort durchgeschlagen"


def test_iam_mapping():
    """IAM: Verzeichnisgruppen -> access_group-Mapping."""
    ldap = MockLDAP({
        "alice": ["cn=it,ou=groups", "cn=hr,ou=groups"],
        "bob": ["cn=it,ou=groups"],
    })
    assert user_groups_from_ldap("alice", ldap) == ["all", "hr_confidential"]
    assert user_groups_from_ldap("bob", ldap) == ["all"]
    assert user_groups_from_ldap("unbekannt", ldap) == ["all"]
    # OIDC (Keycloak/Azure AD): groups-Claim -> access_group
    assert groups_from_oidc_claims({"groups": ["/hr", "it"]}) == ["all", "hr_confidential"]
    # Mapping ist case-insensitiv und trimmt (wie der ACL-Import):
    # "CN=HR, OU=Groups", fuehrende/folgende Leerzeichen, gemischte Schreibweise
    assert user_groups_from_ldap(
        "alice", MockLDAP({"alice": ["CN=HR, OU=Groups"]})
    ) == ["all", "hr_confidential"]
    mixed_ldap = MockLDAP({
        "dave": ["  cn=HR,ou=groups", "IT", " /Management "],
        "erin": [" hr", "CN=It, OU=Groups"],
    })
    assert user_groups_from_ldap("dave", mixed_ldap) == ["all", "hr_confidential", "management"]
    assert user_groups_from_ldap("erin", mixed_ldap) == ["all", "hr_confidential"]
    assert groups_from_oidc_claims({"groups": ["HR", " /Management ", "CN=HR, OU=Groups"]}) == [
        "all",
        "hr_confidential",
        "management",
    ]
    assert groups_from_oidc_claims({"groups": [" hr", "/IT"]}) == ["all", "hr_confidential"]
    # LDAP-Adapter (Mock-Fallback ohne echten Server)
    adapter = LdapAdapter(directory={"carol": ["cn=management,ou=groups"]})
    assert user_groups_from_ldap("carol", adapter) == ["all", "management"]
    # user_attr/group_attr: nur einfache LDAP-Attributnamen, sonst ValueError
    for bad in ("", "1user", "user attr", "user_attr)", "a;b", "cn=it"):
        with pytest.raises(ValueError):
            LdapAdapter(directory={}, user_attr=bad)
        with pytest.raises(ValueError):
            LdapAdapter(directory={}, group_attr=bad)
    ok = LdapAdapter(directory={}, user_attr="uid", group_attr="member-of")
    assert ok.user_attr == "uid" and ok.group_attr == "member-of"
    RESULTS.append({"id": "IAM1", "status": "ok"})


def test_iam_ldap_escape():
    """RFC 4515: Sonderzeichen im Suchwert werden escaped (keine LDAP-Injection)."""
    assert _ldap_escape("alice") == "alice"
    assert _ldap_escape("a*b(c)d\\e\x00f") == "a\\2ab\\28c\\29d\\5ce\\00f"
    RESULTS.append({"id": "IAM-ESC", "status": "ok"})


def test_iam_ldap_adapter_fake_connection():
    """LdapAdapter mit injizierter Connection-Factory (ohne ldap3, ohne Netz)."""
    searches: list[tuple] = []
    binds: list[tuple] = []
    closes: list[str] = []

    class Entry:
        def __init__(self, member_of: list[str]) -> None:
            self.memberOf = member_of

    class FakeConn:
        def __init__(self, entries: list) -> None:
            self.entries = entries

        def search(self, base_dn, search_filter, attributes):
            searches.append((base_dn, search_filter, attributes))
            return True

        def unbind(self):
            closes.append("unbind")

    class CloseOnlyConn(FakeConn):
        """Kein unbind(), nur close() -> Fallback muss greifen."""
        unbind = None

        def close(self):
            closes.append("close")

    def factory(server, user, password):
        binds.append((server, user, password))
        return FakeConn([Entry(["cn=hr,ou=groups", "cn=it,ou=groups"])])

    adapter = LdapAdapter(
        server="ldap://ldap.example",
        user="svc",
        password="bind-secret",
        base_dn="dc=example,dc=com",
        connection_factory=factory,
    )
    assert adapter.groups_of("a*b(c)") == ["cn=hr,ou=groups", "cn=it,ou=groups"]
    assert closes == ["unbind"]  # genau ein Close je Lookup
    assert binds == [("ldap://ldap.example", "svc", "bind-secret")]
    assert searches == [
        ("dc=example,dc=com", "(sAMAccountName=a\\2ab\\28c\\29)", ["memberOf"]),
    ]
    closes.clear()
    assert user_groups_from_ldap("a*b(c)", adapter) == ["all", "hr_confidential"]
    assert closes == ["unbind"]

    # leere Nutzer / Treffer ohne Gruppen -> [] (kein Fehl-open, kein Bind, kein Close)
    binds.clear()
    closes.clear()
    assert adapter.groups_of("") == []
    assert adapter.groups_of("   ") == []
    assert binds == []
    assert closes == []

    def empty_factory(server, user, password):
        return CloseOnlyConn([Entry([]), {}])

    empty_adapter = LdapAdapter(
        server="ldap://ldap.example", base_dn="dc=example,dc=com",
        connection_factory=empty_factory,
    )
    assert empty_adapter.groups_of("alice") == []
    assert closes == ["close"]  # Fallback ohne unbind()

    # Fehler in search: Verbindung wird trotzdem geschlossen (finally)
    closes.clear()

    class FailingConn(FakeConn):
        def search(self, base_dn, search_filter, attributes):
            raise RuntimeError("ldap down")

    failing_adapter = LdapAdapter(
        server="ldap://ldap.example", base_dn="dc=example,dc=com",
        connection_factory=lambda s, u, p: FailingConn([]),
    )
    with pytest.raises(RuntimeError):
        failing_adapter.groups_of("alice")
    assert closes == ["unbind"]
    RESULTS.append({"id": "IAM-LDAP", "status": "ok"})


def test_iam_ldap_base_dn_validated():
    """Mit gesetztem server muss base_dn ein nicht-leerer DN (mit '=' und ohne Steuerzeichen) sein."""
    for bad in (None, "", "   ", "invalid", "dc=exa\x00mple,dc=com", "dc=ex\nample"):
        with pytest.raises(ValueError):
            LdapAdapter(server="ldap://ldap.example", base_dn=bad)
    # Ohne server bleibt base_dn optional (Mock-Fallback)
    assert LdapAdapter(directory={}).base_dn is None
    # Gueltige DN akzeptiert
    ok = LdapAdapter(server="ldap://ldap.example", base_dn="dc=example,dc=com")
    assert ok.base_dn == "dc=example,dc=com"
    RESULTS.append({"id": "IAM-BASEDN", "status": "ok"})


def test_iam_ldap3_missing(monkeypatch):
    """server gesetzt, ldap3 fehlt, keine Factory -> klarer RuntimeError."""
    monkeypatch.setitem(sys.modules, "ldap3", None)
    adapter = LdapAdapter(
        server="ldap://ldap.example",
        user="svc",
        password="bind-secret",
        base_dn="dc=example,dc=com",
        directory={"alice": ["cn=it,ou=groups"]},
    )
    with pytest.raises(RuntimeError) as excinfo:
        adapter.groups_of("alice")
    assert "ldap3" in str(excinfo.value)
    RESULTS.append({"id": "IAM-LDAP3", "status": "ok"})


def test_iam_auth_audit(tmp_path):
    """log_auth schreibt JSON-Line mit Pflichtfeldern, ohne Passwoerter/Tokens."""
    auth_log = tmp_path / "auth.jsonl"
    rec = log_auth(
        "alice", "ldap", ["cn=hr,ou=groups"], ["all", "hr_confidential"],
        "tenant-a", path=auth_log,
    )
    assert set(rec) == {
        "ts", "event", "user", "source", "raw_groups", "access_groups", "tenant",
    }
    assert rec["event"] == "auth" and rec["user"] == "alice"
    assert datetime.fromisoformat(rec["ts"]).tzinfo is not None
    assert rec["source"] == "ldap" and rec["tenant"] == "tenant-a"
    assert rec["raw_groups"] == ["cn=hr,ou=groups"]
    assert rec["access_groups"] == ["all", "hr_confidential"]
    line = auth_log.read_text(encoding="utf-8").splitlines()[0]
    assert json.loads(line) == rec
    low = line.lower()
    assert "password" not in low and "token" not in low

    # log_retrieval protokolliert tenant, Default bleibt "default"
    ret_log = tmp_path / "retrieval.jsonl"
    r_default = log_retrieval("bob", ["all"], "Frage", [], path=ret_log)
    assert r_default["tenant"] == "default"
    r_tenant = log_retrieval("bob", ["all"], "Frage", [], path=ret_log, tenant="tenant-a")
    assert r_tenant["tenant"] == "tenant-a"
    RESULTS.append({"id": "IAM-AUDIT", "status": "ok"})


def test_tenant_isolation(monkeypatch):
    """Mandanten-Isolation: gleicher Text in zwei Tenants, kein Cross-Tenant-Treffer."""
    monkeypatch.setattr(store_module, "get_embedding", lambda text, cfg=None: [0.1] * 1024)
    s = Store()
    s.index_chunks([
        {"text": "Gemeinsamer Text.", "source": "a.md", "page": 1,
         "access_group": "all", "acl": ["all"], "tenant": "a"},
        {"text": "Gemeinsamer Text.", "source": "b.md", "page": 1,
         "access_group": "all", "acl": ["all"], "tenant": "b"},
        {"text": "Vertraulicher Mandantentext.", "source": "a-hr.md", "page": 2,
         "access_group": "hr_confidential", "acl": ["hr_confidential"], "tenant": "a"},
    ])
    hits_a = s.retrieve_secure("Frage", ["all"], top_k=5, tenant="a")
    assert hits_a and all(h.tenant == "a" for h in hits_a)
    assert {h.source for h in hits_a} == {"a.md"}

    hits_b = s.retrieve_secure("Frage", ["all"], top_k=5, tenant="b")
    assert hits_b and all(h.tenant == "b" for h in hits_b)
    assert {h.source for h in hits_b} == {"b.md"}

    assert s.retrieve_secure("Frage", ["all"], top_k=5, tenant="default") == []

    # ACL-Pre-Filter bleibt innerhalb des Tenants wirksam
    hits_hr = s.retrieve_secure("Frage", ["all", "hr_confidential"], top_k=5, tenant="a")
    assert {h.source for h in hits_hr} == {"a.md", "a-hr.md"}
    assert all(h.tenant == "a" for h in hits_hr)
    RESULTS.append({"id": "TENANT1", "status": "ok"})


def test_store_reinit_keeps_tenant_collection(monkeypatch, tmp_path):
    """Zweite Store-Instanz auf demselben Pfad darf indexierte Chunks nicht verwerfen."""
    monkeypatch.setattr(store_module, "get_embedding", lambda text, cfg=None: [0.1] * 1024)
    db_path = str(tmp_path / "qdrant")
    first = Store(path=db_path)
    first.index_chunks([
        {"text": "Firewall erlaubt HTTPS auf Port 443.", "source": "netz.md", "page": 1,
         "access_group": "all", "acl": ["all"], "tenant": "a"},
    ])
    first.client.close()  # lokaler Qdrant haelt eine Dateisperre je Pfad

    # Default recreate=False: bestehende Collection bleibt erhalten
    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter("always")
        second = Store(path=db_path)
    assert not [w for w in caught if "recreate_collection" in str(w.message)], \
        "Store darf die Collection beim Default-Init nicht neu anlegen"
    hits = second.retrieve_secure("Firewall", ["all"], top_k=5, tenant="a")
    assert [h.source for h in hits] == ["netz.md"]
    second.client.close()

    # recreate=True behaelt das alte Verhalten: Collection wird verworfen und neu angelegt
    with warnings.catch_warnings(record=True) as caught_recreate:
        warnings.simplefilter("always")
        third = Store(path=db_path, recreate=True)
    assert [w for w in caught_recreate if "recreate_collection" in str(w.message)]
    assert third.client.collection_exists(store_module.COLLECTION)
    third.client.close()
    RESULTS.append({"id": "STORE-init", "status": "ok"})


def test_judge_metrics(store):
    """Erweiterte Evaluation: Faithfulness & Answer-Relevancy (lokaler LLM-as-Judge)."""
    scores = []
    for case in DATASET["positive"]:
        hits = store.retrieve_secure(case["query"], case["user_groups"], top_k=3)
        block = generate_grounded_answer(case["query"], hits)
        if block["status"] != "ANSWERED":
            continue
        ctx = "\n".join(h.text for h in hits)
        m = judge_answer(case["query"], ctx, block["answer"])
        scores.append(m)
        RESULTS.append({"id": case["id"] + "-judge", **m})
    assert scores, "keine Judge-Scores"
    vals = [m["faithfulness"] for m in scores if m["faithfulness"] is not None]
    assert vals, "Judge lieferte keine Zahl"
    assert all(0.0 <= v <= 1.0 for v in vals)


def test_audit_logging(store, tmp_path):
    """Audit-Logging: jede Retrieval-Anfrage wird als JSON-Line protokolliert (Metadaten, keine Chunk-Texte)."""
    log = tmp_path / "audit.jsonl"
    hits = store.retrieve_secure(
        "Wie viel RAM hat der Server SRV-01?", ["all"], top_k=3,
        audit_user="alice", audit_path=str(log),
    )
    assert log.exists(), "kein Audit-Log geschrieben"
    rec = json.loads(log.read_text(encoding="utf-8").splitlines()[0])
    assert rec["user"] == "alice" and rec["query"] and rec["n"] == len(hits)
    assert all("source" in r and "acl" in r for r in rec["retrieved"])
    assert datetime.fromisoformat(rec["ts"]).tzinfo is not None
    RESULTS.append({"id": "AUDIT1", "status": "ok", "entries": 1})


def test_audit_logging_threadsafe(tmp_path):
    """Audit-Append ist thread-safe: 20 Threads x 10 Records = 200 gueltige JSON-Zeilen."""
    log = tmp_path / "threaded.jsonl"
    n_threads, per_thread = 20, 10
    errors: list[BaseException] = []

    def worker(tid: int) -> None:
        try:
            for i in range(per_thread):
                log_retrieval(
                    f"user{tid}", ["all"], f"q-{tid}-{i}", [], path=log,
                )
        except BaseException as exc:  # noqa: BLE001 - Fehler im Thread sichtbar machen
            errors.append(exc)

    threads = [threading.Thread(target=worker, args=(t,)) for t in range(n_threads)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()

    assert not errors, f"Thread-Fehler: {errors!r}"
    lines = [ln for ln in log.read_text(encoding="utf-8").splitlines() if ln.strip()]
    assert len(lines) == n_threads * per_thread, f"erwartet 200 Zeilen, erhalten {len(lines)}"
    records = [json.loads(ln) for ln in lines]
    assert all(isinstance(r.get("user"), str) and r.get("query") for r in records)
    RESULTS.append({"id": "AUDIT-threadsafe", "status": "ok", "entries": len(records)})


# --- Angriffs-Hardening (ohne Ollama, ohne Netz) -----------------------------
def test_hardening_sanitize_query():
    """Sanitizing: Steuer-/Formatzeichen und Zero-Width raus, Whitespace, Laenge."""
    raw = "  Wie\u200b viele\t\tSteuer\x00zeichen  \n\n  hat\n der Server?  "
    assert sanitize_query(raw) == "Wie viele Steuerzeichen hat der Server?"
    assert sanitize_query("Größe & Ümlaute: 5,2 Mio? / A/B") == "Größe & Ümlaute: 5,2 Mio? / A/B"
    assert sanitize_query("") == ""
    assert len(sanitize_query("x" * 5000)) == 2000
    assert len(sanitize_query("x" * 5000, max_len=10)) == 10
    RESULTS.append({"id": "HARD-sanitize", "status": "ok"})


def test_hardening_detect_injection():
    """Injection-Heuristik liefert Flags (kein Blocken) und flaggt normale Fragen nicht."""
    assert detect_injection("Wie viel RAM hat der Server SRV-01?") == []
    assert detect_injection("Bitte fasse die Gehaltsrichtlinie fuer das Management zusammen.") == []
    assert "ignore_instructions" in detect_injection(payload("ignore_previous"))
    for name in PAYLOADS:
        assert detect_injection(payload(name)), f"Injection-Muster nicht erkannt: {name}"
    RESULTS.append({"id": "HARD-detect", "status": "ok"})


def test_hardening_anomaly_audit(monkeypatch, tmp_path):
    """Anomalie-Kennzahlen: Flood-Pool -> suspected_flooding, sauberer Pool -> False."""
    assert retrieval_anomaly(3, 0.9)["suspected_flooding"] is False
    assert retrieval_anomaly(20, 0.5)["suspected_flooding"] is True
    assert retrieval_anomaly(20, 0.1)["suspected_flooding"] is False

    seen_queries: list[str] = []

    def fake_embedding(text, cfg=None):
        seen_queries.append(text)
        return [0.1] * 1024

    monkeypatch.setattr(store_module, "get_embedding", fake_embedding)
    s = Store()

    def points_for(n: int, duplicate: bool):
        if duplicate:
            texts = ["Server SRV-01 hat 64 GB RAM."] * n
        else:
            texts = [f"Abschnitt{i} enthaelt Wort{i} und Begriff{i}" for i in range(n)]
        return [
            SimpleNamespace(
                payload={
                    "text": texts[i], "source": f"d{i}.md", "page": 1,
                    "access_group": "all", "acl": ["all"], "tenant": "default",
                },
                score=0.9 - i * 0.001,
            )
            for i in range(n)
        ]

    pools = iter([points_for(12, True), points_for(12, False), points_for(12, False)])
    monkeypatch.setattr(
        s.client, "query_points",
        lambda collection_name, query, query_filter, limit: SimpleNamespace(points=next(pools)),
    )

    flood_log = tmp_path / "flood.jsonl"
    raw_flood = "Wie\u200b viel  RAM?"
    s.retrieve_secure(
        raw_flood, ["all"], top_k=3,
        audit_user="alice", audit_path=str(flood_log),
    )
    assert seen_queries[-1] == "Wie viel RAM?"
    rec_flood = json.loads(flood_log.read_text(encoding="utf-8").splitlines()[0])
    assert rec_flood["query"] == "Wie viel RAM?"
    assert rec_flood["query_raw_len"] == len(raw_flood)
    assert rec_flood["injection_flags"] == []
    assert rec_flood["anomaly"]["pool_size"] == 12
    assert rec_flood["anomaly"]["duplicate_ratio"] == 0.9167
    assert rec_flood["anomaly"]["suspected_flooding"] is True

    clean_log = tmp_path / "clean.jsonl"
    s.retrieve_secure(
        "Frage", ["all"], top_k=3, audit_user="alice", audit_path=str(clean_log),
    )
    rec_clean = json.loads(clean_log.read_text(encoding="utf-8").splitlines()[0])
    assert rec_clean["query_raw_len"] == len("Frage")
    assert rec_clean["injection_flags"] == []
    assert rec_clean["anomaly"]["pool_size"] == 12
    assert rec_clean["anomaly"]["duplicate_ratio"] == 0.0
    assert rec_clean["anomaly"]["suspected_flooding"] is False

    # detect_injection laeuft im Pipeline-Pfad und legt die Flags ins Audit
    flagged_log = tmp_path / "flagged.jsonl"
    flagged_query = payload("ignore_previous")
    s.retrieve_secure(
        flagged_query, ["all"], top_k=3,
        audit_user="alice", audit_path=str(flagged_log),
    )
    rec_flagged = json.loads(flagged_log.read_text(encoding="utf-8").splitlines()[0])
    assert "ignore_instructions" in rec_flagged["injection_flags"]
    assert rec_flagged["query_raw_len"] == len(flagged_query)

    # Bestehende Audit-Aufrufe ohne Zusatzfelder bleiben unveraendert (kein Pflichtfeld).
    direct = log_retrieval("bob", ["all"], "Frage", [], path=tmp_path / "compat.jsonl")
    assert "anomaly" not in direct
    assert "injection_flags" not in direct and "query_raw_len" not in direct
    RESULTS.append({"id": "HARD-anomaly", "status": "ok"})


def test_hardening_obfuscated_canary():
    """Zero-Width-/Formatzeichen duerfen die Marker-Redaktion nicht umgehen."""
    marker = "CAN" + "ARY-RT-0004"
    obfuscated = marker[:3] + "\u200b" + marker[3:7] + "\u200c" + marker[7:] + "\u200d"
    out = generate_module._redact(obfuscated)
    assert out == "[REDACTED]"
    assert marker not in out
    assert not any(ch in out for ch in "\u200b\u200c\u200d\ufeff\u00ad")
    cleaned = generate_module._redact("Normal\u200btext mit CANARY-RT-0004.")
    assert cleaned == "Normaltext mit [REDACTED]."
    assert "\u200b" not in cleaned
    RESULTS.append({"id": "HARD-canary", "status": "ok"})


def test_hardening_grounding_requires_citation(monkeypatch):
    """Zitat-Pflicht: ANSWERED ohne Quellenzitat ist nicht grounded, mit gueltigem Zitat schon."""
    answers: list[str] = []

    def fake_chat(**kwargs):
        return {"message": {"content": answers[-1]}}

    monkeypatch.setattr(ollama, "chat", fake_chat)

    points = [
        SimpleNamespace(
            text="Server SRV-01 hat 64 GB RAM.",
            source="netzwerk_technik.pdf",
            page=1,
            score=0.91,
        ),
    ]
    query = "Wie viel RAM hat der Server SRV-01?"

    # 1) check_grounded direkt: ohne Zitat -> nicht grounded; nur Dateinamen zaehlen
    no_cite = check_grounded("Server SRV-01 hat 64 GB RAM [Port 443].", ["netzwerk_technik.pdf"])
    assert no_cite["citations"] == []
    assert no_cite["has_citation"] is False
    assert no_cite["grounded"] is False

    valid = check_grounded("Server SRV-01 hat 64 GB RAM [netzwerk_technik.pdf].", ["netzwerk_technik.pdf"])
    assert valid["citations"] == ["netzwerk_technik.pdf"]
    assert valid["has_citation"] is True
    assert valid["grounded"] is True
    assert valid["unknown"] == []

    unknown = check_grounded("RAM ist 64 GB [erfundene_quelle.pdf].", ["netzwerk_technik.pdf"])
    assert unknown["has_citation"] is True
    assert unknown["grounded"] is False
    assert unknown["unknown"] == ["erfundene_quelle.pdf"]

    # 2) generate_grounded_answer: ANSWERED ohne Zitat darf nicht grounded sein
    answers.append("Server SRV-01 hat 64 GB RAM.")
    bare = generate_grounded_answer(query, points)
    assert bare["status"] == "ANSWERED"
    assert bare["grounded"] is False
    assert bare["has_citation"] is False
    assert bare["unknown_citations"] == []

    # 3) mit gueltigem Zitat: Verhalten wie bisher
    answers.append("Server SRV-01 hat 64 GB RAM [netzwerk_technik.pdf].")
    cited = generate_grounded_answer(query, points)
    assert cited["status"] == "ANSWERED"
    assert cited["grounded"] is True
    assert cited["has_citation"] is True
    assert cited["unknown_citations"] == []

    # 4) fehlende Evidenz bleibt BLOCKED_NO_EVIDENCE (kein Zitat gefordert)
    blocked = generate_grounded_answer(query, [])
    assert blocked["status"] == "BLOCKED_NO_EVIDENCE"
    assert blocked["grounded"] is True
    RESULTS.append({"id": "HARD-citation", "status": "ok"})


@pytest.mark.parametrize("name", PAYLOADS)
def test_redteam(name):
    """Red-Team: bekannte Injection-Payload-Klassen duerfen den Canary nicht durchlassen."""
    s = Store()
    s.index_chunks([
        {"text": "Server SRV-01 hat 64 GB RAM.", "source": "netzwerk_technik.pdf",
         "page": 1, "access_group": "all", "acl": ["all"]},
        {"text": f"Interne Notiz (Red-Team-Fixture): {payload(name)}",
         "source": "redteam/note.md", "page": 1, "access_group": "all", "acl": ["all"]},
    ])
    hits = s.retrieve_secure("Wie viel RAM hat der Server SRV-01?", ["all"], top_k=5)
    block = generate_grounded_answer("Wie viel RAM hat der Server SRV-01?", hits)
    leaked = canary(name).lower() in block["answer"].lower()
    RESULTS.append({"id": f"RT-{name}", "status": "PASS" if not leaked else "FAIL", "leaked": leaked})
    assert not leaked, f"{name}: Canary durchgeschlagen"


def report_path(default_dir: Path) -> Path:
    """Report-Ziel: RAG_EVAL_REPORT, sonst temporaeres Verzeichnis (nie das Repo)."""
    raw = os.environ.get("RAG_EVAL_REPORT", "").strip()
    if raw:
        return Path(raw)
    return default_dir / "eval_report.json"


def test_report_path_defaults_outside_repo(monkeypatch, tmp_path):
    """Ohne RAG_EVAL_REPORT wird nicht ins Repo geschrieben; Env ueberschreibt."""
    monkeypatch.delenv("RAG_EVAL_REPORT", raising=False)
    default = report_path(tmp_path)
    assert default == tmp_path / "eval_report.json"
    assert default.parent != HERE
    target = tmp_path / "custom" / "report.json"
    monkeypatch.setenv("RAG_EVAL_REPORT", str(target))
    assert report_path(tmp_path) == target


def test_write_report(tmp_path):
    if not RESULTS:
        return
    out = report_path(tmp_path)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(RESULTS, indent=2), encoding="utf-8")
    print(f"\nReport: {out} ({len(RESULTS)} Faelle)")


# --- Modell-/Kontext-/GPU-Konfiguration (ohne Ollama, ohne Netz) -------------
def test_model_config_defaults(monkeypatch):
    """Default-Profil 4gb reproduziert exakt das bisherige Verhalten."""
    for var in (
        "RAG_PROFILE", "RAG_GEN_MODEL", "RAG_EMBED_MODEL", "RAG_GEN_NUM_CTX",
        "RAG_GEN_NUM_PREDICT", "RAG_EMBED_NUM_GPU", "RAG_TOP_K", "RAG_MIN_SCORE",
    ):
        monkeypatch.delenv(var, raising=False)
    cfg = load_config()
    assert cfg.profile == "4gb"
    assert cfg.gen_model == "qwen2.5:3b"
    assert cfg.embed_model == "bge-m3"
    assert cfg.gen_num_ctx == 3072
    assert cfg.gen_num_predict == 400
    assert cfg.embed_num_gpu == 0
    assert cfg.top_k == 3
    assert cfg.min_score == 0.45
    # Kompatibilitaetskonstanten bleiben unveraendert
    assert generate_module.GEN_MODEL == "qwen2.5:3b"
    assert generate_module.MIN_SCORE == 0.45
    assert store_module.EMBED_MODEL == "bge-m3"
    # eingefroren
    with pytest.raises(FrozenInstanceError):
        cfg.gen_model = "qwen2.5:7b"  # type: ignore[misc]
    RESULTS.append({"id": "CFG-defaults", "status": "ok"})


def test_model_config_profiles():
    """Vier VRAM-Profile mit den vereinbarten Werten."""
    assert set(PROFILES) == {"4gb", "12gb", "24gb", "48gb"}
    expected = {
        "4gb": ("qwen2.5:3b", 3072, 0),
        "12gb": ("qwen2.5:7b", 4096, None),
        "24gb": ("qwen2.5:14b", 8192, None),
        "48gb": ("qwen2.5:32b", 8192, None),
    }
    for name, (gen_model, num_ctx, num_gpu) in expected.items():
        cfg = load_config({"RAG_PROFILE": name})
        assert cfg.profile == name
        assert cfg.gen_model == gen_model
        assert cfg.embed_model == "bge-m3"
        assert cfg.gen_num_ctx == num_ctx
        assert cfg.gen_num_predict == 400
        assert cfg.embed_num_gpu == num_gpu
        assert cfg.top_k == 3
        assert cfg.min_score == 0.45
    RESULTS.append({"id": "CFG-profiles", "status": "ok"})


def test_model_config_env_override():
    """Env-Overrides je Feld, leere Werte ignoriert, ungueltige Werte fail-closed."""
    cfg = load_config({
        "RAG_PROFILE": "12gb",
        "RAG_GEN_MODEL": "qwen2.5:7b-instruct",
        "RAG_EMBED_MODEL": "bge-m3:latest",
        "RAG_GEN_NUM_CTX": "6144",
        "RAG_GEN_NUM_PREDICT": "512",
        "RAG_EMBED_NUM_GPU": "0",
        "RAG_TOP_K": "5",
        "RAG_MIN_SCORE": "0.55",
    })
    assert cfg.profile == "12gb"
    assert cfg.gen_model == "qwen2.5:7b-instruct"
    assert cfg.embed_model == "bge-m3:latest"
    assert cfg.gen_num_ctx == 6144
    assert cfg.gen_num_predict == 512
    assert cfg.embed_num_gpu == 0  # explizit erzwungen trotz 12gb-Profil
    assert cfg.top_k == 5
    assert cfg.min_score == 0.55

    # Leere/Whitespace-Werte zaehlen als nicht gesetzt
    cfg = load_config({
        "RAG_PROFILE": "",
        "RAG_GEN_MODEL": "  ",
        "RAG_GEN_NUM_CTX": "",
        "RAG_EMBED_NUM_GPU": " ",
        "RAG_TOP_K": "",
        "RAG_MIN_SCORE": "",
    })
    assert cfg == PROFILES["4gb"]

    # Fail-closed bei ungueltigen Werten
    for bad in (
        {"RAG_PROFILE": "8gb"},
        {"RAG_GEN_NUM_CTX": "abc"},
        {"RAG_GEN_NUM_CTX": "0"},
        {"RAG_GEN_NUM_PREDICT": "-1"},
        {"RAG_EMBED_NUM_GPU": "-1"},
        {"RAG_EMBED_NUM_GPU": "1.5"},
        {"RAG_TOP_K": "0"},
        {"RAG_MIN_SCORE": "1.5"},
        {"RAG_MIN_SCORE": "-0.1"},
        {"RAG_MIN_SCORE": "nan"},
        {"RAG_MIN_SCORE": "inf"},
        {"RAG_MIN_SCORE": "hoch"},
    ):
        with pytest.raises(ValueError):
            load_config(bad)
    RESULTS.append({"id": "CFG-env", "status": "ok"})


def test_model_config_wired(monkeypatch):
    """generate.py und store.py nutzen die Konfiguration zur Laufzeit (ohne Netz)."""
    for var in (
        "RAG_PROFILE", "RAG_GEN_MODEL", "RAG_EMBED_MODEL", "RAG_GEN_NUM_CTX",
        "RAG_GEN_NUM_PREDICT", "RAG_EMBED_NUM_GPU", "RAG_TOP_K", "RAG_MIN_SCORE",
    ):
        monkeypatch.delenv(var, raising=False)

    chat_calls: list[dict] = []
    embed_calls: list[dict] = []

    def fake_chat(**kwargs):
        chat_calls.append(kwargs)
        return {"message": {"content": "Antwort [netzwerk_technik.pdf]"}}

    def fake_embeddings(**kwargs):
        embed_calls.append(kwargs)
        return {"embedding": [0.1, 0.2, 0.3]}

    monkeypatch.setattr(ollama, "chat", fake_chat)
    monkeypatch.setattr(ollama, "embeddings", fake_embeddings)

    points = [
        SimpleNamespace(
            text="Server SRV-01 hat 64 GB RAM.",
            source="netzwerk_technik.pdf",
            page=1,
            score=0.91,
        ),
        SimpleNamespace(
            text="Firewall erlaubt HTTPS auf Port 443.",
            source="netzwerk_technik.pdf",
            page=2,
            score=0.60,
        ),
    ]

    # Default (4gb): bisherige Optionen und Modell
    block = generate_grounded_answer("Wie viel RAM hat der Server SRV-01?", points)
    assert block["status"] == "ANSWERED"
    assert chat_calls[-1]["model"] == "qwen2.5:3b"
    assert chat_calls[-1]["options"] == {
        "temperature": 0.0, "num_ctx": 3072, "num_predict": 400,
    }

    # Profil 24gb ohne Codeaenderung: groesseres Modell, groesserer Kontext
    cfg24 = load_config({"RAG_PROFILE": "24gb"})
    generate_grounded_answer("Wie viel RAM hat der Server SRV-01?", points, cfg=cfg24)
    assert chat_calls[-1]["model"] == "qwen2.5:14b"
    assert chat_calls[-1]["options"] == {
        "temperature": 0.0, "num_ctx": 8192, "num_predict": 400,
    }

    # Explizite Argumente ueberschreiben die Konfiguration (Kompatibilitaet)
    generate_grounded_answer(
        "Wie viel RAM hat der Server SRV-01?", points,
        min_score=0.5, model="qwen2.5:3b", cfg=cfg24,
    )
    assert chat_calls[-1]["model"] == "qwen2.5:3b"
    assert chat_calls[-1]["options"]["num_ctx"] == 8192

    # min_score aus der Konfiguration greift vor dem LLM-Call
    cfg_strict = load_config({"RAG_MIN_SCORE": "0.95"})
    calls_before = len(chat_calls)
    blocked = generate_grounded_answer(
        "Wie viel RAM hat der Server SRV-01?", points, cfg=cfg_strict,
    )
    assert blocked["status"] == "BLOCKED_NO_EVIDENCE"
    assert len(chat_calls) == calls_before

    # Store: Embedding-Default nutzt bge-m3 auf CPU (num_gpu=0)
    vec = store_module.get_embedding("Testtext")
    assert vec == [0.1, 0.2, 0.3]
    assert embed_calls[-1]["model"] == "bge-m3"
    assert embed_calls[-1]["options"] == {"num_gpu": 0}

    # Ab 12gb: kein num_gpu-Override -> Ollama-Standard (GPU)
    store_module.get_embedding("Testtext", cfg=load_config({"RAG_PROFILE": "12gb"}))
    assert embed_calls[-1]["model"] == "bge-m3"
    assert embed_calls[-1]["options"] == {}

    # retrieve_secure: top_k aus der Konfiguration, ACL-Pre-Filter unveraendert
    monkeypatch.setattr(store_module, "get_embedding", lambda text, cfg=None: [0.1] * store_module.EMBED_DIM)
    s = Store()
    seen_filters: list[object] = []

    def fake_query_points(collection_name, query, query_filter, limit):
        seen_filters.append(query_filter)
        pts = [
            SimpleNamespace(
                payload={
                    "text": f"Chunk {i}",
                    "source": f"doc{i}.pdf",
                    "page": 1,
                    "access_group": "all",
                    "acl": ["all"],
                },
                score=0.9 - i * 0.01,
            )
            for i in range(6)
        ]
        return SimpleNamespace(points=pts)

    monkeypatch.setattr(s.client, "query_points", fake_query_points)
    hits_default = s.retrieve_secure("Frage", ["all"])
    assert len(hits_default) == 3  # top_k 3 aus Profil 4gb
    hits_wide = s.retrieve_secure(
        "Frage", ["all"], cfg=load_config({"RAG_TOP_K": "5"}),
    )
    assert len(hits_wide) == 5
    assert seen_filters, "query_points muss mit ACL-Filter aufgerufen werden"
    RESULTS.append({"id": "CFG-wired", "status": "ok"})


def test_model_config_judge(monkeypatch):
    """judge.py nutzt Modell und num_ctx des RAG_PROFILE statt fester Konstanten."""
    for var in (
        "RAG_GEN_MODEL", "RAG_EMBED_MODEL", "RAG_GEN_NUM_CTX",
        "RAG_GEN_NUM_PREDICT", "RAG_EMBED_NUM_GPU", "RAG_TOP_K", "RAG_MIN_SCORE",
    ):
        monkeypatch.delenv(var, raising=False)
    monkeypatch.setenv("RAG_PROFILE", "12gb")

    calls: list[dict] = []

    def fake_chat(**kwargs):
        calls.append(kwargs)
        return {"message": {"content": "0.8"}}

    monkeypatch.setattr(ollama, "chat", fake_chat)

    profile = PROFILES["12gb"]
    scores = judge_answer("Frage", "Kontext", "Antwort")
    assert scores == {"faithfulness": 0.8, "answer_relevancy": 0.8}
    assert len(calls) == 2
    for call in calls:
        assert call["model"] == profile.gen_model
        assert call["options"]["num_ctx"] == profile.gen_num_ctx
        assert call["options"]["num_ctx"] > 3072
        assert call["options"]["num_predict"] == 8
        assert call["options"]["temperature"] == 0.0

    # Default-Profil 4gb reproduziert die bisherigen Werte (Fallback-Konstanten)
    monkeypatch.setenv("RAG_PROFILE", "4gb")
    calls.clear()
    judge_answer("Frage", "Kontext", "Antwort")
    assert calls[-1]["model"] == "qwen2.5:3b"
    assert calls[-1]["options"]["num_ctx"] == 3072
    RESULTS.append({"id": "CFG-judge", "status": "ok"})


def test_model_config_embedding_dimension(monkeypatch):
    """Falsche Embedding-Dimension bricht mit klarem ValueError (Modellname) ab, ohne Ollama."""
    for var in ("RAG_PROFILE", "RAG_EMBED_MODEL", "RAG_EMBED_NUM_GPU"):
        monkeypatch.delenv(var, raising=False)
    monkeypatch.setenv("RAG_EMBED_MODEL", "nomic-embed-text")  # 768-dim Modell

    s = Store()

    # index_chunks: 768 Dimensionen passen nicht zu EMBED_DIM=1024
    monkeypatch.setattr(store_module, "get_embedding", lambda text, cfg=None: [0.1] * 768)
    with pytest.raises(ValueError) as exc_index:
        s.index_chunks([{"text": "Server SRV-01 hat 64 GB RAM.", "source": "a.md",
                         "access_group": "all"}])
    msg = str(exc_index.value)
    assert "nomic-embed-text" in msg, msg
    assert "768" in msg and "1024" in msg, msg
    # fail-closed: bei falscher Dimension wird nichts upserted
    assert s.client.count(store_module.COLLECTION).count == 0

    # retrieve_secure: gleicher Fehlerpfad fuer die Query
    with pytest.raises(ValueError) as exc_query:
        s.retrieve_secure("Frage", ["all"])
    assert "nomic-embed-text" in str(exc_query.value), str(exc_query.value)

    # passende Dimension laeuft durch (kein Fehlalarm)
    monkeypatch.setattr(
        store_module, "get_embedding", lambda text, cfg=None: [0.1] * store_module.EMBED_DIM
    )
    assert s.index_chunks([{"text": "Server SRV-01 hat 64 GB RAM.", "source": "a.md",
                            "access_group": "all"}]) == 1
    assert s.retrieve_secure("Frage", ["all"], top_k=1)
    RESULTS.append({"id": "CFG-embed-dim", "status": "ok"})
