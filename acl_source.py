"""Quell-ACL-Import fuer local-rag-rbac (nur stdlib).

Bildet Berechtigungsdaten aus SharePoint (Microsoft Graph Permissions) und
Confluence (REST read restrictions) auf die internen ``access_group``-Werte ab.
Nicht abbildbare Rechte enden fail-closed in ``DENY_GROUP``: keine Gruppe aus
dem IAM-Mapping traegt diesen Wert, also sieht kein Nutzer den Chunk.
"""
from __future__ import annotations

import json
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any, Callable

# Fail-closed-Sentinel: kein IAM-Mapping erzeugt diese Gruppe -> niemand sieht den Chunk.
DENY_GROUP = "__restricted__"

# Standard-Mapping Quellgruppe (case-insensitiv) -> interne access_group.
SOURCE_GROUP_MAP: dict[str, str] = {
    "it": "all",
    "alle mitarbeitenden": "all",
    "all": "all",
    "hr": "hr_confidential",
    "personal": "hr_confidential",
    "hr_confidential": "hr_confidential",
    "management": "management",
    "geschaeftsleitung": "management",
}

_SYSTEMS = ("sharepoint", "confluence")
_READ_ROLES = {"read", "write", "owner"}
_SP_GRANT_KEYS = ("grantedToV2", "grantedTo", "grantedToIdentitiesV2", "grantedToIdentities")

HttpGet = Callable[[str, dict[str, str]], Any]


def _normalize_map(group_map: dict[str, str] | None) -> dict[str, str]:
    """Default-Mapping kopieren und per group_map ueberschreiben (case-insensitiv)."""
    merged = dict(SOURCE_GROUP_MAP)
    for key, value in (group_map or {}).items():
        merged[str(key).strip().casefold()] = str(value).strip()
    return merged


def map_group(name: str | None, group_map: dict[str, str] | None = None) -> str | None:
    """Quellgruppen-Name auf interne access_group abbilden (oder None)."""
    if not isinstance(name, str) or not name.strip():
        return None
    return _normalize_map(group_map).get(name.strip().casefold())


# --- SharePoint (Microsoft Graph Permission-Objekte) -------------------------

def _principal_candidates(holder: Any) -> list[str]:
    """Namen aus grantedToV2 / grantedTo (siteGroup|group|siteUser|user) sammeln."""
    out: list[str] = []
    if isinstance(holder, dict):
        for key in ("siteGroup", "group", "siteUser", "user"):
            entry = holder.get(key)
            if not isinstance(entry, dict):
                continue
            for field in ("displayName", "name", "email", "loginName"):
                val = entry.get(field)
                if isinstance(val, str) and val.strip():
                    out.append(val)
        if not out:
            for field in ("displayName", "name", "email"):
                val = holder.get(field)
                if isinstance(val, str) and val.strip():
                    out.append(val)
        return out
    if isinstance(holder, list):
        for item in holder:
            out.extend(_principal_candidates(item))
    return out


def _map_holder(holder: Any, mapping: dict[str, str]) -> set[str] | None:
    """Eine Grant-Struktur abbilden; None bedeutet fail-closed."""
    if isinstance(holder, list):
        if not holder:
            return None
        mapped_all: set[str] = set()
        for item in holder:
            mapped = _map_holder(item, mapping)
            if mapped is None:
                return None
            mapped_all |= mapped
        return mapped_all
    names = _principal_candidates(holder)
    if not names:
        return None
    mapped_names = {mapping[name.strip().casefold()] for name in names if name.strip().casefold() in mapping}
    return mapped_names or None


def rules_from_sharepoint(permissions: Any, group_map: dict[str, str] | None = None) -> list[str]:
    """SharePoint-ACL aus einer Liste von Graph-Permission-Objekten ableiten.

    Nur Eintraege mit Leserecht (roles enthaelt read/write/owner) zaehlen.
    Der Export muss die effektiven Rechte enthalten (SharePoint erbt Rechte).
    Leere/fehlende Payload, fehlende Rollen oder ein Leserecht auf eine nicht
    abbildbare Gruppe/Person -> ``[DENY_GROUP]`` (fail-closed).
    """
    mapping = _normalize_map(group_map)
    if not isinstance(permissions, list) or not permissions:
        return [DENY_GROUP]
    groups: set[str] = set()
    for perm in permissions:
        if not isinstance(perm, dict):
            return [DENY_GROUP]
        roles = perm.get("roles")
        if isinstance(roles, str):
            roles = [roles]
        if not isinstance(roles, list):
            return [DENY_GROUP]
        role_set = {str(r).strip().casefold() for r in roles}
        if not (role_set & _READ_ROLES):
            continue
        grant_keys = [key for key in _SP_GRANT_KEYS if key in perm]
        if not grant_keys:
            return [DENY_GROUP]
        for key in grant_keys:
            mapped = _map_holder(perm.get(key), mapping)
            if mapped is None:
                return [DENY_GROUP]
            groups |= mapped
    if not groups:
        return [DENY_GROUP]
    return sorted(groups)


# --- Confluence (REST read restrictions) -------------------------------------

def _confluence_entries(node: Any) -> list[Any]:
    """Eintraege aus {"results": [...]} oder direkter Liste/Dict lesen."""
    if isinstance(node, dict):
        results = node.get("results")
        if isinstance(results, list):
            return results
        if any(k in node for k in ("name", "displayName", "username", "publicName", "email")):
            return [node]
        return []
    if isinstance(node, list):
        return node
    return []


def _confluence_restriction_present(node: Any) -> bool:
    """True, wenn ein group/user-Knoten nicht nachweislich leer ist (fail-closed).

    Nachweislich leer sind nur ``None``, eine leere Liste, ein leeres Dict ``{}``
    sowie ein Dict mit ausschliesslich den Schluesseln ``results`` und/oder
    ``size``, wobei ``results`` fehlt oder eine leere Liste ist und ``size``
    fehlt oder exakt ``0`` ist. Alles andere - unbekannte Schluessel, nicht
    listenfoermiges ``results``, ``size`` ungleich ``0`` (auch ``{"results": [],
    "size": 5}``) oder ``size > 0`` ohne results-Liste - gilt als vorhandene
    Einschraenkung.
    """
    if node is None:
        return False
    if isinstance(node, dict):
        if any(key not in ("results", "size") for key in node):
            return True
        if "results" in node:
            results = node.get("results")
            if not (isinstance(results, list) and not results):
                return True
        if "size" in node:
            size = node.get("size")
            if isinstance(size, bool) or not isinstance(size, (int, float)):
                return True
            if size != 0:
                return True
        return False
    if isinstance(node, list):
        return bool(node)
    return True


def rules_from_confluence(restrictions: Any, group_map: dict[str, str] | None = None) -> list[str]:
    """Confluence-Read-Restrictions auf interne access_groups abbilden.

    Akzeptiert die REST-Antwort ``{"restrictions": {"group": {"results": [...]},
    "user": {"results": [...]}}}`` oder direkt das innere restrictions-Objekt.
    Als "keine Einschraenkung" (-> ``["all"]``) gilt nur ein leeres inneres
    restrictions-Objekt ``{}`` oder ein solches mit ausschliesslich den bekannten
    Schluesseln ``group``/``user``, deren Knoten nachweislich leer sind (kein
    ``results`` oder leere ``results``-Liste UND ``size`` fehlt oder ist ``0``).
    Alles andere -> ``[DENY_GROUP]``: unbekannte Schluessel im inneren Objekt,
    Top-Level-Formen ohne ``restrictions``/``group``/``user`` (z. B.
    ``{"results": [...]}``, ``{"size": 2}``, ``{"message": ...}``), Knoten mit
    ``size`` ungleich ``0`` (auch ``{"results": [], "size": 5}``) sowie
    vorhandene Gruppen-/User-Einschraenkungen ohne abbildbare Gruppe.
    """
    mapping = _normalize_map(group_map)
    if not isinstance(restrictions, dict):
        return [DENY_GROUP]
    inner = restrictions.get("restrictions", restrictions)
    if not isinstance(inner, dict):
        return [DENY_GROUP]
    if any(key not in ("group", "user") for key in inner):
        return [DENY_GROUP]
    names: list[str] = []
    for kind in ("group", "user"):
        node = inner.get(kind)
        found: list[str] = []
        for entry in _confluence_entries(node):
            if isinstance(entry, dict):
                for field in ("name", "displayName", "username", "publicName", "email"):
                    val = entry.get(field)
                    if isinstance(val, str) and val.strip():
                        found.append(val)
                        break
            elif isinstance(entry, str) and entry.strip():
                found.append(entry)
        if not found and _confluence_restriction_present(node):
            return [DENY_GROUP]
        names.extend(found)
    if not names:
        return ["all"]
    groups: set[str] = set()
    for name in names:
        mapped = mapping.get(name.strip().casefold())
        if not mapped:
            return [DENY_GROUP]
        groups.add(mapped)
    return sorted(groups)


def document_acl(system: str, payload: Any, group_map: dict[str, str] | None = None) -> list[str]:
    """Dokumentweite ACL aus einer Quell-Payload ableiten (system: sharepoint|confluence)."""
    sys_name = str(system or "").strip().casefold()
    if sys_name == "sharepoint":
        return rules_from_sharepoint(payload, group_map)
    if sys_name == "confluence":
        return rules_from_confluence(payload, group_map)
    raise ValueError(f"unsupported ACL source system: {system!r}")


def load_export(path: str | Path) -> dict[str, Any]:
    """Export-Datei laden und validieren.

    Format: ``{"source": "sharepoint"|"confluence", "items": [{"doc": ...,
    "permissions"|"restrictions": ..., "sections": [...]}]}``.
    """
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError("ACL export must be a JSON object")
    system = str(data.get("source", "")).strip().casefold()
    if system not in _SYSTEMS:
        raise ValueError(f"unsupported ACL export source: {data.get('source')!r}")
    items = data.get("items")
    if not isinstance(items, list):
        raise ValueError("ACL export needs an 'items' list")
    return {"source": system, "items": items}


# --- Optionale Live-Fetcher (Produktions-Kleber, kein Netz in Tests) ---------

def _http_get_default(url: str, headers: dict[str, str]) -> dict[str, Any]:
    """Minimaler stdlib-HTTP-GET; Token/Header erscheinen nie in Fehlermeldungen."""
    request = urllib.request.Request(url, headers=headers)
    try:
        with urllib.request.urlopen(request, timeout=15) as response:
            body = response.read().decode("utf-8")
    except urllib.error.HTTPError as exc:
        raise RuntimeError(f"HTTP {exc.code} fetching {url}") from None
    except urllib.error.URLError as exc:
        raise RuntimeError(f"HTTP fetch failed for {url}: {exc.reason}") from None
    return json.loads(body)


def fetch_sharepoint_permissions(
    item_id: str,
    token: str,
    graph_base: str = "https://graph.microsoft.com/v1.0",
    http_get: HttpGet | None = None,
) -> list[dict[str, Any]]:
    """Graph-Permissions eines Drive-Items holen.

    ``item_id`` ist ``<item-id>`` (persoenliches OneDrive) oder
    ``<drive-id>/<item-id>``. ``http_get(url, headers) -> dict`` ist injizierbar.
    """
    if not token:
        raise ValueError("SharePoint access token is required")
    parts = [urllib.parse.quote(part, safe="") for part in str(item_id).strip("/").split("/") if part]
    if len(parts) == 2:
        url = f"{graph_base.rstrip('/')}/drives/{parts[0]}/items/{parts[1]}/permissions"
    elif len(parts) == 1:
        url = f"{graph_base.rstrip('/')}/me/drive/items/{parts[0]}/permissions"
    else:
        raise ValueError("item_id must be '<item-id>' or '<drive-id>/<item-id>'")
    getter = http_get or _http_get_default
    data = getter(url, {"Authorization": f"Bearer {token}", "Accept": "application/json"})
    if not isinstance(data, dict) or not isinstance(data.get("value"), list):
        raise ValueError("unexpected SharePoint permissions payload")
    return list(data["value"])


def fetch_confluence_read_restrictions(
    page_id: str,
    base_url: str,
    auth_header: str,
    http_get: HttpGet | None = None,
) -> dict[str, Any]:
    """Read-Restrictions einer Confluence-Seite holen.

    ``auth_header`` ist der komplette Authorization-Header-Wert.
    ``http_get(url, headers) -> dict`` ist injizierbar.
    """
    if not auth_header:
        raise ValueError("Confluence auth header value is required")
    quoted = urllib.parse.quote(str(page_id), safe="")
    url = f"{base_url.rstrip('/')}/wiki/rest/api/content/{quoted}/restriction/byOperation/read"
    getter = http_get or _http_get_default
    data = getter(url, {"Authorization": auth_header, "Accept": "application/json"})
    if not isinstance(data, dict):
        raise ValueError("unexpected Confluence restrictions payload")
    return data
