"""IAM-Anbindung: Nutzergruppen aus LDAP/AD/Keycloak -> access_group-Mapping.

Liefert die ``user_groups`` aus einem Verzeichnis, statt sie vom Aufrufer
uebernehmen zu muessen. Unterstuetzte Wege:
- LDAP/AD: ``ldap3``-Bind + ``search`` auf ``memberOf`` (bzw. gruppen-seitig ``member``).
- Keycloak/OIDC: ``groups``-Claim aus dem Access-/ID-Token des SSO-Logins.

Die Verzeichnis-Gruppen werden ueber ``ROLE_TO_ACCESS_GROUP`` auf die internen
Access-Groups der RAG-Pipeline abgebildet. ``all`` ist immer enthalten.
"""
from __future__ import annotations

import re
from typing import Any, Callable

# LDAP-Attributnamen (Konfiguration, keine Nutzereingabe) - nur einfache Bezeichner.
_ATTR_RE = re.compile(r"^[A-Za-z][A-Za-z0-9-]*$")

# Verzeichnis-Gruppe (DN bzw. Keycloak-Gruppenpfad) -> interne access_group
ROLE_TO_ACCESS_GROUP: dict[str, str] = {
    "cn=it,ou=groups": "all",
    "cn=hr,ou=groups": "hr_confidential",
    "cn=management,ou=groups": "management",
    # Keycloak-/OIDC-Gruppenpfade
    "it": "all",
    "hr": "hr_confidential",
    "/hr": "hr_confidential",
    "/management": "management",
}


def _normalize_role(role: Any) -> str:
    """Verzeichnis-Gruppe fuer den Mapping-Lookup normalisieren.

    Wie im ACL-Import: trimmen und casefolden. Zusaetzlich werden Leerzeichen
    um Kommas entfernt, weil DNs ueblicherweise als "CN=HR, OU=Groups"
    geschrieben werden, die Mapping-Schluessel aber ohne Leerzeichen notiert
    sind.
    """
    text = str(role).strip().casefold()
    return re.sub(r"\s*,\s*", ",", text)


def _access_group_for(role: Any, mapping: dict[str, str]) -> str | None:
    """Interne access_group zu einer Verzeichnis-Gruppe (case-insensitiv, getrimmt)."""
    key = _normalize_role(role)
    if not key:
        return None
    normalized = {_normalize_role(k): str(v).strip() for k, v in mapping.items()}
    return normalized.get(key)


def _ldap_escape(value: str) -> str:
    """Escaped die fuenf reservierten Zeichen nach RFC 4515 (keine LDAP-Injection).

    Reserviert sind ``\\``, ``*``, ``(``, ``)`` und NUL; Nicht-ASCII- und
    Steuerzeichen bleiben unveraendert.
    """
    out: list[str] = []
    for ch in value:
        if ch == "\\":
            out.append("\\5c")
        elif ch == "*":
            out.append("\\2a")
        elif ch == "(":
            out.append("\\28")
        elif ch == ")":
            out.append("\\29")
        elif ch == "\x00":
            out.append("\\00")
        else:
            out.append(ch)
    return "".join(out)


class MockLDAP:
    """Minimaler Ersatz fuer einen LDAP/AD-Bind (real: ldap3 / Keycloak-Admin-API)."""

    def __init__(self, directory: dict[str, list[str]]) -> None:
        self._dir = directory

    def groups_of(self, user: str) -> list[str]:
        return list(self._dir.get(user, []))


def user_groups_from_ldap(user: str, ldap: MockLDAP) -> list[str]:
    """Liefert die internen access_groups eines Nutzers aus seinen Verzeichnis-Gruppen."""
    groups = {"all"}
    for role in ldap.groups_of(user):
        mapped = _access_group_for(role, ROLE_TO_ACCESS_GROUP)
        if mapped:
            groups.add(mapped)
    return sorted(groups)


def groups_from_oidc_claims(claims: dict, claim: str = "groups") -> list[str]:
    """Keycloak/Azure-AD: interne access_groups aus dem OIDC-``groups``-Claim.

    ``claims`` ist der dekodierte ID-/Access-Token. Produktiv kommt er aus dem
    SSO-Login (z. B. FastAPI-Abhaengigkeit auf ``request.state.user``).
    """
    groups = {"all"}
    for role in claims.get(claim, []) or []:
        mapped = _access_group_for(role, ROLE_TO_ACCESS_GROUP)
        if mapped:
            groups.add(mapped)
    return sorted(groups)


class LdapAdapter:
    """Produktions-Adapter fuer LDAP/AD (memberOf-Suche).

    Connection-Protokoll fuer ``connection_factory`` (ohne ldap3/Netz testbar):
      conn = connection_factory(server, bind_user, bind_password)
      conn.search(base_dn, search_filter, attributes=[group_attr]) -> list[entries]
      conn.unbind()  # optional; sonst conn.close()
    Jede Entry liefert die Gruppenwerte unter ``group_attr`` (Attribut oder
    Dict-Key, einzeln als str oder als Liste von str). Die Verbindung wird nach
    der Suche in jedem Fall geschlossen (auch bei Fehlern).
    Suchfilter: ``(<user_attr>=<escaped user>)`` mit den fuenf reservierten
    Zeichen nach RFC 4515 escaped.

    Ohne ``server`` faellt der Adapter auf ``directory`` zurueck. Mit ``server``
    und ohne ``connection_factory`` wird ``ldap3`` importiert; fehlt es, gibt es
    einen klaren RuntimeError. ``ldap3`` ist eine optionale Abhaengigkeit.
    """

    def __init__(
        self,
        server: str | None = None,
        user: str | None = None,
        password: str | None = None,
        base_dn: str | None = None,
        directory: dict[str, list[str]] | None = None,
        user_attr: str = "sAMAccountName",
        group_attr: str = "memberOf",
        connection_factory: Callable[[str, str | None, str | None], Any] | None = None,
    ) -> None:
        for name, value in (("user_attr", user_attr), ("group_attr", group_attr)):
            if not isinstance(value, str) or not _ATTR_RE.fullmatch(value):
                raise ValueError(f"LdapAdapter: invalid {name}: {value!r}")
        if server:
            if not isinstance(base_dn, str) or not base_dn.strip():
                raise ValueError(f"LdapAdapter: base_dn required when server is set: {base_dn!r}")
            if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in base_dn):
                raise ValueError("LdapAdapter: base_dn must not contain control characters")
            if "=" not in base_dn:
                raise ValueError(f"LdapAdapter: invalid base_dn (missing '='): {base_dn!r}")
        self.server, self.user, self.password, self.base_dn = server, user, password, base_dn
        self._dir = directory or {}
        self.user_attr = user_attr
        self.group_attr = group_attr
        self.connection_factory = connection_factory

    def _connect(self) -> Any:
        if self.connection_factory is not None:
            return self.connection_factory(self.server, self.user, self.password)
        try:
            import ldap3  # type: ignore[import-not-found]
        except ImportError as exc:
            raise RuntimeError(
                "LdapAdapter: server gesetzt, aber ldap3 ist nicht installiert "
                "(optionale Abhaengigkeit) und keine connection_factory uebergeben."
            ) from exc
        server = ldap3.Server(self.server)
        return ldap3.Connection(server, self.user, self.password, auto_bind=True)

    @staticmethod
    def _entry_groups(entry: Any, group_attr: str) -> list[str]:
        value: Any = None
        if hasattr(entry, group_attr):
            value = getattr(entry, group_attr)
        elif isinstance(entry, dict):
            value = entry.get(group_attr)
        if value is None:
            return []
        if isinstance(value, (list, tuple, set)):
            return [str(v) for v in value]
        return [str(value)]

    @staticmethod
    def _close(conn: Any) -> None:
        """Verbindung schliessen: ``unbind()`` wenn vorhanden, sonst ``close()``."""
        unbind = getattr(conn, "unbind", None)
        if callable(unbind):
            unbind()
            return
        close = getattr(conn, "close", None)
        if callable(close):
            close()

    def groups_of(self, user: str) -> list[str]:
        if not user or not str(user).strip():
            return []
        if self.server:
            search_filter = f"({self.user_attr}={_ldap_escape(str(user))})"
            conn = self._connect()
            try:
                conn.search(self.base_dn, search_filter, attributes=[self.group_attr])
                groups: list[str] = []
                for entry in conn.entries or []:
                    groups.extend(self._entry_groups(entry, self.group_attr))
                return groups
            finally:
                self._close(conn)
        return list(self._dir.get(user, []))
