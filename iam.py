"""IAM-Prototyp: Nutzergruppen aus LDAP/AD/Keycloak -> access_group-Mapping.

Zeigt, wie die ``user_groups`` aus einem echten Verzeichnis kommen, statt vom
Aufrufer uebergeben zu werden. Produktiv:
- LDAP/AD: ``ldap3``-Bind + ``search`` auf ``memberOf`` (bzw. gruppen-seitig ``member``).
- Keycloak/OIDC: ``groups``-Claim aus dem Access-/ID-Token des SSO-Logins.

Die Verzeichnis-Gruppen werden ueber ``ROLE_TO_ACCESS_GROUP`` auf die internen
Access-Groups der RAG-Pipeline abgebildet. ``all`` ist immer enthalten.
"""
from __future__ import annotations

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
        mapped = ROLE_TO_ACCESS_GROUP.get(role)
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
        mapped = ROLE_TO_ACCESS_GROUP.get(role)
        if mapped:
            groups.add(mapped)
    return sorted(groups)


class LdapAdapter:
    """Produktions-Adapter-Skizze fuer LDAP/AD (memberOf-Suche).

    Ohne installiertes ``ldap3`` oder ohne ``server`` faellt der Adapter auf ein
    lokales Verzeichnis (``directory``) zurueck - so ist er testbar und laeuft
    im Dev-Setup ohne echten Directory-Server.
    """

    def __init__(
        self,
        server: str | None = None,
        user: str | None = None,
        password: str | None = None,
        base_dn: str | None = None,
        directory: dict[str, list[str]] | None = None,
    ) -> None:
        self.server, self.user, self.password, self.base_dn = server, user, password, base_dn
        self._dir = directory or {}

    def groups_of(self, user: str) -> list[str]:
        if self.server:
            # Produktiv (Skizze):
            #   import ldap3
            #   conn = ldap3.Connection(ldap3.Server(self.server), self.user, self.password, auto_bind=True)
            #   conn.search(self.base_dn, f"(sAMAccountName={user})", attributes=["memberOf"])
            #   return [str(e.memberOf) for e in conn.entries]
            raise NotImplementedError("LDAP-Bind im Prototyp nicht implementiert")
        return list(self._dir.get(user, []))
