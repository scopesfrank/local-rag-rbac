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
