# Security Policy

## Reporting a vulnerability

Please report suspected vulnerabilities **privately** - do not open a public issue.

- Preferred: GitHub's [private vulnerability reporting](https://github.com/scopesfrank/local-rag-rbac/security/advisories/new).
- Alternatively, reach out via [LinkedIn](https://linkedin.com/in/scotti-frank).

## Design properties

- **Local-only / no cloud**: documents, embeddings and generation never leave the machine.
- **RBAC pre-filter**: access control is applied to retrieval, so a caller without the required
  group never receives the content - the model cannot leak what it never got.
- **Fail-closed**: missing evidence produces a blocked answer, not a fabricated one.
- **Citations required**: grounded answers reference their sources.
- **Tenant isolation**: every chunk carries a `tenant` (default `default`); `retrieve_secure`
  always filters on ACL and tenant, so no cross-tenant hit can be returned.
- **Audit logging**: `audit.log_retrieval` and `audit.log_auth` write JSON lines (metadata only,
  tenant included, no passwords or tokens). Retrieval records contain the sanitized query plus
  `query_raw_len` (raw length), `anomaly` and `injection_flags` (empty list when none).
- **LDAP injection hardening**: `iam.LdapAdapter` escapes the five reserved RFC 4515 characters
  in the search value and validates `user_attr`/`group_attr` against
  `^[A-Za-z][A-Za-z0-9-]*$` (`ValueError` otherwise); the bind uses optional `ldap3` or an
  injectable connection factory.
- **Query sanitizing**: `hardening.sanitize_query` strips control/format characters (including
  zero-width), normalises whitespace and bounds the query length before embedding; umlauts,
  digits and punctuation are preserved. `store.retrieve_secure` applies it automatically.
- **Injection heuristic**: `hardening.detect_injection` returns flag names for known pattern
  families (ignore instructions, role switch, system prompt, you-are-now, German "vergiss"
  phrasing, authority claim, exfiltration). `store.retrieve_secure` runs it on the sanitized
  query and writes the flags to the audit record as `injection_flags`. It is flags-only: it
  logs, neither blocks nor edits.
- **Retrieval anomaly**: `hardening.retrieval_anomaly` reports `pool_size`, `duplicate_ratio`
  and `suspected_flooding` (true at ratio >= 0.5 and pool >= 10); `store.retrieve_secure` writes
  the metrics to `audit.log_retrieval(..., anomaly=...)` (optional keyword-only field).
- **Obfuscated marker redaction**: `generate._redact` removes format/zero-width characters
  (e.g. U+200B, U+200C, U+200D, U+FEFF, U+00AD) before matching markers, for context and answer.

## Known limitations

- Source ACL import (`acl_source.py`) maps SharePoint/Confluence permissions to internal groups; unmappable grants fail closed to `__restricted__`. The sample uses a Confluence export file; the live fetchers are not exercised in tests.
- The IAM `LdapAdapter` supports a real LDAP/AD bind via optional `ldap3` or an injectable `connection_factory`, but no live directory is exercised in tests (`ldap3` is not in `requirements.txt`); the mock directory remains the test default, and Keycloak token validation stays with the calling SSO layer.
- Attack hardening covers query sanitizing, a flags-only injection heuristic, obfuscated marker
  redaction, retrieval anomaly metrics and six fixed red-team payload classes. The heuristic
  logs flags to the audit record and does not block; it is pattern-based, so an adaptive
  attacker can evade it. Automatic blocking/escalation and a broader false-positive evaluation
  are future work. See the README "Known limitations" section.
- `tenant` is a caller parameter of `store.retrieve_secure`; binding it to the authenticated
  identity is up to the SSO/gateway layer.
- The OpenAI-compatible bridge (`gate_bridge.py`) calls `retrieve_secure` without `audit_user`,
  so requests through the bridge path are not written to the retrieval audit log.
