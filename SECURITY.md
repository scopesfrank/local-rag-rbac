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

## Known limitations

- The ACL marker (`[VERTRAULICH]`) is a prototype; production should ingest the source ACL.
- The IAM mapping is a mock LDAP prototype (see `iam.py`).
- Attack hardening is at a baseline (prompt hardening, marker redaction, dedup); a baseline
  adaptive test runs in the suite, deeper adaptive evaluation is future work. See the README
  "Known limitations" section.
