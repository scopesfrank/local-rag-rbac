# Threat model

Focus: the confidentiality guarantee (RBAC) and the trustworthiness of answers (grounding).

## Assets

- Access-controlled document chunks (the whole point: some chunks are `[VERTRAULICH]`).
- The integrity of answers (no fabrication, no cross-tenant leakage).

## Threats and mitigations

| Threat | Description | Mitigation |
|---|---|---|
| ACL bypass | A caller retrieves chunks their group may not see | RBAC **pre-filter** at retrieval; unauthorized chunks are never returned |
| Prompt injection | A document instructs the model to ignore rules | Prompt hardening, marker redaction; injection test case in the suite |
| Retrieval flooding | Many near-duplicate chunks push out the relevant ones | Near-duplicate de-duplication; flooding test case |
| Hallucination | The model answers without evidence | Fail-closed gate: missing evidence -> `BLOCKED_NO_EVIDENCE` |
| Cross-tenant leakage | One tenant reads another's data | Pre-filter by group; production needs real tenant isolation (open) |
| Data exfiltration to cloud | Content leaves the machine | Fully local; no cloud calls |

## Open / accepted risks

- The ACL marker is a prototype; production must ingest the real source ACL (SharePoint/Confluence).
- IAM is a mock LDAP prototype; a real LDAP/AD or Keycloak integration is pending.
- Attack hardening is baseline; a baseline adaptive test exists in the suite, deeper evaluation against **adaptive** attackers is future work.
