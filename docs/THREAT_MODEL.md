# Threat model

Focus: the confidentiality guarantee (RBAC) and the trustworthiness of answers (grounding).

## Assets

- Access-controlled document chunks (the whole point: some chunks are restricted to groups such as `management`).
- The integrity of answers (no fabrication, no cross-tenant leakage).

## Threats and mitigations

| Threat | Description | Mitigation |
|---|---|---|
| ACL bypass | A caller retrieves chunks their group may not see | RBAC **pre-filter** at retrieval; unauthorized chunks are never returned |
| Prompt injection | A document instructs the model to ignore rules | Prompt hardening; marker redaction across context and answer, stripping format/zero-width characters before matching; flags-only injection heuristic (`hardening.detect_injection`) runs on the sanitized query in `store.retrieve_secure` and writes its flags to the audit record (`injection_flags`; logged only, not blocked); injection test case and six red-team payload classes |
| Query obfuscation | Control/format characters or zero-width characters hide a payload or marker | `hardening.sanitize_query` runs before embedding (strips Cc/Cf, normalises whitespace, bounds length); `_redact` strips format characters before matching |
| Adaptive injection | Multi-stage or obfuscated payloads (zero-width, authority claim, quote hijack) | `docs/poisoned_chain.md` test; red-team classes `zero_width_obfuscated`, `authority_switch`, `quote_hijack`; marker redaction removes obfuscated canaries |
| Retrieval flooding | Many near-duplicate chunks push out the relevant ones | Near-duplicate de-duplication over a large pool; `hardening.retrieval_anomaly` records pool size, duplicate ratio and `suspected_flooding` (ratio >= 0.5 and pool >= 10) in the retrieval audit log; flooding test case |
| Hallucination | The model answers without evidence | Fail-closed gate: missing evidence -> `BLOCKED_NO_EVIDENCE` |
| Cross-tenant leakage | One tenant reads another's data | Pre-filter by group **and** `tenant` (chunk payload `tenant`, default `default`, filter always applied in `retrieve_secure`); auth/retrieval audit logs record `tenant`; unit test `test_tenant_isolation` |
| Data exfiltration to cloud | Content leaves the machine | Fully local; no cloud calls |

## Open / accepted risks

- Source ACL import (SharePoint/Confluence) exists in `acl_source.py`; the sample dataset uses a Confluence export. Unmappable permissions fail closed to `__restricted__`, and the live API fetchers are not covered by automated tests (no network).
- `iam.LdapAdapter` implements the LDAP/AD bind via optional `ldap3` or an injectable `connection_factory` with escaping of the five reserved RFC 4515 characters; a live bind is not covered by automated tests (no network, `ldap3` not installed). Keycloak token validation is left to the calling SSO layer.
- Attack hardening now includes query sanitizing, a flags-only injection heuristic (it logs `injection_flags` to the retrieval audit and never blocks or edits), zero-width/format-obfuscated marker redaction, retrieval anomaly metrics (`anomaly`) and raw query length (`query_raw_len`) in the audit log and six fixed red-team payload classes. The heuristic is pattern-based and can be evaded by an adaptive attacker; blocking/escalation on anomaly or injection flags and a broader false-positive evaluation are future work.
- `tenant` is a caller parameter of `store.retrieve_secure`; binding it to the authenticated identity is the job of the SSO/gateway layer. The `gate_bridge.py` path calls `retrieve_secure` with the audit user from the OpenAI request field `user` (fallback `bridge:<model>`) and writes a retrieval audit record (`audit/retrieval.jsonl`, overridable via `RAG_AUDIT_PATH`).
