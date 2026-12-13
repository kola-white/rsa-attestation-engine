# MCP-03 implementation checkpoint

Authorized December 13, 2026 against production baseline `6df62c9`.
A1/A2 are accepted and closed; their documented residual PITR limitation is not
reopened. Owner separately confirmed Apache-2.0 distribution metadata alignment.

Scope is the REQUIRED NOW work in the existing MCP-03 proposal. No further
feasibility work. No billing, paid entitlements, enterprise sales, LinkedIn code,
new infrastructure or expenditure. External activation, account registration,
marketplace submission/publication and outreach remain separately gated.

Tara's independent adjudication and the genuine issuance hold remain protected.
Engineering uses isolated synthetic material until genuine acceptance is possible;
synthetic acceptance never establishes a genuine gate.

## Implementation order

1. Shared bounded encrypted PostgreSQL state and recovery epoch; no production
   schema application or permissions enabled by source changes.
2. Maintained OAuth authorization-code/PKCE implementation, resource/audience
   binding, account connection and session revocation using existing identity.
3. Shared transaction/holder handoff/reference/receipt service invoking the
   existing holderpresentation and portabletrust engines.
4. Official SDK Streamable HTTP adapter and ordinary API access to that service;
   preserve the local MCP-01 stdio synthetic contract.
5. Self-service holder/client workflow, operational freshness/limits/privacy
   instrumentation, publication materials and scoped conformance/security tests.

OAuth protocol processing uses Ory Fosite rather than new protocol/crypto code.
Only authorization code, S256 PKCE and refresh/revocation are in scope; password,
implicit, client-credentials and issuer powers are excluded. Secrets and raw
presentations never enter agent-visible tool arguments or ordinary logs.

## Acceptance tracking

All nine AC-M3 gates remain open until their evidence is captured. Implementation
completion, submission readiness, actual publication and final M-3 acceptance
are distinct. Actual platform approval and independent human accessibility cannot
be manufactured by tests. Genuine credential coverage and acquisition remain an
explicit launch dependency, not a reason to block independent engineering.

Current branch: `feat/mcp03-accessibility`. No MCP-03 production changes yet.

### Checkpoint 1 — state and OAuth foundation

Implemented migration29 (disabled), authenticated encrypted state with revision
checks/replay tombstones and bounded retention/storage, plus Ory Fosite
authorization code/S256/resource binding, explicit browser connection, public
client registration, refresh rotation/reuse revocation and revocation endpoints.
These handlers are not yet mounted in the application. Integration with the
shared verification/holder workflow remains in progress.

Real isolated PostgreSQL/TLS race tests pass for the connection flow, decline,
wrong resource/PKCE, code concurrency, JWT passthrough denial, encryption,
hostile default grants, rollback, stale writes, ciphertext rollback and epochs.
CI explicitly supplies the connector test database; no production DSN fallback.
Dependency security scope is recorded in `docs/security/mcp03-oauth-dependencies.md`.

Engineering gates remain incomplete. No genuine/publication/accessibility gate
is satisfied by these synthetic tests.

M-3 Accessibility → M-2 Adoption → M-1 Dependency → M-0 Monetization → M+.
