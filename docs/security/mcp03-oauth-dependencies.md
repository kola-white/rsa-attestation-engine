# MCP-03 OAuth dependency boundary

Checked December 13, 2026 for the in-progress connector; production remains at
the accepted `6df62c9` baseline. This is implementation evidence, not platform
approval or final production acceptance.

OAuth protocol processing uses upstream Ory Fosite v0.49.0. New protocol or
cryptographic implementations are not substituted for it. Only public clients,
authorization code, S256 PKCE, exact resource/audience and scopes, rotating
refresh tokens and revocation are installed. Password, implicit, client
credentials, OIDC/JAR/JWE and JWT client assertions are excluded. Client metadata
cannot install a JWKS URL or keys. Authorization/token/revocation inputs reject
unsupported protocol parameters before reaching those optional SDK paths.

The initial source scan identified transitive dependency findings. Published
fixed minima applied to this new boundary include go-jose/v3 v3.0.5, gRPC
v1.83.2, OpenTelemetry core/SDK/OTLP v1.47.0 and Zipkin exporter v1.45.0, together
with required transitive minima. No tracing backend or exporter is configured.

After these updates, govulncheck v1.9.0 source analysis of `internal/connectorauth`
reports no called vulnerability findings. It still reports package/module IDs
GO-2026-6810, GO-2026-6811, GO-2026-6812 and GO-2026-6813 in the upstream SDK's
go-jose/v3 dependency. These have no fixed v3 version in the checked records.
The affected JWK/JWE/JSON crypto paths are not reported called by this boundary;
opaque OAuth access tokens do not pass through the application's JWT parser.
This is a scoped applicability finding, not a patched-v3 or zero-vulnerability
claim. Reassess if client assertions, JWK fetching or OIDC/JWE are introduced.
Actual release-binary scans and full regression evidence remain required.

Fosite's upstream generic cache dependency pins Ristretto v1.0.0, a retracted
API-versioning tag. The suggested v0.2.0 replacement was tested and is API
incompatible with Fosite's generic cache types; no forced replacement or local
cache fork is retained. The upstream pin remains explicit. The source scan
reports no vulnerability ID for that cache. Supplier/version risk remains part
of the connector release review; no general security exception is created.

Raw before/after scan streams remain private implementation evidence. No
vulnerability allowlist or production security gate was weakened.

Primary references: [Fosite](https://github.com/ory/fosite),
[Go vulnerability database](https://vuln.go.dev/),
[MCP authorization](https://modelcontextprotocol.io/specification/2025-11-25/basic/authorization),
[OpenAI authentication](https://developers.openai.com/plugins/build/auth).
