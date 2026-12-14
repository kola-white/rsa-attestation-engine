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

### Linked application checkpoint

The later Linux/amd64 Go1.26.12 build links the application wiring. Its binary
scan reports the seven IDs already dispositioned in the accepted baseline,
plus GO-2026-6810–6813. Main-entry source analysis now also reports potential
GO-2026-6810/6812/6813 paths through Fosite's default JWT client authentication
fallback. The earlier package-only scan's zero-called result must not be used
as a zero-called claim for the linked server.

Cvera explicitly configures Fosite's public-client `none` strategy: it resolves
only an existing public client and rejects Authorization, client secrets,
assertions, JWKs and remote request objects. The default JWT client strategy is
not selected by this configuration. HTTP token/revocation whitelists independently
reject the same optional inputs before SDK dispatch, and registration cannot
install an OpenID/JWKS client. Tests exercise this configured SDK strategy behind
the HTTP whitelist as well as the public HTTP rejection paths. Authorization
code, PKCE, opaque-token cryptography and refresh/revocation remain SDK functions.

The optional fallback code remains linked and statically reported; no patched
go-jose/v3 version or scan-clean binary is claimed. Adding client assertions,
JWK clients or OIDC is excluded and requires a fresh dependency/security review.
No vulnerability allowlist or existing release gate is relaxed. Raw linked
binary and main-source scan streams are retained as implementation evidence;
the final committed release and its disposition review remain release gates.

Fosite's upstream generic cache dependency pins Ristretto v1.0.0, a retracted
API-versioning tag. The suggested v0.2.0 replacement was tested and is API
incompatible with Fosite's generic cache types; no forced replacement or local
cache fork is retained. The upstream pin remains explicit. The source scan
reports no vulnerability ID for that cache. Supplier/version risk remains part
of the connector release review; no general security exception is created.

Raw before/after scan streams remain private implementation evidence. No
vulnerability allowlist or production security gate was weakened.

### Exact committed artifact review

On December 14, 2026 UTC, clean commit
`4c2e59b6a9def1e1336cebe3c5dcf9bb3f019892` was cross-built with Go1.26.12,
CGO disabled, Linux/amd64 and the exact revision stamp. All three binaries were
scanned using govulncheck v1.9.0; none reports the blocked target IDs
GO-2026-6611/6809/6859. These are direct committed binary builds, not evidence of
a deployed image; CI's actual Docker build and provenance checks remain required.

- API: the same seven baseline IDs plus GO-2026-6810–6813. Source analysis reports
  five potential call records for three of those IDs (6810/6812/6813), through
  the default JWT client-authentication fallback described above. The explicit
  public `none` strategy and independent HTTP/registration guards remain the
  runtime applicability boundary. No zero-called claim is made for the API.
- Publisher: the same seven accepted baseline IDs; the new watch mode repeats
  the existing leased, journaled operation and introduces no auth/issuer policy.
- Dormant owner tool: six baseline IDs (without the API's QUIC finding) plus the
  same four optional go-jose/v3 IDs. Its source-entry scan reports no called
  records for those four. It imports protected configuration validation and
  existing public verification; it starts no OAuth provider or network listener,
  invokes no JWT client-authentication strategy and accepts no remote requests.
  Owner database access and strict protected-file input remain mandatory.

The new API and owner-tool release checks now reject unknown advisory IDs in
addition to the existing blocked targets. Known IDs require these narrowly scoped
applicability dispositions and the protocol regressions; this does not permit
new JWT/JWK/OIDC paths or waive a security finding in another configuration.
The existing publisher gate remains unchanged. Raw binary/source streams,
compiler metadata, checksums and source revision are retained in protected
MCP-03 evidence. Actual publication/genuine activation still require their own
accepted security, privacy, foundation and operational gates.

Primary references: [Fosite](https://github.com/ory/fosite),
[Go vulnerability database](https://vuln.go.dev/),
[MCP authorization](https://modelcontextprotocol.io/specification/2025-11-25/basic/authorization),
[OpenAI authentication](https://developers.openai.com/plugins/build/auth).
