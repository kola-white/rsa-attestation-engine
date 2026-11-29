# MCP-01 integration review

Accepted implementation `da1f732b87c788a6e8f651a571b62ae94757250f`, main baseline
`863f60bdb51c4982d5e2d60401451410f3865476`. The original local acceptance records,
including the disposable database OOM and recovery, are preserved unchanged.
Final reviewed feature and integrated SHAs belong in the PR closure record.

## Toolchain and scope

CI setup, Docker compiler, binary compiler/SBOM assertions, release evidence
manifest and Stage4B–4E execution pins now consistently use Go1.26.11. No language,
credential profile or verification rules changed. The release gate additionally
blocks GO-2026-6859, preserving its previous targeted security blocks.

The existing test job now executes and uploads the independent isolated Node20
MCP acceptance. It does not deploy an MCP endpoint. Revalidation is recorded in
`integration-review.json`; pre-merge and post-merge terminal results are recorded
separately in the PR.

## Dependency applicability

Source scans of the accepted baseline and candidate API used the same patched
Go1.26.11 toolchain and govulncheck1.9.0 database. Complete JSON streams were decoded;
module/package matches are distinguished from vulnerable-function call graphs.
All baseline and candidate API advisory IDs and called-advisory counts match.
MCP-01 keeps pgx5.8.0 unchanged. No broad dependency upgrade or scanner exception
was made.

| Advisory | MCP executable | Database-backed API disposition |
| --- | --- | --- |
| GO-2026-4771 / GO-2026-4772 | No called vulnerable function | `pgproto3.Backend.Receive`, Bind.Decode and FunctionCall.Decode are PostgreSQL **server-side** wire decoders. Cvera is a PostgreSQL client; neither API scan contains a call to these symbols. Affected dependency remains present; not declared patched. |
| [GO-2026-5004 / GHSA-j88v-2chj-qfwx](https://github.com/jackc/pgx/security/advisories/GHSA-j88v-2chj-qfwx) | No called vulnerable function; no database connection | API call graph conservatively reaches SanitizeSQL via pgx.Query. The advisory requires non-default simple protocol, a dollar-quoted SQL literal containing a parameter-like token, and attacker-controlled parameter data. No runtime Go SQL source contains dollar-quoted literals, no application path requests SimpleProtocol, and the API accepts no arbitrary SQL. The source uses fixed parameterized queries. Test/migration PL/pgSQL bodies are not API query interpolation. These required conditions are absent from the implemented API paths, regardless of a privately configured protocol default. Reassess if queries or protocol configuration change. |
| GO-2026-6859 | Patched Go1.26.11 build; no HTTP listener | CI and Docker now use the fixed compiler/stdlib. No disposition is inferred from the former stdio-only boundary. |
| [GO-2026-5764 / AWS EventStream decoder](https://github.com/aws/aws-sdk-go-v2/security/advisories/GHSA-xmrv-pmrh-hhx2) | No called vulnerable function | Baseline and candidate source scans report the same broad generated S3 call graph. Implemented storage uses ordinary PutObject/GetObject/presigning, not EventStream operations. The GetObject/PutObject implementations contain no EventStream decoder. No new EventStream response path is enabled. Dependency is not declared fixed. |
| [GO-2025-4233](https://github.com/quic-go/quic-go/security/advisories/GHSA-g754-hx8w-x2g6) / [GO-2026-5676](https://github.com/quic-go/quic-go/security/advisories/GHSA-vvgj-x9jq-8cj9) | No called vulnerable function | Both API scans report only generic HTTP3.Error formatting paths. The API starts net/http.Server.ListenAndServe, not a QUIC listener; it configures no HTTP3 client. Required QPACK header/trailer decoding is not an implemented transport. No new exposure. |

This is an applicability disposition for inspected code and this integration,
not a blanket clearance, forensic finding or assertion that affected libraries
are patched. Other module/package-only matches remain in the private scan archive.
No new or increased API advisory exposure was identified. Future use of the
flagged features requires reassessment; this is not a standing risk exception.
No production credentials, DSNs or records were accessed for this assessment.

## Automatic release boundaries

- Docker builds only cmd/server and starts only /evt-api-go on its existing port.
  The MCP command is neither copied as an executable nor registered in the router.
- The exact-SHA deploy script rebuilds/recreates only the existing API container.
  It does not invoke migrations, operator provisioning, issuance or status writes.
- NewModule creates handlers and loads the existing configured signer; it does
  not register authority, mint credentials or run a migration at startup.
- The publisher still reads only its existing trust, example/out and audit paths.
  MCP fixture directories are temporary, excluded from those publication specs.
  Structured CI results use CI evidence/artifact namespaces, not trust namespaces.
- Frontend source/configuration, production routes, Compose ports, trust source
  files and publish/deploy scripts are unchanged by this increment.
- No workflow invokes npm publish or other MCP package publication. The independent
  client package is private. No remote OAuth service or transport is activated.

Post-merge public health, denial behavior, exact API/origin/ordinary-CDN revision,
Vercel Production and legacy trust byte-integrity checks remain mandatory. Source
inspection does not substitute for those observations.

## Licensing and remaining gates

Root LICENSE remains Apache-2.0; package.json remains ISC. No license selection,
metadata change or external package publication is performed. This owner-authorized
repository PR can preserve that inconsistency without running a package distribution
step; it does not supply a legal compatibility opinion or unblock external packaging.

All MCP-AC01–MCP-AC10 are preserved within the accepted synthetic scope. GitGuardian
is neither investigated nor reconfigured. Any new blocking security finding requires
its own owner disposition; historical exceptions do not apply. No production data,
key operation, genuine trust/status activation, infrastructure migration or Stage4F
is included.
