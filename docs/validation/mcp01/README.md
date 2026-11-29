# MCP-01 local acceptance

This record covers the local synthetic stdio increment, not remote integration,
commercial activation or genuine authoritative issuance.

- [Individual acceptance](acceptance.json): MCP-AC01–MCP-AC10 and limitations.
- [Independent client](isolated-client.json):25 named checks, actual structured
  results, protocol negotiation and source fingerprints. Node20 runs with no
  network, read-only public/configuration inputs and only scoped writable state.
- [Discovered tool](tool-contract.json): actual SDK-generated MCP contract.
- [Regression and security](regression.json):575 Go tests/subtests, race/vet/build,
  module integrity, dependency checks, HTTP contract checks and Node20 results.
- [Stage4B](stage4b-regression.json), [Stage4C](stage4c-regression.json),
  [Stage4D](stage4d-regression.json), [Stage4E](stage4e-regression.json): actual
  repeated independent interoperability, including status freshness and reuse.

Reproduce the integration from the repository root:

```sh
npm ci --ignore-scripts
docker pull node:20
python3 interoperability/mcp01/run.py --output /private/tmp/cvera-mcp01-demo.json
```

The runner installs the independent client's pinned dependencies in a clean
temporary directory before isolating runtime execution. The client imports no
Cvera verification implementation. A separate existing Go runner supplies direct
engine comparison results; it is not called by the client. Two presentations
reuse the same credential. Fresh signed status changes revoke its acceptability
without changing its signed bytes. New runs generate different public fingerprints.

The full backend run uses Go1.26.11 and the existing guarded test DSN pointed only
at disposable loopback PostgreSQL16, with tmpfs data and no production volumes.
No Go tests were skipped. Package-level “no test files” records are not test skips.
Applicable Node20 client/UI counts are48+4+10; Expo TypeScript has zero diagnostics.

Additional commands used:

```sh
cd apps/evt-api-go
GOTOOLCHAIN=go1.26.11 go test -race ./internal/mcpverify ./internal/portabletrust ./internal/holderpresentation ./internal/portableverify ./internal/auth ./cmd/mcp-verify -count=1
GOTOOLCHAIN=go1.26.11 go vet ./...
GOTOOLCHAIN=go1.26.11 go mod verify
GOTOOLCHAIN=go1.26.11 go build ./cmd/server
GOTOOLCHAIN=go1.26.11 go run golang.org/x/vuln/cmd/govulncheck@v1.9.0 ./cmd/mcp-verify
```

The new independent client lockfile audits clean; the new MCP command has no
reachable Go vulnerability findings. This is not a blanket clearance of the
repository's unchanged dependency stack. GitGuardian was not investigated or
reconfigured. No historical exception is applied to this increment.

Security correction: govulncheck emits a stream of formatted JSON objects, not
JSON lines. The final record decodes the entire stream and classifies function
traces separately from module/package findings. Go1.26.10 reported GO-2026-6859;
the MCP runner and documented build use patched Go1.26.11. Shared pgx advisories
remain recorded as non-called by this command, not waived for other applications.
The separately authorized integration reconciles active toolchain pins. See
[integration review](integration-review.md) for baseline/candidate advisory
applicability and the PR closure for actual remote/release outcomes.

The architecture diagram in the [quickstart and contract](../../api/mcp01-local-verification.md)
was rendered locally with the installed Mermaid CLI and Chrome. GitHub preview
was not exercised because no push/PR is authorized. Native physical-device tests
were not repeated; no native implementation changed.

Raw local logs are retained in the local Git evidence archive at handoff; public
records contain aggregate outcomes and public source/artifact fingerprints, not
new credentials, private keys, passphrases, device identifiers or private evidence.
The final local commit identifies the reviewed source and records. No remote CI,
push, PR, merge, deployment, production access or Stage4F work is claimed.

External distribution remains blocked pending owner resolution of the existing
Apache-2.0/ISC license metadata inconsistency. Hosted authentication, operational
recovery and genuine authority/lifecycle acceptance require separate authorization.
