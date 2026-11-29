# Verify a synthetic presentation with MCP

Cvera evaluates a holder-bound employment credential presentation against explicit
verifier policy, authenticated authority/status material and a registered transaction.
MCP-01 makes the existing Go verifier callable from an independent MCP client.
It does not create a new verifier, issuer, hosted endpoint or commercial authority.

**Local synthetic demonstration only.** A positive result is
`ACCEPTED_SYNTHETIC_PRESENTATION`, never genuine employer verification or an
unqualified `VERIFIED`. A valid signature alone is insufficient. The underlying
employment facts are not established by this demonstration.

## Run the example

Requires macOS or Linux, the repository checkout, Go1.26.11, Node20 or newer for
setup, npm, and Docker with cached `node:20`. Installation may use the public
package registry; the actual independent client/server exercise has no network.

From the repository root:

```sh
npm ci --ignore-scripts
docker pull node:20
python3 interoperability/mcp01/run.py --output /private/tmp/cvera-mcp01-demo.json
```

The runner installs the locked TypeScript client in a new temporary directory,
builds the Go server, and prepares **one** synthetic attestation and issuance.
The existing holder client explicitly authorizes two distinct presentations in
separate holder processes. The issuer process has ended before verification.
Only public synthetic inputs and verifier configuration enter the client sandbox;
no holder vault, issuer keys, API account or database is mounted.

The independent TypeScript client launches the Go server over stdio, discovers
the tool, validates its output schema, and exercises two verifier contexts and
negative cases. The report includes `demonstrationResults` for both recipients
and revocation, plus named acceptance checks. The credential remains unchanged.

Expected observations:

- Verifier A and B each accept their own new presentation as synthetic.
- `credential.cryptographicIntegrity` is `VALID` for both.
- A fresh signed revoked list changes `credentialStatus` to `REVOKED` and denies
  acceptance without modifying or reissuing the credential.
- Copied credentials, wrong recipients, missing proof, stale or invalid material,
  unauthorized requests and replay do not become successful verification.

This is internally conducted independent-client acceptance, not an external
customer pilot. Each complete runner execution creates its own single synthetic
issuance. Repeating the runner is a new test; within a run, reuse needs no issuance.

## Connect your own local client

The executable is built from `apps/evt-api-go/cmd/mcp-verify`:

```sh
GOTOOLCHAIN=go1.26.11 go -C apps/evt-api-go build -o /private/tmp/cvera-mcp-server ./cmd/mcp-verify
```

An operator supplies absolute `--config` and `--state-dir` paths. Both directories
must be owned by the current OS user and inaccessible to other users (0700);
configuration/state files must be private (0600). Do not put these in Git, URLs,
shell output or chat. No Cvera credentials or signing keys are needed.

For a **new** private state directory only, initialize once:

```sh
/private/tmp/cvera-mcp-server --config /absolute/private/config.json --state-dir /absolute/private/state --init-state
```

Then configure the client to launch:

```text
/private/tmp/cvera-mcp-server --config /absolute/private/config.json --state-dir /absolute/private/state
```

Do not use `--init-state` to repair missing or uncertain state. Normal startup
will not create a fresh replay ledger. See recovery below.

The executable example is
[`interoperability/mcp01/client/client.ts`](../../interoperability/mcp01/client/client.ts).
It imports only Node utilities, the official TypeScript MCP SDK and schema
validators. Its core interaction is:

```ts
const transport = new StdioClientTransport({
  command: serverBinary,
  args: ["--config", trustedConfigPath, "--state-dir", privateStateDirectory],
  env: {},
});
const client = new Client({ name: "independent-client", version: "1.0.0" });
await client.connect(transport);
const discovered = await client.listTools();
const result = await client.callTool({
  name: "verify_presentation",
  arguments: { presentation, transactionRef },
});
// Inspect isError and structuredContent; successful RPC is not trust acceptance.
await client.close();
```

The integration test's `ProbeTransport` only observes SDK messages to assert
negotiation and inject an unsupported version for a test. It is not a custom
protocol implementation and is unnecessary in a normal client.

## Tool contract

`verify_presentation` accepts exactly two fields:

| Field | Meaning |
| --- | --- |
| `presentation` | Holder-authorized presentation string, at most1MiB |
| `transactionRef` | Opaque operator-provided reference,16–128 URL-safe characters |

Additional properties are denied. Arguments cannot supply policy, time, roots,
paths, consent, a verifier registry or arbitrary URLs. A reference is an identifier,
not independent proof of authority. It resolves only inside the configured local
principal's authorized transaction map; a foreign reference gets the same unavailable
error as an unknown one. This is OS/process-scoped local access, not remote OAuth
or a claim of tenant isolation against an OS user who controls the configuration.

Discovery provides generated input/output JSON Schemas. Structured results contain:

```json
{
  "synthetic": true,
  "verification": {
    "contract": "cvera.stage4c.presentation.v1",
    "credential": {
      "claimBinding": "VALID",
      "contract": "cvera.stage4b.portable-verification.v1",
      "credentialStatus": "GOOD",
      "cryptographicIntegrity": "VALID",
      "eligibleWithoutHolder": true,
      "holderAssurance": "UNKNOWN",
      "issuerAuthority": "AUTHORIZED",
      "overall": "INDETERMINATE",
      "synthetic": true,
      "temporalValidity": "VALID"
    },
    "disclosureAuthorization": "AUTHORIZED",
    "holderAuthorization": "NOT_OBSERVABLE",
    "holderPossession": "VALID",
    "overall": "ACCEPTED_SYNTHETIC_PRESENTATION",
    "transactionBinding": "VALID",
    "verifierAuthentication": "AUTHENTICATED"
  }
}
```

This complete synthetic example is copied from the executed client result.
The discovered schema describes signature, claim binding, time, issuer authority,
status, holder assurance, eligibility and aggregate outcome. No raw credential or claims
are returned. The SDK also serializes the same structured result as text for
older clients; it is data, not an instruction to the AI agent.

`holderAuthorization=NOT_OBSERVABLE` is deliberate: the verifier cannot certify
human consent. The existing holder client checks verifier authentication,
disclosure policy and explicit context-bound consent before releasing a proof.
An agent cannot establish consent by passing a flag to this tool.

## Errors and corrective actions

| Observation | Meaning and action |
| --- | --- |
| Normal structured result, `overall=DENIED` | Evaluation completed. Read constituent checks; do not infer fraud or retry a consumed presentation. |
| `isError=true`, schema/input error | Correct the documented arguments; do not send keys or protected claims in error reports. |
| JSON-RPC invalid parameters/unknown tool | Protocol request was malformed or targeted an unavailable tool. Use discovery. |
| `TRANSACTION_UNAVAILABLE` | Ask the local operator for the correct authorized reference; do not enumerate identifiers. |
| `BUSY` | Another in-process evaluation is executing. Reconcile whether an earlier call committed before any retry. |
| `RATE_LIMITED` | Local admission capacity is exhausted. Do not assume a separate earlier invocation failed to commit. |
| `STATE_UNAVAILABLE` | Stop all instances and reconcile private state/lock; never reset the ledger merely to make a call pass. |
| Connection lost or cancelled | Commit may have occurred. Reconcile the ledger and result; never assume that a missing response means no consumption. |

The tool is **not read-only or idempotent**: successful verification consumes a
challenge. Annotations describe that fact but are not authorization controls.

## Implementation and trust boundaries

```mermaid
flowchart LR
  H["Existing holder client: authenticate verifier; preview; authorize"] --> P["New holder-bound presentation"]
  subgraph Local["Local verifier principal boundary"]
    C["Independent TypeScript MCP client"] -->|"stdio: reference and presentation"| M["Official Go MCP SDK adapter"]
    T["Owner-controlled transactions, public anchors and policy"] --> M
    M --> V["Existing holderpresentation + portabletrust + credential profile"]
    S["Private durable replay and trust-version ledger"] <--> M
    V --> R["Separate synthetic machine outcomes"]
    R --> C
  end
  P --> C
```

The adapter calls `holderpresentation.VerifyWithEvaluator` with
`portabletrust.BindEvaluator`; it does not verify signatures, interpret authority
or calculate status freshness itself. Configured transactions bind expected
subject, credential bytes, verifier, signed request, challenge, trusted roots and
policy. The existing default900-second inclusive freshness policy is unchanged.

The configuration has `version:1`, a local `principal` and a transaction map.
`verificationTime` is an optional **trusted synthetic test clock**; omit it for
system time. It cannot be supplied by MCP callers. All entries must explicitly
use synthetic anchors and allow synthetic evaluation. Config changes are operator
actions; examples reload revoked status through a separate registered context.
No token can install its own trust anchor, authorize its own verifier or override
policy. Artifact acquisition and issuance are not tools.

## Retention, concurrency and recovery

One state directory belongs to one configured principal. It stores only consumed
verifier/challenge keys and authenticated public artifact cache/high-water state,
not raw credentials, evidence, private keys or assertions of human consent.
Snapshot APIs on the existing stores serialize their state; they add no alternate
verification rules. Snapshot restoration is from trusted private storage only.

A per-process gate rejects overlapping calls as BUSY. An exclusive operation-lock
directory serializes separate processes sharing a ledger. After evaluation, the
adapter fsyncs a new0600 file, atomically renames it and fsyncs the directory before
returning a positive result. Normal restart preserves replay and rollback knowledge.
Observed concurrent duplicates have exactly one accepted result; the other is a
replay denial or unavailable/busy error. Such errors are not proof of no commit.

An interrupted, malformed or uncertain state operation retains the lock and fails
closed. There is no automatic stale-lock removal. Stop all instances, preserve the
ledger/next-file/lock and reconcile committed transaction consumption and trusted
version floors before an owner-controlled recovery. No recovery mutation command
is supplied by the MCP interface. Do not restore an older backup as fresh state.
If reconciliation is impossible, retire outstanding contexts; do not reuse their
challenges in a newly initialized ledger.

Limits:128 configured contexts,10000 consumed challenges, a per-process16-invocations/second
token bucket with burst64 (an abuse bound, not a commercial performance target), bounded configuration,
snapshot and input sizes;2MiB incoming stdio line limit. Crypto work is bounded by
these inputs and trusted key configuration, not forcibly preempted mid-operation.
The acceptance container adds512MiB/2CPU/96PID limits; these are test isolation
controls, not a promise of universal host-level denial-of-service protection.

This is a single-host local filesystem model, not distributed consensus, protected
key custody or absolute anti-rollback against the OS owner. Use a local filesystem
with reliable atomic rename/fsync/exclusive creation; network filesystems are not
accepted by this evidence. Loss or rollback of trusted storage requires recovery
governance. A retained old snapshot is not authenticated merely by file permissions.

## Specifications, compatibility and HTTP continuity

| Basis | Implemented requirement and evidence |
| --- | --- |
| [MCP2025-11-25 lifecycle](https://modelcontextprotocol.io/specification/2025-11-25/basic/lifecycle) | SDK initialization/capability negotiation; independent client confirms this revision. Unsupported initialize proposal gets the SDK's supported2025-11-25 fallback. A client unable to support it must disconnect. |
| [MCP2025-11-25 tools](https://modelcontextprotocol.io/specification/2025-11-25/server/tools) | One discovered tool; input/output schemas; structured/text results; protocol versus tool-execution errors; truthful stateful annotations; input validation and sanitized errors. |
| [MCP2025-11-25 transports](https://modelcontextprotocol.io/specification/2025-11-25/basic/transports) | Local newline-delimited stdio through SDK IOTransport; no protocol output on stderr or arbitrary logs on stdout. No HTTP transport implemented. |
| [Official Go SDK](https://github.com/modelcontextprotocol/go-sdk) | v1.7.0, Go1.26.11; package graph raises jwt/v5 to5.3.1. SDK supports other revisions; only2025-11-25 product interoperability is accepted here. No complete MCP conformance claim. |
| [OpenAPI3.1.2](https://spec.openapis.org/oas/v3.1.2.html), Security Scheme/Requirement, Operation, Response and Schema objects | Existing HTTP subset in credential-access.openapi.json, parser/schema validation and actual handler200/401/403/404/503 assertions. Not an MCP schema. |
| [Stripe API](https://docs.stripe.com/api), [errors](https://docs.stripe.com/api/errors), [get started](https://docs.stripe.com/get-started) | Non-normative documentation benchmark: single runnable starting point, concise capability reference, examples and corrective error guidance. |

References inspected2026-11-29. Existing RFC9901/SD-JWT VC draft18/OpenID4VP Final/
OAuth Status List draft21 boundaries remain those documented by Stages4B–4E.
No cryptographic/profile update is introduced.

Build this command with the documented patched Go1.26.11 toolchain. The complete
govulncheck JSON stream identifies GO-2026-6859 in Go1.26.10; its HTTP-server
preconditions are not exposed by this stdio adapter, but the supported local build
uses the fixed toolchain rather than claiming the finding is absent. The separately authorized integration reconciles the CI/API Docker builder and
release provenance checks to Go1.26.11. Actual remote CI and deployment outcomes
are recorded in the integration PR closure. Existing shared pgx module/package
advisories are retained in the validation record; they are not called by this MCP
command and have not been declared resolved for the database-backed application.

The [OpenAPI description](credential-access.openapi.json) covers only existing
`GET /healthz` and owner-authorized `GET /v1/requests/{request_id}/credential`.
The latter returns JSON containing exact `application/dc+sd-jwt` bytes; it is not
an anonymous download or current-verification verdict. Existing application bearer
authentication remains unchanged. There is no new HTTP verification route.

## External deployment prerequisites and distribution block

Before a hosted pilot: authorize protected remote transport and delegated OAuth,
audience/scopes/principal isolation, durable multi-instance state where required,
recovery, operational monitoring, data-processing/disclosure policy and genuine
Stage4F authority/issuance/status lifecycle acceptance. Retain independent local
verification; hosted MCP must remain optional for credential reuse.

No customer demand or external acceptance is established by internal tests.
Managed PostgreSQL procurement/migration, OAuth activation and production access
were not performed. Root LICENSE declares Apache-2.0 while package.json declares
ISC: **external distribution remains blocked pending owner confirmation**. Private
test packages deliberately specify no new license decision. No package publication,
remote push, PR, deployment, genuine issuance or Stage4F is authorized here.

See [individual acceptance and execution evidence](../validation/mcp01/README.md).
