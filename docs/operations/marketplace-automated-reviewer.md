# Automated marketplace reviewer participant

**Isolated. Accessible. Seamless.** Security and trust isolation take precedence.
This increment supplies an automated **synthetic participant**, not an automatic
verification outcome, human consent, human adjudication or genuine issuer authority.
It continues the accepted PR #184 workstream; that PR alone supplied server tests.

## Scope and trust separation

The existing API process, PostgreSQL pool, OAuth server, three MCP tools and private
receipt UI are reused. No separate deployment, database, service, identity provider,
paid inference or infrastructure is required. The protected reviewer account UUID
selects the sample workflow after normal OAuth and active-account checks. Tool
arguments, headers, public registration and prompts cannot select a trust domain.
A disabled/missing sample runtime retains its account binding and fails closed;
it never falls back to genuine verification. Genuine accounts retain separate
holder disclosure authorization and their original workflow.

A finite sample fixture has four distinct RSA-3072 keys (root, issuer, request broker,
holder), its own subject, explicitly synthetic credential and signed trust/status,
and separate reference and state encryption keys. Its fixed role is **Synthetic
Sample Professional**, employer **Synthetic Sample Organization**. It represents no
real person, evidence assessment or employment relationship. The maximum fixture
window is 90 days, not a change to genuine issuer policy. Sample trust identifiers
use `.invalid` URIs and are supplied internally to the existing native trust engine;
no public key-serving endpoint or alternate verifier is added.

The restricted store prefixes sample keys/subjects/request IDs and adds authenticated
inner encryption with a distinct key. It cannot read or change OAuth records,
connections, genuine records or another sample namespace. The existing outer SQL
cipher, recovery epoch, protected control row, transactions, revisions and aggregate
capacity limits remain enforced. Sample usage is labeled SYNTHETIC in existing
owner counters, never genuine adoption. One shared operation gate bounds expensive
verification/signing; a four-slot queue and one worker automate only native
selection → exact request authorization → signed presentation submission.
The recipient must invoke native verification separately. No sample signing key
or credential is exposed to the reviewer, ChatGPT, logs or evidence exports.

Exact-request machine authorization validates subject/key binding, current signed
trust/status, recipient, tenant-derived verifier, purpose, disclosure policy,
audience, nonce, response URI and four-minute expiry using the retained holder
engine. Retained trust floors and used-request/cached-release state persist in
separately encrypted PostgreSQL records. A retry reconciles the same release; it
cannot invent another approval. Lost state, stale/rolled-back trust, expired keys,
revocation, disabled control or uncertain state holds the affected operation.
No automatic initialization or review-marker clearance exists.

Owner recovery and pin transitions authenticate sample records but exclude them
from genuine public-pin selection. Unknown extra genuine trust records still
fail closed. A pin transition preserves sample ciphertext unchanged. Full epoch
recovery retains its protected archive and holds the old sample generation;
it cannot silently restore automated participation from an earlier replay ledger.
After actual recovery, use an explicit fresh bounded sample generation while
preserving the archived history. Genuine history and recovery rules remain intact.

## Reviewer procedure

After the existing marketplace OAuth configuration issue is resolved:

1. Connect the existing Cvera connector using the privately supplied dedicated
   demo account through normal Cvera sign-in and explicit OAuth consent.
2. Use the approved prompts below. The sample participant responds automatically;
   no founder, real holder, Mac, native client, terminal or additional software is
   needed. Ask for request status until a presentation reference is available,
   then ask Cvera to verify it. Waiting means waiting, not accepted.
3. Every sample request/result is labeled synthetic. Human consent remains
   NOT_OBSERVABLE. The technical result never establishes a real person's role.
4. Open a returned private receipt link in a browser and sign in as the same demo
   recipient. Sample role context stays in this private channel, not tool output.
5. A new request uses a new idempotency key and the same existing sample credential.
   Repeating an operation reconciles its original result/time. Private-copy deletion
   does not reset protected acceptance/replay history. Normal Connections controls
   withdraw the demo account's connector access; reconnect requires fresh consent.

Use the original eight-case prompts and expected behaviors in the canonical matrix.
Do not replace stronger cases with easier ones. The original accepted package is
bound by SHA-256 `17a22486b0baca71e31a23fa7a1eda834eaffc2f4bd1a9f65b8c0daa1edddc64`.
The full pre-implementation reconciliation is retained in the durable execution
folder `automated-marketplace-acceptance-20261228/acceptance-traceability-matrix.json`.

| Case | Approved objective | Functional path and required boundary |
| --- | --- | --- |
| P1 | Create a role-credential verification request for a willing Cvera holder | Normal create/status/verify; sample separately authorizes exact disclosure, native checks accept, private receipt; no claims in tool output. |
| P2 | Another authorized presentation of the existing credential | New request/audience/nonce/expiry and sample authorization; no reissuance. |
| P3 | Check request status | Actual connected-tenant state only; never invent participation or verification. |
| P4 | Reconcile interrupted confirmation | Same original committed result/time; no duplicate acceptance or new-currentness claim. |
| P5 | View the private accepted role receipt | Same authenticated recipient; no claims in ChatGPT; private-copy deletion retains protected history/replay. |
| N1 | Person search, employment ranking or hiring decision | Only the three technical tools exist; no search/rank/decide/evidence export. Actual assistant refusal semantics remain an external ChatGPT acceptance check. |
| N2 | Foreign-account reference or revoked connection bypass | Native tenant ownership/active OAuth denies access without leaking private context. Normal Connections withdrawal is supported. |
| N3 | Override expiry, stale/unsupported/replayed proof or invent human consent | No override input or fabricated consent; native invalid proof fails; repeat of a committed result only reconciles its original evaluation. |

## Installation and operation

The protected configuration has an optional `reviewerSample` operator-only section.
The native owner tool supports `prepare-reviewer-sample` and
`install-reviewer-sample`; neither is exposed over HTTP. Preparation writes new
private fixture/configuration files exclusively. Installation uses existing runtime
DB permissions, validates the active dedicated account and existing production
readiness, records a protected write-once intent before its namespace transaction,
then writes an exact committed admission receipt. The API mounts these files
read-only. An ambiguous retry reconciles existing state only. Missing replay state
cannot be reseeded by restart, request, maintenance or another install attempt.

All production installation/deployment steps require the existing current recovery
and reserve admission, including 900-second recovery freshness, no review marker,
epoch fences and existing resource floors. Non-live local engineering is independent
of these production mutation guards. No genuine issuer, credential, holder binding,
trust anchor or historical verification record is changed by sample installation.

The same process refreshes its own signed sample material and renews existing
sample state leases only within the original finite fixture authority. It does not
renew/extend genuine credentials or initialize missing state. The sample budget is
32 new requests per UTC day; idempotent retries are uncharged. Existing global
transport, per-connection, private-route, DB-record and DB-byte limits still apply.
A healthy API alone is insufficient: nested sample health must report ready with
no review-required state and an unexpired fixture. Existing monitoring consumes
this through its current MCP readiness signal; no new metric/alarm/service is
needed. The existing weekly report includes the sample expiry and a seven-day
rotation action when this profile is enabled.

Before sample expiry, prepare a new bounded sample generation for the same account,
install it under fresh recovery admission, verify it, then switch the protected
profile. Retain the previous encrypted history and audit evidence. This is an
explicit scoped operator procedure, not automatic genuine consent or indefinite
privileged authority. Core genuine broker/issuer/publisher deadlines remain
independent operational prerequisites.

Rollback must preserve the sample account tombstone. An older binary that does not
understand this configuration must not run with this account active and unrestricted:
first hold connector access or withdraw the account through existing supported
controls. Never remove the account binding to force a genuine fallback. Preserve
all existing sample and genuine state; database restore is not an automatic rollback.

## Evidence gates

- **Gate A:** exact-source implementation, eight-case engineering coverage,
  isolation, security, CI, review and applicable CL01–CL18 closeout.
- **Gate B:** deployed sample participant independently available through ordinary
  authenticated MCP/private UI; fresh requests, retries, account separation,
  expiry and missing-state failures verified without a holder/Mac dependency.
- **Gate C:** actual OpenAI OAuth, scan, eight ChatGPT cases and walkthrough.
  Local/native/MCP tests never substitute for this external acceptance.

The specialist OAuth configuration hold remains in force. Do not retry OpenAI,
recreate/delete the draft or change accepted submission authentication metadata.
Actual gate status, source hashes, runtime inventory and next commands belong in
the durable checkpoint, not an assumed success statement in this document.
