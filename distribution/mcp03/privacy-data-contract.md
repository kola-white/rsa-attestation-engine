# Connector data contract for owner publication review

Engineering description, not a published privacy policy or a new legal agreement.
Publisher: NorStar Systems LLC, as identified by the owner. Apply the accepted
controller, jurisdiction and supported-use decisions before publication. Confirm
the actual privacy/terms/support pages and monitored contact through the existing
owner process; do not invent a support mailbox, response guarantee or legal claim.

The service verifies a specific holder-authorized Cvera role credential. It does
not search for people, collect raw evidence documents through the connector,
rank candidates, infer suitability, decide employment or issue a credential.

| Boundary | Data processed | Disclosure and retention |
|---|---|---|
| Cvera account/OAuth connection | Existing active account identifier, client redirect metadata, encrypted grants and opaque integration reference | Account linking is explicit; it grants verification scopes, not issuer/holder authority. Access tokens expire after one hour; connection/refresh leases are at most 30 days. Disconnect invalidates old grants. Expired connector copies are pruned. |
| Request | Fixed purpose, recipient account label, AI client callback, audience/nonce/expiry and opaque references | Signed holder context; four-minute live challenge, no person search or user-supplied trust policy. Request/receipt ledger copies expire after 24 hours. |
| Holder browser | Selected credential file read locally and its digest | Preparing the handoff sends the digest, not the credential. The account and existing immutable issuance facts bind selection. The handoff contains a short-lived private transfer capability. |
| Holder native client | Existing retained credential, trusted policy, current public material, existing vault and complete disclosure preview | The existing native dialog obtains the person's decision. Key use remains in the network-isolated signer. Protected local retention is holder-controlled; losing state never permits an automatic replay reset. |
| Private proof transfer | Full signed credential inside the holder proof, exact preview and native interaction receipt | HTTPS to the fixed private endpoint, capability in an Authorization header. No AI OAuth token authorizes holder actions. Server state is authenticated encrypted ciphertext; the raw presentation is removed after final verification. Uncompleted copies expire with the 24-hour ledger. |
| AI result | Technical verification flags, point-in-time evaluation time, opaque receipt reference/private URL | No role claims, names, evidence, raw credential/proof, key or holder capability is returned to the model. A repeated committed result is identified as reconciliation of the original evaluation. |
| Human recipient receipt | Issuer-asserted role context only after an accepted presentation | Existing authenticated recipient account only. The recipient may delete the private connector copy; the replay ledger and original protected records remain. |
| Operational accounting | UTC day, keyed integration pseudonym, fixed counters/cohort and optional accepted-evidence digest | Encrypted; current day plus seven completed days. Owner aggregate reports omit pseudonyms/digests. No personal fields, evidence contents or raw credentials are used for adoption analytics. |
| Public verifier history | Authenticated public trust/status artifacts and version/time floors | Retained across copy-lease expiry under namespace/payload quotas; governed recovery/profile reconciliation preserves known floors. Retention does not make signed material fresh or extend any key/authority window. |

Source controls bound body sizes, storage, concurrency, transport and request
time; fail closed on missing trust, revoked access, invalid authority/status,
replay conflicts and uncertain persistence. Readiness is operator-controlled and
does not grant issuer permissions. Public trust/status is independently
authenticated through the existing portable verification engine.

The native interaction receipt does not cryptographically prove a human decision
to an independent verifier. The engine continues to report that human consent is
not independently observable; do not translate a technical success into a human
employment adjudication. User-controlled account labels are not verified employer
identities. Supported issuer authority is a separate signed/current check.

Deployment acceptance must also verify reverse-proxy, infrastructure and support
handling. Ordinary network providers may process connection metadata under their
existing policies. The application excludes these private routes from its ordinary
request logger and emits no raw token/body/claim diagnostics. Do not promise that
all network metadata disappears or that Cvera can erase information a recipient
copies or a user independently pastes into an AI conversation.

Holder withdrawal, recipient disconnection and private-copy deletion are available
through authenticated private controls. They do not revoke an original credential
or alter protected issuance, evidence, review or retention records. Separate
original-record obligations remain under the existing governed Cvera process.
