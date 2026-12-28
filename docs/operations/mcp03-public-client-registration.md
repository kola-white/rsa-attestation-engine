# MCP-03 governed public-client registration

OAuth client registration identifies an application and its exact callbacks. It
is not account authentication, consent, a token, issuer authority or permission
to disclose credentials. OpenAI retains a client identifier for its connection;
opening a new browser tab or generating new PKCE/state does not register another
client. Accepted package contents and the active platform connection settings
must agree before external OAuth readiness can be claimed.

For the supported provided-client mode, the existing protected MCP configuration
may contain `registeredClients`: at most four operator-governed entries, each
with a canonical 32-byte public `id`, one or two exact HTTPS `redirectURIs`, and
an explicit `enabled` flag. These are public application identifiers, never
client secrets or access tokens. This configuration is not writable through
HTTP or anonymous DCR. The strict protected-file and native owner-tool validation
also applies to these entries. Every other configuration field is preserved.

Enabled registrations remain eligible independently of SQL connection-lease
pruning. The existing native state/epoch fence must still be available. A missing
SQL client lease may be created only after authenticated explicit allow or a
validated refresh grant. Account/tenant, Origin, CSRF, redirect, resource, scope,
PKCE, consent, revocation, token expiry and issuer/holder/trust checks remain in
force. Anonymous DCR still expires after one hour; SQL connection/client leases
still use the existing rolling 30 days and the store retains its 31-day ceiling.
No pending request, code, token or revoked connection is revived by registration.

Disabling an entry denies authorization, token exchange and resource access even
when a previous SQL lease remains. Retain disabled entries as tombstones; merely
removing a configuration entry is not the retirement procedure. Permanent grant
withdrawal continues through the existing native disconnect/revocation mechanism.
Re-enabling metadata never reactivates grants already revoked by that mechanism.
Configuration updates require reviewed deployment and native validation; they are
not permission to extend operational signer or privileged authorization expiry.

For a publishing configuration mismatch, capture the timestamp, source/image,
package SHA, configured and transmitted client fingerprints, exact public
callback, parameter-shape checks and native registration disposition. Do not
capture raw authorization URLs, cookies, state, PKCE verifiers, codes or tokens.
A local full-flow test cannot demonstrate that OpenAI adopted a package or that
its callback, token exchange or tool scan succeeded. Those require actual
platform evidence. Do not repeatedly click Connect while the client differs.

References: [OpenAI authentication](https://developers.openai.com/plugins/build/auth)
and [submission authentication configuration](https://developers.openai.com/plugins/deploy/submission#configure-authentication-for-submission).
