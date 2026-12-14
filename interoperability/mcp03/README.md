# MCP-03 holder transport

This extends the existing Stage 4E/4F holder vault, genuine evaluator and native
consent helper. It adds no verification engine or wallet. The connected transport
has no vault/private-key access; the existing broker still signs in a network-
isolated process, after its pinned native dialog obtains the person's decision.

Source implementation and local tests do not establish an independently usable
production release. Genuine foundation, distribution review, independent human
use and platform acceptance remain separate gates. No command below was run
against production or an existing holder vault as part of engineering tests.

## Genuine user journey

The first standalone use is a recipient asking a Cvera credential holder for an
authorized, current technical verification. The recipient connects their own
Cvera account from a supported MCP client and creates a request. They share its
private holder link with the holder. The holder chooses an existing eligible
credential, reviews the recipient/purpose/full disclosure, authorizes it in the
native helper and submits the saved proof through the private channel. The AI
client receives technical checks and an authenticated private receipt link; role
claims are shown only to the human recipient in their own private receipt.

A new recipient does not need to become an issuer, buy a subscription, install a
holder key or obtain a credential themselves. An existing genuine holder can
provide the credential. The current Stage 4F case still requires Tara's actual
independent adjudication and all genuine issuance prerequisites before this
journey can occur. Synthetic demonstration does not establish genuine utility.
This connector cannot create an eligible credential or bypass that requirement.

## Trusted setup before the short-lived request

Use the existing approved holder installation and retained credential. Do not
repeat an existing vault initialization, holder binding, key approval or issuance
action. A new holder must first complete the existing legitimate credential and
holder-binding workflow; installing the connector does not perform it.

For a reviewed macOS source distribution, `build-holder-runtime.py` can stage the
existing broker, native dialog, exact JavaScript runtime files, license notices
and hash manifest using an already-installed reviewed Node image. It invokes no
keychain or native dialog, pulls no image, overwrites no directory and starts no
publisher/server. The resulting artifact remains a local review artifact until
the distribution/runtime security and support gates are satisfied. Preserve the
existing broker's keychain access control when updating; do not replace a trusted
helper or recovery directory blindly. Non-macOS native packaging is not included.
The new MCP-03 package requires a reviewed Node 24/26 LTS image. Historical
Node 20 tests establish compatibility only and cannot qualify a new distribution
runtime. This does not change the existing holder's pinned installation. Runtime
support was checked against the [official Node release table](https://nodejs.org/en/about/previous-releases)
on December 14, 2026 UTC; final release review must recheck the exact image/patch.

Sign in to Cvera and download the account-specific holder profile from the holder
page. In the installed runtime, use:

```text
node runtime/mcp03/holder-transfer-cli.mjs install-profile DOWNLOADED_PROFILE PRIVATE_PROFILE
```

The client independently retrieves the public template from the fixed HTTPS
address `https://api.cvera.app/mcp03/holder-profile`. All anchor, broker, endpoint
and policy fields must match; the downloaded account subject is subsequently
checked against the original signed credential and existing holder public key.
The incoming sharing request cannot install any of these values. Files are
created exclusively in private directories. Existing profiles are never silently
replaced during key rotation or recovery.

If this existing genuine holder has no MCP-specific retained state yet, an
explicit first installation can use:

```text
node runtime/mcp03/holder-transfer-cli.mjs initialize-state PRIVATE_PROFILE HOLDER_DATA CREDENTIAL_RELATIVE_PATH STATE_RELATIVE_PATH
```

The existing engine must accept the genuine credential and its holder public key
must match `HOLDER_DATA/holder-public.json`. An installed marker is committed
before state creation. Missing installed history and uncertain partial writes
cannot become a fresh initialization. Existing Stage 4F retained state can be
reused; it must never be deleted/reset to make a request work.

## One sharing request

After browser selection downloads the private handoff:

```text
node runtime/mcp03/holder-transfer-cli.mjs prepare PRIVATE_PROFILE PRIVATE_HANDOFF HOLDER_DATA CREDENTIAL_RELATIVE_PATH STATE_RELATIVE_PATH
bin/mac-holder mcp-share TRANSACTION_REF
node runtime/mcp03/holder-transfer-cli.mjs submit HOLDER_DATA TRANSACTION_REF
```

The preparation command imports/protects the selected browser download, fetches
only the fixed profile's public JWT endpoints, and creates a private, exclusive
job directory. It does not authenticate a request, authorize disclosure or sign.
The broker authenticates the actual signed request through the existing engine,
displays the complete bound disclosure in the existing human dialog, then
unlocks the existing vault only for the approved presentation. Closing/declining
does not produce a proof. The native receipt is not independent proof of human
decision-making and is never represented as one by the verifier.

The connected submit command has no key access. It retains an exact upload hash
before transport, sends the saved proof/preview/receipt to the installed private
endpoint, and uses the short-lived capability only in an Authorization header.
It never sends a browser cookie, application/OAuth AI token, private key, or
capability in a URL. A confirmed result is written durably before success.

On an uncertain network result, preserve the job and run **submit for that same
job**. It verifies the exact saved bytes and never signs again. The server either
reconciles that upload or rejects it under current expiry/consent/access rules.
An expired/changed/verified transaction may require private account reconciliation;
it is not permission to regenerate a proof. Preserve partial preparation files
and state locks for explicit reconciliation. Do not paste any private artifact
into an AI conversation. Recipient disconnection or holder withdrawal remains
available through the private account UI.

## Scope of evidence

Tests label cryptographic policy fixtures as synthetic test material with no
genuine authority demonstrated. They cover trust substitution, subject/key
binding, missing history, duplicate preparation, native receipt binding and
exact-proof retry/confirmation. Native broker typechecking starts no GUI or
keychain action. Real human consent, an actual supported external AI client,
eligible genuine credentials and independent accessibility remain required.
