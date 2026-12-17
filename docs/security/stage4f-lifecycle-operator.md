# Fixed owner-only lifecycle runner security boundary

The root SSH channel authenticates the technical operator. A separate signed
Mac broker obtains one existing migration credential through OS Keychain
authorization and delivers it only to the fixed production executable. Protected
approval/evidence files are installed through the already governed owner-only
channel. They are not authenticated merely because a caller supplies a filename.

The tool accepts no arbitrary DSN, secret argv, SQL, program, key, issuer,
authority or incoming approval packet. The installed connection rejects password
URLs, alternate principals/databases, weak TLS, alternate CA paths, passfiles and
unrecognized connection options. Private-file reads reject symlinks and unsafe
ownership/modes/parents. Output is immutable/private; failures never forward raw
driver or SSH diagnostics. Actual holder decisions are pinned documentary
evidence, not a new electronic consent UI or a claimed cryptographic chat proof.

The new command reuses the existing registered RSA signer, pgx verify-full
private-database connection, authority resolver and lifecycle backend. There is
no HTTP listener, OAuth client, public endpoint, arbitrary remote host, package
installer or speculative key abstraction. The release scan is on the actual
Linux/amd64 Go1.26.12 binary; new advisory IDs fail closed.

The bounded RSA/TLS/compiler dependency dispositions already documented for the
API and dormant publisher apply only to the same reused code paths here; this
does not assert patched versions or zero findings. The command's operator-only
input and fixed private-host/key/CA custody are part of those applicability
boundaries, not permission to ignore new findings. Preserve the exact scanner
output and actual observed advisory set for release acceptance.

Threat boundary: an attacker with unrestricted root administration could replace
approved policy or source evidence; this tool is not a sandbox against a
compromised owner/root. A database password or issuer key alone is insufficient
through the supported command: the pinned actor, exact human decision, mandate,
live organization authority, source bindings, transaction identity and execution
window are independently required. No API runtime-role access is added.
