# Independent credential retention and reuse

Synthetic local engineering only. Existing pinned Stage4B/C/D engines are reused.
No production service, genuine authority, account or private Cvera API is needed.
Node20, locked root dependencies, Go1.26.11 and Docker with cached `node:20` are
required for isolated validation. Never put keys, passphrases or raw credentials
in tracked fixtures or command-line arguments.

## Reproduce

From the repository root:

```bash
python3 interoperability/stage4e/run.py --isolated --output /private/tmp/stage4e-reuse.json
npm run test:credential-ui
npm run typecheck:expo
```

The runner creates one synthetic signed attestation and issues one credential
following a separately generated holder possession proof. It closes issuance,
imports and exports exact bytes, then starts two independent holder sessions using
only an encrypted holder vault and public inputs. They create new presentations
for separate pinned verifiers. A distinct keyless read-only/network-disabled
Node20 container runs both independent verifiers. Revocation changes the status
list, not the credential. Test directories are temporary and removed on exit.
Only aggregate results/fingerprints, never newly generated raw JWTs or private
keys, are committed as machine-readable evidence.

## Interactive local example

Use a private new directory. The password prompt feeds stdin; the secret is not a
shell argument, environment variable, logged output or credential export. Choose
a unique strong passphrase, and retain it separately from the encrypted vault.

```bash
python3 -c 'import getpass; print(getpass.getpass("New holder passphrase: "))' | node interoperability/stage4e/demo.mjs /private/tmp/cvera-holder-example
```

The synthetic issuer process has now ended. To run the separate holder-owned
loopback adapter (leave this terminal running):

```bash
python3 -c 'import getpass; print(getpass.getpass("Holder passphrase: "))' | node interoperability/stage4e/server.mjs /private/tmp/cvera-holder-example /private/tmp/cvera-holder-example/holder.vault /private/tmp/cvera-holder-example/access.json
```

The access file is0600 and contains separate local holder and verifier capabilities.
Do not post it or put capabilities into URLs. In a second terminal:

```bash
cd apps/evt-ui-expo
EXPO_NO_DOTENV=1 EXPO_PUBLIC_STAGE4E_LOCAL=1 npx expo start --web --port 8081
```

Open **http://localhost:8081**. Enter the local adapter address and **holder**
capability from the private access file. Open the issued credential, inspect its
claims and export it. Review the request from verifier-a. Read the full actual
disclosure, then authorize or cancel. Deliver the resulting presentation only to
verifier-a. Use a separate verifier workspace and its verifier-a capability to
evaluate it. Repeat for verifier-b with a new consent and presentation. Request
lifetimes are four minutes; do not change the clock or weaken expiry to keep an
old request valid. Restarting the synthetic example is a new test, not reuse proof;
the automated runner proves reuse without restarting issuance.

For later fresh requests without reissuance, a verifier can keep its **own**
encrypted vault and create requests using `request.mjs`:

```bash
python3 -c 'import getpass; print(getpass.getpass("Verifier passphrase: "))' | node interoperability/stage4e/request.mjs init /private/tmp/verifier-private/key.vault /private/tmp/verifier-private/public-record.json verifier-a
python3 -c 'import getpass; print(getpass.getpass("Verifier passphrase: "))' | node interoperability/stage4e/request.mjs create /private/tmp/verifier-private/key.vault /private/tmp/verifier-private/public-record.json /private/tmp/verifier-private/new-request.jwt
```

The public record defaults to **allow:false**. Independently authenticate/pin its
key and explicitly approve full-disclosure policy before adding it to the holder's
trusted registry. Receiving that file does not authorize the verifier. Never
replace pinned trust with an unsolicited request's key. The adapter reloads
requests/registry on restart; standalone file clients accept a trusted new registry
and request directly. Stop the unlocked adapter when finished.

## Standalone file clients

`cli.mjs` supports `init vault`, `proof vault context.json`,
`import vault retainedCredential sourceCredential trustedPacket`,
`export retainedCredential exportPath`, `preview trustedConfig`,
`present trustedConfig ticket vault confirmedPreviewID presentationPath`, and
`verify trustedConfig deliveredPresentation`.

A trusted config contains absolute paths `packet`, `credential`, `request`,
`verifiers`, `state` and a trusted integer `now` verification time. Its packet has
Stage4D explicit `anchor`, `policy`, authenticated `trustMaterial` and
`statusMaterial`. Its state path must be in a0700 verifier-owned directory.
`preview` emits the actual disclosure and context ID; save that locally, review
it and explicitly confirm the same ID to `present`. Password-requiring commands
read only stdin. Never automatically confirm a preview supplied by an attacker.
`verify` emits the existing machine result plus human explanations and persists
atomic replay/high-water state before returning success. Wrong/unknown verifiers,
changed context, expired requests and insufficient trust release no presentation.

An export is `application/dc+sd-jwt` with a trailing `~`, not a presentation,
trust packet, key backup, screenshot or PDF. The holder vault is retained
separately. A presentation adds a new KB-JWT and is verifier/challenge-specific.
No byte trimming, reserialization or issuer signing occurs during export/reuse.

## Actual Expo browser validation

Build without local dotenv credentials, then run the durable browser test with an
installed Puppeteer module and Chrome. These are validation tools, not new product
dependencies. It exercises the real Expo build, downloads and compares exact
credential bytes, previews/cancels/authorizes, delivers to the intended verifier,
checks results/replay and records desktop/narrow-web screenshots. All non-loopback
requests are blocked. Override the executable path for your platform.

```bash
cd apps/evt-ui-expo
EXPO_NO_DOTENV=1 EXPO_PUBLIC_STAGE4E_LOCAL=1 npx expo export --platform web --output-dir /private/tmp/cvera-stage4e-web
cd ../..
CVERA_EXPO_WEB_DIRECTORY=/private/tmp/cvera-stage4e-web CVERA_PUPPETEER_MODULE=/absolute/path/to/puppeteer/lib/puppeteer/puppeteer.js CVERA_CHROME_EXECUTABLE='/Applications/Google Chrome.app/Contents/MacOS/Google Chrome' node interoperability/stage4e/browser.mjs
```

The browser test uses local port8081 by default; set `CVERA_WEB_TEST_PORT=8082`
to keep native Metro running independently. It closes its adapter/static server
on exit and uses only synthetic data. Browser width is not native acceptance.
Physical iPhone sharing, cancellation, accessibility, Refresh retrieval and
received-artifact integrity passed; see the [device evidence](../../docs/validation/stage4e/physical-device-progress.json).
Physical Android acceptance is not claimed. Native holder-key custody remains
outside the implemented mobile surface.
See the [architecture and acceptance boundaries](../../docs/architecture/stage4e-credential-export-independent-reuse.md).
