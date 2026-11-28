# Stage 4E local validation evidence

**Local implementation complete:21/21 functional criteria PASS.** This is not
integration/release closure or DONE DONE. No push, PR, merge, deployment, genuine
issuance/trust activation or Stage4F work occurred.

- [Individual acceptance scorecard](acceptance.json): evidence and limitations for
  every criterion, including completed AC-19.
- [Independent reuse](independent-reuse.json): retained holder sessions, unchanged
  credential, independent Go/JS agreement and GOOD-to-REVOKED without reissuance.
- [Physical iPhone evidence](physical-device-progress.json): Xcode27.2,
  iPhone18ProMax/iOS27.2.1, final four tests PASS; original3/3 preserved; ownership,
  errors, real share cancellation, Refresh GET and two-position accessibility.
- [Actual received artifact](native-received-artifact.json): owner-confirmed direct
  AirDrop to Mac Downloads, exact bytes and matching Go/JS signature VALID. The
  unchanged fixture is expired at receipt; temporal INVALID/current authority and
  status UNKNOWN yield REJECTED. No complete current verification is asserted.
- [Actual web browser regression](browser-results.json): Chrome desktop/390px,
  real signed-file download, preview/consent, verifier result and replay denial.
- [Initial implementation regression](regression-results.json),
  [Stage4B](stage4b-regression.json), [Stage4C](stage4c-regression.json) and
  [Stage4D](stage4d-regression.json): preserved backend/crypto/profile evidence;
  later affected Node20 runs are recorded in physical-device-progress.json.

Actual device screenshots: [credential](physical-ios-credential.png),
[export accessibility](physical-ios-export-accessibility.png),
[share cancellation](physical-ios-share-cancelled.png),
[Refresh](physical-ios-refresh.png). No system/recipient recordings or private
signing material are publication artifacts.

The owner confirmed readable/usable text and working Export/View/Back. Refresh
retrieval passes, but unchanged-data success has no explicit acknowledgement;
retain that minor UX finding. Functional acceptance does not establish universal
intuitiveness, native key custody, physical Android acceptance or lifetime validity.

Reproduce with [the client runbook](../../../interoperability/stage4e/README.md)
and [the physical-device runbook](physical-device-runbook.md).
`CVERA_WEB_TEST_PORT=8082` lets browser regression coexist with native Metro8081.
Normative traceability, architecture/Mermaid, threat model, managed-database
readiness and Stage4F prerequisites remain in [the architecture guide](../../architecture/stage4e-credential-export-independent-reuse.md)
and [ADR-012](../../architecture/adr/012-local-holder-retention-and-file-presentation.md).
