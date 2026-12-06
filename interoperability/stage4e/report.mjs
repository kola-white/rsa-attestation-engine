// Display only: never establishes verification or overrides engine outcomes.
const labels = {
  cryptographicIntegrity: "Credential signature",
  claimBinding: "Claim integrity",
  temporalValidity: "Credential validity period",
  issuerAuthority: "Issuer authority",
  credentialStatus: "Current credential status",
  holderAssurance: "Credential holder assurance",
  verifierAuthentication: "Requesting verifier identity",
  disclosureAuthorization: "Permission to receive the credential",
  holderPossession: "Holder key possession",
  transactionBinding: "This verifier and interaction",
};
const text = {
  VALID: "This integrity or validity check passed.",
  AUTHENTICATED: "The identity and key match explicit trusted inputs.",
  AUTHORIZED: "The applicable authorization policy permits this use.",
  GOOD: "Fresh authenticated information confirms good standing.",
  UNKNOWN:
    "Required information could not be established. Obtain applicable trusted information.",
  UNAVAILABLE:
    "Required verification information is temporarily unavailable. Try with fresh authenticated inputs.",
  STALE: "Updated verification information is required.",
  INVALID:
    "A required authenticity, integrity or verification check did not pass. Check the artifact and trusted inputs.",
  REVOKED:
    "Authenticated status information confirms this credential is revoked. Do not rely on it.",
  UNAUTHORIZED: "The authority or requested use is not authorized.",
  DENIED:
    "This presentation is not authorized or could not pass all required checks.",
  ROLLED_BACK:
    "Older or conflicting trust information was rejected. Obtain current authenticated material.",
  REPLAYED: "This challenge has already been used. Request a new interaction.",
  NOT_OBSERVABLE:
    "Holder consent is checked by the holder client; the verifier cannot independently observe that consent.",
  INDETERMINATE:
    "There is insufficient information to establish verification success.",
};
export function report(r) {
  const c = r.credential ?? r,
    genuine = c.synthetic === false,
    ok =
      ((c.synthetic === true && r.overall === "ACCEPTED_SYNTHETIC_PRESENTATION") ||
       (genuine && r.overall === "ACCEPTED_PRESENTATION")) &&
      c.eligibleWithoutHolder === true &&
      c.cryptographicIntegrity === "VALID" &&
      c.claimBinding === "VALID" &&
      c.temporalValidity === "VALID" &&
      c.issuerAuthority === "AUTHORIZED" &&
      c.credentialStatus === "GOOD" &&
      r.verifierAuthentication === "AUTHENTICATED" &&
      r.disclosureAuthorization === "AUTHORIZED" &&
      r.holderPossession === "VALID" &&
      r.transactionBinding === "VALID";
  const checks = Object.entries({
    ...c,
    verifierAuthentication: r.verifierAuthentication,
    disclosureAuthorization: r.disclosureAuthorization,
    holderPossession: r.holderPossession,
    transactionBinding: r.transactionBinding,
  })
    .filter(
      ([k, v]) => typeof v === "string" && !["contract", "overall"].includes(k),
    )
    .map(([name, code]) => ({
      name,
      label: labels[name] ?? name,
      code,
      explanation:
        text[code] ??
        "This check has not established a complete verification determination.",
    }));
  return {
    title: ok
      ? genuine
        ? "Credential presentation verified under the supplied policy"
        : "Synthetic presentation verified under the supplied policy"
      : c.credentialStatus === "REVOKED"
        ? "Credential revoked — do not rely on it"
        : "Verification not completed",
    summary: ok
      ? genuine
        ? "All mandatory checks passed under the supplied trust anchors and policy. Rely only on the claim scope actually asserted."
        : "All mandatory checks passed for this synthetic interaction. This is not genuine employer authority."
      : "A valid signature alone does not establish current acceptability. Review the checks and obtain updated inputs where indicated.",
    checks,
    machine: r,
    synthetic: !genuine,
  };
}
