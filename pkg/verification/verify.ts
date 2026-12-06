// The legacy unsigned trust-file contract cannot establish current authority,
// authenticated status or holder possession. Keep the entry point for existing
// callers, but exclude it from reliance decisions rather than accepting partial
// checks as verification. Use the portable trust/presentation engines instead.
/** @deprecated Unsupported for credential reliance, including genuine credentials. */
export async function verifyAttestationJws(_jwsCompact: string) {
  return { ok: false, code: "LEGACY_VERIFIER_UNSUPPORTED" as const };
}
