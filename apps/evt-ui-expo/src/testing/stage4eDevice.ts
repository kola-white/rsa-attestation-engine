// Offline device acceptance transport. No request is delegated to real fetch.
// Deliberately not a production authentication or authorization implementation.
export const DEVICE_ORIGIN = "https://stage4e-device.invalid";
export type DeviceFixture = {
  synthetic: true;
  credential: string;
  fingerprint: string;
  requestId: string;
  owner: { id: string; email: string; token: string };
  other: { id: string; email: string; token: string };
  claims: Record<string, unknown>;
};
export type DeviceControl = {
  account: "owner" | "other" | "signed-out";
  unavailable: boolean;
  malformed: boolean;
  shareFailure: boolean;
};
export type DeviceAudit = {
  calls: number;
  blockedNetwork: number;
  credentialSuccess: number;
  credentialDenied: number;
  unavailable: number;
};
export function fixtureValid(x: unknown): x is DeviceFixture {
  if (!x || typeof x !== "object") return false;
  const d = x as DeviceFixture;
  return (
    d.synthetic === true &&
    typeof d.credential === "string" &&
    d.credential.endsWith("~") &&
    typeof d.fingerprint === "string" &&
    /^[0-9a-f-]{36}$/.test(d.requestId) &&
    !!d.owner?.token &&
    !!d.other?.token &&
    d.owner.id !== d.other.id &&
    d.owner.token !== d.other.token &&
    !!d.claims
  );
}
export function deviceTransport(
  f: DeviceFixture,
  control: () => DeviceControl,
  audit: DeviceAudit,
): typeof fetch {
  if (!fixtureValid(f)) throw Error("Synthetic device fixture required");
  return (async (url, options) => {
    audit.calls++;
    const u =
      typeof url === "string"
        ? url
        : url instanceof URL
          ? url.toString()
          : url.url;
    const response = (status: number, data: unknown) =>
      Promise.resolve(
        new Response(JSON.stringify(data), {
          status,
          headers: {
            "Content-Type": "application/json",
            "Cache-Control": "no-store",
          },
        }),
      );
    const state = control(),
      token = new Headers(options?.headers).get("Authorization");
    if (
      !u.startsWith(DEVICE_ORIGIN + "/") ||
      (options?.method && options.method !== "GET")
    ) {
      audit.blockedNetwork++;
      return response(403, {
        error: "Network disabled in synthetic device acceptance",
      });
    }
    if (
      !token ||
      state.account === "signed-out" ||
      ![`Bearer ${f.owner.token}`, `Bearer ${f.other.token}`].includes(token)
    )
      return response(401, { error: "Synthetic sign-in required" });
    const own =
      state.account === "owner" && token === `Bearer ${f.owner.token}`;
    const now = "2026-11-28T00:00:00Z";
    const row = {
      request_id: f.requestId,
      status: "ATTESTATION_PENDING",
      version: 1,
      claim_snapshot: f.claims,
      created_at: now,
      updated_at: now,
    };
    if (u === DEVICE_ORIGIN + "/v1/requests")
      return response(200, { items: own ? [row] : [] });
    if (u === DEVICE_ORIGIN + `/v1/requests/${f.requestId}`)
      return own ? response(200, row) : response(404, { error: "not_found" });
    if (u === DEVICE_ORIGIN + `/v1/requests/${f.requestId}/review-outcomes`)
      return own
        ? response(200, {
            requestId: f.requestId,
            requestStatus: "ATTESTATION_PENDING",
            requestVersion: 1,
            state: "NOT_BOUND",
            reviewContext: null,
            outcomes: [],
          })
        : response(404, { error: "not_found" });
    if (u === DEVICE_ORIGIN + `/v1/requests/${f.requestId}/credential`) {
      if (!own) {
        audit.credentialDenied++;
        return response(404, { error: "not_found" });
      }
      if (state.unavailable) {
        audit.unavailable++;
        return response(503, { error: "credential_unavailable" });
      }
      audit.credentialSuccess++;
      return response(200, {
        credential: state.malformed ? "malformed" : f.credential,
        mediaType: "application/dc+sd-jwt",
      });
    }
    audit.blockedNetwork++;
    return response(404, { error: "Unsupported offline fixture operation" });
  }) as typeof fetch;
}
