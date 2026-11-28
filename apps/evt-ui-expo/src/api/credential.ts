import { decodeJwt } from "jose";
export type PortableCredential = {
  credential: string;
  mediaType: "application/dc+sd-jwt";
};
export async function fetchCredential(
  base: string,
  token: string,
  id: string,
  transport: typeof fetch = fetch,
): Promise<PortableCredential> {
  try {
    if (!/^[0-9a-f-]{36}$/i.test(id) || !token) throw Error();
    const r = await transport(
      `${base.replace(/\/$/, "")}/v1/requests/${id}/credential`,
      {
        headers: {
          Authorization: `Bearer ${token}`,
          Accept: "application/json",
        },
        cache: "no-store",
        credentials: "omit",
        redirect: "error",
      },
    );
    if (!r.ok) throw Error();
    const d = await r.json();
    if (
      d.mediaType !== "application/dc+sd-jwt" ||
      typeof d.credential !== "string" ||
      d.credential.length > 1048576 ||
      !/^[-_A-Za-z0-9]+\.[-_A-Za-z0-9]+\.[-_A-Za-z0-9]+~$/.test(d.credential)
    )
      throw Error();
    const claims = decodeJwt(d.credential.slice(0, -1));
    if (typeof claims.iss !== "string" || typeof claims.sub !== "string")
      throw Error();
    return d;
  } catch {
    throw Error(
      "No accessible issued credential is available for this request.",
    );
  }
}
