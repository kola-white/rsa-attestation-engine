import { File, Paths } from "expo-file-system";
import { randomUUID } from "expo-crypto";
import { Share } from "react-native";
// A real file preserves bytes and filename through iOS Files/AirDrop. It contains
// no key material and lives only in the application's sandbox during sharing.
export async function shareIOSCredential(
  raw: string,
): Promise<"exported" | "cancelled"> {
  const file = new File(Paths.cache, `cvera-credential-${randomUUID()}.sd-jwt`);
  try {
    file.create({ overwrite: false });
    file.write(raw);
    const r = await Share.share({
      title: "Cvera portable credential",
      url: file.uri,
    });
    return r.action === Share.dismissedAction ? "cancelled" : "exported";
  } finally {
    if (file.exists) file.delete();
  }
}
