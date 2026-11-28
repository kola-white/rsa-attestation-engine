import { shareIOSCredential } from "./credentialNativeExport";
import { Platform, Share } from "react-native";
// Explicit export only. No clipboard, telemetry, AsyncStorage or private key.
export async function exportPortableCredential(
  raw: string,
): Promise<"exported" | "cancelled"> {
  if (
    !/^[-_A-Za-z0-9]+\.[-_A-Za-z0-9]+\.[-_A-Za-z0-9]+~$/.test(raw) ||
    raw.length > 1048576
  )
    throw Error("Unsupported credential export");
  if (Platform.OS === "web") {
    const url = URL.createObjectURL(
      new Blob([raw], { type: "application/dc+sd-jwt" }),
    );
    const a = document.createElement("a");
    a.href = url;
    a.download = "cvera-credential.sd-jwt";
    a.click();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
    return "exported";
  }
  if (Platform.OS === "ios") {
    return shareIOSCredential(raw);
  }
  const r = await Share.share({
    title: "Cvera portable credential",
    message: raw,
  });
  return r.action === Share.dismissedAction ? "cancelled" : "exported";
}
