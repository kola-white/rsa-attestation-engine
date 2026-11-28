import React, { useState } from "react";
import {
  ScrollView,
  View,
  Text,
  TextInput,
  Pressable,
  ActivityIndicator,
} from "react-native";
import { exportPortableCredential } from "@/src/api/credentialExport";
type Preview = {
  id: string;
  verifier: string;
  scope: string;
  expires: number;
  claims: Record<string, unknown>;
  request: string;
};
type Result = {
  title: string;
  summary: string;
  checks: { name: string; label: string; code: string; explanation: string }[];
};
export function PortableLabScreen() {
  const [url, setURL] = useState(""),
    [token, setToken] = useState(""),
    [mode, setMode] = useState<"holder" | "verifier">("holder"),
    [requests, setRequests] = useState<{ id: string; request: string }[]>([]),
    [credential, setCredential] = useState(""),
    [claims, setClaims] = useState<Record<string, unknown> | null>(null),
    [preview, setPreview] = useState<Preview | null>(null),
    [presentation, setPresentation] = useState(""),
    [result, setResult] = useState<Result | null>(null),
    [busy, setBusy] = useState(false),
    [message, setMessage] = useState("");
  async function call(path: string, body?: unknown) {
    if (!/^http:\/\/127\.0\.0\.1:\d+$/.test(url))
      throw Error(
        "Use the local adapter address from your private access file.",
      );
    const r = await fetch(url + path, {
      method: body === undefined ? "GET" : "POST",
      headers: {
        Authorization: `Bearer ${token}`,
        ...(body === undefined ? {} : { "Content-Type": "application/json" }),
      },
      ...(body === undefined ? {} : { body: JSON.stringify(body) }),
      cache: "no-store",
      credentials: "omit",
      redirect: "error",
    });
    if (!r.ok)
      throw Error(
        "Operation unavailable or not authorized. Reconcile the result before retrying.",
      );
    return r.json();
  }
  async function run(fn: () => Promise<void>) {
    if (busy) return;
    setBusy(true);
    setMessage("");
    try {
      await fn();
    } catch (e) {
      setPreview(null);
      setPresentation("");
      setResult(null);
      setMessage(e instanceof Error ? e.message : "Operation failed.");
    } finally {
      setBusy(false);
    }
  }
  const button = (label: string, fn: () => void) => (
    <Pressable
      accessibilityRole="button"
      accessibilityLabel={label}
      disabled={busy}
      onPress={fn}
      style={{
        padding: 14,
        backgroundColor: "#075985",
        borderRadius: 10,
        opacity: busy ? 0.5 : 1,
      }}
    >
      <Text style={{ color: "white", fontWeight: "600" }}>{label}</Text>
    </Pressable>
  );
  const clear = () => {
    setCredential("");
    setClaims(null);
    setPreview(null);
    setPresentation("");
    setResult(null);
    setRequests([]);
  };
  return (
    <ScrollView
      contentContainerStyle={{
        padding: 24,
        gap: 16,
        backgroundColor: "#f8fafc",
        maxWidth: 760,
        width: "100%",
        alignSelf: "center",
      }}
      keyboardShouldPersistTaps="handled"
    >
      <Text
        accessibilityRole="header"
        style={{ fontSize: 26, fontWeight: "700" }}
      >
        Cvera · Portable credentials
      </Text>
      <Text>
        Local synthetic workspace. No real-world employer authority. Your
        retained credential and holder key remain under your control. No Cvera
        account is required for independent verification.
      </Text>
      <TextInput
        accessibilityLabel="Local adapter address"
        placeholder="Local adapter address"
        value={url}
        autoCapitalize="none"
        onChangeText={(v) => {
          clear();
          setURL(v);
        }}
        style={{ borderWidth: 1, padding: 12 }}
      />
      <TextInput
        accessibilityLabel="Local capability"
        placeholder="Private local capability"
        value={token}
        secureTextEntry
        autoCapitalize="none"
        onChangeText={(v) => {
          clear();
          setToken(v);
        }}
        style={{ borderWidth: 1, padding: 12 }}
      />
      <View style={{ flexDirection: "row", flexWrap: "wrap", gap: 12 }}>
        {button("Holder workspace", () => {
          clear();
          setMode("holder");
        })}
        {button("Independent verifier", () => {
          clear();
          setMode("verifier");
        })}
      </View>
      {busy ? <ActivityIndicator accessibilityLabel="Working" /> : null}
      {message ? <Text accessibilityRole="alert">{message}</Text> : null}
      {mode === "holder" ? (
        <>
          {button(
            "Open your issued credential",
            () =>
              void run(async () => {
                clear();
                const d = await call("/credential");
                setCredential(d.credential);
                setClaims(d.claims);
                setRequests(await call("/requests"));
                setMessage(d.notice);
              }),
          )}
          {claims ? (
            <>
              <Text accessibilityRole="header" style={{ fontSize: 20 }}>
                Credential issued
              </Text>
              <Text>
                Claims shown below are the issued content, not a current
                verification verdict. The whole signed credential is disclosed
                during presentation.
              </Text>
              <Text selectable>{JSON.stringify(claims, null, 2)}</Text>
              <Text>
                Export the signed credential separately from your encrypted
                holder vault. Keep both securely. Losing the bound key prevents
                new presentations; universal recovery and cross-device migration
                are not established.
              </Text>
              {button(
                "Export signed credential",
                () =>
                  void run(async () => {
                    setMessage(
                      (await exportPortableCredential(credential)) ===
                        "cancelled"
                        ? "Export cancelled; credential unchanged."
                        : "Export handed to your platform. Keep the file securely.",
                    );
                  }),
              )}
              <Text accessibilityRole="header" style={{ fontSize: 20 }}>
                Present to a verifier
              </Text>
              {requests.map((q) => (
                <View key={q.id}>
                  {button(
                    "Review request from " + q.id,
                    () =>
                      void run(async () => {
                        setPreview(null);
                        setPresentation("");
                        setPreview(
                          await call("/preview", { request: q.request }),
                        );
                      }),
                  )}
                </View>
              ))}
            </>
          ) : null}
          {preview ? (
            <>
              <Text accessibilityRole="header" style={{ fontSize: 20 }}>
                Authorize this disclosure?
              </Text>
              <Text>Authenticated recipient: {preview.verifier}</Text>
              <Text>{preview.scope}</Text>
              <Text>
                Request expires:{" "}
                {new Date(preview.expires * 1000).toISOString()}
              </Text>
              <Text selectable>{JSON.stringify(preview.claims, null, 2)}</Text>
              {button(
                "Authorize and create presentation",
                () =>
                  void run(async () => {
                    const p = await call("/present", { id: preview.id });
                    setPresentation(p.presentation);
                    setPreview(null);
                    setMessage(
                      "Presentation created for " +
                        p.recipient +
                        ". Deliver it only to that verifier. Do not submit twice after an unclear result.",
                    );
                  }),
              )}
              {button(
                "Decline or cancel",
                () =>
                  void run(async () => {
                    await call("/cancel", {});
                    setPreview(null);
                    setPresentation("");
                    setMessage(
                      "Cancelled. Nothing disclosed; credential unchanged.",
                    );
                  }),
              )}
            </>
          ) : null}
          {presentation ? (
            <>
              <Text>
                Context-specific presentation — not your retained credential:
              </Text>
              <Text selectable>{presentation}</Text>
            </>
          ) : null}
        </>
      ) : (
        <>
          <Text accessibilityRole="header" style={{ fontSize: 20 }}>
            Verify an authorized presentation
          </Text>
          <Text>
            Use your own verifier capability and accept only a presentation
            intentionally delivered to you. You are a verifier, not the original
            attesting reviewer.
          </Text>
          <TextInput
            accessibilityLabel="Presentation artifact"
            multiline
            value={presentation}
            onChangeText={(v) => {
              setPresentation(v);
              setResult(null);
            }}
            placeholder="Paste the delivered presentation"
            style={{ borderWidth: 1, minHeight: 100, padding: 12 }}
          />
          {button(
            "Verify presentation",
            () =>
              void run(async () => {
                setResult(null);
                setResult(await call("/verify", { presentation }));
              }),
          )}
          {result ? (
            <>
              <Text accessibilityRole="header" style={{ fontSize: 20 }}>
                {result.title}
              </Text>
              <Text>{result.summary}</Text>
              {result.checks.map((c) => (
                <View key={c.name}>
                  <Text style={{ fontWeight: "700" }}>
                    {c.label}: {c.code}
                  </Text>
                  <Text>{c.explanation}</Text>
                </View>
              ))}
            </>
          ) : null}
        </>
      )}
      <Text>
        Freshness is policy-controlled (900 seconds by default). Offline
        verification is time-limited. Authorized recipients can retain disclosed
        information. No private evidence or keys are included.
      </Text>
    </ScrollView>
  );
}
