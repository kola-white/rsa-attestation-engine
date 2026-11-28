import { decodeJwt } from "jose";
import React, { useEffect, useState, useRef } from "react";
import { ScrollView, Text, Pressable, ActivityIndicator } from "react-native";
import { useAuth } from "@/src/auth/AuthContext";
import { API_BASE_URL } from "@/src/config/auth";
import { fetchCredential, PortableCredential } from "@/src/api/credential";
import { exportPortableCredential } from "@/src/api/credentialExport";
export function CredentialScreen({
  route,
}: {
  route: { params: { request_id: string } };
}) {
  const { accessToken, user, status } = useAuth();
  const generation = useRef({ token: accessToken, n: 0 });
  if (generation.current.token !== accessToken)
    generation.current = { token: accessToken, n: generation.current.n + 1 };
  if (status !== "authenticated" || !accessToken || !user)
    return <Text>Sign in to access your credential.</Text>;
  return (
    <CredentialSession
      key={user.id + ":" + generation.current.n + ":" + route.params.request_id}
      route={route}
      accessToken={accessToken}
      user={user}
    />
  );
}
function CredentialSession({
  route,
  accessToken,
  user,
}: {
  route: { params: { request_id: string } };
  accessToken: string;
  user: { id: string };
}) {
  const [data, setData] = useState<PortableCredential | null>(null),
    [error, setError] = useState(""),
    [busy, setBusy] = useState(false),
    [revision, setRevision] = useState(0);
  useEffect(() => {
    let active = true;
    setData(null);
    setError("");
    setBusy(true);
    if (!accessToken || !user) {
      setBusy(false);
      return;
    }
    void fetchCredential(
      process.env.EXPO_PUBLIC_EVT_API_BASE_URL || API_BASE_URL,
      accessToken,
      route.params.request_id,
    )
      .then((d) => {
        if (active) setData(d);
      })
      .catch(() => {
        if (active)
          setError(
            "No accessible issued credential is available. A simulated review does not issue a credential.",
          );
      })
      .finally(() => {
        if (active) setBusy(false);
      });
    return () => {
      active = false;
    };
  }, [accessToken, user?.id, route.params.request_id, revision]);
  return (
    <ScrollView
      contentInsetAdjustmentBehavior="automatic"
      contentContainerStyle={{
        padding: 24,
        gap: 16,
        backgroundColor: "#f8fafc",
      }}
    >
      <Text accessibilityRole="header" style={{ fontSize: 24 }}>
        Your portable credential
      </Text>
      <Text>
        Attestation, issuance and current verification are separate. An issued
        credential is not automatically currently verified.
      </Text>
      {busy ? (
        <ActivityIndicator accessibilityLabel="Loading credential" />
      ) : null}
      {error ? <Text accessibilityRole="alert">{error}</Text> : null}
      {data ? (
        <>
          <Text>
            Signed credential issued for this request. Format: {data.mediaType}.
            This artifact is the signed source; decoded claim details require
            compatible independent verification.
          </Text>
          <Text selectable>
            {JSON.stringify(decodeJwt(data.credential.slice(0, -1)), null, 2)}
          </Text>
          <Text>
            Export includes the entire credential and its subject identifiers.
            Share only with an intended recipient. It does not include a holder
            private key. Retain the separately controlled bound key to create
            future presentations. Older credentials do not gain holder binding
            by export.
          </Text>
          <Pressable
            accessibilityRole="button"
            accessibilityLabel="Export signed credential"
            style={{
              minHeight: 48,
              padding: 12,
              backgroundColor: "#e0f2fe",
              borderRadius: 8,
            }}
            disabled={busy}
            onPress={() => {
              setBusy(true);
              void exportPortableCredential(data.credential)
                .then((r) =>
                  setError(
                    r === "cancelled"
                      ? "Export cancelled. Credential unchanged."
                      : "Export handed to your platform. Retain the signed file securely.",
                  ),
                )
                .catch(() =>
                  setError("Export unavailable. Credential unchanged."),
                )
                .finally(() => setBusy(false));
            }}
          >
            <Text>Export signed credential</Text>
          </Pressable>
        </>
      ) : null}
      <Pressable
        accessibilityRole="button"
        accessibilityLabel="Refresh credential"
        style={{
          minHeight: 48,
          padding: 12,
          backgroundColor: "#e0f2fe",
          borderRadius: 8,
        }}
        onPress={() => setRevision((x) => x + 1)}
      >
        <Text>Refresh credential</Text>
      </Pressable>
    </ScrollView>
  );
}
