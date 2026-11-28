import React, { useEffect, useRef, useState } from "react";
import { View, Text, Pressable, Share, ScrollView } from "react-native";
import { SafeAreaView } from "react-native-safe-area-context";
import { NavigationContainer } from "@react-navigation/native";
import { createNativeStackNavigator } from "@react-navigation/native-stack";
import { Stage4EDeviceAuthBoundary } from "@/src/auth/AuthContext";
import type { AuthContextValue } from "@/src/auth/types";
import { RequestorNavigator } from "@/src/navigation/RequestorNavigator";
import { EvidenceReviewScreen } from "@/screens/EvidenceReviewScreen";
import {
  deviceTransport,
  DEVICE_ORIGIN,
  fixtureValid,
  DeviceFixture,
  DeviceControl,
  DeviceAudit,
} from "@/src/testing/stage4eDevice";
const Stack = createNativeStackNavigator();
export function Stage4EDeviceAcceptance() {
  const parsed = useRef<DeviceFixture | null>(null);
  if (!parsed.current) {
    try {
      const data = JSON.parse(
        process.env.EXPO_PUBLIC_STAGE4E_DEVICE_FIXTURE || "null",
      );
      if (fixtureValid(data)) parsed.current = data;
    } catch {}
  }
  const [control, setControl] = useState<DeviceControl>({
      account: "owner",
      unavailable: false,
      malformed: false,
      shareFailure: false,
    }),
    [revision, setRevision] = useState(0),
    [transportReady, setReady] = useState(false);
  const [, renderAudit] = useState(0);
  const current = useRef(control);
  current.current = control;
  const audit = useRef<DeviceAudit>({
    calls: 0,
    blockedNetwork: 0,
    credentialSuccess: 0,
    credentialDenied: 0,
    unavailable: 0,
  });
  const fixture = parsed.current;
  useEffect(() => {
    if (
      !__DEV__ ||
      process.env.EXPO_PUBLIC_STAGE4E_DEVICE !== "1" ||
      !fixture ||
      process.env.EXPO_PUBLIC_EVT_API_BASE_URL !== DEVICE_ORIGIN
    )
      return;
    const previous = globalThis.fetch,
      originalShare = Share.share;
    const offlineFetch = deviceTransport(
      fixture,
      () => current.current,
      audit.current,
    );
    globalThis.fetch = async (...args) => {
      const response = await offlineFetch(...args);
      renderAudit(n => n + 1);
      return response;
    };
    Share.share = async (...args) => {
      if (current.current.shareFailure)
        throw Error("Synthetic native share failure");
      return originalShare(...args);
    };
    setReady(true);
    return () => {
      globalThis.fetch = previous;
      Share.share = originalShare;
    };
  }, [fixture]);
  if (!__DEV__ || !fixture || !transportReady)
    return (
      <View style={{ padding: 30 }}>
        <Text>
          Offline device fixture unavailable. No production sign-in is
          permitted.
        </Text>
      </View>
    );
  const person = control.account === "other" ? fixture.other : fixture.owner;
  const value: AuthContextValue = {
    status:
      control.account === "signed-out" ? "unauthenticated" : "authenticated",
    user:
      control.account === "signed-out"
        ? null
        : { id: person.id, email: person.email, role: "requestor" },
    accessToken: control.account === "signed-out" ? null : person.token,
    isLoggingOut: false,
    sessionExpiredReason: null,
    logout: async () => setControl((c) => ({ ...c, account: "signed-out" })),
    login: async () => {
      throw Error("Production authentication disabled");
    },
    register: async () => {
      throw Error("Registration disabled");
    },
    beginReauth: () => {},
    refresh: async () => ({ ok: false }),
    hasStoredSession: async () => false,
    restoreSession: async () => ({ ok: false }),
  };
  const button = (label: string, fn: () => void) => (
    <Pressable
      accessibilityRole="button"
      accessibilityLabel={label}
      onPress={fn}
      style={{
        minHeight: 44,
        padding: 10,
        backgroundColor: "#075985",
        borderRadius: 7,
      }}
    >
      <Text style={{ color: "white" }}>{label}</Text>
    </Pressable>
  );
  return (
    <SafeAreaView edges={["top", "bottom"]} style={{ flex: 1, backgroundColor: "#f8fafc" }}>
      <Text
        accessibilityRole="header"
        style={{ paddingHorizontal: 12, fontWeight: "bold", color: "#0f172a" }}
      >
        Stage 4E · OFFLINE SYNTHETIC DEVICE TEST
      </Text>
      <Text style={{ paddingHorizontal: 12, color: "#0f172a" }}>
        Account: {control.account}. Private key remains on the Mac. No
        production API or login.
      </Text>
      <ScrollView
        horizontal
        style={{ maxHeight: 58 }}
        contentContainerStyle={{ gap: 8, padding: 6 }}
      >
        {button("Owner session", () => {
          setControl((c) => ({ ...c, account: "owner" }));
          setRevision((n) => n + 1);
        })}
        {button("Other account", () =>
          setControl((c) => ({ ...c, account: "other" })),
        )}
        {button("Sign out", () =>
          setControl((c) => ({ ...c, account: "signed-out" })),
        )}
        {button(
          control.unavailable ? "Restore service" : "Service unavailable",
          () => {
            setControl((c) => ({ ...c, unavailable: !c.unavailable }));
            setRevision((n) => n + 1);
          },
        )}
        {button(
          control.shareFailure ? "Restore sharing" : "Share failure",
          () => setControl((c) => ({ ...c, shareFailure: !c.shareFailure })),
        )}
        {button("Audit summary", () => {
          setRevision((n) => n + 1);
        })}
      </ScrollView>
      <Text
        selectable
        style={{ paddingHorizontal: 12, fontSize: 11, color: "#334155" }}
      >
        Fixture fingerprint: {fixture.fingerprint}
        {"\n"}Local audit: {JSON.stringify(audit.current)}
      </Text>
      <Stage4EDeviceAuthBoundary value={value}>
        <NavigationContainer key={revision}>
          <Stack.Navigator screenOptions={{ headerShown: false }}>
            <Stack.Screen
              name="Requestor"
              children={() => <RequestorNavigator />}
            />
            <Stack.Screen
              name="EvidenceReview"
              component={EvidenceReviewScreen}
            />
          </Stack.Navigator>
        </NavigationContainer>
      </Stage4EDeviceAuthBoundary>
    </SafeAreaView>
  );
}
