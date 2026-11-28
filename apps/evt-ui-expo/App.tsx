import "./global.css"; // Must be first import to load env variables
import {
  DefaultTheme,
  DarkTheme,
  LinkingOptions,
} from "@react-navigation/native";
import React, { useEffect } from "react";
import { View, useColorScheme, Platform } from "react-native";
import { SafeAreaProvider } from "react-native-safe-area-context";
import { StatusBar } from "expo-status-bar";
import * as SystemUI from "expo-system-ui";
import { NavigationContainer } from "@react-navigation/native";
import { AuthProvider } from "@/src/auth/AuthContext";
import { AppShell } from "@/AppShell";
import { AuthStackParamList } from "./src/navigation/types";

const linking: LinkingOptions<AuthStackParamList> = {
  prefixes: ["https://mvp.cvera.app", "http://localhost:8081"],
  config: {
    screens: {
      Login: "login",
      Register: "register",
      ForgotPassword: "recovery",
      Verify: "verify",
      AuthError: "error",
    },
  },
};

import { Stage4EDeviceAcceptance } from "@/screens/Stage4EDeviceAcceptance";
import { PortableLabScreen } from "@/screens/PortableLabScreen";

export default function App() {
  console.log("EVT API BASE URL:", process.env.EXPO_PUBLIC_EVT_API_BASE_URL);
  console.log("KRATOS BASE URL:", process.env.EXPO_PUBLIC_KRATOS_BASE_URL);
  const colorScheme = useColorScheme() ?? "dark";

  useEffect(() => {
    void SystemUI.setBackgroundColorAsync(
      colorScheme === "dark" ? "#000000" : "#ffffff",
    );
  }, [colorScheme]);

  return (
    <SafeAreaProvider>
      <View
        style={{
          flex: 1,
          backgroundColor: colorScheme === "dark" ? "#000000" : "#ffffff", // ✅ fix
        }}
      >
        <StatusBar style={colorScheme === "dark" ? "light" : "dark"} />

        {process.env.EXPO_PUBLIC_STAGE4E_DEVICE === "1" ? (
          <Stage4EDeviceAcceptance />
        ) : process.env.EXPO_PUBLIC_STAGE4E_LOCAL === "1" &&
          Platform.OS === "web" ? (
          <PortableLabScreen />
        ) : (
          <AuthProvider>
            <NavigationContainer
              linking={linking}
              theme={colorScheme === "dark" ? DarkTheme : DefaultTheme}
            >
              <AppShell />
            </NavigationContainer>
          </AuthProvider>
        )}
      </View>
    </SafeAreaProvider>
  );
}
