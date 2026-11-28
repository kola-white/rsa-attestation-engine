const { getDefaultConfig } = require("expo/metro-config");
const { withNativewind } = require("nativewind/metro");

const config = getDefaultConfig(__dirname);

// Expo's development virtual/env module loads .env contexts independently of
// EXPO_NO_DOTENV. In the explicitly enabled offline acceptance harness, exclude
// those files as well so local production origins cannot override synthetic inputs.
if (process.env.EXPO_PUBLIC_STAGE4E_DEVICE === "1") {
  const escapedRoot = __dirname.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  const localEnv = new RegExp(`^${escapedRoot}/\\.env(?:\\.[^/]+)?$`);
  const previous = config.resolver.blockList;
  config.resolver.blockList = [
    ...(Array.isArray(previous) ? previous : previous ? [previous] : []),
    localEnv,
  ];
}

module.exports = withNativewind(config, { input: "./global.css" });
