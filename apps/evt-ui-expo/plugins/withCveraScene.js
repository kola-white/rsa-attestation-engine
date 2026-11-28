// Single-window lifecycle compatibility for the existing Expo native factory.
const { withInfoPlist, withDangerousMod, withXcodeProject, IOSConfig } = require("expo/config-plugins");
const fs = require("node:fs");
const path = require("node:path");
const manifest = {
  UIApplicationSupportsMultipleScenes: false,
  UISceneConfigurations: {
    UIWindowSceneSessionRoleApplication: [{
      UISceneConfigurationName: "Cvera",
      UISceneClassName: "UIWindowScene",
      UISceneDelegateClassName: "$(PRODUCT_MODULE_NAME).CveraSceneDelegate",
    }],
  },
};
module.exports = function withCveraScene(config) {
  config = withInfoPlist(config, c => {
    const existing = c.modResults.UIApplicationSceneManifest;
    if (existing && JSON.stringify(existing) !== JSON.stringify(manifest)) {
      throw new Error("Existing scene configuration requires explicit reconciliation");
    }
    c.modResults.UIApplicationSceneManifest = manifest;
    return c;
  });
  config = withDangerousMod(config, ["ios", async c => {
    const name = IOSConfig.XcodeUtils.getProjectName(c.modRequest.projectRoot);
    fs.copyFileSync(
      path.join(c.modRequest.projectRoot, "native-support/CveraSceneDelegate.swift"),
      path.join(c.modRequest.platformProjectRoot, name, "CveraSceneDelegate.swift"),
    );
    return c;
  }]);
  return withXcodeProject(config, c => {
    const name = IOSConfig.XcodeUtils.getProjectName(c.modRequest.projectRoot);
    IOSConfig.XcodeUtils.addBuildSourceFileToGroup({
      filepath: `${name}/CveraSceneDelegate.swift`, groupName: name, project: c.modResults,
    });
    return c;
  });
};
