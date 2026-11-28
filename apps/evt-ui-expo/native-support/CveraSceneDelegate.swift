import UIKit
import Expo

// Single-window compatibility for the existing Expo 54 factory. SDK27 requires
// a scene lifecycle. Existing Expo launch, auth links and lifecycle subscribers
// remain the implementation; no second React root or authentication path.
final class CveraSceneDelegate: UIResponder, UIWindowSceneDelegate {
  var window: UIWindow?

  func scene(_ scene: UIScene, willConnectTo session: UISceneSession, options connectionOptions: UIScene.ConnectionOptions) {
    guard let windowScene = scene as? UIWindowScene,
      let app = UIApplication.shared.delegate as? AppDelegate,
      let existingWindow = app.window else { return }
    existingWindow.windowScene = windowScene
    window = existingWindow
    existingWindow.makeKeyAndVisible()
    // Expo's factory/subscriber setup completes on the launch turn. Cold-start
    // scene links must be delivered after that setup, rather than discarded.
    DispatchQueue.main.async { [weak self] in
      for context in connectionOptions.urlContexts { self?.forward(context) }
      for activity in connectionOptions.userActivities { self?.forward(activity) }
    }
#if DEBUG
    print("CVERA_SCENE_CONNECTED")
#endif
  }
  func scene(_ scene: UIScene, openURLContexts contexts: Set<UIOpenURLContext>) {
#if DEBUG
    print("CVERA_SCENE_URL_CONTEXT_COUNT", contexts.count)
#endif
    for context in contexts { forward(context) }
  }
  func scene(_ scene: UIScene, continue userActivity: NSUserActivity) { forward(userActivity) }
  private func forward(_ context: UIOpenURLContext) {
    guard let app = UIApplication.shared.delegate as? AppDelegate else { return }
    var options: [UIApplication.OpenURLOptionsKey: Any] = [.openInPlace: context.options.openInPlace]
    if let source = context.options.sourceApplication { options[.sourceApplication] = source }
    if let annotation = context.options.annotation { options[.annotation] = annotation }
    let handled = app.application(UIApplication.shared, open: context.url, options: options)
#if DEBUG
    print("CVERA_SCENE_URL_HANDLED", handled)
#endif
  }
  private func forward(_ activity: NSUserActivity) {
    guard let app = UIApplication.shared.delegate as? AppDelegate else { return }
    _ = app.application(UIApplication.shared, continue: activity, restorationHandler: { _ in })
  }
  func sceneDidBecomeActive(_ scene: UIScene) {
    (UIApplication.shared.delegate as? AppDelegate)?.applicationDidBecomeActive(UIApplication.shared)
  }
  func sceneWillResignActive(_ scene: UIScene) {
    (UIApplication.shared.delegate as? AppDelegate)?.applicationWillResignActive(UIApplication.shared)
  }
  func sceneWillEnterForeground(_ scene: UIScene) {
    (UIApplication.shared.delegate as? AppDelegate)?.applicationWillEnterForeground(UIApplication.shared)
  }
  func sceneDidEnterBackground(_ scene: UIScene) {
    (UIApplication.shared.delegate as? AppDelegate)?.applicationDidEnterBackground(UIApplication.shared)
  }
}
