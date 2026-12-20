import FirebaseCore
import FirebaseMessaging
import FirebasePerformance
import Foundation

public final class FirebaseConfigurator: NSObject {
    public static let configurator = FirebaseConfigurator()

    override private init() {}

    public func configure() {
        guard FirebaseApp.app() == nil,
              let options = FirebaseOptions.defaultOptions(),
              let currentBundleId = Bundle.main.bundleIdentifier,
              options.bundleID == currentBundleId else {
            return
        }
        FirebaseApp.configure(options: options)
    }
}
