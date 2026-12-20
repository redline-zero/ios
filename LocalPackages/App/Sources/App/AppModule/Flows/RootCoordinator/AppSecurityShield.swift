import SecureVaultCore
import UIKit

/// Runtime hardening started once at launch: debugger deny, environment check, and an opaque cover
/// that hides the app contents in the app switcher.
enum AppSecurityShield {
    private static var shield: ScreenShield?
    private(set) static var verdict: RuntimeGuard.Verdict?

    static func start() {
        guard shield == nil else { return }
        RuntimeGuard.denyDebuggerAttach()
        verdict = RuntimeGuard.enforce(wipeMemory: {})
        shield = ScreenShield(onWillResignActive: {}, onCaptureChanged: { _ in })
    }
}
