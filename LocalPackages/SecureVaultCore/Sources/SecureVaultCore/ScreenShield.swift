#if canImport(UIKit)
import UIKit

/// Wipes secrets the moment the app is about to lose focus and covers the screen with an opaque window.
/// Also reports screen recording / mirroring so the UI can hide seeds, balances and addresses.
public final class ScreenShield {
    private let onWillResignActive: () -> Void
    private let onCaptureChanged: (Bool) -> Void
    private var cover: UIWindow?
    private var tokens: [NSObjectProtocol] = []

    /// - onWillResignActive: wipe keys, close the hidden space (runs synchronously, before the snapshot).
    public init(onWillResignActive: @escaping () -> Void, onCaptureChanged: @escaping (Bool) -> Void) {
        self.onWillResignActive = onWillResignActive
        self.onCaptureChanged = onCaptureChanged
        let nc = NotificationCenter.default
        tokens.append(nc.addObserver(forName: UIApplication.willResignActiveNotification, object: nil, queue: .main) { [weak self] _ in
            self?.onWillResignActive()
            self?.showCover()
        })
        tokens.append(nc.addObserver(forName: UIApplication.didBecomeActiveNotification, object: nil, queue: .main) { [weak self] _ in
            self?.hideCover()
            self?.reportCapture()
        })
        tokens.append(nc.addObserver(forName: UIScreen.capturedDidChangeNotification, object: nil, queue: .main) { [weak self] _ in
            self?.reportCapture()
        })
    }

    deinit { tokens.forEach(NotificationCenter.default.removeObserver) }

    public var isCaptured: Bool { currentScreen()?.isCaptured ?? false }

    private func currentScreen() -> UIScreen? {
        UIApplication.shared.connectedScenes.compactMap { $0 as? UIWindowScene }.first?.screen
    }

    private func reportCapture() { onCaptureChanged(isCaptured) }

    private func showCover() {
        guard cover == nil,
              let scene = UIApplication.shared.connectedScenes.compactMap({ $0 as? UIWindowScene }).first
        else { return }
        let window = UIWindow(windowScene: scene)
        window.windowLevel = UIWindow.Level.alert + 100
        window.backgroundColor = .black
        window.rootViewController = UIViewController()
        window.rootViewController?.view.backgroundColor = .black
        window.isHidden = false
        cover = window
    }

    private func hideCover() {
        cover?.isHidden = true
        cover = nil
    }
}
#endif
