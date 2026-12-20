import SwiftUI
import SecureVaultCore
import UIKit

/// Invisible overlay that detects 6 consecutive taps in the central top band (the Settings title)
/// within a max interval of 0.5 s between taps.
struct HiddenTapTriggerView: UIViewRepresentable {
    var requiredTaps: Int = 6
    var maxInterval: TimeInterval = 0.5
    var centerFraction: CGFloat = 0.5
    var topYFraction: CGFloat = 0.25
    var onTrigger: () -> Void

    func makeUIView(context: Context) -> UIView {
        let view = UIView()
        view.isUserInteractionEnabled = true
        view.backgroundColor = .clear
        let trigger = HiddenTapTrigger(
            requiredTaps: requiredTaps,
            maxInterval: maxInterval,
            centerFraction: centerFraction,
            topYFraction: topYFraction
        )
        trigger.onTrigger = onTrigger
        trigger.attach(to: view)
        context.coordinator.trigger = trigger
        return view
    }

    func updateUIView(_ uiView: UIView, context: Context) {
        context.coordinator.trigger?.onTrigger = onTrigger
    }

    func makeCoordinator() -> Coordinator {
        Coordinator()
    }

    final class Coordinator {
        var trigger: HiddenTapTrigger?
    }
}
