import Foundation

/// Pure counting logic: N consecutive taps, each at most `maxInterval` after the previous.
public final class TapSequenceCounter {
    public let requiredTaps: Int
    public let maxInterval: TimeInterval
    private var count = 0
    private var lastTap: TimeInterval?

    public init(requiredTaps: Int = 6, maxInterval: TimeInterval = 0.5) {
        self.requiredTaps = requiredTaps
        self.maxInterval = maxInterval
    }

    /// Returns true exactly when the sequence is completed.
    public func registerTap(at time: TimeInterval) -> Bool {
        if let last = lastTap, time - last > maxInterval { count = 0 }
        lastTap = time
        count += 1
        if count >= requiredTaps {
            count = 0
            lastTap = nil
            return true
        }
        return false
    }

    public func reset() { count = 0; lastTap = nil }
}

#if canImport(UIKit)
import UIKit

/// Invisible tap handler. Attach it to the navigation bar of the Settings screen; only taps in the
/// central part of the bar (where the title sits) count. It adds no visible UI and keeps no state on disk.
public final class HiddenTapTrigger: NSObject {
    public var onTrigger: (() -> Void)?
    private let counter: TapSequenceCounter
    private let centerFraction: CGFloat
    private let topYFraction: CGFloat

    public init(requiredTaps: Int = 6, maxInterval: TimeInterval = 0.5, centerFraction: CGFloat = 0.5, topYFraction: CGFloat = 1.0) {
        self.counter = TapSequenceCounter(requiredTaps: requiredTaps, maxInterval: maxInterval)
        self.centerFraction = centerFraction
        self.topYFraction = topYFraction
        super.init()
    }

    public func attach(to view: UIView) {
        let tap = UITapGestureRecognizer(target: self, action: #selector(handle(_:)))
        tap.cancelsTouchesInView = false
        tap.delaysTouchesBegan = false
        view.isUserInteractionEnabled = true
        view.addGestureRecognizer(tap)
    }

    @objc private func handle(_ gr: UITapGestureRecognizer) {
        guard let view = gr.view else { return }
        let location = gr.location(in: view)
        let x = location.x
        let y = location.y
        let margin = view.bounds.width * (1 - centerFraction) / 2
        guard x >= margin, x <= view.bounds.width - margin else { counter.reset(); return }
        guard y <= view.bounds.height * topYFraction else { counter.reset(); return }
        if counter.registerTap(at: ProcessInfo.processInfo.systemUptime) { onTrigger?() }
    }
}
#endif
