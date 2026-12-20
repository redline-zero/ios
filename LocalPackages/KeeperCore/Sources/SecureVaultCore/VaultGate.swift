import Foundation

/// The single entry point the app should use to unlock a slot:
/// rate limiting, progressive delay and crypto-shredding are applied uniformly to every slot.
public final class VaultGate {
    /// What the failure limit destroys: the whole file, or only the slot that was being attacked.
    public enum ShredScope { case container, slot }

    private let container: VaultContainer
    private let attempts: AttemptGuard
    private let shredScope: ShredScope

    public init(container: VaultContainer, attempts: AttemptGuard, shredScope: ShredScope = .container) {
        self.container = container
        self.attempts = attempts
        self.shredScope = shredScope
    }

    /// Returns the decrypted payload in a locked, wipeable buffer. Caller must `wipe()` it when done.
    public func unlock(slot: VaultContainer.Slot, passphrase: SecureBuffer) throws -> SecureBuffer {
        try attempts.preflight()
        do {
            var data = try container.read(slot: slot, passphrase: passphrase)
            defer { secureWipe(&data) }
            attempts.recordSuccess()
            return SecureBuffer(copying: data)
        } catch VaultError.authenticationFailed {
            switch attempts.recordFailure() {
            case .shred:
                switch shredScope {
                case .container: try? container.shred()
                case .slot: try? container.shred(slot: slot)
                }
                throw VaultError.shredded
            case .retry:
                throw VaultError.authenticationFailed
            }
        }
    }

    public func save(_ payload: Data, slot: VaultContainer.Slot, passphrase: SecureBuffer) throws {
        try container.write(payload, slot: slot, passphrase: passphrase)
    }
}

/// Holds the unlocked hidden-space secret and guarantees it is wiped on close.
public final class HiddenSession {
    public private(set) var secret: SecureBuffer?
    public var isOpen: Bool { secret != nil }
    public init() {}

    public func open(secret: SecureBuffer) { close(); self.secret = secret }

    /// Hook this to ScreenShield.onWillResignActive and to app termination.
    public func close() { secret?.wipe(); secret = nil }
}
