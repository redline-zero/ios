import Foundation
import Security

public protocol AttemptStore {
    func load() -> AttemptState
    func save(_ state: AttemptState)
}

public struct AttemptState: Codable, Equatable {
    public var failures: Int = 0
    public var lockedUntil: Date?
    public init() {}
}

public final class AttemptGuard {
    public struct Policy {
        public var maxFailures: Int
        public var baseDelay: TimeInterval
        public var maxDelay: TimeInterval
        public init(maxFailures: Int = 5, baseDelay: TimeInterval = 2, maxDelay: TimeInterval = 3600) {
            self.maxFailures = maxFailures; self.baseDelay = baseDelay; self.maxDelay = maxDelay
        }
    }
    public enum Outcome: Equatable { case retry(after: TimeInterval), shred }

    private let store: AttemptStore
    private let policy: Policy
    private let now: () -> Date

    public init(store: AttemptStore, policy: Policy = Policy(), now: @escaping () -> Date = Date.init) {
        self.store = store; self.policy = policy; self.now = now
    }

    /// Call before every passphrase attempt (primary or hidden).
    public func preflight() throws {
        if let until = store.load().lockedUntil, until > now() { throw VaultError.lockedOut(until: until) }
    }

    public func recordFailure() -> Outcome {
        var s = store.load()
        s.failures += 1
        if s.failures >= policy.maxFailures { store.save(s); return .shred }
        let delay = min(policy.baseDelay * pow(2, Double(s.failures - 1)), policy.maxDelay)
        s.lockedUntil = now().addingTimeInterval(delay)
        store.save(s)
        return .retry(after: delay)
    }

    public func recordSuccess() { store.save(AttemptState()) }
}

public final class InMemoryAttemptStore: AttemptStore {
    private var state = AttemptState()
    public init() {}
    public func load() -> AttemptState { state }
    public func save(_ s: AttemptState) { state = s }
}

/// Device-only Keychain item. Counts failures of ANY slot, so it reveals nothing about the hidden one.
public final class KeychainAttemptStore: AttemptStore {
    private let query: [String: Any]
    public init(account: String = "a1") {
        query = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: "svc.attempts",
            kSecAttrAccount as String: account
        ]
    }
    public func load() -> AttemptState {
        var q = query; q[kSecReturnData as String] = true
        var item: CFTypeRef?
        guard SecItemCopyMatching(q as CFDictionary, &item) == errSecSuccess, let d = item as? Data,
              let s = try? JSONDecoder().decode(AttemptState.self, from: d) else { return AttemptState() }
        return s
    }
    public func save(_ s: AttemptState) {
        guard let d = try? JSONEncoder().encode(s) else { return }
        SecItemDelete(query as CFDictionary)
        var add = query
        add[kSecValueData as String] = d
        add[kSecAttrAccessible as String] = kSecAttrAccessibleWhenUnlockedThisDeviceOnly
        SecItemAdd(add as CFDictionary, nil)
    }
}
