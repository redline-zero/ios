import Foundation

/// Seed phrases kept in the hidden slot of the container.
/// Everything lives in one encrypted JSON payload; nothing about it is stored outside the container file.
public final class HiddenVaultStore: @unchecked Sendable {
    public struct Entry: Codable, Equatable, Identifiable {
        public var id: String
        public var label: String
        public var phrase: String
        public init(id: String = UUID().uuidString, label: String, phrase: String) {
            self.id = id
            self.label = label
            self.phrase = phrase
        }
    }

    private struct Payload: Codable {
        var version = 1
        var entries: [Entry] = []
    }

    public static let minPassphraseLength = 12

    private let container: VaultContainer
    private let passphrase: SecureBuffer
    private var payload: Payload
    private let lock = NSLock()

    public var entries: [Entry] {
        lock.lock(); defer { lock.unlock() }
        return payload.entries
    }

    private init(container: VaultContainer, passphrase: SecureBuffer, payload: Payload) {
        self.container = container
        self.passphrase = passphrase
        self.payload = payload
    }

    /// Creates (or replaces) the hidden space with an empty payload. Any previous hidden data is overwritten.
    public static func create(container: VaultContainer, passphrase: String) throws -> HiddenVaultStore {
        guard passphrase.count >= minPassphraseLength else { throw VaultError.weakPassphrase }
        try container.createIfNeeded()
        let store = HiddenVaultStore(container: container, passphrase: SecureBuffer(utf8: passphrase), payload: Payload())
        try store.persist(store.payload)
        return store
    }

    /// Unlocks the hidden slot through the gate (progressive delay, slot-only shredding).
    public static func open(container: VaultContainer, gate: VaultGate, passphrase: String) throws -> HiddenVaultStore {
        let buffer = SecureBuffer(utf8: passphrase)
        let plain: SecureBuffer
        do {
            plain = try gate.unlock(slot: .hidden, passphrase: buffer)
        } catch {
            buffer.wipe()
            throw error
        }
        defer { plain.wipe() }
        var data = plain.withUnsafeBytes { Data($0) }
        defer { secureWipe(&data) }
        guard let payload = try? JSONDecoder().decode(Payload.self, from: data) else {
            buffer.wipe()
            throw VaultError.corruptContainer
        }
        return HiddenVaultStore(container: container, passphrase: buffer, payload: payload)
    }

    public func add(label: String, phrase: String) throws {
        lock.lock(); defer { lock.unlock() }
        var next = payload
        next.entries.append(Entry(label: label, phrase: phrase))
        try persist(next)
        payload = next
    }

    public func remove(id: String) throws {
        lock.lock(); defer { lock.unlock() }
        var next = payload
        next.entries.removeAll { $0.id == id }
        try persist(next)
        payload = next
    }

    /// Wipe the passphrase and the decrypted entries from memory.
    public func close() {
        lock.lock(); defer { lock.unlock() }
        passphrase.wipe()
        payload = Payload()
    }

    private func persist(_ value: Payload) throws {
        guard !passphrase.wiped else { throw VaultError.authenticationFailed }
        var data = try JSONEncoder().encode(value)
        defer { secureWipe(&data) }
        try container.write(data, slot: .hidden, passphrase: passphrase)
    }
}
