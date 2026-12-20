import Foundation
import KeeperCoreComponents
import SecureVaultCore

/// Raw mnemonics storage backed by the encrypted vault container.
///
/// The vault container provides authenticated encryption (ChaCha20-Poly1305
/// then AES-256-GCM) over the entire slot payload. This storage maintains
/// an in-memory cache of the decoded dictionary and writes back on every
/// mutation.
final class VaultRawStorage: RawMnemonicsDataRepositoryV2 {
    private let container: VaultContainer
    private let gate: VaultGate
    private let slot: VaultContainer.Slot
    private let passphrase: SecureBuffer

    private var cache: [CoreMnemonicIdentifier: RawMnemonicsData]?
    private var isDirty = false

    init(container: VaultContainer, gate: VaultGate, slot: VaultContainer.Slot, passphrase: SecureBuffer) {
        self.container = container
        self.gate = gate
        self.slot = slot
        self.passphrase = passphrase
    }

    // MARK: - RawMnemonicsDataRepositoryV2

    func hasMnemonic() throws(MnemonicsRepositoryV2Failure) -> Bool {
        try ensureLoaded()
        return !(cache?.isEmpty ?? true)
    }

    func add(
        _ mnemonic: RawMnemonicsData,
        id: CoreMnemonicIdentifier
    ) throws(MnemonicsRepositoryV2Failure) {
        let mutation: (inout [CoreMnemonicIdentifier: RawMnemonicsData]) throws(MnemonicsRepositoryV2Failure) -> Void = { dict in
            guard dict[id] == nil else { throw MnemonicsRepositoryV2Failure.duplicate }
            dict[id] = mnemonic
        }
        try modify(mutation)
    }

    func upsert(
        _ mnemonic: RawMnemonicsData,
        id: CoreMnemonicIdentifier
    ) throws(MnemonicsRepositoryV2Failure) {
        try modify { dict in
            dict[id] = mnemonic
        }
    }

    func get(
        id: CoreMnemonicIdentifier
    ) throws(MnemonicsRepositoryV2Failure) -> RawMnemonicsData {
        try ensureLoaded()
        guard let value = cache?[id] else { throw MnemonicsRepositoryV2Failure.notFound }
        return value
    }

    func getAll() throws(MnemonicsRepositoryV2Failure) -> [CoreMnemonicIdentifier: RawMnemonicsData] {
        try ensureLoaded()
        return cache ?? [:]
    }

    func delete(
        id: CoreMnemonicIdentifier
    ) throws(MnemonicsRepositoryV2Failure) {
        let mutation: (inout [CoreMnemonicIdentifier: RawMnemonicsData]) throws(MnemonicsRepositoryV2Failure) -> Void = { dict in
            guard dict.removeValue(forKey: id) != nil else { throw MnemonicsRepositoryV2Failure.notFound }
        }
        try modify(mutation)
    }

    // MARK: - Private

    private func ensureLoaded() throws(MnemonicsRepositoryV2Failure) {
        guard cache == nil else { return }
        let payload: SecureBuffer
        do {
            payload = try gate.unlock(slot: slot, passphrase: passphrase)
        } catch VaultError.authenticationFailed {
            throw MnemonicsRepositoryV2Failure.cryptographyFailure(message: "authentication failed")
        } catch VaultError.lockedOut(let until) {
            throw MnemonicsRepositoryV2Failure.securityFailure(code: Int32(until.timeIntervalSince1970))
        } catch VaultError.shredded {
            throw MnemonicsRepositoryV2Failure.cryptographyFailure(message: "container shredded")
        } catch {
            throw MnemonicsRepositoryV2Failure.cryptographyFailure(message: error.localizedDescription)
        }
        defer { payload.wipe() }

        let dict: [CoreMnemonicIdentifier: RawMnemonicsData]
        do {
            dict = try decodePayload(payload)
        } catch {
            throw MnemonicsRepositoryV2Failure.decodeFailure(message: "failed to decode vault payload: \(error)")
        }
        self.cache = dict
    }

    private func modify(
        _ mutation: (inout [CoreMnemonicIdentifier: RawMnemonicsData]) throws(MnemonicsRepositoryV2Failure) -> Void
    ) throws(MnemonicsRepositoryV2Failure) {
        try ensureLoaded()
        var dict = cache ?? [:]
        try mutation(&dict)
        cache = dict
        isDirty = true
        try flush()
    }

    private func flush() throws(MnemonicsRepositoryV2Failure) {
        guard isDirty, let dict = cache else { return }
        let data: Data
        do {
            data = try encodePayload(dict)
        } catch {
            throw MnemonicsRepositoryV2Failure.encodeFailure(message: "failed to encode vault payload: \(error)")
        }
        do {
            try container.write(data, slot: slot, passphrase: passphrase)
        } catch VaultError.payloadTooLarge {
            throw MnemonicsRepositoryV2Failure.cryptographyFailure(message: "payload too large for vault slot")
        } catch {
            throw MnemonicsRepositoryV2Failure.cryptographyFailure(message: "failed to write vault slot: \(error)")
        }
        isDirty = false
    }

    private func encodePayload(_ dict: [CoreMnemonicIdentifier: RawMnemonicsData]) throws -> Data {
        let encoder = JSONEncoder()
        encoder.outputFormatting = .sortedKeys
        return try encoder.encode(dict)
    }

    private func decodePayload(_ buffer: SecureBuffer) throws -> [CoreMnemonicIdentifier: RawMnemonicsData] {
        let data = buffer.withUnsafeBytes { bytes in
            guard let base = bytes.baseAddress, bytes.count > 0 else { return Data() }
            return Data(bytes: base, count: bytes.count)
        }
        guard !data.isEmpty else { return [:] }
        let decoder = JSONDecoder()
        return try decoder.decode([CoreMnemonicIdentifier: RawMnemonicsData].self, from: data)
    }
}