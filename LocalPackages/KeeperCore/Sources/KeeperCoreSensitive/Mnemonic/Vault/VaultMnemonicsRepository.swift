import Foundation
import KeeperCoreComponents
import SecureVaultCore

/// Vault-backed counterpart of `MnemonicsRawDataRepository`.
///
/// Mnemonics live inside the encrypted container file instead of keychain AB
/// slots. The passcode is a passphrase run through the vault KDF
/// (Argon2id + HMAC-SHA512 over a Secure Enclave device secret), and every
/// unlock goes through `VaultGate`, which applies progressive delay and
/// crypto-shreds the container after the configured number of failures.
final public class VaultMnemonicsRepository : MnemonicsRawDataStoring {
    private static let committedFlagKey = "vault.mnemonics.committed"

    private let container: VaultContainer
    private let gate: VaultGate
    private let slot: VaultContainer.Slot

    public init(
        container: VaultContainer,
        gate: VaultGate,
        slot: VaultContainer.Slot = .primary
    ) {
        self.container = container
        self.gate = gate
        self.slot = slot
    }

    /// Production factory for the primary slot: the container file lives in
    /// Application Support, the device secret comes from the Secure Enclave,
    /// and failed attempts are counted in a device-only keychain item.
    public static func primary() -> VaultMnemonicsRepository {
        let container = VaultContainer(
            url: defaultContainerURL(),
            kdf: .production,
            binding: SecureEnclaveBinding()
        )
        let gate = VaultGate(
            container: container,
            attempts: AttemptGuard(store: KeychainAttemptStore())
        )
        return VaultMnemonicsRepository(container: container, gate: gate, slot: .primary)
    }

    public static func defaultContainerURL() -> URL {
        let base = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask)[0]
        return base
            .appendingPathComponent("SecureVault", isDirectory: true)
            .appendingPathComponent("vault.bin", isDirectory: false)
    }

    // MARK: - Unlock

    /// Unlock the slot with a passphrase and get a CRUD repository.
    ///
    /// The passphrase is validated immediately: on success the vault's attempt
    /// counter resets, on failure an attempt is burned (progressive delay,
    /// then crypto-shredding at the limit). The unlocked mnemonics stay in a
    /// `SecureBuffer`-backed cache that is re-encrypted on every mutation.
    public func unlocked(
        passcode: String
    ) throws(MnemonicsRepositoryV2Failure) -> DefaultMnemonicsRepositoryV2 {
        let storage = VaultRawStorage(
            container: container,
            gate: gate,
            slot: slot,
            passphrase: SecureBuffer(copying: Data(passcode.utf8))
        )
        // Force the unlock now so a wrong passphrase fails here, not at first use.
        _ = try storage.hasMnemonic()
        return DefaultMnemonicsRepositoryV2(
            encoder: Self.encodeMnemonic,
            decoder: Self.decodeMnemonic,
            rawStorage: storage
        )
    }

    // MARK: - Rewrite / passcode change

    /// Write the full mnemonics set under the given passcode.
    ///
    /// Creates the container file on first use. Like the keychain AB-slot
    /// commit it does not validate the passcode: the caller has already
    /// unlocked with it (or is setting up a new vault).
    public func rewrite(
        mnemonics: [CoreMnemonicIdentifier: CoreMnemonic],
        passcode: String
    ) throws(MnemonicsRepositoryV2Failure) {
        do {
            try container.createIfNeeded()
            var raw: [CoreMnemonicIdentifier: RawMnemonicsData] = [:]
            for (id, mnemonic) in mnemonics {
                raw[id] = try Self.encodeMnemonic(mnemonic)
            }
            let payload = try JSONEncoder().encode(raw)
            try container.write(
                payload,
                slot: slot,
                passphrase: SecureBuffer(copying: Data(passcode.utf8))
            )
            UserDefaults.standard.set(true, forKey: Self.committedFlagKey)
        } catch let error as MnemonicsRepositoryV2Failure {
            throw error
        } catch {
            throw MnemonicsRepositoryV2Failure.storageFailure(underlying: error)
        }
    }

    public func changePasscode(
        old: String,
        new: String
    ) throws(MnemonicsRepositoryV2Failure) {
        guard try hasCommittedStorage() else {
            return
        }
        let repository = try unlocked(passcode: old)
        let mnemonics = try repository.getAll()
        try rewrite(mnemonics: mnemonics, passcode: new)
    }

    // MARK: - Presence / wipe

    /// Whether a vault has been committed. The container file itself cannot
    /// answer this without a passphrase (by design), so the primary slot
    /// tracks a local marker — it says nothing about the hidden slot.
    public func hasCommittedStorage() throws(MnemonicsRepositoryV2Failure) -> Bool {
        UserDefaults.standard.bool(forKey: Self.committedFlagKey)
    }

    public func hasMnemonic() throws(MnemonicsRepositoryV2Failure) -> Bool {
        try hasCommittedStorage()
    }

    /// Crypto-shred: overwrite the container with noise, destroy the device
    /// binding key and clear the committed marker.
    public func deleteAllKnownStorageArtifacts() throws(MnemonicsRepositoryV2Failure) {
        do {
            try container.shred()
        } catch {
            throw MnemonicsRepositoryV2Failure.storageFailure(underlying: error)
        }
        UserDefaults.standard.removeObject(forKey: Self.committedFlagKey)
    }

    // MARK: - Codec

    /// The vault encrypts the whole payload, so the per-item codec is plain
    /// JSON; the old per-mnemonic AES-GCM layer would be redundant.
    private static func encodeMnemonic(
        _ mnemonic: CoreMnemonic
    ) throws(MnemonicsRepositoryV2Failure) -> RawMnemonicsData {
        do {
            return RawMnemonicsData(data: try JSONEncoder().encode(mnemonic))
        } catch {
            throw .encodeFailure(message: "failed to encode mnemonic: \(error)")
        }
    }

    private static func decodeMnemonic(
        _ raw: RawMnemonicsData
    ) throws(MnemonicsRepositoryV2Failure) -> CoreMnemonic {
        do {
            return try JSONDecoder().decode(CoreMnemonic.self, from: raw.data)
        } catch {
            throw .decodeFailure(message: "failed to decode mnemonic: \(error)")
        }
    }
}