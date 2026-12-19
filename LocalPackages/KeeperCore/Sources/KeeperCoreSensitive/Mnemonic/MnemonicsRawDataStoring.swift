import Foundation
import KeeperCoreComponents

/// Surface shared by the keychain-backed `MnemonicsRawDataRepository` and the
/// vault-backed `VaultMnemonicsRepository`. `SecureAssembly` picks one at
/// construction time; the rest of the app stays unchanged.
public protocol MnemonicsRawDataStoring {
    func hasMnemonic() throws(MnemonicsRepositoryV2Failure) -> Bool

    func unlocked(passcode: String) throws(MnemonicsRepositoryV2Failure) -> DefaultMnemonicsRepositoryV2

    func rewrite(
        mnemonics: [CoreMnemonicIdentifier: CoreMnemonic],
        passcode: String
    ) throws(MnemonicsRepositoryV2Failure)

    func changePasscode(
        old: String,
        new: String
    ) throws(MnemonicsRepositoryV2Failure)

    func hasCommittedStorage() throws(MnemonicsRepositoryV2Failure) -> Bool

    func deleteAllKnownStorageArtifacts() throws(MnemonicsRepositoryV2Failure)
}

extension MnemonicsRawDataRepository: MnemonicsRawDataStoring {}