import Foundation

public enum VaultError: Error, Equatable {
    /// Wrong passphrase OR slot is empty: deliberately indistinguishable.
    case authenticationFailed
    case payloadTooLarge
    case corruptContainer
    case randomFailed
    case kdfFailed
    case secureEnclaveUnavailable
    case keychain(Int32)
    case lockedOut(until: Date)
    case shredded
    case weakPassphrase
}
