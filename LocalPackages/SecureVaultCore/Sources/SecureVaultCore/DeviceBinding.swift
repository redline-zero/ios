import Foundation
import CryptoKit
import Security

/// Mixes a per-device secret into the KDF so a container copied off the phone cannot be brute-forced elsewhere.
public protocol DeviceBinding {
    func secret() throws -> SecureBuffer
    /// Irreversibly drop the device key (crypto-shredding).
    func destroy() throws
}

/// Simulator / tests only.
public struct NoDeviceBinding: DeviceBinding {
    public init() {}
    public func secret() throws -> SecureBuffer { SecureBuffer(copying: Data(repeating: 0, count: 32)) }
    public func destroy() throws {}
}

/// Secure Enclave never exports key material, so the "hardware ID" is derived as
/// ECDH(SE private key, fixed public point) -> HKDF. The result is stable per device and key.
public struct SecureEnclaveBinding: DeviceBinding {
    private let account: String
    private static let service = "svc.binding"
    // Public point of a throw-away P-256 key; its private half was discarded.
    private static let peerX963 = Data(hex: "0443ed2173b2f0afbfdc12fa298eb32fa7372943351bfe932bd1271e54a79a4a130769b217be45072fcf581fd793739b2232d401968d60839252b62d2db7b71732")

    public init(account: String = "k1") { self.account = account }

    public func secret() throws -> SecureBuffer {
        guard SecureEnclave.isAvailable else { throw VaultError.secureEnclaveUnavailable }
        let key = try loadOrCreateKey()
        let peer = try P256.KeyAgreement.PublicKey(x963Representation: Self.peerX963)
        let shared = try key.sharedSecretFromKeyAgreement(with: peer)
        let derived = shared.hkdfDerivedSymmetricKey(
            using: SHA512.self,
            salt: Data("SVC-se-v1".utf8),
            sharedInfo: Data(),
            outputByteCount: 32
        )
        return SecureBuffer(copying: derived.withUnsafeBytes { Data($0) })
    }

    public func destroy() throws {
        let q: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: Self.service,
            kSecAttrAccount as String: account
        ]
        let rc = SecItemDelete(q as CFDictionary)
        guard rc == errSecSuccess || rc == errSecItemNotFound else { throw VaultError.keychain(rc) }
    }

    private func loadOrCreateKey() throws -> SecureEnclave.P256.KeyAgreement.PrivateKey {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: Self.service,
            kSecAttrAccount as String: account,
            kSecReturnData as String: true
        ]
        var item: CFTypeRef?
        if SecItemCopyMatching(query as CFDictionary, &item) == errSecSuccess, let blob = item as? Data {
            return try SecureEnclave.P256.KeyAgreement.PrivateKey(dataRepresentation: blob)
        }
        var err: Unmanaged<CFError>?
        guard let access = SecAccessControlCreateWithFlags(
            nil, kSecAttrAccessibleWhenUnlockedThisDeviceOnly, .privateKeyUsage, &err
        ) else { throw VaultError.keychain(errSecParam) }
        let key = try SecureEnclave.P256.KeyAgreement.PrivateKey(accessControl: access)
        let add: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: Self.service,
            kSecAttrAccount as String: account,
            kSecAttrAccessible as String: kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
            kSecValueData as String: key.dataRepresentation
        ]
        let rc = SecItemAdd(add as CFDictionary, nil)
        guard rc == errSecSuccess else { throw VaultError.keychain(rc) }
        return key
    }
}

extension Data {
    init(hex: String) {
        var d = Data(); var i = hex.startIndex
        while i < hex.endIndex {
            let j = hex.index(i, offsetBy: 2)
            d.append(UInt8(hex[i..<j], radix: 16)!)
            i = j
        }
        self = d
    }
}
