import Foundation
import CryptoKit
import Sodium

public struct KDFParameters {
    public var memLimit: Int
    public var opsLimit: Int
    public init(memLimit: Int, opsLimit: Int) { self.memLimit = memLimit; self.opsLimit = opsLimit }
    /// Spec: >= 64 MiB, 4 passes. (libsodium runs Argon2id single-threaded; lanes are fixed to 1.)
    public static let production = KDFParameters(memLimit: 64 * 1024 * 1024, opsLimit: 4)
    public static let hardened = KDFParameters(memLimit: 128 * 1024 * 1024, opsLimit: 4)
    /// Tests only.
    public static let fast = KDFParameters(memLimit: 8 * 1024 * 1024, opsLimit: 1)
}

struct VaultKeys {
    let inner: SymmetricKey   // ChaCha20-Poly1305
    let outer: SymmetricKey   // AES-256-GCM
}

enum KDF {
    static let saltLength = 16 // crypto_pwhash_SALTBYTES

    /// Stage 1: Argon2id(passphrase, salt) -> 64 bytes.
    /// Stage 2: HMAC-SHA512(key: stage1, msg: deviceSecret) -> 64 bytes -> two 32-byte keys.
    static func deriveKeys(
        passphrase: SecureBuffer,
        salt: Data,
        deviceSecret: SecureBuffer,
        params: KDFParameters
    ) throws -> VaultKeys {
        precondition(salt.count == saltLength)
        var pw = passphrase.withUnsafeBytes { Array($0) }
        defer { secureWipe(&pw) }
        guard var stage1 = Sodium().pwHash.hash(
            outputLength: 64,
            passwd: pw,
            salt: Array(salt),
            opsLimit: params.opsLimit,
            memLimit: params.memLimit,
            alg: .Argon2ID13
        ) else { throw VaultError.kdfFailed }
        defer { secureWipe(&stage1) }

        var device = deviceSecret.withUnsafeBytes { Data($0) }
        defer { secureWipe(&device) }
        var message = Data("SVC-bind-v1".utf8)
        message.append(device)

        let mac = HMAC<SHA512>.authenticationCode(for: message, using: SymmetricKey(data: stage1))
        var material = Data(mac)
        defer { secureWipe(&material) }
        return VaultKeys(
            inner: SymmetricKey(data: material.prefix(32)),
            outer: SymmetricKey(data: material.suffix(32))
        )
    }
}

enum Cascade {
    /// ChaCha20-Poly1305 first, then AES-256-GCM over the result.
    static func seal(_ plain: Data, keys: VaultKeys) throws -> Data {
        let inner = try ChaChaPoly.seal(plain, using: keys.inner).combined
        guard let outer = try AES.GCM.seal(inner, using: keys.outer).combined else {
            throw VaultError.corruptContainer
        }
        return outer
    }

    static func open(_ blob: Data, keys: VaultKeys) throws -> Data {
        do {
            let outerBox = try AES.GCM.SealedBox(combined: blob)
            let inner = try AES.GCM.open(outerBox, using: keys.outer)
            let innerBox = try ChaChaPoly.SealedBox(combined: inner)
            return try ChaChaPoly.open(innerBox, using: keys.inner)
        } catch {
            throw VaultError.authenticationFailed
        }
    }

    /// 12-byte nonce + 16-byte tag, twice.
    static let overhead = 56
}
