import Foundation

/// One fixed-size file of random-looking bytes holding two independent slots.
///
/// slot k = [ salt(16) | AES-GCM( ChaChaPoly( frame ) ) ]   at offset k * 0x20000
/// frame  = "SVC1" | u32 payloadLength | payload | random padding   (always the same size)
///
/// Nothing outside the file records whether slot 1 is in use. A wrong passphrase and an
/// empty slot produce the same `authenticationFailed`.
public final class VaultContainer {
    public enum Slot: Int { case primary = 0, hidden = 1 }

    public static let fileSize = 256 * 1024
    public static let slotSize = 0x20000
    static let frameSize = slotSize - KDF.saltLength - Cascade.overhead
    static let headerSize = 8
    public static let maxPayload = frameSize - headerSize

    private let url: URL
    private let params: KDFParameters
    private let binding: DeviceBinding
    private let lock = NSLock()

    public init(url: URL, kdf: KDFParameters = .production, binding: DeviceBinding) {
        self.url = url
        self.params = kdf
        self.binding = binding
    }

    /// Fill the file with CSPRNG noise if it does not exist yet.
    public func createIfNeeded() throws {
        lock.lock(); defer { lock.unlock() }
        if FileManager.default.fileExists(atPath: url.path) { return }
        try FileManager.default.createDirectory(at: url.deletingLastPathComponent(), withIntermediateDirectories: true)
        try persist(SecureRandom.bytes(Self.fileSize))
    }

    public func read(slot: Slot, passphrase: SecureBuffer) throws -> Data {
        lock.lock(); defer { lock.unlock() }
        let file = try load()
        let region = file.subdata(in: slot.offset..<(slot.offset + Self.slotSize))
        let salt = region.prefix(KDF.saltLength)
        let blob = region.dropFirst(KDF.saltLength)
        let device = try binding.secret()
        let keys = try KDF.deriveKeys(passphrase: passphrase, salt: Data(salt), deviceSecret: device, params: params)
        device.wipe()
        var frame = try Cascade.open(Data(blob), keys: keys)
        defer { secureWipe(&frame) }
        guard frame.count == Self.frameSize, frame.prefix(4) == Data("SVC1".utf8) else {
            throw VaultError.authenticationFailed
        }
        let length = frame.subdata(in: 4..<8).withUnsafeBytes { Int($0.loadUnaligned(as: UInt32.self).littleEndian) }
        guard length <= Self.maxPayload else { throw VaultError.corruptContainer }
        return frame.subdata(in: 8..<(8 + length))
    }

    /// Re-encrypts only the given slot (fresh salt and nonces); the other slot is copied byte-for-byte.
    public func write(_ payload: Data, slot: Slot, passphrase: SecureBuffer) throws {
        guard payload.count <= Self.maxPayload else { throw VaultError.payloadTooLarge }
        lock.lock(); defer { lock.unlock() }
        var file = try load()

        var frame = Data("SVC1".utf8)
        var len = UInt32(payload.count).littleEndian
        frame.append(Data(bytes: &len, count: 4))
        frame.append(payload)
        frame.append(try SecureRandom.bytes(Self.frameSize - frame.count))
        defer { secureWipe(&frame) }

        let salt = try SecureRandom.bytes(KDF.saltLength)
        let device = try binding.secret()
        let keys = try KDF.deriveKeys(passphrase: passphrase, salt: salt, deviceSecret: device, params: params)
        device.wipe()
        let blob = try Cascade.seal(frame, keys: keys)

        var region = salt
        region.append(blob)
        precondition(region.count == Self.slotSize)
        file.replaceSubrange(slot.offset..<(slot.offset + Self.slotSize), with: region)
        try persist(file)
    }

    /// Crypto-shredding: overwrite the whole file with noise and drop the device key.
    public func shred() throws {
        lock.lock(); defer { lock.unlock() }
        try persist(SecureRandom.bytes(Self.fileSize))
        try binding.destroy()
    }

    /// Overwrite one slot with noise; the other slot is left untouched.
    public func shred(slot: Slot) throws {
        lock.lock(); defer { lock.unlock() }
        var file = try load()
        file.replaceSubrange(slot.offset..<(slot.offset + Self.slotSize), with: try SecureRandom.bytes(Self.slotSize))
        try persist(file)
    }

    // MARK: - File handling

    private func load() throws -> Data {
        guard let data = try? Data(contentsOf: url), data.count == Self.fileSize else {
            throw VaultError.corruptContainer
        }
        return data
    }

    private func persist(_ data: Data) throws {
        var options: Data.WritingOptions = [.atomic]
        #if os(iOS)
        options.insert(.completeFileProtection)
        #endif
        try data.write(to: url, options: options)
        // The atomic rename creates a new inode, so the flag must be re-applied every time.
        var values = URLResourceValues()
        values.isExcludedFromBackup = true
        var target = url
        try target.setResourceValues(values)
    }
}

extension VaultContainer.Slot {
    var offset: Int { rawValue * VaultContainer.slotSize }
}
