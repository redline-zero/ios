import Foundation
#if canImport(Darwin)
import Darwin
#endif

/// Page-aligned, mlock'ed byte buffer that is zeroed with `memset_s` on wipe/deinit.
/// Use it instead of `String` for passphrases, seeds and keys.
public final class SecureBuffer {
    public let count: Int
    public private(set) var isLocked: Bool
    private let base: UnsafeMutableRawPointer
    private let allocSize: Int
    private var isWiped = false

    public init(count: Int) {
        precondition(count > 0, "SecureBuffer must not be empty")
        let page = Int(getpagesize())
        let size = ((count + page - 1) / page) * page
        var raw: UnsafeMutableRawPointer?
        let rc = posix_memalign(&raw, page, size)
        precondition(rc == 0 && raw != nil, "SecureBuffer allocation failed")
        self.base = raw!
        self.count = count
        self.allocSize = size
        memset(base, 0, size)
        self.isLocked = mlock(base, size) == 0
    }

    public convenience init(copying bytes: UnsafeRawBufferPointer) {
        self.init(count: max(bytes.count, 1))
        if bytes.count > 0 { memcpy(base, bytes.baseAddress!, bytes.count) }
    }

    public convenience init(copying data: Data) {
        self.init(count: max(data.count, 1))
        data.withUnsafeBytes { src in
            if src.count > 0 { memcpy(base, src.baseAddress!, src.count) }
        }
    }

    /// Tests / migration only: a Swift String may leave copies on the heap.
    public convenience init(utf8 string: String) {
        self.init(copying: Data(string.utf8))
    }

    deinit { wipe(); munlock(base, allocSize); free(base) }

    public func withUnsafeBytes<R>(_ body: (UnsafeRawBufferPointer) throws -> R) rethrows -> R {
        try body(UnsafeRawBufferPointer(start: base, count: count))
    }

    public func withUnsafeMutableBytes<R>(_ body: (UnsafeMutableRawBufferPointer) throws -> R) rethrows -> R {
        try body(UnsafeMutableRawBufferPointer(start: base, count: count))
    }

    /// Zero the whole allocation. `memset_s` cannot be optimised away by the compiler.
    public func wipe() {
        _ = memset_s(base, allocSize, 0, allocSize)
        isWiped = true
    }

    public var wiped: Bool { isWiped }
}

public func secureWipe(_ bytes: inout [UInt8]) {
    bytes.withUnsafeMutableBytes { p in
        if let b = p.baseAddress { _ = memset_s(b, p.count, 0, p.count) }
    }
    bytes.removeAll(keepingCapacity: false)
}

public func secureWipe(_ data: inout Data) {
    data.withUnsafeMutableBytes { p in
        if let b = p.baseAddress { _ = memset_s(b, p.count, 0, p.count) }
    }
    data = Data()
}

enum SecureRandom {
    static func bytes(_ count: Int) throws -> Data {
        var out = Data(count: count)
        let rc = out.withUnsafeMutableBytes { SecRandomCopyBytes(kSecRandomDefault, count, $0.baseAddress!) }
        guard rc == errSecSuccess else { throw VaultError.randomFailed }
        return out
    }
}
