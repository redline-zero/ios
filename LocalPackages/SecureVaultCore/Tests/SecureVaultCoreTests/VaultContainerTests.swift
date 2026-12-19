import XCTest
@testable import SecureVaultCore

final class VaultContainerTests: XCTestCase {
    private var url: URL!
    private var vault: VaultContainer!

    override func setUpWithError() throws {
        url = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        vault = VaultContainer(url: url, kdf: .fast, binding: NoDeviceBinding())
        try vault.createIfNeeded()
    }
    override func tearDown() { try? FileManager.default.removeItem(at: url) }

    private func pw(_ s: String) -> SecureBuffer { SecureBuffer(utf8: s) }

    func testRoundTripBothSlots() throws {
        try vault.write(Data("public-seed".utf8), slot: .primary, passphrase: pw("correct horse battery"))
        try vault.write(Data("hidden-seed".utf8), slot: .hidden, passphrase: pw("another long passphrase"))
        XCTAssertEqual(try vault.read(slot: .primary, passphrase: pw("correct horse battery")), Data("public-seed".utf8))
        XCTAssertEqual(try vault.read(slot: .hidden, passphrase: pw("another long passphrase")), Data("hidden-seed".utf8))
    }

    func testWrongPassphraseAndEmptySlotLookIdentical() throws {
        try vault.write(Data("x".utf8), slot: .primary, passphrase: pw("correct horse battery"))
        XCTAssertThrowsError(try vault.read(slot: .primary, passphrase: pw("wrong passphrase 1"))) {
            XCTAssertEqual($0 as? VaultError, .authenticationFailed)
        }
        XCTAssertThrowsError(try vault.read(slot: .hidden, passphrase: pw("correct horse battery"))) {
            XCTAssertEqual($0 as? VaultError, .authenticationFailed)
        }
    }

    func testWritingPrimaryDoesNotTouchHiddenSlot() throws {
        try vault.write(Data("h".utf8), slot: .hidden, passphrase: pw("hidden passphrase 1"))
        let before = try Data(contentsOf: url).subdata(in: 0x20000..<0x40000)
        try vault.write(Data("p".utf8), slot: .primary, passphrase: pw("primary passphrase 1"))
        XCTAssertEqual(before, try Data(contentsOf: url).subdata(in: 0x20000..<0x40000))
    }

    func testFileSizeIsConstantAndExcludedFromBackup() throws {
        let size0 = try Data(contentsOf: url).count
        try vault.write(Data(repeating: 1, count: 5000), slot: .primary, passphrase: pw("primary passphrase 1"))
        XCTAssertEqual(size0, VaultContainer.fileSize)
        XCTAssertEqual(try Data(contentsOf: url).count, VaultContainer.fileSize)
        XCTAssertEqual(try url.resourceValues(forKeys: [.isExcludedFromBackupKey]).isExcludedFromBackup, true)
    }

    func testUsedSlotLooksLikeUniformNoise() throws {
        try vault.write(Data(repeating: 0, count: 20000), slot: .hidden, passphrase: pw("hidden passphrase 1"))
        let slot = try Data(contentsOf: url).subdata(in: 0x20000..<0x40000)
        var hist = [Int](repeating: 0, count: 256)
        slot.forEach { hist[Int($0)] += 1 }
        let expected = Double(slot.count) / 256
        let chi = hist.reduce(0.0) { $0 + pow(Double($1) - expected, 2) / expected }
        // 255 dof: mean 255, sd ~22.6. A generous 6-sigma window.
        XCTAssertTrue((120...400).contains(chi), "chi-square \(chi)")
    }

    func testAttemptGuardEscalatesAndShreds() {
        var t = Date(timeIntervalSince1970: 0)
        let g = AttemptGuard(store: InMemoryAttemptStore(), policy: .init(maxFailures: 3), now: { t })
        XCTAssertEqual(g.recordFailure(), .retry(after: 2))
        XCTAssertThrowsError(try g.preflight())
        t = t.addingTimeInterval(10)
        XCTAssertNoThrow(try g.preflight())
        XCTAssertEqual(g.recordFailure(), .retry(after: 4))
        XCTAssertEqual(g.recordFailure(), .shred)
    }

    func testShredWipesFile() throws {
        try vault.write(Data("x".utf8), slot: .primary, passphrase: pw("correct horse battery"))
        try vault.shred()
        XCTAssertThrowsError(try vault.read(slot: .primary, passphrase: pw("correct horse battery")))
    }
}

final class TapSequenceTests: XCTestCase {
    func testSixFastTapsTrigger() {
        let c = TapSequenceCounter()
        let results = (0..<6).map { c.registerTap(at: Double($0) * 0.3) }
        XCTAssertEqual(results, [false, false, false, false, false, true])
    }
    func testSlowTapResetsSequence() {
        let c = TapSequenceCounter()
        for i in 0..<5 { XCTAssertFalse(c.registerTap(at: Double(i) * 0.3)) }
        XCTAssertFalse(c.registerTap(at: 5.0)) // gap > 0.5s: restarts at 1
        for i in 1..<5 { XCTAssertFalse(c.registerTap(at: 5.0 + Double(i) * 0.3)) }
        XCTAssertTrue(c.registerTap(at: 5.0 + 5 * 0.3))
    }
    func testGateShredsAfterLimit() throws {
        let url = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: url) }
        let vault = VaultContainer(url: url, kdf: .fast, binding: NoDeviceBinding())
        try vault.createIfNeeded()
        var now = Date(timeIntervalSince1970: 0)
        let guardian = AttemptGuard(store: InMemoryAttemptStore(), policy: .init(maxFailures: 2), now: { now })
        let gate = VaultGate(container: vault, attempts: guardian)
        let bad = SecureBuffer(utf8: "wrong passphrase 1")
        XCTAssertThrowsError(try gate.unlock(slot: .primary, passphrase: bad))
        now = now.addingTimeInterval(100)
        XCTAssertThrowsError(try gate.unlock(slot: .primary, passphrase: bad)) {
            XCTAssertEqual($0 as? VaultError, .shredded)
        }
    }
}
