import XCTest
@testable import IPAFetcherCore

final class PackagerTests: XCTestCase {
    var dir: URL!

    override func setUpWithError() throws {
        dir = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
    }

    override func tearDownWithError() throws {
        try? FileManager.default.removeItem(at: dir)
    }

    /// Writes a minimal IPA with the given extra members.
    func makeIPA(_ extra: [String: Data]) throws -> URL {
        let url = dir.appendingPathComponent("in.ipa")
        let writer = try ZipWriter(url: url)
        var files: [String: Data] = [
            "Payload/Test.app/Info.plist": try PropertyListSerialization.data(
                fromPropertyList: ["CFBundleExecutable": "Test"],
                format: .xml, options: 0),
            "Payload/Test.app/Test": Data(repeating: 0x11, count: 1000),
        ]
        files.merge(extra) { _, new in new }
        for (name, data) in files.sorted(by: { $0.key < $1.key }) {
            let temp = dir.appendingPathComponent(UUID().uuidString)
            try data.write(to: temp)
            try writer.addEntry(name: name, tempURL: temp, dosTime: 0, dosDate: 0x21)
        }
        try writer.finish()
        return url
    }

    func testBundleNameAndExecutable() throws {
        let url = try makeIPA([:])
        let reader = try ZipReader(source: FileByteSource(url: url))
        XCTAssertEqual(try IPAPackager.bundleName(reader.entries), "Test")
        XCTAssertEqual(try IPAPackager.bundleExecutable(reader, entries: reader.entries, bundleName: "Test"), "Test")
    }

    func testMissingAppIsRejected() throws {
        let url = dir.appendingPathComponent("empty.ipa")
        let writer = try ZipWriter(url: url)
        let temp = dir.appendingPathComponent("x.txt")
        try Data("x".utf8).write(to: temp)
        try writer.addEntry(name: "Payload/Other.bin", tempURL: temp, dosTime: 0, dosDate: 0x21)
        try writer.finish()
        let reader = try ZipReader(source: FileByteSource(url: url))
        XCTAssertThrowsError(try IPAPackager.bundleName(reader.entries))
    }

    func testFinalizeUsesManifestSinfPaths() throws {
        let manifest = try PropertyListSerialization.data(
            fromPropertyList: ["SinfPaths": ["SC_Info/Test.sinf", "SC_Info/Test.supf"]],
            format: .xml, options: 0)
        let url = try makeIPA(["Payload/Test.app/SC_Info/Manifest.plist": manifest])

        let sinfA = Data(repeating: 0xAA, count: 16)
        let sinfB = Data(repeating: 0xBB, count: 8)
        let summary = try IPAPackager.finalize(
            ipa: url, appleID: "user@example.com",
            metadata: ["itemName": "Test"],
            sinfs: [.init(id: 1, data: sinfA), .init(id: 2, data: sinfB)])

        XCTAssertEqual(summary.sinfPaths, ["Payload/Test.app/SC_Info/Test.sinf",
                                           "Payload/Test.app/SC_Info/Test.supf"])

        let reader = try ZipReader(source: FileByteSource(url: url))
        XCTAssertEqual(try reader.read(named: "Payload/Test.app/SC_Info/Test.sinf"), sinfA)
        XCTAssertEqual(try reader.read(named: "Payload/Test.app/SC_Info/Test.supf"), sinfB)

        let metadata = try PropertyListSerialization.propertyList(
            from: reader.read(named: "iTunesMetadata.plist"), format: nil) as? [String: Any]
        XCTAssertEqual(metadata?["apple-id"] as? String, "user@example.com")
        XCTAssertEqual(metadata?["userName"] as? String, "user@example.com")
        XCTAssertEqual(metadata?["itemName"] as? String, "Test")

        // Original members survive.
        XCTAssertEqual(try reader.read(named: "Payload/Test.app/Test"), Data(repeating: 0x11, count: 1000))
    }

    func testFinalizeWithoutManifestUsesExecutableName() throws {
        let url = try makeIPA([:])
        let sinf = Data(repeating: 0xCC, count: 16)
        let summary = try IPAPackager.finalize(
            ipa: url, appleID: "a@b.c", metadata: [:], sinfs: [.init(id: 0, data: sinf)])
        XCTAssertEqual(summary.sinfPaths, ["Payload/Test.app/SC_Info/Test.sinf"])
        let reader = try ZipReader(source: FileByteSource(url: url))
        XCTAssertEqual(try reader.read(named: "Payload/Test.app/SC_Info/Test.sinf"), sinf)
    }

    func testFinalizeWithNoSinfsOnlyAddsMetadata() throws {
        let url = try makeIPA([:])
        let summary = try IPAPackager.finalize(ipa: url, appleID: "a@b.c", metadata: ["k": "v"], sinfs: [])
        XCTAssertEqual(summary.sinfPaths, [])
        let reader = try ZipReader(source: FileByteSource(url: url))
        XCTAssertNotNil(reader.entry(named: "iTunesMetadata.plist"))
    }

    func testNormalizedAuthEndpoint() {
        // The native endpoint keeps its distinct path.
        XCTAssertEqual(StoreClient.normalizedAuthEndpoint("https://auth.itunes.apple.com/auth/v1/native/fast")?.absoluteString,
                       "https://auth.itunes.apple.com/auth/v1/native/fast")
        XCTAssertEqual(StoreClient.normalizedAuthEndpoint("https://auth.itunes.apple.com/auth/v1/native")?.absoluteString,
                       "https://auth.itunes.apple.com/auth/v1/native")
        // The legacy MZFinance endpoint only answers on the slashed path.
        XCTAssertEqual(StoreClient.normalizedAuthEndpoint("https://buy.itunes.apple.com/WebObjects/MZFinance.woa/wa/authenticate")?.absoluteString,
                       "https://buy.itunes.apple.com/WebObjects/MZFinance.woa/wa/authenticate/")
        XCTAssertNil(StoreClient.normalizedAuthEndpoint("not a url"))
    }

    func testParentAuthEndpoint() {
        // Measured: /auth/v1/native/fast answers 301 without Location, its
        // parent /auth/v1/native answers 200.
        XCTAssertEqual(StoreClient.parentAuthEndpoint(
            URL(string: "https://auth.itunes.apple.com/auth/v1/native/fast")!)?.absoluteString,
            "https://auth.itunes.apple.com/auth/v1/native")
        XCTAssertEqual(StoreClient.parentAuthEndpoint(
            URL(string: "https://auth.itunes.apple.com/auth/v1/native/fast/")!)?.absoluteString,
            "https://auth.itunes.apple.com/auth/v1/native")
        XCTAssertNil(StoreClient.parentAuthEndpoint(
            URL(string: "https://auth.itunes.apple.com/auth/v1/native")!))
        XCTAssertNil(StoreClient.parentAuthEndpoint(
            URL(string: "https://buy.itunes.apple.com/WebObjects/MZFinance.woa/wa/authenticate/")!))
    }

    func testParseVersions() throws {
        let response: [String: Any] = [
            "songList": [[
                "metadata": [
                    "softwareVersionExternalIdentifiers": [111, 222, 333],
                    "softwareVersionExternalIdentifier": 333,
                ],
            ]],
        ]
        let versions = try StoreClient.parseVersions(response)
        XCTAssertEqual(versions.all, ["333", "222", "111"])
        XCTAssertEqual(versions.latest, "333")
    }

    func testParseVersionsRejectsEmpty() {
        XCTAssertThrowsError(try StoreClient.parseVersions([:]))
        XCTAssertThrowsError(try StoreClient.parseVersions(["songList": [["metadata": [String: Any]()]]]))
    }

    func testParseLookup() throws {
        let json = try JSONSerialization.data(withJSONObject: [
            "resultCount": 1,
            "results": [[
                "trackId": 123456,
                "bundleId": "com.example.app",
                "trackName": "Example",
                "price": 0,
                "version": "1.2.3",
            ]],
        ])
        let app = try StoreClient.parseLookup(json)
        XCTAssertEqual(app.id, 123456)
        XCTAssertEqual(app.bundleID, "com.example.app")
        XCTAssertEqual(app.version, "1.2.3")
        XCTAssertThrowsError(try StoreClient.parseLookup(Data("{}".utf8)))
    }

    /// Rewriting an IPA through the packager must leave the encrypted app
    /// intact: it has to still decrypt to the same bytes as the fixture.
    func testPackagedIPAStillDecrypts() throws {
        let fixtures = URL(fileURLWithPath: #filePath)
            .deletingLastPathComponent().deletingLastPathComponent().appendingPathComponent("Fixtures")
        let input = fixtures.appendingPathComponent("sinf_v5_arm64.ipa")
        let expected = fixtures.appendingPathComponent("sinf_v5_arm64.expected.ipa")
        let packed = dir.appendingPathComponent("packed.ipa")
        try FileManager.default.copyItem(at: input, to: packed)

        _ = try IPAPackager.finalize(ipa: packed, appleID: "user@example.com",
                                     metadata: ["itemName": "Fixture"], sinfs: [])

        let out = dir.appendingPathComponent("packed.decrypted.ipa")
        _ = try IPADecryptor.decrypt(source: packed, destination: out,
                                    credentials: .init(standard: Data(0..<16)))
        let got = try ZipReader(source: FileByteSource(url: out))
        let want = try ZipReader(source: FileByteSource(url: expected))
        for entry in want.entries {
            XCTAssertEqual(try got.read(named: entry.name), try want.read(entry), "entry \(entry.name)")
        }
        XCTAssertTrue(try IPAInspector.verify(ipa: out).ok)
    }

    func testParseAppIdentifier() {
        XCTAssertEqual(StoreClient.parseAppIdentifier("https://apps.apple.com/us/app/example/id123456789?mt=8"),
                       .id(123456789))
        XCTAssertEqual(StoreClient.parseAppIdentifier("apps.apple.com/vn/app/x/id42"), .id(42))
        XCTAssertEqual(StoreClient.parseAppIdentifier("id123456789"), .id(123456789))
        XCTAssertEqual(StoreClient.parseAppIdentifier(" 123456789 "), .id(123456789))
        XCTAssertEqual(StoreClient.parseAppIdentifier("com.example.app"), .bundleID("com.example.app"))
        XCTAssertNil(StoreClient.parseAppIdentifier(""))
        XCTAssertNil(StoreClient.parseAppIdentifier("not an app"))
    }

    func testGenerateGUIDFormat() {
        let guid = StoreClient.generateGUID()
        XCTAssertEqual(guid.count, 12)
        XCTAssertTrue(guid.allSatisfy { $0.isHexDigit })
        XCTAssertEqual(guid, guid.uppercased())
        XCTAssertNotEqual(guid, StoreClient.generateGUID())
    }
}
