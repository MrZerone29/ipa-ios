import XCTest
@testable import IPAFetcherCore

final class ZipTests: XCTestCase {
    let fixtures = URL(fileURLWithPath: #filePath)
        .deletingLastPathComponent().deletingLastPathComponent().appendingPathComponent("Fixtures")

    func testReadPythonZip() throws {
        let url = fixtures.appendingPathComponent("sample.zip")
        let reader = try ZipReader(source: FileByteSource(url: url))
        XCTAssertEqual(reader.entries.map(\.name),
                       ["stored.txt", "random.bin", "text.txt", "empty.txt"])
        XCTAssertEqual(try reader.read(named: "stored.txt"), Data("hello stored".utf8))
        let text = try reader.read(named: "text.txt")
        XCTAssertEqual(text.count, "Payload/App.app/Info.plist ".utf8.count * 5000)
        XCTAssertEqual(try reader.read(named: "empty.txt"), Data())
        XCTAssertEqual(try reader.read(named: "random.bin").count, 300000)
    }

    func testWriteRoundTrip() throws {
        let reader = try ZipReader(source: FileByteSource(url: fixtures.appendingPathComponent("sample.zip")))
        let out = FileManager.default.temporaryDirectory.appendingPathComponent("out.zip")
        let writer = try ZipWriter(url: out)
        for entry in reader.entries {
            try writer.copyVerbatim(entry, from: reader)
        }
        let temp = FileManager.default.temporaryDirectory.appendingPathComponent("new.txt")
        try Data("brand new entry".utf8).write(to: temp)
        try writer.addEntry(name: "added/new.txt", tempURL: temp, dosTime: 0, dosDate: 0x21)
        try writer.finish()
        // Every local header + data region is copied verbatim, so the output
        // must share the source's prefix up to the central directory.
        let src = try Data(contentsOf: fixtures.appendingPathComponent("sample.zip"))
        let dst = try Data(contentsOf: out)
        let cdStart = src.count - 22 - Int(src[src.count - 22 + 12]) - (Int(src[src.count - 22 + 13]) << 8)
            - (Int(src[src.count - 22 + 14]) << 16) - (Int(src[src.count - 22 + 15]) << 24)
        XCTAssertEqual(dst.prefix(cdStart), src.prefix(cdStart))
    }
}
