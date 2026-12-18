import Foundation

/// One entry of a ZIP archive as described by its central directory.
public struct ZipEntry: Sendable {
    public var name: String
    public var compressionMethod: UInt16
    public var flags: UInt16
    public var crc32: UInt32
    public var compressedSize: Int
    public var uncompressedSize: Int
    public var localHeaderOffset: Int
    public var dosTime: UInt16
    public var dosDate: UInt16
    public var externalAttributes: UInt32

    public var isDirectory: Bool { name.hasSuffix("/") }
    public var isEncrypted: Bool { flags & 1 != 0 }
    public var isDeflated: Bool { compressionMethod == 8 }
    public var isStored: Bool { compressionMethod == 0 }
}

/// Minimal ZIP reader over a `ByteSource`: parses the central directory and
/// streams entry data, inflating deflated entries on the fly.
public struct ZipReader {
    public let entries: [ZipEntry]
    private let source: ByteSource

    public init(source: ByteSource) throws {
        self.source = source
        guard source.length >= 22 else {
            throw IPAFetcherError.archive("file too small to be a ZIP")
        }

        // Locate the end-of-central-directory record, scanning backwards over
        // a possible comment (max 65535 bytes).
        let searchLength = min(source.length, 22 + 0xFFFF)
        let tail = try source.read(at: source.length - searchLength, count: searchLength)
        var eocd = -1
        var i = tail.count - 22
        while i >= 0 {
            if tail[i] == 0x50, tail[i + 1] == 0x4b, tail[i + 2] == 0x05, tail[i + 3] == 0x06 {
                eocd = i
                break
            }
            i -= 1
        }
        guard eocd >= 0 else {
            throw IPAFetcherError.archive("end of central directory not found")
        }

        let cdCount = Int(Bytes.u16LE(tail, eocd + 10))
        let cdSize = Int(Bytes.u32LE(tail, eocd + 12))
        let cdOffset = Int(Bytes.u32LE(tail, eocd + 16))

        // ZIP64 when any field is saturated.
        var realSize = cdSize
        var realOffset = cdOffset
        if cdCount == 0xFFFF || cdSize == 0xFFFF_FFFF || cdOffset == 0xFFFF_FFFF {
            let rel = eocd - 20
            if rel >= 0, tail[rel] == 0x50, tail[rel + 1] == 0x4b, tail[rel + 2] == 0x06, tail[rel + 3] == 0x07 {
                let locatorOffset = source.length - searchLength + rel
                let locator = try source.read(at: locatorOffset, count: 20)
                let zip64EOCDOffset = Int(Bytes.u64LE(locator, 8))
                let record = try source.read(at: zip64EOCDOffset, count: 56)
                if Bytes.u32LE(record, 0) == 0x0606_4b50 {
                    realSize = Int(Bytes.u64LE(record, 40))
                    realOffset = Int(Bytes.u64LE(record, 48))
                }
            }
        }

        let cd = try source.read(at: realOffset, count: realSize)
        var parsed: [ZipEntry] = []
        var p = 0
        while p + 46 <= cd.count {
            guard Bytes.u32LE(cd, p) == 0x0201_4b50 else { break }
            var entry = ZipEntry(
                name: "", compressionMethod: Bytes.u16LE(cd, p + 10), flags: Bytes.u16LE(cd, p + 8),
                crc32: Bytes.u32LE(cd, p + 16),
                compressedSize: Int(Bytes.u32LE(cd, p + 20)),
                uncompressedSize: Int(Bytes.u32LE(cd, p + 24)),
                localHeaderOffset: Int(Bytes.u32LE(cd, p + 42)),
                dosTime: Bytes.u16LE(cd, p + 12), dosDate: Bytes.u16LE(cd, p + 14),
                externalAttributes: Bytes.u32LE(cd, p + 38))
            let nameLength = Int(Bytes.u16LE(cd, p + 28))
            let extraLength = Int(Bytes.u16LE(cd, p + 30))
            let commentLength = Int(Bytes.u16LE(cd, p + 32))
            guard p + 46 + nameLength <= cd.count else {
                throw IPAFetcherError.archive("truncated central directory")
            }
            entry.name = String(decoding: cd[(p + 46)..<(p + 46 + nameLength)], as: UTF8.self)

            // ZIP64 extended information extra field.
            var q = p + 46 + nameLength
            let extraEnd = q + extraLength
            while q + 4 <= extraEnd {
                let id = Bytes.u16LE(cd, q)
                let size = Int(Bytes.u16LE(cd, q + 2))
                if id == 0x0001 {
                    var r = q + 4
                    if entry.uncompressedSize == 0xFFFF_FFFF, r + 8 <= q + 4 + size {
                        entry.uncompressedSize = Int(Bytes.u64LE(cd, r)); r += 8
                    }
                    if entry.compressedSize == 0xFFFF_FFFF, r + 8 <= q + 4 + size {
                        entry.compressedSize = Int(Bytes.u64LE(cd, r)); r += 8
                    }
                    if entry.localHeaderOffset == 0xFFFF_FFFF, r + 8 <= q + 4 + size {
                        entry.localHeaderOffset = Int(Bytes.u64LE(cd, r)); r += 8
                    }
                }
                q += 4 + size
            }

            parsed.append(entry)
            p += 46 + nameLength + extraLength + commentLength
        }
        entries = parsed
    }

    public func entry(named name: String) -> ZipEntry? {
        entries.first { $0.name == name }
    }

    /// Absolute offset of an entry's compressed data (after its local header).
    public func dataOffset(of entry: ZipEntry) throws -> Int {
        let header = try source.read(at: entry.localHeaderOffset, count: 30)
        guard Bytes.u32LE(header, 0) == 0x0403_4b50 else {
            throw IPAFetcherError.archive("bad local header for \(entry.name)")
        }
        let nameLength = Int(Bytes.u16LE(header, 26))
        let extraLength = Int(Bytes.u16LE(header, 28))
        return entry.localHeaderOffset + 30 + nameLength + extraLength
    }

    /// Streams the uncompressed bytes of an entry through `sink`.
    public func extract(_ entry: ZipEntry, to sink: (Data) throws -> Void) throws {
        if entry.isEncrypted {
            throw IPAFetcherError.unsupported("encrypted ZIP entry: \(entry.name)")
        }
        let start = try dataOffset(of: entry)
        var inflater: Deflate.Stream?
        if entry.isDeflated {
            inflater = try Deflate.Stream(mode: .inflate)
        } else if !entry.isStored {
            throw IPAFetcherError.unsupported("ZIP compression method \(entry.compressionMethod) for \(entry.name)")
        }

        let chunk = 256 * 1024
        var read = 0
        while read < entry.compressedSize {
            let n = min(chunk, entry.compressedSize - read)
            let raw = try source.read(at: start + read, count: n)
            read += n
            if let inflater {
                let out = try inflater.process(raw, finish: read == entry.compressedSize)
                if !out.isEmpty { try sink(out) }
            } else {
                try sink(raw)
            }
        }
        if let inflater, !inflater.isFinished {
            let out = try inflater.process(Data(), finish: true)
            if !out.isEmpty { try sink(out) }
        }
    }

    /// Reads a whole entry into memory.
    public func read(_ entry: ZipEntry) throws -> Data {
        var data = Data()
        data.reserveCapacity(entry.uncompressedSize)
        try extract(entry) { data.append($0) }
        return data
    }

    /// Reads a whole entry by name.
    public func read(named name: String) throws -> Data {
        guard let entry = entry(named: name) else {
            throw IPAFetcherError.archive("missing entry \(name)")
        }
        return try read(entry)
    }

    /// Streams the raw (still compressed) bytes of an entry.
    public func rawExtract(_ entry: ZipEntry, to sink: (Data) throws -> Void) throws {
        let start = try dataOffset(of: entry)
        let chunk = 512 * 1024
        var read = 0
        while read < entry.compressedSize {
            let n = min(chunk, entry.compressedSize - read)
            try sink(try source.read(at: start + read, count: n))
            read += n
        }
    }
}

/// Writes a ZIP archive incrementally, keeping memory flat: verbatim copies
/// stream from the source archive, new entries stream from a temp file.
public final class ZipWriter {
    private let handle: FileHandle
    private var offset: Int = 0

    private struct CentralRecord {
        var name: String
        var method: UInt16
        var crc: UInt32
        var compressedSize: Int
        var uncompressedSize: Int
        var localOffset: Int
        var dosTime: UInt16
        var dosDate: UInt16
        var externalAttributes: UInt32
    }
    private var central: [CentralRecord] = []

    public init(url: URL) throws {
        _ = FileManager.default.createFile(atPath: url.path, contents: nil)
        handle = try FileHandle(forWritingTo: url)
    }

    private func write(_ data: Data) throws {
        try handle.write(contentsOf: data)
        offset += data.count
    }

    private func localHeader(name: String, method: UInt16, dosTime: UInt16, dosDate: UInt16,
                             crc: UInt32, compressedSize: Int, uncompressedSize: Int) throws -> Int {
        let localOffset = offset
        let nameBytes = Array(name.utf8)
        var header = Data()
        header.append(contentsOf: [0x50, 0x4b, 0x03, 0x04])
        header.appendU16(20)
        header.appendU16(0) // flags
        header.appendU16(method)
        header.appendU16(dosTime)
        header.appendU16(dosDate)
        header.appendU32(crc)
        header.appendU32(UInt32(compressedSize))
        header.appendU32(UInt32(uncompressedSize))
        header.appendU16(UInt16(nameBytes.count))
        header.appendU16(0)
        try write(header)
        try write(Data(nameBytes))
        return localOffset
    }

    /// Copies an entry verbatim: local header fields, data and sizes are
    /// reused so the compressed bytes are never touched.
    public func copyVerbatim(_ entry: ZipEntry, from reader: ZipReader) throws {
        if entry.isEncrypted {
            throw IPAFetcherError.unsupported("encrypted ZIP entry: \(entry.name)")
        }
        let localOffset = try localHeader(
            name: entry.name, method: entry.compressionMethod,
            dosTime: entry.dosTime, dosDate: entry.dosDate,
            crc: entry.crc32, compressedSize: entry.compressedSize, uncompressedSize: entry.uncompressedSize)
        try reader.rawExtract(entry) { try self.write($0) }
        central.append(CentralRecord(
            name: entry.name, method: entry.compressionMethod, crc: entry.crc32,
            compressedSize: entry.compressedSize, uncompressedSize: entry.uncompressedSize,
            localOffset: localOffset, dosTime: entry.dosTime, dosDate: entry.dosDate,
            externalAttributes: entry.externalAttributes))
    }

    /// Writes a replacement entry from a file, deflating unless it is already
    /// known to be incompressible. `tempURL` is removed afterwards.
    public func addEntry(name: String, tempURL: URL, dosTime: UInt16, dosDate: UInt16) throws {
        let input = try FileHandle(forReadingFrom: tempURL)
        defer {
            try? input.close()
            try? FileManager.default.removeItem(at: tempURL)
        }
        let rawSize = Int(try input.seekToEnd())
        try input.seek(toOffset: 0)

        // Deflate the file into a second temp file, tracking CRC.
        let packedURL = FileManager.default.temporaryDirectory
            .appendingPathComponent("ipafetcher-packed-\(UUID().uuidString).tmp")
        _ = FileManager.default.createFile(atPath: packedURL.path, contents: nil)
        let packed = try FileHandle(forWritingTo: packedURL)
        var crc = CRC32()
        var compressor: Deflate.Stream? = try Deflate.Stream(mode: .deflate(level: 6))
        while let chunk = try input.read(upToCount: 1 << 20), !chunk.isEmpty {
            crc.update(chunk)
            if let out = try compressor?.process(chunk, finish: false), !out.isEmpty {
                try packed.write(contentsOf: out)
            }
        }
        if let out = try compressor?.process(Data(), finish: true), !out.isEmpty {
            try packed.write(contentsOf: out)
        }
        compressor = nil
        let deflatedSize = Int(try packed.offset())
        try packed.close()

        let method: UInt16
        let dataURL: URL
        let dataSize: Int
        if deflatedSize < rawSize {
            method = 8
            dataURL = packedURL
            dataSize = deflatedSize
        } else {
            method = 0
            dataURL = tempURL
            dataSize = rawSize
        }
        defer {
            if dataURL == packedURL { try? FileManager.default.removeItem(at: packedURL) }
        }

        let localOffset = try localHeader(
            name: name, method: method, dosTime: dosTime, dosDate: dosDate,
            crc: crc.checksum, compressedSize: dataSize, uncompressedSize: rawSize)

        let dataHandle = try FileHandle(forReadingFrom: dataURL)
        defer { try? dataHandle.close() }
        while let chunk = try dataHandle.read(upToCount: 1 << 20), !chunk.isEmpty {
            try write(chunk)
        }

        central.append(CentralRecord(
            name: name, method: method, crc: crc.checksum,
            compressedSize: dataSize, uncompressedSize: rawSize,
            localOffset: localOffset, dosTime: dosTime, dosDate: dosDate,
            externalAttributes: 0o100644 << 16))
    }

    /// Writes the central directory and closes the archive.
    public func finish() throws {
        let centralStart = offset
        for record in central {
            let nameBytes = Array(record.name.utf8)
            var header = Data()
            header.append(contentsOf: [0x50, 0x4b, 0x01, 0x02])
            header.appendU16(20) // version made by
            header.appendU16(20) // version needed
            header.appendU16(0) // flags
            header.appendU16(record.method)
            header.appendU16(record.dosTime)
            header.appendU16(record.dosDate)
            header.appendU32(record.crc)
            header.appendU32(UInt32(record.compressedSize))
            header.appendU32(UInt32(record.uncompressedSize))
            header.appendU16(UInt16(nameBytes.count))
            header.appendU16(0) // extra
            header.appendU16(0) // comment
            header.appendU16(0) // disk
            header.appendU16(0) // internal attrs
            header.appendU32(record.externalAttributes)
            header.appendU32(UInt32(record.localOffset))
            try write(header)
            try write(Data(nameBytes))
        }
        let centralSize = offset - centralStart

        var eocd = Data()
        eocd.append(contentsOf: [0x50, 0x4b, 0x05, 0x06])
        eocd.appendU16(0)
        eocd.appendU16(0)
        eocd.appendU16(UInt16(truncatingIfNeeded: central.count))
        eocd.appendU16(UInt16(truncatingIfNeeded: central.count))
        eocd.appendU32(UInt32(centralSize))
        eocd.appendU32(UInt32(centralStart))
        eocd.appendU16(0)
        try write(eocd)
        try handle.close()
    }
}

/// CRC-32 (IEEE 802.3), as used by ZIP.
public struct CRC32 {
    static let table: [UInt32] = (0..<256).map { n -> UInt32 in
        var c = UInt32(n)
        for _ in 0..<8 {
            c = (c & 1) != 0 ? 0xEDB8_8320 ^ (c >> 1) : c >> 1
        }
        return c
    }

    private var state: UInt32 = 0xFFFF_FFFF

    public init() {}

    public mutating func update<C: Collection>(_ bytes: C) where C.Element == UInt8 {
        var c = state
        for b in bytes {
            c = CRC32.table[Int((c ^ UInt32(b)) & 0xff)] ^ (c >> 8)
        }
        state = c
    }

    /// The finalized CRC.
    public var checksum: UInt32 { state ^ 0xFFFF_FFFF }
}
