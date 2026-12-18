import Foundation

/// Random-access byte source. A `Data` for in-memory work, or a file-backed
/// source so multi-GB IPAs never have to fit in RAM.
public protocol ByteSource {
    var length: Int { get }
    func read(at offset: Int, count: Int) throws -> Data
}

extension Data: ByteSource {
    public var length: Int { count }

    public func read(at offset: Int, count: Int) throws -> Data {
        guard offset >= 0, count >= 0, offset + count <= count else {
            throw IPAFetcherError.truncated("requested \(count) bytes at \(offset) of \(count)")
        }
        return self.subdata(in: offset..<(offset + count))
    }
}

public struct FileByteSource: ByteSource {
    public let url: URL
    public let length: Int
    private let handle: FileHandle

    public init(url: URL) throws {
        self.url = url
        handle = try FileHandle(forReadingFrom: url)
        length = Int(try handle.seekToEnd())
        try handle.seek(toOffset: 0)
    }

    public func read(at offset: Int, count: Int) throws -> Data {
        guard offset >= 0, count >= 0, offset + count <= length else {
            throw IPAFetcherError.truncated("requested \(count) bytes at \(offset) of \(length)")
        }
        try handle.seek(toOffset: UInt64(offset))
        let data = try handle.read(upToCount: count) ?? Data()
        guard data.count == count else {
            throw IPAFetcherError.truncated("short read at \(offset)")
        }
        return data
    }
}

public enum IPAFetcherError: Error, LocalizedError, Equatable {
    case truncated(String)
    case malformed(String)
    case unsupported(String)
    case notEncrypted(String)
    case badCredential(String)
    case archive(String)
    case cancelled
    case io(String)
    case store(String)

    public var errorDescription: String? {
        switch self {
        case .truncated(let m): return "Truncated data: \(m)"
        case .malformed(let m): return "Malformed data: \(m)"
        case .unsupported(let m): return "Unsupported: \(m)"
        case .notEncrypted(let m): return "Not encrypted: \(m)"
        case .badCredential(let m): return "Credential problem: \(m)"
        case .archive(let m): return "Archive problem: \(m)"
        case .cancelled: return "Cancelled"
        case .store(let m): return "App Store: \(m)"
        case .io(let m): return "I/O error: \(m)"
        }
    }
}

enum Bytes {
    static func u16BE(_ d: [UInt8], _ o: Int) -> UInt16 {
        UInt16(d[o]) << 8 | UInt16(d[o + 1])
    }

    static func u32BE(_ d: Data, _ o: Int) -> UInt32 {
        d.withUnsafeBytes { UInt32(bigEndian: $0.loadUnaligned(fromByteOffset: o, as: UInt32.self)) }
    }

    static func u64BE(_ d: Data, _ o: Int) -> UInt64 {
        d.withUnsafeBytes { UInt64(bigEndian: $0.loadUnaligned(fromByteOffset: o, as: UInt64.self)) }
    }

    static func u16LE(_ d: Data, _ o: Int) -> UInt16 {
        d.withUnsafeBytes { UInt16(littleEndian: $0.loadUnaligned(fromByteOffset: o, as: UInt16.self)) }
    }

    static func u32LE(_ d: Data, _ o: Int) -> UInt32 {
        d.withUnsafeBytes { UInt32(littleEndian: $0.loadUnaligned(fromByteOffset: o, as: UInt32.self)) }
    }

    static func u64LE(_ d: Data, _ o: Int) -> UInt64 {
        d.withUnsafeBytes { UInt64(littleEndian: $0.loadUnaligned(fromByteOffset: o, as: UInt64.self)) }
    }

    static func putU32LE(_ v: UInt32, into d: inout Data, at o: Int) {
        let b = v.littleEndian
        withUnsafeBytes(of: b) { raw in
            d.replaceSubrange((d.startIndex + o)..<(d.startIndex + o + 4), with: raw)
        }
    }

    static func putU16BE(_ v: UInt16, into d: inout [UInt8], at o: Int) {
        d[o] = UInt8(truncatingIfNeeded: v >> 8)
        d[o + 1] = UInt8(truncatingIfNeeded: v)
    }
}

extension Data {
    mutating func appendU16(_ v: UInt16) {
        append(UInt8(truncatingIfNeeded: v))
        append(UInt8(truncatingIfNeeded: v >> 8))
    }

    mutating func appendU32(_ v: UInt32) {
        append(UInt8(truncatingIfNeeded: v))
        append(UInt8(truncatingIfNeeded: v >> 8))
        append(UInt8(truncatingIfNeeded: v >> 16))
        append(UInt8(truncatingIfNeeded: v >> 24))
    }
}
