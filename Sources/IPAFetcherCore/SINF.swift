import Foundation

/// A parsed SINF `schi` field.
struct Atom {
    var tag: [UInt8]
    var start: Int
    var end: Int
}

/// SINF atom parsing (`sinf` → `schi` → fields), as used for FairPlay
/// `priv` records.
public enum SINF {
    static func atomChildren(_ data: Data, start: Int, end: Int) throws -> [Atom] {
        var out: [Atom] = []
        var offset = start
        while offset < end {
            guard offset + 8 <= end else {
                throw IPAFetcherError.malformed("truncated SINF atom")
            }
            let size = Int(Bytes.u32BE(data, offset))
            guard size >= 8, offset + size <= end else {
                throw IPAFetcherError.malformed("invalid SINF atom size at \(String(offset, radix: 16))")
            }
            let tag = Array(data[(data.startIndex + offset + 4)..<(data.startIndex + offset + 8)])
            out.append(Atom(tag: tag, start: offset + 8, end: offset + size))
            offset += size
        }
        return out
    }

    /// Returns the contents of the single `schi` child whose tag is `wanted`.
    static func field(_ sinf: Data, _ wanted: String) throws -> Data {
        let want = Array(wanted.utf8)
        let roots = try atomChildren(sinf, start: 0, end: sinf.count)
        guard roots.count == 1, roots[0].tag == Array("sinf".utf8) else {
            throw IPAFetcherError.malformed("expected outer sinf atom")
        }

        let children = try atomChildren(sinf, start: roots[0].start, end: roots[0].end)
        let schi = children.filter { $0.tag == Array("schi".utf8) }
        guard schi.count == 1 else {
            throw IPAFetcherError.malformed("expected one schi container")
        }

        let fields = try atomChildren(sinf, start: schi[0].start, end: schi[0].end)
        let matches = fields.filter { $0.tag == want }
        guard matches.count == 1 else {
            throw IPAFetcherError.malformed("expected one \(wanted) field")
        }
        return sinf.subdata(in: matches[0].start..<matches[0].end)
    }

    /// Whether `sinf` is an Apple Arcade license (`key ` record starts with 4),
    /// which only the account's Arcade credential decodes.
    public static func isArcade(_ sinf: Data) -> Bool {
        guard let key = try? field(sinf, "key "), key.count == 4 else { return false }
        return key.first == 4
    }
}
