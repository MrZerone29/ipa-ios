import Foundation

/// FairPlay decryption of App Store Mach-O binaries, needing no device:
/// the IPA's SINF and SUPF/SUPP records plus the 16-byte per-account
/// credential are enough to derive every page key.
///
/// Ported from the open fairplay-decrypt research implementation
/// (`core.py`) and londek/ipadecrypt's `internal/fairplay`.
public enum FairPlay {
    public static let credentialSize = 16
    static let pageSize = MachO.pageSize

    static let roundSelectors: [[(Int, Int)]] = [
        [(0, 1), (2, 3), (4, 5), (6, 7)],
        [(2, 1), (0, 3), (4, 7), (6, 5)],
        [(2, 0), (4, 1), (6, 3), (7, 5)],
        [(1, 2), (4, 0), (7, 3), (5, 6)],
    ]
    static let roundConstants: [UInt32] = [0x6854_7C2E, 0x7E05_E1DE, 0xD495_038B, 0x0AB2_4ADD]
    static let finalSelectors: [[Int]] = [[0, 1, 2, 3], [0, 2, 4, 6], [0, 3, 5, 7], [4, 5, 6, 7]]
    static let finalConstants: [UInt32] = [0x5B71_98C7, 0xEB5D_E22C, 0x0F8A_A8FA, 0xF6E1_BB3F]

    static func xor(_ a: [UInt8], _ b: [UInt8]) -> [UInt8] {
        zip(a, b).map { $0 ^ $1 }
    }

    // MARK: - Work key

    /// Unwraps the account credential against a SINF `priv` record to get the
    /// per-app 16-byte work key.
    public static func deriveWork16(credential: Data, sinf: Data) throws -> Data {
        let nameField = try SINF.field(sinf, "name")
        let name = nameField.prefix { $0 != 0 }
        let iviv = try SINF.field(sinf, "iviv")
        var rawPriv = try SINF.field(sinf, "priv")

        switch rawPriv.count {
        case 448:
            break
        case 440:
            guard rawPriv.suffix(8).allSatisfy({ $0 == 0 }) else {
                throw IPAFetcherError.malformed("invalid SINF priv-record trailer")
            }
            rawPriv = rawPriv.prefix(432)
        default:
            throw IPAFetcherError.unsupported("unsupported SINF priv-record length \(rawPriv.count)")
        }

        guard credential.count == 16, iviv.count == 16 else {
            throw IPAFetcherError.malformed("invalid SINF priv-record dimensions")
        }

        let iv = MD5.hash(Data(name) + iviv)
        let key = xor(Array(credential), Array(repeating: 0x30, count: 16))
        let clear = try AES.cbcDecrypt(key: key, iv: iv, data: Data(rawPriv))

        guard clear.count >= 48,
              clear.prefix(4) == Data("itun".utf8),
              clear[clear.startIndex + 20..<clear.startIndex + 24] == Data("key ".utf8),
              clear[clear.startIndex + 44..<clear.startIndex + 48] == Data("iviv".utf8) else {
            throw IPAFetcherError.badCredential("credential does not decode this SINF priv record")
        }

        return clear.subdata(in: 24..<40)
    }

    /// Whether `credential` unwraps `sinf`'s priv record.
    public static func credentialDecodes(_ credential: Data, sinf: Data) -> Bool {
        (try? deriveWork16(credential: credential, sinf: sinf)) != nil
    }

    // MARK: - Page keys

    /// Offset of the 32-byte page key for `absolutePage` in a SUPP
    /// (`.supp` v01 / `.v4.supp` v04): one table indexing every 4 KB page of
    /// the file from offset 0. The v01 header carries a 20-byte
    /// code-signature SHA-1 that v04 omits.
    static func pclassPageKeyOffset(_ supp: Data, absolutePage: Int) throws -> Int {
        guard supp.count >= 8, supp[0] == 1 || supp[0] == 4 else {
            throw IPAFetcherError.unsupported("unsupported SUPP format")
        }
        var pos = 4
        if supp[0] == 1 { pos += 20 }
        guard pos + 4 <= supp.count else {
            throw IPAFetcherError.malformed("truncated SUPP header")
        }
        let count = Int(Bytes.u32BE(supp, pos))
        guard count > 0, count <= 1 << 20, pos + 4 + count * 32 <= supp.count else {
            throw IPAFetcherError.malformed("invalid SUPP page count")
        }
        guard absolutePage >= 0, absolutePage < count else {
            throw IPAFetcherError.malformed("SUPP page key missing")
        }
        return pos + 4 + 32 * absolutePage
    }

    /// Locates the per-page record block of the slice with the given cputype
    /// and subtype in a SUPF (`.supf` / `.v5.supf`).
    static func armSupfRecordOffset(_ supf: Data, requiredPages: Int, wantedCPU: UInt32, wantedSubtype: UInt32) throws -> Int {
        guard supf.count >= 12, supf[0] == 3 || supf[0] == 5 else {
            throw IPAFetcherError.unsupported("unsupported SUPF format")
        }
        let magic = String(decoding: supf[1..<4], as: UTF8.self)
        let known = ["319", "322", "325", "328", "405", "502", "507", "510", "611", "612"]
        guard known.contains(magic) else {
            throw IPAFetcherError.unsupported("unsupported SUPF format")
        }
        let headerSize = supf[0] == 3 ? 32 : 12
        let count = Int(Bytes.u32BE(supf, 8))
        guard count > 0, count <= 16 else {
            throw IPAFetcherError.malformed("invalid SUPF architecture count")
        }
        var pos = 12
        for _ in 0..<count {
            guard pos + 4 + headerSize <= supf.count else {
                throw IPAFetcherError.malformed("truncated SUPF architecture header")
            }
            let length = Int(Bytes.u32BE(supf, pos))
            let cpu = Bytes.u32BE(supf, pos + 4)
            let subtype = Bytes.u32BE(supf, pos + 8)
            guard length >= headerSize, pos + 4 + length <= supf.count else {
                throw IPAFetcherError.malformed("invalid SUPF architecture length")
            }
            let pages = Int(Bytes.u32BE(supf, pos + headerSize))
            if cpu == wantedCPU,
               subtype & MachO.cpuSubtypeFeatureMask == wantedSubtype & MachO.cpuSubtypeFeatureMask {
                guard pages >= requiredPages, length >= headerSize + pages * 32 else {
                    throw IPAFetcherError.malformed("SUPF page records are incomplete")
                }
                return pos + 4 + headerSize
            }
            pos += length + 4
        }
        throw IPAFetcherError.malformed("SUPF record missing for cputype=\(wantedCPU) cpusubtype=\(wantedSubtype)")
    }

    static func sourceBlocks(_ wrapped: Data, absoluteIndex: UInt32) throws -> ([UInt8], [UInt8], [UInt8]) {
        guard wrapped.count == 16 else {
            throw IPAFetcherError.malformed("invalid wrapped record")
        }
        let w = Array(wrapped)
        var pageOffset = [UInt8](repeating: 0, count: 8)
        let shifted = UInt64(absoluteIndex) << 12
        for i in 0..<8 {
            pageOffset[i] = UInt8(truncatingIfNeeded: shifted >> (56 - 8 * UInt64(i)))
        }
        let first = Array(w[8..<16]) + pageOffset
        let second = w
        let third = pageOffset + Array(w[0..<8])
        return (first, second, third)
    }

    /// Mixes a block as eight big-endian 16-bit words: four rounds over word
    /// pairs, then one over 32-bit word quartets, XORed back onto the input.
    static func finish(_ state: [UInt8]) -> [UInt8] {
        var initial = [UInt32](repeating: 0, count: 8)
        for i in 0..<8 {
            initial[i] = UInt32(Bytes.u16BE(state, i * 2))
        }
        var src = initial

        for selectors in roundSelectors {
            var dst = [UInt32](repeating: 0, count: 8)
            for (i, pair) in selectors.enumerated() {
                let mixed = src[pair.0] &+ src[pair.1] // carry bit kept
                let x = mixed &* mixed ^ (mixed >> 16) ^ roundConstants[i]
                dst[i * 2] = x & 0xFFFF
                dst[i * 2 + 1] = x >> 16
            }
            src = dst
        }

        var out = [UInt8](repeating: 0, count: 16)
        for (i, q) in finalSelectors.enumerated() {
            let mixed = (src[q[1]] << 16 | src[q[0]]) &+ (src[q[3]] << 16 | src[q[2]]) // carry bit dropped
            let square = UInt64(mixed) * UInt64(mixed)
            let x = UInt32(truncatingIfNeeded: square) ^ UInt32(square >> 32) ^ finalConstants[i]
            let hi = UInt16(truncatingIfNeeded: initial[i * 2] ^ x & 0xFFFF)
            let lo = UInt16(truncatingIfNeeded: initial[i * 2 + 1] ^ x >> 16)
            Bytes.putU16BE(hi, into: &out, at: i * 4)
            Bytes.putU16BE(lo, into: &out, at: i * 4 + 2)
        }
        return out
    }

    static func derivePageKey(work: [UInt8], wrapped: Data, absoluteIndex: UInt32) throws -> [UInt8] {
        let (first, second, third) = try sourceBlocks(wrapped, absoluteIndex: absoluteIndex)
        let a = try AES.ecbEncryptBlock(work, block: first)
        let b = try AES.ecbEncryptBlock(work, block: second)
        let c = try AES.ecbEncryptBlock(work, block: third)
        let fa = finish(a)
        let step = finish(xor(fa, b))
        return finish(xor(step, c))
    }

    // MARK: - Binary decryption

    public struct BinaryResult {
        public var data: Data
        public var pages: Int
    }

    /// Decrypts every encrypted page of a Mach-O and clears `cryptid`.
    /// `supf` holds either a SUPF (`.supf`/`.v5.supf`) or a SUPP
    /// (`.supp`/`.v4.supp`).
    ///
    /// By default a fat binary is thinned to one slice (see
    /// `MachO.encryptionInfos`); with `allSlices` every encrypted ARM slice is
    /// decrypted in place and the fat layout is kept.
    public static func decryptBinary(
        source: Data, sinf: Data, supf: Data, credential: Data, allSlices: Bool = false
    ) throws -> BinaryResult {
        let infos = try MachO.encryptionInfos(in: source, allSlices: allSlices)
        let work = Array(try deriveWork16(credential: credential, sinf: sinf))

        var result: Data
        if allSlices {
            result = source
        } else {
            let info = infos[0]
            result = source.subdata(in: info.base..<(info.base + info.size))
        }

        let pclass = !supf.isEmpty && (supf[0] == 1 || supf[0] == 4)
        var totalPages = 0

        for info in infos {
            let outBase = allSlices ? info.base : 0
            let pageCount = info.cryptSize / pageSize

            var recordStart = 0
            if !pclass {
                recordStart = try armSupfRecordOffset(supf, requiredPages: pageCount, wantedCPU: info.cpu, wantedSubtype: info.subtype)
            }

            for localPage in 0..<pageCount {
                let absoluteIndex = (info.base + info.cryptOff) / pageSize + localPage
                if pclass {
                    recordStart = try pclassPageKeyOffset(supf, absolutePage: absoluteIndex)
                }
                guard recordStart + 32 <= supf.count else {
                    throw IPAFetcherError.malformed("truncated SUPF/SUPP page record")
                }
                let record = supf.subdata(in: recordStart..<(recordStart + 32))
                recordStart += 32

                let key = try derivePageKey(work: work, wrapped: record.prefix(16), absoluteIndex: UInt32(absoluteIndex))

                let start = info.cryptOff + pageSize * localPage
                let ciphertext = source.subdata(in: (info.base + start)..<(info.base + start + pageSize))
                let plain = try AES.cbcDecrypt(key: key, iv: Array(record.suffix(16)), data: ciphertext)

                let outStart = outBase + start
                result.replaceSubrange(outStart..<(outStart + pageSize), with: plain)
            }

            Bytes.putU32LE(0, into: &result, at: outBase + info.cryptidOffset - info.base)
            totalPages += pageCount
        }

        return BinaryResult(data: result, pages: totalPages)
    }
}

// MARK: - AES helpers

public enum AES {
    /// AES-128-ECB encryption of a single 16-byte block, no padding.
    static func ecbEncryptBlock(_ key: [UInt8], block: [UInt8]) throws -> [UInt8] {
        try AES128(key: key).encryptBlock(block)
    }

    /// AES-128-CBC decryption without padding removal.
    static func cbcDecrypt(key: [UInt8], iv: [UInt8], data: Data) throws -> Data {
        Data(try AES128(key: key).decryptCBC([UInt8](data), iv: iv))
    }
}
