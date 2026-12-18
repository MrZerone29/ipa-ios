import Foundation

/// Portable AES-128 (FIPS-197) with the usual T-table fast path, plus CBC
/// decryption without padding. Only what FairPlay needs: single-block ECB
/// encryption and unpadded CBC decryption.
///
/// This is a format-compatibility implementation, not a security boundary;
/// it is checked against the FIPS-197 / NIST SP 800-38A vectors in tests.
public struct AES128 {
    private var rk = [UInt32](repeating: 0, count: 44)
    private var dk = [UInt32](repeating: 0, count: 44)

    static let sbox: [UInt8] = [
        0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5, 0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7, 0xab, 0x76,
        0xca, 0x82, 0xc9, 0x7d, 0xfa, 0x59, 0x47, 0xf0, 0xad, 0xd4, 0xa2, 0xaf, 0x9c, 0xa4, 0x72, 0xc0,
        0xb7, 0xfd, 0x93, 0x26, 0x36, 0x3f, 0xf7, 0xcc, 0x34, 0xa5, 0xe5, 0xf1, 0x71, 0xd8, 0x31, 0x15,
        0x04, 0xc7, 0x23, 0xc3, 0x18, 0x96, 0x05, 0x9a, 0x07, 0x12, 0x80, 0xe2, 0xeb, 0x27, 0xb2, 0x75,
        0x09, 0x83, 0x2c, 0x1a, 0x1b, 0x6e, 0x5a, 0xa0, 0x52, 0x3b, 0xd6, 0xb3, 0x29, 0xe3, 0x2f, 0x84,
        0x53, 0xd1, 0x00, 0xed, 0x20, 0xfc, 0xb1, 0x5b, 0x6a, 0xcb, 0xbe, 0x39, 0x4a, 0x4c, 0x58, 0xcf,
        0xd0, 0xef, 0xaa, 0xfb, 0x43, 0x4d, 0x33, 0x85, 0x45, 0xf9, 0x02, 0x7f, 0x50, 0x3c, 0x9f, 0xa8,
        0x51, 0xa3, 0x40, 0x8f, 0x92, 0x9d, 0x38, 0xf5, 0xbc, 0xb6, 0xda, 0x21, 0x10, 0xff, 0xf3, 0xd2,
        0xcd, 0x0c, 0x13, 0xec, 0x5f, 0x97, 0x44, 0x17, 0xc4, 0xa7, 0x7e, 0x3d, 0x64, 0x5d, 0x19, 0x73,
        0x60, 0x81, 0x4f, 0xdc, 0x22, 0x2a, 0x90, 0x88, 0x46, 0xee, 0xb8, 0x14, 0xde, 0x5e, 0x0b, 0xdb,
        0xe0, 0x32, 0x3a, 0x0a, 0x49, 0x06, 0x24, 0x5c, 0xc2, 0xd3, 0xac, 0x62, 0x91, 0x95, 0xe4, 0x79,
        0xe7, 0xc8, 0x37, 0x6d, 0x8d, 0xd5, 0x4e, 0xa9, 0x6c, 0x56, 0xf4, 0xea, 0x65, 0x7a, 0xae, 0x08,
        0xba, 0x78, 0x25, 0x2e, 0x1c, 0xa6, 0xb4, 0xc6, 0xe8, 0xdd, 0x74, 0x1f, 0x4b, 0xbd, 0x8b, 0x8a,
        0x70, 0x3e, 0xb5, 0x66, 0x48, 0x03, 0xf6, 0x0e, 0x61, 0x35, 0x57, 0xb9, 0x86, 0xc1, 0x1d, 0x9e,
        0xe1, 0xf8, 0x98, 0x11, 0x69, 0xd9, 0x8e, 0x94, 0x9b, 0x1e, 0x87, 0xe9, 0xce, 0x55, 0x28, 0xdf,
        0x8c, 0xa1, 0x89, 0x0d, 0xbf, 0xe6, 0x42, 0x68, 0x41, 0x99, 0x2d, 0x0f, 0xb0, 0x54, 0xbb, 0x16,
    ]

    static let invSbox: [UInt8] = {
        var inv = [UInt8](repeating: 0, count: 256)
        for i in 0..<256 { inv[Int(sbox[i])] = UInt8(i) }
        return inv
    }()

    static func xtime(_ b: UInt8) -> UInt8 {
        (b << 1) ^ ((b & 0x80) != 0 ? 0x1b : 0)
    }

    static func gmul(_ a: UInt8, _ b: UInt8) -> UInt8 {
        var a = a, b = b, p: UInt8 = 0
        while b != 0 {
            if b & 1 != 0 { p ^= a }
            a = xtime(a)
            b >>= 1
        }
        return p
    }

    // te0 (and its rotations te1..te3): classic OpenSSL byte layout.
    static let te0: [UInt32] = (0..<256).map { i in
        let s = sbox[i]
        let s2 = xtime(s)
        return UInt32(s2) << 24 | UInt32(s) << 16 | UInt32(s) << 8 | UInt32(s ^ s2)
    }
    static let te1: [UInt32] = te0.map { rotr($0, 8) }
    static let te2: [UInt32] = te0.map { rotr($0, 16) }
    static let te3: [UInt32] = te0.map { rotr($0, 24) }

    static let td0: [UInt32] = (0..<256).map { i in
        let s = invSbox[i]
        return UInt32(gmul(s, 0x0e)) << 24 | UInt32(gmul(s, 0x09)) << 16
            | UInt32(gmul(s, 0x0d)) << 8 | UInt32(gmul(s, 0x0b))
    }
    static let td1: [UInt32] = td0.map { rotr($0, 8) }
    static let td2: [UInt32] = td0.map { rotr($0, 16) }
    static let td3: [UInt32] = td0.map { rotr($0, 24) }

    static let rcon: [UInt32] = [
        0x01000000, 0x02000000, 0x04000000, 0x08000000, 0x10000000,
        0x20000000, 0x40000000, 0x80000000, 0x1b000000, 0x36000000,
    ]

    static func rotr(_ x: UInt32, _ n: UInt32) -> UInt32 {
        (x >> n) | (x << (32 - n))
    }

    static func subWord(_ x: UInt32) -> UInt32 {
        UInt32(sbox[Int(x >> 24)]) << 24 | UInt32(sbox[Int((x >> 16) & 0xff)]) << 16
            | UInt32(sbox[Int((x >> 8) & 0xff)]) << 8 | UInt32(sbox[Int(x & 0xff)])
    }

    public init(key: [UInt8]) throws {
        guard key.count == 16 else {
            throw IPAFetcherError.malformed("AES-128 key must be 16 bytes")
        }
        for i in 0..<4 {
            rk[i] = UInt32(key[i * 4]) << 24 | UInt32(key[i * 4 + 1]) << 16
                | UInt32(key[i * 4 + 2]) << 8 | UInt32(key[i * 4 + 3])
        }
        for i in 4..<44 {
            var temp = rk[i - 1]
            if i % 4 == 0 {
                temp = AES128.subWord((temp << 8) | (temp >> 24)) ^ AES128.rcon[i / 4 - 1]
            }
            rk[i] = rk[i - 4] ^ temp
        }

        // Equivalent inverse cipher: reversed round keys, middle ones passed
        // through InvMixColumns (Td0[sbox[b0]] ^ ... ^ Td3[sbox[b3]]).
        let sb = AES128.sbox
        let td0 = AES128.td0, td1 = AES128.td1, td2 = AES128.td2, td3 = AES128.td3
        dk = rk
        for round in 0..<10 {
            for j in 0..<4 {
                let x = rk[40 - 4 * round + j]
                dk[4 * round + j] = td0[Int(sb[Int((x >> 24) & 0xff)])]
                    ^ td1[Int(sb[Int((x >> 16) & 0xff)])]
                    ^ td2[Int(sb[Int((x >> 8) & 0xff)])]
                    ^ td3[Int(sb[Int(x & 0xff)])]
            }
        }
        for i in 0..<4 {
            dk[i] = rk[40 + i]
            dk[40 + i] = rk[i]
        }
    }

    /// AES-128-ECB encryption of one 16-byte block.
    public func encryptBlock(_ block: [UInt8]) -> [UInt8] {
        precondition(block.count == 16, "block must be 16 bytes")
        let te0 = AES128.te0, te1 = AES128.te1, te2 = AES128.te2, te3 = AES128.te3
        var s0 = beWord(block, 0) ^ rk[0]
        var s1 = beWord(block, 4) ^ rk[1]
        var s2 = beWord(block, 8) ^ rk[2]
        var s3 = beWord(block, 12) ^ rk[3]
        for r in 1..<10 {
            let t0 = te0[Int(s0 >> 24)] ^ te1[Int((s1 >> 16) & 0xff)] ^ te2[Int((s2 >> 8) & 0xff)] ^ te3[Int(s3 & 0xff)] ^ rk[4 * r]
            let t1 = te0[Int(s1 >> 24)] ^ te1[Int((s2 >> 16) & 0xff)] ^ te2[Int((s3 >> 8) & 0xff)] ^ te3[Int(s0 & 0xff)] ^ rk[4 * r + 1]
            let t2 = te0[Int(s2 >> 24)] ^ te1[Int((s3 >> 16) & 0xff)] ^ te2[Int((s0 >> 8) & 0xff)] ^ te3[Int(s1 & 0xff)] ^ rk[4 * r + 2]
            let t3 = te0[Int(s3 >> 24)] ^ te1[Int((s0 >> 16) & 0xff)] ^ te2[Int((s1 >> 8) & 0xff)] ^ te3[Int(s2 & 0xff)] ^ rk[4 * r + 3]
            s0 = t0; s1 = t1; s2 = t2; s3 = t3
        }
        let sb = AES128.sbox
        var out = [UInt8](repeating: 0, count: 16)
        let o0 = (UInt32(sb[Int(s0 >> 24)]) << 24 | UInt32(sb[Int((s1 >> 16) & 0xff)]) << 16
                  | UInt32(sb[Int((s2 >> 8) & 0xff)]) << 8 | UInt32(sb[Int(s3 & 0xff)])) ^ rk[40]
        let o1 = (UInt32(sb[Int(s1 >> 24)]) << 24 | UInt32(sb[Int((s2 >> 16) & 0xff)]) << 16
                  | UInt32(sb[Int((s3 >> 8) & 0xff)]) << 8 | UInt32(sb[Int(s0 & 0xff)])) ^ rk[41]
        let o2 = (UInt32(sb[Int(s2 >> 24)]) << 24 | UInt32(sb[Int((s3 >> 16) & 0xff)]) << 16
                  | UInt32(sb[Int((s0 >> 8) & 0xff)]) << 8 | UInt32(sb[Int(s1 & 0xff)])) ^ rk[42]
        let o3 = (UInt32(sb[Int(s3 >> 24)]) << 24 | UInt32(sb[Int((s0 >> 16) & 0xff)]) << 16
                  | UInt32(sb[Int((s1 >> 8) & 0xff)]) << 8 | UInt32(sb[Int(s2 & 0xff)])) ^ rk[43]
        putBEWord(o0, &out, 0); putBEWord(o1, &out, 4)
        putBEWord(o2, &out, 8); putBEWord(o3, &out, 12)
        return out
    }

    /// Decrypts one 16-byte block.
    public func decryptBlock(_ block: [UInt8]) -> [UInt8] {
        precondition(block.count == 16, "block must be 16 bytes")
        let words = decryptBlockWords(beWord(block, 0), beWord(block, 4), beWord(block, 8), beWord(block, 12))
        var out = [UInt8](repeating: 0, count: 16)
        putBEWord(words.0, &out, 0); putBEWord(words.1, &out, 4)
        putBEWord(words.2, &out, 8); putBEWord(words.3, &out, 12)
        return out
    }

    /// AES-CBC decryption without padding removal.
    public func decryptCBC(_ data: [UInt8], iv: [UInt8]) throws -> [UInt8] {
        guard data.count % 16 == 0, iv.count == 16 else {
            throw IPAFetcherError.malformed("CBC input must be 16-byte aligned with a 16-byte IV")
        }
        var out = [UInt8](repeating: 0, count: data.count)
        var prev0 = beWord(iv, 0), prev1 = beWord(iv, 4), prev2 = beWord(iv, 8), prev3 = beWord(iv, 12)
        var off = 0
        while off < data.count {
            let c0 = beWord(data, off), c1 = beWord(data, off + 4)
            let c2 = beWord(data, off + 8), c3 = beWord(data, off + 12)
            let block = decryptBlockWords(c0, c1, c2, c3)
            putBEWord(block.0 ^ prev0, &out, off)
            putBEWord(block.1 ^ prev1, &out, off + 4)
            putBEWord(block.2 ^ prev2, &out, off + 8)
            putBEWord(block.3 ^ prev3, &out, off + 12)
            prev0 = c0; prev1 = c1; prev2 = c2; prev3 = c3
            off += 16
        }
        return out
    }

    private func decryptBlockWords(_ c0: UInt32, _ c1: UInt32, _ c2: UInt32, _ c3: UInt32) -> (UInt32, UInt32, UInt32, UInt32) {
        let td0 = AES128.td0, td1 = AES128.td1, td2 = AES128.td2, td3 = AES128.td3
        var s0 = c0 ^ dk[0]
        var s1 = c1 ^ dk[1]
        var s2 = c2 ^ dk[2]
        var s3 = c3 ^ dk[3]
        for r in 1..<10 {
            let t0 = td0[Int(s0 >> 24)] ^ td1[Int((s3 >> 16) & 0xff)] ^ td2[Int((s2 >> 8) & 0xff)] ^ td3[Int(s1 & 0xff)] ^ dk[4 * r]
            let t1 = td0[Int(s1 >> 24)] ^ td1[Int((s0 >> 16) & 0xff)] ^ td2[Int((s3 >> 8) & 0xff)] ^ td3[Int(s2 & 0xff)] ^ dk[4 * r + 1]
            let t2 = td0[Int(s2 >> 24)] ^ td1[Int((s1 >> 16) & 0xff)] ^ td2[Int((s0 >> 8) & 0xff)] ^ td3[Int(s3 & 0xff)] ^ dk[4 * r + 2]
            let t3 = td0[Int(s3 >> 24)] ^ td1[Int((s2 >> 16) & 0xff)] ^ td2[Int((s1 >> 8) & 0xff)] ^ td3[Int(s0 & 0xff)] ^ dk[4 * r + 3]
            s0 = t0; s1 = t1; s2 = t2; s3 = t3
        }
        let isb = AES128.invSbox
        let o0 = (UInt32(isb[Int(s0 >> 24)]) << 24 | UInt32(isb[Int((s3 >> 16) & 0xff)]) << 16
                  | UInt32(isb[Int((s2 >> 8) & 0xff)]) << 8 | UInt32(isb[Int(s1 & 0xff)])) ^ dk[40]
        let o1 = (UInt32(isb[Int(s1 >> 24)]) << 24 | UInt32(isb[Int((s0 >> 16) & 0xff)]) << 16
                  | UInt32(isb[Int((s3 >> 8) & 0xff)]) << 8 | UInt32(isb[Int(s2 & 0xff)])) ^ dk[41]
        let o2 = (UInt32(isb[Int(s2 >> 24)]) << 24 | UInt32(isb[Int((s1 >> 16) & 0xff)]) << 16
                  | UInt32(isb[Int((s0 >> 8) & 0xff)]) << 8 | UInt32(isb[Int(s3 & 0xff)])) ^ dk[42]
        let o3 = (UInt32(isb[Int(s3 >> 24)]) << 24 | UInt32(isb[Int((s2 >> 16) & 0xff)]) << 16
                  | UInt32(isb[Int((s1 >> 8) & 0xff)]) << 8 | UInt32(isb[Int(s0 & 0xff)])) ^ dk[43]
        return (o0, o1, o2, o3)
    }

    private func beWord(_ b: [UInt8], _ o: Int) -> UInt32 {
        UInt32(b[o]) << 24 | UInt32(b[o + 1]) << 16 | UInt32(b[o + 2]) << 8 | UInt32(b[o + 3])
    }

    private func putBEWord(_ w: UInt32, _ b: inout [UInt8], _ o: Int) {
        b[o] = UInt8(truncatingIfNeeded: w >> 24)
        b[o + 1] = UInt8(truncatingIfNeeded: w >> 16)
        b[o + 2] = UInt8(truncatingIfNeeded: w >> 8)
        b[o + 3] = UInt8(truncatingIfNeeded: w)
    }
}

/// MD5 (RFC 1321). Used only for FairPlay's key derivation, not for
/// security; checked against the RFC test suite.
public enum MD5 {
    static let shifts: [UInt32] = [
        7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22,
        5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20,
        4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23,
        6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21,
    ]

    static let k: [UInt32] = (0..<64).map { i in
        UInt32(truncatingIfNeeded: Int64(abs(sin(Double(i + 1))) * 4294967296.0))
    }

    public static func hash(_ data: Data) -> [UInt8] {
        var a0: UInt32 = 0x67452301, b0: UInt32 = 0xefcdab89
        var c0: UInt32 = 0x98badcfe, d0: UInt32 = 0x10325476

        var msg = [UInt8](data)
        let bitLength = UInt64(msg.count) * 8
        msg.append(0x80)
        while msg.count % 64 != 56 { msg.append(0) }
        for i in 0..<8 { msg.append(UInt8(truncatingIfNeeded: bitLength >> (8 * UInt64(i)))) }

        var m = [UInt32](repeating: 0, count: 16)
        for chunk in stride(from: 0, to: msg.count, by: 64) {
            for i in 0..<16 {
                let o = chunk + i * 4
                m[i] = UInt32(msg[o]) | UInt32(msg[o + 1]) << 8 | UInt32(msg[o + 2]) << 16 | UInt32(msg[o + 3]) << 24
            }
            var a = a0, b = b0, c = c0, d = d0
            for i in 0..<64 {
                var f: UInt32, g: Int
                switch i / 16 {
                case 0: f = (b & c) | (~b & d); g = i
                case 1: f = (d & b) | (~d & c); g = (5 * i + 1) % 16
                case 2: f = b ^ c ^ d; g = (3 * i + 5) % 16
                default: f = c ^ (b | ~d); g = (7 * i) % 16
                }
                f = f &+ a &+ k[i] &+ m[g]
                a = d
                d = c
                c = b
                b = b &+ f.rotateLeft(by: shifts[i])
            }
            a0 = a0 &+ a; b0 = b0 &+ b; c0 = c0 &+ c; d0 = d0 &+ d
        }

        var out = [UInt8]()
        for word in [a0, b0, c0, d0] {
            out.append(UInt8(truncatingIfNeeded: word))
            out.append(UInt8(truncatingIfNeeded: word >> 8))
            out.append(UInt8(truncatingIfNeeded: word >> 16))
            out.append(UInt8(truncatingIfNeeded: word >> 24))
        }
        return out
    }
}

extension UInt32 {
    func rotateLeft(by n: UInt32) -> UInt32 {
        (self << n) | (self >> (32 - n))
    }
}
