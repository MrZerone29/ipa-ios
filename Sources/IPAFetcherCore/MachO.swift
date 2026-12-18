import Foundation

/// Mach-O constants and parsing, scoped to what FairPlay decryption needs:
/// locating `LC_ENCRYPTION_INFO(_64)`, detecting `cryptid != 0`, and picking
/// the slice to decrypt out of a fat binary.
public enum MachO {
    public static let magicLE: UInt32 = 0xFEEDFACE
    public static let magic64LE: UInt32 = 0xFEEDFACF
    public static let magicBE: UInt32 = 0xCEFAEDFE
    public static let magic64BE: UInt32 = 0xCFFAEDFE
    public static let fatMagic: UInt32 = 0xCAFEBABE
    public static let fatCigam: UInt32 = 0xBEBAFECA
    public static let fatMagic64: UInt32 = 0xCAFEBABF
    public static let fatCigam64: UInt32 = 0xBFBAFECA

    public static let cpuTypeARM: UInt32 = 0x0000000C
    public static let cpuTypeARM64: UInt32 = 0x0100000C
    public static let cpuTypeARM6432: UInt32 = 0x0200000C
    public static let cpuSubtypeARMv7: UInt32 = 9
    public static let cpuSubtypeARM64E: UInt32 = 2
    public static let cpuSubtypeFeatureMask: UInt32 = 0x00FF_FFFF

    public static let lcEncryptionInfo: UInt32 = 0x21
    public static let lcEncryptionInfo64: UInt32 = 0x2C

    public static let pageSize = 4096

    /// Whether `data` starts with any thin or fat Mach-O magic.
    public static func isMagic(_ data: Data) -> Bool {
        guard data.count >= 4 else { return false }
        switch Bytes.u32LE(data, 0) {
        case magicLE, magic64LE, magicBE, magic64BE, fatMagic, fatCigam, fatMagic64, fatCigam64:
            return true
        default:
            return false
        }
    }

    public static func isFat(_ data: Data) -> Bool {
        guard data.count >= 4 else { return false }
        switch Bytes.u32LE(data, 0) {
        case fatMagic, fatCigam, fatMagic64, fatCigam64:
            return true
        default:
            return false
        }
    }

    /// The parsed `LC_ENCRYPTION_INFO(_64)` of one slice.
    public struct EncryptionInfo: Equatable, Sendable {
        /// File offset of the slice (0 for a thin binary).
        public var base: Int
        /// Size of the slice in bytes.
        public var size: Int
        public var cpu: UInt32
        public var subtype: UInt32
        public var cryptOff: Int
        public var cryptSize: Int
        /// Absolute file offset of the 32-bit `cryptid` field.
        public var cryptidOffset: Int
        public var cryptid: UInt32
    }

    struct Slice {
        var base: Int
        var size: Int
        var cpu: UInt32
        var subtype: UInt32
    }

    /// Parses the header(s) and returns the encrypted region(s) to decrypt.
    ///
    /// With `allSlices` every encrypted ARM slice is returned (keeping the
    /// fat layout). Otherwise exactly one slice is chosen the way the
    /// on-device helper does: plain arm64, else arm64e, else arm64_32, else
    /// 32-bit ARM (armv7 preferred), and the output is thinned to it.
    ///
    /// Returns `[]` (via `notEncrypted`) when the considered slices carry no
    /// active encryption command.
    public static func encryptionInfos(in data: Data, allSlices: Bool = false) throws -> [EncryptionInfo] {
        var plain: [Slice] = []
        var arm64e: [Slice] = []
        var arm6432: [Slice] = []
        var arm32: [Slice] = []

        func addSlice(cpu: UInt32, sub: UInt32, base: Int, size: Int) {
            let s = Slice(base: base, size: size, cpu: cpu, subtype: sub)
            switch true {
            case cpu == cpuTypeARM64 && sub & cpuSubtypeFeatureMask == cpuSubtypeARM64E:
                arm64e.append(s)
            case cpu == cpuTypeARM64:
                plain.append(s)
            case cpu == cpuTypeARM6432:
                arm6432.append(s)
            case cpu == cpuTypeARM:
                arm32.append(s)
            default:
                break
            }
        }

        guard data.count >= 4 else { throw IPAFetcherError.malformed("too short") }
        let magic = Bytes.u32LE(data, 0)

        switch magic {
        case fatMagic, fatCigam:
            guard data.count >= 8 else { throw IPAFetcherError.malformed("FAT header truncated") }
            let count = Int(Bytes.u32BE(data, 4))
            guard count > 0, count <= 16, 8 + count * 20 <= data.count else {
                throw IPAFetcherError.malformed("invalid FAT32 architecture table")
            }
            for i in 0..<count {
                let off = 8 + i * 20
                addSlice(
                    cpu: Bytes.u32BE(data, off),
                    sub: Bytes.u32BE(data, off + 4),
                    base: Int(Bytes.u32BE(data, off + 8)),
                    size: Int(Bytes.u32BE(data, off + 12)))
            }
        case fatMagic64, fatCigam64:
            guard data.count >= 8 else { throw IPAFetcherError.malformed("FAT64 header truncated") }
            let count = Int(Bytes.u32BE(data, 4))
            guard count > 0, count <= 16, 8 + count * 32 <= data.count else {
                throw IPAFetcherError.malformed("invalid FAT64 architecture table")
            }
            for i in 0..<count {
                let off = 8 + i * 32
                addSlice(
                    cpu: Bytes.u32BE(data, off),
                    sub: Bytes.u32BE(data, off + 4),
                    base: Int(Bytes.u64BE(data, off + 8)),
                    size: Int(Bytes.u64BE(data, off + 16)))
            }
        case magicLE, magic64LE, magicBE, magic64BE:
            guard data.count >= 28 else { throw IPAFetcherError.malformed("Mach-O header truncated") }
            addSlice(cpu: Bytes.u32LE(data, 4), sub: Bytes.u32LE(data, 8), base: 0, size: data.count)
        default:
            throw IPAFetcherError.malformed("not a supported ARM Mach-O")
        }

        var slices: [Slice]
        if allSlices {
            slices = plain + arm64e + arm6432 + arm32
            guard !slices.isEmpty else {
                throw IPAFetcherError.unsupported("no supported ARM slices found")
            }
        } else {
            if !plain.isEmpty {
                slices = plain
            } else if !arm64e.isEmpty {
                slices = arm64e
            } else if !arm6432.isEmpty {
                slices = arm6432
            } else {
                slices = arm32
            }

            // Fat 32-bit apps pair armv7 with armv7s or armv6; armv7 runs on
            // every device that runs either.
            if slices.count > 1, slices[0].cpu == cpuTypeARM {
                slices = slices.filter { $0.subtype & cpuSubtypeFeatureMask == cpuSubtypeARMv7 }
            }

            guard slices.count == 1 else {
                throw IPAFetcherError.unsupported("expected one ARM slice to decrypt, found \(slices.count)")
            }
        }

        var infos: [EncryptionInfo] = []

        for chosen in slices {
            let base = chosen.base
            let sliceSize = chosen.size
            // arm64_32 uses the 32-bit header and load command, like 32-bit ARM.
            let is64 = chosen.cpu == cpuTypeARM64
            let headerSize = is64 ? 32 : 28
            let encCmd = is64 ? lcEncryptionInfo64 : lcEncryptionInfo
            let wantMagic = is64 ? magic64LE : magicLE

            guard base + sliceSize <= data.count, base + headerSize <= data.count else {
                throw IPAFetcherError.malformed("Mach-O slice exceeds file")
            }

            let sliceMagic = Bytes.u32LE(data, base)
            let cpu = Bytes.u32LE(data, base + 4)
            let ncmds = Int(Bytes.u32LE(data, base + 16))
            let sizeofcmds = Int(Bytes.u32LE(data, base + 20))

            guard sliceMagic == wantMagic, cpu == chosen.cpu, ncmds <= 1000 else {
                throw IPAFetcherError.malformed("invalid Mach-O slice header")
            }

            var pos = base + headerSize
            let commandsEnd = pos + sizeofcmds
            guard commandsEnd <= base + sliceSize else {
                throw IPAFetcherError.malformed("load commands exceed Mach-O slice")
            }

            var cryptOff = 0, cryptSize = 0, cryptidOffset = 0
            var cryptid: UInt32 = 0
            var found = 0

            for _ in 0..<ncmds {
                guard pos + 8 <= commandsEnd else {
                    throw IPAFetcherError.malformed("truncated load command")
                }
                let cmd = Bytes.u32LE(data, pos)
                let size = Int(Bytes.u32LE(data, pos + 4))
                guard size >= 8, pos + size <= commandsEnd else {
                    throw IPAFetcherError.malformed("invalid load command")
                }
                if cmd == encCmd {
                    guard size >= 20 else {
                        throw IPAFetcherError.malformed("short encryption info command")
                    }
                    cryptOff = Int(Bytes.u32LE(data, pos + 8))
                    cryptSize = Int(Bytes.u32LE(data, pos + 12))
                    cryptid = Bytes.u32LE(data, pos + 16)
                    cryptidOffset = pos + 16
                    found += 1
                }
                pos += size
            }

            guard pos == commandsEnd else {
                throw IPAFetcherError.malformed("load command sizes do not match Mach-O header")
            }

            if found == 0 || (found == 1 && cryptid == 0) {
                continue
            }
            guard found == 1 else {
                throw IPAFetcherError.malformed("expected one encryption command, found \(found)")
            }
            guard cryptid == 1, cryptSize != 0, cryptSize % pageSize == 0 else {
                throw IPAFetcherError.unsupported("unsupported cryptid/size: \(cryptid), \(cryptSize)")
            }
            guard cryptOff + cryptSize <= sliceSize, cryptidOffset < base + cryptOff else {
                throw IPAFetcherError.malformed("invalid encrypted region bounds")
            }

            infos.append(EncryptionInfo(
                base: base, size: sliceSize, cpu: chosen.cpu, subtype: chosen.subtype,
                cryptOff: cryptOff, cryptSize: cryptSize,
                cryptidOffset: cryptidOffset, cryptid: cryptid))
        }

        if infos.isEmpty {
            throw IPAFetcherError.notEncrypted("Mach-O slice is not encrypted")
        }

        return infos
    }

    /// Every `LC_ENCRYPTION_INFO(_64)` in the file, including slices whose
    /// `cryptid` is already 0. Used to check a crypt region after decryption.
    public static func allEncryptionCommands(in data: Data) throws -> [EncryptionInfo] {
        var slices: [Slice] = []
        guard data.count >= 4 else { throw IPAFetcherError.malformed("too short") }
        let magic = Bytes.u32LE(data, 0)
        if magic == fatMagic || magic == fatCigam {
            let count = Int(Bytes.u32BE(data, 4))
            guard count > 0, count <= 16, 8 + count * 20 <= data.count else {
                throw IPAFetcherError.malformed("invalid FAT32 architecture table")
            }
            for i in 0..<count {
                let off = 8 + i * 20
                slices.append(Slice(base: Int(Bytes.u32BE(data, off + 8)), size: Int(Bytes.u32BE(data, off + 12)),
                                    cpu: Bytes.u32BE(data, off), subtype: Bytes.u32BE(data, off + 4)))
            }
        } else if magic == fatMagic64 || magic == fatCigam64 {
            let count = Int(Bytes.u32BE(data, 4))
            guard count > 0, count <= 16, 8 + count * 32 <= data.count else {
                throw IPAFetcherError.malformed("invalid FAT64 architecture table")
            }
            for i in 0..<count {
                let off = 8 + i * 32
                slices.append(Slice(base: Int(Bytes.u64BE(data, off + 8)), size: Int(Bytes.u64BE(data, off + 16)),
                                    cpu: Bytes.u32BE(data, off), subtype: Bytes.u32BE(data, off + 4)))
            }
        } else if magic == magicLE || magic == magic64LE || magic == magicBE || magic == magic64BE {
            slices.append(Slice(base: 0, size: data.count, cpu: Bytes.u32LE(data, 4), subtype: Bytes.u32LE(data, 8)))
        } else {
            throw IPAFetcherError.malformed("not a supported ARM Mach-O")
        }

        var infos: [EncryptionInfo] = []
        for slice in slices {
            let base = slice.base
            guard base + 28 <= data.count else { continue }
            let sliceMagic = Bytes.u32LE(data, base)
            let is64 = sliceMagic == magic64LE || sliceMagic == magic64BE
            let isLE = sliceMagic == magicLE || sliceMagic == magic64LE
            guard is64 || sliceMagic == magicBE else { continue }
            let headerSize = is64 ? 32 : 28
            guard base + headerSize <= data.count else { continue }
            let ncmds = Int(isLE ? Bytes.u32LE(data, base + 16) : Bytes.u32BE(data, base + 16))
            let encCmd = is64 ? lcEncryptionInfo64 : lcEncryptionInfo
            var pos = base + headerSize
            for _ in 0..<ncmds {
                guard pos + 8 <= data.count else { break }
                let cmd = isLE ? Bytes.u32LE(data, pos) : Bytes.u32BE(data, pos)
                let size = Int(isLE ? Bytes.u32LE(data, pos + 4) : Bytes.u32BE(data, pos + 4))
                guard size >= 8, pos + size <= data.count else { break }
                if cmd == encCmd, pos + 20 <= data.count {
                    let read32: (Int) -> UInt32 = isLE ? { Bytes.u32LE(data, $0) } : { Bytes.u32BE(data, $0) }
                    infos.append(EncryptionInfo(
                        base: base, size: slice.size, cpu: slice.cpu, subtype: slice.subtype,
                        cryptOff: Int(read32(pos + 8)), cryptSize: Int(read32(pos + 12)),
                        cryptidOffset: pos + 16, cryptid: read32(pos + 16)))
                }
                pos += size
            }
        }
        return infos
    }

    /// Whether any slice in `data` still carries `cryptid != 0`.
    public static func hasCryptid(_ data: Data) throws -> Bool {
        guard data.count >= 4 else { throw IPAFetcherError.malformed("too short") }
        let magic = Bytes.u32LE(data, 0)
        switch magic {
        case fatMagic, fatCigam, fatMagic64, fatCigam64, magicLE, magic64LE, magicBE, magic64BE:
            break
        default:
            throw IPAFetcherError.malformed("not mach-o")
        }

        var slices: [Slice] = []
        if magic == fatMagic || magic == fatCigam {
            let count = Int(Bytes.u32BE(data, 4))
            guard count > 0, count <= 16, 8 + count * 20 <= data.count else {
                throw IPAFetcherError.malformed("invalid FAT architecture table")
            }
            for i in 0..<count {
                let off = 8 + i * 20
                slices.append(Slice(base: Int(Bytes.u32BE(data, off + 8)), size: Int(Bytes.u32BE(data, off + 12)),
                                    cpu: Bytes.u32BE(data, off), subtype: Bytes.u32BE(data, off + 4)))
            }
        } else if magic == fatMagic64 || magic == fatCigam64 {
            let count = Int(Bytes.u32BE(data, 4))
            guard count > 0, count <= 16, 8 + count * 32 <= data.count else {
                throw IPAFetcherError.malformed("invalid FAT64 architecture table")
            }
            for i in 0..<count {
                let off = 8 + i * 32
                slices.append(Slice(base: Int(Bytes.u64BE(data, off + 8)), size: Int(Bytes.u64BE(data, off + 16)),
                                    cpu: Bytes.u32BE(data, off), subtype: Bytes.u32BE(data, off + 4)))
            }
        } else {
            slices.append(Slice(base: 0, size: data.count, cpu: Bytes.u32LE(data, 4), subtype: Bytes.u32LE(data, 8)))
        }

        for slice in slices {
            let base = slice.base
            guard base + 28 <= data.count else { continue }
            let sliceMagic = Bytes.u32LE(data, base)
            let is64 = sliceMagic == magic64LE || sliceMagic == magic64BE
            let isLE = sliceMagic == magicLE || sliceMagic == magic64LE
            guard is64 || sliceMagic == magicBE else { continue }
            let headerSize = is64 ? 32 : 28
            guard base + headerSize <= data.count else { continue }
            let ncmds = Int(isLE ? Bytes.u32LE(data, base + 16) : Bytes.u32BE(data, base + 16))
            var pos = base + headerSize
            for _ in 0..<ncmds {
                guard pos + 8 <= data.count else { break }
                let cmd = isLE ? Bytes.u32LE(data, pos) : Bytes.u32BE(data, pos)
                let size = Int(isLE ? Bytes.u32LE(data, pos + 4) : Bytes.u32BE(data, pos + 4))
                guard size >= 8 else { break }
                if cmd == (is64 ? lcEncryptionInfo64 : lcEncryptionInfo), pos + 20 <= data.count {
                    let cryptid = isLE ? Bytes.u32LE(data, pos + 16) : Bytes.u32BE(data, pos + 16)
                    if cryptid != 0 { return true }
                }
                pos += size
            }
        }
        return false
    }
}
