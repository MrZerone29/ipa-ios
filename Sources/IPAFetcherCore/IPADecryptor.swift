import Foundation

/// One binary scheduled for decryption, with the license records it needs.
public struct DecryptPlanEntry: Sendable {
    public var binaryPath: String
    public var supfPath: String
    public var sinfPath: String
    public var bundle: String
}

/// Plans and runs the FairPlay decryption of a whole IPA.
///
/// The IPA stays a stream on disk: only the encrypted binaries are read into
/// memory one at a time, every other entry is copied verbatim.
public enum IPADecryptor {
    public struct Credentials: Sendable {
        public var standard: Data
        public var arcade: Data?

        public init(standard: Data, arcade: Data? = nil) {
            self.standard = standard
            self.arcade = arcade
        }
    }

    public struct Summary: Sendable {
        public var binaries: Int
        public var pages: Int
        public var skipped: [String]
    }

    public struct Progress: Sendable {
        public var step: Int
        public var total: Int
        public var binary: String
        public var pages: Int
    }

    /// Page-key file suffixes, best first: SUPF (f-class) then SUPP
    /// (p-class), newer generations ahead of legacy ones.
    static let pageKeySuffixes = [".v5.supf", ".v4.supp", ".supf", ".supp"]

    static func pageKeySuffix(_ name: String) -> (rank: Int, suffix: String)? {
        for (i, s) in pageKeySuffixes.enumerated() where name.hasSuffix(s) {
            return (i, s)
        }
        return nil
    }

    /// Keeps, per binary stem, the page-key file with the best rank.
    static func supfPaths(_ names: Set<String>) -> [String] {
        var best: [String: String] = [:]
        for name in names.sorted() {
            guard let (rank, suffix) = pageKeySuffix(name) else { continue }
            let stem = String(name.dropLast(suffix.count))
            if let current = best[stem], let (currentRank, _) = pageKeySuffix(current), currentRank <= rank {
                continue
            }
            best[stem] = name
        }
        return best.values.sorted()
    }

    /// Maps every page-key file in the IPA to its binary and SINF.
    public static func planEntries(_ names: Set<String>) throws -> [DecryptPlanEntry] {
        var entries: [DecryptPlanEntry] = []
        for supfPath in supfPaths(names) {
            guard let idx = supfPath.range(of: "/SC_Info/", options: .backwards) else {
                throw IPAFetcherError.archive("page-key file outside SC_Info: \(supfPath)")
            }
            let bundle = String(supfPath[..<idx.lowerBound])
            let filename = String(supfPath[idx.upperBound...])
            guard let (_, suffix) = pageKeySuffix(filename) else { continue }
            let stem = String(filename.dropLast(suffix.count))
            let binaryPath = bundle + "/" + stem

            var sinfPath = bundle + "/SC_Info/" + stem + ".sinf"
            if suffix == ".v5.supf" || suffix == ".v4.supp" {
                let v4 = bundle + "/SC_Info/" + stem + ".v4.sinf"
                if names.contains(v4) { sinfPath = v4 }
            }
            guard names.contains(binaryPath) else {
                throw IPAFetcherError.archive("page-key file lacks binary/SINF: \(supfPath)")
            }
            entries.append(DecryptPlanEntry(binaryPath: binaryPath, supfPath: supfPath,
                                            sinfPath: sinfPath, bundle: bundle))
        }
        return entries
    }

    /// Finds a usable SINF in the nearest enclosing `.app` bundle, used when
    /// an extension or framework has no SINF of its own.
    public static func enclosingAppSinf(_ names: Set<String>, bundle: String) -> String? {
        let parts = bundle.split(separator: "/").map(String.init)
        for i in stride(from: parts.count, through: 1, by: -1) {
            let prefix = parts[0..<i].joined(separator: "/")
            guard prefix.hasSuffix(".app") else { continue }
            let scInfo = prefix + "/SC_Info/"
            let sinfs = names.filter {
                $0.hasPrefix(scInfo) && $0.hasSuffix(".sinf") && $0.count(of: "/") == scInfo.count(of: "/")
            }.sorted()
            if sinfs.isEmpty { continue }

            let base = (prefix as NSString).lastPathComponent
            let stem = (base as NSString).deletingPathExtension
            for suffix in [".sinf", ".v4.sinf"] where sinfs.contains(scInfo + stem + suffix) {
                return scInfo + stem + suffix
            }
            if let first = sinfs.first(where: { !$0.hasSuffix(".v4.sinf") }) { return first }
            return sinfs[0]
        }
        return nil
    }

    /// Entries dropped from the output, mirroring the on-device helper's
    /// exclude patterns: SC_Info (FairPlay licenses), Watch/WatchKitSupport2,
    /// dSYM, BCSymbolMaps, Symbols, META-INF, iTunesMetadata and
    /// iTunesArtwork.
    public static func isExcluded(_ name: String, keepWatch: Bool = false) -> Bool {
        let s = name.hasSuffix("/") ? String(name.dropLast()) : name
        if s == "iTunesMetadata.plist" || s == "Payload/iTunesMetadata.plist" || s == "Payload/iTunesArtwork" {
            return true
        }
        if s == "Payload/META-INF" || s.hasPrefix("Payload/META-INF/") {
            return true
        }
        let parts = s.split(separator: "/").map(String.init)
        for i in 2..<max(parts.count, 2) where i < parts.count {
            let segment = parts[i]
            switch segment {
            case "Watch", "WatchKitSupport2":
                if !keepWatch { return true }
            case "SC_Info", "BCSymbolMaps", "Symbols":
                return true
            default:
                break
            }
            if segment.hasSuffix(".dSYM") { return true }
        }
        return false
    }

    public struct Options: Sendable {
        public var allSlices = false
        public var keepWatch = false
        public var skipAppex = false
        public var onProgress: (@Sendable (Progress) -> Void)?

        public init() {}
    }

    /// Decrypts `src` into a new IPA at `dst`.
    ///
    /// Binaries with a SINF/SUPF are decrypted; entries listed by
    /// `isExcluded` are dropped. An encrypted binary without license records
    /// is left as-is and reported in `skipped`, so a partial IPA still comes
    /// out instead of failing the whole job.
    public static func decrypt(
        source srcURL: URL,
        destination dstURL: URL,
        credentials: Credentials,
        options: Options = Options()
    ) throws -> Summary {
        guard credentials.standard.count == FairPlay.credentialSize,
              credentials.arcade == nil || credentials.arcade!.count == FairPlay.credentialSize else {
            throw IPAFetcherError.badCredential("credential must contain exactly 16 bytes")
        }

        let reader = try ZipReader(source: FileByteSource(url: srcURL))
        let names = Set(reader.entries.map(\.name))
        guard names.count == reader.entries.count else {
            throw IPAFetcherError.archive("input ZIP has duplicate member names")
        }

        let plan = try planEntries(names)

        let writer = try ZipWriter(url: dstURL)
        var replacements: [String: (url: URL, dosTime: UInt16, dosDate: UInt16)] = [:]
        var summary = Summary(binaries: 0, pages: 0, skipped: [])
        defer {
            for r in replacements.values { try? FileManager.default.removeItem(at: r.url) }
        }

        let workDir = FileManager.default.temporaryDirectory.appendingPathComponent("ipafetcher-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: workDir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: workDir) }

        for (step, entry) in plan.enumerated() {
            if options.skipAppex, entry.binaryPath.contains(".appex/") { continue }
            if !options.keepWatch, entry.binaryPath.contains("/Watch/") { continue }

            guard let binaryEntry = reader.entry(named: entry.binaryPath) else { continue }
            let source = try reader.read(binaryEntry)
            guard MachO.isMagic(source),
                  let _ = try? MachO.encryptionInfos(in: source, allSlices: options.allSlices) else {
                continue
            }

            var sinfPath = entry.sinfPath
            if !names.contains(sinfPath) {
                guard let fallback = enclosingAppSinf(names, bundle: entry.bundle) else {
                    throw IPAFetcherError.archive("page-key file lacks binary/SINF: \(entry.supfPath)")
                }
                sinfPath = fallback
            }
            let sinf = try reader.read(named: sinfPath)
            let supf = try reader.read(named: entry.supfPath)

            var credential = credentials.standard
            if SINF.isArcade(sinf) {
                guard let arcade = credentials.arcade else {
                    throw IPAFetcherError.badCredential("this Apple Arcade app needs the account's Arcade credential")
                }
                credential = arcade
            }

            let result: FairPlay.BinaryResult
            do {
                result = try FairPlay.decryptBinary(
                    source: source, sinf: sinf, supf: supf,
                    credential: credential, allSlices: options.allSlices)
            } catch IPAFetcherError.notEncrypted {
                continue
            } catch {
                throw IPAFetcherError.archive("\(entry.binaryPath): \(error.localizedDescription)")
            }

            let outURL = workDir.appendingPathComponent("bin-\(step)")
            try result.data.write(to: outURL)
            replacements[entry.binaryPath] = (outURL, binaryEntry.dosTime, binaryEntry.dosDate)
            summary.binaries += 1
            summary.pages += result.pages
            options.onProgress?(Progress(step: step + 1, total: plan.count, binary: entry.binaryPath, pages: result.pages))
        }

        guard !replacements.isEmpty else {
            throw IPAFetcherError.notEncrypted("no encrypted binaries with supported SINF/SUPF/SUPP")
        }

        // Assembly: replacements first, then every untouched entry verbatim.
        for (name, replacement) in replacements.sorted(by: { $0.key < $1.key }) {
            try writer.addEntry(name: name, tempURL: replacement.url,
                                dosTime: replacement.dosTime, dosDate: replacement.dosDate)
        }
        var written = Set(replacements.keys)
        for entry in reader.entries where !written.contains(entry.name) {
            if isExcluded(entry.name, keepWatch: options.keepWatch) { continue }
            try writer.copyVerbatim(entry, from: reader)
            written.insert(entry.name)
        }
        try writer.finish()
        return summary
    }
}

extension String {
    func count(of character: Character) -> Int {
        reduce(0) { $1 == character ? $0 + 1 : $0 }
    }
}
