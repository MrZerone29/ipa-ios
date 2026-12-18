import Foundation

/// Post-decryption checks on an output IPA.
public enum IPAInspector {
    public struct VerifyResult: Sendable {
        public var scanned = 0
        public var stillEncrypted: [String] = []
        public var allZeroCrypt: [String] = []
        public var skipped: [String] = []

        public var ok: Bool { stillEncrypted.isEmpty && allZeroCrypt.isEmpty }
    }

    /// Scans every Mach-O in the payload and asserts `cryptid == 0`, and that
    /// a cleared crypt region is not entirely zeros (a sign that the region
    /// was zero-filled rather than decrypted).
    public static func verify(ipa url: URL, skipAppex: Bool = false) throws -> VerifyResult {
        let reader = try ZipReader(source: FileByteSource(url: url))
        var result = VerifyResult()

        for entry in reader.entries {
            guard entry.name.hasPrefix("Payload/"), !entry.isDirectory else { continue }
            if skipAppex, entry.name.contains(".appex/") { continue }

            let data = try reader.read(entry)
            guard MachO.isMagic(data) else { continue }
            result.scanned += 1

            do {
                if try MachO.hasCryptid(data) {
                    result.stillEncrypted.append(entry.name)
                    continue
                }
            } catch {
                result.skipped.append(entry.name)
                continue
            }

            if cryptRegionIsZero(data) {
                result.allZeroCrypt.append(entry.name)
            }
        }
        return result
    }

    /// True when a slice declares a non-empty encrypted region that is all
    /// zeros (only meaningful once cryptid has been cleared).
    static func cryptRegionIsZero(_ data: Data) -> Bool {
        guard let infos = try? MachO.allEncryptionCommands(in: data) else { return false }
        for info in infos where info.cryptSize > 0 && info.cryptid == 0 {
            let start = info.base + info.cryptOff
            guard start + info.cryptSize <= data.count else { return false }
            let region = data[(data.startIndex + start)..<(data.startIndex + start + info.cryptSize)]
            if !region.allSatisfy({ $0 == 0 }) { return false }
        }
        return true
    }

    public struct AppInfo: Sendable {
        public var bundleID: String
        public var name: String?
        public var version: String?
        public var minimumOS: String?
    }

    /// Reads BundleID/name/version from `Payload/<Name>.app/Info.plist`.
    public static func appInfo(ipa url: URL) throws -> AppInfo {
        let reader = try ZipReader(source: FileByteSource(url: url))
        for entry in reader.entries {
            let parts = entry.name.split(separator: "/").map(String.init)
            guard parts.count == 3, parts[0] == "Payload", parts[1].hasSuffix(".app"), parts[2] == "Info.plist" else {
                continue
            }
            let data = try reader.read(entry)
            let plist = try PropertyListSerialization.propertyList(from: data, format: nil)
            guard let dict = plist as? [String: Any], let bundleID = dict["CFBundleIdentifier"] as? String else {
                throw IPAFetcherError.malformed("missing CFBundleIdentifier in Info.plist")
            }
            let version = (dict["CFBundleShortVersionString"] as? String) ?? (dict["CFBundleVersion"] as? String)
            return AppInfo(bundleID: bundleID, name: dict["CFBundleName"] as? String,
                           version: version, minimumOS: dict["MinimumOSVersion"] as? String)
        }
        throw IPAFetcherError.archive("no Payload/*.app/Info.plist in \(url.lastPathComponent)")
    }
}
