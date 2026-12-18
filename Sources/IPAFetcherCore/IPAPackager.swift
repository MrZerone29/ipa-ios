import Foundation

/// Finishes a store download into a standard IPA, as ipatool does after
/// downloading: writes `iTunesMetadata.plist` and the SINF records the store
/// returned into the app bundle, so the package is complete and decryptable.
public enum IPAPackager {
    public struct Summary: Sendable {
        public var metadataWritten: Bool
        public var sinfPaths: [String]
    }

    /// Rewrites `ipa` in place.
    ///
    /// - Parameters:
    ///   - appleID: account email stored in `iTunesMetadata.plist`.
    ///   - metadata: the `metadata` dictionary from the download response.
    ///   - sinfs: the SINF records from the download response, in order.
    public static func finalize(ipa: URL, appleID: String,
                                metadata: [String: Any], sinfs: [StoreClient.Sinf]) throws -> Summary {
        let reader = try ZipReader(source: FileByteSource(url: ipa))
        let entries = reader.entries

        var metadata = metadata
        metadata["apple-id"] = appleID
        metadata["userName"] = appleID
        let metadataData = try PropertyListSerialization.data(fromPropertyList: metadata,
                                                             format: .xml, options: 0)

        let bundleName = try bundleName(entries)
        let manifest = try manifestSinfPaths(reader, entries: entries)
        let sinfPaths = try sinfTargets(reader, entries: entries, bundleName: bundleName,
                                       manifest: manifest, sinfs: sinfs)

        let temp = ipa.deletingLastPathComponent()
            .appendingPathComponent(".\(ipa.lastPathComponent).packaging")
        try? FileManager.default.removeItem(at: temp)
        let writer = try ZipWriter(url: temp)
        do {
            // Replaced members are skipped while copying so the archive keeps
            // unique names (downloaded IPAs may already carry some of them).
            let replaced = Set(["iTunesMetadata.plist"] + sinfPaths.map(\.0))
            for entry in entries where !replaced.contains(entry.name) {
                try writer.copyVerbatim(entry, from: reader)
            }

            let scratch = FileManager.default.temporaryDirectory
            func add(_ name: String, _ data: Data) throws {
                let url = scratch.appendingPathComponent(UUID().uuidString)
                try data.write(to: url)
                defer { try? FileManager.default.removeItem(at: url) }
                try writer.addEntry(name: name, tempURL: url, dosTime: 0, dosDate: 0x21)
            }

            try add("iTunesMetadata.plist", metadataData)
            for (path, data) in sinfPaths {
                try add(path, data)
            }
            try writer.finish()
        } catch {
            try? FileManager.default.removeItem(at: temp)
            throw error
        }

        try FileManager.default.removeItem(at: ipa)
        try FileManager.default.moveItem(at: temp, to: ipa)
        return Summary(metadataWritten: true, sinfPaths: sinfPaths.map(\.0))
    }

    static func bundleName(_ entries: [ZipEntry]) throws -> String {
        for entry in entries where entry.name.hasPrefix("Payload/") && entry.name.hasSuffix(".app/Info.plist") {
            let components = entry.name.split(separator: "/")
            if components.count == 3 {
                return String(components[1].dropLast(4)) // drop ".app"
            }
        }
        throw IPAFetcherError.archive("no Payload/<name>.app/Info.plist in IPA")
    }

    static func manifestSinfPaths(_ reader: ZipReader, entries: [ZipEntry]) throws -> [String]? {
        guard let entry = entries.first(where: {
            $0.name.hasPrefix("Payload/") && $0.name.hasSuffix(".app/SC_Info/Manifest.plist")
        }) else { return nil }
        let data = try reader.read(entry)
        let plist = try PropertyListSerialization.propertyList(from: data, format: nil)
        guard let dict = plist as? [String: Any] else { return nil }
        return dict["SinfPaths"] as? [String]
    }

    /// Pairs each SINF with the path it belongs at, mirroring ipatool:
    /// Manifest `SinfPaths` are used in order when present, otherwise all
    /// SINFs go to `SC_Info/<CFBundleExecutable>.sinf`.
    static func sinfTargets(_ reader: ZipReader, entries: [ZipEntry], bundleName: String,
                            manifest: [String]?, sinfs: [StoreClient.Sinf]) throws -> [(String, Data)] {
        guard !sinfs.isEmpty else { return [] }

        if let manifest, !manifest.isEmpty {
            return zip(sinfs, manifest).map { sinf, path in
                ("Payload/\(bundleName).app/\(path)", sinf.data)
            }
        }

        let executable = try bundleExecutable(reader, entries: entries, bundleName: bundleName)
        return [("Payload/\(bundleName).app/SC_Info/\(executable).sinf", sinfs[0].data)]
    }

    static func bundleExecutable(_ reader: ZipReader, entries: [ZipEntry], bundleName: String) throws -> String {
        let name = "Payload/\(bundleName).app/Info.plist"
        guard let entry = entries.first(where: { $0.name == name }) else {
            throw IPAFetcherError.archive("missing \(name)")
        }
        let data = try reader.read(entry)
        let plist = try PropertyListSerialization.propertyList(from: data, format: nil)
        guard let dict = plist as? [String: Any],
              let executable = dict["CFBundleExecutable"] as? String else {
            throw IPAFetcherError.archive("Info.plist has no CFBundleExecutable")
        }
        return executable
    }
}
