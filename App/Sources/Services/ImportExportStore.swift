import Foundation

/// Import/Export folders in the app's Documents directory (visible in Files).
///
/// Picked files are copied into `Import` before a job runs: the security
/// scope of a picker URL can be revoked mid-job, and store downloads land
/// there too. Decrypted IPAs are written to `Export`.
public enum ImportExportStore {
    public static var importDirectory: URL { directory(named: "Import") }
    public static var exportDirectory: URL { directory(named: "Export") }

    /// Copies a picked file into the Import folder through its security
    /// scope and returns the stable local copy.
    public static func stage(_ url: URL) throws -> URL {
        let scoped = url.startAccessingSecurityScopedResource()
        defer { if scoped { url.stopAccessingSecurityScopedResource() } }
        let destination = uniqueDestination(for: url.lastPathComponent, in: importDirectory)
        try FileManager.default.copyItem(at: url, to: destination)
        return destination
    }

    static func uniqueDestination(for name: String, in directory: URL) -> URL {
        let base = (name as NSString).deletingPathExtension
        let ext = (name as NSString).pathExtension
        let suffix = ext.isEmpty ? "" : ".\(ext)"
        var candidate = directory.appendingPathComponent(name)
        var n = 2
        while FileManager.default.fileExists(atPath: candidate.path) {
            candidate = directory.appendingPathComponent("\(base)-\(n)\(suffix)")
            n += 1
        }
        return candidate
    }

    private static func directory(named name: String) -> URL {
        let docs = FileManager.default.urls(for: .documentDirectory, in: .userDomainMask)[0]
        let url = docs.appendingPathComponent(name, isDirectory: true)
        try? FileManager.default.createDirectory(at: url, withIntermediateDirectories: true)
        return url
    }
}
