import Foundation
import IPAFetcherCore
import SwiftUI
import UIKit

/// Runs an IPA preparation job (optional store download, then optional
/// decrypt) off the main actor and publishes progress.
@MainActor
final class IPAJobModel: ObservableObject {
    enum State: Equatable {
        case idle
        case running(String)
        case done(String)
        case failed(String)
    }

    struct Request {
        var app: StoreClient.App?
        var session: StoreClient.Session?
        var guid: String
        var externalVersionID: String?
        var decrypt: Bool
        var credentialAccount: String
        var allSlices = false
        var keepWatch = false
        /// Already-downloaded IPA to decrypt instead of downloading.
        var localIPA: URL?
    }

    @Published private(set) var state: State = .idle
    @Published private(set) var fraction: Double = 0
    @Published private(set) var outputURL: URL?

    private var task: Task<Void, Never>?

    var isRunning: Bool { task != nil }

    func start(_ request: Request) {
        guard task == nil else { return }
        state = .running("Bắt đầu…")
        fraction = 0
        outputURL = nil
        let background = BackgroundTask()
        let client = StoreClient()

        task = Task {
            defer {
                task = nil
                background.end()
            }
            do {
                var ipa: URL
                if let local = request.localIPA {
                    state = .running("Đang sao chép IPA vào thư mục Import…")
                    ipa = try await Task.detached(priority: .userInitiated) {
                        try ImportExportStore.stage(local)
                    }.value
                } else {
                    guard let app = request.app, let session = request.session else {
                        throw IPAFetcherError.store("chưa đăng nhập")
                    }
                    state = .running("Đang lấy license…")
                    try await client.purchase(app, session: session, guid: request.guid)
                    state = .running("Đang tải \(app.name)…")
                    let result = try await client.download(
                        app, session: session, guid: request.guid, directory: ImportExportStore.importDirectory,
                        externalVersionID: request.externalVersionID) { bytes in
                        Task { @MainActor [weak self] in
                            self?.state = .running("Đã tải \(ByteCountFormatter.string(fromByteCount: bytes, countStyle: .file))")
                        }
                    }
                    state = .running("Đang đóng gói IPA…")
                    let summary = try await Task.detached(priority: .userInitiated) {
                        try IPAPackager.finalize(ipa: result.ipaURL, appleID: session.email,
                                                metadata: result.metadata, sinfs: result.sinfs)
                    }.value
                    ipa = result.ipaURL
                    if summary.sinfPaths.isEmpty {
                        state = .running("Tải xong (không có SINF; không thể giải mã)")
                    }
                }

                if request.decrypt {
                    guard let credential = CredentialStore.load(account: request.credentialAccount) else {
                        throw IPAFetcherError.badCredential("chưa có credential cho \(request.credentialAccount)")
                    }
                    let out = Self.outputURL(for: ipa)
                    var options = IPADecryptor.Options()
                    options.allSlices = request.allSlices
                    options.keepWatch = request.keepWatch
                    options.onProgress = { p in
                        Task { @MainActor [weak self] in
                            self?.fraction = Double(p.step) / Double(max(p.total, 1))
                            self?.state = .running("Đang giải mã \(p.binary) (\(p.pages) trang)")
                        }
                    }
                    state = .running("Đang giải mã…")
                    let summary = try await Task.detached(priority: .userInitiated) { () throws -> IPADecryptor.Summary in
                        try IPADecryptor.decrypt(source: ipa, destination: out,
                                                credentials: .init(standard: credential), options: options)
                    }.value
                    let verify = try await Task.detached { () throws -> IPAInspector.VerifyResult in
                        try IPAInspector.verify(ipa: out)
                    }.value
                    guard verify.ok else {
                        throw IPAFetcherError.archive("verify failed: still encrypted \(verify.stillEncrypted)")
                    }
                    fraction = 1
                    outputURL = out
                    state = .done("Xong: \(out.lastPathComponent) (\(summary.binaries) binary, \(summary.pages) trang)")
                } else {
                    fraction = 1
                    outputURL = ipa
                    state = .done("Xong: \(ipa.lastPathComponent)")
                }
            } catch {
                state = .failed(error.localizedDescription)
            }
        }
    }

    func cancel() {
        task?.cancel()
    }

    /// Decrypted output goes to the Export folder.
    static func outputURL(for input: URL) -> URL {
        ImportExportStore.exportDirectory
            .appendingPathComponent(input.deletingPathExtension().lastPathComponent + ".decrypted.ipa")
    }
}

/// Keeps the process alive while a job runs in the background.
struct BackgroundTask: Sendable {
    private let id: UIBackgroundTaskIdentifier

    @MainActor
    init(name: String = "ipa-job") {
        id = UIApplication.shared.beginBackgroundTask(withName: name)
    }

    @MainActor
    func end() {
        if id != .invalid {
            UIApplication.shared.endBackgroundTask(id)
        }
    }
}
