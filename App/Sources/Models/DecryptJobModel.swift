import Foundation
import IPAFetcherCore
import SwiftUI
import UIKit

/// Runs one decrypt job off the main actor and publishes progress.
@MainActor
public final class DecryptJobModel: ObservableObject {
    public enum State: Equatable {
        case idle
        case running(String)
        case done(String)
        case failed(String)
    }

    @Published public private(set) var state: State = .idle
    @Published public private(set) var fraction: Double = 0
    @Published public private(set) var outputURL: URL?

    private var task: Task<Void, Never>?

    public init() {}

    public func start(input: URL, credentialAccount: String, allSlices: Bool, keepWatch: Bool) {
        guard task == nil else { return }
        state = .running("Đang đọc IPA…")
        fraction = 0
        outputURL = nil
        let background = BackgroundTask()

        task = Task {
            defer {
                background.end()
                task = nil
            }

            do {
                guard let credential = CredentialStore.load(account: credentialAccount) else {
                    throw IPAFetcherError.badCredential("no credential saved for \(credentialAccount)")
                }
                let out = Self.outputURL(for: input)
                let progress: @Sendable (IPADecryptor.Progress) -> Void = { p in
                    Task { @MainActor [weak self] in
                        guard let self else { return }
                        self.fraction = Double(p.step) / Double(max(p.total, 1))
                        self.state = .running("Đang giải mã \(p.binary) (\(p.pages) trang)")
                    }
                }

                var options = IPADecryptor.Options()
                options.allSlices = allSlices
                options.keepWatch = keepWatch
                options.onProgress = progress

                let scoped = input.startAccessingSecurityScopedResource()
                let summary = try await Task.detached(priority: .userInitiated) { () throws -> IPADecryptor.Summary in
                    defer { if scoped { input.stopAccessingSecurityScopedResource() } }
                    return try IPADecryptor.decrypt(source: input, destination: out,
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
            } catch {
                state = .failed(error.localizedDescription)
            }
        }
    }

    public func cancel() {
        task?.cancel()
    }

    static func outputURL(for input: URL) -> URL {
        let docs = FileManager.default.urls(for: .documentDirectory, in: .userDomainMask)[0]
        return docs.appendingPathComponent(input.deletingPathExtension().lastPathComponent + ".decrypted.ipa")
    }
}

/// Keeps the process alive while an export runs in the background.
struct BackgroundTask: Sendable {
    private let id: UIBackgroundTaskIdentifier

    @MainActor
    init(name: String = "decrypt") {
        id = UIApplication.shared.beginBackgroundTask(withName: name)
    }

    @MainActor
    func end() {
        if id != .invalid {
            UIApplication.shared.endBackgroundTask(id)
        }
    }
}
