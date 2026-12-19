import IPAFetcherCore
import SwiftUI
import UniformTypeIdentifiers

/// Decrypt tab: import an IPA (from Files/iCloud Drive) and a credential,
/// then decrypt.
struct DecryptView: View {
    @StateObject private var job = IPAJobModel()
    /// One importer drives both pickers: two `.fileImporter` modifiers on the
    /// same view conflict and the second one never presents.
    private enum ImportKind { case ipa, credential }
    @State private var importing: ImportKind?
    @State private var exporting = false
    @State private var credentialAccount = ""
    @State private var credentialError: String?
    @State private var allSlices = false
    @State private var keepWatch = false
    @State private var availableAccounts: [String] = []

    var body: some View {
        // Captured now: the presentation binding clears `importing` when the
        // picker closes, before the result callback runs.
        let kind = importing
        return NavigationStack {
            Form {
                Section("Credential (credential.bin)") {
                    if availableAccounts.isEmpty {
                        Text("Chưa có credential. Nhập file credential.bin (16 byte) tạo bằng `ipadecrypt bootstrap`.")
                            .font(.footnote)
                            .foregroundStyle(.secondary)
                    } else {
                        Picker("Tài khoản", selection: $credentialAccount) {
                            ForEach(availableAccounts, id: \.self) { Text($0).tag($0) }
                        }
                    }
                    Button("Nhập credential.bin") { importing = .credential }
                    if let credentialError {
                        Text(credentialError).font(.footnote).foregroundStyle(.red)
                    }
                }

                Section("Giải mã IPA") {
                    Text("IPA có thể lấy từ Files hoặc iCloud Drive (trình duyệt file hiện cả hai). File được sao chép vào thư mục Import trước khi giải mã.")
                        .font(.footnote)
                        .foregroundStyle(.secondary)
                    Button("Chọn file IPA") { importing = .ipa }
                    Toggle("Giải mã tất cả slice (arm64 + arm64e)", isOn: $allSlices)
                    Toggle("Giữ Watch app", isOn: $keepWatch)
                }

                FolderBrowser()

                Section("Trạng thái") {
                    switch job.state {
                    case .idle:
                        Text("Chưa chạy").foregroundStyle(.secondary)
                    case .running(let message):
                        VStack(alignment: .leading, spacing: 8) {
                            ProgressView(value: job.fraction)
                            Text(message).font(.footnote)
                            Button("Huỷ", role: .destructive) { job.cancel() }
                        }
                    case .done(let message):
                        Text(message).foregroundStyle(.green)
                        Button("Chia sẻ file IPA đã giải mã") { exporting = true }
                    case .failed(let message):
                        Text(message).foregroundStyle(.red)
                    }
                }
            }
            .navigationTitle("Giải mã")
            .onAppear(perform: reloadAccounts)
            .fileImporter(isPresented: Binding(
                get: { importing != nil },
                set: { if !$0 { importing = nil } }
            ), allowedContentTypes: kind == .ipa
                ? [UTType(filenameExtension: "ipa") ?? .data]
                : [.data, .content]) { result in
                switch kind {
                case .ipa: handleIPA(result)
                case .credential: handleCredential(result)
                case nil: break
                }
            }
            .sheet(isPresented: $exporting) {
                if let url = job.outputURL { ShareSheet(items: [url]) }
            }
        }
    }

    private func handleIPA(_ result: Result<URL, Error>) {
        if case .success(let url) = result {
            job.start(.init(app: nil, session: nil, guid: "", externalVersionID: nil,
                            decrypt: true, credentialAccount: credentialAccount,
                            allSlices: allSlices, keepWatch: keepWatch, localIPA: url))
        }
    }

    private func handleCredential(_ result: Result<URL, Error>) {
        do {
            let url = try result.get()
            let scoped = url.startAccessingSecurityScopedResource()
            defer { if scoped { url.stopAccessingSecurityScopedResource() } }
            let data = try Data(contentsOf: url)
            let account = url.deletingPathExtension().lastPathComponent
            try CredentialStore.save(data, account: account)
            availableAccounts = CredentialStore.accounts()
            credentialAccount = account
            credentialError = nil
        } catch {
            credentialError = error.localizedDescription
        }
    }

    private func reloadAccounts() {
        availableAccounts = CredentialStore.accounts()
        if !availableAccounts.contains(credentialAccount) {
            credentialAccount = availableAccounts.first ?? ""
        }
    }
}
