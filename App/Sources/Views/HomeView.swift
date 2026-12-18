import IPAFetcherCore
import SwiftUI
import UniformTypeIdentifiers

struct HomeView: View {
    private func reloadAccounts() {
        Task { @MainActor in
            availableAccounts = CredentialStore.accounts()
            if !availableAccounts.contains(credentialAccount) {
                credentialAccount = availableAccounts.first ?? ""
            }
        }
    }

    @StateObject private var job = DecryptJobModel()
    @State private var pickingIPA = false
    @State private var pickingCredential = false
    @State private var exporting = false
    @State private var credentialAccount = ""
    @State private var credentialError: String?
    @State private var allSlices = false
    @State private var keepWatch = false
    @State private var availableAccounts: [String] = []

    var body: some View {
        NavigationStack {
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
                    Button("Nhập credential.bin") { pickingCredential = true }
                    if let credentialError {
                        Text(credentialError).font(.footnote).foregroundStyle(.red)
                    }
                }

                Section("Giải mã IPA") {
                    Button("Chọn file IPA") { pickingIPA = true }
                    Toggle("Giải mã tất cả slice (arm64 + arm64e)", isOn: $allSlices)
                    Toggle("Giữ Watch app", isOn: $keepWatch)
                }

                Section("Trạng thái") {
                    switch job.state {
                    case .idle:
                        Text("Chưa chạy").foregroundStyle(.secondary)
                    case .running(let message):
                        VStack(alignment: .leading, spacing: 8) {
                            ProgressView(value: job.fraction)
                            Text(message).font(.footnote)
                        }
                    case .done(let message):
                        Text(message).foregroundStyle(.green)
                        Button("Chia sẻ file IPA đã giải mã") { exporting = true }
                    case .failed(let message):
                        Text(message).foregroundStyle(.red)
                    }
                }
            }
            .navigationTitle("IPAFetcher")
            .onAppear(perform: reloadAccounts)
            .fileImporter(isPresented: $pickingCredential, allowedContentTypes: [.data]) { result in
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
            .fileImporter(isPresented: $pickingIPA, allowedContentTypes: [UTType(filenameExtension: "ipa") ?? .data]) { result in
                if case .success(let url) = result {
                    job.start(input: url, credentialAccount: credentialAccount,
                              allSlices: allSlices, keepWatch: keepWatch)
                }
            }
            .sheet(isPresented: $exporting) {
                if let url = job.outputURL {
                    ShareSheet(items: [url])
                }
            }
        }
    }
}

/// UIActivityViewController wrapper for the share sheet.
struct ShareSheet: UIViewControllerRepresentable {
    let items: [Any]

    func makeUIViewController(context: Context) -> UIActivityViewController {
        UIActivityViewController(activityItems: items, applicationActivities: nil)
    }

    func updateUIViewController(_ controller: UIActivityViewController, context: Context) {}
}
