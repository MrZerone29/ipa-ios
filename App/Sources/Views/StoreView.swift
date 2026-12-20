import IPAFetcherCore
import SwiftUI

/// App Store tab: sign in, search for an app, browse its version history and
/// download (optionally decrypting) the latest or a specific version.
struct StoreView: View {
    @State private var email = ""
    @State private var password = ""
    @State private var authCode = ""
    @State private var needs2FA = false
    @State private var session: StoreClient.Session?
    @State private var guid = ""
    @State private var searchTerm = ""
    @State private var results: [StoreClient.App] = []
    @State private var selected: StoreClient.App?
    @State private var versions: StoreClient.Versions?
    @State private var chosenVersion: String?
    @State private var decryptAfterDownload = true
    @State private var allSlices = false
    @State private var keepWatch = false
    @State private var status: String?
    @State private var error: String?
    @State private var availableAccounts: [String] = []
    @State private var credentialAccount = ""
    @State private var licenseInput = ""
    @State private var licenseInfo: String?

    @StateObject private var job = IPAJobModel()
    @State private var exporting = false

    private let client = StoreClient()

    var body: some View {
        NavigationStack {
            Form {
                accountSection
                if session != nil {
                    searchSection
                    licenseSection
                    if let selected {
                        versionsSection(selected)
                    }
                }
                optionsSection
                FolderBrowser()
                statusSection
            }
            .navigationTitle("App Store")
            .onAppear(perform: reload)
            .sheet(isPresented: $exporting) {
                if let url = job.outputURL { ShareSheet(items: [url]) }
            }
        }
    }

    // MARK: - Sections

    private var accountSection: some View {
        Section("Tài khoản Apple") {
            if let session {
                LabeledContent("Đăng nhập", value: session.email)
                Button("Đăng xuất", role: .destructive) {
                    CredentialStore.deleteSession(email: session.email)
                    self.session = nil
                    versions = nil
                    chosenVersion = nil
                }
            } else {
                TextField("Apple ID", text: $email)
                    .textInputAutocapitalization(.never)
                    .keyboardType(.emailAddress)
                SecureField("Mật khẩu", text: $password)
                if needs2FA {
                    TextField("Mã 2FA (6 số)", text: $authCode)
                        .keyboardType(.numberPad)
                }
                Button(needs2FA ? "Xác minh 2FA" : "Đăng nhập") { login() }
                Text("Apple thường từ chối đăng nhập từ app không dùng SAP (một phần giao thức của Apple). Khi đó hãy tải IPA bằng ipatool trên máy tính rồi dùng tab Giải mã.")
                    .font(.footnote)
                    .foregroundStyle(.secondary)
            }
        }
    }

    private var searchSection: some View {
        Section("Tìm app") {
            HStack {
                TextField("Tên hoặc bundle ID", text: $searchTerm)
                    .onSubmit(search)
                Button("Tìm") { search() }
            }
            ForEach(results, id: \.id) { app in
                Button {
                    selected = app
                    versions = nil
                    chosenVersion = nil
                    loadVersions(app)
                } label: {
                    VStack(alignment: .leading) {
                        Text(app.name)
                        Text("\(app.bundleID) · id \(app.id)")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    }
                }
            }
        }
    }

    private var licenseSection: some View {
        Section("Lấy license") {
            TextField("URL App Store, id hoặc bundle ID", text: $licenseInput)
                .textInputAutocapitalization(.never)
                .autocorrectionDisabled()
                .onSubmit(acquireLicense)
            Button("Lấy license") { acquireLicense() }
                .disabled(licenseInput.trimmingCharacters(in: .whitespaces).isEmpty)
            if let licenseInfo {
                Text(licenseInfo).font(.footnote).foregroundStyle(.secondary)
            }
        }
    }

    private func versionsSection(_ app: StoreClient.App) -> some View {
        Section("Phiên bản · \(app.name)") {
            if let versions {
                Picker("Phiên bản", selection: $chosenVersion) {
                    Text("Mới nhất (\(versions.latest))").tag(String?.none)
                    ForEach(versions.all, id: \.self) { v in
                        Text(v).tag(String?.some(v))
                    }
                }
                Text("\(versions.all.count) phiên bản trong lịch sử")
                    .font(.footnote)
                    .foregroundStyle(.secondary)
            } else {
                Text("Đang lấy lịch sử…").foregroundStyle(.secondary)
            }
            Button("Tải \(chosenVersion == nil ? "bản mới nhất" : "phiên bản \(chosenVersion!)")") {
                download(app)
            }
            .disabled(job.isRunning || versions == nil)
        }
    }

    private var optionsSection: some View {
        Section("Tuỳ chọn") {
            Toggle("Giải mã sau khi tải", isOn: $decryptAfterDownload)
            if decryptAfterDownload {
                if availableAccounts.isEmpty {
                    Text("Chưa có credential. Nhập credential.bin ở tab Giải mã.")
                        .font(.footnote)
                        .foregroundStyle(.secondary)
                } else {
                    Picker("Credential", selection: $credentialAccount) {
                        ForEach(availableAccounts, id: \.self) { Text($0).tag($0) }
                    }
                }
                Toggle("Giải mã tất cả slice (arm64 + arm64e)", isOn: $allSlices)
                Toggle("Giữ Watch app", isOn: $keepWatch)
            }
        }
    }

    private var statusSection: some View {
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
                Button("Chia sẻ file") { exporting = true }
            case .failed(let message):
                Text(message).foregroundStyle(.red)
            }
            if let status { Text(status).font(.footnote) }
            if let error { Text(error).font(.footnote).foregroundStyle(.red) }
        }
    }

    // MARK: - Actions

    private func reload() {
        availableAccounts = CredentialStore.accounts()
        if !availableAccounts.contains(credentialAccount) {
            credentialAccount = availableAccounts.first ?? ""
        }
        guid = CredentialStore.loadGUID() ?? {
            let g = StoreClient.generateGUID()
            CredentialStore.saveGUID(g)
            return g
        }()
        if session == nil, let saved = CredentialStore.firstSession() {
            session = saved
            email = saved.email
        }
    }

    private func login() {
        error = nil
        status = "Đang đăng nhập…"
        let code = needs2FA ? authCode : nil
        Task {
            do {
                let outcome = try await client.login(
                    email: email, password: password, guid: guid, authCode: code)
                switch outcome {
                case .signedIn(let new):
                    try CredentialStore.saveSession(new)
                    session = new
                    status = nil
                    needs2FA = false
                    password = ""
                    authCode = ""
                case .needsTwoFactorAuthentication:
                    needs2FA = true
                    status = "Apple yêu cầu mã 2FA gửi tới thiết bị tin cậy."
                }
            } catch {
                status = nil
                self.error = error.localizedDescription
            }
        }
    }

    private func search() {
        guard !searchTerm.isEmpty else { return }
        error = nil
        Task {
            do {
                let country = "vn"
                if searchTerm.contains(".") {
                    results = [try await client.lookup(bundleID: searchTerm, country: country)]
                } else {
                    results = try await client.search(term: searchTerm, country: country)
                }
            } catch {
                self.error = error.localizedDescription
            }
        }
    }

    private func loadVersions(_ app: StoreClient.App) {
        guard let session else { return }
        Task {
            do {
                versions = try await client.versions(app, session: session, guid: guid)
            } catch {
                self.error = error.localizedDescription
            }
        }
    }

    private func acquireLicense() {
        guard let session else { return }
        error = nil
        licenseInfo = "Đang tra app và lấy license…"
        Task {
            do {
                let (app, outcome) = try await client.license(
                    for: licenseInput, session: session, guid: guid, country: "vn")
                let state = outcome == .acquired ? "đã lấy license" : "đã có license từ trước"
                licenseInfo = "\(app.name) (\(app.bundleID), id \(app.id)): \(state)"
                selected = app
                versions = nil
                chosenVersion = nil
                loadVersions(app)
            } catch {
                licenseInfo = nil
                self.error = error.localizedDescription
            }
        }
    }

    private func download(_ app: StoreClient.App) {
        guard let session else { return }
        exporting = false
        job.start(.init(app: app, session: session, guid: guid,
                        externalVersionID: chosenVersion, decrypt: decryptAfterDownload,
                        credentialAccount: credentialAccount,
                        allSlices: allSlices, keepWatch: keepWatch))
    }
}
