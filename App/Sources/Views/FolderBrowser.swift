import SwiftUI

/// Lists the app's Import and Export folders (also visible in Files) with
/// share and delete actions for each file.
struct FolderBrowser: View {
    @State private var files: [Folder: [URL]] = [:]
    @State private var sharing: URL?
    @State private var exporting = false

    enum Folder: String, CaseIterable {
        case importFolder = "Import"
        case exportFolder = "Export"

        var url: URL {
            switch self {
            case .importFolder: return ImportExportStore.importDirectory
            case .exportFolder: return ImportExportStore.exportDirectory
            }
        }
    }

    var body: some View {
        Section("Thư mục Import / Export") {
            Text("Import: IPA nhập vào và IPA tải về. Export: IPA sau khi giải mã. Hai thư mục này cũng hiện trong app Files.")
                .font(.footnote)
                .foregroundStyle(.secondary)
            ForEach(Folder.allCases, id: \.self) { folder in
                DisclosureGroup("\(folder.rawValue) (\(files[folder]?.count ?? 0))") {
                    let items = files[folder] ?? []
                    if items.isEmpty {
                        Text("Trống").foregroundStyle(.secondary)
                    }
                    ForEach(items, id: \.self) { url in
                        HStack {
                            Text(url.lastPathComponent)
                                .lineLimit(1)
                                .truncationMode(.middle)
                            Spacer()
                            Button {
                                sharing = url
                                exporting = true
                            } label: {
                                Image(systemName: "square.and.arrow.up")
                            }
                            .buttonStyle(.borderless)
                            Button(role: .destructive) {
                                try? FileManager.default.removeItem(at: url)
                                reload()
                            } label: {
                                Image(systemName: "trash")
                            }
                            .buttonStyle(.borderless)
                        }
                    }
                }
            }
        }
        .onAppear(perform: reload)
        .sheet(isPresented: $exporting) {
            if let sharing { ShareSheet(items: [sharing]) }
        }
    }

    private func reload() {
        let fm = FileManager.default
        files = Dictionary(uniqueKeysWithValues: Folder.allCases.map { folder in
            let urls = (try? fm.contentsOfDirectory(at: folder.url, includingPropertiesForKeys: nil))?
                .sorted { $0.lastPathComponent < $1.lastPathComponent } ?? []
            return (folder, urls)
        })
    }
}
