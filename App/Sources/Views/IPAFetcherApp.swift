import SwiftUI

@main
struct IPAFetcherApp: App {
    var body: some Scene {
        WindowGroup {
            TabView {
                StoreView()
                    .tabItem { Label("App Store", systemImage: "arrow.down.app") }
                DecryptView()
                    .tabItem { Label("Giải mã", systemImage: "lock.open") }
            }
        }
    }
}
