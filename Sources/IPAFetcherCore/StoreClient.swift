import Foundation
#if canImport(FoundationNetworking)
import FoundationNetworking
#endif

/// Client for the private App Store endpoints used by ipatool: URL bag,
/// authentication (with redirects and 2FA), iTunes lookup/search, purchase,
/// `volumeStoreDownloadProduct` and version history.
///
/// Ported from majd/ipatool (MIT). Apple's authenticate endpoint for most
/// accounts expects an SAP-signed request that pure Swift on iOS cannot
/// produce, so `authenticate` sends the same request ipatool sends and
/// reports Apple's answer as a clear error when it is refused.
public struct StoreClient: Sendable {
    public let session: URLSession

    public init(session: URLSession = StoreClient.defaultSession()) {
        self.session = session
    }

    public static func defaultSession() -> URLSession {
        let config = URLSessionConfiguration.default
        config.httpCookieStorage = .shared
        config.httpShouldSetCookies = true
        config.timeoutIntervalForRequest = 60
        return URLSession(configuration: config)
    }

    public enum Constants {
        public static let userAgent = "Configurator/2.21 (Macintosh; OS X 27.0.1; 26A434) AppleWebKit/0625.2.5.11.6"
        static let initDomain = "init.itunes.apple.com"
        static let storeDomain = "buy.itunes.apple.com"
        static let authPath = "/WebObjects/MZFinance.woa/wa/authenticate"
        static let purchasePath = "/WebObjects/MZFinance.woa/wa/buyProduct"
        static let downloadPath = "/WebObjects/MZFinance.woa/wa/volumeStoreDownloadProduct"
        static let searchDomain = "itunes.apple.com"
        /// A default US storefront so requests are well-formed before the
        /// account's own storefront is known.
        public static let defaultStoreFront = "143441-1,29"
        static let pricingAppStore = "STDQ"
        static let maxLoginRedirects = 5
        /// Same as ipatool's maxAuthenticationRequestAttempts.
        static let maxAuthAttempts = 3
    }

    /// What a successful authentication returns; matches ipatool's `Account`.
    public struct Session: Codable, Sendable {
        public var email: String
        public var directoryServicesID: String
        public var passwordToken: String
        public var storeFront: String
        public var pod: String?

        public init(email: String, directoryServicesID: String, passwordToken: String,
                    storeFront: String = Constants.defaultStoreFront, pod: String? = nil) {
            self.email = email
            self.directoryServicesID = directoryServicesID
            self.passwordToken = passwordToken
            self.storeFront = storeFront
            self.pod = pod
        }
    }

    /// Result of a login attempt.
    public enum LoginOutcome: Sendable {
        case signedIn(Session)
        /// Apple asked for the 6-digit code from a trusted device.
        case needsTwoFactorAuthentication
    }

    public struct App: Sendable {
        public var id: Int64
        public var bundleID: String
        public var name: String
        public var price: Double
        public var version: String?

        public init(id: Int64, bundleID: String, name: String, price: Double = 0, version: String? = nil) {
            self.id = id
            self.bundleID = bundleID
            self.name = name
            self.price = price
            self.version = version
        }
    }

    /// How an app was addressed by the user: an App Store URL or numeric
    /// id, or a bundle id.
    public enum AppIdentifier: Equatable, Sendable {
        case id(Int64)
        case bundleID(String)
    }

    /// Result of asking the store for a license.
    public enum LicenseOutcome: Equatable, Sendable {
        /// The license was just acquired for the account.
        case acquired
        /// The account already owned the app (store failureType 5002).
        case alreadyOwned
    }

    /// Version history of an app, newest first.
    public struct Versions: Sendable {
        /// External version identifiers, newest first.
        public var all: [String]
        public var latest: String

        public init(all: [String], latest: String) {
            self.all = all
            self.latest = latest
        }
    }

    public struct DownloadResult: @unchecked Sendable {
        public var ipaURL: URL
        public var sinfs: [Sinf]
        public var metadata: [String: Any]
    }

    public struct Sinf: Sendable {
        public var id: Int64
        public var data: Data
    }

    // MARK: - GUID

    /// ipatool identifies the device with the machine's MAC address. iOS does
    /// not expose it, so the caller supplies a stable 12-hex-digit GUID
    /// (generated once and kept in the Keychain).
    public static func generateGUID() -> String {
        (0..<6).map { _ in String(format: "%02X", UInt8.random(in: 0...255)) }.joined()
    }

    // MARK: - Plist payloads

    static func plistPayload(_ dict: [String: Any]) throws -> Data {
        try PropertyListSerialization.data(fromPropertyList: dict, format: .xml, options: 0)
    }

    static func parsePlist(_ data: Data) throws -> [String: Any] {
        guard let dict = plistIfPresent(data) else {
            throw IPAFetcherError.store("unexpected response format")
        }
        return dict
    }

    static func plistIfPresent(_ data: Data) -> [String: Any]? {
        guard let value = try? PropertyListSerialization.propertyList(from: data, format: nil) else { return nil }
        return value as? [String: Any]
    }

    static func failureMessage(_ dict: [String: Any], fallback: String) -> String {
        let failure = dict["failureType"] as? String ?? ""
        let message = dict["customerMessage"] as? String ?? ""
        if failure.isEmpty && message.isEmpty { return fallback }
        return [failure, message].filter { !$0.isEmpty }.joined(separator: ": ")
    }

    // MARK: - URL bag

    /// Fetches the store URL bag (`init.itunes.apple.com/bag.xml?ix=6`).
    public func fetchBag(guid: String) async throws -> [String: Any] {
        var urlString = "https://\(Constants.initDomain)/bag.xml?ix=6"
        if !guid.isEmpty {
            let encoded = guid.addingPercentEncoding(withAllowedCharacters: .urlQueryAllowed) ?? guid
            urlString += "&guid=\(encoded)"
        }
        var request = URLRequest(url: URL(string: urlString)!)
        request.setValue("application/xml", forHTTPHeaderField: "Accept")
        let (data, _) = try await session.data(for: request)
        return try StoreClient.parsePlist(data)
    }

    /// Normalizes the bag's authentication endpoint the way ipatool and
    /// ipadecrypt do: the native endpoint keeps its path, the legacy
    /// MZFinance path only answers on the slashed form.
    static func normalizedAuthEndpoint(_ raw: String) -> URL? {
        guard let components = URLComponents(string: raw), let host = components.host,
              let scheme = components.scheme else { return nil }
        let lower = host.lowercased()
        var path = components.path
        if lower.hasSuffix("buy.itunes.apple.com") {
            path = Constants.authPath + "/"
        } else if lower == "auth.itunes.apple.com",
                  !["/auth/v1/native", "/auth/v1/native/fast"].contains(path) {
            path = "/auth/v1/native/fast"
        }
        // Built as a string: Linux Foundation ignores `path` set on a fresh
        // URLComponents when producing `url`.
        return URL(string: "\(scheme)://\(host)\(path)")
    }

    /// Parent authentication path to retry when Apple answers a redirect
    /// without Location: `/auth/v1/native/fast[/]` → `/auth/v1/native`.
    static func parentAuthEndpoint(_ endpoint: URL) -> URL? {
        guard var components = URLComponents(url: endpoint, resolvingAgainstBaseURL: false) else { return nil }
        var path = components.path
        while path.hasSuffix("/") { path.removeLast() }
        guard path == "/auth/v1/native/fast" else { return nil }
        components.path = "/auth/v1/native"
        components.query = nil
        return components.url
    }

    // MARK: - Authentication

    /// Signs in with an Apple ID.
    ///
    /// - Parameters:
    ///   - guid: stable 12-hex-digit device identifier.
    ///   - authCode: 6-digit 2FA code, appended to the password on retry.
    /// - Returns: `.signedIn` with a reusable session, or
    ///   `.needsTwoFactorAuthentication` when Apple asks for a code.
    public func login(email: String, password: String, guid: String,
                      authCode: String? = nil,
                      storeFront: String = Constants.defaultStoreFront) async throws -> LoginOutcome {
        var endpoint = try await authenticationEndpoint(guid: guid)
        var attempt = 1
        var redirects = 0
        var transient = 0
        let code = authCode

        while true {
            let payload = try StoreClient.plistPayload([
                "appleId": email,
                "attempt": String(attempt),
                "guid": guid,
                "password": password + (code?.replacingOccurrences(of: " ", with: "") ?? ""),
                "rmp": "0",
                "why": "signIn",
            ])
            var request = URLRequest(url: endpoint)
            request.httpMethod = "POST"
            request.httpBody = payload
            request.setValue("application/x-apple-plist", forHTTPHeaderField: "Content-Type")
            request.setValue(Constants.userAgent, forHTTPHeaderField: "User-Agent")
            request.setValue(storeFront, forHTTPHeaderField: "X-Apple-Store-Front")

            let (data, response) = try await noRedirectSession.data(for: request)
            let http = response as? HTTPURLResponse
            let status = http?.statusCode ?? 0

            // The store redirects to a pod host; replay the same POST there.
            if (300..<400).contains(status), status != 303 {
                guard let location = http?.value(forHTTPHeaderField: "location"),
                      let target = URL(string: location, relativeTo: endpoint)?.absoluteURL else {
                    // Measured on auth.itunes.apple.com: POST /auth/v1/native/fast
                    // answers 301 without Location, while /auth/v1/native answers
                    // 200. Fall back to the parent path once instead of failing.
                    if let fallback = StoreClient.parentAuthEndpoint(endpoint) {
                        endpoint = fallback
                        continue
                    }
                    throw IPAFetcherError.store(
                        "Apple trả HTTP \(status) không kèm Location từ \(endpoint.absoluteString); thử lại sau")
                }
                guard redirects < Constants.maxLoginRedirects else {
                    throw IPAFetcherError.store("too many authentication redirects")
                }
                redirects += 1
                endpoint = target
                continue
            }

            // A /fast endpoint that answers 404 (measured with a trailing
            // slash) is as unusable as the 301: retry its parent path.
            if status == 404, let fallback = StoreClient.parentAuthEndpoint(endpoint) {
                endpoint = fallback
                continue
            }

            // ipatool retries 204/403/404/429/5xx: Apple answers 204 (empty) to
            // requests it cannot process, often because signed headers are missing.
            let retryable = status == 204 || status == 403 || status == 404
                || status == 429 || status / 100 == 5
            if retryable, transient < Constants.maxAuthAttempts - 1 {
                transient += 1
                try await Task.sleep(nanoseconds: UInt64(transient) * 1_000_000_000)
                continue
            }

            guard let dict = StoreClient.plistIfPresent(data) else {
                if status == 204 || status == 429 || status / 100 == 5 {
                    throw IPAFetcherError.store(
                        "Apple từ chối đăng nhập (HTTP \(status), không có nội dung). Thường do thiếu header ký anisette mà iOS không tạo được; hãy dùng ipatool trên máy tính rồi nhập IPA vào tab Giải mã")
                }
                throw IPAFetcherError.store(
                    "Apple trả về dữ liệu không phải plist (HTTP \(status)) từ \(endpoint.host ?? "?")")
            }

            if attempt == 1 && (dict["failureType"] as? String) == "-5000" {
                attempt += 1
                continue
            }
            if (dict["failureType"] as? String ?? "").isEmpty,
               (dict["customerMessage"] as? String) == "MZFinance.BadLogin.Configurator_message" {
                if code == nil { return .needsTwoFactorAuthentication }
                throw IPAFetcherError.store("2FA code was not accepted; try a fresh code")
            }
            if let failure = dict["failureType"] as? String, !failure.isEmpty {
                throw IPAFetcherError.store("login failed (\(StoreClient.failureMessage(dict, fallback: "")))")
            }
            if let message = dict["customerMessage"] as? String, !message.isEmpty,
               dict["passwordToken"] == nil {
                throw IPAFetcherError.store("login failed: \(message)")
            }
            guard let dsid = dict["dsPersonId"] as? String,
                  let token = dict["passwordToken"] as? String else {
                throw IPAFetcherError.store("login response is missing dsPersonId/passwordToken")
            }
            let account = dict["accountInfo"] as? [String: Any]
            let emailOut = (account?["appleId"] as? String) ?? email
            return .signedIn(Session(email: emailOut, directoryServicesID: dsid, passwordToken: token,
                                     storeFront: storeFront,
                                     pod: http?.value(forHTTPHeaderField: "pod")))
        }
    }

    /// A session that returns 3xx responses untouched, so login redirects can
    /// be replayed as POSTs with the same body.
    private var noRedirectSession: URLSession {
        let config = URLSessionConfiguration.default
        config.httpCookieStorage = .shared
        config.httpShouldSetCookies = true
        let delegate = NoRedirectDelegate()
        return URLSession(configuration: config, delegate: delegate, delegateQueue: nil)
    }

    /// Authentication endpoint from the URL bag (`authenticateAccount`),
    /// falling back to the legacy store path.
    func authenticationEndpoint(guid: String) async throws -> URL {
        if let bag = try? await fetchBag(guid: guid),
           let raw = bag["authenticateAccount"] as? String,
           let url = StoreClient.normalizedAuthEndpoint(raw) {
            return url
        }
        return URL(string: "https://\(Constants.storeDomain)\(Constants.authPath)")!
    }

    // MARK: - Search and lookup

    /// Public iTunes Search API lookup by bundle ID.
    public func lookup(bundleID: String, country: String = "us") async throws -> App {
        try await lookup(queryItems: [
            URLQueryItem(name: "bundleId", value: bundleID),
            URLQueryItem(name: "country", value: country),
            URLQueryItem(name: "entity", value: "software"),
        ])
    }

    /// Public iTunes Search API lookup by numeric app id.
    public func lookup(id: Int64, country: String = "us") async throws -> App {
        try await lookup(queryItems: [
            URLQueryItem(name: "id", value: String(id)),
            URLQueryItem(name: "country", value: country),
            URLQueryItem(name: "entity", value: "software"),
        ])
    }

    private func lookup(queryItems: [URLQueryItem]) async throws -> App {
        var components = URLComponents(string: "https://\(Constants.searchDomain)/lookup")!
        components.queryItems = queryItems
        let (data, _) = try await session.data(from: components.url!)
        return try StoreClient.parseLookup(data)
    }

    /// Public iTunes Search API search by term.
    public func search(term: String, country: String = "us") async throws -> [App] {
        var components = URLComponents(string: "https://\(Constants.searchDomain)/search")!
        components.queryItems = [
            URLQueryItem(name: "term", value: term),
            URLQueryItem(name: "country", value: country),
            URLQueryItem(name: "entity", value: "software"),
            URLQueryItem(name: "limit", value: "25"),
        ]
        let (data, _) = try await session.data(from: components.url!)
        guard let json = try JSONSerialization.jsonObject(with: data) as? [String: Any],
              let results = json["results"] as? [[String: Any]] else {
            throw IPAFetcherError.store("unexpected search response")
        }
        return results.compactMap(StoreClient.parseAppItem)
    }

    static func parseAppItem(_ item: [String: Any]) -> App? {
        guard let id = (item["trackId"] as? NSNumber)?.int64Value,
              let bundle = item["bundleId"] as? String,
              let name = item["trackName"] as? String else { return nil }
        return App(id: id, bundleID: bundle, name: name,
                   price: (item["price"] as? NSNumber)?.doubleValue ?? 0,
                   version: item["version"] as? String)
    }

    static func parseLookup(_ data: Data) throws -> App {
        guard let json = try JSONSerialization.jsonObject(with: data) as? [String: Any],
              let results = json["results"] as? [[String: Any]],
              let item = results.first,
              let app = parseAppItem(item) else {
            throw IPAFetcherError.store("app not found in the store")
        }
        return app
    }

    // MARK: - Shared commerce request

    private func commerceRequest(path: String, session: Session, guid: String,
                                 payload: [String: Any]) throws -> URLRequest {
        let podPrefix = session.pod.map { "p\($0)-" } ?? ""
        var components = URLComponents(string: "https://\(podPrefix)\(Constants.storeDomain)\(path)")!
        components.queryItems = [URLQueryItem(name: "guid", value: guid)]
        var request = URLRequest(url: components.url!)
        request.httpMethod = "POST"
        request.httpBody = try StoreClient.plistPayload(payload)
        request.setValue("application/x-apple-plist", forHTTPHeaderField: "Content-Type")
        request.setValue(Constants.userAgent, forHTTPHeaderField: "User-Agent")
        request.setValue(session.directoryServicesID, forHTTPHeaderField: "iCloud-DSID")
        request.setValue(session.storeFront, forHTTPHeaderField: "X-Apple-Store-Front")
        request.setValue(session.directoryServicesID, forHTTPHeaderField: "X-Dsid")
        request.setValue(session.passwordToken, forHTTPHeaderField: "X-Token")
        return request
    }

    private func sendCommerce(_ request: URLRequest) async throws -> [String: Any] {
        let (data, response) = try await session.data(for: request)
        let http = response as? HTTPURLResponse
        if http?.statusCode == 429 {
            throw IPAFetcherError.store("Apple rate-limited the request; try again later")
        }
        let dict = try StoreClient.parsePlist(data)
        switch dict["failureType"] as? String {
        case "2034", "2042"?:
            throw IPAFetcherError.store("password token expired; sign in again")
        case "9610"?:
            throw IPAFetcherError.store("license not found; acquire the app first")
        default:
            return dict
        }
    }

    // MARK: - License

    /// Parses what the user typed: an App Store URL
    /// (`https://apps.apple.com/us/app/name/id123456789`), a bare id
    /// (`id123456789` or `123456789`) or a bundle id (`com.example.app`).
    public static func parseAppIdentifier(_ text: String) -> AppIdentifier? {
        let trimmed = text.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return nil }
        // A URL or path containing /idNNN.
        if let range = trimmed.range(of: #"/id(\d+)"#, options: .regularExpression) {
            let digits = trimmed[range].dropFirst(3)
            if let id = Int64(digits) { return .id(id) }
        }
        // Bare id, with or without the "id" prefix.
        let bare = trimmed.lowercased().hasPrefix("id") ? trimmed.dropFirst(2) : Substring(trimmed)
        if !bare.isEmpty, bare.allSatisfy(\.isNumber), let id = Int64(bare) { return .id(id) }
        // Bundle ids have at least one dot and no spaces.
        if trimmed.contains("."), !trimmed.contains(where: \.isWhitespace) { return .bundleID(trimmed) }
        return nil
    }

    /// Resolves an identifier to an app through the public lookup API.
    public func resolve(_ identifier: AppIdentifier, country: String = "us") async throws -> App {
        switch identifier {
        case .id(let id): return try await lookup(id: id, country: country)
        case .bundleID(let bundle): return try await lookup(bundleID: bundle, country: country)
        }
    }

    /// Asks the store for the app license, unlike `purchase` telling whether
    /// it was new or already owned.
    public func acquireLicense(_ app: App, session: Session, guid: String) async throws -> LicenseOutcome {
        guard app.price <= 0 else {
            throw IPAFetcherError.store("purchasing paid apps is not supported")
        }
        let request = try commerceRequest(path: Constants.purchasePath, session: session, guid: guid,
                                          payload: StoreClient.purchasePayload(app: app, guid: guid))
        let dict = try await sendCommerce(request)
        if let failure = dict["failureType"] as? String, !failure.isEmpty {
            if failure == "5002" { return .alreadyOwned } // already owned
            throw IPAFetcherError.store("purchase failed (\(StoreClient.failureMessage(dict, fallback: "")))")
        }
        return .acquired
    }

    /// Full license flow: parse `text`, look the app up, acquire its license.
    public func license(for text: String, session: Session, guid: String,
                        country: String = "us") async throws -> (app: App, outcome: LicenseOutcome) {
        guard let identifier = StoreClient.parseAppIdentifier(text) else {
            throw IPAFetcherError.store("nhập URL App Store, id số hoặc bundle id")
        }
        let app = try await resolve(identifier, country: country)
        let outcome = try await acquireLicense(app, session: session, guid: guid)
        return (app, outcome)
    }

    static func purchasePayload(app: App, guid: String) -> [String: Any] {
        [
            "appExtVrsId": "0",
            "hasAskedToFulfillPreorder": "true",
            "buyWithoutAuthorization": "true",
            "hasDoneAgeCheck": "true",
            "guid": guid,
            "needDiv": "0",
            "origPage": "Software-\(app.id)",
            "origPageLocation": "Buy",
            "price": "0",
            "pricingParameters": Constants.pricingAppStore,
            "productType": "C",
            "salableAdamId": String(app.id),
        ]
    }

    // MARK: - Purchase

    /// Acquires a (free) app license for the account, as ipatool does before
    /// downloading. Paid apps are rejected.
    public func purchase(_ app: App, session: Session, guid: String) async throws {
        guard app.price <= 0 else {
            throw IPAFetcherError.store("purchasing paid apps is not supported")
        }
        let request = try commerceRequest(path: Constants.purchasePath, session: session, guid: guid,
                                          payload: StoreClient.purchasePayload(app: app, guid: guid))
        let dict = try await sendCommerce(request)
        if let failure = dict["failureType"] as? String, failure != "5002" { // 5002: already owned
            throw IPAFetcherError.store("purchase failed (\(StoreClient.failureMessage(dict, fallback: "")))")
        }
    }

    // MARK: - Download

    private func downloadProduct(_ app: App, session: Session, guid: String,
                                 externalVersionID: String? = nil) async throws -> [String: Any] {
        var payload: [String: Any] = [
            "creditDisplay": "",
            "guid": guid,
            "salableAdamId": String(app.id),
            "serialNumber": "0",
        ]
        if let externalVersionID {
            payload["externalVersionId"] = externalVersionID
        }
        let request = try commerceRequest(path: Constants.downloadPath, session: session,
                                          guid: guid, payload: payload)
        return try await sendCommerce(request)
    }

    /// Asks the store for the app package and returns its metadata, version
    /// history and the SINF records (without downloading the IPA itself).
    public func versions(_ app: App, session: Session, guid: String) async throws -> Versions {
        let dict = try await downloadProduct(app, session: session, guid: guid)
        return try StoreClient.parseVersions(dict)
    }

    static func parseVersions(_ dict: [String: Any]) throws -> Versions {
        guard let items = dict["songList"] as? [[String: Any]], let item = items.first,
              let metadata = item["metadata"] as? [String: Any] else {
            throw IPAFetcherError.store("download response has no metadata")
        }
        if let failure = dict["failureType"] as? String, !failure.isEmpty {
            throw IPAFetcherError.store("download failed (\(StoreClient.failureMessage(dict, fallback: "")))")
        }
        // The store lists versions oldest first; expose them newest first.
        let all = ((metadata["softwareVersionExternalIdentifiers"] as? [Any])?.map { "\($0)" } ?? []).reversed().map { $0 }
        guard let latest = metadata["softwareVersionExternalIdentifier"].map({ "\($0)" }) else {
            throw IPAFetcherError.store("download response has no latest version")
        }
        return Versions(all: all, latest: latest)
    }

    /// Requests the app package and downloads the IPA to `directory`.
    ///
    /// - Parameter externalVersionID: pin a version from `versions`; `nil`
    ///   downloads the latest.
    /// - Returns: the IPA location plus the SINF records and metadata needed
    ///   by `IPAPackager` to make it decryptable.
    public func download(_ app: App, session: Session, guid: String,
                         directory: URL,
                         externalVersionID: String? = nil,
                         progress: (@Sendable (Int64) -> Void)? = nil) async throws -> DownloadResult {
        let dict = try await downloadProduct(app, session: session, guid: guid,
                                             externalVersionID: externalVersionID)
        if let failure = dict["failureType"] as? String, !failure.isEmpty {
            throw IPAFetcherError.store("download failed (\(StoreClient.failureMessage(dict, fallback: "")))")
        }
        guard let items = dict["songList"] as? [[String: Any]], let item = items.first,
              let urlString = item["URL"] as? String, let packageURL = URL(string: urlString) else {
            throw IPAFetcherError.store("download response has no package URL")
        }

        var sinfs: [Sinf] = []
        for raw in (item["sinfs"] as? [[String: Any]]) ?? [] {
            if let id = (raw["id"] as? NSNumber)?.int64Value, let d = raw["sinf"] as? Data {
                sinfs.append(Sinf(id: id, data: d))
            }
        }
        let metadata = (item["metadata"] as? [String: Any]) ?? [:]

        let destination = directory.appendingPathComponent("\(app.bundleID)_\(app.id).ipa")
        try? FileManager.default.removeItem(at: destination)
        let (package, _) = try await self.session.data(from: packageURL)
        progress?(Int64(package.count))
        try package.write(to: destination, options: .atomic)
        return DownloadResult(ipaURL: destination, sinfs: sinfs, metadata: metadata)
    }
}
