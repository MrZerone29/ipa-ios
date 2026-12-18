import Foundation
#if canImport(FoundationNetworking)
import FoundationNetworking
#endif

/// Client for the private App Store endpoints used by ipatool: URL bag,
/// authentication, search/lookup, purchase and `volumeStoreDownloadProduct`.
///
/// Ported from majd/ipatool (MIT). On iOS the login request is the weak point:
/// Apple's authenticate endpoint expects an SAP-signed body, which no pure
/// Swift code on iOS can produce. `StoreClient.authenticate` sends the same
/// plist as ipatool, so it works wherever the server accepts an unsigned
/// request and fails with a clear message otherwise. Credentials from a
/// successful login elsewhere (dsid, password token, storefront) can be
/// supplied instead through `StoreSession`.
public struct StoreClient: Sendable {
    public let session: URLSession

    public init(session: URLSession = StoreClient.defaultSession()) {
        self.session = session
    }

    public static func defaultSession() -> URLSession {
        let config = URLSessionConfiguration.ephemeral
        config.httpAdditionalHeaders = ["User-Agent": Constants.userAgent]
        config.timeoutIntervalForRequest = 60
        return URLSession(configuration: config)
    }

    public enum Constants {
        static let userAgent = "Configurator/2.21 (Macintosh; OS X 27.0.1; 26A434) AppleWebKit/0625.2.5.11.6"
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
        static let pricingArcade = "GAME"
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

    public struct App: Sendable {
        public var id: Int64
        public var bundleID: String
        public var name: String
        public var price: Double

        public init(id: Int64, bundleID: String, name: String, price: Double = 0) {
            self.id = id
            self.bundleID = bundleID
            self.name = name
            self.price = price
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

    // MARK: - Plist payloads

    static func plistPayload(_ dict: [String: Any]) throws -> Data {
        try PropertyListSerialization.data(fromPropertyList: dict, format: .xml, options: 0)
    }

    static func parsePlist(_ data: Data) throws -> [String: Any] {
        let value = try PropertyListSerialization.propertyList(from: data, format: nil)
        guard let dict = value as? [String: Any] else {
            throw IPAFetcherError.store("unexpected response format")
        }
        return dict
    }

    // MARK: - URL bag

    /// Fetches the store URL bag (`init.itunes.apple.com/bag.xml?ix=6`),
    /// which resolves the storefront country map among other endpoints.
    public func fetchBag(guid: String) async throws -> [String: Any] {
        var url = URL(string: "https://\(Constants.initDomain)/bag.xml?ix=6")!
        if !guid.isEmpty {
            url = URL(string: "https://\(Constants.initDomain)/bag.xml?ix=6&guid=\(guid.addingPercentEncoding(withAllowedCharacters: .urlQueryAllowed) ?? guid)")!
        }
        var request = URLRequest(url: url)
        request.setValue("application/xml", forHTTPHeaderField: "Accept")
        let (data, _) = try await self.session.data(for: request)
        return try StoreClient.parsePlist(data)
    }

    // MARK: - Authentication

    /// Signs in with an Apple ID. Returns a `Session` usable for lookup,
    /// purchase and download.
    ///
    /// - Parameter guid: a stable device identifier; MAC address without
    ///   separators is what ipatool uses on desktop.
    public func authenticate(email: String, password: String, guid: String,
                             storeFront: String = Constants.defaultStoreFront) async throws -> Session {
        let payload = try StoreClient.plistPayload([
            "appleId": email,
            "attempt": "1",
            "guid": guid,
            "password": password,
            "rmp": "0",
            "why": "signIn",
        ])
        var request = URLRequest(url: URL(string: "https://\(Constants.storeDomain)\(Constants.authPath)")!)
        request.httpMethod = "POST"
        request.httpBody = payload
        request.setValue("application/x-apple-plist", forHTTPHeaderField: "Content-Type")
        request.setValue(Constants.userAgent, forHTTPHeaderField: "User-Agent")
        request.setValue(storeFront, forHTTPHeaderField: "X-Apple-Store-Front")

        let (data, response) = try await session.data(for: request)
        let dict = try StoreClient.parsePlist(data)
        if let failure = dict["failureType"] as? String {
            let message = (dict["customerMessage"] as? String) ?? "authentication failed"
            throw IPAFetcherError.store("login failed (\(failure)): \(message)")
        }
        guard let dsid = dict["dsPersonId"] as? String,
              let token = dict["passwordToken"] as? String else {
            throw IPAFetcherError.store("login response is missing dsPersonId/passwordToken")
        }
        let pod = (response as? HTTPURLResponse)?.value(forHTTPHeaderField: "pod")
        return Session(email: email, directoryServicesID: dsid, passwordToken: token,
                       storeFront: storeFront, pod: pod)
    }

    // MARK: - Search and lookup

    /// Public iTunes Search API lookup by bundle ID.
    public func lookup(bundleID: String, country: String = "us") async throws -> App {
        var components = URLComponents(string: "https://\(Constants.searchDomain)/lookup")!
        components.queryItems = [
            URLQueryItem(name: "bundleId", value: bundleID),
            URLQueryItem(name: "country", value: country),
        ]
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
        return results.compactMap { item in
            guard let id = item["trackId"] as? Int64 ?? (item["trackId"] as? Int).map(Int64.init),
                  let bundle = item["bundleId"] as? String,
                  let name = item["trackName"] as? String else { return nil }
            return App(id: id, bundleID: bundle, name: name, price: item["price"] as? Double ?? 0)
        }
    }

    static func parseLookup(_ data: Data) throws -> App {
        guard let json = try JSONSerialization.jsonObject(with: data) as? [String: Any],
              let results = json["results"] as? [[String: Any]],
              let item = results.first,
              let id = item["trackId"] as? Int64 ?? (item["trackId"] as? Int).map(Int64.init),
              let bundle = item["bundleId"] as? String,
              let name = item["trackName"] as? String else {
            throw IPAFetcherError.store("app not found in the store")
        }
        return App(id: id, bundleID: bundle, name: name, price: item["price"] as? Double ?? 0)
    }

    // MARK: - Purchase

    /// Acquires a (free) app license for the account, as ipatool does before
    /// downloading. Paid apps are rejected.
    public func purchase(_ app: App, session: Session, guid: String) async throws {
        guard app.price <= 0 else {
            throw IPAFetcherError.store("purchasing paid apps is not supported")
        }
        try await purchase(app, session: session, guid: guid, pricing: Constants.pricingAppStore)
    }

    private func purchase(_ app: App, session: Session, guid: String, pricing: String) async throws {
        let podPrefix = session.pod.map { "p\($0)-" } ?? ""
        let url = URL(string: "https://\(podPrefix)\(Constants.storeDomain)\(Constants.purchasePath)")!
        let payload = try StoreClient.plistPayload([
            "appExtVrsId": "0",
            "hasAskedToFulfillPreorder": "true",
            "buyWithoutAuthorization": "true",
            "hasDoneAgeCheck": "true",
            "guid": guid,
            "needDiv": "0",
            "origPage": "Software-\(app.id)",
            "origPageLocation": "Buy",
            "price": "0",
            "pricingParameters": pricing,
            "productType": "C",
            "salableAdamId": String(app.id),
        ])
        var request = URLRequest(url: url)
        request.httpMethod = "POST"
        request.httpBody = payload
        request.setValue("application/x-apple-plist", forHTTPHeaderField: "Content-Type")
        request.setValue(Constants.userAgent, forHTTPHeaderField: "User-Agent")
        request.setValue(session.directoryServicesID, forHTTPHeaderField: "iCloud-DSID")
        request.setValue(session.directoryServicesID, forHTTPHeaderField: "X-Dsid")
        request.setValue(session.storeFront, forHTTPHeaderField: "X-Apple-Store-Front")
        request.setValue(session.passwordToken, forHTTPHeaderField: "X-Token")

        let (data, _) = try await self.session.data(for: request)
        let dict = try StoreClient.parsePlist(data)
        if let failure = dict["failureType"] as? String,
           failure != "5002" { // already owned
            throw IPAFetcherError.store("purchase failed (\(failure)): \((dict["customerMessage"] as? String) ?? "")")
        }
    }

    // MARK: - Download

    /// Requests the app package (`volumeStoreDownloadProduct`) and downloads
    /// the IPA to `directory`, returning its location plus the SINF records
    /// the store hands back.
    public func download(_ app: App, session: Session, guid: String,
                         directory: URL, progress: ((Int64, Int64) -> Void)? = nil) async throws -> DownloadResult {
        let podPrefix = session.pod.map { "p\($0)-" } ?? ""
        let url = URL(string: "https://\(podPrefix)\(Constants.storeDomain)\(Constants.downloadPath)?guid=\(guid)")!
        let payload = try StoreClient.plistPayload([
            "creditDisplay": "",
            "guid": guid,
            "salableAdamId": String(app.id),
            "serialNumber": "0",
        ])
        var request = URLRequest(url: url)
        request.httpMethod = "POST"
        request.httpBody = payload
        request.setValue("application/x-apple-plist", forHTTPHeaderField: "Content-Type")
        request.setValue(Constants.userAgent, forHTTPHeaderField: "User-Agent")
        request.setValue(session.directoryServicesID, forHTTPHeaderField: "iCloud-DSID")
        request.setValue(session.storeFront, forHTTPHeaderField: "X-Apple-Store-Front")
        request.setValue(session.directoryServicesID, forHTTPHeaderField: "X-Dsid")
        request.setValue(session.passwordToken, forHTTPHeaderField: "X-Token")

        let (data, _) = try await self.session.data(for: request)
        let dict = try StoreClient.parsePlist(data)
        if let failure = dict["failureType"] as? String {
            throw IPAFetcherError.store("download failed (\(failure)): \((dict["customerMessage"] as? String) ?? "")")
        }
        guard let items = dict["songList"] as? [[String: Any]], let item = items.first,
              let urlString = item["URL"] as? String, let packageURL = URL(string: urlString) else {
            throw IPAFetcherError.store("download response has no package URL")
        }

        var sinfs: [Sinf] = []
        if let raw = item["sinfs"] as? [[String: Any]] {
            for s in raw {
                if let id = s["id"] as? Int64 ?? (s["id"] as? Int).map(Int64.init),
                   let d = s["data"] as? Data {
                    sinfs.append(Sinf(id: id, data: d))
                }
            }
        }
        let metadata = (item["metadata"] as? [String: Any]) ?? [:]

        let destination = directory.appendingPathComponent("\(app.bundleID)_\(app.id).ipa")
        let (package, _) = try await self.session.data(from: packageURL)
        try package.write(to: destination, options: .atomic)
        return DownloadResult(ipaURL: destination, sinfs: sinfs, metadata: metadata)
    }
}
