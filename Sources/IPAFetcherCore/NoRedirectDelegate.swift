import Foundation
#if canImport(FoundationNetworking)
import FoundationNetworking
#endif

/// Stops `URLSession` from following redirects so callers can replay them
/// themselves (login must re-POST the same body to the store pod).
final class NoRedirectDelegate: NSObject, URLSessionTaskDelegate, @unchecked Sendable {
    func urlSession(_ session: URLSession, task: URLSessionTask,
                    willPerformHTTPRedirection response: HTTPURLResponse,
                    newRequest request: URLRequest) async -> URLRequest? {
        nil
    }
}
