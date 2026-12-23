import CStogas
import Foundation

/// The API key that trusts this workload, and where the platform's token comes from.
public struct WorkloadIdentity: Encodable, Sendable {
    public var apiKeyID: String
    /// A file with the platform's token, such as a Kubernetes service account token, read again for
    /// every exchange. Without one, the transport takes the token from the variable
    /// `STOGAS_IDENTITY_TOKEN`, or requests the job's token in GitHub Actions.
    public var identityTokenFile: String?
    /// The audience of the token that the transport requests in GitHub Actions.
    public var audience: String

    public init(apiKeyID: String, identityTokenFile: String? = nil, audience: String = "stogas") {
        self.apiKeyID = apiKeyID
        self.identityTokenFile = identityTokenFile
        self.audience = audience
    }

    enum CodingKeys: String, CodingKey {
        case audience
        case apiKeyID = "api_key_id"
        case identityTokenFile = "identity_token_file"
    }
}

public struct TransportOptions: Encodable, Sendable {
    public var environment: String
    public var security: String
    /// A key exchange of the security mode, when not its default.
    public var keyExchange: String?
    /// How many connections, or E2EE sessions, share the requests. Each stays on the gateway that it
    /// reached, so more of them spread a heavy load over more gateways. This is no limit: the
    /// transport opens further connections by itself when requests need them.
    public var connections: UInt32
    public var baseURL: String?
    /// A `socks5h://` or `http://` proxy, such as Tor's `socks5h://127.0.0.1:9050`, for every
    /// connection to Stogas.
    public var proxy: String?
    /// Reach the environment at the onion address that its verified evidence names, through `proxy`.
    public var onion: Bool
    /// Organization keys by registered label, sent with each request that sends no `encryption_keys`.
    public var encryptionKeys: [String: String]
    /// A JSON object of requirements of your own that every gateway's hardware report must meet,
    /// on top of what signed evidence requires.
    public var requirements: Data?
    /// The workload to sign in as. The transport then sends the workload's access token with every
    /// request, in place of the API key that the client sends, and renews it.
    public var workloadIdentity: WorkloadIdentity?

    public init(
        environment: String = "prod", security: String = "tls", keyExchange: String? = nil,
        connections: UInt32 = 1, baseURL: String? = nil, proxy: String? = nil, onion: Bool = false, encryptionKeys: [String: String] = [:],
        requirements: Data? = nil, workloadIdentity: WorkloadIdentity? = nil
    ) {
        self.environment = environment
        self.security = security
        self.keyExchange = keyExchange
        self.connections = connections
        self.baseURL = baseURL
        self.proxy = proxy
        self.onion = onion
        self.encryptionKeys = encryptionKeys
        self.requirements = requirements
        self.workloadIdentity = workloadIdentity
    }

    enum CodingKeys: String, CodingKey {
        case environment, security, connections, proxy, onion
        case keyExchange = "key_exchange"
        case baseURL = "base_url"
        case encryptionKeys = "encryption_keys"
        case workloadIdentity = "workload_identity"
    }
}

public enum VerificationError: Error, Equatable {
    case native(code: String, message: String)
    case closed
    case unsupportedABI
    case invalidResponse
}

/// A reusable confidential transport. Startup and refresh perform blocking setup work.
/// Use its URL with an HTTP client; the caller owns retry policy and must bypass loopback proxies.
public final class Transport: @unchecked Sendable {
    public let baseURL: URL
    /// The same URL without /v1, for an Anthropic client, which adds /v1 itself.
    public let anthropicBaseURL: URL
    private let lock = NSLock()
    // The lock serializes every use and release of this native handle.
    private var handle: OpaquePointer?

    public init(options: TransportOptions = .init()) throws {
        guard stogas_abi_version() == 1 else { throw VerificationError.unsupportedABI }
        var bytes = try JSONEncoder().encode(options)
        if let requirements = options.requirements {
            // JSONEncoder cannot place JSON that the caller already holds.
            var configuration = try JSONSerialization.jsonObject(with: bytes) as? [String: Any] ?? [:]
            configuration["requirements"] = try JSONSerialization.jsonObject(with: requirements)
            bytes = try JSONSerialization.data(withJSONObject: configuration)
        }
        var pointer: OpaquePointer?
        let response = bytes.withUnsafeBytes { buffer in
            stogas_transport_start(buffer.bindMemory(to: UInt8.self).baseAddress, buffer.count, &pointer)
        }
        do {
            let value: Started = try nativeResult(response)
            guard let pointer, let url = URL(string: value.baseURL),
                  let anthropicURL = URL(string: value.anthropicBaseURL)
            else { throw VerificationError.invalidResponse }
            self.baseURL = url
            self.anthropicBaseURL = anthropicURL
            self.handle = pointer
        } catch {
            if let pointer { stogas_transport_free(pointer) }
            throw error
        }
    }

    /// Refresh evidence without repeating any inference.
    @discardableResult public func refreshEvidence() throws -> Bool {
        try lock.withLock {
            guard let handle else { throw VerificationError.closed }
            return try nativeResult(stogas_transport_refresh(handle))
        }
    }

    /// Finish HTTP clients first. Native cleanup waits at most five seconds and runs once.
    public func close() {
        lock.withLock {
            if let handle {
                self.handle = nil
                stogas_transport_close(handle)
                stogas_transport_free(handle)
            }
        }
    }

    deinit { if let handle { stogas_transport_free(handle) } }
}

private struct Started: Decodable {
    let baseURL: String
    let anthropicBaseURL: String
    enum CodingKeys: String, CodingKey {
        case baseURL = "base_url"
        case anthropicBaseURL = "anthropic_base_url"
    }
}

private struct NativeEnvelope<Value: Decodable>: Decodable {
    let ok: Bool
    let value: Value?
    let error: String?
    let code: String?
}

private func nativeResult<Value: Decodable>(_ pointer: UnsafeMutablePointer<CChar>?) throws -> Value {
    guard let pointer else { throw VerificationError.invalidResponse }
    defer { stogas_string_free(pointer) }
    let data = Data(String(cString: pointer).utf8)
    let envelope = try JSONDecoder().decode(NativeEnvelope<Value>.self, from: data)
    guard envelope.ok else {
        guard let code = envelope.code, let message = envelope.error else { throw VerificationError.invalidResponse }
        throw VerificationError.native(code: code, message: message)
    }
    guard let value = envelope.value else { throw VerificationError.invalidResponse }
    return value
}
