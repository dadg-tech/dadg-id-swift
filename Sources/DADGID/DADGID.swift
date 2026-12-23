import CryptoKit
import Foundation
import JWTKit

public struct Config: Codable, Equatable, Sendable {
    public let issuer: String
    public let clientID: String
    public let redirectURI: String
    public let requirePasskey: Bool

    public init(issuer: String, clientID: String, redirectURI: String, requirePasskey: Bool = false) {
        self.issuer = issuer
        self.clientID = clientID
        self.redirectURI = redirectURI
        self.requirePasskey = requirePasskey
    }
}

/// Contains credentials for one attempt. Keep it in trusted, app-owned storage.
public struct Transaction: Codable, Sendable {
    public let state: String
    fileprivate let nonce: String
    fileprivate let verifier: String
    fileprivate let startedAt: Int64
    fileprivate let config: Config
}

public struct Identity: Sendable {
    public let issuer: String
    public let subject: String
    public let acr: String
    public let authTime: Date
    public let linkID: String?
    public let linkGeneration: Int64?
}

public enum SignInError: Error {
    case invalidConfiguration, invalidTransaction, invalidCallback, issuerRequestFailed, invalidIdentity
}

public struct Client: Sendable {
    private static let passkeyACR = "urn:dadg:acr:passkey-uv"
    private static let passwordACR = "urn:dadg:acr:password"
    private static let telegramACR = "urn:dadg:acr:telegram"
    private static let emailACR = "urn:dadg:acr:email-otp"
    private static let forbiddenFields: Set<String> = [
        "error", "error_description", "error_uri", "response", "id_token", "access_token"
    ]
    private static let callbackFields = forbiddenFields.union([
        "code", "state", "iss", "token_type", "expires_in", "scope", "session_state"
    ])

    private let config: Config
    private let redirect: URLComponents
    private let session: URLSession

    public init(_ config: Config) throws {
        let issuer = try Self.secureURL(config.issuer)
        self.redirect = try Self.secureURL(config.redirectURI)
        guard issuer.path.isEmpty, issuer.query == nil, !config.clientID.isEmpty,
              config.clientID.rangeOfCharacter(from: .whitespacesAndNewlines) == nil else {
            throw SignInError.invalidConfiguration
        }
        self.config = config
        let settings = URLSessionConfiguration.ephemeral
        settings.httpShouldSetCookies = false
        settings.timeoutIntervalForRequest = 10
        settings.timeoutIntervalForResource = 10
        self.session = URLSession(configuration: settings, delegate: NoRedirect(), delegateQueue: nil)
    }

    public func begin() throws -> (authorizationURL: URL, transaction: Transaction) {
        let tx = Transaction(state: Self.randomValue(), nonce: Self.randomValue(), verifier: Self.randomValue(),
                             startedAt: Self.now, config: config)
        let challenge = Self.base64URL(Data(SHA256.hash(data: Data(tx.verifier.utf8))))
        var fields = [
            "client_id": config.clientID, "redirect_uri": config.redirectURI, "response_type": "code",
            "scope": "openid", "state": tx.state, "nonce": tx.nonce, "code_challenge_method": "S256",
            "code_challenge": challenge
        ]
        if config.requirePasskey { fields["acr_values"] = Self.passkeyACR }
        guard let url = URL(string: config.issuer + "/oauth2/authorize?" + Self.form(fields)) else {
            throw SignInError.invalidConfiguration
        }
        return (url, tx)
    }

    /// Pass the full callback URL after consuming the initiating app's attempt.
    public func finish(_ tx: Transaction, callback: URL) async throws -> Identity {
        guard tx.config == config, tx.startedAt > Self.now - 600, tx.startedAt <= Self.now + 30,
              [tx.state, tx.nonce, tx.verifier].allSatisfy({
                  $0.range(of: "^[A-Za-z0-9_-]{43}$", options: .regularExpression) != nil
              }) else { throw SignInError.invalidTransaction }
        let code = try authorizationCode(from: callback, state: tx.state)
        let result = try await request("/oauth2/token", form: [
            "grant_type": "authorization_code", "client_id": config.clientID, "redirect_uri": config.redirectURI,
            "code": code, "code_verifier": tx.verifier
        ])
        guard let token = result["id_token"] as? String, result["error"] == nil else {
            throw SignInError.invalidIdentity
        }
        do {
            let jwks = try await request("/.well-known/jwks.json")
            return try await verify(token, tx: tx, jwks: jwks)
        } catch is CancellationError {
            throw CancellationError()
        } catch let error as SignInError {
            throw error
        } catch {
            throw SignInError.invalidIdentity
        }
    }

    func authorizationCode(from callback: URL, state: String) throws -> String {
        guard var incoming = URLComponents(url: callback, resolvingAgainstBaseURL: false) else {
            throw SignInError.invalidCallback
        }
        var expected = redirect
        let registered = Self.formItems(expected)
        var items = Self.formItems(incoming)
        incoming.query = nil
        expected.query = nil
        guard incoming == expected else { throw SignInError.invalidCallback }
        for item in registered {
            guard let index = items.firstIndex(of: item) else { throw SignInError.invalidCallback }
            items.remove(at: index)
        }
        let query = Dictionary(grouping: items, by: \.name)
        guard Self.forbiddenFields.isDisjoint(with: query.keys),
              Self.callbackFields.allSatisfy({ (query[$0]?.count ?? 0) <= 1 }),
              query["state"]?.first?.value == state,
              query["iss"] == nil || query["iss"]?.first?.value == config.issuer,
              let code = query["code"]?.first?.value, !code.isEmpty, code.utf8.count <= 1024 else {
            throw SignInError.invalidCallback
        }
        return code
    }

    func verify(_ token: String, tx: Transaction, jwks: [String: Any]) async throws -> Identity {
        let segments = token.split(separator: ".", omittingEmptySubsequences: false)
        guard segments.count == 3, let raw = Self.decodeBase64URL(String(segments[0])),
              let header = try JSONSerialization.jsonObject(with: raw) as? [String: Any],
              header["alg"] as? String == "EdDSA", header["typ"] as? String == "JWT", header["crit"] == nil,
              let kid = header["kid"] as? String, !kid.isEmpty else { throw SignInError.invalidIdentity }
        let matches = (jwks["keys"] as? [[String: Any]])?.filter { $0["kid"] as? String == kid }
        guard let matches, matches.count == 1, let key = matches.first,
              key["kty"] as? String == "OKP", key["crv"] as? String == "Ed25519", key["d"] == nil,
              key["use"] == nil || key["use"] as? String == "sig",
              key["alg"] == nil || key["alg"] as? String == "EdDSA",
              let x = key["x"] as? String else { throw SignInError.invalidIdentity }
        let keys = JWTKeyCollection()
        let publicKey = try EdDSA.PublicKey(x: x, curve: .ed25519)
        await keys.add(eddsa: publicKey, kid: JWKIdentifier(string: kid))
        let claims = try await keys.verify(token, as: Claims.self)
        guard claims.iss == config.issuer, claims.aud.value == [config.clientID],
              claims.azp == nil || claims.azp == config.clientID, claims.nonce == tx.nonce,
              !claims.sub.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty,
              claims.acr == Self.passkeyACR || (!config.requirePasskey && [Self.emailACR, Self.passwordACR, Self.telegramACR].contains(claims.acr)),
              claims.iat >= tx.startedAt - 30, claims.iat <= Self.now + 30,
              claims.exp > claims.iat, claims.authTime > 0, claims.authTime <= claims.iat else {
            throw SignInError.invalidIdentity
        }
        if let nbf = claims.nbf, !(nbf > 0 && nbf < claims.exp && nbf <= Self.now + 30) {
            throw SignInError.invalidIdentity
        }
        if claims.linkID != nil || claims.linkGeneration != nil {
            guard let link = claims.linkID, !link.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty,
                  let generation = claims.linkGeneration, generation > 0 else { throw SignInError.invalidIdentity }
        }
        return Identity(issuer: claims.iss, subject: claims.sub, acr: claims.acr,
                        authTime: Date(timeIntervalSince1970: Double(claims.authTime)),
                        linkID: claims.linkID, linkGeneration: claims.linkGeneration)
    }

    private func request(_ path: String, form: [String: String]? = nil) async throws -> [String: Any] {
        guard let url = URL(string: config.issuer + path) else { throw SignInError.invalidConfiguration }
        var request = URLRequest(url: url)
        request.setValue("application/json", forHTTPHeaderField: "Accept")
        if let form {
            request.httpMethod = "POST"
            request.setValue("application/x-www-form-urlencoded", forHTTPHeaderField: "Content-Type")
            request.httpBody = Data(Self.form(form).utf8)
        }
        do {
            let (bytes, response) = try await session.bytes(for: request)
            guard (response as? HTTPURLResponse)?.statusCode == 200 else { throw SignInError.issuerRequestFailed }
            var data = Data()
            for try await byte in bytes {
                guard data.count < 65_536 else { throw SignInError.issuerRequestFailed }
                data.append(byte)
            }
            guard let object = try JSONSerialization.jsonObject(with: data) as? [String: Any] else {
                throw SignInError.issuerRequestFailed
            }
            return object
        } catch {
            try Task.checkCancellation()
            throw SignInError.issuerRequestFailed
        }
    }

    private static var now: Int64 { Int64(Date().timeIntervalSince1970) }

    private static func secureURL(_ value: String) throws -> URLComponents {
        let disallowed = CharacterSet.whitespacesAndNewlines.union(CharacterSet(charactersIn: "\\#"))
        guard value.rangeOfCharacter(from: disallowed) == nil,
              let url = URLComponents(string: value), url.url != nil, let host = url.host, !host.isEmpty,
              url.user == nil, url.password == nil,
              url.scheme == "https" || (url.scheme == "http" && ["localhost", "127.0.0.1", "[::1]", "::1"].contains(host))
        else { throw SignInError.invalidConfiguration }
        return url
    }

    private static func formItems(_ url: URLComponents) -> [URLQueryItem] {
        var form = url
        // Decode form spaces before Foundation decodes percent escapes, preserving %2B as a literal plus.
        form.percentEncodedQuery = url.percentEncodedQuery?.replacingOccurrences(of: "+", with: "%20")
        return (form.queryItems ?? []).map { URLQueryItem(name: $0.name, value: $0.value ?? "") }
    }

    private static func form(_ fields: [String: String]) -> String {
        var parts = URLComponents()
        parts.queryItems = fields.map { URLQueryItem(name: $0.key, value: $0.value) }
        return (parts.percentEncodedQuery ?? "").replacingOccurrences(of: "+", with: "%2B")
    }

    private static func randomValue() -> String {
        var random = SystemRandomNumberGenerator()
        return base64URL(Data((0..<32).map { _ in UInt8.random(in: .min ... .max, using: &random) }))
    }

    private static func base64URL(_ data: Data) -> String {
        data.base64EncodedString().replacingOccurrences(of: "+", with: "-")
            .replacingOccurrences(of: "/", with: "_").replacingOccurrences(of: "=", with: "")
    }

    private static func decodeBase64URL(_ value: String) -> Data? {
        let base64 = value.replacingOccurrences(of: "-", with: "+").replacingOccurrences(of: "_", with: "/")
        return Data(base64Encoded: base64 + String(repeating: "=", count: (4 - base64.count % 4) % 4))
    }
}

private final class NoRedirect: NSObject, URLSessionTaskDelegate {
    func urlSession(_ session: URLSession, task: URLSessionTask, willPerformHTTPRedirection response: HTTPURLResponse,
                    newRequest: URLRequest, completionHandler: @escaping @Sendable (URLRequest?) -> Void) {
        completionHandler(nil)
    }
}

private struct Claims: JWTPayload {
    let iss: String
    let aud: AudienceClaim
    let sub: String
    let nonce: String
    let acr: String
    let iat: Int64
    let exp: Int64
    let authTime: Int64
    let azp: String?
    let nbf: Int64?
    let linkID: String?
    let linkGeneration: Int64?

    enum CodingKeys: String, CodingKey {
        case iss, aud, sub, nonce, acr, iat, exp, azp, nbf
        case authTime = "auth_time"
        case linkID = "link_id"
        case linkGeneration = "link_generation"
    }

    func verify(using algorithm: some JWTAlgorithm) async throws {
        guard Double(exp) > Date().timeIntervalSince1970 else { throw SignInError.invalidIdentity }
    }
}
