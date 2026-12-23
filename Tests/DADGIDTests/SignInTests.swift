import CryptoKit
import Foundation
import JWTKit
import Testing
@testable import DADGID

private struct Token: JWTPayload {
    let iss: String
    var sub = "opaque"
    let aud: String
    let nonce: String
    var acr = "urn:dadg:acr:email-otp"
    let iat: Int64
    let exp: Int64
    let auth_time: Int64

    func verify(using algorithm: some JWTAlgorithm) async throws {}
}

@Test func verifiesSignedIdentityAndRejectsMismatches() async throws {
    let config = Config(issuer: "https://id.example", clientID: "client",
                        redirectURI: "https://app.example/callback")
    let client = try Client(config)
    let (location, tx) = try client.begin()
    let parameters = try #require(URLComponents(url: location, resolvingAgainstBaseURL: false)?.queryItems)
    let query = Dictionary(uniqueKeysWithValues: parameters.map { ($0.name, $0.value ?? "") })
    let stored = try JSONEncoder().encode(tx)
    let transaction = try #require(JSONSerialization.jsonObject(with: stored) as? [String: Any])
    let verifier = try #require(transaction["verifier"] as? String)
    let startedAt = try #require(transaction["startedAt"] as? Int64)
    #expect(query["code_challenge_method"] == "S256")
    #expect(query["code_challenge"] == base64URL(Data(SHA256.hash(data: Data(verifier.utf8)))))
    #expect(try client.begin().transaction.state != tx.state)
    let restored = try JSONDecoder().decode(Transaction.self, from: stored)
    let wrongCallback = try #require(URL(string: "https://other.example/callback?code=x&state=" + tx.state))
    await #expect(throws: SignInError.invalidCallback) { try await client.finish(restored, callback: wrongCallback) }
    let ambiguous = try #require(URL(string: config.redirectURI + "?code=x&state=" + tx.state + "&state=second"))
    await #expect(throws: SignInError.invalidCallback) { try await client.finish(restored, callback: ambiguous) }

    let privateKey = try EdDSA.PrivateKey(curve: .ed25519)
    let keys = JWTKeyCollection()
    let kid = JWKIdentifier(string: "issuer")
    await keys.add(eddsa: privateKey, kid: kid)
    var header = JWTHeader()
    header.typ = "JWT"
    let publicKey = ["kid": "issuer", "kty": "OKP", "crv": "Ed25519", "x": base64URL(privateKey.publicKey.rawRepresentation)]
    let nonce = try #require(query["nonce"])
    let token = Token(iss: config.issuer, aud: config.clientID, nonce: nonce, iat: startedAt,
                      exp: startedAt + 60, auth_time: startedAt - 100)
    let signed = try await keys.sign(token, kid: kid, header: header)
    let identity = try await client.verify(signed, tx: restored, jwks: ["keys": [publicKey]])
    #expect(identity.issuer == config.issuer)
    #expect(identity.subject == "opaque")
    #expect(identity.acr == token.acr)
    #expect(identity.authTime == Date(timeIntervalSince1970: Double(token.auth_time)))

    let passkey = try Client(Config(issuer: config.issuer, clientID: config.clientID,
                                    redirectURI: config.redirectURI, requirePasskey: true))
    #expect(try passkey.begin().authorizationURL.absoluteString.contains("acr_values="))
    await #expect(throws: SignInError.invalidIdentity) {
        try await passkey.verify(signed, tx: restored, jwks: ["keys": [publicKey]])
    }
    var password = token
    password.acr = "urn:dadg:acr:password"
    let passwordJWT = try await keys.sign(password, kid: kid, header: header)
    let passwordIdentity = try await client.verify(passwordJWT, tx: restored, jwks: ["keys": [publicKey]])
    #expect(passwordIdentity.acr == password.acr)
    await #expect(throws: SignInError.invalidIdentity) {
        try await passkey.verify(passwordJWT, tx: restored, jwks: ["keys": [publicKey]])
    }
    var telegram = token
    telegram.acr = "urn:dadg:acr:telegram"
    let telegramJWT = try await keys.sign(telegram, kid: kid, header: header)
    let telegramIdentity = try await client.verify(telegramJWT, tx: restored, jwks: ["keys": [publicKey]])
    #expect(telegramIdentity.acr == telegram.acr)
    await #expect(throws: SignInError.invalidIdentity) {
        try await passkey.verify(telegramJWT, tx: restored, jwks: ["keys": [publicKey]])
    }
    for invalid in [
        Token(iss: "https://other.example", aud: config.clientID, nonce: nonce, iat: startedAt,
              exp: startedAt + 60, auth_time: startedAt),
        Token(iss: config.issuer, aud: "different", nonce: nonce, iat: startedAt,
              exp: startedAt + 60, auth_time: startedAt),
        Token(iss: config.issuer, aud: config.clientID, nonce: "different", iat: startedAt,
              exp: startedAt + 60, auth_time: startedAt),
        Token(iss: config.issuer, aud: config.clientID, nonce: nonce, iat: startedAt - 20,
              exp: startedAt - 1, auth_time: startedAt - 20)
    ] {
        let invalidJWT = try await keys.sign(invalid, kid: kid, header: header)
        await #expect(throws: SignInError.invalidIdentity) {
            try await client.verify(invalidJWT, tx: restored, jwks: ["keys": [publicKey]])
        }
    }
    var wrongKey = publicKey
    wrongKey["x"] = base64URL(try EdDSA.PrivateKey(curve: .ed25519).publicKey.rawRepresentation)
    await #expect(throws: (any Error).self) {
        try await client.verify(signed, tx: restored, jwks: ["keys": [wrongKey]])
    }
}

@Test func acceptsFormEncodedRegisteredQueryAndPreservesLiteralPlus() throws {
    let base = "https://app.example/callback"
    let client = try Client(Config(issuer: "https://id.example", clientID: "client",
                                   redirectURI: base + "?tenant=demo%20team&tag=a%2Bb&flag"))
    let (location, tx) = try client.begin()
    let parameters = URLComponents(url: location, resolvingAgainstBaseURL: false)?.queryItems
    #expect(parameters?.first(where: { $0.name == "redirect_uri" })?.value ==
            base + "?tenant=demo%20team&tag=a%2Bb&flag")

    let callback = base + "?code=one%2Btwo&flag=&tag=a%2Bb&tenant=demo+team&state=" + tx.state
    let valid = try #require(URL(string: callback))
    #expect(try client.authorizationCode(from: valid, state: tx.state) == "one+two")

    for invalid in [
        callback.replacingOccurrences(of: "tag=a%2Bb", with: "tag=a+b"),
        callback + "&state=second",
        callback + "&code=second"
    ] {
        let url = try #require(URL(string: invalid))
        #expect(throws: SignInError.invalidCallback) {
            try client.authorizationCode(from: url, state: tx.state)
        }
    }
}

private func base64URL(_ data: Data) -> String {
    data.base64EncodedString().replacingOccurrences(of: "+", with: "-")
        .replacingOccurrences(of: "/", with: "_").replacingOccurrences(of: "=", with: "")
}
