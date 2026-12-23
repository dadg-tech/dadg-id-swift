# DADG ID Swift SDK

Standalone Swift Package Manager distribution of the DADG ID OpenID Connect (Authorization Code + PKCE) client SDK for macOS and iOS apps.

Extracted from `dadg-tech/dadg-id/sdk/swift` so native Apple clients can depend on `DADGID` directly via SwiftPM URL and semantic version tags.

## Requirements

- Swift 6.2+
- macOS 13+ or iOS 16+

## Installation

Add the package to `Package.swift`:

```swift
dependencies: [
    .package(url: "https://github.com/dadg-tech/dadg-id-swift.git", from: "0.1.0")
]
```

Then add `DADGID` to your target dependencies:

```swift
.product(name: "DADGID", package: "dadg-id-swift")
```

## Quickstart

```swift
import DADGID

let client = try Client(Config(
    issuer: "https://id.dadg.ru",
    clientID: "my-app",
    redirectURI: "https://my-app.example.org/auth/dadg/callback"
))

let attempt = try client.begin()
// Open attempt.authorizationURL in ASWebAuthenticationSession,
// keep attempt.transaction with that session, consume it once, then call:
let identity = try await client.finish(attempt.transaction, callback: callbackURL)
```

## Verification

```sh
./scripts/check.sh
```

MIT licensed.
