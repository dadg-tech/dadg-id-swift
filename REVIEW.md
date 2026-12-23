# Review checklist

- Confirm `swift test` passes with zero warnings or skipped security assertions.
- Verify PKCE verifier, state, nonce, and callback query validation remain fail-closed.
- Confirm `Package.swift` stays at the repository root and public API changes follow SemVer.
