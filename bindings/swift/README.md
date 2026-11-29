# Stogas for Swift

This Swift 6.2 package links the Rust verifier through its C ABI. Native artifacts support macOS 13 or later, iOS 15 or later on devices and the ARM64 simulator, and Linux on x86-64 and ARM64. It does not include Windows artifacts.

```swift
import Stogas

let transport = try Transport()
defer { transport.close() }
let baseURL = transport.baseURL
// Configure your HTTP client with baseURL, your retry policy and loopback proxies disabled.
```

Keep one transport for the application's lifetime. Startup and `refreshEvidence()` perform blocking setup work; run them off your UI event loop. The default is native attested TLS. `TransportOptions(security: "e2ee")` selects binary E2EE. Other options are `maxConnections` and `baseURL`; the latter changes the inference origin without changing trusted evidence authorities. Staging requires a separately built staging library.

`proxy` sends every connection to Stogas through a SOCKS5 or HTTP proxy, such as Tor's `socks5h://127.0.0.1:9050` or `http://proxy.example:3128`. A `username:password@` in the URL logs in, and Tor gives each login its own circuits. `onion: true` also reaches the environment at the onion address that its signed evidence names, through that proxy. While the evidence names none, connections leave Tor through the proxy's exit.

Finish your HTTP clients before `close()`. Cleanup waits up to five seconds, is safe to repeat and also runs when the transport is released. Concurrent refresh and close are serialized. Native failures preserve their reason in `VerificationError.native(code:message:)`.

The package includes no OpenAI request schemas. Use Foundation or your chosen API client; the Swift HTTP example checks HTTP errors, cancellation and authenticated stream completion.
