# Stogas for Swift

Connect your HTTP client to Stogas through a transport that verifies the gateway first.

```swift
import Stogas

let transport = try Transport()
defer { transport.close() }
let baseURL = transport.baseURL
// Set your client's base URL to baseURL.
```

The [Swift guide](https://stogas.ai/docs/swift) shows how to install the package and send a request, and the [SDK overview](https://stogas.ai/docs/sdk-overview) lists every option and limit. The package needs Swift 6.2 on macOS 13, iOS 15 or Linux.
