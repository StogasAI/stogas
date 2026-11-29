# Stogas for Java

Connect your OpenAI or HTTP client to Stogas through a transport that verifies the gateway first. Kotlin, Scala and Clojure use the same package.

```kotlin
implementation("ai.stogas:stogas:<version>")
```

```java
import ai.stogas.Transport;

try (var transport = new Transport()) {
    var baseUrl = transport.baseUrl();
    // Set your client's base URL to baseUrl.
}
```

The [Java guide](https://stogas.ai/docs/java) shows a complete OpenAI client, and the [SDK overview](https://stogas.ai/docs/sdk-overview) lists every option and limit. The package needs Java 17 or later on 64-bit Linux, macOS or Windows.
