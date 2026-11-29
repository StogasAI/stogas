# Stogas for .NET

Connect your OpenAI or HTTP client to Stogas through a transport that verifies the gateway first.

```console
dotnet add package Stogas --prerelease
```

```csharp
using Stogas;

using var transport = new Transport();
using var http = new HttpClient(new SocketsHttpHandler { UseProxy = false, AllowAutoRedirect = false });
// Set your client's base URL to transport.BaseUrl.
```

The [.NET guide](https://stogas.ai/docs/dotnet) shows a complete OpenAI client, and the [SDK overview](https://stogas.ai/docs/sdk-overview) lists every option and limit. The package needs .NET 8 or later on 64-bit Linux, macOS or Windows.
