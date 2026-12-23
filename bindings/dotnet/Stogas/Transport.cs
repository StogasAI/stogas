using System.Runtime.InteropServices;
using System.Text.Json;
using System.Text.Json.Serialization;
using Microsoft.Win32.SafeHandles;

namespace Stogas;

public sealed record TransportOptions
{
    [JsonPropertyName("environment")] public string Environment { get; init; } = "prod";
    [JsonPropertyName("security")] public string Security { get; init; } = "tls";
    /// <summary>A key exchange of the security mode, when not its default.</summary>
    [JsonPropertyName("key_exchange")] public string? KeyExchange { get; init; }
    /// <summary>How many connections, or E2EE sessions, share the requests. Each stays on the gateway that it reached, so more of them spread a heavy load over more gateways. This is no limit: the transport opens further connections by itself when requests need them.</summary>
    [JsonPropertyName("connections")] public uint Connections { get; init; } = 1;
    [JsonPropertyName("base_url")] public string? BaseUrl { get; init; }
    [JsonPropertyName("proxy")] public string? Proxy { get; init; }
    [JsonPropertyName("onion")] public bool Onion { get; init; }
    /// <summary>Organization keys by registered label, sent with each request that sends no encryption_keys.</summary>
    [JsonPropertyName("encryption_keys")] public IReadOnlyDictionary<string, string> EncryptionKeys { get; init; } = new Dictionary<string, string>();
    /// <summary>Requirements of your own that every gateway's hardware report must meet, on top of what signed evidence requires.</summary>
    [JsonPropertyName("requirements")] public JsonElement? Requirements { get; init; }
    /// <summary>The workload to sign in as. The transport then sends the workload's access token with every request, in place of the API key that the client sends, and renews it.</summary>
    [JsonPropertyName("workload_identity")] public WorkloadIdentity? WorkloadIdentity { get; init; }
}

/// <summary>The API key that trusts this workload, and where the platform's token comes from.</summary>
public sealed record WorkloadIdentity
{
    [JsonPropertyName("api_key_id")] public required string ApiKeyId { get; init; }
    /// <summary>A file with the platform's token, such as a Kubernetes service account token, read again for every exchange. Without one, the transport takes the token from the variable <c>STOGAS_IDENTITY_TOKEN</c>, or requests the job's token in GitHub Actions.</summary>
    [JsonPropertyName("identity_token_file")] public string? IdentityTokenFile { get; init; }
    /// <summary>The audience of the token that the transport requests in GitHub Actions.</summary>
    [JsonPropertyName("audience")] public string Audience { get; init; } = "stogas";
}

public sealed class VerificationException(string message, string code) : Exception(message)
{
    public string Code { get; } = code;
}

/// <summary>A managed confidential transport. Use BaseUrl with an HTTP/OpenAI client; the caller owns retry policy.</summary>
public sealed class Transport : IDisposable
{
    private readonly TransportHandle handle;
    private readonly object closeLock = new();
    public Uri BaseUrl { get; }
    /// <summary>The same URL without /v1, for an Anthropic client, which adds /v1 itself.</summary>
    public Uri AnthropicBaseUrl { get; }

    public Transport(TransportOptions? options = null)
    {
        if (Native.AbiVersion() != 1) throw new NotSupportedException("Unsupported Stogas native ABI.");
        byte[] bytes = JsonSerializer.SerializeToUtf8Bytes(options ?? new TransportOptions());
        nint raw = Native.Start(bytes, (nuint)bytes.Length, out nint pointer);
        handle = new TransportHandle(pointer);
        try
        {
            JsonElement value = Native.Result(raw);
            if (handle.IsInvalid) throw new InvalidOperationException("Native transport returned no handle.");
            BaseUrl = new Uri(value.GetProperty("base_url").GetString()!, UriKind.Absolute);
            AnthropicBaseUrl = new Uri(value.GetProperty("anthropic_base_url").GetString()!, UriKind.Absolute);
        }
        catch
        {
            handle.Dispose();
            throw;
        }
    }

    /// <summary>Refresh verification evidence without replaying any inference.</summary>
    public bool RefreshEvidence() => Native.Result(Native.Refresh(handle)).GetBoolean();

    /// <summary>Close once, allowing the native transport up to five seconds to finish active work.</summary>
    public void Dispose()
    {
        lock (closeLock)
        {
            if (handle.IsClosed) return;
            try { Native.Close(handle); }
            finally { handle.Dispose(); }
        }
    }
}

internal sealed class TransportHandle : SafeHandleZeroOrMinusOneIsInvalid
{
    internal TransportHandle(nint pointer) : base(true) => SetHandle(pointer);
    protected override bool ReleaseHandle()
    {
        Native.Free(handle);
        return true;
    }
}

internal static partial class Native
{
    private const string Library = "stogas_ffi";
    [LibraryImport(Library, EntryPoint = "stogas_abi_version")]
    internal static partial uint AbiVersion();
    [LibraryImport(Library, EntryPoint = "stogas_transport_start")]
    internal static partial nint Start(byte[] configuration, nuint length, out nint handle);
    [LibraryImport(Library, EntryPoint = "stogas_transport_refresh")]
    internal static partial nint Refresh(TransportHandle handle);
    [LibraryImport(Library, EntryPoint = "stogas_transport_close")]
    internal static partial void Close(TransportHandle handle);
    [LibraryImport(Library, EntryPoint = "stogas_transport_free")]
    internal static partial void Free(nint handle);
    [LibraryImport(Library, EntryPoint = "stogas_string_free")]
    private static partial void FreeString(nint value);

    internal static JsonElement Result(nint pointer)
    {
        if (pointer == 0) throw new InvalidOperationException("Native transport returned no result.");
        try
        {
            using JsonDocument document = JsonDocument.Parse(Marshal.PtrToStringUTF8(pointer)!);
            JsonElement root = document.RootElement;
            if (!root.GetProperty("ok").GetBoolean())
                throw new VerificationException(root.GetProperty("error").GetString()!, root.GetProperty("code").GetString()!);
            return root.GetProperty("value").Clone();
        }
        finally { FreeString(pointer); }
    }
}
