# Stogas transport for Ruby

```ruby
require 'stogas'
require 'openai'

Stogas::Transport.open do |transport|
  client = OpenAI::Client.new(
    api_key: ENV.fetch('STOGAS_API_KEY'),
    base_url: transport.base_url,
    max_retries: 0
  )
  # Send typed requests with the OpenAI client.
end
```

The package wraps the Rust verifier and includes its native library. It performs no inference retries and has no OpenAI dependency. Use `security: 'e2ee'` for application encryption; the default `tls` uses native attested TLS. `max_connections:` defaults to four. Staging needs a staging native build and `environment: 'staging'`.

`refresh_evidence` updates verification evidence. `Stogas::VerificationError#code` preserves the native error code. The block closes the transport even when application code raises. Without a block, call `close` after all HTTP clients finish; cleanup allows up to five seconds. Calling `close` again is safe.

Bypass proxies for the returned loopback URL. With Ruby Net::HTTP, set `ignore_eof = false` so truncated responses cannot look complete. Choose retries in the OpenAI client; interrupted inference may already have executed.

`proxy:` sends every connection to Stogas through a SOCKS5 or HTTP proxy, such as Tor's `socks5h://127.0.0.1:9050` or `http://proxy.example:3128`. A `username:password@` in the URL logs in, and Tor gives each login its own circuits. `onion: true` also reaches the environment at the onion address that its signed evidence names, through that proxy. While the evidence names none, connections leave Tor through the proxy's exit.
