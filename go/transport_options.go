//go:build !cgo || !stogas_gateway

package stogas

import "encoding/json"

// TransportOptions controls one in-process managed Stogas connection. Proxy is a
// socks5h:// or http:// proxy for every connection, such as Tor's socks5h://127.0.0.1:9050,
// with an optional username:password@; Onion reaches the environment at the onion address
// that its verified evidence names, through Proxy, and leaves through the proxy's exit while
// the evidence names none. KeyExchange names a key exchange of the security mode, when not
// its default. Connections is how many connections, or E2EE sessions, share the requests, one
// when it is zero: each stays on the gateway that it reached, so more of them spread a heavy
// load over more gateways, and the transport opens further ones by itself when requests need
// them. EncryptionKeys holds organization keys by registered label, which
// go as encryption_keys with each request that sends none. Requirements is a JSON object of
// requirements of your own that every gateway's hardware report must meet, on top of what
// signed evidence requires. WorkloadIdentity signs the transport in as a workload: it then sends
// the workload's access token with every request, in place of the API key that the client
// sends, and renews it.
type TransportOptions struct {
	Environment      string            `json:"environment,omitempty"`
	Security         string            `json:"security,omitempty"`
	KeyExchange      string            `json:"key_exchange,omitempty"`
	Connections      uint64            `json:"connections,omitempty"`
	BaseURL          string            `json:"base_url,omitempty"`
	Proxy            string            `json:"proxy,omitempty"`
	Onion            bool              `json:"onion,omitempty"`
	EncryptionKeys   map[string]string `json:"encryption_keys,omitempty"`
	Requirements     json.RawMessage   `json:"requirements,omitempty"`
	WorkloadIdentity *WorkloadIdentity `json:"workload_identity,omitempty"`
}

// WorkloadIdentity names the API key that trusts this workload and where the platform's token
// comes from. IdentityTokenFile is a file with the token, such as a Kubernetes service account
// token, read again for every exchange. Without one, the transport takes the token from the
// variable STOGAS_IDENTITY_TOKEN, or requests the job's token in GitHub Actions, for Audience or
// else for "stogas".
type WorkloadIdentity struct {
	APIKeyID          string `json:"api_key_id"`
	IdentityTokenFile string `json:"identity_token_file,omitempty"`
	Audience          string `json:"audience,omitempty"`
}
