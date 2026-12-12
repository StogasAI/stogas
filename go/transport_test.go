//go:build cgo && !stogas_gateway

package stogas

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestTransportRejectsInvalidConfigurationBeforeEvidenceAcquisition(t *testing.T) {
	for _, options := range []TransportOptions{
		{Security: "both"},
		{KeyExchange: "mlkem1024-p384"},
		{Security: "e2ee", KeyExchange: "kyber"},
		{Environment: "unknown"},
		{BaseURL: "http://api.example"},
		{BaseURL: "https://api.example/v1"},
		{BaseURL: "https://key:secret@api.example"},
	} {
		t.Run(options.Security+options.KeyExchange+options.Environment+options.BaseURL, func(t *testing.T) {
			transport, err := NewTransport(options)
			if transport != nil {
				_ = transport.Close()
				t.Fatal("invalid configuration created a transport")
			}
			if err == nil {
				t.Fatal("invalid configuration was accepted")
			}
		})
	}
}

func TestTransportPassesTheProxyAndOnionToTheNativeTransport(t *testing.T) {
	for _, test := range []struct {
		options TransportOptions
		message string
	}{
		{TransportOptions{Proxy: "socks5://127.0.0.1:9050"}, "use socks5h://"},
		{TransportOptions{Proxy: "socks5h://127.0.0.1"}, "needs a host and a port"},
		{TransportOptions{Onion: true}, "onion needs a proxy"},
		{TransportOptions{Proxy: "socks5://127.0.0.1:9050", Onion: true}, "use socks5h://"},
		{TransportOptions{WorkloadIdentity: &WorkloadIdentity{APIKeyID: "key"}}, "api_key_id must be the API key's ID"},
	} {
		options, message := test.options, test.message
		t.Run(fmt.Sprintf("%+v", options), func(t *testing.T) {
			transport, err := NewTransport(options)
			if transport != nil {
				_ = transport.Close()
				t.Fatal("invalid configuration created a transport")
			}
			if err == nil || !strings.Contains(err.Error(), message) {
				t.Fatalf("want an error with %q, got %v", message, err)
			}
		})
	}
}

// STOGAS_LIVE=staging|prod sends an invalid API key through each key exchange.
func TestLiveGatewayRejectsAnInvalidKeyThroughEachKeyExchange(t *testing.T) {
	environment := os.Getenv("STOGAS_LIVE")
	if environment == "" {
		t.Skip("set STOGAS_LIVE to staging or prod")
	}
	client := &http.Client{Timeout: 30 * time.Second, Transport: &http.Transport{}}
	for _, options := range []TransportOptions{
		{Security: "tls"},
		{Security: "e2ee"},
		{Security: "e2ee", KeyExchange: "mlkem1024-p384-frodokem-1344-x448"},
	} {
		t.Run(options.Security+options.KeyExchange, func(t *testing.T) {
			options.Environment = environment
			transport, err := NewTransport(options)
			if err != nil {
				t.Fatal(err)
			}
			defer transport.Close()
			baseURL, err := transport.BaseURL()
			if err != nil {
				t.Fatal(err)
			}
			if parsed, err := url.Parse(baseURL); err != nil || parsed.Hostname() != "127.0.0.1" {
				t.Fatalf("unexpected local endpoint %q", baseURL)
			}
			if anthropicBaseURL, err := transport.AnthropicBaseURL(); err != nil || anthropicBaseURL+"/v1" != baseURL {
				t.Fatalf("unexpected Anthropic endpoint %q: %v", anthropicBaseURL, err)
			}
			request, err := http.NewRequest(http.MethodPost, baseURL+"/chat/completions",
				strings.NewReader(`{"model":"stogas-status-monitor","messages":[{"role":"user","content":"ping"}]}`))
			if err != nil {
				t.Fatal(err)
			}
			request.Header.Set("Authorization", "Bearer stogas-status-monitor-uncredentialed")
			request.Header.Set("Content-Type", "application/json")
			response, err := client.Do(request)
			if err != nil {
				t.Fatal(err)
			}
			defer response.Body.Close()
			var rejection struct {
				Error struct {
					Type string `json:"type"`
				} `json:"error"`
			}
			if err := json.NewDecoder(response.Body).Decode(&rejection); err != nil || response.StatusCode != http.StatusUnauthorized || rejection.Error.Type != "authentication_error" {
				t.Fatalf("gateway did not reject the invalid key: HTTP %d %q %v", response.StatusCode, rejection.Error.Type, err)
			}
			var refreshes sync.WaitGroup
			for range 3 {
				refreshes.Go(func() {
					if _, err := transport.RefreshEvidence(); err != nil {
						t.Error(err)
					}
				})
			}
			refreshes.Wait()
			_ = transport.Close()
			_ = transport.Close()
			if _, err := transport.RefreshEvidence(); !errors.Is(err, ErrTransportClosed) {
				t.Fatalf("closed transport refresh: %v", err)
			}
		})
	}
}
