require 'json'
require 'minitest/autorun'
require 'net/http'
require 'stogas'

class TransportTest < Minitest::Test
  def test_invalid_options_preserve_native_error_codes
    [{security: 'unsupported'}, {environment: 'unsupported'}, {connections: 0}].each do |options|
      error = assert_raises(Stogas::VerificationError) { Stogas::Transport.new(**options) }
      refute_empty error.code
    end
  end

  def test_options_reach_the_native_transport
    {
      {proxy: 'socks5://127.0.0.1:9050'} => 'use socks5h://',
      {proxy: 'socks5h://127.0.0.1'} => 'must have a host and a port',
      {onion: true} => 'onion needs a proxy',
      {proxy: 'socks5://127.0.0.1:9050', onion: true} => 'use socks5h://',
      {workload_identity: {api_key_id: 'key'}} => "api_key_id must be the ID of an API key",
      {key_exchange: 'mlkem1024-p384'} => 'cannot be used with security mode tls'
    }.each do |options, message|
      error = assert_raises(Stogas::VerificationError) { Stogas::Transport.new(**options) }
      assert_includes error.message, message
    end
  end

  # STOGAS_LIVE=staging|prod sends an invalid API key through each security mode.
  def test_live_gateway_rejects_an_invalid_key_through_each_security_mode
    environment = ENV['STOGAS_LIVE'] or skip 'set STOGAS_LIVE to staging or prod'
    %w[tls e2ee].each do |security|
      transport = nil
      assert_raises(RuntimeError) do
        Stogas::Transport.open(environment: environment, security: security) do |opened|
          transport = opened
          uri = URI("#{opened.base_url}/chat/completions")
          assert_equal '127.0.0.1', uri.host
          assert_equal opened.base_url, "#{opened.anthropic_base_url}/v1"
          body = '{"model":"stogas-status-monitor","messages":[{"role":"user","content":"ping"}]}'
          headers = {'authorization' => 'Bearer stogas-status-monitor-uncredentialed', 'content-type' => 'application/json'}
          response = Net::HTTP.start(uri.host, uri.port, nil, read_timeout: 30) { |http| http.post(uri.path, body, headers) }
          assert_equal '401', response.code, security
          assert_equal 'authentication_error', JSON.parse(response.body).dig('error', 'type'), security
          3.times.map { Thread.new { opened.refresh_evidence } }.each(&:value)
          raise 'application failed'
        end
      end
      transport.close
      assert_raises(IOError) { transport.refresh_evidence }
    end
  end
end
