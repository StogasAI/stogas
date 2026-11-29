# Stogas for Ruby

Connect your OpenAI or HTTP client to Stogas through a transport that verifies the gateway first.

```console
gem install stogas --pre
```

```ruby
require 'stogas'
require 'openai'

Stogas::Transport.open do |transport|
  client = OpenAI::Client.new(
    api_key: ENV.fetch('STOGAS_API_KEY'),
    base_url: transport.base_url,
    max_retries: 0
  )
end
```

The [Ruby guide](https://stogas.ai/docs/ruby) shows a complete OpenAI client, and the [SDK overview](https://stogas.ai/docs/sdk-overview) lists every option and limit. The gem needs Ruby 3.3 or later.
