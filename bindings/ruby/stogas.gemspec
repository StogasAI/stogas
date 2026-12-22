Gem::Specification.new do |s|
  s.name = 'stogas'
  s.version = '0.1.0.alpha.18'
  s.summary = 'Verified confidential HTTP transport backed by the Stogas Rust verifier.'
  s.authors = ['Stogas LLC']
  s.license = 'Apache-2.0'
  s.homepage = 'https://github.com/StogasAI/stogas'
  s.metadata = {
    'bug_tracker_uri' => "#{s.homepage}/issues",
    'changelog_uri' => "#{s.homepage}/releases",
    'documentation_uri' => 'https://stogas.ai/docs/ruby',
    'rubygems_mfa_required' => 'true',
    'source_code_uri' => s.homepage
  }
  s.required_ruby_version = '>= 3.3'
  s.platform = Gem::Platform.new(ENV.fetch('STOGAS_RUBY_PLATFORM', Gem::Platform.local.to_s))
  s.files = Dir['lib/**/*', 'README.md', 'LICENSE', 'THIRD-PARTY-NOTICES']
  s.require_paths = ['lib']
  s.add_runtime_dependency 'fiddle', '>= 1.1', '< 2'
end
