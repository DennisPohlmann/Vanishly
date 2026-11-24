require_relative "lib/vanishly/version"

Gem::Specification.new do |s|
  s.name = "vanishly"
  s.version = Vanishly::VERSION
  s.summary = "Client for Vanishly: end-to-end encrypted one-time secrets and the whole API"
  s.description = "Crypto format v1 of Vanishly (AES-256-GCM, HKDF, PBKDF2) with OpenSSL, and one method per API endpoint. No dependencies."
  s.authors = ["Dennis Pohlmann"]
  s.homepage = "https://github.com/DennisPohlmann/Vanishly"
  s.license = "GPL-3.0-or-later"
  s.required_ruby_version = ">= 3.1"
  s.files = Dir["lib/**/*.rb", "README.md"]
  s.metadata = {
    "source_code_uri" => "https://github.com/DennisPohlmann/Vanishly/tree/main/clients/ruby",
    "documentation_uri" => "https://github.com/DennisPohlmann/Vanishly/blob/main/docs/CLIENTS.md",
    "rubygems_mfa_required" => "true",
  }
end
