require "json"
require "net/http"
require "uri"
require "erb"

module Vanishly
  # An answer other than 2xx: status, error code, message and the whole body.
  class ApiError < StandardError
    attr_reader :status, :error, :body

    def initialize(status, error, message, body)
      super("#{status} #{error}: #{message}")
      @status = status
      @error = error
      @body = body
    end
  end

  LINK = %r{\A(https?://[^#]+?)/s/([A-Za-z0-9_-]{22})#([A-Za-z0-9_-]{43})\z}
  OPTIONS = %w[ttl views confirmed recipients recipientGroups recipientServiceAccounts responsible responsibleGroups
               responsibleServiceAccounts comment].freeze

  # Splits https://host/s/<id>#<key> into [base, id, key].
  def self.parse_link(link)
    m = LINK.match(link.to_s.strip) or raise ArgumentError, "not a secret link: https://.../s/<id>#<key>"
    [m[1], m[2], m[3]]
  end

  # One Vanishly server. token: a personal API token (vnly_...) or a provider token.
  class Client
    attr_reader :base_url, :recommended_version
    attr_accessor :run_id, :comment, :on_behalf_of, :client_name, :timeout

    def initialize(base_url, token: nil, run_id: nil, comment: nil, on_behalf_of: nil, timeout: 30)
      raise ArgumentError, "base_url must start with https:// or http://" unless base_url.to_s.match?(%r{\Ahttps?://})

      @base_url = base_url.sub(%r{/+\z}, "")
      @token = token
      @run_id = run_id
      @comment = comment
      @on_behalf_of = on_behalf_of
      @client_name = "ruby"
      @timeout = timeout
      @recommended_version = nil
    end

    # Any API call; path below /api ("/v1/config"). raw: return the body as text.
    def request(method, path, body = nil, query = nil, raw: false)
      uri = URI("#{@base_url}/api#{path}")
      q = (query || {}).reject { |_, v| v.nil? || v == "" }
      uri.query = URI.encode_www_form(q) unless q.empty?
      req = Net::HTTPGenericRequest.new(method.to_s.upcase, !body.nil?, true, uri)
      req["Accept"] = "application/json"
      req["User-Agent"] = "vanishly-#{@client_name}/#{VERSION}"
      req["X-Vanishly-Client"] = "#{@client_name}/#{VERSION}"
      req["Authorization"] = "Bearer #{@token}" if @token && !@token.empty?
      req["X-Run-Id"] = @run_id if @run_id
      req["X-Audit-Comment"] = ERB::Util.url_encode(@comment) if @comment
      req["X-On-Behalf-Of"] = @on_behalf_of if @on_behalf_of
      unless body.nil?
        req["Content-Type"] = "application/json"
        req.body = JSON.generate(body)
      end
      res = Net::HTTP.start(uri.host, uri.port, use_ssl: uri.scheme == "https", open_timeout: @timeout, read_timeout: @timeout) { |h| h.request(req) }
      @recommended_version = res["X-Vanishly-Client-Recommended"] if res["X-Vanishly-Client-Recommended"]
      text = res.body.to_s.force_encoding("UTF-8")
      unless res.is_a?(Net::HTTPSuccess)
        b = begin
          JSON.parse(text)
        rescue JSON::ParserError
          {}
        end
        b = {} unless b.is_a?(Hash)
        raise ApiError.new(res.code.to_i, b["error"] || "http_error", b["message"] || res.message, b)
      end
      return text if raw

      text.empty? ? nil : JSON.parse(text)
    end

    # Encrypts here and stores it (POST /v1/secrets); adds shareUrl and receiptUrl.
    def create(secret, passphrase = "", **options)
      key, payload = Crypto.encrypt_secret(secret, passphrase)
      res = create_secret(payload.merge(opts(options)))
      res["shareUrl"] = "#{@base_url}#{res['secretPath']}##{key}"
      res["receiptUrl"] = res["receiptPath"] ? "#{@base_url}#{res['receiptPath']}" : nil
      res
    end

    # Takes one view and decrypts here. Returns {"secret", "viewsLeft"}.
    def open(link, passphrase = "")
      base, id, key = Vanishly.parse_link(link)
      raise ArgumentError, "the link belongs to #{base}, not to #{@base_url}" unless base == @base_url

      pk = "".b
      verifier = nil
      unless passphrase.to_s.empty?
        meta = secret_meta(id)
        if meta["passphrase"]
          pk = Crypto.unlock_key(passphrase, meta["salt"], meta["iterations"])
          verifier = Crypto.verifier_for(pk, meta["salt"])
        end
      end
      payload = reveal(id, verifier)
      { "secret" => Crypto.decrypt_secret(payload, key, pk), "viewsLeft" => payload["viewsLeft"] }
    end

    def index = request("GET", "/v1")
    def config = request("GET", "/v1/config")
    def downloads = request("GET", "/v1/downloads")
    def create_secret(payload) = request("POST", "/v1/secrets", payload)

    # Server-side encryption (POST /v1/share): the server sees the secret.
    def share(secret, passphrase = "", **options)
      b = opts(options).merge("secret" => secret)
      b["passphrase"] = passphrase unless passphrase.to_s.empty?
      request("POST", "/v1/share", b)
    end

    # Server-side reveal (POST /v1/open): the server sees key and secret.
    def open_on_server(link, passphrase = "")
      b = { "link" => link }
      b["passphrase"] = passphrase unless passphrase.to_s.empty?
      request("POST", "/v1/open", b)
    end

    def secret_meta(id) = request("GET", "/v1/secrets/#{seg(id)}")
    def reveal(id, verifier = nil) = request("POST", "/v1/secrets/#{seg(id)}/reveal", verifier ? { "verifier" => verifier } : {})
    def receipt(id) = request("GET", "/v1/receipts/#{seg(id)}")
    def burn(id) = request("POST", "/v1/receipts/#{seg(id)}/burn", {})
    def me = request("GET", "/v1/me")
    def my_secrets(**q) = request("GET", "/v1/me/secrets", nil, q)
    def my_secret(ref) = request("GET", "/v1/me/secrets/#{seg(ref)}")
    def burn_my_secret(ref) = request("POST", "/v1/me/secrets/#{seg(ref)}/burn", {})
    def groups(q = "") = request("GET", "/v1/groups", nil, { q: q })
    def people(q = "") = request("GET", "/v1/people", nil, { q: q })
    def tokens = request("GET", "/v1/tokens")
    def create_token(**body) = request("POST", "/v1/tokens", body)
    def revoke_token(id) = request("POST", "/v1/tokens/#{seg(id)}/revoke", {})

    # admin
    def admin_status = request("GET", "/v1/admin/status")
    def admin_tokens = request("GET", "/v1/admin/tokens")
    def admin_revoke_token(id) = request("POST", "/v1/admin/tokens/#{seg(id)}/revoke", {})
    # format: json, csv or jsonl (csv and jsonl come back as text)
    def audit(**q) = request("GET", "/v1/admin/audit", nil, q, raw: %w[csv jsonl].include?(q[:format].to_s))
    def audit_verify = request("GET", "/v1/admin/audit/verify")
    def token_policies = request("GET", "/v1/admin/token-policies")
    def set_token_policy(**body) = request("POST", "/v1/admin/token-policies", body)
    def admin_secrets(**q) = request("GET", "/v1/admin/secrets", nil, q)
    def admin_secret(ref) = request("GET", "/v1/admin/secrets/#{seg(ref)}")
    def admin_burn(ref) = request("POST", "/v1/admin/secrets/#{seg(ref)}/burn", {})
    def service_accounts = request("GET", "/v1/admin/service-accounts")
    def create_service_account(**body) = request("POST", "/v1/admin/service-accounts", body)
    def change_service_account(name, **body) = request("POST", "/v1/admin/service-accounts/#{seg(name)}", body)
    def delete_service_account(name) = request("POST", "/v1/admin/service-accounts/#{seg(name)}/delete", {})
    def service_account_tokens(name) = request("GET", "/v1/admin/service-accounts/#{seg(name)}/tokens")
    def issue_service_account_token(name, **body) = request("POST", "/v1/admin/service-accounts/#{seg(name)}/tokens", body)
    def rotate_service_account_token(name, id, **body) = request("POST", "/v1/admin/service-accounts/#{seg(name)}/tokens/#{seg(id)}/rotate", body)
    def users = request("GET", "/v1/admin/users")
    def create_user(**body) = request("POST", "/v1/admin/users", body)
    def change_user(user, **body) = request("POST", "/v1/admin/users/#{seg(user)}", body)
    def reset_user_password(user, **body) = request("POST", "/v1/admin/users/#{seg(user)}/password", body)
    def delete_user(user) = request("POST", "/v1/admin/users/#{seg(user)}/delete", {})

    private

    def seg(s) = ERB::Util.url_encode(s.to_s)

    def opts(options)
      o = options.transform_keys(&:to_s)
      bad = o.keys - OPTIONS
      raise ArgumentError, "unknown option(s): #{bad.join(', ')}" unless bad.empty?

      o.compact
    end
  end
end
