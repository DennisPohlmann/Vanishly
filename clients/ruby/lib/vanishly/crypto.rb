require "openssl"

module Vanishly
  # Crypto format v1, the same as public/js/vanishly-crypto.js:
  #   key        32 random bytes, only ever in the URL fragment (#...)
  #   pk         without passphrase empty, else PBKDF2-SHA256(passphrase, salt, iterations, 32)
  #   encKey     HKDF-SHA256(ikm = key || pk, salt, info "vanishly v1 enc")
  #   verifier   HKDF-SHA256(ikm = pk, salt, info "vanishly v1 auth"); the server keeps SHA-256(verifier)
  #   ciphertext AES-256-GCM(encKey, iv 12 bytes, aad "vanishly v1")
  module Crypto
    FORMAT_VERSION = 1
    PBKDF2_ITERATIONS = 600_000
    AAD = "vanishly v1".b

    # Wrong key or passphrase, or damaged data.
    class DecryptError < StandardError; end

    module_function

    def to_b64url(bytes)
      [bytes].pack("m0").tr("+/", "-_").delete("=")  # base64url, no padding (no base64 gem: not default since Ruby 3.4)
    end

    def from_b64url(str)
      raise ArgumentError, "invalid base64url" unless str.is_a?(String) && str.match?(/\A[A-Za-z0-9_-]*\z/) && str.length % 4 != 1

      (str.tr("-_", "+/") + ("=" * (-str.length % 4))).unpack1("m0")
    end

    def hkdf(ikm, salt, info)
      OpenSSL::KDF.hkdf(ikm, salt: salt, info: info, length: 32, hash: "SHA256")
    end

    def pbkdf2(passphrase, salt, iterations)
      OpenSSL::KDF.pbkdf2_hmac(passphrase.encode("UTF-8"), salt: salt, iterations: iterations, length: 32, hash: "SHA256")
    end

    # Stretches a passphrase once (pk); salt is the base64url value of the secret.
    def unlock_key(passphrase, salt, iterations)
      # The server's own range: a server serving 1 (cheap guessing) or 10**12 (a hang) is refused.
      raise ArgumentError, "iterations must be from 100000 to 2000000" unless iterations.is_a?(Integer) && iterations.between?(100_000, 2_000_000)

      pbkdf2(passphrase, from_b64url(salt), iterations)
    end

    # The verifier the reveal API checks for a passphrase-protected secret.
    def verifier_for(pk, salt)
      to_b64url(hkdf(pk, from_b64url(salt), "vanishly v1 auth"))
    end

    # Returns [key, payload]: the key goes into the URL fragment, the payload to POST /v1/secrets.
    def encrypt_secret(plaintext, passphrase = "", iterations: PBKDF2_ITERATIONS, key: nil, salt: nil, iv: nil)
      key ||= OpenSSL::Random.random_bytes(32)
      salt ||= OpenSSL::Random.random_bytes(16)
      iv ||= OpenSSL::Random.random_bytes(12)
      raise ArgumentError, "key, salt or iv has the wrong length" unless key.bytesize == 32 && salt.bytesize == 16 && iv.bytesize == 12

      pk = passphrase.to_s.empty? ? "".b : pbkdf2(passphrase, salt, iterations)
      c = OpenSSL::Cipher.new("aes-256-gcm").encrypt
      c.key = hkdf(key + pk, salt, "vanishly v1 enc")
      c.iv = iv
      c.auth_data = AAD
      ct = c.update(plaintext.encode("UTF-8")) + c.final + c.auth_tag(16)
      payload = { "v" => FORMAT_VERSION, "ciphertext" => to_b64url(ct), "iv" => to_b64url(iv),
                  "salt" => to_b64url(salt), "iterations" => iterations }
      payload["verifier"] = to_b64url(hkdf(pk, salt, "vanishly v1 auth")) unless pk.empty?
      [to_b64url(key), payload]
    end

    # Decrypts what the reveal API returned; pk from unlock_key for a passphrase.
    def decrypt_secret(payload, key, pk = "".b)
      raise DecryptError, "unknown format version #{payload['v'].inspect}: update the client" unless payload.fetch("v", 1) == 1

      k = from_b64url(key)
      raise ArgumentError, "the key must be 32 bytes" unless k.bytesize == 32

      raw = from_b64url(payload.fetch("ciphertext"))
      raise ArgumentError, "too short" if raw.bytesize < 16

      c = OpenSSL::Cipher.new("aes-256-gcm").decrypt
      c.key = hkdf(k + (pk || "".b), from_b64url(payload.fetch("salt")), "vanishly v1 enc")
      c.iv = from_b64url(payload.fetch("iv"))
      c.auth_tag = raw.byteslice(-16, 16)
      c.auth_data = AAD
      pt = (c.update(raw.byteslice(0, raw.bytesize - 16)) + c.final).force_encoding("UTF-8")
      raise ArgumentError, "not UTF-8" unless pt.valid_encoding?

      pt
    rescue OpenSSL::Cipher::CipherError, ArgumentError, KeyError => e
      raise DecryptError, "cannot decrypt: wrong key or passphrase, or damaged data (#{e.class})"
    end
  end
end
