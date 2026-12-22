require "json"
require "minitest/autorun"
require_relative "../lib/vanishly"

class TestVectors < Minitest::Test
  VECTORS = JSON.parse(File.read(File.expand_path("../../testvectors.json", __dir__)))["vectors"]
  C = Vanishly::Crypto

  def test_encrypt_and_decrypt_like_javascript
    VECTORS.each do |v|
      key, payload = C.encrypt_secret(v["plaintext"], v["passphrase"], iterations: v["iterations"],
                                      key: C.from_b64url(v["key"]), salt: C.from_b64url(v["salt"]), iv: C.from_b64url(v["iv"]))
      assert_equal v["key"], key, v["name"]
      assert_equal v["ciphertext"], payload["ciphertext"], v["name"]
      assert_equal v["verifier"], payload["verifier"], v["name"]
      pk = v["passphrase"].empty? ? "".b : C.unlock_key(v["passphrase"], v["salt"], v["iterations"])
      assert_equal v["verifier"], C.verifier_for(pk, v["salt"]) unless v["passphrase"].empty?
      assert_equal v["plaintext"], C.decrypt_secret(v, v["key"], pk), v["name"]
    end
  end

  def test_wrong_passphrase_and_tampering
    v = VECTORS.find { |x| !x["passphrase"].empty? }
    assert_raises(C::DecryptError) { C.decrypt_secret(v, v["key"]) }
    assert_match(/version/, assert_raises(C::DecryptError) { C.decrypt_secret(v.merge("v" => 2), v["key"]) }.message)
    ct = C.from_b64url(v["ciphertext"]).bytes
    ct[0] ^= 1
    pk = C.unlock_key(v["passphrase"], v["salt"], v["iterations"])
    assert_raises(C::DecryptError) { C.decrypt_secret(v.merge("ciphertext" => C.to_b64url(ct.pack("C*"))), v["key"], pk) }
  end

  def test_parse_link
    id = "A" * 22
    key = "b" * 43
    assert_equal ["https://x.example/ots", id, key], Vanishly.parse_link("https://x.example/ots/s/#{id}##{key}")
    assert_raises(ArgumentError) { Vanishly.parse_link("https://x.example/s/short#k") }
    assert_raises(ArgumentError) { C.from_b64url("a+b/") }
    [1, 99_999, 2_000_001, 600_000.0].each { |it| assert_raises(ArgumentError) { C.unlock_key("pw", "AAAA", it) } }
  end
end
