package io.github.dennispohlmann.vanishly;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;

class VectorsTest {
  @SuppressWarnings("unchecked")
  static List<Map<String, Object>> vectors() throws Exception {
    Map<String, Object> f = (Map<String, Object>) Json.parse(Files.readString(Path.of("../testvectors.json")));
    return (List<Map<String, Object>>) f.get("vectors");
  }

  @Test
  void encryptAndDecryptLikeJavaScript() throws Exception {
    for (Map<String, Object> v : vectors()) {
      String pass = (String) v.get("passphrase");
      int it = ((Number) v.get("iterations")).intValue();
      Crypto.Encrypted e = Crypto.encrypt((String) v.get("plaintext"), pass, it, Crypto.fromB64url((String) v.get("key")),
          Crypto.fromB64url((String) v.get("salt")), Crypto.fromB64url((String) v.get("iv")));
      assertEquals(v.get("key"), e.key(), (String) v.get("name"));
      assertEquals(v.get("ciphertext"), e.payload().get("ciphertext"), (String) v.get("name"));
      assertEquals(v.get("verifier"), e.payload().get("verifier"), (String) v.get("name"));
      byte[] pk = pass.isEmpty() ? null : Crypto.unlockKey(pass, (String) v.get("salt"), it);
      if (pk != null) assertEquals(v.get("verifier"), Crypto.verifierFor(pk, (String) v.get("salt")));
      assertEquals(v.get("plaintext"), Crypto.decryptSecret(v, (String) v.get("key"), pk));
    }
  }

  @Test
  void wrongPassphraseAndTampering() throws Exception {
    Map<String, Object> v = vectors().stream().filter(x -> !"".equals(x.get("passphrase"))).findFirst().orElseThrow();
    assertThrows(Crypto.DecryptException.class, () -> Crypto.decryptSecret(v, (String) v.get("key"), null));
    Map<String, Object> v2 = new java.util.HashMap<>(v);
    v2.put("v", 2);
    org.junit.jupiter.api.Assertions.assertTrue(assertThrows(Crypto.DecryptException.class, () -> Crypto.decryptSecret(v2, (String) v.get("key"), null)).getMessage().contains("version"));
    byte[] ct = Crypto.fromB64url((String) v.get("ciphertext"));
    ct[0] ^= 1;
    Map<String, Object> bad = new java.util.HashMap<>(v);
    bad.put("ciphertext", Crypto.toB64url(ct));
    byte[] pk = Crypto.unlockKey((String) v.get("passphrase"), (String) v.get("salt"), ((Number) v.get("iterations")).intValue());
    assertThrows(Crypto.DecryptException.class, () -> Crypto.decryptSecret(bad, (String) v.get("key"), pk));
  }

  @Test
  void linksAndJson() {
    String id = "A".repeat(22), key = "b".repeat(43);
    assertEquals(new Client.Link("https://x.example/ots", id, key), Client.parseLink("https://x.example/ots/s/" + id + "#" + key));
    assertThrows(IllegalArgumentException.class, () -> Client.parseLink("https://x.example/s/short#k"));
    Object v = Json.parse("{\"a\":[1,2.5,\"x\\n\\u00e4\",true,null],\"b\":{}}");
    assertEquals("{\"a\":[1,2.5,\"x\\nä\",true,null],\"b\":{}}", Json.stringify(v));
    assertThrows(IllegalArgumentException.class, () -> Json.parse("{\"a\":1,}"));
    assertThrows(IllegalArgumentException.class, () -> Json.parse("[1] x"));
    for (Object it : new Object[] {1, 99999, 2000001, 4294967297L + 100000, 600000.5}) {
      assertThrows(IllegalArgumentException.class, () -> Crypto.iterations(it));
    }
    assertThrows(IllegalArgumentException.class, () -> Crypto.unlockKey("pw", "AAAA", 1));
  }
}
