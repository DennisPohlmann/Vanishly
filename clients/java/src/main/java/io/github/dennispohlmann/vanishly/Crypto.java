package io.github.dennispohlmann.vanishly;

import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.SecureRandom;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.regex.Pattern;
import javax.crypto.Cipher;
import javax.crypto.Mac;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.PBEKeySpec;
import javax.crypto.spec.SecretKeySpec;

/**
 * Crypto format v1 of Vanishly, the same as public/js/vanishly-crypto.js.
 *
 * <pre>
 * key        32 random bytes, only ever in the URL fragment (#...)
 * pk         without passphrase empty, else PBKDF2-SHA256(passphrase, salt, iterations, 32)
 * encKey     HKDF-SHA256(ikm = key || pk, salt, info "vanishly v1 enc")
 * verifier   HKDF-SHA256(ikm = pk, salt, info "vanishly v1 auth"); the server keeps SHA-256(verifier)
 * ciphertext AES-256-GCM(encKey, iv 12 bytes, aad "vanishly v1")
 * </pre>
 */
public final class Crypto {
  public static final int VERSION = 1;
  public static final int PBKDF2_ITERATIONS = 600000;
  private static final byte[] AAD = "vanishly v1".getBytes(StandardCharsets.UTF_8);
  private static final Pattern B64 = Pattern.compile("^[A-Za-z0-9_-]*$");
  private static final SecureRandom RANDOM = new SecureRandom();

  private Crypto() {}

  /** Key for the URL fragment and the payload for POST /v1/secrets. */
  public record Encrypted(String key, Map<String, Object> payload) {}

  /** Wrong key or passphrase, or damaged data. */
  public static final class DecryptException extends Exception {
    DecryptException(Throwable cause) {
      super("cannot decrypt: wrong key or passphrase, or damaged data", cause);
    }

    DecryptException(String message) {
      super(message);
    }
  }

  public static String toB64url(byte[] b) {
    return Base64.getUrlEncoder().withoutPadding().encodeToString(b);
  }

  public static byte[] fromB64url(String s) {
    if (s == null || !B64.matcher(s).matches() || s.length() % 4 == 1) throw new IllegalArgumentException("invalid base64url");
    return Base64.getUrlDecoder().decode(s);
  }

  static byte[] hkdf(byte[] ikm, byte[] salt, String info) throws GeneralSecurityException {
    // RFC 5869 with SHA-256, one block (32 bytes).
    Mac mac = Mac.getInstance("HmacSHA256");
    mac.init(new SecretKeySpec(salt.length == 0 ? new byte[32] : salt, "HmacSHA256"));
    byte[] prk = mac.doFinal(ikm);
    mac.init(new SecretKeySpec(prk, "HmacSHA256"));
    mac.update(info.getBytes(StandardCharsets.UTF_8));
    mac.update((byte) 1);
    return mac.doFinal();
  }

  static byte[] pbkdf2(String passphrase, byte[] salt, int iterations) throws GeneralSecurityException {
    // PBEKeySpec takes chars; the SunJCE PBKDF2 encodes them as UTF-8 like the browser.
    PBEKeySpec spec = new PBEKeySpec(passphrase.toCharArray(), salt, iterations, 256);
    try {
      return SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256").generateSecret(spec).getEncoded();
    } finally {
      spec.clearPassword();
    }
  }

  static byte[] concat(byte[] a, byte[] b) {
    byte[] out = new byte[a.length + b.length];
    System.arraycopy(a, 0, out, 0, a.length);
    System.arraycopy(b, 0, out, a.length, b.length);
    return out;
  }

  /** Stretches a passphrase once (pk); salt is the base64url value of the secret. */
  public static byte[] unlockKey(String passphrase, String salt, int iterations) throws GeneralSecurityException {
    // The server's own range: a server serving 1 (cheap guessing) or a huge count (a hang) is refused.
    if (iterations < 100000 || iterations > 2000000) throw new IllegalArgumentException("iterations must be from 100000 to 2000000");
    return pbkdf2(passphrase, fromB64url(salt), iterations);
  }

  /** The iteration count from the server's JSON, without silent truncation (2^32+1 is not 1). */
  static int iterations(Object n) {
    if (!(n instanceof Number x) || x.doubleValue() != Math.rint(x.doubleValue()) || x.doubleValue() < 100000 || x.doubleValue() > 2000000) {
      throw new IllegalArgumentException("iterations must be from 100000 to 2000000");
    }
    return x.intValue();
  }

  /** The verifier the reveal API checks for a passphrase-protected secret. */
  public static String verifierFor(byte[] pk, String salt) throws GeneralSecurityException {
    return toB64url(hkdf(pk, fromB64url(salt), "vanishly v1 auth"));
  }

  public static Encrypted encryptSecret(String plaintext, String passphrase) throws GeneralSecurityException {
    byte[] key = new byte[32], salt = new byte[16], iv = new byte[12];
    RANDOM.nextBytes(key);
    RANDOM.nextBytes(salt);
    RANDOM.nextBytes(iv);
    return encrypt(plaintext, passphrase, PBKDF2_ITERATIONS, key, salt, iv);
  }

  static Encrypted encrypt(String plaintext, String passphrase, int iterations, byte[] key, byte[] salt, byte[] iv)
      throws GeneralSecurityException {
    byte[] pk = passphrase == null || passphrase.isEmpty() ? new byte[0] : pbkdf2(passphrase, salt, iterations);
    Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
    c.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(hkdf(concat(key, pk), salt, "vanishly v1 enc"), "AES"), new GCMParameterSpec(128, iv));
    c.updateAAD(AAD);
    Map<String, Object> p = new LinkedHashMap<>();
    p.put("v", VERSION);
    p.put("ciphertext", toB64url(c.doFinal(plaintext.getBytes(StandardCharsets.UTF_8))));
    p.put("iv", toB64url(iv));
    p.put("salt", toB64url(salt));
    p.put("iterations", iterations);
    if (pk.length > 0) p.put("verifier", toB64url(hkdf(pk, salt, "vanishly v1 auth")));
    return new Encrypted(toB64url(key), p);
  }

  /** Decrypts what the reveal API returned; pk from unlockKey, or null without passphrase. */
  public static String decryptSecret(Map<String, ?> payload, String key, byte[] pk) throws DecryptException {
    Object v = payload.get("v");
    if (v != null && !(v instanceof Number n && n.doubleValue() == 1)) throw new DecryptException("unknown format version " + v + ": update the client");
    try {
      byte[] k = fromB64url(key);
      if (k.length != 32) throw new IllegalArgumentException("the key must be 32 bytes");
      byte[] salt = fromB64url((String) payload.get("salt"));
      Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
      c.init(Cipher.DECRYPT_MODE, new SecretKeySpec(hkdf(concat(k, pk == null ? new byte[0] : pk), salt, "vanishly v1 enc"), "AES"),
          new GCMParameterSpec(128, fromB64url((String) payload.get("iv"))));
      c.updateAAD(AAD);
      byte[] pt = c.doFinal(fromB64url((String) payload.get("ciphertext")));
      return StandardCharsets.UTF_8.newDecoder().decode(java.nio.ByteBuffer.wrap(pt)).toString();
    } catch (GeneralSecurityException | RuntimeException | java.nio.charset.CharacterCodingException e) {
      throw new DecryptException(e);
    }
  }
}
