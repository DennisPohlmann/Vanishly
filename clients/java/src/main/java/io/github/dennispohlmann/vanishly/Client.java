package io.github.dennispohlmann.vanishly;

import java.io.IOException;
import java.net.URI;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.time.Duration;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.StringJoiner;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Client for one Vanishly server: end-to-end encrypted create/open and one
 * method per API endpoint. Answers are JSON maps (see {@link Json}).
 */
public class Client {
  public static final String VERSION = "6.0.0";
  private static final Pattern LINK = Pattern.compile("^(https?://[^#]+?)/s/([A-Za-z0-9_-]{22})#([A-Za-z0-9_-]{43})$");

  public final String baseUrl;
  private final String token;
  private final HttpClient http = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(30)).followRedirects(HttpClient.Redirect.NEVER).build();
  /** X-Run-Id, X-Audit-Comment, X-On-Behalf-Of for the audit log; null leaves them out. */
  public String runId, comment, onBehalfOf;
  public String clientName = "java";
  /** Set when the server recommends a newer client. */
  public volatile String recommendedVersion;

  /** A link split into base URL, id and key. */
  public record Link(String base, String id, String key) {}

  public Client(String baseUrl, String token) {
    if (baseUrl == null || !baseUrl.matches("^https?://.*")) throw new IllegalArgumentException("baseUrl must start with https:// or http://");
    this.baseUrl = baseUrl.replaceAll("/+$", "");
    this.token = token;
  }

  public static Link parseLink(String link) {
    Matcher m = LINK.matcher(link.trim());
    if (!m.matches()) throw new IllegalArgumentException("not a secret link: https://.../s/<id>#<key>");
    return new Link(m.group(1), m.group(2), m.group(3));
  }

  private static String seg(String s) {
    return URLEncoder.encode(s, StandardCharsets.UTF_8).replace("+", "%20");
  }

  /** Any API call; path below /api ("/v1/config"). Returns the body as text. */
  public String requestText(String method, String path, Object body, Map<String, ?> query) throws IOException, InterruptedException, ApiException {
    StringJoiner q = new StringJoiner("&");
    if (query != null) {
      for (Map.Entry<String, ?> e : query.entrySet()) {
        if (e.getValue() == null || "".equals(e.getValue())) continue;
        q.add(URLEncoder.encode(e.getKey(), StandardCharsets.UTF_8) + "=" + URLEncoder.encode(String.valueOf(e.getValue()), StandardCharsets.UTF_8));
      }
    }
    String url = baseUrl + "/api" + path + (q.length() > 0 ? "?" + q : "");
    HttpRequest.Builder b = HttpRequest.newBuilder(URI.create(url)).timeout(Duration.ofSeconds(30))
        .header("Accept", "application/json")
        .header("User-Agent", "vanishly-" + clientName + "/" + VERSION)
        .header("X-Vanishly-Client", clientName + "/" + VERSION);
    if (token != null && !token.isEmpty()) b.header("Authorization", "Bearer " + token);
    if (runId != null) b.header("X-Run-Id", runId);
    if (comment != null) b.header("X-Audit-Comment", seg(comment));
    if (onBehalfOf != null) b.header("X-On-Behalf-Of", onBehalfOf);
    if (body != null) {
      b.header("Content-Type", "application/json").method(method.toUpperCase(), HttpRequest.BodyPublishers.ofString(Json.stringify(body)));
    } else {
      b.method(method.toUpperCase(), HttpRequest.BodyPublishers.noBody());
    }
    HttpResponse<String> res = http.send(b.build(), HttpResponse.BodyHandlers.ofString(StandardCharsets.UTF_8));
    res.headers().firstValue("X-Vanishly-Client-Recommended").ifPresent(v -> recommendedVersion = v);
    if (res.statusCode() < 200 || res.statusCode() > 299) {
      Map<String, Object> err = new LinkedHashMap<>();
      try {
        if (Json.parse(res.body()) instanceof Map<?, ?> m) m.forEach((k, v) -> err.put(String.valueOf(k), v));
      } catch (IllegalArgumentException ignored) {
        // not JSON
      }
      throw new ApiException(res.statusCode(), String.valueOf(err.getOrDefault("error", "http_error")), String.valueOf(err.getOrDefault("message", "")), err);
    }
    return res.body();
  }

  /** Any API call with a JSON object answer. */
  @SuppressWarnings("unchecked")
  public Map<String, Object> request(String method, String path, Object body, Map<String, ?> query) throws IOException, InterruptedException, ApiException {
    String text = requestText(method, path, body, query);
    if (text.isEmpty()) return new LinkedHashMap<>();
    Object v = Json.parse(text);
    if (v instanceof Map<?, ?>) return (Map<String, Object>) v;
    Map<String, Object> wrap = new LinkedHashMap<>();
    wrap.put("value", v);
    return wrap;
  }

  private Map<String, Object> get(String path) throws IOException, InterruptedException, ApiException {
    return request("GET", path, null, null);
  }

  private Map<String, Object> post(String path, Map<String, ?> body) throws IOException, InterruptedException, ApiException {
    return request("POST", path, body == null ? Map.of() : body, null);
  }

  // ---- end-to-end: the key never leaves this process

  /**
   * Encrypts here and stores it (POST /v1/secrets). options: ttl, views,
   * confirmed, recipients, recipientGroups, recipientServiceAccounts,
   * responsible, responsibleGroups, responsibleServiceAccounts, comment. Adds shareUrl and receiptUrl to the answer.
   */
  public Map<String, Object> create(String secret, String passphrase, Map<String, ?> options)
      throws IOException, InterruptedException, ApiException, GeneralSecurityException {
    Crypto.Encrypted e = Crypto.encryptSecret(secret, passphrase);
    Map<String, Object> body = new LinkedHashMap<>(e.payload());
    if (options != null) body.putAll(options);
    Map<String, Object> res = createSecret(body);
    res.put("shareUrl", baseUrl + res.get("secretPath") + "#" + e.key());
    Object rp = res.get("receiptPath");
    res.put("receiptUrl", rp instanceof String s ? baseUrl + s : null);
    return res;
  }

  /** Takes one view and decrypts here. Returns secret and viewsLeft. */
  public Map<String, Object> open(String link, String passphrase)
      throws IOException, InterruptedException, ApiException, GeneralSecurityException, Crypto.DecryptException {
    Link l = parseLink(link);
    if (!l.base().equals(baseUrl)) throw new IllegalArgumentException("the link belongs to " + l.base() + ", not to " + baseUrl);
    byte[] pk = null;
    String verifier = null;
    if (passphrase != null && !passphrase.isEmpty()) {
      Map<String, Object> meta = secretMeta(l.id());
      if (Boolean.TRUE.equals(meta.get("passphrase"))) {
        pk = Crypto.unlockKey(passphrase, (String) meta.get("salt"), Crypto.iterations(meta.get("iterations")));
        verifier = Crypto.verifierFor(pk, (String) meta.get("salt"));
      }
    }
    Map<String, Object> payload = reveal(l.id(), verifier);
    Map<String, Object> out = new LinkedHashMap<>();
    out.put("secret", Crypto.decryptSecret(payload, l.key(), pk));
    out.put("viewsLeft", payload.get("viewsLeft"));
    return out;
  }

  // ---- one method per endpoint

  public Map<String, Object> index() throws IOException, InterruptedException, ApiException { return get("/v1"); }
  public Map<String, Object> config() throws IOException, InterruptedException, ApiException { return get("/v1/config"); }
  public Map<String, Object> downloads() throws IOException, InterruptedException, ApiException { return get("/v1/downloads"); }
  public Map<String, Object> createSecret(Map<String, ?> payload) throws IOException, InterruptedException, ApiException { return post("/v1/secrets", payload); }

  /** Server-side encryption (POST /v1/share): the server sees the secret. */
  public Map<String, Object> share(String secret, String passphrase, Map<String, ?> options) throws IOException, InterruptedException, ApiException {
    Map<String, Object> b = new LinkedHashMap<>();
    if (options != null) b.putAll(options);
    b.put("secret", secret);
    if (passphrase != null && !passphrase.isEmpty()) b.put("passphrase", passphrase);
    return post("/v1/share", b);
  }

  /** Server-side reveal (POST /v1/open): the server sees key and secret. */
  public Map<String, Object> openOnServer(String link, String passphrase) throws IOException, InterruptedException, ApiException {
    Map<String, Object> b = new LinkedHashMap<>();
    b.put("link", link);
    if (passphrase != null && !passphrase.isEmpty()) b.put("passphrase", passphrase);
    return post("/v1/open", b);
  }

  public Map<String, Object> secretMeta(String id) throws IOException, InterruptedException, ApiException { return get("/v1/secrets/" + seg(id)); }
  public Map<String, Object> reveal(String id, String verifier) throws IOException, InterruptedException, ApiException {
    return post("/v1/secrets/" + seg(id) + "/reveal", verifier == null ? Map.of() : Map.of("verifier", verifier));
  }
  public Map<String, Object> receipt(String id) throws IOException, InterruptedException, ApiException { return get("/v1/receipts/" + seg(id)); }
  public Map<String, Object> burn(String id) throws IOException, InterruptedException, ApiException { return post("/v1/receipts/" + seg(id) + "/burn", null); }
  public Map<String, Object> me() throws IOException, InterruptedException, ApiException { return get("/v1/me"); }
  public Map<String, Object> mySecrets(Map<String, ?> query) throws IOException, InterruptedException, ApiException { return request("GET", "/v1/me/secrets", null, query); }
  public Map<String, Object> mySecret(String ref) throws IOException, InterruptedException, ApiException { return get("/v1/me/secrets/" + seg(ref)); }
  public Map<String, Object> burnMySecret(String ref) throws IOException, InterruptedException, ApiException { return post("/v1/me/secrets/" + seg(ref) + "/burn", null); }
  public Map<String, Object> groups(String q) throws IOException, InterruptedException, ApiException { return request("GET", "/v1/groups", null, Map.of("q", q == null ? "" : q)); }
  public Map<String, Object> people(String q) throws IOException, InterruptedException, ApiException { return request("GET", "/v1/people", null, Map.of("q", q == null ? "" : q)); }
  public Map<String, Object> tokens() throws IOException, InterruptedException, ApiException { return get("/v1/tokens"); }
  public Map<String, Object> createToken(Map<String, ?> body) throws IOException, InterruptedException, ApiException { return post("/v1/tokens", body); }
  public Map<String, Object> revokeToken(String id) throws IOException, InterruptedException, ApiException { return post("/v1/tokens/" + seg(id) + "/revoke", null); }

  // admin
  public Map<String, Object> adminStatus() throws IOException, InterruptedException, ApiException { return get("/v1/admin/status"); }
  public Map<String, Object> adminTokens() throws IOException, InterruptedException, ApiException { return get("/v1/admin/tokens"); }
  public Map<String, Object> adminRevokeToken(String id) throws IOException, InterruptedException, ApiException { return post("/v1/admin/tokens/" + seg(id) + "/revoke", null); }
  /** The audit log as text; format json, csv or jsonl in the query. */
  public String audit(Map<String, ?> query) throws IOException, InterruptedException, ApiException { return requestText("GET", "/v1/admin/audit", null, query); }
  public Map<String, Object> auditVerify() throws IOException, InterruptedException, ApiException { return get("/v1/admin/audit/verify"); }
  public Map<String, Object> tokenPolicies() throws IOException, InterruptedException, ApiException { return get("/v1/admin/token-policies"); }
  public Map<String, Object> setTokenPolicy(Map<String, ?> body) throws IOException, InterruptedException, ApiException { return post("/v1/admin/token-policies", body); }
  public Map<String, Object> adminSecrets(Map<String, ?> query) throws IOException, InterruptedException, ApiException { return request("GET", "/v1/admin/secrets", null, query); }
  public Map<String, Object> adminSecret(String ref) throws IOException, InterruptedException, ApiException { return get("/v1/admin/secrets/" + seg(ref)); }
  public Map<String, Object> adminBurn(String ref) throws IOException, InterruptedException, ApiException { return post("/v1/admin/secrets/" + seg(ref) + "/burn", null); }
  public Map<String, Object> serviceAccounts() throws IOException, InterruptedException, ApiException { return get("/v1/admin/service-accounts"); }
  public Map<String, Object> createServiceAccount(Map<String, ?> body) throws IOException, InterruptedException, ApiException { return post("/v1/admin/service-accounts", body); }
  public Map<String, Object> changeServiceAccount(String name, Map<String, ?> body) throws IOException, InterruptedException, ApiException { return post("/v1/admin/service-accounts/" + seg(name), body); }
  public Map<String, Object> deleteServiceAccount(String name) throws IOException, InterruptedException, ApiException { return post("/v1/admin/service-accounts/" + seg(name) + "/delete", null); }
  public Map<String, Object> serviceAccountTokens(String name) throws IOException, InterruptedException, ApiException { return get("/v1/admin/service-accounts/" + seg(name) + "/tokens"); }
  public Map<String, Object> issueServiceAccountToken(String name, Map<String, ?> body) throws IOException, InterruptedException, ApiException { return post("/v1/admin/service-accounts/" + seg(name) + "/tokens", body); }
  public Map<String, Object> rotateServiceAccountToken(String name, String id, Map<String, ?> body) throws IOException, InterruptedException, ApiException { return post("/v1/admin/service-accounts/" + seg(name) + "/tokens/" + seg(id) + "/rotate", body); }
  public Map<String, Object> users() throws IOException, InterruptedException, ApiException { return get("/v1/admin/users"); }
  public Map<String, Object> createUser(Map<String, ?> body) throws IOException, InterruptedException, ApiException { return post("/v1/admin/users", body); }
  public Map<String, Object> changeUser(String user, Map<String, ?> body) throws IOException, InterruptedException, ApiException { return post("/v1/admin/users/" + seg(user), body); }
  public Map<String, Object> resetUserPassword(String user, Map<String, ?> body) throws IOException, InterruptedException, ApiException { return post("/v1/admin/users/" + seg(user) + "/password", body); }
  public Map<String, Object> deleteUser(String user) throws IOException, InterruptedException, ApiException { return post("/v1/admin/users/" + seg(user) + "/delete", null); }
}
