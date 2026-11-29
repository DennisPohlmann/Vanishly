# vanishly (Java)

Client for [Vanishly](https://github.com/DennisPohlmann/Vanishly), one-time
secrets, for Java 17+, without dependencies (`java.net.http`, JCE).

Full documentation: [docs/CLIENTS.md](https://github.com/DennisPohlmann/Vanishly/blob/main/docs/CLIENTS.md). End-to-end encrypted (crypto format v1, the same as the web pages): the secret, the key and the passphrase never reach the server; the key is only in the link's `#` part.

```xml
<dependency>
  <groupId>io.github.dennispohlmann</groupId>
  <artifactId>vanishly</artifactId>
  <version>4.2.0</version>
</dependency>
```

```java
import io.github.dennispohlmann.vanishly.Client;
import java.util.Map;

var c = new Client("https://ots.example.com", null); // token vnly_... with sign-in
var res = c.create("s3cret", "", Map.of("ttl", 3600, "views", 1));
System.out.println(res.get("shareUrl") + " " + res.get("receiptUrl"));
var opened = c.open((String) res.get("shareUrl"), "");
```

Every endpoint has a method (`receipt`, `burn`, `me`, `tokens`, `audit`,
...); `request(method, path, body, query)` calls any other. API errors
throw `ApiException`.
