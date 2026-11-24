# vanishly (Ruby)

Client for [Vanishly](https://github.com/DennisPohlmann/Vanishly), one-time
secrets, for Ruby 3.1+, without dependencies besides OpenSSL.

Full documentation: [docs/CLIENTS.md](https://github.com/DennisPohlmann/Vanishly/blob/main/docs/CLIENTS.md). End-to-end encrypted (crypto format v1, the same as the web pages): the secret, the key and the passphrase never reach the server; the key is only in the link's `#` part.

```bash
gem install vanishly
```

```ruby
require "vanishly"

c = Vanishly::Client.new("https://ots.example.com") # token: "vnly_..." with sign-in
res = c.create("s3cret", "", ttl: 3600, views: 1)
puts res["shareUrl"], res["receiptUrl"]
puts c.open(res["shareUrl"])["secret"]
```

Every endpoint has a method (`receipt`, `burn`, `me`, `tokens`, `audit`,
...); `request(method, path, body)` calls any other. API errors raise
`Vanishly::ApiError`.
