#!/bin/sh
# Sets the version of every client library to $1 (semantic-release calls it,
# see .releaserc.json); tests/clients.test.js checks they equal VERSION.
set -eu
v=$1
case "$v" in *[!0-9A-Za-z.+-]*|'') echo "bad version: $v" >&2; exit 2 ;; esac
cd "$(dirname "$0")"
sed -i -E "s/^version = \"[^\"]*\"/version = \"$v\"/" python/pyproject.toml
sed -i -E "s/^__version__ = \"[^\"]*\"/__version__ = \"$v\"/" python/src/vanishly/__init__.py
sed -i -E "s/^var Version = \"[^\"]*\"/var Version = \"$v\"/" go/client.go
sed -i -E "0,/\"version\": \"[^\"]*\"/s//\"version\": \"$v\"/" js/package.json
sed -i -E "s/^export const VERSION = '[^']*'/export const VERSION = '$v'/" js/client.js
sed -i -E "s/VERSION = \"[^\"]*\"/VERSION = \"$v\"/" ruby/lib/vanishly/version.rb
sed -i -E "0,/<version>[^<]*<\/version>/s//<version>$v<\/version>/" java/pom.xml
sed -i -E "s/public static final String VERSION = \"[^\"]*\"/public static final String VERSION = \"$v\"/" java/src/main/java/io/github/dennispohlmann/vanishly/Client.java
sed -i -E "s#<version>[^<]*</version>#<version>$v</version>#" java/README.md
# Go: from v2 on the module path ends in /v<major> (go get refuses the tag otherwise).
major=${v%%.*}
suffix=; [ "$major" -ge 2 ] 2>/dev/null && suffix=/v$major
for f in go/go.mod go/cmd/vanishly/main.go go/build.sh go/README.md ../views/downloads.html ../docs/CLIENTS.md; do
  [ -f "$f" ] && sed -i -E "s#github\.com/DennisPohlmann/vanishly/clients/go(/v[0-9]+)?#github.com/DennisPohlmann/vanishly/clients/go$suffix#g" "$f"
done
true
