#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
fetch() {
    local path=$1 sum=$2 file="$tmp/${1##*/}"
    curl -fsS --retry 2 --max-time 90 "https://repo.maven.apache.org/maven2/$path" -o "$file"
    printf '%s  %s\n' "$sum" "$file" | shasum -a 256 -c -
}
fetch org/bouncycastle/bcprov-jdk18on/1.84/bcprov-jdk18on-1.84.jar \
  64d6c5a6121fcd927152dd182cbed39afe0fda641a970d9bcc0c9cb1858b2731
fetch com/google/code/gson/gson/2.13.2/gson-2.13.2.jar \
  dd0ce1b55a3ed2080cb70f9c655850cda86c206862310009dcb5e5c95265a5e0
javac -encoding UTF-8 -cp "$tmp/*" -d "$tmp" WireCheck.java
java -cp "$tmp:$tmp/*" WireCheck ../vectors/v1.json
