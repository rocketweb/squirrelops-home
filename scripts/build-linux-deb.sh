#!/bin/sh
set -eu
cd "$(dirname "$0")/../sensor"
case "${1:-}" in amd64|arm64) ;; *) echo "usage: $0 amd64|arm64 [output-directory]" >&2; exit 2 ;; esac
revision=${REVISION:-1~test1}
case "$revision" in
    1) ;;
    1~test*) number=${revision#1~test}
        case "$number" in ''|*[!0-9]*) echo "Invalid test revision" >&2; exit 2 ;; esac ;;
    *) echo "Use revision 1 or 1~test followed by a number" >&2; exit 2 ;;
esac
exec docker buildx build --platform "linux/$1" -f packaging/linux/build.Dockerfile \
    --output "type=local,dest=${2:-dist/linux}" --build-arg "REVISION=$revision" .
