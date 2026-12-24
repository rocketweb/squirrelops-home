#!/bin/sh
set -eu
cd "$(dirname "$0")/../sensor"
case "${1:-}" in amd64|arm64) ;; *) echo "usage: $0 amd64|arm64 [output-directory]" >&2; exit 2 ;; esac
revision=${REVISION:-1~test1}
commit=
case "$revision" in
    1)
        commit=$(git rev-parse --verify HEAD)
        changes=$(git status --porcelain --untracked-files=all -- . ../LICENSE)
        if [ -n "$changes" ]; then
            echo "Revision 1 requires a clean sensor tree and project license. Use a test revision for local edits." >&2
            exit 2
        fi
        # Supply exactly the tracked sensor tree, including the Dockerfile.
        # A clean status alone cannot exclude ignored local files.
        archive=$(mktemp)
        trap 'rm -f "$archive"' EXIT
        git -C .. archive --format=tar "$commit:sensor" > "$archive"
        docker buildx build --platform "linux/$1" -f packaging/linux/build.Dockerfile \
            --output "type=local,dest=${2:-dist/linux}" --build-arg "REVISION=$revision" \
            --build-arg "SOURCE_COMMIT=$commit" - < "$archive"
        exit 0 ;;
    1~test*) number=${revision#1~test}
        case "$number" in ''|*[!0-9]*) echo "Invalid test revision" >&2; exit 2 ;; esac ;;
    *) echo "Use revision 1 or 1~test followed by a number" >&2; exit 2 ;;
esac
exec docker buildx build --platform "linux/$1" -f packaging/linux/build.Dockerfile \
    --output "type=local,dest=${2:-dist/linux}" --build-arg "REVISION=$revision" --build-arg "SOURCE_COMMIT=$commit" .
