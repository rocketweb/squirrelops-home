#!/usr/bin/env bash
#
# Validate the notarization ticket stapled to a package.
#
# `xcrun stapler validate` asks Apple's ticket service, so a dropped
# connection can fail a release that is correctly notarized (issue #115).
# Only a network failure (NSURLErrorDomain) is retried, up to three attempts
# in all. Any other failure, such as a missing or invalid ticket, fails at
# once with stapler's own output.
#
# Usage:
#   bash scripts/validate-stapled-ticket.sh <path-to.pkg>
#
# Environment variables:
#   STAPLER_VALIDATE_RETRY_DELAY - seconds between attempts (default: 15)

set -euo pipefail

if [ "$#" -ne 1 ]; then
    echo "usage: $0 <path-to.pkg>" >&2
    exit 64
fi

PKG="$1"
MAX_ATTEMPTS=3
DELAY="${STAPLER_VALIDATE_RETRY_DELAY:-15}"

attempt=1
while :; do
    status=0
    output="$(xcrun stapler validate "$PKG" 2>&1)" || status=$?
    printf '%s\n' "$output"
    if [ "$status" -eq 0 ]; then
        exit 0
    fi
    if ! grep -Fq "NSURLErrorDomain" <<<"$output"; then
        echo "stapler validate failed (exit $status); not a network error, so not retrying." >&2
        exit "$status"
    fi
    if [ "$attempt" -ge "$MAX_ATTEMPTS" ]; then
        echo "stapler validate lost its network connection on all $MAX_ATTEMPTS attempts." >&2
        exit "$status"
    fi
    echo "stapler validate lost its network connection (attempt $attempt of $MAX_ATTEMPTS); retrying in ${DELAY}s." >&2
    sleep "$DELAY"
    attempt=$((attempt + 1))
done
