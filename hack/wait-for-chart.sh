#!/usr/bin/env bash
set -euo pipefail

USAGE="usage: wait-for-chart.sh <repo-url> <version> <sha256> <file>"
REPO_URL=${1:?$USAGE}
VERSION=${2:?$USAGE}
DIGEST=${3:?$USAGE}
FILE=${4:?$USAGE}
ATTEMPTS=${ATTEMPTS:-40}
DELAY=${DELAY:-15}

# Later steps install whatever is at $FILE, some of them even after this step fails or is
# cancelled, so pulled bytes reach $FILE only once they match.
PULLED=$(mktemp -d)
trap 'rm -rf "$PULLED"' EXIT
CANDIDATE="$PULLED/aws-privateca-issuer-$VERSION.tgz"

# A digest mismatch is retried as well as a missing version: when a version is republished, the
# CDN keeps serving the previous bytes until its cache expires.
for ((i = 1; i <= ATTEMPTS; i++)); do
  served=none
  if helm pull aws-privateca-issuer --repo "$REPO_URL" --version "$VERSION" --destination "$PULLED"; then
    served=$(sha256sum "$CANDIDATE" | cut -d' ' -f1)
  fi
  if [[ "$served" == "$DIGEST" ]]; then
    mv "$CANDIDATE" "$FILE"
    echo "Downloaded aws-privateca-issuer $VERSION with sha256 $DIGEST to $FILE"
    exit 0
  fi
  echo "Waiting for aws-privateca-issuer $VERSION with sha256 $DIGEST in $REPO_URL, got $served ($i/$ATTEMPTS)"
  sleep "$DELAY"
done

echo "aws-privateca-issuer $VERSION with sha256 $DIGEST did not appear in $REPO_URL" >&2
exit 1
