#!/usr/bin/env bash
# Fails if a workflow `uses:` reference or a Dockerfile base image is not pinned
# to an immutable digest. Local references (./...) are exempt.
#
#   GitHub Actions: owner/repo[/path]@<40-hex commit SHA>   (keep "# vX.Y.Z" after it)
#   Dockerfiles:    FROM image[:tag]@sha256:<digest>
#
# Renovate keeps these pins current; see .github/renovate.json.
set -euo pipefail
cd "$(git rev-parse --show-toplevel)"

fail=0

while IFS= read -r hit; do
  echo "unpinned action: ${hit}"
  fail=1
done < <(
  grep -rnE '^\s*-?\s*uses:\s*[^#[:space:]]+' .github/workflows .github/actions 2>/dev/null \
    | grep -vE "uses:\s*['\"]?\./" \
    | grep -vE 'uses:\s*[^@[:space:]]+@[0-9a-f]{40}([[:space:]]|$)' || true
)

while IFS= read -r dockerfile; do
  stages=$(grep -iE '^FROM ' "${dockerfile}" | grep -ioE ' as [A-Za-z0-9_.-]+$' | awk '{print tolower($2)}' || true)
  while IFS= read -r line; do
    image=$(echo "${line}" | sed -E 's/^FROM[[:space:]]+(--[^[:space:]]+[[:space:]]+)*//I' | awk '{print $1}')
    [[ "${image}" == "scratch" ]] && continue
    if grep -qxiF "${image}" <<<"${stages}"; then continue; fi
    if [[ "${image}" != *@sha256:* ]]; then
      echo "unpinned base image in ${dockerfile}: ${line}"
      fail=1
    fi
  done < <(grep -iE '^FROM ' "${dockerfile}")
done < <(git ls-files '*Dockerfile*')

if [[ ${fail} -ne 0 ]]; then
  echo "Pin the references above (see hack/check-pinning.sh)." >&2
  exit 1
fi
echo "All workflow actions and Dockerfile base images are pinned."
