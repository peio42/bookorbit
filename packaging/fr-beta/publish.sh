#!/usr/bin/env bash
set -euo pipefail
cd "$(git rev-parse --show-toplevel)"
. packaging/fr-beta/inputs.env
layout=${1:?qualified layout}
expected=${2:?qualified manifest digest}
test "${GITHUB_REPOSITORY:-}:${GITHUB_REF:-}:${GITHUB_EVENT_NAME:-}" = 'peio42/bookorbit:refs/heads/build/fr-beta:push'
test "$(python3 packaging/fr-beta/approval.py "$SOURCE_SHA")" = true
[[ "$expected" =~ ^sha256:[a-f0-9]{64}$ ]]
revision="${SOURCE_SHA:0:8}"
tmp=$(mktemp -d)
trap 'rm -rf -- "$tmp"' EXIT
umask 077
auth="$tmp/auth.json"
printf '%s' "${GHCR_TOKEN:?missing Actions token}" |
  skopeo login --authfile "$auth" --username "$GITHUB_ACTOR" --password-stdin ghcr.io >/dev/null
unset GHCR_TOKEN

get_digest() {
  local reference=$1
  skopeo inspect --raw --authfile "$auth" "docker://$PACKAGE:$reference" > "$tmp/raw" 2> "$tmp/registry-error" || return "$?"
  printf 'sha256:%s\n' "$(sha256sum "$tmp/raw" | cut -d' ' -f1)"
}

if current=$(get_digest "$revision"); then
  if [[ "$current" != "$expected" ]]; then
    echo "The immutable tag $revision already identifies $current. Publication stopped." >&2
    exit 1
  fi
else
  # Treat authentication, permission and network errors as blockers.
  if ! grep -Eiq 'manifest unknown|name unknown|MANIFEST_UNKNOWN|NAME_UNKNOWN' "$tmp/registry-error"; then
    echo 'Could not prove that the immutable tag is absent. Publication stopped.' >&2
    exit 1
  fi
  skopeo copy --all --preserve-digests --dest-authfile "$auth" "oci:$layout:qualified" "docker://$PACKAGE:$revision"
fi
test "$(get_digest "$revision")" = "$expected"
skopeo copy --all --preserve-digests --dest-authfile "$auth" "oci:$layout:qualified" "docker://$PACKAGE:beta"
test "$(get_digest beta)" = "$expected"
printf '%s@%s\n' "$PACKAGE" "$expected"
