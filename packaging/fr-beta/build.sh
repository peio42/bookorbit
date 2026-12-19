#!/usr/bin/env bash
set -euo pipefail
cd "$(git rev-parse --show-toplevel)"
. packaging/fr-beta/inputs.env
arch=${1:?architecture required}
out=$(realpath -m "${2:?output directory required}")
builder=${3:?isolated Buildx builder required}
case "$arch:$(uname -m)" in amd64:x86_64|arm64:aarch64) ;; *) echo 'Native runner architecture mismatch' >&2; exit 1 ;; esac
head=$(git rev-parse HEAD)
git merge-base --is-ancestor "$SOURCE_SHA" "$head"
git diff --exit-code "$SOURCE_SHA" "$head" -- . ':!.github/workflows/fr-beta.yml' ':!packaging/fr-beta'
test -z "$(git status --porcelain --untracked-files=no)"
test -z "$(git ls-tree -r "$SOURCE_SHA" | awk '$1 == "160000"')"
mkdir -p "$out"
context=$(mktemp -d)
trap 'rm -rf -- "$context"' EXIT
git archive "$SOURCE_SHA" | tar -xf - -C "$context"
# Use the pinned Dockerfile's own default. The other registry reads are evidence.
test "$(sed -n 's/^ARG NODE_IMAGE=node:/docker.io\/library\/node:/p' "$context/Dockerfile")" = "$NODE_IMAGE"
docker buildx imagetools inspect --raw "$NODE_IMAGE" > "$out/node-index.json"
docker buildx version > "$out/buildx-version.txt"
(
  cd "$context"
  printf 'node_base=%s\nbuildkit=%s\nsbom_generator=%s\n' "$NODE_IMAGE" "$BUILDKIT_IMAGE" "$SBOM_IMAGE"
  sha256sum Dockerfile pnpm-lock.yaml package.json server/requirements/kobo-cloudscraper.txt
) > "$out/build-inputs.txt"
docker buildx build --builder "$builder" --platform "linux/$arch" \
  --file "$context/Dockerfile" --build-arg "APP_VERSION=sha-${SOURCE_SHA:0:8}" \
  --label "org.opencontainers.image.title=Story Guides FR beta build" \
  --label "org.opencontainers.image.source=https://github.com/peio42/bookorbit" \
  --label "org.opencontainers.image.documentation=https://github.com/peio42/bookorbit/blob/$head/packaging/fr-beta/README.md" \
  --label "org.opencontainers.image.revision=$SOURCE_SHA" \
  --label "io.github.peio42.packaging.revision=$head" \
  --attest type=provenance,mode=min --attest "type=sbom,generator=$SBOM_IMAGE" \
  --output "type=oci,oci-mediatypes=true,dest=$out/image.tar" "$context"
