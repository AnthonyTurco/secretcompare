#!/usr/bin/env bash
# Authenticate with the registry only after both builds and scans pass.
set -euo pipefail
version=${1:?supply a v-prefixed release version}
image=${2:?supply the registry image name without a tag}
[[ $version =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]]
release="$image:${version#v}"
for arch in amd64 arm64; do
  docker push "$release-$arch"
done
docker buildx imagetools create --tag "$release" "$release-amd64" "$release-arm64"
docker buildx imagetools inspect --raw "$release" | jq -e \
  '[.manifests[].platform | select(.os=="linux") | .architecture] | sort == ["amd64","arm64"]'
# Do not move latest backwards on a retry of an earlier release.
newest=$(git tag -l 'v*' | grep -E '^v[0-9]+\.[0-9]+\.[0-9]+$' | sort -V | tail -1)
if [[ $newest == "$version" ]]; then
  docker buildx imagetools create --tag "$image:latest" "$release"
fi
