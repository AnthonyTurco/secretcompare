#!/usr/bin/env bash
# Build and inspect both architectures without any registry write credentials.
set -euo pipefail
version=${1:?supply a v-prefixed release version}
image=${2:?supply the registry image name without a tag}
revision=${GITHUB_SHA:-$(git rev-parse HEAD)}
source=https://github.com/${GITHUB_REPOSITORY:-AnthonyTurco/secretcompare}
scanner=ghcr.io/aquasecurity/trivy:0.77.0@sha256:6c905f47039ccead7e05e9c452b9a880e02d5a410d7eb6b70fa71fd9f7f54a36
[[ $version =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]]
(cd dist && shasum -a 256 -c SHA256SUMS)
work=$(mktemp -d)
trap 'rm -f "$work/image.tar" "$work/bom.json"; rmdir "$work"' EXIT
# Only the saved image, never the Docker socket, is mounted into Trivy.
scan() {
  docker run --rm -v secretcompare-trivy-cache:/root/.cache/trivy \
    -v "$work/image.tar:/input.tar:ro" "$scanner" image --no-progress --input /input.tar "$@"
}
for arch in amd64 arm64; do
  tag="$image:${version#v}-$arch"
  docker buildx build --load --provenance=false --platform "linux/$arch" \
    --build-arg "VERSION=${version#v}" --build-arg "REVISION=$revision" \
    --build-arg "SOURCE=$source" --tag "$tag" .
  [[ $(docker image inspect "$tag" --format '{{.Architecture}} {{.Config.User}}') == "$arch 65532:65532" ]]
  docker save "$tag" -o "$work/image.tar"
  scan --scanners vuln --severity HIGH,CRITICAL --ignore-unfixed --exit-code 1
  scan --skip-db-update --format cyclonedx > "$work/bom.json"
  python3 -c 'import json,sys
bom=json.load(sys.stdin)
if bom.get("bomFormat")!="CycloneDX" or not any("golang" in c.get("purl","") for c in bom.get("components",[])):
    sys.exit("SBOM missing Go components")
bom["metadata"]["component"].update(name=sys.argv[1],version=sys.argv[2])
json.dump(bom,sys.stdout,indent=2)' "$image" "${version#v}-$arch" < "$work/bom.json" > "dist/secretcompare-linux-$arch.cdx.json"
done
(cd dist && shasum -a 256 secretcompare-{linux-amd64,linux-arm64,darwin-arm64} \
  secretcompare-licenses.tar.gz Secret-Compare-Guide.pdf secretcompare-linux-{amd64,arm64}.cdx.json > SHA256SUMS && shasum -a 256 -c SHA256SUMS)
