#!/usr/bin/env bash
set -euo pipefail
version=${1:?supply a v-prefixed release version}
out=${2:-dist}
mkdir -p "$out"
revision=$(git rev-parse HEAD)
[[ $revision =~ ^[a-f0-9]{40}$ ]]
for target in linux-amd64 linux-arm64 darwin-arm64; do
  CGO_ENABLED=0 GOOS=${target%-*} GOARCH=${target#*-} go build -trimpath -buildvcs=false -ldflags="-s -w -X github.com/anthonyturco/secretcompare/internal/console.revision=$revision" -o "$out/secretcompare-$target" ./cmd/secretcompare
done
host="$out/secretcompare-$(go env GOOS)-$(go env GOARCH)"
actual=$("$host" --version)
[[ "$actual" == "secretcompare ${version#v}" ]] || { echo "Version mismatch for $version ($actual)" >&2; exit 1; }
cp docs/Secret-Compare-Guide.pdf "$out/"
COPYFILE_DISABLE=1 tar -czf "$out/secretcompare-licenses.tar.gz" LICENSE LICENSES \
  internal/console/static/carbon-LICENSE.txt internal/console/static/fonts/LICENSE.txt
(cd "$out" && shasum -a 256 secretcompare-{linux-amd64,linux-arm64,darwin-arm64} secretcompare-licenses.tar.gz Secret-Compare-Guide.pdf > SHA256SUMS && shasum -a 256 -c SHA256SUMS)
