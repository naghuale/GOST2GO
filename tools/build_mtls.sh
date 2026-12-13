#!/bin/zsh
set -eu
cd "${0:A:h:h}"
base="$PWD/build/mtls185"
archive="$PWD/build/xray185.tar.gz"
mkdir -p "$base"
if [[ ! -f "$archive" ]]; then
    curl -fsSL --max-time 120 https://codeload.github.com/XTLS/Xray-core/tar.gz/refs/tags/v26.11.9 -o "$archive.part"
    mv "$archive.part" "$archive"
fi
[[ "$(shasum -a 256 "$archive" | cut -d' ' -f1)" == d5a47bed1b85e1cdfe3cb2f88a02e2db7144f0f8bee541d20b84fafa8fdf6c8d ]]
mkdir -p "$base/patched"
tar -xzf "$archive" -C "$base/patched" --strip-components=1
patch -s -d "$base/patched" -p1 < tools/xray-mtls.patch
cd "$base/patched"
export GOPATH="$base/go" GOCACHE="$base/cache" GOWORK=off
go build -p 5 -mod=readonly -trimpath -ldflags="-s -w" -o "$base/xray-mtls" ./main
codesign --force --sign - "$base/xray-mtls"
