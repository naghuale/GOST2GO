#!/bin/zsh
set -eu
cd "${0:A:h}"
version=$(plutil -extract CFBundleShortVersionString raw Info.plist)
[[ "$version" =~ '^0\.5\.0-(alpha|beta)\.[0-9]+(\.[0-9]+){0,2}$' ]] || exit 1
mkdir -p "dist/${version#0.5.0-}" build/cache
app="dist/${version#0.5.0-}/GOST2GO.app"
mkdir -p "$app/Contents"/{MacOS,Resources}
cp Info.plist "$app/Contents/"
cp -R Sources/*.{lproj,conf,html,py,icns} "$app/Contents/Resources/"
zsh tools/build_mtls.sh
cp build/mtls185/xray-mtls "$app/Contents/MacOS/"
cp build/mtls185/patched/LICENSE "$app/Contents/Resources/Xray-MPL-2.0.txt"
cp tools/xray-mtls.patch "$app/Contents/Resources/"
shasum -a 256 "$app/Contents/MacOS/xray-mtls" | cut -d' ' -f1 > "$app/Contents/Resources/mtls.sha256"
xcrun clang -Wall -Wextra -O2 Sources/probe.c -o "$app/Contents/MacOS/utun-probe"
xcrun swiftc -j 5 -target arm64-apple-macos14.0 -swift-version 5 -parse-as-library -module-cache-path "$PWD/build/cache" Sources/*.swift -o "$app/Contents/MacOS/GOST2GO"
codesign --force --sign - "$app/Contents/MacOS/utun-probe"
codesign --force --sign - "$app"
codesign --verify --deep --strict "$app"
ditto -c -k --norsrc --noextattr --keepParent "$app" "dist/GOST2GO-$version.zip"
print "$app"
