#!/bin/zsh
set -eu
cd "${0:A:h}/.."
[[ "${GITHUB_ACTIONS:-}" == true && "${GITHUB_REPOSITORY:-}" == naghuale/GOST2GO ]] || exit 2
app=build/Watch.app
mkdir -p $app/Contents/{MacOS,Resources} build/watch
cp Info.plist $app/Contents/
plutil -replace CFBundleIdentifier -string local.gost2go.watchlab $app/Contents/Info.plist
cp -R Sources/*.{lproj,py} $app/Contents/Resources/
cp Sources/*.swift build/watch/
sed '/^@main/,$d' Sources/main.swift >build/watch/main.swift
xcrun swiftc -j 4 -parse-as-library -swift-version 5 -target arm64-apple-macos14.0 build/watch/*.swift tests/RecoveryWatch.swift -o $app/Contents/MacOS/GOST2GO
codesign --force --sign - "$app"
